"""Cross-process authority using a real coordinator and isolated process lifetimes."""

import asyncio
import multiprocessing
import os
import time
from uuid import UUID, uuid4

import pytest
from coordination_helpers import connect, service

from app.core.config import Settings
from app.domains.module_gateway.authorization import Verdict
from app.domains.module_gateway.contracts import Operation, Result
from app.domains.module_gateway.transport import Relay
from app.domains.module_ui.frame_authority import FrameAuthority, FrameDescriptor

pytestmark = pytest.mark.integration


def worker(pipe, endpoint, settings, binding):
    async def serve():
        from fastapi import HTTPException

        from app.domains.module_gateway import transport

        store = connect(endpoint)
        authority = FrameAuthority(store)
        relay = Relay(Settings.model_validate(settings), None, store, authority)
        operation = Operation.model_validate(
            {
                "id": "items-create",
                "method": "POST",
                "permission": "example.items.create",
                "request": {"kind": "json", "max_bytes": 1000},
                "response": {"kind": "json", "max_bytes": 1000},
            }
        )
        host, actor, company, installation = (UUID(value) for value in binding)
        verdict = Verdict(
            host,
            installation,
            3,
            5,
            "a" * 64,
            "b" * 64,
            "sha256:" + "c" * 64,
            actor,
            company,
            "example",
            operation,
            {"iss": "test", "sub": "human", "exp": time.time() + 120},
        )

        async def authorize(*args, **kwargs):
            from dataclasses import replace

            return replace(verdict, claims=args[2])

        transport.authorize = authorize
        work = None
        try:
            while True:
                action, args = await asyncio.to_thread(pipe.recv)
                try:
                    if action == "exit":
                        break
                    if action == "ready":
                        value = await store.ready()
                    elif action == "invoke":
                        work = asyncio.create_task(relay.invoke(verdict, {"name": "synthetic"}))
                        value = None
                    elif action == "receive":
                        value = await asyncio.wait_for(work, 12)
                    elif action == "open":
                        value = await relay.open(host, 1, time.time() + 60)
                    elif action == "poll":
                        value = await relay.poll(host, args[0], 1, args[1])
                    elif action == "claim":
                        value = await relay.claim(host, args[0], args[1], 1)
                    elif action == "complete":
                        value = await relay.complete(host, args[0], 1)
                    elif action == "launch":
                        value = await authority.open(
                            FrameDescriptor(
                                actor=actor,
                                issuer="test",
                                subject="human",
                                company=company,
                                module="example",
                                page="items",
                                digest="a" * 64,
                                revision="b" * 64,
                                expires=time.time() + 45,
                            )
                        )
                    elif action == "asset":
                        value = await authority.asset(args[0])
                    elif action == "close":
                        value = await authority.close(args[0], company, verdict.claims)
                    else:
                        raise AssertionError("Unexpected test command")
                    pipe.send((os.getpid(), 200, value))
                except HTTPException as error:
                    pipe.send((os.getpid(), error.status_code, error.detail))
        finally:
            await relay.close()
            await store.close()

    asyncio.run(serve())


def test_independent_processes_share_claim_frame_and_fence(tmp_path, settings):
    if os.environ.get("XARIONIX_RUN_DOCKER_TESTS") != "1":
        pytest.skip("Requires disposable Valkey and two separate OS processes")
    context = multiprocessing.get_context("spawn")
    with service(tmp_path) as endpoint:
        binding = tuple(str(uuid4()) for _ in range(4))
        processes = []
        try:
            for _ in range(2):
                parent, child = context.Pipe()
                process = context.Process(
                    target=worker, args=(child, endpoint, settings.model_dump(), binding)
                )
                process.start()
                child.close()
                processes.append((process, parent))

            def call(index, action, *args, status=200):
                process, connection = processes[index]
                connection.send((action, args))
                assert connection.poll(15), f"Worker failed to answer {action}"
                pid, code, value = connection.recv()
                assert pid == process.pid and code == status, (action, code)
                return value

            assert processes[0][0].pid != processes[1][0].pid
            deadline = time.monotonic() + 10
            while not call(0, "ready"):
                assert time.monotonic() < deadline
                time.sleep(0.05)
            session = call(1, "open")
            call(0, "invoke")
            dispatch = call(1, "poll", session, 1)[0]
            ctx = dispatch.context
            call(0, "claim", session, ctx.request_id)
            call(1, "claim", session, ctx.request_id, status=409)
            result = Result(
                session_id=session,
                request_id=ctx.request_id,
                installation_id=ctx.installation_id,
                installation_generation=3,
                deployment_generation=5,
                body={"created": True},
            )
            call(1, "complete", result)
            assert call(0, "receive")["body"] == {"created": True}
            handle, grant = call(0, "launch")
            call(1, "asset", grant)
            call(1, "close", handle)
            call(0, "asset", grant, status=403)
            call(0, "invoke")
            dispatch = call(1, "poll", session, 2)[0]
            call(1, "claim", session, dispatch.context.request_id)
            processes[1][0].kill()
            processes[1][0].join(5)
            new = call(0, "open")
            assert new != session
            assert call(0, "receive", status=503)["outcome"] == "unknown"
            assert call(0, "poll", new, 1) == []
        finally:
            for process, connection in processes:
                if process.is_alive():
                    connection.send(("exit", ()))
                    process.join(5)
                if process.is_alive():
                    process.kill()
                    process.join(5)
                connection.close()
