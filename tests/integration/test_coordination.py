"""Real Valkey CAS and ACL. Separate from unit-only transition model."""

import asyncio
import os
import subprocess

import pytest
from coordination_helpers import connect, service
from fastapi import HTTPException
from redis.exceptions import ResponseError

pytestmark = pytest.mark.integration


async def test_real_atomic_cas_namespace_acl_and_restart(tmp_path):
    if os.environ.get("XARIONIX_RUN_DOCKER_TESTS") != "1":
        pytest.skip("Requires real disposable Docker coordination service")
    with service(tmp_path) as config:
        first, second = connect(config), connect(config)
        try:
            async with asyncio.timeout(10):
                while not await first.ready():  # noqa: ASYNC110 — server has no local notification
                    await asyncio.sleep(0.05)

            def increment(tx):
                tx.state["count"] = tx.state.get("count", 0) + 1

            for _ in range(10):
                await asyncio.gather(first.transact(increment), second.transact(increment))
            assert await first.transact(lambda tx: tx.state["count"]) == 20
            with pytest.raises(ResponseError):
                await first.client.get("foreign-stack")
            with pytest.raises(ResponseError):
                await first.client.execute_command("CONFIG", "GET", "*")
            with pytest.raises(ResponseError):
                await first.client.execute_command("SAVE")
            await first.transact(lambda tx: tx.put("request:" + "a" * 32, {"synthetic": True}, tx.now + 0.2))
            assert await second.read("request:" + "a" * 32) == {"synthetic": True}
            async with asyncio.timeout(2):
                while await second.read("request:" + "a" * 32) is not None:  # noqa: ASYNC110 — server-side TTL
                    await asyncio.sleep(0.02)
            await asyncio.to_thread(
                subprocess.run, ["docker", "stop", config["container"]], check=True, capture_output=True
            )
            assert not await first.ready()
            with pytest.raises(HTTPException) as unavailable:
                await second.transact(increment)
            assert unavailable.value.status_code == 503
            assert unavailable.value.detail == {"code": "coordination_unavailable"}
            await asyncio.to_thread(
                subprocess.run, ["docker", "start", config["container"]], check=True, capture_output=True
            )
            async with asyncio.timeout(10):
                while not await first.ready():  # noqa: ASYNC110 — server has no local notification
                    await asyncio.sleep(0.05)
            assert await second.transact(lambda tx: tx.state.get("count")) is None
        finally:
            await first.close()
            await second.close()
