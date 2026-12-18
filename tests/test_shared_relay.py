import asyncio
import time
from uuid import uuid4

import pytest
from coordination_helpers import MemoryCoordinator
from fastapi import HTTPException
from test_module_gateway import response
from test_module_gateway import verdict as verdict

from app.domains.module_gateway.transport import Relay
from app.domains.module_ui.frame_authority import FrameAuthority


@pytest.fixture
def authority(settings):
    store = MemoryCoordinator()
    frames = FrameAuthority(store)
    return store, Relay(settings, None, store, frames), Relay(settings, None, store, frames)


async def pending(authority, verdict):
    store, first, second = authority
    session = await second.open(verdict.host_id, 1, time.time() + 60)
    work = asyncio.create_task(first.invoke(verdict, {}))
    offered = await second.poll(verdict.host_id, session, 1, 1)
    assert len(offered) == 1
    return session, work, offered[0]


async def test_workers_share_delivery_without_python_futures(authority, verdict, monkeypatch):
    calls = []

    async def allow(*args, **kwargs):
        calls.append(True)
        return verdict

    monkeypatch.setattr("app.domains.module_gateway.transport.authorize", allow)
    store, a, b = authority
    session, work, frame = await pending(authority, verdict)
    await a.claim(verdict.host_id, session, frame.context.request_id, 1)
    await b.complete(verdict.host_id, response(frame, session), 1)
    assert (await work)["body"] == {"answer": 42}
    assert len(calls) == 3  # claim, result, and delivery reauthorization
    assert not store.blobs
    assert not any(v["state"] in {"queued", "claimed"} for v in store.state["requests"].values())
    with pytest.raises(HTTPException):
        await a.complete(verdict.host_id, response(frame, session), 1)


async def test_claim_race_revalidates_outside_cas_and_executes_once(authority, verdict, monkeypatch):
    entered, release = asyncio.Event(), asyncio.Event()

    async def allow(*args, **kwargs):
        entered.set()
        await release.wait()
        return verdict

    monkeypatch.setattr("app.domains.module_gateway.transport.authorize", allow)
    _, a, b = authority
    session, work, frame = await pending(authority, verdict)
    claim = asyncio.create_task(a.claim(verdict.host_id, session, frame.context.request_id, 1))
    await asyncio.wait_for(entered.wait(), 2)
    with pytest.raises(HTTPException, match="gateway_duplicate_dispatch"):
        await b.claim(verdict.host_id, session, frame.context.request_id, 1)
    await b.open(verdict.host_id, 1, time.time() + 60)
    release.set()
    with pytest.raises(HTTPException):
        await claim
    with pytest.raises(HTTPException) as error:
        await work
    assert error.value.detail["outcome"] == "not_started"


async def test_after_claim_session_loss_is_unknown_and_never_reoffered(authority, verdict, monkeypatch):
    async def allow(*args, **kwargs):
        return verdict

    monkeypatch.setattr("app.domains.module_gateway.transport.authorize", allow)
    store, a, b = authority
    session, work, frame = await pending(authority, verdict)
    await b.claim(verdict.host_id, session, frame.context.request_id, 1)
    await a.open(verdict.host_id, 1, time.time() + 60)
    with pytest.raises(HTTPException) as error:
        await work
    assert error.value.detail["outcome"] == "unknown"
    assert store.state["requests"][str(frame.context.request_id)]["state"] == "unknown"
    with pytest.raises(HTTPException):
        await b.complete(verdict.host_id, response(frame, session), 1)


async def test_global_capacity_and_expired_busy_slots(authority, verdict):
    store, a, b = authority
    a.config.gateway_per_installation = 1
    session, work, frame = await pending(authority, verdict)
    with pytest.raises(HTTPException) as error:
        await b.invoke(verdict, {})
    assert error.value.status_code == 429
    work.cancel()
    with pytest.raises(asyncio.CancelledError):
        await work
    store.offset += 61
    await b.open(uuid4(), 1, time.time() + 120)
    assert not store.state["requests"]


async def test_permission_lost_before_delivery_does_not_report_write_as_unstarted(
    authority, verdict, monkeypatch
):
    async def allow(*args, **kwargs):
        return verdict

    async def refuse_delivery(descriptor):
        raise HTTPException(403, detail={"code": "company_permission_denied"})

    monkeypatch.setattr("app.domains.module_gateway.transport.authorize", allow)
    _, owner, agent = authority
    session, work, frame = await pending(authority, verdict)
    await agent.claim(verdict.host_id, session, frame.context.request_id, 1)
    monkeypatch.setattr(owner, "revalidate", refuse_delivery)
    await agent.complete(verdict.host_id, response(frame, session), 1)
    with pytest.raises(HTTPException) as failure:
        await work
    assert failure.value.detail == {"code": "company_permission_denied", "outcome": "unknown"}


async def test_renewal_preserves_claim_and_in_order_poll(authority, verdict, monkeypatch):
    async def allow(*args, **kwargs):
        return verdict

    monkeypatch.setattr("app.domains.module_gateway.transport.authorize", allow)
    _, owner, agent = authority
    session, work, frame = await pending(authority, verdict)
    await agent.claim(verdict.host_id, session, frame.context.request_id, 1)
    assert await owner.open(verdict.host_id, 1, time.time() + 120, renew=session) == session
    with pytest.raises(HTTPException, match="gateway_replay_rejected"):
        await agent.poll(verdict.host_id, session, 1, 1)
    with pytest.raises(HTTPException, match="gateway_session_expired"):
        await agent.open(verdict.host_id, 2, time.time() + 120, renew=session)
    await agent.complete(verdict.host_id, response(frame, session), 1)
    assert (await work)["body"] == {"answer": 42}
