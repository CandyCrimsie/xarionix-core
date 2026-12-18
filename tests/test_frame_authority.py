import time
from uuid import uuid4

import pytest
from coordination_helpers import MemoryCoordinator
from fastapi import HTTPException

from app.domains.module_ui.custom import CustomPage
from app.domains.module_ui.frame_authority import FrameAuthority, FrameDescriptor, opaque_hash
from app.domains.module_ui.frames import checked


@pytest.fixture
def page():
    title = {"ru": "Журнал", "en": "Journal"}
    return CustomPage.model_validate(
        {
            "id": "journal",
            "permission": "demo.items.read",
            "title": title,
            "operations": [
                {"id": "items-read", "effect": "read"},
                {"id": "items-create", "effect": "write", "confirmation": title},
            ],
        }
    )


@pytest.fixture
def frame(page):
    return FrameDescriptor(
        actor=uuid4(),
        issuer="issuer",
        subject="user",
        sid="browser",
        company=uuid4(),
        module="demo",
        page=page.id,
        revision="a" * 64,
        digest="b" * 64,
        expires=time.time() + 300,
    )


@pytest.mark.parametrize("key", ["iss", "sub", "sid"])
async def test_frame_binding(frame, key):
    frames = FrameAuthority(MemoryCoordinator())
    handle, _ = await frames.open(frame)
    for company, claims in ((uuid4(), frame.claims()), (frame.company, frame.claims() | {key: "other"})):
        with pytest.raises(HTTPException, match="frame_scope"):
            await frames.acquire(handle, company, claims)
    ref = await frames.acquire(handle, frame.company, frame.claims())
    assert (await frames.check(ref.key, ref.lease)).actor == frame.actor
    with pytest.raises(HTTPException, match="frame_busy"):
        await frames.acquire(handle, frame.company, frame.claims())
    await frames.close(handle, frame.company, frame.claims())
    with pytest.raises(HTTPException, match="frame_expired"):
        await frames.check(ref.key, ref.lease)


async def test_confirmation_binding(frame, page):
    frames = FrameAuthority(MemoryCoordinator())
    handle, _ = await frames.open(frame)
    ref = await frames.acquire(handle, frame.company, frame.claims())
    create, payload = "items-create", {"name": "first"}
    with pytest.raises(HTTPException, match="frame_operation_denied|frame_request_denied"):
        await frames.ticket(ref, page, "hidden", "x", {}, False, None)
    with pytest.raises(HTTPException, match="frame_confirmation_required"):
        await frames.ticket(ref, page, create, "a", payload, False, None)
    proof = await frames.ticket(ref, page, create, "a", payload, True, None)
    assert proof
    assert proof not in str(frames.store.state)
    for data in ({"name": "second"}, payload):
        with pytest.raises(HTTPException, match="frame_confirmation_required"):
            await frames.ticket(ref, page, create, "a", data, False, proof)
    proof = await frames.ticket(ref, page, create, "a", payload, True, None)
    assert await frames.ticket(ref, page, create, "a", payload, False, proof) is None
    with pytest.raises(HTTPException, match="frame_request_denied"):
        await frames.ticket(ref, page, create, "a", payload, False, proof)
    assert await frames.ticket(ref, page, "items-read", "b", {}, False, None) is None


async def test_frame_limits(frame):
    store = MemoryCoordinator()
    frames, other_worker = FrameAuthority(store), FrameAuthority(store)
    handle, _ = await frames.open(frame)
    assert handle not in str(store.state)
    for _ in range(60):
        ref = await other_worker.acquire(handle, frame.company, frame.claims())
        await frames.release(ref)
    with pytest.raises(HTTPException, match="frame_busy"):
        await frames.acquire(handle, frame.company, frame.claims())
    store.offset += 301
    with pytest.raises(HTTPException, match="frame_expired"):
        await frames.check(opaque_hash(handle))


def test_closed_schema():
    schema = {"type": "object", "properties": {}, "additionalProperties": False, "required": []}
    checked({}, schema)
    for body in ({"company_id": "other"}, {"items": "a" * 65537}, {"n": float("inf")}):
        with pytest.raises(HTTPException, match="frame_schema_mismatch"):
            checked(body, schema)


@pytest.mark.parametrize(
    "asset",
    ["https://host.test", "https://assets.test/dir", "http://assets.test", "https://assets.test?token=x"],
)
def test_origin_rejects_host_paths_and_http(settings, asset):
    type_ = type(settings)
    with pytest.raises(ValueError):
        type_(
            **(
                settings.model_dump()
                | {"custom_asset_origin": asset, "custom_web_origin": "https://host.test"}
            )
        )


async def test_asset_host_never_routes_api_or_uses_authorization(
    frame, page, settings, tmp_path, monkeypatch
):
    import asyncio
    from types import SimpleNamespace

    from fastapi import Request

    from app.domains.module_ui import assets

    config = type(settings)(
        **(
            settings.model_dump()
            | {
                "custom_asset_origin": "https://assets.test",
                "custom_web_origin": "https://host.test",
                "packages_storage_root": tmp_path / "cas",
            }
        )
    )
    frames = FrameAuthority(MemoryCoordinator())
    handle, grant = await frames.open(frame)
    state = SimpleNamespace(settings=config, frames=frames, asset_capacity=asyncio.Semaphore(2))

    async def current(self, state, key, lease=None):
        descriptor = await self.check(key, lease)
        return descriptor, page, None, {}

    monkeypatch.setattr(FrameAuthority, "current", current)
    monkeypatch.setattr(assets, "asset", lambda *args: b"test")
    path = f"/assets/{grant}/main.js"

    async def call(url=path, method="GET", host=b"assets.test", headers=(), query=b""):
        return await assets.serve(
            Request(
                {
                    "type": "http",
                    "path": url,
                    "method": method,
                    "raw_path": url.encode(),
                    "query_string": query,
                    "headers": [(b"host", host), *headers],
                    "app": SimpleNamespace(state=state),
                }
            )
        )

    assert await call(host=b"host.test") is None
    for request in [
        dict(url="/api/v1/me"),
        dict(url="/assets/wrong/main.js"),
        dict(method="POST"),
        dict(query=b"x=1"),
        dict(headers=[(b"authorization", b"denied")]),
        dict(headers=[(b"cookie", b"denied")]),
        dict(headers=[(b"origin", b"https://host.test")]),
    ]:
        assert (await call(**request)).status_code == 404
    for method in ("HEAD", "GET"):
        result = await call(method=method)
        assert result.status_code == 200 and result.body == (b"test" if method == "GET" else b"")
        assert result.headers["access-control-allow-origin"] == "null"
        assert result.headers["cache-control"] == "no-store" and "set-cookie" not in result.headers
        policy = result.headers["content-security-policy"]
        assert (
            "connect-src 'none'" in policy
            and "sandbox allow-scripts;" in policy
            and "frame-ancestors https://host.test;" in policy
        )
    await frames.close(handle, frame.company, frame.claims())
    assert (await call()).status_code == 404


def test_response_company_is_checked_at_every_level():
    from app.domains.module_ui.frames import check_scope

    company = uuid4()
    body = {"rows": [{"company_id": str(company)}]}
    check_scope(body, company)
    for context in (None, uuid4()):
        with pytest.raises(ValueError):
            check_scope(body, context)
    for key in ("actor_id", "installation_id", "request_id", "constructor", "__proto__"):
        with pytest.raises(ValueError):
            check_scope({"body": {key: 1}}, None)
