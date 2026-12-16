import time
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.domains.module_ui.custom import CustomPage
from app.domains.module_ui.frames import Frame, Frames, checked


@pytest.fixture
def frame():
    title = {"ru": "Журнал", "en": "Journal"}
    page = CustomPage.model_validate(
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
    return Frame(
        uuid4(),
        {"iss": "issuer", "sub": "user", "sid": "browser"},
        uuid4(),
        "demo",
        page,
        "a" * 64,
        "b" * 64,
        time.time() + 300,
    )


@pytest.mark.parametrize("key", ["iss", "sub", "sid"])
def test_frame_binding(frame, key):
    frames = Frames()
    frames.open(frame)
    for company, claims in ((uuid4(), frame.claims), (frame.company, frame.claims | {key: "other"})):
        with pytest.raises(HTTPException, match="frame_scope"):
            frames.acquire(frame.key, company, claims)
    assert frames.acquire(frame.key, frame.company, frame.claims) is frame
    with pytest.raises(HTTPException, match="frame_busy"):
        frames.acquire(frame.key, frame.company, frame.claims)
    frame.closed = True
    with pytest.raises(HTTPException, match="frame_expired"):
        frame.live()


def test_confirmation_binding(frame):
    create = "items-create"
    payload = {"name": "first"}
    with pytest.raises(HTTPException, match="frame_operation_denied|frame_request_denied"):
        frame.ticket("hidden", "x", {}, False, None)
    with pytest.raises(HTTPException, match="frame_confirmation_required"):
        frame.ticket(create, "a", payload, False, None)
    proof = frame.ticket(create, "a", payload, True, None)
    assert proof
    for data in ({"name": "second"}, payload):
        with pytest.raises(HTTPException, match="frame_confirmation_required"):
            frame.ticket(create, "a", data, False, proof)
    proof = frame.ticket(create, "a", payload, True, None)
    assert frame.ticket(create, "a", payload, False, proof) is None
    with pytest.raises(HTTPException, match="frame_request_denied"):
        frame.ticket(create, "a", payload, False, proof)
    assert frame.ticket("items-read", "b", {}, False, None) is None


def test_frame_limits(frame):
    frames = Frames()
    frames.open(frame)
    for _ in range(60):
        frames.acquire(frame.key, frame.company, frame.claims).busy = False
    with pytest.raises(HTTPException, match="frame_busy"):
        frames.acquire(frame.key, frame.company, frame.claims)
    frame.expires = 0
    with pytest.raises(HTTPException, match="frame_expired"):
        frame.ticket("items-read", "b", {}, False, None)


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


async def test_asset_host_never_routes_api_or_uses_authorization(frame, settings, tmp_path, monkeypatch):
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
    frames = Frames()
    frames.open(frame)
    state = SimpleNamespace(settings=config, frames=frames, asset_capacity=asyncio.Semaphore(2))

    async def current(self, state):
        self.live()
        return None, {}

    monkeypatch.setattr(Frame, "current", current)
    monkeypatch.setattr(assets, "asset", lambda *args: b"test")
    path = f"/assets/{frame.grant}/main.js"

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
    frame.closed = True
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
