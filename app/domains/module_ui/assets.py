"""Asset-only host. Never serve a request path from the filesystem."""

import asyncio
import hashlib
import os
import stat
from urllib.parse import urlsplit
from zipfile import ZipFile

from fastapi import Request, Response

from app.domains.packages.archive import Limits, digest_stream, read_member
from app.domains.packages.schema import Manifest
from app.domains.packages.storage import Storage

from .custom import MIME, inventory
from .frames import Frames


def asset(store: Storage, digest: str, manifest: Manifest, name: str) -> bytes:
    item = inventory(manifest.artifacts)[name]
    fd = os.open(store.blob(digest), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(fd).st_mode) or digest_stream(stream, Limits().package)[0] != digest:
            raise ValueError("Invalid archive")
        stream.seek(0)
        with ZipFile(stream) as archive:
            data = read_member(archive, item.path, item.size)
    if len(data) != item.size or hashlib.sha256(data).hexdigest() != item.sha256:
        raise ValueError("Invalid asset")
    return data


async def serve(request: Request) -> Response | None:
    state = request.app.state
    config = state.settings
    origin = config.custom_asset_origin
    if not origin or request.headers.get("host") != urlsplit(origin).netloc:
        return None
    denied = Response(
        status_code=404,
        headers={
            "Cache-Control": "no-store",
            "Referrer-Policy": "no-referrer",
            "Content-Security-Policy": "default-src 'none'; sandbox",
        },
    )
    try:
        if (
            request.method not in {"GET", "HEAD"}
            or request.scope["query_string"]
            or request.scope["raw_path"] != request.scope["path"].encode("ascii")
            or any(k in request.headers for k in ("cookie", "authorization", "range"))
            or request.headers.get("origin", "null") != "null"
        ):
            return denied
        _, prefix, grant, name = request.scope["path"].split("/", 3)
        frames: Frames = state.frames
        frame = next((x for x in frames.items.values() if x.grant == grant), None)
        if prefix != "assets" or not frame or frame.reads >= 384:
            return denied
        frame.reads += 1
        async with state.asset_capacity:
            manifest, _ = await frame.current(state)
            data = await asyncio.to_thread(
                asset, Storage(config.packages_storage_root), frame.digest, manifest, name
            )
            frame.live()
        base = f"{origin}/assets/{grant}/"
        policy = (
            f"default-src 'none'; sandbox allow-scripts; frame-ancestors {config.custom_web_origin}; "
            f"script-src {base}; style-src {base}; font-src {base}; img-src {base}; "
            "object-src 'none'; base-uri 'none'; form-action 'none'; worker-src 'none'; frame-src 'none'; connect-src 'none'"
        )
        headers = {
            "Content-Security-Policy": policy,
            "Cache-Control": "no-store",
            "Content-Length": str(len(data)),
            "Referrer-Policy": "no-referrer",
            "X-Content-Type-Options": "nosniff",
            "Access-Control-Allow-Origin": "null",
            "Cross-Origin-Resource-Policy": "cross-origin",
            "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()",
        }
        return Response(
            data if request.method == "GET" else b"", media_type=MIME[name.rsplit(".", 1)[1]], headers=headers
        )
    except Exception:
        return denied
