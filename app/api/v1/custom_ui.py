"""Authenticated host control plane, separate from the opaque code grant."""

import time
from typing import Any
from uuid import UUID

from fastapi import APIRouter, Request
from pydantic import Field

from app.api.v1.dependencies import Ctx
from app.api.v1.module_gateway import Human, dispatch
from app.core.access import fail
from app.domains.module_gateway.authorization import authorize
from app.domains.module_ui.contracts import RouteID
from app.domains.module_ui.frame_authority import FrameAuthority, FrameDescriptor
from app.domains.module_ui.frames import checked
from app.domains.module_ui.isolated import catalog
from app.domains.packages.schema import Digest, Strict

router = APIRouter(prefix="/api/v1/companies/{company_id}/ui", tags=["module-ui"])


class Launch(Strict):
    revision: Digest


class Reference(Strict):
    session: str = Field(pattern=r"^[a-zA-Z0-9_-]{43}$")


class Invoke(Reference):
    operation: RouteID
    request_id: str = Field(pattern=r"^[a-zA-Z0-9_-]{16,64}$")
    body: dict[str, Any]
    prepare: bool = False
    proof: str | None = Field(default=None, pattern=r"^[a-zA-Z0-9_-]{43}$")


@router.post("/modules/{module_id}/pages/{page_id}/sessions")
async def launch(
    company_id: UUID, module_id: RouteID, page_id: RouteID, payload: Launch, request: Request, ctx: Ctx
) -> dict[str, Any]:
    result = await catalog(ctx, company_id, module_id)
    for module in result.modules:
        for page in module.pages:
            if page.id == page_id and module.revision == payload.revision:
                frame = FrameDescriptor(
                    actor=ctx.user.id,
                    issuer=ctx.claims["iss"],
                    subject=ctx.claims["sub"],
                    sid=ctx.claims.get("sid"),
                    company=company_id,
                    module=module_id,
                    page=page.id,
                    revision=module.revision,
                    digest=module.package_sha256,
                    expires=min(time.time() + 300, float(ctx.claims["exp"])),
                )
                handle, grant = await request.app.state.frames.open(frame)
                return {
                    "session": handle,
                    "entry": f"{ctx.config.custom_asset_origin}/assets/{grant}/index.html",
                    "expires": int(frame.expires),
                    "revision": frame.revision,
                    "bridge_version": 1,
                }
    fail(404, "frame_unavailable")


@router.post("/frames/close")
async def close(company_id: UUID, payload: Reference, request: Request, claims: Human) -> dict[str, bool]:
    frames: FrameAuthority = request.app.state.frames
    await frames.close(payload.session, company_id, claims)
    return {"closed": True}


@router.post("/frames/invoke")
async def invoke(company_id: UUID, payload: Invoke, request: Request, claims: Human) -> dict[str, Any]:
    state = request.app.state
    frames: FrameAuthority = state.frames
    reference = await frames.acquire(payload.session, company_id, claims)
    try:
        frame, page, _, schemas = await frames.current(state, reference.key, reference.lease)
        op = payload.operation
        if not any(item.id == op for item in page.operations):
            fail(403, "frame_operation_denied")
        checked(payload.body, schemas[op]["request"])
        verdict = await authorize(state.sessions, state.settings, claims, company_id, frame.module, op)
        if verdict.actor_id != frame.actor or verdict.package_sha256 != frame.digest:
            fail(403, "frame_scope")
        token = await frames.ticket(
            reference, page, op, payload.request_id, payload.body, payload.prepare, payload.proof
        )
        if token:
            return {"proof": token}

        result = await dispatch(request, verdict, payload.body, frame=reference)
        await frames.current(state, reference.key, reference.lease)
        checked(result["body"], schemas[op]["response"], response_company=company_id)
        return result
    finally:
        await frames.release(reference)
