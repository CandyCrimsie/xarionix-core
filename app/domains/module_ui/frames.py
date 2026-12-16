"""One-worker authority. No bearer credentials or business bodies are retained."""

import hashlib
import secrets
import time
from dataclasses import dataclass, field
from typing import Any
from uuid import UUID

from sqlalchemy import select
from xarionix_sdk.validation import json_bytes, validate

from app.core.access import Context, fail
from app.domains.identity.model import Identity
from app.domains.module_sdk.model import ModuleSDKContract
from app.domains.packages.model import ModulePackage
from app.domains.packages.schema import Manifest
from app.domains.users.model import User

from .contracts import CONTEXT_KEYS, FORBIDDEN_KEYS
from .custom import CustomPage
from .isolated import catalog


@dataclass(repr=False)
class Frame:
    actor: UUID
    claims: dict[str, Any]
    company: UUID
    module: str
    page: CustomPage
    revision: str
    digest: str
    expires: float
    key: str = field(default_factory=lambda: secrets.token_urlsafe(32))
    grant: str = field(default_factory=lambda: secrets.token_urlsafe(32))
    used: set[str] = field(default_factory=set)
    confirmation: tuple[str, str, float] | None = None
    busy: bool = False
    closed: bool = False
    reads: int = 0

    def live(self) -> None:
        if self.closed or time.time() >= self.expires:
            fail(403, "frame_expired")

    def match(self, company: UUID, claims: dict[str, Any]) -> None:
        self.live()
        if self.company != company or any(self.claims.get(k) != claims.get(k) for k in ("iss", "sub", "sid")):
            fail(403, "frame_scope")

    def ticket(
        self, operation: str, request_id: str, body: dict[str, Any], prepare: bool, proof: str | None
    ) -> str | None:
        self.live()
        op = next((x for x in self.page.operations if x.id == operation), None)
        if not op or request_id in self.used or len(self.used) >= 256:
            fail(403, "frame_request_denied")
        digest = hashlib.sha256(json_bytes([operation, request_id, body])).hexdigest()
        if prepare:
            if op.effect == "read" or proof:
                fail(409, "frame_invalid_confirmation")
            token = secrets.token_urlsafe(32)
            self.confirmation = (token, digest, time.time() + 30)
            return token
        if op.effect != "read":
            pending, self.confirmation = self.confirmation, None
            if not pending or pending[2] <= time.time() or pending[1] != digest or pending[0] != proof:
                fail(403, "frame_confirmation_required")
        self.used.add(request_id)
        return None

    async def current(self, state: Any) -> tuple[Manifest, dict[str, Any]]:
        self.live()
        async with state.sessions() as db, db.begin():
            identity = await db.scalar(
                select(Identity).where(
                    Identity.issuer == self.claims["iss"], Identity.subject == self.claims["sub"]
                )
            )
            user = await db.get(User, self.actor)
            if not identity or identity.user_id != self.actor or not user or user.status != "active":
                fail(403, "frame_actor_invalid")
            ctx = Context(db, identity, user, state.settings, self.claims)
            projection = await catalog(ctx, self.company, self.module)
            if not any(
                m.revision == self.revision and self.page in m.pages and m.package_sha256 == self.digest
                for m in projection.modules
            ):
                self.closed = True
                fail(403, "frame_revision_changed")
            row = (
                await db.execute(
                    select(ModulePackage, ModuleSDKContract)
                    .join(ModuleSDKContract, ModuleSDKContract.package_id == ModulePackage.id)
                    .where(ModulePackage.package_sha256 == self.digest)
                )
            ).one()
            self.live()
            return Manifest.model_validate(row[0].manifest), row[1].document["schemas"]


class Frames:
    def __init__(self) -> None:
        self.items: dict[str, Frame] = {}
        self.rates: dict[tuple[UUID, UUID, str], list[float]] = {}

    def open(self, frame: Frame) -> None:
        frame.live()
        self.items = {k: f for k, f in self.items.items() if not f.closed and f.expires > time.time()}
        if len(self.items) >= 256 or sum(f.actor == frame.actor for f in self.items.values()) >= 8:
            fail(429, "frame_limit")
        self.items[frame.key] = frame

    def acquire(self, key: str, company: UUID, claims: dict[str, Any]) -> Frame:
        frame = self.items.get(key)
        if not frame:
            fail(403, "frame_unknown")
        frame.match(company, claims)
        now = time.monotonic()
        self.rates = {k: v for k, v in self.rates.items() if v[-1] > now - 60}
        scope = (frame.actor, company, frame.module)
        recent = [t for t in self.rates.get(scope, []) if t > now - 60]
        if (
            frame.busy
            or len(recent) >= 60
            or len(self.rates) >= 1024
            or sum(f.busy and f.actor == frame.actor for f in self.items.values()) >= 3
        ):
            fail(429, "frame_busy")
        self.rates[scope] = [*recent, now]
        frame.busy = True
        return frame


def check_scope(value: Any, company: UUID | None) -> None:
    if isinstance(value, list):
        for item in value:
            check_scope(item, company)
    if isinstance(value, dict):
        for key, child in value.items():
            if key in FORBIDDEN_KEYS or (company is None and key in CONTEXT_KEYS):
                raise ValueError("reserved_context")
            if key == "company_id" and child != str(company):
                raise ValueError("wrong_company")
            check_scope(child, company)


def checked(body: dict[str, Any], schema: dict[str, Any], *, response_company: UUID | None = None) -> None:
    try:
        json_bytes(body)
        check_scope(body, response_company)
        validate(body, schema)
    except (TypeError, KeyError, ValueError, OverflowError, RecursionError):
        fail(422, "frame_schema_mismatch")
