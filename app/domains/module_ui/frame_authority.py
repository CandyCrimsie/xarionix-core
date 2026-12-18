"""Shared frame capabilities. Raw handles/proofs are returned once and never stored."""

import hashlib
import json
import secrets
from typing import Any
from uuid import UUID, uuid4

from pydantic import Field
from sqlalchemy import select
from xarionix_sdk.validation import json_bytes

from app.core.access import Context, fail
from app.core.coordination import Coordinator, Transaction
from app.domains.identity.model import Identity
from app.domains.module_sdk.model import ModuleSDKContract
from app.domains.module_ui.custom import CustomPage
from app.domains.module_ui.isolated import catalog
from app.domains.packages.model import ModulePackage
from app.domains.packages.schema import Digest, Manifest, Strict
from app.domains.users.model import User


def opaque_hash(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


class FrameReference(Strict):
    key: Digest
    lease: str = Field(pattern=r"^[0-9a-f]{32}$")


class FrameDescriptor(Strict):
    actor: UUID
    issuer: str = Field(min_length=1, max_length=512)
    subject: str = Field(min_length=1, max_length=255)
    sid: str | None = Field(default=None, max_length=512)
    company: UUID
    module: str = Field(min_length=1, max_length=63)
    page: str = Field(min_length=1, max_length=63)
    revision: Digest
    digest: Digest
    expires: float

    @classmethod
    def restore(cls, document: dict[str, Any]) -> "FrameDescriptor":
        return cls.model_validate_json(json.dumps(document, allow_nan=False))

    def claims(self) -> dict[str, Any]:
        value: dict[str, Any] = {"iss": self.issuer, "sub": self.subject, "exp": self.expires}
        if self.sid is not None:
            value["sid"] = self.sid
        return value

    def match(self, company: UUID, claims: dict[str, Any]) -> None:
        if company != self.company or (self.issuer, self.subject, self.sid) != (
            claims.get("iss"),
            claims.get("sub"),
            claims.get("sid"),
        ):
            fail(403, "frame_scope")


def row(tx: Transaction, key: str, lease: str | None = None) -> dict[str, Any]:
    value: dict[str, Any] | None = tx.table("frames").get(key)
    if not value or value["until"] <= tx.now:
        fail(403, "frame_expired")
    if lease is not None and (value.get("lease") != lease or value.get("busy_until", 0) <= tx.now):
        fail(403, "frame_lease_expired")
    tx.guard(value["until"])
    if lease is not None:
        tx.guard(value["busy_until"])
    return value


class FrameAuthority:
    def __init__(self, coordination: Coordinator):
        self.store = coordination

    async def open(self, descriptor: FrameDescriptor) -> tuple[str, str]:
        handle, grant = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        key, grant_key = opaque_hash(handle), opaque_hash(grant)

        def transition(tx: Transaction) -> None:
            frames = tx.table("frames")
            if descriptor.expires <= tx.now or descriptor.expires > tx.now + 301:
                fail(403, "frame_expired")
            if len(frames) >= 256 or sum(f["actor"] == str(descriptor.actor) for f in frames.values()) >= 8:
                fail(429, "frame_limit")
            frames[key] = {
                "until": descriptor.expires,
                "actor": str(descriptor.actor),
                "descriptor": descriptor.model_dump(mode="json"),
                "grant": grant_key,
                "used": [],
                "reads": 0,
                "busy_until": 0,
            }
            tx.put("grant:" + grant_key, key, descriptor.expires)

        await self.store.transact(transition)
        return handle, grant

    async def close(self, handle: str, company: UUID, claims: dict[str, Any]) -> None:
        key = opaque_hash(handle)

        def transition(tx: Transaction) -> None:
            value = tx.table("frames").get(key)
            if value:
                FrameDescriptor.restore(value["descriptor"]).match(company, claims)
                tx.delete("grant:" + value["grant"])
                del tx.table("frames")[key]

        await self.store.transact(transition)

    async def acquire(self, handle: str, company: UUID, claims: dict[str, Any]) -> FrameReference:
        reference = FrameReference(key=opaque_hash(handle), lease=uuid4().hex)

        def transition(tx: Transaction) -> FrameReference:
            value = row(tx, reference.key)
            descriptor = FrameDescriptor.restore(value["descriptor"])
            descriptor.match(company, claims)
            scope = opaque_hash(f"{descriptor.actor}:{company}:{descriptor.module}")
            rates = tx.table("rates")
            recent = [t for t in rates.get(scope, {}).get("times", []) if t > tx.now - 60]
            if (
                value["busy_until"] > tx.now
                or len(recent) >= 60
                or (scope not in rates and len(rates) >= 1024)
                or sum(
                    f["actor"] == str(descriptor.actor) and f["busy_until"] > tx.now
                    for f in tx.table("frames").values()
                )
                >= 3
            ):
                fail(429, "frame_busy")
            rates[scope] = {"times": [*recent, tx.now], "until": tx.now + 60}
            # SQL checks plus the <=15s business deadline; no indefinite busy slot after worker death.
            value["lease"], value["busy_until"] = reference.lease, min(tx.now + 25, descriptor.expires)
            return reference

        return await self.store.transact(transition)

    async def release(self, reference: FrameReference) -> None:
        def transition(tx: Transaction) -> None:
            value = tx.table("frames").get(reference.key)
            if value and value.get("lease") == reference.lease:
                value["busy_until"] = 0
                value.pop("lease", None)

        await self.store.transact(transition)

    async def check(self, key: str, lease: str | None = None) -> FrameDescriptor:
        return await self.store.transact(
            lambda tx: FrameDescriptor.restore(row(tx, key, lease)["descriptor"])
        )

    async def asset(self, grant: str) -> str:
        key = await self.store.read("grant:" + opaque_hash(grant))
        if not isinstance(key, str):
            fail(403, "frame_unknown")

        def transition(tx: Transaction) -> str:
            value = row(tx, key)
            if value["grant"] != opaque_hash(grant) or value["reads"] >= 384:
                fail(403, "frame_asset_limit")
            value["reads"] += 1
            return key

        return await self.store.transact(transition)

    async def ticket(
        self,
        reference: FrameReference,
        page: CustomPage,
        operation: str,
        request_id: str,
        body: dict[str, Any],
        prepare: bool,
        proof: str | None,
    ) -> str | None:
        op = next((o for o in page.operations if o.id == operation), None)
        if not op:
            fail(403, "frame_operation_denied")
        digest = hashlib.sha256(json_bytes([operation, request_id, body])).hexdigest()
        token = secrets.token_urlsafe(32)

        def transition(tx: Transaction) -> tuple[str | None, bool]:
            value = row(tx, reference.key, reference.lease)
            if request_id in value["used"] or len(value["used"]) >= 256:
                fail(403, "frame_request_denied")
            if prepare:
                if op.effect == "read" or proof:
                    fail(409, "frame_invalid_confirmation")
                value["confirmation"] = [opaque_hash(token), digest, min(tx.now + 30, value["until"])]
                return token, True
            if op.effect != "read":
                pending = value.pop("confirmation", None)
                if (
                    not pending
                    or pending[2] <= tx.now
                    or pending[1] != digest
                    or not proof
                    or pending[0] != opaque_hash(proof)
                ):
                    # Invalid attempts consume the proof atomically, even though the HTTP response denies.
                    return None, False
                tx.guard(pending[2])
            value["used"].append(request_id)
            return None, True

        result, accepted = await self.store.transact(transition)
        if not accepted:
            fail(403, "frame_confirmation_required")
        return result

    async def current(
        self, state: Any, key: str, lease: str | None = None
    ) -> tuple[FrameDescriptor, CustomPage, Manifest, dict[str, Any]]:
        descriptor = await self.check(key, lease)
        async with state.sessions() as db, db.begin():
            identity = await db.scalar(
                select(Identity).where(
                    Identity.issuer == descriptor.issuer,
                    Identity.subject == descriptor.subject,
                )
            )
            user = await db.get(User, descriptor.actor)
            if not identity or identity.user_id != descriptor.actor or not user or user.status != "active":
                fail(403, "frame_actor_invalid")
            ctx = Context(db, identity, user, state.settings, descriptor.claims())
            projection = await catalog(ctx, descriptor.company, descriptor.module)
            page = next(
                (
                    p
                    for m in projection.modules
                    for p in m.pages
                    if m.revision == descriptor.revision
                    and m.package_sha256 == descriptor.digest
                    and p.id == descriptor.page
                ),
                None,
            )
            if not page:
                fail(403, "frame_revision_changed")
            record = (
                await db.execute(
                    select(ModulePackage, ModuleSDKContract)
                    .join(ModuleSDKContract, ModuleSDKContract.package_id == ModulePackage.id)
                    .where(ModulePackage.package_sha256 == descriptor.digest)
                )
            ).one()
            manifest, schemas = Manifest.model_validate(record[0].manifest), record[1].document["schemas"]
        await self.check(key, lease)
        return descriptor, page, manifest, schemas
