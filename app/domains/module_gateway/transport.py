"""Cross-process relay with bounded transient state and at-most-one accepted claim.

Transport ambiguity after claim is not a business rollback and never triggers replay.
"""

import asyncio
import json
import logging
import time
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

from fastapi import HTTPException
from pydantic import Field

from app.core.access import fail
from app.core.config import Settings
from app.core.coordination import Coordinator, Transaction
from app.domains.module_gateway.authorization import Verdict, authorize
from app.domains.module_gateway.contracts import Dispatch, ExecutionContext, Operation, Result, json_bytes
from app.domains.module_ui.frame_authority import FrameAuthority, FrameReference
from app.domains.module_ui.frame_authority import row as frame_row
from app.domains.module_ui.frames import checked
from app.domains.packages.schema import Digest, Strict

logger = logging.getLogger("xarionix.gateway")

ACTIVE = {"queued", "offered", "claiming", "claimed", "completing"}
STARTED = {"claimed", "completing", "completed"}


class IdentityClaims(Strict):
    iss: str = Field(min_length=1, max_length=512)
    sub: str = Field(min_length=1, max_length=255)
    exp: float


class Authorization(Strict):
    host_id: UUID
    installation_id: UUID
    installation_generation: int
    deployment_generation: int
    package_sha256: Digest
    contract_sha256: Digest
    image_digest: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    actor_id: UUID
    company_id: UUID
    module_id: str
    operation: Operation
    claims: IdentityClaims
    ui_revision: Digest | None = None
    frame: FrameReference | None = None

    @classmethod
    def restore(cls, document: dict[str, Any]) -> "Authorization":
        return cls.model_validate_json(json.dumps(document, allow_nan=False))

    @classmethod
    def snapshot(cls, verdict: Verdict, frame: FrameReference | None = None) -> "Authorization":
        return cls(
            **{
                name: getattr(verdict, name)
                for name in cls.model_fields
                if name not in {"ui_revision", "frame"}
            },
            ui_revision=verdict.ui.revision if verdict.ui else None,
            frame=frame,
        )


def session(tx: Transaction, host: str, identifier: str, revision: int) -> dict[str, Any]:
    value: dict[str, Any] | None = tx.table("sessions").get(host)
    if not value or value["id"] != identifier or value["revision"] != revision or value["until"] <= tx.now:
        fail(409, "gateway_session_expired")
    tx.guard(value["until"])
    return value


def terminal(tx: Transaction, identifier: str, value: dict[str, Any], status: int, code: str) -> None:
    started = value["state"] in STARTED or value.get("started", False)
    value.update(state="unknown" if started else "failed", started=started, until=tx.now + 60)
    tx.delete("request:" + identifier)
    tx.put(
        "result:" + identifier,
        {"status": status, "code": code, "outcome": "unknown" if started else "not_started"},
        tx.now + 20,
    )


def sweep_requests(tx: Transaction) -> None:
    for identifier, value in tx.table("requests").items():
        if value["state"] in ACTIVE and value["deadline"] <= tx.now:
            terminal(
                tx,
                identifier,
                value,
                504,
                "gateway_timeout_outcome_unknown"
                if value["state"] in STARTED
                else "gateway_timeout_not_started",
            )


def current_frame(tx: Transaction, value: dict[str, Any]) -> None:
    reference = value["authorization"].get("frame")
    if reference:
        frame_row(tx, reference["key"], reference["lease"])


class Relay:
    def __init__(self, config: Settings, sessions: Any, store: Coordinator, frames: FrameAuthority):
        self.config, self.database, self.store, self.frames = config, sessions, store, frames
        self.stopping = False
        self.owned: set[str] = set()

    async def open(self, host: UUID, revision: int, expires: float, *, renew: UUID | None = None) -> UUID:
        identifier = uuid4()

        def transition(tx: Transaction) -> UUID:
            sweep_requests(tx)
            sessions = tx.table("sessions")
            if str(host) not in sessions and len(sessions) >= 128:
                fail(503, "gateway_session_capacity")
            if expires <= tx.now:
                fail(409, "gateway_session_expired")
            until = min(expires, tx.now + 300)
            if renew is not None:
                current = session(tx, str(host), str(renew), revision)
                current["until"] = max(current["until"], until)
                return renew
            for key, value in tx.table("requests").items():
                if value["host"] == str(host) and value["state"] in ACTIVE:
                    terminal(tx, key, value, 503, "gateway_session_lost")
            sessions[str(host)] = {
                "id": str(identifier),
                "revision": revision,
                "until": until,
                "seen": tx.now,
                "sequence": 0,
                "poll_until": 0,
            }
            return identifier

        return await self.store.transact(transition)

    async def revalidate(self, descriptor: Authorization) -> tuple[Verdict, dict[str, Any] | None]:
        started = time.monotonic()
        kwargs = {"expected_ui_revision": descriptor.ui_revision} if descriptor.ui_revision else {}
        current = await authorize(
            self.database,
            self.config,
            descriptor.claims.model_dump(),
            descriptor.company_id,
            descriptor.module_id,
            descriptor.operation.id,
            **kwargs,
        )
        if Authorization.snapshot(current, descriptor.frame) != descriptor:
            fail(409, "gateway_authorization_changed")
        schemas = None
        if descriptor.frame:
            details = await self.frames.current(
                SimpleNamespace(sessions=self.database, settings=self.config),
                descriptor.frame.key,
                descriptor.frame.lease,
            )
            if details is not None:
                schemas = details[3]
        logger.info(
            "gateway",
            extra={
                "event": "gateway_reauthorized",
                "duration_ms": round((time.monotonic() - started) * 1000),
            },
        )
        return current, schemas

    async def invoke(
        self,
        verdict: Verdict,
        body: dict[str, Any],
        *,
        request_id: UUID | None = None,
        frame: FrameReference | None = None,
    ) -> dict[str, Any]:
        if self.stopping:
            fail(503, "gateway_shutdown")
        if verdict.ui:
            verdict.ui.check_request(body)
        try:
            json_bytes(
                body,
                limit=min(self.config.gateway_request_bytes, verdict.operation.request.max_bytes),
                depth=self.config.gateway_json_depth,
            )
        except ValueError:
            fail(413, "gateway_request_limit")
        descriptor = Authorization.snapshot(verdict, frame)
        identifier = str(request_id or uuid4())
        wait_until = time.monotonic() + self.config.gateway_deadline_seconds
        deadline = datetime.now(UTC) + timedelta(seconds=self.config.gateway_deadline_seconds)
        dispatch = Dispatch(
            context=ExecutionContext(
                request_id=UUID(identifier),
                company_id=verdict.company_id,
                actor_id=verdict.actor_id,
                operation_id=verdict.operation.id,
                permission=verdict.operation.permission,
                installation_id=verdict.installation_id,
                installation_generation=verdict.installation_generation,
                deployment_generation=verdict.deployment_generation,
                deadline=deadline,
            ),
            package_sha256=verdict.package_sha256,
            contract_sha256=verdict.contract_sha256,
            image_digest=verdict.image_digest,
            body=body,
            response_max_bytes=min(self.config.gateway_response_bytes, verdict.operation.response.max_bytes),
            json_depth=self.config.gateway_json_depth,
        )

        def admission(tx: Transaction) -> None:
            sweep_requests(tx)
            host = tx.table("sessions").get(str(verdict.host_id))
            if not host or host["until"] <= tx.now or tx.now - host["seen"] > 8:
                fail(503, "gateway_agent_disconnected")
            tx.guard(host["until"])
            requests = tx.table("requests")
            active = [r for r in requests.values() if r["state"] in ACTIVE]
            if identifier in requests:
                fail(409, "gateway_duplicate_request")
            if (
                len(requests) >= 1024
                or len(active) >= self.config.gateway_pending
                or sum(r["host"] == str(verdict.host_id) for r in active) >= self.config.gateway_per_host
                or sum(r["installation"] == str(verdict.installation_id) for r in active)
                >= self.config.gateway_per_installation
                or sum(r["actor"] == str(verdict.actor_id) for r in active) >= self.config.gateway_per_user
            ):
                fail(429, "gateway_capacity_exceeded")
            value = {
                "state": "queued",
                "until": deadline.timestamp() + 60,
                "deadline": deadline.timestamp(),
                "enqueued_at": tx.now,
                "host": str(verdict.host_id),
                "installation": str(verdict.installation_id),
                "actor": str(verdict.actor_id),
                "session": host["id"],
                "revision": host["revision"],
                "authorization": descriptor.model_dump(mode="json"),
            }
            current_frame(tx, value)
            requests[identifier] = value
            tx.put("request:" + identifier, dispatch.model_dump(mode="json"), deadline.timestamp())

        start = time.monotonic()
        await self.store.transact(admission)
        logger.info(
            "gateway",
            extra={
                "event": "gateway_enqueued",
                "request_id": identifier,
                "duration_ms": round((time.monotonic() - start) * 1000),
            },
        )
        self.owned.add(identifier)
        delivered = False
        try:
            async with asyncio.timeout(max(0, wait_until - time.monotonic())):
                while True:
                    result = await self.store.read("result:" + identifier)
                    if result is not None:
                        if "code" in result:

                            def verify_terminal(tx: Transaction) -> bool:
                                value = tx.table("requests").get(identifier)
                                return value is not None and value["state"] in {"failed", "unknown"}

                            if not await self.store.transact(verify_terminal):
                                await asyncio.sleep(0.05)
                                continue
                            raise HTTPException(
                                result["status"],
                                detail={"code": result["code"], "outcome": result["outcome"]},
                            )

                        def take(tx: Transaction) -> None:
                            value = tx.table("requests").get(identifier)
                            if not value or value["state"] != "completed" or value["deadline"] <= tx.now:
                                fail(409, "gateway_result_expired")
                            session(tx, value["host"], value["session"], value["revision"])
                            current_frame(tx, value)
                            value["state"] = "delivered"
                            tx.delete("result:" + identifier)

                        try:
                            await self.revalidate(descriptor)
                            await self.store.transact(take)
                        except HTTPException as error:
                            # An accepted claim already produced a result. Denying
                            # this response says nothing about a commit in the module.
                            detail = (
                                error.detail
                                if isinstance(error.detail, dict)
                                else {"code": "gateway_result_denied"}
                            )
                            raise HTTPException(
                                error.status_code, detail=detail | {"outcome": "unknown"}
                            ) from None
                        delivered = True
                        return {"request_id": identifier, "body": result["body"]}
                    await asyncio.sleep(0.05)
        except TimeoutError:
            try:
                outcome = await self.cancel(identifier, "gateway_timeout")
            except HTTPException:
                outcome = True
            raise HTTPException(
                504,
                detail={
                    "code": "gateway_timeout_outcome_unknown" if outcome else "gateway_timeout_not_started",
                    "outcome": "unknown" if outcome else "not_started",
                },
            ) from None
        except HTTPException as error:
            if isinstance(error.detail, dict) and error.detail.get("code", "").startswith("coordination_"):
                # The last claim may have committed; no local assertion can prove it did not.
                raise HTTPException(
                    503, detail={"code": "gateway_coordination_lost", "outcome": "unknown"}
                ) from None
            raise
        finally:
            self.owned.discard(identifier)
            if not delivered:
                try:
                    await self.cancel(identifier, "gateway_cancelled")
                except HTTPException:
                    pass  # TTL bounds state if coordination is unavailable; never fail open.

    async def cancel(self, identifier: str, reason: str, *, notify: bool = False) -> bool:
        def transition(tx: Transaction) -> bool:
            value = tx.table("requests").get(identifier)
            if not value:
                return True  # State lost, cannot prove a previously accepted claim did not execute.
            started = value["state"] in STARTED or value.get("started", False)
            if value["state"] in ACTIVE:
                terminal(tx, identifier, value, 503, reason)
            tx.delete("request:" + identifier)
            if not notify:
                tx.delete("result:" + identifier)
            return started

        return await self.store.transact(transition)

    async def poll(
        self, host: UUID, identifier: UUID, revision: int, sequence: int, capacity: int = 4
    ) -> list[Dispatch]:
        lease = uuid4().hex

        def begin(tx: Transaction) -> None:
            s = session(tx, str(host), str(identifier), revision)
            if s["poll_until"] > tx.now or sequence <= s["sequence"]:
                fail(409, "gateway_replay_rejected")
            s.update(sequence=sequence, poll_until=tx.now + 3, poll_lease=lease, seen=tx.now)

        await self.store.transact(begin)
        until = time.monotonic() + 2
        try:
            while True:

                def offer(tx: Transaction) -> list[str]:
                    sweep_requests(tx)
                    s = session(tx, str(host), str(identifier), revision)
                    if s.get("poll_lease") != lease or s["poll_until"] <= tx.now:
                        fail(409, "gateway_poll_expired")
                    keys: list[str] = []
                    for key, value in tx.table("requests").items():
                        if len(keys) >= capacity:
                            break
                        if (
                            value["host"] == str(host)
                            and value["session"] == str(identifier)
                            and value["state"] == "queued"
                        ):
                            value["state"] = "offered"
                            keys.append(key)
                    return keys

                keys = await self.store.transact(offer)
                if keys:
                    values = [await self.store.read("request:" + key) for key in keys]
                    return [Dispatch.model_validate(v) for v in values if v is not None]
                if time.monotonic() >= until:
                    return []
                await asyncio.sleep(0.05)
        finally:

            def finish(tx: Transaction) -> None:
                s = tx.table("sessions").get(str(host))
                if s and s["id"] == str(identifier) and s.get("poll_lease") == lease:
                    s["poll_until"], s["seen"] = 0, tx.now

            try:
                await self.store.transact(finish)
            except HTTPException:
                pass

    def correlation(
        self, tx: Transaction, host: UUID, identifier: UUID, request_id: UUID, revision: int
    ) -> dict[str, Any]:
        session(tx, str(host), str(identifier), revision)
        value: dict[str, Any] | None = tx.table("requests").get(str(request_id))
        if (
            not value
            or value["host"] != str(host)
            or value["session"] != str(identifier)
            or value["revision"] != revision
            or value["deadline"] <= tx.now
        ):
            fail(409, "gateway_correlation_rejected")
        tx.guard(value["deadline"])
        return value

    async def claim(self, host: UUID, identifier: UUID, request_id: UUID, revision: int) -> None:
        fence = uuid4().hex

        def reserve(tx: Transaction) -> Authorization:
            value = self.correlation(tx, host, identifier, request_id, revision)
            if value["state"] != "offered":
                fail(409, "gateway_duplicate_dispatch")
            current_frame(tx, value)
            value.update(state="claiming", fence=fence)
            return Authorization.restore(value["authorization"])

        try:
            descriptor = await self.store.transact(reserve)
        except HTTPException as error:
            if isinstance(error.detail, dict) and error.detail.get("code", "").startswith("frame_"):
                await self.reject(request_id, error)
            raise
        try:
            await self.revalidate(descriptor)

            def commit(tx: Transaction) -> int:
                value = self.correlation(tx, host, identifier, request_id, revision)
                if value["state"] != "claiming" or value.get("fence") != fence:
                    fail(409, "gateway_duplicate_dispatch")
                current_frame(tx, value)
                value.update(state="claimed", started=True)
                return round((tx.now - float(value["enqueued_at"])) * 1000)

            age = await self.store.transact(commit)
            logger.info(
                "gateway",
                extra={"event": "gateway_claimed", "request_id": str(request_id), "duration_ms": age},
            )
        except HTTPException as error:
            await self.reject(request_id, error)
            raise

    async def reject(self, request_id: UUID, error: HTTPException) -> None:
        def transition(tx: Transaction) -> None:
            value = tx.table("requests").get(str(request_id))
            if value and value["state"] in ACTIVE:
                code = (
                    error.detail.get("code", "gateway_request_denied")
                    if isinstance(error.detail, dict)
                    else "gateway_request_denied"
                )
                terminal(tx, str(request_id), value, error.status_code, code)

        await self.store.transact(transition)

    async def complete(self, host: UUID, result: Result, revision: int) -> None:
        fence = uuid4().hex

        def reserve(tx: Transaction) -> Authorization:
            value = self.correlation(tx, host, result.session_id, result.request_id, revision)
            desc = Authorization.restore(value["authorization"])
            if value["state"] != "claimed" or (
                result.installation_id,
                result.installation_generation,
                result.deployment_generation,
            ) != (
                desc.installation_id,
                desc.installation_generation,
                desc.deployment_generation,
            ):
                fail(409, "gateway_response_binding_rejected")
            current_frame(tx, value)
            value.update(state="completing", fence=fence)
            return desc

        try:
            descriptor = await self.store.transact(reserve)
        except HTTPException as error:
            if isinstance(error.detail, dict) and error.detail.get("code", "").startswith("frame_"):
                await self.reject(result.request_id, error)
            raise
        try:
            current, schemas = await self.revalidate(descriptor)
            if result.error:
                # Module errors after claim do not prove that a transaction rolled back.
                raise HTTPException(502, detail={"code": result.error})
            dispatch_raw = await self.store.read("request:" + str(result.request_id))
            if dispatch_raw is None:
                fail(504, "gateway_timeout_outcome_unknown")
            dispatch = Dispatch.model_validate(dispatch_raw)
            try:
                json_bytes(result.body, limit=dispatch.response_max_bytes, depth=dispatch.json_depth)
                if current.ui:
                    current.ui.check_response(result.body, dispatch.body, descriptor.company_id)
            except ValueError:
                fail(502, "gateway_response_limit")
            if schemas is not None:
                if result.body is None:
                    fail(502, "module_ui_response_invalid")
                try:
                    checked(
                        result.body,
                        schemas[descriptor.operation.id]["response"],
                        response_company=descriptor.company_id,
                    )
                except HTTPException:
                    fail(502, "module_ui_response_invalid")

            def commit(tx: Transaction) -> None:
                value = self.correlation(tx, host, result.session_id, result.request_id, revision)
                if value["state"] != "completing" or value.get("fence") != fence:
                    fail(409, "gateway_duplicate_result")
                current_frame(tx, value)
                value.update(state="completed", until=tx.now + 60)
                tx.put("result:" + str(result.request_id), {"body": result.body}, value["deadline"])
                tx.delete("request:" + str(result.request_id))

            await self.store.transact(commit)
        except HTTPException as error:
            await self.reject(result.request_id, error)
            raise

    async def close(self) -> None:
        self.stopping = True
        for identifier in tuple(self.owned):
            try:
                await self.cancel(identifier, "gateway_shutdown", notify=True)
            except HTTPException:
                break
