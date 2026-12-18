"""Bounded ephemeral authority; CAS metadata and short-lived bodies, never a durable queue.

Callbacks are pure local transitions. They are never serialized and must not perform I/O.
Only fixed scripts execute in Valkey. A failed/ambiguous commit is never retried.
"""

import asyncio
import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, TypeVar
from uuid import uuid4

from redis.asyncio import Redis
from redis.asyncio.retry import Retry
from redis.backoff import NoBackoff
from redis.exceptions import RedisError

from app.core.access import fail

T = TypeVar("T")
MAX_METADATA = 2 * 1024 * 1024
MAX_BLOB = 2 * 1024 * 1024

# The version is random, not an integer that can repeat after backend state loss.
SNAPSHOT = """
local t = redis.call('TIME')
return {redis.call('GET', KEYS[1]) or '', t[1], t[2]}
"""
COMMIT = """
if (redis.call('GET', KEYS[1]) or '') ~= ARGV[1] then return 0 end
local t = redis.call('TIME')
local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
if now >= tonumber(ARGV[3]) then return 0 end
-- All keys and argument sizes are validated by the trusted Core, not HTTP callers.
-- SETs are executed before DELs; no request is observable until this script ends.
for i=4,#ARGV,2 do
  if ARGV[i+1] ~= '0' then redis.call('SET', KEYS[(i-4)/2+2], ARGV[i], 'PXAT', ARGV[i+1]) end
end
-- One SET commits both version and metadata; even OOM cannot split these two.
redis.call('SET', KEYS[1], ARGV[2], 'EX', 360)
for i=4,#ARGV,2 do
  if ARGV[i+1] == '0' then redis.call('DEL', KEYS[(i-4)/2+2]) end
end
return 1
"""


@dataclass
class Transaction:
    state: dict[str, Any]
    now: float
    blobs: dict[str, tuple[bytes, int]] = field(default_factory=dict)
    valid_until: float = float("inf")

    def guard(self, expires: float) -> None:
        self.valid_until = min(self.valid_until, expires)

    def table(self, name: str) -> dict[str, Any]:
        value: dict[str, Any] = self.state.setdefault(name, {})
        return value

    def put(self, key: str, value: Any, expires: float) -> None:
        raw = json.dumps(value, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()
        if len(raw) > MAX_BLOB or expires <= self.now:
            fail(503, "coordination_capacity")
        self.guard(expires)
        self.blobs[key] = (raw, int(expires * 1000))

    def delete(self, key: str) -> None:
        self.blobs[key] = (b"", 0)

    def sweep(self) -> None:
        for name in ("sessions", "requests", "frames", "rates"):
            table = self.table(name)
            for key, row in list(table.items()):
                if row["until"] <= self.now:
                    del table[key]


class Coordinator:
    """One stack namespace, bounded connections/timeouts, no reconnect write retry."""

    def __init__(self, client: Redis, namespace: str):
        if not re.fullmatch(r"[a-z0-9-]{8,64}", namespace):
            raise ValueError("Invalid coordination namespace")
        self.client = client
        self.prefix = f"xarionix:{namespace}:v1:"

    @classmethod
    def connect(cls, host: str, port: int, username: str, password: str, namespace: str) -> "Coordinator":
        return cls(
            Redis(
                host=host,
                port=port,
                username=username,
                password=password,
                protocol=2,
                decode_responses=False,
                max_connections=16,
                socket_connect_timeout=0.5,
                socket_timeout=0.75,
                retry=Retry(NoBackoff(), 0),
                health_check_interval=0,
            ),
            namespace,
        )

    def key(self, suffix: str) -> str:
        if not re.fullmatch(r"[a-z]+:[a-f0-9-]{1,80}", suffix):
            raise ValueError("Invalid internal coordination key")
        return self.prefix + suffix

    async def transact(self, transition: Callable[[Transaction], T]) -> T:
        try:
            async with asyncio.timeout(1.5):
                # Retry only a known CAS conflict, never an ambiguous network write.
                for _ in range(24):
                    raw = await self.client.eval(SNAPSHOT, 1, self.prefix + "state")
                    if len(raw[0]) > MAX_METADATA:
                        fail(503, "coordination_capacity")
                    state = json.loads(raw[0])["state"] if raw[0] else {}
                    tx = Transaction(state, float(raw[1]) + float(raw[2]) / 1_000_000)
                    tx.sweep()
                    result = transition(tx)
                    if not tx.blobs and raw[0] and tx.state == json.loads(raw[0])["state"]:
                        return result
                    encoded = json.dumps(
                        {"revision": uuid4().hex, "state": tx.state},
                        separators=(",", ":"),
                        allow_nan=False,
                    ).encode()
                    if len(encoded) > MAX_METADATA or len(tx.blobs) > 256:
                        fail(503, "coordination_capacity")
                    keys = [self.prefix + "state"]
                    args: list[Any] = [raw[0], encoded, int(min(tx.valid_until, tx.now + 1.5) * 1000)]
                    for suffix, (value, ttl) in tx.blobs.items():
                        keys.append(self.key(suffix))
                        args.extend([value, ttl])
                    committed = await self.client.eval(COMMIT, len(keys), *keys, *args)
                    if committed:
                        return result
                    await asyncio.sleep(0)
        except (RedisError, TimeoutError, ValueError, TypeError):
            fail(503, "coordination_unavailable")
        fail(503, "coordination_contention")

    async def read(self, key: str) -> Any:
        try:
            async with asyncio.timeout(1):
                raw = await self.client.get(self.key(key))
                if raw is None:
                    return None
                if len(raw) > MAX_BLOB:
                    fail(503, "coordination_capacity")
                return json.loads(raw)
        except (RedisError, TimeoutError, ValueError, TypeError):
            fail(503, "coordination_unavailable")

    async def ready(self) -> bool:
        try:
            async with asyncio.timeout(1):
                return bool(await self.client.ping())
        except (RedisError, TimeoutError):
            return False

    async def close(self) -> None:
        await self.client.aclose()
