"""PostgreSQL runtime adapter. Fixed private UNIX socket and installation-bound credentials."""

import contextlib
import json
import os
import stat
import threading
from collections.abc import AsyncIterator
from pathlib import Path
from typing import TYPE_CHECKING, Any
from uuid import UUID

from .storage import StorageError, StorageSchema

if TYPE_CHECKING:
    from psycopg import AsyncConnection

    from .application import ModuleContext

SOCKET = "/run/xarionix-postgresql"
CREDENTIAL = Path("/run/xarionix-db/connection.json")


def identity(installation: UUID, epoch: UUID) -> tuple[str, str, str]:
    stem = "xr_" + installation.hex + "_" + epoch.hex[:16]
    return stem, stem + "_app", stem + "_ddl"


class PostgresStorage:
    """Bounded asynchronous connections. Runtime DML credentials cannot execute migrations."""

    def __init__(self, configuration: dict[str, Any], *, maximum_connections: int = 4):
        if set(configuration) != {
            "schema_version",
            "installation_id",
            "epoch_id",
            "generation",
            "database",
            "user",
            "password",
        }:
            raise StorageError("postgres_configuration_invalid")
        self.installation = UUID(configuration["installation_id"])
        self.epoch = UUID(configuration["epoch_id"])
        database, user, _ = identity(self.installation, self.epoch)
        if (
            type(configuration["schema_version"]) is not int
            or configuration["schema_version"] != 1
            or type(configuration["generation"]) is not int
            or configuration["generation"] < 1
            or configuration["database"] != database
            or configuration["user"] != user
            or not isinstance(configuration["password"], str)
            or not 32 <= len(configuration["password"]) <= 128
            or type(maximum_connections) is not int
            or not 1 <= maximum_connections <= 8
        ):
            raise StorageError("postgres_binding_invalid")
        self.generation = configuration["generation"]
        self._configuration = configuration
        self._slots = threading.BoundedSemaphore(maximum_connections)
        self._closed = False

    @classmethod
    def from_runtime(cls) -> "PostgresStorage":
        # Fixed path, regular file, current UID, one link and mode 0600.
        fd = os.open(CREDENTIAL, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_nlink != 1
        ):
            os.close(fd)
            raise StorageError("postgres_credential_denied")
        with os.fdopen(fd, "rb") as stream:
            raw = stream.read(4097)
        if len(raw) > 4096:
            raise StorageError("postgres_credential_limit")
        return cls(json.loads(raw))

    @contextlib.asynccontextmanager
    async def transaction(self, ctx: "ModuleContext") -> AsyncIterator["AsyncConnection[Any]"]:
        import psycopg

        if (
            self._closed
            or ctx.installation_id != self.installation
            or ctx.installation_generation != self.generation
        ):
            raise StorageError("postgres_context_binding_denied")
        if not self._slots.acquire(blocking=False):
            raise StorageError("postgres_pool_exhausted")
        try:
            async with await psycopg.AsyncConnection.connect(
                host=SOCKET,
                dbname=self._configuration["database"],
                user=self._configuration["user"],
                password=self._configuration["password"],
                connect_timeout=3,
                options="-c statement_timeout=5000 -c lock_timeout=2000 -c idle_in_transaction_session_timeout=10000",
            ) as connection:
                async with connection.transaction():
                    await connection.execute(
                        "SELECT set_config('xarionix.company_id', %s, true)", (str(ctx.company_id),)
                    )
                    yield connection
        except (psycopg.Error, OSError, TimeoutError):
            raise StorageError("postgres_transaction_failed") from None
        finally:
            self._slots.release()

    def close(self) -> None:
        self._closed = True

    def schema_version(self) -> int:
        import psycopg

        if self._closed:
            raise StorageError("postgres_closed")
        try:
            with psycopg.connect(
                host=SOCKET,
                dbname=self._configuration["database"],
                user=self._configuration["user"],
                password=self._configuration["password"],
                connect_timeout=3,
                options="-c statement_timeout=3000",
            ) as connection:
                row = connection.execute("SELECT coalesce(max(version),0) FROM xarionix_schema").fetchone()
                if row is None:
                    raise StorageError("postgres_schema_missing")
                return int(row[0])
        except psycopg.Error:
            raise StorageError("postgres_unavailable") from None


async def migrate(
    connection: "AsyncConnection[Any]",
    schema: StorageSchema,
    installation: UUID,
    *,
    expected_version: int,
    allow_migration: bool,
) -> int:
    """Only a transient deployment helper receives a migration role and signed statements."""
    import psycopg

    if schema.engine != "postgresql":
        raise StorageError("postgres_schema_required")
    declaration = schema.document()
    try:
        async with connection.transaction():
            await connection.execute(
                "SELECT pg_advisory_xact_lock(%s)",
                (int.from_bytes(installation.bytes[:8], "big", signed=True),),
            )
            await connection.execute(
                "CREATE TABLE IF NOT EXISTS xarionix_schema (version integer PRIMARY KEY, sha256 text NOT NULL)"
            )
            rows = await (
                await connection.execute("SELECT version,sha256 FROM xarionix_schema ORDER BY version")
            ).fetchall()
            if [r[0] for r in rows] != list(range(1, len(rows) + 1)) or any(
                row[1] != declaration["migrations"][row[0] - 1]["sha256"]
                for row in rows
                if row[0] <= schema.version
            ):
                raise StorageError("postgres_migration_history_mismatch")
            current = len(rows)
            if current != expected_version:
                raise StorageError("postgres_schema_revision_conflict")
            if (
                current
                and not schema.compatible_minimum <= current <= schema.compatible_maximum
                and current >= schema.version
            ):
                raise StorageError("postgres_schema_incompatible")
            if current and current < schema.version and not allow_migration:
                raise StorageError("postgres_migration_approval_required")
            for step in schema.migrations[current:]:
                for statement in step.statements:
                    await connection.execute(statement)
                await connection.execute(
                    "INSERT INTO xarionix_schema VALUES (%s,%s)",
                    (step.version, declaration["migrations"][step.version - 1]["sha256"]),
                )
            return max(current, schema.version)
    except psycopg.Error:
        raise StorageError("postgres_migration_failed") from None
