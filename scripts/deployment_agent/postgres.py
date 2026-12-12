"""Per-installation PostgreSQL UNIX-socket boundary. No network or host bind mounts."""

import hashlib
import io
import json
import os
import secrets
import tarfile
import time
from pathlib import Path, PurePosixPath
from typing import Any
from uuid import UUID

from psycopg import sql
from xarionix_sdk.postgresql import identity
from xarionix_sdk.storage import StorageError, private_directory, private_file

from app.domains.deployments.contracts import BackupMetadata, Delivery, StorageReport
from scripts.deployment_agent.storage import StorageController

# This directory is inside the per-installation DB container, never on the host.
PG_TEMP = "/tmp"  # nosec B108
SOCKET = "/run/xarionix-postgresql"
CREDENTIAL = "/run/xarionix-db"
TRANSFER = "/run/xarionix-migration"


class PostgresController(StorageController):
    def _directory(self, job: Delivery, epoch: UUID) -> Path:
        if self.root is None or job.storage is None or job.storage.engine != "postgresql":
            raise StorageError("postgres_binding_required")
        private_directory(self.root)
        path = self.root
        for part in ("installations", str(job.installation_id), "postgres", str(epoch)):
            path /= part
            path.mkdir(mode=0o700, exist_ok=True)
            private_directory(path)
        return path

    def secrets(self, job: Delivery, epoch: UUID) -> dict[str, str]:
        path = self._directory(job, epoch) / "credentials.json"
        if not path.exists():
            existing = self.engine.call("GET", "/volumes/" + self.name(job, epoch, "database"))
            if existing is not None:
                raise StorageError("postgres_credentials_missing_for_existing_database")
            value = {
                "admin": secrets.token_hex(32),
                "app": secrets.token_hex(32),
                "ddl": secrets.token_hex(32),
            }
            fd = private_file(path, create=True)
            with os.fdopen(fd, "w") as stream:
                json.dump(value, stream)
                stream.flush()
                os.fsync(stream.fileno())
        with os.fdopen(private_file(path), "r") as stream:
            value = json.load(stream)
        if set(value) != {"admin", "app", "ddl"} or any(
            not isinstance(v, str) or len(v) != 64 for v in value.values()
        ):
            raise StorageError("postgres_credentials_invalid")
        return dict(value)

    def name(self, job: Delivery, epoch: UUID, kind: str) -> str:
        if (
            job.storage is None
            or epoch not in {job.storage.epoch_id, job.storage.next_epoch_id}
            or kind not in {"database", "socket", "credentials", "migration"}
        ):
            raise StorageError("postgres_binding_required")
        return f"xarionix-pg-{job.host_id.hex}-{job.installation_id.hex}-{epoch.hex}-{kind}"

    def labels(self, job: Delivery, epoch: UUID, kind: str) -> dict[str, str]:
        return {
            "io.xarionix.deployment.host": str(job.host_id),
            "io.xarionix.postgres.installation": str(job.installation_id),
            "io.xarionix.postgres.epoch": str(epoch),
            "io.xarionix.postgres.kind": kind,
            "io.xarionix.postgres.engine": job.engine_id,
        }

    def volume(
        self, job: Delivery, epoch: UUID, *, create: bool = False, kind: str = "database"
    ) -> dict[str, Any]:
        self.engine.identity(job)
        name = self.name(job, epoch, kind)
        value = self.engine.call("GET", "/volumes/" + name)
        if value is None and create:
            value = self.engine.call(
                "POST",
                "/volumes/create",
                json={"Name": name, "Driver": "local", "Labels": self.labels(job, epoch, kind)},
            )
        if (
            not isinstance(value, dict)
            or value.get("Name") != name
            or value.get("Labels") != self.labels(job, epoch, kind)
            or value.get("Driver") != "local"
            or value.get("Options") not in ({}, None)
            or value.get("Scope") != "local"
            or not isinstance(value.get("Mountpoint"), str)
            or not PurePosixPath(value["Mountpoint"]).is_absolute()
            or ".." in PurePosixPath(value["Mountpoint"]).parts
            or not value["Mountpoint"].endswith("/volumes/" + name + "/_data")
        ):
            raise StorageError("postgres_volume_ownership_denied")
        return value

    def mounts(self, job: Delivery, epoch: UUID, *, migration: bool = False) -> list[dict[str, Any]]:
        return [
            {
                "Type": "volume",
                "Source": self.name(job, epoch, kind),
                "Target": target,
                "ReadOnly": readonly,
                "VolumeOptions": {"NoCopy": True},
            }
            for kind, target, readonly in (
                ("socket", SOCKET, True),
                ("migration" if migration else "credentials", CREDENTIAL, True),
            )
        ]

    def validate_mounts(self, info: dict[str, Any], job: Delivery, epoch: UUID) -> None:
        expected = self.mounts(job, epoch)
        configured = info.get("HostConfig", {}).get("Mounts", [])
        if configured != expected:
            raise StorageError("postgres_runtime_mount_denied")
        actual = info.get("Mounts", [])
        if len(actual) != 2:
            raise StorageError("postgres_runtime_mount_denied")
        for configured in expected:
            volume = self.volume(
                job, epoch, kind="socket" if configured["Target"] == SOCKET else "credentials"
            )
            if not any(
                m.get("Type") == "volume"
                and m.get("Name") == configured["Source"]
                and m.get("Destination") == configured["Target"]
                and m.get("RW") is False
                and m.get("Source") == volume["Mountpoint"]
                and m.get("Driver") == "local"
                for m in actual
            ):
                raise StorageError("postgres_runtime_mount_denied")

    def _put(self, identifier: str, target: str, name: str, raw: bytes, uid: int = 70) -> None:
        archive = io.BytesIO()
        with tarfile.open(fileobj=archive, mode="w") as stream:
            if target == PG_TEMP:
                directory = tarfile.TarInfo("transfer")
                directory.type, directory.uid, directory.gid, directory.mode = tarfile.DIRTYPE, 70, 70, 0o700
                stream.addfile(directory)
            entry = tarfile.TarInfo("transfer/" + name if target == PG_TEMP else name)
            entry.uid, entry.gid, entry.mode, entry.size = uid, uid, 0o600, len(raw)
            stream.addfile(entry, io.BytesIO(raw))
        self.engine.call(
            "PUT",
            "/containers/" + identifier + "/archive",
            params={"path": TRANSFER if target == PG_TEMP else target},
            content=archive.getvalue(),
            headers={"Content-Type": "application/x-tar"},
        )

    def execute(self, identifier: str, argv: list[str], *, maximum: int = 65536) -> bytes:
        value = self.engine.call(
            "POST",
            "/containers/" + identifier + "/exec",
            json={
                "User": "70:70",
                "Cmd": argv,
                "AttachStdout": True,
                "AttachStderr": True,
                "Tty": False,
                "Privileged": False,
            },
        )
        raw = self.engine.call(
            "POST", "/exec/" + value["Id"] + "/start", json={"Detach": False, "Tty": False}, timeout=60
        )
        result = self.engine.call("GET", "/exec/" + value["Id"] + "/json")
        if result.get("ExitCode") != 0 or result.get("Running"):
            print(
                json.dumps(
                    {
                        "event": "postgres_command_error",
                        "tool": argv[0],
                        "exit": result.get("ExitCode"),
                        "reason": next(
                            (
                                code
                                for code, marker in (
                                    ("authentication_failed", b"password authentication failed"),
                                    ("permission_denied", b"permission denied"),
                                    ("starting_or_stopping", b"starting up"),
                                    ("starting_or_stopping", b"shutting down"),
                                    ("missing_path", b"no such file or directory"),
                                    ("connection_lost", b"closed the connection"),
                                    ("connection_refused", b"connection refused"),
                                    ("missing_database", b"does not exist"),
                                )
                                if marker in raw.lower()
                            ),
                            "command_failed",
                        ),
                    }
                ),
                flush=True,
            )
            raise StorageError("postgres_command_failed")
        output, offset = bytearray(), 0
        while offset < len(raw):
            header = raw[offset : offset + 8]
            if len(header) != 8 or header[0] not in {1, 2}:
                raise StorageError("postgres_response_invalid")
            size = int.from_bytes(header[4:], "big")
            offset += 8
            if offset + size > len(raw) or len(output) + size > maximum:
                raise StorageError("postgres_response_limit")
            if header[0] == 1:
                output.extend(raw[offset : offset + size])
            offset += size
        return bytes(output)

    def policy_image(self) -> tuple[str, dict[str, str]]:
        reference = self.engine.postgres_image
        if reference is None:
            raise StorageError("postgres_policy_image_required")
        image = self.engine.call("GET", "/images/" + reference + "/json")
        if not isinstance(image, dict):
            raise StorageError("postgres_policy_image_not_preloaded")
        image_id = image.get("Id")
        expected = reference.rpartition("@")[2]
        labels = image.get("Config", {}).get("Labels") or {}
        if (
            not isinstance(image_id, str)
            or ("@" not in reference and image_id != expected)
            or (
                "@" in reference
                and not any(item.rpartition("@")[2] == expected for item in image.get("RepoDigests", []))
            )
            or labels.get("io.xarionix.postgres.policy") != "unix-socket-v1"
            or image.get("Config", {}).get("User") != "70:70"
        ):
            raise StorageError("postgres_database_image_denied")
        return image_id, dict(labels)

    def database(self, job: Delivery, epoch: UUID, *, create: bool = False) -> str:
        image_id, image_labels = self.policy_image()
        owner_labels = self.labels(job, epoch, "database")
        passwords = self.secrets(job, epoch)
        name = self.name(job, epoch, "database")
        info = self.engine.call("GET", "/containers/" + name + "/json")
        if info is None and create:
            for kind in ("database", "socket", "credentials", "migration"):
                self.volume(job, epoch, create=True, kind=kind)
            self.engine.call(
                "POST",
                "/containers/create",
                params={"name": name},
                json={
                    "Image": image_id,
                    "User": "70:70",
                    "Env": [
                        "POSTGRES_USER=xarionix_provision",
                        "POSTGRES_PASSWORD=" + passwords["admin"],
                        "PGPASSWORD=" + passwords["admin"],
                        "POSTGRES_DB=postgres",
                        "POSTGRES_INITDB_ARGS=--auth-local=scram-sha-256 --auth-host=scram-sha-256",
                    ],
                    "Cmd": [
                        "postgres",
                        "-c",
                        "listen_addresses=",
                        "-c",
                        "unix_socket_directories=/var/run/postgresql",
                        "-c",
                        "max_connections=24",
                        "-c",
                        "shared_buffers=32MB",
                        "-c",
                        "log_statement=none",
                    ],
                    "Labels": owner_labels,
                    "HostConfig": {
                        "NetworkMode": "none",
                        "ReadonlyRootfs": True,
                        "CapDrop": ["ALL"],
                        "SecurityOpt": ["no-new-privileges"],
                        "Memory": 536870912,
                        "MemorySwap": 536870912,
                        "PidsLimit": 128,
                        "CpuQuota": 100000,
                        "CpuPeriod": 100000,
                        "CgroupnsMode": "private",
                        "IpcMode": "private",
                        "Tmpfs": {PG_TEMP: "rw,noexec,nosuid,nodev,size=67108864"},
                        "Mounts": [
                            {"Type": "volume", "Source": self.name(job, epoch, kind), "Target": target}
                            for kind, target in (
                                ("database", "/var/lib/postgresql"),
                                ("socket", "/var/run/postgresql"),
                                ("credentials", CREDENTIAL),
                                ("migration", "/run/xarionix-migration"),
                            )
                        ],
                        "RestartPolicy": {"Name": "unless-stopped"},
                        "LogConfig": {"Type": "local", "Config": {"max-size": "1m", "max-file": "2"}},
                    },
                },
            )
            info = self.engine.call("GET", "/containers/" + name + "/json")
        # Docker merges image labels into Config.Labels. Only the exact pinned
        # image labels and the agent's installation ownership labels are valid.
        if not info or info.get("Config", {}).get("Labels") != image_labels | owner_labels:
            raise StorageError("postgres_database_binding_denied")
        host = info.get("HostConfig", {})
        if (
            host.get("NetworkMode") != "none"
            or host.get("PortBindings")
            or host.get("Privileged")
            or not host.get("ReadonlyRootfs")
            or host.get("Memory") != 536870912
            or host.get("PidsLimit") != 128
            or set(host.get("CapDrop", [])) != {"ALL"}
            or host.get("CapAdd")
            or set(host.get("SecurityOpt", [])) != {"no-new-privileges"}
            or host.get("Binds")
            or host.get("CgroupnsMode") != "private"
            or host.get("MemorySwap") != 536870912
            or host.get("CpuQuota") != 100000
            or host.get("CpuPeriod") != 100000
            or info.get("Config", {}).get("User") != "70:70"
        ):
            raise StorageError("postgres_database_isolation_denied")
        if info.get("Image") != image_id or info.get("Config", {}).get("Image") != image_id:
            raise StorageError("postgres_database_image_denied")
        expected_targets = {
            "database": "/var/lib/postgresql",
            "socket": "/var/run/postgresql",
            "credentials": CREDENTIAL,
            "migration": TRANSFER,
        }
        actual = info.get("Mounts", [])
        if len(actual) != 4:
            raise StorageError("postgres_database_mount_denied")
        for kind, target in expected_targets.items():
            volume = self.volume(job, epoch, kind=kind)
            if not any(
                m.get("Name") == volume["Name"]
                and m.get("Source") == volume["Mountpoint"]
                and m.get("Destination") == target
                and m.get("Type") == "volume"
                and m.get("Driver") == "local"
                and m.get("RW") is True
                for m in actual
            ):
                raise StorageError("postgres_database_mount_denied")
        if not info.get("State", {}).get("Running"):
            self.engine.call("POST", "/containers/" + info["Id"] + "/start")
        return str(info["Id"])

    def provision(self, job: Delivery, epoch: UUID) -> str:
        self.stopped(job)
        identifier = self.database(job, epoch, create=True)
        deadline = time.monotonic() + 60
        while True:
            try:
                if self.execute(identifier, ["cat", "/proc/1/comm"]).strip() == b"postgres":
                    self.execute(identifier, ["pg_isready", "-U", "xarionix_provision"])
                    break
                if time.monotonic() >= deadline:
                    raise StorageError("postgres_readiness_failed")
                time.sleep(0.2)
            except StorageError:
                if time.monotonic() >= deadline:
                    raise StorageError("postgres_readiness_failed") from None
                time.sleep(0.2)
        database, app, ddl = identity(job.installation_id, epoch)
        measured = self.execute(
            identifier,
            [
                "cat",
                "/sys/fs/cgroup/memory.max",
                "/sys/fs/cgroup/memory.swap.max",
                "/sys/fs/cgroup/pids.max",
                "/sys/fs/cgroup/cpu.max",
            ],
        )
        if measured.decode().splitlines() != ["536870912", "0", "128", "100000 100000"]:
            self.engine.stop(identifier)
            raise StorageError("postgres_resource_isolation_unavailable")
        passwords = self.secrets(job, epoch)
        # All SQL identifiers and literals are composed by psycopg, never interpolated from a package.
        statements: list[sql.Composable] = [
            sql.SQL("REVOKE CONNECT ON DATABASE postgres FROM PUBLIC;"),
            sql.SQL("REVOKE CONNECT ON DATABASE template1 FROM PUBLIC;"),
        ]
        for user, password in ((app, passwords["app"]), (ddl, passwords["ddl"])):
            statements.append(
                sql.SQL(
                    "SELECT format('CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 8 PASSWORD %L', {}, {}) WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname={}) \\gexec"
                ).format(sql.Literal(user), sql.Literal(password), sql.Literal(user))
            )
        statements += [
            sql.SQL(
                "SELECT format('CREATE DATABASE %I OWNER %I', {}, {}) WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname={}) \\gexec"
            ).format(sql.Literal(database), sql.Literal(ddl), sql.Literal(database)),
            sql.SQL("REVOKE ALL ON DATABASE {} FROM PUBLIC; GRANT CONNECT ON DATABASE {} TO {};").format(
                sql.Identifier(database), sql.Identifier(database), sql.Identifier(app)
            ),
        ]
        source = "\n".join(statement.as_string() for statement in statements)
        source += "\n\\connect " + database + "\n"
        source += (
            sql.SQL(
                "REVOKE CREATE ON SCHEMA public FROM PUBLIC; GRANT USAGE ON SCHEMA public TO {}; ALTER DEFAULT PRIVILEGES FOR ROLE {} IN SCHEMA public GRANT SELECT,INSERT,UPDATE,DELETE ON TABLES TO {}; ALTER DEFAULT PRIVILEGES FOR ROLE {} IN SCHEMA public GRANT USAGE,SELECT ON SEQUENCES TO {};"
            )
            .format(
                sql.Identifier(app),
                sql.Identifier(ddl),
                sql.Identifier(app),
                sql.Identifier(ddl),
                sql.Identifier(app),
            )
            .as_string()
        )
        self._put(identifier, PG_TEMP, "provision.sql", source.encode())
        self.execute(
            identifier,
            [
                "psql",
                "-U",
                "xarionix_provision",
                "-d",
                "postgres",
                "-v",
                "ON_ERROR_STOP=1",
                "-f",
                TRANSFER + "/transfer/provision.sql",
            ],
        )
        self.execute(identifier, ["rm", "-f", TRANSFER + "/transfer/provision.sql"])
        value = {
            "schema_version": 1,
            "installation_id": str(job.installation_id),
            "epoch_id": str(epoch),
            "generation": job.installation_generation,
            "database": database,
            "user": app,
            "password": passwords["app"],
        }
        self._put(identifier, CREDENTIAL, "connection.json", json.dumps(value).encode(), 10001)
        value |= {"user": ddl, "password": passwords["ddl"]}
        self._put(identifier, "/run/xarionix-migration", "connection.json", json.dumps(value).encode(), 10001)
        return identifier

    def schema(self, job: Delivery, epoch: UUID) -> int:
        identifier = self.database(job, epoch)
        database, _, _ = identity(job.installation_id, epoch)
        raw = self.execute(
            identifier,
            [
                "psql",
                "-U",
                "xarionix_provision",
                "-d",
                database,
                "-Atc",
                "SELECT COALESCE(to_regclass('public.xarionix_schema')::text,'')",
            ],
        )
        if not raw.strip():
            return 0
        value = self.execute(
            identifier,
            [
                "psql",
                "-U",
                "xarionix_provision",
                "-d",
                database,
                "-Atc",
                "SELECT coalesce(max(version),0) FROM xarionix_schema",
            ],
        )
        return int(value.strip())

    def inspect(self, identifier: str, job: Delivery, epoch: UUID) -> StorageReport:
        return StorageReport(epoch_id=epoch, data_schema_version=self.schema(job, epoch))

    def initialize(self, identifier: str, job: Delivery) -> None:
        # The DB is initialized by provision, not by copying SQLite into the runtime.
        pass

    def migrate_runtime(self, identifier: str, job: Delivery, epoch: UUID) -> None:
        value = job.storage
        if value is None:
            raise StorageError("postgres_binding_required")
        version = self.schema(job, epoch)
        if version >= value.target_schema_version:
            if not value.compatible_minimum <= version <= value.compatible_maximum:
                raise StorageError("postgres_schema_incompatible")
            return
        if version != value.expected_schema_version:
            raise StorageError("postgres_schema_revision_conflict")
        if version:
            self.validate_migration_backup(job)
        self.stopped(job)
        runtime = self.engine.inspect(identifier)
        if runtime is None:
            raise StorageError("postgres_runtime_missing")
        host = dict(runtime["HostConfig"])
        # Use only the already validated runtime policy, replacing its fixed secret mount.
        allowed = {
            "NetworkMode",
            "ReadonlyRootfs",
            "Privileged",
            "CapDrop",
            "SecurityOpt",
            "CgroupnsMode",
            "IpcMode",
            "Memory",
            "MemorySwap",
            "PidsLimit",
            "CpuPeriod",
            "CpuQuota",
            "Tmpfs",
            "LogConfig",
        }
        host = {key: value for key, value in host.items() if key in allowed}
        host["Mounts"] = self.mounts(job, epoch, migration=True)
        helper = self.engine.call(
            "POST",
            "/containers/create",
            json={
                "Image": runtime["Image"],
                "User": "10001:10001",
                "WorkingDir": "/app",
                "Env": runtime["Config"]["Env"],
                "Labels": self.labels(job, epoch, "migration"),
                "Cmd": ["/usr/local/bin/python", "-I", "/app/migrate.py"],
                "HostConfig": host,
            },
        )["Id"]
        try:
            self.engine.call("POST", "/containers/" + helper + "/start")
            result = self.engine.call(
                "POST", "/containers/" + helper + "/wait", params={"condition": "not-running"}, timeout=60
            )
            if result.get("StatusCode") != 0 or self.schema(job, epoch) != value.target_schema_version:
                raise StorageError("postgres_migration_failed")
            self.protect_schema(job, epoch)
        finally:
            self.engine.stop(helper)
            self.engine.call("DELETE", "/containers/" + helper, params={"force": "false", "v": "false"})

    def protect_schema(self, job: Delivery, epoch: UUID) -> None:
        database, app, _ = identity(job.installation_id, epoch)
        statement = (
            sql.SQL(
                "REVOKE ALL ON TABLE public.xarionix_schema FROM {}; GRANT SELECT ON TABLE public.xarionix_schema TO {};"
            )
            .format(sql.Identifier(app), sql.Identifier(app))
            .as_string()
        )
        pg = self.database(job, epoch)
        self.execute(
            pg, ["psql", "-U", "xarionix_provision", "-d", database, "-v", "ON_ERROR_STOP=1", "-c", statement]
        )

    def backup_metadata(self, job: Delivery) -> BackupMetadata:
        if job.storage is None or job.storage.backup_id is None:
            raise StorageError("postgres_backup_required")
        root = self._cache(job)
        path = root / f"{job.storage.backup_id}.dump"
        with os.fdopen(private_file(path), "rb") as stream:
            size = os.fstat(stream.fileno()).st_size
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        with os.fdopen(private_file(root / f"{job.storage.backup_id}.json"), "r") as stream:
            value = json.load(stream)
        if (
            value.pop("installation_id", None) != str(job.installation_id)
            or value["sha256"] != digest
            or value["size"] != size
            or (job.storage.backup_sha256 and job.storage.backup_sha256 != digest)
        ):
            raise StorageError("postgres_backup_binding_or_integrity_denied")
        return BackupMetadata.model_validate(value)

    def backup(self, identifier: str, job: Delivery) -> StorageReport:
        self.stopped(job)
        if job.storage is None or job.storage.backup_id is None:
            raise StorageError("postgres_backup_required")
        version = self.schema(job, job.storage.epoch_id)
        root = self._cache(job)
        target = root / f"{job.storage.backup_id}.dump"
        if not target.exists():
            pg = self.database(job, job.storage.epoch_id)
            database, _, _ = identity(job.installation_id, job.storage.epoch_id)
            self.execute(
                pg,
                [
                    "pg_dump",
                    "-U",
                    "xarionix_provision",
                    "-d",
                    database,
                    "-Fc",
                    "-f",
                    TRANSFER + "/transfer/backup.dump",
                ],
            )
            raw = bytearray()
            with self.engine.client.stream(
                "GET", "/containers/" + pg + "/archive", params={"path": TRANSFER + "/transfer/backup.dump"}
            ) as response:
                if response.status_code != 200:
                    raise StorageError("postgres_backup_read_failed")
                for chunk in response.iter_bytes(65536):
                    raw.extend(chunk)
                    if len(raw) > 67108864 + 16384:
                        raise StorageError("postgres_backup_limit")
            with tarfile.open(fileobj=io.BytesIO(raw), mode="r") as archive:
                entries = archive.getmembers()
                if (
                    len(entries) != 1
                    or entries[0].name != "backup.dump"
                    or not entries[0].isfile()
                    or entries[0].size > 67108864
                ):
                    raise StorageError("postgres_backup_archive_denied")
                stream = archive.extractfile(entries[0])
                if stream is None:
                    raise StorageError("postgres_backup_empty")
                payload = stream.read(67108865)
            digest = hashlib.sha256(payload).hexdigest()
            metadata = BackupMetadata(
                id=job.storage.backup_id,
                epoch_id=job.storage.epoch_id,
                data_schema_version=version,
                sha256=digest,
                size=len(payload),
                package_version=job.storage.package_version,
            )
            with os.fdopen(private_file(target, create=True), "wb") as output:
                output.write(payload)
                output.flush()
                os.fsync(output.fileno())
            with os.fdopen(private_file(root / f"{job.storage.backup_id}.json", create=True), "w") as output:
                json.dump(
                    metadata.model_dump(mode="json") | {"installation_id": str(job.installation_id)}, output
                )
            self.execute(pg, ["rm", "-f", TRANSFER + "/transfer/backup.dump"])
        return StorageReport(
            epoch_id=job.storage.epoch_id, data_schema_version=version, backup=self.backup_metadata(job)
        )

    def restore(self, identifier: str, job: Delivery) -> StorageReport:
        self.stopped(job)
        value = job.storage
        if value is None or value.epoch_id == value.next_epoch_id:
            raise StorageError("postgres_restore_new_epoch_required")
        metadata = self.backup_metadata(job)
        pg = self.provision(job, value.next_epoch_id)
        database, _, ddl = identity(job.installation_id, value.next_epoch_id)
        with os.fdopen(private_file(self._cache(job) / f"{metadata.id}.dump"), "rb") as stream:
            self._put(pg, PG_TEMP, "restore.dump", stream.read(67108865))
        self.execute(
            pg,
            [
                "pg_restore",
                "-U",
                "xarionix_provision",
                "-d",
                database,
                "--role",
                ddl,
                "--no-owner",
                "--no-acl",
                "--single-transaction",
                "--exit-on-error",
                TRANSFER + "/transfer/restore.dump",
            ],
        )
        self.execute(pg, ["rm", "-f", TRANSFER + "/transfer/restore.dump"])
        if self.schema(job, value.next_epoch_id) != metadata.data_schema_version:
            raise StorageError("postgres_restore_schema_mismatch")
        self.protect_schema(job, value.next_epoch_id)
        return StorageReport(epoch_id=value.next_epoch_id, data_schema_version=metadata.data_schema_version)
