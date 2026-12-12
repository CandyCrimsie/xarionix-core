import json
from contextlib import asynccontextmanager
from types import SimpleNamespace
from uuid import uuid4

import pytest
from fastapi import HTTPException
from test_module_storage_plans import scenario as scenario
from test_stateful_storage_agent import Engine as VolumeEngine
from test_stateful_storage_agent import job as job
from xarionix_sdk import postgresql
from xarionix_sdk.storage import Migration, StorageError, StorageSchema

from app.domains.module_sdk import service
from app.domains.module_sdk.contracts import SDKContract, StorageDeclaration
from scripts.deployment_agent.postgres import PG_TEMP, TRANSFER, PostgresController


def configuration():
    installation, epoch = uuid4(), uuid4()
    database, role, _ = postgresql.identity(installation, epoch)
    return {
        "schema_version": 1,
        "installation_id": str(installation),
        "epoch_id": str(epoch),
        "generation": 1,
        "database": database,
        "user": role,
        "password": "a" * 64,
    }


@pytest.mark.parametrize("field", ["database", "user", "installation_id", "schema_version", "generation"])
def test_sdk_rejects_substituted_database_and_identity(field):
    value = configuration()
    value[field] = (
        str(uuid4())
        if field == "installation_id"
        else 0
        if field in {"generation", "schema_version"}
        else "foreign"
    )
    with pytest.raises(StorageError):
        postgresql.PostgresStorage(value)


def test_runtime_credential_requires_private_file_and_rejects_symlink(tmp_path, monkeypatch):
    file = tmp_path / "connection.json"
    file.write_text(json.dumps(configuration()))
    file.chmod(0o600)
    monkeypatch.setattr(postgresql, "CREDENTIAL", file)
    storage = postgresql.PostgresStorage.from_runtime()
    storage.close()
    file.chmod(0o644)
    with pytest.raises(StorageError, match="credential_denied"):
        postgresql.PostgresStorage.from_runtime()
    link = tmp_path / "link"
    link.symlink_to(file)
    monkeypatch.setattr(postgresql, "CREDENTIAL", link)
    with pytest.raises(OSError):
        postgresql.PostgresStorage.from_runtime()


def test_postgres_declaration_is_signed_without_changing_sqlite_metadata():
    step = Migration(1, ("CREATE TABLE items(id uuid PRIMARY KEY)",))
    sqlite = StorageSchema(1, 1, 1, (step,)).document()
    postgres = StorageSchema(1, 1, 1, (step,), engine="postgresql").document()
    assert sqlite["engine"] == "sqlite"
    assert StorageDeclaration.model_validate(postgres).engine == "postgresql"
    assert sqlite["migrations"] == postgres["migrations"]
    assert (
        postgres["migrations"]
        != StorageSchema(1, 1, 1, (Migration(1, ("SELECT 1",)),), engine="postgresql").document()[
            "migrations"
        ]
    )


async def test_postgres_capability_requires_matching_signed_storage_and_cannot_adopt_sqlite(scenario):
    s = scenario
    payload = s.payload.model_copy(update={"profile": service.POSTGRES_PROFILE})
    with pytest.raises(HTTPException, match="engine_change"):
        await service.snapshot(s.ctx, payload, s.installation, s.package, s.current, service.POSTGRES_PROFILE)
    s.metadata.document["storage"]["engine"] = "postgresql"
    s.metadata.sha256 = SDKContract.model_validate(s.metadata.document).digest()
    with pytest.raises(HTTPException, match="engine_change"):
        await service.snapshot(s.ctx, payload, s.installation, s.package, s.current, service.POSTGRES_PROFILE)
    s.allocation.engine = "postgresql"
    result = await service.snapshot(
        s.ctx, payload, s.installation, s.package, s.current, service.POSTGRES_PROFILE
    )
    assert result["storage"]["engine"] == "postgresql"
    assert not {"password", "url", "host", "user"} & set(result["storage"])


@pytest.fixture
def pg_job(job):
    return job.model_copy(
        update={
            "profile": "module-api-postgres-v1",
            "storage": job.storage.model_copy(update={"engine": "postgresql"}),
        }
    )


@pytest.fixture
def pg_agent(tmp_path, pg_job):
    root = tmp_path / "agent"
    root.mkdir(mode=0o700)
    engine = VolumeEngine(pg_job, b"")
    controller = PostgresController(engine, root)
    yield controller
    engine.client.close()


def test_pg_agent_credentials_stable_and_missing_secret_never_adopts_existing_database(pg_agent, pg_job):
    epoch = pg_job.storage.epoch_id
    first = pg_agent.secrets(pg_job, epoch)
    assert len(set(first.values())) == 3
    assert first == pg_agent.secrets(pg_job, epoch)
    pg_agent.volume(pg_job, epoch, create=True)
    path = pg_agent._directory(pg_job, epoch) / "credentials.json"
    path.unlink()
    with pytest.raises(StorageError, match="credentials_missing"):
        pg_agent.secrets(pg_job, epoch)


@pytest.mark.parametrize("tamper", ["label", "driver", "options", "name"])
def test_pg_agent_rejects_foreign_or_host_mapped_volume(pg_agent, pg_job, tamper):
    value = pg_agent.volume(pg_job, pg_job.storage.epoch_id, create=True)
    if tamper == "label":
        value["Labels"]["io.xarionix.postgres.installation"] = str(uuid4())
    elif tamper == "driver":
        value["Driver"] = "external"
    elif tamper == "options":
        value["Options"] = {"type": "none", "device": "/var/lib/core", "o": "bind"}
    else:
        value["Name"] = "foreign"
    with pytest.raises(StorageError, match="ownership_denied"):
        pg_agent.volume(pg_job, pg_job.storage.epoch_id)


def test_pg_agent_mounts_are_exact_readonly_and_installation_bound(pg_agent, pg_job):
    epoch = pg_job.storage.epoch_id
    expected = pg_agent.mounts(pg_job, epoch)
    for kind in ("socket", "credentials"):
        pg_agent.volume(pg_job, epoch, create=True, kind=kind)
    actual = [
        {
            "Type": "volume",
            "Name": m["Source"],
            "Destination": m["Target"],
            "RW": False,
            "Driver": "local",
            "Source": pg_agent.volume(
                pg_job, epoch, kind="socket" if m["Target"] == postgresql.SOCKET else "credentials"
            )["Mountpoint"],
        }
        for m in expected
    ]
    info = {"HostConfig": {"Mounts": expected}, "Mounts": actual}
    pg_agent.validate_mounts(info, pg_job, epoch)
    actual[0]["RW"] = True
    with pytest.raises(StorageError, match="mount_denied"):
        pg_agent.validate_mounts(info, pg_job, epoch)
    with pytest.raises(StorageError, match="binding_required"):
        pg_agent.mounts(pg_job, uuid4())


def test_pg_transfer_uses_private_owned_volume_directory_instead_of_readonly_root_tmpfs(
    pg_agent, monkeypatch
):
    import io
    import tarfile

    calls = []
    monkeypatch.setattr(pg_agent.engine, "call", lambda *a, **k: calls.append((a, k)))
    pg_agent._put("container", PG_TEMP, "provision.sql", b"SQL")
    assert calls[0][1]["params"] == {"path": TRANSFER}
    with tarfile.open(fileobj=io.BytesIO(calls[0][1]["content"])) as archive:
        entries = archive.getmembers()
        assert [(e.name, e.uid, e.mode) for e in entries] == [
            ("transfer", 70, 0o700),
            ("transfer/provision.sql", 70, 0o600),
        ]


async def test_postgres_transaction_binds_context_and_releases_slots_on_failure(monkeypatch):
    import psycopg

    value = configuration()
    storage = postgresql.PostgresStorage(value, maximum_connections=1)
    observed = []

    class Connection:
        @asynccontextmanager
        async def transaction(self):
            yield

        async def execute(self, statement, parameters):
            observed.append((statement, parameters))

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

    async def connect(**kwargs):
        assert kwargs["host"] == postgresql.SOCKET
        assert kwargs["connect_timeout"] == 3
        return Connection()

    monkeypatch.setattr(psycopg.AsyncConnection, "connect", connect)
    ctx = SimpleNamespace(installation_id=storage.installation, installation_generation=1, company_id=uuid4())
    async with storage.transaction(ctx):
        with pytest.raises(StorageError, match="pool_exhausted"):
            async with storage.transaction(ctx):
                pass
    assert observed[0][1] == (str(ctx.company_id),)
    with pytest.raises(StorageError, match="transaction_failed"):
        async with storage.transaction(ctx):
            raise psycopg.OperationalError("private database response")
    async with storage.transaction(ctx):
        pass
    storage.close()
    with pytest.raises(StorageError, match="context_binding_denied"):
        async with storage.transaction(ctx):
            pass


def test_provisioning_grants_only_own_database_and_never_delivers_admin_or_ddl_secret(
    pg_agent, pg_job, monkeypatch
):
    monkeypatch.setattr(pg_agent, "database", lambda *a, **k: "database")
    uploads, commands = [], []

    def execute(identifier, argv, **kwargs):
        commands.append(argv)
        return (
            b"postgres\n"
            if argv == ["cat", "/proc/1/comm"]
            else b"536870912\n0\n128\n100000 100000\n"
            if argv[0] == "cat"
            else b""
        )

    monkeypatch.setattr(pg_agent, "execute", execute)
    monkeypatch.setattr(pg_agent, "_put", lambda *args: uploads.append(args))
    assert pg_agent.provision(pg_job, pg_job.storage.epoch_id) == "database"
    source = uploads[0][3].decode()
    assert "NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 8" in source
    assert "REVOKE CONNECT ON DATABASE postgres FROM PUBLIC" in source
    assert "REVOKE ALL ON DATABASE" in source
    application = json.loads(uploads[1][3])
    migration = json.loads(uploads[2][3])
    credentials = pg_agent.secrets(pg_job, pg_job.storage.epoch_id)
    assert application["password"] == credentials["app"]
    assert migration["password"] == credentials["ddl"]
    assert credentials["admin"] not in source
    assert all(credentials["app"] not in str(cmd) and credentials["ddl"] not in str(cmd) for cmd in commands)


async def test_postgres_migrations_require_approval_and_validate_history():
    from xarionix_sdk.postgresql import migrate

    declaration = StorageSchema(
        2,
        1,
        2,
        (Migration(1, ("CREATE TABLE items(id int)",)), Migration(2, ("ALTER TABLE items ADD name text",))),
        engine="postgresql",
    )

    class Database:
        def __init__(self, rows):
            self.rows, self.commands = rows, []

        @asynccontextmanager
        async def transaction(self):
            yield

        async def execute(self, statement, parameters=None):
            self.commands.append((statement, parameters))
            return self

        async def fetchall(self):
            return self.rows

    existing = [(1, declaration.document()["migrations"][0]["sha256"])]
    connection = Database(existing)
    with pytest.raises(StorageError, match="approval_required"):
        await migrate(connection, declaration, uuid4(), expected_version=1, allow_migration=False)
    assert await migrate(connection, declaration, uuid4(), expected_version=1, allow_migration=True) == 2
    assert any(statement.startswith("ALTER TABLE") for statement, _ in connection.commands)
    with pytest.raises(StorageError, match="history_mismatch"):
        await migrate(
            Database([(1, "modified")]), declaration, uuid4(), expected_version=1, allow_migration=True
        )
    with pytest.raises(StorageError, match="revision_conflict"):
        await migrate(Database([]), declaration, uuid4(), expected_version=1, allow_migration=True)


def test_backup_metadata_detects_corruption_and_foreign_installation(pg_agent, pg_job):
    import hashlib
    import os

    from xarionix_sdk.storage import private_file

    from app.domains.deployments.contracts import BackupMetadata

    path = pg_agent._cache(pg_job)
    content = b"PGDMP disposable backup bytes"
    identifier = pg_job.storage.backup_id
    metadata = BackupMetadata(
        id=identifier,
        epoch_id=pg_job.storage.epoch_id,
        data_schema_version=1,
        sha256=hashlib.sha256(content).hexdigest(),
        size=len(content),
        package_version="1.1.0",
    )
    with os.fdopen(private_file(path / f"{identifier}.dump", create=True), "wb") as output:
        output.write(content)
    with os.fdopen(private_file(path / f"{identifier}.json", create=True), "w") as output:
        json.dump(metadata.model_dump(mode="json") | {"installation_id": str(pg_job.installation_id)}, output)
    assert pg_agent.backup_metadata(pg_job) == metadata
    changed = pg_job.model_copy(
        update={"storage": pg_job.storage.model_copy(update={"backup_sha256": "0" * 64})}
    )
    with pytest.raises(StorageError, match="integrity_denied"):
        pg_agent.backup_metadata(changed)
    (path / f"{identifier}.dump").write_bytes(b"corrupt")
    with pytest.raises(StorageError, match="integrity_denied"):
        pg_agent.backup_metadata(pg_job)


def test_no_unsigned_image_default_or_floating_policy_tag(pg_agent, monkeypatch):
    from pydantic import ValidationError

    from scripts.deployment_agent.protocol import Config

    values = {
        "core_url": "https://core.example.test",
        "issuer": "https://identity.example.test/realms/xarionix",
        "client_id": "agent-test",
        "client_secret": "test-value-for-configuration-only",
        "host_id": uuid4(),
        "engine_socket": "/run/user/1000/docker.sock",
        "engine_id": "test-engine",
        "storage_root": "/var/lib/test",
    }
    with pytest.raises(ValidationError):
        Config(**values, postgres_image="example/postgres:mutable-tag")
    engine = pg_agent.engine
    engine.postgres_image = None
    with pytest.raises(StorageError, match="image_required"):
        pg_agent.policy_image()
    digest = "sha256:" + "a" * 64
    engine.postgres_image = digest
    policy = {
        "Id": digest,
        "Config": {"User": "70:70", "Labels": {"io.xarionix.postgres.policy": "unix-socket-v1"}},
    }
    monkeypatch.setattr(engine, "call", lambda *args, **kwargs: policy)
    assert pg_agent.policy_image() == (digest, policy["Config"]["Labels"])
    policy["Config"]["User"] = "0:0"
    with pytest.raises(StorageError, match="image_denied"):
        pg_agent.policy_image()
