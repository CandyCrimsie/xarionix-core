"""Real offline Hello transfer; dedicated disposable PG, never Core/ERP database."""

import os
import secrets
import subprocess
import time
from uuid import uuid4

import psycopg
import pytest
from xarionix_sdk.storage import Migration, SQLiteStorage, StorageError, initialize

from scripts.hello_sqlite_migration import export_snapshot, import_rows
from scripts.setup import DEFAULTS

pytestmark = pytest.mark.integration


def test_real_hello_sqlite_postgres_transfer_and_atomic_failure(tmp_path):
    if os.environ.get("XARIONIX_RUN_DOCKER_TESTS") != "1":
        pytest.skip("Requires explicit isolated Docker integration execution")
    name = "xarionix-hello-transfer-" + uuid4().hex
    password = secrets.token_urlsafe(32)
    environment = tmp_path / "postgres.env"
    environment.write_text(
        "POSTGRES_USER=transfer_test\nPOSTGRES_DB=transfer_test\nPOSTGRES_PASSWORD=" + password + "\n"
    )
    environment.chmod(0o600)

    def docker(args):
        return (
            subprocess.check_output(["docker", *args], stderr=subprocess.PIPE, timeout=180).decode().strip()
        )

    identifier = None
    try:
        identifier = docker(
            [
                "run",
                "--detach",
                "--name",
                name,
                "--env-file",
                str(environment),
                "--publish",
                "127.0.0.1::5432",
                DEFAULTS["POSTGRES_IMAGE"],
            ]
        )
        port = int(
            docker(
                [
                    "inspect",
                    "--format",
                    '{{(index (index .NetworkSettings.Ports "5432/tcp") 0).HostPort}}',
                    identifier,
                ]
            )
        )
        deadline = time.monotonic() + 120
        while True:
            try:
                connection = psycopg.connect(
                    host="127.0.0.1",
                    port=port,
                    user="transfer_test",
                    dbname="transfer_test",
                    password=password,
                    connect_timeout=2,
                )
                break
            except psycopg.Error:
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.2)
        installation = uuid4()
        source, backups = tmp_path / "sqlite", tmp_path / "backups"
        source.mkdir(mode=0o700)
        backups.mkdir(mode=0o700)
        initialize(source, installation)
        companies = [uuid4(), uuid4()]
        with SQLiteStorage(source, installation) as storage:
            storage.migrate(
                (
                    Migration(
                        1,
                        (
                            "CREATE TABLE items(id TEXT PRIMARY KEY,company_id TEXT,name TEXT,request_id TEXT)",
                        ),
                    ),
                ),
                1,
                expected=0,
            )
            with storage.transaction() as db:
                for i, company in enumerate(companies):
                    db.execute(
                        "INSERT INTO items VALUES(?,?,?,?)",
                        (str(uuid4()), str(company), f"Item {i}", str(uuid4())),
                    )
            backup = storage.backup(backups, package_version="1.1.0")
        exported = export_snapshot(backups, backup, installation)
        with connection:
            connection.execute(
                "CREATE TABLE items(id uuid PRIMARY KEY,company_id uuid,name text,request_id uuid UNIQUE)"
            )
            result = import_rows(connection, exported, installation)
            assert result == {str(c): 1 for c in companies}
            with pytest.raises(StorageError, match="not_empty"):
                import_rows(connection, exported, installation)
            assert connection.execute("SELECT count(*) FROM items").fetchone() == (2,)
            connection.execute("DELETE FROM items")
            connection.execute("ALTER TABLE items ADD CONSTRAINT reject_one CHECK(name <> 'Item 1')")
            with pytest.raises(psycopg.errors.CheckViolation):
                import_rows(connection, exported, installation)
            assert connection.execute("SELECT count(*) FROM items").fetchone() == (0,)
        assert (source / "data.sqlite3").exists()
    finally:
        if identifier and name.startswith("xarionix-hello-transfer-"):
            docker(["rm", "--force", "--volumes", identifier])
