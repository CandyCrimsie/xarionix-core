"""Explicit offline Hello V1 transfer. No Core SQL credentials, arbitrary SQL or automatic switch."""

import argparse
import hashlib
import json
import os
import sqlite3
from collections import Counter
from pathlib import Path
from typing import Any
from uuid import UUID

from psycopg import Connection
from xarionix_sdk.postgresql import CREDENTIAL, SOCKET, PostgresStorage
from xarionix_sdk.storage import StorageError, private_directory, private_file


def canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def export_snapshot(root: Path, backup_id: UUID, installation: UUID) -> dict[str, Any]:
    """Accept only an SDK consistent backup of Hello schema 1, never a running SQLite file."""
    private_directory(root)
    with os.fdopen(private_file(root / f"{backup_id}.json"), "rb") as stream:
        metadata = json.loads(stream.read(8193))
    path = root / f"{backup_id}.sqlite3"
    with os.fdopen(private_file(path), "rb") as stream:
        size = os.fstat(stream.fileno()).st_size
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    if (
        metadata.get("installation_id") != str(installation)
        or metadata.get("backup_id") != str(backup_id)
        or metadata.get("data_schema_version") != 1
        or metadata.get("size") != size
        or metadata.get("sha256") != digest
        or size > 67108864
    ):
        raise StorageError("hello_source_backup_denied")
    with sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True) as connection:
        if connection.execute("PRAGMA integrity_check").fetchall() != [("ok",)] or connection.execute(
            "PRAGMA user_version"
        ).fetchone() != (1,):
            raise StorageError("hello_source_schema_denied")
        rows = connection.execute(
            "SELECT id,company_id,name,request_id FROM items ORDER BY company_id,id LIMIT 10001"
        ).fetchall()
    value = {
        "schema_version": 1,
        "source_installation_id": str(installation),
        "source_backup_id": str(backup_id),
        "rows": [list(row) for row in rows],
    }
    value["sha256"] = hashlib.sha256(canonical(value)).hexdigest()
    validate_export(value, installation)
    return value


def validate_export(value: dict[str, Any], source: UUID) -> list[list[str]]:
    if (
        set(value) != {"schema_version", "source_installation_id", "source_backup_id", "rows", "sha256"}
        or value["schema_version"] != 1
        or value["source_installation_id"] != str(source)
        or hashlib.sha256(canonical({k: v for k, v in value.items() if k != "sha256"})).hexdigest()
        != value["sha256"]
    ):
        raise StorageError("hello_export_binding_or_hash_denied")
    UUID(value["source_backup_id"])
    rows = value["rows"]
    if not isinstance(rows, list) or len(rows) > 10000:
        raise StorageError("hello_export_limit")
    ids: set[str] = set()
    requests: set[str] = set()
    counts: Counter[str] = Counter()
    for row in rows:
        if not isinstance(row, list) or len(row) != 4 or any(not isinstance(v, str) for v in row):
            raise StorageError("hello_export_row_denied")
        for column in (0, 1, 3):
            if str(UUID(row[column])) != row[column]:
                raise StorageError("hello_export_uuid_denied")
        if not 1 <= len(row[2]) <= 100 or row[0] in ids or row[3] in requests:
            raise StorageError("hello_export_duplicate_or_name_denied")
        ids.add(row[0])
        requests.add(row[3])
        counts[row[1]] += 1
    if any(count > 100 for count in counts.values()):
        raise StorageError("hello_export_company_limit")
    return rows


def import_rows(connection: Connection[Any], value: dict[str, Any], source: UUID) -> dict[str, int]:
    """Caller holds an operator-approved, stopped-writer boundary. One atomic import."""
    rows = validate_export(value, source)
    expected = Counter(row[1] for row in rows)
    with connection.transaction():
        connection.execute("LOCK TABLE items IN ACCESS EXCLUSIVE MODE")
        if connection.execute("SELECT count(*) FROM items").fetchone() != (0,):
            raise StorageError("hello_destination_not_empty")
        for row in rows:
            connection.execute("INSERT INTO items(id,company_id,name,request_id) VALUES(%s,%s,%s,%s)", row)
        actual = {
            str(k): v
            for k, v in connection.execute(
                "SELECT company_id,count(*) FROM items GROUP BY company_id"
            ).fetchall()
        }
        exported = [
            [str(row[0]), str(row[1]), row[2], str(row[3])]
            for row in connection.execute(
                "SELECT id,company_id,name,request_id FROM items ORDER BY company_id,id"
            ).fetchall()
        ]
        if actual != expected or exported != rows:
            raise StorageError("hello_destination_verification_failed")
    return dict(expected)


def main() -> None:
    parser = argparse.ArgumentParser(description="Trusted operator Hello SQLite → PostgreSQL transfer")
    parser.add_argument("action", choices=("export", "import"))
    parser.add_argument("--source-installation", type=UUID, required=True)
    parser.add_argument("--backup-id", type=UUID)
    parser.add_argument("--backup-directory", type=Path)
    parser.add_argument("--file", type=Path, required=True)
    parser.add_argument("--target-installation", type=UUID)
    parser.add_argument("--confirm-stopped-writers", action="store_true", required=True)
    args = parser.parse_args()
    if args.action == "export":
        if args.file.exists() or args.file.is_symlink():
            raise StorageError("hello_export_destination_exists")
        if not args.backup_id or not args.backup_directory:
            parser.error("backup-id and backup-directory required")
        result = export_snapshot(args.backup_directory.resolve(), args.backup_id, args.source_installation)
        with os.fdopen(private_file(args.file, create=True), "wb") as output:
            output.write(canonical(result))
            output.flush()
            os.fsync(output.fileno())
    else:
        import psycopg

        binding = PostgresStorage.from_runtime()
        if binding.schema_version() != 1:
            raise StorageError("hello_target_schema_denied")
        if (
            binding.installation != args.target_installation
            or binding.installation == args.source_installation
        ):
            raise StorageError("hello_target_binding_denied")
        with os.fdopen(private_file(args.file), "rb") as stream:
            raw = stream.read(4194305)
        if len(raw) > 4194304:
            raise StorageError("hello_export_limit")
        with CREDENTIAL.open("rb") as stream:
            credentials = json.load(stream)
        with psycopg.connect(
            host=SOCKET,
            dbname=credentials["database"],
            user=credentials["user"],
            password=credentials["password"],
            connect_timeout=3,
            options="-c statement_timeout=15000 -c lock_timeout=3000",
        ) as connection:
            import_rows(connection, json.loads(raw), args.source_installation)
    print("Hello transfer validated; source retained; activation requires a separate approved deployment")


if __name__ == "__main__":
    main()
