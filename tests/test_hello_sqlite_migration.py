import hashlib
import json
from uuid import uuid4

import pytest
from xarionix_sdk.storage import Migration, SQLiteStorage, StorageError, initialize

from scripts.hello_sqlite_migration import canonical, export_snapshot, validate_export


def test_export_consistent_backup_keeps_company_identity_and_rejects_corruption(tmp_path):
    installation, a, b = uuid4(), uuid4(), uuid4()
    root, backups = tmp_path / "data", tmp_path / "backups"
    root.mkdir(mode=0o700)
    backups.mkdir(mode=0o700)
    initialize(root, installation)
    with SQLiteStorage(root, installation) as storage:
        storage.migrate(
            (
                Migration(
                    1,
                    (
                        "CREATE TABLE items(id TEXT PRIMARY KEY,company_id TEXT NOT NULL,name TEXT NOT NULL,request_id TEXT NOT NULL UNIQUE)",
                    ),
                ),
            ),
            1,
            expected=0,
        )
        with storage.transaction() as db:
            db.execute("INSERT INTO items VALUES(?,?,?,?)", (str(uuid4()), str(a), "A1", str(uuid4())))
            db.execute("INSERT INTO items VALUES(?,?,?,?)", (str(uuid4()), str(b), "B1", str(uuid4())))
        backup = storage.backup(backups, package_version="1.1.0")
    exported = export_snapshot(backups, backup, installation)
    assert {row[1]: row[2] for row in exported["rows"]} == {str(a): "A1", str(b): "B1"}
    assert len(validate_export(exported, installation)) == 2
    with pytest.raises(StorageError, match="backup_denied"):
        export_snapshot(backups, backup, uuid4())
    exported["rows"][0][2] = "tampered"
    with pytest.raises(StorageError, match="hash_denied"):
        validate_export(exported, installation)
    metadata = backups / f"{backup}.json"
    value = json.loads(metadata.read_text())
    value["sha256"] = "0" * 64
    metadata.write_text(json.dumps(value))
    with pytest.raises(StorageError, match="backup_denied"):
        export_snapshot(backups, backup, installation)


@pytest.mark.parametrize(
    "fault", ["duplicate_id", "duplicate_request", "invalid_name", "invalid_uuid", "limit"]
)
def test_transfer_rejects_invalid_records_even_with_recomputed_hash(fault):
    source = uuid4()
    row = [str(uuid4()), str(uuid4()), "One", str(uuid4())]
    other = [str(uuid4()), row[1], "Two", str(uuid4())]
    if fault == "duplicate_id":
        other[0] = row[0]
    elif fault == "duplicate_request":
        other[3] = row[3]
    elif fault == "invalid_name":
        other[2] = ""
    elif fault == "invalid_uuid":
        other[1] = "malicious"
    rows = [row, other] if fault != "limit" else [row] * 10001
    value = {
        "schema_version": 1,
        "source_installation_id": str(source),
        "source_backup_id": str(uuid4()),
        "rows": rows,
    }
    value["sha256"] = hashlib.sha256(canonical(value)).hexdigest()
    with pytest.raises((StorageError, ValueError)):
        validate_export(value, source)
