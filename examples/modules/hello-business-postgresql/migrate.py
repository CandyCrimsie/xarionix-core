"""Transient migration entrypoint. This image is executed only under an approved plan."""
import asyncio
import json
import runpy
from pathlib import Path
from uuid import UUID

import psycopg

from xarionix_sdk.configuration import Configuration
from xarionix_sdk.postgresql import SOCKET, identity, migrate
from xarionix_sdk.validation import decode

module = runpy.run_path("/app/hello.py", run_name="migration_metadata")["module"]


async def main() -> None:
    config = Configuration.load()
    if module.metadata() != decode(Path("/app/module-sdk-v1.json").read_bytes()):
        raise ValueError("signed_sdk_metadata_mismatch")
    value = json.loads(Path("/run/xarionix-db/connection.json").read_bytes())
    database, _, ddl = identity(config.installation_id, UUID(value["epoch_id"]))
    if value["installation_id"] != str(config.installation_id) or value["generation"] != config.installation_generation or value["user"] != ddl or value["database"] != database:
        raise ValueError("postgres_migration_binding_denied")
    async with await psycopg.AsyncConnection.connect(host=SOCKET, dbname=database, user=ddl, password=value["password"],
            connect_timeout=3, options="-c statement_timeout=15000 -c lock_timeout=3000") as connection:
        if module.storage_schema is None:
            raise ValueError("storage_schema_required")
        await migrate(connection, module.storage_schema, config.installation_id,
                      expected_version=config.expected_schema_version, allow_migration=config.allow_migration)


if __name__ == "__main__":
    asyncio.run(main())
