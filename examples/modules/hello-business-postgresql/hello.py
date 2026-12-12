"""Hello Business PostgreSQL. Company identity comes exclusively from Gateway context."""
import os
from pathlib import Path
from uuid import uuid4

from xarionix_sdk import Module, ModuleContext, ModuleError
from xarionix_sdk.configuration import Configuration
from xarionix_sdk.postgresql import PostgresStorage
from xarionix_sdk.storage import Migration, StorageSchema
from xarionix_sdk.validation import decode

VERSION = os.environ.get("HELLO_VERSION", "2.0.0")
SCHEMA = int(os.environ.get("HELLO_DATA_SCHEMA", "1"))
MIGRATIONS = (
    Migration(1, (
        "CREATE TABLE items(id uuid PRIMARY KEY,company_id uuid NOT NULL,name text NOT NULL CHECK(length(name) BETWEEN 1 AND 100),request_id uuid NOT NULL UNIQUE)",
        "CREATE INDEX items_company ON items(company_id,id)",
    )),
    Migration(2, ("ALTER TABLE items ADD COLUMN category text NOT NULL DEFAULT 'general'",)),
)
module = Module(id="hello-business-pg", namespace="hello_pg", version=VERSION,
                storage=StorageSchema(SCHEMA, SCHEMA, SCHEMA, MIGRATIONS[:SCHEMA], engine="postgresql"))
database: PostgresStorage | None = None
TEXT = {"type": "string", "maxLength": 36}
ITEM = {"type": "object", "properties": {"id": TEXT, "name": {"type": "string", "maxLength": 100}},
        "required": ["id", "name"], "additionalProperties": False}
ITEMS = {"type": "object", "properties": {"company_id": TEXT, "version": {"type": "string", "maxLength": 120},
         "items": {"type": "array", "items": ITEM, "maxItems": 100}},
         "required": ["company_id", "version", "items"], "additionalProperties": False}


def store() -> PostgresStorage:
    if database is None:
        raise ModuleError("postgres_not_ready")
    return database


@module.operation("items-read", permission="hello_pg.items.read", response=ITEMS)
async def read(ctx: ModuleContext, payload: dict) -> dict:
    async with store().transaction(ctx) as connection:
        rows = await (await connection.execute("SELECT id,name FROM items WHERE company_id=%s ORDER BY id LIMIT 100", (ctx.company_id,))).fetchall()
    return {"company_id": str(ctx.company_id), "version": VERSION, "items": [{"id": str(r[0]), "name": r[1]} for r in rows]}


@module.operation("items-create", permission="hello_pg.items.create", response=ITEMS,
    request={"type": "object", "properties": {"name": {"type": "string", "minLength": 1, "maxLength": 100}},
             "required": ["name"], "additionalProperties": False})
async def create(ctx: ModuleContext, payload: dict) -> dict:
    async with store().transaction(ctx) as connection:
        # Per-company serialization also keeps the example's item bound consistent under concurrency.
        await connection.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))", (str(ctx.company_id),))
        row = await (await connection.execute("SELECT count(*) FROM items WHERE company_id=%s", (ctx.company_id,))).fetchone()
        if row is None or row[0] >= 100:
            raise ModuleError("company_item_limit")
        await connection.execute("INSERT INTO items(id,company_id,name,request_id) VALUES(%s,%s,%s,%s) ON CONFLICT(request_id) DO NOTHING",
                                 (uuid4(), ctx.company_id, payload["name"], ctx.request_id))
    return await read(ctx, {})


@module.operation("status-read", permission="hello_pg.status.read", response={
    "type": "object", "properties": {"company_id": TEXT, "version": {"type": "string", "maxLength": 120},
    "data_schema_version": {"type": "integer", "minimum": 1, "maximum": 128}, "count": {"type": "integer", "minimum": 0, "maximum": 100}},
    "required": ["company_id", "version", "data_schema_version", "count"], "additionalProperties": False})
async def status(ctx: ModuleContext, payload: dict) -> dict:
    items = await read(ctx, {})
    return {"company_id": str(ctx.company_id), "version": VERSION, "data_schema_version": store().schema_version(), "count": len(items["items"])}


def main() -> None:
    global database
    config = Configuration.load()
    module.configure(config)
    if module.metadata() != decode(Path("/app/module-sdk-v1.json").read_bytes()):
        raise ModuleError("signed_sdk_metadata_mismatch")
    database = PostgresStorage.from_runtime()
    if database.installation != config.installation_id or database.generation != config.installation_generation:
        raise ModuleError("postgres_binding_mismatch")
    module.storage_version = database.schema_version
    module.readiness = lambda: database is not None and database.schema_version() == SCHEMA
    module.shutdown = database.close
    try:
        module.serve()
    finally:
        database.close()


if __name__ == "__main__":
    main()
