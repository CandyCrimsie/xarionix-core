"""Hello Business PostgreSQL. Company identity comes exclusively from Gateway context."""
import os
from pathlib import Path
from uuid import UUID, uuid4

from xarionix_sdk import Module, ModuleContext, ModuleError
from xarionix_sdk.configuration import Configuration
from xarionix_sdk.postgresql import PostgresStorage
from xarionix_sdk.storage import Migration, StorageSchema
from xarionix_sdk.validation import decode

MANIFEST = decode(Path(__file__).with_name("manifest.json").read_bytes())
NAMESPACE = MANIFEST["permissions"]["namespace"]
WITH_LINES = any(p["key"] == f"{NAMESPACE}.lines.read" for p in MANIFEST["permissions"]["definitions"])
VERSION = os.environ.get("HELLO_VERSION", MANIFEST["module"]["version"])
SCHEMA = int(os.environ.get("HELLO_DATA_SCHEMA", "1"))
MIGRATIONS = (
    Migration(1, (
        "CREATE TABLE items(id uuid PRIMARY KEY,company_id uuid NOT NULL,name text NOT NULL CHECK(length(name) BETWEEN 1 AND 100),request_id uuid NOT NULL UNIQUE)",
        "CREATE INDEX items_company ON items(company_id,id)",
        *(("CREATE TABLE lines (LIKE items INCLUDING ALL)",) if WITH_LINES else ()),
    )),
    Migration(2, ("ALTER TABLE items ADD COLUMN category text NOT NULL DEFAULT 'general'",)),
)
module = Module(id=MANIFEST["module"]["id"], namespace=NAMESPACE, version=VERSION,
                storage=StorageSchema(SCHEMA, SCHEMA, SCHEMA, MIGRATIONS[:SCHEMA], engine="postgresql"))
database: PostgresStorage | None = None
TEXT = {"type": "string", "maxLength": 36}
ITEM = {"type": "object", "properties": {"id": TEXT, "name": {"type": "string", "maxLength": 100}},
        "required": ["id", "name"], "additionalProperties": False}
ITEMS = {"type": "object", "properties": {"company_id": TEXT, "version": {"type": "string", "maxLength": 120},
         "items": {"type": "array", "items": ITEM, "maxItems": 100}},
         "required": ["company_id", "version", "items"], "additionalProperties": False}
DETAIL = {"type": "object", "properties": {"company_id": TEXT, "item": ITEM},
          "required": ["company_id", "item"], "additionalProperties": False}


def store() -> PostgresStorage:
    if database is None:
        raise ModuleError("postgres_not_ready")
    return database


@module.operation("items-read", permission=f"{NAMESPACE}.items.read", response=ITEMS)
async def read(ctx: ModuleContext, payload: dict) -> dict:
    # Operation IDs and permissions have been checked by the SDK. No SQL identifiers come from input.
    sql = (
        "SELECT id,name FROM lines WHERE company_id=%s ORDER BY id LIMIT 100"
        if ctx.operation_id in {"lines-read", "lines-create"}
        else "SELECT id,name FROM items WHERE company_id=%s ORDER BY id LIMIT 100"
    )
    async with store().transaction(ctx) as connection:
        rows = await (await connection.execute(sql, (ctx.company_id,))).fetchall()
    return {"company_id": str(ctx.company_id), "version": VERSION, "items": [{"id": str(r[0]), "name": r[1]} for r in rows]}


@module.operation("item-read", permission=f"{NAMESPACE}.items.read", response=DETAIL,
    request={"type": "object", "properties": {"id": TEXT}, "required": ["id"], "additionalProperties": False})
async def item_read(ctx: ModuleContext, payload: dict) -> dict:
    try:
        item_id = UUID(payload["id"])
    except ValueError:
        raise ModuleError("invalid_item_id") from None
    async with store().transaction(ctx) as connection:
        row = await (await connection.execute(
            "SELECT id,name FROM items WHERE company_id=%s AND id=%s", (ctx.company_id, item_id)
        )).fetchone()
    if row is None:
        raise ModuleError("item_not_found")
    return {"company_id": str(ctx.company_id), "item": {"id": str(row[0]), "name": row[1]}}


CREATE = {"type": "object", "properties": {"name": {"type": "string", "minLength": 1, "maxLength": 100}},
          "required": ["name"], "additionalProperties": False}


@module.operation("items-create", permission=f"{NAMESPACE}.items.create", response=ITEMS, request=CREATE)
async def create(ctx: ModuleContext, payload: dict) -> dict:
    lines = ctx.operation_id == "lines-create"
    count_sql = ("SELECT count(*) FROM lines WHERE company_id=%s" if lines
                 else "SELECT count(*) FROM items WHERE company_id=%s")
    insert_sql = (
        "INSERT INTO lines(id,company_id,name,request_id) VALUES(%s,%s,%s,%s) ON CONFLICT(request_id) DO NOTHING"
        if lines else
        "INSERT INTO items(id,company_id,name,request_id) VALUES(%s,%s,%s,%s) ON CONFLICT(request_id) DO NOTHING"
    )
    async with store().transaction(ctx) as connection:
        # Per-company serialization also keeps the example's item bound consistent under concurrency.
        await connection.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))", (str(ctx.company_id),))
        row = await (await connection.execute(count_sql, (ctx.company_id,))).fetchone()
        if row is None or row[0] >= 100:
            raise ModuleError("company_item_limit")
        await connection.execute(insert_sql, (uuid4(), ctx.company_id, payload["name"], ctx.request_id))
    return await read(ctx, {})


if WITH_LINES:
    module.operation("lines-read", permission=f"{NAMESPACE}.lines.read", response=ITEMS)(read)
    module.operation("lines-create", permission=f"{NAMESPACE}.lines.create", response=ITEMS, request=CREATE)(create)


@module.operation("status-read", permission=f"{NAMESPACE}.status.read", response={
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
