"""Additive PostgreSQL storage capability. Existing SQLite ownership is preserved."""

from alembic import op

revision = "0014_module_postgresql"
down_revision = "0013_module_storage"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
    ALTER TABLE module_storage_allocations ADD COLUMN engine varchar(16) NOT NULL DEFAULT 'sqlite'
      CHECK(engine IN ('sqlite','postgresql'));
    CREATE FUNCTION core_storage_engine_guard() RETURNS trigger LANGUAGE plpgsql
    SET search_path=pg_catalog,public AS $$
    BEGIN
      IF NEW.engine<>OLD.engine THEN
        RAISE EXCEPTION 'storage engine immutable' USING ERRCODE='23514';
      END IF;
      RETURN NEW;
    END $$;
    CREATE TRIGGER core_storage_engine_guard BEFORE UPDATE ON module_storage_allocations
      FOR EACH ROW EXECUTE FUNCTION core_storage_engine_guard();
    """)
    # Reuse the existing authorization predicate, extending only its profile selection.
    # Every installation/SDK/epoch/generation/agent check remains in that predicate.
    op.execute("""
    DO $$ DECLARE definition text; BEGIN
      SELECT pg_get_functiondef('core_module_authorized(uuid,integer)'::regprocedure) INTO definition;
      IF position('profile=''module-api-stateful-v1''' IN definition)=0 THEN
        RAISE EXCEPTION 'unexpected authorization predicate';
      END IF;
      definition := replace(definition, 'profile=''module-api-stateful-v1''',
        'profile IN (''module-api-stateful-v1'',''module-api-postgres-v1'')');
      definition := replace(definition, 'AND v.data_schema_version BETWEEN',
        'AND coalesce(j.body->''storage''->>''engine'',''sqlite'')=v.engine AND v.data_schema_version BETWEEN');
      EXECUTE definition;
    END $$;
    """)


def downgrade() -> None:
    raise RuntimeError("Module databases are retained. Restore through an approved maintenance procedure")
