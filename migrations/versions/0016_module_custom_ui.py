"""Store signed, validated UI metadata bound to immutable package identity."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0016_module_custom_ui"
down_revision = "0015_module_ui"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "module_custom_ui_contracts",
        sa.Column(
            "package_id",
            sa.Uuid(),
            sa.ForeignKey("module_packages.id", ondelete="RESTRICT"),
            primary_key=True,
        ),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("document", JSONB, nullable=False),
        sa.CheckConstraint("sha256 ~ '^[0-9a-f]{64}$'", name="ck_module_custom_ui_sha256"),
        # PostgreSQL prints whitespace between JSONB tokens. The signed canonical
        # resource remains capped at 64 KiB by the verifier and inventory guard.
        sa.CheckConstraint("octet_length(document::text)<=131072", name="ck_module_custom_ui_document_size"),
    )
    op.execute("""
    CREATE FUNCTION core_custom_ui_contract_binding() RETURNS trigger LANGUAGE plpgsql
      SET search_path=pg_catalog,public AS $$
    BEGIN
      IF NOT EXISTS (
        SELECT 1 FROM public.module_packages p
        JOIN public.module_api_contracts api ON api.package_id=p.id
        JOIN public.module_sdk_contracts sdk ON sdk.package_id=p.id
        CROSS JOIN LATERAL jsonb_array_elements(p.manifest->'artifacts') artifact
        WHERE p.id=NEW.package_id
          AND artifact->>'path'='payload/resources/module-custom-ui-v1.json'
          AND artifact->>'sha256'=NEW.sha256
          AND (artifact->>'size')::integer BETWEEN 1 AND 65536
          AND NEW.document->>'module_id'=p.module_id
          AND NEW.document->>'namespace'=p.manifest->'permissions'->>'namespace'
          AND NEW.document->>'package_version'=p.version
          AND NEW.document->'schema_version'='1'::jsonb
          AND NEW.document->>'runtime'='isolated-web-v1' AND NEW.document->'bridge_version'='1'::jsonb
      ) THEN
        RAISE EXCEPTION 'missing signed UI binding' USING ERRCODE='23514';
      END IF;
      RETURN NEW;
    END $$;
    CREATE TRIGGER core_custom_ui_contract_binding BEFORE INSERT ON module_custom_ui_contracts
      FOR EACH ROW EXECUTE FUNCTION core_custom_ui_contract_binding();
    CREATE TRIGGER core_custom_ui_contract_immutable BEFORE UPDATE OR DELETE ON module_custom_ui_contracts
      FOR EACH ROW EXECUTE FUNCTION core_api_contract_guard();
    CREATE TRIGGER core_custom_ui_contract_truncate BEFORE TRUNCATE ON module_custom_ui_contracts
      FOR EACH STATEMENT EXECUTE FUNCTION core_api_contract_guard();
    """)


def downgrade() -> None:
    raise RuntimeError("Restore a verified backup under maintenance; destructive downgrade is disabled")
