"""Disposable Keycloak and PostgreSQL. No simulated deployment receipts or business data."""

import hashlib

import httpx
import psycopg
import pytest
import test_managed_stack as managed
import test_module_installations as installs
import test_package_registry as packages

from app.domains.packages.codec import canonical
from app.domains.packages.storage import Storage
from scripts.xpkg import pack

stack, actors, tenants = managed.stack, managed.actors, managed.tenants
installer, bundle = installs.installer, packages.bundle
pytestmark = pytest.mark.integration


def test_ui_discovery_rejects_nonmembers_machine_and_anonymous(stack, actors, tenants):
    endpoint = f"/companies/{tenants['alice']}/ui/navigation"
    call = actors["request"]
    for label, status in (("alice", 200), ("machine", 403), ("bob", 404), ("admin", 404)):
        result = call(label, "GET", endpoint)
        assert result.status_code == status
        assert result.headers["cache-control"] == "no-store" and result.headers["x-request-id"]
        if status == 200:
            assert result.json() == {"company_id": tenants["alice"], "modules": []}
    with httpx.Client(timeout=10, trust_env=False) as client:
        token = client.post(
            stack["issuer"] + "/protocol/openid-connect/token",
            data={
                "grant_type": "client_credentials",
                "client_id": "module-a",
                "client_secret": stack["module_secrets"]["module-a"],
            },
        )
        assert token.status_code == 200
        url = stack["config"]["PUBLIC_URL"] + "/api/v1" + endpoint
        for headers in ({}, {"Authorization": "Bearer " + token.json()["access_token"]}):
            rejected = client.get(url, headers=headers)
            assert rejected.status_code == 401 and rejected.headers["cache-control"] == "no-store"


@pytest.mark.parametrize("with_custom", [False, True])
async def test_ui_import_immutable_inventory_plan_and_disabled_installation(
    stack, actors, tenants, installer, bundle, tmp_path, with_custom
):
    folder = bundle["path"].parent
    resources = folder / "distribution/resources"
    manifest = bundle["manifest"]
    ns = manifest["permissions"]["namespace"]
    manifest["module"]["id"] = "ui-" + ns
    (folder / "manifest.json").write_bytes(canonical(manifest))
    permission = manifest["permissions"]["definitions"][0]["key"]
    api = {
        "schema_version": 1,
        "operations": [
            {
                "id": "list",
                "method": "POST",
                "permission": permission,
                "request": {"kind": "json", "max_bytes": 1024},
                "response": {"kind": "json", "max_bytes": 4096},
            }
        ],
    }
    title = {"ru": "Устройства", "en": "Devices"}
    ui = {
        "schema_version": 1,
        "ui": {"type": "declarative-v1"},
        "module_id": manifest["module"]["id"],
        "namespace": ns,
        "package_version": manifest["module"]["version"],
        "navigation": [
            {
                "id": "show",
                "page": "devices",
                "title": title,
                "icon": "lucideNetwork",
                "permission": permission,
            }
        ],
        "pages": [
            {
                "id": "devices",
                "permission": permission,
                "title": title,
                "type": "table",
                "source": "list",
                "columns": [{"type": "string", "key": "name", "title": title}],
            }
        ],
    }
    raw = canonical(ui)
    sha = hashlib.sha256(raw).hexdigest()
    (resources / "module-api-v1.json").write_bytes(canonical(api))
    (resources / "module-ui-v1.json").write_bytes(raw)
    if with_custom:
        identity = {key: ui[key] for key in ("schema_version", "module_id", "namespace", "package_version")}
        schema = {"type": "object", "additionalProperties": False, "properties": {}, "required": []}
        sdk = canonical(
            {
                **identity,
                "gateway_protocol": "module-gateway-poll-v1",
                "api_contract": api,
                "schemas": {
                    "list": {
                        "request": schema,
                        "response": {
                            **schema,
                            "required": ["items"],
                            "properties": {
                                "items": {
                                    "type": "array",
                                    "maxItems": 20,
                                    "items": {
                                        **schema,
                                        "properties": {"name": {"type": "string", "maxLength": 80}},
                                        "required": ["name"],
                                    },
                                }
                            },
                        },
                    }
                },
            }
        )
        (resources / "module-sdk-v1.json").write_bytes(sdk)
        custom = {
            **identity,
            "runtime": "isolated-web-v1",
            "bridge_version": 1,
            "entrypoint": "index.html",
            "api_sha256": hashlib.sha256(canonical(api)).hexdigest(),
            "sdk_sha256": hashlib.sha256(sdk).hexdigest(),
            "groups": [],
            "navigation": [],
            "pages": [
                {
                    "id": "topology",
                    "permission": permission,
                    "title": title,
                    "operations": [{"id": "list", "effect": "read"}],
                }
            ],
        }
        (resources / "module-custom-ui-v1.json").write_bytes(canonical(custom))
        frontend = resources.parent / "frontend"
        frontend.mkdir()
        (frontend / "index.html").write_bytes(b'<script src="main.js"></script>')
        (frontend / "main.js").write_bytes(b'"use strict";')
    signed = folder / "signed.xpkg"
    pack(
        folder / "distribution",
        folder / "manifest.json",
        folder / "private.key",
        manifest["publisher"]["id"],
        "test-key",
        signed,
    )
    bundle["path"] = signed
    response = packages.upload(actors, bundle)
    assert response.status_code == 201, response.text
    package = response.json()
    assert package["module_ui"]["sha256"] == sha
    bundle["package"] = package
    bundle["storage"] = Storage(tmp_path / "cas")
    bundle["storage"].publish(signed, package["package_sha256"])
    with managed.sql_connection(stack) as db:
        assert db.execute(
            "SELECT document, sha256 FROM module_ui_contracts WHERE package_id=%s", (package["id"],)
        ).fetchone() == (ui, sha)
        for statement in (
            "UPDATE module_ui_contracts SET document='{}' WHERE package_id=%s",
            "DELETE FROM module_ui_contracts WHERE package_id=%s",
            "INSERT INTO module_ui_contracts(package_id,sha256,document) VALUES (%s,repeat('0',64),'{}')",
        ):
            with pytest.raises(psycopg.errors.CheckViolation):
                db.execute(statement, (package["id"],))
            db.rollback()
    path = f"/companies/{tenants['alice']}/ui"
    call = actors["request"]
    assert call("alice", "GET", path + "/navigation").json()["modules"] == []
    plan = installs.prepare(actors, bundle)
    review = plan["plan"]["module_ui"]
    assert review["sha256"] == sha and review["changes"]["pages"]["added"] == ["devices"]
    assert review["changes"]["bindings"] == [
        {"id": "devices", "before": None, "after": "list · " + permission}
    ]
    if with_custom:
        digest = hashlib.sha256(canonical(custom)).hexdigest()
        diff = plan["plan"]["custom_ui"]
        assert diff["sha256"] == digest and diff["asset_count"] == 2
        assert diff["changes"]["pages"]["added"] == ["topology"]
        with managed.sql_connection(stack) as db:
            assert db.execute(
                "SELECT document, sha256 FROM module_custom_ui_contracts WHERE package_id=%s",
                (package["id"],),
            ).fetchone() == (custom, digest)
            for sql in (
                "UPDATE module_custom_ui_contracts SET document='{}'",
                "DELETE FROM module_custom_ui_contracts",
            ):
                with pytest.raises(psycopg.errors.CheckViolation):
                    db.execute(sql + " WHERE package_id=%s", (package["id"],))
                db.rollback()
        for data, status in (
            ({}, 409),
            ({"custom_ui_sha256": "0" * 64}, 409),
            ({"custom_ui_sha256": digest}, 200),
        ):
            res = installs.admin(
                actors,
                "POST",
                f"/module-install-plans/{plan['id']}/approve",
                json={"digest": plan["digest"], **data},
            )
            assert res.status_code == status, res.text
    else:
        installs.approve(actors, plan)
    assert (await installs.apply(installer, bundle, plan))["state"] == "succeeded"
    value = installs.installed(actors, ui["module_id"])
    assert value["status"] == "installed_disabled"
    enable = installs.prepare(actors, bundle, "enable", value["generation"], ready=False)
    assert "module_ui_requires_oci_runtime" in enable["plan"]["blockers"]
    assert call("alice", "GET", path + "/navigation").json()["modules"] == []
    denied = call("alice", "GET", path + f"/modules/{ui['module_id']}/pages/devices")
    assert denied.status_code == 404 and denied.headers["cache-control"] == "no-store"
    assert denied.json()["detail"]["code"] == "module_ui_page_not_found"
    assert (
        packages.admin(
            actors, "POST", f"/package-publishers/{bundle['publisher']}/keys/{bundle['key']}/revoke"
        ).status_code
        == 200
    )
    assert not packages.admin(actors, "GET", "/packages/" + package["id"]).json()["current_trust"]
    assert call("alice", "GET", path + "/navigation").json()["modules"] == []
