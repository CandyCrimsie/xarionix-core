"""Signed UI metadata is inert, closed, bounded and bound to the exact API contract."""

import copy
import hashlib
import json
from uuid import uuid4

import httpx
import pytest
from fastapi import HTTPException
from package_helpers import manifest_data
from pydantic import ValidationError

from app.domains.module_gateway.contracts import APIContract
from app.domains.module_sdk.contracts import SDKContract
from app.domains.module_ui.bindings import UIOperation
from app.domains.module_ui.contracts import FormField, UIContract
from app.domains.module_ui.discovery import UIIdentity, projection, revision
from app.domains.packages.archive import verify
from app.domains.packages.codec import PackageError, canonical
from app.domains.packages.schema import Manifest, TrustKey, TrustStore
from app.integrations.keycloak.oidc import OIDCVerifier
from app.main import create_app
from scripts.xpkg import keygen, pack


def manifest():
    value = manifest_data()
    value["permissions"]["definitions"].append(
        {"key": "testnet.objects.create", "description": "Создание", "scope": "company"}
    )
    return Manifest.model_validate(value)


def api():
    return APIContract.model_validate(
        {
            "schema_version": 1,
            "operations": [
                {
                    "id": operation,
                    "method": "POST",
                    "permission": permission,
                    "request": {"kind": "json", "max_bytes": 4096},
                    "response": {"kind": "json", "max_bytes": 65536},
                }
                for operation, permission in (
                    ("objects-read", "testnet.objects.read"),
                    ("objects-create", "testnet.objects.create"),
                )
            ],
        }
    )


def document():
    return {
        "schema_version": 1,
        "module_id": "test-module",
        "namespace": "testnet",
        "package_version": "1.0.0",
        "ui": {"type": "declarative-v1"},
        "groups": [{"id": "testnet.records", "title": {"ru": "Записи", "en": "Records"}, "order": 500}],
        "navigation": [
            {
                "id": "list",
                "group": "infrastructure",
                "title": {"ru": "Объекты", "en": "Objects"},
                "icon": "lucideNetwork",
                "order": 200,
                "page": "list",
                "permission": "testnet.objects.read",
            },
            {
                "id": "form",
                "group": "testnet.records",
                "title": {"ru": "Новая запись", "en": "New record"},
                "icon": "lucideFileText",
                "order": 200,
                "page": "form",
                "permission": "testnet.objects.create",
            },
            {
                "id": "single",
                "group": None,
                "title": {"ru": "Отдельно", "en": "Standalone"},
                "icon": "lucideActivity",
                "order": 350,
                "page": "list",
                "permission": "testnet.objects.read",
            },
        ],
        "slots": [
            {
                "id": "quick-create",
                "slot": "core.module-workspace.actions",
                "title": {"ru": "Создать", "en": "Create"},
                "icon": "lucideBox",
                "page": "form",
                "permission": "testnet.objects.create",
                "order": 200,
            }
        ],
        "pages": [
            {
                "id": "list",
                "title": {"ru": "Объекты", "en": "Objects"},
                "permission": "testnet.objects.read",
                "type": "table",
                "source": "objects-read",
                "columns": [{"key": "name", "title": {"ru": "Имя", "en": "Name"}, "type": "string"}],
            },
            {
                "id": "form",
                "title": {"ru": "Новая запись", "en": "New record"},
                "permission": "testnet.objects.create",
                "type": "form",
                "fields": [
                    {"key": "name", "title": {"ru": "Имя", "en": "Name"}, "type": "text", "required": True}
                ],
                "actions": [
                    {
                        "id": "create",
                        "title": {"ru": "Создать", "en": "Create"},
                        "operation": "objects-create",
                        "permission": "testnet.objects.create",
                    }
                ],
            },
        ],
    }


def test_mixed_navigation_hidden_pages_and_api_only():
    value = UIContract.model_validate(document())
    value.bound(manifest(), api())
    assert len(value.navigation) == 3
    assert len(value.slots) == 1
    assert value.navigation[2].group is None
    assert len(value.digest()) == 64
    hidden = copy.deepcopy(document())
    hidden["navigation"] = []
    UIContract.model_validate(hidden).bound(manifest(), api())
    assert UIContract.model_validate({**hidden, "pages": []}).navigation == []


@pytest.mark.parametrize(
    "mutation",
    [
        lambda v: v.update(schema_version=2),
        lambda v: v.update(javascript="alert(1)"),
        lambda v: v["navigation"][0].update(icon="<svg>"),
        lambda v: v["pages"][0]["columns"].append(v["pages"][0]["columns"][0]),
        lambda v: v["navigation"].append(copy.deepcopy(v["navigation"][0])),
        lambda v: v["pages"][1]["fields"][0].update(type="password"),
        lambda v: v["groups"].extend(copy.deepcopy(v["groups"]) * 12),
    ],
)
def test_closed_contract(mutation):
    value = document()
    mutation(value)
    with pytest.raises((ValidationError, PackageError)):
        UIContract.model_validate(value).bound(manifest(), api())


@pytest.mark.parametrize(
    "mutation,code",
    [
        (lambda v: v["navigation"][0].update(group="administration"), "module_ui_navigation_invalid"),
        (lambda v: v["navigation"][0].update(page="unknown"), "module_ui_page_reference_invalid"),
        (lambda v: v["pages"][0].update(source="objects-create"), "module_ui_operation_invalid"),
        (
            lambda v: v["pages"][1]["actions"][0].update(permission="testnet.objects.read"),
            "module_ui_operation_invalid",
        ),
        (lambda v: v.update(module_id="other-module"), "module_ui_identity_mismatch"),
        (lambda v: v["slots"][0].update(page="unknown"), "module_ui_slot_invalid"),
    ],
)
def test_binding_rejects_cross_module_and_permission_escalation(mutation, code):
    value = document()
    mutation(value)
    with pytest.raises(PackageError, match=code):
        UIContract.model_validate(value).bound(manifest(), api())


def test_ui_is_signed_with_existing_inventory(tmp_path):
    payload = tmp_path / "payload"
    (payload / "resources").mkdir(parents=True)
    (payload / "resources" / "module-api-v1.json").write_bytes(canonical(api().model_dump()))
    (payload / "resources" / "module-ui-v1.json").write_bytes(canonical(document()))
    template = tmp_path / "manifest.json"
    template.write_text(json.dumps(manifest_data() | {"permissions": manifest().permissions.model_dump()}))
    private = tmp_path / "private.key"
    public = keygen(private, tmp_path / "public.key")["public_key"]
    output = tmp_path / "module.xpkg"
    pack(payload, template, private, "test-publisher", "test-key", output)
    trust = TrustStore(
        schema_version=1,
        keys=[
            TrustKey(
                publisher_id="test-publisher", key_id="test-key", public_key=public, namespaces=["testnet"]
            )
        ],
    )
    checked = verify(output, trust)
    assert checked.ui_contract is not None
    assert checked.ui_contract["module_id"] == "test-module"
    assert checked.ui_contract == document()
    assert (
        UIContract.model_validate(checked.ui_contract).digest()
        == hashlib.sha256(canonical(document())).hexdigest()
    )


@pytest.mark.parametrize(
    "key",
    [
        "prototype",
        "constructor",
        "__proto__",
        "company_id",
        "actor_id",
        "password",
        "api_key",
        "request_id",
        "otp",
        "installation_generation",
        "access_token",
        "user_id",
        "email.password",
    ],
)
def test_credential_and_context_fields_are_not_bindable(key):
    with pytest.raises(ValidationError):
        FormField(key=key, title={"ru": "Имя", "en": "Name"}, type="text")


@pytest.mark.parametrize(
    "label",
    [
        "Добро\u202e пожаловать",
        "Пароль пользователя",
        "Введите код подтверждения",
        " KEYCLOAK ",
        "Login",
        "OTP",
        "<b>Узел</b>",
        " ",
        "е\u0308",
        "x\u007f",
    ],
)
def test_label_does_not_impersonate_identity_or_supply_markup(label):
    data = document()
    data["navigation"][0]["title"]["ru"] = label
    with pytest.raises(ValidationError):
        UIContract.model_validate(data)


@pytest.mark.parametrize(
    "change",
    [
        {"type": "number", "initial": True},
        {"type": "number", "minimum": -(10**9) - 1},
        {"type": "number", "minimum": 2, "maximum": 1},
        {"type": "number", "minimum": 0, "initial": -1},
        {"type": "boolean", "initial": 1},
        {"type": "select", "options": ["ok", "ok"]},
        {"type": "select", "options": ["A"], "initial": "B"},
        {"type": "select", "options": [""]},
        {"type": "text", "max_length": 5, "initial": "123456"},
        {"type": "textarea", "maximum": 9},
        {"type": "text", "required": 1},
    ],
)
def test_inconsistent_field_properties_fail_before_installation(change):
    with pytest.raises(ValidationError):
        FormField(key="quantity", title={"ru": "Количество", "en": "Quantity"}, **change)


def test_read_only_projection_omits_forms_actions_slots_and_hides_links():
    data = document()
    read = "testnet.objects.read"
    for row in (data["pages"][1], data["navigation"][1], data["slots"][0]):
        row["permission"] = read
    data["pages"][0]["actions"] = [data["pages"][1]["actions"][0]]
    ui = UIContract.model_validate(data)
    ui.bound(manifest(), api())
    identity = UIIdentity(
        module_id=ui.module_id, namespace=ui.namespace, package_sha256="0" * 64, revision="1" * 64
    )
    allowed = projection(ui, identity, frozenset({read}))
    assert allowed and [page.id for page in allowed.pages] == ["list"]
    assert allowed.pages[0].actions == [] and not allowed.slots and not allowed.groups
    assert [entry.id for entry in allowed.navigation] == ["list", "single"]
    assert "objects-create" not in allowed.model_dump_json()
    assert projection(ui, identity, frozenset()) is None
    with pytest.raises(HTTPException) as error:
        UIOperation.resolve(identity.revision, allowed.pages, "objects-create")
    assert error.value.status_code == 403


def test_revision_changes_on_update_and_rollback():
    seed = ["a" * 64, "b" * 64, "c" * 64, 1, 1]
    original = revision(*seed)
    for index in range(len(seed)):
        different = seed.copy()
        different[index] = "f" * 64 if index < 3 else 2
        assert revision(*different) != original


def test_signed_sdk_binding_matches_controls_columns_and_types():
    obj = {"type": "object", "properties": {}, "required": [], "additionalProperties": False}
    field = {"name": {"type": "string", "maxLength": 100}}
    row = obj | {"properties": field, "required": ["name"]}
    table = obj | {
        "properties": {"items": {"type": "array", "maxItems": 100, "items": row}},
        "required": ["items"],
    }
    sdk = SDKContract(
        schema_version=1,
        module_id="test-module",
        namespace="testnet",
        package_version="1.0.0",
        gateway_protocol="module-gateway-poll-v1",
        api_contract=api(),
        schemas={
            "objects-read": {"request": obj, "response": table},
            "objects-create": {"request": row, "response": obj},
        },
    )
    data = document()
    data["pages"][1]["fields"][0]["max_length"] = 100
    UIContract.model_validate(data).bound(manifest(), api(), sdk)
    data["pages"][1]["fields"][0]["max_length"] = 101
    with pytest.raises(PackageError, match="module_ui_sdk_field_invalid"):
        UIContract.model_validate(data).bound(manifest(), api(), sdk)
    data["pages"][0]["columns"][0]["type"] = "number"
    with pytest.raises(PackageError, match="module_ui_sdk_column_invalid"):
        UIContract.model_validate(data).bound(manifest(), api(), sdk)


def test_form_binding_does_not_permit_hidden_properties_or_missing_required_fields():
    ui = UIContract.model_validate(document())
    operation = UIOperation.resolve("1" * 64, ui.pages, "objects-create")
    operation.check_request({"name": "A"})
    for body in (
        {},
        {"name": ""},
        {"name": "A", "company_id": str(uuid4())},
        {"name": False},
        {"name": "A" * 513},
    ):
        with pytest.raises(HTTPException) as error:
            operation.check_request(body)
        assert error.value.status_code == 422


def test_output_bounds_and_nested_company_ids_are_verified_by_core():
    company = uuid4()
    operation = UIOperation.resolve("1" * 64, UIContract.model_validate(document()).pages, "objects-read")
    operation.check_response({"items": [{"name": "A", "company_id": str(company)}]}, {}, company)
    for result in (
        {"items": [{"name": True}]},
        {"items": [{"name": "A", "company_id": str(uuid4())}]},
        {"items": [{"name": "A", "constructor": "x"}]},
        {"items": [{"name": "N"}] * 101},
        {"items": [{"name": "A" * 4097}]},
        {"items": [{"name": {"child": False}}]},
        {"items": [{"other": "A"}]},
        {"items": "bad"},
        {"items": [], "extra": {"company_id": str(uuid4())}},
    ):
        with pytest.raises(ValueError):
            operation.check_response(result, {}, company)


async def test_ui_routes_have_typed_openapi_and_reject_nonhuman_tokens(settings, provider):
    app = create_app(settings)
    specs = app.openapi()
    for route, model in [
        ("navigation", "UIProjection"),
        ("modules/{module_id}/pages/{page_id}", "PageProjection"),
    ]:
        responses = specs["paths"]["/api/v1/companies/{company_id}/ui/" + route]["get"]["responses"]
        assert (
            responses["200"]["content"]["application/json"]["schema"]["$ref"]
            == "#/components/schemas/" + model
        )
    async with (
        httpx.AsyncClient(transport=httpx.MockTransport(provider.handle)) as oidc,
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=settings.public_url) as client,
    ):
        app.state.oidc = OIDCVerifier(settings, oidc)
        for purpose in ("machine", "deployment", "gateway"):
            headers = {"Authorization": "Bearer " + provider.token(xarionix_principal=purpose)}
            for path in ("navigation", "modules/test-module/pages/list"):
                result = await client.get(f"/api/v1/companies/{uuid4()}/ui/" + path, headers=headers)
                assert result.status_code == 401 and result.headers["cache-control"] == "no-store"
