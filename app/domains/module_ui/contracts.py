"""Closed V1 UI grammar bound to the signed package and API operation contract."""

import hashlib
import re
import unicodedata
import zipfile
from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import AfterValidator, Field, model_validator

from app.domains.module_gateway.contracts import APIContract
from app.domains.module_sdk.contracts import SDKContract
from app.domains.packages.codec import PackageError, canonical, load_json
from app.domains.packages.schema import Manifest, Namespace, Strict

UI_RESOURCE = "payload/resources/module-ui-v1.json"
RESERVED_IDS = frozenset(
    {"admin", "administration", "core", "login", "auth", "profile", "account", "identity"}
)
FORBIDDEN_KEYS = frozenset({"constructor", "prototype", "__proto__"})
CONTEXT_KEYS = frozenset(
    {
        "actor_id",
        "company_id",
        "installation_id",
        "request_id",
        "user_id",
        "deployment_generation",
        "installation_generation",
        "deadline",
        "permission",
        "operation_id",
        "module_id",
        "context",
    }
)
RESERVED_LABELS = frozenset(
    {
        "xarionix",
        "xarionix core",
        "keycloak",
        "администрирование",
        "administration",
        "platform admin",
        "вход",
        "войти",
        "вход в систему",
        "авторизация",
        "log in",
        "login",
        "sign in",
        "профиль",
        "profile",
    }
)
CREDENTIAL = re.compile(
    r"парол|секретн(?:ый|ого) ключ|код подтверждения|одноразов\w* код|токен|"
    r"password|passcode|passphrase|token|secret|credential|(?:^|\W)(?:otp|mfa|2fa|pin)(?:$|\W)|private key"
)


def safe_text(value: str) -> str:
    if (
        not value.strip()
        or unicodedata.normalize("NFC", value) != value
        or any(unicodedata.category(c) in {"Cf", "Cc", "Cs", "Zl", "Zp"} for c in value)
        or "<" in value
        or ">" in value
    ):
        raise ValueError("invalid_ui_text")
    folded = " ".join(unicodedata.normalize("NFKC", value).casefold().split())
    if folded in RESERVED_LABELS or CREDENTIAL.search(folded):
        raise ValueError("reserved_ui_text")
    return value


def safe_key(value: str) -> str:
    if value in FORBIDDEN_KEYS:
        raise ValueError("unsafe_ui_key")
    return value


def allowed_route(value: str) -> str:
    if value in RESERVED_IDS:
        raise ValueError("reserved_ui_route")
    return value


Identifier = Annotated[str, Field(pattern=r"^[a-z][a-z0-9-]{0,62}$", max_length=63)]
RouteID = Annotated[Identifier, AfterValidator(allowed_route)]
Key = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]{0,39}$", max_length=40), AfterValidator(safe_key)]
GroupID = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]{0,39}\.[a-z][a-z0-9-]{0,39}$", max_length=81)]
Label = Annotated[str, Field(min_length=1, max_length=80), AfterValidator(safe_text)]
Number = Annotated[int, Field(ge=-(10**9), le=10**9, strict=True)]
Permission = Annotated[
    str, Field(pattern=r"^[a-z][a-z0-9_]*\.[a-z][a-z0-9_.]*\.[a-z][a-z0-9_]*$", max_length=120)
]
BUILTIN_GROUPS = frozenset({"infrastructure", "modules"})
ICONS = frozenset(
    {
        "lucideActivity",
        "lucideBox",
        "lucideBuilding2",
        "lucideCable",
        "lucideCircleHelp",
        "lucideClipboard",
        "lucideFileText",
        "lucideList",
        "lucideNetwork",
        "lucidePackage",
        "lucideRadioTower",
        "lucideServer",
        "lucideTable",
        "lucideWrench",
    }
)


class Text(Strict):
    ru: Label
    en: Label


class UIType(Strict):
    type: Literal["declarative-v1"]


class Group(Strict):
    id: GroupID
    title: Text
    order: int = Field(default=500, ge=100, le=900, strict=True)


class Navigation(Strict):
    id: Identifier
    group: str | None = Field(default=None, max_length=81)
    title: Text
    icon: str = Field(max_length=32)
    order: int = Field(default=500, ge=100, le=900, strict=True)
    page: RouteID
    permission: Permission


class Slot(Strict):
    id: Identifier
    slot: Literal["core.module-workspace.actions"]
    title: Text
    icon: str = Field(max_length=32)
    page: RouteID
    permission: Permission
    order: int = Field(default=500, ge=100, le=900, strict=True)


class Column(Strict):
    key: Key
    title: Text
    type: Literal["string", "number", "boolean", "date", "status"]


class FormField(Strict):
    key: Key
    title: Text
    description: Text | None = None
    type: Literal["text", "textarea", "number", "boolean", "select"]
    required: bool = False
    max_length: int | None = Field(default=None, ge=1, le=512, strict=True)
    options: list[Label] = Field(default_factory=list, max_length=24)
    minimum: Number | None = None
    maximum: Number | None = None
    initial: str | Number | bool | None = None

    def accepts(self, value: Any) -> bool:
        if self.type == "number":
            return type(value) in (int, float) and (
                self.minimum if self.minimum is not None else -(10**9)
            ) <= value <= (self.maximum if self.maximum is not None else 10**9)
        if self.type == "boolean":
            return isinstance(value, bool)
        if not isinstance(value, str) or len(value) > (self.max_length or 512):
            return False
        if self.required and not value.strip():
            return False
        return self.type != "select" or value in self.options

    @model_validator(mode="after")
    def valid_options(self) -> "FormField":
        if (
            self.key in CONTEXT_KEYS
            or CREDENTIAL.search(self.key.replace("_", " "))
            or self.key in {"login", "identity", "session", "authorization", "cookie", "key"}
            or self.key.endswith("_key")
        ):
            raise ValueError("reserved_form_field")
        if self.type == "select" and (not self.options or len(set(self.options)) != len(self.options)):
            raise ValueError("invalid_select_options")
        if self.type != "select" and self.options:
            raise ValueError("unexpected_options")
        if self.type not in {"text", "textarea"} and self.max_length is not None:
            raise ValueError("unexpected_length")
        if self.type != "number" and (self.minimum is not None or self.maximum is not None):
            raise ValueError("unexpected_number_bounds")
        if self.minimum is not None and self.maximum is not None and self.minimum > self.maximum:
            raise ValueError("invalid_number_bounds")
        if self.initial is not None and not self.accepts(self.initial):
            raise ValueError("invalid_initial_value")
        if isinstance(self.initial, str) and self.initial:
            safe_text(self.initial)
        return self


class Action(Strict):
    id: Identifier
    title: Text
    operation: Identifier
    permission: Permission
    confirmation: Literal["none", "required"] = "none"
    on_success: Literal["refresh", "stay"] = "refresh"


class Page(Strict):
    id: RouteID
    title: Text
    description: Text | None = None
    permission: Permission
    type: Literal["table", "details", "form"]
    source: Identifier | None = None
    columns: list[Column] = Field(default_factory=list, max_length=16)
    fields: list[FormField] = Field(default_factory=list, max_length=24)
    actions: list[Action] = Field(default_factory=list, max_length=8)
    details_page: RouteID | None = None

    @model_validator(mode="after")
    def shape(self) -> "Page":
        if self.type in {"table", "details"} and (self.source is None or not self.columns or self.fields):
            raise ValueError("invalid_read_page")
        if self.type == "form" and (not self.fields or self.columns or self.source is not None):
            raise ValueError("invalid_form_page")
        if self.type == "details" and self.actions:
            raise ValueError("details_read_only")
        if self.type != "table" and self.details_page is not None:
            raise ValueError("invalid_details_link")
        if len({c.key for c in self.columns}) != len(self.columns):
            raise ValueError("duplicate_column")
        if len({f.key for f in self.fields}) != len(self.fields):
            raise ValueError("duplicate_field")
        if len({a.id for a in self.actions}) != len(self.actions):
            raise ValueError("duplicate_action")
        return self


class UIContract(Strict):
    schema_version: Literal[1]
    module_id: RouteID
    namespace: Annotated[Namespace, AfterValidator(allowed_route)]
    package_version: str = Field(max_length=120)
    ui: UIType
    groups: list[Group] = Field(default_factory=list, max_length=12)
    navigation: list[Navigation] = Field(default_factory=list, max_length=48)
    slots: list[Slot] = Field(default_factory=list, max_length=8)
    pages: list[Page] = Field(default_factory=list, max_length=48)

    @model_validator(mode="after")
    def unique(self) -> "UIContract":
        if any(
            len({item.id for item in values}) != len(values)
            for values in (self.groups, self.navigation, self.slots, self.pages)
        ):
            raise ValueError("duplicate_ui_id")
        return self

    def bound(self, manifest: Manifest, api: APIContract | None, sdk: SDKContract | None = None) -> None:
        if (
            self.module_id != manifest.module.id
            or self.namespace != manifest.permissions.namespace
            or self.package_version != manifest.module.version
            or manifest.module.type != "standard"
        ):
            raise PackageError("module_ui_identity_mismatch")
        if api is None:
            raise PackageError("module_ui_api_required")
        api.bound(manifest)
        if sdk:
            sdk.bound(manifest, api)
        declared = {p.key for p in manifest.permissions.definitions}
        operations = {o.id: o for o in api.operations}
        groups = {g.id for g in self.groups}
        pages = {p.id: p for p in self.pages}
        actions = {a.operation for p in self.pages for a in p.actions}
        table_sources = {p.source for p in self.pages if p.type == "table"}
        detail_sources = {p.source for p in self.pages if p.type == "details"}
        if table_sources & detail_sources or actions & (table_sources | detail_sources):
            raise PackageError("module_ui_operation_invalid")
        if any(not g.id.startswith(self.namespace + ".") for g in self.groups):
            raise PackageError("module_ui_group_owner_invalid")
        for nav in self.navigation:
            if nav.icon not in ICONS or (
                nav.group not in BUILTIN_GROUPS and nav.group not in groups and nav.group is not None
            ):
                raise PackageError("module_ui_navigation_invalid")
            page = pages.get(nav.page)
            if page is None or nav.permission != page.permission:
                raise PackageError("module_ui_page_reference_invalid")
        for slot in self.slots:
            page = pages.get(slot.page)
            if slot.icon not in ICONS or page is None or slot.permission != page.permission:
                raise PackageError("module_ui_slot_invalid")
        for page in self.pages:
            if page.permission not in declared or not page.permission.startswith(self.namespace + "."):
                raise PackageError("module_ui_permission_invalid")
            if page.source and (
                page.source not in operations
                or operations[page.source].permission != page.permission
                or not page.permission.endswith(".read")
            ):
                raise PackageError("module_ui_operation_invalid")
            if page.details_page and (
                page.details_page not in pages or pages[page.details_page].type != "details"
            ):
                raise PackageError("module_ui_page_reference_invalid")
            for action in page.actions:
                operation = operations.get(action.operation)
                if (
                    operation is None
                    or operation.permission != action.permission
                    or action.permission not in declared
                ):
                    raise PackageError("module_ui_operation_invalid")
            if page.type == "form" and not page.actions:
                raise PackageError("module_ui_form_action_required")
            if sdk:
                check_sdk_page(page, sdk)

    def document(self) -> dict[str, Any]:
        # Preserve omitted defaults, including inside nested controls. ID and digest
        # must refer to the exact canonical resource in the signed inventory.
        return self.model_dump(exclude_unset=True)

    def digest(self) -> str:
        return hashlib.sha256(canonical(self.document())).hexdigest()


def check_sdk_page(page: Page, sdk: SDKContract) -> None:
    """Only direct properties in the signed SDK schema can be bound; no JSONPath."""

    def compatible(kind: str, schema: dict[str, Any]) -> bool:
        if kind == "number":
            return schema.get("type") in {"integer", "number"}
        if kind == "boolean":
            return schema.get("type") == "boolean"
        return schema.get("type") == "string"

    if page.source:
        schemas = sdk.schemas[page.source]
        request, response = schemas["request"], schemas["response"]
        details = page.type == "details"
        if details:
            if not compatible("string", request.get("properties", {}).get("id", {})) or set(
                request.get("required", [])
            ) - {"id"}:
                raise PackageError("module_ui_sdk_request_invalid")
        elif request.get("required"):
            raise PackageError("module_ui_sdk_request_invalid")
        container = "item" if details else "items"
        data = response.get("properties", {}).get(container, {})
        if container not in response.get("required", []):
            raise PackageError("module_ui_sdk_response_invalid")
        if not details:
            if data.get("type") != "array" or data["maxItems"] > 100:
                raise PackageError("module_ui_sdk_response_invalid")
            data = data["items"]
        if data.get("type") != "object":
            raise PackageError("module_ui_sdk_response_invalid")
        properties = data.get("properties", {})
        if len(properties) > 40 or any(
            not re.fullmatch(r"[a-z][a-z0-9_]{0,39}", key)
            or key in FORBIDDEN_KEYS
            or prop["type"] in {"object", "array"}
            or prop.get("maxLength", 0) > 4096
            for key, prop in properties.items()
        ):
            raise PackageError("module_ui_sdk_response_invalid")
        if page.details_page and (
            "id" not in data.get("required", [])
            or not compatible("string", properties.get("id", {}))
            or properties["id"]["maxLength"] > 120
        ):
            raise PackageError("module_ui_sdk_row_id_invalid")
        for column in page.columns:
            if not compatible(column.type, properties.get(column.key, {})):
                raise PackageError("module_ui_sdk_column_invalid")

    for action in page.actions:
        request = sdk.schemas[action.operation]["request"]
        required = {field.key for field in page.fields if field.required}
        if not set(request.get("required", [])) <= required:
            raise PackageError("module_ui_sdk_request_invalid")
        for field in page.fields:
            prop = request.get("properties", {}).get(field.key, {})
            if not compatible(field.type, prop):
                raise PackageError("module_ui_sdk_field_invalid")
            if field.type in {"text", "textarea"} and (field.max_length or 512) > prop["maxLength"]:
                raise PackageError("module_ui_sdk_field_invalid")
            if field.type == "select" and any(
                len(option) > prop["maxLength"] or ("enum" in prop and option not in prop["enum"])
                for option in field.options
            ):
                raise PackageError("module_ui_sdk_field_invalid")
            if field.type == "number" and (
                ("minimum" in prop and (field.minimum is None or field.minimum < prop["minimum"]))
                or ("maximum" in prop and (field.maximum is None or field.maximum > prop["maximum"]))
            ):
                raise PackageError("module_ui_sdk_field_invalid")


def read_contract(
    path: Path, manifest: Manifest, api: APIContract | None, sdk: SDKContract | None = None
) -> UIContract | None:
    if UI_RESOURCE not in {artifact.path for artifact in manifest.artifacts}:
        return None
    from app.domains.packages.archive import read_member

    try:
        with zipfile.ZipFile(path) as archive:
            raw = read_member(archive, UI_RESOURCE, 65536)
        artifact = next(a for a in manifest.artifacts if a.path == UI_RESOURCE)
        if len(raw) != artifact.size or hashlib.sha256(raw).hexdigest() != artifact.sha256:
            raise PackageError("module_ui_inventory_mismatch")
        data = load_json(raw, 65536)
        if raw != canonical(data):
            raise PackageError("module_ui_not_canonical")
        value = UIContract.model_validate(data)
        value.bound(manifest, api, sdk)
        if value.digest() != artifact.sha256:
            raise PackageError("module_ui_inventory_mismatch")
        return value
    except (ValueError, KeyError, TypeError) as error:
        if isinstance(error, PackageError):
            raise
        raise PackageError("module_ui_invalid") from None
