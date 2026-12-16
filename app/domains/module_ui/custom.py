"""Verification only. Verified assets do not imply permission to serve or execute them."""

import hashlib
from pathlib import Path
from typing import Literal
from zipfile import ZipFile

from pydantic import Field

from app.domains.module_gateway.contracts import API_RESOURCE, APIContract
from app.domains.module_sdk.contracts import SDK_RESOURCE, SDKContract
from app.domains.packages.codec import PackageError, canonical, load_json
from app.domains.packages.schema import Artifact, Digest, Manifest, Namespace, Strict, safe_path

from .contracts import (
    BUILTIN_GROUPS,
    ICONS,
    RESERVED_IDS,
    Group,
    Navigation,
    Permission,
    RouteID,
    Text,
    UIContract,
)

RESOURCE = "payload/resources/module-custom-ui-v1.json"
PREFIX = "payload/frontend/"
MIME = {
    "js": "text/javascript",
    "css": "text/css",
    "html": "text/html",
    "png": "image/png",
    "webp": "image/webp",
    "woff2": "font/woff2",
    "ttf": "font/ttf",
}


def inventory(files: list[Artifact]) -> dict[str, Artifact]:
    assets: dict[str, Artifact] = {}
    total = 0
    names = set()
    for file in files:
        if not file.path.startswith(PREFIX):
            continue
        name = file.path.removeprefix(PREFIX)
        total += file.size
        parts = name.split("/")
        if (
            len(parts) > 6
            or len(name) > 160
            or len(assets) >= 128
            or not 0 < file.size <= 4 * 1024**2
            or total > 16 * 1024**2
            or name.lower() in names
            or parts[-1].count(".") != 1
            or name.rsplit(".", 1)[-1] not in MIME
            or (name.endswith(".html") and name != "index.html")
        ):
            raise PackageError("custom_asset_invalid")
        safe_path(name)
        names.add(name.lower())
        assets[name] = file
    if "index.html" not in assets or not any(name.endswith(".js") for name in assets):
        raise PackageError("custom_entry_missing")
    return assets


class Operation(Strict):
    id: RouteID
    effect: Literal["read", "write", "destructive"]
    confirmation: Text | None = None


class CustomPage(Strict):
    id: RouteID
    title: Text
    permission: Permission
    operations: list[Operation] = Field(min_length=1, max_length=16)


class CustomUI(Strict):
    schema_version: int = Field(ge=1, le=1)
    bridge_version: int = Field(ge=1, le=1)
    runtime: Literal["isolated-web-v1"]
    entrypoint: Literal["index.html"]
    module_id: RouteID
    namespace: Namespace
    package_version: str = Field(max_length=120)
    api_sha256: Digest
    sdk_sha256: Digest
    pages: list[CustomPage] = Field(min_length=1, max_length=48)
    groups: list[Group] = Field(max_length=12)
    navigation: list[Navigation] = Field(max_length=48)

    def bind(self, m: Manifest, api: APIContract, sdk: SDKContract, ui: UIContract | None) -> None:
        api.bound(m)
        sdk.bound(m, api)
        hashes = {a.path: a.sha256 for a in m.artifacts}
        if (
            m.module.type != "standard"
            or self.module_id != m.module.id
            or self.namespace != m.permissions.namespace
            or self.package_version != m.module.version
            or hashes.get(API_RESOURCE) != self.api_sha256
            or hashes.get(SDK_RESOURCE) != self.sdk_sha256
        ):
            raise PackageError("custom_binding_invalid")
        inventory(m.artifacts)
        for items in (
            [x.id for x in self.pages] + ([x.id for x in ui.pages] if ui else []),
            [x.id for x in self.groups] + ([x.id for x in ui.groups] if ui else []),
            [x.id for x in self.navigation] + ([x.id for x in ui.navigation] if ui else []),
        ):
            if len(set(items)) != len(items):
                raise PackageError("custom_duplicate_id")
        reserved = RESERVED_IDS | {"system", "xarionix-core"}
        if (
            self.namespace in reserved
            or self.module_id in reserved
            or any(item.id in reserved for item in self.pages)
            or any(link.id in reserved for link in self.navigation)
            or any(g.id.rsplit(".", 1)[-1] in reserved for g in self.groups)
        ):
            raise PackageError("custom_reserved_id")
        groups = {g.id for g in self.groups}
        if any(not g.startswith(self.namespace + ".") for g in groups):
            raise PackageError("custom_group_invalid")
        pages = {p.id: p.permission for p in self.pages}
        for link in self.navigation:
            if (
                link.icon not in ICONS
                or pages.get(link.page) != link.permission
                or (link.group is not None and link.group not in groups and link.group not in BUILTIN_GROUPS)
            ):
                raise PackageError("custom_link_invalid")
        permissions = {o.id: o.permission for o in api.operations}
        effects: dict[str, Operation] = {}
        for page in self.pages:
            if len({o.id for o in page.operations}) != len(page.operations) or page.permission not in {
                permissions.get(o.id) for o in page.operations
            }:
                raise PackageError("custom_page_invalid")
            for op in page.operations:
                if (
                    op.id not in permissions
                    or effects.setdefault(op.id, op) != op
                    or (op.effect != "read" and not op.confirmation)
                ):
                    raise PackageError("custom_operation_invalid")


def read_custom(
    path: Path, m: Manifest, api: APIContract | None, sdk: SDKContract | None, ui: UIContract | None
) -> CustomUI | None:
    from app.domains.packages.archive import read_member

    resource = next((a for a in m.artifacts if a.path == RESOURCE), None)
    if resource is None:
        if any(a.path.startswith(PREFIX) for a in m.artifacts):
            raise PackageError("custom_declaration_required")
        return None
    if not api or not sdk:
        raise PackageError("custom_sdk_required")
    with ZipFile(path) as archive:
        raw = read_member(archive, RESOURCE, 65536)
    try:
        data = load_json(raw, 65536)
        if canonical(data) != raw or hashlib.sha256(raw).hexdigest() != resource.sha256:
            raise PackageError("custom_integrity_invalid")
        contract = CustomUI.model_validate(data)
        contract.bind(m, api, sdk, ui)
        return contract
    except PackageError:
        raise
    except (ValueError, TypeError, KeyError) as exc:
        raise PackageError("custom_contract_invalid") from exc
