"""Rebuild active-code authority from immutable records and current company rights."""

import hashlib
from typing import Literal
from uuid import UUID

from sqlalchemy import select

from app.core.access import Context, fail
from app.domains.installations.model import (
    ModuleInstallation,
    ModuleInstallationHistory,
    ModuleInstallOperation,
    ModuleInstallPlan,
)
from app.domains.module_gateway.contracts import APIContract
from app.domains.module_sdk.contracts import SDKContract
from app.domains.module_sdk.model import ModuleSDKContract
from app.domains.packages.codec import canonical
from app.domains.packages.model import ModulePackage
from app.domains.packages.schema import Manifest, Strict
from app.domains.rbac.authorization import effective

from .contracts import Group, Navigation
from .custom import RESOURCE, CustomPage, CustomUI
from .discovery import UIIdentity, available, revision
from .model import CustomUIContract


class IsolatedModule(UIIdentity):
    runtime: Literal["isolated-web-v1"] = "isolated-web-v1"
    bridge_version: Literal[1] = 1
    groups: list[Group]
    navigation: list[Navigation]
    pages: list[CustomPage]


class Catalog(Strict):
    company_id: UUID
    modules: list[IsolatedModule]


async def approved(ctx: Context, inst: ModuleInstallation, row: CustomUIContract) -> bool:
    plan = await ctx.session.scalar(
        select(ModuleInstallPlan)
        .join(ModuleInstallOperation, ModuleInstallOperation.plan_id == ModuleInstallPlan.id)
        .join(ModuleInstallationHistory, ModuleInstallationHistory.operation_id == ModuleInstallOperation.id)
        .where(
            ModuleInstallationHistory.installation_id == inst.id,
            ModuleInstallationHistory.package_id == inst.package_id,
            ModuleInstallationHistory.generation == inst.generation,
            ModuleInstallationHistory.state == "installed_enabled",
            ModuleInstallPlan.state == "applied",
        )
    )
    return bool(
        plan
        and plan.approval
        and plan.approval.get("custom_ui_sha256") == row.sha256
        and plan.approval.get("digest") == plan.digest
        and plan.body.get("custom_ui", {}).get("sha256") == row.sha256
    )


def filtered(
    ui: CustomUI, api: APIContract, permissions: frozenset[str], identity: UIIdentity
) -> IsolatedModule | None:
    allowed = {op.id for op in api.operations if op.permission in permissions}
    pages = []
    for page in ui.pages:
        ops = [op for op in page.operations if op.id in allowed]
        if ops and page.permission in permissions:
            pages.append(page.model_copy(update={"operations": ops}))
    if not pages:
        return None
    ids = {page.id for page in pages}
    links = [link for link in ui.navigation if link.page in ids]
    groups = {link.group for link in links}
    return IsolatedModule(
        **identity.model_dump(),
        pages=pages,
        navigation=links,
        groups=[g for g in ui.groups if g.id in groups],
    )


async def catalog(ctx: Context, company_id: UUID, module_id: str | None = None) -> Catalog:
    decision = await effective(ctx, company_id)
    result = Catalog(company_id=company_id, modules=[])
    if not ctx.config.custom_asset_origin:
        return result
    query = (
        select(ModuleInstallation, ModulePackage, CustomUIContract, ModuleSDKContract)
        .join(ModulePackage, ModulePackage.id == ModuleInstallation.package_id)
        .join(CustomUIContract, CustomUIContract.package_id == ModulePackage.id)
        .join(ModuleSDKContract, ModuleSDKContract.package_id == ModulePackage.id)
        .where(
            ModuleInstallation.status == "installed_enabled",
            ModuleInstallation.module_type == "standard",
            ModuleInstallation.module_id.in_(ctx.config.custom_modules),
            ModuleInstallation.namespace.in_({p.partition(".")[0] for p in decision.permissions} - {"core"}),
        )
        .order_by(ModuleInstallation.module_id)
        .limit(129)
    )
    if module_id:
        query = query.where(ModuleInstallation.module_id == module_id)
    rows = (await ctx.session.execute(query)).all()
    if len(rows) > 128:
        fail(503, "module_ui_catalog_limit")
    for inst, pkg, row, sdk in rows:
        active = await available(ctx, inst, pkg)
        if not active or not await approved(ctx, inst, row):
            continue
        runtime, contract = active
        manifest = Manifest.model_validate(pkg.manifest)
        ui = CustomUI.model_validate(row.document)
        api = APIContract.model_validate(contract.document)
        metadata = SDKContract.model_validate(sdk.document)
        metadata.bound(manifest, api)
        # Signed raw resource hashes can differ from canonical DB digests (e.g. trailing LF).
        # bind() checks the former. Verify the canonical records independently below.
        ui.bind(manifest, api, metadata, None)
        if (
            hashlib.sha256(canonical(pkg.manifest)).hexdigest() != pkg.manifest_sha256
            or hashlib.sha256(canonical(row.document)).hexdigest() != row.sha256
            or not any(a.path == RESOURCE and a.sha256 == row.sha256 for a in manifest.artifacts)
            or metadata.digest() != sdk.sha256
            or api.digest() != contract.sha256
            or inst.publisher_id != pkg.publisher_id
            or inst.module_id != ui.module_id
            or inst.namespace != ui.namespace
            or pkg.version != ui.package_version
        ):
            fail(409, "custom_ui_binding_changed")
        key = revision(pkg.package_sha256, contract.sha256, row.sha256, inst.generation, runtime.generation)
        scope = hashlib.sha256(
            canonical([key, str(inst.id), str(decision.member.id), sorted(decision.permissions)])
        ).hexdigest()
        value = filtered(
            ui,
            api,
            decision.permissions,
            UIIdentity(
                module_id=inst.module_id,
                namespace=inst.namespace,
                package_sha256=pkg.package_sha256,
                revision=scope,
            ),
        )
        if value:
            result.modules.append(value)
    return result
