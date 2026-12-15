"""Per-request company and user projection of verified, currently active module UI."""

import hashlib
from datetime import UTC, datetime, timedelta
from typing import Literal
from uuid import UUID

from pydantic import Field
from sqlalchemy import func, select

from app.core.access import Context, fail
from app.domains.deployments.model import DeploymentHost, RuntimeDeployment
from app.domains.deployments.service import trusted
from app.domains.installations.model import ModuleInstallation
from app.domains.module_gateway.contracts import APIContract
from app.domains.module_gateway.model import ModuleAPIContract
from app.domains.module_ui.contracts import (
    UI_RESOURCE,
    Group,
    Navigation,
    Page,
    RouteID,
    Slot,
    UIContract,
)
from app.domains.module_ui.model import ModuleUIContract
from app.domains.packages.codec import canonical
from app.domains.packages.model import ModulePackage
from app.domains.packages.schema import Digest, Manifest, Namespace, Strict
from app.domains.rbac.authorization import effective


class UIIdentity(Strict):
    schema_version: Literal[1] = 1
    module_id: RouteID
    namespace: Namespace
    package_sha256: Digest
    revision: Digest


class ModuleProjection(UIIdentity):
    groups: list[Group] = Field(max_length=12)
    navigation: list[Navigation] = Field(max_length=48)
    slots: list[Slot] = Field(max_length=8)
    pages: list[Page] = Field(max_length=48)


class PageProjection(UIIdentity):
    company_id: UUID
    page: Page


class UIProjection(Strict):
    company_id: UUID
    modules: list[ModuleProjection] = Field(max_length=128)


def revision(package_sha: str, api_sha: str, ui_sha: str, installation_gen: int, runtime_gen: int) -> str:
    value = f"{package_sha}:{api_sha}:{ui_sha}:{installation_gen}:{runtime_gen}"
    return hashlib.sha256(value.encode("ascii")).hexdigest()


async def available(
    ctx: Context, installation: ModuleInstallation, package: ModulePackage
) -> tuple[RuntimeDeployment, ModuleAPIContract] | None:
    if not await trusted(ctx.session, package):
        return None
    if not await ctx.session.scalar(
        select(func.core_module_available(installation.namespace, ctx.config.modules_stale_seconds))
    ):
        return None
    runtime = await ctx.session.get(RuntimeDeployment, installation.id)
    api = await ctx.session.get(ModuleAPIContract, package.id)
    if runtime is None or api is None:
        return None
    host = await ctx.session.get(DeploymentHost, runtime.host_id)
    fresh = datetime.now(UTC) - timedelta(seconds=ctx.config.modules_stale_seconds)
    if (
        host is None
        or host.status != "active"
        or not host.last_seen
        or host.last_seen <= fresh
        or runtime.profile
        not in {"module-api-private-v1", "module-api-stateful-v1", "module-api-postgres-v1"}
        or runtime.package_id != package.id
        or runtime.installation_generation != installation.generation
        or runtime.desired != "running"
        or runtime.observed != "running"
        or runtime.health != "healthy"
        or runtime.generation != runtime.observed_generation
        or runtime.image_digest != runtime.observed_image_digest
        or not runtime.last_ready
        or runtime.last_ready <= fresh
    ):
        return None
    return runtime, api


def verified_ui(
    installation: ModuleInstallation, package: ModulePackage, ui_row: ModuleUIContract, api: ModuleAPIContract
) -> UIContract:
    """Re-establish exact signed inventory binding even when loading a cached DB document."""
    try:
        manifest = Manifest.model_validate(package.manifest)
        ui = UIContract.model_validate(ui_row.document)
        api_contract = APIContract.model_validate(api.document)
        ui.bound(manifest, api_contract)
        artifact = next((a for a in manifest.artifacts if a.path == UI_RESOURCE), None)
        if (
            package.id != installation.package_id
            or package.id != api.package_id
            or package.id != ui_row.package_id
            or package.publisher_id != installation.publisher_id
            or package.module_id != installation.module_id
            or ui.module_id != installation.module_id
            or ui.namespace != installation.namespace
            or ui.package_version != package.version
            or artifact is None
            or artifact.sha256 != ui_row.sha256
            or ui.digest() != ui_row.sha256
            or api_contract.digest() != api.sha256
            or hashlib.sha256(canonical(package.manifest)).hexdigest() != package.manifest_sha256
        ):
            fail(409, "module_ui_contract_binding_changed")
        return ui
    except (ValueError, KeyError, TypeError):
        fail(409, "module_ui_contract_binding_changed")


def visible_pages(ui: UIContract, permissions: frozenset[str]) -> list[Page]:
    """Filter operations before references so a hidden form cannot leak controls via links."""
    visible = []
    for page in ui.pages:
        if page.permission not in permissions:
            continue
        actions = [action for action in page.actions if action.permission in permissions]
        if page.type == "form" and not actions:
            continue
        visible.append(page.model_copy(update={"actions": actions}))
    ids = {page.id for page in visible}
    return [
        page.model_copy(update={"details_page": None}) if page.details_page not in ids else page
        for page in visible
    ]


def projection(ui: UIContract, identity: UIIdentity, permissions: frozenset[str]) -> ModuleProjection | None:
    pages = visible_pages(ui, permissions)
    if not pages:
        return None
    page_ids = {page.id for page in pages}
    navigation = [nav for nav in ui.navigation if nav.page in page_ids]
    group_ids = {nav.group for nav in navigation}
    return ModuleProjection(
        **identity.model_dump(),
        groups=[group for group in ui.groups if group.id in group_ids],
        navigation=navigation,
        slots=[slot for slot in ui.slots if slot.page in page_ids],
        pages=pages,
    )


async def project(ctx: Context, company_id: UUID, module_id: str | None = None) -> UIProjection:
    decision = await effective(ctx, company_id)
    namespaces = {permission.partition(".")[0] for permission in decision.permissions} - {"core"}
    if not namespaces:
        return UIProjection(company_id=company_id, modules=[])
    query = (
        select(ModuleInstallation, ModulePackage, ModuleUIContract)
        .join(ModulePackage, ModulePackage.id == ModuleInstallation.package_id)
        .join(ModuleUIContract, ModuleUIContract.package_id == ModulePackage.id)
        .where(
            ModuleInstallation.status == "installed_enabled",
            ModuleInstallation.module_type == "standard",
            ModuleInstallation.namespace.in_(namespaces),
        )
        .order_by(ModuleInstallation.module_id)
        .limit(129)
    )
    if module_id is not None:
        query = query.where(ModuleInstallation.module_id == module_id)
    installations = (await ctx.session.execute(query)).all()
    if len(installations) > 128:
        fail(503, "module_ui_catalog_limit")
    modules: list[ModuleProjection] = []
    for installation, package, ui_row in installations:
        active = await available(ctx, installation, package)
        if active is None:
            continue
        runtime, api = active
        ui = verified_ui(installation, package, ui_row, api)
        identity = UIIdentity(
            module_id=installation.module_id,
            namespace=installation.namespace,
            package_sha256=package.package_sha256,
            revision=revision(
                package.package_sha256, api.sha256, ui_row.sha256, installation.generation, runtime.generation
            ),
        )
        module = projection(ui, identity, decision.permissions)
        if module is not None:
            modules.append(module)
    return UIProjection(company_id=company_id, modules=modules)
