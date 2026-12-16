"""Human-only, uncached company UI discovery. No package resource URLs are exposed."""

from uuid import UUID

from fastapi import APIRouter

from app.api.v1.dependencies import Ctx
from app.core.access import fail
from app.domains.module_ui.contracts import RouteID
from app.domains.module_ui.discovery import PageProjection, UIProjection, project
from app.domains.module_ui.isolated import Catalog, catalog

router = APIRouter(prefix="/api/v1/companies/{company_id}/ui", tags=["module-ui"])


@router.get("/navigation")
async def navigation(company_id: UUID, ctx: Ctx) -> UIProjection:
    return await project(ctx, company_id)


@router.get("/modules/{module_id}/pages/{page_id}")
async def page(company_id: UUID, module_id: RouteID, page_id: RouteID, ctx: Ctx) -> PageProjection:
    catalog = await project(ctx, company_id, module_id)
    for module in catalog.modules:
        for value in module.pages:
            if value.id == page_id:
                return PageProjection(
                    company_id=company_id,
                    module_id=module.module_id,
                    namespace=module.namespace,
                    package_sha256=module.package_sha256,
                    revision=module.revision,
                    page=value,
                )
    fail(404, "module_ui_page_not_found")


@router.get("/isolated")
async def isolated_navigation(company_id: UUID, ctx: Ctx) -> Catalog:
    return await catalog(ctx, company_id)
