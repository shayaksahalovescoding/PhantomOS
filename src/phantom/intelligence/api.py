"""FastAPI router for `/v1/intel/*`."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Query
from pydantic import BaseModel, ConfigDict, Field

from ..core.services import Services
from .center import IntelligenceCenter


class IntelSyncBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    sources: list[str] = Field(default_factory=lambda: ["cisa_kev"])


class IntelImportBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source: str
    path: str


def build_intelligence_center(svc: Services) -> IntelligenceCenter:
    center = IntelligenceCenter(
        db=svc.db,
        config=svc.config,
        settings=svc.extra.get("settings"),
        audit=svc.audit,
        catalog_provider=lambda: svc.extra.get("registry"),
    )
    svc.register("intelligence", center)
    return center


def make_router(svc: Services) -> APIRouter:
    router = APIRouter(prefix="/v1/intel", tags=["intelligence"])
    center: IntelligenceCenter = svc.extra.get("intelligence") or build_intelligence_center(svc)

    @router.get("/sources")
    async def list_sources() -> list[dict[str, Any]]:
        return center.sources()

    @router.post("/sync")
    async def sync_sources(body: IntelSyncBody) -> dict[str, Any]:
        return await center.sync(body.sources)

    @router.post("/import")
    async def import_dataset(body: IntelImportBody) -> dict[str, Any]:
        return center.import_file(body.source, body.path)

    @router.get("/search")
    async def search_intel(
        q: str = Query(default=""),
        source: str | None = Query(default=None),
        limit: int = Query(default=20, ge=1, le=200),
    ) -> list[dict[str, Any]]:
        return center.search(q, source=source, limit=limit)

    @router.get("/cve/{cve_id}")
    async def get_cve(cve_id: str) -> dict[str, Any]:
        return center.get_cve(cve_id)

    @router.get("/attack/{technique_id}")
    async def get_attack(technique_id: str) -> dict[str, Any]:
        return center.get_attack(technique_id)

    return router
