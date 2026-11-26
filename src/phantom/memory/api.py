"""FastAPI router for `/v1/memory`."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Query
from pydantic import BaseModel, ConfigDict, Field

from ..core.services import Services
from .store import MemoryStore


class MemoryCreateBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    category: str
    content: str
    source: str = ""
    source_type: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    conflicts_with: list[str] = Field(default_factory=list)
    superseded_by: str | None = None


class MemoryUpdateBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    content: str | None = None
    category: str | None = None
    metadata: dict[str, Any] | None = None
    conflicts_with: list[str] | None = None
    superseded_by: str | None = None
    clear_superseded: bool = False


def build_memory_store(svc: Services, *, embedder: Any = None) -> MemoryStore:
    store = MemoryStore(
        db=svc.db,
        embedder=embedder,
        embedder_provider=lambda: svc.extra.get("models"),
        audit=svc.audit,
        events=svc.events,
    )
    svc.register("memory", store)
    return store


def make_router(svc: Services) -> APIRouter:
    router = APIRouter(prefix="/v1/memory", tags=["memory"])
    store: MemoryStore = svc.extra.get("memory") or build_memory_store(svc)

    @router.get("/search")
    async def search_memory(
        q: str = Query(default=""),
        category: str | None = Query(default=None),
        limit: int = Query(default=20, ge=1, le=200),
        include_superseded: bool = Query(default=False),
    ) -> list[dict[str, Any]]:
        return await store.asearch(q, category=category, limit=limit, include_superseded=include_superseded)

    @router.get("/export")
    async def export_memory(include_deleted: bool = Query(default=False)) -> dict[str, Any]:
        return store.export_json(include_deleted=include_deleted)

    @router.post("/import")
    async def import_memory(body: dict[str, Any]) -> dict[str, int]:
        return store.import_json(body)

    @router.get("/stats")
    async def memory_stats() -> dict[str, Any]:
        return store.stats()

    @router.post("/reindex")
    async def reindex_pending(limit: int = Query(default=100, ge=1, le=1000)) -> dict[str, int]:
        return await store.areindex_pending(limit=limit)

    @router.post("")
    async def add_memory(body: MemoryCreateBody) -> dict[str, Any]:
        entry = await store.aadd(
            body.category,
            body.content,
            source=body.source,
            source_type=body.source_type,
            metadata=body.metadata,
            conflicts_with=body.conflicts_with,
            superseded_by=body.superseded_by,
        )
        return entry.model_dump(mode="json")

    @router.put("/{entry_id}")
    async def update_memory(entry_id: str, body: MemoryUpdateBody) -> dict[str, Any]:
        entry = await store.aupdate(
            entry_id,
            content=body.content,
            category=body.category,
            metadata=body.metadata,
            conflicts_with=body.conflicts_with,
            superseded_by=body.superseded_by,
            clear_superseded=body.clear_superseded,
        )
        return entry.model_dump(mode="json")

    @router.delete("/{entry_id}")
    async def delete_memory(entry_id: str, hard: bool = Query(default=False)) -> dict[str, Any]:
        store.delete(entry_id, hard=hard)
        return {"deleted": True, "id": entry_id, "hard": hard}

    return router
