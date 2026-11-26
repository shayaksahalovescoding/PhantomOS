"""FastAPI router for `/v1/models` — discovery, pull, GGUF import, routing, telemetry, health, unload."""
from __future__ import annotations

import asyncio
import logging
from typing import Any
from urllib.parse import unquote

from fastapi import APIRouter, Depends, Header
from pydantic import BaseModel, ConfigDict

from ..core.auth import check_token, parse_bearer
from ..core.errors import ModelUnavailable, ValidationFailed
from ..core.services import Services, new_id
from .client import is_cloud_model, validate_model_name
from .registry import LoadedModelState
from .router import ModelRouter, build_model_router

log = logging.getLogger(__name__)


class PullModelBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str


class ImportGgufBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    gguf_path: str
    name: str


def _ensure_router(svc: Services) -> ModelRouter:
    existing = svc.extra.get("models")
    if isinstance(existing, ModelRouter):
        return existing
    return build_model_router(svc)


def make_router(svc: Services) -> APIRouter:
    model_router = _ensure_router(svc)

    async def _require_auth(authorization: str | None = Header(default=None)) -> None:
        check_token(parse_bearer(authorization), svc.api_token)

    router = APIRouter(prefix="/v1/models", tags=["models"], dependencies=[Depends(_require_auth)])
    pull_tasks: dict[str, asyncio.Task[Any]] = {}
    svc.extra["model_pull_tasks"] = pull_tasks

    @router.get("")
    async def get_models() -> dict[str, Any]:
        reachable = await model_router.client.available()
        version: str | None = None
        loaded_map: dict[str, LoadedModelState] = {}
        if reachable:
            try:
                version = await model_router.client.version()
                if not model_router._discovered_once:
                    await model_router.refresh()
                loaded_map = {m.name: m for m in await model_router.client.ps()}
            except ModelUnavailable:
                reachable = False
                version = None

        records = model_router.registry.list_models(include_cloud=False, only_present=True)
        return {
            "ollama": {"reachable": reachable, "version": version},
            "models": [r.to_api_dict(loaded_map.get(r.name)) for r in records],
        }

    @router.post("/refresh")
    async def refresh_models() -> dict[str, Any]:
        version = await model_router.client.version()
        discovered_raw = await model_router.client.discover_all()
        excluded_cloud = sum(1 for item in discovered_raw if item.get("is_cloud"))
        records = model_router.registry.sync_discovered(discovered_raw)
        model_router._discovered_once = True
        loaded_map = {m.name: m for m in await model_router.client.ps()}
        svc.events.publish("model.refreshed", count=len(records), excluded_cloud=excluded_cloud)
        svc.audit.append(
            "operator",
            "models_refresh",
            "",
            {"discovered": len(records), "excluded_cloud": excluded_cloud},
        )
        return {
            "ollama": {"reachable": True, "version": version},
            "discovered": len(records),
            "excluded_cloud": excluded_cloud,
            "models": [r.to_api_dict(loaded_map.get(r.name)) for r in records],
        }

    @router.post("/pull")
    async def pull_model(body: PullModelBody) -> dict[str, Any]:
        cleaned = validate_model_name(body.name)
        if is_cloud_model(cleaned):
            raise ValidationFailed(f"cloud model '{cleaned}' is blocked under local-first policy")
        if not await model_router.client.available():
            raise ModelUnavailable("Ollama runtime is unreachable")

        job_id = new_id("pull")
        svc.audit.append("operator", "model_pull_start", cleaned, {"job_id": job_id})
        svc.events.publish("model.pull", job_id=job_id, model=cleaned, status="queued", done=False)

        async def _run_pull() -> None:
            try:
                res = await model_router.client.pull(cleaned, event_bus=svc.events, job_id=job_id)
                model_router.registry.mark_pulled_by_phantom(cleaned, digest=str(res.get("digest") or ""))
                await model_router.refresh()
                svc.audit.append("operator", "model_pull_complete", cleaned, {"job_id": job_id})
            except Exception as exc:
                log.warning("background pull job %s for %s failed: %s", job_id, cleaned, exc)
                svc.audit.append(
                    "operator",
                    "model_pull_failed",
                    cleaned,
                    {"job_id": job_id, "error": str(exc)},
                )
            finally:
                pull_tasks.pop(job_id, None)

        task = asyncio.create_task(_run_pull())
        pull_tasks[job_id] = task
        return {"job_id": job_id, "name": cleaned}

    @router.post("/import")
    async def import_model(body: ImportGgufBody) -> dict[str, Any]:
        # Validate GGUF path & magic header BEFORE contacting Ollama so invalid files return 400 immediately
        res = await model_router.client.import_gguf(
            body.name,
            body.gguf_path,
            event_bus=svc.events,
        )
        model_router.registry.mark_pulled_by_phantom(res["name"], digest=res["digest"])
        try:
            await model_router.refresh()
        except ModelUnavailable:
            pass
        svc.audit.append(
            "operator",
            "model_import",
            res["name"],
            {"gguf_path": body.gguf_path, "digest": res["digest"]},
        )
        return {"name": res["name"], "digest": res["digest"], "status": res["status"]}

    @router.get("/routing")
    async def get_routing() -> dict[str, str]:
        return model_router.registry.get_routing()

    @router.put("/routing")
    async def put_routing(body: dict[str, str | None]) -> dict[str, str]:
        updated = model_router.registry.set_routing(body)
        svc.audit.append("operator", "models_routing_change", "", updated)
        svc.events.publish("model.routing_changed", **updated)
        return updated

    @router.get("/resources")
    async def get_resources() -> dict[str, Any]:
        snap = await model_router.resources.async_snapshot()
        loaded: list[dict[str, Any]] = []
        if await model_router.client.available():
            try:
                loaded = [m.to_api_dict() for m in await model_router.client.ps()]
            except ModelUnavailable:
                loaded = []
        return {
            "gpu": snap.gpu.to_api_dict() if snap.gpu is not None else None,
            "ram": snap.ram.to_api_dict(),
            "loaded": loaded,
        }

    @router.post("/{name:path}/unload")
    async def unload_model(name: str) -> dict[str, Any]:
        decoded = validate_model_name(unquote(name))
        if not await model_router.client.available():
            raise ModelUnavailable("Ollama runtime is unreachable")
        rec = model_router.registry.get(decoded, include_cloud=True, only_present=True)
        if rec is None:
            await model_router.refresh()
            rec = model_router.registry.require(decoded, include_cloud=False)
        elif rec.is_cloud:
            raise ValidationFailed(f"cloud model '{decoded}' cannot be unloaded")

        await model_router.client.unload(decoded, is_embedding=rec.is_embedding)
        model_router.resources.invalidate_cache()
        svc.audit.append("operator", "model_unload", decoded, {})
        svc.events.publish("model.unloaded", model=decoded)
        return {"name": decoded, "unloaded": True}

    @router.post("/{name:path}/health")
    async def health_model(name: str) -> dict[str, Any]:
        decoded = validate_model_name(unquote(name))
        return await model_router.health_probe(decoded)

    return router
