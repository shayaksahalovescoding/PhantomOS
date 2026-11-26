"""FastAPI router and service builder for PHANTOM Orchestrator (/v1/tasks, /v1/command, /v1/agents)."""
from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from typing import Any

from fastapi import APIRouter, Query
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from ..core.services import Services
from ..core.types import AutonomyLevel
from ..reporting.service import build_reporting
from .engine import Orchestrator
from .invoker import Invoker
from .store import TaskStore


class CreateTaskBody(BaseModel):
    objective: str
    autonomy: AutonomyLevel | None = None
    scope: str | None = None


class CommandBody(BaseModel):
    text: str
    source: str = "text"
    autonomy: AutonomyLevel | None = None


class LifecycleNoteBody(BaseModel):
    reason: str | None = None


def build_orchestrator(svc: Services) -> Orchestrator:
    existing = svc.extra.get("orchestrator")
    if isinstance(existing, Orchestrator):
        return existing

    reporting = svc.extra.get("reporting") or build_reporting(svc)
    store = TaskStore(svc.db)
    invoker = svc.extra.get("invoker")
    if not isinstance(invoker, Invoker):
        invoker = Invoker(svc, store)
        svc.register("invoker", invoker)

    if not svc.has("approvals"):
        svc.register("approvals", invoker.fallback_approvals)

    orch = Orchestrator(svc, store=store, invoker=invoker, reporting=reporting)
    svc.register("orchestrator", orch)
    return orch


def make_router(svc: Services) -> APIRouter:
    orch = build_orchestrator(svc)
    router = APIRouter(prefix="/v1", tags=["orchestrator"])

    @router.post("/tasks")
    async def create_task(body: CreateTaskBody) -> dict[str, Any]:
        task = await orch.submit_task(body.objective, autonomy=body.autonomy, scope_name=body.scope)
        return task.model_dump(mode="json")

    @router.get("/tasks")
    async def list_tasks(
        state: str | None = Query(default=None),
        limit: int = Query(default=50, ge=1, le=500),
    ) -> list[dict[str, Any]]:
        return [t.model_dump(mode="json") for t in orch.list_tasks(state=state, limit=limit)]

    @router.get("/tasks/{task_id}")
    async def get_task(task_id: str) -> dict[str, Any]:
        return orch.require_task(task_id).model_dump(mode="json")

    @router.get("/tasks/{task_id}/log")
    async def get_task_log(
        task_id: str,
        limit: int = Query(default=500, ge=1, le=2000),
    ) -> list[dict[str, Any]]:
        return orch.get_task_logs(task_id, limit=limit)

    @router.get("/tasks/{task_id}/events")
    async def stream_task_events(task_id: str) -> StreamingResponse:
        # Verify task exists before opening SSE stream
        _ = orch.require_task(task_id)
        return StreamingResponse(
            _task_sse(svc, task_id),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-store"},
        )

    @router.post("/tasks/{task_id}/cancel")
    async def cancel_task(task_id: str, body: LifecycleNoteBody | None = None) -> dict[str, Any]:
        reason = (body.reason if body and body.reason else "operator cancelled")
        task = await orch.cancel_task(task_id, reason=reason)
        return task.model_dump(mode="json")

    @router.post("/tasks/{task_id}/pause")
    async def pause_task(task_id: str, body: LifecycleNoteBody | None = None) -> dict[str, Any]:
        reason = (body.reason if body and body.reason else "operator paused")
        task = await orch.pause_task(task_id, reason=reason)
        return task.model_dump(mode="json")

    @router.post("/tasks/{task_id}/resume")
    async def resume_task(task_id: str) -> dict[str, Any]:
        task = await orch.resume_task(task_id)
        return task.model_dump(mode="json")

    @router.post("/command")
    async def run_command_route(body: CommandBody) -> dict[str, Any]:
        return await orch.handle_command(body.text, source=body.source, autonomy=body.autonomy)

    @router.get("/agents")
    async def list_agents() -> list[dict[str, Any]]:
        return orch.list_agents()

    return router


async def _task_sse(svc: Services, task_id: str) -> AsyncIterator[str]:
    q, unsub = svc.events.async_queue("")
    try:
        yield ": connected\n\n"
        for ev in svc.events.recent(""):
            if ev.data.get("task_id") == task_id:
                payload = {"topic": ev.topic, "data": ev.data, "ts": ev.ts, "seq": ev.seq}
                yield f"data: {json.dumps(payload, default=str)}\n\n"
        while True:
            try:
                ev = await asyncio.wait_for(q.get(), timeout=15.0)
                if ev.data.get("task_id") == task_id:
                    payload = {"topic": ev.topic, "data": ev.data, "ts": ev.ts, "seq": ev.seq}
                    yield f"data: {json.dumps(payload, default=str)}\n\n"
            except asyncio.TimeoutError:
                yield ": keepalive\n\n"
    finally:
        unsub()
