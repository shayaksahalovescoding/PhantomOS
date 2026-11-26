"""FastAPI router for `/v1/monitor` routes."""
from __future__ import annotations

from collections.abc import AsyncIterator
import json
from typing import Any

from fastapi import APIRouter, Query
from fastapi.responses import StreamingResponse

from ..core.services import Services
from .service import MonitorService, build_monitor


def make_router(svc: Services) -> APIRouter:
    mon: MonitorService = build_monitor(svc)
    router = APIRouter(prefix="/v1/monitor", tags=["monitor"])

    @router.get("/snapshot")
    async def get_snapshot() -> dict[str, Any]:
        return mon.snapshot()

    @router.get("/history")
    async def get_history(
        metric: str = Query(default="cpu"),
        minutes: int = Query(default=15, ge=1, le=1440),
    ) -> dict[str, Any]:
        return mon.get_history(metric=metric, minutes=minutes)

    @router.get("/stream")
    async def stream_telemetry(
        interval_s: float = Query(default=1.0, ge=0.1, le=60.0),
        max_events: int | None = Query(default=None, ge=1, le=10000),
    ) -> StreamingResponse:
        async def _gen() -> AsyncIterator[str]:
            yield ": connected\n\n"
            async for frame in mon.stream(interval_s=interval_s, max_events=max_events):
                yield f"data: {json.dumps(frame, default=str)}\n\n"

        return StreamingResponse(_gen(), media_type="text/event-stream", headers={"Cache-Control": "no-store"})

    return router
