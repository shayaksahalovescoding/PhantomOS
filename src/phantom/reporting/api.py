"""FastAPI routes for PHANTOM reporting (/v1/reports)."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Query, Response
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel

from ..core.services import Services
from .service import ReportService, build_reporting


class GenerateReportBody(BaseModel):
    task_id: str
    title: str | None = None
    false_positive_notes: str = ""


def make_router(svc: Services) -> APIRouter:
    reporting: ReportService = svc.extra.get("reporting") or build_reporting(svc)
    router = APIRouter(prefix="/v1", tags=["reporting"])

    @router.get("/reports")
    async def list_reports(
        task_id: str | None = Query(default=None),
        limit: int = Query(default=50, ge=1, le=500),
    ) -> list[dict[str, Any]]:
        return reporting.list_reports(task_id=task_id, limit=limit)

    @router.get("/reports/{report_id}", response_model=None)
    async def get_report(
        report_id: str,
        format: str = Query(default="json"),
    ) -> Response | dict[str, Any]:
        fmt = format.lower().strip()
        if fmt == "json":
            return reporting.get_report(report_id)
        content, media_type = reporting.render_format(report_id, fmt)
        if fmt == "html":
            return HTMLResponse(content=content, media_type=media_type)
        return PlainTextResponse(content=content, media_type=media_type)

    @router.post("/reports")
    async def create_report(body: GenerateReportBody) -> dict[str, Any]:
        return reporting.generate(
            task_id=body.task_id,
            title=body.title,
            false_positive_notes=body.false_positive_notes,
        )

    return router
