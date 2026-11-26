"""FastAPI router for `/v1/evidence` and `/v1/findings`."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Query
from pydantic import BaseModel, ConfigDict, Field

from ..core.errors import NotFound
from ..core.services import Services, new_id
from ..core.types import Finding, Severity
from .store import EvidenceStore


class EvidenceImportBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: str
    task_id: str | None = None
    note: str = ""


class EvidenceBundleBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    dest_path: str
    task_id: str | None = None
    evidence_ids: list[str] | None = None


class FindingCreateBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str | None = None
    task_id: str
    title: str
    severity: Severity = Severity.INFO
    confidence: float = Field(ge=0.0, le=1.0, default=0.5)
    description: str = ""
    evidence_ids: list[str] = Field(default_factory=list)
    status: str = "hypothesis"
    remediation: str = ""
    references: list[str] = Field(default_factory=list)


def build_evidence_store(svc: Services) -> EvidenceStore:
    store = EvidenceStore(
        db=svc.db,
        evidence_dir=svc.config.evidence_dir,
        audit=svc.audit,
        events=svc.events,
    )
    svc.register("evidence", store)
    return store


def make_router(svc: Services) -> APIRouter:
    router = APIRouter(prefix="/v1", tags=["evidence"])
    store: EvidenceStore = svc.extra.get("evidence") or build_evidence_store(svc)

    @router.get("/evidence")
    async def list_evidence(
        task_id: str | None = Query(default=None),
        kind: str | None = Query(default=None),
        limit: int = Query(default=500, ge=1, le=5000),
    ) -> list[dict[str, Any]]:
        return [ev.model_dump(mode="json") for ev in store.list_evidence(task_id=task_id, kind=kind, limit=limit)]

    @router.post("/evidence/import")
    async def import_evidence(body: EvidenceImportBody) -> dict[str, Any]:
        ev = store.import_file(body.path, task_id=body.task_id, note=body.note)
        return ev.model_dump(mode="json")

    @router.post("/evidence/export")
    async def export_evidence_bundle(body: EvidenceBundleBody) -> dict[str, Any]:
        return store.export_bundle(body.dest_path, task_id=body.task_id, evidence_ids=body.evidence_ids)

    @router.get("/evidence/{evidence_id}")
    async def get_evidence(evidence_id: str) -> dict[str, Any]:
        ev = store.get(evidence_id)
        if ev is None:
            raise NotFound(f"evidence not found: {evidence_id}")
        return ev.model_dump(mode="json")

    @router.get("/evidence/{evidence_id}/verify")
    async def verify_evidence(evidence_id: str) -> dict[str, Any]:
        return store.verify_detail(evidence_id)

    @router.get("/evidence/{evidence_id}/custody")
    async def get_custody(evidence_id: str) -> list[dict[str, Any]]:
        if store.get(evidence_id) is None:
            raise NotFound(f"evidence not found: {evidence_id}")
        return [c.__dict__ for c in store.custody_chain(evidence_id)]

    @router.get("/findings")
    async def list_findings(
        task_id: str | None = Query(default=None),
        status: str | None = Query(default=None),
        severity: str | None = Query(default=None),
    ) -> list[dict[str, Any]]:
        return [f.model_dump(mode="json") for f in store.list_findings(task_id=task_id, status=status, severity=severity)]

    @router.post("/findings")
    async def create_or_save_finding(body: FindingCreateBody) -> dict[str, Any]:
        finding = Finding(
            id=body.id or new_id("fnd"),
            task_id=body.task_id,
            title=body.title,
            severity=body.severity,
            confidence=body.confidence,
            description=body.description,
            evidence_ids=body.evidence_ids,
            status=body.status,
            remediation=body.remediation,
            references=body.references,
        )
        saved = store.save_finding(finding)
        return saved.model_dump(mode="json")

    @router.get("/findings/{finding_id}")
    async def get_finding(finding_id: str) -> dict[str, Any]:
        f = store.get_finding(finding_id)
        if f is None:
            raise NotFound(f"finding not found: {finding_id}")
        return f.model_dump(mode="json")

    return router
