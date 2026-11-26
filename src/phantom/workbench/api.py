"""Top-level WorkbenchService container and FastAPI router for `/v1/{terminal,forensics,re,osint,network}`."""
from __future__ import annotations

from pathlib import Path
from typing import Any, Iterable

from fastapi import APIRouter, Query
from pydantic import BaseModel, ConfigDict, Field

from ..core.services import Services
from .forensics import ForensicsService
from .network import NetworkIntelService
from .osint import OsintService
from .reverse import ReverseService
from .schema import WORKBENCH_SCHEMA
from .terminal import TerminalService


class WorkbenchService:
    """Unified Phase 10 Workbench backend owning terminal, forensics, RE, OSINT, and network sub-services."""

    def __init__(self, svc: Services, *, extra_roots: Iterable[Path] | None = None):
        self.svc = svc
        self.svc.db.migrate("workbench", WORKBENCH_SCHEMA)
        roots = list(extra_roots or [])
        self.terminal = TerminalService(svc)
        self.forensics = ForensicsService(svc, extra_roots=roots)
        self.reverse = ReverseService(svc, extra_roots=roots)
        self.osint = OsintService(svc)
        self.network = NetworkIntelService(svc, extra_roots=roots)


def build_workbench(svc: Services, *, extra_roots: Iterable[Path] | None = None) -> WorkbenchService:
    existing = svc.extra.get("workbench")
    if isinstance(existing, WorkbenchService) and not extra_roots:
        return existing
    wb = WorkbenchService(svc, extra_roots=extra_roots)
    svc.register("workbench", wb)
    return wb


# ------------------------------------------------------------------ Request models
class TerminalExplainBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    command: str


class TerminalInterpretBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    command: str
    output: str = ""


class TerminalRunBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tool: str
    args: dict[str, Any] = Field(default_factory=dict)
    target: str | None = None
    rationale: str = ""


class ArtifactTargetBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    path: str | None = None
    evidence_id: str | None = None


class ForensicsHashBody(ArtifactTargetBody):
    algos: list[str] | None = None


class ForensicsExportBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    evidence_ids: list[str] | None = None
    paths: list[str] | None = None
    output_name: str | None = None


class DisassembleBody(ArtifactTargetBody):
    symbol: str | None = None
    address: str | None = None
    tool: str = "objdump"


class GhidraBody(ArtifactTargetBody):
    mode: str = "headless"
    project_name: str = "phantom_re"


class CodeExplainBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    code: str


class WorkspaceCreateBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str
    description: str = ""


class OsintEntityBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    type: str
    value: str
    confidence: float = 0.7
    source_id: str | None = None
    meta: dict[str, Any] = Field(default_factory=dict)


class OsintRelationBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    src_entity_id: str
    dst_entity_id: str
    relation: str
    confidence: float = 0.7
    source_id: str | None = None
    meta: dict[str, Any] = Field(default_factory=dict)


class OsintSourceBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: str
    uri: str = ""
    title: str = ""
    meta: dict[str, Any] = Field(default_factory=dict)


class OsintResearchBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    query: str
    tool: str | None = None


class NmapIngestBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    xml: str
    source: str = "nmap"


def make_router(svc: Services) -> APIRouter:
    wb = build_workbench(svc)
    router = APIRouter(prefix="/v1", tags=["workbench"])

    # ---------------- Terminal Assist ----------------
    @router.post("/terminal/explain")
    async def terminal_explain(body: TerminalExplainBody) -> dict[str, Any]:
        return await wb.terminal.explain(body.command)

    @router.post("/terminal/interpret")
    async def terminal_interpret(body: TerminalInterpretBody) -> dict[str, Any]:
        return await wb.terminal.interpret(body.command, body.output)

    @router.post("/terminal/run")
    async def terminal_run(body: TerminalRunBody) -> dict[str, Any]:
        return await wb.terminal.run(body.tool, body.args, target=body.target, rationale=body.rationale)

    @router.get("/terminal/history")
    async def terminal_history(limit: int = Query(default=100, ge=1, le=500)) -> list[dict[str, Any]]:
        return wb.terminal.history(limit=limit)

    # ---------------- Forensics ----------------
    @router.post("/forensics/hash")
    async def forensics_hash(body: ForensicsHashBody) -> dict[str, Any]:
        return wb.forensics.hash_artifact(path=body.path, evidence_id=body.evidence_id, algos=body.algos)

    @router.post("/forensics/metadata")
    async def forensics_metadata(body: ArtifactTargetBody) -> dict[str, Any]:
        return wb.forensics.metadata(path=body.path, evidence_id=body.evidence_id)

    @router.post("/forensics/timeline")
    async def forensics_timeline(body: ArtifactTargetBody) -> dict[str, Any]:
        return await wb.forensics.timeline(path=body.path, evidence_id=body.evidence_id)

    @router.get("/forensics/browse")
    async def forensics_browse(path: str = Query(default="")) -> dict[str, Any]:
        return wb.forensics.browse(rel_path=path)

    @router.post("/forensics/export")
    async def forensics_export(body: ForensicsExportBody) -> dict[str, Any]:
        return wb.forensics.export_bundle(
            evidence_ids=body.evidence_ids,
            paths=body.paths,
            output_name=body.output_name,
        )

    # ---------------- Reverse Engineering ----------------
    @router.post("/re/inspect")
    async def re_inspect(body: ArtifactTargetBody) -> dict[str, Any]:
        return wb.reverse.inspect_binary(path=body.path, evidence_id=body.evidence_id)

    @router.post("/re/disassemble")
    async def re_disassemble(body: DisassembleBody) -> dict[str, Any]:
        return await wb.reverse.disassemble(
            path=body.path,
            evidence_id=body.evidence_id,
            symbol=body.symbol,
            address=body.address,
            tool=body.tool,
        )

    @router.post("/re/ghidra")
    async def re_ghidra(body: GhidraBody) -> dict[str, Any]:
        return await wb.reverse.ghidra(
            path=body.path,
            evidence_id=body.evidence_id,
            mode=body.mode,
            project_name=body.project_name,
        )

    @router.post("/re/explain")
    async def re_explain(body: CodeExplainBody) -> dict[str, Any]:
        return await wb.reverse.explain(body.code)

    # ---------------- OSINT ----------------
    @router.get("/osint/workspaces")
    async def osint_list_workspaces() -> list[dict[str, Any]]:
        return wb.osint.list_workspaces()

    @router.post("/osint/workspaces")
    async def osint_create_workspace(body: WorkspaceCreateBody) -> dict[str, Any]:
        return wb.osint.create_workspace(body.name, body.description)

    @router.post("/osint/{ws}/sources")
    async def osint_add_source(ws: str, body: OsintSourceBody) -> dict[str, Any]:
        return wb.osint.add_source(ws, kind=body.kind, uri=body.uri, title=body.title, meta=body.meta)

    @router.post("/osint/{ws}/entities")
    async def osint_add_entity(ws: str, body: OsintEntityBody) -> dict[str, Any]:
        return wb.osint.add_entity(
            ws,
            entity_type=body.type,
            value=body.value,
            confidence=body.confidence,
            source_id=body.source_id,
            meta=body.meta,
        )

    @router.post("/osint/{ws}/relations")
    async def osint_add_relation(ws: str, body: OsintRelationBody) -> dict[str, Any]:
        return wb.osint.add_relation(
            ws,
            src_entity_id=body.src_entity_id,
            dst_entity_id=body.dst_entity_id,
            relation=body.relation,
            confidence=body.confidence,
            source_id=body.source_id,
            meta=body.meta,
        )

    @router.get("/osint/{ws}/graph")
    async def osint_graph(ws: str) -> dict[str, Any]:
        return wb.osint.graph(ws)

    @router.get("/osint/{ws}/export")
    async def osint_export(ws: str, format: str = Query(default="json")) -> dict[str, Any]:  # noqa: A002
        return wb.osint.export(ws, fmt=format)

    @router.post("/osint/{ws}/research")
    async def osint_research(ws: str, body: OsintResearchBody) -> dict[str, Any]:
        return await wb.osint.research(ws, query=body.query, tool=body.tool)

    # ---------------- Network Intelligence ----------------
    @router.get("/network/assets")
    async def network_assets() -> list[dict[str, Any]]:
        return wb.network.assets()

    @router.get("/network/graph")
    async def network_graph() -> dict[str, Any]:
        return wb.network.graph()

    @router.get("/network/history")
    async def network_history(limit: int = Query(default=100, ge=1, le=500)) -> list[dict[str, Any]]:
        return wb.network.history(limit=limit)

    @router.post("/network/nmap/ingest")
    async def network_ingest_nmap(body: NmapIngestBody) -> dict[str, Any]:
        return wb.network.ingest_nmap_xml(body.xml, source=body.source)

    @router.post("/network/pcap/analyze")
    async def network_pcap_analyze(body: ArtifactTargetBody) -> dict[str, Any]:
        return await wb.network.analyze_pcap(evidence_id=body.evidence_id, path=body.path)

    return router
