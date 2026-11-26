"""ResearchAgent: local CVE/ATT&CK/KEV intelligence & ToolCatalog lookup without inventing CVE IDs."""
from __future__ import annotations

import inspect
import json
import re
from typing import Any

from ..core.interfaces import AgentContext
from ..core.types import AgentResult, Finding, Severity
from .base import BaseAgent

_CVE_ID_RE = re.compile(r"\b(CVE-\d{4}-\d{4,7})\b", re.IGNORECASE)
_ATTACK_ID_RE = re.compile(r"\b(T\d{4}(?:\.\d{3})?)\b", re.IGNORECASE)


async def _maybe_await(val: Any) -> Any:
    if inspect.isawaitable(val):
        return await val
    return val


class ResearchAgent(BaseAgent):
    name = "research"
    description = (
        "Queries local IntelligenceCenter (CVE, CISA KEV, MITRE ATT&CK) and ToolCatalog documentation. "
        "Distinguishes dataset-confirmed records from hypotheses and never invents CVE IDs."
    )
    allowed_tools = frozenset()
    max_steps = 4

    def _get_intel(self, ctx: AgentContext) -> Any | None:
        if "intelligence" in ctx.inputs and ctx.inputs["intelligence"] is not None:
            return ctx.inputs["intelligence"]
        svc = self.get_services(ctx)
        if svc is not None:
            return svc.extra.get("intelligence")
        return None

    async def _lookup_cve(self, intel: Any, cve_id: str) -> dict[str, Any] | None:
        for attr in ("cve", "get_cve", "lookup_cve"):
            fn = getattr(intel, attr, None)
            if callable(fn):
                try:
                    res = await _maybe_await(fn(cve_id))
                    if res:
                        return res if isinstance(res, dict) else (res.model_dump(mode="json") if hasattr(res, "model_dump") else dict(res))
                except Exception:
                    continue
        return None

    async def _lookup_attack(self, intel: Any, tech_id: str) -> dict[str, Any] | None:
        for attr in ("attack", "get_attack", "technique", "get_technique"):
            fn = getattr(intel, attr, None)
            if callable(fn):
                try:
                    res = await _maybe_await(fn(tech_id))
                    if res:
                        return res if isinstance(res, dict) else (res.model_dump(mode="json") if hasattr(res, "model_dump") else dict(res))
                except Exception:
                    continue
        return None

    async def _search_intel(self, intel: Any, query: str) -> list[dict[str, Any]]:
        fn = getattr(intel, "search", None)
        if not callable(fn):
            return []
        try:
            res = await _maybe_await(fn(query))
            if not res:
                return []
            out: list[dict[str, Any]] = []
            for item in res:
                if isinstance(item, dict):
                    out.append(item)
                elif hasattr(item, "model_dump"):
                    out.append(item.model_dump(mode="json"))
            return out
        except Exception:
            return []

    async def run(self, ctx: AgentContext) -> AgentResult:
        inp = self.validate_inputs(ctx)
        intel = self._get_intel(ctx)
        catalog = self.get_catalog(ctx)
        ev_sink = self.get_evidence_sink(ctx)

        query_text = str(inp.get("query") or ctx.objective or "").strip()
        prior_findings: list[Any] = list(inp.get("prior_findings") or [])
        prior_assets: list[dict[str, Any]] = list(inp.get("prior_assets") or [])
        prior_eids: list[str] = list(inp.get("prior_evidence_ids") or [])

        # Gather explicit CVE & ATT&CK IDs requested or referenced in verified prior findings
        cve_candidates: list[str] = [c.upper() for c in inp.get("cve_ids", []) if isinstance(c, str)]
        cve_candidates.extend(m.upper() for m in _CVE_ID_RE.findall(query_text))
        for pf in prior_findings:
            refs = pf.get("references", []) if isinstance(pf, dict) else getattr(pf, "references", [])
            for r in refs:
                if _CVE_ID_RE.fullmatch(str(r)):
                    cve_candidates.append(str(r).upper())
            eids = pf.get("evidence_ids", []) if isinstance(pf, dict) else getattr(pf, "evidence_ids", [])
            prior_eids.extend(eids)

        tech_candidates: list[str] = [t.upper() for t in inp.get("technique_ids", []) if isinstance(t, str)]
        tech_candidates.extend(m.upper() for m in _ATTACK_ID_RE.findall(query_text))

        # Build product/version search queries from prior assets
        search_queries: list[str] = []
        if query_text:
            search_queries.append(query_text)
        for asset in prior_assets:
            for p in asset.get("open_ports", []):
                ver = str(p.get("version") or "").strip()
                if ver and ver not in search_queries:
                    search_queries.append(ver)

        dataset_cves: list[dict[str, Any]] = []
        unmatched_cves: list[str] = []
        attack_records: list[dict[str, Any]] = []
        search_hits: list[dict[str, Any]] = []
        findings: list[Finding] = []
        research_eids: list[str] = list(dict.fromkeys(e for e in prior_eids if e))

        if intel is not None:
            for cid in dict.fromkeys(cve_candidates):
                rec = await self._lookup_cve(intel, cid)
                if rec is not None:
                    dataset_cves.append(rec)
                else:
                    unmatched_cves.append(cid)

            for tid in dict.fromkeys(tech_candidates):
                rec = await self._lookup_attack(intel, tid)
                if rec is not None:
                    attack_records.append(rec)

            for sq in search_queries[:3]:
                hits = await self._search_intel(intel, sq)
                for h in hits:
                    if h not in search_hits:
                        search_hits.append(h)
                        hid = str(h.get("id") or h.get("cve_id") or "").upper()
                        if _CVE_ID_RE.fullmatch(hid) and not any(
                            str(d.get("id") or d.get("cve_id") or "").upper() == hid for d in dataset_cves
                        ):
                            dataset_cves.append(h)
        else:
            unmatched_cves = list(dict.fromkeys(cve_candidates))

        # Persist verified dataset records as structured note evidence when EvidenceSink is available
        if ev_sink is not None and (dataset_cves or attack_records):
            ev = ev_sink.add_bytes(
                ctx.task_id,
                "note",
                json.dumps({"cves": dataset_cves, "attack": attack_records}, sort_keys=True, default=str).encode("utf-8"),
                source="intelligence_center",
                meta={"agent": self.name, "step_id": ctx.step_id},
                name=f"intel_{ctx.step_id or 'research'}.json",
            )
            if ev.id not in research_eids:
                research_eids.append(ev.id)

        # Dataset-backed CVE findings (confirmed ONLY if backed by evidence_ids; never invented)
        for rec in dataset_cves:
            cid = str(rec.get("id") or rec.get("cve_id") or "").upper()
            if not _CVE_ID_RE.fullmatch(cid):
                continue
            in_kev = bool(rec.get("in_kev") or rec.get("kev"))
            cvss = float(rec.get("cvss") or rec.get("score") or (8.5 if in_kev else 6.5))
            if in_kev or cvss >= 9.0:
                sev = Severity.CRITICAL
            elif cvss >= 7.0:
                sev = Severity.HIGH
            elif cvss >= 4.0:
                sev = Severity.MEDIUM
            else:
                sev = Severity.LOW
            desc = str(rec.get("description") or rec.get("summary") or f"Local dataset record matched for {cid}.")
            if in_kev:
                desc += " Listed in CISA Known Exploited Vulnerabilities (KEV) catalog."
            # Confirmed only if we have concrete evidence_ids; otherwise hypothesis
            status = "confirmed" if research_eids else "hypothesis"
            findings.append(
                self.make_finding(
                    ctx,
                    title=f"Local vulnerability intelligence matched: {cid}" + (" [CISA KEV]" if in_kev else ""),
                    severity=sev,
                    description=desc,
                    evidence_ids=research_eids if status == "confirmed" else [],
                    confidence=0.92 if status == "confirmed" else 0.5,
                    status=status,
                    remediation=str(rec.get("remediation") or f"Apply vendor security update addressing {cid} and verify version."),
                    references=[cid],
                )
            )

        # Unmatched CVE queries or general hypotheses WITHOUT dataset match -> strictly hypothesis, NEVER invent CVEs!
        for missing_cve in unmatched_cves:
            findings.append(
                self.make_finding(
                    ctx,
                    title=f"Unverified advisory reference {missing_cve} (not present in local dataset)",
                    severity=Severity.INFO,
                    description=(
                        f"{missing_cve} was referenced in the query/context but was not found in the local offline "
                        f"IntelligenceCenter dataset; treated strictly as an unverified hypothesis."
                    ),
                    evidence_ids=[],
                    confidence=0.3,
                    status="hypothesis",
                    remediation="Import or sync authoritative NVD/KEV offline dataset bundles to verify this identifier.",
                    references=[],  # Never attach unverified CVE IDs as confirmed dataset references
                )
            )

        # Inspect ToolCatalog documentation relevant to objective
        catalog_docs: list[dict[str, str]] = []
        if catalog is not None:
            try:
                q_words = {w.lower() for w in re.findall(r"[A-Za-z0-9_-]{3,}", query_text)}
                for spec in catalog.all_specs():
                    if spec.name.lower() in q_words or spec.category.lower() in q_words:
                        catalog_docs.append(
                            {"name": spec.name, "category": spec.category, "description": spec.description, "docs": spec.docs}
                        )
            except Exception:
                pass

        return AgentResult(
            agent=self.name,
            ok=True,
            summary=(
                f"Research completed: {len(dataset_cves)} dataset CVE(s), {len(attack_records)} ATT&CK technique(s), "
                f"{len(unmatched_cves)} unverified lead(s), {len(catalog_docs)} tool doc(s)."
            ),
            findings=findings,
            evidence_ids=research_eids,
            proposals=[],
            data={
                "dataset_cves": dataset_cves,
                "unmatched_cves": unmatched_cves,
                "attack_techniques": attack_records,
                "search_hits": search_hits,
                "tool_docs": catalog_docs,
            },
        )
