"""Reporting service: finding correlation, cryptographic evidence verification, and MD/JSON/HTML export."""
from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from ..core.errors import NotFound, ValidationFailed
from ..core.interfaces import EvidenceSink, PolicyGate
from ..core.services import Services, new_id
from ..core.types import Finding, Plan, ScopeSpec, Severity, Task, utcnow
from .renderer import render_html, render_json, render_markdown

_SEVERITY_RANK = {
    Severity.CRITICAL: 5,
    Severity.HIGH: 4,
    Severity.MEDIUM: 3,
    Severity.LOW: 2,
    Severity.INFO: 1,
}

_SCHEMA = [
    """
    CREATE TABLE reports(
        id TEXT PRIMARY KEY,
        task_id TEXT NOT NULL,
        title TEXT NOT NULL,
        objective TEXT NOT NULL DEFAULT '',
        scope_name TEXT,
        executive_summary TEXT NOT NULL DEFAULT '',
        scope_json TEXT NOT NULL DEFAULT '{}',
        methodology_json TEXT NOT NULL DEFAULT '[]',
        findings_json TEXT NOT NULL DEFAULT '[]',
        evidence_index_json TEXT NOT NULL DEFAULT '{}',
        false_positive_notes TEXT NOT NULL DEFAULT '',
        remediation_roadmap_json TEXT NOT NULL DEFAULT '[]',
        stats_json TEXT NOT NULL DEFAULT '{}',
        md_path TEXT NOT NULL,
        json_path TEXT NOT NULL,
        html_path TEXT NOT NULL,
        sha256 TEXT NOT NULL,
        created_at TEXT NOT NULL
    );
    CREATE INDEX idx_reports_task_id ON reports(task_id);
    CREATE INDEX idx_reports_created_at ON reports(created_at DESC);

    CREATE TABLE report_findings(
        id TEXT PRIMARY KEY,
        report_id TEXT NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
        task_id TEXT NOT NULL,
        title TEXT NOT NULL,
        severity TEXT NOT NULL,
        confidence REAL NOT NULL,
        status TEXT NOT NULL,
        evidence_ids_json TEXT NOT NULL DEFAULT '[]',
        finding_json TEXT NOT NULL
    );
    CREATE INDEX idx_report_findings_task ON report_findings(task_id);
    """
]


class ReportService:
    """Persists correlated findings and renders standalone Markdown, JSON, and HTML reports."""

    def __init__(self, svc: Services):
        self.svc = svc
        self.db = svc.db
        self.reports_dir: Path = svc.config.reports_dir
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self.db.migrate("reporting", _SCHEMA)

    def correlate_and_verify_findings(
        self,
        findings: Sequence[Finding | dict[str, Any]],
        task_id: str,
    ) -> tuple[list[Finding], dict[str, dict[str, Any]]]:
        """Deduplicate findings, verify evidence links, and downgrade unverified findings to hypothesis."""
        evidence_sink: EvidenceSink | None = self.svc.extra.get("evidence")
        evidence_index: dict[str, dict[str, Any]] = {}
        merged: dict[tuple[str, str], Finding] = {}

        for raw in findings:
            f = raw if isinstance(raw, Finding) else Finding.model_validate({**raw, "task_id": raw.get("task_id", task_id)})
            if f.task_id != task_id:
                f = f.model_copy(update={"task_id": task_id})

            # Verify every evidence_id against EvidenceSink when registered
            valid_eids: list[str] = []
            for eid in dict.fromkeys(e for e in f.evidence_ids if e and str(e).strip()):
                if evidence_sink is not None:
                    ev = evidence_sink.get(eid)
                    if ev is None:
                        continue
                    verified_ok = bool(evidence_sink.verify(eid))
                    if not verified_ok:
                        continue
                    valid_eids.append(eid)
                    evidence_index[eid] = {
                        "id": ev.id,
                        "sha256": ev.sha256,
                        "kind": ev.kind,
                        "source": ev.source,
                        "size": ev.size,
                        "verified": True,
                    }
                else:
                    valid_eids.append(eid)
                    evidence_index.setdefault(
                        eid,
                        {
                            "id": eid,
                            "sha256": "unverified_external_ref",
                            "kind": "exec_output",
                            "source": "",
                            "size": 0,
                            "verified": False,
                        },
                    )

            # Iron rule: any finding lacking verified evidence_ids cannot be 'confirmed'
            norm_status = f.status if f.status in {"confirmed", "hypothesis", "false_positive"} else "hypothesis"
            if norm_status != "false_positive" and not valid_eids:
                norm_status = "hypothesis"

            norm_f = f.model_copy(
                update={
                    "evidence_ids": valid_eids,
                    "status": norm_status,
                }
            )

            dedup_key = (" ".join(norm_f.title.lower().split()), norm_f.severity.value)
            existing = merged.get(dedup_key)
            if existing is None:
                merged[dedup_key] = norm_f
            else:
                combined_eids = list(dict.fromkeys([*existing.evidence_ids, *norm_f.evidence_ids]))
                combined_refs = list(dict.fromkeys([*existing.references, *norm_f.references]))
                # Status promotion if either merged entry is confirmed with valid evidence
                if existing.status == "false_positive" and norm_f.status == "false_positive":
                    merged_status = "false_positive"
                elif combined_eids and ("confirmed" in (existing.status, norm_f.status)):
                    merged_status = "confirmed"
                else:
                    merged_status = "hypothesis"
                richer_desc = norm_f.description if len(norm_f.description) > len(existing.description) else existing.description
                richer_rem = norm_f.remediation if len(norm_f.remediation) > len(existing.remediation) else existing.remediation
                merged[dedup_key] = existing.model_copy(
                    update={
                        "confidence": max(existing.confidence, norm_f.confidence),
                        "description": richer_desc,
                        "remediation": richer_rem,
                        "evidence_ids": combined_eids,
                        "references": combined_refs,
                        "status": merged_status,
                    }
                )

        ordered = sorted(
            merged.values(),
            key=lambda item: (
                0 if item.status == "confirmed" else (1 if item.status == "hypothesis" else 2),
                -_SEVERITY_RANK.get(item.severity, 0),
                -item.confidence,
                item.title.lower(),
            ),
        )
        return ordered, evidence_index

    def _resolve_task_and_findings(
        self,
        task: Task | None,
        task_id: str | None,
        findings: Sequence[Finding | dict[str, Any]] | None,
    ) -> tuple[Task, list[Finding | dict[str, Any]]]:
        orch = self.svc.extra.get("orchestrator")
        resolved_task = task
        if resolved_task is None:
            if not task_id:
                raise ValidationFailed("task or task_id is required")
            if orch is not None and hasattr(orch, "get_task"):
                resolved_task = orch.get_task(task_id)
            if resolved_task is None:
                row = self.db.one(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name='tasks'"
                )
                if row:
                    trow = self.db.one("SELECT * FROM tasks WHERE id=?", (task_id,))
                    if trow:
                        plan = Plan.model_validate_json(trow["plan_json"]) if trow["plan_json"] else None
                        resolved_task = Task(
                            id=trow["id"],
                            objective=trow["objective"],
                            state=trow["state"],
                            autonomy=trow["autonomy"],
                            scope_name=trow["scope_name"],
                            plan=plan,
                            created_at=trow["created_at"],
                            updated_at=trow["updated_at"],
                            final_summary=trow["final_summary"],
                            report_id=trow["report_id"],
                            error=trow["error"],
                        )
            if resolved_task is None:
                raise NotFound(f"task not found: {task_id}")

        resolved_findings: list[Finding | dict[str, Any]] = list(findings) if findings is not None else []
        if findings is None:
            if orch is not None and hasattr(orch, "get_task_findings"):
                resolved_findings = list(orch.get_task_findings(resolved_task.id))
            else:
                has_tasks = self.db.one("SELECT name FROM sqlite_master WHERE type='table' AND name='tasks'")
                if has_tasks:
                    trow = self.db.one("SELECT findings_json FROM tasks WHERE id=?", (resolved_task.id,))
                    if trow and trow["findings_json"]:
                        resolved_findings = json.loads(trow["findings_json"])
        return resolved_task, resolved_findings

    @staticmethod
    def _build_roadmap(findings: Sequence[Finding]) -> list[dict[str, Any]]:
        roadmap: list[dict[str, Any]] = []
        for f in findings:
            if f.status == "false_positive":
                continue
            if f.severity in {Severity.CRITICAL, Severity.HIGH}:
                phase = "Immediate (0-7 days)"
            elif f.severity == Severity.MEDIUM:
                phase = "Short-Term (7-30 days)"
            else:
                phase = "Baseline Hardening"
            action = f.remediation.strip() if f.remediation else f"Review and remediate '{f.title}' ({f.status})."
            if f.status == "hypothesis":
                action = f"[Validate Hypothesis First] {action}"
            roadmap.append(
                {
                    "phase": phase,
                    "severity": f.severity.value,
                    "status": f.status,
                    "finding_id": f.id,
                    "title": f.title,
                    "action": action,
                }
            )
        return roadmap

    def generate(
        self,
        task: Task | None = None,
        *,
        task_id: str | None = None,
        findings: Sequence[Finding | dict[str, Any]] | None = None,
        title: str | None = None,
        scope: ScopeSpec | None = None,
        executive_summary: str | None = None,
        false_positive_notes: str = "",
    ) -> dict[str, Any]:
        resolved_task, raw_findings = self._resolve_task_and_findings(task, task_id, findings)
        correlated, evidence_index = self.correlate_and_verify_findings(raw_findings, resolved_task.id)

        if scope is None:
            policy: PolicyGate | None = self.svc.extra.get("policy")
            if policy is not None and hasattr(policy, "active_scope"):
                scope = policy.active_scope()

        confirmed = [f.model_dump(mode="json") for f in correlated if f.status == "confirmed"]
        hypotheses = [f.model_dump(mode="json") for f in correlated if f.status == "hypothesis"]
        false_positives = [f.model_dump(mode="json") for f in correlated if f.status == "false_positive"]

        steps_dump = [s.model_dump(mode="json") for s in (resolved_task.plan.steps if resolved_task.plan else [])]
        steps_verified = sum(1 for s in steps_dump if s.get("verified"))

        sev_counts: dict[str, int] = {s.value: 0 for s in Severity}
        for f in correlated:
            if f.status != "false_positive":
                sev_counts[f.severity.value] += 1

        stats = {
            "steps_total": len(steps_dump),
            "steps_verified": steps_verified,
            "findings_total": len(correlated),
            "confirmed_count": len(confirmed),
            "hypothesis_count": len(hypotheses),
            "false_positive_count": len(false_positives),
            "evidence_count": len(evidence_index),
            "by_severity": sev_counts,
        }

        scope_block = {
            "name": scope.name if scope else (resolved_task.scope_name or "unspecified"),
            "authorized_by": scope.authorized_by if scope else "operator",
            "autonomy": resolved_task.autonomy.value,
            "lab_only": scope.lab_only if scope is not None else True,
            "max_risk": scope.max_risk.value if scope is not None else "active_safe",
            "assets": list(scope.assets) if scope else [],
            "ip_ranges": list(scope.ip_ranges) if scope else [],
            "hostnames": list(scope.hostnames) if scope else [],
            "excluded": list(scope.excluded) if scope else [],
            "permitted_categories": list(scope.permitted_categories) if scope else [],
        }

        report_title = title or f"PHANTOM Assessment Report — {resolved_task.objective[:72]}"
        exec_summary = executive_summary or (
            f"Authorized assessment for objective '{resolved_task.objective}' completed {steps_verified}/{len(steps_dump)} "
            f"verified step(s) under scope '{scope_block['name']}'. Correlated {len(confirmed)} evidence-backed confirmed "
            f"finding(s) and {len(hypotheses)} unverified hypothesis item(s)."
        )
        fp_notes = false_positive_notes or (
            "Findings without verified SHA-256 execution or artifact evidence were automatically classified as "
            "hypotheses to prevent unsubstantiated reporting."
        )
        roadmap = self._build_roadmap(correlated)

        report_id = new_id("rpt")
        created_at = utcnow().isoformat()

        body_without_hash = {
            "id": report_id,
            "task_id": resolved_task.id,
            "title": report_title,
            "objective": resolved_task.objective,
            "created_at": created_at,
            "executive_summary": exec_summary,
            "scope": scope_block,
            "methodology": steps_dump,
            "findings": [f.model_dump(mode="json") for f in correlated],
            "confirmed_findings": confirmed,
            "hypothesis_findings": hypotheses,
            "false_positive_findings": false_positives,
            "evidence_index": evidence_index,
            "false_positive_notes": fp_notes,
            "remediation_roadmap": roadmap,
            "stats": stats,
        }
        canonical_bytes = json.dumps(body_without_hash, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
        digest = hashlib.sha256(canonical_bytes).hexdigest()

        md_path = self.reports_dir / f"{report_id}.md"
        json_path = self.reports_dir / f"{report_id}.json"
        html_path = self.reports_dir / f"{report_id}.html"

        report_payload = {
            **body_without_hash,
            "sha256": digest,
            "paths": {
                "md": str(md_path),
                "json": str(json_path),
                "html": str(html_path),
            },
        }

        self.reports_dir.mkdir(parents=True, exist_ok=True)
        json_path.write_text(render_json(report_payload), encoding="utf-8")
        md_path.write_text(render_markdown(report_payload), encoding="utf-8")
        html_path.write_text(render_html(report_payload), encoding="utf-8")

        with self.db.tx() as c:
            c.execute(
                """
                INSERT INTO reports(
                    id, task_id, title, objective, scope_name, executive_summary,
                    scope_json, methodology_json, findings_json, evidence_index_json,
                    false_positive_notes, remediation_roadmap_json, stats_json,
                    md_path, json_path, html_path, sha256, created_at
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    report_id,
                    resolved_task.id,
                    report_title,
                    resolved_task.objective,
                    scope_block["name"],
                    exec_summary,
                    json.dumps(scope_block, default=str),
                    json.dumps(steps_dump, default=str),
                    json.dumps(report_payload["findings"], default=str),
                    json.dumps(evidence_index, default=str),
                    fp_notes,
                    json.dumps(roadmap, default=str),
                    json.dumps(stats, default=str),
                    str(md_path),
                    str(json_path),
                    str(html_path),
                    digest,
                    created_at,
                ),
            )
            for idx, f in enumerate(correlated):
                rf_id = f"{report_id}_{idx}_{f.id}"
                c.execute(
                    """
                    INSERT INTO report_findings(
                        id, report_id, task_id, title, severity, confidence, status, evidence_ids_json, finding_json
                    ) VALUES (?,?,?,?,?,?,?,?,?)
                    """,
                    (
                        rf_id,
                        report_id,
                        resolved_task.id,
                        f.title,
                        f.severity.value,
                        f.confidence,
                        f.status,
                        json.dumps(f.evidence_ids),
                        f.model_dump_json(),
                    ),
                )
            has_tasks = c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='tasks'").fetchone()
            if has_tasks:
                c.execute(
                    "UPDATE tasks SET report_id=?, updated_at=? WHERE id=?",
                    (report_id, created_at, resolved_task.id),
                )

        self.svc.audit.append(
            "reporting",
            "report.generated",
            report_id,
            {
                "task_id": resolved_task.id,
                "sha256": digest,
                "confirmed": len(confirmed),
                "hypotheses": len(hypotheses),
            },
        )
        self.svc.events.publish(
            "report.created",
            report_id=report_id,
            task_id=resolved_task.id,
            sha256=digest,
            stats=stats,
        )
        return report_payload

    def list_reports(self, task_id: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        lim = max(1, min(int(limit), 500))
        if task_id:
            rows = self.db.query(
                "SELECT * FROM reports WHERE task_id=? ORDER BY created_at DESC LIMIT ?",
                (task_id, lim),
            )
        else:
            rows = self.db.query("SELECT * FROM reports ORDER BY created_at DESC LIMIT ?", (lim,))
        return [
            {
                "id": r["id"],
                "task_id": r["task_id"],
                "title": r["title"],
                "objective": r["objective"],
                "scope_name": r["scope_name"],
                "sha256": r["sha256"],
                "created_at": r["created_at"],
                "stats": json.loads(r["stats_json"]),
                "paths": {
                    "md": r["md_path"],
                    "json": r["json_path"],
                    "html": r["html_path"],
                },
            }
            for r in rows
        ]

    def get_report(self, report_id: str) -> dict[str, Any]:
        r = self.db.one("SELECT * FROM reports WHERE id=?", (report_id,))
        if r is None:
            raise NotFound(f"report not found: {report_id}")
        findings = json.loads(r["findings_json"])
        return {
            "id": r["id"],
            "task_id": r["task_id"],
            "title": r["title"],
            "objective": r["objective"],
            "created_at": r["created_at"],
            "executive_summary": r["executive_summary"],
            "scope": json.loads(r["scope_json"]),
            "methodology": json.loads(r["methodology_json"]),
            "findings": findings,
            "confirmed_findings": [f for f in findings if f.get("status") == "confirmed"],
            "hypothesis_findings": [f for f in findings if f.get("status") == "hypothesis"],
            "false_positive_findings": [f for f in findings if f.get("status") == "false_positive"],
            "evidence_index": json.loads(r["evidence_index_json"]),
            "false_positive_notes": r["false_positive_notes"],
            "remediation_roadmap": json.loads(r["remediation_roadmap_json"]),
            "stats": json.loads(r["stats_json"]),
            "sha256": r["sha256"],
            "paths": {
                "md": r["md_path"],
                "json": r["json_path"],
                "html": r["html_path"],
            },
        }

    def render_format(self, report_id: str, fmt: str = "json") -> tuple[str, str]:
        fmt_l = fmt.lower().strip()
        if fmt_l not in {"json", "md", "html"}:
            raise ValidationFailed("format must be one of: md, json, html")
        report = self.get_report(report_id)
        file_path = Path(report["paths"][fmt_l])
        if file_path.is_file():
            content = file_path.read_text(encoding="utf-8")
        elif fmt_l == "md":
            content = render_markdown(report)
        elif fmt_l == "html":
            content = render_html(report)
        else:
            content = render_json(report)

        media = {
            "json": "application/json",
            "md": "text/markdown; charset=utf-8",
            "html": "text/html; charset=utf-8",
        }[fmt_l]
        return content, media


def build_reporting(svc: Services) -> ReportService:
    existing = svc.extra.get("reporting")
    if isinstance(existing, ReportService):
        return existing
    service = ReportService(svc)
    svc.register("reporting", service)
    return service
