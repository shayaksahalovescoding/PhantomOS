"""ReportingAgent: cross-step finding correlation, strict evidence-link verification, and ReportService invocation."""
from __future__ import annotations

from typing import Any

from ..core.interfaces import AgentContext
from ..core.types import AgentResult, Finding, Severity, Task
from .base import BaseAgent

_DEFAULT_REMEDIATION_BY_SEV = {
    Severity.CRITICAL: "Isolate affected lab service immediately, apply vendor patch, and verify configuration hardening.",
    Severity.HIGH: "Prioritize patching or disabling vulnerable component and restrict network exposure via firewall policy.",
    Severity.MEDIUM: "Apply recommended configuration hardening and validate remediation in a follow-up scan.",
    Severity.LOW: "Align configuration with baseline security standards during scheduled maintenance.",
    Severity.INFO: "Retain observation in the authorized lab asset baseline for ongoing monitoring.",
}


class ReportingAgent(BaseAgent):
    name = "reporting"
    description = (
        "Correlates and deduplicates findings across prior steps, downgrades any finding without verified "
        "evidence_ids to status='hypothesis', assigns remediation, and generates reports via ReportService."
    )
    allowed_tools = frozenset()
    max_steps = 2

    async def run(self, ctx: AgentContext) -> AgentResult:
        inp = self.validate_inputs(ctx)
        raw_findings: list[Any] = list(inp.get("prior_findings") or inp.get("findings") or [])
        ev_sink = self.get_evidence_sink(ctx)

        normalized: list[Finding] = []
        downgraded_count = 0

        for item in raw_findings:
            f = item if isinstance(item, Finding) else Finding.model_validate({**item, "task_id": item.get("task_id", ctx.task_id)})
            valid_eids: list[str] = []
            for eid in dict.fromkeys(e for e in f.evidence_ids if e and str(e).strip()):
                if ev_sink is not None:
                    ev = ev_sink.get(eid)
                    if ev is not None and ev_sink.verify(eid):
                        valid_eids.append(eid)
                else:
                    valid_eids.append(eid)

            status = f.status if f.status in {"confirmed", "hypothesis", "false_positive"} else "hypothesis"
            conf = f.confidence
            if status == "confirmed" and not valid_eids:
                status = "hypothesis"
                conf = min(conf, 0.5)
                downgraded_count += 1

            remediation = f.remediation.strip() or _DEFAULT_REMEDIATION_BY_SEV.get(f.severity, "Review finding and harden configuration.")
            normalized.append(
                f.model_copy(
                    update={
                        "task_id": ctx.task_id,
                        "evidence_ids": valid_eids,
                        "status": status,
                        "confidence": conf,
                        "remediation": remediation,
                    }
                )
            )

        # Deduplicate by (normalized title, severity)
        deduped_map: dict[tuple[str, str], Finding] = {}
        for f in normalized:
            key = (" ".join(f.title.lower().split()), f.severity.value)
            prev = deduped_map.get(key)
            if prev is None:
                deduped_map[key] = f
            else:
                merged_eids = list(dict.fromkeys([*prev.evidence_ids, *f.evidence_ids]))
                merged_refs = list(dict.fromkeys([*prev.references, *f.references]))
                if prev.status == "false_positive" and f.status == "false_positive":
                    merged_status = "false_positive"
                elif merged_eids and ("confirmed" in (prev.status, f.status)):
                    merged_status = "confirmed"
                else:
                    merged_status = "hypothesis"
                deduped_map[key] = prev.model_copy(
                    update={
                        "confidence": max(prev.confidence, f.confidence),
                        "description": f.description if len(f.description) > len(prev.description) else prev.description,
                        "remediation": f.remediation if len(f.remediation) > len(prev.remediation) else prev.remediation,
                        "evidence_ids": merged_eids,
                        "references": merged_refs,
                        "status": merged_status,
                    }
                )

        correlated = list(deduped_map.values())
        all_eids = list(dict.fromkeys(eid for f in correlated for eid in f.evidence_ids))

        svc = self.get_services(ctx)
        report_service = inp.get("reporting") or (svc.extra.get("reporting") if svc is not None else None)
        report_meta: dict[str, Any] = {}

        if report_service is not None and hasattr(report_service, "generate"):
            task_obj = inp.get("task")
            if isinstance(task_obj, dict):
                task_obj = Task.model_validate(task_obj)
            scope_obj = self.get_scope(ctx)
            generated = report_service.generate(
                task=task_obj if isinstance(task_obj, Task) else None,
                task_id=ctx.task_id,
                findings=correlated,
                scope=scope_obj,
                false_positive_notes=(
                    f"Correlated {len(raw_findings)} raw finding(s) into {len(correlated)} unique item(s); "
                    f"{downgraded_count} item(s) lacking verified evidence were downgraded to hypothesis."
                ),
            )
            report_meta = {
                "report_id": generated["id"],
                "sha256": generated["sha256"],
                "paths": generated["paths"],
                "stats": generated["stats"],
            }

        confirmed_n = sum(1 for f in correlated if f.status == "confirmed")
        hyp_n = sum(1 for f in correlated if f.status == "hypothesis")
        return AgentResult(
            agent=self.name,
            ok=True,
            summary=(
                f"Correlated {len(correlated)} finding(s) ({confirmed_n} confirmed, {hyp_n} hypothesis; "
                f"{downgraded_count} downgraded due to missing evidence)"
                + (f", report {report_meta['report_id']} generated." if report_meta.get("report_id") else ".")
            ),
            findings=correlated,
            evidence_ids=all_eids,
            proposals=[],
            data={
                "downgraded_to_hypothesis": downgraded_count,
                "confirmed_count": confirmed_n,
                "hypothesis_count": hyp_n,
                **report_meta,
            },
        )
