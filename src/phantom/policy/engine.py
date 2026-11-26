"""Deterministic PolicyEngine implementing core.interfaces.PolicyGate."""
from __future__ import annotations

import re
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime, timezone
from typing import Any

from ..core.audit import AuditLog
from ..core.errors import ValidationFailed
from ..core.interfaces import PolicyGate
from ..core.services import Services
from ..core.toolspec import ToolCatalog
from ..core.types import (
    RISK_ORDER,
    AutonomyLevel,
    PolicyDecision,
    RiskClass,
    ScopeSpec,
    ToolProposal,
    Verdict,
)
from .approvals import ApprovalQueue
from .args import ArgumentBuilder
from .scope import ResolverFn, ScopeLoader, TargetMatcher


class PolicyEngine(PolicyGate):
    """Deterministic external gatekeeper. Never calls any LLM; LLM cannot edit ScopeSpec."""

    def __init__(
        self,
        *,
        catalog: ToolCatalog,
        scope_loader: ScopeLoader,
        approvals: ApprovalQueue | None = None,
        audit: AuditLog | None = None,
        agent_permissions: Mapping[str, frozenset[str]] | None = None,
        autonomy_of: Callable[[str], AutonomyLevel] | None = None,
        halted_fn: Callable[[], bool] | None = None,
        resolver: ResolverFn | None = None,
        lab_cidrs_fn: Callable[[], Sequence[str]] | None = None,
        extra_read_roots_fn: Callable[[str], list[str]] | None = None,
        write_roots_fn: Callable[[str], list[str]] | None = None,
        default_autonomy: AutonomyLevel = AutonomyLevel.LAB,
    ):
        self.catalog = catalog
        self.scope_loader = scope_loader
        self.approvals = approvals
        self.audit = audit
        self.agent_permissions = agent_permissions
        self.autonomy_of = autonomy_of
        self.halted_fn = halted_fn
        self.resolver = resolver
        self.lab_cidrs_fn = lab_cidrs_fn or (lambda: ())
        self.extra_read_roots_fn = extra_read_roots_fn or (lambda _tid: [])
        self.write_roots_fn = write_roots_fn or (lambda _tid: [])
        self.default_autonomy = default_autonomy
        self.arg_builder = ArgumentBuilder()

    def active_scope(self) -> ScopeSpec | None:
        return self.scope_loader.active_scope()

    def _audit(self, proposal: ToolProposal, decision: PolicyDecision) -> None:
        if self.audit is None:
            return
        self.audit.append(
            "policy",
            f"policy.{decision.verdict.value}",
            proposal.tool,
            {
                "task_id": proposal.task_id,
                "agent": proposal.agent,
                "target": proposal.target,
                "risk": decision.effective_risk.value,
                "reasons": decision.reasons,
                "rule_ids": decision.rule_ids,
                "argv": decision.argv,
            },
        )

    def _deny(self, proposal: ToolProposal, reason: str, rule_id: str, risk: RiskClass = RiskClass.PASSIVE) -> PolicyDecision:
        dec = PolicyDecision(verdict=Verdict.DENY, reasons=[reason], rule_ids=[rule_id], effective_risk=risk, argv=None)
        self._audit(proposal, dec)
        return dec

    def evaluate(self, proposal: ToolProposal) -> PolicyDecision:
        # 1. Emergency stop active
        if self.halted_fn and self.halted_fn():
            return self._deny(proposal, "emergency stop is active", "estop_halted")

        # 2. Tool existence, installation, and non-GUI enforcement
        spec = self.catalog.spec(proposal.tool)
        if spec is None:
            return self._deny(proposal, f"unknown tool '{proposal.tool}'", "unknown_tool")
        if spec.gui:
            return self._deny(proposal, f"GUI tool '{proposal.tool}' cannot be executed by policy broker", "gui_tool_denied")
        st = self.catalog.status(proposal.tool)
        bin_path = st.path or self.catalog.resolve_path(proposal.tool)
        if not st.installed or not bin_path:
            return self._deny(proposal, f"tool '{proposal.tool}' is not installed", "tool_not_installed")

        # 3. Agent permission boundary
        if self.agent_permissions is not None and proposal.agent != "terminal":
            allowed_for_agent = self.agent_permissions.get(proposal.agent)
            if allowed_for_agent is not None and proposal.tool not in allowed_for_agent:
                return self._deny(proposal, f"agent '{proposal.agent}' is not permitted to use '{proposal.tool}'", "agent_tool_denied", spec.risk)

        # 4. Strict argument validation and argv construction
        try:
            argv, arg_targets, norm_args = self.arg_builder.build(
                spec,
                bin_path,
                proposal.args,
                extra_read_roots=self.extra_read_roots_fn(proposal.task_id),
                write_roots=self.write_roots_fn(proposal.task_id),
            )
        except ValidationFailed as e:
            return self._deny(proposal, f"argument validation failed: {e}", "arg_validation_failed", spec.risk)

        # 5. Effective risk evaluation (max of base risk and matching RiskRules)
        eff_risk = spec.risk
        risk_reasons: list[str] = []
        rule_ids: list[str] = []
        for rr in spec.risk_rules:
            if rr.arg in norm_args:
                val_s = str(norm_args[rr.arg])
                if re.search(rr.value_pattern, val_s):
                    if RISK_ORDER[rr.risk] > RISK_ORDER[eff_risk]:
                        eff_risk = rr.risk
                    risk_reasons.append(rr.reason or f"risk escalated by {rr.arg}")
                    rule_ids.append(f"risk_rule:{rr.arg}")

        # 6. Autonomy check: Assistant mode executes nothing
        autonomy = self.autonomy_of(proposal.task_id) if self.autonomy_of else self.default_autonomy
        if autonomy == AutonomyLevel.ASSISTANT:
            return self._deny(proposal, "assistant autonomy mode recommends only; execution is disabled", "autonomy_assistant", eff_risk)

        # 7. Scope & target enforcement
        scope = self.active_scope()
        all_targets = ([proposal.target] if proposal.target else []) + [t for t in arg_targets if t != proposal.target]

        if spec.network or all_targets or eff_risk != RiskClass.PASSIVE:
            if scope is None:
                return self._deny(proposal, "no active authorized scope loaded", "no_active_scope", eff_risk)
            if scope.permitted_categories and spec.category not in scope.permitted_categories:
                return self._deny(
                    proposal,
                    f"category '{spec.category}' is outside scope '{scope.name}' permitted_categories",
                    "category_not_permitted",
                    eff_risk,
                )
            matcher = TargetMatcher(
                scope,
                resolver=self.resolver,
                lab_cidrs=self.lab_cidrs_fn(),
                now=datetime.now(timezone.utc),
            )
            if spec.network and not all_targets:
                return self._deny(proposal, "network tool proposal requires an explicit in-scope target", "missing_target", eff_risk)
            for tgt in all_targets:
                ok, reasons = matcher.check(tgt)
                if not ok:
                    return self._deny(proposal, "; ".join(reasons), "target_out_of_scope", eff_risk)

        # 8. Risk & approval gate
        # DESTRUCTIVE is never autonomous ALLOW
        if eff_risk == RiskClass.DESTRUCTIVE:
            if scope is None or RISK_ORDER[scope.max_risk] < RISK_ORDER[RiskClass.DESTRUCTIVE]:
                return self._deny(proposal, "destructive action blocked by scope policy", "destructive_denied", eff_risk)
            if self.approvals and self.approvals.is_approved(proposal, argv):
                dec = PolicyDecision(verdict=Verdict.ALLOW, reasons=["human-approved destructive operation"], rule_ids=[*rule_ids, "approved"], effective_risk=eff_risk, argv=argv)
                self._audit(proposal, dec)
                return dec
            dec = PolicyDecision(verdict=Verdict.NEEDS_APPROVAL, reasons=risk_reasons or ["destructive operation requires explicit approval"], rule_ids=[*rule_ids, "destructive_requires_approval"], effective_risk=eff_risk, argv=argv)
            self._audit(proposal, dec)
            return dec

        # Check exact human approval replay binding (used after operator approves HYBRID / elevated step)
        already_approved = bool(self.approvals and self.approvals.is_approved(proposal, argv))
        if already_approved:
            dec = PolicyDecision(verdict=Verdict.ALLOW, reasons=["operator approval verified"], rule_ids=[*rule_ids, "approved"], effective_risk=eff_risk, argv=argv)
            self._audit(proposal, dec)
            return dec

        if autonomy == AutonomyLevel.HYBRID:
            dec = PolicyDecision(verdict=Verdict.NEEDS_APPROVAL, reasons=["hybrid autonomy requires operator approval"], rule_ids=[*rule_ids, "autonomy_hybrid"], effective_risk=eff_risk, argv=argv)
            self._audit(proposal, dec)
            return dec

        if scope is not None and proposal.tool in scope.require_approval_for:
            dec = PolicyDecision(verdict=Verdict.NEEDS_APPROVAL, reasons=[f"scope '{scope.name}' requires approval for '{proposal.tool}'"], rule_ids=[*rule_ids, "scope_require_approval"], effective_risk=eff_risk, argv=argv)
            self._audit(proposal, dec)
            return dec

        if scope is not None and RISK_ORDER[eff_risk] > RISK_ORDER[scope.max_risk]:
            dec = PolicyDecision(
                verdict=Verdict.NEEDS_APPROVAL,
                reasons=risk_reasons or [f"effective risk '{eff_risk.value}' exceeds scope max_risk '{scope.max_risk.value}'"],
                rule_ids=[*rule_ids, "risk_exceeds_scope"],
                effective_risk=eff_risk,
                argv=argv,
            )
            self._audit(proposal, dec)
            return dec

        dec = PolicyDecision(verdict=Verdict.ALLOW, reasons=["within active scope and risk limit"], rule_ids=[*rule_ids, "scope_allow"], effective_risk=eff_risk, argv=argv)
        self._audit(proposal, dec)
        return dec


def build_policy_engine(
    svc: Services,
    *,
    catalog: ToolCatalog | None = None,
    resolver: ResolverFn | None = None,
) -> PolicyEngine:
    cat = catalog or svc.extra.get("registry")
    if cat is None:
        from ..registry.registry import build_tool_registry

        cat = build_tool_registry(svc, auto_refresh=False)

    loader = ScopeLoader(svc.config.scopes_dir, svc.db)
    approvals = ApprovalQueue(svc.db, audit=svc.audit, events=svc.events)
    svc.register("approvals", approvals)
    svc.register("scope_loader", loader)

    def _autonomy_of(task_id: str) -> AutonomyLevel:
        orch = svc.extra.get("orchestrator")
        if orch is not None:
            t = orch.store.get(task_id)
            if t is not None:
                return t.autonomy
        settings = svc.extra.get("settings")
        if settings is not None:
            v = settings.get("autonomy_default", None)
            if v:
                return AutonomyLevel(v)
        return svc.config.default_autonomy

    def _halted() -> bool:
        ex = svc.extra.get("executor")
        return bool(ex and ex.is_halted())

    def _lab_cidrs() -> Sequence[str]:
        lab = svc.extra.get("lab")
        if lab is not None and hasattr(lab, "lab_cidrs"):
            return lab.lab_cidrs()
        return ()

    def _read_roots(task_id: str) -> list[str]:
        roots = [str(svc.config.evidence_dir), str(svc.config.workdir)]
        if task_id:
            roots.append(str(svc.config.workdir / task_id))
        return roots

    def _write_roots(task_id: str) -> list[str]:
        return [str(svc.config.workdir / (task_id or "shared"))]

    engine = PolicyEngine(
        catalog=cat,
        scope_loader=loader,
        approvals=approvals,
        audit=svc.audit,
        autonomy_of=_autonomy_of,
        halted_fn=_halted,
        resolver=resolver,
        lab_cidrs_fn=_lab_cidrs,
        extra_read_roots_fn=_read_roots,
        write_roots_fn=_write_roots,
        default_autonomy=svc.config.default_autonomy,
    )
    svc.register("policy", engine)
    return engine
