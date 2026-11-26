"""Orchestrator: 15-stage stateful autonomous investigation engine with DAG wave execution and recovery."""
from __future__ import annotations

import asyncio
import inspect
from typing import Any

from ..agents import BaseAgent, RuntimeAgentContext, build_default_agents
from ..core.errors import ExecutorHalted, ModelUnavailable, PolicyDenied, ValidationFailed
from ..core.interfaces import EvidenceSink, ModelGateway, PolicyGate, ToolCatalog
from ..core.services import Services
from ..core.types import (
    TERMINAL_STATES,
    AgentResult,
    AutonomyLevel,
    ChatMessage,
    ExecStatus,
    Finding,
    ModelRole,
    Plan,
    PlanStep,
    ScopeSpec,
    StepState,
    Task,
    TaskState,
)
from ..reporting.service import ReportService, build_reporting
from .invoker import Invoker, TaskPausedSignal
from .planner import (
    Planner,
    extract_candidate_targets,
    is_likely_local_path,
    is_target_in_scope,
    topological_waves,
    validate_plan,
)
from .store import TaskStore

# Fallback tool order per agent for bounded (max 1) step failure recovery
_FALLBACK_TOOLS: dict[str, list[str]] = {
    "recon": ["nmap", "ping", "dig", "host"],
    "network": ["tshark", "traceroute"],
    "web": ["curl", "whatweb", "nikto"],
    "exploit_lab": ["searchsploit", "nmap"],
    "forensics": ["sha256sum", "file", "exiftool", "fls", "mmls", "mactime"],
    "osint": ["whois", "dig", "theHarvester"],
    "reverse": ["file", "readelf", "objdump", "rabin2", "strings"],
    "malware": ["sha256sum", "file", "strings", "clamscan"],
    "wireless": ["iw", "tshark"],
}


async def _maybe_await(val: Any) -> Any:
    if inspect.isawaitable(val):
        return await val
    return val


class Orchestrator:
    """15-stage stateful task engine coordinating Planner, 11 specialized Agents, Invoker, and ReportService."""

    def __init__(
        self,
        svc: Services,
        *,
        store: TaskStore | None = None,
        invoker: Invoker | None = None,
        agents: dict[str, BaseAgent] | None = None,
        planner: Planner | None = None,
        reporting: ReportService | None = None,
    ):
        self.svc = svc
        self.store = store or TaskStore(svc.db)
        self.agents: dict[str, BaseAgent] = agents or build_default_agents()
        self.invoker = invoker or Invoker(svc, self.store)
        self.invoker.set_pause_checker(lambda tid: tid in self._pause_flags)
        self.planner = planner or Planner(svc, self.agents)
        self.reporting = reporting or svc.extra.get("reporting") or build_reporting(svc)

        self._running: dict[str, asyncio.Task[None]] = {}
        self._pause_flags: set[str] = set()
        self._cancel_flags: set[str] = set()

        # Startup crash recovery: transition interrupted in-flight tasks from a prior run to PAUSED
        recovered = self.store.recover_interrupted()
        for rt in recovered:
            self.svc.audit.append("orchestrator", "task.recovered", rt.id, {"state": rt.state.value})

    def list_agents(self) -> list[dict[str, Any]]:
        return [ag.spec_dict() for ag in self.agents.values()]

    def get_task(self, task_id: str) -> Task | None:
        return self.store.get(task_id)

    def require_task(self, task_id: str) -> Task:
        return self.store.require(task_id)

    def list_tasks(self, state: str | None = None, limit: int = 50) -> list[Task]:
        return self.store.list(state=state, limit=limit)

    def get_task_logs(self, task_id: str, limit: int = 500) -> list[dict[str, Any]]:
        return self.store.get_logs(task_id, limit=limit)

    def get_task_findings(self, task_id: str) -> list[Finding]:
        return self.store.get_findings(task_id)

    def _log_stage(
        self,
        task_id: str,
        stage: str,
        message: str,
        *,
        level: str = "INFO",
        step_id: str | None = None,
        agent: str | None = None,
        execution_id: str | None = None,
        data: dict[str, Any] | None = None,
    ) -> None:
        entry = self.store.append_log(
            task_id,
            stage,
            message,
            level=level,
            step_id=step_id,
            agent=agent,
            execution_id=execution_id,
            data=data,
        )
        self.svc.events.publish(
            "task.log",
            task_id=task_id,
            stage=stage,
            level=level,
            step_id=step_id,
            agent=agent,
            message=message,
            ts=entry["ts"],
        )

    def _set_state(self, task_id: str, state: TaskState, **kwargs: Any) -> Task:
        t = self.store.update_state(task_id, state, **kwargs)
        self.svc.events.publish("task.state", task_id=task_id, state=state.value, error=t.error, report_id=t.report_id)
        return t

    async def submit_task(
        self,
        objective: str,
        autonomy: AutonomyLevel | str | None = None,
        scope_name: str | None = None,
        *,
        plan: Plan | None = None,
        wait: bool = False,
    ) -> Task:
        if not objective or not objective.strip():
            raise ValidationFailed("objective must not be empty")

        settings = self.svc.extra.get("settings")
        default_auto = (
            AutonomyLevel(settings.get("autonomy_default", self.svc.config.default_autonomy.value))
            if settings is not None
            else self.svc.config.default_autonomy
        )
        eff_autonomy = AutonomyLevel(autonomy) if autonomy is not None else default_auto

        policy: PolicyGate | None = self.svc.extra.get("policy")
        active_sc = policy.active_scope() if policy is not None and hasattr(policy, "active_scope") else None
        eff_scope_name = scope_name or (active_sc.name if active_sc else None)

        # Stage 01: Receive
        task = self.store.create(objective.strip(), autonomy=eff_autonomy, scope_name=eff_scope_name)
        if plan is not None:
            catalog: ToolCatalog | None = (
                self.svc.extra.get("registry") or self.svc.extra.get("tools") or self.svc.extra.get("catalog")
            )
            validate_plan(plan, self.agents, catalog, active_sc)
            task = self.store.save_plan(task.id, plan)

        self._log_stage(
            task.id,
            "01_receive",
            f"Received task '{task.objective}' (autonomy={eff_autonomy.value}, scope={eff_scope_name or 'none'}).",
            data={"autonomy": eff_autonomy.value, "scope_name": eff_scope_name},
        )
        self.svc.audit.append(
            "operator",
            "task.created",
            task.id,
            {"objective": task.objective, "autonomy": eff_autonomy.value, "scope": eff_scope_name},
        )
        self.svc.events.publish("task.created", task_id=task.id, objective=task.objective, state=task.state.value)

        bg = asyncio.create_task(self._run_task(task.id, resuming=False))
        self._running[task.id] = bg
        bg.add_done_callback(lambda _: self._running.pop(task.id, None))

        if wait:
            await bg
            return self.store.require(task.id)
        return task

    async def wait_for_task(self, task_id: str, timeout: float = 30.0) -> Task:
        bg = self._running.get(task_id)
        if bg is not None:
            await asyncio.wait_for(asyncio.shield(bg), timeout=timeout)
        return self.store.require(task_id)

    async def cancel_task(self, task_id: str, reason: str = "operator cancelled") -> Task:
        task = self.store.require(task_id)
        if task.state in TERMINAL_STATES:
            return task
        self._cancel_flags.add(task_id)
        self._pause_flags.discard(task_id)
        bg = self._running.get(task_id)
        if bg is not None and not bg.done():
            bg.cancel()
            try:
                await bg
            except (asyncio.CancelledError, Exception):
                pass
        if task.plan:
            for st in task.plan.steps:
                if st.state in {StepState.PENDING, StepState.RUNNING, StepState.AWAITING_APPROVAL}:
                    st.state = StepState.SKIPPED
            self.store.save_plan(task_id, task.plan)
        updated = self._set_state(task_id, TaskState.CANCELLED, error=reason)
        self._log_stage(task_id, "cancel", f"Task cancelled: {reason}", level="WARNING")
        self.svc.audit.append("operator", "task.cancelled", task_id, {"reason": reason})
        return updated

    async def pause_task(self, task_id: str, reason: str = "operator paused") -> Task:
        task = self.store.require(task_id)
        if task.state in TERMINAL_STATES:
            raise ValidationFailed(f"cannot pause task in terminal state '{task.state.value}'")
        if task.state == TaskState.PAUSED:
            return task

        self._pause_flags.add(task_id)
        bg = self._running.get(task_id)
        if bg is not None and not bg.done():
            bg.cancel()
            try:
                await bg
            except (asyncio.CancelledError, Exception):
                pass

        latest = self.store.require(task_id)
        if latest.plan:
            for st in latest.plan.steps:
                if st.state in {StepState.RUNNING, StepState.AWAITING_APPROVAL}:
                    st.state = StepState.PENDING
            self.store.save_plan(task_id, latest.plan)
        updated = self._set_state(task_id, TaskState.PAUSED, error=reason)
        self._log_stage(task_id, "pause", f"Task paused: {reason}", level="INFO")
        self.svc.audit.append("operator", "task.paused", task_id, {"reason": reason})
        return updated

    async def resume_task(self, task_id: str, *, wait: bool = False) -> Task:
        task = self.store.require(task_id)
        if task.state != TaskState.PAUSED:
            raise ValidationFailed(f"only paused tasks can be resumed (current state: '{task.state.value}')")
        self._pause_flags.discard(task_id)
        self._cancel_flags.discard(task_id)

        if task.plan:
            for st in task.plan.steps:
                if st.state in {StepState.RUNNING, StepState.AWAITING_APPROVAL}:
                    st.state = StepState.PENDING
            self.store.save_plan(task_id, task.plan)

        updated = self._set_state(task_id, TaskState.RUNNING, error=None)
        self._log_stage(task_id, "resume", "Resuming paused task from remaining DAG steps.")
        self.svc.audit.append("operator", "task.resumed", task_id, {})

        bg = asyncio.create_task(self._run_task(task_id, resuming=True))
        self._running[task_id] = bg
        bg.add_done_callback(lambda _: self._running.pop(task_id, None))
        if wait:
            await bg
            return self.store.require(task_id)
        return updated

    async def handle_command(
        self,
        text: str,
        source: str = "text",
        *,
        autonomy: AutonomyLevel | str | None = None,
        wait: bool = False,
    ) -> dict[str, Any]:
        """Unified command entry point: identical scope, authorization, and policy path for text, voice, and terminal."""
        src = (source or "").strip().lower()
        if src not in {"text", "voice", "terminal"}:
            raise ValidationFailed("source must be 'text', 'voice', or 'terminal'")
        if not text or not text.strip():
            raise ValidationFailed("command text must not be empty")

        policy: PolicyGate | None = self.svc.extra.get("policy")
        scope = policy.active_scope() if policy is not None and hasattr(policy, "active_scope") else None

        self.svc.audit.append("operator", "command.received", src, {"source": src, "length": len(text)})

        classification = await self.planner.classify_intent(text, scope=scope)

        if classification.intent == "out_of_scope_refusal":
            resp = {
                "kind": "blocked",
                "source": src,
                "reason": classification.reason,
            }
            cid = self.store.record_command(
                source=src,
                input_text=text,
                intent="blocked",
                task_id=None,
                response=resp,
            )
            self.svc.audit.append("orchestrator", "command.blocked", cid, {"source": src, "reason": classification.reason})
            return {**resp, "conversation_id": cid}

        if classification.intent == "question":
            answer = await self._answer_question(classification.normalized_objective)
            resp = {
                "kind": "answer",
                "source": src,
                "answer": answer,
            }
            cid = self.store.record_command(
                source=src,
                input_text=text,
                intent="answer",
                task_id=None,
                response=resp,
            )
            self.svc.audit.append("orchestrator", "command.answered", cid, {"source": src})
            return {**resp, "conversation_id": cid}

        # Investigation intent: enforce active authorization scope identically across all sources
        has_network_target = any(not is_likely_local_path(t) for t in classification.extracted_targets)
        if scope is None and (has_network_target or not classification.extracted_targets):
            reason = "No active authorization ScopeSpec is loaded; activate an authorized scope before running investigations."
            resp = {
                "kind": "blocked",
                "source": src,
                "reason": reason,
            }
            cid = self.store.record_command(
                source=src,
                input_text=text,
                intent="blocked",
                task_id=None,
                response=resp,
            )
            self.svc.audit.append("orchestrator", "command.blocked", cid, {"source": src, "reason": reason})
            return {**resp, "conversation_id": cid}

        task = await self.submit_task(classification.normalized_objective, autonomy=autonomy, wait=wait)
        resp = {
            "kind": "task",
            "source": src,
            "task_id": task.id,
            "task": task.model_dump(mode="json"),
        }
        cid = self.store.record_command(
            source=src,
            input_text=text,
            intent="task",
            task_id=task.id,
            response={"kind": "task", "task_id": task.id},
        )
        return {**resp, "conversation_id": cid}

    async def _answer_question(self, question: str) -> str:
        """Answer informational questions from local catalog/intel or ModelGateway without running tools."""
        catalog: ToolCatalog | None = (
            self.svc.extra.get("registry") or self.svc.extra.get("tools") or self.svc.extra.get("catalog")
        )
        local_facts: list[str] = []
        if catalog is not None:
            specs = catalog.all_specs()
            for sp in specs:
                if sp.name.lower() in question.lower():
                    local_facts.append(f"Tool '{sp.name}' ({sp.category}, risk={sp.risk.value}): {sp.description}. {sp.docs}")
            if not local_facts and "tool" in question.lower():
                local_facts.append("Catalog tools: " + ", ".join(s.name for s in specs[:20]))

        models: ModelGateway | None = self.svc.extra.get("models")
        if models is not None:
            try:
                if await models.available():
                    ctx_note = "\n".join(local_facts) if local_facts else "No matching local tool spec."
                    reply = await models.chat(
                        ModelRole.FAST,
                        [
                            ChatMessage(
                                role="system",
                                content=(
                                    "You are PHANTOM OS cybersecurity assistant. Provide a concise, accurate, "
                                    "defensive explanation grounded in the provided local facts. Never invent CVE IDs."
                                ),
                            ),
                            ChatMessage(role="user", content=f"Question: {question}\nLocal facts:\n{ctx_note}"),
                        ],
                        temperature=0.2,
                        max_tokens=400,
                    )
                    if reply.content and reply.content.strip():
                        return reply.content.strip()
            except (ModelUnavailable, Exception):
                pass

        if local_facts:
            return " ".join(local_facts)
        return (
            f"Advisory response (offline mode): '{question}'. All active target assessments require an "
            f"authorized ScopeSpec and execute exclusively through policy-validated ToolSpecs."
        )

    def _check_interrupted(self, task_id: str) -> None:
        if task_id in self._cancel_flags:
            raise asyncio.CancelledError("task cancelled")
        if task_id in self._pause_flags:
            raise TaskPausedSignal("task paused")

    async def _run_task(self, task_id: str, *, resuming: bool = False) -> None:
        try:
            task = self.store.require(task_id)
            self._check_interrupted(task_id)

            policy: PolicyGate | None = self.svc.extra.get("policy")
            scope: ScopeSpec | None = policy.active_scope() if policy is not None and hasattr(policy, "active_scope") else None
            catalog: ToolCatalog | None = (
                self.svc.extra.get("registry") or self.svc.extra.get("tools") or self.svc.extra.get("catalog")
            )
            models: ModelGateway | None = self.svc.extra.get("models")
            ev_sink: EvidenceSink | None = self.svc.extra.get("evidence")

            # Load persisted runtime state when resuming
            saved_ctx = self.store.get_context(task_id)
            collected_findings: list[Finding] = self.store.get_findings(task_id)
            prior_assets: list[dict[str, Any]] = list(saved_ctx.get("prior_assets") or [])
            prior_eids: list[str] = list(saved_ctx.get("prior_evidence_ids") or [])
            recovered_steps: set[str] = set(saved_ctx.get("recovered_steps") or [])

            if task.plan is None:
                self._set_state(task_id, TaskState.PLANNING)

                # Stage 02: Normalize
                norm_obj = self.planner.normalize_objective(task.objective)
                candidate_targets = extract_candidate_targets(norm_obj)
                self.store.update_state(task_id, TaskState.PLANNING, normalized_objective=norm_obj)
                self._log_stage(task_id, "02_normalize", f"Normalized objective; extracted targets={candidate_targets}.")

                # Stage 03: Retrieve context
                pctx = await self.planner.retrieve_context(norm_obj)
                scope = pctx.scope
                self._log_stage(
                    task_id,
                    "03_retrieve_context",
                    f"Retrieved planning context (scope={scope.name if scope else 'none'}, installed_tools={len(pctx.all_installed)}).",
                )

                # Stage 04: Classify & Understand
                intent_res = await self.planner.classify_intent(norm_obj, scope=scope)
                self._log_stage(task_id, "04_classify", f"Classified intent='{intent_res.intent}' ({intent_res.reason}).")
                if intent_res.intent == "out_of_scope_refusal":
                    raise PolicyDenied(intent_res.reason, reasons=[intent_res.reason])

                # Stage 05: Verify Scope & Authorization
                has_network_target = any(not is_likely_local_path(t) for t in candidate_targets)
                if scope is None and (has_network_target or not candidate_targets) and task.autonomy != AutonomyLevel.ASSISTANT:
                    raise PolicyDenied("No active ScopeSpec is loaded for target assessment.", reasons=["no_active_scope"])
                if scope is not None:
                    for t in candidate_targets:
                        if not is_likely_local_path(t) and not is_target_in_scope(t, scope):
                            raise PolicyDenied(
                                f"Target '{t}' is outside active scope '{scope.name}'.",
                                reasons=[f"out_of_scope:{t}"],
                            )
                self._log_stage(
                    task_id,
                    "05_verify_scope",
                    f"Verified authorization boundary (scope={scope.name if scope else 'local_only'}).",
                )

                # Stage 06: Inspect Available Tools
                self._log_stage(
                    task_id,
                    "06_inspect_tools",
                    f"Available verified/installed non-GUI tools: {sorted(pctx.all_installed)}.",
                    data={"installed_tools": sorted(pctx.all_installed)},
                )

                # Lock immutable authorized target set BEFORE any untrusted tool output is ever observed
                locked_targets: set[str] = set(candidate_targets)
                if scope is not None:
                    locked_targets.update(scope.assets)
                    locked_targets.update(scope.ip_ranges)
                    locked_targets.update(scope.hostnames)
                saved_ctx["locked_targets"] = sorted(locked_targets)
                self.store.save_context(task_id, saved_ctx)

                # Stage 07: Create & Validate DAG Plan
                plan = await self.planner.create_plan(
                    norm_obj,
                    pctx=pctx,
                    allowed_targets=locked_targets if locked_targets else None,
                )
                task = self.store.save_plan(task_id, plan)
                self._log_stage(
                    task_id,
                    "07_plan",
                    f"Created validated DAG plan with {len(plan.steps)} step(s).",
                    data={"steps": [s.id for s in plan.steps]},
                )
                self.svc.events.publish("task.planned", task_id=task_id, plan=plan.model_dump(mode="json"))
            else:
                plan = task.plan
                locked_targets = set(saved_ctx.get("locked_targets") or extract_candidate_targets(task.objective))
                if scope is not None:
                    locked_targets.update(scope.assets)
                    locked_targets.update(scope.ip_ranges)
                    locked_targets.update(scope.hostnames)
                if resuming:
                    self._log_stage(task_id, "07_plan", f"Loaded existing DAG plan ({len(plan.steps)} step(s)) for resume.")

            self._check_interrupted(task_id)

            # ASSISTANT mode: explains & plans, executes zero subprocesses
            if task.autonomy == AutonomyLevel.ASSISTANT:
                for st in plan.steps:
                    if st.tool is not None:
                        st.state = StepState.SKIPPED
                        st.result_summary = "Skipped execution in assistant autonomy mode (advisory plan only)."
                        st.verified = False
                    else:
                        st.state = StepState.DONE
                        st.result_summary = "Advisory step recorded."
                        st.verified = False
                self.store.save_plan(task_id, plan)
                summary = f"Assistant mode advisory plan generated ({len(plan.steps)} step(s); zero tools executed)."
                self._set_state(task_id, TaskState.COMPLETED, final_summary=summary)
                self._log_stage(task_id, "15_persist_memory", summary)
                return

            # Stage 08: Topological Wave Dispatch
            self._set_state(task_id, TaskState.RUNNING)
            waves = topological_waves(plan.steps)
            max_conc = max(1, min(scope.max_concurrency if scope else 2, self.svc.config.max_concurrent_exec))
            sem = asyncio.Semaphore(max_conc)

            self._log_stage(
                task_id,
                "08_dispatch",
                f"Dispatching {len(waves)} topological wave(s) (max_concurrency={max_conc}).",
            )

            step_map = {s.id: s for s in plan.steps}
            report_generated_id: str | None = task.report_id

            for wave_idx, wave in enumerate(waves, start=1):
                self._check_interrupted(task_id)
                pending_in_wave = [s for s in wave if s.state == StepState.PENDING]
                if not pending_in_wave:
                    continue

                async def _execute_single_step(step: PlanStep) -> tuple[PlanStep, AgentResult | None]:
                    async with sem:
                        self._check_interrupted(task_id)
                        # Check if upstream dependency failed/blocked (skip unless reporting/research)
                        failed_deps = [
                            d for d in step.depends_on
                            if step_map[d].state in {StepState.FAILED, StepState.BLOCKED, StepState.SKIPPED}
                        ]
                        if failed_deps and step.agent not in {"reporting", "research"}:
                            step.state = StepState.SKIPPED
                            step.verified = False
                            step.result_summary = f"Skipped because dependency {', '.join(failed_deps)} did not complete."
                            self.store.save_plan(task_id, plan)
                            return step, None

                        step.state = StepState.RUNNING
                        self.store.save_plan(task_id, plan)
                        self.svc.events.publish("step.started", task_id=task_id, step_id=step.id, agent=step.agent, tool=step.tool)

                        result = await self._run_agent_step(
                            task=self.store.require(task_id),
                            step=step,
                            scope=scope,
                            catalog=catalog,
                            models=models,
                            ev_sink=ev_sink,
                            prior_findings=collected_findings,
                            prior_assets=prior_assets,
                            prior_eids=prior_eids,
                        )
                        return step, result

                wave_results = await asyncio.gather(*[_execute_single_step(st) for st in pending_in_wave])

                # Stage 10 (Observe), Stage 11 (Verify), Stage 12 (Adaptive Bounded Recovery)
                self._set_state(task_id, TaskState.VERIFYING)
                for step, ag_res in wave_results:
                    if ag_res is None:
                        continue

                    self._log_stage(
                        task_id,
                        "10_observe",
                        f"Observed result from agent '{step.agent}' (ok={ag_res.ok}): {ag_res.summary}",
                        step_id=step.id,
                        agent=step.agent,
                    )

                    # Stage 12: Bounded failure recovery (max 1 recovery attempt per step!)
                    if not ag_res.ok and step.id not in recovered_steps and step.tool is not None and not ag_res.needs_human:
                        recovered_steps.add(step.id)
                        fallback_tool = self._choose_fallback_tool(step.agent, step.tool, catalog)
                        recovery_tool = fallback_tool or step.tool
                        self._log_stage(
                            task_id,
                            "12_adapt_recover",
                            f"Bounded recovery (1/1) for step '{step.id}': switching/retrying with tool '{recovery_tool}'.",
                            level="WARNING",
                            step_id=step.id,
                            agent=step.agent,
                        )
                        step.tool = recovery_tool
                        step.args = {}  # Let agent build clean args for fallback tool on locked step.target
                        validate_plan(
                            plan,
                            self.agents,
                            catalog,
                            scope,
                            allowed_targets=locked_targets if locked_targets else None,
                        )
                        ag_res = await self._run_agent_step(
                            task=self.store.require(task_id),
                            step=step,
                            scope=scope,
                            catalog=catalog,
                            models=models,
                            ev_sink=ev_sink,
                            prior_findings=collected_findings,
                            prior_assets=prior_assets,
                            prior_eids=prior_eids,
                        )

                    # Stage 11: Strict Verification Gate
                    verified = self._verify_step_outcome(step, ag_res)
                    step.verified = verified
                    step.result_summary = ag_res.summary

                    if ag_res.ok and (verified or step.tool is None):
                        step.state = StepState.DONE
                    elif any("denied" in r.lower() or "blocked" in r.lower() for r in [ag_res.summary]):
                        step.state = StepState.BLOCKED
                        step.verified = False
                    else:
                        step.state = StepState.FAILED
                        step.verified = False

                    self._log_stage(
                        task_id,
                        "11_verify",
                        f"Step '{step.id}' state={step.state.value}, verified={step.verified}.",
                        step_id=step.id,
                        agent=step.agent,
                        data={"state": step.state.value, "verified": step.verified},
                    )
                    self.svc.events.publish(
                        "step.finished",
                        task_id=task_id,
                        step_id=step.id,
                        agent=step.agent,
                        state=step.state.value,
                        verified=step.verified,
                    )

                    if ag_res.ok:
                        if step.agent == "reporting":
                            # ReportingAgent produces the deduplicated/correlated findings list
                            collected_findings = list(ag_res.findings)
                            if ag_res.data.get("report_id"):
                                report_generated_id = str(ag_res.data["report_id"])
                        else:
                            collected_findings.extend(ag_res.findings)
                        for eid in ag_res.evidence_ids:
                            if eid and eid not in prior_eids:
                                prior_eids.append(eid)
                        if isinstance(ag_res.data.get("assets"), list):
                            prior_assets.extend(ag_res.data["assets"])

                    self.store.save_plan(task_id, plan)
                    self.store.save_findings(task_id, collected_findings)
                    saved_ctx.update(
                        {
                            "prior_assets": prior_assets,
                            "prior_evidence_ids": prior_eids,
                            "recovered_steps": sorted(recovered_steps),
                        }
                    )
                    self.store.save_context(task_id, saved_ctx)

                    # Ask human & pause if agent explicitly needs human input
                    if ag_res.needs_human:
                        self._set_state(task_id, TaskState.PAUSED, error=f"needs_human: {ag_res.needs_human}")
                        self._log_stage(
                            task_id,
                            "12_adapt_recover",
                            f"Task paused awaiting human guidance: {ag_res.needs_human}",
                            level="WARNING",
                            step_id=step.id,
                            agent=step.agent,
                        )
                        self.svc.events.publish("task.needs_human", task_id=task_id, step_id=step.id, detail=ag_res.needs_human)
                        return

                if wave_idx < len(waves):
                    self._set_state(task_id, TaskState.RUNNING)

            # Stage 13: Correlate & Verify Findings
            correlated_findings, _ = self.reporting.correlate_and_verify_findings(collected_findings, task_id)
            self.store.save_findings(task_id, correlated_findings)
            self._log_stage(
                task_id,
                "13_correlate_findings",
                f"Correlated {len(correlated_findings)} finding(s) across all waves.",
            )

            # Stage 14: Generate Evidence-Backed Report (if ReportingAgent didn't already generate it)
            if report_generated_id is None:
                rep = self.reporting.generate(
                    task=self.store.require(task_id),
                    findings=correlated_findings,
                    scope=scope,
                )
                report_generated_id = rep["id"]
            self._log_stage(
                task_id,
                "14_report",
                f"Evidence-backed report ready: {report_generated_id}.",
                data={"report_id": report_generated_id},
            )

            # Stage 15: Persist Investigation Summary to Memory (if registered) & Complete Task
            verified_steps = sum(1 for s in plan.steps if s.verified)
            confirmed_cnt = sum(1 for f in correlated_findings if f.status == "confirmed")
            hyp_cnt = sum(1 for f in correlated_findings if f.status == "hypothesis")
            final_summary = (
                f"Completed {verified_steps}/{len(plan.steps)} verified step(s); "
                f"{confirmed_cnt} confirmed finding(s), {hyp_cnt} hypothesis item(s); report={report_generated_id}."
            )

            mem_svc = self.svc.extra.get("memory")
            if mem_svc is not None:
                for m_name in ("add", "store", "remember", "put"):
                    fn = getattr(mem_svc, m_name, None)
                    if callable(fn):
                        try:
                            await _maybe_await(
                                fn(
                                    category="investigation_summary",
                                    content=f"[{task.id}] {task.objective}: {final_summary}",
                                    source=f"orchestrator:{task.id}",
                                    metadata={"task_id": task.id, "report_id": report_generated_id},
                                )
                            )
                        except TypeError:
                            try:
                                await _maybe_await(fn(f"[{task.id}] {task.objective}: {final_summary}"))
                            except Exception:
                                pass
                        except Exception:
                            pass
                        break

            self._log_stage(task_id, "15_persist_memory", final_summary)
            self._set_state(
                task_id,
                TaskState.COMPLETED,
                final_summary=final_summary,
                report_id=report_generated_id,
                error=None,
            )
            self.svc.audit.append(
                "orchestrator",
                "task.completed",
                task_id,
                {"verified_steps": verified_steps, "confirmed_findings": confirmed_cnt, "report_id": report_generated_id},
            )

        except TaskPausedSignal as p_exc:
            latest = self.store.get(task_id)
            if latest and latest.plan:
                for st in latest.plan.steps:
                    if st.state in {StepState.RUNNING, StepState.AWAITING_APPROVAL}:
                        st.state = StepState.PENDING
                self.store.save_plan(task_id, latest.plan)
            if latest and latest.state not in TERMINAL_STATES:
                self._set_state(task_id, TaskState.PAUSED, error=str(p_exc) or "paused")
        except asyncio.CancelledError:
            latest = self.store.get(task_id)
            if task_id in self._pause_flags:
                if latest and latest.plan:
                    for st in latest.plan.steps:
                        if st.state in {StepState.RUNNING, StepState.AWAITING_APPROVAL}:
                            st.state = StepState.PENDING
                    self.store.save_plan(task_id, latest.plan)
                if latest and latest.state not in TERMINAL_STATES:
                    self._set_state(task_id, TaskState.PAUSED, error="operator paused")
            elif latest and latest.state not in TERMINAL_STATES:
                self._set_state(task_id, TaskState.CANCELLED, error="cancelled")
        except (PolicyDenied, ExecutorHalted, ValidationFailed) as sec_exc:
            self._log_stage(task_id, "error", f"Task halted/denied: {sec_exc}", level="ERROR")
            self._set_state(task_id, TaskState.FAILED, error=str(sec_exc))
            self.svc.audit.append("orchestrator", "task.failed", task_id, {"error": str(sec_exc)})
        except Exception as exc:
            self._log_stage(task_id, "error", f"Unhandled task error: {type(exc).__name__}: {exc}", level="ERROR")
            self._set_state(task_id, TaskState.FAILED, error=f"{type(exc).__name__}: {exc}")
            self.svc.audit.append("orchestrator", "task.failed", task_id, {"error": str(exc)})

    def _choose_fallback_tool(self, agent_name: str, failed_tool: str, catalog: ToolCatalog | None) -> str | None:
        candidates = _FALLBACK_TOOLS.get(agent_name, [])
        for cand in candidates:
            if cand == failed_tool:
                continue
            if catalog is None:
                return cand
            try:
                if catalog.status(cand).installed:
                    return cand
            except Exception:
                continue
        return None

    async def _run_agent_step(
        self,
        *,
        task: Task,
        step: PlanStep,
        scope: ScopeSpec | None,
        catalog: ToolCatalog | None,
        models: ModelGateway | None,
        ev_sink: EvidenceSink | None,
        prior_findings: list[Finding],
        prior_assets: list[dict[str, Any]],
        prior_eids: list[str],
    ) -> AgentResult:
        agent = self.agents[step.agent]
        inputs: dict[str, Any] = {
            **step.args,
            "args": dict(step.args),
            "tool": step.tool,
            "target": step.target or step.args.get("target") or step.args.get("url") or step.args.get("path"),
            "prior_findings": [f.model_dump(mode="json") for f in prior_findings],
            "prior_assets": list(prior_assets),
            "prior_evidence_ids": list(prior_eids),
            "task": task,
            "scope": scope,
            "reporting": self.reporting,
        }
        ctx = RuntimeAgentContext(
            task_id=task.id,
            objective=task.objective,
            step_id=step.id,
            inputs=inputs,
            invoker=self.invoker,
            agent_name=agent.name,
            allowed_tools=agent.allowed_tools,
            max_steps=agent.max_steps,
            models=models,
            policy=self.svc.extra.get("policy"),
            catalog=catalog,
            evidence=ev_sink,
            services=self.svc,
        )
        res = await agent.run(ctx)
        if ctx.executions:
            last_exec = ctx.executions[-1][2]
            if last_exec is not None:
                step.execution_id = last_exec.execution_id
        return res

    @staticmethod
    def _verify_step_outcome(step: PlanStep, result: AgentResult) -> bool:
        """A tool step is verified=True ONLY when actual execution succeeded with observed output/evidence."""
        if not result.ok:
            return False
        if step.tool is not None:
            return bool(step.execution_id and (result.evidence_ids or result.data))
        # Analytical steps (research, reporting): verified when backed by prior/dataset evidence or report artifact
        if step.agent == "reporting":
            return bool(result.data.get("report_id"))
        if step.agent == "research":
            return bool(result.data.get("dataset_cves") or result.data.get("attack_techniques") or result.evidence_ids)
        return False
