"""Invoker: the single policy -> (approval) -> executor -> evidence -> audit pipeline for ToolProposals."""
from __future__ import annotations

import asyncio
import hashlib
import inspect
import json
import threading
from collections.abc import Callable
from typing import Any

from ..agents.base import try_registry_parser
from ..core.errors import ExecutorHalted, NotFound
from ..core.interfaces import EvidenceSink, Executor, PolicyGate, ToolCatalog
from ..core.services import Services, new_id
from ..core.types import (
    AutonomyLevel,
    ExecRequest,
    ExecResult,
    ExecStatus,
    PolicyDecision,
    RiskClass,
    StepState,
    TaskState,
    ToolProposal,
    Verdict,
    utcnow,
)
from .store import TaskStore


class TaskPausedSignal(Exception):
    """Internal control-flow signal raised when a task is paused mid-wait."""


class FallbackApprovalStore:
    """Built-in SQLite + async waiter approval store used when svc.extra['approvals'] is absent.

    Duck-typed Approval Interface (supported both on this store and external policy stores):
      * ``create_request(proposal, decision) -> str`` or ``request(proposal, decision) -> str | dict``
      * ``resolve(approval_id, approve: bool, note: str = "", actor: str = "operator") -> dict``
      * ``get(approval_id) -> dict | None`` (with ``status`` in ``pending|approved|rejected``)
      * ``list_pending(task_id: str | None = None) -> list[dict]``
      * Optional async ``wait_for(approval_id) -> tuple[bool, str]``
    """

    def __init__(self, svc: Services, store: TaskStore):
        self.svc = svc
        self.store = store
        self._lock = threading.Lock()
        self._waiters: dict[str, list[tuple[asyncio.AbstractEventLoop, asyncio.Event]]] = {}

    def create_request(self, proposal: ToolProposal, decision: PolicyDecision) -> str:
        aid = new_id("apr")
        now_s = utcnow().isoformat()
        with self.svc.db.tx() as c:
            c.execute(
                """
                INSERT INTO orchestrator_approvals(
                    id, task_id, step_id, agent, tool, argv_json, target, risk, reasons_json, status, created_at
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    aid,
                    proposal.task_id,
                    proposal.step_id,
                    proposal.agent,
                    proposal.tool,
                    json.dumps(decision.argv or []),
                    proposal.target,
                    decision.effective_risk.value,
                    json.dumps(decision.reasons),
                    "pending",
                    now_s,
                ),
            )
        return aid

    def request(self, proposal: ToolProposal, decision: PolicyDecision) -> str:
        return self.create_request(proposal, decision)

    def get(self, approval_id: str) -> dict[str, Any] | None:
        r = self.svc.db.one("SELECT * FROM orchestrator_approvals WHERE id=?", (approval_id,))
        if r is None:
            return None
        return {
            "id": r["id"],
            "task_id": r["task_id"],
            "step_id": r["step_id"],
            "agent": r["agent"],
            "tool": r["tool"],
            "argv": json.loads(r["argv_json"] or "[]"),
            "target": r["target"],
            "risk": r["risk"],
            "reasons": json.loads(r["reasons_json"] or "[]"),
            "status": r["status"],
            "approved": True if r["status"] == "approved" else (False if r["status"] in {"rejected", "denied"} else None),
            "note": r["note"],
            "actor": r["actor"],
            "created_at": r["created_at"],
            "resolved_at": r["resolved_at"],
        }

    def list_pending(self, task_id: str | None = None) -> list[dict[str, Any]]:
        if task_id:
            rows = self.svc.db.query(
                "SELECT id FROM orchestrator_approvals WHERE status='pending' AND task_id=? ORDER BY created_at ASC",
                (task_id,),
            )
        else:
            rows = self.svc.db.query(
                "SELECT id FROM orchestrator_approvals WHERE status='pending' ORDER BY created_at ASC"
            )
        out = []
        for r in rows:
            item = self.get(r["id"])
            if item is not None:
                out.append(item)
        return out

    def resolve(self, approval_id: str, approve: bool, note: str = "", actor: str = "operator") -> dict[str, Any]:
        rec = self.get(approval_id)
        if rec is None:
            raise NotFound(f"approval request not found: {approval_id}")
        new_status = "approved" if approve else "rejected"
        now_s = utcnow().isoformat()
        with self.svc.db.tx() as c:
            c.execute(
                "UPDATE orchestrator_approvals SET status=?, note=?, actor=?, resolved_at=? WHERE id=?",
                (new_status, note, actor, now_s, approval_id),
            )
        self.svc.audit.append(
            actor,
            "approval.resolved",
            approval_id,
            {"task_id": rec["task_id"], "approve": approve, "note": note, "tool": rec["tool"]},
        )
        self.svc.events.publish(
            "approval.resolved",
            approval_id=approval_id,
            task_id=rec["task_id"],
            step_id=rec["step_id"],
            approve=approve,
            note=note,
        )
        with self._lock:
            waiters = list(self._waiters.pop(approval_id, []))
        for loop, ev in waiters:
            if not loop.is_closed():
                loop.call_soon_threadsafe(ev.set)
        updated = self.get(approval_id)
        assert updated is not None
        return updated

    async def wait_for(
        self,
        approval_id: str,
        *,
        is_paused: Callable[[], bool] | None = None,
    ) -> tuple[bool, str]:
        loop = asyncio.get_running_loop()
        ev = asyncio.Event()
        with self._lock:
            self._waiters.setdefault(approval_id, []).append((loop, ev))
        try:
            while True:
                if is_paused and is_paused():
                    raise TaskPausedSignal("task paused while awaiting approval")
                rec = self.get(approval_id)
                if rec is None:
                    return False, "approval request disappeared"
                if rec["status"] == "approved":
                    return True, rec.get("note") or ""
                if rec["status"] in {"rejected", "denied", "cancelled"}:
                    return False, rec.get("note") or rec["status"]
                try:
                    await asyncio.wait_for(ev.wait(), timeout=0.05)
                    ev.clear()
                except asyncio.TimeoutError:
                    continue
        finally:
            with self._lock:
                lst = self._waiters.get(approval_id, [])
                if (loop, ev) in lst:
                    lst.remove((loop, ev))


async def _maybe_await(val: Any) -> Any:
    if inspect.isawaitable(val):
        return await val
    return val


class Invoker:
    """Implements core.interfaces.ToolInvoker."""

    def __init__(
        self,
        svc: Services,
        store: TaskStore | None = None,
        *,
        pause_checker: Callable[[str], bool] | None = None,
    ):
        self.svc = svc
        self.store = store or TaskStore(svc.db)
        self.fallback_approvals = FallbackApprovalStore(svc, self.store)
        self._pause_checker = pause_checker

    def set_pause_checker(self, checker: Callable[[str], bool]) -> None:
        self._pause_checker = checker

    def _is_task_paused(self, task_id: str) -> bool:
        if self._pause_checker is not None and self._pause_checker(task_id):
            return True
        t = self.store.get(task_id)
        return bool(t is not None and t.state == TaskState.PAUSED)

    def _get_approvals_service(self) -> Any:
        return self.svc.extra.get("approvals") or self.fallback_approvals

    def _set_step_and_task_approval_state(self, proposal: ToolProposal, awaiting: bool) -> None:
        t = self.store.get(proposal.task_id)
        if t is None:
            return
        if awaiting:
            if t.plan and proposal.step_id:
                for st in t.plan.steps:
                    if st.id == proposal.step_id and st.state == StepState.RUNNING:
                        st.state = StepState.AWAITING_APPROVAL
                self.store.save_plan(t.id, t.plan)
            if t.state not in {TaskState.PAUSED, TaskState.CANCELLED}:
                self.store.update_state(t.id, TaskState.AWAITING_APPROVAL)
                self.svc.events.publish("task.state", task_id=t.id, state=TaskState.AWAITING_APPROVAL.value)
        else:
            if t.plan and proposal.step_id:
                for st in t.plan.steps:
                    if st.id == proposal.step_id and st.state == StepState.AWAITING_APPROVAL:
                        st.state = StepState.RUNNING
                self.store.save_plan(t.id, t.plan)
            if t.state == TaskState.AWAITING_APPROVAL:
                self.store.update_state(t.id, TaskState.RUNNING)
                self.svc.events.publish("task.state", task_id=t.id, state=TaskState.RUNNING.value)

    async def _enqueue_and_wait_approval(
        self,
        proposal: ToolProposal,
        decision: PolicyDecision,
    ) -> tuple[bool, str, str]:
        approvals = self._get_approvals_service()
        req_out: Any = None
        for method_name in ("create_request", "request", "enqueue", "submit"):
            fn = getattr(approvals, method_name, None)
            if callable(fn):
                req_out = await _maybe_await(fn(proposal, decision))
                break
        if req_out is None:
            aid = self.fallback_approvals.create_request(proposal, decision)
            approvals = self.fallback_approvals
        elif isinstance(req_out, str):
            aid = req_out
        elif isinstance(req_out, dict):
            aid = str(req_out.get("id") or req_out.get("approval_id"))
        else:
            aid = str(getattr(req_out, "id", req_out))

        self.svc.audit.append(
            proposal.agent,
            "tool.needs_approval",
            proposal.tool,
            {
                "approval_id": aid,
                "task_id": proposal.task_id,
                "step_id": proposal.step_id,
                "argv": decision.argv,
                "target": proposal.target,
                "risk": decision.effective_risk.value,
                "reasons": decision.reasons,
            },
        )
        if self.store.get(proposal.task_id) is not None:
            self.store.append_log(
                proposal.task_id,
                "09_execute",
                f"Step awaiting operator approval ({aid}) for tool '{proposal.tool}'.",
                step_id=proposal.step_id,
                agent=proposal.agent,
                data={"approval_id": aid, "reasons": decision.reasons},
            )
        self._set_step_and_task_approval_state(proposal, awaiting=True)
        self.svc.events.publish(
            "approval.requested",
            approval_id=aid,
            task_id=proposal.task_id,
            step_id=proposal.step_id,
            tool=proposal.tool,
            argv=decision.argv,
            target=proposal.target,
            risk=decision.effective_risk.value,
            reasons=decision.reasons,
        )

        # Wait for operator decision with live pause/cancellation support
        if isinstance(approvals, FallbackApprovalStore):
            approved, note = await approvals.wait_for(
                aid,
                is_paused=lambda: self._is_task_paused(proposal.task_id),
            )
            return approved, note, aid

        wait_fn = getattr(approvals, "wait_for", None) or getattr(approvals, "wait", None) or getattr(approvals, "await_decision", None)
        if callable(wait_fn):
            wait_task = asyncio.create_task(_maybe_await(wait_fn(aid)))
            try:
                while not wait_task.done():
                    if self._is_task_paused(proposal.task_id):
                        wait_task.cancel()
                        raise TaskPausedSignal("task paused while awaiting approval")
                    done, _ = await asyncio.wait({wait_task}, timeout=0.05)
                    if done:
                        break
                raw_res = wait_task.result()
                if isinstance(raw_res, tuple):
                    return bool(raw_res[0]), str(raw_res[1] or ""), aid
                if isinstance(raw_res, dict):
                    ok = bool(raw_res.get("approved") or raw_res.get("approve") or raw_res.get("status") == "approved")
                    return ok, str(raw_res.get("note") or ""), aid
                return bool(raw_res), "", aid
            finally:
                if not wait_task.done():
                    wait_task.cancel()

        # Poll external store's get(aid)
        get_fn = getattr(approvals, "get", None)
        while True:
            if self._is_task_paused(proposal.task_id):
                raise TaskPausedSignal("task paused while awaiting approval")
            if callable(get_fn):
                rec = await _maybe_await(get_fn(aid))
                if rec is not None:
                    st = rec.get("status") if isinstance(rec, dict) else getattr(rec, "status", None)
                    ap_flag = rec.get("approved") if isinstance(rec, dict) else getattr(rec, "approved", None)
                    note = (rec.get("note") if isinstance(rec, dict) else getattr(rec, "note", "")) or ""
                    if ap_flag is True or st == "approved":
                        return True, str(note), aid
                    if ap_flag is False or st in {"rejected", "denied", "cancelled"}:
                        return False, str(note or st), aid
            await asyncio.sleep(0.04)

    async def invoke(self, proposal: ToolProposal) -> tuple[PolicyDecision, ExecResult | None]:
        policy: PolicyGate | None = self.svc.extra.get("policy")
        if policy is None:
            denied = PolicyDecision(
                verdict=Verdict.DENY,
                reasons=["policy engine is not registered"],
                rule_ids=["invoker.no_policy"],
                effective_risk=RiskClass.PASSIVE,
                argv=None,
            )
            self.svc.audit.append(proposal.agent, "tool.denied", proposal.tool, {"task_id": proposal.task_id, "reasons": denied.reasons})
            self.svc.events.publish("step.blocked", task_id=proposal.task_id, step_id=proposal.step_id, tool=proposal.tool, reasons=denied.reasons)
            return denied, None

        # Enforce task-level AutonomyLevel overrides
        task = self.store.get(proposal.task_id)
        if task is not None and task.autonomy == AutonomyLevel.ASSISTANT:
            denied = PolicyDecision(
                verdict=Verdict.DENY,
                reasons=["autonomy mode 'assistant' prohibits subprocess execution"],
                rule_ids=["autonomy.assistant"],
                effective_risk=RiskClass.PASSIVE,
                argv=None,
            )
            self.svc.audit.append(
                proposal.agent,
                "tool.denied",
                proposal.tool,
                {"task_id": proposal.task_id, "step_id": proposal.step_id, "reasons": denied.reasons},
            )
            self.svc.events.publish(
                "step.blocked",
                task_id=proposal.task_id,
                step_id=proposal.step_id,
                agent=proposal.agent,
                tool=proposal.tool,
                reasons=denied.reasons,
            )
            return denied, None

        decision = policy.evaluate(proposal)

        # In HYBRID mode, every allowed execution requires explicit human approval
        if task is not None and task.autonomy == AutonomyLevel.HYBRID and decision.verdict == Verdict.ALLOW:
            decision = PolicyDecision(
                verdict=Verdict.NEEDS_APPROVAL,
                reasons=[*decision.reasons, "autonomy mode 'hybrid' requires operator approval for every execution"],
                rule_ids=[*decision.rule_ids, "autonomy.hybrid"],
                effective_risk=decision.effective_risk,
                argv=decision.argv,
            )

        if decision.verdict == Verdict.DENY:
            self.svc.audit.append(
                proposal.agent,
                "tool.denied",
                proposal.tool,
                {
                    "task_id": proposal.task_id,
                    "step_id": proposal.step_id,
                    "target": proposal.target,
                    "reasons": decision.reasons,
                    "rule_ids": decision.rule_ids,
                },
            )
            if task is not None:
                self.store.append_log(
                    proposal.task_id,
                    "09_execute",
                    f"Policy denied tool '{proposal.tool}': {'; '.join(decision.reasons)}",
                    level="WARNING",
                    step_id=proposal.step_id,
                    agent=proposal.agent,
                    data={"reasons": decision.reasons, "rule_ids": decision.rule_ids},
                )
            self.svc.events.publish(
                "step.blocked",
                task_id=proposal.task_id,
                step_id=proposal.step_id,
                agent=proposal.agent,
                tool=proposal.tool,
                target=proposal.target,
                reasons=decision.reasons,
            )
            return decision, None

        if decision.verdict == Verdict.NEEDS_APPROVAL:
            approved, note, approval_id = await self._enqueue_and_wait_approval(proposal, decision)
            self._set_step_and_task_approval_state(proposal, awaiting=False)
            if not approved:
                rejected = PolicyDecision(
                    verdict=Verdict.DENY,
                    reasons=[f"approval rejected ({approval_id}): {note or 'operator denied'}"],
                    rule_ids=[*decision.rule_ids, "approval.rejected"],
                    effective_risk=decision.effective_risk,
                    argv=None,
                )
                self.svc.audit.append(
                    proposal.agent,
                    "tool.approval_denied",
                    proposal.tool,
                    {"task_id": proposal.task_id, "step_id": proposal.step_id, "approval_id": approval_id, "note": note},
                )
                self.svc.events.publish(
                    "step.blocked",
                    task_id=proposal.task_id,
                    step_id=proposal.step_id,
                    agent=proposal.agent,
                    tool=proposal.tool,
                    reasons=rejected.reasons,
                )
                return rejected, None
            decision = PolicyDecision(
                verdict=Verdict.ALLOW,
                reasons=[*decision.reasons, f"approved:{approval_id}"],
                rule_ids=decision.rule_ids,
                effective_risk=decision.effective_risk,
                argv=decision.argv,
            )

        # ALLOW path
        executor: Executor | None = self.svc.extra.get("executor")
        if executor is None:
            err_res = ExecResult(
                execution_id=new_id("exec"),
                status=ExecStatus.ERROR,
                stderr="executor service is not registered",
            )
            return decision, err_res

        if executor.is_halted():
            raise ExecutorHalted("executor is halted by emergency stop")

        if not decision.argv:
            err_res = ExecResult(
                execution_id=new_id("exec"),
                status=ExecStatus.ERROR,
                stderr="policy decision ALLOW missing validated argv",
            )
            return decision, err_res

        catalog: ToolCatalog | None = (
            self.svc.extra.get("registry") or self.svc.extra.get("tools") or self.svc.extra.get("catalog")
        )
        spec = catalog.spec(proposal.tool) if catalog is not None else None
        scope = policy.active_scope() if hasattr(policy, "active_scope") else None

        timeout_s = min(
            spec.profile.timeout_s if spec else 300,
            self.svc.config.max_exec_timeout_s,
            scope.max_runtime_seconds if scope else self.svc.config.max_exec_timeout_s,
        )
        max_output_bytes = min(
            spec.profile.max_output_bytes if spec else 1_000_000,
            self.svc.config.max_exec_output_bytes,
        )
        max_memory_mb = min(
            spec.profile.memory_mb if spec else 1024,
            self.svc.config.max_exec_memory_mb,
        )
        network = bool(spec.profile.network and spec.network) if spec is not None else True
        profile_name = spec.profile.sandbox if spec is not None else "default"

        task_workdir = self.svc.config.workdir / proposal.task_id
        task_workdir.mkdir(parents=True, exist_ok=True)

        exec_id = new_id("exec")
        req = ExecRequest(
            execution_id=exec_id,
            task_id=proposal.task_id,
            tool=proposal.tool,
            argv=list(decision.argv),
            cwd=str(task_workdir),
            timeout_s=max(1, int(timeout_s)),
            max_output_bytes=max(1024, int(max_output_bytes)),
            max_memory_mb=max(64, int(max_memory_mb)),
            max_cpu_s=spec.profile.cpu_s if spec else None,
            network=network,
            profile=profile_name,
        )

        self.svc.audit.append(
            proposal.agent,
            "tool.exec_start",
            proposal.tool,
            {
                "execution_id": exec_id,
                "task_id": proposal.task_id,
                "step_id": proposal.step_id,
                "argv": req.argv,
                "target": proposal.target,
                "risk": decision.effective_risk.value,
            },
        )
        self.svc.events.publish(
            "exec.started",
            execution_id=exec_id,
            task_id=proposal.task_id,
            step_id=proposal.step_id,
            agent=proposal.agent,
            tool=proposal.tool,
            argv=req.argv,
        )

        result = await executor.run(req)

        if result.stdout and not result.stdout_sha256:
            result = result.model_copy(
                update={"stdout_sha256": hashlib.sha256(result.stdout.encode("utf-8", errors="replace")).hexdigest()}
            )

        # Capture non-empty stdout into EvidenceSink when registered
        evidence_sink: EvidenceSink | None = self.svc.extra.get("evidence")
        captured_ev_id: str | None = None
        if evidence_sink is not None and result.stdout:
            ev = evidence_sink.add_bytes(
                proposal.task_id,
                "exec_output",
                result.stdout.encode("utf-8", errors="replace"),
                source=result.execution_id,
                meta={
                    "tool": proposal.tool,
                    "agent": proposal.agent,
                    "step_id": proposal.step_id,
                    "status": result.status.value,
                    "exit_code": result.exit_code,
                },
                name=f"{proposal.tool}_{result.execution_id}.txt",
            )
            captured_ev_id = ev.id
            if ev.id not in result.artifacts:
                result = result.model_copy(update={"artifacts": [*result.artifacts, ev.id]})

        parsed_summary = try_registry_parser(proposal.tool, result.stdout)

        self.svc.audit.append(
            proposal.agent,
            "tool.exec_done",
            proposal.tool,
            {
                "execution_id": result.execution_id,
                "task_id": proposal.task_id,
                "step_id": proposal.step_id,
                "status": result.status.value,
                "exit_code": result.exit_code,
                "stdout_sha256": result.stdout_sha256,
                "evidence_id": captured_ev_id,
            },
        )
        if self.store.get(proposal.task_id) is not None:
            self.store.append_log(
                proposal.task_id,
                "09_execute",
                f"Executed '{proposal.tool}' -> status={result.status.value} exit_code={result.exit_code}",
                level="INFO" if result.status == ExecStatus.OK else "WARNING",
                step_id=proposal.step_id,
                agent=proposal.agent,
                execution_id=result.execution_id,
                data={
                    "tool": proposal.tool,
                    "status": result.status.value,
                    "exit_code": result.exit_code,
                    "evidence_id": captured_ev_id,
                    "parsed_available": parsed_summary is not None,
                },
            )
        self.svc.events.publish(
            "exec.finished",
            execution_id=result.execution_id,
            task_id=proposal.task_id,
            step_id=proposal.step_id,
            agent=proposal.agent,
            tool=proposal.tool,
            status=result.status.value,
            exit_code=result.exit_code,
            evidence_id=captured_ev_id,
        )
        return decision, result
