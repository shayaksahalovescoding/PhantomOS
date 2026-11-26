"""Persistent human-only approval queue with SHA-256 argument binding."""
from __future__ import annotations

import asyncio
import hashlib
import json
import threading
from collections.abc import Callable
from typing import Any

from ..core.audit import AuditLog
from ..core.db import Database
from ..core.errors import NotFound
from ..core.events import EventBus
from ..core.services import new_id
from ..core.types import PolicyDecision, ToolProposal, utcnow
from .scope import _POLICY_SCHEMA


def compute_binding_hash(task_id: str, tool: str, argv: list[str], target: str | None) -> str:
    payload = json.dumps({"task_id": task_id, "tool": tool, "argv": argv, "target": target or ""}, sort_keys=True)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class ApprovalQueue:
    """Stores pending/decided approvals bound strictly to exact (task, tool, argv, target)."""

    def __init__(self, db: Database, audit: AuditLog | None = None, events: EventBus | None = None):
        self.db = db
        self.audit = audit
        self.events = events
        self.db.migrate("policy", _POLICY_SCHEMA)
        self._lock = threading.Lock()
        self._waiters: dict[str, list[tuple[asyncio.AbstractEventLoop, asyncio.Event]]] = {}

    def request(self, proposal: ToolProposal, decision: PolicyDecision) -> dict[str, Any]:
        argv = list(decision.argv or [])
        bhash = compute_binding_hash(proposal.task_id, proposal.tool, argv, proposal.target)
        aid = new_id("apr")
        now_s = utcnow().isoformat()
        with self.db.tx() as c:
            c.execute(
                """
                INSERT INTO policy_approvals(
                    id, task_id, step_id, agent, tool, argv_json, target, binding_hash, risk, reasons_json, status, created_at
                ) VALUES(?,?,?,?,?,?,?,?,?,?, 'pending', ?)
                """,
                (
                    aid,
                    proposal.task_id,
                    proposal.step_id,
                    proposal.agent,
                    proposal.tool,
                    json.dumps(argv),
                    proposal.target,
                    bhash,
                    decision.effective_risk.value,
                    json.dumps(decision.reasons),
                    now_s,
                ),
            )
        if self.audit:
            self.audit.append("policy", "approval.requested", aid, {"task_id": proposal.task_id, "tool": proposal.tool, "argv": argv, "binding_hash": bhash})
        if self.events:
            self.events.publish("approval.requested", approval_id=aid, task_id=proposal.task_id, tool=proposal.tool, risk=decision.effective_risk.value)
        rec = self.get(aid)
        assert rec is not None
        return rec

    def create_request(self, proposal: ToolProposal, decision: PolicyDecision) -> str:
        return str(self.request(proposal, decision)["id"])

    def get(self, approval_id: str) -> dict[str, Any] | None:
        r = self.db.one("SELECT * FROM policy_approvals WHERE id=?", (approval_id,))
        if r is None:
            return None
        return {
            "id": r["id"],
            "task_id": r["task_id"],
            "step_id": r["step_id"],
            "agent": r["agent"],
            "tool": r["tool"],
            "argv": json.loads(r["argv_json"]),
            "target": r["target"],
            "binding_hash": r["binding_hash"],
            "risk": r["risk"],
            "reasons": json.loads(r["reasons_json"]),
            "status": r["status"],
            "approved": True if r["status"] == "approved" else (False if r["status"] in {"rejected", "denied"} else None),
            "note": r["note"],
            "actor": r["actor"],
            "created_at": r["created_at"],
            "resolved_at": r["resolved_at"],
        }

    def list_pending(self, task_id: str | None = None) -> list[dict[str, Any]]:
        if task_id:
            rows = self.db.query("SELECT id FROM policy_approvals WHERE status='pending' AND task_id=? ORDER BY created_at ASC", (task_id,))
        else:
            rows = self.db.query("SELECT id FROM policy_approvals WHERE status='pending' ORDER BY created_at ASC")
        return [item for r in rows if (item := self.get(r["id"])) is not None]

    def decide(self, approval_id: str, approve: bool, note: str = "", actor: str = "operator") -> dict[str, Any]:
        rec = self.get(approval_id)
        if rec is None:
            raise NotFound(f"approval not found: {approval_id}")
        status = "approved" if approve else "rejected"
        now_s = utcnow().isoformat()
        with self.db.tx() as c:
            c.execute(
                "UPDATE policy_approvals SET status=?, note=?, actor=?, resolved_at=? WHERE id=?",
                (status, note, actor, now_s, approval_id),
            )
        if self.audit:
            self.audit.append(actor, "approval.decided", approval_id, {"approve": approve, "tool": rec["tool"], "binding_hash": rec["binding_hash"], "note": note})
        if self.events:
            self.events.publish("approval.decided", approval_id=approval_id, task_id=rec["task_id"], approve=approve, note=note)
        with self._lock:
            waiters = list(self._waiters.pop(approval_id, []))
        for loop, ev in waiters:
            if not loop.is_closed():
                loop.call_soon_threadsafe(ev.set)
        updated = self.get(approval_id)
        assert updated is not None
        return updated

    def resolve(self, approval_id: str, approve: bool, note: str = "", actor: str = "operator") -> dict[str, Any]:
        return self.decide(approval_id, approve, note=note, actor=actor)

    def is_approved(self, proposal: ToolProposal, argv: list[str]) -> bool:
        bhash = compute_binding_hash(proposal.task_id, proposal.tool, argv, proposal.target)
        r = self.db.one(
            "SELECT id FROM policy_approvals WHERE binding_hash=? AND status='approved' LIMIT 1",
            (bhash,),
        )
        return r is not None

    async def wait_for(self, approval_id: str, *, is_paused: Callable[[], bool] | None = None) -> tuple[bool, str]:
        loop = asyncio.get_running_loop()
        ev = asyncio.Event()
        with self._lock:
            self._waiters.setdefault(approval_id, []).append((loop, ev))
        try:
            while True:
                if is_paused and is_paused():
                    raise RuntimeError("task paused while awaiting approval")
                rec = self.get(approval_id)
                if rec is None:
                    return False, "approval disappeared"
                if rec["status"] == "approved":
                    return True, rec.get("note") or ""
                if rec["status"] in {"rejected", "denied"}:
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
