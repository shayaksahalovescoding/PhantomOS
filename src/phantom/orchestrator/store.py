"""TaskStore: SQLite persistence for tasks, lifecycle/step logs, command conversations, and crash recovery."""
from __future__ import annotations

import json
from typing import Any

from ..core.db import Database
from ..core.errors import NotFound
from ..core.services import new_id
from ..core.types import (
    AutonomyLevel,
    Finding,
    Plan,
    StepState,
    Task,
    TaskState,
    utcnow,
)

_SCHEMA = [
    """
    CREATE TABLE tasks(
        id TEXT PRIMARY KEY,
        objective TEXT NOT NULL,
        normalized_objective TEXT NOT NULL DEFAULT '',
        state TEXT NOT NULL,
        autonomy TEXT NOT NULL,
        scope_name TEXT,
        plan_json TEXT,
        final_summary TEXT NOT NULL DEFAULT '',
        report_id TEXT,
        error TEXT,
        findings_json TEXT NOT NULL DEFAULT '[]',
        context_json TEXT NOT NULL DEFAULT '{}',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    );
    CREATE INDEX idx_tasks_state ON tasks(state);
    CREATE INDEX idx_tasks_created_at ON tasks(created_at DESC);

    CREATE TABLE task_logs(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
        ts TEXT NOT NULL,
        stage TEXT NOT NULL,
        level TEXT NOT NULL DEFAULT 'INFO',
        step_id TEXT,
        agent TEXT,
        execution_id TEXT,
        message TEXT NOT NULL,
        data_json TEXT NOT NULL DEFAULT '{}'
    );
    CREATE INDEX idx_task_logs_task_id ON task_logs(task_id, id);

    CREATE TABLE command_conversations(
        id TEXT PRIMARY KEY,
        source TEXT NOT NULL,
        input_text TEXT NOT NULL,
        intent TEXT NOT NULL,
        task_id TEXT,
        response_json TEXT NOT NULL DEFAULT '{}',
        created_at TEXT NOT NULL
    );
    CREATE INDEX idx_cmd_conv_created_at ON command_conversations(created_at DESC);

    CREATE TABLE orchestrator_approvals(
        id TEXT PRIMARY KEY,
        task_id TEXT NOT NULL,
        step_id TEXT,
        agent TEXT NOT NULL,
        tool TEXT NOT NULL,
        argv_json TEXT NOT NULL DEFAULT '[]',
        target TEXT,
        risk TEXT NOT NULL,
        reasons_json TEXT NOT NULL DEFAULT '[]',
        status TEXT NOT NULL DEFAULT 'pending',
        note TEXT NOT NULL DEFAULT '',
        actor TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        resolved_at TEXT
    );
    CREATE INDEX idx_orch_approvals_status ON orchestrator_approvals(status, task_id);
    """
]

_UNSET = object()


class TaskStore:
    """Thread-safe SQLite store for task state, DAG plans, execution logs, and crash recovery."""

    def __init__(self, db: Database):
        self.db = db
        self.db.migrate("orchestrator", _SCHEMA)

    @staticmethod
    def _row_to_task(row: Any) -> Task:
        plan = Plan.model_validate_json(row["plan_json"]) if row["plan_json"] else None
        return Task(
            id=row["id"],
            objective=row["objective"],
            state=TaskState(row["state"]),
            autonomy=AutonomyLevel(row["autonomy"]),
            scope_name=row["scope_name"],
            plan=plan,
            created_at=row["created_at"],
            updated_at=row["updated_at"],
            final_summary=row["final_summary"] or "",
            report_id=row["report_id"],
            error=row["error"],
        )

    def create(
        self,
        objective: str,
        autonomy: AutonomyLevel = AutonomyLevel.LAB,
        scope_name: str | None = None,
        *,
        task_id: str | None = None,
    ) -> Task:
        tid = task_id or new_id("tsk")
        now = utcnow()
        now_s = now.isoformat()
        with self.db.tx() as c:
            c.execute(
                """
                INSERT INTO tasks(
                    id, objective, normalized_objective, state, autonomy, scope_name,
                    plan_json, final_summary, report_id, error, findings_json, context_json,
                    created_at, updated_at
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    tid,
                    objective,
                    objective.strip(),
                    TaskState.CREATED.value,
                    autonomy.value,
                    scope_name,
                    None,
                    "",
                    None,
                    None,
                    "[]",
                    "{}",
                    now_s,
                    now_s,
                ),
            )
        return Task(
            id=tid,
            objective=objective,
            state=TaskState.CREATED,
            autonomy=autonomy,
            scope_name=scope_name,
            created_at=now,
            updated_at=now,
        )

    def get(self, task_id: str) -> Task | None:
        row = self.db.one("SELECT * FROM tasks WHERE id=?", (task_id,))
        return self._row_to_task(row) if row is not None else None

    def require(self, task_id: str) -> Task:
        t = self.get(task_id)
        if t is None:
            raise NotFound(f"task not found: {task_id}")
        return t

    def list(self, state: TaskState | str | None = None, limit: int = 50) -> list[Task]:
        lim = max(1, min(int(limit), 500))
        if state:
            st_val = state.value if isinstance(state, TaskState) else str(state).strip().lower()
            rows = self.db.query(
                "SELECT * FROM tasks WHERE state=? ORDER BY created_at DESC LIMIT ?",
                (st_val, lim),
            )
        else:
            rows = self.db.query("SELECT * FROM tasks ORDER BY created_at DESC LIMIT ?", (lim,))
        return [self._row_to_task(r) for r in rows]

    def update_state(
        self,
        task_id: str,
        state: TaskState,
        *,
        error: str | None | object = _UNSET,
        final_summary: str | object = _UNSET,
        report_id: str | None | object = _UNSET,
        scope_name: str | None | object = _UNSET,
        normalized_objective: str | object = _UNSET,
    ) -> Task:
        now_s = utcnow().isoformat()
        sets = ["state=?", "updated_at=?"]
        params: list[Any] = [state.value, now_s]
        if error is not _UNSET:
            sets.append("error=?")
            params.append(error)
        if final_summary is not _UNSET:
            sets.append("final_summary=?")
            params.append(final_summary)
        if report_id is not _UNSET:
            sets.append("report_id=?")
            params.append(report_id)
        if scope_name is not _UNSET:
            sets.append("scope_name=?")
            params.append(scope_name)
        if normalized_objective is not _UNSET:
            sets.append("normalized_objective=?")
            params.append(normalized_objective)
        params.append(task_id)
        with self.db.tx() as c:
            cur = c.execute(f"UPDATE tasks SET {', '.join(sets)} WHERE id=?", params)
            if cur.rowcount == 0:
                raise NotFound(f"task not found: {task_id}")
        return self.require(task_id)

    def save_plan(self, task_id: str, plan: Plan) -> Task:
        now_s = utcnow().isoformat()
        with self.db.tx() as c:
            cur = c.execute(
                "UPDATE tasks SET plan_json=?, updated_at=? WHERE id=?",
                (plan.model_dump_json(), now_s, task_id),
            )
            if cur.rowcount == 0:
                raise NotFound(f"task not found: {task_id}")
        return self.require(task_id)

    def save_findings(self, task_id: str, findings: list[Finding]) -> None:
        payload = json.dumps([f.model_dump(mode="json") for f in findings], default=str)
        with self.db.tx() as c:
            c.execute(
                "UPDATE tasks SET findings_json=?, updated_at=? WHERE id=?",
                (payload, utcnow().isoformat(), task_id),
            )

    def get_findings(self, task_id: str) -> list[Finding]:
        row = self.db.one("SELECT findings_json FROM tasks WHERE id=?", (task_id,))
        if row is None or not row["findings_json"]:
            return []
        raw = json.loads(row["findings_json"])
        return [Finding.model_validate(item) for item in raw]

    def save_context(self, task_id: str, context: dict[str, Any]) -> None:
        with self.db.tx() as c:
            c.execute(
                "UPDATE tasks SET context_json=?, updated_at=? WHERE id=?",
                (json.dumps(context, default=str), utcnow().isoformat(), task_id),
            )

    def get_context(self, task_id: str) -> dict[str, Any]:
        row = self.db.one("SELECT context_json FROM tasks WHERE id=?", (task_id,))
        if row is None or not row["context_json"]:
            return {}
        return json.loads(row["context_json"])

    def append_log(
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
    ) -> dict[str, Any]:
        ts = utcnow().isoformat()
        data_s = json.dumps(data or {}, default=str)
        with self.db.tx() as c:
            cur = c.execute(
                """
                INSERT INTO task_logs(task_id, ts, stage, level, step_id, agent, execution_id, message, data_json)
                VALUES (?,?,?,?,?,?,?,?,?)
                """,
                (task_id, ts, stage, level.upper(), step_id, agent, execution_id, message, data_s),
            )
            log_id = cur.lastrowid
        return {
            "id": log_id,
            "task_id": task_id,
            "ts": ts,
            "stage": stage,
            "level": level.upper(),
            "step_id": step_id,
            "agent": agent,
            "execution_id": execution_id,
            "message": message,
            "data": data or {},
        }

    def get_logs(self, task_id: str, limit: int = 500) -> list[dict[str, Any]]:
        if self.get(task_id) is None:
            raise NotFound(f"task not found: {task_id}")
        lim = max(1, min(int(limit), 2000))
        rows = self.db.query(
            "SELECT * FROM task_logs WHERE task_id=? ORDER BY id ASC LIMIT ?",
            (task_id, lim),
        )
        return [
            {
                "id": r["id"],
                "task_id": r["task_id"],
                "ts": r["ts"],
                "stage": r["stage"],
                "level": r["level"],
                "step_id": r["step_id"],
                "agent": r["agent"],
                "execution_id": r["execution_id"],
                "message": r["message"],
                "data": json.loads(r["data_json"] or "{}"),
            }
            for r in rows
        ]

    def record_command(
        self,
        *,
        source: str,
        input_text: str,
        intent: str,
        task_id: str | None,
        response: dict[str, Any],
    ) -> str:
        cid = new_id("cmd")
        now_s = utcnow().isoformat()
        with self.db.tx() as c:
            c.execute(
                """
                INSERT INTO command_conversations(id, source, input_text, intent, task_id, response_json, created_at)
                VALUES (?,?,?,?,?,?,?)
                """,
                (cid, source, input_text, intent, task_id, json.dumps(response, default=str), now_s),
            )
        return cid

    def recover_interrupted(self) -> list[Task]:
        """Transition interrupted RUNNING/PLANNING/VERIFYING/AWAITING_APPROVAL tasks to PAUSED on startup."""
        rows = self.db.query(
            "SELECT * FROM tasks WHERE state IN ('planning', 'running', 'verifying', 'awaiting_approval')"
        )
        recovered: list[Task] = []
        now_s = utcnow().isoformat()
        for r in rows:
            tid = r["id"]
            prev_state = r["state"]
            plan_json = r["plan_json"]
            if plan_json:
                plan = Plan.model_validate_json(plan_json)
                changed = False
                for st in plan.steps:
                    if st.state in {StepState.RUNNING, StepState.AWAITING_APPROVAL}:
                        st.state = StepState.PENDING
                        changed = True
                if changed:
                    plan_json = plan.model_dump_json()

            with self.db.tx() as c:
                c.execute(
                    """
                    UPDATE tasks
                    SET state=?, plan_json=?, error=?, updated_at=?
                    WHERE id=?
                    """,
                    (
                        TaskState.PAUSED.value,
                        plan_json,
                        f"recovered_interrupted_from_{prev_state}",
                        now_s,
                        tid,
                    ),
                )
                c.execute(
                    """
                    UPDATE orchestrator_approvals
                    SET status='cancelled', note='interrupted_by_restart', resolved_at=?
                    WHERE task_id=? AND status='pending'
                    """,
                    (now_s, tid),
                )
            self.append_log(
                tid,
                "recovery",
                f"Recovered interrupted task from state '{prev_state}' -> 'paused'; ready for resume.",
                level="WARNING",
                data={"previous_state": prev_state},
            )
            t = self.get(tid)
            if t is not None:
                recovered.append(t)
        return recovered
