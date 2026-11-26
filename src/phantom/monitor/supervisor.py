"""Supervised background task runner with exponential backoff and max-restart budget."""
from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from ..core.audit import AuditLog
from ..core.events import EventBus

TaskFactory = Callable[[], Awaitable[Any]]


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class SupervisedSpec:
    name: str
    factory: TaskFactory
    base_delay_s: float = 0.2
    max_delay_s: float = 30.0
    max_restarts: int = 5
    state: str = "registered"  # registered | running | backoff | stopped | exhausted | completed
    restarts: int = 0
    last_error: str | None = None
    last_transition_at: str = ""
    runner_task: asyncio.Task[None] | None = None


class Supervisor:
    """Monitors registered async background workers and recovers crashes within a restart budget."""

    def __init__(self, audit: AuditLog, events: EventBus):
        self.audit = audit
        self.events = events
        self._specs: dict[str, SupervisedSpec] = {}
        self._stopping = False

    def register(
        self,
        name: str,
        factory: TaskFactory,
        *,
        base_delay_s: float = 0.2,
        max_delay_s: float = 30.0,
        max_restarts: int = 5,
    ) -> None:
        self._specs[name] = SupervisedSpec(
            name=name,
            factory=factory,
            base_delay_s=max(0.001, float(base_delay_s)),
            max_delay_s=max(0.001, float(max_delay_s)),
            max_restarts=max(0, int(max_restarts)),
            last_transition_at=_now_iso(),
        )

    async def start(self, name: str) -> None:
        spec = self._specs[name]
        if spec.runner_task is not None and not spec.runner_task.done():
            return
        self._stopping = False
        spec.runner_task = asyncio.create_task(self._run_loop(spec), name=f"phantom-sup-{name}")

    async def start_all(self) -> None:
        self._stopping = False
        for name in list(self._specs):
            await self.start(name)

    async def stop_all(self) -> None:
        self._stopping = True
        tasks = [s.runner_task for s in self._specs.values() if s.runner_task and not s.runner_task.done()]
        for t in tasks:
            t.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        for s in self._specs.values():
            if s.state not in ("exhausted", "completed"):
                s.state = "stopped"
                s.last_transition_at = _now_iso()

    async def _run_loop(self, spec: SupervisedSpec) -> None:
        while not self._stopping:
            spec.state = "running"
            spec.last_transition_at = _now_iso()
            try:
                await spec.factory()
                spec.state = "completed"
                spec.last_transition_at = _now_iso()
                return
            except asyncio.CancelledError:
                if not self._stopping:
                    spec.state = "stopped"
                    spec.last_transition_at = _now_iso()
                raise
            except Exception as exc:
                err_msg = f"{type(exc).__name__}: {exc}"
                spec.last_error = err_msg
                spec.last_transition_at = _now_iso()
                self.audit.append(
                    "supervisor",
                    "service.down",
                    spec.name,
                    {"error": err_msg, "restarts": spec.restarts, "max_restarts": spec.max_restarts},
                )
                self.events.publish(
                    "service.down",
                    service=spec.name,
                    error=err_msg,
                    restarts=spec.restarts,
                    max_restarts=spec.max_restarts,
                )

                if spec.restarts >= spec.max_restarts:
                    spec.state = "exhausted"
                    spec.last_transition_at = _now_iso()
                    self.audit.append(
                        "supervisor",
                        "service.exhausted",
                        spec.name,
                        {"error": err_msg, "restarts": spec.restarts},
                    )
                    self.events.publish("service.exhausted", service=spec.name, restarts=spec.restarts, error=err_msg)
                    return

                delay = min(spec.max_delay_s, spec.base_delay_s * (2 ** spec.restarts))
                spec.restarts += 1
                spec.state = "backoff"
                spec.last_transition_at = _now_iso()
                await asyncio.sleep(delay)
                if self._stopping:
                    return
                self.audit.append(
                    "supervisor",
                    "service.restarted",
                    spec.name,
                    {"restarts": spec.restarts, "backoff_s": round(delay, 4)},
                )
                self.events.publish(
                    "service.restarted",
                    service=spec.name,
                    restarts=spec.restarts,
                    backoff_s=round(delay, 4),
                )

    def status(self) -> dict[str, dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        for name, s in self._specs.items():
            out[name] = {
                "ok": s.state in ("running", "completed", "registered"),
                "state": s.state,
                "restarts": s.restarts,
                "max_restarts": s.max_restarts,
                "last_error": s.last_error,
                "updated_at": s.last_transition_at,
            }
        return out
