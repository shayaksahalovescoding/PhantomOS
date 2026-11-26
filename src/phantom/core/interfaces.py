"""Protocols that define component boundaries. Implementations live in their own packages.

Components depend on these, never on each other's internals, so each is independently testable.
"""
from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any, Protocol, runtime_checkable

from .toolspec import ToolCatalog
from .types import (
    AgentResult,
    ChatMessage,
    Evidence,
    ExecRequest,
    ExecResult,
    ModelRole,
    PolicyDecision,
    ScopeSpec,
    ToolProposal,
)


@runtime_checkable
class ModelGateway(Protocol):
    """Role-based LLM access. Implemented by phantom.models.router.ModelRouter."""

    async def available(self) -> bool: ...

    async def chat(
        self,
        role: ModelRole,
        messages: list[ChatMessage],
        *,
        schema: dict[str, Any] | None = None,  # JSON schema => structured output
        tools: list[dict[str, Any]] | None = None,
        max_tokens: int | None = None,
        temperature: float = 0.2,
    ) -> ChatMessage: ...

    def stream(self, role: ModelRole, messages: list[ChatMessage], **kw: Any) -> AsyncIterator[str]: ...

    async def embed(self, texts: list[str]) -> list[list[float]]: ...


@runtime_checkable
class PolicyGate(Protocol):
    """Deterministic authorization. Implemented by phantom.policy.engine.PolicyEngine."""

    def evaluate(self, proposal: ToolProposal) -> PolicyDecision: ...

    def active_scope(self) -> ScopeSpec | None: ...


@runtime_checkable
class Executor(Protocol):
    """Runs a validated argv in isolation. Implemented by phantom.executor.broker.ExecutionBroker."""

    async def run(self, request: ExecRequest) -> ExecResult: ...

    async def emergency_stop(self, reason: str) -> int: ...

    def is_halted(self) -> bool: ...

    def resume(self) -> None: ...


@runtime_checkable
class Agent(Protocol):
    name: str
    description: str
    allowed_tools: frozenset[str]

    async def run(self, ctx: "AgentContext") -> AgentResult: ...


@runtime_checkable
class ToolInvoker(Protocol):
    """The single path from an agent/workbench to a subprocess:
    policy -> (approval) -> executor -> evidence capture -> audit. Implemented by
    phantom.orchestrator.invoker.Invoker; registered as services 'invoker'."""

    async def invoke(self, proposal: ToolProposal) -> tuple[PolicyDecision, ExecResult | None]: ...


@runtime_checkable
class EvidenceSink(Protocol):
    """Implemented by phantom.evidence.store.EvidenceStore; registered as services 'evidence'."""

    def add_bytes(self, task_id: str | None, kind: str, data: bytes, source: str = "", meta: dict[str, Any] | None = None, name: str | None = None) -> "Evidence": ...

    def import_file(self, path: str, task_id: str | None = None, note: str = "") -> "Evidence": ...

    def get(self, evidence_id: str) -> "Evidence | None": ...

    def path_of(self, evidence_id: str) -> str | None: ...

    def verify(self, evidence_id: str) -> bool: ...


class AgentContext(Protocol):
    task_id: str
    objective: str
    step_id: str | None
    inputs: dict[str, Any]

    async def propose_and_run(self, proposal: ToolProposal) -> tuple[PolicyDecision, ExecResult | None]: ...
    async def think(self, role: ModelRole, messages: list[ChatMessage], **kw: Any) -> ChatMessage: ...
