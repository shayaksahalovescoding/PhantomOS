"""Domain types shared by every PHANTOM component. This module is the stable contract.

Rules:
  * Everything crossing a component boundary is one of these pydantic models.
  * The language model only ever produces ``ToolProposal`` / plan content. It never
    produces ``PolicyDecision`` or ``ScopeSpec``; those are created by deterministic code.
"""
from __future__ import annotations

import enum
from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class StrEnum(str, enum.Enum):
    def __str__(self) -> str:  # pragma: no cover - trivial
        return self.value


class AutonomyLevel(StrEnum):
    ASSISTANT = "assistant"  # explains and recommends, executes nothing
    HYBRID = "hybrid"  # plans; every execution needs explicit approval
    LAB = "lab"  # independent inside an authorized scope; intrusive ops need approval


class RiskClass(StrEnum):
    PASSIVE = "passive"  # reads local data / no packets to target
    ACTIVE_SAFE = "active_safe"  # non-intrusive probes (ping, light scans, HTTP GET)
    INTRUSIVE = "intrusive"  # may disturb the target (brute force, exploit validation)
    DESTRUCTIVE = "destructive"  # may damage state (never autonomous)


RISK_ORDER = {RiskClass.PASSIVE: 0, RiskClass.ACTIVE_SAFE: 1, RiskClass.INTRUSIVE: 2, RiskClass.DESTRUCTIVE: 3}


class TaskState(StrEnum):
    CREATED = "created"
    PLANNING = "planning"
    AWAITING_APPROVAL = "awaiting_approval"
    RUNNING = "running"
    VERIFYING = "verifying"
    PAUSED = "paused"
    CANCELLED = "cancelled"
    FAILED = "failed"
    COMPLETED = "completed"


TERMINAL_STATES = {TaskState.CANCELLED, TaskState.FAILED, TaskState.COMPLETED}


class StepState(StrEnum):
    PENDING = "pending"
    BLOCKED = "blocked"  # denied by policy
    AWAITING_APPROVAL = "awaiting_approval"
    RUNNING = "running"
    DONE = "done"
    FAILED = "failed"
    SKIPPED = "skipped"


class Verdict(StrEnum):
    ALLOW = "allow"
    DENY = "deny"
    NEEDS_APPROVAL = "needs_approval"


class Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


# ---------------------------------------------------------------- scope (never model-writable)
class ScopeSpec(BaseModel):
    """Authorization boundary for an assessment. Loaded from a signed-off file by the policy engine."""

    model_config = ConfigDict(extra="forbid")

    name: str
    authorized_by: str = Field(description="Human who authorized this scope")
    assets: list[str] = Field(default_factory=list, description="Authorized hostnames / IPs / CIDRs")
    ip_ranges: list[str] = Field(default_factory=list, description="Approved CIDRs")
    hostnames: list[str] = Field(default_factory=list, description="Approved hostnames; '*.lab.local' wildcards allowed")
    excluded: list[str] = Field(default_factory=list, description="Never touch; wins over every allow rule")
    permitted_categories: list[str] = Field(default_factory=list, description="e.g. recon, web, network, forensics")
    max_risk: RiskClass = RiskClass.ACTIVE_SAFE  # highest risk executable without approval
    window_start: datetime | None = None
    window_end: datetime | None = None
    network_boundaries: list[str] = Field(default_factory=list, description="Interfaces/networks allowed, e.g. 'virbr-phantom'")
    max_concurrency: int = 2
    max_runtime_seconds: int = 900
    require_approval_for: list[str] = Field(default_factory=list, description="tool names that always need approval")
    lab_only: bool = True  # targets must be inside lab-managed networks / loopback


# ---------------------------------------------------------------- execution
class ToolProposal(BaseModel):
    """What an agent/LLM asks for. Untrusted until the policy engine decides."""

    model_config = ConfigDict(extra="forbid")

    task_id: str
    step_id: str | None = None
    agent: str
    tool: str
    args: dict[str, Any] = Field(default_factory=dict)  # structured, validated against tool schema
    target: str | None = None  # host/IP/path the call acts on
    rationale: str = ""


class PolicyDecision(Frozen):
    verdict: Verdict
    reasons: list[str] = Field(default_factory=list)
    rule_ids: list[str] = Field(default_factory=list)
    effective_risk: RiskClass = RiskClass.PASSIVE
    argv: list[str] | None = None  # validated argv built from the schema, set only on ALLOW/NEEDS_APPROVAL


class ExecRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    execution_id: str
    task_id: str
    tool: str
    argv: list[str]  # no shell, ever
    cwd: str | None = None
    timeout_s: int = 300
    max_output_bytes: int = 1_000_000
    max_memory_mb: int = 1024
    max_cpu_s: int | None = None
    network: bool = True
    profile: str = "default"
    env: dict[str, str] = Field(default_factory=dict)


class ExecStatus(StrEnum):
    OK = "ok"  # exited 0
    NONZERO = "nonzero"
    TIMEOUT = "timeout"
    KILLED = "killed"  # e-stop / cancel
    DENIED = "denied"
    ERROR = "error"  # failed to start


class ExecResult(BaseModel):
    execution_id: str
    status: ExecStatus
    exit_code: int | None = None
    stdout: str = ""
    stderr: str = ""
    truncated: bool = False
    duration_s: float = 0.0
    started_at: datetime | None = None
    finished_at: datetime | None = None
    stdout_sha256: str = ""
    artifacts: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------- tasks / plans
class PlanStep(BaseModel):
    id: str
    title: str
    agent: str
    tool: str | None = None
    args: dict[str, Any] = Field(default_factory=dict)
    target: str | None = None
    depends_on: list[str] = Field(default_factory=list)
    state: StepState = StepState.PENDING
    result_summary: str = ""
    execution_id: str | None = None
    verified: bool = False  # set only after observed-output verification


class Plan(BaseModel):
    objective: str
    steps: list[PlanStep] = Field(default_factory=list)
    rationale: str = ""
    created_by_model: str | None = None


class Task(BaseModel):
    id: str
    objective: str
    state: TaskState = TaskState.CREATED
    autonomy: AutonomyLevel = AutonomyLevel.LAB
    scope_name: str | None = None
    plan: Plan | None = None
    created_at: datetime = Field(default_factory=utcnow)
    updated_at: datetime = Field(default_factory=utcnow)
    final_summary: str = ""
    report_id: str | None = None
    error: str | None = None


# ---------------------------------------------------------------- findings / evidence
class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Evidence(BaseModel):
    id: str
    task_id: str | None = None
    kind: str  # exec_output | file | pcap | screenshot | note
    path: str | None = None
    sha256: str
    size: int = 0
    source: str = ""  # execution id or import origin
    created_at: datetime = Field(default_factory=utcnow)
    meta: dict[str, Any] = Field(default_factory=dict)


class Finding(BaseModel):
    id: str
    task_id: str
    title: str
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0, default=0.5)
    description: str = ""
    evidence_ids: list[str] = Field(default_factory=list)  # a finding without evidence is a hypothesis
    status: str = "hypothesis"  # hypothesis | confirmed | false_positive
    remediation: str = ""
    references: list[str] = Field(default_factory=list)  # CVE ids only if found in a local dataset


# ---------------------------------------------------------------- models / agents
class ModelRole(StrEnum):
    REASONING = "reasoning"
    RESEARCH = "research"
    CODE = "code"
    COMMAND = "command"
    FAST = "fast"
    EMBEDDING = "embedding"


class ChatMessage(BaseModel):
    role: str  # system | user | assistant | tool
    content: str
    name: str | None = None
    tool_calls: list[dict[str, Any]] | None = None


class AgentResult(BaseModel):
    agent: str
    ok: bool
    summary: str
    findings: list[Finding] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)
    proposals: list[ToolProposal] = Field(default_factory=list)
    data: dict[str, Any] = Field(default_factory=dict)
    needs_human: str | None = None
