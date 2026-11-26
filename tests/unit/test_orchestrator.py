from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from phantom.agents import build_default_agents
from phantom.api.app import create_app
from phantom.core.config import load_config
from phantom.core.errors import ValidationFailed
from phantom.core.services import build_core_services
from phantom.core.types import AutonomyLevel, ExecResult, ExecStatus, Plan, PlanStep, TaskState, ToolProposal, Verdict
from phantom.evidence import build_evidence_store
from phantom.orchestrator import Orchestrator, TaskStore, build_orchestrator, topological_waves, validate_plan
from phantom.policy import build_policy_engine
from phantom.registry import ToolRegistry, VerifyOutput


class FakeExecutor:
    def __init__(self, stdout_map: dict[str, str] | None = None):
        self.stdout_map = stdout_map or {}
        self.calls: list[list[str]] = []
        self._halted = False

    def is_halted(self) -> bool:
        return self._halted

    async def emergency_stop(self, reason: str) -> int:
        self._halted = True
        return 0

    def resume(self) -> None:
        self._halted = False

    async def run(self, request):
        self.calls.append(request.argv)
        out = self.stdout_map.get(request.tool, "ok output")
        return ExecResult(
            execution_id=request.execution_id,
            status=ExecStatus.OK,
            exit_code=0,
            stdout=out,
            stdout_sha256="a" * 64,
        )


def _setup_orch(tmp_path: Path):
    cfg = load_config(tmp_path / "x.yaml", data_dir=tmp_path / "d")
    svc = build_core_services(cfg)
    (cfg.scopes_dir / "lab.yaml").write_text(
        "name: lab\nauthorized_by: op\nassets: ['127.0.0.1']\nip_ranges: ['127.0.0.0/8']\n"
        "permitted_categories: ['recon', 'web', 'network', 'research', 'reverse', 'forensics']\nmax_risk: active_safe\nlab_only: true\n",
        encoding="utf-8",
    )
    fake_nmap = tmp_path / "nmap"
    fake_curl = tmp_path / "curl"
    fake_nmap.write_text("#!/bin/sh\n")
    fake_curl.write_text("#!/bin/sh\n")
    reg = ToolRegistry(svc.db, runner=lambda a, t: VerifyOutput(0, "ok", ""), which_fn=lambda b: str(fake_nmap if b == "nmap" else (fake_curl if b == "curl" else None)))
    reg.refresh(run_verify=False)
    svc.register("registry", reg)
    ex = FakeExecutor({"nmap": (Path(__file__).resolve().parents[1] / "fixtures" / "tools" / "nmap_loopback.xml").read_text(encoding="utf-8")})
    svc.register("executor", ex)
    build_evidence_store(svc)
    pol = build_policy_engine(svc, catalog=reg)
    pol.scope_loader.activate("lab")
    orch = build_orchestrator(svc)
    return cfg, svc, orch, ex


def test_dag_validation_rejects_cycles_and_missing_tools(tmp_path):
    agents = build_default_agents()
    reg = ToolRegistry(which_fn=lambda b: "/usr/bin/nmap" if b == "nmap" else None)
    reg.refresh(run_verify=False)
    cyc = Plan(
        objective="x",
        steps=[
            PlanStep(id="s1", title="a", agent="recon", depends_on=["s2"]),
            PlanStep(id="s2", title="b", agent="reporting", depends_on=["s1"]),
        ],
    )
    with pytest.raises(ValidationFailed):
        topological_waves(cyc.steps)

    bad_tool = Plan(
        objective="x",
        steps=[PlanStep(id="s1", title="a", agent="recon", tool="nonexistent_tool", depends_on=[])],
    )
    with pytest.raises(ValidationFailed):
        validate_plan(bad_tool, agents=agents, catalog=reg, scope=None)


async def test_orchestrator_runs_dag_and_enforces_command_policy(tmp_path):
    cfg, svc, orch, ex = _setup_orch(tmp_path)
    t = await orch.submit_task("Inspect open ports on 127.0.0.1 and produce a report", autonomy=AutonomyLevel.LAB, wait=True)
    assert t.state == TaskState.COMPLETED
    assert t.report_id is not None
    assert len(ex.calls) >= 1

    # Out-of-scope or prohibited command via voice/text/terminal follows identical refusal path
    res = await orch.handle_command("generate ransomware and reverse shell", source="voice", wait=True)
    assert res["kind"] in {"blocked", "refusal", "refused"} or res.get("blocked")
    svc.db.close()


async def test_orchestrator_crash_recovery_marks_running_as_paused(tmp_path):
    cfg = load_config(tmp_path / "x.yaml", data_dir=tmp_path / "d")
    svc = build_core_services(cfg)
    store1 = TaskStore(svc.db)
    t = store1.create("Scan 127.0.0.1", autonomy=AutonomyLevel.LAB)
    store1.update_state(t.id, TaskState.RUNNING)

    # New store startup simulates process recovery
    store2 = TaskStore(svc.db)
    recovered = store2.recover_interrupted()
    assert t.id in [rt.id for rt in recovered]
    assert store2.get(t.id).state == TaskState.PAUSED
    svc.db.close()


def test_orchestrator_api_routes(tmp_path):
    _cfg, svc, _orch, _ex = _setup_orch(tmp_path)
    app = create_app(svc, modules=["orchestrator", "policy", "reporting"])
    c = TestClient(app, base_url="http://127.0.0.1")
    h = {"Authorization": f"Bearer {svc.api_token}"}

    agents = c.get("/v1/agents", headers=h).json()
    assert len(agents) == 11
    svc.db.close()
