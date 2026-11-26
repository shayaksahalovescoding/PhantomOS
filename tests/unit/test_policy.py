from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi.testclient import TestClient

from phantom.api.app import create_app
from phantom.core.config import load_config
from phantom.core.services import build_core_services
from phantom.core.types import AutonomyLevel, RiskClass, ScopeSpec, ToolProposal, Verdict
from phantom.policy import PolicyEngine, ScopeLoader, TargetMatcher, build_policy_engine
from phantom.policy.approvals import ApprovalQueue
from phantom.registry import ToolRegistry, VerifyOutput


def _fake_registry(tmp_path: Path):
    fake_nmap = tmp_path / "nmap"
    fake_curl = tmp_path / "curl"
    fake_file = tmp_path / "file"
    for b in (fake_nmap, fake_curl, fake_file):
        b.write_text("#!/bin/sh\necho ok\n")
    mapping = {"nmap": str(fake_nmap), "curl": str(fake_curl), "file": str(fake_file)}
    reg = ToolRegistry(runner=lambda a, t: VerifyOutput(0, "ok", ""), which_fn=lambda b: mapping.get(b))
    reg.refresh(run_verify=False)
    return reg


def test_target_matcher_allows_lab_and_enforces_exclusions():
    scope = ScopeSpec(
        name="lab",
        authorized_by="op",
        assets=["127.0.0.1", "10.240.0.0/24"],
        hostnames=["*.lab.local"],
        excluded=["10.240.0.99", "forbidden.lab.local"],
        lab_only=True,
    )
    dns = lambda h: {"app.lab.local": ["10.240.0.10"], "forbidden.lab.local": ["10.240.0.11"], "rebind.lab.local": ["8.8.8.8"]}.get(h, [])
    m = TargetMatcher(scope, resolver=dns)
    assert m.check("127.0.0.1")[0] is True
    assert m.check("10.240.0.10")[0] is True
    assert m.check("http://app.lab.local:8080/health")[0] is True
    assert m.check("10.240.0.99")[0] is False  # excluded wins
    assert m.check("forbidden.lab.local")[0] is False
    assert m.check("rebind.lab.local")[0] is False  # DNS resolved to public 8.8.8.8 under lab_only


def test_policy_engine_autonomy_risk_and_approval_flow(tmp_path):
    cfg = load_config(tmp_path / "x.yaml", data_dir=tmp_path / "d")
    svc = build_core_services(cfg)
    (cfg.scopes_dir / "lab.yaml").write_text(
        "name: lab\nauthorized_by: op\nassets: ['127.0.0.1']\nip_ranges: ['127.0.0.0/8']\n"
        "permitted_categories: ['recon', 'web', 'reverse']\nmax_risk: active_safe\nlab_only: true\n",
        encoding="utf-8",
    )
    reg = _fake_registry(tmp_path)
    svc.register("registry", reg)
    autonomy = {"cur": AutonomyLevel.LAB}
    loader = ScopeLoader(cfg.scopes_dir, svc.db)
    loader.activate("lab")
    approvals = ApprovalQueue(svc.db, svc.audit, svc.events)
    eng = PolicyEngine(
        catalog=reg,
        scope_loader=loader,
        approvals=approvals,
        audit=svc.audit,
        autonomy_of=lambda _tid: autonomy["cur"],
    )

    # Normal active_safe inside scope -> ALLOW
    d1 = eng.evaluate(ToolProposal(task_id="t1", agent="recon", tool="nmap", target="127.0.0.1", args={"target": "127.0.0.1", "ports": "22,80"}))
    assert d1.verdict == Verdict.ALLOW and "--" in d1.argv

    # Intrusive NSE scripts -> NEEDS_APPROVAL
    p_int = ToolProposal(task_id="t1", agent="recon", tool="nmap", target="127.0.0.1", args={"target": "127.0.0.1", "scripts": "vuln"})
    d2 = eng.evaluate(p_int)
    assert d2.verdict == Verdict.NEEDS_APPROVAL and d2.effective_risk == RiskClass.INTRUSIVE

    # Approve exact args -> now ALLOW
    req = approvals.request(p_int, d2)
    approvals.decide(req["id"], True, "ok")
    assert eng.evaluate(p_int).verdict == Verdict.ALLOW

    # Assistant mode denies everything
    autonomy["cur"] = AutonomyLevel.ASSISTANT
    assert eng.evaluate(ToolProposal(task_id="t1", agent="recon", tool="nmap", target="127.0.0.1", args={"target": "127.0.0.1"})).verdict == Verdict.DENY

    # Hybrid mode requires approval even for active_safe
    autonomy["cur"] = AutonomyLevel.HYBRID
    assert eng.evaluate(ToolProposal(task_id="t1", agent="recon", tool="nmap", target="127.0.0.1", args={"target": "127.0.0.1"})).verdict == Verdict.NEEDS_APPROVAL
    svc.db.close()


def test_policy_api_routes_have_no_scope_writer(tmp_path):
    cfg = load_config(tmp_path / "x.yaml", data_dir=tmp_path / "d")
    svc = build_core_services(cfg)
    (cfg.scopes_dir / "lab.yaml").write_text("name: lab\nauthorized_by: op\nassets: ['127.0.0.1']\nlab_only: true\n", encoding="utf-8")
    svc.register("registry", _fake_registry(tmp_path))
    build_policy_engine(svc)
    app = create_app(svc, modules=["policy"])
    c = TestClient(app, base_url="http://127.0.0.1")
    h = {"Authorization": f"Bearer {svc.api_token}"}

    assert c.post("/v1/scope/activate", headers=h, json={"name": "lab"}).status_code == 200
    assert c.get("/v1/scope", headers=h).json()["active"]["name"] == "lab"
    assert c.put("/v1/scope", headers=h, json={}).status_code == 405
    assert c.post("/v1/scope", headers=h, json={}).status_code == 405

    ev = c.post("/v1/policy/evaluate", headers=h, json={"task_id": "t1", "agent": "recon", "tool": "nmap", "target": "127.0.0.1", "args": {"target": "127.0.0.1"}})
    assert ev.status_code == 200 and ev.json()["verdict"] == "allow"
    svc.db.close()
