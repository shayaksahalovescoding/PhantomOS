from fastapi.testclient import TestClient

from phantom.api.app import create_app
from phantom.core.config import load_config
from phantom.core.services import build_core_services
from phantom.core.types import Finding, Severity, Task
from phantom.evidence import build_evidence_store
from phantom.reporting import build_reporting


def test_reporting_downgrades_unbacked_findings_and_renders_all_formats(tmp_path):
    cfg = load_config(tmp_path / "x.yaml", data_dir=tmp_path / "d")
    svc = build_core_services(cfg)
    ev = build_evidence_store(svc)
    rep = build_reporting(svc)

    e1 = ev.add_bytes("t1", "exec_output", b"HTTP/1.1 200 OK\r\nServer: test\r\n", source="ex1")
    task = Task(id="t1", objective="Assess http://127.0.0.1")

    f_backed = Finding(id="f1", task_id="t1", title="Missing CSP Header", severity=Severity.LOW, status="confirmed", evidence_ids=[e1.id], remediation="Add CSP")
    f_unbacked = Finding(id="f2", task_id="t1", title="Claimed RCE without evidence", severity=Severity.CRITICAL, status="confirmed", evidence_ids=[])

    report = rep.generate(task=task, findings=[f_backed, f_unbacked], title="Lab Report")
    rid = report["id"]

    all_f = [*report.get("confirmed_findings", []), *report.get("hypothesis_findings", [])]
    statuses = {f["id"]: f["status"] for f in all_f}
    assert statuses["f1"] == "confirmed"
    assert statuses["f2"] == "hypothesis"  # downgraded because no evidence!

    md_text, _ = rep.render_format(rid, "md")
    html_text, _ = rep.render_format(rid, "html")
    json_text, _ = rep.render_format(rid, "json")
    assert "Missing CSP Header" in md_text
    assert "<html" in html_text.lower() and "lab report" in html_text.lower() and "missing csp header" in html_text.lower()
    assert rid in json_text

    app = create_app(svc, modules=["reporting"])
    c = TestClient(app, base_url="http://127.0.0.1")
    h = {"Authorization": f"Bearer {svc.api_token}"}
    assert len(c.get("/v1/reports", headers=h).json()) == 1
    assert c.get(f"/v1/reports/{rid}?format=html", headers=h).status_code == 200
    svc.db.close()
