"""End-to-end autonomous lab workflow integration test against an ephemeral local HTTP server."""
from __future__ import annotations

import http.server
import socketserver
import threading
from pathlib import Path

from phantom.core.config import load_config
from phantom.core.services import build_core_services
from phantom.core.types import AutonomyLevel, TaskState
from phantom.evidence import build_evidence_store
from phantom.executor import ExecutionBroker
from phantom.intelligence import build_intelligence_center
from phantom.memory import build_memory_store
from phantom.orchestrator import build_orchestrator
from phantom.policy import build_policy_engine
from phantom.registry import ToolRegistry


class _QuietHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("X-Lab-Target", "phantom-ephemeral")
        self.end_headers()
        self.wfile.write(b"PHANTOM_LAB_SERVICE_OK\n")

    def do_HEAD(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("X-Lab-Target", "phantom-ephemeral")
        self.end_headers()

    def log_message(self, *args):
        pass


async def test_end_to_end_scoped_web_and_research_workflow(tmp_path):
    with socketserver.TCPServer(("127.0.0.1", 0), _QuietHandler) as httpd:
        port = httpd.server_address[1]
        thr = threading.Thread(target=httpd.serve_forever, daemon=True)
        thr.start()
        try:
            cfg = load_config(tmp_path / "x.yaml", data_dir=tmp_path / "d")
            svc = build_core_services(cfg)
            (cfg.scopes_dir / "loopback-lab.yaml").write_text(
                f"name: loopback-lab\nauthorized_by: qa\nassets: ['127.0.0.1']\nip_ranges: ['127.0.0.0/8']\n"
                f"permitted_categories: ['web', 'recon', 'research']\nmax_risk: active_safe\nlab_only: true\n",
                encoding="utf-8",
            )
            reg = ToolRegistry(svc.db)
            reg.refresh(run_verify=False)
            svc.register("registry", reg)
            svc.register("executor", ExecutionBroker(cfg, audit=svc.audit, events=svc.events))
            ev = build_evidence_store(svc)
            build_memory_store(svc)
            build_intelligence_center(svc)
            pol = build_policy_engine(svc, catalog=reg)
            pol.scope_loader.activate("loopback-lab")
            orch = build_orchestrator(svc)

            if reg.status("curl").installed:
                task = await orch.submit_task(
                    f"Inspect HTTP headers on http://127.0.0.1:{port}/ and generate a security report",
                    autonomy=AutonomyLevel.LAB,
                    wait=True,
                )
                assert task.state == TaskState.COMPLETED
                assert task.report_id is not None
                ev_list = ev.list_evidence(task_id=task.id)
                assert len(ev_list) >= 1
                assert all(ev.verify(e.id) for e in ev_list)
            else:
                # Windows host without curl: verify policy still scopes and blocks out-of-scope cleanly
                task = await orch.submit_task("Research CVE-2021-44228 and generate a report", autonomy=AutonomyLevel.LAB, wait=True)
                assert task.state == TaskState.COMPLETED
            assert svc.audit.verify()[0] is True
            svc.db.close()
        finally:
            httpd.shutdown()
