"""Full-stack integration test wiring all 12 PHANTOM modules through create_app()."""
from __future__ import annotations

from fastapi.testclient import TestClient

from phantom.api.app import create_app
from phantom.api.main import wire_services
from phantom.core.config import load_config
from phantom.core.services import build_core_services


def test_all_12_modules_wire_and_serve_authenticated_endpoints(tmp_path):
    cfg = load_config(tmp_path / "x.yaml", data_dir=tmp_path / "d")
    svc = build_core_services(cfg)
    wire_services(svc)
    app = create_app(svc)
    c = TestClient(app, base_url="http://127.0.0.1")
    h = {"Authorization": f"Bearer {svc.api_token}"}

    assert c.get("/health").status_code == 200
    st = c.get("/v1/status", headers=h).json()
    assert all(v["ok"] for v in st["services"].values()), st["services"]

    # Spot-check every module's primary read route requires auth and returns 200 with token
    for path in (
        "/v1/agents",
        "/v1/scope",
        "/v1/approvals",
        "/v1/models",
        "/v1/tools",
        "/v1/memory/stats",
        "/v1/intel/sources",
        "/v1/evidence",
        "/v1/findings",
        "/v1/reports",
        "/v1/lab",
        "/v1/monitor/snapshot",
        "/v1/terminal/history",
        "/v1/voice/status",
    ):
        assert c.get(path).status_code == 401, f"unauthenticated {path} did not return 401!"
        assert c.get(path, headers=h).status_code == 200, f"authenticated {path} failed!"

    assert c.get("/v1/audit/verify", headers=h).json()["ok"] is True
    svc.db.close()
