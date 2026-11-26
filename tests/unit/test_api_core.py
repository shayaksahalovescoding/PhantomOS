import json

import pytest
from fastapi.testclient import TestClient

from phantom.api.app import create_app
from phantom.core.config import load_config
from phantom.core.services import build_core_services


class FakeExec:
    def __init__(self):
        self.halted = False

    async def emergency_stop(self, reason):
        self.halted = True
        return 3

    def is_halted(self):
        return self.halted

    def resume(self):
        self.halted = False


@pytest.fixture()
def env(tmp_path):
    svc = build_core_services(load_config(tmp_path / "x.yaml", data_dir=tmp_path / "d"))
    svc.register("executor", FakeExec())
    app = create_app(svc, modules=[])
    return svc, TestClient(app, base_url="http://127.0.0.1"), {"Authorization": f"Bearer {svc.api_token}"}


def test_health_open_everything_else_needs_token(env):
    svc, c, h = env
    assert c.get("/health").json()["status"] == "ok"
    for path in ("/v1/status", "/v1/audit", "/v1/settings", "/v1/backups"):
        assert c.get(path).status_code == 401
        assert c.get(path, headers={"Authorization": "Bearer nope"}).status_code == 401
    assert c.post("/v1/estop", json={"reason": "x"}).status_code == 401
    assert c.get("/v1/status", headers=h).status_code == 200


def test_dns_rebinding_host_header_rejected(env):
    svc, c, h = env
    r = c.get("/health", headers={"Host": "evil.example.com"})
    assert r.status_code == 400


def test_estop_and_resume_flow_is_audited(env):
    svc, c, h = env
    assert c.get("/v1/status", headers=h).json()["halted"] is False
    r = c.post("/v1/estop", headers=h, json={"reason": "test"})
    assert r.json() == {"killed": 3, "halted": True}
    assert c.get("/v1/status", headers=h).json()["halted"] is True
    assert c.post("/v1/estop/resume", headers=h, json={"confirm": False}).status_code == 400
    assert c.post("/v1/estop/resume", headers=h, json={"confirm": True}).json() == {"halted": False}
    actions = [r["action"] for r in c.get("/v1/audit", headers=h).json()]
    assert "estop" in actions and "estop_resume" in actions
    assert c.get("/v1/audit/verify", headers=h).json()["ok"] is True


def test_settings_validation_and_protection(env):
    svc, c, h = env
    assert c.put("/v1/settings", headers=h, json={"autonomy_default": "hybrid"}).json() == {"autonomy_default": "hybrid"}
    assert c.get("/v1/settings", headers=h).json()["autonomy_default"] == "hybrid"
    assert c.put("/v1/settings", headers=h, json={"autonomy_default": "god"}).status_code == 400
    for protected in ("scope", "api_token", "executor_socket", "data_dir"):
        assert c.put("/v1/settings", headers=h, json={protected: "x"}).status_code == 400


def test_backup_endpoint_verified(env):
    svc, c, h = env
    r = c.post("/v1/backup", headers=h).json()
    assert r["verified"] and c.get("/v1/backups", headers=h).json()


def test_missing_modules_degrade_status_not_crash(tmp_path):
    svc = build_core_services(load_config(tmp_path / "x.yaml", data_dir=tmp_path / "d"))
    c = TestClient(create_app(svc, modules=["does_not_exist"]), base_url="http://127.0.0.1")
    st = c.get("/v1/status", headers={"Authorization": f"Bearer {svc.api_token}"}).json()
    assert st["services"]["does_not_exist"]["ok"] is False


def test_sse_stream_delivers_published_events(env):
    svc, c, h = env
    svc.events.publish("task.state", id="t1")
    with c.stream("GET", "/v1/events?prefix=task.&max_events=1", headers=h) as r:
        assert r.status_code == 200
        for line in r.iter_lines():
            if line.startswith("data:"):
                assert json.loads(line[5:])["topic"] == "task.state"
                break
