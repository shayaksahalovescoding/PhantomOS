from fastapi.testclient import TestClient

from phantom.api.app import create_app
from phantom.core.config import load_config
from phantom.core.services import build_core_services
from phantom.monitor import MonitorService, Supervisor, build_monitor


def test_monitor_snapshot_history_and_api(tmp_path):
    cfg = load_config(tmp_path / "x.yaml", data_dir=tmp_path / "d")
    svc = build_core_services(cfg)
    mon = build_monitor(svc)

    snap = mon.snapshot()
    assert "cpu" in snap and "ram" in snap and "disk" in snap and "services" in snap
    hist = mon.get_history("cpu", minutes=5)
    assert hist["metric"] == "cpu_pct" and len(hist["points"]) >= 1

    app = create_app(svc, modules=["monitor"])
    c = TestClient(app, base_url="http://127.0.0.1")
    h = {"Authorization": f"Bearer {svc.api_token}"}
    assert c.get("/v1/monitor/snapshot", headers=h).status_code == 200
    assert c.get("/v1/monitor/history?metric=cpu&minutes=5", headers=h).status_code == 200
    svc.db.close()


async def test_supervisor_restarts_failed_service_and_respects_budget(tmp_path):
    import asyncio

    cfg = load_config(tmp_path / "x.yaml", data_dir=tmp_path / "d")
    svc = build_core_services(cfg)
    sup = Supervisor(svc.audit, svc.events)

    attempts = {"n": 0}

    async def worker_fn():
        attempts["n"] += 1
        if attempts["n"] < 2:
            raise RuntimeError("transient crash")

    sup.register("worker", worker_fn, max_restarts=5, base_delay_s=0.01)

    async def always_fail():
        raise RuntimeError("fatal")

    sup.register("dead", always_fail, max_restarts=1, base_delay_s=0.01)
    await sup.start_all()
    await asyncio.sleep(0.25)
    st = sup.status()
    assert attempts["n"] >= 2 and st["worker"]["state"] == "completed"
    assert st["dead"]["state"] == "exhausted"
    await sup.stop_all()
    svc.db.close()
