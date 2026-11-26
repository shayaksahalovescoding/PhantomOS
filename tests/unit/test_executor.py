import asyncio
import sys

import pytest

from phantom.core.config import load_config
from phantom.core.errors import ExecutorHalted
from phantom.core.services import build_core_services
from phantom.core.types import ExecRequest, ExecStatus
from phantom.executor import ExecutionBroker


async def test_broker_runs_captures_sha256_and_scrubs_env(tmp_path):
    cfg = load_config(tmp_path / "x.yaml", data_dir=tmp_path / "d")
    svc = build_core_services(cfg)
    broker = ExecutionBroker(cfg, audit=svc.audit, events=svc.events)

    res = await broker.run(
        ExecRequest(
            execution_id="ex1",
            task_id="t1",
            tool="python",
            argv=[sys.executable, "-c", "import os; print('HELLO_PHANTOM'); print('LD=' + os.environ.get('LD_PRELOAD','clean'))"],
            env={"LD_PRELOAD": "/evil.so"},
            network=False,
        )
    )
    assert res.status == ExecStatus.OK
    assert "HELLO_PHANTOM" in res.stdout
    assert "LD=clean" in res.stdout
    assert len(res.stdout_sha256) == 64
    svc.db.close()


async def test_broker_output_cap_and_timeout(tmp_path):
    cfg = load_config(tmp_path / "x.yaml", data_dir=tmp_path / "d")
    svc = build_core_services(cfg)
    broker = ExecutionBroker(cfg, audit=svc.audit, events=svc.events)

    flood = await broker.run(
        ExecRequest(
            execution_id="ex_flood",
            task_id="t1",
            tool="python",
            argv=[sys.executable, "-c", "print('A' * 50000)"],
            max_output_bytes=2048,
        )
    )
    assert flood.truncated is True
    assert len(flood.stdout.encode("utf-8")) <= 2048

    tmo = await broker.run(
        ExecRequest(
            execution_id="ex_tmo",
            task_id="t1",
            tool="python",
            argv=[sys.executable, "-c", "import time; time.sleep(30)"],
            timeout_s=1,
        )
    )
    assert tmo.status == ExecStatus.TIMEOUT
    svc.db.close()


async def test_broker_estop_persists_across_restart(tmp_path):
    cfg = load_config(tmp_path / "x.yaml", data_dir=tmp_path / "d")
    svc = build_core_services(cfg)
    b1 = ExecutionBroker(cfg, audit=svc.audit, events=svc.events)

    run_task = asyncio.create_task(
        b1.run(ExecRequest(execution_id="ex_run", task_id="t1", tool="python", argv=[sys.executable, "-c", "import time; time.sleep(20)"], timeout_s=30))
    )
    await asyncio.sleep(0.3)
    killed = await b1.emergency_stop("unit test halt")
    assert killed >= 1
    res = await run_task
    assert res.status == ExecStatus.KILLED

    # New instance sees persisted halted.flag
    b2 = ExecutionBroker(cfg, audit=svc.audit, events=svc.events)
    assert b2.is_halted() is True
    with pytest.raises(ExecutorHalted):
        await b2.run(ExecRequest(execution_id="ex2", task_id="t1", tool="python", argv=[sys.executable, "-c", "print(1)"]))

    b2.resume()
    assert b2.is_halted() is False
    ok = await b2.run(ExecRequest(execution_id="ex3", task_id="t1", tool="python", argv=[sys.executable, "-c", "print('RESUMED')"]))
    assert ok.status == ExecStatus.OK and "RESUMED" in ok.stdout
    svc.db.close()
