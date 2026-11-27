"""Headless PySide6 workstation tests + offscreen PNG screenshot captures against a live uvicorn backend."""
from __future__ import annotations

import os
import socket
import threading
import time
from pathlib import Path

import pytest
import uvicorn

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
if os.name == "nt" and os.path.isdir(r"C:\Windows\Fonts"):
    os.environ.setdefault("QT_QPA_FONTDIR", r"C:\Windows\Fonts")

from PySide6.QtWidgets import QApplication

from phantom.api.app import create_app
from phantom.api.main import wire_services
from phantom.core.config import load_config
from phantom.core.services import build_core_services
from phantom_desktop.client import PhantomApiClient, resolve_api_token
from phantom_desktop.estop_cli import trigger_estop
from phantom_desktop.firstboot import (
    DEFAULT_REQUIRED_MODEL,
    AiBootstrapDialog,
    FirstBootWizard,
    is_model_present,
    should_run_ai_bootstrap,
)
from phantom_desktop.window import MainWindow

SCREENSHOT_DIR = Path(__file__).resolve().parent / "screenshots"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _pump_qt(ms: int = 250) -> None:
    app = QApplication.instance()
    if app is None:
        return
    deadline = time.monotonic() + ms / 1000.0
    while time.monotonic() < deadline:
        app.processEvents()
        time.sleep(0.015)


@pytest.fixture()
def live_backend(tmp_path):
    cfg = load_config(tmp_path / "x.yaml", data_dir=tmp_path / "d")
    svc = build_core_services(cfg)
    (cfg.scopes_dir / "lab.yaml").write_text(
        "name: lab\nauthorized_by: qa\nassets: ['127.0.0.1']\nip_ranges: ['127.0.0.0/8']\nmax_risk: active_safe\nlab_only: true\n",
        encoding="utf-8",
    )
    wire_services(svc)
    svc.get("scope_loader").activate("lab")
    app = create_app(svc)

    port = _free_port()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    thr = threading.Thread(target=server.run, daemon=True)
    thr.start()
    url = f"http://127.0.0.1:{port}"
    # Wait until /health answers
    import httpx

    for _ in range(40):
        try:
            if httpx.get(f"{url}/health", timeout=0.5).status_code == 200:
                break
        except Exception:
            time.sleep(0.05)
    yield svc, url
    server.should_exit = True
    thr.join(timeout=3)
    svc.db.close()


def test_desktop_all_11_views_screenshots_and_estop(live_backend):
    svc, url = live_backend
    qapp = QApplication.instance() or QApplication([])
    client = PhantomApiClient(base_url=url, token=svc.api_token, data_dir=svc.config.data_dir)
    win = MainWindow(client, start_sse=False, poll_interval_ms=60000)
    win.show()
    _pump_qt(350)

    SCREENSHOT_DIR.mkdir(parents=True, exist_ok=True)
    assert len(win._view_order) == 11

    for idx, view in enumerate(win._view_order):
        win.select_view(view.view_id)
        _pump_qt(180)
        if view.view_id in {"dashboard", "command-center", "tools", "models", "settings"}:
            win.grab().save(str(SCREENSHOT_DIR / f"{idx:02d}_{view.view_id}.png"))

    # Trigger Emergency Stop via UI button -> hits REAL POST /v1/estop + audit chain
    win.estop_btn.click()
    _pump_qt(350)
    assert svc.get("executor").is_halted() is True
    assert win.halted_banner.isVisible() is True
    assert any(r.action == "estop" for r in svc.audit.tail(20))

    # Standalone phantom-estop CLI helper also works cleanly
    svc.get("executor").resume()
    out = trigger_estop("cli test", api_url=url, data_dir=svc.config.data_dir)
    assert out["halted"] is True

    win.close()
    client.close()
    qapp.processEvents()


def test_desktop_firstboot_wizard_and_dead_server_graceful(tmp_path):
    qapp = QApplication.instance() or QApplication([])
    dead_client = PhantomApiClient(base_url="http://127.0.0.1:1", token="none", data_dir=tmp_path, timeout=0.4)
    win = MainWindow(dead_client, start_sse=False, poll_interval_ms=60000)
    win.show()
    for _ in range(12):
        _pump_qt(150)
        if win.offline_bar.isVisible():
            break
    assert win.offline_bar.isVisible() is True

    wiz = FirstBootWizard(dead_client, data_dir=tmp_path)
    wiz.show()
    _pump_qt(150)
    wiz.close()
    win.close()
    dead_client.close()
    qapp.processEvents()


def test_ai_bootstrap_dialog_completes_when_model_ready_and_explicit_token_isolated(tmp_path, monkeypatch):
    qapp = QApplication.instance() or QApplication([])
    monkeypatch.delenv("PHANTOM_API_TOKEN", raising=False)
    assert resolve_api_token(data_dir=tmp_path) == ""

    status_file = tmp_path / "ai-bootstrap.json"
    log_file = tmp_path / "ai-bootstrap.log"
    status_file.write_text(
        '{"state": "pulling_model", "model": "eriktonon/qwen3.8-uncensored:9b", "detail": "Pulling..."}',
        encoding="utf-8",
    )
    log_file.write_text("pulling manifest...\n", encoding="utf-8")

    class _FakeClient:
        def __init__(self):
            self.payload = {"ollama": {"reachable": False}, "models": []}

        def list_models(self):
            return self.payload

    fake = _FakeClient()
    assert should_run_ai_bootstrap(fake, status_path=status_file) is True
    assert is_model_present({"models": [{"name": DEFAULT_REQUIRED_MODEL}]}) is True

    dlg = AiBootstrapDialog(
        fake,  # type: ignore[arg-type]
        status_path=status_file,
        log_path=log_file,
        poll_interval_ms=80,
    )
    dlg.show()
    _pump_qt(120)
    assert "PULLING MODEL" in dlg.stage_pill.text()

    fake.payload = {"ollama": {"reachable": True}, "models": [{"name": DEFAULT_REQUIRED_MODEL}]}
    status_file.write_text(
        '{"state": "ready", "model": "eriktonon/qwen3.8-uncensored:9b", "detail": "ready"}',
        encoding="utf-8",
    )
    accepted = []
    dlg.accepted.connect(lambda: accepted.append(True))
    for _ in range(15):
        _pump_qt(100)
        if accepted:
            break
    assert accepted == [True]
    dlg.close()
    qapp.processEvents()
