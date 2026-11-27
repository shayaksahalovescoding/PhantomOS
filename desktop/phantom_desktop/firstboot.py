"""First-Boot Workstation Readiness Wizard (`FirstBootWizard`).

Multi-page `QWizard` verifying:
  1. `phantom-api` health & authentication token readiness
  2. Local Ollama runtime & discovered model availability
  3. Default autonomy level (`lab` default; `hybrid` / `assistant` selectable)
  4. Active authorization scope (`ScopeSpec`) verification
Writes `<data_dir>/firstboot.done` on completion.
"""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import (
    QComboBox,
    QDialog,
    QHBoxLayout,
    QLabel,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QVBoxLayout,
    QWizard,
    QWizardPage,
)

from .client import AsyncRunner, PhantomApiClient, default_data_dir
from .theme import StatusPill, build_stylesheet, load_phantom_icon

DEFAULT_REQUIRED_MODEL = os.environ.get("PHANTOM_DEFAULT_MODEL", "eriktonon/qwen3.8-uncensored:9b")
DEFAULT_BOOTSTRAP_STATUS_PATH = Path(
    os.environ.get("PHANTOM_BOOTSTRAP_STATUS", "/var/lib/phantom/ai-bootstrap.json")
)
DEFAULT_BOOTSTRAP_LOG_PATH = Path(
    os.environ.get("PHANTOM_BOOTSTRAP_LOG", "/var/log/phantom-ai-bootstrap.log")
)


def firstboot_marker_path(data_dir: Path | None = None) -> Path:
    ddir = Path(data_dir) if data_dir else default_data_dir()
    return ddir / "firstboot.done"


def is_model_present(models_payload: dict[str, Any] | None, required_model: str = DEFAULT_REQUIRED_MODEL) -> bool:
    if not isinstance(models_payload, dict):
        return False
    models = models_payload.get("models") or []
    target = required_model.strip().lower()
    if not target:
        return bool(models)
    for item in models:
        name = str(item.get("name", "") if isinstance(item, dict) else item).strip().lower()
        if name == target or (":" not in target and name == f"{target}:latest"):
            return True
    return False


def read_bootstrap_status(status_path: Path = DEFAULT_BOOTSTRAP_STATUS_PATH) -> dict[str, Any]:
    if not status_path.is_file():
        return {}
    try:
        data = json.loads(status_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def should_run_ai_bootstrap(
    client: PhantomApiClient,
    *,
    status_path: Path = DEFAULT_BOOTSTRAP_STATUS_PATH,
    required_model: str = DEFAULT_REQUIRED_MODEL,
) -> bool:
    """Return True if Ollama + required default model are still provisioning on a systemd OS."""
    try:
        models_payload = client.list_models()
        ollama_up = bool((models_payload.get("ollama") or {}).get("reachable"))
        if ollama_up and is_model_present(models_payload, required_model):
            return False
    except Exception:
        pass

    st = read_bootstrap_status(status_path)
    state = str(st.get("state") or "").lower()
    if state in {"starting", "installing_ollama", "starting_service", "pulling_model"}:
        return True
    if state == "ready":
        return False

    return status_path.is_file() or Path("/lib/systemd/system/phantom-bootstrap-ai.service").is_file()


class AiBootstrapDialog(QDialog):
    """Live progress screen waiting for Ollama + default model provisioning before FirstBootWizard."""

    def __init__(
        self,
        client: PhantomApiClient,
        *,
        required_model: str = DEFAULT_REQUIRED_MODEL,
        status_path: Path = DEFAULT_BOOTSTRAP_STATUS_PATH,
        log_path: Path = DEFAULT_BOOTSTRAP_LOG_PATH,
        poll_interval_ms: int = 1500,
        runner: AsyncRunner | None = None,
        parent: Any = None,
    ):
        super().__init__(parent)
        self.client = client
        self.required_model = required_model
        self.status_path = status_path
        self.log_path = log_path
        self._owns_runner = runner is None
        self.runner = runner or AsyncRunner(self)
        self._poll_busy = False
        self._completed = False

        self.setWindowTitle("PHANTOM OS — Preparing Local AI Runtime")
        self.setWindowIcon(load_phantom_icon("phantom", 32))
        self.setStyleSheet(build_stylesheet())
        self.resize(680, 420)

        lay = QVBoxLayout(self)
        title = QLabel("Downloading Local AI Runtime & Default Model")
        title.setObjectName("HeaderTitle")
        lay.addWidget(title)

        sub = QLabel(
            f"Installing Ollama and pulling {self.required_model}. "
            "The First-Boot Readiness Wizard will open automatically once ready."
        )
        sub.setObjectName("Muted")
        sub.setWordWrap(True)
        lay.addWidget(sub)

        row = QHBoxLayout()
        self.stage_pill = StatusPill("PROVISIONING AI", "cyan")
        self.stage_label = QLabel("Checking background installer...")
        row.addWidget(self.stage_pill)
        row.addWidget(self.stage_label, 1)
        lay.addLayout(row)

        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        lay.addWidget(self.progress)

        self.log_view = QPlainTextEdit()
        self.log_view.setObjectName("MonoConsole")
        self.log_view.setReadOnly(True)
        lay.addWidget(self.log_view, 1)

        btn_row = QHBoxLayout()
        self.retry_btn = QPushButton("Check Now")
        self.retry_btn.clicked.connect(self.poll_once)
        self.skip_btn = QPushButton("Skip / Open Wizard Now")
        self.skip_btn.clicked.connect(self.reject)
        btn_row.addStretch(1)
        btn_row.addWidget(self.retry_btn)
        btn_row.addWidget(self.skip_btn)
        lay.addLayout(btn_row)

        self._timer = QTimer(self)
        self._timer.setInterval(poll_interval_ms)
        self._timer.timeout.connect(self.poll_once)
        self._timer.start()
        self.poll_once()

    def poll_once(self) -> None:
        if self._poll_busy or self._completed:
            return
        self._poll_busy = True
        self.runner.run(self._collect_state, self._apply_state, self._on_poll_error)

    def _collect_state(self) -> dict[str, Any]:
        status = read_bootstrap_status(self.status_path)
        log_tail = ""
        if self.log_path.is_file():
            try:
                lines = self.log_path.read_text(encoding="utf-8", errors="replace").splitlines()
                log_tail = "\n".join(lines[-35:])
            except OSError:
                pass
        ollama_up = False
        model_ready = False
        try:
            mp = self.client.list_models()
            ollama_up = bool((mp.get("ollama") or {}).get("reachable"))
            model_ready = is_model_present(mp, self.required_model)
        except Exception:
            pass
        return {
            "status": status,
            "log_tail": log_tail,
            "ollama_up": ollama_up,
            "model_ready": model_ready,
        }

    def _apply_state(self, data: dict[str, Any]) -> None:
        self._poll_busy = False
        st = data.get("status") or {}
        state = str(st.get("state") or "starting").lower()
        detail = str(st.get("detail") or "Waiting for phantom-bootstrap-ai.service...")
        ollama_up = bool(data.get("ollama_up"))
        model_ready = bool(data.get("model_ready"))

        if ollama_up and model_ready:
            self._completed = True
            self._timer.stop()
            self.stage_pill.set_pill("AI READY", "ok")
            self.stage_label.setText(f"Ollama and {self.required_model} are ready. Launching wizard...")
            self.progress.setRange(0, 100)
            self.progress.setValue(100)
            QTimer.singleShot(400, self.accept)
        elif state == "offline":
            self.stage_pill.set_pill("OFFLINE", "warn")
            self.stage_label.setText(detail)
            self.progress.setRange(0, 100)
            self.progress.setValue(0)
        elif state == "error":
            self.stage_pill.set_pill("INSTALL ERROR", "danger")
            self.stage_label.setText(detail)
            self.progress.setRange(0, 100)
            self.progress.setValue(0)
        elif state == "pulling_model":
            self.stage_pill.set_pill("PULLING MODEL", "cyan")
            self.stage_label.setText(detail)
            self.progress.setRange(0, 0)
        elif state == "installing_ollama":
            self.stage_pill.set_pill("INSTALLING OLLAMA", "cyan")
            self.stage_label.setText(detail)
            self.progress.setRange(0, 0)
        else:
            self.stage_pill.set_pill("PROVISIONING AI", "cyan")
            self.stage_label.setText(detail)
            self.progress.setRange(0, 0)

        preview = {
            "bootstrap_state": state,
            "required_model": self.required_model,
            "ollama_reachable": ollama_up,
            "model_installed": model_ready,
            "detail": detail,
        }
        txt = json.dumps(preview, indent=2)
        if data.get("log_tail"):
            txt += "\n\n--- /var/log/phantom-ai-bootstrap.log ---\n" + data["log_tail"]
        self.log_view.setPlainText(txt)

    def _on_poll_error(self, err: Any) -> None:
        self._poll_busy = False
        self.stage_pill.set_pill("CHECKING", "warn")
        self.stage_label.setText(str(err))

    def _cleanup(self) -> None:
        self._timer.stop()
        if self._owns_runner:
            self.runner.shutdown()

    def accept(self) -> None:
        self._cleanup()
        super().accept()

    def reject(self) -> None:
        self._cleanup()
        super().reject()


class FirstBootWizard(QWizard):
    """4-page non-blocking setup & verification wizard for PHANTOM OS first boot."""

    def __init__(
        self,
        client: PhantomApiClient,
        *,
        data_dir: Path | None = None,
        runner: AsyncRunner | None = None,
        parent: Any = None,
    ):
        super().__init__(parent)
        self.client = client
        self.data_dir = Path(data_dir) if data_dir else client.data_dir
        self._owns_runner = runner is None
        self.runner = runner or AsyncRunner(self)

        self.setWindowTitle("PHANTOM OS — First-Boot Readiness Wizard")
        self.setWindowIcon(load_phantom_icon("phantom", 32))
        self.setWizardStyle(QWizard.WizardStyle.ModernStyle)
        self.setStyleSheet(build_stylesheet())
        self.resize(700, 460)

        self.api_page = self._build_api_page()
        self.ai_page = self._build_ai_page()
        self.autonomy_page = self._build_autonomy_page()
        self.scope_page = self._build_scope_page()

        self.addPage(self.api_page)
        self.addPage(self.ai_page)
        self.addPage(self.autonomy_page)
        self.addPage(self.scope_page)

        self.run_checks()

    def _build_api_page(self) -> QWizardPage:
        page = QWizardPage()
        page.setTitle("1. Control Plane & Audit Health")
        page.setSubTitle("Verify local authenticated connection to phantom-api (127.0.0.1) and HMAC audit log.")
        lay = QVBoxLayout(page)
        row = QHBoxLayout()
        self.api_pill = StatusPill("API: CHECKING", "muted")
        self.audit_pill = StatusPill("AUDIT: CHECKING", "muted")
        recheck_btn = QPushButton("Re-Test Connection")
        recheck_btn.clicked.connect(self.run_checks)
        row.addWidget(self.api_pill)
        row.addWidget(self.audit_pill)
        row.addStretch(1)
        row.addWidget(recheck_btn)
        lay.addLayout(row)

        self.api_detail = QPlainTextEdit()
        self.api_detail.setObjectName("MonoConsole")
        self.api_detail.setReadOnly(True)
        lay.addWidget(self.api_detail, 1)
        return page

    def _build_ai_page(self) -> QWizardPage:
        page = QWizardPage()
        page.setTitle("2. Local AI Runtime & Models")
        page.setSubTitle("Check local Ollama reachability and discovered offline GGUF/Ollama models.")
        lay = QVBoxLayout(page)
        self.ollama_pill = StatusPill("OLLAMA: CHECKING", "muted")
        lay.addWidget(self.ollama_pill)
        self.models_detail = QPlainTextEdit()
        self.models_detail.setObjectName("MonoConsole")
        self.models_detail.setReadOnly(True)
        lay.addWidget(self.models_detail, 1)
        return page

    def _build_autonomy_page(self) -> QWizardPage:
        page = QWizardPage()
        page.setTitle("3. Default Autonomy Posture")
        page.setSubTitle("Select default execution autonomy (INTRUSIVE/DESTRUCTIVE tools remain policy-gated).")
        lay = QVBoxLayout(page)
        lay.addWidget(QLabel("Default Autonomy Mode:"))
        self.autonomy_combo = QComboBox()
        self.autonomy_combo.addItem("LAB — Autonomous inside authorized lab scope; intrusive actions require approval", "lab")
        self.autonomy_combo.addItem("HYBRID — Plans autonomously; every tool execution requires operator approval", "hybrid")
        self.autonomy_combo.addItem("ASSISTANT — Advisory & explanation only; executes zero commands", "assistant")
        lay.addWidget(self.autonomy_combo)
        desc = QLabel(
            "Default is LAB for isolated virtual lab assessments. You can change autonomy per-task or in Settings at any time."
        )
        desc.setObjectName("Muted")
        desc.setWordWrap(True)
        lay.addWidget(desc)
        lay.addStretch(1)
        return page

    def _build_scope_page(self) -> QWizardPage:
        page = QWizardPage()
        page.setTitle("4. Active Authorization Scope Readiness")
        page.setSubTitle("Confirm active read-only ScopeSpec boundary before entering the PHANTOM desktop.")
        lay = QVBoxLayout(page)
        self.scope_pill = StatusPill("SCOPE: CHECKING", "muted")
        lay.addWidget(self.scope_pill)
        self.scope_detail = QPlainTextEdit()
        self.scope_detail.setObjectName("MonoConsole")
        self.scope_detail.setReadOnly(True)
        lay.addWidget(self.scope_detail, 1)
        return page

    def run_checks(self) -> None:
        self.runner.run(self._probe_backend, self._apply_probe_results, self._on_probe_error)

    def _probe_backend(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out["health"] = self.client.health()
        out["status"] = self.client.status()
        out["audit"] = self.client.audit_verify()
        try:
            out["models"] = self.client.list_models()
        except Exception as exc:
            out["models"] = {"ollama": {"reachable": False}, "models": [], "error": str(exc)}
        try:
            out["scope"] = self.client.get_scope()
        except Exception as exc:
            out["scope"] = {"active": None, "available": [], "detail": str(exc)}
        return out

    def _apply_probe_results(self, data: dict[str, Any]) -> None:
        st = data.get("status") or {}
        self.api_pill.set_pill(f"API ONLINE (v{st.get('version', '0.1.0')})", "ok")
        aud = data.get("audit") or {}
        self.audit_pill.set_pill("AUDIT HMAC OK" if aud.get("ok") else "AUDIT ISSUE", "ok" if aud.get("ok") else "danger")
        self.api_detail.setPlainText(json.dumps({"health": data.get("health"), "status": st, "audit": aud}, indent=2))

        m = data.get("models") or {}
        oll = m.get("ollama") or {}
        models = m.get("models") or []
        if oll.get("reachable"):
            tag = "default model ready" if is_model_present(m, DEFAULT_REQUIRED_MODEL) else f"missing {DEFAULT_REQUIRED_MODEL}"
            self.ollama_pill.set_pill(f"OLLAMA ONLINE ({len(models)} models, {tag})", "ok")
        else:
            self.ollama_pill.set_pill("OLLAMA OFFLINE (non-AI workbench ready)", "warn")
        self.models_detail.setPlainText(json.dumps(m, indent=2))

        sc = data.get("scope") or {}
        active = sc.get("active") if isinstance(sc, dict) else None
        if isinstance(active, dict) and active.get("name"):
            self.scope_pill.set_pill(f"ACTIVE SCOPE: {active['name']}", "cyan")
        else:
            self.scope_pill.set_pill("NO ACTIVE SCOPE (place YAML in scopes/)", "warn")
        self.scope_detail.setPlainText(json.dumps(sc, indent=2))

    def _on_probe_error(self, err: Any) -> None:
        self.api_pill.set_pill("API OFFLINE", "danger")
        self.api_detail.setPlainText(err.friendly() if hasattr(err, "friendly") else str(err))

    def write_completion_marker(self) -> Path:
        marker = firstboot_marker_path(self.data_dir)
        marker.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "completed_at": datetime.now(timezone.utc).isoformat(),
            "autonomy_default": str(self.autonomy_combo.currentData() or "lab"),
        }
        marker.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        return marker

    def accept(self) -> None:
        chosen = str(self.autonomy_combo.currentData() or "lab")
        self.runner.run(lambda: self.client.put_settings({"autonomy_default": chosen}))
        self.runner.wait_for_idle(1500)
        self.write_completion_marker()
        if self._owns_runner:
            self.runner.shutdown()
        super().accept()

    def reject(self) -> None:
        if self._owns_runner:
            self.runner.shutdown()
        super().reject()
