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
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from PySide6.QtWidgets import (
    QComboBox,
    QHBoxLayout,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
    QWizard,
    QWizardPage,
)

from .client import AsyncRunner, PhantomApiClient, default_data_dir
from .theme import StatusPill, build_stylesheet, load_phantom_icon


def firstboot_marker_path(data_dir: Path | None = None) -> Path:
    ddir = Path(data_dir) if data_dir else default_data_dir()
    return ddir / "firstboot.done"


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
            self.ollama_pill.set_pill(f"OLLAMA ONLINE ({len(models)} models)", "ok")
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
