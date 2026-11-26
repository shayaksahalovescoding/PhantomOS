"""PHANTOM Settings view: runtime settings (`/v1/settings`), strictly read-only active ScopeSpec
inspector + human scope selector (`/v1/scope/activate`), DB backup, and HMAC audit chain verifier.
"""
from __future__ import annotations

import json
from typing import Any

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QSpinBox,
    QSplitter,
    QTableWidget,
    QVBoxLayout,
    QWidget,
)

from ..client import AsyncRunner, PhantomApiClient
from ..theme import StatusPill, configure_table
from .base import BaseWorkstationView, set_cell


class SettingsView(BaseWorkstationView):
    view_id = "settings"
    view_title = "Settings & Scope"
    icon_name = "phantom-settings"

    scope_or_settings_changed = Signal()

    def __init__(self, client: PhantomApiClient, runner: AsyncRunner, parent: Any = None):
        super().__init__(client, runner, parent)
        self.setup_header(
            "System Settings, Authorization Scope & Audit Integrity",
            "Configure default autonomy, telemetry cadence, active read-only ScopeSpec selection, and tamper-evident DB/audit verification.",
        )

        split = QSplitter(Qt.Orientation.Horizontal)

        # Left column: Runtime Settings + DB Backup & Audit Chain
        left = QWidget()
        l_lay = QVBoxLayout(left)
        l_lay.setContentsMargins(0, 0, 0, 0)
        l_lay.setSpacing(8)

        set_card = QFrame()
        set_card.setObjectName("Card")
        s_lay = QVBoxLayout(set_card)
        s_lay.setContentsMargins(12, 10, 12, 10)
        s_hdr = QLabel("RUNTIME SETTINGS (/v1/settings)")
        s_hdr.setObjectName("SectionHeader")
        s_lay.addWidget(s_hdr)

        grid = QGridLayout()
        grid.setSpacing(8)

        grid.addWidget(QLabel("Default Autonomy Level:"), 0, 0)
        self.autonomy_combo = QComboBox()
        for mode in ("lab", "hybrid", "assistant"):
            self.autonomy_combo.addItem(mode.upper(), mode)
        grid.addWidget(self.autonomy_combo, 0, 1)

        grid.addWidget(QLabel("Telemetry Interval (seconds):"), 1, 0)
        self.telemetry_spin = QSpinBox()
        self.telemetry_spin.setRange(1, 60)
        self.telemetry_spin.setValue(2)
        grid.addWidget(self.telemetry_spin, 1, 1)

        grid.addWidget(QLabel("Model Keep-Alive Duration:"), 2, 0)
        self.keepalive_input = QLineEdit("5m")
        grid.addWidget(self.keepalive_input, 2, 1)

        self.online_sync_chk = QCheckBox("Allow Opt-In Online Threat Intel Sync (CVE / ATT&CK / KEV)")
        grid.addWidget(self.online_sync_chk, 3, 0, 1, 2)

        self.voice_enabled_chk = QCheckBox("Enable Local Push-to-Talk Voice Subsystem")
        self.voice_enabled_chk.setChecked(True)
        grid.addWidget(self.voice_enabled_chk, 4, 0, 1, 2)
        s_lay.addLayout(grid)

        save_btn_row = QHBoxLayout()
        save_btn_row.addStretch(1)
        self.save_settings_btn = QPushButton("Apply Runtime Settings")
        self.save_settings_btn.setProperty("variant", "primary")
        self.save_settings_btn.clicked.connect(self.save_settings)
        save_btn_row.addWidget(self.save_settings_btn)
        s_lay.addLayout(save_btn_row)
        l_lay.addWidget(set_card)

        # Database Backup + Audit Verification Card
        db_card = QFrame()
        db_card.setObjectName("Card")
        d_lay = QVBoxLayout(db_card)
        d_lay.setContentsMargins(12, 10, 12, 10)
        d_lay.setSpacing(6)

        d_top = QHBoxLayout()
        d_hdr = QLabel("DATABASE BACKUPS & AUDIT CHAIN INTEGRITY")
        d_hdr.setObjectName("SectionHeader")
        self.audit_verify_pill = StatusPill("AUDIT: UNVERIFIED", "muted")
        d_top.addWidget(d_hdr)
        d_top.addStretch(1)
        d_top.addWidget(self.audit_verify_pill)
        d_lay.addLayout(d_top)

        d_btns = QHBoxLayout()
        self.verify_audit_btn = QPushButton("Verify Audit Chain")
        self.verify_audit_btn.setProperty("variant", "cyan")
        self.verify_audit_btn.clicked.connect(self.verify_audit_chain)
        self.backup_btn = QPushButton("Create DB Backup")
        self.backup_btn.setProperty("variant", "primary")
        self.backup_btn.clicked.connect(self.create_db_backup)
        d_btns.addWidget(self.verify_audit_btn)
        d_btns.addWidget(self.backup_btn)
        d_btns.addStretch(1)
        d_lay.addLayout(d_btns)

        self.backups_table = QTableWidget(0, 2)
        configure_table(self.backups_table, ["Backup File Path", "Size (Bytes)"])
        d_lay.addWidget(self.backups_table, 1)
        l_lay.addWidget(db_card, 1)

        split.addWidget(left)

        # Right column: Read-Only ScopeSpec Inspector + Scope File Activation
        scope_card = QFrame()
        scope_card.setObjectName("Card")
        sc_lay = QVBoxLayout(scope_card)
        sc_lay.setContentsMargins(12, 10, 12, 10)
        sc_lay.setSpacing(6)

        sc_hdr = QLabel("ACTIVE AUTHORIZATION SCOPE (READ-ONLY INSPECTOR)")
        sc_hdr.setObjectName("SectionHeader")
        sc_lay.addWidget(sc_hdr)

        note = QLabel(
            "Security Invariant: Scope YAML files live in <data_dir>/scopes/*.yaml and cannot be edited by AI or API. "
            "Operators may switch between pre-authorized scope files below."
        )
        note.setObjectName("Muted")
        note.setWordWrap(True)
        sc_lay.addWidget(note)

        act_row = QHBoxLayout()
        act_row.addWidget(QLabel("Available Scopes:"))
        self.scope_combo = QComboBox()
        act_row.addWidget(self.scope_combo, 1)
        self.activate_scope_btn = QPushButton("Activate Scope")
        self.activate_scope_btn.setProperty("variant", "cyan")
        self.activate_scope_btn.clicked.connect(self.activate_selected_scope)
        act_row.addWidget(self.activate_scope_btn)
        sc_lay.addLayout(act_row)

        self.scope_inspector = QPlainTextEdit()
        self.scope_inspector.setObjectName("MonoConsole")
        self.scope_inspector.setReadOnly(True)
        sc_lay.addWidget(self.scope_inspector, 1)

        split.addWidget(scope_card)
        split.setSizes([540, 580])
        self.root_layout.addWidget(split, 1)

    def save_settings(self) -> None:
        payload: dict[str, Any] = {
            "autonomy_default": str(self.autonomy_combo.currentData() or "lab"),
            "allow_online_sync": self.online_sync_chk.isChecked(),
            "voice_enabled": self.voice_enabled_chk.isChecked(),
            "telemetry_interval_s": int(self.telemetry_spin.value()),
            "model_keep_alive": self.keepalive_input.text().strip() or "5m",
        }
        self.call_api(
            lambda: self.client.put_settings(payload),
            lambda _: (
                self.banner.show_message("Runtime settings saved and audited.", level="ok"),
                self.scope_or_settings_changed.emit(),
                self.refresh(),
            ),
        )

    def activate_selected_scope(self) -> None:
        name = str(self.scope_combo.currentData() or self.scope_combo.currentText() or "").strip()
        if not name:
            self.banner.show_message("No scope file available to activate.", level="warn")
            return
        self.call_api(
            lambda: self.client.activate_scope(name),
            lambda _: (
                self.banner.show_message(f"Activated scope '{name}'.", level="ok"),
                self.scope_or_settings_changed.emit(),
                self.refresh(),
            ),
        )

    def verify_audit_chain(self) -> None:
        self.call_api(self.client.audit_verify, self._apply_audit_verify, clear_on_ok=True)

    def _apply_audit_verify(self, res: dict[str, Any]) -> None:
        ok = bool(res.get("ok"))
        cnt = res.get("count", 0)
        if ok:
            self.audit_verify_pill.set_pill(f"HMAC VALID ({cnt} entries)", "ok")
        else:
            self.audit_verify_pill.set_pill(f"TAMPERED: {res.get('error')}", "danger")

    def create_db_backup(self) -> None:
        self.call_api(
            self.client.create_backup,
            lambda res: (
                self.banner.show_message(f"Verified DB backup written: {res.get('path')}", level="ok"),
                self.refresh(),
            ),
        )

    def refresh(self) -> None:
        self.call_api(self._fetch_all, self._apply_all, clear_on_ok=True)

    def _fetch_all(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out["settings"] = self.client.get_settings()
        out["backups"] = self.client.list_backups()
        out["audit_verify"] = self.client.audit_verify()
        try:
            out["scope"] = self.client.get_scope()
        except Exception as exc:
            out["scope"] = {"active": None, "available": [], "detail": str(exc)}
        return out

    def _apply_all(self, data: dict[str, Any]) -> None:
        st = data.get("settings") or {}
        autonomy = str(st.get("autonomy_default", "lab")).lower()
        idx = self.autonomy_combo.findData(autonomy)
        if idx >= 0:
            self.autonomy_combo.setCurrentIndex(idx)
        self.online_sync_chk.setChecked(bool(st.get("allow_online_sync", False)))
        self.voice_enabled_chk.setChecked(bool(st.get("voice_enabled", True)))
        if "telemetry_interval_s" in st:
            self.telemetry_spin.setValue(int(st["telemetry_interval_s"]))
        if "model_keep_alive" in st:
            self.keepalive_input.setText(str(st["model_keep_alive"]))

        self._apply_audit_verify(data.get("audit_verify") or {"ok": True, "count": 0})

        backups = data.get("backups") or []
        self.backups_table.setRowCount(len(backups))
        for r, b in enumerate(backups):
            set_cell(self.backups_table, r, 0, b.get("path", ""), mono=True)
            set_cell(self.backups_table, r, 1, b.get("size", 0), mono=True)

        sc = data.get("scope") or {}
        active = sc.get("active") if "active" in sc else sc
        avail = sc.get("available") or sc.get("scopes") or []
        self.scope_combo.clear()
        for s in avail:
            sname = str(s.get("name") if isinstance(s, dict) else s)
            self.scope_combo.addItem(sname, sname)
        if isinstance(active, dict) and active.get("name"):
            cur_idx = self.scope_combo.findData(active["name"])
            if cur_idx >= 0:
                self.scope_combo.setCurrentIndex(cur_idx)
        self.scope_inspector.setPlainText(json.dumps(active or sc, indent=2))
