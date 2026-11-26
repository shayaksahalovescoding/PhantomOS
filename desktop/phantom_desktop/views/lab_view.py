"""PHANTOM Lab Manager view: templates, KVM/QEMU virtual machine lifecycle controls,
snapshot/restore management, and the 5-probe isolation verification report viewer.
"""
from __future__ import annotations

import json
from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QComboBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QTableWidget,
    QVBoxLayout,
    QWidget,
)

from ..client import AsyncRunner, PhantomApiClient
from ..theme import ACCENT_CRIMSON, STATUS_GREEN, StatusPill, configure_table
from .base import BaseWorkstationView, set_cell


class LabView(BaseWorkstationView):
    view_id = "lab"
    view_title = "Lab Manager"
    icon_name = "phantom-lab"

    def __init__(self, client: PhantomApiClient, runner: AsyncRunner, parent: Any = None):
        super().__init__(client, runner, parent)
        self.setup_header(
            "PHANTOM Cyber Range & Lab Manager",
            "Provision isolated KVM/QEMU targets, manage clean snapshots, and verify 5-point network isolation invariants.",
        )

        # Provisioning & Isolation Bar
        pbar = QFrame()
        pbar.setObjectName("Card")
        play = QHBoxLayout(pbar)
        play.setContentsMargins(10, 6, 10, 6)
        play.setSpacing(8)

        self.backend_pill = StatusPill("BACKEND: --", "muted")
        play.addWidget(self.backend_pill)

        play.addWidget(QLabel("Template:"))
        self.tpl_combo = QComboBox()
        self.tpl_combo.setMinimumWidth(160)
        play.addWidget(self.tpl_combo)

        self.vm_name_input = QLineEdit()
        self.vm_name_input.setPlaceholderText("New VM name (e.g. web-target-01)...")
        play.addWidget(self.vm_name_input, 1)

        create_btn = QPushButton("Create VM")
        create_btn.setProperty("variant", "primary")
        create_btn.clicked.connect(self._create_vm)
        play.addWidget(create_btn)

        verify_iso_btn = QPushButton("Verify Isolation (5 Probes)")
        verify_iso_btn.setProperty("variant", "cyan")
        verify_iso_btn.clicked.connect(self._verify_isolation)
        play.addWidget(verify_iso_btn)
        self.root_layout.addWidget(pbar)

        split = QSplitter(Qt.Orientation.Horizontal)

        # Left: Virtual Machines table + Lifecycle & Snapshot controls
        left = QFrame()
        left.setObjectName("Card")
        l_lay = QVBoxLayout(left)
        l_lay.setContentsMargins(10, 8, 10, 8)
        l_lay.setSpacing(6)

        l_top = QHBoxLayout()
        l_hdr = QLabel("VIRTUAL MACHINES")
        l_hdr.setObjectName("SectionHeader")
        l_top.addWidget(l_hdr)
        l_top.addStretch(1)

        for label, act, variant in (
            ("Start", "start", "success"),
            ("Stop", "stop", ""),
            ("Health", "health", "cyan"),
            ("Destroy", "destroy", "warning"),
        ):
            btn = QPushButton(label)
            if variant:
                btn.setProperty("variant", variant)
            btn.clicked.connect(lambda _=False, a=act: self._vm_action(a))
            l_top.addWidget(btn)
        l_lay.addLayout(l_top)

        self.vms_table = QTableWidget(0, 5)
        configure_table(self.vms_table, ["VM Name", "State", "IP Address", "Resources", "Snapshots"])
        l_lay.addWidget(self.vms_table, 1)

        snap_bar = QHBoxLayout()
        snap_bar.addWidget(QLabel("Snapshot:"))
        self.snap_input = QLineEdit("clean-baseline")
        snap_bar.addWidget(self.snap_input, 1)
        take_snap_btn = QPushButton("Take Snapshot")
        take_snap_btn.clicked.connect(lambda: self._vm_action("snapshot"))
        rest_snap_btn = QPushButton("Restore Snapshot")
        rest_snap_btn.clicked.connect(lambda: self._vm_action("restore"))
        snap_bar.addWidget(take_snap_btn)
        snap_bar.addWidget(rest_snap_btn)
        l_lay.addLayout(snap_bar)
        split.addWidget(left)

        # Right: 5-Probe Isolation Verification Report + Lab Output
        right = QWidget()
        r_lay = QVBoxLayout(right)
        r_lay.setContentsMargins(0, 0, 0, 0)
        r_lay.setSpacing(8)

        iso_card = QFrame()
        iso_card.setObjectName("Card")
        i_lay = QVBoxLayout(iso_card)
        i_lay.setContentsMargins(10, 8, 10, 8)
        i_top = QHBoxLayout()
        i_hdr = QLabel("ISOLATION VERIFICATION REPORT (5 PROBES)")
        i_hdr.setObjectName("SectionHeader")
        self.iso_pill = StatusPill("NOT RUN", "muted")
        i_top.addWidget(i_hdr)
        i_top.addStretch(1)
        i_top.addWidget(self.iso_pill)
        i_lay.addLayout(i_top)

        self.probes_table = QTableWidget(0, 4)
        configure_table(self.probes_table, ["Probe", "Boundary Check", "Verdict", "Detail"])
        i_lay.addWidget(self.probes_table, 1)
        r_lay.addWidget(iso_card, 2)

        log_card = QFrame()
        log_card.setObjectName("Card")
        lg_lay = QVBoxLayout(log_card)
        lg_lay.setContentsMargins(8, 8, 8, 8)
        lg_hdr = QLabel("LAB OPERATION LOG")
        lg_hdr.setObjectName("SectionHeader")
        lg_lay.addWidget(lg_hdr)
        self.lab_console = QPlainTextEdit()
        self.lab_console.setObjectName("MonoConsole")
        self.lab_console.setReadOnly(True)
        lg_lay.addWidget(self.lab_console, 1)
        r_lay.addWidget(log_card, 1)

        split.addWidget(right)
        split.setSizes([600, 520])
        self.root_layout.addWidget(split, 1)

    def _selected_vm(self) -> str | None:
        row = self.vms_table.currentRow()
        if row < 0 and self.vms_table.rowCount() > 0:
            row = 0
        if row < 0:
            return None
        item = self.vms_table.item(row, 0)
        return item.text().strip() if item else None

    def _create_vm(self) -> None:
        tpl = str(self.tpl_combo.currentData() or self.tpl_combo.currentText() or "").strip()
        name = self.vm_name_input.text().strip()
        if not tpl or not name:
            self.banner.show_message("Select a template and enter a VM name.", level="warn")
            return
        self.call_api(
            lambda: self.client.create_lab_vm(tpl, name),
            lambda res: (
                self.vm_name_input.clear(),
                self.lab_console.setPlainText(json.dumps(res, indent=2)),
                self.refresh(),
            ),
            clear_on_ok=True,
        )

    def _vm_action(self, action: str) -> None:
        name = self._selected_vm()
        if not name:
            self.banner.show_message("Select a VM in the table first.", level="info")
            return
        snap = self.snap_input.text().strip() or "clean"
        dispatch = {
            "start": lambda: self.client.start_lab_vm(name),
            "stop": lambda: self.client.stop_lab_vm(name),
            "destroy": lambda: self.client.destroy_lab_vm(name),
            "health": lambda: self.client.lab_vm_health(name),
            "snapshot": lambda: self.client.snapshot_lab_vm(name, snap),
            "restore": lambda: self.client.restore_lab_vm(name, snap),
        }
        self.call_api(
            dispatch[action],
            lambda res: (self.lab_console.setPlainText(json.dumps(res, indent=2)), self.refresh()),
            clear_on_ok=True,
        )

    def _verify_isolation(self) -> None:
        self.call_api(self.client.verify_lab_isolation, self._apply_isolation_report, clear_on_ok=True)

    def _apply_isolation_report(self, report: dict[str, Any]) -> None:
        isolated = bool(report.get("isolated", report.get("ok", False)))
        probes = report.get("probes") or []
        self.iso_pill.set_pill("ISOLATED (ALL PASS)" if isolated else "ISOLATION ISSUE", "ok" if isolated else "danger")
        self.probes_table.setRowCount(len(probes))
        for r, p in enumerate(probes):
            ok = bool(p.get("passed", p.get("ok", False)))
            set_cell(self.probes_table, r, 0, p.get("name", f"probe_{r+1}"), mono=True)
            set_cell(self.probes_table, r, 1, p.get("check", p.get("target", "")), mono=True)
            set_cell(self.probes_table, r, 2, "PASS" if ok else "FAIL", color=STATUS_GREEN if ok else ACCENT_CRIMSON, mono=True)
            set_cell(self.probes_table, r, 3, p.get("detail", ""))
        self.lab_console.setPlainText(json.dumps(report, indent=2))

    def refresh(self) -> None:
        self.call_api(self._fetch_lab, self._apply_lab, clear_on_ok=True)

    def _fetch_lab(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out["lab"] = self.client.get_lab()
        try:
            out["templates"] = self.client.list_lab_templates()
        except Exception:
            out["templates"] = []
        return out

    def _apply_lab(self, data: dict[str, Any]) -> None:
        lab = data.get("lab") or {}
        backend = str(lab.get("backend", "libvirt/qemu"))
        nets = ", ".join(str(n) for n in (lab.get("networks") or [])) or "virbr-phantom"
        self.backend_pill.set_pill(f"{backend.upper()} ({nets})", "cyan")

        tpls = data.get("templates") or []
        self.tpl_combo.clear()
        for t in tpls:
            if isinstance(t, dict):
                tid = str(t.get("name") or t.get("id") or "")
                self.tpl_combo.addItem(f"{tid} ({t.get('desc', t.get('os', 'vm'))})", tid)
            else:
                self.tpl_combo.addItem(str(t), str(t))

        vms = lab.get("vms") or []
        self.vms_table.setRowCount(len(vms))
        for r, vm in enumerate(vms):
            snaps = vm.get("snapshots") or []
            res = vm.get("resources") or {}
            res_str = f"{res.get('vcpus', 1)} vCPU / {res.get('memory_mb', 1024)} MB" if isinstance(res, dict) else str(res)
            set_cell(self.vms_table, r, 0, vm.get("name", ""), mono=True)
            set_cell(self.vms_table, r, 1, vm.get("state", "stopped"), mono=True)
            set_cell(self.vms_table, r, 2, vm.get("ip") or "-", mono=True)
            set_cell(self.vms_table, r, 3, res_str, mono=True)
            set_cell(self.vms_table, r, 4, ", ".join(str(s) for s in snaps) or "-", mono=True)
        if vms and self.vms_table.currentRow() < 0:
            self.vms_table.selectRow(0)
