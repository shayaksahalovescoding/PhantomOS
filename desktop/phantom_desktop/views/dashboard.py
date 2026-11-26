"""PHANTOM Dashboard view: live telemetry gauges, active tasks, loaded models, lab summary, reports."""
from __future__ import annotations

from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QSplitter,
    QTableWidget,
    QVBoxLayout,
    QWidget,
)

from ..client import AsyncRunner, PhantomApiClient
from ..theme import (
    ACCENT_CRIMSON,
    ACCENT_CYAN,
    STATUS_AMBER,
    STATUS_GREEN,
    MetricGaugeCard,
    StatusPill,
    configure_table,
)
from .base import BaseWorkstationView, set_cell


class DashboardView(BaseWorkstationView):
    view_id = "dashboard"
    view_title = "Dashboard"
    icon_name = "phantom-dashboard"

    def __init__(self, client: PhantomApiClient, runner: AsyncRunner, parent: QWidget | None = None):
        super().__init__(client, runner, parent)
        self.setup_header(
            "PHANTOM Workstation Overview",
            "Live system posture, hardware telemetry, active autonomous tasks, local AI models, and lab readiness.",
        )

        # System posture summary bar
        posture = QFrame()
        posture.setObjectName("Card")
        p_lay = QHBoxLayout(posture)
        p_lay.setContentsMargins(10, 6, 10, 6)
        p_lay.setSpacing(10)
        self.version_pill = StatusPill("PHANTOM v--", "cyan")
        self.uptime_pill = StatusPill("UPTIME: --", "muted")
        self.ai_pill = StatusPill("AI: CHECKING", "muted")
        self.lab_pill = StatusPill("LAB: --", "muted")
        self.audit_pill = StatusPill("AUDIT: --", "muted")
        for w in (self.version_pill, self.uptime_pill, self.ai_pill, self.lab_pill, self.audit_pill):
            p_lay.addWidget(w)
        p_lay.addStretch(1)
        self.root_layout.addWidget(posture)

        # 4 Hardware Telemetry Gauges + Sparklines
        gauges = QHBoxLayout()
        gauges.setSpacing(8)
        self.cpu_gauge = MetricGaugeCard("CPU Utilization", ACCENT_CYAN)
        self.ram_gauge = MetricGaugeCard("System Memory", STATUS_GREEN)
        self.gpu_gauge = MetricGaugeCard("GPU Compute", STATUS_AMBER)
        self.vram_gauge = MetricGaugeCard("VRAM Allocation", ACCENT_CRIMSON)
        for g in (self.cpu_gauge, self.ram_gauge, self.gpu_gauge, self.vram_gauge):
            gauges.addWidget(g, 1)
        self.root_layout.addLayout(gauges)

        # 2x2 Grid of operational tables
        split = QSplitter(Qt.Orientation.Vertical)

        top_row = QWidget()
        tr_lay = QHBoxLayout(top_row)
        tr_lay.setContentsMargins(0, 0, 0, 0)
        tr_lay.setSpacing(8)

        tasks_card = QFrame()
        tasks_card.setObjectName("Card")
        tc_lay = QVBoxLayout(tasks_card)
        tc_lay.setContentsMargins(8, 8, 8, 8)
        tc_hdr = QLabel("ACTIVE & RECENT TASKS")
        tc_hdr.setObjectName("SectionHeader")
        tc_lay.addWidget(tc_hdr)
        self.tasks_table = QTableWidget(0, 5)
        configure_table(self.tasks_table, ["ID", "State", "Autonomy", "Scope", "Objective"])
        tc_lay.addWidget(self.tasks_table)
        tr_lay.addWidget(tasks_card, 3)

        models_card = QFrame()
        models_card.setObjectName("Card")
        mc_lay = QVBoxLayout(models_card)
        mc_lay.setContentsMargins(8, 8, 8, 8)
        mc_hdr = QLabel("LOCAL AI MODELS")
        mc_hdr.setObjectName("SectionHeader")
        mc_lay.addWidget(mc_hdr)
        self.models_table = QTableWidget(0, 4)
        configure_table(self.models_table, ["Model", "Quant", "VRAM (MB)", "Loaded"])
        mc_lay.addWidget(self.models_table)
        tr_lay.addWidget(models_card, 2)

        split.addWidget(top_row)

        bot_row = QWidget()
        br_lay = QHBoxLayout(bot_row)
        br_lay.setContentsMargins(0, 0, 0, 0)
        br_lay.setSpacing(8)

        lab_card = QFrame()
        lab_card.setObjectName("Card")
        lc_lay = QVBoxLayout(lab_card)
        lc_lay.setContentsMargins(8, 8, 8, 8)
        lc_hdr = QLabel("ISOLATED LAB TARGETS")
        lc_hdr.setObjectName("SectionHeader")
        lc_lay.addWidget(lc_hdr)
        self.lab_summary_lbl = QLabel("Backend: -- | Networks: --")
        self.lab_summary_lbl.setObjectName("Muted")
        lc_lay.addWidget(self.lab_summary_lbl)
        self.lab_table = QTableWidget(0, 3)
        configure_table(self.lab_table, ["VM Name", "State", "IP Address"])
        lc_lay.addWidget(self.lab_table)
        br_lay.addWidget(lab_card, 2)

        rep_card = QFrame()
        rep_card.setObjectName("Card")
        rc_lay = QVBoxLayout(rep_card)
        rc_lay.setContentsMargins(8, 8, 8, 8)
        rc_hdr = QLabel("RECENT ASSESSMENT REPORTS")
        rc_hdr.setObjectName("SectionHeader")
        rc_lay.addWidget(rc_hdr)
        self.reports_table = QTableWidget(0, 4)
        configure_table(self.reports_table, ["Report ID", "Task ID", "Findings", "Created"])
        rc_lay.addWidget(self.reports_table)
        br_lay.addWidget(rep_card, 3)

        split.addWidget(bot_row)
        self.root_layout.addWidget(split, 1)

    def refresh(self) -> None:
        self.call_api(self._fetch_bundle, self._apply_bundle, clear_on_ok=True)

    def _fetch_bundle(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out["status"] = self.client.status()
        for key, fn in (
            ("monitor", self.client.monitor_snapshot),
            ("tasks", lambda: self.client.list_tasks(limit=15)),
            ("models", self.client.list_models),
            ("lab", self.client.get_lab),
            ("reports", self.client.list_reports),
            ("audit_verify", self.client.audit_verify),
        ):
            try:
                out[key] = fn()
            except Exception as exc:
                out[f"{key}_err"] = str(exc)
        return out

    def _apply_bundle(self, data: dict[str, Any]) -> None:
        st = data.get("status") or {}
        self.version_pill.set_pill(f"PHANTOM v{st.get('version', '0.1.0')}", "cyan")
        self.uptime_pill.set_pill(f"UPTIME: {st.get('uptime_s', 0)}s", "muted")
        ai = st.get("ai") or {}
        if ai.get("available"):
            loaded_n = len(ai.get("models_loaded") or [])
            self.ai_pill.set_pill(f"AI READY ({loaded_n} loaded)", "ok")
        else:
            self.ai_pill.set_pill("AI OFFLINE", "warn")

        av = data.get("audit_verify") or {}
        if av:
            ok = bool(av.get("ok", True))
            self.audit_pill.set_pill(
                f"AUDIT CHAIN: {'VALID' if ok else 'BROKEN'} ({av.get('count', 0)})",
                "ok" if ok else "danger",
            )

        mon = data.get("monitor") or {}
        if mon:
            self._update_gauges(mon)

        tasks = data.get("tasks") or []
        self.tasks_table.setRowCount(len(tasks))
        for r, t in enumerate(tasks):
            set_cell(self.tasks_table, r, 0, t.get("id", ""), mono=True)
            set_cell(self.tasks_table, r, 1, t.get("state", ""), mono=True)
            set_cell(self.tasks_table, r, 2, t.get("autonomy", ""), mono=True)
            set_cell(self.tasks_table, r, 3, t.get("scope_name") or "-", mono=True)
            set_cell(self.tasks_table, r, 4, t.get("objective", ""))

        models_resp = data.get("models") or {}
        models = models_resp.get("models", []) if isinstance(models_resp, dict) else []
        self.models_table.setRowCount(len(models))
        for r, m in enumerate(models):
            set_cell(self.models_table, r, 0, m.get("name", ""), mono=True)
            set_cell(self.models_table, r, 1, m.get("quant", "-"), mono=True)
            set_cell(self.models_table, r, 2, m.get("vram_mb", 0), mono=True)
            loaded = bool(m.get("loaded"))
            set_cell(self.models_table, r, 3, "YES" if loaded else "no", color=STATUS_GREEN if loaded else None, mono=True)

        lab = data.get("lab") or {}
        vms = lab.get("vms", []) if isinstance(lab, dict) else []
        nets = lab.get("networks", []) if isinstance(lab, dict) else []
        backend = lab.get("backend", "offline") if isinstance(lab, dict) else "offline"
        running_vms = sum(1 for v in vms if str(v.get("state", "")).lower() == "running")
        self.lab_pill.set_pill(f"LAB: {running_vms}/{len(vms)} VMs", "ok" if running_vms else "muted")
        self.lab_summary_lbl.setText(f"Backend: {backend} | Isolated Networks: {', '.join(str(n) for n in nets) or 'none'}")
        self.lab_table.setRowCount(len(vms))
        for r, vm in enumerate(vms):
            set_cell(self.lab_table, r, 0, vm.get("name", ""), mono=True)
            set_cell(self.lab_table, r, 1, vm.get("state", ""), mono=True)
            set_cell(self.lab_table, r, 2, vm.get("ip", "-"), mono=True)

        reports = data.get("reports") or []
        self.reports_table.setRowCount(len(reports))
        for r, rep in enumerate(reports):
            set_cell(self.reports_table, r, 0, rep.get("id", ""), mono=True)
            set_cell(self.reports_table, r, 1, rep.get("task_id", ""), mono=True)
            set_cell(self.reports_table, r, 2, rep.get("findings_count", rep.get("findings", 0)), mono=True)
            set_cell(self.reports_table, r, 3, rep.get("created_at", ""), mono=True)

    def _update_gauges(self, mon: dict[str, Any]) -> None:
        cpu_raw = mon.get("cpu")
        if isinstance(cpu_raw, dict):
            cpu_pct = float(cpu_raw.get("percent", 0.0) or 0.0)
        else:
            cpu_pct = float(mon.get("cpu_pct", cpu_raw or 0.0) or 0.0)
        subprocs = mon.get("subprocesses")
        sub_count = subprocs.get("count", 0) if isinstance(subprocs, dict) else len(subprocs or [])
        self.cpu_gauge.update_metric(cpu_pct, f"{cpu_pct:.1f}%", f"Subprocesses: {sub_count}")

        ram = mon.get("ram") if isinstance(mon.get("ram"), dict) else {}
        ram_pct = float(ram.get("percent", ram.get("pct", mon.get("ram_pct", 0.0))) or 0.0)
        used_gb = float(ram.get("used_mb", 0.0)) / 1024.0
        tot_gb = float(ram.get("total_mb", 0.0)) / 1024.0
        ram_sub = f"{used_gb:.1f} / {tot_gb:.1f} GB" if tot_gb > 0 else "host memory"
        self.ram_gauge.update_metric(ram_pct, f"{ram_pct:.1f}%", ram_sub)

        gpu = mon.get("gpu") if isinstance(mon.get("gpu"), dict) else {}
        vram = mon.get("vram") if isinstance(mon.get("vram"), dict) else {}
        gpu_pct = float(gpu.get("util_pct", mon.get("gpu_pct", 0.0)) or 0.0)
        gpu_name = str(gpu.get("name") or "No discrete GPU")
        temp = gpu.get("temp_c")
        gpu_sub = f"{gpu_name} ({temp}°C)" if temp is not None else gpu_name
        self.gpu_gauge.update_metric(gpu_pct, f"{gpu_pct:.0f}%", gpu_sub)

        vram_used = float(vram.get("used_mb", gpu.get("vram_used_mb", mon.get("vram_used_mb", 0.0))) or 0.0)
        vram_tot = float(vram.get("total_mb", gpu.get("vram_total_mb", mon.get("vram_total_mb", 0.0))) or 0.0)
        vram_pct = (vram_used * 100.0 / vram_tot) if vram_tot > 0 else 0.0
        vram_sub = f"{int(vram_used)} / {int(vram_tot)} MB" if vram_tot > 0 else "CPU inference mode"
        self.vram_gauge.update_metric(vram_pct, f"{vram_pct:.0f}%", vram_sub)

    def handle_sse_event(self, event: dict[str, Any]) -> None:
        topic = str(event.get("topic", ""))
        if topic.startswith("monitor"):
            data = event.get("data") or {}
            if isinstance(data, dict):
                self._update_gauges(data)
        elif topic.startswith(("task.", "estop", "model.")):
            self.refresh()
