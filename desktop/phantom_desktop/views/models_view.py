"""Local Model Manager view: Ollama discovery, VRAM/RAM gauges, Pull with SSE progress,
GGUF local import, Health Probe, Unload, and role-based model routing (`GET/PUT /v1/models/routing`).
"""
from __future__ import annotations

import json
from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QSplitter,
    QTableWidget,
    QVBoxLayout,
    QWidget,
)

from ..client import AsyncRunner, PhantomApiClient
from ..theme import ACCENT_CRIMSON, ACCENT_CYAN, STATUS_GREEN, MetricGaugeCard, StatusPill, configure_table
from .base import BaseWorkstationView, set_cell

MODEL_ROLES = ("reasoning", "research", "code", "command", "fast", "embedding")


class ModelsView(BaseWorkstationView):
    view_id = "models"
    view_title = "Local Models"
    icon_name = "phantom-models"

    def __init__(self, client: PhantomApiClient, runner: AsyncRunner, parent: Any = None):
        super().__init__(client, runner, parent)
        self._role_combos: dict[str, QComboBox] = {}
        self.setup_header(
            "Local AI Model Manager",
            "Ollama model discovery, VRAM-aware scheduling, air-gapped GGUF import, latency probes, and agent role routing.",
        )

        # Top telemetry + Ollama reachability bar
        top_row = QHBoxLayout()
        top_row.setSpacing(8)
        self.vram_card = MetricGaugeCard("GPU VRAM Pool", ACCENT_CRIMSON)
        self.ram_card = MetricGaugeCard("Host Inference RAM", ACCENT_CYAN)
        top_row.addWidget(self.vram_card, 1)
        top_row.addWidget(self.ram_card, 1)

        ops_card = QFrame()
        ops_card.setObjectName("Card")
        o_lay = QVBoxLayout(ops_card)
        o_lay.setContentsMargins(10, 8, 10, 8)
        o_lay.setSpacing(6)

        st_row = QHBoxLayout()
        self.ollama_pill = StatusPill("OLLAMA: CHECKING", "muted")
        st_row.addWidget(self.ollama_pill)
        st_row.addStretch(1)
        refresh_btn = QPushButton("Rediscover")
        refresh_btn.clicked.connect(lambda: self.call_api(self.client.refresh_models, lambda _: self.refresh()))
        st_row.addWidget(refresh_btn)
        o_lay.addLayout(st_row)

        pull_row = QHBoxLayout()
        self.pull_input = QLineEdit()
        self.pull_input.setPlaceholderText("Pull model tag (e.g. qwen2.5-coder:7b)...")
        pull_row.addWidget(self.pull_input, 1)
        pull_btn = QPushButton("Pull Model")
        pull_btn.setProperty("variant", "primary")
        pull_btn.clicked.connect(self._pull_model)
        pull_row.addWidget(pull_btn)
        o_lay.addLayout(pull_row)

        self.pull_progress = QProgressBar()
        self.pull_progress.setRange(0, 100)
        self.pull_progress.setValue(0)
        self.pull_progress.setFormat("Idle")
        o_lay.addWidget(self.pull_progress)

        gguf_row = QHBoxLayout()
        self.gguf_path_input = QLineEdit()
        self.gguf_path_input.setPlaceholderText("Local .gguf path...")
        gguf_browse = QPushButton("...")
        gguf_browse.setFixedWidth(32)
        gguf_browse.clicked.connect(self._browse_gguf)
        self.gguf_name_input = QLineEdit()
        self.gguf_name_input.setPlaceholderText("Model alias")
        self.gguf_name_input.setFixedWidth(115)
        gguf_btn = QPushButton("Import GGUF")
        gguf_btn.clicked.connect(self._import_gguf)
        gguf_row.addWidget(self.gguf_path_input, 1)
        gguf_row.addWidget(gguf_browse)
        gguf_row.addWidget(self.gguf_name_input)
        gguf_row.addWidget(gguf_btn)
        o_lay.addLayout(gguf_row)

        top_row.addWidget(ops_card, 2)
        self.root_layout.addLayout(top_row)

        split = QSplitter(Qt.Orientation.Horizontal)

        # Left: Discovered Models Table + Selected Actions
        left = QFrame()
        left.setObjectName("Card")
        l_lay = QVBoxLayout(left)
        l_lay.setContentsMargins(8, 8, 8, 8)
        l_bar = QHBoxLayout()
        l_hdr = QLabel("DISCOVERED LOCAL MODELS")
        l_hdr.setObjectName("SectionHeader")
        l_bar.addWidget(l_hdr)
        l_bar.addStretch(1)
        probe_btn = QPushButton("Health Probe")
        probe_btn.setProperty("variant", "cyan")
        probe_btn.clicked.connect(self._probe_selected)
        unload_btn = QPushButton("Unload from VRAM")
        unload_btn.clicked.connect(self._unload_selected)
        l_bar.addWidget(probe_btn)
        l_bar.addWidget(unload_btn)
        l_lay.addLayout(l_bar)

        self.models_table = QTableWidget(0, 8)
        configure_table(self.models_table, ["Name", "Family / Params", "Quant", "Ctx", "Size (MB)", "Capabilities", "Loaded", "VRAM / Health"])
        l_lay.addWidget(self.models_table, 1)
        split.addWidget(left)

        # Right: Role Routing Matrix + Probe Output
        right = QWidget()
        r_lay = QVBoxLayout(right)
        r_lay.setContentsMargins(0, 0, 0, 0)
        r_lay.setSpacing(8)

        route_card = QFrame()
        route_card.setObjectName("Card")
        rc_lay = QVBoxLayout(route_card)
        rc_lay.setContentsMargins(10, 8, 10, 8)
        rc_top = QHBoxLayout()
        rc_hdr = QLabel("ROLE -> MODEL ROUTING OVERRIDES")
        rc_hdr.setObjectName("SectionHeader")
        rc_top.addWidget(rc_hdr)
        rc_top.addStretch(1)
        save_route_btn = QPushButton("Save Routing")
        save_route_btn.setProperty("variant", "primary")
        save_route_btn.clicked.connect(self._save_routing)
        rc_top.addWidget(save_route_btn)
        rc_lay.addLayout(rc_top)

        grid = QGridLayout()
        grid.setSpacing(6)
        for i, role in enumerate(MODEL_ROLES):
            grid.addWidget(QLabel(f"{role.upper()}:"), i, 0)
            cb = QComboBox()
            cb.setEditable(True)
            self._role_combos[role] = cb
            grid.addWidget(cb, i, 1)
        rc_lay.addLayout(grid)
        r_lay.addWidget(route_card)

        log_card = QFrame()
        log_card.setObjectName("Card")
        lg_lay = QVBoxLayout(log_card)
        lg_lay.setContentsMargins(8, 8, 8, 8)
        lg_hdr = QLabel("PROBE & SCHEDULER DIAGNOSTICS")
        lg_hdr.setObjectName("SectionHeader")
        lg_lay.addWidget(lg_hdr)
        self.diag_console = QPlainTextEdit()
        self.diag_console.setObjectName("MonoConsole")
        self.diag_console.setReadOnly(True)
        lg_lay.addWidget(self.diag_console, 1)
        r_lay.addWidget(log_card, 1)

        split.addWidget(right)
        split.setSizes([700, 420])
        self.root_layout.addWidget(split, 1)

    def _browse_gguf(self) -> None:
        fname, _ = QFileDialog.getOpenFileName(self, "Select Compatible GGUF Model", "", "GGUF Models (*.gguf)")
        if fname:
            self.gguf_path_input.setText(fname)

    def _selected_model_name(self) -> str | None:
        row = self.models_table.currentRow()
        if row < 0 and self.models_table.rowCount() > 0:
            row = 0
        if row < 0:
            return None
        item = self.models_table.item(row, 0)
        return item.text().strip() if item else None

    def _pull_model(self) -> None:
        name = self.pull_input.text().strip()
        if not name:
            return
        self.pull_progress.setValue(5)
        self.pull_progress.setFormat(f"Pulling {name}...")
        self.call_api(
            lambda: self.client.pull_model(name),
            lambda res: self.diag_console.setPlainText(f"Started pull job:\n{json.dumps(res, indent=2)}"),
        )

    def _import_gguf(self) -> None:
        path = self.gguf_path_input.text().strip()
        name = self.gguf_name_input.text().strip()
        if not path or not name:
            self.banner.show_message("Provide both a .gguf path and model alias.", level="warn")
            return
        self.call_api(
            lambda: self.client.import_model(path, name),
            lambda res: (self.diag_console.setPlainText(json.dumps(res, indent=2)), self.refresh()),
            clear_on_ok=True,
        )

    def _probe_selected(self) -> None:
        name = self._selected_model_name()
        if not name:
            return
        self.call_api(
            lambda: self.client.probe_model_health(name),
            lambda res: self.diag_console.setPlainText(f"Health probe ({name}):\n{json.dumps(res, indent=2)}"),
        )

    def _unload_selected(self) -> None:
        name = self._selected_model_name()
        if not name:
            return
        self.call_api(
            lambda: self.client.unload_model(name),
            lambda res: (self.diag_console.setPlainText(f"Unloaded {name}:\n{json.dumps(res, indent=2)}"), self.refresh()),
        )

    def _save_routing(self) -> None:
        routing = {role: cb.currentText().strip() for role, cb in self._role_combos.items() if cb.currentText().strip()}
        self.call_api(
            lambda: self.client.put_model_routing(routing),
            lambda res: self.diag_console.setPlainText(f"Updated model routing:\n{json.dumps(res, indent=2)}"),
            clear_on_ok=True,
        )

    def refresh(self) -> None:
        self.call_api(self._fetch_models_bundle, self._apply_models_bundle, clear_on_ok=True)

    def _fetch_models_bundle(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out["models"] = self.client.list_models()
        try:
            out["routing"] = self.client.get_model_routing()
        except Exception:
            out["routing"] = {}
        try:
            out["resources"] = self.client.get_model_resources()
        except Exception:
            out["resources"] = {}
        return out

    def _apply_models_bundle(self, data: dict[str, Any]) -> None:
        mdata = data.get("models") or {}
        ollama = mdata.get("ollama") or {}
        if ollama.get("reachable"):
            self.ollama_pill.set_pill(f"OLLAMA {ollama.get('version', 'ONLINE')}", "ok")
        else:
            self.ollama_pill.set_pill("OLLAMA UNREACHABLE", "warn")

        models = mdata.get("models") or []
        names: list[str] = [""]
        self.models_table.setRowCount(len(models))
        for r, m in enumerate(models):
            name = str(m.get("name", ""))
            names.append(name)
            fam = f"{m.get('family', '-')} {m.get('params', '')}".strip()
            size_mb = int(float(m.get("size", 0) or 0) / (1024 * 1024)) if float(m.get("size", 0) or 0) > 100000 else m.get("size_mb", m.get("size", 0))
            caps = ", ".join(str(c) for c in (m.get("capabilities") or []))
            loaded = bool(m.get("loaded"))
            vram_h = f"{m.get('vram_mb', 0)} MB / {m.get('health', 'ok')}"
            set_cell(self.models_table, r, 0, name, mono=True)
            set_cell(self.models_table, r, 1, fam, mono=True)
            set_cell(self.models_table, r, 2, m.get("quant", "-"), mono=True)
            set_cell(self.models_table, r, 3, m.get("ctx", 4096), mono=True)
            set_cell(self.models_table, r, 4, size_mb, mono=True)
            set_cell(self.models_table, r, 5, caps, mono=True)
            set_cell(self.models_table, r, 6, "LOADED" if loaded else "idle", color=STATUS_GREEN if loaded else None, mono=True)
            set_cell(self.models_table, r, 7, vram_h, mono=True)

        routing = data.get("routing") or {}
        for role, cb in self._role_combos.items():
            cur = str(routing.get(role) or "")
            cb.blockSignals(True)
            cb.clear()
            for n in names:
                cb.addItem(n)
            cb.setCurrentText(cur)
            cb.blockSignals(False)

        res = data.get("resources") or {}
        gpu = res.get("gpu") or {}
        if gpu:
            used = float(gpu.get("vram_used_mb", 0.0) or 0.0)
            tot = float(gpu.get("vram_total_mb", 0.0) or 0.0)
            pct = (used * 100.0 / tot) if tot > 0 else 0.0
            self.vram_card.update_metric(pct, f"{int(used)} MB", f"{gpu.get('name', 'GPU')} / {int(tot)} MB total")
        ram = res.get("ram") or {}
        if ram:
            used_r = float(ram.get("used_mb", 0.0) or 0.0)
            tot_r = float(ram.get("total_mb", 0.0) or 0.0)
            rpct = float(ram.get("pct") or ((used_r * 100.0 / tot_r) if tot_r > 0 else 0.0))
            self.ram_card.update_metric(rpct, f"{rpct:.1f}%", f"{int(used_r)} / {int(tot_r)} MB")

    def handle_sse_event(self, event: dict[str, Any]) -> None:
        topic = str(event.get("topic", ""))
        if topic.startswith("model.pull"):
            d = event.get("data") or {}
            pct = int(float(d.get("pct", d.get("progress", 50)) or 0))
            status = str(d.get("status") or topic)
            self.pull_progress.setValue(max(0, min(100, pct)))
            self.pull_progress.setFormat(f"{status} ({pct}%)")
            if pct >= 100 or status in ("completed", "done", "success"):
                self.refresh()
