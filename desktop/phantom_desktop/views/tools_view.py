"""Tool Explorer view: searchable catalog browser, schema inspector, Verify, AI Explain, and GUI Launch."""
from __future__ import annotations

import json
from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox,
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
)

from ..client import AsyncRunner, PhantomApiClient
from ..theme import ACCENT_CYAN, STATUS_GREEN, configure_table
from .base import BaseWorkstationView, set_cell

TOOL_CATEGORIES = [
    "",
    "recon",
    "network",
    "web",
    "exploit-lab",
    "reverse",
    "forensics",
    "osint",
    "wireless",
    "malware",
    "util",
    "research",
]


class ToolsView(BaseWorkstationView):
    view_id = "tools"
    view_title = "Tool Explorer"
    icon_name = "phantom-tool-explorer"

    def __init__(self, client: PhantomApiClient, runner: AsyncRunner, parent: Any = None):
        super().__init__(client, runner, parent)
        self._all_tools: list[dict[str, Any]] = []
        self._selected_tool: dict[str, Any] | None = None

        self.setup_header(
            "Tool Intelligence Explorer",
            "Inspect structured ToolSpec schemas, ArgSpec option-injection constraints, installation health, and GUI launchers.",
        )

        # Filter bar
        fbar = QFrame()
        fbar.setObjectName("Card")
        flay = QHBoxLayout(fbar)
        flay.setContentsMargins(10, 6, 10, 6)
        flay.setSpacing(8)

        flay.addWidget(QLabel("Category:"))
        self.cat_combo = QComboBox()
        for c in TOOL_CATEGORIES:
            self.cat_combo.addItem(c or "All Categories", c)
        self.cat_combo.currentIndexChanged.connect(self.refresh)
        flay.addWidget(self.cat_combo)

        self.installed_chk = QCheckBox("Installed Only")
        self.installed_chk.toggled.connect(self.refresh)
        flay.addWidget(self.installed_chk)

        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Filter by name, binary, description, or tag...")
        self.search_input.textChanged.connect(self._render_filtered_table)
        flay.addWidget(self.search_input, 1)

        self.rescan_btn = QPushButton("Rescan System")
        self.rescan_btn.clicked.connect(lambda: self.call_api(self.client.refresh_tools, lambda _: self.refresh()))
        flay.addWidget(self.rescan_btn)
        self.root_layout.addWidget(fbar)

        split = QSplitter(Qt.Orientation.Horizontal)

        # Left: Catalog table
        left = QFrame()
        left.setObjectName("Card")
        l_lay = QVBoxLayout(left)
        l_lay.setContentsMargins(8, 8, 8, 8)
        self.tools_table = QTableWidget(0, 7)
        configure_table(self.tools_table, ["Name", "Category", "Binary", "Risk", "Installed", "Verified", "GUI"])
        self.tools_table.itemSelectionChanged.connect(self._on_tool_selected)
        l_lay.addWidget(self.tools_table, 1)
        split.addWidget(left)

        # Right: ToolSpec & ArgSpec inspector + actions
        right = QFrame()
        right.setObjectName("Card")
        r_lay = QVBoxLayout(right)
        r_lay.setContentsMargins(10, 8, 10, 8)
        r_lay.setSpacing(6)

        act_bar = QHBoxLayout()
        self.sel_lbl = QLabel("TOOL SPECIFICATION")
        self.sel_lbl.setObjectName("SectionHeader")
        act_bar.addWidget(self.sel_lbl)
        act_bar.addStretch(1)

        self.verify_btn = QPushButton("Verify")
        self.verify_btn.clicked.connect(self._verify_selected)
        self.explain_btn = QPushButton("AI Explain")
        self.explain_btn.clicked.connect(self._explain_selected)
        self.launch_btn = QPushButton("Launch GUI")
        self.launch_btn.setProperty("variant", "primary")
        self.launch_btn.setEnabled(False)
        self.launch_btn.clicked.connect(self._launch_selected)
        for b in (self.verify_btn, self.explain_btn, self.launch_btn):
            act_bar.addWidget(b)
        r_lay.addLayout(act_bar)

        self.spec_inspector = QPlainTextEdit()
        self.spec_inspector.setObjectName("MonoConsole")
        self.spec_inspector.setReadOnly(True)
        r_lay.addWidget(self.spec_inspector, 2)

        ex_hdr = QLabel("VERIFICATION / AI EXPLANATION OUTPUT")
        ex_hdr.setObjectName("SectionHeader")
        r_lay.addWidget(ex_hdr)
        self.action_output = QPlainTextEdit()
        self.action_output.setObjectName("MonoConsole")
        self.action_output.setReadOnly(True)
        r_lay.addWidget(self.action_output, 1)

        split.addWidget(right)
        split.setSizes([620, 500])
        self.root_layout.addWidget(split, 1)

    def refresh(self) -> None:
        cat = str(self.cat_combo.currentData() or "") or None
        inst = True if self.installed_chk.isChecked() else None
        self.call_api(lambda: self.client.list_tools(category=cat, installed=inst), self._on_tools_loaded, clear_on_ok=True)

    def _on_tools_loaded(self, tools: list[dict[str, Any]]) -> None:
        self._all_tools = tools
        self._render_filtered_table()

    def _render_filtered_table(self) -> None:
        q = self.search_input.text().strip().lower()
        filtered = [
            t
            for t in self._all_tools
            if not q
            or q in str(t.get("name", "")).lower()
            or q in str(t.get("binary", "")).lower()
            or q in str(t.get("description", "")).lower()
            or q in " ".join(str(x) for x in (t.get("tags") or [])).lower()
        ]
        self.tools_table.setRowCount(len(filtered))
        for r, t in enumerate(filtered):
            status = t.get("status") if isinstance(t.get("status"), dict) else t
            spec = t.get("spec") if isinstance(t.get("spec"), dict) else t
            name = str(spec.get("name") or t.get("name") or "")
            inst = bool(status.get("installed", t.get("installed")))
            ver = bool(status.get("verified", t.get("verified")))
            gui = bool(spec.get("gui", t.get("gui")))
            set_cell(self.tools_table, r, 0, name, mono=True, user_data=name)
            set_cell(self.tools_table, r, 1, spec.get("category", ""), mono=True)
            set_cell(self.tools_table, r, 2, spec.get("binary", ""), mono=True)
            set_cell(self.tools_table, r, 3, spec.get("risk", "active_safe"), mono=True)
            set_cell(self.tools_table, r, 4, "YES" if inst else "no", color=STATUS_GREEN if inst else None, mono=True)
            set_cell(self.tools_table, r, 5, "VERIFIED" if ver else "no", color=STATUS_GREEN if ver else None, mono=True)
            set_cell(self.tools_table, r, 6, "GUI" if gui else "cli", color=ACCENT_CYAN if gui else None, mono=True)
        if filtered and self.tools_table.currentRow() < 0:
            self.tools_table.selectRow(0)

    def _current_tool_name(self) -> str | None:
        row = self.tools_table.currentRow()
        if row < 0:
            return None
        item = self.tools_table.item(row, 0)
        return item.text().strip() if item else None

    def _on_tool_selected(self) -> None:
        name = self._current_tool_name()
        if not name:
            return
        self.call_api(lambda: self.client.get_tool(name), self._display_tool_detail)

    def _display_tool_detail(self, detail: dict[str, Any]) -> None:
        self._selected_tool = detail
        spec = detail.get("spec") if isinstance(detail.get("spec"), dict) else detail
        name = str(spec.get("name", "tool"))
        self.sel_lbl.setText(f"TOOL SPECIFICATION: {name.upper()}")
        self.launch_btn.setEnabled(bool(spec.get("gui")))
        self.spec_inspector.setPlainText(json.dumps(detail, indent=2))

    def _verify_selected(self) -> None:
        name = self._current_tool_name()
        if not name:
            return
        self.call_api(
            lambda: self.client.verify_tool(name),
            lambda res: (self.action_output.setPlainText(json.dumps(res, indent=2)), self.refresh()),
        )

    def _explain_selected(self) -> None:
        name = self._current_tool_name()
        if not name:
            return
        self.call_api(
            lambda: self.client.explain_tool(name),
            lambda res: self.action_output.setPlainText(
                str(res.get("explanation") or res.get("summary") or json.dumps(res, indent=2))
            ),
        )

    def _launch_selected(self) -> None:
        name = self._current_tool_name()
        if not name:
            return
        self.call_api(
            lambda: self.client.launch_tool(name),
            lambda res: self.action_output.setPlainText(f"Launched GUI tool '{name}':\n{json.dumps(res, indent=2)}"),
        )
