"""OSINT Center view: workspaces, structured entity & relation builders, interactive
QGraphicsView relationship graph, passive policy-gated research runner, and JSON export.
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
from ..theme import InteractiveGraphView, configure_table
from .base import BaseWorkstationView, set_cell


class OsintView(BaseWorkstationView):
    view_id = "osint"
    view_title = "OSINT Center"
    icon_name = "phantom-osint"

    def __init__(self, client: PhantomApiClient, runner: AsyncRunner, parent: Any = None):
        super().__init__(client, runner, parent)
        self.setup_header(
            "OSINT Investigation Center",
            "Isolated investigation workspaces, entity-relationship link analysis, and passive reconnaissance (`whois`, `dig`, `theHarvester`).",
        )

        # Workspace & Passive Research bar
        wbar = QFrame()
        wbar.setObjectName("Card")
        wlay = QHBoxLayout(wbar)
        wlay.setContentsMargins(10, 6, 10, 6)
        wlay.setSpacing(6)

        wlay.addWidget(QLabel("Workspace:"))
        self.ws_combo = QComboBox()
        self.ws_combo.setMinimumWidth(160)
        self.ws_combo.currentIndexChanged.connect(self._load_current_graph)
        wlay.addWidget(self.ws_combo)

        self.new_ws_input = QLineEdit()
        self.new_ws_input.setPlaceholderText("New workspace name...")
        self.new_ws_input.setFixedWidth(150)
        wlay.addWidget(self.new_ws_input)
        create_ws_btn = QPushButton("Create WS")
        create_ws_btn.clicked.connect(self._create_workspace)
        wlay.addWidget(create_ws_btn)

        self.query_input = QLineEdit()
        self.query_input.setPlaceholderText("Passive research target (domain / ASN / org inside scope)...")
        wlay.addWidget(self.query_input, 1)

        research_btn = QPushButton("Run Passive Research")
        research_btn.setProperty("variant", "primary")
        research_btn.clicked.connect(self._run_research)
        wlay.addWidget(research_btn)

        export_btn = QPushButton("Export JSON")
        export_btn.setProperty("variant", "cyan")
        export_btn.clicked.connect(self._export_workspace)
        wlay.addWidget(export_btn)
        self.root_layout.addWidget(wbar)

        # Entity + Relation Creator strip
        ebar = QFrame()
        ebar.setObjectName("Card")
        elay = QHBoxLayout(ebar)
        elay.setContentsMargins(10, 6, 10, 6)
        elay.setSpacing(6)

        self.ent_type = QComboBox()
        for t in ("domain", "ip", "email", "person", "org", "host"):
            self.ent_type.addItem(t)
        elay.addWidget(QLabel("Entity:"))
        elay.addWidget(self.ent_type)
        self.ent_val = QLineEdit()
        self.ent_val.setPlaceholderText("Entity value / ID (e.g. corp.lab.local)")
        elay.addWidget(self.ent_val, 1)
        add_ent_btn = QPushButton("+ Add Entity")
        add_ent_btn.clicked.connect(self._add_entity)
        elay.addWidget(add_ent_btn)

        elay.addWidget(QLabel("| Link:"))
        self.rel_src = QLineEdit()
        self.rel_src.setPlaceholderText("Source ID")
        self.rel_lbl = QLineEdit("resolves_to")
        self.rel_lbl.setFixedWidth(110)
        self.rel_dst = QLineEdit()
        self.rel_dst.setPlaceholderText("Target ID")
        elay.addWidget(self.rel_src)
        elay.addWidget(self.rel_lbl)
        elay.addWidget(self.rel_dst)
        add_rel_btn = QPushButton("+ Add Relation")
        add_rel_btn.clicked.connect(self._add_relation)
        elay.addWidget(add_rel_btn)
        self.root_layout.addWidget(ebar)

        split = QSplitter(Qt.Orientation.Horizontal)

        # Left: Interactive Entity-Relation Graph
        gcard = QFrame()
        gcard.setObjectName("Card")
        glay = QVBoxLayout(gcard)
        glay.setContentsMargins(8, 8, 8, 8)
        ghdr = QLabel("ENTITY RELATIONSHIP GRAPH")
        ghdr.setObjectName("SectionHeader")
        glay.addWidget(ghdr)
        self.graph_view = InteractiveGraphView("Select or create an OSINT workspace")
        self.graph_view.node_selected.connect(lambda d: self.research_console.setPlainText(json.dumps(d, indent=2)))
        glay.addWidget(self.graph_view, 1)
        split.addWidget(gcard)

        # Right: Entities Table + Research / Export Output
        right = QWidget()
        rlay = QVBoxLayout(right)
        rlay.setContentsMargins(0, 0, 0, 0)
        rlay.setSpacing(8)

        ecard = QFrame()
        ecard.setObjectName("Card")
        e_lay = QVBoxLayout(ecard)
        e_lay.setContentsMargins(8, 8, 8, 8)
        ehdr = QLabel("WORKSPACE ENTITIES")
        ehdr.setObjectName("SectionHeader")
        e_lay.addWidget(ehdr)
        self.entities_table = QTableWidget(0, 3)
        configure_table(self.entities_table, ["Entity ID", "Type", "Label / Value"])
        e_lay.addWidget(self.entities_table, 1)
        rlay.addWidget(ecard, 1)

        rcard = QFrame()
        rcard.setObjectName("Card")
        r_lay = QVBoxLayout(rcard)
        r_lay.setContentsMargins(8, 8, 8, 8)
        rhdr = QLabel("PASSIVE RECONNAISSANCE & EXPORT CONSOLE")
        rhdr.setObjectName("SectionHeader")
        r_lay.addWidget(rhdr)
        self.research_console = QPlainTextEdit()
        self.research_console.setObjectName("MonoConsole")
        self.research_console.setReadOnly(True)
        r_lay.addWidget(self.research_console, 1)
        rlay.addWidget(rcard, 1)

        split.addWidget(right)
        split.setSizes([640, 480])
        self.root_layout.addWidget(split, 1)

    def _active_ws(self) -> str:
        return str(self.ws_combo.currentData() or self.ws_combo.currentText() or "").strip()

    def _create_workspace(self) -> None:
        name = self.new_ws_input.text().strip()
        if not name:
            return
        self.call_api(
            lambda: self.client.create_osint_workspace(name),
            lambda _: (self.new_ws_input.clear(), self.refresh()),
            clear_on_ok=True,
        )

    def _add_entity(self) -> None:
        ws = self._active_ws()
        val = self.ent_val.text().strip()
        if not ws or not val:
            return
        ent = {"id": val, "type": self.ent_type.currentText(), "label": val}
        self.call_api(
            lambda: self.client.add_osint_entity(ws, ent),
            lambda _: (self.ent_val.clear(), self._load_current_graph()),
            clear_on_ok=True,
        )

    def _add_relation(self) -> None:
        ws = self._active_ws()
        s = self.rel_src.text().strip()
        t = self.rel_dst.text().strip()
        rel = self.rel_lbl.text().strip() or "related_to"
        if not ws or not s or not t:
            return
        self.call_api(
            lambda: self.client.add_osint_relation(ws, {"source": s, "target": t, "relation": rel}),
            lambda _: (self.rel_src.clear(), self.rel_dst.clear(), self._load_current_graph()),
            clear_on_ok=True,
        )

    def _run_research(self) -> None:
        ws = self._active_ws()
        q = self.query_input.text().strip()
        if not ws or not q:
            self.banner.show_message("Select a workspace and enter a passive research query.", level="warn")
            return
        self.call_api(
            lambda: self.client.run_osint_research(ws, q),
            lambda res: (self.research_console.setPlainText(json.dumps(res, indent=2)), self._load_current_graph()),
            clear_on_ok=True,
        )

    def _export_workspace(self) -> None:
        ws = self._active_ws()
        if not ws:
            return
        self.call_api(
            lambda: self.client.export_osint_workspace(ws),
            lambda res: self.research_console.setPlainText(json.dumps(res, indent=2)),
        )

    def refresh(self) -> None:
        self.call_api(self.client.list_osint_workspaces, self._on_workspaces_loaded, clear_on_ok=True)

    def _on_workspaces_loaded(self, workspaces: list[dict[str, Any]]) -> None:
        prev = self._active_ws()
        self.ws_combo.blockSignals(True)
        self.ws_combo.clear()
        sel = 0
        for i, w in enumerate(workspaces):
            wid = str(w.get("id") or w.get("name") or w)
            name = str(w.get("name") or wid)
            self.ws_combo.addItem(name, wid)
            if wid == prev:
                sel = i
        if workspaces:
            self.ws_combo.setCurrentIndex(sel)
        self.ws_combo.blockSignals(False)
        if workspaces:
            self._load_current_graph()
        else:
            self.graph_view.set_graph([], [])
            self.entities_table.setRowCount(0)

    def _load_current_graph(self) -> None:
        ws = self._active_ws()
        if not ws:
            return
        self.call_api(lambda: self.client.get_osint_graph(ws), self._apply_graph)

    def _apply_graph(self, graph: dict[str, Any]) -> None:
        nodes = graph.get("nodes") or graph.get("entities") or []
        edges = graph.get("edges") or graph.get("relations") or []
        self.graph_view.set_graph(nodes, edges)
        self.entities_table.setRowCount(len(nodes))
        for r, n in enumerate(nodes):
            set_cell(self.entities_table, r, 0, n.get("id", ""), mono=True)
            set_cell(self.entities_table, r, 1, n.get("type", "entity"), mono=True)
            set_cell(self.entities_table, r, 2, n.get("label") or n.get("value") or n.get("id", ""))
