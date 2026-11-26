"""Network Intelligence view: lab asset inventory, interactive topology QGraphicsView, PCAP analyzer, recon history."""
from __future__ import annotations

import json
from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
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


class NetworkView(BaseWorkstationView):
    view_id = "network"
    view_title = "Network Intel"
    icon_name = "phantom-network"

    def __init__(self, client: PhantomApiClient, runner: AsyncRunner, parent: Any = None):
        super().__init__(client, runner, parent)
        self.setup_header(
            "Network Intelligence & Topology",
            "Discovered lab assets, interactive network graph (`/v1/network/graph`), tshark PCAP analysis, and scan history.",
        )

        # PCAP Analysis action bar
        pcap_bar = QFrame()
        pcap_bar.setObjectName("Card")
        p_lay = QHBoxLayout(pcap_bar)
        p_lay.setContentsMargins(10, 6, 10, 6)
        p_lay.setSpacing(8)
        p_hdr = QLabel("PCAP PACKET INSPECTION")
        p_hdr.setObjectName("SectionHeader")
        p_lay.addWidget(p_hdr)
        self.pcap_id_input = QLineEdit()
        self.pcap_id_input.setPlaceholderText("Evidence ID (e.g. ev_pcap01)...")
        p_lay.addWidget(self.pcap_id_input, 1)
        self.pcap_btn = QPushButton("Analyze PCAP (tshark)")
        self.pcap_btn.setProperty("variant", "primary")
        self.pcap_btn.clicked.connect(self._analyze_pcap)
        p_lay.addWidget(self.pcap_btn)
        self.root_layout.addWidget(pcap_bar)

        vsplit = QSplitter(Qt.Orientation.Vertical)

        # Top: Interactive Topology Graph + Selected Node / PCAP Console
        top_split = QSplitter(Qt.Orientation.Horizontal)

        graph_card = QFrame()
        graph_card.setObjectName("Card")
        g_lay = QVBoxLayout(graph_card)
        g_lay.setContentsMargins(8, 8, 8, 8)
        g_hdr = QLabel("INTERACTIVE LAB TOPOLOGY GRAPH (DRAG NODES / WHEEL ZOOM)")
        g_hdr.setObjectName("SectionHeader")
        g_lay.addWidget(g_hdr)
        self.graph_view = InteractiveGraphView("No network topology nodes discovered yet")
        self.graph_view.node_selected.connect(self._on_node_clicked)
        g_lay.addWidget(self.graph_view, 1)
        top_split.addWidget(graph_card)

        detail_card = QFrame()
        detail_card.setObjectName("Card")
        d_lay = QVBoxLayout(detail_card)
        d_lay.setContentsMargins(8, 8, 8, 8)
        d_hdr = QLabel("NODE INSPECTOR & PCAP ANALYSIS SUMMARY")
        d_hdr.setObjectName("SectionHeader")
        d_lay.addWidget(d_hdr)
        self.detail_console = QPlainTextEdit()
        self.detail_console.setObjectName("MonoConsole")
        self.detail_console.setReadOnly(True)
        d_lay.addWidget(self.detail_console, 1)
        top_split.addWidget(detail_card)
        top_split.setSizes([680, 440])
        vsplit.addWidget(top_split)

        # Bottom: Asset Inventory table + Recon History table
        bot_widget = QWidget()
        b_lay = QHBoxLayout(bot_widget)
        b_lay.setContentsMargins(0, 0, 0, 0)
        b_lay.setSpacing(8)

        assets_card = QFrame()
        assets_card.setObjectName("Card")
        a_lay = QVBoxLayout(assets_card)
        a_lay.setContentsMargins(8, 8, 8, 8)
        a_hdr = QLabel("LAB ASSET INVENTORY")
        a_hdr.setObjectName("SectionHeader")
        a_lay.addWidget(a_hdr)
        self.assets_table = QTableWidget(0, 5)
        configure_table(self.assets_table, ["IP / Host", "Hostname", "Services / Ports", "OS / Fingerprint", "Last Seen"])
        a_lay.addWidget(self.assets_table, 1)
        b_lay.addWidget(assets_card, 3)

        hist_card = QFrame()
        hist_card.setObjectName("Card")
        h_lay = QVBoxLayout(hist_card)
        h_lay.setContentsMargins(8, 8, 8, 8)
        h_hdr = QLabel("RECONNAISSANCE HISTORY")
        h_hdr.setObjectName("SectionHeader")
        h_lay.addWidget(h_hdr)
        self.history_table = QTableWidget(0, 4)
        configure_table(self.history_table, ["Timestamp", "Tool", "Target", "Hosts / Ports"])
        h_lay.addWidget(self.history_table, 1)
        b_lay.addWidget(hist_card, 2)

        vsplit.addWidget(bot_widget)
        self.root_layout.addWidget(vsplit, 1)

    def _on_node_clicked(self, node: dict[str, Any]) -> None:
        self.detail_console.setPlainText(json.dumps(node, indent=2))

    def _analyze_pcap(self) -> None:
        ev_id = self.pcap_id_input.text().strip()
        if not ev_id:
            self.banner.show_message("Enter a PCAP evidence_id to analyze.", level="warn")
            return
        self.call_api(
            lambda: self.client.analyze_pcap(ev_id),
            lambda res: self.detail_console.setPlainText(json.dumps(res, indent=2)),
            clear_on_ok=True,
        )

    def refresh(self) -> None:
        self.call_api(self._fetch_network, self._apply_network, clear_on_ok=True)

    def _fetch_network(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out["assets"] = self.client.network_assets()
        try:
            out["graph"] = self.client.network_graph()
        except Exception:
            out["graph"] = {"nodes": [], "edges": []}
        try:
            out["history"] = self.client.network_history()
        except Exception:
            out["history"] = []
        return out

    def _apply_network(self, data: dict[str, Any]) -> None:
        assets = data.get("assets") or []
        self.assets_table.setRowCount(len(assets))
        for r, a in enumerate(assets):
            ports = a.get("ports") or a.get("services") or []
            ports_str = ", ".join(str(p) for p in ports) if isinstance(ports, list) else str(ports)
            set_cell(self.assets_table, r, 0, a.get("ip") or a.get("host") or "", mono=True)
            set_cell(self.assets_table, r, 1, a.get("hostname") or "-", mono=True)
            set_cell(self.assets_table, r, 2, ports_str, mono=True)
            set_cell(self.assets_table, r, 3, a.get("os") or "-")
            set_cell(self.assets_table, r, 4, a.get("last_seen") or "-", mono=True)

        graph = data.get("graph") or {}
        nodes = graph.get("nodes") or []
        edges = graph.get("edges") or []
        self.graph_view.set_graph(nodes, edges)

        hist = data.get("history") or []
        self.history_table.setRowCount(len(hist))
        for r, h in enumerate(hist):
            set_cell(self.history_table, r, 0, h.get("ts") or h.get("timestamp") or "", mono=True)
            set_cell(self.history_table, r, 1, h.get("tool") or "nmap", mono=True)
            set_cell(self.history_table, r, 2, h.get("target") or "", mono=True)
            set_cell(self.history_table, r, 3, h.get("summary") or h.get("hosts_found", ""), mono=True)
