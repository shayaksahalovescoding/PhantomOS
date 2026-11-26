"""Forensics Center view: evidence browser & read-only import, multi-hash calculator,
file metadata inspector, visual timeline chart + table, and forensic bundle export.
"""
from __future__ import annotations

import json
from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox,
    QFileDialog,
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
from ..theme import ACCENT_CYAN, SparklineWidget, configure_table
from .base import BaseWorkstationView, set_cell


class ForensicsView(BaseWorkstationView):
    view_id = "forensics"
    view_title = "Forensics"
    icon_name = "phantom-forensics"

    def __init__(self, client: PhantomApiClient, runner: AsyncRunner, parent: Any = None):
        super().__init__(client, runner, parent)
        self.setup_header(
            "Digital Forensics Center",
            "Read-only evidence intake, cryptographic multi-hash verification, file metadata inspection, and artifact timelines.",
        )

        # Evidence Import + Target Selector bar
        ibar = QFrame()
        ibar.setObjectName("Card")
        ilay = QHBoxLayout(ibar)
        ilay.setContentsMargins(10, 6, 10, 6)
        ilay.setSpacing(6)

        self.target_input = QLineEdit()
        self.target_input.setPlaceholderText("Artifact file path or evidence_id (e.g. ev_01)...")
        ilay.addWidget(QLabel("Target:"))
        ilay.addWidget(self.target_input, 2)

        browse_btn = QPushButton("Browse...")
        browse_btn.clicked.connect(self._browse_file)
        ilay.addWidget(browse_btn)

        self.note_input = QLineEdit()
        self.note_input.setPlaceholderText("Chain-of-custody note...")
        ilay.addWidget(self.note_input, 1)

        import_btn = QPushButton("Import Evidence")
        import_btn.setProperty("variant", "primary")
        import_btn.clicked.connect(self._import_evidence)
        ilay.addWidget(import_btn)

        export_btn = QPushButton("Export Bundle")
        export_btn.setProperty("variant", "cyan")
        export_btn.clicked.connect(self._export_bundle)
        ilay.addWidget(export_btn)
        self.root_layout.addWidget(ibar)

        split = QSplitter(Qt.Orientation.Horizontal)

        # Left: Evidence Store & Browser Table
        left = QFrame()
        left.setObjectName("Card")
        l_lay = QVBoxLayout(left)
        l_lay.setContentsMargins(8, 8, 8, 8)
        l_top = QHBoxLayout()
        l_hdr = QLabel("EVIDENCE VAULT & TREE BROWSER")
        l_hdr.setObjectName("SectionHeader")
        l_top.addWidget(l_hdr)
        l_top.addStretch(1)
        verify_ev_btn = QPushButton("Re-Hash & Verify Selected")
        verify_ev_btn.clicked.connect(self._verify_selected_evidence)
        l_top.addWidget(verify_ev_btn)
        l_lay.addLayout(l_top)

        self.evidence_table = QTableWidget(0, 5)
        configure_table(self.evidence_table, ["Evidence ID", "Kind", "Size (B)", "SHA-256", "Path / Source"])
        self.evidence_table.itemSelectionChanged.connect(self._on_evidence_selected)
        l_lay.addWidget(self.evidence_table, 1)
        split.addWidget(left)

        # Right: Multi-hash calculator + Metadata + Visual Timeline
        right = QWidget()
        r_lay = QVBoxLayout(right)
        r_lay.setContentsMargins(0, 0, 0, 0)
        r_lay.setSpacing(8)

        hash_card = QFrame()
        hash_card.setObjectName("Card")
        hc_lay = QVBoxLayout(hash_card)
        hc_lay.setContentsMargins(10, 8, 10, 8)
        h_bar = QHBoxLayout()
        h_hdr = QLabel("MULTI-HASH & METADATA INSPECTOR")
        h_hdr.setObjectName("SectionHeader")
        h_bar.addWidget(h_hdr)
        self.chk_sha256 = QCheckBox("SHA-256")
        self.chk_sha256.setChecked(True)
        self.chk_sha1 = QCheckBox("SHA-1")
        self.chk_sha1.setChecked(True)
        self.chk_md5 = QCheckBox("MD5")
        self.chk_md5.setChecked(True)
        for chk in (self.chk_sha256, self.chk_sha1, self.chk_md5):
            h_bar.addWidget(chk)
        h_bar.addStretch(1)
        hash_btn = QPushButton("Compute Hashes")
        hash_btn.clicked.connect(self._compute_hashes)
        meta_btn = QPushButton("Inspect Metadata")
        meta_btn.clicked.connect(self._inspect_metadata)
        h_bar.addWidget(hash_btn)
        h_bar.addWidget(meta_btn)
        hc_lay.addLayout(h_bar)

        self.inspector_console = QPlainTextEdit()
        self.inspector_console.setObjectName("MonoConsole")
        self.inspector_console.setReadOnly(True)
        hc_lay.addWidget(self.inspector_console, 1)
        r_lay.addWidget(hash_card, 1)

        tl_card = QFrame()
        tl_card.setObjectName("Card")
        tl_lay = QVBoxLayout(tl_card)
        tl_lay.setContentsMargins(10, 8, 10, 8)
        tl_bar = QHBoxLayout()
        tl_hdr = QLabel("ARTIFACT EVENT TIMELINE")
        tl_hdr.setObjectName("SectionHeader")
        tl_bar.addWidget(tl_hdr)
        tl_bar.addStretch(1)
        tl_btn = QPushButton("Build Timeline")
        tl_btn.setProperty("variant", "cyan")
        tl_btn.clicked.connect(self._build_timeline)
        tl_bar.addWidget(tl_btn)
        tl_lay.addLayout(tl_bar)

        self.timeline_spark = SparklineWidget(color=ACCENT_CYAN, min_val=0, max_val=10)
        tl_lay.addWidget(self.timeline_spark)

        self.timeline_table = QTableWidget(0, 4)
        configure_table(self.timeline_table, ["Timestamp (UTC)", "Event Type", "Artifact / Inode", "Detail"])
        tl_lay.addWidget(self.timeline_table, 1)
        r_lay.addWidget(tl_card, 1)

        split.addWidget(right)
        split.setSizes([500, 620])
        self.root_layout.addWidget(split, 1)

    def _browse_file(self) -> None:
        fname, _ = QFileDialog.getOpenFileName(self, "Select Evidence File")
        if fname:
            self.target_input.setText(fname)

    def _resolve_target(self) -> tuple[str, bool]:
        t = self.target_input.text().strip()
        return t, t.startswith("ev_")

    def _import_evidence(self) -> None:
        path = self.target_input.text().strip()
        if not path:
            self.banner.show_message("Provide a local file path to import.", level="warn")
            return
        note = self.note_input.text().strip()
        self.call_api(
            lambda: self.client.import_evidence(path, note=note),
            lambda res: (
                self.inspector_console.setPlainText(f"Imported read-only evidence:\n{json.dumps(res, indent=2)}"),
                self.refresh(),
            ),
            clear_on_ok=True,
        )

    def _on_evidence_selected(self) -> None:
        row = self.evidence_table.currentRow()
        if row < 0:
            return
        item = self.evidence_table.item(row, 0)
        if item:
            self.target_input.setText(item.text().strip())

    def _verify_selected_evidence(self) -> None:
        row = self.evidence_table.currentRow()
        if row < 0:
            return
        item = self.evidence_table.item(row, 0)
        if not item:
            return
        ev_id = item.text().strip()
        self.call_api(
            lambda: self.client.verify_evidence(ev_id),
            lambda res: self.inspector_console.setPlainText(f"Verification result for {ev_id}:\n{json.dumps(res, indent=2)}"),
        )

    def _compute_hashes(self) -> None:
        target, is_ev = self._resolve_target()
        if not target:
            self.banner.show_message("Select an evidence item or enter a file path.", level="warn")
            return
        algos = [a for a, chk in (("sha256", self.chk_sha256), ("sha1", self.chk_sha1), ("md5", self.chk_md5)) if chk.isChecked()]
        self.call_api(
            lambda: self.client.forensics_hash(target, algos or ["sha256"], is_evidence_id=is_ev),
            lambda res: self.inspector_console.setPlainText(json.dumps(res, indent=2)),
            clear_on_ok=True,
        )

    def _inspect_metadata(self) -> None:
        target, is_ev = self._resolve_target()
        if not target:
            self.banner.show_message("Select an evidence item or enter a file path.", level="warn")
            return
        self.call_api(
            lambda: self.client.forensics_metadata(target, is_evidence_id=is_ev),
            lambda res: self.inspector_console.setPlainText(json.dumps(res, indent=2)),
            clear_on_ok=True,
        )

    def _build_timeline(self) -> None:
        target, is_ev = self._resolve_target()
        if not target:
            self.banner.show_message("Select an evidence item or enter a directory/file path.", level="warn")
            return
        self.call_api(
            lambda: self.client.forensics_timeline(target, is_evidence_id=is_ev),
            self._apply_timeline,
            clear_on_ok=True,
        )

    def _apply_timeline(self, events: list[dict[str, Any]]) -> None:
        self.timeline_table.setRowCount(len(events))
        buckets: list[float] = []
        for r, ev in enumerate(events):
            set_cell(self.timeline_table, r, 0, ev.get("ts") or ev.get("timestamp") or "", mono=True)
            set_cell(self.timeline_table, r, 1, ev.get("type") or ev.get("kind") or "mtime", mono=True)
            set_cell(self.timeline_table, r, 2, ev.get("path") or ev.get("artifact") or "", mono=True)
            set_cell(self.timeline_table, r, 3, ev.get("detail") or ev.get("size", ""))
            buckets.append(float((r % 7) + 1))
        self.timeline_spark.set_series(buckets or [0.0])

    def _export_bundle(self) -> None:
        target, _ = self._resolve_target()
        self.call_api(
            lambda: self.client.forensics_export({"target": target} if target else {}),
            lambda res: self.inspector_console.setPlainText(f"Forensic bundle exported:\n{json.dumps(res, indent=2)}"),
        )

    def refresh(self) -> None:
        self.call_api(self._fetch_forensics, self._apply_forensics, clear_on_ok=True)

    def _fetch_forensics(self) -> dict[str, Any]:
        out: dict[str, Any] = {"evidence": [], "browse": []}
        try:
            out["evidence"] = self.client.list_evidence()
        except Exception:
            pass
        try:
            out["browse"] = self.client.forensics_browse()
        except Exception:
            pass
        return out

    def _apply_forensics(self, data: dict[str, Any]) -> None:
        items = list(data.get("evidence") or [])
        for b in data.get("browse") or []:
            if isinstance(b, dict) and "id" not in b:
                items.append(
                    {
                        "id": b.get("name", "file"),
                        "kind": b.get("type", "browse"),
                        "size": b.get("size", 0),
                        "sha256": b.get("sha256", "-"),
                        "path": b.get("path", ""),
                    }
                )
        self.evidence_table.setRowCount(len(items))
        for r, ev in enumerate(items):
            set_cell(self.evidence_table, r, 0, ev.get("id", ""), mono=True)
            set_cell(self.evidence_table, r, 1, ev.get("kind", ""), mono=True)
            set_cell(self.evidence_table, r, 2, ev.get("size", 0), mono=True)
            set_cell(self.evidence_table, r, 3, str(ev.get("sha256", ""))[:24], mono=True)
            set_cell(self.evidence_table, r, 4, ev.get("path") or ev.get("source") or "", mono=True)
