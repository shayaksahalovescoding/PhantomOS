"""Reverse Engineering Studio view: ELF/PE binary inspection, section entropy & strings tabs,
disassembly viewer (`/v1/re/disassemble`), Launch Ghidra, and AI Explain Code.
"""
from __future__ import annotations

import json
from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTabWidget,
    QVBoxLayout,
)

from ..client import AsyncRunner, PhantomApiClient
from ..theme import ACCENT_CRIMSON, STATUS_AMBER, STATUS_GREEN, configure_table
from .base import BaseWorkstationView, set_cell


class ReverseView(BaseWorkstationView):
    view_id = "reverse"
    view_title = "Reverse Studio"
    icon_name = "phantom-reverse"

    def __init__(self, client: PhantomApiClient, runner: AsyncRunner, parent: Any = None):
        super().__init__(client, runner, parent)
        self.setup_header(
            "Reverse Engineering Studio",
            "Static ELF/PE header & section entropy analysis, symbol disassembly via sandboxed radare2/objdump, Ghidra bridge, and AI code analysis.",
        )

        # Target Binary Bar
        tbar = QFrame()
        tbar.setObjectName("Card")
        tlay = QHBoxLayout(tbar)
        tlay.setContentsMargins(10, 6, 10, 6)
        tlay.setSpacing(6)

        tlay.addWidget(QLabel("Binary:"))
        self.binary_input = QLineEdit("/usr/bin/id")
        self.binary_input.setPlaceholderText("Path to ELF/PE binary or evidence_id (ev_...)...")
        tlay.addWidget(self.binary_input, 2)

        browse_btn = QPushButton("Browse...")
        browse_btn.clicked.connect(self._browse_binary)
        tlay.addWidget(browse_btn)

        inspect_btn = QPushButton("Inspect Binary")
        inspect_btn.setProperty("variant", "primary")
        inspect_btn.clicked.connect(self.inspect_binary)
        tlay.addWidget(inspect_btn)

        ghidra_btn = QPushButton("Launch Ghidra")
        ghidra_btn.setProperty("variant", "cyan")
        ghidra_btn.clicked.connect(self.launch_ghidra)
        tlay.addWidget(ghidra_btn)
        self.root_layout.addWidget(tbar)

        split = QSplitter(Qt.Orientation.Horizontal)

        # Left: Tabbed Binary Inspection (Headers, Sections & Entropy, Imports, Strings)
        self.tabs = QTabWidget()

        self.headers_console = QPlainTextEdit()
        self.headers_console.setObjectName("MonoConsole")
        self.headers_console.setReadOnly(True)
        self.tabs.addTab(self.headers_console, "Headers & Hashes")

        self.sections_table = QTableWidget(0, 5)
        configure_table(self.sections_table, ["Section", "VirtAddr", "Size (B)", "Entropy", "Permissions / Packing"])
        self.tabs.addTab(self.sections_table, "Sections & Entropy")

        self.imports_table = QTableWidget(0, 3)
        configure_table(self.imports_table, ["Library / Type", "Symbol", "Address"])
        self.tabs.addTab(self.imports_table, "Imports & Symbols")

        self.strings_console = QPlainTextEdit()
        self.strings_console.setObjectName("MonoConsole")
        self.strings_console.setReadOnly(True)
        self.tabs.addTab(self.strings_console, "Strings Summary")

        split.addWidget(self.tabs)

        # Right: Disassembly + AI Code Explanation
        right = QFrame()
        right.setObjectName("Card")
        r_lay = QVBoxLayout(right)
        r_lay.setContentsMargins(10, 8, 10, 8)
        r_lay.setSpacing(6)

        dbar = QHBoxLayout()
        dhdr = QLabel("DISASSEMBLY")
        dhdr.setObjectName("SectionHeader")
        dbar.addWidget(dhdr)
        self.sym_input = QLineEdit("main")
        self.sym_input.setPlaceholderText("Symbol or 0xAddress (e.g. main, 0x401000)")
        dbar.addWidget(self.sym_input, 1)
        dis_btn = QPushButton("Disassemble")
        dis_btn.clicked.connect(self.disassemble_target)
        dbar.addWidget(dis_btn)
        explain_btn = QPushButton("AI Explain Code")
        explain_btn.setProperty("variant", "cyan")
        explain_btn.clicked.connect(self.explain_code)
        dbar.addWidget(explain_btn)
        r_lay.addLayout(dbar)

        self.disasm_console = QPlainTextEdit()
        self.disasm_console.setObjectName("MonoConsole")
        self.disasm_console.setPlaceholderText("Disassembled instructions or decompiled snippet...")
        r_lay.addWidget(self.disasm_console, 2)

        ehdr = QLabel("AI REVERSE ENGINEERING ANALYSIS")
        ehdr.setObjectName("SectionHeader")
        r_lay.addWidget(ehdr)
        self.explain_console = QPlainTextEdit()
        self.explain_console.setObjectName("MonoConsole")
        self.explain_console.setReadOnly(True)
        r_lay.addWidget(self.explain_console, 1)

        split.addWidget(right)
        split.setSizes([560, 560])
        self.root_layout.addWidget(split, 1)

    def _browse_binary(self) -> None:
        fname, _ = QFileDialog.getOpenFileName(self, "Select ELF/PE Binary")
        if fname:
            self.binary_input.setText(fname)

    def inspect_binary(self) -> None:
        target = self.binary_input.text().strip()
        if not target:
            self.banner.show_message("Enter a binary path or evidence_id.", level="warn")
            return
        is_ev = target.startswith("ev_")
        self.call_api(lambda: self.client.re_inspect(target, is_evidence_id=is_ev), self._apply_inspection, clear_on_ok=True)

    def _apply_inspection(self, data: dict[str, Any]) -> None:
        summary = {k: v for k, v in data.items() if k not in ("sections", "imports", "strings")}
        self.headers_console.setPlainText(json.dumps(summary, indent=2))

        sections = data.get("sections") or []
        self.sections_table.setRowCount(len(sections))
        for r, sec in enumerate(sections):
            ent = float(sec.get("entropy", 0.0) or 0.0)
            ent_col = ACCENT_CRIMSON if ent >= 7.2 else (STATUS_AMBER if ent >= 6.4 else STATUS_GREEN)
            note = f"{sec.get('perms', sec.get('flags', '-'))} {'[HIGH ENTROPY / PACKED?]' if ent >= 7.2 else ''}".strip()
            set_cell(self.sections_table, r, 0, sec.get("name", ""), mono=True)
            set_cell(self.sections_table, r, 1, sec.get("vaddr", sec.get("addr", "0x0")), mono=True)
            set_cell(self.sections_table, r, 2, sec.get("size", 0), mono=True)
            set_cell(self.sections_table, r, 3, f"{ent:.2f}", color=ent_col, mono=True)
            set_cell(self.sections_table, r, 4, note, color=ent_col if ent >= 7.2 else None, mono=True)

        imports = data.get("imports") or []
        self.imports_table.setRowCount(len(imports))
        for r, imp in enumerate(imports):
            if isinstance(imp, dict):
                set_cell(self.imports_table, r, 0, imp.get("lib", imp.get("type", "FUNC")), mono=True)
                set_cell(self.imports_table, r, 1, imp.get("name", ""), mono=True)
                set_cell(self.imports_table, r, 2, imp.get("plt", imp.get("addr", "-")), mono=True)
            else:
                set_cell(self.imports_table, r, 0, "IMPORT", mono=True)
                set_cell(self.imports_table, r, 1, str(imp), mono=True)
                set_cell(self.imports_table, r, 2, "-", mono=True)

        strings = data.get("strings") or []
        if isinstance(strings, list):
            self.strings_console.setPlainText("\n".join(str(s) for s in strings))
        else:
            self.strings_console.setPlainText(json.dumps(strings, indent=2))

    def disassemble_target(self) -> None:
        path = self.binary_input.text().strip()
        sym = self.sym_input.text().strip() or "main"
        if not path:
            return
        self.call_api(
            lambda: self.client.re_disassemble(path, sym),
            lambda res: self.disasm_console.setPlainText(
                str(res.get("disassembly") or res.get("asm") or res.get("stdout") or json.dumps(res, indent=2))
            ),
            clear_on_ok=True,
        )

    def launch_ghidra(self) -> None:
        path = self.binary_input.text().strip()
        if not path:
            return
        self.call_api(
            lambda: self.client.re_ghidra(path),
            lambda res: self.explain_console.setPlainText(f"Ghidra workspace status:\n{json.dumps(res, indent=2)}"),
        )

    def explain_code(self) -> None:
        cursor = self.disasm_console.textCursor()
        code = cursor.selectedText().replace("\u2029", "\n").strip() or self.disasm_console.toPlainText().strip()
        if not code:
            self.banner.show_message("Disassemble or paste instructions to explain.", level="info")
            return
        self.call_api(
            lambda: self.client.re_explain(code),
            lambda res: self.explain_console.setPlainText(
                str(res.get("explanation") or res.get("summary") or json.dumps(res, indent=2))
            ),
            clear_on_ok=True,
        )

    def refresh(self) -> None:
        if self.binary_input.text().strip():
            self.inspect_binary()
