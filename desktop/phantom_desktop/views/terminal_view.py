"""PHANTOM Terminal view: structured policy-checked tool runner, AI command Explain & output
Interpret, audit trail, and detached launcher for the operator's native `xfce4-terminal`.
"""
from __future__ import annotations

import json
import shutil
import subprocess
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
)

from ..client import AsyncRunner, PhantomApiClient
from ..theme import configure_table
from .base import BaseWorkstationView, set_cell


class TerminalView(BaseWorkstationView):
    view_id = "terminal"
    view_title = "Terminal"
    icon_name = "phantom-terminal"

    def __init__(self, client: PhantomApiClient, runner: AsyncRunner, parent: Any = None):
        super().__init__(client, runner, parent)
        self.setup_header(
            "PHANTOM Structured Terminal",
            "Execute catalog-validated tools (`POST /v1/terminal/run`), explain CLI commands, interpret outputs, or open native xfce4-terminal.",
        )

        # Structured Execution Card
        run_card = QFrame()
        run_card.setObjectName("Card")
        rc_lay = QVBoxLayout(run_card)
        rc_lay.setContentsMargins(10, 8, 10, 8)
        rc_lay.setSpacing(6)

        row1 = QHBoxLayout()
        lbl = QLabel("STRUCTURED TOOL EXECUTION (NO SHELL)")
        lbl.setObjectName("SectionHeader")
        row1.addWidget(lbl)
        row1.addStretch(1)
        self.native_term_btn = QPushButton("Open xfce4-terminal")
        self.native_term_btn.setProperty("variant", "cyan")
        self.native_term_btn.clicked.connect(self.launch_native_terminal)
        row1.addWidget(self.native_term_btn)
        rc_lay.addLayout(row1)

        row2 = QHBoxLayout()
        row2.setSpacing(6)
        self.tool_input = QLineEdit("nmap")
        self.tool_input.setPlaceholderText("Tool name (e.g. nmap, dig, whois)")
        self.tool_input.setFixedWidth(180)
        row2.addWidget(QLabel("Tool:"))
        row2.addWidget(self.tool_input)

        self.args_input = QLineEdit('{"target": "127.0.0.1", "ports": "22,80"}')
        self.args_input.setPlaceholderText('Structured JSON args, e.g. {"target": "10.20.0.10"}')
        row2.addWidget(QLabel("JSON Args:"))
        row2.addWidget(self.args_input, 1)

        self.run_btn = QPushButton("Run via Policy")
        self.run_btn.setProperty("variant", "primary")
        self.run_btn.clicked.connect(self.run_structured_tool)
        row2.addWidget(self.run_btn)
        rc_lay.addLayout(row2)

        # Command Explain / Output Interpret bar
        row3 = QHBoxLayout()
        row3.setSpacing(6)
        self.explain_input = QLineEdit("nmap -sV -p 22,80 10.20.0.10")
        self.explain_input.setPlaceholderText("Command string to explain (dry-run, never executed)...")
        row3.addWidget(QLabel("Command:"))
        row3.addWidget(self.explain_input, 1)

        self.explain_btn = QPushButton("AI Explain Command")
        self.explain_btn.clicked.connect(self.explain_command)
        row3.addWidget(self.explain_btn)

        self.interpret_btn = QPushButton("AI Interpret Output")
        self.interpret_btn.clicked.connect(self.interpret_output)
        row3.addWidget(self.interpret_btn)
        rc_lay.addLayout(row3)

        self.root_layout.addWidget(run_card)

        # Split Output Console + AI Assistant & Execution History
        vsplit = QSplitter(Qt.Orientation.Vertical)

        consoles = QSplitter(Qt.Orientation.Horizontal)
        out_card = QFrame()
        out_card.setObjectName("Card")
        oc_lay = QVBoxLayout(out_card)
        oc_lay.setContentsMargins(8, 8, 8, 8)
        oc_hdr = QLabel("EXECUTION STDOUT / STDERR")
        oc_hdr.setObjectName("SectionHeader")
        oc_lay.addWidget(oc_hdr)
        self.output_console = QPlainTextEdit()
        self.output_console.setObjectName("MonoConsole")
        oc_lay.addWidget(self.output_console, 1)
        consoles.addWidget(out_card)

        ai_card = QFrame()
        ai_card.setObjectName("Card")
        ac_lay = QVBoxLayout(ai_card)
        ac_lay.setContentsMargins(8, 8, 8, 8)
        ac_hdr = QLabel("COMMAND EXPLANATION & OUTPUT INTERPRETATION")
        ac_hdr.setObjectName("SectionHeader")
        ac_lay.addWidget(ac_hdr)
        self.assist_console = QPlainTextEdit()
        self.assist_console.setObjectName("MonoConsole")
        self.assist_console.setReadOnly(True)
        ac_lay.addWidget(self.assist_console, 1)
        consoles.addWidget(ai_card)

        vsplit.addWidget(consoles)

        hist_card = QFrame()
        hist_card.setObjectName("Card")
        hc_lay = QVBoxLayout(hist_card)
        hc_lay.setContentsMargins(8, 8, 8, 8)
        hc_hdr = QLabel("TERMINAL EXECUTION HISTORY & AUDIT TRAIL")
        hc_hdr.setObjectName("SectionHeader")
        hc_lay.addWidget(hc_hdr)
        self.history_table = QTableWidget(0, 5)
        configure_table(self.history_table, ["Timestamp / ID", "Actor / Tool", "Status / Action", "Exit", "Argv / Detail"])
        hc_lay.addWidget(self.history_table, 1)
        vsplit.addWidget(hist_card)

        self.root_layout.addWidget(vsplit, 1)

    def run_structured_tool(self) -> None:
        tool = self.tool_input.text().strip()
        raw_args = self.args_input.text().strip() or "{}"
        if not tool:
            self.banner.show_message("Tool name is required.", level="warn")
            return
        try:
            parsed = json.loads(raw_args)
            if not isinstance(parsed, dict):
                raise ValueError("JSON args must be an object")
        except Exception as exc:
            self.banner.show_message(f"Invalid JSON arguments: {exc}", level="error")
            return

        self.call_api(
            lambda: self.client.terminal_run(tool, parsed),
            self._on_run_complete,
            clear_on_ok=True,
        )

    def _on_run_complete(self, res: dict[str, Any]) -> None:
        status = res.get("status", "ok")
        code = res.get("exit_code", 0)
        stdout = res.get("stdout", "")
        stderr = res.get("stderr", "")
        combined = f"# status={status} exit_code={code} execution_id={res.get('execution_id', '-')}\n{stdout}"
        if stderr:
            combined += f"\n--- stderr ---\n{stderr}"
        self.output_console.setPlainText(combined.strip())
        self.refresh()

    def explain_command(self) -> None:
        cmd = self.explain_input.text().strip()
        if not cmd:
            return
        self.call_api(
            lambda: self.client.terminal_explain(cmd),
            lambda res: self.assist_console.setPlainText(
                str(res.get("explanation") or res.get("summary") or json.dumps(res, indent=2))
            ),
            clear_on_ok=True,
        )

    def interpret_output(self) -> None:
        cmd = self.explain_input.text().strip() or self.tool_input.text().strip()
        out = self.output_console.toPlainText().strip()
        self.call_api(
            lambda: self.client.terminal_interpret(cmd, out),
            lambda res: self.assist_console.setPlainText(
                str(res.get("interpretation") or res.get("summary") or json.dumps(res, indent=2))
            ),
            clear_on_ok=True,
        )

    def launch_native_terminal(self) -> None:
        for candidate in ("xfce4-terminal", "x-terminal-emulator", "qterminal"):
            exe = shutil.which(candidate)
            if exe:
                subprocess.Popen([exe], start_new_session=True)
                self.banner.show_message(f"Launched detached {candidate}.", level="ok")
                return
        self.banner.show_message("xfce4-terminal is not installed on this host PATH.", level="info")

    def refresh(self) -> None:
        self.call_api(self._fetch_history, self._apply_history, clear_on_ok=True)

    def _fetch_history(self) -> dict[str, Any]:
        out: dict[str, Any] = {"history": [], "audit": []}
        try:
            out["history"] = self.client.terminal_history()
        except Exception:
            pass
        try:
            out["audit"] = self.client.audit(n=30)
        except Exception:
            pass
        return out

    def _apply_history(self, data: dict[str, Any]) -> None:
        rows: list[tuple[str, str, str, str, str]] = []
        for h in data.get("history") or []:
            rows.append(
                (
                    str(h.get("ts") or h.get("execution_id") or ""),
                    str(h.get("tool") or ""),
                    str(h.get("status") or "ok"),
                    str(h.get("exit_code", "")),
                    json.dumps(h.get("argv") or h.get("args") or {}),
                )
            )
        for a in data.get("audit") or []:
            rows.append(
                (
                    str(a.get("ts") or a.get("seq") or ""),
                    str(a.get("actor") or ""),
                    str(a.get("action") or ""),
                    "-",
                    json.dumps(a.get("detail") or a.get("target") or ""),
                )
            )
        self.history_table.setRowCount(len(rows))
        for r, (ts, actor, st, code, det) in enumerate(rows):
            set_cell(self.history_table, r, 0, ts, mono=True)
            set_cell(self.history_table, r, 1, actor, mono=True)
            set_cell(self.history_table, r, 2, st, mono=True)
            set_cell(self.history_table, r, 3, code, mono=True)
            set_cell(self.history_table, r, 4, det, mono=True)
