"""AI Command Center view: natural-language operator prompt, Push-to-Talk voice integration,
live DAG plan step table, SSE execution output console, evidence chips, and inline approval gates.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QComboBox,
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
from ..theme import ACCENT_CYAN, STATUS_AMBER, STATUS_GREEN, StatusPill, configure_table
from .base import BaseWorkstationView, set_cell


class CommandCenterView(BaseWorkstationView):
    view_id = "command-center"
    view_title = "Command Center"
    icon_name = "phantom-command-center"

    estop_triggered = Signal()
    approvals_changed = Signal()

    def __init__(
        self,
        client: PhantomApiClient,
        runner: AsyncRunner,
        *,
        voice_controller: Any = None,
        parent: QWidget | None = None,
    ):
        super().__init__(client, runner, parent)
        self._voice_controller = voice_controller
        self._current_task_id: str | None = None

        self.setup_header(
            "AI Command Center",
            "Policy-gated natural language & local push-to-talk mission control, live DAG plan tracker, and human approval gate.",
        )

        main_split = QSplitter(Qt.Orientation.Horizontal)

        # LEFT PANE: Conversation history + Prompt & Push-to-Talk input + Evidence chips
        left = QFrame()
        left.setObjectName("Card")
        l_lay = QVBoxLayout(left)
        l_lay.setContentsMargins(10, 8, 10, 8)
        l_lay.setSpacing(6)

        conv_top = QHBoxLayout()
        conv_hdr = QLabel("OPERATOR <-> PHANTOM CONVERSATION")
        conv_hdr.setObjectName("SectionHeader")
        self.voice_pill = StatusPill("VOICE: CHECKING", "muted")
        conv_top.addWidget(conv_hdr)
        conv_top.addStretch(1)
        conv_top.addWidget(self.voice_pill)
        l_lay.addLayout(conv_top)

        self.conversation_log = QPlainTextEdit()
        self.conversation_log.setObjectName("MonoConsole")
        self.conversation_log.setReadOnly(True)
        self.conversation_log.setPlaceholderText("Ready. All typed and spoken commands pass through ScopeSpec + PolicyEngine.")
        l_lay.addWidget(self.conversation_log, 1)

        # Prompt bar + Push-to-Talk
        prompt_row = QHBoxLayout()
        prompt_row.setSpacing(6)
        self.prompt_input = QLineEdit()
        self.prompt_input.setPlaceholderText("Enter assessment objective or question (e.g. 'Scan 10.20.0.10 open TCP ports')...")
        self.prompt_input.returnPressed.connect(self.submit_prompt)
        prompt_row.addWidget(self.prompt_input, 1)

        self.send_btn = QPushButton("Send")
        self.send_btn.setProperty("variant", "primary")
        self.send_btn.clicked.connect(self.submit_prompt)
        prompt_row.addWidget(self.send_btn)

        self.ptt_btn = QPushButton("Push-to-Talk")
        self.ptt_btn.setProperty("variant", "cyan")
        self.ptt_btn.setToolTip("Capture local speech via whisper-cli and submit with source='voice'")
        self.ptt_btn.clicked.connect(self.trigger_push_to_talk)
        prompt_row.addWidget(self.ptt_btn)

        self.ptt_wav_btn = QPushButton("WAV...")
        self.ptt_wav_btn.setToolTip("Transcribe an existing local WAV file via VoiceController")
        self.ptt_wav_btn.clicked.connect(self._pick_wav_for_voice)
        prompt_row.addWidget(self.ptt_wav_btn)
        l_lay.addLayout(prompt_row)

        # Evidence chips bar
        ev_hdr = QLabel("COLLECTED EVIDENCE ARTIFACTS (SHA-256 VERIFIED)")
        ev_hdr.setObjectName("SectionHeader")
        l_lay.addWidget(ev_hdr)
        self.evidence_chips_lbl = QLabel("No evidence linked to current task.")
        self.evidence_chips_lbl.setWordWrap(True)
        self.evidence_chips_lbl.setStyleSheet(
            f"background-color: #0B0D12; border: 1px solid #262932; border-radius: 3px; "
            f"padding: 5px 8px; color: {ACCENT_CYAN}; font-family: Consolas, monospace; font-size: 11px;"
        )
        l_lay.addWidget(self.evidence_chips_lbl)

        main_split.addWidget(left)

        # RIGHT PANE: Task controls + DAG Plan table + Live Exec Output + Inline Approvals
        right = QWidget()
        r_lay = QVBoxLayout(right)
        r_lay.setContentsMargins(0, 0, 0, 0)
        r_lay.setSpacing(8)

        # Active Task Control Card
        task_card = QFrame()
        task_card.setObjectName("Card")
        tc_lay = QVBoxLayout(task_card)
        tc_lay.setContentsMargins(10, 8, 10, 8)
        tc_lay.setSpacing(6)

        ctrl_bar = QHBoxLayout()
        ctrl_lbl = QLabel("DAG EXECUTION PLAN")
        ctrl_lbl.setObjectName("SectionHeader")
        ctrl_bar.addWidget(ctrl_lbl)
        self.task_combo = QComboBox()
        self.task_combo.setMinimumWidth(200)
        self.task_combo.currentIndexChanged.connect(self._on_task_selected)
        ctrl_bar.addWidget(self.task_combo, 1)

        self.task_state_pill = StatusPill("IDLE", "muted")
        ctrl_bar.addWidget(self.task_state_pill)

        self.pause_btn = QPushButton("Pause")
        self.pause_btn.clicked.connect(lambda: self._task_action("pause"))
        self.resume_task_btn = QPushButton("Resume")
        self.resume_task_btn.clicked.connect(lambda: self._task_action("resume"))
        self.cancel_btn = QPushButton("Cancel")
        self.cancel_btn.setProperty("variant", "warning")
        self.cancel_btn.clicked.connect(lambda: self._task_action("cancel"))
        for b in (self.pause_btn, self.resume_task_btn, self.cancel_btn):
            ctrl_bar.addWidget(b)
        tc_lay.addLayout(ctrl_bar)

        self.plan_table = QTableWidget(0, 7)
        configure_table(self.plan_table, ["Step", "Title", "Agent", "Tool", "Target", "State", "Verified"])
        tc_lay.addWidget(self.plan_table, 1)
        r_lay.addWidget(task_card, 3)

        # Live Execution Console
        exec_card = QFrame()
        exec_card.setObjectName("Card")
        ex_lay = QVBoxLayout(exec_card)
        ex_lay.setContentsMargins(10, 8, 10, 8)
        ex_hdr = QLabel("LIVE SANDBOX EXECUTION STREAM (SSE exec.output)")
        ex_hdr.setObjectName("SectionHeader")
        ex_lay.addWidget(ex_hdr)
        self.exec_console = QPlainTextEdit()
        self.exec_console.setObjectName("MonoConsole")
        self.exec_console.setReadOnly(True)
        ex_lay.addWidget(self.exec_console, 1)
        r_lay.addWidget(exec_card, 2)

        # Inline Pending Approvals Card
        app_card = QFrame()
        app_card.setObjectName("Card")
        ap_lay = QVBoxLayout(app_card)
        ap_lay.setContentsMargins(10, 8, 10, 8)
        ap_lay.setSpacing(6)

        ap_top = QHBoxLayout()
        ap_hdr = QLabel("HUMAN APPROVAL QUEUE (POLICY GATE)")
        ap_hdr.setObjectName("SectionHeader")
        ap_top.addWidget(ap_hdr)
        ap_top.addStretch(1)
        self.approval_note_input = QLineEdit()
        self.approval_note_input.setPlaceholderText("Audit rationale / operator note...")
        self.approval_note_input.setFixedWidth(210)
        ap_top.addWidget(self.approval_note_input)

        self.approve_btn = QPushButton("Approve Selected")
        self.approve_btn.setProperty("variant", "success")
        self.approve_btn.clicked.connect(lambda: self._decide_selected_approval(True))
        self.deny_btn = QPushButton("Deny Selected")
        self.deny_btn.setProperty("variant", "primary")
        self.deny_btn.clicked.connect(lambda: self._decide_selected_approval(False))
        ap_top.addWidget(self.approve_btn)
        ap_top.addWidget(self.deny_btn)
        ap_lay.addLayout(ap_top)

        self.approvals_table = QTableWidget(0, 6)
        configure_table(self.approvals_table, ["Approval ID", "Task", "Tool", "Target", "Risk", "Validated Argv / Reasons"])
        ap_lay.addWidget(self.approvals_table, 1)
        r_lay.addWidget(app_card, 2)

        main_split.addWidget(right)
        main_split.setSizes([460, 680])
        self.root_layout.addWidget(main_split, 1)

    def _get_voice_controller(self) -> Any:
        if self._voice_controller is not None:
            return self._voice_controller
        from phantom.voice import VoiceController

        self._voice_controller = VoiceController(
            api_url=self.client.base_url,
            api_token=self.client.token,
            data_dir=self.client.data_dir,
        )
        return self._voice_controller

    def _append_chat(self, tag: str, text: str) -> None:
        ts = datetime.now(timezone.utc).strftime("%H:%M:%S")
        self.conversation_log.appendPlainText(f"[{ts}] [{tag}] {text}")

    def submit_prompt(self) -> None:
        text = self.prompt_input.text().strip()
        if not text:
            return
        self.prompt_input.clear()
        self._append_chat("OPERATOR", text)
        self.call_api(
            lambda: self.client.send_command(text, source="text"),
            self._on_command_response,
            clear_on_ok=True,
        )

    def _on_command_response(self, res: dict[str, Any]) -> None:
        kind = str(res.get("kind", "info"))
        if kind == "task":
            task = res.get("task") if isinstance(res.get("task"), dict) else res
            tid = str(task.get("id") or res.get("task_id") or "")
            self._current_task_id = tid or self._current_task_id
            self._append_chat("PHANTOM", f"Created task {tid}: {task.get('objective', 'running plan')}")
        elif kind == "blocked":
            self._append_chat("POLICY", f"Blocked: {res.get('detail') or res.get('reason') or res}")
        else:
            ans = str(res.get("answer") or res.get("summary") or res.get("detail") or res)
            self._append_chat("PHANTOM", ans)
        self.refresh()

    def trigger_push_to_talk(self, audio_path: Any = None) -> None:
        vc = self._get_voice_controller()
        vc.api_token = self.client.token
        wav = audio_path if isinstance(audio_path, str) and audio_path else None
        from pathlib import Path

        wav_path = Path(wav) if wav else None
        self.call_api(
            lambda: vc.push_to_talk(audio_path=wav_path),
            self._on_voice_result,
        )

    def _pick_wav_for_voice(self) -> None:
        fname, _ = QFileDialog.getOpenFileName(self, "Select Utterance WAV", "", "WAV Audio (*.wav)")
        if fname:
            self.trigger_push_to_talk(fname)

    def _on_voice_result(self, result: Any) -> None:
        self._append_chat("VOICE-STT", f"\"{result.transcript}\"")
        if result.kind == "estop":
            self._append_chat("E-STOP", result.spoken_summary)
            self.estop_triggered.emit()
        elif result.kind == "refused":
            self._append_chat("POLICY-VOICE", result.spoken_summary)
            self.banner.show_message(result.spoken_summary, level="warn")
        elif result.kind == "command":
            self._on_command_response(result.payload)
        else:
            self._append_chat("VOICE", result.spoken_summary)

    def refresh(self) -> None:
        self.call_api(self._fetch_state, self._apply_state, clear_on_ok=True)

    def _fetch_state(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key, fn in (
            ("tasks", lambda: self.client.list_tasks(limit=25)),
            ("approvals", self.client.list_approvals),
            ("voice", self.client.voice_status),
        ):
            try:
                out[key] = fn()
            except Exception as exc:
                out[f"{key}_err"] = str(exc)

        tid = self._current_task_id
        if not tid and out.get("tasks"):
            tid = str(out["tasks"][0].get("id") or "")
        if tid:
            try:
                out["active_task"] = self.client.get_task(tid)
            except Exception:
                pass
            try:
                out["task_log"] = self.client.get_task_log(tid)
            except Exception:
                pass
            try:
                out["evidence"] = self.client.list_evidence(task_id=tid)
            except Exception:
                pass
        return out

    def _apply_state(self, data: dict[str, Any]) -> None:
        v = data.get("voice") or {}
        if v:
            stt_ok = bool((v.get("stt") or {}).get("available"))
            tts_ok = bool((v.get("tts") or {}).get("available"))
            tts_eng = (v.get("tts") or {}).get("engine", "tts")
            if stt_ok:
                self.voice_pill.set_pill(f"VOICE: STT+{tts_eng} READY", "ok")
            elif tts_ok:
                self.voice_pill.set_pill(f"VOICE: {tts_eng} TTS (no whisper model)", "warn")
            else:
                self.voice_pill.set_pill("VOICE: OFFLINE", "muted")

        tasks = data.get("tasks") or []
        self.task_combo.blockSignals(True)
        self.task_combo.clear()
        selected_idx = 0
        for i, t in enumerate(tasks):
            tid = str(t.get("id", ""))
            label = f"{tid} [{t.get('state', '')}] — {str(t.get('objective', ''))[:38]}"
            self.task_combo.addItem(label, tid)
            if tid == self._current_task_id:
                selected_idx = i
        if tasks:
            self.task_combo.setCurrentIndex(selected_idx)
            self._current_task_id = str(self.task_combo.currentData() or "")
        self.task_combo.blockSignals(False)

        active = data.get("active_task") or (tasks[selected_idx] if tasks else {})
        if active:
            st = str(active.get("state", "idle"))
            tone = "ok" if st == "completed" else ("warn" if st in ("awaiting_approval", "paused") else ("cyan" if st in ("running", "planning") else "muted"))
            self.task_state_pill.set_pill(st.upper(), tone)
            plan = active.get("plan") or {}
            steps = plan.get("steps") or [] if isinstance(plan, dict) else []
            self.plan_table.setRowCount(len(steps))
            for r, step in enumerate(steps):
                set_cell(self.plan_table, r, 0, step.get("id", ""), mono=True)
                set_cell(self.plan_table, r, 1, step.get("title", ""))
                set_cell(self.plan_table, r, 2, step.get("agent", ""), mono=True)
                set_cell(self.plan_table, r, 3, step.get("tool") or "-", mono=True)
                set_cell(self.plan_table, r, 4, step.get("target") or "-", mono=True)
                set_cell(self.plan_table, r, 5, step.get("state", "pending"), mono=True)
                ver = bool(step.get("verified"))
                set_cell(self.plan_table, r, 6, "VERIFIED" if ver else "no", color=STATUS_GREEN if ver else None, mono=True)
        else:
            self.plan_table.setRowCount(0)

        logs = data.get("task_log")
        if isinstance(logs, list) and logs and not self.exec_console.toPlainText().strip():
            lines = [f"[{e.get('ts', '')}] {e.get('stream', 'out')}: {e.get('line', e.get('message', ''))}" for e in logs[-80:]]
            self.exec_console.setPlainText("\n".join(lines))

        evs = data.get("evidence") or []
        if evs:
            chips = [f"[{e.get('id')}: {e.get('kind', 'file')} sha256={str(e.get('sha256', ''))[:10]}..]" for e in evs]
            self.evidence_chips_lbl.setText("  ".join(chips))
        else:
            self.evidence_chips_lbl.setText("No evidence linked to current task.")

        approvals = data.get("approvals") or []
        self.approvals_table.setRowCount(len(approvals))
        for r, ap in enumerate(approvals):
            aid = str(ap.get("id", ""))
            set_cell(self.approvals_table, r, 0, aid, mono=True, user_data=aid)
            set_cell(self.approvals_table, r, 1, ap.get("task_id", ""), mono=True)
            set_cell(self.approvals_table, r, 2, ap.get("tool", ""), mono=True)
            set_cell(self.approvals_table, r, 3, ap.get("target") or "-", mono=True)
            set_cell(self.approvals_table, r, 4, ap.get("risk", "intrusive"), color=STATUS_AMBER, mono=True)
            argv_str = " ".join(str(x) for x in (ap.get("argv") or []))
            reasons = "; ".join(str(x) for x in (ap.get("reasons") or []))
            set_cell(self.approvals_table, r, 5, f"{argv_str} | {reasons}".strip(" |"), mono=True)
        if approvals and self.approvals_table.currentRow() < 0:
            self.approvals_table.selectRow(0)

    def _on_task_selected(self, idx: int) -> None:
        if idx < 0:
            return
        self._current_task_id = str(self.task_combo.itemData(idx) or "")
        self.exec_console.clear()
        self.refresh()

    def _task_action(self, action: str) -> None:
        tid = self._current_task_id
        if not tid:
            self.banner.show_message("Select an active task first.", level="info")
            return
        fn_map = {
            "pause": lambda: self.client.pause_task(tid),
            "resume": lambda: self.client.resume_task(tid),
            "cancel": lambda: self.client.cancel_task(tid),
        }
        self.call_api(fn_map[action], lambda _: self.refresh(), clear_on_ok=True)

    def _decide_selected_approval(self, approve: bool) -> None:
        row = self.approvals_table.currentRow()
        if row < 0 and self.approvals_table.rowCount() > 0:
            row = 0
        if row < 0:
            self.banner.show_message("No pending approval selected.", level="info")
            return
        item = self.approvals_table.item(row, 0)
        if not item:
            return
        aid = item.text().strip()
        note = self.approval_note_input.text().strip()
        self.call_api(
            lambda: self.client.resolve_approval(aid, approve=approve, note=note),
            lambda _: (self.approval_note_input.clear(), self.approvals_changed.emit(), self.refresh()),
            clear_on_ok=True,
        )

    def handle_sse_event(self, event: dict[str, Any]) -> None:
        topic = str(event.get("topic", ""))
        payload = event.get("data") or {}
        if topic == "exec.output" and isinstance(payload, dict):
            chunk = str(payload.get("line") or payload.get("chunk") or payload.get("stdout") or "")
            if chunk:
                self.exec_console.appendPlainText(chunk.rstrip("\n"))
        elif topic.startswith(("task.", "step.", "approval.")):
            self.refresh()
