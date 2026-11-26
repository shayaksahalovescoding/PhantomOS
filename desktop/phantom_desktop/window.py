"""PHANTOM OS `MainWindow`: persistent security posture header, single-click crimson
EMERGENCY STOP, prominent SYSTEM HALTED banner with confirmation-gated Resume, SSE stream,
and left navigation switching across all 11 workstation views.
"""
from __future__ import annotations

from typing import Any

from PySide6.QtCore import QSize, Qt, QTimer
from PySide6.QtWidgets import (
    QCheckBox,
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QPushButton,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from .client import ApiError, AsyncRunner, PhantomApiClient, SseListenerThread
from .theme import (
    ACCENT_CRIMSON,
    StatusPill,
    build_stylesheet,
    load_phantom_icon,
)
from .views import (
    BaseWorkstationView,
    CommandCenterView,
    DashboardView,
    ForensicsView,
    LabView,
    ModelsView,
    NetworkView,
    OsintView,
    ReverseView,
    SettingsView,
    TerminalView,
    ToolsView,
)


class ResumeConfirmDialog(QDialog):
    """Explicit operator confirmation gate required to clear SYSTEM HALTED state."""

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.setWindowTitle("Confirm Emergency Stop Resume")
        self.setModal(True)
        self.setFixedWidth(440)

        lay = QVBoxLayout(self)
        lay.setContentsMargins(16, 14, 16, 14)
        lay.setSpacing(10)

        title = QLabel("RESUME PHANTOM EXECUTION BROKER?")
        title.setStyleSheet(f"color: {ACCENT_CRIMSON}; font-weight: 800; font-size: 14px;")
        lay.addWidget(title)

        body = QLabel(
            "Emergency Stop killed active subprocess trees and locked execution. "
            "Confirm that lab targets, scope boundaries, and pending tasks have been reviewed before resuming."
        )
        body.setWordWrap(True)
        lay.addWidget(body)

        self.confirm_checkbox = QCheckBox("I confirm it is safe to clear SYSTEM HALTED (`confirm: true`)")
        lay.addWidget(self.confirm_checkbox)

        btns = QHBoxLayout()
        btns.addStretch(1)
        self.cancel_btn = QPushButton("Stay Halted")
        self.cancel_btn.clicked.connect(self.reject)
        self.confirm_btn = QPushButton("Confirm Resume")
        self.confirm_btn.setProperty("variant", "primary")
        self.confirm_btn.setEnabled(False)
        self.confirm_checkbox.toggled.connect(self.confirm_btn.setEnabled)
        self.confirm_btn.clicked.connect(self.accept)
        btns.addWidget(self.cancel_btn)
        btns.addWidget(self.confirm_btn)
        lay.addLayout(btns)


class MainWindow(QMainWindow):
    """Primary PHANTOM OS Cybersecurity Workstation shell."""

    def __init__(
        self,
        client: PhantomApiClient,
        *,
        initial_view: str = "dashboard",
        start_sse: bool = True,
        poll_interval_ms: int = 5000,
        voice_controller: Any = None,
        parent: QWidget | None = None,
    ):
        super().__init__(parent)
        self.client = client
        self.runner = AsyncRunner(self)
        self._halted = False
        self._shutting_down = False
        self._views_by_id: dict[str, BaseWorkstationView] = {}
        self._view_order: list[BaseWorkstationView] = []

        self.setWindowTitle("PHANTOM OS — Cybersecurity Workstation")
        self.setWindowIcon(load_phantom_icon("phantom", 32))
        self.resize(1380, 860)
        self.setStyleSheet(build_stylesheet())

        central = QWidget(self)
        self.setCentralWidget(central)
        root = QVBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        # 1. Persistent Top Security Posture Header Bar
        self.header_bar = QFrame()
        self.header_bar.setObjectName("HeaderBar")
        self.header_bar.setFixedHeight(48)
        h_lay = QHBoxLayout(self.header_bar)
        h_lay.setContentsMargins(12, 6, 12, 6)
        h_lay.setSpacing(8)

        brand_icon = QLabel()
        brand_icon.setPixmap(load_phantom_icon("phantom", 26).pixmap(26, 26))
        h_lay.addWidget(brand_icon)

        brand_lbl = QLabel("PHANTOM OS")
        brand_lbl.setStyleSheet("font-size: 14px; font-weight: 800; letter-spacing: 1.2px;")
        h_lay.addWidget(brand_lbl)

        h_lay.addSpacing(8)
        self.api_pill = StatusPill("API: CONNECTING", "muted")
        self.ollama_pill = StatusPill("OLLAMA: --", "muted")
        self.autonomy_pill = StatusPill("AUTONOMY: --", "cyan")
        self.scope_pill = StatusPill("SCOPE: NONE", "muted")

        self.approvals_btn = QPushButton("APPROVALS: 0")
        self.approvals_btn.clicked.connect(lambda: self.select_view("command-center"))

        for w in (self.api_pill, self.ollama_pill, self.autonomy_pill, self.scope_pill, self.approvals_btn):
            h_lay.addWidget(w)

        h_lay.addStretch(1)

        # Single-click Emergency Stop button (always visible when not halted)
        self.estop_btn = QPushButton("EMERGENCY STOP")
        self.estop_btn.setProperty("variant", "estop")
        self.estop_btn.setToolTip("Immediately kill all subprocess trees and lock execution (`POST /v1/estop`)")
        self.estop_btn.clicked.connect(self.trigger_emergency_stop)
        h_lay.addWidget(self.estop_btn)
        root.addWidget(self.header_bar)

        # 2. Prominent SYSTEM HALTED Banner (shown whenever halted=True)
        self.halted_banner = QFrame()
        self.halted_banner.setObjectName("HaltedBanner")
        self.halted_banner.setVisible(False)
        hb_lay = QHBoxLayout(self.halted_banner)
        hb_lay.setContentsMargins(14, 8, 14, 8)
        hb_lay.setSpacing(12)

        self.halted_label = QLabel(
            "SYSTEM HALTED — EMERGENCY STOP ACTIVE. All subprocess trees terminated; new tool execution is locked."
        )
        self.halted_label.setStyleSheet("color: #FFFFFF; font-weight: 800; font-size: 12px; letter-spacing: 0.4px;")
        hb_lay.addWidget(self.halted_label, 1)

        self.resume_btn = QPushButton("Resume Operations...")
        self.resume_btn.setProperty("variant", "warning")
        self.resume_btn.clicked.connect(self.prompt_resume_from_halt)
        hb_lay.addWidget(self.resume_btn)
        root.addWidget(self.halted_banner)

        # 3. Offline global warning bar (shown when phantom-api is unreachable)
        self.offline_bar = QFrame()
        self.offline_bar.setStyleSheet("background-color: #2E240E; border-bottom: 1px solid #E3B341;")
        self.offline_bar.setVisible(False)
        ob_lay = QHBoxLayout(self.offline_bar)
        ob_lay.setContentsMargins(14, 5, 14, 5)
        self.offline_lbl = QLabel("phantom-api connection offline — retrying automatically...")
        self.offline_lbl.setStyleSheet("color: #E3B341; font-weight: 700;")
        ob_lay.addWidget(self.offline_lbl, 1)
        retry_btn = QPushButton("Retry Now")
        retry_btn.clicked.connect(self.refresh_header_and_current_view)
        ob_lay.addWidget(retry_btn)
        root.addWidget(self.offline_bar)

        # 4. Left Sidebar Navigation + Central Stacked Views
        body = QHBoxLayout()
        body.setContentsMargins(0, 0, 0, 0)
        body.setSpacing(0)

        sidebar = QFrame()
        sidebar.setObjectName("SideBar")
        sidebar.setFixedWidth(224)
        sb_lay = QVBoxLayout(sidebar)
        sb_lay.setContentsMargins(4, 8, 4, 8)
        sb_lay.setSpacing(4)

        self.nav_list = QListWidget()
        self.nav_list.setObjectName("SideNav")
        self.nav_list.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.nav_list.setIconSize(QSize(20, 20))
        sb_lay.addWidget(self.nav_list, 1)

        foot = QLabel("127.0.0.1 AUTHENTICATED")
        foot.setObjectName("Muted")
        foot.setAlignment(Qt.AlignmentFlag.AlignCenter)
        sb_lay.addWidget(foot)
        body.addWidget(sidebar)

        self.stack = QStackedWidget()
        body.addWidget(self.stack, 1)
        root.addLayout(body, 1)

        # Instantiate all 11 views
        views: list[BaseWorkstationView] = [
            DashboardView(self.client, self.runner, self),
            CommandCenterView(self.client, self.runner, voice_controller=voice_controller, parent=self),
            TerminalView(self.client, self.runner, self),
            ToolsView(self.client, self.runner, self),
            NetworkView(self.client, self.runner, self),
            ForensicsView(self.client, self.runner, self),
            ReverseView(self.client, self.runner, self),
            OsintView(self.client, self.runner, self),
            ModelsView(self.client, self.runner, self),
            LabView(self.client, self.runner, self),
            SettingsView(self.client, self.runner, self),
        ]

        for v in views:
            self._view_order.append(v)
            self._views_by_id[v.view_id] = v
            self.stack.addWidget(v)
            item = QListWidgetItem(load_phantom_icon(v.icon_name, 20), v.view_title)
            item.setData(Qt.ItemDataRole.UserRole, v.view_id)
            self.nav_list.addItem(item)
            if isinstance(v, CommandCenterView):
                v.estop_triggered.connect(self._enter_halted_ui)
                v.approvals_changed.connect(self.refresh_header)
            elif isinstance(v, SettingsView):
                v.scope_or_settings_changed.connect(self.refresh_header)

        self.nav_list.currentRowChanged.connect(self._on_nav_changed)

        # Periodic header status heartbeat
        self.poll_timer = QTimer(self)
        self.poll_timer.setInterval(max(500, poll_interval_ms))
        self.poll_timer.timeout.connect(self.refresh_header)
        if poll_interval_ms > 0:
            self.poll_timer.start()

        # Live SSE stream listener
        self.sse_thread: SseListenerThread | None = None
        if start_sse:
            self.sse_thread = SseListenerThread(
                self.client.base_url,
                lambda: self.client.token,
                parent=self,
            )
            self.sse_thread.event_received.connect(self._on_sse_event)
            self.sse_thread.start()

        self.select_view(initial_view)
        self.refresh_header()

    @property
    def is_halted(self) -> bool:
        return self._halted

    @property
    def views_by_id(self) -> dict[str, BaseWorkstationView]:
        return dict(self._views_by_id)

    def select_view(self, name_or_slug: str) -> BaseWorkstationView:
        norm = name_or_slug.strip().lower().replace("_", "-")
        aliases = {
            "command": "command-center",
            "cmd": "command-center",
            "tool-explorer": "tools",
            "re": "reverse",
        }
        target_id = aliases.get(norm, norm)
        for idx, v in enumerate(self._view_order):
            if v.view_id == target_id:
                if self.nav_list.currentRow() != idx:
                    self.nav_list.setCurrentRow(idx)
                else:
                    self._on_nav_changed(idx)
                return v
        self.nav_list.setCurrentRow(0)
        return self._view_order[0]

    def _on_nav_changed(self, row: int) -> None:
        if 0 <= row < len(self._view_order):
            self.stack.setCurrentIndex(row)
            self._view_order[row].refresh()

    def refresh_header_and_current_view(self) -> None:
        self.refresh_header()
        cur = self.stack.currentWidget()
        if isinstance(cur, BaseWorkstationView):
            cur.refresh()

    def refresh_header(self) -> None:
        if self._shutting_down:
            return
        self.runner.run(self._fetch_header_state, self._apply_header_state, self._on_header_error)

    def _fetch_header_state(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out["status"] = self.client.status()
        try:
            out["scope"] = self.client.get_scope()
        except Exception:
            out["scope"] = {}
        try:
            out["approvals"] = self.client.list_approvals()
        except Exception:
            out["approvals"] = []
        return out

    def _apply_header_state(self, data: dict[str, Any]) -> None:
        self.offline_bar.setVisible(False)
        st = data.get("status") or {}
        self.api_pill.set_pill(f"API ONLINE v{st.get('version', '0.1.0')}", "ok")

        ai = st.get("ai") or {}
        if ai.get("available"):
            self.ollama_pill.set_pill("OLLAMA READY", "ok")
        else:
            self.ollama_pill.set_pill("OLLAMA OFFLINE", "warn")

        autonomy = str(st.get("autonomy_default", "lab")).upper()
        self.autonomy_pill.set_pill(f"AUTONOMY: {autonomy}", "cyan")

        sc = data.get("scope") or {}
        active = sc.get("active") if isinstance(sc, dict) and "active" in sc else sc
        scope_name = active.get("name") if isinstance(active, dict) else None
        if scope_name:
            self.scope_pill.set_pill(f"SCOPE: {scope_name}", "ok")
        else:
            self.scope_pill.set_pill("SCOPE: UNSET", "warn")

        approvals = data.get("approvals") or []
        pending_n = len(approvals)
        self.approvals_btn.setText(f"APPROVALS: {pending_n}")
        self.approvals_btn.setProperty("variant", "warning" if pending_n > 0 else "")
        self.approvals_btn.style().unpolish(self.approvals_btn)
        self.approvals_btn.style().polish(self.approvals_btn)

        if bool(st.get("halted")):
            self._enter_halted_ui()
        else:
            self._exit_halted_ui()

    def _on_header_error(self, err: ApiError) -> None:
        self.api_pill.set_pill("API OFFLINE", "danger")
        self.offline_lbl.setText(err.friendly())
        self.offline_bar.setVisible(True)

    # ------------------------------------------------------------------ Emergency Stop & Resume
    def trigger_emergency_stop(self) -> None:
        """Single-click immediate emergency stop (`POST /v1/estop`)."""
        self._enter_halted_ui()
        self.runner.run(
            lambda: self.client.estop("desktop operator clicked EMERGENCY STOP"),
            self._on_estop_confirmed,
            self._on_header_error,
        )

    def _on_estop_confirmed(self, res: dict[str, Any]) -> None:
        killed = res.get("killed", 0)
        self._enter_halted_ui(detail=f"Killed {killed} active process tree(s).")
        self.refresh_header_and_current_view()

    def _enter_halted_ui(self, detail: str = "") -> None:
        self._halted = True
        msg = "SYSTEM HALTED — EMERGENCY STOP ACTIVE. All subprocess trees terminated; new execution is locked."
        if detail:
            msg = f"{msg} ({detail})"
        self.halted_label.setText(msg)
        self.halted_banner.setVisible(True)
        self.estop_btn.setText("SYSTEM HALTED")

    def _exit_halted_ui(self) -> None:
        self._halted = False
        self.halted_banner.setVisible(False)
        self.estop_btn.setText("EMERGENCY STOP")

    def create_resume_dialog(self) -> ResumeConfirmDialog:
        return ResumeConfirmDialog(self)

    def prompt_resume_from_halt(self) -> bool:
        dlg = self.create_resume_dialog()
        if dlg.exec() == QDialog.DialogCode.Accepted and dlg.confirm_checkbox.isChecked():
            self.execute_confirmed_resume()
            return True
        return False

    def execute_confirmed_resume(self) -> None:
        self.runner.run(
            lambda: self.client.estop_resume(confirm=True),
            lambda _: (self._exit_halted_ui(), self.refresh_header_and_current_view()),
            self._on_header_error,
        )

    # ------------------------------------------------------------------ SSE Dispatch & Clean Shutdown
    def _on_sse_event(self, event: dict[str, Any]) -> None:
        topic = str(event.get("topic", ""))
        if topic == "estop":
            self._enter_halted_ui()
        elif topic == "estop.resume":
            self._exit_halted_ui()
        elif topic.startswith(("approval.", "settings.", "scope.")):
            self.refresh_header()

        cur = self.stack.currentWidget()
        if isinstance(cur, BaseWorkstationView):
            cur.handle_sse_event(event)

    def shutdown(self) -> None:
        if self._shutting_down:
            return
        self._shutting_down = True
        self.poll_timer.stop()
        if self.sse_thread is not None:
            self.sse_thread.stop()
            self.sse_thread = None
        self.runner.shutdown()
        self.client.close()

    def closeEvent(self, event: Any) -> None:  # noqa: N802
        self.shutdown()
        super().closeEvent(event)
