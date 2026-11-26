"""Shared base class and table helpers for PHANTOM Desktop views."""
from __future__ import annotations

from collections.abc import Callable
from typing import Any

from PySide6.QtGui import QColor
from PySide6.QtWidgets import QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget

from ..client import ApiError, AsyncRunner, PhantomApiClient
from ..theme import (
    ACCENT_CRIMSON,
    ACCENT_CYAN,
    STATUS_AMBER,
    STATUS_GREEN,
    TEXT_MUTED,
    TEXT_PRIMARY,
    InlineBanner,
    make_view_header,
    mono_font,
)

STATE_COLORS: dict[str, str] = {
    "completed": STATUS_GREEN,
    "done": STATUS_GREEN,
    "ok": STATUS_GREEN,
    "running": ACCENT_CYAN,
    "planning": ACCENT_CYAN,
    "verifying": ACCENT_CYAN,
    "online": STATUS_GREEN,
    "ready": STATUS_GREEN,
    "awaiting_approval": STATUS_AMBER,
    "paused": STATUS_AMBER,
    "pending": TEXT_MUTED,
    "stopped": TEXT_MUTED,
    "shutoff": TEXT_MUTED,
    "failed": ACCENT_CRIMSON,
    "blocked": ACCENT_CRIMSON,
    "cancelled": ACCENT_CRIMSON,
    "killed": ACCENT_CRIMSON,
    "destructive": ACCENT_CRIMSON,
    "intrusive": STATUS_AMBER,
    "active_safe": ACCENT_CYAN,
    "passive": STATUS_GREEN,
}


def set_cell(
    table: QTableWidget,
    row: int,
    col: int,
    text: Any,
    *,
    color: str | None = None,
    mono: bool = False,
    user_data: Any = None,
) -> QTableWidgetItem:
    s = "" if text is None else str(text)
    item = QTableWidgetItem(s)
    if mono:
        item.setFont(mono_font(9))
    resolved_color = color or STATE_COLORS.get(s.strip().lower())
    if resolved_color:
        item.setForeground(QColor(resolved_color))
    else:
        item.setForeground(QColor(TEXT_PRIMARY))
    if user_data is not None:
        item.setData(256, user_data)
    table.setItem(row, col, item)
    return item


class BaseWorkstationView(QWidget):
    """Common base for all 11 PHANTOM views with non-blocking API execution and graceful banners."""

    view_id: str = "base"
    view_title: str = "View"
    icon_name: str = "phantom"

    def __init__(self, client: PhantomApiClient, runner: AsyncRunner, parent: QWidget | None = None):
        super().__init__(parent)
        self.client = client
        self.runner = runner
        self.root_layout = QVBoxLayout(self)
        self.root_layout.setContentsMargins(14, 12, 14, 12)
        self.root_layout.setSpacing(8)
        self.banner: InlineBanner = InlineBanner(self)

    def setup_header(self, title: str, subtitle: str) -> None:
        hdr, self.banner = make_view_header(title, subtitle, refresh_cb=self.refresh)
        self.root_layout.addLayout(hdr)
        self.root_layout.addWidget(self.banner)

    def call_api(
        self,
        fn: Callable[[], Any],
        on_success: Callable[[Any], None] | None = None,
        *,
        on_error: Callable[[ApiError], None] | None = None,
        clear_on_ok: bool = False,
    ) -> int:
        def _ok(res: Any) -> None:
            if clear_on_ok:
                self.banner.clear_banner()
            if on_success is not None:
                on_success(res)

        def _err(err: ApiError) -> None:
            level = "error" if (err.is_offline or err.is_halted) else "warn"
            self.banner.show_message(err.friendly(), level=level)
            if on_error is not None:
                on_error(err)

        return self.runner.run(fn, _ok, _err)

    def refresh(self) -> None:
        """Reload view state asynchronously via `self.runner`."""

    def handle_sse_event(self, event: dict[str, Any]) -> None:
        """Optional live event handler invoked on main thread when SSE messages arrive."""
