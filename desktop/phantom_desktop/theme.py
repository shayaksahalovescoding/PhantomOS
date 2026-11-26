"""PHANTOM OS Workstation visual design tokens, QSS stylesheet, SVG icon loader,
and zero-OpenGL custom `QPainter` telemetry & topology graph widgets.
"""
from __future__ import annotations

import math
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from PySide6.QtCore import QPointF, QRectF, Qt, Signal
from PySide6.QtGui import (
    QBrush,
    QColor,
    QFont,
    QIcon,
    QLinearGradient,
    QPainter,
    QPainterPath,
    QPen,
    QPixmap,
    QPolygonF,
)
from PySide6.QtWidgets import (
    QFrame,
    QGraphicsItem,
    QGraphicsObject,
    QGraphicsScene,
    QGraphicsView,
    QHBoxLayout,
    QLabel,
    QProgressBar,
    QPushButton,
    QSizePolicy,
    QTableWidget,
    QHeaderView,
    QVBoxLayout,
    QWidget,
)

# ------------------------------------------------------------------ Palette Tokens
BG_OBSIDIAN = "#08090C"
BG_SURFACE = "#12141A"
BG_CARD = "#16181D"
BG_ELEVATED = "#1D2028"
BORDER = "#262932"
BORDER_SUBTLE = "#1E2129"

ACCENT_CRIMSON = "#C8102E"
ACCENT_CRIMSON_HOVER = "#E01939"
ACCENT_CRIMSON_BG = "#2D0B13"

ACCENT_CYAN = "#22D3EE"
ACCENT_CYAN_BG = "#0B2930"

STATUS_GREEN = "#3DDC84"
STATUS_GREEN_BG = "#0D2B1D"

STATUS_AMBER = "#E3B341"
STATUS_AMBER_BG = "#2E240E"

TEXT_PRIMARY = "#E2E5EB"
TEXT_MUTED = "#7A808C"

FONT_UI_FAMILY = '"Segoe UI"' if sys.platform == "win32" else '"DejaVu Sans"'
FONT_MONO_FAMILY = '"Consolas"' if sys.platform == "win32" else '"DejaVu Sans Mono"'


def mono_font(size_pt: int = 9, bold: bool = False) -> QFont:
    f = QFont("Consolas" if sys.platform == "win32" else "DejaVu Sans Mono", size_pt)
    f.setStyleHint(QFont.StyleHint.Monospace)
    f.setBold(bold)
    return f


def _icon_search_dirs() -> list[Path]:
    repo_root = Path(__file__).resolve().parents[2]
    return [
        repo_root / "os" / "phantom-config" / "common" / "includes.chroot" / "usr" / "share" / "icons" / "Phantom" / "scalable" / "apps",
        Path("/usr/share/icons/Phantom/scalable/apps"),
    ]


_ICON_BADGE_CODES: dict[str, str] = {
    "phantom": "PH",
    "phantom-dashboard": "DB",
    "phantom-command-center": "AI",
    "phantom-terminal": "TM",
    "phantom-tool-explorer": "TL",
    "phantom-network": "NW",
    "phantom-forensics": "FX",
    "phantom-reverse": "RE",
    "phantom-osint": "OS",
    "phantom-models": "ML",
    "phantom-lab": "LB",
    "phantom-settings": "ST",
}


def load_phantom_icon(icon_name: str, size: int = 24) -> QIcon:
    """Load a PHANTOM SVG icon via QSvgRenderer if available, with exact QPainter vector fallback."""
    svg_path: Path | None = None
    stem = icon_name[:-4] if icon_name.endswith(".svg") else icon_name
    for d in _icon_search_dirs():
        candidate = d / f"{stem}.svg"
        if candidate.is_file():
            svg_path = candidate
            break

    pix = QPixmap(size, size)
    pix.fill(Qt.GlobalColor.transparent)

    rendered = False
    if svg_path is not None:
        try:
            from PySide6.QtSvg import QSvgRenderer

            renderer = QSvgRenderer(str(svg_path))
            if renderer.isValid():
                painter = QPainter(pix)
                painter.setRenderHint(QPainter.RenderHint.Antialiasing)
                renderer.render(painter, QRectF(0, 0, size, size))
                painter.end()
                rendered = True
        except Exception:
            rendered = False

    if not rendered:
        # Exact vector match to os/phantom-config/.../Phantom/scalable/apps/*.svg
        painter = QPainter(pix)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        scale = size / 128.0
        outer = QPolygonF(
            [
                QPointF(112.5 * scale, 92.0 * scale),
                QPointF(64.0 * scale, 120.0 * scale),
                QPointF(15.5 * scale, 92.0 * scale),
                QPointF(15.5 * scale, 36.0 * scale),
                QPointF(64.0 * scale, 8.0 * scale),
                QPointF(112.5 * scale, 36.0 * scale),
            ]
        )
        painter.setBrush(QColor(BG_CARD))
        pen = QPen(QColor(ACCENT_CRIMSON), max(1.3, 5.0 * scale))
        pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
        painter.setPen(pen)
        painter.drawPolygon(outer)

        inner = QPolygonF(
            [
                QPointF(97.0 * scale, 64.0 * scale),
                QPointF(80.5 * scale, 92.6 * scale),
                QPointF(47.5 * scale, 92.6 * scale),
                QPointF(31.0 * scale, 64.0 * scale),
                QPointF(47.5 * scale, 35.4 * scale),
                QPointF(80.5 * scale, 35.4 * scale),
            ]
        )
        painter.setBrush(Qt.BrushStyle.NoBrush)
        painter.setPen(QPen(QColor(ACCENT_CYAN), max(1.0, 2.0 * scale)))
        painter.drawPolygon(inner)

        code = _ICON_BADGE_CODES.get(stem, stem[:2].upper())
        painter.setPen(QColor(TEXT_PRIMARY))
        font = mono_font(max(6, int(size * 0.23)), bold=True)
        painter.setFont(font)
        painter.drawText(QRectF(0, 0, size, size), Qt.AlignmentFlag.AlignCenter, code)
        painter.end()

    return QIcon(pix)


def build_stylesheet() -> str:
    return f"""
    QMainWindow, QDialog, QWizard {{
        background-color: {BG_OBSIDIAN};
        color: {TEXT_PRIMARY};
        font-family: {FONT_UI_FAMILY};
        font-size: 12px;
    }}
    QWidget {{
        color: {TEXT_PRIMARY};
        font-family: {FONT_UI_FAMILY};
        font-size: 12px;
    }}
    QFrame#HeaderBar {{
        background-color: {BG_SURFACE};
        border-bottom: 1px solid {BORDER};
    }}
    QFrame#HaltedBanner {{
        background-color: {ACCENT_CRIMSON_BG};
        border-bottom: 2px solid {ACCENT_CRIMSON};
    }}
    QFrame#SideBar {{
        background-color: {BG_SURFACE};
        border-right: 1px solid {BORDER};
    }}
    QFrame#Card {{
        background-color: {BG_CARD};
        border: 1px solid {BORDER};
        border-radius: 4px;
    }}
    QFrame#SubCard {{
        background-color: {BG_SURFACE};
        border: 1px solid {BORDER};
        border-radius: 3px;
    }}
    QLabel#ViewTitle {{
        font-size: 16px;
        font-weight: 700;
        color: {TEXT_PRIMARY};
        letter-spacing: 0.4px;
    }}
    QLabel#ViewSubtitle {{
        font-size: 11px;
        color: {TEXT_MUTED};
    }}
    QLabel#SectionHeader {{
        font-size: 11px;
        font-weight: 700;
        color: {ACCENT_CYAN};
        letter-spacing: 0.8px;
    }}
    QLabel#Muted {{
        color: {TEXT_MUTED};
        font-size: 11px;
    }}
    QLabel#MonoValue {{
        font-family: {FONT_MONO_FAMILY};
        font-size: 18px;
        font-weight: 700;
        color: {TEXT_PRIMARY};
    }}
    QListWidget#SideNav {{
        background-color: transparent;
        border: none;
        outline: none;
        padding: 4px;
    }}
    QListWidget#SideNav::item {{
        color: {TEXT_MUTED};
        padding: 8px 10px;
        margin: 1px 2px;
        border-left: 3px solid transparent;
        border-radius: 2px;
        font-weight: 600;
    }}
    QListWidget#SideNav::item:hover {{
        background-color: {BG_CARD};
        color: {TEXT_PRIMARY};
    }}
    QListWidget#SideNav::item:selected {{
        background-color: {BG_CARD};
        color: {TEXT_PRIMARY};
        border-left: 3px solid {ACCENT_CRIMSON};
    }}
    QPushButton {{
        background-color: {BG_ELEVATED};
        color: {TEXT_PRIMARY};
        border: 1px solid {BORDER};
        border-radius: 3px;
        padding: 5px 12px;
        font-weight: 600;
    }}
    QPushButton:hover {{
        border-color: {ACCENT_CYAN};
        background-color: #232732;
    }}
    QPushButton:disabled {{
        color: #505561;
        background-color: #101217;
        border-color: #1B1E26;
    }}
    QPushButton[variant="primary"] {{
        background-color: {ACCENT_CRIMSON};
        color: #FFFFFF;
        border: 1px solid {ACCENT_CRIMSON};
    }}
    QPushButton[variant="primary"]:hover {{
        background-color: {ACCENT_CRIMSON_HOVER};
        border-color: #FF3355;
    }}
    QPushButton[variant="estop"] {{
        background-color: {ACCENT_CRIMSON};
        color: #FFFFFF;
        border: 1px solid #FF3B5C;
        border-radius: 3px;
        padding: 6px 14px;
        font-weight: 800;
        letter-spacing: 0.7px;
    }}
    QPushButton[variant="estop"]:hover {{
        background-color: {ACCENT_CRIMSON_HOVER};
    }}
    QPushButton[variant="cyan"] {{
        background-color: {ACCENT_CYAN_BG};
        color: {ACCENT_CYAN};
        border: 1px solid {ACCENT_CYAN};
    }}
    QPushButton[variant="cyan"]:hover {{
        background-color: #123B45;
    }}
    QPushButton[variant="success"] {{
        background-color: {STATUS_GREEN_BG};
        color: {STATUS_GREEN};
        border: 1px solid {STATUS_GREEN};
    }}
    QPushButton[variant="warning"] {{
        background-color: {STATUS_AMBER_BG};
        color: {STATUS_AMBER};
        border: 1px solid {STATUS_AMBER};
    }}
    QLineEdit, QPlainTextEdit, QTextEdit, QComboBox, QSpinBox {{
        background-color: #0D0F14;
        color: {TEXT_PRIMARY};
        border: 1px solid {BORDER};
        border-radius: 3px;
        padding: 5px 8px;
        selection-background-color: {ACCENT_CRIMSON};
    }}
    QLineEdit:focus, QPlainTextEdit:focus, QTextEdit:focus, QComboBox:focus, QSpinBox:focus {{
        border: 1px solid {ACCENT_CYAN};
    }}
    QComboBox QAbstractItemView {{
        background-color: {BG_CARD};
        color: {TEXT_PRIMARY};
        border: 1px solid {BORDER};
        selection-background-color: {ACCENT_CRIMSON};
    }}
    QPlainTextEdit#MonoConsole, QTextEdit#MonoConsole {{
        font-family: {FONT_MONO_FAMILY};
        font-size: 11px;
        background-color: #07080B;
        color: {TEXT_PRIMARY};
        border: 1px solid {BORDER};
    }}
    QTableWidget {{
        background-color: #0B0D12;
        alternate-background-color: #10131A;
        color: {TEXT_PRIMARY};
        gridline-color: {BORDER_SUBTLE};
        border: 1px solid {BORDER};
        border-radius: 3px;
        selection-background-color: #242938;
        selection-color: {TEXT_PRIMARY};
    }}
    QHeaderView::section {{
        background-color: {BG_CARD};
        color: {TEXT_MUTED};
        font-size: 11px;
        font-weight: 700;
        padding: 5px 8px;
        border: none;
        border-right: 1px solid {BORDER};
        border-bottom: 1px solid {BORDER};
    }}
    QTabWidget::pane {{
        border: 1px solid {BORDER};
        background-color: {BG_CARD};
        top: -1px;
    }}
    QTabBar::tab {{
        background-color: {BG_SURFACE};
        color: {TEXT_MUTED};
        border: 1px solid {BORDER};
        padding: 6px 14px;
        font-weight: 600;
        margin-right: 2px;
    }}
    QTabBar::tab:selected {{
        background-color: {BG_CARD};
        color: {TEXT_PRIMARY};
        border-top: 2px solid {ACCENT_CRIMSON};
    }}
    QProgressBar {{
        background-color: #0B0D12;
        border: 1px solid {BORDER};
        border-radius: 2px;
        text-align: center;
        color: {TEXT_PRIMARY};
        font-family: {FONT_MONO_FAMILY};
        font-size: 10px;
        max-height: 14px;
    }}
    QProgressBar::chunk {{
        background-color: {ACCENT_CYAN};
    }}
    QSplitter::handle {{
        background-color: {BORDER};
    }}
    QScrollBar:vertical {{
        background: {BG_OBSIDIAN};
        width: 10px;
        margin: 0px;
    }}
    QScrollBar::handle:vertical {{
        background: #282C37;
        min-height: 24px;
        border-radius: 3px;
    }}
    QScrollBar:horizontal {{
        background: {BG_OBSIDIAN};
        height: 10px;
    }}
    QScrollBar::handle:horizontal {{
        background: #282C37;
        min-width: 24px;
        border-radius: 3px;
    }}
    """


def configure_table(table: QTableWidget, headers: list[str], *, stretch_last: bool = True) -> None:
    table.setColumnCount(len(headers))
    table.setHorizontalHeaderLabels(headers)
    table.setAlternatingRowColors(True)
    table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
    table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
    table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
    table.verticalHeader().setVisible(False)
    table.verticalHeader().setDefaultSectionSize(26)
    hdr = table.horizontalHeader()
    hdr.setStretchLastSection(stretch_last)
    hdr.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)


class StatusPill(QLabel):
    """Compact high-contrast badge pill for header & section telemetry."""

    TONES: dict[str, tuple[str, str, str]] = {
        "ok": (STATUS_GREEN, STATUS_GREEN_BG, STATUS_GREEN),
        "warn": (STATUS_AMBER, STATUS_AMBER_BG, STATUS_AMBER),
        "danger": ("#FF6B81", ACCENT_CRIMSON_BG, ACCENT_CRIMSON),
        "cyan": (ACCENT_CYAN, ACCENT_CYAN_BG, ACCENT_CYAN),
        "muted": (TEXT_MUTED, BG_CARD, BORDER),
    }

    def __init__(self, text: str = "", tone: str = "muted", parent: QWidget | None = None):
        super().__init__(text, parent)
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.set_pill(text, tone)

    def set_pill(self, text: str, tone: str = "muted") -> None:
        fg, bg, bdr = self.TONES.get(tone, self.TONES["muted"])
        self.setText(text)
        self.setStyleSheet(
            f"background-color: {bg}; color: {fg}; border: 1px solid {bdr}; "
            f"border-radius: 3px; padding: 3px 8px; font-family: {FONT_MONO_FAMILY}; "
            f"font-size: 11px; font-weight: 700;"
        )


class InlineBanner(QFrame):
    """Non-modal status/degradation banner for offline or 503 states."""

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.setVisible(False)
        lay = QHBoxLayout(self)
        lay.setContentsMargins(10, 6, 10, 6)
        lay.setSpacing(8)
        self.label = QLabel("")
        self.label.setWordWrap(True)
        lay.addWidget(self.label, 1)
        dismiss = QPushButton("Dismiss")
        dismiss.setFixedWidth(72)
        dismiss.clicked.connect(lambda: self.setVisible(False))
        lay.addWidget(dismiss)

    def show_message(self, text: str, *, level: str = "warn") -> None:
        palette = {
            "error": (ACCENT_CRIMSON_BG, ACCENT_CRIMSON, "#FF8FA0"),
            "warn": (STATUS_AMBER_BG, STATUS_AMBER, STATUS_AMBER),
            "info": (ACCENT_CYAN_BG, ACCENT_CYAN, ACCENT_CYAN),
            "ok": (STATUS_GREEN_BG, STATUS_GREEN, STATUS_GREEN),
        }
        bg, bdr, fg = palette.get(level, palette["warn"])
        self.setStyleSheet(f"QFrame {{ background-color: {bg}; border: 1px solid {bdr}; border-radius: 3px; }}")
        self.label.setStyleSheet(f"color: {fg}; border: none; font-weight: 600;")
        self.label.setText(text)
        self.setVisible(True)

    def clear_banner(self) -> None:
        self.setVisible(False)


class SparklineWidget(QWidget):
    """Lightweight software-rendered `QPainter` sparkline (zero OpenGL dependency)."""

    def __init__(
        self,
        color: str = ACCENT_CYAN,
        *,
        min_val: float = 0.0,
        max_val: float = 100.0,
        max_points: int = 48,
        parent: QWidget | None = None,
    ):
        super().__init__(parent)
        self._color = QColor(color)
        self._min_val = min_val
        self._max_val = max_val
        self._max_points = max_points
        self._values: list[float] = [0.0] * 12
        self.setMinimumHeight(42)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)

    def set_color(self, color: str) -> None:
        self._color = QColor(color)
        self.update()

    def push_value(self, val: float) -> None:
        self._values.append(float(val))
        if len(self._values) > self._max_points:
            self._values = self._values[-self._max_points :]
        self.update()

    def set_series(self, values: list[float]) -> None:
        self._values = [float(v) for v in values[-self._max_points :]] if values else [0.0]
        self.update()

    def paintEvent(self, _event: Any) -> None:  # noqa: N802
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        w = float(self.width())
        h = float(self.height())
        rect = QRectF(0.5, 0.5, max(1.0, w - 1.0), max(1.0, h - 1.0))

        painter.fillRect(rect, QColor("#0B0D12"))
        painter.setPen(QPen(QColor(BORDER), 1.0))
        painter.drawRect(rect)

        # Subtle horizontal 25/50/75% gridlines
        grid_pen = QPen(QColor("#171A22"), 1.0, Qt.PenStyle.DotLine)
        painter.setPen(grid_pen)
        for frac in (0.25, 0.5, 0.75):
            y = rect.top() + rect.height() * frac
            painter.drawLine(QPointF(rect.left(), y), QPointF(rect.right(), y))

        pts = self._values
        if not pts:
            painter.end()
            return

        lo = min(self._min_val, min(pts))
        hi = max(self._max_val, max(pts), lo + 1.0)
        pad_x = 3.0
        pad_y = 4.0
        usable_w = max(2.0, rect.width() - 2 * pad_x)
        usable_h = max(2.0, rect.height() - 2 * pad_y)

        coords: list[QPointF] = []
        n = len(pts)
        for i, v in enumerate(pts):
            x = rect.left() + pad_x + (usable_w * i / max(1, n - 1)) if n > 1 else rect.right() - pad_x
            norm = max(0.0, min(1.0, (v - lo) / (hi - lo)))
            y = rect.bottom() - pad_y - (norm * usable_h)
            coords.append(QPointF(x, y))

        if len(coords) >= 2:
            fill_path = QPainterPath()
            fill_path.moveTo(coords[0].x(), rect.bottom() - 1.0)
            for pt in coords:
                fill_path.lineTo(pt)
            fill_path.lineTo(coords[-1].x(), rect.bottom() - 1.0)
            fill_path.closeSubpath()

            grad = QLinearGradient(0, rect.top(), 0, rect.bottom())
            top_c = QColor(self._color)
            top_c.setAlpha(75)
            bot_c = QColor(self._color)
            bot_c.setAlpha(6)
            grad.setColorAt(0.0, top_c)
            grad.setColorAt(1.0, bot_c)
            painter.fillPath(fill_path, QBrush(grad))

            line_path = QPainterPath(coords[0])
            for pt in coords[1:]:
                line_path.lineTo(pt)
            painter.setPen(QPen(self._color, 1.6))
            painter.drawPath(line_path)

            # Endpoint dot
            painter.setBrush(self._color)
            painter.setPen(Qt.PenStyle.NoPen)
            painter.drawEllipse(coords[-1], 2.5, 2.5)

        painter.end()


class MetricGaugeCard(QFrame):
    """High-density telemetry card with title, monospace readout, progress bar, and sparkline."""

    def __init__(self, title: str, accent: str = ACCENT_CYAN, parent: QWidget | None = None):
        super().__init__(parent)
        self.setObjectName("Card")
        self._accent = accent
        lay = QVBoxLayout(self)
        lay.setContentsMargins(10, 8, 10, 8)
        lay.setSpacing(5)

        top = QHBoxLayout()
        self.title_lbl = QLabel(title.upper())
        self.title_lbl.setObjectName("SectionHeader")
        self.title_lbl.setStyleSheet(f"color: {TEXT_MUTED}; font-size: 10px; font-weight: 700; letter-spacing: 0.8px;")
        self.value_lbl = QLabel("0.0%")
        self.value_lbl.setObjectName("MonoValue")
        top.addWidget(self.title_lbl)
        top.addStretch(1)
        top.addWidget(self.value_lbl)
        lay.addLayout(top)

        self.sub_lbl = QLabel("awaiting telemetry")
        self.sub_lbl.setObjectName("Muted")
        lay.addWidget(self.sub_lbl)

        self.bar = QProgressBar()
        self.bar.setRange(0, 100)
        self.bar.setValue(0)
        self.bar.setTextVisible(False)
        self.bar.setFixedHeight(6)
        self.bar.setStyleSheet(
            f"QProgressBar {{ background-color: #0B0D12; border: 1px solid {BORDER}; border-radius: 2px; }}"
            f"QProgressBar::chunk {{ background-color: {accent}; }}"
        )
        lay.addWidget(self.bar)

        self.spark = SparklineWidget(color=accent)
        lay.addWidget(self.spark)

    def update_metric(self, pct: float, value_text: str, sub_text: str = "") -> None:
        clamped = max(0, min(100, int(round(pct))))
        self.value_lbl.setText(value_text)
        if sub_text:
            self.sub_lbl.setText(sub_text)
        color = ACCENT_CRIMSON if clamped >= 90 else (STATUS_AMBER if clamped >= 75 else self._accent)
        self.bar.setStyleSheet(
            f"QProgressBar {{ background-color: #0B0D12; border: 1px solid {BORDER}; border-radius: 2px; }}"
            f"QProgressBar::chunk {{ background-color: {color}; }}"
        )
        self.bar.setValue(clamped)
        self.spark.set_color(color)
        self.spark.push_value(pct)


# ------------------------------------------------------------------ Interactive Topology / Entity Graph
class _GraphEdgeItem(QGraphicsItem):
    def __init__(self, src: "_GraphNodeItem", dst: "_GraphNodeItem", label: str = ""):
        super().__init__()
        self.src = src
        self.dst = dst
        self.label = label
        self.setZValue(1)

    def boundingRect(self) -> QRectF:  # noqa: N802
        p1 = self.src.pos()
        p2 = self.dst.pos()
        return QRectF(p1, p2).normalized().adjusted(-40, -40, 40, 40)

    def recompute(self) -> None:
        self.prepareGeometryChange()
        self.update()

    def paint(self, painter: QPainter, _option: Any, _widget: Any = None) -> None:
        p1 = self.src.pos()
        p2 = self.dst.pos()
        dx = p2.x() - p1.x()
        dy = p2.y() - p1.y()
        dist = math.hypot(dx, dy)
        if dist < 4.0:
            return

        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(QPen(QColor("#384052"), 1.5))
        painter.drawLine(p1, p2)

        # Directional arrowhead near target node perimeter (radius ~26)
        ux, uy = dx / dist, dy / dist
        tip = QPointF(p2.x() - ux * 28.0, p2.y() - uy * 28.0)
        arrow_len = 8.0
        left = QPointF(tip.x() - ux * arrow_len - uy * 4.5, tip.y() - uy * arrow_len + ux * 4.5)
        right = QPointF(tip.x() - ux * arrow_len + uy * 4.5, tip.y() - uy * arrow_len - ux * 4.5)
        painter.setBrush(QColor(ACCENT_CYAN))
        painter.setPen(Qt.PenStyle.NoPen)
        painter.drawPolygon(QPolygonF([tip, left, right]))

        if self.label:
            mid = QPointF((p1.x() + p2.x()) / 2.0, (p1.y() + p2.y()) / 2.0)
            painter.setFont(mono_font(8))
            painter.setPen(QColor(TEXT_MUTED))
            painter.drawText(QRectF(mid.x() - 60, mid.y() - 12, 120, 18), Qt.AlignmentFlag.AlignCenter, self.label[:24])


class _GraphNodeItem(QGraphicsObject):
    clicked = Signal(dict)

    KIND_COLORS: dict[str, str] = {
        "gateway": ACCENT_CRIMSON,
        "router": ACCENT_CRIMSON,
        "firewall": ACCENT_CRIMSON,
        "vm": ACCENT_CYAN,
        "host": ACCENT_CYAN,
        "server": STATUS_GREEN,
        "domain": ACCENT_CYAN,
        "ip": STATUS_GREEN,
        "person": STATUS_AMBER,
        "email": STATUS_AMBER,
        "org": "#A78BFA",
    }

    def __init__(self, node_data: dict[str, Any]):
        super().__init__()
        self.node_data = node_data
        self.edges: list[_GraphEdgeItem] = []
        self.setFlag(QGraphicsItem.GraphicsItemFlag.ItemIsMovable, True)
        self.setFlag(QGraphicsItem.GraphicsItemFlag.ItemIsSelectable, True)
        self.setFlag(QGraphicsItem.GraphicsItemFlag.ItemSendsGeometryChanges, True)
        self.setZValue(2)

    def boundingRect(self) -> QRectF:  # noqa: N802
        return QRectF(-68, -32, 136, 64)

    def itemChange(self, change: QGraphicsItem.GraphicsItemChange, value: Any) -> Any:  # noqa: N802
        if change == QGraphicsItem.GraphicsItemChange.ItemPositionHasChanged:
            for e in self.edges:
                e.recompute()
        return super().itemChange(change, value)

    def mousePressEvent(self, event: Any) -> None:  # noqa: N802
        self.clicked.emit(self.node_data)
        super().mousePressEvent(event)

    def paint(self, painter: QPainter, _option: Any, _widget: Any = None) -> None:
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        kind = str(self.node_data.get("type") or self.node_data.get("kind") or "host").lower()
        accent = QColor(self.KIND_COLORS.get(kind, ACCENT_CYAN))
        selected = self.isSelected()

        box = QRectF(-58, -22, 116, 44)
        painter.setBrush(QColor("#1A1E28" if selected else BG_CARD))
        painter.setPen(QPen(QColor(ACCENT_CRIMSON) if selected else accent, 2.0 if selected else 1.3))
        painter.drawRoundedRect(box, 4.0, 4.0)

        label = str(self.node_data.get("label") or self.node_data.get("name") or self.node_data.get("id") or "?")
        sub = str(self.node_data.get("ip") or self.node_data.get("type") or self.node_data.get("kind") or "")
        painter.setPen(QColor(TEXT_PRIMARY))
        painter.setFont(mono_font(8, bold=True))
        painter.drawText(QRectF(-54, -18, 108, 18), Qt.AlignmentFlag.AlignCenter, label[:16])

        painter.setPen(accent)
        painter.setFont(mono_font(7))
        painter.drawText(QRectF(-54, 1, 108, 16), Qt.AlignmentFlag.AlignCenter, sub[:18])


class InteractiveGraphView(QGraphicsView):
    """Interactive `QGraphicsView` for Network Topology and OSINT Relationship graphs."""

    node_selected = Signal(dict)

    def __init__(self, empty_hint: str = "No graph nodes loaded", parent: QWidget | None = None):
        super().__init__(parent)
        self._scene = QGraphicsScene(self)
        self.setScene(self._scene)
        self._empty_hint = empty_hint
        self.setRenderHint(QPainter.RenderHint.Antialiasing)
        self.setDragMode(QGraphicsView.DragMode.ScrollHandDrag)
        self.setMinimumHeight(240)
        self.setStyleSheet(f"QGraphicsView {{ background-color: #090B0F; border: 1px solid {BORDER}; border-radius: 3px; }}")
        self._draw_empty()

    def _draw_empty(self) -> None:
        self._scene.clear()
        txt = self._scene.addText(self._empty_hint, mono_font(9))
        txt.setDefaultTextColor(QColor(TEXT_MUTED))
        txt.setPos(-90, -12)

    def drawBackground(self, painter: QPainter, rect: QRectF) -> None:  # noqa: N802
        painter.fillRect(rect, QColor("#090B0F"))
        step = 28
        painter.setPen(QPen(QColor("#121620"), 1.0))
        left = int(rect.left()) - (int(rect.left()) % step)
        top = int(rect.top()) - (int(rect.top()) % step)
        x = left
        while x < rect.right():
            painter.drawLine(x, int(rect.top()), x, int(rect.bottom()))
            x += step
        y = top
        while y < rect.bottom():
            painter.drawLine(int(rect.left()), y, int(rect.right()), y)
            y += step

    def wheelEvent(self, event: Any) -> None:  # noqa: N802
        factor = 1.15 if event.angleDelta().y() > 0 else (1.0 / 1.15)
        self.scale(factor, factor)

    def set_graph(self, nodes: list[dict[str, Any]], edges: list[dict[str, Any]]) -> None:
        self._scene.clear()
        if not nodes:
            self._draw_empty()
            return

        node_items: dict[str, _GraphNodeItem] = {}
        n = len(nodes)
        radius = max(110.0, 38.0 * n)
        for idx, raw in enumerate(nodes):
            nid = str(raw.get("id") or raw.get("name") or idx)
            item = _GraphNodeItem(raw)
            if "x" in raw and "y" in raw:
                pos = QPointF(float(raw["x"]), float(raw["y"]))
            elif n == 1:
                pos = QPointF(0.0, 0.0)
            else:
                angle = (2.0 * math.pi * idx) / n - (math.pi / 2.0)
                pos = QPointF(math.cos(angle) * radius, math.sin(angle) * (radius * 0.68))
            item.setPos(pos)
            item.clicked.connect(self.node_selected.emit)
            self._scene.addItem(item)
            node_items[nid] = item

        for raw_edge in edges:
            s_id = str(raw_edge.get("source") or raw_edge.get("from") or "")
            t_id = str(raw_edge.get("target") or raw_edge.get("to") or "")
            lbl = str(raw_edge.get("label") or raw_edge.get("relation") or raw_edge.get("protocol") or "")
            s_item = node_items.get(s_id)
            t_item = node_items.get(t_id)
            if s_item and t_item and s_item is not t_item:
                edge_item = _GraphEdgeItem(s_item, t_item, lbl)
                s_item.edges.append(edge_item)
                t_item.edges.append(edge_item)
                self._scene.addItem(edge_item)

        bounds = self._scene.itemsBoundingRect().adjusted(-60, -50, 60, 50)
        self._scene.setSceneRect(bounds)


def make_view_header(
    title: str,
    subtitle: str,
    *,
    refresh_cb: Callable[[], None] | None = None,
) -> tuple[QHBoxLayout, InlineBanner]:
    """Standardized compact header bar + inline error banner for every workstation view."""
    hdr = QHBoxLayout()
    hdr.setContentsMargins(0, 0, 0, 2)
    title_col = QVBoxLayout()
    title_col.setSpacing(1)
    t_lbl = QLabel(title)
    t_lbl.setObjectName("ViewTitle")
    s_lbl = QLabel(subtitle)
    s_lbl.setObjectName("ViewSubtitle")
    title_col.addWidget(t_lbl)
    title_col.addWidget(s_lbl)
    hdr.addLayout(title_col)
    hdr.addStretch(1)
    if refresh_cb is not None:
        btn = QPushButton("Refresh")
        btn.clicked.connect(refresh_cb)
        hdr.addWidget(btn)
    return hdr, InlineBanner()
