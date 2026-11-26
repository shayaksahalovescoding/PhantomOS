"""Registry of all 11 PHANTOM OS workstation views."""
from __future__ import annotations

from .base import BaseWorkstationView
from .command_center import CommandCenterView
from .dashboard import DashboardView
from .forensics_view import ForensicsView
from .lab_view import LabView
from .models_view import ModelsView
from .network_view import NetworkView
from .osint_view import OsintView
from .reverse_view import ReverseView
from .settings_view import SettingsView
from .terminal_view import TerminalView
from .tools_view import ToolsView

ALL_VIEW_CLASSES: tuple[type[BaseWorkstationView], ...] = (
    DashboardView,
    CommandCenterView,
    TerminalView,
    ToolsView,
    NetworkView,
    ForensicsView,
    ReverseView,
    OsintView,
    ModelsView,
    LabView,
    SettingsView,
)

__all__ = [
    "ALL_VIEW_CLASSES",
    "BaseWorkstationView",
    "CommandCenterView",
    "DashboardView",
    "ForensicsView",
    "LabView",
    "ModelsView",
    "NetworkView",
    "OsintView",
    "ReverseView",
    "SettingsView",
    "TerminalView",
    "ToolsView",
]
