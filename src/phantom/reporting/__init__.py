"""PHANTOM reporting package: evidence-backed finding correlation and multi-format reports."""
from .api import make_router
from .renderer import render_html, render_json, render_markdown
from .service import ReportService, build_reporting

__all__ = [
    "ReportService",
    "build_reporting",
    "make_router",
    "render_html",
    "render_json",
    "render_markdown",
]
