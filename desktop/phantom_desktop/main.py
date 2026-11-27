"""CLI entrypoint for `phantom-desktop` (`phantom_desktop.main:main`).

Supports `--view <slug>`, `--firstboot`, `--firstboot-autostart`, `--api-url`, and `--data-dir`.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from PySide6.QtWidgets import QApplication

from .client import PhantomApiClient, default_data_dir, resolve_api_url
from .firstboot import AiBootstrapDialog, FirstBootWizard, firstboot_marker_path, should_run_ai_bootstrap
from .theme import build_stylesheet, load_phantom_icon
from .window import MainWindow

VALID_VIEWS = (
    "dashboard",
    "command-center",
    "terminal",
    "tools",
    "network",
    "forensics",
    "reverse",
    "osint",
    "models",
    "lab",
    "settings",
)


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="phantom-desktop", description="PHANTOM OS Cybersecurity Workstation GUI")
    p.add_argument("--view", default="dashboard", help=f"Initial view to open ({', '.join(VALID_VIEWS)})")
    p.add_argument("--firstboot", action="store_true", help="Run the First-Boot Readiness Wizard")
    p.add_argument(
        "--firstboot-autostart",
        action="store_true",
        help="Run the First-Boot Wizard only if <data_dir>/firstboot.done does not exist, then exit",
    )
    p.add_argument(
        "--skip-ai-bootstrap",
        action="store_true",
        help="Skip waiting on automatic Ollama + default model provisioning before opening the wizard",
    )
    p.add_argument("--api-url", default=None, help="Override PHANTOM API URL (default http://127.0.0.1:8765)")
    p.add_argument("--data-dir", default=None, help="Override PHANTOM data directory")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    data_dir = Path(args.data_dir) if args.data_dir else default_data_dir()
    marker = firstboot_marker_path(data_dir)

    if args.firstboot_autostart and marker.is_file():
        return 0

    app = QApplication.instance() or QApplication(sys.argv[:1])
    app.setApplicationName("PHANTOM OS")
    app.setStyleSheet(build_stylesheet())
    app.setWindowIcon(load_phantom_icon("phantom", 32))

    client = PhantomApiClient(base_url=resolve_api_url(args.api_url), data_dir=data_dir)

    if args.firstboot or args.firstboot_autostart or not marker.is_file():
        if not args.skip_ai_bootstrap and (args.firstboot_autostart or not marker.is_file()):
            if should_run_ai_bootstrap(client):
                AiBootstrapDialog(client).exec()
        wiz = FirstBootWizard(client, data_dir=data_dir)
        res = wiz.exec()
        if args.firstboot or args.firstboot_autostart:
            client.close()
            return 0 if res else 1

    win = MainWindow(client, initial_view=args.view)
    win.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
