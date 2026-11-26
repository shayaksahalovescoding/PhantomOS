"""Production entrypoint (`phantom-api`) wiring all 12 PHANTOM modules into FastAPI + Uvicorn."""
from __future__ import annotations

import argparse
import sys

import uvicorn

from ..core.config import load_config
from ..core.logging import get_logger, setup_logging
from ..core.services import Services, build_core_services
from ..core.settings import SettingsStore
from .app import create_app


def wire_services(svc: Services) -> None:
    """Instantiate and register every available backend module on Services."""
    log = get_logger("api.main")
    svc.register("settings", SettingsStore(svc.db))

    builders: list[tuple[str, str, str]] = [
        ("evidence", "phantom.evidence.api", "build_evidence_store"),
        ("registry", "phantom.registry.registry", "build_tool_registry"),
        ("executor", "phantom.executor.ipc", "build_executor"),
        ("policy", "phantom.policy.engine", "build_policy_engine"),
        ("models", "phantom.models.router", "build_model_router"),
        ("memory", "phantom.memory.api", "build_memory_store"),
        ("intelligence", "phantom.intelligence.api", "build_intelligence_center"),
        ("reporting", "phantom.reporting.service", "build_reporting"),
        ("lab", "phantom.lab.manager", "build_lab_manager"),
        ("orchestrator", "phantom.orchestrator.api", "build_orchestrator"),
        ("workbench", "phantom.workbench.api", "build_workbench"),
        ("monitor", "phantom.monitor.service", "build_monitor"),
        ("voice", "phantom.voice.api", "build_voice"),
    ]
    import importlib

    for name, mod_path, fn_name in builders:
        try:
            mod = importlib.import_module(mod_path)
            getattr(mod, fn_name)(svc)
        except Exception as exc:
            log.warning("optional service builder degraded", extra={"ctx": {"service": name, "error": str(exc)}})


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="phantom-api", description="PHANTOM OS Backend Service")
    ap.add_argument("--config", default=None)
    ap.add_argument("--host", default=None)
    ap.add_argument("--port", type=int, default=None)
    args = ap.parse_args(argv)

    overrides = {}
    if args.host:
        overrides["api_host"] = args.host
    if args.port:
        overrides["api_port"] = args.port
    cfg = load_config(args.config, **overrides)
    setup_logging(cfg.log_level)

    svc = build_core_services(cfg)
    wire_services(svc)
    app = create_app(svc)
    uvicorn.run(app, host=cfg.api_host, port=cfg.api_port, log_level=cfg.log_level.lower())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
