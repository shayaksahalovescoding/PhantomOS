"""Daemon entrypoint (`phantom-executor`) running ExecutorServer on Unix socket."""
from __future__ import annotations

import argparse
import asyncio
import pwd
import signal
from pathlib import Path

from ..core.config import load_config
from ..core.logging import setup_logging
from ..core.services import build_core_services
from .broker import ExecutionBroker
from .ipc import ExecutorServer


async def _serve(config_path: str | None, socket_override: str | None) -> None:
    cfg = load_config(config_path)
    setup_logging(cfg.log_level)
    svc = build_core_services(cfg)
    broker = ExecutionBroker(cfg, audit=svc.audit, events=svc.events)
    sock = socket_override or cfg.executor_socket or "/run/phantom/executor.sock"

    allowed_uids = {0}
    try:
        allowed_uids.add(pwd.getpwnam("phantom").pw_uid)
    except KeyError:
        pass

    server = ExecutorServer(broker, sock, allowed_uids=allowed_uids)
    await server.start()
    stop_ev = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_ev.set)
        except NotImplementedError:
            pass
    await stop_ev.wait()
    await server.stop()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="phantom-executor")
    ap.add_argument("--config", default=None)
    ap.add_argument("--socket", default=None)
    args = ap.parse_args(argv)
    asyncio.run(_serve(args.config, args.socket))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
