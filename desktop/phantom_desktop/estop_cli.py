"""Standalone zero-GUI emergency stop client (`phantom-estop`).

Designed to work even if the PySide6 workstation window or desktop compositor hangs:
makes a direct local HTTP POST /v1/estop using the bearer token from disk.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import httpx

from .client import default_data_dir, resolve_api_token, resolve_api_url


def trigger_estop(
    reason: str = "operator phantom-estop trigger",
    *,
    api_url: str | None = None,
    data_dir: Path | None = None,
) -> dict:
    dd = data_dir or default_data_dir()
    tok = resolve_api_token(dd)
    if not tok:
        raise RuntimeError(f"API token not found under {dd}")
    url = resolve_api_url(api_url).rstrip("/") + "/v1/estop"
    with httpx.Client(timeout=5.0) as client:
        resp = client.post(url, json={"reason": reason}, headers={"Authorization": f"Bearer {tok}"})
        resp.raise_for_status()
        return resp.json()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="phantom-estop", description="Immediately halt all PHANTOM execution")
    ap.add_argument("--reason", default="operator phantom-estop CLI trigger")
    ap.add_argument("--api-url", default=None)
    ap.add_argument("--data-dir", default=None)
    args = ap.parse_args(argv)
    try:
        out = trigger_estop(
            args.reason,
            api_url=args.api_url,
            data_dir=Path(args.data_dir) if args.data_dir else None,
        )
        print(json.dumps(out))
        return 0
    except Exception as exc:
        print(f"phantom-estop failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
