"""Human-only CLI helper (`phantom-scope`) for inspecting, validating, and templating scopes."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import yaml

from ..core.config import load_config
from ..core.types import ScopeSpec
from .scope import ScopeLoader

TEMPLATE_YAML = """name: lab-default
authorized_by: operator
assets:
  - 127.0.0.1
  - localhost
ip_ranges:
  - 127.0.0.0/8
  - 10.240.0.0/16
hostnames:
  - localhost
  - "*.lab.local"
excluded: []
permitted_categories:
  - recon
  - network
  - web
  - exploit-lab
  - reverse
  - forensics
  - osint
  - malware
  - wireless
  - research
max_risk: active_safe
network_boundaries:
  - lo
max_concurrency: 2
max_runtime_seconds: 600
require_approval_for: []
lab_only: true
"""


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="phantom-scope", description="Manage human-authored PHANTOM scope YAML files")
    ap.add_argument("--scopes-dir", default=None)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list")
    p_show = sub.add_parser("show")
    p_show.add_argument("name")
    p_val = sub.add_parser("validate")
    p_val.add_argument("path")
    p_tpl = sub.add_parser("init-lab-template")
    p_tpl.add_argument("path")

    args = ap.parse_args(argv)
    cfg = load_config()
    sdir = Path(args.scopes_dir) if args.scopes_dir else cfg.scopes_dir
    loader = ScopeLoader(sdir)

    if args.cmd == "list":
        for name in loader.list_scopes():
            print(name)
        return 0
    if args.cmd == "show":
        print(json.dumps(loader.load_scope(args.name).model_dump(mode="json"), indent=2))
        return 0
    if args.cmd == "validate":
        p = Path(args.path)
        raw = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
        spec = ScopeSpec(**raw)
        print(f"OK: {spec.name} (authorized_by={spec.authorized_by}, lab_only={spec.lab_only})")
        return 0
    if args.cmd == "init-lab-template":
        p = Path(args.path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(TEMPLATE_YAML, encoding="utf-8", newline="\n")
        print(f"Wrote template scope: {p}")
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
