"""Tool Intelligence Registry: YAML catalog loader, live binary discovery, verification, and caching."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from ..core.db import Database
from ..core.errors import NotFound, ValidationFailed
from ..core.services import Services
from ..core.toolspec import ArgType, ToolCatalog, ToolSpec, ToolStatus

_SCHEMA = [
    """
    CREATE TABLE IF NOT EXISTS registry_status(
        name TEXT PRIMARY KEY,
        installed INTEGER NOT NULL,
        path TEXT,
        version TEXT,
        verified INTEGER NOT NULL DEFAULT 0,
        detail TEXT NOT NULL DEFAULT '',
        checked_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS registry_docs(
        name TEXT PRIMARY KEY,
        help_text TEXT NOT NULL DEFAULT '',
        captured_at TEXT NOT NULL
    );
    """
]

DEFAULT_CATALOG_DIR = Path(__file__).resolve().parent / "catalog"


@dataclass(frozen=True)
class VerifyOutput:
    returncode: int
    stdout: str
    stderr: str


RunnerFn = Callable[[list[str], int], VerifyOutput]


def default_verify_runner(argv: list[str], timeout_s: int = 8) -> VerifyOutput:
    """Scrubbed-env non-shell runner used solely for VerifySpec version probes."""
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
    }
    if os.name == "nt":
        for k in ("SystemRoot", "WINDIR", "PATHEXT"):
            if k in os.environ:
                env[k] = os.environ[k]
    proc = subprocess.run(
        argv,
        shell=False,
        capture_output=True,
        text=True,
        timeout=timeout_s,
        env=env,
        errors="replace",
        check=False,
    )
    return VerifyOutput(proc.returncode, (proc.stdout or "")[:32_000], (proc.stderr or "")[:16_000])


def _validate_spec_extra(spec: ToolSpec) -> None:
    for r in spec.risk_rules:
        re.compile(r.value_pattern)
    if spec.verify.expect_regex:
        re.compile(spec.verify.expect_regex)
    if spec.verify.version_regex:
        re.compile(spec.verify.version_regex)
    seen_args: set[str] = set()
    for a in spec.args:
        if a.name in seen_args:
            raise ValidationFailed(f"{spec.name}: duplicate arg '{a.name}'")
        seen_args.add(a.name)
        if a.pattern:
            re.compile(a.pattern)
        if a.positional and a.flag:
            raise ValidationFailed(f"{spec.name}.{a.name}: cannot be both positional and flag")
        if not a.positional and not a.flag:
            raise ValidationFailed(f"{spec.name}.{a.name}: non-positional arg must define flag")
        if a.is_target and a.type not in {ArgType.HOST, ArgType.CIDR, ArgType.URL}:
            raise ValidationFailed(f"{spec.name}.{a.name}: is_target arg must be host/cidr/url, got {a.type}")


class ToolRegistry(ToolCatalog):
    """Implements core.toolspec.ToolCatalog backed by YAML specs and SQLite status cache."""

    def __init__(
        self,
        db: Database | None = None,
        *,
        catalog_dir: Path | None = None,
        runner: RunnerFn | None = None,
        which_fn: Callable[[str], str | None] | None = None,
    ):
        self.db = db
        if self.db is not None:
            self.db.migrate("registry", _SCHEMA)
        self.catalog_dir = catalog_dir or DEFAULT_CATALOG_DIR
        self._runner = runner or default_verify_runner
        self._which = which_fn or shutil.which
        self._specs: dict[str, ToolSpec] = {}
        self._status: dict[str, ToolStatus] = {}
        self.load_catalog()
        self._load_cached_status()

    def load_catalog(self) -> None:
        if not self.catalog_dir.is_dir():
            raise ValidationFailed(f"catalog directory not found: {self.catalog_dir}")
        loaded: dict[str, ToolSpec] = {}
        for path in sorted(self.catalog_dir.glob("*.yaml")):
            raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
            entries = raw.get("tools", raw if isinstance(raw, list) else [])
            for item in entries:
                spec = ToolSpec(**item)
                _validate_spec_extra(spec)
                if spec.name in loaded:
                    raise ValidationFailed(f"duplicate tool '{spec.name}' in {path.name}")
                loaded[spec.name] = spec
        self._specs = loaded

    def _load_cached_status(self) -> None:
        if self.db is None:
            return
        for r in self.db.query("SELECT * FROM registry_status"):
            if r["name"] in self._specs:
                self._status[r["name"]] = ToolStatus(
                    name=r["name"],
                    installed=bool(r["installed"]),
                    path=r["path"],
                    version=r["version"],
                    verified=bool(r["verified"]),
                    detail=r["detail"],
                    checked_at=r["checked_at"],
                )

    def _persist_status(self, st: ToolStatus) -> None:
        self._status[st.name] = st
        if self.db is None:
            return
        with self.db.tx() as c:
            c.execute(
                """
                INSERT INTO registry_status(name, installed, path, version, verified, detail, checked_at)
                VALUES(?,?,?,?,?,?,?)
                ON CONFLICT(name) DO UPDATE SET
                    installed=excluded.installed, path=excluded.path, version=excluded.version,
                    verified=excluded.verified, detail=excluded.detail, checked_at=excluded.checked_at
                """,
                (st.name, int(st.installed), st.path, st.version, int(st.verified), st.detail, st.checked_at or ""),
            )

    def spec(self, name: str) -> ToolSpec | None:
        return self._specs.get(name)

    def all_specs(self) -> list[ToolSpec]:
        return [self._specs[k] for k in sorted(self._specs)]

    def resolve_path(self, name: str) -> str | None:
        sp = self._specs.get(name)
        if sp is None:
            return None
        b = sp.binary
        if os.path.isabs(b):
            return b if os.path.isfile(b) else None
        return self._which(b)

    def status(self, name: str) -> ToolStatus:
        if name not in self._specs:
            raise NotFound(f"unknown tool: {name}")
        cached = self._status.get(name)
        if cached is not None:
            return cached
        path = self.resolve_path(name)
        return ToolStatus(
            name=name,
            installed=path is not None,
            path=path,
            version=None,
            verified=False,
            detail="not verified yet" if path else "binary not found in PATH",
            checked_at=datetime.now(timezone.utc).isoformat(),
        )

    def verify(self, name: str) -> ToolStatus:
        sp = self._specs.get(name)
        if sp is None:
            raise NotFound(f"unknown tool: {name}")
        now_s = datetime.now(timezone.utc).isoformat()
        path = self.resolve_path(name)
        if path is None:
            st = ToolStatus(name=name, installed=False, path=None, version=None, verified=False, detail="binary not found", checked_at=now_s)
            self._persist_status(st)
            return st

        # GUI tools should not launch full X11 windows during headless verification unless safe CLI flag
        try:
            out = self._runner([path, *sp.verify.argv], 8)
            combined = (out.stdout + "\n" + out.stderr).strip()
            matched = True
            if sp.verify.expect_regex:
                matched = bool(re.search(sp.verify.expect_regex, combined, re.MULTILINE))
            version: str | None = None
            if sp.verify.version_regex:
                m = re.search(sp.verify.version_regex, combined, re.MULTILINE)
                if m:
                    version = m.group(1) if m.lastindex else m.group(0)
            verified = matched and (out.returncode == 0 or bool(sp.verify.expect_regex and matched))
            detail = "verified" if verified else f"verify output mismatch (rc={out.returncode})"
            st = ToolStatus(name=name, installed=True, path=path, version=version, verified=verified, detail=detail, checked_at=now_s)
        except Exception as e:
            st = ToolStatus(name=name, installed=True, path=path, version=None, verified=False, detail=f"verify error: {e}", checked_at=now_s)
        self._persist_status(st)
        return st

    def refresh(self, *, run_verify: bool = True) -> list[ToolStatus]:
        out: list[ToolStatus] = []
        now_s = datetime.now(timezone.utc).isoformat()
        for sp in self.all_specs():
            if run_verify:
                out.append(self.verify(sp.name))
            else:
                path = self.resolve_path(sp.name)
                st = ToolStatus(
                    name=sp.name,
                    installed=path is not None,
                    path=path,
                    version=None,
                    verified=False,
                    detail="discovered" if path else "not installed",
                    checked_at=now_s,
                )
                self._persist_status(st)
                out.append(st)
        return out

    def available_for_agents(self) -> list[ToolSpec]:
        """Never expose uninstalled or GUI-only tools to autonomous agents."""
        res: list[ToolSpec] = []
        for sp in self.all_specs():
            if sp.gui:
                continue
            if self.status(sp.name).installed:
                res.append(sp)
        return res

    def search(self, *, category: str | None = None, capability: str | None = None, installed: bool | None = None) -> list[dict[str, Any]]:
        rows = []
        for sp in self.all_specs():
            if category and sp.category != category:
                continue
            if capability and capability not in sp.capabilities:
                continue
            st = self.status(sp.name)
            if installed is not None and st.installed != installed:
                continue
            rows.append({"spec": sp.model_dump(mode="json"), "status": st.model_dump(mode="json")})
        return rows

    def explain_context(self, name: str) -> str:
        sp = self._specs.get(name)
        if sp is None:
            raise NotFound(f"unknown tool: {name}")
        st = self.status(name)
        arg_lines = [f"- {a.name} ({a.type.value}, flag={a.flag or 'positional'}, required={a.required}): {a.description}" for a in sp.args]
        return (
            f"Tool: {sp.name} (category={sp.category}, risk={sp.risk.value}, installed={st.installed}, version={st.version or 'unknown'})\n"
            f"Description: {sp.description}\n"
            f"Docs: {sp.docs}\n"
            f"Capabilities: {', '.join(sp.capabilities)}\n"
            f"Arguments:\n" + ("\n".join(arg_lines) if arg_lines else "none")
        )

    def integration_health(self) -> dict[str, Any]:
        all_s = [self.status(sp.name) for sp in self.all_specs()]
        return {
            "total": len(all_s),
            "installed": sum(1 for s in all_s if s.installed),
            "verified": sum(1 for s in all_s if s.verified),
            "missing": [s.name for s in all_s if not s.installed],
        }


def build_tool_registry(svc: Services, *, auto_refresh: bool = False) -> ToolRegistry:
    reg = ToolRegistry(db=svc.db)
    if auto_refresh:
        reg.refresh(run_verify=True)
    svc.register("registry", reg)
    return reg
