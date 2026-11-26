"""Scope loader, strict target validation, and DNS re-verification."""
from __future__ import annotations

import fnmatch
import ipaddress
import re
import socket
from collections.abc import Callable, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml

from ..core.db import Database
from ..core.errors import NotFound, ValidationFailed
from ..core.types import ScopeSpec

_POLICY_SCHEMA = [
    """
    CREATE TABLE IF NOT EXISTS policy_state(
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL,
        updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS policy_approvals(
        id TEXT PRIMARY KEY,
        task_id TEXT NOT NULL,
        step_id TEXT,
        agent TEXT NOT NULL,
        tool TEXT NOT NULL,
        argv_json TEXT NOT NULL,
        target TEXT,
        binding_hash TEXT NOT NULL,
        risk TEXT NOT NULL,
        reasons_json TEXT NOT NULL DEFAULT '[]',
        status TEXT NOT NULL DEFAULT 'pending',
        note TEXT NOT NULL DEFAULT '',
        actor TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        resolved_at TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_policy_approvals_status ON policy_approvals(status);
    CREATE INDEX IF NOT EXISTS idx_policy_approvals_hash ON policy_approvals(binding_hash);
    """
]

ResolverFn = Callable[[str], list[str]]

_OCTAL_OR_HEX_SEG_RE = re.compile(r"^(?:0[0-7]+|0x[0-9a-fA-F]+)$")
_DECIMAL_IP_RE = re.compile(r"^\d{1,12}$")
_HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")


def default_dns_resolver(host: str) -> list[str]:
    infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    ips: list[str] = []
    for info in infos:
        addr = info[4][0]
        if "%" in addr:
            addr = addr.split("%", 1)[0]
        if addr not in ips:
            ips.append(addr)
    return ips


def _normalize_ip(raw: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    s = raw.strip()
    if s.startswith("[") and s.endswith("]"):
        s = s[1:-1]
    if _DECIMAL_IP_RE.fullmatch(s):
        raise ValidationFailed(f"obfuscated integer IP address rejected: {raw!r}")
    # Check octal/hex dotted IPv4 obfuscation (e.g. 0177.0.0.1 or 0x7f.0.0.1)
    if "." in s and ":" not in s:
        segs = s.split(".")
        if all(re.fullmatch(r"(?:0x[0-9a-fA-F]+|[0-9]+)", seg) for seg in segs):
            if len(segs) != 4:
                raise ValidationFailed(f"shorthand IPv4 rejected: {raw!r}")
            for seg in segs:
                if (len(seg) > 1 and seg.startswith("0")) or _OCTAL_OR_HEX_SEG_RE.fullmatch(seg):
                    raise ValidationFailed(f"octal/hex IP segment rejected: {raw!r}")
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def extract_target_token(target: str) -> str:
    """Extract canonical host/IP/CIDR from target or URL, blocking userinfo confusion."""
    s = (target or "").strip()
    if not s:
        raise ValidationFailed("empty target")
    if any(ch in s for ch in ("\x00", "\n", "\r", "\t", " ")):
        raise ValidationFailed("control characters or whitespace in target")

    if "://" in s:
        parsed = urlparse(s)
        if parsed.scheme.lower() not in {"http", "https"}:
            raise ValidationFailed(f"unsupported URL scheme: {parsed.scheme}")
        if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
            raise ValidationFailed("URL userinfo ('@') is prohibited to prevent host-confusion bypass")
        if not parsed.hostname:
            raise ValidationFailed("URL missing hostname")
        return parsed.hostname.rstrip(".").lower()

    if "@" in s:
        raise ValidationFailed("unexpected '@' in target")

    # Strip trailing :port on IPv4 or hostname (not bare IPv6)
    if s.startswith("["):
        end = s.find("]")
        if end == -1:
            raise ValidationFailed("malformed bracketed IPv6 target")
        return s[1:end]
    if "/" in s:
        # Must parse cleanly as CIDR
        try:
            net = ipaddress.ip_network(s, strict=False)
            return str(net)
        except ValueError as e:
            raise ValidationFailed(f"invalid CIDR target {target!r}: {e}") from e
    if s.count(":") == 1:
        host_part, port_part = s.rsplit(":", 1)
        if port_part.isdigit():
            s = host_part
    return s.rstrip(".").lower()


def _is_lab_address(ip: ipaddress.IPv4Address | ipaddress.IPv6Address, lab_nets: Sequence[ipaddress.IPv4Network | ipaddress.IPv6Network]) -> bool:
    if ip.is_loopback or ip.is_private or ip.is_link_local:
        return True
    return any(ip in net for net in lab_nets)


class ScopeLoader:
    """Loads human-authored ScopeSpec YAML files from disk and persists active scope selection."""

    def __init__(self, scopes_dir: Path, db: Database | None = None):
        self.scopes_dir = Path(scopes_dir)
        self.db = db
        if self.db is not None:
            self.db.migrate("policy", _POLICY_SCHEMA)

    def list_scopes(self) -> list[str]:
        if not self.scopes_dir.is_dir():
            return []
        names: list[str] = []
        for p in sorted(self.scopes_dir.iterdir()):
            if p.is_file() and not p.is_symlink() and p.suffix.lower() in {".yaml", ".yml"}:
                names.append(p.stem)
        return names

    def load_scope(self, name: str) -> ScopeSpec:
        if not re.fullmatch(r"[A-Za-z0-9._-]+", name or ""):
            raise ValidationFailed(f"invalid scope name: {name!r}")
        for ext in (".yaml", ".yml"):
            p = self.scopes_dir / f"{name}{ext}"
            if p.exists():
                if p.is_symlink() or not p.is_file():
                    raise ValidationFailed(f"scope file must be a regular non-symlink file: {p}")
                raw = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
                spec = ScopeSpec(**raw)
                return spec
        raise NotFound(f"scope '{name}' not found under {self.scopes_dir}")

    def active_scope_name(self) -> str | None:
        if self.db is None:
            return None
        r = self.db.one("SELECT value FROM policy_state WHERE key='active_scope'")
        return str(r["value"]) if r and r["value"] else None

    def active_scope(self) -> ScopeSpec | None:
        name = self.active_scope_name()
        if not name:
            return None
        try:
            return self.load_scope(name)
        except (NotFound, ValidationFailed):
            return None

    def activate(self, name: str) -> ScopeSpec:
        spec = self.load_scope(name)
        if self.db is not None:
            with self.db.tx() as c:
                c.execute(
                    "INSERT INTO policy_state(key, value) VALUES('active_scope', ?) "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=datetime('now')",
                    (name,),
                )
        return spec


class TargetMatcher:
    """Deterministic target authorization check with obfuscation & DNS-rebinding defense."""

    def __init__(
        self,
        scope: ScopeSpec,
        *,
        resolver: ResolverFn | None = None,
        lab_cidrs: Sequence[str] = (),
        now: datetime | None = None,
    ):
        self.scope = scope
        self.resolver = resolver or default_dns_resolver
        self.now = now or datetime.now(timezone.utc)
        self.lab_nets = [ipaddress.ip_network(c, strict=False) for c in lab_cidrs]
        self._allow_nets, self._allow_hosts = self._compile([*scope.assets, *scope.ip_ranges, *scope.hostnames])
        self._excl_nets, self._excl_hosts = self._compile(scope.excluded)

    @staticmethod
    def _compile(entries: Sequence[str]) -> tuple[list[ipaddress.IPv4Network | ipaddress.IPv6Network], list[str]]:
        nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        hosts: list[str] = []
        for raw in entries:
            s = (raw or "").strip().rstrip(".").lower()
            if not s:
                continue
            try:
                nets.append(ipaddress.ip_network(s, strict=False))
                continue
            except ValueError:
                pass
            hosts.append(s)
        return nets, hosts

    def check_window(self) -> tuple[bool, str]:
        now = self.now
        if self.scope.window_start is not None:
            ws = self.scope.window_start if self.scope.window_start.tzinfo else self.scope.window_start.replace(tzinfo=timezone.utc)
            if now < ws:
                return False, f"outside assessment window (starts {ws.isoformat()})"
        if self.scope.window_end is not None:
            we = self.scope.window_end if self.scope.window_end.tzinfo else self.scope.window_end.replace(tzinfo=timezone.utc)
            if now > we:
                return False, f"assessment window expired ({we.isoformat()})"
        return True, ""

    def _matches_host_patterns(self, host: str, patterns: Sequence[str]) -> bool:
        return any(fnmatch.fnmatchcase(host, pat) for pat in patterns)

    def _is_ip_excluded(self, ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
        return any(ip in net for net in self._excl_nets) or str(ip) in self._excl_hosts

    def _is_ip_allowed(self, ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
        return any(ip in net for net in self._allow_nets) or str(ip) in self._allow_hosts

    def check(self, target: str) -> tuple[bool, list[str]]:
        win_ok, win_reason = self.check_window()
        if not win_ok:
            return False, [win_reason]

        try:
            tok = extract_target_token(target)
        except ValidationFailed as e:
            return False, [str(e)]

        # 1. CIDR target
        if "/" in tok:
            net = ipaddress.ip_network(tok, strict=False)
            if any(net.overlaps(ex) for ex in self._excl_nets):
                return False, [f"CIDR '{tok}' overlaps excluded range"]
            if self.scope.lab_only:
                if not (_is_lab_address(net.network_address, self.lab_nets) and _is_lab_address(net.broadcast_address, self.lab_nets)):
                    return False, [f"CIDR '{tok}' violates lab_only restriction"]
            if not any(net.subnet_of(al) for al in self._allow_nets if type(al) is type(net)):
                return False, [f"CIDR '{tok}' is not within authorized ip_ranges/assets"]
            return True, []

        # 2. Literal IP target
        try:
            ip = _normalize_ip(tok)
        except ValidationFailed as e:
            return False, [str(e)]
        if ip is not None:
            if self._is_ip_excluded(ip):
                return False, [f"target IP '{ip}' is explicitly excluded"]
            if self.scope.lab_only and not _is_lab_address(ip, self.lab_nets):
                return False, [f"target IP '{ip}' is outside lab_only private/loopback/lab networks"]
            if not self._is_ip_allowed(ip):
                return False, [f"target IP '{ip}' is not in authorized scope assets/ip_ranges"]
            return True, []

        # 3. Hostname target
        if not _HOSTNAME_RE.fullmatch(tok):
            return False, [f"invalid hostname target: {tok!r}"]
        if self._matches_host_patterns(tok, self._excl_hosts):
            return False, [f"hostname '{tok}' is explicitly excluded"]

        host_pattern_ok = self._matches_host_patterns(tok, self._allow_hosts)

        # Resolve DNS and re-check EVERY returned IP (blocks DNS rebinding & excluded backend IPs)
        try:
            resolved = self.resolver(tok)
        except Exception as e:
            if not host_pattern_ok:
                return False, [f"hostname '{tok}' not authorized and DNS resolution failed: {e}"]
            return False, [f"DNS resolution failed for '{tok}' (cannot verify resolved IP against exclusions/lab_only): {e}"]

        if not resolved:
            return False, [f"hostname '{tok}' resolved to zero addresses"]

        for r_ip_s in resolved:
            r_ip = _normalize_ip(r_ip_s)
            if r_ip is None:
                return False, [f"invalid resolved IP {r_ip_s!r} for '{tok}'"]
            if self._is_ip_excluded(r_ip):
                return False, [f"hostname '{tok}' resolved to excluded IP '{r_ip}'"]
            if self.scope.lab_only and not _is_lab_address(r_ip, self.lab_nets):
                return False, [f"hostname '{tok}' resolved to non-lab IP '{r_ip}' (lab_only violation)"]
            if not host_pattern_ok and not self._is_ip_allowed(r_ip):
                return False, [f"hostname '{tok}' and resolved IP '{r_ip}' are outside authorized scope"]
        return True, []
