"""Deterministic argument validator and argv builder from ToolSpec.

No shell interpolation, ever. Rejects unknown args, option-injection ('-...'), path escapes,
symlink escapes, control bytes, and invalid types.
"""
from __future__ import annotations

import ipaddress
import os
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from ..core.errors import ValidationFailed
from ..core.toolspec import ArgSpec, ArgType, ToolSpec
from .scope import extract_target_token

_DEFAULT_STRING_RE = re.compile(r"^[A-Za-z0-9_.:/@,+= -]{1,256}$")
_PORTSPEC_RE = re.compile(r"^\d{1,5}(?:-\d{1,5})?(?:,\d{1,5}(?:-\d{1,5})?)*$")
_SAFE_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9._:/\[\]-]{1,255}$")
_UNC_OR_DEV_RE = re.compile(r"^(?:\\\\|//|\\\\\?\\|/dev/(?!null$))", re.IGNORECASE)


def _check_no_control(s: str, name: str) -> None:
    for ch in s:
        if ord(ch) < 0x20 or ord(ch) == 0x7F:
            raise ValidationFailed(f"argument '{name}' contains prohibited control character")


def _validate_path(raw: str, *, name: str, allowed_roots: list[str], write_mode: bool) -> str:
    s = raw.strip()
    _check_no_control(s, name)
    if not s or _UNC_OR_DEV_RE.match(s):
        raise ValidationFailed(f"prohibited path form in '{name}': {raw!r}")
    p = Path(s)
    if ".." in p.parts:
        raise ValidationFailed(f"path traversal ('..') prohibited in '{name}': {raw!r}")
    if not allowed_roots:
        raise ValidationFailed(f"no allowed filesystem roots configured for '{name}'")
    try:
        resolved = p.resolve(strict=False)
    except OSError as e:
        raise ValidationFailed(f"cannot resolve path '{raw}': {e}") from e

    # Symlink escape check: reject if the explicit leaf or parent symlink resolves outside allowed_roots
    roots_resolved = []
    for r in allowed_roots:
        try:
            roots_resolved.append(Path(r).resolve(strict=False))
        except OSError:
            continue
    if not any(resolved.is_relative_to(root) for root in roots_resolved):
        raise ValidationFailed(f"path '{resolved}' escapes allowed roots for '{name}'")
    if not write_mode and p.is_symlink():
        target_res = p.resolve(strict=False)
        if not any(target_res.is_relative_to(root) for root in roots_resolved):
            raise ValidationFailed(f"symlink '{raw}' escapes allowed roots")
    return str(resolved)


def _validate_scalar(spec: ArgSpec, raw: Any, *, read_roots: list[str], write_roots: list[str]) -> str | None:
    if spec.type == ArgType.BOOL:
        if not isinstance(raw, bool):
            raise ValidationFailed(f"argument '{spec.name}' must be boolean")
        return None  # caller handles flag emission

    if raw is None:
        raise ValidationFailed(f"argument '{spec.name}' cannot be null")

    if spec.type == ArgType.INT:
        if isinstance(raw, bool) or not isinstance(raw, int):
            raise ValidationFailed(f"argument '{spec.name}' must be int")
        if spec.min is not None and raw < spec.min:
            raise ValidationFailed(f"argument '{spec.name}' below min {spec.min}")
        if spec.max is not None and raw > spec.max:
            raise ValidationFailed(f"argument '{spec.name}' above max {spec.max}")
        return str(raw)

    if spec.type == ArgType.PORT:
        if isinstance(raw, bool) or not isinstance(raw, int) or not (1 <= raw <= 65535):
            raise ValidationFailed(f"argument '{spec.name}' must be TCP/UDP port 1..65535")
        return str(raw)

    s = str(raw).strip()
    _check_no_control(s, spec.name)
    if not s:
        raise ValidationFailed(f"argument '{spec.name}' cannot be empty")
    if s.startswith("-"):
        raise ValidationFailed(f"option injection blocked on '{spec.name}': leading '-' prohibited")

    if spec.type == ArgType.ENUM:
        if s not in spec.choices:
            raise ValidationFailed(f"argument '{spec.name}' must be one of {spec.choices}")
        return s

    if spec.type == ArgType.PORTSPEC:
        if not _PORTSPEC_RE.fullmatch(s):
            raise ValidationFailed(f"invalid portspec in '{spec.name}': {s!r}")
        for part in s.split(","):
            if "-" in part:
                a, b = (int(x) for x in part.split("-", 1))
                if not (1 <= a <= b <= 65535):
                    raise ValidationFailed(f"invalid port range in '{spec.name}': {part}")
            else:
                p = int(part)
                if not (1 <= p <= 65535):
                    raise ValidationFailed(f"invalid port in '{spec.name}': {p}")
        return s

    if spec.type == ArgType.HOST:
        tok = extract_target_token(s)
        if not _SAFE_HOSTNAME_RE.fullmatch(tok):
            raise ValidationFailed(f"invalid host in '{spec.name}': {s!r}")
        return tok

    if spec.type == ArgType.CIDR:
        try:
            net = ipaddress.ip_network(s, strict=False)
        except ValueError as e:
            raise ValidationFailed(f"invalid CIDR in '{spec.name}': {e}") from e
        return str(net)

    if spec.type == ArgType.URL:
        extract_target_token(s)
        parsed = urlparse(s)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
            raise ValidationFailed(f"invalid http/https URL in '{spec.name}'")
        return s

    if spec.type == ArgType.PATH_READ:
        return _validate_path(s, name=spec.name, allowed_roots=read_roots, write_mode=False)

    if spec.type == ArgType.PATH_WRITE:
        return _validate_path(s, name=spec.name, allowed_roots=write_roots, write_mode=True)

    # STRING
    pat = re.compile(spec.pattern) if spec.pattern else _DEFAULT_STRING_RE
    if not pat.fullmatch(s):
        raise ValidationFailed(f"argument '{spec.name}' failed pattern check")
    if any(bad in s for bad in ("$(", "`", "\x00")):
        raise ValidationFailed(f"argument '{spec.name}' contains prohibited shell substitution sequence")
    return s


class ArgumentBuilder:
    """Validates proposal args against ToolSpec and builds a shell-free argv."""

    def build(
        self,
        spec: ToolSpec,
        binary_path: str,
        raw_args: dict[str, Any],
        *,
        extra_read_roots: list[str] | None = None,
        write_roots: list[str] | None = None,
    ) -> tuple[list[str], list[str], dict[str, Any]]:
        """Return ``(argv, target_values, normalized_args)``."""
        if not isinstance(raw_args, dict):
            raise ValidationFailed("proposal.args must be an object")

        arg_map = {a.name: a for a in spec.args}
        unknown = set(raw_args.keys()) - set(arg_map.keys())
        if unknown:
            raise ValidationFailed(f"unknown argument(s) for {spec.name}: {sorted(unknown)}")

        read_roots = list(spec.profile.allow_read) + (extra_read_roots or [])
        w_roots = list(spec.profile.allow_write) + (write_roots or [])

        flag_argv: list[str] = []
        pos_argv: list[str] = []
        targets: list[str] = []
        normalized: dict[str, Any] = {}

        for a in spec.args:
            if a.name in raw_args:
                val = raw_args[a.name]
            elif a.default is not None:
                val = a.default
            elif a.required:
                raise ValidationFailed(f"missing required argument '{a.name}' for {spec.name}")
            else:
                continue

            if a.type == ArgType.BOOL:
                bval = bool(val)
                if not isinstance(val, bool):
                    raise ValidationFailed(f"argument '{a.name}' must be boolean")
                normalized[a.name] = bval
                if bval and a.flag:
                    flag_argv.append(a.flag)
                continue

            items = val if (a.repeatable and isinstance(val, list)) else [val]
            if not a.repeatable and isinstance(val, list):
                raise ValidationFailed(f"argument '{a.name}' is not repeatable")

            norm_items: list[str] = []
            for item in items:
                sval = _validate_scalar(a, item, read_roots=read_roots, write_roots=w_roots)
                assert sval is not None
                norm_items.append(sval)
                if a.is_target:
                    targets.append(sval)
                if a.positional:
                    pos_argv.append(sval)
                elif a.flag:
                    if a.joiner is not None:
                        flag_argv.append(f"{a.flag}{a.joiner}{sval}")
                    else:
                        flag_argv.extend([a.flag, sval])

            normalized[a.name] = norm_items if (a.repeatable and isinstance(val, list)) else norm_items[0]

        argv = [binary_path, *spec.fixed_args, *flag_argv]
        if pos_argv:
            if spec.arg_terminator and "--" not in argv:
                argv.append("--")
            argv.extend(pos_argv)
        return argv, targets, normalized
