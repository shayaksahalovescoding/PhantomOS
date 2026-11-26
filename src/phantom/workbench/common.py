"""Shared workbench security helpers: path confinement, evidence resolution, and untrusted fencing."""
from __future__ import annotations

import math
from pathlib import Path
from typing import Iterable

from ..core.errors import NotFound, PolicyDenied, ValidationFailed
from ..core.services import Services


def fence_untrusted(source: str, content: str, max_chars: int = 12000) -> str:
    """Wrap untrusted file/tool/command data so LLM prompts treat it strictly as inert data."""
    clipped = content[:max_chars]
    return (
        f"<untrusted_data source={source!r}>\n"
        f"{clipped}\n"
        f"</untrusted_data>"
    )


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    total = len(data)
    ent = 0.0
    for c in counts:
        if c:
            p = c / total
            ent -= p * math.log2(p)
    return round(ent, 4)


def default_allowed_roots(svc: Services, extra_roots: Iterable[Path] | None = None) -> list[Path]:
    roots = [svc.config.evidence_dir.resolve(), svc.config.workdir.resolve()]
    if extra_roots:
        for r in extra_roots:
            roots.append(Path(r).resolve())
    return roots


def _check_no_symlink_escape(candidate: Path, allowed_roots: list[Path]) -> Path:
    resolved = candidate.resolve()
    if not any(resolved == root or resolved.is_relative_to(root) for root in allowed_roots):
        raise PolicyDenied(f"path escapes confined workbench roots: {candidate}")
    # Also walk intermediate components from matching root to block sneaky symlink hops
    for root in allowed_roots:
        if resolved == root or resolved.is_relative_to(root):
            try:
                rel = candidate.absolute().relative_to(root)
                cur = root
                for part in rel.parts:
                    cur = cur / part
                    if cur.is_symlink():
                        link_target = cur.resolve()
                        if not any(link_target == r or link_target.is_relative_to(r) for r in allowed_roots):
                            raise PolicyDenied(f"symlink escape blocked: {cur}")
            except ValueError:
                # candidate was specified via another alias; check candidate itself if symlink
                if candidate.is_symlink():
                    link_target = candidate.resolve()
                    if not any(link_target == r or link_target.is_relative_to(r) for r in allowed_roots):
                        raise PolicyDenied(f"symlink escape blocked: {candidate}")
    return resolved


def resolve_confined_path(
    svc: Services,
    *,
    path: str | Path | None = None,
    evidence_id: str | None = None,
    extra_roots: Iterable[Path] | None = None,
    must_exist: bool = True,
    allow_dir: bool = False,
) -> Path:
    """Resolve an artifact by `evidence_id` or confined `path`, blocking traversal and symlink escapes."""
    roots = default_allowed_roots(svc, extra_roots)

    if evidence_id:
        ev = svc.extra.get("evidence")
        if ev is not None and hasattr(ev, "path_of"):
            ev_path = ev.path_of(evidence_id)
            if not ev_path:
                raise NotFound(f"evidence not found: {evidence_id}")
            resolved = _check_no_symlink_escape(Path(ev_path), [*roots, Path(ev_path).resolve().parent])
            if must_exist and not resolved.exists():
                raise NotFound(f"evidence backing file missing: {evidence_id}")
            if not allow_dir and resolved.is_dir():
                raise ValidationFailed("expected a file, got directory")
            return resolved
        # Fallback lookup in evidence_dir by filename prefix/match if EvidenceStore isn't wired
        direct = svc.config.evidence_dir / evidence_id
        if direct.is_file() and not direct.is_symlink():
            return _check_no_symlink_escape(direct, roots)
        raise NotFound(f"evidence store unavailable or evidence not found: {evidence_id}")

    if path is None or str(path).strip() == "":
        raise ValidationFailed("either 'path' or 'evidence_id' is required")

    raw_str = str(path).strip()
    if "\x00" in raw_str:
        raise ValidationFailed("null byte in path")

    raw_path = Path(raw_str)
    if ".." in raw_path.parts:
        raise PolicyDenied(f"path traversal ('..') is forbidden: {raw_str}")

    candidate = raw_path if raw_path.is_absolute() else (svc.config.evidence_dir / raw_path)
    if candidate.is_symlink():
        # Explicitly verify symlink target stays inside allowed roots
        _check_no_symlink_escape(candidate, roots)
    resolved = _check_no_symlink_escape(candidate, roots)

    if must_exist and not resolved.exists():
        raise NotFound(f"artifact path not found: {raw_str}")
    if must_exist and not allow_dir and resolved.is_dir():
        raise ValidationFailed(f"expected regular file, got directory: {raw_str}")
    return resolved
