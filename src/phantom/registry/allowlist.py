"""Generate the executor-side binary allowlist from verified installed non-GUI catalog tools."""
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from .registry import ToolRegistry


def _sha256_file(path: Path) -> str | None:
    try:
        h = hashlib.sha256()
        with path.open("rb") as f:
            while chunk := f.read(1024 * 1024):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def generate_allowlist(registry: ToolRegistry) -> dict[str, dict[str, Any]]:
    """Return {tool_name: {'path': abs_resolved_path, 'sha256': hex_or_None, 'needs_root': bool}}."""
    out: dict[str, dict[str, Any]] = {}
    for sp in registry.all_specs():
        if sp.gui:
            continue
        st = registry.status(sp.name)
        if not st.installed or not st.path:
            continue
        resolved = Path(st.path).resolve()
        out[sp.name] = {
            "path": str(resolved),
            "raw_path": st.path,
            "sha256": _sha256_file(resolved),
            "needs_root": sp.profile.needs_root,
        }
    return out
