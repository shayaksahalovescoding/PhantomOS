"""API token handling: random 256-bit token stored 0600 under the data dir; constant-time compare."""
from __future__ import annotations

import os
import secrets
import stat
from pathlib import Path

from .errors import AuthError


def load_or_create_token(path: Path) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_file():
        tok = path.read_text(encoding="ascii").strip()
        if len(tok) >= 32:
            return tok
    tok = secrets.token_urlsafe(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as f:
        f.write(tok + "\n")
    try:
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass
    return tok


def check_token(presented: str | None, expected: str) -> None:
    if not presented or not secrets.compare_digest(presented.encode(), expected.encode()):
        raise AuthError("invalid or missing API token")


def parse_bearer(header: str | None) -> str | None:
    if not header:
        return None
    parts = header.split(None, 1)
    if len(parts) == 2 and parts[0].lower() == "bearer":
        return parts[1].strip()
    return None
