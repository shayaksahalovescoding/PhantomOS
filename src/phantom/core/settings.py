"""Runtime settings overlay (user-changeable, validated whitelist). Scope/policy content is NOT a setting."""
from __future__ import annotations

import json
from typing import Any

from .db import Database
from .errors import ValidationFailed
from .types import AutonomyLevel

_SCHEMA = ["CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL DEFAULT (datetime('now')))"]

# key -> validator(value) -> normalized value
_VALIDATORS: dict[str, Any] = {
    "autonomy_default": lambda v: AutonomyLevel(v).value,
    "allow_online_sync": lambda v: _bool(v),
    "model_keep_alive": lambda v: _keepalive(v),
    "voice_enabled": lambda v: _bool(v),
    "telemetry_interval_s": lambda v: _intrange(v, 1, 60),
}


def _bool(v: Any) -> bool:
    if isinstance(v, bool):
        return v
    raise ValidationFailed("expected boolean")


def _intrange(v: Any, lo: int, hi: int) -> int:
    if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
        raise ValidationFailed(f"expected integer in [{lo},{hi}]")
    return v


def _keepalive(v: Any) -> str:
    import re

    if isinstance(v, str) and re.fullmatch(r"\d{1,4}[smh]", v):
        return v
    raise ValidationFailed("expected duration like 30s, 5m, 1h")


class SettingsStore:
    def __init__(self, db: Database):
        self.db = db
        db.migrate("settings", _SCHEMA)

    def get_all(self) -> dict[str, Any]:
        return {r["key"]: json.loads(r["value"]) for r in self.db.query("SELECT key, value FROM settings")}

    def get(self, key: str, default: Any = None) -> Any:
        r = self.db.one("SELECT value FROM settings WHERE key=?", (key,))
        return json.loads(r["value"]) if r else default

    def put(self, key: str, value: Any) -> Any:
        if key not in _VALIDATORS:
            raise ValidationFailed(f"unknown or protected setting: {key}")
        try:
            norm = _VALIDATORS[key](value)
        except ValueError as e:
            raise ValidationFailed(str(e)) from e
        with self.db.tx() as c:
            c.execute(
                "INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=datetime('now')",
                (key, json.dumps(norm)),
            )
        return norm

    @staticmethod
    def allowed_keys() -> list[str]:
        return sorted(_VALIDATORS)
