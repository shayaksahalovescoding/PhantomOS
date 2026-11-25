"""Service container: explicit wiring, no globals. Components receive what they need via constructors."""
from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Any

from .audit import AuditLog
from .auth import load_or_create_token
from .config import PhantomConfig
from .db import Database
from .events import EventBus


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:16]}"


@dataclass
class Services:
    config: PhantomConfig
    db: Database
    audit: AuditLog
    events: EventBus
    api_token: str
    extra: dict[str, Any] = field(default_factory=dict)  # name -> component, registered by each module

    def register(self, name: str, component: Any) -> None:
        self.extra[name] = component

    def get(self, name: str) -> Any:
        try:
            return self.extra[name]
        except KeyError:
            raise KeyError(f"service '{name}' is not available") from None

    def has(self, name: str) -> bool:
        return name in self.extra


def build_core_services(config: PhantomConfig) -> Services:
    config.ensure_dirs()
    db = Database(config.db_path)
    key_path = config.data_dir / "audit.key"
    if key_path.exists():
        key = key_path.read_bytes()
    else:
        import os
        import secrets

        key = secrets.token_bytes(32)
        fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(key)
    audit = AuditLog(db, hmac_key=key)
    return Services(config=config, db=db, audit=audit, events=EventBus(), api_token=load_or_create_token(config.token_path))
