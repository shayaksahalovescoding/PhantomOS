"""SQLite-backed model registry: capabilities, provenance, EWMA telemetry, health, and role overrides."""
from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from ..core.audit import AuditLog
from ..core.db import Database
from ..core.errors import NotFound, ValidationFailed
from ..core.events import EventBus
from ..core.types import ModelRole

log = logging.getLogger(__name__)

_MIGRATIONS = [
    """
    CREATE TABLE models_catalog (
        name TEXT PRIMARY KEY,
        digest TEXT NOT NULL DEFAULT '',
        size_bytes INTEGER NOT NULL DEFAULT 0,
        family TEXT NOT NULL DEFAULT '',
        parameter_size TEXT NOT NULL DEFAULT '',
        parameter_count INTEGER NOT NULL DEFAULT 0,
        quantization TEXT NOT NULL DEFAULT '',
        context_length INTEGER NOT NULL DEFAULT 4096,
        block_count INTEGER NOT NULL DEFAULT 0,
        embedding_length INTEGER NOT NULL DEFAULT 0,
        capabilities TEXT NOT NULL DEFAULT '[]',
        is_cloud INTEGER NOT NULL DEFAULT 0,
        remote_host TEXT NOT NULL DEFAULT '',
        present INTEGER NOT NULL DEFAULT 1,
        first_seen TEXT NOT NULL,
        last_seen TEXT NOT NULL,
        modified_at TEXT NOT NULL DEFAULT '',
        pulled_by_phantom INTEGER NOT NULL DEFAULT 0,
        digest_changed INTEGER NOT NULL DEFAULT 0,
        previous_digest TEXT NOT NULL DEFAULT '',
        health_status TEXT NOT NULL DEFAULT 'unknown',
        health_checked_at TEXT,
        health_latency_ms REAL,
        health_error TEXT NOT NULL DEFAULT '',
        ewma_latency_ms REAL,
        ewma_tps REAL,
        sample_count INTEGER NOT NULL DEFAULT 0,
        failure_count INTEGER NOT NULL DEFAULT 0,
        last_used_at TEXT
    );
    CREATE INDEX idx_models_catalog_present_cloud ON models_catalog(present, is_cloud);

    CREATE TABLE models_routing (
        role TEXT PRIMARY KEY,
        model_name TEXT NOT NULL,
        updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
    """
]

_PARAM_RE = re.compile(r"^\s*([0-9]+(?:\.[0-9]+)?)\s*([KMBTkmbt])?\s*$")
_MULTIPLIERS = {"k": 1_000, "m": 1_000_000, "b": 1_000_000_000, "t": 1_000_000_000_000}
_EWMA_ALPHA = 0.30


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def parse_parameter_count(parameter_size: str | None, explicit_count: int | None = None) -> int:
    if isinstance(explicit_count, int) and explicit_count > 0:
        return explicit_count
    if not parameter_size:
        return 0
    m = _PARAM_RE.match(str(parameter_size))
    if not m:
        return 0
    num = float(m.group(1))
    unit = (m.group(2) or "").lower()
    mult = _MULTIPLIERS.get(unit, 1)
    return int(num * mult)


def is_cloud_model(name: str, metadata: dict[str, Any] | None = None) -> bool:
    """Classify remote/cloud stubs under PHANTOM's local-first policy."""
    lower = name.strip().lower()
    if lower.endswith(":cloud") or ":cloud-" in lower or lower.startswith("cloud/"):
        return True
    if metadata:
        if metadata.get("remote_host") or metadata.get("remote_model"):
            return True
    return False


@dataclass(frozen=True)
class LoadedModelState:
    name: str
    size_bytes: int = 0
    size_vram_bytes: int = 0
    digest: str = ""
    context_length: int = 0
    expires_at: str = ""

    @property
    def vram_mb(self) -> int:
        return int(round(self.size_vram_bytes / (1024 * 1024)))

    @property
    def size_mb(self) -> int:
        return int(round(self.size_bytes / (1024 * 1024)))

    def to_api_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "size": self.size_bytes,
            "vram_mb": self.vram_mb,
            "context_length": self.context_length,
            "expires_at": self.expires_at,
        }


@dataclass(frozen=True)
class ModelRecord:
    name: str
    digest: str = ""
    size_bytes: int = 0
    family: str = ""
    parameter_size: str = ""
    parameter_count: int = 0
    quantization: str = ""
    context_length: int = 4096
    block_count: int = 0
    embedding_length: int = 0
    capabilities: tuple[str, ...] = field(default_factory=tuple)
    is_cloud: bool = False
    remote_host: str = ""
    present: bool = True
    first_seen: str = ""
    last_seen: str = ""
    modified_at: str = ""
    pulled_by_phantom: bool = False
    digest_changed: bool = False
    previous_digest: str = ""
    health_status: str = "unknown"
    health_checked_at: str | None = None
    health_latency_ms: float | None = None
    health_error: str = ""
    ewma_latency_ms: float | None = None
    ewma_tps: float | None = None
    sample_count: int = 0
    failure_count: int = 0
    last_used_at: str | None = None

    @property
    def size_mb(self) -> int:
        return max(1, int(round(self.size_bytes / (1024 * 1024)))) if self.size_bytes > 0 else 0

    @property
    def is_embedding(self) -> bool:
        if "embedding" in self.capabilities:
            return True
        if not self.capabilities and ("embed" in self.family.lower() or "embed" in self.name.lower()):
            return True
        return False

    @property
    def is_generative(self) -> bool:
        if "completion" in self.capabilities:
            return True
        return not self.is_embedding

    def has_capability(self, cap: str) -> bool:
        return cap in self.capabilities

    def to_api_dict(self, loaded_state: LoadedModelState | None = None) -> dict[str, Any]:
        return {
            "name": self.name,
            "size": self.size_bytes,
            "family": self.family,
            "params": self.parameter_size,
            "parameter_count": self.parameter_count,
            "quant": self.quantization,
            "ctx": self.context_length,
            "capabilities": list(self.capabilities),
            "loaded": loaded_state is not None,
            "vram_mb": loaded_state.vram_mb if loaded_state is not None else 0,
            "health": self.health_status,
            "health_latency_ms": round(self.health_latency_ms, 2) if self.health_latency_ms is not None else None,
            "digest": self.digest,
            "digest_changed": self.digest_changed,
            "pulled_by_phantom": self.pulled_by_phantom,
            "first_seen": self.first_seen,
            "ewma_latency_ms": round(self.ewma_latency_ms, 2) if self.ewma_latency_ms is not None else None,
            "ewma_tps": round(self.ewma_tps, 2) if self.ewma_tps is not None else None,
        }


def _row_to_record(r: Any) -> ModelRecord:
    try:
        caps = tuple(json.loads(r["capabilities"] or "[]"))
    except (ValueError, TypeError):
        caps = ()
    return ModelRecord(
        name=r["name"],
        digest=r["digest"],
        size_bytes=int(r["size_bytes"] or 0),
        family=r["family"] or "",
        parameter_size=r["parameter_size"] or "",
        parameter_count=int(r["parameter_count"] or 0),
        quantization=r["quantization"] or "",
        context_length=int(r["context_length"] or 4096),
        block_count=int(r["block_count"] or 0),
        embedding_length=int(r["embedding_length"] or 0),
        capabilities=caps,
        is_cloud=bool(r["is_cloud"]),
        remote_host=r["remote_host"] or "",
        present=bool(r["present"]),
        first_seen=r["first_seen"] or "",
        last_seen=r["last_seen"] or "",
        modified_at=r["modified_at"] or "",
        pulled_by_phantom=bool(r["pulled_by_phantom"]),
        digest_changed=bool(r["digest_changed"]),
        previous_digest=r["previous_digest"] or "",
        health_status=r["health_status"] or "unknown",
        health_checked_at=r["health_checked_at"],
        health_latency_ms=float(r["health_latency_ms"]) if r["health_latency_ms"] is not None else None,
        health_error=r["health_error"] or "",
        ewma_latency_ms=float(r["ewma_latency_ms"]) if r["ewma_latency_ms"] is not None else None,
        ewma_tps=float(r["ewma_tps"]) if r["ewma_tps"] is not None else None,
        sample_count=int(r["sample_count"] or 0),
        failure_count=int(r["failure_count"] or 0),
        last_used_at=r["last_used_at"],
    )


class ModelRegistry:
    """Persistent catalog for discovered Ollama models, provenance, telemetry, and role routing."""

    def __init__(
        self,
        db: Database,
        *,
        events: EventBus | None = None,
        audit: AuditLog | None = None,
    ) -> None:
        self.db = db
        self.events = events
        self.audit = audit
        self.db.migrate("models", _MIGRATIONS)

    def sync_discovered(self, discovered: list[dict[str, Any]]) -> list[ModelRecord]:
        """Upsert discovered model metadata, track provenance/digest changes, and mark absent models."""
        now = _now_iso()
        existing = {
            r["name"]: r
            for r in self.db.query("SELECT * FROM models_catalog")
        }
        seen_names: set[str] = set()
        digest_alerts: list[tuple[str, str, str]] = []

        with self.db.tx() as c:
            for item in discovered:
                name = str(item.get("name") or item.get("model") or "").strip()
                if not name:
                    continue
                seen_names.add(name)
                digest = str(item.get("digest") or "")
                size_bytes = int(item.get("size_bytes") or item.get("size") or 0)
                family = str(item.get("family") or "")
                param_size = str(item.get("parameter_size") or "")
                param_count = parse_parameter_count(param_size, item.get("parameter_count"))
                quant = str(item.get("quantization") or item.get("quantization_level") or "")
                ctx = int(item.get("context_length") or 4096)
                blocks = int(item.get("block_count") or 0)
                emb_len = int(item.get("embedding_length") or 0)
                caps_raw = item.get("capabilities") or []
                caps = list(dict.fromkeys(str(x) for x in caps_raw if x))
                if not caps:
                    if "embed" in family.lower() or "embed" in name.lower():
                        caps = ["embedding"]
                    else:
                        caps = ["completion"]
                cloud = 1 if (item.get("is_cloud") or is_cloud_model(name, item)) else 0
                remote_host = str(item.get("remote_host") or "")
                modified_at = str(item.get("modified_at") or "")
                pulled_flag = 1 if item.get("pulled_by_phantom") else 0

                prev = existing.get(name)
                if prev is None:
                    c.execute(
                        """
                        INSERT INTO models_catalog (
                            name, digest, size_bytes, family, parameter_size, parameter_count,
                            quantization, context_length, block_count, embedding_length,
                            capabilities, is_cloud, remote_host, present, first_seen, last_seen,
                            modified_at, pulled_by_phantom
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?)
                        """,
                        (
                            name,
                            digest,
                            size_bytes,
                            family,
                            param_size,
                            param_count,
                            quant,
                            ctx,
                            blocks,
                            emb_len,
                            json.dumps(caps),
                            cloud,
                            remote_host,
                            now,
                            now,
                            modified_at,
                            pulled_flag,
                        ),
                    )
                else:
                    old_digest = prev["digest"] or ""
                    changed = bool(prev["digest_changed"])
                    prev_digest = prev["previous_digest"] or ""
                    if old_digest and digest and old_digest != digest:
                        changed = True
                        prev_digest = old_digest
                        digest_alerts.append((name, old_digest, digest))

                    keep_blocks = blocks if blocks > 0 else int(prev["block_count"] or 0)
                    keep_emb = emb_len if emb_len > 0 else int(prev["embedding_length"] or 0)
                    keep_pcount = param_count if param_count > 0 else int(prev["parameter_count"] or 0)
                    keep_pulled = 1 if (prev["pulled_by_phantom"] or pulled_flag) else 0

                    c.execute(
                        """
                        UPDATE models_catalog SET
                            digest=?,
                            size_bytes=?,
                            family=?,
                            parameter_size=?,
                            parameter_count=?,
                            quantization=?,
                            context_length=?,
                            block_count=?,
                            embedding_length=?,
                            capabilities=?,
                            is_cloud=?,
                            remote_host=?,
                            present=1,
                            last_seen=?,
                            modified_at=?,
                            pulled_by_phantom=?,
                            digest_changed=?,
                            previous_digest=?
                        WHERE name=?
                        """,
                        (
                            digest or old_digest,
                            size_bytes,
                            family or prev["family"],
                            param_size or prev["parameter_size"],
                            keep_pcount,
                            quant or prev["quantization"],
                            ctx if ctx > 0 else int(prev["context_length"] or 4096),
                            keep_blocks,
                            keep_emb,
                            json.dumps(caps),
                            cloud,
                            remote_host,
                            now,
                            modified_at or prev["modified_at"],
                            keep_pulled,
                            1 if changed else 0,
                            prev_digest,
                            name,
                        ),
                    )

            for old_name in existing:
                if old_name not in seen_names:
                    c.execute("UPDATE models_catalog SET present=0 WHERE name=?", (old_name,))

        for name, old_d, new_d in digest_alerts:
            log.warning("model digest changed for %s: %s -> %s", name, old_d[:16], new_d[:16])
            if self.events is not None:
                self.events.publish("model.digest_changed", model=name, previous_digest=old_d, digest=new_d)
            if self.audit is not None:
                self.audit.append(
                    "models",
                    "model_digest_changed",
                    name,
                    {"previous_digest": old_d, "digest": new_d},
                )

        return self.list_models(include_cloud=False, only_present=True)

    def mark_pulled_by_phantom(self, name: str, *, digest: str = "") -> None:
        now = _now_iso()
        with self.db.tx() as c:
            row = c.execute("SELECT name FROM models_catalog WHERE name=?", (name,)).fetchone()
            if row is None:
                c.execute(
                    """
                    INSERT INTO models_catalog (name, digest, present, first_seen, last_seen, pulled_by_phantom)
                    VALUES (?, ?, 1, ?, ?, 1)
                    """,
                    (name, digest, now, now),
                )
            else:
                if digest:
                    c.execute(
                        "UPDATE models_catalog SET pulled_by_phantom=1, digest=?, last_seen=?, present=1 WHERE name=?",
                        (digest, now, name),
                    )
                else:
                    c.execute(
                        "UPDATE models_catalog SET pulled_by_phantom=1, last_seen=?, present=1 WHERE name=?",
                        (now, name),
                    )

    def get(self, name: str, *, include_cloud: bool = False, only_present: bool = True) -> ModelRecord | None:
        row = self.db.one("SELECT * FROM models_catalog WHERE name=?", (name,))
        if row is None:
            return None
        rec = _row_to_record(row)
        if only_present and not rec.present:
            return None
        if not include_cloud and rec.is_cloud:
            return None
        return rec

    def require(self, name: str, *, include_cloud: bool = False) -> ModelRecord:
        rec = self.get(name, include_cloud=include_cloud, only_present=True)
        if rec is None:
            raise NotFound(f"model not found: {name}")
        return rec

    def list_models(self, *, include_cloud: bool = False, only_present: bool = True) -> list[ModelRecord]:
        clauses: list[str] = []
        if only_present:
            clauses.append("present=1")
        if not include_cloud:
            clauses.append("is_cloud=0")
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self.db.query(f"SELECT * FROM models_catalog{where} ORDER BY name ASC")
        return [_row_to_record(r) for r in rows]

    def record_health(self, name: str, *, ok: bool, latency_ms: float | None, error: str = "") -> None:
        now = _now_iso()
        status = "healthy" if ok else "unhealthy"
        with self.db.tx() as c:
            c.execute(
                """
                UPDATE models_catalog
                SET health_status=?, health_checked_at=?, health_latency_ms=?, health_error=?
                WHERE name=?
                """,
                (status, now, latency_ms, error if not ok else "", name),
            )

    def record_inference(
        self,
        name: str,
        *,
        latency_ms: float,
        tokens: int = 0,
        eval_duration_ns: int = 0,
        ok: bool = True,
    ) -> None:
        now = _now_iso()
        with self.db.tx() as c:
            row = c.execute(
                "SELECT ewma_latency_ms, ewma_tps, sample_count, failure_count FROM models_catalog WHERE name=?",
                (name,),
            ).fetchone()
            if row is None:
                return
            if not ok:
                c.execute(
                    "UPDATE models_catalog SET failure_count=?, health_status='unhealthy', last_used_at=? WHERE name=?",
                    (int(row["failure_count"] or 0) + 1, now, name),
                )
                return

            prev_lat = row["ewma_latency_ms"]
            new_lat = latency_ms if prev_lat is None else (_EWMA_ALPHA * latency_ms + (1.0 - _EWMA_ALPHA) * float(prev_lat))

            tps: float | None = None
            if tokens > 0 and eval_duration_ns > 0:
                tps = tokens / max(1e-6, eval_duration_ns / 1e9)
            elif tokens > 0 and latency_ms > 0:
                tps = tokens / max(1e-3, latency_ms / 1000.0)

            prev_tps = row["ewma_tps"]
            if tps is not None:
                new_tps = tps if prev_tps is None else (_EWMA_ALPHA * tps + (1.0 - _EWMA_ALPHA) * float(prev_tps))
            else:
                new_tps = float(prev_tps) if prev_tps is not None else None

            c.execute(
                """
                UPDATE models_catalog SET
                    ewma_latency_ms=?,
                    ewma_tps=?,
                    sample_count=?,
                    failure_count=0,
                    health_status=CASE WHEN health_status='unknown' THEN 'healthy' ELSE health_status END,
                    last_used_at=?
                WHERE name=?
                """,
                (new_lat, new_tps, int(row["sample_count"] or 0) + 1, now, name),
            )

    def get_routing(self) -> dict[str, str]:
        rows = self.db.query("SELECT role, model_name FROM models_routing ORDER BY role ASC")
        return {r["role"]: r["model_name"] for r in rows}

    def set_routing(self, overrides: dict[str, str | None]) -> dict[str, str]:
        if not isinstance(overrides, dict):
            raise ValidationFailed("routing payload must be a JSON object mapping role to model name")
        valid_roles = {r.value for r in ModelRole}
        normalized: list[tuple[str, str | None]] = []
        for raw_role, raw_model in overrides.items():
            role = str(raw_role).strip().lower()
            if role not in valid_roles:
                raise ValidationFailed(
                    f"unknown model role '{raw_role}'; expected one of {sorted(valid_roles)}"
                )
            if raw_model is None or (isinstance(raw_model, str) and not raw_model.strip()):
                normalized.append((role, None))
                continue
            if not isinstance(raw_model, str):
                raise ValidationFailed(f"model override for role '{role}' must be a string or null")
            model_name = raw_model.strip()
            if is_cloud_model(model_name):
                raise ValidationFailed(f"cloud model '{model_name}' is not allowed under local-first policy")
            rec = self.get(model_name, include_cloud=True, only_present=False)
            if rec is not None and rec.is_cloud:
                raise ValidationFailed(f"cloud model '{model_name}' is not allowed under local-first policy")
            normalized.append((role, model_name))

        with self.db.tx() as c:
            for role, model_name in normalized:
                if model_name is None:
                    c.execute("DELETE FROM models_routing WHERE role=?", (role,))
                else:
                    c.execute(
                        """
                        INSERT INTO models_routing(role, model_name, updated_at)
                        VALUES (?, ?, datetime('now'))
                        ON CONFLICT(role) DO UPDATE SET model_name=excluded.model_name, updated_at=datetime('now')
                        """,
                        (role, model_name),
                    )
        return self.get_routing()
