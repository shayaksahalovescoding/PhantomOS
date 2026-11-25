"""Append-only, hash-chained audit log.

Tamper evidence: every record commits to the previous record's hash. SQLite triggers reject
UPDATE and DELETE, and ``verify()`` recomputes the whole chain. Optionally HMAC'd with a key kept
outside the database so that rewriting the file (drop trigger, edit, recompute) is detectable.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import threading
from dataclasses import dataclass
from datetime import datetime, timezone

from .db import Database

_SCHEMA = [
    """
    CREATE TABLE audit_log(
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        ts TEXT NOT NULL,
        actor TEXT NOT NULL,
        action TEXT NOT NULL,
        subject TEXT NOT NULL DEFAULT '',
        detail TEXT NOT NULL DEFAULT '{}',
        prev_hash TEXT NOT NULL,
        hash TEXT NOT NULL
    );
    CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit_log
    BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
    CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit_log
    BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
    CREATE INDEX idx_audit_action ON audit_log(action);
    CREATE INDEX idx_audit_subject ON audit_log(subject);
    """
]
GENESIS = "0" * 64


@dataclass(frozen=True)
class AuditRecord:
    seq: int
    ts: str
    actor: str
    action: str
    subject: str
    detail: dict
    hash: str


class AuditLog:
    def __init__(self, db: Database, hmac_key: bytes | None = None):
        self.db = db
        self._key = hmac_key
        self._lock = threading.Lock()
        db.migrate("audit", _SCHEMA)

    def _digest(self, prev: str, ts: str, actor: str, action: str, subject: str, detail: str) -> str:
        msg = "\x1f".join([prev, ts, actor, action, subject, detail]).encode()
        if self._key:
            return hmac.new(self._key, msg, hashlib.sha256).hexdigest()
        return hashlib.sha256(msg).hexdigest()

    def append(self, actor: str, action: str, subject: str = "", detail: dict | None = None) -> AuditRecord:
        detail_s = json.dumps(detail or {}, sort_keys=True, separators=(",", ":"), default=str)
        ts = datetime.now(timezone.utc).isoformat()
        with self._lock, self.db.tx() as c:
            row = c.execute("SELECT hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
            prev = row["hash"] if row else GENESIS
            h = self._digest(prev, ts, actor, action, subject, detail_s)
            cur = c.execute(
                "INSERT INTO audit_log(ts, actor, action, subject, detail, prev_hash, hash) VALUES(?,?,?,?,?,?,?)",
                (ts, actor, action, subject, detail_s, prev, h),
            )
            return AuditRecord(cur.lastrowid, ts, actor, action, subject, json.loads(detail_s), h)

    def verify(self) -> tuple[bool, str | None]:
        prev = GENESIS
        for r in self.db.query("SELECT * FROM audit_log ORDER BY seq"):
            if r["prev_hash"] != prev:
                return False, f"chain break at seq {r['seq']}"
            if self._digest(prev, r["ts"], r["actor"], r["action"], r["subject"], r["detail"]) != r["hash"]:
                return False, f"hash mismatch at seq {r['seq']}"
            prev = r["hash"]
        return True, None

    def tail(self, n: int = 100, action: str | None = None) -> list[AuditRecord]:
        sql = "SELECT * FROM audit_log" + (" WHERE action=?" if action else "") + " ORDER BY seq DESC LIMIT ?"
        params = (action, n) if action else (n,)
        rows = self.db.query(sql, params)
        return [AuditRecord(r["seq"], r["ts"], r["actor"], r["action"], r["subject"], json.loads(r["detail"]), r["hash"]) for r in reversed(rows)]

    def count(self) -> int:
        return self.db.one("SELECT COUNT(*) AS n FROM audit_log")["n"]
