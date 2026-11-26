"""Content-addressed evidence store, append-only custody chain, and finding persistence."""
from __future__ import annotations

import hashlib
import json
import os
import stat
import threading
import uuid
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..core.audit import AuditLog
from ..core.db import Database
from ..core.errors import NotFound, ValidationFailed
from ..core.events import EventBus
from ..core.logging import get_logger
from ..core.services import new_id
from ..core.types import Evidence, Finding, Severity

logger = get_logger("evidence")

DEFAULT_MAX_EVIDENCE_BYTES = 100 * 1024 * 1024  # 100 MiB ceiling per single evidence object
VALID_FINDING_STATUSES = frozenset({"hypothesis", "confirmed", "false_positive"})

_SCHEMA = [
    """
    CREATE TABLE evidence_items (
        id TEXT PRIMARY KEY,
        task_id TEXT,
        kind TEXT NOT NULL,
        path TEXT,
        sha256 TEXT NOT NULL,
        size INTEGER NOT NULL DEFAULT 0,
        source TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        meta TEXT NOT NULL DEFAULT '{}'
    );
    CREATE INDEX idx_evidence_task ON evidence_items(task_id);
    CREATE INDEX idx_evidence_kind ON evidence_items(kind);
    CREATE INDEX idx_evidence_sha256 ON evidence_items(sha256);

    CREATE TABLE evidence_custody (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        evidence_id TEXT NOT NULL,
        ts TEXT NOT NULL,
        actor TEXT NOT NULL,
        action TEXT NOT NULL,
        sha256 TEXT NOT NULL,
        detail TEXT NOT NULL DEFAULT '{}'
    );
    CREATE TRIGGER evidence_custody_no_update BEFORE UPDATE ON evidence_custody
    BEGIN SELECT RAISE(ABORT, 'evidence_custody is append-only'); END;
    CREATE TRIGGER evidence_custody_no_delete BEFORE DELETE ON evidence_custody
    BEGIN SELECT RAISE(ABORT, 'evidence_custody is append-only'); END;
    CREATE INDEX idx_evidence_custody_ev ON evidence_custody(evidence_id, seq);

    CREATE TABLE evidence_findings (
        id TEXT PRIMARY KEY,
        task_id TEXT NOT NULL,
        title TEXT NOT NULL,
        severity TEXT NOT NULL,
        confidence REAL NOT NULL DEFAULT 0.5,
        description TEXT NOT NULL DEFAULT '',
        evidence_ids TEXT NOT NULL DEFAULT '[]',
        status TEXT NOT NULL DEFAULT 'hypothesis',
        remediation TEXT NOT NULL DEFAULT '',
        refs TEXT NOT NULL DEFAULT '[]',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    );
    CREATE INDEX idx_evidence_findings_task ON evidence_findings(task_id);
    CREATE INDEX idx_evidence_findings_status ON evidence_findings(status);
    """
]


@dataclass(frozen=True)
class CustodyRecord:
    seq: int
    evidence_id: str
    ts: str
    actor: str
    action: str
    sha256: str
    detail: dict[str, Any]


def _make_readonly(path: Path) -> None:
    try:
        if os.name == "nt":
            os.chmod(path, stat.S_IREAD)
        else:
            os.chmod(path, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
    except OSError:
        pass


def _is_symlink_or_reparse(st: os.stat_result) -> bool:
    if stat.S_ISLNK(st.st_mode):
        return True
    file_attrs = getattr(st, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return bool(file_attrs & reparse_flag)


class EvidenceStore:
    """Content-addressed, tamper-evident artifact store implementing ``EvidenceSink``."""

    def __init__(
        self,
        db: Database,
        evidence_dir: Path | str,
        *,
        audit: AuditLog | None = None,
        events: EventBus | None = None,
        max_bytes: int = DEFAULT_MAX_EVIDENCE_BYTES,
    ):
        self.db = db
        self.evidence_dir = Path(evidence_dir)
        self.audit = audit
        self.events = events
        self.max_bytes = max_bytes
        self._lock = threading.Lock()
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        (self.evidence_dir / ".tmp").mkdir(parents=True, exist_ok=True)
        self.db.migrate("evidence", _SCHEMA)

    def _blob_path(self, sha256: str) -> Path:
        return self.evidence_dir / sha256[:2] / sha256

    def _record_custody(
        self,
        evidence_id: str,
        actor: str,
        action: str,
        sha256: str,
        detail: dict[str, Any] | None = None,
        *,
        audit_action: str | None = None,
    ) -> CustodyRecord:
        ts = datetime.now(timezone.utc).isoformat()
        payload = detail or {}
        detail_s = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
        with self.db.tx() as c:
            cur = c.execute(
                "INSERT INTO evidence_custody(evidence_id, ts, actor, action, sha256, detail) VALUES(?,?,?,?,?,?)",
                (evidence_id, ts, actor, action, sha256, detail_s),
            )
            seq = int(cur.lastrowid)
        if self.audit is not None:
            self.audit.append(actor, audit_action or f"evidence.{action}", evidence_id, {"sha256": sha256, **payload})
        return CustodyRecord(seq=seq, evidence_id=evidence_id, ts=ts, actor=actor, action=action, sha256=sha256, detail=payload)

    def _write_blob_atomic(self, data: bytes) -> tuple[str, Path, bool]:
        if len(data) > self.max_bytes:
            raise ValidationFailed(f"evidence payload ({len(data)} bytes) exceeds limit ({self.max_bytes} bytes)")
        digest = hashlib.sha256(data).hexdigest()
        target = self._blob_path(digest)
        with self._lock:
            target.parent.mkdir(parents=True, exist_ok=True)
            if target.is_file():
                _make_readonly(target)
                return digest, target, True
            tmp = self.evidence_dir / ".tmp" / f"{uuid.uuid4().hex}.part"
            try:
                with open(tmp, "wb") as f:
                    f.write(data)
                    f.flush()
                    os.fsync(f.fileno())
                if not target.exists():
                    os.replace(tmp, target)
                _make_readonly(target)
            finally:
                tmp.unlink(missing_ok=True)
        return digest, target, False

    def _persist_evidence(
        self,
        *,
        task_id: str | None,
        kind: str,
        blob_path: Path,
        sha256: str,
        size: int,
        source: str,
        meta: dict[str, Any],
        custody_action: str,
        actor: str = "system",
        deduplicated: bool = False,
    ) -> Evidence:
        if not kind or not kind.strip():
            raise ValidationFailed("evidence kind is required")
        ev = Evidence(
            id=new_id("ev"),
            task_id=task_id,
            kind=kind.strip(),
            path=str(blob_path),
            sha256=sha256,
            size=size,
            source=source,
            created_at=datetime.now(timezone.utc),
            meta=meta,
        )
        with self.db.tx() as c:
            c.execute(
                "INSERT INTO evidence_items(id, task_id, kind, path, sha256, size, source, created_at, meta) "
                "VALUES(?,?,?,?,?,?,?,?,?)",
                (
                    ev.id,
                    ev.task_id,
                    ev.kind,
                    ev.path,
                    ev.sha256,
                    ev.size,
                    ev.source,
                    ev.created_at.isoformat(),
                    json.dumps(ev.meta, sort_keys=True, default=str),
                ),
            )
        self._record_custody(
            ev.id,
            actor,
            custody_action,
            ev.sha256,
            {"kind": ev.kind, "size": ev.size, "source": ev.source, "task_id": ev.task_id, "deduplicated": deduplicated},
        )
        if self.events is not None:
            self.events.publish("evidence.added", id=ev.id, task_id=ev.task_id, kind=ev.kind, sha256=ev.sha256)
        return ev

    def add_bytes(
        self,
        task_id: str | None,
        kind: str,
        data: bytes,
        source: str = "",
        meta: dict[str, Any] | None = None,
        name: str | None = None,
    ) -> Evidence:
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise ValidationFailed("data must be bytes")
        raw = bytes(data)
        digest, blob_path, dedup = self._write_blob_atomic(raw)
        ev_meta = dict(meta or {})
        if name and "name" not in ev_meta:
            ev_meta["name"] = name
        return self._persist_evidence(
            task_id=task_id,
            kind=kind,
            blob_path=blob_path,
            sha256=digest,
            size=len(raw),
            source=source,
            meta=ev_meta,
            custody_action="add_bytes",
            deduplicated=dedup,
        )

    def import_file(self, path: str, task_id: str | None = None, note: str = "") -> Evidence:
        if not path or not str(path).strip():
            raise ValidationFailed("path is required")
        src = Path(path)
        try:
            lst = os.lstat(src)
        except FileNotFoundError as e:
            raise NotFound(f"evidence file not found: {path}") from e
        except OSError as e:
            raise ValidationFailed(f"cannot stat path: {e}") from e

        if _is_symlink_or_reparse(lst):
            raise ValidationFailed(f"refusing to import symlink or reparse point: {path}")
        if stat.S_ISDIR(lst.st_mode):
            raise ValidationFailed(f"refusing to import directory: {path}")
        if not stat.S_ISREG(lst.st_mode):
            raise ValidationFailed(f"refusing to import special file: {path}")
        if lst.st_size > self.max_bytes:
            raise ValidationFailed(f"file size ({lst.st_size} bytes) exceeds limit ({self.max_bytes} bytes)")

        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(src, flags)
        except OSError as e:
            raise ValidationFailed(f"failed to open file safely: {e}") from e

        tmp = self.evidence_dir / ".tmp" / f"{uuid.uuid4().hex}.part"
        hasher = hashlib.sha256()
        total = 0
        try:
            fst = os.fstat(fd)
            if stat.S_ISDIR(fst.st_mode) or not stat.S_ISREG(fst.st_mode):
                raise ValidationFailed(f"opened descriptor is not a regular file: {path}")
            if fst.st_size > self.max_bytes:
                raise ValidationFailed(f"file size ({fst.st_size} bytes) exceeds limit ({self.max_bytes} bytes)")

            with os.fdopen(fd, "rb") as rf, open(tmp, "wb") as wf:
                fd = -1  # owned by rf now
                while True:
                    chunk = rf.read(65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > self.max_bytes:
                        raise ValidationFailed(f"streamed file exceeds limit ({self.max_bytes} bytes)")
                    hasher.update(chunk)
                    wf.write(chunk)
                wf.flush()
                os.fsync(wf.fileno())

            digest = hasher.hexdigest()
            target = self._blob_path(digest)
            with self._lock:
                target.parent.mkdir(parents=True, exist_ok=True)
                if target.is_file():
                    dedup = True
                    _make_readonly(target)
                else:
                    dedup = False
                    os.replace(tmp, target)
                    _make_readonly(target)
        finally:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
            tmp.unlink(missing_ok=True)

        meta: dict[str, Any] = {"original_name": src.name, "original_path": str(src)}
        if note:
            meta["note"] = note
        return self._persist_evidence(
            task_id=task_id,
            kind="file",
            blob_path=target,
            sha256=digest,
            size=total,
            source=f"import:{src.name}",
            meta=meta,
            custody_action="import_file",
            actor="operator",
            deduplicated=dedup,
        )

    @staticmethod
    def _row_to_evidence(row: Any) -> Evidence:
        return Evidence(
            id=row["id"],
            task_id=row["task_id"],
            kind=row["kind"],
            path=row["path"],
            sha256=row["sha256"],
            size=row["size"],
            source=row["source"],
            created_at=datetime.fromisoformat(row["created_at"]),
            meta=json.loads(row["meta"] or "{}"),
        )

    def get(self, evidence_id: str) -> Evidence | None:
        row = self.db.one("SELECT * FROM evidence_items WHERE id=?", (evidence_id,))
        return self._row_to_evidence(row) if row else None

    def path_of(self, evidence_id: str) -> str | None:
        row = self.db.one("SELECT path FROM evidence_items WHERE id=?", (evidence_id,))
        return row["path"] if row else None

    def list_evidence(
        self,
        task_id: str | None = None,
        kind: str | None = None,
        limit: int = 500,
    ) -> list[Evidence]:
        clauses: list[str] = []
        params: list[Any] = []
        if task_id:
            clauses.append("task_id=?")
            params.append(task_id)
        if kind:
            clauses.append("kind=?")
            params.append(kind)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        params.append(max(1, min(limit, 5000)))
        rows = self.db.query(f"SELECT * FROM evidence_items{where} ORDER BY created_at DESC LIMIT ?", params)
        return [self._row_to_evidence(r) for r in rows]

    def verify_detail(self, evidence_id: str) -> dict[str, Any]:
        ev = self.get(evidence_id)
        if ev is None:
            raise NotFound(f"evidence not found: {evidence_id}")

        actual_sha256: str | None = None
        actual_size: int | None = None
        reason: str | None = None

        if not ev.path:
            reason = "missing blob path"
        else:
            p = Path(ev.path)
            if not p.is_file():
                reason = "blob file missing on disk"
            else:
                try:
                    h = hashlib.sha256()
                    sz = 0
                    with open(p, "rb") as f:
                        while chunk := f.read(65536):
                            sz += len(chunk)
                            h.update(chunk)
                    actual_sha256 = h.hexdigest()
                    actual_size = sz
                    if actual_sha256 != ev.sha256:
                        reason = "sha256 mismatch"
                    elif actual_size != ev.size:
                        reason = "size mismatch"
                except OSError as e:
                    reason = f"read error: {e}"

        ok = reason is None and actual_sha256 == ev.sha256
        if not ok:
            ctx = {
                "evidence_id": ev.id,
                "expected_sha256": ev.sha256,
                "actual_sha256": actual_sha256,
                "expected_size": ev.size,
                "actual_size": actual_size,
                "reason": reason or "tamper detected",
                "path": ev.path,
            }
            logger.error("evidence.tamper detected", extra={"ctx": ctx})
            self._record_custody(ev.id, "system", "tamper", actual_sha256 or "", ctx, audit_action="evidence.tamper")
            if self.events is not None:
                self.events.publish("evidence.tamper", **ctx)
        else:
            self._record_custody(ev.id, "system", "verify", ev.sha256, {"ok": True, "size": actual_size})

        return {
            "id": ev.id,
            "ok": ok,
            "verified": ok,
            "expected_sha256": ev.sha256,
            "actual_sha256": actual_sha256,
            "size": actual_size,
            "reason": reason,
        }

    def verify(self, evidence_id: str) -> bool:
        return bool(self.verify_detail(evidence_id)["ok"])

    def custody_chain(self, evidence_id: str) -> list[CustodyRecord]:
        rows = self.db.query("SELECT * FROM evidence_custody WHERE evidence_id=? ORDER BY seq ASC", (evidence_id,))
        return [
            CustodyRecord(
                seq=r["seq"],
                evidence_id=r["evidence_id"],
                ts=r["ts"],
                actor=r["actor"],
                action=r["action"],
                sha256=r["sha256"],
                detail=json.loads(r["detail"] or "{}"),
            )
            for r in rows
        ]

    # ---------------------------------------------------------------- findings
    @staticmethod
    def _row_to_finding(row: Any) -> Finding:
        return Finding(
            id=row["id"],
            task_id=row["task_id"],
            title=row["title"],
            severity=Severity(row["severity"]),
            confidence=float(row["confidence"]),
            description=row["description"],
            evidence_ids=json.loads(row["evidence_ids"] or "[]"),
            status=row["status"],
            remediation=row["remediation"],
            references=json.loads(row["refs"] or "[]"),
        )

    def save_finding(self, finding: Finding) -> Finding:
        if finding.status not in VALID_FINDING_STATUSES:
            raise ValidationFailed(f"invalid finding status '{finding.status}'; expected one of {sorted(VALID_FINDING_STATUSES)}")
        if not finding.task_id or not finding.task_id.strip():
            raise ValidationFailed("finding task_id is required")
        if not finding.title or not finding.title.strip():
            raise ValidationFailed("finding title is required")

        if finding.status == "confirmed":
            if not finding.evidence_ids:
                raise ValidationFailed("confirmed finding requires at least one existing evidence_id")
            for eid in finding.evidence_ids:
                ev = self.get(eid)
                if ev is None or not ev.path or not Path(ev.path).is_file():
                    raise ValidationFailed(f"confirmed finding references missing or invalid evidence_id: {eid}")

        now = datetime.now(timezone.utc).isoformat()
        with self.db.tx() as c:
            c.execute(
                """
                INSERT INTO evidence_findings(
                    id, task_id, title, severity, confidence, description,
                    evidence_ids, status, remediation, refs, created_at, updated_at
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(id) DO UPDATE SET
                    task_id=excluded.task_id,
                    title=excluded.title,
                    severity=excluded.severity,
                    confidence=excluded.confidence,
                    description=excluded.description,
                    evidence_ids=excluded.evidence_ids,
                    status=excluded.status,
                    remediation=excluded.remediation,
                    refs=excluded.refs,
                    updated_at=excluded.updated_at
                """,
                (
                    finding.id,
                    finding.task_id,
                    finding.title,
                    finding.severity.value,
                    finding.confidence,
                    finding.description,
                    json.dumps(finding.evidence_ids),
                    finding.status,
                    finding.remediation,
                    json.dumps(finding.references),
                    now,
                    now,
                ),
            )
        if self.audit is not None:
            self.audit.append(
                "system",
                "finding.save",
                finding.id,
                {"task_id": finding.task_id, "severity": finding.severity.value, "status": finding.status, "evidence_ids": finding.evidence_ids},
            )
        if self.events is not None:
            self.events.publish("finding.saved", id=finding.id, task_id=finding.task_id, status=finding.status, severity=finding.severity.value)
        return finding

    def get_finding(self, finding_id: str) -> Finding | None:
        row = self.db.one("SELECT * FROM evidence_findings WHERE id=?", (finding_id,))
        return self._row_to_finding(row) if row else None

    def list_findings(
        self,
        task_id: str | None = None,
        status: str | None = None,
        severity: str | None = None,
    ) -> list[Finding]:
        clauses: list[str] = []
        params: list[Any] = []
        if task_id:
            clauses.append("task_id=?")
            params.append(task_id)
        if status:
            clauses.append("status=?")
            params.append(status)
        if severity:
            clauses.append("severity=?")
            params.append(severity)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        rows = self.db.query(f"SELECT * FROM evidence_findings{where} ORDER BY updated_at DESC", params)
        return [self._row_to_finding(r) for r in rows]

    # ---------------------------------------------------------------- bundle export
    def export_bundle(
        self,
        dest_path: Path | str,
        *,
        task_id: str | None = None,
        evidence_ids: list[str] | None = None,
    ) -> dict[str, Any]:
        dest = Path(dest_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        if evidence_ids is not None:
            items: list[Evidence] = []
            for eid in evidence_ids:
                ev = self.get(eid)
                if ev is None:
                    raise NotFound(f"evidence not found for bundle export: {eid}")
                items.append(ev)
        else:
            items = self.list_evidence(task_id=task_id, limit=5000)

        for ev in items:
            if not self.verify(ev.id):
                raise ValidationFailed(f"refusing to export tampered evidence: {ev.id}")

        findings = self.list_findings(task_id=task_id) if task_id else []
        custody = {ev.id: [r.__dict__ for r in self.custody_chain(ev.id)] for ev in items}
        manifest = {
            "version": 1,
            "exported_at": datetime.now(timezone.utc).isoformat(),
            "task_id": task_id,
            "evidence": [ev.model_dump(mode="json") for ev in items],
            "findings": [f.model_dump(mode="json") for f in findings],
            "custody": custody,
        }
        manifest_bytes = json.dumps(manifest, indent=2, sort_keys=True, default=str).encode("utf-8")

        written_blobs: set[str] = set()
        tmp_zip = dest.parent / f".tmp.{uuid.uuid4().hex}.zip"
        try:
            with zipfile.ZipFile(tmp_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("manifest.json", manifest_bytes)
                for ev in items:
                    if ev.sha256 not in written_blobs and ev.path:
                        zf.write(ev.path, arcname=f"blobs/{ev.sha256}")
                        written_blobs.add(ev.sha256)
            os.replace(tmp_zip, dest)
        finally:
            tmp_zip.unlink(missing_ok=True)

        bundle_hash = hashlib.sha256(dest.read_bytes()).hexdigest()
        for ev in items:
            self._record_custody(ev.id, "operator", "export_bundle", ev.sha256, {"dest": str(dest), "bundle_sha256": bundle_hash})
        if self.audit is not None:
            self.audit.append("operator", "evidence.bundle_exported", str(dest), {"count": len(items), "sha256": bundle_hash})
        return {"path": str(dest), "count": len(items), "sha256": bundle_hash, "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest()}
