"""SQLite layer: WAL, FK enforcement, per-module versioned migrations, FTS5 check, backup, integrity."""
from __future__ import annotations

import sqlite3
import threading
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path

from .errors import DatabaseError


class Database:
    """One connection per thread; callers use ``tx()`` for atomic work.

    Modules own their schema: ``db.migrate("memory", [sql1, sql2, ...])``. Applied versions are
    tracked in ``schema_migrations`` so migrations are idempotent and ordered per module.
    """

    def __init__(self, path: Path | str):
        self.path = str(path)
        self._local = threading.local()
        self._lock = threading.Lock()
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._shared: sqlite3.Connection | None = None
        if self.path == ":memory:":
            # in-memory DBs are per-connection; share one guarded connection for tests
            self._shared = self._open()
        with self.tx() as c:
            c.execute(
                "CREATE TABLE IF NOT EXISTS schema_migrations(module TEXT NOT NULL, version INTEGER NOT NULL, "
                "applied_at TEXT NOT NULL DEFAULT (datetime('now')), PRIMARY KEY(module, version))"
            )

    def _open(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, isolation_level=None, check_same_thread=False, timeout=30)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=30000")
        if self.path != ":memory:":
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
        return conn

    def conn(self) -> sqlite3.Connection:
        if self._shared is not None:
            return self._shared
        c = getattr(self._local, "conn", None)
        if c is None:
            c = self._local.conn = self._open()
        return c

    @contextmanager
    def tx(self) -> Iterator[sqlite3.Connection]:
        conn = self.conn()
        lock = self._lock if self._shared is not None else _NullLock()
        with lock:
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            else:
                conn.execute("COMMIT")

    def query(self, sql: str, params: Sequence | dict = ()) -> list[sqlite3.Row]:
        lock = self._lock if self._shared is not None else _NullLock()
        with lock:
            return self.conn().execute(sql, params).fetchall()

    def one(self, sql: str, params: Sequence | dict = ()) -> sqlite3.Row | None:
        rows = self.query(sql, params)
        return rows[0] if rows else None

    def migrate(self, module: str, statements: Sequence[str]) -> int:
        """Apply statements[i] as version i+1 if not yet applied. Returns the number applied."""
        applied = 0
        have = {r["version"] for r in self.query("SELECT version FROM schema_migrations WHERE module=?", (module,))}
        for i, sql in enumerate(statements, start=1):
            if i in have:
                continue
            try:
                with self.tx() as c:
                    for stmt in _split(sql):
                        c.execute(stmt)
                    c.execute("INSERT INTO schema_migrations(module, version) VALUES(?, ?)", (module, i))
            except sqlite3.Error as e:
                raise DatabaseError(f"migration {module}#{i} failed: {e}") from e
            applied += 1
        return applied

    def has_fts5(self) -> bool:
        try:
            self.conn().execute("CREATE VIRTUAL TABLE IF NOT EXISTS temp._fts_probe USING fts5(x)")
            self.conn().execute("DROP TABLE IF EXISTS temp._fts_probe")
            return True
        except sqlite3.Error:
            return False

    def integrity_check(self) -> tuple[bool, list[str]]:
        rows = [r[0] for r in self.query("PRAGMA integrity_check")]
        fk = [str(tuple(r)) for r in self.query("PRAGMA foreign_key_check")]
        problems = [r for r in rows if r != "ok"] + [f"fk violation: {x}" for x in fk]
        return (not problems, problems)

    def backup(self, dest: Path | str) -> Path:
        """Consistent online backup using SQLite's backup API; verifies the copy before returning."""
        dest = Path(dest)
        dest.parent.mkdir(parents=True, exist_ok=True)
        if dest.exists():
            raise DatabaseError(f"backup target exists: {dest}")
        out = sqlite3.connect(str(dest))
        try:
            self.conn().backup(out)
        finally:
            out.close()
        chk = sqlite3.connect(str(dest))
        try:
            res = chk.execute("PRAGMA integrity_check").fetchone()[0]
        finally:
            chk.close()
        if res != "ok":
            dest.unlink(missing_ok=True)
            raise DatabaseError(f"backup failed integrity check: {res}")
        return dest

    def close(self) -> None:
        c = getattr(self._local, "conn", None)
        if c is not None:
            c.close()
            self._local.conn = None
        if self._shared is not None:
            self._shared.close()
            self._shared = None


class _NullLock:
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _split(sql: str) -> list[str]:
    """Split a migration script on statement boundaries, keeping trigger bodies intact."""
    out, buf = [], []
    for line in sql.splitlines():
        buf.append(line)
        joined = "\n".join(buf)
        if sqlite3.complete_statement(joined):
            if joined.strip():
                out.append(joined.strip())
            buf = []
    tail = "\n".join(buf).strip()
    if tail:
        out.append(tail)
    return out
