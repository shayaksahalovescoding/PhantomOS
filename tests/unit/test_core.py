import sqlite3
import time

import pytest

from phantom.core.audit import AuditLog
from phantom.core.auth import check_token, load_or_create_token, parse_bearer
from phantom.core.config import load_config
from phantom.core.db import Database
from phantom.core.errors import AuthError, DatabaseError
from phantom.core.events import EventBus
from phantom.core.logging import redact
from phantom.core.services import build_core_services
from phantom.core.types import ExecRequest, ScopeSpec, ToolProposal


def test_db_migrations_idempotent_and_ordered(tmp_path):
    db = Database(tmp_path / "t.db")
    assert db.migrate("m", ["CREATE TABLE a(x)", "CREATE TABLE b(y)"]) == 2
    assert db.migrate("m", ["CREATE TABLE a(x)", "CREATE TABLE b(y)"]) == 0
    assert db.migrate("m", ["CREATE TABLE a(x)", "CREATE TABLE b(y)", "CREATE TABLE c(z)"]) == 1


def test_db_failed_migration_rolls_back(tmp_path):
    db = Database(tmp_path / "t.db")
    with pytest.raises(DatabaseError):
        db.migrate("m", ["CREATE TABLE a(x); INSERT INTO nope VALUES(1);"])
    assert db.query("SELECT version FROM schema_migrations WHERE module='m'") == []


def test_db_fts5_integrity_backup(tmp_path):
    db = Database(tmp_path / "t.db")
    assert db.has_fts5()
    ok, problems = db.integrity_check()
    assert ok and not problems
    dest = db.backup(tmp_path / "bk" / "copy.db")
    assert sqlite3.connect(dest).execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    with pytest.raises(DatabaseError):
        db.backup(dest)  # never overwrite a backup


def test_audit_chain_and_append_only(tmp_path):
    db = Database(tmp_path / "a.db")
    log = AuditLog(db, hmac_key=b"k" * 32)
    for i in range(5):
        log.append("tester", "act", f"s{i}", {"i": i})
    assert log.verify() == (True, None)
    assert log.count() == 5
    with pytest.raises(sqlite3.DatabaseError):
        db.conn().execute("UPDATE audit_log SET actor='evil' WHERE seq=1")
    with pytest.raises(sqlite3.DatabaseError):
        db.conn().execute("DELETE FROM audit_log WHERE seq=2")


def test_audit_detects_rewrite_even_after_dropping_triggers(tmp_path):
    db = Database(tmp_path / "a.db")
    log = AuditLog(db, hmac_key=b"k" * 32)
    for i in range(3):
        log.append("t", "a", "s", {"i": i})
    c = db.conn()
    c.execute("DROP TRIGGER audit_no_update")
    c.execute("UPDATE audit_log SET detail='{\"i\":99}' WHERE seq=2")
    ok, msg = log.verify()
    assert not ok and "seq 2" in msg
    # attacker recomputes plain sha256 chain without the key: still detected
    import hashlib

    prev = "0" * 64
    for r in db.query("SELECT * FROM audit_log ORDER BY seq"):
        msg_b = "\x1f".join([prev, r["ts"], r["actor"], r["action"], r["subject"], r["detail"]]).encode()
        h = hashlib.sha256(msg_b).hexdigest()
        c.execute("UPDATE audit_log SET prev_hash=?, hash=? WHERE seq=?", (prev, h, r["seq"]))
        prev = h
    assert log.verify()[0] is False


def test_token_roundtrip_and_perms(tmp_path):
    p = tmp_path / "api.token"
    t = load_or_create_token(p)
    assert load_or_create_token(p) == t and len(t) >= 32
    check_token(t, t)
    for bad in (None, "", "x" * len(t)):
        with pytest.raises(AuthError):
            check_token(bad, t)
    assert parse_bearer(f"Bearer {t}") == t
    assert parse_bearer("Basic abc") is None and parse_bearer(None) is None


def test_eventbus_prefix_history_and_broken_subscriber():
    bus = EventBus()
    got = []
    bus.subscribe("task.", got.append)
    bus.subscribe("task.", lambda e: 1 / 0)
    bus.publish("task.state", id="1")
    bus.publish("exec.out", x=1)
    assert [e.topic for e in got] == ["task.state"]
    assert [e.topic for e in bus.recent("exec.")] == ["exec.out"]


def test_redaction():
    assert "hunter2" not in redact('password=hunter2 and "api_key": "abc123"')
    assert "abc123" not in redact('{"api_key": "abc123"}')


def test_config_env_override_and_defaults(tmp_path, monkeypatch):
    monkeypatch.setenv("PHANTOM_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("PHANTOM_API_PORT", "9999")
    cfg = load_config(tmp_path / "none.yaml")
    assert cfg.api_port == 9999 and cfg.api_host == "127.0.0.1" and cfg.default_autonomy.value == "lab"
    assert cfg.allow_online_sync is False


def test_build_core_services_creates_secure_state(tmp_path):
    svc = build_core_services(load_config(tmp_path / "x.yaml", data_dir=tmp_path / "d"))
    assert svc.db.has_fts5() and svc.audit.verify()[0]
    assert (tmp_path / "d" / "audit.key").exists() and svc.api_token


def test_models_forbid_extra_fields():
    with pytest.raises(Exception):
        ToolProposal(task_id="t", agent="a", tool="x", bogus=1)
    with pytest.raises(Exception):
        ExecRequest(execution_id="e", task_id="t", tool="x", argv=["a"], shell=True)
    with pytest.raises(Exception):
        ScopeSpec(name="n", authorized_by="me", can_edit_self=True)
