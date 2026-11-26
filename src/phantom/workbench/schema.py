"""Workbench SQLite schema migrations."""
from __future__ import annotations

WORKBENCH_SCHEMA = [
    """
    CREATE TABLE workbench_terminal_history(
        id TEXT PRIMARY KEY,
        ts TEXT NOT NULL,
        kind TEXT NOT NULL,
        command TEXT NOT NULL,
        tool TEXT NOT NULL DEFAULT '',
        args_json TEXT NOT NULL DEFAULT '{}',
        verdict TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL DEFAULT '',
        summary TEXT NOT NULL DEFAULT ''
    );

    CREATE TABLE workbench_osint_workspaces(
        id TEXT PRIMARY KEY,
        name TEXT UNIQUE NOT NULL,
        description TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL
    );

    CREATE TABLE workbench_osint_sources(
        id TEXT PRIMARY KEY,
        workspace_id TEXT NOT NULL REFERENCES workbench_osint_workspaces(id) ON DELETE CASCADE,
        kind TEXT NOT NULL,
        uri TEXT NOT NULL DEFAULT '',
        title TEXT NOT NULL DEFAULT '',
        captured_at TEXT NOT NULL,
        meta_json TEXT NOT NULL DEFAULT '{}'
    );

    CREATE TABLE workbench_osint_entities(
        id TEXT PRIMARY KEY,
        workspace_id TEXT NOT NULL REFERENCES workbench_osint_workspaces(id) ON DELETE CASCADE,
        type TEXT NOT NULL,
        value TEXT NOT NULL,
        normalized TEXT NOT NULL,
        confidence REAL NOT NULL DEFAULT 0.7,
        source_id TEXT REFERENCES workbench_osint_sources(id) ON DELETE SET NULL,
        meta_json TEXT NOT NULL DEFAULT '{}',
        created_at TEXT NOT NULL,
        UNIQUE(workspace_id, type, normalized)
    );

    CREATE TABLE workbench_osint_relations(
        id TEXT PRIMARY KEY,
        workspace_id TEXT NOT NULL REFERENCES workbench_osint_workspaces(id) ON DELETE CASCADE,
        src_entity_id TEXT NOT NULL REFERENCES workbench_osint_entities(id) ON DELETE CASCADE,
        dst_entity_id TEXT NOT NULL REFERENCES workbench_osint_entities(id) ON DELETE CASCADE,
        relation TEXT NOT NULL,
        source_id TEXT REFERENCES workbench_osint_sources(id) ON DELETE SET NULL,
        confidence REAL NOT NULL DEFAULT 0.7,
        meta_json TEXT NOT NULL DEFAULT '{}',
        created_at TEXT NOT NULL
    );

    CREATE TABLE workbench_net_scans(
        id TEXT PRIMARY KEY,
        imported_at TEXT NOT NULL,
        source TEXT NOT NULL,
        scanner TEXT NOT NULL DEFAULT 'nmap',
        args TEXT NOT NULL DEFAULT '',
        host_count INTEGER NOT NULL DEFAULT 0,
        raw_sha256 TEXT NOT NULL DEFAULT ''
    );

    CREATE TABLE workbench_net_assets(
        ip TEXT PRIMARY KEY,
        hostname TEXT NOT NULL DEFAULT '',
        mac TEXT NOT NULL DEFAULT '',
        vendor TEXT NOT NULL DEFAULT '',
        os_guess TEXT NOT NULL DEFAULT '',
        state TEXT NOT NULL DEFAULT 'up',
        ports_json TEXT NOT NULL DEFAULT '[]',
        first_seen TEXT NOT NULL,
        last_seen TEXT NOT NULL,
        scan_id TEXT REFERENCES workbench_net_scans(id) ON DELETE SET NULL
    );

    CREATE TABLE workbench_net_history(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id TEXT NOT NULL,
        recorded_at TEXT NOT NULL,
        ip TEXT NOT NULL,
        event_type TEXT NOT NULL,
        detail_json TEXT NOT NULL DEFAULT '{}'
    );
    """
]
