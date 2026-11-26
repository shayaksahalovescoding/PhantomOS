"""PHANTOM Cybersecurity Intelligence Center: offline-first NVD/ATT&CK/KEV/docs store and CVE->tool mapper."""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

import httpx
import yaml

from ..core.audit import AuditLog
from ..core.config import PhantomConfig
from ..core.db import Database
from ..core.errors import NotFound, PolicyDenied, ValidationFailed
from ..core.services import Services
from ..core.settings import SettingsStore
from ..core.toolspec import ToolCatalog
from ..core.types import utcnow
from .importers import (
    MAX_IMPORT_BYTES,
    chunk_markdown_doc,
    parse_attack_stix21,
    parse_cisa_kev,
    parse_nvd_cve_20,
    read_bounded_json,
    validate_cve_id,
)

_DATA_DIR = Path(__file__).resolve().parent / "data"
BOOTSTRAP_FILE = _DATA_DIR / "bootstrap_intel.json"
CVE_TOOL_MAP_FILE = _DATA_DIR / "cve_tool_map.yaml"

ONLINE_URLS = {
    "cisa_kev": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "mitre_attack": "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json",
    "nvd_recent": "https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=20",
}

_SCHEMA = [
    """
    CREATE TABLE IF NOT EXISTS intel_sources(
        name TEXT PRIMARY KEY,
        url TEXT NOT NULL DEFAULT '',
        sha256 TEXT NOT NULL DEFAULT '',
        published_at TEXT NOT NULL DEFAULT '',
        synced_at TEXT NOT NULL,
        record_count INTEGER NOT NULL DEFAULT 0,
        offline_available INTEGER NOT NULL DEFAULT 1,
        provenance TEXT NOT NULL DEFAULT ''
    );
    CREATE TABLE IF NOT EXISTS intel_cves(
        cve_id TEXT PRIMARY KEY,
        source TEXT NOT NULL,
        published TEXT NOT NULL DEFAULT '',
        last_modified TEXT NOT NULL DEFAULT '',
        cvss_score REAL,
        cvss_severity TEXT NOT NULL DEFAULT '',
        cvss_vector TEXT NOT NULL DEFAULT '',
        description TEXT NOT NULL DEFAULT '',
        cwes_json TEXT NOT NULL DEFAULT '[]',
        cpe_json TEXT NOT NULL DEFAULT '[]',
        products_json TEXT NOT NULL DEFAULT '[]',
        references_json TEXT NOT NULL DEFAULT '[]',
        in_kev INTEGER NOT NULL DEFAULT 0,
        kev_date_added TEXT NOT NULL DEFAULT '',
        kev_due_date TEXT NOT NULL DEFAULT '',
        kev_action TEXT NOT NULL DEFAULT ''
    );
    CREATE VIRTUAL TABLE IF NOT EXISTS intel_cves_fts USING fts5(
        cve_id UNINDEXED, description, products_json, cwes_json, content='intel_cves', content_rowid='rowid'
    );
    CREATE TRIGGER IF NOT EXISTS intel_cves_ai AFTER INSERT ON intel_cves BEGIN
        INSERT INTO intel_cves_fts(rowid, cve_id, description, products_json, cwes_json)
        VALUES(new.rowid, new.cve_id, new.description, new.products_json, new.cwes_json);
    END;
    CREATE TRIGGER IF NOT EXISTS intel_cves_ad AFTER DELETE ON intel_cves BEGIN
        INSERT INTO intel_cves_fts(intel_cves_fts, rowid, cve_id, description, products_json, cwes_json)
        VALUES('delete', old.rowid, old.cve_id, old.description, old.products_json, old.cwes_json);
    END;
    CREATE TRIGGER IF NOT EXISTS intel_cves_au AFTER UPDATE ON intel_cves BEGIN
        INSERT INTO intel_cves_fts(intel_cves_fts, rowid, cve_id, description, products_json, cwes_json)
        VALUES('delete', old.rowid, old.cve_id, old.description, old.products_json, old.cwes_json);
        INSERT INTO intel_cves_fts(rowid, cve_id, description, products_json, cwes_json)
        VALUES(new.rowid, new.cve_id, new.description, new.products_json, new.cwes_json);
    END;

    CREATE TABLE IF NOT EXISTS intel_attack(
        technique_id TEXT PRIMARY KEY,
        stix_id TEXT NOT NULL DEFAULT '',
        source TEXT NOT NULL DEFAULT 'bootstrap',
        name TEXT NOT NULL,
        description TEXT NOT NULL DEFAULT '',
        tactics_json TEXT NOT NULL DEFAULT '[]',
        platforms_json TEXT NOT NULL DEFAULT '[]',
        detection TEXT NOT NULL DEFAULT '',
        mitigations_json TEXT NOT NULL DEFAULT '[]',
        url TEXT NOT NULL DEFAULT '',
        is_subtechnique INTEGER NOT NULL DEFAULT 0
    );
    CREATE VIRTUAL TABLE IF NOT EXISTS intel_attack_fts USING fts5(
        technique_id UNINDEXED, name, description, tactics_json, content='intel_attack', content_rowid='rowid'
    );
    CREATE TRIGGER IF NOT EXISTS intel_attack_ai AFTER INSERT ON intel_attack BEGIN
        INSERT INTO intel_attack_fts(rowid, technique_id, name, description, tactics_json)
        VALUES(new.rowid, new.technique_id, new.name, new.description, new.tactics_json);
    END;
    CREATE TRIGGER IF NOT EXISTS intel_attack_ad AFTER DELETE ON intel_attack BEGIN
        INSERT INTO intel_attack_fts(intel_attack_fts, rowid, technique_id, name, description, tactics_json)
        VALUES('delete', old.rowid, old.technique_id, old.name, old.description, old.tactics_json);
    END;
    CREATE TRIGGER IF NOT EXISTS intel_attack_au AFTER UPDATE ON intel_attack BEGIN
        INSERT INTO intel_attack_fts(intel_attack_fts, rowid, technique_id, name, description, tactics_json)
        VALUES('delete', old.rowid, old.technique_id, old.name, old.description, old.tactics_json);
        INSERT INTO intel_attack_fts(rowid, technique_id, name, description, tactics_json)
        VALUES(new.rowid, new.technique_id, new.name, new.description, new.tactics_json);
    END;

    CREATE TABLE IF NOT EXISTS intel_docs(
        id TEXT PRIMARY KEY,
        source TEXT NOT NULL,
        title TEXT NOT NULL,
        section TEXT NOT NULL DEFAULT '',
        content TEXT NOT NULL,
        tags_json TEXT NOT NULL DEFAULT '[]',
        imported_at TEXT NOT NULL
    );
    CREATE VIRTUAL TABLE IF NOT EXISTS intel_docs_fts USING fts5(
        id UNINDEXED, title, section, content, tags_json, content='intel_docs', content_rowid='rowid'
    );
    CREATE TRIGGER IF NOT EXISTS intel_docs_ai AFTER INSERT ON intel_docs BEGIN
        INSERT INTO intel_docs_fts(rowid, id, title, section, content, tags_json)
        VALUES(new.rowid, new.id, new.title, new.section, new.content, new.tags_json);
    END;
    CREATE TRIGGER IF NOT EXISTS intel_docs_ad AFTER DELETE ON intel_docs BEGIN
        INSERT INTO intel_docs_fts(intel_docs_fts, rowid, id, title, section, content, tags_json)
        VALUES('delete', old.rowid, old.id, old.section, old.content, old.tags_json);
    END;
    """
]

# Heuristic CWE -> ATT&CK technique hints (explicitly marked `hypothesis`, never `confirmed`)
_CWE_TO_ATTACK_HYPOTHESIS = {
    "CWE-78": ["T1059", "T1059.004", "T1190"],
    "CWE-89": ["T1190"],
    "CWE-119": ["T1190", "T1068"],
    "CWE-122": ["T1068"],
    "CWE-287": ["T1110", "T1190"],
    "CWE-502": ["T1190"],
    "CWE-917": ["T1190", "T1059"],
}


def _safe_fts_query(q: str) -> str:
    tokens = [re.sub(r"[^A-Za-z0-9_.:-]", "", t) for t in (q or "").split()]
    tokens = [t for t in tokens if t]
    if not tokens:
        return ""
    return " OR ".join(f'"{t}"' for t in tokens[:12])


class IntelligenceCenter:
    def __init__(
        self,
        db: Database,
        *,
        config: PhantomConfig | None = None,
        settings: SettingsStore | None = None,
        audit: AuditLog | None = None,
        catalog_provider: Any = None,
        load_bootstrap: bool = True,
    ):
        self.db = db
        self.config = config
        self.settings = settings
        self.audit = audit
        self._catalog_provider = catalog_provider
        self.db.migrate("intelligence", _SCHEMA)
        self._tool_map = self._load_cve_tool_map()
        if load_bootstrap and self.db.one("SELECT COUNT(*) n FROM intel_sources")["n"] == 0:
            self._seed_bootstrap()

    def _load_cve_tool_map(self) -> dict[str, Any]:
        if CVE_TOOL_MAP_FILE.is_file():
            return yaml.safe_load(CVE_TOOL_MAP_FILE.read_text(encoding="utf-8")) or {}
        return {}

    def _seed_bootstrap(self) -> None:
        if not BOOTSTRAP_FILE.is_file():
            return
        raw = BOOTSTRAP_FILE.read_bytes()
        sha = hashlib.sha256(raw).hexdigest()
        data = json.loads(raw.decode("utf-8"))
        now = utcnow().isoformat()
        with self.db.tx() as c:
            for item in data.get("cves", []):
                self._upsert_cve_conn(c, item, source="bootstrap")
            for t in data.get("attack", []):
                self._upsert_attack_conn(c, t, source="bootstrap")
            for d in data.get("docs", []):
                c.execute(
                    "INSERT OR REPLACE INTO intel_docs(id, source, title, section, content, tags_json, imported_at) VALUES(?,?,?,?,?,?,?)",
                    (d["id"], d.get("source", "bootstrap"), d["title"], d.get("section", ""), d["content"], json.dumps(d.get("tags", [])), now),
                )
            total = len(data.get("cves", [])) + len(data.get("attack", [])) + len(data.get("docs", []))
            c.execute(
                """
                INSERT OR REPLACE INTO intel_sources(name, url, sha256, published_at, synced_at, record_count, offline_available, provenance)
                VALUES(?,?,?,?,?,?,1,?)
                """,
                ("bootstrap", "local://bootstrap_intel.json", sha, str(data.get("version", "")), now, total, str(data.get("provenance", ""))),
            )

    def _upsert_cve_conn(self, c: Any, item: dict[str, Any], *, source: str) -> None:
        c.execute(
            """
            INSERT INTO intel_cves(
                cve_id, source, published, last_modified, cvss_score, cvss_severity, cvss_vector,
                description, cwes_json, cpe_json, products_json, references_json,
                in_kev, kev_date_added, kev_due_date, kev_action
            ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(cve_id) DO UPDATE SET
                source=excluded.source,
                published=CASE WHEN excluded.published<>'' THEN excluded.published ELSE intel_cves.published END,
                last_modified=CASE WHEN excluded.last_modified<>'' THEN excluded.last_modified ELSE intel_cves.last_modified END,
                cvss_score=COALESCE(excluded.cvss_score, intel_cves.cvss_score),
                cvss_severity=CASE WHEN excluded.cvss_severity<>'' THEN excluded.cvss_severity ELSE intel_cves.cvss_severity END,
                cvss_vector=CASE WHEN excluded.cvss_vector<>'' THEN excluded.cvss_vector ELSE intel_cves.cvss_vector END,
                description=CASE WHEN excluded.description<>'' THEN excluded.description ELSE intel_cves.description END,
                cwes_json=CASE WHEN excluded.cwes_json<>'[]' THEN excluded.cwes_json ELSE intel_cves.cwes_json END,
                cpe_json=CASE WHEN excluded.cpe_json<>'[]' THEN excluded.cpe_json ELSE intel_cves.cpe_json END,
                products_json=CASE WHEN excluded.products_json<>'[]' THEN excluded.products_json ELSE intel_cves.products_json END,
                references_json=CASE WHEN excluded.references_json<>'[]' THEN excluded.references_json ELSE intel_cves.references_json END,
                in_kev=MAX(intel_cves.in_kev, excluded.in_kev),
                kev_date_added=CASE WHEN excluded.kev_date_added<>'' THEN excluded.kev_date_added ELSE intel_cves.kev_date_added END,
                kev_due_date=CASE WHEN excluded.kev_due_date<>'' THEN excluded.kev_due_date ELSE intel_cves.kev_due_date END,
                kev_action=CASE WHEN excluded.kev_action<>'' THEN excluded.kev_action ELSE intel_cves.kev_action END
            """,
            (
                item["cve_id"],
                source,
                item.get("published", ""),
                item.get("last_modified", ""),
                item.get("cvss_score"),
                item.get("cvss_severity", ""),
                item.get("cvss_vector", ""),
                item.get("description", ""),
                json.dumps(item.get("cwes", [])),
                json.dumps(item.get("cpe_matches", [])),
                json.dumps(item.get("affected_products", [])),
                json.dumps(item.get("references", [])),
                int(bool(item.get("in_kev", False))),
                item.get("kev_date_added", ""),
                item.get("kev_due_date", ""),
                item.get("kev_action", ""),
            ),
        )

    def _upsert_attack_conn(self, c: Any, t: dict[str, Any], *, source: str) -> None:
        c.execute(
            """
            INSERT OR REPLACE INTO intel_attack(
                technique_id, stix_id, source, name, description, tactics_json, platforms_json,
                detection, mitigations_json, url, is_subtechnique
            ) VALUES(?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                t["technique_id"],
                t.get("stix_id", ""),
                source,
                t["name"],
                t.get("description", ""),
                json.dumps(t.get("tactics", [])),
                json.dumps(t.get("platforms", [])),
                t.get("detection", ""),
                json.dumps(t.get("mitigations", [])),
                t.get("url", ""),
                int(bool(t.get("is_subtechnique", False))),
            ),
        )

    def sources(self) -> list[dict[str, Any]]:
        rows = self.db.query("SELECT * FROM intel_sources ORDER BY name")
        return [
            {
                "name": r["name"],
                "url": r["url"],
                "sha256": r["sha256"],
                "published_at": r["published_at"],
                "last_sync": r["synced_at"],
                "records": r["record_count"],
                "offline_available": bool(r["offline_available"]),
                "provenance": r["provenance"],
            }
            for r in rows
        ]

    def import_file(self, source_type: str, path: str | Path) -> dict[str, Any]:
        st = (source_type or "").strip().lower()
        now = utcnow().isoformat()
        if st in {"nvd", "nvd_cve", "nvd_20"}:
            data, sha = read_bounded_json(path)
            recs = parse_nvd_cve_20(data)
            with self.db.tx() as c:
                for rec in recs:
                    self._upsert_cve_conn(c, rec, source=f"nvd:{Path(path).name}")
                c.execute(
                    "INSERT OR REPLACE INTO intel_sources(name, url, sha256, published_at, synced_at, record_count, offline_available, provenance) VALUES(?,?,?,?,?,?,1,?)",
                    ("nvd_cve", f"file://{Path(path).name}", sha, str(data.get("timestamp", "")), now, len(recs), f"Imported NVD 2.0 JSON ({len(recs)} CVEs)"),
                )
            count = len(recs)
        elif st in {"kev", "cisa_kev"}:
            data, sha = read_bounded_json(path)
            recs = parse_cisa_kev(data)
            with self.db.tx() as c:
                for k in recs:
                    existing = c.execute("SELECT cve_id FROM intel_cves WHERE cve_id=?", (k["cve_id"],)).fetchone()
                    if existing:
                        c.execute(
                            "UPDATE intel_cves SET in_kev=1, kev_date_added=?, kev_due_date=?, kev_action=? WHERE cve_id=?",
                            (k["date_added"], k["due_date"], k["required_action"], k["cve_id"]),
                        )
                    else:
                        self._upsert_cve_conn(
                            c,
                            {
                                "cve_id": k["cve_id"],
                                "description": k["short_description"] or k["name"],
                                "affected_products": [f"{k['vendor']}:{k['product']}"] if k["vendor"] or k["product"] else [],
                                "in_kev": True,
                                "kev_date_added": k["date_added"],
                                "kev_due_date": k["due_date"],
                                "kev_action": k["required_action"],
                            },
                            source="cisa_kev",
                        )
                c.execute(
                    "INSERT OR REPLACE INTO intel_sources(name, url, sha256, published_at, synced_at, record_count, offline_available, provenance) VALUES(?,?,?,?,?,?,1,?)",
                    ("cisa_kev", f"file://{Path(path).name}", sha, str(data.get("dateReleased", "")), now, len(recs), f"Imported CISA KEV ({len(recs)} entries)"),
                )
            count = len(recs)
        elif st in {"attack", "mitre_attack", "stix"}:
            data, sha = read_bounded_json(path)
            techs = parse_attack_stix21(data)
            with self.db.tx() as c:
                for t in techs:
                    self._upsert_attack_conn(c, t, source="mitre_attack")
                c.execute(
                    "INSERT OR REPLACE INTO intel_sources(name, url, sha256, published_at, synced_at, record_count, offline_available, provenance) VALUES(?,?,?,?,?,?,1,?)",
                    ("mitre_attack", f"file://{Path(path).name}", sha, "", now, len(techs), f"Imported MITRE ATT&CK STIX 2.1 ({len(techs)} techniques)"),
                )
            count = len(techs)
        elif st in {"doc", "markdown", "owasp", "kali"}:
            p = Path(path)
            if p.is_symlink() or not p.is_file():
                raise ValidationFailed(f"document must be a regular non-symlink file: {p}")
            raw = p.read_bytes()
            if len(raw) > MAX_IMPORT_BYTES:
                raise ValidationFailed("document exceeds size limit")
            sha = hashlib.sha256(raw).hexdigest()
            text = raw.decode("utf-8", errors="replace")
            chunks = chunk_markdown_doc(text, title=p.stem, source=st)
            with self.db.tx() as c:
                for ch in chunks:
                    c.execute(
                        "INSERT OR REPLACE INTO intel_docs(id, source, title, section, content, tags_json, imported_at) VALUES(?,?,?,?,?,?,?)",
                        (ch["id"], ch["source"], ch["title"], ch["section"], ch["content"], json.dumps(ch["tags"]), now),
                    )
                c.execute(
                    "INSERT OR REPLACE INTO intel_sources(name, url, sha256, published_at, synced_at, record_count, offline_available, provenance) VALUES(?,?,?,?,?,?,1,?)",
                    (f"doc:{p.name}", f"file://{p.name}", sha, "", now, len(chunks), f"Imported {len(chunks)} chunks from {p.name}"),
                )
            count = len(chunks)
        else:
            raise ValidationFailed(f"unsupported intel source type: {source_type}")

        if self.audit:
            self.audit.append("intelligence", "intel.import", st, {"path": str(path), "records": count, "sha256": sha})
        return {"source": st, "records": count, "sha256": sha}

    def _is_online_sync_allowed(self) -> bool:
        if self.settings is not None:
            v = self.settings.get("allow_online_sync", None)
            if v is not None:
                return bool(v)
        return bool(self.config.allow_online_sync) if self.config is not None else False

    async def sync(self, sources: list[str] | None = None) -> dict[str, Any]:
        if not self._is_online_sync_allowed():
            if self.audit:
                self.audit.append("intelligence", "intel.sync_denied", "", {"sources": sources or []})
            raise PolicyDenied("online intelligence sync is disabled (allow_online_sync=false)")
        targets = sources or ["cisa_kev"]
        synced: dict[str, Any] = {}
        async with httpx.AsyncClient(timeout=20.0, verify=True, follow_redirects=False) as client:
            for src in targets:
                if src not in ONLINE_URLS:
                    raise ValidationFailed(f"unknown online sync source: {src}")
                resp = await client.get(ONLINE_URLS[src])
                resp.raise_for_status()
                raw = resp.content
                if len(raw) > MAX_IMPORT_BYTES:
                    raise ValidationFailed(f"remote dataset {src} exceeded max byte limit")
                sha = hashlib.sha256(raw).hexdigest()
                data = json.loads(raw.decode("utf-8"))
                now = utcnow().isoformat()
                if src == "cisa_kev":
                    recs = parse_cisa_kev(data)
                    with self.db.tx() as c:
                        for k in recs:
                            self._upsert_cve_conn(
                                c,
                                {
                                    "cve_id": k["cve_id"],
                                    "description": k["short_description"] or k["name"],
                                    "in_kev": True,
                                    "kev_date_added": k["date_added"],
                                    "kev_due_date": k["due_date"],
                                    "kev_action": k["required_action"],
                                },
                                source="cisa_kev",
                            )
                        c.execute(
                            "INSERT OR REPLACE INTO intel_sources(name, url, sha256, published_at, synced_at, record_count, offline_available, provenance) VALUES(?,?,?,?,?,?,1,?)",
                            ("cisa_kev", ONLINE_URLS[src], sha, str(data.get("dateReleased", "")), now, len(recs), "Online CISA KEV sync"),
                        )
                    synced[src] = {"records": len(recs), "sha256": sha}
                elif src == "mitre_attack":
                    techs = parse_attack_stix21(data)
                    with self.db.tx() as c:
                        for t in techs:
                            self._upsert_attack_conn(c, t, source="mitre_attack")
                        c.execute(
                            "INSERT OR REPLACE INTO intel_sources(name, url, sha256, published_at, synced_at, record_count, offline_available, provenance) VALUES(?,?,?,?,?,?,1,?)",
                            ("mitre_attack", ONLINE_URLS[src], sha, "", now, len(techs), "Online MITRE ATT&CK STIX sync"),
                        )
                    synced[src] = {"records": len(techs), "sha256": sha}
                elif src == "nvd_recent":
                    recs = parse_nvd_cve_20(data)
                    with self.db.tx() as c:
                        for r in recs:
                            self._upsert_cve_conn(c, r, source="nvd_recent")
                        c.execute(
                            "INSERT OR REPLACE INTO intel_sources(name, url, sha256, published_at, synced_at, record_count, offline_available, provenance) VALUES(?,?,?,?,?,?,1,?)",
                            ("nvd_recent", ONLINE_URLS[src], sha, "", now, len(recs), "Online NVD recent sync"),
                        )
                    synced[src] = {"records": len(recs), "sha256": sha}
        if self.audit:
            self.audit.append("intelligence", "intel.sync", ",".join(targets), synced)
        return {"synced": synced}

    def map_cve_to_tools(self, cve_record: dict[str, Any]) -> list[dict[str, Any]]:
        catalog: ToolCatalog | None = self._catalog_provider() if callable(self._catalog_provider) else self._catalog_provider
        installed_names: set[str] | None = None
        if catalog is not None:
            try:
                installed_names = {sp.name for sp in catalog.all_specs() if catalog.status(sp.name).installed}
            except Exception:
                installed_names = None

        suggestions: list[dict[str, Any]] = []
        seen: set[str] = set()
        cwe_map = self._tool_map.get("cwe_mappings") or {}
        for cwe in cve_record.get("cwes", []):
            m = cwe_map.get(cwe)
            if not m:
                continue
            for tool in m.get("tools", []):
                if tool in seen:
                    continue
                seen.add(tool)
                suggestions.append(
                    {
                        "tool": tool,
                        "installed": (tool in installed_names) if installed_names is not None else None,
                        "relationship": "confirmed",
                        "basis": cwe,
                        "capabilities": m.get("capabilities", []),
                        "rationale": m.get("rationale", ""),
                    }
                )

        haystack = (" ".join(cve_record.get("affected_products", [])) + " " + cve_record.get("description", "")).lower()
        kw_map = self._tool_map.get("keyword_mappings") or {}
        for kw, m in kw_map.items():
            if kw.lower() in haystack:
                for tool in m.get("tools", []):
                    if tool in seen:
                        continue
                    seen.add(tool)
                    suggestions.append(
                        {
                            "tool": tool,
                            "installed": (tool in installed_names) if installed_names is not None else None,
                            "relationship": "hypothesis",
                            "basis": f"keyword:{kw}",
                            "capabilities": m.get("capabilities", []),
                            "rationale": m.get("rationale", ""),
                        }
                    )
        return suggestions

    def get_cve(self, cve_id: str) -> dict[str, Any]:
        cid = validate_cve_id(cve_id)
        r = self.db.one("SELECT * FROM intel_cves WHERE cve_id=?", (cid,))
        if r is None:
            raise NotFound(f"{cid} is not present in local intelligence datasets")
        rec = {
            "cve_id": r["cve_id"],
            "source": r["source"],
            "published": r["published"],
            "last_modified": r["last_modified"],
            "cvss_score": r["cvss_score"],
            "cvss_severity": r["cvss_severity"],
            "cvss_vector": r["cvss_vector"],
            "description": r["description"],
            "cwes": json.loads(r["cwes_json"]),
            "cpe_matches": json.loads(r["cpe_json"]),
            "affected_products": json.loads(r["products_json"]),
            "references": json.loads(r["references_json"]),
            "in_kev": bool(r["in_kev"]),
            "kev": (
                {
                    "date_added": r["kev_date_added"],
                    "due_date": r["kev_due_date"],
                    "required_action": r["kev_action"],
                }
                if r["in_kev"]
                else None
            ),
        }
        related_techs: list[dict[str, Any]] = []
        seen_t: set[str] = set()
        for cwe in rec["cwes"]:
            for tid in _CWE_TO_ATTACK_HYPOTHESIS.get(cwe, []):
                if tid not in seen_t:
                    seen_t.add(tid)
                    row_t = self.db.one("SELECT name FROM intel_attack WHERE technique_id=?", (tid,))
                    related_techs.append(
                        {
                            "technique_id": tid,
                            "name": row_t["name"] if row_t else "",
                            "relationship": "hypothesis",
                            "basis": cwe,
                        }
                    )
        rec["related_techniques"] = related_techs
        rec["tools"] = self.map_cve_to_tools(rec)
        return rec

    def get_attack(self, technique_id: str) -> dict[str, Any]:
        tid = (technique_id or "").strip().upper()
        if not re.fullmatch(r"T\d{4}(?:\.\d{3})?", tid):
            raise ValidationFailed(f"invalid MITRE ATT&CK technique ID: {technique_id!r}")
        r = self.db.one("SELECT * FROM intel_attack WHERE technique_id=?", (tid,))
        if r is None:
            raise NotFound(f"ATT&CK technique {tid} not found in local datasets")
        return {
            "technique_id": r["technique_id"],
            "stix_id": r["stix_id"],
            "source": r["source"],
            "name": r["name"],
            "description": r["description"],
            "tactics": json.loads(r["tactics_json"]),
            "platforms": json.loads(r["platforms_json"]),
            "detection": r["detection"],
            "mitigations": json.loads(r["mitigations_json"]),
            "url": r["url"],
            "is_subtechnique": bool(r["is_subtechnique"]),
        }

    def search(self, query: str, *, source: str | None = None, limit: int = 20) -> list[dict[str, Any]]:
        q_fts = _safe_fts_query(query)
        if not q_fts:
            return []
        results: list[dict[str, Any]] = []
        if source in {None, "", "cve", "nvd", "kev", "bootstrap"}:
            for r in self.db.query(
                "SELECT c.cve_id, c.cvss_score, c.cvss_severity, c.description, c.in_kev, c.source, bm25(intel_cves_fts) AS rank "
                "FROM intel_cves_fts JOIN intel_cves c ON c.rowid=intel_cves_fts.rowid "
                "WHERE intel_cves_fts MATCH ? ORDER BY rank LIMIT ?",
                (q_fts, limit),
            ):
                results.append(
                    {
                        "kind": "cve",
                        "id": r["cve_id"],
                        "title": f"{r['cve_id']} ({r['cvss_severity'] or 'N/A'} {r['cvss_score'] or ''})".strip(),
                        "snippet": r["description"][:300],
                        "in_kev": bool(r["in_kev"]),
                        "source": r["source"],
                    }
                )
        if source in {None, "", "attack", "mitre_attack", "bootstrap"}:
            for r in self.db.query(
                "SELECT a.technique_id, a.name, a.description, a.source, bm25(intel_attack_fts) AS rank "
                "FROM intel_attack_fts JOIN intel_attack a ON a.rowid=intel_attack_fts.rowid "
                "WHERE intel_attack_fts MATCH ? ORDER BY rank LIMIT ?",
                (q_fts, limit),
            ):
                results.append(
                    {
                        "kind": "attack",
                        "id": r["technique_id"],
                        "title": f"{r['technique_id']} — {r['name']}",
                        "snippet": r["description"][:300],
                        "source": r["source"],
                    }
                )
        if source in {None, "", "doc", "owasp", "kali", "bootstrap"}:
            for r in self.db.query(
                "SELECT d.id, d.title, d.section, d.content, d.source, bm25(intel_docs_fts) AS rank "
                "FROM intel_docs_fts JOIN intel_docs d ON d.rowid=intel_docs_fts.rowid "
                "WHERE intel_docs_fts MATCH ? ORDER BY rank LIMIT ?",
                (q_fts, limit),
            ):
                results.append(
                    {
                        "kind": "doc",
                        "id": r["id"],
                        "title": f"{r['title']} ({r['section']})",
                        "snippet": r["content"][:300],
                        "source": r["source"],
                    }
                )
        return results[:limit]
