"""OSINT Workbench: workspaces, IDN/defang normalized entities, provenance relations, node-link graph, export, and passive research."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import re
from typing import Any
from urllib.parse import urlsplit, urlunsplit
import zipfile

from ..core.errors import NotFound, PolicyDenied, ValidationFailed
from ..core.services import Services, new_id
from ..core.types import ToolProposal, Verdict

ALLOWED_ENTITY_TYPES = frozenset(
    {"domain", "ip", "email", "url", "asn", "org", "person", "username", "hash", "cidr", "certificate", "other"}
)
PASSIVE_OSINT_TOOLS = frozenset({"whois", "dig", "theharvester", "dnsrecon"})

_IPV4_FIND_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def refang(value: str) -> str:
    v = value.strip()
    v = re.sub(r"^hxxps://", "https://", v, flags=re.IGNORECASE)
    v = re.sub(r"^hxxp://", "http://", v, flags=re.IGNORECASE)
    v = v.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":").replace("[@]", "@")
    return v


def _idna_domain(host: str) -> str:
    cleaned = host.strip().strip(".").lower()
    if not cleaned:
        raise ValidationFailed("empty domain name")
    labels = cleaned.split(".")
    encoded_labels: list[str] = []
    for lbl in labels:
        if not lbl:
            raise ValidationFailed(f"invalid empty label in domain {host!r}")
        try:
            asc = lbl.encode("idna").decode("ascii")
        except UnicodeError as e:
            raise ValidationFailed(f"invalid IDN domain label {lbl!r}: {e}") from e
        encoded_labels.append(asc)
    return ".".join(encoded_labels)


def normalize_entity(entity_type: str, value: str) -> tuple[str, str]:
    """Validate and canonicalize an OSINT entity (defang reversal + IDN punycode normalization)."""
    etype = entity_type.strip().lower()
    if etype not in ALLOWED_ENTITY_TYPES:
        raise ValidationFailed(f"unsupported entity type {entity_type!r}; allowed: {sorted(ALLOWED_ENTITY_TYPES)}")
    if not isinstance(value, str) or not value.strip():
        raise ValidationFailed("entity value must be non-empty")

    refanged = refang(value)
    if etype == "domain":
        return etype, _idna_domain(refanged)
    if etype == "ip":
        try:
            return etype, str(ipaddress.ip_address(refanged))
        except ValueError as e:
            raise ValidationFailed(f"invalid IP address {value!r}: {e}") from e
    if etype == "cidr":
        try:
            return etype, str(ipaddress.ip_network(refanged, strict=False))
        except ValueError as e:
            raise ValidationFailed(f"invalid CIDR {value!r}: {e}") from e
    if etype == "email":
        if "@" not in refanged:
            raise ValidationFailed(f"invalid email address {value!r}")
        local, dom = refanged.rsplit("@", 1)
        return etype, f"{local.strip().lower()}@{_idna_domain(dom)}"
    if etype == "url":
        parts = urlsplit(refanged)
        if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
            raise ValidationFailed(f"invalid http/https URL {value!r}")
        norm_host = _idna_domain(parts.hostname)
        netloc = f"{norm_host}:{parts.port}" if parts.port else norm_host
        return etype, urlunsplit((parts.scheme.lower(), netloc, parts.path or "/", parts.query, ""))
    return etype, refanged.strip()


class OsintService:
    """Structured OSINT graph workspace manager and passive-only research runner."""

    def __init__(self, svc: Services):
        self.svc = svc

    def list_workspaces(self) -> list[dict[str, Any]]:
        rows = self.svc.db.query("SELECT * FROM workbench_osint_workspaces ORDER BY created_at DESC")
        return [dict(r) for r in rows]

    def create_workspace(self, name: str, description: str = "") -> dict[str, Any]:
        clean = (name or "").strip()
        if not clean or len(clean) > 80:
            raise ValidationFailed("workspace name must be 1..80 characters")
        if self.svc.db.one("SELECT 1 FROM workbench_osint_workspaces WHERE name=?", (clean,)):
            raise ValidationFailed(f"OSINT workspace already exists: {clean!r}")
        ws_id = new_id("ws")
        now = _now_iso()
        with self.svc.db.tx() as c:
            c.execute(
                "INSERT INTO workbench_osint_workspaces(id, name, description, created_at) VALUES(?,?,?,?)",
                (ws_id, clean, description[:500], now),
            )
        return {"id": ws_id, "name": clean, "description": description[:500], "created_at": now}

    def resolve_workspace(self, ws_ref: str) -> dict[str, Any]:
        row = self.svc.db.one(
            "SELECT * FROM workbench_osint_workspaces WHERE id=? OR name=?",
            (ws_ref, ws_ref),
        )
        if not row:
            raise NotFound(f"OSINT workspace not found: {ws_ref!r}")
        return dict(row)

    def add_source(
        self,
        ws_ref: str,
        *,
        kind: str,
        uri: str = "",
        title: str = "",
        meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        ws = self.resolve_workspace(ws_ref)
        if not kind or not kind.strip():
            raise ValidationFailed("source kind is required")
        src_id = new_id("osrc")
        now = _now_iso()
        with self.svc.db.tx() as c:
            c.execute(
                """
                INSERT INTO workbench_osint_sources(id, workspace_id, kind, uri, title, captured_at, meta_json)
                VALUES(?,?,?,?,?,?,?)
                """,
                (src_id, ws["id"], kind.strip(), uri[:1000], title[:300], now, json.dumps(meta or {}, default=str)),
            )
        return {
            "id": src_id,
            "workspace_id": ws["id"],
            "kind": kind.strip(),
            "uri": uri[:1000],
            "title": title[:300],
            "captured_at": now,
            "meta": meta or {},
        }

    def add_entity(
        self,
        ws_ref: str,
        *,
        entity_type: str,
        value: str,
        confidence: float = 0.7,
        source_id: str | None = None,
        meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        ws = self.resolve_workspace(ws_ref)
        if not 0.0 <= float(confidence) <= 1.0:
            raise ValidationFailed("confidence must be in [0.0, 1.0]")
        etype, norm = normalize_entity(entity_type, value)
        if source_id and not self.svc.db.one(
            "SELECT 1 FROM workbench_osint_sources WHERE id=? AND workspace_id=?", (source_id, ws["id"])
        ):
            raise NotFound(f"provenance source not found in workspace: {source_id!r}")

        existing = self.svc.db.one(
            "SELECT * FROM workbench_osint_entities WHERE workspace_id=? AND type=? AND normalized=?",
            (ws["id"], etype, norm),
        )
        if existing:
            d = dict(existing)
            d["meta"] = json.loads(d.pop("meta_json", "{}") or "{}")
            return d

        ent_id = new_id("oent")
        now = _now_iso()
        with self.svc.db.tx() as c:
            c.execute(
                """
                INSERT INTO workbench_osint_entities(
                    id, workspace_id, type, value, normalized, confidence, source_id, meta_json, created_at
                ) VALUES(?,?,?,?,?,?,?,?,?)
                """,
                (
                    ent_id,
                    ws["id"],
                    etype,
                    value.strip(),
                    norm,
                    round(float(confidence), 3),
                    source_id,
                    json.dumps(meta or {}, default=str),
                    now,
                ),
            )
        return {
            "id": ent_id,
            "workspace_id": ws["id"],
            "type": etype,
            "value": value.strip(),
            "normalized": norm,
            "confidence": round(float(confidence), 3),
            "source_id": source_id,
            "meta": meta or {},
            "created_at": now,
        }

    def add_relation(
        self,
        ws_ref: str,
        *,
        src_entity_id: str,
        dst_entity_id: str,
        relation: str,
        confidence: float = 0.7,
        source_id: str | None = None,
        meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        ws = self.resolve_workspace(ws_ref)
        rel_name = (relation or "").strip()
        if not rel_name:
            raise ValidationFailed("relation label is required")
        if not 0.0 <= float(confidence) <= 1.0:
            raise ValidationFailed("confidence must be in [0.0, 1.0]")
        for eid in (src_entity_id, dst_entity_id):
            if not self.svc.db.one(
                "SELECT 1 FROM workbench_osint_entities WHERE id=? AND workspace_id=?", (eid, ws["id"])
            ):
                raise NotFound(f"entity {eid!r} not found in workspace {ws['name']!r}")
        if source_id and not self.svc.db.one(
            "SELECT 1 FROM workbench_osint_sources WHERE id=? AND workspace_id=?", (source_id, ws["id"])
        ):
            raise NotFound(f"provenance source not found in workspace: {source_id!r}")

        rel_id = new_id("orel")
        now = _now_iso()
        with self.svc.db.tx() as c:
            c.execute(
                """
                INSERT INTO workbench_osint_relations(
                    id, workspace_id, src_entity_id, dst_entity_id, relation, source_id, confidence, meta_json, created_at
                ) VALUES(?,?,?,?,?,?,?,?,?)
                """,
                (
                    rel_id,
                    ws["id"],
                    src_entity_id,
                    dst_entity_id,
                    rel_name,
                    source_id,
                    round(float(confidence), 3),
                    json.dumps(meta or {}, default=str),
                    now,
                ),
            )
        return {
            "id": rel_id,
            "workspace_id": ws["id"],
            "src_entity_id": src_entity_id,
            "dst_entity_id": dst_entity_id,
            "relation": rel_name,
            "source_id": source_id,
            "confidence": round(float(confidence), 3),
            "meta": meta or {},
            "created_at": now,
        }

    def graph(self, ws_ref: str) -> dict[str, Any]:
        ws = self.resolve_workspace(ws_ref)
        ent_rows = self.svc.db.query("SELECT * FROM workbench_osint_entities WHERE workspace_id=? ORDER BY created_at", (ws["id"],))
        rel_rows = self.svc.db.query("SELECT * FROM workbench_osint_relations WHERE workspace_id=? ORDER BY created_at", (ws["id"],))
        src_rows = self.svc.db.query("SELECT * FROM workbench_osint_sources WHERE workspace_id=? ORDER BY captured_at", (ws["id"],))

        nodes = []
        for r in ent_rows:
            d = dict(r)
            d["meta"] = json.loads(d.pop("meta_json", "{}") or "{}")
            nodes.append(d)

        edges = []
        for r in rel_rows:
            d = dict(r)
            d["meta"] = json.loads(d.pop("meta_json", "{}") or "{}")
            d["source"] = d["src_entity_id"]
            d["target"] = d["dst_entity_id"]
            edges.append(d)

        sources = []
        for r in src_rows:
            d = dict(r)
            d["meta"] = json.loads(d.pop("meta_json", "{}") or "{}")
            sources.append(d)

        return {"workspace": ws, "nodes": nodes, "edges": edges, "sources": sources}

    def export(self, ws_ref: str, fmt: str = "json") -> dict[str, Any]:
        bundle = self.graph(ws_ref)
        bundle["exported_at"] = _now_iso()
        if fmt == "json":
            return bundle
        if fmt == "zip":
            export_dir = self.svc.config.workdir.resolve() / "exports"
            export_dir.mkdir(parents=True, exist_ok=True)
            out_zip = export_dir / f"osint_{bundle['workspace']['id']}.zip"
            payload_bytes = json.dumps(bundle, indent=2, sort_keys=True).encode("utf-8")
            with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("workspace_graph.json", payload_bytes)
                manifest = {
                    "workspace_id": bundle["workspace"]["id"],
                    "workspace_name": bundle["workspace"]["name"],
                    "exported_at": bundle["exported_at"],
                    "workspace_graph_sha256": hashlib.sha256(payload_bytes).hexdigest(),
                }
                zf.writestr("manifest.json", json.dumps(manifest, indent=2, sort_keys=True))
            return {
                "format": "zip",
                "archive_path": str(out_zip),
                "sha256": hashlib.sha256(out_zip.read_bytes()).hexdigest(),
                "workspace": bundle["workspace"],
            }
        raise ValidationFailed("export format must be 'json' or 'zip'")

    async def research(self, ws_ref: str, query: str, tool: str | None = None) -> dict[str, Any]:
        """Run strictly passive OSINT lookup (`whois`/`dig`) via `ToolInvoker` and record provenance."""
        ws = self.resolve_workspace(ws_ref)
        clean_q = refang(query)
        if not clean_q:
            raise ValidationFailed("research query must be non-empty")

        chosen_tool = (tool or "").strip().lower()
        if chosen_tool and chosen_tool not in PASSIVE_OSINT_TOOLS:
            raise PolicyDenied(f"OSINT research permits passive tools only ({sorted(PASSIVE_OSINT_TOOLS)}); got {tool!r}")

        try:
            ipaddress.ip_address(clean_q)
            q_type = "ip"
            norm_q = clean_q
            if not chosen_tool:
                chosen_tool = "whois"
        except ValueError:
            q_type = "domain"
            norm_q = _idna_domain(clean_q)
            if not chosen_tool:
                chosen_tool = "dig"

        invoker = self.svc.extra.get("invoker")
        if invoker is None or not hasattr(invoker, "invoke"):
            raise PolicyDenied("ToolInvoker is not configured for OSINT passive research")

        proposal = ToolProposal(
            task_id=new_id("osint"),
            agent="osint",
            tool=chosen_tool,
            args={"target": norm_q},
            target=norm_q,
            rationale=f"passive OSINT {chosen_tool} lookup for {norm_q}",
        )
        decision, exec_res = await invoker.invoke(proposal)
        if decision.verdict == Verdict.DENY:
            raise PolicyDenied("; ".join(decision.reasons) or "OSINT research denied by policy", decision.reasons)

        stdout = exec_res.stdout if exec_res is not None else ""
        src = self.add_source(
            ws["id"],
            kind=f"tool:{chosen_tool}",
            title=f"{chosen_tool} {norm_q}",
            meta={"execution_id": exec_res.execution_id if exec_res else None},
        )
        root_ent = self.add_entity(ws["id"], entity_type=q_type, value=norm_q, confidence=0.95, source_id=src["id"])

        discovered: list[dict[str, Any]] = []
        if q_type == "domain" and stdout:
            for ip_s in sorted(set(_IPV4_FIND_RE.findall(stdout)))[:25]:
                try:
                    ip_ent = self.add_entity(ws["id"], entity_type="ip", value=ip_s, confidence=0.85, source_id=src["id"])
                    self.add_relation(
                        ws["id"],
                        src_entity_id=root_ent["id"],
                        dst_entity_id=ip_ent["id"],
                        relation="resolves_to",
                        confidence=0.85,
                        source_id=src["id"],
                    )
                    discovered.append(ip_ent)
                except ValidationFailed:
                    continue

        return {
            "workspace_id": ws["id"],
            "query": norm_q,
            "tool": chosen_tool,
            "source": src,
            "entity": root_ent,
            "discovered_entities": discovered,
            "decision": decision.model_dump(),
            "output": stdout,
        }
