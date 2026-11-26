"""Hardened importers for NVD CVE 2.0, MITRE ATT&CK STIX 2.1, CISA KEV, and Markdown/text docs.

All imported files are size-bounded, strictly validated, and stored as inert data.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from ..core.errors import ValidationFailed

MAX_IMPORT_BYTES = 64 * 1024 * 1024  # 64 MiB cap per local import
MAX_CHUNK_CHARS = 1800
_CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


def validate_cve_id(cve_id: str) -> str:
    s = (cve_id or "").strip().upper()
    if not _CVE_ID_RE.fullmatch(s):
        raise ValidationFailed(f"invalid CVE identifier: {cve_id!r}")
    return s


def read_bounded_json(path: Path | str, *, max_bytes: int = MAX_IMPORT_BYTES) -> tuple[Any, str]:
    p = Path(path)
    if p.is_symlink() or not p.is_file():
        raise ValidationFailed(f"intel source must be a regular non-symlink file: {p}")
    sz = p.stat().st_size
    if sz > max_bytes:
        raise ValidationFailed(f"intel dataset exceeds size limit ({sz} > {max_bytes})")
    raw = p.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as e:
        raise ValidationFailed(f"malformed JSON dataset: {e}") from e
    return data, sha


def parse_nvd_cve_20(data: Any) -> list[dict[str, Any]]:
    """Parse NVD API 2.0 JSON (`vulnerabilities[].cve`) into normalized records."""
    if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list):
        raise ValidationFailed("invalid NVD 2.0 payload: missing 'vulnerabilities' list")
    records: list[dict[str, Any]] = []
    for item in data["vulnerabilities"]:
        if not isinstance(item, dict):
            continue
        cve = item.get("cve")
        if not isinstance(cve, dict):
            continue
        cid = cve.get("id")
        if not isinstance(cid, str) or not _CVE_ID_RE.fullmatch(cid.strip().upper()):
            continue
        cid = cid.strip().upper()

        desc = ""
        for d in cve.get("descriptions") or []:
            if isinstance(d, dict) and d.get("lang") == "en":
                desc = str(d.get("value", ""))
                break
        if not desc and cve.get("descriptions"):
            first = cve["descriptions"][0]
            if isinstance(first, dict):
                desc = str(first.get("value", ""))

        score: float | None = None
        severity = ""
        vector = ""
        metrics = cve.get("metrics") or {}
        for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            lst = metrics.get(key)
            if isinstance(lst, list) and lst and isinstance(lst[0], dict):
                cv = lst[0].get("cvssData") or {}
                if isinstance(cv, dict):
                    if cv.get("baseScore") is not None:
                        try:
                            score = float(cv["baseScore"])
                        except (TypeError, ValueError):
                            score = None
                    severity = str(cv.get("baseSeverity") or lst[0].get("baseSeverity") or "").upper()
                    vector = str(cv.get("vectorString") or "")
                    break

        cwes: list[str] = []
        for w in cve.get("weaknesses") or []:
            if not isinstance(w, dict):
                continue
            for wd in w.get("description") or []:
                if isinstance(wd, dict):
                    val = str(wd.get("value", "")).strip()
                    if val.startswith("CWE-") and val not in cwes:
                        cwes.append(val)

        cpes: list[str] = []
        products: list[str] = []
        for cfg in cve.get("configurations") or []:
            if not isinstance(cfg, dict):
                continue
            for node in cfg.get("nodes") or []:
                if not isinstance(node, dict):
                    continue
                for cm in node.get("cpeMatch") or []:
                    if isinstance(cm, dict) and cm.get("criteria"):
                        crit = str(cm["criteria"])
                        if crit not in cpes:
                            cpes.append(crit)
                        parts = crit.split(":")
                        if len(parts) >= 5 and parts[3] and parts[4]:
                            prod = f"{parts[3]}:{parts[4]}"
                            if prod not in products:
                                products.append(prod)

        refs = [str(r.get("url")) for r in (cve.get("references") or []) if isinstance(r, dict) and r.get("url")]
        records.append(
            {
                "cve_id": cid,
                "published": str(cve.get("published") or ""),
                "last_modified": str(cve.get("lastModified") or ""),
                "cvss_score": score,
                "cvss_severity": severity,
                "cvss_vector": vector,
                "description": desc[:8000],
                "cwes": cwes,
                "cpe_matches": cpes[:100],
                "affected_products": products[:50],
                "references": refs[:40],
            }
        )
    return records


def parse_cisa_kev(data: Any) -> list[dict[str, Any]]:
    """Parse CISA Known Exploited Vulnerabilities catalog JSON."""
    if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list):
        raise ValidationFailed("invalid CISA KEV payload: missing 'vulnerabilities' list")
    out: list[dict[str, Any]] = []
    for v in data["vulnerabilities"]:
        if not isinstance(v, dict):
            continue
        cid = str(v.get("cveID") or "").strip().upper()
        if not _CVE_ID_RE.fullmatch(cid):
            continue
        out.append(
            {
                "cve_id": cid,
                "vendor": str(v.get("vendorProject") or ""),
                "product": str(v.get("product") or ""),
                "name": str(v.get("vulnerabilityName") or ""),
                "date_added": str(v.get("dateAdded") or ""),
                "due_date": str(v.get("dueDate") or ""),
                "short_description": str(v.get("shortDescription") or "")[:4000],
                "required_action": str(v.get("requiredAction") or "")[:2000],
                "known_ransomware": str(v.get("knownRansomwareCampaignUse") or ""),
            }
        )
    return out


def parse_attack_stix21(data: Any) -> list[dict[str, Any]]:
    """Parse MITRE ATT&CK STIX 2.1 bundle into normalized technique records."""
    if not isinstance(data, dict) or not isinstance(data.get("objects"), list):
        raise ValidationFailed("invalid STIX 2.1 bundle: missing 'objects' list")

    objs = [o for o in data["objects"] if isinstance(o, dict)]
    mitigations_by_id: dict[str, dict[str, str]] = {}
    for o in objs:
        if o.get("type") == "course-of-action" and not o.get("revoked") and not o.get("x_mitre_deprecated"):
            ext_id = ""
            for ref in o.get("external_references") or []:
                if isinstance(ref, dict) and ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
                    ext_id = str(ref["external_id"])
                    break
            mitigations_by_id[str(o.get("id"))] = {"id": ext_id or str(o.get("id")), "name": str(o.get("name") or "")}

    tech_mitigations: dict[str, list[dict[str, str]]] = {}
    for o in objs:
        if o.get("type") == "relationship" and o.get("relationship_type") == "mitigates":
            src = str(o.get("source_ref") or "")
            tgt = str(o.get("target_ref") or "")
            if src in mitigations_by_id and tgt:
                tech_mitigations.setdefault(tgt, []).append(mitigations_by_id[src])

    techniques: list[dict[str, Any]] = []
    for o in objs:
        if o.get("type") != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        tid = ""
        url = ""
        for ref in o.get("external_references") or []:
            if isinstance(ref, dict) and ref.get("source_name") == "mitre-attack":
                tid = str(ref.get("external_id") or "")
                url = str(ref.get("url") or "")
                if tid:
                    break
        if not tid:
            continue
        tactics = [
            str(kp.get("phase_name"))
            for kp in (o.get("kill_chain_phases") or [])
            if isinstance(kp, dict) and kp.get("phase_name")
        ]
        stix_id = str(o.get("id") or "")
        techniques.append(
            {
                "technique_id": tid.upper(),
                "stix_id": stix_id,
                "name": str(o.get("name") or ""),
                "description": str(o.get("description") or "")[:8000],
                "tactics": tactics,
                "platforms": [str(p) for p in (o.get("x_mitre_platforms") or [])],
                "detection": str(o.get("x_mitre_detection") or "")[:4000],
                "mitigations": tech_mitigations.get(stix_id, []),
                "url": url,
                "is_subtechnique": bool(o.get("x_mitre_is_subtechnique", "." in tid)),
            }
        )
    return techniques


def chunk_markdown_doc(text: str, *, title: str, source: str) -> list[dict[str, Any]]:
    """Split a markdown/text technical document into FTS-indexable section chunks."""
    chunks: list[dict[str, Any]] = []
    cur_section = "Overview"
    buf: list[str] = []
    idx = 0

    def flush() -> None:
        nonlocal idx
        body = "\n".join(buf).strip()
        if not body:
            return
        for off in range(0, len(body), MAX_CHUNK_CHARS):
            piece = body[off : off + MAX_CHUNK_CHARS].strip()
            if piece:
                chunks.append(
                    {
                        "id": hashlib.sha256(f"{source}:{title}:{cur_section}:{idx}".encode()).hexdigest()[:24],
                        "source": source,
                        "title": title,
                        "section": cur_section,
                        "content": piece,
                        "tags": [source.lower()],
                    }
                )
                idx += 1

    for line in (text or "").splitlines():
        if line.lstrip().startswith("#"):
            flush()
            buf = []
            cur_section = line.lstrip("#").strip()[:120] or cur_section
        else:
            buf.append(line)
    flush()
    return chunks
