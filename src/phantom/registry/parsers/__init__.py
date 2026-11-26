"""Pure, size-bounded, exception-safe output parsers for Kali security tools.

Every parser treats tool output strictly as untrusted data:
  * XML inputs reject <!DOCTYPE / <!ENTITY declarations before parsing (XXE / Billion Laughs defense).
  * Never calls eval / exec / shell.
  * Never raises on malformed or truncated inputs; returns ``{"parse_error": ..., "raw_excerpt": ...}``.
"""
from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from collections.abc import Callable
from typing import Any

MAX_PARSE_BYTES = 4_000_000
_UNSAFE_XML_RE = re.compile(r"<!\s*ENTITY\b|<!\s*DOCTYPE\b[^>]*\[", re.IGNORECASE)


def _clip(text: str, limit: int = MAX_PARSE_BYTES) -> str:
    return text[:limit] if len(text) > limit else text


def _err(reason: str, text: str) -> dict[str, Any]:
    return {"parse_error": reason, "raw_excerpt": text[:400]}


def parse_nmap_xml(text: str) -> dict[str, Any]:
    s = _clip(text or "").strip()
    if not s:
        return _err("empty nmap xml", text)
    if _UNSAFE_XML_RE.search(s):
        return _err("xml entity/internal-dtd declarations rejected", s)
    # Strip benign bare <!DOCTYPE nmaprun> emitted by Nmap so standard ElementTree parses cleanly
    s = re.sub(r"<!\s*DOCTYPE\s+nmaprun\s*>", "", s, count=1, flags=re.IGNORECASE)
    try:
        root = ET.fromstring(s)
    except ET.ParseError as e:
        return _err(f"invalid xml: {e}", s)
    if root.tag != "nmaprun":
        return _err(f"unexpected root tag: {root.tag}", s)

    hosts: list[dict[str, Any]] = []
    for h_el in root.findall("host"):
        status_el = h_el.find("status")
        state = status_el.attrib.get("state", "unknown") if status_el is not None else "unknown"
        addrs = [
            {"addr": a.attrib.get("addr", ""), "addrtype": a.attrib.get("addrtype", "")}
            for a in h_el.findall("address")
            if a.attrib.get("addr")
        ]
        hostnames = [
            hn.attrib.get("name", "")
            for hn in h_el.findall("./hostnames/hostname")
            if hn.attrib.get("name")
        ]
        ports: list[dict[str, Any]] = []
        for p_el in h_el.findall("./ports/port"):
            st_el = p_el.find("state")
            svc_el = p_el.find("service")
            scripts = [
                {"id": sc.attrib.get("id", ""), "output": (sc.attrib.get("output", "") or "")[:1000]}
                for sc in p_el.findall("script")
            ]
            ports.append(
                {
                    "protocol": p_el.attrib.get("protocol", "tcp"),
                    "port": int(p_el.attrib.get("portid", 0) or 0),
                    "state": st_el.attrib.get("state", "unknown") if st_el is not None else "unknown",
                    "reason": st_el.attrib.get("reason", "") if st_el is not None else "",
                    "service": svc_el.attrib.get("name", "") if svc_el is not None else "",
                    "product": svc_el.attrib.get("product", "") if svc_el is not None else "",
                    "version": svc_el.attrib.get("version", "") if svc_el is not None else "",
                    "extrainfo": svc_el.attrib.get("extrainfo", "") if svc_el is not None else "",
                    "scripts": scripts,
                }
            )
        hosts.append({"state": state, "addresses": addrs, "hostnames": hostnames, "ports": ports})

    summary_el = root.find("./runstats/finished")
    return {
        "scanner": root.attrib.get("scanner", "nmap"),
        "version": root.attrib.get("version", ""),
        "hosts": hosts,
        "summary": summary_el.attrib.get("summary", "") if summary_el is not None else "",
    }


def parse_tshark_json(text: str) -> dict[str, Any]:
    s = _clip(text or "").strip()
    if not s:
        return _err("empty tshark output", text)
    try:
        data = json.loads(s)
    except json.JSONDecodeError as e:
        return _err(f"invalid json: {e}", s)
    if not isinstance(data, list):
        return _err("expected json packet list", s)
    protocols: dict[str, int] = {}
    endpoints: set[str] = set()
    packets: list[dict[str, Any]] = []
    for pkt in data[:500]:
        layers = pkt.get("_source", {}).get("layers", {}) if isinstance(pkt, dict) else {}
        frame = layers.get("frame", {}) if isinstance(layers, dict) else {}
        ip = layers.get("ip", {}) if isinstance(layers, dict) else {}
        proto_str = str(frame.get("frame.protocols", ""))
        for pr in proto_str.split(":"):
            if pr:
                protocols[pr] = protocols.get(pr, 0) + 1
        src = ip.get("ip.src")
        dst = ip.get("ip.dst")
        if src:
            endpoints.add(str(src))
        if dst:
            endpoints.add(str(dst))
        packets.append({"src": src, "dst": dst, "protocols": proto_str, "len": frame.get("frame.len")})
    return {"packet_count": len(data), "protocols": protocols, "endpoints": sorted(endpoints), "sample": packets[:25]}


def parse_nikto_json(text: str) -> dict[str, Any]:
    s = _clip(text or "").strip()
    if not s:
        return _err("empty nikto output", text)
    try:
        data = json.loads(s)
    except json.JSONDecodeError as e:
        return _err(f"invalid nikto json: {e}", s)
    hosts = data if isinstance(data, list) else [data]
    findings: list[dict[str, Any]] = []
    for h in hosts:
        if not isinstance(h, dict):
            continue
        for v in h.get("vulnerabilities", []):
            if isinstance(v, dict):
                findings.append(
                    {
                        "id": str(v.get("id", "")),
                        "method": str(v.get("method", "")),
                        "url": str(v.get("url", "")),
                        "msg": str(v.get("msg", ""))[:500],
                    }
                )
    return {"host_count": len(hosts), "findings": findings}


def parse_dig_text(text: str) -> dict[str, Any]:
    s = _clip(text or "")
    records: list[dict[str, Any]] = []
    in_answer = False
    status = ""
    for line in s.splitlines():
        st = line.strip()
        if "status:" in st:
            m = re.search(r"status:\s*([A-Z]+)", st)
            if m:
                status = m.group(1)
        if st.startswith(";; ANSWER SECTION"):
            in_answer = True
            continue
        if st.startswith(";;") and in_answer:
            in_answer = False
            continue
        if not st or st.startswith(";"):
            continue
        parts = st.split()
        if len(parts) >= 5 and parts[2] in {"IN", "CH", "HS"}:
            records.append(
                {
                    "name": parts[0],
                    "ttl": int(parts[1]) if parts[1].isdigit() else None,
                    "class": parts[2],
                    "type": parts[3],
                    "value": " ".join(parts[4:]),
                }
            )
    return {"status": status or "UNKNOWN", "records": records}


def parse_whois_text(text: str) -> dict[str, Any]:
    s = _clip(text or "")
    kv: dict[str, str] = {}
    name_servers: list[str] = []
    for line in s.splitlines():
        if ":" not in line or line.lstrip().startswith(("%", "#")):
            continue
        k, v = line.split(":", 1)
        k = k.strip().lower()
        v = v.strip()
        if not v:
            continue
        if k in {"name server", "nserver"}:
            name_servers.append(v)
        elif k in {"domain name", "registrar", "creation date", "registry expiry date", "orgname", "netrange", "cidr", "country"}:
            kv[k] = v
    return {"fields": kv, "name_servers": name_servers[:30]}


def parse_readelf_text(text: str) -> dict[str, Any]:
    s = _clip(text or "")
    header: dict[str, str] = {}
    sections: list[dict[str, str]] = []
    for line in s.splitlines():
        st = line.strip()
        if ":" in st and not st.startswith("["):
            k, v = st.split(":", 1)
            key = k.strip()
            if key in {"Class", "Data", "Type", "Machine", "Entry point address", "OS/ABI"}:
                header[key] = v.strip()
        m = re.match(r"^\[\s*(\d+)\]\s+(\S+)\s+(\S+)\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)", st)
        if m:
            sections.append({"index": m.group(1), "name": m.group(2), "type": m.group(3), "addr": m.group(4), "offset": m.group(5)})
    if not header and not sections:
        return _err("unrecognized readelf output", s)
    return {"header": header, "sections": sections}


def parse_strings_text(text: str) -> dict[str, Any]:
    s = _clip(text or "")
    lines = [ln for ln in s.splitlines() if ln.strip()]
    urls = [ln for ln in lines if re.search(r"https?://", ln)][:50]
    ips = [ln for ln in lines if re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", ln)][:50]
    return {"count": len(lines), "urls": urls, "ips": ips, "sample": lines[:200]}


def parse_file_text(text: str) -> dict[str, Any]:
    s = _clip(text or "").strip()
    if not s:
        return _err("empty file output", text)
    entries = []
    for line in s.splitlines():
        if ":" in line:
            path, desc = line.split(":", 1)
            entries.append({"path": path.strip(), "description": desc.strip()})
        else:
            entries.append({"path": "", "description": line.strip()})
    return {"entries": entries}


def parse_sha256sum_text(text: str) -> dict[str, Any]:
    s = _clip(text or "")
    hashes = []
    for line in s.splitlines():
        m = re.match(r"^([0-9a-fA-F]{64})\s+[* ]?(.+)$", line.strip())
        if m:
            hashes.append({"sha256": m.group(1).lower(), "path": m.group(2).strip()})
    if not hashes:
        return _err("no sha256sum lines parsed", s)
    return {"hashes": hashes}


def parse_exiftool_json(text: str) -> dict[str, Any]:
    s = _clip(text or "").strip()
    if not s:
        return _err("empty exiftool json", text)
    try:
        data = json.loads(s)
    except json.JSONDecodeError as e:
        return _err(f"invalid exiftool json: {e}", s)
    if isinstance(data, list):
        return {"files": data[:100]}
    if isinstance(data, dict):
        return {"files": [data]}
    return _err("unexpected exiftool json type", s)


def parse_fls_bodyfile(text: str) -> dict[str, Any]:
    s = _clip(text or "")
    events = []
    for line in s.splitlines():
        st = line.strip()
        if not st or st.startswith("#"):
            continue
        parts = st.split("|")
        if len(parts) >= 11:
            events.append(
                {
                    "md5": parts[0],
                    "name": parts[1],
                    "inode": parts[2],
                    "mode": parts[3],
                    "uid": parts[4],
                    "gid": parts[5],
                    "size": int(parts[6]) if parts[6].isdigit() else 0,
                    "atime": int(parts[7]) if parts[7].isdigit() else 0,
                    "mtime": int(parts[8]) if parts[8].isdigit() else 0,
                    "ctime": int(parts[9]) if parts[9].isdigit() else 0,
                    "crtime": int(parts[10]) if parts[10].isdigit() else 0,
                }
            )
    return {"count": len(events), "entries": events[:2000]}


def parse_yara_text(text: str) -> dict[str, Any]:
    s = _clip(text or "")
    matches = []
    for line in s.splitlines():
        st = line.strip()
        if not st or st.startswith("0x"):
            continue
        parts = st.split(None, 1)
        if len(parts) == 2:
            matches.append({"rule": parts[0], "target": parts[1]})
    return {"match_count": len(matches), "matches": matches}


def parse_clamscan_text(text: str) -> dict[str, Any]:
    s = _clip(text or "")
    results = []
    infected = 0
    for line in s.splitlines():
        if ":" not in line:
            continue
        path, status = line.rsplit(":", 1)
        status = status.strip()
        is_hit = status.endswith("FOUND")
        if is_hit:
            infected += 1
        results.append({"path": path.strip(), "status": status, "infected": is_hit})
    return {"scanned": len(results), "infected": infected, "results": results}


def parse_curl_headers(text: str) -> dict[str, Any]:
    s = _clip(text or "")
    blocks = [b.strip() for b in re.split(r"\r?\n\r?\n", s) if b.strip()]
    hops = []
    for blk in blocks:
        lines = blk.splitlines()
        status_line = lines[0] if lines else ""
        m = re.match(r"^HTTP/([0-9.]+)\s+(\d{3})(?:\s+(.*))?$", status_line.strip())
        if not m:
            continue
        hdrs: dict[str, str] = {}
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                hdrs[k.strip().lower()] = v.strip()
        hops.append({"http_version": m.group(1), "status": int(m.group(2)), "reason": (m.group(3) or "").strip(), "headers": hdrs})
    if not hops:
        return _err("no HTTP header blocks parsed", s)
    final_hdrs = hops[-1]["headers"]
    sec_posture = {
        h: h in final_hdrs
        for h in ("strict-transport-security", "content-security-policy", "x-frame-options", "x-content-type-options")
    }
    return {"hops": hops, "final_status": hops[-1]["status"], "security_headers": sec_posture}


PARSERS: dict[str, Callable[[str], dict[str, Any]]] = {
    "nmap_xml": parse_nmap_xml,
    "tshark_json": parse_tshark_json,
    "nikto_json": parse_nikto_json,
    "dig_text": parse_dig_text,
    "whois_text": parse_whois_text,
    "readelf_text": parse_readelf_text,
    "strings_text": parse_strings_text,
    "file_text": parse_file_text,
    "sha256sum_text": parse_sha256sum_text,
    "exiftool_json": parse_exiftool_json,
    "fls_bodyfile": parse_fls_bodyfile,
    "yara_text": parse_yara_text,
    "clamscan_text": parse_clamscan_text,
    "curl_headers": parse_curl_headers,
}


def parse_output(parser_name: str | None, text: str) -> dict[str, Any]:
    if not parser_name:
        return {"raw_excerpt": _clip(text or "", 4000)}
    fn = PARSERS.get(parser_name)
    if fn is None:
        return {"parse_error": f"unknown parser: {parser_name}", "raw_excerpt": _clip(text or "", 400)}
    try:
        return fn(text)
    except Exception as e:
        return _err(f"parser exception: {e}", text or "")
