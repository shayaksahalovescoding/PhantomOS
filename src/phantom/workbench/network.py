"""Network Intelligence Workbench: hardened Nmap XML asset inventory, topology graph, and PCAP analysis."""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import socket
import struct
from typing import Any, Iterable
import xml.etree.ElementTree as ET

from ..core.errors import PolicyDenied, ValidationFailed
from ..core.services import Services, new_id
from ..core.types import ToolProposal, Verdict
from .common import resolve_confined_path

MAX_NMAP_XML_BYTES = 20 * 1024 * 1024
_FORBIDDEN_XML_DECL_RE = re.compile(r"<!\s*(DOCTYPE|ENTITY|ELEMENT|ATTLIST)\b", re.IGNORECASE)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def parse_nmap_xml(xml_content: str | bytes) -> dict[str, Any]:
    """Hardened Nmap XML parser explicitly blocking DTD/ENTITY XML bombs and XXE declarations."""
    raw_bytes = xml_content.encode("utf-8") if isinstance(xml_content, str) else bytes(xml_content)
    if not raw_bytes.strip():
        raise ValidationFailed("empty Nmap XML input")
    if len(raw_bytes) > MAX_NMAP_XML_BYTES:
        raise ValidationFailed(f"Nmap XML exceeds maximum allowed size ({MAX_NMAP_XML_BYTES} bytes)")

    text = raw_bytes.decode("utf-8", errors="replace")
    if _FORBIDDEN_XML_DECL_RE.search(text):
        raise ValidationFailed("XML DTD/ENTITY declarations are forbidden (XML bomb / XXE protection)")

    try:
        root = ET.fromstring(text)  # noqa: S314 - DTD/ENTITY rejected above before parse
    except ET.ParseError as e:
        raise ValidationFailed(f"malformed Nmap XML: {e}") from e

    if root.tag != "nmaprun":
        raise ValidationFailed(f"expected <nmaprun> root element, got <{root.tag}>")

    scanner = root.attrib.get("scanner", "nmap")
    args = root.attrib.get("args", "")
    hosts: list[dict[str, Any]] = []

    for host_el in root.findall("host"):
        status_el = host_el.find("status")
        state = status_el.attrib.get("state", "up") if status_el is not None else "up"

        ip_addr = ""
        mac_addr = ""
        vendor = ""
        for addr_el in host_el.findall("address"):
            atype = addr_el.attrib.get("addrtype", "")
            addr = addr_el.attrib.get("addr", "")
            if atype in ("ipv4", "ipv6") and not ip_addr:
                ip_addr = addr
            elif atype == "mac":
                mac_addr = addr
                vendor = addr_el.attrib.get("vendor", "")
        if not ip_addr:
            continue

        hostname = ""
        hn_el = host_el.find("hostnames/hostname")
        if hn_el is not None:
            hostname = hn_el.attrib.get("name", "")

        os_guess = ""
        osm_el = host_el.find("os/osmatch")
        if osm_el is not None:
            os_guess = osm_el.attrib.get("name", "")

        ports: list[dict[str, Any]] = []
        for port_el in host_el.findall("ports/port"):
            proto = port_el.attrib.get("protocol", "tcp")
            try:
                portid = int(port_el.attrib.get("portid", "0"))
            except ValueError:
                continue
            pstate_el = port_el.find("state")
            pstate = pstate_el.attrib.get("state", "unknown") if pstate_el is not None else "unknown"
            svc_el = port_el.find("service")
            svc_name = svc_el.attrib.get("name", "") if svc_el is not None else ""
            product = svc_el.attrib.get("product", "") if svc_el is not None else ""
            version = svc_el.attrib.get("version", "") if svc_el is not None else ""
            ports.append(
                {
                    "port": portid,
                    "protocol": proto,
                    "state": pstate,
                    "service": svc_name,
                    "product": product,
                    "version": version,
                }
            )

        hosts.append(
            {
                "ip": ip_addr,
                "hostname": hostname,
                "mac": mac_addr,
                "vendor": vendor,
                "os_guess": os_guess,
                "state": state,
                "ports": sorted(ports, key=lambda p: (p["port"], p["protocol"])),
            }
        )

    return {"scanner": scanner, "args": args, "hosts": hosts}


def _parse_ipv4_packet(pkt: bytes, l3_off: int) -> tuple[str | None, str | None, str, int | None, int | None]:
    if l3_off + 20 > len(pkt):
        return None, None, "OTHER", None, None
    ver_ihl = pkt[l3_off]
    version = ver_ihl >> 4
    if version == 4:
        ihl = (ver_ihl & 0x0F) * 4
        if ihl < 20 or l3_off + ihl > len(pkt):
            return None, None, "OTHER", None, None
        proto_num = pkt[l3_off + 9]
        src_ip = socket.inet_ntop(socket.AF_INET, pkt[l3_off + 12 : l3_off + 16])
        dst_ip = socket.inet_ntop(socket.AF_INET, pkt[l3_off + 16 : l3_off + 20])
        l4_off = l3_off + ihl
    elif version == 6 and l3_off + 40 <= len(pkt):
        proto_num = pkt[l3_off + 6]
        src_ip = socket.inet_ntop(socket.AF_INET6, pkt[l3_off + 8 : l3_off + 24])
        dst_ip = socket.inet_ntop(socket.AF_INET6, pkt[l3_off + 24 : l3_off + 40])
        l4_off = l3_off + 40
    else:
        return None, None, "OTHER", None, None

    if proto_num == 6:  # TCP
        if l4_off + 4 <= len(pkt):
            sport, dport = struct.unpack_from("!HH", pkt, l4_off)
            return src_ip, dst_ip, "TCP", sport, dport
        return src_ip, dst_ip, "TCP", None, None
    if proto_num == 17:  # UDP
        if l4_off + 4 <= len(pkt):
            sport, dport = struct.unpack_from("!HH", pkt, l4_off)
            return src_ip, dst_ip, "UDP", sport, dport
        return src_ip, dst_ip, "UDP", None, None
    if proto_num in (1, 58):
        return src_ip, dst_ip, "ICMP", None, None
    return src_ip, dst_ip, f"IP_{proto_num}", None, None


def parse_pcap_file(path: Path, max_packets: int = 50000) -> dict[str, Any]:
    """Pure-Python libpcap and pcapng packet summary parser."""
    with path.open("rb") as f:
        ghdr = f.read(24)
        if len(ghdr) < 24:
            raise ValidationFailed("file is too small to be a valid PCAP/PCAPNG capture")

        magic_le = struct.unpack_from("<I", ghdr, 0)[0]
        protocols: Counter[str] = Counter()
        conversations: Counter[str] = Counter()
        dst_ports: Counter[int] = Counter()
        total_packets = 0
        total_bytes = 0
        first_ts: float | None = None
        last_ts: float | None = None

        if magic_le in (0xA1B2C3D4, 0xA1B23C4D, 0xD4C3B2A1, 0x4D3CB2A1):
            is_le = magic_le in (0xA1B2C3D4, 0xA1B23C4D)
            ns_res = magic_le in (0xA1B23C4D, 0x4D3CB2A1)
            endian = "<" if is_le else ">"
            _, ver_maj, ver_min, _, _, snaplen, linktype = struct.unpack_from(f"{endian}IHHiIII", ghdr, 0)
            fmt_name = f"libpcap-{ver_maj}.{ver_min}"

            while total_packets < max_packets:
                ph = f.read(16)
                if len(ph) < 16:
                    break
                ts_sec, ts_sub, incl_len, orig_len = struct.unpack_from(f"{endian}IIII", ph, 0)
                if incl_len > 262144:
                    raise ValidationFailed("corrupt PCAP packet record length")
                pkt = f.read(incl_len)
                if len(pkt) < incl_len:
                    break
                ts = ts_sec + (ts_sub / (1e9 if ns_res else 1e6))
                if first_ts is None or ts < first_ts:
                    first_ts = ts
                if last_ts is None or ts > last_ts:
                    last_ts = ts
                total_packets += 1
                total_bytes += orig_len

                if linktype == 1 and len(pkt) >= 14:  # Ethernet
                    eth_type = struct.unpack_from("!H", pkt, 12)[0]
                    l3_off = 14
                    if eth_type == 0x8100 and len(pkt) >= 18:
                        eth_type = struct.unpack_from("!H", pkt, 16)[0]
                        l3_off = 18
                    if eth_type == 0x0806:
                        protocols["ARP"] += 1
                        continue
                    src_ip, dst_ip, proto, _, dport = _parse_ipv4_packet(pkt, l3_off)
                elif linktype in (12, 101):  # Raw IP
                    src_ip, dst_ip, proto, _, dport = _parse_ipv4_packet(pkt, 0)
                elif linktype == 113 and len(pkt) >= 16:  # Linux cooked SLL
                    src_ip, dst_ip, proto, _, dport = _parse_ipv4_packet(pkt, 16)
                else:
                    src_ip, dst_ip, proto, dport = None, None, "OTHER", None

                protocols[proto] += 1
                if src_ip and dst_ip:
                    conversations[f"{src_ip} -> {dst_ip}"] += 1
                if dport is not None:
                    dst_ports[dport] += 1

            return {
                "format": fmt_name,
                "snaplen": snaplen,
                "linktype": linktype,
                "packet_count": total_packets,
                "total_bytes": total_bytes,
                "duration_s": round((last_ts - first_ts), 4) if (first_ts is not None and last_ts is not None) else 0.0,
                "protocols": dict(protocols),
                "top_conversations": [{"flow": k, "packets": v} for k, v in conversations.most_common(15)],
                "top_destination_ports": [{"port": k, "packets": v} for k, v in dst_ports.most_common(15)],
            }

        if magic_le == 0x0A0D0D0A:
            # PCAPNG Section Header Block
            f.seek(0)
            linktype = 1
            endian = "<"
            while total_packets < max_packets:
                bh = f.read(8)
                if len(bh) < 8:
                    break
                btype, blen = struct.unpack_from(f"{endian}II", bh, 0)
                if btype == 0x0A0D0D0A:
                    body = f.read(max(0, blen - 8))
                    if len(body) >= 4:
                        bom = struct.unpack_from("<I", body, 0)[0]
                        endian = "<" if bom == 0x1A2B3C4D else ">"
                    continue
                if blen < 12 or blen > 1024 * 1024:
                    break
                body = f.read(blen - 8)
                if len(body) < blen - 8:
                    break
                if btype == 0x00000001 and len(body) >= 8:  # Interface Description Block
                    linktype = struct.unpack_from(f"{endian}H", body, 0)[0]
                elif btype == 0x00000006 and len(body) >= 20:  # Enhanced Packet Block
                    _, ts_hi, ts_lo, cap_len, orig_len = struct.unpack_from(f"{endian}IIIII", body, 0)
                    pkt = body[20 : 20 + cap_len]
                    ts = ((ts_hi << 32) | ts_lo) / 1e6
                    first_ts = ts if first_ts is None else min(first_ts, ts)
                    last_ts = ts if last_ts is None else max(last_ts, ts)
                    total_packets += 1
                    total_bytes += orig_len
                    src_ip, dst_ip, proto, _, dport = (
                        _parse_ipv4_packet(pkt, 14) if (linktype == 1 and len(pkt) >= 14) else (None, None, "OTHER", None, None)
                    )
                    protocols[proto] += 1
                    if src_ip and dst_ip:
                        conversations[f"{src_ip} -> {dst_ip}"] += 1
                    if dport is not None:
                        dst_ports[dport] += 1
            return {
                "format": "pcapng",
                "linktype": linktype,
                "packet_count": total_packets,
                "total_bytes": total_bytes,
                "duration_s": round((last_ts - first_ts), 4) if (first_ts is not None and last_ts is not None) else 0.0,
                "protocols": dict(protocols),
                "top_conversations": [{"flow": k, "packets": v} for k, v in conversations.most_common(15)],
                "top_destination_ports": [{"port": k, "packets": v} for k, v in dst_ports.most_common(15)],
            }

    raise ValidationFailed("unrecognized capture format (expected libpcap or pcapng)")


class NetworkIntelService:
    """Lab asset inventory from recorded Nmap scans + live LabManager state, topology graph, and PCAP analyzer."""

    def __init__(self, svc: Services, *, extra_roots: Iterable[Path] | None = None):
        self.svc = svc
        self.extra_roots = list(extra_roots or [])

    def ingest_nmap_xml(self, xml_content: str | bytes, *, source: str = "nmap") -> dict[str, Any]:
        parsed = parse_nmap_xml(xml_content)
        raw_bytes = xml_content.encode("utf-8") if isinstance(xml_content, str) else bytes(xml_content)
        sha = hashlib.sha256(raw_bytes).hexdigest()
        scan_id = new_id("nscan")
        now = _now_iso()

        with self.svc.db.tx() as c:
            c.execute(
                """
                INSERT INTO workbench_net_scans(id, imported_at, source, scanner, args, host_count, raw_sha256)
                VALUES(?,?,?,?,?,?,?)
                """,
                (scan_id, now, source[:200], parsed["scanner"], parsed["args"][:500], len(parsed["hosts"]), sha),
            )

            for h in parsed["hosts"]:
                prev = c.execute("SELECT * FROM workbench_net_assets WHERE ip=?", (h["ip"],)).fetchone()
                ports_json = json.dumps(h["ports"], sort_keys=True)
                if prev is None:
                    c.execute(
                        """
                        INSERT INTO workbench_net_assets(
                            ip, hostname, mac, vendor, os_guess, state, ports_json, first_seen, last_seen, scan_id
                        ) VALUES(?,?,?,?,?,?,?,?,?,?)
                        """,
                        (
                            h["ip"],
                            h["hostname"],
                            h["mac"],
                            h["vendor"],
                            h["os_guess"],
                            h["state"],
                            ports_json,
                            now,
                            now,
                            scan_id,
                        ),
                    )
                    c.execute(
                        "INSERT INTO workbench_net_history(scan_id, recorded_at, ip, event_type, detail_json) VALUES(?,?,?,?,?)",
                        (scan_id, now, h["ip"], "host_discovered", json.dumps({"hostname": h["hostname"], "ports": h["ports"]})),
                    )
                else:
                    old_ports = {
                        (p["port"], p["protocol"])
                        for p in json.loads(prev["ports_json"] or "[]")
                        if p.get("state") == "open"
                    }
                    new_ports = {(p["port"], p["protocol"]) for p in h["ports"] if p.get("state") == "open"}
                    opened = sorted(new_ports - old_ports)
                    closed = sorted(old_ports - new_ports)
                    c.execute(
                        """
                        UPDATE workbench_net_assets
                        SET hostname=COALESCE(NULLIF(?, ''), hostname),
                            mac=COALESCE(NULLIF(?, ''), mac),
                            vendor=COALESCE(NULLIF(?, ''), vendor),
                            os_guess=COALESCE(NULLIF(?, ''), os_guess),
                            state=?,
                            ports_json=?,
                            last_seen=?,
                            scan_id=?
                        WHERE ip=?
                        """,
                        (
                            h["hostname"],
                            h["mac"],
                            h["vendor"],
                            h["os_guess"],
                            h["state"],
                            ports_json,
                            now,
                            scan_id,
                            h["ip"],
                        ),
                    )
                    for port, proto in opened:
                        c.execute(
                            "INSERT INTO workbench_net_history(scan_id, recorded_at, ip, event_type, detail_json) VALUES(?,?,?,?,?)",
                            (scan_id, now, h["ip"], "port_opened", json.dumps({"port": port, "protocol": proto})),
                        )
                    for port, proto in closed:
                        c.execute(
                            "INSERT INTO workbench_net_history(scan_id, recorded_at, ip, event_type, detail_json) VALUES(?,?,?,?,?)",
                            (scan_id, now, h["ip"], "port_closed", json.dumps({"port": port, "protocol": proto})),
                        )

        self.svc.audit.append("operator", "workbench.network.ingest_nmap", scan_id, {"hosts": len(parsed["hosts"])})
        return {"scan_id": scan_id, "host_count": len(parsed["hosts"]), "hosts": parsed["hosts"]}

    def assets(self) -> list[dict[str, Any]]:
        by_ip: dict[str, dict[str, Any]] = {}
        for r in self.svc.db.query("SELECT * FROM workbench_net_assets ORDER BY ip"):
            d = dict(r)
            d["ports"] = json.loads(d.pop("ports_json", "[]") or "[]")
            d["lab_managed"] = False
            by_ip[d["ip"]] = d

        lab = self.svc.extra.get("lab")
        if lab is not None and hasattr(lab, "lab_assets"):
            try:
                for vm in lab.lab_assets():
                    vm_ip = vm.get("ip")
                    if not vm_ip:
                        continue
                    if vm_ip in by_ip:
                        by_ip[vm_ip]["lab_managed"] = True
                        by_ip[vm_ip]["vm_name"] = vm["name"]
                        by_ip[vm_ip]["vm_state"] = vm["state"]
                    else:
                        by_ip[vm_ip] = {
                            "ip": vm_ip,
                            "hostname": vm["name"],
                            "mac": vm.get("mac", ""),
                            "vendor": "PHANTOM-Lab",
                            "os_guess": vm.get("template", ""),
                            "state": "up" if vm.get("state") == "running" else "down",
                            "ports": [],
                            "lab_managed": True,
                            "vm_name": vm["name"],
                            "vm_state": vm["state"],
                        }
            except Exception:
                pass
        return list(by_ip.values())

    def history(self, limit: int = 100) -> list[dict[str, Any]]:
        lim = max(1, min(500, int(limit)))
        rows = self.svc.db.query("SELECT * FROM workbench_net_history ORDER BY id DESC LIMIT ?", (lim,))
        out: list[dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            d["detail"] = json.loads(d.pop("detail_json", "{}") or "{}")
            out.append(d)
        return out

    def graph(self) -> dict[str, Any]:
        asset_list = self.assets()
        nodes: list[dict[str, Any]] = []
        edges: list[dict[str, Any]] = []
        subnets: set[str] = set()

        for a in asset_list:
            ip_s = a["ip"]
            host_id = f"host:{ip_s}"
            open_ports = [p for p in a.get("ports", []) if p.get("state") == "open"]
            nodes.append(
                {
                    "id": host_id,
                    "kind": "host",
                    "ip": ip_s,
                    "label": a.get("hostname") or ip_s,
                    "state": a.get("state", "up"),
                    "lab_managed": a.get("lab_managed", False),
                    "open_port_count": len(open_ports),
                }
            )
            try:
                addr = ipaddress.ip_address(ip_s)
                if isinstance(addr, ipaddress.IPv4Address):
                    net = str(ipaddress.IPv4Network(f"{ip_s}/24", strict=False))
                    sub_id = f"subnet:{net}"
                    if sub_id not in subnets:
                        subnets.add(sub_id)
                        nodes.append({"id": sub_id, "kind": "subnet", "cidr": net, "label": net})
                    edges.append({"source": sub_id, "target": host_id, "relation": "contains"})
            except ValueError:
                pass

            for p in open_ports:
                svc_id = f"svc:{ip_s}:{p['protocol']}:{p['port']}"
                nodes.append(
                    {
                        "id": svc_id,
                        "kind": "service",
                        "port": p["port"],
                        "protocol": p["protocol"],
                        "service": p.get("service", ""),
                        "label": f"{p['port']}/{p['protocol']} {p.get('service', '')}".strip(),
                    }
                )
                edges.append({"source": host_id, "target": svc_id, "relation": "exposes"})

        return {"nodes": nodes, "edges": edges}

    async def analyze_pcap(
        self,
        *,
        evidence_id: str | None = None,
        path: str | Path | None = None,
    ) -> dict[str, Any]:
        target = resolve_confined_path(
            self.svc,
            path=path,
            evidence_id=evidence_id,
            extra_roots=self.extra_roots,
            must_exist=True,
            allow_dir=False,
        )
        summary = parse_pcap_file(target)
        tshark_output: str | None = None

        invoker = self.svc.extra.get("invoker")
        if invoker is not None and hasattr(invoker, "invoke"):
            proposal = ToolProposal(
                task_id=new_id("pcap"),
                agent="network",
                tool="tshark",
                args={"read_file": str(target)},
                target=str(target),
                rationale="PCAP protocol statistics via tshark",
            )
            try:
                decision, exec_res = await invoker.invoke(proposal)
                if decision.verdict == Verdict.DENY:
                    raise PolicyDenied("; ".join(decision.reasons), decision.reasons)
                if exec_res is not None and exec_res.stdout.strip():
                    tshark_output = exec_res.stdout
            except PolicyDenied:
                raise
            except Exception:
                tshark_output = None

        return {
            "path": str(target),
            "evidence_id": evidence_id,
            **summary,
            "tshark_summary": tshark_output,
        }
