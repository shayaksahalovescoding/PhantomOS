"""ReconnaissanceAgent: authorized host, port, service, and DNS discovery."""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from typing import Any

from ..core.interfaces import AgentContext
from ..core.types import AgentResult, Finding, Severity, Verdict
from .base import BaseAgent, sanitize_value, try_registry_parser

_NMAP_PORT_RE = re.compile(r"^\s*(\d{1,5})/(tcp|udp)\s+(open|closed|filtered)\s+(\S+)(?:\s+(.*))?$", re.MULTILINE)
_NMAP_HOST_RE = re.compile(r"^Nmap scan report for\s+([^\s(]+)(?:\s+\(([^)]+)\))?", re.MULTILINE)
_DIG_ANSWER_RE = re.compile(r"^([A-Za-z0-9._-]+)\s+\d+\s+IN\s+(A|AAAA|CNAME|MX|NS|TXT|PTR)\s+(.+)$", re.MULTILINE)
_HOST_ADDR_RE = re.compile(r"^(\S+)\s+has\s+(?:IPv6\s+)?address\s+(\S+)", re.MULTILINE)
_PING_STATS_RE = re.compile(r"(\d+)\s+packets transmitted,\s+(\d+)\s+(?:packets\s+)?received", re.IGNORECASE)
_PING_WIN_RE = re.compile(r"Sent\s*=\s*(\d+),\s*Received\s*=\s*(\d+)", re.IGNORECASE)

_CLEARTEXT_PORTS = {
    21: ("FTP", "Replace cleartext FTP with SFTP or FTPS and disable anonymous access."),
    23: ("Telnet", "Disable Telnet immediately and migrate administrative access to SSHv2."),
    69: ("TFTP", "Restrict or disable unauthenticated TFTP exposure."),
    110: ("POP3", "Enforce POP3S (TLS) and disable plaintext authentication."),
    143: ("IMAP", "Enforce IMAPS (TLS) and disable plaintext authentication."),
}


def parse_nmap_output(stdout: str) -> list[dict[str, Any]]:
    """Parse either XML (-oX -) or standard tabular nmap output into normalized asset dicts."""
    stripped = stdout.lstrip()
    if stripped.startswith("<?xml") or stripped.startswith("<nmaprun"):
        try:
            root = ET.fromstring(stripped)
            assets: list[dict[str, Any]] = []
            for h in root.findall("host"):
                addr_el = h.find("address")
                ip = addr_el.get("addr", "") if addr_el is not None else ""
                hnames = [hn.get("name", "") for hn in h.findall("./hostnames/hostname") if hn.get("name")]
                open_ports: list[dict[str, Any]] = []
                for p in h.findall("./ports/port"):
                    st = p.find("state")
                    if st is None or st.get("state") != "open":
                        continue
                    svc = p.find("service")
                    product = svc.get("product", "") if svc is not None else ""
                    ver = svc.get("version", "") if svc is not None else ""
                    extra = svc.get("extrainfo", "") if svc is not None else ""
                    version_str = " ".join(x for x in (product, ver, extra) if x).strip()
                    open_ports.append(
                        {
                            "port": int(p.get("portid", "0")),
                            "proto": p.get("protocol", "tcp"),
                            "service": svc.get("name", "unknown") if svc is not None else "unknown",
                            "version": version_str,
                        }
                    )
                assets.append({"host": hnames[0] if hnames else ip, "ip": ip, "hostnames": hnames, "open_ports": open_ports})
            if assets:
                return assets
        except ET.ParseError:
            pass

    assets = []
    host_matches = list(_NMAP_HOST_RE.finditer(stdout))
    if not host_matches:
        ports = [
            {
                "port": int(m.group(1)),
                "proto": m.group(2),
                "service": m.group(4),
                "version": (m.group(5) or "").strip(),
            }
            for m in _NMAP_PORT_RE.finditer(stdout)
            if m.group(3) == "open"
        ]
        if ports:
            assets.append({"host": "target", "ip": "", "hostnames": [], "open_ports": ports})
        return assets

    for idx, hm in enumerate(host_matches):
        start = hm.end()
        end = host_matches[idx + 1].start() if idx + 1 < len(host_matches) else len(stdout)
        chunk = stdout[start:end]
        label = hm.group(1)
        ip = hm.group(2) or (label if re.match(r"^\d+\.\d+\.\d+\.\d+$", label) else "")
        hnames = [] if label == ip else [label]
        ports = [
            {
                "port": int(m.group(1)),
                "proto": m.group(2),
                "service": m.group(4),
                "version": (m.group(5) or "").strip(),
            }
            for m in _NMAP_PORT_RE.finditer(chunk)
            if m.group(3) == "open"
        ]
        assets.append({"host": label, "ip": ip, "hostnames": hnames, "open_ports": ports})
    return assets


class ReconnaissanceAgent(BaseAgent):
    name = "recon"
    description = "Authorized host, port, service, and DNS discovery with structured asset normalization."
    allowed_tools = frozenset({"nmap", "dig", "host", "ping"})
    max_steps = 6

    async def run(self, ctx: AgentContext) -> AgentResult:
        inp = self.validate_inputs(ctx)
        raw_target = inp.get("target") or inp.get("host")
        if not raw_target:
            return AgentResult(
                agent=self.name,
                ok=False,
                summary="Reconnaissance requires an authorized 'target' host, IP, or CIDR.",
                needs_human="Provide an in-scope target host or IP for reconnaissance.",
            )
        target = sanitize_value(raw_target)
        tool = self.pick_installed_tool(ctx, ["nmap", "ping", "dig", "host"])
        if tool is None:
            return AgentResult(
                agent=self.name,
                ok=False,
                summary="No reconnaissance tool (nmap, ping, dig, host) is installed.",
            )

        explicit_args = dict(inp.get("args") or {})
        if not explicit_args:
            if tool == "nmap":
                explicit_args = {"target": target, "ports": inp.get("ports", "1-1024")}
            elif tool == "ping":
                explicit_args = {"target": target, "count": int(inp.get("count", 2))}
            else:
                explicit_args = {"target": target}
        else:
            for k, v in list(explicit_args.items()):
                if isinstance(v, str):
                    sanitize_value(v, allow_flag=False)

        decision, result, eids = await self.execute_tool(
            ctx,
            tool=tool,
            args=explicit_args,
            target=target,
            rationale=f"Authorized reconnaissance discovery against {target} via {tool}",
        )

        if decision.verdict == Verdict.DENY:
            return AgentResult(
                agent=self.name,
                ok=False,
                summary=f"Reconnaissance blocked by policy: {'; '.join(decision.reasons)}",
                proposals=getattr(ctx, "proposals", []),
            )

        if not self.verify_exec(decision, result) or result is None:
            status_lbl = result.status.value if result else "no_result"
            return AgentResult(
                agent=self.name,
                ok=False,
                summary=f"Reconnaissance tool '{tool}' did not succeed (status={status_lbl}).",
                proposals=getattr(ctx, "proposals", []),
            )

        parsed = try_registry_parser(tool, result.stdout)
        assets: list[dict[str, Any]] = []
        dns_records: list[dict[str, str]] = []
        reachable: bool | None = None
        findings: list[Finding] = []

        if tool == "nmap":
            assets = parsed if isinstance(parsed, list) else parse_nmap_output(result.stdout)
            for asset in assets:
                if not asset.get("host") or asset["host"] == "target":
                    asset["host"] = target
                open_ports = asset.get("open_ports", [])
                if open_ports:
                    port_summary = ", ".join(
                        f"{p['port']}/{p['proto']} ({p['service']}{' ' + p['version'] if p.get('version') else ''})"
                        for p in open_ports
                    )
                    findings.append(
                        self.make_finding(
                            ctx,
                            title=f"Exposed network services discovered on {asset['host']}",
                            severity=Severity.INFO,
                            description=f"Nmap service discovery identified {len(open_ports)} open port(s) on {asset['host']}: {port_summary}.",
                            evidence_ids=eids,
                            confidence=0.95,
                            status="confirmed",
                            remediation="Verify every exposed port against the system baseline and restrict unnecessary listeners via host firewall rules.",
                        )
                    )
                    for p in open_ports:
                        pnum = int(p["port"])
                        if pnum in _CLEARTEXT_PORTS:
                            proto_name, rem = _CLEARTEXT_PORTS[pnum]
                            findings.append(
                                self.make_finding(
                                    ctx,
                                    title=f"Cleartext {proto_name} service exposed on {asset['host']}:{pnum}",
                                    severity=Severity.MEDIUM,
                                    description=(
                                        f"Port {pnum}/{p['proto']} ({p['service']} {p.get('version', '')}) is open on {asset['host']}, "
                                        f"exposing credentials and session traffic in cleartext."
                                    ),
                                    evidence_ids=eids,
                                    confidence=0.9,
                                    status="confirmed",
                                    remediation=rem,
                                )
                            )
        elif tool in {"dig", "host"}:
            if tool == "dig":
                for m in _DIG_ANSWER_RE.finditer(result.stdout):
                    dns_records.append({"name": m.group(1), "type": m.group(2), "value": m.group(3).strip()})
                if not dns_records:
                    for line in result.stdout.splitlines():
                        s = line.strip()
                        if re.match(r"^\d+\.\d+\.\d+\.\d+$", s):
                            dns_records.append({"name": target, "type": "A", "value": s})
            else:
                for m in _HOST_ADDR_RE.finditer(result.stdout):
                    dns_records.append({"name": m.group(1), "type": "A", "value": m.group(2)})
            ips = [r["value"] for r in dns_records if r["type"] in {"A", "AAAA"}]
            assets.append({"host": target, "ip": ips[0] if ips else "", "hostnames": [target], "open_ports": []})
            if dns_records:
                findings.append(
                    self.make_finding(
                        ctx,
                        title=f"DNS resolution records enumerated for {target}",
                        severity=Severity.INFO,
                        description=f"Resolved {len(dns_records)} DNS record(s) for {target}: "
                        + ", ".join(f"{r['type']}={r['value']}" for r in dns_records[:8]),
                        evidence_ids=eids,
                        confidence=0.95,
                        status="confirmed",
                        remediation="Ensure public and internal split-horizon DNS zones expose only intended host records.",
                    )
                )
        elif tool == "ping":
            m = _PING_STATS_RE.search(result.stdout) or _PING_WIN_RE.search(result.stdout)
            reachable = bool(m and int(m.group(2)) > 0) if m else ("ttl=" in result.stdout.lower())
            assets.append({"host": target, "ip": target if re.match(r"^\d+\.", target) else "", "hostnames": [], "open_ports": [], "reachable": reachable})
            if reachable:
                findings.append(
                    self.make_finding(
                        ctx,
                        title=f"Host {target} responds to ICMP echo probes",
                        severity=Severity.INFO,
                        description=f"Reachability probe via ping confirmed {target} is active.",
                        evidence_ids=eids,
                        confidence=0.9,
                        status="confirmed",
                        remediation="Confirm host presence matches authorized lab asset inventory.",
                    )
                )

        summary = f"Reconnaissance completed on {target} via {tool}: {len(assets)} asset(s), {len(findings)} finding(s)."
        return AgentResult(
            agent=self.name,
            ok=True,
            summary=summary,
            findings=findings,
            evidence_ids=eids,
            proposals=getattr(ctx, "proposals", []),
            data={"target": target, "tool": tool, "assets": assets, "dns_records": dns_records, "reachable": reachable},
        )
