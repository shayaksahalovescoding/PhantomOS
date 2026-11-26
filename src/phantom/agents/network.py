"""NetworkIntelligenceAgent: packet capture (PCAP) and network path topology analysis."""
from __future__ import annotations

import re
from typing import Any

from ..core.interfaces import AgentContext
from ..core.types import AgentResult, Finding, Severity, Verdict
from .base import BaseAgent, sanitize_value, try_registry_parser

_TSHARK_CONV_RE = re.compile(
    r"^\s*(\d+\.\d+\.\d+\.\d+(?::\d+)?)\s*<->\s*(\d+\.\d+\.\d+\.\d+(?::\d+)?)\s+(\d+)\s+(\d+)",
    re.MULTILINE,
)
_TSHARK_PKT_RE = re.compile(
    r"^\s*\d+\s+[\d.]+\s+(\S+)\s+(?:→|->)\s+(\S+)\s+([A-Za-z0-9_.-]+)\s+\d+\s+(.*)$",
    re.MULTILINE,
)
_TRACEROUTE_HOP_RE = re.compile(r"^\s*(\d+)\s+(?:(\S+)\s+\((\d+\.\d+\.\d+\.\d+)\)|(\d+\.\d+\.\d+\.\d+))\s+([\d.]+)\s*ms", re.MULTILINE)


class NetworkIntelligenceAgent(BaseAgent):
    name = "network"
    description = "Packet capture inspection, protocol conversation summary, and network path topology analysis."
    allowed_tools = frozenset({"tshark", "traceroute"})
    max_steps = 5

    async def run(self, ctx: AgentContext) -> AgentResult:
        inp = self.validate_inputs(ctx)
        pcap_path = inp.get("pcap_path") or inp.get("path")
        target = inp.get("target")

        if pcap_path:
            clean_target = sanitize_value(pcap_path)
            preferred = ["tshark"]
        elif target:
            clean_target = sanitize_value(target)
            preferred = ["traceroute", "tshark"]
        else:
            return AgentResult(
                agent=self.name,
                ok=False,
                summary="NetworkIntelligenceAgent requires 'pcap_path'/'path' or 'target'.",
                needs_human="Provide a PCAP evidence path or authorized host target.",
            )

        tool = self.pick_installed_tool(ctx, preferred)
        if tool is None:
            return AgentResult(
                agent=self.name,
                ok=False,
                summary=f"Required network analysis tool ({', '.join(preferred)}) is not installed.",
            )

        args = dict(inp.get("args") or {})
        if not args:
            args = {"path": clean_target} if tool == "tshark" and pcap_path else {"target": clean_target}
        else:
            for v in args.values():
                if isinstance(v, str):
                    sanitize_value(v)

        decision, result, eids = await self.execute_tool(
            ctx,
            tool=tool,
            args=args,
            target=clean_target,
            rationale=f"Network analysis on {clean_target} using {tool}",
        )
        if decision.verdict == Verdict.DENY:
            return AgentResult(
                agent=self.name,
                ok=False,
                summary=f"Network analysis denied by policy: {'; '.join(decision.reasons)}",
                proposals=getattr(ctx, "proposals", []),
            )
        if not self.verify_exec(decision, result) or result is None:
            return AgentResult(
                agent=self.name,
                ok=False,
                summary=f"Network tool '{tool}' failed ({result.status.value if result else 'no_result'}).",
                proposals=getattr(ctx, "proposals", []),
            )

        _ = try_registry_parser(tool, result.stdout)
        findings: list[Finding] = []
        conversations: list[dict[str, Any]] = []
        protocols: dict[str, int] = {}
        hops: list[dict[str, Any]] = []

        if tool == "tshark":
            for cm in _TSHARK_CONV_RE.finditer(result.stdout):
                conversations.append(
                    {
                        "src": cm.group(1),
                        "dst": cm.group(2),
                        "frames_in": int(cm.group(3)),
                        "frames_out": int(cm.group(4)),
                    }
                )
            cleartext_seen: set[str] = set()
            for pm in _TSHARK_PKT_RE.finditer(result.stdout):
                proto = pm.group(3).upper()
                protocols[proto] = protocols.get(proto, 0) + 1
                if proto in {"HTTP", "FTP", "TELNET", "POP", "IMAP", "SNMP"}:
                    cleartext_seen.add(proto)
                conversations.append({"src": pm.group(1), "dst": pm.group(2), "protocol": proto, "info": pm.group(4).strip()})

            # Also check protocol hierarchy lines (e.g. "http   frames:14 bytes:4210")
            for proto_kw in ("HTTP", "FTP", "TELNET", "DNS", "TLS", "SSH", "SMB"):
                if re.search(rf"\b{proto_kw}\b", result.stdout, re.IGNORECASE):
                    protocols.setdefault(proto_kw, 1)
                    if proto_kw in {"HTTP", "FTP", "TELNET"}:
                        cleartext_seen.add(proto_kw)

            findings.append(
                self.make_finding(
                    ctx,
                    title=f"Packet capture traffic profile analyzed ({clean_target})",
                    severity=Severity.INFO,
                    description=(
                        f"Analyzed capture {clean_target} via tshark: observed {len(conversations)} flow/packet entry(s) "
                        f"across protocols: {', '.join(sorted(protocols)) or 'unspecified'}."
                    ),
                    evidence_ids=eids,
                    confidence=0.92,
                    status="confirmed",
                    remediation="Maintain network segmentation baselines and monitor unexpected east-west protocol flows.",
                )
            )
            if cleartext_seen:
                findings.append(
                    self.make_finding(
                        ctx,
                        title=f"Unencrypted application protocol traffic observed ({', '.join(sorted(cleartext_seen))})",
                        severity=Severity.MEDIUM,
                        description=(
                            f"Capture {clean_target} contains cleartext {', '.join(sorted(cleartext_seen))} traffic "
                            f"susceptible to passive credential or payload interception on shared segments."
                        ),
                        evidence_ids=eids,
                        confidence=0.9,
                        status="confirmed",
                        remediation="Migrate cleartext services to TLS/SSH equivalents (HTTPS, SFTP, SSHv2) and enforce HSTS/TLS 1.2+.",
                    )
                )
        else:
            for hm in _TRACEROUTE_HOP_RE.finditer(result.stdout):
                hops.append(
                    {
                        "hop": int(hm.group(1)),
                        "host": hm.group(2) or hm.group(4),
                        "ip": hm.group(3) or hm.group(4),
                        "rtt_ms": float(hm.group(5)),
                    }
                )
            findings.append(
                self.make_finding(
                    ctx,
                    title=f"Network route topology mapped to {clean_target}",
                    severity=Severity.INFO,
                    description=f"Traceroute recorded {len(hops)} hop(s) toward {clean_target}.",
                    evidence_ids=eids,
                    confidence=0.9,
                    status="confirmed",
                    remediation="Verify routing path stays within authorized virtual lab bridge boundaries.",
                )
            )

        return AgentResult(
            agent=self.name,
            ok=True,
            summary=f"Network analysis completed via {tool} ({len(findings)} finding(s)).",
            findings=findings,
            evidence_ids=eids,
            proposals=getattr(ctx, "proposals", []),
            data={"tool": tool, "target": clean_target, "conversations": conversations, "protocols": protocols, "hops": hops},
        )
