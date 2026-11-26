"""WirelessSecurityAgent: passive wireless interface configuration and 802.11 capture encryption-posture audit."""
from __future__ import annotations

import re
from typing import Any

from ..core.interfaces import AgentContext
from ..core.types import AgentResult, Finding, Severity, Verdict
from .base import BaseAgent, sanitize_value, try_registry_parser

_IW_IFACE_RE = re.compile(r"Interface\s+(\S+)", re.MULTILINE)
_IW_TYPE_RE = re.compile(r"^\s*type\s+(\S+)", re.MULTILINE)


class WirelessSecurityAgent(BaseAgent):
    name = "wireless"
    description = "Authorized wireless interface configuration and passive 802.11 capture encryption-posture audit."
    allowed_tools = frozenset({"iw", "tshark"})
    max_steps = 4

    async def run(self, ctx: AgentContext) -> AgentResult:
        inp = self.validate_inputs(ctx)
        capture_path = inp.get("pcap_path") or inp.get("path")
        interface = inp.get("interface") or inp.get("target")

        if capture_path:
            target = sanitize_value(capture_path)
            tool = self.pick_installed_tool(ctx, ["tshark"])
            default_args = {"path": target}
        elif interface:
            target = sanitize_value(interface)
            tool = self.pick_installed_tool(ctx, ["iw"])
            default_args = {"interface": target}
        else:
            tool = self.pick_installed_tool(ctx, ["iw", "tshark"])
            target = "wlan0"
            default_args = {"interface": target} if tool == "iw" else {}
            if not default_args:
                return AgentResult(
                    agent=self.name,
                    ok=False,
                    summary="WirelessSecurityAgent requires 'interface' (for iw) or 'pcap_path'/'path' (for tshark 802.11 capture audit).",
                    needs_human="Provide a wireless interface name or 802.11 capture file path.",
                )

        if tool is None:
            return AgentResult(
                agent=self.name,
                ok=False,
                summary="Required wireless audit tool (iw, tshark) is not installed.",
            )

        args = dict(inp.get("args") or default_args)
        for v in args.values():
            if isinstance(v, str):
                sanitize_value(v)

        dec, res, eids = await self.execute_tool(
            ctx,
            tool=tool,
            args=args,
            target=target,
            rationale=f"Passive wireless configuration/encryption posture audit on {target} via {tool}",
        )
        if dec.verdict == Verdict.DENY:
            return AgentResult(
                agent=self.name,
                ok=False,
                summary=f"Wireless audit denied by policy: {'; '.join(dec.reasons)}",
                proposals=getattr(ctx, "proposals", []),
            )
        if not self.verify_exec(dec, res) or res is None:
            return AgentResult(
                agent=self.name,
                ok=False,
                summary=f"Wireless tool '{tool}' failed ({res.status.value if res else 'no_result'}).",
                proposals=getattr(ctx, "proposals", []),
            )

        _ = try_registry_parser(tool, res.stdout)
        findings: list[Finding] = []
        interfaces: list[dict[str, str]] = []
        encryption_posture: dict[str, Any] = {}

        if tool == "iw":
            ifaces = _IW_IFACE_RE.findall(res.stdout)
            modes = _IW_TYPE_RE.findall(res.stdout)
            for idx, ifname in enumerate(ifaces or [target]):
                mode = modes[idx] if idx < len(modes) else "unknown"
                interfaces.append({"interface": ifname, "mode": mode})
            findings.append(
                self.make_finding(
                    ctx,
                    title=f"Wireless interface state audited ({', '.join(i['interface'] for i in interfaces)})",
                    severity=Severity.INFO,
                    description="Observed wireless interface configuration: "
                    + ", ".join(f"{i['interface']} (mode={i['mode']})" for i in interfaces),
                    evidence_ids=eids,
                    confidence=0.95,
                    status="confirmed",
                    remediation="Ensure unused wireless interfaces are disabled or placed in managed state outside authorized lab capture windows.",
                )
            )
        else:
            out_l = res.stdout.lower()
            has_wep = "wep" in out_l
            has_tkip = "tkip" in out_l
            has_open = "privacy: 0" in out_l or "open system" in out_l or "encryption: open" in out_l
            has_wpa3 = "sae" in out_l or "wpa3" in out_l
            has_pmf_disabled = "mfp: 0" in out_l or "pmf: disabled" in out_l
            encryption_posture = {
                "wep_detected": has_wep,
                "tkip_detected": has_tkip,
                "open_wlan_detected": has_open,
                "wpa3_sae_detected": has_wpa3,
                "pmf_disabled": has_pmf_disabled,
            }

            findings.append(
                self.make_finding(
                    ctx,
                    title=f"802.11 wireless capture encryption posture inspected ({target})",
                    severity=Severity.INFO,
                    description=f"Evaluated 802.11 management/RSN frames in {target}: {encryption_posture}.",
                    evidence_ids=eids,
                    confidence=0.9,
                    status="confirmed",
                    remediation="Enforce WPA3-SAE or WPA2-Enterprise (AES-CCMP) with 802.11w Protected Management Frames.",
                )
            )
            if has_wep or has_open or has_tkip:
                weak_kinds = [
                    lbl
                    for flag, lbl in ((has_wep, "WEP"), (has_tkip, "WPA/TKIP"), (has_open, "Open/Unencrypted"))
                    if flag
                ]
                findings.append(
                    self.make_finding(
                        ctx,
                        title=f"Weak or unencrypted 802.11 wireless security detected ({', '.join(weak_kinds)})",
                        severity=Severity.HIGH if (has_wep or has_open) else Severity.MEDIUM,
                        description=f"Capture {target} shows wireless networks advertising {', '.join(weak_kinds)} security.",
                        evidence_ids=eids,
                        confidence=0.93,
                        status="confirmed",
                        remediation="Decommission WEP, TKIP, and unencrypted SSIDs; require WPA3-SAE or 802.1X with AES-CCMP/GCMP and mandatory 802.11w PMF.",
                    )
                )

        return AgentResult(
            agent=self.name,
            ok=True,
            summary=f"Wireless configuration/capture audit finished via {tool} ({len(findings)} finding(s)).",
            findings=findings,
            evidence_ids=eids,
            proposals=getattr(ctx, "proposals", []),
            data={"tool": tool, "target": target, "interfaces": interfaces, "encryption_posture": encryption_posture},
        )
