"""OSINTAgent: passive public-source domain, DNS, and WHOIS correlation with source provenance."""
from __future__ import annotations

import re
from typing import Any

from ..core.interfaces import AgentContext
from ..core.types import AgentResult, Finding, Severity, Verdict, utcnow
from .base import BaseAgent, sanitize_value, try_registry_parser

_WHOIS_KV_RE = re.compile(
    r"^\s*(Domain Name|Registrar|Creation Date|Registry Expiry Date|Updated Date|Name Server|DNSSEC)\s*:\s*(.+)$",
    re.IGNORECASE | re.MULTILINE,
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")


class OSINTAgent(BaseAgent):
    name = "osint"
    description = "Passive public-source WHOIS, DNS, and domain entity correlation with strict provenance tracking."
    allowed_tools = frozenset({"whois", "dig", "theHarvester"})
    max_steps = 5

    async def run(self, ctx: AgentContext) -> AgentResult:
        inp = self.validate_inputs(ctx)
        raw_domain = inp.get("domain") or inp.get("target") or inp.get("query")
        if not raw_domain:
            return AgentResult(
                agent=self.name,
                ok=False,
                summary="OSINTAgent requires a 'domain' or 'target' to correlate.",
                needs_human="Provide an authorized domain or hostname for passive OSINT.",
            )
        domain = sanitize_value(raw_domain)

        planned = inp.get("tool")
        tools = [planned] if planned else [t for t in ("whois", "dig") if self.pick_installed_tool(ctx, [t]) == t]
        if not tools:
            th = self.pick_installed_tool(ctx, ["theHarvester"])
            if th:
                tools = [th]
        if not tools:
            return AgentResult(
                agent=self.name,
                ok=False,
                summary="No passive OSINT tool (whois, dig, theHarvester) is installed.",
            )

        whois_data: dict[str, list[str]] = {}
        dns_records: list[str] = []
        emails: set[str] = set()
        subdomains: set[str] = set()
        provenance: list[dict[str, Any]] = []
        all_eids: list[str] = []
        findings: list[Finding] = []
        any_ok = False

        for tool in tools[: self.max_steps]:
            args = dict(inp.get("args") or ({"domain": domain} if tool == "theHarvester" else {"target": domain}))
            for v in args.values():
                if isinstance(v, str):
                    sanitize_value(v)
            dec, res, eids = await self.execute_tool(
                ctx,
                tool=tool,
                args=args,
                target=domain,
                rationale=f"Passive OSINT correlation for {domain} via {tool}",
            )
            if dec.verdict == Verdict.DENY:
                return AgentResult(
                    agent=self.name,
                    ok=False,
                    summary=f"OSINT query denied by policy: {'; '.join(dec.reasons)}",
                    proposals=getattr(ctx, "proposals", []),
                )
            if not self.verify_exec(dec, res) or res is None:
                continue

            any_ok = True
            all_eids.extend(eids)
            _ = try_registry_parser(tool, res.stdout)
            provenance.append(
                {
                    "tool": tool,
                    "target": domain,
                    "execution_id": res.execution_id,
                    "evidence_ids": eids,
                    "observed_at": utcnow().isoformat(),
                }
            )

            if tool == "whois":
                for m in _WHOIS_KV_RE.finditer(res.stdout):
                    whois_data.setdefault(m.group(1).lower(), []).append(m.group(2).strip())
            elif tool == "dig":
                for line in res.stdout.splitlines():
                    s = line.strip()
                    if s and not s.startswith(";"):
                        dns_records.append(s)
            elif tool == "theHarvester":
                for em in _EMAIL_RE.findall(res.stdout):
                    emails.add(em.lower())
                for sub in re.findall(rf"\b(?:[a-zA-Z0-9-]+\.)+{re.escape(domain)}\b", res.stdout, re.IGNORECASE):
                    subdomains.add(sub.lower())

        if not any_ok:
            return AgentResult(
                agent=self.name,
                ok=False,
                summary=f"Passive OSINT tools failed to return verified data for {domain}.",
                proposals=getattr(ctx, "proposals", []),
            )

        dedup_eids = list(dict.fromkeys(all_eids))
        findings.append(
            self.make_finding(
                ctx,
                title=f"Passive OSINT footprint correlated for {domain}",
                severity=Severity.INFO,
                description=(
                    f"Collected registration/DNS intelligence for {domain}: "
                    f"{len(whois_data)} WHOIS field group(s), {len(dns_records)} DNS record(s), "
                    f"{len(subdomains)} subdomain(s), {len(emails)} public contact address(es)."
                ),
                evidence_ids=dedup_eids,
                confidence=0.9,
                status="confirmed",
                remediation="Review publicly exposed subdomains and contact metadata to minimize unintended external footprint.",
            )
        )

        dnssec_vals = [v.lower() for v in whois_data.get("dnssec", [])]
        if any("unsigned" in v for v in dnssec_vals):
            findings.append(
                self.make_finding(
                    ctx,
                    title=f"DNSSEC is unsigned for domain {domain}",
                    severity=Severity.LOW,
                    description=f"WHOIS record for {domain} reports DNSSEC status '{whois_data['dnssec'][0]}'.",
                    evidence_ids=dedup_eids,
                    confidence=0.92,
                    status="confirmed",
                    remediation="Enable DNSSEC signing at the authoritative DNS provider and publish DS records at the registrar.",
                )
            )

        return AgentResult(
            agent=self.name,
            ok=True,
            summary=f"OSINT correlation completed for {domain} with {len(provenance)} provenance source(s).",
            findings=findings,
            evidence_ids=dedup_eids,
            proposals=getattr(ctx, "proposals", []),
            data={
                "domain": domain,
                "whois": whois_data,
                "dns_records": dns_records,
                "subdomains": sorted(subdomains),
                "emails": sorted(emails),
                "provenance": provenance,
            },
        )
