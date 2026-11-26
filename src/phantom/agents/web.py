"""WebSecurityAgent: passive/baseline HTTP header, TLS, method, and OWASP configuration inspection."""
from __future__ import annotations

import re
from typing import Any

from ..core.interfaces import AgentContext
from ..core.types import AgentResult, Finding, Severity, Verdict
from .base import BaseAgent, sanitize_value, try_registry_parser

_STATUS_RE = re.compile(r"^HTTP/\d(?:\.\d)?\s+(\d{3})(?:\s+(.*))?$", re.IGNORECASE)
_RISKY_METHODS = {"PUT", "DELETE", "TRACE", "CONNECT"}
_REQUIRED_SEC_HEADERS = {
    "x-content-type-options": (
        "Missing X-Content-Type-Options header",
        Severity.LOW,
        "Set 'X-Content-Type-Options: nosniff' on all HTTP responses to prevent MIME-sniffing.",
    ),
    "x-frame-options": (
        "Missing anti-clickjacking frame policy (X-Frame-Options / CSP frame-ancestors)",
        Severity.LOW,
        "Set 'X-Frame-Options: DENY' (or SAMEORIGIN) and 'Content-Security-Policy: frame-ancestors 'none''.",
    ),
    "content-security-policy": (
        "Missing Content-Security-Policy (CSP) header",
        Severity.MEDIUM,
        "Define a restrictive Content-Security-Policy header to mitigate XSS and unauthorized script execution.",
    ),
}


def parse_http_headers(raw: str) -> dict[str, Any]:
    """Parse HTTP response status and headers (taking the final response block on redirects)."""
    status_code: int | None = None
    headers: dict[str, list[str]] = {}
    current_headers: dict[str, list[str]] = {}
    in_headers = False

    for line in raw.splitlines():
        s = line.strip("\r")
        m = _STATUS_RE.match(s.strip())
        if m:
            status_code = int(m.group(1))
            current_headers = {}
            in_headers = True
            continue
        if in_headers:
            if s == "":
                headers = current_headers
                in_headers = False
                continue
            if ":" in s:
                k, v = s.split(":", 1)
                kl = k.strip().lower()
                current_headers.setdefault(kl, []).append(v.strip())
    if current_headers and not headers:
        headers = current_headers
    return {"status_code": status_code, "headers": headers}


class WebSecurityAgent(BaseAgent):
    name = "web"
    description = "Authorized HTTP header, TLS posture, HTTP method, and OWASP baseline configuration inspection."
    allowed_tools = frozenset({"curl", "whatweb", "nikto"})
    max_steps = 6

    async def run(self, ctx: AgentContext) -> AgentResult:
        inp = self.validate_inputs(ctx)
        raw_url = inp.get("url") or inp.get("target")
        if not raw_url:
            return AgentResult(
                agent=self.name,
                ok=False,
                summary="WebSecurityAgent requires an authorized 'url' or 'target'.",
                needs_human="Provide an in-scope HTTP/HTTPS URL or host.",
            )
        target = sanitize_value(raw_url)
        url = target if target.startswith(("http://", "https://")) else f"http://{target}"

        tool = self.pick_installed_tool(ctx, ["curl", "whatweb", "nikto"])
        if tool is None:
            return AgentResult(
                agent=self.name,
                ok=False,
                summary="No web inspection tool (curl, whatweb, nikto) is installed.",
            )

        args = dict(inp.get("args") or {})
        if not args:
            args = {"url": url} if tool != "nikto" else {"target": url}
        else:
            for v in args.values():
                if isinstance(v, str):
                    sanitize_value(v)

        decision, result, eids = await self.execute_tool(
            ctx,
            tool=tool,
            args=args,
            target=url,
            rationale=f"Baseline OWASP HTTP/header configuration check on {url} via {tool}",
        )
        if decision.verdict == Verdict.DENY:
            return AgentResult(
                agent=self.name,
                ok=False,
                summary=f"Web inspection denied by policy: {'; '.join(decision.reasons)}",
                proposals=getattr(ctx, "proposals", []),
            )
        if not self.verify_exec(decision, result) or result is None:
            return AgentResult(
                agent=self.name,
                ok=False,
                summary=f"Web tool '{tool}' did not succeed ({result.status.value if result else 'no_result'}).",
                proposals=getattr(ctx, "proposals", []),
            )

        _ = try_registry_parser(tool, result.stdout)
        findings: list[Finding] = []
        parsed_http = parse_http_headers(result.stdout)
        hdrs: dict[str, list[str]] = parsed_http["headers"]

        if hdrs or parsed_http["status_code"] is not None:
            # Check missing OWASP baseline headers
            has_frame_ancestors = any("frame-ancestors" in v.lower() for v in hdrs.get("content-security-policy", []))
            for hname, (ftitle, fsev, frem) in _REQUIRED_SEC_HEADERS.items():
                if hname == "x-frame-options" and has_frame_ancestors:
                    continue
                if hname not in hdrs:
                    findings.append(
                        self.make_finding(
                            ctx,
                            title=f"{ftitle} on {url}",
                            severity=fsev,
                            description=f"HTTP response from {url} (status {parsed_http['status_code']}) omitted '{hname}'.",
                            evidence_ids=eids,
                            confidence=0.95,
                            status="confirmed",
                            remediation=frem,
                        )
                    )

            if url.startswith("https://") and "strict-transport-security" not in hdrs:
                findings.append(
                    self.make_finding(
                        ctx,
                        title=f"Missing Strict-Transport-Security (HSTS) header on {url}",
                        severity=Severity.MEDIUM,
                        description=f"HTTPS endpoint {url} did not return a Strict-Transport-Security header.",
                        evidence_ids=eids,
                        confidence=0.95,
                        status="confirmed",
                        remediation="Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' to HTTPS responses.",
                    )
                )

            # Verbose server / framework version disclosure
            for banner_hdr in ("server", "x-powered-by", "x-aspnet-version"):
                for val in hdrs.get(banner_hdr, []):
                    if re.search(r"\d+\.\d+", val):
                        findings.append(
                            self.make_finding(
                                ctx,
                                title=f"Verbose software version disclosed in '{banner_hdr}' header ({val})",
                                severity=Severity.LOW,
                                description=f"Response from {url} disclosed exact software version '{val}' via '{banner_hdr}'.",
                                evidence_ids=eids,
                                confidence=0.92,
                                status="confirmed",
                                remediation=f"Suppress detailed version tokens in the '{banner_hdr}' response header.",
                            )
                        )

            # Cookie security attributes
            for cookie in hdrs.get("set-cookie", []):
                cl = cookie.lower()
                cname = cookie.split("=", 1)[0].strip()
                missing_flags = []
                if "httponly" not in cl:
                    missing_flags.append("HttpOnly")
                if url.startswith("https://") and "secure" not in cl:
                    missing_flags.append("Secure")
                if "samesite" not in cl:
                    missing_flags.append("SameSite")
                if missing_flags:
                    findings.append(
                        self.make_finding(
                            ctx,
                            title=f"Session cookie '{cname}' missing security flags ({', '.join(missing_flags)})",
                            severity=Severity.MEDIUM if "HttpOnly" in missing_flags else Severity.LOW,
                            description=f"Set-Cookie header for '{cname}' on {url} lacked {', '.join(missing_flags)}.",
                            evidence_ids=eids,
                            confidence=0.9,
                            status="confirmed",
                            remediation="Configure cookies with HttpOnly, Secure, and SameSite=Lax or Strict attributes.",
                        )
                    )

            # Risky HTTP methods
            for allow_val in hdrs.get("allow", []) + hdrs.get("access-control-allow-methods", []):
                methods = {m.strip().upper() for m in allow_val.split(",")}
                risky = sorted(methods & _RISKY_METHODS)
                if risky:
                    findings.append(
                        self.make_finding(
                            ctx,
                            title=f"Potentially unsafe HTTP methods advertised on {url}: {', '.join(risky)}",
                            severity=Severity.MEDIUM,
                            description=f"Endpoint {url} advertised HTTP methods {', '.join(risky)} in Allow/CORS headers.",
                            evidence_ids=eids,
                            confidence=0.85,
                            status="confirmed",
                            remediation="Disable unneeded HTTP methods (TRACE, PUT, DELETE) at the web server or reverse proxy.",
                        )
                    )

        # Parse whatweb / nikto text lines when those tools ran
        if tool in {"whatweb", "nikto"}:
            cve_matches = sorted({m.upper() for m in re.findall(r"\bCVE-\d{4}-\d{4,7}\b", result.stdout, re.IGNORECASE)})
            findings.append(
                self.make_finding(
                    ctx,
                    title=f"Web technology & baseline audit recorded for {url} ({tool})",
                    severity=Severity.MEDIUM if cve_matches else Severity.INFO,
                    description=f"Observed {tool} output for {url} ({len(result.stdout.splitlines())} line(s)).",
                    evidence_ids=eids,
                    confidence=0.85,
                    status="confirmed",
                    remediation="Review fingerprinted web components and apply vendor security updates.",
                    references=cve_matches,
                )
            )

        return AgentResult(
            agent=self.name,
            ok=True,
            summary=f"Web baseline check on {url} via {tool} produced {len(findings)} finding(s).",
            findings=findings,
            evidence_ids=eids,
            proposals=getattr(ctx, "proposals", []),
            data={
                "url": url,
                "tool": tool,
                "status_code": parsed_http["status_code"],
                "headers": hdrs,
            },
        )
