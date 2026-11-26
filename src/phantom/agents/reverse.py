"""ReverseEngineeringAgent: static binary header, section, symbol, hardening, and disassembly analysis."""
from __future__ import annotations

import re
from typing import Any

from ..core.interfaces import AgentContext
from ..core.types import AgentResult, Finding, ModelRole, Severity, Verdict
from .base import BaseAgent, sanitize_value, try_registry_parser

_UNSAFE_C_IMPORTS = {"gets", "strcpy", "strcat", "sprintf", "vsprintf", "system", "popen"}


class ReverseEngineeringAgent(BaseAgent):
    name = "reverse"
    description = "Static binary format, section, symbol, hardening (NX/PIE/RELRO/Canary), strings, and disassembly inspection."
    allowed_tools = frozenset({"file", "readelf", "objdump", "rabin2", "strings"})
    max_steps = 6

    async def run(self, ctx: AgentContext) -> AgentResult:
        inp = self.validate_inputs(ctx)
        raw_path = inp.get("path") or inp.get("target")
        if not raw_path:
            return AgentResult(
                agent=self.name,
                ok=False,
                summary="ReverseEngineeringAgent requires a binary 'path' for static analysis.",
                needs_human="Provide the local path to the binary artifact to inspect statically.",
            )
        path = sanitize_value(raw_path)

        planned = inp.get("tool")
        if planned:
            tools = [planned]
        else:
            tools = [
                t for t in ("file", "readelf", "objdump", "strings")
                if self.pick_installed_tool(ctx, [t]) == t
            ]
            if not tools:
                rb = self.pick_installed_tool(ctx, ["rabin2"])
                if rb:
                    tools = [rb]

        if not tools:
            return AgentResult(
                agent=self.name,
                ok=False,
                summary="No static reverse-engineering tool (file, readelf, objdump, rabin2, strings) is installed.",
            )

        binary_format = ""
        sections: list[str] = []
        imports: set[str] = set()
        disasm_preview: list[str] = []
        strings_preview: list[str] = []
        hardening: dict[str, bool | None] = {"nx": None, "pie": None, "relro": None, "canary": None}
        combined_snippets: list[str] = []
        all_eids: list[str] = []
        findings: list[Finding] = []
        any_ok = False

        for tool in tools[: self.max_steps]:
            args = dict(inp.get("args") or {"path": path})
            for v in args.values():
                if isinstance(v, str):
                    sanitize_value(v)
            dec, res, eids = await self.execute_tool(
                ctx,
                tool=tool,
                args=args,
                target=path,
                rationale=f"Static binary analysis on {path} using {tool}",
            )
            if dec.verdict == Verdict.DENY:
                return AgentResult(
                    agent=self.name,
                    ok=False,
                    summary=f"Static binary inspection denied by policy: {'; '.join(dec.reasons)}",
                    proposals=getattr(ctx, "proposals", []),
                )
            if not self.verify_exec(dec, res) or res is None:
                continue

            any_ok = True
            all_eids.extend(eids)
            _ = try_registry_parser(tool, res.stdout)
            combined_snippets.append(f"[{tool}]\n{res.stdout[:2500]}")

            if tool == "file":
                binary_format = res.stdout.split(":", 1)[-1].strip() if ":" in res.stdout else res.stdout.strip()
                if "pie executable" in binary_format.lower():
                    hardening["pie"] = True
            elif tool == "readelf":
                out_l = res.stdout.lower()
                if "type:" in out_l:
                    if "dyn (position-independent" in out_l or "dyn (shared object" in out_l:
                        hardening["pie"] = True
                    elif "exec (executable file)" in out_l:
                        hardening["pie"] = False
                if "gnu_stack" in out_l:
                    hardening["nx"] = "rwe" not in out_l
                if "gnu_relro" in out_l:
                    hardening["relro"] = True
                if "__stack_chk_fail" in res.stdout:
                    hardening["canary"] = True
                for sm in re.finditer(r"\[\s*\d+\]\s+(\.[A-Za-z0-9_.-]+)", res.stdout):
                    sections.append(sm.group(1))
                for im in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*)@GLIBC", res.stdout):
                    imports.add(im.group(1))
            elif tool == "rabin2":
                for kv in ("nx", "pic", "relro", "canary"):
                    m = re.search(rf"^{kv}\s+(true|false)", res.stdout, re.IGNORECASE | re.MULTILINE)
                    if m:
                        key = "pie" if kv == "pic" else kv
                        hardening[key] = m.group(1).lower() == "true"
            elif tool == "objdump":
                disasm_preview = [ln for ln in res.stdout.splitlines() if ln.strip()][:60]
                for im in re.finditer(r"<([A-Za-z_][A-Za-z0-9_]*)@plt>", res.stdout):
                    imports.add(im.group(1))
            elif tool == "strings":
                strings_preview = [ln.strip() for ln in res.stdout.splitlines() if len(ln.strip()) >= 4][:80]
                for fn in _UNSAFE_C_IMPORTS:
                    if re.search(rf"\b{fn}\b", res.stdout):
                        imports.add(fn)

        if not any_ok:
            return AgentResult(
                agent=self.name,
                ok=False,
                summary=f"Static reverse-engineering tools failed on {path}.",
                proposals=getattr(ctx, "proposals", []),
            )

        dedup_eids = list(dict.fromkeys(all_eids))
        fallback_explanation = (
            f"Static inspection of '{path}' ({binary_format or 'binary'}): "
            f"{len(sections)} section(s), {len(imports)} imported symbol(s), hardening={hardening}."
        )
        explanation = await self.summarize_with_ai(
            ctx,
            role=ModelRole.CODE,
            system_prompt="Provide a concise defensive static binary & symbol explanation.",
            untrusted_payload="\n\n".join(combined_snippets),
            fallback=fallback_explanation,
            source=f"static_re:{path}",
        )

        findings.append(
            self.make_finding(
                ctx,
                title=f"Static binary architecture & symbol profile for {path}",
                severity=Severity.INFO,
                description=fallback_explanation,
                evidence_ids=dedup_eids,
                confidence=0.95,
                status="confirmed",
                remediation="Maintain symbol and build provenance manifests for deployed binaries.",
            )
        )

        disabled_mitigations = [k.upper() for k, v in hardening.items() if v is False]
        if disabled_mitigations:
            findings.append(
                self.make_finding(
                    ctx,
                    title=f"Binary exploit mitigations disabled ({', '.join(disabled_mitigations)}) in {path}",
                    severity=Severity.MEDIUM,
                    description=f"Static header inspection of {path} shows disabled hardening flags: {', '.join(disabled_mitigations)}.",
                    evidence_ids=dedup_eids,
                    confidence=0.92,
                    status="confirmed",
                    remediation="Recompile with '-fstack-protector-strong -fPIE -pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack'.",
                )
            )

        unsafe_used = sorted(imports & _UNSAFE_C_IMPORTS)
        if unsafe_used:
            findings.append(
                self.make_finding(
                    ctx,
                    title=f"Potentially unsafe C library / command functions imported ({', '.join(unsafe_used)})",
                    severity=Severity.LOW,
                    description=f"Binary {path} references memory-unsafe or shell-spawning symbols: {', '.join(unsafe_used)}.",
                    evidence_ids=dedup_eids,
                    confidence=0.8,
                    status="confirmed",
                    remediation="Audit call sites for bounds validation and replace unbounded libc calls with bounded equivalents.",
                )
            )

        return AgentResult(
            agent=self.name,
            ok=True,
            summary=f"Static reverse engineering completed on {path} ({len(findings)} finding(s)).",
            findings=findings,
            evidence_ids=dedup_eids,
            proposals=getattr(ctx, "proposals", []),
            data={
                "path": path,
                "format": binary_format,
                "sections": sections,
                "imports": sorted(imports),
                "hardening": hardening,
                "disassembly_preview": disasm_preview[:25],
                "strings_preview": strings_preview[:30],
                "explanation": explanation,
            },
        )
