"""DigitalForensicsAgent: read-only cryptographic hashing, metadata extraction, and disk/bodyfile timelines."""
from __future__ import annotations

import re
from typing import Any

from ..core.interfaces import AgentContext
from ..core.types import AgentResult, Finding, Severity, Verdict
from .base import BaseAgent, sanitize_value, try_registry_parser

_SHA256_RE = re.compile(r"\b([a-fA-F0-9]{64})\b\s+\*?(.+)$", re.MULTILINE)
_FLS_DELETED_RE = re.compile(r"^[r/d\-]+\s+\*\s+(\d[\d\-]*):\s+(.+)$", re.MULTILINE)
_MMLS_PART_RE = re.compile(r"^\s*(\d+):\s+(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(.+)$", re.MULTILINE)


class DigitalForensicsAgent(BaseAgent):
    name = "forensics"
    description = "Read-only artifact hashing, file identification, EXIF/metadata extraction, and SleuthKit timeline reconstruction."
    allowed_tools = frozenset({"sha256sum", "file", "exiftool", "fls", "mmls", "mactime"})
    max_steps = 6

    async def run(self, ctx: AgentContext) -> AgentResult:
        inp = self.validate_inputs(ctx)
        raw_path = inp.get("path") or inp.get("target")
        if not raw_path:
            return AgentResult(
                agent=self.name,
                ok=False,
                summary="DigitalForensicsAgent requires an artifact 'path'.",
                needs_human="Provide the local evidence or disk image path to inspect.",
            )
        path = sanitize_value(raw_path)

        planned_tool = inp.get("tool")
        if planned_tool:
            tools_to_run = [planned_tool]
        else:
            tools_to_run = [
                t for t in ("sha256sum", "file", "exiftool")
                if self.pick_installed_tool(ctx, [t]) == t
            ]
            if not tools_to_run:
                fallback = self.pick_installed_tool(ctx, ["fls", "mmls", "mactime"])
                if fallback:
                    tools_to_run = [fallback]

        if not tools_to_run:
            return AgentResult(
                agent=self.name,
                ok=False,
                summary="No digital forensics tool (sha256sum, file, exiftool, fls, mmls, mactime) is installed.",
            )

        hashes: dict[str, str] = {}
        file_type = ""
        metadata: dict[str, str] = {}
        deleted_entries: list[dict[str, str]] = []
        partitions: list[dict[str, Any]] = []
        timeline_events: list[str] = []
        all_eids: list[str] = []
        findings: list[Finding] = []
        any_ok = False

        for tool in tools_to_run[: self.max_steps]:
            args = dict(inp.get("args") or {"path": path})
            for v in args.values():
                if isinstance(v, str):
                    sanitize_value(v)
            dec, res, eids = await self.execute_tool(
                ctx,
                tool=tool,
                args=args,
                target=path,
                rationale=f"Read-only forensic {tool} inspection on {path}",
            )
            if dec.verdict == Verdict.DENY:
                return AgentResult(
                    agent=self.name,
                    ok=False,
                    summary=f"Forensic inspection denied by policy: {'; '.join(dec.reasons)}",
                    proposals=getattr(ctx, "proposals", []),
                )
            if not self.verify_exec(dec, res) or res is None:
                continue

            any_ok = True
            all_eids.extend(eids)
            _ = try_registry_parser(tool, res.stdout)

            if tool == "sha256sum":
                for m in _SHA256_RE.finditer(res.stdout):
                    hashes[m.group(2).strip()] = m.group(1).lower()
                if not hashes and re.match(r"^[a-fA-F0-9]{64}\b", res.stdout.strip()):
                    hashes[path] = res.stdout.strip().split()[0].lower()
            elif tool == "file":
                file_type = res.stdout.split(":", 1)[-1].strip() if ":" in res.stdout else res.stdout.strip()
            elif tool == "exiftool":
                for line in res.stdout.splitlines():
                    if ":" in line:
                        k, v = line.split(":", 1)
                        metadata[k.strip()] = v.strip()
            elif tool == "fls":
                for dm in _FLS_DELETED_RE.finditer(res.stdout):
                    deleted_entries.append({"inode": dm.group(1), "name": dm.group(2).strip()})
            elif tool == "mmls":
                for pm in _MMLS_PART_RE.finditer(res.stdout):
                    partitions.append(
                        {
                            "slot": pm.group(1),
                            "start": int(pm.group(3)),
                            "end": int(pm.group(4)),
                            "length": int(pm.group(5)),
                            "description": pm.group(6).strip(),
                        }
                    )
            elif tool == "mactime":
                timeline_events = [ln.strip() for ln in res.stdout.splitlines() if ln.strip()][:200]

        if not any_ok:
            return AgentResult(
                agent=self.name,
                ok=False,
                summary=f"Forensic tool execution did not succeed for artifact {path}.",
                proposals=getattr(ctx, "proposals", []),
            )

        dedup_eids = list(dict.fromkeys(all_eids))
        desc_parts = [f"Artifact: {path}"]
        if hashes:
            desc_parts.append("SHA-256: " + ", ".join(f"{k}={v}" for k, v in hashes.items()))
        if file_type:
            desc_parts.append(f"Type: {file_type}")
        if metadata:
            desc_parts.append(f"Metadata fields extracted: {len(metadata)}")
        if partitions:
            desc_parts.append(f"Partitions: {len(partitions)}")
        if timeline_events:
            desc_parts.append(f"Timeline entries: {len(timeline_events)}")

        findings.append(
            self.make_finding(
                ctx,
                title=f"Forensic chain-of-custody and artifact profile recorded for {path}",
                severity=Severity.INFO,
                description="; ".join(desc_parts) + ".",
                evidence_ids=dedup_eids,
                confidence=0.98,
                status="confirmed",
                remediation="Preserve read-only evidence copies and verify SHA-256 chain-of-custody hashes prior to archival.",
            )
        )

        if deleted_entries:
            findings.append(
                self.make_finding(
                    ctx,
                    title=f"Unallocated/deleted filesystem entries detected ({len(deleted_entries)}) in {path}",
                    severity=Severity.MEDIUM,
                    description=(
                        f"SleuthKit fls identified {len(deleted_entries)} deleted/unallocated inode entry(s), including: "
                        + ", ".join(f"{d['name']} (inode {d['inode']})" for d in deleted_entries[:6])
                    ),
                    evidence_ids=dedup_eids,
                    confidence=0.9,
                    status="confirmed",
                    remediation="Carve and hash unallocated inodes of interest in a read-only forensic workspace.",
                )
            )

        return AgentResult(
            agent=self.name,
            ok=True,
            summary=f"Forensic inspection completed on {path} ({len(findings)} finding(s)).",
            findings=findings,
            evidence_ids=dedup_eids,
            proposals=getattr(ctx, "proposals", []),
            data={
                "path": path,
                "hashes": hashes,
                "file_type": file_type,
                "metadata": metadata,
                "partitions": partitions,
                "deleted_entries": deleted_entries,
                "timeline": timeline_events,
            },
        )
