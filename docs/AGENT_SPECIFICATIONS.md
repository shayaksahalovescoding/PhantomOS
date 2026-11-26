# PHANTOM OS — Orchestrator & Specialized Agent Specifications

## 1. Stateful Orchestrator (`phantom.orchestrator`)
- **15-Stage Lifecycle**: normalize objective -> retrieve scoped context -> classify intent -> verify scope -> inspect installed tools -> generate validated DAG `Plan` -> dispatch topological waves -> execute permitted calls via `Invoker` (`PolicyGate -> ApprovalQueue -> ExecutionBroker -> EvidenceSink`) -> verify actual exit/output -> bounded failure recovery -> correlate findings -> generate report -> store investigation summary.
- **Persistence & Crash Recovery**: Tasks, DAG plans, and timestamped execution logs live in SQLite (`tasks`, `task_logs`, `orchestrator_approvals`). Interrupted `RUNNING`/`PLANNING` tasks are transitioned on startup to `PAUSED` (`recovered_interrupted_from_running`) for explicit operator resumption.
- **Uniform Command Path**: `POST /v1/command` applies identical intent classification, scope enforcement, and policy gating whether `source` is `"text"`, `"voice"`, or `"terminal"`.

## 2. Specialized Agents (`phantom.agents`)
All 11 agents inherit `BaseAgent`, validate inputs, sanitize non-flag values, fence untrusted tool output, and never mark a step `ok=True` if its underlying execution failed:

| Agent | Responsibility | Allowed Tools |
|---|---|---|
| `recon` | Host, port, service, and DNS discovery | `nmap`, `dig`, `host`, `ping` |
| `network` | Packet capture & route topology analysis | `tshark`, `traceroute`, `tcpdump` |
| `web` | HTTP headers, methods, & OWASP baseline checks | `curl`, `whatweb`, `nikto`, `zaproxy` |
| `exploit_lab` | Controlled version/banner & local advisory validation (`lab_only`) | `nmap`, `searchsploit` |
| `forensics` | File hashing, metadata, disk layout, & timelines | `sha256sum`, `file`, `exiftool`, `fls`, `mmls`, `icat`, `istat`, `mactime` |
| `osint` | Public domain/DNS/WHOIS correlation | `whois`, `dig`, `host`, `theHarvester`, `recon-ng` |
| `reverse` | Static ELF/PE inspection & disassembly | `file`, `readelf`, `objdump`, `rabin2`, `radare2`, `nm`, `strings`, `binwalk` |
| `malware` | Static non-executing signature & indicator triage | `sha256sum`, `file`, `strings`, `yara`, `clamscan` |
| `wireless` | Radio capability & 802.11 capture posture audit | `iw`, `tshark`, `airodump-ng` |
| `research` | Local CVE, ATT&CK, KEV, & OWASP lookup | *(uses `IntelligenceCenter` & `ToolCatalog`)* |
| `reporting` | Findings correlation, evidence verification, & report generation | *(uses `ReportService` & `EvidenceSink`)* |

## 3. Reporting (`phantom.reporting`)
Generates Markdown, JSON, and dark-themed HTML reports under `<data_dir>/reports/`. Any finding lacking valid SHA-256 evidence references is automatically downgraded to `status="hypothesis"`.
