# PHANTOM OS — Operator User Manual

## 1. Operating Philosophy

PHANTOM OS combines Kali Linux's security toolset with a locally running multi-agent AI runtime governed by **external, deterministic policy controls**:
- All inference runs locally via Ollama (`127.0.0.1:11434`); PHANTOM continues functioning as a desktop, forensics, reverse-engineering, and lab workstation even when Ollama is offline.
- Every AI or terminal tool invocation passes through `PolicyEngine` -> `ApprovalQueue` -> `ExecutionBroker` (`bubblewrap` namespace sandbox).
- Scope files live in `/var/lib/phantom/scopes/*.yaml` (`root:phantom 0640`). Neither the AI nor the unprivileged `phantom-api` service can edit scope files.

## 2. Launching the Workstation

From the XFCE **Applications -> PHANTOM OS** menu or terminal:
- `phantom-desktop` — Full 11-module workstation shell.
- `phantom-desktop --view command_center` — Jump directly to the AI Command Center.
- `phantom-estop` — Immediate CLI emergency stop (terminates all active broker process trees and halts execution).
- `phantom-software-center` — Install modular APT cybersecurity tool packs.
- `phantom-info` — Inspect OS, kernel, KVM, sandbox, Ollama, and API status.

## 3. Autonomy Levels

| Mode | Behavior |
|---|---|
| `assistant` | Explains concepts and recommends steps; **zero** tool execution allowed. |
| `hybrid` | Generates structured plans; **every** tool execution pauses for explicit human approval. |
| `lab` *(Default)* | Autonomously executes passive and `active_safe` steps **strictly inside the active authorized lab scope**; `intrusive` steps pause for human approval; `destructive` operations are never run autonomously. |

## 4. Managing Assessment Scopes

Scopes are edited on disk by the human operator using `sudo`:
```bash
sudo phantom-scope init-lab-template /var/lib/phantom/scopes/my-lab.yaml
sudo phantom-scope validate /var/lib/phantom/scopes/my-lab.yaml
```
Then activate the scope in **PHANTOM Desktop -> Settings -> Execution Policies -> Activate Scope**.

## 5. Emergency Stop & Recovery

- **GUI**: Click the red **EMERGENCY STOP** button in the top header bar of `phantom-desktop` from any view.
- **Voice**: Hold Push-to-Talk and say `"emergency stop"` or `"stop everything"`.
- **Terminal**: Run `phantom-estop`.

When halted, `ExecutionBroker` kills all running subprocess groups, writes `halted.flag` to disk (persisting across reboots), and rejects every new execution with `409 halted` until you explicitly confirm **Resume** in the GUI or via `POST /v1/estop/resume` (`{"confirm": true}`).

## 6. Workstation Modules

1. **Dashboard**: Real-time CPU, RAM, GPU, VRAM, active tasks, lab status, and recent reports.
2. **AI Command Center**: Natural-language & push-to-talk objectives, live DAG task graph, streaming tool output, evidence links, and inline approval gates.
3. **PHANTOM Terminal**: Explain commands safely without running them, interpret outputs, and run structured policy-checked tool calls.
4. **Tool Explorer**: Browse installed tools, verify versions, launch GUI apps (Wireshark, Ghidra, Autopsy), and view grounded tool explanations.
5. **Network Intelligence**: Inspect discovered lab hosts/services, render network topology, and summarize PCAP captures.
6. **Forensics Center**: Content-addressed evidence import, MD5/SHA1/SHA256/SHA512 hashing, header metadata, MACB/SleuthKit timelines, and tamper-evident export bundles.
7. **Reverse Engineering Studio**: Static ELF/PE header, section entropy, import, and string triage plus disassembly (`objdump`/`radare2`) and Ghidra launch.
8. **OSINT Center**: Workspace-isolated entity/relationship graphs and scope-checked passive DNS/WHOIS research.
9. **Local Model Manager**: Discover, pull, import GGUF, health-probe, unload, and configure role routing across Ollama models.
10. **PHANTOM Lab Manager**: Spin up disposable copy-on-write QEMU/KVM VMs on isolated bridges, manage snapshots, and run the 5-probe network isolation audit.
11. **PHANTOM Settings**: Autonomy defaults, offline/online intelligence sync policy, scope activation, database backups, and HMAC audit-chain verification.
