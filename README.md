# PHANTOM OS

**PHANTOM OS (v0.1 — Specter)** is an AI-native cybersecurity operating system built on **Kali Linux Rolling (`amd64`, XFCE)** that pairs the Kali security tool ecosystem with a locally executing, policy-gated, multi-agent orchestration runtime (**FastAPI + PySide6 + Ollama + Bubblewrap/Seccomp + QEMU/KVM**).

Unlike a browser chatbot wrapper or simple terminal skin, PHANTOM OS separates **reasoning** (local LLMs via Ollama) from **deterministic authorization, scope enforcement, and sandboxed execution** (`phantom-policy` + `phantom-executor`), while shipping as reproducible **bootable Live and Installer ISOs** and an installable **Debian package (`phantom-os`)**.

---

## Key Capabilities

- **Multi-Agent Orchestration (`src/phantom/orchestrator/`, `src/phantom/agents/`)** — Persistent SQLite task DAGs supporting pause, resume, cancellation, crash recovery, and evidence-backed reporting across **11 specialized agents**:
  - `recon`, `network`, `web`, `exploit_lab`, `forensics`, `osint`, `reverse`, `malware`, `wireless`, `research`, `reporting_agent`
- **Local-First AI & VRAM-Aware Scheduling (`src/phantom/models/`)** — Integrates with Ollama's HTTP API (`127.0.0.1:11434` by default), excludes cloud stubs automatically, tracks GPU VRAM / system RAM (`nvidia-smi` + `psutil`), schedules/evicts models via LRU with CPU fallback, repairs structured JSON outputs, and validates local `.gguf` imports.
- **Zero-Touch First-Boot AI Provisioning (`packaging/systemd/phantom-bootstrap-ai.service`)** — On first boot with network connectivity, `phantom-install-ollama --bootstrap` installs the Ollama runtime and pulls the default model (`eriktonon/qwen3.8-uncensored:9b`) while `phantom-desktop --firstboot-autostart` displays live progress (`AiBootstrapDialog`) and automatically opens the 4-stage `FirstBootWizard` once ready (with offline skip fallback).
- **Deterministic Execution Security (`src/phantom/policy/`, `src/phantom/executor/`)** — Every tool proposal passes strict `ToolSpec` no-shell `argv` construction, option-injection filtering, resolved-IP / CIDR / time-window scope checks (`ScopeSpec`), and risk-tier gating (`READ_ONLY`, `ACTIVE_SAFE`, `INTRUSIVE`, `DESTRUCTIVE`). Approved actions run inside an isolated privileged broker (`phantom-executor`) using **Bubblewrap namespaces + `seccomp` + Unix domain socket `SO_PEERCRED` + SHA-256 binary allowlisting + persistent Emergency Stop (`phantom-estop`)**.
- **Tool Intelligence Catalog (`src/phantom/registry/`)** — **41 structured tool specifications** across 9 YAML catalogs (`recon`, `network`, `web`, `exploit_lab`, `forensics`, `osint`, `reverse`, `malware`, `wireless`), live binary verification, and **14 hardened output parsers**.
- **Tamper-Evident Evidence, Hybrid Memory & Cyber Intel (`src/phantom/evidence/`, `src/phantom/memory/`, `src/phantom/intelligence/`)** — Read-only SHA-256 evidence vaults, append-only HMAC/hash-chained audit logs, SQLite FTS5 + embedding hybrid memory with untrusted-output prompt fencing, and offline/importable NVD CVE, MITRE ATT&CK, CISA KEV, and OWASP knowledge bases.
- **KVM Isolated Lab Manager & Security Workbenches (`src/phantom/lab/`, `src/phantom/monitor/`, `src/phantom/workbench/`, `src/phantom/voice/`)** — QEMU/KVM & libvirt copy-on-write (`qcow2`) lab VMs with default-drop `nftables` firewall isolation + 5-probe isolation verifier, 1 Hz hardware/service telemetry supervisor, pure-Python/tool workbenches (terminal explain/interpret, forensics, ELF/PE reverse engineering, OSINT graphs, pcap analysis), and local voice control (`whisper.cpp` / `piper` / `espeak-ng`) with spoken approval-bypass rejection.
- **11-View PySide6 Command Center (`desktop/phantom_desktop/`)** — Unprivileged workstation GUI communicating strictly over authenticated `127.0.0.1:8765` HTTP + SSE (`Dashboard`, `Command Center`, `Terminal`, `Tools`, `Network`, `Forensics`, `Reverse`, `OSINT`, `Models`, `Lab`, `Settings`, plus persistent Emergency Stop banner).
- **Kali Live Build Identity & Packaging (`os/`, `scripts/build_deb.sh`)** — Custom Plymouth splash, GRUB bootloader theme + preseed entries, LightDM backdrop, XFCE layout, 12 scalable hex SVG icons, WAV audio cues, `kali-linux-large` baseline + 6 optional modular tool packs (`os/package-groups/`), `phantom-info`, `phantom-software-center`, and hardened systemd/AppArmor/sysctl profiles.

---

## System Architecture

```text
┌──────────────────────────────┐        HTTP + Bearer Token / SSE (127.0.0.1:8765)
│   PySide6 Desktop / CLI      │ ───────────────────────────────────────────────────┐
│  (phantom-desktop, voice,    │                                                    ▼
│   firstboot, estop)          │                                   ┌────────────────────────────┐
└──────────────────────────────┘                                   │   phantom-api (FastAPI)    │
                                                                   │   User: phantom (unpriv)   │
  Human-authored read-only scopes                                  ├────────────────────────────┤
  /var/lib/phantom/scopes/*.yaml  ──► PolicyEngine ◄── ToolSpecs   │ Orchestrator │ 11 Agents   │
                                           │                       │ Model Router │ Memory/Intel│
                                           ▼ (approved argv only)  │ Evidence/Rep │ Lab/Monitor │
                                  Unix Socket (SO_PEERCRED)        └─────────────┬──────────────┘
                                           │                                     │
                                           ▼                                     ▼
                              ┌─────────────────────────┐          ┌────────────────────────────┐
                              │  phantom-executor       │          │   Local Ollama Runtime     │
                              │  (bwrap + seccomp +     │          │   (127.0.0.1:11434)        │
                              │   SHA-256 allowlist)    │          └────────────────────────────┘
                              └─────────────────────────┘
```

Every tool invocation follows one mandatory dataflow:

`ToolProposal -> PolicyEngine.evaluate -> (Human Approval if required) -> ExecutionBroker (Unix IPC + bwrap/seccomp) -> ExecResult -> Evidence + Verification -> Audit Chain`

---

## Repository Layout

```text
PhantomOS/
├── src/phantom/
│   ├── api/            FastAPI factory (`app.py`) and full-stack service wiring (`main.py`)
│   ├── core/           Typed contracts, SQLite+FTS5 migrations, HMAC audit chain, auth, config
│   ├── models/         Ollama HTTP client, VRAM/RAM telemetry, scheduler, role router
│   ├── orchestrator/   Persistent DAG engine, planner, invocation loop, crash recovery
│   ├── agents/         11 specialized cybersecurity agents (`recon` .. `reporting_agent`)
│   ├── registry/       41-tool YAML catalog (`catalog/`), discovery, allowlist, 14 parsers
│   ├── policy/         Scope matcher, arg/option validation, risk rules, approval & `phantom-scope` CLI
│   ├── executor/       Bubblewrap + seccomp sandbox, Unix IPC broker, persistent e-stop
│   ├── evidence/       Read-only evidence artifacts, SHA-256 tamper verification
│   ├── memory/         FTS5 + embedding hybrid search, knowledge graph, prompt fencing
│   ├── intelligence/   NVD, MITRE ATT&CK, CISA KEV, OWASP bootstrap & CVE-to-tool mapping
│   ├── reporting/      Evidence-backed Markdown, JSON, and HTML report generator
│   ├── lab/            QEMU/KVM + libvirt VM lifecycle, qcow2 snapshots, nftables isolation
│   ├── monitor/        1 Hz telemetry (`psutil`, `nvidia-smi`), SSE stream, crash supervisor
│   ├── workbench/      Forensics, reverse engineering, OSINT workspace, pcap, terminal helpers
│   └── voice/          Local STT/TTS hotphrase & e-stop integration
├── desktop/
│   └── phantom_desktop/  PySide6 workstation UI (11 views, `AiBootstrapDialog`, `FirstBootWizard`, `estop_cli`)
├── os/
│   ├── build.sh          Reproducible Kali Live Build driver (`--profile live|installer`)
│   ├── preseed.*.cfg     Debian-Installer defaults & unattended VM test preseed
│   ├── branding/         Procedural icon, wallpaper, Plymouth, GRUB, audio asset generator
│   ├── package-groups/   6 modular cybersecurity APT tool packs
│   └── phantom-config/   Live-build chroot overlays, hooks, XFCE defaults, `phantom-info`, `phantom-software-center`
├── packaging/
│   ├── apparmor/         `usr.bin.phantom-executor` profile
│   ├── desktop/          `.desktop` launchers & autostart entries
│   └── systemd/          `phantom-api`, `phantom-executor`, `phantom-bootstrap-ai`, `ollama` services
├── scripts/
│   ├── env_probe.sh      Host hardware/toolchain/WSL probe
│   ├── pkgcheck.sh       Kali repository package verification
│   ├── setup_build_host.sh Kali WSL2/VM build host bootstrap
│   ├── build_deb.sh      Builds `dist/debs/phantom-os_0.1.0_all.deb`
│   └── verify_iso.py     ISO9660/squashfs/BIOS/UEFI-OVMF/QEMU disk-install verification harness
├── tests/                `unit/`, `security/`, `desktop/`, `integration/`, `fixtures/`
├── docs/                 Full engineering documentation suite
└── reports/              Per-phase verification reports and ISO verification JSON outputs
```

---

## Hardware & Environment Requirements

| Resource | Minimum | Recommended (Local AI + KVM Labs) |
|---|---|---|
| Architecture | `amd64` (`x86_64`) | `amd64` with Intel VT-x / AMD-V |
| CPU | 4 cores | 8+ cores |
| System RAM | 8 GB | 32 GB |
| GPU (Optional) | CPU fallback supported | NVIDIA GPU >= 8–12 GB VRAM |
| Disk Space | **40 GB** (`~26 GB` uncompressed rootfs + swap) | 120+ GB NVMe SSD |

> **VirtualBox note:** VirtualBox on Windows cannot pass through physical NVIDIA PCIe/CUDA devices to a Linux guest (`ollama` inside VirtualBox falls back to CPU). For GPU acceleration from inside a VirtualBox guest, bridge `ollama_url` in `/etc/phantom/phantom.yaml` and `OLLAMA_HOST` to your Windows host Ollama instance (`10.0.2.2:11434` with `--nat-localhostreachable1=on` or host IP), or boot PHANTOM OS on bare metal.

---

## Quick Start (Development & Testing)

### 1. Python Development Environment (Windows or Linux)

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux:   source .venv/bin/activate
pip install -e ".[desktop,dev]"
```

Run tests:

```bash
# Cross-platform core, policy, security, desktop (offscreen Qt), workflows, full-system wiring
pytest tests/unit tests/security tests/desktop tests/integration/test_workflows.py tests/integration/test_full_system.py -v

# Live local Ollama integration (requires Ollama running at 127.0.0.1:11434)
pytest tests/integration/test_models_ollama.py -v
```

Inside Linux / WSL2 Kali (with `/dev/kvm`, `bubblewrap`, `nftables`, and `qemu-system-x86` available), the Linux isolation and KVM lab suites also run cleanly without skips:

```bash
pytest tests/unit tests/security tests/desktop \
  tests/integration/test_workflows.py \
  tests/integration/test_full_system.py \
  tests/integration/test_workbench_linux.py \
  tests/integration/test_lab_kvm.py -q
```

### 2. Run Locally from Source

```bash
# Start backend API (binds 127.0.0.1:8765 by default)
phantom-api

# Launch PySide6 workstation desktop in another shell
phantom-desktop

# CLI helpers
phantom-scope --help
phantom-estop "operator halt"
```

---

## Building Debian Package & Bootable ISOs (Kali Linux / WSL2)

All OS packaging scripts run on a Kali Linux build host (tested on WSL2 `kali-linux` Rolling with `/dev/kvm`):

```bash
# 1. Optional: prepare Kali build host dependencies
sudo bash scripts/setup_build_host.sh

# 2. Build Debian package -> dist/debs/phantom-os_0.1.0_all.deb
bash scripts/build_deb.sh

# 3. Validate live-build configuration only
sudo bash os/build.sh --profile live --config-only
sudo bash os/build.sh --profile installer --config-only

# 4. Build Live ISO & Installer ISO -> release/
sudo bash os/build.sh --profile live --variant phantom
sudo bash os/build.sh --profile installer --variant phantom

# 5. Verify ISO9660/squashfs markers, BIOS+UEFI Live boots, and unattended 48G qcow2 disk install
sudo python3 scripts/verify_iso.py --live release/phantom-os-0.1-live-amd64.iso --report reports/live_iso_verification.json
sudo python3 scripts/verify_iso.py --installer release/phantom-os-0.1-installer-amd64.iso --report reports/installer_iso_verification.json
```

Large binary artifacts (`release/*.iso`, `dist/`, `*.qcow2`, `.venv/`) are intentionally excluded from Git via `.gitignore`.

---

## Documentation & Reports

- [System Architecture](docs/SYSTEM_ARCHITECTURE.md)
- [API Reference (`v1`)](docs/API_REFERENCE.md)
- [AI Architecture & Model Router](docs/AI_ARCHITECTURE.md)
- [Agent Specifications](docs/AGENT_SPECIFICATIONS.md)
- [Tool Integration Guide](docs/TOOL_INTEGRATION_GUIDE.md)
- [Execution Security Model](docs/EXECUTION_SECURITY.md)
- [Memory & Cyber Intelligence](docs/MEMORY_AND_INTELLIGENCE.md)
- [Lab Infrastructure](docs/LAB_INFRASTRUCTURE.md)
- [Desktop & Local Voice](docs/DESKTOP_AND_VOICE.md)
- [Installation Guide](docs/INSTALLATION_GUIDE.md)
- [OS Build Guide](docs/OS_BUILD_GUIDE.md)
- [User Manual](docs/USER_MANUAL.md)
- [Testing Guide](docs/TESTING_GUIDE.md)
- [Troubleshooting](docs/TROUBLESHOOTING.md)
- [Release Notes](docs/RELEASE_NOTES.md)
- [Implementation Tracker](IMPLEMENTATION_TRACKER.md) · [Project Master Plan](PROJECT_MASTER_PLAN.md) · [Phase Reports](reports/)

---

## Security & Scope Boundaries

PHANTOM OS is engineered strictly for **authorized cybersecurity laboratories and local defensive/research workflows**:

- Scope boundaries live in human-authored root-owned YAML (`<data_dir>/scopes/*.yaml`), never writable by AI/API endpoints.
- LLM output is treated strictly as untrusted structured data; `phantom-executor` forbids shell strings, enforces tool allowlists + arg schemas, isolates processes with `bwrap` + `seccomp`, and logs every evaluation to a tamper-evident hash chain.
- Out-of-scope or `DESTRUCTIVE` actions are blocked or gated on explicit operator approval, and `POST /v1/estop` / `phantom-estop` halts active execution across process trees.
