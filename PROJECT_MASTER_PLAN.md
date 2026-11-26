# PHANTOM OS — Project Master Plan

Status document. Describes what exists, not what is hoped for. Progress lives in
[IMPLEMENTATION_TRACKER.md](IMPLEMENTATION_TRACKER.md); per-phase evidence in `reports/`.

## 1. Build and test strategy (decided from the environment probe)

| Decision | Choice | Reason (measured, see reports/PHASE_00_environment.md) |
|---|---|---|
| Source of truth | `d:\PhantomOS` (Git) | Windows dev host, Antigravity workspace |
| Build host | WSL2 `kali-linux` distro, build tree at `/home/build/phantom-iso` on ext4 | live-build needs POSIX perms/devices; D: is NTFS with 60 GB free, WSL ext4 has ~867 GB |
| Live-build tooling | Kali `live-build 1:20250814+kali3` + kali `live-build-config` | official Kali infrastructure, already installed |
| Backend dev/test | Windows Python 3.12 venv **and** Kali system Python | code must run on both; the shipped OS uses Kali's python3 |
| Local AI | Ollama on Windows host (`127.0.0.1:11434`) for dev; Ollama packaged in the ISO for the target | 10 models already present, incl. `nomic-embed-text` |
| Boot tests | QEMU/KVM (`nestedVirtualization=true` in `.wslconfig` + `kvm_intel`, `/dev/kvm` active in WSL2) | Enables fast KVM Live BIOS/UEFI boots, unattended disk installs, and libvirt lab VMs |
| Docker | Installed on Windows but daemon is not running | not on the critical path; not used |

## 2. Repository layout

```
PhantomOS/
  src/phantom/            Python backend (modular monolith, one package per component)
    core/ policy/ executor/ memory/ models/ registry/ agents/ orchestrator/
    intelligence/ evidence/ lab/ reporting/ voice/ monitor/ api/
  desktop/                PySide6 application (talks to backend over authenticated local API only)
  os/                     Live-build config tree, package lists, hooks, branding, installer preseed
  debian/                 .deb packaging
  scripts/                Build, verify, QEMU test drivers
  tests/                  unit / integration / security / desktop / iso
  docs/                   Engineering documentation set (§19 of the directive)
  reports/                One engineering report per phase
```

## 3. Phases

Each phase: inspect → gap list → plan → implement → test → fix → regression → docs → report → Git checkpoint.

| # | Phase | Exit criterion (must be demonstrated by an executed command) |
|---|---|---|
| 00 | Environment inspection and project bootstrap | probe output committed, repo + plan + tracker exist |
| 01 | Kali foundation and OS identity | live-build config validates; branding assets generated; `lb config` succeeds in WSL |
| 02 | Core runtime | config, logging, typed models, SQLite layer, authenticated local API; pytest green |
| 03 | Local AI | Ollama client, discovery, capability registry, VRAM-aware router; tested against real Ollama + mocks |
| 04 | Agent orchestration | stateful task engine, 11 agents, persistent task records, cancel/resume; tests green |
| 05 | Tool intelligence | registry with discovery, schemas, risk classes; adapters tested with recorded output fixtures |
| 06 | Secure execution and policy | broker, scope engine, no-shell execution, limits, e-stop; adversarial tests green |
| 07 | Memory and cyber intelligence | FTS5 + embeddings, append-only audit chain, NVD/ATT&CK/KEV import |
| 08 | Autonomous workflows | end-to-end scoped workflow against a lab target, evidence + report generated |
| 09 | Lab infrastructure | libvirt lab manager, isolated networks, snapshots; isolation verified independently |
| 10 | Desktop, voice, command center | PySide6 apps wired to real API; offscreen UI tests |
| 11 | Hardening and integration | AppArmor/seccomp/namespaces actually exercised, dependency audit |
| 12 | ISO engineering and release | Live ISO + Installer ISO built, checksummed, booted and installed under QEMU |

## 4. Rules of record

- A test is reported as passed only if it was executed in this repo and the output was seen.
- Anything not runnable here (real hardware, VirtualBox, KVM-speed boots) is listed as **not verified**.
- Security controls live outside the model: the LLM can only emit proposals; policy, scope and
  execution are deterministic code the model cannot reach or edit.
- Default autonomy is lab autonomy, bounded by a scope file the model cannot write.
  Intrusive/destructive/out-of-scope actions require approval or are blocked.
- Out of scope by design: credential theft, uncontrolled persistence, unauthorized lateral
  movement, uncontrolled malware deployment.

## 5. Build Decisions Resolved

1. **Nested virtualization for WSL**: Enabled (`[wsl2] nestedVirtualization=true` + `modprobe kvm_intel`), providing `/dev/kvm` for Live BIOS/UEFI boots, unattended disk installs, and libvirt/QEMU lab VMs.
2. **Hardware description**: Host probe shows Intel Core i9-14900F + NVIDIA GeForce RTX 5070 (12,227 MiB VRAM) + 31.8 GB RAM + Ollama `0.40.18`; scheduler/resource defaults support this and gracefully fall back on lower-VRAM or CPU-only systems.
3. **ISO profiles & size**: Full Kali Rolling base (`kali-linux-large` + XFCE + PHANTOM stack + modular packs) built into standalone `live` (`8451.6 MB`) and `installer` (`9116.9 MB`) ISOs (`>= 40 GB` target disk required; uncompressed rootfs is `~26 GB`).
