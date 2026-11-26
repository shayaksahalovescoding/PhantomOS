# PHANTOM OS 0.1 (Specter) — Release Notes

Release date: 2026-11-26  
Base distribution: Kali Linux Rolling (`amd64`, XFCE desktop, `kali-linux-large`)  
Package artifact: `dist/debs/phantom-os_0.1.0_all.deb`

---

## 1. Release Images & Checksums

| Image | Size | SHA-256 | Purpose |
|---|---|---|---|
| `release/phantom-os-0.1-live-amd64.iso` | `8,862,158,848` B (`8451.6 MB`) | `80374a6c6ee18cc51297e6d5b34ca88865fb41f52944452ac61e8d5092b9d929` | Live workstation USB/RAM boot, forensic no-automount mode, encrypted persistence |
| `release/phantom-os-0.1-installer-amd64.iso` | `9,559,775,232` B (`9116.9 MB`) | `58a2e53a5422d36361601ad3def330b7aa1815a6fe1fe73fa776d47235318efa` | Dual BIOS + UEFI graphical/text installer and unattended VM preseed installer |

Checksum files:
- `release/phantom-os-0.1-live-amd64.iso.sha256`
- `release/phantom-os-0.1-installer-amd64.iso.sha256`

Minimum target disk for installation: **40 GB** (`~26 GB` uncompressed squashfs rootfs + swap; verified clean on `48G` virtual disk with `29,428,416,512` bytes allocated).

---

## 2. Included Capabilities

- **OS Identity & Desktop (`os/`, `desktop/phantom_desktop/`)**: Custom PHANTOM Plymouth splash, GRUB theme & boot entries, LightDM backdrop, XFCE wallpaper/terminal/launcher layout, 12 hex icons, 3 WAV sound cues, `phantom-info`, `phantom-software-center`, `phantom-firstboot`, `phantom-estop`, and 11-view PySide6 Command Center.
- **Central Orchestrator & 11 Agents (`src/phantom/orchestrator/`, `src/phantom/agents/`)**: Persistent SQLite task DAGs with pause/resume/cancel/recovery across Recon, Network Intelligence, Web Security, Exploit Lab, Digital Forensics, OSINT, Reverse Engineering, Malware Analysis, Wireless Security, Research, and Reporting agents.
- **Local AI Runtime (`src/phantom/models/`)**: Ollama HTTP API integration, cloud-stub auto-exclusion, `nvidia-smi`/RAM telemetry monitor, VRAM-aware LRU scheduler with CPU fallback, structured JSON repair, and GGUF import validation.
- **Deterministic Execution Security (`src/phantom/policy/`, `src/phantom/executor/`, `packaging/`)**: No-shell argv execution inside `bwrap` + `seccomp`, Unix domain socket `SO_PEERCRED` IPC, SHA-256 tool allowlist (`41` cataloged tools across `9` packs, `14` parsers), human-signed scope enforcement (`phantom-scope`), single-use HMAC approvals, and persistent emergency stop (`phantom-estop`).
- **Evidence, Memory & Cyber Intelligence (`src/phantom/evidence/`, `src/phantom/memory/`, `src/phantom/intelligence/`)**: Tamper-evident hash-chained evidence store, SQLite FTS5 + embedding hybrid memory, prompt injection fencing, and NVD/ATT&CK/KEV/OWASP offline/bootstrap intelligence store.
- **KVM Lab & Workstation Tools (`src/phantom/lab/`, `src/phantom/monitor/`, `src/phantom/workbench/`, `src/phantom/voice/`)**: `qemu`/`libvirt` CoW lab VMs with default-drop `nftables` isolation, 1 Hz telemetry supervisor, forensic/reverse/OSINT/pcap workbenches, and local voice hotphrase/TTS (`whisper.cpp`, `piper`, `espeak-ng`) with approval-bypass rejection.

---

## 3. Verified vs. Not Verified

### Verified in this environment
- **Windows Python 3.12 suite**: `72 passed, 2 skipped` (`linux_only` sandbox tests) covering unit, security, offscreen desktop UI, workflow, and full-system API wiring.
- **Live Ollama RTX 5070 integration (`tests/integration/test_models_ollama.py`)**: Verified against live Ollama `0.40.18` on localhost.
- **WSL2 Kali Rolling suite**: `76 passed` (`0 failed, 0 skipped`), including real `bwrap+seccomp` isolation, Unix socket `SO_PEERCRED`, grandchild cleanup, real `/dev/kvm` lab VM lifecycle + 5-probe `nftables` isolation, and Linux ELF workbench tests.
- **Live ISO (`reports/live_iso_verification.json`)**: ISO9660/PVD/MBR/UEFI/squashfs checks passed (`9/9` markers); QEMU/KVM BIOS serial boot reached `PHANTOM OS 0.1 (Specter)` / `phantom login:` in `26.1s` with `ollama.service`, `phantom-executor.service`, `phantom-api.service`, and `lightdm.service` active; UEFI OVMF boot reached `BdsDxe` graphical output in `12.1s`.
- **Installer ISO (`reports/installer_iso_verification.json`)**: ISO9660/kernel/initrd/squashfs checks passed (`9/9` markers); unattended QEMU/KVM preseed installation completed to clean reboot in `500.7s` (`29,428,416,512` bytes written); installed `qcow2` disk booted independently without the ISO in `21.1s` starting `phantom-api.service` and `lightdm.service` to `phantom login:`.

### Not verified in this environment
- Bare-metal USB boot and physical disk installation on target hardware (including physical NVIDIA RTX 5070 passthrough/driver binding inside bare-metal Kali).
- Oracle VirtualBox hypervisor boot/install.
- Live runtime AppArmor kernel LSM enforcement inside a booted full Kali kernel (`aa-status` enforcement; WSL2 host kernel lacks full AppArmor LSM, though profile syntax validated during `.chroot`/packaging).
