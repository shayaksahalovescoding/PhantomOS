# PHANTOM OS — Installation Guide

## 1. Minimum & Recommended Hardware

| Resource | Minimum | Recommended (Local AI Inference) |
|---|---|---|
| Architecture | `amd64` (`x86_64`) | `amd64` with Intel VT-x / AMD-V for KVM labs |
| CPU | 4 cores | 8+ cores (e.g., Intel Core i7/i9 or AMD Ryzen 7/9) |
| System RAM | 8 GB | 32 GB |
| GPU (Optional) | CPU fallback supported | NVIDIA GPU >= 8–12 GB VRAM (for GPU-accelerated Ollama) |
| Storage | 40 GB SSD | 120+ GB NVMe SSD |

## 2. Verifying Downloaded / Built Images

Always verify SHA-256 checksums before writing media or booting:

```bash
sha256sum -c release/phantom-os-0.1-live-amd64.iso.sha256
sha256sum -c release/phantom-os-0.1-installer-amd64.iso.sha256
```

## 3. Bootable Live USB (PHANTOM OS Live ISO)

### Linux
```bash
sudo dd if=release/phantom-os-0.1-live-amd64.iso of=/dev/sdX bs=4M status=progress oflag=sync
```
*(Replace `/dev/sdX` with the target USB block device, never a partition.)*

### Windows
Use Rufus (DD mode) or BalenaEtcher to flash `phantom-os-0.1-live-amd64.iso` to a >= 16 GB USB 3.0 drive.

### Live Boot Modes
- **Live system**: Standard RAM-backed live session; XFCE desktop + PHANTOM services start automatically.
- **Forensic mode**: `noswap noautomount` — leaves attached host disks untouched.
- **Live with USB Persistence / Encrypted LUKS Persistence**: Create an `ext4` (or LUKS-wrapped `ext4`) partition labeled `persistence` containing `persistence.conf` with `/ union`.

## 4. Installing to Physical or Virtual Disk (PHANTOM OS Installer ISO)

1. Boot `phantom-os-0.1-installer-amd64.iso` via UEFI or Legacy BIOS.
2. Select **Graphical install** or **Install** from the PHANTOM GRUB menu. *(Note: the separate `PHANTOM OS Automated Install (preseed)` entry is exclusively for automated VM lab provisioning and wipes the first virtual disk automatically — do not select it on multi-boot physical machines.)*
3. Configure locale, keyboard, and network hostname (defaults to `phantom`).
4. Create your non-root operator account and strong password. Root password login is disabled by default; your account receives `sudo`, `phantom`, `kvm`, and `libvirt` group membership via `15phantom-finish-install`.
5. Partition disks:
   - Guided whole-disk with encrypted LVM (recommended for physical workstations), or
   - Guided whole-disk single/separate partitions for dedicated lab VMs.
6. Install GRUB bootloader to the primary disk/ESP and reboot after removing installation media.

## 5. First-Boot Initialization & Local AI Setup

1. On first boot with network connectivity, `phantom-bootstrap-ai.service` (`/usr/bin/phantom-install-ollama --bootstrap`) automatically installs the Ollama runtime and pulls `eriktonon/qwen3.8-uncensored:9b`.
2. On first XFCE login, `phantom-session-init` applies the PHANTOM wallpaper and icon theme, `phantom-firstboot-autostart.desktop` waits cleanly with a live progress dialog while Ollama + `eriktonon/qwen3.8-uncensored:9b` finish provisioning, and then automatically opens the First-Boot Readiness Wizard.
3. Verify backend services:
   ```bash
   phantom-info
   systemctl status phantom-executor phantom-api ollama phantom-bootstrap-ai
   ```
4. Pull additional models manually or import offline `.gguf` weights directly in **PHANTOM Desktop -> Local Model Manager -> Import GGUF**:
   ```bash
   sudo phantom-install-ollama
   ollama pull qwen2.5-coder:7b
   ollama pull nomic-embed-text
   ```
5. Review or author authorized assessment scopes (human root/sudo only):
   ```bash
   sudo phantom-scope list
   sudo phantom-scope show local-lab
   ```
