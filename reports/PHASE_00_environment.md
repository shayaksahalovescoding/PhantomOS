# Phase 00 — Environment Inspection Report

Date: 2026-11-25. All values below were read from the machine by commands run in this session.

## Host (Windows)
- Windows 11 Pro 10.0.26300, 64-bit
- CPU: Intel Core i9-14900F, 24 cores / 32 threads (brief said 14900HX — mismatch)
- RAM: 31.8 GB total, ~20.8 GB free at probe time
- GPU: NVIDIA GeForce RTX 5070, 12227 MiB VRAM, driver 621.24 (desktop part, brief said laptop)
- Disks free: C 399.8 GB, D 59.5 GB (workspace), E 431.8 GB, F 453.9 GB, G 763.9 GB
- Hypervisor present (WSL2 active). `VirtualizationFirmwareEnabled` reads False from WMI under an active hypervisor; treat as unreliable.
- Python: 3.12 (py launcher), miniconda 3.14.7 default `python`; Git 2.54; Node present; Docker CLI present, daemon **not running**
- QEMU / VirtualBox on Windows: **not installed**
- Hyper-V feature query needs elevation: **not checked**

## WSL
- Distros: `docker-desktop` (stopped), `kali-linux` (stopped at probe, WSL2)
- Kali: Rolling 2026.2, kernel 6.18.33.1-microsoft-standard-WSL2, 32 vCPU, 15 GB RAM, 867 GB free on ext4 `/`
- `/etc/wsl.conf`: generateResolvConf=false. PID 1 is `init` (no systemd) — libvirtd/ollama services cannot be exercised via systemd inside WSL.
- `/dev/kvm`: **missing**; `/proc/cpuinfo` shows `vmx`. Nested virtualization is not enabled for WSL.
- Present: live-build 1:20250814+kali3, debootstrap, xorriso, mksquashfs, qemu-system-x86_64, mtools, grub-mkrescue, git, fakeroot, dpkg-buildpackage
- Missing: qemu-img, sqlite3 CLI, OVMF, debhelper (`dh`), isohybrid
- Python in Kali: 3.14.7 default (3.13 also present); SQLite 3.53.4 with FTS5 **verified OK**
- Network: DNS resolves, https://http.kali.org reachable (HTTP 302)
- Candidate `kali-linux-large`: 2026.3.9 (not installed on build host; installed on ISO via live-build)

## Ollama (127.0.0.1:11434 reachable)
Models: `eriktonon/qwen3.8-uncensored:9b`, `qwen3.8-27b-uncensored:latest` (15.7 GB, exceeds 12 GB VRAM → partial CPU offload), `nomic-embed-text` (embeddings), `qwen2.5-coder:7b`, `qwen2.5-coder:14b`, `qwen2.5vl:7b`, `dolphincoder:15b`, `llama3.2-vision:11b`, `llama3:latest`, `minimax-m3:cloud` (remote/cloud stub, not local).

Implication for the router: no model is hardcoded; the 27B model cannot be fully GPU-resident on 12 GB and must be scheduled with unload-before-load and partial-offload awareness.

## Conclusions
- Build path: WSL2 Kali + live-build on ext4. Viable now.
- Boot/install testing: QEMU possible but TCG-only until nested virtualization is enabled (owner decision).
- Not verified: VirtualBox, physical hardware, Windows Hyper-V feature state.
