# PHANTOM OS — Lab Infrastructure, Monitoring & Workbench

## 1. Isolated Lab Manager (`phantom.lab`)
- **Hypervisor Backends**: `LibvirtBackend` (when `libvirtd` + `virsh` are active) and `QemuDirectBackend` (`qemu-system-x86_64` with `/dev/kvm` acceleration or TCG fallback, QMP Unix socket control, `qemu-img` copy-on-write `qcow2` overlays).
- **Disposable Templates (`src/phantom/lab/templates/`)**: `alpine-minimal`, `juice-shop`, `dvwa`, `metasploitable-lab`. External vulnerable VM images are **not** bundled; operators import verified SHA-256 images via `import_image(name, path, expected_sha256)`. `alpine-minimal` builds a deterministic 1 MiB bootable MBR image for automated KVM/QMP/snapshot testing.
- **Host-Enforced Network Isolation (`isolation.py`)**: Uses QEMU `restrict=on` or dedicated `br-ph-<id>` bridges with `table inet phantom_lab_<id>` `nftables` rules dropping WAN forwarding, inter-lab forwarding, and VM-to-host API traffic (`127.0.0.1:8765`).
- **5-Probe Isolation Verifier (`verify_isolation`)**: Independently tests route/NAT absence, nftables drop rules, unreachable internet (`1.1.1.1:53`), unreachable host API (`8765`), and cross-lab isolation.

## 2. Resource & Security Monitor (`phantom.monitor`)
- Low-overhead `psutil` CPU/RAM/swap/disk/net sampler + cached (`>=1.5s`) `nvidia-smi` GPU/VRAM/temp reader + rolling audit failure counter + 1 Hz SSE stream (`/v1/monitor/stream`).
- **`Supervisor`**: Monitors registered async workers, restarts crashed tasks with exponential backoff within `max_restarts`, and records `service.down` / `service.restarted` / `service.exhausted` events.

## 3. Workstation Workbench Backend (`phantom.workbench`)
- **Terminal Assist**: `explain` (read-only grounded spec inspection, never executes), `interpret`, `run` (via `ToolInvoker`), persisted history.
- **Forensics**: Path-confined streamed hashing, pure-Python magic/header metadata inspection, SleuthKit `fls -m` / MACB timeline merge, ZIP bundle export.
- **Reverse Engineering**: Pure-Python bounded ELF/PE header/section/entropy/strings parsers, `objdump`/`radare2` disassembly via `ToolInvoker`, Ghidra launch, AI code explanation (`503` if offline).
- **OSINT & Network Intelligence**: Workspace-scoped entity/relation graphs, passive `whois`/`dig` research, hardened Nmap XML asset inventory (`<!ENTITY` rejected), and `tshark`/libpcap capture summaries.
