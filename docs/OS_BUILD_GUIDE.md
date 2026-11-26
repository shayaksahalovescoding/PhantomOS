# PHANTOM OS — Reproducible OS Build Guide

This document describes the exact, verified build pipeline used to build the PHANTOM OS Debian
package (`phantom-os_0.1.0_all.deb`), the **PHANTOM OS Live ISO**, and the **PHANTOM OS Installer ISO**.

## 1. Build Host Requirements

- **OS**: Kali GNU/Linux Rolling (`amd64`) — native Linux host, Kali VM, or WSL2 (`kali-linux`) with nested virtualization (`nestedVirtualization=true`) and `/dev/kvm` loaded (`modprobe kvm_intel`).
- **Disk**: >= 40 GB free on a POSIX `ext4` filesystem (`/home/build`). Do **not** run `live-build` chroots on NTFS/drvfs mounts (`/mnt/c`, `/mnt/d`) because POSIX uid/gid, device nodes, and setuid bits are required inside the chroot.
- **RAM**: >= 8 GB recommended (16–24 GB optimal for `mksquashfs` and QEMU/KVM verification).
- **Packages** (installed automatically by `scripts/setup_build_host.sh`):
  `live-build`, `debootstrap`, `xorriso`, `squashfs-tools`, `mtools`, `grub-mkrescue`, `ovmf`, `qemu-system-x86`, `qemu-utils`, `dpkg-dev`, `apt-cacher-ng`, `python3` (>= 3.12).

## 2. One-Time Host Setup

```bash
sudo bash scripts/setup_build_host.sh
```

To accelerate repeated ISO builds, start the local APT caching proxy (`127.0.0.1:3142`):

```bash
sudo mkdir -p /run/apt-cacher-ng /var/cache/apt-cacher-ng
sudo chown -R apt-cacher-ng:apt-cacher-ng /run/apt-cacher-ng /var/cache/apt-cacher-ng
sudo /usr/sbin/apt-cacher-ng -c /etc/apt-cacher-ng ForeGround=0
```

`os/build.sh` automatically detects `127.0.0.1:3142` and preserves `/home/build/lb-cache` across runs.

## 3. Regenerating Branding Assets (Optional)

Branding assets under `os/phantom-config/common/` are committed to Git with LF line endings. To regenerate them from source:

```bash
python3 os/branding/generate_assets.py
```

Generated assets include:
- 4K (`3840x2160`) and 1080p (`1920x1080`) PHANTOM wallpapers and LightDM greeter backdrop.
- Custom GRUB2 theme (`bootloaders/grub-pc/theme/theme.txt`, splash, selection 9-slice pixmaps).
- Custom Plymouth boot splash (`usr/share/plymouth/themes/phantom/`).
- 12 scalable SVG icons in the `Phantom` icon theme (`usr/share/icons/Phantom/`).
- Synthesized login, alert, and emergency-stop WAV cues (`usr/share/sounds/phantom/`).

## 4. Building the PHANTOM OS Debian Package

Package the backend (`phantom`), PySide6 workstation (`phantom_desktop`), CLI entrypoints, systemd services (`phantom-api.service`, `phantom-executor.service`, `ollama.service`), AppArmor profile, and default read-only lab scope into `dist/debs/phantom-os_0.1.0_all.deb`:

```bash
sudo bash scripts/build_deb.sh
```

`os/build.sh` automatically copies `dist/debs/*.deb` into `config/packages.chroot/` so `live-build` installs `phantom-os` into both the Live squashfs and any system installed by the Installer ISO.

## 5. Validating Live-Build Configuration (`--config-only`)

```bash
sudo bash os/build.sh --profile live --config-only
sudo bash os/build.sh --profile installer --config-only
```

## 6. Building the Distribution Images

### A. PHANTOM OS Live ISO
```bash
sudo bash os/build.sh --profile live --variant phantom
```
Output:
- `release/phantom-os-0.1-live-amd64.iso`
- `release/phantom-os-0.1-live-amd64.iso.sha256`

### B. PHANTOM OS Installer ISO
```bash
sudo bash os/build.sh --profile installer --variant phantom
```
Output:
- `release/phantom-os-0.1-installer-amd64.iso`
- `release/phantom-os-0.1-installer-amd64.iso.sha256`

### Modular Tool Groups
By default, variant `phantom` starts from `kali-linux-large` + `phantom.list.chroot` rather than `kali-linux-everything`. Optional modular package lists in `os/package-groups/` can be merged at build time:

```bash
sudo PHANTOM_PACKAGE_GROUPS="digital-forensics,reverse-engineering" bash os/build.sh --profile live
```

## 7. Automated Verification & QEMU/KVM Boot/Install Testing

```bash
sudo python3 scripts/verify_iso.py \
  --live release/phantom-os-0.1-live-amd64.iso \
  --installer release/phantom-os-0.1-installer-amd64.iso \
  --report reports/iso_verification.json
```

This script verifies:
1. SHA-256 checksums and ISO9660/PVD `PHANTOM OS` volume headers.
2. BIOS (El Torito) and UEFI (ESP/EFI) boot records via `xorriso`.
3. Embedded `/live/filesystem.squashfs` contents (`os-release`, Plymouth theme, `phantom-api`, `phantom-desktop`).
4. Live ISO QEMU/KVM boot through kernel, initramfs, `live-boot`, `systemd`, and PHANTOM OS userspace, plus UEFI OVMF firmware boot.
5. Unattended installation from the Installer ISO onto a blank `qcow2` virtual disk followed by an independent reboot from the virtual disk with no ISO attached.
