# Phase 12 — ISO Engineering & Final Verification Report

Date: 2026-11-26

## 1. Delivered Artifacts

- **Debian package**: `dist/debs/phantom-os_0.1.0_all.deb` (embedded into both ISOs via `kali-config/common/packages.chroot/`).
- **PHANTOM OS Live ISO**:
  - Path: `release/phantom-os-0.1-live-amd64.iso`
  - Size: `8,862,158,848` bytes (`8451.6 MB`)
  - SHA-256: `80374a6c6ee18cc51297e6d5b34ca88865fb41f52944452ac61e8d5092b9d929`
- **PHANTOM OS Installer ISO**:
  - Path: `release/phantom-os-0.1-installer-amd64.iso`
  - Size: `9,559,775,232` bytes (`9116.9 MB`)
  - SHA-256: `58a2e53a5422d36361601ad3def330b7aa1815a6fe1fe73fa776d47235318efa`

## 2. Build Issues Encountered & Resolved

1. **Keyring symlink mismatch on `lb installer_debian-installer`**: `kali-rolling` chroot packages symlinks `/etc/apt/trusted.gpg.d/kali-archive-keyring.gpg -> /usr/share/keyrings/kali-archive-keyring.pgp`, which `live-build` (`cp -L`) failed to dereference on a host containing only `.gpg`. Fixed in `os/build.sh` and `scripts/setup_build_host.sh` by symlinking `.pgp -> .gpg` when absent.
2. **Legacy `loadlin` removal in Kali Rolling**: `live-build` defaulted `LB_LOADLIN=true` when `--debian-installer live` was enabled, failing on `E: Package 'loadlin' has no installation candidate`. Added `--loadlin false` to `os/build.sh` and cleared `LB_LOADLIN=false` in the build config.
3. **Mirror IPv6/timeout on `http.kali.org`**: Direct firmware download inside `installer_debian-installer` timed out on `http.kali.org`; switched mirror options in `os/build.sh` to `http://kali.download/kali` with `-o Acquire::ForceIPv4=true -o Acquire::Retries=5`.
4. **Disk size threshold in `scripts/verify_iso.py`**: First QEMU unattended disk install failed at `70%` (`installed_disk_bytes: 24105385984`) because the `8.56 GB` compressed squashfs unpacks to `~26 GB` on disk (`~30 GB` with swap). Updated `scripts/verify_iso.py` test `qcow2` disk from `24G` to `48G`, matching `docs/INSTALLATION_GUIDE.md` (`40 GB` minimum).

## 3. Executed Verification Results

### ISO Verification (`scripts/verify_iso.py`)
- **Live ISO (`reports/live_iso_verification.json`)**:
  - `live_metadata.ok = true` (`has_phantom_pvd_identity`, `has_bios_boot`, `has_uefi_boot`, `has_squashfs`, `9/9` squashfs markers verified)
  - `live_boot_bios_serial.ok = true` (`kvm: true`, `duration_s: 26.1`; `ollama.service`, `phantom-executor.service`, `phantom-api.service`, `lightdm.service` started; reached `PHANTOM OS 0.1 (Specter) phantom ttyS0` / `phantom login:`)
  - `live_boot_uefi_ovmf.ok = true` (`kvm: true`, `duration_s: 12.1`, `ovmf_boot_started: true`, graphical boot verified)
- **Installer ISO (`reports/installer_iso_verification.json`)**:
  - `installer_metadata.ok = true` (`has_phantom_pvd_identity`, `has_bios_boot`, `has_uefi_boot`, `has_squashfs`, `has_installer_kernel`, `9/9` squashfs markers verified)
  - `installer_disk_provisioning.ok = true`:
    - Unattended preseed install (`DEBIAN_FRONTEND=text`, `preseed-auto.cfg`) completed in `500.7s` (`install_completed_reboot: true`, `installed_disk_bytes: 29428416512`)
    - Independent installed `qcow2` boot **without ISO attached** completed in `21.1s` (`booted_without_iso: true`, `booted_phantom_identity: true`; `phantom-api.service` and `lightdm.service` started; reached `PHANTOM OS 0.1 (Specter) phantom ttyS0` / `phantom login:`)

### Test Suites After Final Edits
- Windows `.venv`: `.venv\Scripts\python.exe -m pytest tests/unit tests/security tests/desktop tests/integration/test_workflows.py tests/integration/test_full_system.py -v` -> **`72 passed, 2 skipped`** (`linux_only` tests) in `21.97s`.
- Windows live Ollama integration: `.venv\Scripts\python.exe -m pytest tests/integration/test_models_ollama.py -v` -> **`3 passed`** in `12.56s`.
- WSL Kali Rolling: `python3 -m pytest tests/unit tests/security tests/desktop tests/integration/test_workflows.py tests/integration/test_full_system.py tests/integration/test_workbench_linux.py tests/integration/test_lab_kvm.py -q` -> **`76 passed`** (`0 failed, 0 skipped`) in `22.59s`.
- Live-build validation: `os/build.sh --profile live --config-only` and `--profile installer --config-only` both exited `0` (`CONFIG_ONLY_OK`).

## 4. Not Verified Here
- Physical bare-metal USB boot / disk install on RTX 5070 hardware.
- VirtualBox VM boot/install.
- Live runtime AppArmor LSM enforcement inside a booted bare-metal Kali kernel.
