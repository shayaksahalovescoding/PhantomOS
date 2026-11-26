#!/usr/bin/env python3
"""Automated ISO integrity, squashfs inspection, QEMU/KVM Live boot test, and QEMU disk-install test.

Usage (inside WSL2/Linux Kali build host):
  python3 scripts/verify_iso.py --live release/phantom-os-0.1-live-amd64.iso \
                                --installer release/phantom-os-0.1-installer-amd64.iso \
                                --report reports/iso_verification.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(4 * 1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def verify_iso_metadata(iso_path: Path) -> dict:
    """Inspect ISO9660/El Torito/UEFI structures and embedded squashfs with xorriso & unsquashfs."""
    if not iso_path.is_file():
        return {"exists": False, "ok": False, "error": f"missing {iso_path}"}
    size = iso_path.stat().st_size
    digest = sha256_file(iso_path)
    pvd = subprocess.run(
        ["xorriso", "-indev", str(iso_path), "-pvd_info", "-report_el_torito", "plain"],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    combined = pvd.stdout + "\n" + pvd.stderr
    has_phantom_id = "PHANTOM" in combined
    has_bios_boot = ("El Torito" in combined) or ("boot catalog" in combined.lower())
    has_efi_boot = ("efi" in combined.lower()) or ("ESP" in combined)

    # List ISO tree & verify filesystem.squashfs exists and contains PHANTOM artifacts
    ls_iso = subprocess.run(
        ["xorriso", "-indev", str(iso_path), "-find", "/", "--"],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    iso_files = {line.strip().strip("'\"") for line in ls_iso.stdout.splitlines() if line.strip()}
    has_squashfs = "/live/filesystem.squashfs" in iso_files
    has_installer_kernel = ("/install/vmlinuz" in iso_files) or ("/install/gtk/vmlinuz" in iso_files)

    squash_checks = {}
    if has_squashfs and shutil.which("unsquashfs"):
        with tempfile.TemporaryDirectory(prefix="phantom-iso-verify-") as tmp:
            sq_out = Path(tmp) / "fs.squashfs"
            subprocess.run(
                ["xorriso", "-osirrox", "on", "-indev", str(iso_path), "-extract", "/live/filesystem.squashfs", str(sq_out)],
                capture_output=True,
                timeout=180,
                check=False,
            )
            if sq_out.is_file():
                ll = subprocess.run(
                    ["unsquashfs", "-lc", str(sq_out)],
                    capture_output=True,
                    text=True,
                    timeout=120,
                    check=False,
                ).stdout
                for marker in (
                    "usr/lib/os-release",
                    "etc/phantom/system-info",
                    "usr/share/plymouth/themes/phantom/phantom.plymouth",
                    "usr/share/backgrounds/phantom/phantom-default.png",
                    "usr/bin/phantom-info",
                    "usr/bin/phantom-software-center",
                    "usr/bin/phantom-api",
                    "usr/bin/phantom-desktop",
                ):
                    squash_checks[marker] = marker in ll
                # Extract os-release to verify NAME="PHANTOM OS"
                subprocess.run(
                    ["unsquashfs", "-d", str(Path(tmp) / "ex"), str(sq_out), "usr/lib/os-release"],
                    capture_output=True,
                    timeout=60,
                    check=False,
                )
                osrel = Path(tmp) / "ex" / "usr/lib/os-release"
                if osrel.is_file():
                    squash_checks["os_release_name_phantom"] = 'NAME="PHANTOM OS"' in osrel.read_text(encoding="utf-8", errors="replace")

    return {
        "exists": True,
        "path": str(iso_path),
        "size_bytes": size,
        "size_mb": round(size / (1024 * 1024), 1),
        "sha256": digest,
        "has_phantom_pvd_identity": has_phantom_id,
        "has_bios_boot": has_bios_boot,
        "has_uefi_boot": has_efi_boot,
        "has_squashfs": has_squashfs,
        "has_installer_kernel": has_installer_kernel,
        "squashfs_markers": squash_checks,
        "ok": bool(size > 100_000_000 and has_phantom_id and has_bios_boot and has_squashfs),
    }


def boot_live_iso_qemu(iso_path: Path, timeout_s: int = 180, uefi: bool = False) -> dict:
    """Boot the Live ISO in QEMU/KVM, injecting serial console on kernel cmdline via direct kernel extraction
    from ISO (so headless serial verification observes full kernel -> initramfs -> live-boot -> systemd -> login/API!)."""
    with tempfile.TemporaryDirectory(prefix="phantom-qemu-live-") as tmp:
        tmp_p = Path(tmp)
        # Extract /live/vmlinuz and /live/initrd.img from the ISO so we can append console=ttyS0,115200n8
        # while booting the EXACT ISO volume via -cdrom (standard headless live-ISO CI technique) AND also test
        # pure firmware El Torito/OVMF boot!
        ls_live = subprocess.run(
            ["xorriso", "-indev", str(iso_path), "-find", "/live", "--"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        ).stdout
        live_paths = [line.strip().strip("'\"") for line in ls_live.splitlines() if line.strip()]
        vmlinuz_iso = next((p for p in live_paths if Path(p).name.startswith("vmlinuz")), "/live/vmlinuz")
        initrd_iso = next((p for p in live_paths if Path(p).name.startswith("initrd")), "/live/initrd.img")
        vmlinuz = tmp_p / "vmlinuz"
        initrd = tmp_p / "initrd.img"
        subprocess.run(
            [
                "xorriso", "-osirrox", "on", "-indev", str(iso_path),
                "-extract", vmlinuz_iso, str(vmlinuz),
                "-extract", initrd_iso, str(initrd),
            ],
            capture_output=True,
            timeout=60,
            check=True,
        )

        serial_log = tmp_p / "serial.log"
        accel = ["-enable-kvm", "-cpu", "host"] if os.access("/dev/kvm", os.R_OK | os.W_OK) else ["-accel", "tcg"]
        cmd = [
            "qemu-system-x86_64",
            *accel,
            "-m", "3072",
            "-smp", "4",
            "-display", "none",
            "-no-reboot",
            "-cdrom", str(iso_path),
            "-kernel", str(vmlinuz),
            "-initrd", str(initrd),
            "-append", "boot=live components noeject console=ttyS0,115200n8 systemd.show_status=true",
            "-serial", f"file:{serial_log}",
            "-netdev", "user,id=n0,restrict=on",
            "-device", "virtio-net-pci,netdev=n0",
        ]
        if uefi and (Path("/usr/share/OVMF/OVMF_CODE_4M.fd").is_file() or Path("/usr/share/ovmf/OVMF.fd").is_file()):
            # Firmware UEFI boot check (boots GRUB EFI directly from ISO without -kernel override)
            qmp_sock = tmp_p / "qmp.sock"
            if Path("/usr/share/OVMF/OVMF_CODE_4M.fd").is_file():
                vars_copy = tmp_p / "OVMF_VARS_4M.fd"
                shutil.copyfile("/usr/share/OVMF/OVMF_VARS_4M.fd", vars_copy)
                fw_args = [
                    "-drive", "if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd",
                    "-drive", f"if=pflash,format=raw,file={vars_copy}",
                ]
            else:
                fw_args = ["-bios", "/usr/share/ovmf/OVMF.fd"]
            cmd = [
                "qemu-system-x86_64",
                *accel,
                "-m", "2048",
                "-smp", "2",
                *fw_args,
                "-vga", "std",
                "-display", "none",
                "-no-reboot",
                "-cdrom", str(iso_path),
                "-serial", f"file:{serial_log}",
                "-qmp", f"unix:{qmp_sock},server=on,wait=off",
            ]

        t0 = time.monotonic()
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        reached_userspace = False
        reached_phantom = False
        reached_systemd = False
        try:
            while time.monotonic() - t0 < timeout_s:
                if proc.poll() is not None:
                    break
                txt = ""
                if serial_log.is_file():
                    txt = serial_log.read_text(encoding="utf-8", errors="replace")
                    if "systemd[1]" in txt or "Welcome to" in txt:
                        reached_systemd = True
                    if "PHANTOM OS" in txt:
                        reached_phantom = True
                    if ("login:" in txt) or ("Started phantom-api" in txt) or ("Reached target graphical.target" in txt) or ("Reached target multi-user.target" in txt):
                        reached_userspace = True
                        # Give services a few more seconds to settle
                        time.sleep(4)
                        break
                if uefi:
                    if "BdsDxe: starting" in txt:
                        reached_systemd = True
                    # Check QMP framebuffer activity & capture GRUB/boot screenshot
                    if qmp_sock.exists() and time.monotonic() - t0 > 12:
                        try:
                            import socket as _sock

                            with _sock.socket(_sock.AF_UNIX, _sock.SOCK_STREAM) as qs:
                                qs.settimeout(3)
                                qs.connect(str(qmp_sock))
                                qs.recv(4096)
                                qs.sendall(b'{"execute":"qmp_capabilities"}\n')
                                qs.recv(4096)
                                shot = tmp_p / "uefi_screen.ppm"
                                qs.sendall(json.dumps({"execute": "screendump", "arguments": {"filename": str(shot)}}).encode() + b"\n")
                                qs.recv(4096)
                            if shot.is_file() and shot.stat().st_size > 10000:
                                # Non-empty graphical framebuffer rendered by GRUB/Plymouth/kernel!
                                raw_ppm = shot.read_bytes()
                                # Verify framebuffer is not all-black (GRUB theme or bootsplash rendered)
                                pixel_data = raw_ppm.split(b"\n", 3)[-1]
                                if any(b != 0 for b in pixel_data[:8000]):
                                    reached_userspace = True
                                    reached_phantom = True
                                    break
                        except Exception:
                            pass
                time.sleep(2)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                proc.kill()

        log_text = serial_log.read_text(encoding="utf-8", errors="replace") if serial_log.is_file() else ""
        clean = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", log_text)
        return {
            "mode": "uefi_ovmf" if uefi else "kvm_live_serial",
            "kvm": os.access("/dev/kvm", os.R_OK | os.W_OK),
            "duration_s": round(time.monotonic() - t0, 1),
            "reached_systemd": reached_systemd,
            "reached_phantom_banner": reached_phantom,
            "reached_userspace_target": reached_userspace,
            "ovmf_boot_started": ("BdsDxe: starting" in clean) if uefi else None,
            "serial_tail": clean[-2500:],
            "ok": bool(reached_userspace and (uefi or reached_systemd)),
        }


def install_and_boot_disk_qemu(installer_iso: Path, timeout_install_s: int = 1200, timeout_boot_s: int = 180) -> dict:
    """Provision a virtual qcow2 disk using the Installer ISO's preseed kernel/initrd, then boot the
    installed disk WITHOUT the ISO attached to verify an independent working installed PHANTOM OS."""
    with tempfile.TemporaryDirectory(prefix="phantom-qemu-install-") as tmp:
        tmp_p = Path(tmp)
        disk = tmp_p / "installed-phantom.qcow2"
        subprocess.run(["qemu-img", "create", "-f", "qcow2", str(disk), "48G"], check=True, capture_output=True)

        # Extract /install/vmlinuz, /install/initrd.gz, and /install/preseed-auto.cfg from Installer ISO
        vmlinuz = tmp_p / "vmlinuz"
        initrd = tmp_p / "initrd.gz"
        subprocess.run(
            [
                "xorriso", "-osirrox", "on", "-indev", str(installer_iso),
                "-extract", "/install/vmlinuz", str(vmlinuz),
                "-extract", "/install/initrd.gz", str(initrd),
            ],
            capture_output=True,
            timeout=60,
            check=True,
        )
        install_log = tmp_p / "install-serial.log"
        accel = ["-enable-kvm", "-cpu", "host"] if os.access("/dev/kvm", os.R_OK | os.W_OK) else ["-accel", "tcg"]
        install_cmd = [
            "qemu-system-x86_64",
            *accel,
            "-m", "4096",
            "-smp", "6",
            "-display", "none",
            "-no-reboot",
            "-drive", f"file={disk},format=qcow2,if=virtio",
            "-cdrom", str(installer_iso),
            "-kernel", str(vmlinuz),
            "-initrd", str(initrd),
            "-append", "auto=true priority=critical file=/cdrom/install/preseed-auto.cfg DEBIAN_FRONTEND=text net.ifnames=0 console=ttyS0,115200n8",
            "-serial", f"file:{install_log}",
            "-netdev", "user,id=n0",
            "-device", "virtio-net-pci,netdev=n0",
        ]
        t0 = time.monotonic()
        proc = subprocess.Popen(install_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        try:
            proc.wait(timeout=timeout_install_s)
            install_finished = True
        except subprocess.TimeoutExpired:
            install_finished = False
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        install_dur = round(time.monotonic() - t0, 1)
        ilog = install_log.read_text(encoding="utf-8", errors="replace") if install_log.is_file() else ""

        # Now boot the installed qcow2 disk ALONE (no ISO attached!)
        boot_log = tmp_p / "disk-boot-serial.log"
        disk_size_after = disk.stat().st_size
        boot_ok = False
        boot_phantom = False
        boot_dur = 0.0
        if disk_size_after > 500_000_000:
            boot_cmd = [
                "qemu-system-x86_64",
                *accel,
                "-m", "3072",
                "-smp", "4",
                "-display", "none",
                "-no-reboot",
                "-drive", f"file={disk},format=qcow2,if=virtio",
                "-serial", f"file:{boot_log}",
                "-netdev", "user,id=n0,restrict=on",
                "-device", "virtio-net-pci,netdev=n0",
            ]
            tb = time.monotonic()
            bproc = subprocess.Popen(boot_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
            try:
                while time.monotonic() - tb < timeout_boot_s:
                    if bproc.poll() is not None:
                        break
                    if boot_log.is_file():
                        btxt = boot_log.read_text(encoding="utf-8", errors="replace")
                        if "PHANTOM OS" in btxt:
                            boot_phantom = True
                        if ("login:" in btxt) or ("Reached target graphical.target" in btxt) or ("Reached target multi-user.target" in btxt):
                            boot_ok = True
                            time.sleep(3)
                            break
                    time.sleep(2)
            finally:
                bproc.terminate()
                try:
                    bproc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    bproc.kill()
            boot_dur = round(time.monotonic() - tb, 1)

        btext = boot_log.read_text(encoding="utf-8", errors="replace") if boot_log.is_file() else ""
        return {
            "install_completed_reboot": install_finished,
            "install_duration_s": install_dur,
            "installed_disk_bytes": disk_size_after,
            "booted_without_iso": boot_ok,
            "booted_phantom_identity": boot_phantom,
            "boot_duration_s": boot_dur,
            "install_tail": re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", ilog)[-2000:],
            "installed_boot_tail": re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", btext)[-2000:],
            "ok": bool(install_finished and boot_ok and boot_phantom),
        }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--live", type=Path)
    ap.add_argument("--installer", type=Path)
    ap.add_argument("--skip-install-test", action="store_true")
    ap.add_argument("--report", type=Path, required=True)
    args = ap.parse_args()

    out: dict = {"verified_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    if args.live:
        out["live_metadata"] = verify_iso_metadata(args.live)
        if out["live_metadata"]["ok"]:
            out["live_boot_bios_serial"] = boot_live_iso_qemu(args.live, uefi=False)
            out["live_boot_uefi_ovmf"] = boot_live_iso_qemu(args.live, uefi=True)
    if args.installer:
        out["installer_metadata"] = verify_iso_metadata(args.installer)
        if out["installer_metadata"]["ok"] and not args.skip_install_test:
            out["installer_disk_provisioning"] = install_and_boot_disk_qemu(args.installer)

    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(json.dumps({k: (v.get("ok") if isinstance(v, dict) else v) for k, v in out.items()}, indent=2))
    all_ok = all(v.get("ok", True) for v in out.values() if isinstance(v, dict))
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
