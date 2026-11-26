"""Backing image verification, import store, and deterministic tiny bootable x86 disk builder."""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
import subprocess
import urllib.request
from pathlib import Path

from ..core.errors import NotFound, ValidationFailed

_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
QCOW2_MAGIC = b"QFI\xfb"


def validate_identifier(value: str, kind: str = "identifier") -> str:
    if not isinstance(value, str) or not _NAME_RE.fullmatch(value):
        raise ValidationFailed(f"invalid {kind}: {value!r}")
    return value


def compute_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def detect_disk_format(path: Path) -> str:
    with path.open("rb") as f:
        head = f.read(4)
    return "qcow2" if head == QCOW2_MAGIC else "raw"


def _build_mbr_boot_sector() -> bytes:
    """Deterministic 512-byte x86 real-mode MBR boot sector.

    Initializes segments, emits 'PHANTOM_TINY_VM_READY\\r\\n' over COM1 (0x3F8),
    writes 'PHANTOM' to VGA text memory 0xB800:0000, and enters an interruptible
    HLT loop so KVM vCPU utilization stays near 0% while QMP remains responsive.
    """
    banner = b"PHANTOM_TINY_VM_READY\r\n"
    code = bytearray()
    # cli; xor ax, ax; mov ds, ax; mov es, ax; mov ss, ax; mov sp, 0x7c00; sti
    code.extend([0xFA, 0x31, 0xC0, 0x8E, 0xD8, 0x8E, 0xC0, 0x8E, 0xD0, 0xBC, 0x00, 0x7C, 0xFB])
    # Initialize COM1 0x3F8 (8N1) and transmit banner bytes via DX=0x03F8
    code.extend([0xBA, 0xF8, 0x03])  # mov dx, 0x03f8
    for ch in banner:
        code.extend([0xB0, ch, 0xEE])  # mov al, imm8; out dx, al
    # Write 'P' 'H' to 0xB800:0000
    code.extend([0xB8, 0x00, 0xB8, 0x8E, 0xC0])  # mov ax, 0xb800; mov es, ax
    for idx, ch in enumerate(b"PHANTOM"):
        off = idx * 2
        code.extend([0xC6, 0x06, off & 0xFF, (off >> 8) & 0xFF, ch])
        code.extend([0xC6, 0x06, (off + 1) & 0xFF, ((off + 1) >> 8) & 0xFF, 0x0A])
    # halt_loop: sti; hlt; jmp short halt_loop
    code.extend([0xFB, 0xF4, 0xEB, 0xFC])

    sector = bytearray(512)
    sector[: len(code)] = code
    sector[510] = 0x55
    sector[511] = 0xAA
    return bytes(sector)


def build_tiny_bootable_raw(dest_raw: Path, size_bytes: int = 1024 * 1024) -> tuple[Path, str]:
    """Create a deterministic 1 MiB bootable raw x86 disk image."""
    if size_bytes < 65536 or size_bytes % 512 != 0:
        raise ValidationFailed("size_bytes must be >= 65536 and a multiple of 512")
    dest_raw.parent.mkdir(parents=True, exist_ok=True)
    sector = _build_mbr_boot_sector()
    tmp = dest_raw.with_suffix(".raw.tmp")
    with tmp.open("wb") as f:
        f.write(sector)
        f.write(b"\x00" * (size_bytes - 512))
    tmp.replace(dest_raw)
    return dest_raw, compute_sha256(dest_raw)


def build_tiny_bootable_disk(dest_qcow2: Path, qemu_img: str | None = None) -> tuple[Path, str, str]:
    """Build a bootable backing disk image, converting to qcow2 when qemu-img is present.

    Returns (path, sha256, format).
    """
    dest_qcow2.parent.mkdir(parents=True, exist_ok=True)
    raw_tmp = dest_qcow2.with_suffix(".tiny.raw")
    build_tiny_bootable_raw(raw_tmp)
    qimg = qemu_img or shutil.which("qemu-img")
    if qimg:
        out_tmp = dest_qcow2.with_suffix(".qcow2.tmp")
        out_tmp.unlink(missing_ok=True)
        res = subprocess.run(
            [qimg, "convert", "-f", "raw", "-O", "qcow2", str(raw_tmp), str(out_tmp)],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        raw_tmp.unlink(missing_ok=True)
        if res.returncode != 0:
            out_tmp.unlink(missing_ok=True)
            raise ValidationFailed(f"qemu-img convert failed: {res.stderr.strip()}")
        out_tmp.replace(dest_qcow2)
        return dest_qcow2, compute_sha256(dest_qcow2), "qcow2"
    raw_tmp.replace(dest_qcow2)
    return dest_qcow2, compute_sha256(dest_qcow2), "raw"


def download_verified_image(url: str, expected_sha256: str, dest: Path, timeout_s: float = 15.0) -> Path:
    """Download a remote VM image over HTTPS/HTTP and verify its SHA-256 before committing."""
    if not _SHA256_RE.fullmatch(expected_sha256):
        raise ValidationFailed("expected_sha256 must be a 64-character hex SHA-256 digest")
    if not url.startswith(("https://", "http://")):
        raise ValidationFailed("only http/https image URLs are supported")
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(".download.tmp")
    h = hashlib.sha256()
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "PHANTOM-LabManager/0.1"})
        with urllib.request.urlopen(req, timeout=timeout_s) as resp, tmp.open("wb") as out:  # noqa: S310
            while chunk := resp.read(256 * 1024):
                h.update(chunk)
                out.write(chunk)
        actual = h.hexdigest()
        if actual.lower() != expected_sha256.lower():
            tmp.unlink(missing_ok=True)
            raise ValidationFailed(f"downloaded image SHA-256 mismatch: expected {expected_sha256.lower()}, got {actual}")
        tmp.replace(dest)
        return dest
    except Exception:
        tmp.unlink(missing_ok=True)
        raise


def verify_and_stage_image(
    name: str,
    source_path: Path | str,
    expected_sha256: str,
    images_dir: Path,
    qemu_img: str | None = None,
) -> dict[str, str | int]:
    """Verify source_path against expected_sha256 and stage a read-only backing image."""
    validate_identifier(name, "image name")
    if not isinstance(expected_sha256, str) or not _SHA256_RE.fullmatch(expected_sha256):
        raise ValidationFailed("expected_sha256 must be a 64-character hex digest")
    src = Path(source_path)
    if not src.is_file():
        raise NotFound(f"backing image file not found: {src}")

    actual_sha = compute_sha256(src)
    if actual_sha.lower() != expected_sha256.lower():
        raise ValidationFailed(
            f"image SHA-256 verification failed for {name!r}: expected {expected_sha256.lower()}, got {actual_sha}"
        )

    images_dir.mkdir(parents=True, exist_ok=True)
    dest = images_dir / f"{name}.qcow2"
    if dest.exists():
        try:
            os.chmod(dest, stat.S_IRUSR | stat.S_IWUSR)
        except OSError:
            pass
        dest.unlink(missing_ok=True)

    src_fmt = detect_disk_format(src)
    qimg = qemu_img or shutil.which("qemu-img")
    tmp = dest.with_suffix(".stage.tmp")
    tmp.unlink(missing_ok=True)

    if src_fmt == "raw" and qimg:
        res = subprocess.run(
            [qimg, "convert", "-f", "raw", "-O", "qcow2", str(src), str(tmp)],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        if res.returncode != 0:
            tmp.unlink(missing_ok=True)
            raise ValidationFailed(f"failed converting raw image to qcow2: {res.stderr.strip()}")
        staged_fmt = "qcow2"
    else:
        shutil.copy2(src, tmp)
        staged_fmt = src_fmt

    tmp.replace(dest)
    try:
        os.chmod(dest, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
    except OSError:
        pass

    staged_sha = compute_sha256(dest)
    return {
        "name": name,
        "path": str(dest),
        "source_sha256": actual_sha,
        "staged_sha256": staged_sha,
        "format": staged_fmt,
        "size_bytes": dest.stat().st_size,
    }
