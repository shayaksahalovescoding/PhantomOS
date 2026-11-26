"""Forensics Workbench backend: streamed hashing, pure-Python magic/header metadata, MACB/SleuthKit timeline, browse, and ZIP export."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import struct
from typing import Any, Iterable
import zipfile

from ..core.errors import PolicyDenied, ValidationFailed
from ..core.services import Services, new_id
from ..core.types import ToolProposal, Verdict
from .common import default_allowed_roots, resolve_confined_path, shannon_entropy

SUPPORTED_HASH_ALGOS = ("md5", "sha1", "sha256", "sha512")

_ELF_MACHINES = {
    0x03: "i386",
    0x28: "ARM",
    0x3E: "x86_64",
    0xB7: "AArch64",
    0xF3: "RISC-V",
}
_PE_MACHINES = {
    0x014C: "I386",
    0x8664: "AMD64",
    0xAA64: "ARM64",
    0x01C0: "ARM",
}


def _iso_from_epoch(ts: float | int) -> str:
    try:
        return datetime.fromtimestamp(float(ts), timezone.utc).isoformat()
    except (OSError, OverflowError, ValueError):
        return datetime.fromtimestamp(0, timezone.utc).isoformat()


def inspect_magic_and_headers(path: Path) -> dict[str, Any]:
    """Pure-Python magic-byte and container header inspector (ELF, PE, PDF, ZIP, PNG, JPEG, SQLite)."""
    size = path.stat().st_size
    with path.open("rb") as f:
        head = f.read(min(size, 1024 * 1024))

    entropy = shannon_entropy(head)
    info: dict[str, Any] = {"format": "unknown", "mime": "application/octet-stream", "entropy_1mb": entropy, "details": {}}

    if head.startswith(b"\x7fELF") and len(head) >= 52:
        ei_class = head[4]
        ei_data = head[5]
        endian = "<" if ei_data == 1 else ">"
        bits = 64 if ei_class == 2 else 32
        e_type, e_machine = struct.unpack_from(f"{endian}HH", head, 16)
        entry = struct.unpack_from(f"{endian}Q", head, 24)[0] if bits == 64 and len(head) >= 32 else struct.unpack_from(f"{endian}I", head, 24)[0]
        type_map = {1: "ET_REL", 2: "ET_EXEC", 3: "ET_DYN", 4: "ET_CORE"}
        info.update(
            {
                "format": "ELF",
                "mime": "application/x-executable",
                "details": {
                    "bits": bits,
                    "endianness": "little" if ei_data == 1 else "big",
                    "type": type_map.get(e_type, f"0x{e_type:x}"),
                    "machine": _ELF_MACHINES.get(e_machine, f"0x{e_machine:x}"),
                    "entry_point": hex(entry),
                },
            }
        )
    elif head.startswith(b"MZ") and len(head) >= 0x40:
        pe_off = struct.unpack_from("<I", head, 0x3C)[0]
        if 0 <= pe_off <= len(head) - 24 and head[pe_off : pe_off + 4] == b"PE\x00\x00":
            machine, num_sections, ts_sec, _, _, opt_size, characteristics = struct.unpack_from("<HHIIIHH", head, pe_off + 4)
            pe_kind = "PE32"
            subsystem = None
            if opt_size >= 2 and pe_off + 26 <= len(head):
                magic = struct.unpack_from("<H", head, pe_off + 24)[0]
                pe_kind = "PE32+" if magic == 0x20B else "PE32"
                if pe_off + 24 + 70 <= len(head):
                    subsystem = struct.unpack_from("<H", head, pe_off + 24 + 68)[0]
            info.update(
                {
                    "format": "PE",
                    "mime": "application/vnd.microsoft.portable-executable",
                    "details": {
                        "pe_type": pe_kind,
                        "machine": _PE_MACHINES.get(machine, f"0x{machine:x}"),
                        "section_count": num_sections,
                        "compile_time": _iso_from_epoch(ts_sec),
                        "is_dll": bool(characteristics & 0x2000),
                        "subsystem": subsystem,
                    },
                }
            )
        else:
            info.update({"format": "DOS_MZ", "mime": "application/x-dosexec", "details": {}})
    elif head.startswith(b"%PDF-"):
        ver_line = head[:16].splitlines()[0].decode("latin-1", errors="replace")
        ver = ver_line[5:8] if len(ver_line) >= 8 else "unknown"
        pages = len(re.findall(rb"/Type\s*/Page\b", head))
        has_js = bool(re.search(rb"/(?:JS|JavaScript)\b", head))
        has_openaction = bool(re.search(rb"/OpenAction\b", head))
        has_embedded = bool(re.search(rb"/EmbeddedFile\b", head))
        info.update(
            {
                "format": "PDF",
                "mime": "application/pdf",
                "details": {
                    "version": ver,
                    "sampled_pages": pages,
                    "has_javascript": has_js,
                    "has_open_action": has_openaction,
                    "has_embedded_files": has_embedded,
                },
            }
        )
    elif head.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        details: dict[str, Any] = {}
        try:
            with zipfile.ZipFile(path, "r") as zf:
                infos = zf.infolist()
                details = {
                    "member_count": len(infos),
                    "total_uncompressed_bytes": sum(i.file_size for i in infos),
                    "total_compressed_bytes": sum(i.compress_size for i in infos),
                    "encrypted_members": sum(1 for i in infos if i.flag_bits & 0x1),
                    "sample_members": [i.filename for i in infos[:50]],
                }
        except zipfile.BadZipFile as e:
            details = {"corrupt_zip": str(e)}
        info.update({"format": "ZIP", "mime": "application/zip", "details": details})
    elif head.startswith(b"\x89PNG\r\n\x1a\n") and len(head) >= 29 and head[12:16] == b"IHDR":
        width, height, bit_depth, color_type, _, _, interlace = struct.unpack_from(">IIBBBBB", head, 16)
        text_keys: list[str] = []
        off = 8
        while off + 8 <= len(head):
            clen = struct.unpack_from(">I", head, off)[0]
            ctype = head[off + 4 : off + 8]
            if ctype in (b"tEXt", b"iTXt") and off + 8 + clen <= len(head):
                chunk_data = head[off + 8 : off + 8 + clen]
                key = chunk_data.split(b"\x00", 1)[0].decode("latin-1", errors="replace")
                text_keys.append(key[:64])
            if ctype == b"IEND" or clen > len(head):
                break
            off += 12 + clen
        info.update(
            {
                "format": "PNG",
                "mime": "image/png",
                "details": {
                    "width": width,
                    "height": height,
                    "bit_depth": bit_depth,
                    "color_type": color_type,
                    "interlace": interlace,
                    "text_metadata_keys": text_keys,
                },
            }
        )
    elif head.startswith(b"\xff\xd8\xff"):
        width = None
        height = None
        components = None
        has_exif = b"Exif\x00\x00" in head[:65536]
        has_jfif = b"JFIF\x00" in head[:65536]
        idx = 2
        while idx + 4 <= len(head):
            if head[idx] != 0xFF:
                idx += 1
                continue
            marker = head[idx + 1]
            if marker in (0xD8, 0xD9) or 0xD0 <= marker <= 0xD7:
                idx += 2
                continue
            if idx + 4 > len(head):
                break
            seg_len = struct.unpack_from(">H", head, idx + 2)[0]
            if seg_len < 2:
                break
            if marker in (0xC0, 0xC1, 0xC2) and idx + 9 < len(head):
                height, width, components = struct.unpack_from(">HHB", head, idx + 5)
                break
            idx += 2 + seg_len
        info.update(
            {
                "format": "JPEG",
                "mime": "image/jpeg",
                "details": {
                    "width": width,
                    "height": height,
                    "components": components,
                    "has_exif": has_exif,
                    "has_jfif": has_jfif,
                },
            }
        )
    elif head.startswith(b"SQLite format 3\x00") and len(head) >= 100:
        raw_ps = struct.unpack_from(">H", head, 16)[0]
        page_size = 65536 if raw_ps == 1 else raw_ps
        page_count = struct.unpack_from(">I", head, 28)[0]
        schema_cookie = struct.unpack_from(">I", head, 40)[0]
        encoding_code = struct.unpack_from(">I", head, 56)[0]
        user_version = struct.unpack_from(">I", head, 60)[0]
        enc_map = {1: "UTF-8", 2: "UTF-16le", 3: "UTF-16be"}
        info.update(
            {
                "format": "SQLite3",
                "mime": "application/vnd.sqlite3",
                "details": {
                    "page_size": page_size,
                    "page_count": page_count,
                    "schema_cookie": schema_cookie,
                    "text_encoding": enc_map.get(encoding_code, str(encoding_code)),
                    "user_version": user_version,
                },
            }
        )
    else:
        # Check if clean UTF-8 text
        try:
            head[:4096].decode("utf-8")
            info["format"] = "TEXT"
            info["mime"] = "text/plain"
        except UnicodeDecodeError:
            pass

    return info


def parse_sleuthkit_bodyfile(text: str) -> list[dict[str, Any]]:
    """Parse SleuthKit `fls -m` 11-column pipe-delimited bodyfile lines into sorted MACB events.

    Format: MD5|name|inode|mode_as_string|UID|GID|size|atime|mtime|ctime|crtime
    """
    events: list[dict[str, Any]] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split("|")
        if len(parts) < 11:
            continue
        md5_val, name, inode, mode_str, uid, gid, size_s, atime_s, mtime_s, ctime_s, crtime_s = (
            parts[0],
            "|".join(parts[1:-9]),
            parts[-9],
            parts[-8],
            parts[-7],
            parts[-6],
            parts[-5],
            parts[-4],
            parts[-3],
            parts[-2],
            parts[-1],
        )
        try:
            size = int(size_s)
        except ValueError:
            size = 0
        buckets: dict[int, list[str]] = {}
        for label, raw_ts in (("A", atime_s), ("M", mtime_s), ("C", ctime_s), ("B", crtime_s)):
            try:
                ts_int = int(float(raw_ts))
            except ValueError:
                continue
            if ts_int > 0:
                buckets.setdefault(ts_int, []).append(label)
        for ts_int, labels in buckets.items():
            macb = "".join(ch if ch in labels else "." for ch in ("M", "A", "C", "B"))
            events.append(
                {
                    "ts": _iso_from_epoch(ts_int),
                    "epoch": ts_int,
                    "macb": macb,
                    "path": name,
                    "inode": inode,
                    "mode": mode_str,
                    "uid": uid,
                    "gid": gid,
                    "size": size,
                    "md5": md5_val if md5_val != "0" else None,
                    "source": "sleuthkit_bodyfile",
                }
            )
    events.sort(key=lambda e: (e["epoch"], e["path"], e["macb"]))
    return events


def _looks_like_bodyfile(path: Path) -> bool:
    try:
        with path.open("r", encoding="utf-8", errors="strict") as f:
            for _ in range(5):
                ln = f.readline()
                if not ln:
                    break
                ln = ln.strip()
                if not ln or ln.startswith("#"):
                    continue
                parts = ln.split("|")
                return len(parts) >= 11 and parts[-1].isdigit() and parts[-2].isdigit()
    except Exception:
        return False
    return False


def _stat_macb_events(target: Path, display_path: str) -> list[dict[str, Any]]:
    st = target.stat(follow_symlinks=False)
    buckets: dict[int, list[str]] = {}
    pairs: list[tuple[str, float | None]] = [
        ("M", st.st_mtime),
        ("A", st.st_atime),
        ("C", st.st_ctime),
        ("B", getattr(st, "st_birthtime", None)),
    ]
    for label, val in pairs:
        if val is not None and val > 0:
            buckets.setdefault(int(val), []).append(label)
    out: list[dict[str, Any]] = []
    for ts_int, labels in buckets.items():
        macb = "".join(ch if ch in labels else "." for ch in ("M", "A", "C", "B"))
        out.append(
            {
                "ts": _iso_from_epoch(ts_int),
                "epoch": ts_int,
                "macb": macb,
                "path": display_path,
                "inode": str(st.st_ino),
                "size": st.st_size,
                "source": "filesystem_stat",
            }
        )
    return out


class ForensicsService:
    """Confined forensic hashing, metadata inspection, MACB/SleuthKit timeline, browse, and export."""

    def __init__(self, svc: Services, *, extra_roots: Iterable[Path] | None = None):
        self.svc = svc
        self.extra_roots = list(extra_roots or [])

    def hash_artifact(
        self,
        *,
        path: str | Path | None = None,
        evidence_id: str | None = None,
        algos: list[str] | None = None,
    ) -> dict[str, Any]:
        requested = [a.lower() for a in (algos or ["md5", "sha1", "sha256", "sha512"])]
        if not requested:
            raise ValidationFailed("algos list must not be empty")
        invalid = [a for a in requested if a not in SUPPORTED_HASH_ALGOS]
        if invalid:
            raise ValidationFailed(f"unsupported hash algorithm(s): {invalid}; supported: {SUPPORTED_HASH_ALGOS}")

        target = resolve_confined_path(
            self.svc,
            path=path,
            evidence_id=evidence_id,
            extra_roots=self.extra_roots,
            must_exist=True,
            allow_dir=False,
        )
        hashers = {a: hashlib.new(a) for a in dict.fromkeys(requested)}
        total = 0
        with target.open("rb") as f:
            while chunk := f.read(256 * 1024):
                total += len(chunk)
                for h in hashers.values():
                    h.update(chunk)

        return {
            "path": str(target),
            "evidence_id": evidence_id,
            "size": total,
            "hashes": {name: h.hexdigest() for name, h in hashers.items()},
        }

    def metadata(
        self,
        *,
        path: str | Path | None = None,
        evidence_id: str | None = None,
    ) -> dict[str, Any]:
        target = resolve_confined_path(
            self.svc,
            path=path,
            evidence_id=evidence_id,
            extra_roots=self.extra_roots,
            must_exist=True,
            allow_dir=False,
        )
        st = target.stat()
        header_info = inspect_magic_and_headers(target)
        return {
            "path": str(target),
            "name": target.name,
            "evidence_id": evidence_id,
            "size": st.st_size,
            "mode": oct(st.st_mode & 0o777),
            "timestamps": {
                "mtime": _iso_from_epoch(st.st_mtime),
                "atime": _iso_from_epoch(st.st_atime),
                "ctime": _iso_from_epoch(st.st_ctime),
            },
            **header_info,
        }

    async def timeline(
        self,
        *,
        path: str | Path | None = None,
        evidence_id: str | None = None,
    ) -> dict[str, Any]:
        target = resolve_confined_path(
            self.svc,
            path=path,
            evidence_id=evidence_id,
            extra_roots=self.extra_roots,
            must_exist=True,
            allow_dir=True,
        )
        roots = default_allowed_roots(self.svc, self.extra_roots)

        # Case 1: Directory MACB walk
        if target.is_dir():
            events: list[dict[str, Any]] = []
            for dirpath, dirnames, filenames in os.walk(target, followlinks=False):
                dp = Path(dirpath)
                # Filter symlinked directories
                safe_dirs: list[str] = []
                for d in dirnames:
                    cand = dp / d
                    if not cand.is_symlink():
                        resolved = cand.resolve()
                        if any(resolved == r or resolved.is_relative_to(r) for r in roots):
                            safe_dirs.append(d)
                dirnames[:] = safe_dirs
                for fname in filenames:
                    fp = dp / fname
                    if fp.is_symlink():
                        continue
                    rel = str(fp.relative_to(target)).replace("\\", "/")
                    events.extend(_stat_macb_events(fp, rel))
            events.sort(key=lambda e: (e["epoch"], e["path"], e["macb"]))
            return {"path": str(target), "kind": "directory_macb", "count": len(events), "events": events}

        # Case 2: SleuthKit `fls -m` bodyfile text
        if _looks_like_bodyfile(target):
            parsed = parse_sleuthkit_bodyfile(target.read_text(encoding="utf-8", errors="replace"))
            return {"path": str(target), "kind": "bodyfile", "count": len(parsed), "events": parsed}

        # Case 3: Disk/filesystem image via SleuthKit `fls` through ToolInvoker if available
        invoker = self.svc.extra.get("invoker")
        if invoker is not None and hasattr(invoker, "invoke"):
            proposal = ToolProposal(
                task_id=new_id("for"),
                agent="forensics",
                tool="fls",
                args={"recursive": True, "mactime_prefix": "/", "image": str(target)},
                target=str(target),
                rationale="extract filesystem MACB bodyfile timeline via SleuthKit fls",
            )
            try:
                decision, result = await invoker.invoke(proposal)
                if decision.verdict == Verdict.ALLOW and result is not None and result.stdout.strip():
                    parsed = parse_sleuthkit_bodyfile(result.stdout)
                    if parsed:
                        return {
                            "path": str(target),
                            "kind": "sleuthkit_fls",
                            "count": len(parsed),
                            "events": parsed,
                        }
            except Exception:
                pass

        # Fallback: single file stat MACB timeline
        single = _stat_macb_events(target, target.name)
        single.sort(key=lambda e: (e["epoch"], e["macb"]))
        return {"path": str(target), "kind": "file_macb", "count": len(single), "events": single}

    def browse(self, rel_path: str = "") -> dict[str, Any]:
        root = self.svc.config.evidence_dir.resolve()
        root.mkdir(parents=True, exist_ok=True)
        clean = (rel_path or "").strip()
        if "\x00" in clean or ".." in Path(clean).parts:
            raise PolicyDenied(f"path traversal forbidden in browse: {rel_path!r}")

        target = (root / clean).resolve() if clean else root
        if not (target == root or target.is_relative_to(root)):
            raise PolicyDenied(f"browse path escapes evidence root: {rel_path!r}")
        if (root / clean).is_symlink():
            raise PolicyDenied("symlink traversal forbidden in evidence browser")
        if not target.exists():
            return {"root": str(root), "path": clean, "entries": []}
        if target.is_file():
            st = target.stat()
            return {
                "root": str(root),
                "path": clean,
                "entries": [
                    {
                        "name": target.name,
                        "rel_path": str(target.relative_to(root)).replace("\\", "/"),
                        "is_dir": False,
                        "size": st.st_size,
                        "mtime": _iso_from_epoch(st.st_mtime),
                    }
                ],
            }

        entries: list[dict[str, Any]] = []
        for child in sorted(target.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower())):
            if child.is_symlink():
                continue
            st = child.stat()
            entries.append(
                {
                    "name": child.name,
                    "rel_path": str(child.relative_to(root)).replace("\\", "/"),
                    "is_dir": child.is_dir(),
                    "size": 0 if child.is_dir() else st.st_size,
                    "mtime": _iso_from_epoch(st.st_mtime),
                }
            )
        return {"root": str(root), "path": clean, "entries": entries}

    def export_bundle(
        self,
        *,
        evidence_ids: list[str] | None = None,
        paths: list[str] | None = None,
        output_name: str | None = None,
    ) -> dict[str, Any]:
        targets: list[tuple[str, Path]] = []
        for eid in evidence_ids or []:
            p = resolve_confined_path(self.svc, evidence_id=eid, extra_roots=self.extra_roots)
            targets.append((f"evidence_{eid}_{p.name}", p))
        for raw_p in paths or []:
            p = resolve_confined_path(self.svc, path=raw_p, extra_roots=self.extra_roots)
            targets.append((p.name, p))

        if not targets:
            # Export all top-level evidence files if none specified
            ev_root = self.svc.config.evidence_dir.resolve()
            if ev_root.is_dir():
                for child in sorted(ev_root.iterdir()):
                    if child.is_file() and not child.is_symlink():
                        targets.append((child.name, child))

        export_dir = self.svc.config.workdir.resolve() / "exports"
        export_dir.mkdir(parents=True, exist_ok=True)
        safe_name = re.sub(r"[^a-zA-Z0-9._-]", "_", output_name or f"forensics_{new_id('exp')}.zip")
        if not safe_name.endswith(".zip"):
            safe_name += ".zip"
        out_zip = export_dir / safe_name

        manifest_items: list[dict[str, Any]] = []
        exported_at = datetime.now(timezone.utc).isoformat()
        used_arcnames: set[str] = set()

        with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for arc_base, fp in targets:
                arcname = f"artifacts/{arc_base}"
                idx = 1
                while arcname in used_arcnames:
                    arcname = f"artifacts/{idx}_{arc_base}"
                    idx += 1
                used_arcnames.add(arcname)

                sha256_h = hashlib.sha256()
                sha512_h = hashlib.sha512()
                size = 0
                with fp.open("rb") as src_f:
                    while chunk := src_f.read(256 * 1024):
                        size += len(chunk)
                        sha256_h.update(chunk)
                        sha512_h.update(chunk)
                zf.write(fp, arcname=arcname)
                manifest_items.append(
                    {
                        "archive_member": arcname,
                        "original_name": fp.name,
                        "size": size,
                        "sha256": sha256_h.hexdigest(),
                        "sha512": sha512_h.hexdigest(),
                    }
                )
            manifest = {
                "bundle_type": "phantom_forensics_export",
                "exported_at": exported_at,
                "artifact_count": len(manifest_items),
                "artifacts": manifest_items,
            }
            zf.writestr("manifest.json", json.dumps(manifest, indent=2, sort_keys=True))

        bundle_sha = hashlib.sha256(out_zip.read_bytes()).hexdigest()
        self.svc.audit.append(
            "operator",
            "workbench.forensics.export",
            str(out_zip),
            {"count": len(manifest_items), "sha256": bundle_sha},
        )
        return {
            "archive_path": str(out_zip),
            "sha256": bundle_sha,
            "count": len(manifest_items),
            "manifest": manifest,
        }
