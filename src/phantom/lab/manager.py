"""PHANTOM Lab Manager: templates, verified backing images, VM lifecycle, snapshots, and isolation."""
from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field

from ..core.audit import AuditLog
from ..core.db import Database
from ..core.errors import NotFound, ValidationFailed
from ..core.events import EventBus
from ..core.services import Services
from .backends import HypervisorBackend, deterministic_mac, select_backend
from .images import build_tiny_bootable_disk, validate_identifier, verify_and_stage_image
from .isolation import IsolationManager, IsolationReport, bridge_name_for, nft_table_for, parse_lab_cidr

_SCHEMA = [
    """
    CREATE TABLE lab_images(
        name TEXT PRIMARY KEY,
        path TEXT NOT NULL,
        source_sha256 TEXT NOT NULL,
        staged_sha256 TEXT NOT NULL,
        format TEXT NOT NULL,
        size_bytes INTEGER NOT NULL DEFAULT 0,
        imported_at TEXT NOT NULL
    );
    CREATE TABLE lab_vms(
        name TEXT PRIMARY KEY,
        template TEXT NOT NULL,
        backend TEXT NOT NULL,
        state TEXT NOT NULL,
        network_mode TEXT NOT NULL,
        cidr TEXT NOT NULL,
        ip TEXT NOT NULL DEFAULT '',
        mac TEXT NOT NULL DEFAULT '',
        ram_mb INTEGER NOT NULL,
        vcpus INTEGER NOT NULL,
        disk_gb INTEGER NOT NULL,
        backing_path TEXT NOT NULL,
        overlay_path TEXT NOT NULL,
        pid INTEGER,
        qmp_socket TEXT NOT NULL DEFAULT '',
        pid_file TEXT NOT NULL DEFAULT '',
        tap_dev TEXT NOT NULL DEFAULT '',
        snapshots_json TEXT NOT NULL DEFAULT '[]',
        cmdline_json TEXT NOT NULL DEFAULT '[]',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    );
    """
]


class VmTemplate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    description: str
    ram_mb: int = 512
    vcpus: int = 1
    disk_gb: int = 4
    network_mode: str = "user"  # user | bridge
    default_cidr: str = "10.240.10.0/24"
    exposed_ports: list[int] = Field(default_factory=list)
    requires_import: bool = True
    allow_tiny_fallback: bool = False
    tags: list[str] = Field(default_factory=list)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class LabManager:
    """Lifecycle and isolation orchestrator for disposable assessment VMs."""

    def __init__(
        self,
        db: Database,
        audit: AuditLog,
        events: EventBus,
        data_dir: Path,
        *,
        backend: HypervisorBackend | None = None,
        isolation: IsolationManager | None = None,
        templates_dir: Path | None = None,
        api_port: int = 8765,
    ):
        self.db = db
        self.audit = audit
        self.events = events
        self.lab_dir = data_dir / "lab"
        self.images_dir = self.lab_dir / "images"
        self.overlays_dir = self.lab_dir / "overlays"
        self.images_dir.mkdir(parents=True, exist_ok=True)
        self.overlays_dir.mkdir(parents=True, exist_ok=True)
        self.backend: HypervisorBackend = backend or select_backend()
        self.isolation = isolation or IsolationManager(api_port=api_port)
        self.templates_dir = templates_dir or (Path(__file__).resolve().parent / "templates")
        self._lock = threading.RLock()
        self.db.migrate("lab", _SCHEMA)

    # ------------------------------------------------------------------ templates & images
    def list_templates(self) -> list[dict[str, Any]]:
        imported = {r["name"] for r in self.db.query("SELECT name FROM lab_images")}
        out: list[dict[str, Any]] = []
        for p in sorted(self.templates_dir.glob("*.yaml")):
            raw = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
            tpl = VmTemplate(**raw)
            d = tpl.model_dump()
            d["image_imported"] = tpl.name in imported
            d["ready"] = (tpl.name in imported) or tpl.allow_tiny_fallback
            out.append(d)
        return out

    def get_template(self, name: str) -> VmTemplate:
        validate_identifier(name, "template name")
        p = self.templates_dir / f"{name}.yaml"
        if not p.is_file():
            raise NotFound(f"lab template not found: {name}")
        return VmTemplate(**(yaml.safe_load(p.read_text(encoding="utf-8")) or {}))

    def import_image(self, name: str, path: str | Path, expected_sha256: str) -> dict[str, Any]:
        info = verify_and_stage_image(name, path, expected_sha256, self.images_dir)
        now = _now_iso()
        with self._lock, self.db.tx() as c:
            c.execute(
                """
                INSERT INTO lab_images(name, path, source_sha256, staged_sha256, format, size_bytes, imported_at)
                VALUES(?,?,?,?,?,?,?)
                ON CONFLICT(name) DO UPDATE SET
                    path=excluded.path,
                    source_sha256=excluded.source_sha256,
                    staged_sha256=excluded.staged_sha256,
                    format=excluded.format,
                    size_bytes=excluded.size_bytes,
                    imported_at=excluded.imported_at
                """,
                (
                    info["name"],
                    info["path"],
                    info["source_sha256"],
                    info["staged_sha256"],
                    info["format"],
                    info["size_bytes"],
                    now,
                ),
            )
        self.audit.append("operator", "lab.image.import", name, {"sha256": info["source_sha256"], "path": info["path"]})
        self.events.publish("lab.image.imported", name=name, sha256=info["source_sha256"])
        return {**info, "imported_at": now}

    def list_images(self) -> list[dict[str, Any]]:
        return [dict(r) for r in self.db.query("SELECT * FROM lab_images ORDER BY name")]

    def ensure_tiny_backing_image(self, name: str = "tiny-boot") -> Path:
        row = self.db.one("SELECT path FROM lab_images WHERE name=?", (name,))
        if row and Path(row["path"]).is_file():
            return Path(row["path"])
        dest = self.images_dir / f"{name}.qcow2"
        path, sha, fmt = build_tiny_bootable_disk(dest)
        now = _now_iso()
        with self._lock, self.db.tx() as c:
            c.execute(
                """
                INSERT INTO lab_images(name, path, source_sha256, staged_sha256, format, size_bytes, imported_at)
                VALUES(?,?,?,?,?,?,?)
                ON CONFLICT(name) DO UPDATE SET
                    path=excluded.path, staged_sha256=excluded.staged_sha256, format=excluded.format,
                    size_bytes=excluded.size_bytes, imported_at=excluded.imported_at
                """,
                (name, str(path), sha, sha, fmt, path.stat().st_size, now),
            )
        return path

    def _resolve_backing_image(self, tpl: VmTemplate) -> Path:
        row = self.db.one("SELECT path FROM lab_images WHERE name=?", (tpl.name,))
        if row and Path(row["path"]).is_file():
            return Path(row["path"])
        if tpl.requires_import or not tpl.allow_tiny_fallback:
            raise ValidationFailed(
                f"template {tpl.name!r} requires a user-imported verified image via import_image(name, path, expected_sha256)"
            )
        return self.ensure_tiny_backing_image(f"{tpl.name}-tiny")

    # ------------------------------------------------------------------ VM lifecycle
    def _get_vm_row(self, name: str) -> dict[str, Any]:
        validate_identifier(name, "VM name")
        row = self.db.one("SELECT * FROM lab_vms WHERE name=?", (name,))
        if not row:
            raise NotFound(f"lab VM not found: {name}")
        return dict(row)

    def _format_vm(self, row: dict[str, Any]) -> dict[str, Any]:
        st = self.backend.status(row)
        live_state = st["state"]
        if live_state != row["state"] and row["state"] == "running" and not st["running"]:
            with self.db.tx() as c:
                c.execute("UPDATE lab_vms SET state='stopped', pid=NULL, updated_at=? WHERE name=?", (_now_iso(), row["name"]))
            row = {**row, "state": "stopped", "pid": None}
        snaps = json.loads(row.get("snapshots_json") or "[]")
        backend_snaps = self.backend.snapshot_list(row)
        merged_snaps = list(dict.fromkeys([*snaps, *backend_snaps]))
        return {
            "name": row["name"],
            "template": row["template"],
            "backend": row["backend"],
            "state": row["state"],
            "network_mode": row["network_mode"],
            "cidr": row["cidr"],
            "ip": row["ip"] or None,
            "mac": row["mac"],
            "snapshots": merged_snaps,
            "resources": {
                "ram_mb": row["ram_mb"],
                "vcpus": row["vcpus"],
                "disk_gb": row["disk_gb"],
            },
            "pid": row["pid"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def create_vm(
        self,
        template: str,
        name: str,
        *,
        network_mode: str | None = None,
        cidr: str | None = None,
    ) -> dict[str, Any]:
        validate_identifier(name, "VM name")
        if not self.backend.available():
            raise ValidationFailed("cannot create VM: lab hypervisor backend is unavailable on this host")
        tpl = self.get_template(template)
        net_mode = network_mode or tpl.network_mode
        if net_mode not in ("user", "bridge"):
            raise ValidationFailed("network_mode must be 'user' or 'bridge'")
        vm_cidr = cidr or tpl.default_cidr
        parse_lab_cidr(vm_cidr)

        with self._lock:
            if self.db.one("SELECT 1 FROM lab_vms WHERE name=?", (name,)):
                raise ValidationFailed(f"lab VM already exists: {name}")
            backing = self._resolve_backing_image(tpl)
            overlay = self.overlays_dir / f"{name}.qcow2"
            self.backend.create_overlay(backing, overlay, tpl.disk_gb)
            mac = deterministic_mac(name)
            now = _now_iso()
            with self.db.tx() as c:
                c.execute(
                    """
                    INSERT INTO lab_vms(
                        name, template, backend, state, network_mode, cidr, ip, mac,
                        ram_mb, vcpus, disk_gb, backing_path, overlay_path, pid,
                        qmp_socket, pid_file, tap_dev, snapshots_json, cmdline_json, created_at, updated_at
                    ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                    """,
                    (
                        name,
                        tpl.name,
                        self.backend.name,
                        "stopped",
                        net_mode,
                        vm_cidr,
                        "",
                        mac,
                        tpl.ram_mb,
                        tpl.vcpus,
                        tpl.disk_gb,
                        str(backing),
                        str(overlay),
                        None,
                        "",
                        "",
                        "",
                        "[]",
                        "[]",
                        now,
                        now,
                    ),
                )
        self.audit.append("operator", "lab.vm.create", name, {"template": tpl.name, "network_mode": net_mode, "cidr": vm_cidr})
        self.events.publish("lab.vm.created", name=name, template=tpl.name)
        return self._format_vm(self._get_vm_row(name))

    def start_vm(self, name: str) -> dict[str, Any]:
        with self._lock:
            row = self._get_vm_row(name)
            st = self.backend.status(row)
            if st["running"]:
                return self._format_vm(row)
            run_info = self.backend.start(row, self.isolation)
            now = _now_iso()
            with self.db.tx() as c:
                c.execute(
                    """
                    UPDATE lab_vms
                    SET state='running', pid=?, qmp_socket=?, pid_file=?, tap_dev=?, ip=?, mac=?, cmdline_json=?, updated_at=?
                    WHERE name=?
                    """,
                    (
                        run_info.get("pid"),
                        run_info.get("qmp_socket", ""),
                        run_info.get("pid_file", ""),
                        run_info.get("tap_dev", ""),
                        run_info.get("ip", ""),
                        run_info.get("mac", row["mac"]),
                        json.dumps(run_info.get("cmdline", [])),
                        now,
                        name,
                    ),
                )
        self.audit.append("operator", "lab.vm.start", name, {"ip": run_info.get("ip"), "accel": run_info.get("accel")})
        self.events.publish("lab.vm.started", name=name, ip=run_info.get("ip"))
        return self._format_vm(self._get_vm_row(name))

    def stop_vm(self, name: str) -> dict[str, Any]:
        with self._lock:
            row = self._get_vm_row(name)
            self.backend.stop(row, self.isolation)
            with self.db.tx() as c:
                c.execute(
                    "UPDATE lab_vms SET state='stopped', pid=NULL, qmp_socket='', pid_file='', tap_dev='', updated_at=? WHERE name=?",
                    (_now_iso(), name),
                )
        self.audit.append("operator", "lab.vm.stop", name, {})
        self.events.publish("lab.vm.stopped", name=name)
        return self._format_vm(self._get_vm_row(name))

    def destroy_vm(self, name: str) -> dict[str, Any]:
        with self._lock:
            row = self._get_vm_row(name)
            self.backend.destroy(row, self.isolation)
            with self.db.tx() as c:
                c.execute("DELETE FROM lab_vms WHERE name=?", (name,))
        self.audit.append("operator", "lab.vm.destroy", name, {"overlay_removed": row["overlay_path"]})
        self.events.publish("lab.vm.destroyed", name=name)
        return {"name": name, "destroyed": True}

    def snapshot_vm(self, name: str, snapshot: str) -> dict[str, Any]:
        validate_identifier(snapshot, "snapshot name")
        with self._lock:
            row = self._get_vm_row(name)
            self.backend.snapshot_create(row, snapshot)
            snaps = json.loads(row.get("snapshots_json") or "[]")
            if snapshot not in snaps:
                snaps.append(snapshot)
            with self.db.tx() as c:
                c.execute(
                    "UPDATE lab_vms SET snapshots_json=?, updated_at=? WHERE name=?",
                    (json.dumps(snaps), _now_iso(), name),
                )
        self.audit.append("operator", "lab.vm.snapshot", name, {"snapshot": snapshot})
        self.events.publish("lab.vm.snapshot", name=name, snapshot=snapshot)
        return self._format_vm(self._get_vm_row(name))

    def restore_vm(self, name: str, snapshot: str) -> dict[str, Any]:
        validate_identifier(snapshot, "snapshot name")
        with self._lock:
            row = self._get_vm_row(name)
            known = set(json.loads(row.get("snapshots_json") or "[]")) | set(self.backend.snapshot_list(row))
            if snapshot not in known:
                raise NotFound(f"snapshot {snapshot!r} not found on VM {name!r}")
            self.backend.snapshot_restore(row, snapshot)
            with self.db.tx() as c:
                c.execute("UPDATE lab_vms SET updated_at=? WHERE name=?", (_now_iso(), name))
        self.audit.append("operator", "lab.vm.restore", name, {"snapshot": snapshot})
        self.events.publish("lab.vm.restored", name=name, snapshot=snapshot)
        return self._format_vm(self._get_vm_row(name))

    def vm_health(self, name: str) -> dict[str, Any]:
        row = self._get_vm_row(name)
        st = self.backend.status(row)
        overlay_exists = Path(row["overlay_path"]).is_file()
        ok = overlay_exists and (st["state"] != "degraded")
        return {
            "name": name,
            "ok": ok,
            "state": st["state"],
            "running": st["running"],
            "qmp_status": st["qmp_status"],
            "pid": st["pid"],
            "overlay_exists": overlay_exists,
            "ip": row["ip"] or None,
            "network_mode": row["network_mode"],
        }

    def list_vms(self) -> list[dict[str, Any]]:
        rows = [dict(r) for r in self.db.query("SELECT * FROM lab_vms ORDER BY name")]
        return [self._format_vm(r) for r in rows]

    def list_networks(self) -> list[dict[str, Any]]:
        rows = [dict(r) for r in self.db.query("SELECT * FROM lab_vms ORDER BY name")]
        nets: dict[str, dict[str, Any]] = {}
        for r in rows:
            key = f"{r['network_mode']}:{r['cidr']}:{r['name'] if r['network_mode'] == 'bridge' else 'slirp'}"
            if key not in nets:
                nets[key] = {
                    "mode": r["network_mode"],
                    "cidr": r["cidr"],
                    "bridge": bridge_name_for(r["name"]) if r["network_mode"] == "bridge" else None,
                    "nft_table": nft_table_for(r["name"]) if r["network_mode"] == "bridge" else None,
                    "isolated": True,
                    "vms": [],
                }
            nets[key]["vms"].append(r["name"])
        return list(nets.values())

    def status_overview(self) -> dict[str, Any]:
        return {
            "backend": self.backend.name,
            "kvm_available": getattr(self.backend, "kvm_writable", lambda: False)(),
            "networks": self.list_networks(),
            "vms": self.list_vms(),
            "images": self.list_images(),
        }

    def lab_assets(self) -> list[dict[str, Any]]:
        """Return managed lab VM asset records for policy/network inventory integration."""
        assets: list[dict[str, Any]] = []
        for vm in self.list_vms():
            assets.append(
                {
                    "name": vm["name"],
                    "template": vm["template"],
                    "state": vm["state"],
                    "ip": vm["ip"],
                    "cidr": vm["cidr"],
                    "mac": vm["mac"],
                    "network_mode": vm["network_mode"],
                }
            )
        return assets

    def lab_cidrs(self) -> list[str]:
        """Return active/configured isolated lab CIDRs."""
        cidrs = {r["cidr"] for r in self.db.query("SELECT cidr FROM lab_vms")}
        return sorted(cidrs)

    def verify_isolation(self, lab_name: str | None = None) -> IsolationReport:
        if lab_name:
            row = self.db.one("SELECT * FROM lab_vms WHERE name=?", (lab_name,))
            if row:
                d = dict(row)
                report = self.isolation.verify_isolation(
                    d["name"],
                    cidr=d["cidr"],
                    network_mode=d["network_mode"],
                    qemu_pid=d["pid"],
                    qemu_cmdline=json.loads(d.get("cmdline_json") or "[]"),
                )
            else:
                validate_identifier(lab_name, "lab name")
                report = self.isolation.verify_isolation(lab_name)
        else:
            report = self.isolation.verify_isolation("verify")
        self.audit.append("operator", "lab.verify_isolation", report.lab_name, {"ok": report.ok})
        self.events.publish("lab.isolation.verified", lab_name=report.lab_name, ok=report.ok)
        return report


def build_lab_manager(svc: Services) -> LabManager:
    existing = svc.extra.get("lab")
    if isinstance(existing, LabManager):
        return existing
    mgr = LabManager(
        db=svc.db,
        audit=svc.audit,
        events=svc.events,
        data_dir=svc.config.data_dir,
        api_port=svc.config.api_port,
    )
    svc.register("lab", mgr)
    return mgr
