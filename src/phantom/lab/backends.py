"""VM hypervisor backends: QemuDirectBackend (KVM/TCG + QMP), LibvirtBackend, UnavailableBackend."""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Protocol

from ..core.errors import ValidationFailed
from .images import validate_identifier
from .isolation import IsolationManager, short_lab_id


def deterministic_mac(vm_name: str) -> str:
    h = hashlib.sha256(vm_name.encode("utf-8")).digest()
    return f"52:54:00:{h[0]:02x}:{h[1]:02x}:{h[2]:02x}"


def _runtime_sock_dir() -> Path:
    """Short AF_UNIX directory on native Linux tmpfs so socket paths stay <108 bytes and avoid 9p mounts."""
    uid = os.geteuid() if hasattr(os, "geteuid") else 0
    base = Path(f"/tmp/phantom-qmp-{uid}") if sys.platform.startswith("linux") else Path(tempfile.gettempdir()) / "phantom-qmp"
    base.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(base, stat.S_IRWXU)
    except OSError:
        pass
    return base


class QmpClient:
    """Minimal synchronous QMP Unix domain socket client skipping async event frames."""

    def __init__(self, socket_path: Path | str, timeout_s: float = 5.0):
        self.socket_path = str(socket_path)
        self.timeout_s = timeout_s

    def execute(self, command: str, arguments: dict[str, Any] | None = None) -> Any:
        af_unix = getattr(socket, "AF_UNIX", None)
        if af_unix is None:
            raise ValidationFailed("AF_UNIX sockets are not supported on this OS")
        sock = socket.socket(af_unix, socket.SOCK_STREAM)
        sock.settimeout(self.timeout_s)
        try:
            sock.connect(self.socket_path)
            rfile = sock.makefile("r", encoding="utf-8")
            wfile = sock.makefile("w", encoding="utf-8")
            banner = rfile.readline()
            if not banner:
                raise ValidationFailed("empty QMP greeting")
            json.loads(banner)
            wfile.write(json.dumps({"execute": "qmp_capabilities"}) + "\n")
            wfile.flush()
            self._read_reply(rfile)

            payload: dict[str, Any] = {"execute": command}
            if arguments is not None:
                payload["arguments"] = arguments
            wfile.write(json.dumps(payload) + "\n")
            wfile.flush()
            return self._read_reply(rfile)
        finally:
            try:
                sock.close()
            except OSError:
                pass

    @staticmethod
    def _read_reply(rfile: Any) -> Any:
        while True:
            line = rfile.readline()
            if not line:
                raise ValidationFailed("unexpected EOF on QMP socket")
            msg = json.loads(line)
            if "event" in msg and "return" not in msg and "error" not in msg:
                continue
            if "error" in msg:
                desc = msg["error"].get("desc", str(msg["error"]))
                raise ValidationFailed(f"QMP error: {desc}")
            if "return" in msg:
                return msg["return"]

    def query_status(self) -> dict[str, Any]:
        res = self.execute("query-status")
        return res if isinstance(res, dict) else {"status": str(res)}

    def hmp(self, command_line: str) -> str:
        out = str(self.execute("human-monitor-command", {"command-line": command_line}) or "")
        low = out.strip().lower()
        if low.startswith("error:") or "does not exist" in low or "could not open" in low or "no block device" in low:
            raise ValidationFailed(f"QEMU monitor command failed ({command_line!r}): {out.strip()}")
        return out

    def savevm(self, snap_name: str) -> None:
        validate_identifier(snap_name, "snapshot name")
        self.hmp(f"savevm {snap_name}")

    def loadvm(self, snap_name: str) -> None:
        validate_identifier(snap_name, "snapshot name")
        self.hmp(f"loadvm {snap_name}")

    def powerdown(self) -> None:
        self.execute("system_powerdown")

    def quit(self) -> None:
        self.execute("quit")


class HypervisorBackend(Protocol):
    name: str

    def available(self) -> bool: ...
    def create_overlay(self, backing_path: Path, overlay_path: Path, disk_gb: int | None = None) -> None: ...
    def start(self, vm: dict[str, Any], isolation: IsolationManager) -> dict[str, Any]: ...
    def stop(self, vm: dict[str, Any], isolation: IsolationManager, timeout_s: float = 5.0) -> None: ...
    def destroy(self, vm: dict[str, Any], isolation: IsolationManager) -> None: ...
    def status(self, vm: dict[str, Any]) -> dict[str, Any]: ...
    def snapshot_create(self, vm: dict[str, Any], snap_name: str) -> None: ...
    def snapshot_restore(self, vm: dict[str, Any], snap_name: str) -> None: ...
    def snapshot_list(self, vm: dict[str, Any]) -> list[str]: ...


def _pid_alive(pid: int | None) -> bool:
    if not pid or pid <= 0:
        return False
    if sys.platform == "win32":
        return False
    try:
        os.kill(pid, 0)
        # Check for zombie process on Linux
        stat_path = Path(f"/proc/{pid}/stat")
        if stat_path.is_file():
            txt = stat_path.read_text(encoding="ascii", errors="ignore")
            rparen = txt.rfind(")")
            if rparen != -1:
                state = txt[rparen + 2 : rparen + 3]
                if state == "Z":
                    return False
        return True
    except OSError:
        return False


def _parse_qemu_img_snapshots(output: str) -> list[str]:
    """Parse `qemu-img snapshot -l` table output into snapshot tag names."""
    snaps: list[str] = []
    in_table = False
    for line in output.splitlines():
        s = line.strip()
        if not s:
            continue
        if s.startswith("ID") and "TAG" in s:
            in_table = True
            continue
        if in_table:
            parts = s.split()
            if len(parts) >= 2 and parts[0].isdigit():
                snaps.append(parts[1])
    return snaps


class QemuDirectBackend:
    """Direct QEMU/KVM backend with copy-on-write qcow2 overlays, QMP control, and strict isolation."""

    name = "qemu"

    def __init__(self, qemu_bin: str | None = None, qemu_img_bin: str | None = None):
        self.qemu_bin = qemu_bin or shutil.which("qemu-system-x86_64") or ""
        self.qemu_img_bin = qemu_img_bin or shutil.which("qemu-img") or ""

    def available(self) -> bool:
        return bool(sys.platform.startswith("linux") and self.qemu_bin and self.qemu_img_bin)

    @staticmethod
    def kvm_writable() -> bool:
        return sys.platform.startswith("linux") and os.access("/dev/kvm", os.R_OK | os.W_OK)

    def build_qemu_argv(
        self,
        *,
        vm_name: str,
        overlay_path: Path,
        ram_mb: int,
        vcpus: int,
        qmp_sock: Path,
        pid_file: Path,
        serial_log: Path,
        network_mode: str,
        cidr: str,
        tap_dev: str | None = None,
        mac: str | None = None,
    ) -> list[str]:
        mac_addr = mac or deterministic_mac(vm_name)
        accel = "kvm" if self.kvm_writable() else "tcg"
        argv = [
            self.qemu_bin or "qemu-system-x86_64",
            "-name",
            f"phantom-{vm_name}",
            "-accel",
            accel,
            "-m",
            str(int(ram_mb)),
            "-smp",
            str(int(vcpus)),
            "-display",
            "none",
            "-no-reboot",
            "-drive",
            f"file={overlay_path},format=qcow2,if=ide,file.locking=off",
            "-serial",
            f"file:{serial_log}",
            "-qmp",
            f"unix:{qmp_sock},server=on,wait=off",
            "-daemonize",
            "-pidfile",
            str(pid_file),
        ]
        if network_mode == "bridge":
            if not tap_dev:
                raise ValidationFailed("tap_dev is required when network_mode='bridge'")
            argv.extend(
                [
                    "-netdev",
                    f"tap,id=n0,ifname={tap_dev},script=no,downscript=no",
                    "-device",
                    f"virtio-net-pci,netdev=n0,mac={mac_addr}",
                ]
            )
        else:
            argv.extend(
                [
                    "-netdev",
                    f"user,id=n0,net={cidr},restrict=on",
                    "-device",
                    f"virtio-net-pci,netdev=n0,mac={mac_addr}",
                ]
            )
        return argv

    def create_overlay(self, backing_path: Path, overlay_path: Path, disk_gb: int | None = None) -> None:
        if not self.qemu_img_bin:
            raise ValidationFailed("qemu-img is not available on this host")
        overlay_path.parent.mkdir(parents=True, exist_ok=True)
        overlay_path.unlink(missing_ok=True)
        cmd = [
            self.qemu_img_bin,
            "create",
            "-f",
            "qcow2",
            "-b",
            str(backing_path.resolve()),
            "-F",
            "qcow2",
            str(overlay_path),
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=30, check=False)
        if res.returncode != 0:
            raise ValidationFailed(f"qemu-img overlay creation failed: {res.stderr.strip()}")

    def start(self, vm: dict[str, Any], isolation: IsolationManager) -> dict[str, Any]:
        if not self.available():
            raise ValidationFailed("QemuDirectBackend is unavailable on this host")
        vm_name = vm["name"]
        sid = short_lab_id(vm_name)
        sock_dir = _runtime_sock_dir()
        qmp_sock = sock_dir / f"{sid}.qmp"
        pid_file = sock_dir / f"{sid}.pid"
        overlay_path = Path(vm["overlay_path"])
        serial_log = overlay_path.with_suffix(".serial.log")
        qmp_sock.unlink(missing_ok=True)
        pid_file.unlink(missing_ok=True)

        net_mode = vm["network_mode"]
        cidr = vm["cidr"]
        tap_dev: str | None = None
        guest_ip = vm.get("ip") or ""

        if net_mode == "bridge":
            net_info = isolation.setup_bridge(vm_name, cidr, allow_dhcp_dns=False)
            tap_dev = isolation.create_tap(vm_name, vm_name)
            guest_ip = net_info["guest_ip"]
        else:
            # User-mode SLIRP default DHCP first guest IP is .15 inside the CIDR
            prefix = cidr.split("/")[0].rsplit(".", 1)[0]
            guest_ip = f"{prefix}.15"

        mac = vm.get("mac") or deterministic_mac(vm_name)
        argv = self.build_qemu_argv(
            vm_name=vm_name,
            overlay_path=overlay_path,
            ram_mb=int(vm["ram_mb"]),
            vcpus=int(vm["vcpus"]),
            qmp_sock=qmp_sock,
            pid_file=pid_file,
            serial_log=serial_log,
            network_mode=net_mode,
            cidr=cidr,
            tap_dev=tap_dev,
            mac=mac,
        )

        res = subprocess.run(argv, capture_output=True, text=True, timeout=15, check=False)
        if res.returncode != 0:
            if tap_dev:
                isolation.remove_tap(vm_name)
                isolation.teardown_bridge(vm_name)
            raise ValidationFailed(f"QEMU failed to start VM {vm_name!r}: {res.stderr.strip()}")

        pid = int(pid_file.read_text(encoding="ascii").strip()) if pid_file.is_file() else 0
        # Wait for QMP socket readiness
        qmp = QmpClient(qmp_sock, timeout_s=2.0)
        qmp_status = "unknown"
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if qmp_sock.exists():
                try:
                    st = qmp.query_status()
                    qmp_status = str(st.get("status", "running"))
                    break
                except Exception:
                    pass
            time.sleep(0.05)
        else:
            self.stop({**vm, "pid": pid, "qmp_socket": str(qmp_sock)}, isolation)
            raise ValidationFailed(f"timed out waiting for QMP socket on VM {vm_name!r}")

        return {
            "pid": pid,
            "qmp_socket": str(qmp_sock),
            "pid_file": str(pid_file),
            "serial_log": str(serial_log),
            "accel": "kvm" if self.kvm_writable() else "tcg",
            "mac": mac,
            "ip": guest_ip,
            "tap_dev": tap_dev or "",
            "qmp_status": qmp_status,
            "cmdline": argv,
        }

    def stop(self, vm: dict[str, Any], isolation: IsolationManager, timeout_s: float = 5.0) -> None:
        pid = vm.get("pid")
        qmp_path = vm.get("qmp_socket")
        if qmp_path and Path(qmp_path).exists() and _pid_alive(pid):
            qmp = QmpClient(qmp_path, timeout_s=2.0)
            try:
                qmp.powerdown()
            except Exception:
                pass
            t0 = time.monotonic()
            while _pid_alive(pid) and time.monotonic() - t0 < min(0.5, timeout_s):
                time.sleep(0.05)
            if _pid_alive(pid):
                try:
                    qmp.quit()
                except Exception:
                    pass
                t1 = time.monotonic()
                while _pid_alive(pid) and time.monotonic() - t1 < timeout_s:
                    time.sleep(0.05)

        if _pid_alive(pid):
            try:
                os.kill(int(pid), signal.SIGTERM)
            except OSError:
                pass
            t2 = time.monotonic()
            while _pid_alive(pid) and time.monotonic() - t2 < 2.0:
                time.sleep(0.05)
            if _pid_alive(pid):
                try:
                    os.kill(int(pid), signal.SIGKILL)
                except OSError:
                    pass

        for key in ("qmp_socket", "pid_file"):
            val = vm.get(key)
            if val:
                Path(val).unlink(missing_ok=True)

        if vm.get("network_mode") == "bridge":
            isolation.remove_tap(vm["name"])

    def destroy(self, vm: dict[str, Any], isolation: IsolationManager) -> None:
        self.stop(vm, isolation)
        if vm.get("network_mode") == "bridge":
            isolation.teardown_bridge(vm["name"])
        ovl = vm.get("overlay_path")
        if ovl:
            p = Path(ovl)
            p.unlink(missing_ok=True)
            p.with_suffix(".serial.log").unlink(missing_ok=True)

    def status(self, vm: dict[str, Any]) -> dict[str, Any]:
        pid = vm.get("pid")
        qmp_path = vm.get("qmp_socket")
        alive = _pid_alive(pid)
        if not alive:
            return {"running": False, "state": "stopped", "qmp_status": "stopped", "pid": None}
        qmp_state = "running"
        if qmp_path and Path(qmp_path).exists():
            try:
                st = QmpClient(qmp_path, timeout_s=2.0).query_status()
                qmp_state = str(st.get("status", "running"))
            except Exception as e:
                return {"running": True, "state": "degraded", "qmp_status": f"error: {e}", "pid": pid}
        return {"running": True, "state": "running", "qmp_status": qmp_state, "pid": pid}

    def snapshot_create(self, vm: dict[str, Any], snap_name: str) -> None:
        validate_identifier(snap_name, "snapshot name")
        st = self.status(vm)
        if st["running"] and vm.get("qmp_socket"):
            QmpClient(vm["qmp_socket"], timeout_s=10.0).savevm(snap_name)
            return
        if not self.qemu_img_bin:
            raise ValidationFailed("qemu-img unavailable for offline snapshot")
        res = subprocess.run(
            [self.qemu_img_bin, "snapshot", "-c", snap_name, vm["overlay_path"]],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if res.returncode != 0:
            raise ValidationFailed(f"qemu-img snapshot create failed: {res.stderr.strip()}")

    def snapshot_restore(self, vm: dict[str, Any], snap_name: str) -> None:
        validate_identifier(snap_name, "snapshot name")
        st = self.status(vm)
        if st["running"] and vm.get("qmp_socket"):
            QmpClient(vm["qmp_socket"], timeout_s=10.0).loadvm(snap_name)
            return
        if not self.qemu_img_bin:
            raise ValidationFailed("qemu-img unavailable for offline snapshot restore")
        res = subprocess.run(
            [self.qemu_img_bin, "snapshot", "-a", snap_name, vm["overlay_path"]],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if res.returncode != 0:
            raise ValidationFailed(f"qemu-img snapshot restore failed: {res.stderr.strip()}")

    def snapshot_list(self, vm: dict[str, Any]) -> list[str]:
        ovl = vm.get("overlay_path")
        if not ovl or not Path(ovl).is_file() or not self.qemu_img_bin:
            return []
        st = self.status(vm)
        cmd = [self.qemu_img_bin, "snapshot", "-l"]
        if st["running"]:
            cmd.append("-U")
        cmd.append(str(ovl))
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=10, check=False)
        if res.returncode != 0:
            return []
        return _parse_qemu_img_snapshots(res.stdout)


class LibvirtBackend:
    """Libvirt/virsh backend active when `virsh -c qemu:///system version` succeeds."""

    name = "libvirt"

    def __init__(self, virsh_bin: str | None = None, qemu_img_bin: str | None = None, uri: str = "qemu:///system"):
        self.virsh_bin = virsh_bin or shutil.which("virsh") or ""
        self.qemu_img_bin = qemu_img_bin or shutil.which("qemu-img") or ""
        self.uri = uri

    def _virsh(self, *args: str, timeout: float = 15.0) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [self.virsh_bin, "-c", self.uri, *args],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )

    def available(self) -> bool:
        if not (sys.platform.startswith("linux") and self.virsh_bin and self.qemu_img_bin):
            return False
        try:
            r = self._virsh("version", timeout=2.0)
            return r.returncode == 0
        except Exception:
            return False

    def create_overlay(self, backing_path: Path, overlay_path: Path, disk_gb: int | None = None) -> None:
        QemuDirectBackend(qemu_img_bin=self.qemu_img_bin).create_overlay(backing_path, overlay_path, disk_gb)

    def _domain_xml(self, vm: dict[str, Any], bridge_name: str | None) -> str:
        dom_type = "kvm" if QemuDirectBackend.kvm_writable() else "qemu"
        root = ET.Element("domain", type=dom_type)
        ET.SubElement(root, "name").text = f"phantom-{vm['name']}"
        ET.SubElement(root, "memory", unit="MiB").text = str(vm["ram_mb"])
        ET.SubElement(root, "vcpu").text = str(vm["vcpus"])
        os_el = ET.SubElement(root, "os")
        ET.SubElement(os_el, "type", arch="x86_64").text = "hvm"
        ET.SubElement(os_el, "boot", dev="hd")
        devs = ET.SubElement(root, "devices")
        disk = ET.SubElement(devs, "disk", type="file", device="disk")
        ET.SubElement(disk, "driver", name="qemu", type="qcow2")
        ET.SubElement(disk, "source", file=str(vm["overlay_path"]))
        ET.SubElement(disk, "target", dev="hda", bus="ide")
        if bridge_name:
            iface = ET.SubElement(devs, "interface", type="bridge")
            ET.SubElement(iface, "source", bridge=bridge_name)
            ET.SubElement(iface, "mac", address=vm.get("mac") or deterministic_mac(vm["name"]))
            ET.SubElement(iface, "model", type="virtio")
        return ET.tostring(root, encoding="unicode")

    def start(self, vm: dict[str, Any], isolation: IsolationManager) -> dict[str, Any]:
        if not self.available():
            raise ValidationFailed("LibvirtBackend is unavailable on this host")
        br: str | None = None
        guest_ip = ""
        if vm["network_mode"] == "bridge":
            info = isolation.setup_bridge(vm["name"], vm["cidr"], allow_dhcp_dns=False)
            br = info["bridge"]
            guest_ip = info["guest_ip"]
        xml_path = Path(vm["overlay_path"]).with_suffix(".domain.xml")
        xml_path.write_text(self._domain_xml(vm, br), encoding="utf-8")
        dom_name = f"phantom-{vm['name']}"
        self._virsh("undefine", dom_name)
        r_def = self._virsh("define", str(xml_path))
        if r_def.returncode != 0:
            raise ValidationFailed(f"virsh define failed: {r_def.stderr.strip()}")
        r_start = self._virsh("start", dom_name)
        if r_start.returncode != 0:
            raise ValidationFailed(f"virsh start failed: {r_start.stderr.strip()}")
        return {
            "pid": None,
            "qmp_socket": "",
            "accel": "kvm" if QemuDirectBackend.kvm_writable() else "tcg",
            "mac": vm.get("mac") or deterministic_mac(vm["name"]),
            "ip": guest_ip,
            "qmp_status": "running",
            "cmdline": ["virsh", "start", dom_name],
        }

    def stop(self, vm: dict[str, Any], isolation: IsolationManager, timeout_s: float = 5.0) -> None:
        dom_name = f"phantom-{vm['name']}"
        self._virsh("shutdown", dom_name)
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            if self.status(vm)["state"] == "stopped":
                return
            time.sleep(0.2)
        self._virsh("destroy", dom_name)

    def destroy(self, vm: dict[str, Any], isolation: IsolationManager) -> None:
        dom_name = f"phantom-{vm['name']}"
        self._virsh("destroy", dom_name)
        self._virsh("undefine", "--snapshots-metadata", dom_name)
        if vm.get("network_mode") == "bridge":
            isolation.teardown_bridge(vm["name"])
        ovl = vm.get("overlay_path")
        if ovl:
            p = Path(ovl)
            p.unlink(missing_ok=True)
            p.with_suffix(".domain.xml").unlink(missing_ok=True)

    def status(self, vm: dict[str, Any]) -> dict[str, Any]:
        dom_name = f"phantom-{vm['name']}"
        r = self._virsh("domstate", dom_name, timeout=3.0)
        raw = r.stdout.strip().lower()
        running = r.returncode == 0 and ("running" in raw or "idle" in raw)
        return {
            "running": running,
            "state": "running" if running else "stopped",
            "qmp_status": raw or "stopped",
            "pid": None,
        }

    def snapshot_create(self, vm: dict[str, Any], snap_name: str) -> None:
        validate_identifier(snap_name, "snapshot name")
        r = self._virsh("snapshot-create-as", f"phantom-{vm['name']}", snap_name)
        if r.returncode != 0:
            raise ValidationFailed(f"virsh snapshot-create-as failed: {r.stderr.strip()}")

    def snapshot_restore(self, vm: dict[str, Any], snap_name: str) -> None:
        validate_identifier(snap_name, "snapshot name")
        r = self._virsh("snapshot-revert", f"phantom-{vm['name']}", snap_name)
        if r.returncode != 0:
            raise ValidationFailed(f"virsh snapshot-revert failed: {r.stderr.strip()}")

    def snapshot_list(self, vm: dict[str, Any]) -> list[str]:
        r = self._virsh("snapshot-list", "--name", f"phantom-{vm['name']}")
        if r.returncode != 0:
            return []
        return [ln.strip() for ln in r.stdout.splitlines() if ln.strip()]


class UnavailableBackend:
    """Graceful degraded backend on Windows or hosts without QEMU/libvirt."""

    name = "unavailable"

    def available(self) -> bool:
        return False

    def create_overlay(self, backing_path: Path, overlay_path: Path, disk_gb: int | None = None) -> None:
        raise ValidationFailed("lab hypervisor backend is unavailable on this host")

    def start(self, vm: dict[str, Any], isolation: IsolationManager) -> dict[str, Any]:
        raise ValidationFailed("lab hypervisor backend is unavailable on this host")

    def stop(self, vm: dict[str, Any], isolation: IsolationManager, timeout_s: float = 5.0) -> None:
        return None

    def destroy(self, vm: dict[str, Any], isolation: IsolationManager) -> None:
        ovl = vm.get("overlay_path")
        if ovl:
            Path(ovl).unlink(missing_ok=True)

    def status(self, vm: dict[str, Any]) -> dict[str, Any]:
        return {"running": False, "state": "stopped", "qmp_status": "unavailable", "pid": None}

    def snapshot_create(self, vm: dict[str, Any], snap_name: str) -> None:
        raise ValidationFailed("lab hypervisor backend is unavailable on this host")

    def snapshot_restore(self, vm: dict[str, Any], snap_name: str) -> None:
        raise ValidationFailed("lab hypervisor backend is unavailable on this host")

    def snapshot_list(self, vm: dict[str, Any]) -> list[str]:
        return []


def select_backend(preferred: str | None = None) -> HypervisorBackend:
    """Auto-select active hypervisor backend: libvirt (when daemon live) -> qemu -> unavailable."""
    libvirt = LibvirtBackend()
    qemu = QemuDirectBackend()
    if preferred == "qemu" and qemu.available():
        return qemu
    if preferred == "libvirt" and libvirt.available():
        return libvirt
    if libvirt.available():
        return libvirt
    if qemu.available():
        return qemu
    return UnavailableBackend()
