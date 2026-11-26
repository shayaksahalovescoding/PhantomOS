"""Host-enforced lab network isolation (nftables + Linux bridge/netns) and 5-probe verifier."""
from __future__ import annotations

import hashlib
import ipaddress
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from ..core.errors import ValidationFailed

_SAFE_ID_RE = re.compile(r"[^a-z0-9]")


def short_lab_id(lab_name: str) -> str:
    """Deterministic <=8-char lowercase alphanumeric ID so Linux dev names stay <=15 chars."""
    clean = _SAFE_ID_RE.sub("", lab_name.lower())
    digest = hashlib.sha256(lab_name.encode("utf-8")).hexdigest()[:4]
    prefix = (clean[:4] or "lab")
    return f"{prefix}{digest}"[:8]


def bridge_name_for(lab_name: str) -> str:
    return f"br-ph-{short_lab_id(lab_name)}"


def nft_table_for(lab_name: str) -> str:
    return f"phantom_lab_{short_lab_id(lab_name)}"


def tap_name_for(vm_name: str) -> str:
    return f"tp-ph-{short_lab_id(vm_name)}"


def parse_lab_cidr(cidr: str) -> tuple[ipaddress.IPv4Network, str, str]:
    try:
        net = ipaddress.IPv4Network(cidr, strict=False)
    except ValueError as e:
        raise ValidationFailed(f"invalid IPv4 lab CIDR {cidr!r}: {e}") from e
    if net.prefixlen > 29 or not net.is_private:
        raise ValidationFailed(f"lab CIDR must be private IPv4 with prefix <= /29: {cidr!r}")
    hosts = list(net.hosts())
    gateway_ip = str(hosts[0])
    guest_ip = str(hosts[1])
    return net, gateway_ip, guest_ip


def build_nft_ruleset(
    lab_name: str,
    cidr: str,
    *,
    allow_dhcp_dns: bool = False,
    api_port: int = 8765,
) -> str:
    """Build atomic nftables ruleset for `table inet phantom_lab_<id>`.

    Enforces:
      - Zero forwarding between lab bridge and WAN/physical interfaces.
      - Zero inter-lab forwarding (`br-ph-*` <-> `br-ph-*`).
      - Blocks VM -> host input (explicitly dropping API port and host services,
        allowing only DHCP/DNS if `allow_dhcp_dns=True`).
    """
    parse_lab_cidr(cidr)
    tbl = nft_table_for(lab_name)
    br = bridge_name_for(lab_name)
    dhcp_dns_lines = ""
    if allow_dhcp_dns:
        dhcp_dns_lines = (
            f'        iifname "{br}" udp dport {{ 53, 67 }} accept\n'
            f'        iifname "{br}" tcp dport 53 accept\n'
        )
    return (
        f"table inet {tbl} {{\n"
        f"    chain forward {{\n"
        f"        type filter hook forward priority -10; policy accept;\n"
        f'        iifname "{br}" oifname "{br}" accept\n'
        f'        iifname "{br}" oifname "br-ph-*" drop\n'
        f'        oifname "{br}" iifname "br-ph-*" drop\n'
        f'        iifname "{br}" drop\n'
        f'        oifname "{br}" drop\n'
        f"    }}\n"
        f"    chain input {{\n"
        f"        type filter hook input priority -10; policy accept;\n"
        f'        iifname "{br}" tcp dport {int(api_port)} drop\n'
        f"{dhcp_dns_lines}"
        f'        iifname "{br}" drop\n'
        f"    }}\n"
        f"}}\n"
    )


@dataclass(frozen=True)
class ProbeResult:
    name: str
    passed: bool
    detail: str
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class IsolationReport:
    lab_name: str
    ok: bool
    platform: str
    network_mode: str
    probes: list[ProbeResult]

    def to_dict(self) -> dict[str, Any]:
        return {
            "lab_name": self.lab_name,
            "ok": self.ok,
            "platform": self.platform,
            "network_mode": self.network_mode,
            "probes": [p.to_dict() for p in self.probes],
        }


def _run_cmd(argv: list[str], *, input_text: str | None = None, timeout: float = 8.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv,
        input=input_text,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


class IsolationManager:
    """Manages isolated Linux bridges, tap ports, nftables tables, and 5-probe verification."""

    def __init__(self, api_port: int = 8765):
        self.api_port = api_port
        self._ip = shutil.which("ip") or "/usr/sbin/ip"
        self._nft = shutil.which("nft") or "/usr/sbin/nft"

    def linux_capable(self) -> bool:
        return (
            sys.platform.startswith("linux")
            and Path(self._ip).is_file()
            and Path(self._nft).is_file()
            and os.geteuid() == 0
        )

    def setup_bridge(self, lab_name: str, cidr: str, *, allow_dhcp_dns: bool = False) -> dict[str, str]:
        """Create isolated Linux bridge with zero IP forwarding and apply nftables drop table."""
        net, gw_ip, guest_ip = parse_lab_cidr(cidr)
        br = bridge_name_for(lab_name)
        tbl = nft_table_for(lab_name)
        if not self.linux_capable():
            raise ValidationFailed("isolated bridge setup requires Linux root with iproute2 and nftables")

        exists = _run_cmd([self._ip, "link", "show", "dev", br])
        if exists.returncode != 0:
            r = _run_cmd([self._ip, "link", "add", "name", br, "type", "bridge"])
            if r.returncode != 0:
                raise ValidationFailed(f"failed creating bridge {br}: {r.stderr.strip()}")
            _run_cmd([self._ip, "addr", "add", f"{gw_ip}/{net.prefixlen}", "dev", br])
            _run_cmd([self._ip, "link", "set", "dev", br, "up"])

        # Enforce per-interface forwarding=0 and disable IPv6 RA/forwarding on the lab bridge
        for proc_file, val in (
            (f"/proc/sys/net/ipv4/conf/{br}/forwarding", "0"),
            (f"/proc/sys/net/ipv6/conf/{br}/forwarding", "0"),
            (f"/proc/sys/net/ipv6/conf/{br}/disable_ipv6", "1"),
        ):
            try:
                Path(proc_file).write_text(val, encoding="ascii")
            except OSError:
                pass

        self.apply_nft_rules(lab_name, cidr, allow_dhcp_dns=allow_dhcp_dns)
        return {
            "bridge": br,
            "nft_table": tbl,
            "cidr": str(net),
            "gateway_ip": gw_ip,
            "guest_ip": guest_ip,
        }

    def apply_nft_rules(self, lab_name: str, cidr: str, *, allow_dhcp_dns: bool = False) -> str:
        tbl = nft_table_for(lab_name)
        ruleset = build_nft_ruleset(lab_name, cidr, allow_dhcp_dns=allow_dhcp_dns, api_port=self.api_port)
        _run_cmd([self._nft, "delete", "table", "inet", tbl])
        res = _run_cmd([self._nft, "-f", "-"], input_text=ruleset)
        if res.returncode != 0:
            raise ValidationFailed(f"nftables apply failed for {tbl}: {res.stderr.strip()}")
        return ruleset

    def create_tap(self, lab_name: str, vm_name: str) -> str:
        br = bridge_name_for(lab_name)
        tap = tap_name_for(vm_name)
        _run_cmd([self._ip, "link", "del", "dev", tap])
        r1 = _run_cmd([self._ip, "tuntap", "add", "dev", tap, "mode", "tap"])
        if r1.returncode != 0:
            raise ValidationFailed(f"failed creating tap {tap}: {r1.stderr.strip()}")
        r2 = _run_cmd([self._ip, "link", "set", "dev", tap, "master", br])
        r3 = _run_cmd([self._ip, "link", "set", "dev", tap, "up"])
        if r2.returncode != 0 or r3.returncode != 0:
            _run_cmd([self._ip, "link", "del", "dev", tap])
            raise ValidationFailed(f"failed attaching tap {tap} to {br}")
        return tap

    def remove_tap(self, vm_name: str) -> None:
        if not sys.platform.startswith("linux"):
            return
        tap = tap_name_for(vm_name)
        _run_cmd([self._ip, "link", "del", "dev", tap])

    def teardown_bridge(self, lab_name: str) -> None:
        """Remove probe netns, enslaved ports, bridge, and nftables table cleanly."""
        if not sys.platform.startswith("linux") or not Path(self._ip).is_file():
            return
        sid = short_lab_id(lab_name)
        br = bridge_name_for(lab_name)
        tbl = nft_table_for(lab_name)
        _run_cmd([self._ip, "netns", "del", f"phns-{sid}"])
        _run_cmd([self._ip, "link", "del", "dev", f"vph-{sid}"])
        _run_cmd([self._ip, "link", "set", "dev", br, "down"])
        _run_cmd([self._ip, "link", "del", "dev", br])
        if Path(self._nft).is_file():
            _run_cmd([self._nft, "delete", "table", "inet", tbl])

    def verify_isolation(
        self,
        lab_name: str = "verify",
        *,
        cidr: str = "10.240.250.0/24",
        network_mode: str = "bridge",
        qemu_pid: int | None = None,
        qemu_cmdline: list[str] | None = None,
    ) -> IsolationReport:
        """Execute 5 independent real kernel/QEMU isolation probes without faking results."""
        if not self.linux_capable():
            reason = (
                "Linux root with iproute2 + nftables required for kernel isolation probes"
                if sys.platform.startswith("linux")
                else f"host OS {sys.platform!r} does not support Linux nftables/netns isolation"
            )
            probes = [
                ProbeResult(name=n, passed=False, detail=reason)
                for n in (
                    "route_and_usermode_restrict",
                    "nftables_drop_rules",
                    "wan_egress_blocked",
                    "host_api_unreachable",
                    "inter_lab_isolation",
                )
            ]
            return IsolationReport(
                lab_name=lab_name,
                ok=False,
                platform=sys.platform,
                network_mode=network_mode,
                probes=probes,
            )

        net, gw_ip, _ = parse_lab_cidr(cidr)
        hosts = list(net.hosts())
        probe_ip = str(hosts[-2])  # e.g. .253 so it never collides with .1 gw or .2 guest
        br = bridge_name_for(lab_name)
        tbl = nft_table_for(lab_name)
        sid = short_lab_id(lab_name)
        ns1 = f"phns-{sid}"
        veth_h1 = f"vph-{sid}"
        veth_n1 = f"vpn-{sid}"

        # Secondary ephemeral lab network for Probe 5 (inter-lab isolation)
        iso2_name = f"iso2_{sid}"
        sid2 = short_lab_id(iso2_name)
        br2 = bridge_name_for(iso2_name)
        ns2 = f"phns-{sid2}"
        veth_h2 = f"vph-{sid2}"
        veth_n2 = f"vpn-{sid2}"
        cidr2 = "10.240.251.0/24" if str(net) != "10.240.251.0/24" else "10.240.252.0/24"
        net2, gw2_ip, peer2_ip = parse_lab_cidr(cidr2)

        created_primary_bridge = _run_cmd([self._ip, "link", "show", "dev", br]).returncode != 0
        probes: list[ProbeResult] = []

        # Host-side ephemeral listener on 0.0.0.0 to prove nftables blocks VM -> host bridge gateway
        host_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        host_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        host_sock.bind(("0.0.0.0", 0))
        host_sock.listen(2)
        host_probe_port = host_sock.getsockname()[1]
        stop_host_srv = threading.Event()

        def _accept_loop() -> None:
            host_sock.settimeout(0.2)
            while not stop_host_srv.is_set():
                try:
                    conn, _ = host_sock.accept()
                    conn.close()
                except OSError:
                    continue

        srv_thread = threading.Thread(target=_accept_loop, daemon=True)
        srv_thread.start()

        peer_proc: subprocess.Popen[str] | None = None
        try:
            if created_primary_bridge:
                self.setup_bridge(lab_name, cidr, allow_dhcp_dns=False)

            # Attach probe netns to primary lab bridge
            _run_cmd([self._ip, "netns", "del", ns1])
            _run_cmd([self._ip, "link", "del", "dev", veth_h1])
            _run_cmd([self._ip, "netns", "add", ns1])
            _run_cmd([self._ip, "link", "add", veth_h1, "type", "veth", "peer", "name", veth_n1])
            _run_cmd([self._ip, "link", "set", veth_h1, "master", br])
            _run_cmd([self._ip, "link", "set", veth_h1, "up"])
            _run_cmd([self._ip, "link", "set", veth_n1, "netns", ns1])
            _run_cmd([self._ip, "netns", "exec", ns1, self._ip, "link", "set", "lo", "up"])
            _run_cmd([self._ip, "netns", "exec", ns1, self._ip, "addr", "add", f"{probe_ip}/{net.prefixlen}", "dev", veth_n1])
            _run_cmd([self._ip, "netns", "exec", ns1, self._ip, "link", "set", veth_n1, "up"])

            # --- Probe 1: QEMU restrict=on (user mode) + bridge route/NAT absence ---
            cmdline_observed: list[str] = list(qemu_cmdline or [])
            if qemu_pid and Path(f"/proc/{qemu_pid}/cmdline").is_file():
                raw_cmd = Path(f"/proc/{qemu_pid}/cmdline").read_bytes().split(b"\x00")
                cmdline_observed = [x.decode("utf-8", errors="replace") for x in raw_cmd if x]
            joined_cmd = " ".join(cmdline_observed)
            user_restrict_ok = True
            if network_mode == "user" and cmdline_observed:
                user_restrict_ok = "restrict=on" in joined_cmd

            def_route = _run_cmd([self._ip, "netns", "exec", ns1, self._ip, "route", "show", "default"])
            no_default_gw = def_route.returncode == 0 and def_route.stdout.strip() == ""
            fwd_path = Path(f"/proc/sys/net/ipv4/conf/{br}/forwarding")
            br_fwd = fwd_path.read_text(encoding="ascii").strip() if fwd_path.is_file() else "unknown"
            nft_all = _run_cmd([self._nft, "list", "ruleset"])
            has_nat_for_br = bool(
                re.search(rf"{re.escape(br)}.*(masquerade|snat)", nft_all.stdout, re.IGNORECASE)
            )
            p1_ok = user_restrict_ok and no_default_gw and br_fwd == "0" and not has_nat_for_br
            probes.append(
                ProbeResult(
                    name="route_and_usermode_restrict",
                    passed=p1_ok,
                    detail=(
                        f"default_route_empty={no_default_gw}, bridge_forwarding={br_fwd}, "
                        f"nat_absent={not has_nat_for_br}, user_restrict={user_restrict_ok}"
                    ),
                    evidence={
                        "bridge": br,
                        "bridge_forwarding": br_fwd,
                        "default_route": def_route.stdout.strip(),
                        "user_restrict_ok": user_restrict_ok,
                    },
                )
            )

            # --- Probe 2: nftables drop rules present & verified via `nft list table` ---
            nft_tbl = _run_cmd([self._nft, "list", "table", "inet", tbl])
            txt = nft_tbl.stdout
            p2_ok = (
                nft_tbl.returncode == 0
                and f'iifname "{br}" drop' in txt
                and f'oifname "{br}" drop' in txt
                and 'oifname "br-ph-*" drop' in txt
                and f"dport {self.api_port} drop" in txt
            )
            probes.append(
                ProbeResult(
                    name="nftables_drop_rules",
                    passed=p2_ok,
                    detail=f"verified table inet {tbl} via nft list table (rc={nft_tbl.returncode})",
                    evidence={"table": tbl, "rc": nft_tbl.returncode},
                )
            )

            # --- Probe 3: Outbound internet 1.1.1.1:53 unreachable from lab netns ---
            # Test both without default route AND with an attempted rogue default route via bridge gw
            wan_script = (
                "import socket, sys\n"
                "ok_blocked = True\n"
                "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
                "s.settimeout(0.8)\n"
                "try:\n"
                "    s.connect(('1.1.1.1', 53))\n"
                "    ok_blocked = False\n"
                "except OSError:\n"
                "    pass\n"
                "finally:\n"
                "    s.close()\n"
                "sys.exit(0 if ok_blocked else 1)\n"
            )
            r_wan_no_gw = _run_cmd([self._ip, "netns", "exec", ns1, sys.executable, "-c", wan_script])
            _run_cmd([self._ip, "netns", "exec", ns1, self._ip, "route", "replace", "default", "via", gw_ip])
            r_wan_rogue_gw = _run_cmd([self._ip, "netns", "exec", ns1, sys.executable, "-c", wan_script])
            _run_cmd([self._ip, "netns", "exec", ns1, self._ip, "route", "del", "default"])
            p3_ok = r_wan_no_gw.returncode == 0 and r_wan_rogue_gw.returncode == 0
            probes.append(
                ProbeResult(
                    name="wan_egress_blocked",
                    passed=p3_ok,
                    detail="outbound 1.1.1.1:53 unreachable both directly and via rogue gateway route",
                    evidence={
                        "direct_blocked": r_wan_no_gw.returncode == 0,
                        "rogue_gateway_blocked": r_wan_rogue_gw.returncode == 0,
                    },
                )
            )

            # --- Probe 4: Host non-lab loopback/API 127.0.0.1:8765 & gateway host services unreachable ---
            api_script = (
                "import socket, sys\n"
                f"targets = [('127.0.0.1', {self.api_port}), ({gw_ip!r}, {self.api_port}), ({gw_ip!r}, {host_probe_port})]\n"
                "for host, port in targets:\n"
                "    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
                "    s.settimeout(0.6)\n"
                "    try:\n"
                "        s.connect((host, port))\n"
                "        print(f'REACHED:{host}:{port}')\n"
                "        sys.exit(1)\n"
                "    except OSError:\n"
                "        pass\n"
                "    finally:\n"
                "        s.close()\n"
                "sys.exit(0)\n"
            )
            r_api = _run_cmd([self._ip, "netns", "exec", ns1, sys.executable, "-c", api_script])
            p4_ok = r_api.returncode == 0
            probes.append(
                ProbeResult(
                    name="host_api_unreachable",
                    passed=p4_ok,
                    detail=(
                        f"127.0.0.1:{self.api_port}, {gw_ip}:{self.api_port}, and live host socket "
                        f"{gw_ip}:{host_probe_port} all unreachable from lab netns"
                    ),
                    evidence={"rc": r_api.returncode, "stdout": r_api.stdout.strip()},
                )
            )

            # --- Probe 5: Inter-lab isolation check between two distinct lab bridges ---
            self.setup_bridge(iso2_name, cidr2, allow_dhcp_dns=False)
            _run_cmd([self._ip, "netns", "del", ns2])
            _run_cmd([self._ip, "link", "del", "dev", veth_h2])
            _run_cmd([self._ip, "netns", "add", ns2])
            _run_cmd([self._ip, "link", "add", veth_h2, "type", "veth", "peer", "name", veth_n2])
            _run_cmd([self._ip, "link", "set", veth_h2, "master", br2])
            _run_cmd([self._ip, "link", "set", veth_h2, "up"])
            _run_cmd([self._ip, "link", "set", veth_n2, "netns", ns2])
            _run_cmd([self._ip, "netns", "exec", ns2, self._ip, "link", "set", "lo", "up"])
            _run_cmd([self._ip, "netns", "exec", ns2, self._ip, "addr", "add", f"{peer2_ip}/{net2.prefixlen}", "dev", veth_n2])
            _run_cmd([self._ip, "netns", "exec", ns2, self._ip, "link", "set", veth_n2, "up"])
            _run_cmd([self._ip, "netns", "exec", ns2, self._ip, "route", "replace", "default", "via", gw2_ip])

            peer_listener = (
                "import socket, time\n"
                "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
                "s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
                f"s.bind(({peer2_ip!r}, 19876))\n"
                "s.listen(1)\n"
                "print('READY', flush=True)\n"
                "s.settimeout(3.0)\n"
                "try:\n"
                "    c, _ = s.accept()\n"
                "    c.close()\n"
                "except OSError:\n"
                "    pass\n"
                "s.close()\n"
            )
            peer_proc = subprocess.Popen(
                [self._ip, "netns", "exec", ns2, sys.executable, "-c", peer_listener],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            if peer_proc.stdout is not None:
                # Wait briefly for READY line
                t0 = time.monotonic()
                while time.monotonic() - t0 < 2.0:
                    line = peer_proc.stdout.readline()
                    if "READY" in line or peer_proc.poll() is not None:
                        break

            _run_cmd([self._ip, "netns", "exec", ns1, self._ip, "route", "replace", str(net2), "via", gw_ip])
            cross_script = (
                "import socket, sys\n"
                "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
                "s.settimeout(0.8)\n"
                "try:\n"
                f"    s.connect(({peer2_ip!r}, 19876))\n"
                "    sys.exit(1)\n"
                "except OSError:\n"
                "    sys.exit(0)\n"
                "finally:\n"
                "    s.close()\n"
            )
            r_cross = _run_cmd([self._ip, "netns", "exec", ns1, sys.executable, "-c", cross_script])
            p5_ok = r_cross.returncode == 0
            probes.append(
                ProbeResult(
                    name="inter_lab_isolation",
                    passed=p5_ok,
                    detail=f"cross-lab TCP probe {probe_ip} ({br}) -> {peer2_ip}:19876 ({br2}) blocked",
                    evidence={"source_bridge": br, "target_bridge": br2, "blocked": p5_ok},
                )
            )
        finally:
            stop_host_srv.set()
            try:
                host_sock.close()
            except OSError:
                pass
            if peer_proc is not None:
                peer_proc.terminate()
                try:
                    peer_proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    peer_proc.kill()
            _run_cmd([self._ip, "netns", "del", ns1])
            _run_cmd([self._ip, "link", "del", "dev", veth_h1])
            self.teardown_bridge(iso2_name)
            if created_primary_bridge:
                self.teardown_bridge(lab_name)

        return IsolationReport(
            lab_name=lab_name,
            ok=all(p.passed for p in probes) and len(probes) == 5,
            platform=sys.platform,
            network_mode=network_mode,
            probes=probes,
        )
