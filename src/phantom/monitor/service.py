"""Low-overhead host resource, security, and runtime telemetry service."""
from __future__ import annotations

import asyncio
from collections import deque
from collections.abc import AsyncIterator
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import shutil
import subprocess
import threading
import time
from typing import Any

import psutil

from ..core.errors import ValidationFailed
from ..core.services import Services
from .supervisor import Supervisor

_METRIC_ALIASES: dict[str, str] = {
    "cpu": "cpu_pct",
    "cpu_pct": "cpu_pct",
    "ram": "ram_pct",
    "ram_pct": "ram_pct",
    "ram_used_mb": "ram_used_mb",
    "swap": "swap_pct",
    "swap_pct": "swap_pct",
    "gpu": "gpu_pct",
    "gpu_pct": "gpu_pct",
    "vram": "vram_used_mb",
    "vram_used_mb": "vram_used_mb",
    "temp": "temp_c",
    "temp_c": "temp_c",
    "disk": "disk_pct",
    "disk_pct": "disk_pct",
    "disk_read_bps": "disk_read_bps",
    "disk_write_bps": "disk_write_bps",
    "net_rx": "net_rx_bps",
    "net_rx_bps": "net_rx_bps",
    "net_tx": "net_tx_bps",
    "net_tx_bps": "net_tx_bps",
    "subprocesses": "subprocesses",
    "vms_running": "vms_running",
    "failures": "failures",
    "all": "all",
}


def _find_nvidia_smi() -> str | None:
    found = shutil.which("nvidia-smi")
    if found:
        return found
    wsl_path = Path("/usr/lib/wsl/lib/nvidia-smi")
    if wsl_path.is_file():
        return str(wsl_path)
    return None


class MonitorService:
    """Samples host CPU/RAM/swap/GPU/VRAM/disk/net/temps, PHANTOM services, VMs, and audit failures."""

    def __init__(
        self,
        svc: Services,
        *,
        history_maxlen: int = 3600,
        gpu_cache_ttl_s: float = 2.0,
        nvidia_smi_bin: str | None = None,
    ):
        self.svc = svc
        self.supervisor = Supervisor(svc.audit, svc.events)
        self.gpu_cache_ttl_s = max(1.0, float(gpu_cache_ttl_s))
        self._nvidia_smi = nvidia_smi_bin if nvidia_smi_bin is not None else _find_nvidia_smi()
        self._gpu_cache_ts: float = -1e9
        self._gpu_cache_val: tuple[dict[str, Any] | None, dict[str, Any] | None] = (None, None)
        self._history: deque[dict[str, Any]] = deque(maxlen=max(60, int(history_maxlen)))
        self._lock = threading.Lock()
        self._seq = 0

        # Prime non-blocking psutil CPU percent & I/O counters for accurate delta rates
        try:
            psutil.cpu_percent(interval=None)
        except Exception:
            pass
        self._last_io_mono = time.monotonic()
        self._last_disk_io = self._safe_disk_io()
        self._last_net_io = self._safe_net_io()

    @staticmethod
    def _safe_disk_io() -> Any:
        try:
            return psutil.disk_io_counters()
        except Exception:
            return None

    @staticmethod
    def _safe_net_io() -> Any:
        try:
            return psutil.net_io_counters()
        except Exception:
            return None

    def _sample_gpu(self) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        now = time.monotonic()
        if now - self._gpu_cache_ts < self.gpu_cache_ttl_s:
            return self._gpu_cache_val
        self._gpu_cache_ts = now
        if not self._nvidia_smi:
            self._gpu_cache_val = (None, None)
            return self._gpu_cache_val
        try:
            res = subprocess.run(
                [
                    self._nvidia_smi,
                    "--query-gpu=name,memory.total,memory.used,utilization.gpu,temperature.gpu",
                    "--format=csv,noheader,nounits",
                ],
                capture_output=True,
                text=True,
                timeout=1.5,
                check=False,
            )
            if res.returncode != 0 or not res.stdout.strip():
                self._gpu_cache_val = (None, None)
                return self._gpu_cache_val
            first = res.stdout.strip().splitlines()[0]
            parts = [p.strip() for p in first.split(",")]
            if len(parts) < 5:
                self._gpu_cache_val = (None, None)
                return self._gpu_cache_val
            name = parts[0]
            total_mb = float(parts[1]) if parts[1] not in ("N/A", "[N/A]") else 0.0
            used_mb = float(parts[2]) if parts[2] not in ("N/A", "[N/A]") else 0.0
            util_pct = float(parts[3]) if parts[3] not in ("N/A", "[N/A]") else 0.0
            temp_c = float(parts[4]) if parts[4] not in ("N/A", "[N/A]") else None
            gpu = {
                "available": True,
                "name": name,
                "util_pct": round(util_pct, 1),
                "temp_c": temp_c,
            }
            vram = {
                "total_mb": round(total_mb, 1),
                "used_mb": round(used_mb, 1),
                "free_mb": round(max(0.0, total_mb - used_mb), 1),
                "percent": round((used_mb / total_mb * 100.0) if total_mb > 0 else 0.0, 1),
            }
            self._gpu_cache_val = (gpu, vram)
        except Exception:
            self._gpu_cache_val = (None, None)
        return self._gpu_cache_val

    def _sample_temps(self, gpu_info: dict[str, Any] | None) -> dict[str, float]:
        temps: dict[str, float] = {}
        sensors_fn = getattr(psutil, "sensors_temperatures", None)
        if callable(sensors_fn):
            try:
                raw = sensors_fn() or {}
                for chip, entries in raw.items():
                    if entries:
                        cur = getattr(entries[0], "current", None)
                        if isinstance(cur, (int, float)):
                            temps[chip] = round(float(cur), 1)
            except Exception:
                pass
        if gpu_info and isinstance(gpu_info.get("temp_c"), (int, float)):
            temps["gpu"] = round(float(gpu_info["temp_c"]), 1)
        return temps

    def _sample_services(self) -> dict[str, dict[str, Any]]:
        services_health: dict[str, dict[str, Any]] = {}
        api_mods = self.svc.extra.get("api_modules", {})
        if isinstance(api_mods, dict):
            for mod_name, status in api_mods.items():
                services_health[mod_name] = {"ok": status == "ok", "detail": str(status)}
        for name, comp in self.svc.extra.items():
            if name in ("api_modules", "settings"):
                continue
            if hasattr(comp, "is_halted") and callable(comp.is_halted):
                halted = bool(comp.is_halted())
                services_health[name] = {"ok": not halted, "detail": "halted" if halted else "ok"}
            elif name not in services_health:
                services_health[name] = {"ok": True, "detail": "registered"}
        for sup_name, sup_st in self.supervisor.status().items():
            services_health[f"worker:{sup_name}"] = sup_st
        return services_health

    def _sample_subprocesses(self) -> dict[str, Any]:
        ex = self.svc.extra.get("executor")
        halted = bool(ex.is_halted()) if ex and hasattr(ex, "is_halted") else False
        procs_out: list[dict[str, Any]] = []
        if ex and hasattr(ex, "active_processes") and callable(ex.active_processes):
            try:
                raw = list(ex.active_processes())
                return {"count": len(raw), "halted": halted, "processes": raw}
            except Exception:
                pass
        try:
            children = psutil.Process(os.getpid()).children(recursive=True)
            for ch in children[:32]:
                try:
                    procs_out.append(
                        {
                            "pid": ch.pid,
                            "name": ch.name(),
                            "status": ch.status(),
                            "rss_mb": round(ch.memory_info().rss / (1024 * 1024), 2),
                        }
                    )
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
        except Exception:
            pass
        return {"count": len(procs_out), "halted": halted, "processes": procs_out}

    def _sample_inference(self) -> dict[str, Any]:
        gw = self.svc.extra.get("models")
        if gw is None:
            return {"available": False, "loaded_models": []}
        loaded: list[Any] = []
        for attr in ("cached_loaded_models", "loaded"):
            val = getattr(gw, attr, None)
            if callable(val):
                try:
                    res = val()
                    if not asyncio.iscoroutine(res):
                        loaded = list(res)
                except Exception:
                    pass
            elif isinstance(val, (list, tuple, set)):
                loaded = list(val)
        avail = bool(getattr(gw, "is_available", True))
        return {"available": avail, "loaded_models": loaded}

    def _sample_vms(self) -> list[dict[str, Any]]:
        lab = self.svc.extra.get("lab")
        if lab is None or not hasattr(lab, "list_vms"):
            return []
        try:
            return [
                {
                    "name": v["name"],
                    "state": v["state"],
                    "ip": v.get("ip"),
                    "backend": v.get("backend"),
                    "resources": v.get("resources", {}),
                }
                for v in lab.list_vms()
            ]
        except Exception:
            return []

    def _sample_failures(self, window_minutes: int = 15) -> dict[str, Any]:
        cutoff = (datetime.now(timezone.utc) - timedelta(minutes=window_minutes)).isoformat()
        try:
            rows = self.svc.db.query(
                """
                SELECT seq, ts, actor, action, subject
                FROM audit_log
                WHERE ts >= ?
                  AND (
                    action LIKE '%fail%'
                    OR action LIKE '%deny%'
                    OR action LIKE '%denied%'
                    OR action LIKE '%error%'
                    OR action IN ('service.down', 'service.exhausted', 'estop')
                  )
                ORDER BY seq DESC
                LIMIT 25
                """,
                (cutoff,),
            )
            count_row = self.svc.db.one(
                """
                SELECT COUNT(*) AS n
                FROM audit_log
                WHERE ts >= ?
                  AND (
                    action LIKE '%fail%'
                    OR action LIKE '%deny%'
                    OR action LIKE '%denied%'
                    OR action LIKE '%error%'
                    OR action IN ('service.down', 'service.exhausted', 'estop')
                  )
                """,
                (cutoff,),
            )
            total = int(count_row["n"]) if count_row else len(rows)
            return {
                "window_minutes": window_minutes,
                "count": total,
                "recent": [dict(r) for r in rows[:10]],
            }
        except Exception:
            return {"window_minutes": window_minutes, "count": 0, "recent": []}

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            now_dt = datetime.now(timezone.utc)
            ts_iso = now_dt.isoformat()
            epoch_s = now_dt.timestamp()
            mono_now = time.monotonic()
            dt = max(1e-3, mono_now - self._last_io_mono)

            cpu_pct = float(psutil.cpu_percent(interval=None))
            vm = psutil.virtual_memory()
            sw = psutil.swap_memory()

            getloadavg = getattr(os, "getloadavg", None)
            try:
                load_avg = [round(x, 2) for x in getloadavg()] if callable(getloadavg) else [0.0, 0.0, 0.0]
            except OSError:
                load_avg = [0.0, 0.0, 0.0]

            disk_target = self.svc.config.data_dir if self.svc.config.data_dir.exists() else Path.cwd()
            du = psutil.disk_usage(str(disk_target))

            cur_disk_io = self._safe_disk_io()
            read_bps = 0.0
            write_bps = 0.0
            if cur_disk_io is not None and self._last_disk_io is not None:
                read_bps = max(0.0, (cur_disk_io.read_bytes - self._last_disk_io.read_bytes) / dt)
                write_bps = max(0.0, (cur_disk_io.write_bytes - self._last_disk_io.write_bytes) / dt)
            self._last_disk_io = cur_disk_io

            cur_net_io = self._safe_net_io()
            rx_bps = 0.0
            tx_bps = 0.0
            bytes_recv = 0
            bytes_sent = 0
            if cur_net_io is not None:
                bytes_recv = int(cur_net_io.bytes_recv)
                bytes_sent = int(cur_net_io.bytes_sent)
                if self._last_net_io is not None:
                    rx_bps = max(0.0, (cur_net_io.bytes_recv - self._last_net_io.bytes_recv) / dt)
                    tx_bps = max(0.0, (cur_net_io.bytes_sent - self._last_net_io.bytes_sent) / dt)
            self._last_net_io = cur_net_io
            self._last_io_mono = mono_now

            gpu_info, vram_info = self._sample_gpu()
            temps = self._sample_temps(gpu_info)
            services_st = self._sample_services()
            subprocs = self._sample_subprocesses()
            inference = self._sample_inference()
            vms = self._sample_vms()
            failures = self._sample_failures()

            snap = {
                "ts": ts_iso,
                "cpu": {
                    "percent": round(cpu_pct, 1),
                    "cores_logical": psutil.cpu_count(logical=True) or 1,
                    "cores_physical": psutil.cpu_count(logical=False) or 1,
                    "load_avg": load_avg,
                },
                "ram": {
                    "total_mb": round(vm.total / (1024 * 1024), 1),
                    "used_mb": round(vm.used / (1024 * 1024), 1),
                    "available_mb": round(vm.available / (1024 * 1024), 1),
                    "percent": round(float(vm.percent), 1),
                },
                "swap": {
                    "total_mb": round(sw.total / (1024 * 1024), 1),
                    "used_mb": round(sw.used / (1024 * 1024), 1),
                    "percent": round(float(sw.percent), 1),
                },
                "gpu": gpu_info,
                "vram": vram_info,
                "temps": temps,
                "disk": {
                    "path": str(disk_target),
                    "total_gb": round(du.total / (1024 ** 3), 2),
                    "used_gb": round(du.used / (1024 ** 3), 2),
                    "free_gb": round(du.free / (1024 ** 3), 2),
                    "percent": round(float(du.percent), 1),
                    "read_bps": round(read_bps, 1),
                    "write_bps": round(write_bps, 1),
                },
                "net": {
                    "rx_bps": round(rx_bps, 1),
                    "tx_bps": round(tx_bps, 1),
                    "bytes_recv": bytes_recv,
                    "bytes_sent": bytes_sent,
                },
                "services": services_st,
                "subprocesses": subprocs,
                "inference": inference,
                "vms": vms,
                "failures": failures,
            }

            primary_temp = next(iter(temps.values()), None)
            point = {
                "ts": ts_iso,
                "epoch_s": epoch_s,
                "cpu_pct": snap["cpu"]["percent"],
                "ram_pct": snap["ram"]["percent"],
                "ram_used_mb": snap["ram"]["used_mb"],
                "swap_pct": snap["swap"]["percent"],
                "gpu_pct": gpu_info["util_pct"] if gpu_info else None,
                "vram_used_mb": vram_info["used_mb"] if vram_info else None,
                "temp_c": primary_temp,
                "disk_pct": snap["disk"]["percent"],
                "disk_read_bps": snap["disk"]["read_bps"],
                "disk_write_bps": snap["disk"]["write_bps"],
                "net_rx_bps": snap["net"]["rx_bps"],
                "net_tx_bps": snap["net"]["tx_bps"],
                "subprocesses": subprocs["count"],
                "vms_running": sum(1 for v in vms if v.get("state") == "running"),
                "failures": failures["count"],
            }
            self._history.append(point)
            return snap

    def get_history(self, metric: str = "cpu", minutes: int = 15) -> dict[str, Any]:
        key = _METRIC_ALIASES.get(metric)
        if not key:
            raise ValidationFailed(f"unsupported metric {metric!r}; valid metrics: {sorted(_METRIC_ALIASES)}")
        if minutes < 1 or minutes > 1440:
            raise ValidationFailed("minutes must be in [1, 1440]")
        if not self._history:
            self.snapshot()
        cutoff = time.time() - (minutes * 60)
        with self._lock:
            items = [p for p in self._history if p["epoch_s"] >= cutoff]
        if key == "all":
            points = [{k: v for k, v in p.items() if k != "epoch_s"} for p in items]
        else:
            points = [{"ts": p["ts"], "value": p.get(key)} for p in items]
        return {"metric": key, "minutes": minutes, "points": points}

    async def stream(self, interval_s: float = 1.0, max_events: int | None = None) -> AsyncIterator[dict[str, Any]]:
        count = 0
        delay = max(0.1, float(interval_s))
        while True:
            snap = await asyncio.to_thread(self.snapshot)
            self._seq += 1
            yield {
                "topic": "monitor.snapshot",
                "data": snap,
                "ts": snap["ts"],
                "seq": self._seq,
            }
            count += 1
            if max_events is not None and count >= max_events:
                return
            await asyncio.sleep(delay)


def build_monitor(svc: Services) -> MonitorService:
    existing = svc.extra.get("monitor")
    if isinstance(existing, MonitorService):
        return existing
    mon = MonitorService(svc)
    svc.register("monitor", mon)
    return mon
