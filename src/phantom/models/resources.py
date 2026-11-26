"""Host GPU (VRAM) and system RAM telemetry for local model scheduling."""
from __future__ import annotations

import asyncio
import subprocess
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import psutil

_NVIDIA_SMI_ARGV = [
    "nvidia-smi",
    "--query-gpu=name,memory.total,memory.used,memory.free,utilization.gpu,temperature.gpu",
    "--format=csv,noheader,nounits",
]


@dataclass(frozen=True)
class GpuSnapshot:
    name: str
    vram_total_mb: int
    vram_used_mb: int
    vram_free_mb: int
    util_pct: float
    temp_c: float

    def to_api_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "vram_total_mb": self.vram_total_mb,
            "vram_used_mb": self.vram_used_mb,
            "vram_free_mb": self.vram_free_mb,
            "util_pct": self.util_pct,
            "temp_c": self.temp_c,
        }


@dataclass(frozen=True)
class RamSnapshot:
    total_mb: int
    used_mb: int
    free_mb: int
    util_pct: float

    def to_api_dict(self) -> dict[str, Any]:
        return {
            "total_mb": self.total_mb,
            "used_mb": self.used_mb,
            "free_mb": self.free_mb,
            "util_pct": self.util_pct,
        }


@dataclass(frozen=True)
class ResourceSnapshot:
    gpu: GpuSnapshot | None
    ram: RamSnapshot
    captured_at: float


def _parse_float(raw: str, default: float = 0.0) -> float:
    val = raw.strip()
    if not val or val.upper() in {"[N/A]", "N/A", "[NOT SUPPORTED]"}:
        return default
    try:
        return float(val)
    except ValueError:
        return default


def _parse_int(raw: str, default: int = 0) -> int:
    return int(round(_parse_float(raw, float(default))))


def parse_nvidia_smi_csv(output: str) -> GpuSnapshot | None:
    """Parse ``nvidia-smi`` CSV output. Selects the GPU with the most free VRAM if multi-GPU."""
    candidates: list[GpuSnapshot] = []
    for line in output.splitlines():
        line = line.strip()
        if not line:
            continue
        parts = [p.strip() for p in line.split(",")]
        if len(parts) < 6:
            continue
        # GPU names never contain commas in standard NVIDIA SKUs, but guard extra splits just in case
        name = ", ".join(parts[:-5]).strip()
        total_mb = _parse_int(parts[-5], 0)
        used_mb = _parse_int(parts[-4], 0)
        free_mb = _parse_int(parts[-3], max(0, total_mb - used_mb))
        util_pct = round(_parse_float(parts[-2], 0.0), 1)
        temp_c = round(_parse_float(parts[-1], 0.0), 1)
        if total_mb <= 0 or not name:
            continue
        candidates.append(
            GpuSnapshot(
                name=name,
                vram_total_mb=total_mb,
                vram_used_mb=used_mb,
                vram_free_mb=free_mb,
                util_pct=util_pct,
                temp_c=temp_c,
            )
        )
    if not candidates:
        return None
    return max(candidates, key=lambda g: (g.vram_free_mb, g.vram_total_mb))


def _default_gpu_runner() -> str | None:
    try:
        proc = subprocess.run(
            _NVIDIA_SMI_ARGV,
            capture_output=True,
            text=True,
            timeout=3.0,
            check=False,
        )
    except (FileNotFoundError, subprocess.SubprocessError, OSError):
        return None
    if proc.returncode != 0 or not proc.stdout:
        return None
    return proc.stdout


def _default_ram_probe() -> RamSnapshot:
    vm = psutil.virtual_memory()
    mib = 1024 * 1024
    return RamSnapshot(
        total_mb=int(vm.total // mib),
        used_mb=int((vm.total - vm.available) // mib),
        free_mb=int(vm.available // mib),
        util_pct=round(float(vm.percent), 1),
    )


class ResourceMonitor:
    """Queries NVIDIA GPU VRAM via ``nvidia-smi`` (cached >=1s) and host RAM via ``psutil``."""

    def __init__(
        self,
        *,
        cache_ttl_s: float = 1.5,
        gpu_runner: Callable[[], str | None] | None = None,
        ram_probe: Callable[[], RamSnapshot] | None = None,
    ) -> None:
        self.cache_ttl_s = max(1.0, float(cache_ttl_s))
        self._gpu_runner = gpu_runner or _default_gpu_runner
        self._ram_probe = ram_probe or _default_ram_probe
        self._lock = threading.Lock()
        self._cached_gpu: GpuSnapshot | None = None
        self._cached_gpu_at: float = -1e9

    def invalidate_cache(self) -> None:
        with self._lock:
            self._cached_gpu_at = -1e9

    def query_gpu(self, *, force: bool = False) -> GpuSnapshot | None:
        now = time.monotonic()
        with self._lock:
            if not force and (now - self._cached_gpu_at) < self.cache_ttl_s:
                return self._cached_gpu
        raw = self._gpu_runner()
        gpu = parse_nvidia_smi_csv(raw) if raw else None
        now = time.monotonic()
        with self._lock:
            self._cached_gpu = gpu
            self._cached_gpu_at = now
        return gpu

    def query_ram(self) -> RamSnapshot:
        return self._ram_probe()

    def snapshot(self, *, force_gpu: bool = False) -> ResourceSnapshot:
        gpu = self.query_gpu(force=force_gpu)
        ram = self.query_ram()
        return ResourceSnapshot(gpu=gpu, ram=ram, captured_at=time.monotonic())

    async def async_snapshot(self, *, force_gpu: bool = False) -> ResourceSnapshot:
        now = time.monotonic()
        with self._lock:
            fresh = not force_gpu and (now - self._cached_gpu_at) < self.cache_ttl_s
            cached_gpu = self._cached_gpu
        if fresh:
            return ResourceSnapshot(gpu=cached_gpu, ram=self.query_ram(), captured_at=now)
        return await asyncio.to_thread(self.snapshot, force_gpu=force_gpu)
