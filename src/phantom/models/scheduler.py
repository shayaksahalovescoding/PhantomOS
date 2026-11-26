"""VRAM/RAM-aware model scheduler with LRU eviction, co-resident embeddings, and candidate fallback."""
from __future__ import annotations

import asyncio
import logging
import math
import time
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from typing import Any, TypeVar

from ..core.config import PhantomConfig
from ..core.errors import ModelUnavailable
from ..core.events import EventBus
from ..core.types import ModelRole, StrEnum
from .registry import LoadedModelState, ModelRecord, ModelRegistry
from .resources import ResourceMonitor, ResourceSnapshot

log = logging.getLogger(__name__)
T = TypeVar("T")

_SMALL_EMBEDDING_MAX_MB = 1024
_MIN_PARTIAL_GPU_MB = 512
_DEFAULT_LAYERS_FALLBACK = 32

_ROLE_DEFAULT_CTX: dict[ModelRole, int] = {
    ModelRole.EMBEDDING: 2048,
    ModelRole.FAST: 4096,
    ModelRole.COMMAND: 4096,
    ModelRole.CODE: 8192,
    ModelRole.REASONING: 8192,
    ModelRole.RESEARCH: 16384,
}


class PlacementMode(StrEnum):
    FULL_GPU = "full_gpu"
    PARTIAL_GPU = "partial_gpu"
    CPU_ONLY = "cpu_only"


@dataclass(frozen=True)
class FootprintEstimate:
    weights_mb: int
    kv_cache_mb: int
    total_mb: int
    num_ctx: int


@dataclass(frozen=True)
class PlacementPlan:
    model: str
    mode: PlacementMode
    num_ctx: int
    num_gpu: int | None
    footprint: FootprintEstimate
    evicted: tuple[str, ...] = field(default_factory=tuple)
    usable_vram_mb: int = 0
    usable_ram_mb: int = 0

    def to_ollama_options(
        self,
        *,
        temperature: float | None = None,
        num_predict: int | None = None,
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        opts: dict[str, Any] = {"num_ctx": self.num_ctx}
        if self.mode == PlacementMode.CPU_ONLY:
            opts["num_gpu"] = 0
        elif self.mode == PlacementMode.PARTIAL_GPU and self.num_gpu is not None:
            opts["num_gpu"] = self.num_gpu
        # For FULL_GPU, omitting num_gpu lets Ollama offload 100% of layers + output head cleanly
        if temperature is not None:
            opts["temperature"] = temperature
        if num_predict is not None:
            opts["num_predict"] = num_predict
        if extra:
            opts.update(extra)
        return opts


def default_ctx_for_role(role: ModelRole, model_max_ctx: int) -> int:
    target = _ROLE_DEFAULT_CTX.get(role, 8192)
    if model_max_ctx > 0:
        return max(512, min(target, model_max_ctx))
    return target


def estimate_footprint(model: ModelRecord, num_ctx: int) -> FootprintEstimate:
    """Estimate runtime memory (weights + KV cache + compute buffer) in MiB."""
    ctx = max(512, min(num_ctx, model.context_length)) if model.context_length > 0 else max(512, num_ctx)
    if model.size_bytes > 0:
        weights_mb = int(math.ceil((model.size_bytes / (1024 * 1024)) * 1.06))
    elif model.parameter_count > 0:
        weights_mb = int(math.ceil((model.parameter_count * 0.60) / (1024 * 1024)))
    else:
        weights_mb = 2048

    if model.is_embedding:
        kv_cache_mb = max(32, int(round((ctx / 2048.0) * 32.0)))
    else:
        params_b = (
            max(1.0, model.parameter_count / 1_000_000_000.0)
            if model.parameter_count > 0
            else max(1.0, weights_mb / 600.0)
        )
        kv_per_1k_mb = max(24.0, min(160.0, 6.0 * params_b))
        kv_cache_mb = max(64, int(round((ctx / 1024.0) * kv_per_1k_mb)))

    return FootprintEstimate(
        weights_mb=weights_mb,
        kv_cache_mb=kv_cache_mb,
        total_mb=weights_mb + kv_cache_mb,
        num_ctx=ctx,
    )


class ModelScheduler:
    """Coordinates VRAM/RAM placement, LRU eviction, embedding co-residency, and concurrency."""

    def __init__(
        self,
        *,
        config: PhantomConfig,
        client: Any,
        registry: ModelRegistry,
        resources: ResourceMonitor,
        events: EventBus | None = None,
        max_concurrency: int = 2,
    ) -> None:
        self.config = config
        self.client = client
        self.registry = registry
        self.resources = resources
        self.events = events
        self._transition_lock = asyncio.Lock()
        self._semaphore = asyncio.Semaphore(max(1, int(max_concurrency)))
        self._last_used: dict[str, float] = {}

    def touch(self, model_name: str) -> None:
        self._last_used[model_name] = time.monotonic()

    def last_used(self, model_name: str) -> float:
        return self._last_used.get(model_name, 0.0)

    def _is_small_embedding(self, loaded: LoadedModelState) -> bool:
        rec = self.registry.get(loaded.name, include_cloud=True, only_present=False)
        is_emb = (rec is not None and rec.is_embedding) or ("embed" in loaded.name.lower())
        vram_or_size = loaded.vram_mb if loaded.vram_mb > 0 else loaded.size_mb
        return is_emb and vram_or_size <= _SMALL_EMBEDDING_MAX_MB

    def compute_plan(
        self,
        model: ModelRecord,
        *,
        role: ModelRole,
        snap: ResourceSnapshot,
        loaded: Sequence[LoadedModelState],
        requested_ctx: int | None = None,
    ) -> PlacementPlan | None:
        """Pure placement & eviction planner. Returns ``None`` if total memory cannot hold ``model``."""
        target_ctx = requested_ctx if requested_ctx is not None else default_ctx_for_role(role, model.context_length)
        fp = estimate_footprint(model, target_ctx)

        usable_ram_mb = max(0, snap.ram.free_mb - self.config.ram_headroom_mb)
        loaded_by_name = {m.name: m for m in loaded}
        already = loaded_by_name.get(model.name)

        # Account for RAM already occupied by the model if resident in CPU RAM
        if already is not None and already.size_mb > already.vram_mb:
            usable_ram_mb += max(0, already.size_mb - already.vram_mb)

        if snap.gpu is None:
            if fp.total_mb > usable_ram_mb:
                return None
            return PlacementPlan(
                model=model.name,
                mode=PlacementMode.CPU_ONLY,
                num_ctx=fp.num_ctx,
                num_gpu=0,
                footprint=fp,
                evicted=(),
                usable_vram_mb=0,
                usable_ram_mb=usable_ram_mb,
            )

        base_usable_vram = max(0, snap.gpu.vram_free_mb - self.config.vram_headroom_mb)
        if already is not None:
            # Target model is already resident; include its own VRAM allocation in available budget
            avail_vram = base_usable_vram + already.vram_mb
            if avail_vram >= fp.total_mb or already.vram_mb > 0:
                mode = PlacementMode.FULL_GPU if avail_vram >= fp.total_mb else PlacementMode.PARTIAL_GPU
                num_gpu = None
                if mode == PlacementMode.PARTIAL_GPU:
                    layers = model.block_count if model.block_count > 0 else _DEFAULT_LAYERS_FALLBACK
                    frac = max(0.05, min(0.95, avail_vram / max(1, fp.total_mb)))
                    num_gpu = max(1, min(layers - 1, int(layers * frac)))
                return PlacementPlan(
                    model=model.name,
                    mode=mode,
                    num_ctx=fp.num_ctx,
                    num_gpu=num_gpu,
                    footprint=fp,
                    evicted=(),
                    usable_vram_mb=avail_vram,
                    usable_ram_mb=usable_ram_mb,
                )

        # Partition other resident VRAM models into LRU primary models vs protected small embeddings
        others = [m for m in loaded if m.name != model.name and m.vram_mb > 0]
        primary_evictable = sorted(
            [m for m in others if not self._is_small_embedding(m)],
            key=lambda m: (self._last_used.get(m.name, 0.0), m.name),
        )
        protected_embeddings = sorted(
            [m for m in others if self._is_small_embedding(m)],
            key=lambda m: (self._last_used.get(m.name, 0.0), m.name),
        )

        avail_vram = base_usable_vram
        evict_names: list[str] = []

        if avail_vram < fp.total_mb:
            # Evict LRU non-embedding models first
            for cand in primary_evictable:
                evict_names.append(cand.name)
                avail_vram += cand.vram_mb
                if avail_vram >= fp.total_mb:
                    break

        if avail_vram < fp.total_mb and protected_embeddings:
            # Only evict small co-resident embedding models if doing so unlocks FULL_GPU or minimum partial VRAM
            potential_embed_vram = sum(m.vram_mb for m in protected_embeddings)
            if (avail_vram + potential_embed_vram) >= fp.total_mb or avail_vram < _MIN_PARTIAL_GPU_MB:
                for cand in protected_embeddings:
                    evict_names.append(cand.name)
                    avail_vram += cand.vram_mb
                    if avail_vram >= fp.total_mb:
                        break

        # 1) Full GPU placement
        if avail_vram >= fp.total_mb:
            return PlacementPlan(
                model=model.name,
                mode=PlacementMode.FULL_GPU,
                num_ctx=fp.num_ctx,
                num_gpu=None,
                footprint=fp,
                evicted=tuple(evict_names),
                usable_vram_mb=avail_vram,
                usable_ram_mb=usable_ram_mb,
            )

        # 2) Partial GPU + System RAM offload
        if avail_vram >= _MIN_PARTIAL_GPU_MB:
            gpu_portion_mb = min(fp.total_mb, avail_vram)
            cpu_spill_mb = fp.total_mb - gpu_portion_mb
            if cpu_spill_mb <= usable_ram_mb:
                layers = model.block_count if model.block_count > 0 else _DEFAULT_LAYERS_FALLBACK
                frac = max(0.05, min(0.95, gpu_portion_mb / max(1, fp.total_mb)))
                num_gpu = max(1, min(max(1, layers - 1), int(layers * frac)))
                return PlacementPlan(
                    model=model.name,
                    mode=PlacementMode.PARTIAL_GPU,
                    num_ctx=fp.num_ctx,
                    num_gpu=num_gpu,
                    footprint=fp,
                    evicted=tuple(evict_names),
                    usable_vram_mb=avail_vram,
                    usable_ram_mb=usable_ram_mb,
                )

        # 3) CPU-only fallback when VRAM is exhausted but system RAM can hold the model
        if fp.total_mb <= usable_ram_mb:
            return PlacementPlan(
                model=model.name,
                mode=PlacementMode.CPU_ONLY,
                num_ctx=fp.num_ctx,
                num_gpu=0,
                footprint=fp,
                evicted=(),  # no need to evict GPU models if running strictly on CPU
                usable_vram_mb=base_usable_vram,
                usable_ram_mb=usable_ram_mb,
            )

        return None

    async def prepare_model(
        self,
        model: ModelRecord,
        *,
        role: ModelRole,
        requested_ctx: int | None = None,
    ) -> PlacementPlan | None:
        """Serialize transition, inspect VRAM/RAM + `/api/ps`, evict LRU models if required, return plan."""
        async with self._transition_lock:
            snap = await self.resources.async_snapshot()
            loaded = await self.client.ps()
            plan = self.compute_plan(
                model,
                role=role,
                snap=snap,
                loaded=loaded,
                requested_ctx=requested_ctx,
            )
            if plan is None:
                return None

            for victim in plan.evicted:
                rec = self.registry.get(victim, include_cloud=True, only_present=False)
                is_emb = rec.is_embedding if rec is not None else ("embed" in victim.lower())
                try:
                    await self.client.unload(victim, is_embedding=is_emb)
                    self._last_used.pop(victim, None)
                    if self.events is not None:
                        self.events.publish("model.evicted", model=victim, for_model=model.name)
                except Exception as exc:
                    log.warning("failed to evict model %s before loading %s: %s", victim, model.name, exc)

            if plan.evicted:
                self.resources.invalidate_cache()

            if self.events is not None:
                self.events.publish(
                    "model.scheduled",
                    model=model.name,
                    role=role.value,
                    mode=plan.mode.value,
                    num_ctx=plan.num_ctx,
                    num_gpu=plan.num_gpu,
                    evicted=list(plan.evicted),
                )
            return plan

    async def execute_with_fallback(
        self,
        candidates: Sequence[ModelRecord],
        fn: Callable[[ModelRecord, PlacementPlan], Awaitable[T]],
        *,
        role: ModelRole,
        requested_ctx: int | None = None,
    ) -> tuple[ModelRecord, PlacementPlan, T]:
        """Execute ``fn`` on the highest-ranked feasible candidate, falling back on memory/model failures."""
        if not candidates:
            raise ModelUnavailable(f"no local models available for role '{role.value}'")

        errors: list[str] = []
        for candidate in candidates:
            plan = await self.prepare_model(candidate, role=role, requested_ctx=requested_ctx)
            if plan is None:
                errors.append(f"{candidate.name}: insufficient VRAM+RAM for {candidate.size_mb}MB model")
                continue

            t0 = time.perf_counter()
            try:
                async with self._semaphore:
                    result = await fn(candidate, plan)
                self.touch(candidate.name)
                return candidate, plan, result
            except ModelUnavailable as exc:
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                self.registry.record_inference(candidate.name, latency_ms=elapsed_ms, ok=False)
                errors.append(f"{candidate.name}: {exc}")
                # If Ollama daemon itself is unreachable, fail fast instead of trying remaining candidates
                if not await self.client.available():
                    raise ModelUnavailable(f"Ollama runtime is unreachable: {exc}") from exc
                try:
                    await self.client.unload(candidate.name, is_embedding=candidate.is_embedding)
                except Exception:
                    pass
                continue

        raise ModelUnavailable(
            f"all model candidates failed for role '{role.value}': {'; '.join(errors)}"
        )
