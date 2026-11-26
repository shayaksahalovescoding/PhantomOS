"""PHANTOM local AI model runtime: Ollama client, capability registry, VRAM scheduler, role router."""
from __future__ import annotations

from .api import make_router
from .client import GGUF_MAGIC, OllamaClient, is_cloud_model, parse_show_metadata, validate_gguf_file
from .registry import LoadedModelState, ModelRecord, ModelRegistry, parse_parameter_count
from .resources import GpuSnapshot, RamSnapshot, ResourceMonitor, ResourceSnapshot, parse_nvidia_smi_csv
from .router import ModelRouter, build_model_router, validate_json_schema, wrap_untrusted
from .scheduler import FootprintEstimate, ModelScheduler, PlacementMode, PlacementPlan, estimate_footprint

__all__ = [
    "FootprintEstimate",
    "GGUF_MAGIC",
    "GpuSnapshot",
    "LoadedModelState",
    "ModelRecord",
    "ModelRegistry",
    "ModelRouter",
    "ModelScheduler",
    "OllamaClient",
    "PlacementMode",
    "PlacementPlan",
    "RamSnapshot",
    "ResourceMonitor",
    "ResourceSnapshot",
    "build_model_router",
    "estimate_footprint",
    "is_cloud_model",
    "make_router",
    "parse_nvidia_smi_csv",
    "parse_parameter_count",
    "parse_show_metadata",
    "validate_gguf_file",
    "validate_json_schema",
    "wrap_untrusted",
]
