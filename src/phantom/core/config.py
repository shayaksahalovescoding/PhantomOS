"""Configuration. File (YAML) + PHANTOM_* env overrides. Immutable once loaded."""
from __future__ import annotations

import os
import sys
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field

from .types import AutonomyLevel


def default_data_dir() -> Path:
    env = os.environ.get("PHANTOM_DATA_DIR")
    if env:
        return Path(env)
    if sys.platform == "win32":
        return Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "phantom"
    return Path(os.environ.get("XDG_DATA_HOME", str(Path.home() / ".local" / "share"))) / "phantom"


class PhantomConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    data_dir: Path = Field(default_factory=default_data_dir)
    api_host: str = "127.0.0.1"  # local-only by default
    api_port: int = 8765
    ollama_url: str = "http://127.0.0.1:11434"
    default_autonomy: AutonomyLevel = AutonomyLevel.LAB
    log_level: str = "INFO"
    # model scheduling
    vram_headroom_mb: int = 1024  # never plan to fill VRAM completely
    ram_headroom_mb: int = 2048
    model_keep_alive: str = "5m"
    # execution limits (hard ceilings; scope/tool profiles may only lower them)
    max_exec_timeout_s: int = 1800
    max_exec_output_bytes: int = 5_000_000
    max_exec_memory_mb: int = 4096
    max_concurrent_exec: int = 4
    # intelligence sync is opt-in; offline by default
    allow_online_sync: bool = False
    # executor socket (Unix path on Linux, named endpoint elsewhere)
    executor_socket: str | None = None

    @property
    def db_path(self) -> Path:
        return self.data_dir / "phantom.db"

    @property
    def token_path(self) -> Path:
        return self.data_dir / "api.token"

    @property
    def evidence_dir(self) -> Path:
        return self.data_dir / "evidence"

    @property
    def reports_dir(self) -> Path:
        return self.data_dir / "reports"

    @property
    def scopes_dir(self) -> Path:
        return self.data_dir / "scopes"

    @property
    def intel_dir(self) -> Path:
        return self.data_dir / "intel"

    @property
    def backups_dir(self) -> Path:
        return self.data_dir / "backups"

    @property
    def workdir(self) -> Path:
        return self.data_dir / "work"

    def ensure_dirs(self) -> None:
        for d in (self.data_dir, self.evidence_dir, self.reports_dir, self.scopes_dir, self.intel_dir, self.backups_dir, self.workdir):
            d.mkdir(parents=True, exist_ok=True)


def load_config(path: Path | str | None = None, **overrides: object) -> PhantomConfig:
    data: dict = {}
    cfg_path = Path(path) if path else Path(os.environ.get("PHANTOM_CONFIG", "/etc/phantom/phantom.yaml"))
    if cfg_path.is_file():
        data.update(yaml.safe_load(cfg_path.read_text(encoding="utf-8")) or {})
    for key in PhantomConfig.model_fields:
        env = os.environ.get(f"PHANTOM_{key.upper()}")
        if env is not None:
            data[key] = env
    data.update(overrides)
    return PhantomConfig(**data)
