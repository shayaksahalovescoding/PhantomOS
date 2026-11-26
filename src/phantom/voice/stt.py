"""Local speech-to-text (STT) engines and audio capture protocol for PHANTOM Voice.

All transcription runs strictly on the local host. Audio capture and transcription
are injectable via Protocols so push-to-talk works deterministically in headless tests
and on air-gapped workstations with whisper.cpp (`whisper-cli`).
"""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import Any, Protocol, runtime_checkable


@runtime_checkable
class AudioSource(Protocol):
    """Captures a single push-to-talk utterance to a local 16 kHz mono WAV file."""

    def record_wav(self, dest: Path, max_seconds: float = 8.0) -> Path: ...


@runtime_checkable
class SttEngine(Protocol):
    """Local speech-to-text engine contract."""

    name: str

    def available(self) -> bool: ...

    def status(self) -> dict[str, Any]: ...

    def transcribe(self, audio_path: Path) -> str: ...


class FileAudioSource:
    """Deterministic AudioSource backed by an existing WAV file (used in tests and file-PTT)."""

    def __init__(self, source_wav: Path):
        self.source_wav = Path(source_wav)

    def record_wav(self, dest: Path, max_seconds: float = 8.0) -> Path:
        del max_seconds
        if not self.source_wav.is_file():
            raise FileNotFoundError(f"audio source file not found: {self.source_wav}")
        if self.source_wav.resolve() != dest.resolve():
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(self.source_wav, dest)
        return dest


class AlsaAudioSource:
    """Local Linux push-to-talk recorder using `arecord` or `pw-record` (no shell)."""

    CANDIDATES = ("pw-record", "arecord")

    def __init__(self, binary: str | None = None):
        self.binary = binary or self._discover()

    @classmethod
    def _discover(cls) -> str | None:
        for cand in cls.CANDIDATES:
            found = shutil.which(cand)
            if found:
                return found
        return None

    def available(self) -> bool:
        return self.binary is not None

    def record_wav(self, dest: Path, max_seconds: float = 8.0) -> Path:
        if not self.binary:
            raise RuntimeError("No local audio recorder (`pw-record` or `arecord`) found on PATH")
        dest.parent.mkdir(parents=True, exist_ok=True)
        secs = max(1, min(int(round(max_seconds)), 30))
        exe_name = Path(self.binary).name.lower()
        if "arecord" in exe_name:
            argv = [self.binary, "-q", "-f", "S16_LE", "-r", "16000", "-c", "1", "-d", str(secs), "--", str(dest)]
            subprocess.run(argv, check=True, capture_output=True, text=True, timeout=secs + 5)
        else:
            # pw-record exits on timeout cleanly after capturing requested duration
            argv = [self.binary, "--rate", "16000", "--channels", "1", "--", str(dest)]
            try:
                subprocess.run(argv, check=False, capture_output=True, text=True, timeout=secs)
            except subprocess.TimeoutExpired:
                pass
        if not dest.is_file():
            raise RuntimeError("Audio capture produced no WAV output")
        return dest


class WhisperCliStt:
    """Local `whisper-cli` / `whisper.cpp` command-line wrapper (strictly offline, no shell)."""

    BINARY_CANDIDATES = ("whisper-cli", "whisper-cpp")
    DEFAULT_MODEL_NAMES = (
        "ggml-base.en.bin",
        "ggml-small.en.bin",
        "ggml-tiny.en.bin",
        "ggml-base.bin",
    )

    def __init__(
        self,
        data_dir: Path | None = None,
        binary: str | None = None,
        model_path: Path | str | None = None,
        timeout_s: int = 30,
    ):
        self.name = "whisper-cli"
        self.data_dir = Path(data_dir) if data_dir else None
        self.timeout_s = timeout_s
        self._explicit_binary = binary or os.environ.get("PHANTOM_WHISPER_BIN")
        self._explicit_model = Path(m) if (m := (model_path or os.environ.get("PHANTOM_WHISPER_MODEL"))) else None

    def resolve_binary(self) -> str | None:
        if self._explicit_binary:
            if Path(self._explicit_binary).is_file():
                return str(Path(self._explicit_binary))
            return shutil.which(self._explicit_binary)
        for cand in self.BINARY_CANDIDATES:
            found = shutil.which(cand)
            if found:
                return found
        return None

    def resolve_model(self) -> Path | None:
        if self._explicit_model:
            return self._explicit_model if self._explicit_model.is_file() else None
        search_dirs: list[Path] = []
        if self.data_dir is not None:
            search_dirs.append(self.data_dir / "voice")
            search_dirs.append(self.data_dir / "models" / "whisper")
        search_dirs.extend(
            [
                Path("/usr/share/whisper.cpp/models"),
                Path("/usr/local/share/whisper.cpp/models"),
                Path("/opt/phantom/models/whisper"),
            ]
        )
        for d in search_dirs:
            if not d.is_dir():
                continue
            for name in self.DEFAULT_MODEL_NAMES:
                candidate = d / name
                if candidate.is_file():
                    return candidate
            bins = sorted(d.glob("ggml-*.bin"))
            if bins:
                return bins[0]
        return None

    def available(self) -> bool:
        return self.resolve_binary() is not None and self.resolve_model() is not None

    def status(self) -> dict[str, Any]:
        binary = self.resolve_binary()
        model = self.resolve_model()
        ok = binary is not None and model is not None
        if ok:
            detail = f"ready ({Path(binary).name}, model={model.name})"
        elif binary is None:
            detail = "whisper-cli binary not installed"
        else:
            detail = "whisper-cli found but no local ggml model file present"
        return {
            "engine": self.name,
            "available": ok,
            "binary": binary,
            "model": str(model) if model else None,
            "detail": detail,
        }

    def transcribe(self, audio_path: Path) -> str:
        wav = Path(audio_path)
        if not wav.is_file():
            raise FileNotFoundError(f"audio file not found: {wav}")
        binary = self.resolve_binary()
        model = self.resolve_model()
        if not binary or not model:
            raise RuntimeError(f"STT unavailable: {self.status()['detail']}")
        argv = [
            binary,
            "-m",
            str(model),
            "-nt",  # no timestamps in transcript output
            "-np",  # no progress diagnostics on stdout
            "-f",
            str(wav),
        ]
        proc = subprocess.run(
            argv,
            check=False,
            capture_output=True,
            text=True,
            timeout=self.timeout_s,
        )
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or "").strip()
            raise RuntimeError(f"whisper-cli failed (exit {proc.returncode}): {err[:240]}")
        lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
        return " ".join(lines).strip()


def discover_stt_engine(data_dir: Path | None = None) -> SttEngine:
    return WhisperCliStt(data_dir=data_dir)
