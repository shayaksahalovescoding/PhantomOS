"""Local text-to-speech (TTS) wrappers for `piper` and `espeak-ng`.

Never uses a shell; always inserts `--` or stdin delivery so untrusted text cannot
inject command-line flags into local speech binaries.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Protocol, runtime_checkable


def _sanitize_speech_text(text: str, max_chars: int = 600) -> str:
    cleaned = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]+", " ", text or "").strip()
    if len(cleaned) > max_chars:
        cleaned = cleaned[:max_chars].rsplit(" ", 1)[0] + "..."
    return cleaned


@runtime_checkable
class TtsEngine(Protocol):
    """Local text-to-speech engine contract."""

    name: str

    def available(self) -> bool: ...

    def status(self) -> dict[str, Any]: ...

    def synthesize_wav(self, text: str, out_path: Path) -> Path: ...

    def speak(self, text: str) -> bool: ...


class PiperTts:
    """High-quality local neural TTS via the `piper` CLI."""

    def __init__(
        self,
        data_dir: Path | None = None,
        binary: str | None = None,
        model_path: Path | str | None = None,
        timeout_s: int = 20,
    ):
        self.name = "piper"
        self.data_dir = Path(data_dir) if data_dir else None
        self.timeout_s = timeout_s
        self._explicit_binary = binary or os.environ.get("PHANTOM_PIPER_BIN")
        self._explicit_model = Path(m) if (m := (model_path or os.environ.get("PHANTOM_PIPER_MODEL"))) else None

    def resolve_binary(self) -> str | None:
        if self._explicit_binary:
            if Path(self._explicit_binary).is_file():
                return str(Path(self._explicit_binary))
            return shutil.which(self._explicit_binary)
        return shutil.which("piper")

    def resolve_model(self) -> Path | None:
        if self._explicit_model:
            return self._explicit_model if self._explicit_model.is_file() else None
        search_dirs: list[Path] = []
        if self.data_dir is not None:
            search_dirs.append(self.data_dir / "voice")
            search_dirs.append(self.data_dir / "models" / "piper")
        search_dirs.extend(
            [
                Path("/usr/share/piper-voices"),
                Path("/opt/phantom/models/piper"),
            ]
        )
        for d in search_dirs:
            if not d.is_dir():
                continue
            models = sorted(d.rglob("*.onnx"))
            if models:
                return models[0]
        return None

    def available(self) -> bool:
        return self.resolve_binary() is not None and self.resolve_model() is not None

    def status(self) -> dict[str, Any]:
        binary = self.resolve_binary()
        model = self.resolve_model()
        ok = binary is not None and model is not None
        if ok:
            detail = f"ready ({Path(binary).name}, voice={model.name})"
        elif binary is None:
            detail = "piper binary not installed"
        else:
            detail = "piper found but no local .onnx voice model present"
        return {
            "engine": self.name,
            "available": ok,
            "binary": binary,
            "model": str(model) if model else None,
            "detail": detail,
        }

    def synthesize_wav(self, text: str, out_path: Path) -> Path:
        binary = self.resolve_binary()
        model = self.resolve_model()
        if not binary or not model:
            raise RuntimeError(f"piper unavailable: {self.status()['detail']}")
        cleaned = _sanitize_speech_text(text)
        out = Path(out_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        proc = subprocess.run(
            [binary, "--model", str(model), "--output_file", str(out)],
            input=cleaned,
            check=False,
            capture_output=True,
            text=True,
            timeout=self.timeout_s,
        )
        if proc.returncode != 0 or not out.is_file():
            err = (proc.stderr or proc.stdout or "").strip()
            raise RuntimeError(f"piper synthesis failed (exit {proc.returncode}): {err[:240]}")
        return out

    def speak(self, text: str) -> bool:
        aplay = shutil.which("aplay") or shutil.which("pw-play")
        if not aplay or not self.available():
            return False
        import tempfile

        with tempfile.TemporaryDirectory(prefix="phantom_tts_") as td:
            wav = self.synthesize_wav(text, Path(td) / "out.wav")
            proc = subprocess.run([aplay, "--", str(wav)], check=False, capture_output=True, timeout=self.timeout_s)
            return proc.returncode == 0


class EspeakTts:
    """Lightweight offline fallback TTS via `espeak-ng`."""

    CANDIDATES = ("espeak-ng", "espeak")

    def __init__(self, binary: str | None = None, voice: str = "en", speed_wpm: int = 175, timeout_s: int = 15):
        self.name = "espeak-ng"
        self._explicit_binary = binary or os.environ.get("PHANTOM_ESPEAK_BIN")
        self.voice = voice
        self.speed_wpm = speed_wpm
        self.timeout_s = timeout_s

    def resolve_binary(self) -> str | None:
        if self._explicit_binary:
            if Path(self._explicit_binary).is_file():
                return str(Path(self._explicit_binary))
            return shutil.which(self._explicit_binary)
        for cand in self.CANDIDATES:
            found = shutil.which(cand)
            if found:
                return found
        return None

    def version(self) -> str | None:
        binary = self.resolve_binary()
        if not binary:
            return None
        try:
            proc = subprocess.run(
                [binary, "--version"],
                check=False,
                capture_output=True,
                text=True,
                timeout=5,
            )
            if proc.returncode == 0:
                first = (proc.stdout or proc.stderr or "").strip().splitlines()
                return first[0].strip() if first else "unknown"
        except Exception:
            return None
        return None

    def available(self) -> bool:
        return self.resolve_binary() is not None

    def status(self) -> dict[str, Any]:
        binary = self.resolve_binary()
        ver = self.version() if binary else None
        ok = binary is not None
        return {
            "engine": self.name,
            "available": ok,
            "binary": binary,
            "version": ver,
            "detail": ver or ("ready" if ok else "espeak-ng binary not installed"),
        }

    def synthesize_wav(self, text: str, out_path: Path) -> Path:
        binary = self.resolve_binary()
        if not binary:
            raise RuntimeError("espeak-ng is not installed")
        cleaned = _sanitize_speech_text(text) or "ready"
        out = Path(out_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        argv = [
            binary,
            "-v",
            self.voice,
            "-s",
            str(self.speed_wpm),
            "-w",
            str(out),
            "--",
            cleaned,
        ]
        proc = subprocess.run(argv, check=False, capture_output=True, text=True, timeout=self.timeout_s)
        if proc.returncode != 0 or not out.is_file():
            err = (proc.stderr or proc.stdout or "").strip()
            raise RuntimeError(f"espeak-ng synthesis failed (exit {proc.returncode}): {err[:240]}")
        return out

    def speak(self, text: str) -> bool:
        binary = self.resolve_binary()
        if not binary:
            return False
        cleaned = _sanitize_speech_text(text)
        if not cleaned:
            return False
        proc = subprocess.run(
            [binary, "-v", self.voice, "-s", str(self.speed_wpm), "--", cleaned],
            check=False,
            capture_output=True,
            text=True,
            timeout=self.timeout_s,
        )
        return proc.returncode == 0


def discover_tts_engine(data_dir: Path | None = None) -> TtsEngine:
    piper = PiperTts(data_dir=data_dir)
    if piper.available():
        return piper
    espeak = EspeakTts()
    if espeak.available():
        return espeak
    return espeak
