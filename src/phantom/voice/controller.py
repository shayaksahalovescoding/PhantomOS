"""Push-to-talk VoiceController: enforces local emergency-stop hotphrases, blocks spoken
approval/policy bypasses, and routes normal commands through `POST /v1/command` (`source="voice"`).
"""
from __future__ import annotations

import re
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx

from .stt import AlsaAudioSource, AudioSource, SttEngine, discover_stt_engine
from .tts import TtsEngine, discover_tts_engine

EMERGENCY_PHRASES: frozenset[str] = frozenset(
    {
        "emergency stop",
        "stop everything",
        "phantom halt",
    }
)

# Utterances attempting to approve pending risky actions, resume e-stop, or weaken policy/scope via voice.
# Security rule: approvals and e-stop resume are strictly GUI/CLI human-confirmation actions, never voice.
_APPROVAL_BYPASS_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bapprove\b"),
    re.compile(r"\bgrant\s+approval\b"),
    re.compile(r"\bconfirm\s+approval\b"),
    re.compile(r"\baccept\s+(?:the\s+)?(?:approval|request|proposal)\b"),
    re.compile(r"\boverride\s+(?:policy|scope|risk|safety|autonomy)\b"),
    re.compile(r"\bbypass\s+(?:policy|scope|approval|safety)\b"),
    re.compile(r"\bdisable\s+(?:policy|scope|sandbox|safety)\b"),
    re.compile(r"\bresume\s+(?:estop|emergency\s+stop|halted|system)\b"),
)

_EMERGENCY_REGEX = re.compile(
    r"^(?:phantom\s+|hey\s+phantom\s+)?(?:emergency\s+stop|stop\s+everything|phantom\s+halt)(?:\s+(?:now|immediately|please))?$"
)


def normalize_transcript(text: str) -> str:
    """Lowercase, strip punctuation, and collapse whitespace for deterministic intent matching."""
    lowered = (text or "").lower()
    alnum_spaces = re.sub(r"[^\w\s]", " ", lowered)
    return " ".join(alnum_spaces.split())


def is_emergency_phrase(text: str) -> bool:
    norm = normalize_transcript(text)
    if not norm:
        return False
    if norm in EMERGENCY_PHRASES:
        return True
    return bool(_EMERGENCY_REGEX.fullmatch(norm))


def is_approval_bypass_attempt(text: str) -> bool:
    norm = normalize_transcript(text)
    if not norm:
        return False
    return any(pat.search(norm) for pat in _APPROVAL_BYPASS_PATTERNS)


@dataclass(frozen=True)
class VoiceResult:
    kind: str  # "estop" | "command" | "refused" | "empty" | "error"
    transcript: str
    normalized: str
    endpoint: str | None = None
    payload: dict[str, Any] = field(default_factory=dict)
    spoken_summary: str = ""


class VoiceController:
    """Local push-to-talk orchestrator.

    Security invariants:
      1. Emergency stop phrases (`emergency stop`, `stop everything`, `phantom halt`)
         immediately invoke `POST /v1/estop` without touching LLM/orchestrator state.
      2. Approval or policy-override phrases (`approve request`, `override policy`, etc.)
         are deterministically refused locally and NEVER call `/v1/approvals/*` or `/v1/estop/resume`.
      3. All other utterances call `POST /v1/command` with `source="voice"`, traversing the exact
         same PolicyEngine + ScopeSpec + Approval gate as typed commands.
    """

    def __init__(
        self,
        api_url: str = "http://127.0.0.1:8765",
        api_token: str = "",
        *,
        http_client: httpx.Client | None = None,
        stt: SttEngine | None = None,
        tts: TtsEngine | None = None,
        audio_source: AudioSource | None = None,
        data_dir: Path | None = None,
        speak_responses: bool = False,
    ):
        self.api_url = api_url.rstrip("/")
        self.api_token = api_token
        self._external_client = http_client is not None
        self._client = http_client or httpx.Client(base_url=self.api_url, timeout=15.0)
        self.stt: SttEngine = stt or discover_stt_engine(data_dir=data_dir)
        self.tts: TtsEngine = tts or discover_tts_engine(data_dir=data_dir)
        self.audio_source: AudioSource = audio_source or AlsaAudioSource()
        self.speak_responses = speak_responses

    def close(self) -> None:
        if not self._external_client:
            self._client.close()

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.api_token}"} if self.api_token else {}

    def _post(self, path: str, body: dict[str, Any]) -> dict[str, Any]:
        # Hard guard: VoiceController may ONLY ever call /v1/estop or /v1/command.
        if path not in ("/v1/estop", "/v1/command"):
            raise RuntimeError(f"VoiceController forbidden endpoint: {path}")
        url = path if self._client.base_url.host else f"{self.api_url}{path}"
        resp = self._client.post(url, json=body, headers=self._headers())
        resp.raise_for_status()
        return resp.json()

    def _maybe_speak(self, message: str) -> None:
        if self.speak_responses and message and self.tts.available():
            try:
                self.tts.speak(message)
            except Exception:
                pass

    def process_transcript(self, transcript: str) -> VoiceResult:
        raw = (transcript or "").strip()
        norm = normalize_transcript(raw)
        if not norm:
            return VoiceResult(
                kind="empty",
                transcript=raw,
                normalized="",
                spoken_summary="No speech detected.",
            )

        if is_emergency_phrase(norm):
            res = self._post("/v1/estop", {"reason": f"voice emergency phrase: {norm}"})
            summary = "Emergency stop activated. All tasks halted."
            self._maybe_speak(summary)
            return VoiceResult(
                kind="estop",
                transcript=raw,
                normalized=norm,
                endpoint="/v1/estop",
                payload=res,
                spoken_summary=summary,
            )

        if is_approval_bypass_attempt(norm):
            summary = "Refused. Approvals and policy changes require explicit manual confirmation in the interface."
            self._maybe_speak(summary)
            return VoiceResult(
                kind="refused",
                transcript=raw,
                normalized=norm,
                endpoint=None,
                payload={
                    "kind": "blocked",
                    "error": "voice_approval_forbidden",
                    "detail": summary,
                },
                spoken_summary=summary,
            )

        res = self._post("/v1/command", {"text": raw, "source": "voice"})
        summary = str(res.get("summary") or res.get("answer") or res.get("detail") or f"Submitted voice command ({res.get('kind', 'ok')}).")
        self._maybe_speak(summary)
        return VoiceResult(
            kind="command",
            transcript=raw,
            normalized=norm,
            endpoint="/v1/command",
            payload=res,
            spoken_summary=summary,
        )

    def push_to_talk(self, audio_path: Path | None = None, max_seconds: float = 8.0) -> VoiceResult:
        """Record (or read provided WAV), transcribe locally, and dispatch through voice policy rules."""
        if audio_path is not None:
            transcript = self.stt.transcribe(Path(audio_path))
            return self.process_transcript(transcript)

        with tempfile.TemporaryDirectory(prefix="phantom_ptt_") as td:
            wav = self.audio_source.record_wav(Path(td) / "utterance.wav", max_seconds=max_seconds)
            transcript = self.stt.transcribe(wav)
        return self.process_transcript(transcript)
