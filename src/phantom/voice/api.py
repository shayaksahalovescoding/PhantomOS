"""FastAPI router for `/v1/voice/status` and service registration helper."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter

from ..core.services import Services
from .stt import SttEngine, discover_stt_engine
from .tts import PiperTts, EspeakTts, TtsEngine, discover_tts_engine


class VoiceService:
    """In-process voice capability inspector exposed by `GET /v1/voice/status`."""

    def __init__(self, stt: SttEngine | None = None, tts: TtsEngine | None = None, data_dir: Any = None):
        self._data_dir = data_dir
        self._stt = stt
        self._tts = tts

    @property
    def stt(self) -> SttEngine:
        return self._stt or discover_stt_engine(self._data_dir)

    @property
    def tts(self) -> TtsEngine:
        return self._tts or discover_tts_engine(self._data_dir)

    def status(self) -> dict[str, Any]:
        stt_info = self.stt.status()
        tts_info = self.tts.status()
        piper_info = PiperTts(data_dir=self._data_dir).status()
        espeak_info = EspeakTts().status()
        return {
            "stt": stt_info,
            "tts": tts_info,
            "engines": {
                "whisper_cli": stt_info,
                "piper": piper_info,
                "espeak_ng": espeak_info,
            },
            "local_only": True,
            "mode": "push_to_talk",
        }


def build_voice(svc: Services, *, stt: SttEngine | None = None, tts: TtsEngine | None = None) -> VoiceService:
    voice_svc = VoiceService(stt=stt, tts=tts, data_dir=svc.config.data_dir)
    svc.register("voice", voice_svc)
    return voice_svc


def make_router(svc: Services) -> APIRouter:
    router = APIRouter(prefix="/v1/voice", tags=["voice"])
    voice_svc: VoiceService = svc.extra.get("voice") or build_voice(svc)

    @router.get("/status")
    async def voice_status() -> dict[str, Any]:
        return voice_svc.status()

    return router
