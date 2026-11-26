"""PHANTOM Local Push-to-Talk Voice Subsystem (`phantom.voice`)."""
from __future__ import annotations

from .api import VoiceService, build_voice, make_router
from .controller import (
    EMERGENCY_PHRASES,
    VoiceController,
    VoiceResult,
    is_approval_bypass_attempt,
    is_emergency_phrase,
    normalize_transcript,
)
from .stt import AlsaAudioSource, AudioSource, FileAudioSource, SttEngine, WhisperCliStt, discover_stt_engine
from .tts import EspeakTts, PiperTts, TtsEngine, discover_tts_engine

__all__ = [
    "AlsaAudioSource",
    "AudioSource",
    "EMERGENCY_PHRASES",
    "EspeakTts",
    "FileAudioSource",
    "PiperTts",
    "SttEngine",
    "TtsEngine",
    "VoiceController",
    "VoiceResult",
    "VoiceService",
    "WhisperCliStt",
    "build_voice",
    "discover_stt_engine",
    "discover_tts_engine",
    "is_approval_bypass_attempt",
    "is_emergency_phrase",
    "make_router",
    "normalize_transcript",
]
