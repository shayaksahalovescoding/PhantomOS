import shutil

import httpx
import pytest
from fastapi.testclient import TestClient

from phantom.api.app import create_app
from phantom.core.config import load_config
from phantom.core.services import build_core_services
from phantom.voice import EspeakTts, VoiceController


class _FakeStt:
    name = "fake-stt"

    def available(self) -> bool:
        return True

    def transcribe(self, audio_path) -> str:
        return ""


def test_voice_estop_and_approval_bypass_refusal(tmp_path):
    calls: list[tuple[str, dict]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        import json

        body = json.loads(request.content.decode()) if request.content else {}
        calls.append((request.url.path, body))
        if request.url.path == "/v1/estop":
            return httpx.Response(200, json={"killed": 2, "halted": True})
        return httpx.Response(200, json={"kind": "task", "task": {"id": "t1"}})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    vc = VoiceController(api_url="http://127.0.0.1:8765", api_token="tok", http_client=client, stt=_FakeStt())

    # 1. Emergency phrase triggers /v1/estop directly
    r1 = vc.process_transcript("Phantom emergency stop now!")
    assert r1.kind == "estop" and calls[-1][0] == "/v1/estop"

    # 2. Spoken approval attempts MUST be refused locally and never hit /v1/approvals
    for phrase in ("approve request", "grant approval", "override policy", "resume estop"):
        r_bad = vc.process_transcript(phrase)
        assert r_bad.kind == "refused"
        assert all("/v1/approvals" not in p and "/v1/estop/resume" not in p for p, _ in calls)

    # 3. Normal utterance routes through /v1/command with source='voice'
    r_ok = vc.process_transcript("inspect ports on 127.0.0.1")
    assert r_ok.kind == "command"
    assert calls[-1][0] == "/v1/command" and calls[-1][1]["source"] == "voice"


def test_voice_status_api_and_espeak_if_present(tmp_path):
    cfg = load_config(tmp_path / "x.yaml", data_dir=tmp_path / "d")
    svc = build_core_services(cfg)
    app = create_app(svc, modules=["voice"])
    c = TestClient(app, base_url="http://127.0.0.1")
    h = {"Authorization": f"Bearer {svc.api_token}"}
    st = c.get("/v1/voice/status", headers=h).json()
    assert "stt" in st and "tts" in st

    if shutil.which("espeak-ng"):
        tts = EspeakTts()
        assert tts.available() is True
        wav = tts.synthesize_wav("Phantom ready", tmp_path / "out.wav")
        assert wav.is_file() and wav.stat().st_size > 44
    svc.db.close()
