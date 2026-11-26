from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from phantom.api.app import create_app
from phantom.core.config import load_config
from phantom.core.services import build_core_services
from phantom.core.types import ChatMessage, ModelRole
from phantom.models import OllamaClient, build_model_router

pytestmark = pytest.mark.integration


async def _require_live_ollama() -> OllamaClient:
    client = OllamaClient("http://127.0.0.1:11434")
    if not await client.available():
        await client.aclose()
        pytest.skip("live Ollama is not reachable at http://127.0.0.1:11434")
    return client


async def test_live_discovery_cloud_filter_and_resources(tmp_path: Path) -> None:
    probe = await _require_live_ollama()
    await probe.aclose()

    svc = build_core_services(load_config(tmp_path / "phantom.yaml", data_dir=tmp_path / "data"))
    router = build_model_router(svc)
    try:
        records = await router.refresh()
        assert len(records) >= 1
        # Local-first policy: zero cloud stubs in active catalog
        assert all(not r.is_cloud for r in records)
        assert all(not r.name.endswith(":cloud") for r in records)
        assert all(r.context_length > 0 and len(r.capabilities) >= 1 for r in records)

        snap = await router.resources.async_snapshot(force_gpu=True)
        assert snap.ram.total_mb > 1024
        if snap.gpu is not None:
            assert snap.gpu.vram_total_mb > 0
            assert snap.gpu.vram_free_mb >= 0
    finally:
        await router.client.aclose()


async def test_live_embeddings_and_unload(tmp_path: Path) -> None:
    probe = await _require_live_ollama()
    await probe.aclose()

    svc = build_core_services(load_config(tmp_path / "phantom.yaml", data_dir=tmp_path / "data"))
    router = build_model_router(svc)
    try:
        catalog = await router.refresh()
        emb_candidates = router.rank_candidates(ModelRole.EMBEDDING, catalog=catalog)
        if not emb_candidates:
            pytest.skip("no local embedding model installed in Ollama")

        emb_model = emb_candidates[0]
        vectors = await router.embed(["authorized lab subnet 10.20.0.0/24", "service banner openssh"])
        assert len(vectors) == 2
        assert len(vectors[0]) > 64
        assert len(vectors[0]) == len(vectors[1])

        await router.client.unload(emb_model.name, is_embedding=True)
        loaded_after = {m.name for m in await router.client.ps()}
        assert emb_model.name not in loaded_after
    finally:
        await router.client.aclose()


async def test_live_small_generative_chat_stream_structured_health_and_unload(tmp_path: Path) -> None:
    probe = await _require_live_ollama()
    await probe.aclose()

    svc = build_core_services(load_config(tmp_path / "phantom.yaml", data_dir=tmp_path / "data"))
    router = build_model_router(svc)
    app = create_app(svc, modules=["models"])

    try:
        catalog = await router.refresh()
        # Pick the smallest non-thinking local generative model (<= 10 GB) to stay gentle on VRAM
        small_gen = sorted(
            [m for m in catalog if m.is_generative and m.size_bytes > 0 and m.size_bytes <= 10_000_000_000],
            key=lambda m: (1 if m.has_capability("thinking") else 0, m.size_bytes),
        )
        if not small_gen:
            pytest.skip("no small local generative model (<=10 GB) available for gentle live test")

        chosen = small_gen[0]
        router.registry.set_routing({"fast": chosen.name})

        # 1) Tiny non-streaming chat (num_predict=24)
        reply = await router.chat(
            ModelRole.FAST,
            [ChatMessage(role="user", content="Reply with one short word: ready")],
            max_tokens=24,
            temperature=0.0,
        )
        assert reply.role == "assistant"
        assert len(reply.content.strip()) >= 1

        # 2) Tiny streaming chat
        chunks: list[str] = []
        async for piece in router.stream(
            ModelRole.FAST,
            [ChatMessage(role="user", content="Say: ok")],
            max_tokens=16,
            temperature=0.0,
        ):
            chunks.append(piece)
        assert len("".join(chunks).strip()) >= 1

        # 3) Structured JSON schema chat
        schema = {
            "type": "object",
            "properties": {
                "status": {"type": "string"},
                "port": {"type": "integer"},
            },
            "required": ["status", "port"],
            "additionalProperties": False,
        }
        structured = await router.chat(
            ModelRole.FAST,
            [ChatMessage(role="user", content='Return JSON with status="open" and port=443.')],
            schema=schema,
            max_tokens=48,
            temperature=0.0,
        )
        parsed = json.loads(structured.content)
        assert isinstance(parsed["status"], str)
        assert isinstance(parsed["port"], int)

        # 4) Health check + explicit unload via FastAPI route, then verify unloaded via /api/ps
        with TestClient(app, base_url="http://127.0.0.1") as http:
            headers = {"Authorization": f"Bearer {svc.api_token}"}
            h_resp = http.post(f"/v1/models/{chosen.name}/health", headers=headers)
            assert h_resp.status_code == 200
            assert h_resp.json()["ok"] is True

            u_resp = http.post(f"/v1/models/{chosen.name}/unload", headers=headers)
            assert u_resp.status_code == 200
            assert u_resp.json()["unloaded"] is True

        loaded_names = {m.name for m in await router.client.ps()}
        assert chosen.name not in loaded_names
    finally:
        await router.client.aclose()
