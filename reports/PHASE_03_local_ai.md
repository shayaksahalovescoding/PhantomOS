# Phase 03 — Local AI Intelligence Report

Date: 2026-11-25

## Implemented Functionality
- **Async Ollama Client (`src/phantom/models/client.py`)**: Full integration with Ollama HTTP API (`/api/version`, `/api/tags`, `/api/show`, `/api/ps`, streaming & non-streaming `/api/chat` with `format` JSON schema / `tools` / `options` / `keep_alive`, `/api/embed`, `/api/generate` health probe, `/api/pull` with `model.pull` SSE events, and content-addressed `/api/blobs` + `/api/create` GGUF import after `b"GGUF"` header & size validation). Exponential backoff retries and clean `ModelUnavailable` degradation.
- **Model Capability & Provenance Registry (`src/phantom/models/registry.py`)**: SQLite tables (`models_catalog`, `models_routing`), digest provenance tracking (`digest_changed` detection emitting events & audit entries), EWMA latency and tokens/s tracking, and local-first cloud stub exclusion (`:cloud`, `remote_host`).
- **GPU/RAM Resource Monitor (`src/phantom/models/resources.py`)**: Cached `nvidia-smi` telemetry (multi-GPU aware, clean `None` fallback when absent) + `psutil.virtual_memory()`.
- **VRAM-Aware Model Scheduler (`src/phantom/models/scheduler.py`)**: Estimates weights + KV cache footprint per role context window, selects `full_gpu`, `partial_gpu` (proportional `num_gpu` layer count from `block_count`), or `cpu_only` (`num_gpu=0`) respecting `vram_headroom_mb` and `ram_headroom_mb`, serializes loads via `asyncio.Lock`, evicts LRU loaded models (`keep_alive=0`) while preserving compact (`<= 1024 MiB`) embedding models co-resident, and falls back across ranked candidates.
- **Intelligent Role Router (`src/phantom/models/router.py`)**: Dynamic 6-role scoring (`REASONING`, `RESEARCH`, `CODE`, `COMMAND`, `FAST`, `EMBEDDING`) with zero hardcoded model names, JSON Schema validation + automatic 1-turn repair retry, and `wrap_untrusted(label, text)` prompt-injection fence sanitizer.
- **Models REST API (`src/phantom/models/api.py`)**: All `/v1/models` endpoints (`GET /v1/models`, `/refresh`, `/pull`, `/import`, `GET/PUT /routing`, `/resources`, `/{name:path}/unload`, `/{name:path}/health`).

## Files Created / Changed
- `src/phantom/models/{__init__,client,registry,resources,scheduler,router,api}.py`
- `tests/fixtures/ollama/{tags,ps_empty,ps_loaded,show}.json`
- `tests/unit/test_models.py`
- `tests/integration/test_models_ollama.py`
- `docs/AI_ARCHITECTURE.md`
- `src/phantom/api/app.py` (enforced `dependencies=[Depends(require_auth)]` directly in `app.include_router`)

## Live Hardware & Ollama Verification (`RTX 5070` 12,227 MiB VRAM, Ollama `0.40.18`)
- Discovered 9 local models and automatically excluded 1 remote stub (`minimax-m3:cloud`).
- Verified `nomic-embed-text:latest` 768-d embeddings (~320 MiB VRAM) + clean `keep_alive=0` unload.
- Verified `llama3:latest` chat, streaming, structured JSON-schema output, health probe, and unload (`/api/ps` verified empty after test).
- Verified `qwen3.8-27b-uncensored:latest` (15.7 GB, 65 blocks) plans as `partial_gpu` (`num_gpu=36` layers + RAM spill) without exceeding 12 GB VRAM headroom.

## Tests Performed and Results
- Windows `.venv`: `pytest tests/unit/test_models.py tests/integration/test_models_ollama.py -q` -> **11 passed in 11.39s**
- WSL Kali Linux: `python3 -m pytest tests/unit/test_models.py -q` -> **8 passed in 0.65s**

## Known Defects
- None.

## Next Milestone
Phase 04–10 completion and full service wiring.
