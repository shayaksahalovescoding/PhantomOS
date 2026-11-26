# PHANTOM OS — Local AI Runtime & Model Router Architecture

Owner package: `phantom.models` (`src/phantom/models/`)
Implements: `phantom.core.interfaces.ModelGateway` + `/v1/models` HTTP API (`docs/API_REFERENCE.md`)

---

## 1. Design Principles & Security Invariants

1. **Local-First Execution Policy**: PHANTOM talks exclusively to the local Ollama runtime (`http://127.0.0.1:11434` by default). Remote/cloud proxy stubs (identified via `:cloud` tags, `remote_host`, or `remote_model` in `/api/tags` and `/api/show`) are classified as `is_cloud=1` and excluded from active routing, health probes, pulls, and default model listings.
2. **Zero Hardcoded Model Dependencies**: No production component assumes a fixed model name. Models are discovered dynamically via `/api/tags` + `/api/show`, persisted in SQLite, and ranked per `ModelRole` from capabilities, parameter counts, context windows, VRAM fit, and observed latency/throughput telemetry.
3. **LLM Output Is Untrusted Data**: Structured outputs (`format` JSON Schema) are validated deterministically via `validate_json_schema(...)` before crossing into orchestrator/agent callers. Tool calls and plan steps remain untrusted `ToolProposal` candidates subject to `PolicyEngine` evaluation.
4. **Prompt-Injection Fencing (`wrap_untrusted`)**: Tool stdout/stderr, files, and network banners must never enter `system` prompts. `wrap_untrusted(label, text)` neutralizes embedded fence-closing tags (`</untrusted_data>`), delimiter sequences (`<<<`, ```` ``` ````), and chat-template control tokens (`<|im_start|>`, `<|system|>`, `<|im_end|>`) before wrapping content in `<untrusted_data ...>` boundaries.
5. **Graceful Offline Degradation**: When Ollama is unreachable, `available()` returns `False` without raising, `GET /v1/status` and `GET /v1/models` continue serving cached state, and live inference/mutation endpoints raise `ModelUnavailable` (mapped to HTTP `503 ai_unavailable` so all non-AI subsystems keep operating).

---

## 2. Module Breakdown

```
src/phantom/models/
├── client.py      # OllamaClient (async httpx), GGUF magic validator, /api/show metadata parser
├── registry.py    # ModelRegistry (SQLite models_catalog + models_routing), EWMA metrics, provenance
├── resources.py   # ResourceMonitor (cached nvidia-smi GPU VRAM + psutil host RAM)
├── scheduler.py   # ModelScheduler (VRAM/RAM footprint estimator, full/partial/CPU placement, LRU eviction)
├── router.py      # ModelRouter (ModelGateway), dynamic 6-role scorer, schema repair, wrap_untrusted
└── api.py         # make_router(svc) -> FastAPI /v1/models* routes (supports `/` and `:` in model names)
```

### 2.1 `OllamaClient` (`client.py`)
* Wraps `httpx.AsyncClient` with bounded exponential-backoff retries on transient transport errors and HTTP `502/503/504`.
* Endpoints supported:
  * `GET /api/version` (`available()`, `version()`)
  * `GET /api/tags` + `POST /api/show` (`discover_all()`, extracting `family`, `parameter_size`, `parameter_count`, `quantization`, `*.context_length`, `*.block_count`, `*.embedding_length`, and `capabilities` such as `completion`, `tools`, `thinking`, `vision`, `insert`, `embedding`)
  * `GET /api/ps` (`ps()` returning resident `LoadedModelState` entries + `size_vram`)
  * `POST /api/chat` (non-streaming & NDJSON streaming, `format` JSON Schema, `tools`, `options`, `keep_alive`, and `think=False` suppression when strict JSON Schema output is requested from thinking-capable models)
  * `POST /api/embed` (batched embeddings)
  * `POST /api/generate` (1-token health probes and `keep_alive=0` unloads, with automatic fallback to `/api/embed` `keep_alive=0` for embedding-only models)
  * `POST /api/pull` (streamed NDJSON progress publishing `model.pull` events onto `EventBus`)
  * `HEAD/POST /api/blobs/sha256:<digest>` + `POST /api/create` (`import_gguf()`, gated by strict local file existence, non-empty size, and 4-byte `b"GGUF"` magic header verification).

### 2.2 `ModelRegistry` (`registry.py`)
* Owns SQLite schema migration `db.migrate("models", ...)`:
  * `models_catalog`: discovered model specs, capabilities JSON, `is_cloud`, `present`, provenance (`first_seen`, `last_seen`, `pulled_by_phantom`, `digest`, `digest_changed`, `previous_digest`), health check results, and EWMA inference telemetry (`ewma_latency_ms`, `ewma_tps`, `sample_count`, `failure_count`, `last_used_at`).
  * `models_routing`: operator role overrides (`role -> model_name`), rejecting unknown roles and `:cloud` models.
* Emits `model.digest_changed` on `EventBus` and appends a tamper-evident `model_digest_changed` record to `AuditLog` whenever an existing tag's SHA-256 digest changes across refreshes.

### 2.3 `ResourceMonitor` (`resources.py`)
* Queries NVIDIA GPUs via `nvidia-smi --query-gpu=name,memory.total,memory.used,memory.free,utilization.gpu,temperature.gpu --format=csv,noheader,nounits` without a shell, caching results for `>= 1.0s` (`1.5s` default) and running off the event loop via `asyncio.to_thread` when stale.
* Selects the GPU with the highest free VRAM on multi-GPU hosts and returns `None` cleanly when no NVIDIA GPU or driver is present.
* Pairs GPU state with real-time system RAM (`psutil.virtual_memory()`).

### 2.4 `ModelScheduler` (`scheduler.py`)
* **Footprint Estimation**:
  * Weights: `ceil(size_bytes / 1 MiB * 1.06)` (6% CUDA/runner buffer allowance).
  * KV cache + compute graph: scaled by role-capped `num_ctx` (`2048` embedding, `4096` fast/command, `8192` code/reasoning, `16384` research) and parameter count (`6 MiB` per `1B` params per `1K` context, clamped `[24, 160] MiB/1K`).
* **Placement Modes** against `(vram_free_mb - vram_headroom_mb)` and `(ram_free_mb - ram_headroom_mb)`:
  * `full_gpu`: entire model + KV cache fits usable VRAM (e.g., 7B–9B Q4 models on 12 GB RTX 5070).
  * `partial_gpu`: model exceeds usable VRAM (e.g., 27B IQ4_XS at 15.7 GB on 12 GB VRAM) while CPU spill fits usable system RAM; computes proportional `options.num_gpu` layer count from `block_count`.
  * `cpu_only`: `options.num_gpu = 0` when no GPU is present or VRAM is below partial threshold while system RAM suffices.
* **Residency & Eviction**:
  * Serializes transitions via `asyncio.Lock` and bounds active inference concurrency via `asyncio.Semaphore`.
  * Evicts LRU non-embedding models (`keep_alive=0`) when additional VRAM is needed, while **keeping compact embedding models (`<= 1024 MiB`, e.g., `nomic-embed-text`) co-resident** unless evicting them is strictly required to unlock `full_gpu` or minimum partial VRAM.
  * Automatically falls back down the ranked candidate list if a model exceeds `VRAM + RAM` or fails at runtime.

### 2.5 `ModelRouter` (`router.py`)
* Implements `ModelGateway` (`available`, `chat`, `stream`, `embed`) plus `loaded_models()`, `list_models()`, and `health_probe()`.
* **Dynamic Role Scoring (`ModelRole`)**:
  * `REASONING`: prioritizes 8B–32B models with `thinking` + `tools` capabilities, `>= 32K` context, and clean GPU fit.
  * `RESEARCH`: prioritizes large context windows (`>= 32K` / `>= 128K`) + synthesis capacity.
  * `CODE`: prioritizes `insert` (FIM) + `tools` capabilities and code-tuned families (`qwen2.5-coder`, `starcoder2`, etc.).
  * `COMMAND`: prioritizes `tools` capability + fast GPU-resident 4B–12B models for low-latency structured proposal generation.
  * `FAST`: prioritizes compact `1B–9B` non-thinking GPU-resident models and high observed EWMA tok/s.
  * `EMBEDDING`: selects local `embedding`-capable models.
* **Structured Output Validation & Repair**:
  * When `schema` is supplied to `chat()`, passes `format=schema` to Ollama, validates the JSON response against `validate_json_schema`, and on parse/schema failure executes **one automatic deterministic (`temperature=0.0`) repair turn** containing the exact validation errors. Raises `ValidationFailed` (HTTP 400) if the repaired response still violates the schema.
