"""Async Ollama HTTP client: discovery, capabilities, chat/stream, embeddings, pulls, and GGUF import."""
from __future__ import annotations

import asyncio
import hashlib
import json
import re
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import httpx

from ..core.errors import ModelUnavailable, NotFound, ValidationFailed
from ..core.events import EventBus
from .registry import LoadedModelState, is_cloud_model, parse_parameter_count

GGUF_MAGIC = b"GGUF"
_MODEL_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")
_NUM_CTX_PARAM_RE = re.compile(r"^\s*num_ctx\s+(\d+)\s*$", re.MULTILINE)
_TRANSIENT_STATUS = {502, 503, 504}


def validate_model_name(name: str) -> str:
    cleaned = (name or "").strip()
    if not cleaned or ".." in cleaned or not _MODEL_NAME_RE.match(cleaned):
        raise ValidationFailed(f"invalid model name: {name!r}")
    return cleaned


def validate_gguf_file(gguf_path: str | Path) -> Path:
    """Validate that ``gguf_path`` exists, is non-empty, and starts with the 4-byte ``GGUF`` magic."""
    if not gguf_path or not str(gguf_path).strip():
        raise ValidationFailed("gguf_path is required")
    path = Path(gguf_path)
    try:
        exists = path.exists()
        is_file = path.is_file()
    except OSError as exc:
        raise ValidationFailed(f"cannot access GGUF path '{gguf_path}': {exc}") from exc
    if not exists or not is_file:
        raise ValidationFailed(f"GGUF file does not exist: {path}")
    size = path.stat().st_size
    if size <= 4:
        raise ValidationFailed(f"GGUF file is empty or truncated ({size} bytes): {path}")
    with path.open("rb") as f:
        magic = f.read(4)
    if magic != GGUF_MAGIC:
        raise ValidationFailed(f"invalid GGUF header (expected b'GGUF', got {magic!r}): {path}")
    return path


def parse_show_metadata(name: str, tag_entry: dict[str, Any] | None, show_data: dict[str, Any] | None) -> dict[str, Any]:
    """Merge `/api/tags` entry and `/api/show` payload into normalized model metadata."""
    tag = tag_entry or {}
    show = show_data or {}
    tag_details = tag.get("details") if isinstance(tag.get("details"), dict) else {}
    show_details = show.get("details") if isinstance(show.get("details"), dict) else {}
    model_info = show.get("model_info") if isinstance(show.get("model_info"), dict) else {}

    arch = str(model_info.get("general.architecture") or "")
    family = str(
        show_details.get("family")
        or tag_details.get("family")
        or arch
        or ""
    )
    param_size = str(
        show_details.get("parameter_size")
        or tag_details.get("parameter_size")
        or model_info.get("general.size_label")
        or ""
    )
    raw_param_count = model_info.get("general.parameter_count")
    param_count = parse_parameter_count(
        param_size,
        int(raw_param_count) if isinstance(raw_param_count, int) and raw_param_count > 0 else None,
    )
    quant = str(
        show_details.get("quantization_level")
        or tag_details.get("quantization_level")
        or ""
    )

    # Extract context_length from model_info (*.context_length), details, or Modelfile parameters
    ctx = 0
    for k, v in model_info.items():
        if k.endswith(".context_length") and isinstance(v, int) and v > 0:
            ctx = v
            break
    if ctx <= 0:
        for candidate in (show_details.get("context_length"), tag_details.get("context_length")):
            if isinstance(candidate, int) and candidate > 0:
                ctx = candidate
                break
    if ctx <= 0 and isinstance(show.get("parameters"), str):
        m = _NUM_CTX_PARAM_RE.search(show["parameters"])
        if m:
            ctx = int(m.group(1))
    if ctx <= 0:
        ctx = 4096

    # Extract transformer block_count for partial GPU layer splitting
    block_count = 0
    for k, v in model_info.items():
        if k.endswith(".block_count") and isinstance(v, int) and v > 0:
            block_count = v
            break

    # Extract embedding_length
    emb_len = 0
    for k, v in model_info.items():
        if k.endswith(".embedding_length") and isinstance(v, int) and v > 0:
            emb_len = v
            break
    if emb_len <= 0:
        for candidate in (show_details.get("embedding_length"), tag_details.get("embedding_length")):
            if isinstance(candidate, int) and candidate > 0:
                emb_len = candidate
                break

    caps_src = show.get("capabilities") or tag.get("capabilities") or []
    capabilities = list(dict.fromkeys(str(c) for c in caps_src if c))
    if not capabilities:
        if "embed" in family.lower() or "embed" in name.lower():
            capabilities = ["embedding"]
        else:
            capabilities = ["completion"]

    remote_host = str(show.get("remote_host") or tag.get("remote_host") or "")
    remote_model = str(show.get("remote_model") or tag.get("remote_model") or "")
    cloud = is_cloud_model(name, {"remote_host": remote_host, "remote_model": remote_model})

    return {
        "name": name,
        "digest": str(tag.get("digest") or show.get("digest") or ""),
        "size_bytes": int(tag.get("size") or show.get("size") or 0),
        "family": family,
        "parameter_size": param_size,
        "parameter_count": param_count,
        "quantization": quant,
        "context_length": ctx,
        "block_count": block_count,
        "embedding_length": emb_len,
        "capabilities": capabilities,
        "is_cloud": cloud,
        "remote_host": remote_host,
        "modified_at": str(tag.get("modified_at") or show.get("modified_at") or ""),
    }


class OllamaClient:
    """Async HTTP client for a local Ollama daemon with bounded retries and clean degradation."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:11434",
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout_s: float = 180.0,
        connect_timeout_s: float = 4.0,
        max_retries: int = 2,
        retry_backoff_s: float = 0.15,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self._transport = transport
        self._timeout = httpx.Timeout(timeout_s, connect=connect_timeout_s)
        self._probe_timeout = httpx.Timeout(3.0, connect=2.0)
        self.max_retries = max(0, int(max_retries))
        self.retry_backoff_s = max(0.0, float(retry_backoff_s))
        self._client: httpx.AsyncClient | None = None
        self._client_loop: asyncio.AbstractEventLoop | None = None

    def _get_client(self) -> httpx.AsyncClient:
        loop = asyncio.get_running_loop()
        if self._client is None or self._client.is_closed or self._client_loop is not loop:
            self._client = httpx.AsyncClient(
                base_url=self.base_url,
                timeout=self._timeout,
                transport=self._transport,
            )
            self._client_loop = loop
        return self._client

    async def aclose(self) -> None:
        if self._client is not None and not self._client.is_closed:
            try:
                await self._client.aclose()
            except RuntimeError:
                pass
        self._client = None
        self._client_loop = None

    def _raise_for_ollama_error(self, resp: httpx.Response) -> None:
        if resp.status_code < 400:
            return
        detail = ""
        try:
            body = resp.json()
            if isinstance(body, dict):
                detail = str(body.get("error") or body.get("detail") or "")
        except Exception:
            detail = resp.text.strip()[:300]
        msg = detail or f"HTTP {resp.status_code}"
        lower = msg.lower()
        if resp.status_code == 404 or "not found" in lower:
            raise NotFound(msg)
        if resp.status_code == 400 and "memory" not in lower:
            raise ValidationFailed(msg)
        raise ModelUnavailable(f"Ollama error ({resp.status_code}): {msg}")

    async def _request(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
        timeout: httpx.Timeout | None = None,
        retries: int | None = None,
    ) -> httpx.Response:
        client = self._get_client()
        attempts = (self.max_retries if retries is None else max(0, retries)) + 1
        last_exc: Exception | None = None

        for attempt in range(attempts):
            try:
                resp = await client.request(
                    method,
                    path,
                    json=json_body,
                    timeout=timeout or self._timeout,
                )
                if resp.status_code in _TRANSIENT_STATUS and attempt + 1 < attempts:
                    if self.retry_backoff_s > 0:
                        await asyncio.sleep(self.retry_backoff_s * (2**attempt))
                    continue
                self._raise_for_ollama_error(resp)
                return resp
            except (NotFound, ValidationFailed):
                raise
            except ModelUnavailable as exc:
                last_exc = exc
                if attempt + 1 < attempts:
                    if self.retry_backoff_s > 0:
                        await asyncio.sleep(self.retry_backoff_s * (2**attempt))
                    continue
                raise
            except httpx.HTTPError as exc:
                last_exc = exc
                if attempt + 1 < attempts:
                    if self.retry_backoff_s > 0:
                        await asyncio.sleep(self.retry_backoff_s * (2**attempt))
                    continue
                raise ModelUnavailable(f"Ollama unreachable at {self.base_url}: {exc}") from exc

        raise ModelUnavailable(f"Ollama request failed: {last_exc}")

    async def available(self) -> bool:
        """Return ``True`` if Ollama responds cleanly, ``False`` on any error without raising."""
        try:
            resp = await self._get_client().get("/api/version", timeout=self._probe_timeout)
            return resp.status_code == 200
        except Exception:
            return False

    async def version(self) -> str:
        resp = await self._request("GET", "/api/version", timeout=self._probe_timeout, retries=1)
        data = resp.json()
        return str(data.get("version") or "unknown")

    async def tags(self) -> list[dict[str, Any]]:
        resp = await self._request("GET", "/api/tags")
        data = resp.json()
        models = data.get("models") if isinstance(data, dict) else []
        return list(models) if isinstance(models, list) else []

    async def show(self, name: str) -> dict[str, Any]:
        resp = await self._request("POST", "/api/show", json_body={"model": name})
        data = resp.json()
        return data if isinstance(data, dict) else {}

    async def discover_all(self) -> list[dict[str, Any]]:
        """Discover all models via `/api/tags` and enrich local models via `/api/show`."""
        tag_items = await self.tags()
        results: list[dict[str, Any]] = []
        for entry in tag_items:
            name = str(entry.get("name") or entry.get("model") or "").strip()
            if not name:
                continue
            show_payload: dict[str, Any] | None = None
            if not is_cloud_model(name, entry):
                try:
                    show_payload = await self.show(name)
                except (NotFound, ModelUnavailable, ValidationFailed):
                    show_payload = None
            results.append(parse_show_metadata(name, entry, show_payload))
        return results

    async def ps(self) -> list[LoadedModelState]:
        resp = await self._request("GET", "/api/ps", timeout=self._probe_timeout, retries=1)
        data = resp.json()
        raw_models = data.get("models") if isinstance(data, dict) else []
        loaded: list[LoadedModelState] = []
        for item in raw_models or []:
            if not isinstance(item, dict):
                continue
            name = str(item.get("name") or item.get("model") or "").strip()
            if not name:
                continue
            loaded.append(
                LoadedModelState(
                    name=name,
                    size_bytes=int(item.get("size") or 0),
                    size_vram_bytes=int(item.get("size_vram") or 0),
                    digest=str(item.get("digest") or ""),
                    context_length=int(item.get("context_length") or 0),
                    expires_at=str(item.get("expires_at") or ""),
                )
            )
        return loaded

    async def chat(
        self,
        *,
        model: str,
        messages: list[dict[str, Any]],
        format_schema: dict[str, Any] | str | None = None,
        tools: list[dict[str, Any]] | None = None,
        options: dict[str, Any] | None = None,
        keep_alive: str | int | None = None,
        think: bool | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "model": model,
            "messages": messages,
            "stream": False,
        }
        if format_schema is not None:
            payload["format"] = format_schema
        if tools:
            payload["tools"] = tools
        if options:
            payload["options"] = options
        if keep_alive is not None:
            payload["keep_alive"] = keep_alive
        if think is not None:
            payload["think"] = think

        resp = await self._request("POST", "/api/chat", json_body=payload)
        data = resp.json()
        if isinstance(data, dict) and data.get("error"):
            raise ModelUnavailable(f"Ollama chat error: {data['error']}")
        return data if isinstance(data, dict) else {}

    async def chat_stream(
        self,
        *,
        model: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        options: dict[str, Any] | None = None,
        keep_alive: str | int | None = None,
        think: bool | None = None,
    ) -> AsyncIterator[dict[str, Any]]:
        payload: dict[str, Any] = {
            "model": model,
            "messages": messages,
            "stream": True,
        }
        if tools:
            payload["tools"] = tools
        if options:
            payload["options"] = options
        if keep_alive is not None:
            payload["keep_alive"] = keep_alive
        if think is not None:
            payload["think"] = think

        client = self._get_client()
        try:
            async with client.stream("POST", "/api/chat", json=payload, timeout=self._timeout) as resp:
                if resp.status_code >= 400:
                    await resp.aread()
                    self._raise_for_ollama_error(resp)
                async for line in resp.aiter_lines():
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        chunk = json.loads(line)
                    except ValueError as exc:
                        raise ModelUnavailable(f"malformed NDJSON from Ollama stream: {line[:120]}") from exc
                    if isinstance(chunk, dict) and chunk.get("error"):
                        raise ModelUnavailable(f"Ollama stream error: {chunk['error']}")
                    if isinstance(chunk, dict):
                        yield chunk
        except (NotFound, ValidationFailed, ModelUnavailable):
            raise
        except httpx.HTTPError as exc:
            raise ModelUnavailable(f"Ollama stream unreachable at {self.base_url}: {exc}") from exc

    async def embed(
        self,
        *,
        model: str,
        texts: list[str],
        keep_alive: str | int | None = None,
        options: dict[str, Any] | None = None,
    ) -> list[list[float]]:
        if not texts and keep_alive != 0:
            return []
        payload: dict[str, Any] = {
            "model": model,
            "input": texts,
        }
        if keep_alive is not None:
            payload["keep_alive"] = keep_alive
        if options:
            payload["options"] = options
        resp = await self._request("POST", "/api/embed", json_body=payload)
        data = resp.json()
        if not texts:
            return []
        raw_emb = data.get("embeddings") if isinstance(data, dict) else None
        if not isinstance(raw_emb, list):
            raise ModelUnavailable(f"Ollama /api/embed returned no embeddings for model '{model}'")
        return [[float(v) for v in vec] for vec in raw_emb]

    async def generate(
        self,
        *,
        model: str,
        prompt: str = "ok",
        options: dict[str, Any] | None = None,
        keep_alive: str | int | None = None,
        raw: bool = False,
        think: bool | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "model": model,
            "prompt": prompt,
            "stream": False,
        }
        if raw:
            payload["raw"] = True
        if options is not None:
            payload["options"] = options
        if keep_alive is not None:
            payload["keep_alive"] = keep_alive
        if think is not None:
            payload["think"] = think
        resp = await self._request("POST", "/api/generate", json_body=payload)
        data = resp.json()
        return data if isinstance(data, dict) else {}

    async def unload(self, model: str, *, is_embedding: bool = False) -> None:
        """Unload ``model`` from VRAM/RAM immediately using ``keep_alive=0``."""
        if is_embedding:
            await self.embed(model=model, texts=[], keep_alive=0)
            return
        try:
            await self.generate(model=model, prompt="", keep_alive=0)
        except ValidationFailed:
            # Embedding-only models reject /api/generate with 400; unload via /api/embed instead
            await self.embed(model=model, texts=[], keep_alive=0)

    async def pull(
        self,
        name: str,
        *,
        event_bus: EventBus | None = None,
        job_id: str | None = None,
    ) -> dict[str, Any]:
        """Stream `/api/pull` progress and publish `model.pull` events on `event_bus`."""
        cleaned = validate_model_name(name)
        if is_cloud_model(cleaned):
            raise ValidationFailed(f"cloud model '{cleaned}' is blocked under local-first policy")

        client = self._get_client()
        last_chunk: dict[str, Any] = {"status": "starting"}
        try:
            async with client.stream(
                "POST",
                "/api/pull",
                json={"model": cleaned, "stream": True},
                timeout=httpx.Timeout(None, connect=5.0),
            ) as resp:
                if resp.status_code >= 400:
                    await resp.aread()
                    self._raise_for_ollama_error(resp)
                async for line in resp.aiter_lines():
                    line = line.strip()
                    if not line:
                        continue
                    chunk = json.loads(line)
                    if not isinstance(chunk, dict):
                        continue
                    if chunk.get("error"):
                        err = str(chunk["error"])
                        if event_bus is not None:
                            event_bus.publish(
                                "model.pull",
                                job_id=job_id,
                                model=cleaned,
                                status="error",
                                error=err,
                                done=True,
                            )
                        raise ModelUnavailable(f"pull failed for '{cleaned}': {err}")
                    last_chunk = chunk
                    total = int(chunk.get("total") or 0)
                    completed = int(chunk.get("completed") or 0)
                    pct = round((completed / total) * 100.0, 1) if total > 0 else None
                    if event_bus is not None:
                        event_bus.publish(
                            "model.pull",
                            job_id=job_id,
                            model=cleaned,
                            status=str(chunk.get("status") or ""),
                            digest=str(chunk.get("digest") or ""),
                            completed=completed,
                            total=total,
                            pct=pct,
                            done=str(chunk.get("status") or "").lower() == "success",
                        )
        except (NotFound, ValidationFailed, ModelUnavailable):
            raise
        except httpx.HTTPError as exc:
            if event_bus is not None:
                event_bus.publish(
                    "model.pull",
                    job_id=job_id,
                    model=cleaned,
                    status="error",
                    error=str(exc),
                    done=True,
                )
            raise ModelUnavailable(f"Ollama unreachable during pull of '{cleaned}': {exc}") from exc

        return last_chunk

    async def import_gguf(
        self,
        name: str,
        gguf_path: str | Path,
        *,
        event_bus: EventBus | None = None,
    ) -> dict[str, Any]:
        """Validate local GGUF header/size, register blob with Ollama, and invoke `/api/create`."""
        cleaned = validate_model_name(name)
        if is_cloud_model(cleaned):
            raise ValidationFailed(f"cloud model tag '{cleaned}' is not allowed for local GGUF import")
        path = validate_gguf_file(gguf_path)

        # Compute SHA-256 digest of GGUF file in chunks
        h = hashlib.sha256()
        with path.open("rb") as f:
            while chunk := f.read(1024 * 1024):
                h.update(chunk)
        digest = f"sha256:{h.hexdigest()}"
        blob_path = f"/api/blobs/{digest}"

        client = self._get_client()
        try:
            head_resp = await client.head(blob_path, timeout=self._probe_timeout)
            if head_resp.status_code != 200:
                async def _file_stream() -> AsyncIterator[bytes]:
                    with path.open("rb") as f:
                        while block := f.read(1024 * 1024):
                            yield block

                up_resp = await client.post(
                    blob_path,
                    content=_file_stream(),
                    timeout=httpx.Timeout(600.0, connect=5.0),
                )
                if up_resp.status_code >= 400:
                    self._raise_for_ollama_error(up_resp)
        except (NotFound, ValidationFailed, ModelUnavailable):
            raise
        except httpx.HTTPError as exc:
            raise ModelUnavailable(f"Ollama unreachable during GGUF blob upload: {exc}") from exc

        resp = await self._request(
            "POST",
            "/api/create",
            json_body={
                "model": cleaned,
                "files": {path.name: digest},
                "stream": False,
            },
            timeout=httpx.Timeout(300.0, connect=5.0),
            retries=0,
        )
        data = resp.json() if resp.content else {"status": "success"}
        if event_bus is not None:
            event_bus.publish("model.imported", model=cleaned, path=str(path), digest=digest)
        return {"status": data.get("status", "success"), "digest": digest, "name": cleaned}
