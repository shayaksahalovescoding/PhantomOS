"""Authenticated HTTP + SSE client and non-blocking Qt worker pool for PHANTOM Desktop.

Design rules:
  * Desktop never touches SQLite, files, or subprocess tools directly (except user's native
    xfce4-terminal launcher); every control plane operation goes over authenticated HTTP.
  * ZERO network calls run on the Qt GUI thread: `AsyncRunner` executes every API call on
    a dedicated `QThreadPool` and marshals results back via queued Qt signals.
  * `SseListenerThread` streams `/v1/events` with bounded reconnect backoff and fast shutdown.
"""
from __future__ import annotations

import json
import os
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
from PySide6.QtCore import QCoreApplication, QObject, QRunnable, QThread, QThreadPool, Signal


def default_data_dir() -> Path:
    env = os.environ.get("PHANTOM_DATA_DIR")
    if env:
        return Path(env)
    if sys.platform == "win32":
        return Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "phantom"
    return Path(os.environ.get("XDG_DATA_HOME", str(Path.home() / ".local" / "share"))) / "phantom"


def resolve_api_url(explicit_url: str | None = None) -> str:
    if explicit_url:
        return explicit_url.rstrip("/")
    env_url = os.environ.get("PHANTOM_API_URL")
    if env_url:
        return env_url.rstrip("/")
    host = os.environ.get("PHANTOM_API_HOST", "127.0.0.1")
    port = os.environ.get("PHANTOM_API_PORT", "8765")
    return f"http://{host}:{port}"


SYSTEM_API_TOKEN_PATH = Path("/var/lib/phantom/api.token")


def resolve_api_token(data_dir: Path | None = None, explicit_token: str | None = None) -> str:
    if explicit_token is not None:
        return explicit_token.strip()
    env_tok = os.environ.get("PHANTOM_API_TOKEN")
    if env_tok:
        return env_tok.strip()
    ddir = Path(data_dir) if data_dir else default_data_dir()
    token_file = ddir / "api.token"
    if token_file.is_file():
        try:
            return token_file.read_text(encoding="utf-8").strip()
        except OSError:
            return ""
    if sys.platform != "win32" and (data_dir is None or Path(data_dir) == default_data_dir()):
        if SYSTEM_API_TOKEN_PATH.is_file():
            try:
                return SYSTEM_API_TOKEN_PATH.read_text(encoding="utf-8").strip()
            except OSError:
                return ""
    return ""


class ApiError(Exception):
    """Structured error raised by `PhantomApiClient` on offline, 4xx, or 5xx responses."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int = 0,
        code: str = "unknown",
        reasons: list[str] | None = None,
    ):
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.detail = message
        self.reasons = reasons or []

    @property
    def is_offline(self) -> bool:
        return self.status_code == 0 or self.code == "offline"

    @property
    def is_ai_unavailable(self) -> bool:
        return self.status_code == 503 or self.code == "ai_unavailable"

    @property
    def is_not_found(self) -> bool:
        return self.status_code == 404 or self.code == "not_found"

    @property
    def is_halted(self) -> bool:
        return self.status_code == 409 or self.code == "halted"

    def friendly(self) -> str:
        if self.is_offline:
            return f"API Offline — cannot reach phantom-api ({self.detail})"
        if self.is_ai_unavailable:
            return f"Local AI Unavailable (503) — non-AI controls remain active ({self.detail})"
        if self.is_halted:
            return f"System Halted (Emergency Stop active) — {self.detail}"
        if self.reasons:
            return f"[{self.code}] {self.detail} ({'; '.join(self.reasons)})"
        return f"[{self.code or self.status_code}] {self.detail}"


class PhantomApiClient:
    """Thread-safe synchronous `httpx` client covering all PHANTOM API v1 routes."""

    def __init__(
        self,
        base_url: str | None = None,
        token: str | None = None,
        *,
        data_dir: Path | None = None,
        timeout: float = 10.0,
        transport: httpx.BaseTransport | None = None,
    ):
        self.data_dir = Path(data_dir) if data_dir else default_data_dir()
        self.base_url = resolve_api_url(base_url)
        self._explicit_token = token
        self._transport = transport
        self._timeout = timeout
        self._client = httpx.Client(
            base_url=self.base_url,
            timeout=timeout,
            transport=transport,
        )

    @property
    def token(self) -> str:
        return resolve_api_token(self.data_dir, self._explicit_token)

    def set_token(self, token: str) -> None:
        self._explicit_token = token.strip()

    def close(self) -> None:
        try:
            self._client.close()
        except Exception:
            pass

    def _headers(self, auth: bool = True) -> dict[str, str]:
        if not auth:
            return {}
        tok = self.token
        return {"Authorization": f"Bearer {tok}"} if tok else {}

    def request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: Any = None,
        auth: bool = True,
    ) -> Any:
        clean_params = {k: v for k, v in (params or {}).items() if v is not None and v != ""}
        try:
            resp = self._client.request(
                method,
                path,
                params=clean_params or None,
                json=json_body,
                headers=self._headers(auth=auth),
            )
        except httpx.RequestError as exc:
            raise ApiError(str(exc), status_code=0, code="offline") from exc

        if resp.status_code >= 400:
            code = f"http_{resp.status_code}"
            detail = resp.text.strip()[:300] or f"HTTP {resp.status_code}"
            reasons: list[str] = []
            try:
                payload = resp.json()
                if isinstance(payload, dict):
                    code = str(payload.get("error") or code)
                    detail = str(payload.get("detail") or detail)
                    if isinstance(payload.get("reasons"), list):
                        reasons = [str(x) for x in payload["reasons"]]
            except Exception:
                pass
            raise ApiError(detail, status_code=resp.status_code, code=code, reasons=reasons)

        if not resp.content:
            return {}
        ctype = resp.headers.get("content-type", "")
        if "application/json" in ctype:
            return resp.json()
        try:
            return resp.json()
        except Exception:
            return {"text": resp.text}

    # ------------------------------------------------------------------ Core
    def health(self) -> dict[str, Any]:
        return self.request("GET", "/health", auth=False)

    def status(self) -> dict[str, Any]:
        return self.request("GET", "/v1/status")

    def audit(self, n: int = 100, action: str | None = None) -> list[dict[str, Any]]:
        return self.request("GET", "/v1/audit", params={"n": n, "action": action})

    def audit_verify(self) -> dict[str, Any]:
        return self.request("GET", "/v1/audit/verify")

    def estop(self, reason: str = "operator emergency stop") -> dict[str, Any]:
        return self.request("POST", "/v1/estop", json_body={"reason": reason})

    def estop_resume(self, confirm: bool = True) -> dict[str, Any]:
        return self.request("POST", "/v1/estop/resume", json_body={"confirm": confirm})

    def get_settings(self) -> dict[str, Any]:
        return self.request("GET", "/v1/settings")

    def put_settings(self, updates: dict[str, Any]) -> dict[str, Any]:
        return self.request("PUT", "/v1/settings", json_body=updates)

    def create_backup(self) -> dict[str, Any]:
        return self.request("POST", "/v1/backup")

    def list_backups(self) -> list[dict[str, Any]]:
        return self.request("GET", "/v1/backups")

    # ------------------------------------------------------------------ Tasks / Command / Approvals
    def create_task(self, objective: str, autonomy: str | None = None, scope: str | None = None) -> dict[str, Any]:
        body: dict[str, Any] = {"objective": objective}
        if autonomy:
            body["autonomy"] = autonomy
        if scope:
            body["scope"] = scope
        return self.request("POST", "/v1/tasks", json_body=body)

    def list_tasks(self, state: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        res = self.request("GET", "/v1/tasks", params={"state": state, "limit": limit})
        return res if isinstance(res, list) else res.get("tasks", [])

    def get_task(self, task_id: str) -> dict[str, Any]:
        return self.request("GET", f"/v1/tasks/{task_id}")

    def get_task_log(self, task_id: str) -> list[dict[str, Any]]:
        res = self.request("GET", f"/v1/tasks/{task_id}/log")
        return res if isinstance(res, list) else res.get("entries", [])

    def cancel_task(self, task_id: str) -> dict[str, Any]:
        return self.request("POST", f"/v1/tasks/{task_id}/cancel", json_body={})

    def pause_task(self, task_id: str) -> dict[str, Any]:
        return self.request("POST", f"/v1/tasks/{task_id}/pause", json_body={})

    def resume_task(self, task_id: str) -> dict[str, Any]:
        return self.request("POST", f"/v1/tasks/{task_id}/resume", json_body={})

    def list_approvals(self) -> list[dict[str, Any]]:
        res = self.request("GET", "/v1/approvals")
        return res if isinstance(res, list) else res.get("approvals", [])

    def resolve_approval(self, approval_id: str, approve: bool, note: str = "") -> dict[str, Any]:
        return self.request("POST", f"/v1/approvals/{approval_id}", json_body={"approve": approve, "note": note})

    def send_command(self, text: str, source: str = "text") -> dict[str, Any]:
        return self.request("POST", "/v1/command", json_body={"text": text, "source": source})

    def list_agents(self) -> list[dict[str, Any]]:
        res = self.request("GET", "/v1/agents")
        return res if isinstance(res, list) else res.get("agents", [])

    # ------------------------------------------------------------------ Scope & Policy
    def get_scope(self) -> dict[str, Any]:
        return self.request("GET", "/v1/scope")

    def activate_scope(self, name: str) -> dict[str, Any]:
        return self.request("POST", "/v1/scope/activate", json_body={"name": name})

    def evaluate_policy(self, proposal: dict[str, Any]) -> dict[str, Any]:
        return self.request("POST", "/v1/policy/evaluate", json_body=proposal)

    # ------------------------------------------------------------------ Models
    def list_models(self) -> dict[str, Any]:
        return self.request("GET", "/v1/models")

    def refresh_models(self) -> dict[str, Any]:
        return self.request("POST", "/v1/models/refresh", json_body={})

    def pull_model(self, name: str) -> dict[str, Any]:
        return self.request("POST", "/v1/models/pull", json_body={"name": name})

    def import_model(self, gguf_path: str, name: str) -> dict[str, Any]:
        return self.request("POST", "/v1/models/import", json_body={"gguf_path": gguf_path, "name": name})

    def get_model_routing(self) -> dict[str, Any]:
        return self.request("GET", "/v1/models/routing")

    def put_model_routing(self, routing: dict[str, str]) -> dict[str, Any]:
        return self.request("PUT", "/v1/models/routing", json_body=routing)

    def get_model_resources(self) -> dict[str, Any]:
        return self.request("GET", "/v1/models/resources")

    def unload_model(self, name: str) -> dict[str, Any]:
        return self.request("POST", f"/v1/models/{name}/unload", json_body={})

    def probe_model_health(self, name: str) -> dict[str, Any]:
        return self.request("POST", f"/v1/models/{name}/health", json_body={})

    # ------------------------------------------------------------------ Tools
    def list_tools(self, category: str | None = None, installed: bool | None = None) -> list[dict[str, Any]]:
        params: dict[str, Any] = {}
        if category:
            params["category"] = category
        if installed is not None:
            params["installed"] = str(installed).lower()
        res = self.request("GET", "/v1/tools", params=params)
        return res if isinstance(res, list) else res.get("tools", [])

    def get_tool(self, name: str) -> dict[str, Any]:
        return self.request("GET", f"/v1/tools/{name}")

    def verify_tool(self, name: str) -> dict[str, Any]:
        return self.request("POST", f"/v1/tools/{name}/verify", json_body={})

    def refresh_tools(self) -> dict[str, Any]:
        return self.request("POST", "/v1/tools/refresh", json_body={})

    def launch_tool(self, name: str) -> dict[str, Any]:
        return self.request("POST", f"/v1/tools/{name}/launch", json_body={})

    def explain_tool(self, name: str) -> dict[str, Any]:
        return self.request("POST", f"/v1/tools/{name}/explain", json_body={})

    # ------------------------------------------------------------------ Memory & Intelligence
    def search_memory(self, q: str = "", category: str | None = None, limit: int = 25) -> list[dict[str, Any]]:
        res = self.request("GET", "/v1/memory/search", params={"q": q, "category": category, "limit": limit})
        return res if isinstance(res, list) else res.get("results", [])

    def add_memory(self, category: str, content: str, source: str, metadata: dict[str, Any] | None = None) -> dict[str, Any]:
        return self.request("POST", "/v1/memory", json_body={"category": category, "content": content, "source": source, "metadata": metadata or {}})

    def update_memory(self, mem_id: str, body: dict[str, Any]) -> dict[str, Any]:
        return self.request("PUT", f"/v1/memory/{mem_id}", json_body=body)

    def delete_memory(self, mem_id: str) -> dict[str, Any]:
        return self.request("DELETE", f"/v1/memory/{mem_id}")

    def export_memory(self) -> dict[str, Any]:
        return self.request("GET", "/v1/memory/export")

    def memory_stats(self) -> dict[str, Any]:
        return self.request("GET", "/v1/memory/stats")

    def intel_sources(self) -> list[dict[str, Any]]:
        res = self.request("GET", "/v1/intel/sources")
        return res if isinstance(res, list) else res.get("sources", [])

    def sync_intel(self, sources: list[str]) -> dict[str, Any]:
        return self.request("POST", "/v1/intel/sync", json_body={"sources": sources})

    def import_intel(self, source: str, path: str) -> dict[str, Any]:
        return self.request("POST", "/v1/intel/import", json_body={"source": source, "path": path})

    def search_intel(self, q: str, source: str | None = None) -> list[dict[str, Any]]:
        res = self.request("GET", "/v1/intel/search", params={"q": q, "source": source})
        return res if isinstance(res, list) else res.get("results", [])

    def get_cve(self, cve_id: str) -> dict[str, Any]:
        return self.request("GET", f"/v1/intel/cve/{cve_id}")

    def get_attack_technique(self, technique_id: str) -> dict[str, Any]:
        return self.request("GET", f"/v1/intel/attack/{technique_id}")

    # ------------------------------------------------------------------ Evidence & Reports
    def list_evidence(self, task_id: str | None = None, kind: str | None = None) -> list[dict[str, Any]]:
        res = self.request("GET", "/v1/evidence", params={"task_id": task_id, "kind": kind})
        return res if isinstance(res, list) else res.get("evidence", [])

    def import_evidence(self, path: str, task_id: str | None = None, note: str = "") -> dict[str, Any]:
        body: dict[str, Any] = {"path": path, "note": note}
        if task_id:
            body["task_id"] = task_id
        return self.request("POST", "/v1/evidence/import", json_body=body)

    def get_evidence(self, evidence_id: str) -> dict[str, Any]:
        return self.request("GET", f"/v1/evidence/{evidence_id}")

    def verify_evidence(self, evidence_id: str) -> dict[str, Any]:
        return self.request("GET", f"/v1/evidence/{evidence_id}/verify")

    def list_findings(self, task_id: str | None = None) -> list[dict[str, Any]]:
        res = self.request("GET", "/v1/findings", params={"task_id": task_id})
        return res if isinstance(res, list) else res.get("findings", [])

    def list_reports(self) -> list[dict[str, Any]]:
        res = self.request("GET", "/v1/reports")
        return res if isinstance(res, list) else res.get("reports", [])

    def get_report(self, report_id: str, fmt: str = "md") -> Any:
        return self.request("GET", f"/v1/reports/{report_id}", params={"format": fmt})

    def generate_report(self, task_id: str) -> dict[str, Any]:
        return self.request("POST", "/v1/reports", json_body={"task_id": task_id})

    # ------------------------------------------------------------------ Lab
    def get_lab(self) -> dict[str, Any]:
        return self.request("GET", "/v1/lab")

    def list_lab_templates(self) -> list[dict[str, Any]]:
        res = self.request("GET", "/v1/lab/templates")
        return res if isinstance(res, list) else res.get("templates", [])

    def create_lab_vm(self, template: str, name: str) -> dict[str, Any]:
        return self.request("POST", "/v1/lab/create", json_body={"template": template, "name": name})

    def start_lab_vm(self, name: str) -> dict[str, Any]:
        return self.request("POST", f"/v1/lab/{name}/start", json_body={})

    def stop_lab_vm(self, name: str) -> dict[str, Any]:
        return self.request("POST", f"/v1/lab/{name}/stop", json_body={})

    def destroy_lab_vm(self, name: str) -> dict[str, Any]:
        return self.request("POST", f"/v1/lab/{name}/destroy", json_body={})

    def snapshot_lab_vm(self, name: str, snapshot: str) -> dict[str, Any]:
        return self.request("POST", f"/v1/lab/{name}/snapshot", json_body={"snapshot": snapshot})

    def restore_lab_vm(self, name: str, snapshot: str) -> dict[str, Any]:
        return self.request("POST", f"/v1/lab/{name}/restore", json_body={"snapshot": snapshot})

    def lab_vm_health(self, name: str) -> dict[str, Any]:
        return self.request("GET", f"/v1/lab/{name}/health")

    def verify_lab_isolation(self) -> dict[str, Any]:
        return self.request("POST", "/v1/lab/verify-isolation", json_body={})

    # ------------------------------------------------------------------ Monitor
    def monitor_snapshot(self) -> dict[str, Any]:
        return self.request("GET", "/v1/monitor/snapshot")

    def monitor_history(self, metric: str = "cpu", minutes: int = 15) -> list[dict[str, Any]]:
        res = self.request("GET", "/v1/monitor/history", params={"metric": metric, "minutes": minutes})
        return res if isinstance(res, list) else res.get("points", [])

    # ------------------------------------------------------------------ Workbench: Terminal
    def terminal_explain(self, command: str) -> dict[str, Any]:
        return self.request("POST", "/v1/terminal/explain", json_body={"command": command})

    def terminal_interpret(self, command: str, output: str) -> dict[str, Any]:
        return self.request("POST", "/v1/terminal/interpret", json_body={"command": command, "output": output})

    def terminal_run(self, tool: str, args: dict[str, Any]) -> dict[str, Any]:
        return self.request("POST", "/v1/terminal/run", json_body={"tool": tool, "args": args})

    def terminal_history(self) -> list[dict[str, Any]]:
        res = self.request("GET", "/v1/terminal/history")
        return res if isinstance(res, list) else res.get("history", [])

    # ------------------------------------------------------------------ Workbench: Forensics
    def forensics_hash(self, target: str, algos: list[str] | None = None, *, is_evidence_id: bool = False) -> dict[str, Any]:
        key = "evidence_id" if is_evidence_id else "path"
        return self.request("POST", "/v1/forensics/hash", json_body={key: target, "algos": algos or ["sha256", "sha1", "md5"]})

    def forensics_metadata(self, target: str, *, is_evidence_id: bool = False) -> dict[str, Any]:
        key = "evidence_id" if is_evidence_id else "path"
        return self.request("POST", "/v1/forensics/metadata", json_body={key: target})

    def forensics_timeline(self, target: str, *, is_evidence_id: bool = False) -> list[dict[str, Any]]:
        key = "evidence_id" if is_evidence_id else "path"
        res = self.request("POST", "/v1/forensics/timeline", json_body={key: target})
        return res if isinstance(res, list) else res.get("events", [])

    def forensics_browse(self, path: str = "") -> list[dict[str, Any]]:
        res = self.request("GET", "/v1/forensics/browse", params={"path": path})
        return res if isinstance(res, list) else res.get("entries", [])

    def forensics_export(self, body: dict[str, Any] | None = None) -> dict[str, Any]:
        return self.request("POST", "/v1/forensics/export", json_body=body or {})

    # ------------------------------------------------------------------ Workbench: Reverse Engineering
    def re_inspect(self, target: str, *, is_evidence_id: bool = False) -> dict[str, Any]:
        key = "evidence_id" if is_evidence_id else "path"
        return self.request("POST", "/v1/re/inspect", json_body={key: target})

    def re_disassemble(self, path: str, symbol_or_address: str = "main") -> dict[str, Any]:
        body: dict[str, Any] = {"path": path}
        if symbol_or_address.startswith("0x"):
            body["address"] = symbol_or_address
        else:
            body["symbol"] = symbol_or_address
        return self.request("POST", "/v1/re/disassemble", json_body=body)

    def re_ghidra(self, path: str) -> dict[str, Any]:
        return self.request("POST", "/v1/re/ghidra", json_body={"path": path})

    def re_explain(self, code: str) -> dict[str, Any]:
        return self.request("POST", "/v1/re/explain", json_body={"code": code})

    # ------------------------------------------------------------------ Workbench: OSINT
    def list_osint_workspaces(self) -> list[dict[str, Any]]:
        res = self.request("GET", "/v1/osint/workspaces")
        return res if isinstance(res, list) else res.get("workspaces", [])

    def create_osint_workspace(self, name: str, description: str = "") -> dict[str, Any]:
        return self.request("POST", "/v1/osint/workspaces", json_body={"name": name, "description": description})

    def add_osint_entity(self, ws: str, entity: dict[str, Any]) -> dict[str, Any]:
        return self.request("POST", f"/v1/osint/{ws}/entities", json_body=entity)

    def add_osint_relation(self, ws: str, relation: dict[str, Any]) -> dict[str, Any]:
        return self.request("POST", f"/v1/osint/{ws}/relations", json_body=relation)

    def add_osint_source(self, ws: str, source: dict[str, Any]) -> dict[str, Any]:
        return self.request("POST", f"/v1/osint/{ws}/sources", json_body=source)

    def get_osint_graph(self, ws: str) -> dict[str, Any]:
        return self.request("GET", f"/v1/osint/{ws}/graph")

    def export_osint_workspace(self, ws: str) -> dict[str, Any]:
        return self.request("GET", f"/v1/osint/{ws}/export")

    def run_osint_research(self, ws: str, query: str) -> dict[str, Any]:
        return self.request("POST", f"/v1/osint/{ws}/research", json_body={"query": query})

    # ------------------------------------------------------------------ Workbench: Network
    def network_assets(self) -> list[dict[str, Any]]:
        res = self.request("GET", "/v1/network/assets")
        return res if isinstance(res, list) else res.get("assets", [])

    def network_graph(self) -> dict[str, Any]:
        return self.request("GET", "/v1/network/graph")

    def network_history(self) -> list[dict[str, Any]]:
        res = self.request("GET", "/v1/network/history")
        return res if isinstance(res, list) else res.get("history", [])

    def analyze_pcap(self, evidence_id: str) -> dict[str, Any]:
        return self.request("POST", "/v1/network/pcap/analyze", json_body={"evidence_id": evidence_id})

    # ------------------------------------------------------------------ Voice
    def voice_status(self) -> dict[str, Any]:
        return self.request("GET", "/v1/voice/status")


# ------------------------------------------------------------------ Non-blocking Qt worker pool
class _TaskSignals(QObject):
    succeeded = Signal(int, object)
    failed = Signal(int, object)


class _ApiRunnable(QRunnable):
    def __init__(self, job_id: int, fn: Callable[[], Any], signals: _TaskSignals, cancelled: threading.Event):
        super().__init__()
        self.setAutoDelete(True)
        self._job_id = job_id
        self._fn = fn
        self._signals = signals
        self._cancelled = cancelled

    def run(self) -> None:
        if self._cancelled.is_set():
            return
        try:
            result = self._fn()
        except Exception as exc:
            if not self._cancelled.is_set():
                try:
                    self._signals.failed.emit(self._job_id, exc)
                except RuntimeError:
                    pass
            return
        if not self._cancelled.is_set():
            try:
                self._signals.succeeded.emit(self._job_id, result)
            except RuntimeError:
                pass


class AsyncRunner(QObject):
    """Dispatches API callables to a `QThreadPool` and invokes UI callbacks on the main thread."""

    def __init__(self, parent: QObject | None = None, max_threads: int = 6):
        super().__init__(parent)
        self.pool = QThreadPool(self)
        self.pool.setMaxThreadCount(max_threads)
        self._signals = _TaskSignals(self)
        self._signals.succeeded.connect(self._on_succeeded)
        self._signals.failed.connect(self._on_failed)
        self._cancelled = threading.Event()
        self._next_id = 0
        self._callbacks: dict[int, tuple[Callable[[Any], None] | None, Callable[[ApiError], None] | None]] = {}

    def run(
        self,
        fn: Callable[[], Any],
        on_success: Callable[[Any], None] | None = None,
        on_error: Callable[[ApiError], None] | None = None,
    ) -> int:
        if self._cancelled.is_set():
            return -1
        self._next_id += 1
        jid = self._next_id
        self._callbacks[jid] = (on_success, on_error)
        runnable = _ApiRunnable(jid, fn, self._signals, self._cancelled)
        self.pool.start(runnable)
        return jid

    def _on_succeeded(self, job_id: int, result: object) -> None:
        cbs = self._callbacks.pop(job_id, None)
        if cbs and cbs[0] is not None and not self._cancelled.is_set():
            cbs[0](result)

    def _on_failed(self, job_id: int, exc: object) -> None:
        cbs = self._callbacks.pop(job_id, None)
        if cbs and cbs[1] is not None and not self._cancelled.is_set():
            err = exc if isinstance(exc, ApiError) else ApiError(str(exc), status_code=0, code="client_error")
            cbs[1](err)

    def wait_for_idle(self, timeout_ms: int = 5000) -> bool:
        """Wait for active threadpool jobs AND pump Qt events so UI slots complete."""
        deadline = time.monotonic() + (timeout_ms / 1000.0)
        while time.monotonic() < deadline:
            done = self.pool.waitForDone(25)
            QCoreApplication.processEvents()
            if done and not self._callbacks:
                QCoreApplication.processEvents()
                return True
        QCoreApplication.processEvents()
        return not self._callbacks

    def shutdown(self) -> None:
        self._cancelled.set()
        self._callbacks.clear()
        self.pool.clear()
        self.pool.waitForDone(2000)


class SseListenerThread(QThread):
    """Background `QThread` streaming `/v1/events` with reconnect backoff."""

    event_received = Signal(dict)
    connection_changed = Signal(bool, str)

    def __init__(
        self,
        base_url: str,
        token_provider: Callable[[], str],
        *,
        prefix: str = "",
        parent: QObject | None = None,
    ):
        super().__init__(parent)
        self.base_url = base_url.rstrip("/")
        self._token_provider = token_provider
        self.prefix = prefix
        self._stop_event = threading.Event()
        self._client_lock = threading.Lock()
        self._active_client: httpx.Client | None = None

    def stop(self) -> None:
        self._stop_event.set()
        with self._client_lock:
            client = self._active_client
        if client is not None:
            try:
                client.close()
            except Exception:
                pass
        self.wait(2500)

    def run(self) -> None:
        backoff = 0.25
        params = {"prefix": self.prefix} if self.prefix else None
        while not self._stop_event.is_set():
            tok = self._token_provider()
            headers = {"Authorization": f"Bearer {tok}"} if tok else {}
            client = httpx.Client(
                base_url=self.base_url,
                timeout=httpx.Timeout(connect=2.5, read=20.0, write=5.0, pool=5.0),
            )
            with self._client_lock:
                self._active_client = client
            try:
                with client.stream("GET", "/v1/events", params=params, headers=headers) as resp:
                    if resp.status_code != 200:
                        self.connection_changed.emit(False, f"HTTP {resp.status_code}")
                    else:
                        self.connection_changed.emit(True, "connected")
                        backoff = 0.25
                        for line in resp.iter_lines():
                            if self._stop_event.is_set():
                                break
                            if not line or line.startswith(":"):
                                continue
                            if line.startswith("data:"):
                                raw = line[5:].strip()
                                try:
                                    payload = json.loads(raw)
                                    if isinstance(payload, dict):
                                        self.event_received.emit(payload)
                                except Exception:
                                    continue
            except Exception as exc:
                if not self._stop_event.is_set():
                    self.connection_changed.emit(False, str(exc)[:120])
            finally:
                with self._client_lock:
                    self._active_client = None
                try:
                    client.close()
                except Exception:
                    pass

            if self._stop_event.is_set():
                break
            self._stop_event.wait(backoff)
            backoff = min(backoff * 2.0, 4.0)
