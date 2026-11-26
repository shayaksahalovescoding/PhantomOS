"""FastAPI application factory. Local-only, token-authenticated, module routers auto-loaded."""
from __future__ import annotations

import asyncio
import importlib
import json
import time
from collections.abc import AsyncIterator
from typing import Any

from fastapi import APIRouter, Depends, FastAPI, Header, Query, Request
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .. import __version__
from ..core.auth import check_token, parse_bearer
from ..core.errors import (
    AuthError,
    DatabaseError,
    ExecutorHalted,
    ModelUnavailable,
    NotFound,
    PhantomError,
    PolicyDenied,
    ValidationFailed,
)
from ..core.services import Services
from ..core.settings import SettingsStore

# Modules whose api.py exposes make_router(svc). Missing modules degrade, they do not crash the API.
DEFAULT_MODULES = [
    "orchestrator", "policy", "models", "registry", "memory", "intelligence", "evidence",
    "reporting", "lab", "monitor", "workbench", "voice",
]

_ERROR_MAP: list[tuple[type[Exception], int, str]] = [
    (AuthError, 401, "unauthorized"),
    (PolicyDenied, 403, "policy_denied"),
    (NotFound, 404, "not_found"),
    (ValidationFailed, 400, "invalid_request"),
    (ExecutorHalted, 409, "halted"),
    (ModelUnavailable, 503, "ai_unavailable"),
    (DatabaseError, 500, "database_error"),
]


class EstopBody(BaseModel):
    reason: str = "operator request"


class ResumeBody(BaseModel):
    confirm: bool = False


def create_app(svc: Services, modules: list[str] | None = None) -> FastAPI:
    started = time.monotonic()
    app = FastAPI(title="PHANTOM API", version=__version__, docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost", "[::1]", "testserver"])
    settings = svc.extra.get("settings") or SettingsStore(svc.db)
    svc.register("settings", settings)
    svc.extra.setdefault("api_modules", {})

    @app.exception_handler(PhantomError)
    async def _phantom_err(_: Request, exc: PhantomError) -> JSONResponse:
        for cls, status, code in _ERROR_MAP:
            if isinstance(exc, cls):
                body = {"error": code, "detail": str(exc)}
                if isinstance(exc, PolicyDenied):
                    body["reasons"] = exc.reasons
                return JSONResponse(body, status_code=status)
        return JSONResponse({"error": "internal", "detail": str(exc)}, status_code=500)

    async def require_auth(authorization: str | None = Header(default=None)) -> None:
        check_token(parse_bearer(authorization), svc.api_token)

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    core = APIRouter(prefix="/v1", dependencies=[Depends(require_auth)])

    def _halted() -> bool:
        ex = svc.extra.get("executor")
        return bool(ex and ex.is_halted())

    @core.get("/status")
    async def status() -> dict[str, Any]:
        mods = svc.extra.get("api_modules", {})
        ai: dict[str, Any] = {"available": False, "models_loaded": []}
        gw = svc.extra.get("models")
        if gw is not None:
            try:
                ai["available"] = bool(await gw.available())
                if hasattr(gw, "loaded_models"):
                    ai["models_loaded"] = list(await gw.loaded_models())
            except Exception as e:  # status must never fail because a dependency is down
                ai["detail"] = str(e)
        counts: dict[str, int] = {}
        try:
            counts["tasks_active"] = svc.db.one(
                "SELECT COUNT(*) n FROM sqlite_master WHERE name='tasks'"
            )["n"] and svc.db.one("SELECT COUNT(*) n FROM tasks WHERE state IN ('planning','running','verifying','awaiting_approval')")["n"] or 0
        except Exception:
            counts["tasks_active"] = 0
        return {
            "version": __version__,
            "uptime_s": round(time.monotonic() - started, 1),
            "autonomy_default": settings.get("autonomy_default", svc.config.default_autonomy.value),
            "halted": _halted(),
            "services": {k: {"ok": v == "ok", "detail": v} for k, v in mods.items()},
            "ai": ai,
            "counts": counts,
        }

    @core.get("/events")
    async def events(
        request: Request,
        prefix: str = Query(default=""),
        max_events: int | None = Query(default=None, ge=1),
    ) -> StreamingResponse:
        return StreamingResponse(_sse(svc, prefix, request, max_events=max_events), media_type="text/event-stream", headers={"Cache-Control": "no-store"})

    @core.get("/audit")
    async def audit(n: int = Query(default=100, ge=1, le=1000), action: str | None = None) -> list[dict[str, Any]]:
        return [r.__dict__ for r in svc.audit.tail(n, action)]

    @core.get("/audit/verify")
    async def audit_verify() -> dict[str, Any]:
        ok, err = svc.audit.verify()
        return {"ok": ok, "error": err, "count": svc.audit.count()}

    @core.post("/estop")
    async def estop(body: EstopBody) -> dict[str, Any]:
        ex = svc.extra.get("executor")
        killed = await ex.emergency_stop(body.reason) if ex else 0
        svc.audit.append("operator", "estop", "", {"reason": body.reason, "killed": killed})
        svc.events.publish("estop", reason=body.reason, killed=killed)
        return {"killed": killed, "halted": True}

    @core.post("/estop/resume")
    async def estop_resume(body: ResumeBody) -> dict[str, Any]:
        if not body.confirm:
            raise ValidationFailed("confirm must be true")
        ex = svc.extra.get("executor")
        if ex:
            ex.resume()
        svc.audit.append("operator", "estop_resume", "", {})
        svc.events.publish("estop.resume")
        return {"halted": False}

    @core.get("/settings")
    async def get_settings() -> dict[str, Any]:
        base = {"autonomy_default": svc.config.default_autonomy.value, "allow_online_sync": svc.config.allow_online_sync,
                "model_keep_alive": svc.config.model_keep_alive}
        return {**base, **settings.get_all(), "_editable": settings.allowed_keys()}

    @core.put("/settings")
    async def put_settings(body: dict[str, Any]) -> dict[str, Any]:
        applied = {k: settings.put(k, v) for k, v in body.items()}
        svc.audit.append("operator", "settings_change", "", applied)
        svc.events.publish("settings.changed", **applied)
        return applied

    @core.post("/backup")
    async def backup() -> dict[str, Any]:
        from datetime import datetime, timezone

        dest = svc.config.backups_dir / f"phantom-{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}.db"
        path = svc.db.backup(dest)
        svc.audit.append("operator", "backup", str(path), {})
        return {"path": str(path), "verified": True}

    @core.get("/backups")
    async def backups() -> list[dict[str, Any]]:
        d = svc.config.backups_dir
        return [{"path": str(p), "size": p.stat().st_size} for p in sorted(d.glob("*.db"))] if d.exists() else []

    app.include_router(core)

    for name in modules if modules is not None else DEFAULT_MODULES:
        try:
            mod = importlib.import_module(f"phantom.{name}.api")
            router = mod.make_router(svc)
            app.include_router(router, dependencies=[Depends(require_auth)])
            svc.extra["api_modules"][name] = "ok"
        except ModuleNotFoundError as e:
            svc.extra["api_modules"][name] = f"absent: {e.name}"
        except Exception as e:  # a broken module degrades status, not the whole API
            svc.extra["api_modules"][name] = f"error: {type(e).__name__}: {e}"
    return app


async def _sse(svc: Services, prefix: str, request: Request | None = None, max_events: int | None = None) -> AsyncIterator[str]:
    q, unsub = svc.events.async_queue(prefix)
    idle_ticks = 0
    sent = 0
    try:
        yield ": connected\n\n"
        for ev in svc.events.recent(prefix)[-20:]:
            yield f"data: {json.dumps({'topic': ev.topic, 'data': ev.data, 'ts': ev.ts, 'seq': ev.seq}, default=str)}\n\n"
            sent += 1
            if max_events is not None and sent >= max_events:
                return
        while True:
            if request is not None and await request.is_disconnected():
                break
            try:
                ev = await asyncio.wait_for(q.get(), timeout=0.25)
                idle_ticks = 0
                yield f"data: {json.dumps({'topic': ev.topic, 'data': ev.data, 'ts': ev.ts, 'seq': ev.seq}, default=str)}\n\n"
                sent += 1
                if max_events is not None and sent >= max_events:
                    return
            except asyncio.TimeoutError:
                idle_ticks += 1
                if idle_ticks >= 60:
                    idle_ticks = 0
                    yield ": keepalive\n\n"
    finally:
        unsub()
