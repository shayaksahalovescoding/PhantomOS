"""FastAPI router for `/v1/tools`."""
from __future__ import annotations

import os
import subprocess
from typing import Any

from fastapi import APIRouter, Query

from ..core.errors import ModelUnavailable, NotFound, PolicyDenied
from ..core.services import Services
from ..core.types import ChatMessage, ModelRole
from .registry import ToolRegistry, build_tool_registry


def make_router(svc: Services) -> APIRouter:
    reg: ToolRegistry = svc.extra.get("registry") or build_tool_registry(svc, auto_refresh=False)
    router = APIRouter(prefix="/v1/tools", tags=["registry"])

    @router.get("")
    async def list_tools(
        category: str | None = Query(default=None),
        installed: bool | None = Query(default=None),
        capability: str | None = Query(default=None),
    ) -> list[dict[str, Any]]:
        rows = reg.search(category=category, capability=capability, installed=installed)
        return [
            {
                "name": r["spec"]["name"],
                "category": r["spec"]["category"],
                "description": r["spec"]["description"],
                "risk": r["spec"]["risk"],
                "gui": r["spec"]["gui"],
                "capabilities": r["spec"]["capabilities"],
                "package": r["spec"]["package"],
                "license": r["spec"]["license"],
                "redistributable": r["spec"]["redistributable"],
                **r["status"],
            }
            for r in rows
        ]

    @router.get("/health")
    async def tools_health() -> dict[str, Any]:
        return reg.integration_health()

    @router.post("/refresh")
    async def refresh_tools() -> dict[str, Any]:
        statuses = reg.refresh(run_verify=True)
        svc.audit.append("system", "tools.refresh", "", {"count": len(statuses)})
        return {"health": reg.integration_health(), "tools": [s.model_dump(mode="json") for s in statuses]}

    @router.get("/{name}")
    async def get_tool(name: str) -> dict[str, Any]:
        sp = reg.spec(name)
        if sp is None:
            raise NotFound(f"unknown tool: {name}")
        return {"spec": sp.model_dump(mode="json"), "status": reg.status(name).model_dump(mode="json")}

    @router.post("/{name}/verify")
    async def verify_tool(name: str) -> dict[str, Any]:
        st = reg.verify(name)
        svc.audit.append("system", "tools.verify", name, st.model_dump(mode="json"))
        return st.model_dump(mode="json")

    @router.post("/{name}/launch")
    async def launch_gui_tool(name: str) -> dict[str, Any]:
        sp = reg.spec(name)
        if sp is None:
            raise NotFound(f"unknown tool: {name}")
        if not sp.gui:
            raise PolicyDenied(f"tool '{name}' is not a GUI launcher tool; execute CLI tools via /v1/tasks or /v1/terminal/run")
        path = reg.resolve_path(name)
        if not path:
            raise NotFound(f"tool '{name}' is not installed")
        env = {k: os.environ[k] for k in ("DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "HOME", "USER", "PATH", "DBUS_SESSION_BUS_ADDRESS") if k in os.environ}
        proc = subprocess.Popen([path], shell=False, env=env, start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        svc.audit.append("operator", "tools.launch", name, {"pid": proc.pid, "path": path})
        return {"launched": True, "tool": name, "pid": proc.pid}

    @router.post("/{name}/explain")
    async def explain_tool(name: str) -> dict[str, Any]:
        ctx = reg.explain_context(name)
        gw = svc.extra.get("models")
        if gw is None or not await gw.available():
            raise ModelUnavailable("Ollama / local model gateway is unavailable")
        msg = await gw.chat(
            ModelRole.RESEARCH,
            [
                ChatMessage(role="system", content="You explain cybersecurity tools concisely based ONLY on the provided grounded specification. Do not invent flags."),
                ChatMessage(role="user", content=f"Explain this tool and its safe usage:\n\n{ctx}"),
            ],
            temperature=0.1,
        )
        return {"tool": name, "explanation": msg.content, "grounded_spec": ctx}

    return router
