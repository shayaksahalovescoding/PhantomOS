"""FastAPI router for `/v1/scope`, `/v1/policy`, and `/v1/approvals`.

Deliberately exposes NO route to create or modify ScopeSpec rules.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter
from pydantic import BaseModel, ConfigDict

from ..core.errors import ValidationFailed
from ..core.services import Services
from ..core.types import ToolProposal
from .approvals import ApprovalQueue
from .engine import PolicyEngine, build_policy_engine
from .scope import ScopeLoader


class ActivateScopeBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str


class ApprovalDecisionBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    approve: bool
    note: str = ""


def make_router(svc: Services) -> APIRouter:
    router = APIRouter(prefix="/v1", tags=["policy"])
    engine: PolicyEngine = svc.extra.get("policy") or build_policy_engine(svc)
    loader: ScopeLoader = svc.extra["scope_loader"]
    approvals: ApprovalQueue = svc.extra["approvals"]

    @router.get("/scope")
    async def get_scope() -> dict[str, Any]:
        active = loader.active_scope()
        return {
            "active": active.model_dump(mode="json") if active else None,
            "available": loader.list_scopes(),
        }

    @router.post("/scope/activate")
    async def activate_scope(body: ActivateScopeBody) -> dict[str, Any]:
        spec = loader.activate(body.name)
        svc.audit.append("operator", "scope.activate", body.name, {"authorized_by": spec.authorized_by})
        svc.events.publish("scope.activated", name=body.name)
        return {"active": spec.model_dump(mode="json")}

    @router.post("/policy/evaluate")
    async def dry_run_evaluate(proposal: ToolProposal) -> dict[str, Any]:
        dec = engine.evaluate(proposal)
        return dec.model_dump(mode="json")

    @router.get("/approvals")
    async def list_approvals(task_id: str | None = None) -> list[dict[str, Any]]:
        return approvals.list_pending(task_id=task_id)

    @router.post("/approvals/{approval_id}")
    async def decide_approval(approval_id: str, body: ApprovalDecisionBody) -> dict[str, Any]:
        if not isinstance(body.approve, bool):
            raise ValidationFailed("approve must be boolean")
        return approvals.decide(approval_id, body.approve, note=body.note, actor="operator")

    return router
