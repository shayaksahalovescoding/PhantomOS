"""FastAPI router for `/v1/lab` routes."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter
from pydantic import BaseModel, ConfigDict

from ..core.services import Services
from .manager import LabManager, build_lab_manager


class CreateVmBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    template: str
    name: str
    network_mode: str | None = None
    cidr: str | None = None


class SnapshotBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    snapshot: str


class ImportImageBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    path: str
    expected_sha256: str


class VerifyIsolationBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    lab_name: str | None = None


def make_router(svc: Services) -> APIRouter:
    mgr: LabManager = build_lab_manager(svc)
    router = APIRouter(prefix="/v1/lab", tags=["lab"])

    @router.get("")
    async def get_lab() -> dict[str, Any]:
        return mgr.status_overview()

    @router.get("/templates")
    async def get_templates() -> list[dict[str, Any]]:
        return mgr.list_templates()

    @router.post("/images/import")
    async def import_image(body: ImportImageBody) -> dict[str, Any]:
        return mgr.import_image(body.name, body.path, body.expected_sha256)

    @router.post("/create")
    async def create_vm(body: CreateVmBody) -> dict[str, Any]:
        return mgr.create_vm(body.template, body.name, network_mode=body.network_mode, cidr=body.cidr)

    @router.post("/{name}/start")
    async def start_vm(name: str) -> dict[str, Any]:
        return mgr.start_vm(name)

    @router.post("/{name}/stop")
    async def stop_vm(name: str) -> dict[str, Any]:
        return mgr.stop_vm(name)

    @router.post("/{name}/destroy")
    async def destroy_vm(name: str) -> dict[str, Any]:
        return mgr.destroy_vm(name)

    @router.post("/{name}/snapshot")
    async def snapshot_vm(name: str, body: SnapshotBody) -> dict[str, Any]:
        return mgr.snapshot_vm(name, body.snapshot)

    @router.post("/{name}/restore")
    async def restore_vm(name: str, body: SnapshotBody) -> dict[str, Any]:
        return mgr.restore_vm(name, body.snapshot)

    @router.get("/{name}/health")
    async def vm_health(name: str) -> dict[str, Any]:
        return mgr.vm_health(name)

    @router.post("/verify-isolation")
    async def verify_isolation(body: VerifyIsolationBody | None = None) -> dict[str, Any]:
        lab_name = body.lab_name if body else None
        return mgr.verify_isolation(lab_name).to_dict()

    return router
