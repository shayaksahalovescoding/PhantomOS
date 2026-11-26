"""Privilege-separated Unix socket IPC between unprivileged phantom-api and phantom-executor."""
from __future__ import annotations

import asyncio
import json
import os
import socket
import struct
from pathlib import Path
from typing import Any

from ..core.audit import AuditLog
from ..core.config import PhantomConfig
from ..core.errors import ExecutorHalted, PolicyDenied
from ..core.events import EventBus
from ..core.interfaces import Executor
from ..core.services import Services
from ..core.types import ExecRequest, ExecResult, ExecStatus
from .broker import ExecutionBroker

MAX_FRAME_BYTES = 8 * 1024 * 1024
DEFAULT_ALLOWLIST_PATH = Path("/etc/phantom/executor-allowlist.json")


def load_allowlist(path: Path | None = None) -> dict[str, dict[str, Any]]:
    p = path or DEFAULT_ALLOWLIST_PATH
    if not p.is_file():
        return {}
    return json.loads(p.read_text(encoding="utf-8")) or {}


async def _send_frame(writer: asyncio.StreamWriter, obj: dict[str, Any]) -> None:
    payload = json.dumps(obj).encode("utf-8")
    writer.write(struct.pack("!I", len(payload)) + payload)
    await writer.drain()


async def _recv_frame(reader: asyncio.StreamReader) -> dict[str, Any]:
    hdr = await reader.readexactly(4)
    (length,) = struct.unpack("!I", hdr)
    if length <= 0 or length > MAX_FRAME_BYTES:
        raise ValueError(f"invalid IPC frame length: {length}")
    body = await reader.readexactly(length)
    return json.loads(body.decode("utf-8"))


class ExecutorServer:
    """Privileged isolated executor daemon listening on a Unix domain socket with SO_PEERCRED auth."""

    def __init__(
        self,
        broker: ExecutionBroker,
        socket_path: Path | str,
        *,
        allowed_uids: set[int] | None = None,
        allowlist_path: Path | None = None,
        enforce_allowlist: bool = True,
    ):
        self.broker = broker
        self.socket_path = Path(socket_path)
        self.allowed_uids = allowed_uids
        self.allowlist_path = allowlist_path
        self.enforce_allowlist = enforce_allowlist
        self._server: asyncio.AbstractServer | None = None

    def _peer_authorized(self, writer: asyncio.StreamWriter) -> bool:
        if os.name == "nt" or self.allowed_uids is None:
            return True
        sock = writer.get_extra_info("socket")
        if sock is None:
            return False
        if not hasattr(socket, "SO_PEERCRED"):
            return True
        creds = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        _pid, uid, _gid = struct.unpack("3i", creds)
        return uid in self.allowed_uids or uid == 0

    def _validate_request(self, req: ExecRequest) -> None:
        if not req.argv:
            raise PolicyDenied("empty argv")
        bin_path = str(Path(req.argv[0]).resolve())
        if not os.path.isabs(bin_path):
            raise PolicyDenied("executor requires absolute binary path")
        if self.enforce_allowlist:
            allow = load_allowlist(self.allowlist_path)
            entry = allow.get(req.tool)
            if not entry:
                raise PolicyDenied(f"tool '{req.tool}' is not in executor server allowlist")
            allowed_path = str(Path(entry["path"]).resolve())
            if bin_path != allowed_path:
                raise PolicyDenied(f"binary path '{bin_path}' mismatches allowlisted path '{allowed_path}'")

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            if not self._peer_authorized(writer):
                await _send_frame(writer, {"ok": False, "error": "unauthorized_peer"})
                return
            msg = await _recv_frame(reader)
            op = msg.get("op")
            if op == "run":
                req = ExecRequest(**msg["request"])
                try:
                    self._validate_request(req)
                except PolicyDenied as e:
                    await _send_frame(writer, {"ok": True, "result": ExecResult(execution_id=req.execution_id, status=ExecStatus.DENIED, stderr=str(e)).model_dump(mode="json")})
                    return
                try:
                    res = await self.broker.run(req)
                    await _send_frame(writer, {"ok": True, "result": res.model_dump(mode="json")})
                except ExecutorHalted as e:
                    await _send_frame(writer, {"ok": False, "error": "halted", "detail": str(e)})
            elif op == "estop":
                killed = await self.broker.emergency_stop(str(msg.get("reason") or "ipc estop"))
                await _send_frame(writer, {"ok": True, "killed": killed, "halted": True})
            elif op == "resume":
                self.broker.resume()
                await _send_frame(writer, {"ok": True, "halted": False})
            elif op == "status":
                await _send_frame(writer, {"ok": True, "halted": self.broker.is_halted(), "active": self.broker.active()})
            else:
                await _send_frame(writer, {"ok": False, "error": f"unknown op: {op}"})
        except Exception as e:
            try:
                await _send_frame(writer, {"ok": False, "error": str(e)})
            except Exception:
                pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def start(self) -> None:
        self.socket_path.parent.mkdir(parents=True, exist_ok=True)
        self.socket_path.unlink(missing_ok=True)
        self._server = await asyncio.start_unix_server(self._handle_client, path=str(self.socket_path))
        try:
            os.chmod(self.socket_path, 0o660)
        except OSError:
            pass

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        self.socket_path.unlink(missing_ok=True)


class ExecutorClient(Executor):
    """Executor proxy communicating with ExecutorServer over a Unix domain socket."""

    def __init__(self, socket_path: Path | str):
        self.socket_path = Path(socket_path)
        self._halted_cache = False

    async def _rpc(self, payload: dict[str, Any]) -> dict[str, Any]:
        reader, writer = await asyncio.open_unix_connection(str(self.socket_path))
        try:
            await _send_frame(writer, payload)
            return await _recv_frame(reader)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def run(self, request: ExecRequest) -> ExecResult:
        resp = await self._rpc({"op": "run", "request": request.model_dump(mode="json")})
        if not resp.get("ok"):
            if resp.get("error") == "halted":
                self._halted_cache = True
                raise ExecutorHalted(resp.get("detail", "executor halted"))
            return ExecResult(execution_id=request.execution_id, status=ExecStatus.ERROR, stderr=str(resp.get("error", "ipc error")))
        return ExecResult(**resp["result"])

    async def emergency_stop(self, reason: str) -> int:
        self._halted_cache = True
        resp = await self._rpc({"op": "estop", "reason": reason})
        return int(resp.get("killed", 0))

    def is_halted(self) -> bool:
        return self._halted_cache

    def resume(self) -> None:
        self._halted_cache = False
        # Schedule async resume if running in an event loop, else run synchronously via socket
        try:
            loop = asyncio.get_running_loop()
            loop.create_task(self._rpc({"op": "resume"}))
        except RuntimeError:
            asyncio.run(self._rpc({"op": "resume"}))


def build_executor(svc: Services) -> Executor:
    sock = svc.config.executor_socket
    if os.name != "nt" and sock and Path(sock).exists():
        ex: Executor = ExecutorClient(sock)
    else:
        ex = ExecutionBroker(svc.config, audit=svc.audit, events=svc.events)
    svc.register("executor", ex)
    return ex
