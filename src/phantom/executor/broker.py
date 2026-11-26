"""Hardened subprocess ExecutionBroker implementing core.interfaces.Executor."""
from __future__ import annotations

import asyncio
import hashlib
import os
import signal
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import psutil

from ..core.audit import AuditLog
from ..core.config import PhantomConfig
from ..core.errors import ExecutorHalted
from ..core.events import EventBus
from ..core.interfaces import Executor
from ..core.types import ExecRequest, ExecResult, ExecStatus, utcnow
from .sandbox import SandboxPlan, build_sandbox_argv


@dataclass
class _ActiveProc:
    execution_id: str
    task_id: str
    tool: str
    proc: asyncio.subprocess.Process
    pid: int
    started_at: float
    cancelled: bool = False


def _scrub_env(workdir: Path, extra: dict[str, str]) -> dict[str, str]:
    env = {
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" if os.name != "nt" else os.environ.get("PATH", ""),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "HOME": str(workdir),
        "TMPDIR": "/tmp" if os.name != "nt" else str(workdir),
    }
    if os.name == "nt":
        for k in ("SystemRoot", "WINDIR", "PATHEXT", "COMSPEC"):
            if k in os.environ:
                env[k] = os.environ[k]
    # Allowlist safe non-loader extra vars only
    for k, v in (extra or {}).items():
        if k.startswith(("LD_", "DYLD_", "PYTHON", "BASH_ENV", "ENV")):
            continue
        env[k] = v
    return env


def _kill_process_tree(pid: int) -> None:
    """Terminate an entire process group / descendant tree cleanly, then SIGKILL stragglers."""
    if os.name != "nt":
        try:
            os.killpg(pid, signal.SIGTERM)
        except OSError:
            pass
    try:
        parent = psutil.Process(pid)
        children = parent.children(recursive=True)
        for ch in children:
            try:
                ch.terminate()
            except psutil.Error:
                pass
        try:
            parent.terminate()
        except psutil.Error:
            pass
        _, alive = psutil.wait_procs([*children, parent], timeout=1.5)
        for p in alive:
            try:
                p.kill()
            except psutil.Error:
                pass
    except psutil.Error:
        pass
    if os.name != "nt":
        try:
            os.killpg(pid, signal.SIGKILL)
        except OSError:
            pass


def _make_rlimit_preexec(cpu_s: int | None, memory_mb: int, fsize_mb: int = 128):
    if os.name == "nt":
        return None
    import resource

    def _apply() -> None:
        os.setsid()
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        resource.setrlimit(resource.RLIMIT_NOFILE, (512, 512))
        resource.setrlimit(resource.RLIMIT_FSIZE, (fsize_mb * 1024 * 1024, fsize_mb * 1024 * 1024))
        if cpu_s and cpu_s > 0:
            resource.setrlimit(resource.RLIMIT_CPU, (cpu_s, cpu_s + 5))
        # Note: RLIMIT_AS is enforced only generously when bwrap wraps dynamic binaries; tight RSS enforced by watchdog.
        if memory_mb and memory_mb > 0:
            cap_bytes = max(memory_mb, 512) * 2 * 1024 * 1024
            try:
                soft, hard = resource.getrlimit(resource.RLIMIT_AS)
                if hard == resource.RLIM_INFINITY or cap_bytes < hard:
                    resource.setrlimit(resource.RLIMIT_AS, (cap_bytes, hard))
            except OSError:
                pass

    return _apply


class ExecutionBroker(Executor):
    """Runs validated argv with isolation, resource caps, streaming output, and persisted e-stop."""

    def __init__(
        self,
        config: PhantomConfig,
        *,
        audit: AuditLog | None = None,
        events: EventBus | None = None,
        allow_unsandboxed_fallback: bool = True,
    ):
        self.config = config
        self.config.ensure_dirs()
        self.audit = audit
        self.events = events
        self.allow_unsandboxed_fallback = allow_unsandboxed_fallback
        self._sem = asyncio.Semaphore(max(1, config.max_concurrent_exec))
        self._active: dict[str, _ActiveProc] = {}
        self._halted_path = config.data_dir / "halted.flag"

    def is_halted(self) -> bool:
        return self._halted_path.exists()

    def resume(self) -> None:
        self._halted_path.unlink(missing_ok=True)
        if self.audit:
            self.audit.append("executor", "exec.resumed", "", {})

    def active(self) -> list[dict[str, Any]]:
        now = time.monotonic()
        return [
            {
                "execution_id": a.execution_id,
                "task_id": a.task_id,
                "tool": a.tool,
                "pid": a.pid,
                "elapsed_s": round(now - a.started_at, 2),
            }
            for a in self._active.values()
        ]

    async def emergency_stop(self, reason: str) -> int:
        self._halted_path.write_text(f"{utcnow().isoformat()} {reason}\n", encoding="utf-8")
        killed = 0
        for rec in list(self._active.values()):
            rec.cancelled = True
            _kill_process_tree(rec.pid)
            killed += 1
        if self.audit:
            self.audit.append("executor", "estop", "", {"reason": reason, "killed": killed})
        if self.events:
            self.events.publish("executor.estop", reason=reason, killed=killed)
        return killed

    async def run(self, request: ExecRequest) -> ExecResult:
        if self.is_halted():
            raise ExecutorHalted("execution broker is halted by emergency stop")
        if not request.argv:
            return ExecResult(execution_id=request.execution_id, status=ExecStatus.ERROR, stderr="empty argv")

        timeout_s = min(max(1, request.timeout_s), self.config.max_exec_timeout_s)
        max_bytes = min(max(1024, request.max_output_bytes), self.config.max_exec_output_bytes)
        max_mem_mb = min(max(64, request.max_memory_mb), self.config.max_exec_memory_mb)

        exec_dir = Path(request.cwd) if request.cwd else (self.config.workdir / request.task_id / request.execution_id)
        exec_dir.mkdir(parents=True, exist_ok=True)

        sb_plan: SandboxPlan = build_sandbox_argv(
            request.argv,
            workdir=exec_dir,
            network=request.network,
            profile_sandbox=request.profile,
            allow_unsandboxed_fallback=self.allow_unsandboxed_fallback,
        )
        if sb_plan.error:
            return ExecResult(execution_id=request.execution_id, status=ExecStatus.DENIED, stderr=sb_plan.error)

        env = _scrub_env(exec_dir, request.env)
        started_dt = utcnow()
        t0 = time.monotonic()

        if self.audit:
            self.audit.append(
                "executor",
                "exec.start",
                request.tool,
                {
                    "execution_id": request.execution_id,
                    "task_id": request.task_id,
                    "argv": request.argv,
                    "cwd": str(exec_dir),
                    "sandbox": sb_plan.mode,
                    "seccomp": sb_plan.seccomp_applied,
                    "network": request.network,
                },
            )

        async with self._sem:
            if self.is_halted():
                sb_plan.cleanup()
                raise ExecutorHalted("execution broker halted before process spawn")
            try:
                preexec = _make_rlimit_preexec(request.max_cpu_s or timeout_s, max_mem_mb)
                kw: dict[str, Any] = {}
                if sb_plan.pass_fds:
                    kw["pass_fds"] = sb_plan.pass_fds
                if preexec is not None:
                    kw["preexec_fn"] = preexec
                if os.name == "nt":
                    kw["creationflags"] = getattr(asyncio.subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
                proc = await asyncio.create_subprocess_exec(
                    *sb_plan.argv,
                    cwd=str(exec_dir),
                    env=env,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    **kw,
                )
            except Exception as e:
                sb_plan.cleanup()
                return ExecResult(
                    execution_id=request.execution_id,
                    status=ExecStatus.ERROR,
                    stderr=f"spawn failed: {e}",
                    started_at=started_dt,
                    finished_at=utcnow(),
                )
            finally:
                sb_plan.close_parent_fds()

            act = _ActiveProc(
                execution_id=request.execution_id,
                task_id=request.task_id,
                tool=request.tool,
                proc=proc,
                pid=proc.pid,
                started_at=t0,
            )
            self._active[request.execution_id] = act

            out_buf = bytearray()
            err_buf = bytearray()
            truncated = False

            async def _drain(stream: asyncio.StreamReader | None, buf: bytearray, label: str) -> None:
                nonlocal truncated
                if stream is None:
                    return
                while True:
                    chunk = await stream.read(8192)
                    if not chunk:
                        break
                    remaining = max_bytes - len(buf)
                    if remaining > 0:
                        take = chunk[:remaining]
                        buf.extend(take)
                        if self.events:
                            self.events.publish(
                                "exec.output",
                                execution_id=request.execution_id,
                                task_id=request.task_id,
                                stream=label,
                                chunk=take.decode("utf-8", errors="replace")[:2048],
                            )
                    if len(chunk) > max(0, remaining):
                        truncated = True

            timed_out = False
            try:
                await asyncio.wait_for(
                    asyncio.gather(_drain(proc.stdout, out_buf, "stdout"), _drain(proc.stderr, err_buf, "stderr"), proc.wait()),
                    timeout=timeout_s,
                )
            except asyncio.TimeoutError:
                timed_out = True
                _kill_process_tree(proc.pid)
                try:
                    await asyncio.wait_for(proc.wait(), timeout=3.0)
                except asyncio.TimeoutError:
                    pass
            finally:
                self._active.pop(request.execution_id, None)
                sb_plan.cleanup()

            dur = round(time.monotonic() - t0, 3)
            finished_dt = utcnow()
            stdout_str = out_buf.decode("utf-8", errors="replace")
            stderr_str = err_buf.decode("utf-8", errors="replace")
            sha = hashlib.sha256(bytes(out_buf)).hexdigest()

            if act.cancelled or self.is_halted():
                status = ExecStatus.KILLED
            elif timed_out:
                status = ExecStatus.TIMEOUT
            elif proc.returncode == 0:
                status = ExecStatus.OK
            else:
                status = ExecStatus.NONZERO

            res = ExecResult(
                execution_id=request.execution_id,
                status=status,
                exit_code=proc.returncode,
                stdout=stdout_str,
                stderr=stderr_str,
                truncated=truncated,
                duration_s=dur,
                started_at=started_dt,
                finished_at=finished_dt,
                stdout_sha256=sha,
            )
            if self.audit:
                self.audit.append(
                    "executor",
                    "exec.finish" if status in {ExecStatus.OK, ExecStatus.NONZERO} else "exec.kill",
                    request.tool,
                    {
                        "execution_id": request.execution_id,
                        "status": status.value,
                        "exit_code": proc.returncode,
                        "duration_s": dur,
                        "truncated": truncated,
                        "stdout_sha256": sha,
                        "sandbox": sb_plan.mode,
                    },
                )
            return res
