"""Linux bubblewrap + seccomp sandbox wrapper for PHANTOM ExecutionBroker."""
from __future__ import annotations

import errno
import os
import shutil
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

DANGEROUS_SYSCALLS = (
    "kexec_load",
    "kexec_file_load",
    "reboot",
    "mount",
    "umount2",
    "pivot_root",
    "swapon",
    "swapoff",
    "init_module",
    "finit_module",
    "delete_module",
    "ptrace",
    "bpf",
    "perf_event_open",
)


@dataclass
class SandboxPlan:
    argv: list[str]
    mode: str  # bwrap+seccomp | bwrap | none
    seccomp_applied: bool = False
    pass_fds: list[int] = field(default_factory=list)
    _close_after_spawn: list[int] = field(default_factory=list)
    _cleanup_cbs: list[Callable[[], None]] = field(default_factory=list)
    error: str | None = None

    def close_parent_fds(self) -> None:
        for fd in self._close_after_spawn:
            try:
                os.close(fd)
            except OSError:
                pass
        self._close_after_spawn.clear()

    def cleanup(self) -> None:
        self.close_parent_fds()
        for cb in self._cleanup_cbs:
            try:
                cb()
            except Exception:
                pass
        self._cleanup_cbs.clear()


def _build_seccomp_bpf_fd() -> tuple[int, str] | tuple[None, None]:
    """Compile a seccomp BPF denylist filter into an inheritable temp file FD for `bwrap --seccomp`."""
    try:
        import seccomp  # type: ignore[import-not-found]
    except ImportError:
        return None, None

    try:
        flt = seccomp.SyscallFilter(defaction=seccomp.ALLOW)
        for sc in DANGEROUS_SYSCALLS:
            try:
                flt.add_rule(seccomp.ERRNO(errno.EPERM), sc)
            except Exception:
                pass
        fd, tmp_path = tempfile.mkstemp(prefix="phantom-seccomp-", suffix=".bpf")
        try:
            with os.fdopen(os.dup(fd), "wb") as fh:
                flt.export_bpf(fh)
            os.lseek(fd, 0, os.SEEK_SET)
            os.set_inheritable(fd, True)
            return fd, tmp_path
        except Exception:
            os.close(fd)
            Path(tmp_path).unlink(missing_ok=True)
            return None, None
    except Exception:
        return None, None


def build_sandbox_argv(
    argv: list[str],
    *,
    workdir: Path,
    network: bool,
    profile_sandbox: str = "bwrap",
    allow_read: list[str] | None = None,
    allow_unsandboxed_fallback: bool = True,
) -> SandboxPlan:
    if profile_sandbox == "none":
        if not allow_unsandboxed_fallback:
            return SandboxPlan(argv=argv, mode="denied", error="unsandboxed execution disabled")
        return SandboxPlan(argv=argv, mode="none")

    bwrap_bin = shutil.which("bwrap") if os.name != "nt" else None
    if not bwrap_bin:
        if not allow_unsandboxed_fallback:
            return SandboxPlan(argv=argv, mode="denied", error="bubblewrap (bwrap) unavailable and fallback disabled")
        return SandboxPlan(argv=argv, mode="none")

    cmd: list[str] = [bwrap_bin]
    # Standard system read-only mounts (only bind existing paths; preserve merged-usr symlinks cleanly)
    for sys_dir in ("/usr", "/lib", "/lib64", "/lib32", "/etc/alternatives", "/etc/ld.so.cache", "/etc/ssl", "/etc/resolv.conf", "/etc/services", "/etc/protocols", "/etc/hosts", "/etc/nsswitch.conf"):
        p = Path(sys_dir)
        if p.exists():
            cmd.extend(["--ro-bind", sys_dir, sys_dir])
    for link_pair in (("/bin", "usr/bin"), ("/sbin", "usr/sbin")):
        lp = Path(link_pair[0])
        if lp.is_symlink():
            cmd.extend(["--symlink", os.readlink(lp), link_pair[0]])
        elif lp.exists():
            cmd.extend(["--ro-bind", link_pair[0], link_pair[0]])

    for extra in allow_read or []:
        ep = Path(extra)
        if ep.exists() and extra not in {"/", "/root", "/home", "/etc"}:
            cmd.extend(["--ro-bind", str(ep), str(ep)])

    wd = str(workdir.resolve())
    cmd.extend(
        [
            "--tmpfs",
            "/tmp",
            "--bind",
            wd,
            wd,
            "--chdir",
            wd,
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--unshare-pid",
            "--unshare-ipc",
            "--unshare-uts",
            "--unshare-cgroup-try",
            "--die-with-parent",
            "--new-session",
        ]
    )
    if not network:
        cmd.append("--unshare-net")

    pass_fds: list[int] = []
    close_fds: list[int] = []
    cleanups: list[Callable[[], None]] = []
    seccomp_applied = False

    sc_fd, sc_path = _build_seccomp_bpf_fd()
    if sc_fd is not None and sc_path is not None:
        cmd.extend(["--seccomp", str(sc_fd)])
        pass_fds.append(sc_fd)
        close_fds.append(sc_fd)
        cleanups.append(lambda p=sc_path: Path(p).unlink(missing_ok=True))
        seccomp_applied = True

    cmd.append("--")
    cmd.extend(argv)
    return SandboxPlan(
        argv=cmd,
        mode="bwrap+seccomp" if seccomp_applied else "bwrap",
        seccomp_applied=seccomp_applied,
        pass_fds=pass_fds,
        _close_after_spawn=close_fds,
        _cleanup_cbs=cleanups,
    )
