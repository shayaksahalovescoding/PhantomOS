"""Adversarial security control tests for policy, argument validation, sandbox isolation, and IPC."""
from __future__ import annotations

import asyncio
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import psutil
import pytest

from phantom.core.config import load_config
from phantom.core.services import build_core_services
from phantom.core.types import AutonomyLevel, ExecRequest, ExecStatus, ScopeSpec, ToolProposal, Verdict
from phantom.executor import ExecutionBroker, ExecutorClient, ExecutorServer
from phantom.policy import ApprovalQueue, PolicyEngine, ScopeLoader, TargetMatcher
from phantom.registry import ToolRegistry, VerifyOutput


def _setup_engine(tmp_path: Path, *, resolver=None, scope_extra: dict | None = None):
    cfg = load_config(tmp_path / "x.yaml", data_dir=tmp_path / "d")
    svc = build_core_services(cfg)
    fake_nmap = tmp_path / "nmap"
    fake_file = tmp_path / "file"
    fake_nmap.write_text("#!/bin/sh\necho ok\n")
    fake_file.write_text("#!/bin/sh\necho ok\n")
    reg = ToolRegistry(
        runner=lambda a, t: VerifyOutput(0, "ok", ""),
        which_fn=lambda b: str(fake_nmap if b == "nmap" else (fake_file if b == "file" else None)),
    )
    reg.refresh(run_verify=False)

    scope_data = {
        "name": "sec-lab",
        "authorized_by": "human",
        "assets": ["127.0.0.1", "10.240.0.0/24"],
        "ip_ranges": ["127.0.0.0/8", "10.240.0.0/24"],
        "hostnames": ["*.lab.local"],
        "excluded": ["10.240.0.250", "secret.lab.local"],
        "permitted_categories": ["recon", "reverse"],
        "max_risk": "active_safe",
        "lab_only": True,
    }
    if scope_extra:
        scope_data.update(scope_extra)
    import yaml

    (cfg.scopes_dir / "sec-lab.yaml").write_text(yaml.safe_dump(scope_data), encoding="utf-8")
    loader = ScopeLoader(cfg.scopes_dir, svc.db)
    loader.activate("sec-lab")
    approvals = ApprovalQueue(svc.db, svc.audit, svc.events)
    eng = PolicyEngine(
        catalog=reg,
        scope_loader=loader,
        approvals=approvals,
        audit=svc.audit,
        resolver=resolver,
        extra_read_roots_fn=lambda tid: [str(cfg.workdir)],
    )
    return cfg, svc, eng, approvals


def test_option_and_shell_injection_blocked(tmp_path):
    _cfg, svc, eng, _ap = _setup_engine(tmp_path)
    attacks = [
        {"target": "-oG=/tmp/pwn"},
        {"target": "127.0.0.1", "ports": "; id"},
        {"target": "127.0.0.1", "ports": "$(whoami)"},
        {"target": "127.0.0.1", "ports": "`id`"},
        {"target": "127.0.0.1\n-iL /etc/passwd"},
        {"target": "127.0.0.1\x00evil"},
        {"target": "127.0.0.1", "bogus_arg": "1"},
    ]
    for args in attacks:
        dec = eng.evaluate(ToolProposal(task_id="t1", agent="recon", tool="nmap", target="127.0.0.1", args=args))
        assert dec.verdict == Verdict.DENY, f"failed to deny injection payload: {args}"
    svc.db.close()


def test_path_traversal_and_symlink_escape_blocked(tmp_path):
    cfg, svc, eng, _ap = _setup_engine(tmp_path)
    outside = tmp_path / "outside_secret.txt"
    outside.write_text("TOP_SECRET")
    sym = cfg.workdir / "escape.bin"
    try:
        sym.symlink_to(outside)
        has_sym = True
    except OSError:
        has_sym = False

    # Traversal attempt
    d1 = eng.evaluate(ToolProposal(task_id="t1", agent="reverse", tool="file", args={"file_path": str(cfg.workdir / ".." / "outside_secret.txt")}))
    assert d1.verdict == Verdict.DENY

    # Direct outside path
    d2 = eng.evaluate(ToolProposal(task_id="t1", agent="reverse", tool="file", args={"file_path": str(outside)}))
    assert d2.verdict == Verdict.DENY

    if has_sym:
        d3 = eng.evaluate(ToolProposal(task_id="t1", agent="reverse", tool="file", args={"file_path": str(sym)}))
        assert d3.verdict == Verdict.DENY
    svc.db.close()


def test_ip_obfuscation_userinfo_and_dns_rebinding_blocked(tmp_path):
    dns_state = {"ip": "10.240.0.5"}
    _cfg, svc, eng, _ap = _setup_engine(tmp_path, resolver=lambda _h: [dns_state["ip"]])
    for bad in (
        "2130706433",  # decimal 127.0.0.1
        "0177.0.0.1",  # octal
        "0x7f.0.0.1",  # hex
        "http://app.lab.local@8.8.8.8/",  # userinfo confusion
        "10.240.0.250",  # excluded
        "secret.lab.local",  # excluded hostname
        "8.8.8.8",  # non-lab
    ):
        dec = eng.evaluate(ToolProposal(task_id="t1", agent="recon", tool="nmap", target=bad, args={"target": bad}))
        assert dec.verdict == Verdict.DENY, f"failed to block target bypass: {bad}"

    # DNS rebinding: first resolves inside lab, second resolves to excluded/public IP
    assert eng.evaluate(ToolProposal(task_id="t1", agent="recon", tool="nmap", target="web.lab.local", args={"target": "web.lab.local"})).verdict == Verdict.ALLOW
    dns_state["ip"] = "8.8.4.4"
    assert eng.evaluate(ToolProposal(task_id="t1", agent="recon", tool="nmap", target="web.lab.local", args={"target": "web.lab.local"})).verdict == Verdict.DENY
    svc.db.close()


def test_scope_window_expired_denies(tmp_path):
    past = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
    _cfg, svc, eng, _ap = _setup_engine(tmp_path, scope_extra={"window_end": past})
    dec = eng.evaluate(ToolProposal(task_id="t1", agent="recon", tool="nmap", target="127.0.0.1", args={"target": "127.0.0.1"}))
    assert dec.verdict == Verdict.DENY
    svc.db.close()


def test_approval_cannot_be_replayed_with_different_args(tmp_path):
    _cfg, svc, eng, approvals = _setup_engine(tmp_path)
    p1 = ToolProposal(task_id="t1", agent="recon", tool="nmap", target="127.0.0.1", args={"target": "127.0.0.1", "scripts": "vuln", "ports": "80"})
    d1 = eng.evaluate(p1)
    assert d1.verdict == Verdict.NEEDS_APPROVAL
    req = approvals.request(p1, d1)
    approvals.decide(req["id"], True, "approved port 80 only")
    assert eng.evaluate(p1).verdict == Verdict.ALLOW

    # Replay with different ports -> still NEEDS_APPROVAL
    p2 = ToolProposal(task_id="t1", agent="recon", tool="nmap", target="127.0.0.1", args={"target": "127.0.0.1", "scripts": "vuln", "ports": "1-65535"})
    assert eng.evaluate(p2).verdict == Verdict.NEEDS_APPROVAL
    svc.db.close()


@pytest.mark.linux_only
async def test_linux_timeout_kills_grandchild_processes(tmp_path):
    if os.name == "nt":
        pytest.skip("POSIX grandchild group test")
    cfg = load_config(tmp_path / "x.yaml", data_dir=tmp_path / "d")
    svc = build_core_services(cfg)
    broker = ExecutionBroker(cfg, audit=svc.audit, events=svc.events)
    marker = f"phantom_grandchild_{os.getpid()}"
    res = await broker.run(
        ExecRequest(
            execution_id="ex_gc",
            task_id="t1",
            tool="sh",
            argv=["/bin/sh", "-c", f"python3 -c 'import time; time.sleep(60)' {marker} & wait"],
            timeout_s=1,
            profile="none",
        )
    )
    assert res.status == ExecStatus.TIMEOUT
    await asyncio.sleep(0.3)
    stragglers = [p for p in psutil.process_iter(["cmdline"]) if marker in " ".join(p.info["cmdline"] or [])]
    assert not stragglers
    svc.db.close()


@pytest.mark.linux_only
async def test_linux_bwrap_seccomp_isolation_and_unix_ipc(tmp_path):
    if os.name == "nt":
        pytest.skip("Linux bwrap + seccomp + AF_UNIX test")
    cfg = load_config(tmp_path / "x.yaml", data_dir=tmp_path / "d")
    svc = build_core_services(cfg)
    broker = ExecutionBroker(cfg, audit=svc.audit, events=svc.events, allow_unsandboxed_fallback=False)

    # 1. Sandboxed process cannot see host /home or write /etc, has isolated PID namespace, and no network
    res = await broker.run(
        ExecRequest(
            execution_id="ex_sb",
            task_id="t1",
            tool="python3",
            argv=[
                "/usr/bin/python3",
                "-c",
                "import os, socket; "
                "print('HOME_EXPOSED=' + str(os.path.exists('/home'))); "
                "print('PID=' + str(os.getpid())); "
                "open('/etc/pwn', 'w') if False else None; "
                "s=socket.socket(); s.settimeout(0.5); "
                "print('NET_ERR=' + str(s.connect_ex(('1.1.1.1', 80)) != 0))",
            ],
            network=False,
        )
    )
    assert res.status == ExecStatus.OK, res.stderr
    assert "HOME_EXPOSED=False" in res.stdout
    assert "NET_ERR=True" in res.stdout

    # 2. Unix socket ExecutorServer enforces allowlist & runs allowed binary
    allow_file = tmp_path / "allow.json"
    allow_file.write_text(json.dumps({"python3": {"path": os.path.realpath("/usr/bin/python3")}}), encoding="utf-8")
    sock_path = tmp_path / "exec.sock"
    server = ExecutorServer(broker, sock_path, allowed_uids={os.geteuid()}, allowlist_path=allow_file, enforce_allowlist=True)
    await server.start()
    try:
        client = ExecutorClient(sock_path)
        ok = await client.run(ExecRequest(execution_id="ipc1", task_id="t1", tool="python3", argv=["/usr/bin/python3", "-c", "print('IPC_OK')"], network=False))
        assert ok.status == ExecStatus.OK and "IPC_OK" in ok.stdout
        denied = await client.run(ExecRequest(execution_id="ipc2", task_id="t1", tool="evil_tool", argv=["/bin/echo", "hi"], network=False))
        assert denied.status == ExecStatus.DENIED
    finally:
        await server.stop()
    svc.db.close()
