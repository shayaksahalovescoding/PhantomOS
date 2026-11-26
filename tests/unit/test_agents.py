from pathlib import Path

from phantom.agents import RuntimeAgentContext, build_default_agents
from phantom.core.config import load_config
from phantom.core.services import build_core_services
from phantom.core.types import ExecResult, ExecStatus, PolicyDecision, RiskClass, ToolProposal, Verdict
from phantom.registry import ToolRegistry, VerifyOutput

FIX = Path(__file__).resolve().parents[1] / "fixtures" / "tools"


class StubInvoker:
    def __init__(self, stdout_by_tool: dict[str, str], *, fail_tool: str | None = None):
        self.stdout_by_tool = stdout_by_tool
        self.fail_tool = fail_tool
        self.proposals: list[ToolProposal] = []

    async def invoke(self, proposal: ToolProposal):
        self.proposals.append(proposal)
        dec = PolicyDecision(verdict=Verdict.ALLOW, argv=[proposal.tool], effective_risk=RiskClass.PASSIVE)
        if self.fail_tool == proposal.tool:
            res = ExecResult(execution_id="e_fail", status=ExecStatus.NONZERO, exit_code=1, stderr="failed")
            return dec, res
        out = self.stdout_by_tool.get(proposal.tool, "")
        return dec, ExecResult(execution_id="e_ok", status=ExecStatus.OK, exit_code=0, stdout=out, stdout_sha256="b" * 64)


async def test_all_11_agents_registered_and_handle_inputs(tmp_path):
    by_name = build_default_agents()
    assert len(by_name) == 11
    names = set(by_name.keys())
    assert names == {"recon", "network", "web", "exploit_lab", "forensics", "osint", "reverse", "malware", "wireless", "research", "reporting"}

    cfg = load_config(tmp_path / "x.yaml", data_dir=tmp_path / "d")
    svc = build_core_services(cfg)
    bin_file = tmp_path / "toolbin"
    bin_file.write_text("#!/bin/sh\n")
    reg = ToolRegistry(svc.db, runner=lambda a, t: VerifyOutput(0, "ok", ""), which_fn=lambda _b: str(bin_file))
    reg.refresh(run_verify=False)
    svc.register("registry", reg)

    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"\x7fELF" + b"\x00" * 60)

    inv = StubInvoker(
        {
            "nmap": (FIX / "nmap_loopback.xml").read_text(encoding="utf-8"),
            "curl": (FIX / "curl_headers.txt").read_text(encoding="utf-8"),
            "sha256sum": (FIX / "sha256sum_ls.txt").read_text(encoding="utf-8"),
            "file": (FIX / "file_ls.txt").read_text(encoding="utf-8"),
            "readelf": (FIX / "readelf_ls.txt").read_text(encoding="utf-8"),
            "yara": (FIX / "yara_matches.txt").read_text(encoding="utf-8"),
            "tshark": (FIX / "tshark_output.json").read_text(encoding="utf-8"),
            "dig": (FIX / "dig_output.txt").read_text(encoding="utf-8"),
        }
    )

    ctx_recon = RuntimeAgentContext(task_id="t1", objective="scan", step_id="s1", inputs={"target": "127.0.0.1"}, invoker=inv, agent_name="recon", allowed_tools=by_name["recon"].allowed_tools, services=svc)
    r_recon = await by_name["recon"].run(ctx_recon)
    assert r_recon.ok is True

    ctx_web = RuntimeAgentContext(task_id="t1", objective="web", step_id="s2", inputs={"target": "http://127.0.0.1:8080"}, invoker=inv, agent_name="web", allowed_tools=by_name["web"].allowed_tools, services=svc)
    r_web = await by_name["web"].run(ctx_web)
    assert r_web.ok is True

    ctx_rev = RuntimeAgentContext(task_id="t1", objective="rev", step_id="s3", inputs={"path": str(sample)}, invoker=inv, agent_name="reverse", allowed_tools=by_name["reverse"].allowed_tools, services=svc)
    r_rev = await by_name["reverse"].run(ctx_rev)
    assert r_rev.ok is True

    # Failed tool execution must NEVER report ok=True
    inv_fail = StubInvoker({}, fail_tool="nmap")
    ctx_fail = RuntimeAgentContext(task_id="t1", objective="scan", step_id="s4", inputs={"target": "127.0.0.1"}, invoker=inv_fail, agent_name="recon", allowed_tools=by_name["recon"].allowed_tools, services=svc)
    r_fail = await by_name["recon"].run(ctx_fail)
    assert r_fail.ok is False
    svc.db.close()
