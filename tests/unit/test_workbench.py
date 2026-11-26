import struct
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from phantom.api.app import create_app
from phantom.core.config import load_config
from phantom.core.errors import ValidationFailed
from phantom.core.services import build_core_services
from phantom.core.types import ExecResult, ExecStatus, PolicyDecision, RiskClass, ToolProposal, Verdict
from phantom.evidence import build_evidence_store
from phantom.workbench import (
    WorkbenchService,
    build_workbench,
    inspect_elf,
    inspect_pe,
    parse_nmap_xml,
)


def _make_minimal_pe() -> bytes:
    """Construct a minimal valid PE32+ header in pure Python for deterministic unit testing."""
    buf = bytearray(512)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)  # e_lfanew
    buf[0x80:0x84] = b"PE\x00\x00"
    # IMAGE_FILE_HEADER: machine AMD64 (0x8664), 1 section, opt header size 240
    struct.pack_into("<HHIIIHH", buf, 0x84, 0x8664, 1, 0, 0, 0, 240, 0x22)
    # IMAGE_OPTIONAL_HEADER64 magic 0x20B + AddressOfEntryPoint 0x1000
    struct.pack_into("<HBBIIIIIIII", buf, 0x98, 0x20B, 14, 0, 0x200, 0, 0, 0x1000, 0x1000, 0, 0x140000000 & 0xFFFFFFFF, 0x1000)
    # Section header at 0x98 + 240 = 0x188
    buf[0x188:0x190] = b".text\x00\x00\x00"
    struct.pack_into("<IIII", buf, 0x190, 0x100, 0x1000, 0x200, 0x200)
    struct.pack_into("<I", buf, 0x1AC, 0x60000020)
    return bytes(buf)


class CountingInvoker:
    def __init__(self):
        self.calls: list[ToolProposal] = []

    async def invoke(self, proposal: ToolProposal):
        self.calls.append(proposal)
        return (
            PolicyDecision(verdict=Verdict.ALLOW, argv=[proposal.tool], effective_risk=RiskClass.PASSIVE),
            ExecResult(execution_id="ex1", status=ExecStatus.OK, exit_code=0, stdout="ok", stdout_sha256="c" * 64),
        )


async def test_terminal_explain_never_executes_and_xml_bomb_rejected(tmp_path):
    cfg = load_config(tmp_path / "x.yaml", data_dir=tmp_path / "d")
    svc = build_core_services(cfg)
    inv = CountingInvoker()
    svc.register("invoker", inv)
    build_evidence_store(svc)
    wb = build_workbench(svc)

    exp = await wb.terminal.explain("nmap -sV --script=vuln 127.0.0.1")
    assert len(inv.calls) == 0  # NEVER executes!
    assert exp["tool"] == "nmap"

    with pytest.raises(ValidationFailed):
        parse_nmap_xml('<!DOCTYPE lolz [<!ENTITY lol "lol">]><nmaprun>&lol;</nmaprun>')
    svc.db.close()


def test_forensics_pe_inspect_osint_and_api_routes(tmp_path):
    cfg = load_config(tmp_path / "x.yaml", data_dir=tmp_path / "d")
    svc = build_core_services(cfg)
    ev = build_evidence_store(svc)
    wb = build_workbench(svc)

    pe_bytes = _make_minimal_pe()
    e_pe = ev.add_bytes("t1", "file", pe_bytes, source="unit", name="sample.exe")
    pe_path = Path(ev.path_of(e_pe.id))
    with pe_path.open("rb") as fh:
        pe_info = inspect_pe(fh, pe_path.stat().st_size)
    assert pe_info["format"] == "PE" and pe_info["bits"] == 64

    from phantom.core.errors import PolicyDenied

    # Path traversal blocked in forensics
    with pytest.raises((PolicyDenied, ValidationFailed)):
        wb.forensics.hash_artifact(path=str(tmp_path / "outside.txt"))

    app = create_app(svc, modules=["workbench", "evidence"])
    c = TestClient(app, base_url="http://127.0.0.1")
    h = {"Authorization": f"Bearer {svc.api_token}"}

    ws = c.post("/v1/osint/workspaces", headers=h, json={"name": "lab-osint"}).json()
    e1 = c.post(f"/v1/osint/{ws['id']}/entities", headers=h, json={"type": "domain", "value": "app.lab.local"}).json()
    e2 = c.post(f"/v1/osint/{ws['id']}/entities", headers=h, json={"type": "ip", "value": "10.240.0.10"}).json()
    c.post(f"/v1/osint/{ws['id']}/relations", headers=h, json={"src_entity_id": e1["id"], "dst_entity_id": e2["id"], "relation": "resolves_to"})
    g = c.get(f"/v1/osint/{ws['id']}/graph", headers=h).json()
    assert len(g["nodes"]) == 2 and len(g["edges"]) == 1

    re_res = c.post("/v1/re/inspect", headers=h, json={"evidence_id": e_pe.id}).json()
    assert re_res["format"] == "PE" and re_res["bits"] == 64
    assert c.post("/v1/re/explain", headers=h, json={"code": "mov eax, 1"}).status_code == 503
    svc.db.close()
