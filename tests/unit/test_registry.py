import hashlib
import shutil
from pathlib import Path

from fastapi.testclient import TestClient

from phantom.api.app import create_app
from phantom.core.config import load_config
from phantom.core.services import build_core_services
from phantom.registry import ToolRegistry, VerifyOutput, generate_allowlist


def test_full_yaml_catalog_validates_cleanly():
    reg = ToolRegistry()
    specs = reg.all_specs()
    assert len(specs) >= 38
    names = {s.name for s in specs}
    for req in ("nmap", "dig", "tshark", "curl", "nikto", "ghidra", "radare2", "readelf", "fls", "sha256sum", "exiftool", "yara", "theHarvester", "iw", "volatility3"):
        assert req in names
    assert reg.spec("burpsuite").redistributable is False
    assert reg.spec("maltego").redistributable is False
    assert reg.spec("volatility3").package is None


def test_discovery_never_fabricates_and_requires_real_verify(tmp_path):
    fake_bin = tmp_path / "nmap"
    fake_bin.write_text("#!/bin/sh\necho Nmap version 7.99\n")

    def fake_which(b):
        return str(fake_bin) if b == "nmap" else None

    def fake_run(argv, timeout_s):
        return VerifyOutput(0, "Nmap version 7.99 ( https://nmap.org )\n", "")

    reg = ToolRegistry(runner=fake_run, which_fn=fake_which)
    st_nmap = reg.verify("nmap")
    assert st_nmap.installed and st_nmap.verified and st_nmap.version == "7.99"

    st_missing = reg.verify("tshark")
    assert not st_missing.installed and not st_missing.verified and st_missing.version is None

    agent_tools = {s.name for s in reg.available_for_agents()}
    assert "nmap" in agent_tools and "tshark" not in agent_tools


def test_allowlist_generation_hashes_non_gui_binaries(tmp_path):
    fake_bin = tmp_path / "dig"
    fake_bin.write_bytes(b"fake-dig-elf-binary")
    expected_sha = hashlib.sha256(b"fake-dig-elf-binary").hexdigest()

    reg = ToolRegistry(
        runner=lambda argv, t: VerifyOutput(0, "DiG 9.18.0", ""),
        which_fn=lambda b: str(fake_bin) if b == "dig" else None,
    )
    reg.refresh(run_verify=True)
    allow = generate_allowlist(reg)
    assert "dig" in allow
    assert allow["dig"]["sha256"] == expected_sha
    assert "ghidra" not in allow  # GUI excluded


def test_registry_api_routes_and_ai_unavailable_503(tmp_path):
    svc = build_core_services(load_config(tmp_path / "x.yaml", data_dir=tmp_path / "d"))
    reg = ToolRegistry(svc.db, runner=lambda a, t: VerifyOutput(0, "", ""), which_fn=lambda b: None)
    svc.register("registry", reg)
    app = create_app(svc, modules=["registry"])
    c = TestClient(app, base_url="http://127.0.0.1")
    h = {"Authorization": f"Bearer {svc.api_token}"}

    tools = c.get("/v1/tools", headers=h).json()
    assert len(tools) >= 38
    assert c.get("/v1/tools/nmap", headers=h).status_code == 200
    assert c.get("/v1/tools/nonexistent", headers=h).status_code == 404
    assert c.post("/v1/tools/nmap/launch", headers=h).status_code == 403  # non-GUI cannot launch
    assert c.post("/v1/tools/nmap/explain", headers=h).status_code == 503  # no ModelGateway
    svc.db.close()
