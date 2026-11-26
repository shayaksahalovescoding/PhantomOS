from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from phantom.api.app import create_app
from phantom.core.config import load_config
from phantom.core.errors import NotFound, PolicyDenied, ValidationFailed
from phantom.core.services import build_core_services
from phantom.intelligence import IntelligenceCenter, build_intelligence_center
from phantom.registry import ToolRegistry, VerifyOutput

FIX = Path(__file__).resolve().parents[1] / "fixtures" / "intel"


def test_intel_bootstrap_importers_and_cve_tool_mapping(tmp_path):
    cfg = load_config(tmp_path / "x.yaml", data_dir=tmp_path / "d")
    svc = build_core_services(cfg)
    reg = ToolRegistry(svc.db, runner=lambda a, t: VerifyOutput(0, "", ""), which_fn=lambda b: None)
    svc.register("registry", reg)
    intel = build_intelligence_center(svc)

    # Bootstrap already loaded real public CVEs & ATT&CK techniques
    cve = intel.get_cve("CVE-2021-44228")
    assert cve["in_kev"] is True and cve["cvss_score"] == 10.0
    assert any(t["relationship"] == "confirmed" for t in cve["tools"])
    tech = intel.get_attack("T1046")
    assert tech["name"] == "Network Service Discovery"

    # Import NVD 2.0, CISA KEV, MITRE ATT&CK STIX 2.1 fixtures
    assert intel.import_file("nvd", FIX / "nvd_sample.json")["records"] == 1
    assert intel.import_file("kev", FIX / "kev_sample.json")["records"] == 1
    assert intel.import_file("attack", FIX / "attack_sample.json")["records"] == 1

    c2 = intel.get_cve("CVE-2024-3094")
    assert c2["in_kev"] is True and c2["cvss_severity"] == "CRITICAL"
    assert intel.get_attack("T1595")["mitigations"][0]["id"] == "M1047"

    # Never invent unknown CVEs
    with pytest.raises(NotFound):
        intel.get_cve("CVE-2099-99999")
    with pytest.raises(ValidationFailed):
        intel.get_cve("NOT-A-CVE")
    svc.db.close()


async def test_intel_offline_sync_refused_and_api_routes(tmp_path):
    cfg = load_config(tmp_path / "x.yaml", data_dir=tmp_path / "d", allow_online_sync=False)
    svc = build_core_services(cfg)
    intel = build_intelligence_center(svc)
    with pytest.raises(PolicyDenied):
        await intel.sync(["cisa_kev"])

    app = create_app(svc, modules=["intelligence"])
    c = TestClient(app, base_url="http://127.0.0.1")
    h = {"Authorization": f"Bearer {svc.api_token}"}

    assert c.post("/v1/intel/sync", headers=h, json={"sources": ["cisa_kev"]}).status_code == 403
    assert c.get("/v1/intel/cve/CVE-2021-44228", headers=h).status_code == 200
    assert c.get("/v1/intel/cve/CVE-2099-12345", headers=h).status_code == 404
    assert len(c.get("/v1/intel/search?q=Log4j", headers=h).json()) >= 1
    svc.db.close()
