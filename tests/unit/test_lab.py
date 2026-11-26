import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from phantom.api.app import create_app
from phantom.core.config import load_config
from phantom.core.errors import ValidationFailed
from phantom.core.services import build_core_services
from phantom.lab import LabManager, UnavailableBackend, build_lab_manager, build_nft_ruleset, compute_sha256


def test_nft_ruleset_is_default_drop_and_blocks_host_and_internet():
    rules = build_nft_ruleset(
        lab_name="lab-a",
        cidr="10.240.10.0/24",
        api_port=8765,
    )
    assert "table inet phantom_lab_" in rules
    assert "drop" in rules.lower()
    assert "8765" in rules
    assert 'iifname "br-ph-' in rules


def test_lab_templates_and_sha256_import_verification(tmp_path):
    cfg = load_config(tmp_path / "x.yaml", data_dir=tmp_path / "d")
    svc = build_core_services(cfg)
    mgr = LabManager(svc.db, svc.audit, svc.events, cfg.data_dir, backend=UnavailableBackend())
    tpls = {t["name"] for t in mgr.list_templates()}
    assert {"alpine-minimal", "juice-shop", "dvwa", "metasploitable-lab"} <= tpls

    img = tmp_path / "good.raw"
    img.write_bytes(b"\x00" * 65536)
    digest = compute_sha256(img)
    with pytest.raises(ValidationFailed):
        mgr.import_image("bad", img, "0" * 64)
    rec = mgr.import_image("good", img, digest)
    assert rec["source_sha256"] == digest

    app = create_app(svc, modules=["lab"])
    c = TestClient(app, base_url="http://127.0.0.1")
    h = {"Authorization": f"Bearer {svc.api_token}"}
    assert c.get("/v1/lab", headers=h).status_code == 200
    assert len(c.get("/v1/lab/templates", headers=h).json()) >= 4
    svc.db.close()
