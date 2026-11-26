import os
import stat
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from phantom.api.app import create_app
from phantom.core.config import load_config
from phantom.core.errors import ValidationFailed
from phantom.core.services import build_core_services
from phantom.core.types import Finding, Severity
from phantom.evidence import EvidenceStore, build_evidence_store


def test_evidence_dedupe_readonly_and_bitflip_tamper_detection(tmp_path):
    cfg = load_config(tmp_path / "x.yaml", data_dir=tmp_path / "d")
    svc = build_core_services(cfg)
    store = build_evidence_store(svc)

    e1 = store.add_bytes("task1", "exec_output", b"PORT 22 OPEN\n", source="ex1")
    e2 = store.add_bytes("task1", "exec_output", b"PORT 22 OPEN\n", source="ex2")
    assert e1.sha256 == e2.sha256
    p = Path(store.path_of(e1.id))
    assert p.exists() and (p.stat().st_mode & stat.S_IWRITE) == 0
    assert store.verify(e1.id) is True

    # Simulate on-disk bit-flip tampering
    os.chmod(p, stat.S_IWRITE | stat.S_IREAD)
    p.write_bytes(b"PORT 22 CLOS\n")
    assert store.verify(e1.id) is False
    assert any(a.action == "evidence.tamper" for a in svc.audit.tail(20))
    svc.db.close()


def test_evidence_import_rejects_symlinks_and_enforces_confirmed_finding_invariant(tmp_path):
    cfg = load_config(tmp_path / "x.yaml", data_dir=tmp_path / "d")
    svc = build_core_services(cfg)
    store = EvidenceStore(svc.db, cfg.evidence_dir, audit=svc.audit, events=svc.events)

    real_file = tmp_path / "sample.txt"
    real_file.write_text("evidence payload")
    ev = store.import_file(str(real_file), task_id="t1", note="clean import")
    assert store.verify(ev.id) is True

    sym = tmp_path / "sym.txt"
    try:
        sym.symlink_to(real_file)
        with pytest.raises(ValidationFailed):
            store.import_file(str(sym), task_id="t1")
    except OSError:
        pass

    # Confirmed finding without evidence_ids MUST fail
    with pytest.raises(ValidationFailed):
        store.save_finding(Finding(id="f1", task_id="t1", title="Unbacked", severity=Severity.HIGH, status="confirmed", evidence_ids=[]))

    # Hypothesis without evidence is allowed; confirmed with valid evidence is allowed
    f_hyp = store.save_finding(Finding(id="f2", task_id="t1", title="Maybe", severity=Severity.LOW, status="hypothesis"))
    f_ok = store.save_finding(Finding(id="f3", task_id="t1", title="Verified", severity=Severity.MEDIUM, status="confirmed", evidence_ids=[ev.id]))
    assert f_hyp.status == "hypothesis" and f_ok.status == "confirmed"

    bundle = tmp_path / "bundle.zip"
    res = store.export_bundle(bundle, task_id="t1")
    assert res["count"] >= 1
    with zipfile.ZipFile(bundle) as zf:
        assert "manifest.json" in zf.namelist()
    svc.db.close()


def test_evidence_api_routes(tmp_path):
    cfg = load_config(tmp_path / "x.yaml", data_dir=tmp_path / "d")
    svc = build_core_services(cfg)
    store = build_evidence_store(svc)
    sample = tmp_path / "log.txt"
    sample.write_text("http 200 ok")
    app = create_app(svc, modules=["evidence"])
    c = TestClient(app, base_url="http://127.0.0.1")
    h = {"Authorization": f"Bearer {svc.api_token}"}

    imp = c.post("/v1/evidence/import", headers=h, json={"path": str(sample), "task_id": "t9"})
    assert imp.status_code == 200
    eid = imp.json()["id"]
    assert c.get(f"/v1/evidence/{eid}/verify", headers=h).json()["verified"] is True
    assert len(c.get("/v1/evidence?task_id=t9", headers=h).json()) == 1
    svc.db.close()
