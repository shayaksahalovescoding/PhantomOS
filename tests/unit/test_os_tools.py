"""Unit tests for PHANTOM OS system utilities (`phantom-info`, `phantom-software-center`) and build configs."""
from __future__ import annotations

import importlib.machinery
import importlib.util
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]


def _load_script(rel_path: str, name: str):
    path = REPO / rel_path
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_phantom_info_collect():
    mod = _load_script("os/phantom-config/common/includes.chroot/usr/bin/phantom-info", "phantom_info")
    data = mod.collect()
    assert "distribution" in data
    assert "kernel" in data
    assert "phantom_api" in data
    assert "ollama_daemon" in data


def test_software_center_packs_and_gpg_enforced_argv():
    mod = _load_script("os/phantom-config/common/includes.chroot/usr/bin/phantom-software-center", "phantom_sc")
    rows = mod.pack_status()
    assert len(rows) >= 6
    ids = {r["id"] for r in rows}
    assert {"network-analysis", "web-security", "digital-forensics", "reverse-engineering", "osint-intel", "wireless-audit"} <= ids

    argv_root = mod.build_install_argv("digital-forensics", as_root=True)
    assert argv_root[0] == "apt-get"
    assert "APT::Get::AllowUnauthenticated=false" in argv_root
    assert "sleuthkit" in argv_root

    with pytest.raises(ValueError):
        mod.build_install_argv("nonexistent-pack", as_root=True)


def test_os_overlay_text_files_have_no_crlf():
    text_exts = {".chroot", ".plymouth", ".script", ".theme", ".svg", ".conf", ".cfg", ".css", ".menu", ".directory"}
    bad = []
    for p in (REPO / "os" / "phantom-config").rglob("*"):
        if "__pycache__" in p.parts or p.suffix in {".pyc", ".png", ".wav"}:
            continue
        if p.is_file() and (p.suffix in text_exts or p.name.startswith("phantom-") or p.name.startswith("00")):
            raw = p.read_bytes()
            if b"\r\n" in raw:
                bad.append(str(p.relative_to(REPO)))
    assert not bad, f"CRLF found in OS overlay files: {bad}"


def test_ollama_bootstrap_script_and_unit_defaults():
    script = (REPO / "os/phantom-config/common/includes.chroot/usr/bin/phantom-install-ollama").read_text(encoding="utf-8")
    assert "eriktonon/qwen3.8-uncensored:9b" in script
    assert "--bootstrap" in script
    assert "https://ollama.com/install.sh" in script

    unit = (REPO / "packaging/systemd/phantom-bootstrap-ai.service").read_text(encoding="utf-8")
    assert "ExecStart=/usr/bin/phantom-install-ollama --bootstrap" in unit
    assert "ConditionPathExists=!/var/lib/phantom/ai-bootstrap.done" in unit
    assert "eriktonon/qwen3.8-uncensored:9b" in unit
