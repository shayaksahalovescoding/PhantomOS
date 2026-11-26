"""Linux integration tests for Workbench ELF inspection and SleuthKit timeline parsing."""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from phantom.workbench import inspect_elf, parse_sleuthkit_bodyfile


@pytest.mark.linux_only
def test_linux_real_elf_and_sleuthkit_ext4_image(tmp_path):
    if os.name == "nt":
        pytest.skip("Linux integration test")
    ls_path = Path("/bin/ls")
    with ls_path.open("rb") as fh:
        elf = inspect_elf(fh, ls_path.stat().st_size)
    assert elf["format"] == "ELF" and elf["bits"] == 64 and len(elf["sections"]) >= 10

    if shutil.which("mke2fs") and shutil.which("fls"):
        img = tmp_path / "fs.img"
        img.write_bytes(b"\x00" * (2 * 1024 * 1024))
        src = tmp_path / "seed"
        src.mkdir()
        (src / "evidence.txt").write_text("phantom forensic sample\n")
        subprocess.run(["/sbin/mke2fs", "-q", "-t", "ext4", "-d", str(src), str(img)], check=True)
        out = subprocess.run(["fls", "-r", "-m", "/", str(img)], capture_output=True, text=True, check=True).stdout
        events = parse_sleuthkit_bodyfile(out)
        assert any("evidence.txt" in e["path"] for e in events)
