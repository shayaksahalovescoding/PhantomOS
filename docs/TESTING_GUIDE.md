# PHANTOM OS — Testing & Verification Guide

## 1. Python Unit, Security, Desktop & Integration Suites

### Windows 11 Development Venv (Python 3.12)
```powershell
$env:QT_QPA_PLATFORM="offscreen"
.\.venv\Scripts\python.exe -m pytest tests/unit tests/security tests/desktop tests/integration/test_workflows.py tests/integration/test_full_system.py -q
```
Live Ollama integration suite (requires Ollama running at `127.0.0.1:11434`):
```powershell
.\.venv\Scripts\python.exe -m pytest tests/integration/test_models_ollama.py -q
```

### Linux / Kali Target Environment (WSL2 or Installed System)
Runs all cross-platform tests **plus** `@pytest.mark.linux_only` tests (`bubblewrap` + `seccomp` filesystem/network/PID isolation, POSIX grandchild timeout cleanup, Unix socket `ExecutorServer` `SO_PEERCRED` + allowlist checks, real ELF/SleuthKit forensics, and real `/dev/kvm` VM boot + snapshot + 5-probe network isolation):
```bash
QT_QPA_PLATFORM=offscreen python3 -m pytest \
  tests/unit tests/security tests/desktop \
  tests/integration/test_workflows.py \
  tests/integration/test_full_system.py \
  tests/integration/test_workbench_linux.py \
  tests/integration/test_lab_kvm.py -q
```

## 2. ISO Build, QEMU/KVM Boot & Unattended Disk Installation Verification
```bash
sudo bash scripts/build_deb.sh
sudo bash os/build.sh --profile live --variant phantom
sudo bash os/build.sh --profile installer --variant phantom
sudo python3 scripts/verify_iso.py \
  --live release/phantom-os-0.1-live-amd64.iso \
  --installer release/phantom-os-0.1-installer-amd64.iso \
  --report reports/iso_verification.json
```
