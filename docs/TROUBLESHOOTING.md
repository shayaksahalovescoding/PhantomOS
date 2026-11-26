# PHANTOM OS — Troubleshooting Guide

## 1. `phantom-api` Returns `401 unauthorized`
- Ensure your user belongs to the `phantom` group so `/var/lib/phantom/api.token` (`0640`) is readable:
  ```bash
  sudo usermod -a -G phantom "$USER"
  newgrp phantom
  ```
- In custom dev directories, check `PHANTOM_DATA_DIR` matches between `phantom-api` and `phantom-desktop`.

## 2. AI Features Report `503 ai_unavailable`
- Check Ollama status:
  ```bash
  curl -s http://127.0.0.1:11434/api/version
  systemctl status ollama
  ```
- Install Ollama if absent (`sudo phantom-install-ollama`) and ensure at least one local completion model and one embedding model (e.g. `nomic-embed-text`) are pulled or imported via GGUF. Non-AI desktop modules continue operating normally while Ollama is offline.

## 3. Execution Blocked with `409 halted`
- Emergency Stop is active (`halted.flag` exists in `data_dir`). Click **Resume** in the top banner of `phantom-desktop` or call:
  ```bash
  TOKEN=$(cat /var/lib/phantom/api.token)
  curl -s -X POST http://127.0.0.1:8765/v1/estop/resume \
    -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
    -d '{"confirm": true}'
  ```

## 4. Tool Execution Denied by Policy (`403 policy_denied`)
- Inspect `/v1/audit?action=policy.deny` or the **Settings -> Audit** panel for exact `rule_ids` and `reasons`:
  - `no_active_scope`: Activate a scope in Settings (`/v1/scope/activate`).
  - `target_out_of_scope` / `target_excluded`: Add the lab target to `/var/lib/phantom/scopes/<scope>.yaml` as `root`.
  - `autonomy_assistant`: Switch autonomy from `assistant` to `hybrid` or `lab`.

## 5. KVM Unavailable (`/dev/kvm` Missing)
- **Physical host**: Enable Intel VT-x or AMD-V (SVM) in UEFI/BIOS.
- **WSL2 build/test host**: Add `nestedVirtualization=true` under `[wsl2]` in `%USERPROFILE%\.wslconfig`, run `wsl --shutdown`, then inside WSL run `sudo modprobe kvm_intel` (or `kvm_amd`).

## 6. Live-Build Fails on Plymouth or Chroot Hooks
- Ensure overlay text files have Unix LF line endings (`os/build.sh` strips `\r` automatically).
- Never build on NTFS (`/mnt/c`, `/mnt/d`); `os/build.sh` places its work tree on `/home/build/phantom-iso` (`ext4`).
