# Implementation Tracker

Legend: `[x]` done and verified by executed command · `[~]` in progress · `[ ]` not started · `[!]` blocked

## Phase 00 — Environment and bootstrap
- [x] Inspect host hardware, WSL, toolchain, Ollama
- [x] Probe script committed (`scripts/env_probe.sh`)
- [x] Git repository initialised
- [x] Master plan, tracker, environment report
- [!] KVM in WSL — needs owner decision (nested virtualization)

## Phase 01 — Kali foundation and OS identity
- [x] Live-build config tree (`os/`) with kali-linux-large (modular package groups: only phantom.list so far)
- [x] Branding sources: os-release hook, issue, GRUB theme, Plymouth, LightDM, terminal, wallpapers, icons, sounds
- [x] `lb config` validated in WSL (`os/build.sh --config-only`, exit 0)
- [ ] Minimal smoke ISO build (not run)
- [ ] Boot-verify branding (GRUB/Plymouth/LightDM/XFCE) — needs ISO
- [ ] Ollama pinned fetch hook; license audit (Burp/Maltego)

## Phase 02 — Core runtime        [ ]
## Phase 03 — Local AI            [ ]
## Phase 04 — Agent orchestration [ ]
## Phase 05 — Tool intelligence   [ ]
## Phase 06 — Execution + policy  [ ]
## Phase 07 — Memory + intel      [ ]
## Phase 08 — Autonomous workflows[ ]
## Phase 09 — Lab infrastructure  [ ]
## Phase 10 — Desktop + voice     [ ]
## Phase 11 — Hardening           [ ]
## Phase 12 — ISO + release       [ ]
