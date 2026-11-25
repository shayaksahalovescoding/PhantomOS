# PHANTOM OS — System Architecture and Engineering Conventions

Authoritative brief for every component author. Status of implementation is tracked in
`IMPLEMENTATION_TRACKER.md`; this file describes the *design contract*.

## 1. Shape

Modular monolith: one Python package `phantom` (`src/phantom/`), one package per component, stable
interfaces in `phantom/core/{types,interfaces,toolspec}.py`. The desktop (`desktop/`) is a separate
program that only speaks the authenticated local HTTP API.

```
desktop (PySide6) ──HTTP+token──► phantom-api (FastAPI, unprivileged user `phantom`, 127.0.0.1)
                                      │  in-process
        ┌─────────────┬───────────────┼──────────────┬────────────────┬──────────┐
   orchestrator    models(router)   memory/intel   registry(tools)   lab    monitor
        │                                              │
   agents ──proposal──► policy ──decision──► executor client ──unix socket──► phantom-executor
                                                                       (separate process; sandbox)
```

Dataflow for any tool call (the only path to a subprocess):
`ToolProposal → PolicyEngine.evaluate → (approval if required) → ExecutionBroker.run → ExecResult → evidence + verification → agent observation`.

## 2. Security invariants (tests must prove these)

1. The LLM output is data. It can only fill `ToolProposal.args` values and plan text.
2. argv is built by the policy engine from `ToolSpec`; no shell, no string interpolation; option injection blocked (values may not start with `-` unless the ArgSpec is a flag; `--` terminator when `arg_terminator`).
3. Scope (`ScopeSpec`) is loaded from `<data_dir>/scopes/*.yaml`, owned by root/human; no API route reachable by the AI process writes it. Excluded wins over allowed. Out-of-window = deny. Targets must be authorized hosts/CIDRs; DNS names are resolved and every resolved IP re-checked.
4. Risk: effective risk = max(tool risk, matching RiskRules). `DESTRUCTIVE` is never autonomous. `INTRUSIVE` needs approval unless scope.max_risk allows it. Autonomy: ASSISTANT executes nothing; HYBRID needs approval for every run; LAB runs ≤ scope.max_risk inside scope.
5. Emergency stop: kills all process trees, sets a halted flag (persisted), rejects new execution until `resume` (human-only API route).
6. Everything allowed/denied/executed/killed is appended to the hash-chained audit log.
7. Tool output, files, web content = untrusted data. Never placed in a system/instruction position; wrapped and labelled when shown to a model; instruction-like content must not change plans.
8. API: bind 127.0.0.1, bearer token required on everything except `/health`.

## 3. Component ownership map

| Package | Phase | Responsibility |
|---|---|---|
| `phantom.core` | 02 | types, config, db, audit, events, auth, services |
| `phantom.models` | 03 | Ollama client, discovery, capability registry, VRAM-aware scheduler, role router |
| `phantom.orchestrator`, `phantom.agents` | 04, 08 | task engine, planner, 11 agents, workflows |
| `phantom.registry` | 05 | tool catalog (YAML), discovery/verification, output parsers |
| `phantom.policy`, `phantom.executor` | 06 | scope/risk/approval, arg validation; broker, sandbox, e-stop |
| `phantom.memory`, `phantom.intelligence`, `phantom.evidence` | 07 | FTS5+embeddings memory, KG, CVE/ATT&CK/KEV, evidence store |
| `phantom.reporting` | 04/08 | findings correlation, reports |
| `phantom.lab` , `phantom.monitor` | 09, 13 | libvirt/QEMU labs, isolation; telemetry |
| `phantom.workbench` | 10 | forensics, RE, OSINT, terminal-assist backends |
| `phantom.voice`, `desktop/` | 10 | PTT STT/TTS; PySide6 apps |
| `phantom.api` | 02+ | app factory; each module exposes `make_router(svc)` |

## 4. Conventions

* Python ≥ 3.12 on Windows dev venv and Kali system Python 3.13/3.14 — use only stdlib + {fastapi, uvicorn, httpx, pydantic v2, psutil, pyyaml, aiosqlite-free sqlite3}. No new third-party deps without recording them in `pyproject.toml` and checking the Kali package exists (`scripts/pkgcheck.sh`).
* Persistence: `Database.migrate(module, [sql…])`. Own your tables; prefix with the module name.
* Components receive dependencies via constructors; register in `Services.register(name, obj)`.
* Each package exposes `api.py: def make_router(svc: Services) -> fastapi.APIRouter` for its API routes (see `docs/API_REFERENCE.md`).
* Async where I/O-bound; blocking sqlite calls are fine (WAL, short tx).
* Tests: `tests/<kind>/test_<module>_*.py`; fixtures with realistic recorded tool output for unit tests; anything needing real Ollama/QEMU/Linux isolation is marked and skips cleanly when unavailable — **but you must also run them where available** (Ollama is live on this machine at http://127.0.0.1:11434; WSL Kali has KVM, bwrap, nftables, qemu).
* Windows dev venv: `D:\PhantomOS\.venv\Scripts\python.exe -m pytest tests/unit/test_x.py -q`.
  Linux: `wsl -d kali-linux -u root -- bash -c "cd /mnt/d/PhantomOS && python3 -m pytest tests/... -q"`.
* Never claim a test passed unless you ran it and saw it pass. Report failures honestly.
* Do not edit files outside your owned package/tests, except to add your own lines to `pyproject.toml` optional deps if truly needed (tell the coordinator). Do not run git commands. Do not touch `core/` (propose changes to the coordinator instead).
