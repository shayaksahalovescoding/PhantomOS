# Phase 02 — Core Runtime Report

Date: 2026-11-25

## Implemented Functionality
- **Shared Domain Contract (`src/phantom/core/types.py`)**: Typed Pydantic v2 models (`ScopeSpec`, `ToolProposal`, `PolicyDecision`, `ExecRequest`, `ExecResult`, `Plan`, `PlanStep`, `Task`, `Evidence`, `Finding`, `ChatMessage`, `AgentResult`) and strict enums (`AutonomyLevel`, `RiskClass`, `TaskState`, `StepState`, `Verdict`, `ExecStatus`, `Severity`, `ModelRole`) with `extra="forbid"` to reject unmodeled fields.
- **Tool Spec Contract (`src/phantom/core/toolspec.py`)**: Declarative `ToolSpec`, `ArgSpec`, `RiskRule`, `ExecProfile`, `VerifySpec`, `OutputSpec`, `ToolStatus`, and `ToolCatalog` protocol.
- **Component Protocols (`src/phantom/core/interfaces.py`)**: `ModelGateway`, `PolicyGate`, `Executor`, `ToolInvoker`, `EvidenceSink`, `Agent`, `AgentContext`.
- **Immutable Config (`src/phantom/core/config.py`)**: YAML + `PHANTOM_*` environment variable loading, local-only `127.0.0.1:8765` bind default, offline sync disabled by default, VRAM/RAM headroom defaults, execution hard ceilings, data directory helpers.
- **Structured Logging (`src/phantom/core/logging.py`)**: JSON log formatter with regex-based secret/token/password redaction.
- **SQLite Persistence (`src/phantom/core/db.py`)**: Per-thread WAL connections, foreign-key enforcement, versioned per-module transactional migrations (`schema_migrations`), FTS5 capability verification, integrity & FK checks, verified online backup via SQLite backup API.
- **Tamper-Evident Audit Chain (`src/phantom/core/audit.py`)**: Append-only `audit_log` protected by `BEFORE UPDATE`/`BEFORE DELETE` abort triggers plus SHA-256 / 256-bit HMAC hash chaining (`audit.key`, mode `0600`) and full-chain `verify()`.
- **Event Bus (`src/phantom/core/events.py`)**: Thread-safe prefix pub/sub with ring-buffer history and `asyncio.Queue` bridge for SSE consumers.
- **Token Auth & Settings (`src/phantom/core/auth.py`, `src/phantom/core/settings.py`, `src/phantom/core/services.py`)**: 256-bit URL-safe API token (`0600`), `secrets.compare_digest` bearer validation, whitelisted runtime settings store (scope/token/socket explicitly non-editable), `Services` dependency container.
- **FastAPI Factory (`src/phantom/api/app.py`)**: `TrustedHostMiddleware` (blocks DNS rebinding), unauthenticated `/health`, authenticated `/v1/status`, `/v1/events` (SSE), `/v1/audit`, `/v1/audit/verify`, `/v1/estop`, `/v1/estop/resume`, `/v1/settings`, `/v1/backup`, `/v1/backups`, and fault-isolated dynamic module router loader.

## Files Created / Modified
- `pyproject.toml`
- `src/phantom/__init__.py`
- `src/phantom/core/{__init__,types,toolspec,interfaces,config,logging,db,errors,audit,events,auth,settings,services}.py`
- `src/phantom/api/{__init__,app}.py`
- `tests/unit/{test_core,test_api_core}.py`
- `docs/{SYSTEM_ARCHITECTURE,API_REFERENCE}.md`

## Dependencies Installed
- Windows `.venv` (Python 3.12.10): `fastapi`, `uvicorn`, `httpx`, `pydantic`, `psutil`, `pyyaml`, `pytest`, `pytest-asyncio`.
- WSL Kali build host (`scripts/setup_build_host.sh`): `qemu-utils`, `qemu-system-x86`, `ovmf`, `sqlite3`, `debhelper`, `dh-python`, `devscripts`, `python3-pytest`, `python3-fastapi`, `python3-uvicorn`, `python3-httpx`, `python3-pydantic`, `python3-psutil`, `python3-yaml`, `python3-jsonschema`, `python3-numpy`, `python3-networkx`, `python3-pyside6.qtwidgets`, `python3-pyside6.qtcharts`, `python3-seccomp`, `bubblewrap`, `nftables`, `apparmor-utils`, `apt-cacher-ng`; `/dev/kvm` enabled via `nestedVirtualization=true` + `kvm_intel`.

## Tests Performed and Results
- `.\.venv\Scripts\python.exe -m pytest tests/unit -q` -> **18 passed in 0.54s** (migrations, rollback, FTS5, backup, HMAC audit tamper detection even after dropping SQLite triggers, token auth, DNS rebinding rejection, e-stop/resume audit trail, protected settings enforcement, SSE event delivery, graceful missing-module degradation).

## Known Defects / Remaining Work
- `phantom.api.main` process entrypoint will be wired in Phase 11 once all module builders exist.

## Next Milestone
Phases 03–10 component implementation across models, orchestrator/agents/reporting, tool registry, policy/executor, memory/intel/evidence, lab/monitor, workbench, desktop, and voice.
