# PHANTOM OS — Desktop Workstation & Local Voice Architecture

## 1. PySide6 Workstation (`desktop/phantom_desktop`)
- **Visual System (`theme.py`)**: Obsidian `#08090C` canvas, `#12141A`/`#16181D` surfaces, `#262932` hairline borders, `#C8102E` crimson primary actions, `#22D3EE` cyan telemetry accents, and `Phantom` hex SVG icons.
- **Zero UI-Thread Blocking (`client.py`)**: `PhantomApiClient` authenticates with Bearer token from `<data_dir>/api.token`; all requests execute on `QThreadPool` via `AsyncRunner`, while `SseListenerThread` streams `/v1/events` with reconnect backoff.
- **11 Integrated Views (`window.py`, `views/`)**:
  Dashboard, AI Command Center, PHANTOM Terminal, Tool Explorer, Network Intelligence, Forensics Center, Reverse Engineering Studio, OSINT Center, Local Model Manager, Lab Manager, and Settings & Scope.
- **Emergency Stop & First Boot**: Single-click crimson `EMERGENCY STOP` button (`POST /v1/estop`) displays a persistent `SYSTEM HALTED` banner requiring explicit confirmation (`ResumeConfirmDialog`) to resume; `phantom-estop` provides a zero-GUI fallback CLI; `phantom-firstboot` verifies API/Ollama/autonomy/scope readiness on first login.

## 2. Local Push-to-Talk Voice (`src/phantom/voice`)
- **Offline STT/TTS**: Wraps `whisper-cli` (`whisper.cpp`), `piper`, and `espeak-ng` with clean degradation when audio hardware or engines are absent.
- **Security Invariants (`VoiceController`)**:
  - Emergency phrases (`emergency stop`, `stop everything`, `phantom halt`) invoke `POST /v1/estop` immediately.
  - Spoken approval/override utterances (`approve request`, `override policy`, `resume estop`) are deterministically **refused locally** and never touch `/v1/approvals/*` or `/v1/estop/resume`.
  - All other transcripts submit to `POST /v1/command` with `source="voice"`, traversing the exact same `PolicyEngine` + `ScopeSpec` gates as text commands.
