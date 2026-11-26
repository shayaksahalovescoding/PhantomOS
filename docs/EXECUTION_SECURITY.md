# PHANTOM OS — Execution Security & Policy Architecture

## 1. Deterministic Gatekeeper (`phantom.policy`)
Security controls live entirely outside the language model:
`ToolProposal -> ScopeLoader + TargetMatcher + ArgumentBuilder + PolicyEngine -> ApprovalQueue -> ExecutionBroker`.

- **Scope (`ScopeSpec` YAML under `<data_dir>/scopes/`)**: Loaded read-only (`0640 root:phantom`). No HTTP API endpoint can create or edit scope rules; operators use `sudo phantom-scope`.
- **Target Validation (`TargetMatcher`)**:
  - `excluded` always overrides `assets`/`ip_ranges`/`hostnames`.
  - Rejects obfuscated decimal (`2130706433`), octal (`0177.0.0.1`), hex (`0x7f.0.0.1`), shorthand IPv4, and URL `@` userinfo spoofing.
  - Unwraps IPv4-mapped IPv6 (`::ffff:...`), enforces `window_start`/`window_end`, enforces `lab_only` (loopback, RFC1918, link-local, or active lab CIDRs), and resolves DNS hostnames so **every** returned IP is re-checked against exclusions and `lab_only`.
- **Argument Builder (`ArgumentBuilder`)**: Rejects unknown keys, control/NUL bytes, non-flag values beginning with `-`, `..` traversal, UNC/device paths, and symlink escapes outside `profile.allow_read`/`allow_write`; inserts `--` before positionals when `arg_terminator: true`.
- **Autonomy & Risk Matrix**:
  - `assistant`: always `DENY`.
  - `hybrid`: `NEEDS_APPROVAL` for all tool calls.
  - `lab`: `ALLOW` only when `effective_risk <= scope.max_risk`; otherwise `NEEDS_APPROVAL`.
  - `destructive`: never autonomous `ALLOW`.
- **Hash-Bound Approvals (`ApprovalQueue`)**: Each approval binds a SHA-256 digest of `(task_id, tool, argv, target)` so an operator decision cannot be replayed against modified arguments.

## 2. Isolated Subprocess Broker (`phantom.executor`)
- **Zero Shell Execution**: Uses `asyncio.create_subprocess_exec(*argv)` with scrubbed minimal environment (`LD_*`/`DYLD_*`/`BASH_ENV` stripped) and isolated per-execution working directory.
- **Linux Sandbox (`bubblewrap` + `seccomp`)**: Mounts read-only system trees, `--tmpfs /tmp` before `--bind <workdir>`, `--proc /proc`, `--dev /dev`, `--unshare-pid --unshare-ipc --unshare-uts --unshare-cgroup-try`, `--unshare-net` when `network=false`, `--die-with-parent --new-session`, and attaches a compiled `seccomp` BPF denylist (`kexec_load`, `reboot`, `mount`, `umount2`, `pivot_root`, `swapon`, `swapoff`, `init_module`, `finit_module`, `delete_module`, `ptrace`, `bpf`, `perf_event_open`).
- **Process Tree & Limits**: Enforces `RLIMIT_CORE=0`, `RLIMIT_NOFILE`, `RLIMIT_FSIZE`, `RLIMIT_CPU`, `RLIMIT_AS`, hard `max_output_bytes` truncation with SHA-256 stdout digest, and `killpg` + `psutil` recursive descendant termination on timeout.
- **Privilege Separation**: `phantom-executor` (`packaging/systemd/phantom-executor.service`) listens on `/run/phantom/executor.sock`, authenticates peers via `SO_PEERCRED`, and re-checks binaries against `/etc/phantom/executor-allowlist.json`.
- **Emergency Stop**: Kills active process trees and persists `<data_dir>/halted.flag` across restarts until human `POST /v1/estop/resume` (`{"confirm": true}`).
- **AppArmor Profile**: `packaging/apparmor/usr.bin.phantom-executor` ships in `/etc/apparmor.d/`; runtime enforcement requires a Linux kernel with AppArmor LSM mounted (not active in WSL2 kernel; verified at syntax level only until booted on Kali kernel).
