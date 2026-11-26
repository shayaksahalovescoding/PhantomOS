# PHANTOM OS — Tool Integration Guide

## 1. Architecture
`phantom.registry` implements `core.toolspec.ToolCatalog` over declarative YAML definitions in
`src/phantom/registry/catalog/*.yaml` (`recon`, `network`, `web`, `exploit_lab`, `reverse`, `forensics`, `osint`, `malware`, `wireless`).

- **41 tools** are catalogued with strict `ArgSpec` schemas (`HOST`, `CIDR`, `PORT`, `PORTSPEC`, `URL`, `INT`, `ENUM`, `BOOL`, `PATH_READ`, `PATH_WRITE`, `STRING`), `RiskClass`, dynamic `RiskRule` escalations, `ExecProfile` sandbox mounts/limits, and `VerifySpec` probes.
- **Discovery & Verification (`ToolRegistry.refresh()`)**: resolves binary paths via `shutil.which` and executes each tool's `VerifySpec` command (`shell=False`, scrubbed environment, 8 s timeout). Missing binaries report `installed: false, version: null, verified: false` — never fabricated.
- **Agent Availability (`available_for_agents()`)**: excludes missing tools and `gui: true` interactive applications (`wireshark`, `burpsuite`, `ghidra`, `autopsy`, `maltego`).
- **Executor Allowlist (`allowlist.py`)**: `generate_allowlist()` exports `{tool: {path, sha256, needs_root}}` for installed non-GUI binaries to `/etc/phantom/executor-allowlist.json`.

## 2. Output Parsers (`src/phantom/registry/parsers/`)
Pure, size-bounded (`4 MB`), exception-safe parsers normalize untrusted tool output:
`nmap_xml` (DTD/entity-injection hardened), `tshark_json`, `nikto_json`, `dig_text`, `whois_text`,
`readelf_text`, `strings_text`, `file_text`, `sha256sum_text`, `exiftool_json`, `fls_bodyfile`,
`yara_text`, `clamscan_text`, `curl_headers`.

## 3. Licensing & Redistribution Notes
- `burpsuite` (PortSwigger Community EULA) and `maltego` (Paterva EULA) are marked `redistributable: false` and `gui: true`.
- `volatility3` is not packaged in Kali `apt` (`package: null`) and becomes available only if `vol` is installed locally by the operator.

## 4. Adding a New Tool
1. Add a validated `ToolSpec` entry to the appropriate `src/phantom/registry/catalog/<category>.yaml` file.
2. Mark target parameters with `is_target: true` (`host`/`cidr`/`url`), set `arg_terminator: true` where supported, and classify intrusive flags via `risk_rules`.
3. Add an output parser in `src/phantom/registry/parsers/__init__.py` and a fixture in `tests/fixtures/tools/`.
4. Run `pytest tests/unit/test_registry.py tests/unit/test_registry_parsers.py tests/unit/test_registry_discovery.py -q`.
