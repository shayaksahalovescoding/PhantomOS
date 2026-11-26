# PHANTOM OS — Memory, Evidence & Cybersecurity Intelligence

## 1. Content-Addressed Evidence Store (`phantom.evidence`)
- Stores immutable artifacts sharded by SHA-256 under `<data_dir>/evidence/<prefix>/<sha256>` via atomic write (`tmp` + `fsync` + `os.replace`) and read-only mode (`0444`).
- Tracks chain-of-custody records in append-only trigger-protected `evidence_custody` mirrored into the HMAC-chained `audit_log`.
- `verify(id)` re-computes SHA-256 and logs/publishes `evidence.tamper` on mismatch.
- `save_finding()` enforces that `status == "confirmed"` requires valid existing `evidence_ids`.

## 2. Hybrid Memory & Knowledge Graph (`phantom.memory`)
- **7 Categories**: `session`, `investigation`, `project`, `tool_knowledge`, `research`, `preference`, `evidence_meta`.
- **Trust & Prompt-Injection Hygiene**: Only explicit `source_type="user"` records carry `trust="trusted"`; all tool/web/import/model records are marked `untrusted` and wrapped by `render_for_prompt()` in escaped `<untrusted_memory>` fences.
- **Conflict Tracking**: Contradictory observations retain both entries linked via `conflicts_with` rather than silently overwriting evidence.
- **Hybrid Search**: Escaped FTS5 BM25 + cosine similarity over `float32` embeddings merged via Reciprocal Rank Fusion (`rrf_merge`), degrading cleanly to FTS5-only (`embedding_pending=1`) when Ollama is offline.
- **Knowledge Graph & Session Turns**: Persists typed entities, edges, and Command Center conversation history.

## 3. Cybersecurity Intelligence Center (`phantom.intelligence`)
- **Offline-First Datasets**: Bootstrapped from `data/bootstrap_intel.json` and `cve_tool_map.yaml`, with streaming/size-capped importers for NVD CVE 2.0 JSON, MITRE ATT&CK STIX 2.1 bundles, CISA KEV JSON, and Markdown/OWASP technical docs.
- **Controlled Sync**: Online sync (`POST /v1/intel/sync`) is blocked with `403 policy_denied` unless `allow_online_sync` is explicitly enabled by the operator.
- **Strict Grounding**: Unknown CVE IDs return `404 not_found`; CVE-to-tool suggestions separate `confirmed` CWE mappings from `hypothesis` keyword matches.
