# PHANTOM API Reference (v1)

Base: `http://127.0.0.1:8765`. Every route except `GET /health` requires `Authorization: Bearer <token>`
(token file: `<data_dir>/api.token`, mode 0600). JSON in/out. Errors: `{"error": "<code>", "detail": "..."}`
with 400/401/403/404/409/503. 503 `ai_unavailable` when Ollama/model is unavailable (everything non-AI keeps working).
Each module owns a router in `phantom/<module>/api.py::make_router(svc)`; routes below list the owner.

SSE routes return `text/event-stream`, each message `data: {"topic","data","ts","seq"}`.

## Core (owner: phantom.api)
| Method | Path | Notes |
|---|---|---|
| GET | `/health` | no auth. `{"status":"ok","version"}` |
| GET | `/v1/status` | `{version, uptime_s, autonomy_default, halted, services:{name:{ok,detail}}, ai:{available,models_loaded}, counts:{tasks_active,...}}` |
| GET | `/v1/events` | SSE of all bus events (`?prefix=task.`) |
| GET | `/v1/audit?n=100&action=` | recent audit records |
| GET | `/v1/audit/verify` | `{ok:bool, error:str|null, count}` |
| POST | `/v1/estop` | body `{reason}` → `{killed:int, halted:true}`. Human-only. |
| POST | `/v1/estop/resume` | body `{confirm:true}` → `{halted:false}`. |
| GET/PUT | `/v1/settings` | `{autonomy_default, allow_online_sync, model_keep_alive, ...}` (PUT validated; cannot change scope) |
| POST | `/v1/backup` | creates DB backup → `{path, verified:true}` |
| GET | `/v1/backups` | list |

## Tasks (owner: phantom.orchestrator)
| POST | `/v1/tasks` | `{objective, autonomy?, scope?}` → `Task` (state starts; runs async) |
| GET | `/v1/tasks?state=&limit=` | list `Task` |
| GET | `/v1/tasks/{id}` | `Task` incl. plan + step states |
| GET | `/v1/tasks/{id}/log` | persistent execution log entries |
| GET | `/v1/tasks/{id}/events` | SSE for that task (plan, step, agent, exec output, approval) |
| POST | `/v1/tasks/{id}/cancel` `/pause` `/resume` | |
| GET | `/v1/approvals` | pending approvals `[{id, task_id, step_id, tool, argv, target, risk, reasons}]` |
| POST | `/v1/approvals/{id}` | `{approve: bool, note?}` human-only |
| POST | `/v1/command` | `{text, source:"text"|"voice"|"terminal"}` → `{kind:"task"|"answer"|"blocked", ...}`; identical policy path for all sources |
| GET | `/v1/agents` | `[{name, description, allowed_tools, limits}]` |

## Scope & policy (owner: phantom.policy)
| GET | `/v1/scope` | active scope (read-only view) + list of scope files |
| POST | `/v1/scope/activate` | `{name}` human-only; selects an existing file in `scopes/` |
| POST | `/v1/policy/evaluate` | dry-run `ToolProposal` → `PolicyDecision` (no execution) |

There is deliberately **no** route that creates/edits scope content; scope files are authored by the human on disk (`phantom-scope` CLI helper).

## Models (owner: phantom.models)
| GET | `/v1/models` | `{ollama:{reachable,version}, models:[{name,size,family,params,quant,ctx,capabilities:[...],loaded,vram_mb,health}]}` |
| POST | `/v1/models/refresh` | rediscover |
| POST | `/v1/models/pull` | `{name}` → `{job_id}` ; progress via SSE `/v1/events?prefix=model.pull` |
| POST | `/v1/models/import` | `{gguf_path, name}` compatible-only |
| GET/PUT | `/v1/models/routing` | role→preferred model overrides `{reasoning:..., fast:..., embedding:...}` |
| GET | `/v1/models/resources` | `{gpu:{name,vram_total_mb,vram_used_mb,util_pct,temp_c}|null, ram:{...}, loaded:[...]}` |
| POST | `/v1/models/{name}/unload` | |
| POST | `/v1/models/{name}/health` | tiny generate probe → `{ok,latency_ms}` |

## Tools (owner: phantom.registry)
| GET | `/v1/tools?category=&installed=` | `[{spec summary + status}]` |
| GET | `/v1/tools/{name}` | full `ToolSpec` + `ToolStatus` |
| POST | `/v1/tools/{name}/verify` | runs verification procedure (through executor) |
| POST | `/v1/tools/refresh` | rescan system |
| POST | `/v1/tools/{name}/launch` | GUI tools only (`gui:true`); spawns detached as user |
| POST | `/v1/tools/{name}/explain` | AI explanation grounded on spec/docs |

## Memory & intelligence (owner: phantom.memory / phantom.intelligence)
| GET | `/v1/memory/search?q=&category=&limit=` | hybrid FTS5 + semantic |
| POST | `/v1/memory` | `{category, content, source, metadata?}` |
| PUT/DELETE | `/v1/memory/{id}` | |
| GET | `/v1/memory/export` | JSON bundle |
| GET | `/v1/memory/stats` | |
| GET | `/v1/intel/sources` | `[{name, version/date, records, last_sync, offline_available}]` |
| POST | `/v1/intel/sync` | `{sources:[...]}` only if `allow_online_sync`; else 403 |
| POST | `/v1/intel/import` | `{source, path}` local dataset import |
| GET | `/v1/intel/search?q=&source=` | |
| GET | `/v1/intel/cve/{id}` | record or 404 (never invented) + `{in_kev, tools:[...]}` |
| GET | `/v1/intel/attack/{technique_id}` | |

## Evidence & reports (owner: phantom.evidence / phantom.reporting)
| GET | `/v1/evidence?task_id=&kind=` | |
| POST | `/v1/evidence/import` | `{path, task_id?, note?}` copies in, hashes, read-only |
| GET | `/v1/evidence/{id}` / `/v1/evidence/{id}/verify` | re-hash and compare |
| GET | `/v1/findings?task_id=` | |
| GET | `/v1/reports` / `/v1/reports/{id}?format=md|json|html` | |
| POST | `/v1/reports` | `{task_id}` generate |

## Lab (owner: phantom.lab)
| GET | `/v1/lab` | `{backend, networks:[...], vms:[{name,state,ip,snapshots,resources}]}` |
| GET | `/v1/lab/templates` | |
| POST | `/v1/lab/create` | `{template, name}` |
| POST | `/v1/lab/{name}/start|stop|destroy` | |
| POST | `/v1/lab/{name}/snapshot` / `/restore` | `{snapshot}` |
| GET | `/v1/lab/{name}/health` | |
| POST | `/v1/lab/verify-isolation` | runs independent isolation probes → report |

## Monitor (owner: phantom.monitor)
| GET | `/v1/monitor/snapshot` | cpu, ram, gpu, vram, temps, disk, net, services, subprocesses, inference, vms, failures |
| GET | `/v1/monitor/stream` | SSE ~1 Hz |
| GET | `/v1/monitor/history?metric=&minutes=` | |

## Workbench (owner: phantom.workbench)
| POST | `/v1/terminal/explain` | `{command}` → explanation (no execution) |
| POST | `/v1/terminal/interpret` | `{command, output}` → interpretation |
| POST | `/v1/terminal/run` | `{tool, args:{}}` structured execution via policy+executor |
| GET | `/v1/terminal/history` | |
| POST | `/v1/forensics/hash` | `{path|evidence_id, algos}` |
| POST | `/v1/forensics/metadata` | `{path|evidence_id}` |
| POST | `/v1/forensics/timeline` | `{path|evidence_id}` → events |
| GET | `/v1/forensics/browse?path=` | evidence tree |
| POST | `/v1/forensics/export` | |
| POST | `/v1/re/inspect` | `{path|evidence_id}` → format, arch, sections, imports, strings summary, hashes |
| POST | `/v1/re/disassemble` | `{path, symbol|address}` via radare2/objdump through executor |
| POST | `/v1/re/ghidra` | launch/headless project |
| POST | `/v1/re/explain` | `{code}` AI explanation |
| GET/POST | `/v1/osint/workspaces` | |
| POST | `/v1/osint/{ws}/entities` / `/relations` / `/sources` | |
| GET | `/v1/osint/{ws}/graph` / `/export` | |
| POST | `/v1/osint/{ws}/research` | `{query}` passive tools only (whois, dig, theHarvester…) via policy |
| GET | `/v1/network/assets` / `/v1/network/graph` / `/v1/network/history` | lab asset inventory from recon results |
| POST | `/v1/network/pcap/analyze` | `{evidence_id}` tshark summary |

## Voice (owner: phantom.voice)
Voice runs on the desktop host. It transcribes locally then calls `POST /v1/command` with `source:"voice"`.
`GET /v1/voice/status` → `{stt:{engine,available}, tts:{engine,available}}`. Phrase "emergency stop" / "stop everything" invokes `POST /v1/estop` directly.
