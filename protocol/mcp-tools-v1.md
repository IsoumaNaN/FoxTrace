# FoxTrace MCP Server Specification (v1)

- **Schema ID**: `foxtrace.mcp.v1`
- **Crate**: `crates/foxtrace-mcp`
- **Transport**: Stdio newline-delimited JSON-RPC 2.0 (`stdin` -> `stdout`, diagnostics to `stderr` only)
- **MCP Protocol Version**: `2024-11-05`

---

## 1. CLI Contract (`foxtrace-mcp.exe`)

| Flag | Env Var | Default | Description |
| :--- | :--- | :--- | :--- |
| `--sessions-dir <path>` | `FOXTRACE_SESSIONS_DIR` | `./sessions` | Local FoxTrace sessions root directory (direct read-only store mode) |
| `--deob-exe <path>` | `FOXTRACE_DEOB_EXE` | *(in-process)* | Optional `foxtrace-deob.exe` worker override |

`foxtrace-mcp.exe` operates strictly **read-only** over session evidence (`index.sqlite`, `events.jsonl`, `manifest.jsonl`, `blobs/`, `recording/`) using `foxtrace-backend`'s shared analysis library (only writing derived caches to `derived/` or user-requested golden-vector harnesses to validated output directories outside `blobs/`).

---

## 2. JSON-RPC Methods

- `initialize`: returns `protocolVersion: "2024-11-05"`, `capabilities: { "tools": { "listChanged": false } }`, `serverInfo: { "name": "foxtrace-mcp", "version": "0.1.0" }`.
- `notifications/initialized`: notification (no response).
- `ping`: returns `{}`.
- `tools/list`: returns all **17 tool definitions** below (M1–M7) with full JSON Schemas.
- `tools/call`: invokes the named tool and returns `{ "content": [{ "type": "text", "text": "<JSON>" }], "isError": false }`.

---

## 3. Exposed Tools (M1–M7, 17 Tools)

| # | Tool Name | Required Args | Optional Args | Description |
| ---: | :--- | :--- | :--- | :--- |
| 1 | `list_sessions` | — | — | List all sessions in `sessions_dir` with completeness verdicts and counts |
| 2 | `get_completeness` | `session_id` | — | Return full capture completeness report (`verdict`, per-stream ledgers, drops/gaps/refusals) |
| 3 | `query_traffic` | `session_id` | `host`, `method`, `status`, `resource_type`, `tab_id`, `search`, `offset`, `limit` | Paginated query of HTTP & WebSocket traffic (with orphan high-ID/low-ID coalescing) |
| 4 | `get_request_detail` | `session_id`, `request_id` | `redact_secrets` (bool, default `false`) | Detailed request/response headers, cookies, decoded body preview, WS frames, initiator stack |
| 5 | `query_fingerprints` | `session_id` | `family`, `tab_id` | Grouped fingerprint probe telemetry across all 8 families + script attribution + canvas PNG artifacts |
| 6 | `list_sources` | `session_id` | `kind` (`all`/`js`/`wasm`), `include_internal` (bool, default `false`), `offset`, `limit` | Catalog of captured static, inline, `eval`, `Function`, Worker JS and Wasm artifacts |
| 7 | `search_sources` | `session_id`, `query` | `kind`, `regex` (bool), `include_internal` (bool, default `false`), `limit` | Substring or regex search across captured JS sources (and cached deobfuscated outputs) returning line snippets |
| 8 | `deobfuscate_source` | `session_id`, `sha256` | `force` (bool), `timeout_ms` (u64), `pretty_only` (bool), `level` (`pretty_only`/`safe_ast`/`ssa_fold`/`structured_clean`), `skip_aggressive_fn_ids` (`u32[]`), `use_runtime_oracle` (bool, default `true`) | Non-destructive tiered Oxc AST deobfuscation with hermetic micro-sandbox decoding, hostile Unicode/homoglyph normalization, effect-token SSA folding, CFG region structuring, and automatic `SelfReflectionProbe` + `.ftrec` monomorphic call-site oracle ingestion |
| 9 | `inspect_wasm_module` | `session_id`, `sha256` | `include_wat` (bool, default `true`) | Static `wasmparser` inspection of imports, exports, functions, memories, tables, `br_table`/`call_indirect` flags & WAT |
| 10 | `run_wasm_function` | `session_id`, `sha256`, `export_name` | `args` (`[{type, value}]`), `fuel_limit` (u64, default `100000`, max `10000000`) | Sandboxed deterministic offline `wasmi` execution with zero host imports and fuel budget |
| 11 | `trace_request_lineage` | `session_id`, `request_id` | — | Trace request back through initiator call stack, compiled script URLs, redirects, and VM invocation lineage |
| 12 | `query_vm_dispatch` | `session_id` | `dispatch_kind`, `module_hash`, `invocation_id`, `tab_id`, `include_internal` (bool, default `false`), `offset`, `limit` | Query SpiderMonkey Wasm `br_table`/`call_indirect`, JS dispatch observations (with hydrated `frame_locals` & `stack_top`), `dynamic_code_evaluated` lineage, and `invocation_id -> request_id` correlations |
| 13 | `arm_dispatch_sites` | `session_id`, `sites` | `replace` (bool, default `true`); each site supports `site_id`, `kind`, `script_hash`, `bytecode_offset`, `label`, `sample_budget`, `watch_frame_slots` (`u16[]`, max 8), `capture_stack_top` (`0..=4`) | Arm JS/Wasm dispatcher sites and forward `UpdateArmedSites` over Control Pipe if connected (`js_dispatch` supports live hot-arming even when `wasm_dispatch=false`; Wasm sites remain gated on `wasm_dispatch=true`) |
| 14 | `eval_native_console` | `session_id`, `tab_id`, `expression` | `frame_id`, `await_promise` (bool), `ephemeral_context` (bool), `timeout_ms` (u64) | Evaluate JS in a live session tab via Control Pipe (fails closed when inactive/unconnected) |
| 15 | `inspect_recording` | `session_id` | — | Cryptographically verify SHA-256 integrity and summarize M4/M7 deterministic `.ftrec` recordings (including `call_site_monomorphic_value` chunk counts) |
| 16 | `lift_vm_dispatch_trace` | `session_id`, `script_sha256` | `invocation_id` (u64), `site_id` (u32), `mode` (`dynamic_trace`/`symbolic_handlers`/`hybrid`), `max_steps` (usize, default `50000`) | Lift captured WP4 JS dispatch traces (`virtual_pc`/`virtual_opcode`/`locals`/`stack`) and/or WP1 static dispatcher ASTs into readable, effect-folded JavaScript with loop recovery and `OpcodeSummary` tables (WP5) |
| 17 | `export_golden_vector_harness` | `session_id`, `request_id`, `output_dir` | `deob_level` (`pretty_only`/`safe_ast`/`ssa_fold`/`structured_clean`, default `safe_ast`) | Export a standalone, zero-dependency Node/Deno `golden_vector_<request_id>.mjs` differential regression harness + companion `.meta.json` from request lineage, fingerprints, deobfuscated scripts/Wasm, and verified `.ftrec` replay seeds (WP6.2) |
