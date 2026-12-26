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

`foxtrace-mcp.exe` operates strictly **read-only** over session evidence (`index.sqlite`, `events.jsonl`, `manifest.jsonl`, `blobs/`) using `foxtrace-backend`'s shared read-only analysis library (only writing derived caches to `derived/` if explicitly requested).

---

## 2. JSON-RPC Methods

- `initialize`: returns `protocolVersion: "2024-11-05"`, `capabilities: { "tools": { "listChanged": false } }`, `serverInfo: { "name": "foxtrace-mcp", "version": "0.1.0" }`.
- `notifications/initialized`: notification (no response).
- `ping`: returns `{}`.
- `tools/list`: returns the 15 tool definitions below (M1–M4) with full JSON Schemas.
- `tools/call`: invokes the named tool and returns `{ "content": [{ "type": "text", "text": "<JSON>" }], "isError": false }`.

---

## 3. Exposed Tools (M1–M4)

| # | Tool Name | Required Args | Optional Args | Description |
| ---: | :--- | :--- | :--- | :--- |
| 1 | `list_sessions` | — | — | List all sessions in `sessions_dir` with completeness verdicts and counts |
| 2 | `get_completeness` | `session_id` | — | Return full capture completeness report (`verdict`, per-stream ledgers, drops/gaps/refusals) |
| 3 | `query_traffic` | `session_id` | `host`, `method`, `status`, `resource_type`, `tab_id`, `search`, `offset`, `limit` | Paginated query of HTTP & WebSocket traffic |
| 4 | `get_request_detail` | `session_id`, `request_id` | `redact_secrets` (bool, default `false`) | Detailed request/response headers, cookies, decoded body preview, WS frames, initiator stack |
| 5 | `query_fingerprints` | `session_id` | `family`, `tab_id` | Grouped fingerprint probe telemetry across all 8 families + canvas PNG artifacts |
| 6 | `list_sources` | `session_id` | `kind` (`all`/`js`/`wasm`), `offset`, `limit` | Catalog of captured static, inline, `eval`, `Function`, Worker JS and Wasm artifacts |
| 7 | `search_sources` | `session_id`, `query` | `kind`, `regex` (bool), `limit` | Substring or regex search across captured JS sources returning line snippets |
| 8 | `deobfuscate_source` | `session_id`, `sha256` | `force` (bool), `timeout_ms` (u64) | Non-destructive Oxc AST deobfuscation, constant folding, string-array decode & source facts |
| 9 | `inspect_wasm_module` | `session_id`, `sha256` | `include_wat` (bool, default `true`) | Static `wasmparser` inspection of imports, exports, functions, memories, tables, `br_table`/`call_indirect` flags & WAT |
| 10 | `run_wasm_function` | `session_id`, `sha256`, `export_name` | `args` (`[{type, value}]`), `fuel_limit` (u64, default `100000`, max `10000000`) | Sandboxed deterministic offline `wasmi` execution with zero host imports and fuel budget |
| 11 | `trace_request_lineage` | `session_id`, `request_id` | — | Trace request back through initiator call stack, compiled script URLs, redirects, and invocation lineage |
| 12 | `query_vm_dispatch` | `session_id` | `dispatch_kind`, `module_hash`, `invocation_id`, `tab_id`, `offset`, `limit` | Query M3 SpiderMonkey Wasm `br_table`/`call_indirect` & JS dispatch observations + `invocation_id -> request_id` correlations |
| 13 | `arm_dispatch_sites` | `session_id`, `sites` | `replace` (bool, default `true`) | Arm JS/Wasm dispatcher sites for an opt-in `wasm_dispatch` session (persists `derived/armed_sites.json` and forwards over Control Pipe if connected) |
| 14 | `eval_native_console` | `session_id`, `tab_id`, `expression` | `frame_id`, `await_promise` (bool), `timeout_ms` (u64) | Evaluate JS in a live session tab via Control Pipe (or configured backend HTTP URL); fails closed when inactive/unconnected |
| 15 | `inspect_recording` | `session_id` | — | Verify SHA-256 integrity and summarize M4 deterministic `.ftrec` recordings in `<session_dir>/recording/` |
