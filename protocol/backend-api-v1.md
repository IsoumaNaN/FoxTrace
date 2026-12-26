# FoxTrace Backend HTTP API Specification (v1)

- **Schema ID**: `foxtrace.backend_api.v1`
- **Crate**: `crates/foxtrace-backend`
- **Transport**: HTTP/1.1 strictly bound to loopback `127.0.0.1:<port>`

---

## 1. CLI Contract (`foxtrace-backend.exe`)

| Flag | Env Var | Default | Description |
| :--- | :--- | :--- | :--- |
| `--host <ip>` | `FOXTRACE_BACKEND_HOST` | `127.0.0.1` | Must resolve strictly to loopback (`127.0.0.1` or `::1`); non-loopback addresses fail closed at startup |
| `--port <u16>` | `FOXTRACE_BACKEND_PORT` | `47100` | TCP port (`0` selects an OS-assigned ephemeral port) |
| `--token <hex>` | `FOXTRACE_BACKEND_TOKEN` | *(auto CSPRNG)* | Bearer auth token (at least 16 chars / 64 hex chars recommended) |
| `--token-file <path>` | `FOXTRACE_BACKEND_TOKEN_FILE` | *(none)* | Optional file containing hex bearer token |
| `--sessions-dir <path>` | `FOXTRACE_SESSIONS_DIR` | `./sessions` | Root directory storing per-session capture folders |
| `--bin-dir <path>` | `FOXTRACE_BIN_DIR` | *(exe dir)* | Directory containing `foxtrace-broker.exe`, `foxtrace-artifact-receiver.exe`, `foxtrace-deob.exe` |
| `--browser-exe <path>` | `FOXTRACE_BROWSER_EXE` | *(auto: `foxtrace.exe` -> `camoucat.exe`)* | Path to FoxTrace/Camoucat Firefox binary (auto-discovers `<bin-dir>`, `dist/foxtrace-win64`, and `browser/worktree/firefox-159.0/obj-foxtrace-{dev,release}/dist/bin`) |
| `--deob-exe <path>` | `FOXTRACE_DEOB_EXE` | `<bin-dir>/foxtrace-deob.exe` | Optional path to standalone `foxtrace-deob.exe` worker |
| `--rules-file <path>` | `FOXTRACE_RULES_FILE` | *(built-in)* | Optional override JSON ruleset for `/api/sessions/{id}/backend` |

Upon binding its TCP listener, `foxtrace-backend.exe` prints a single JSON readiness line to `stdout`:
```json
{"ready":true,"host":"127.0.0.1","port":47100,"sessions_dir":"F:\\FoxTrace\\sessions"}
```
*(The bearer token is never logged to stdout/stderr when supplied via `--token` or `--token-file`; if auto-generated, it is written only if `--token-file` is specified or returned via `--print-token` for local harness startup.)*

---

## 2. Authentication & Security Headers

- **Bearer Token**: Every `/api/*` endpoint except `GET /api/health` requires:
  ```http
  Authorization: Bearer <token>
  ```
  Verified using constant-time byte comparison. Missing or mismatched tokens return `401 Unauthorized` with `{"error":"unauthorized","message":"..."}`.
- **Loopback CORS**: Allows `http://127.0.0.1:*`, `http://localhost:*`, `tauri://localhost`, `http://tauri.localhost` with methods `GET, POST, PUT, OPTIONS` and headers `Authorization, Content-Type`.
- **Path Traversal Protection**: All `{id}` session identifiers match `^[A-Za-z0-9_-]{1,64}$`; all `{sha256}` identifiers match `^[0-9a-f]{64}$`. Any violation returns `400 Bad Request`.
- **Error Envelope**: All `4xx`/`5xx` errors return:
  ```json
  { "error": "not_found", "message": "session 'abc' not found" }
  ```

---

## 3. Endpoints

### 3.1 Health & Sessions

#### `GET /api/health` *(unauthenticated)*
```json
{
  "status": "ok",
  "version": "0.1.0",
  "pid": 12345,
  "active_sessions": 1
}
```

#### `GET /api/sessions`
Returns all known sessions (active and historical on disk), sorted newest first.
```json
{
  "sessions": [
    {
      "id": "s_1766728000_a1b2c3d4",
      "session_id_num": 11651029384716253,
      "name": "checkout-re",
      "active": true,
      "started_at_unix_ms": 1766728000000,
      "stopped_at_unix_ms": null,
      "metadata_only": false,
      "quiet_mode": true,
      "capture_canvas_images": true,
      "category_mask": 8190,
      "completeness_verdict": "in_progress",
      "event_count": 1420,
      "request_count": 38,
      "artifact_count": 21
    }
  ]
}
```

#### `POST /api/sessions/start`
Starts a new supervised capture session inside a Windows `JobObject` (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`), spawning `foxtrace-broker.exe`, `foxtrace-artifact-receiver.exe`, and (unless `spawn_browser: false`) `foxtrace.exe`.
Request body:
```json
{
  "name": "checkout-re",
  "start_url": "https://example.test",
  "category_mask": 8190,
  "quiet_mode": true,
  "metadata_only": false,
  "capture_canvas_images": true,
  "expiry_seconds": 3600,
  "spawn_browser": true,
  "wasm_dispatch": false,
  "recording_mode": "off",
  "pausing_debugger": false,
  "camou_config": {
    "navigator.userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:159.0) Gecko/20100101 Firefox/159.0",
    "screen.width": 1920,
    "screen.height": 1080,
    "timezone": "America/New_York",
    "locale:language": "en",
    "locale:region": "US"
  },
  "proxy": null
}
```
Response (`201 Created`):
```json
{
  "session": {
    "id": "s_1766728000_a1b2c3d4",
    "session_id_num": 11651029384716253,
    "session_dir": "F:\\FoxTrace\\sessions\\s_1766728000_a1b2c3d4",
    "pipe_ev": "\\\\.\\pipe\\foxtrace-ev-29659a734f6019-12345",
    "pipe_art": "\\\\.\\pipe\\foxtrace-art-29659a734f6019-12345",
    "pipe_ctl": "\\\\.\\pipe\\foxtrace-ctl-29659a734f6019-12345",
    "active": true,
    "pids": { "broker": 20001, "artifact_receiver": 20002, "recorder": null, "browser": 20003 }
  }
}
```
*Note*: `camou_config` JSON is automatically chunked into `CAMOU_CONFIG_1..N` (<= 2047 UTF-8 bytes per chunk on Windows) and passed along with `FOXTRACE_PIPE_EV`, `FOXTRACE_PIPE_ART`, `FOXTRACE_PIPE_CTL`, `FOXTRACE_TOKEN_FILE`, `FOXTRACE_SESSION_ID`, `FOXTRACE_CATEGORY_MASK`, `FOXTRACE_EXPIRY_NS`, `FOXTRACE_QUIET_MODE`, `FOXTRACE_METADATA_ONLY`, `FOXTRACE_CAPTURE_CANVAS`, `FOXTRACE_WASM_DISPATCH`, `FOXTRACE_RECORDING_MODE`, `FOXTRACE_PAUSING_DEBUGGER`.

#### `POST /api/sessions/{id}/stop`
Cleanly signals browser shutdown, waits for broker/receiver drain, and terminates the session Job Object.
```json
{
  "id": "s_1766728000_a1b2c3d4",
  "stopped": true,
  "completeness": { "verdict": "complete", "...": "..." }
}
```

---

### 3.2 Completeness

#### `GET /api/sessions/{id}/completeness`
```json
{
  "session_id": "s_1766728000_a1b2c3d4",
  "verdict": "complete",
  "active": false,
  "metadata_only": false,
  "clean_shutdown": true,
  "broker_stop_present": true,
  "total_events": 4210,
  "total_dropped": 0,
  "gap_count": 0,
  "missing_sequence_total": 0,
  "refusal_count": 0,
  "artifact_failure_count": 0,
  "truncated_event_count": 0,
  "stream_end_count": 2,
  "observed_stream_count": 2,
  "per_stream": [
    {
      "process_id": 20003,
      "stream_id": 1,
      "observed_events": 2105,
      "first_seq": 1,
      "last_seq": 2105,
      "dropped_count": 0,
      "refused_count": 0,
      "stream_ended": true
    }
  ],
  "warnings": []
}
```

---

### 3.3 Traffic & HAR Export

#### `GET /api/sessions/{id}/traffic`
Query parameters:
- `host` (substring filter), `method` (exact case-insensitive), `status` (exact HTTP code or class like `2xx`/`4xx`), `resource_type` (`u16` or name), `tab_id` (`u32`), `search` (URL substring), `offset` (default `0`), `limit` (default `200`, max `1000`).

Response:
```json
{
  "total": 38,
  "offset": 0,
  "limit": 200,
  "items": [
    {
      "request_id": 7,
      "tab_id": 1,
      "frame_id": 1,
      "method": "POST",
      "url": "https://api.example.test/v1/token",
      "host": "api.example.test",
      "path": "/v1/token",
      "status_code": 200,
      "resource_type": 11,
      "content_type": "application/json",
      "encoded_data_length": 512,
      "decoded_body_length": 1024,
      "started_ns": 100000000,
      "completed_ns": 145000000,
      "duration_ms": 45.0,
      "from_cache": false,
      "from_service_worker": false,
      "failed": false,
      "error_code": 0,
      "is_websocket": false,
      "websocket_frame_count": 0,
      "has_request_body": true,
      "has_response_body": true,
      "invocation_id": 0
    }
  ]
}
```

#### `GET /api/sessions/{id}/traffic/{req_id}`
```json
{
  "summary": { "...": "same as TrafficItem" },
  "request_headers": [ { "name": "Content-Type", "value": "application/json" } ],
  "response_headers": [ { "name": "Set-Cookie", "value": "sid=abc; HttpOnly" } ],
  "cookies": [ { "name": "sid", "value": "abc", "source": "request_cookie" } ],
  "redirects": [ { "from_url": "...", "to_url": "...", "status_code": 302, "monotonic_time_ns": 110000000 } ],
  "request_body": {
    "artifact_id": 12,
    "sha256": "...",
    "byte_length": 128,
    "content_encoding": null,
    "preview_utf8": "{\"challenge\":1}",
    "preview_hex": null,
    "truncated": false
  },
  "response_body": {
    "artifact_id": 13,
    "sha256": "...",
    "byte_length": 512,
    "content_encoding": "gzip",
    "preview_utf8": "{\"ok\":true}",
    "preview_hex": null,
    "truncated": false
  },
  "websocket_frames": [
    { "sequence_number": 90, "monotonic_time_ns": 200000000, "direction": "send", "opcode": 1, "byte_length": 12, "preview_utf8": "ping", "artifact_id": 0 }
  ],
  "initiator_stack": [
    { "function_name": "fetchToken", "url": "https://example.test/app.js", "line": 42, "column": 15, "script_id": null }
  ],
  "event_ids": [14, 15, 16, 17, 18]
}
```

#### `GET /api/sessions/{id}/export/har?redacted=true`
Returns standard HAR 1.2 JSON (`Content-Type: application/json`).
When `redacted=true` (default `true`):
- Redacts headers matching `cookie`, `set-cookie`, `authorization`, `proxy-authorization`, `x-api-key`, `x-auth-token`, `x-csrf-token`, `x-xsrf-token`.
- Redacts `cookies` arrays and sensitive query/JSON fields (`token`, `password`, `secret`, `auth`, `key`, `session`, `jwt`).
- Marks `_foxtrace_redacted: true` in `log.creator`.

---

### 3.4 Fingerprinting

#### `GET /api/sessions/{id}/fingerprints`
Query parameters: `family` (optional filter), `tab_id` (optional).
Returns events grouped across the 8 canonical fingerprint families (`canvas`, `web_gl`, `web_audio`, `navigator`, `permissions`, `storage`, `web_rtc`, `runtime`):
```json
{
  "total_hits": 64,
  "families": [
    {
      "family": "canvas",
      "hit_count": 5,
      "unique_sites": 3,
      "operations": [
        { "site_id": 101, "operation": "HTMLCanvasElement.toDataURL", "count": 2, "scripts": ["https://example.test/fp.js"], "sample_event_seqs": [55, 89] }
      ]
    }
  ],
  "scripts": [
    { "script_url": "https://example.test/fp.js", "hit_count": 48, "families": ["canvas", "web_gl", "navigator"] }
  ],
  "canvas_artifacts": [
    { "artifact_id": 22, "creator_event_id": 55, "sha256": "...", "byte_length": 4812, "blob_url": "/api/sessions/s_.../blobs/...", "metadata": {} }
  ]
}
```

---

### 3.5 Sources, Deobfuscation & WebAssembly

#### `GET /api/sessions/{id}/sources`
Query parameters: `kind` (`all` | `js` | `wasm`), `search` (substring or regex), `regex` (`true` | `false`, default `false`), `offset`, `limit`.
```json
{
  "total": 12,
  "items": [
    {
      "sha256": "...",
      "artifact_id": 15,
      "kind": "java_script",
      "url": "https://example.test/bundle.js",
      "origin_kind": "network",
      "byte_length": 24576,
      "has_deobfuscated": true,
      "match_count": 0,
      "match_snippets": []
    }
  ]
}
```

#### `GET /api/sessions/{id}/sources/{sha256}`
Returns original read-only source metadata + UTF-8 text (bounded preview up to 2 MiB for JS; hex/WAT summary for Wasm) + cached deobfuscation if present.

#### `POST /api/sessions/{id}/sources/{sha256}/deobfuscate`
Request body (optional): `{ "force": false, "timeout_ms": 5000 }`
Runs `foxtrace-deob` non-destructively, caches result to `derived/deob/<sha256>.json`, and returns:
```json
{
  "sha256": "...",
  "cached": false,
  "deobfuscated_code": "...",
  "pretty_code": "...",
  "facts": {
    "functions": [],
    "call_sites": [],
    "strings": [],
    "vm_dispatchers": []
  },
  "transforms": {
    "constants_folded": 14,
    "string_arrays_decoded": 1,
    "string_lookups_replaced": 32
  },
  "offset_map": [
    { "formatted_start": 0, "formatted_end": 25, "original_start": 0, "original_end": 22 }
  ]
}
```

#### `GET /api/sessions/{id}/sources/{sha256}/wasm/inspect`
Static `wasmparser` + `wasmprinter` inspection of a Wasm artifact:
```json
{
  "sha256": "...",
  "byte_length": 1024,
  "valid": true,
  "imports": [ { "module": "env", "name": "now", "kind": "func" } ],
  "exports": [ { "name": "hash", "kind": "func", "index": 0 } ],
  "functions": [ { "index": 0, "export_name": "hash", "params": ["i32", "i32"], "results": ["i32"], "body_size": 48, "has_br_table": true, "has_call_indirect": false } ],
  "memories": [ { "initial_pages": 1, "maximum_pages": 16, "memory64": false } ],
  "tables": [ { "element_type": "funcref", "initial": 4, "maximum": 4 } ],
  "globals": [ { "val_type": "i32", "mutable": true } ],
  "data_segments_count": 1,
  "wat_preview": "(module ...)",
  "wat_truncated": false
}
```

#### `POST /api/sessions/{id}/sources/{sha256}/wasm/run`
Sandboxed offline `wasmi` execution (zero host imports, deterministic, strict fuel & memory caps):
Request body:
```json
{
  "export_name": "hash",
  "args": [ { "type": "i32", "value": 42 } ],
  "fuel_limit": 100000
}
```
Response:
```json
{
  "ok": true,
  "export_name": "hash",
  "results": [ { "type": "i32", "value": 1337 } ],
  "fuel_consumed": 84,
  "fuel_limit": 100000,
  "trap": null
}
```

---

### 3.6 Flow Graph, VM Observations & Backend Detection

#### `GET /api/sessions/{id}/flow`
Returns call-stack DAG nodes/edges and per-request lineage:
```json
{
  "nodes": [
    { "id": "script:https://example.test/app.js", "kind": "script", "label": "app.js", "url": "https://example.test/app.js", "meta": {} },
    { "id": "fn:https://example.test/app.js:fetchToken:42", "kind": "function", "label": "fetchToken", "url": "https://example.test/app.js", "meta": { "line": 42, "column": 15 } },
    { "id": "req:7", "kind": "request", "label": "POST /v1/token (200)", "url": "https://api.example.test/v1/token", "meta": { "request_id": 7, "status_code": 200 } }
  ],
  "edges": [
    { "from": "script:https://example.test/app.js", "to": "fn:https://example.test/app.js:fetchToken:42", "kind": "defines" },
    { "from": "fn:https://example.test/app.js:fetchToken:42", "to": "req:7", "kind": "initiates" }
  ],
  "lineages": [
    {
      "request_id": 7,
      "url": "https://api.example.test/v1/token",
      "method": "POST",
      "invocation_id": 0,
      "script_urls": ["https://example.test/app.js"],
      "stack": [ { "function_name": "fetchToken", "url": "https://example.test/app.js", "line": 42, "column": 15 } ],
      "redirect_chain": [],
      "vm_event_seqs": []
    }
  ]
}
```

#### `GET /api/sessions/{id}/vm`
Returns M3 SpiderMonkey Wasm/JS dispatch observations, armed sites, and `invocation_id -> request_id` correlations (see `protocol/vm-dispatch-v1.md`).

#### `POST /api/sessions/{id}/vm/arm-sites` & `POST /api/sessions/{id}/vm/wasm-memory`
M3 live dispatcher arming and bounded (<= 1 MiB) Wasm linear memory read over Control Pipe (see `protocol/vm-dispatch-v1.md`).

#### `POST /api/sessions/{id}/console/eval`, `POST /api/sessions/{id}/console/document-start`, `GET /api/sessions/{id}/console/transcript`
M3 Native Console & exact-origin document-start management isolated from observational evidence (see `protocol/native-console-v1.md`).

#### `GET /api/sessions/{id}/recording`
M4 Deterministic `.ftrec` recording summary and SHA-256 verification (see `protocol/deterministic-recording-v1.md`).

#### `POST /api/sessions/{id}/debugger/{status,breakpoint,resume,step}`
M4 opt-in Pausing Native Debugger; returns `409 Conflict` when `pausing_debugger` is not enabled on the session (see `protocol/pausing-debugger-v1.md`).

#### `GET /api/sessions/{id}/backend`
Evidence-backed technology / CDN / WAF / Anti-bot / Framework & API route discovery using JSON ruleset:
```json
{
  "detections": [
    {
      "rule_id": "cdn-cloudflare",
      "name": "Cloudflare",
      "category": "cdn_waf",
      "confidence": "high",
      "matched_signals": ["response_header:cf-ray", "response_header:server=cloudflare"],
      "evidence_request_ids": [7, 8],
      "evidence_event_seqs": [16, 24]
    }
  ],
  "api_routes": [
    { "host": "api.example.test", "method": "POST", "path_pattern": "/v1/token", "hit_count": 2, "status_codes": [200], "sample_request_ids": [7] }
  ]
}
```

---

### 3.7 Raw Evidence Ledger, Blobs, Notebook, Collection & Decode Tools

#### `GET /api/sessions/{id}/evidence`
Query parameters: `category`, `event_type`, `tab_id`, `request_id`, `offset` (default `0`), `limit` (default `200`, max `1000`).
```json
{
  "total": 4210,
  "offset": 0,
  "limit": 200,
  "events": [ { "schema": "foxtrace.event.v1", "...": "..." } ]
}
```

#### `GET /api/sessions/{id}/blobs/{sha256}`
Streams raw immutable bytes from `blobs/<aa>/<sha256>.bin` with inferred safe `Content-Type` (`image/png`, `application/octet-stream`, `text/plain; charset=utf-8`) and `X-Content-Type-Options: nosniff`.

#### `GET /api/sessions/{id}/notebook` & `PUT /api/sessions/{id}/notebook`
Persisted atomically to `<session_dir>/notebook.json` (never modifies evidence files):
```json
{
  "version": 1,
  "updated_at_unix_ms": 1766728123456,
  "notes": [
    { "id": "note-1", "title": "Token endpoint", "markdown": "Generated by `fetchToken`", "pinned_request_ids": [7], "pinned_event_seqs": [16], "pinned_artifact_sha256s": [] }
  ]
}
```

#### `GET /api/sessions/{id}/collection` & `PUT /api/sessions/{id}/collection`
Persisted atomically to `<session_dir>/collection.json` (template storage only; backend NEVER auto-replays requests):
```json
{
  "version": 1,
  "updated_at_unix_ms": 1766728123456,
  "items": [
    { "id": "col-1", "name": "Token Request", "method": "POST", "url": "https://api.example.test/v1/token", "headers": [], "body": "", "source_request_id": 7, "notes": "" }
  ]
}
```

#### `POST /api/tools/decode`
Request body:
```json
{
  "mode": "jwt | base64_decode | base64_encode | hex_decode | hex_encode | url_decode | url_encode | zlib_decompress | gzip_decompress | float32_diff",
  "input": "...",
  "compare_input": "optional second array/hex/base64 for float32_diff"
}
```
Response:
```json
{
  "ok": true,
  "mode": "jwt",
  "output_text": null,
  "output_json": { "header": {}, "payload": {}, "signature_b64url": "..." },
  "byte_length": 0
}
```
