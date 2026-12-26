# FoxTrace VM Dispatch & Wasm Lineage Specification (v1, M3)

- **Schema ID**: `foxtrace.vm_dispatch.v1`
- **Opt-In Capability**: `wasm_dispatch: true` in `POST /api/sessions/start` (`FOXTRACE_WASM_DISPATCH=1`)
- **Control Pipe**: `\\.\pipe\foxtrace-ctl-<session_hex>-<pid>` (`FOXTRACE_PIPE_CTL`, User-SID DACL + 64B `LocalIpcHello`, length-prefixed JSON `ControlEnvelope` bounded at 16 MiB)

---

## 1. Observational Events (`events.jsonl` / `index.sqlite`)

| `EventType` | Value | Purpose |
| :--- | ---: | :--- |
| `wasm_dispatch_observation` | 40 | SpiderMonkey Wasm Baseline `br_table` arm / `call_indirect` slot & callee |
| `wasm_execution_outcome` | 41 | Wasm trap / execution return summary |
| `js_dispatch_observation` | 42 | Armed JS `switch`/loop interpreter dispatcher observation |
| `js_invocation_start` | 43 | 64-bit `invocation_id` entry point |
| `js_invocation_settle` | 44 | 64-bit `invocation_id` completion/rejection |
| `js_invocation_request` | 45 | Explicit correlation between `invocation_id` and Necko `request_id` |

---

## 2. Backend HTTP Endpoints

### 2.1 `GET /api/sessions/{id}/vm`
Query parameters: `dispatch_kind` (`br_table` | `call_indirect` | `wasm_trap` | `js_dispatch` | `invocation`), `module_hash`, `invocation_id` (`u64`), `tab_id` (`u32`), `offset` (default `0`), `limit` (default `200`, max `1000`).

Response:
```json
{
  "total": 4,
  "wasm_dispatch_enabled": true,
  "armed_sites": [
    {
      "site_id": 1,
      "kind": "js_dispatch",
      "script_hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "bytecode_offset": 128,
      "label": "vm_switch",
      "sample_budget": 1000
    }
  ],
  "observations": [
    {
      "sequence_number": 42,
      "monotonic_time_ns": 12000000,
      "event_type": "wasm_dispatch_observation",
      "tab_id": 1,
      "request_id": 7,
      "invocation_id": 9001,
      "site_id": 12,
      "module_hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "script_url": "https://example.test/vm.wasm",
      "func_index": 3,
      "bytecode_offset": 84,
      "dispatch_kind": "br_table",
      "arm_selector": 2,
      "table_index": null,
      "slot_index": null,
      "callee_func_index": null,
      "trap": null,
      "linked_request_ids": [7],
      "detail": {},
      "payload_utf8": "..."
    }
  ],
  "invocations": [
    {
      "invocation_id": 9001,
      "tab_id": 1,
      "started_ns": 11000000,
      "settled_ns": 15000000,
      "observation_count": 3,
      "request_ids": [7],
      "module_hashes": ["e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"],
      "script_urls": ["https://example.test/app.js"],
      "trapped": false
    }
  ]
}
```

### 2.2 `POST /api/sessions/{id}/vm/arm-sites`
Arms static JS/Wasm dispatcher sites for live observation.
- **Fail-Closed**: Returns `409 Conflict` if `wasm_dispatch` is not enabled on the session.
- Validates every `script_hash` as 64-char lowercase hex SHA-256 and caps total armed sites at 256.
- Persists active site list atomically to `<session_dir>/derived/armed_sites.json` (never mutates evidence) and forwards `UpdateArmedSites` over the Control Named Pipe when the session is active.

Request:
```json
{
  "sites": [
    {
      "site_id": 1,
      "kind": "js_dispatch",
      "script_hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "bytecode_offset": 128,
      "label": "main_dispatcher",
      "sample_budget": 1000
    }
  ],
  "replace": true
}
```
*(Note: `site_id` defaults sequentially `< 2048` when omitted; `kind` defaults to `"js_dispatch"`, supports `"js_dispatch" | "wasm_br_table" | "wasm_call_indirect"`; `script_sha256` accepted as alias for `script_hash`.)*
Response:
```json
{
  "ok": true,
  "armed_count": 1,
  "forwarded_to_browser": true,
  "sites": [ ... ]
}
```

### 2.3 `POST /api/sessions/{id}/vm/wasm-memory`
Reads a bounded slice of live Wasm linear memory via Control Pipe (`ReadWasmMemory`).
- **Fail-Closed**:
  - Returns `409 Conflict` if `wasm_dispatch` is not enabled on the session or the session is not active / control pipe unavailable.
  - Returns `400 Bad Request` if `length == 0` or `length > 1_048_576` (1 MiB hard cap) or `module_hash` is invalid SHA-256 hex.

Request:
```json
{
  "tab_id": 1,
  "frame_id": 0,
  "module_hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "instance_id": 0,
  "memory_index": 0,
  "offset": 0,
  "length": 256
}
```
Response:
```json
{
  "ok": true,
  "tab_id": 1,
  "module_hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "memory_index": 0,
  "offset": 0,
  "byte_length": 256,
  "data_hex": "000102...",
  "data_base64": "AAEC...",
  "total_memory_bytes": 65536
}
```
