# FoxTrace Native Console & Document-Start Specification (v1, M3)

- **Schema ID**: `foxtrace.native_console.v1`
- **Transport**: Local Control Named Pipe (`\\.\pipe\foxtrace-ctl-<session_hex>-<pid>`, User-SID DACL + 64B `LocalIpcHello`)
- **Stealth Invariant**: Uses Camoucat `debugger-invisible-to-content.patch` so `realm->isDebuggeeVisibleToContent()` remains `false` and no DevTools/CDP server is opened.
- **Evidence Isolation Invariant**: Console transcripts (`console_transcript.json`) and armed document-start scripts (`console_document_start.json`) are stored separately from observational capture files (`events.jsonl`, `index.sqlite`, `manifest.jsonl`, `blobs/`). Console operations MUST NEVER mutate or pollute observational evidence.

---

## 1. Backend HTTP Endpoints

### 1.1 `POST /api/sessions/{id}/console/eval`
Evaluates a JavaScript expression in the specified browser tab over the authenticated Control Named Pipe (`EvalConsole`).
- **Fail-Closed**:
  - Returns `409 Conflict` if the session is not active or no live Control Named Pipe is connected.
  - Returns `400 Bad Request` if `expression` is empty or exceeds `262144` bytes (256 KiB).
  - `timeout_ms` is clamped to `100..=30000` (default `5000`).

Request:
```json
{
  "tab_id": 1,
  "frame_id": null,
  "expression": "navigator.userAgent",
  "await_promise": false,
  "timeout_ms": 5000
}
```
Response:
```json
{
  "entry": {
    "id": "eval_1",
    "timestamp_unix_ms": 1766728100000,
    "tab_id": 1,
    "frame_id": null,
    "expression": "navigator.userAgent",
    "ok": true,
    "result_type": "string",
    "result_preview": "Mozilla/5.0 ...",
    "result_json": "Mozilla/5.0 ...",
    "error": null,
    "duration_ms": 3.4
  }
}
```

### 1.2 `POST /api/sessions/{id}/console/document-start`
Manages exact-origin `document-start` scripts injected before page scripts execute, forwarded over Control Pipe (`ArmDocumentStart`) when active and persisted atomically to `<session_dir>/console_document_start.json`.
- **Origin Validation**: For `action: "add"`, `origin` MUST be an exact `http://` or `https://` origin (`scheme://host[:port]`) with no path, query, fragment, or `*` wildcards. `source` is bounded at `524288` bytes (512 KiB). Maximum 64 scripts per session.
- **Fail-Closed**: Returns `409 Conflict` if `action != "clear"` on a session with `metadata_only: true`? No, allowed when session is active; if session is inactive, returns `409 Conflict` because document-start arming requires a live session control channel.

Request:
```json
{
  "action": "add",
  "id": "ds_1",
  "origin": "https://example.test",
  "name": "trace-xhr",
  "source": "console.log('armed');",
  "enabled": true
}
```
*(Supported actions: `"add"` / `"upsert"`, `"remove"` by `id`, `"clear"`.)*

Response:
```json
{
  "ok": true,
  "forwarded_to_browser": true,
  "scripts": [
    {
      "id": "ds_1",
      "origin": "https://example.test",
      "name": "trace-xhr",
      "source": "console.log('armed');",
      "enabled": true,
      "updated_at_unix_ms": 1766728100000
    }
  ]
}
```

### 1.3 `GET /api/sessions/{id}/console/transcript`
Returns saved console evaluation history and armed document-start scripts (read-only; works on both active and historical sessions).

Response:
```json
{
  "session_id": "s_1766728000_a1b2c3d4",
  "active": true,
  "control_connected": true,
  "entries": [],
  "document_start_scripts": []
}
```
