# FoxTrace Opt-In Pausing Native Debugger Specification (v1, M4)

- **Schema ID**: `foxtrace.pausing_debugger.v1`
- **Opt-In Flag**: `pausing_debugger: bool` (default **`false`**) in `POST /api/sessions/start` (`FOXTRACE_PAUSING_DEBUGGER=1`)
- **Transport**: Local Control Named Pipe (`\\.\pipe\foxtrace-ctl-<session_hex>-<pid>`, User-SID DACL + 64B `LocalIpcHello`)

---

## 1. Strict Fail-Closed Invariant

Pausing execution intentionally alters page timing (unlike passive Quiet Mode capture). Therefore:
1. `pausing_debugger` MUST default to `false` on every new session.
2. Every endpoint under `/api/sessions/{id}/debugger/*` MUST check `session.json.pausing_debugger`. If `false`, the backend MUST immediately return **`409 Conflict`**:
   ```json
   {
     "error": "conflict",
     "message": "pausing_debugger is not enabled for this session; launch a session with pausing_debugger=true to use breakpoints or stepping"
   }
   ```
3. Mutating commands (`breakpoint`, `resume`, `step`) MUST also return **`409 Conflict`** if the session is no longer active or the Control Named Pipe is disconnected.
4. No CDP/DevTools server is opened; execution uses the native SpiderMonkey Debugger API guarded by `debugger-invisible-to-content.patch`.

---

## 2. Backend HTTP Endpoints

### 2.1 `POST /api/sessions/{id}/debugger/status` *(also accepts `GET`)*
Optional request body: `{ "tab_id": 1 }`

Response (when `pausing_debugger == true`):
```json
{
  "enabled": true,
  "active": true,
  "state": "paused",
  "tab_id": 1,
  "paused_location": {
    "url": "https://example.test/app.js",
    "line": 42,
    "column": 4,
    "reason": "breakpoint"
  },
  "call_frames": [
    {
      "function_name": "computeToken",
      "url": "https://example.test/app.js",
      "line": 42,
      "column": 4,
      "locals_preview": { "seed": 1337 }
    }
  ],
  "breakpoints": [
    {
      "id": "bp_1",
      "url": "https://example.test/app.js",
      "line": 42,
      "column": 0,
      "condition": null,
      "enabled": true
    }
  ]
}
```

### 2.2 `POST /api/sessions/{id}/debugger/breakpoint`
Request:
```json
{
  "action": "set",
  "tab_id": 1,
  "id": "bp_1",
  "script_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "url": "https://example.test/app.js",
  "line": 42,
  "column": 0,
  "condition": null
}
```
*(Supported actions: `"set"`, `"remove"`. `script_sha256` or `url` identifies the target script.)*

Response:
```json
{
  "ok": true,
  "breakpoint": {
    "id": "bp_1",
    "url": "https://example.test/app.js",
    "line": 42,
    "column": 0,
    "condition": null,
    "enabled": true
  },
  "breakpoints": [ ... ]
}
```

### 2.3 `POST /api/sessions/{id}/debugger/resume`
Request: `{ "tab_id": 1 }`
Response: `{ "ok": true, "state": "running" }`

### 2.4 `POST /api/sessions/{id}/debugger/step`
Request:
```json
{
  "tab_id": 1,
  "mode": "over"
}
```
*(Supported modes: `"over"`, `"into"`, `"out"`.)*

Response:
```json
{
  "ok": true,
  "mode": "over",
  "state": "paused",
  "paused_location": { "url": "https://example.test/app.js", "line": 43, "column": 4, "reason": "step" },
  "call_frames": [ ... ]
}
```
