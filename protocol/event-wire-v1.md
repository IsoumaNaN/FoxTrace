# FoxTrace Event Wire & Local IPC Specification (v1)

- **Schema ID**: `foxtrace.event.v1`
- **Protocol Version**: `1`
- **Target Architecture**: Windows `x86_64` (little-endian)
- **Canonical Definitions**:
  - Rust: `crates/foxtrace-proto/src/event.rs`, `crates/foxtrace-proto/src/ipc.rs`, `crates/foxtrace-proto/src/win_pipe.rs`
  - C++20: `browser/additions/foxtrace/common/FoxTraceEvent.h`

---

## 1. Local Transport & Security (Windows Named Pipes)

All capture traffic between the Firefox Browser Parent Process (`foxtrace.exe` / `xul.dll`) and local Rust capture daemons (`foxtrace-broker.exe`, `foxtrace-artifact-receiver.exe`) uses Windows Named Pipes:

| Stream | Pipe Name Pattern | Consumer |
| :--- | :--- | :--- |
| Event stream | `\\.\pipe\foxtrace-ev-<session_hex>-<pid>` | `foxtrace-broker.exe` |
| Artifact stream | `\\.\pipe\foxtrace-art-<session_hex>-<pid>` | `foxtrace-artifact-receiver.exe` |
| Control stream (M3) | `\\.\pipe\foxtrace-ctl-<session_hex>-<pid>` | `foxtrace-backend.exe` |

### 1.1 Kernel DACL & Pipe Flags
Every Named Pipe server instance MUST be created with:
- `PIPE_REJECT_REMOTE_CLIENTS`
- `FILE_FLAG_OVERLAPPED`
- `FILE_FLAG_FIRST_PIPE_INSTANCE` (on initial instance)
- Protected SDDL restricting access exclusively to the current Windows user SID:
  ```text
  D:P(A;;GA;;;<CURRENT_USER_SID>)
  ```

### 1.2 Authenticated Handshake (`LocalIpcHello`, 64 bytes)
Immediately upon connecting, the client MUST transmit a 64-byte `LocalIpcHello` record (`alignas(8)` / `#[repr(C, align(8))]`):

| Offset | Size | Type | Field | Description |
| ---: | ---: | :--- | :--- | :--- |
| 0 | 4 | `u32` | `magic` | `0x46545243` (`"FTRC"` little-endian) |
| 4 | 2 | `u16` | `version` | `1` |
| 6 | 2 | `u16` | `size` | `64` |
| 8 | 8 | `u64` | `session_id` | 64-bit session identifier |
| 16 | 32 | `[u8; 32]` | `token` | 256-bit CSPRNG token (`BCryptGenRandom`) |
| 48 | 16 | `[u8; 16]` | `reserved` | Must be zero |

Server verification is **fail-closed**:
1. Check `magic == 0x46545243`, `version == 1`, `size == 64`, `session_id == expected_session_id`.
2. Compare `token` using constant-time equality (`constant_time_eq`).
3. On any failure, close the pipe handle immediately without reading further bytes.

---

## 2. Binary Event Record (`EventRecord`, 320 bytes)

Every event transmitted over the Event Named Pipe or shared-memory ring is a fixed 320-byte `EventRecord`:
- `EventHeader`: 192 bytes (`align(8)`)
- `inline_payload`: 128 bytes (`[u8; 128]`)

### 2.1 `EventHeader` Field Layout (192 bytes)

| Offset | Size | Type | Field | Description |
| ---: | ---: | :--- | :--- | :--- |
| 0 | 2 | `u16` | `protocol_version` | Must be `1` |
| 2 | 2 | `u16` | `header_size` | Must be `192` |
| 4 | 2 | `u16` | `category` | `EventCategory` discriminant |
| 6 | 2 | `u16` | `event_type` | `EventType` discriminant |
| 8 | 4 | `u32` | `payload_size` | Valid bytes in `inline_payload` (`0..=128`) |
| 12 | 4 | `u32` | `tab_id` | Top-level `BrowsingContext` ID mapped to `u32` |
| 16 | 8 | `u64` | `sequence_number` | Strictly monotonic per `(process_id, stream_id)` |
| 24 | 8 | `u64` | `monotonic_time_ns` | `QueryPerformanceCounter` timestamp in nanoseconds |
| 32 | 8 | `u64` | `session_id` | Session identifier |
| 40 | 4 | `u32` | `process_id` | Originating OS PID |
| 44 | 4 | `u32` | `thread_id` | Originating OS TID |
| 48 | 8 | `u64` | `navigation_id` | Navigation correlation ID |
| 56 | 8 | `u64` | `frame_id` | Frame `BrowsingContext::Id()` |
| 64 | 8 | `u64` | `artifact_id` | Linked artifact ID (0 if none) |
| 72 | 8 | `u64` | `parent_event_id` | Parent causal event ID (0 if root) |
| 80 | 8 | `u64` | `request_id` | Necko `nsIChannel::GetChannelId()` (0 if none) |
| 88 | 8 | `u64` | `invocation_id` | JS/Wasm invocation lineage ID (M3, 0 if none) |
| 96 | 8 | `i64` | `encoded_data_length` | Wire/compressed byte length (`-1` if unknown) |
| 104 | 8 | `i64` | `decoded_body_length` | Decoded payload byte length (`-1` if unknown) |
| 112 | 4 | `i32` | `status_code` | HTTP status code or WS close code |
| 116 | 4 | `i32` | `error_code` | Gecko `nsresult` or Win32 error |
| 120 | 2 | `u16` | `resource_type` | Necko `nsContentPolicyType` |
| 122 | 2 | `u16` | `flags` | Bitmask (`EventFlags`) |
| 124 | 4 | `u32` | `stream_id` | Per-process stream channel identifier |
| 128 | 4 | `u32` | `site_id` | Compile-time probe site ID |
| 132 | 4 | `u32` | `reserved_pad` | Explicit 8-byte alignment pad (zero) |
| 136 | 56 | `[u8; 56]` | `reserved` | Zero-filled for forward compatibility |

### 2.2 `EventFlags` Bitmask

| Bit | Mask | Name | Meaning |
| ---: | :--- | :--- | :--- |
| 0 | `0x0001` | `PAYLOAD_TRUNCATED` | Inline payload exceeded 128 bytes and was truncated |
| 1 | `0x0002` | `FROM_CACHE` | Response served from HTTP/memory cache |
| 2 | `0x0004` | `FROM_SERVICE_WORKER` | Response served by a Service Worker |

### 2.3 `EventCategory` Enum (`u16`)

| Value | Name | Bit (`1 << v`) | Scope |
| ---: | :--- | :--- | :--- |
| 0 | `unknown` | `0` | Invalid / unset |
| 1 | `canvas` | `1 << 1` | Canvas2D readback, text metrics, `toDataURL` |
| 2 | `web_gl` | `1 << 2` | WebGL / WebGL2 / WebGPU parameters & readback |
| 3 | `web_audio` | `1 << 3` | OfflineAudioContext, AnalyserNode, AudioBuffer |
| 4 | `navigator` | `1 << 4` | Navigator, Screen, Layout, Fonts, MediaDevices |
| 5 | `permissions` | `1 << 5` | Permissions API queries |
| 6 | `storage` | `1 << 6` | StorageManager, IndexedDB, localStorage probes |
| 7 | `web_rtc` | `1 << 7` | RTCPeerConnection, ICE/SDP inspection |
| 8 | `wasm` | `1 << 8` | Wasm compilation, instantiation, dispatch |
| 9 | `network` | `1 << 9` | Necko HTTP/HTTPS, Cookies, WebSockets |
| 10 | `vm` | `1 << 10` | JS/Wasm VM dispatch & invocation lineage (M3) |
| 11 | `artifact` | `1 << 11` | Artifact capture & failure lifecycle |
| 12 | `runtime` | `1 << 12` | `Math.*`, `Intl`, `Date`, `eval`/`Function`, QuietMode |

### 2.4 `EventType` Enum (`u16`)

| Value | Name | Typical Category | Inline Payload Convention |
| ---: | :--- | :--- | :--- |
| 0 | `unknown` | `unknown` | — |
| 1 | `api_call` | FP / Runtime | Operation name or JSON `{"op": "...", "script": "..."}` |
| 2 | `property_read` | FP / Runtime | Property name or JSON `{"op": "...", "script": "..."}` |
| 3 | `script_compiled` | `runtime` | JSON or URL/origin tag (`network`/`inline`/`eval`/`function_ctor`/`worker`) |
| 4 | `wasm_module_compiled` | `wasm` | Module URL or JSON metadata |
| 5 | `wasm_module_instantiated` | `wasm` | Instance metadata |
| 8 | `request_initiated` | `network` | JSON `{"method":"GET","url":"..."}` or `METHOD URL` |
| 9 | `request_headers` | `network` | JSON header map or linked artifact |
| 10 | `request_body` | `network` | Inline preview or linked `artifact_id` |
| 11 | `request_redirected` | `network` | Redirect target URL / location |
| 12 | `response_headers` | `network` | JSON header map or linked artifact |
| 13 | `response_body` | `network` | Inline preview or linked `artifact_id` |
| 14 | `request_completed` | `network` | Completion summary |
| 15 | `request_failed` | `network` | Error label |
| 16 | `cookie_list` | `network` | Cookie header snapshot |
| 17 | `script_cookie_access` | `network` | JSON `{"op":"get|set","script":"..."}` |
| 18 | `memory_cache_reuse` | `network` | Cached URL |
| 19 | `request_initiator_stack` | `network` | Stack frame JSON or linked artifact |
| 20 | `web_socket_opened` | `network` | WebSocket URL |
| 21 | `web_socket_frame` | `network` | JSON `{"dir":"send|recv","opcode":1,"len":...}` |
| 22 | `web_socket_closed` | `network` | Close reason / code |
| 30 | `artifact_captured` | `artifact` | SHA-256 / kind summary |
| 31 | `artifact_capture_failed` | `artifact` | Failure reason |
| 40 | `wasm_dispatch_observation` | `vm` | M3 `br_table` / `call_indirect` JSON |
| 41 | `wasm_execution_outcome` | `vm` | M3 trap / return JSON |
| 42 | `js_dispatch_observation` | `vm` | M3 armed JS dispatcher JSON |
| 43 | `js_invocation_start` | `vm` | M3 invocation entry |
| 44 | `js_invocation_settle` | `vm` | M3 invocation settle |
| 45 | `js_invocation_request` | `vm` | M3 invocation->request link |
| 50 | `gap` | `runtime` | JSON `{"expected_seq":N,"actual_seq":M,"missing":K}` |
| 51 | `broker_refusal` | `runtime` | JSON `{"reason":"..."}` |
| 52 | `capture_stream_end` | `runtime` | JSON `{"first_seq":1,"last_seq":N,"dropped_count":0,"refused_count":0}` |

---

## 3. Persistent Session Evidence Store

Each capture session resides in `<sessions_dir>/<session_id>/`:

```text
<session_dir>/
├── session.json          # Session launch metadata (config, started_at, metadata_only)
├── events.jsonl          # Append-only StoredEvent records (foxtrace.event.v1)
├── index.sqlite          # SQLite WAL index created by foxtrace-broker
├── manifest.jsonl        # Append-only ArtifactManifestEntry records (foxtrace.artifact.v1)
├── broker_stop.json      # Atomic shutdown summary written by foxtrace-broker
├── blobs/<aa>/<sha256>.bin
├── derived/              # Backend analysis caches (deobfuscation, flow, wasm)
├── notebook.json         # User analysis notes (never mutates evidence)
└── collection.json       # Saved request templates (never auto-replayed)
```

### 3.1 `StoredEvent` JSONL Format (`events.jsonl`)
Every line in `events.jsonl` is one UTF-8 JSON object matching `foxtrace_proto::StoredEvent` (`schema: "foxtrace.event.v1"`). Binary non-UTF-8 inline payloads are stored in `payload_hex`; valid UTF-8 payloads are stored in `payload_utf8`.

### 3.2 `index.sqlite` Read Contract
`foxtrace-backend` opens `index.sqlite` in **read-only** mode (`SQLITE_OPEN_READ_ONLY`, WAL compatible) and falls back cleanly to `events.jsonl` when `index.sqlite` is absent or partially populated. Core indexed tables maintained by `foxtrace-broker`:
- `events`: `id, session_id, process_id, thread_id, stream_id, sequence_number, monotonic_time_ns, category, event_type, tab_id, navigation_id, frame_id, request_id, artifact_id, parent_event_id, invocation_id, encoded_data_length, decoded_body_length, status_code, error_code, resource_type, flags, site_id, payload_utf8, payload_hex`
- `requests`: `request_id PK, session_id, tab_id, navigation_id, frame_id, invocation_id, first_seen_ns, last_seen_ns, method, url, status_code, error_code, resource_type, encoded_data_length, decoded_body_length, flags, request_body_artifact_id, response_body_artifact_id, completed, failed`
- `fingerprints`: `id PK, event_id, session_id, tab_id, frame_id, monotonic_time_ns, category, event_type, site_id, artifact_id, detail`
- `tabs`: `tab_id PK, session_id, first_seen_ns, last_seen_ns, event_count`
- `stream_ends`: `(process_id, stream_id) PK, session_id, first_seq, last_seq, received_count, dropped_count, refused_count, gap_count, monotonic_time_ns`

### 3.3 Capture Daemon CLI Contracts
- `foxtrace-broker.exe`: `--pipe-name`, `--token-file`, `--session-id`, `--session-dir`, `--category-mask` (dec or `0x` hex), `--expiry-ns`, optional `--stop-on-stdin-eof`, `--drain-timeout-ms`.
- `foxtrace-artifact-receiver.exe`: `--pipe-name`, `--token-file`, `--session-id`, `--session-dir`, `--max-bytes`, optional `--stop-on-stdin-eof`.
