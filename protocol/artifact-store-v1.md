# FoxTrace Artifact Store & Wire Specification (v1)

- **Schema ID**: `foxtrace.artifact.v1`
- **Protocol Version**: `1`
- **Canonical Definitions**:
  - Rust: `crates/foxtrace-proto/src/artifact.rs`
  - C++20: `browser/additions/foxtrace/common/FoxTraceEvent.h`

---

## 1. Artifact Wire Protocol

After completing the 64-byte `LocalIpcHello` handshake on `\\.\pipe\foxtrace-art-<session_hex>-<pid>`, the client streams one or more artifact submissions. Each submission consists of:

1. `ArtifactFrameHeader` (64 bytes, little-endian, `align(8)`)
2. UTF-8 metadata JSON (`meta_json_len` bytes, bounded by `MAX_ARTIFACT_META_BYTES = 65536`)
3. Raw artifact body (`declared_len` bytes, bounded by `MAX_ARTIFACT_BYTES = 67108864` / 64 MiB)

After atomic commit to disk, `foxtrace-artifact-receiver.exe` replies with a 48-byte `ArtifactAck`.

### 1.1 `ArtifactFrameHeader` Layout (64 bytes)

| Offset | Size | Type | Field | Description |
| ---: | ---: | :--- | :--- | :--- |
| 0 | 4 | `u32` | `magic` | `0x46544152` (`"FTAR"`) |
| 4 | 2 | `u16` | `version` | `1` |
| 6 | 2 | `u16` | `header_size` | `64` |
| 8 | 2 | `u16` | `kind` | `ArtifactKind` discriminant |
| 10 | 2 | `u16` | `flags` | Reserved flags (bit0 = truncated) |
| 12 | 4 | `u32` | `meta_json_len` | Byte length of JSON metadata (`<= 65536`) |
| 16 | 8 | `u64` | `session_id` | Session identifier |
| 24 | 8 | `u64` | `artifact_id` | Unique session-scoped artifact ID |
| 32 | 8 | `u64` | `creator_event_id` | Event sequence/ID that produced this artifact |
| 40 | 8 | `u64` | `request_id` | Linked Necko `request_id` (`0` if N/A) |
| 48 | 8 | `u64` | `declared_len` | Exact byte length of payload (`<= 64 MiB`) |
| 56 | 8 | `[u8; 8]` | `reserved` | Zero-filled |

### 1.2 `ArtifactKind` Enum (`u16`)

| Value | JSON Name | Description |
| ---: | :--- | :--- |
| 0 | `unknown` | Unclassified binary artifact |
| 1 | `java_script` | Static, inline, `eval()`, or `new Function()` JS source |
| 2 | `wasm` | Raw `.wasm` module binary |
| 3 | `html` | HTML document body |
| 4 | `http_request_body` | Raw HTTP request body |
| 5 | `http_response_body` | Raw HTTP response body |
| 6 | `canvas_data_url` | Canvas `toDataURL` PNG/data URL bytes |
| 7 | `worker_java_script` | Dedicated / Shared / Service Worker JS source |
| 8 | `web_socket_payload` | WebSocket binary/text frame payload |

### 1.3 `ArtifactAck` Layout (48 bytes)

| Offset | Size | Type | Field | Description |
| ---: | ---: | :--- | :--- | :--- |
| 0 | 4 | `u32` | `magic` | `0x46544152` (`"FTAR"`) |
| 4 | 4 | `u32` | `status` | `0` = OK, `1` = `INVALID_HEADER`, `2` = `SESSION_MISMATCH`, `3` = `OVERSIZED`, `4` = `INVALID_METADATA`, `5` = `IO_ERROR` |
| 8 | 8 | `u64` | `artifact_id` | Echoed `artifact_id` |
| 16 | 32 | `[u8; 32]` | `sha256` | Raw 32-byte SHA-256 digest of committed body |

---

## 2. Content-Addressed Immutable Storage

### 2.1 Blob Path Layout
Every artifact body is stored by its lowercase 64-character hex SHA-256 digest:

```text
<session_dir>/blobs/<first-2-hex>/<sha256>.bin
```

Path validation rules enforced by all readers (`foxtrace-backend`, `foxtrace-mcp`):
- `sha256` MUST be strictly 64 ASCII lowercase hex characters (`[0-9a-f]{64}`).
- Relative paths containing `..`, drive letters, or alternate separators are rejected fail-closed.
- Blobs under `blobs/` are **strictly immutable**: no analysis pass, deobfuscator, or UI save operation may ever overwrite or delete a file in `blobs/`.

### 2.2 Atomic Windows Commit
`foxtrace-artifact-receiver.exe` writes incoming bytes to `<session_dir>/blobs/.tmp/<artifact_id>.tmp` while streaming SHA-256:
1. Flush file buffers (`sync_all`).
2. If target `blobs/<aa>/<sha256>.bin` already exists, delete temp file and mark `deduplicated: true`.
3. Otherwise atomically rename temp file into `blobs/<aa>/<sha256>.bin`.
4. Append a single JSON line to `<session_dir>/manifest.jsonl`.
5. Send `ArtifactAck` only after step 4 succeeds.

### 2.3 `manifest.jsonl` Entry Schema (`ArtifactManifestEntry`)

```json
{
  "schema": "foxtrace.artifact.v1",
  "session_id": 123456789,
  "artifact_id": 42,
  "creator_event_id": 108,
  "request_id": 7,
  "kind": "java_script",
  "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "byte_length": 4096,
  "blob_rel_path": "blobs/e3/e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855.bin",
  "deduplicated": false,
  "metadata": {
    "url": "https://example.test/app.js",
    "content_type": "application/javascript",
    "origin_kind": "network",
    "content_encoding": "gzip"
  }
}
```

### 2.4 Derived Analysis Cache (`derived/`)
All offline transformations are persisted strictly under `<session_dir>/derived/`:
- `derived/deob/<sha256>.json`: Cached `foxtrace-deob` output (facts, constant-folded/decoded source, pretty-printed source, offset map).
- `derived/wasm/<sha256>.inspect.json`: Cached static Wasm module analysis.
- Every derived write uses atomic temp-file + flush + rename (`MoveFileExW` / `ReplaceFileW`).
