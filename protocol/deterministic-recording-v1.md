# FoxTrace Deterministic Recording & Replay Specification (v1, M4)

- **Schema ID**: `foxtrace.recording.v1`
- **Opt-In Flag**: `recording_mode`: `"off"` (default) | `"light"` | `"complete"` in `POST /api/sessions/start` (`FOXTRACE_RECORDING_MODE`)
- **Service Binary**: `foxtrace-recorder.exe` (supervised in the same Windows `JobObject` whenever `recording_mode != "off"`)

---

## 1. Binary `.ftrec` Container Format

Recordings are written under `<session_dir>/recording/*.ftrec` (alongside atomic `summary.json`) using the canonical binary container in `crates/foxtrace-proto/src/recording.rs`:

1. **Fixed 64-byte `RecordingFileHeader` (`#[repr(C, align(8))]`, little-endian)**:
   - `magic`: `[u8; 8]` = `b"FTREC\0\0\0"`
   - `version`: `u16` = `1`
   - `header_size`: `u16` = `64`
   - `mode`: `u16` (`0 = off`, `1 = light`, `2 = complete`)
   - `flags`: `u16` (`bit0 = truncated_by_cap`)
   - `session_id`: `u64`
   - `process_id`: `u32`
   - `thread_id`: `u32`
   - `started_monotonic_ns`: `u64`
   - `reserved`: `[u8; 24]`
2. **Sequential Typed Chunks (`RecordingChunkHeader`, 40 bytes, `#[repr(C, align(8))]`)**:
   - `kind`: `u16` (`1 = branch`, `2 = external_input`, `3 = wasm_flow`, `4 = host_return`, `5 = memory_snapshot`, `6 = stream_checkpoint`)
   - `flags`: `u16`
   - `payload_len`: `u32` (`<= 4 MiB`)
   - `sequence_number`: `u64`
   - `monotonic_time_ns`: `u64`
   - `invocation_id`: `u64`
   - `site_id`: `u32`
   - `reserved`: `u32`
   - followed by `payload_len` raw payload bytes.
3. **Fixed 56-byte `RecordingFooter`**:
   - `magic`: `[u8; 8]` = `b"FTREND\0\0"`
   - `chunk_count`: `u64`
   - `total_payload_bytes`: `u64`
   - `sha256`: `[u8; 32]` (SHA-256 over 64B header + all chunk headers & payloads)

### 1.1 `foxtrace-recorder.exe` CLI Contract
- Service mode: `--session-id`, `--session-dir`, `--mode <off|light|complete>`, `--max-bytes` (default 512 MiB), `--pipe-name` (`FOXTRACE_PIPE_REC`), `--token-file`, `--stop-on-stdin-eof`, `--drain-timeout-ms`.
- Offline mode: `--verify <path>` and `--replay-summary <path>`.

---

## 2. Backend HTTP Endpoint

### 2.1 `GET /api/sessions/{id}/recording`
Read-only inspection and SHA-256 verification of all `.ftrec` recordings (and/or `summary.json`) under `<session_dir>/recording/`.

Response:
```json
{
  "session_id": "s_1766728000_a1b2c3d4",
  "recording_mode": "complete",
  "enabled": true,
  "all_verified": true,
  "truncated_by_cap": false,
  "total_files": 1,
  "total_bytes": 4096,
  "total_chunks": 42,
  "dropped_chunks": 0,
  "sequence_gaps": 0,
  "kind_counts": {
    "branch": 20,
    "external_input": 10,
    "wasm_flow": 8,
    "host_return": 4,
    "memory_snapshot": 0,
    "stream_checkpoint": 0
  },
  "files": [
    {
      "filename": "stream_1001_1.ftrec",
      "byte_length": 4096,
      "verified": true,
      "verification_error": null,
      "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "chunk_count": 42,
      "branch_chunks": 20,
      "input_chunks": 10,
      "wasm_flow_chunks": 8,
      "host_return_chunks": 4,
      "first_monotonic_ns": 1000000,
      "last_monotonic_ns": 9500000,
      "truncated": false
    }
  ],
  "errors": []
}
```
When `recording_mode == "off"` and no recordings exist, returns `enabled: false`, `files: []`, `total_bytes: 0`, `total_chunks: 0`, `all_verified: true`.
