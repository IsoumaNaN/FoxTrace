# FoxTrace

FoxTrace is a Windows x64 reverse-engineering browser and analysis workbench built on **Firefox 159.0** and **Camoufox/Camoucat** (MPL-2.0).

Instead of attaching DevTools/CDP or patching JavaScript prototypes from userland, FoxTrace compiles its instrumentation directly into `xul.dll` (Necko, SpiderMonkey, and generated WebIDL bindings) and streams events out-of-process over User-SID-restricted Windows Named Pipes to a local Rust broker, desktop UI, and MCP server.

## Quick start (Windows x64)

1. Download `FoxTrace-win64-release.zip` from the [Releases](https://github.com/IsoumaNaN/FoxTrace/releases) page and extract it.
2. Verify the archive hash against `FoxTrace-win64-release.zip.sha256` if needed.
3. Run `foxtrace-desktop.exe`.

The desktop app automatically spawns `foxtrace-backend.exe` on a local loopback port with a per-launch bearer token and stores capture sessions under `sessions/`.

Shortcuts inside the desktop UI:
- `Ctrl+1` .. `Ctrl+0` — switch between workbench views (`Traffic`, `Fingerprints`, `Sources`, `Flow`, `VM / Wasm`, `Backend`, `Evidence`, `Notebook`, `Tools`, `Console`)
- `Ctrl+N` — start a new browser capture session
- `F5` — refresh sessions and completeness status

## MCP server

`foxtrace-mcp.exe` exposes 17 tools over stdio JSON-RPC 2.0 so coding/RE agents can inspect captures directly without scraping UI logs. Copy `mcp_config.example.json` into your MCP client config and point it at your extracted binary and sessions directory:

```json
{
  "mcpServers": {
    "foxtrace": {
      "command": "C:\\path\\to\\FoxTrace\\foxtrace-mcp.exe",
      "args": [
        "--sessions-dir",
        "C:\\path\\to\\FoxTrace\\sessions"
      ]
    }
  }
}
```

Available tools (full schemas in `protocol/mcp-tools-v1.md`):
- Sessions & integrity: `list_sessions`, `get_completeness`, `inspect_recording`
- Network & lineage: `query_traffic`, `get_request_detail`, `trace_request_lineage`, `export_golden_vector_harness`
- Fingerprinting: `query_fingerprints`
- Sources & deobfuscation: `list_sources`, `search_sources`, `deobfuscate_source` (tiered Oxc AST + hermetic sandbox + CFG structurer)
- Wasm & VM analysis: `inspect_wasm_module`, `run_wasm_function` (sandboxed `wasmi`), `query_vm_dispatch`, `arm_dispatch_sites` (hot-armable JS dispatch + Wasm), `lift_vm_dispatch_trace`
- Live session control: `eval_native_console`

## Architecture

```
foxtrace.exe (Firefox 159.0 + Camoucat + in-tree C++20/IPDL probes)
   |
   |  Windows Named Pipes (current User SID DACL, PIPE_REJECT_REMOTE_CLIENTS)
   v
foxtrace-broker.exe -------------> sessions/<id>/events.jsonl + index.sqlite
foxtrace-artifact-receiver.exe --> sessions/<id>/blobs/<sha256> + manifest.jsonl
foxtrace-recorder.exe -----------> sessions/<id>/recording/*.ftrec (SHA-256 chunks)
   |
   +--> foxtrace-backend.exe (loopback HTTP + Windows JobObject supervisor)
   |       \--> foxtrace-desktop.exe (Tauri v2 + WebView2 UI)
   +--> foxtrace-mcp.exe (stdio JSON-RPC 2.0)
```

Notable design choices:
- **Quiet Mode**: `debugger;` statements and `Function("debugger")` traps are bypassed inside SpiderMonkey without opening DevTools, keeping execution timing near zero.
- **Native WebIDL probes**: 90 fingerprinting interfaces (Canvas, WebGL, Audio, Navigator, Screen, Fonts, WebRTC, Permissions, etc.) are observed at the C++ binding layer, so `Function.prototype.toString` remains native and getter timing stays close to uninstrumented Firefox.
- **Explicit completeness accounting**: every session tracks per-process sequence numbers, drops, gaps, broker refusals, artifact failures, and clean stream shutdown (`verdict: complete` vs degraded).
- **Wasm & VM visibility**: optional SpiderMonkey Wasm Baseline instrumentation logs `br_table` and `call_indirect` dispatches, correlates invocations to outbound HTTP requests, and supports Control Pipe linear memory reads plus offline `wasmi` execution.

## Repository layout

- `browser/upstream.json` — pinned Firefox 159.0 source tarball and Camoufox commit with SHA-256 checksums
- `browser/additions/foxtrace/` — in-tree C++20/IPDL probes and shared-memory ring compiled into `xul.dll`
- `browser/patches/zzz-foxtrace/` — ordered patches applied after Camoucat patches
- `browser/scripts/` — local Windows build scripts (`win_bootstrap.py`, `win_patch.py`, `win_build.py`, `win_package.py`)
- `crates/` — Rust workspace (`foxtrace-proto`, `foxtrace-broker`, `foxtrace-artifact-receiver`, `foxtrace-recorder`, `foxtrace-deob`, `foxtrace-backend`, `foxtrace-mcp`)
- `apps/foxtrace-desktop/` — Tauri v2 + React/TypeScript workbench UI
- `protocol/` — wire format, artifact store, HTTP API, MCP, VM dispatch, and `.ftrec` specs
- `tests/` — C++/Rust ABI layout checks, local E2E/parity harnesses, and synthetic JS/Wasm VM benchmarks
- `examples/` — standalone Python reference solvers built against the local synthetic benchmarks

## Local synthetic benchmarks

Two self-contained loopback test targets are included under `tests/` for verifying capture completeness, Wasm inspection, deobfuscation, and VM reverse-engineering workflows locally:

- `tests/vm_benchmark/vm_target_server.py` (18-opcode JS bytecode VM + Wasm `br_table`/`call_indirect` + `zstd`) with reference solver `examples/vm_bench_solver.py`
- `tests/vmp_super_benchmark/challenge_app.py` (31-opcode encrypted register/buffer VMP + 6-arm Wasm `br_table`/`call_indirect` + custom XTEA/Feistel + modified RC4 + `zstd` ticket decryption + anti-debug traps) with reference solver `examples/vmp_super_solver.py`

## Building from source (Windows x64)

Prerequisites:
- Windows 10/11 x64
- Visual Studio 2022 or 2026 (Desktop development with C++ + Windows 11 SDK)
- MozillaBuild 4.2.1 (`C:\mozilla-build`)
- Rust toolchain (`rustup`, stable + `rustc` matching Mozilla's LLVM major version for Release cross-LTO)
- Node.js 20+ and Python 3.11+

Build steps:

```powershell
# 1. Build and test the Rust workspace
cargo test --workspace
cargo build --release --workspace

# 2. Verify C++ / Rust wire ABI layout
python tests/abi/verify_cpp_rust_layout.py

# 3. Bootstrap upstream sources, apply Camoucat + FoxTrace patches, and compile Firefox
python browser/scripts/win_bootstrap.py
python browser/scripts/win_patch.py
python browser/scripts/win_build.py --profile dev   # or --profile release (LTO + PGO + SIMD)

# 4. Build the Tauri desktop app
Set-Location apps\foxtrace-desktop
npm ci
npm run build
Set-Location src-tauri
cargo build --release

# 5. Assemble the self-contained Windows package
Set-Location ..\..
python browser/scripts/win_package.py --profile release
```

## License and credits

Licensed under the [Mozilla Public License 2.0](LICENSE).

Built on [Mozilla Firefox](https://www.mozilla.org/firefox/) and [daijro/camoufox](https://github.com/daijro/camoufox). FoxTrace is a clean-room Windows implementation intended for local debugging, security research, and authorized protocol analysis.
