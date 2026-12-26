#!/usr/bin/env python3
"""FoxTrace Live E2E Acceptance Test Harness.

Orchestrates:
  1. Local deterministic HTTP + WebSocket fixture server (`fixture_server.py`)
  2. `foxtrace-broker.exe` (User-SID DACL Named Pipe -> events.jsonl + index.sqlite)
  3. `foxtrace-artifact-receiver.exe` (Named Pipe -> SHA-256 blobs + manifest.jsonl)
  4. `foxtrace.exe` launched with FOXTRACE_* env vars against `/suite.html`

Verifies:
  - Quiet Mode bypasses `debugger;` without pausing & keeps `debugger;` in toString()
  - `CaptureStreamEnd` reports `dropped_count == 0`, zero `Gap` / `BrokerRefusal`
  - Clean `broker_stop.json` shutdown summary
  - Required event categories & types exist in `events.jsonl` and `index.sqlite`
  - Every `manifest.jsonl` blob is confined inside `session_dir`, passes SHA-256
    recomputation, and expected fixture artifact hashes are present
"""

from __future__ import annotations

import argparse
import base64
import ctypes
import hashlib
import json
import os
import secrets
import shutil
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

THIS_DIR = Path(__file__).resolve().parent
ROOT_DIR = THIS_DIR.parents[1]
if str(THIS_DIR) not in sys.path:
    sys.path.insert(0, str(THIS_DIR))

from fixture_server import (  # noqa: E402
    DISPATCH_WASM,
    ECHO_POST_BODY_BYTES,
    GZIP_PAYLOAD_RAW,
    STATIC_APP_JS,
    STATIC_WORKER_JS,
    WASM_MEMORY_MARKER,
    FixtureServer,
    expected_fixture_hashes,
)

LOCAL_IPC_MAGIC = 0x4654_5243
LOCAL_IPC_VERSION = 1
LOCAL_IPC_HELLO_SIZE = 64
MAX_CONTROL_FRAME_BYTES = 16 * 1024 * 1024

ALL_CATEGORIES_MASK = sum(1 << i for i in range(1, 13))

REQUIRED_CATEGORIES_M1 = {
    "canvas",
    "web_gl",
    "web_audio",
    "navigator",
    "wasm",
    "network",
    "artifact",
    "runtime",
}

REQUIRED_EVENT_TYPES_M1 = {
    "request_initiated",
    "request_headers",
    "request_body",
    "request_redirected",
    "response_headers",
    "response_body",
    "request_completed",
    "web_socket_opened",
    "web_socket_frame",
    "web_socket_closed",
    "script_compiled",
    "wasm_module_compiled",
    "capture_stream_end",
}


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def _find_first_existing(candidates: list[Path]) -> Path | None:
    for p in candidates:
        if p.exists():
            return p
    return None


def _default_broker_path() -> Path | None:
    return _find_first_existing(
        [
            ROOT_DIR / "target" / "release" / "foxtrace-broker.exe",
            ROOT_DIR / "target" / "debug" / "foxtrace-broker.exe",
        ]
    )


def _default_artifact_receiver_path() -> Path | None:
    return _find_first_existing(
        [
            ROOT_DIR / "target" / "release" / "foxtrace-artifact-receiver.exe",
            ROOT_DIR / "target" / "debug" / "foxtrace-artifact-receiver.exe",
        ]
    )


def _default_recorder_path() -> Path | None:
    return _find_first_existing(
        [
            ROOT_DIR / "target" / "release" / "foxtrace-recorder.exe",
            ROOT_DIR / "target" / "debug" / "foxtrace-recorder.exe",
        ]
    )


def _default_browser_path() -> Path | None:
    return _find_first_existing(
        [
            ROOT_DIR
            / "browser"
            / "worktree"
            / "firefox-159.0"
            / "obj-foxtrace-dev"
            / "dist"
            / "bin"
            / "foxtrace.exe",
            ROOT_DIR
            / "browser"
            / "worktree"
            / "firefox-159.0"
            / "obj-foxtrace-dev"
            / "dist"
            / "bin"
            / "camoucat.exe",
            ROOT_DIR
            / "browser"
            / "worktree"
            / "firefox-159.0"
            / "obj-foxtrace-release"
            / "dist"
            / "bin"
            / "foxtrace.exe",
            ROOT_DIR
            / "browser"
            / "worktree"
            / "firefox-159.0"
            / "obj-foxtrace-release"
            / "dist"
            / "bin"
            / "camoucat.exe",
            ROOT_DIR / "dist" / "foxtrace-win64" / "foxtrace.exe",
            ROOT_DIR / "dist" / "foxtrace-win64" / "camoucat.exe",
            ROOT_DIR / "dist" / "foxtrace-browser-win64" / "foxtrace.exe",
            ROOT_DIR / "dist" / "foxtrace-browser-win64" / "camoucat.exe",
        ]
    )


def _wait_for_named_pipe(pipe_name: str, timeout_sec: float = 10.0) -> bool:
    """Wait until a Windows Named Pipe server instance is listening."""
    if sys.platform != "win32":
        return True
    wait_fn = ctypes.windll.kernel32.WaitNamedPipeW
    wait_fn.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32]
    wait_fn.restype = ctypes.c_int

    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        if wait_fn(pipe_name, 200) != 0:
            return True
        time.sleep(0.05)
    return False


class _WinNamedPipeClient:
    """Minimal authenticated Windows Named Pipe client for foxtrace.control.v1."""

    def __init__(
        self,
        pipe_name: str,
        session_id: int,
        token_bytes: bytes,
        connect_timeout_sec: float = 5.0,
    ) -> None:
        if sys.platform != "win32":
            raise RuntimeError("Control pipe client requires Windows")
        if len(token_bytes) != 32:
            raise ValueError("token_bytes must be 32 bytes")
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateFileW.argtypes = [
            ctypes.c_wchar_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_void_p,
        ]
        k32.CreateFileW.restype = ctypes.c_void_p
        k32.WaitNamedPipeW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32]
        k32.WaitNamedPipeW.restype = ctypes.c_int
        k32.WriteFile.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint32),
            ctypes.c_void_p,
        ]
        k32.WriteFile.restype = ctypes.c_int
        k32.ReadFile.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint32),
            ctypes.c_void_p,
        ]
        k32.ReadFile.restype = ctypes.c_int
        k32.CloseHandle.argtypes = [ctypes.c_void_p]
        k32.CloseHandle.restype = ctypes.c_int

        generic_rw = 0x80000000 | 0x40000000
        open_existing = 3
        security_sqos_present = 0x00100000
        invalid = ctypes.c_void_p(-1).value
        err_file_not_found = 2
        err_pipe_busy = 231

        handle: int | None = None
        last_err = 0
        deadline = time.monotonic() + connect_timeout_sec
        while True:
            raw_h = k32.CreateFileW(
                pipe_name,
                generic_rw,
                0,
                None,
                open_existing,
                security_sqos_present,
                None,
            )
            if raw_h and raw_h != invalid:
                handle = raw_h
                break
            last_err = ctypes.get_last_error()
            if (
                last_err not in (err_file_not_found, err_pipe_busy)
                or time.monotonic() >= deadline
            ):
                raise OSError(
                    f"Failed to open control pipe {pipe_name} (winerr={last_err})"
                )
            k32.WaitNamedPipeW(pipe_name, 200)
            time.sleep(0.05)

        self._k32 = k32
        self._handle: int | None = handle
        hello = struct.pack(
            "<IHHQ32s16s",
            LOCAL_IPC_MAGIC,
            LOCAL_IPC_VERSION,
            LOCAL_IPC_HELLO_SIZE,
            session_id,
            token_bytes,
            b"\x00" * 16,
        )
        self._write_all(hello)

    def _write_all(self, data: bytes) -> None:
        if self._handle is None:
            raise OSError("pipe closed")
        mv = memoryview(data)
        off = 0
        while off < len(data):
            chunk = mv[off:].tobytes()
            written = ctypes.c_uint32(0)
            ok = self._k32.WriteFile(
                self._handle,
                chunk,
                len(chunk),
                ctypes.byref(written),
                None,
            )
            if ok == 0 or written.value == 0:
                raise OSError("WriteFile failed on control pipe")
            off += written.value

    def _read_exact(self, length: int) -> bytes:
        if self._handle is None:
            raise OSError("pipe closed")
        out = bytearray()
        while len(out) < length:
            need = length - len(out)
            buf = ctypes.create_string_buffer(need)
            got = ctypes.c_uint32(0)
            ok = self._k32.ReadFile(
                self._handle, buf, need, ctypes.byref(got), None
            )
            if ok == 0 or got.value == 0:
                raise EOFError("ReadFile EOF on control pipe")
            out.extend(buf.raw[: got.value])
        return bytes(out)

    def send_request(
        self, req_id: int, session_id: int, command: dict[str, Any]
    ) -> dict[str, Any]:
        payload = json.dumps(
            {
                "schema": "foxtrace.control.v1",
                "request_id": req_id,
                "session_id": session_id,
                "command": command,
            },
            separators=(",", ":"),
        ).encode("utf-8")
        if len(payload) > MAX_CONTROL_FRAME_BYTES:
            raise ValueError("control request exceeds 16 MiB cap")
        self._write_all(struct.pack("<I", len(payload)) + payload)
        resp_len = struct.unpack("<I", self._read_exact(4))[0]
        if resp_len == 0 or resp_len > MAX_CONTROL_FRAME_BYTES:
            raise ValueError(f"invalid control response length {resp_len}")
        raw = self._read_exact(resp_len)
        return dict(json.loads(raw.decode("utf-8")))

    def close(self) -> None:
        if self._handle is not None:
            self._k32.CloseHandle(self._handle)
            self._handle = None

    def __enter__(self) -> _WinNamedPipeClient:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


def _exercise_m3_m4_control_pipe(
    ctl_pipe: str,
    session_id: int,
    token_bytes: bytes,
    wasm_sha256: str,
) -> tuple[list[str], dict[str, Any]]:
    """Verify live M3 EvalConsole, ReadWasmMemory, wrong-token & M4 fail-closed."""
    failures: list[str] = []
    results: dict[str, Any] = {}

    if not _wait_for_named_pipe(ctl_pipe, timeout_sec=10.0):
        failures.append(f"Control pipe did not become ready: {ctl_pipe}")
        return failures, results

    # 1. Wrong-token refusal check
    bad_token = bytes([token_bytes[0] ^ 0xFF]) + token_bytes[1:]
    try:
        with _WinNamedPipeClient(ctl_pipe, session_id, bad_token) as bad_cli:
            bad_cli.send_request(
                999,
                session_id,
                {
                    "type": "debugger_command",
                    "tab_id": 0,
                    "action": {"action": "status"},
                },
            )
        failures.append("Control pipe accepted wrong authentication token!")
    except (EOFError, OSError):
        results["wrong_token_refused"] = True

    # 2. Authenticated M3/M4 checks (1-based tab_id assigned by FoxTraceParent)
    with _WinNamedPipeClient(ctl_pipe, session_id, token_bytes) as cli:
        # M3 EvalConsole: probe tab_id 1..4 to locate the active /suite.html tab
        active_tab_id = 1
        eval_resp: dict[str, Any] = {}
        req_seq = 1
        for candidate_tab in range(1, 5):
            resp = cli.send_request(
                req_seq,
                session_id,
                {
                    "type": "eval_console",
                    "tab_id": candidate_tab,
                    "frame_id": 0,
                    "expression": "window.__foxtraceStaticMarker",
                    "ephemeral_context": False,
                    "timeout_ms": 5000,
                },
            )
            req_seq += 1
            eval_resp = resp
            if resp.get("ok") and "foxtrace-static-app-js-v1" in json.dumps(
                resp.get("payload") or {}
            ):
                active_tab_id = candidate_tab
                break
        results["active_tab_id"] = active_tab_id
        results["eval_console"] = eval_resp
        if not eval_resp.get("ok"):
            failures.append(f"M3 eval_console failed: {eval_resp}")
        else:
            ev_payload = eval_resp.get("payload") or {}
            text = json.dumps(ev_payload)
            if "foxtrace-static-app-js-v1" not in text:
                failures.append(
                    f"M3 eval_console missing expected marker: {ev_payload}"
                )

        # M3 ReadWasmMemory: live linear memory read matching WASM_MEMORY_MARKER
        mem_resp = cli.send_request(
            req_seq,
            session_id,
            {
                "type": "read_wasm_memory",
                "tab_id": active_tab_id,
                "frame_id": 0,
                "module_sha256": wasm_sha256,
                "instance_id": 0,
                "memory_index": 0,
                "offset": 0,
                "length": len(WASM_MEMORY_MARKER),
            },
        )
        req_seq += 1
        results["read_wasm_memory"] = mem_resp
        if not mem_resp.get("ok"):
            failures.append(f"M3 read_wasm_memory failed: {mem_resp}")
        else:
            mp = mem_resp.get("payload") or {}
            raw_b: bytes | None = None
            if "data_base64" in mp:
                raw_b = base64.b64decode(mp["data_base64"])
            elif "data_hex" in mp:
                raw_b = bytes.fromhex(mp["data_hex"])
            if raw_b != WASM_MEMORY_MARKER:
                failures.append(
                    f"M3 read_wasm_memory bytes mismatch: got {raw_b!r}, "
                    f"expected {WASM_MEMORY_MARKER!r}"
                )

        # M4 Pausing Debugger fail-closed check (FOXTRACE_PAUSING_DEBUGGER=0)
        dbg_resp = cli.send_request(
            req_seq,
            session_id,
            {
                "type": "debugger_command",
                "tab_id": active_tab_id,
                "action": {"action": "status"},
            },
        )
        results["debugger_fail_closed"] = dbg_resp
        if dbg_resp.get("ok") or dbg_resp.get("error_code") != "capability_disabled":
            failures.append(
                f"M4 pausing debugger did not fail closed: {dbg_resp}"
            )

    return failures, results


def _verify_m4_recording(
    recorder_exe: Path, session_dir: Path
) -> tuple[list[str], dict[str, Any]]:
    """Run `foxtrace-recorder.exe --verify` and `--replay-summary` on recording/."""
    failures: list[str] = []
    rec_dir = session_dir / "recording"
    if not rec_dir.is_dir():
        return [f"Missing M4 recording directory: {rec_dir}"], {}

    ftrec_files = sorted(rec_dir.glob("*.ftrec"))
    if not ftrec_files:
        return [f"No .ftrec recording files written under {rec_dir}"], {}

    verify_proc = subprocess.run(  # noqa: S603
        [str(recorder_exe), "--verify", str(rec_dir)],
        capture_output=True,
        text=True,
        check=False,
    )
    if verify_proc.returncode != 0:
        failures.append(
            f"foxtrace-recorder --verify failed ({verify_proc.returncode}): "
            f"{verify_proc.stderr.strip() or verify_proc.stdout.strip()}"
        )

    sum_proc = subprocess.run(  # noqa: S603
        [str(recorder_exe), "--replay-summary", str(rec_dir)],
        capture_output=True,
        text=True,
        check=False,
    )
    summary: dict[str, Any] = {}
    if sum_proc.returncode != 0:
        failures.append(
            f"foxtrace-recorder --replay-summary failed ({sum_proc.returncode}): "
            f"{sum_proc.stderr.strip()}"
        )
    else:
        summary = json.loads(sum_proc.stdout)
        if not summary.get("verified"):
            failures.append(f"Recording replay summary verified=False: {summary}")
        if int(summary.get("total_files", 0)) < 1:
            failures.append(f"Recording replay summary has 0 files: {summary}")
        if int(summary.get("total_chunks", 0)) < 1:
            failures.append(f"Recording replay summary has 0 chunks: {summary}")
    return failures, summary


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest().lower()


def _resolve_confined(root: Path, rel_path: str) -> Path:
    resolved_root = root.resolve()
    candidate = (resolved_root / rel_path).resolve()
    try:
        candidate.relative_to(resolved_root)
    except ValueError as exc:
        raise ValueError(f"Path traversal detected for artifact {rel_path!r}") from exc
    return candidate


def _verify_page_report(page_report: dict[str, Any]) -> list[str]:
    failures: list[str] = []
    if not page_report.get("completed"):
        failures.append("page_report.completed is not True")

    anti = page_report.get("antiDebug") or {}
    if not anti.get("passed"):
        failures.append(f"Anti-debug trap failed: {anti}")
    if not anti.get("debuggerSourcePreserved"):
        failures.append("Quiet Mode lost `debugger;` in Function.prototype.toString()")

    net = page_report.get("network") or {}
    net_flags = (
        "setCookieOk",
        "scriptCookieOk",
        "postEchoOk",
        "redirectGzipOk",
        "wsTextEchoed",
        "wsBinaryEchoed",
    )
    for flag in net_flags:
        if not net.get(flag):
            failures.append(
                f"Network fixture failed: {flag}={net.get(flag)!r} "
                f"(errors={net.get('errors')})"
            )

    src = page_report.get("sources") or {}
    if not src.get("staticScriptLoaded"):
        failures.append("Static app.js did not execute")
    if src.get("evalResult") != "foxtrace-eval-marker-777":
        failures.append(f"eval() fixture mismatch: {src.get('evalResult')!r}")
    if src.get("functionCtorResult") != "foxtrace-fn-marker-42":
        failures.append(f"new Function() mismatch: {src.get('functionCtorResult')!r}")
    worker_res = src.get("workerResult") or {}
    if worker_res.get("marker") != "foxtrace-worker-marker-42":
        failures.append(f"Worker fixture mismatch: {worker_res!r}")
    if src.get("wasmBrTable") != [101, 202, 303, 999]:
        failures.append(f"Wasm br_table mismatch: {src.get('wasmBrTable')!r}")
    if src.get("wasmCallIndirect") != [17, 21]:
        failures.append(f"Wasm call_indirect mismatch: {src.get('wasmCallIndirect')!r}")

    fp = page_report.get("fingerprint") or {}
    prefix = str(fp.get("canvasPngPrefix", ""))
    if not prefix.startswith("data:image/png;base64,"):
        failures.append(f"Canvas toDataURL PNG missing: {prefix!r}")
    if int(fp.get("audioRenderedSamples") or 0) <= 0:
        failures.append("OfflineAudioContext did not render audio samples")

    stealth = page_report.get("stealth") or {}
    if stealth.get("webdriver") is not False:
        failures.append(
            f"navigator.webdriver expected False, got {stealth.get('webdriver')!r}"
        )
    if not (stealth.get("toStringChecks") or {}).get("allNative"):
        failures.append(
            f"Function.prototype.toString failed: {stealth.get('toStringChecks')}"
        )

    return failures


def verify_session_store(
    session_dir: Path,
    expected_hashes: dict[str, Any] | None = None,
    page_report: dict[str, Any] | None = None,
    require_m3_vm: bool = False,
) -> tuple[bool, list[str], dict[str, Any]]:
    """Verify broker_stop, events.jsonl, index.sqlite, manifest.jsonl, and blobs."""
    failures: list[str] = []
    summary: dict[str, Any] = {
        "session_dir": str(session_dir),
        "events_count": 0,
        "categories": [],
        "event_types": [],
        "stream_ends": [],
        "artifacts_verified": 0,
    }

    if page_report is not None:
        failures.extend(_verify_page_report(page_report))

    # 1. Verify broker_stop.json
    stop_path = session_dir / "broker_stop.json"
    if not stop_path.exists():
        failures.append(f"Missing {stop_path}")
    else:
        stop_data = json.loads(stop_path.read_text(encoding="utf-8"))
        summary["broker_stop"] = stop_data
        if stop_data.get("schema") != "foxtrace.broker_stop.v1":
            failures.append(f"Unexpected broker_stop schema: {stop_data.get('schema')}")
        if not stop_data.get("clean_shutdown"):
            failures.append("broker_stop.json reports clean_shutdown=False")
        if int(stop_data.get("total_gaps", -1)) != 0:
            failures.append(f"broker_stop total_gaps={stop_data.get('total_gaps')}")
        if int(stop_data.get("total_refusals", -1)) != 0:
            failures.append(
                f"broker_stop total_refusals={stop_data.get('total_refusals')}"
            )
        if int(stop_data.get("total_reported_drops", -1)) != 0:
            drops = stop_data.get("total_reported_drops")
            failures.append(f"broker_stop total_reported_drops={drops}")
        if int(stop_data.get("stream_ends_recorded", 0)) < 1:
            failures.append("broker_stop reports 0 stream_ends_recorded")

    # 2. Verify events.jsonl
    events_path = session_dir / "events.jsonl"
    categories_seen: set[str] = set()
    types_seen: set[str] = set()
    stream_end_events: list[dict[str, Any]] = []
    if not events_path.exists():
        failures.append(f"Missing {events_path}")
    else:
        with events_path.open("r", encoding="utf-8") as f:
            for lineno, raw_line in enumerate(f, start=1):
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    ev = json.loads(line)
                except json.JSONDecodeError as exc:
                    failures.append(f"Invalid JSON in events.jsonl:{lineno}: {exc}")
                    continue
                summary["events_count"] += 1
                cat = str(ev.get("category", ""))
                etype = str(ev.get("event_type", ""))
                categories_seen.add(cat)
                types_seen.add(etype)
                if etype in ("gap", "broker_refusal"):
                    failures.append(
                        f"Completeness violation at events.jsonl:{lineno}: {etype}"
                    )
                if etype == "capture_stream_end":
                    stream_end_events.append(ev)

        summary["categories"] = sorted(categories_seen)
        summary["event_types"] = sorted(types_seen)

        missing_cats = sorted(REQUIRED_CATEGORIES_M1 - categories_seen)
        if missing_cats:
            failures.append(f"Missing required categories: {missing_cats}")

        missing_types = sorted(REQUIRED_EVENT_TYPES_M1 - types_seen)
        if missing_types:
            failures.append(f"Missing required event types: {missing_types}")

        if not ({"cookie_list", "script_cookie_access"} & types_seen):
            failures.append(
                "Missing cookie event (expected cookie_list or script_cookie_access)"
            )

        if require_m3_vm and "wasm_dispatch_observation" not in types_seen:
            failures.append("Missing M3 event type: wasm_dispatch_observation")

        if not stream_end_events:
            failures.append("No capture_stream_end event found in events.jsonl")
        for se in stream_end_events:
            payload_str = se.get("payload_utf8")
            if payload_str:
                try:
                    ledger = json.loads(payload_str)
                    dropped = int(ledger.get("dropped_count", ledger.get("dropped", 0)))
                    refused = int(ledger.get("refused_count", ledger.get("refused", 0)))
                    if dropped != 0:
                        failures.append(
                            f"CaptureStreamEnd reported dropped={dropped} (expected 0)"
                        )
                    if refused != 0:
                        failures.append(
                            f"CaptureStreamEnd reported refused={refused} (expected 0)"
                        )
                except (json.JSONDecodeError, TypeError, ValueError) as exc:
                    failures.append(f"Malformed CaptureStreamEnd payload: {exc}")

    # 3. Verify index.sqlite
    sqlite_path = session_dir / "index.sqlite"
    if not sqlite_path.exists():
        failures.append(f"Missing {sqlite_path}")
    else:
        conn = sqlite3.connect(f"file:{sqlite_path}?mode=ro", uri=True)
        try:
            cur = conn.cursor()
            ev_rows = cur.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            if ev_rows != summary["events_count"]:
                failures.append(
                    f"index.sqlite events ({ev_rows}) != "
                    f"events.jsonl ({summary['events_count']})"
                )
            se_rows = cur.execute(
                "SELECT process_id, stream_id, first_seq, last_seq, "
                "dropped_count, refused_count, gap_count FROM stream_ends"
            ).fetchall()
            summary["stream_ends"] = [
                {
                    "process_id": r[0],
                    "stream_id": r[1],
                    "first_seq": r[2],
                    "last_seq": r[3],
                    "dropped_count": r[4],
                    "refused_count": r[5],
                    "gap_count": r[6],
                }
                for r in se_rows
            ]
            if not se_rows:
                failures.append("index.sqlite stream_ends table is empty")
            for pid, sid, _fseq, _lseq, dropped, refused, gaps in se_rows:
                if dropped != 0 or refused != 0 or gaps != 0:
                    failures.append(
                        f"stream_ends({pid},{sid}) loss: "
                        f"dropped={dropped}, refused={refused}, gaps={gaps}"
                    )
        except sqlite3.Error as exc:
            failures.append(f"SQLite verification error: {exc}")
        finally:
            conn.close()

    # 4. Verify manifest.jsonl + SHA-256 blobs
    manifest_path = session_dir / "manifest.jsonl"
    verified_hashes: set[str] = set()
    kinds_seen: set[str] = set()
    if not manifest_path.exists():
        failures.append(f"Missing {manifest_path}")
    else:
        with manifest_path.open("r", encoding="utf-8") as f:
            for lineno, raw_line in enumerate(f, start=1):
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError as exc:
                    failures.append(f"Invalid JSON in manifest.jsonl:{lineno}: {exc}")
                    continue
                if entry.get("schema") != "foxtrace.artifact.v1":
                    failures.append(
                        f"Unexpected manifest schema at line {lineno}: "
                        f"{entry.get('schema')!r}"
                    )
                rel = str(entry.get("blob_rel_path", ""))
                declared_sha = str(entry.get("sha256", "")).lower()
                declared_len = int(entry.get("byte_length", -1))
                kinds_seen.add(str(entry.get("kind", "")))
                try:
                    blob_path = _resolve_confined(session_dir, rel)
                except ValueError as exc:
                    failures.append(str(exc))
                    continue
                if not blob_path.exists():
                    failures.append(
                        f"Missing blob for manifest line {lineno}: {rel}"
                    )
                    continue
                actual_len = blob_path.stat().st_size
                if actual_len != declared_len:
                    failures.append(
                        f"Blob size mismatch for {rel}: "
                        f"disk={actual_len} != manifest={declared_len}"
                    )
                actual_sha = _sha256_file(blob_path)
                if actual_sha != declared_sha:
                    failures.append(
                        f"Blob SHA-256 mismatch for {rel}: "
                        f"disk={actual_sha} != manifest={declared_sha}"
                    )
                else:
                    verified_hashes.add(actual_sha)
                    summary["artifacts_verified"] += 1

    summary["artifact_kinds"] = sorted(kinds_seen)

    if expected_hashes is not None:
        required_blobs = {
            "static_app_js": expected_hashes["static_app_js_sha256"],
            "static_worker_js": expected_hashes["static_worker_js_sha256"],
            "dispatch_wasm": expected_hashes["dispatch_wasm_sha256"],
            "echo_post_body": expected_hashes["echo_post_body_sha256"],
        }
        for label, sha in required_blobs.items():
            if sha not in verified_hashes:
                failures.append(
                    f"Expected artifact '{label}' (sha256={sha}) missing from blobs"
                )

        gzip_raw_sha = expected_hashes["gzip_raw_sha256"]
        gzip_enc_sha = expected_hashes["gzip_compressed_sha256"]
        if gzip_raw_sha not in verified_hashes and gzip_enc_sha not in verified_hashes:
            failures.append(
                f"Expected gzip response artifact (raw={gzip_raw_sha} or "
                f"compressed={gzip_enc_sha}) missing from blobs"
            )

        if "canvas_data_url" not in kinds_seen:
            failures.append(
                "Expected at least one 'canvas_data_url' artifact in manifest.jsonl"
            )

    return (len(failures) == 0, failures, summary)


def _create_synthetic_session(
    session_dir: Path, inject_drop: bool = False
) -> None:
    """Create a synthetic session matching core-rust schemas for --self-test."""
    session_dir.mkdir(parents=True, exist_ok=True)
    session_id = 424242

    def write_blob(kind: str, artifact_id: int, data: bytes) -> dict[str, Any]:
        sha = hashlib.sha256(data).hexdigest()
        rel = f"blobs/{sha[:2]}/{sha}.bin"
        dest = session_dir / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        return {
            "schema": "foxtrace.artifact.v1",
            "session_id": session_id,
            "artifact_id": artifact_id,
            "creator_event_id": artifact_id,
            "request_id": artifact_id,
            "kind": kind,
            "sha256": sha,
            "byte_length": len(data),
            "blob_rel_path": rel,
            "deduplicated": False,
        }

    manifest_entries = [
        write_blob("java_script", 1, STATIC_APP_JS),
        write_blob("worker_java_script", 2, STATIC_WORKER_JS),
        write_blob("wasm", 3, DISPATCH_WASM),
        write_blob("http_request_body", 4, ECHO_POST_BODY_BYTES),
        write_blob("http_response_body", 5, GZIP_PAYLOAD_RAW),
        write_blob("canvas_data_url", 6, b"\x89PNG\r\n\x1a\nfake-png-bytes"),
    ]
    with (session_dir / "manifest.jsonl").open("w", encoding="utf-8") as mf:
        for entry in manifest_entries:
            mf.write(json.dumps(entry) + "\n")

    dropped_val = 3 if inject_drop else 0
    se_payload = json.dumps(
        {
            "first_seq": 1,
            "last_seq": 19,
            "dropped_count": dropped_val,
            "refused_count": 0,
        }
    )
    synthetic_events = [
        ("network", "request_initiated", None),
        ("network", "request_headers", None),
        ("network", "request_body", None),
        ("network", "request_redirected", None),
        ("network", "response_headers", None),
        ("network", "response_body", None),
        ("network", "request_completed", None),
        ("network", "cookie_list", None),
        ("network", "web_socket_opened", None),
        ("network", "web_socket_frame", None),
        ("network", "web_socket_closed", None),
        ("runtime", "script_compiled", None),
        ("wasm", "wasm_module_compiled", None),
        ("canvas", "api_call", None),
        ("web_gl", "api_call", None),
        ("web_audio", "api_call", None),
        ("navigator", "property_read", None),
        ("artifact", "artifact_captured", None),
        ("runtime", "capture_stream_end", se_payload),
    ]

    conn = sqlite3.connect(session_dir / "index.sqlite")
    cur = conn.cursor()
    cur.execute(
        "CREATE TABLE events ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, session_id INTEGER, "
        "process_id INTEGER, thread_id INTEGER, stream_id INTEGER, "
        "sequence_number INTEGER, monotonic_time_ns INTEGER, category TEXT, "
        "event_type TEXT, tab_id INTEGER, navigation_id INTEGER, "
        "frame_id INTEGER, request_id INTEGER, artifact_id INTEGER, "
        "parent_event_id INTEGER, invocation_id INTEGER, "
        "encoded_data_length INTEGER, decoded_body_length INTEGER, "
        "status_code INTEGER, error_code INTEGER, resource_type INTEGER, "
        "flags INTEGER, site_id INTEGER, payload_utf8 TEXT, payload_hex TEXT)"
    )
    cur.execute(
        "CREATE TABLE stream_ends ("
        "process_id INTEGER, stream_id INTEGER, session_id INTEGER, "
        "first_seq INTEGER, last_seq INTEGER, received_count INTEGER, "
        "dropped_count INTEGER, refused_count INTEGER, gap_count INTEGER, "
        "monotonic_time_ns INTEGER, PRIMARY KEY (process_id, stream_id))"
    )

    with (session_dir / "events.jsonl").open("w", encoding="utf-8") as ef:
        for idx, (cat, etype, payload_utf8) in enumerate(synthetic_events, start=1):
            req_id = 1 if cat == "network" else 0
            status = 200 if etype == "request_completed" else 0
            ev: dict[str, Any] = {
                "schema": "foxtrace.event.v1",
                "session_id": session_id,
                "process_id": 1000,
                "thread_id": 1,
                "stream_id": 1,
                "sequence_number": idx,
                "monotonic_time_ns": idx * 1000,
                "category": cat,
                "event_type": etype,
                "tab_id": 1,
                "navigation_id": 1,
                "frame_id": 1,
                "request_id": req_id,
                "artifact_id": 0,
                "parent_event_id": 0,
                "invocation_id": 0,
                "encoded_data_length": 0,
                "decoded_body_length": 0,
                "status_code": status,
                "error_code": 0,
                "resource_type": 0,
                "flags": 0,
                "site_id": idx,
            }
            if payload_utf8 is not None:
                ev["payload_utf8"] = payload_utf8
            ef.write(json.dumps(ev) + "\n")
            cur.execute(
                "INSERT INTO events (session_id, process_id, thread_id, stream_id, "
                "sequence_number, monotonic_time_ns, category, event_type, tab_id, "
                "navigation_id, frame_id, request_id, artifact_id, parent_event_id, "
                "invocation_id, encoded_data_length, decoded_body_length, "
                "status_code, error_code, resource_type, flags, site_id, "
                "payload_utf8, payload_hex) VALUES ("
                "?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    session_id, 1000, 1, 1, idx, idx * 1000, cat, etype, 1, 1, 1,
                    req_id, 0, 0, 0, 0, 0, status, 0, 0, 0, idx, payload_utf8, None,
                ),
            )

    cur.execute(
        "INSERT INTO stream_ends VALUES (1000, 1, ?, 1, ?, ?, ?, 0, 0, 20000)",
        (session_id, len(synthetic_events), len(synthetic_events), dropped_val),
    )
    conn.commit()
    conn.close()

    stop_doc = {
        "schema": "foxtrace.broker_stop.v1",
        "session_id": session_id,
        "clean_shutdown": True,
        "drained_clients": 1,
        "timed_out_clients": 0,
        "total_accepted_events": len(synthetic_events),
        "total_gaps": 0,
        "total_missing_events": 0,
        "total_refusals": 0,
        "total_auth_failures": 0,
        "stream_ends_recorded": 1,
        "streams_without_end": 0,
        "total_reported_drops": dropped_val,
        "stopped_monotonic_ns": 25000,
    }
    (session_dir / "broker_stop.json").write_text(
        json.dumps(stop_doc, indent=2), encoding="utf-8"
    )


def run_self_test() -> int:
    hashes = expected_fixture_hashes()
    with tempfile.TemporaryDirectory(prefix="foxtrace-e2e-selftest-") as tmp:
        good_dir = Path(tmp) / "good"
        _create_synthetic_session(good_dir, inject_drop=False)
        ok, failures, summary = verify_session_store(good_dir, expected_hashes=hashes)
        _require(ok, f"Expected clean synthetic session to pass: {failures}")
        _require(summary["artifacts_verified"] == 6, f"summary={summary}")

        drop_dir = Path(tmp) / "dropped"
        _create_synthetic_session(drop_dir, inject_drop=True)
        ok_drop, drop_failures, _ = verify_session_store(
            drop_dir, expected_hashes=hashes
        )
        _require(
            not ok_drop
            and any("dropped" in f or "drops" in f for f in drop_failures),
            f"Drop test did not catch drops: {drop_failures}",
        )

        tamper_dir = Path(tmp) / "tampered"
        _create_synthetic_session(tamper_dir, inject_drop=False)
        app_sha = hashes["static_app_js_sha256"]
        (tamper_dir / "blobs" / app_sha[:2] / f"{app_sha}.bin").write_bytes(b"corrupt")
        ok_tamper, tamper_failures, _ = verify_session_store(
            tamper_dir, expected_hashes=hashes
        )
        _require(
            not ok_tamper
            and any(
                "SHA-256 mismatch" in f or "size mismatch" in f
                for f in tamper_failures
            ),
            f"Tamper test did not catch corruption: {tamper_failures}",
        )

    print(
        "[ok] run_live_acceptance.py self-test PASSED (clean + drop + tamper)",
        flush=True,
    )
    return 0


def _write_test_profile_prefs(profile_dir: Path) -> None:
    """Enable clean window.close() shutdown so Firefox flushes CaptureStreamEnd."""
    prefs = (
        'user_pref("dom.allow_scripts_to_close_windows", true);\n'
        'user_pref("browser.shell.checkDefaultBrowser", false);\n'
        'user_pref("browser.startup.homepage_override.mstone", "ignore");\n'
    )
    (profile_dir / "user.js").write_text(prefs, encoding="utf-8")


def _graceful_stop_browser(
    proc: subprocess.Popen[Any], timeout_sec: float = 15.0
) -> None:
    """Request clean Firefox quit (nsAppStartup::Quit) before hard kill fallback."""
    if proc.poll() is not None:
        return
    try:
        # First wait for autoclose=1 window.close() to exit Firefox cleanly
        proc.wait(timeout=min(timeout_sec, 8.0))
        return
    except subprocess.TimeoutExpired:
        print("[warn] browser did not auto-close; sending WM_CLOSE", file=sys.stderr)
    if sys.platform == "win32":
        taskkill = shutil.which("taskkill")
        if taskkill:
            # Send WM_CLOSE without /F so Firefox runs shutdown flush handlers
            subprocess.run(  # noqa: S603
                [taskkill, "/PID", str(proc.pid)],
                capture_output=True,
                check=False,
            )
            try:
                proc.wait(timeout=timeout_sec)
                return
            except subprocess.TimeoutExpired:
                print("[warn] WM_CLOSE timed out; terminating browser", file=sys.stderr)
    proc.terminate()
    try:
        proc.wait(timeout=5.0)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5.0)


def run_live_acceptance(args: argparse.Namespace) -> int:
    broker_exe = args.broker or _default_broker_path()
    art_exe = args.artifact_receiver or _default_artifact_receiver_path()
    browser_exe = args.browser or _default_browser_path()
    recorder_exe = (
        (args.recorder or _default_recorder_path()) if args.test_m3_m4 else None
    )

    required_bins: list[tuple[str, Path | None]] = [
        ("foxtrace-broker.exe", broker_exe),
        ("foxtrace-artifact-receiver.exe", art_exe),
        ("foxtrace.exe/camoucat.exe", browser_exe),
    ]
    if args.test_m3_m4:
        required_bins.append(("foxtrace-recorder.exe", recorder_exe))

    for label, path in required_bins:
        if path is None or not path.exists():
            print(f"ERROR: Missing binary {label} (got {path})", file=sys.stderr)
            return 2

    keep_dir = args.session_dir is not None
    session_dir = args.session_dir or Path(
        tempfile.mkdtemp(prefix="foxtrace-e2e-session-")
    )
    session_dir.mkdir(parents=True, exist_ok=True)
    profile_dir = Path(tempfile.mkdtemp(prefix="foxtrace-e2e-profile-"))
    _write_test_profile_prefs(profile_dir)

    session_id = secrets.randbits(63) or 1
    session_hex = f"{session_id:016x}"
    pid = os.getpid()
    ev_pipe = rf"\\.\pipe\foxtrace-ev-{session_hex}-{pid}"
    art_pipe = rf"\\.\pipe\foxtrace-art-{session_hex}-{pid}"
    ctl_pipe = rf"\\.\pipe\foxtrace-ctl-{session_hex}-{pid}"
    rec_pipe = rf"\\.\pipe\foxtrace-rec-{session_hex}-{pid}"

    token_bytes = secrets.token_bytes(32)
    token_file = session_dir / "session.token"
    token_file.write_text(token_bytes.hex(), encoding="utf-8")

    # Windows QPC clock (perf_counter_ns) matches foxtrace-proto::monotonic_time_ns()
    expiry_ns = time.perf_counter_ns() + (3600 * 1_000_000_000)

    broker_proc: subprocess.Popen[bytes] | None = None
    art_proc: subprocess.Popen[bytes] | None = None
    rec_proc: subprocess.Popen[bytes] | None = None
    browser_proc: subprocess.Popen[bytes] | None = None

    try:
        with FixtureServer(port=0) as srv:
            hashes = expected_fixture_hashes()
            broker_cmd = [
                str(broker_exe),
                "--pipe-name", ev_pipe,
                "--token-file", str(token_file),
                "--session-id", str(session_id),
                "--session-dir", str(session_dir),
                "--category-mask", hex(ALL_CATEGORIES_MASK),
                "--expiry-ns", str(expiry_ns),
                "--stop-on-stdin-eof",
                "--drain-timeout-ms", "5000",
            ]
            art_cmd = [
                str(art_exe),
                "--pipe-name", art_pipe,
                "--token-file", str(token_file),
                "--session-id", str(session_id),
                "--session-dir", str(session_dir),
                "--max-bytes", str(64 * 1024 * 1024),
                "--stop-on-stdin-eof",
            ]

            print(f"[start] broker: {ev_pipe}", flush=True)
            broker_proc = subprocess.Popen(broker_cmd, stdin=subprocess.PIPE)  # noqa: S603
            print(f"[start] artifact-receiver: {art_pipe}", flush=True)
            art_proc = subprocess.Popen(art_cmd, stdin=subprocess.PIPE)  # noqa: S603

            if args.test_m3_m4 and recorder_exe is not None:
                rec_cmd = [
                    str(recorder_exe),
                    "--session-id", str(session_id),
                    "--session-dir", str(session_dir),
                    "--mode", "light",
                    "--max-bytes", str(64 * 1024 * 1024),
                    "--pipe-name", rec_pipe,
                    "--token-file", str(token_file),
                    "--stop-on-stdin-eof",
                    "--drain-timeout-ms", "5000",
                ]
                print(f"[start] recorder: {rec_pipe}", flush=True)
                rec_proc = subprocess.Popen(rec_cmd, stdin=subprocess.PIPE)  # noqa: S603

            if not _wait_for_named_pipe(ev_pipe, timeout_sec=10.0):
                raise RuntimeError(f"Event pipe did not become ready: {ev_pipe}")
            if not _wait_for_named_pipe(art_pipe, timeout_sec=10.0):
                raise RuntimeError(f"Artifact pipe did not become ready: {art_pipe}")
            if rec_proc is not None and not _wait_for_named_pipe(
                rec_pipe, timeout_sec=10.0
            ):
                raise RuntimeError(f"Recording pipe did not become ready: {rec_pipe}")

            env = os.environ.copy()
            env["FOXTRACE_PIPE_EV"] = ev_pipe
            env["FOXTRACE_PIPE_ART"] = art_pipe
            env["FOXTRACE_TOKEN_FILE"] = str(token_file)
            env["FOXTRACE_SESSION_ID"] = str(session_id)
            env["FOXTRACE_CATEGORY_MASK"] = hex(ALL_CATEGORIES_MASK)
            env["FOXTRACE_EXPIRY_NS"] = str(expiry_ns)
            env["FOXTRACE_QUIET_MODE"] = "1"
            env["FOXTRACE_CAPTURE_CANVAS"] = "1"
            if args.require_m3_vm or args.test_m3_m4:
                env["FOXTRACE_WASM_DISPATCH"] = "1"
            if args.test_m3_m4:
                env["FOXTRACE_PIPE_CTL"] = ctl_pipe
                env["FOXTRACE_PIPE_REC"] = rec_pipe
                env["FOXTRACE_RECORDING_MODE"] = "light"
                env["FOXTRACE_PAUSING_DEBUGGER"] = "0"

            browser_cmd = [
                str(browser_exe), "-no-remote", "-profile", str(profile_dir)
            ]
            if not args.headful:
                browser_cmd.append("--headless")
            hold_qs = "&hold_ms=8000" if args.test_m3_m4 else ""
            suite_url = f"{srv.base_url}/suite.html?autoclose=1{hold_qs}"
            browser_cmd.append(suite_url)

            print(f"[start] browser -> {suite_url}", flush=True)
            browser_proc = subprocess.Popen(browser_cmd, env=env)  # noqa: S603

            completed = srv.state.report_event.wait(timeout=args.timeout_sec)
            if not completed or srv.state.latest_report is None:
                raise RuntimeError(
                    f"Timed out after {args.timeout_sec}s waiting for /suite.html "
                    "(possible debugger; pause or browser launch failure)"
                )
            page_report = dict(srv.state.latest_report)
            print("[ok] /suite.html finished and posted report", flush=True)

            m3_failures: list[str] = []
            m3_ctl_summary: dict[str, Any] = {}
            if args.test_m3_m4:
                m3_failures, m3_ctl_summary = _exercise_m3_m4_control_pipe(
                    ctl_pipe,
                    session_id,
                    token_bytes,
                    hashes["dispatch_wasm_sha256"],
                )
                print(
                    f"[m3/m4] control pipe checks complete "
                    f"(failures={len(m3_failures)})",
                    flush=True,
                )

            _graceful_stop_browser(browser_proc, timeout_sec=15.0)
            browser_proc = None

            for p in (broker_proc, art_proc, rec_proc):
                if p and p.stdin:
                    p.stdin.close()
            if broker_proc:
                broker_proc.wait(timeout=15.0)
                broker_proc = None
            if art_proc:
                art_proc.wait(timeout=15.0)
                art_proc = None
            if rec_proc:
                rec_proc.wait(timeout=15.0)
                rec_proc = None

            ok, failures, summary = verify_session_store(
                session_dir,
                expected_hashes=hashes,
                page_report=page_report,
                require_m3_vm=(args.require_m3_vm or args.test_m3_m4),
            )
            failures.extend(m3_failures)
            if m3_ctl_summary:
                summary["m3_m4_control"] = m3_ctl_summary

            if args.test_m3_m4 and recorder_exe is not None:
                rec_failures, rec_summary = _verify_m4_recording(
                    recorder_exe, session_dir
                )
                failures.extend(rec_failures)
                summary["m4_recording"] = rec_summary

            ok = len(failures) == 0

            print("\n=== LIVE ACCEPTANCE SUMMARY ===")
            print(json.dumps(summary, indent=2), flush=True)

            if not ok:
                print("\n=== LIVE ACCEPTANCE FAILED ===", file=sys.stderr)
                for f in failures:
                    print(f"  - {f}", file=sys.stderr)
                return 1

            print(
                "\n[ok] FoxTrace Live E2E Acceptance PASSED "
                "(0 drops, all categories & SHA-256 blobs verified)",
                flush=True,
            )
            return 0
    finally:
        for proc in (browser_proc, broker_proc, art_proc, rec_proc):
            if proc is not None and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
        shutil.rmtree(profile_dir, ignore_errors=True)
        if not keep_dir and not args.keep_session:
            shutil.rmtree(session_dir, ignore_errors=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="FoxTrace Live E2E Acceptance Suite.")
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Self-test verifier logic with synthetic session",
    )
    parser.add_argument(
        "--verify-session-dir",
        type=Path,
        default=None,
        help="Verify an existing session directory offline",
    )
    parser.add_argument("--broker", type=Path, default=None)
    parser.add_argument("--artifact-receiver", type=Path, default=None)
    parser.add_argument("--recorder", type=Path, default=None)
    parser.add_argument("--browser", type=Path, default=None)
    parser.add_argument("--session-dir", type=Path, default=None)
    parser.add_argument("--keep-session", action="store_true")
    parser.add_argument("--headful", action="store_true")
    parser.add_argument("--timeout-sec", type=float, default=90.0)
    parser.add_argument("--require-m3-vm", action="store_true")
    parser.add_argument(
        "--test-m3-m4",
        action="store_true",
        help="Run full M1+M3+M4 live acceptance (Control Pipe + Wasm + Recorder)",
    )
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    if args.verify_session_dir:
        ok, failures, summary = verify_session_store(
            args.verify_session_dir,
            expected_hashes=None,
            page_report=None,
            require_m3_vm=args.require_m3_vm,
        )
        print(json.dumps(summary, indent=2), flush=True)
        if not ok:
            for f in failures:
                print(f"FAIL: {f}", file=sys.stderr)
            return 1
        print("[ok] Offline session verification PASSED", flush=True)
        return 0

    return run_live_acceptance(args)


if __name__ == "__main__":
    raise SystemExit(main())
