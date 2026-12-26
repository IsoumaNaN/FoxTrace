#!/usr/bin/env python3
"""FoxTrace Getter Timing Parity & Stealth Integrity Benchmark.

Measures 50,000-iteration getter timing parity for:
  - screen.availWidth
  - navigator.userAgent
  - Math.sin
  - (optional) WebGLRenderingContext.getParameter

Verifies:
  - Function.prototype.toString native-code integrity across all probed APIs
  - navigator.webdriver === false
  - Quiet Mode preserves `debugger;` in Function.prototype.toString()
  - Active capture stays within parity budget vs inactive/baseline (first-hit bitmask)
"""

from __future__ import annotations

import argparse
import base64
import ctypes
import gzip
import hashlib
import http.client
import json
import os
import secrets
import shutil
import socket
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
    WS_BINARY_MESSAGE,
    WS_GUID,
    WS_TEXT_MESSAGE,
    FixtureServer,
    expected_fixture_hashes,
)

ALL_CATEGORIES_MASK = sum(1 << i for i in range(1, 13))

DEFAULT_BROWSER_CANDIDATES = [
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


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def _find_first(candidates: list[Path]) -> Path | None:
    for p in candidates:
        if p.exists():
            return p
    return None


def _default_browser_path() -> Path | None:
    return _find_first(DEFAULT_BROWSER_CANDIDATES)


def _default_broker_path() -> Path | None:
    return _find_first(
        [
            ROOT_DIR / "target" / "release" / "foxtrace-broker.exe",
            ROOT_DIR / "target" / "debug" / "foxtrace-broker.exe",
        ]
    )


def _default_art_path() -> Path | None:
    return _find_first(
        [
            ROOT_DIR / "target" / "release" / "foxtrace-artifact-receiver.exe",
            ROOT_DIR / "target" / "debug" / "foxtrace-artifact-receiver.exe",
        ]
    )


def _wait_for_named_pipe(pipe_name: str, timeout_sec: float = 10.0) -> bool:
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


def _http_request(
    port: int,
    method: str,
    path: str,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, list[tuple[str, str]], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        data = resp.read()
        return resp.status, resp.getheaders(), data
    finally:
        conn.close()


def _ws_roundtrip_client(
    host: str,
    port: int,
    path: str,
    text_msg: str,
    bin_msg: bytes,
) -> tuple[str, bytes]:
    """Minimal stdlib RFC 6455 client for fixture self-test."""
    key = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
    digest = hashlib.sha1(
        (key + WS_GUID).encode("ascii"),
        usedforsecurity=False,
    ).digest()
    expected_accept = base64.b64encode(digest).decode("ascii")

    with socket.create_connection((host, port), timeout=5.0) as sock:
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        ).encode("ascii")
        sock.sendall(req)
        resp = b""
        while b"\r\n\r\n" not in resp:
            chunk = sock.recv(4096)
            if not chunk:
                raise RuntimeError("WebSocket handshake closed prematurely")
            resp += chunk
        if (
            b"101 Switching Protocols" not in resp
            or expected_accept.encode("ascii") not in resp
        ):
            raise RuntimeError(f"Invalid WebSocket handshake response: {resp!r}")

        def send_masked(opcode: int, data: bytes) -> None:
            mask = secrets.token_bytes(4)
            hdr = bytearray([0x80 | opcode])
            if len(data) < 126:
                hdr.append(0x80 | len(data))
            elif len(data) < 65536:
                hdr.append(0x80 | 126)
                hdr.extend(struct.pack("!H", len(data)))
            else:
                hdr.append(0x80 | 127)
                hdr.extend(struct.pack("!Q", len(data)))
            masked_body = bytes(b ^ mask[i & 3] for i, b in enumerate(data))
            sock.sendall(bytes(hdr) + mask + masked_body)

        def recv_exact(n: int) -> bytes:
            out = bytearray()
            while len(out) < n:
                p = sock.recv(n - len(out))
                if not p:
                    raise EOFError("WebSocket EOF")
                out.extend(p)
            return bytes(out)

        def recv_frame() -> tuple[int, bytes]:
            b1, b2 = recv_exact(2)
            op = b1 & 0x0F
            ln = b2 & 0x7F
            if ln == 126:
                ln = struct.unpack("!H", recv_exact(2))[0]
            elif ln == 127:
                ln = struct.unpack("!Q", recv_exact(8))[0]
            return op, recv_exact(ln)

        send_masked(0x1, text_msg.encode("utf-8"))
        op1, data1 = recv_frame()
        if op1 != 0x1:
            raise RuntimeError(f"Expected text opcode 1, got {op1}")

        send_masked(0x2, bin_msg)
        op2, data2 = recv_frame()
        if op2 != 0x2:
            raise RuntimeError(f"Expected binary opcode 2, got {op2}")

        send_masked(0x8, struct.pack("!H", 1000))
        return data1.decode("utf-8"), data2


def run_self_test() -> int:
    """Validate fixture_server HTTP/cookie/redirect/gzip/WS/Wasm without browser."""
    print("[self-test] starting FixtureServer...", flush=True)
    with FixtureServer(port=0) as srv:
        st, _hdrs, body = _http_request(srv.port, "GET", "/health")
        _require(st == 200, f"/health status={st}")
        _require(json.loads(body.decode("utf-8"))["status"] == "ok", "bad /health")

        st, _hdrs, body = _http_request(srv.port, "GET", "/api/expected-hashes")
        _require(st == 200, f"/api/expected-hashes status={st}")
        hashes = json.loads(body.decode("utf-8"))
        _require(hashes == expected_fixture_hashes(), "expected-hashes mismatch")

        # Verify Set-Cookie headers
        st, hdrs, _body = _http_request(srv.port, "GET", "/api/set-cookie")
        _require(st == 200, f"/api/set-cookie status={st}")
        set_cookies = [v for k, v in hdrs if k.lower() == "set-cookie"]
        _require(
            any("ft_session=cookie_val_42" in c for c in set_cookies),
            f"missing ft_session cookie: {set_cookies}",
        )
        _require(
            any("ft_httponly=secret_99" in c for c in set_cookies),
            f"missing ft_httponly cookie: {set_cookies}",
        )

        # Verify 302 redirect -> gzip JSON payload
        st, hdrs, _body = _http_request(srv.port, "GET", "/api/redirect")
        _require(st == 302, f"/api/redirect status={st}")
        loc = dict((k.lower(), v) for k, v in hdrs).get("location")
        _require(loc == "/api/gzip-payload", f"unexpected Location: {loc}")

        st, hdrs, raw_gz = _http_request(
            srv.port, "GET", "/api/gzip-payload", headers={"Accept-Encoding": "gzip"}
        )
        _require(st == 200, f"/api/gzip-payload status={st}")
        hmap = dict((k.lower(), v) for k, v in hdrs)
        _require(hmap.get("content-encoding") == "gzip", f"headers={hmap}")
        _require(gzip.decompress(raw_gz) == GZIP_PAYLOAD_RAW, "gzip mismatch")

        # Verify POST JSON echo
        st, _hdrs, post_out = _http_request(
            srv.port,
            "POST",
            "/api/echo-json",
            body=ECHO_POST_BODY_BYTES,
            headers={
                "Content-Type": "application/json",
                "Cookie": "ft_session=cookie_val_42",
                "Authorization": "Bearer foxtrace-fixture-secret",
                "X-FoxTrace-Test": "1",
            },
        )
        _require(st == 200, f"/api/echo-json status={st}")
        echoed = json.loads(post_out.decode("utf-8"))
        _require(echoed["received"]["probe"] == "foxtrace", f"echo={echoed}")
        _require(echoed["authorization_present"] is True, f"echo={echoed}")
        _require(
            echoed["body_sha256"] == hashes["echo_post_body_sha256"],
            "echo body sha256 mismatch",
        )

        # Verify WebSocket text & binary echo
        t_echo, b_echo = _ws_roundtrip_client(
            "127.0.0.1", srv.port, "/ws", WS_TEXT_MESSAGE, WS_BINARY_MESSAGE
        )
        _require(t_echo == WS_TEXT_MESSAGE, f"WS text mismatch: {t_echo!r}")
        _require(b_echo == WS_BINARY_MESSAGE, f"WS binary mismatch: {b_echo!r}")

        # Verify Wasm binary + execute in Node.js if available
        st, _hdrs, wasm_bytes = _http_request(srv.port, "GET", "/static/dispatch.wasm")
        _require(st == 200 and wasm_bytes == DISPATCH_WASM, "dispatch.wasm mismatch")
        actual_wasm_sha = hashlib.sha256(wasm_bytes).hexdigest()
        _require(
            actual_wasm_sha == hashes["dispatch_wasm_sha256"],
            "dispatch.wasm sha256 mismatch",
        )

        node_exe = shutil.which("node")
        if node_exe:
            js_check = (
                "const b = Buffer.from(process.argv[1], 'base64');"
                "WebAssembly.instantiate(b).then(({instance}) => {"
                "  const ex = instance.exports;"
                "  const br = [0,1,2,99].map(i => ex.dispatch_br_table(i));"
                "  const ci = [0,1].map(s => ex.dispatch_call_indirect(s, 7));"
                "  console.log(JSON.stringify({br, ci}));"
                "});"
            )
            wasm_b64 = base64.b64encode(DISPATCH_WASM).decode("ascii")
            proc = subprocess.run(  # noqa: S603
                [node_exe, "-e", js_check, wasm_b64],
                capture_output=True,
                text=True,
                check=True,
            )
            wasm_out = json.loads(proc.stdout.strip())
            expected_out = {"br": [101, 202, 303, 999], "ci": [17, 21]}
            _require(wasm_out == expected_out, f"Wasm eval mismatch: {wasm_out}")
            print(f"[ok] Wasm validated & executed via node: {wasm_out}", flush=True)
        else:
            print("[ok] Wasm fetched & hashed (node not on PATH)", flush=True)

    print("[ok] FixtureServer + Wasm + HTTP/Cookie/Redirect/Gzip/WS PASSED", flush=True)
    return 0


def _write_test_profile_prefs(profile_dir: Path) -> None:
    """Allow window.close() so Firefox triggers nsAppStartup::Quit cleanly."""
    prefs = (
        'user_pref("dom.allow_scripts_to_close_windows", true);\n'
        'user_pref("browser.shell.checkDefaultBrowser", false);\n'
        'user_pref("browser.startup.homepage_override.mstone", "ignore");\n'
    )
    (profile_dir / "user.js").write_text(prefs, encoding="utf-8")


def _graceful_stop_browser(proc: subprocess.Popen[Any], timeout_sec: float) -> None:
    if proc.poll() is not None:
        return
    try:
        proc.wait(timeout=timeout_sec)
        return
    except subprocess.TimeoutExpired:
        print("[warn] browser did not auto-close; sending WM_CLOSE", file=sys.stderr)
    if sys.platform == "win32":
        taskkill = shutil.which("taskkill")
        if taskkill:
            subprocess.run(  # noqa: S603
                [taskkill, "/PID", str(proc.pid)],
                capture_output=True,
                check=False,
            )
            try:
                proc.wait(timeout=5.0)
                return
            except subprocess.TimeoutExpired:
                print("[warn] WM_CLOSE timed out; terminating browser", file=sys.stderr)
    proc.terminate()
    try:
        proc.wait(timeout=5.0)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5.0)


def run_browser_parity_pass(
    browser_exe: Path,
    srv: FixtureServer,
    mode: str,
    iterations: int,
    trials: int,
    headless: bool,
    timeout_sec: float,
    extra_env: dict[str, str] | None = None,
) -> dict[str, Any]:
    srv.state.reset_events()
    profile_dir = Path(tempfile.mkdtemp(prefix=f"foxtrace-parity-{mode}-"))
    _write_test_profile_prefs(profile_dir)
    env = os.environ.copy()
    if extra_env:
        env.update(extra_env)

    url = (
        f"{srv.base_url}/parity.html"
        f"?mode={mode}&iterations={iterations}&trials={trials}&autoclose=1"
    )
    cmd = [str(browser_exe), "-no-remote", "-profile", str(profile_dir)]
    if headless:
        cmd.append("--headless")
    cmd.append(url)

    proc = subprocess.Popen(cmd, env=env)  # noqa: S603
    try:
        completed = srv.state.parity_event.wait(timeout=timeout_sec)
        if not completed or srv.state.latest_parity is None:
            raise RuntimeError(
                f"Parity pass '{mode}' timed out after {timeout_sec}s "
                "waiting for /api/parity-result"
            )
        return dict(srv.state.latest_parity)
    finally:
        _graceful_stop_browser(proc, timeout_sec=8.0)
        shutil.rmtree(profile_dir, ignore_errors=True)


def run_active_parity_pass(
    browser_exe: Path,
    broker_exe: Path,
    art_exe: Path,
    srv: FixtureServer,
    iterations: int,
    trials: int,
    headless: bool,
    timeout_sec: float,
) -> dict[str, Any]:
    session_dir = Path(tempfile.mkdtemp(prefix="foxtrace-parity-session-"))
    session_id = secrets.randbits(63) or 1
    session_hex = f"{session_id:016x}"
    pid = os.getpid()
    ev_pipe = rf"\\.\pipe\foxtrace-ev-par-{session_hex}-{pid}"
    art_pipe = rf"\\.\pipe\foxtrace-art-par-{session_hex}-{pid}"
    token_file = session_dir / "session.token"
    token_file.write_text(secrets.token_bytes(32).hex(), encoding="utf-8")
    # QPC clock (perf_counter_ns) matches foxtrace-proto::monotonic_time_ns()
    expiry_ns = time.perf_counter_ns() + (3600 * 1_000_000_000)

    broker_proc = subprocess.Popen(  # noqa: S603
        [
            str(broker_exe),
            "--pipe-name", ev_pipe,
            "--token-file", str(token_file),
            "--session-id", str(session_id),
            "--session-dir", str(session_dir),
            "--category-mask", hex(ALL_CATEGORIES_MASK),
            "--expiry-ns", str(expiry_ns),
            "--stop-on-stdin-eof",
        ],
        stdin=subprocess.PIPE,
    )
    art_proc = subprocess.Popen(  # noqa: S603
        [
            str(art_exe),
            "--pipe-name", art_pipe,
            "--token-file", str(token_file),
            "--session-id", str(session_id),
            "--session-dir", str(session_dir),
            "--max-bytes", str(64 * 1024 * 1024),
            "--stop-on-stdin-eof",
        ],
        stdin=subprocess.PIPE,
    )
    try:
        if not _wait_for_named_pipe(ev_pipe, timeout_sec=10.0):
            raise RuntimeError(f"Broker pipe not ready: {ev_pipe}")
        if not _wait_for_named_pipe(art_pipe, timeout_sec=10.0):
            raise RuntimeError(f"Artifact pipe not ready: {art_pipe}")

        return run_browser_parity_pass(
            browser_exe,
            srv,
            "active",
            iterations,
            trials,
            headless,
            timeout_sec,
            extra_env={
                "FOXTRACE_PIPE_EV": ev_pipe,
                "FOXTRACE_PIPE_ART": art_pipe,
                "FOXTRACE_TOKEN_FILE": str(token_file),
                "FOXTRACE_SESSION_ID": str(session_id),
                "FOXTRACE_CATEGORY_MASK": hex(ALL_CATEGORIES_MASK),
                "FOXTRACE_EXPIRY_NS": str(expiry_ns),
                "FOXTRACE_QUIET_MODE": "1",
            },
        )
    finally:
        for proc in (broker_proc, art_proc):
            if proc.stdin:
                proc.stdin.close()
            try:
                proc.wait(timeout=10.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5.0)
        shutil.rmtree(session_dir, ignore_errors=True)


def verify_parity_result(
    label: str,
    result: dict[str, Any],
    reference: dict[str, Any] | None,
    max_ratio: float,
    max_abs_delta_ns: float,
) -> list[str]:
    failures: list[str] = []

    if result.get("webdriver") is not False:
        failures.append(
            f"[{label}] navigator.webdriver expected False, "
            f"got {result.get('webdriver')!r}"
        )

    if not result.get("debuggerSourcePreserved"):
        failures.append(
            f"[{label}] Function.prototype.toString() lost `debugger;` text"
        )

    to_str = result.get("toStringChecks") or {}
    if not to_str.get("allNative"):
        bad = {
            k: v
            for k, v in (to_str.get("results") or {}).items()
            if not v.get("ok")
        }
        failures.append(f"[{label}] Function.prototype.toString failed: {bad}")

    benches = result.get("benchmarks") or {}
    iters = result.get("iterations")
    trials = result.get("trials")
    print(f"\n=== Parity Benchmark: {label} (iters={iters}, trials={trials}) ===")
    metrics = (
        "screen_availWidth",
        "navigator_userAgent",
        "math_sin",
        "webgl_getParameter",
    )
    for metric in metrics:
        m = benches.get(metric)
        if not m:
            continue
        ns_op = float(m["nsPerOp"])
        med_ms = float(m["medianMs"])
        line = f"  {metric:22s}: {ns_op:9.2f} ns/op (median {med_ms:.2f} ms)"
        if reference and (reference.get("benchmarks") or {}).get(metric):
            ref_ns = float(reference["benchmarks"][metric]["nsPerOp"])
            delta_ns = ns_op - ref_ns
            ratio = ns_op / max(ref_ns, 0.01)
            line += (
                f" | ref {ref_ns:7.2f} ns/op "
                f"(ratio={ratio:.2f}x, delta={delta_ns:+.2f} ns/op)"
            )
            if ratio > max_ratio and delta_ns > max_abs_delta_ns:
                failures.append(
                    f"[{label}] {metric} exceeded parity budget: "
                    f"{ns_op:.2f} vs {ref_ns:.2f} ns/op "
                    f"(ratio={ratio:.2f}x > {max_ratio}x, "
                    f"delta={delta_ns:+.2f} > {max_abs_delta_ns} ns)"
                )
        print(line, flush=True)
    return failures


def main() -> int:
    parser = argparse.ArgumentParser(
        description="FoxTrace getter timing parity & stealth integrity benchmark."
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Self-test fixture server + Wasm without browser",
    )
    parser.add_argument("--browser", type=Path, default=None, help="Path to foxtrace")
    parser.add_argument(
        "--baseline", type=Path, default=None, help="Optional baseline browser exe"
    )
    parser.add_argument(
        "--with-active",
        action="store_true",
        help="Also run active-capture parity pass against broker + artifact-receiver",
    )
    parser.add_argument("--broker", type=Path, default=None, help="foxtrace-broker.exe")
    parser.add_argument(
        "--artifact-receiver",
        type=Path,
        default=None,
        help="foxtrace-artifact-receiver.exe",
    )
    parser.add_argument("--iterations", type=int, default=50_000)
    parser.add_argument("--trials", type=int, default=5)
    parser.add_argument("--headful", action="store_true")
    parser.add_argument("--timeout-sec", type=float, default=60.0)
    parser.add_argument("--max-ratio", type=float, default=2.5)
    parser.add_argument("--max-abs-delta-ns", type=float, default=250.0)
    parser.add_argument("--json-out", type=Path, default=None)
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    browser_exe = args.browser or _default_browser_path()
    if browser_exe is None or not browser_exe.exists():
        print(
            "ERROR: foxtrace.exe not found. Pass --browser <path> or --self-test.",
            file=sys.stderr,
        )
        return 2

    headless = not args.headful
    all_failures: list[str] = []
    report: dict[str, Any] = {"timestamp": time.time(), "passes": {}}

    with FixtureServer(port=0) as srv:
        baseline_res: dict[str, Any] | None = None
        if args.baseline:
            if not args.baseline.exists():
                print(
                    f"ERROR: baseline browser not found: {args.baseline}",
                    file=sys.stderr,
                )
                return 2
            baseline_res = run_browser_parity_pass(
                args.baseline,
                srv,
                "baseline",
                args.iterations,
                args.trials,
                headless,
                args.timeout_sec,
            )
            report["passes"]["baseline"] = baseline_res
            all_failures.extend(
                verify_parity_result(
                    "baseline",
                    baseline_res,
                    None,
                    args.max_ratio,
                    args.max_abs_delta_ns,
                )
            )

        inactive_res = run_browser_parity_pass(
            browser_exe,
            srv,
            "inactive",
            args.iterations,
            args.trials,
            headless,
            args.timeout_sec,
        )
        report["passes"]["inactive"] = inactive_res
        all_failures.extend(
            verify_parity_result(
                "inactive",
                inactive_res,
                baseline_res,
                args.max_ratio,
                args.max_abs_delta_ns,
            )
        )

        if args.with_active:
            broker_exe = args.broker or _default_broker_path()
            art_exe = args.artifact_receiver or _default_art_path()
            if (
                broker_exe is None
                or not broker_exe.exists()
                or art_exe is None
                or not art_exe.exists()
            ):
                print(
                    "ERROR: --with-active requires foxtrace-broker.exe and "
                    "foxtrace-artifact-receiver.exe",
                    file=sys.stderr,
                )
                return 2
            active_res = run_active_parity_pass(
                browser_exe,
                broker_exe,
                art_exe,
                srv,
                args.iterations,
                args.trials,
                headless,
                args.timeout_sec,
            )
            report["passes"]["active"] = active_res
            all_failures.extend(
                verify_parity_result(
                    "active",
                    active_res,
                    inactive_res,
                    args.max_ratio,
                    args.max_abs_delta_ns,
                )
            )

    report["passed"] = len(all_failures) == 0
    report["failures"] = all_failures

    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2), encoding="utf-8")

    if all_failures:
        print("\n=== PARITY BENCHMARK FAILED ===", file=sys.stderr)
        for f in all_failures:
            print(f"  - {f}", file=sys.stderr)
        return 1

    print("\n[ok] Parity benchmark & toString integrity PASSED", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
