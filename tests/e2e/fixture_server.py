#!/usr/bin/env python3
"""Deterministic local HTTP/1.1 + RFC 6455 WebSocket fixture server for FoxTrace.

Strictly binds to 127.0.0.1 using Python stdlib only. Serves fixtures for:
  (a) Anti-debug `debugger;` trap & toString preservation (/trap.html)
  (b) POST JSON + Cookie + Set-Cookie + 302 + gzip + WebSocket echo (/network.html, /ws)
  (c) Static JS + eval() + new Function() + Worker + Wasm br_table/call_indirect
      (/sources.html)
  (d) Canvas toDataURL + WebGL getParameter + OfflineAudioContext +
      Navigator/Screen/Fonts/Math fingerprinting (/fingerprint.html)
  (e) Combined suite (/suite.html) and 50,000-iter getter parity bench (/parity.html)
"""

from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import io
import json
import socket
import socketserver
import struct
import sys
import threading
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
MAX_HEADER_BYTES = 64 * 1024
MAX_BODY_BYTES = 1024 * 1024
MAX_WS_FRAME_BYTES = 1024 * 1024
WASM_MEMORY_MARKER = b"FOXTRACE_WASM_MEM_v1"


def _encode_uleb128(value: int) -> bytes:
    if value < 0:
        raise ValueError("uleb128 requires non-negative integer")
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _encode_sleb128(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        sign_bit = byte & 0x40
        if (value == 0 and sign_bit == 0) or (value == -1 and sign_bit != 0):
            out.append(byte)
            return bytes(out)
        out.append(byte | 0x80)


def _wasm_section(section_id: int, payload: bytes) -> bytes:
    return bytes([section_id]) + _encode_uleb128(len(payload)) + payload


def _wasm_vec(items: list[bytes]) -> bytes:
    return _encode_uleb128(len(items)) + b"".join(items)


def _wasm_name(name: str) -> bytes:
    raw = name.encode("utf-8")
    return _encode_uleb128(len(raw)) + raw


def _wasm_func_body(code: bytes) -> bytes:
    body = b"\x00" + code + b"\x0b"
    return _encode_uleb128(len(body)) + body


def build_dispatch_wasm() -> bytes:
    """Build a valid deterministic Wasm 1.0 module with br_table and call_indirect.

    Exports:
      - dispatch_br_table(selector: i32) -> i32
          0 -> 101, 1 -> 202, 2 -> 303, default -> 999
      - dispatch_call_indirect(slot: i32, x: i32) -> i32
          slot 0 -> add10(x) = x + 10
          slot 1 -> mul3(x)  = x * 3
    """
    type_i32_to_i32 = b"\x60\x01\x7f\x01\x7f"
    type_i32_i32_to_i32 = b"\x60\x02\x7f\x7f\x01\x7f"
    sec_type = _wasm_section(1, _wasm_vec([type_i32_to_i32, type_i32_i32_to_i32]))

    # func 0: add10, func 1: mul3, func 2: dispatch_br_table, func 3: call_indirect
    sec_func = _wasm_section(3, _wasm_vec([b"\x00", b"\x00", b"\x00", b"\x01"]))

    # 1 funcref table, min=2, max=2
    sec_table = _wasm_section(4, _wasm_vec([b"\x70\x01\x02\x02"]))

    # Section 5: 1 linear memory page (min=1, max=1) for M3 ReadWasmMemory
    sec_memory = _wasm_section(5, _wasm_vec([b"\x01\x01\x01"]))

    exp_br = _wasm_name("dispatch_br_table") + b"\x00" + _encode_uleb128(2)
    exp_ci = _wasm_name("dispatch_call_indirect") + b"\x00" + _encode_uleb128(3)
    exp_mem = _wasm_name("memory") + b"\x02" + _encode_uleb128(0)
    sec_export = _wasm_section(7, _wasm_vec([exp_br, exp_ci, exp_mem]))

    elem_seg = b"\x00\x41\x00\x0b" + _wasm_vec([_encode_uleb128(0), _encode_uleb128(1)])
    sec_elem = _wasm_section(9, _wasm_vec([elem_seg]))

    code_add10 = b"\x20\x00\x41" + _encode_sleb128(10) + b"\x6a"
    code_mul3 = b"\x20\x00\x41" + _encode_sleb128(3) + b"\x6c"
    code_br_table = (
        b"\x02\x40"  # block $default
        b"\x02\x40"  #   block $b2
        b"\x02\x40"  #     block $b1
        b"\x02\x40"  #       block $b0
        b"\x20\x00"  #         local.get 0
        b"\x0e\x03\x00\x01\x02\x03"  # br_table [0, 1, 2] default=3
        b"\x0b"  #       end $b0
        b"\x41" + _encode_sleb128(101) + b"\x0f"
        b"\x0b"  #     end $b1
        b"\x41" + _encode_sleb128(202) + b"\x0f"
        b"\x0b"  #   end $b2
        b"\x41" + _encode_sleb128(303) + b"\x0f"
        b"\x0b"  # end $default
        b"\x41" + _encode_sleb128(999)
    )
    code_call_indirect = (
        b"\x20\x01"  # local.get 1 (x)
        b"\x20\x00"  # local.get 0 (slot)
        b"\x11\x00\x00"  # call_indirect typeidx=0 tableidx=0
    )

    sec_code = _wasm_section(
        10,
        _wasm_vec(
            [
                _wasm_func_body(code_add10),
                _wasm_func_body(code_mul3),
                _wasm_func_body(code_br_table),
                _wasm_func_body(code_call_indirect),
            ]
        ),
    )

    # Section 11: Active data segment at mem 0, offset i32.const 0
    data_seg = (
        b"\x00\x41\x00\x0b"
        + _encode_uleb128(len(WASM_MEMORY_MARKER))
        + WASM_MEMORY_MARKER
    )
    sec_data = _wasm_section(11, _wasm_vec([data_seg]))

    return (
        b"\x00asm\x01\x00\x00\x00"
        + sec_type
        + sec_func
        + sec_table
        + sec_memory
        + sec_export
        + sec_elem
        + sec_code
        + sec_data
    )


def _deterministic_gzip(data: bytes) -> bytes:
    buf = io.BytesIO()
    with gzip.GzipFile(
        filename="", mode="wb", fileobj=buf, compresslevel=6, mtime=0
    ) as gz:
        gz.write(data)
    return buf.getvalue()


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


STATIC_APP_JS = (
    b"// FoxTrace deterministic static script fixture\n"
    b"window.__foxtraceStaticMarker = 'foxtrace-static-app-js-v1';\n"
    b"window.__foxtraceStaticHelper = function(x) { return (x * 7) + 3; };\n"
)

STATIC_WORKER_JS = (
    b"// FoxTrace deterministic dedicated worker fixture\n"
    b"self.onmessage = async function(ev) {\n"
    b"  const n = (ev.data && ev.data.nonce) || 0;\n"
    b"  const token = 'foxtrace-worker-marker-' + String(n);\n"
    b"  let pong = null;\n"
    b"  try {\n"
    b"    const resp = await fetch('/api/worker-ping');\n"
    b"    pong = await resp.json();\n"
    b"  } catch (err) {\n"
    b"    pong = { error: String(err) };\n"
    b"  }\n"
    b"  self.postMessage({ marker: token, pong: pong });\n"
    b"};\n"
)

DISPATCH_WASM = build_dispatch_wasm()

GZIP_PAYLOAD_OBJ = {
    "fixture": "foxtrace-gzip-response",
    "version": 1,
    "items": [f"item-{i:03d}" for i in range(32)],
    "checksum_tag": "deterministic-gzip-body-v1",
}
GZIP_PAYLOAD_RAW = json.dumps(
    GZIP_PAYLOAD_OBJ, separators=(",", ":"), sort_keys=True
).encode("utf-8")
GZIP_PAYLOAD_COMPRESSED = _deterministic_gzip(GZIP_PAYLOAD_RAW)

ECHO_POST_BODY_STR = (
    '{"probe":"foxtrace","seq":1,"secret":"foxtrace-fixture-secret-v1"}'
)
ECHO_POST_BODY_BYTES = ECHO_POST_BODY_STR.encode("utf-8")

WS_TEXT_MESSAGE = "foxtrace-ws-text-ping-v1"
WS_BINARY_MESSAGE = bytes([0x46, 0x54, 0x57, 0x53, 0x01, 0x02, 0x03, 0x04])


def expected_fixture_hashes() -> dict[str, Any]:
    return {
        "static_app_js_sha256": _sha256_hex(STATIC_APP_JS),
        "static_worker_js_sha256": _sha256_hex(STATIC_WORKER_JS),
        "dispatch_wasm_sha256": _sha256_hex(DISPATCH_WASM),
        "gzip_raw_sha256": _sha256_hex(GZIP_PAYLOAD_RAW),
        "gzip_compressed_sha256": _sha256_hex(GZIP_PAYLOAD_COMPRESSED),
        "echo_post_body_sha256": _sha256_hex(ECHO_POST_BODY_BYTES),
        "ws_text_message": WS_TEXT_MESSAGE,
        "ws_binary_hex": WS_BINARY_MESSAGE.hex(),
        "sizes": {
            "static_app_js": len(STATIC_APP_JS),
            "static_worker_js": len(STATIC_WORKER_JS),
            "dispatch_wasm": len(DISPATCH_WASM),
            "gzip_raw": len(GZIP_PAYLOAD_RAW),
            "gzip_compressed": len(GZIP_PAYLOAD_COMPRESSED),
            "echo_post_body": len(ECHO_POST_BODY_BYTES),
        },
    }


SHARED_FIXTURE_JS = r"""
window.FoxTraceFixtures = {
  async runAntiDebug() {
    function antiDebugTrapFn(n) {
      let acc = 0;
      for (let i = 0; i < n; i++) {
        debugger;
        acc += (i & 7);
      }
      return acc;
    }
    const t0 = performance.now();
    const sum = antiDebugTrapFn(25);
    const elapsedMs = performance.now() - t0;
    const srcText = Function.prototype.toString.call(antiDebugTrapFn);
    const debuggerSourcePreserved = srcText.includes("debugger");
    return {
      passed: sum > 0 && elapsedMs < 5000 && debuggerSourcePreserved,
      sum,
      elapsedMs,
      debuggerSourcePreserved,
    };
  },

  async runNetwork() {
    const out = {
      setCookieOk: false,
      scriptCookieOk: false,
      postEchoOk: false,
      redirectGzipOk: false,
      wsTextEchoed: false,
      wsBinaryEchoed: false,
      errors: [],
    };
    try {
      const scResp = await fetch("/api/set-cookie", {
        credentials: "same-origin",
      });
      out.setCookieOk = scResp.ok;
    } catch (e) {
      out.errors.push("set-cookie: " + String(e));
    }

    try {
      document.cookie =
        "ft_script_cookie=from_js_77; Path=/; SameSite=Lax";
      const cur = document.cookie;
      out.scriptCookieOk =
        cur.includes("ft_session=cookie_val_42") &&
        cur.includes("ft_script_cookie=from_js_77");
    } catch (e) {
      out.errors.push("document.cookie: " + String(e));
    }

    try {
      const postBody =
        '{"probe":"foxtrace","seq":1,"secret":"foxtrace-fixture-secret-v1"}';
      const postResp = await fetch("/api/echo-json", {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json",
          "X-FoxTrace-Test": "1",
          "Authorization": "Bearer foxtrace-fixture-secret",
        },
        body: postBody,
      });
      const postJson = await postResp.json();
      out.postEchoOk =
        postResp.ok &&
        postJson.received &&
        postJson.received.probe === "foxtrace" &&
        postJson.authorization_present === true &&
        String(postJson.cookie || "").includes("ft_session=cookie_val_42");
    } catch (e) {
      out.errors.push("echo-json: " + String(e));
    }

    try {
      const redirResp = await fetch("/api/redirect", {
        credentials: "same-origin",
      });
      const redirJson = await redirResp.json();
      out.redirectGzipOk =
        redirResp.ok &&
        redirResp.redirected === true &&
        redirJson.checksum_tag === "deterministic-gzip-body-v1";
    } catch (e) {
      out.errors.push("redirect-gzip: " + String(e));
    }

    try {
      const wsProto = location.protocol === "https:" ? "wss:" : "ws:";
      const wsUrl = wsProto + "//" + location.host + "/ws";
      await new Promise((resolve, reject) => {
        const ws = new WebSocket(wsUrl);
        ws.binaryType = "arraybuffer";
        const timer = setTimeout(() => {
          try { ws.close(); } catch (_) {}
          reject(new Error("WebSocket timeout"));
        }, 10000);
        ws.onopen = () => {
          ws.send("foxtrace-ws-text-ping-v1");
          ws.send(new Uint8Array([0x46, 0x54, 0x57, 0x53, 1, 2, 3, 4]));
        };
        ws.onmessage = (ev) => {
          if (typeof ev.data === "string") {
            if (ev.data === "foxtrace-ws-text-ping-v1") {
              out.wsTextEchoed = true;
            }
          } else if (ev.data instanceof ArrayBuffer) {
            const b = Array.from(new Uint8Array(ev.data));
            const exp = [0x46, 0x54, 0x57, 0x53, 1, 2, 3, 4];
            if (JSON.stringify(b) === JSON.stringify(exp)) {
              out.wsBinaryEchoed = true;
            }
          }
          if (out.wsTextEchoed && out.wsBinaryEchoed) {
            clearTimeout(timer);
            ws.close(1000, "done");
          }
        };
        ws.onclose = () => {
          clearTimeout(timer);
          resolve();
        };
        ws.onerror = (err) => {
          clearTimeout(timer);
          reject(new Error("WebSocket error: " + String(err)));
        };
      });
    } catch (e) {
      out.errors.push("websocket: " + String(e));
    }
    return out;
  },

  async runSources() {
    const out = {
      staticScriptLoaded:
        window.__foxtraceStaticMarker === "foxtrace-static-app-js-v1",
      evalResult: null,
      functionCtorResult: null,
      workerResult: null,
      wasmBrTable: [],
      wasmCallIndirect: [],
      errors: [],
    };
    try {
      const code =
        "(function foxtraceEvalFixture(){" +
        " return 'foxtrace-eval-marker-777'; })()";
      out.evalResult = (0, eval)(code);
    } catch (e) {
      out.errors.push("eval: " + String(e));
    }

    try {
      const fn = new Function(
        "a",
        "b",
        "return 'foxtrace-fn-marker-' + (a + b);"
      );
      out.functionCtorResult = fn(10, 32);
    } catch (e) {
      out.errors.push("Function: " + String(e));
    }

    try {
      out.workerResult = await new Promise((resolve, reject) => {
        const w = new Worker("/static/worker.js");
        const timer = setTimeout(() => {
          w.terminate();
          reject(new Error("Worker timeout"));
        }, 10000);
        w.onmessage = (ev) => {
          clearTimeout(timer);
          w.terminate();
          resolve(ev.data);
        };
        w.onerror = (err) => {
          clearTimeout(timer);
          w.terminate();
          reject(new Error("Worker error: " + (err.message || String(err))));
        };
        w.postMessage({ nonce: 42 });
      });
    } catch (e) {
      out.errors.push("worker: " + String(e));
    }

    try {
      const wasmResp = await fetch("/static/dispatch.wasm");
      const wasmBytes = await wasmResp.arrayBuffer();
      const { instance } = await WebAssembly.instantiate(wasmBytes, {});
      window.__ftWasmInstance = instance;
      const ex = instance.exports;
      out.wasmBrTable = [
        ex.dispatch_br_table(0),
        ex.dispatch_br_table(1),
        ex.dispatch_br_table(2),
        ex.dispatch_br_table(99),
      ];
      out.wasmCallIndirect = [
        ex.dispatch_call_indirect(0, 7),
        ex.dispatch_call_indirect(1, 7),
      ];
    } catch (e) {
      out.errors.push("wasm: " + String(e));
    }
    return out;
  },

  async runFingerprint() {
    const out = {
      canvasPngPrefix: "",
      canvasPngLength: 0,
      canvasPixelSample: [],
      webglVendor: null,
      webglRenderer: null,
      webglExtCount: 0,
      audioRenderedSamples: 0,
      navigatorSummary: {},
      screenSummary: {},
      mathCheck: 0,
      storageOk: false,
      errors: [],
    };
    try {
      const canvas = document.createElement("canvas");
      canvas.width = 160;
      canvas.height = 48;
      const ctx = canvas.getContext("2d");
      ctx.fillStyle = "#162447";
      ctx.fillRect(0, 0, 160, 48);
      ctx.fillStyle = "#e43f5a";
      ctx.font = "16px sans-serif";
      const metrics = ctx.measureText("FoxTrace-FP-v1");
      ctx.fillText("FoxTrace-FP-v1", 8, 30);
      const img = ctx.getImageData(0, 0, 8, 8);
      const dataUrl = canvas.toDataURL("image/png");
      out.canvasPngPrefix = dataUrl.slice(0, 32);
      out.canvasPngLength = dataUrl.length;
      out.canvasPixelSample = [
        img.data[0],
        img.data[1],
        img.data[2],
        Math.round(metrics.width),
      ];
    } catch (e) {
      out.errors.push("canvas: " + String(e));
    }

    try {
      const glCanvas = document.createElement("canvas");
      glCanvas.width = 32;
      glCanvas.height = 32;
      const gl =
        glCanvas.getContext("webgl") ||
        glCanvas.getContext("experimental-webgl");
      if (gl) {
        out.webglVendor = gl.getParameter(gl.VENDOR);
        out.webglRenderer = gl.getParameter(gl.RENDERER);
        const exts = gl.getSupportedExtensions() || [];
        out.webglExtCount = exts.length;
        const dbg = gl.getExtension("WEBGL_debug_renderer_info");
        if (dbg) {
          gl.getParameter(dbg.UNMASKED_VENDOR_WEBGL);
          gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL);
        }
        const px = new Uint8Array(4);
        gl.readPixels(0, 0, 1, 1, gl.RGBA, gl.UNSIGNED_BYTE, px);
      }
    } catch (e) {
      out.errors.push("webgl: " + String(e));
    }

    try {
      const AudioCtx =
        window.OfflineAudioContext || window.webkitOfflineAudioContext;
      if (AudioCtx) {
        const ac = new AudioCtx(1, 2048, 44100);
        const osc = ac.createOscillator();
        osc.type = "triangle";
        osc.frequency.value = 440;
        const comp = ac.createDynamicsCompressor();
        osc.connect(comp);
        comp.connect(ac.destination);
        osc.start(0);
        const rendered = await ac.startRendering();
        const ch = rendered.getChannelData(0);
        out.audioRenderedSamples = ch.length;
      }
    } catch (e) {
      out.errors.push("webaudio: " + String(e));
    }

    try {
      out.navigatorSummary = {
        userAgent: navigator.userAgent,
        platform: navigator.platform,
        hardwareConcurrency: navigator.hardwareConcurrency,
        languages: Array.from(navigator.languages || []),
        webdriver: navigator.webdriver,
      };
      out.screenSummary = {
        width: screen.width,
        height: screen.height,
        availWidth: screen.availWidth,
        availHeight: screen.availHeight,
        colorDepth: screen.colorDepth,
      };
      if (document.fonts && typeof document.fonts.check === "function") {
        document.fonts.check("12px Arial");
      }
      const probeEl = document.createElement("div");
      probeEl.textContent = "FoxTraceLayoutProbe";
      document.body.appendChild(probeEl);
      probeEl.getBoundingClientRect();
      probeEl.remove();

      Intl.DateTimeFormat().resolvedOptions();
      new Date().getTimezoneOffset();

      if (
        navigator.permissions &&
        typeof navigator.permissions.query === "function"
      ) {
        await navigator.permissions
          .query({ name: "notifications" })
          .catch(() => null);
      }
      try {
        localStorage.setItem("ft_storage_key", "ft_val_1");
        out.storageOk = localStorage.getItem("ft_storage_key") === "ft_val_1";
      } catch (_) {}

      let m = 0;
      for (let i = 1; i <= 500; i++) {
        m +=
          Math.sin(i * 0.01) +
          Math.cos(i * 0.01) +
          Math.tan(i * 0.001) +
          Math.log(i);
      }
      out.mathCheck = Number(m.toFixed(6));
    } catch (e) {
      out.errors.push("nav-screen-math: " + String(e));
    }
    return out;
  },

  checkToStringIntegrity() {
    const nativeRe = /^function [a-zA-Z0-9_ ]*\(\) \{\s*\[native code\]\s*\}$/;
    const screenGetter = Object.getOwnPropertyDescriptor(
      Screen.prototype,
      "availWidth"
    )?.get;
    const uaGetter = Object.getOwnPropertyDescriptor(
      Navigator.prototype,
      "userAgent"
    )?.get;
    const targets = [
      ["Screen.prototype.availWidth", screenGetter],
      ["Navigator.prototype.userAgent", uaGetter],
      ["HTMLCanvasElement.prototype.toDataURL", HTMLCanvasElement.prototype.toDataURL],
      [
        "CanvasRenderingContext2D.getImageData",
        CanvasRenderingContext2D.prototype.getImageData,
      ],
      ["Math.sin", Math.sin],
      ["eval", window.eval],
      ["Function", window.Function],
    ];
    if (window.WebGLRenderingContext) {
      targets.push([
        "WebGLRenderingContext.getParameter",
        WebGLRenderingContext.prototype.getParameter,
      ]);
    }
    const results = {};
    let allNative = true;
    for (const [name, fn] of targets) {
      if (typeof fn !== "function") {
        results[name] = { ok: false, raw: String(fn) };
        allNative = false;
        continue;
      }
      const raw = Function.prototype.toString.call(fn);
      const ok = nativeRe.test(raw);
      results[name] = { ok, raw };
      if (!ok) {
        allNative = false;
      }
    }
    return { allNative, results };
  },
};
"""


def _html_shell(title: str, body_html: str, extra_head: str = "") -> bytes:
    doc = (
        "<!doctype html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '  <meta charset="utf-8">\n'
        f"  <title>{title}</title>\n"
        '  <script src="/static/fixtures.js"></script>\n'
        f"{extra_head}"
        "</head>\n"
        "<body>\n"
        f"{body_html}\n"
        "</body>\n"
        "</html>\n"
    )
    return doc.encode("utf-8")


PAGE_TRAP_HTML = _html_shell(
    "FoxTrace Anti-Debug Trap",
    """
<pre id="status">running...</pre>
<script>
(async () => {
  const result = await window.FoxTraceFixtures.runAntiDebug();
  document.getElementById("status").textContent = JSON.stringify(result, null, 2);
  await fetch("/api/beacon", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ page: "trap", result }),
  });
})();
</script>
""",
)

PAGE_NETWORK_HTML = _html_shell(
    "FoxTrace Network Fixture",
    """
<pre id="status">running...</pre>
<script>
(async () => {
  const result = await window.FoxTraceFixtures.runNetwork();
  document.getElementById("status").textContent = JSON.stringify(result, null, 2);
  await fetch("/api/beacon", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ page: "network", result }),
  });
})();
</script>
""",
)

PAGE_SOURCES_HTML = _html_shell(
    "FoxTrace Sources Fixture",
    """
<pre id="status">running...</pre>
<script>
(async () => {
  const result = await window.FoxTraceFixtures.runSources();
  document.getElementById("status").textContent = JSON.stringify(result, null, 2);
  await fetch("/api/beacon", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ page: "sources", result }),
  });
})();
</script>
""",
    extra_head='  <script src="/static/app.js"></script>\n',
)

PAGE_FINGERPRINT_HTML = _html_shell(
    "FoxTrace Fingerprint Fixture",
    """
<pre id="status">running...</pre>
<script>
(async () => {
  const result = await window.FoxTraceFixtures.runFingerprint();
  document.getElementById("status").textContent = JSON.stringify(result, null, 2);
  await fetch("/api/beacon", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ page: "fingerprint", result }),
  });
})();
</script>
""",
)

PAGE_SUITE_HTML = _html_shell(
    "FoxTrace Full Acceptance Suite",
    """
<pre id="status">running suite...</pre>
<script>
(async () => {
  const antiDebug = await window.FoxTraceFixtures.runAntiDebug();
  const network = await window.FoxTraceFixtures.runNetwork();
  const sources = await window.FoxTraceFixtures.runSources();
  const fingerprint = await window.FoxTraceFixtures.runFingerprint();
  const toStringChecks = window.FoxTraceFixtures.checkToStringIntegrity();
  const report = {
    completed: true,
    antiDebug,
    network,
    sources,
    fingerprint,
    stealth: {
      webdriver: navigator.webdriver,
      toStringChecks,
    },
  };
  document.getElementById("status").textContent = JSON.stringify(report, null, 2);
  await fetch("/api/report", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(report),
  });
  const params = new URLSearchParams(location.search);
  const holdMs = Math.max(0, Math.min(30000, Number(params.get("hold_ms") || "0")));
  if (params.get("autoclose") === "1") {
    setTimeout(() => { window.close(); }, 300 + holdMs);
  }
})();
</script>
""",
    extra_head='  <script src="/static/app.js"></script>\n',
)

PAGE_PARITY_HTML = _html_shell(
    "FoxTrace Getter Parity Benchmark",
    """
<pre id="status">benchmarking...</pre>
<script>
(async () => {
  const params = new URLSearchParams(location.search);
  const mode = params.get("mode") || "unknown";
  const rawIters = Number(params.get("iterations") || "50000");
  const iterations = Math.max(1000, Math.min(500000, rawIters));
  const rawTrials = Number(params.get("trials") || "5");
  const trials = Math.max(1, Math.min(15, rawTrials));

  function median(values) {
    const s = values.slice().sort((a, b) => a - b);
    const mid = Math.floor(s.length / 2);
    return s.length % 2 === 0 ? (s[mid - 1] + s[mid]) / 2 : s[mid];
  }

  function bench(fn) {
    let sink = 0;
    for (let i = 0; i < 2000; i++) {
      sink ^= fn(i);
    }
    const trialMs = [];
    for (let t = 0; t < trials; t++) {
      const t0 = performance.now();
      for (let i = 0; i < iterations; i++) {
        sink ^= fn(i);
      }
      trialMs.push(performance.now() - t0);
    }
    const medMs = median(trialMs);
    return {
      iterations,
      trials,
      trialMs,
      medianMs: medMs,
      nsPerOp: (medMs * 1e6) / iterations,
      sink,
    };
  }

  const screenAvailWidth = bench(() => screen.availWidth | 0);
  const navigatorUserAgent = bench(() => navigator.userAgent.length | 0);
  const mathSin = bench((i) => (Math.sin(i * 0.0001) * 1000) | 0);

  let webglGetParameter = null;
  try {
    const c = document.createElement("canvas");
    const gl = c.getContext("webgl");
    if (gl) {
      const pname = gl.MAX_TEXTURE_SIZE;
      webglGetParameter = bench(() => Number(gl.getParameter(pname)) | 0);
    }
  } catch (_) {}

  const toStringChecks = window.FoxTraceFixtures.checkToStringIntegrity();
  const antiDebug = await window.FoxTraceFixtures.runAntiDebug();

  const payload = {
    mode,
    iterations,
    trials,
    webdriver: navigator.webdriver,
    debuggerSourcePreserved: antiDebug.debuggerSourcePreserved,
    antiDebugElapsedMs: antiDebug.elapsedMs,
    toStringChecks,
    benchmarks: {
      screen_availWidth: screenAvailWidth,
      navigator_userAgent: navigatorUserAgent,
      math_sin: mathSin,
      webgl_getParameter: webglGetParameter,
    },
  };
  document.getElementById("status").textContent = JSON.stringify(payload, null, 2);
  await fetch("/api/parity-result", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  if (params.get("autoclose") === "1") {
    setTimeout(() => { window.close(); }, 100);
  }
})();
</script>
""",
)


@dataclass
class FixtureState:
    lock: threading.Lock = field(default_factory=threading.Lock)
    report_event: threading.Event = field(default_factory=threading.Event)
    parity_event: threading.Event = field(default_factory=threading.Event)
    latest_report: dict[str, Any] | None = None
    latest_parity: dict[str, Any] | None = None
    beacons: list[dict[str, Any]] = field(default_factory=list)
    ws_messages_received: list[dict[str, Any]] = field(default_factory=list)

    def reset_events(self) -> None:
        with self.lock:
            self.latest_report = None
            self.latest_parity = None
            self.report_event.clear()
            self.parity_event.clear()


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < n:
        part = sock.recv(n - len(chunks))
        if not part:
            raise EOFError("unexpected EOF on socket")
        chunks.extend(part)
    return bytes(chunks)


def _read_http_request(
    sock: socket.socket,
) -> tuple[str, str, dict[str, str], bytes] | None:
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            return None
        buf.extend(chunk)
        if len(buf) > MAX_HEADER_BYTES:
            raise ValueError("HTTP headers exceed maximum size")

    sep = buf.index(b"\r\n\r\n")
    head_bytes = bytes(buf[:sep])
    body = bytearray(buf[sep + 4 :])

    lines = head_bytes.decode("iso-8859-1").split("\r\n")
    if not lines or len(lines[0].split(" ")) < 3:
        raise ValueError("Malformed HTTP request line")
    method, target, _proto = lines[0].split(" ", 2)

    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        key = k.strip().lower()
        val = v.strip()
        if key in headers:
            joiner = "; " if key == "cookie" else ", "
            headers[key] = f"{headers[key]}{joiner}{val}"
        else:
            headers[key] = val

    content_len = 0
    if "content-length" in headers:
        content_len = int(headers["content-length"])
        if content_len < 0 or content_len > MAX_BODY_BYTES:
            raise ValueError(f"Invalid Content-Length: {content_len}")

    while len(body) < content_len:
        chunk = sock.recv(min(16384, content_len - len(body)))
        if not chunk:
            break
        body.extend(chunk)

    return method.upper(), target, headers, bytes(body[:content_len])


def _send_http_response(
    sock: socket.socket,
    status: int,
    reason: str,
    body: bytes = b"",
    content_type: str = "text/plain; charset=utf-8",
    extra_headers: list[tuple[str, str]] | None = None,
) -> None:
    lines = [
        f"HTTP/1.1 {status} {reason}",
        f"Content-Type: {content_type}",
        f"Content-Length: {len(body)}",
        "Cache-Control: no-store",
        "Connection: close",
    ]
    if extra_headers:
        for k, v in extra_headers:
            lines.append(f"{k}: {v}")
    raw = ("\r\n".join(lines) + "\r\n\r\n").encode("iso-8859-1") + body
    sock.sendall(raw)


def _send_ws_frame(sock: socket.socket, opcode: int, payload: bytes) -> None:
    header = bytearray([0x80 | (opcode & 0x0F)])
    length = len(payload)
    if length < 126:
        header.append(length)
    elif length < 65536:
        header.append(126)
        header.extend(struct.pack("!H", length))
    else:
        header.append(127)
        header.extend(struct.pack("!Q", length))
    sock.sendall(bytes(header) + payload)


def _handle_websocket(
    sock: socket.socket, headers: dict[str, str], state: FixtureState
) -> None:
    ws_key = headers.get("sec-websocket-key", "")
    if not ws_key:
        _send_http_response(sock, 400, "Bad Request", b"Missing Sec-WebSocket-Key")
        return
    digest = hashlib.sha1(
        (ws_key + WS_GUID).encode("ascii"),
        usedforsecurity=False,
    ).digest()
    accept = base64.b64encode(digest).decode("ascii")
    handshake = (
        "HTTP/1.1 101 Switching Protocols\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Accept: {accept}\r\n"
        "\r\n"
    ).encode("ascii")
    sock.sendall(handshake)

    sock.settimeout(15.0)
    frag_opcode: int | None = None
    frag_buf = bytearray()

    while True:
        try:
            first2 = _recv_exact(sock, 2)
        except (EOFError, TimeoutError, OSError):
            break
        fin = (first2[0] & 0x80) != 0
        opcode = first2[0] & 0x0F
        masked = (first2[1] & 0x80) != 0
        length = first2[1] & 0x7F
        if length == 126:
            length = struct.unpack("!H", _recv_exact(sock, 2))[0]
        elif length == 127:
            length = struct.unpack("!Q", _recv_exact(sock, 8))[0]
        if length > MAX_WS_FRAME_BYTES:
            _send_ws_frame(sock, 0x8, struct.pack("!H", 1009))
            break
        mask_key = _recv_exact(sock, 4) if masked else b""
        payload = bytearray(_recv_exact(sock, length)) if length > 0 else bytearray()
        if masked:
            for i in range(length):
                payload[i] ^= mask_key[i & 3]
        raw_payload = bytes(payload)

        if opcode == 0x8:  # Close
            code_bytes = (
                raw_payload[:2] if len(raw_payload) >= 2 else struct.pack("!H", 1000)
            )
            _send_ws_frame(sock, 0x8, code_bytes)
            break
        if opcode == 0x9:  # Ping
            _send_ws_frame(sock, 0xA, raw_payload)
            continue
        if opcode == 0xA:  # Pong
            continue

        if opcode in (0x1, 0x2):
            if fin:
                _send_ws_frame(sock, opcode, raw_payload)
                with state.lock:
                    state.ws_messages_received.append(
                        {
                            "opcode": opcode,
                            "len": len(raw_payload),
                            "sha256": _sha256_hex(raw_payload),
                        }
                    )
            else:
                frag_opcode = opcode
                frag_buf = bytearray(raw_payload)
        elif opcode == 0x0 and frag_opcode is not None:
            if len(frag_buf) + len(raw_payload) > MAX_WS_FRAME_BYTES:
                _send_ws_frame(sock, 0x8, struct.pack("!H", 1009))
                break
            frag_buf.extend(raw_payload)
            if fin:
                combined = bytes(frag_buf)
                _send_ws_frame(sock, frag_opcode, combined)
                with state.lock:
                    state.ws_messages_received.append(
                        {
                            "opcode": frag_opcode,
                            "len": len(combined),
                            "sha256": _sha256_hex(combined),
                        }
                    )
                frag_opcode = None
                frag_buf.clear()


class _FixtureTCPHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        sock: socket.socket = self.request
        sock.settimeout(10.0)
        state: FixtureState = self.server.fixture_state  # type: ignore[attr-defined]
        try:
            req = _read_http_request(sock)
        except Exception as exc:
            try:
                _send_http_response(sock, 400, "Bad Request", str(exc).encode("utf-8"))
            except OSError as send_err:
                sys.stderr.write(f"[fixture] error response send failed: {send_err}\n")
            return
        if req is None:
            return

        method, target, headers, body = req
        path = urlsplit(target).path

        if path == "/ws" and headers.get("upgrade", "").lower() == "websocket":
            _handle_websocket(sock, headers, state)
            return

        if method == "GET" and path == "/health":
            _send_http_response(sock, 200, "OK", b'{"status":"ok"}', "application/json")
            return
        if method == "GET" and path == "/api/expected-hashes":
            payload = json.dumps(expected_fixture_hashes(), indent=2).encode("utf-8")
            _send_http_response(sock, 200, "OK", payload, "application/json")
            return
        js_ct = "application/javascript; charset=utf-8"
        if method == "GET" and path == "/static/fixtures.js":
            _send_http_response(
                sock, 200, "OK", SHARED_FIXTURE_JS.encode("utf-8"), js_ct
            )
            return
        if method == "GET" and path == "/static/app.js":
            _send_http_response(sock, 200, "OK", STATIC_APP_JS, js_ct)
            return
        if method == "GET" and path == "/static/worker.js":
            _send_http_response(sock, 200, "OK", STATIC_WORKER_JS, js_ct)
            return
        if method == "GET" and path == "/static/dispatch.wasm":
            _send_http_response(sock, 200, "OK", DISPATCH_WASM, "application/wasm")
            return

        pages = {
            "/trap.html": PAGE_TRAP_HTML,
            "/network.html": PAGE_NETWORK_HTML,
            "/sources.html": PAGE_SOURCES_HTML,
            "/fingerprint.html": PAGE_FINGERPRINT_HTML,
            "/suite.html": PAGE_SUITE_HTML,
            "/parity.html": PAGE_PARITY_HTML,
            "/": PAGE_SUITE_HTML,
        }
        if method == "GET" and path in pages:
            _send_http_response(
                sock, 200, "OK", pages[path], "text/html; charset=utf-8"
            )
            return

        if method == "GET" and path == "/api/set-cookie":
            _send_http_response(
                sock,
                200,
                "OK",
                b'{"cookies_set":true}',
                "application/json",
                extra_headers=[
                    ("Set-Cookie", "ft_session=cookie_val_42; Path=/; SameSite=Lax"),
                    (
                        "Set-Cookie",
                        "ft_httponly=secret_99; Path=/; HttpOnly; SameSite=Lax",
                    ),
                ],
            )
            return

        if method == "POST" and path == "/api/echo-json":
            try:
                parsed = json.loads(body.decode("utf-8")) if body else None
            except json.JSONDecodeError:
                _send_http_response(
                    sock,
                    400,
                    "Bad Request",
                    b'{"error":"invalid json"}',
                    "application/json",
                )
                return
            resp_obj = {
                "received": parsed,
                "body_sha256": _sha256_hex(body),
                "cookie": headers.get("cookie", ""),
                "authorization_present": "authorization" in headers,
                "x_foxtrace_test": headers.get("x-foxtrace-test", ""),
            }
            encoded = json.dumps(
                resp_obj, separators=(",", ":"), sort_keys=True
            ).encode("utf-8")
            _send_http_response(sock, 200, "OK", encoded, "application/json")
            return

        if method == "GET" and path == "/api/redirect":
            _send_http_response(
                sock,
                302,
                "Found",
                b"",
                "text/plain",
                extra_headers=[("Location", "/api/gzip-payload")],
            )
            return

        if method == "GET" and path == "/api/gzip-payload":
            _send_http_response(
                sock,
                200,
                "OK",
                GZIP_PAYLOAD_COMPRESSED,
                "application/json",
                extra_headers=[("Content-Encoding", "gzip")],
            )
            return

        if method == "GET" and path == "/api/worker-ping":
            _send_http_response(
                sock, 200, "OK", b'{"worker":"pong"}', "application/json"
            )
            return

        if method == "POST" and path == "/api/report":
            try:
                parsed = json.loads(body.decode("utf-8"))
            except json.JSONDecodeError:
                _send_http_response(
                    sock,
                    400,
                    "Bad Request",
                    b'{"error":"invalid json"}',
                    "application/json",
                )
                return
            with state.lock:
                state.latest_report = parsed
                state.report_event.set()
            _send_http_response(
                sock, 200, "OK", b'{"accepted":true}', "application/json"
            )
            return

        if method == "POST" and path == "/api/parity-result":
            try:
                parsed = json.loads(body.decode("utf-8"))
            except json.JSONDecodeError:
                _send_http_response(
                    sock,
                    400,
                    "Bad Request",
                    b'{"error":"invalid json"}',
                    "application/json",
                )
                return
            with state.lock:
                state.latest_parity = parsed
                state.parity_event.set()
            _send_http_response(
                sock, 200, "OK", b'{"accepted":true}', "application/json"
            )
            return

        if method == "POST" and path == "/api/beacon":
            try:
                parsed = json.loads(body.decode("utf-8"))
            except json.JSONDecodeError:
                parsed = {"raw": body.decode("utf-8", errors="replace")}
            with state.lock:
                state.beacons.append(parsed)
            _send_http_response(sock, 200, "OK", b'{"ok":true}', "application/json")
            return

        _send_http_response(sock, 404, "Not Found", b"Not Found")


class _ThreadingLocalTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, port: int) -> None:
        self.fixture_state = FixtureState()
        super().__init__(("127.0.0.1", port), _FixtureTCPHandler)


class FixtureServer:
    """Context-managed local HTTP + WebSocket fixture server bound to 127.0.0.1."""

    def __init__(self, port: int = 0) -> None:
        self._server = _ThreadingLocalTCPServer(port)
        self._thread: threading.Thread | None = None

    @property
    def port(self) -> int:
        return int(self._server.server_address[1])

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    @property
    def state(self) -> FixtureState:
        return self._server.fixture_state

    def start(self) -> None:
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.1},
            name="foxtrace-fixture-server",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=3.0)

    def __enter__(self) -> FixtureServer:
        self.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.stop()


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run FoxTrace local E2E fixture server."
    )
    parser.add_argument(
        "--port", type=int, default=18765, help="Loopback port (0 = ephemeral)"
    )
    args = parser.parse_args()

    with FixtureServer(port=args.port) as srv:
        print(f"[ok] FoxTrace fixture server listening on {srv.base_url}", flush=True)
        print(f"     Suite:       {srv.base_url}/suite.html", flush=True)
        print(f"     Parity:      {srv.base_url}/parity.html", flush=True)
        print(f"     Anti-debug:  {srv.base_url}/trap.html", flush=True)
        print(f"     Network+WS:  {srv.base_url}/network.html", flush=True)
        print(f"     Sources:     {srv.base_url}/sources.html", flush=True)
        print(f"     Fingerprint: {srv.base_url}/fingerprint.html", flush=True)
        try:
            while True:
                time.sleep(1.0)
        except KeyboardInterrupt:
            print("\nShutting down fixture server.", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
