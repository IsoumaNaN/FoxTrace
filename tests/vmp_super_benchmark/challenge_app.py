"""Local AetherVault JS VMP Super Mode benchmark HTTP server (127.0.0.1)."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import re
import secrets
import struct
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, Tuple

import zstandard as zstd
from bundle_gen import build_vmp_bundle_js
from vm_compiler import (
    BOOT_SEED_A,
    BOOT_SEED_B,
    compile_vmp_bytecode,
    encrypt_bytecode,
    ref_encrypt_ticket,
    ref_sign,
)
from wasm_gen import build_vmp_core_wasm, ref_derive_seed

SERVER_SECRET = b"AetherVault-2026-Local-Benchmark-Flag-Key-9917"
HEX8_RE = re.compile(r"^[0-9a-f]{8}$")
ITEM_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
STREAM_RE = re.compile(r"^/media/stream/([0-9a-f]{16})\.mp4$")

CATALOG_ITEMS = [
    {"id": "clip_alpha", "title": "Neon Drift 4K"},
    {"id": "clip_beta", "title": "Orbital Relay"},
    {"id": "clip_gamma", "title": "Subzero Vault"},
]
TITLE_MAP = {it["id"]: it["title"] for it in CATALOG_ITEMS}

INDEX_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>AetherVault — Protected Media Streamer</title>
<style>
  body { background:#0b101b; color:#e6edf7; font-family:system-ui,sans-serif;
         margin:0; padding:2rem; }
  .wrap { max-width:780px; margin:0 auto; }
  h1 { color:#66e3ff; margin:0 0 0.5rem; }
  .sub { color:#8b9bb4; margin:0 0 1.5rem; }
  .card { background:#131b2c; border:1px solid #24324d; border-radius:10px;
          padding:1.25rem; margin-bottom:1rem; }
  .grid { display:flex; gap:0.75rem; flex-wrap:wrap; margin-bottom:1rem; }
  button { background:#1f3354; color:#e6edf7; border:1px solid #355486;
           border-radius:6px; padding:0.55rem 0.9rem; cursor:pointer; }
  button:hover { background:#2b4775; }
  input { background:#0d1422; color:#e6edf7; border:1px solid #2a3c5e;
          border-radius:6px; padding:0.55rem 0.75rem; width:240px; }
  pre { background:#090e18; border:1px solid #1e2a42; border-radius:6px;
        padding:0.9rem; overflow:auto; color:#9ef0b5; font-size:0.88rem; }
  #status-log { color:#66e3ff; font-family:monospace; margin-bottom:0.75rem; }
</style>
</head>
<body>
<div class="wrap">
  <h1>AetherVault</h1>
  <p class="sub">Protected Media Streamer — Client Integrity Runtime v2.7</p>
  <div class="card">
    <div id="status-log">Booting...</div>
    <div id="catalog-grid" class="grid"></div>
    <div>
      <input id="custom-item-id" type="text" placeholder="Enter item ID...">
      <button id="unlock-btn">Unlock Item</button>
    </div>
  </div>
  <div class="card">
    <pre id="result-box">Waiting for unlock...</pre>
  </div>
</div>
<script src="/static/vmp_super.bundle.js"></script>
</body>
</html>
"""


def _mp4_box(box_type: bytes, payload: bytes) -> bytes:
    return struct.pack(">I", 8 + len(payload)) + box_type + payload


def build_synthetic_mp4(item_id: str, secret_flag: str, proof: str) -> bytes:
    ftyp = _mp4_box(b"ftyp", b"isom\x00\x00\x02\x00isomiso2mp41")
    mvhd = _mp4_box(b"mvhd", b"\x00" * 96)
    moov = _mp4_box(b"moov", mvhd)
    meta = f"AETHER_MP4|{item_id}|{secret_flag}|{proof}|".encode("utf-8")
    pad_len = max(0, 16384 - len(meta))
    seed_block = hashlib.sha256(meta).digest()
    pad = (seed_block * ((pad_len // len(seed_block)) + 1))[:pad_len]
    mdat = _mp4_box(b"mdat", meta + pad)
    return ftyp + moov + mdat


def compute_secret_flag(item_id: str) -> str:
    mac = hmac.new(SERVER_SECRET, item_id.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"AETHER_VMP{{{item_id}_{mac[:12]}}}"


class ChallengeState:
    def __init__(self) -> None:
        self.wasm_bytes = build_vmp_core_wasm()
        plain_bc = compile_vmp_bytecode()
        self.seed32 = ref_derive_seed(BOOT_SEED_A, BOOT_SEED_B)
        self.enc_bc = encrypt_bytecode(plain_bc, self.seed32)
        self.bundle_js = build_vmp_bundle_js().encode("utf-8")
        self.lock = threading.Lock()
        self.nonces: Dict[str, float] = {}
        self.tokens: Dict[str, Tuple[str, str, str, float]] = {}

    def issue_nonce(self) -> str:
        nonce = secrets.token_hex(6)
        now = time.time()
        with self.lock:
            self.nonces[nonce] = now
            # Prune expired nonces (> 30 min)
            stale = [k for k, t in self.nonces.items() if now - t > 1800]
            for k in stale:
                del self.nonces[k]
        return nonce

    def has_valid_nonce(self, nonce: str) -> bool:
        now = time.time()
        with self.lock:
            issued = self.nonces.get(nonce)
            return issued is not None and (now - issued) <= 1800

    def issue_token(self, item_id: str, proof: str, flag: str) -> str:
        tok = secrets.token_hex(8)
        now = time.time()
        with self.lock:
            self.tokens[tok] = (item_id, proof, flag, now)
            stale = [k for k, v in self.tokens.items() if now - v[3] > 1800]
            for k in stale:
                del self.tokens[k]
        return tok

    def lookup_token(self, tok: str) -> Tuple[str, str, str] | None:
        now = time.time()
        with self.lock:
            rec = self.tokens.get(tok)
            if rec is None or (now - rec[3]) > 1800:
                return None
            return rec[0], rec[1], rec[2]


def make_handler(state: ChallengeState):
    compressor = zstd.ZstdCompressor(level=3)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: object) -> None:
            return

        def _send(
            self,
            status: int,
            content_type: str,
            body: bytes,
            extra_headers: Dict[str, str] | None = None,
        ) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _send_json(
            self,
            status: int,
            obj: object,
            allow_zstd: bool = False,
        ) -> None:
            raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
            ae = (self.headers.get("Accept-Encoding") or "").lower()
            if allow_zstd and "zstd" in ae:
                comp = compressor.compress(raw)
                self._send(
                    status,
                    "application/json; charset=utf-8",
                    comp,
                    {"Content-Encoding": "zstd"},
                )
            else:
                self._send(status, "application/json; charset=utf-8", raw)

        def do_GET(self) -> None:
            path = self.path.split("?", 1)[0]
            if path in ("/", "/index.html"):
                self._send(200, "text/html; charset=utf-8", INDEX_HTML.encode("utf-8"))
                return
            if path == "/health":
                self._send_json(200, {"status": "ok"})
                return
            if path == "/static/vmp_super.bundle.js":
                self._send(
                    200, "application/javascript; charset=utf-8", state.bundle_js
                )
                return
            if path == "/static/vmp_core.wasm":
                self._send(200, "application/wasm", state.wasm_bytes)
                return
            if path == "/api/v2/bootstrap":
                nonce = state.issue_nonce()
                self._send_json(
                    200,
                    {
                        "nonce": nonce,
                        "server_ts": int(time.time()),
                        "items": CATALOG_ITEMS,
                    },
                )
                return
            m = STREAM_RE.match(path)
            if m:
                tok = m.group(1)
                proof_hdr = (self.headers.get("X-Aether-Proof") or "").strip()
                rec = state.lookup_token(tok)
                if rec is None or not hmac.compare_digest(proof_hdr, rec[1]):
                    self._send_json(403, {"error": "forbidden"})
                    return
                mp4 = build_synthetic_mp4(rec[0], rec[2], rec[1])
                self._send(200, "video/mp4", mp4)
                return
            self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:
            path = self.path.split("?", 1)[0]
            if path != "/api/v2/unlock":
                self._send_json(404, {"error": "not_found"})
                return
            try:
                clen = int(self.headers.get("Content-Length") or "0")
                if clen <= 0 or clen > 4096:
                    self._send_json(400, {"error": "bad_request"})
                    return
                body = json.loads(self.rfile.read(clen).decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                self._send_json(400, {"error": "bad_request"})
                return

            ver = (self.headers.get("X-Aether-Ver") or "").strip()
            proof = (self.headers.get("X-Aether-Proof") or "").strip()
            sig = (self.headers.get("X-Aether-Sig") or "").strip()
            item_id = str(body.get("item_id", ""))
            nonce = str(body.get("nonce", ""))
            fp_hash = str(body.get("fp_hash", ""))
            try:
                ts = int(body.get("ts", 0))
            except (TypeError, ValueError):
                self._send_json(403, {"error": "forbidden"})
                return

            if (
                ver != "2.7-vmp"
                or not ITEM_ID_RE.match(item_id)
                or not HEX8_RE.match(fp_hash)
                or not state.has_valid_nonce(nonce)
                or abs(int(time.time()) - ts) > 300
            ):
                self._send_json(403, {"error": "forbidden"})
                return

            exp_proof, exp_sig = ref_sign(
                state.enc_bc, state.seed32, item_id, ts, nonce, fp_hash
            )
            if not (
                hmac.compare_digest(proof, exp_proof)
                and hmac.compare_digest(sig, exp_sig)
            ):
                self._send_json(403, {"error": "forbidden"})
                return

            flag = compute_secret_flag(item_id)
            tok = state.issue_token(item_id, exp_proof, flag)
            ticket_pt = json.dumps(
                {"token": tok, "secret_flag": flag}, separators=(",", ":")
            ).encode("utf-8")
            ticket_cipher = ref_encrypt_ticket(
                state.enc_bc, state.seed32, ticket_pt, exp_proof, nonce
            )
            title = TITLE_MAP.get(item_id, f"Vault Clip {item_id}")
            self._send_json(
                200,
                {
                    "ok": True,
                    "item_id": item_id,
                    "title": title,
                    "ticket_cipher": ticket_cipher,
                },
                allow_zstd=True,
            )

    return Handler


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=18990)
    args = parser.parse_args()
    state = ChallengeState()
    srv = ThreadingHTTPServer((args.host, args.port), make_handler(state))
    print(
        f"AetherVault listening on http://{args.host}:{args.port} "
        f"(wasm={len(state.wasm_bytes)}B, bundle={len(state.bundle_js)}B)",
        flush=True,
    )
    srv.serve_forever()


if __name__ == "__main__":
    main()
