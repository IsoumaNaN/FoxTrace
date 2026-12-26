#!/usr/bin/env python3
"""Blind-reconstructed standalone Python signer for FoxTrace VM Benchmark.

Derived strictly from FoxTrace MCP artifacts (`vm_signer.js` via `deobfuscate_source`
and `helper.wasm` via `inspect_wasm_module` + `run_wasm_function`) without reading
server source code.
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import importlib.util
import json
import struct
import sys
import time
import urllib.parse
from pathlib import Path

CUSTOM_B64_ALPHABET = (
    "qW3eR5tY7uI9oP1aS2dF4gH6jK8lZ0xCvB-nM_QwErTyUiOpAsDfGhJkLzXcVbNm"
)
WASM_DATA_SEGMENT = b"QT7_FOX_VM26_S9!"
RC4_KEY_BYTES = (WASM_DATA_SEGMENT[:8].decode("ascii") + ":fxv9#k2M").encode("utf-8")
DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:159.0) "
    "Gecko/20100101 Firefox/159.0"
)
MASK32 = 0xFFFFFFFF


def _rotl32(val: int, bits: int) -> int:
    val &= MASK32
    bits &= 31
    return ((val << bits) | (val >> ((32 - bits) & 31))) & MASK32


def _rotr32(val: int, bits: int) -> int:
    val &= MASK32
    bits &= 31
    return ((val >> bits) | (val << ((32 - bits) & 31))) & MASK32


def _wasm_fn0(a: int, b: int) -> int:
    return (_rotl32((a ^ b) & MASK32, 5) + 0x9E3779B9) & MASK32


def _wasm_fn1(a: int, b: int) -> int:
    return (((a * 73244475) & MASK32) ^ ((b + 668265261) & MASK32)) & MASK32


def _wasm_fn2(a: int, b: int) -> int:
    lhs = _rotr32((a + 374761393) & MASK32, 7)
    rhs = (b * 3) & MASK32
    return (lhs ^ rhs) & MASK32


def _wasm_fn3(a: int, b: int) -> int:
    lhs = (((a ^ 1540483477) & MASK32) + ((b ^ 461845907) & MASK32)) & MASK32
    return (lhs ^ _rotl32(a, 11)) & MASK32


_WASM_TABLE = (_wasm_fn0, _wasm_fn1, _wasm_fn2, _wasm_fn3)


def wasm_mix_tag(a: int, b: int, mode: int) -> int:
    """Reconstructed `helper.wasm::mix_tag(i32, i32, i32) -> i32`."""
    s0 = struct.unpack_from("<I", WASM_DATA_SEGMENT, 0)[0]
    s4 = struct.unpack_from("<I", WASM_DATA_SEGMENT, 4)[0]
    a = (a ^ s0) & MASK32
    b &= MASK32
    arm = mode & 3
    if arm == 0:
        a = (a ^ 324478056) & MASK32
        slot = 0
    elif arm == 1:
        b = (b + 610800471) & MASK32
        slot = 1
    elif arm == 2:
        a = (_rotl32(a, 3) ^ b) & MASK32
        slot = 2
    else:
        b = (_rotr32(b, 5) + a) & MASK32
        slot = 3
    t0 = _WASM_TABLE[slot](a, b)
    return _WASM_TABLE[(slot + 1) & 3](t0, (b ^ s4) & MASK32)


def fnv1a_32(text: str) -> int:
    h = 0x811C9DC5
    for byte in text.encode("utf-8"):
        h ^= byte
        h = (h * 16777619) & MASK32
    return h


def rc4_crypt(data: bytes, key: bytes) -> bytes:
    s = list(range(256))
    j = 0
    klen = len(key)
    for i in range(256):
        j = (j + s[i] + key[i % klen]) & 255
        s[i], s[j] = s[j], s[i]
    i = 0
    j = 0
    out = bytearray(len(data))
    for idx, b in enumerate(data):
        i = (i + 1) & 255
        j = (j + s[i]) & 255
        s[i], s[j] = s[j], s[i]
        out[idx] = b ^ s[(s[i] + s[j]) & 255]
    return bytes(out)


def custom_b64_encode(data: bytes, alphabet: str = CUSTOM_B64_ALPHABET) -> str:
    res: list[str] = []
    n = len(data)
    for i in range(0, n, 3):
        b0 = data[i]
        b1 = data[i + 1] if i + 1 < n else 0
        b2 = data[i + 2] if i + 2 < n else 0
        tr = (b0 << 16) | (b1 << 8) | b2
        res.append(alphabet[(tr >> 18) & 63])
        res.append(alphabet[(tr >> 12) & 63])
        if i + 1 < n:
            res.append(alphabet[(tr >> 6) & 63])
        if i + 2 < n:
            res.append(alphabet[tr & 63])
    return "".join(res)


def sign_request(path: str, query_no_sig: str, ts: int, user_agent: str) -> str:
    """Reconstructed 18-opcode JS Bytecode VM + Wasm signer."""
    q_hash = fnv1a_32(query_no_sig)
    ts_masked = ts & 0x7FFFFFFF
    mode = len(path) & 3
    mix_val = wasm_mix_tag(q_hash, ts_masked, mode)
    mix_hex = f"{mix_val:08x}"
    ua_hex = f"{fnv1a_32(user_agent):08x}"
    plaintext = f"{path}|{query_no_sig}|{ts}|{mix_hex}|{ua_hex}"
    cipher = rc4_crypt(plaintext.encode("utf-8"), RC4_KEY_BYTES)
    return custom_b64_encode(cipher)


def zstd_decode_raw_frame(raw: bytes) -> bytes:
    """Decode RFC 8878 Zstd frame (uses zstandard if present, else raw-block parser)."""
    if importlib.util.find_spec("zstandard") is not None:
        import zstandard  # type: ignore[import-not-found]

        return bytes(zstandard.ZstdDecompressor().decompress(raw))
    if len(raw) < 9 or raw[:4] != b"\x28\xb5\x2f\xfd":
        raise ValueError("not a Zstandard frame")
    fhd = raw[4]
    single_segment = bool(fhd & 0x20)
    fcs_flag = (fhd >> 6) & 3
    pos = 5
    if not single_segment:
        pos += 1
    fcs_sizes = {0: 1 if single_segment else 0, 1: 2, 2: 4, 3: 8}
    pos += fcs_sizes[fcs_flag]
    out = bytearray()
    while pos + 3 <= len(raw):
        hdr = raw[pos] | (raw[pos + 1] << 8) | (raw[pos + 2] << 16)
        pos += 3
        last_block = bool(hdr & 1)
        block_type = (hdr >> 1) & 3
        block_size = hdr >> 3
        if block_type == 0:
            out.extend(raw[pos : pos + block_size])
            pos += block_size
        elif block_type == 1:
            out.extend(raw[pos : pos + 1] * block_size)
            pos += 1
        else:
            raise ValueError("compressed zstd block requires zstandard package")
        if last_block:
            break
    return bytes(out)


def verify_mp4_boxes(data: bytes) -> dict[str, object]:
    if len(data) < 24 or data[4:8] != b"ftyp":
        raise ValueError("missing ISO BMFF ftyp header")
    major_brand = data[8:12].decode("ascii", errors="replace")
    boxes: list[str] = []
    pos = 0
    while pos + 8 <= len(data):
        size = struct.unpack_from(">I", data, pos)[0]
        box_type = data[pos + 4 : pos + 8].decode("ascii", errors="replace")
        if size < 8 or pos + size > len(data):
            break
        boxes.append(box_type)
        pos += size
    return {
        "byte_length": len(data),
        "major_brand": major_brand,
        "boxes": boxes,
        "has_ftyp": "ftyp" in boxes,
        "has_moov": "moov" in boxes,
        "has_mdat": "mdat" in boxes,
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def _http_get(url: str, user_agent: str) -> tuple[int, dict[str, str], bytes]:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "http" or parsed.hostname not in ("127.0.0.1", "localhost"):
        raise ValueError(f"Refusing non-loopback benchmark URL: {url}")
    port = parsed.port or 80
    target = parsed.path or "/"
    if parsed.query:
        target = f"{target}?{parsed.query}"
    conn = http.client.HTTPConnection(parsed.hostname, port, timeout=15)
    try:
        conn.request(
            "GET",
            target,
            headers={
                "User-Agent": user_agent,
                "Accept": "*/*",
                "Accept-Encoding": "zstd, identity",
            },
        )
        resp = conn.getresponse()
        body = resp.read()
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, hdrs, body
    finally:
        conn.close()


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Blind-reconstructed signer for FoxTrace VM Benchmark."
    )
    parser.add_argument("--base-url", required=True, help="http://127.0.0.1:<port>")
    parser.add_argument("--vid", default="vid_9002", help="Target video ID")
    parser.add_argument(
        "--out-dir", default=str(Path(__file__).resolve().parent / "downloads")
    )
    parser.add_argument("--ua", default=DEFAULT_UA)
    args = parser.parse_args()

    base = args.base_url.rstrip("/")
    ts = int(time.time())

    # 1. Negative check: unsigned request must return 403
    unsig_url = f"{base}/api/v1/video/detail?vid={args.vid}&ts={ts}"
    st_unsig, _, _ = _http_get(unsig_url, args.ua)
    if st_unsig != 403:
        raise RuntimeError(f"Expected 403 for unsigned request, got {st_unsig}")

    # 2. Signed detail request for unseen vid with fresh ts
    detail_path = "/api/v1/video/detail"
    detail_q = (
        f"vid={args.vid}&ts={ts}&device_platform=webapp&app_id=9901"
        "&client_locale=en-US&bench_mode=blind_reconstructed_signer"
    )
    detail_sig = sign_request(detail_path, detail_q, ts, args.ua)
    detail_url = f"{base}{detail_path}?{detail_q}&sig={detail_sig}"
    st_det, hdrs_det, raw_det = _http_get(detail_url, args.ua)
    if st_det != 200:
        raise RuntimeError(f"Signed detail failed HTTP {st_det}: {raw_det[:200]!r}")
    if hdrs_det.get("content-encoding", "").lower() == "zstd":
        raw_det = zstd_decode_raw_frame(raw_det)
    detail_json = json.loads(raw_det.decode("utf-8"))

    # 3. Signed media MP4 download
    media_path = str(detail_json.get("media_path", "/media/demo.mp4"))
    media_ts = int(time.time())
    media_q = f"vid={args.vid}&ts={media_ts}"
    media_sig = sign_request(media_path, media_q, media_ts, args.ua)
    media_url = f"{base}{media_path}?{media_q}&sig={media_sig}"
    st_mp4, hdrs_mp4, mp4_bytes = _http_get(media_url, args.ua)
    if st_mp4 != 200:
        raise RuntimeError(f"Signed MP4 download failed HTTP {st_mp4}")

    mp4_info = verify_mp4_boxes(mp4_bytes)
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / f"vm_bench_{args.vid}.mp4"
    out_path.write_bytes(mp4_bytes)

    report = {
        "unsigned_status": st_unsig,
        "detail_status": st_det,
        "detail_content_encoding": hdrs_det.get("content-encoding"),
        "detail_json": detail_json,
        "media_status": st_mp4,
        "media_content_type": hdrs_mp4.get("content-type"),
        "saved_path": str(out_path),
        "mp4_verification": mp4_info,
    }
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
