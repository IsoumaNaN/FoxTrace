#!/usr/bin/env python3
"""Standalone solver for the AetherVault VMP-protected media protocol.

All cryptographic primitives, constants, and protocol fields were reverse-engineered
purely from live FoxTrace browser captures (no browser required at runtime).
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import http.client
import json
import struct
import sys
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

try:
    import zstandard
except ImportError:  # pragma: no cover - optional fallback
    zstandard = None

M32 = 0xFFFFFFFF

# Custom 64-character Base64 alphabet recovered from _0x7373(20)
CUSTOM_B64_ALPHABET = (
    "Qk7mN2pXrV9tL4wZ8cF1hJ6gB0dS5yA3eU_oI-aPqRsTuWvYxKjMnHGfDbClEzOi"
)

# 8 x u32 little-endian constants from vmp_core.wasm linear memory offset 256
WASM_MEM_256 = bytes.fromhex(
    "41e79b3c825df12ac4197eb360d845ae378c12f59e246bc951a83f76e01db489"
)
WASM_TABLE_CONSTS = struct.unpack("<8I", WASM_MEM_256)

DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:159.0) "
    "Gecko/20100101 Firefox/159.0"
)
DEFAULT_FP_HASH = "8fdc20e3"
DEFAULT_ITEMS = ("vault_x91", "vault_k42", "vault_z07")
DEFAULT_OUT_DIR = Path(__file__).resolve().parent / "downloads"


def _rotl32(val: int, bits: int) -> int:
    val &= M32
    bits &= 31
    return ((val << bits) | (val >> (32 - bits))) & M32 if bits else val


def _rotr32(val: int, bits: int) -> int:
    val &= M32
    bits &= 31
    return ((val >> bits) | (val << (32 - bits))) & M32 if bits else val


def _wasm_f0(a: int, b: int) -> int:
    a, b = a & M32, b & M32
    return (
        _rotl32(a ^ ((b * 0x9E3779B1) & M32), 7) + WASM_TABLE_CONSTS[a & 7]
    ) & M32


def _wasm_f1(a: int, b: int) -> int:
    a, b = a & M32, b & M32
    return (
        _rotr32(((a + 2135587861) & M32) ^ b, 11) ^ WASM_TABLE_CONSTS[(b ^ 3) & 7]
    ) & M32


def _wasm_f2(a: int, b: int) -> int:
    a, b = a & M32, b & M32
    return (
        (((a * 0x85EBCA6B) & M32) ^ (b >> 5)) + WASM_TABLE_CONSTS[(a + b) & 7]
    ) & M32


def _wasm_f3(a: int, b: int) -> int:
    a, b = a & M32, b & M32
    return (
        _rotl32(a + b, 13)
        ^ ((b * 0xC2B2AE35) & M32)
        ^ WASM_TABLE_CONSTS[b & 7]
    ) & M32


def _wasm_f4(a: int, b: int) -> int:
    a, b = a & M32, b & M32
    return (
        (((a ^ 668265261) * (b | 1)) & M32) + WASM_TABLE_CONSTS[(a >> 2) & 7]
    ) & M32


def _wasm_f5(a: int, b: int) -> int:
    a, b = a & M32, b & M32
    return (
        ((_rotr32(a ^ b, 9) * 374761393) & M32) + WASM_TABLE_CONSTS[(a ^ b) & 7]
    ) & M32


_WASM_INDIRECT_TABLE = (
    _wasm_f0,
    _wasm_f1,
    _wasm_f2,
    _wasm_f3,
    _wasm_f4,
    _wasm_f5,
)


def wasm_m(a: int, b: int, sel: int) -> int:
    """Re-implementation of vmp_core.wasm export `_m` (func 6)."""
    a, b = a & M32, b & M32
    arm = sel & 7
    if arm == 0:
        x, y, slot = (a ^ 324508639) & M32, (b + 610839776) & M32, 0
    elif arm == 1:
        x, y, slot = (a + 826366246) & M32, (b ^ 655894552) & M32, 1
    elif arm == 2:
        x, y, slot = _rotl32(a, 3), (b + 287454020) & M32, 2
    elif arm == 3:
        x, y, slot = (a ^ 1437217740) & M32, _rotr32(b, 5), 3
    elif arm == 4:
        x, y, slot = (a + 253635900) & M32, (b ^ (-1719109786 & M32)) & M32, 4
    else:
        x, y, slot = (a ^ b) & M32, (b + (-1515890086 & M32)) & M32, 5
    res = _WASM_INDIRECT_TABLE[slot](x, y)
    return _rotl32(res ^ 1367130551, 5)


def wasm_k(a: int, b: int) -> int:
    """Re-implementation of vmp_core.wasm export `_k` (func 7)."""
    acc = (a ^ (-1582119980 & M32)) & M32
    for i in range(4):
        arg1 = (b ^ ((i * (-1640531527 & M32)) & M32)) & M32
        acc = wasm_m(acc, arg1, (acc + i) & 7)
    return acc


def compute_fp_hash(
    user_agent: str = DEFAULT_USER_AGENT,
    hardware_concurrency: int = 8,
    screen_res: str = "1920x1080",
    canvas_prefix: str = "",
    webgl_vendor: str = "",
    webgl_renderer: str = "",
) -> str:
    """Re-implementation of client environment fingerprint hash `_0xb290`."""
    state = 0x811C9DC5

    def fold(val: object) -> None:
        nonlocal state
        data = str(val or "").encode("utf-8")
        for idx, byte in enumerate(data):
            state = wasm_m(state, byte | (idx << 8), (state + idx) & 7)

    fold(user_agent)
    fold(hardware_concurrency)
    fold(screen_res)
    if canvas_prefix:
        fold(canvas_prefix[:96])
    if webgl_vendor or webgl_renderer:
        fold(webgl_vendor)
        fold(webgl_renderer)
    return f"{state:08x}"


def custom_b64_encode(data: bytes, alphabet: str = CUSTOM_B64_ALPHABET) -> str:
    """Custom-alphabet Base64 encoder (VMP subroutine @1323; len % 3 == 0)."""
    if len(data) % 3 != 0:
        raise ValueError("Input length must be a multiple of 3 bytes")
    out: list[str] = []
    for i in range(0, len(data), 3):
        word = (data[i] << 16) | (data[i + 1] << 8) | data[i + 2]
        out.append(alphabet[(word >> 18) & 63])
        out.append(alphabet[(word >> 12) & 63])
        out.append(alphabet[(word >> 6) & 63])
        out.append(alphabet[word & 63])
    return "".join(out)


def custom_b64_decode(text: str, alphabet: str = CUSTOM_B64_ALPHABET) -> bytes:
    """Custom-alphabet Base64 decoder with '=' padding (VMP subroutine @1494)."""
    table = [-1] * 128
    for idx, ch in enumerate(alphabet):
        table[ord(ch)] = idx
    out = bytearray()
    for i in range(0, len(text), 4):
        c0 = table[ord(text[i])] & 63
        c1 = table[ord(text[i + 1])] & 63
        r2 = ord(text[i + 2])
        r3 = ord(text[i + 3])
        c2 = 0 if r2 == 61 else (table[r2] & 63)
        c3 = 0 if r3 == 61 else (table[r3] & 63)
        word = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3
        out.append((word >> 16) & 0xFF)
        if r2 != 61:
            out.append((word >> 8) & 0xFF)
        if r3 != 61:
            out.append(word & 0xFF)
    return bytes(out)


def modified_rc4_crypt(data: bytes, key16: bytes, drop_n: int) -> bytes:
    """Modified RC4-dropN cipher lifted from VMP subroutine @1054.

    Differs from standard RC4 by adding +7 in the KSA index update:
        j = (j + S[i] + key[i & 15] + 7) & 0xFF
    """
    if len(key16) != 16:
        raise ValueError("Modified RC4 key must be exactly 16 bytes")
    sbox = list(range(256))
    j = 0
    for i in range(256):
        j = (j + sbox[i] + key16[i & 15] + 7) & 0xFF
        sbox[i], sbox[j] = sbox[j], sbox[i]

    i = 0
    j = 0
    for _ in range(drop_n):
        i = (i + 1) & 0xFF
        j = (j + sbox[i]) & 0xFF
        sbox[i], sbox[j] = sbox[j], sbox[i]

    out = bytearray(len(data))
    for pos, byte in enumerate(data):
        i = (i + 1) & 0xFF
        j = (j + sbox[i]) & 0xFF
        sbox[i], sbox[j] = sbox[j], sbox[i]
        ks = sbox[(sbox[i] + sbox[j]) & 0xFF]
        out[pos] = byte ^ ks
    return bytes(out)


def _pad_or_truncate(data: bytes, size: int) -> bytes:
    if len(data) >= size:
        return data[:size]
    return data + bytes(size - len(data))


def _xtea4_encrypt_block(
    v0: int,
    v1: int,
    key: tuple[int, int, int, int],
) -> tuple[int, int]:
    """Custom 4-round big-endian XTEA lifted from VMP @0458..0766."""
    delta = 0x61C88647
    for rnd in range(4):
        s0 = (rnd * delta) & M32
        s1 = ((rnd + 1) * delta) & M32
        f0 = (((((v1 << 4) & M32) ^ (v1 >> 5)) + v1) & M32) ^ (
            (key[rnd] + s0) & M32
        )
        v0 = (v0 + f0) & M32
        f1 = (((((v0 << 4) & M32) ^ (v0 >> 5)) + v0) & M32) ^ (
            (key[3 - rnd] + s1) & M32
        )
        v1 = (v1 + f1) & M32
    return v0, v1


def sign_unlock_request(
    item_id: str,
    ts: int,
    nonce: str,
    fp_hash: str,
) -> tuple[str, str]:
    """Compute (X-Aether-Proof, X-Aether-Sig) lifted from VMP Mode 0."""
    canonical = f"{item_id}|{ts}|{nonce}|{fp_hash}".encode("utf-8")

    # 1. 64-bit proof (r2, r3) via Wasm `_m` + FNV-prime feedback
    r2 = 0x6A09E667
    r3 = 0xBB67AE85
    for idx, byte in enumerate(canonical):
        mixed_in = (((idx << 8) | byte) ^ 0x5A3C) & M32
        r2 = wasm_m(r2, mixed_in, (r3 + idx) & 7)
        r3 = (_rotl32(r3 ^ r2, 7) + (((byte + 1) * 0x01000193) & M32)) & M32

    r2 = wasm_m(r2, len(canonical), 3)
    r3 = wasm_m(r3, r2, 5)
    proof_hex = f"{r2:08x}{r3:08x}"

    # 2. Construct 48-byte binary envelope with 1-byte XOR checksum (seed 0x3D)
    item_b = item_id.encode("utf-8")
    nonce_b = nonce.encode("utf-8")
    fp_b = fp_hash.encode("utf-8")

    packet = bytearray()
    packet.extend(b"\xa7\x5e")
    packet.extend(struct.pack(">III", ts & M32, r2, r3))
    packet.append(len(item_b) & 0xFF)
    packet.extend(_pad_or_truncate(item_b, 16))
    packet.extend(_pad_or_truncate(nonce_b, 8))
    packet.extend(_pad_or_truncate(fp_b, 8))
    chk = 0x3D
    for byte in packet:
        chk ^= byte
    packet.append(chk & 0xFF)

    # 3. Derive 4-word XTEA key via Wasm `_m` and encrypt 6 x 8-byte blocks
    xtea_key = (
        wasm_m(r2, r3, 0),
        wasm_m(r2 ^ 0x9E3779B9, (r3 + 1) & M32, 1),
        wasm_m(r2 ^ 0x3C6EF372, (r3 + 2) & M32, 2),
        wasm_m(r2 ^ 0xDAA66D2B, (r3 + 3) & M32, 3),
    )
    xtea_ct = bytearray()
    for off in range(0, 48, 8):
        v0, v1 = struct.unpack_from(">II", packet, off)
        c0, c1 = _xtea4_encrypt_block(v0, v1, xtea_key)
        xtea_ct.extend(struct.pack(">II", c0, c1))

    # 4. Outer Modified RC4-drop13 stream layer + custom Base64 encoding
    rc4_key = struct.pack(
        ">4I",
        r2,
        r3,
        (r2 ^ 0x5F3759DF) & M32,
        (r3 ^ 0x9E3779B9) & M32,
    )
    sig_bytes = modified_rc4_crypt(bytes(xtea_ct), rc4_key, drop_n=13)
    sig_b64 = custom_b64_encode(sig_bytes)
    return proof_hex, sig_b64


def decrypt_ticket(ticket_cipher: str, proof_hex: str, nonce: str) -> dict[str, Any]:
    """Decrypt server `ticket_cipher` JSON lifted from VMP Mode 1."""
    raw_ct = custom_b64_decode(ticket_cipher)
    p_hi = int(proof_hex[:8], 16)
    p_lo = int(proof_hex[8:16], 16)

    nh = 0x3C6EF372
    for idx, byte in enumerate(nonce.encode("utf-8")):
        nh = wasm_m(nh, byte, (nh + idx) & 7)

    rc4_key = struct.pack(
        ">4I",
        wasm_m(p_hi, nh, 1),
        wasm_m(p_lo, nh, 4),
        (p_hi ^ nh) & M32,
        (p_lo ^ 0xA341316C) & M32,
    )
    plaintext = modified_rc4_crypt(raw_ct, rc4_key, drop_n=19)
    return json.loads(plaintext.decode("utf-8"))


def _decompress_body(raw: bytes, encoding: str | None) -> bytes:
    enc = (encoding or "").strip().lower()
    if not enc or enc == "identity":
        return raw
    if enc == "zstd":
        if zstandard is None:
            raise RuntimeError(
                "Server returned Content-Encoding: zstd, but 'zstandard' "
                "package is not installed"
            )
        dctx = zstandard.ZstdDecompressor()
        try:
            return dctx.decompress(raw)
        except zstandard.ZstdError:
            with dctx.stream_reader(raw) as reader:
                return reader.read()
    if enc == "gzip":
        return gzip.decompress(raw)
    if enc == "deflate":
        return zlib.decompress(raw)
    raise RuntimeError(f"Unsupported Content-Encoding: {enc!r}")


def _http_request(
    base_url: str,
    method: str,
    path: str,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = 15.0,
) -> tuple[int, dict[str, str], bytes]:
    parsed = urlparse(base_url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Unsupported URL scheme: {parsed.scheme!r}")
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    req_headers = {
        "User-Agent": DEFAULT_USER_AGENT,
        "Accept": "*/*",
        "Accept-Encoding": "zstd, gzip, deflate, identity",
        "Origin": f"{parsed.scheme}://{parsed.netloc}",
        "Referer": f"{parsed.scheme}://{parsed.netloc}/",
    }
    if headers:
        req_headers.update(headers)

    conn_cls = (
        http.client.HTTPSConnection
        if parsed.scheme == "https"
        else http.client.HTTPConnection
    )
    conn = conn_cls(host, port, timeout=timeout)
    try:
        conn.request(method, path, body=body, headers=req_headers)
        resp = conn.getresponse()
        raw = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        decoded = _decompress_body(raw, resp_headers.get("content-encoding"))
        return resp.status, resp_headers, decoded
    finally:
        conn.close()


def inspect_mp4_boxes(data: bytes) -> dict[str, Any]:
    """Parse top-level ISO BMFF / MP4 boxes and verify AetherVault mdat header."""
    boxes: list[tuple[str, int]] = []
    pos = 0
    total = len(data)
    while pos + 8 <= total:
        size, btype_raw = struct.unpack_from(">I4s", data, pos)
        if size < 8 or pos + size > total:
            break
        btype = btype_raw.decode("ascii", errors="replace")
        boxes.append((btype, size))
        pos += size

    mdat_marker = ""
    if any(name == "mdat" for name, _ in boxes):
        off = sum(sz for name, sz in boxes[: [n for n, _ in boxes].index("mdat")])
        mdat_payload = data[off + 8 : off + 8 + 128]
        parts = mdat_payload.split(b"|")
        if len(parts) >= 4:
            mdat_marker = b"|".join(parts[:4]).decode("ascii", errors="replace")

    return {
        "valid_box_chain": pos == total and [n for n, _ in boxes] == [
            "ftyp",
            "moov",
            "mdat",
        ],
        "boxes": boxes,
        "mdat_marker": mdat_marker,
    }


@dataclass
class SolveResult:
    item_id: str
    bootstrap_status: int
    unlock_status: int
    media_status: int
    content_encoding: str
    nonce: str
    ts: int
    proof: str
    sig: str
    title: str
    token: str
    secret_flag: str
    mp4_path: str
    mp4_bytes: int
    mp4_sha256: str
    mp4_valid: bool
    mp4_boxes: list[tuple[str, int]]
    mdat_marker: str


def solve_item(
    base_url: str,
    item_id: str,
    out_dir: Path,
    fp_hash: str = DEFAULT_FP_HASH,
) -> SolveResult:
    """Fetch a fresh challenge, sign unlock, decrypt ticket, and download MP4."""
    bs_status, _, bs_body = _http_request(base_url, "GET", "/api/v2/bootstrap")
    if bs_status != 200:
        raise RuntimeError(f"Bootstrap failed with HTTP {bs_status}: {bs_body!r}")
    bs_json = json.loads(bs_body.decode("utf-8"))
    nonce = str(bs_json["nonce"])
    ts = int(bs_json["server_ts"])

    proof, sig = sign_unlock_request(item_id, ts, nonce, fp_hash)
    req_body = json.dumps(
        {
            "item_id": item_id,
            "ts": ts,
            "nonce": nonce,
            "fp_hash": fp_hash,
        },
        separators=(",", ":"),
    ).encode("utf-8")

    unlock_status, unlock_hdrs, unlock_body = _http_request(
        base_url,
        "POST",
        "/api/v2/unlock",
        headers={
            "Content-Type": "application/json",
            "X-Aether-Proof": proof,
            "X-Aether-Sig": sig,
            "X-Aether-Ver": "2.7-vmp",
        },
        body=req_body,
    )
    if unlock_status != 200:
        raise RuntimeError(
            f"Unlock failed for {item_id!r} with HTTP {unlock_status}: "
            f"{unlock_body.decode('utf-8', errors='replace')}"
        )

    unlock_json = json.loads(unlock_body.decode("utf-8"))
    ticket = decrypt_ticket(unlock_json["ticket_cipher"], proof, nonce)
    token = str(ticket["token"])
    secret_flag = str(ticket["secret_flag"])

    media_status, _, media_body = _http_request(
        base_url,
        "GET",
        f"/media/stream/{token}.mp4",
        headers={"X-Aether-Proof": proof},
    )
    if media_status != 200:
        raise RuntimeError(
            f"Media stream download failed for {item_id!r} "
            f"with HTTP {media_status}: {media_body[:200]!r}"
        )

    out_dir.mkdir(parents=True, exist_ok=True)
    mp4_path = out_dir / f"vmp_super_{item_id}.mp4"
    mp4_path.write_bytes(media_body)

    mp4_info = inspect_mp4_boxes(media_body)
    expected_marker = f"AETHER_MP4|{item_id}|{secret_flag}|{proof}"
    mp4_valid = (
        mp4_info["valid_box_chain"] and mp4_info["mdat_marker"] == expected_marker
    )

    return SolveResult(
        item_id=item_id,
        bootstrap_status=bs_status,
        unlock_status=unlock_status,
        media_status=media_status,
        content_encoding=unlock_hdrs.get("content-encoding", "identity"),
        nonce=nonce,
        ts=ts,
        proof=proof,
        sig=sig,
        title=str(unlock_json.get("title", "")),
        token=token,
        secret_flag=secret_flag,
        mp4_path=str(mp4_path),
        mp4_bytes=len(media_body),
        mp4_sha256=hashlib.sha256(media_body).hexdigest(),
        mp4_valid=mp4_valid,
        mp4_boxes=mp4_info["boxes"],
        mdat_marker=mp4_info["mdat_marker"],
    )


def run_self_test() -> None:
    """Verify lifted algorithms bit-for-bit against captured FoxTrace evidence."""
    k_val = wasm_k(0x5EED4219, 0x7A91C3E5)
    if k_val != 2090935208:
        raise RuntimeError(f"wasm_k mismatch: got {k_val}, expected 2090935208")

    proof, sig = sign_unlock_request(
        item_id="clip_alpha",
        ts=1798285224,
        nonce="c070825ad102",
        fp_hash="8fdc20e3",
    )
    exp_proof = "fb296a37634b0732"
    exp_sig = "kAbdKgnIrtCAopMdkzap-_ek2WFvF0ZeeGlS_pKHCXRlm3uIRt8OPkGA9dBEFsUe"
    if proof != exp_proof or sig != exp_sig:
        raise RuntimeError(
            f"Mode 0 mismatch: proof={proof!r} sig={sig!r}"
        )

    ticket = decrypt_ticket(
        ticket_cipher=(
            "9bJBnJWLRcdZv8LEmPAC5KFdCdzGFoNi68ji5TDdLrm3jfUxQM1uuHKFUkO4ho9A"
            "Vl6V4hR8WYiFsnkriVO36N8OFgKmjN3ce19T54XMxOr="
        ),
        proof_hex=proof,
        nonce="c070825ad102",
    )
    if ticket != {
        "token": "7834f7e001fa680c",
        "secret_flag": "AETHER_VMP{clip_alpha_2e348df6883b}",
    }:
        raise RuntimeError(f"Mode 1 mismatch: {ticket!r}")
    print("[SELF-TEST PASS] wasm_k, Mode 0 sign, and Mode 1 decrypt match capture.")


def run_negative_controls(
    base_url: str,
    sample_token: str | None = None,
) -> list[dict[str, Any]]:
    """Verify server rejects unsigned and tampered unlock/media requests."""
    results: list[dict[str, Any]] = []
    bs_status, _, bs_body = _http_request(base_url, "GET", "/api/v2/bootstrap")
    if bs_status != 200:
        raise RuntimeError(f"Bootstrap failed for negative test: HTTP {bs_status}")
    bs = json.loads(bs_body.decode("utf-8"))
    nonce = str(bs["nonce"])
    ts = int(bs["server_ts"])

    body = json.dumps(
        {
            "item_id": "vault_x91",
            "ts": ts,
            "nonce": nonce,
            "fp_hash": DEFAULT_FP_HASH,
        },
        separators=(",", ":"),
    ).encode("utf-8")

    # Case 1: Unsigned POST /api/v2/unlock
    st1, _, b1 = _http_request(
        base_url,
        "POST",
        "/api/v2/unlock",
        headers={"Content-Type": "application/json"},
        body=body,
    )
    results.append(
        {
            "case": "unsigned_unlock",
            "status": st1,
            "body": b1.decode("utf-8", errors="replace"),
        }
    )

    # Case 2: Tampered X-Aether-Sig (flipped 1 char on a valid signature)
    proof, sig = sign_unlock_request("vault_x91", ts, nonce, DEFAULT_FP_HASH)
    bad_char = "A" if sig[0] != "A" else "B"
    bad_sig = bad_char + sig[1:]
    st2, _, b2 = _http_request(
        base_url,
        "POST",
        "/api/v2/unlock",
        headers={
            "Content-Type": "application/json",
            "X-Aether-Proof": proof,
            "X-Aether-Sig": bad_sig,
            "X-Aether-Ver": "2.7-vmp",
        },
        body=body,
    )
    results.append(
        {
            "case": "tampered_sig_unlock",
            "status": st2,
            "body": b2.decode("utf-8", errors="replace"),
        }
    )

    # Case 3: Valid media token with wrong X-Aether-Proof header
    if sample_token:
        st3, _, b3 = _http_request(
            base_url,
            "GET",
            f"/media/stream/{sample_token}.mp4",
            headers={"X-Aether-Proof": "0000000000000000"},
        )
        results.append(
            {
                "case": "tampered_proof_media",
                "status": st3,
                "body": b3.decode("utf-8", errors="replace"),
            }
        )

    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Standalone AetherVault VMP protocol solver."
    )
    parser.add_argument(
        "items",
        nargs="*",
        default=list(DEFAULT_ITEMS),
        help="Item IDs to unlock and download (default: vault_x91 vault_k42 vault_z07)",
    )
    parser.add_argument(
        "--base-url",
        default="http://127.0.0.1:18990",
        help="Target server base URL (default: http://127.0.0.1:18990)",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=DEFAULT_OUT_DIR,
        help="Output directory for downloaded MP4 files",
    )
    parser.add_argument(
        "--fp-hash",
        default=DEFAULT_FP_HASH,
        help="8-char hex client fingerprint hash",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run offline cryptographic self-test against captured vector",
    )
    parser.add_argument(
        "--negative-test",
        action="store_true",
        help="Also verify server rejects unsigned and tampered requests",
    )
    args = parser.parse_args(argv)

    if args.self_test:
        run_self_test()

    solved: list[SolveResult] = []
    for item_id in args.items:
        res = solve_item(
            base_url=args.base_url,
            item_id=item_id,
            out_dir=args.out_dir,
            fp_hash=args.fp_hash,
        )
        solved.append(res)
        print(
            f"[OK] item={res.item_id} "
            f"bootstrap={res.bootstrap_status} unlock={res.unlock_status} "
            f"media={res.media_status} enc={res.content_encoding}\n"
            f"     title={res.title!r} token={res.token} "
            f"secret_flag={res.secret_flag}\n"
            f"     proof={res.proof} sig={res.sig}\n"
            f"     file={res.mp4_path} size={res.mp4_bytes}B "
            f"sha256={res.mp4_sha256}\n"
            f"     mp4_valid={res.mp4_valid} boxes={res.mp4_boxes} "
            f"mdat={res.mdat_marker!r}"
        )

    if args.negative_test:
        sample_tok = solved[0].token if solved else None
        neg = run_negative_controls(args.base_url, sample_token=sample_tok)
        print("\n=== NEGATIVE CONTROLS ===")
        for entry in neg:
            print(
                f"[NEG] case={entry['case']} status={entry['status']} "
                f"body={entry['body']}"
            )
            if entry["status"] < 400:
                print(
                    f"[FAIL] Expected 4xx rejection for {entry['case']}",
                    file=sys.stderr,
                )
                return 2

    if any(not r.mp4_valid for r in solved):
        print(
            "[FAIL] One or more downloaded MP4 files failed validation",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
