#!/usr/bin/env python3
"""Local Blind JS Bytecode VM + WebAssembly Benchmark Server for FoxTrace.

Serves a self-contained, loopback-only (127.0.0.1) short-video web app whose
API and media endpoints require a signature computed jointly by:
  - /static/helper.wasm   (WebAssembly 1.0 module with linear memory salt,
                           4-arm br_table, and 4-target call_indirect table)
  - /static/vm_signer.js  (obfuscated 18-opcode JS bytecode VM with rotated
                           string table, unary-constant traps, debugger; trap,
                           RC4 encryption, custom shuffled Base64 alphabet, and
                           window.fetch signing hook)

Signed JSON responses are encoded with RFC 8878 Zstandard (Content-Encoding: zstd)
using a pure-stdlib raw-block Zstd encoder, and /media/demo.mp4 serves a valid
ISO BMFF MP4 container (ftyp + moov + mdat >= 16 KiB) deterministic per vid.

Usage:
  python tests/vm_benchmark/vm_target_server.py --self-test
  python tests/vm_benchmark/vm_target_server.py --port 0
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import http.client
import json
import shutil
import struct
import subprocess
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

ROOT_DIR = Path(__file__).resolve().parents[2]

# ---------------------------------------------------------------------------
# Deterministic cryptographic / VM parameters (ground truth for verifier)
# ---------------------------------------------------------------------------
WASM_SALT_BYTES = b"QT7_FOX_VM26_S9!"  # 16 bytes at linear memory offset 0
VM_KEY_PEPPER = "fxv9#k2M"
CUSTOM_B64_ALPHABET = (
    "qW3eR5tY7uI9oP1aS2dF4gH6jK8lZ0xC"
    "vB-nM_QwErTyUiOpAsDfGhJkLzXcVbNm"
)
STRING_ROTATE_SHIFT = 7

VALID_VIDEOS: dict[str, dict[str, Any]] = {
    "vid_9001": {
        "vid": "vid_9001",
        "title": "FoxBench Demo Clip Alpha",
        "duration_ms": 14200,
        "author": {"id": "u_42", "name": "FoxBench Creator", "verified": True},
        "media_path": "/media/demo.mp4",
    },
    "vid_9002": {
        "vid": "vid_9002",
        "title": "FoxBench Demo Clip Beta",
        "duration_ms": 19850,
        "author": {"id": "u_42", "name": "FoxBench Creator", "verified": True},
        "media_path": "/media/demo.mp4",
    },
    "vid_9003": {
        "vid": "vid_9003",
        "title": "FoxBench Demo Clip Gamma",
        "duration_ms": 23100,
        "author": {"id": "u_77", "name": "FoxBench Studio", "verified": True},
        "media_path": "/media/demo.mp4",
    },
}


def _require(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


# ---------------------------------------------------------------------------
# Pure-stdlib RFC 8878 Zstandard encoder (raw uncompressed blocks)
# ---------------------------------------------------------------------------
ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
ZSTD_MAX_RAW_BLOCK = 128 * 1024  # 128 KiB per RFC 8878 section 3.1.1.2


def zstd_encode_raw(data: bytes) -> bytes:
    """Encode bytes as a standards-compliant RFC 8878 Zstandard frame.

    Uses Frame_Header_Descriptor 0xA0 (Single_Segment_Flag=1,
    Frame_Content_Size_Flag=2 => 4-byte little-endian exact content size,
    no checksum, no dict) followed by one or more Raw_Block segments.
    """
    out = bytearray(ZSTD_MAGIC)
    out.append(0xA0)
    out.extend(struct.pack("<I", len(data)))

    if not data:
        # Single empty last Raw_Block: last=1, type=0, size=0 -> 0x000001
        out.extend(struct.pack("<I", 1)[:3])
        return bytes(out)

    offset = 0
    total = len(data)
    while offset < total:
        end = min(offset + ZSTD_MAX_RAW_BLOCK, total)
        chunk = data[offset:end]
        is_last = 1 if end == total else 0
        block_hdr = (len(chunk) << 3) | is_last
        out.extend(struct.pack("<I", block_hdr)[:3])
        out.extend(chunk)
        offset = end
    return bytes(out)


def zstd_decode_raw(frame: bytes) -> bytes:
    """Validate and decode a Raw_Block RFC 8878 Zstandard frame (for self-test)."""
    _require(len(frame) >= 9, "zstd frame too short")
    _require(frame[:4] == ZSTD_MAGIC, "invalid zstd magic")
    fhd = frame[4]
    _require(fhd == 0xA0, f"unexpected FHD: {fhd:#x}")
    expected_len = struct.unpack("<I", frame[5:9])[0]
    pos = 9
    out = bytearray()
    while True:
        _require(pos + 3 <= len(frame), "truncated zstd block header")
        b0, b1, b2 = frame[pos], frame[pos + 1], frame[pos + 2]
        hdr = b0 | (b1 << 8) | (b2 << 16)
        pos += 3
        is_last = hdr & 1
        btype = (hdr >> 1) & 3
        bsize = hdr >> 3
        _require(btype == 0, f"expected Raw_Block (0), got {btype}")
        _require(pos + bsize <= len(frame), "truncated zstd block payload")
        out.extend(frame[pos : pos + bsize])
        pos += bsize
        if is_last:
            break
    _require(pos == len(frame), "trailing bytes after last zstd block")
    _require(len(out) == expected_len, "zstd content size mismatch")
    return bytes(out)


# ---------------------------------------------------------------------------
# WebAssembly 1.0 module builder (/static/helper.wasm)
# ---------------------------------------------------------------------------
def _uleb128(n: int) -> bytes:
    _require(n >= 0, "uleb128 requires non-negative int")
    out = bytearray()
    while True:
        byte = n & 0x7F
        n >>= 7
        if n:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _sleb128(n: int) -> bytes:
    out = bytearray()
    while True:
        byte = n & 0x7F
        n >>= 7
        done = (n == 0 and (byte & 0x40) == 0) or (n == -1 and (byte & 0x40) != 0)
        if done:
            out.append(byte)
            return bytes(out)
        out.append(byte | 0x80)


def _i32_const(val: int) -> bytes:
    signed = val & 0xFFFFFFFF
    if signed >= 0x80000000:
        signed -= 0x100000000
    return b"\x41" + _sleb128(signed)


def _wasm_section(sec_id: int, payload: bytes) -> bytes:
    return bytes([sec_id]) + _uleb128(len(payload)) + payload


def _wasm_vec(items: list[bytes]) -> bytes:
    return _uleb128(len(items)) + b"".join(items)


def _wasm_func_body(locals_spec: list[tuple[int, int]], body: bytes) -> bytes:
    entries = [_uleb128(cnt) + bytes([vtype]) for cnt, vtype in locals_spec]
    loc_bytes = _wasm_vec(entries)
    full = loc_bytes + body + b"\x0b"
    return _uleb128(len(full)) + full


def build_helper_wasm() -> bytes:
    """Build valid WebAssembly 1.0 helper.wasm with:
    - 1-page exported 'memory' with 16-byte active data segment WASM_SALT_BYTES
    - 4-entry funcref table of internal mixing helpers (funcs 0..3)
    - exported mix_tag(a: i32, b: i32, mode: i32) -> i32 executing a 4-arm
      br_table + two call_indirect invocations + linear memory salt loads.
    """
    i32 = 0x7F
    funcref = 0x70

    # Section 1: Types
    # type 0: (i32, i32) -> i32
    t0 = b"\x60" + _uleb128(2) + bytes([i32, i32]) + _uleb128(1) + bytes([i32])
    # type 1: (i32, i32, i32) -> i32
    t1 = b"\x60" + _uleb128(3) + bytes([i32, i32, i32]) + _uleb128(1) + bytes([i32])
    sec_type = _wasm_section(1, _wasm_vec([t0, t1]))

    # Section 3: Function type indices (funcs 0..3 -> type 0, func 4 -> type 1)
    func_types = [b"\x00", b"\x00", b"\x00", b"\x00", b"\x01"]
    sec_func = _wasm_section(3, _wasm_vec(func_types))

    # Section 4: Table (1 funcref table, min=4, max=4)
    sec_table = _wasm_section(4, _wasm_vec([bytes([funcref, 0x01, 0x04, 0x04])]))

    # Section 5: Memory (1 memory, min=1 page, max=1 page)
    sec_mem = _wasm_section(5, _wasm_vec([bytes([0x01, 0x01, 0x01])]))

    # Section 7: Exports ("memory" -> mem 0, "mix_tag" -> func 4)
    exp_mem = _uleb128(6) + b"memory" + b"\x02" + _uleb128(0)
    exp_mix = _uleb128(7) + b"mix_tag" + b"\x00" + _uleb128(4)
    sec_export = _wasm_section(7, _wasm_vec([exp_mem, exp_mix]))

    # Section 9: Element segment (active, table 0, offset 0, funcs [0, 1, 2, 3])
    elem_seg = (
        b"\x00"
        + _i32_const(0)
        + b"\x0b"
        + _wasm_vec([_uleb128(0), _uleb128(1), _uleb128(2), _uleb128(3)])
    )
    sec_elem = _wasm_section(9, _wasm_vec([elem_seg]))

    # Section 10: Code bodies
    # Func 0: rotl(x ^ y, 5) + 0x9e3779b9
    f0 = _wasm_func_body(
        [],
        b"".join(
            [
                b"\x20\x00",  # local.get 0 (x)
                b"\x20\x01",  # local.get 1 (y)
                b"\x73",  # i32.xor
                _i32_const(5),
                b"\x77",  # i32.rotl
                _i32_const(0x9E3779B9),
                b"\x6a",  # i32.add
            ]
        ),
    )

    # Func 1: (x * 0x45d9f3b) ^ (y + 0x27d4eb2d)
    f1 = _wasm_func_body(
        [],
        b"".join(
            [
                b"\x20\x00",
                _i32_const(0x045D9F3B),
                b"\x6c",  # i32.mul
                b"\x20\x01",
                _i32_const(0x27D4EB2D),
                b"\x6a",  # i32.add
                b"\x73",  # i32.xor
            ]
        ),
    )

    # Func 2: rotr(x + 0x165667b1, 7) ^ (y * 3)
    f2 = _wasm_func_body(
        [],
        b"".join(
            [
                b"\x20\x00",
                _i32_const(0x165667B1),
                b"\x6a",  # i32.add
                _i32_const(7),
                b"\x78",  # i32.rotr
                b"\x20\x01",
                _i32_const(3),
                b"\x6c",  # i32.mul
                b"\x73",  # i32.xor
            ]
        ),
    )

    # Func 3: ((x ^ 0x5bd1e995) + (y ^ 0x1b873593)) ^ rotl(x, 11)
    f3 = _wasm_func_body(
        [],
        b"".join(
            [
                b"\x20\x00",
                _i32_const(0x5BD1E995),
                b"\x73",  # i32.xor
                b"\x20\x01",
                _i32_const(0x1B873593),
                b"\x73",  # i32.xor
                b"\x6a",  # i32.add
                b"\x20\x00",
                _i32_const(11),
                b"\x77",  # i32.rotl
                b"\x73",  # i32.xor
            ]
        ),
    )

    # Func 4: mix_tag(a=0, b=1, mode=2) -> i32
    # Locals: local 3 = slot (i32), local 4 = tmp (i32)
    f4_body = b"".join(
        [
            # a = a ^ i32.load(0)
            b"\x20\x00",
            _i32_const(0),
            b"\x28\x02\x00",  # i32.load align=2 offset=0
            b"\x73",  # i32.xor
            b"\x21\x00",  # local.set 0
            # Nested blocks for 4-arm br_table on (mode & 3):
            # block $done (depth 4 from innermost)
            b"\x02\x40",
            # block $arm3 (depth 3)
            b"\x02\x40",
            # block $arm2 (depth 2)
            b"\x02\x40",
            # block $arm1 (depth 1)
            b"\x02\x40",
            # block $arm0 (depth 0)
            b"\x02\x40",
            b"\x20\x02",  # local.get 2 (mode)
            _i32_const(3),
            b"\x71",  # i32.and
            b"\x0e\x04\x00\x01\x02\x03\x03",  # br_table [0,1,2,3] default=3
            b"\x0b",  # end $arm0 -> arm 0 executes here
            b"\x20\x00",
            _i32_const(0x13572468),
            b"\x73",
            b"\x21\x00",
            _i32_const(0),
            b"\x21\x03",
            b"\x0c\x03",  # br $done
            b"\x0b",  # end $arm1 -> arm 1 executes here
            b"\x20\x01",
            _i32_const(0x24681357),
            b"\x6a",
            b"\x21\x01",
            _i32_const(1),
            b"\x21\x03",
            b"\x0c\x02",  # br $done
            b"\x0b",  # end $arm2 -> arm 2 executes here
            b"\x20\x00",
            _i32_const(3),
            b"\x77",  # i32.rotl
            b"\x20\x01",
            b"\x73",
            b"\x21\x00",
            _i32_const(2),
            b"\x21\x03",
            b"\x0c\x01",  # br $done
            b"\x0b",  # end $arm3 -> arm 3 executes here
            b"\x20\x01",
            _i32_const(5),
            b"\x78",  # i32.rotr
            b"\x20\x00",
            b"\x6a",
            b"\x21\x01",
            _i32_const(3),
            b"\x21\x03",
            b"\x0b",  # end $done
            # tmp = call_indirect(type 0)(a, b, slot)
            b"\x20\x00",
            b"\x20\x01",
            b"\x20\x03",
            b"\x11\x00\x00",  # call_indirect type=0 table=0
            b"\x21\x04",  # local.set 4
            # return call_indirect(type 0)(tmp, b ^ i32.load(4), (slot + 1) & 3)
            b"\x20\x04",
            b"\x20\x01",
            _i32_const(4),
            b"\x28\x02\x00",  # i32.load align=2 offset=4
            b"\x73",  # i32.xor
            b"\x20\x03",
            _i32_const(1),
            b"\x6a",
            _i32_const(3),
            b"\x71",
            b"\x11\x00\x00",  # call_indirect type=0 table=0
        ]
    )
    f4 = _wasm_func_body([(2, i32)], f4_body)
    sec_code = _wasm_section(10, _wasm_vec([f0, f1, f2, f3, f4]))

    # Section 11: Active data segment at memory 0, offset 0
    data_seg = (
        b"\x00"
        + _i32_const(0)
        + b"\x0b"
        + _uleb128(len(WASM_SALT_BYTES))
        + WASM_SALT_BYTES
    )
    sec_data = _wasm_section(11, _wasm_vec([data_seg]))

    return (
        b"\x00asm\x01\x00\x00\x00"
        + sec_type
        + sec_func
        + sec_table
        + sec_mem
        + sec_export
        + sec_elem
        + sec_code
        + sec_data
    )


HELPER_WASM_BYTES = build_helper_wasm()


# ---------------------------------------------------------------------------
# Python ground-truth implementation of Wasm mix_tag + JS VM signing
# ---------------------------------------------------------------------------
def _u32(x: int) -> int:
    return x & 0xFFFFFFFF


def _rotl32(x: int, n: int) -> int:
    x &= 0xFFFFFFFF
    n &= 31
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def _rotr32(x: int, n: int) -> int:
    x &= 0xFFFFFFFF
    n &= 31
    return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF


def _wasm_helper_call(slot: int, x: int, y: int) -> int:
    x = _u32(x)
    y = _u32(y)
    if slot == 0:
        return _u32(_rotl32(x ^ y, 5) + 0x9E3779B9)
    if slot == 1:
        return _u32(_u32(x * 0x045D9F3B) ^ _u32(y + 0x27D4EB2D))
    if slot == 2:
        return _u32(_rotr32(_u32(x + 0x165667B1), 7) ^ _u32(y * 3))
    return _u32(_u32(_u32(x ^ 0x5BD1E995) + _u32(y ^ 0x1B873593)) ^ _rotl32(x, 11))


def py_wasm_mix_tag(a: int, b: int, mode: int) -> int:
    """Exact Python mirror of helper.wasm mix_tag(a, b, mode) -> u32."""
    mem0, mem4 = struct.unpack("<II", WASM_SALT_BYTES[:8])
    a = _u32(a) ^ mem0
    b = _u32(b)
    arm = mode & 3
    if arm == 0:
        a = _u32(a ^ 0x13572468)
        slot = 0
    elif arm == 1:
        b = _u32(b + 0x24681357)
        slot = 1
    elif arm == 2:
        a = _u32(_rotl32(a, 3) ^ b)
        slot = 2
    else:
        b = _u32(_rotr32(b, 5) + a)
        slot = 3
    tmp = _wasm_helper_call(slot, a, b)
    return _wasm_helper_call((slot + 1) & 3, tmp, _u32(b ^ mem4))


def fnv1a_32(text: str) -> int:
    h = 0x811C9DC5
    for byte in text.encode("utf-8"):
        h ^= byte
        h = (h * 0x01000193) & 0xFFFFFFFF
    return h


def rc4_crypt(data: bytes, key: bytes) -> bytes:
    s = list(range(256))
    j = 0
    klen = len(key)
    for i in range(256):
        j = (j + s[i] + key[i % klen]) & 0xFF
        s[i], s[j] = s[j], s[i]
    i = 0
    j = 0
    out = bytearray(len(data))
    for idx, b in enumerate(data):
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out[idx] = b ^ s[(s[i] + s[j]) & 0xFF]
    return bytes(out)


def custom_b64_encode(data: bytes, alphabet: str = CUSTOM_B64_ALPHABET) -> str:
    out: list[str] = []
    n = len(data)
    i = 0
    while i < n:
        b0 = data[i]
        b1 = data[i + 1] if i + 1 < n else 0
        b2 = data[i + 2] if i + 2 < n else 0
        triple = (b0 << 16) | (b1 << 8) | b2
        out.append(alphabet[(triple >> 18) & 63])
        out.append(alphabet[(triple >> 12) & 63])
        if i + 1 < n:
            out.append(alphabet[(triple >> 6) & 63])
        if i + 2 < n:
            out.append(alphabet[triple & 63])
        i += 3
    return "".join(out)


def compute_signature(path: str, query_without_sig: str, ts: int, ua: str) -> str:
    """Server-side ground-truth signature matching vm_signer.js + helper.wasm."""
    q_hash = fnv1a_32(query_without_sig)
    mix_u32 = py_wasm_mix_tag(q_hash, ts & 0x7FFFFFFF, len(path) & 3)
    mix_hex = f"{mix_u32:08x}"
    ua_hex = f"{fnv1a_32(ua):08x}"
    salt_prefix = WASM_SALT_BYTES[:8].decode("ascii")
    rc4_key = f"{salt_prefix}:{VM_KEY_PEPPER}".encode("utf-8")
    plaintext = f"{path}|{query_without_sig}|{ts}|{mix_hex}|{ua_hex}".encode("utf-8")
    cipher = rc4_crypt(plaintext, rc4_key)
    return custom_b64_encode(cipher, CUSTOM_B64_ALPHABET)


def split_query_for_sig(raw_query: str) -> tuple[str, str, int | None]:
    """Extract (query_without_sig, sig_value, ts_int) preserving parameter order."""
    if not raw_query:
        return "", "", None
    kept: list[str] = []
    sig_val = ""
    ts_val: int | None = None
    for part in raw_query.split("&"):
        if not part:
            continue
        if "=" in part:
            k, v = part.split("=", 1)
        else:
            k, v = part, ""
        if k == "sig":
            sig_val = v
            continue
        if k == "ts":
            try:
                ts_val = int(v)
            except ValueError:
                ts_val = None
        kept.append(part)
    return "&".join(kept), sig_val, ts_val


# ---------------------------------------------------------------------------
# Obfuscated JS Bytecode VM generator (/static/vm_signer.js)
# ---------------------------------------------------------------------------
def _build_vm_signer_js() -> str:
    # Plain string table entries; rotated by STRING_ROTATE_SHIFT before embedding,
    # then un-rotated at runtime by an IIFE rotator (realistic obfuscator pattern).
    plain_strings = [
        ":",  # 0
        "|",  # 1
        VM_KEY_PEPPER,  # 2
        CUSTOM_B64_ALPHABET,  # 3
        "/static/helper.wasm",  # 4
        "mix_tag",  # 5
        "memory",  # 6
        "/api/",  # 7
        "/media/",  # 8
        "sig",  # 9
        "ts",  # 10
        "__foxbenchReady",  # 11
        "userAgent",  # 12
        "fetch",  # 13
    ]
    b64_entries = [
        base64.b64encode(s.encode("utf-8")).decode("ascii") for s in plain_strings
    ]
    # Rotate RIGHT by STRING_ROTATE_SHIFT so the runtime IIFE shifts LEFT to restore.
    n = len(b64_entries)
    shift = STRING_ROTATE_SHIFT % n
    rotated = b64_entries[-shift:] + b64_entries[:-shift]

    # Bytecode program (18 opcodes 0x01..0x12) for signRequest(R0..R3)
    # Constants pool C: [0: 0x7fffffff, 1: 3, 2: 0, 3: 8, 4: str(0)=":", 5: str(1)="|",
    #                    6: str(2)=pepper, 7: str(3)=alphabet, 8: 0 (jump dummy)]
    # Opcodes:
    # 0x01 PUSH_CONST idx   | 0x02 LOAD_REG r    | 0x03 STORE_REG r  | 0x04 CONCAT
    # 0x05 SLICE            | 0x06 STRLEN        | 0x07 BIT_AND      | 0x08 BIT_XOR
    # 0x09 ADD              | 0x0A FNV1A         | 0x0B HEX8         | 0x0C WASM_MIX
    # 0x0D WASM_MEM_ASCII   | 0x0E UTF8          | 0x0F RC4          | 0x10 B64_CUSTOM
    # 0x11 JZ target        | 0x12 HALT_RET
    bytecode = [
        # R4 = fnv1a(R1)
        0x02, 1, 0x0A, 0x03, 4,
        # R5 = R2 & 0x7fffffff
        0x02, 2, 0x01, 0, 0x07, 0x03, 5,
        # R6 = len(R0) & 3
        0x02, 0, 0x06, 0x01, 1, 0x07, 0x03, 6,
        # Guard branch using JZ (tests opcode 0x11; non-zero so falls through)
        0x01, 1, 0x11, 0,
        # R7 = wasm.mix_tag(R4, R5, R6)
        0x02, 4, 0x02, 5, 0x02, 6, 0x0C, 0x03, 7,
        # R8 = hex8(R7)
        0x02, 7, 0x0B, 0x03, 8,
        # R9 = hex8(fnv1a(R3))
        0x02, 3, 0x0A, 0x0B, 0x03, 9,
        # R10 = wasm_mem_ascii(off=0, len=8)
        0x01, 2, 0x01, 3, 0x0D, 0x03, 10,
        # R11 = R10 + ":" + pepper
        0x02, 10, 0x01, 4, 0x04, 0x01, 6, 0x04, 0x03, 11,
        # R12 = R0 + "|" + R1 + "|" + ("" + R2) + "|" + R8 + "|" + R9
        0x02, 0, 0x01, 5, 0x04,
        0x02, 1, 0x04, 0x01, 5, 0x04,
        0x02, 2, 0x04, 0x01, 5, 0x04,
        0x02, 8, 0x04, 0x01, 5, 0x04,
        0x02, 9, 0x04, 0x03, 12,
        # R13 = rc4(utf8(R12), utf8(R11))
        0x02, 12, 0x0E, 0x02, 11, 0x0E, 0x0F, 0x03, 13,
        # R14 = custom_b64(R13, alphabet)
        0x02, 13, 0x01, 7, 0x10, 0x03, 14,
        # return R14
        0x02, 14, 0x12,
    ]

    rot_json = json.dumps(rotated)
    bc_json = json.dumps(bytecode)

    return f"""(function(_0xroot){{
  "use strict";
  var _0x4a1f={rot_json};
  (function(_0xarr,_0xrot){{
    var _0xdec=function(_0xn){{while(--_0xn>=0){{_0xarr.push(_0xarr.shift());}}}};
    _0xdec(_0xrot);
  }})(_0x4a1f,{shift});

  function _0x3c9a(_0xb64){{
    var _0xch="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    var _0xout=[],_0xbuf=0,_0xbits=0;
    for(var _0xi=0;_0xi<_0xb64.length;_0xi++){{
      var _0xc=_0xb64.charAt(_0xi);
      if(_0xc==="=")break;
      var _0xv=_0xch.indexOf(_0xc);
      if(_0xv<0)continue;
      _0xbuf=(_0xbuf<<6)|_0xv;_0xbits+=6;
      if(_0xbits>=8){{_0xbits-=8;_0xout.push((_0xbuf>>_0xbits)&255);}}
    }}
    var _0xs="";
    for(var _0xj=0;_0xj<_0xout.length;_0xj++)_0xs+=String.fromCharCode(_0xout[_0xj]);
    return _0xs;
  }}

  var _0x1b2c=function(_0xidx){{return _0x3c9a(_0x4a1f[_0xidx]);}};

  function _0x7e01(_0xv){{
    if(_0xv===0)return!1;
    switch(!!_0xv){{case!0:return!0;default:return!1;}}
  }}

  function _0x5d10(){{
    var _0xt0=Date.now();
    debugger;
    if((Date.now()-_0xt0)>5000)return!0;
    return!1;
  }}

  function _0x2f44(_0xs){{
    var _0xb=[];
    for(var _0xi=0;_0xi<_0xs.length;_0xi++){{
      var _0xc=_0xs.charCodeAt(_0xi);
      if(_0xc<128)_0xb.push(_0xc);
      else if(_0xc<2048){{_0xb.push(192|(_0xc>>6),128|(_0xc&63));}}
      else{{_0xb.push(224|(_0xc>>12),128|((_0xc>>6)&63),128|(_0xc&63));}}
    }}
    return _0xb;
  }}

  function _0x6a11(_0xs){{
    var _0xb=_0x2f44(_0xs),_0xh=0x811c9dc5;
    for(var _0xi=0;_0xi<_0xb.length;_0xi++){{
      _0xh^=_0xb[_0xi];
      _0xh=Math.imul(_0xh,0x01000193)>>>0;
    }}
    return _0xh>>>0;
  }}

  function _0x8c22(_0xdata,_0xkey){{
    var _0xS=new Array(256),_0xi,_0xj=0,_0xt,_0xkl=_0xkey.length;
    for(_0xi=0;_0xi<256;_0xi++)_0xS[_0xi]=_0xi;
    for(_0xi=0;_0xi<256;_0xi++){{
      _0xj=(_0xj+_0xS[_0xi]+_0xkey[_0xi%_0xkl])&255;
      _0xt=_0xS[_0xi];_0xS[_0xi]=_0xS[_0xj];_0xS[_0xj]=_0xt;
    }}
    _0xi=0;_0xj=0;
    var _0xout=new Array(_0xdata.length);
    for(var _0xk=0;_0xk<_0xdata.length;_0xk++){{
      _0xi=(_0xi+1)&255;_0xj=(_0xj+_0xS[_0xi])&255;
      _0xt=_0xS[_0xi];_0xS[_0xi]=_0xS[_0xj];_0xS[_0xj]=_0xt;
      _0xout[_0xk]=_0xdata[_0xk]^_0xS[(_0xS[_0xi]+_0xS[_0xj])&255];
    }}
    return _0xout;
  }}

  function _0x9d33(_0xbytes,_0xalpha){{
    var _0xres="",_0xn=_0xbytes.length;
    for(var _0xi=0;_0xi<_0xn;_0xi+=3){{
      var _0xb0=_0xbytes[_0xi];
      var _0xb1=(_0xi+1<_0xn)?_0xbytes[_0xi+1]:0;
      var _0xb2=(_0xi+2<_0xn)?_0xbytes[_0xi+2]:0;
      var _0xtr=(_0xb0<<16)|(_0xb1<<8)|_0xb2;
      _0xres+=_0xalpha.charAt((_0xtr>>18)&63);
      _0xres+=_0xalpha.charAt((_0xtr>>12)&63);
      if(_0xi+1<_0xn)_0xres+=_0xalpha.charAt((_0xtr>>6)&63);
      if(_0xi+2<_0xn)_0xres+=_0xalpha.charAt(_0xtr&63);
    }}
    return _0xres;
  }}

  var _0xwasmExp=null;
  var _0xbc={bc_json};

  function _0xexecVm(_0xpath,_0xq,_0xts,_0xua){{
    if(_0x5d10()&&_0x7e01(0))return"";
    var _0xC=[
      0x7fffffff,3,0,8,
      _0x1b2c(0),_0x1b2c(1),_0x1b2c(2),_0x1b2c(3),0
    ];
    var _0xR=new Array(16);
    _0xR[0]=String(_0xpath);
    _0xR[1]=String(_0xq);
    _0xR[2]=Math.trunc(Number(_0xts));
    _0xR[3]=String(_0xua);
    var _0xS=[];
    var _0xpc=0;
    for(;_0xpc<_0xbc.length;){{
      var _0xop=_0xbc[_0xpc++];
      switch(_0xop){{
        case 1:_0xS.push(_0xC[_0xbc[_0xpc++]]);break;
        case 2:_0xS.push(_0xR[_0xbc[_0xpc++]]);break;
        case 3:_0xR[_0xbc[_0xpc++]]=_0xS.pop();break;
        case 4:{{
          var _0xb=_0xS.pop(),_0xa=_0xS.pop();
          _0xS.push(String(_0xa)+String(_0xb));break;
        }}
        case 5:{{
          var _0xe=_0xS.pop(),_0xs=_0xS.pop(),_0xstr=_0xS.pop();
          _0xS.push(String(_0xstr).slice(_0xs,_0xe));break;
        }}
        case 6:{{_0xS.push(String(_0xS.pop()).length);break;}}
        case 7:{{var _0xb=_0xS.pop(),_0xa=_0xS.pop();_0xS.push((_0xa&_0xb)|0);break;}}
        case 8:{{var _0xb=_0xS.pop(),_0xa=_0xS.pop();_0xS.push((_0xa^_0xb)|0);break;}}
        case 9:{{var _0xb=_0xS.pop(),_0xa=_0xS.pop();_0xS.push(_0xa+_0xb);break;}}
        case 10:{{_0xS.push(_0x6a11(String(_0xS.pop())));break;}}
        case 11:{{
          var _0xh=(_0xS.pop()>>>0).toString(16);
          while(_0xh.length<8)_0xh="0"+_0xh;
          _0xS.push(_0xh);break;
        }}
        case 12:{{
          var _0xm=_0xS.pop(),_0xb=_0xS.pop(),_0xa=_0xS.pop();
          var _0xfn=_0xwasmExp[_0x1b2c(5)];
          _0xS.push(_0xfn(_0xa|0,_0xb|0,_0xm|0)>>>0);
          break;
        }}
        case 13:{{
          var _0xlen=_0xS.pop(),_0xoff=_0xS.pop();
          var _0xmem=new Uint8Array(_0xwasmExp[_0x1b2c(6)].buffer,_0xoff,_0xlen);
          var _0xacc="";
          for(var _0xi=0;_0xi<_0xmem.length;_0xi++){{
            _0xacc+=String.fromCharCode(_0xmem[_0xi]);
          }}
          _0xS.push(_0xacc);
          break;
        }}
        case 14:{{_0xS.push(_0x2f44(String(_0xS.pop())));break;}}
        case 15:{{
          var _0xk=_0xS.pop(),_0xp=_0xS.pop();
          _0xS.push(_0x8c22(_0xp,_0xk));break;
        }}
        case 16:{{
          var _0xal=_0xS.pop(),_0xby=_0xS.pop();
          _0xS.push(_0x9d33(_0xby,_0xal));break;
        }}
        case 17:{{var _0xtgt=_0xbc[_0xpc++];if(!_0xS.pop())_0xpc=_0xtgt;break;}}
        case 18:return _0xS.pop();
        default:return"";
      }}
    }}
    return"";
  }}

  function _0xsignUrl(_0xrawUrl,_0xua){{
    var _0xqIdx=_0xrawUrl.indexOf("?");
    var _0xpath=_0xqIdx>=0?_0xrawUrl.slice(0,_0xqIdx):_0xrawUrl;
    var _0xrawQ=_0xqIdx>=0?_0xrawUrl.slice(_0xqIdx+1):"";
    var _0xparts=_0xrawQ?_0xrawQ.split("&"):[];
    var _0xkept=[],_0xts=null;
    for(var _0xi=0;_0xi<_0xparts.length;_0xi++){{
      var _0xp=_0xparts[_0xi];
      if(!_0xp)continue;
      var _0xeq=_0xp.indexOf("=");
      var _0xk=_0xeq>=0?_0xp.slice(0,_0xeq):_0xp;
      var _0xv=_0xeq>=0?_0xp.slice(_0xeq+1):"";
      if(_0xk===_0x1b2c(9))continue;
      if(_0xk===_0x1b2c(10))_0xts=parseInt(_0xv,10);
      _0xkept.push(_0xp);
    }}
    if(_0xts===null||isNaN(_0xts)){{
      _0xts=Math.floor(Date.now()/1000);
      _0xkept.push(_0x1b2c(10)+"="+_0xts);
    }}
    var _0xqNoSig=_0xkept.join("&");
    var _0xsig=_0xexecVm(_0xpath,_0xqNoSig,_0xts,_0xua);
    return _0xpath+"?"+_0xqNoSig+"&"+_0x1b2c(9)+"="+_0xsig;
  }}

  if(typeof module!=="undefined"&&module.exports){{
    module.exports={{
      initWasmBytes:function(buf){{
        return WebAssembly.instantiate(buf,{{}}).then(function(r){{
          _0xwasmExp=r.instance.exports;
          return _0x7e01(1);
        }});
      }},
      signRequest:function(path,qNoSig,ts,ua){{return _0xexecVm(path,qNoSig,ts,ua);}},
      signUrl:_0xsignUrl
    }};
    return;
  }}

  var _0xorigFetch=_0xroot[_0x1b2c(13)].bind(_0xroot);
  _0xroot[_0x1b2c(11)]=_0xorigFetch(_0x1b2c(4))
    .then(function(r){{return r.arrayBuffer();}})
    .then(function(buf){{return WebAssembly.instantiate(buf,{{}});}})
    .then(function(res){{
      _0xwasmExp=res.instance.exports;
      _0xroot[_0x1b2c(13)]=function(input,init){{
        var _0xu=(typeof input==="string")?input:(input&&input.url?input.url:"");
        if(_0xu.indexOf(_0x1b2c(7))===0||_0xu.indexOf(_0x1b2c(8))===0){{
          var _0xsigned=_0xsignUrl(_0xu,_0xroot.navigator[_0x1b2c(12)]||"");
          return _0xorigFetch(_0xsigned,init);
        }}
        return _0xorigFetch(input,init);
      }};
      return _0x7e01(1);
    }});
}})(typeof window!=="undefined"?window:globalThis);
"""


VM_SIGNER_JS_BYTES = _build_vm_signer_js().encode("utf-8")


# ---------------------------------------------------------------------------
# Valid ISO BMFF MP4 container generator (/media/demo.mp4)
# ---------------------------------------------------------------------------
def _mp4_box(box_type: bytes, payload: bytes) -> bytes:
    _require(len(box_type) == 4, "MP4 box type must be 4 bytes")
    return struct.pack(">I", 8 + len(payload)) + box_type + payload


def build_demo_mp4(vid: str) -> bytes:
    """Build a valid ISO BMFF MP4 (>= 16 KiB) with ftyp + moov + mdat boxes.

    Deterministic and distinct per vid so blind verification can confirm
    media bytes match the requested video ID.
    """
    ftyp = _mp4_box(b"ftyp", b"isom" + struct.pack(">I", 0x200) + b"isomiso2mp41")

    # mvhd version 0 (100 bytes payload + 8 header = 108 bytes)
    mvhd_payload = (
        struct.pack(">I", 0)  # version=0, flags=0
        + struct.pack(">IIII", 0, 0, 1000, 15000)  # times, timescale=1000, dur=15s
        + struct.pack(">I", 0x00010000)  # rate 1.0
        + struct.pack(">H", 0x0100)  # volume 1.0
        + b"\x00" * 10  # reserved
        + struct.pack(
            ">9I",
            0x00010000, 0, 0,
            0, 0x00010000, 0,
            0, 0, 0x40000000,
        )  # identity matrix
        + b"\x00" * 24  # pre_defined
        + struct.pack(">I", 2)  # next_track_ID
    )
    mvhd = _mp4_box(b"mvhd", mvhd_payload)
    udta = _mp4_box(b"udta", _mp4_box(b"name", f"foxbench:{vid}".encode("utf-8")))
    moov = _mp4_box(b"moov", mvhd + udta)

    # Deterministic >= 16 KiB media data stream seeded by vid
    mdat_body = bytearray()
    block_idx = 0
    while len(mdat_body) < 16384:
        seed = f"foxbench-mp4:{vid}:{block_idx}".encode("utf-8")
        mdat_body.extend(hashlib.sha256(seed).digest())
        block_idx += 1
    mdat = _mp4_box(b"mdat", bytes(mdat_body))
    return ftyp + moov + mdat


# ---------------------------------------------------------------------------
# Benchmark landing HTML page (/)
# ---------------------------------------------------------------------------
INDEX_HTML_BYTES = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>FoxBench Short-Video Feed</title>
</head>
<body>
  <h1>FoxBench Short-Video Feed</h1>
  <pre id="status">loading...</pre>
  <script src="/static/vm_signer.js"></script>
  <script>
  (async function runPage() {
    var statusEl = document.getElementById("status");
    // Anti-debug trap (Quiet Mode must NOT pause)
    var t0 = performance.now();
    debugger;
    var antiDebugMs = Math.round(performance.now() - t0);

    // 7-family browser fingerprint probes
    var fp = { antiDebugMs: antiDebugMs };
    try {
      var cv = document.createElement("canvas");
      cv.width = 160; cv.height = 48;
      var ctx = cv.getContext("2d");
      ctx.fillStyle = "#182438";
      ctx.fillRect(0, 0, 160, 48);
      ctx.fillStyle = "#77e0ff";
      ctx.font = "16px sans-serif";
      ctx.fillText("FoxBench-FP-2026", 8, 30);
      fp.canvasLen = cv.toDataURL("image/png").length;
      fp.imgByte0 = ctx.getImageData(0, 0, 8, 8).data[0];
    } catch (e) { fp.canvasErr = String(e); }

    try {
      var glc = document.createElement("canvas");
      var gl = glc.getContext("webgl") || glc.getContext("experimental-webgl");
      if (gl) {
        fp.glVendor = String(gl.getParameter(gl.VENDOR));
        fp.glRenderer = String(gl.getParameter(gl.RENDERER));
      }
    } catch (e) { fp.glErr = String(e); }

    try {
      var OAC = window.OfflineAudioContext || window.webkitOfflineAudioContext;
      if (OAC) {
        var ac = new OAC(1, 512, 44100);
        var osc = ac.createOscillator();
        osc.type = "triangle";
        osc.frequency.value = 1000;
        osc.connect(ac.destination);
        osc.start(0);
        var buf = await ac.startRendering();
        fp.audioSample = buf.getChannelData(0)[64];
      }
    } catch (e) { fp.audioErr = String(e); }

    fp.ua = navigator.userAgent;
    fp.cores = navigator.hardwareConcurrency || 0;
    fp.langs = (navigator.languages || []).join(",");
    fp.w = screen.width;
    fp.h = screen.height;
    fp.availW = screen.availWidth;

    try {
      localStorage.setItem("foxbench_fp_probe", "1");
      fp.storageVal = localStorage.getItem("foxbench_fp_probe");
      if (window.indexedDB) {
        var req = indexedDB.open("foxbench_db", 1);
        req.onerror = function() {};
      }
    } catch (e) { fp.storageErr = String(e); }

    fp.mathVal = Math.sin(1.234567) + Math.cos(0.987654);

    // Wait for JS VM + helper.wasm initialization & fetch hook
    await window.__foxbenchReady;

    var ts = Math.floor(Date.now() / 1000);
    var feedUrl = "/api/v1/feed?channel=bench&page=1&ts=" + ts
      + "&device_platform=webapp&app_id=9901"
      + "&fp_w=" + fp.w + "&fp_h=" + fp.h
      + "&client_locale=en-US&client_tz=0"
      + "&session_nonce=fxbench_2026_01_padded_query_segment";

    var resp = await fetch(feedUrl, {
      method: "GET",
      headers: { "X-FoxBench-Client": "web-vm-1.0" }
    });
    var body = await resp.json();
    window.__foxbenchResult = {
      status: resp.status,
      items: body.items ? body.items.length : 0,
      author: body.author ? body.author.name : "",
      antiDebugMs: antiDebugMs
    };
    document.title = "FoxBench Ready (" + resp.status + ")";
    statusEl.textContent = JSON.stringify(window.__foxbenchResult, null, 2);
  })();
  </script>
</body>
</html>
""".encode("utf-8")


# ---------------------------------------------------------------------------
# HTTP Server Handler
# ---------------------------------------------------------------------------
class BenchState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.feed_ok_count = 0
        self.feed_ok_event = threading.Event()
        self.last_feed_url = ""
        self.last_sig_status = 0


def _make_handler(state: BenchState) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_bytes(
            self,
            status: int,
            content_type: str,
            body: bytes,
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            self.send_response(status)
            self.send_header("Server", "FoxBench-Edge/1.0")
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _send_zstd_json(
            self,
            status: int,
            obj: dict[str, Any],
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
            compressed = zstd_encode_raw(raw)
            headers = {"Content-Encoding": "zstd"}
            if extra_headers:
                headers.update(extra_headers)
            self._send_bytes(
                status,
                "application/json; charset=utf-8",
                compressed,
                extra_headers=headers,
            )

        def _validate_sig(self, path: str, raw_query: str) -> tuple[bool, str]:
            q_no_sig, provided_sig, ts_val = split_query_for_sig(raw_query)
            if not provided_sig or ts_val is None:
                return False, "missing_sig_or_ts"
            ua = self.headers.get("User-Agent", "")
            expected = compute_signature(path, q_no_sig, ts_val, ua)
            if not hmac.compare_digest(provided_sig, expected):
                return False, "invalid_signature"
            return True, "ok"

        def do_GET(self) -> None:  # noqa: N802
            parts = urlsplit(self.path)
            path = parts.path
            raw_query = parts.query

            if path == "/" or path == "/index.html":
                self._send_bytes(200, "text/html; charset=utf-8", INDEX_HTML_BYTES)
                return

            if path == "/static/vm_signer.js":
                self._send_bytes(
                    200, "application/javascript; charset=utf-8", VM_SIGNER_JS_BYTES
                )
                return

            if path == "/static/helper.wasm":
                self._send_bytes(200, "application/wasm", HELPER_WASM_BYTES)
                return

            if path == "/api/v1/feed":
                ok, reason = self._validate_sig(path, raw_query)
                if not ok:
                    with state.lock:
                        state.last_sig_status = 403
                    err = {"error": "invalid_signature", "reason": reason}
                    self._send_bytes(
                        403,
                        "application/json; charset=utf-8",
                        json.dumps(err).encode("utf-8"),
                    )
                    return

                with state.lock:
                    state.feed_ok_count += 1
                    state.last_feed_url = self.path
                    state.last_sig_status = 200
                    state.feed_ok_event.set()

                payload = {
                    "ok": True,
                    "channel": "bench",
                    "page": 1,
                    "author": {
                        "id": "u_42",
                        "name": "FoxBench Creator",
                        "verified": True,
                    },
                    "items": [
                        {
                            "vid": "vid_9001",
                            "title": VALID_VIDEOS["vid_9001"]["title"],
                            "author": VALID_VIDEOS["vid_9001"]["author"],
                            "duration_ms": VALID_VIDEOS["vid_9001"]["duration_ms"],
                        },
                        {
                            "vid": "vid_9002",
                            "title": VALID_VIDEOS["vid_9002"]["title"],
                            "author": VALID_VIDEOS["vid_9002"]["author"],
                            "duration_ms": VALID_VIDEOS["vid_9002"]["duration_ms"],
                        },
                    ],
                }
                self._send_zstd_json(
                    200,
                    payload,
                    extra_headers={"X-FoxBench-Signed": "ok"},
                )
                return

            if path == "/api/v1/video/detail":
                ok, reason = self._validate_sig(path, raw_query)
                if not ok:
                    err = {"error": "invalid_signature", "reason": reason}
                    self._send_bytes(
                        403,
                        "application/json; charset=utf-8",
                        json.dumps(err).encode("utf-8"),
                    )
                    return
                params = dict(parse_qsl(raw_query, keep_blank_values=True))
                vid = params.get("vid", "")
                meta = VALID_VIDEOS.get(vid)
                if meta is None:
                    self._send_bytes(
                        404,
                        "application/json; charset=utf-8",
                        json.dumps({"error": "video_not_found"}).encode("utf-8"),
                    )
                    return
                self._send_zstd_json(
                    200,
                    {"ok": True, **meta},
                    extra_headers={"X-FoxBench-Signed": "ok"},
                )
                return

            if path == "/media/demo.mp4":
                ok, reason = self._validate_sig(path, raw_query)
                if not ok:
                    err = {"error": "invalid_signature", "reason": reason}
                    self._send_bytes(
                        403,
                        "application/json; charset=utf-8",
                        json.dumps(err).encode("utf-8"),
                    )
                    return
                params = dict(parse_qsl(raw_query, keep_blank_values=True))
                vid = params.get("vid", "")
                if vid not in VALID_VIDEOS:
                    self._send_bytes(
                        404,
                        "application/json; charset=utf-8",
                        json.dumps({"error": "video_not_found"}).encode("utf-8"),
                    )
                    return
                mp4_bytes = build_demo_mp4(vid)
                self._send_bytes(
                    200,
                    "video/mp4",
                    mp4_bytes,
                    extra_headers={"X-FoxBench-Signed": "ok"},
                )
                return

            self._send_bytes(
                404,
                "application/json; charset=utf-8",
                json.dumps({"error": "not_found"}).encode("utf-8"),
            )

    return Handler


class VmBenchmarkServer:
    def __init__(self, port: int = 0) -> None:
        self.state = BenchState()
        handler = _make_handler(self.state)
        self._httpd = ThreadingHTTPServer(("127.0.0.1", port), handler)
        self.port = int(self._httpd.server_address[1])
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self._thread = threading.Thread(
            target=self._httpd.serve_forever, daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5.0)

    def __enter__(self) -> VmBenchmarkServer:
        self.start()
        return self

    def __exit__(self, *_: object) -> None:
        self.stop()


# ---------------------------------------------------------------------------
# Self-test (HTTP endpoints + Zstd + MP4 + Node.js JS-VM/Wasm == Python parity)
# ---------------------------------------------------------------------------
def _find_node() -> str:
    node = shutil.which("node")
    if node:
        return node
    bundled = ROOT_DIR / "browser" / "worktree" / "mozbuild-state" / "node" / "node.EXE"
    if bundled.is_file():
        return str(bundled)
    raise RuntimeError(
        "Node.js not found on PATH or in browser/worktree/mozbuild-state/node"
    )


def _http_get(
    port: int, path: str, headers: dict[str, str] | None = None
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10.0)
    try:
        conn.request("GET", path, headers=headers or {})
        resp = conn.getresponse()
        body = resp.read()
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, hdrs, body
    finally:
        conn.close()


def _verify_mp4_boxes(data: bytes) -> list[str]:
    _require(len(data) >= 16384, f"MP4 too small: {len(data)} B")
    pos = 0
    boxes: list[str] = []
    while pos < len(data):
        _require(pos + 8 <= len(data), "truncated MP4 box header")
        size = struct.unpack(">I", data[pos : pos + 4])[0]
        btype = data[pos + 4 : pos + 8].decode("ascii")
        _require(
            size >= 8 and pos + size <= len(data), f"invalid box {btype} size={size}"
        )
        boxes.append(btype)
        pos += size
    _require(pos == len(data), "MP4 box walk did not end cleanly")
    _require(boxes == ["ftyp", "moov", "mdat"], f"unexpected MP4 boxes: {boxes}")
    return boxes


def _verify_node_js_vm_parity(js_bytes: bytes, wasm_bytes: bytes) -> int:
    node = _find_node()
    ua_ff = (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:159.0) "
        "Gecko/20100101 Firefox/159.0"
    )
    test_cases = [
        (
            "/api/v1/feed",
            "channel=bench&page=1&ts=1798274000&device_platform=webapp&app_id=9901"
            "&fp_w=1920&fp_h=1080&client_locale=en-US&client_tz=0"
            "&session_nonce=fxbench_2026_01_padded_query_segment",
            1798274000,
            ua_ff,
        ),
        (
            "/api/v1/video/detail",
            "vid=vid_9002&ts=1798274111&device_platform=webapp",
            1798274111,
            "FoxBench-Test-UA/2.0",
        ),
        (
            "/media/demo.mp4",
            "vid=vid_9003&ts=1798274222",
            1798274222,
            ua_ff,
        ),
        (
            "/x",
            "ts=42",
            42,
            "",
        ),
    ]
    expected = [
        compute_signature(path, q, ts, ua) for (path, q, ts, ua) in test_cases
    ]

    with tempfile.TemporaryDirectory(prefix="foxtrace-vm-selftest-") as td:
        td_path = Path(td)
        js_path = td_path / "vm_signer.js"
        wasm_path = td_path / "helper.wasm"
        runner_path = td_path / "runner.js"
        js_path.write_bytes(js_bytes)
        wasm_path.write_bytes(wasm_bytes)
        runner_path.write_text(
            "const fs = require('fs');\n"
            "const vm = require('./vm_signer.js');\n"
            "const cases = JSON.parse(process.argv[2]);\n"
            "(async () => {\n"
            "  const wasm = fs.readFileSync('./helper.wasm');\n"
            "  await vm.initWasmBytes(wasm);\n"
            "  const out = cases.map(([p, q, t, u]) => vm.signRequest(p, q, t, u));\n"
            "  process.stdout.write(JSON.stringify(out));\n"
            "})().catch((e) => { console.error(e); process.exit(1); });\n",
            encoding="utf-8",
        )
        res = subprocess.run(  # noqa: S603
            [node, str(runner_path), json.dumps(test_cases)],
            cwd=str(td_path),
            capture_output=True,
            text=True,
            check=True,
        )
        got = json.loads(res.stdout)
        _require(len(got) == len(expected), "Node output length mismatch")
        for idx, (g, e) in enumerate(zip(got, expected, strict=True)):
            _require(
                g == e, f"Case {idx} JS-VM != Python sig: got={g!r} expected={e!r}"
            )
    return len(test_cases)


def run_self_test() -> int:
    ua = (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:159.0) "
        "Gecko/20100101 Firefox/159.0"
    )
    with VmBenchmarkServer(port=0) as srv:
        # 1. Static assets
        st_idx, _, idx_bytes = _http_get(srv.port, "/")
        _require(st_idx == 200 and b"/static/vm_signer.js" in idx_bytes, "GET / failed")

        st_js, _, js_bytes = _http_get(srv.port, "/static/vm_signer.js")
        _require(st_js == 200 and len(js_bytes) > 2000, "GET vm_signer.js failed")

        st_wasm, _, wasm_bytes = _http_get(srv.port, "/static/helper.wasm")
        _require(
            st_wasm == 200 and wasm_bytes[:4] == b"\x00asm", "GET helper.wasm failed"
        )

        # 2. Node.js JS VM + Wasm == Python ground-truth parity
        cases_ok = _verify_node_js_vm_parity(js_bytes, wasm_bytes)

        # 3. Signed /api/v1/feed (URL > 220 bytes, Zstd encoded, author intact)
        ts = 1798274500
        q_feed = (
            f"channel=bench&page=1&ts={ts}&device_platform=webapp&app_id=9901"
            "&fp_w=1920&fp_h=1080&client_locale=en-US&client_tz=0"
            "&session_nonce=fxbench_2026_01_padded_query_segment"
        )
        sig_feed = compute_signature("/api/v1/feed", q_feed, ts, ua)
        full_feed_url = f"/api/v1/feed?{q_feed}&sig={sig_feed}"
        _require(len(full_feed_url) > 220, f"feed URL too short: {len(full_feed_url)}")

        st, hdrs, body = _http_get(srv.port, full_feed_url, {"User-Agent": ua})
        _require(st == 200, f"valid feed sig returned {st}")
        _require(hdrs.get("content-encoding") == "zstd", "feed missing zstd encoding")
        _require(
            hdrs.get("server") == "FoxBench-Edge/1.0", "feed missing Server header"
        )
        feed_json = json.loads(zstd_decode_raw(body).decode("utf-8"))
        _require(feed_json["author"]["id"] == "u_42", "feed missing author")
        _require(len(feed_json["items"]) == 2, "feed missing items")

        # 4. Tampered & missing sig -> 403
        bad_sig = ("A" if sig_feed[0] != "A" else "B") + sig_feed[1:]
        st_bad, _, _ = _http_get(
            srv.port, f"/api/v1/feed?{q_feed}&sig={bad_sig}", {"User-Agent": ua}
        )
        _require(st_bad == 403, f"tampered sig expected 403, got {st_bad}")
        st_miss, _, _ = _http_get(
            srv.port, f"/api/v1/feed?{q_feed}", {"User-Agent": ua}
        )
        _require(st_miss == 403, f"missing sig expected 403, got {st_miss}")

        # 5. Signed /api/v1/video/detail for vid_9001..vid_9003
        for vid in ("vid_9001", "vid_9002", "vid_9003"):
            q_det = f"vid={vid}&ts={ts}&device_platform=webapp"
            s_det = compute_signature("/api/v1/video/detail", q_det, ts, ua)
            st_d, hdrs_d, body_d = _http_get(
                srv.port,
                f"/api/v1/video/detail?{q_det}&sig={s_det}",
                {"User-Agent": ua},
            )
            _require(st_d == 200, f"detail {vid} returned {st_d}")
            _require(hdrs_d.get("content-encoding") == "zstd", "detail missing zstd")
            det = json.loads(zstd_decode_raw(body_d).decode("utf-8"))
            _require(
                det["vid"] == vid and det["media_path"] == "/media/demo.mp4",
                "detail bad",
            )

        # 6. Signed /media/demo.mp4 returns valid distinct MP4 per vid
        mp4_hashes: set[str] = set()
        for vid in ("vid_9001", "vid_9002", "vid_9003"):
            q_m = f"vid={vid}&ts={ts}"
            s_m = compute_signature("/media/demo.mp4", q_m, ts, ua)
            st_m, hdrs_m, body_m = _http_get(
                srv.port, f"/media/demo.mp4?{q_m}&sig={s_m}", {"User-Agent": ua}
            )
            _require(st_m == 200, f"media {vid} returned {st_m}")
            _require(
                hdrs_m.get("content-type") == "video/mp4", "media wrong content-type"
            )
            _verify_mp4_boxes(body_m)
            mp4_hashes.add(hashlib.sha256(body_m).hexdigest())
        _require(len(mp4_hashes) == 3, "MP4 payloads did not vary per vid")

        # Tampered MP4 sig -> 403
        st_mbad, _, _ = _http_get(
            srv.port,
            f"/media/demo.mp4?vid=vid_9001&ts={ts}&sig={bad_sig}",
            {"User-Agent": ua},
        )
        _require(st_mbad == 403, f"tampered media sig expected 403, got {st_mbad}")

    print(
        json.dumps(
            {
                "self_test": "PASS",
                "node_js_vm_parity_cases": cases_ok,
                "wasm_bytes": len(HELPER_WASM_BYTES),
                "vm_signer_js_bytes": len(VM_SIGNER_JS_BYTES),
                "zstd_verified": True,
                "mp4_variants_verified": len(mp4_hashes),
                "tamper_and_missing_sig_403_verified": True,
            },
            indent=2,
        ),
        flush=True,
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="FoxTrace Local Blind JS VM + Wasm Benchmark Server."
    )
    parser.add_argument(
        "--self-test", action="store_true", help="Run full parity self-test"
    )
    parser.add_argument(
        "--port", type=int, default=0, help="Loopback TCP port (0=ephemeral)"
    )
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    srv = VmBenchmarkServer(port=args.port)
    srv.start()
    print(
        json.dumps({"ready": True, "url": srv.base_url, "port": srv.port}),
        flush=True,
    )
    try:
        while True:
            time.sleep(1.0)
    except KeyboardInterrupt:
        return 0
    finally:
        srv.stop()


if __name__ == "__main__":
    raise SystemExit(main())
