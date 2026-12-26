"""Wasm binary generator and reference model for the AetherVault benchmark."""

from __future__ import annotations

import struct
from typing import Sequence

# 32-byte lookup table placed in linear memory at offset 0x100
WASM_TABLE_OFFSET = 0x100
WASM_TABLE_BYTES = bytes([
    0x41, 0xE7, 0x9B, 0x3C, 0x82, 0x5D, 0xF1, 0x2A,
    0xC4, 0x19, 0x7E, 0xB3, 0x60, 0xD8, 0x45, 0xAE,
    0x37, 0x8C, 0x12, 0xF5, 0x9E, 0x24, 0x6B, 0xC9,
    0x51, 0xA8, 0x3F, 0x76, 0xE0, 0x1D, 0xB4, 0x89,
])


def _u32(v: int) -> int:
    return v & 0xFFFFFFFF


def _rotl32(v: int, r: int) -> int:
    v &= 0xFFFFFFFF
    r &= 31
    return ((v << r) | (v >> (32 - r))) & 0xFFFFFFFF


def _rotr32(v: int, r: int) -> int:
    v &= 0xFFFFFFFF
    r &= 31
    return ((v >> r) | (v << (32 - r))) & 0xFFFFFFFF


def _load_table_u32(idx: int) -> int:
    pos = (idx & 7) * 4
    return struct.unpack_from("<I", WASM_TABLE_BYTES, pos)[0]


def ref_arm(arm: int, x: int, y: int) -> int:
    x = _u32(x)
    y = _u32(y)
    if arm == 0:
        return _u32(_rotl32(x ^ _u32(y * 0x9E3779B1), 7) + _load_table_u32(x & 7))
    if arm == 1:
        t = _load_table_u32((y ^ 3) & 7)
        return _u32(_rotr32(_u32(x + 0x7F4A7C15) ^ y, 11) ^ t)
    if arm == 2:
        t = _load_table_u32(_u32(x + y) & 7)
        return _u32((_u32(x * 0x85EBCA6B) ^ (y >> 5)) + t)
    if arm == 3:
        t = _load_table_u32(y & 7)
        return _u32(_rotl32(_u32(x + y), 13) ^ _u32(y * 0xC2B2AE35) ^ t)
    if arm == 4:
        t = _load_table_u32((x >> 2) & 7)
        return _u32(_u32((x ^ 0x27D4EB2D) * (y | 1)) + t)
    t = _load_table_u32((x ^ y) & 7)
    return _u32(_u32(_rotr32(x ^ y, 9) * 0x165667B1) + t)


def ref_mix_dispatch(x: int, y: int, mode: int) -> int:
    x = _u32(x)
    y = _u32(y)
    sel = _u32(mode) & 7
    if sel == 0:
        xp, yp, idx = _u32(x ^ 0x13579BDF), _u32(y + 0x2468ACE0), 0
    elif sel == 1:
        xp, yp, idx = _u32(x + 0x31415926), _u32(y ^ 0x27182818), 1
    elif sel == 2:
        xp, yp, idx = _rotl32(x, 3), _u32(y + 0x11223344), 2
    elif sel == 3:
        xp, yp, idx = _u32(x ^ 0x55AA33CC), _rotr32(y, 5), 3
    elif sel == 4:
        xp, yp, idx = _u32(x + 0x0F1E2D3C), _u32(y ^ 0x99887766), 4
    else:
        xp, yp, idx = _u32(x ^ y), _u32(y + 0xA5A55A5A), 5
    ret = ref_arm(idx, xp, yp)
    return _rotl32(ret ^ 0x517CC1B7, 5)


def ref_derive_seed(a: int, b: int) -> int:
    acc = _u32(a ^ 0xA1B2C3D4)
    b = _u32(b)
    for i in range(4):
        acc = ref_mix_dispatch(acc, _u32(b ^ _u32(i * 0x9E3779B9)), _u32(acc + i) & 7)
    return acc


def _uleb(n: int) -> bytes:
    out = bytearray()
    while True:
        byte = n & 0x7F
        n >>= 7
        if n:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _sleb32(n: int) -> bytes:
    # Encode 32-bit value (signed or unsigned bit pattern) as signed LEB128
    n &= 0xFFFFFFFF
    if n & 0x80000000:
        n -= 0x100000000
    out = bytearray()
    while True:
        byte = n & 0x7F
        n >>= 7
        if (n == 0 and (byte & 0x40) == 0) or (n == -1 and (byte & 0x40) != 0):
            out.append(byte)
            return bytes(out)
        out.append(byte | 0x80)


def _vec(items: Sequence[bytes]) -> bytes:
    return _uleb(len(items)) + b"".join(items)


def _section(sec_id: int, payload: bytes) -> bytes:
    return bytes([sec_id]) + _uleb(len(payload)) + payload


def _str(s: str) -> bytes:
    raw = s.encode("utf-8")
    return _uleb(len(raw)) + raw


# Wasm opcodes used below
OP_BLOCK = 0x02
OP_LOOP = 0x03
OP_END = 0x0B
OP_BR = 0x0C
OP_BR_IF = 0x0D
OP_BR_TABLE = 0x0E
OP_CALL = 0x10
OP_CALL_INDIRECT = 0x11
OP_LOCAL_GET = 0x20
OP_LOCAL_SET = 0x21
OP_LOCAL_TEE = 0x22
OP_I32_LOAD = 0x28
OP_I32_CONST = 0x41
OP_I32_LT_U = 0x49
OP_I32_ADD = 0x6A
OP_I32_MUL = 0x6C
OP_I32_AND = 0x71
OP_I32_OR = 0x72
OP_I32_XOR = 0x73
OP_I32_SHL = 0x74
OP_I32_SHR_U = 0x76
OP_I32_ROTL = 0x77
OP_I32_ROTR = 0x78
TYPE_I32 = 0x7F
TYPE_VOID = 0x40


def _i32(v: int) -> bytes:
    return bytes([OP_I32_CONST]) + _sleb32(v)


def _lget(idx: int) -> bytes:
    return bytes([OP_LOCAL_GET]) + _uleb(idx)


def _lset(idx: int) -> bytes:
    return bytes([OP_LOCAL_SET]) + _uleb(idx)


def _ltee(idx: int) -> bytes:
    return bytes([OP_LOCAL_TEE]) + _uleb(idx)


def _load_table(idx_expr: bytes) -> bytes:
    # i32.load align=2 offset=WASM_TABLE_OFFSET on ((idx & 7) << 2)
    return (
        idx_expr
        + _i32(7) + bytes([OP_I32_AND])
        + _i32(2) + bytes([OP_I32_SHL])
        + bytes([OP_I32_LOAD, 0x02]) + _uleb(WASM_TABLE_OFFSET)
    )


def _func_body(local_i32_count: int, code: bytes) -> bytes:
    if local_i32_count > 0:
        locals_vec = _uleb(1) + _uleb(local_i32_count) + bytes([TYPE_I32])
    else:
        locals_vec = _uleb(0)
    body = locals_vec + code + bytes([OP_END])
    return _uleb(len(body)) + body


def build_vmp_core_wasm() -> bytes:
    # Types:
    # 0: (i32, i32) -> i32
    # 1: (i32, i32, i32) -> i32
    type0 = bytes([0x60, 0x02, TYPE_I32, TYPE_I32, 0x01, TYPE_I32])
    type1 = bytes([0x60, 0x03, TYPE_I32, TYPE_I32, TYPE_I32, 0x01, TYPE_I32])
    sec_type = _section(1, _vec([type0, type1]))

    # Functions: 0..5 = arms (type 0), 6 = _m (type 1), 7 = _k (type 0)
    sec_func = _section(3, _vec([_uleb(0)] * 6 + [_uleb(1), _uleb(0)]))

    # Table: 1 funcref table, min=6, max=6
    sec_table = _section(4, _vec([bytes([0x70, 0x01, 0x06, 0x06])]))

    # Memory: 1 page min=1, max=2
    sec_mem = _section(5, _vec([bytes([0x01, 0x01, 0x02])]))

    # Exports: memory (mem 0), _m (func 6), _k (func 7)
    sec_export = _section(7, _vec([
        _str("memory") + bytes([0x02, 0x00]),
        _str("_m") + bytes([0x00, 0x06]),
        _str("_k") + bytes([0x00, 0x07]),
    ]))

    # Element section: table 0, offset 0, funcs [0, 1, 2, 3, 4, 5]
    elem_entry = (
        bytes([0x00])
        + _i32(0) + bytes([OP_END])
        + _vec([_uleb(i) for i in range(6)])
    )
    sec_elem = _section(9, _vec([elem_entry]))

    # Arm 0: rotl(x ^ (y * 0x9E3779B1), 7) + table[x & 7]
    arm0 = (
        _lget(0) + _lget(1) + _i32(0x9E3779B1) + bytes([OP_I32_MUL, OP_I32_XOR])
        + _i32(7) + bytes([OP_I32_ROTL])
        + _load_table(_lget(0))
        + bytes([OP_I32_ADD])
    )
    # Arm 1: rotr((x + 0x7F4A7C15) ^ y, 11) ^ table[(y ^ 3) & 7]
    arm1 = (
        _lget(0) + _i32(0x7F4A7C15) + bytes([OP_I32_ADD])
        + _lget(1) + bytes([OP_I32_XOR])
        + _i32(11) + bytes([OP_I32_ROTR])
        + _load_table(_lget(1) + _i32(3) + bytes([OP_I32_XOR]))
        + bytes([OP_I32_XOR])
    )
    # Arm 2: ((x * 0x85EBCA6B) ^ (y >> 5)) + table[(x + y) & 7]
    arm2 = (
        _lget(0) + _i32(0x85EBCA6B) + bytes([OP_I32_MUL])
        + _lget(1) + _i32(5) + bytes([OP_I32_SHR_U, OP_I32_XOR])
        + _load_table(_lget(0) + _lget(1) + bytes([OP_I32_ADD]))
        + bytes([OP_I32_ADD])
    )
    # Arm 3: rotl(x + y, 13) ^ (y * 0xC2B2AE35) ^ table[y & 7]
    arm3 = (
        _lget(0) + _lget(1) + bytes([OP_I32_ADD]) + _i32(13) + bytes([OP_I32_ROTL])
        + _lget(1) + _i32(0xC2B2AE35) + bytes([OP_I32_MUL, OP_I32_XOR])
        + _load_table(_lget(1))
        + bytes([OP_I32_XOR])
    )
    # Arm 4: ((x ^ 0x27D4EB2D) * (y | 1)) + table[(x >> 2) & 7]
    arm4 = (
        _lget(0) + _i32(0x27D4EB2D) + bytes([OP_I32_XOR])
        + _lget(1) + _i32(1) + bytes([OP_I32_OR, OP_I32_MUL])
        + _load_table(_lget(0) + _i32(2) + bytes([OP_I32_SHR_U]))
        + bytes([OP_I32_ADD])
    )
    # Arm 5: (rotr(x ^ y, 9) * 0x165667B1) + table[(x ^ y) & 7]
    arm5 = (
        _lget(0) + _lget(1) + bytes([OP_I32_XOR]) + _i32(9) + bytes([OP_I32_ROTR])
        + _i32(0x165667B1) + bytes([OP_I32_MUL])
        + _load_table(_lget(0) + _lget(1) + bytes([OP_I32_XOR]))
        + bytes([OP_I32_ADD])
    )

    # Func 6: _m(x=0, y=1, mode=2) -> i32; locals: xp=3, yp=4, idx=5
    # Nested blocks: outer done (depth 6), b5..b0 (5..0)
    m_code = bytearray()
    for _ in range(7):
        m_code += bytes([OP_BLOCK, TYPE_VOID])
    # br_table on (mode & 7): targets [0, 1, 2, 3, 4], default 5
    m_code += _lget(2) + _i32(7) + bytes([OP_I32_AND])
    m_code += bytes([OP_BR_TABLE]) + _uleb(5) + bytes([0, 1, 2, 3, 4, 5])
    m_code += bytes([OP_END])  # end b0 -> case 0
    m_code += _lget(0) + _i32(0x13579BDF) + bytes([OP_I32_XOR]) + _lset(3)
    m_code += _lget(1) + _i32(0x2468ACE0) + bytes([OP_I32_ADD]) + _lset(4)
    m_code += _i32(0) + _lset(5) + bytes([OP_BR, 5])
    m_code += bytes([OP_END])  # end b1 -> case 1
    m_code += _lget(0) + _i32(0x31415926) + bytes([OP_I32_ADD]) + _lset(3)
    m_code += _lget(1) + _i32(0x27182818) + bytes([OP_I32_XOR]) + _lset(4)
    m_code += _i32(1) + _lset(5) + bytes([OP_BR, 4])
    m_code += bytes([OP_END])  # end b2 -> case 2
    m_code += _lget(0) + _i32(3) + bytes([OP_I32_ROTL]) + _lset(3)
    m_code += _lget(1) + _i32(0x11223344) + bytes([OP_I32_ADD]) + _lset(4)
    m_code += _i32(2) + _lset(5) + bytes([OP_BR, 3])
    m_code += bytes([OP_END])  # end b3 -> case 3
    m_code += _lget(0) + _i32(0x55AA33CC) + bytes([OP_I32_XOR]) + _lset(3)
    m_code += _lget(1) + _i32(5) + bytes([OP_I32_ROTR]) + _lset(4)
    m_code += _i32(3) + _lset(5) + bytes([OP_BR, 2])
    m_code += bytes([OP_END])  # end b4 -> case 4
    m_code += _lget(0) + _i32(0x0F1E2D3C) + bytes([OP_I32_ADD]) + _lset(3)
    m_code += _lget(1) + _i32(0x99887766) + bytes([OP_I32_XOR]) + _lset(4)
    m_code += _i32(4) + _lset(5) + bytes([OP_BR, 1])
    m_code += bytes([OP_END])  # end b5 -> default (5)
    m_code += _lget(0) + _lget(1) + bytes([OP_I32_XOR]) + _lset(3)
    m_code += _lget(1) + _i32(0xA5A55A5A) + bytes([OP_I32_ADD]) + _lset(4)
    m_code += _i32(5) + _lset(5)
    m_code += bytes([OP_END])  # end outer done
    # call_indirect (type 0, table 0) with (xp, yp, idx)
    m_code += _lget(3) + _lget(4) + _lget(5) + bytes([OP_CALL_INDIRECT, 0x00, 0x00])
    m_code += _i32(0x517CC1B7) + bytes([OP_I32_XOR]) + _i32(5) + bytes([OP_I32_ROTL])

    # Func 7: _k(a=0, b=1) -> i32; locals: acc=2, i=3
    k_code = bytearray()
    k_code += _lget(0) + _i32(0xA1B2C3D4) + bytes([OP_I32_XOR]) + _lset(2)
    k_code += _i32(0) + _lset(3)
    k_code += bytes([OP_LOOP, TYPE_VOID])
    # acc = _m(acc, b ^ (i * 0x9E3779B9), (acc + i) & 7)
    k_code += _lget(2)
    k_code += _lget(1) + _lget(3) + _i32(0x9E3779B9) + bytes([OP_I32_MUL, OP_I32_XOR])
    k_code += _lget(2) + _lget(3) + bytes([OP_I32_ADD]) + _i32(7) + bytes([OP_I32_AND])
    k_code += bytes([OP_CALL, 0x06]) + _lset(2)
    # i += 1; if i < 4 continue loop
    k_code += _lget(3) + _i32(1) + bytes([OP_I32_ADD]) + _ltee(3)
    k_code += _i32(4) + bytes([OP_I32_LT_U, OP_BR_IF, 0x00])
    k_code += bytes([OP_END])
    k_code += _lget(2)

    bodies = [
        _func_body(0, arm0),
        _func_body(0, arm1),
        _func_body(0, arm2),
        _func_body(0, arm3),
        _func_body(0, arm4),
        _func_body(0, arm5),
        _func_body(3, bytes(m_code)),
        _func_body(2, bytes(k_code)),
    ]
    sec_code = _section(10, _vec(bodies))

    # Data section: mem 0, offset WASM_TABLE_OFFSET, 32 bytes
    data_entry = (
        bytes([0x00])
        + _i32(WASM_TABLE_OFFSET) + bytes([OP_END])
        + _uleb(len(WASM_TABLE_BYTES)) + WASM_TABLE_BYTES
    )
    sec_data = _section(11, _vec([data_entry]))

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


if __name__ == "__main__":
    blob = build_vmp_core_wasm()
    print(f"Built vmp_core.wasm: {len(blob)} bytes")
    sample_k = ref_derive_seed(0x12345678, 0x9ABCDEF0)
    print(f"Sample _k(0x12345678, 0x9ABCDEF0) = 0x{sample_k:08x}")
    for m in range(6):
        v = ref_mix_dispatch(0x11112222, 0x33334444, m)
        print(f"Sample _m(0x11112222, 0x33334444, {m}) = 0x{v:08x}")
