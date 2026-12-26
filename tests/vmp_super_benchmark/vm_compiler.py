"""Register+buffer bytecode VM compiler & reference interpreter for AetherVault."""

from __future__ import annotations

import struct
from typing import Dict, List, Tuple

from wasm_gen import ref_derive_seed, ref_mix_dispatch

BOOT_SEED_A = 0x5EED4219
BOOT_SEED_B = 0x7A91C3E5

# Shuffled 64-character URL-safe Base64 alphabet (64 unique ASCII chars)
CUSTOM_B64 = (
    "Qk7mN2pXrV9tL4wZ8cF1hJ6gB0dS5yA3"
    "eU_oI-aPqRsTuWvYxKjMnHGfDbClEzOi"
)
if len(CUSTOM_B64) != 64 or len(set(CUSTOM_B64)) != 64:
    raise ValueError("CUSTOM_B64 must have 64 distinct characters")

# Logical opcodes -> scrambled wire opcodes (permutation)
OP_HALT = 0x1B
OP_MOV_IMM = 0x42
OP_MOV_REG = 0x7E
OP_ADD32 = 0xC3
OP_SUB32 = 0x29
OP_XOR32 = 0x95
OP_AND32 = 0xE1
OP_OR32 = 0x34
OP_SHL32 = 0x8A
OP_SHR32 = 0x5D
OP_ROTL32 = 0xF0
OP_IMUL32 = 0x67
OP_CMP_LT = 0x14
OP_CMP_EQ = 0xA8
OP_JMP = 0x3C
OP_JZ = 0xD2
OP_JNZ = 0x4F
OP_CALL = 0xB6
OP_RET = 0x21
OP_WASM_M = 0x88
OP_BUF_CLR = 0x53
OP_BUF_LEN = 0xCE
OP_BUF_GET = 0x19
OP_BUF_SET = 0x71
OP_BUF_PUSH = 0xEA
OP_BUF_PUSH_U32BE = 0x3A
OP_BUF_GET_U32BE = 0x9D
OP_BUF_SET_U32BE = 0x62
OP_BUF_LOAD_ARG = 0xC9
OP_BUF_PUSH_BUF = 0x47
OP_RET_BUF = 0xF8


def _u32(v: int) -> int:
    return v & 0xFFFFFFFF


def _rotl32(v: int, r: int) -> int:
    v &= 0xFFFFFFFF
    r &= 31
    return ((v << r) | (v >> (32 - r))) & 0xFFFFFFFF


class VmAssembler:
    """Minimal two-pass assembler emitting our custom VM bytecode."""

    def __init__(self) -> None:
        self.code = bytearray()
        self.labels: Dict[str, int] = {}
        self.fixups: List[Tuple[int, str]] = []

    def label(self, name: str) -> None:
        self.labels[name] = len(self.code)

    def _op(self, op: int) -> None:
        self.code.append(op & 0xFF)

    def _u8(self, v: int) -> None:
        self.code.append(v & 0xFF)

    def _u16(self, v: int) -> None:
        self.code += struct.pack("<H", v & 0xFFFF)

    def _u32_imm(self, v: int) -> None:
        self.code += struct.pack("<I", v & 0xFFFFFFFF)

    def _rel_target(self, target: str) -> None:
        self.fixups.append((len(self.code), target))
        self._u16(0)

    def halt(self) -> None:
        self._op(OP_HALT)

    def mov_imm(self, rd: int, imm: int) -> None:
        self._op(OP_MOV_IMM)
        self._u8(rd)
        self._u32_imm(imm)

    def mov_reg(self, rd: int, rs: int) -> None:
        self._op(OP_MOV_REG)
        self._u8(rd)
        self._u8(rs)

    def alu(self, op: int, rd: int, ra: int, rb: int) -> None:
        self._op(op)
        self._u8(rd)
        self._u8(ra)
        self._u8(rb)

    def jmp(self, target: str) -> None:
        self._op(OP_JMP)
        self._rel_target(target)

    def jz(self, rs: int, target: str) -> None:
        self._op(OP_JZ)
        self._u8(rs)
        self._rel_target(target)

    def jnz(self, rs: int, target: str) -> None:
        self._op(OP_JNZ)
        self._u8(rs)
        self._rel_target(target)

    def call(self, target: str) -> None:
        self._op(OP_CALL)
        self._rel_target(target)

    def ret(self) -> None:
        self._op(OP_RET)

    def wasm_m(self, rd: int, rx: int, ry: int, rm: int) -> None:
        self._op(OP_WASM_M)
        self._u8(rd)
        self._u8(rx)
        self._u8(ry)
        self._u8(rm)

    def buf_clr(self, b: int) -> None:
        self._op(OP_BUF_CLR)
        self._u8(b)

    def buf_len(self, rd: int, b: int) -> None:
        self._op(OP_BUF_LEN)
        self._u8(rd)
        self._u8(b)

    def buf_get(self, rd: int, b: int, ri: int) -> None:
        self._op(OP_BUF_GET)
        self._u8(rd)
        self._u8(b)
        self._u8(ri)

    def buf_set(self, b: int, ri: int, rv: int) -> None:
        self._op(OP_BUF_SET)
        self._u8(b)
        self._u8(ri)
        self._u8(rv)

    def buf_push(self, b: int, rv: int) -> None:
        self._op(OP_BUF_PUSH)
        self._u8(b)
        self._u8(rv)

    def buf_push_u32be(self, b: int, rv: int) -> None:
        self._op(OP_BUF_PUSH_U32BE)
        self._u8(b)
        self._u8(rv)

    def buf_get_u32be(self, rd: int, b: int, ri: int) -> None:
        self._op(OP_BUF_GET_U32BE)
        self._u8(rd)
        self._u8(b)
        self._u8(ri)

    def buf_set_u32be(self, b: int, ri: int, rv: int) -> None:
        self._op(OP_BUF_SET_U32BE)
        self._u8(b)
        self._u8(ri)
        self._u8(rv)

    def buf_load_arg(self, b: int, arg_idx: int) -> None:
        self._op(OP_BUF_LOAD_ARG)
        self._u8(b)
        self._u8(arg_idx)

    def buf_push_buf(self, bd: int, bs: int) -> None:
        self._op(OP_BUF_PUSH_BUF)
        self._u8(bd)
        self._u8(bs)

    def ret_buf(self, b: int) -> None:
        self._op(OP_RET_BUF)
        self._u8(b)

    def finalize(self) -> bytes:
        for pos, name in self.fixups:
            addr = self.labels[name]
            struct.pack_into("<H", self.code, pos, addr)
        return bytes(self.code)


def compile_vmp_bytecode() -> bytes:
    """Compile unified sign_request (R0=0) & decrypt_ticket (R0=1) bytecode."""
    a = VmAssembler()

    # Buffers:
    # B0: working input / sponge message
    # B1: 48-byte envelope (mode 0) or ciphertext/plaintext (mode 1)
    # B2: 16-byte RC4 key
    # B3: 256-byte RC4 S-box
    # B4: output ASCII string buffer
    # B5: custom Base64 alphabet (64 bytes, passed as arg 5)
    # B6: temp arg slice buffer
    # B7: hex alphabet ("0123456789abcdef", passed as arg 6)

    # Dispatch on R0: 0 -> PROG_SIGN, else -> PROG_DECRYPT
    a.jnz(0, "PROG_DECRYPT")

    # ============================================================
    # PROG_SIGN:
    #   args: 0=item_id, 1=ts_str, 2=nonce, 3=fp_hash,
    #         4=ts_u32 (in R1), 5=CUSTOM_B64, 6=HEX_ALPHA
    #   Returns B4 = utf8(proof_hex + "." + sig_b64)
    # ============================================================
    a.label("PROG_SIGN")
    a.buf_load_arg(5, 5)  # B5 = CUSTOM_B64
    a.buf_load_arg(7, 6)  # B7 = "0123456789abcdef"

    # Build B0 = item_id + "|" + ts_str + "|" + nonce + "|" + fp_hash
    a.buf_clr(0)
    a.mov_imm(15, 0x7C)  # '|'
    a.buf_load_arg(6, 0)
    a.buf_push_buf(0, 6)
    a.buf_push(0, 15)
    a.buf_load_arg(6, 1)
    a.buf_push_buf(0, 6)
    a.buf_push(0, 15)
    a.buf_load_arg(6, 2)
    a.buf_push_buf(0, 6)
    a.buf_push(0, 15)
    a.buf_load_arg(6, 3)
    a.buf_push_buf(0, 6)

    # Sponge over B0 -> h1 in R2, h2 in R3
    a.mov_imm(2, 0x6A09E667)
    a.mov_imm(3, 0xBB67AE85)
    a.mov_imm(4, 0)  # idx
    a.buf_len(5, 0)  # len
    a.mov_imm(10, 8)
    a.mov_imm(11, 0x5A3C)
    a.mov_imm(12, 7)
    a.mov_imm(13, 1)
    a.mov_imm(14, 0x01000193)

    a.label("SIGN_SPONGE_LOOP")
    a.alu(OP_CMP_LT, 9, 4, 5)
    a.jz(9, "SIGN_SPONGE_DONE")
    a.buf_get(6, 0, 4)          # R6 = B0[idx]
    a.alu(OP_SHL32, 7, 4, 10)   # R7 = idx << 8
    a.alu(OP_OR32, 7, 7, 6)     # R7 = byte | (idx << 8)
    a.alu(OP_XOR32, 7, 7, 11)   # R7 ^= 0x5A3C
    a.alu(OP_ADD32, 8, 3, 4)    # R8 = h2 + idx
    a.alu(OP_AND32, 8, 8, 12)   # R8 &= 7
    a.wasm_m(2, 2, 7, 8)        # h1 = wasm._m(h1, R7, R8)
    a.alu(OP_XOR32, 7, 3, 2)    # R7 = h2 ^ h1
    a.alu(OP_ROTL32, 7, 7, 12)  # R7 = rotl(R7, 7)
    a.alu(OP_ADD32, 8, 6, 13)   # R8 = byte + 1
    a.alu(OP_IMUL32, 8, 8, 14)  # R8 *= 0x01000193
    a.alu(OP_ADD32, 3, 7, 8)    # h2 = R7 + R8
    a.alu(OP_ADD32, 4, 4, 13)   # idx += 1
    a.jmp("SIGN_SPONGE_LOOP")

    a.label("SIGN_SPONGE_DONE")
    a.mov_imm(10, 3)
    a.mov_imm(11, 5)
    a.wasm_m(2, 2, 5, 10)       # h1 = wasm._m(h1, len, 3)
    a.wasm_m(3, 3, 2, 11)       # h2 = wasm._m(h2, h1, 5)

    # Emit proof_hex + "." into B4 using SUB_APPEND_HEX8 (input in R20)
    a.buf_clr(4)
    a.mov_reg(20, 2)
    a.call("SUB_APPEND_HEX8")
    a.mov_reg(20, 3)
    a.call("SUB_APPEND_HEX8")
    a.mov_imm(15, 0x2E)  # '.'
    a.buf_push(4, 15)

    # Build 48-byte envelope in B1
    a.buf_clr(1)
    a.mov_imm(10, 0xA7)
    a.mov_imm(11, 0x5E)
    a.buf_push(1, 10)
    a.buf_push(1, 11)
    a.buf_push_u32be(1, 1)      # R1 = ts_u32
    a.buf_push_u32be(1, 2)      # R2 = h1
    a.buf_push_u32be(1, 3)      # R3 = h2

    # item_id length (1B) + 16B padded item_id
    a.buf_load_arg(6, 0)
    a.buf_len(10, 6)
    a.mov_imm(11, 0xFF)
    a.alu(OP_AND32, 10, 10, 11)
    a.buf_push(1, 10)
    a.mov_imm(20, 16)
    a.call("SUB_PUSH_PADDED_B6_TO_B1")

    # 8B padded nonce
    a.buf_load_arg(6, 2)
    a.mov_imm(20, 8)
    a.call("SUB_PUSH_PADDED_B6_TO_B1")

    # 8B padded fp_hash
    a.buf_load_arg(6, 3)
    a.mov_imm(20, 8)
    a.call("SUB_PUSH_PADDED_B6_TO_B1")

    # 1B XOR checksum over B1[0..47] ^ 0x3D -> push to B1 (now 48B)
    a.mov_imm(10, 0x3D)  # acc
    a.mov_imm(11, 0)     # i
    a.mov_imm(12, 47)
    a.mov_imm(13, 1)
    a.label("CHK_LOOP")
    a.alu(OP_CMP_LT, 9, 11, 12)
    a.jz(9, "CHK_DONE")
    a.buf_get(14, 1, 11)
    a.alu(OP_XOR32, 10, 10, 14)
    a.alu(OP_ADD32, 11, 11, 13)
    a.jmp("CHK_LOOP")
    a.label("CHK_DONE")
    a.buf_push(1, 10)

    # Layer A: Derive 4 Feistel subkeys into R24..R27 via wasm._m
    a.mov_imm(10, 0)
    a.wasm_m(24, 2, 3, 10)
    a.mov_imm(10, 1)
    a.mov_imm(11, 0x9E3779B9)
    a.alu(OP_XOR32, 12, 2, 11)
    a.alu(OP_ADD32, 13, 3, 10)
    a.wasm_m(25, 12, 13, 10)
    a.mov_imm(10, 2)
    a.mov_imm(11, 0x3C6EF372)
    a.alu(OP_XOR32, 12, 2, 11)
    a.alu(OP_ADD32, 13, 3, 10)
    a.wasm_m(26, 12, 13, 10)
    a.mov_imm(10, 3)
    a.mov_imm(11, 0xDAA66D2B)
    a.alu(OP_XOR32, 12, 2, 11)
    a.alu(OP_ADD32, 13, 3, 10)
    a.wasm_m(27, 12, 13, 10)

    # 4-round Feistel/XTEA mixer across 6 x 8-byte blocks in B1
    a.mov_imm(4, 0)   # byte offset 0, 8, 16, 24, 32, 40
    a.mov_imm(5, 48)
    a.mov_imm(14, 4)
    a.mov_imm(15, 5)
    a.mov_imm(16, 8)
    a.label("FEISTEL_BLK_LOOP")
    a.alu(OP_CMP_LT, 9, 4, 5)
    a.jz(9, "FEISTEL_DONE")
    a.buf_get_u32be(6, 1, 4)         # v0
    a.alu(OP_ADD32, 8, 4, 14)        # off + 4
    a.buf_get_u32be(7, 1, 8)         # v1

    # Unrolled 4 rounds using subkeys R24..R27
    for r, (ka, kb) in enumerate([(24, 27), (25, 26), (26, 25), (27, 24)]):
        c1 = _u32(r * 0x61C88647)
        c2 = _u32((r + 1) * 0x61C88647)
        # v0 += (((v1 << 4) ^ (v1 >>> 5)) + v1) ^ (ka + c1)
        a.alu(OP_SHL32, 10, 7, 14)
        a.alu(OP_SHR32, 11, 7, 15)
        a.alu(OP_XOR32, 10, 10, 11)
        a.alu(OP_ADD32, 10, 10, 7)
        a.mov_imm(12, c1)
        a.alu(OP_ADD32, 11, ka, 12)
        a.alu(OP_XOR32, 10, 10, 11)
        a.alu(OP_ADD32, 6, 6, 10)
        # v1 += (((v0 << 4) ^ (v0 >>> 5)) + v0) ^ (kb + c2)
        a.alu(OP_SHL32, 10, 6, 14)
        a.alu(OP_SHR32, 11, 6, 15)
        a.alu(OP_XOR32, 10, 10, 11)
        a.alu(OP_ADD32, 10, 10, 6)
        a.mov_imm(12, c2)
        a.alu(OP_ADD32, 11, kb, 12)
        a.alu(OP_XOR32, 10, 10, 11)
        a.alu(OP_ADD32, 7, 7, 10)

    a.buf_set_u32be(1, 4, 6)
    a.alu(OP_ADD32, 8, 4, 14)
    a.buf_set_u32be(1, 8, 7)
    a.alu(OP_ADD32, 4, 4, 16)
    a.jmp("FEISTEL_BLK_LOOP")

    a.label("FEISTEL_DONE")

    # Layer B: Modified RC4 (16B key in B2, drop=13) over B1
    a.buf_clr(2)
    a.buf_push_u32be(2, 2)
    a.buf_push_u32be(2, 3)
    a.mov_imm(10, 0x5F3759DF)
    a.alu(OP_XOR32, 11, 2, 10)
    a.buf_push_u32be(2, 11)
    a.mov_imm(10, 0x9E3779B9)
    a.alu(OP_XOR32, 11, 3, 10)
    a.buf_push_u32be(2, 11)
    a.mov_imm(20, 13)  # RC4 drop count
    a.call("SUB_RC4_XOR_B1")

    # Layer C: Custom Base64 encode B1 (48B -> 64 chars) appended to B4
    a.call("SUB_CUSTOM_B64_ENC_B1_TO_B4")
    a.ret_buf(4)
    a.halt()

    # ============================================================
    # PROG_DECRYPT (R0 == 1):
    #   args: 0=cipher_b64, 1=nonce, 5=CUSTOM_B64
    #   registers: R1=h1 (from proof), R2=h2 (from proof)
    #   Returns B1 = decrypted UTF-8 plaintext bytes
    # ============================================================
    a.label("PROG_DECRYPT")
    a.buf_load_arg(5, 5)  # B5 = CUSTOM_B64
    a.buf_load_arg(0, 0)  # B0 = cipher_b64 ASCII bytes
    a.call("SUB_CUSTOM_B64_DEC_B0_TO_B1")

    # Hash nonce (arg 1) via wasm._m -> R3 (nonce_h)
    a.buf_load_arg(6, 1)
    a.mov_imm(3, 0x3C6EF372)
    a.mov_imm(4, 0)
    a.buf_len(5, 6)
    a.mov_imm(13, 1)
    a.mov_imm(12, 7)
    a.label("DEC_NONCE_LOOP")
    a.alu(OP_CMP_LT, 9, 4, 5)
    a.jz(9, "DEC_NONCE_DONE")
    a.buf_get(7, 6, 4)
    a.alu(OP_ADD32, 8, 3, 4)
    a.alu(OP_AND32, 8, 8, 12)
    a.wasm_m(3, 3, 7, 8)
    a.alu(OP_ADD32, 4, 4, 13)
    a.jmp("DEC_NONCE_LOOP")

    a.label("DEC_NONCE_DONE")
    # Build 16B RC4 key in B2
    a.buf_clr(2)
    a.mov_imm(10, 1)
    a.wasm_m(11, 1, 3, 10)
    a.buf_push_u32be(2, 11)
    a.mov_imm(10, 4)
    a.wasm_m(11, 2, 3, 10)
    a.buf_push_u32be(2, 11)
    a.alu(OP_XOR32, 11, 1, 3)
    a.buf_push_u32be(2, 11)
    a.mov_imm(10, 0xA341316C)
    a.alu(OP_XOR32, 11, 2, 10)
    a.buf_push_u32be(2, 11)

    a.mov_imm(20, 19)  # RC4 drop count for ticket decryption
    a.call("SUB_RC4_XOR_B1")
    a.ret_buf(1)
    a.halt()

    # ============================================================
    # SUB_APPEND_HEX8: appends 8 lowercase hex chars of R20 to B4
    # Clobbers: R21..R23, R9
    # ============================================================
    a.label("SUB_APPEND_HEX8")
    a.mov_imm(21, 28)
    a.mov_imm(22, 4)
    a.mov_imm(23, 0x0F)
    a.label("HEX8_LOOP")
    a.alu(OP_SHR32, 9, 20, 21)
    a.alu(OP_AND32, 9, 9, 23)
    a.buf_get(9, 7, 9)
    a.buf_push(4, 9)
    a.jz(21, "HEX8_DONE")
    a.alu(OP_SUB32, 21, 21, 22)
    a.jmp("HEX8_LOOP")
    a.label("HEX8_DONE")
    a.ret()

    # ============================================================
    # SUB_PUSH_PADDED_B6_TO_B1: pushes exactly R20 bytes from B6 (0-padded) to B1
    # Clobbers: R21..R23, R9
    # ============================================================
    a.label("SUB_PUSH_PADDED_B6_TO_B1")
    a.mov_imm(21, 0)
    a.buf_len(22, 6)
    a.mov_imm(23, 1)
    a.label("PAD_LOOP")
    a.alu(OP_CMP_LT, 9, 21, 20)
    a.jz(9, "PAD_DONE")
    a.alu(OP_CMP_LT, 9, 21, 22)
    a.jz(9, "PAD_ZERO")
    a.buf_get(9, 6, 21)
    a.buf_push(1, 9)
    a.jmp("PAD_NEXT")
    a.label("PAD_ZERO")
    a.mov_imm(9, 0)
    a.buf_push(1, 9)
    a.label("PAD_NEXT")
    a.alu(OP_ADD32, 21, 21, 23)
    a.jmp("PAD_LOOP")
    a.label("PAD_DONE")
    a.ret()

    # ============================================================
    # SUB_RC4_XOR_B1: Modified RC4 (KSA twist +7, drop=R20) with key B2 on B1
    # Clobbers: R4..R16, R21..R23
    # ============================================================
    a.label("SUB_RC4_XOR_B1")
    a.buf_clr(3)
    a.mov_imm(4, 0)
    a.mov_imm(5, 256)
    a.mov_imm(13, 1)
    a.label("RC4_INIT")
    a.alu(OP_CMP_LT, 9, 4, 5)
    a.jz(9, "RC4_KSA_START")
    a.buf_push(3, 4)
    a.alu(OP_ADD32, 4, 4, 13)
    a.jmp("RC4_INIT")

    a.label("RC4_KSA_START")
    a.mov_imm(4, 0)    # i
    a.mov_imm(6, 0)    # j
    a.mov_imm(14, 15)  # key_len - 1 (16B key)
    a.mov_imm(15, 255)
    a.mov_imm(16, 7)   # KSA twist +7
    a.label("RC4_KSA_LOOP")
    a.alu(OP_CMP_LT, 9, 4, 5)
    a.jz(9, "RC4_PRGA_START")
    a.buf_get(7, 3, 4)           # S[i]
    a.alu(OP_AND32, 8, 4, 14)    # i & 15
    a.buf_get(8, 2, 8)           # K[i & 15]
    a.alu(OP_ADD32, 6, 6, 7)
    a.alu(OP_ADD32, 6, 6, 8)
    a.alu(OP_ADD32, 6, 6, 16)    # + 7 twist
    a.alu(OP_AND32, 6, 6, 15)    # j &= 255
    a.buf_get(8, 3, 6)           # S[j]
    a.buf_set(3, 4, 8)           # S[i] = S[j]
    a.buf_set(3, 6, 7)           # S[j] = old S[i]
    a.alu(OP_ADD32, 4, 4, 13)
    a.jmp("RC4_KSA_LOOP")

    a.label("RC4_PRGA_START")
    a.mov_imm(4, 0)   # i
    a.mov_imm(6, 0)   # j
    a.mov_imm(21, 0)  # drop counter
    a.label("RC4_DROP_LOOP")
    a.alu(OP_CMP_LT, 9, 21, 20)
    a.jz(9, "RC4_XOR_START")
    a.alu(OP_ADD32, 4, 4, 13)
    a.alu(OP_AND32, 4, 4, 15)
    a.buf_get(7, 3, 4)
    a.alu(OP_ADD32, 6, 6, 7)
    a.alu(OP_AND32, 6, 6, 15)
    a.buf_get(8, 3, 6)
    a.buf_set(3, 4, 8)
    a.buf_set(3, 6, 7)
    a.alu(OP_ADD32, 21, 21, 13)
    a.jmp("RC4_DROP_LOOP")

    a.label("RC4_XOR_START")
    a.mov_imm(21, 0)
    a.buf_len(22, 1)
    a.label("RC4_XOR_LOOP")
    a.alu(OP_CMP_LT, 9, 21, 22)
    a.jz(9, "RC4_DONE")
    a.alu(OP_ADD32, 4, 4, 13)
    a.alu(OP_AND32, 4, 4, 15)
    a.buf_get(7, 3, 4)
    a.alu(OP_ADD32, 6, 6, 7)
    a.alu(OP_AND32, 6, 6, 15)
    a.buf_get(8, 3, 6)
    a.buf_set(3, 4, 8)
    a.buf_set(3, 6, 7)
    a.alu(OP_ADD32, 10, 7, 8)
    a.alu(OP_AND32, 10, 10, 15)
    a.buf_get(10, 3, 10)        # keystream byte
    a.buf_get(11, 1, 21)
    a.alu(OP_XOR32, 11, 11, 10)
    a.buf_set(1, 21, 11)
    a.alu(OP_ADD32, 21, 21, 13)
    a.jmp("RC4_XOR_LOOP")

    a.label("RC4_DONE")
    a.ret()

    # ============================================================
    # SUB_CUSTOM_B64_ENC_B1_TO_B4: encodes B1 (multiple of 3 bytes) with B5 -> B4
    # ============================================================
    a.label("SUB_CUSTOM_B64_ENC_B1_TO_B4")
    a.mov_imm(4, 0)
    a.buf_len(5, 1)
    a.mov_imm(13, 1)
    a.mov_imm(14, 2)
    a.mov_imm(15, 3)
    a.mov_imm(16, 63)
    a.mov_imm(17, 16)
    a.mov_imm(18, 8)
    a.mov_imm(19, 18)
    a.mov_imm(20, 12)
    a.mov_imm(21, 6)
    a.label("B64E_LOOP")
    a.alu(OP_CMP_LT, 9, 4, 5)
    a.jz(9, "B64E_DONE")
    a.buf_get(6, 1, 4)
    a.alu(OP_ADD32, 7, 4, 13)
    a.buf_get(7, 1, 7)
    a.alu(OP_ADD32, 8, 4, 14)
    a.buf_get(8, 1, 8)
    a.alu(OP_SHL32, 6, 6, 17)
    a.alu(OP_SHL32, 7, 7, 18)
    a.alu(OP_OR32, 6, 6, 7)
    a.alu(OP_OR32, 6, 6, 8)   # 24-bit triple in R6
    # Emit 4 custom-alphabet chars
    a.alu(OP_SHR32, 10, 6, 19)
    a.alu(OP_AND32, 10, 10, 16)
    a.buf_get(10, 5, 10)
    a.buf_push(4, 10)
    a.alu(OP_SHR32, 10, 6, 20)
    a.alu(OP_AND32, 10, 10, 16)
    a.buf_get(10, 5, 10)
    a.buf_push(4, 10)
    a.alu(OP_SHR32, 10, 6, 21)
    a.alu(OP_AND32, 10, 10, 16)
    a.buf_get(10, 5, 10)
    a.buf_push(4, 10)
    a.alu(OP_AND32, 10, 6, 16)
    a.buf_get(10, 5, 10)
    a.buf_push(4, 10)
    a.alu(OP_ADD32, 4, 4, 15)
    a.jmp("B64E_LOOP")
    a.label("B64E_DONE")
    a.ret()

    # ============================================================
    # SUB_CUSTOM_B64_DEC_B0_TO_B1: decodes B0 (multiple of 4 chars, '=' pad) -> B1
    # ============================================================
    a.label("SUB_CUSTOM_B64_DEC_B0_TO_B1")
    a.buf_clr(1)
    a.mov_imm(4, 0)
    a.buf_len(5, 0)
    a.mov_imm(13, 1)
    a.mov_imm(14, 4)
    a.mov_imm(15, 0x3D)  # '='
    a.mov_imm(16, 0xFF)
    a.mov_imm(17, 18)
    a.mov_imm(18, 12)
    a.mov_imm(19, 6)
    a.mov_imm(20, 16)
    a.mov_imm(21, 8)
    a.label("B64D_LOOP")
    a.alu(OP_CMP_LT, 9, 4, 5)
    a.jz(9, "B64D_DONE")

    # Look up 4 chars in B5 into R24..R27 (track raw chars c2 in R28, c3 in R29)
    a.buf_get(22, 0, 4)
    a.call("SUB_FIND_B5")
    a.mov_reg(24, 23)

    a.alu(OP_ADD32, 10, 4, 13)
    a.buf_get(22, 0, 10)
    a.call("SUB_FIND_B5")
    a.mov_reg(25, 23)

    a.mov_imm(11, 2)
    a.alu(OP_ADD32, 10, 4, 11)
    a.buf_get(22, 0, 10)
    a.mov_reg(28, 22)
    a.call("SUB_FIND_B5")
    a.mov_reg(26, 23)

    a.mov_imm(11, 3)
    a.alu(OP_ADD32, 10, 4, 11)
    a.buf_get(22, 0, 10)
    a.mov_reg(29, 22)
    a.call("SUB_FIND_B5")
    a.mov_reg(27, 23)

    a.alu(OP_SHL32, 6, 24, 17)
    a.alu(OP_SHL32, 7, 25, 18)
    a.alu(OP_OR32, 6, 6, 7)
    a.alu(OP_SHL32, 7, 26, 19)
    a.alu(OP_OR32, 6, 6, 7)
    a.alu(OP_OR32, 6, 6, 27)

    a.alu(OP_SHR32, 10, 6, 20)
    a.alu(OP_AND32, 10, 10, 16)
    a.buf_push(1, 10)

    a.alu(OP_CMP_EQ, 9, 28, 15)
    a.jnz(9, "B64D_NEXT")
    a.alu(OP_SHR32, 10, 6, 21)
    a.alu(OP_AND32, 10, 10, 16)
    a.buf_push(1, 10)

    a.alu(OP_CMP_EQ, 9, 29, 15)
    a.jnz(9, "B64D_NEXT")
    a.alu(OP_AND32, 10, 6, 16)
    a.buf_push(1, 10)

    a.label("B64D_NEXT")
    a.alu(OP_ADD32, 4, 4, 14)
    a.jmp("B64D_LOOP")
    a.label("B64D_DONE")
    a.ret()

    # SUB_FIND_B5: finds byte R22 in B5 (64B) -> index in R23 (0 if '=' or not found)
    a.label("SUB_FIND_B5")
    a.mov_imm(23, 0)
    a.mov_imm(30, 64)
    a.label("FIND_B5_LOOP")
    a.alu(OP_CMP_LT, 9, 23, 30)
    a.jz(9, "FIND_B5_MISS")
    a.buf_get(31, 5, 23)
    a.alu(OP_CMP_EQ, 9, 31, 22)
    a.jnz(9, "FIND_B5_RET")
    a.alu(OP_ADD32, 23, 23, 13)
    a.jmp("FIND_B5_LOOP")
    a.label("FIND_B5_MISS")
    a.mov_imm(23, 0)
    a.label("FIND_B5_RET")
    a.ret()

    return a.finalize()


def encrypt_bytecode(plain: bytes, seed32: int) -> bytes:
    out = bytearray(len(plain))
    for i, b in enumerate(plain):
        mask = ((i * 73) ^ (seed32 >> ((i & 3) * 8)) ^ 0xA5) & 0xFF
        out[i] = b ^ mask
    return bytes(out)


def custom_b64_encode(data: bytes) -> str:
    out: List[str] = []
    n = len(data)
    for i in range(0, n, 3):
        chunk = data[i:i + 3]
        b0 = chunk[0]
        b1 = chunk[1] if len(chunk) > 1 else 0
        b2 = chunk[2] if len(chunk) > 2 else 0
        v = (b0 << 16) | (b1 << 8) | b2
        out.append(CUSTOM_B64[(v >> 18) & 63])
        out.append(CUSTOM_B64[(v >> 12) & 63])
        out.append(CUSTOM_B64[(v >> 6) & 63] if len(chunk) > 1 else "=")
        out.append(CUSTOM_B64[v & 63] if len(chunk) > 2 else "=")
    return "".join(out)


def run_vm_reference(
    enc_code: bytes,
    seed32: int,
    init_regs: Dict[int, int],
    args: List[bytes],
) -> bytes:
    """Reference interpreter executing the exact encrypted VM bytecode."""
    regs = [0] * 32
    for k, v in init_regs.items():
        regs[k] = _u32(v)
    bufs: List[bytearray] = [bytearray() for _ in range(8)]
    call_stack: List[int] = []
    ip = 0
    ret_val = b""

    def fetch_u8() -> int:
        nonlocal ip
        mask = ((ip * 73) ^ (seed32 >> ((ip & 3) * 8)) ^ 0xA5) & 0xFF
        val = enc_code[ip] ^ mask
        ip += 1
        return val

    def fetch_u16() -> int:
        lo = fetch_u8()
        hi = fetch_u8()
        return lo | (hi << 8)

    def fetch_u32() -> int:
        b0 = fetch_u8()
        b1 = fetch_u8()
        b2 = fetch_u8()
        b3 = fetch_u8()
        return b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)

    steps = 0
    while ip < len(enc_code) and steps < 250000:
        steps += 1
        op = fetch_u8()
        if op == OP_HALT:
            break
        if op == OP_MOV_IMM:
            rd = fetch_u8()
            regs[rd] = fetch_u32()
        elif op == OP_MOV_REG:
            rd = fetch_u8()
            rs = fetch_u8()
            regs[rd] = regs[rs]
        elif op == OP_ADD32:
            rd, ra, rb = fetch_u8(), fetch_u8(), fetch_u8()
            regs[rd] = _u32(regs[ra] + regs[rb])
        elif op == OP_SUB32:
            rd, ra, rb = fetch_u8(), fetch_u8(), fetch_u8()
            regs[rd] = _u32(regs[ra] - regs[rb])
        elif op == OP_XOR32:
            rd, ra, rb = fetch_u8(), fetch_u8(), fetch_u8()
            regs[rd] = _u32(regs[ra] ^ regs[rb])
        elif op == OP_AND32:
            rd, ra, rb = fetch_u8(), fetch_u8(), fetch_u8()
            regs[rd] = _u32(regs[ra] & regs[rb])
        elif op == OP_OR32:
            rd, ra, rb = fetch_u8(), fetch_u8(), fetch_u8()
            regs[rd] = _u32(regs[ra] | regs[rb])
        elif op == OP_SHL32:
            rd, ra, rb = fetch_u8(), fetch_u8(), fetch_u8()
            regs[rd] = _u32(regs[ra] << (regs[rb] & 31))
        elif op == OP_SHR32:
            rd, ra, rb = fetch_u8(), fetch_u8(), fetch_u8()
            regs[rd] = _u32(regs[ra] >> (regs[rb] & 31))
        elif op == OP_ROTL32:
            rd, ra, rb = fetch_u8(), fetch_u8(), fetch_u8()
            regs[rd] = _rotl32(regs[ra], regs[rb])
        elif op == OP_IMUL32:
            rd, ra, rb = fetch_u8(), fetch_u8(), fetch_u8()
            regs[rd] = _u32(regs[ra] * regs[rb])
        elif op == OP_CMP_LT:
            rd, ra, rb = fetch_u8(), fetch_u8(), fetch_u8()
            regs[rd] = 1 if regs[ra] < regs[rb] else 0
        elif op == OP_CMP_EQ:
            rd, ra, rb = fetch_u8(), fetch_u8(), fetch_u8()
            regs[rd] = 1 if regs[ra] == regs[rb] else 0
        elif op == OP_JMP:
            ip = fetch_u16()
        elif op == OP_JZ:
            rs = fetch_u8()
            tgt = fetch_u16()
            if regs[rs] == 0:
                ip = tgt
        elif op == OP_JNZ:
            rs = fetch_u8()
            tgt = fetch_u16()
            if regs[rs] != 0:
                ip = tgt
        elif op == OP_CALL:
            tgt = fetch_u16()
            call_stack.append(ip)
            ip = tgt
        elif op == OP_RET:
            ip = call_stack.pop()
        elif op == OP_WASM_M:
            rd, rx, ry, rm = fetch_u8(), fetch_u8(), fetch_u8(), fetch_u8()
            regs[rd] = ref_mix_dispatch(regs[rx], regs[ry], regs[rm])
        elif op == OP_BUF_CLR:
            bufs[fetch_u8()].clear()
        elif op == OP_BUF_LEN:
            rd, b = fetch_u8(), fetch_u8()
            regs[rd] = len(bufs[b])
        elif op == OP_BUF_GET:
            rd, b, ri = fetch_u8(), fetch_u8(), fetch_u8()
            regs[rd] = bufs[b][regs[ri]]
        elif op == OP_BUF_SET:
            b, ri, rv = fetch_u8(), fetch_u8(), fetch_u8()
            bufs[b][regs[ri]] = regs[rv] & 0xFF
        elif op == OP_BUF_PUSH:
            b, rv = fetch_u8(), fetch_u8()
            bufs[b].append(regs[rv] & 0xFF)
        elif op == OP_BUF_PUSH_U32BE:
            b, rv = fetch_u8(), fetch_u8()
            bufs[b] += struct.pack(">I", regs[rv])
        elif op == OP_BUF_GET_U32BE:
            rd, b, ri = fetch_u8(), fetch_u8(), fetch_u8()
            regs[rd] = struct.unpack_from(">I", bufs[b], regs[ri])[0]
        elif op == OP_BUF_SET_U32BE:
            b, ri, rv = fetch_u8(), fetch_u8(), fetch_u8()
            struct.pack_into(">I", bufs[b], regs[ri], regs[rv])
        elif op == OP_BUF_LOAD_ARG:
            b, idx = fetch_u8(), fetch_u8()
            bufs[b] = bytearray(args[idx])
        elif op == OP_BUF_PUSH_BUF:
            bd, bs = fetch_u8(), fetch_u8()
            bufs[bd] += bufs[bs]
        elif op == OP_RET_BUF:
            ret_val = bytes(bufs[fetch_u8()])
        else:
            raise RuntimeError(f"Unknown VM opcode 0x{op:02x} at ip={ip - 1}")
    return ret_val


def ref_sign(
    enc_code: bytes,
    seed32: int,
    item_id: str,
    ts: int,
    nonce: str,
    fp_hash: str,
) -> Tuple[str, str]:
    args = [
        item_id.encode("utf-8"),
        str(ts).encode("utf-8"),
        nonce.encode("utf-8"),
        fp_hash.encode("utf-8"),
        b"",
        CUSTOM_B64.encode("ascii"),
        b"0123456789abcdef",
    ]
    out = run_vm_reference(enc_code, seed32, {0: 0, 1: ts}, args).decode("ascii")
    proof, sig = out.split(".", 1)
    return proof, sig


def ref_encrypt_ticket(
    enc_code: bytes,
    seed32: int,
    plaintext: bytes,
    proof_hex: str,
    nonce: str,
) -> str:
    # Since RC4 XOR is symmetric, we custom-b64 encode plaintext, run VM decrypt,
    # and re-encode the resulting ciphertext with custom_b64!
    h1 = int(proof_hex[:8], 16)
    h2 = int(proof_hex[8:16], 16)
    args = [
        custom_b64_encode(plaintext).encode("ascii"),
        nonce.encode("utf-8"),
        b"",
        b"",
        b"",
        CUSTOM_B64.encode("ascii"),
        b"0123456789abcdef",
    ]
    cipher_raw = run_vm_reference(enc_code, seed32, {0: 1, 1: h1, 2: h2}, args)
    return custom_b64_encode(cipher_raw)


def ref_decrypt_ticket(
    enc_code: bytes,
    seed32: int,
    cipher_b64: str,
    proof_hex: str,
    nonce: str,
) -> bytes:
    h1 = int(proof_hex[:8], 16)
    h2 = int(proof_hex[8:16], 16)
    args = [
        cipher_b64.encode("ascii"),
        nonce.encode("utf-8"),
        b"",
        b"",
        b"",
        CUSTOM_B64.encode("ascii"),
        b"0123456789abcdef",
    ]
    return run_vm_reference(enc_code, seed32, {0: 1, 1: h1, 2: h2}, args)


if __name__ == "__main__":
    plain = compile_vmp_bytecode()
    seed = ref_derive_seed(BOOT_SEED_A, BOOT_SEED_B)
    enc = encrypt_bytecode(plain, seed)
    proof, sig = ref_sign(enc, seed, "clip_alpha", 1798284000, "n_1234abcd", "8f3c2a19")
    print(f"Bytecode: {len(plain)}B, seed=0x{seed:08x}")
    print(f"proof={proof} sig={sig} (len={len(sig)})")
    pt = b'{"token":"tok_demo","secret_flag":"AETHER_VMP{demo}"}'
    ct = ref_encrypt_ticket(enc, seed, pt, proof, "n_1234abcd")
    dec = ref_decrypt_ticket(enc, seed, ct, proof, "n_1234abcd")
    if dec != pt:
        raise ValueError(f"Mismatch: {dec!r} != {pt!r}")
    print(f"Ticket roundtrip OK: ct_len={len(ct)} dec={dec.decode()}")
