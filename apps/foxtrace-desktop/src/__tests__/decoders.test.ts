import { describe, expect, it } from "vitest";
import {
  compareFloat32Buffers,
  compressBytes,
  decodeBase64,
  decodeHex,
  decodeJwt,
  decodeUrl,
  decompressBytes,
  encodeBase64,
  encodeHex,
  encodeUrl,
  formatHexDump,
  parseFloat32Input,
} from "../lib/decoders";

describe("offline RE decoders", () => {
  it("decodes valid JWT with Bearer prefix and expiry window", () => {
    const header = encodeBase64(JSON.stringify({ alg: "HS256", typ: "JWT" }), true);
    const payload = encodeBase64(
      JSON.stringify({ sub: "analyst", iat: 1700000000, exp: 1900000000 }),
      true,
    );
    const token = `Bearer ${header}.${payload}.sig_part_123`;
    const decoded = decodeJwt(token, 1750000000 * 1000);

    expect(decoded.valid).toBe(true);
    expect(decoded.algorithm).toBe("HS256");
    expect(decoded.payload?.sub).toBe("analyst");
    expect(decoded.signatureB64Url).toBe("sig_part_123");
    expect(decoded.isExpired).toBe(false);

    const expired = decodeJwt(token, 2000000000 * 1000);
    expect(expired.isExpired).toBe(true);
  });

  it("rejects malformed JWT", () => {
    expect(decodeJwt("not.a.valid.jwt.token").valid).toBe(false);
    expect(decodeJwt("abc").valid).toBe(false);
  });

  it("round-trips Base64 and Base64URL with UTF-8", () => {
    const sample = "FoxTrace 🦊 Camoucat +/=";
    const b64 = encodeBase64(sample, false);
    const b64url = encodeBase64(sample, true);
    expect(b64url).not.toContain("+");
    expect(b64url).not.toContain("/");
    expect(b64url).not.toContain("=");
    expect(decodeBase64(b64).utf8).toBe(sample);
    expect(decodeBase64(b64url).utf8).toBe(sample);
  });

  it("encodes, decodes, and dumps Hex bytes", () => {
    const bytes = decodeHex("0x46 6f:78,54-72_61 63 65");
    expect(new TextDecoder().decode(bytes)).toBe("FoxTrace");
    expect(encodeHex(bytes)).toBe("466f785472616365");
    const dump = formatHexDump(bytes);
    expect(dump).toContain("00000000  46 6f 78 54 72 61 63 65");
    expect(dump).toContain("|FoxTrace");
    expect(() => decodeHex("abc")).toThrow(/odd length/i);
  });

  it("encodes and decodes URL strings", () => {
    expect(encodeUrl("a b+c=1", true)).toBe("a+b%2Bc%3D1");
    expect(decodeUrl("a+b%2Bc%3D1", true)).toBe("a b+c=1");
    expect(decodeUrl("a+b", false)).toBe("a+b");
  });

  it("compresses and decompresses gzip, zlib (deflate), and raw deflate", async () => {
    const text = "FoxTrace SpiderMonkey Wasm capture payload ".repeat(32);
    const raw = new TextEncoder().encode(text);

    for (const fmt of ["gzip", "deflate", "deflate-raw"] as const) {
      const compressed = await compressBytes(raw, fmt);
      expect(compressed.byteLength).toBeLessThan(raw.byteLength);
      const inflated = await decompressBytes(compressed, fmt);
      expect(new TextDecoder().decode(inflated)).toBe(text);
    }

    const gz = await compressBytes(raw, "gzip");
    await expect(decompressBytes(gz, "gzip", 32)).rejects.toThrow(/safety limit/i);
  });

  it("parses and compares Float32 buffers across numeric, hex-le, and base64-le inputs", () => {
    const a = parseFloat32Input("[0.5, 1.0, -0.25, 2.0]", "numbers");
    const b = parseFloat32Input("0.5, 1.001, -0.25, 2.005", "numbers");
    const res = compareFloat32Buffers(a, b, 1e-6);

    expect(res.comparedLength).toBe(4);
    expect(res.identicalCount).toBe(2);
    expect(res.diffCount).toBe(2);
    expect(res.maxAbsDelta).toBeCloseTo(0.005, 5);
    expect(res.diffs.map((d) => d.index)).toEqual([1, 3]);

    // Raw little-endian hex encoding of [1.0, -2.0]
    const leBytes = new Uint8Array(new Float32Array([1.0, -2.0]).buffer);
    const parsedFromHex = parseFloat32Input(encodeHex(leBytes, " "), "hex-le");
    const parsedFromB64 = parseFloat32Input(encodeBase64(leBytes), "base64-le");
    expect(Array.from(parsedFromHex)).toEqual([1.0, -2.0]);
    expect(Array.from(parsedFromB64)).toEqual([1.0, -2.0]);
  });
});
