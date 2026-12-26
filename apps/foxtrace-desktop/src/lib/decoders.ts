export interface JwtDecodeResult {
  valid: boolean;
  error?: string;
  headerRaw?: string;
  payloadRaw?: string;
  header?: Record<string, unknown>;
  payload?: Record<string, unknown>;
  signatureB64Url?: string;
  algorithm?: string;
  issuedAtIso?: string;
  expiresAtIso?: string;
  notBeforeIso?: string;
  isExpired?: boolean;
}

export interface Base64DecodeResult {
  bytes: Uint8Array;
  utf8: string;
  hex: string;
}

export interface Float32DiffEntry {
  index: number;
  a: number;
  b: number;
  delta: number;
}

export interface Float32CompareResult {
  lengthA: number;
  lengthB: number;
  comparedLength: number;
  identicalCount: number;
  diffCount: number;
  maxAbsDelta: number;
  rmsDelta: number;
  l1Delta: number;
  diffs: Float32DiffEntry[];
  truncatedDiffs: boolean;
}

const MAX_DECOMPRESS_BYTES = 16 * 1024 * 1024;
const MAX_DIFF_ENTRIES = 2000;

export function decodeBase64(input: string): Base64DecodeResult {
  const cleaned = input.replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
  if (cleaned.length === 0) {
    return { bytes: new Uint8Array(0), utf8: "", hex: "" };
  }
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(cleaned)) {
    throw new Error("Invalid Base64 / Base64URL character sequence");
  }
  const padLen = (4 - (cleaned.length % 4)) % 4;
  const padded = cleaned + "=".repeat(padLen);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  const utf8 = new TextDecoder("utf-8", { fatal: false }).decode(bytes);
  return { bytes, utf8, hex: encodeHex(bytes) };
}

export function encodeBase64(input: string | Uint8Array, urlSafe = false): string {
  const bytes = typeof input === "string" ? new TextEncoder().encode(input) : input;
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const slice = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...slice);
  }
  const standard = btoa(binary);
  if (!urlSafe) {
    return standard;
  }
  return standard.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function encodeHex(bytes: Uint8Array, separator = ""): string {
  const parts: string[] = new Array(bytes.length);
  for (let i = 0; i < bytes.length; i++) {
    parts[i] = (bytes[i] ?? 0).toString(16).padStart(2, "0");
  }
  return parts.join(separator);
}

export function decodeHex(input: string): Uint8Array {
  const cleaned = input
    .replace(/0x/gi, "")
    .replace(/[\s,:_-]+/g, "");
  if (cleaned.length === 0) {
    return new Uint8Array(0);
  }
  if (cleaned.length % 2 !== 0) {
    throw new Error(`Hex input has odd length (${cleaned.length})`);
  }
  if (!/^[0-9a-fA-F]+$/.test(cleaned)) {
    throw new Error("Hex input contains non-hexadecimal characters");
  }
  const out = new Uint8Array(cleaned.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(cleaned.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function formatHexDump(bytes: Uint8Array, maxBytes = 65536): string {
  const limit = Math.min(bytes.length, maxBytes);
  const lines: string[] = [];
  for (let offset = 0; offset < limit; offset += 16) {
    const addr = offset.toString(16).padStart(8, "0");
    let hexLeft = "";
    let hexRight = "";
    let ascii = "";
    for (let j = 0; j < 16; j++) {
      const idx = offset + j;
      if (idx < limit) {
        const b = bytes[idx] ?? 0;
        const h = b.toString(16).padStart(2, "0");
        if (j < 8) {
          hexLeft += (hexLeft ? " " : "") + h;
        } else {
          hexRight += (hexRight ? " " : "") + h;
        }
        ascii += b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : ".";
      } else {
        if (j < 8) {
          hexLeft += (hexLeft ? " " : "") + "  ";
        } else {
          hexRight += (hexRight ? " " : "") + "  ";
        }
        ascii += " ";
      }
    }
    lines.push(`${addr}  ${hexLeft.padEnd(23, " ")}  ${hexRight.padEnd(23, " ")}  |${ascii}|`);
  }
  if (bytes.length > maxBytes) {
    lines.push(`... truncated (${bytes.length - maxBytes} additional bytes) ...`);
  }
  return lines.join("\n");
}

export function decodeJwt(token: string, nowMs = Date.now()): JwtDecodeResult {
  const trimmed = token.trim().replace(/^Bearer\s+/i, "");
  const parts = trimmed.split(".");
  if (parts.length !== 3) {
    return {
      valid: false,
      error: `Expected 3 dot-separated JWT segments, got ${parts.length}`,
    };
  }
  const [headerPart, payloadPart, signaturePart] = parts;
  if (!headerPart || !payloadPart) {
    return { valid: false, error: "JWT header or payload segment is empty" };
  }
  try {
    const headerRaw = decodeBase64(headerPart).utf8;
    const payloadRaw = decodeBase64(payloadPart).utf8;
    const header = JSON.parse(headerRaw) as Record<string, unknown>;
    const payload = JSON.parse(payloadRaw) as Record<string, unknown>;
    const iat = typeof payload.iat === "number" ? payload.iat : undefined;
    const exp = typeof payload.exp === "number" ? payload.exp : undefined;
    const nbf = typeof payload.nbf === "number" ? payload.nbf : undefined;

    return {
      valid: true,
      headerRaw: JSON.stringify(header, null, 2),
      payloadRaw: JSON.stringify(payload, null, 2),
      header,
      payload,
      signatureB64Url: signaturePart ?? "",
      algorithm: typeof header.alg === "string" ? header.alg : undefined,
      issuedAtIso: iat !== undefined ? new Date(iat * 1000).toISOString() : undefined,
      expiresAtIso: exp !== undefined ? new Date(exp * 1000).toISOString() : undefined,
      notBeforeIso: nbf !== undefined ? new Date(nbf * 1000).toISOString() : undefined,
      isExpired: exp !== undefined ? exp * 1000 < nowMs : undefined,
    };
  } catch (err) {
    return {
      valid: false,
      error: err instanceof Error ? err.message : "Failed to parse JWT segments",
    };
  }
}

export function encodeUrl(input: string, formMode = false): string {
  const encoded = encodeURIComponent(input);
  return formMode ? encoded.replace(/%20/g, "+") : encoded;
}

export function decodeUrl(input: string, plusAsSpace = true): string {
  const normalized = plusAsSpace ? input.replace(/\+/g, "%20") : input;
  return decodeURIComponent(normalized);
}

export type CompressionFormatKind = "gzip" | "deflate" | "deflate-raw";

async function readBoundedStream(
  stream: ReadableStream<Uint8Array>,
  maxBytes: number,
): Promise<Uint8Array> {
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) {
        break;
      }
      if (value) {
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel("Output exceeded safety cap");
          throw new Error(`Decompressed output exceeds ${maxBytes} byte safety limit`);
        }
        chunks.push(value);
      }
    }
  } finally {
    reader.releaseLock();
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

export async function compressBytes(
  input: Uint8Array,
  format: CompressionFormatKind,
): Promise<Uint8Array> {
  if (typeof CompressionStream === "undefined") {
    throw new Error("CompressionStream API is unavailable in this runtime");
  }
  const cs = new CompressionStream(format);
  const writer = cs.writable.getWriter();
  const writePromise = writer
    .write(input as unknown as BufferSource)
    .then(() => writer.close());
  const readPromise = readBoundedStream(cs.readable, MAX_DECOMPRESS_BYTES);
  const [, compressed] = await Promise.all([writePromise, readPromise]);
  return compressed;
}

export async function decompressBytes(
  input: Uint8Array,
  format: CompressionFormatKind,
  maxOutputBytes = MAX_DECOMPRESS_BYTES,
): Promise<Uint8Array> {
  if (typeof DecompressionStream === "undefined") {
    throw new Error("DecompressionStream API is unavailable in this runtime");
  }
  const ds = new DecompressionStream(format);
  const writer = ds.writable.getWriter();
  const writePromise = writer
    .write(input as unknown as BufferSource)
    .then(() => writer.close())
    .catch((err) => {
      throw err;
    });
  const readPromise = readBoundedStream(ds.readable, maxOutputBytes);
  const [, output] = await Promise.all([writePromise, readPromise]);
  return output;
}

export function parseFloat32Input(
  input: string,
  mode: "numbers" | "hex-le" | "base64-le" = "numbers",
): Float32Array {
  const trimmed = input.trim();
  if (!trimmed) {
    return new Float32Array(0);
  }
  if (mode === "hex-le" || mode === "base64-le") {
    const bytes = mode === "hex-le" ? decodeHex(trimmed) : decodeBase64(trimmed).bytes;
    if (bytes.byteLength % 4 !== 0) {
      throw new Error(
        `Byte length ${bytes.byteLength} is not a multiple of 4 for Float32Array`,
      );
    }
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const out = new Float32Array(bytes.byteLength / 4);
    for (let i = 0; i < out.length; i++) {
      out[i] = view.getFloat32(i * 4, true);
    }
    return out;
  }

  if (trimmed.startsWith("[")) {
    const parsed = JSON.parse(trimmed) as unknown;
    if (!Array.isArray(parsed)) {
      throw new Error("JSON Float32 input must be an array of numbers");
    }
    const out = new Float32Array(parsed.length);
    for (let i = 0; i < parsed.length; i++) {
      const n = Number(parsed[i]);
      if (Number.isNaN(n)) {
        throw new Error(`Invalid numeric element at index ${i}`);
      }
      out[i] = n;
    }
    return out;
  }

  const tokens = trimmed.split(/[\s,;]+/).filter(Boolean);
  const out = new Float32Array(tokens.length);
  for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i] ?? "";
    const n = Number(token);
    if (Number.isNaN(n)) {
      throw new Error(`Invalid number "${token}" at index ${i}`);
    }
    out[i] = n;
  }
  return out;
}

export function compareFloat32Buffers(
  a: Float32Array,
  b: Float32Array,
  epsilon = 0,
): Float32CompareResult {
  const comparedLength = Math.min(a.length, b.length);
  let identicalCount = 0;
  let diffCount = 0;
  let maxAbsDelta = 0;
  let sumSq = 0;
  let l1Delta = 0;
  const diffs: Float32DiffEntry[] = [];
  let truncatedDiffs = false;

  for (let i = 0; i < comparedLength; i++) {
    const va = a[i] ?? 0;
    const vb = b[i] ?? 0;
    const delta = vb - va;
    const absDelta = Math.abs(delta);
    if (absDelta <= epsilon) {
      identicalCount++;
    } else {
      diffCount++;
      if (absDelta > maxAbsDelta) {
        maxAbsDelta = absDelta;
      }
      sumSq += delta * delta;
      l1Delta += absDelta;
      if (diffs.length < MAX_DIFF_ENTRIES) {
        diffs.push({ index: i, a: va, b: vb, delta });
      } else {
        truncatedDiffs = true;
      }
    }
  }

  const rmsDelta = comparedLength > 0 ? Math.sqrt(sumSq / comparedLength) : 0;
  return {
    lengthA: a.length,
    lengthB: b.length,
    comparedLength,
    identicalCount,
    diffCount,
    maxAbsDelta,
    rmsDelta,
    l1Delta,
    diffs,
    truncatedDiffs,
  };
}
