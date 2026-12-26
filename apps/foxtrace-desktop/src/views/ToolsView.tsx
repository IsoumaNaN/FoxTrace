import { useMemo, useState } from "react";
import { HexViewer } from "../components/HexViewer";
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
  parseFloat32Input,
  type CompressionFormatKind,
} from "../lib/decoders";

type ToolTab = "jwt" | "base64" | "hex" | "url" | "compress" | "float32";

export function ToolsView() {
  const [tab, setTab] = useState<ToolTab>("jwt");

  // JWT
  const [jwtInput, setJwtInput] = useState("");
  const jwtResult = useMemo(() => (jwtInput.trim() ? decodeJwt(jwtInput) : null), [jwtInput]);

  // Base64
  const [b64Input, setB64Input] = useState("");
  const [b64Mode, setB64Mode] = useState<"decode" | "encode" | "encode-url">("decode");
  const b64Result = useMemo(() => {
    if (!b64Input) return null;
    try {
      if (b64Mode === "decode") {
        return { ok: true as const, kind: "decoded" as const, decoded: decodeBase64(b64Input) };
      }
      return {
        ok: true as const,
        kind: "encoded" as const,
        encoded: encodeBase64(b64Input, b64Mode === "encode-url"),
      };
    } catch (err) {
      return { ok: false as const, error: err instanceof Error ? err.message : String(err) };
    }
  }, [b64Input, b64Mode]);

  // Hex
  const [hexInput, setHexInput] = useState("");
  const [hexMode, setHexMode] = useState<"decode" | "encode">("decode");
  const hexResult = useMemo(() => {
    if (!hexInput) return null;
    try {
      if (hexMode === "decode") {
        const bytes = decodeHex(hexInput);
        return {
          ok: true as const,
          kind: "decoded" as const,
          bytes,
          utf8: new TextDecoder("utf-8", { fatal: false }).decode(bytes),
        };
      }
      const bytes = new TextEncoder().encode(hexInput);
      return { ok: true as const, kind: "encoded" as const, hex: encodeHex(bytes, " "), bytes };
    } catch (err) {
      return { ok: false as const, error: err instanceof Error ? err.message : String(err) };
    }
  }, [hexInput, hexMode]);

  // URL
  const [urlInput, setUrlInput] = useState("");
  const [urlMode, setUrlMode] = useState<"decode" | "encode">("decode");
  const [urlPlusSpace, setUrlPlusSpace] = useState(true);
  const urlResult = useMemo(() => {
    if (!urlInput) return null;
    try {
      return {
        ok: true as const,
        text:
          urlMode === "decode"
            ? decodeUrl(urlInput, urlPlusSpace)
            : encodeUrl(urlInput, urlPlusSpace),
      };
    } catch (err) {
      return { ok: false as const, error: err instanceof Error ? err.message : String(err) };
    }
  }, [urlInput, urlMode, urlPlusSpace]);

  // Zlib / Gzip
  const [compInput, setCompInput] = useState("");
  const [compEncoding, setCompEncoding] = useState<"base64" | "hex">("base64");
  const [compFormat, setCompFormat] = useState<CompressionFormatKind>("gzip");
  const [compOutput, setCompOutput] = useState<string>("");
  const [compBytes, setCompBytes] = useState<Uint8Array | null>(null);
  const [compError, setCompError] = useState<string | null>(null);

  const handleDecompress = async () => {
    setCompError(null);
    setCompOutput("");
    setCompBytes(null);
    try {
      const raw =
        compEncoding === "base64" ? decodeBase64(compInput).bytes : decodeHex(compInput);
      const inflated = await decompressBytes(raw, compFormat);
      setCompBytes(inflated);
      setCompOutput(new TextDecoder("utf-8", { fatal: false }).decode(inflated));
    } catch (err) {
      setCompError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleCompress = async () => {
    setCompError(null);
    setCompOutput("");
    setCompBytes(null);
    try {
      const raw = new TextEncoder().encode(compInput);
      const deflated = await compressBytes(raw, compFormat);
      setCompBytes(deflated);
      setCompOutput(
        compEncoding === "base64" ? encodeBase64(deflated) : encodeHex(deflated, ""),
      );
    } catch (err) {
      setCompError(err instanceof Error ? err.message : String(err));
    }
  };

  // Float32 Buffer Compare
  const [f32Mode, setF32Mode] = useState<"numbers" | "hex-le" | "base64-le">("numbers");
  const [f32A, setF32A] = useState("0.125, -0.5, 0.99998, 0.25");
  const [f32B, setF32B] = useState("0.125, -0.50002, 0.99998, 0.251");
  const [f32Eps, setF32Eps] = useState("0.000001");

  const f32Result = useMemo(() => {
    try {
      const a = parseFloat32Input(f32A, f32Mode);
      const b = parseFloat32Input(f32B, f32Mode);
      const eps = Math.max(0, Number(f32Eps) || 0);
      return { ok: true as const, data: compareFloat32Buffers(a, b, eps) };
    } catch (err) {
      return { ok: false as const, error: err instanceof Error ? err.message : String(err) };
    }
  }, [f32A, f32B, f32Mode, f32Eps]);

  return (
    <div className="view-container">
      <div className="subtabs">
        {(
          [
            ["jwt", "JWT Inspector"],
            ["base64", "Base64 / Base64URL"],
            ["hex", "Hex / ASCII Dump"],
            ["url", "URL Codec"],
            ["compress", "Zlib / Gzip"],
            ["float32", "Float32 Buffer Compare"],
          ] as const
        ).map(([id, label]) => (
          <button
            key={id}
            type="button"
            className={`subtab${tab === id ? " active" : ""}`}
            onClick={() => setTab(id)}
          >
            {label}
          </button>
        ))}
        <span style={{ marginLeft: "auto", fontSize: 11, color: "var(--text-muted)", paddingRight: 8 }}>
          100% Offline Local Decoders
        </span>
      </div>

      <div className="pane-scroll" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
        {tab === "jwt" && (
          <>
            <textarea
              className="textarea mono"
              rows={4}
              value={jwtInput}
              onChange={(e) => setJwtInput(e.target.value)}
              placeholder="Paste JWT token (optional 'Bearer ' prefix stripped automatically)..."
            />
            {jwtResult && !jwtResult.valid && (
              <div className="wb-banner danger">{jwtResult.error}</div>
            )}
            {jwtResult?.valid && (
              <>
                <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                  <span className="pill info mono">alg: {jwtResult.algorithm ?? "unknown"}</span>
                  {jwtResult.issuedAtIso && <span className="pill mono">iat: {jwtResult.issuedAtIso}</span>}
                  {jwtResult.expiresAtIso && (
                    <span className={`pill mono ${jwtResult.isExpired ? "danger" : "ok"}`}>
                      exp: {jwtResult.expiresAtIso} ({jwtResult.isExpired ? "EXPIRED" : "VALID WINDOW"})
                    </span>
                  )}
                  <span className="pill warn">Signature not cryptographically verified offline</span>
                </div>
                <div className="form-grid">
                  <div>
                    <div className="form-label" style={{ marginBottom: 4 }}>Header</div>
                    <pre className="code-block">{jwtResult.headerRaw}</pre>
                  </div>
                  <div>
                    <div className="form-label" style={{ marginBottom: 4 }}>Payload</div>
                    <pre className="code-block">{jwtResult.payloadRaw}</pre>
                  </div>
                </div>
                <div>
                  <div className="form-label" style={{ marginBottom: 4 }}>Signature (Base64URL)</div>
                  <pre className="code-block">{jwtResult.signatureB64Url}</pre>
                </div>
              </>
            )}
          </>
        )}

        {tab === "base64" && (
          <>
            <div style={{ display: "flex", gap: 6 }}>
              {(
                [
                  ["decode", "Decode Base64 / Base64URL"],
                  ["encode", "Encode Standard Base64"],
                  ["encode-url", "Encode Base64URL"],
                ] as const
              ).map(([m, label]) => (
                <button
                  key={m}
                  type="button"
                  className={`btn btn-sm${b64Mode === m ? " btn-primary" : ""}`}
                  onClick={() => setB64Mode(m)}
                >
                  {label}
                </button>
              ))}
            </div>
            <textarea
              className="textarea mono"
              rows={5}
              value={b64Input}
              onChange={(e) => setB64Input(e.target.value)}
              placeholder="Enter Base64 / Base64URL or UTF-8 text..."
            />
            {b64Result && !b64Result.ok && <div className="wb-banner danger">{b64Result.error}</div>}
            {b64Result?.ok && b64Result.kind === "encoded" && (
              <pre className="code-block">{b64Result.encoded}</pre>
            )}
            {b64Result?.ok && b64Result.kind === "decoded" && (
              <>
                <div className="form-label">UTF-8 Preview ({b64Result.decoded.bytes.length} bytes)</div>
                <pre className="code-block">{b64Result.decoded.utf8}</pre>
                <div className="form-label">Hex Dump</div>
                <HexViewer bytes={b64Result.decoded.bytes} />
              </>
            )}
          </>
        )}

        {tab === "hex" && (
          <>
            <div style={{ display: "flex", gap: 6 }}>
              <button
                type="button"
                className={`btn btn-sm${hexMode === "decode" ? " btn-primary" : ""}`}
                onClick={() => setHexMode("decode")}
              >
                Hex → UTF-8 & Dump
              </button>
              <button
                type="button"
                className={`btn btn-sm${hexMode === "encode" ? " btn-primary" : ""}`}
                onClick={() => setHexMode("encode")}
              >
                UTF-8 → Hex
              </button>
            </div>
            <textarea
              className="textarea mono"
              rows={5}
              value={hexInput}
              onChange={(e) => setHexInput(e.target.value)}
              placeholder={hexMode === "decode" ? "46 6f 78 54 72 61 63 65 or 0x46..." : "Enter text to encode to hex..."}
            />
            {hexResult && !hexResult.ok && <div className="wb-banner danger">{hexResult.error}</div>}
            {hexResult?.ok && hexResult.kind === "encoded" && (
              <pre className="code-block">{hexResult.hex}</pre>
            )}
            {hexResult?.ok && hexResult.kind === "decoded" && (
              <>
                <div className="form-label">UTF-8 ({hexResult.bytes.length} bytes)</div>
                <pre className="code-block">{hexResult.utf8}</pre>
                <div className="form-label">Hex / ASCII Dump</div>
                <HexViewer bytes={hexResult.bytes} />
              </>
            )}
          </>
        )}

        {tab === "url" && (
          <>
            <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
              <button
                type="button"
                className={`btn btn-sm${urlMode === "decode" ? " btn-primary" : ""}`}
                onClick={() => setUrlMode("decode")}
              >
                Decode URL
              </button>
              <button
                type="button"
                className={`btn btn-sm${urlMode === "encode" ? " btn-primary" : ""}`}
                onClick={() => setUrlMode("encode")}
              >
                Encode URL
              </button>
              <label className="check-label">
                <input
                  type="checkbox"
                  checked={urlPlusSpace}
                  onChange={(e) => setUrlPlusSpace(e.target.checked)}
                />
                Treat <code>+</code> as space (form-urlencoded)
              </label>
            </div>
            <textarea
              className="textarea mono"
              rows={4}
              value={urlInput}
              onChange={(e) => setUrlInput(e.target.value)}
              placeholder="Paste URL-encoded query or raw string..."
            />
            {urlResult && !urlResult.ok && <div className="wb-banner danger">{urlResult.error}</div>}
            {urlResult?.ok && <pre className="code-block">{urlResult.text}</pre>}
          </>
        )}

        {tab === "compress" && (
          <>
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
              <select
                className="select"
                value={compFormat}
                onChange={(e) => setCompFormat(e.target.value as CompressionFormatKind)}
              >
                <option value="gzip">Gzip (RFC 1952)</option>
                <option value="deflate">Zlib (RFC 1950)</option>
                <option value="deflate-raw">Raw Deflate (RFC 1951)</option>
              </select>
              <select
                className="select"
                value={compEncoding}
                onChange={(e) => setCompEncoding(e.target.value as "base64" | "hex")}
              >
                <option value="base64">Wire Format: Base64</option>
                <option value="hex">Wire Format: Hex</option>
              </select>
              <button type="button" className="btn btn-primary btn-sm" onClick={() => void handleDecompress()}>
                Inflate / Decompress
              </button>
              <button type="button" className="btn btn-sm" onClick={() => void handleCompress()}>
                Deflate / Compress Text
              </button>
            </div>
            <textarea
              className="textarea mono"
              rows={5}
              value={compInput}
              onChange={(e) => setCompInput(e.target.value)}
              placeholder="Paste Base64 or Hex compressed bytes to inflate, or plain UTF-8 text to compress..."
            />
            {compError && <div className="wb-banner danger">{compError}</div>}
            {compOutput && (
              <>
                <div className="form-label">Output ({compBytes?.length ?? 0} bytes)</div>
                <pre className="code-block">{compOutput}</pre>
                {compBytes && <HexViewer bytes={compBytes} />}
              </>
            )}
          </>
        )}

        {tab === "float32" && (
          <>
            <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
              <select
                className="select"
                value={f32Mode}
                onChange={(e) => setF32Mode(e.target.value as "numbers" | "hex-le" | "base64-le")}
              >
                <option value="numbers">Input: JSON / CSV Float Numbers</option>
                <option value="hex-le">Input: Raw Little-Endian Hex Bytes</option>
                <option value="base64-le">Input: Raw Little-Endian Base64 Bytes</option>
              </select>
              <label className="form-label" style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                Epsilon tolerance:
                <input
                  className="input mono"
                  value={f32Eps}
                  onChange={(e) => setF32Eps(e.target.value)}
                  style={{ width: 110 }}
                />
              </label>
            </div>

            <div className="form-grid">
              <div className="form-field">
                <label className="form-label">Buffer A (Baseline / AudioBuffer / WebGL)</label>
                <textarea
                  className="textarea mono"
                  rows={4}
                  value={f32A}
                  onChange={(e) => setF32A(e.target.value)}
                />
              </div>
              <div className="form-field">
                <label className="form-label">Buffer B (Spoofed / Second Capture)</label>
                <textarea
                  className="textarea mono"
                  rows={4}
                  value={f32B}
                  onChange={(e) => setF32B(e.target.value)}
                />
              </div>
            </div>

            {!f32Result.ok ? (
              <div className="wb-banner danger">{f32Result.error}</div>
            ) : (
              <>
                <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                  <span className="pill mono">len A/B: {f32Result.data.lengthA}/{f32Result.data.lengthB}</span>
                  <span className="pill ok mono">identical: {f32Result.data.identicalCount}</span>
                  <span className={`pill mono ${f32Result.data.diffCount > 0 ? "warn" : "ok"}`}>
                    diffs: {f32Result.data.diffCount}
                  </span>
                  <span className="pill mono">max |Δ|: {f32Result.data.maxAbsDelta.toExponential(4)}</span>
                  <span className="pill mono">RMS Δ: {f32Result.data.rmsDelta.toExponential(4)}</span>
                  <span className="pill mono">L1 Δ: {f32Result.data.l1Delta.toExponential(4)}</span>
                </div>

                {f32Result.data.diffs.length > 0 && (
                  <table className="kv-table">
                    <thead>
                      <tr>
                        <th>Index</th>
                        <th>Buffer A</th>
                        <th>Buffer B</th>
                        <th>Delta (B - A)</th>
                      </tr>
                    </thead>
                    <tbody>
                      {f32Result.data.diffs.map((d) => (
                        <tr key={d.index}>
                          <td className="mono">{d.index}</td>
                          <td className="mono">{d.a}</td>
                          <td className="mono">{d.b}</td>
                          <td className="mono" style={{ color: "var(--warn)" }}>
                            {d.delta.toExponential(5)}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </>
            )}
          </>
        )}
      </div>
    </div>
  );
}
