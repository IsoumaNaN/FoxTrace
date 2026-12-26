use std::io::Read;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use flate2::read::{GzDecoder, ZlibDecoder};
use percent_encoding::{NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::error::ApiError;

const MAX_TOOL_INPUT_BYTES: usize = 2 * 1024 * 1024;
const MAX_DECOMPRESS_OUTPUT_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Deserialize)]
pub struct DecodeRequest {
    pub mode: String,
    pub input: String,
    #[serde(default)]
    pub compare_input: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecodeResponse {
    pub ok: bool,
    pub mode: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_json: Option<Value>,
    pub byte_length: usize,
}

fn decode_flexible_base64(raw: &str) -> Result<Vec<u8>, ApiError> {
    let cleaned: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    for engine in [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD] {
        if let Ok(bytes) = engine.decode(&cleaned) {
            return Ok(bytes);
        }
    }
    Err(ApiError::BadRequest("invalid base64 input".to_owned()))
}

fn decode_flexible_hex(raw: &str) -> Result<Vec<u8>, ApiError> {
    let cleaned: String = raw
        .trim()
        .replace("0x", "")
        .replace("0X", "")
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':' && *c != ',')
        .collect();
    hex::decode(&cleaned).map_err(|e| ApiError::BadRequest(format!("invalid hex input: {e}")))
}

fn decode_binary_input(raw: &str) -> Result<Vec<u8>, ApiError> {
    let trimmed = raw.trim();
    if trimmed.starts_with("0x") || trimmed.starts_with("0X") {
        return decode_flexible_hex(trimmed);
    }
    if !trimmed.is_empty()
        && trimmed.len().is_multiple_of(2)
        && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
        && let Ok(bytes) = hex::decode(trimmed)
    {
        return Ok(bytes);
    }
    decode_flexible_base64(trimmed)
}

fn read_bounded_stream<R: Read>(mut reader: R) -> Result<Vec<u8>, ApiError> {
    let mut out = Vec::new();
    let cap = (MAX_DECOMPRESS_OUTPUT_BYTES as u64).saturating_add(1);
    reader
        .by_ref()
        .take(cap)
        .read_to_end(&mut out)
        .map_err(|e| ApiError::BadRequest(format!("decompression failed: {e}")))?;
    if out.len() > MAX_DECOMPRESS_OUTPUT_BYTES {
        return Err(ApiError::PayloadTooLarge(format!(
            "decompressed output exceeds {MAX_DECOMPRESS_OUTPUT_BYTES} byte limit"
        )));
    }
    Ok(out)
}

fn parse_float32_list(raw: &str) -> Result<Vec<f32>, ApiError> {
    let trimmed = raw.trim();
    if trimmed.starts_with('[') {
        let vals: Vec<f32> = serde_json::from_str(trimmed)
            .map_err(|e| ApiError::BadRequest(format!("invalid JSON float array: {e}")))?;
        return Ok(vals);
    }
    if trimmed.contains(',') || trimmed.contains('.') || trimmed.contains(' ') {
        let mut parsed = Vec::new();
        let mut all_ok = true;
        for part in trimmed.split([',', ' ', '\n', '\r', '\t']) {
            let p = part.trim();
            if p.is_empty() {
                continue;
            }
            match p.parse::<f32>() {
                Ok(v) => parsed.push(v),
                Err(_) => {
                    all_ok = false;
                    break;
                }
            }
        }
        if all_ok && !parsed.is_empty() {
            return Ok(parsed);
        }
    }
    let bytes = decode_binary_input(trimmed)?;
    if !bytes.len().is_multiple_of(4) {
        return Err(ApiError::BadRequest(format!(
            "raw Float32 byte buffer length {} is not a multiple of 4",
            bytes.len()
        )));
    }
    let mut out = Vec::with_capacity(bytes.len() / 4);
    for chunk in bytes.as_chunks::<4>().0 {
        out.push(f32::from_le_bytes(*chunk));
    }
    Ok(out)
}

pub fn execute_decode_tool(req: &DecodeRequest) -> Result<DecodeResponse, ApiError> {
    if req.input.len() > MAX_TOOL_INPUT_BYTES {
        return Err(ApiError::PayloadTooLarge(
            "decode tool input exceeds 2 MiB limit".to_owned(),
        ));
    }
    let mode = req.mode.trim().to_ascii_lowercase();
    match mode.as_str() {
        "jwt" => {
            let parts: Vec<&str> = req.input.trim().split('.').collect();
            if parts.len() != 3 {
                return Err(ApiError::BadRequest(
                    "JWT must contain exactly 3 dot-separated segments".to_owned(),
                ));
            }
            let header_bytes = decode_flexible_base64(parts[0])?;
            let payload_bytes = decode_flexible_base64(parts[1])?;
            let header: Value = serde_json::from_slice(&header_bytes)
                .map_err(|e| ApiError::BadRequest(format!("invalid JWT header JSON: {e}")))?;
            let payload: Value = serde_json::from_slice(&payload_bytes)
                .map_err(|e| ApiError::BadRequest(format!("invalid JWT payload JSON: {e}")))?;
            Ok(DecodeResponse {
                ok: true,
                mode,
                output_text: None,
                output_json: Some(json!({
                    "header": header,
                    "payload": payload,
                    "signature_b64url": parts[2]
                })),
                byte_length: header_bytes.len() + payload_bytes.len(),
            })
        }
        "base64_decode" => {
            let bytes = decode_flexible_base64(&req.input)?;
            let len = bytes.len();
            let (text, hex_json) = match String::from_utf8(bytes) {
                Ok(s) => (Some(s), None),
                Err(err) => {
                    let raw = err.into_bytes();
                    (None, Some(json!({ "hex": hex::encode(&raw) })))
                }
            };
            Ok(DecodeResponse {
                ok: true,
                mode,
                output_text: text,
                output_json: hex_json,
                byte_length: len,
            })
        }
        "base64_encode" => {
            let encoded = STANDARD.encode(req.input.as_bytes());
            let len = encoded.len();
            Ok(DecodeResponse {
                ok: true,
                mode,
                output_text: Some(encoded),
                output_json: None,
                byte_length: len,
            })
        }
        "hex_decode" => {
            let bytes = decode_flexible_hex(&req.input)?;
            let len = bytes.len();
            let (text, fallback) = match String::from_utf8(bytes) {
                Ok(s) => (Some(s), None),
                Err(err) => {
                    let raw = err.into_bytes();
                    (None, Some(json!({ "base64": STANDARD.encode(&raw) })))
                }
            };
            Ok(DecodeResponse {
                ok: true,
                mode,
                output_text: text,
                output_json: fallback,
                byte_length: len,
            })
        }
        "hex_encode" => {
            let encoded = hex::encode(req.input.as_bytes());
            let len = encoded.len();
            Ok(DecodeResponse {
                ok: true,
                mode,
                output_text: Some(encoded),
                output_json: None,
                byte_length: len,
            })
        }
        "url_decode" => {
            let decoded = percent_decode_str(&req.input)
                .decode_utf8()
                .map_err(|e| ApiError::BadRequest(format!("invalid UTF-8 after URL decode: {e}")))?
                .into_owned();
            let len = decoded.len();
            Ok(DecodeResponse {
                ok: true,
                mode,
                output_text: Some(decoded),
                output_json: None,
                byte_length: len,
            })
        }
        "url_encode" => {
            let encoded = utf8_percent_encode(&req.input, NON_ALPHANUMERIC).to_string();
            let len = encoded.len();
            Ok(DecodeResponse {
                ok: true,
                mode,
                output_text: Some(encoded),
                output_json: None,
                byte_length: len,
            })
        }
        "zlib_decompress" => {
            let compressed = decode_binary_input(&req.input)?;
            let out = read_bounded_stream(ZlibDecoder::new(compressed.as_slice()))?;
            let len = out.len();
            let (text, hex_json) = match String::from_utf8(out) {
                Ok(s) => (Some(s), None),
                Err(err) => (None, Some(json!({ "hex": hex::encode(err.into_bytes()) }))),
            };
            Ok(DecodeResponse {
                ok: true,
                mode,
                output_text: text,
                output_json: hex_json,
                byte_length: len,
            })
        }
        "gzip_decompress" => {
            let compressed = decode_binary_input(&req.input)?;
            let out = read_bounded_stream(GzDecoder::new(compressed.as_slice()))?;
            let len = out.len();
            let (text, hex_json) = match String::from_utf8(out) {
                Ok(s) => (Some(s), None),
                Err(err) => (None, Some(json!({ "hex": hex::encode(err.into_bytes()) }))),
            };
            Ok(DecodeResponse {
                ok: true,
                mode,
                output_text: text,
                output_json: hex_json,
                byte_length: len,
            })
        }
        "float32_diff" => {
            let other_raw = req.compare_input.as_deref().ok_or_else(|| {
                ApiError::BadRequest("float32_diff requires compare_input".to_owned())
            })?;
            if other_raw.len() > MAX_TOOL_INPUT_BYTES {
                return Err(ApiError::PayloadTooLarge(
                    "compare_input exceeds 2 MiB limit".to_owned(),
                ));
            }
            let a = parse_float32_list(&req.input)?;
            let b = parse_float32_list(other_raw)?;
            let common = a.len().min(b.len());
            let mut max_abs_diff: f64 = 0.0;
            let mut max_ulp_diff: u32 = 0;
            let mut mismatch_count: usize = 0;
            let mut diffs = Vec::new();

            for (i, (&va, &vb)) in a.iter().zip(b.iter()).enumerate() {
                let abs_d = ((va as f64) - (vb as f64)).abs();
                let ulp_d = va.to_bits().abs_diff(vb.to_bits());
                if abs_d > max_abs_diff {
                    max_abs_diff = abs_d;
                }
                if ulp_d > max_ulp_diff {
                    max_ulp_diff = ulp_d;
                }
                if ulp_d != 0 {
                    mismatch_count += 1;
                    if diffs.len() < 256 {
                        diffs.push(json!({
                            "index": i,
                            "a": va,
                            "b": vb,
                            "abs_diff": abs_d,
                            "ulp_diff": ulp_d
                        }));
                    }
                }
            }

            Ok(DecodeResponse {
                ok: true,
                mode,
                output_text: None,
                output_json: Some(json!({
                    "len_a": a.len(),
                    "len_b": b.len(),
                    "compared": common,
                    "identical": a.len() == b.len() && mismatch_count == 0,
                    "mismatch_count": mismatch_count,
                    "max_abs_diff": max_abs_diff,
                    "max_ulp_diff": max_ulp_diff,
                    "diffs": diffs
                })),
                byte_length: common * 4,
            })
        }
        other => Err(ApiError::BadRequest(format!(
            "unsupported decode mode '{other}'"
        ))),
    }
}
