//! WP6.2 — Standalone Zero-Dependency Golden-Vector Regression Harness Exporter.
//!
//! Generates `golden_vector_<request_id>.mjs` + `golden_vector_<request_id>.meta.json`
//! from captured lineage, request detail, fingerprint telemetry, and verified `.ftrec`
//! deterministic replay slices without ever mutating session evidence or `blobs/`.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use foxtrace_deob::{DEFAULT_MAX_INPUT_BYTES, DeobLevel};
use foxtrace_proto::artifact::ArtifactKind;
use foxtrace_proto::atomic_write_file;
use foxtrace_recorder::{FtrecReplayContext, extract_ftrec_replay_context};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::error::ApiError;
use crate::fingerprints::{FingerprintQuery, query_fingerprints};
use crate::flow::trace_request_lineage;
use crate::security::atomic_write_json;
use crate::sources::{DeobfuscateRequest, deobfuscate_source};
use crate::store::{load_manifest, read_blob_bytes};
use crate::traffic::get_request_detail;
use crate::vm::{VmQuery, query_vm};

const MAX_HARNESS_SCRIPTS: usize = 32;
const MAX_HARNESS_WASM: usize = 8;
const MAX_WASM_EMBED_BYTES: usize = 4 * 1024 * 1024;
const MAX_REPLAY_SAMPLES: usize = 2_048;

#[derive(Debug, Clone, Deserialize)]
pub struct ExportGoldenVectorRequest {
    pub request_id: u64,
    pub output_dir: String,
    #[serde(default)]
    pub deob_level: Option<DeobLevel>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportGoldenVectorResponse {
    pub ok: bool,
    pub session_id: String,
    pub request_id: u64,
    pub harness_path: String,
    pub meta_path: String,
    pub scripts_included: usize,
    pub wasm_modules_included: usize,
    pub external_inputs_captured: usize,
    pub fingerprint_operations_captured: usize,
    pub expected_url: String,
    pub expected_method: String,
}

#[derive(Debug, Clone, Serialize)]
struct HarnessScriptBundle {
    sha256: String,
    url: String,
    deob_level: DeobLevel,
    code: String,
}

#[derive(Debug, Clone, Serialize)]
struct HarnessWasmBundle {
    sha256: String,
    url: String,
    byte_length: usize,
    bytes_base64: String,
}

#[derive(Debug, Clone, Default, Serialize)]
struct ReplaySeedVectors {
    math_random: Vec<f64>,
    date_now: Vec<f64>,
    performance_now: Vec<f64>,
    crypto_random_hex: Vec<String>,
    host_returns: Vec<Value>,
}

/// Validates and creates `output_dir`, strictly forbidding path traversal (`..`),
/// null/control characters, and any writes targeting the immutable `blobs/` store or
/// session evidence root.
fn validate_and_prepare_output_dir(
    session_dir: &Path,
    raw_output_dir: &str,
) -> Result<PathBuf, ApiError> {
    let trimmed = raw_output_dir.trim();
    if trimmed.is_empty()
        || trimmed.len() > 512
        || trimmed.chars().any(|c| c == '\0' || c.is_control())
    {
        return Err(ApiError::BadRequest(
            "output_dir must be a non-empty path without control characters".to_owned(),
        ));
    }

    let raw_path = Path::new(trimmed);
    let mut has_prefix = false;
    let mut has_root = false;
    for comp in raw_path.components() {
        match comp {
            Component::ParentDir => {
                return Err(ApiError::BadRequest(
                    "output_dir must not contain '..' parent traversal components".to_owned(),
                ));
            }
            Component::Prefix(_) => has_prefix = true,
            Component::RootDir => has_root = true,
            _ => {}
        }
    }
    if has_prefix && !has_root {
        return Err(ApiError::BadRequest(
            "output_dir must not be a drive-relative path".to_owned(),
        ));
    }

    let target = if raw_path.is_absolute() {
        raw_path.to_path_buf()
    } else {
        session_dir.join("derived").join(raw_path)
    };

    // Guard against clobbering immutable session evidence (`blobs/`, `recording/`, session root)
    // BEFORE creating any directories (resolving the nearest existing ancestor to defeat symlinks).
    let canon_session = fs::canonicalize(session_dir)?;
    let blobs_dir = session_dir.join("blobs");
    let recording_dir = session_dir.join("recording");
    let canon_blobs = blobs_dir.exists().then(|| fs::canonicalize(&blobs_dir).ok()).flatten();
    let canon_recording = recording_dir
        .exists()
        .then(|| fs::canonicalize(&recording_dir).ok())
        .flatten();

    let mut existing_ancestor = target.as_path();
    let mut missing_suffix: Vec<std::ffi::OsString> = Vec::new();
    while !existing_ancestor.exists() {
        let Some(name) = existing_ancestor.file_name() else {
            break;
        };
        missing_suffix.push(name.to_os_string());
        let Some(parent) = existing_ancestor.parent() else {
            break;
        };
        existing_ancestor = parent;
    }
    if existing_ancestor.exists() {
        let mut pre_resolved = fs::canonicalize(existing_ancestor)?;
        for part in missing_suffix.iter().rev() {
            pre_resolved.push(part);
        }
        if is_forbidden_evidence_target(
            &pre_resolved,
            &canon_session,
            canon_blobs.as_deref(),
            canon_recording.as_deref(),
        ) {
            return Err(ApiError::BadRequest(
                "output_dir must not target the session root or immutable blobs/recording directories"
                    .to_owned(),
            ));
        }
    }

    if target == session_dir
        || target.starts_with(&blobs_dir)
        || target.starts_with(&recording_dir)
    {
        return Err(ApiError::BadRequest(
            "output_dir must not target the session root or immutable blobs/recording directories"
                .to_owned(),
        ));
    }

    fs::create_dir_all(&target)?;
    let canon_target = fs::canonicalize(&target)?;
    if is_forbidden_evidence_target(
        &canon_target,
        &canon_session,
        canon_blobs.as_deref(),
        canon_recording.as_deref(),
    ) {
        return Err(ApiError::BadRequest(
            "output_dir must not resolve to the session root or immutable blobs/recording directories"
                .to_owned(),
        ));
    }

    Ok(canon_target)
}

fn is_forbidden_evidence_target(
    candidate: &Path,
    canon_session: &Path,
    canon_blobs: Option<&Path>,
    canon_recording: Option<&Path>,
) -> bool {
    if candidate == canon_session {
        return true;
    }
    if candidate.starts_with(canon_session.join("blobs"))
        || candidate.starts_with(canon_session.join("recording"))
    {
        return true;
    }
    if canon_blobs.is_some_and(|b| candidate.starts_with(b)) {
        return true;
    }
    if canon_recording.is_some_and(|r| candidate.starts_with(r)) {
        return true;
    }
    false
}

fn collect_replay_seed_vectors(ctx: &FtrecReplayContext, invocation_id: u64) -> ReplaySeedVectors {
    let mut seeds = ReplaySeedVectors::default();

    for chunk in ctx.external_inputs.iter().take(MAX_REPLAY_SAMPLES) {
        if invocation_id != 0 && chunk.invocation_id != 0 && chunk.invocation_id != invocation_id {
            continue;
        }
        let Some(val) = &chunk.payload_json else {
            if let Some(hex_str) = &chunk.payload_hex {
                seeds.crypto_random_hex.push(hex_str.clone());
            }
            continue;
        };
        let input_name = val
            .get("input")
            .or_else(|| val.get("kind"))
            .or_else(|| val.get("api"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let num_val = val
            .get("val")
            .or_else(|| val.get("value"))
            .and_then(Value::as_f64);

        match input_name {
            "Math.random" | "math_random" => {
                if let Some(v) = num_val {
                    seeds.math_random.push(v);
                }
            }
            "Date.now" | "date_now" => {
                if let Some(v) = num_val {
                    seeds.date_now.push(v);
                }
            }
            "performance.now" | "performance_now" => {
                if let Some(v) = num_val {
                    seeds.performance_now.push(v);
                }
            }
            "crypto.getRandomValues" | "get_random_values" => {
                if let Some(h) = val
                    .get("hex")
                    .or_else(|| val.get("bytes_hex"))
                    .and_then(Value::as_str)
                {
                    seeds.crypto_random_hex.push(h.to_owned());
                }
            }
            _ => {
                if let Some(v) = num_val
                    && (0.0..1.0).contains(&v)
                {
                    seeds.math_random.push(v);
                }
            }
        }
    }

    for chunk in ctx.host_returns.iter().take(MAX_REPLAY_SAMPLES) {
        if invocation_id != 0 && chunk.invocation_id != 0 && chunk.invocation_id != invocation_id {
            continue;
        }
        if let Some(val) = &chunk.payload_json {
            seeds.host_returns.push(val.clone());
        } else if let Some(text) = &chunk.payload_utf8 {
            seeds.host_returns.push(Value::String(text.clone()));
        }
    }

    seeds
}

fn render_golden_vector_mjs(
    canonical_request_id: u64,
    meta_filename: &str,
    meta_json: &Value,
) -> Result<String, ApiError> {
    let embedded_json = serde_json::to_string_pretty(meta_json)?;
    // Escape `</` and JS line-separator codepoints safely while keeping a valid JSON literal.
    let safe_json = embedded_json
        .replace("</", "<\\/")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029");

    Ok(format!(
        r#"// FoxTrace Standalone Golden-Vector Differential Regression Harness
// Request ID: {canonical_request_id}
// Metadata companion: {meta_filename}
// Zero external dependencies; compatible with Node.js >= 18 and Deno.

import vm from "node:vm";

const GOLDEN_VECTOR = {safe_json};

function createSeededEnv(vector) {{
  const seeds = vector.replay_seeds || {{}};
  const randSeq = Array.isArray(seeds.math_random) ? seeds.math_random : [];
  const dateSeq = Array.isArray(seeds.date_now) ? seeds.date_now : [];
  const perfSeq = Array.isArray(seeds.performance_now) ? seeds.performance_now : [];
  const cryptoHexSeq = Array.isArray(seeds.crypto_random_hex) ? seeds.crypto_random_hex : [];

  let randIdx = 0;
  let dateIdx = 0;
  let perfIdx = 0;
  let cryptoIdx = 0;

  const capturedRequests = [];

  const deterministicMath = Object.create(Math);
  deterministicMath.random = () => {{
    if (randIdx < randSeq.length) {{
      return Number(randSeq[randIdx++]);
    }}
    return 0.5;
  }};

  const OrigDate = Date;
  const nextDateMs = () => {{
    if (dateIdx < dateSeq.length) {{
      return Number(dateSeq[dateIdx++]);
    }}
    return 1766728000000;
  }};
  const DeterministicDate = new Proxy(OrigDate, {{
    construct(target, argList, newTarget) {{
      const args = argList.length === 0 ? [nextDateMs()] : argList;
      return Reflect.construct(target, args, newTarget);
    }},
    apply(target, _thisArg, argList) {{
      if (argList.length === 0) {{
        return new target(nextDateMs()).toString();
      }}
      return Reflect.apply(target, undefined, argList);
    }},
    get(target, prop, receiver) {{
      if (prop === "now") {{
        return nextDateMs;
      }}
      return Reflect.get(target, prop, receiver);
    }},
  }});

  const deterministicPerformance = {{
    now() {{
      if (perfIdx < perfSeq.length) {{
        return Number(perfSeq[perfIdx++]);
      }}
      return 100.0;
    }},
  }};

  const deterministicCrypto = {{
    getRandomValues(typedArray) {{
      const hex = cryptoIdx < cryptoHexSeq.length ? String(cryptoHexSeq[cryptoIdx++]) : "";
      const bytes = new Uint8Array(typedArray.buffer, typedArray.byteOffset, typedArray.byteLength);
      for (let i = 0; i < bytes.length; i++) {{
        const pair = hex.slice(i * 2, i * 2 + 2);
        bytes[i] = pair.length === 2 ? parseInt(pair, 16) & 0xff : (i * 31 + 7) & 0xff;
      }}
      return typedArray;
    }},
  }};

  const normalizeHeaders = (hdrs) => {{
    const out = {{}};
    if (!hdrs) return out;
    if (typeof hdrs.forEach === "function") {{
      hdrs.forEach((v, k) => {{ out[String(k).toLowerCase()] = String(v); }});
    }} else if (Array.isArray(hdrs)) {{
      for (const entry of hdrs) {{
        if (Array.isArray(entry) && entry.length >= 2) {{
          out[String(entry[0]).toLowerCase()] = String(entry[1]);
        }}
      }}
    }} else if (typeof hdrs === "object") {{
      for (const [k, v] of Object.entries(hdrs)) {{
        out[String(k).toLowerCase()] = String(v);
      }}
    }}
    return out;
  }};

  const fetchHook = async (input, init = {{}}) => {{
    const url = typeof input === "string" ? input : String(input && input.url ? input.url : input);
    const method = String((init && init.method) || "GET").toUpperCase();
    const headers = normalizeHeaders(init && init.headers);
    const body = init && init.body != null ? String(init.body) : null;
    capturedRequests.push({{ url, method, headers, body }});
    return {{
      ok: true,
      status: 200,
      headers: new Map(),
      async text() {{ return ""; }},
      async json() {{ return {{}}; }},
      async arrayBuffer() {{ return new ArrayBuffer(0); }},
    }};
  }};

  class MockXMLHttpRequest {{
    constructor() {{
      this._method = "GET";
      this._url = "";
      this._headers = {{}};
      this.readyState = 0;
      this.status = 0;
      this.responseText = "";
    }}
    open(method, url) {{
      this._method = String(method || "GET").toUpperCase();
      this._url = String(url || "");
      this.readyState = 1;
    }}
    setRequestHeader(k, v) {{
      this._headers[String(k).toLowerCase()] = String(v);
    }}
    send(body = null) {{
      capturedRequests.push({{
        url: this._url,
        method: this._method,
        headers: {{ ...this._headers }},
        body: body != null ? String(body) : null,
      }});
      this.readyState = 4;
      this.status = 200;
      if (typeof this.onload === "function") this.onload();
    }}
  }}

  const navigatorMock = {{
    userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:159.0) Gecko/20100101 Firefox/159.0",
    language: "en-US",
    languages: ["en-US", "en"],
    platform: "Win32",
    hardwareConcurrency: 8,
    webdriver: false,
  }};

  const sandbox = {{
    console,
    Math: deterministicMath,
    Date: DeterministicDate,
    performance: deterministicPerformance,
    crypto: deterministicCrypto,
    fetch: fetchHook,
    XMLHttpRequest: MockXMLHttpRequest,
    navigator: navigatorMock,
    screen: {{ width: 1920, height: 1080, availWidth: 1920, availHeight: 1040, colorDepth: 24 }},
    document: {{
      cookie: "",
      createElement: () => ({{
        getContext: () => ({{ fillText() {{}}, getImageData: () => ({{ data: new Uint8Array(16) }}) }}),
        toDataURL: () => "data:image/png;base64,",
      }}),
    }},
    atob: (s) => Buffer.from(String(s), "base64").toString("binary"),
    btoa: (s) => Buffer.from(String(s), "binary").toString("base64"),
    TextEncoder,
    TextDecoder,
    WebAssembly,
    URL,
    URLSearchParams,
    Uint8Array,
    Int32Array,
    DataView,
    ArrayBuffer,
    setTimeout: (fn) => {{ if (typeof fn === "function") fn(); return 0; }},
    clearTimeout: () => {{}},
  }};
  sandbox.window = sandbox;
  sandbox.self = sandbox;
  sandbox.globalThis = sandbox;

  return {{ sandbox, capturedRequests }};
}}

function compareAgainstExpected(captured, expected) {{
  const mismatches = [];
  if (!captured) {{
    return ["no outbound request captured during harness execution"];
  }}
  if (captured.method !== expected.method) {{
    mismatches.push(`method mismatch: actual=${{captured.method}} expected=${{expected.method}}`);
  }}
  if (captured.url !== expected.url) {{
    mismatches.push(`url mismatch: actual=${{captured.url}} expected=${{expected.url}}`);
  }}
  if (expected.body != null && captured.body !== expected.body) {{
    mismatches.push(`body mismatch: actual_len=${{(captured.body || "").length}} expected_len=${{expected.body.length}}`);
  }}
  const expHeaders = expected.headers || {{}};
  for (const [k, expVal] of Object.entries(expHeaders)) {{
    const key = k.toLowerCase();
    if (key === "host" || key === "content-length" || key === "user-agent") continue;
    const actVal = (captured.headers || {{}})[key];
    if (actVal !== expVal) {{
      mismatches.push(`header ${{key}} mismatch: actual=${{String(actVal)}} expected=${{String(expVal)}}`);
    }}
  }}
  return mismatches;
}}

async function main() {{
  if (process.argv.includes("--print-expected")) {{
    console.log(JSON.stringify(GOLDEN_VECTOR.expected_request, null, 2));
    process.exit(0);
  }}

  const {{ sandbox, capturedRequests }} = createSeededEnv(GOLDEN_VECTOR);
  const ctx = vm.createContext(sandbox);

  for (const script of GOLDEN_VECTOR.scripts || []) {{
    vm.runInContext(script.code, ctx, {{ filename: script.url || `${{script.sha256}}.js`, timeout: 5000 }});
  }}

  const expected = GOLDEN_VECTOR.expected_request;
  const matched = capturedRequests.find((r) => r.url === expected.url) || capturedRequests[0] || null;
  const diffs = compareAgainstExpected(matched, expected);

  if (diffs.length === 0) {{
    console.log(JSON.stringify({{ ok: true, request_id: GOLDEN_VECTOR.request_id, captured_count: capturedRequests.length }}));
    process.exit(0);
  }}

  console.error(JSON.stringify({{ ok: false, request_id: GOLDEN_VECTOR.request_id, diffs, captured_count: capturedRequests.length }}, null, 2));
  process.exit(1);
}}

main().catch((err) => {{
  console.error(JSON.stringify({{ ok: false, error: String(err && err.stack ? err.stack : err) }}));
  process.exit(1);
}});
"#
    ))
}

/// Generates a standalone, zero-dependency `.mjs` golden-vector regression harness
/// and companion `.meta.json` for `req.request_id`.
pub fn export_golden_vector_harness(
    session_dir: &Path,
    session_id: &str,
    req: &ExportGoldenVectorRequest,
    deob_exe: Option<&Path>,
) -> Result<ExportGoldenVectorResponse, ApiError> {
    let out_dir = validate_and_prepare_output_dir(session_dir, &req.output_dir)?;

    let lineage = trace_request_lineage(session_dir, req.request_id)?;
    let canonical_req_id = lineage.request_id;
    let detail = get_request_detail(session_dir, canonical_req_id, false)?;
    let fps = query_fingerprints(session_dir, session_id, &FingerprintQuery::default())?;
    let ftrec = extract_ftrec_replay_context(session_dir).unwrap_or_default();
    let manifest = load_manifest(session_dir)?;

    let mut involved_urls: HashSet<String> = lineage.script_urls.iter().cloned().collect();
    for frame in &lineage.stack {
        if !frame.url.is_empty() {
            involved_urls.insert(frame.url.clone());
        }
    }
    let mut involved_wasm_shas: HashSet<String> = HashSet::new();
    if lineage.invocation_id != 0
        && let Ok(vm_res) = query_vm(
            session_dir,
            session_id,
            &VmQuery {
                invocation_id: Some(lineage.invocation_id),
                ..VmQuery::default()
            },
        )
    {
        for inv in &vm_res.invocations {
            for mh in &inv.module_hashes {
                involved_wasm_shas.insert(mh.to_ascii_lowercase());
            }
        }
    }

    let target_level = req.deob_level.unwrap_or(DeobLevel::SafeAst);
    let mut seen_sha: HashSet<String> = HashSet::new();
    let mut scripts: Vec<HarnessScriptBundle> = Vec::new();
    let mut wasm_modules: Vec<HarnessWasmBundle> = Vec::new();

    for entry in &manifest {
        let entry_url = entry
            .metadata
            .as_ref()
            .and_then(|m| m.get("url"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let url_matched = !entry_url.is_empty() && involved_urls.contains(&entry_url);
        let wasm_matched = entry.kind == ArtifactKind::Wasm
            && involved_wasm_shas.contains(&entry.sha256.to_ascii_lowercase());
        if !url_matched && !wasm_matched {
            continue;
        }
        if !seen_sha.insert(entry.sha256.clone()) {
            continue;
        }

        match entry.kind {
            ArtifactKind::JavaScript | ArtifactKind::WorkerJavaScript => {
                if scripts.len() >= MAX_HARNESS_SCRIPTS {
                    continue;
                }
                let deob_req = DeobfuscateRequest {
                    force: false,
                    timeout_ms: Some(10_000),
                    pretty_only: target_level == DeobLevel::PrettyOnly,
                    level: Some(target_level),
                    skip_aggressive_fn_ids: Vec::new(),
                    use_runtime_oracle: Some(true),
                };
                let code = match deobfuscate_source(session_dir, &entry.sha256, &deob_req, deob_exe)
                {
                    Ok(resp) => resp.output.deobfuscated_code,
                    Err(_) => match read_blob_bytes(session_dir, &entry.sha256, DEFAULT_MAX_INPUT_BYTES)
                    {
                        Ok((bytes, false)) => String::from_utf8_lossy(&bytes).into_owned(),
                        _ => continue,
                    },
                };
                scripts.push(HarnessScriptBundle {
                    sha256: entry.sha256.clone(),
                    url: entry_url,
                    deob_level: target_level,
                    code,
                });
            }
            ArtifactKind::Wasm => {
                if wasm_modules.len() >= MAX_HARNESS_WASM {
                    continue;
                }
                if let Ok((bytes, false)) =
                    read_blob_bytes(session_dir, &entry.sha256, MAX_WASM_EMBED_BYTES)
                {
                    wasm_modules.push(HarnessWasmBundle {
                        sha256: entry.sha256.clone(),
                        url: entry_url,
                        byte_length: bytes.len(),
                        bytes_base64: STANDARD.encode(&bytes),
                    });
                }
            }
            _ => {}
        }
    }

    let mut expected_headers: BTreeMap<String, String> = BTreeMap::new();
    for h in &detail.request_headers {
        expected_headers.insert(h.name.to_ascii_lowercase(), h.value.clone());
    }
    let expected_body = detail
        .request_body
        .as_ref()
        .and_then(|b| b.preview_utf8.clone());

    let replay_seeds = collect_replay_seed_vectors(&ftrec, lineage.invocation_id);
    let fp_ops: Vec<Value> = fps
        .families
        .iter()
        .flat_map(|f| {
            f.operations.iter().map(move |op| {
                json!({
                    "family": f.family,
                    "operation": op.operation,
                    "count": op.count,
                    "scripts": op.scripts,
                })
            })
        })
        .collect();

    let meta_filename = format!("golden_vector_{canonical_req_id}.meta.json");
    let harness_filename = format!("golden_vector_{canonical_req_id}.mjs");
    let meta_path = out_dir.join(&meta_filename);
    let harness_path = out_dir.join(&harness_filename);

    let meta_json = json!({
        "schema": "foxtrace.golden_vector.v1",
        "session_id": session_id,
        "request_id": canonical_req_id,
        "invocation_id": lineage.invocation_id,
        "expected_request": {
            "method": detail.summary.method,
            "url": detail.summary.url,
            "status_code": detail.summary.status_code,
            "headers": expected_headers,
            "body": expected_body,
        },
        "lineage": {
            "script_urls": lineage.script_urls,
            "stack": lineage.stack,
            "redirect_chain": lineage.redirect_chain,
        },
        "replay_seeds": replay_seeds,
        "fingerprints": fp_ops,
        "ftrec_verified": ftrec.all_verified,
        "scripts": scripts,
        "wasm_modules": wasm_modules,
    });

    atomic_write_json(&meta_path, &meta_json)?;
    let mjs_source = render_golden_vector_mjs(canonical_req_id, &meta_filename, &meta_json)?;
    atomic_write_file(&harness_path, mjs_source.as_bytes())?;

    Ok(ExportGoldenVectorResponse {
        ok: true,
        session_id: session_id.to_owned(),
        request_id: canonical_req_id,
        harness_path: harness_path.to_string_lossy().into_owned(),
        meta_path: meta_path.to_string_lossy().into_owned(),
        scripts_included: scripts.len(),
        wasm_modules_included: wasm_modules.len(),
        external_inputs_captured: ftrec.external_inputs.len(),
        fingerprint_operations_captured: fp_ops.len(),
        expected_url: detail.summary.url,
        expected_method: detail.summary.method,
    })
}
