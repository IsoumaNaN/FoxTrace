//! WP6.1 — Verified `.ftrec` replay chunk extraction and $O(\log N)$ per-function
//! differential deobfuscation bisection gate (`verify_and_bisect_deob`).

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use foxtrace_deob::{
    DeobLevel, DeobOptions, DeobOutput, MonomorphicCallSiteFact, analyze_js_bytes,
};
use foxtrace_proto::control::is_valid_sha256_hex;
use foxtrace_proto::{
    FTREC_CHUNK_HEADER_SIZE, FTREC_FILE_HEADER_SIZE, FTREC_FOOTER_SIZE, MAX_RECORDING_CHUNK_BYTES,
    RecordingChunkHeader, RecordingChunkKind, RecordingFileHeader, RecordingKindCounts,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::format::verify_ftrec_file;

const MAX_RECORDING_FILES: usize = 256;
const MAX_EXTRACTED_CHUNKS_TOTAL: usize = 200_000;
const MAX_JSON_CHUNK_BYTES: usize = 1024 * 1024;
const MAX_BISECTION_FAULTS: usize = 32;
const STREAM_IO_BUF: usize = 64 * 1024;

type MonoKey = (String, u32, Option<u32>, Option<u32>);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplayChunkRecord {
    pub file_name: String,
    pub sequence_number: u64,
    pub monotonic_time_ns: u64,
    pub invocation_id: u64,
    pub site_id: u32,
    pub kind: RecordingChunkKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_json: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_utf8: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_hex: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MonomorphicCallRecord {
    pub script_sha256: String,
    pub bytecode_offset: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub byte_start: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub byte_end: Option<u32>,
    /// Validated JSON primitive literal (`string | number | boolean | null`).
    pub literal_json: String,
    pub invocation_id: u64,
    pub polymorphic: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FtrecReplayContext {
    pub all_verified: bool,
    pub files_scanned: usize,
    pub total_chunks: u64,
    pub kind_counts: RecordingKindCounts,
    pub external_inputs: Vec<ReplayChunkRecord>,
    pub host_returns: Vec<ReplayChunkRecord>,
    pub branches: Vec<ReplayChunkRecord>,
    pub wasm_flows: Vec<ReplayChunkRecord>,
    pub memory_snapshots: Vec<ReplayChunkRecord>,
    pub monomorphic_calls: Vec<MonomorphicCallRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
}

impl FtrecReplayContext {
    /// Returns validated non-polymorphic `MonomorphicCallSiteFact` hints for `sha256`
    /// that carry explicit source byte spans `(byte_start, byte_end)`.
    /// Any span observed with `polymorphic: true` or conflicting literal values across
    /// any bytecode offset is poisoned and excluded fail-closed.
    /// Bytecode-offset-only records without source byte spans are skipped safely.
    #[must_use]
    pub fn monomorphic_facts_for_script(&self, sha256: &str) -> Vec<MonomorphicCallSiteFact> {
        let mut by_span: BTreeMap<(u32, u32), Option<String>> = BTreeMap::new();
        for rec in &self.monomorphic_calls {
            if !rec.script_sha256.eq_ignore_ascii_case(sha256) {
                continue;
            }
            let (Some(byte_start), Some(byte_end)) = (rec.byte_start, rec.byte_end) else {
                continue;
            };
            if byte_start >= byte_end {
                continue;
            }
            let span_key = (byte_start, byte_end);
            if rec.polymorphic || !is_valid_primitive_literal_json(&rec.literal_json) {
                by_span.insert(span_key, None);
                continue;
            }
            match by_span.entry(span_key) {
                Entry::Vacant(slot) => {
                    slot.insert(Some(rec.literal_json.clone()));
                }
                Entry::Occupied(mut slot) => {
                    if let Some(existing) = slot.get()
                        && *existing != rec.literal_json
                    {
                        slot.insert(None);
                    }
                }
            }
        }
        by_span
            .into_iter()
            .filter_map(|((byte_start, byte_end), maybe_lit)| {
                maybe_lit.map(|literal_json| MonomorphicCallSiteFact {
                    byte_start,
                    byte_end,
                    literal_json,
                })
            })
            .collect()
    }
}

fn is_valid_primitive_literal_json(raw: &str) -> bool {
    matches!(
        serde_json::from_str::<Value>(raw),
        Ok(Value::String(_) | Value::Number(_) | Value::Bool(_) | Value::Null)
    )
}

fn parse_monomorphic_chunk(
    val: &Value,
    fallback_site_id: u32,
    invocation_id: u64,
) -> Option<MonomorphicCallRecord> {
    let sha = val
        .get("script_sha256")
        .or_else(|| val.get("script_hash"))
        .and_then(Value::as_str)?
        .trim()
        .to_ascii_lowercase();
    if !is_valid_sha256_hex(&sha) {
        return None;
    }
    let bytecode_offset = val
        .get("bytecode_offset")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(fallback_site_id);
    let byte_start = val
        .get("byte_start")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok());
    let byte_end = val
        .get("byte_end")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok());
    let polymorphic = val
        .get("polymorphic")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let literal_json = if let Some(lit) = val.get("literal_json").and_then(Value::as_str) {
        if !is_valid_primitive_literal_json(lit) {
            return None;
        }
        lit.to_owned()
    } else {
        let v = val.get("value")?;
        match v {
            Value::String(_) | Value::Number(_) | Value::Bool(_) | Value::Null => {
                serde_json::to_string(v).ok()?
            }
            Value::Array(_) | Value::Object(_) => return None,
        }
    };

    Some(MonomorphicCallRecord {
        script_sha256: sha,
        bytecode_offset,
        byte_start,
        byte_end,
        literal_json,
        invocation_id,
        polymorphic,
    })
}

/// Cryptographically verifies and extracts deterministic replay chunks from all `.ftrec` files
/// in `<session_dir>/recording/` (or `<session_dir>` itself if it directly contains `.ftrec` files).
/// Unverified or corrupted files are rejected fail-closed and never contribute replay chunks.
pub fn extract_ftrec_replay_context(session_dir: &Path) -> Result<FtrecReplayContext> {
    let target_dir = if session_dir.join("recording").is_dir() {
        session_dir.join("recording")
    } else if session_dir.is_dir() {
        session_dir.to_path_buf()
    } else {
        return Ok(FtrecReplayContext {
            all_verified: true,
            ..FtrecReplayContext::default()
        });
    };

    let target_canon = fs::canonicalize(&target_dir)
        .with_context(|| format!("failed to canonicalize recording dir {}", target_dir.display()))?;
    let mut ftrec_paths: Vec<PathBuf> = Vec::new();
    for entry_res in fs::read_dir(&target_dir)
        .with_context(|| format!("failed to read recording dir {}", target_dir.display()))?
    {
        let entry = entry_res?;
        let path = entry.path();
        if path.is_file()
            && path
                .extension()
                .and_then(|s| s.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("ftrec"))
        {
            let canon = match fs::canonicalize(&path) {
                Ok(c) => c,
                Err(_) => continue,
            };
            if !canon.starts_with(&target_canon) {
                continue;
            }
            ftrec_paths.push(canon);
            if ftrec_paths.len() >= MAX_RECORDING_FILES {
                break;
            }
        }
    }
    ftrec_paths.sort();

    let mut ctx = FtrecReplayContext {
        all_verified: true,
        files_scanned: ftrec_paths.len(),
        ..FtrecReplayContext::default()
    };
    let mut mono_map: BTreeMap<MonoKey, MonomorphicCallRecord> = BTreeMap::new();
    let mut extracted_chunks: usize = 0;

    for path in &ftrec_paths {
        let verified = verify_ftrec_file(path, None);
        if !verified.summary.verified {
            ctx.all_verified = false;
            if let Some(err) = verified.summary.error {
                ctx.errors
                    .push(format!("{}: {err}", verified.summary.file_name));
            }
            continue;
        }
        ctx.kind_counts.add_assign(&verified.kind_counts);
        ctx.total_chunks = ctx.total_chunks.saturating_add(verified.summary.chunk_count);

        if extracted_chunks >= MAX_EXTRACTED_CHUNKS_TOTAL {
            continue;
        }

        let file_name = verified.summary.file_name;
        extract_verified_file_chunks(
            path,
            &file_name,
            &mut ctx,
            &mut mono_map,
            &mut extracted_chunks,
        )?;
    }

    ctx.monomorphic_calls = mono_map.into_values().collect();
    Ok(ctx)
}

fn extract_verified_file_chunks(
    path: &Path,
    file_name: &str,
    ctx: &mut FtrecReplayContext,
    mono_map: &mut BTreeMap<MonoKey, MonomorphicCallRecord>,
    extracted_chunks: &mut usize,
) -> Result<()> {
    let file_len = fs::metadata(path)
        .with_context(|| format!("failed to stat {}", path.display()))?
        .len();
    let min_bytes = (FTREC_FILE_HEADER_SIZE + FTREC_FOOTER_SIZE) as u64;
    if file_len < min_bytes {
        return Ok(());
    }

    let file = File::open(path).with_context(|| format!("failed to open {}", path.display()))?;
    let mut reader = BufReader::with_capacity(STREAM_IO_BUF, file);

    let mut hdr_buf = [0u8; FTREC_FILE_HEADER_SIZE];
    reader.read_exact(&mut hdr_buf)?;
    let _hdr = RecordingFileHeader::from_bytes(&hdr_buf);

    let data_end = file_len - (FTREC_FOOTER_SIZE as u64);
    let mut pos = FTREC_FILE_HEADER_SIZE as u64;
    let mut ch_buf = [0u8; FTREC_CHUNK_HEADER_SIZE];
    let mut discard_buf = [0u8; STREAM_IO_BUF];

    while pos < data_end && *extracted_chunks < MAX_EXTRACTED_CHUNKS_TOTAL {
        if data_end - pos < FTREC_CHUNK_HEADER_SIZE as u64 {
            break;
        }
        reader.read_exact(&mut ch_buf)?;
        pos += FTREC_CHUNK_HEADER_SIZE as u64;
        let ch = RecordingChunkHeader::from_bytes(&ch_buf);
        let kind = ch.validate()?;
        let payload_len = u64::from(ch.payload_len);
        if ch.payload_len > MAX_RECORDING_CHUNK_BYTES || payload_len > data_end - pos {
            break;
        }

        let payload = if (payload_len as usize) <= MAX_JSON_CHUNK_BYTES {
            let mut buf = vec![0u8; payload_len as usize];
            if !buf.is_empty() {
                reader.read_exact(&mut buf)?;
            }
            Some(buf)
        } else {
            let mut left = payload_len;
            while left > 0 {
                let take = usize::try_from(left.min(discard_buf.len() as u64))
                    .unwrap_or(discard_buf.len());
                reader.read_exact(&mut discard_buf[..take])?;
                left -= take as u64;
            }
            None
        };
        pos += payload_len;
        *extracted_chunks += 1;

        let (payload_json, payload_utf8, payload_hex) = match payload {
            Some(bytes) => decode_chunk_payload(kind, bytes),
            None => (None, None, Some("<exceeded_1mib_preview_cap>".to_owned())),
        };

        if kind == RecordingChunkKind::CallSiteMonomorphicValue {
            if let Some(ref val) = payload_json
                && let Some(rec) = parse_monomorphic_chunk(val, ch.site_id, ch.invocation_id)
            {
                let key = (
                    rec.script_sha256.clone(),
                    rec.bytecode_offset,
                    rec.byte_start,
                    rec.byte_end,
                );
                match mono_map.get_mut(&key) {
                    Some(existing) => {
                        if rec.polymorphic || existing.literal_json != rec.literal_json {
                            existing.polymorphic = true;
                        }
                    }
                    None => {
                        mono_map.insert(key, rec);
                    }
                }
            }
            continue;
        }

        let record = ReplayChunkRecord {
            file_name: file_name.to_owned(),
            sequence_number: ch.sequence_number,
            monotonic_time_ns: ch.monotonic_time_ns,
            invocation_id: ch.invocation_id,
            site_id: ch.site_id,
            kind,
            payload_json,
            payload_utf8,
            payload_hex,
        };

        match kind {
            RecordingChunkKind::ExternalInput => ctx.external_inputs.push(record),
            RecordingChunkKind::HostReturn => ctx.host_returns.push(record),
            RecordingChunkKind::Branch => ctx.branches.push(record),
            RecordingChunkKind::WasmFlow => ctx.wasm_flows.push(record),
            RecordingChunkKind::MemorySnapshot => ctx.memory_snapshots.push(record),
            RecordingChunkKind::StreamCheckpoint | RecordingChunkKind::CallSiteMonomorphicValue => {
            }
        }
    }

    Ok(())
}

/// Decodes a single `.ftrec` chunk payload, handling Firefox WP4's 12-byte little-endian binary
/// `ExternalInput` wire encoding (`[u32 tag LE][f64 val LE]`: tag 1 = `Date.now`, 2 = `Math.random`,
/// 3 = `performance.now`), structured UTF-8 JSON payloads, and raw binary fallback hex previews.
fn decode_chunk_payload(
    kind: RecordingChunkKind,
    bytes: Vec<u8>,
) -> (Option<Value>, Option<String>, Option<String>) {
    if bytes.is_empty() {
        return (None, None, None);
    }

    // Firefox 159 WP4 emits ExternalInput as 12-byte LE binary `[u32 tag][f64 val]`.
    // Decode it before attempting UTF-8 parsing so valid-UTF-8 byte patterns are never misread.
    if kind == RecordingChunkKind::ExternalInput
        && bytes.len() == 12
        && !bytes.starts_with(b"{")
        && !bytes.starts_with(b"[")
    {
        let tag = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let val = f64::from_le_bytes([
            bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9], bytes[10], bytes[11],
        ]);
        let api_name = match tag {
            1 => Some("Date.now"),
            2 => Some("Math.random"),
            3 => Some("performance.now"),
            _ => None,
        };
        if let Some(input_api) = api_name
            && val.is_finite()
        {
            return (
                Some(json!({
                    "input": input_api,
                    "val": val,
                    "binary_tag": tag,
                })),
                None,
                Some(hex::encode(&bytes)),
            );
        }
    }

    match String::from_utf8(bytes) {
        Ok(s) => {
            let parsed = serde_json::from_str::<Value>(&s).ok();
            let raw_hex = if parsed.is_none() {
                let raw = s.as_bytes();
                Some(hex::encode(&raw[..raw.len().min(4096)]))
            } else {
                None
            };
            (parsed, Some(s), raw_hex)
        }
        Err(err) => {
            let raw = err.into_bytes();
            let cap = raw.len().min(4096);
            (None, None, Some(hex::encode(&raw[..cap])))
        }
    }
}

/// Bit-exact replay parity outcome returned by the caller-supplied differential oracle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayComparison {
    pub matched: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff_summary: Option<String>,
}

/// Report from `verify_and_bisect_deob`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BisectDeobReport {
    pub verified: bool,
    pub total_functions: usize,
    pub bisection_runs: usize,
    pub pinned_fn_ids: Vec<u32>,
    pub output: DeobOutput,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<String>,
}

fn eval_with_pinned<F>(
    source_bytes: &[u8],
    base_options: &DeobOptions,
    pinned: &BTreeSet<u32>,
    extra: &[u32],
    oracle: &mut F,
    bisection_runs: &mut usize,
) -> Result<(DeobOutput, ReplayComparison)>
where
    F: FnMut(&str) -> Result<ReplayComparison, String>,
{
    let mut opts = base_options.clone();
    let mut skip: HashSet<u32> = pinned.iter().copied().collect();
    skip.extend(extra.iter().copied());
    opts.skip_aggressive_fn_ids = skip;

    let out = analyze_js_bytes(source_bytes, &opts)
        .map_err(|e| anyhow::anyhow!("deobfuscation failed during bisection: {e}"))?;
    *bisection_runs = bisection_runs.saturating_add(1);
    let cmp = match oracle(&out.deobfuscated_code) {
        Ok(c) => c,
        Err(err) => ReplayComparison {
            matched: false,
            diff_summary: Some(err),
        },
    };
    Ok((out, cmp))
}

/// Differential replay and $O(\log N)$ per-function fallback bisection gate (WP6.1).
///
/// 1. Runs `base_options` (e.g., `DeobLevel::StructuredClean`); if bit-exact match, returns immediately
///    with `bisection_runs == 1` and `pinned_fn_ids == base_options.skip_aggressive_fn_ids`.
/// 2. On mismatch, verifies that pinning all candidate functions (`skip_aggressive_fn_ids = 0..N`)
///    or `DeobLevel::PrettyOnly` restores parity (failing closed with `verified: false` if not).
/// 3. Runs exact prefix-monotonic binary search ($O(k \log N)$ over preorder `FunctionId` `0..N`)
///    to isolate the minimal faulty function(s), pins ONLY those functions in `skip_aggressive_fn_ids`
///    (while preserving `SOURCE_TEXT_OBSERVED` protections), and re-verifies 100% parity.
pub fn verify_and_bisect_deob<F>(
    source_bytes: &[u8],
    base_options: &DeobOptions,
    mut oracle: F,
) -> Result<BisectDeobReport>
where
    F: FnMut(&str) -> Result<ReplayComparison, String>,
{
    let mut bisection_runs = 0usize;
    let mut diagnostics = Vec::new();
    let initial_pinned: BTreeSet<u32> = base_options
        .skip_aggressive_fn_ids
        .iter()
        .copied()
        .collect();

    // 1. Try full target deobfuscation level first.
    let (full_out, full_cmp) = eval_with_pinned(
        source_bytes,
        base_options,
        &initial_pinned,
        &[],
        &mut oracle,
        &mut bisection_runs,
    )?;
    if full_cmp.matched {
        return Ok(BisectDeobReport {
            verified: true,
            total_functions: full_out.facts.functions.len(),
            bisection_runs,
            pinned_fn_ids: initial_pinned.into_iter().collect(),
            output: full_out,
            diagnostics,
        });
    }
    if let Some(diff) = full_cmp.diff_summary {
        diagnostics.push(format!("target level diverged: {diff}"));
    }

    // 2. Inspect exact original preorder FunctionIds (`0..N`) and `SOURCE_TEXT_OBSERVED` set.
    let pretty_opts = DeobOptions {
        pretty_only: true,
        level: DeobLevel::PrettyOnly,
        include_offset_map: false,
        ..base_options.clone()
    };
    let pretty_out = analyze_js_bytes(source_bytes, &pretty_opts)
        .map_err(|e| anyhow::anyhow!("baseline PrettyOnly parse failed: {e}"))?;

    let mut all_fn_ids: Vec<u32> = pretty_out
        .facts
        .functions
        .iter()
        .map(|f| f.function_id)
        .collect();
    all_fn_ids.sort_unstable();
    all_fn_ids.dedup();
    let total_functions = all_fn_ids.len();

    let observed_ids: BTreeSet<u32> = pretty_out
        .facts
        .functions
        .iter()
        .filter(|f| f.source_text_observed)
        .map(|f| f.function_id)
        .collect();

    let mut pinned = initial_pinned;
    let remaining: Vec<u32> = all_fn_ids
        .iter()
        .copied()
        .filter(|id| !pinned.contains(id) && !observed_ids.contains(id))
        .collect();

    // 3. Verify all-pinned fallback baseline (`skip_aggressive_fn_ids = all_fn_ids`).
    let (all_pinned_out, baseline_cmp) = eval_with_pinned(
        source_bytes,
        base_options,
        &pinned,
        &remaining,
        &mut oracle,
        &mut bisection_runs,
    )?;

    if !baseline_cmp.matched {
        // Even with aggressive IR disabled on all functions, Level-1 SafeAst diverged;
        // test pure PrettyOnly fallback before failing closed.
        bisection_runs = bisection_runs.saturating_add(1);
        let pretty_cmp = match oracle(&pretty_out.deobfuscated_code) {
            Ok(c) => c,
            Err(err) => ReplayComparison {
                matched: false,
                diff_summary: Some(err),
            },
        };
        if pretty_cmp.matched {
            diagnostics.push(
                "SafeAst baseline diverged; fell back to PrettyOnly with verified parity"
                    .to_owned(),
            );
            return Ok(BisectDeobReport {
                verified: true,
                total_functions,
                bisection_runs,
                pinned_fn_ids: all_fn_ids,
                output: pretty_out,
                diagnostics,
            });
        }
        diagnostics.push(format!(
            "baseline PrettyOnly failed parity: {}",
            pretty_cmp
                .diff_summary
                .unwrap_or_else(|| "mismatch".to_owned())
        ));
        return Ok(BisectDeobReport {
            verified: false,
            total_functions,
            bisection_runs,
            pinned_fn_ids: all_fn_ids,
            output: pretty_out,
            diagnostics,
        });
    }

    if remaining.is_empty() {
        return Ok(BisectDeobReport {
            verified: true,
            total_functions,
            bisection_runs,
            pinned_fn_ids: pinned.into_iter().collect(),
            output: all_pinned_out,
            diagnostics,
        });
    }

    // 4. Exact O(k log N) prefix-monotonic binary-search fault localization over `remaining`.
    // Invariant: pinning `pinned U remaining[..search_hi]` passes; pinning `pinned` alone fails.
    let mut search_hi = remaining.len();
    let mut faults_found = 0usize;

    while faults_found < MAX_BISECTION_FAULTS && search_hi > 0 {
        let mut lo = 0usize;
        let mut hi = search_hi;
        while hi - lo > 1 {
            let mid = lo + (hi - lo) / 2;
            let (_, cmp) = eval_with_pinned(
                source_bytes,
                base_options,
                &pinned,
                &remaining[..mid],
                &mut oracle,
                &mut bisection_runs,
            )?;
            if cmp.matched {
                hi = mid;
            } else {
                lo = mid;
            }
        }

        let faulty_id = remaining[lo];
        pinned.insert(faulty_id);
        faults_found += 1;
        diagnostics.push(format!("isolated divergent FunctionId {faulty_id}"));
        search_hi = lo;

        let (candidate_out, verify_cmp) = eval_with_pinned(
            source_bytes,
            base_options,
            &pinned,
            &[],
            &mut oracle,
            &mut bisection_runs,
        )?;
        if verify_cmp.matched {
            return Ok(BisectDeobReport {
                verified: true,
                total_functions,
                bisection_runs,
                pinned_fn_ids: pinned.into_iter().collect(),
                output: candidate_out,
                diagnostics,
            });
        }
    }

    // Fallback when > MAX_BISECTION_FAULTS or non-monotonic interaction prevented minimal subset:
    // pin all candidate functions using the already-verified baseline.
    let mut full_pin = pinned;
    full_pin.extend(remaining.iter().copied());
    diagnostics.push("pinned all candidate functions after bisection budget/interaction limit".to_owned());
    let (final_out, final_cmp) = eval_with_pinned(
        source_bytes,
        base_options,
        &full_pin,
        &[],
        &mut oracle,
        &mut bisection_runs,
    )?;
    Ok(BisectDeobReport {
        verified: final_cmp.matched,
        total_functions,
        bisection_runs,
        pinned_fn_ids: full_pin.into_iter().collect(),
        output: final_out,
        diagnostics,
    })
}
