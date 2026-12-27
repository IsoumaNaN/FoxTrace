use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};

use foxtrace_deob::{
    DEFAULT_MAX_INPUT_BYTES, DeobLevel, DeobOptions, DeobOutput, MonomorphicCallSiteFact,
    SpanRange, analyze_js_bytes,
};
use foxtrace_proto::artifact::{ArtifactKind, ArtifactManifestEntry};
use foxtrace_proto::event::EventType;
use foxtrace_recorder::extract_ftrec_replay_context;
use regex::RegexBuilder;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::ApiError;
use crate::security::{atomic_write_json, validate_sha256};
use crate::store::{index_manifest_by_id, load_manifest, load_session_events, read_blob_bytes};

const MAX_SOURCE_PREVIEW_BYTES: usize = 2 * 1024 * 1024;
const MAX_DEOB_STDOUT_BYTES: usize = 64 * 1024 * 1024;
const MAX_SNIPPETS_PER_SOURCE: usize = 10;
const MAX_REGEX_COMPILED_SIZE: usize = 2 * 1024 * 1024;
const MAX_SELF_REFLECTION_BLOB_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Default, Deserialize)]
pub struct SourcesQuery {
    pub kind: Option<String>,
    pub search: Option<String>,
    pub regex: Option<bool>,
    #[serde(default)]
    pub include_internal: Option<bool>,
    pub offset: Option<usize>,
    pub limit: Option<usize>,
}

pub(crate) fn is_browser_internal_source_url(url: &str) -> bool {
    let trimmed = url.trim();
    const INTERNAL_PREFIXES: [&str; 5] = [
        "resource://",
        "chrome://",
        "moz-extension://",
        "moz-src://",
        "about:",
    ];
    if INTERNAL_PREFIXES.iter().any(|prefix| {
        trimmed
            .get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
    }) {
        return true;
    }
    if trimmed
        .get(..7)
        .is_some_and(|head| head.eq_ignore_ascii_case("file://"))
    {
        let normalized = trimmed.replace('\\', "/").to_ascii_lowercase();
        if normalized.contains("/builtin-addons/") || normalized.contains("/browser/chrome/") {
            return true;
        }
    }
    false
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceListItem {
    pub sha256: String,
    pub artifact_id: u64,
    pub kind: ArtifactKind,
    pub url: String,
    pub origin_kind: String,
    pub byte_length: u64,
    pub has_deobfuscated: bool,
    pub match_count: usize,
    pub match_snippets: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourcesListResponse {
    pub total: usize,
    pub items: Vec<SourceListItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceDetailResponse {
    pub sha256: String,
    pub artifact_id: u64,
    pub kind: ArtifactKind,
    pub url: String,
    pub origin_kind: String,
    pub byte_length: u64,
    pub truncated: bool,
    pub content_utf8: Option<String>,
    pub preview_hex: Option<String>,
    pub deobfuscated: Option<DeobfuscateResponse>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct DeobfuscateRequest {
    #[serde(default)]
    pub force: bool,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub pretty_only: bool,
    #[serde(default)]
    pub level: Option<DeobLevel>,
    #[serde(default)]
    pub skip_aggressive_fn_ids: Vec<u32>,
    #[serde(default)]
    pub use_runtime_oracle: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeobfuscateResponse {
    pub sha256: String,
    pub cached: bool,
    #[serde(flatten)]
    pub output: DeobOutput,
}

fn is_source_kind(kind: ArtifactKind) -> bool {
    matches!(
        kind,
        ArtifactKind::JavaScript | ArtifactKind::WorkerJavaScript | ArtifactKind::Wasm
    )
}

fn kind_matches_filter(kind: ArtifactKind, filter: Option<&str>) -> bool {
    match filter.map(str::to_ascii_lowercase).as_deref() {
        None | Some("") | Some("all") => is_source_kind(kind),
        Some("js") | Some("javascript") => {
            matches!(kind, ArtifactKind::JavaScript | ArtifactKind::WorkerJavaScript)
        }
        Some("wasm") => kind == ArtifactKind::Wasm,
        _ => false,
    }
}

fn extract_source_meta(entry: &ArtifactManifestEntry) -> (String, String) {
    let url = entry
        .metadata
        .as_ref()
        .and_then(|m| m.get("url"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let origin_kind = entry
        .metadata
        .as_ref()
        .and_then(|m| m.get("origin_kind").or_else(|| m.get("origin")))
        .and_then(Value::as_str)
        .unwrap_or(match entry.kind {
            ArtifactKind::WorkerJavaScript => "worker",
            ArtifactKind::Wasm => "wasm",
            _ => "network",
        })
        .to_owned();
    (url, origin_kind)
}

fn derived_deob_path(session_dir: &Path, sha256: &str) -> std::path::PathBuf {
    session_dir
        .join("derived")
        .join("deob")
        .join(format!("{sha256}.json"))
}

fn deob_level_str(level: DeobLevel) -> &'static str {
    match level {
        DeobLevel::PrettyOnly => "pretty_only",
        DeobLevel::SafeAst => "safe_ast",
        DeobLevel::SsaFold => "ssa_fold",
        DeobLevel::StructuredClean => "structured_clean",
    }
}

fn derived_deob_path_for_level(
    session_dir: &Path,
    sha256: &str,
    level: DeobLevel,
) -> std::path::PathBuf {
    match level {
        DeobLevel::SafeAst => derived_deob_path(session_dir, sha256),
        other => session_dir
            .join("derived")
            .join("deob")
            .join(format!("{sha256}.{}.json", deob_level_str(other))),
    }
}

fn effective_deob_level(req: &DeobfuscateRequest) -> DeobLevel {
    if req.pretty_only {
        DeobLevel::PrettyOnly
    } else {
        req.level.unwrap_or(DeobLevel::SafeAst)
    }
}

fn gather_runtime_deob_hints(
    session_dir: &Path,
    sha256: &str,
) -> (Vec<SpanRange>, Vec<MonomorphicCallSiteFact>) {
    let mut span_set: BTreeSet<(u32, u32)> = BTreeSet::new();
    let mut probe_cache: HashMap<String, Option<Value>> = HashMap::new();

    if let Ok(events) = load_session_events(session_dir) {
        let manifest_by_id = load_manifest(session_dir)
            .map(|m| index_manifest_by_id(&m))
            .unwrap_or_default();

        for ev in &events {
            if ev.event_type != EventType::SelfReflectionProbe {
                continue;
            }
            let hydrated = if ev.artifact_id != 0
                && let Some(entry) = manifest_by_id.get(&ev.artifact_id)
                && entry.kind == ArtifactKind::Unknown
                && entry
                    .metadata
                    .as_ref()
                    .and_then(|m| m.get("kind"))
                    .and_then(Value::as_str)
                    == Some("self_reflection_probe")
            {
                if let Some(cached) = probe_cache.get(&entry.sha256) {
                    cached.clone()
                } else {
                    let loaded = match read_blob_bytes(
                        session_dir,
                        &entry.sha256,
                        MAX_SELF_REFLECTION_BLOB_BYTES,
                    ) {
                        Ok((bytes, false)) => serde_json::from_slice::<Value>(&bytes).ok(),
                        _ => None,
                    };
                    probe_cache.insert(entry.sha256.clone(), loaded.clone());
                    loaded
                }
            } else {
                None
            };

            let parsed = hydrated.or_else(|| {
                ev.payload_utf8
                    .as_deref()
                    .and_then(|s| serde_json::from_str::<Value>(s).ok())
            });
            let Some(val) = parsed else {
                continue;
            };
            let target_sha = val
                .get("target_script_sha256")
                .and_then(Value::as_str)
                .unwrap_or("");
            if !target_sha.eq_ignore_ascii_case(sha256) {
                continue;
            }
            let start = val
                .get("target_start")
                .or_else(|| val.get("start"))
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok());
            let end = val
                .get("target_end")
                .or_else(|| val.get("end"))
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok());
            if let (Some(s), Some(e)) = (start, end)
                && s < e
            {
                span_set.insert((s, e));
            }
        }
    }

    let self_reflection_spans: Vec<SpanRange> = span_set
        .into_iter()
        .map(|(start, end)| SpanRange { start, end })
        .collect();

    let runtime_call_values = if session_dir.join("recording").is_dir() {
        extract_ftrec_replay_context(session_dir)
            .map(|ctx| ctx.monomorphic_facts_for_script(sha256))
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    (self_reflection_spans, runtime_call_values)
}

fn trim_snippet(line: &str) -> String {
    let trimmed = line.trim();
    if trimmed.len() <= 200 {
        return trimmed.to_owned();
    }
    let mut end = 200usize;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &trimmed[..end])
}

pub fn list_and_search_sources(
    session_dir: &Path,
    query: &SourcesQuery,
) -> Result<SourcesListResponse, ApiError> {
    let manifest = load_manifest(session_dir)?;
    let search_str = query
        .search
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let use_regex = query.regex.unwrap_or(false);

    let compiled_re = if let Some(pattern) = search_str {
        if use_regex {
            let re = RegexBuilder::new(pattern)
                .size_limit(MAX_REGEX_COMPILED_SIZE)
                .dfa_size_limit(MAX_REGEX_COMPILED_SIZE)
                .build()
                .map_err(|e| ApiError::BadRequest(format!("invalid search regex: {e}")))?;
            Some(re)
        } else {
            None
        }
    } else {
        None
    };

    let include_internal = query.include_internal.unwrap_or(false);
    let mut seen_sha: HashSet<String> = HashSet::new();
    let mut items = Vec::new();

    for entry in manifest {
        if !kind_matches_filter(entry.kind, query.kind.as_deref()) {
            continue;
        }
        let (url, origin_kind) = extract_source_meta(&entry);
        if !include_internal
            && (is_browser_internal_source_url(&url) || origin_kind == "initiator_stack")
        {
            continue;
        }
        if !seen_sha.insert(entry.sha256.clone()) {
            continue;
        }
        let has_deobfuscated = derived_deob_path(session_dir, &entry.sha256).is_file();

        let mut match_count = 0usize;
        let mut match_snippets = Vec::new();

        if let Some(pattern) = search_str {
            if entry.kind == ArtifactKind::Wasm {
                // Match URL for Wasm when searching text
                let matched = match &compiled_re {
                    Some(re) => re.is_match(&url),
                    None => url.to_ascii_lowercase().contains(&pattern.to_ascii_lowercase()),
                };
                if !matched {
                    continue;
                }
                match_count = 1;
            } else {
                let needle_lower = pattern.to_ascii_lowercase();
                let mut readable = false;
                if let Ok((bytes, _)) =
                    read_blob_bytes(session_dir, &entry.sha256, MAX_SOURCE_PREVIEW_BYTES)
                {
                    readable = true;
                    let text = String::from_utf8_lossy(&bytes);
                    for (idx, line) in text.lines().enumerate() {
                        let hit = match &compiled_re {
                            Some(re) => re.is_match(line),
                            None => line.to_ascii_lowercase().contains(&needle_lower),
                        };
                        if hit {
                            match_count += 1;
                            if match_snippets.len() < MAX_SNIPPETS_PER_SOURCE {
                                match_snippets
                                    .push(format!("L{}: {}", idx + 1, trim_snippet(line)));
                            }
                        }
                    }
                }
                if has_deobfuscated
                    && let Ok(raw_deob) =
                        fs::read_to_string(derived_deob_path(session_dir, &entry.sha256))
                    && let Ok(deob_val) = serde_json::from_str::<Value>(&raw_deob)
                    && let Some(deob_code) =
                        deob_val.get("deobfuscated_code").and_then(Value::as_str)
                {
                    readable = true;
                    for (idx, line) in deob_code.lines().enumerate() {
                        let hit = match &compiled_re {
                            Some(re) => re.is_match(line),
                            None => line.to_ascii_lowercase().contains(&needle_lower),
                        };
                        if hit {
                            match_count += 1;
                            if match_snippets.len() < MAX_SNIPPETS_PER_SOURCE {
                                match_snippets
                                    .push(format!("[deob] L{}: {}", idx + 1, trim_snippet(line)));
                            }
                        }
                    }
                }
                if !readable || match_count == 0 {
                    continue;
                }
            }
        }

        items.push(SourceListItem {
            sha256: entry.sha256,
            artifact_id: entry.artifact_id,
            kind: entry.kind,
            url,
            origin_kind,
            byte_length: entry.byte_length,
            has_deobfuscated,
            match_count,
            match_snippets,
        });
    }

    let total = items.len();
    let offset = query.offset.unwrap_or(0).min(total);
    let limit = query.limit.unwrap_or(200).clamp(1, 1000);
    let paged = items.into_iter().skip(offset).take(limit).collect();

    Ok(SourcesListResponse {
        total,
        items: paged,
    })
}

pub fn get_source_detail(
    session_dir: &Path,
    sha256: &str,
) -> Result<SourceDetailResponse, ApiError> {
    validate_sha256(sha256)?;
    let manifest = load_manifest(session_dir)?;
    let entry = manifest
        .into_iter()
        .find(|e| e.sha256 == sha256)
        .ok_or_else(|| ApiError::NotFound(format!("source artifact '{sha256}' not found")))?;

    let (url, origin_kind) = extract_source_meta(&entry);
    let (bytes, truncated) = read_blob_bytes(session_dir, sha256, MAX_SOURCE_PREVIEW_BYTES)?;

    let (content_utf8, content_hex_preview) = if entry.kind == ArtifactKind::Wasm {
        let slice_len = bytes.len().min(4096);
        (None, Some(hex::encode(&bytes[..slice_len])))
    } else {
        match String::from_utf8(bytes) {
            Ok(s) => (Some(s), None),
            Err(err) => {
                let raw = err.into_bytes();
                let slice_len = raw.len().min(4096);
                (None, Some(hex::encode(&raw[..slice_len])))
            }
        }
    };

    let deobfuscated = fs::read_to_string(derived_deob_path(session_dir, sha256))
        .ok()
        .and_then(|s| serde_json::from_str::<DeobOutput>(&s).ok())
        .map(|output| DeobfuscateResponse {
            sha256: sha256.to_owned(),
            cached: true,
            output,
        });

    Ok(SourceDetailResponse {
        sha256: sha256.to_owned(),
        artifact_id: entry.artifact_id,
        kind: entry.kind,
        url,
        origin_kind,
        byte_length: entry.byte_length,
        truncated,
        content_utf8,
        preview_hex: content_hex_preview,
        deobfuscated,
    })
}

/// Runs `foxtrace-deob` non-destructively on a captured JS blob and caches the output
/// under `<session_dir>/derived/deob/<sha256>.json` (or `<sha256>.<level>.json` for non-default
/// levels when `skip_aggressive_fn_ids` is empty). Never modifies `blobs/`.
pub fn deobfuscate_source(
    session_dir: &Path,
    sha256: &str,
    req: &DeobfuscateRequest,
    deob_exe: Option<&Path>,
) -> Result<DeobfuscateResponse, ApiError> {
    validate_sha256(sha256)?;
    let level = effective_deob_level(req);
    let use_runtime_oracle = req.use_runtime_oracle.unwrap_or(true);
    let can_cache =
        level != DeobLevel::PrettyOnly && req.skip_aggressive_fn_ids.is_empty() && use_runtime_oracle;
    let cache_path = derived_deob_path_for_level(session_dir, sha256, level);

    if !req.force
        && can_cache
        && let Ok(raw) = fs::read_to_string(&cache_path)
        && let Ok(cached) = serde_json::from_str::<DeobOutput>(&raw)
    {
        return Ok(DeobfuscateResponse {
            sha256: sha256.to_owned(),
            cached: true,
            output: cached,
        });
    }

    let (bytes, truncated) = read_blob_bytes(session_dir, sha256, DEFAULT_MAX_INPUT_BYTES)?;
    if truncated {
        return Err(ApiError::PayloadTooLarge(
            "source artifact exceeds maximum deobfuscation size limit".to_owned(),
        ));
    }

    let (self_reflection_spans, runtime_call_values) =
        if use_runtime_oracle && level != DeobLevel::PrettyOnly {
            gather_runtime_deob_hints(session_dir, sha256)
        } else {
            (Vec::new(), Vec::new())
        };

    let has_in_process_hints = !self_reflection_spans.is_empty()
        || !runtime_call_values.is_empty()
        || !req.skip_aggressive_fn_ids.is_empty();

    let timeout_ms = req.timeout_ms.unwrap_or(10_000).clamp(500, 60_000);
    let output = if !has_in_process_hints
        && let Some(exe) = deob_exe.filter(|p| p.is_file())
    {
        run_deob_subprocess(exe, &bytes, timeout_ms, level)?
    } else {
        let opts = DeobOptions {
            max_bytes: DEFAULT_MAX_INPUT_BYTES,
            source_filename: format!("{sha256}.js"),
            pretty_only: level == DeobLevel::PrettyOnly,
            level,
            runtime_call_values,
            self_reflection_spans,
            skip_aggressive_fn_ids: req.skip_aggressive_fn_ids.iter().copied().collect(),
            ..DeobOptions::default()
        };
        analyze_js_bytes(&bytes, &opts)
            .map_err(|e| ApiError::Unprocessable(format!("deobfuscation failed: {e}")))?
    };

    if can_cache {
        atomic_write_json(&cache_path, &output)?;
    }

    Ok(DeobfuscateResponse {
        sha256: sha256.to_owned(),
        cached: false,
        output,
    })
}

fn run_deob_subprocess(
    exe: &Path,
    bytes: &[u8],
    timeout_ms: u64,
    level: DeobLevel,
) -> Result<DeobOutput, ApiError> {
    let mut cmd = Command::new(exe);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    cmd.arg("--timeout-ms")
        .arg(timeout_ms.to_string())
        .arg("--max-bytes")
        .arg(DEFAULT_MAX_INPUT_BYTES.to_string())
        .arg("--level")
        .arg(deob_level_str(level));
    if level == DeobLevel::PrettyOnly {
        cmd.arg("--pretty-only");
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| ApiError::Internal(format!("failed to spawn foxtrace-deob worker: {e}")))?;

    // Drain stderr concurrently on a helper thread so >4 KiB stderr never deadlocks Windows pipes.
    let stderr_handle = child.stderr.take().map(|stderr| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = stderr.take(64 * 1024).read_to_end(&mut buf);
            buf
        })
    });

    // Write stdin on a helper thread when large, or drain stdout concurrently.
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(bytes);
    }

    let mut stdout_buf = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        stdout
            .take((MAX_DEOB_STDOUT_BYTES as u64).saturating_add(1))
            .read_to_end(&mut stdout_buf)?;
        if stdout_buf.len() > MAX_DEOB_STDOUT_BYTES {
            let _ = child.kill();
            let _ = child.wait();
            if let Some(h) = stderr_handle {
                let _ = h.join();
            }
            return Err(ApiError::PayloadTooLarge(
                "foxtrace-deob worker output exceeded 64 MiB limit".to_owned(),
            ));
        }
    }

    let stderr_buf = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();

    let status = child
        .wait()
        .map_err(|e| ApiError::Internal(format!("failed waiting on foxtrace-deob worker: {e}")))?;
    if !status.success() {
        let stderr = String::from_utf8_lossy(&stderr_buf);
        return Err(ApiError::Unprocessable(format!(
            "foxtrace-deob worker failed (exit {:?}): {}",
            status.code(),
            stderr.trim()
        )));
    }
    let parsed: DeobOutput = serde_json::from_slice(&stdout_buf)
        .map_err(|e| ApiError::Internal(format!("invalid JSON from foxtrace-deob worker: {e}")))?;
    Ok(parsed)
}
