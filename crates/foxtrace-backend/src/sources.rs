use std::collections::HashSet;
use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};

use foxtrace_deob::{DEFAULT_MAX_INPUT_BYTES, DeobOptions, DeobOutput, analyze_js_bytes};
use foxtrace_proto::artifact::{ArtifactKind, ArtifactManifestEntry};
use regex::RegexBuilder;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::ApiError;
use crate::security::{atomic_write_json, validate_sha256};
use crate::store::{load_manifest, read_blob_bytes};

const MAX_SOURCE_PREVIEW_BYTES: usize = 2 * 1024 * 1024;
const MAX_DEOB_STDOUT_BYTES: usize = 64 * 1024 * 1024;
const MAX_SNIPPETS_PER_SOURCE: usize = 10;
const MAX_REGEX_COMPILED_SIZE: usize = 2 * 1024 * 1024;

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
/// under `<session_dir>/derived/deob/<sha256>.json`. Never modifies `blobs/`.
pub fn deobfuscate_source(
    session_dir: &Path,
    sha256: &str,
    req: &DeobfuscateRequest,
    deob_exe: Option<&Path>,
) -> Result<DeobfuscateResponse, ApiError> {
    validate_sha256(sha256)?;
    let cache_path = derived_deob_path(session_dir, sha256);

    if !req.force
        && !req.pretty_only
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

    let timeout_ms = req.timeout_ms.unwrap_or(10_000).clamp(500, 60_000);
    let output = if let Some(exe) = deob_exe.filter(|p| p.is_file()) {
        run_deob_subprocess(exe, &bytes, timeout_ms, req.pretty_only)?
    } else {
        let opts = DeobOptions {
            max_bytes: DEFAULT_MAX_INPUT_BYTES,
            source_filename: format!("{sha256}.js"),
            pretty_only: req.pretty_only,
            ..DeobOptions::default()
        };
        analyze_js_bytes(&bytes, &opts)
            .map_err(|e| ApiError::Unprocessable(format!("deobfuscation failed: {e}")))?
    };

    if !req.pretty_only {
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
    pretty_only: bool,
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
        .arg(DEFAULT_MAX_INPUT_BYTES.to_string());
    if pretty_only {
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
