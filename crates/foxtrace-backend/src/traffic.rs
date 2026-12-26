use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read;
use std::path::Path;

use flate2::read::{GzDecoder, ZlibDecoder};
use foxtrace_proto::artifact::ArtifactManifestEntry;
use foxtrace_proto::event::{EventCategory, EventFlags, EventType, StoredEvent};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};

use crate::error::ApiError;
use crate::store::{
    index_manifest_by_id, load_manifest, load_session_events, parse_truncated_json_string_field,
    read_blob_bytes,
};

const MAX_DECOMPRESSED_PREVIEW: usize = 2 * 1024 * 1024;
const MAX_HEX_PREVIEW_BYTES: usize = 4096;
const MAX_HEADER_ARTIFACT_BYTES: usize = 512 * 1024;
const COALESCE_MIN_DELTA_NS: i128 = -50_000_000;
const COALESCE_MAX_DELTA_NS: i128 = 2_000_000_000;
const COALESCE_MIN_URL_PREFIX_LEN: usize = 64;

fn deserialize_opt_string_or_u64<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let val = Option::<Value>::deserialize(deserializer)?;
    Ok(match val {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s),
        Some(Value::Number(n)) => Some(n.to_string()),
        Some(other) => Some(other.to_string()),
    })
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct TrafficQuery {
    pub host: Option<String>,
    pub method: Option<String>,
    pub status: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_string_or_u64")]
    pub resource_type: Option<String>,
    pub tab_id: Option<u32>,
    pub search: Option<String>,
    pub offset: Option<usize>,
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeaderEntry {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CookieEntry {
    pub name: String,
    pub value: String,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedirectHop {
    pub from_url: String,
    pub to_url: String,
    pub status_code: i32,
    pub monotonic_time_ns: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BodyPreview {
    pub artifact_id: u64,
    pub sha256: String,
    pub byte_length: u64,
    pub content_encoding: Option<String>,
    pub preview_utf8: Option<String>,
    pub preview_hex: Option<String>,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebSocketFrameItem {
    pub sequence_number: u64,
    pub monotonic_time_ns: u64,
    pub direction: String,
    pub opcode: i32,
    pub byte_length: i64,
    pub preview_utf8: Option<String>,
    pub artifact_id: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StackFrame {
    pub function_name: String,
    pub url: String,
    pub line: u32,
    pub column: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub script_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrafficItem {
    pub request_id: u64,
    pub tab_id: u32,
    pub frame_id: u64,
    pub method: String,
    pub url: String,
    pub host: String,
    pub path: String,
    pub status_code: i32,
    pub resource_type: u16,
    pub content_type: String,
    pub encoded_data_length: i64,
    pub decoded_body_length: i64,
    pub started_ns: u64,
    pub completed_ns: u64,
    pub duration_ms: f64,
    pub from_cache: bool,
    pub from_service_worker: bool,
    pub failed: bool,
    pub error_code: i32,
    pub is_websocket: bool,
    pub websocket_frame_count: usize,
    pub has_request_body: bool,
    pub has_response_body: bool,
    pub invocation_id: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrafficListResponse {
    pub total: usize,
    pub offset: usize,
    pub limit: usize,
    pub items: Vec<TrafficItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrafficDetailResponse {
    pub summary: TrafficItem,
    pub request_headers: Vec<HeaderEntry>,
    pub response_headers: Vec<HeaderEntry>,
    pub cookies: Vec<CookieEntry>,
    pub redirects: Vec<RedirectHop>,
    pub request_body: Option<BodyPreview>,
    pub response_body: Option<BodyPreview>,
    pub websocket_frames: Vec<WebSocketFrameItem>,
    pub initiator_stack: Vec<StackFrame>,
    pub event_ids: Vec<u64>,
}

#[derive(Debug, Default)]
pub(crate) struct RequestRecord {
    pub request_id: u64,
    pub tab_id: u32,
    pub frame_id: u64,
    pub method: String,
    pub url: String,
    pub status_code: i32,
    pub resource_type: u16,
    pub encoded_data_length: i64,
    pub decoded_body_length: i64,
    pub started_ns: u64,
    pub completed_ns: u64,
    pub from_cache: bool,
    pub from_service_worker: bool,
    pub failed: bool,
    pub error_code: i32,
    pub is_websocket: bool,
    pub invocation_id: u64,
    pub request_headers: Vec<HeaderEntry>,
    pub response_headers: Vec<HeaderEntry>,
    pub response_content_type_fallback: Option<String>,
    pub cookies: Vec<CookieEntry>,
    pub redirects: Vec<RedirectHop>,
    pub request_body_artifact_id: u64,
    pub request_body_inline: Option<String>,
    pub response_body_artifact_id: u64,
    pub response_body_inline: Option<String>,
    pub websocket_frames: Vec<WebSocketFrameItem>,
    pub initiator_stack: Vec<StackFrame>,
    pub event_seqs: Vec<u64>,
}

pub(crate) fn extract_host_and_path(url: &str) -> (String, String) {
    let without_scheme = url
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(url);
    match without_scheme.find(['/', '?', '#']) {
        Some(idx) => {
            let host = without_scheme[..idx].to_owned();
            let rest = &without_scheme[idx..];
            let path = rest
                .split_once(['?', '#'])
                .map(|(p, _)| p)
                .unwrap_or(rest)
                .to_owned();
            (host, if path.is_empty() { "/".to_owned() } else { path })
        }
        None => (without_scheme.to_owned(), "/".to_owned()),
    }
}

struct ParsedHeaders {
    headers: Vec<HeaderEntry>,
    full_url: Option<String>,
    full_method: Option<String>,
}

/// Detects whether a `ResponseBody` inline payload is MIME content-type metadata
/// (`"application/json"`, `"text/html; charset=utf-8"`, or `{"content_type":"..."}`)
/// rather than actual response body bytes, returning the extracted MIME type when so.
fn extract_mime_content_type_metadata(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with('{') && trimmed.ends_with('}') {
        if let Ok(val) = serde_json::from_str::<Value>(trimmed)
            && let Some(obj) = val.as_object()
            && obj.len() == 1
            && let Some(ct) = obj.get("content_type").and_then(Value::as_str)
        {
            return Some(ct.trim().to_owned());
        }
        return None;
    }
    if trimmed.contains(['{', '}', '[', ']', '\n', '\r']) {
        return None;
    }
    let (media_type, params) = match trimmed.split_once(';') {
        Some((mt, p)) => (mt.trim(), Some(p.trim())),
        None => (trimmed, None),
    };
    let (major, minor) = media_type.split_once('/')?;
    if major.is_empty()
        || minor.is_empty()
        || minor.contains('/')
        || !major.bytes().next().is_some_and(|b| b.is_ascii_alphabetic())
        || !major.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        || !minor
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-' | b'_' | b'*'))
    {
        return None;
    }
    if let Some(p) = params
        && !p.is_empty()
        && !p.contains('=')
    {
        return None;
    }
    Some(trimmed.to_owned())
}

fn parse_headers_payload(payload: &str) -> ParsedHeaders {
    if let Ok(val) = serde_json::from_str::<Value>(payload) {
        if let Some(obj) = val.as_object() {
            let mut headers = Vec::with_capacity(obj.len());
            let mut full_url = None;
            let mut full_method = None;
            for (k, v) in obj {
                if k == "__url" {
                    if let Some(u) = v.as_str()
                        && !u.is_empty()
                    {
                        full_url = Some(u.to_owned());
                    }
                    continue;
                }
                if k == "__method" {
                    if let Some(m) = v.as_str()
                        && !m.is_empty()
                    {
                        full_method = Some(m.to_uppercase());
                    }
                    continue;
                }
                match v {
                    Value::String(s) => headers.push(HeaderEntry {
                        name: k.clone(),
                        value: s.clone(),
                    }),
                    Value::Array(items) => {
                        for item in items {
                            let val_str = match item {
                                Value::String(s) => s.clone(),
                                other => other.to_string(),
                            };
                            headers.push(HeaderEntry {
                                name: k.clone(),
                                value: val_str,
                            });
                        }
                    }
                    other => headers.push(HeaderEntry {
                        name: k.clone(),
                        value: other.to_string(),
                    }),
                }
            }
            return ParsedHeaders {
                headers,
                full_url,
                full_method,
            };
        }
        if let Some(arr) = val.as_array() {
            let mut headers = Vec::new();
            for item in arr {
                if let (Some(n), Some(v)) = (
                    item.get("name").and_then(Value::as_str),
                    item.get("value").and_then(Value::as_str),
                ) {
                    headers.push(HeaderEntry {
                        name: n.to_owned(),
                        value: v.to_owned(),
                    });
                }
            }
            if !headers.is_empty() {
                return ParsedHeaders {
                    headers,
                    full_url: None,
                    full_method: None,
                };
            }
        }
    }
    // Truncated JSON inline fallback: do not misparse raw JSON prefix as CRLF `Key: Value`.
    if payload.trim_start().starts_with('{') {
        return ParsedHeaders {
            headers: Vec::new(),
            full_url: parse_truncated_json_string_field(payload, "__url"),
            full_method: parse_truncated_json_string_field(payload, "__method")
                .map(|m| m.to_uppercase()),
        };
    }
    // Fallback: CRLF/LF `Key: Value` header lines
    let mut headers = Vec::new();
    for line in payload.lines() {
        if let Some((k, v)) = line.split_once(':') {
            let name = k.trim();
            if !name.is_empty() {
                headers.push(HeaderEntry {
                    name: name.to_owned(),
                    value: v.trim().to_owned(),
                });
            }
        }
    }
    ParsedHeaders {
        headers,
        full_url: None,
        full_method: None,
    }
}

fn load_event_artifact_utf8(
    session_dir: &Path,
    artifact_id: u64,
    manifest_by_id: &HashMap<u64, ArtifactManifestEntry>,
    blob_cache: &mut HashMap<String, Option<String>>,
) -> Option<String> {
    if artifact_id == 0 {
        return None;
    }
    let entry = manifest_by_id.get(&artifact_id)?;
    if let Some(cached) = blob_cache.get(&entry.sha256) {
        return cached.clone();
    }
    let loaded = match read_blob_bytes(session_dir, &entry.sha256, MAX_HEADER_ARTIFACT_BYTES) {
        Ok((bytes, false)) => Some(String::from_utf8_lossy(&bytes).into_owned()),
        _ => None,
    };
    blob_cache.insert(entry.sha256.clone(), loaded.clone());
    loaded
}

fn parse_cookie_header(raw: &str, source: &str) -> Vec<CookieEntry> {
    let mut out = Vec::new();
    for part in raw.split(';') {
        let trimmed = part.trim();
        if let Some((name, value)) = trimmed.split_once('=') {
            let n = name.trim();
            if !n.is_empty() {
                out.push(CookieEntry {
                    name: n.to_owned(),
                    value: value.trim().to_owned(),
                    source: source.to_owned(),
                });
            }
        }
    }
    out
}

fn parse_set_cookie_header(raw: &str) -> Option<CookieEntry> {
    let first = raw.split(';').next()?.trim();
    let (name, value) = first.split_once('=')?;
    let n = name.trim();
    if n.is_empty() {
        return None;
    }
    Some(CookieEntry {
        name: n.to_owned(),
        value: value.trim().to_owned(),
        source: "set_cookie".to_owned(),
    })
}

pub(crate) fn parse_stack_frames(payload: &str, inline_truncated: bool) -> Vec<StackFrame> {
    if let Ok(val) = serde_json::from_str::<Value>(payload) {
        let arr_opt = val
            .as_array()
            .or_else(|| val.get("frames").and_then(Value::as_array));
        if let Some(arr) = arr_opt {
            let mut frames = Vec::new();
            for item in arr {
                let function_name = item
                    .get("function_name")
                    .or_else(|| item.get("function"))
                    .or_else(|| item.get("fn"))
                    .and_then(Value::as_str)
                    .unwrap_or("<anonymous>")
                    .to_owned();
                let url = item
                    .get("url")
                    .or_else(|| item.get("file"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let line = item.get("line").and_then(Value::as_u64).unwrap_or(0) as u32;
                let column = item
                    .get("column")
                    .or_else(|| item.get("col"))
                    .and_then(Value::as_u64)
                    .unwrap_or(0) as u32;
                let script_id = item
                    .get("script_id")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                frames.push(StackFrame {
                    function_name,
                    url,
                    line,
                    column,
                    script_id,
                });
            }
            return frames;
        }
    }
    // Fallback text format: `funcName@https://example.test/app.js:12:3`
    let lines: Vec<&str> = payload
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    let mut frames = Vec::with_capacity(lines.len());
    for (idx, trimmed) in lines.iter().enumerate() {
        let has_at = trimmed.contains('@');
        let (fn_name, loc) = trimmed.split_once('@').unwrap_or(("<anonymous>", trimmed));
        let mut parts = loc.rsplitn(3, ':');
        let col_opt = parts.next().and_then(|s| s.parse::<u32>().ok());
        let ln_opt = parts.next().and_then(|s| s.parse::<u32>().ok());
        let has_line_col = col_opt.is_some() && ln_opt.is_some();
        if inline_truncated && idx + 1 == lines.len() && !has_at && !has_line_col {
            // Drop trailing truncated inline fragment (e.g. `...\nval`) instead of faking a URL.
            continue;
        }
        let col = col_opt.unwrap_or(0);
        let ln = ln_opt.unwrap_or(0);
        let url = if has_line_col {
            parts.next().unwrap_or(loc).to_owned()
        } else {
            loc.to_owned()
        };
        frames.push(StackFrame {
            function_name: if fn_name.is_empty() {
                "<anonymous>".to_owned()
            } else {
                fn_name.to_owned()
            },
            url,
            line: ln,
            column: col,
            script_id: None,
        });
    }
    frames
}

fn normalized_method(method: &str) -> &str {
    if method.is_empty() { "GET" } else { method }
}

fn urls_match_for_coalesce(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    let a_http = a.starts_with("http://") || a.starts_with("https://");
    let b_http = b.starts_with("http://") || b.starts_with("https://");
    if !(a_http && b_http) {
        return false;
    }
    let (shorter, longer) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    shorter.len() >= COALESCE_MIN_URL_PREFIX_LEN && longer.starts_with(shorter)
}

fn merge_low_into_high(high: &mut RequestRecord, low: RequestRecord) {
    if low.url.len() > high.url.len() {
        high.url = low.url;
    }
    if high.method.is_empty() && !low.method.is_empty() {
        high.method = low.method;
    }
    if high.tab_id == 0 && low.tab_id != 0 {
        high.tab_id = low.tab_id;
    }
    if high.frame_id == 0 && low.frame_id != 0 {
        high.frame_id = low.frame_id;
    }
    if high.resource_type == 0 && low.resource_type != 0 {
        high.resource_type = low.resource_type;
    }
    if high.status_code == 0 && low.status_code != 0 {
        high.status_code = low.status_code;
    }
    if low.started_ns > 0 && (high.started_ns == 0 || low.started_ns < high.started_ns) {
        high.started_ns = low.started_ns;
    }
    high.completed_ns = high.completed_ns.max(low.completed_ns);
    if high.encoded_data_length == 0 && low.encoded_data_length != 0 {
        high.encoded_data_length = low.encoded_data_length;
    }
    if high.decoded_body_length == 0 && low.decoded_body_length != 0 {
        high.decoded_body_length = low.decoded_body_length;
    }
    high.from_cache |= low.from_cache;
    high.from_service_worker |= low.from_service_worker;
    high.failed |= low.failed;
    if high.error_code == 0 && low.error_code != 0 {
        high.error_code = low.error_code;
    }
    if high.request_headers.is_empty() && !low.request_headers.is_empty() {
        high.request_headers = low.request_headers;
    }
    if high.request_body_artifact_id == 0 && low.request_body_artifact_id != 0 {
        high.request_body_artifact_id = low.request_body_artifact_id;
    }
    if high.request_body_inline.is_none() && low.request_body_inline.is_some() {
        high.request_body_inline = low.request_body_inline;
    }
    high.response_headers.extend(low.response_headers);
    if high.response_content_type_fallback.is_none() {
        high.response_content_type_fallback = low.response_content_type_fallback;
    }
    if high.response_body_artifact_id == 0 && low.response_body_artifact_id != 0 {
        high.response_body_artifact_id = low.response_body_artifact_id;
    }
    if high.response_body_inline.is_none() && low.response_body_inline.is_some() {
        high.response_body_inline = low.response_body_inline;
    }
    high.cookies.extend(low.cookies);
    high.redirects.extend(low.redirects);
    high.event_seqs.extend(low.event_seqs);
    high.event_seqs.sort_unstable();
    high.event_seqs.dedup();
}

fn coalesce_orphaned_high_id_requests(
    map: &mut BTreeMap<u64, RequestRecord>,
) -> HashMap<u64, u64> {
    let max_low_id = u64::from(u32::MAX);
    let mut orphan_highs: Vec<(u64, u64)> = map
        .values()
        .filter(|r| {
            r.request_id > max_low_id
                && r.status_code == 0
                && r.completed_ns == 0
                && !r.failed
                && !r.is_websocket
                && !r.url.is_empty()
        })
        .map(|r| (r.started_ns, r.request_id))
        .collect();
    orphan_highs.sort_unstable();

    let candidate_lows: Vec<u64> = map
        .values()
        .filter(|r| {
            r.request_id <= max_low_id
                && (r.status_code != 0 || r.completed_ns != 0 || r.failed)
                && r.invocation_id == 0
                && r.initiator_stack.is_empty()
                && !r.is_websocket
                && !r.url.is_empty()
        })
        .map(|r| r.request_id)
        .collect();

    let mut consumed_lows: HashSet<u64> = HashSet::new();
    let mut aliases: HashMap<u64, u64> = HashMap::new();

    for (_, high_id) in orphan_highs {
        let Some(high_ref) = map.get(&high_id) else {
            continue;
        };
        let high_method = normalized_method(&high_ref.method);
        let mut best_match: Option<(u128, u64)> = None;

        for &low_id in &candidate_lows {
            if consumed_lows.contains(&low_id) {
                continue;
            }
            let Some(low_ref) = map.get(&low_id) else {
                continue;
            };
            if normalized_method(&low_ref.method) != high_method {
                continue;
            }
            let tab_ok =
                high_ref.tab_id == 0 || low_ref.tab_id == 0 || high_ref.tab_id == low_ref.tab_id;
            let frame_ok = high_ref.frame_id == 0
                || low_ref.frame_id == 0
                || high_ref.frame_id == low_ref.frame_id;
            if !tab_ok || !frame_ok {
                continue;
            }
            if !urls_match_for_coalesce(&high_ref.url, &low_ref.url) {
                continue;
            }
            let delta = i128::from(low_ref.started_ns) - i128::from(high_ref.started_ns);
            if !(COALESCE_MIN_DELTA_NS..=COALESCE_MAX_DELTA_NS).contains(&delta) {
                continue;
            }
            let dist = delta.unsigned_abs();
            let is_better = match best_match {
                None => true,
                Some((best_dist, best_id)) => (dist, low_id) < (best_dist, best_id),
            };
            if is_better {
                best_match = Some((dist, low_id));
            }
        }

        if let Some((_, low_id)) = best_match {
            consumed_lows.insert(low_id);
            if let Some(low_rec) = map.remove(&low_id)
                && let Some(high_mut) = map.get_mut(&high_id)
            {
                merge_low_into_high(high_mut, low_rec);
                aliases.insert(low_id, high_id);
            }
        }
    }

    aliases
}

pub(crate) fn aggregate_requests_with_aliases(
    session_dir: &Path,
    events: &[StoredEvent],
    manifest_by_id: &HashMap<u64, ArtifactManifestEntry>,
) -> (BTreeMap<u64, RequestRecord>, HashMap<u64, u64>) {
    let mut map: BTreeMap<u64, RequestRecord> = BTreeMap::new();
    let mut blob_cache: HashMap<String, Option<String>> = HashMap::new();

    for ev in events {
        if ev.request_id == 0
            || (ev.category != EventCategory::Network
                && ev.event_type != EventType::JsInvocationRequest)
        {
            continue;
        }
        let rec = map.entry(ev.request_id).or_insert_with(|| RequestRecord {
            request_id: ev.request_id,
            tab_id: ev.tab_id,
            frame_id: ev.frame_id,
            started_ns: ev.monotonic_time_ns,
            ..RequestRecord::default()
        });
        rec.event_seqs.push(ev.sequence_number);
        if rec.tab_id == 0 && ev.tab_id != 0 {
            rec.tab_id = ev.tab_id;
        }
        if rec.frame_id == 0 && ev.frame_id != 0 {
            rec.frame_id = ev.frame_id;
        }
        if rec.invocation_id == 0 && ev.invocation_id != 0 {
            rec.invocation_id = ev.invocation_id;
        }
        if rec.resource_type == 0 && ev.resource_type != 0 {
            rec.resource_type = ev.resource_type;
        }
        if ev.monotonic_time_ns > 0 && (rec.started_ns == 0 || ev.monotonic_time_ns < rec.started_ns)
        {
            rec.started_ns = ev.monotonic_time_ns;
        }
        if (ev.flags & EventFlags::FROM_CACHE) != 0 {
            rec.from_cache = true;
        }
        if (ev.flags & EventFlags::FROM_SERVICE_WORKER) != 0 {
            rec.from_service_worker = true;
        }

        let payload = ev.payload_utf8.as_deref().unwrap_or("");

        match ev.event_type {
            EventType::RequestInitiated => {
                let hydrated = load_event_artifact_utf8(
                    session_dir,
                    ev.artifact_id,
                    manifest_by_id,
                    &mut blob_cache,
                );
                let effective = hydrated.as_deref().unwrap_or(payload);
                if let Ok(val) = serde_json::from_str::<Value>(effective) {
                    if let Some(m) = val.get("method").and_then(Value::as_str) {
                        rec.method = m.to_uppercase();
                    }
                    if let Some(u) = val.get("url").and_then(Value::as_str) {
                        rec.url = u.to_owned();
                    }
                } else if effective.trim_start().starts_with('{') {
                    if let Some(m) = parse_truncated_json_string_field(effective, "method") {
                        rec.method = m.to_uppercase();
                    }
                    if let Some(u) = parse_truncated_json_string_field(effective, "url") {
                        rec.url = u;
                    }
                } else if let Some((m, u)) = effective.split_once(' ') {
                    rec.method = m.trim().to_uppercase();
                    rec.url = u.trim().to_owned();
                } else if !effective.is_empty() {
                    rec.url = effective.to_owned();
                }
            }
            EventType::RequestHeaders => {
                let hydrated = load_event_artifact_utf8(
                    session_dir,
                    ev.artifact_id,
                    manifest_by_id,
                    &mut blob_cache,
                );
                let effective = hydrated.as_deref().unwrap_or(payload);
                let parsed = parse_headers_payload(effective);
                if let Some(full_url) = parsed.full_url {
                    rec.url = full_url;
                }
                if let Some(full_method) = parsed.full_method {
                    rec.method = full_method;
                }
                for h in &parsed.headers {
                    if h.name.eq_ignore_ascii_case("cookie") {
                        rec.cookies
                            .extend(parse_cookie_header(&h.value, "request_cookie"));
                    }
                }
                rec.request_headers.extend(parsed.headers);
            }
            EventType::RequestBody => {
                if ev.artifact_id != 0 {
                    rec.request_body_artifact_id = ev.artifact_id;
                }
                if !payload.is_empty() {
                    rec.request_body_inline = Some(payload.to_owned());
                }
            }
            EventType::RequestRedirected => {
                let to_url = serde_json::from_str::<Value>(payload)
                    .ok()
                    .and_then(|v| {
                        v.get("to")
                            .or_else(|| v.get("location"))
                            .or_else(|| v.get("url"))
                            .and_then(Value::as_str)
                            .map(str::to_owned)
                    })
                    .unwrap_or_else(|| payload.to_owned());
                rec.redirects.push(RedirectHop {
                    from_url: rec.url.clone(),
                    to_url,
                    status_code: if ev.status_code != 0 {
                        ev.status_code
                    } else {
                        302
                    },
                    monotonic_time_ns: ev.monotonic_time_ns,
                });
            }
            EventType::ResponseHeaders => {
                if ev.status_code != 0 {
                    rec.status_code = ev.status_code;
                }
                let hydrated = load_event_artifact_utf8(
                    session_dir,
                    ev.artifact_id,
                    manifest_by_id,
                    &mut blob_cache,
                );
                let effective = hydrated.as_deref().unwrap_or(payload);
                let parsed = parse_headers_payload(effective);
                for h in &parsed.headers {
                    if h.name.eq_ignore_ascii_case("set-cookie") {
                        for line in h.value.lines() {
                            if let Some(c) = parse_set_cookie_header(line) {
                                rec.cookies.push(c);
                            }
                        }
                    }
                }
                rec.response_headers.extend(parsed.headers);
            }
            EventType::ResponseBody => {
                if ev.artifact_id != 0 {
                    rec.response_body_artifact_id = ev.artifact_id;
                }
                if !payload.is_empty() {
                    if let Some(mime) = extract_mime_content_type_metadata(payload) {
                        if !mime.is_empty() && rec.response_content_type_fallback.is_none() {
                            rec.response_content_type_fallback = Some(mime);
                        }
                    } else {
                        rec.response_body_inline = Some(payload.to_owned());
                    }
                }
                if ev.encoded_data_length > 0 {
                    rec.encoded_data_length = ev.encoded_data_length;
                }
                if ev.decoded_body_length > 0 {
                    rec.decoded_body_length = ev.decoded_body_length;
                }
            }
            EventType::RequestCompleted => {
                if ev.status_code != 0 {
                    rec.status_code = ev.status_code;
                }
                if ev.encoded_data_length != 0 {
                    rec.encoded_data_length = ev.encoded_data_length;
                }
                if ev.decoded_body_length != 0 {
                    rec.decoded_body_length = ev.decoded_body_length;
                }
                rec.completed_ns = rec.completed_ns.max(ev.monotonic_time_ns);
            }
            EventType::RequestFailed => {
                rec.failed = true;
                rec.error_code = ev.error_code;
                rec.completed_ns = rec.completed_ns.max(ev.monotonic_time_ns);
            }
            EventType::CookieList => {
                rec.cookies.extend(parse_cookie_header(payload, "cookie_list"));
            }
            EventType::MemoryCacheReuse => {
                rec.from_cache = true;
                if rec.url.is_empty() && !payload.is_empty() {
                    rec.url = payload.to_owned();
                }
            }
            EventType::RequestInitiatorStack => {
                let hydrated = load_event_artifact_utf8(
                    session_dir,
                    ev.artifact_id,
                    manifest_by_id,
                    &mut blob_cache,
                );
                let inline_truncated =
                    (ev.flags & EventFlags::PAYLOAD_TRUNCATED) != 0 && hydrated.is_none();
                let effective = hydrated.as_deref().unwrap_or(payload);
                rec.initiator_stack
                    .extend(parse_stack_frames(effective, inline_truncated));
            }
            EventType::WebSocketOpened => {
                rec.is_websocket = true;
                if rec.method.is_empty() {
                    rec.method = "WS".to_owned();
                }
                if rec.url.is_empty() && !payload.is_empty() {
                    rec.url = payload.to_owned();
                }
            }
            EventType::WebSocketFrame => {
                rec.is_websocket = true;
                let (direction, opcode, preview_utf8) =
                    if let Ok(val) = serde_json::from_str::<Value>(payload) {
                        let dir = val
                            .get("dir")
                            .or_else(|| val.get("direction"))
                            .and_then(Value::as_str)
                            .unwrap_or("recv")
                            .to_owned();
                        let op = val
                            .get("opcode")
                            .and_then(Value::as_i64)
                            .unwrap_or(1) as i32;
                        let text = val
                            .get("payload")
                            .or_else(|| val.get("text"))
                            .and_then(Value::as_str)
                            .map(str::to_owned);
                        (dir, op, text)
                    } else {
                        ("recv".to_owned(), 1, (!payload.is_empty()).then(|| payload.to_owned()))
                    };
                rec.websocket_frames.push(WebSocketFrameItem {
                    sequence_number: ev.sequence_number,
                    monotonic_time_ns: ev.monotonic_time_ns,
                    direction,
                    opcode,
                    byte_length: ev.decoded_body_length.max(ev.encoded_data_length),
                    preview_utf8,
                    artifact_id: ev.artifact_id,
                });
            }
            EventType::WebSocketClosed => {
                rec.is_websocket = true;
                rec.completed_ns = rec.completed_ns.max(ev.monotonic_time_ns);
                if ev.status_code != 0 {
                    rec.status_code = ev.status_code;
                }
            }
            _ => {}
        }
    }

    let aliases = coalesce_orphaned_high_id_requests(&mut map);
    (map, aliases)
}

pub(crate) fn aggregate_requests(
    session_dir: &Path,
    events: &[StoredEvent],
    manifest_by_id: &HashMap<u64, ArtifactManifestEntry>,
) -> BTreeMap<u64, RequestRecord> {
    aggregate_requests_with_aliases(session_dir, events, manifest_by_id).0
}

impl RequestRecord {
    pub(crate) fn content_type(&self) -> Option<String> {
        self.response_headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case("content-type"))
            .map(|h| h.value.clone())
            .or_else(|| self.response_content_type_fallback.clone())
    }

    pub(crate) fn response_content_encoding(&self) -> Option<String> {
        self.response_headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case("content-encoding"))
            .map(|h| h.value.to_ascii_lowercase())
    }

    pub(crate) fn to_summary(&self) -> TrafficItem {
        let (host, path) = extract_host_and_path(&self.url);
        let duration_ms = if self.completed_ns > self.started_ns {
            ((self.completed_ns - self.started_ns) as f64) / 1_000_000.0
        } else {
            0.0
        };
        TrafficItem {
            request_id: self.request_id,
            tab_id: self.tab_id,
            frame_id: self.frame_id,
            method: if self.method.is_empty() {
                "GET".to_owned()
            } else {
                self.method.clone()
            },
            url: self.url.clone(),
            host,
            path,
            status_code: self.status_code,
            resource_type: self.resource_type,
            content_type: self.content_type().unwrap_or_default(),
            encoded_data_length: self.encoded_data_length,
            decoded_body_length: self.decoded_body_length,
            started_ns: self.started_ns,
            completed_ns: self.completed_ns,
            duration_ms,
            from_cache: self.from_cache,
            from_service_worker: self.from_service_worker,
            failed: self.failed,
            error_code: self.error_code,
            is_websocket: self.is_websocket,
            websocket_frame_count: self.websocket_frames.len(),
            has_request_body: self.request_body_artifact_id != 0
                || self.request_body_inline.is_some(),
            has_response_body: self.response_body_artifact_id != 0
                || self.response_body_inline.is_some()
                || self.decoded_body_length > 0,
            invocation_id: self.invocation_id,
        }
    }
}

pub(crate) fn decompress_bounded(bytes: &[u8], encoding: &str) -> Option<Vec<u8>> {
    let enc = encoding.trim().to_ascii_lowercase();
    let outer = enc.rsplit(',').map(str::trim).next().unwrap_or("");
    let mut out = Vec::new();
    let cap = (MAX_DECOMPRESSED_PREVIEW as u64).saturating_add(1);
    let ok = match outer {
        "gzip" | "x-gzip" => GzDecoder::new(bytes).take(cap).read_to_end(&mut out).is_ok(),
        "deflate" => ZlibDecoder::new(bytes).take(cap).read_to_end(&mut out).is_ok(),
        "br" => brotli::Decompressor::new(bytes, 4096)
            .take(cap)
            .read_to_end(&mut out)
            .is_ok(),
        "zstd" => zstd::stream::read::Decoder::with_buffer(bytes)
            .ok()
            .is_some_and(|dec| dec.take(cap).read_to_end(&mut out).is_ok()),
        _ => return None,
    };
    if ok && out.len() <= MAX_DECOMPRESSED_PREVIEW {
        Some(out)
    } else {
        None
    }
}

fn build_body_preview(
    session_dir: &Path,
    artifact_id: u64,
    inline_fallback: Option<&str>,
    encoding_hint: Option<&str>,
    expected_decoded_len: i64,
    manifest_by_id: &HashMap<u64, ArtifactManifestEntry>,
) -> Option<BodyPreview> {
    if artifact_id != 0
        && let Some(entry) = manifest_by_id.get(&artifact_id)
    {
        let meta_enc = entry
            .metadata
            .as_ref()
            .and_then(|m| m.get("content_encoding"))
            .and_then(Value::as_str);
        let enc = encoding_hint.or(meta_enc).map(str::to_owned);
        if let Ok((raw, truncated)) =
            read_blob_bytes(session_dir, &entry.sha256, MAX_DECOMPRESSED_PREVIEW)
        {
            let decoded_bytes = enc
                .as_deref()
                .and_then(|e| decompress_bounded(&raw, e))
                .unwrap_or(raw);
            let (preview_utf8, preview_hex) = match std::str::from_utf8(&decoded_bytes) {
                Ok(s) => (Some(s.to_owned()), None),
                Err(_) => {
                    let slice_len = decoded_bytes.len().min(MAX_HEX_PREVIEW_BYTES);
                    (None, Some(hex::encode(&decoded_bytes[..slice_len])))
                }
            };
            return Some(BodyPreview {
                artifact_id,
                sha256: entry.sha256.clone(),
                byte_length: entry.byte_length,
                content_encoding: enc,
                preview_utf8,
                preview_hex,
                truncated,
            });
        }
    }
    if let Some(text) = inline_fallback {
        return Some(BodyPreview {
            artifact_id,
            sha256: String::new(),
            byte_length: text.len() as u64,
            content_encoding: encoding_hint.map(str::to_owned),
            preview_utf8: Some(text.to_owned()),
            preview_hex: None,
            truncated: false,
        });
    }
    if expected_decoded_len > 0 {
        return Some(BodyPreview {
            artifact_id: 0,
            sha256: String::new(),
            byte_length: expected_decoded_len as u64,
            content_encoding: encoding_hint.map(str::to_owned),
            preview_utf8: None,
            preview_hex: None,
            truncated: true,
        });
    }
    None
}

fn status_matches_filter(status_code: i32, filter: &str) -> bool {
    let f = filter.trim().to_ascii_lowercase();
    if f.len() == 3
        && f.ends_with("xx")
        && let Some(digit) = f.chars().next().and_then(|c| c.to_digit(10))
    {
        let low = (digit as i32) * 100;
        return status_code >= low && status_code < low + 100;
    }
    f.parse::<i32>().map(|n| status_code == n).unwrap_or(true)
}

pub fn query_traffic(
    session_dir: &Path,
    query: &TrafficQuery,
) -> Result<TrafficListResponse, ApiError> {
    let events = load_session_events(session_dir)?;
    let manifest = load_manifest(session_dir)?;
    let manifest_by_id = index_manifest_by_id(&manifest);
    let requests = aggregate_requests(session_dir, &events, &manifest_by_id);

    let host_filter = query.host.as_deref().map(str::to_ascii_lowercase);
    let method_filter = query.method.as_deref().map(str::to_ascii_uppercase);
    let search_filter = query.search.as_deref().map(str::to_ascii_lowercase);

    let mut filtered: Vec<TrafficItem> = requests
        .values()
        .map(RequestRecord::to_summary)
        .filter(|item| {
            if let Some(h) = &host_filter
                && !item.host.to_ascii_lowercase().contains(h)
            {
                return false;
            }
            if let Some(m) = &method_filter
                && item.method != *m
            {
                return false;
            }
            if let Some(st) = query.status.as_deref()
                && !status_matches_filter(item.status_code, st)
            {
                return false;
            }
            if let Some(rt_str) = query.resource_type.as_deref()
                && let Ok(rt) = rt_str.trim().parse::<u16>()
                && item.resource_type != rt
            {
                return false;
            }
            if let Some(tid) = query.tab_id
                && item.tab_id != tid
            {
                return false;
            }
            if let Some(q) = &search_filter
                && !item.url.to_ascii_lowercase().contains(q)
            {
                return false;
            }
            true
        })
        .collect();

    filtered.sort_by_key(|item| (item.started_ns, item.request_id));
    let total = filtered.len();
    let offset = query.offset.unwrap_or(0).min(total);
    let limit = query.limit.unwrap_or(200).clamp(1, 1000);
    let items = filtered.into_iter().skip(offset).take(limit).collect();

    Ok(TrafficListResponse {
        total,
        offset,
        limit,
        items,
    })
}

pub fn get_request_detail(
    session_dir: &Path,
    req_id: u64,
    redact_secrets: bool,
) -> Result<TrafficDetailResponse, ApiError> {
    let events = load_session_events(session_dir)?;
    let manifest = load_manifest(session_dir)?;
    let manifest_by_id = index_manifest_by_id(&manifest);
    let (mut requests, aliases) =
        aggregate_requests_with_aliases(session_dir, &events, &manifest_by_id);
    let canonical_id = aliases.get(&req_id).copied().unwrap_or(req_id);
    let rec = requests
        .remove(&canonical_id)
        .ok_or_else(|| ApiError::NotFound(format!("request {req_id} not found")))?;

    let mut summary = rec.to_summary();
    let req_enc = rec
        .request_headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("content-encoding"))
        .map(|h| h.value.to_ascii_lowercase());
    let resp_enc = rec.response_content_encoding();

    let mut request_headers = rec.request_headers;
    let mut response_headers = rec.response_headers;
    let mut cookies = rec.cookies;
    let mut redirects = rec.redirects;

    let mut request_body = build_body_preview(
        session_dir,
        rec.request_body_artifact_id,
        rec.request_body_inline.as_deref(),
        req_enc.as_deref(),
        0,
        &manifest_by_id,
    );
    let mut response_body = build_body_preview(
        session_dir,
        rec.response_body_artifact_id,
        rec.response_body_inline.as_deref(),
        resp_enc.as_deref(),
        rec.decoded_body_length,
        &manifest_by_id,
    );

    if redact_secrets {
        summary.url = redact_url_query(&summary.url);
        for r in &mut redirects {
            r.from_url = redact_url_query(&r.from_url);
            r.to_url = redact_url_query(&r.to_url);
        }
        redact_headers(&mut request_headers);
        redact_headers(&mut response_headers);
        for c in &mut cookies {
            c.value = "[REDACTED]".to_owned();
        }
        if let Some(body) = &mut request_body
            && let Some(text) = &mut body.preview_utf8
        {
            *text = redact_json_or_text(text);
        }
        if let Some(body) = &mut response_body
            && let Some(text) = &mut body.preview_utf8
        {
            *text = redact_json_or_text(text);
        }
    }

    Ok(TrafficDetailResponse {
        summary,
        request_headers,
        response_headers,
        cookies,
        redirects,
        request_body,
        response_body,
        websocket_frames: rec.websocket_frames,
        initiator_stack: rec.initiator_stack,
        event_ids: rec.event_seqs,
    })
}

fn split_key_tokens(name: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let chars: Vec<char> = name.chars().collect();
    for (i, &ch) in chars.iter().enumerate() {
        if !ch.is_ascii_alphanumeric() {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
            continue;
        }
        let prev_is_lower_or_digit =
            i > 0 && (chars[i - 1].is_ascii_lowercase() || chars[i - 1].is_ascii_digit());
        let prev_is_upper = i > 0 && chars[i - 1].is_ascii_uppercase();
        let next_is_lower = i + 1 < chars.len() && chars[i + 1].is_ascii_lowercase();
        if ch.is_ascii_uppercase()
            && !current.is_empty()
            && (prev_is_lower_or_digit || (prev_is_upper && next_is_lower))
        {
            tokens.push(std::mem::take(&mut current));
        }
        current.push(ch.to_ascii_lowercase());
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

pub(crate) fn is_sensitive_header(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "cookie"
            | "set-cookie"
            | "authorization"
            | "proxy-authorization"
            | "x-api-key"
            | "x-auth-token"
            | "x-csrf-token"
            | "x-xsrf-token"
            | "x-secsdk-csrf-token"
    ) {
        return true;
    }
    if is_sensitive_key(name) {
        return true;
    }
    split_key_tokens(name).iter().any(|tok| tok == "session")
}

pub(crate) fn is_sensitive_key(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "auth"
            | "authorization"
            | "proxy-authorization"
            | "cookie"
            | "set-cookie"
            | "cookies"
            | "password"
            | "passwd"
            | "passphrase"
            | "pwd"
            | "secret"
            | "token"
            | "jwt"
            | "apikey"
            | "api_key"
            | "api-key"
            | "session"
            | "sessionid"
            | "session_id"
            | "session-id"
            | "privatekey"
            | "private_key"
            | "private-key"
            | "csrf"
            | "xsrf"
    ) {
        return true;
    }
    let tokens = split_key_tokens(name);
    if tokens.iter().any(|t| {
        matches!(
            t.as_str(),
            "auth"
                | "authorization"
                | "cookie"
                | "cookies"
                | "password"
                | "passwd"
                | "passphrase"
                | "secret"
                | "secrets"
                | "token"
                | "tokens"
                | "jwt"
                | "csrf"
                | "xsrf"
                | "apikey"
                | "sessionid"
                | "privatekey"
                | "credential"
                | "credentials"
        )
    }) {
        return true;
    }
    tokens.windows(2).any(|pair| {
        matches!(
            (pair[0].as_str(), pair[1].as_str()),
            ("api", "key")
                | ("private", "key")
                | ("secret", "key")
                | ("access", "key")
                | ("signing", "key")
                | ("session", "id")
                | ("session", "key")
                | ("session", "token")
                | ("session", "secret")
                | ("set", "cookie")
        )
    })
}

fn redact_headers(headers: &mut [HeaderEntry]) {
    for h in headers {
        if is_sensitive_header(&h.name) {
            h.value = "[REDACTED]".to_owned();
        }
    }
}

fn redact_url_query(url: &str) -> String {
    let Some((base, query)) = url.split_once('?') else {
        return url.to_owned();
    };
    let (query_part, frag) = match query.split_once('#') {
        Some((q, f)) => (q, Some(f)),
        None => (query, None),
    };
    let redacted_pairs: Vec<String> = query_part
        .split('&')
        .map(|pair| match pair.split_once('=') {
            Some((k, _)) if is_sensitive_key(k) => format!("{k}=[REDACTED]"),
            Some((k, v)) => format!("{k}={v}"),
            None => pair.to_owned(),
        })
        .collect();
    let mut out = format!("{base}?{}", redacted_pairs.join("&"));
    if let Some(f) = frag {
        out.push('#');
        out.push_str(f);
    }
    out
}

fn redact_json_value(val: &mut Value) {
    match val {
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if is_sensitive_key(k) {
                    *v = Value::String("[REDACTED]".to_owned());
                } else {
                    redact_json_value(v);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                redact_json_value(item);
            }
        }
        _ => {}
    }
}

fn redact_json_or_text(text: &str) -> String {
    if let Ok(mut val) = serde_json::from_str::<Value>(text) {
        redact_json_value(&mut val);
        if let Ok(s) = serde_json::to_string(&val) {
            return s;
        }
    }
    text.to_owned()
}

/// Exports session traffic as standard HAR 1.2 JSON, redacting sensitive headers, cookies,
/// query parameters, and JSON keys when `redacted == true`.
pub fn export_har(session_dir: &Path, redacted: bool) -> Result<Value, ApiError> {
    let events = load_session_events(session_dir)?;
    let manifest = load_manifest(session_dir)?;
    let manifest_by_id = index_manifest_by_id(&manifest);
    let requests = aggregate_requests(session_dir, &events, &manifest_by_id);

    let mut entries = Vec::with_capacity(requests.len());
    for rec in requests.values() {
        let summary = rec.to_summary();
        let mut req_headers = rec.request_headers.clone();
        let mut resp_headers = rec.response_headers.clone();
        let mut cookies = rec.cookies.clone();
        let url = if redacted {
            redact_headers(&mut req_headers);
            redact_headers(&mut resp_headers);
            for c in &mut cookies {
                c.value = "[REDACTED]".to_owned();
            }
            redact_url_query(&summary.url)
        } else {
            summary.url.clone()
        };

        let req_body = build_body_preview(
            session_dir,
            rec.request_body_artifact_id,
            rec.request_body_inline.as_deref(),
            None,
            0,
            &manifest_by_id,
        );
        let resp_body = build_body_preview(
            session_dir,
            rec.response_body_artifact_id,
            rec.response_body_inline.as_deref(),
            rec.response_content_encoding().as_deref(),
            rec.decoded_body_length,
            &manifest_by_id,
        );

        let req_text = req_body
            .as_ref()
            .and_then(|b| b.preview_utf8.as_deref())
            .map(|t| if redacted { redact_json_or_text(t) } else { t.to_owned() });
        let resp_text = resp_body
            .as_ref()
            .and_then(|b| b.preview_utf8.as_deref())
            .map(|t| if redacted { redact_json_or_text(t) } else { t.to_owned() });

        let req_cookies: Vec<Value> = cookies
            .iter()
            .filter(|c| c.source != "set_cookie")
            .map(|c| json!({ "name": c.name, "value": c.value }))
            .collect();
        let resp_cookies: Vec<Value> = cookies
            .iter()
            .filter(|c| c.source == "set_cookie")
            .map(|c| json!({ "name": c.name, "value": c.value }))
            .collect();

        entries.push(json!({
            "startedDateTime": "1970-01-01T00:00:00.000Z",
            "_monotonicStartNs": summary.started_ns,
            "_requestId": summary.request_id,
            "time": summary.duration_ms,
            "request": {
                "method": summary.method,
                "url": url,
                "httpVersion": "HTTP/1.1",
                "cookies": req_cookies,
                "headers": req_headers,
                "queryString": [],
                "headersSize": -1,
                "bodySize": req_body.as_ref().map(|b| b.byte_length as i64).unwrap_or(0),
                "postData": req_text.map(|text| json!({ "mimeType": "application/octet-stream", "text": text }))
            },
            "response": {
                "status": summary.status_code,
                "statusText": "",
                "httpVersion": "HTTP/1.1",
                "cookies": resp_cookies,
                "headers": resp_headers,
                "content": {
                    "size": summary.decoded_body_length.max(0),
                    "mimeType": if summary.content_type.is_empty() {
                        "application/octet-stream".to_owned()
                    } else {
                        summary.content_type.clone()
                    },
                    "text": resp_text.unwrap_or_default()
                },
                "redirectURL": rec.redirects.first().map(|r| {
                    if redacted {
                        redact_url_query(&r.to_url)
                    } else {
                        r.to_url.clone()
                    }
                }).unwrap_or_default(),
                "headersSize": -1,
                "bodySize": summary.encoded_data_length
            },
            "cache": {},
            "timings": { "send": 0, "wait": summary.duration_ms, "receive": 0 }
        }));
    }

    Ok(json!({
        "log": {
            "version": "1.2",
            "creator": {
                "name": "FoxTrace",
                "version": env!("CARGO_PKG_VERSION"),
                "_foxtrace_redacted": redacted
            },
            "entries": entries
        }
    }))
}
