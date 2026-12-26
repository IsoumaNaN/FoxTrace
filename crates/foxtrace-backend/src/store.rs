use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read};
use std::path::Path;
use std::time::Duration;

use foxtrace_proto::artifact::{ArtifactKind, ArtifactManifestEntry};
use foxtrace_proto::event::{EventCategory, EventFlags, EventType, StoredEvent};
use rusqlite::{Connection, OpenFlags, types::ValueRef};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::ApiError;
use crate::security::{resolve_blob_path, resolve_existing_session_dir, validate_session_id};

/// Maximum bytes read when previewing a blob in memory (16 MiB).
pub const MAX_BLOB_READ_BYTES: usize = 16 * 1024 * 1024;
/// Maximum lines read from JSONL logs in a single scan (safety bound).
const MAX_JSONL_LINES: usize = 500_000;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SessionMeta {
    pub id: String,
    #[serde(default)]
    pub session_id_num: u64,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub started_at_unix_ms: u64,
    #[serde(default)]
    pub stopped_at_unix_ms: Option<u64>,
    #[serde(default)]
    pub metadata_only: bool,
    #[serde(default)]
    pub quiet_mode: bool,
    #[serde(default)]
    pub capture_canvas_images: bool,
    #[serde(default)]
    pub category_mask: u64,
    #[serde(default)]
    pub start_url: Option<String>,
    #[serde(default)]
    pub wasm_dispatch: bool,
    #[serde(default = "default_recording_mode")]
    pub recording_mode: String,
    #[serde(default)]
    pub pausing_debugger: bool,
    #[serde(default)]
    pub pipe_ctl: Option<String>,
}

fn default_recording_mode() -> String {
    "off".to_owned()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BrokerStopSummary {
    #[serde(default)]
    pub schema: String,
    #[serde(default)]
    pub session_id: u64,
    #[serde(default)]
    pub clean_shutdown: bool,
    #[serde(default)]
    pub drained_clients: u64,
    #[serde(default)]
    pub timed_out_clients: u64,
    #[serde(default, alias = "total_events")]
    pub total_accepted_events: u64,
    #[serde(default, alias = "gap_count")]
    pub total_gaps: u64,
    #[serde(default)]
    pub total_missing_events: u64,
    #[serde(default, alias = "refusal_count")]
    pub total_refusals: u64,
    #[serde(default)]
    pub total_auth_failures: u64,
    #[serde(default, alias = "stream_end_count")]
    pub stream_ends_recorded: u64,
    #[serde(default)]
    pub streams_without_end: u64,
    #[serde(default)]
    pub total_reported_drops: u64,
    #[serde(default, alias = "stopped_at_unix_ms")]
    pub stopped_monotonic_ns: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StreamCompleteness {
    pub process_id: u32,
    pub stream_id: u32,
    pub observed_events: u64,
    pub first_seq: u64,
    pub last_seq: u64,
    pub dropped_count: u64,
    pub refused_count: u64,
    pub stream_ended: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompletenessReport {
    pub session_id: String,
    pub verdict: String,
    pub active: bool,
    pub metadata_only: bool,
    pub clean_shutdown: bool,
    pub broker_stop_present: bool,
    pub total_events: u64,
    pub total_dropped: u64,
    pub gap_count: u64,
    pub missing_sequence_total: u64,
    pub refusal_count: u64,
    pub artifact_failure_count: u64,
    pub truncated_event_count: u64,
    pub stream_end_count: u64,
    pub observed_stream_count: u64,
    pub per_stream: Vec<StreamCompleteness>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionSummary {
    pub id: String,
    pub session_id_num: u64,
    pub name: String,
    pub active: bool,
    pub started_at_unix_ms: u64,
    pub stopped_at_unix_ms: Option<u64>,
    pub metadata_only: bool,
    pub quiet_mode: bool,
    pub capture_canvas_images: bool,
    pub category_mask: u64,
    pub wasm_dispatch: bool,
    pub recording_mode: String,
    pub pausing_debugger: bool,
    pub completeness_verdict: String,
    pub event_count: u64,
    pub request_count: u64,
    pub artifact_count: u64,
}

#[derive(Debug, Clone, Default)]
pub struct SqliteStreamEnd {
    pub process_id: u32,
    pub stream_id: u32,
    pub first_seq: u64,
    pub last_seq: u64,
    pub received_count: u64,
    pub dropped_count: u64,
    pub refused_count: u64,
    pub gap_count: u64,
}

pub fn open_readonly_sqlite(session_dir: &Path) -> Option<Connection> {
    let db_path = session_dir.join("index.sqlite");
    if !db_path.is_file() {
        return None;
    }
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(&db_path, flags).ok()?;
    let _ = conn.busy_timeout(Duration::from_millis(500));
    Some(conn)
}

pub fn read_session_meta(session_dir: &Path, fallback_id: &str) -> SessionMeta {
    let path = session_dir.join("session.json");
    if let Ok(raw) = fs::read_to_string(&path)
        && let Ok(mut meta) = serde_json::from_str::<SessionMeta>(&raw)
    {
        if meta.id.is_empty() {
            meta.id = fallback_id.to_owned();
        }
        return meta;
    }
    SessionMeta {
        id: fallback_id.to_owned(),
        name: fallback_id.to_owned(),
        ..SessionMeta::default()
    }
}

pub fn read_broker_stop(session_dir: &Path) -> Option<BrokerStopSummary> {
    let path = session_dir.join("broker_stop.json");
    let raw = fs::read_to_string(&path).ok()?;
    serde_json::from_str::<BrokerStopSummary>(&raw).ok()
}

fn parse_category_col(val: ValueRef<'_>) -> EventCategory {
    match val {
        ValueRef::Integer(n) => {
            u16::try_from(n)
                .ok()
                .and_then(|v| EventCategory::try_from(v).ok())
                .unwrap_or(EventCategory::Unknown)
        }
        ValueRef::Text(bytes) => {
            if let Ok(s) = std::str::from_utf8(bytes) {
                let quoted = format!("\"{s}\"");
                serde_json::from_str::<EventCategory>(&quoted).unwrap_or(EventCategory::Unknown)
            } else {
                EventCategory::Unknown
            }
        }
        _ => EventCategory::Unknown,
    }
}

fn parse_event_type_col(val: ValueRef<'_>) -> EventType {
    match val {
        ValueRef::Integer(n) => {
            u16::try_from(n)
                .ok()
                .and_then(|v| EventType::try_from(v).ok())
                .unwrap_or(EventType::Unknown)
        }
        ValueRef::Text(bytes) => {
            if let Ok(s) = std::str::from_utf8(bytes) {
                let quoted = format!("\"{s}\"");
                serde_json::from_str::<EventType>(&quoted).unwrap_or(EventType::Unknown)
            } else {
                EventType::Unknown
            }
        }
        _ => EventType::Unknown,
    }
}

fn load_events_from_sqlite(conn: &Connection) -> Result<Vec<StoredEvent>, rusqlite::Error> {
    let mut stmt = conn.prepare(
        "SELECT session_id, process_id, thread_id, stream_id, sequence_number, \
         monotonic_time_ns, category, event_type, tab_id, navigation_id, frame_id, \
         request_id, artifact_id, parent_event_id, invocation_id, encoded_data_length, \
         decoded_body_length, status_code, error_code, resource_type, flags, site_id, \
         payload_utf8, payload_hex \
         FROM events ORDER BY id ASC LIMIT ?1",
    )?;
    let rows = stmt.query_map([MAX_JSONL_LINES as i64], |row| {
        let category = parse_category_col(row.get_ref(6)?);
        let event_type = parse_event_type_col(row.get_ref(7)?);
        Ok(StoredEvent {
            schema: "foxtrace.event.v1".to_owned(),
            session_id: row.get::<_, i64>(0)? as u64,
            process_id: row.get::<_, i64>(1)? as u32,
            thread_id: row.get::<_, i64>(2)? as u32,
            stream_id: row.get::<_, i64>(3)? as u32,
            sequence_number: row.get::<_, i64>(4)? as u64,
            monotonic_time_ns: row.get::<_, i64>(5)? as u64,
            category,
            event_type,
            tab_id: row.get::<_, i64>(8)? as u32,
            navigation_id: row.get::<_, i64>(9)? as u64,
            frame_id: row.get::<_, i64>(10)? as u64,
            request_id: row.get::<_, i64>(11)? as u64,
            artifact_id: row.get::<_, i64>(12)? as u64,
            parent_event_id: row.get::<_, i64>(13)? as u64,
            invocation_id: row.get::<_, i64>(14)? as u64,
            encoded_data_length: row.get::<_, i64>(15)?,
            decoded_body_length: row.get::<_, i64>(16)?,
            status_code: row.get::<_, i32>(17)?,
            error_code: row.get::<_, i32>(18)?,
            resource_type: row.get::<_, i64>(19)? as u16,
            flags: row.get::<_, i64>(20)? as u16,
            site_id: row.get::<_, i64>(21)? as u32,
            payload_utf8: row.get::<_, Option<String>>(22)?,
            payload_hex: row.get::<_, Option<String>>(23)?,
        })
    })?;
    let mut events = Vec::new();
    for item in rows {
        events.push(item?);
    }
    Ok(events)
}

fn load_stream_ends_from_sqlite(conn: &Connection) -> Vec<SqliteStreamEnd> {
    let Ok(mut stmt) = conn.prepare(
        "SELECT process_id, stream_id, first_seq, last_seq, received_count, \
         dropped_count, refused_count, gap_count FROM stream_ends",
    ) else {
        return Vec::new();
    };
    let Ok(rows) = stmt.query_map([], |row| {
        Ok(SqliteStreamEnd {
            process_id: row.get::<_, i64>(0)? as u32,
            stream_id: row.get::<_, i64>(1)? as u32,
            first_seq: row.get::<_, i64>(2)? as u64,
            last_seq: row.get::<_, i64>(3)? as u64,
            received_count: row.get::<_, i64>(4)? as u64,
            dropped_count: row.get::<_, i64>(5)? as u64,
            refused_count: row.get::<_, i64>(6)? as u64,
            gap_count: row.get::<_, i64>(7)? as u64,
        })
    }) else {
        return Vec::new();
    };
    rows.filter_map(Result::ok).collect()
}

pub fn load_events_from_jsonl(session_dir: &Path) -> Result<Vec<StoredEvent>, ApiError> {
    let path = session_dir.join("events.jsonl");
    if !path.is_file() {
        return Ok(Vec::new());
    }
    let file = File::open(&path)?;
    let reader = BufReader::new(file);
    let mut events = Vec::new();
    for line_res in reader.lines().take(MAX_JSONL_LINES) {
        let line = line_res?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(ev) = serde_json::from_str::<StoredEvent>(trimmed) {
            events.push(ev);
        }
    }
    Ok(events)
}

/// Loads all events for a session strictly read-only, preferring `index.sqlite` and
/// falling back cleanly to `events.jsonl`.
pub fn load_session_events(session_dir: &Path) -> Result<Vec<StoredEvent>, ApiError> {
    if let Some(conn) = open_readonly_sqlite(session_dir)
        && let Ok(events) = load_events_from_sqlite(&conn)
        && !events.is_empty()
    {
        return Ok(events);
    }
    load_events_from_jsonl(session_dir)
}

/// Loads all artifact manifest entries from `manifest.jsonl`.
pub fn load_manifest(session_dir: &Path) -> Result<Vec<ArtifactManifestEntry>, ApiError> {
    let path = session_dir.join("manifest.jsonl");
    if !path.is_file() {
        return Ok(Vec::new());
    }
    let file = File::open(&path)?;
    let reader = BufReader::new(file);
    let mut entries = Vec::new();
    for line_res in reader.lines().take(MAX_JSONL_LINES) {
        let line = line_res?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(entry) = serde_json::from_str::<ArtifactManifestEntry>(trimmed) {
            entries.push(entry);
        }
    }
    Ok(entries)
}

/// Reads raw immutable artifact bytes safely with a strict size cap.
pub fn read_blob_bytes(
    session_dir: &Path,
    sha256: &str,
    max_bytes: usize,
) -> Result<(Vec<u8>, bool), ApiError> {
    let blob_path = resolve_blob_path(session_dir, sha256)?;
    let file = File::open(&blob_path)?;
    let cap = max_bytes.min(MAX_BLOB_READ_BYTES);
    let mut buf = Vec::new();
    file.take((cap as u64).saturating_add(1))
        .read_to_end(&mut buf)?;
    let truncated = buf.len() > cap;
    if truncated {
        buf.truncate(cap);
    }
    Ok((buf, truncated))
}

#[derive(Debug, Default)]
struct StreamAcc {
    observed_events: u64,
    first_seq: u64,
    last_seq: u64,
    dropped_count: u64,
    refused_count: u64,
    stream_ended: bool,
}

#[derive(Debug, Deserialize)]
struct StreamEndPayload {
    #[serde(default)]
    first_seq: Option<u64>,
    #[serde(default)]
    last_seq: Option<u64>,
    #[serde(default, alias = "dropped")]
    dropped_count: u64,
    #[serde(default, alias = "refused")]
    refused_count: u64,
}

#[derive(Debug, Deserialize)]
struct GapPayload {
    #[serde(default)]
    expected_seq: u64,
    #[serde(default)]
    actual_seq: u64,
    #[serde(default)]
    missing: Option<u64>,
}

/// Evaluates deterministic completeness verdict according to `protocol/capture-completeness-v1.md`.
pub fn compute_completeness(
    session_dir: &Path,
    session_id: &str,
    active: bool,
) -> Result<CompletenessReport, ApiError> {
    let meta = read_session_meta(session_dir, session_id);
    let broker_stop = read_broker_stop(session_dir);
    let events = load_session_events(session_dir)?;

    let mut streams: BTreeMap<(u32, u32), StreamAcc> = BTreeMap::new();
    let mut gap_count: u64 = 0;
    let mut missing_seq_total: u64 = 0;
    let mut refusal_count: u64 = 0;
    let mut artifact_failure_count: u64 = 0;
    let mut truncated_event_count: u64 = 0;

    for ev in &events {
        if (ev.flags & EventFlags::PAYLOAD_TRUNCATED) != 0 {
            truncated_event_count = truncated_event_count.saturating_add(1);
        }

        let key = (ev.process_id, ev.stream_id);
        let entry = streams.entry(key).or_default();

        match ev.event_type {
            EventType::Gap => {
                gap_count = gap_count.saturating_add(1);
                if let Some(payload) = ev.payload_utf8.as_deref()
                    && let Ok(gp) = serde_json::from_str::<GapPayload>(payload)
                {
                    let missing = gp
                        .missing
                        .unwrap_or_else(|| gp.actual_seq.saturating_sub(gp.expected_seq));
                    missing_seq_total = missing_seq_total.saturating_add(missing);
                }
            }
            EventType::BrokerRefusal => {
                refusal_count = refusal_count.saturating_add(1);
                entry.refused_count = entry.refused_count.saturating_add(1);
            }
            EventType::ArtifactCaptureFailed => {
                artifact_failure_count = artifact_failure_count.saturating_add(1);
            }
            EventType::CaptureStreamEnd => {
                entry.stream_ended = true;
                if let Some(payload) = ev.payload_utf8.as_deref()
                    && let Ok(se) = serde_json::from_str::<StreamEndPayload>(payload)
                {
                    if let Some(fs) = se.first_seq {
                        entry.first_seq = fs;
                    }
                    if let Some(ls) = se.last_seq {
                        entry.last_seq = ls;
                    }
                    entry.dropped_count = entry.dropped_count.max(se.dropped_count);
                    entry.refused_count = entry.refused_count.max(se.refused_count);
                }
            }
            _ => {
                entry.observed_events = entry.observed_events.saturating_add(1);
                if entry.first_seq == 0
                    || (ev.sequence_number > 0 && ev.sequence_number < entry.first_seq)
                {
                    entry.first_seq = ev.sequence_number;
                }
                if ev.sequence_number > entry.last_seq {
                    entry.last_seq = ev.sequence_number;
                }
            }
        }
    }

    // Merge SQLite `stream_ends` table if present.
    if let Some(conn) = open_readonly_sqlite(session_dir) {
        let mut sqlite_gap_sum: u64 = 0;
        for se in load_stream_ends_from_sqlite(&conn) {
            let entry = streams.entry((se.process_id, se.stream_id)).or_default();
            entry.stream_ended = true;
            if se.first_seq > 0 {
                entry.first_seq = se.first_seq;
            }
            if se.last_seq > 0 {
                entry.last_seq = se.last_seq;
            }
            entry.observed_events = entry.observed_events.max(se.received_count);
            entry.dropped_count = entry.dropped_count.max(se.dropped_count);
            entry.refused_count = entry.refused_count.max(se.refused_count);
            sqlite_gap_sum = sqlite_gap_sum.saturating_add(se.gap_count);
        }
        gap_count = gap_count.max(sqlite_gap_sum);
    }

    let stream_refusal_sum: u64 = streams
        .values()
        .map(|s| s.refused_count)
        .fold(0u64, u64::saturating_add);
    refusal_count = refusal_count.max(stream_refusal_sum);
    let mut total_dropped: u64 = streams
        .values()
        .map(|s| s.dropped_count)
        .fold(0u64, u64::saturating_add);
    let mut stream_end_count: u64 = streams.values().filter(|s| s.stream_ended).count() as u64;
    let mut unclosed_streams: u64 = streams
        .values()
        .filter(|s| s.observed_events > 0 && !s.stream_ended)
        .count() as u64;

    let mut clean_shutdown = false;
    let broker_stop_present = broker_stop.is_some();
    if let Some(stop) = &broker_stop {
        clean_shutdown = stop.clean_shutdown;
        gap_count = gap_count.max(stop.total_gaps);
        missing_seq_total = missing_seq_total.max(stop.total_missing_events);
        refusal_count = refusal_count.max(stop.total_refusals);
        total_dropped = total_dropped.max(stop.total_reported_drops);
        stream_end_count = stream_end_count.max(stop.stream_ends_recorded);
        unclosed_streams = unclosed_streams.max(stop.streams_without_end);
    }

    let mut warnings = Vec::new();
    if total_dropped > 0 {
        warnings.push(format!("{total_dropped} events dropped by producer ring"));
    }
    if gap_count > 0 || missing_seq_total > 0 {
        warnings.push(format!(
            "{gap_count} sequence gaps detected ({missing_seq_total} missing events)"
        ));
    }
    if refusal_count > 0 {
        warnings.push(format!("{refusal_count} events refused by broker policy"));
    }
    if artifact_failure_count > 0 {
        warnings.push(format!(
            "{artifact_failure_count} artifact captures failed"
        ));
    }
    if broker_stop_present && unclosed_streams > 0 {
        warnings.push(format!(
            "{unclosed_streams} producer stream(s) lacked CaptureStreamEnd before shutdown"
        ));
    }
    if !active && (!broker_stop_present || !clean_shutdown) {
        warnings.push("broker_stop.json missing or clean_shutdown=false".to_owned());
    }
    if meta.metadata_only {
        warnings.push("session captured in metadata_only mode (bodies/canvas omitted)".to_owned());
    }

    let has_drops = total_dropped > 0
        || gap_count > 0
        || missing_seq_total > 0
        || refusal_count > 0
        || artifact_failure_count > 0
        || (broker_stop_present && unclosed_streams > 0);

    let verdict = if has_drops {
        "drops_detected"
    } else if !active && (!broker_stop_present || !clean_shutdown) {
        "incomplete_shutdown"
    } else if active && !broker_stop_present {
        "in_progress"
    } else if meta.metadata_only {
        "metadata_only"
    } else {
        "complete"
    };

    let per_stream: Vec<StreamCompleteness> = streams
        .into_iter()
        .map(|((process_id, stream_id), acc)| StreamCompleteness {
            process_id,
            stream_id,
            observed_events: acc.observed_events,
            first_seq: acc.first_seq,
            last_seq: acc.last_seq,
            dropped_count: acc.dropped_count,
            refused_count: acc.refused_count,
            stream_ended: acc.stream_ended,
        })
        .collect();

    Ok(CompletenessReport {
        session_id: session_id.to_owned(),
        verdict: verdict.to_owned(),
        active,
        metadata_only: meta.metadata_only,
        clean_shutdown,
        broker_stop_present,
        total_events: events.len() as u64,
        total_dropped,
        gap_count,
        missing_sequence_total: missing_seq_total,
        refusal_count,
        artifact_failure_count,
        truncated_event_count,
        stream_end_count,
        observed_stream_count: per_stream.len() as u64,
        per_stream,
        warnings,
    })
}

pub fn list_sessions(
    sessions_dir: &Path,
    active_ids: &HashSet<String>,
) -> Result<Vec<SessionSummary>, ApiError> {
    if !sessions_dir.exists() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for entry_res in fs::read_dir(sessions_dir)? {
        let entry = entry_res?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if validate_session_id(&name).is_err() {
            continue;
        }
        let dir = entry.path();
        let meta = read_session_meta(&dir, &name);
        let active = active_ids.contains(&name);
        let completeness = compute_completeness(&dir, &name, active).ok();
        let events = load_session_events(&dir).unwrap_or_default();
        let manifest = load_manifest(&dir).unwrap_or_default();
        let unique_requests: HashSet<u64> = events
            .iter()
            .filter(|e| e.request_id != 0)
            .map(|e| e.request_id)
            .collect();

        out.push(SessionSummary {
            id: name,
            session_id_num: meta.session_id_num,
            name: if meta.name.is_empty() {
                meta.id
            } else {
                meta.name
            },
            active,
            started_at_unix_ms: meta.started_at_unix_ms,
            stopped_at_unix_ms: meta.stopped_at_unix_ms,
            metadata_only: meta.metadata_only,
            quiet_mode: meta.quiet_mode,
            capture_canvas_images: meta.capture_canvas_images,
            category_mask: meta.category_mask,
            wasm_dispatch: meta.wasm_dispatch,
            recording_mode: if meta.recording_mode.is_empty() {
                "off".to_owned()
            } else {
                meta.recording_mode
            },
            pausing_debugger: meta.pausing_debugger,
            completeness_verdict: completeness
                .map(|c| c.verdict)
                .unwrap_or_else(|| "incomplete_shutdown".to_owned()),
            event_count: events.len() as u64,
            request_count: unique_requests.len() as u64,
            artifact_count: manifest.len() as u64,
        });
    }
    out.sort_by(|a, b| {
        b.started_at_unix_ms
            .cmp(&a.started_at_unix_ms)
            .then_with(|| b.id.cmp(&a.id))
    });
    Ok(out)
}

/// Helper to build a map from `artifact_id` -> `ArtifactManifestEntry`.
pub fn index_manifest_by_id(
    manifest: &[ArtifactManifestEntry],
) -> HashMap<u64, ArtifactManifestEntry> {
    let mut map = HashMap::with_capacity(manifest.len());
    for entry in manifest {
        map.insert(entry.artifact_id, entry.clone());
    }
    map
}

/// Helper combining session directory resolution with completeness computation.
pub fn get_session_completeness(
    sessions_dir: &Path,
    session_id: &str,
    active: bool,
) -> Result<CompletenessReport, ApiError> {
    let dir = resolve_existing_session_dir(sessions_dir, session_id)?;
    compute_completeness(&dir, session_id, active)
}

const MAX_INTERNED_URL_BLOB_BYTES: usize = 16 * 1024;

/// Safely extracts a string field from a possibly truncated compact JSON object payload.
pub(crate) fn parse_truncated_json_string_field(payload: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\":\"");
    let start = payload.find(&needle)? + needle.len();
    let rest = &payload[start..];
    let mut out = String::new();
    let mut escaped = false;
    for ch in rest.chars() {
        if escaped {
            match ch {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                '/' => out.push('/'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                other => out.push(other),
            }
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '"' {
            break;
        }
        out.push(ch);
    }
    (!out.is_empty()).then_some(out)
}

/// Loads a full untruncated `script_url` from an interned `ArtifactKind::Unknown` metadata blob
/// (`{"kind":"script_url","url":"..."}`), memoized by `sha256`.
pub(crate) fn load_interned_script_url(
    session_dir: &Path,
    artifact_id: u64,
    manifest_by_id: &HashMap<u64, ArtifactManifestEntry>,
    cache: &mut HashMap<String, Option<String>>,
) -> Option<String> {
    if artifact_id == 0 {
        return None;
    }
    let entry = manifest_by_id.get(&artifact_id)?;
    if entry.kind != ArtifactKind::Unknown {
        return None;
    }
    if let Some(meta_kind) = entry
        .metadata
        .as_ref()
        .and_then(|m| m.get("kind"))
        .and_then(Value::as_str)
        && meta_kind != "script_url"
    {
        return None;
    }
    if let Some(cached) = cache.get(&entry.sha256) {
        return cached.clone();
    }
    let loaded = match read_blob_bytes(session_dir, &entry.sha256, MAX_INTERNED_URL_BLOB_BYTES) {
        Ok((bytes, false)) => serde_json::from_slice::<Value>(&bytes).ok().and_then(|val| {
            let kind_ok = val
                .get("kind")
                .and_then(Value::as_str)
                .is_none_or(|k| k == "script_url");
            if !kind_ok {
                return None;
            }
            val.get("url")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        }),
        _ => None,
    };
    cache.insert(entry.sha256.clone(), loaded.clone());
    loaded
}

/// Collects deduplicated full source URLs from `manifest.jsonl` (source entries + interned
/// `script_url` blobs) for unique prefix hydration of truncated inline URLs.
pub(crate) fn collect_manifest_source_urls(
    session_dir: &Path,
    manifest: &[ArtifactManifestEntry],
    cache: &mut HashMap<String, Option<String>>,
) -> Vec<String> {
    let mut urls: HashSet<String> = HashSet::new();
    for entry in manifest {
        if matches!(
            entry.kind,
            ArtifactKind::JavaScript | ArtifactKind::WorkerJavaScript | ArtifactKind::Wasm
        ) && let Some(url) = entry
            .metadata
            .as_ref()
            .and_then(|m| m.get("url"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            urls.insert(url.to_owned());
        } else if entry.kind == ArtifactKind::Unknown
            && entry
                .metadata
                .as_ref()
                .and_then(|m| m.get("kind"))
                .and_then(Value::as_str)
                == Some("script_url")
            && let Some(url) = cache
                .get(&entry.sha256)
                .cloned()
                .unwrap_or_else(|| {
                    let loaded = match read_blob_bytes(
                        session_dir,
                        &entry.sha256,
                        MAX_INTERNED_URL_BLOB_BYTES,
                    ) {
                        Ok((bytes, false)) => {
                            serde_json::from_slice::<Value>(&bytes).ok().and_then(|val| {
                                val.get("url")
                                    .and_then(Value::as_str)
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                    .map(str::to_owned)
                            })
                        }
                        _ => None,
                    };
                    cache.insert(entry.sha256.clone(), loaded.clone());
                    loaded
                })
        {
            urls.insert(url);
        }
    }
    let mut out: Vec<String> = urls.into_iter().collect();
    out.sort();
    out
}

/// If `candidate` uniquely prefixes a single longer full URL in `full_urls`, returns that URL.
pub(crate) fn resolve_unique_url_prefix(candidate: &str, full_urls: &[String]) -> Option<String> {
    let trimmed = candidate.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut matched: Option<&str> = None;
    for full in full_urls {
        if full.len() > trimmed.len() && full.starts_with(trimmed) {
            if matched.is_some() {
                return None;
            }
            matched = Some(full.as_str());
        }
    }
    matched.map(str::to_owned)
}
