use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use foxtrace_proto::{
    atomic_write_file, monotonic_time_ns, BrokerStopSummary, EventCategory, EventDecodeError,
    EventRecord, EventType, StoredEvent, StreamEndSummary,
};
use rusqlite::{params, Connection, Transaction};

const SCHEMA_SQL: &str = r#"
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA temp_store = MEMORY;

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER NOT NULL,
    process_id INTEGER NOT NULL,
    thread_id INTEGER NOT NULL,
    stream_id INTEGER NOT NULL,
    sequence_number INTEGER NOT NULL,
    monotonic_time_ns INTEGER NOT NULL,
    category TEXT NOT NULL,
    event_type TEXT NOT NULL,
    tab_id INTEGER NOT NULL,
    navigation_id INTEGER NOT NULL,
    frame_id INTEGER NOT NULL,
    request_id INTEGER NOT NULL,
    artifact_id INTEGER NOT NULL,
    parent_event_id INTEGER NOT NULL,
    invocation_id INTEGER NOT NULL,
    encoded_data_length INTEGER NOT NULL,
    decoded_body_length INTEGER NOT NULL,
    status_code INTEGER NOT NULL,
    error_code INTEGER NOT NULL,
    resource_type INTEGER NOT NULL,
    flags INTEGER NOT NULL,
    site_id INTEGER NOT NULL,
    payload_utf8 TEXT,
    payload_hex TEXT
);

CREATE INDEX IF NOT EXISTS idx_events_cat_type ON events(category, event_type);
CREATE INDEX IF NOT EXISTS idx_events_req ON events(request_id) WHERE request_id != 0;
CREATE INDEX IF NOT EXISTS idx_events_tab ON events(tab_id) WHERE tab_id != 0;
CREATE INDEX IF NOT EXISTS idx_events_stream_seq ON events(process_id, stream_id, sequence_number);
CREATE INDEX IF NOT EXISTS idx_events_inv ON events(invocation_id) WHERE invocation_id != 0;

CREATE TABLE IF NOT EXISTS requests (
    request_id INTEGER PRIMARY KEY,
    session_id INTEGER NOT NULL,
    tab_id INTEGER NOT NULL,
    navigation_id INTEGER NOT NULL,
    frame_id INTEGER NOT NULL,
    invocation_id INTEGER NOT NULL,
    first_seen_ns INTEGER NOT NULL,
    last_seen_ns INTEGER NOT NULL,
    method TEXT,
    url TEXT,
    status_code INTEGER NOT NULL DEFAULT 0,
    error_code INTEGER NOT NULL DEFAULT 0,
    resource_type INTEGER NOT NULL DEFAULT 0,
    encoded_data_length INTEGER NOT NULL DEFAULT 0,
    decoded_body_length INTEGER NOT NULL DEFAULT 0,
    flags INTEGER NOT NULL DEFAULT 0,
    request_body_artifact_id INTEGER NOT NULL DEFAULT 0,
    response_body_artifact_id INTEGER NOT NULL DEFAULT 0,
    completed INTEGER NOT NULL DEFAULT 0,
    failed INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_requests_tab ON requests(tab_id);
CREATE INDEX IF NOT EXISTS idx_requests_status ON requests(status_code);

CREATE TABLE IF NOT EXISTS fingerprints (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id INTEGER NOT NULL,
    session_id INTEGER NOT NULL,
    tab_id INTEGER NOT NULL,
    frame_id INTEGER NOT NULL,
    monotonic_time_ns INTEGER NOT NULL,
    category TEXT NOT NULL,
    event_type TEXT NOT NULL,
    site_id INTEGER NOT NULL,
    artifact_id INTEGER NOT NULL,
    detail TEXT
);

CREATE INDEX IF NOT EXISTS idx_fingerprints_cat ON fingerprints(category);
CREATE INDEX IF NOT EXISTS idx_fingerprints_tab ON fingerprints(tab_id);

CREATE TABLE IF NOT EXISTS tabs (
    tab_id INTEGER PRIMARY KEY,
    session_id INTEGER NOT NULL,
    first_seen_ns INTEGER NOT NULL,
    last_seen_ns INTEGER NOT NULL,
    event_count INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS stream_ends (
    process_id INTEGER NOT NULL,
    stream_id INTEGER NOT NULL,
    session_id INTEGER NOT NULL,
    first_seq INTEGER NOT NULL,
    last_seq INTEGER NOT NULL,
    received_count INTEGER NOT NULL,
    dropped_count INTEGER NOT NULL,
    refused_count INTEGER NOT NULL,
    gap_count INTEGER NOT NULL,
    monotonic_time_ns INTEGER NOT NULL,
    PRIMARY KEY (process_id, stream_id)
);
"#;

#[derive(Debug, Default)]
struct StreamTracker {
    first_seq: Option<u64>,
    last_seq: Option<u64>,
    received_count: u64,
    gap_count: u64,
    missing_events: u64,
    refused_count: u64,
    stream_ended: bool,
    reported_drops: u64,
}

enum RefusalReason {
    Decode(EventDecodeError),
    SessionMismatch { got: u64, expected: u64 },
    CategoryDisallowed(EventCategory),
    Expired { event_ns: u64, expiry_ns: u64 },
}

impl RefusalReason {
    fn code(&self) -> &'static str {
        match self {
            Self::Decode(EventDecodeError::UnsupportedVersion(_)) => "unsupported_version",
            Self::Decode(EventDecodeError::InvalidHeaderSize(_)) => "invalid_header_size",
            Self::Decode(EventDecodeError::UnknownCategory(_)) => "unknown_category",
            Self::Decode(EventDecodeError::UnknownType(_)) => "unknown_type",
            Self::Decode(EventDecodeError::PayloadTooLarge(_)) => "payload_too_large",
            Self::SessionMismatch { .. } => "session_mismatch",
            Self::CategoryDisallowed(_) => "category_disallowed",
            Self::Expired { .. } => "session_expired",
        }
    }

    fn detail(&self) -> String {
        match self {
            Self::Decode(e) => e.to_string(),
            Self::SessionMismatch { got, expected } => {
                format!("session_id mismatch: got {got}, expected {expected}")
            }
            Self::CategoryDisallowed(cat) => {
                format!("category {} not permitted by mask", cat.as_str())
            }
            Self::Expired {
                event_ns,
                expiry_ns,
            } => format!("event timestamp {event_ns} exceeded expiry {expiry_ns}"),
        }
    }
}

struct IngestState {
    session_id: u64,
    category_mask: u64,
    expiry_ns: u64,
    streams: HashMap<(u32, u32), StreamTracker>,
    total_accepted_events: u64,
    total_gaps: u64,
    total_missing_events: u64,
    total_refusals: u64,
}

pub struct BrokerStore {
    session_dir: PathBuf,
    jsonl: BufWriter<File>,
    conn: Connection,
    state: IngestState,
}

impl BrokerStore {
    pub fn open(
        session_dir: &Path,
        session_id: u64,
        category_mask: u64,
        expiry_ns: u64,
    ) -> Result<Self> {
        fs::create_dir_all(session_dir).with_context(|| {
            format!("failed to create session_dir {}", session_dir.display())
        })?;

        let jsonl_path = session_dir.join("events.jsonl");
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&jsonl_path)
            .with_context(|| format!("failed to open {}", jsonl_path.display()))?;

        let sqlite_path = session_dir.join("index.sqlite");
        let conn = Connection::open(&sqlite_path)
            .with_context(|| format!("failed to open {}", sqlite_path.display()))?;
        conn.execute_batch(SCHEMA_SQL)
            .context("failed to initialize index.sqlite schema")?;

        Ok(Self {
            session_dir: session_dir.to_path_buf(),
            jsonl: BufWriter::with_capacity(64 * 1024, file),
            conn,
            state: IngestState {
                session_id,
                category_mask,
                expiry_ns,
                streams: HashMap::new(),
                total_accepted_events: 0,
                total_gaps: 0,
                total_missing_events: 0,
                total_refusals: 0,
            },
        })
    }

    pub fn ingest_batch(&mut self, records: &[EventRecord]) -> Result<()> {
        if records.is_empty() {
            return Ok(());
        }
        let mut pending_jsonl: Vec<String> = Vec::with_capacity(records.len());
        let tx = self
            .conn
            .transaction()
            .context("failed to begin SQLite transaction")?;

        for record in records {
            self.state.ingest_one(&tx, record, &mut pending_jsonl)?;
        }

        tx.commit().context("failed to commit SQLite batch")?;
        for line in pending_jsonl {
            self.jsonl.write_all(line.as_bytes())?;
            self.jsonl.write_all(b"\n")?;
        }
        self.jsonl.flush()?;
        Ok(())
    }

    pub fn finalize_and_write_stop(
        &mut self,
        clean_shutdown: bool,
        drained_clients: u64,
        timed_out_clients: u64,
        total_auth_failures: u64,
    ) -> Result<BrokerStopSummary> {
        self.jsonl.flush()?;
        self.jsonl.get_ref().sync_all()?;
        let _ = self.conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");

        let stream_ends_recorded = self
            .state
            .streams
            .values()
            .filter(|s| s.stream_ended)
            .count() as u64;
        let streams_without_end = self
            .state
            .streams
            .values()
            .filter(|s| !s.stream_ended)
            .count() as u64;
        let total_reported_drops = self
            .state
            .streams
            .values()
            .fold(0u64, |acc, s| acc.saturating_add(s.reported_drops));

        let summary = BrokerStopSummary {
            schema: "foxtrace.broker_stop.v1".to_owned(),
            session_id: self.state.session_id,
            clean_shutdown,
            drained_clients,
            timed_out_clients,
            total_accepted_events: self.state.total_accepted_events,
            total_gaps: self.state.total_gaps,
            total_missing_events: self.state.total_missing_events,
            total_refusals: self.state.total_refusals,
            total_auth_failures,
            stream_ends_recorded,
            streams_without_end,
            total_reported_drops,
            stopped_monotonic_ns: monotonic_time_ns(),
        };

        let bytes = serde_json::to_vec_pretty(&summary)
            .context("failed to serialize broker_stop.json")?;
        let stop_path = self.session_dir.join("broker_stop.json");
        atomic_write_file(&stop_path, &bytes)
            .with_context(|| format!("failed to write {}", stop_path.display()))?;

        Ok(summary)
    }
}

impl IngestState {

    fn ingest_one(
        &mut self,
        tx: &Transaction<'_>,
        record: &EventRecord,
        pending_jsonl: &mut Vec<String>,
    ) -> Result<()> {
        let session_matches = record.header.session_id == self.session_id;
        let stream_key = (record.header.process_id, record.header.stream_id);
        let seq = record.header.sequence_number;

        // 1. Detect sequence gaps before applying current record (valid or refused).
        if session_matches && seq > 0 {
            let gap_info = self.streams.get(&stream_key).and_then(|tracker| {
                tracker.last_seq.and_then(|prev| {
                    if seq > prev.saturating_add(1) {
                        Some((prev.saturating_add(1), seq - prev - 1))
                    } else {
                        None
                    }
                })
            });

            if let Some((expected_seq, missing)) = gap_info {
                let tracker = self.streams.entry(stream_key).or_default();
                tracker.gap_count = tracker.gap_count.saturating_add(1);
                tracker.missing_events = tracker.missing_events.saturating_add(missing);
                self.total_gaps = self.total_gaps.saturating_add(1);
                self.total_missing_events = self.total_missing_events.saturating_add(missing);

                let ts = if record.header.monotonic_time_ns > 0 {
                    record.header.monotonic_time_ns
                } else {
                    monotonic_time_ns()
                };
                let gap_payload = serde_json::json!({
                    "expected_seq": expected_seq,
                    "actual_seq": seq,
                    "missing": missing,
                })
                .to_string();
                let gap_event = StoredEvent {
                    schema: "foxtrace.event.v1".to_owned(),
                    session_id: self.session_id,
                    process_id: record.header.process_id,
                    thread_id: record.header.thread_id,
                    stream_id: record.header.stream_id,
                    sequence_number: expected_seq,
                    monotonic_time_ns: ts,
                    category: EventCategory::Runtime,
                    event_type: EventType::Gap,
                    tab_id: record.header.tab_id,
                    navigation_id: record.header.navigation_id,
                    frame_id: record.header.frame_id,
                    request_id: 0,
                    artifact_id: 0,
                    parent_event_id: 0,
                    invocation_id: 0,
                    encoded_data_length: 0,
                    decoded_body_length: 0,
                    status_code: 0,
                    error_code: 0,
                    resource_type: 0,
                    flags: 0,
                    site_id: 0,
                    payload_utf8: Some(gap_payload),
                    payload_hex: None,
                };
                insert_event_row(tx, &gap_event)?;
                pending_jsonl.push(serde_json::to_string(&gap_event)?);
            }
        }

        // 2. Validate record against ABI, session_id, category mask, and expiry.
        if let Err(reason) = self.validate_record(record) {
            self.total_refusals = self.total_refusals.saturating_add(1);
            if session_matches && seq > 0 {
                let tracker = self.streams.entry(stream_key).or_default();
                if tracker.first_seq.is_none() {
                    tracker.first_seq = Some(seq);
                }
                tracker.last_seq = Some(tracker.last_seq.map_or(seq, |prev| prev.max(seq)));
                tracker.refused_count = tracker.refused_count.saturating_add(1);
            }
            let refusal_payload = serde_json::json!({
                "reason": reason.code(),
                "detail": reason.detail(),
                "raw_category": record.header.category,
                "raw_event_type": record.header.event_type,
                "raw_session_id": record.header.session_id,
            })
            .to_string();
            let refusal_event = StoredEvent {
                schema: "foxtrace.event.v1".to_owned(),
                session_id: self.session_id,
                process_id: record.header.process_id,
                thread_id: record.header.thread_id,
                stream_id: record.header.stream_id,
                sequence_number: seq,
                monotonic_time_ns: monotonic_time_ns(),
                category: EventCategory::Runtime,
                event_type: EventType::BrokerRefusal,
                tab_id: record.header.tab_id,
                navigation_id: record.header.navigation_id,
                frame_id: record.header.frame_id,
                request_id: record.header.request_id,
                artifact_id: record.header.artifact_id,
                parent_event_id: record.header.parent_event_id,
                invocation_id: record.header.invocation_id,
                encoded_data_length: 0,
                decoded_body_length: 0,
                status_code: 0,
                error_code: 0,
                resource_type: 0,
                flags: 0,
                site_id: record.header.site_id,
                payload_utf8: Some(refusal_payload),
                payload_hex: None,
            };
            insert_event_row(tx, &refusal_event)?;
            pending_jsonl.push(serde_json::to_string(&refusal_event)?);
            return Ok(());
        }

        // 3. Record validated event.
        let stored = StoredEvent::from_record(record)
            .context("validated record unexpectedly failed conversion")?;

        let tracker = self.streams.entry(stream_key).or_default();
        if seq > 0 {
            if tracker.first_seq.is_none() {
                tracker.first_seq = Some(seq);
            }
            tracker.last_seq = Some(tracker.last_seq.map_or(seq, |prev| prev.max(seq)));
        }
        tracker.received_count = tracker.received_count.saturating_add(1);
        self.total_accepted_events = self.total_accepted_events.saturating_add(1);

        let event_id = insert_event_row(tx, &stored)?;
        pending_jsonl.push(serde_json::to_string(&stored)?);

        if stored.tab_id != 0 {
            upsert_tab(tx, &stored)?;
        }

        if stored.request_id != 0 && is_request_event(stored.event_type) {
            upsert_request(tx, &stored)?;
        }

        if stored.category.is_fingerprint_family()
            && matches!(stored.event_type, EventType::ApiCall | EventType::PropertyRead)
        {
            insert_fingerprint(tx, event_id, &stored)?;
        }

        if stored.event_type == EventType::CaptureStreamEnd {
            let summary = parse_stream_end_summary(&stored, tracker);
            tracker.stream_ended = true;
            tracker.reported_drops = tracker.reported_drops.max(summary.dropped_count);
            upsert_stream_end(tx, &stored, tracker, &summary)?;
        }

        Ok(())
    }

    fn validate_record(&self, record: &EventRecord) -> std::result::Result<(), RefusalReason> {
        let (category, event_type) = record.validate().map_err(RefusalReason::Decode)?;
        if record.header.session_id != self.session_id {
            return Err(RefusalReason::SessionMismatch {
                got: record.header.session_id,
                expected: self.session_id,
            });
        }
        if event_type != EventType::CaptureStreamEnd
            && (self.category_mask & category.bit()) == 0
        {
            return Err(RefusalReason::CategoryDisallowed(category));
        }
        if self.expiry_ns > 0 && event_type != EventType::CaptureStreamEnd {
            let ts = if record.header.monotonic_time_ns > 0 {
                record.header.monotonic_time_ns
            } else {
                monotonic_time_ns()
            };
            if ts > self.expiry_ns {
                return Err(RefusalReason::Expired {
                    event_ns: ts,
                    expiry_ns: self.expiry_ns,
                });
            }
        }
        Ok(())
    }
}

fn is_request_event(event_type: EventType) -> bool {
    matches!(
        event_type,
        EventType::RequestInitiated
            | EventType::RequestHeaders
            | EventType::RequestBody
            | EventType::RequestRedirected
            | EventType::ResponseHeaders
            | EventType::ResponseBody
            | EventType::RequestCompleted
            | EventType::RequestFailed
            | EventType::MemoryCacheReuse
            | EventType::RequestInitiatorStack
            | EventType::WebSocketOpened
            | EventType::WebSocketFrame
            | EventType::WebSocketClosed
    )
}

fn insert_event_row(tx: &Transaction<'_>, ev: &StoredEvent) -> Result<i64> {
    let mut stmt = tx.prepare_cached(
        "INSERT INTO events (
            session_id, process_id, thread_id, stream_id, sequence_number,
            monotonic_time_ns, category, event_type, tab_id, navigation_id,
            frame_id, request_id, artifact_id, parent_event_id, invocation_id,
            encoded_data_length, decoded_body_length, status_code, error_code,
            resource_type, flags, site_id, payload_utf8, payload_hex
        ) VALUES (
            ?1, ?2, ?3, ?4, ?5,
            ?6, ?7, ?8, ?9, ?10,
            ?11, ?12, ?13, ?14, ?15,
            ?16, ?17, ?18, ?19,
            ?20, ?21, ?22, ?23, ?24
        )",
    )?;
    stmt.execute(params![
        ev.session_id as i64,
        i64::from(ev.process_id),
        i64::from(ev.thread_id),
        i64::from(ev.stream_id),
        ev.sequence_number as i64,
        ev.monotonic_time_ns as i64,
        ev.category.as_str(),
        ev.event_type.as_str(),
        i64::from(ev.tab_id),
        ev.navigation_id as i64,
        ev.frame_id as i64,
        ev.request_id as i64,
        ev.artifact_id as i64,
        ev.parent_event_id as i64,
        ev.invocation_id as i64,
        ev.encoded_data_length,
        ev.decoded_body_length,
        ev.status_code,
        ev.error_code,
        i64::from(ev.resource_type),
        i64::from(ev.flags),
        i64::from(ev.site_id),
        ev.payload_utf8.as_deref(),
        ev.payload_hex.as_deref(),
    ])?;
    Ok(tx.last_insert_rowid())
}

fn upsert_tab(tx: &Transaction<'_>, ev: &StoredEvent) -> Result<()> {
    let mut stmt = tx.prepare_cached(
        "INSERT INTO tabs (tab_id, session_id, first_seen_ns, last_seen_ns, event_count)
         VALUES (?1, ?2, ?3, ?3, 1)
         ON CONFLICT(tab_id) DO UPDATE SET
             first_seen_ns = MIN(first_seen_ns, excluded.first_seen_ns),
             last_seen_ns = MAX(last_seen_ns, excluded.last_seen_ns),
             event_count = event_count + 1",
    )?;
    stmt.execute(params![
        i64::from(ev.tab_id),
        ev.session_id as i64,
        ev.monotonic_time_ns as i64,
    ])?;
    Ok(())
}

fn extract_method_and_url(ev: &StoredEvent) -> (Option<String>, Option<String>) {
    if !matches!(
        ev.event_type,
        EventType::RequestInitiated | EventType::RequestRedirected | EventType::WebSocketOpened
    ) {
        return (None, None);
    }
    let Some(payload) = ev.payload_utf8.as_deref() else {
        return (None, None);
    };
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(payload) {
        let method = val
            .get("method")
            .and_then(|v| v.as_str())
            .map(ToOwned::to_owned);
        let url = val
            .get("url")
            .and_then(|v| v.as_str())
            .map(ToOwned::to_owned);
        return (method, url);
    }
    if let Some((method, url)) = payload.split_once(' ') {
        return (Some(method.to_owned()), Some(url.to_owned()));
    }
    (None, Some(payload.to_owned()))
}

fn upsert_request(tx: &Transaction<'_>, ev: &StoredEvent) -> Result<()> {
    let (method, url) = extract_method_and_url(ev);
    let req_body_art = if ev.event_type == EventType::RequestBody {
        ev.artifact_id as i64
    } else {
        0i64
    };
    let resp_body_art = if ev.event_type == EventType::ResponseBody {
        ev.artifact_id as i64
    } else {
        0i64
    };
    let completed = i32::from(ev.event_type == EventType::RequestCompleted);
    let failed = i32::from(ev.event_type == EventType::RequestFailed);

    let mut stmt = tx.prepare_cached(
        "INSERT INTO requests (
            request_id, session_id, tab_id, navigation_id, frame_id, invocation_id,
            first_seen_ns, last_seen_ns, method, url, status_code, error_code,
            resource_type, encoded_data_length, decoded_body_length, flags,
            request_body_artifact_id, response_body_artifact_id, completed, failed
        ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6,
            ?7, ?7, ?8, ?9, ?10, ?11,
            ?12, ?13, ?14, ?15,
            ?16, ?17, ?18, ?19
        )
        ON CONFLICT(request_id) DO UPDATE SET
            tab_id = CASE WHEN requests.tab_id = 0 THEN excluded.tab_id ELSE requests.tab_id END,
            navigation_id = CASE WHEN requests.navigation_id = 0 THEN excluded.navigation_id ELSE requests.navigation_id END,
            frame_id = CASE WHEN requests.frame_id = 0 THEN excluded.frame_id ELSE requests.frame_id END,
            invocation_id = CASE WHEN requests.invocation_id = 0 THEN excluded.invocation_id ELSE requests.invocation_id END,
            first_seen_ns = MIN(requests.first_seen_ns, excluded.first_seen_ns),
            last_seen_ns = MAX(requests.last_seen_ns, excluded.last_seen_ns),
            method = COALESCE(requests.method, excluded.method),
            url = COALESCE(requests.url, excluded.url),
            status_code = CASE WHEN excluded.status_code != 0 THEN excluded.status_code ELSE requests.status_code END,
            error_code = CASE WHEN excluded.error_code != 0 THEN excluded.error_code ELSE requests.error_code END,
            resource_type = CASE WHEN excluded.resource_type != 0 THEN excluded.resource_type ELSE requests.resource_type END,
            encoded_data_length = CASE WHEN excluded.encoded_data_length != 0 THEN excluded.encoded_data_length ELSE requests.encoded_data_length END,
            decoded_body_length = CASE WHEN excluded.decoded_body_length != 0 THEN excluded.decoded_body_length ELSE requests.decoded_body_length END,
            flags = requests.flags | excluded.flags,
            request_body_artifact_id = CASE WHEN excluded.request_body_artifact_id != 0 THEN excluded.request_body_artifact_id ELSE requests.request_body_artifact_id END,
            response_body_artifact_id = CASE WHEN excluded.response_body_artifact_id != 0 THEN excluded.response_body_artifact_id ELSE requests.response_body_artifact_id END,
            completed = MAX(requests.completed, excluded.completed),
            failed = MAX(requests.failed, excluded.failed)",
    )?;
    stmt.execute(params![
        ev.request_id as i64,
        ev.session_id as i64,
        i64::from(ev.tab_id),
        ev.navigation_id as i64,
        ev.frame_id as i64,
        ev.invocation_id as i64,
        ev.monotonic_time_ns as i64,
        method.as_deref(),
        url.as_deref(),
        ev.status_code,
        ev.error_code,
        i64::from(ev.resource_type),
        ev.encoded_data_length,
        ev.decoded_body_length,
        i64::from(ev.flags),
        req_body_art,
        resp_body_art,
        completed,
        failed,
    ])?;
    Ok(())
}

fn insert_fingerprint(tx: &Transaction<'_>, event_id: i64, ev: &StoredEvent) -> Result<()> {
    let mut stmt = tx.prepare_cached(
        "INSERT INTO fingerprints (
            event_id, session_id, tab_id, frame_id, monotonic_time_ns,
            category, event_type, site_id, artifact_id, detail
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
    )?;
    stmt.execute(params![
        event_id,
        ev.session_id as i64,
        i64::from(ev.tab_id),
        ev.frame_id as i64,
        ev.monotonic_time_ns as i64,
        ev.category.as_str(),
        ev.event_type.as_str(),
        i64::from(ev.site_id),
        ev.artifact_id as i64,
        ev.payload_utf8.as_deref(),
    ])?;
    Ok(())
}

fn parse_stream_end_summary(ev: &StoredEvent, tracker: &StreamTracker) -> StreamEndSummary {
    if let Some(Ok(mut parsed)) = ev
        .payload_utf8
        .as_deref()
        .map(serde_json::from_str::<StreamEndSummary>)
    {
        if parsed.first_seq == 0 {
            parsed.first_seq = tracker.first_seq.unwrap_or(0);
        }
        if parsed.last_seq == 0 {
            parsed.last_seq = tracker.last_seq.unwrap_or(ev.sequence_number);
        }
        if parsed.refused_count == 0 {
            parsed.refused_count = tracker.refused_count;
        }
        return parsed;
    }
    StreamEndSummary {
        first_seq: tracker.first_seq.unwrap_or(0),
        last_seq: tracker.last_seq.unwrap_or(ev.sequence_number),
        dropped_count: u64::try_from(ev.encoded_data_length.max(0)).unwrap_or(0),
        refused_count: tracker.refused_count,
    }
}

fn upsert_stream_end(
    tx: &Transaction<'_>,
    ev: &StoredEvent,
    tracker: &StreamTracker,
    summary: &StreamEndSummary,
) -> Result<()> {
    let mut stmt = tx.prepare_cached(
        "INSERT INTO stream_ends (
            process_id, stream_id, session_id, first_seq, last_seq,
            received_count, dropped_count, refused_count, gap_count, monotonic_time_ns
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
        ON CONFLICT(process_id, stream_id) DO UPDATE SET
            first_seq = CASE
                WHEN stream_ends.first_seq = 0 THEN excluded.first_seq
                WHEN excluded.first_seq = 0 THEN stream_ends.first_seq
                ELSE MIN(stream_ends.first_seq, excluded.first_seq)
            END,
            last_seq = MAX(stream_ends.last_seq, excluded.last_seq),
            received_count = MAX(stream_ends.received_count, excluded.received_count),
            dropped_count = MAX(stream_ends.dropped_count, excluded.dropped_count),
            refused_count = MAX(stream_ends.refused_count, excluded.refused_count),
            gap_count = MAX(stream_ends.gap_count, excluded.gap_count),
            monotonic_time_ns = MAX(stream_ends.monotonic_time_ns, excluded.monotonic_time_ns)",
    )?;
    stmt.execute(params![
        i64::from(ev.process_id),
        i64::from(ev.stream_id),
        ev.session_id as i64,
        summary.first_seq as i64,
        summary.last_seq as i64,
        tracker.received_count as i64,
        summary.dropped_count as i64,
        summary.refused_count.max(tracker.refused_count) as i64,
        tracker.gap_count as i64,
        ev.monotonic_time_ns as i64,
    ])?;
    Ok(())
}
