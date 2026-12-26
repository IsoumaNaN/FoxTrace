#![cfg(windows)]

use std::error::Error;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use foxtrace_broker::{parse_u64_hex_or_dec, BrokerConfig, BrokerServer};
use foxtrace_proto::win_pipe::open_pipe_client_with_retry;
use foxtrace_proto::{
    generate_token, BrokerStopSummary, EventCategory, EventFlags, EventRecord, EventType,
    LocalIpcHello, StoredEvent, StreamEndSummary, ALL_CATEGORIES_MASK,
};
use rusqlite::Connection;
use tokio::io::AsyncWriteExt;
use tokio::sync::watch;

static SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_session(tag: &str) -> Result<(PathBuf, String), Box<dyn Error>> {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("foxtrace-broker-it-{tag}-{pid}-{n}"));
    fs::create_dir_all(&dir)?;
    let pipe = format!(r"\\.\pipe\foxtrace-broker-it-{tag}-{pid}-{n}");
    Ok((dir, pipe))
}

fn make_event(
    session_id: u64,
    pid: u32,
    stream_id: u32,
    seq: u64,
    ts: u64,
    cat: EventCategory,
    ty: EventType,
) -> EventRecord {
    let mut rec = EventRecord::default();
    rec.header.session_id = session_id;
    rec.header.process_id = pid;
    rec.header.thread_id = 100;
    rec.header.stream_id = stream_id;
    rec.header.sequence_number = seq;
    rec.header.monotonic_time_ns = ts;
    rec.header.category = cat as u16;
    rec.header.event_type = ty as u16;
    rec
}

#[test]
fn parse_hex_and_dec_cli_values() -> Result<(), Box<dyn Error>> {
    assert_eq!(parse_u64_hex_or_dec("0x1ffe")?, 0x1FFE);
    assert_eq!(parse_u64_hex_or_dec("0XFF")?, 255);
    assert_eq!(parse_u64_hex_or_dec("42")?, 42);
    assert!(parse_u64_hex_or_dec("not_a_number").is_err());
    Ok(())
}

#[tokio::test]
async fn broker_end_to_end_jsonl_sqlite_and_stop_summary() -> Result<(), Box<dyn Error>> {
    let (dir, pipe) = temp_session("e2e")?;
    let token = generate_token()?;
    let session_id = 0x1020_3040_5060_7080u64;

    let config = BrokerConfig {
        pipe_name: pipe.clone(),
        token,
        session_id,
        session_dir: dir.clone(),
        category_mask: ALL_CATEGORIES_MASK,
        expiry_ns: 0,
        flush_interval_ms: 20,
        batch_size: 16,
        drain_timeout_ms: 2000,
    };

    let server = BrokerServer::bind(config)?;
    let (tx_stop, rx_stop) = watch::channel(false);
    let broker_task = tokio::spawn(async move { server.serve(rx_stop).await });

    let mut client = open_pipe_client_with_retry(&pipe, Duration::from_secs(2)).await?;
    let hello = LocalIpcHello::new(session_id, token);
    client.write_all(&hello.to_bytes()).await?;

    // 1. RequestInitiated
    let mut r1 = make_event(
        session_id,
        4000,
        1,
        1,
        1_000,
        EventCategory::Network,
        EventType::RequestInitiated,
    );
    r1.header.tab_id = 7;
    r1.header.request_id = 9001;
    r1.header.resource_type = 2;
    r1.set_inline_utf8(r#"{"method":"POST","url":"https://target.test/api/v1"}"#);
    client.write_all(&r1.to_bytes()).await?;

    // 2. ResponseBody with artifact_id
    let mut r2 = make_event(
        session_id,
        4000,
        1,
        2,
        1_500,
        EventCategory::Network,
        EventType::ResponseBody,
    );
    r2.header.tab_id = 7;
    r2.header.request_id = 9001;
    r2.header.artifact_id = 555;
    r2.header.flags = EventFlags::FROM_CACHE;
    client.write_all(&r2.to_bytes()).await?;

    // 3. RequestCompleted
    let mut r3 = make_event(
        session_id,
        4000,
        1,
        3,
        2_000,
        EventCategory::Network,
        EventType::RequestCompleted,
    );
    r3.header.tab_id = 7;
    r3.header.request_id = 9001;
    r3.header.status_code = 200;
    r3.header.encoded_data_length = 512;
    r3.header.decoded_body_length = 1024;
    client.write_all(&r3.to_bytes()).await?;

    // 4. Canvas Fingerprint ApiCall
    let mut r4 = make_event(
        session_id,
        4000,
        1,
        4,
        2_500,
        EventCategory::Canvas,
        EventType::ApiCall,
    );
    r4.header.tab_id = 7;
    r4.header.site_id = 101;
    r4.header.artifact_id = 777;
    r4.set_inline_utf8("HTMLCanvasElement.toDataURL");
    client.write_all(&r4.to_bytes()).await?;

    // 5. CaptureStreamEnd
    let mut r5 = make_event(
        session_id,
        4000,
        1,
        5,
        3_000,
        EventCategory::Runtime,
        EventType::CaptureStreamEnd,
    );
    r5.header.tab_id = 7;
    let end_json = serde_json::to_string(&StreamEndSummary {
        first_seq: 1,
        last_seq: 5,
        dropped_count: 0,
        refused_count: 0,
    })?;
    r5.set_inline_utf8(&end_json);
    client.write_all(&r5.to_bytes()).await?;
    client.flush().await?;
    drop(client);

    tokio::time::sleep(Duration::from_millis(60)).await;
    let _ = tx_stop.send(true);
    let summary = broker_task.await??;

    assert!(summary.clean_shutdown);
    assert_eq!(summary.total_accepted_events, 5);
    assert_eq!(summary.total_gaps, 0);
    assert_eq!(summary.total_refusals, 0);
    assert_eq!(summary.total_auth_failures, 0);
    assert_eq!(summary.stream_ends_recorded, 1);
    assert_eq!(summary.streams_without_end, 0);
    assert_eq!(summary.total_reported_drops, 0);

    // Verify broker_stop.json on disk
    let stop_bytes = fs::read(dir.join("broker_stop.json"))?;
    let on_disk: BrokerStopSummary = serde_json::from_slice(&stop_bytes)?;
    assert_eq!(on_disk, summary);

    // Verify events.jsonl
    let jsonl = fs::read_to_string(dir.join("events.jsonl"))?;
    let parsed: Vec<StoredEvent> = jsonl
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(parsed.len(), 5);
    assert_eq!(parsed[0].event_type, EventType::RequestInitiated);
    assert_eq!(parsed[4].event_type, EventType::CaptureStreamEnd);

    // Verify index.sqlite WAL mode + all 5 tables
    let conn = Connection::open(dir.join("index.sqlite"))?;
    let journal_mode: String = conn.query_row("PRAGMA journal_mode;", [], |r| r.get(0))?;
    assert_eq!(journal_mode.to_lowercase(), "wal");

    let ev_count: i64 = conn.query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))?;
    assert_eq!(ev_count, 5);

    let (method, url, status, resp_art, completed): (String, String, i32, i64, i32) = conn
        .query_row(
            "SELECT method, url, status_code, response_body_artifact_id, completed FROM requests WHERE request_id = 9001",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )?;
    assert_eq!(method, "POST");
    assert_eq!(url, "https://target.test/api/v1");
    assert_eq!(status, 200);
    assert_eq!(resp_art, 555);
    assert_eq!(completed, 1);

    let (fp_cat, fp_site, fp_detail): (String, i64, String) = conn.query_row(
        "SELECT category, site_id, detail FROM fingerprints",
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    assert_eq!(fp_cat, "canvas");
    assert_eq!(fp_site, 101);
    assert_eq!(fp_detail, "HTMLCanvasElement.toDataURL");

    let tab_events: i64 =
        conn.query_row("SELECT event_count FROM tabs WHERE tab_id = 7", [], |r| r.get(0))?;
    assert_eq!(tab_events, 5);

    let (first_seq, last_seq, received, dropped): (i64, i64, i64, i64) = conn.query_row(
        "SELECT first_seq, last_seq, received_count, dropped_count FROM stream_ends WHERE process_id = 4000 AND stream_id = 1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )?;
    assert_eq!((first_seq, last_seq, received, dropped), (1, 5, 5, 0));

    drop(conn);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn broker_detects_gaps_and_handles_refusals_and_auth_failures() -> Result<(), Box<dyn Error>> {
    let (dir, pipe) = temp_session("gaps-refusals")?;
    let token = generate_token()?;
    let session_id = 777u64;

    // Allow ONLY Network and Runtime; disallow Canvas; expiry_ns = 10_000.
    let mask = EventCategory::Network.bit() | EventCategory::Runtime.bit();
    let config = BrokerConfig {
        pipe_name: pipe.clone(),
        token,
        session_id,
        session_dir: dir.clone(),
        category_mask: mask,
        expiry_ns: 10_000,
        flush_interval_ms: 20,
        batch_size: 8,
        drain_timeout_ms: 2000,
    };

    let server = BrokerServer::bind(config)?;
    let (tx_stop, rx_stop) = watch::channel(false);
    let broker_task = tokio::spawn(async move { server.serve(rx_stop).await });

    // Client A: Wrong token -> refused at handshake
    {
        let mut wrong_tok = token;
        wrong_tok[5] ^= 0xFF;
        let mut bad_client = open_pipe_client_with_retry(&pipe, Duration::from_secs(2)).await?;
        let bad_hello = LocalIpcHello::new(session_id, wrong_tok);
        bad_client.write_all(&bad_hello.to_bytes()).await?;
        bad_client.flush().await?;
        let ev = make_event(
            session_id,
            10,
            1,
            1,
            500,
            EventCategory::Network,
            EventType::RequestInitiated,
        );
        let _ = bad_client.write_all(&ev.to_bytes()).await;
        drop(bad_client);
    }

    // Client B: Wrong session_id in hello -> refused at handshake
    {
        let mut bad_client = open_pipe_client_with_retry(&pipe, Duration::from_secs(2)).await?;
        let bad_hello = LocalIpcHello::new(session_id + 1, token);
        bad_client.write_all(&bad_hello.to_bytes()).await?;
        bad_client.flush().await?;
        drop(bad_client);
    }

    // Client C: Valid hello -> gap + disallowed category + expired + bad version + valid follow-up
    {
        let mut client = open_pipe_client_with_retry(&pipe, Duration::from_secs(2)).await?;
        client
            .write_all(&LocalIpcHello::new(session_id, token).to_bytes())
            .await?;

        // seq 1: valid
        client
            .write_all(
                &make_event(
                    session_id,
                    200,
                    3,
                    1,
                    1_000,
                    EventCategory::Network,
                    EventType::RequestInitiated,
                )
                .to_bytes(),
            )
            .await?;

        // seq 4: skips 2 and 3 -> triggers 1 Gap with missing=2
        client
            .write_all(
                &make_event(
                    session_id,
                    200,
                    3,
                    4,
                    2_000,
                    EventCategory::Network,
                    EventType::RequestCompleted,
                )
                .to_bytes(),
            )
            .await?;

        // seq 5: disallowed category (Canvas) -> BrokerRefusal, closes slot 5
        client
            .write_all(
                &make_event(
                    session_id,
                    200,
                    3,
                    5,
                    3_000,
                    EventCategory::Canvas,
                    EventType::ApiCall,
                )
                .to_bytes(),
            )
            .await?;

        // seq 6: expired timestamp (20_000 > 10_000) -> BrokerRefusal, closes slot 6
        client
            .write_all(
                &make_event(
                    session_id,
                    200,
                    3,
                    6,
                    20_000,
                    EventCategory::Network,
                    EventType::RequestInitiated,
                )
                .to_bytes(),
            )
            .await?;

        // seq 7: bad protocol version -> BrokerRefusal, closes slot 7
        let mut bad_ver = make_event(
            session_id,
            200,
            3,
            7,
            4_000,
            EventCategory::Network,
            EventType::RequestInitiated,
        );
        bad_ver.header.protocol_version = 9;
        client.write_all(&bad_ver.to_bytes()).await?;

        // seq 8: valid -> must NOT create a false gap because slots 5..7 were closed by refusals
        client
            .write_all(
                &make_event(
                    session_id,
                    200,
                    3,
                    8,
                    5_000,
                    EventCategory::Network,
                    EventType::RequestCompleted,
                )
                .to_bytes(),
            )
            .await?;

        // seq 9: CaptureStreamEnd still accepted even after expiry
        client
            .write_all(
                &make_event(
                    session_id,
                    200,
                    3,
                    9,
                    50_000,
                    EventCategory::Runtime,
                    EventType::CaptureStreamEnd,
                )
                .to_bytes(),
            )
            .await?;

        client.flush().await?;
        drop(client);
    }

    tokio::time::sleep(Duration::from_millis(80)).await;
    let _ = tx_stop.send(true);
    let summary = broker_task.await??;

    assert!(summary.clean_shutdown);
    assert_eq!(summary.total_auth_failures, 2);
    assert_eq!(summary.total_accepted_events, 4); // seq 1, 4, 8, 9
    assert_eq!(summary.total_gaps, 1);
    assert_eq!(summary.total_missing_events, 2);
    assert_eq!(summary.total_refusals, 3);
    assert_eq!(summary.stream_ends_recorded, 1);

    let conn = Connection::open(dir.join("index.sqlite"))?;
    let gap_rows: i64 = conn.query_row(
        "SELECT COUNT(*) FROM events WHERE event_type = 'gap'",
        [],
        |r| r.get(0),
    )?;
    let refusal_rows: i64 = conn.query_row(
        "SELECT COUNT(*) FROM events WHERE event_type = 'broker_refusal'",
        [],
        |r| r.get(0),
    )?;
    assert_eq!(gap_rows, 1);
    assert_eq!(refusal_rows, 3);

    drop(conn);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn broker_concurrent_clients_isolated_streams_and_drain() -> Result<(), Box<dyn Error>> {
    let (dir, pipe) = temp_session("concurrent")?;
    let token = generate_token()?;
    let session_id = 9999u64;

    let config = BrokerConfig {
        pipe_name: pipe.clone(),
        token,
        session_id,
        session_dir: dir.clone(),
        category_mask: ALL_CATEGORIES_MASK,
        expiry_ns: 0,
        flush_interval_ms: 20,
        batch_size: 32,
        drain_timeout_ms: 3000,
    };

    let server = BrokerServer::bind(config)?;
    let (tx_stop, rx_stop) = watch::channel(false);
    let broker_task = tokio::spawn(async move { server.serve(rx_stop).await });

    let mut handles = Vec::new();
    for proc_idx in 0..3u32 {
        let pipe_c = pipe.clone();
        handles.push(tokio::spawn(async move {
            let mut client = open_pipe_client_with_retry(&pipe_c, Duration::from_secs(3)).await?;
            client
                .write_all(&LocalIpcHello::new(session_id, token).to_bytes())
                .await?;
            for seq in 1..=10u64 {
                let ev = make_event(
                    session_id,
                    1000 + proc_idx,
                    1,
                    seq,
                    seq * 100,
                    EventCategory::Navigator,
                    EventType::PropertyRead,
                );
                client.write_all(&ev.to_bytes()).await?;
            }
            let end_ev = make_event(
                session_id,
                1000 + proc_idx,
                1,
                11,
                1200,
                EventCategory::Runtime,
                EventType::CaptureStreamEnd,
            );
            client.write_all(&end_ev.to_bytes()).await?;
            client.flush().await?;
            Ok::<(), std::io::Error>(())
        }));
    }

    for h in handles {
        h.await??;
    }

    tokio::time::sleep(Duration::from_millis(80)).await;
    let _ = tx_stop.send(true);
    let summary = broker_task.await??;

    assert!(summary.clean_shutdown);
    assert_eq!(summary.total_accepted_events, 33);
    assert_eq!(summary.total_gaps, 0);
    assert_eq!(summary.total_refusals, 0);
    assert_eq!(summary.stream_ends_recorded, 3);
    assert_eq!(summary.streams_without_end, 0);

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
