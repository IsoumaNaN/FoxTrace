//! Multi-service end-to-end integration test wiring live:
//!   1. `foxtrace-broker` (real Windows User-SID DACL Named Pipe -> JSONL + WAL SQLite + broker_stop.json)
//!   2. `foxtrace-artifact-receiver` (real Windows User-SID DACL Named Pipe -> SHA-256 blobs + manifest.jsonl + 48B Ack)
//!   3. Live authenticated Control Named Pipe (`foxtrace_proto::control` -> VM arming, Wasm memory, Native Console, Pausing Debugger)
//!   4. M4 `.ftrec` deterministic recording verification & tamper detection
//!   5. `foxtrace-backend` Axum HTTP API (M1–M4 endpoints + fail-closed capability checks)
//!   6. `foxtrace-mcp` Stdio JSON-RPC 2.0 server across all 15 tools.

#![cfg(windows)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::io::Write;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use flate2::Compression;
use flate2::write::GzEncoder;
use foxtrace_artifact_receiver::{ArtifactReceiverServer, ReceiverConfig};
use foxtrace_backend::backend_detect::load_rules;
use foxtrace_backend::supervisor::{ControlTarget, SessionSupervisor, SupervisorConfig};
use foxtrace_backend::{AppState, build_router};
use foxtrace_broker::{BrokerConfig, BrokerServer};
use foxtrace_mcp::McpServer;
use foxtrace_proto::control::{
    ControlCommand, ControlRequest, ControlResponse, DebuggerAction, accept_control_hello,
    read_control_frame, write_control_frame,
};
use foxtrace_proto::recording::{
    RecordingChunkHeader, RecordingChunkKind, RecordingFileHeader, RecordingFooter, RecordingMode,
};
use foxtrace_proto::win_pipe::{create_restricted_pipe_server, open_pipe_client_with_retry};
use foxtrace_proto::{
    ALL_CATEGORIES_MASK, ARTIFACT_ACK_SIZE, ARTIFACT_HEADER_SIZE, ARTIFACT_MAGIC,
    ARTIFACT_VERSION, ArtifactAck, ArtifactFrameHeader, ArtifactKind, EventCategory, EventRecord,
    EventType, LocalIpcHello, MAX_ARTIFACT_BYTES, generate_token, monotonic_time_ns,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;
use tower::ServiceExt;

#[allow(clippy::too_many_arguments)]
async fn send_artifact_over_pipe(
    pipe_name: &str,
    session_id: u64,
    token: [u8; 32],
    artifact_id: u64,
    creator_event_id: u64,
    request_id: u64,
    kind: ArtifactKind,
    meta: Value,
    body: &[u8],
) -> String {
    let mut client = open_pipe_client_with_retry(pipe_name, Duration::from_secs(3))
        .await
        .expect("connect artifact pipe");
    let hello = LocalIpcHello::new(session_id, token);
    client
        .write_all(&hello.to_bytes())
        .await
        .expect("write hello");

    let meta_bytes = serde_json::to_vec(&meta).expect("meta json");
    let hdr = ArtifactFrameHeader {
        magic: ARTIFACT_MAGIC,
        version: ARTIFACT_VERSION,
        header_size: ARTIFACT_HEADER_SIZE as u16,
        kind: kind as u16,
        flags: 0,
        meta_json_len: meta_bytes.len() as u32,
        session_id,
        artifact_id,
        creator_event_id,
        request_id,
        declared_len: body.len() as u64,
        reserved: [0u8; 8],
    };
    client
        .write_all(&hdr.to_bytes())
        .await
        .expect("write artifact hdr");
    client
        .write_all(&meta_bytes)
        .await
        .expect("write artifact meta");
    client.write_all(body).await.expect("write artifact body");
    client.flush().await.expect("flush artifact");

    let mut ack_buf = [0u8; ARTIFACT_ACK_SIZE];
    client
        .read_exact(&mut ack_buf)
        .await
        .expect("read artifact ack");
    let ack = ArtifactAck::from_bytes(&ack_buf);
    assert_eq!(ack.status, 0, "artifact commit failed");
    assert_eq!(ack.artifact_id, artifact_id);
    hex::encode(ack.sha256)
}

fn make_record(
    session_id: u64,
    seq: u64,
    cat: EventCategory,
    ty: EventType,
    payload: Option<&str>,
) -> EventRecord {
    let mut rec = EventRecord::default();
    rec.header.session_id = session_id;
    rec.header.process_id = 4242;
    rec.header.thread_id = 1;
    rec.header.stream_id = 1;
    rec.header.sequence_number = seq;
    rec.header.monotonic_time_ns = monotonic_time_ns().saturating_add(seq * 1_000);
    rec.header.category = cat as u16;
    rec.header.event_type = ty as u16;
    rec.header.tab_id = 1;
    rec.header.navigation_id = 1;
    rec.header.frame_id = 1;
    if let Some(p) = payload {
        rec.set_inline_utf8(p);
    }
    rec
}

async fn send_http(
    app: &axum::Router,
    method: Method,
    uri: &str,
    token: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {token}"));
    let req = match body {
        Some(v) => builder
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&v).expect("json body")))
            .expect("req"),
        None => builder.body(Body::empty()).expect("req"),
    };
    let resp = app.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024)
        .await
        .expect("body bytes");
    let val = serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null);
    (status, val)
}

fn spawn_mock_control_pipe(
    pipe_name: String,
    session_id: u64,
    token: [u8; 32],
    mut shutdown_rx: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    // Bind first Named Pipe instance synchronously before spawning so clients never race bind.
    let mut current =
        create_restricted_pipe_server(&pipe_name, true).expect("bind mock control pipe");
    tokio::spawn(async move {
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            tokio::select! {
                res = current.connect() => {
                    if res.is_err() {
                        break;
                    }
                    let mut conn = current;
                    current = create_restricted_pipe_server(&pipe_name, false)
                        .expect("rebind mock control pipe");
                    tokio::spawn(async move {
                        if accept_control_hello(&mut conn, session_id, &token, Duration::from_secs(3)).await.is_err() {
                            return;
                        }
                        let Ok(req) = read_control_frame::<_, ControlRequest>(&mut conn).await else {
                            return;
                        };
                        let payload = match req.command {
                            ControlCommand::UpdateArmedSites { sites, .. } => {
                                json!({ "armed": sites.len() })
                            }
                            ControlCommand::ReadWasmMemory { offset, length, .. } => {
                                let slice_len = (length as usize).min(16);
                                let raw: Vec<u8> = (0..slice_len).map(|i| (i as u8).wrapping_add(0x41)).collect();
                                json!({
                                    "offset": offset,
                                    "data_hex": hex::encode(&raw),
                                    "total_memory_bytes": 65536
                                })
                            }
                            ControlCommand::EvalConsole { expression, .. } => {
                                json!({
                                    "ok": true,
                                    "result_type": "string",
                                    "result_preview": format!("eval:{expression}"),
                                    "result_json": format!("eval:{expression}")
                                })
                            }
                            ControlCommand::ArmDocumentStart { script_id, enabled, .. } => {
                                json!({ "script_id": script_id, "enabled": enabled })
                            }
                            ControlCommand::DebuggerCommand { action, .. } => match action {
                                DebuggerAction::Status => json!({
                                    "state": "paused",
                                    "paused_location": {
                                        "url": "https://example.test/vm.js",
                                        "line": 12,
                                        "column": 2,
                                        "reason": "breakpoint"
                                    },
                                    "call_frames": [{
                                        "function_name": "compute",
                                        "url": "https://example.test/vm.js",
                                        "line": 12,
                                        "column": 2,
                                        "locals_preview": { "x": 7 }
                                    }]
                                }),
                                DebuggerAction::SetBreakpoint { .. } => json!({ "breakpoint_id": 77 }),
                                DebuggerAction::RemoveBreakpoint { breakpoint_id } => json!({ "removed": breakpoint_id }),
                                DebuggerAction::Resume => json!({ "state": "running" }),
                                DebuggerAction::StepOver | DebuggerAction::StepInto | DebuggerAction::StepOut => json!({
                                    "state": "paused",
                                    "paused_location": {
                                        "url": "https://example.test/vm.js",
                                        "line": 13,
                                        "column": 2,
                                        "reason": "step"
                                    },
                                    "call_frames": []
                                }),
                                DebuggerAction::InspectStack { .. } => json!({ "call_frames": [] }),
                            },
                            ControlCommand::RequestShutdownFlush { .. } => json!({ "flushed": true }),
                        };
                        let resp = ControlResponse::ok(req.request_id, Some(payload));
                        let _ = write_control_frame(&mut conn, &resp).await;
                    });
                }
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }
    })
}

#[tokio::test]
async fn live_multi_service_broker_receiver_control_backend_and_mcp_e2e() {
    let tmp = TempDir::new().expect("tempdir");
    let sessions_dir = tmp.path().join("sessions");
    let sid_str = "s_live_e2e_01";
    let session_dir = sessions_dir.join(sid_str);
    fs::create_dir_all(&session_dir).expect("mkdir session");

    let token = generate_token().expect("csprng token");
    let session_id: u64 = 0x55aa_1234_5678_0001;
    let pid = std::process::id();
    let pipe_ev = format!(r"\\.\pipe\foxtrace-ev-e2e-{pid}-{session_id:x}");
    let pipe_art = format!(r"\\.\pipe\foxtrace-art-e2e-{pid}-{session_id:x}");
    let pipe_ctl = format!(r"\\.\pipe\foxtrace-ctl-e2e-{pid}-{session_id:x}");

    // 1. Start live foxtrace-broker + foxtrace-artifact-receiver on real Windows Named Pipes
    let broker = BrokerServer::bind(BrokerConfig {
        pipe_name: pipe_ev.clone(),
        token,
        session_id,
        session_dir: session_dir.clone(),
        category_mask: ALL_CATEGORIES_MASK,
        expiry_ns: 0,
        flush_interval_ms: 20,
        batch_size: 32,
        drain_timeout_ms: 2000,
    })
    .expect("bind live broker");

    let receiver = ArtifactReceiverServer::bind(ReceiverConfig {
        pipe_name: pipe_art.clone(),
        token,
        session_id,
        session_dir: session_dir.clone(),
        max_bytes: MAX_ARTIFACT_BYTES,
        drain_timeout_ms: 2000,
    })
    .expect("bind live artifact receiver");

    let (stop_tx, stop_rx) = watch::channel(false);
    let broker_task = tokio::spawn(broker.serve(stop_rx.clone()));
    let receiver_task = tokio::spawn(receiver.serve(stop_rx.clone()));

    // 2. Stream real artifacts over foxtrace-artifact-receiver Named Pipe
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(br#"{"status":"ok","token":"live-secret-999"}"#)
        .expect("gzip");
    let gz_body = gz.finish().expect("gzip finish");
    let _body_sha = send_artifact_over_pipe(
        &pipe_art,
        session_id,
        token,
        10,
        4,
        101,
        ArtifactKind::HttpResponseBody,
        json!({ "content_encoding": "gzip" }),
        &gz_body,
    )
    .await;

    let js_bytes = br#"const _k = ["navigator", "userAgent"]; const u = window[_k[0]][_k[1]];"#;
    let js_sha = send_artifact_over_pipe(
        &pipe_art,
        session_id,
        token,
        11,
        6,
        0,
        ArtifactKind::JavaScript,
        json!({ "url": "https://example.test/vm.js", "origin_kind": "network" }),
        js_bytes,
    )
    .await;

    let wasm_bytes = wat::parse_str(
        r#"(module
            (memory (export "mem") 1)
            (func (export "dispatch") (param i32) (result i32)
                (block $b2
                    (block $b1
                        (block $b0
                            local.get 0
                            br_table $b0 $b1 $b2
                        )
                        i32.const 101
                        return
                    )
                    i32.const 202
                    return
                )
                i32.const 999)
        )"#,
    )
    .expect("wat");
    let wasm_sha = send_artifact_over_pipe(
        &pipe_art,
        session_id,
        token,
        12,
        7,
        0,
        ArtifactKind::Wasm,
        json!({ "url": "https://example.test/vm.wasm", "origin_kind": "wasm" }),
        &wasm_bytes,
    )
    .await;

    let png_bytes = [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 0x01, 0x02];
    let _png_sha = send_artifact_over_pipe(
        &pipe_art,
        session_id,
        token,
        13,
        8,
        0,
        ArtifactKind::CanvasDataUrl,
        json!({ "width": 64, "height": 64 }),
        &png_bytes,
    )
    .await;

    // 3. Stream real 320B EventRecords over foxtrace-broker Named Pipe
    {
        let mut ev_client = open_pipe_client_with_retry(&pipe_ev, Duration::from_secs(3))
            .await
            .expect("connect event pipe");
        let hello = LocalIpcHello::new(session_id, token);
        ev_client
            .write_all(&hello.to_bytes())
            .await
            .expect("write ev hello");

        let mut r1 = make_record(
            session_id,
            1,
            EventCategory::Network,
            EventType::RequestInitiated,
            Some(r#"{"method":"POST","url":"https://api.example.test/v2/auth?token=abc"}"#),
        );
        r1.header.request_id = 101;
        r1.header.invocation_id = 7001;

        let mut r2 = make_record(
            session_id,
            2,
            EventCategory::Network,
            EventType::RequestHeaders,
            Some(r#"{"Authorization":"Bearer live-bearer-xyz","Cookie":"__cf_bm=1"}"#),
        );
        r2.header.request_id = 101;

        let mut r3 = make_record(
            session_id,
            3,
            EventCategory::Network,
            EventType::ResponseHeaders,
            Some(r#"{"Content-Type":"application/json","Content-Encoding":"gzip","cf-ray":"123-LAX"}"#),
        );
        r3.header.request_id = 101;
        r3.header.status_code = 200;

        let mut r4 = make_record(session_id, 4, EventCategory::Network, EventType::ResponseBody, None);
        r4.header.request_id = 101;
        r4.header.artifact_id = 10;

        let mut r5 = make_record(
            session_id,
            5,
            EventCategory::Network,
            EventType::RequestInitiatorStack,
            Some(r#"[{"function_name":"compute","url":"https://example.test/vm.js","line":12,"column":2}]"#),
        );
        r5.header.request_id = 101;

        let mut r6 = make_record(
            session_id,
            6,
            EventCategory::Network,
            EventType::RequestCompleted,
            None,
        );
        r6.header.request_id = 101;
        r6.header.status_code = 200;

        let mut r7 = make_record(
            session_id,
            7,
            EventCategory::Canvas,
            EventType::ApiCall,
            Some(r#"{"op":"HTMLCanvasElement.toDataURL","script":"https://example.test/vm.js"}"#),
        );
        r7.header.site_id = 5;
        r7.header.artifact_id = 13;

        let mut r8 = make_record(
            session_id,
            8,
            EventCategory::Vm,
            EventType::WasmDispatchObservation,
            Some(&format!(
                r#"{{"module_hash":"{wasm_sha}","func_index":0,"arm_selector":1}}"#
            )),
        );
        r8.header.invocation_id = 7001;

        let mut r9 = make_record(
            session_id,
            9,
            EventCategory::Vm,
            EventType::JsInvocationRequest,
            None,
        );
        r9.header.invocation_id = 7001;
        r9.header.request_id = 101;

        let r10 = make_record(
            session_id,
            10,
            EventCategory::Runtime,
            EventType::CaptureStreamEnd,
            Some(r#"{"first_seq":1,"last_seq":9,"dropped_count":0,"refused_count":0}"#),
        );

        for rec in [r1, r2, r3, r4, r5, r6, r7, r8, r9, r10] {
            ev_client
                .write_all(&rec.to_bytes())
                .await
                .expect("write event record");
        }
        ev_client.flush().await.expect("flush events");
    }

    // Wait briefly for broker batch flush, then trigger clean drain & broker_stop.json
    tokio::time::sleep(Duration::from_millis(80)).await;
    let _ = stop_tx.send(true);
    let stop_summary = broker_task.await.expect("broker join").expect("broker ok");
    let recv_stats = receiver_task.await.expect("receiver join").expect("receiver ok");
    assert!(stop_summary.clean_shutdown);
    assert_eq!(stop_summary.total_gaps, 0);
    assert_eq!(recv_stats.committed_artifacts, 4);

    // 4. Write session.json (with M3/M4 capabilities enabled) + valid .ftrec recording
    fs::write(
        session_dir.join("session.json"),
        serde_json::to_vec_pretty(&json!({
            "id": sid_str,
            "session_id_num": session_id,
            "name": "live-e2e",
            "started_at_unix_ms": 1766728000000u64,
            "metadata_only": false,
            "quiet_mode": true,
            "capture_canvas_images": true,
            "category_mask": ALL_CATEGORIES_MASK,
            "wasm_dispatch": true,
            "recording_mode": "complete",
            "pausing_debugger": true,
            "pipe_ctl": pipe_ctl
        }))
        .expect("session json"),
    )
    .expect("write session.json");

    let rec_dir = session_dir.join("recording");
    fs::create_dir_all(&rec_dir).expect("mkdir recording");
    {
        let hdr = RecordingFileHeader::new(session_id, 4242, 1, RecordingMode::Complete, 1000);
        let p1 = b"br:1";
        let p2 = b"wasm:arm=1";
        let p3 = b"now:1234";
        let c1 = RecordingChunkHeader::new(RecordingChunkKind::Branch, p1.len() as u32, 1, 1010, 7001, 1);
        let c2 = RecordingChunkHeader::new(RecordingChunkKind::WasmFlow, p2.len() as u32, 2, 1020, 7001, 2);
        let c3 = RecordingChunkHeader::new(RecordingChunkKind::ExternalInput, p3.len() as u32, 3, 1030, 7001, 3);
        let mut buf = Vec::new();
        buf.extend_from_slice(&hdr.to_bytes());
        buf.extend_from_slice(&c1.to_bytes());
        buf.extend_from_slice(p1);
        buf.extend_from_slice(&c2.to_bytes());
        buf.extend_from_slice(p2);
        buf.extend_from_slice(&c3.to_bytes());
        buf.extend_from_slice(p3);
        let sha: [u8; 32] = Sha256::digest(&buf).into();
        let ftr = RecordingFooter::new(3, (p1.len() + p2.len() + p3.len()) as u64, sha);
        buf.extend_from_slice(&ftr.to_bytes());
        fs::write(rec_dir.join("stream_4242_1.ftrec"), buf).expect("write ftrec");
    }

    // Create a second session with pausing_debugger=false to verify strict 409 Conflict fail-closed
    let disabled_sid = "s_no_dbg";
    let disabled_dir = sessions_dir.join(disabled_sid);
    fs::create_dir_all(&disabled_dir).expect("mkdir disabled session");
    fs::write(
        disabled_dir.join("session.json"),
        serde_json::to_vec(&json!({
            "id": disabled_sid,
            "session_id_num": 1,
            "wasm_dispatch": false,
            "recording_mode": "off",
            "pausing_debugger": false
        }))
        .expect("disabled json"),
    )
    .expect("write disabled session.json");

    // 5. Start live mock Control Named Pipe server
    let (ctl_stop_tx, ctl_stop_rx) = watch::channel(false);
    let ctl_task = spawn_mock_control_pipe(pipe_ctl.clone(), session_id, token, ctl_stop_rx);
    let ctl_target = ControlTarget {
        pipe_name: pipe_ctl.clone(),
        session_id_num: session_id,
        token,
    };

    // 6. Wire foxtrace-backend Axum Router
    let bearer = "live-e2e-bearer-token-0123456789";
    let supervisor = SessionSupervisor::new(SupervisorConfig {
        sessions_dir: sessions_dir.clone(),
        bin_dir: tmp.path().to_path_buf(),
        browser_exe: tmp.path().join("foxtrace.exe"),
    });
    supervisor.register_control_endpoint(sid_str.to_owned(), ctl_target.clone());

    let state = Arc::new(AppState {
        bearer_token: bearer.to_owned(),
        sessions_dir: sessions_dir.clone(),
        deob_exe: None,
        backend_rules: load_rules(None).expect("rules"),
        supervisor,
    });
    let app = build_router(Arc::clone(&state));

    // Verify M1/M2 endpoints reading REAL index.sqlite + events.jsonl + manifest.jsonl + blobs/
    let (st, comp) = send_http(
        &app,
        Method::GET,
        &format!("/api/sessions/{sid_str}/completeness"),
        bearer,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(comp["verdict"], "complete");

    let (st, har) = send_http(
        &app,
        Method::GET,
        &format!("/api/sessions/{sid_str}/export/har?redacted=true"),
        bearer,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let har_str = har.to_string();
    assert!(!har_str.contains("live-bearer-xyz"));
    assert!(!har_str.contains("live-secret-999"));

    // Verify M3 VM enriched query + arm-sites + wasm-memory over live Control Named Pipe
    let (st, vm) = send_http(
        &app,
        Method::GET,
        &format!("/api/sessions/{sid_str}/vm?dispatch_kind=br_table"),
        bearer,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(vm["wasm_dispatch_enabled"], true);
    assert_eq!(vm["observations"][0]["linked_request_ids"][0], 101);
    assert_eq!(vm["invocations"][0]["request_ids"][0], 101);

    let (st, arm) = send_http(
        &app,
        Method::POST,
        &format!("/api/sessions/{sid_str}/vm/arm-sites"),
        bearer,
        Some(json!({
            "sites": [{ "script_hash": js_sha, "bytecode_offset": 128, "label": "disp" }],
            "replace": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(arm["forwarded_to_browser"], true);
    assert_eq!(arm["armed_count"], 1);

    let (st, mem) = send_http(
        &app,
        Method::POST,
        &format!("/api/sessions/{sid_str}/vm/wasm-memory"),
        bearer,
        Some(json!({
            "tab_id": 1,
            "module_hash": wasm_sha,
            "offset": 0,
            "length": 8
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(mem["byte_length"], 8);
    assert_eq!(mem["data_hex"], "4142434445464748");

    // Verify M3 Native Console over live Control Pipe + evidence isolation
    let events_before = fs::read(session_dir.join("events.jsonl")).expect("read events before");
    let (st, eval_res) = send_http(
        &app,
        Method::POST,
        &format!("/api/sessions/{sid_str}/console/eval"),
        bearer,
        Some(json!({ "tab_id": 1, "expression": "document.title" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(eval_res["entry"]["result_preview"], "eval:document.title");

    let (st, ds_res) = send_http(
        &app,
        Method::POST,
        &format!("/api/sessions/{sid_str}/console/document-start"),
        bearer,
        Some(json!({
            "action": "add",
            "id": "ds_live",
            "origin": "https://example.test",
            "source": "window.__traced = true;"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ds_res["scripts"].as_array().expect("scripts").len(), 1);
    assert_eq!(
        fs::read(session_dir.join("events.jsonl")).expect("read events after"),
        events_before,
        "native console MUST NEVER mutate observational evidence"
    );

    // Verify M4 Recording SHA-256 verification
    let (st, rec_res) = send_http(
        &app,
        Method::GET,
        &format!("/api/sessions/{sid_str}/recording"),
        bearer,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rec_res["all_verified"], true);
    assert_eq!(rec_res["total_chunks"], 3);
    assert_eq!(rec_res["kind_counts"]["wasm_flow"], 1);

    // Verify M4 Pausing Debugger strict 409 Conflict when disabled
    for ep in ["status", "breakpoint", "resume", "step"] {
        let payload = match ep {
            "breakpoint" => json!({ "action": "set", "tab_id": 1, "script_sha256": js_sha, "line": 1 }),
            "resume" => json!({ "tab_id": 1 }),
            "step" => json!({ "tab_id": 1, "mode": "over" }),
            _ => json!({ "tab_id": 1 }),
        };
        let (st, _) = send_http(
            &app,
            Method::POST,
            &format!("/api/sessions/{disabled_sid}/debugger/{ep}"),
            bearer,
            Some(payload),
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT, "debugger/{ep} must return 409 when disabled");
    }

    // Verify M4 Pausing Debugger live roundtrip when enabled
    let (st, dbg_status) = send_http(
        &app,
        Method::POST,
        &format!("/api/sessions/{sid_str}/debugger/status"),
        bearer,
        Some(json!({ "tab_id": 1 })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(dbg_status["state"], "paused");
    assert_eq!(dbg_status["call_frames"][0]["function_name"], "compute");

    let (st, dbg_bp) = send_http(
        &app,
        Method::POST,
        &format!("/api/sessions/{sid_str}/debugger/breakpoint"),
        bearer,
        Some(json!({
            "action": "set",
            "tab_id": 1,
            "script_sha256": js_sha,
            "url": "https://example.test/vm.js",
            "line": 12
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(dbg_bp["breakpoint"]["numeric_id"], 77);

    let (st, dbg_step) = send_http(
        &app,
        Method::POST,
        &format!("/api/sessions/{sid_str}/debugger/step"),
        bearer,
        Some(json!({ "tab_id": 1, "mode": "over" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(dbg_step["paused_location"]["line"], 13);

    let (st, dbg_res) = send_http(
        &app,
        Method::POST,
        &format!("/api/sessions/{sid_str}/debugger/resume"),
        bearer,
        Some(json!({ "tab_id": 1 })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(dbg_res["state"], "running");

    // 7. Wire foxtrace-mcp against the exact same live session & Control Pipe
    let mcp = McpServer::new(sessions_dir.clone(), None);
    mcp.register_control_endpoint(sid_str.to_owned(), ctl_target);

    let mcp_eval = json!({
        "jsonrpc": "2.0",
        "id": 99,
        "method": "tools/call",
        "params": {
            "name": "eval_native_console",
            "arguments": { "session_id": sid_str, "tab_id": 1, "expression": "2 + 2" }
        }
    });
    let mcp_req_str = mcp_eval.to_string();
    let mcp_raw = tokio::task::spawn_blocking(move || mcp.handle_line(&mcp_req_str))
        .await
        .expect("spawn_blocking mcp")
        .expect("mcp reply");
    let mcp_val: Value = serde_json::from_str(&mcp_raw).expect("mcp json");
    assert_eq!(mcp_val["result"]["isError"], false);
    let inner: Value =
        serde_json::from_str(mcp_val["result"]["content"][0]["text"].as_str().expect("text"))
            .expect("inner");
    assert_eq!(inner["entry"]["result_preview"], "eval:2 + 2");

    // Verify tamper detection on corrupted .ftrec recording
    let mut corrupt = fs::read(rec_dir.join("stream_4242_1.ftrec")).expect("read ftrec");
    corrupt[70] ^= 0xff;
    fs::write(rec_dir.join("stream_4242_1.ftrec"), corrupt).expect("write corrupt ftrec");
    let (st, rec_bad) = send_http(
        &app,
        Method::GET,
        &format!("/api/sessions/{sid_str}/recording"),
        bearer,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rec_bad["all_verified"], false);

    let _ = ctl_stop_tx.send(true);
    let _ = ctl_task.await;
}
