//! Localhost-only FoxTrace Analysis Backend, Windows JobObject Session Supervisor,
//! Read-Only Evidence Store Query Engine, Wasm Inspector/Sandbox, and Workbench API.

pub mod api;
pub mod backend_detect;
pub mod console;
pub mod debugger;
pub mod error;
pub mod fingerprints;
pub mod flow;
pub mod harness;
pub mod recording;
pub mod security;
pub mod sources;
pub mod store;
pub mod supervisor;
pub mod tools;
pub mod traffic;
pub mod vm;
pub mod wasm;
pub mod workbench;

pub use api::{AppState, build_router};
pub use error::ApiError;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::fs;
    use std::io::Write;
    use std::path::Path;
    use std::sync::Arc;

    use axum::body::Body;
    use axum::http::{Method, Request, StatusCode};
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use foxtrace_deob::{DeobLevel, DeobOptions, VmLiftMode, analyze_js};
    use foxtrace_proto::artifact::{ArtifactKind, ArtifactManifestEntry};
    use foxtrace_proto::control::ArmedSiteKind;
    use foxtrace_proto::event::{EventCategory, EventFlags, EventType, StoredEvent};
    use foxtrace_proto::recording::{
        RecordingChunkHeader, RecordingChunkKind, RecordingFileHeader, RecordingMode,
    };
    use foxtrace_recorder::FtrecWriter;
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    use tempfile::TempDir;
    use tower::ServiceExt;

    use crate::ApiError;
    use crate::api::{AppState, build_router};
    use crate::backend_detect::load_rules;
    use crate::fingerprints::{FingerprintQuery, query_fingerprints};
    use crate::flow::{build_flow_graph, trace_request_lineage};
    use crate::harness::{ExportGoldenVectorRequest, export_golden_vector_harness};
    use crate::security::{
        is_allowed_loopback_origin, validate_loopback_host, validate_session_id, validate_sha256,
    };
    use crate::sources::{
        DeobfuscateRequest, SourcesQuery, deobfuscate_source, is_browser_internal_source_url,
        list_and_search_sources,
    };
    use crate::supervisor::{
        BROWSER_GRACEFUL_SHUTDOWN_MS, SessionSupervisor, SupervisorConfig, build_browser_launch_args,
        discover_browser_exe_from_roots, split_camou_config_chunks,
    };
    use crate::traffic::{
        TrafficQuery, decompress_bounded, get_request_detail, is_sensitive_header,
        is_sensitive_key, query_traffic,
    };
    use crate::vm::{
        ArmSiteInput, ArmSitesRequest, LiftVmTraceRequest, VmQuery, arm_dispatch_sites,
        lift_vm_dispatch_trace_for_session, query_vm,
    };
    use crate::wasm::{WasmRunRequest, WasmTypedVal, run_wasm_bytes};

    fn write_blob(session_dir: &Path, bytes: &[u8]) -> String {
        let digest = hex::encode(Sha256::digest(bytes));
        let dir = session_dir.join("blobs").join(&digest[..2]);
        fs::create_dir_all(&dir).expect("create blob prefix dir");
        fs::write(dir.join(format!("{digest}.bin")), bytes).expect("write blob");
        digest
    }

    fn base_event(seq: u64, cat: EventCategory, ty: EventType, payload: Option<&str>) -> StoredEvent {
        StoredEvent {
            schema: "foxtrace.event.v1".to_owned(),
            session_id: 42,
            process_id: 1001,
            thread_id: 1,
            stream_id: 1,
            sequence_number: seq,
            monotonic_time_ns: seq * 1_000_000,
            category: cat,
            event_type: ty,
            tab_id: 1,
            navigation_id: 1,
            frame_id: 1,
            request_id: 0,
            artifact_id: 0,
            parent_event_id: 0,
            invocation_id: 0,
            encoded_data_length: 0,
            decoded_body_length: 0,
            status_code: 0,
            error_code: 0,
            resource_type: 0,
            flags: EventFlags::NONE,
            site_id: 0,
            payload_utf8: payload.map(str::to_owned),
            payload_hex: None,
        }
    }

    struct SyntheticFixture {
        _tmp: TempDir,
        state: Arc<AppState>,
        session_id: String,
        js_sha: String,
        wasm_sha: String,
        png_sha: String,
    }

    fn build_synthetic_fixture() -> SyntheticFixture {
        let tmp = TempDir::new().expect("tempdir");
        let sessions_dir = tmp.path().join("sessions");
        let session_id = "s_test_001".to_owned();
        let session_dir = sessions_dir.join(&session_id);
        fs::create_dir_all(&session_dir).expect("create session dir");

        // 1. session.json
        fs::write(
            session_dir.join("session.json"),
            serde_json::to_vec_pretty(&json!({
                "id": session_id,
                "session_id_num": 42,
                "name": "synthetic-re",
                "started_at_unix_ms": 1766728000000u64,
                "stopped_at_unix_ms": 1766728010000u64,
                "metadata_only": false,
                "quiet_mode": true,
                "capture_canvas_images": true,
                "category_mask": 8190
            }))
            .expect("serialize session.json"),
        )
        .expect("write session.json");

        // 2. Blobs: gzipped JSON response body, obfuscated JS, Wasm module, PNG canvas artifact
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(br#"{"ok":true,"token":"super-secret-jwt","user":"alice"}"#)
            .expect("gzip write");
        let gz_bytes = gz.finish().expect("gzip finish");
        let resp_sha = write_blob(&session_dir, &gz_bytes);

        let js_src = br#"
const _0xa = ["userAgent", "https://api.example.test/v1/42", "POST"];
function _0xd(i) { return _0xa[i - 10]; }
function fetchToken() {
    const u = _0xd(11);
    const ua = navigator[_0xd(10)];
    return fetch(u, { method: _0xd(12), body: ua + ("_" + (1 + 2)) });
}
"#;
        let js_sha = write_blob(&session_dir, js_src);

        let wasm_bytes = wat::parse_str(
            r#"(module
                (func (export "add_mul") (param i32 i32) (result i32)
                    local.get 0
                    local.get 1
                    i32.add
                    i32.const 2
                    i32.mul)
                (func (export "spin")
                    (loop $l
                        br $l))
            )"#,
        )
        .expect("compile wat");
        let wasm_sha = write_blob(&session_dir, &wasm_bytes);

        let png_bytes = [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00];
        let png_sha = write_blob(&session_dir, &png_bytes);

        // 3. manifest.jsonl
        let manifest_entries = vec![
            ArtifactManifestEntry {
                schema: "foxtrace.artifact.v1".to_owned(),
                session_id: 42,
                artifact_id: 100,
                creator_event_id: 4,
                request_id: 7,
                kind: ArtifactKind::HttpResponseBody,
                sha256: resp_sha.clone(),
                byte_length: gz_bytes.len() as u64,
                blob_rel_path: format!("blobs/{}/{resp_sha}.bin", &resp_sha[..2]),
                deduplicated: false,
                metadata: Some(json!({ "content_encoding": "gzip" })),
            },
            ArtifactManifestEntry {
                schema: "foxtrace.artifact.v1".to_owned(),
                session_id: 42,
                artifact_id: 101,
                creator_event_id: 6,
                request_id: 0,
                kind: ArtifactKind::JavaScript,
                sha256: js_sha.clone(),
                byte_length: js_src.len() as u64,
                blob_rel_path: format!("blobs/{}/{js_sha}.bin", &js_sha[..2]),
                deduplicated: false,
                metadata: Some(json!({ "url": "https://example.test/app.js", "origin_kind": "network" })),
            },
            ArtifactManifestEntry {
                schema: "foxtrace.artifact.v1".to_owned(),
                session_id: 42,
                artifact_id: 102,
                creator_event_id: 7,
                request_id: 0,
                kind: ArtifactKind::Wasm,
                sha256: wasm_sha.clone(),
                byte_length: wasm_bytes.len() as u64,
                blob_rel_path: format!("blobs/{}/{wasm_sha}.bin", &wasm_sha[..2]),
                deduplicated: false,
                metadata: Some(json!({ "url": "https://example.test/hash.wasm", "origin_kind": "wasm" })),
            },
            ArtifactManifestEntry {
                schema: "foxtrace.artifact.v1".to_owned(),
                session_id: 42,
                artifact_id: 103,
                creator_event_id: 8,
                request_id: 0,
                kind: ArtifactKind::CanvasDataUrl,
                sha256: png_sha.clone(),
                byte_length: png_bytes.len() as u64,
                blob_rel_path: format!("blobs/{}/{png_sha}.bin", &png_sha[..2]),
                deduplicated: false,
                metadata: Some(json!({ "width": 300, "height": 150 })),
            },
        ];
        let mut manifest_buf = String::new();
        for entry in manifest_entries {
            manifest_buf.push_str(&serde_json::to_string(&entry).expect("manifest json"));
            manifest_buf.push('\n');
        }
        fs::write(session_dir.join("manifest.jsonl"), manifest_buf).expect("write manifest");

        // 4. events.jsonl
        let mut ev1 = base_event(
            1,
            EventCategory::Network,
            EventType::RequestInitiated,
            Some(r#"{"method":"POST","url":"https://api.example.test/v1/42?token=secret123&page=1"}"#),
        );
        ev1.request_id = 7;

        let mut ev2 = base_event(
            2,
            EventCategory::Network,
            EventType::RequestHeaders,
            Some(r#"{"Authorization":"Bearer topsecret","Cookie":"__cf_bm=abc123; sid=xyz"}"#),
        );
        ev2.request_id = 7;

        let mut ev3 = base_event(
            3,
            EventCategory::Network,
            EventType::ResponseHeaders,
            Some(r#"{"Content-Type":"application/json","Content-Encoding":"gzip","cf-ray":"8a1b2c-SJC","server":"cloudflare"}"#),
        );
        ev3.request_id = 7;
        ev3.status_code = 200;

        let mut ev4 = base_event(4, EventCategory::Network, EventType::ResponseBody, None);
        ev4.request_id = 7;
        ev4.artifact_id = 100;
        ev4.encoded_data_length = gz_bytes.len() as i64;
        ev4.decoded_body_length = 56;

        let mut ev5 = base_event(
            5,
            EventCategory::Network,
            EventType::RequestInitiatorStack,
            Some(r#"[{"function_name":"fetchToken","url":"https://example.test/app.js","line":4,"column":5}]"#),
        );
        ev5.request_id = 7;

        let mut ev6 = base_event(
            6,
            EventCategory::Runtime,
            EventType::ScriptCompiled,
            Some(r#"{"url":"https://example.test/app.js"}"#),
        );
        ev6.artifact_id = 101;

        let mut ev7 = base_event(
            7,
            EventCategory::Canvas,
            EventType::ApiCall,
            Some(r#"{"op":"HTMLCanvasElement.toDataURL","script":"https://example.test/app.js"}"#),
        );
        ev7.site_id = 10;
        ev7.artifact_id = 103;

        let mut ev8 = base_event(
            8,
            EventCategory::Network,
            EventType::RequestCompleted,
            None,
        );
        ev8.request_id = 7;
        ev8.status_code = 200;

        let ev9 = base_event(
            9,
            EventCategory::Runtime,
            EventType::CaptureStreamEnd,
            Some(r#"{"first_seq":1,"last_seq":8,"dropped_count":0,"refused_count":0}"#),
        );

        let mut events_buf = String::new();
        for ev in [ev1, ev2, ev3, ev4, ev5, ev6, ev7, ev8, ev9] {
            events_buf.push_str(&serde_json::to_string(&ev).expect("ev json"));
            events_buf.push('\n');
        }
        fs::write(session_dir.join("events.jsonl"), events_buf).expect("write events.jsonl");

        // 5. broker_stop.json
        fs::write(
            session_dir.join("broker_stop.json"),
            serde_json::to_vec_pretty(&json!({
                "schema": "foxtrace.broker_stop.v1",
                "session_id": 42,
                "clean_shutdown": true,
                "drained_clients": 1,
                "timed_out_clients": 0,
                "total_accepted_events": 9,
                "total_gaps": 0,
                "total_missing_events": 0,
                "total_refusals": 0,
                "total_auth_failures": 0,
                "stream_ends_recorded": 1,
                "streams_without_end": 0,
                "total_reported_drops": 0,
                "stopped_monotonic_ns": 9_000_000
            }))
            .expect("broker_stop json"),
        )
        .expect("write broker_stop.json");

        let state = Arc::new(AppState {
            bearer_token: "test-secret-token-1234567890".to_owned(),
            sessions_dir: sessions_dir.clone(),
            deob_exe: None,
            backend_rules: load_rules(None).expect("load builtin rules"),
            supervisor: SessionSupervisor::new(SupervisorConfig {
                sessions_dir,
                bin_dir: tmp.path().to_path_buf(),
                browser_exe: tmp.path().join("foxtrace.exe"),
            }),
        });

        SyntheticFixture {
            _tmp: tmp,
            state,
            session_id,
            js_sha,
            wasm_sha,
            png_sha,
        }
    }

    async fn send_json(
        app: &axum::Router,
        method: Method,
        uri: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(tok) = token {
            builder = builder.header("authorization", format!("Bearer {tok}"));
        }
        let req = match body {
            Some(v) => builder
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&v).expect("body json")))
                .expect("build req"),
            None => builder.body(Body::empty()).expect("build req"),
        };
        let resp = app.clone().oneshot(req).await.expect("oneshot");
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024)
            .await
            .expect("read body");
        let val = serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null);
        (status, val)
    }

    #[test]
    fn validates_security_boundaries_and_camou_chunking() {
        assert!(validate_loopback_host("127.0.0.1").is_ok());
        assert!(validate_loopback_host("::1").is_ok());
        assert!(validate_loopback_host("0.0.0.0").is_err());
        assert!(validate_loopback_host("192.168.1.10").is_err());

        assert!(is_allowed_loopback_origin("http://127.0.0.1:5173"));
        assert!(is_allowed_loopback_origin("http://localhost:1420"));
        assert!(is_allowed_loopback_origin("tauri://localhost"));
        assert!(!is_allowed_loopback_origin("http://localhost.evil.test"));
        assert!(!is_allowed_loopback_origin("https://example.com"));

        assert!(validate_session_id("s_1234_abcd").is_ok());
        assert!(validate_session_id("../escape").is_err());
        assert!(validate_session_id("a\\b").is_err());

        assert!(validate_sha256(&"a".repeat(64)).is_ok());
        assert!(validate_sha256("not-a-hash").is_err());

        let chunks = split_camou_config_chunks(&"a".repeat(5000), 2047);
        assert_eq!(chunks.len(), 3);
        assert_eq!(chunks[0].len(), 2047);
        assert_eq!(chunks[1].len(), 2047);
        assert_eq!(chunks[2].len(), 906);
    }

    #[test]
    fn discovers_foxtrace_first_then_camoucat_in_objdir() {
        let tmp = TempDir::new().expect("tempdir");
        let root = tmp.path().to_path_buf();
        let bin_dir = root.join("target").join("release");
        fs::create_dir_all(&bin_dir).expect("mkdir bin_dir");

        // 1. Falls back to camoucat.exe in obj-foxtrace-dev/dist/bin
        let dev_bin = root
            .join("browser")
            .join("worktree")
            .join("firefox-159.0")
            .join("obj-foxtrace-dev")
            .join("dist")
            .join("bin");
        fs::create_dir_all(&dev_bin).expect("mkdir dev_bin");
        let dev_camoucat = dev_bin.join("camoucat.exe");
        fs::write(&dev_camoucat, b"MZ").expect("write camoucat");

        let found = discover_browser_exe_from_roots(&bin_dir, std::slice::from_ref(&root));
        assert_eq!(found, dev_camoucat);

        // 2. foxtrace.exe in the same directory takes precedence over camoucat.exe
        let dev_foxtrace = dev_bin.join("foxtrace.exe");
        fs::write(&dev_foxtrace, b"MZ").expect("write foxtrace");
        let found = discover_browser_exe_from_roots(&bin_dir, std::slice::from_ref(&root));
        assert_eq!(found, dev_foxtrace);

        // 3. Packaged dist/foxtrace-win64/camoucat.exe beats dev objdir
        let dist_dir = root.join("dist").join("foxtrace-win64");
        fs::create_dir_all(&dist_dir).expect("mkdir dist");
        let dist_camoucat = dist_dir.join("camoucat.exe");
        fs::write(&dist_camoucat, b"MZ").expect("write dist camoucat");
        let found = discover_browser_exe_from_roots(&bin_dir, std::slice::from_ref(&root));
        assert_eq!(found, dist_camoucat);

        // 4. Side-by-side foxtrace.exe in bin_dir takes highest priority
        let bin_foxtrace = bin_dir.join("foxtrace.exe");
        fs::write(&bin_foxtrace, b"MZ").expect("write bin foxtrace");
        let found = discover_browser_exe_from_roots(&bin_dir, std::slice::from_ref(&root));
        assert_eq!(found, bin_foxtrace);
    }

    #[test]
    fn wasmi_sandbox_runs_function_and_traps_on_out_of_fuel() {
        let wasm_bytes = wat::parse_str(
            r#"(module
                (func (export "add") (param i32 i32) (result i32)
                    local.get 0
                    local.get 1
                    i32.add)
                (func (export "inf")
                    (loop $l br $l))
            )"#,
        )
        .expect("wat");

        let ok_res = run_wasm_bytes(
            &wasm_bytes,
            &WasmRunRequest {
                export_name: "add".to_owned(),
                args: vec![
                    WasmTypedVal {
                        val_type: "i32".to_owned(),
                        value: json!(19),
                    },
                    WasmTypedVal {
                        val_type: "i32".to_owned(),
                        value: json!(23),
                    },
                ],
                fuel_limit: Some(10_000),
            },
        )
        .expect("run add");
        assert!(ok_res.ok);
        assert_eq!(ok_res.results[0].value, json!(42));
        assert!(ok_res.fuel_consumed > 0);

        let trap_res = run_wasm_bytes(
            &wasm_bytes,
            &WasmRunRequest {
                export_name: "inf".to_owned(),
                args: vec![],
                fuel_limit: Some(500),
            },
        )
        .expect("run inf");
        assert!(!trap_res.ok);
        assert!(trap_res.trap.is_some());
    }

    #[tokio::test]
    async fn end_to_end_http_api_over_synthetic_session() {
        let fx = build_synthetic_fixture();
        let app = build_router(Arc::clone(&fx.state));
        let tok = Some(fx.state.bearer_token.as_str());

        // 1. Health is unauthenticated; protected routes reject missing/bad bearer token
        let (st, health) = send_json(&app, Method::GET, "/api/health", None, None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(health["status"], "ok");

        let (st, _) = send_json(&app, Method::GET, "/api/sessions", None, None).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);

        let (st, _) = send_json(&app, Method::GET, "/api/sessions", Some("wrong"), None).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);

        // 2. Sessions list + Completeness verdict
        let (st, list) = send_json(&app, Method::GET, "/api/sessions", tok, None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(list["sessions"][0]["id"], fx.session_id);
        assert_eq!(list["sessions"][0]["completeness_verdict"], "complete");

        let (st, comp) = send_json(
            &app,
            Method::GET,
            &format!("/api/sessions/{}/completeness", fx.session_id),
            tok,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(comp["verdict"], "complete");
        assert_eq!(comp["total_dropped"], 0);

        // 3. Traffic list, detail with gzip decode, and Redacted HAR
        let (st, traffic) = send_json(
            &app,
            Method::GET,
            &format!("/api/sessions/{}/traffic?method=POST", fx.session_id),
            tok,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(traffic["total"], 1);
        assert_eq!(traffic["items"][0]["request_id"], 7);

        let (st, detail) = send_json(
            &app,
            Method::GET,
            &format!("/api/sessions/{}/traffic/7", fx.session_id),
            tok,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert!(
            detail["response_body"]["preview_utf8"]
                .as_str()
                .expect("decoded gzip preview")
                .contains("super-secret-jwt")
        );

        let (st, har) = send_json(
            &app,
            Method::GET,
            &format!("/api/sessions/{}/export/har?redacted=true", fx.session_id),
            tok,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let har_str = har.to_string();
        assert!(!har_str.contains("topsecret"));
        assert!(!har_str.contains("super-secret-jwt"));
        assert!(!har_str.contains("secret123"));
        assert!(har_str.contains("[REDACTED]"));

        // 4. Fingerprints & Canvas blob fetch
        let (st, fp) = send_json(
            &app,
            Method::GET,
            &format!("/api/sessions/{}/fingerprints", fx.session_id),
            tok,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(fp["total_hits"], 1);
        assert_eq!(fp["canvas_artifacts"][0]["sha256"], fx.png_sha);

        // 5. Sources, Oxc Deobfuscate, Wasm Inspect & Wasm Run
        let (st, deob) = send_json(
            &app,
            Method::POST,
            &format!("/api/sessions/{}/sources/{}/deobfuscate", fx.session_id, fx.js_sha),
            tok,
            Some(json!({})),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert!(
            deob["deobfuscated_code"]
                .as_str()
                .expect("deob code")
                .contains("navigator.userAgent")
        );
        assert!(
            deob["deobfuscated_code"]
                .as_str()
                .expect("deob code")
                .contains("\"_3\"")
        );

        let (st, wasm_info) = send_json(
            &app,
            Method::GET,
            &format!("/api/sessions/{}/sources/{}/wasm/inspect", fx.session_id, fx.wasm_sha),
            tok,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(wasm_info["valid"], true);
        assert_eq!(wasm_info["exports"].as_array().expect("exports").len(), 2);

        let (st, wasm_run) = send_json(
            &app,
            Method::POST,
            &format!("/api/sessions/{}/sources/{}/wasm/run", fx.session_id, fx.wasm_sha),
            tok,
            Some(json!({
                "export_name": "add_mul",
                "args": [
                    { "type": "i32", "value": 5 },
                    { "type": "i32", "value": 7 }
                ],
                "fuel_limit": 50000
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(wasm_run["ok"], true);
        assert_eq!(wasm_run["results"][0]["value"], 24);

        // 6. Flow lineage & Backend detection
        let (st, flow) = send_json(
            &app,
            Method::GET,
            &format!("/api/sessions/{}/flow", fx.session_id),
            tok,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(flow["lineages"][0]["request_id"], 7);
        assert_eq!(flow["lineages"][0]["stack"][0]["function_name"], "fetchToken");

        let (st, det) = send_json(
            &app,
            Method::GET,
            &format!("/api/sessions/{}/backend", fx.session_id),
            tok,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(det["detections"][0]["rule_id"], "cdn-cloudflare");
        assert_eq!(det["detections"][0]["confidence"], "high");
        assert_eq!(det["api_routes"][0]["path_pattern"], "/v1/{id}");

        // 7. Notebook & Collection atomic save
        let (st, nb) = send_json(
            &app,
            Method::PUT,
            &format!("/api/sessions/{}/notebook", fx.session_id),
            tok,
            Some(json!({
                "version": 1,
                "notes": [{ "id": "n1", "title": "Token", "markdown": "Found it", "pinned_request_ids": [7] }]
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(nb["notes"][0]["title"], "Token");

        // 8. Decode tools (JWT + Float32 diff)
        let (st, jwt) = send_json(
            &app,
            Method::POST,
            "/api/tools/decode",
            tok,
            Some(json!({
                "mode": "jwt",
                "input": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyMSJ9.sig"
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(jwt["output_json"]["payload"]["sub"], "user1");

        let (st, fdiff) = send_json(
            &app,
            Method::POST,
            "/api/tools/decode",
            tok,
            Some(json!({
                "mode": "float32_diff",
                "input": "[1.0, 2.0, 3.0]",
                "compare_input": "[1.0, 2.5, 3.0]"
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(fdiff["output_json"]["identical"], false);
        assert_eq!(fdiff["output_json"]["mismatch_count"], 1);
    }

    #[tokio::test]
    async fn hydrates_header_artifacts_zstd_redaction_and_source_filtering() {
        let tmp = TempDir::new().expect("tempdir");
        let sessions_dir = tmp.path().join("sessions");
        let session_id = "s_hydrate_001";
        let session_dir = sessions_dir.join(session_id);
        fs::create_dir_all(&session_dir).expect("create session dir");

        fs::write(
            session_dir.join("session.json"),
            serde_json::to_vec_pretty(&json!({
                "id": session_id,
                "session_id_num": 99,
                "name": "hydration-test",
                "started_at_unix_ms": 1766728000000u64,
                "stopped_at_unix_ms": 1766728010000u64,
                "metadata_only": false,
                "quiet_mode": true,
                "capture_canvas_images": true,
                "category_mask": 8190
            }))
            .expect("session.json"),
        )
        .expect("write session.json");

        let full_url = "https://api.example.test/v1/media/detail/?device_platform=webapp&app_id=6383&author_id=42&session_token=secret_sess_tok_999&req_sig=XYZnontruncated1234567890abcdef";
        let req_headers_blob = serde_json::to_vec(&json!({
            "__url": full_url,
            "__method": "GET",
            "Authorization": "Bearer live-secret-bearer",
            "x-csrf-token": "csrf-val-777",
            "x-author": "public-author-header",
            "Cookie": "sessionid=abc123; client_id=def456"
        }))
        .expect("req headers json");
        let req_hdr_sha = write_blob(&session_dir, &req_headers_blob);

        let resp_headers_blob = serde_json::to_vec(&json!({
            "Content-Type": "application/json; charset=utf-8",
            "Content-Encoding": "zstd",
            "server": "cloudflare",
            "cf-ray": "99aa11bb-SIN",
            "set-cookie": "sid=cookie-secret-1; Path=/\ncsrftok=cookie-secret-2; Path=/"
        }))
        .expect("resp headers json");
        let resp_hdr_sha = write_blob(&session_dir, &resp_headers_blob);

        let resp_plain = serde_json::to_vec(&json!({
            "status_code": 0,
            "author": { "nickname": "Alice", "author_id": "u_42", "authority": "creator" },
            "keyboard": "us",
            "hotkey": "ctrl+k",
            "session_token": "secret-body-sess-token",
            "authorization": "Bearer body-auth-secret",
            "access_token": "acc-secret-1",
            "api_key": "k-secret-2",
            "session_id": "sess-secret-3",
            "req_sig": "sig_value_visible"
        }))
        .expect("resp plain json");
        let resp_zstd = zstd::encode_all(&resp_plain[..], 3).expect("zstd encode");
        let resp_body_sha = write_blob(&session_dir, &resp_zstd);

        let stack_blob = serde_json::to_vec(&json!({
            "frames": [
                {"function_name": "signRequest", "url": "https://cdn.example.test/signer.js", "line": 42, "column": 11},
                {"function_name": "dispatchFetch", "url": "https://cdn.example.test/app.js", "line": 88, "column": 3}
            ]
        }))
        .expect("stack json");
        let stack_sha = write_blob(&session_dir, &stack_blob);

        let page_js = b"function signRequest(){return!1;}";
        let page_js_sha = write_blob(&session_dir, page_js);
        let res_js = b"const internalRes = 1;";
        let res_js_sha = write_blob(&session_dir, res_js);
        let chrome_js = b"const internalChrome = 2;";
        let chrome_js_sha = write_blob(&session_dir, chrome_js);
        let ext_js = b"const internalExt = 3;";
        let ext_js_sha = write_blob(&session_dir, ext_js);
        let about_js = b"const internalAbout = 4;";
        let about_js_sha = write_blob(&session_dir, about_js);

        let manifest_entries = vec![
            ArtifactManifestEntry {
                schema: "foxtrace.artifact.v1".to_owned(),
                session_id: 99,
                artifact_id: 201,
                creator_event_id: 2,
                request_id: 11,
                kind: ArtifactKind::HttpRequestBody,
                sha256: req_hdr_sha.clone(),
                byte_length: req_headers_blob.len() as u64,
                blob_rel_path: format!("blobs/{}/{req_hdr_sha}.bin", &req_hdr_sha[..2]),
                deduplicated: false,
                metadata: None,
            },
            ArtifactManifestEntry {
                schema: "foxtrace.artifact.v1".to_owned(),
                session_id: 99,
                artifact_id: 202,
                creator_event_id: 3,
                request_id: 11,
                kind: ArtifactKind::HttpResponseBody,
                sha256: resp_hdr_sha.clone(),
                byte_length: resp_headers_blob.len() as u64,
                blob_rel_path: format!("blobs/{}/{resp_hdr_sha}.bin", &resp_hdr_sha[..2]),
                deduplicated: false,
                metadata: None,
            },
            ArtifactManifestEntry {
                schema: "foxtrace.artifact.v1".to_owned(),
                session_id: 99,
                artifact_id: 203,
                creator_event_id: 4,
                request_id: 11,
                kind: ArtifactKind::HttpResponseBody,
                sha256: resp_body_sha.clone(),
                byte_length: resp_zstd.len() as u64,
                blob_rel_path: format!("blobs/{}/{resp_body_sha}.bin", &resp_body_sha[..2]),
                deduplicated: false,
                metadata: None,
            },
            ArtifactManifestEntry {
                schema: "foxtrace.artifact.v1".to_owned(),
                session_id: 99,
                artifact_id: 204,
                creator_event_id: 5,
                request_id: 11,
                kind: ArtifactKind::Unknown,
                sha256: stack_sha.clone(),
                byte_length: stack_blob.len() as u64,
                blob_rel_path: format!("blobs/{}/{stack_sha}.bin", &stack_sha[..2]),
                deduplicated: false,
                metadata: Some(json!({ "kind": "request_initiator_stack" })),
            },
            ArtifactManifestEntry {
                schema: "foxtrace.artifact.v1".to_owned(),
                session_id: 99,
                artifact_id: 205,
                creator_event_id: 6,
                request_id: 0,
                kind: ArtifactKind::JavaScript,
                sha256: page_js_sha.clone(),
                byte_length: page_js.len() as u64,
                blob_rel_path: format!("blobs/{}/{page_js_sha}.bin", &page_js_sha[..2]),
                deduplicated: false,
                metadata: Some(json!({ "url": "https://cdn.example.test/bdms.js" })),
            },
            ArtifactManifestEntry {
                schema: "foxtrace.artifact.v1".to_owned(),
                session_id: 99,
                artifact_id: 206,
                creator_event_id: 7,
                request_id: 0,
                kind: ArtifactKind::JavaScript,
                sha256: res_js_sha.clone(),
                byte_length: res_js.len() as u64,
                blob_rel_path: format!("blobs/{}/{res_js_sha}.bin", &res_js_sha[..2]),
                deduplicated: false,
                metadata: Some(json!({ "url": "resource://gre/modules/App.sys.mjs" })),
            },
            ArtifactManifestEntry {
                schema: "foxtrace.artifact.v1".to_owned(),
                session_id: 99,
                artifact_id: 207,
                creator_event_id: 8,
                request_id: 0,
                kind: ArtifactKind::JavaScript,
                sha256: chrome_js_sha.clone(),
                byte_length: chrome_js.len() as u64,
                blob_rel_path: format!("blobs/{}/{chrome_js_sha}.bin", &chrome_js_sha[..2]),
                deduplicated: false,
                metadata: Some(json!({ "url": "chrome://browser/content/browser.js" })),
            },
            ArtifactManifestEntry {
                schema: "foxtrace.artifact.v1".to_owned(),
                session_id: 99,
                artifact_id: 208,
                creator_event_id: 9,
                request_id: 0,
                kind: ArtifactKind::JavaScript,
                sha256: ext_js_sha.clone(),
                byte_length: ext_js.len() as u64,
                blob_rel_path: format!("blobs/{}/{ext_js_sha}.bin", &ext_js_sha[..2]),
                deduplicated: false,
                metadata: Some(json!({ "url": "moz-extension://1234/content.js" })),
            },
            ArtifactManifestEntry {
                schema: "foxtrace.artifact.v1".to_owned(),
                session_id: 99,
                artifact_id: 209,
                creator_event_id: 10,
                request_id: 0,
                kind: ArtifactKind::JavaScript,
                sha256: about_js_sha.clone(),
                byte_length: about_js.len() as u64,
                blob_rel_path: format!("blobs/{}/{about_js_sha}.bin", &about_js_sha[..2]),
                deduplicated: false,
                metadata: Some(json!({ "url": "about:blank" })),
            },
        ];
        let mut manifest_buf = String::new();
        for entry in manifest_entries {
            manifest_buf.push_str(&serde_json::to_string(&entry).expect("manifest json"));
            manifest_buf.push('\n');
        }
        fs::write(session_dir.join("manifest.jsonl"), manifest_buf).expect("write manifest");

        // Simulate 128-byte truncated inline payloads on RequestInitiated/Headers/Stack.
        let mut ev1 = base_event(
            1,
            EventCategory::Network,
            EventType::RequestInitiated,
            Some(r#"{"method":"GET","url":"https://api.example.test/v1/media/detail/?device_platform=web"#),
        );
        ev1.request_id = 11;
        ev1.flags = EventFlags::PAYLOAD_TRUNCATED;

        let mut ev2 = base_event(
            2,
            EventCategory::Network,
            EventType::RequestHeaders,
            Some(r#"{"Authorization":"Bearer live-secret-bea"#),
        );
        ev2.request_id = 11;
        ev2.artifact_id = 201;
        ev2.flags = EventFlags::PAYLOAD_TRUNCATED;

        let mut ev3 = base_event(
            3,
            EventCategory::Network,
            EventType::ResponseHeaders,
            Some(r#"{"Content-Type":"application/json; charset=utf-8","Content-Enco"#),
        );
        ev3.request_id = 11;
        ev3.artifact_id = 202;
        ev3.status_code = 200;
        ev3.flags = EventFlags::PAYLOAD_TRUNCATED;

        let mut ev4 = base_event(4, EventCategory::Network, EventType::ResponseBody, None);
        ev4.request_id = 11;
        ev4.artifact_id = 203;
        ev4.encoded_data_length = resp_zstd.len() as i64;
        ev4.decoded_body_length = resp_plain.len() as i64;

        let mut ev5 = base_event(
            5,
            EventCategory::Network,
            EventType::RequestInitiatorStack,
            Some(r#"[{"function_name":"signRequest","url":"https://cdn.example"#),
        );
        ev5.request_id = 11;
        ev5.artifact_id = 204;
        ev5.flags = EventFlags::PAYLOAD_TRUNCATED;

        let mut ev6 = base_event(6, EventCategory::Network, EventType::RequestCompleted, None);
        ev6.request_id = 11;
        ev6.status_code = 200;

        let mut events_buf = String::new();
        for ev in [ev1, ev2, ev3, ev4, ev5, ev6] {
            events_buf.push_str(&serde_json::to_string(&ev).expect("ev json"));
            events_buf.push('\n');
        }
        fs::write(session_dir.join("events.jsonl"), events_buf).expect("write events");

        let supervisor = SessionSupervisor::new(SupervisorConfig {
            sessions_dir: sessions_dir.clone(),
            bin_dir: tmp.path().join("bin"),
            browser_exe: tmp.path().join("bin").join("foxtrace.exe"),
        });
        let state = Arc::new(AppState {
            sessions_dir,
            bearer_token: "test-bearer-token-hydrate-0123456789".to_owned(),
            supervisor,
            deob_exe: None,
            backend_rules: load_rules(None).expect("load builtin rules"),
        });
        let app = build_router(Arc::clone(&state));
        let tok = Some(state.bearer_token.as_str());

        // 1. query_traffic hydrates __url, path, and content_type from artifacts
        let (st, traffic) = send_json(
            &app,
            Method::GET,
            &format!("/api/sessions/{session_id}/traffic?search=req_sig"),
            tok,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(traffic["total"], 1);
        assert_eq!(traffic["items"][0]["url"], full_url);
        assert_eq!(traffic["items"][0]["path"], "/v1/media/detail/");
        assert_eq!(
            traffic["items"][0]["content_type"],
            "application/json; charset=utf-8"
        );

        // 2. get_request_detail hydrates zstd body, omits __url/__method headers, and redacts safely
        let (st, detail) = send_json(
            &app,
            Method::GET,
            &format!("/api/sessions/{session_id}/traffic/11?redacted=true"),
            tok,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let req_hdrs = detail["request_headers"].as_array().expect("req headers");
        assert!(!req_hdrs.iter().any(|h| h["name"] == "__url" || h["name"] == "__method"));
        assert_eq!(
            req_hdrs
                .iter()
                .find(|h| h["name"] == "Authorization")
                .expect("Authorization")["value"],
            "[REDACTED]"
        );
        assert_eq!(
            req_hdrs
                .iter()
                .find(|h| h["name"] == "x-csrf-token")
                .expect("csrf")["value"],
            "[REDACTED]"
        );
        assert_eq!(
            req_hdrs
                .iter()
                .find(|h| h["name"] == "x-author")
                .expect("x-author")["value"],
            "public-author-header"
        );

        let summary_url = detail["summary"]["url"].as_str().expect("url");
        assert!(summary_url.contains("author_id=42"));
        assert!(summary_url.contains("session_token=[REDACTED]"));
        assert!(summary_url.contains("req_sig=XYZnontruncated1234567890abcdef"));
        assert!(!summary_url.contains("secret_sess_tok_999"));

        let body_text = detail["response_body"]["preview_utf8"]
            .as_str()
            .expect("zstd decoded body");
        let body_json: Value = serde_json::from_str(body_text).expect("decoded body json");
        assert_eq!(body_json["author"]["nickname"], "Alice");
        assert_eq!(body_json["author"]["author_id"], "u_42");
        assert_eq!(body_json["author"]["authority"], "creator");
        assert_eq!(body_json["keyboard"], "us");
        assert_eq!(body_json["hotkey"], "ctrl+k");
        assert_eq!(body_json["req_sig"], "sig_value_visible");
        assert_eq!(body_json["session_token"], "[REDACTED]");
        assert_eq!(body_json["authorization"], "[REDACTED]");
        assert_eq!(body_json["access_token"], "[REDACTED]");
        assert_eq!(body_json["api_key"], "[REDACTED]");
        assert_eq!(body_json["session_id"], "[REDACTED]");

        // Hydrated initiator_stack has both frames
        let stack = detail["initiator_stack"].as_array().expect("stack");
        assert_eq!(stack.len(), 2);
        assert_eq!(stack[0]["function_name"], "signRequest");
        assert_eq!(stack[1]["function_name"], "dispatchFetch");

        // 3. backend_detect sees hydrated response headers (cloudflare) & full routes
        let (st, det) = send_json(
            &app,
            Method::GET,
            &format!("/api/sessions/{session_id}/backend"),
            tok,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert!(
            det["detections"]
                .as_array()
                .expect("detections")
                .iter()
                .any(|d| d["rule_id"] == "cdn-cloudflare")
        );

        // 4. list_sources excludes internal schemes by default and includes with include_internal=true
        let (st, srcs_default) = send_json(
            &app,
            Method::GET,
            &format!("/api/sessions/{session_id}/sources"),
            tok,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(srcs_default["total"], 1);
        assert_eq!(srcs_default["items"][0]["sha256"], page_js_sha);

        let (st, srcs_all) = send_json(
            &app,
            Method::GET,
            &format!("/api/sessions/{session_id}/sources?include_internal=true"),
            tok,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(srcs_all["total"], 5);
    }

    #[test]
    fn redaction_boundaries_zstd_cap_and_browser_launch_args() {
        // Benign words containing auth/key must NOT be redacted
        assert!(!is_sensitive_key("author"));
        assert!(!is_sensitive_key("authority"));
        assert!(!is_sensitive_key("author_id"));
        assert!(!is_sensitive_key("authorInfo"));
        assert!(!is_sensitive_key("keyboard"));
        assert!(!is_sensitive_key("hotkey"));
        assert!(!is_sensitive_key("req_sig"));
        assert!(!is_sensitive_header("X-Author"));

        // Real secrets must be redacted
        assert!(is_sensitive_key("authorization"));
        assert!(is_sensitive_key("auth"));
        assert!(is_sensitive_key("auth_token"));
        assert!(is_sensitive_key("session_token"));
        assert!(is_sensitive_key("x-csrf-token"));
        assert!(is_sensitive_key("access_token"));
        assert!(is_sensitive_key("refresh_token"));
        assert!(is_sensitive_key("id_token"));
        assert!(is_sensitive_key("api_key"));
        assert!(is_sensitive_key("apikey"));
        assert!(is_sensitive_key("session_id"));
        assert!(is_sensitive_key("sessionid"));
        assert!(is_sensitive_key("private_key"));
        assert!(is_sensitive_key("password"));
        assert!(is_sensitive_key("passwd"));
        assert!(is_sensitive_key("secret"));
        assert!(is_sensitive_header("Authorization"));
        assert!(is_sensitive_header("X-Csrf-Token"));
        assert!(is_sensitive_header("Cookie"));
        assert!(is_sensitive_header("Set-Cookie"));

        // zstd bounded decompression rejects > 2 MiB zip-bomb payloads
        let bomb_plain = vec![b'A'; (2 * 1024 * 1024) + 1024];
        let bomb_zstd = zstd::encode_all(&bomb_plain[..], 3).expect("encode zstd bomb");
        assert!(decompress_bounded(&bomb_zstd, "zstd").is_none());

        let small_zstd = zstd::encode_all(&b"{\"ok\":true}"[..], 3).expect("encode zstd");
        assert_eq!(
            decompress_bounded(&small_zstd, "zstd").as_deref(),
            Some(&b"{\"ok\":true}"[..])
        );

        // Session isolation args (-wait-for-browser keeps launcher alive for clean shutdown) & 6s drain
        let profile = Path::new(r"C:\foxtrace-test\sessions\s_1\profile");
        let args = build_browser_launch_args(profile, Some("https://app.example.test"));
        let strs: Vec<String> = args
            .into_iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            strs,
            vec![
                "-wait-for-browser",
                "-profile",
                r"C:\foxtrace-test\sessions\s_1\profile",
                "-no-remote",
                "https://app.example.test"
            ]
        );
        assert_eq!(BROWSER_GRACEFUL_SHUTDOWN_MS, 6_000);
    }

    #[test]
    fn vm_dispatch_aliases_and_internal_source_url_filters() {
        // 1. Live SpiderMonkey Wasm dispatch payloads from s_1798275624385_6d06171d
        let tmp = TempDir::new().expect("tempdir");
        let sdir = tmp.path().join("s_vm_live");
        fs::create_dir_all(&sdir).expect("mkdir");
        fs::write(
            sdir.join("session.json"),
            serde_json::to_vec(&json!({
                "id": "s_vm_live",
                "session_id_num": 77,
                "wasm_dispatch": true
            }))
            .expect("session.json"),
        )
        .expect("write session.json");

        let mut ev_br = base_event(
            88,
            EventCategory::Vm,
            EventType::WasmDispatchObservation,
            Some(r#"{"module_hash":"7db7b0f0a2db4177dec56f4d3e35a0aca543d3ff27950e126f9a40d7256cfe13","func_index":4,"arm_selector":0}"#),
        );
        ev_br.invocation_id = 21;
        let mut ev_ci = base_event(
            89,
            EventCategory::Vm,
            EventType::WasmDispatchObservation,
            Some(r#"{"module_hash":"7db7b0f0a2db4177dec56f4d3e35a0aca543d3ff27950e126f9a40d7256cfe13","slot_index":0,"callee_func_index":0}"#),
        );
        ev_ci.invocation_id = 21;
        let mut ev_ci_slot_only = base_event(
            90,
            EventCategory::Vm,
            EventType::WasmDispatchObservation,
            Some(r#"{"module_hash":"7db7b0f0a2db4177dec56f4d3e35a0aca543d3ff27950e126f9a40d7256cfe13","slot_index":1}"#),
        );
        ev_ci_slot_only.invocation_id = 21;
        let mut ev_trap = base_event(
            91,
            EventCategory::Vm,
            EventType::WasmExecutionOutcome,
            Some(r#"{"module_hash":"7db7b0f0a2db4177dec56f4d3e35a0aca543d3ff27950e126f9a40d7256cfe13","trap":"unreachable"}"#),
        );
        ev_trap.invocation_id = 21;
        let mut ev_js = base_event(
            92,
            EventCategory::Vm,
            EventType::JsDispatchObservation,
            Some(r#"{"script_url":"http://127.0.0.1/vm_signer.js","bytecode_offset":42}"#),
        );
        ev_js.invocation_id = 21;

        let ev_lines = [ev_br, ev_ci, ev_ci_slot_only, ev_trap, ev_js]
            .iter()
            .map(|e| serde_json::to_string(e).expect("json"))
            .collect::<Vec<_>>()
            .join("\n");
        fs::write(sdir.join("events.jsonl"), ev_lines).expect("write events");

        let br_alias = query_vm(
            &sdir,
            "s_vm_live",
            &VmQuery {
                dispatch_kind: Some("wasm_br_table".to_owned()),
                ..VmQuery::default()
            },
        )
        .expect("query wasm_br_table");
        assert_eq!(br_alias.total, 1);
        assert_eq!(br_alias.observations[0].arm_selector, Some(0));

        let br_short = query_vm(
            &sdir,
            "s_vm_live",
            &VmQuery {
                dispatch_kind: Some("br_table".to_owned()),
                ..VmQuery::default()
            },
        )
        .expect("query br_table");
        assert_eq!(br_short.total, 1);

        let ci_alias = query_vm(
            &sdir,
            "s_vm_live",
            &VmQuery {
                dispatch_kind: Some("wasm_call_indirect".to_owned()),
                ..VmQuery::default()
            },
        )
        .expect("query wasm_call_indirect");
        assert_eq!(ci_alias.total, 2);

        let ci_short = query_vm(
            &sdir,
            "s_vm_live",
            &VmQuery {
                dispatch_kind: Some("call_indirect".to_owned()),
                ..VmQuery::default()
            },
        )
        .expect("query call_indirect");
        assert_eq!(ci_short.total, 2);

        let trap_res = query_vm(
            &sdir,
            "s_vm_live",
            &VmQuery {
                dispatch_kind: Some("wasm_trap".to_owned()),
                ..VmQuery::default()
            },
        )
        .expect("query wasm_trap");
        assert_eq!(trap_res.total, 1);

        let js_res = query_vm(
            &sdir,
            "s_vm_live",
            &VmQuery {
                dispatch_kind: Some("js_dispatch".to_owned()),
                ..VmQuery::default()
            },
        )
        .expect("query js_dispatch");
        assert_eq!(js_res.total, 1);

        // 2. Browser-internal source URL filter (incl. moz-src://, builtin-addons/, browser/chrome/)
        assert!(is_browser_internal_source_url("moz-src:///toolkit/actors/UAWidgetsChild.sys.mjs"));
        assert!(is_browser_internal_source_url(
            "file:///C:/foxtrace-test/dist/foxtrace-win64/browser/chrome/browser/builtin-addons/webcompat/experiment-apis/aboutConfigPrefs.js"
        ));
        assert!(is_browser_internal_source_url("file:///C:/app/browser/chrome/devtools/init.js"));
        assert!(is_browser_internal_source_url("resource://gre/modules/Timer.sys.mjs"));
        assert!(is_browser_internal_source_url("chrome://global/content/elements/videocontrols.js"));
        assert!(is_browser_internal_source_url("moz-extension://9a310967/run.js"));
        assert!(is_browser_internal_source_url("about:blank"));
        assert!(!is_browser_internal_source_url("http://127.0.0.1:55982/static/vm_signer.js"));
        assert!(!is_browser_internal_source_url("https://app.example.test/app.js"));
        assert!(!is_browser_internal_source_url("file:///C:/dev/project/demo.js"));
    }

    #[test]
    fn m6_coalesces_orphan_high_id_requests_and_drops_truncated_stack_tail() {
        let tmp = TempDir::new().expect("tempdir");
        let sdir = tmp.path().join("s_m6_coalesce");
        fs::create_dir_all(&sdir).expect("mkdir");
        fs::write(
            sdir.join("session.json"),
            serde_json::to_vec(&json!({
                "id": "s_m6_coalesce",
                "session_id_num": 601,
                "wasm_dispatch": true
            }))
            .expect("session json"),
        )
        .expect("write session.json");

        let high_id: u64 = (1u64 << 32) | 42;
        let low_id: u64 = 77;
        let high_prefix_id: u64 = (1u64 << 32) | 43;
        let low_prefix_id: u64 = 78;
        let unrelated_low_id: u64 = 79;

        let exact_url = "https://api.example.test/v2/items/list?cursor=1";
        let long_url = "https://api.example.test/v2/streaming/telemetry/events/batch?device=bench&session_group=alpha_0123456789&sig=full_token_xyz";
        let long_url_prefix = &long_url[..82];

        let req_hdrs = serde_json::to_vec(&json!({
            "__url": long_url,
            "__method": "POST",
            "x-client": "bench"
        }))
        .expect("req hdrs");
        let req_hdr_sha = write_blob(&sdir, &req_hdrs);
        let resp_body = br#"{"status":"ok","items":[1,2,3]}"#;
        let resp_body_sha = write_blob(&sdir, resp_body);

        let manifest = [
            ArtifactManifestEntry {
                schema: "foxtrace.artifact.v1".to_owned(),
                session_id: 601,
                artifact_id: 501,
                creator_event_id: 4,
                request_id: low_id,
                kind: ArtifactKind::HttpResponseBody,
                sha256: resp_body_sha.clone(),
                byte_length: resp_body.len() as u64,
                blob_rel_path: format!("blobs/{}/{resp_body_sha}.bin", &resp_body_sha[..2]),
                deduplicated: false,
                metadata: None,
            },
            ArtifactManifestEntry {
                schema: "foxtrace.artifact.v1".to_owned(),
                session_id: 601,
                artifact_id: 502,
                creator_event_id: 11,
                request_id: low_prefix_id,
                kind: ArtifactKind::HttpRequestBody,
                sha256: req_hdr_sha.clone(),
                byte_length: req_hdrs.len() as u64,
                blob_rel_path: format!("blobs/{}/{req_hdr_sha}.bin", &req_hdr_sha[..2]),
                deduplicated: false,
                metadata: None,
            },
        ];
        let manifest_text = manifest
            .iter()
            .map(|e| serde_json::to_string(e).expect("json"))
            .collect::<Vec<_>>()
            .join("\n");
        fs::write(sdir.join("manifest.jsonl"), manifest_text).expect("write manifest");

        // Pair 1: exact URL orphan high-ID + replacement low-ID within 500ms + truncated stack tail
        let mut e1 = base_event(
            1,
            EventCategory::Network,
            EventType::RequestInitiated,
            Some(&format!(r#"{{"method":"GET","url":"{exact_url}"}}"#)),
        );
        e1.request_id = high_id;
        e1.tab_id = 3;
        e1.invocation_id = 505;
        e1.monotonic_time_ns = 1_000_000_000;

        let mut e2 = base_event(
            2,
            EventCategory::Network,
            EventType::RequestInitiatorStack,
            Some("signReq@https://cdn.example.test/app.js:12:4\nval"),
        );
        e2.request_id = high_id;
        e2.tab_id = 3;
        e2.flags = EventFlags::PAYLOAD_TRUNCATED;
        e2.monotonic_time_ns = 1_001_000_000;

        let mut e3 = base_event(
            3,
            EventCategory::Network,
            EventType::RequestInitiated,
            Some(&format!(r#"{{"method":"GET","url":"{exact_url}"}}"#)),
        );
        e3.request_id = low_id;
        e3.tab_id = 0;
        e3.monotonic_time_ns = 1_120_000_000;

        let mut e4 = base_event(
            4,
            EventCategory::Network,
            EventType::ResponseHeaders,
            Some(r#"{"Content-Type":"application/json"}"#),
        );
        e4.request_id = low_id;
        e4.tab_id = 0;
        e4.status_code = 200;
        e4.monotonic_time_ns = 1_180_000_000;

        let mut e5 = base_event(5, EventCategory::Network, EventType::ResponseBody, None);
        e5.request_id = low_id;
        e5.tab_id = 0;
        e5.artifact_id = 501;
        e5.decoded_body_length = resp_body.len() as i64;
        e5.monotonic_time_ns = 1_185_000_000;

        let mut e6 = base_event(6, EventCategory::Network, EventType::RequestCompleted, None);
        e6.request_id = low_id;
        e6.tab_id = 0;
        e6.status_code = 200;
        e6.monotonic_time_ns = 1_190_000_000;

        let mut e7 = base_event(
            7,
            EventCategory::Vm,
            EventType::JsDispatchObservation,
            Some(r#"{"script_url":"https://cdn.example.test/app.js","bytecode_offset":18}"#),
        );
        e7.invocation_id = 505;
        e7.request_id = low_id;
        e7.tab_id = 3;
        e7.monotonic_time_ns = 1_005_000_000;

        // Pair 2: >=64-char HTTP prefix match (truncated high-ID URL <-> hydrated low-ID URL)
        let mut e8 = base_event(
            8,
            EventCategory::Network,
            EventType::RequestInitiated,
            Some(&format!(r#"{{"method":"POST","url":"{long_url_prefix}"#)),
        );
        e8.request_id = high_prefix_id;
        e8.tab_id = 3;
        e8.flags = EventFlags::PAYLOAD_TRUNCATED;
        e8.monotonic_time_ns = 2_000_000_000;

        let mut e9 = base_event(
            9,
            EventCategory::Network,
            EventType::RequestInitiated,
            Some(&format!(r#"{{"method":"POST","url":"{long_url_prefix}"#)),
        );
        e9.request_id = low_prefix_id;
        e9.tab_id = 0;
        e9.flags = EventFlags::PAYLOAD_TRUNCATED;
        e9.monotonic_time_ns = 2_050_000_000;

        let mut e10 = base_event(10, EventCategory::Network, EventType::RequestHeaders, None);
        e10.request_id = low_prefix_id;
        e10.tab_id = 0;
        e10.artifact_id = 502;
        e10.monotonic_time_ns = 2_055_000_000;

        let mut e11 = base_event(11, EventCategory::Network, EventType::RequestCompleted, None);
        e11.request_id = low_prefix_id;
        e11.tab_id = 0;
        e11.status_code = 204;
        e11.monotonic_time_ns = 2_090_000_000;

        // Unrelated request on exact_url > 10 seconds later must NOT merge
        let mut e12 = base_event(
            12,
            EventCategory::Network,
            EventType::RequestInitiated,
            Some(&format!(r#"{{"method":"GET","url":"{exact_url}"}}"#)),
        );
        e12.request_id = unrelated_low_id;
        e12.tab_id = 0;
        e12.monotonic_time_ns = 15_000_000_000;

        let mut e13 = base_event(13, EventCategory::Network, EventType::RequestCompleted, None);
        e13.request_id = unrelated_low_id;
        e13.tab_id = 0;
        e13.status_code = 200;
        e13.monotonic_time_ns = 15_100_000_000;

        let ev_lines = [e1, e2, e3, e4, e5, e6, e7, e8, e9, e10, e11, e12, e13]
            .iter()
            .map(|e| serde_json::to_string(e).expect("ev json"))
            .collect::<Vec<_>>()
            .join("\n");
        fs::write(sdir.join("events.jsonl"), ev_lines).expect("write events");

        // 1. Traffic query shows 3 requests (2 coalesced high-IDs + 1 unrelated late low-ID)
        let traffic = query_traffic(&sdir, &TrafficQuery::default()).expect("query_traffic");
        assert_eq!(traffic.total, 3);
        let item1 = traffic
            .items
            .iter()
            .find(|r| r.request_id == high_id)
            .expect("coalesced high_id");
        assert_eq!(item1.status_code, 200);
        assert_eq!(item1.tab_id, 3);
        assert_eq!(item1.invocation_id, 505);
        assert!(item1.has_response_body);
        assert!(!traffic.items.iter().any(|r| r.request_id == low_id));
        assert!(!traffic.items.iter().any(|r| r.request_id == low_prefix_id));

        let item2 = traffic
            .items
            .iter()
            .find(|r| r.request_id == high_prefix_id)
            .expect("coalesced prefix high_id");
        assert_eq!(item2.status_code, 204);
        assert_eq!(item2.url, long_url);

        assert!(traffic.items.iter().any(|r| r.request_id == unrelated_low_id));

        // 2. get_request_detail resolves aliased low_id transparently & drops truncated tail frame `val`
        let detail_high = get_request_detail(&sdir, high_id, true).expect("detail high");
        let detail_low = get_request_detail(&sdir, low_id, true).expect("detail aliased low");
        assert_eq!(detail_low.summary.request_id, high_id);
        assert_eq!(detail_high.initiator_stack.len(), 1);
        assert_eq!(detail_high.initiator_stack[0].function_name, "signReq");
        let body_json: Value = serde_json::from_str(
            detail_low
                .response_body
                .as_ref()
                .and_then(|b| b.preview_utf8.as_deref())
                .expect("coalesced response body preview"),
        )
        .expect("valid json preview");
        assert_eq!(body_json, json!({ "status": "ok", "items": [1, 2, 3] }));

        // 3. trace_request_lineage resolves both high_id and aliased low_id
        let lineage_low = trace_request_lineage(&sdir, low_id).expect("lineage via low alias");
        assert_eq!(lineage_low.request_id, high_id);
        assert_eq!(lineage_low.stack.len(), 1);
        assert_eq!(lineage_low.invocation_id, 505);
        assert_eq!(lineage_low.vm_event_seqs, vec![7]);

        // 4. build_flow_graph has no orphaned low_id request nodes
        let graph = build_flow_graph(&sdir).expect("flow graph");
        assert!(graph.nodes.iter().any(|n| n.id == format!("req:{high_id}")));
        assert!(!graph.nodes.iter().any(|n| n.id == format!("req:{low_id}")));

        // 5. query_vm maps linked_request_ids through alias map to canonical high_id
        let vm = query_vm(&sdir, "s_m6_coalesce", &VmQuery::default()).expect("query_vm");
        assert_eq!(vm.observations.len(), 1);
        assert_eq!(vm.observations[0].linked_request_ids, vec![high_id]);
    }

    #[test]
    fn m6_response_body_mime_metadata_does_not_pollute_preview() {
        let tmp = TempDir::new().expect("tempdir");
        let sdir = tmp.path().join("s_m6_mime");
        fs::create_dir_all(&sdir).expect("mkdir");

        // Request 10: bare MIME string with artifact_id=0
        let mut r1_init = base_event(
            1,
            EventCategory::Network,
            EventType::RequestInitiated,
            Some(r#"{"method":"GET","url":"https://api.example.test/a"}"#),
        );
        r1_init.request_id = 10;
        let mut r1_body = base_event(
            2,
            EventCategory::Network,
            EventType::ResponseBody,
            Some("application/json"),
        );
        r1_body.request_id = 10;
        r1_body.decoded_body_length = 4096;

        // Request 11: structured JSON {"content_type":"..."} with artifact_id=0
        let mut r2_init = base_event(
            3,
            EventCategory::Network,
            EventType::RequestInitiated,
            Some(r#"{"method":"GET","url":"https://api.example.test/b"}"#),
        );
        r2_init.request_id = 11;
        let mut r2_body = base_event(
            4,
            EventCategory::Network,
            EventType::ResponseBody,
            Some(r#"{"content_type":"text/plain; charset=utf-8"}"#),
        );
        r2_body.request_id = 11;
        r2_body.decoded_body_length = 2048;

        // Request 12: actual inline body payload (not MIME metadata)
        let mut r3_init = base_event(
            5,
            EventCategory::Network,
            EventType::RequestInitiated,
            Some(r#"{"method":"GET","url":"https://api.example.test/c"}"#),
        );
        r3_init.request_id = 12;
        let mut r3_body = base_event(
            6,
            EventCategory::Network,
            EventType::ResponseBody,
            Some("hello-inline"),
        );
        r3_body.request_id = 12;
        r3_body.decoded_body_length = 12;

        let ev_lines = [r1_init, r1_body, r2_init, r2_body, r3_init, r3_body]
            .iter()
            .map(|e| serde_json::to_string(e).expect("json"))
            .collect::<Vec<_>>()
            .join("\n");
        fs::write(sdir.join("events.jsonl"), ev_lines).expect("write events");

        let d1 = get_request_detail(&sdir, 10, true).expect("detail 10");
        assert_eq!(d1.summary.content_type, "application/json");
        let b1 = d1.response_body.expect("missing body metadata placeholder");
        assert_eq!(b1.artifact_id, 0);
        assert_eq!(b1.byte_length, 4096);
        assert_eq!(b1.preview_utf8, None);
        assert_eq!(b1.preview_hex, None);
        assert!(b1.truncated);

        let d2 = get_request_detail(&sdir, 11, true).expect("detail 11");
        assert_eq!(d2.summary.content_type, "text/plain; charset=utf-8");
        let b2 = d2.response_body.expect("missing body metadata placeholder");
        assert_eq!(b2.artifact_id, 0);
        assert_eq!(b2.byte_length, 2048);
        assert_eq!(b2.preview_utf8, None);
        assert_eq!(b2.preview_hex, None);
        assert!(b2.truncated);

        let d3 = get_request_detail(&sdir, 12, true).expect("detail 12");
        let b3 = d3.response_body.expect("inline body");
        assert_eq!(b3.preview_utf8.as_deref(), Some("hello-inline"));
        assert!(!b3.truncated);
    }

    #[test]
    fn m6_vm_hydration_internal_filtering_and_strict_invocation_filters() {
        let tmp = TempDir::new().expect("tempdir");
        let sdir = tmp.path().join("s_m6_vm");
        fs::create_dir_all(&sdir).expect("mkdir");
        fs::write(
            sdir.join("session.json"),
            serde_json::to_vec(&json!({
                "id": "s_m6_vm",
                "session_id_num": 602,
                "wasm_dispatch": true
            }))
            .expect("session json"),
        )
        .expect("write session");

        let full_interned_url = "https://cdn.example.test/assets/deep/nested/v1/worker-signer-bundle-0123456789abcdef0123456789.js";
        let interned_blob = serde_json::to_vec(&json!({
            "kind": "script_url",
            "url": full_interned_url
        }))
        .expect("interned blob");
        let interned_sha = write_blob(&sdir, &interned_blob);

        let full_manifest_url = "https://cdn.example.test/static/bundles/app-runtime-loader-chunk-abcdef0123456789abcdef0123456789.js";
        let manifest_js = b"function runLoader() { return 1; }";
        let manifest_js_sha = write_blob(&sdir, manifest_js);

        let manifest = [
            ArtifactManifestEntry {
                schema: "foxtrace.artifact.v1".to_owned(),
                session_id: 602,
                artifact_id: 801,
                creator_event_id: 1,
                request_id: 0,
                kind: ArtifactKind::Unknown,
                sha256: interned_sha.clone(),
                byte_length: interned_blob.len() as u64,
                blob_rel_path: format!("blobs/{}/{interned_sha}.bin", &interned_sha[..2]),
                deduplicated: false,
                metadata: Some(json!({ "kind": "script_url" })),
            },
            ArtifactManifestEntry {
                schema: "foxtrace.artifact.v1".to_owned(),
                session_id: 602,
                artifact_id: 802,
                creator_event_id: 2,
                request_id: 0,
                kind: ArtifactKind::JavaScript,
                sha256: manifest_js_sha.clone(),
                byte_length: manifest_js.len() as u64,
                blob_rel_path: format!("blobs/{}/{manifest_js_sha}.bin", &manifest_js_sha[..2]),
                deduplicated: false,
                metadata: Some(json!({ "url": full_manifest_url })),
            },
        ];
        fs::write(
            sdir.join("manifest.jsonl"),
            manifest
                .iter()
                .map(|e| serde_json::to_string(e).expect("json"))
                .collect::<Vec<_>>()
                .join("\n"),
        )
        .expect("write manifest");

        // Inv 10 (tab 1): interned long URL + js_dispatch
        let mut e1 = base_event(
            1,
            EventCategory::Vm,
            EventType::JsInvocationStart,
            Some(&format!(r#"{{"script_url":"{}"}}"#, &full_interned_url[..86])),
        );
        e1.invocation_id = 10;
        e1.tab_id = 1;
        e1.artifact_id = 801;
        let mut e2 = base_event(
            2,
            EventCategory::Vm,
            EventType::JsDispatchObservation,
            Some(&format!(r#"{{"script_url":"{}","bytecode_offset":4}}"#, &full_interned_url[..86])),
        );
        e2.invocation_id = 10;
        e2.tab_id = 1;
        e2.artifact_id = 801;

        // Inv 11 (tab 2): truncated 88-char prefix matching manifest URL + wasm br_table
        let trunc_prefix = &full_manifest_url[..88];
        let mut e3 = base_event(
            3,
            EventCategory::Vm,
            EventType::JsInvocationStart,
            Some(&format!(r#"{{"script_url":"{trunc_prefix}"#)),
        );
        e3.invocation_id = 11;
        e3.tab_id = 2;
        e3.flags = EventFlags::PAYLOAD_TRUNCATED;
        let mut e4 = base_event(
            4,
            EventCategory::Vm,
            EventType::WasmDispatchObservation,
            Some(r#"{"module_hash":"aaaa1111bbbb2222","func_index":2,"arm_selector":3}"#),
        );
        e4.invocation_id = 11;
        e4.tab_id = 2;

        // Inv 12 (tab 1): internal self-hosted & resource:// must be excluded by default
        let mut e5 = base_event(
            5,
            EventCategory::Vm,
            EventType::JsInvocationStart,
            Some(r#"{"script_url":"self-hosted"}"#),
        );
        e5.invocation_id = 12;
        e5.tab_id = 1;
        let mut e6 = base_event(
            6,
            EventCategory::Vm,
            EventType::JsDispatchObservation,
            Some(r#"{"script_url":"resource://gre/modules/App.sys.mjs","bytecode_offset":9}"#),
        );
        e6.invocation_id = 12;
        e6.tab_id = 1;

        fs::write(
            sdir.join("events.jsonl"),
            [e1, e2, e3, e4, e5, e6]
                .iter()
                .map(|e| serde_json::to_string(e).expect("json"))
                .collect::<Vec<_>>()
                .join("\n"),
        )
        .expect("write events");

        // Default: include_internal=false excludes inv 12 and hydrates inv 10 & 11 URLs
        let res_default = query_vm(&sdir, "s_m6_vm", &VmQuery::default()).expect("default vm");
        assert_eq!(res_default.total, 4);
        assert_eq!(res_default.total_invocations, 2);
        assert_eq!(res_default.invocations.len(), 2);
        let inv10 = res_default
            .invocations
            .iter()
            .find(|i| i.invocation_id == 10)
            .expect("inv 10");
        assert_eq!(inv10.script_urls, vec![full_interned_url.to_owned()]);
        let inv11 = res_default
            .invocations
            .iter()
            .find(|i| i.invocation_id == 11)
            .expect("inv 11");
        assert_eq!(inv11.script_urls, vec![full_manifest_url.to_owned()]);

        // include_internal=true surfaces inv 12
        let res_all = query_vm(
            &sdir,
            "s_m6_vm",
            &VmQuery {
                include_internal: true,
                ..VmQuery::default()
            },
        )
        .expect("all vm");
        assert_eq!(res_all.total, 6);
        assert_eq!(res_all.total_invocations, 3);

        // Strict invocation filtering by tab_id, module_hash, dispatch_kind, and limit cap
        let by_tab = query_vm(
            &sdir,
            "s_m6_vm",
            &VmQuery {
                tab_id: Some(2),
                ..VmQuery::default()
            },
        )
        .expect("tab 2");
        assert_eq!(by_tab.total_invocations, 1);
        assert_eq!(by_tab.invocations[0].invocation_id, 11);

        let by_mod = query_vm(
            &sdir,
            "s_m6_vm",
            &VmQuery {
                module_hash: Some("aaaa1111bbbb2222".to_owned()),
                ..VmQuery::default()
            },
        )
        .expect("module_hash");
        assert_eq!(by_mod.total_invocations, 1);
        assert_eq!(by_mod.invocations[0].invocation_id, 11);

        let by_kind = query_vm(
            &sdir,
            "s_m6_vm",
            &VmQuery {
                dispatch_kind: Some("js_dispatch".to_owned()),
                ..VmQuery::default()
            },
        )
        .expect("js_dispatch");
        assert_eq!(by_kind.total_invocations, 1);
        assert_eq!(by_kind.invocations[0].invocation_id, 10);

        let capped = query_vm(
            &sdir,
            "s_m6_vm",
            &VmQuery {
                limit: Some(1),
                ..VmQuery::default()
            },
        )
        .expect("capped");
        assert_eq!(capped.total_invocations, 2);
        assert_eq!(capped.invocations.len(), 1);
    }

    #[test]
    fn m6_fingerprints_script_attribution_and_canvas_creator_backfill() {
        let tmp = TempDir::new().expect("tempdir");
        let sdir = tmp.path().join("s_m6_fp");
        fs::create_dir_all(&sdir).expect("mkdir");

        let long_script = "https://cdn.example.test/scripts/fingerprinter/v2/navigator-collector-module-0123456789abcdef.js";
        let interned_blob = serde_json::to_vec(&json!({
            "kind": "script_url",
            "url": long_script
        }))
        .expect("blob");
        let interned_sha = write_blob(&sdir, &interned_blob);
        let png_bytes = b"\x89PNG\r\n\x1a\nfake-canvas";
        let png_sha = write_blob(&sdir, png_bytes);

        let manifest = [
            ArtifactManifestEntry {
                schema: "foxtrace.artifact.v1".to_owned(),
                session_id: 603,
                artifact_id: 901,
                creator_event_id: 1,
                request_id: 0,
                kind: ArtifactKind::Unknown,
                sha256: interned_sha.clone(),
                byte_length: interned_blob.len() as u64,
                blob_rel_path: format!("blobs/{}/{interned_sha}.bin", &interned_sha[..2]),
                deduplicated: false,
                metadata: Some(json!({ "kind": "script_url" })),
            },
            ArtifactManifestEntry {
                schema: "foxtrace.artifact.v1".to_owned(),
                session_id: 603,
                artifact_id: 902,
                creator_event_id: 0,
                request_id: 0,
                kind: ArtifactKind::CanvasDataUrl,
                sha256: png_sha.clone(),
                byte_length: png_bytes.len() as u64,
                blob_rel_path: format!("blobs/{}/{png_sha}.bin", &png_sha[..2]),
                deduplicated: false,
                metadata: Some(json!({ "width": 32, "height": 16 })),
            },
        ];
        fs::write(
            sdir.join("manifest.jsonl"),
            manifest
                .iter()
                .map(|e| serde_json::to_string(e).expect("json"))
                .collect::<Vec<_>>()
                .join("\n"),
        )
        .expect("write manifest");

        // Inv 300: non-internal canvas script; Inv 301: internal self-hosted only
        let mut inv_good = base_event(
            1,
            EventCategory::Vm,
            EventType::JsInvocationStart,
            Some(r#"{"script_url":"https://app.example.test/canvas-fp.js"}"#),
        );
        inv_good.invocation_id = 300;
        let mut inv_internal = base_event(
            2,
            EventCategory::Vm,
            EventType::JsInvocationStart,
            Some(r#"{"script_url":"self-hosted"}"#),
        );
        inv_internal.invocation_id = 301;

        // 1. Navigator read attributed via interned artifact_id=901
        let mut fp_nav = base_event(
            10,
            EventCategory::Navigator,
            EventType::PropertyRead,
            Some(r#"{"op":"Navigator.userAgent"}"#),
        );
        fp_nav.site_id = 1;
        fp_nav.artifact_id = 901;

        // 2. WebGL call attributed via inline JSON script
        let mut fp_gl = base_event(
            11,
            EventCategory::WebGl,
            EventType::ApiCall,
            Some(r#"{"op":"WebGLRenderingContext.getParameter","script":"https://app.example.test/gl.js"}"#),
        );
        fp_gl.site_id = 2;

        // 3. Canvas toDataURL attributed via invocation_id=300 fallback + backfills canvas artifact creator_event_id
        let mut fp_canvas = base_event(
            42,
            EventCategory::Canvas,
            EventType::ApiCall,
            Some(r#"{"op":"HTMLCanvasElement.toDataURL"}"#),
        );
        fp_canvas.site_id = 3;
        fp_canvas.artifact_id = 902;
        fp_canvas.invocation_id = 300;

        // 4. WebAudio call on internal-only invocation 301 must NOT attribute "self-hosted"
        let mut fp_audio = base_event(
            43,
            EventCategory::WebAudio,
            EventType::ApiCall,
            Some(r#"{"op":"AudioContext.createOscillator"}"#),
        );
        fp_audio.site_id = 4;
        fp_audio.invocation_id = 301;

        fs::write(
            sdir.join("events.jsonl"),
            [inv_good, inv_internal, fp_nav, fp_gl, fp_canvas, fp_audio]
                .iter()
                .map(|e| serde_json::to_string(e).expect("json"))
                .collect::<Vec<_>>()
                .join("\n"),
        )
        .expect("write events");

        let res = query_fingerprints(&sdir, "s_m6_fp", &FingerprintQuery::default())
            .expect("fingerprints");
        assert_eq!(res.total_hits, 4);
        assert!(res.scripts.iter().any(|s| s.script_url == long_script));
        assert!(
            res.scripts
                .iter()
                .any(|s| s.script_url == "https://app.example.test/gl.js")
        );
        assert!(
            res.scripts
                .iter()
                .any(|s| s.script_url == "https://app.example.test/canvas-fp.js")
        );
        assert!(!res.scripts.iter().any(|s| s.script_url == "self-hosted"));

        assert_eq!(res.canvas_artifacts.len(), 1);
        assert_eq!(res.canvas_artifacts[0].creator_event_id, 42);
        assert_eq!(
            res.canvas_artifacts[0]
                .metadata
                .get("script_url")
                .and_then(Value::as_str),
            Some("https://app.example.test/canvas-fp.js")
        );
    }

    #[test]
    fn m6_sources_reads_origin_fallback_and_searches_cached_deob() {
        let tmp = TempDir::new().expect("tempdir");
        let sdir = tmp.path().join("s_m6_src");
        fs::create_dir_all(sdir.join("derived").join("deob")).expect("mkdir");

        let raw_js = b"const _s = [0x11, 0x22]; function f() { return _s[0]; }";
        let sha = write_blob(&sdir, raw_js);

        let entry = ArtifactManifestEntry {
            schema: "foxtrace.artifact.v1".to_owned(),
            session_id: 604,
            artifact_id: 1,
            creator_event_id: 1,
            request_id: 0,
            kind: ArtifactKind::JavaScript,
            sha256: sha.clone(),
            byte_length: raw_js.len() as u64,
            blob_rel_path: format!("blobs/{}/{sha}.bin", &sha[..2]),
            deduplicated: false,
            metadata: Some(json!({
                "url": "https://app.example.test/obf.js",
                "origin": "eval"
            })),
        };
        fs::write(
            sdir.join("manifest.jsonl"),
            serde_json::to_string(&entry).expect("manifest"),
        )
        .expect("write manifest");

        fs::write(
            sdir.join("derived").join("deob").join(format!("{sha}.json")),
            serde_json::to_vec(&json!({
                "original_bytes": raw_js.len(),
                "parse_errors": [],
                "facts": {
                    "symbol_count": 2,
                    "functions": [],
                    "call_sites": [],
                    "strings": [],
                    "vm_dispatchers": []
                },
                "transforms": {
                    "passes_run": 1,
                    "constants_folded": 0,
                    "string_arrays_decoded": 1,
                    "string_lookups_replaced": 1,
                    "member_accesses_simplified": 0
                },
                "deobfuscated_code": "const ep = \"/api/secret_endpoint_marker\";",
                "pretty_code": "const ep = \"/api/secret_endpoint_marker\";\n",
                "offset_map": []
            }))
            .expect("deob json"),
        )
        .expect("write cached deob");

        let list_res =
            list_and_search_sources(&sdir, &SourcesQuery::default()).expect("list sources");
        assert_eq!(list_res.total, 1);
        assert_eq!(list_res.items[0].origin_kind, "eval");

        let search_res = list_and_search_sources(
            &sdir,
            &SourcesQuery {
                search: Some("secret_endpoint_marker".to_owned()),
                ..SourcesQuery::default()
            },
        )
        .expect("search cached deob");
        assert_eq!(search_res.total, 1);
        assert!(
            search_res.items[0]
                .match_snippets
                .iter()
                .any(|s| s.starts_with("[deob] L1:") && s.contains("secret_endpoint_marker"))
        );
    }

    #[tokio::test]
    async fn m7_js_hot_arming_watch_slots_overflow_hydration_and_wasm_409_gate() {
        let tmp = TempDir::new().expect("tempdir");
        let sdir = tmp.path().join("s_m7_hotarm");
        fs::create_dir_all(&sdir).expect("mkdir");
        fs::write(
            sdir.join("session.json"),
            serde_json::to_vec(&json!({
                "id": "s_m7_hotarm",
                "session_id_num": 701,
                "wasm_dispatch": false
            }))
            .expect("session json"),
        )
        .expect("write session.json");

        let script_sha = "b".repeat(64);
        let child_sha = "c".repeat(64);

        // 1. JsDispatch hot-arming succeeds even with wasm_dispatch=false, preserving watch_frame_slots + capture_stack_top
        let js_req = ArmSitesRequest {
            sites: vec![ArmSiteInput {
                site_id: Some(7),
                kind: ArmedSiteKind::JsDispatch,
                script_hash: script_sha.clone(),
                bytecode_offset: 96,
                label: "vm_loop".to_owned(),
                sample_budget: 256,
                watch_frame_slots: vec![0, 2],
                capture_stack_top: 2,
            }],
            replace: true,
        };
        let armed = arm_dispatch_sites(&sdir, "s_m7_hotarm", &js_req, None)
            .await
            .expect("JsDispatch hot-arming must succeed without wasm_dispatch");
        assert!(armed.ok);
        assert_eq!(armed.armed_count, 1);
        assert_eq!(armed.sites[0].watch_frame_slots, vec![0, 2]);
        assert_eq!(armed.sites[0].capture_stack_top, 2);

        // 2. WasmBrTable still fails closed with 409 Conflict when wasm_dispatch=false
        let wasm_req = ArmSitesRequest {
            sites: vec![ArmSiteInput {
                site_id: Some(8),
                kind: ArmedSiteKind::WasmBrTable,
                script_hash: script_sha.clone(),
                bytecode_offset: 16,
                label: "wasm_br".to_owned(),
                sample_budget: 64,
                watch_frame_slots: Vec::new(),
                capture_stack_top: 0,
            }],
            replace: true,
        };
        let err = arm_dispatch_sites(&sdir, "s_m7_hotarm", &wasm_req, None)
            .await
            .expect_err("Wasm arming must fail with Conflict when wasm_dispatch=false");
        assert!(matches!(err, ApiError::Conflict(_)));

        // 3. Bounds validation rejects >8 watch_frame_slots and >4 capture_stack_top
        let bad_slots = ArmSitesRequest {
            sites: vec![ArmSiteInput {
                site_id: Some(9),
                kind: ArmedSiteKind::JsDispatch,
                script_hash: script_sha.clone(),
                bytecode_offset: 16,
                label: "bad".to_owned(),
                sample_budget: 64,
                watch_frame_slots: vec![0, 1, 2, 3, 4, 5, 6, 7, 8],
                capture_stack_top: 0,
            }],
            replace: true,
        };
        assert!(matches!(
            arm_dispatch_sites(&sdir, "s_m7_hotarm", &bad_slots, None).await,
            Err(ApiError::BadRequest(_))
        ));

        let bad_stack = ArmSitesRequest {
            sites: vec![ArmSiteInput {
                site_id: Some(10),
                kind: ArmedSiteKind::JsDispatch,
                script_hash: script_sha.clone(),
                bytecode_offset: 16,
                label: "bad_stack".to_owned(),
                sample_budget: 64,
                watch_frame_slots: Vec::new(),
                capture_stack_top: 5,
            }],
            replace: true,
        };
        assert!(matches!(
            arm_dispatch_sites(&sdir, "s_m7_hotarm", &bad_stack, None).await,
            Err(ApiError::BadRequest(_))
        ));

        // 4. query_vm hydrates js_dispatch_sample and dynamic_code_evaluated overflow artifacts
        let sample_blob = serde_json::to_vec(&json!({
            "module_hash": script_sha,
            "bytecode_offset": 96,
            "arm_selector": 4,
            "locals": { "0": 12, "2": "op_tag" },
            "stack": [99, "top_str"]
        }))
        .expect("sample json");
        let sample_sha = write_blob(&sdir, &sample_blob);

        let dyn_blob = serde_json::to_vec(&json!({
            "child_script_sha256": child_sha,
            "parent_script_sha256": script_sha,
            "parent_bytecode_offset": 210,
            "is_indirect_eval": true,
            "kind": "eval"
        }))
        .expect("dyn json");
        let dyn_sha = write_blob(&sdir, &dyn_blob);

        let manifest = [
            ArtifactManifestEntry {
                schema: "foxtrace.artifact.v1".to_owned(),
                session_id: 701,
                artifact_id: 401,
                creator_event_id: 1,
                request_id: 0,
                kind: ArtifactKind::Unknown,
                sha256: sample_sha.clone(),
                byte_length: sample_blob.len() as u64,
                blob_rel_path: format!("blobs/{}/{sample_sha}.bin", &sample_sha[..2]),
                deduplicated: false,
                metadata: Some(json!({ "kind": "js_dispatch_sample" })),
            },
            ArtifactManifestEntry {
                schema: "foxtrace.artifact.v1".to_owned(),
                session_id: 701,
                artifact_id: 402,
                creator_event_id: 2,
                request_id: 0,
                kind: ArtifactKind::Unknown,
                sha256: dyn_sha.clone(),
                byte_length: dyn_blob.len() as u64,
                blob_rel_path: format!("blobs/{}/{dyn_sha}.bin", &dyn_sha[..2]),
                deduplicated: false,
                metadata: Some(json!({ "kind": "dynamic_code_evaluated" })),
            },
        ];
        fs::write(
            sdir.join("manifest.jsonl"),
            manifest
                .iter()
                .map(|e| serde_json::to_string(e).expect("json"))
                .collect::<Vec<_>>()
                .join("\n"),
        )
        .expect("write manifest");

        let mut e1 = base_event(
            1,
            EventCategory::Vm,
            EventType::JsDispatchObservation,
            Some(r#"{"bytecode_offset":96}"#),
        );
        e1.artifact_id = 401;
        e1.site_id = 7;
        e1.invocation_id = 55;

        let mut e2 = base_event(
            2,
            EventCategory::Vm,
            EventType::DynamicCodeEvaluated,
            Some(r#"{"is_indirect_eval":true}"#),
        );
        e2.artifact_id = 402;
        e2.invocation_id = 55;

        fs::write(
            sdir.join("events.jsonl"),
            [e1, e2]
                .iter()
                .map(|e| serde_json::to_string(e).expect("json"))
                .collect::<Vec<_>>()
                .join("\n"),
        )
        .expect("write events");

        let vm_res = query_vm(&sdir, "s_m7_hotarm", &VmQuery::default()).expect("query_vm");
        assert_eq!(vm_res.total, 2);
        let js_obs = vm_res
            .observations
            .iter()
            .find(|o| o.event_type == EventType::JsDispatchObservation)
            .expect("js obs");
        assert_eq!(js_obs.arm_selector, Some(4));
        assert_eq!(
            js_obs
                .frame_locals
                .as_ref()
                .and_then(|m| m.get("0"))
                .and_then(Value::as_i64),
            Some(12)
        );
        assert_eq!(js_obs.stack_top.len(), 2);

        let dyn_obs = vm_res
            .observations
            .iter()
            .find(|o| o.event_type == EventType::DynamicCodeEvaluated)
            .expect("dyn obs");
        assert_eq!(dyn_obs.dispatch_kind.as_deref(), Some("dynamic_code_evaluated"));
        assert_eq!(dyn_obs.module_hash.as_deref(), Some(child_sha.as_str()));
        assert_eq!(dyn_obs.bytecode_offset, Some(210));
    }

    #[test]
    fn m7_runtime_guided_deobfuscate_self_reflection_and_ftrec_oracle() {
        let tmp = TempDir::new().expect("tempdir");
        let sdir = tmp.path().join("s_m7_deob");
        let rec_dir = sdir.join("recording");
        fs::create_dir_all(rec_dir.join(".tmp")).expect("mkdir");

        let guarded_fn = "function runtimeGuarded() { const a = 1 + 2; return a; }";
        let normal_fn = "function collapsible(x) { let r = 0; let pc = 0; for (;;) { switch (pc) { case 0: r = x + 1; pc = 1; break; case 1: return r; } } }";
        let tail_call = "const secret = opaqueLookup(7);";
        let js_src = format!("{guarded_fn}\n{normal_fn}\n{tail_call}\n");

        let guarded_start = js_src.find(guarded_fn).expect("guarded start") as u32;
        let guarded_end = guarded_start + guarded_fn.len() as u32;
        let call_start = js_src.find("opaqueLookup(7)").expect("call start") as u32;
        let call_end = call_start + "opaqueLookup(7)".len() as u32;

        let js_sha = write_blob(&sdir, js_src.as_bytes());

        // Spill SelfReflectionProbe JSON to an overflow artifact to test artifact hydration.
        let sr_blob = serde_json::to_vec(&json!({
            "probe": "fn_to_string",
            "target_script_sha256": js_sha,
            "target_start": guarded_start,
            "target_end": guarded_end,
            "has_newlines": false
        }))
        .expect("sr blob");
        let sr_sha = write_blob(&sdir, &sr_blob);

        let manifest = [
            ArtifactManifestEntry {
                schema: "foxtrace.artifact.v1".to_owned(),
                session_id: 702,
                artifact_id: 1,
                creator_event_id: 1,
                request_id: 0,
                kind: ArtifactKind::JavaScript,
                sha256: js_sha.clone(),
                byte_length: js_src.len() as u64,
                blob_rel_path: format!("blobs/{}/{js_sha}.bin", &js_sha[..2]),
                deduplicated: false,
                metadata: Some(json!({ "url": "https://app.example.test/runtime_oracle.js" })),
            },
            ArtifactManifestEntry {
                schema: "foxtrace.artifact.v1".to_owned(),
                session_id: 702,
                artifact_id: 2,
                creator_event_id: 2,
                request_id: 0,
                kind: ArtifactKind::Unknown,
                sha256: sr_sha.clone(),
                byte_length: sr_blob.len() as u64,
                blob_rel_path: format!("blobs/{}/{sr_sha}.bin", &sr_sha[..2]),
                deduplicated: false,
                metadata: Some(json!({ "kind": "self_reflection_probe" })),
            },
        ];
        fs::write(
            sdir.join("manifest.jsonl"),
            manifest
                .iter()
                .map(|e| serde_json::to_string(e).expect("json"))
                .collect::<Vec<_>>()
                .join("\n"),
        )
        .expect("write manifest");

        let mut sr_ev = base_event(
            2,
            EventCategory::Runtime,
            EventType::SelfReflectionProbe,
            Some(r#"{"probe":"fn_to_string"}"#),
        );
        sr_ev.artifact_id = 2;
        fs::write(
            sdir.join("events.jsonl"),
            serde_json::to_string(&sr_ev).expect("sr ev"),
        )
        .expect("write events");

        // Write verified .ftrec with kind-7 CallSiteMonomorphicValue chunk for opaqueLookup(7).
        let hdr = RecordingFileHeader::new(702, 10, 1, RecordingMode::Complete, 1000);
        let mut writer = FtrecWriter::create(&rec_dir.join(".tmp"), hdr, Some(1024 * 1024))
            .expect("ftrec writer");
        let chunk_payload = serde_json::to_vec(&json!({
            "script_sha256": js_sha,
            "bytecode_offset": 44,
            "byte_start": call_start,
            "byte_end": call_end,
            "value": "oracle_resolved_val"
        }))
        .expect("chunk json");
        let ch = RecordingChunkHeader::new(
            RecordingChunkKind::CallSiteMonomorphicValue,
            chunk_payload.len() as u32,
            1,
            1010,
            1,
            44,
        );
        writer
            .append_chunk(&ch, &chunk_payload)
            .expect("append chunk");
        writer
            .finalize(&rec_dir.join("rec-p10-t1-000001.ftrec"))
            .expect("finalize ftrec");

        let req = DeobfuscateRequest {
            force: false,
            timeout_ms: Some(10_000),
            pretty_only: false,
            level: Some(DeobLevel::StructuredClean),
            skip_aggressive_fn_ids: Vec::new(),
            use_runtime_oracle: Some(true),
        };
        let res = deobfuscate_source(&sdir, &js_sha, &req, None).expect("deobfuscate");
        assert!(!res.cached);
        assert!(
            res.output.deobfuscated_code.contains(guarded_fn),
            "runtime SelfReflectionProbe must preserve guarded fn verbatim:\n{}",
            res.output.deobfuscated_code
        );
        assert!(
            res.output
                .deobfuscated_code
                .contains("const secret = \"oracle_resolved_val\";"),
            "ftrec CallSiteMonomorphicValue must replace opaque call:\n{}",
            res.output.deobfuscated_code
        );
        assert!(
            !res.output.deobfuscated_code.contains("switch (pc)"),
            "StructuredClean must collapse non-guarded switch($pc):\n{}",
            res.output.deobfuscated_code
        );

        // Non-default level caches separately to <sha>.structured_clean.json
        assert!(
            sdir.join("derived")
                .join("deob")
                .join(format!("{js_sha}.structured_clean.json"))
                .is_file()
        );
        assert!(!sdir.join("derived").join("deob").join(format!("{js_sha}.json")).is_file());

        // Second call hits structured_clean cache
        let cached_res = deobfuscate_source(&sdir, &js_sha, &req, None).expect("cached");
        assert!(cached_res.cached);
    }

    #[tokio::test]
    async fn m7_lift_vm_dispatch_trace_and_export_golden_vector_harness() {
        let tmp = TempDir::new().expect("tempdir");
        let sessions_dir = tmp.path().join("sessions");
        let session_id = "s_m7_wp56";
        let sdir = sessions_dir.join(session_id);
        let rec_dir = sdir.join("recording");
        fs::create_dir_all(rec_dir.join(".tmp")).expect("mkdir");

        fs::write(
            sdir.join("session.json"),
            serde_json::to_vec(&json!({
                "id": session_id,
                "session_id_num": 703,
                "wasm_dispatch": true,
                "recording_mode": "complete"
            }))
            .expect("session json"),
        )
        .expect("write session.json");

        let vm_script = r#"
function runVm(code, state) {
    let ip = 0;
    while (ip < code.length) {
        const op = code[ip++];
        switch (op) {
            case 1:
                state.acc = state.acc ^ 0x5a;
                break;
            case 2:
                state.acc = state.acc + 1;
                break;
            default:
                return state.acc;
        }
    }
}
function sendPayload() {
    const r = Math.random();
    const v = runVm([1, 2, 0], { acc: 7 });
    return fetch("https://api.example.test/v1/submit?sig=" + v + "&r=" + r, {
        method: "POST",
        headers: { "x-trace-test": "alpha" },
        body: "{\"ok\":true}"
    });
}
"#;
        let vm_sha = write_blob(&sdir, vm_script.as_bytes());
        let req_hdrs = serde_json::to_vec(&json!({
            "__url": "https://api.example.test/v1/submit?sig=94&r=0.25",
            "__method": "POST",
            "x-trace-test": "alpha"
        }))
        .expect("hdrs");
        let req_hdr_sha = write_blob(&sdir, &req_hdrs);
        let req_body = br#"{"ok":true}"#;
        let req_body_sha = write_blob(&sdir, req_body);

        let manifest = [
            ArtifactManifestEntry {
                schema: "foxtrace.artifact.v1".to_owned(),
                session_id: 703,
                artifact_id: 1,
                creator_event_id: 1,
                request_id: 0,
                kind: ArtifactKind::JavaScript,
                sha256: vm_sha.clone(),
                byte_length: vm_script.len() as u64,
                blob_rel_path: format!("blobs/{}/{vm_sha}.bin", &vm_sha[..2]),
                deduplicated: false,
                metadata: Some(json!({ "url": "https://cdn.example.test/vm.js" })),
            },
            ArtifactManifestEntry {
                schema: "foxtrace.artifact.v1".to_owned(),
                session_id: 703,
                artifact_id: 2,
                creator_event_id: 2,
                request_id: 88,
                kind: ArtifactKind::HttpRequestBody,
                sha256: req_hdr_sha.clone(),
                byte_length: req_hdrs.len() as u64,
                blob_rel_path: format!("blobs/{}/{req_hdr_sha}.bin", &req_hdr_sha[..2]),
                deduplicated: false,
                metadata: None,
            },
            ArtifactManifestEntry {
                schema: "foxtrace.artifact.v1".to_owned(),
                session_id: 703,
                artifact_id: 3,
                creator_event_id: 3,
                request_id: 88,
                kind: ArtifactKind::HttpRequestBody,
                sha256: req_body_sha.clone(),
                byte_length: req_body.len() as u64,
                blob_rel_path: format!("blobs/{}/{req_body_sha}.bin", &req_body_sha[..2]),
                deduplicated: false,
                metadata: None,
            },
        ];
        fs::write(
            sdir.join("manifest.jsonl"),
            manifest
                .iter()
                .map(|e| serde_json::to_string(e).expect("json"))
                .collect::<Vec<_>>()
                .join("\n"),
        )
        .expect("write manifest");

        let mut ev_req = base_event(
            1,
            EventCategory::Network,
            EventType::RequestInitiated,
            Some(r#"{"method":"POST","url":"https://api.example.test/v1/submit?sig=94&r=0.25"}"#),
        );
        ev_req.request_id = 88;
        ev_req.invocation_id = 900;

        let mut ev_hdr = base_event(2, EventCategory::Network, EventType::RequestHeaders, None);
        ev_hdr.request_id = 88;
        ev_hdr.artifact_id = 2;

        let mut ev_body = base_event(3, EventCategory::Network, EventType::RequestBody, None);
        ev_body.request_id = 88;
        ev_body.artifact_id = 3;

        let mut ev_stack = base_event(
            4,
            EventCategory::Network,
            EventType::RequestInitiatorStack,
            Some(r#"[{"function_name":"sendPayload","url":"https://cdn.example.test/vm.js","line":21,"column":5}]"#),
        );
        ev_stack.request_id = 88;

        let mut ev_done = base_event(5, EventCategory::Network, EventType::RequestCompleted, None);
        ev_done.request_id = 88;
        ev_done.status_code = 200;

        let mut ev_fp = base_event(
            6,
            EventCategory::Navigator,
            EventType::PropertyRead,
            Some(r#"{"op":"Navigator.userAgent","script":"https://cdn.example.test/vm.js"}"#),
        );
        ev_fp.site_id = 3;

        let mut ev_vm1 = base_event(
            7,
            EventCategory::Vm,
            EventType::JsDispatchObservation,
            Some(&format!(
                r#"{{"module_hash":"{vm_sha}","bytecode_offset":32,"arm_selector":1,"locals":{{"0":0,"1":1}}}}"#
            )),
        );
        ev_vm1.invocation_id = 900;
        ev_vm1.site_id = 1;

        let mut ev_vm2 = base_event(
            8,
            EventCategory::Vm,
            EventType::JsDispatchObservation,
            Some(&format!(
                r#"{{"module_hash":"{vm_sha}","bytecode_offset":32,"arm_selector":2,"locals":{{"0":1,"1":2}}}}"#
            )),
        );
        ev_vm2.invocation_id = 900;
        ev_vm2.site_id = 1;

        fs::write(
            sdir.join("events.jsonl"),
            [ev_req, ev_hdr, ev_body, ev_stack, ev_done, ev_fp, ev_vm1, ev_vm2]
                .iter()
                .map(|e| serde_json::to_string(e).expect("json"))
                .collect::<Vec<_>>()
                .join("\n"),
        )
        .expect("write events");

        // Write verified .ftrec with real Firefox WP4 12-byte LE binary ExternalInput chunks
        // (tag 1 = Date.now, tag 2 = Math.random, tag 3 = performance.now)
        let hdr = RecordingFileHeader::new(703, 12, 1, RecordingMode::Complete, 5000);
        let mut writer = FtrecWriter::create(&rec_dir.join(".tmp"), hdr, Some(1024 * 1024))
            .expect("writer");
        for (idx, (tag, val)) in [
            (1u32, 1_766_728_555_000.0f64),
            (2u32, 0.25f64),
            (3u32, 12.75f64),
        ]
        .into_iter()
        .enumerate()
        {
            let mut bin = [0u8; 12];
            bin[..4].copy_from_slice(&tag.to_le_bytes());
            bin[4..].copy_from_slice(&val.to_le_bytes());
            let ch = RecordingChunkHeader::new(
                RecordingChunkKind::ExternalInput,
                12,
                (idx as u64) + 1,
                5010 + (idx as u64) * 10,
                900,
                tag,
            );
            writer.append_chunk(&ch, &bin).expect("append binary input");
        }
        writer
            .finalize(&rec_dir.join("rec-p12-t1-000001.ftrec"))
            .expect("finalize");

        // 1. Direct lift_vm_dispatch_trace_for_session
        let lift = lift_vm_dispatch_trace_for_session(
            &sdir,
            &LiftVmTraceRequest {
                script_sha256: vm_sha.clone(),
                invocation_id: Some(900),
                site_id: Some(1),
                mode: Some(VmLiftMode::Hybrid),
                max_steps: Some(100),
            },
        )
        .expect("lift trace");
        assert!(lift.dispatchers_detected >= 1);
        assert_eq!(lift.matched_observations, 2);
        assert!(!lift.result.lifted_js.is_empty());
        assert!(!lift.result.opcode_summaries.is_empty());
        let parse_check = analyze_js(&lift.result.lifted_js, &DeobOptions::default())
            .expect("lifted JS parses");
        assert!(parse_check.parse_errors.is_empty());

        // 2. Direct export_golden_vector_harness + path traversal / blobs guards
        let bad_trav = export_golden_vector_harness(
            &sdir,
            session_id,
            &ExportGoldenVectorRequest {
                request_id: 88,
                output_dir: "../escape".to_owned(),
                deob_level: None,
            },
            None,
        );
        assert!(matches!(bad_trav, Err(ApiError::BadRequest(_))));

        let bad_blobs = export_golden_vector_harness(
            &sdir,
            session_id,
            &ExportGoldenVectorRequest {
                request_id: 88,
                output_dir: sdir.join("blobs").to_string_lossy().into_owned(),
                deob_level: None,
            },
            None,
        );
        assert!(matches!(bad_blobs, Err(ApiError::BadRequest(_))));

        let bad_recording = export_golden_vector_harness(
            &sdir,
            session_id,
            &ExportGoldenVectorRequest {
                request_id: 88,
                output_dir: sdir.join("recording").join("sub").to_string_lossy().into_owned(),
                deob_level: None,
            },
            None,
        );
        assert!(matches!(bad_recording, Err(ApiError::BadRequest(_))));
        assert!(!sdir.join("recording").join("sub").exists());

        let export_out_dir = tmp.path().join("golden_out");
        let exported = export_golden_vector_harness(
            &sdir,
            session_id,
            &ExportGoldenVectorRequest {
                request_id: 88,
                output_dir: export_out_dir.to_string_lossy().into_owned(),
                deob_level: Some(DeobLevel::SafeAst),
            },
            None,
        )
        .expect("export golden vector");
        assert!(exported.ok);
        assert_eq!(exported.scripts_included, 1);
        assert_eq!(exported.external_inputs_captured, 3);
        assert_eq!(exported.fingerprint_operations_captured, 1);
        assert_eq!(exported.expected_method, "POST");

        let mjs_text = fs::read_to_string(&exported.harness_path).expect("read .mjs");
        assert!(mjs_text.contains("https://api.example.test/v1/submit?sig=94&r=0.25"));
        assert!(mjs_text.contains("createSeededEnv"));
        assert!(mjs_text.contains("new Proxy(OrigDate"));
        assert!(mjs_text.contains("WebAssembly"));
        let mjs_parsed = analyze_js(&mjs_text, &DeobOptions { pretty_only: true, ..DeobOptions::default() })
            .expect("parse generated .mjs");
        assert!(
            mjs_parsed.parse_errors.is_empty(),
            "generated .mjs must be syntactically valid JS: {:?}",
            mjs_parsed.parse_errors
        );

        let meta_val: Value =
            serde_json::from_str(&fs::read_to_string(&exported.meta_path).expect("read meta"))
                .expect("meta json");
        assert_eq!(meta_val["schema"], "foxtrace.golden_vector.v1");
        assert_eq!(meta_val["replay_seeds"]["date_now"][0], 1_766_728_555_000.0);
        assert_eq!(meta_val["replay_seeds"]["math_random"][0], 0.25);
        assert_eq!(meta_val["replay_seeds"]["performance_now"][0], 12.75);

        // 3. HTTP routes: POST /api/sessions/{id}/vm/lift-trace & /export/golden-vector
        let supervisor = SessionSupervisor::new(SupervisorConfig {
            sessions_dir: sessions_dir.clone(),
            bin_dir: tmp.path().join("bin"),
            browser_exe: tmp.path().join("bin").join("foxtrace.exe"),
        });
        let state = Arc::new(AppState {
            sessions_dir,
            bearer_token: "test-bearer-m7-0123456789".to_owned(),
            supervisor,
            deob_exe: None,
            backend_rules: load_rules(None).expect("load rules"),
        });
        let app = build_router(Arc::clone(&state));
        let tok = Some(state.bearer_token.as_str());

        let (st, lift_http) = send_json(
            &app,
            Method::POST,
            &format!("/api/sessions/{session_id}/vm/lift-trace"),
            tok,
            Some(json!({ "script_sha256": vm_sha, "mode": "hybrid" })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(lift_http["matched_observations"], 2);

        let (st, gv_http) = send_json(
            &app,
            Method::POST,
            &format!("/api/sessions/{session_id}/export/golden-vector"),
            tok,
            Some(json!({ "request_id": 88, "output_dir": "gv_http_out" })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(gv_http["ok"], true);
    }
}
