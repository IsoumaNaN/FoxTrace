use std::path::PathBuf;
use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, Path, Query, Request, State};
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE};
use axum::http::{HeaderName, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use foxtrace_proto::event::{EventCategory, EventType, StoredEvent};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tower_http::cors::{AllowOrigin, CorsLayer};

use crate::backend_detect::{BackendRule, analyze_backend};
use crate::console::{
    ConsoleEvalRequest, DocumentStartRequest, eval_console, get_transcript, manage_document_start,
};
use crate::debugger::{
    DebuggerBreakpointRequest, DebuggerResumeRequest, DebuggerStatusRequest, DebuggerStepRequest,
    debugger_breakpoint, debugger_resume, debugger_status, debugger_step,
};
use crate::error::ApiError;
use crate::fingerprints::{FingerprintQuery, query_fingerprints};
use crate::flow::build_flow_graph;
use crate::harness::{ExportGoldenVectorRequest, export_golden_vector_harness};
use crate::recording::inspect_recording;
use crate::security::{
    constant_time_str_eq, is_allowed_loopback_origin, resolve_existing_session_dir, validate_sha256,
};
use crate::sources::{
    DeobfuscateRequest, SourcesQuery, deobfuscate_source, get_source_detail,
    list_and_search_sources,
};
use crate::store::{
    MAX_BLOB_READ_BYTES, compute_completeness, list_sessions, load_session_events, read_blob_bytes,
};
use crate::supervisor::{SessionSupervisor, StartSessionRequest};
use crate::tools::{DecodeRequest, execute_decode_tool};
use crate::traffic::{TrafficQuery, export_har, get_request_detail, query_traffic};
use crate::vm::{
    ArmSitesRequest, LiftVmTraceRequest, VmQuery, WasmMemoryRequest, arm_dispatch_sites,
    lift_vm_dispatch_trace_for_session, query_vm, read_wasm_memory,
};
use crate::wasm::{WasmRunRequest, inspect_wasm_artifact, run_wasm_artifact};
use crate::workbench::{
    CollectionDoc, NotebookDoc, load_collection, load_notebook, save_collection, save_notebook,
};

const MAX_HTTP_BODY_BYTES: usize = 16 * 1024 * 1024;

pub struct AppState {
    pub bearer_token: String,
    pub sessions_dir: PathBuf,
    pub deob_exe: Option<PathBuf>,
    pub backend_rules: Vec<BackendRule>,
    pub supervisor: SessionSupervisor,
}

async fn require_bearer_auth(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Result<Response, ApiError> {
    if req.method() == Method::OPTIONS {
        return Ok(next.run(req).await);
    }
    let header_val = req
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ApiError::Unauthorized("missing Authorization Bearer token".to_owned()))?;

    let token = header_val
        .strip_prefix("Bearer ")
        .ok_or_else(|| ApiError::Unauthorized("Authorization header must use Bearer scheme".to_owned()))?;

    if !constant_time_str_eq(token, &state.bearer_token) {
        return Err(ApiError::Unauthorized("invalid bearer token".to_owned()));
    }
    Ok(next.run(req).await)
}

pub fn build_router(state: Arc<AppState>) -> Router {
    let protected = Router::new()
        .route("/api/sessions", get(handle_list_sessions))
        .route("/api/sessions/start", post(handle_start_session))
        .route("/api/sessions/{id}/stop", post(handle_stop_session))
        .route("/api/sessions/{id}/completeness", get(handle_completeness))
        .route("/api/sessions/{id}/traffic", get(handle_traffic))
        .route(
            "/api/sessions/{id}/traffic/{req_id}",
            get(handle_traffic_detail),
        )
        .route("/api/sessions/{id}/export/har", get(handle_export_har))
        .route(
            "/api/sessions/{id}/export/golden-vector",
            post(handle_export_golden_vector),
        )
        .route("/api/sessions/{id}/fingerprints", get(handle_fingerprints))
        .route("/api/sessions/{id}/sources", get(handle_sources))
        .route(
            "/api/sessions/{id}/sources/{sha256}",
            get(handle_source_detail),
        )
        .route(
            "/api/sessions/{id}/sources/{sha256}/deobfuscate",
            post(handle_deobfuscate),
        )
        .route(
            "/api/sessions/{id}/sources/{sha256}/wasm/inspect",
            get(handle_wasm_inspect),
        )
        .route(
            "/api/sessions/{id}/sources/{sha256}/wasm/run",
            post(handle_wasm_run),
        )
        .route("/api/sessions/{id}/flow", get(handle_flow))
        .route("/api/sessions/{id}/vm", get(handle_vm))
        .route("/api/sessions/{id}/vm/arm-sites", post(handle_vm_arm_sites))
        .route(
            "/api/sessions/{id}/vm/wasm-memory",
            post(handle_vm_wasm_memory),
        )
        .route(
            "/api/sessions/{id}/vm/lift-trace",
            post(handle_vm_lift_trace),
        )
        .route("/api/sessions/{id}/console/eval", post(handle_console_eval))
        .route(
            "/api/sessions/{id}/console/document-start",
            post(handle_console_document_start),
        )
        .route(
            "/api/sessions/{id}/console/transcript",
            get(handle_console_transcript),
        )
        .route("/api/sessions/{id}/recording", get(handle_recording))
        .route(
            "/api/sessions/{id}/debugger/status",
            post(handle_debugger_status).get(handle_debugger_status_get),
        )
        .route(
            "/api/sessions/{id}/debugger/breakpoint",
            post(handle_debugger_breakpoint),
        )
        .route(
            "/api/sessions/{id}/debugger/resume",
            post(handle_debugger_resume),
        )
        .route(
            "/api/sessions/{id}/debugger/step",
            post(handle_debugger_step),
        )
        .route("/api/sessions/{id}/backend", get(handle_backend_detect))
        .route("/api/sessions/{id}/evidence", get(handle_evidence))
        .route("/api/sessions/{id}/blobs/{sha256}", get(handle_blob))
        .route(
            "/api/sessions/{id}/notebook",
            get(handle_get_notebook).put(handle_put_notebook),
        )
        .route(
            "/api/sessions/{id}/collection",
            get(handle_get_collection).put(handle_put_collection),
        )
        .route("/api/tools/decode", post(handle_decode_tool))
        .route_layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            require_bearer_auth,
        ));

    let cors = CorsLayer::new()
        .allow_origin(AllowOrigin::predicate(|origin: &HeaderValue, _parts| {
            origin.to_str().is_ok_and(is_allowed_loopback_origin)
        }))
        .allow_methods([Method::GET, Method::POST, Method::PUT, Method::OPTIONS])
        .allow_headers([AUTHORIZATION, CONTENT_TYPE]);

    Router::new()
        .route("/api/health", get(handle_health))
        .merge(protected)
        .layer(DefaultBodyLimit::max(MAX_HTTP_BODY_BYTES))
        .layer(cors)
        .with_state(state)
}

async fn handle_health(State(state): State<Arc<AppState>>) -> Json<Value> {
    Json(json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "pid": std::process::id(),
        "active_sessions": state.supervisor.active_count(),
    }))
}

async fn handle_list_sessions(State(state): State<Arc<AppState>>) -> Result<Json<Value>, ApiError> {
    let active_ids = state.supervisor.active_ids();
    let sessions = list_sessions(&state.sessions_dir, &active_ids)?;
    Ok(Json(json!({ "sessions": sessions })))
}

async fn handle_start_session(
    State(state): State<Arc<AppState>>,
    Json(req): Json<StartSessionRequest>,
) -> Result<Response, ApiError> {
    let res = state.supervisor.start_session(req)?;
    Ok((StatusCode::CREATED, Json(res)).into_response())
}

async fn handle_stop_session(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let res = state.supervisor.stop_session(&id)?;
    Ok(Json(serde_json::to_value(res)?))
}

async fn handle_completeness(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let dir = resolve_existing_session_dir(&state.sessions_dir, &id)?;
    let active = state.supervisor.is_active(&id);
    let report = compute_completeness(&dir, &id, active)?;
    Ok(Json(serde_json::to_value(report)?))
}

async fn handle_traffic(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Query(query): Query<TrafficQuery>,
) -> Result<Json<Value>, ApiError> {
    let dir = resolve_existing_session_dir(&state.sessions_dir, &id)?;
    let res = query_traffic(&dir, &query)?;
    Ok(Json(serde_json::to_value(res)?))
}

#[derive(Debug, Default, Deserialize)]
struct RedactQuery {
    redacted: Option<bool>,
}

async fn handle_traffic_detail(
    State(state): State<Arc<AppState>>,
    Path((id, req_id)): Path<(String, u64)>,
    Query(q): Query<RedactQuery>,
) -> Result<Json<Value>, ApiError> {
    let dir = resolve_existing_session_dir(&state.sessions_dir, &id)?;
    let res = get_request_detail(&dir, req_id, q.redacted.unwrap_or(false))?;
    Ok(Json(serde_json::to_value(res)?))
}

async fn handle_export_har(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Query(q): Query<RedactQuery>,
) -> Result<Json<Value>, ApiError> {
    let dir = resolve_existing_session_dir(&state.sessions_dir, &id)?;
    // Fail-safe default: redact secrets unless explicitly disabled with `?redacted=false`.
    let har = export_har(&dir, q.redacted.unwrap_or(true))?;
    Ok(Json(har))
}

async fn handle_export_golden_vector(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<ExportGoldenVectorRequest>,
) -> Result<Json<Value>, ApiError> {
    let dir = resolve_existing_session_dir(&state.sessions_dir, &id)?;
    let deob_exe = state.deob_exe.clone();
    let res = tokio::task::spawn_blocking(move || {
        export_golden_vector_harness(&dir, &id, &req, deob_exe.as_deref())
    })
    .await
    .map_err(|e| ApiError::Internal(format!("golden-vector export task failed: {e}")))??;
    Ok(Json(serde_json::to_value(res)?))
}

async fn handle_fingerprints(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Query(query): Query<FingerprintQuery>,
) -> Result<Json<Value>, ApiError> {
    let dir = resolve_existing_session_dir(&state.sessions_dir, &id)?;
    let res = query_fingerprints(&dir, &id, &query)?;
    Ok(Json(serde_json::to_value(res)?))
}

async fn handle_sources(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Query(query): Query<SourcesQuery>,
) -> Result<Json<Value>, ApiError> {
    let dir = resolve_existing_session_dir(&state.sessions_dir, &id)?;
    let res = list_and_search_sources(&dir, &query)?;
    Ok(Json(serde_json::to_value(res)?))
}

async fn handle_source_detail(
    State(state): State<Arc<AppState>>,
    Path((id, sha256)): Path<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    let dir = resolve_existing_session_dir(&state.sessions_dir, &id)?;
    let res = get_source_detail(&dir, &sha256)?;
    Ok(Json(serde_json::to_value(res)?))
}

async fn handle_deobfuscate(
    State(state): State<Arc<AppState>>,
    Path((id, sha256)): Path<(String, String)>,
    body: Option<Json<DeobfuscateRequest>>,
) -> Result<Json<Value>, ApiError> {
    let dir = resolve_existing_session_dir(&state.sessions_dir, &id)?;
    let req = body.map(|b| b.0).unwrap_or_default();
    let deob_exe = state.deob_exe.clone();
    let res = tokio::task::spawn_blocking(move || {
        deobfuscate_source(&dir, &sha256, &req, deob_exe.as_deref())
    })
    .await
    .map_err(|e| ApiError::Internal(format!("deobfuscation task panicked: {e}")))??;
    Ok(Json(serde_json::to_value(res)?))
}

#[derive(Debug, Default, Deserialize)]
struct WasmInspectQuery {
    include_wat: Option<bool>,
}

async fn handle_wasm_inspect(
    State(state): State<Arc<AppState>>,
    Path((id, sha256)): Path<(String, String)>,
    Query(q): Query<WasmInspectQuery>,
) -> Result<Json<Value>, ApiError> {
    let dir = resolve_existing_session_dir(&state.sessions_dir, &id)?;
    let include_wat = q.include_wat.unwrap_or(true);
    let res = tokio::task::spawn_blocking(move || inspect_wasm_artifact(&dir, &sha256, include_wat))
        .await
        .map_err(|e| ApiError::Internal(format!("wasm inspection task failed: {e}")))??;
    Ok(Json(serde_json::to_value(res)?))
}

async fn handle_wasm_run(
    State(state): State<Arc<AppState>>,
    Path((id, sha256)): Path<(String, String)>,
    Json(req): Json<WasmRunRequest>,
) -> Result<Json<Value>, ApiError> {
    let dir = resolve_existing_session_dir(&state.sessions_dir, &id)?;
    let res = tokio::task::spawn_blocking(move || run_wasm_artifact(&dir, &sha256, &req))
        .await
        .map_err(|e| ApiError::Internal(format!("wasm runner task failed: {e}")))??;
    Ok(Json(serde_json::to_value(res)?))
}

async fn handle_flow(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let dir = resolve_existing_session_dir(&state.sessions_dir, &id)?;
    let res = build_flow_graph(&dir)?;
    Ok(Json(serde_json::to_value(res)?))
}

async fn handle_vm(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Query(query): Query<VmQuery>,
) -> Result<Json<Value>, ApiError> {
    let dir = resolve_existing_session_dir(&state.sessions_dir, &id)?;
    let res = query_vm(&dir, &id, &query)?;
    Ok(Json(serde_json::to_value(res)?))
}

async fn handle_vm_arm_sites(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<ArmSitesRequest>,
) -> Result<Json<Value>, ApiError> {
    let dir = resolve_existing_session_dir(&state.sessions_dir, &id)?;
    let control = state.supervisor.control_target(&id);
    let res = arm_dispatch_sites(&dir, &id, &req, control.as_ref()).await?;
    Ok(Json(serde_json::to_value(res)?))
}

async fn handle_vm_wasm_memory(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<WasmMemoryRequest>,
) -> Result<Json<Value>, ApiError> {
    let dir = resolve_existing_session_dir(&state.sessions_dir, &id)?;
    let control = state.supervisor.control_target(&id);
    let res = read_wasm_memory(&dir, &id, &req, control.as_ref()).await?;
    Ok(Json(serde_json::to_value(res)?))
}

async fn handle_vm_lift_trace(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<LiftVmTraceRequest>,
) -> Result<Json<Value>, ApiError> {
    let dir = resolve_existing_session_dir(&state.sessions_dir, &id)?;
    let res = tokio::task::spawn_blocking(move || lift_vm_dispatch_trace_for_session(&dir, &req))
        .await
        .map_err(|e| ApiError::Internal(format!("VM trace lifting task failed: {e}")))??;
    Ok(Json(serde_json::to_value(res)?))
}

async fn handle_console_eval(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<ConsoleEvalRequest>,
) -> Result<Json<Value>, ApiError> {
    let dir = resolve_existing_session_dir(&state.sessions_dir, &id)?;
    let control = state.supervisor.control_target(&id);
    let res = eval_console(&dir, &req, control.as_ref()).await?;
    Ok(Json(serde_json::to_value(res)?))
}

async fn handle_console_document_start(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<DocumentStartRequest>,
) -> Result<Json<Value>, ApiError> {
    let dir = resolve_existing_session_dir(&state.sessions_dir, &id)?;
    let control = state.supervisor.control_target(&id);
    let res = manage_document_start(&dir, &req, control.as_ref()).await?;
    Ok(Json(serde_json::to_value(res)?))
}

async fn handle_console_transcript(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let dir = resolve_existing_session_dir(&state.sessions_dir, &id)?;
    let active = state.supervisor.is_active(&id);
    let connected = state.supervisor.control_target(&id).is_some();
    let res = get_transcript(&dir, &id, active, connected);
    Ok(Json(serde_json::to_value(res)?))
}

async fn handle_recording(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let dir = resolve_existing_session_dir(&state.sessions_dir, &id)?;
    let res = tokio::task::spawn_blocking(move || inspect_recording(&dir, &id))
        .await
        .map_err(|e| ApiError::Internal(format!("recording verification task failed: {e}")))??;
    Ok(Json(serde_json::to_value(res)?))
}

async fn handle_debugger_status(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    body: Option<Json<DebuggerStatusRequest>>,
) -> Result<Json<Value>, ApiError> {
    let dir = resolve_existing_session_dir(&state.sessions_dir, &id)?;
    let req = body.map(|b| b.0).unwrap_or_default();
    let control = state.supervisor.control_target(&id);
    let res = debugger_status(&dir, &id, &req, control.as_ref()).await?;
    Ok(Json(serde_json::to_value(res)?))
}

async fn handle_debugger_status_get(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Query(req): Query<DebuggerStatusRequest>,
) -> Result<Json<Value>, ApiError> {
    let dir = resolve_existing_session_dir(&state.sessions_dir, &id)?;
    let control = state.supervisor.control_target(&id);
    let res = debugger_status(&dir, &id, &req, control.as_ref()).await?;
    Ok(Json(serde_json::to_value(res)?))
}

async fn handle_debugger_breakpoint(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<DebuggerBreakpointRequest>,
) -> Result<Json<Value>, ApiError> {
    let dir = resolve_existing_session_dir(&state.sessions_dir, &id)?;
    let control = state.supervisor.control_target(&id);
    let res = debugger_breakpoint(&dir, &id, &req, control.as_ref()).await?;
    Ok(Json(serde_json::to_value(res)?))
}

async fn handle_debugger_resume(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<DebuggerResumeRequest>,
) -> Result<Json<Value>, ApiError> {
    let dir = resolve_existing_session_dir(&state.sessions_dir, &id)?;
    let control = state.supervisor.control_target(&id);
    let res = debugger_resume(&dir, &id, &req, control.as_ref()).await?;
    Ok(Json(serde_json::to_value(res)?))
}

async fn handle_debugger_step(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<DebuggerStepRequest>,
) -> Result<Json<Value>, ApiError> {
    let dir = resolve_existing_session_dir(&state.sessions_dir, &id)?;
    let control = state.supervisor.control_target(&id);
    let res = debugger_step(&dir, &id, &req, control.as_ref()).await?;
    Ok(Json(serde_json::to_value(res)?))
}

async fn handle_backend_detect(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let dir = resolve_existing_session_dir(&state.sessions_dir, &id)?;
    let res = analyze_backend(&dir, &state.backend_rules)?;
    Ok(Json(serde_json::to_value(res)?))
}

#[derive(Debug, Default, Deserialize)]
struct EvidenceQuery {
    category: Option<String>,
    event_type: Option<String>,
    tab_id: Option<u32>,
    request_id: Option<u64>,
    offset: Option<usize>,
    limit: Option<usize>,
}

#[derive(Debug, Serialize)]
struct EvidenceResponse {
    total: usize,
    offset: usize,
    limit: usize,
    events: Vec<StoredEvent>,
}

async fn handle_evidence(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Query(q): Query<EvidenceQuery>,
) -> Result<Json<EvidenceResponse>, ApiError> {
    let dir = resolve_existing_session_dir(&state.sessions_dir, &id)?;
    let events = load_session_events(&dir)?;

    let cat_filter: Option<EventCategory> = match q.category.as_deref() {
        Some(s) if !s.trim().is_empty() => {
            let quoted = format!("\"{}\"", s.trim().to_ascii_lowercase());
            Some(
                serde_json::from_str::<EventCategory>(&quoted)
                    .map_err(|_| ApiError::BadRequest(format!("unknown category '{s}'")))?,
            )
        }
        _ => None,
    };
    let type_filter: Option<EventType> = match q.event_type.as_deref() {
        Some(s) if !s.trim().is_empty() => {
            let quoted = format!("\"{}\"", s.trim().to_ascii_lowercase());
            Some(
                serde_json::from_str::<EventType>(&quoted)
                    .map_err(|_| ApiError::BadRequest(format!("unknown event_type '{s}'")))?,
            )
        }
        _ => None,
    };

    let filtered: Vec<StoredEvent> = events
        .into_iter()
        .filter(|e| {
            if let Some(c) = cat_filter
                && e.category != c
            {
                return false;
            }
            if let Some(t) = type_filter
                && e.event_type != t
            {
                return false;
            }
            if let Some(tid) = q.tab_id
                && e.tab_id != tid
            {
                return false;
            }
            if let Some(rid) = q.request_id
                && e.request_id != rid
            {
                return false;
            }
            true
        })
        .collect();

    let total = filtered.len();
    let offset = q.offset.unwrap_or(0).min(total);
    let limit = q.limit.unwrap_or(200).clamp(1, 1000);
    let page = filtered.into_iter().skip(offset).take(limit).collect();

    Ok(Json(EvidenceResponse {
        total,
        offset,
        limit,
        events: page,
    }))
}

async fn handle_blob(
    State(state): State<Arc<AppState>>,
    Path((id, sha256)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    let dir = resolve_existing_session_dir(&state.sessions_dir, &id)?;
    validate_sha256(&sha256)?;
    let (bytes, _truncated) = read_blob_bytes(&dir, &sha256, MAX_BLOB_READ_BYTES)?;

    let content_type = if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]) {
        "image/png"
    } else if bytes.starts_with(&[0x00, b'a', b's', b'm']) {
        "application/wasm"
    } else if std::str::from_utf8(&bytes).is_ok() {
        "text/plain; charset=utf-8"
    } else {
        "application/octet-stream"
    };

    let mut resp = Response::new(axum::body::Body::from(bytes));
    let headers = resp.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        CACHE_CONTROL,
        HeaderValue::from_static("private, max-age=3600"),
    );
    Ok(resp)
}

async fn handle_get_notebook(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<NotebookDoc>, ApiError> {
    let dir = resolve_existing_session_dir(&state.sessions_dir, &id)?;
    Ok(Json(load_notebook(&dir)?))
}

async fn handle_put_notebook(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(doc): Json<NotebookDoc>,
) -> Result<Json<NotebookDoc>, ApiError> {
    let dir = resolve_existing_session_dir(&state.sessions_dir, &id)?;
    Ok(Json(save_notebook(&dir, doc)?))
}

async fn handle_get_collection(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<CollectionDoc>, ApiError> {
    let dir = resolve_existing_session_dir(&state.sessions_dir, &id)?;
    Ok(Json(load_collection(&dir)?))
}

async fn handle_put_collection(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(doc): Json<CollectionDoc>,
) -> Result<Json<CollectionDoc>, ApiError> {
    let dir = resolve_existing_session_dir(&state.sessions_dir, &id)?;
    Ok(Json(save_collection(&dir, doc)?))
}

async fn handle_decode_tool(
    Json(req): Json<DecodeRequest>,
) -> Result<Json<Value>, ApiError> {
    let res = execute_decode_tool(&req)?;
    Ok(Json(serde_json::to_value(res)?))
}
