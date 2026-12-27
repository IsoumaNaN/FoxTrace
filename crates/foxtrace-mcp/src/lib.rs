//! Stdio JSON-RPC 2.0 Model Context Protocol (MCP) server for FoxTrace,
//! backed by `foxtrace-backend`'s read-only session store, analysis engine,
//! and authenticated M3/M4 Control Named Pipe bridge.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use foxtrace_backend::ApiError;
use foxtrace_backend::console::{ConsoleEvalRequest, eval_console};
use foxtrace_backend::fingerprints::{FingerprintQuery, query_fingerprints};
use foxtrace_backend::flow::trace_request_lineage;
use foxtrace_backend::harness::{ExportGoldenVectorRequest, export_golden_vector_harness};
use foxtrace_backend::recording::inspect_recording;
use foxtrace_backend::security::resolve_existing_session_dir;
use foxtrace_backend::sources::{
    DeobfuscateRequest, SourcesQuery, deobfuscate_source, list_and_search_sources,
};
use foxtrace_backend::store::{compute_completeness, list_sessions, read_session_meta};
use foxtrace_backend::supervisor::ControlTarget;
use foxtrace_backend::traffic::{TrafficQuery, get_request_detail, query_traffic};
use foxtrace_backend::vm::{
    ArmSitesRequest, LiftVmTraceRequest, VmQuery, arm_dispatch_sites,
    lift_vm_dispatch_trace_for_session, query_vm,
};
use foxtrace_backend::wasm::{WasmRunRequest, inspect_wasm_artifact, run_wasm_artifact};
use foxtrace_proto::load_token_file;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";
const MAX_RPC_LINE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    jsonrpc: String,
    #[serde(default)]
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Debug, Serialize)]
struct JsonRpcError {
    code: i64,
    message: String,
}

#[derive(Debug, Serialize)]
struct JsonRpcResponse {
    jsonrpc: &'static str,
    id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<JsonRpcError>,
}

impl JsonRpcResponse {
    fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: Some(result),
            error: None,
        }
    }

    fn err(id: Value, code: i64, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
            }),
        }
    }
}

pub struct McpServer {
    pub sessions_dir: PathBuf,
    pub deob_exe: Option<PathBuf>,
    control_overrides: Mutex<HashMap<String, ControlTarget>>,
}

impl McpServer {
    #[must_use]
    pub fn new(sessions_dir: PathBuf, deob_exe: Option<PathBuf>) -> Self {
        Self {
            sessions_dir,
            deob_exe,
            control_overrides: Mutex::new(HashMap::new()),
        }
    }

    /// Registers an explicit Control Named Pipe target for a live session.
    pub fn register_control_endpoint(&self, session_id: String, target: ControlTarget) {
        if let Ok(mut guard) = self.control_overrides.lock() {
            guard.insert(session_id, target);
        }
    }

    fn resolve_control_target(&self, session_dir: &Path, session_id: &str) -> Option<ControlTarget> {
        if let Ok(guard) = self.control_overrides.lock()
            && let Some(target) = guard.get(session_id)
        {
            return Some(target.clone());
        }
        let meta = read_session_meta(session_dir, session_id);
        let pipe_name = meta.pipe_ctl?;
        if meta.stopped_at_unix_ms.is_some() || meta.session_id_num == 0 {
            return None;
        }
        let token = load_token_file(&session_dir.join(".ipc.token")).ok()?;
        Some(ControlTarget {
            pipe_name,
            session_id_num: meta.session_id_num,
            token,
        })
    }

    /// Processes a single JSON-RPC 2.0 line. Returns `None` for notifications.
    pub fn handle_line(&self, line: &str) -> Option<String> {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return None;
        }
        let req: JsonRpcRequest = match serde_json::from_str(trimmed) {
            Ok(r) => r,
            Err(err) => {
                let resp = JsonRpcResponse::err(Value::Null, -32700, format!("parse error: {err}"));
                return serde_json::to_string(&resp).ok();
            }
        };

        if req.jsonrpc != "2.0" {
            let id = req.id.unwrap_or(Value::Null);
            let resp = JsonRpcResponse::err(id, -32600, "jsonrpc must be '2.0'");
            return serde_json::to_string(&resp).ok();
        }

        // Notifications have no `id` and expect no reply.
        let id = req.id?;

        let resp = match req.method.as_str() {
            "initialize" => JsonRpcResponse::ok(
                id,
                json!({
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {
                        "tools": { "listChanged": false }
                    },
                    "serverInfo": {
                        "name": "foxtrace-mcp",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }),
            ),
            "ping" => JsonRpcResponse::ok(id, json!({})),
            "tools/list" => JsonRpcResponse::ok(id, json!({ "tools": tool_definitions() })),
            "tools/call" => self.handle_tools_call(id, &req.params),
            other => JsonRpcResponse::err(id, -32601, format!("method not found: '{other}'")),
        };

        serde_json::to_string(&resp).ok()
    }

    fn handle_tools_call(&self, id: Value, params: &Value) -> JsonRpcResponse {
        let Some(name) = params.get("name").and_then(Value::as_str) else {
            return JsonRpcResponse::err(id, -32602, "tools/call requires string 'name'");
        };
        let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));

        match self.dispatch_tool(name, &args) {
            Ok(val) => {
                let text = serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string());
                JsonRpcResponse::ok(
                    id,
                    json!({
                        "content": [{ "type": "text", "text": text }],
                        "isError": false
                    }),
                )
            }
            Err(err) => JsonRpcResponse::ok(
                id,
                json!({
                    "content": [{ "type": "text", "text": err.to_string() }],
                    "isError": true
                }),
            ),
        }
    }

    fn dispatch_tool(&self, name: &str, args: &Value) -> Result<Value, ApiError> {
        match name {
            "list_sessions" => {
                let sessions = list_sessions(&self.sessions_dir, &HashSet::new())?;
                Ok(json!({ "sessions": sessions }))
            }
            "get_completeness" => {
                let sid = req_str(args, "session_id")?;
                let dir = resolve_existing_session_dir(&self.sessions_dir, sid)?;
                let report = compute_completeness(&dir, sid, false)?;
                Ok(serde_json::to_value(report)?)
            }
            "query_traffic" => {
                let sid = req_str(args, "session_id")?;
                let dir = resolve_existing_session_dir(&self.sessions_dir, sid)?;
                let query: TrafficQuery = serde_json::from_value(args.clone())?;
                let res = query_traffic(&dir, &query)?;
                Ok(serde_json::to_value(res)?)
            }
            "get_request_detail" => {
                let sid = req_str(args, "session_id")?;
                let req_id = req_u64(args, "request_id")?;
                let redact = args
                    .get("redact_secrets")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let dir = resolve_existing_session_dir(&self.sessions_dir, sid)?;
                let res = get_request_detail(&dir, req_id, redact)?;
                Ok(serde_json::to_value(res)?)
            }
            "query_fingerprints" => {
                let sid = req_str(args, "session_id")?;
                let dir = resolve_existing_session_dir(&self.sessions_dir, sid)?;
                let query: FingerprintQuery = serde_json::from_value(args.clone())?;
                let res = query_fingerprints(&dir, sid, &query)?;
                Ok(serde_json::to_value(res)?)
            }
            "list_sources" => {
                let sid = req_str(args, "session_id")?;
                let dir = resolve_existing_session_dir(&self.sessions_dir, sid)?;
                let query = SourcesQuery {
                    kind: opt_str(args, "kind"),
                    search: None,
                    regex: Some(false),
                    include_internal: args.get("include_internal").and_then(Value::as_bool),
                    offset: opt_usize(args, "offset"),
                    limit: opt_usize(args, "limit"),
                };
                let res = list_and_search_sources(&dir, &query)?;
                Ok(serde_json::to_value(res)?)
            }
            "search_sources" => {
                let sid = req_str(args, "session_id")?;
                let query_str = req_str(args, "query")?;
                let dir = resolve_existing_session_dir(&self.sessions_dir, sid)?;
                let query = SourcesQuery {
                    kind: opt_str(args, "kind"),
                    search: Some(query_str.to_owned()),
                    regex: args.get("regex").and_then(Value::as_bool),
                    include_internal: args.get("include_internal").and_then(Value::as_bool),
                    offset: Some(0),
                    limit: opt_usize(args, "limit"),
                };
                let res = list_and_search_sources(&dir, &query)?;
                Ok(serde_json::to_value(res)?)
            }
            "deobfuscate_source" => {
                let sid = req_str(args, "session_id")?;
                let sha256 = req_str(args, "sha256")?;
                let dir = resolve_existing_session_dir(&self.sessions_dir, sid)?;
                let req: DeobfuscateRequest = serde_json::from_value(args.clone())?;
                let res = deobfuscate_source(&dir, sha256, &req, self.deob_exe.as_deref())?;
                Ok(serde_json::to_value(res)?)
            }
            "inspect_wasm_module" => {
                let sid = req_str(args, "session_id")?;
                let sha256 = req_str(args, "sha256")?;
                let include_wat = args
                    .get("include_wat")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                let dir = resolve_existing_session_dir(&self.sessions_dir, sid)?;
                let res = inspect_wasm_artifact(&dir, sha256, include_wat)?;
                Ok(serde_json::to_value(res)?)
            }
            "run_wasm_function" => {
                let sid = req_str(args, "session_id")?;
                let sha256 = req_str(args, "sha256")?;
                let dir = resolve_existing_session_dir(&self.sessions_dir, sid)?;
                let run_req: WasmRunRequest = serde_json::from_value(args.clone())?;
                let res = run_wasm_artifact(&dir, sha256, &run_req)?;
                Ok(serde_json::to_value(res)?)
            }
            "trace_request_lineage" => {
                let sid = req_str(args, "session_id")?;
                let req_id = req_u64(args, "request_id")?;
                let dir = resolve_existing_session_dir(&self.sessions_dir, sid)?;
                let res = trace_request_lineage(&dir, req_id)?;
                Ok(serde_json::to_value(res)?)
            }
            "query_vm_dispatch" => {
                let sid = req_str(args, "session_id")?;
                let dir = resolve_existing_session_dir(&self.sessions_dir, sid)?;
                let query: VmQuery = serde_json::from_value(args.clone())?;
                let res = query_vm(&dir, sid, &query)?;
                Ok(serde_json::to_value(res)?)
            }
            "arm_dispatch_sites" => {
                let sid = req_str(args, "session_id")?.to_owned();
                let dir = resolve_existing_session_dir(&self.sessions_dir, &sid)?;
                let req: ArmSitesRequest = serde_json::from_value(args.clone())?;
                let control = self.resolve_control_target(&dir, &sid);
                let res = run_async_isolated(async move {
                    arm_dispatch_sites(&dir, &sid, &req, control.as_ref()).await
                })?;
                Ok(serde_json::to_value(res)?)
            }
            "eval_native_console" => {
                let sid = req_str(args, "session_id")?.to_owned();
                let dir = resolve_existing_session_dir(&self.sessions_dir, &sid)?;
                let req: ConsoleEvalRequest = serde_json::from_value(args.clone())?;
                let control = self.resolve_control_target(&dir, &sid);
                let res = run_async_isolated(async move {
                    eval_console(&dir, &req, control.as_ref()).await
                })?;
                Ok(serde_json::to_value(res)?)
            }
            "inspect_recording" => {
                let sid = req_str(args, "session_id")?;
                let dir = resolve_existing_session_dir(&self.sessions_dir, sid)?;
                let res = inspect_recording(&dir, sid)?;
                Ok(serde_json::to_value(res)?)
            }
            "lift_vm_dispatch_trace" => {
                let sid = req_str(args, "session_id")?;
                let dir = resolve_existing_session_dir(&self.sessions_dir, sid)?;
                let req: LiftVmTraceRequest = serde_json::from_value(args.clone())?;
                let res = lift_vm_dispatch_trace_for_session(&dir, &req)?;
                Ok(serde_json::to_value(res)?)
            }
            "export_golden_vector_harness" => {
                let sid = req_str(args, "session_id")?;
                let dir = resolve_existing_session_dir(&self.sessions_dir, sid)?;
                let req: ExportGoldenVectorRequest = serde_json::from_value(args.clone())?;
                let res =
                    export_golden_vector_harness(&dir, sid, &req, self.deob_exe.as_deref())?;
                Ok(serde_json::to_value(res)?)
            }
            other => Err(ApiError::BadRequest(format!("unknown MCP tool '{other}'"))),
        }
    }

    /// Serves newline-delimited JSON-RPC 2.0 from `reader` to `writer` with bounded line sizing.
    pub fn serve_stdio<R: BufRead, W: Write>(&self, mut reader: R, mut writer: W) -> io::Result<()> {
        let mut buf = Vec::new();
        loop {
            buf.clear();
            let mut total = 0usize;
            let mut exceeded = false;

            loop {
                let available = reader.fill_buf()?;
                if available.is_empty() {
                    break;
                }
                if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
                    let take = nl_pos + 1;
                    if total + take <= MAX_RPC_LINE_BYTES {
                        buf.extend_from_slice(&available[..take]);
                    } else {
                        exceeded = true;
                    }
                    total += take;
                    reader.consume(take);
                    break;
                }
                let len = available.len();
                if total + len <= MAX_RPC_LINE_BYTES {
                    buf.extend_from_slice(available);
                } else {
                    exceeded = true;
                }
                total += len;
                reader.consume(len);
            }

            if total == 0 {
                break;
            }
            if exceeded {
                let resp = JsonRpcResponse::err(
                    Value::Null,
                    -32600,
                    format!("JSON-RPC request exceeded {MAX_RPC_LINE_BYTES} byte limit"),
                );
                if let Ok(line) = serde_json::to_string(&resp) {
                    writeln!(writer, "{line}")?;
                    writer.flush()?;
                }
                continue;
            }

            let line = String::from_utf8_lossy(&buf);
            if let Some(reply) = self.handle_line(&line) {
                writeln!(writer, "{reply}")?;
                writer.flush()?;
            }
        }
        Ok(())
    }
}

/// Runs a short async Control Pipe operation on a dedicated thread with a current-thread Tokio
/// runtime so sync callers AND nested Tokio tests never panic on runtime-in-runtime entry.
fn run_async_isolated<F, T>(fut: F) -> Result<T, ApiError>
where
    F: Future<Output = Result<T, ApiError>> + Send + 'static,
    T: Send + 'static,
{
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| ApiError::Internal(format!("failed to start control runtime: {e}")))?;
        rt.block_on(fut)
    })
    .join()
    .map_err(|_| ApiError::Internal("async MCP tool worker thread panicked".to_owned()))?
}

fn req_str<'a>(args: &'a Value, key: &str) -> Result<&'a str, ApiError> {
    args.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| ApiError::BadRequest(format!("missing required string argument '{key}'")))
}

fn req_u64(args: &Value, key: &str) -> Result<u64, ApiError> {
    args.get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| ApiError::BadRequest(format!("missing required integer argument '{key}'")))
}

fn opt_str(args: &Value, key: &str) -> Option<String> {
    args.get(key).and_then(Value::as_str).map(str::to_owned)
}

fn opt_usize(args: &Value, key: &str) -> Option<usize> {
    args.get(key).and_then(Value::as_u64).map(|v| v as usize)
}

pub fn tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "list_sessions",
            "description": "List all captured FoxTrace sessions with completeness verdicts and counts.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        }),
        json!({
            "name": "get_completeness",
            "description": "Compute deterministic capture completeness verdict from CaptureStreamEnd, Gap, BrokerRefusal, and broker_stop.json.",
            "inputSchema": {
                "type": "object",
                "required": ["session_id"],
                "properties": {
                    "session_id": { "type": "string" }
                }
            }
        }),
        json!({
            "name": "query_traffic",
            "description": "Query paginated HTTP and WebSocket traffic for a session.",
            "inputSchema": {
                "type": "object",
                "required": ["session_id"],
                "properties": {
                    "session_id": { "type": "string" },
                    "host": { "type": "string" },
                    "method": { "type": "string" },
                    "status": { "type": "string" },
                    "resource_type": { "type": "integer" },
                    "tab_id": { "type": "integer" },
                    "search": { "type": "string" },
                    "offset": { "type": "integer" },
                    "limit": { "type": "integer" }
                }
            }
        }),
        json!({
            "name": "get_request_detail",
            "description": "Get full request/response headers, cookies, decoded body preview, WebSocket frames, and initiator stack for one request_id.",
            "inputSchema": {
                "type": "object",
                "required": ["session_id", "request_id"],
                "properties": {
                    "session_id": { "type": "string" },
                    "request_id": { "type": "integer" },
                    "redact_secrets": { "type": "boolean" }
                }
            }
        }),
        json!({
            "name": "query_fingerprints",
            "description": "Query browser fingerprinting telemetry grouped across all 8 families plus captured Canvas PNG artifacts.",
            "inputSchema": {
                "type": "object",
                "required": ["session_id"],
                "properties": {
                    "session_id": { "type": "string" },
                    "family": { "type": "string" },
                    "tab_id": { "type": "integer" }
                }
            }
        }),
        json!({
            "name": "list_sources",
            "description": "List captured static, inline, eval, Function, Worker JavaScript and WebAssembly artifacts (excludes browser-internal resource://, chrome://, moz-extension://, about: URLs by default).",
            "inputSchema": {
                "type": "object",
                "required": ["session_id"],
                "properties": {
                    "session_id": { "type": "string" },
                    "kind": { "type": "string", "enum": ["all", "js", "wasm"] },
                    "include_internal": { "type": "boolean" },
                    "offset": { "type": "integer" },
                    "limit": { "type": "integer" }
                }
            }
        }),
        json!({
            "name": "search_sources",
            "description": "Search captured JavaScript sources by substring or bounded regular expression.",
            "inputSchema": {
                "type": "object",
                "required": ["session_id", "query"],
                "properties": {
                    "session_id": { "type": "string" },
                    "query": { "type": "string" },
                    "kind": { "type": "string" },
                    "regex": { "type": "boolean" },
                    "include_internal": { "type": "boolean" },
                    "limit": { "type": "integer" }
                }
            }
        }),
        json!({
            "name": "deobfuscate_source",
            "description": "Run non-destructive tiered Oxc AST deobfuscation (hermetic micro-sandbox, hostile-ID normalization, effect-token SSA folding, CFG structuring, and runtime SelfReflection/monomorphic oracle hints) on a JS artifact.",
            "inputSchema": {
                "type": "object",
                "required": ["session_id", "sha256"],
                "properties": {
                    "session_id": { "type": "string" },
                    "sha256": { "type": "string" },
                    "force": { "type": "boolean" },
                    "timeout_ms": { "type": "integer" },
                    "pretty_only": { "type": "boolean" },
                    "level": {
                        "type": "string",
                        "enum": ["pretty_only", "safe_ast", "ssa_fold", "structured_clean"]
                    },
                    "skip_aggressive_fn_ids": {
                        "type": "array",
                        "items": { "type": "integer" }
                    },
                    "use_runtime_oracle": { "type": "boolean" }
                }
            }
        }),
        json!({
            "name": "inspect_wasm_module",
            "description": "Statically inspect a captured WebAssembly binary using wasmparser and optional WAT disassembly.",
            "inputSchema": {
                "type": "object",
                "required": ["session_id", "sha256"],
                "properties": {
                    "session_id": { "type": "string" },
                    "sha256": { "type": "string" },
                    "include_wat": { "type": "boolean" }
                }
            }
        }),
        json!({
            "name": "run_wasm_function",
            "description": "Execute an exported WebAssembly function in a deterministic, zero-import, fuel-limited wasmi sandbox.",
            "inputSchema": {
                "type": "object",
                "required": ["session_id", "sha256", "export_name"],
                "properties": {
                    "session_id": { "type": "string" },
                    "sha256": { "type": "string" },
                    "export_name": { "type": "string" },
                    "args": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "required": ["type", "value"],
                            "properties": {
                                "type": { "type": "string", "enum": ["i32", "i64", "f32", "f64"] },
                                "value": {}
                            }
                        }
                    },
                    "fuel_limit": { "type": "integer" }
                }
            }
        }),
        json!({
            "name": "trace_request_lineage",
            "description": "Trace a captured network request back through its initiator call stack, scripts, redirects, and VM invocation lineage.",
            "inputSchema": {
                "type": "object",
                "required": ["session_id", "request_id"],
                "properties": {
                    "session_id": { "type": "string" },
                    "request_id": { "type": "integer" }
                }
            }
        }),
        json!({
            "name": "query_vm_dispatch",
            "description": "Query M3 SpiderMonkey Wasm br_table/call_indirect and JS dispatch observations with invocation_id -> request_id correlations (excludes browser-internal/self-hosted URLs by default).",
            "inputSchema": {
                "type": "object",
                "required": ["session_id"],
                "properties": {
                    "session_id": { "type": "string" },
                    "dispatch_kind": { "type": "string" },
                    "module_hash": { "type": "string" },
                    "invocation_id": { "type": "integer" },
                    "tab_id": { "type": "integer" },
                    "include_internal": { "type": "boolean" },
                    "offset": { "type": "integer" },
                    "limit": { "type": "integer" }
                }
            }
        }),
        json!({
            "name": "arm_dispatch_sites",
            "description": "Arm JS/Wasm dispatcher sites and forward UpdateArmedSites over Control Pipe when active. JsDispatch sites support live hot-arming on any session (even without wasm_dispatch=true); Wasm sites require wasm_dispatch=true.",
            "inputSchema": {
                "type": "object",
                "required": ["session_id", "sites"],
                "properties": {
                    "session_id": { "type": "string" },
                    "replace": { "type": "boolean" },
                    "sites": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "required": ["script_hash", "bytecode_offset"],
                            "properties": {
                                "site_id": { "type": "integer" },
                                "kind": { "type": "string", "enum": ["js_dispatch", "wasm_br_table", "wasm_call_indirect"] },
                                "script_hash": { "type": "string" },
                                "bytecode_offset": { "type": "integer" },
                                "label": { "type": "string" },
                                "sample_budget": { "type": "integer" },
                                "watch_frame_slots": {
                                    "type": "array",
                                    "maxItems": 8,
                                    "items": { "type": "integer" }
                                },
                                "capture_stack_top": {
                                    "type": "integer",
                                    "minimum": 0,
                                    "maximum": 4
                                }
                            }
                        }
                    }
                }
            }
        }),
        json!({
            "name": "eval_native_console",
            "description": "Evaluate JavaScript in an active FoxTrace session tab via the invisible-to-content native console Control Pipe (fails closed if inactive).",
            "inputSchema": {
                "type": "object",
                "required": ["session_id", "tab_id", "expression"],
                "properties": {
                    "session_id": { "type": "string" },
                    "tab_id": { "type": "integer" },
                    "frame_id": { "type": "integer" },
                    "expression": { "type": "string" },
                    "await_promise": { "type": "boolean" },
                    "ephemeral_context": { "type": "boolean" },
                    "timeout_ms": { "type": "integer" }
                }
            }
        }),
        json!({
            "name": "inspect_recording",
            "description": "Cryptographically verify SHA-256 integrity and summarize M4 deterministic .ftrec execution recordings for a session.",
            "inputSchema": {
                "type": "object",
                "required": ["session_id"],
                "properties": {
                    "session_id": { "type": "string" }
                }
            }
        }),
        json!({
            "name": "lift_vm_dispatch_trace",
            "description": "Lift captured WP4 JS dispatch observations and/or WP1 static VM dispatcher ASTs into readable, effect-folded JavaScript with loop recovery and opcode handler summaries (WP5).",
            "inputSchema": {
                "type": "object",
                "required": ["session_id", "script_sha256"],
                "properties": {
                    "session_id": { "type": "string" },
                    "script_sha256": { "type": "string" },
                    "invocation_id": { "type": "integer" },
                    "site_id": { "type": "integer" },
                    "mode": {
                        "type": "string",
                        "enum": ["dynamic_trace", "symbolic_handlers", "hybrid"]
                    },
                    "max_steps": { "type": "integer" }
                }
            }
        }),
        json!({
            "name": "export_golden_vector_harness",
            "description": "Export a standalone, zero-dependency Node/Deno .mjs golden-vector regression harness and companion .meta.json from request lineage, fingerprints, and verified .ftrec replay slices (WP6.2).",
            "inputSchema": {
                "type": "object",
                "required": ["session_id", "request_id", "output_dir"],
                "properties": {
                    "session_id": { "type": "string" },
                    "request_id": { "type": "integer" },
                    "output_dir": { "type": "string" },
                    "deob_level": {
                        "type": "string",
                        "enum": ["pretty_only", "safe_ast", "ssa_fold", "structured_clean"]
                    }
                }
            }
        }),
    ]
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::fs;
    use std::io::Cursor;
    use std::path::Path;

    use foxtrace_proto::artifact::{ArtifactKind, ArtifactManifestEntry};
    use foxtrace_proto::event::{EventCategory, EventFlags, EventType, StoredEvent};
    use foxtrace_proto::recording::{
        RecordingChunkHeader, RecordingChunkKind, RecordingFileHeader, RecordingFooter,
        RecordingMode,
    };
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    use tempfile::TempDir;

    use super::*;

    fn write_blob(session_dir: &Path, bytes: &[u8]) -> String {
        let sha = hex::encode(Sha256::digest(bytes));
        let dir = session_dir.join("blobs").join(&sha[..2]);
        fs::create_dir_all(&dir).expect("mkdir blob");
        fs::write(dir.join(format!("{sha}.bin")), bytes).expect("write blob");
        sha
    }

    fn write_sample_ftrec(session_dir: &Path) {
        let rec_dir = session_dir.join("recording");
        fs::create_dir_all(&rec_dir).expect("mkdir recording");
        let hdr = RecordingFileHeader::new(99, 500, 1, RecordingMode::Complete, 1_000_000);
        let payload = b"branch_taken=1";
        let ch = RecordingChunkHeader::new(
            RecordingChunkKind::Branch,
            payload.len() as u32,
            1,
            1_100_000,
            700,
            12,
        );
        let mut buf = Vec::new();
        buf.extend_from_slice(&hdr.to_bytes());
        buf.extend_from_slice(&ch.to_bytes());
        buf.extend_from_slice(payload);
        let sha: [u8; 32] = Sha256::digest(&buf).into();
        let ftr = RecordingFooter::new(1, payload.len() as u64, sha);
        buf.extend_from_slice(&ftr.to_bytes());
        fs::write(rec_dir.join("stream_500_1.ftrec"), buf).expect("write ftrec");
    }

    fn make_event(seq: u64, cat: EventCategory, ty: EventType, payload: Option<&str>) -> StoredEvent {
        StoredEvent {
            schema: "foxtrace.event.v1".to_owned(),
            session_id: 99,
            process_id: 500,
            thread_id: 1,
            stream_id: 1,
            sequence_number: seq,
            monotonic_time_ns: seq * 500_000,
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

    fn create_fixture() -> (TempDir, McpServer, String, String, String) {
        let tmp = TempDir::new().expect("tempdir");
        let sessions_dir = tmp.path().join("sessions");
        let sid = "s_mcp_01".to_owned();
        let sdir = sessions_dir.join(&sid);
        fs::create_dir_all(&sdir).expect("mkdir session");

        fs::write(
            sdir.join("session.json"),
            serde_json::to_vec(&json!({
                "id": sid,
                "session_id_num": 99,
                "name": "mcp-test",
                "started_at_unix_ms": 1766728000000u64,
                "metadata_only": false,
                "wasm_dispatch": true,
                "recording_mode": "complete",
                "pausing_debugger": false
            }))
            .expect("session json"),
        )
        .expect("write session.json");

        let js = br#"const _s = ["hello", "world"]; function greet() { return _s[0] + " " + _s[1]; }"#;
        let js_sha = write_blob(&sdir, js);

        let wasm = wat::parse_str(
            r#"(module
                (func (export "square") (param i32) (result i32)
                    local.get 0
                    local.get 0
                    i32.mul)
            )"#,
        )
        .expect("wat");
        let wasm_sha = write_blob(&sdir, &wasm);
        let internal_js = b"function internalHelper() { return 'greet'; }";
        let internal_js_sha = write_blob(&sdir, internal_js);
        write_sample_ftrec(&sdir);

        let manifest = [
            ArtifactManifestEntry {
                schema: "foxtrace.artifact.v1".to_owned(),
                session_id: 99,
                artifact_id: 1,
                creator_event_id: 1,
                request_id: 0,
                kind: ArtifactKind::JavaScript,
                sha256: js_sha.clone(),
                byte_length: js.len() as u64,
                blob_rel_path: format!("blobs/{}/{js_sha}.bin", &js_sha[..2]),
                deduplicated: false,
                metadata: Some(json!({ "url": "https://example.test/greet.js" })),
            },
            ArtifactManifestEntry {
                schema: "foxtrace.artifact.v1".to_owned(),
                session_id: 99,
                artifact_id: 2,
                creator_event_id: 2,
                request_id: 0,
                kind: ArtifactKind::Wasm,
                sha256: wasm_sha.clone(),
                byte_length: wasm.len() as u64,
                blob_rel_path: format!("blobs/{}/{wasm_sha}.bin", &wasm_sha[..2]),
                deduplicated: false,
                metadata: Some(json!({ "url": "https://example.test/math.wasm" })),
            },
            ArtifactManifestEntry {
                schema: "foxtrace.artifact.v1".to_owned(),
                session_id: 99,
                artifact_id: 3,
                creator_event_id: 3,
                request_id: 0,
                kind: ArtifactKind::JavaScript,
                sha256: internal_js_sha.clone(),
                byte_length: internal_js.len() as u64,
                blob_rel_path: format!("blobs/{}/{internal_js_sha}.bin", &internal_js_sha[..2]),
                deduplicated: false,
                metadata: Some(json!({ "url": "moz-extension://test-ext/helper.js" })),
            },
        ];
        let manifest_text = manifest
            .iter()
            .map(|e| serde_json::to_string(e).expect("json"))
            .collect::<Vec<_>>()
            .join("\n");
        fs::write(sdir.join("manifest.jsonl"), manifest_text).expect("manifest");

        let mut e1 = make_event(
            1,
            EventCategory::Network,
            EventType::RequestInitiated,
            Some(r#"{"method":"GET","url":"https://example.test/api/data"}"#),
        );
        e1.request_id = 55;
        e1.invocation_id = 700;
        let mut e2 = make_event(
            2,
            EventCategory::Network,
            EventType::RequestInitiatorStack,
            Some(r#"[{"function_name":"greet","url":"https://example.test/greet.js","line":1,"column":1}]"#),
        );
        e2.request_id = 55;
        let mut e3 = make_event(3, EventCategory::Network, EventType::RequestCompleted, None);
        e3.request_id = 55;
        e3.status_code = 200;
        let mut e4 = make_event(
            4,
            EventCategory::Navigator,
            EventType::PropertyRead,
            Some(r#"{"op":"Navigator.userAgent","script":"https://example.test/greet.js"}"#),
        );
        e4.site_id = 7;
        let mut e5 = make_event(
            5,
            EventCategory::Vm,
            EventType::WasmDispatchObservation,
            Some(&format!(
                r#"{{"module_hash":"{wasm_sha}","func_index":0,"bytecode_offset":12,"arm_selector":1}}"#
            )),
        );
        e5.invocation_id = 700;
        let e6 = make_event(
            6,
            EventCategory::Runtime,
            EventType::CaptureStreamEnd,
            Some(r#"{"first_seq":1,"last_seq":5,"dropped_count":0,"refused_count":0}"#),
        );

        let ev_text = [e1, e2, e3, e4, e5, e6]
            .iter()
            .map(|e| serde_json::to_string(e).expect("ev json"))
            .collect::<Vec<_>>()
            .join("\n");
        fs::write(sdir.join("events.jsonl"), ev_text).expect("events");

        fs::write(
            sdir.join("broker_stop.json"),
            serde_json::to_vec(&json!({
                "schema": "foxtrace.broker_stop.v1",
                "session_id": 99,
                "clean_shutdown": true,
                "total_accepted_events": 6,
                "stream_ends_recorded": 1,
                "streams_without_end": 0
            }))
            .expect("stop json"),
        )
        .expect("write broker_stop");

        let server = McpServer::new(sessions_dir, None);
        (tmp, server, sid, js_sha, wasm_sha)
    }

    fn call_tool(server: &McpServer, id: u64, name: &str, arguments: Value) -> Value {
        let req = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": { "name": name, "arguments": arguments }
        });
        let raw = server
            .handle_line(&req.to_string())
            .expect("expected jsonrpc response");
        let resp: Value = serde_json::from_str(&raw).expect("parse response");
        assert!(resp.get("error").is_none(), "unexpected rpc error: {resp}");
        let result = &resp["result"];
        assert_eq!(result["isError"], false, "unexpected tool error: {result}");
        let text = result["content"][0]["text"].as_str().expect("text");
        serde_json::from_str(text).expect("parse tool payload JSON")
    }

    #[test]
    fn stdio_jsonrpc_protocol_and_all_17_tools() {
        let (tmp, server, sid, js_sha, wasm_sha) = create_fixture();

        let input = [
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}).to_string(),
            json!({"jsonrpc":"2.0","method":"notifications/initialized"}).to_string(),
            json!({"jsonrpc":"2.0","id":2,"method":"ping"}).to_string(),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/list"}).to_string(),
        ]
        .join("\n")
            + "\n";

        let mut output = Vec::new();
        server
            .serve_stdio(Cursor::new(input.as_bytes()), &mut output)
            .expect("serve_stdio");
        let lines: Vec<Value> = String::from_utf8(output)
            .expect("utf8")
            .lines()
            .map(|l| serde_json::from_str(l).expect("json line"))
            .collect();
        assert_eq!(lines.len(), 3, "notification must produce no response");
        assert_eq!(lines[0]["result"]["protocolVersion"], MCP_PROTOCOL_VERSION);
        assert_eq!(lines[1]["id"], 2);
        let tools = lines[2]["result"]["tools"].as_array().expect("tools array");
        assert_eq!(tools.len(), 17);

        let sessions = call_tool(&server, 10, "list_sessions", json!({}));
        assert_eq!(sessions["sessions"][0]["id"], sid);

        let comp = call_tool(&server, 11, "get_completeness", json!({ "session_id": sid }));
        assert_eq!(comp["verdict"], "complete");

        let traffic = call_tool(
            &server,
            12,
            "query_traffic",
            json!({ "session_id": sid, "resource_type": 0 }),
        );
        assert_eq!(traffic["total"], 1);

        let detail = call_tool(
            &server,
            13,
            "get_request_detail",
            json!({ "session_id": sid, "request_id": 55 }),
        );
        assert_eq!(detail["summary"]["status_code"], 200);

        let fps = call_tool(&server, 14, "query_fingerprints", json!({ "session_id": sid }));
        assert_eq!(fps["total_hits"], 1);

        let srcs = call_tool(&server, 15, "list_sources", json!({ "session_id": sid }));
        assert_eq!(srcs["total"], 2);

        let srcs_internal = call_tool(
            &server,
            150,
            "list_sources",
            json!({ "session_id": sid, "include_internal": true }),
        );
        assert_eq!(srcs_internal["total"], 3);

        let found = call_tool(
            &server,
            16,
            "search_sources",
            json!({ "session_id": sid, "query": "greet" }),
        );
        assert_eq!(found["total"], 1);

        let found_internal = call_tool(
            &server,
            160,
            "search_sources",
            json!({ "session_id": sid, "query": "greet", "include_internal": true }),
        );
        assert_eq!(found_internal["total"], 2);

        let deob = call_tool(
            &server,
            17,
            "deobfuscate_source",
            json!({ "session_id": sid, "sha256": js_sha, "level": "structured_clean" }),
        );
        assert!(
            deob["deobfuscated_code"]
                .as_str()
                .expect("deob")
                .contains("\"hello world\"")
        );

        let wasm_info = call_tool(
            &server,
            18,
            "inspect_wasm_module",
            json!({ "session_id": sid, "sha256": wasm_sha }),
        );
        assert_eq!(wasm_info["valid"], true);

        let wasm_out = call_tool(
            &server,
            19,
            "run_wasm_function",
            json!({
                "session_id": sid,
                "sha256": wasm_sha,
                "export_name": "square",
                "args": [{ "type": "i32", "value": 9 }]
            }),
        );
        assert_eq!(wasm_out["ok"], true);
        assert_eq!(wasm_out["results"][0]["value"], 81);

        let lineage = call_tool(
            &server,
            20,
            "trace_request_lineage",
            json!({ "session_id": sid, "request_id": 55 }),
        );
        assert_eq!(lineage["stack"][0]["function_name"], "greet");

        let vm = call_tool(
            &server,
            21,
            "query_vm_dispatch",
            json!({ "session_id": sid, "dispatch_kind": "br_table" }),
        );
        assert_eq!(vm["total"], 1);
        assert_eq!(vm["total_invocations"], 1);
        assert_eq!(vm["observations"][0]["linked_request_ids"][0], 55);

        let vm_tool_schema = tools
            .iter()
            .find(|t| t["name"] == "query_vm_dispatch")
            .expect("query_vm_dispatch schema");
        assert_eq!(
            vm_tool_schema["inputSchema"]["properties"]["include_internal"]["type"],
            "boolean"
        );

        let armed = call_tool(
            &server,
            22,
            "arm_dispatch_sites",
            json!({
                "session_id": sid,
                "sites": [{
                    "script_hash": js_sha,
                    "bytecode_offset": 64,
                    "label": "loop",
                    "watch_frame_slots": [0, 1],
                    "capture_stack_top": 2
                }]
            }),
        );
        assert_eq!(armed["armed_count"], 1);
        assert_eq!(armed["sites"][0]["watch_frame_slots"], json!([0, 1]));
        assert_eq!(armed["sites"][0]["capture_stack_top"], 2);

        let rec = call_tool(&server, 23, "inspect_recording", json!({ "session_id": sid }));
        assert_eq!(rec["all_verified"], true);
        assert_eq!(rec["total_chunks"], 1);
        assert_eq!(rec["kind_counts"]["branch"], 1);

        let lifted = call_tool(
            &server,
            231,
            "lift_vm_dispatch_trace",
            json!({
                "session_id": sid,
                "script_sha256": js_sha,
                "mode": "symbolic_handlers"
            }),
        );
        assert_eq!(lifted["script_sha256"], js_sha);
        assert!(lifted["lifted_js"].is_string());

        let gv_dir = tmp.path().join("mcp_gv_out");
        let gv = call_tool(
            &server,
            232,
            "export_golden_vector_harness",
            json!({
                "session_id": sid,
                "request_id": 55,
                "output_dir": gv_dir.to_string_lossy()
            }),
        );
        assert_eq!(gv["ok"], true);
        assert_eq!(gv["scripts_included"], 1);
        assert!(std::path::Path::new(gv["harness_path"].as_str().expect("path")).is_file());

        // eval_native_console must fail closed on inactive session without live control pipe
        let inactive_eval = json!({
            "jsonrpc": "2.0",
            "id": 24,
            "method": "tools/call",
            "params": {
                "name": "eval_native_console",
                "arguments": { "session_id": sid, "tab_id": 1, "expression": "1 + 1" }
            }
        });
        let eval_resp: Value = serde_json::from_str(
            &server.handle_line(&inactive_eval.to_string()).expect("resp"),
        )
        .expect("json");
        assert_eq!(eval_resp["result"]["isError"], true);

        // Parse error & path traversal guards
        let parse_err: Value =
            serde_json::from_str(&server.handle_line("{not-json").expect("err")).expect("json");
        assert_eq!(parse_err["error"]["code"], -32700);

        let trav = json!({
            "jsonrpc": "2.0",
            "id": 25,
            "method": "tools/call",
            "params": { "name": "get_completeness", "arguments": { "session_id": "../evil" } }
        });
        let trav_resp: Value =
            serde_json::from_str(&server.handle_line(&trav.to_string()).expect("resp"))
                .expect("json");
        assert_eq!(trav_resp["result"]["isError"], true);
    }
}
