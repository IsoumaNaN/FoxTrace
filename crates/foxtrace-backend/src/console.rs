use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use foxtrace_proto::control::{ControlCommand, is_exact_http_origin};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::error::ApiError;
use crate::security::atomic_write_json;
use crate::supervisor::{ControlTarget, send_control_command, unix_time_ms};

const MAX_EVAL_EXPRESSION_BYTES: usize = 256 * 1024;
const MAX_DOC_START_BYTES: usize = 512 * 1024;
const MAX_TRANSCRIPT_ENTRIES: usize = 1_000;
const MAX_DOCUMENT_START_SCRIPTS: usize = 64;

static EVAL_ENTRY_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Deserialize)]
pub struct ConsoleEvalRequest {
    pub tab_id: u32,
    #[serde(default)]
    pub frame_id: Option<u64>,
    pub expression: String,
    #[serde(default)]
    pub await_promise: bool,
    #[serde(default)]
    pub ephemeral_context: bool,
    #[serde(default)]
    pub timeout_ms: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsoleEvalEntry {
    pub id: String,
    pub timestamp_unix_ms: u64,
    pub tab_id: u32,
    pub frame_id: Option<u64>,
    pub expression: String,
    pub ok: bool,
    pub result_type: String,
    pub result_preview: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result_json: Option<Value>,
    pub error: Option<String>,
    pub duration_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsoleEvalResponse {
    pub entry: ConsoleEvalEntry,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DocumentStartScript {
    pub id: String,
    pub origin: String,
    pub name: String,
    pub source: String,
    pub enabled: bool,
    pub updated_at_unix_ms: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DocumentStartRequest {
    #[serde(default = "default_add")]
    pub action: String,
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub origin: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_add() -> String {
    "add".to_owned()
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DocumentStartResponse {
    pub ok: bool,
    pub forwarded_to_browser: bool,
    pub scripts: Vec<DocumentStartScript>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsoleTranscriptResponse {
    pub session_id: String,
    pub active: bool,
    pub control_connected: bool,
    pub entries: Vec<ConsoleEvalEntry>,
    pub document_start_scripts: Vec<DocumentStartScript>,
}

fn transcript_path(session_dir: &Path) -> PathBuf {
    session_dir.join("console_transcript.json")
}

fn doc_start_path(session_dir: &Path) -> PathBuf {
    session_dir.join("console_document_start.json")
}

fn load_transcript_entries(session_dir: &Path) -> Vec<ConsoleEvalEntry> {
    fs::read_to_string(transcript_path(session_dir))
        .ok()
        .and_then(|raw| serde_json::from_str::<Vec<ConsoleEvalEntry>>(&raw).ok())
        .unwrap_or_default()
}

fn load_doc_start_scripts(session_dir: &Path) -> Vec<DocumentStartScript> {
    fs::read_to_string(doc_start_path(session_dir))
        .ok()
        .and_then(|raw| serde_json::from_str::<Vec<DocumentStartScript>>(&raw).ok())
        .unwrap_or_default()
}

pub fn get_transcript(
    session_dir: &Path,
    session_id: &str,
    active: bool,
    control_connected: bool,
) -> ConsoleTranscriptResponse {
    ConsoleTranscriptResponse {
        session_id: session_id.to_owned(),
        active,
        control_connected,
        entries: load_transcript_entries(session_dir),
        document_start_scripts: load_doc_start_scripts(session_dir),
    }
}

pub async fn eval_console(
    session_dir: &Path,
    req: &ConsoleEvalRequest,
    control: Option<&ControlTarget>,
) -> Result<ConsoleEvalResponse, ApiError> {
    let trimmed = req.expression.trim();
    if trimmed.is_empty() {
        return Err(ApiError::BadRequest(
            "console expression must not be empty".to_owned(),
        ));
    }
    if req.expression.len() > MAX_EVAL_EXPRESSION_BYTES {
        return Err(ApiError::PayloadTooLarge(format!(
            "console expression exceeds {MAX_EVAL_EXPRESSION_BYTES} byte limit"
        )));
    }

    let target = control.ok_or_else(|| {
        ApiError::Conflict(
            "native console requires an active session with a live control pipe".to_owned(),
        )
    })?;

    let timeout_ms = req.timeout_ms.unwrap_or(5_000).clamp(100, 30_000);
    let started = Instant::now();
    let cmd = ControlCommand::EvalConsole {
        tab_id: req.tab_id,
        frame_id: req.frame_id.unwrap_or(0),
        expression: req.expression.clone(),
        ephemeral_context: req.ephemeral_context,
        timeout_ms,
    };

    let resp = send_control_command(
        target,
        cmd,
        Duration::from_millis(u64::from(timeout_ms).saturating_add(1_500)),
    )
    .await?;
    let duration_ms = started.elapsed().as_secs_f64() * 1000.0;
    let payload = resp.payload.unwrap_or_else(|| json!({}));

    let eval_error = payload
        .get("error")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let eval_ok = eval_error.is_none()
        && payload
            .get("ok")
            .and_then(Value::as_bool)
            .unwrap_or(true);
    let result_json = payload.get("result_json").or_else(|| payload.get("value")).cloned();
    let result_type = payload
        .get("result_type")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(|| infer_json_type(result_json.as_ref()));
    let result_preview = payload
        .get("result_preview")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(|| match &result_json {
            Some(Value::String(s)) => s.clone(),
            Some(v) => v.to_string(),
            None => "undefined".to_owned(),
        });

    let mut entries = load_transcript_entries(session_dir);
    let max_existing = entries
        .iter()
        .filter_map(|e| e.id.strip_prefix("eval_").and_then(|n| n.parse::<u64>().ok()))
        .max()
        .unwrap_or(0);
    let seq = EVAL_ENTRY_SEQ
        .fetch_add(1, Ordering::Relaxed)
        .max(max_existing.saturating_add(1));
    let entry = ConsoleEvalEntry {
        id: format!("eval_{seq}"),
        timestamp_unix_ms: unix_time_ms(),
        tab_id: req.tab_id,
        frame_id: req.frame_id,
        expression: req.expression.clone(),
        ok: eval_ok,
        result_type,
        result_preview,
        result_json,
        error: eval_error,
        duration_ms,
    };
    entries.push(entry.clone());
    if entries.len() > MAX_TRANSCRIPT_ENTRIES {
        let drop_n = entries.len() - MAX_TRANSCRIPT_ENTRIES;
        entries.drain(0..drop_n);
    }
    atomic_write_json(&transcript_path(session_dir), &entries)?;

    Ok(ConsoleEvalResponse { entry })
}

pub async fn manage_document_start(
    session_dir: &Path,
    req: &DocumentStartRequest,
    control: Option<&ControlTarget>,
) -> Result<DocumentStartResponse, ApiError> {
    let target = control.ok_or_else(|| {
        ApiError::Conflict(
            "document-start management requires an active session with a live control pipe"
                .to_owned(),
        )
    })?;

    let mut scripts = load_doc_start_scripts(session_dir);
    let action = req.action.trim().to_ascii_lowercase();

    match action.as_str() {
        "add" | "upsert" => {
            let origin = req
                .origin
                .as_deref()
                .map(str::trim)
                .ok_or_else(|| ApiError::BadRequest("origin is required".to_owned()))?;
            if !is_exact_http_origin(origin) {
                return Err(ApiError::BadRequest(format!(
                    "origin '{origin}' must be an exact http://host[:port] or https://host[:port] origin without path or wildcards"
                )));
            }
            let source = req.source.as_deref().unwrap_or("");
            if req.enabled && source.trim().is_empty() {
                return Err(ApiError::BadRequest(
                    "document-start source must not be empty when enabled".to_owned(),
                ));
            }
            if source.len() > MAX_DOC_START_BYTES {
                return Err(ApiError::PayloadTooLarge(format!(
                    "document-start source exceeds {MAX_DOC_START_BYTES} byte limit"
                )));
            }
            let script_id = req
                .id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .unwrap_or_else(|| format!("ds_{}", unix_time_ms()));
            if script_id.len() > 128 || script_id.chars().any(|c| c.is_control()) {
                return Err(ApiError::BadRequest(
                    "script id must be 1..=128 non-control characters".to_owned(),
                ));
            }

            let is_existing = scripts.iter().any(|s| s.id == script_id);
            if !is_existing && scripts.len() >= MAX_DOCUMENT_START_SCRIPTS {
                return Err(ApiError::BadRequest(format!(
                    "maximum of {MAX_DOCUMENT_START_SCRIPTS} document-start scripts reached"
                )));
            }

            let cmd = ControlCommand::ArmDocumentStart {
                origin: origin.to_owned(),
                script_id: script_id.clone(),
                source: source.to_owned(),
                enabled: req.enabled,
            };
            let _resp = send_control_command(target, cmd, Duration::from_secs(5)).await?;

            let entry = DocumentStartScript {
                id: script_id.clone(),
                origin: origin.to_owned(),
                name: req
                    .name
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(&script_id)
                    .to_owned(),
                source: source.to_owned(),
                enabled: req.enabled,
                updated_at_unix_ms: unix_time_ms(),
            };
            if let Some(existing) = scripts.iter_mut().find(|s| s.id == script_id) {
                *existing = entry;
            } else {
                scripts.push(entry);
            }
        }
        "remove" => {
            let script_id = req
                .id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ApiError::BadRequest("remove requires 'id'".to_owned()))?;
            let removed = scripts
                .iter()
                .find(|s| s.id == script_id)
                .cloned()
                .ok_or_else(|| {
                    ApiError::NotFound(format!("document-start script '{script_id}' not found"))
                })?;
            let cmd = ControlCommand::ArmDocumentStart {
                origin: removed.origin,
                script_id: removed.id,
                source: String::new(),
                enabled: false,
            };
            let _resp = send_control_command(target, cmd, Duration::from_secs(5)).await?;
            scripts.retain(|s| s.id != script_id);
        }
        "clear" => {
            for s in &scripts {
                let cmd = ControlCommand::ArmDocumentStart {
                    origin: s.origin.clone(),
                    script_id: s.id.clone(),
                    source: String::new(),
                    enabled: false,
                };
                let _ = send_control_command(target, cmd, Duration::from_secs(5)).await;
            }
            scripts.clear();
        }
        other => {
            return Err(ApiError::BadRequest(format!(
                "unsupported document-start action '{other}' (expected add|upsert|remove|clear)"
            )));
        }
    }

    atomic_write_json(&doc_start_path(session_dir), &scripts)?;

    Ok(DocumentStartResponse {
        ok: true,
        forwarded_to_browser: true,
        scripts,
    })
}

fn infer_json_type(val: Option<&Value>) -> String {
    match val {
        None => "undefined",
        Some(Value::Null) => "null",
        Some(Value::Bool(_)) => "boolean",
        Some(Value::Number(_)) => "number",
        Some(Value::String(_)) => "string",
        Some(Value::Array(_)) => "array",
        Some(Value::Object(_)) => "object",
    }
    .to_owned()
}
