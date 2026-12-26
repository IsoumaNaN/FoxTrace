use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use foxtrace_proto::control::{ControlCommand, DebuggerAction, MAX_DEBUGGER_STACK_FRAMES};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::error::ApiError;
use crate::security::{atomic_write_json, validate_sha256};
use crate::store::{load_manifest, read_session_meta};
use crate::supervisor::{ControlTarget, send_control_command};

const MAX_BREAKPOINTS: usize = 256;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DebuggerLocation {
    pub url: String,
    pub line: u32,
    pub column: u32,
    pub reason: String,
}

fn default_empty_object() -> Value {
    json!({})
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DebuggerCallFrame {
    pub function_name: String,
    pub url: String,
    pub line: u32,
    pub column: u32,
    #[serde(default = "default_empty_object")]
    pub locals_preview: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DebuggerBreakpoint {
    pub id: String,
    #[serde(default)]
    pub numeric_id: u64,
    #[serde(default)]
    pub script_sha256: String,
    pub url: String,
    pub line: u32,
    pub column: u32,
    pub condition: Option<String>,
    pub enabled: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct DebuggerStatusRequest {
    #[serde(default)]
    pub tab_id: Option<u32>,
    #[serde(default)]
    pub max_frames: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DebuggerStatusResponse {
    pub enabled: bool,
    pub active: bool,
    pub state: String,
    pub tab_id: u32,
    pub paused_location: Option<DebuggerLocation>,
    pub call_frames: Vec<DebuggerCallFrame>,
    pub breakpoints: Vec<DebuggerBreakpoint>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DebuggerBreakpointRequest {
    #[serde(default = "default_set")]
    pub action: String,
    pub tab_id: u32,
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub numeric_id: Option<u64>,
    #[serde(default)]
    pub script_sha256: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub line: Option<u32>,
    #[serde(default)]
    pub column: Option<u32>,
    #[serde(default)]
    pub condition: Option<String>,
}

fn default_set() -> String {
    "set".to_owned()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DebuggerBreakpointResponse {
    pub ok: bool,
    pub breakpoint: Option<DebuggerBreakpoint>,
    pub breakpoints: Vec<DebuggerBreakpoint>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DebuggerResumeRequest {
    pub tab_id: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DebuggerResumeResponse {
    pub ok: bool,
    pub state: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DebuggerStepRequest {
    pub tab_id: u32,
    pub mode: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DebuggerStepResponse {
    pub ok: bool,
    pub mode: String,
    pub state: String,
    pub paused_location: Option<DebuggerLocation>,
    pub call_frames: Vec<DebuggerCallFrame>,
}

fn breakpoints_path(session_dir: &Path) -> PathBuf {
    session_dir.join("derived").join("debugger_breakpoints.json")
}

fn load_breakpoints(session_dir: &Path) -> Vec<DebuggerBreakpoint> {
    fs::read_to_string(breakpoints_path(session_dir))
        .ok()
        .and_then(|s| serde_json::from_str::<Vec<DebuggerBreakpoint>>(&s).ok())
        .unwrap_or_default()
}

/// Strict fail-closed gate: returns `409 Conflict` whenever `pausing_debugger` is NOT opted-in.
fn require_pausing_debugger(session_dir: &Path, session_id: &str) -> Result<(), ApiError> {
    let meta = read_session_meta(session_dir, session_id);
    if !meta.pausing_debugger {
        return Err(ApiError::Conflict(
            "pausing_debugger is not enabled for this session; launch a session with pausing_debugger=true to use breakpoints or stepping"
                .to_owned(),
        ));
    }
    Ok(())
}

fn parse_location_and_frames(
    payload: &Value,
) -> (Option<DebuggerLocation>, Vec<DebuggerCallFrame>) {
    let paused_location = payload
        .get("paused_location")
        .and_then(|v| serde_json::from_value::<DebuggerLocation>(v.clone()).ok());
    let mut call_frames = payload
        .get("call_frames")
        .and_then(|v| serde_json::from_value::<Vec<DebuggerCallFrame>>(v.clone()).ok())
        .unwrap_or_default();
    for frame in &mut call_frames {
        if !frame.locals_preview.is_object() {
            frame.locals_preview = json!({});
        }
    }
    (paused_location, call_frames)
}

pub async fn debugger_status(
    session_dir: &Path,
    session_id: &str,
    req: &DebuggerStatusRequest,
    control: Option<&ControlTarget>,
) -> Result<DebuggerStatusResponse, ApiError> {
    require_pausing_debugger(session_dir, session_id)?;
    let breakpoints = load_breakpoints(session_dir);
    let tab_id = req.tab_id.unwrap_or(1);

    let Some(target) = control else {
        return Ok(DebuggerStatusResponse {
            enabled: true,
            active: false,
            state: "stopped".to_owned(),
            tab_id,
            paused_location: None,
            call_frames: Vec::new(),
            breakpoints,
        });
    };

    let status_resp = send_control_command(
        target,
        ControlCommand::DebuggerCommand {
            tab_id,
            action: DebuggerAction::Status,
        },
        Duration::from_secs(5),
    )
    .await?;
    let payload = status_resp.payload.unwrap_or_else(|| json!({}));
    let state = payload
        .get("state")
        .and_then(Value::as_str)
        .unwrap_or("running")
        .to_owned();
    let (paused_location, mut call_frames) = parse_location_and_frames(&payload);

    if state == "paused" && call_frames.is_empty() {
        let max_frames = req
            .max_frames
            .unwrap_or(32)
            .clamp(1, MAX_DEBUGGER_STACK_FRAMES);
        if let Ok(stack_resp) = send_control_command(
            target,
            ControlCommand::DebuggerCommand {
                tab_id,
                action: DebuggerAction::InspectStack { max_frames },
            },
            Duration::from_secs(5),
        )
        .await
            && let Some(stack_payload) = stack_resp.payload
        {
            let (_, frames) = parse_location_and_frames(&stack_payload);
            call_frames = frames;
        }
    }

    Ok(DebuggerStatusResponse {
        enabled: true,
        active: true,
        state,
        tab_id,
        paused_location,
        call_frames,
        breakpoints,
    })
}

pub async fn debugger_breakpoint(
    session_dir: &Path,
    session_id: &str,
    req: &DebuggerBreakpointRequest,
    control: Option<&ControlTarget>,
) -> Result<DebuggerBreakpointResponse, ApiError> {
    require_pausing_debugger(session_dir, session_id)?;
    let target = control.ok_or_else(|| {
        ApiError::Conflict(
            "pausing debugger breakpoint commands require an active session control pipe"
                .to_owned(),
        )
    })?;

    let mut breakpoints = load_breakpoints(session_dir);
    let action = req.action.trim().to_ascii_lowercase();

    match action.as_str() {
        "set" => {
            let line = req.line.unwrap_or(0);
            if line == 0 {
                return Err(ApiError::BadRequest(
                    "breakpoint line must be >= 1".to_owned(),
                ));
            }
            let resolved_sha = if let Some(sha) = req
                .script_sha256
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                validate_sha256(sha)?;
                sha.to_owned()
            } else if let Some(url) = req
                .url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                load_manifest(session_dir)?
                    .into_iter()
                    .find(|m| {
                        m.metadata
                            .as_ref()
                            .and_then(|v| v.get("url"))
                            .and_then(Value::as_str)
                            == Some(url)
                    })
                    .map(|m| m.sha256)
                    .ok_or_else(|| {
                        ApiError::BadRequest(format!(
                            "set breakpoint requires script_sha256 or a captured script url ('{url}' not found in manifest)"
                        ))
                    })?
            } else {
                return Err(ApiError::BadRequest(
                    "set breakpoint requires script_sha256 or url".to_owned(),
                ));
            };
            let sha = resolved_sha.as_str();
            if breakpoints.len() >= MAX_BREAKPOINTS {
                return Err(ApiError::BadRequest(format!(
                    "maximum of {MAX_BREAKPOINTS} breakpoints reached"
                )));
            }

            let resp = send_control_command(
                target,
                ControlCommand::DebuggerCommand {
                    tab_id: req.tab_id,
                    action: DebuggerAction::SetBreakpoint {
                        script_sha256: sha.to_owned(),
                        line,
                        column: req.column.unwrap_or(0),
                        condition: req.condition.clone(),
                    },
                },
                Duration::from_secs(5),
            )
            .await?;

            let next_fallback_id = breakpoints
                .iter()
                .map(|b| b.numeric_id)
                .max()
                .unwrap_or(0)
                .saturating_add(1);
            let numeric_id = resp
                .payload
                .as_ref()
                .and_then(|v| v.get("breakpoint_id").and_then(Value::as_u64))
                .unwrap_or(next_fallback_id);
            let bp_id = req
                .id
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| format!("bp_{numeric_id}"));

            let bp = DebuggerBreakpoint {
                id: bp_id.clone(),
                numeric_id,
                script_sha256: sha.to_owned(),
                url: req.url.clone().unwrap_or_default(),
                line,
                column: req.column.unwrap_or(0),
                condition: req.condition.clone(),
                enabled: true,
            };
            breakpoints.retain(|b| b.id != bp_id);
            breakpoints.push(bp.clone());
            atomic_write_json(&breakpoints_path(session_dir), &breakpoints)?;

            Ok(DebuggerBreakpointResponse {
                ok: true,
                breakpoint: Some(bp),
                breakpoints,
            })
        }
        "remove" => {
            let target_id = req.id.as_deref().map(str::trim);
            let existing = breakpoints
                .iter()
                .find(|b| {
                    target_id.is_some_and(|id| b.id == id)
                        || req.numeric_id.is_some_and(|n| b.numeric_id == n)
                })
                .cloned()
                .ok_or_else(|| ApiError::NotFound("breakpoint not found".to_owned()))?;

            let _resp = send_control_command(
                target,
                ControlCommand::DebuggerCommand {
                    tab_id: req.tab_id,
                    action: DebuggerAction::RemoveBreakpoint {
                        breakpoint_id: existing.numeric_id,
                    },
                },
                Duration::from_secs(5),
            )
            .await?;

            breakpoints.retain(|b| b.id != existing.id);
            atomic_write_json(&breakpoints_path(session_dir), &breakpoints)?;

            Ok(DebuggerBreakpointResponse {
                ok: true,
                breakpoint: Some(existing),
                breakpoints,
            })
        }
        other => Err(ApiError::BadRequest(format!(
            "unsupported breakpoint action '{other}' (expected set|remove)"
        ))),
    }
}

pub async fn debugger_resume(
    session_dir: &Path,
    session_id: &str,
    req: &DebuggerResumeRequest,
    control: Option<&ControlTarget>,
) -> Result<DebuggerResumeResponse, ApiError> {
    require_pausing_debugger(session_dir, session_id)?;
    let target = control.ok_or_else(|| {
        ApiError::Conflict("debugger resume requires an active session control pipe".to_owned())
    })?;

    let resp = send_control_command(
        target,
        ControlCommand::DebuggerCommand {
            tab_id: req.tab_id,
            action: DebuggerAction::Resume,
        },
        Duration::from_secs(5),
    )
    .await?;

    let state = resp
        .payload
        .as_ref()
        .and_then(|v| v.get("state").and_then(Value::as_str))
        .unwrap_or("running")
        .to_owned();

    Ok(DebuggerResumeResponse { ok: true, state })
}

pub async fn debugger_step(
    session_dir: &Path,
    session_id: &str,
    req: &DebuggerStepRequest,
    control: Option<&ControlTarget>,
) -> Result<DebuggerStepResponse, ApiError> {
    require_pausing_debugger(session_dir, session_id)?;
    let target = control.ok_or_else(|| {
        ApiError::Conflict("debugger step requires an active session control pipe".to_owned())
    })?;

    let mode = req.mode.trim().to_ascii_lowercase();
    let action = match mode.as_str() {
        "over" => DebuggerAction::StepOver,
        "into" => DebuggerAction::StepInto,
        "out" => DebuggerAction::StepOut,
        other => {
            return Err(ApiError::BadRequest(format!(
                "invalid step mode '{other}' (expected over|into|out)"
            )));
        }
    };

    let resp = send_control_command(
        target,
        ControlCommand::DebuggerCommand {
            tab_id: req.tab_id,
            action,
        },
        Duration::from_secs(5),
    )
    .await?;

    let payload = resp.payload.unwrap_or_else(|| json!({}));
    let state = payload
        .get("state")
        .and_then(Value::as_str)
        .unwrap_or("paused")
        .to_owned();
    let (paused_location, call_frames) = parse_location_and_frames(&payload);

    Ok(DebuggerStepResponse {
        ok: true,
        mode,
        state,
        paused_location,
        call_frames,
    })
}
