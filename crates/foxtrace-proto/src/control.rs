//! Authenticated Windows Named Pipe Control & Native Console protocol (`foxtrace.control.v1`).
//!
//! Transport: `\\.\pipe\foxtrace-ctl-<session_hex>-<pid>` protected with current-user-SID DACL
//! (`D:P(A;;GA;;;<USER_SID>)`) and 64-byte `LocalIpcHello` authentication, carrying strictly
//! bounded `[u32 LE len][UTF-8 JSON]` frames (max 16 MiB).

use std::io;
use std::time::Duration;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::ipc::{IpcHelloError, LocalIpcHello, LOCAL_IPC_HELLO_SIZE, LOCAL_IPC_TOKEN_SIZE};

pub const CONTROL_SCHEMA_V1: &str = "foxtrace.control.v1";

/// Hard upper bound on any single length-prefixed control JSON frame (16 MiB).
pub const MAX_CONTROL_FRAME_BYTES: usize = 16 * 1024 * 1024;
/// Maximum linear memory read per `ReadWasmMemory` request (1 MiB).
pub const MAX_WASM_MEMORY_READ_BYTES: u32 = 1024 * 1024;
/// Maximum number of armed JS/Wasm dispatch sites (matches 2048-bit C++ `gArmedSites`).
pub const MAX_ARMED_SITES: usize = 2048;
/// Maximum number of SpiderMonkey local/arg frame slots watched per armed site.
pub const MAX_WATCH_FRAME_SLOTS: usize = 8;
/// Maximum number of top operand stack values captured per armed site.
pub const MAX_CAPTURE_STACK_TOP: u8 = 4;
/// Maximum console expression byte length (1 MiB).
pub const MAX_CONSOLE_EXPR_BYTES: usize = 1024 * 1024;
/// Maximum document-start script byte length (2 MiB).
pub const MAX_DOC_START_SCRIPT_BYTES: usize = 2 * 1024 * 1024;
/// Maximum stack frames requested in `DebuggerAction::InspectStack`.
pub const MAX_DEBUGGER_STACK_FRAMES: u32 = 128;

fn default_eval_timeout_ms() -> u32 {
    5_000
}

fn default_flush_timeout_ms() -> u32 {
    3_000
}

fn default_sample_budget() -> u32 {
    1_024
}

fn default_max_frames() -> u32 {
    32
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Error)]
pub enum ControlError {
    #[error("control IPC I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("control handshake failed: {0}")]
    Handshake(#[from] IpcHelloError),
    #[error("control JSON codec error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid control frame length {0} (must be 1..={MAX_CONTROL_FRAME_BYTES})")]
    InvalidFrameLength(usize),
    #[error("invalid control request: {0}")]
    Validation(String),
    #[error("control response mismatch: expected request_id {expected}, got {got}")]
    RequestIdMismatch { expected: u64, got: u64 },
    #[error("control operation timed out")]
    Timeout,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArmedSiteKind {
    JsDispatch,
    WasmBrTable,
    WasmCallIndirect,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArmedSiteSpec {
    /// Compile-time or dynamic site slot in `0..2048`.
    pub site_id: u32,
    pub kind: ArmedSiteKind,
    /// Lowercase 64-hex SHA-256 of the target JS script or Wasm module.
    pub script_sha256: String,
    pub bytecode_offset: u32,
    #[serde(default = "default_sample_budget")]
    pub sample_budget: u32,
    /// Optional SpiderMonkey local/arg frame slot indices to snapshot at each hit (`<= 8`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub watch_frame_slots: Vec<u16>,
    /// Capture top N operand stack values at `bytecode_offset` (`0..=4`).
    #[serde(default)]
    pub capture_stack_top: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum DebuggerAction {
    Status,
    SetBreakpoint {
        script_sha256: String,
        line: u32,
        #[serde(default)]
        column: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        condition: Option<String>,
    },
    RemoveBreakpoint {
        breakpoint_id: u64,
    },
    Resume,
    StepOver,
    StepInto,
    StepOut,
    InspectStack {
        #[serde(default = "default_max_frames")]
        max_frames: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ControlCommand {
    UpdateArmedSites {
        sites: Vec<ArmedSiteSpec>,
        #[serde(default)]
        replace: bool,
    },
    EvalConsole {
        tab_id: u32,
        #[serde(default)]
        frame_id: u64,
        expression: String,
        #[serde(default)]
        ephemeral_context: bool,
        #[serde(default = "default_eval_timeout_ms")]
        timeout_ms: u32,
    },
    ArmDocumentStart {
        /// Exact `http://` or `https://` origin (no path, no wildcard).
        origin: String,
        script_id: String,
        source: String,
        #[serde(default = "default_true")]
        enabled: bool,
    },
    ReadWasmMemory {
        tab_id: u32,
        #[serde(default)]
        frame_id: u64,
        module_sha256: String,
        #[serde(default)]
        instance_id: u64,
        #[serde(default)]
        memory_index: u32,
        offset: u64,
        /// Strictly bounded to `1..=MAX_WASM_MEMORY_READ_BYTES` (1 MiB).
        length: u32,
    },
    DebuggerCommand {
        tab_id: u32,
        action: DebuggerAction,
    },
    RequestShutdownFlush {
        #[serde(default = "default_flush_timeout_ms")]
        timeout_ms: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlRequest {
    pub schema: String,
    pub request_id: u64,
    pub session_id: u64,
    pub command: ControlCommand,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlErrorCode {
    InvalidRequest,
    Unauthorized,
    CapabilityDisabled,
    NotFound,
    OutOfBounds,
    Timeout,
    InternalError,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlResponse {
    pub schema: String,
    pub request_id: u64,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<ControlErrorCode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<serde_json::Value>,
}

impl ControlRequest {
    #[must_use]
    pub fn new(request_id: u64, session_id: u64, command: ControlCommand) -> Self {
        Self {
            schema: CONTROL_SCHEMA_V1.to_owned(),
            request_id,
            session_id,
            command,
        }
    }

    pub fn validate(&self, expected_session_id: u64) -> Result<(), ControlError> {
        if self.schema != CONTROL_SCHEMA_V1 {
            return Err(ControlError::Validation(format!(
                "unsupported control schema '{}'",
                self.schema
            )));
        }
        if self.session_id != expected_session_id {
            return Err(ControlError::Validation(format!(
                "session_id mismatch: got {}, expected {expected_session_id}",
                self.session_id
            )));
        }
        match &self.command {
            ControlCommand::UpdateArmedSites { sites, .. } => {
                if sites.len() > MAX_ARMED_SITES {
                    return Err(ControlError::Validation(format!(
                        "too many armed sites: {} > {MAX_ARMED_SITES}",
                        sites.len()
                    )));
                }
                for site in sites {
                    if (site.site_id as usize) >= MAX_ARMED_SITES {
                        return Err(ControlError::Validation(format!(
                            "site_id {} out of bounds (must be < {MAX_ARMED_SITES})",
                            site.site_id
                        )));
                    }
                    if !is_valid_sha256_hex(&site.script_sha256) {
                        return Err(ControlError::Validation(format!(
                            "invalid script_sha256 '{}'",
                            site.script_sha256
                        )));
                    }
                    if site.watch_frame_slots.len() > MAX_WATCH_FRAME_SLOTS {
                        return Err(ControlError::Validation(format!(
                            "watch_frame_slots length {} exceeds max {MAX_WATCH_FRAME_SLOTS}",
                            site.watch_frame_slots.len()
                        )));
                    }
                    if site.capture_stack_top > MAX_CAPTURE_STACK_TOP {
                        return Err(ControlError::Validation(format!(
                            "capture_stack_top {} exceeds max {MAX_CAPTURE_STACK_TOP}",
                            site.capture_stack_top
                        )));
                    }
                }
            }
            ControlCommand::EvalConsole {
                expression,
                timeout_ms,
                ..
            } => {
                if expression.is_empty() || expression.len() > MAX_CONSOLE_EXPR_BYTES {
                    return Err(ControlError::Validation(format!(
                        "console expression length {} out of bounds (1..={MAX_CONSOLE_EXPR_BYTES})",
                        expression.len()
                    )));
                }
                if *timeout_ms == 0 || *timeout_ms > 60_000 {
                    return Err(ControlError::Validation(format!(
                        "eval timeout_ms {timeout_ms} out of bounds (1..=60000)"
                    )));
                }
            }
            ControlCommand::ArmDocumentStart {
                origin,
                script_id,
                source,
                enabled,
            } => {
                if !is_exact_http_origin(origin) {
                    return Err(ControlError::Validation(format!(
                        "invalid exact origin '{origin}'"
                    )));
                }
                if script_id.is_empty()
                    || script_id.len() > 128
                    || script_id.chars().any(|c| c.is_control())
                {
                    return Err(ControlError::Validation(
                        "script_id must be 1..=128 non-control characters".to_owned(),
                    ));
                }
                if (*enabled && source.is_empty()) || source.len() > MAX_DOC_START_SCRIPT_BYTES {
                    return Err(ControlError::Validation(format!(
                        "document-start source length {} out of bounds",
                        source.len()
                    )));
                }
            }
            ControlCommand::ReadWasmMemory {
                module_sha256,
                offset,
                length,
                ..
            } => {
                if !is_valid_sha256_hex(module_sha256) {
                    return Err(ControlError::Validation(format!(
                        "invalid module_sha256 '{module_sha256}'"
                    )));
                }
                if *length == 0 || *length > MAX_WASM_MEMORY_READ_BYTES {
                    return Err(ControlError::Validation(format!(
                        "wasm memory read length {length} out of bounds (1..={MAX_WASM_MEMORY_READ_BYTES})"
                    )));
                }
                if offset.checked_add(u64::from(*length)).is_none() {
                    return Err(ControlError::Validation(
                        "wasm memory offset + length overflows u64".to_owned(),
                    ));
                }
            }
            ControlCommand::DebuggerCommand { action, .. } => match action {
                DebuggerAction::SetBreakpoint {
                    script_sha256,
                    line,
                    condition,
                    ..
                } => {
                    if !is_valid_sha256_hex(script_sha256) {
                        return Err(ControlError::Validation(format!(
                            "invalid breakpoint script_sha256 '{script_sha256}'"
                        )));
                    }
                    if *line == 0 {
                        return Err(ControlError::Validation(
                            "breakpoint line must be >= 1".to_owned(),
                        ));
                    }
                    if let Some(cond) = condition
                        && cond.len() > 16 * 1024
                    {
                        return Err(ControlError::Validation(
                            "breakpoint condition exceeds 16 KiB".to_owned(),
                        ));
                    }
                }
                DebuggerAction::InspectStack { max_frames } => {
                    if *max_frames == 0 || *max_frames > MAX_DEBUGGER_STACK_FRAMES {
                        return Err(ControlError::Validation(format!(
                            "max_frames {max_frames} out of bounds (1..={MAX_DEBUGGER_STACK_FRAMES})"
                        )));
                    }
                }
                DebuggerAction::Status
                | DebuggerAction::RemoveBreakpoint { .. }
                | DebuggerAction::Resume
                | DebuggerAction::StepOver
                | DebuggerAction::StepInto
                | DebuggerAction::StepOut => {}
            },
            ControlCommand::RequestShutdownFlush { timeout_ms } => {
                if *timeout_ms > 60_000 {
                    return Err(ControlError::Validation(format!(
                        "shutdown flush timeout_ms {timeout_ms} exceeds 60000"
                    )));
                }
            }
        }
        Ok(())
    }
}

impl ControlResponse {
    #[must_use]
    pub fn ok(request_id: u64, payload: Option<serde_json::Value>) -> Self {
        Self {
            schema: CONTROL_SCHEMA_V1.to_owned(),
            request_id,
            ok: true,
            error_code: None,
            error_message: None,
            payload,
        }
    }

    #[must_use]
    pub fn err(
        request_id: u64,
        error_code: ControlErrorCode,
        error_message: impl Into<String>,
    ) -> Self {
        Self {
            schema: CONTROL_SCHEMA_V1.to_owned(),
            request_id,
            ok: false,
            error_code: Some(error_code),
            error_message: Some(error_message.into()),
            payload: None,
        }
    }
}

#[must_use]
pub fn is_valid_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Validate an exact `http://host[:port]` or `https://host[:port]` origin with no path/wildcard.
#[must_use]
pub fn is_exact_http_origin(origin: &str) -> bool {
    let Some(authority) = origin
        .strip_prefix("https://")
        .or_else(|| origin.strip_prefix("http://"))
    else {
        return false;
    };
    if authority.is_empty() || authority.len() > 255 {
        return false;
    }
    if authority.contains('/')
        || authority.contains('\\')
        || authority.contains('?')
        || authority.contains('#')
        || authority.contains('*')
        || authority.contains('@')
        || authority.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return false;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let Some((ipv6, tail)) = rest.split_once(']') else {
            return false;
        };
        if ipv6.is_empty() {
            return false;
        }
        return tail.is_empty()
            || tail
                .strip_prefix(':')
                .is_some_and(|p| p.parse::<u16>().is_ok_and(|port| port > 0));
    }
    if let Some((host, port_str)) = authority.rsplit_once(':') {
        !host.is_empty()
            && !host.contains(':')
            && !host.contains('[')
            && !host.contains(']')
            && port_str.parse::<u16>().is_ok_and(|port| port > 0)
    } else {
        !authority.contains('[') && !authority.contains(']')
    }
}

/// Write a single bounded `[u32 LE len][JSON bytes]` control frame.
pub async fn write_control_frame<W, T>(writer: &mut W, message: &T) -> Result<(), ControlError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let payload = serde_json::to_vec(message)?;
    if payload.is_empty() || payload.len() > MAX_CONTROL_FRAME_BYTES {
        return Err(ControlError::InvalidFrameLength(payload.len()));
    }
    let len_u32 = u32::try_from(payload.len())
        .map_err(|_| ControlError::InvalidFrameLength(payload.len()))?;
    writer.write_all(&len_u32.to_le_bytes()).await?;
    writer.write_all(&payload).await?;
    writer.flush().await?;
    Ok(())
}

/// Read a single bounded `[u32 LE len][JSON bytes]` control frame.
/// Rejects invalid lengths fail-closed BEFORE allocating the payload buffer.
pub async fn read_control_frame<R, T>(reader: &mut R) -> Result<T, ControlError>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_CONTROL_FRAME_BYTES {
        return Err(ControlError::InvalidFrameLength(len));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    let msg = serde_json::from_slice(&payload)?;
    Ok(msg)
}

/// Read and verify the 64-byte `LocalIpcHello` handshake on a control pipe connection.
pub async fn accept_control_hello<R>(
    reader: &mut R,
    expected_session_id: u64,
    expected_token: &[u8; LOCAL_IPC_TOKEN_SIZE],
    timeout: Duration,
) -> Result<LocalIpcHello, ControlError>
where
    R: AsyncRead + Unpin,
{
    let mut hello_buf = [0u8; LOCAL_IPC_HELLO_SIZE];
    tokio::time::timeout(timeout, reader.read_exact(&mut hello_buf))
        .await
        .map_err(|_| ControlError::Timeout)??;
    let hello = LocalIpcHello::from_bytes(&hello_buf);
    hello.verify(expected_session_id, expected_token)?;
    Ok(hello)
}

/// Authenticated client for `\\.\pipe\foxtrace-ctl-<session_hex>-<pid>`.
#[cfg(windows)]
pub struct ControlClient {
    pipe: tokio::net::windows::named_pipe::NamedPipeClient,
    session_id: u64,
}

#[cfg(windows)]
impl ControlClient {
    pub async fn connect(
        pipe_name: &str,
        session_id: u64,
        token: [u8; LOCAL_IPC_TOKEN_SIZE],
        timeout: Duration,
    ) -> Result<Self, ControlError> {
        let mut pipe = crate::win_pipe::open_pipe_client_with_retry(pipe_name, timeout).await?;
        let hello = LocalIpcHello::new(session_id, token);
        tokio::time::timeout(timeout, async {
            pipe.write_all(&hello.to_bytes()).await?;
            pipe.flush().await?;
            Ok::<(), io::Error>(())
        })
        .await
        .map_err(|_| ControlError::Timeout)??;
        Ok(Self { pipe, session_id })
    }

    pub async fn send_request(
        &mut self,
        request: &ControlRequest,
        timeout: Duration,
    ) -> Result<ControlResponse, ControlError> {
        request.validate(self.session_id)?;
        let resp: ControlResponse = tokio::time::timeout(timeout, async {
            write_control_frame(&mut self.pipe, request).await?;
            read_control_frame(&mut self.pipe).await
        })
        .await
        .map_err(|_| ControlError::Timeout)??;
        if resp.schema != CONTROL_SCHEMA_V1 {
            return Err(ControlError::Validation(format!(
                "unexpected control response schema '{}'",
                resp.schema
            )));
        }
        if resp.request_id != request.request_id {
            return Err(ControlError::RequestIdMismatch {
                expected: request.request_id,
                got: resp.request_id,
            });
        }
        Ok(resp)
    }
}
