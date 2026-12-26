use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::str::FromStr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use foxtrace_proto::control::{
    ControlCommand, ControlError, ControlErrorCode, ControlRequest, ControlResponse,
};
use foxtrace_proto::ipc::LOCAL_IPC_TOKEN_SIZE;
use foxtrace_proto::recording::{DEFAULT_MAX_RECORDING_BYTES, RecordingMode};
use foxtrace_proto::{
    ALL_CATEGORIES_MASK, JobObject, MAX_ARTIFACT_BYTES, generate_token, monotonic_time_ns,
    write_token_file,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::ApiError;
use crate::security::{atomic_write_json, resolve_existing_session_dir, validate_session_id};
use crate::store::{CompletenessReport, SessionMeta, compute_completeness, read_session_meta};

/// Maximum UTF-8 bytes per `CAMOU_CONFIG_N` environment variable chunk on Windows.
const CAMOU_CHUNK_LIMIT: usize = 2047;
const DEFAULT_CATEGORY_MASK: u64 = ALL_CATEGORIES_MASK;
/// Graceful browser close wait so Firefox content processes flush SHM rings & CaptureStreamEnd.
pub(crate) const BROWSER_GRACEFUL_SHUTDOWN_MS: u64 = 6_000;
const DAEMON_DRAIN_WAIT_MS: u64 = 6_000;
const PIPE_READY_TIMEOUT_MS: u64 = 5_000;
const CONTROL_FLUSH_TIMEOUT_MS: u32 = 4_000;

static CONTROL_REQ_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone)]
pub struct ControlTarget {
    pub pipe_name: String,
    pub session_id_num: u64,
    pub token: [u8; LOCAL_IPC_TOKEN_SIZE],
}

/// Sends a single authenticated `ControlRequest` over Windows Named Pipe `foxtrace-ctl-*`
/// and maps `ControlError` / `ControlErrorCode` into clean HTTP `ApiError` responses.
pub async fn send_control_command(
    target: &ControlTarget,
    command: ControlCommand,
    timeout: Duration,
) -> Result<ControlResponse, ApiError> {
    let req_id = CONTROL_REQ_SEQ.fetch_add(1, Ordering::Relaxed);
    let request = ControlRequest::new(req_id, target.session_id_num, command);
    request
        .validate(target.session_id_num)
        .map_err(map_control_error)?;

    #[cfg(windows)]
    {
        let mut client = foxtrace_proto::ControlClient::connect(
            &target.pipe_name,
            target.session_id_num,
            target.token,
            timeout,
        )
        .await
        .map_err(map_control_error)?;
        let resp = client
            .send_request(&request, timeout)
            .await
            .map_err(map_control_error)?;
        if !resp.ok {
            return Err(map_control_response_error(&resp));
        }
        Ok(resp)
    }
    #[cfg(not(windows))]
    {
        let _ = timeout;
        Err(ApiError::Conflict(
            "Windows Named Pipe control channel is only available on Windows".to_owned(),
        ))
    }
}

fn map_control_error(err: ControlError) -> ApiError {
    match err {
        ControlError::Validation(msg) => ApiError::BadRequest(msg),
        ControlError::Handshake(h) => ApiError::Unauthorized(format!("control auth failed: {h}")),
        ControlError::Timeout => ApiError::Internal("control pipe operation timed out".to_owned()),
        ControlError::Io(e) => ApiError::Conflict(format!("control pipe unavailable: {e}")),
        other => ApiError::Internal(format!("control channel error: {other}")),
    }
}

fn map_control_response_error(resp: &ControlResponse) -> ApiError {
    let msg = resp
        .error_message
        .clone()
        .unwrap_or_else(|| "control command failed".to_owned());
    match resp.error_code {
        Some(ControlErrorCode::CapabilityDisabled) => ApiError::Conflict(msg),
        Some(ControlErrorCode::InvalidRequest | ControlErrorCode::OutOfBounds) => {
            ApiError::BadRequest(msg)
        }
        Some(ControlErrorCode::Unauthorized) => ApiError::Unauthorized(msg),
        Some(ControlErrorCode::NotFound) => ApiError::NotFound(msg),
        Some(ControlErrorCode::Timeout | ControlErrorCode::InternalError) | None => {
            ApiError::Internal(msg)
        }
    }
}

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn apply_no_window(cmd: &mut Command) -> &mut Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

#[derive(Debug, Clone)]
pub struct SupervisorConfig {
    pub sessions_dir: PathBuf,
    pub bin_dir: PathBuf,
    pub browser_exe: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
pub struct StartSessionRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub start_url: Option<String>,
    #[serde(default = "default_category_mask")]
    pub category_mask: u64,
    #[serde(default = "default_true")]
    pub quiet_mode: bool,
    #[serde(default)]
    pub metadata_only: bool,
    #[serde(default = "default_true")]
    pub capture_canvas_images: bool,
    #[serde(default = "default_expiry_seconds")]
    pub expiry_seconds: u64,
    #[serde(default = "default_true")]
    pub spawn_browser: bool,
    #[serde(default)]
    pub wasm_dispatch: bool,
    #[serde(default = "default_recording_mode")]
    pub recording_mode: String,
    #[serde(default)]
    pub pausing_debugger: bool,
    #[serde(default)]
    pub camou_config: Option<Value>,
    #[serde(default)]
    pub proxy: Option<String>,
}

fn default_category_mask() -> u64 {
    DEFAULT_CATEGORY_MASK
}
fn default_true() -> bool {
    true
}
fn default_expiry_seconds() -> u64 {
    3600
}
fn default_recording_mode() -> String {
    "off".to_owned()
}

#[derive(Debug, Clone, Serialize)]
pub struct SessionPids {
    pub broker: Option<u32>,
    pub artifact_receiver: Option<u32>,
    pub recorder: Option<u32>,
    pub browser: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct StartedSessionInfo {
    pub id: String,
    pub session_id_num: u64,
    pub session_dir: String,
    pub pipe_ev: String,
    pub pipe_art: String,
    pub pipe_ctl: String,
    pub active: bool,
    pub pids: SessionPids,
}

#[derive(Debug, Clone, Serialize)]
pub struct StartSessionResponse {
    pub session: StartedSessionInfo,
}

#[derive(Debug, Clone, Serialize)]
pub struct StopSessionResponse {
    pub id: String,
    pub stopped: bool,
    pub completeness: CompletenessReport,
}

struct ActiveSession {
    job: JobObject,
    session_dir: PathBuf,
    token_file: PathBuf,
    control: ControlTarget,
    broker: Option<Child>,
    receiver: Option<Child>,
    recorder: Option<Child>,
    browser: Option<Child>,
}

impl ActiveSession {
    fn shutdown_and_drain(mut self) {
        // 0. If a live browser was launched and its control pipe is listening, send
        // `RequestShutdownFlush` directly to the real Firefox Parent process so all Content
        // rings, Parent CaptureStreamEnd records, and .ftrec streams flush cleanly before exit.
        if self.browser.is_some() && named_pipe_exists(&self.control.pipe_name) {
            request_control_shutdown_flush(
                self.control.clone(),
                CONTROL_FLUSH_TIMEOUT_MS,
                Duration::from_millis(u64::from(CONTROL_FLUSH_TIMEOUT_MS).saturating_add(500)),
            );
        }

        // 1. Gracefully request browser tree close (`WM_CLOSE` via `taskkill /PID /T`) so Firefox
        // finishes nsAppStartup::Quit and closes all pipe handles before daemon stdin EOF.
        if let Some(mut browser) = self.browser.take() {
            request_graceful_exit(&mut browser, Duration::from_millis(BROWSER_GRACEFUL_SHUTDOWN_MS));
        }

        // 2. Close stdin on broker, receiver & recorder so `--stop-on-stdin-eof` triggers clean drain.
        if let Some(broker) = self.broker.as_mut() {
            let _ = broker.stdin.take();
        }
        if let Some(receiver) = self.receiver.as_mut() {
            let _ = receiver.stdin.take();
        }
        if let Some(recorder) = self.recorder.as_mut() {
            let _ = recorder.stdin.take();
        }

        // 3. Wait up to 6 seconds for graceful drain and broker_stop.json / recording summary write.
        let deadline = Instant::now() + Duration::from_millis(DAEMON_DRAIN_WAIT_MS);
        while Instant::now() < deadline {
            let broker_done = match self.broker.as_mut() {
                Some(child) => matches!(child.try_wait(), Ok(Some(_))),
                None => true,
            };
            let recv_done = match self.receiver.as_mut() {
                Some(child) => matches!(child.try_wait(), Ok(Some(_))),
                None => true,
            };
            let rec_done = match self.recorder.as_mut() {
                Some(child) => matches!(child.try_wait(), Ok(Some(_))),
                None => true,
            };
            if broker_done && recv_done && rec_done {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }

        // 4. Drop JobObject last — guarantees zero surviving descendants on Windows.
        drop(self.job);
        if let Some(mut child) = self.broker.take() {
            let _ = child.wait();
        }
        if let Some(mut child) = self.receiver.take() {
            let _ = child.wait();
        }
        if let Some(mut child) = self.recorder.take() {
            let _ = child.wait();
        }
        // Clean up transient IPC token file once daemons have exited.
        let _ = fs::remove_file(&self.token_file);
    }
}

fn named_pipe_exists(pipe_name: &str) -> bool {
    #[cfg(windows)]
    {
        let Some(target) = pipe_name.strip_prefix(r"\\.\pipe\") else {
            return false;
        };
        fs::read_dir(r"\\.\pipe\")
            .map(|entries| {
                entries
                    .flatten()
                    .any(|e| e.file_name().to_string_lossy().eq_ignore_ascii_case(target))
            })
            .unwrap_or(false)
    }
    #[cfg(not(windows))]
    {
        let _ = pipe_name;
        false
    }
}

fn wait_for_daemon_pipe(
    pipe_name: &str,
    child: &mut Child,
    label: &str,
    timeout: Duration,
) -> Result<(), ApiError> {
    #[cfg(windows)]
    {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if named_pipe_exists(pipe_name) {
                return Ok(());
            }
            if let Ok(Some(status)) = child.try_wait() {
                return Err(ApiError::Internal(format!(
                    "{label} exited prematurely ({status}) before opening pipe '{pipe_name}'"
                )));
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        Err(ApiError::Internal(format!(
            "timed out waiting for {label} pipe '{pipe_name}'"
        )))
    }
    #[cfg(not(windows))]
    {
        let _ = (pipe_name, child, label, timeout);
        Ok(())
    }
}

fn request_control_shutdown_flush(
    target: ControlTarget,
    flush_timeout_ms: u32,
    overall_timeout: Duration,
) {
    let _ = std::thread::spawn(move || {
        if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            let _ = rt.block_on(send_control_command(
                &target,
                ControlCommand::RequestShutdownFlush {
                    timeout_ms: flush_timeout_ms,
                },
                overall_timeout,
            ));
        }
    })
    .join();
}

fn request_graceful_exit(child: &mut Child, grace: Duration) {
    if matches!(child.try_wait(), Ok(Some(_))) {
        return;
    }
    #[cfg(windows)]
    {
        // `taskkill /PID <pid> /T` (without /F) sends WM_CLOSE across the launcher -> browser
        // process tree so Firefox runs nsAppStartup::Quit cleanly.
        let mut kill_cmd = Command::new("taskkill");
        apply_no_window(&mut kill_cmd);
        let _ = kill_cmd
            .arg("/PID")
            .arg(child.id().to_string())
            .arg("/T")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let deadline = Instant::now() + grace;
        while Instant::now() < deadline {
            if matches!(child.try_wait(), Ok(Some(_))) {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        // Fallback: force-terminate the browser tree so pipe handles close before daemon drain.
        let mut force_cmd = Command::new("taskkill");
        apply_no_window(&mut force_cmd);
        let _ = force_cmd
            .arg("/PID")
            .arg(child.id().to_string())
            .arg("/T")
            .arg("/F")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    #[cfg(not(windows))]
    {
        let _ = grace;
    }
    let _ = child.kill();
    let _ = child.wait();
}

pub struct SessionSupervisor {
    config: SupervisorConfig,
    active: Mutex<HashMap<String, ActiveSession>>,
    external_controls: Mutex<HashMap<String, ControlTarget>>,
}

impl SessionSupervisor {
    pub fn new(config: SupervisorConfig) -> Self {
        Self {
            config,
            active: Mutex::new(HashMap::new()),
            external_controls: Mutex::new(HashMap::new()),
        }
    }

    pub fn active_count(&self) -> usize {
        self.active.lock().map(|g| g.len()).unwrap_or(0)
    }

    pub fn active_ids(&self) -> HashSet<String> {
        self.active
            .lock()
            .map(|g| g.keys().cloned().collect())
            .unwrap_or_default()
    }

    pub fn is_active(&self, id: &str) -> bool {
        self.active
            .lock()
            .map(|g| g.contains_key(id))
            .unwrap_or(false)
            || self
                .external_controls
                .lock()
                .map(|g| g.contains_key(id))
                .unwrap_or(false)
    }

    /// Registers an explicit Control Named Pipe target (used by integration tests or attached sessions).
    pub fn register_control_endpoint(&self, id: String, target: ControlTarget) {
        if let Ok(mut guard) = self.external_controls.lock() {
            guard.insert(id, target);
        }
    }

    pub fn unregister_control_endpoint(&self, id: &str) {
        if let Ok(mut guard) = self.external_controls.lock() {
            guard.remove(id);
        }
    }

    /// Resolves the active Control Named Pipe target for a live session, if any.
    pub fn control_target(&self, id: &str) -> Option<ControlTarget> {
        if let Ok(guard) = self.active.lock()
            && let Some(sess) = guard.get(id)
        {
            return Some(sess.control.clone());
        }
        self.external_controls
            .lock()
            .ok()
            .and_then(|g| g.get(id).cloned())
    }

    pub fn start_session(
        &self,
        req: StartSessionRequest,
    ) -> Result<StartSessionResponse, ApiError> {
        if let Some(url) = req.start_url.as_deref() {
            validate_start_url(url)?;
        }
        let rec_mode = RecordingMode::from_str(&req.recording_mode)
            .map_err(ApiError::BadRequest)?;

        let token = generate_token()
            .map_err(|e| ApiError::Internal(format!("CSPRNG token generation failed: {e}")))?;
        let mut sid_bytes = [0u8; 8];
        sid_bytes.copy_from_slice(&token[..8]);
        let session_id_num = u64::from_le_bytes(sid_bytes).max(1);

        let now_ms = unix_time_ms();
        let id = format!("s_{now_ms}_{:08x}", (session_id_num as u32));
        validate_session_id(&id)?;

        let session_dir = self.config.sessions_dir.join(&id);
        fs::create_dir_all(&session_dir)?;

        let token_file = session_dir.join(".ipc.token");
        write_token_file(&token_file, &token)
            .map_err(|e| ApiError::Internal(format!("failed to write IPC token file: {e}")))?;

        let pid = std::process::id();
        let pipe_ev = format!(r"\\.\pipe\foxtrace-ev-{session_id_num:016x}-{pid}");
        let pipe_art = format!(r"\\.\pipe\foxtrace-art-{session_id_num:016x}-{pid}");
        let pipe_ctl = format!(r"\\.\pipe\foxtrace-ctl-{session_id_num:016x}-{pid}");
        let pipe_rec = format!(r"\\.\pipe\foxtrace-rec-{session_id_num:016x}-{pid}");

        let meta = SessionMeta {
            id: id.clone(),
            session_id_num,
            name: req.name.clone().unwrap_or_else(|| id.clone()),
            started_at_unix_ms: now_ms,
            stopped_at_unix_ms: None,
            metadata_only: req.metadata_only,
            quiet_mode: req.quiet_mode,
            capture_canvas_images: req.capture_canvas_images,
            category_mask: req.category_mask,
            start_url: req.start_url.clone(),
            wasm_dispatch: req.wasm_dispatch,
            recording_mode: rec_mode.as_str().to_owned(),
            pausing_debugger: req.pausing_debugger,
            pipe_ctl: Some(pipe_ctl.clone()),
        };
        atomic_write_json(&session_dir.join("session.json"), &meta)?;

        let duration_ns = req
            .expiry_seconds
            .clamp(60, 86_400)
            .saturating_mul(1_000_000_000);
        let now_qpc_ns = monotonic_time_ns();
        let expiry_ns = if now_qpc_ns > 0 {
            now_qpc_ns.saturating_add(duration_ns)
        } else {
            0
        };

        let job = JobObject::create_kill_on_close()
            .map_err(|e| ApiError::Internal(format!("failed to create Windows JobObject: {e}")))?;

        let broker_exe = self.config.bin_dir.join("foxtrace-broker.exe");
        let receiver_exe = self.config.bin_dir.join("foxtrace-artifact-receiver.exe");
        let recorder_exe = self.config.bin_dir.join("foxtrace-recorder.exe");

        let mut active_session = ActiveSession {
            job,
            session_dir: session_dir.clone(),
            token_file: token_file.clone(),
            control: ControlTarget {
                pipe_name: pipe_ctl.clone(),
                session_id_num,
                token,
            },
            broker: None,
            receiver: None,
            recorder: None,
            browser: None,
        };

        // Spawn foxtrace-broker.exe
        let mut broker_cmd = Command::new(&broker_exe);
        apply_no_window(&mut broker_cmd);
        let mut broker_child = match broker_cmd
            .arg("--pipe-name")
            .arg(&pipe_ev)
            .arg("--token-file")
            .arg(&token_file)
            .arg("--session-id")
            .arg(session_id_num.to_string())
            .arg("--session-dir")
            .arg(&session_dir)
            .arg("--category-mask")
            .arg(format!("0x{:x}", req.category_mask))
            .arg("--expiry-ns")
            .arg(expiry_ns.to_string())
            .arg("--stop-on-stdin-eof")
            .arg("--drain-timeout-ms")
            .arg("3000")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(c) => c,
            Err(e) => {
                active_session.shutdown_and_drain();
                return Err(ApiError::Internal(format!(
                    "failed to spawn broker '{}': {e}",
                    broker_exe.display()
                )));
            }
        };
        let broker_pid = broker_child.id();
        if let Err(err) = active_session.job.assign_pid(broker_pid) {
            let _ = broker_child.kill();
            let _ = broker_child.wait();
            active_session.shutdown_and_drain();
            return Err(ApiError::Internal(format!(
                "failed to assign broker to JobObject: {err}"
            )));
        }
        active_session.broker = Some(broker_child);

        // Spawn foxtrace-artifact-receiver.exe
        let mut receiver_cmd = Command::new(&receiver_exe);
        apply_no_window(&mut receiver_cmd);
        let mut receiver_child = match receiver_cmd
            .arg("--pipe-name")
            .arg(&pipe_art)
            .arg("--token-file")
            .arg(&token_file)
            .arg("--session-id")
            .arg(session_id_num.to_string())
            .arg("--session-dir")
            .arg(&session_dir)
            .arg("--max-bytes")
            .arg(MAX_ARTIFACT_BYTES.to_string())
            .arg("--stop-on-stdin-eof")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(c) => c,
            Err(e) => {
                active_session.shutdown_and_drain();
                return Err(ApiError::Internal(format!(
                    "failed to spawn artifact receiver '{}': {e}",
                    receiver_exe.display()
                )));
            }
        };
        let receiver_pid = receiver_child.id();
        if let Err(err) = active_session.job.assign_pid(receiver_pid) {
            let _ = receiver_child.kill();
            let _ = receiver_child.wait();
            active_session.shutdown_and_drain();
            return Err(ApiError::Internal(format!(
                "failed to assign artifact receiver to JobObject: {err}"
            )));
        }
        active_session.receiver = Some(receiver_child);

        // Optionally spawn foxtrace-recorder.exe when deterministic recording is opted in
        let mut recorder_pid = None;
        if rec_mode != RecordingMode::Off {
            let mut rec_cmd = Command::new(&recorder_exe);
            apply_no_window(&mut rec_cmd);
            let mut rec_child = match rec_cmd
                .arg("--session-id")
                .arg(session_id_num.to_string())
                .arg("--session-dir")
                .arg(&session_dir)
                .arg("--mode")
                .arg(rec_mode.as_str())
                .arg("--max-bytes")
                .arg(DEFAULT_MAX_RECORDING_BYTES.to_string())
                .arg("--pipe-name")
                .arg(&pipe_rec)
                .arg("--token-file")
                .arg(&token_file)
                .arg("--stop-on-stdin-eof")
                .arg("--drain-timeout-ms")
                .arg("3000")
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            {
                Ok(c) => c,
                Err(e) => {
                    active_session.shutdown_and_drain();
                    return Err(ApiError::Internal(format!(
                        "failed to spawn recorder '{}': {e}",
                        recorder_exe.display()
                    )));
                }
            };
            let rpid = rec_child.id();
            if let Err(err) = active_session.job.assign_pid(rpid) {
                let _ = rec_child.kill();
                let _ = rec_child.wait();
                active_session.shutdown_and_drain();
                return Err(ApiError::Internal(format!(
                    "failed to assign recorder to JobObject: {err}"
                )));
            }
            recorder_pid = Some(rpid);
            active_session.recorder = Some(rec_child);
        }

        // Wait for broker, artifact-receiver, and (when enabled) recorder Named Pipes to bind
        // before launching Firefox so no initial pipe connection races or fails closed.
        let pipe_timeout = Duration::from_millis(PIPE_READY_TIMEOUT_MS);
        if let Some(broker_child) = active_session.broker.as_mut()
            && let Err(err) = wait_for_daemon_pipe(&pipe_ev, broker_child, "broker", pipe_timeout)
        {
            active_session.shutdown_and_drain();
            return Err(err);
        }
        if let Some(receiver_child) = active_session.receiver.as_mut()
            && let Err(err) =
                wait_for_daemon_pipe(&pipe_art, receiver_child, "artifact-receiver", pipe_timeout)
        {
            active_session.shutdown_and_drain();
            return Err(err);
        }
        if let Some(rec_child) = active_session.recorder.as_mut()
            && let Err(err) = wait_for_daemon_pipe(&pipe_rec, rec_child, "recorder", pipe_timeout)
        {
            active_session.shutdown_and_drain();
            return Err(err);
        }

        // Optionally spawn foxtrace.exe / camoucat.exe browser process
        let mut browser_pid = None;
        if req.spawn_browser {
            let profile_dir = session_dir.join("profile");
            if let Err(err) = fs::create_dir_all(&profile_dir) {
                active_session.shutdown_and_drain();
                return Err(err.into());
            }
            let browser_exe = resolve_browser_exe(&self.config.browser_exe, &self.config.bin_dir);
            let mut cmd = Command::new(&browser_exe);
            cmd.env("FOXTRACE_PIPE_EV", &pipe_ev)
                .env("FOXTRACE_PIPE_ART", &pipe_art)
                .env("FOXTRACE_PIPE_CTL", &pipe_ctl)
                .env("FOXTRACE_TOKEN_FILE", &token_file)
                .env("FOXTRACE_SESSION_ID", session_id_num.to_string())
                .env("FOXTRACE_CATEGORY_MASK", format!("0x{:x}", req.category_mask))
                .env("FOXTRACE_EXPIRY_NS", expiry_ns.to_string())
                .env("FOXTRACE_QUIET_MODE", if req.quiet_mode { "1" } else { "0" })
                .env(
                    "FOXTRACE_METADATA_ONLY",
                    if req.metadata_only { "1" } else { "0" },
                )
                .env(
                    "FOXTRACE_CAPTURE_CANVAS",
                    if req.capture_canvas_images && !req.metadata_only {
                        "1"
                    } else {
                        "0"
                    },
                )
                .env(
                    "FOXTRACE_WASM_DISPATCH",
                    if req.wasm_dispatch { "1" } else { "0" },
                )
                .env("FOXTRACE_RECORDING_MODE", rec_mode.as_str())
                .env(
                    "FOXTRACE_PAUSING_DEBUGGER",
                    if req.pausing_debugger { "1" } else { "0" },
                )
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            if rec_mode != RecordingMode::Off {
                cmd.env("FOXTRACE_PIPE_REC", &pipe_rec);
            }

            if let Some(cfg_val) = &req.camou_config {
                let serialized = match serde_json::to_string(cfg_val) {
                    Ok(s) => s,
                    Err(err) => {
                        active_session.shutdown_and_drain();
                        return Err(err.into());
                    }
                };
                for (idx, chunk) in split_camou_config_chunks(&serialized, CAMOU_CHUNK_LIMIT)
                    .into_iter()
                    .enumerate()
                {
                    cmd.env(format!("CAMOU_CONFIG_{}", idx + 1), chunk);
                }
            }
            if let Some(proxy) = req.proxy.as_deref()
                && !proxy.trim().is_empty()
            {
                cmd.env("FOXTRACE_PROXY", proxy.trim());
            }
            for arg in build_browser_launch_args(&profile_dir, req.start_url.as_deref()) {
                cmd.arg(arg);
            }

            let mut browser_child = match cmd.spawn() {
                Ok(c) => c,
                Err(e) => {
                    active_session.shutdown_and_drain();
                    return Err(ApiError::Internal(format!(
                        "failed to spawn browser '{}': {e}",
                        browser_exe.display()
                    )));
                }
            };
            let bpid = browser_child.id();
            if let Err(err) = active_session.job.assign_pid(bpid) {
                let _ = browser_child.kill();
                let _ = browser_child.wait();
                active_session.shutdown_and_drain();
                return Err(ApiError::Internal(format!(
                    "failed to assign browser to JobObject: {err}"
                )));
            }
            browser_pid = Some(bpid);
            active_session.browser = Some(browser_child);
        }

        let mut guard = self
            .active
            .lock()
            .map_err(|_| ApiError::Internal("supervisor lock poisoned".to_owned()))?;
        guard.insert(id.clone(), active_session);

        Ok(StartSessionResponse {
            session: StartedSessionInfo {
                id,
                session_id_num,
                session_dir: session_dir.display().to_string(),
                pipe_ev,
                pipe_art,
                pipe_ctl,
                active: true,
                pids: SessionPids {
                    broker: Some(broker_pid),
                    artifact_receiver: Some(receiver_pid),
                    recorder: recorder_pid,
                    browser: browser_pid,
                },
            },
        })
    }

    pub fn stop_session(&self, id: &str) -> Result<StopSessionResponse, ApiError> {
        validate_session_id(id)?;
        self.unregister_control_endpoint(id);
        let active_opt = {
            let mut guard = self
                .active
                .lock()
                .map_err(|_| ApiError::Internal("supervisor lock poisoned".to_owned()))?;
            guard.remove(id)
        };

        let session_dir = if let Some(active) = active_opt {
            let dir = active.session_dir.clone();
            active.shutdown_and_drain();
            let mut meta = read_session_meta(&dir, id);
            meta.stopped_at_unix_ms = Some(unix_time_ms());
            let _ = atomic_write_json(&dir.join("session.json"), &meta);
            dir
        } else {
            resolve_existing_session_dir(&self.config.sessions_dir, id)?
        };

        let completeness = compute_completeness(&session_dir, id, false)?;
        Ok(StopSessionResponse {
            id: id.to_owned(),
            stopped: true,
            completeness,
        })
    }

    pub fn shutdown_all(&self) {
        let sessions: Vec<ActiveSession> = match self.active.lock() {
            Ok(mut guard) => guard.drain().map(|(_, v)| v).collect(),
            Err(_) => Vec::new(),
        };
        for session in sessions {
            session.shutdown_and_drain();
        }
    }
}

impl Drop for SessionSupervisor {
    fn drop(&mut self) {
        self.shutdown_all();
    }
}

pub fn unix_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn validate_start_url(url: &str) -> Result<(), ApiError> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    if trimmed.starts_with('-') {
        return Err(ApiError::BadRequest(
            "start_url must not begin with '-'".to_owned(),
        ));
    }
    if trimmed.starts_with("http://")
        || trimmed.starts_with("https://")
        || trimmed.starts_with("about:")
    {
        Ok(())
    } else {
        Err(ApiError::BadRequest(
            "start_url must use http://, https://, or about: scheme".to_owned(),
        ))
    }
}

/// Joins path segments with `PathBuf::push` so Windows paths always use native `\` separators.
fn join_segments(root: &Path, segments: &[&str]) -> PathBuf {
    let mut path = root.to_path_buf();
    for seg in segments {
        path.push(seg);
    }
    path
}

const BROWSER_EXE_NAMES: [&str; 2] = ["foxtrace.exe", "camoucat.exe"];

const WORKSPACE_BROWSER_DIRS: [&[&str]; 5] = [
    &["dist", "foxtrace-win64"],
    &["dist", "foxtrace-browser-win64"],
    &["browser", "dist", "foxtrace-browser-win64"],
    &[
        "browser",
        "worktree",
        "firefox-159.0",
        "obj-foxtrace-dev",
        "dist",
        "bin",
    ],
    &[
        "browser",
        "worktree",
        "firefox-159.0",
        "obj-foxtrace-release",
        "dist",
        "bin",
    ],
];

/// Auto-discovers the FoxTrace browser executable across `bin_dir` and candidate workspace roots,
/// checking `foxtrace.exe` first and falling back to Camoucat's `camoucat.exe` in each directory.
#[must_use]
pub fn discover_browser_exe_from_roots(bin_dir: &Path, roots: &[PathBuf]) -> PathBuf {
    for name in BROWSER_EXE_NAMES {
        let candidate = bin_dir.join(name);
        if candidate.is_file() {
            return candidate;
        }
    }
    let mut seen = HashSet::new();
    for root in roots {
        if !seen.insert(root.clone()) {
            continue;
        }
        for rel in WORKSPACE_BROWSER_DIRS {
            let dir = join_segments(root, rel);
            for name in BROWSER_EXE_NAMES {
                let candidate = dir.join(name);
                if candidate.is_file() {
                    return candidate;
                }
            }
        }
    }
    bin_dir.join("foxtrace.exe")
}

/// Auto-discovers the FoxTrace browser executable from `bin_dir`, its ancestor directories
/// (up to 3 levels, e.g. `target/release` -> repo root), and the current working directory.
#[must_use]
pub fn discover_browser_exe(bin_dir: &Path) -> PathBuf {
    let mut roots = Vec::new();
    let mut cursor = Some(bin_dir.to_path_buf());
    for _ in 0..4 {
        if let Some(dir) = cursor {
            let parent = dir.parent().map(Path::to_path_buf);
            roots.push(dir);
            cursor = parent;
        } else {
            break;
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        roots.push(cwd);
    }
    discover_browser_exe_from_roots(bin_dir, &roots)
}

fn resolve_browser_exe(configured: &Path, bin_dir: &Path) -> PathBuf {
    if configured.is_file() {
        return configured.to_path_buf();
    }
    if configured == bin_dir.join("foxtrace.exe") {
        return discover_browser_exe(bin_dir);
    }
    configured.to_path_buf()
}

/// Builds isolated Firefox launch arguments (`-wait-for-browser -profile <dir> -no-remote [start_url]`).
/// Passing `-wait-for-browser` keeps the Windows Firefox launcher alive until the real Parent
/// browser process exits so graceful `WM_CLOSE` and pipe draining synchronize deterministically.
#[must_use]
pub fn build_browser_launch_args(profile_dir: &Path, start_url: Option<&str>) -> Vec<OsString> {
    let mut args = vec![
        OsString::from("-wait-for-browser"),
        OsString::from("-profile"),
        profile_dir.as_os_str().to_os_string(),
        OsString::from("-no-remote"),
    ];
    if let Some(url) = start_url {
        let trimmed = url.trim();
        if !trimmed.is_empty() {
            args.push(OsString::from(trimmed));
        }
    }
    args
}

/// Splits a UTF-8 JSON string into environment-safe chunks of at most `max_bytes` bytes each,
/// always breaking on UTF-8 character boundaries.
#[must_use]
pub fn split_camou_config_chunks(json: &str, max_bytes: usize) -> Vec<String> {
    let limit = max_bytes.max(16);
    let mut chunks = Vec::new();
    let mut start = 0usize;
    while start < json.len() {
        let mut end = (start + limit).min(json.len());
        while end > start && !json.is_char_boundary(end) {
            end -= 1;
        }
        if end == start {
            break;
        }
        chunks.push(json[start..end].to_owned());
        start = end;
    }
    chunks
}
