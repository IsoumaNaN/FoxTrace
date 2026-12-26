use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use clap::Parser;
use foxtrace_proto::{
    load_token_file, RecordingMode, DEFAULT_MAX_RECORDING_BYTES, LOCAL_IPC_TOKEN_SIZE,
};

/// Parse a `u64` from decimal (`536870912`) or `0x` hex (`0x20000000`).
pub fn parse_u64_hex_or_dec(input: &str) -> std::result::Result<u64, String> {
    let trimmed = input.trim();
    if let Some(hex_str) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex_str, 16)
            .map_err(|e| format!("invalid hex integer '{input}': {e}"))
    } else {
        trimmed
            .parse::<u64>()
            .map_err(|e| format!("invalid decimal integer '{input}': {e}"))
    }
}

#[derive(Debug, Clone, Parser)]
#[command(
    name = "foxtrace-recorder",
    version,
    about = "FoxTrace M4 deterministic execution recorder (.ftrec writer, verifier, replay summary)"
)]
pub struct RecorderArgs {
    /// Offline mode: verify `.ftrec` file or recording directory SHA-256 integrity and framing.
    #[arg(long, conflicts_with = "replay_summary")]
    pub verify: Option<PathBuf>,

    /// Offline mode: verify and emit deterministic replay summary JSON to stdout.
    #[arg(long, conflicts_with = "verify")]
    pub replay_summary: Option<PathBuf>,

    /// Optional expected session_id check when running `--verify` or `--replay-summary`,
    /// or required session_id in live recording service mode.
    #[arg(long, env = "FOXTRACE_SESSION_ID", value_parser = parse_u64_hex_or_dec)]
    pub session_id: Option<u64>,

    /// Session directory (`<session_dir>/recording/` holds `.ftrec` files and `summary.json`).
    #[arg(long, env = "FOXTRACE_SESSION_DIR")]
    pub session_dir: Option<PathBuf>,

    /// Recording detail level (`off`, `light`, or `complete`).
    #[arg(long, env = "FOXTRACE_RECORDING_MODE", default_value = "light")]
    pub mode: RecordingMode,

    /// Hard disk byte cap across all `.ftrec` files in this session (default 512 MiB).
    #[arg(
        long,
        env = "FOXTRACE_RECORDING_MAX_BYTES",
        value_parser = parse_u64_hex_or_dec,
        default_value_t = DEFAULT_MAX_RECORDING_BYTES
    )]
    pub max_bytes: u64,

    /// Optional restricted Windows Named Pipe for streaming recording chunks
    /// (e.g. `\\.\pipe\foxtrace-rec-<session_hex>-<pid>`).
    #[arg(long, env = "FOXTRACE_PIPE_REC")]
    pub pipe_name: Option<String>,

    /// Path to 256-bit hex token file (required when `--pipe-name` is set).
    #[arg(long, env = "FOXTRACE_TOKEN_FILE")]
    pub token_file: Option<PathBuf>,

    /// Optional ring-segment directory to drain `*.ftring` files from
    /// (defaults to `<session_dir>/recording/.ring`).
    #[arg(long, env = "FOXTRACE_RECORDING_RING_DIR")]
    pub ring_dir: Option<PathBuf>,

    /// Poll interval in milliseconds for draining `*.ftring` files from `--ring-dir`.
    #[arg(long, default_value_t = 100)]
    pub poll_interval_ms: u64,

    /// Maximum time in milliseconds to drain active streams during graceful shutdown.
    #[arg(long, default_value_t = 3000)]
    pub drain_timeout_ms: u64,

    /// Also initiate graceful stop/drain when stdin reaches EOF (for supervisor control).
    #[arg(long, default_value_t = false)]
    pub stop_on_stdin_eof: bool,
}

#[derive(Debug, Clone)]
pub struct RecorderServiceConfig {
    pub session_id: u64,
    pub session_dir: PathBuf,
    pub mode: RecordingMode,
    pub max_bytes: u64,
    pub pipe_name: Option<String>,
    pub token: Option<[u8; LOCAL_IPC_TOKEN_SIZE]>,
    pub ring_dir: PathBuf,
    pub poll_interval_ms: u64,
    pub drain_timeout_ms: u64,
}

impl RecorderServiceConfig {
    pub fn from_args(args: &RecorderArgs) -> Result<Self> {
        let session_id = args
            .session_id
            .context("--session-id is required in recording service mode")?;
        let session_dir = args
            .session_dir
            .clone()
            .context("--session-dir is required in recording service mode")?;

        let token = match (&args.pipe_name, &args.token_file) {
            (Some(_), Some(path)) => Some(load_token_file(path).with_context(|| {
                format!("failed to load recorder token from {}", path.display())
            })?),
            (Some(_), None) => {
                bail!("--token-file is required whenever --pipe-name is specified");
            }
            (None, _) => None,
        };

        let ring_dir = args
            .ring_dir
            .clone()
            .unwrap_or_else(|| session_dir.join("recording").join(".ring"));

        Ok(Self {
            session_id,
            session_dir,
            mode: args.mode,
            max_bytes: args.max_bytes,
            pipe_name: args.pipe_name.clone(),
            token,
            ring_dir,
            poll_interval_ms: args.poll_interval_ms.max(10),
            drain_timeout_ms: args.drain_timeout_ms,
        })
    }
}
