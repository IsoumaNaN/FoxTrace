use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::Parser;
use foxtrace_proto::{load_token_file, LOCAL_IPC_TOKEN_SIZE, MAX_ARTIFACT_BYTES};

/// Parse a `u64` from decimal or `0x` hexadecimal.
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
    name = "foxtrace-artifact-receiver",
    version,
    about = "FoxTrace authenticated Windows Named Pipe content-addressed artifact store"
)]
pub struct ReceiverArgs {
    /// Windows Named Pipe path (e.g. \\.\pipe\foxtrace-art-<sid>-<pid>).
    #[arg(long, env = "FOXTRACE_PIPE_ART")]
    pub pipe_name: String,

    /// Path to 64-char hex 256-bit session authentication token file.
    #[arg(long, env = "FOXTRACE_TOKEN_FILE")]
    pub token_file: PathBuf,

    /// Numeric 64-bit session identifier (decimal or 0x hex).
    #[arg(long, env = "FOXTRACE_SESSION_ID", value_parser = parse_u64_hex_or_dec)]
    pub session_id: u64,

    /// Local session directory where blobs/ and manifest.jsonl are written.
    #[arg(long, env = "FOXTRACE_SESSION_DIR")]
    pub session_dir: PathBuf,

    /// Maximum permitted body size in bytes per artifact (capped at protocol 64 MiB).
    #[arg(
        long,
        env = "FOXTRACE_MAX_ARTIFACT_BYTES",
        value_parser = parse_u64_hex_or_dec,
        default_value_t = MAX_ARTIFACT_BYTES
    )]
    pub max_bytes: u64,

    /// Maximum time in milliseconds to drain active clients during graceful shutdown.
    #[arg(long, default_value_t = 3000)]
    pub drain_timeout_ms: u64,

    /// Also initiate graceful shutdown when stdin reaches EOF (for supervisor control).
    #[arg(long, default_value_t = false)]
    pub stop_on_stdin_eof: bool,
}

#[derive(Debug, Clone)]
pub struct ReceiverConfig {
    pub pipe_name: String,
    pub token: [u8; LOCAL_IPC_TOKEN_SIZE],
    pub session_id: u64,
    pub session_dir: PathBuf,
    pub max_bytes: u64,
    pub drain_timeout_ms: u64,
}

impl ReceiverConfig {
    pub fn from_args(args: &ReceiverArgs) -> Result<Self> {
        let token = load_token_file(&args.token_file).with_context(|| {
            format!(
                "failed to load artifact receiver token from {}",
                args.token_file.display()
            )
        })?;
        Ok(Self {
            pipe_name: args.pipe_name.clone(),
            token,
            session_id: args.session_id,
            session_dir: args.session_dir.clone(),
            max_bytes: args.max_bytes.min(MAX_ARTIFACT_BYTES),
            drain_timeout_ms: args.drain_timeout_ms,
        })
    }

    #[must_use]
    pub fn effective_max_bytes(&self) -> u64 {
        self.max_bytes.min(MAX_ARTIFACT_BYTES)
    }
}
