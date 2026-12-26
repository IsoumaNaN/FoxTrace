use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::Parser;
use foxtrace_proto::{load_token_file, ALL_CATEGORIES_MASK, LOCAL_IPC_TOKEN_SIZE};

/// Parse a `u64` from either decimal (`8190`) or hexadecimal (`0x1ffe` / `0X1FFE`).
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
    name = "foxtrace-broker",
    version,
    about = "FoxTrace authenticated Windows Named Pipe event broker (JSONL + SQLite WAL)"
)]
pub struct BrokerArgs {
    /// Windows Named Pipe path (e.g. \\.\pipe\foxtrace-ev-<sid>-<pid>).
    #[arg(long, env = "FOXTRACE_PIPE_EV")]
    pub pipe_name: String,

    /// Path to 64-char hex 256-bit session authentication token file.
    #[arg(long, env = "FOXTRACE_TOKEN_FILE")]
    pub token_file: PathBuf,

    /// Numeric 64-bit session identifier (decimal or 0x hex).
    #[arg(long, env = "FOXTRACE_SESSION_ID", value_parser = parse_u64_hex_or_dec)]
    pub session_id: u64,

    /// Local directory for events.jsonl, index.sqlite, and broker_stop.json.
    #[arg(long, env = "FOXTRACE_SESSION_DIR")]
    pub session_dir: PathBuf,

    /// Allowed EventCategory bitmask (decimal or 0x hex; default enables all categories).
    #[arg(
        long,
        env = "FOXTRACE_CATEGORY_MASK",
        value_parser = parse_u64_hex_or_dec,
        default_value_t = ALL_CATEGORIES_MASK
    )]
    pub category_mask: u64,

    /// Optional QPC monotonic expiry timestamp in nanoseconds (0 disables expiry).
    #[arg(
        long,
        env = "FOXTRACE_EXPIRY_NS",
        value_parser = parse_u64_hex_or_dec,
        default_value_t = 0
    )]
    pub expiry_ns: u64,

    /// Batch flush interval in milliseconds.
    #[arg(long, default_value_t = 50)]
    pub flush_interval_ms: u64,

    /// Maximum number of records buffered before forcing a SQLite/JSONL batch flush.
    #[arg(long, default_value_t = 256)]
    pub batch_size: usize,

    /// Maximum time in milliseconds to drain active clients during graceful shutdown.
    #[arg(long, default_value_t = 3000)]
    pub drain_timeout_ms: u64,

    /// Also initiate graceful stop/drain when stdin reaches EOF (for parent supervisor control).
    #[arg(long, default_value_t = false)]
    pub stop_on_stdin_eof: bool,
}

#[derive(Debug, Clone)]
pub struct BrokerConfig {
    pub pipe_name: String,
    pub token: [u8; LOCAL_IPC_TOKEN_SIZE],
    pub session_id: u64,
    pub session_dir: PathBuf,
    pub category_mask: u64,
    pub expiry_ns: u64,
    pub flush_interval_ms: u64,
    pub batch_size: usize,
    pub drain_timeout_ms: u64,
}

impl BrokerConfig {
    pub fn from_args(args: &BrokerArgs) -> Result<Self> {
        let token = load_token_file(&args.token_file).with_context(|| {
            format!(
                "failed to load broker token from {}",
                args.token_file.display()
            )
        })?;
        Ok(Self {
            pipe_name: args.pipe_name.clone(),
            token,
            session_id: args.session_id,
            session_dir: args.session_dir.clone(),
            category_mask: args.category_mask,
            expiry_ns: args.expiry_ns,
            flush_interval_ms: args.flush_interval_ms.max(5),
            batch_size: args.batch_size.clamp(1, 4096),
            drain_timeout_ms: args.drain_timeout_ms,
        })
    }
}
