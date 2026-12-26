use std::fs;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use clap::Parser;
use foxtrace_backend::backend_detect::load_rules;
use foxtrace_backend::security::validate_loopback_host;
use foxtrace_backend::supervisor::{SessionSupervisor, SupervisorConfig, discover_browser_exe};
use foxtrace_backend::{AppState, build_router};
use foxtrace_proto::generate_token;
use serde_json::json;

#[derive(Debug, Parser)]
#[command(
    name = "foxtrace-backend",
    about = "FoxTrace loopback-only HTTP Analysis Backend & Windows JobObject Session Supervisor"
)]
struct Cli {
    /// Bind address (strictly loopback: 127.0.0.1 or ::1).
    #[arg(long, env = "FOXTRACE_BACKEND_HOST", default_value = "127.0.0.1")]
    host: String,

    /// TCP port (0 selects an OS-assigned ephemeral port).
    #[arg(long, env = "FOXTRACE_BACKEND_PORT", default_value_t = 47100)]
    port: u16,

    /// Per-instance bearer authentication token.
    #[arg(long, env = "FOXTRACE_BACKEND_TOKEN")]
    token: Option<String>,

    /// Path to a file containing the hex bearer authentication token.
    #[arg(long, env = "FOXTRACE_BACKEND_TOKEN_FILE")]
    token_file: Option<PathBuf>,

    /// Root directory storing FoxTrace capture sessions.
    #[arg(long, env = "FOXTRACE_SESSIONS_DIR", default_value = "sessions")]
    sessions_dir: PathBuf,

    /// Directory containing foxtrace-broker.exe, foxtrace-artifact-receiver.exe, foxtrace-deob.exe.
    #[arg(long, env = "FOXTRACE_BIN_DIR")]
    bin_dir: Option<PathBuf>,

    /// Path to FoxTrace/Camoucat Firefox browser executable.
    #[arg(long, env = "FOXTRACE_BROWSER_EXE")]
    browser_exe: Option<PathBuf>,

    /// Path to standalone foxtrace-deob.exe worker binary.
    #[arg(long, env = "FOXTRACE_DEOB_EXE")]
    deob_exe: Option<PathBuf>,

    /// Optional custom backend signature detection rules JSON file.
    #[arg(long, env = "FOXTRACE_RULES_FILE")]
    rules_file: Option<PathBuf>,
}

fn resolve_bearer_token(cli: &Cli) -> Result<String> {
    if let Some(tok) = &cli.token {
        let trimmed = tok.trim();
        if trimmed.len() < 16 {
            bail!("--token must be at least 16 characters long");
        }
        return Ok(trimmed.to_owned());
    }
    if let Some(path) = &cli.token_file {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read token file {}", path.display()))?;
        let trimmed = raw.trim();
        if trimmed.len() < 16 {
            bail!("token in {} must be at least 16 characters", path.display());
        }
        return Ok(trimmed.to_owned());
    }
    let bytes = generate_token().context("CSPRNG bearer token generation failed")?;
    Ok(hex::encode(bytes))
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let ip = validate_loopback_host(&cli.host).map_err(|e| anyhow::anyhow!("{e}"))?;
    let bearer_token = resolve_bearer_token(&cli)?;

    fs::create_dir_all(&cli.sessions_dir).with_context(|| {
        format!(
            "failed to create sessions directory {}",
            cli.sessions_dir.display()
        )
    })?;

    let default_bin_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("."));
    let bin_dir = cli.bin_dir.unwrap_or(default_bin_dir);
    let browser_exe = cli
        .browser_exe
        .unwrap_or_else(|| discover_browser_exe(&bin_dir));
    let deob_exe = cli
        .deob_exe
        .or_else(|| {
            let candidate = bin_dir.join("foxtrace-deob.exe");
            candidate.is_file().then_some(candidate)
        });

    let backend_rules = load_rules(cli.rules_file.as_deref())
        .map_err(|e| anyhow::anyhow!("failed to load backend rules: {e}"))?;

    let state = Arc::new(AppState {
        bearer_token,
        sessions_dir: cli.sessions_dir.clone(),
        deob_exe,
        backend_rules,
        supervisor: SessionSupervisor::new(SupervisorConfig {
            sessions_dir: cli.sessions_dir.clone(),
            bin_dir,
            browser_exe,
        }),
    });

    let app = build_router(Arc::clone(&state));
    let addr = SocketAddr::new(ip, cli.port);
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .with_context(|| format!("failed to bind loopback listener on {addr}"))?;
    let bound = listener.local_addr()?;

    let ready = json!({
        "ready": true,
        "host": bound.ip().to_string(),
        "port": bound.port(),
        "sessions_dir": cli.sessions_dir.display().to_string()
    });
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{ready}")?;
    stdout.flush()?;
    drop(stdout);

    let shutdown_state = Arc::clone(&state);
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            let _ = tokio::signal::ctrl_c().await;
            shutdown_state.supervisor.shutdown_all();
        })
        .await
        .context("axum HTTP server error")?;

    state.supervisor.shutdown_all();
    Ok(())
}
