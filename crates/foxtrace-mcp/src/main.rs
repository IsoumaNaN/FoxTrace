use std::io;
use std::path::PathBuf;

use anyhow::Result;
use clap::Parser;
use foxtrace_mcp::McpServer;

#[derive(Debug, Parser)]
#[command(
    name = "foxtrace-mcp",
    about = "Stdio JSON-RPC 2.0 MCP server for read-only FoxTrace reverse-engineering sessions"
)]
struct Cli {
    /// Root directory containing FoxTrace capture sessions.
    #[arg(long, env = "FOXTRACE_SESSIONS_DIR", default_value = "sessions")]
    sessions_dir: PathBuf,

    /// Optional path to standalone foxtrace-deob.exe worker binary.
    #[arg(long, env = "FOXTRACE_DEOB_EXE")]
    deob_exe: Option<PathBuf>,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let server = McpServer::new(cli.sessions_dir, cli.deob_exe);
    let stdin = io::stdin();
    let stdout = io::stdout();
    server.serve_stdio(stdin.lock(), stdout.lock())?;
    Ok(())
}
