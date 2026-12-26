use std::process::ExitCode;

use anyhow::Result;
use clap::Parser;
use foxtrace_proto::RecordingMode;
use foxtrace_recorder::{
    verify_recording_path, RecorderArgs, RecorderServer, RecorderServiceConfig,
};
use tokio::sync::watch;

#[tokio::main]
async fn main() -> Result<ExitCode> {
    let args = RecorderArgs::parse();

    if let Some(verify_path) = &args.verify {
        let summary = verify_recording_path(verify_path, args.session_id, RecordingMode::Off, 0)?;
        if summary.verified {
            println!(
                "VERIFIED: {} file(s), {} chunk(s), {} byte(s)",
                summary.total_files, summary.total_chunks, summary.total_bytes
            );
            return Ok(ExitCode::SUCCESS);
        }
        eprintln!(
            "VERIFICATION FAILED: {}",
            summary.errors.join("; ")
        );
        return Ok(ExitCode::FAILURE);
    }

    if let Some(summary_path) = &args.replay_summary {
        let summary = verify_recording_path(summary_path, args.session_id, RecordingMode::Off, 0)?;
        let json = serde_json::to_string_pretty(&summary)?;
        println!("{json}");
        return Ok(if summary.verified {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        });
    }

    let config = RecorderServiceConfig::from_args(&args)?;
    let server = RecorderServer::bind(config)?;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let stop_on_stdin_eof = args.stop_on_stdin_eof;

    tokio::spawn(async move {
        if stop_on_stdin_eof {
            let stdin_eof = tokio::task::spawn_blocking(|| {
                use std::io::Read;
                let mut stdin = std::io::stdin().lock();
                let mut buf = [0u8; 64];
                while let Ok(n) = stdin.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                }
            });
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = stdin_eof => {}
            }
        } else {
            let _ = tokio::signal::ctrl_c().await;
        }
        let _ = shutdown_tx.send(true);
    });

    let report = server.serve(shutdown_rx).await?;
    Ok(if report.summary.verified {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}
