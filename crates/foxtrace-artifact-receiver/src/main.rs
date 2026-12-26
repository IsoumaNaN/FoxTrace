use anyhow::Result;
use clap::Parser;
use foxtrace_artifact_receiver::{ArtifactReceiverServer, ReceiverArgs, ReceiverConfig};
use tokio::sync::watch;

#[tokio::main]
async fn main() -> Result<()> {
    let args = ReceiverArgs::parse();
    let config = ReceiverConfig::from_args(&args)?;
    let server = ArtifactReceiverServer::bind(config)?;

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

    let _stats = server.serve(shutdown_rx).await?;
    Ok(())
}
