use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use foxtrace_proto::win_pipe::create_restricted_pipe_server;
use foxtrace_proto::{
    BrokerStopSummary, EventRecord, LocalIpcHello, EVENT_RECORD_SIZE, LOCAL_IPC_HELLO_SIZE,
    LOCAL_IPC_TOKEN_SIZE,
};
use tokio::io::AsyncReadExt;
use tokio::net::windows::named_pipe::NamedPipeServer;
use tokio::sync::{mpsc, watch, Semaphore};
use tokio::task::JoinSet;
use tokio::time::{self, Instant, MissedTickBehavior};

use crate::config::BrokerConfig;
use crate::store::BrokerStore;

const MAX_CONCURRENT_CLIENTS: usize = 64;
const EVENT_CHANNEL_CAPACITY: usize = 4096;
const BATCH_CHANNEL_CAPACITY: usize = 16;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const WIN32_ERROR_BROKEN_PIPE: i32 = 109;

pub struct BrokerServer {
    config: BrokerConfig,
    first_pipe: NamedPipeServer,
    store: BrokerStore,
}

impl BrokerServer {
    /// Synchronously bind the first restricted Windows Named Pipe instance and
    /// open `events.jsonl` + `index.sqlite` so clients can connect immediately.
    pub fn bind(config: BrokerConfig) -> Result<Self> {
        let store = BrokerStore::open(
            &config.session_dir,
            config.session_id,
            config.category_mask,
            config.expiry_ns,
        )?;
        let first_pipe = create_restricted_pipe_server(&config.pipe_name, true)
            .with_context(|| format!("failed to bind event pipe {}", config.pipe_name))?;
        Ok(Self {
            config,
            first_pipe,
            store,
        })
    }

    /// Run the broker accept, batching, and writer loops until `shutdown_rx` signals `true`,
    /// then drain active clients and atomically write `broker_stop.json`.
    pub async fn serve(self, mut shutdown_rx: watch::Receiver<bool>) -> Result<BrokerStopSummary> {
        let BrokerServer {
            config,
            first_pipe: mut current_pipe,
            mut store,
        } = self;

        let (event_tx, mut event_rx) = mpsc::channel::<EventRecord>(EVENT_CHANNEL_CAPACITY);
        let (batch_tx, mut batch_rx) = mpsc::channel::<Vec<EventRecord>>(BATCH_CHANNEL_CAPACITY);

        let writer_handle = tokio::task::spawn_blocking(move || -> Result<BrokerStore> {
            while let Some(batch) = batch_rx.blocking_recv() {
                store.ingest_batch(&batch)?;
            }
            Ok(store)
        });

        let batch_size = config.batch_size;
        let flush_interval = Duration::from_millis(config.flush_interval_ms);
        let batcher_handle = tokio::spawn(async move {
            let mut batch: Vec<EventRecord> = Vec::with_capacity(batch_size);
            let mut ticker = time::interval(flush_interval);
            ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    maybe_rec = event_rx.recv() => {
                        match maybe_rec {
                            Some(rec) => {
                                batch.push(rec);
                                if batch.len() >= batch_size {
                                    let to_send = std::mem::replace(&mut batch, Vec::with_capacity(batch_size));
                                    if batch_tx.send(to_send).await.is_err() {
                                        break;
                                    }
                                }
                            }
                            None => {
                                if !batch.is_empty() {
                                    let _ = batch_tx.send(batch).await;
                                }
                                break;
                            }
                        }
                    }
                    _ = ticker.tick() => {
                        if !batch.is_empty() {
                            let to_send = std::mem::replace(&mut batch, Vec::with_capacity(batch_size));
                            if batch_tx.send(to_send).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        });

        let auth_failures = Arc::new(AtomicU64::new(0));
        let completed_clients = Arc::new(AtomicU64::new(0));
        let client_permits = Arc::new(Semaphore::new(MAX_CONCURRENT_CLIENTS));
        let mut client_tasks: JoinSet<()> = JoinSet::new();

        // Accept loop
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            // Reap finished client handles opportunistically.
            while client_tasks.try_join_next().is_some() {}

            tokio::select! {
                conn_res = current_pipe.connect() => {
                    match conn_res {
                        Ok(()) => {
                            let connected = current_pipe;
                            match create_restricted_pipe_server(&config.pipe_name, false) {
                                Ok(next_pipe) => {
                                    current_pipe = next_pipe;
                                }
                                Err(err) => {
                                    drop(connected);
                                    return Err(err).context("failed to create subsequent event pipe instance");
                                }
                            }
                            spawn_client_if_permitted(
                                connected,
                                &client_permits,
                                &mut client_tasks,
                                config.session_id,
                                config.token,
                                event_tx.clone(),
                                Arc::clone(&auth_failures),
                                Arc::clone(&completed_clients),
                            );
                        }
                        Err(_) => {
                            // Recreate pipe instance on transient connect error and re-check shutdown.
                            current_pipe = create_restricted_pipe_server(&config.pipe_name, false)
                                .context("failed to recreate event pipe after connect error")?;
                        }
                    }
                }
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }

        // Stop accepting new clients immediately.
        drop(current_pipe);
        // Drop the broker's sender so once all client tasks finish, batcher terminates.
        drop(event_tx);

        // Drain active client connections up to drain_timeout_ms.
        let drain_deadline = Instant::now() + Duration::from_millis(config.drain_timeout_ms);
        while !client_tasks.is_empty() {
            let now = Instant::now();
            if now >= drain_deadline {
                break;
            }
            let remaining = drain_deadline.saturating_duration_since(now);
            match time::timeout(remaining, client_tasks.join_next()).await {
                Ok(Some(_)) => {}
                Ok(None) => break,
                Err(_) => break,
            }
        }

        let timed_out_clients = client_tasks.len() as u64;
        if timed_out_clients > 0 {
            client_tasks.abort_all();
            while client_tasks.join_next().await.is_some() {}
        }

        let _ = batcher_handle.await;
        let mut store = writer_handle
            .await
            .context("broker writer task panicked")??;

        let drained_clients = completed_clients.load(Ordering::Acquire);
        let total_auth_failures = auth_failures.load(Ordering::Acquire);
        let clean_shutdown = timed_out_clients == 0;

        let summary = tokio::task::spawn_blocking(move || {
            store.finalize_and_write_stop(
                clean_shutdown,
                drained_clients,
                timed_out_clients,
                total_auth_failures,
            )
        })
        .await
        .context("broker finalize task panicked")??;

        Ok(summary)
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_client_if_permitted(
    pipe: NamedPipeServer,
    permits: &Arc<Semaphore>,
    client_tasks: &mut JoinSet<()>,
    session_id: u64,
    token: [u8; LOCAL_IPC_TOKEN_SIZE],
    event_tx: mpsc::Sender<EventRecord>,
    auth_failures: Arc<AtomicU64>,
    completed_clients: Arc<AtomicU64>,
) {
    let Ok(permit) = Arc::clone(permits).try_acquire_owned() else {
        // Fail closed when concurrent client limit is reached.
        drop(pipe);
        return;
    };
    client_tasks.spawn(async move {
        let _permit = permit;
        handle_client(
            pipe,
            session_id,
            token,
            event_tx,
            auth_failures,
            completed_clients,
        )
        .await;
    });
}

async fn handle_client(
    mut pipe: NamedPipeServer,
    expected_session_id: u64,
    expected_token: [u8; LOCAL_IPC_TOKEN_SIZE],
    event_tx: mpsc::Sender<EventRecord>,
    auth_failures: Arc<AtomicU64>,
    completed_clients: Arc<AtomicU64>,
) {
    let mut hello_buf = [0u8; LOCAL_IPC_HELLO_SIZE];
    let hello_read = time::timeout(HANDSHAKE_TIMEOUT, pipe.read_exact(&mut hello_buf)).await;
    match hello_read {
        Ok(Ok(_)) => {
            let hello = LocalIpcHello::from_bytes(&hello_buf);
            if hello.verify(expected_session_id, &expected_token).is_err() {
                auth_failures.fetch_add(1, Ordering::AcqRel);
                return;
            }
        }
        Ok(Err(_)) | Err(_) => {
            auth_failures.fetch_add(1, Ordering::AcqRel);
            return;
        }
    }

    let mut rec_buf = [0u8; EVENT_RECORD_SIZE];
    loop {
        match read_exact_or_clean_eof(&mut pipe, &mut rec_buf).await {
            Ok(true) => {
                let record = EventRecord::from_bytes(&rec_buf);
                if event_tx.send(record).await.is_err() {
                    break;
                }
            }
            Ok(false) => {
                completed_clients.fetch_add(1, Ordering::AcqRel);
                break;
            }
            Err(_) => {
                break;
            }
        }
    }
}

/// Read exactly `buf.len()` bytes. Returns `Ok(false)` on clean EOF at byte 0,
/// `Ok(true)` on a complete frame, or `Err` on broken pipe / truncated frame.
async fn read_exact_or_clean_eof(pipe: &mut NamedPipeServer, buf: &mut [u8]) -> io::Result<bool> {
    let mut offset = 0usize;
    while offset < buf.len() {
        match pipe.read(&mut buf[offset..]).await {
            Ok(0) => {
                if offset == 0 {
                    return Ok(false);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated EventRecord frame",
                ));
            }
            Ok(n) => {
                offset += n;
            }
            Err(e) if e.raw_os_error() == Some(WIN32_ERROR_BROKEN_PIPE) && offset == 0 => {
                // ERROR_BROKEN_PIPE (109) at frame boundary means client closed the pipe cleanly.
                return Ok(false);
            }
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}
