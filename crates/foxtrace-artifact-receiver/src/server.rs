use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use foxtrace_proto::win_pipe::create_restricted_pipe_server;
use foxtrace_proto::{
    ArtifactAck, ArtifactAckStatus, ArtifactDecodeError, ArtifactFrameHeader, LocalIpcHello,
    ARTIFACT_HEADER_SIZE, LOCAL_IPC_HELLO_SIZE,
};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::windows::named_pipe::NamedPipeServer;
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinSet;
use tokio::time::{self, Instant};

use crate::config::ReceiverConfig;
use crate::store::{ArtifactCommitRequest, ArtifactStore};

const MAX_CONCURRENT_CLIENTS: usize = 64;
const STREAM_CHUNK_SIZE: usize = 64 * 1024;
const IN_MEMORY_FAST_PATH_MAX_BYTES: u64 = 256 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const IO_CHUNK_TIMEOUT: Duration = Duration::from_secs(30);
const WIN32_ERROR_BROKEN_PIPE: i32 = 109;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReceiverStats {
    pub clean_shutdown: bool,
    pub committed_artifacts: u64,
    pub deduplicated_artifacts: u64,
    pub refused_artifacts: u64,
    pub auth_failures: u64,
    pub aborted_streams: u64,
    pub timed_out_clients: u64,
}

#[derive(Default)]
struct AtomicCounters {
    committed_artifacts: AtomicU64,
    deduplicated_artifacts: AtomicU64,
    refused_artifacts: AtomicU64,
    auth_failures: AtomicU64,
    aborted_streams: AtomicU64,
}

pub struct ArtifactReceiverServer {
    config: ReceiverConfig,
    first_pipe: NamedPipeServer,
    store: Arc<ArtifactStore>,
}

impl ArtifactReceiverServer {
    /// Synchronously initialize the blob store and bind the first restricted
    /// Windows Named Pipe instance so clients can connect immediately.
    pub fn bind(config: ReceiverConfig) -> Result<Self> {
        let store = Arc::new(ArtifactStore::open(&config.session_dir)?);
        let first_pipe = create_restricted_pipe_server(&config.pipe_name, true)
            .with_context(|| format!("failed to bind artifact pipe {}", config.pipe_name))?;
        Ok(Self {
            config,
            first_pipe,
            store,
        })
    }

    /// Accept and process artifact streams until `shutdown_rx` signals `true`,
    /// then drain active transfers up to `drain_timeout_ms`.
    pub async fn serve(self, mut shutdown_rx: watch::Receiver<bool>) -> Result<ReceiverStats> {
        let ArtifactReceiverServer {
            config,
            first_pipe: mut current_pipe,
            store,
        } = self;

        let config = Arc::new(config);
        let counters = Arc::new(AtomicCounters::default());
        let client_permits = Arc::new(Semaphore::new(MAX_CONCURRENT_CLIENTS));
        let mut client_tasks: JoinSet<()> = JoinSet::new();

        loop {
            if *shutdown_rx.borrow() {
                break;
            }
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
                                    return Err(err).context("failed to create subsequent artifact pipe instance");
                                }
                            }
                            spawn_client_if_permitted(
                                connected,
                                &client_permits,
                                &mut client_tasks,
                                Arc::clone(&config),
                                Arc::clone(&store),
                                Arc::clone(&counters),
                            );
                        }
                        Err(_) => {
                            current_pipe = create_restricted_pipe_server(&config.pipe_name, false)
                                .context("failed to recreate artifact pipe after connect error")?;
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

        drop(current_pipe);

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

        let store_for_flush = Arc::clone(&store);
        tokio::task::spawn_blocking(move || store_for_flush.flush_manifest())
            .await
            .context("artifact manifest flush task panicked")??;

        Ok(ReceiverStats {
            clean_shutdown: timed_out_clients == 0,
            committed_artifacts: counters.committed_artifacts.load(Ordering::Acquire),
            deduplicated_artifacts: counters.deduplicated_artifacts.load(Ordering::Acquire),
            refused_artifacts: counters.refused_artifacts.load(Ordering::Acquire),
            auth_failures: counters.auth_failures.load(Ordering::Acquire),
            aborted_streams: counters.aborted_streams.load(Ordering::Acquire),
            timed_out_clients,
        })
    }
}

fn spawn_client_if_permitted(
    pipe: NamedPipeServer,
    permits: &Arc<Semaphore>,
    client_tasks: &mut JoinSet<()>,
    config: Arc<ReceiverConfig>,
    store: Arc<ArtifactStore>,
    counters: Arc<AtomicCounters>,
) {
    let Ok(permit) = Arc::clone(permits).try_acquire_owned() else {
        drop(pipe);
        return;
    };
    client_tasks.spawn(async move {
        let _permit = permit;
        handle_client(pipe, config, store, counters).await;
    });
}

async fn handle_client(
    mut pipe: NamedPipeServer,
    config: Arc<ReceiverConfig>,
    store: Arc<ArtifactStore>,
    counters: Arc<AtomicCounters>,
) {
    let mut hello_buf = [0u8; LOCAL_IPC_HELLO_SIZE];
    match time::timeout(HANDSHAKE_TIMEOUT, pipe.read_exact(&mut hello_buf)).await {
        Ok(Ok(_)) => {
            let hello = LocalIpcHello::from_bytes(&hello_buf);
            if hello.verify(config.session_id, &config.token).is_err() {
                counters.auth_failures.fetch_add(1, Ordering::AcqRel);
                return;
            }
        }
        Ok(Err(_)) | Err(_) => {
            counters.auth_failures.fetch_add(1, Ordering::AcqRel);
            return;
        }
    }

    let effective_max = config.effective_max_bytes();
    let mut hdr_buf = [0u8; ARTIFACT_HEADER_SIZE];
    let mut chunk_buf = vec![0u8; STREAM_CHUNK_SIZE];

    loop {
        match read_exact_or_clean_eof(&mut pipe, &mut hdr_buf).await {
            Ok(true) => {}
            Ok(false) => break,
            Err(_) => {
                counters.aborted_streams.fetch_add(1, Ordering::AcqRel);
                break;
            }
        }

        let hdr = ArtifactFrameHeader::from_bytes(&hdr_buf);
        let kind = match hdr.validate_with_limit(effective_max) {
            Ok(k) => k,
            Err(
                ArtifactDecodeError::BodyTooLarge { .. }
                | ArtifactDecodeError::MetadataTooLarge(_),
            ) => {
                counters.refused_artifacts.fetch_add(1, Ordering::AcqRel);
                let ack = ArtifactAck::err(hdr.artifact_id, ArtifactAckStatus::OVERSIZED);
                let _ = pipe.write_all(&ack.to_bytes()).await;
                let _ = pipe.flush().await;
                break;
            }
            Err(_) => {
                counters.refused_artifacts.fetch_add(1, Ordering::AcqRel);
                let ack = ArtifactAck::err(hdr.artifact_id, ArtifactAckStatus::INVALID_HEADER);
                let _ = pipe.write_all(&ack.to_bytes()).await;
                let _ = pipe.flush().await;
                break;
            }
        };

        if hdr.session_id != config.session_id {
            counters.refused_artifacts.fetch_add(1, Ordering::AcqRel);
            let ack = ArtifactAck::err(hdr.artifact_id, ArtifactAckStatus::SESSION_MISMATCH);
            let _ = pipe.write_all(&ack.to_bytes()).await;
            let _ = pipe.flush().await;
            break;
        }

        // Read bounded metadata JSON (<= 64 KiB).
        let metadata = if hdr.meta_json_len > 0 {
            let mut meta_buf = vec![0u8; hdr.meta_json_len as usize];
            match time::timeout(IO_CHUNK_TIMEOUT, pipe.read_exact(&mut meta_buf)).await {
                Ok(Ok(_)) => match serde_json::from_slice::<serde_json::Value>(&meta_buf) {
                    Ok(val) => Some(val),
                    Err(_) => {
                        counters.refused_artifacts.fetch_add(1, Ordering::AcqRel);
                        let ack =
                            ArtifactAck::err(hdr.artifact_id, ArtifactAckStatus::INVALID_METADATA);
                        let _ = pipe.write_all(&ack.to_bytes()).await;
                        let _ = pipe.flush().await;
                        break;
                    }
                },
                Ok(Err(_)) | Err(_) => {
                    counters.aborted_streams.fetch_add(1, Ordering::AcqRel);
                    break;
                }
            }
        } else {
            None
        };

        let (sha256, commit_res) = if hdr.declared_len <= IN_MEMORY_FAST_PATH_MAX_BYTES {
            // Fast path for small artifacts (<= 256 KiB): buffer in RAM, hash, and skip
            // temp-file creation completely whenever the blob is already deduplicated.
            let body_len = hdr.declared_len as usize;
            let mut body = vec![0u8; body_len];
            let mut offset = 0usize;
            let mut stream_ok = true;
            while offset < body_len {
                let end = (offset + STREAM_CHUNK_SIZE).min(body_len);
                match time::timeout(IO_CHUNK_TIMEOUT, pipe.read(&mut body[offset..end])).await {
                    Ok(Ok(0)) | Ok(Err(_)) | Err(_) => {
                        stream_ok = false;
                        break;
                    }
                    Ok(Ok(n)) => {
                        offset += n;
                    }
                }
            }
            if !stream_ok {
                counters.aborted_streams.fetch_add(1, Ordering::AcqRel);
                break;
            }
            let sha256: [u8; 32] = Sha256::digest(&body).into();
            let commit_req = ArtifactCommitRequest {
                session_id: hdr.session_id,
                artifact_id: hdr.artifact_id,
                creator_event_id: hdr.creator_event_id,
                request_id: hdr.request_id,
                kind,
                sha256,
                byte_length: hdr.declared_len,
                metadata,
            };
            let store_commit = Arc::clone(&store);
            let res = tokio::task::spawn_blocking(move || {
                store_commit.commit_in_memory_and_record(&body, commit_req)
            })
            .await;
            (sha256, res)
        } else {
            // Large streaming path (> 256 KiB): stream directly into unique temp file on disk.
            let store_tmp = Arc::clone(&store);
            let temp_created =
                tokio::task::spawn_blocking(move || store_tmp.create_temp_file()).await;
            let (std_file, tmp_path, guard) = match temp_created {
                Ok(Ok(tuple)) => tuple,
                _ => {
                    counters.refused_artifacts.fetch_add(1, Ordering::AcqRel);
                    let ack = ArtifactAck::err(hdr.artifact_id, ArtifactAckStatus::IO_ERROR);
                    let _ = pipe.write_all(&ack.to_bytes()).await;
                    let _ = pipe.flush().await;
                    break;
                }
            };

            let mut async_file = tokio::fs::File::from_std(std_file);
            let mut hasher = Sha256::new();
            let mut remaining = hdr.declared_len;
            let mut stream_ok = true;

            while remaining > 0 {
                let want = usize::try_from(remaining.min(chunk_buf.len() as u64))
                    .unwrap_or(chunk_buf.len());
                match time::timeout(IO_CHUNK_TIMEOUT, pipe.read(&mut chunk_buf[..want])).await {
                    Ok(Ok(0)) | Ok(Err(_)) | Err(_) => {
                        stream_ok = false;
                        break;
                    }
                    Ok(Ok(n)) => {
                        hasher.update(&chunk_buf[..n]);
                        if async_file.write_all(&chunk_buf[..n]).await.is_err() {
                            stream_ok = false;
                            break;
                        }
                        remaining -= n as u64;
                    }
                }
            }

            if !stream_ok {
                let std_f = async_file.into_std().await;
                drop(std_f);
                drop(guard);
                counters.aborted_streams.fetch_add(1, Ordering::AcqRel);
                break;
            }

            if async_file.flush().await.is_err() {
                let std_f = async_file.into_std().await;
                drop(std_f);
                drop(guard);
                counters.refused_artifacts.fetch_add(1, Ordering::AcqRel);
                let ack = ArtifactAck::err(hdr.artifact_id, ArtifactAckStatus::IO_ERROR);
                let _ = pipe.write_all(&ack.to_bytes()).await;
                let _ = pipe.flush().await;
                break;
            }

            // Synchronously close the OS handle before MoveFileExW on Windows.
            let std_f = async_file.into_std().await;
            drop(std_f);

            let sha256: [u8; 32] = hasher.finalize().into();
            let commit_req = ArtifactCommitRequest {
                session_id: hdr.session_id,
                artifact_id: hdr.artifact_id,
                creator_event_id: hdr.creator_event_id,
                request_id: hdr.request_id,
                kind,
                sha256,
                byte_length: hdr.declared_len,
                metadata,
            };

            let store_commit = Arc::clone(&store);
            let res = tokio::task::spawn_blocking(move || {
                store_commit.commit_and_record(&tmp_path, guard, commit_req)
            })
            .await;
            (sha256, res)
        };

        match commit_res {
            Ok(Ok(deduplicated)) => {
                counters.committed_artifacts.fetch_add(1, Ordering::AcqRel);
                if deduplicated {
                    counters
                        .deduplicated_artifacts
                        .fetch_add(1, Ordering::AcqRel);
                }
                let ack = ArtifactAck::ok(hdr.artifact_id, sha256);
                if pipe.write_all(&ack.to_bytes()).await.is_err()
                    || pipe.flush().await.is_err()
                {
                    break;
                }
            }
            _ => {
                counters.refused_artifacts.fetch_add(1, Ordering::AcqRel);
                let ack = ArtifactAck::err(hdr.artifact_id, ArtifactAckStatus::IO_ERROR);
                let _ = pipe.write_all(&ack.to_bytes()).await;
                let _ = pipe.flush().await;
                break;
            }
        }
    }
}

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
                    "truncated ArtifactFrameHeader",
                ));
            }
            Ok(n) => {
                offset += n;
            }
            Err(e) if e.raw_os_error() == Some(WIN32_ERROR_BROKEN_PIPE) && offset == 0 => {
                return Ok(false);
            }
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}
