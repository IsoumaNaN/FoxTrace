use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use foxtrace_proto::win_pipe::create_restricted_pipe_server;
use foxtrace_proto::{
    atomic_write_file, LocalIpcHello, RecordingChunkHeader, RecordingFileHeader,
    RecordingReplaySummary, FTREC_CHUNK_HEADER_SIZE, FTREC_FILE_HEADER_SIZE, FTREC_FOOTER_SIZE,
    LOCAL_IPC_HELLO_SIZE,
};
use tokio::io::AsyncReadExt;
use tokio::net::windows::named_pipe::NamedPipeServer;
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinSet;
use tokio::time::{self, Instant, MissedTickBehavior};

use crate::config::RecorderServiceConfig;
use crate::format::{
    drain_ring_segment_file, try_reserve_budget, verify_recording_path, FtrecWriter,
};

const MAX_CONCURRENT_STREAMS: usize = 64;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const IO_TIMEOUT: Duration = Duration::from_secs(30);
const WIN32_ERROR_BROKEN_PIPE: i32 = 109;
const MIN_FTREC_FRAMING_BYTES: u64 = (FTREC_FILE_HEADER_SIZE + FTREC_FOOTER_SIZE) as u64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecorderRunReport {
    pub clean_shutdown: bool,
    pub auth_failures: u64,
    pub timed_out_clients: u64,
    pub summary: RecordingReplaySummary,
}

struct SharedRecorderState {
    config: RecorderServiceConfig,
    recording_dir: PathBuf,
    tmp_dir: PathBuf,
    remaining_budget: AtomicU64,
    file_seq: AtomicU64,
    dropped_chunks: AtomicU64,
    truncated_by_cap: AtomicBool,
    auth_failures: AtomicU64,
}

pub struct RecorderServer {
    state: Arc<SharedRecorderState>,
    first_pipe: Option<NamedPipeServer>,
}

impl RecorderServer {
    /// Synchronously prepare `sessions/<id>/recording/`, `.tmp/`, ring directory,
    /// and (if configured) bind the restricted Named Pipe before accepting streams.
    pub fn bind(config: RecorderServiceConfig) -> Result<Self> {
        let recording_dir = config.session_dir.join("recording");
        let tmp_dir = recording_dir.join(".tmp");
        fs::create_dir_all(&tmp_dir)
            .with_context(|| format!("failed to create {}", tmp_dir.display()))?;
        fs::create_dir_all(&config.ring_dir)
            .with_context(|| format!("failed to create {}", config.ring_dir.display()))?;

        let first_pipe = match &config.pipe_name {
            Some(name) => Some(
                create_restricted_pipe_server(name, true)
                    .with_context(|| format!("failed to bind recorder pipe {name}"))?,
            ),
            None => None,
        };

        let remaining_budget = AtomicU64::new(config.max_bytes);
        let state = Arc::new(SharedRecorderState {
            config,
            recording_dir,
            tmp_dir,
            remaining_budget,
            file_seq: AtomicU64::new(1),
            dropped_chunks: AtomicU64::new(0),
            truncated_by_cap: AtomicBool::new(false),
            auth_failures: AtomicU64::new(0),
        });

        Ok(Self { state, first_pipe })
    }

    /// Run ring-file drainer and (optional) Named Pipe stream listener until
    /// `shutdown_rx` signals `true`, then drain, verify, and atomically write
    /// `recording/summary.json`.
    pub async fn serve(self, mut shutdown_rx: watch::Receiver<bool>) -> Result<RecorderRunReport> {
        let RecorderServer {
            state,
            mut first_pipe,
        } = self;

        let permits = Arc::new(Semaphore::new(MAX_CONCURRENT_STREAMS));
        let mut client_tasks: JoinSet<()> = JoinSet::new();

        // Run ring-segment draining on an independent task so Named Pipe accepts are never stalled.
        let ring_state = Arc::clone(&state);
        let mut ring_shutdown = shutdown_rx.clone();
        let ring_task = tokio::spawn(async move {
            let poll_interval = Duration::from_millis(ring_state.config.poll_interval_ms);
            let mut ring_ticker = time::interval(poll_interval);
            ring_ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
            loop {
                if *ring_shutdown.borrow() {
                    break;
                }
                tokio::select! {
                    _ = ring_ticker.tick() => {
                        drain_ring_dir_once(Arc::clone(&ring_state)).await;
                    }
                    changed = ring_shutdown.changed() => {
                        if changed.is_err() || *ring_shutdown.borrow() {
                            break;
                        }
                    }
                }
            }
            drain_ring_dir_once(ring_state).await;
        });

        if let Some(mut current_pipe) = first_pipe.take() {
            loop {
                if *shutdown_rx.borrow() {
                    break;
                }
                while client_tasks.try_join_next().is_some() {}

                tokio::select! {
                    conn_res = current_pipe.connect() => {
                        match conn_res {
                            Ok(()) => {
                                let Some(pipe_name) = &state.config.pipe_name else {
                                    break;
                                };
                                let connected = current_pipe;
                                match create_restricted_pipe_server(pipe_name, false) {
                                    Ok(next_pipe) => {
                                        current_pipe = next_pipe;
                                    }
                                    Err(err) => {
                                        drop(connected);
                                        ring_task.abort();
                                        return Err(err).context("failed to create subsequent recorder pipe instance");
                                    }
                                }
                                spawn_pipe_stream(connected, &permits, &mut client_tasks, Arc::clone(&state));
                            }
                            Err(_) => {
                                let Some(pipe_name) = &state.config.pipe_name else {
                                    break;
                                };
                                match create_restricted_pipe_server(pipe_name, false) {
                                    Ok(next_pipe) => {
                                        current_pipe = next_pipe;
                                    }
                                    Err(err) => {
                                        ring_task.abort();
                                        return Err(err).context(
                                            "failed to recreate recorder pipe after connect error",
                                        );
                                    }
                                }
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
        } else {
            while !*shutdown_rx.borrow() {
                if shutdown_rx.changed().await.is_err() {
                    break;
                }
            }
        }

        // Drain active pipe stream clients up to drain_timeout_ms.
        let drain_deadline = Instant::now() + Duration::from_millis(state.config.drain_timeout_ms);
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

        // Wait for the ring drainer's final drain pass to finish cleanly.
        let _ = ring_task.await;

        // Verify all committed `.ftrec` files and write atomic `recording/summary.json`.
        let finalize_state = Arc::clone(&state);
        let summary = tokio::task::spawn_blocking(move || -> Result<RecordingReplaySummary> {
            let dropped = finalize_state.dropped_chunks.load(Ordering::Acquire);
            let mut summary = verify_recording_path(
                &finalize_state.recording_dir,
                Some(finalize_state.config.session_id),
                finalize_state.config.mode,
                dropped,
            )?;
            if finalize_state.truncated_by_cap.load(Ordering::Acquire) {
                summary.truncated_by_cap = true;
            }
            let summary_bytes = serde_json::to_vec_pretty(&summary)
                .context("failed to serialize recording summary.json")?;
            let summary_path = finalize_state.recording_dir.join("summary.json");
            atomic_write_file(&summary_path, &summary_bytes)
                .with_context(|| format!("failed to write {}", summary_path.display()))?;
            Ok(summary)
        })
        .await
        .context("recorder finalize task panicked")??;

        Ok(RecorderRunReport {
            clean_shutdown: timed_out_clients == 0,
            auth_failures: state.auth_failures.load(Ordering::Acquire),
            timed_out_clients,
            summary,
        })
    }
}

fn spawn_pipe_stream(
    pipe: NamedPipeServer,
    permits: &Arc<Semaphore>,
    client_tasks: &mut JoinSet<()>,
    state: Arc<SharedRecorderState>,
) {
    let Ok(permit) = Arc::clone(permits).try_acquire_owned() else {
        drop(pipe);
        return;
    };
    client_tasks.spawn(async move {
        let _permit = permit;
        handle_pipe_stream(pipe, state).await;
    });
}

async fn handle_pipe_stream(mut pipe: NamedPipeServer, state: Arc<SharedRecorderState>) {
    let Some(expected_token) = state.config.token else {
        state.auth_failures.fetch_add(1, Ordering::AcqRel);
        return;
    };

    let mut hello_buf = [0u8; LOCAL_IPC_HELLO_SIZE];
    match time::timeout(HANDSHAKE_TIMEOUT, pipe.read_exact(&mut hello_buf)).await {
        Ok(Ok(_)) => {
            let hello = LocalIpcHello::from_bytes(&hello_buf);
            if hello
                .verify(state.config.session_id, &expected_token)
                .is_err()
            {
                state.auth_failures.fetch_add(1, Ordering::AcqRel);
                return;
            }
        }
        Ok(Err(_)) | Err(_) => {
            state.auth_failures.fetch_add(1, Ordering::AcqRel);
            return;
        }
    }

    let mut file_hdr_buf = [0u8; FTREC_FILE_HEADER_SIZE];
    match time::timeout(IO_TIMEOUT, pipe.read_exact(&mut file_hdr_buf)).await {
        Ok(Ok(_)) => {}
        Ok(Err(_)) | Err(_) => return,
    }

    let file_hdr = RecordingFileHeader::from_bytes(&file_hdr_buf);
    if file_hdr.validate().is_err() || file_hdr.session_id != state.config.session_id {
        return;
    }

    if !try_reserve_budget(&state.remaining_budget, MIN_FTREC_FRAMING_BYTES) {
        state.truncated_by_cap.store(true, Ordering::Release);
        state.dropped_chunks.fetch_add(1, Ordering::AcqRel);
        return;
    }

    let tmp_dir = state.tmp_dir.clone();
    let writer_res =
        tokio::task::spawn_blocking(move || FtrecWriter::create(&tmp_dir, file_hdr, None)).await;
    let Ok(Ok(mut writer)) = writer_res else {
        return;
    };

    let mut chunk_hdr_buf = [0u8; FTREC_CHUNK_HEADER_SIZE];
    loop {
        match read_exact_or_clean_eof(&mut pipe, &mut chunk_hdr_buf).await {
            Ok(true) => {}
            Ok(false) => break,
            Err(_) => return,
        }

        let chunk_hdr = RecordingChunkHeader::from_bytes(&chunk_hdr_buf);
        if chunk_hdr.validate().is_err() {
            return;
        }

        let payload_len = chunk_hdr.payload_len as usize;
        let mut payload = vec![0u8; payload_len];
        if payload_len > 0 {
            match time::timeout(IO_TIMEOUT, pipe.read_exact(&mut payload)).await {
                Ok(Ok(_)) => {}
                Ok(Err(_)) | Err(_) => return,
            }
        }

        let needed = (FTREC_CHUNK_HEADER_SIZE as u64).saturating_add(payload_len as u64);
        if !try_reserve_budget(&state.remaining_budget, needed) {
            writer.mark_truncated_drop();
            state.truncated_by_cap.store(true, Ordering::Release);
            state.dropped_chunks.fetch_add(1, Ordering::AcqRel);
            continue;
        }

        let write_res = tokio::task::spawn_blocking(move || -> Result<FtrecWriter> {
            let _ = writer.append_chunk(&chunk_hdr, &payload)?;
            Ok(writer)
        })
        .await;
        match write_res {
            Ok(Ok(w)) => {
                writer = w;
            }
            _ => return,
        }
    }

    let seq = state.file_seq.fetch_add(1, Ordering::AcqRel);
    let dst_path = state.recording_dir.join(format!(
        "rec-p{}-t{}-{seq:06}.ftrec",
        file_hdr.process_id, file_hdr.thread_id
    ));
    let _ = tokio::task::spawn_blocking(move || writer.finalize(&dst_path)).await;
}

async fn drain_ring_dir_once(state: Arc<SharedRecorderState>) {
    let _ = tokio::task::spawn_blocking(move || {
        drain_ring_dir_sync(&state);
    })
    .await;
}

fn drain_ring_dir_sync(state: &SharedRecorderState) {
    let Ok(entries) = fs::read_dir(&state.config.ring_dir) else {
        return;
    };
    let mut segments: Vec<PathBuf> = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("ftring") {
            segments.push(p);
        }
    }
    segments.sort();

    for seg in segments {
        let seq = state.file_seq.fetch_add(1, Ordering::AcqRel);
        match drain_ring_segment_file(
            &seg,
            &state.recording_dir,
            &state.tmp_dir,
            state.config.session_id,
            seq,
            &state.remaining_budget,
        ) {
            Ok((maybe_summary, dropped)) => {
                if dropped > 0 {
                    state.truncated_by_cap.store(true, Ordering::Release);
                    state.dropped_chunks.fetch_add(dropped, Ordering::AcqRel);
                }
                if maybe_summary.is_some_and(|s| s.truncated_by_cap) {
                    state.truncated_by_cap.store(true, Ordering::Release);
                }
                let _ = fs::remove_file(&seg);
            }
            Err(_) => {
                // Move corrupt or cross-session ring segment aside so it is not retried endlessly.
                quarantine_bad_segment(&seg);
            }
        }
    }
}

fn quarantine_bad_segment(seg: &Path) {
    let mut bad = seg.as_os_str().to_os_string();
    bad.push(".bad");
    let _ = fs::rename(seg, PathBuf::from(bad));
}

async fn read_exact_or_clean_eof(pipe: &mut NamedPipeServer, buf: &mut [u8]) -> io::Result<bool> {
    let mut offset = 0usize;
    while offset < buf.len() {
        match time::timeout(IO_TIMEOUT, pipe.read(&mut buf[offset..])).await {
            Ok(Ok(0)) => {
                if offset == 0 {
                    return Ok(false);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated RecordingChunkHeader on recorder pipe",
                ));
            }
            Ok(Ok(n)) => {
                offset += n;
            }
            Ok(Err(e)) if e.raw_os_error() == Some(WIN32_ERROR_BROKEN_PIPE) && offset == 0 => {
                return Ok(false);
            }
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "recorder pipe chunk read timed out",
                ));
            }
        }
    }
    Ok(true)
}
