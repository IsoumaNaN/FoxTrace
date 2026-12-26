#![cfg(windows)]

use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use foxtrace_proto::win_pipe::open_pipe_client_with_retry;
use foxtrace_proto::{
    generate_token, LocalIpcHello, RecordingChunkHeader, RecordingChunkKind, RecordingFileHeader,
    RecordingMode, RecordingReplaySummary, FTREC_CHUNK_HEADER_SIZE, FTREC_FILE_HEADER_SIZE,
    FTREC_FOOTER_SIZE,
};
use foxtrace_recorder::{
    verify_ftrec_file, verify_recording_path, FtrecWriter, RecorderServer, RecorderServiceConfig,
};
use tokio::io::AsyncWriteExt;
use tokio::sync::watch;

static SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir_and_pipe(tag: &str) -> Result<(PathBuf, String), Box<dyn Error>> {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("foxtrace-rec-it-{tag}-{pid}-{n}"));
    fs::create_dir_all(&dir)?;
    let pipe = format!(r"\\.\pipe\foxtrace-rec-it-{tag}-{pid}-{n}");
    Ok((dir, pipe))
}

#[test]
fn ftrec_write_verify_replay_summary_and_corrupt_detection() -> Result<(), Box<dyn Error>> {
    let (dir, _) = temp_dir_and_pipe("verify")?;
    let rec_dir = dir.join("recording");
    let tmp_dir = rec_dir.join(".tmp");
    let session_id = 0xAA11_BB22_CC33_DD44u64;

    let file_hdr = RecordingFileHeader::new(session_id, 4242, 7, RecordingMode::Complete, 10_000);
    let mut writer = FtrecWriter::create(&tmp_dir, file_hdr, Some(1024 * 1024))?;

    let c1_payload = br#"{"branch":1,"taken":true}"#;
    let c1 = RecordingChunkHeader::new(
        RecordingChunkKind::Branch,
        c1_payload.len() as u32,
        1,
        10_100,
        501,
        12,
    );
    assert!(writer.append_chunk(&c1, c1_payload)?);

    let c2_payload = br#"{"input":"Math.random","val":0.123456}"#;
    let c2 = RecordingChunkHeader::new(
        RecordingChunkKind::ExternalInput,
        c2_payload.len() as u32,
        2,
        10_200,
        501,
        13,
    );
    assert!(writer.append_chunk(&c2, c2_payload)?);

    // Intentionally jump from seq 2 -> seq 4 to verify sequence gap accounting.
    let c3_payload = br#"{"arm":2,"callee":9}"#;
    let c3 = RecordingChunkHeader::new(
        RecordingChunkKind::WasmFlow,
        c3_payload.len() as u32,
        4,
        10_300,
        501,
        14,
    );
    assert!(writer.append_chunk(&c3, c3_payload)?);

    let c4_payload = br#"{"host":"canvas.getImageData","ok":true}"#;
    let c4 = RecordingChunkHeader::new(
        RecordingChunkKind::HostReturn,
        c4_payload.len() as u32,
        5,
        10_400,
        501,
        15,
    );
    assert!(writer.append_chunk(&c4, c4_payload)?);

    let ftrec_path = rec_dir.join("rec-p4242-t7-000001.ftrec");
    let (file_sum, kinds, dropped) = writer.finalize(&ftrec_path)?;
    assert!(file_sum.verified);
    assert!(!file_sum.truncated_by_cap);
    assert_eq!(file_sum.chunk_count, 4);
    assert_eq!(file_sum.first_seq, 1);
    assert_eq!(file_sum.last_seq, 5);
    assert_eq!(file_sum.sequence_gaps, 1);
    assert_eq!(dropped, 0);
    assert_eq!(kinds.branch, 1);
    assert_eq!(kinds.external_input, 1);
    assert_eq!(kinds.wasm_flow, 1);
    assert_eq!(kinds.host_return, 1);

    // Verify whole session directory replay summary
    let summary = verify_recording_path(&dir, Some(session_id), RecordingMode::Off, 0)?;
    assert!(summary.verified);
    assert_eq!(summary.schema, "foxtrace.recording.v1");
    assert_eq!(summary.session_id, session_id);
    assert_eq!(summary.total_files, 1);
    assert_eq!(summary.total_chunks, 4);
    assert_eq!(summary.sequence_gaps, 1);
    assert_eq!(summary.kind_counts, kinds);

    // Wrong expected session_id fails closed
    let wrong_sid = verify_ftrec_file(&ftrec_path, Some(session_id + 1));
    assert!(!wrong_sid.summary.verified);
    assert!(wrong_sid.summary.error.is_some());

    // 1. Corrupt single bit inside payload -> SHA-256 verification MUST fail
    let corrupt_path = rec_dir.join("corrupt-bit.ftrec");
    let mut bytes = fs::read(&ftrec_path)?;
    bytes[FTREC_FILE_HEADER_SIZE + FTREC_CHUNK_HEADER_SIZE] ^= 0x01;
    fs::write(&corrupt_path, &bytes)?;
    let corrupt = verify_ftrec_file(&corrupt_path, Some(session_id));
    assert!(!corrupt.summary.verified);
    assert!(corrupt
        .summary
        .error
        .as_deref()
        .is_some_and(|e| e.contains("SHA-256")));

    // 2. Truncated file -> verification MUST fail
    let trunc_path = rec_dir.join("truncated.ftrec");
    let orig = fs::read(&ftrec_path)?;
    fs::write(&trunc_path, &orig[..orig.len() - 10])?;
    let trunc = verify_ftrec_file(&trunc_path, Some(session_id));
    assert!(!trunc.summary.verified);

    // 3. Trailing garbage bytes -> footer magic check MUST fail
    let extra_path = rec_dir.join("trailing.ftrec");
    let mut with_extra = orig;
    with_extra.extend_from_slice(b"EXTRA");
    fs::write(&extra_path, &with_extra)?;
    let extra = verify_ftrec_file(&extra_path, Some(session_id));
    assert!(!extra.summary.verified);

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn ftrec_enforces_hard_byte_cap_with_valid_sealed_footer() -> Result<(), Box<dyn Error>> {
    let (dir, _) = temp_dir_and_pipe("cap")?;
    let rec_dir = dir.join("recording");
    let tmp_dir = rec_dir.join(".tmp");
    let session_id = 0x5555u64;

    // Exact budget for header (64) + 1 chunk (40 + 32 = 72) + footer (56) = 192 bytes.
    let cap = (FTREC_FILE_HEADER_SIZE + FTREC_CHUNK_HEADER_SIZE + 32 + FTREC_FOOTER_SIZE) as u64;
    let file_hdr = RecordingFileHeader::new(session_id, 100, 1, RecordingMode::Light, 1000);
    let mut writer = FtrecWriter::create(&tmp_dir, file_hdr, Some(cap))?;

    let payload = [0xABu8; 32];
    let c1 = RecordingChunkHeader::new(RecordingChunkKind::Branch, 32, 1, 1001, 1, 1);
    let c2 = RecordingChunkHeader::new(RecordingChunkKind::Branch, 32, 2, 1002, 1, 2);

    assert!(writer.append_chunk(&c1, &payload)?);
    assert!(!writer.append_chunk(&c2, &payload)?);

    let out = rec_dir.join("capped.ftrec");
    let (sum, _, dropped) = writer.finalize(&out)?;
    assert_eq!(dropped, 1);
    assert!(sum.truncated_by_cap);
    assert_eq!(sum.chunk_count, 1);
    assert!(fs::metadata(&out)?.len() <= cap);

    // Sealed file MUST still pass full SHA-256 verification and carry truncated_by_cap flag!
    let verified = verify_ftrec_file(&out, Some(session_id));
    assert!(verified.summary.verified);
    assert!(verified.summary.truncated_by_cap);
    assert_eq!(verified.summary.chunk_count, 1);

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn recorder_service_pipe_ring_drain_wrong_token_and_summary() -> Result<(), Box<dyn Error>> {
    let (dir, pipe) = temp_dir_and_pipe("svc")?;
    let ring_dir = dir.join("recording").join(".ring");
    let token = generate_token()?;
    let session_id = 0x7788_9900u64;

    let config = RecorderServiceConfig {
        session_id,
        session_dir: dir.clone(),
        mode: RecordingMode::Complete,
        max_bytes: 1024 * 1024,
        pipe_name: Some(pipe.clone()),
        token: Some(token),
        ring_dir: ring_dir.clone(),
        poll_interval_ms: 25,
        drain_timeout_ms: 2000,
    };

    let server = RecorderServer::bind(config)?;
    let (tx_stop, rx_stop) = watch::channel(false);
    let srv_task = tokio::spawn(async move { server.serve(rx_stop).await });

    // 1. Wrong-token client refused at handshake
    {
        let mut wrong_tok = token;
        wrong_tok[0] ^= 0xFF;
        let mut bad_client = open_pipe_client_with_retry(&pipe, Duration::from_secs(2)).await?;
        bad_client
            .write_all(&LocalIpcHello::new(session_id, wrong_tok).to_bytes())
            .await?;
        bad_client.flush().await?;
        drop(bad_client);
    }

    // 2. Authenticated pipe stream delivering 2 chunks
    {
        let mut client = open_pipe_client_with_retry(&pipe, Duration::from_secs(2)).await?;
        client
            .write_all(&LocalIpcHello::new(session_id, token).to_bytes())
            .await?;
        let hdr = RecordingFileHeader::new(session_id, 2000, 11, RecordingMode::Complete, 5000);
        client.write_all(&hdr.to_bytes()).await?;

        let p1 = b"wasm-arm-0";
        let c1 = RecordingChunkHeader::new(
            RecordingChunkKind::WasmFlow,
            p1.len() as u32,
            1,
            5100,
            90,
            3,
        );
        client.write_all(&c1.to_bytes()).await?;
        client.write_all(p1).await?;

        let p2 = b"host-ret-1";
        let c2 = RecordingChunkHeader::new(
            RecordingChunkKind::HostReturn,
            p2.len() as u32,
            2,
            5200,
            90,
            4,
        );
        client.write_all(&c2.to_bytes()).await?;
        client.write_all(p2).await?;
        client.flush().await?;
        drop(client);
    }

    // 3. Drop a ring segment file (.ftring) into ring_dir to test directory draining
    {
        let seg_tmp = ring_dir.join("seg-1.writing");
        let seg_ready = ring_dir.join("seg-1.ftring");
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&seg_tmp)?;
        let hdr = RecordingFileHeader::new(session_id, 3000, 22, RecordingMode::Complete, 6000);
        f.write_all(&hdr.to_bytes())?;
        let p = b"branch-taken";
        let c = RecordingChunkHeader::new(
            RecordingChunkKind::Branch,
            p.len() as u32,
            1,
            6100,
            91,
            5,
        );
        f.write_all(&c.to_bytes())?;
        f.write_all(p)?;
        f.flush()?;
        drop(f);
        fs::rename(&seg_tmp, &seg_ready)?;
    }

    tokio::time::sleep(Duration::from_millis(120)).await;
    let _ = tx_stop.send(true);
    let report = srv_task.await??;

    assert!(report.clean_shutdown);
    assert_eq!(report.auth_failures, 1);
    assert!(report.summary.verified);
    assert_eq!(report.summary.total_files, 2);
    assert_eq!(report.summary.total_chunks, 3);
    assert_eq!(report.summary.kind_counts.wasm_flow, 1);
    assert_eq!(report.summary.kind_counts.host_return, 1);
    assert_eq!(report.summary.kind_counts.branch, 1);

    // summary.json written atomically on disk
    let on_disk: RecordingReplaySummary =
        serde_json::from_slice(&fs::read(dir.join("recording").join("summary.json"))?)?;
    assert_eq!(on_disk, report.summary);

    // Zero leftover temp files and consumed .ftring removed
    assert_eq!(fs::read_dir(dir.join("recording").join(".tmp"))?.count(), 0);
    assert!(!ring_dir.join("seg-1.ftring").exists());

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
