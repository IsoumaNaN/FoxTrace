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

#[test]
fn ftrec_kind7_monomorphic_extraction_and_polymorphic_exclusion() -> Result<(), Box<dyn Error>> {
    use foxtrace_recorder::extract_ftrec_replay_context;

    let (dir, _) = temp_dir_and_pipe("kind7")?;
    let rec_dir = dir.join("recording");
    let tmp_dir = rec_dir.join(".tmp");
    let session_id = 0x5566_7788u64;
    let sha = "a".repeat(64);

    let file_hdr = RecordingFileHeader::new(session_id, 100, 1, RecordingMode::Complete, 1000);
    let mut writer = FtrecWriter::create(&tmp_dir, file_hdr, Some(1024 * 1024))?;

    // 1. Monomorphic call site with explicit byte span
    let p1 = format!(
        r#"{{"script_sha256":"{sha}","bytecode_offset":12,"byte_start":10,"byte_end":18,"value":"token_v1"}}"#
    );
    let c1 = RecordingChunkHeader::new(
        RecordingChunkKind::CallSiteMonomorphicValue,
        p1.len() as u32,
        1,
        1010,
        7,
        12,
    );
    assert!(writer.append_chunk(&c1, p1.as_bytes())?);

    // 2. Polymorphic call site (same span observed with two distinct values -> must be excluded)
    let p2a = format!(
        r#"{{"script_sha256":"{sha}","bytecode_offset":24,"byte_start":30,"byte_end":38,"value":"first"}}"#
    );
    let c2a = RecordingChunkHeader::new(
        RecordingChunkKind::CallSiteMonomorphicValue,
        p2a.len() as u32,
        2,
        1020,
        7,
        24,
    );
    assert!(writer.append_chunk(&c2a, p2a.as_bytes())?);

    let p2b = format!(
        r#"{{"script_sha256":"{sha}","bytecode_offset":24,"byte_start":30,"byte_end":38,"value":"second","polymorphic":true}}"#
    );
    let c2b = RecordingChunkHeader::new(
        RecordingChunkKind::CallSiteMonomorphicValue,
        p2b.len() as u32,
        3,
        1030,
        7,
        24,
    );
    assert!(writer.append_chunk(&c2b, p2b.as_bytes())?);

    // 3. Cross-offset polymorphic conflict on the SAME source byte span (byte_start=50, byte_end=58)
    //    at two different bytecode_offsets -> must poison the span and exclude it.
    let p3a = format!(
        r#"{{"script_sha256":"{sha}","bytecode_offset":40,"byte_start":50,"byte_end":58,"value":"branch_a"}}"#
    );
    let c3a = RecordingChunkHeader::new(
        RecordingChunkKind::CallSiteMonomorphicValue,
        p3a.len() as u32,
        4,
        1040,
        7,
        40,
    );
    assert!(writer.append_chunk(&c3a, p3a.as_bytes())?);

    let p3b = format!(
        r#"{{"script_sha256":"{sha}","bytecode_offset":48,"byte_start":50,"byte_end":58,"value":"branch_b"}}"#
    );
    let c3b = RecordingChunkHeader::new(
        RecordingChunkKind::CallSiteMonomorphicValue,
        p3b.len() as u32,
        5,
        1045,
        7,
        48,
    );
    assert!(writer.append_chunk(&c3b, p3b.as_bytes())?);

    // 4. Bytecode-offset-only chunk without source byte spans -> recorded, skipped in facts
    let p4 = format!(r#"{{"script_sha256":"{sha}","bytecode_offset":96,"value":"bc_only"}}"#);
    let c4 = RecordingChunkHeader::new(
        RecordingChunkKind::CallSiteMonomorphicValue,
        p4.len() as u32,
        6,
        1050,
        7,
        96,
    );
    assert!(writer.append_chunk(&c4, p4.as_bytes())?);

    // 5. Real Firefox WP4 12-byte LE binary ExternalInput chunks: tags 1 (Date.now), 2 (Math.random), 3 (performance.now)
    for (seq, (tag, val)) in (7u64..).zip([
        (1u32, 1_766_728_123_000.0f64),
        (2u32, 0.375f64),
        (3u32, 42.5f64),
    ]) {
        let mut bin = [0u8; 12];
        bin[..4].copy_from_slice(&tag.to_le_bytes());
        bin[4..].copy_from_slice(&val.to_le_bytes());
        let ch = RecordingChunkHeader::new(
            RecordingChunkKind::ExternalInput,
            12,
            seq,
            1050 + seq * 10,
            7,
            tag,
        );
        assert!(writer.append_chunk(&ch, &bin)?);
    }

    let ftrec_path = rec_dir.join("rec-p100-t1-000001.ftrec");
    let (sum, kinds, _) = writer.finalize(&ftrec_path)?;
    assert!(sum.verified);
    assert_eq!(kinds.call_site_monomorphic_value, 6);
    assert_eq!(kinds.external_input, 3);

    let ctx = extract_ftrec_replay_context(&dir)?;
    assert!(ctx.all_verified);
    assert_eq!(ctx.kind_counts.call_site_monomorphic_value, 6);
    assert_eq!(ctx.external_inputs.len(), 3);
    assert_eq!(
        ctx.external_inputs[0]
            .payload_json
            .as_ref()
            .and_then(|v| v.get("input"))
            .and_then(|v| v.as_str()),
        Some("Date.now")
    );
    assert_eq!(
        ctx.external_inputs[1]
            .payload_json
            .as_ref()
            .and_then(|v| v.get("input"))
            .and_then(|v| v.as_str()),
        Some("Math.random")
    );
    assert_eq!(
        ctx.external_inputs[2]
            .payload_json
            .as_ref()
            .and_then(|v| v.get("input"))
            .and_then(|v| v.as_str()),
        Some("performance.now")
    );

    let facts = ctx.monomorphic_facts_for_script(&sha);
    assert_eq!(facts.len(), 1);
    assert_eq!(facts[0].byte_start, 10);
    assert_eq!(facts[0].byte_end, 18);
    assert_eq!(facts[0].literal_json, "\"token_v1\"");

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn verify_and_bisect_deob_isolates_faults_in_o_log_n() -> Result<(), Box<dyn Error>> {
    use foxtrace_deob::{DeobLevel, DeobOptions};
    use foxtrace_recorder::{verify_and_bisect_deob, ReplayComparison};

    // Build a synthetic 64-function bundle where every function has a switch($pc) state machine
    // that StructuredClean collapses unless its FunctionId is pinned in skip_aggressive_fn_ids.
    let mut bundle = String::new();
    for i in 0..64u32 {
        bundle.push_str(&format!(
            "function fn_{i}(x) {{ let r = 0; let pc = 0; for (;;) {{ switch (pc) {{ case 0: r = x + {i}; pc = 1; break; case 1: return r; }} }} }}\n"
        ));
    }

    let opts = DeobOptions {
        level: DeobLevel::StructuredClean,
        include_offset_map: false,
        ..DeobOptions::default()
    };

    // Single-fault case: suppose fn_37 must preserve its switch($pc) body to pass parity.
    let report_one = verify_and_bisect_deob(bundle.as_bytes(), &opts, |code| {
        let fn37_section = code
            .split("function fn_37")
            .nth(1)
            .and_then(|s| s.split("function fn_38").next())
            .unwrap_or("");
        Ok(ReplayComparison {
            matched: fn37_section.contains("switch"),
            diff_summary: Some("fn_37 switch collapsed".to_owned()),
        })
    })?;

    assert!(report_one.verified);
    assert_eq!(report_one.total_functions, 64);
    assert_eq!(report_one.pinned_fn_ids, vec![37]);
    // 1 full + 1 baseline + 6 binary search + 1 final verify = 9 <= 12 (2 * ceil(log2(64)))
    assert!(
        report_one.bisection_runs <= 12,
        "expected O(log N) <= 12 runs, got {}",
        report_one.bisection_runs
    );

    // Dual-fault case: both fn_11 and fn_49 diverge under StructuredClean.
    let report_two = verify_and_bisect_deob(bundle.as_bytes(), &opts, |code| {
        let has_switch = |idx: u32| -> bool {
            let start = format!("function fn_{idx}");
            let end = format!("function fn_{}", idx + 1);
            code.split(&start)
                .nth(1)
                .and_then(|s| s.split(&end).next())
                .is_some_and(|body| body.contains("switch"))
        };
        Ok(ReplayComparison {
            matched: has_switch(11) && has_switch(49),
            diff_summary: Some("fn_11 or fn_49 diverged".to_owned()),
        })
    })?;

    assert!(report_two.verified);
    assert_eq!(report_two.total_functions, 64);
    assert_eq!(report_two.pinned_fn_ids, vec![11, 49]);
    // 1 full + 1 baseline + 6 (fault 49) + 1 check + 6 (fault 11) + 1 final = 16
    assert!(
        report_two.bisection_runs <= 18,
        "expected O(k log N) <= 18 runs for 2 faults, got {}",
        report_two.bisection_runs
    );

    Ok(())
}
