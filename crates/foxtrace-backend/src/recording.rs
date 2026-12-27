use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::Path;

use foxtrace_proto::constant_time_eq;
use foxtrace_proto::recording::{
    FTREC_CHUNK_HEADER_SIZE, FTREC_FILE_HEADER_SIZE, FTREC_FOOTER_SIZE, MAX_RECORDING_CHUNK_BYTES,
    RecordingChunkHeader, RecordingFileHeader, RecordingFlags, RecordingFooter,
    RecordingKindCounts, RecordingReplaySummary,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::ApiError;
use crate::store::read_session_meta;

const MAX_RECORDING_FILES: usize = 256;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecordingFileReport {
    pub filename: String,
    pub byte_length: u64,
    pub verified: bool,
    pub verification_error: Option<String>,
    pub sha256: String,
    pub chunk_count: u64,
    pub branch_chunks: u64,
    pub input_chunks: u64,
    pub wasm_flow_chunks: u64,
    pub host_return_chunks: u64,
    #[serde(default)]
    pub monomorphic_call_chunks: u64,
    pub first_monotonic_ns: u64,
    pub last_monotonic_ns: u64,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecordingReport {
    pub session_id: String,
    pub recording_mode: String,
    pub enabled: bool,
    pub all_verified: bool,
    pub truncated_by_cap: bool,
    pub total_files: usize,
    pub total_bytes: u64,
    pub total_chunks: u64,
    pub dropped_chunks: u64,
    pub sequence_gaps: u64,
    pub kind_counts: RecordingKindCounts,
    pub files: Vec<RecordingFileReport>,
    pub errors: Vec<String>,
}

fn verify_ftrec_file(
    path: &Path,
    filename: &str,
    expected_session_id: u64,
) -> (RecordingFileReport, RecordingKindCounts, u64) {
    let mut counts = RecordingKindCounts::default();
    let byte_length = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    let min_size = (FTREC_FILE_HEADER_SIZE + FTREC_FOOTER_SIZE) as u64;

    let fail = |msg: String, truncated: bool| {
        (
            RecordingFileReport {
                filename: filename.to_owned(),
                byte_length,
                verified: false,
                verification_error: Some(msg),
                sha256: String::new(),
                chunk_count: 0,
                branch_chunks: 0,
                input_chunks: 0,
                wasm_flow_chunks: 0,
                host_return_chunks: 0,
                monomorphic_call_chunks: 0,
                first_monotonic_ns: 0,
                last_monotonic_ns: 0,
                truncated,
            },
            RecordingKindCounts::default(),
            0u64,
        )
    };

    if byte_length < min_size {
        return fail(
            format!("file too small ({byte_length} bytes < minimum {min_size} bytes)"),
            false,
        );
    }

    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) => return fail(format!("failed to open recording file: {e}"), false),
    };
    let mut reader = BufReader::new(file);
    let mut hasher = Sha256::new();

    let mut hdr_buf = [0u8; FTREC_FILE_HEADER_SIZE];
    if let Err(e) = reader.read_exact(&mut hdr_buf) {
        return fail(format!("failed to read 64B header: {e}"), false);
    }
    hasher.update(hdr_buf);
    let header = RecordingFileHeader::from_bytes(&hdr_buf);
    if let Err(e) = header.validate() {
        return fail(format!("invalid header: {e}"), false);
    }
    if expected_session_id != 0 && header.session_id != expected_session_id {
        return fail(
            format!(
                "recording session_id {} does not match expected session {}",
                header.session_id, expected_session_id
            ),
            (header.flags & RecordingFlags::TRUNCATED_BY_CAP) != 0,
        );
    }
    let truncated = (header.flags & RecordingFlags::TRUNCATED_BY_CAP) != 0;

    let body_end = byte_length - (FTREC_FOOTER_SIZE as u64);
    let mut pos = FTREC_FILE_HEADER_SIZE as u64;
    let mut chunk_count: u64 = 0;
    let mut total_payload_bytes: u64 = 0;
    let mut first_ns: u64 = 0;
    let mut last_ns: u64 = 0;
    let mut last_seq: Option<u64> = None;
    let mut seq_gaps: u64 = 0;
    let mut scratch = vec![0u8; 64 * 1024];

    while pos < body_end {
        if body_end - pos < FTREC_CHUNK_HEADER_SIZE as u64 {
            return fail(
                "truncated chunk header before recording footer".to_owned(),
                truncated,
            );
        }
        let mut ch_buf = [0u8; FTREC_CHUNK_HEADER_SIZE];
        if let Err(e) = reader.read_exact(&mut ch_buf) {
            return fail(format!("failed to read chunk header: {e}"), truncated);
        }
        hasher.update(ch_buf);
        pos += FTREC_CHUNK_HEADER_SIZE as u64;

        let ch = RecordingChunkHeader::from_bytes(&ch_buf);
        let kind = match ch.validate() {
            Ok(k) => k,
            Err(e) => return fail(format!("invalid chunk header: {e}"), truncated),
        };
        let payload_len = u64::from(ch.payload_len);
        if ch.payload_len > MAX_RECORDING_CHUNK_BYTES || payload_len > body_end - pos {
            return fail(
                "chunk payload length exceeds remaining recording file bounds".to_owned(),
                truncated,
            );
        }

        let mut remaining = payload_len as usize;
        while remaining > 0 {
            let take = remaining.min(scratch.len());
            if let Err(e) = reader.read_exact(&mut scratch[..take]) {
                return fail(format!("failed to read chunk payload: {e}"), truncated);
            }
            hasher.update(&scratch[..take]);
            remaining -= take;
        }
        pos += payload_len;

        chunk_count = chunk_count.saturating_add(1);
        total_payload_bytes = total_payload_bytes.saturating_add(payload_len);
        counts.record(kind);

        if ch.monotonic_time_ns > 0 {
            if first_ns == 0 || ch.monotonic_time_ns < first_ns {
                first_ns = ch.monotonic_time_ns;
            }
            if ch.monotonic_time_ns > last_ns {
                last_ns = ch.monotonic_time_ns;
            }
        }
        if let Some(prev) = last_seq
            && ch.sequence_number > prev.saturating_add(1)
        {
            seq_gaps = seq_gaps.saturating_add(1);
        }
        last_seq = Some(ch.sequence_number);
    }

    let mut ftr_buf = [0u8; FTREC_FOOTER_SIZE];
    if let Err(e) = reader.read_exact(&mut ftr_buf) {
        return fail(format!("failed to read 56B footer: {e}"), truncated);
    }
    let footer = RecordingFooter::from_bytes(&ftr_buf);
    if let Err(e) = footer.validate_magic() {
        return fail(format!("invalid footer magic: {e}"), truncated);
    }

    let computed_sha: [u8; 32] = hasher.finalize().into();
    let mut err_msg: Option<String> = None;
    if !constant_time_eq(&computed_sha, &footer.sha256) {
        err_msg = Some("SHA-256 integrity check failed (recording corrupted or tampered)".to_owned());
    } else if footer.chunk_count != chunk_count {
        err_msg = Some(format!(
            "footer chunk_count {} does not match observed {chunk_count}",
            footer.chunk_count
        ));
    } else if footer.total_payload_bytes != total_payload_bytes {
        err_msg = Some(format!(
            "footer total_payload_bytes {} does not match observed {total_payload_bytes}",
            footer.total_payload_bytes
        ));
    }

    let verified = err_msg.is_none();
    let report = RecordingFileReport {
        filename: filename.to_owned(),
        byte_length,
        verified,
        verification_error: err_msg,
        sha256: hex::encode(computed_sha),
        chunk_count,
        branch_chunks: counts.branch,
        input_chunks: counts.external_input,
        wasm_flow_chunks: counts.wasm_flow,
        host_return_chunks: counts.host_return,
        monomorphic_call_chunks: counts.call_site_monomorphic_value,
        first_monotonic_ns: first_ns,
        last_monotonic_ns: last_ns,
        truncated,
    };
    (report, counts, seq_gaps)
}

/// Inspects and cryptographically verifies all `.ftrec` recordings in `<session_dir>/recording/`.
pub fn inspect_recording(session_dir: &Path, session_id: &str) -> Result<RecordingReport, ApiError> {
    let meta = read_session_meta(session_dir, session_id);
    let mode = if meta.recording_mode.is_empty() {
        "off".to_owned()
    } else {
        meta.recording_mode.clone()
    };

    let rec_dir = session_dir.join("recording");
    if !rec_dir.is_dir() {
        return Ok(RecordingReport {
            session_id: session_id.to_owned(),
            recording_mode: mode.clone(),
            enabled: mode != "off",
            all_verified: true,
            truncated_by_cap: false,
            total_files: 0,
            total_bytes: 0,
            total_chunks: 0,
            dropped_chunks: 0,
            sequence_gaps: 0,
            kind_counts: RecordingKindCounts::default(),
            files: Vec::new(),
            errors: Vec::new(),
        });
    }

    let rec_canon = fs::canonicalize(&rec_dir)?;
    let mut ftrec_paths = Vec::new();
    for entry_res in fs::read_dir(&rec_dir)? {
        let entry = entry_res?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let is_ftrec = path
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("ftrec"));
        if !is_ftrec {
            continue;
        }
        let canon = fs::canonicalize(&path)?;
        if !canon.starts_with(&rec_canon) {
            continue;
        }
        ftrec_paths.push(canon);
        if ftrec_paths.len() >= MAX_RECORDING_FILES {
            break;
        }
    }
    ftrec_paths.sort();

    let mut files = Vec::with_capacity(ftrec_paths.len());
    let mut kind_counts = RecordingKindCounts::default();
    let mut total_bytes: u64 = 0;
    let mut total_chunks: u64 = 0;
    let mut sequence_gaps: u64 = 0;
    let mut truncated_by_cap = false;
    let mut all_verified = true;
    let mut errors = Vec::new();

    for path in ftrec_paths {
        let fname = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("unknown.ftrec")
            .to_owned();
        let (file_report, f_counts, f_gaps) =
            verify_ftrec_file(&path, &fname, meta.session_id_num);
        if !file_report.verified {
            all_verified = false;
            if let Some(err) = &file_report.verification_error {
                errors.push(format!("{fname}: {err}"));
            }
        }
        if file_report.truncated {
            truncated_by_cap = true;
        }
        total_bytes = total_bytes.saturating_add(file_report.byte_length);
        total_chunks = total_chunks.saturating_add(file_report.chunk_count);
        sequence_gaps = sequence_gaps.saturating_add(f_gaps);
        kind_counts.add_assign(&f_counts);
        files.push(file_report);
    }

    // Merge non-security diagnostic counters (`dropped_chunks`) from summary.json if present.
    let mut dropped_chunks: u64 = 0;
    if let Ok(raw) = fs::read_to_string(rec_dir.join("summary.json"))
        && let Ok(summary) = serde_json::from_str::<RecordingReplaySummary>(&raw)
    {
        dropped_chunks = summary.dropped_chunks;
        if summary.truncated_by_cap {
            truncated_by_cap = true;
        }
        sequence_gaps = sequence_gaps.max(summary.sequence_gaps);
        if !summary.verified {
            all_verified = false;
        }
    }

    let enabled = mode != "off" || !files.is_empty();
    Ok(RecordingReport {
        session_id: session_id.to_owned(),
        recording_mode: mode,
        enabled,
        all_verified,
        truncated_by_cap,
        total_files: files.len(),
        total_bytes,
        total_chunks,
        dropped_chunks,
        sequence_gaps,
        kind_counts,
        files,
        errors,
    })
}
