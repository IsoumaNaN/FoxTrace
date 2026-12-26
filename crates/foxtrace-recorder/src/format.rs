use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{bail, Context, Result};
use foxtrace_proto::{
    constant_time_eq, replace_file_atomic, unique_temp_path, RecordingChunkHeader,
    RecordingFileHeader, RecordingFileSummary, RecordingFlags, RecordingFooter,
    RecordingKindCounts, RecordingMode, RecordingReplaySummary, TempFileGuard,
    FTREC_CHUNK_HEADER_SIZE, FTREC_FILE_HEADER_SIZE, FTREC_FOOTER_SIZE, MAX_RECORDING_CHUNK_BYTES,
    RECORDING_SUMMARY_SCHEMA_V1,
};
use sha2::{Digest, Sha256};

const STREAM_IO_BUF: usize = 64 * 1024;
const MIN_FTREC_FILE_BYTES: u64 = (FTREC_FILE_HEADER_SIZE + FTREC_FOOTER_SIZE) as u64;

/// Atomically reserve `bytes` from a shared session byte budget.
pub fn try_reserve_budget(remaining_budget: &AtomicU64, bytes: u64) -> bool {
    let mut cur = remaining_budget.load(Ordering::Acquire);
    loop {
        let Some(next) = cur.checked_sub(bytes) else {
            return false;
        };
        match remaining_budget.compare_exchange_weak(
            cur,
            next,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return true,
            Err(actual) => cur = actual,
        }
    }
}

/// Streaming `.ftrec` writer that computes SHA-256 on the fly, enforces a strict
/// byte cap, seals the 56-byte integrity footer, and atomically commits on `finalize`.
pub struct FtrecWriter {
    header: RecordingFileHeader,
    mode: RecordingMode,
    tmp_path: PathBuf,
    guard: TempFileGuard,
    writer: BufWriter<File>,
    hasher: Sha256,
    chunk_count: u64,
    total_payload_bytes: u64,
    first_seq: Option<u64>,
    last_seq: Option<u64>,
    sequence_gaps: u64,
    kind_counts: RecordingKindCounts,
    dropped_chunks: u64,
    truncated_by_cap: bool,
    max_file_bytes: Option<u64>,
    bytes_written: u64,
}

impl FtrecWriter {
    /// Create a new `.ftrec` writer staging into `tmp_dir`.
    /// When `max_file_bytes` is `Some(cap)`, `cap` must be at least `120` bytes
    /// (header + footer) or creation fails closed.
    pub fn create(
        tmp_dir: &Path,
        header: RecordingFileHeader,
        max_file_bytes: Option<u64>,
    ) -> Result<Self> {
        let mode = header
            .validate()
            .context("invalid RecordingFileHeader for FtrecWriter")?;
        if let Some(cap) = max_file_bytes
            && cap < MIN_FTREC_FILE_BYTES
        {
            bail!(
                "recording byte cap {cap} is smaller than minimum .ftrec framing {MIN_FTREC_FILE_BYTES}"
            );
        }

        fs::create_dir_all(tmp_dir)
            .with_context(|| format!("failed to create {}", tmp_dir.display()))?;
        let tmp_path = unique_temp_path(tmp_dir, "ftrec");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .with_context(|| format!("failed to create temp recording {}", tmp_path.display()))?;
        let guard = TempFileGuard::new(tmp_path.clone());

        let hdr_bytes = header.to_bytes();
        let mut writer = BufWriter::with_capacity(STREAM_IO_BUF, file);
        writer.write_all(&hdr_bytes)?;
        let mut hasher = Sha256::new();
        hasher.update(hdr_bytes);

        Ok(Self {
            header,
            mode,
            tmp_path,
            guard,
            writer,
            hasher,
            chunk_count: 0,
            total_payload_bytes: 0,
            first_seq: None,
            last_seq: None,
            sequence_gaps: 0,
            kind_counts: RecordingKindCounts::default(),
            dropped_chunks: 0,
            truncated_by_cap: (header.flags & RecordingFlags::TRUNCATED_BY_CAP) != 0,
            max_file_bytes,
            bytes_written: FTREC_FILE_HEADER_SIZE as u64,
        })
    }

    /// Append a chunk with an in-memory payload slice.
    /// Returns `Ok(true)` if written, or `Ok(false)` if dropped due to byte cap.
    pub fn append_chunk(&mut self, chunk_hdr: &RecordingChunkHeader, payload: &[u8]) -> Result<bool> {
        let kind = chunk_hdr.validate().context("invalid RecordingChunkHeader")?;
        if payload.len() != chunk_hdr.payload_len as usize {
            bail!(
                "chunk payload length mismatch: header declared {}, got {}",
                chunk_hdr.payload_len,
                payload.len()
            );
        }

        let needed = (FTREC_CHUNK_HEADER_SIZE as u64)
            .saturating_add(u64::from(chunk_hdr.payload_len));
        if let Some(cap) = self.max_file_bytes
            && self
                .bytes_written
                .saturating_add(needed)
                .saturating_add(FTREC_FOOTER_SIZE as u64)
                > cap
        {
            self.mark_truncated_drop();
            return Ok(false);
        }

        self.record_chunk_meta(chunk_hdr, kind);
        let hdr_bytes = chunk_hdr.to_bytes();
        self.writer.write_all(&hdr_bytes)?;
        self.writer.write_all(payload)?;
        self.hasher.update(hdr_bytes);
        self.hasher.update(payload);
        self.bytes_written = self.bytes_written.saturating_add(needed);
        Ok(true)
    }

    /// Stream a chunk directly from `reader` in bounded 64 KiB steps without buffering
    /// the whole payload in RAM. If `shared_budget` is provided, reserves exact chunk
    /// bytes atomically before writing; if cap is exceeded, drains and discards the
    /// chunk payload cleanly while recording `dropped_chunks` + `truncated_by_cap`.
    pub fn append_chunk_from_reader<R: Read>(
        &mut self,
        chunk_hdr: &RecordingChunkHeader,
        reader: &mut R,
        shared_budget: Option<&AtomicU64>,
    ) -> Result<bool> {
        let kind = chunk_hdr.validate().context("invalid RecordingChunkHeader")?;
        let needed = (FTREC_CHUNK_HEADER_SIZE as u64)
            .saturating_add(u64::from(chunk_hdr.payload_len));

        let within_local_cap = self.max_file_bytes.is_none_or(|cap| {
            self.bytes_written
                .saturating_add(needed)
                .saturating_add(FTREC_FOOTER_SIZE as u64)
                <= cap
        });
        let within_shared_cap = match (within_local_cap, shared_budget) {
            (false, _) => false,
            (true, Some(budget)) => try_reserve_budget(budget, needed),
            (true, None) => true,
        };

        let mut buf = [0u8; STREAM_IO_BUF];
        let mut remaining = chunk_hdr.payload_len as usize;

        if !within_shared_cap {
            self.mark_truncated_drop();
            while remaining > 0 {
                let want = remaining.min(buf.len());
                reader.read_exact(&mut buf[..want])?;
                remaining -= want;
            }
            return Ok(false);
        }

        self.record_chunk_meta(chunk_hdr, kind);
        let hdr_bytes = chunk_hdr.to_bytes();
        self.writer.write_all(&hdr_bytes)?;
        self.hasher.update(hdr_bytes);

        while remaining > 0 {
            let want = remaining.min(buf.len());
            reader.read_exact(&mut buf[..want])?;
            self.writer.write_all(&buf[..want])?;
            self.hasher.update(&buf[..want]);
            remaining -= want;
        }
        self.bytes_written = self.bytes_written.saturating_add(needed);
        Ok(true)
    }

    pub fn mark_truncated_drop(&mut self) {
        self.truncated_by_cap = true;
        self.dropped_chunks = self.dropped_chunks.saturating_add(1);
    }

    #[must_use]
    pub fn dropped_chunks(&self) -> u64 {
        self.dropped_chunks
    }

    #[must_use]
    pub fn total_bytes_sealed(&self) -> u64 {
        self.bytes_written.saturating_add(FTREC_FOOTER_SIZE as u64)
    }

    fn record_chunk_meta(
        &mut self,
        chunk_hdr: &RecordingChunkHeader,
        kind: foxtrace_proto::RecordingChunkKind,
    ) {
        let seq = chunk_hdr.sequence_number;
        if seq > 0 {
            if self.first_seq.is_none() {
                self.first_seq = Some(seq);
            }
            if let Some(prev) = self.last_seq
                && seq > prev.saturating_add(1)
            {
                self.sequence_gaps = self.sequence_gaps.saturating_add(1);
            }
            self.last_seq = Some(self.last_seq.map_or(seq, |prev| prev.max(seq)));
        }
        self.chunk_count = self.chunk_count.saturating_add(1);
        self.total_payload_bytes = self
            .total_payload_bytes
            .saturating_add(u64::from(chunk_hdr.payload_len));
        self.kind_counts.record(kind);
    }

    /// Seal the `.ftrec` file with its 56-byte SHA-256 footer, flush + `sync_all`,
    /// close the file handle, and atomically commit it to `final_path`.
    pub fn finalize(mut self, final_path: &Path) -> Result<(RecordingFileSummary, RecordingKindCounts, u64)> {
        if let Some(parent) = final_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }

        self.writer.flush()?;
        let mut file = self
            .writer
            .into_inner()
            .map_err(|e| anyhow::anyhow!("failed to unwrap buffered recording writer: {e}"))?;

        let sha256: [u8; 32] = if self.truncated_by_cap
            && (self.header.flags & RecordingFlags::TRUNCATED_BY_CAP) == 0
        {
            // Patch the 64-byte header flag and re-hash streamed contents before sealing footer.
            self.header.flags |= RecordingFlags::TRUNCATED_BY_CAP;
            file.seek(SeekFrom::Start(0))?;
            file.write_all(&self.header.to_bytes())?;
            file.flush()?;
            file.seek(SeekFrom::Start(0))?;

            let mut rehasher = Sha256::new();
            let mut buf = [0u8; STREAM_IO_BUF];
            let mut left = self.bytes_written;
            while left > 0 {
                let want = usize::try_from(left.min(buf.len() as u64)).unwrap_or(buf.len());
                file.read_exact(&mut buf[..want])?;
                rehasher.update(&buf[..want]);
                left -= want as u64;
            }
            file.seek(SeekFrom::End(0))?;
            rehasher.finalize().into()
        } else {
            self.hasher.finalize().into()
        };

        let footer = RecordingFooter::new(self.chunk_count, self.total_payload_bytes, sha256);
        file.write_all(&footer.to_bytes())?;
        file.flush()?;
        file.sync_all()?;
        // Synchronously close file handle before MoveFileExW on Windows.
        drop(file);

        replace_file_atomic(&self.tmp_path, final_path).with_context(|| {
            format!(
                "failed to commit finalized recording {}",
                final_path.display()
            )
        })?;
        self.guard.disarm();

        let file_name = final_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("recording.ftrec")
            .to_owned();

        let summary = RecordingFileSummary {
            file_name,
            process_id: self.header.process_id,
            thread_id: self.header.thread_id,
            mode: self.mode,
            verified: true,
            truncated_by_cap: self.truncated_by_cap,
            chunk_count: self.chunk_count,
            total_payload_bytes: self.total_payload_bytes,
            first_seq: self.first_seq.unwrap_or(0),
            last_seq: self.last_seq.unwrap_or(0),
            sequence_gaps: self.sequence_gaps,
            sha256: hex::encode(sha256),
            error: None,
        };

        Ok((summary, self.kind_counts, self.dropped_chunks))
    }
}

pub struct VerifiedFileDetail {
    pub session_id: u64,
    pub total_file_bytes: u64,
    pub summary: RecordingFileSummary,
    pub kind_counts: RecordingKindCounts,
}

/// Stream-verify a single `.ftrec` file without loading it into memory.
pub fn verify_ftrec_file(path: &Path, expected_session_id: Option<u64>) -> VerifiedFileDetail {
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("<invalid>")
        .to_owned();

    match verify_ftrec_file_inner(path, &file_name, expected_session_id) {
        Ok(detail) => detail,
        Err(err) => VerifiedFileDetail {
            session_id: 0,
            total_file_bytes: fs::metadata(path).map_or(0, |m| m.len()),
            summary: RecordingFileSummary {
                file_name,
                process_id: 0,
                thread_id: 0,
                mode: RecordingMode::Off,
                verified: false,
                truncated_by_cap: false,
                chunk_count: 0,
                total_payload_bytes: 0,
                first_seq: 0,
                last_seq: 0,
                sequence_gaps: 0,
                sha256: String::new(),
                error: Some(err.to_string()),
            },
            kind_counts: RecordingKindCounts::default(),
        },
    }
}

fn verify_ftrec_file_inner(
    path: &Path,
    file_name: &str,
    expected_session_id: Option<u64>,
) -> Result<VerifiedFileDetail> {
    let meta = fs::metadata(path)
        .with_context(|| format!("failed to stat {}", path.display()))?;
    let file_len = meta.len();
    if file_len < MIN_FTREC_FILE_BYTES {
        bail!(
            "recording file too small: {file_len} bytes (minimum {MIN_FTREC_FILE_BYTES})"
        );
    }

    let file = File::open(path).with_context(|| format!("failed to open {}", path.display()))?;
    let mut reader = BufReader::with_capacity(STREAM_IO_BUF, file);
    let mut hasher = Sha256::new();

    let mut hdr_buf = [0u8; FTREC_FILE_HEADER_SIZE];
    reader.read_exact(&mut hdr_buf)?;
    hasher.update(hdr_buf);
    let header = RecordingFileHeader::from_bytes(&hdr_buf);
    let mode = header.validate()?;

    if let Some(expected) = expected_session_id
        && header.session_id != expected
    {
        bail!(
            "recording session_id mismatch: got {}, expected {expected}",
            header.session_id
        );
    }

    let data_end = file_len - (FTREC_FOOTER_SIZE as u64);
    let mut pos = FTREC_FILE_HEADER_SIZE as u64;
    let mut chunk_count: u64 = 0;
    let mut total_payload_bytes: u64 = 0;
    let mut first_seq: Option<u64> = None;
    let mut last_seq: Option<u64> = None;
    let mut sequence_gaps: u64 = 0;
    let mut kind_counts = RecordingKindCounts::default();
    let mut chunk_hdr_buf = [0u8; FTREC_CHUNK_HEADER_SIZE];
    let mut io_buf = [0u8; STREAM_IO_BUF];

    while pos < data_end {
        let remaining_data = data_end - pos;
        if remaining_data < FTREC_CHUNK_HEADER_SIZE as u64 {
            bail!(
                "truncated chunk header at byte offset {pos}: only {remaining_data} bytes left before footer"
            );
        }
        reader.read_exact(&mut chunk_hdr_buf)?;
        hasher.update(chunk_hdr_buf);
        pos += FTREC_CHUNK_HEADER_SIZE as u64;

        let chunk_hdr = RecordingChunkHeader::from_bytes(&chunk_hdr_buf);
        let kind = chunk_hdr.validate()?;
        if chunk_hdr.payload_len > MAX_RECORDING_CHUNK_BYTES {
            bail!(
                "chunk payload {} exceeds maximum {MAX_RECORDING_CHUNK_BYTES}",
                chunk_hdr.payload_len
            );
        }

        let payload_len = u64::from(chunk_hdr.payload_len);
        if data_end - pos < payload_len {
            bail!(
                "truncated chunk payload at offset {pos}: declared {payload_len} bytes, only {} remain",
                data_end - pos
            );
        }

        let mut left = payload_len;
        while left > 0 {
            let want = usize::try_from(left.min(io_buf.len() as u64)).unwrap_or(io_buf.len());
            reader.read_exact(&mut io_buf[..want])?;
            hasher.update(&io_buf[..want]);
            left -= want as u64;
        }
        pos += payload_len;

        let seq = chunk_hdr.sequence_number;
        if seq > 0 {
            if first_seq.is_none() {
                first_seq = Some(seq);
            }
            if let Some(prev) = last_seq
                && seq > prev.saturating_add(1)
            {
                sequence_gaps = sequence_gaps.saturating_add(1);
            }
            last_seq = Some(last_seq.map_or(seq, |prev| prev.max(seq)));
        }
        chunk_count = chunk_count.saturating_add(1);
        total_payload_bytes = total_payload_bytes.saturating_add(payload_len);
        kind_counts.record(kind);
    }

    let mut footer_buf = [0u8; FTREC_FOOTER_SIZE];
    reader.read_exact(&mut footer_buf)?;
    let footer = RecordingFooter::from_bytes(&footer_buf);
    footer.validate_magic()?;

    if footer.chunk_count != chunk_count {
        bail!(
            "footer chunk_count mismatch: footer says {}, observed {chunk_count}",
            footer.chunk_count
        );
    }
    if footer.total_payload_bytes != total_payload_bytes {
        bail!(
            "footer total_payload_bytes mismatch: footer says {}, observed {total_payload_bytes}",
            footer.total_payload_bytes
        );
    }

    let computed_sha: [u8; 32] = hasher.finalize().into();
    if !constant_time_eq(&computed_sha, &footer.sha256) {
        bail!(
            "SHA-256 integrity mismatch: computed {}, footer {}",
            hex::encode(computed_sha),
            hex::encode(footer.sha256)
        );
    }

    let summary = RecordingFileSummary {
        file_name: file_name.to_owned(),
        process_id: header.process_id,
        thread_id: header.thread_id,
        mode,
        verified: true,
        truncated_by_cap: (header.flags & RecordingFlags::TRUNCATED_BY_CAP) != 0,
        chunk_count,
        total_payload_bytes,
        first_seq: first_seq.unwrap_or(0),
        last_seq: last_seq.unwrap_or(0),
        sequence_gaps,
        sha256: hex::encode(computed_sha),
        error: None,
    };

    Ok(VerifiedFileDetail {
        session_id: header.session_id,
        total_file_bytes: file_len,
        summary,
        kind_counts,
    })
}

/// Verify either a single `.ftrec` file, a `recording/` directory, or a `<session_dir>`
/// containing `recording/`, returning an aggregated `RecordingReplaySummary`.
pub fn verify_recording_path(
    path: &Path,
    expected_session_id: Option<u64>,
    default_mode: RecordingMode,
    dropped_chunks: u64,
) -> Result<RecordingReplaySummary> {
    let mut ftrec_paths: Vec<PathBuf> = Vec::new();
    if path.is_file() {
        ftrec_paths.push(path.to_path_buf());
    } else if path.is_dir() {
        let target_dir = if path.join("recording").is_dir() {
            path.join("recording")
        } else {
            path.to_path_buf()
        };
        for entry in fs::read_dir(&target_dir)
            .with_context(|| format!("failed to read {}", target_dir.display()))?
        {
            let entry = entry?;
            let entry_path = entry.path();
            if entry_path.is_file()
                && entry_path.extension().and_then(|s| s.to_str()) == Some("ftrec")
            {
                ftrec_paths.push(entry_path);
            }
        }
        ftrec_paths.sort();
    } else {
        bail!("recording path does not exist: {}", path.display());
    }

    let mut session_id = expected_session_id.unwrap_or(0);
    let mut mode = default_mode;
    let mut all_verified = true;
    let mut truncated_by_cap = false;
    let mut total_chunks: u64 = 0;
    let mut total_bytes: u64 = 0;
    let mut sequence_gaps: u64 = 0;
    let mut kind_counts = RecordingKindCounts::default();
    let mut files = Vec::with_capacity(ftrec_paths.len());
    let mut errors = Vec::new();

    for ftrec in &ftrec_paths {
        let detail = verify_ftrec_file(ftrec, expected_session_id);
        if session_id == 0 && detail.session_id != 0 {
            session_id = detail.session_id;
        }
        if detail.summary.mode != RecordingMode::Off {
            mode = detail.summary.mode;
        }
        if !detail.summary.verified {
            all_verified = false;
            if let Some(err) = &detail.summary.error {
                errors.push(format!("{}: {err}", detail.summary.file_name));
            }
        }
        if detail.summary.truncated_by_cap {
            truncated_by_cap = true;
        }
        total_chunks = total_chunks.saturating_add(detail.summary.chunk_count);
        total_bytes = total_bytes.saturating_add(detail.total_file_bytes);
        sequence_gaps = sequence_gaps.saturating_add(detail.summary.sequence_gaps);
        kind_counts.add_assign(&detail.kind_counts);
        files.push(detail.summary);
    }

    Ok(RecordingReplaySummary {
        schema: RECORDING_SUMMARY_SCHEMA_V1.to_owned(),
        session_id,
        mode,
        verified: all_verified,
        truncated_by_cap,
        total_files: files.len() as u64,
        total_chunks,
        total_bytes,
        dropped_chunks,
        sequence_gaps,
        kind_counts,
        files,
        errors,
    })
}

/// Drain a completed unsealed ring segment file (`[64B header][40B chunk + payload]*`)
/// into a finalized SHA-256-sealed `.ftrec` file under `recording_dir`, enforcing
/// `remaining_budget` atomically.
pub fn drain_ring_segment_file(
    ring_path: &Path,
    recording_dir: &Path,
    tmp_dir: &Path,
    expected_session_id: u64,
    segment_seq: u64,
    remaining_budget: &AtomicU64,
) -> Result<(Option<RecordingFileSummary>, u64)> {
    let file = File::open(ring_path)
        .with_context(|| format!("failed to open ring segment {}", ring_path.display()))?;
    let mut reader = BufReader::with_capacity(STREAM_IO_BUF, file);

    let mut hdr_buf = [0u8; FTREC_FILE_HEADER_SIZE];
    reader
        .read_exact(&mut hdr_buf)
        .context("ring segment missing 64-byte RecordingFileHeader")?;
    let header = RecordingFileHeader::from_bytes(&hdr_buf);
    header.validate()?;
    if header.session_id != expected_session_id {
        bail!(
            "ring segment session_id mismatch: got {}, expected {expected_session_id}",
            header.session_id
        );
    }

    if !try_reserve_budget(remaining_budget, MIN_FTREC_FILE_BYTES) {
        return Ok((None, 1));
    }

    let mut writer = FtrecWriter::create(tmp_dir, header, None)?;
    let mut chunk_hdr_buf = [0u8; FTREC_CHUNK_HEADER_SIZE];

    while read_exact_or_eof_sync(&mut reader, &mut chunk_hdr_buf)? {
        let chunk_hdr = RecordingChunkHeader::from_bytes(&chunk_hdr_buf);
        writer.append_chunk_from_reader(&chunk_hdr, &mut reader, Some(remaining_budget))?;
    }

    let dst_name = format!(
        "rec-p{}-t{}-{segment_seq:06}.ftrec",
        header.process_id, header.thread_id
    );
    let dst_path = recording_dir.join(dst_name);
    let (summary, _kinds, dropped) = writer.finalize(&dst_path)?;
    Ok((Some(summary), dropped))
}

fn read_exact_or_eof_sync<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<bool> {
    let mut offset = 0usize;
    while offset < buf.len() {
        let n = reader.read(&mut buf[offset..])?;
        if n == 0 {
            if offset == 0 {
                return Ok(false);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated RecordingChunkHeader in ring segment",
            ));
        }
        offset += n;
    }
    Ok(true)
}
