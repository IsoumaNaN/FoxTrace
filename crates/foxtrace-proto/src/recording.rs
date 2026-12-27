//! Binary `.ftrec` deterministic execution recording wire/file contracts (M4).
//!
//! File layout:
//! ```text
//! [RecordingFileHeader: 64B]
//! [RecordingChunkHeader: 40B][payload: payload_len bytes] * N
//! [RecordingFooter: 56B (magic + chunk_count + total_payload_bytes + SHA-256 over all preceding bytes)]
//! ```

use std::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const FTREC_MAGIC: [u8; 8] = *b"FTREC\0\0\0";
pub const FTREC_FOOTER_MAGIC: [u8; 8] = *b"FTREND\0\0";
pub const FTREC_VERSION: u16 = 1;
pub const FTREC_FILE_HEADER_SIZE: usize = 64;
pub const FTREC_CHUNK_HEADER_SIZE: usize = 40;
pub const FTREC_FOOTER_SIZE: usize = 56;
pub const RECORDING_SUMMARY_SCHEMA_V1: &str = "foxtrace.recording.v1";

/// Maximum byte size of a single recording chunk payload (4 MiB).
pub const MAX_RECORDING_CHUNK_BYTES: u32 = 4 * 1024 * 1024;
/// Default total session disk budget for deterministic recordings (512 MiB).
pub const DEFAULT_MAX_RECORDING_BYTES: u64 = 512 * 1024 * 1024;

pub struct RecordingFlags;

impl RecordingFlags {
    pub const NONE: u16 = 0;
    pub const TRUNCATED_BY_CAP: u16 = 1 << 0;
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RecordingDecodeError {
    #[error("invalid .ftrec file magic")]
    InvalidMagic,
    #[error("invalid .ftrec footer magic")]
    InvalidFooterMagic,
    #[error("unsupported .ftrec version {0}")]
    UnsupportedVersion(u16),
    #[error("invalid .ftrec header size {0}, expected {FTREC_FILE_HEADER_SIZE}")]
    InvalidHeaderSize(u16),
    #[error("unknown recording mode {0}")]
    UnknownMode(u16),
    #[error("unknown recording chunk kind {0}")]
    UnknownChunkKind(u16),
    #[error("recording chunk payload length {0} exceeds max {MAX_RECORDING_CHUNK_BYTES}")]
    ChunkTooLarge(u32),
}

#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordingMode {
    #[default]
    Off = 0,
    Light = 1,
    Complete = 2,
}

impl RecordingMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Light => "light",
            Self::Complete => "complete",
        }
    }
}

impl TryFrom<u16> for RecordingMode {
    type Error = RecordingDecodeError;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Off),
            1 => Ok(Self::Light),
            2 => Ok(Self::Complete),
            other => Err(RecordingDecodeError::UnknownMode(other)),
        }
    }
}

impl FromStr for RecordingMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" => Ok(Self::Off),
            "light" => Ok(Self::Light),
            "complete" => Ok(Self::Complete),
            other => Err(format!(
                "invalid recording mode '{other}' (expected off|light|complete)"
            )),
        }
    }
}

#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordingChunkKind {
    Branch = 1,
    ExternalInput = 2,
    WasmFlow = 3,
    HostReturn = 4,
    MemorySnapshot = 5,
    StreamCheckpoint = 6,
    CallSiteMonomorphicValue = 7,
}

impl RecordingChunkKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Branch => "branch",
            Self::ExternalInput => "external_input",
            Self::WasmFlow => "wasm_flow",
            Self::HostReturn => "host_return",
            Self::MemorySnapshot => "memory_snapshot",
            Self::StreamCheckpoint => "stream_checkpoint",
            Self::CallSiteMonomorphicValue => "call_site_monomorphic_value",
        }
    }
}

impl TryFrom<u16> for RecordingChunkKind {
    type Error = RecordingDecodeError;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Branch),
            2 => Ok(Self::ExternalInput),
            3 => Ok(Self::WasmFlow),
            4 => Ok(Self::HostReturn),
            5 => Ok(Self::MemorySnapshot),
            6 => Ok(Self::StreamCheckpoint),
            7 => Ok(Self::CallSiteMonomorphicValue),
            other => Err(RecordingDecodeError::UnknownChunkKind(other)),
        }
    }
}

/// Fixed 64-byte `.ftrec` recording file header.
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordingFileHeader {
    pub magic: [u8; 8],
    pub version: u16,
    pub header_size: u16,
    pub mode: u16,
    pub flags: u16,
    pub session_id: u64,
    pub process_id: u32,
    pub thread_id: u32,
    pub started_monotonic_ns: u64,
    pub reserved: [u8; 24],
}

/// Fixed 40-byte `.ftrec` chunk header preceding `payload_len` bytes.
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordingChunkHeader {
    pub kind: u16,
    pub flags: u16,
    pub payload_len: u32,
    pub sequence_number: u64,
    pub monotonic_time_ns: u64,
    pub invocation_id: u64,
    pub site_id: u32,
    pub reserved: u32,
}

/// Fixed 56-byte `.ftrec` integrity footer sealed with SHA-256 over all preceding bytes.
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordingFooter {
    pub magic: [u8; 8],
    pub chunk_count: u64,
    pub total_payload_bytes: u64,
    pub sha256: [u8; 32],
}

const _: () = assert!(cfg!(target_endian = "little"));
const _: () = assert!(std::mem::size_of::<RecordingFileHeader>() == FTREC_FILE_HEADER_SIZE);
const _: () = assert!(std::mem::align_of::<RecordingFileHeader>() == 8);
const _: () = assert!(std::mem::offset_of!(RecordingFileHeader, magic) == 0);
const _: () = assert!(std::mem::offset_of!(RecordingFileHeader, version) == 8);
const _: () = assert!(std::mem::offset_of!(RecordingFileHeader, header_size) == 10);
const _: () = assert!(std::mem::offset_of!(RecordingFileHeader, mode) == 12);
const _: () = assert!(std::mem::offset_of!(RecordingFileHeader, flags) == 14);
const _: () = assert!(std::mem::offset_of!(RecordingFileHeader, session_id) == 16);
const _: () = assert!(std::mem::offset_of!(RecordingFileHeader, process_id) == 24);
const _: () = assert!(std::mem::offset_of!(RecordingFileHeader, thread_id) == 28);
const _: () = assert!(std::mem::offset_of!(RecordingFileHeader, started_monotonic_ns) == 32);
const _: () = assert!(std::mem::offset_of!(RecordingFileHeader, reserved) == 40);

const _: () = assert!(std::mem::size_of::<RecordingChunkHeader>() == FTREC_CHUNK_HEADER_SIZE);
const _: () = assert!(std::mem::align_of::<RecordingChunkHeader>() == 8);
const _: () = assert!(std::mem::offset_of!(RecordingChunkHeader, kind) == 0);
const _: () = assert!(std::mem::offset_of!(RecordingChunkHeader, flags) == 2);
const _: () = assert!(std::mem::offset_of!(RecordingChunkHeader, payload_len) == 4);
const _: () = assert!(std::mem::offset_of!(RecordingChunkHeader, sequence_number) == 8);
const _: () = assert!(std::mem::offset_of!(RecordingChunkHeader, monotonic_time_ns) == 16);
const _: () = assert!(std::mem::offset_of!(RecordingChunkHeader, invocation_id) == 24);
const _: () = assert!(std::mem::offset_of!(RecordingChunkHeader, site_id) == 32);
const _: () = assert!(std::mem::offset_of!(RecordingChunkHeader, reserved) == 36);

const _: () = assert!(std::mem::size_of::<RecordingFooter>() == FTREC_FOOTER_SIZE);
const _: () = assert!(std::mem::align_of::<RecordingFooter>() == 8);
const _: () = assert!(std::mem::offset_of!(RecordingFooter, magic) == 0);
const _: () = assert!(std::mem::offset_of!(RecordingFooter, chunk_count) == 8);
const _: () = assert!(std::mem::offset_of!(RecordingFooter, total_payload_bytes) == 16);
const _: () = assert!(std::mem::offset_of!(RecordingFooter, sha256) == 24);

#[inline]
const fn read_u16_le<const N: usize>(b: &[u8; N], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

#[inline]
const fn read_u32_le<const N: usize>(b: &[u8; N], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

#[inline]
const fn read_u64_le<const N: usize>(b: &[u8; N], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}

impl RecordingFileHeader {
    #[must_use]
    pub const fn new(
        session_id: u64,
        process_id: u32,
        thread_id: u32,
        mode: RecordingMode,
        started_monotonic_ns: u64,
    ) -> Self {
        Self {
            magic: FTREC_MAGIC,
            version: FTREC_VERSION,
            header_size: FTREC_FILE_HEADER_SIZE as u16,
            mode: mode as u16,
            flags: RecordingFlags::NONE,
            session_id,
            process_id,
            thread_id,
            started_monotonic_ns,
            reserved: [0u8; 24],
        }
    }

    #[must_use]
    pub fn to_bytes(&self) -> [u8; FTREC_FILE_HEADER_SIZE] {
        let mut buf = [0u8; FTREC_FILE_HEADER_SIZE];
        buf[0..8].copy_from_slice(&self.magic);
        buf[8..10].copy_from_slice(&self.version.to_le_bytes());
        buf[10..12].copy_from_slice(&self.header_size.to_le_bytes());
        buf[12..14].copy_from_slice(&self.mode.to_le_bytes());
        buf[14..16].copy_from_slice(&self.flags.to_le_bytes());
        buf[16..24].copy_from_slice(&self.session_id.to_le_bytes());
        buf[24..28].copy_from_slice(&self.process_id.to_le_bytes());
        buf[28..32].copy_from_slice(&self.thread_id.to_le_bytes());
        buf[32..40].copy_from_slice(&self.started_monotonic_ns.to_le_bytes());
        buf[40..64].copy_from_slice(&self.reserved);
        buf
    }

    #[must_use]
    pub fn from_bytes(bytes: &[u8; FTREC_FILE_HEADER_SIZE]) -> Self {
        let mut magic = [0u8; 8];
        magic.copy_from_slice(&bytes[0..8]);
        let mut reserved = [0u8; 24];
        reserved.copy_from_slice(&bytes[40..64]);
        Self {
            magic,
            version: read_u16_le(bytes, 8),
            header_size: read_u16_le(bytes, 10),
            mode: read_u16_le(bytes, 12),
            flags: read_u16_le(bytes, 14),
            session_id: read_u64_le(bytes, 16),
            process_id: read_u32_le(bytes, 24),
            thread_id: read_u32_le(bytes, 28),
            started_monotonic_ns: read_u64_le(bytes, 32),
            reserved,
        }
    }

    pub fn validate(&self) -> Result<RecordingMode, RecordingDecodeError> {
        if self.magic != FTREC_MAGIC {
            return Err(RecordingDecodeError::InvalidMagic);
        }
        if self.version != FTREC_VERSION {
            return Err(RecordingDecodeError::UnsupportedVersion(self.version));
        }
        if usize::from(self.header_size) != FTREC_FILE_HEADER_SIZE {
            return Err(RecordingDecodeError::InvalidHeaderSize(self.header_size));
        }
        RecordingMode::try_from(self.mode)
    }
}

impl RecordingChunkHeader {
    #[must_use]
    pub const fn new(
        kind: RecordingChunkKind,
        payload_len: u32,
        sequence_number: u64,
        monotonic_time_ns: u64,
        invocation_id: u64,
        site_id: u32,
    ) -> Self {
        Self {
            kind: kind as u16,
            flags: 0,
            payload_len,
            sequence_number,
            monotonic_time_ns,
            invocation_id,
            site_id,
            reserved: 0,
        }
    }

    #[must_use]
    pub fn to_bytes(&self) -> [u8; FTREC_CHUNK_HEADER_SIZE] {
        let mut buf = [0u8; FTREC_CHUNK_HEADER_SIZE];
        buf[0..2].copy_from_slice(&self.kind.to_le_bytes());
        buf[2..4].copy_from_slice(&self.flags.to_le_bytes());
        buf[4..8].copy_from_slice(&self.payload_len.to_le_bytes());
        buf[8..16].copy_from_slice(&self.sequence_number.to_le_bytes());
        buf[16..24].copy_from_slice(&self.monotonic_time_ns.to_le_bytes());
        buf[24..32].copy_from_slice(&self.invocation_id.to_le_bytes());
        buf[32..36].copy_from_slice(&self.site_id.to_le_bytes());
        buf[36..40].copy_from_slice(&self.reserved.to_le_bytes());
        buf
    }

    #[must_use]
    pub fn from_bytes(bytes: &[u8; FTREC_CHUNK_HEADER_SIZE]) -> Self {
        Self {
            kind: read_u16_le(bytes, 0),
            flags: read_u16_le(bytes, 2),
            payload_len: read_u32_le(bytes, 4),
            sequence_number: read_u64_le(bytes, 8),
            monotonic_time_ns: read_u64_le(bytes, 16),
            invocation_id: read_u64_le(bytes, 24),
            site_id: read_u32_le(bytes, 32),
            reserved: read_u32_le(bytes, 36),
        }
    }

    pub fn validate(&self) -> Result<RecordingChunkKind, RecordingDecodeError> {
        let kind = RecordingChunkKind::try_from(self.kind)?;
        if self.payload_len > MAX_RECORDING_CHUNK_BYTES {
            return Err(RecordingDecodeError::ChunkTooLarge(self.payload_len));
        }
        Ok(kind)
    }
}

impl RecordingFooter {
    #[must_use]
    pub const fn new(chunk_count: u64, total_payload_bytes: u64, sha256: [u8; 32]) -> Self {
        Self {
            magic: FTREC_FOOTER_MAGIC,
            chunk_count,
            total_payload_bytes,
            sha256,
        }
    }

    #[must_use]
    pub fn to_bytes(&self) -> [u8; FTREC_FOOTER_SIZE] {
        let mut buf = [0u8; FTREC_FOOTER_SIZE];
        buf[0..8].copy_from_slice(&self.magic);
        buf[8..16].copy_from_slice(&self.chunk_count.to_le_bytes());
        buf[16..24].copy_from_slice(&self.total_payload_bytes.to_le_bytes());
        buf[24..56].copy_from_slice(&self.sha256);
        buf
    }

    #[must_use]
    pub fn from_bytes(bytes: &[u8; FTREC_FOOTER_SIZE]) -> Self {
        let mut magic = [0u8; 8];
        magic.copy_from_slice(&bytes[0..8]);
        let mut sha256 = [0u8; 32];
        sha256.copy_from_slice(&bytes[24..56]);
        Self {
            magic,
            chunk_count: read_u64_le(bytes, 8),
            total_payload_bytes: read_u64_le(bytes, 16),
            sha256,
        }
    }

    pub fn validate_magic(&self) -> Result<(), RecordingDecodeError> {
        if self.magic != FTREC_FOOTER_MAGIC {
            return Err(RecordingDecodeError::InvalidFooterMagic);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordingKindCounts {
    pub branch: u64,
    pub external_input: u64,
    pub wasm_flow: u64,
    pub host_return: u64,
    pub memory_snapshot: u64,
    pub stream_checkpoint: u64,
    #[serde(default)]
    pub call_site_monomorphic_value: u64,
}

impl RecordingKindCounts {
    pub fn record(&mut self, kind: RecordingChunkKind) {
        match kind {
            RecordingChunkKind::Branch => self.branch = self.branch.saturating_add(1),
            RecordingChunkKind::ExternalInput => {
                self.external_input = self.external_input.saturating_add(1);
            }
            RecordingChunkKind::WasmFlow => self.wasm_flow = self.wasm_flow.saturating_add(1),
            RecordingChunkKind::HostReturn => {
                self.host_return = self.host_return.saturating_add(1);
            }
            RecordingChunkKind::MemorySnapshot => {
                self.memory_snapshot = self.memory_snapshot.saturating_add(1);
            }
            RecordingChunkKind::StreamCheckpoint => {
                self.stream_checkpoint = self.stream_checkpoint.saturating_add(1);
            }
            RecordingChunkKind::CallSiteMonomorphicValue => {
                self.call_site_monomorphic_value =
                    self.call_site_monomorphic_value.saturating_add(1);
            }
        }
    }

    pub fn add_assign(&mut self, other: &Self) {
        self.branch = self.branch.saturating_add(other.branch);
        self.external_input = self.external_input.saturating_add(other.external_input);
        self.wasm_flow = self.wasm_flow.saturating_add(other.wasm_flow);
        self.host_return = self.host_return.saturating_add(other.host_return);
        self.memory_snapshot = self.memory_snapshot.saturating_add(other.memory_snapshot);
        self.stream_checkpoint = self
            .stream_checkpoint
            .saturating_add(other.stream_checkpoint);
        self.call_site_monomorphic_value = self
            .call_site_monomorphic_value
            .saturating_add(other.call_site_monomorphic_value);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordingFileSummary {
    pub file_name: String,
    pub process_id: u32,
    pub thread_id: u32,
    pub mode: RecordingMode,
    pub verified: bool,
    pub truncated_by_cap: bool,
    pub chunk_count: u64,
    pub total_payload_bytes: u64,
    pub first_seq: u64,
    pub last_seq: u64,
    pub sequence_gaps: u64,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Deterministic replay & integrity summary written to `recording/summary.json`
/// and printed by `foxtrace-recorder --replay-summary`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordingReplaySummary {
    pub schema: String,
    pub session_id: u64,
    pub mode: RecordingMode,
    pub verified: bool,
    pub truncated_by_cap: bool,
    pub total_files: u64,
    pub total_chunks: u64,
    pub total_bytes: u64,
    pub dropped_chunks: u64,
    pub sequence_gaps: u64,
    pub kind_counts: RecordingKindCounts,
    pub files: Vec<RecordingFileSummary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
}
