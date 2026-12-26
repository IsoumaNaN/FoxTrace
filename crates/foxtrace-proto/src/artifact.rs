use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const ARTIFACT_MAGIC: u32 = 0x4654_4152; // "FTAR"
pub const ARTIFACT_VERSION: u16 = 1;
pub const ARTIFACT_HEADER_SIZE: usize = 64;
pub const ARTIFACT_ACK_SIZE: usize = 48;

/// Maximum metadata JSON size per artifact submission (64 KiB).
pub const MAX_ARTIFACT_META_BYTES: u32 = 64 * 1024;
/// Maximum payload bytes per single artifact submission (64 MiB).
pub const MAX_ARTIFACT_BYTES: u64 = 64 * 1024 * 1024;

/// Status codes returned inside `ArtifactAck::status`.
pub struct ArtifactAckStatus;

impl ArtifactAckStatus {
    pub const OK: u32 = 0;
    pub const INVALID_HEADER: u32 = 1;
    pub const SESSION_MISMATCH: u32 = 2;
    pub const OVERSIZED: u32 = 3;
    pub const INVALID_METADATA: u32 = 4;
    pub const IO_ERROR: u32 = 5;
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ArtifactDecodeError {
    #[error("invalid artifact magic 0x{0:08x}")]
    InvalidMagic(u32),
    #[error("unsupported artifact protocol version {0}")]
    UnsupportedVersion(u16),
    #[error("invalid header size {0}")]
    InvalidHeaderSize(u16),
    #[error("unknown artifact kind {0}")]
    UnknownKind(u16),
    #[error("metadata length {0} exceeds max {MAX_ARTIFACT_META_BYTES}")]
    MetadataTooLarge(u32),
    #[error("artifact body length {length} exceeds max {max_bytes}")]
    BodyTooLarge { length: u64, max_bytes: u64 },
}

#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactKind {
    Unknown = 0,
    JavaScript = 1,
    Wasm = 2,
    Html = 3,
    HttpRequestBody = 4,
    HttpResponseBody = 5,
    CanvasDataUrl = 6,
    WorkerJavaScript = 7,
    WebSocketPayload = 8,
}

impl TryFrom<u16> for ArtifactKind {
    type Error = ArtifactDecodeError;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Unknown),
            1 => Ok(Self::JavaScript),
            2 => Ok(Self::Wasm),
            3 => Ok(Self::Html),
            4 => Ok(Self::HttpRequestBody),
            5 => Ok(Self::HttpResponseBody),
            6 => Ok(Self::CanvasDataUrl),
            7 => Ok(Self::WorkerJavaScript),
            8 => Ok(Self::WebSocketPayload),
            other => Err(ArtifactDecodeError::UnknownKind(other)),
        }
    }
}

/// 64-byte binary header sent before `[meta_json: meta_len][body: declared_len]`.
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArtifactFrameHeader {
    pub magic: u32,
    pub version: u16,
    pub header_size: u16,
    pub kind: u16,
    pub flags: u16,
    pub meta_json_len: u32,
    pub session_id: u64,
    pub artifact_id: u64,
    pub creator_event_id: u64,
    pub request_id: u64,
    pub declared_len: u64,
    pub reserved: [u8; 8],
}

const _: () = assert!(cfg!(target_endian = "little"));
const _: () = assert!(std::mem::size_of::<ArtifactFrameHeader>() == ARTIFACT_HEADER_SIZE);
const _: () = assert!(std::mem::align_of::<ArtifactFrameHeader>() == 8);
const _: () = assert!(std::mem::offset_of!(ArtifactFrameHeader, magic) == 0);
const _: () = assert!(std::mem::offset_of!(ArtifactFrameHeader, version) == 4);
const _: () = assert!(std::mem::offset_of!(ArtifactFrameHeader, header_size) == 6);
const _: () = assert!(std::mem::offset_of!(ArtifactFrameHeader, kind) == 8);
const _: () = assert!(std::mem::offset_of!(ArtifactFrameHeader, flags) == 10);
const _: () = assert!(std::mem::offset_of!(ArtifactFrameHeader, meta_json_len) == 12);
const _: () = assert!(std::mem::offset_of!(ArtifactFrameHeader, session_id) == 16);
const _: () = assert!(std::mem::offset_of!(ArtifactFrameHeader, artifact_id) == 24);
const _: () = assert!(std::mem::offset_of!(ArtifactFrameHeader, creator_event_id) == 32);
const _: () = assert!(std::mem::offset_of!(ArtifactFrameHeader, request_id) == 40);
const _: () = assert!(std::mem::offset_of!(ArtifactFrameHeader, declared_len) == 48);
const _: () = assert!(std::mem::offset_of!(ArtifactFrameHeader, reserved) == 56);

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

impl ArtifactFrameHeader {
    #[must_use]
    pub fn to_bytes(&self) -> [u8; ARTIFACT_HEADER_SIZE] {
        let mut buf = [0u8; ARTIFACT_HEADER_SIZE];
        buf[0..4].copy_from_slice(&self.magic.to_le_bytes());
        buf[4..6].copy_from_slice(&self.version.to_le_bytes());
        buf[6..8].copy_from_slice(&self.header_size.to_le_bytes());
        buf[8..10].copy_from_slice(&self.kind.to_le_bytes());
        buf[10..12].copy_from_slice(&self.flags.to_le_bytes());
        buf[12..16].copy_from_slice(&self.meta_json_len.to_le_bytes());
        buf[16..24].copy_from_slice(&self.session_id.to_le_bytes());
        buf[24..32].copy_from_slice(&self.artifact_id.to_le_bytes());
        buf[32..40].copy_from_slice(&self.creator_event_id.to_le_bytes());
        buf[40..48].copy_from_slice(&self.request_id.to_le_bytes());
        buf[48..56].copy_from_slice(&self.declared_len.to_le_bytes());
        buf[56..64].copy_from_slice(&self.reserved);
        buf
    }

    #[must_use]
    pub fn from_bytes(bytes: &[u8; ARTIFACT_HEADER_SIZE]) -> Self {
        let mut reserved = [0u8; 8];
        reserved.copy_from_slice(&bytes[56..64]);
        Self {
            magic: read_u32_le(bytes, 0),
            version: read_u16_le(bytes, 4),
            header_size: read_u16_le(bytes, 6),
            kind: read_u16_le(bytes, 8),
            flags: read_u16_le(bytes, 10),
            meta_json_len: read_u32_le(bytes, 12),
            session_id: read_u64_le(bytes, 16),
            artifact_id: read_u64_le(bytes, 24),
            creator_event_id: read_u64_le(bytes, 32),
            request_id: read_u64_le(bytes, 40),
            declared_len: read_u64_le(bytes, 48),
            reserved,
        }
    }

    pub fn validate(&self) -> Result<ArtifactKind, ArtifactDecodeError> {
        self.validate_with_limit(MAX_ARTIFACT_BYTES)
    }

    pub fn validate_with_limit(
        &self,
        max_body_bytes: u64,
    ) -> Result<ArtifactKind, ArtifactDecodeError> {
        let effective_max = max_body_bytes.min(MAX_ARTIFACT_BYTES);
        if self.magic != ARTIFACT_MAGIC {
            return Err(ArtifactDecodeError::InvalidMagic(self.magic));
        }
        if self.version != ARTIFACT_VERSION {
            return Err(ArtifactDecodeError::UnsupportedVersion(self.version));
        }
        if usize::from(self.header_size) != ARTIFACT_HEADER_SIZE {
            return Err(ArtifactDecodeError::InvalidHeaderSize(self.header_size));
        }
        let kind = ArtifactKind::try_from(self.kind)?;
        if self.meta_json_len > MAX_ARTIFACT_META_BYTES {
            return Err(ArtifactDecodeError::MetadataTooLarge(self.meta_json_len));
        }
        if self.declared_len > effective_max {
            return Err(ArtifactDecodeError::BodyTooLarge {
                length: self.declared_len,
                max_bytes: effective_max,
            });
        }
        Ok(kind)
    }
}

/// 48-byte acknowledgement sent back by `foxtrace-artifact-receiver` after atomic commit.
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArtifactAck {
    pub magic: u32,
    pub status: u32, // 0 = OK, non-zero = refused/error (see ArtifactAckStatus)
    pub artifact_id: u64,
    pub sha256: [u8; 32],
}

const _: () = assert!(std::mem::size_of::<ArtifactAck>() == ARTIFACT_ACK_SIZE);
const _: () = assert!(std::mem::align_of::<ArtifactAck>() == 8);
const _: () = assert!(std::mem::offset_of!(ArtifactAck, magic) == 0);
const _: () = assert!(std::mem::offset_of!(ArtifactAck, status) == 4);
const _: () = assert!(std::mem::offset_of!(ArtifactAck, artifact_id) == 8);
const _: () = assert!(std::mem::offset_of!(ArtifactAck, sha256) == 16);

impl ArtifactAck {
    #[must_use]
    pub const fn ok(artifact_id: u64, sha256: [u8; 32]) -> Self {
        Self {
            magic: ARTIFACT_MAGIC,
            status: ArtifactAckStatus::OK,
            artifact_id,
            sha256,
        }
    }

    #[must_use]
    pub const fn err(artifact_id: u64, status: u32) -> Self {
        Self {
            magic: ARTIFACT_MAGIC,
            status,
            artifact_id,
            sha256: [0u8; 32],
        }
    }

    #[must_use]
    pub fn to_bytes(&self) -> [u8; ARTIFACT_ACK_SIZE] {
        let mut buf = [0u8; ARTIFACT_ACK_SIZE];
        buf[0..4].copy_from_slice(&self.magic.to_le_bytes());
        buf[4..8].copy_from_slice(&self.status.to_le_bytes());
        buf[8..16].copy_from_slice(&self.artifact_id.to_le_bytes());
        buf[16..48].copy_from_slice(&self.sha256);
        buf
    }

    #[must_use]
    pub fn from_bytes(bytes: &[u8; ARTIFACT_ACK_SIZE]) -> Self {
        let mut sha256 = [0u8; 32];
        sha256.copy_from_slice(&bytes[16..48]);
        Self {
            magic: read_u32_le(bytes, 0),
            status: read_u32_le(bytes, 4),
            artifact_id: read_u64_le(bytes, 8),
            sha256,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactManifestEntry {
    pub schema: String,
    pub session_id: u64,
    pub artifact_id: u64,
    pub creator_event_id: u64,
    pub request_id: u64,
    pub kind: ArtifactKind,
    pub sha256: String,
    pub byte_length: u64,
    pub blob_rel_path: String,
    pub deduplicated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<serde_json::Value>,
}
