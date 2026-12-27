use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const PROTOCOL_VERSION: u16 = 1;
pub const INLINE_PAYLOAD_SIZE: usize = 128;
pub const EVENT_HEADER_SIZE: usize = 192;
pub const EVENT_RECORD_SIZE: usize = 320;
/// Bitmask enabling all defined `EventCategory` variants (`1..=12`).
pub const ALL_CATEGORIES_MASK: u64 = 0x1FFE;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum EventDecodeError {
    #[error("unsupported protocol version {0}")]
    UnsupportedVersion(u16),
    #[error("invalid header size {0}, expected {EVENT_HEADER_SIZE}")]
    InvalidHeaderSize(u16),
    #[error("unknown event category {0}")]
    UnknownCategory(u16),
    #[error("unknown event type {0}")]
    UnknownType(u16),
    #[error("payload_size {0} exceeds inline capacity {INLINE_PAYLOAD_SIZE}")]
    PayloadTooLarge(u32),
}

#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventCategory {
    Unknown = 0,
    Canvas = 1,
    WebGl = 2,
    WebAudio = 3,
    Navigator = 4,
    Permissions = 5,
    Storage = 6,
    WebRtc = 7,
    Wasm = 8,
    Network = 9,
    Vm = 10,
    Artifact = 11,
    Runtime = 12,
}

impl EventCategory {
    #[must_use]
    pub const fn bit(self) -> u64 {
        let v = self as u16;
        if v == 0 || v >= 64 {
            0
        } else {
            1u64 << v
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Canvas => "canvas",
            Self::WebGl => "web_gl",
            Self::WebAudio => "web_audio",
            Self::Navigator => "navigator",
            Self::Permissions => "permissions",
            Self::Storage => "storage",
            Self::WebRtc => "web_rtc",
            Self::Wasm => "wasm",
            Self::Network => "network",
            Self::Vm => "vm",
            Self::Artifact => "artifact",
            Self::Runtime => "runtime",
        }
    }

    /// Returns true if this category belongs to one of the 8 browser fingerprinting families.
    #[must_use]
    pub const fn is_fingerprint_family(self) -> bool {
        matches!(
            self,
            Self::Canvas
                | Self::WebGl
                | Self::WebAudio
                | Self::Navigator
                | Self::Permissions
                | Self::Storage
                | Self::WebRtc
                | Self::Runtime
        )
    }
}

impl TryFrom<u16> for EventCategory {
    type Error = EventDecodeError;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Unknown),
            1 => Ok(Self::Canvas),
            2 => Ok(Self::WebGl),
            3 => Ok(Self::WebAudio),
            4 => Ok(Self::Navigator),
            5 => Ok(Self::Permissions),
            6 => Ok(Self::Storage),
            7 => Ok(Self::WebRtc),
            8 => Ok(Self::Wasm),
            9 => Ok(Self::Network),
            10 => Ok(Self::Vm),
            11 => Ok(Self::Artifact),
            12 => Ok(Self::Runtime),
            other => Err(EventDecodeError::UnknownCategory(other)),
        }
    }
}

#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventType {
    Unknown = 0,
    ApiCall = 1,
    PropertyRead = 2,
    ScriptCompiled = 3,
    WasmModuleCompiled = 4,
    WasmModuleInstantiated = 5,
    RequestInitiated = 8,
    RequestHeaders = 9,
    RequestBody = 10,
    RequestRedirected = 11,
    ResponseHeaders = 12,
    ResponseBody = 13,
    RequestCompleted = 14,
    RequestFailed = 15,
    CookieList = 16,
    ScriptCookieAccess = 17,
    MemoryCacheReuse = 18,
    RequestInitiatorStack = 19,
    WebSocketOpened = 20,
    WebSocketFrame = 21,
    WebSocketClosed = 22,
    ArtifactCaptured = 30,
    ArtifactCaptureFailed = 31,
    WasmDispatchObservation = 40,
    WasmExecutionOutcome = 41,
    JsDispatchObservation = 42,
    JsInvocationStart = 43,
    JsInvocationSettle = 44,
    JsInvocationRequest = 45,
    SelfReflectionProbe = 46,
    DynamicCodeEvaluated = 47,
    Gap = 50,
    BrokerRefusal = 51,
    CaptureStreamEnd = 52,
}

impl EventType {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::ApiCall => "api_call",
            Self::PropertyRead => "property_read",
            Self::ScriptCompiled => "script_compiled",
            Self::WasmModuleCompiled => "wasm_module_compiled",
            Self::WasmModuleInstantiated => "wasm_module_instantiated",
            Self::RequestInitiated => "request_initiated",
            Self::RequestHeaders => "request_headers",
            Self::RequestBody => "request_body",
            Self::RequestRedirected => "request_redirected",
            Self::ResponseHeaders => "response_headers",
            Self::ResponseBody => "response_body",
            Self::RequestCompleted => "request_completed",
            Self::RequestFailed => "request_failed",
            Self::CookieList => "cookie_list",
            Self::ScriptCookieAccess => "script_cookie_access",
            Self::MemoryCacheReuse => "memory_cache_reuse",
            Self::RequestInitiatorStack => "request_initiator_stack",
            Self::WebSocketOpened => "web_socket_opened",
            Self::WebSocketFrame => "web_socket_frame",
            Self::WebSocketClosed => "web_socket_closed",
            Self::ArtifactCaptured => "artifact_captured",
            Self::ArtifactCaptureFailed => "artifact_capture_failed",
            Self::WasmDispatchObservation => "wasm_dispatch_observation",
            Self::WasmExecutionOutcome => "wasm_execution_outcome",
            Self::JsDispatchObservation => "js_dispatch_observation",
            Self::JsInvocationStart => "js_invocation_start",
            Self::JsInvocationSettle => "js_invocation_settle",
            Self::JsInvocationRequest => "js_invocation_request",
            Self::SelfReflectionProbe => "self_reflection_probe",
            Self::DynamicCodeEvaluated => "dynamic_code_evaluated",
            Self::Gap => "gap",
            Self::BrokerRefusal => "broker_refusal",
            Self::CaptureStreamEnd => "capture_stream_end",
        }
    }
}

impl TryFrom<u16> for EventType {
    type Error = EventDecodeError;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Unknown),
            1 => Ok(Self::ApiCall),
            2 => Ok(Self::PropertyRead),
            3 => Ok(Self::ScriptCompiled),
            4 => Ok(Self::WasmModuleCompiled),
            5 => Ok(Self::WasmModuleInstantiated),
            8 => Ok(Self::RequestInitiated),
            9 => Ok(Self::RequestHeaders),
            10 => Ok(Self::RequestBody),
            11 => Ok(Self::RequestRedirected),
            12 => Ok(Self::ResponseHeaders),
            13 => Ok(Self::ResponseBody),
            14 => Ok(Self::RequestCompleted),
            15 => Ok(Self::RequestFailed),
            16 => Ok(Self::CookieList),
            17 => Ok(Self::ScriptCookieAccess),
            18 => Ok(Self::MemoryCacheReuse),
            19 => Ok(Self::RequestInitiatorStack),
            20 => Ok(Self::WebSocketOpened),
            21 => Ok(Self::WebSocketFrame),
            22 => Ok(Self::WebSocketClosed),
            30 => Ok(Self::ArtifactCaptured),
            31 => Ok(Self::ArtifactCaptureFailed),
            40 => Ok(Self::WasmDispatchObservation),
            41 => Ok(Self::WasmExecutionOutcome),
            42 => Ok(Self::JsDispatchObservation),
            43 => Ok(Self::JsInvocationStart),
            44 => Ok(Self::JsInvocationSettle),
            45 => Ok(Self::JsInvocationRequest),
            46 => Ok(Self::SelfReflectionProbe),
            47 => Ok(Self::DynamicCodeEvaluated),
            50 => Ok(Self::Gap),
            51 => Ok(Self::BrokerRefusal),
            52 => Ok(Self::CaptureStreamEnd),
            other => Err(EventDecodeError::UnknownType(other)),
        }
    }
}

pub struct EventFlags;

impl EventFlags {
    pub const NONE: u16 = 0;
    pub const PAYLOAD_TRUNCATED: u16 = 1 << 0;
    pub const FROM_CACHE: u16 = 1 << 1;
    pub const FROM_SERVICE_WORKER: u16 = 1 << 2;
}

/// Fixed 192-byte little-endian binary header shared with `xul.dll` C++ probes.
/// Layout is verified identically on both sides via `static_assert` and `tests/abi`.
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventHeader {
    pub protocol_version: u16,
    pub header_size: u16,
    pub category: u16,
    pub event_type: u16,
    pub payload_size: u32,
    pub tab_id: u32,
    pub sequence_number: u64,
    pub monotonic_time_ns: u64,
    pub session_id: u64,
    pub process_id: u32,
    pub thread_id: u32,
    pub navigation_id: u64,
    pub frame_id: u64,
    pub artifact_id: u64,
    pub parent_event_id: u64,
    pub request_id: u64,
    pub invocation_id: u64,
    pub encoded_data_length: i64,
    pub decoded_body_length: i64,
    pub status_code: i32,
    pub error_code: i32,
    pub resource_type: u16,
    pub flags: u16,
    pub stream_id: u32,
    pub site_id: u32,
    pub reserved_pad: u32,
    pub reserved: [u8; 56],
}

/// Fixed 320-byte wire and shared-memory ring event record.
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventRecord {
    pub header: EventHeader,
    pub inline_payload: [u8; INLINE_PAYLOAD_SIZE],
}

const _: () = assert!(cfg!(target_endian = "little"));
const _: () = assert!(std::mem::size_of::<EventHeader>() == EVENT_HEADER_SIZE);
const _: () = assert!(std::mem::align_of::<EventHeader>() == 8);
const _: () = assert!(std::mem::size_of::<EventRecord>() == EVENT_RECORD_SIZE);
const _: () = assert!(std::mem::align_of::<EventRecord>() == 8);

const _: () = assert!(std::mem::offset_of!(EventHeader, protocol_version) == 0);
const _: () = assert!(std::mem::offset_of!(EventHeader, header_size) == 2);
const _: () = assert!(std::mem::offset_of!(EventHeader, category) == 4);
const _: () = assert!(std::mem::offset_of!(EventHeader, event_type) == 6);
const _: () = assert!(std::mem::offset_of!(EventHeader, payload_size) == 8);
const _: () = assert!(std::mem::offset_of!(EventHeader, tab_id) == 12);
const _: () = assert!(std::mem::offset_of!(EventHeader, sequence_number) == 16);
const _: () = assert!(std::mem::offset_of!(EventHeader, monotonic_time_ns) == 24);
const _: () = assert!(std::mem::offset_of!(EventHeader, session_id) == 32);
const _: () = assert!(std::mem::offset_of!(EventHeader, process_id) == 40);
const _: () = assert!(std::mem::offset_of!(EventHeader, thread_id) == 44);
const _: () = assert!(std::mem::offset_of!(EventHeader, navigation_id) == 48);
const _: () = assert!(std::mem::offset_of!(EventHeader, frame_id) == 56);
const _: () = assert!(std::mem::offset_of!(EventHeader, artifact_id) == 64);
const _: () = assert!(std::mem::offset_of!(EventHeader, parent_event_id) == 72);
const _: () = assert!(std::mem::offset_of!(EventHeader, request_id) == 80);
const _: () = assert!(std::mem::offset_of!(EventHeader, invocation_id) == 88);
const _: () = assert!(std::mem::offset_of!(EventHeader, encoded_data_length) == 96);
const _: () = assert!(std::mem::offset_of!(EventHeader, decoded_body_length) == 104);
const _: () = assert!(std::mem::offset_of!(EventHeader, status_code) == 112);
const _: () = assert!(std::mem::offset_of!(EventHeader, error_code) == 116);
const _: () = assert!(std::mem::offset_of!(EventHeader, resource_type) == 120);
const _: () = assert!(std::mem::offset_of!(EventHeader, flags) == 122);
const _: () = assert!(std::mem::offset_of!(EventHeader, stream_id) == 124);
const _: () = assert!(std::mem::offset_of!(EventHeader, site_id) == 128);
const _: () = assert!(std::mem::offset_of!(EventHeader, reserved_pad) == 132);
const _: () = assert!(std::mem::offset_of!(EventHeader, reserved) == 136);
const _: () = assert!(std::mem::offset_of!(EventRecord, header) == 0);
const _: () = assert!(std::mem::offset_of!(EventRecord, inline_payload) == 192);

#[inline]
const fn read_u16_le<const N: usize>(b: &[u8; N], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

#[inline]
const fn read_u32_le<const N: usize>(b: &[u8; N], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

#[inline]
const fn read_i32_le<const N: usize>(b: &[u8; N], off: usize) -> i32 {
    i32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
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

#[inline]
const fn read_i64_le<const N: usize>(b: &[u8; N], off: usize) -> i64 {
    i64::from_le_bytes([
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

impl Default for EventHeader {
    fn default() -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            header_size: EVENT_HEADER_SIZE as u16,
            category: EventCategory::Unknown as u16,
            event_type: EventType::Unknown as u16,
            payload_size: 0,
            tab_id: 0,
            sequence_number: 0,
            monotonic_time_ns: 0,
            session_id: 0,
            process_id: 0,
            thread_id: 0,
            navigation_id: 0,
            frame_id: 0,
            artifact_id: 0,
            parent_event_id: 0,
            request_id: 0,
            invocation_id: 0,
            encoded_data_length: 0,
            decoded_body_length: 0,
            status_code: 0,
            error_code: 0,
            resource_type: 0,
            flags: EventFlags::NONE,
            stream_id: 0,
            site_id: 0,
            reserved_pad: 0,
            reserved: [0u8; 56],
        }
    }
}

impl EventHeader {
    #[must_use]
    pub fn to_bytes(&self) -> [u8; EVENT_HEADER_SIZE] {
        let mut buf = [0u8; EVENT_HEADER_SIZE];
        buf[0..2].copy_from_slice(&self.protocol_version.to_le_bytes());
        buf[2..4].copy_from_slice(&self.header_size.to_le_bytes());
        buf[4..6].copy_from_slice(&self.category.to_le_bytes());
        buf[6..8].copy_from_slice(&self.event_type.to_le_bytes());
        buf[8..12].copy_from_slice(&self.payload_size.to_le_bytes());
        buf[12..16].copy_from_slice(&self.tab_id.to_le_bytes());
        buf[16..24].copy_from_slice(&self.sequence_number.to_le_bytes());
        buf[24..32].copy_from_slice(&self.monotonic_time_ns.to_le_bytes());
        buf[32..40].copy_from_slice(&self.session_id.to_le_bytes());
        buf[40..44].copy_from_slice(&self.process_id.to_le_bytes());
        buf[44..48].copy_from_slice(&self.thread_id.to_le_bytes());
        buf[48..56].copy_from_slice(&self.navigation_id.to_le_bytes());
        buf[56..64].copy_from_slice(&self.frame_id.to_le_bytes());
        buf[64..72].copy_from_slice(&self.artifact_id.to_le_bytes());
        buf[72..80].copy_from_slice(&self.parent_event_id.to_le_bytes());
        buf[80..88].copy_from_slice(&self.request_id.to_le_bytes());
        buf[88..96].copy_from_slice(&self.invocation_id.to_le_bytes());
        buf[96..104].copy_from_slice(&self.encoded_data_length.to_le_bytes());
        buf[104..112].copy_from_slice(&self.decoded_body_length.to_le_bytes());
        buf[112..116].copy_from_slice(&self.status_code.to_le_bytes());
        buf[116..120].copy_from_slice(&self.error_code.to_le_bytes());
        buf[120..122].copy_from_slice(&self.resource_type.to_le_bytes());
        buf[122..124].copy_from_slice(&self.flags.to_le_bytes());
        buf[124..128].copy_from_slice(&self.stream_id.to_le_bytes());
        buf[128..132].copy_from_slice(&self.site_id.to_le_bytes());
        buf[132..136].copy_from_slice(&self.reserved_pad.to_le_bytes());
        buf[136..192].copy_from_slice(&self.reserved);
        buf
    }

    #[must_use]
    pub fn from_bytes(bytes: &[u8; EVENT_HEADER_SIZE]) -> Self {
        let mut reserved = [0u8; 56];
        reserved.copy_from_slice(&bytes[136..192]);
        Self {
            protocol_version: read_u16_le(bytes, 0),
            header_size: read_u16_le(bytes, 2),
            category: read_u16_le(bytes, 4),
            event_type: read_u16_le(bytes, 6),
            payload_size: read_u32_le(bytes, 8),
            tab_id: read_u32_le(bytes, 12),
            sequence_number: read_u64_le(bytes, 16),
            monotonic_time_ns: read_u64_le(bytes, 24),
            session_id: read_u64_le(bytes, 32),
            process_id: read_u32_le(bytes, 40),
            thread_id: read_u32_le(bytes, 44),
            navigation_id: read_u64_le(bytes, 48),
            frame_id: read_u64_le(bytes, 56),
            artifact_id: read_u64_le(bytes, 64),
            parent_event_id: read_u64_le(bytes, 72),
            request_id: read_u64_le(bytes, 80),
            invocation_id: read_u64_le(bytes, 88),
            encoded_data_length: read_i64_le(bytes, 96),
            decoded_body_length: read_i64_le(bytes, 104),
            status_code: read_i32_le(bytes, 112),
            error_code: read_i32_le(bytes, 116),
            resource_type: read_u16_le(bytes, 120),
            flags: read_u16_le(bytes, 122),
            stream_id: read_u32_le(bytes, 124),
            site_id: read_u32_le(bytes, 128),
            reserved_pad: read_u32_le(bytes, 132),
            reserved,
        }
    }
}

impl Default for EventRecord {
    fn default() -> Self {
        Self {
            header: EventHeader::default(),
            inline_payload: [0u8; INLINE_PAYLOAD_SIZE],
        }
    }
}

impl EventRecord {
    #[must_use]
    pub fn to_bytes(&self) -> [u8; EVENT_RECORD_SIZE] {
        let mut buf = [0u8; EVENT_RECORD_SIZE];
        buf[..EVENT_HEADER_SIZE].copy_from_slice(&self.header.to_bytes());
        buf[EVENT_HEADER_SIZE..].copy_from_slice(&self.inline_payload);
        buf
    }

    #[must_use]
    pub fn from_bytes(bytes: &[u8; EVENT_RECORD_SIZE]) -> Self {
        let mut hdr_bytes = [0u8; EVENT_HEADER_SIZE];
        hdr_bytes.copy_from_slice(&bytes[..EVENT_HEADER_SIZE]);
        let mut inline_payload = [0u8; INLINE_PAYLOAD_SIZE];
        inline_payload.copy_from_slice(&bytes[EVENT_HEADER_SIZE..]);
        Self {
            header: EventHeader::from_bytes(&hdr_bytes),
            inline_payload,
        }
    }

    pub fn validate(&self) -> Result<(EventCategory, EventType), EventDecodeError> {
        if self.header.protocol_version != PROTOCOL_VERSION {
            return Err(EventDecodeError::UnsupportedVersion(
                self.header.protocol_version,
            ));
        }
        if usize::from(self.header.header_size) != EVENT_HEADER_SIZE {
            return Err(EventDecodeError::InvalidHeaderSize(self.header.header_size));
        }
        let category = EventCategory::try_from(self.header.category)?;
        let event_type = EventType::try_from(self.header.event_type)?;
        if self.header.payload_size as usize > INLINE_PAYLOAD_SIZE {
            return Err(EventDecodeError::PayloadTooLarge(self.header.payload_size));
        }
        Ok((category, event_type))
    }

    #[must_use]
    pub fn payload_slice(&self) -> &[u8] {
        let len = (self.header.payload_size as usize).min(INLINE_PAYLOAD_SIZE);
        &self.inline_payload[..len]
    }

    /// Encode UTF-8 text into `inline_payload`, truncating cleanly on a UTF-8 char
    /// boundary if it exceeds `INLINE_PAYLOAD_SIZE` and updating `PAYLOAD_TRUNCATED`.
    pub fn set_inline_utf8(&mut self, text: &str) {
        let bytes = text.as_bytes();
        let mut copy_len = bytes.len().min(INLINE_PAYLOAD_SIZE);
        while copy_len > 0 && !text.is_char_boundary(copy_len) {
            copy_len -= 1;
        }
        self.inline_payload.fill(0);
        self.inline_payload[..copy_len].copy_from_slice(&bytes[..copy_len]);
        self.header.payload_size = copy_len as u32;
        if bytes.len() > copy_len {
            self.header.flags |= EventFlags::PAYLOAD_TRUNCATED;
        } else {
            self.header.flags &= !EventFlags::PAYLOAD_TRUNCATED;
        }
    }
}

/// Optional structured JSON payload carried inside a `CaptureStreamEnd` record.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamEndSummary {
    #[serde(default)]
    pub first_seq: u64,
    #[serde(default)]
    pub last_seq: u64,
    #[serde(default, alias = "dropped")]
    pub dropped_count: u64,
    #[serde(default, alias = "refused")]
    pub refused_count: u64,
}

/// Summary atomically written to `broker_stop.json` when `foxtrace-broker` stops cleanly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokerStopSummary {
    pub schema: String,
    pub session_id: u64,
    pub clean_shutdown: bool,
    pub drained_clients: u64,
    pub timed_out_clients: u64,
    pub total_accepted_events: u64,
    pub total_gaps: u64,
    pub total_missing_events: u64,
    pub total_refusals: u64,
    pub total_auth_failures: u64,
    pub stream_ends_recorded: u64,
    pub streams_without_end: u64,
    pub total_reported_drops: u64,
    pub stopped_monotonic_ns: u64,
}

/// JSONL-serialized evidence record written to `events.jsonl` by `foxtrace-broker`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredEvent {
    pub schema: String,
    pub session_id: u64,
    pub process_id: u32,
    pub thread_id: u32,
    pub stream_id: u32,
    pub sequence_number: u64,
    pub monotonic_time_ns: u64,
    pub category: EventCategory,
    pub event_type: EventType,
    pub tab_id: u32,
    pub navigation_id: u64,
    pub frame_id: u64,
    pub request_id: u64,
    pub artifact_id: u64,
    pub parent_event_id: u64,
    pub invocation_id: u64,
    pub encoded_data_length: i64,
    pub decoded_body_length: i64,
    pub status_code: i32,
    pub error_code: i32,
    pub resource_type: u16,
    pub flags: u16,
    pub site_id: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload_utf8: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload_hex: Option<String>,
}

impl StoredEvent {
    pub fn from_record(record: &EventRecord) -> Result<Self, EventDecodeError> {
        let (category, event_type) = record.validate()?;
        let slice = record.payload_slice();
        let (payload_utf8, payload_hex) = if slice.is_empty() {
            (None, None)
        } else if let Ok(s) = std::str::from_utf8(slice) {
            (Some(s.to_owned()), None)
        } else {
            (None, Some(hex::encode(slice)))
        };

        Ok(Self {
            schema: "foxtrace.event.v1".to_owned(),
            session_id: record.header.session_id,
            process_id: record.header.process_id,
            thread_id: record.header.thread_id,
            stream_id: record.header.stream_id,
            sequence_number: record.header.sequence_number,
            monotonic_time_ns: record.header.monotonic_time_ns,
            category,
            event_type,
            tab_id: record.header.tab_id,
            navigation_id: record.header.navigation_id,
            frame_id: record.header.frame_id,
            request_id: record.header.request_id,
            artifact_id: record.header.artifact_id,
            parent_event_id: record.header.parent_event_id,
            invocation_id: record.header.invocation_id,
            encoded_data_length: record.header.encoded_data_length,
            decoded_body_length: record.header.decoded_body_length,
            status_code: record.header.status_code,
            error_code: record.header.error_code,
            resource_type: record.header.resource_type,
            flags: record.header.flags,
            site_id: record.header.site_id,
            payload_utf8,
            payload_hex,
        })
    }
}
