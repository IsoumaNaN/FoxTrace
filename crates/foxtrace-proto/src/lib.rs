//! Shared binary wire contracts, Windows Named Pipe security (User-SID DACL),
//! authenticated Control/Console framing, deterministic `.ftrec` recording contracts,
//! CSPRNG token utilities, atomic filesystem primitives, and Windows Job Object
//! process containment for FoxTrace.

pub mod artifact;
pub mod control;
pub mod event;
pub mod fs_util;
pub mod ipc;
pub mod job;
pub mod recording;
pub mod token;
pub mod win_pipe;

pub use artifact::{
    ArtifactAck, ArtifactAckStatus, ArtifactDecodeError, ArtifactFrameHeader, ArtifactKind,
    ArtifactManifestEntry, ARTIFACT_ACK_SIZE, ARTIFACT_HEADER_SIZE, ARTIFACT_MAGIC,
    ARTIFACT_VERSION, MAX_ARTIFACT_BYTES, MAX_ARTIFACT_META_BYTES,
};
pub use control::{
    accept_control_hello, is_exact_http_origin, is_valid_sha256_hex, read_control_frame,
    write_control_frame, ArmedSiteKind, ArmedSiteSpec, ControlCommand, ControlError,
    ControlErrorCode, ControlRequest, ControlResponse, DebuggerAction, CONTROL_SCHEMA_V1,
    MAX_ARMED_SITES, MAX_CAPTURE_STACK_TOP, MAX_CONSOLE_EXPR_BYTES, MAX_CONTROL_FRAME_BYTES,
    MAX_DEBUGGER_STACK_FRAMES, MAX_DOC_START_SCRIPT_BYTES, MAX_WASM_MEMORY_READ_BYTES,
    MAX_WATCH_FRAME_SLOTS,
};
#[cfg(windows)]
pub use control::ControlClient;
pub use event::{
    BrokerStopSummary, EventCategory, EventDecodeError, EventFlags, EventHeader, EventRecord,
    EventType, StoredEvent, StreamEndSummary, ALL_CATEGORIES_MASK, EVENT_HEADER_SIZE,
    EVENT_RECORD_SIZE, INLINE_PAYLOAD_SIZE, PROTOCOL_VERSION,
};
pub use fs_util::{
    atomic_commit_immutable, atomic_write_file, monotonic_time_ns, replace_file_atomic,
    unique_temp_path, TempFileGuard,
};
pub use ipc::{
    IpcHelloError, LocalIpcHello, LOCAL_IPC_HELLO_SIZE, LOCAL_IPC_MAGIC, LOCAL_IPC_TOKEN_SIZE,
    LOCAL_IPC_VERSION,
};
pub use job::JobObject;
pub use recording::{
    RecordingChunkHeader, RecordingChunkKind, RecordingDecodeError, RecordingFileHeader,
    RecordingFileSummary, RecordingFlags, RecordingFooter, RecordingKindCounts, RecordingMode,
    RecordingReplaySummary, DEFAULT_MAX_RECORDING_BYTES, FTREC_CHUNK_HEADER_SIZE,
    FTREC_FILE_HEADER_SIZE, FTREC_FOOTER_MAGIC, FTREC_FOOTER_SIZE, FTREC_MAGIC, FTREC_VERSION,
    MAX_RECORDING_CHUNK_BYTES, RECORDING_SUMMARY_SCHEMA_V1,
};
pub use token::{constant_time_eq, generate_token, load_token_file, write_token_file};
