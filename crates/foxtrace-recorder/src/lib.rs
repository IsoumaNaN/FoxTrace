//! FoxTrace M4 Deterministic Execution Recorder library.

pub mod config;
pub mod format;
pub mod service;

pub use config::{parse_u64_hex_or_dec, RecorderArgs, RecorderServiceConfig};
pub use format::{
    drain_ring_segment_file, verify_ftrec_file, verify_recording_path, FtrecWriter,
    VerifiedFileDetail,
};
pub use service::{RecorderRunReport, RecorderServer};
