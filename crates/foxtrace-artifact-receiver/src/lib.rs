//! FoxTrace Content-Addressed Artifact Receiver service library.

pub mod config;
pub mod server;
pub mod store;

pub use config::{parse_u64_hex_or_dec, ReceiverArgs, ReceiverConfig};
pub use server::{ArtifactReceiverServer, ReceiverStats};
pub use store::{ArtifactCommitRequest, ArtifactStore};
