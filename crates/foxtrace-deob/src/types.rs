use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Default maximum JS input size accepted by `foxtrace-deob` (20 MiB).
pub const DEFAULT_MAX_INPUT_BYTES: usize = 20 * 1024 * 1024;
/// Default maximum fixed-point rewrite passes.
pub const DEFAULT_MAX_PASSES: usize = 8;

#[derive(Debug, Error)]
pub enum DeobError {
    #[error("input size {actual} bytes exceeds maximum allowed {limit} bytes")]
    InputTooLarge { actual: usize, limit: usize },
    #[error("input is not valid UTF-8: {0}")]
    InvalidUtf8(#[from] std::string::FromUtf8Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeobOptions {
    pub max_bytes: usize,
    pub max_passes: usize,
    pub source_filename: String,
    pub pretty_only: bool,
    pub include_offset_map: bool,
}

impl Default for DeobOptions {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_MAX_INPUT_BYTES,
            max_passes: DEFAULT_MAX_PASSES,
            source_filename: "input.js".to_owned(),
            pretty_only: false,
            include_offset_map: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionFact {
    pub name: String,
    pub start: u32,
    pub end: u32,
    pub param_count: usize,
    pub is_async: bool,
    pub is_generator: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallSiteFact {
    pub callee: String,
    pub arg_count: usize,
    pub start: u32,
    pub end: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StringFact {
    pub value: String,
    pub start: u32,
    pub end: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmDispatcherCandidate {
    pub kind: String,
    pub loop_kind: String,
    pub switch_cases: usize,
    pub start: u32,
    pub end: u32,
    pub discriminant: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SourceFacts {
    pub functions: Vec<FunctionFact>,
    pub call_sites: Vec<CallSiteFact>,
    pub strings: Vec<StringFact>,
    pub vm_dispatchers: Vec<VmDispatcherCandidate>,
    pub symbol_count: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TransformStats {
    pub passes_run: usize,
    pub constants_folded: usize,
    pub string_arrays_decoded: usize,
    pub string_lookups_replaced: usize,
    pub member_accesses_simplified: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OffsetMapping {
    pub formatted_start: u32,
    pub formatted_end: u32,
    pub original_start: u32,
    pub original_end: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeobOutput {
    pub original_bytes: usize,
    pub parse_errors: Vec<String>,
    pub facts: SourceFacts,
    pub transforms: TransformStats,
    pub deobfuscated_code: String,
    pub pretty_code: String,
    pub offset_map: Vec<OffsetMapping>,
}
