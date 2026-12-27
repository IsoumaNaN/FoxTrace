use std::collections::HashSet;
use std::str::FromStr;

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
    #[error("invalid VM trace lift request: {0}")]
    InvalidLiftRequest(String),
}

/// Tiered deobfuscation aggressiveness levels (WP3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeobLevel {
    /// Level 0: Oxc parse + pretty format + offset map only.
    PrettyOnly,
    /// Level 1: Constant fold + Hermetic string decode + Member simplify + Hostile-ID normalize.
    #[default]
    SafeAst,
    /// Level 2: Level 1 + Effect-token expression tree folding + `.apply`/`new` recovery.
    SsaFold,
    /// Level 3: Level 2 + Jump-threading + Region CFG `switch($pc)` structuring.
    StructuredClean,
}

impl FromStr for DeobLevel {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "pretty_only" | "pretty-only" | "0" => Ok(Self::PrettyOnly),
            "safe_ast" | "safe-ast" | "1" => Ok(Self::SafeAst),
            "ssa_fold" | "ssa-fold" | "2" => Ok(Self::SsaFold),
            "structured_clean" | "structured-clean" | "3" => Ok(Self::StructuredClean),
            other => Err(format!(
                "unknown deob level '{other}' (expected pretty_only|safe_ast|ssa_fold|structured_clean)"
            )),
        }
    }
}

/// Runtime ground-truth monomorphic return value recorded at a specific JS call-site span (WP2/WP4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MonomorphicCallSiteFact {
    pub byte_start: u32,
    pub byte_end: u32,
    /// Validated JSON primitive literal (`string | number | boolean | null`).
    pub literal_json: String,
}

/// Byte span `[start, end)` within the original source text (e.g. runtime `SelfReflectionProbe`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SpanRange {
    pub start: u32,
    pub end: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeobOptions {
    pub max_bytes: usize,
    pub max_passes: usize,
    pub source_filename: String,
    pub pretty_only: bool,
    pub include_offset_map: bool,
    #[serde(default)]
    pub level: DeobLevel,
    #[serde(default)]
    pub runtime_call_values: Vec<MonomorphicCallSiteFact>,
    #[serde(default)]
    pub self_reflection_spans: Vec<SpanRange>,
    #[serde(default)]
    pub skip_aggressive_fn_ids: HashSet<u32>,
}

impl DeobOptions {
    /// Resolve the active `DeobLevel`, preserving backward compatibility with `pretty_only: true`.
    #[must_use]
    pub const fn effective_level(&self) -> DeobLevel {
        if self.pretty_only {
            DeobLevel::PrettyOnly
        } else {
            self.level
        }
    }
}

impl Default for DeobOptions {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_MAX_INPUT_BYTES,
            max_passes: DEFAULT_MAX_PASSES,
            source_filename: "input.js".to_owned(),
            pretty_only: false,
            include_offset_map: true,
            level: DeobLevel::SafeAst,
            runtime_call_values: Vec::new(),
            self_reflection_spans: Vec::new(),
            skip_aggressive_fn_ids: HashSet::new(),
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
    #[serde(default)]
    pub function_id: u32,
    #[serde(default)]
    pub source_text_observed: bool,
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
    /// Number of distinct dispatch leaf handlers / switch cases.
    pub switch_cases: usize,
    pub start: u32,
    pub end: u32,
    pub discriminant: String,
    #[serde(default)]
    pub confidence_score: f32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vip_symbol: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shared_state_symbols: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SourceFacts {
    pub functions: Vec<FunctionFact>,
    pub call_sites: Vec<CallSiteFact>,
    pub strings: Vec<StringFact>,
    pub vm_dispatchers: Vec<VmDispatcherCandidate>,
    pub symbol_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub self_reflection_warnings: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TransformStats {
    pub passes_run: usize,
    pub constants_folded: usize,
    pub string_arrays_decoded: usize,
    pub string_lookups_replaced: usize,
    pub member_accesses_simplified: usize,
    #[serde(default)]
    pub hermetic_calls_decoded: usize,
    #[serde(default)]
    pub runtime_calls_replaced: usize,
    #[serde(default)]
    pub identifiers_normalized: usize,
    #[serde(default)]
    pub ssa_expressions_folded: usize,
    #[serde(default)]
    pub cfg_switches_structured: usize,
    #[serde(default)]
    pub self_reflection_guarded_fns: usize,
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
