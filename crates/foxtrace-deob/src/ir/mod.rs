//! Sound JavaScript IR, Effect Classification, Expression Tree Folding, and Region CFG Structuring (WP3).

pub mod cfg_structure;
pub mod effect;
pub mod tree_fold;

use std::collections::HashSet;

use crate::types::{DeobLevel, TransformStats};

/// Run tiered IR passes (`SsaFold` / `StructuredClean`) on `source`,
/// skipping all `protected_fn_ids` (`SOURCE_TEXT_OBSERVED` and `skip_aggressive_fn_ids`).
pub fn run_ir_passes(
    source: &str,
    level: DeobLevel,
    protected_fn_ids: &HashSet<u32>,
    stats: &mut TransformStats,
) -> String {
    match level {
        DeobLevel::PrettyOnly | DeobLevel::SafeAst => source.to_owned(),
        DeobLevel::SsaFold => tree_fold::fold_expression_trees(source, protected_fn_ids, stats),
        DeobLevel::StructuredClean => {
            // 1. Structure flattened `switch($pc)` state machines into native control flow.
            let after_cfg =
                cfg_structure::structure_flattened_switches(source, protected_fn_ids, stats);
            // 2. Run sound left-to-right expression tree folding + `.apply`/`new`/DSE over structured code.
            tree_fold::fold_expression_trees(&after_cfg, protected_fn_ids, stats)
        }
    }
}
