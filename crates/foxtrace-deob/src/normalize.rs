//! Hostile Unicode / homoglyph identifier normalizer and safe computed-to-static
//! property pass (WP3.2).
//!
//! Uses `oxc_semantic::Scoping` to rename only bound local symbols (never unresolved
//! globals, never inside `eval` / `with` / `SOURCE_TEXT_OBSERVED` scopes) while
//! preserving object literal shorthand keys (`{ \uFC5E }` -> `{ "\uFC5E": _u0 }`).

use std::collections::{HashMap, HashSet};

use oxc_allocator::Allocator;
use oxc_ast::ast::{
    AssignmentTargetPropertyIdentifier, BindingIdentifier, BindingProperty,
    ComputedMemberExpression, Expression, IdentifierReference, ObjectProperty,
};
use oxc_ast_visit::{Visit, walk};
use oxc_semantic::{ScopeId, Scoping, SemanticBuilder, SymbolId};
use oxc_span::{GetSpan, Span};

use crate::facts::{analyze_functions_and_self_reflection, resolve_ident_symbol, safe_slice};
use crate::parse_js_auto;
use crate::types::TransformStats;

/// Returns `true` if a bound identifier name uses hostile Unicode obfuscation
/// (Private-Use Areas, Arabic presentation ligatures, invisible/combining marks,
/// non-ASCII-printable glyphs) or long `Il1O0_` homoglyph runs (`^[Il1O0_]{12,}$`).
#[must_use]
pub fn is_hostile_identifier(name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    for ch in name.chars() {
        let cp = u32::from(ch);
        let is_pua = (0xE000..=0xF8FF).contains(&cp)
            || (0xF_0000..=0xF_FFFD).contains(&cp)
            || (0x10_0000..=0x10_FFFD).contains(&cp);
        let is_arabic_pres = (0xFB50..=0xFDFF).contains(&cp) || (0xFE70..=0xFEFF).contains(&cp);
        let is_invisible_or_combining = (0x200B..=0x200F).contains(&cp)
            || (0x202A..=0x202E).contains(&cp)
            || (0x2060..=0x206F).contains(&cp)
            || (0xFE00..=0xFE0F).contains(&cp)
            || (0x0300..=0x036F).contains(&cp)
            || matches!(cp, 0x00AD | 0x061C | 0x180E)
            || (0xFFFC..=0xFFFF).contains(&cp);
        if is_pua || is_arabic_pres || is_invisible_or_combining || !ch.is_ascii_graphic() {
            return true;
        }
    }
    name.len() >= 12
        && name
            .bytes()
            .all(|b| matches!(b, b'I' | b'l' | b'1' | b'O' | b'0' | b'_'))
}

#[must_use]
pub fn is_valid_ascii_identifier_name(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_' || first == '$') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
}

struct RenameEdit {
    start: usize,
    end: usize,
    replacement: String,
    is_member_simplify: bool,
}

fn span_overlaps_any(span: Span, protected: &[Span]) -> bool {
    protected
        .iter()
        .any(|p| span.start < p.end && span.end > p.start)
}

fn collect_tainted_scopes(scoping: &Scoping) -> HashSet<ScopeId> {
    let mut tainted = HashSet::new();
    let mut with_scopes = Vec::new();
    for scope_id in scoping.scope_descendants_from_root() {
        let flags = scoping.scope_flags(scope_id);
        if flags.contains_direct_eval() || flags.is_with() {
            // Taint this scope and all ancestors (direct `eval` can read enclosing bindings).
            for anc in scoping.scope_ancestors(scope_id) {
                tainted.insert(anc);
            }
            if flags.is_with() {
                with_scopes.push(scope_id);
            }
        }
    }
    // Also taint all descendants of any `with (...)` scope.
    if !with_scopes.is_empty() {
        for scope_id in scoping.scope_descendants_from_root() {
            if scoping
                .scope_ancestors(scope_id)
                .any(|anc| with_scopes.contains(&anc))
            {
                tainted.insert(scope_id);
            }
        }
    }
    tainted
}

struct OccurrenceCollector<'sc, 'src> {
    source: &'src str,
    scoping: &'sc Scoping,
    rename_map: &'sc HashMap<SymbolId, String>,
    protected_spans: &'sc [Span],
    /// Spans of BindingIdentifier / IdentifierReference already rewritten via shorthand expansion.
    handled_spans: HashSet<(u32, u32)>,
    edits: Vec<RenameEdit>,
}

impl<'a> Visit<'a> for OccurrenceCollector<'_, '_> {
    fn visit_object_property(&mut self, prop: &ObjectProperty<'a>) {
        // Preserve property name when renaming a shorthand object property `{ hostile } -> { "hostile": _u0 }`.
        if prop.shorthand
            && let Expression::Identifier(val_id) = &prop.value
            && let Some(sym) = resolve_ident_symbol(self.scoping, val_id)
            && let Some(new_name) = self.rename_map.get(&sym)
            && !span_overlaps_any(prop.span, self.protected_spans)
        {
            let orig_key = self.scoping.symbol_name(sym);
            if let Ok(key_json) = serde_json::to_string(orig_key) {
                self.handled_spans.insert((val_id.span.start, val_id.span.end));
                self.edits.push(RenameEdit {
                    start: prop.span.start as usize,
                    end: prop.span.end as usize,
                    replacement: format!("{key_json}: {new_name}"),
                    is_member_simplify: false,
                });
                return;
            }
        }
        walk::walk_object_property(self, prop);
    }

    fn visit_binding_property(&mut self, prop: &BindingProperty<'a>) {
        // Preserve destructuring key while still walking any default initializer expression:
        // `const { hostile = otherHostile } = obj` -> `const { "hostile": _u0 = _u1 } = obj`.
        if prop.shorthand
            && let Some(id) = prop.value.get_binding_identifier()
            && let Some(sym) = id.symbol_id.get()
            && let Some(new_name) = self.rename_map.get(&sym)
            && !span_overlaps_any(prop.span, self.protected_spans)
        {
            let orig_key = self.scoping.symbol_name(sym);
            if let Ok(key_json) = serde_json::to_string(orig_key) {
                self.handled_spans.insert((id.span.start, id.span.end));
                self.edits.push(RenameEdit {
                    start: id.span.start as usize,
                    end: id.span.end as usize,
                    replacement: format!("{key_json}: {new_name}"),
                    is_member_simplify: false,
                });
                if let oxc_ast::ast::BindingPattern::AssignmentPattern(ap) = &prop.value {
                    self.visit_expression(&ap.right);
                }
                return;
            }
        }
        walk::walk_binding_property(self, prop);
    }

    fn visit_assignment_target_property_identifier(
        &mut self,
        prop: &AssignmentTargetPropertyIdentifier<'a>,
    ) {
        if let Some(sym) = resolve_ident_symbol(self.scoping, &prop.binding)
            && let Some(new_name) = self.rename_map.get(&sym)
            && !span_overlaps_any(prop.span, self.protected_spans)
        {
            let orig_key = self.scoping.symbol_name(sym);
            if let Ok(key_json) = serde_json::to_string(orig_key) {
                self.handled_spans
                    .insert((prop.binding.span.start, prop.binding.span.end));
                self.edits.push(RenameEdit {
                    start: prop.binding.span.start as usize,
                    end: prop.binding.span.end as usize,
                    replacement: format!("{key_json}: {new_name}"),
                    is_member_simplify: false,
                });
                if let Some(init_expr) = prop.init.as_ref() {
                    self.visit_expression(init_expr);
                }
                return;
            }
        }
        walk::walk_assignment_target_property_identifier(self, prop);
    }

    fn visit_binding_identifier(&mut self, ident: &BindingIdentifier<'a>) {
        if !self.handled_spans.contains(&(ident.span.start, ident.span.end))
            && let Some(sym) = ident.symbol_id.get()
            && let Some(new_name) = self.rename_map.get(&sym)
            && !span_overlaps_any(ident.span, self.protected_spans)
        {
            self.edits.push(RenameEdit {
                start: ident.span.start as usize,
                end: ident.span.end as usize,
                replacement: new_name.clone(),
                is_member_simplify: false,
            });
        }
        walk::walk_binding_identifier(self, ident);
    }

    fn visit_identifier_reference(&mut self, ident: &IdentifierReference<'a>) {
        if !self.handled_spans.contains(&(ident.span.start, ident.span.end))
            && let Some(sym) = resolve_ident_symbol(self.scoping, ident)
            && let Some(new_name) = self.rename_map.get(&sym)
            && !span_overlaps_any(ident.span, self.protected_spans)
        {
            self.edits.push(RenameEdit {
                start: ident.span.start as usize,
                end: ident.span.end as usize,
                replacement: new_name.clone(),
                is_member_simplify: false,
            });
        }
        walk::walk_identifier_reference(self, ident);
    }

    fn visit_computed_member_expression(&mut self, comp: &ComputedMemberExpression<'a>) {
        // Safe `obj["prop"]` -> `obj.prop` (protecting integer numeric literals as `(1).toString()`).
        // Object literal `{ ["__proto__"]: x }` is an `ObjectProperty` (not a `ComputedMemberExpression`),
        // so it is inherently untouched; we additionally avoid touching numeric/binary/unary without parens.
        if !comp.optional
            && !span_overlaps_any(comp.span, self.protected_spans)
            && let Expression::StringLiteral(s) = &comp.expression
            && let Some(prop) = s.value.as_str()
            && is_valid_ascii_identifier_name(prop)
        {
            let obj_src = safe_slice(self.source, comp.object.span()).trim();
            if !obj_src.is_empty() {
                let is_numeric_lit = matches!(comp.object, Expression::NumericLiteral(_));
                let needs_parens = is_numeric_lit
                    || matches!(
                        comp.object,
                        Expression::BinaryExpression(_)
                            | Expression::UnaryExpression(_)
                            | Expression::AssignmentExpression(_)
                            | Expression::ConditionalExpression(_)
                            | Expression::LogicalExpression(_)
                            | Expression::SequenceExpression(_)
                    );
                let replacement = if needs_parens {
                    format!("({obj_src}).{prop}")
                } else {
                    format!("{obj_src}.{prop}")
                };
                // Only emit member simplification when no nested hostile identifiers exist inside `comp.object`
                // (hostile renames run first on their pass; second pass simplifies member accesses cleanly).
                if !obj_src.chars().any(|c| !c.is_ascii_graphic() && !c.is_ascii_whitespace())
                    && self.rename_map.is_empty()
                {
                    self.edits.push(RenameEdit {
                        start: comp.span.start as usize,
                        end: comp.span.end as usize,
                        replacement,
                        is_member_simplify: true,
                    });
                    return;
                }
            }
        }
        walk::walk_computed_member_expression(self, comp);
    }
}

fn apply_non_overlapping_edits(source: &str, mut edits: Vec<RenameEdit>) -> Option<String> {
    if edits.is_empty() {
        return None;
    }
    edits.sort_by_key(|e| (e.start, std::cmp::Reverse(e.end)));
    let mut filtered = Vec::with_capacity(edits.len());
    let mut cursor = 0usize;
    for edit in edits {
        if edit.start < cursor || edit.end > source.len() || edit.start >= edit.end {
            continue;
        }
        if !source.is_char_boundary(edit.start) || !source.is_char_boundary(edit.end) {
            continue;
        }
        cursor = edit.end;
        filtered.push(edit);
    }
    if filtered.is_empty() {
        return None;
    }

    let mut out = String::with_capacity(source.len());
    let mut pos = 0usize;
    for edit in filtered {
        out.push_str(&source[pos..edit.start]);
        out.push_str(&edit.replacement);
        pos = edit.end;
    }
    out.push_str(&source[pos..]);
    Some(out)
}

/// Normalize hostile Unicode / homoglyph bound identifiers to collision-free `_u0`, `_u1`, ...
/// and safely convert `obj["prop"]` -> `obj.prop` (with `(1).toString()` parenthesization),
/// skipping all `eval`, `with`, and `protected_fn_ids` (`SOURCE_TEXT_OBSERVED` / skipped functions).
pub fn normalize_identifiers_and_members(
    source: &str,
    protected_fn_ids: &HashSet<u32>,
    stats: &mut TransformStats,
) -> String {
    let mut current = source.to_owned();

    // Pass A: Hostile bound-identifier renaming.
    {
        let alloc = Allocator::default();
        let parsed = parse_js_auto(&alloc, &current);
        if parsed.diagnostics.is_empty() {
            let sem = SemanticBuilder::new().build(&parsed.program);
            let scoping = sem.semantic.scoping();
            let tainted = collect_tainted_scopes(scoping);
            let (indexed_fns, _, _) =
                analyze_functions_and_self_reflection(&parsed.program, scoping, &[]);
            let protected_spans: Vec<Span> = indexed_fns
                .iter()
                .filter(|f| f.source_text_observed || protected_fn_ids.contains(&f.function_id))
                .map(|f| f.span)
                .collect();

            // Gather all existing names (bound + unresolved globals) to guarantee zero collisions.
            let mut used_names: HashSet<String> = HashSet::new();
            for name in scoping.symbol_names() {
                used_names.insert(name.to_owned());
            }
            for name in scoping.root_unresolved_references().keys() {
                used_names.insert(name.as_str().to_owned());
            }

            // Skip catch-var linked pairs to avoid splitting linked catch/var bindings.
            let mut catch_linked: HashSet<SymbolId> = HashSet::new();
            for (catch_sym, var_sym) in scoping.catch_var_bindings() {
                catch_linked.insert(catch_sym);
                catch_linked.insert(var_sym);
            }

            // Determine which symbols touch any protected span (if any decl/ref overlaps, skip whole symbol).
            let mut symbol_in_protected: HashSet<SymbolId> = HashSet::new();
            struct ProtectedSymScan<'sc, 'p> {
                scoping: &'sc Scoping,
                protected: &'p [Span],
                blocked: HashSet<SymbolId>,
            }
            impl<'a> Visit<'a> for ProtectedSymScan<'_, '_> {
                fn visit_binding_identifier(&mut self, id: &BindingIdentifier<'a>) {
                    if span_overlaps_any(id.span, self.protected)
                        && let Some(sym) = id.symbol_id.get()
                    {
                        self.blocked.insert(sym);
                    }
                    walk::walk_binding_identifier(self, id);
                }
                fn visit_identifier_reference(&mut self, id: &IdentifierReference<'a>) {
                    if span_overlaps_any(id.span, self.protected)
                        && let Some(sym) = resolve_ident_symbol(self.scoping, id)
                    {
                        self.blocked.insert(sym);
                    }
                    walk::walk_identifier_reference(self, id);
                }
            }
            if !protected_spans.is_empty() {
                let mut scan = ProtectedSymScan {
                    scoping,
                    protected: &protected_spans,
                    blocked: HashSet::new(),
                };
                scan.visit_program(&parsed.program);
                symbol_in_protected = scan.blocked;
            }

            let mut rename_map: HashMap<SymbolId, String> = HashMap::new();
            let mut next_idx: usize = 0;
            for sym in scoping.symbol_ids() {
                let scope_id = scoping.symbol_scope_id(sym);
                if tainted.contains(&scope_id)
                    || symbol_in_protected.contains(&sym)
                    || catch_linked.contains(&sym)
                {
                    continue;
                }
                let orig = scoping.symbol_name(sym);
                if !is_hostile_identifier(orig) {
                    continue;
                }
                let new_name = loop {
                    let cand = format!("_u{next_idx}");
                    next_idx += 1;
                    if used_names.insert(cand.clone()) {
                        break cand;
                    }
                };
                rename_map.insert(sym, new_name);
            }

            if !rename_map.is_empty() {
                let mut collector = OccurrenceCollector {
                    source: &current,
                    scoping,
                    rename_map: &rename_map,
                    protected_spans: &protected_spans,
                    handled_spans: HashSet::new(),
                    edits: Vec::new(),
                };
                collector.visit_program(&parsed.program);
                if let Some(candidate) = apply_non_overlapping_edits(&current, collector.edits) {
                    let check_alloc = Allocator::default();
                    let check = parse_js_auto(&check_alloc, &candidate);
                    if check.diagnostics.is_empty() {
                        stats.identifiers_normalized += rename_map.len();
                        current = candidate;
                    }
                }
            }
        }
    }

    // Pass B: Safe computed-to-static member simplification (including `(1).toString()`).
    // Recomputes protected spans on the post-Pass-A AST via invariant preorder `function_id`s.
    {
        let alloc = Allocator::default();
        let parsed = parse_js_auto(&alloc, &current);
        if parsed.diagnostics.is_empty() {
            let sem = SemanticBuilder::new().build(&parsed.program);
            let scoping = sem.semantic.scoping();
            let (indexed_fns, _, _) =
                analyze_functions_and_self_reflection(&parsed.program, scoping, &[]);
            let protected_spans: Vec<Span> = indexed_fns
                .iter()
                .filter(|f| f.source_text_observed || protected_fn_ids.contains(&f.function_id))
                .map(|f| f.span)
                .collect();
            let empty_map = HashMap::new();
            let mut collector = OccurrenceCollector {
                source: &current,
                scoping,
                rename_map: &empty_map,
                protected_spans: &protected_spans,
                handled_spans: HashSet::new(),
                edits: Vec::new(),
            };
            collector.visit_program(&parsed.program);
            let count = collector
                .edits
                .iter()
                .filter(|e| e.is_member_simplify)
                .count();
            if count > 0
                && let Some(candidate) = apply_non_overlapping_edits(&current, collector.edits)
            {
                let check_alloc = Allocator::default();
                let check = parse_js_auto(&check_alloc, &candidate);
                if check.diagnostics.is_empty() {
                    stats.member_accesses_simplified += count;
                    current = candidate;
                }
            }
        }
    }

    current
}
