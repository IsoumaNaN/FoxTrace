//! Pure-Rust, zero-extra-crate, fuel-bounded Oxc AST micro-sandbox and
//! closed-capture hermetic slice purity prover (WP2).
//!
//! Strictly enforces the deterministic pure ECMAScript allowlist:
//! zero I/O, zero `Math.random`, zero `Date`/`performance`/`crypto`,
//! zero DOM/BOM (`window`/`document`/`navigator`), zero `eval`/`Function`/`Proxy`/`Reflect`.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use oxc_ast::ast::{
    ArrayExpressionElement, ArrowFunctionBody, AssignmentExpression, AssignmentTarget,
    BinaryExpression, BindingPattern, CallExpression, Expression, ForStatementInit,
    FormalParameters, Function, LogicalExpression, NewExpression, ObjectPropertyKind, Program,
    PropertyKey, SimpleAssignmentTarget, Statement, SwitchStatement, UnaryExpression,
    UpdateExpression, VariableDeclaration, VariableDeclarationKind,
};
use oxc_ast_visit::{Visit, walk};
use oxc_semantic::{Scoping, SymbolId};
use oxc_span::{GetSpan, Span};
use oxc_syntax::scope::ScopeFlags;

use crate::facts::{resolve_ident_symbol, resolve_simple_target_symbol, safe_slice, unwrap_parens};

pub const INIT_FUEL: usize = 500_000;
pub const CALL_FUEL: usize = 50_000;
const MAX_CALL_DEPTH: usize = 64;
const MAX_ALLOC_BYTES: usize = 4 * 1024 * 1024;
const MAX_ARRAY_LEN: usize = 262_144;
const MAX_RESULT_STRING_LEN: usize = 64 * 1024;
const MAX_SANDBOX_CACHE_ENTRIES: usize = 16_384;

const PURE_GLOBAL_ALLOWLIST: &[&str] = &[
    "String",
    "Number",
    "Boolean",
    "Array",
    "Object",
    "Math",
    "Uint8Array",
    "Int8Array",
    "Uint16Array",
    "Int16Array",
    "Uint32Array",
    "Int32Array",
    "DataView",
    "ArrayBuffer",
    "TextDecoder",
    "parseInt",
    "parseFloat",
    "isNaN",
    "isFinite",
    "decodeURIComponent",
    "encodeURIComponent",
    "unescape",
    "escape",
    "atob",
    "btoa",
    "undefined",
    "NaN",
    "Infinity",
    "Error",
    "TypeError",
    "RangeError",
    "arguments",
];

#[derive(Debug, Clone, PartialEq)]
pub enum JsPrimitive {
    Str(String),
    Num(f64),
    Bool(bool),
    Null,
}

impl JsPrimitive {
    pub fn to_js_literal(&self) -> Option<String> {
        match self {
            Self::Str(s) => {
                if s.len() > MAX_RESULT_STRING_LEN {
                    return None;
                }
                serde_json::to_string(s).ok()
            }
            Self::Num(n) => {
                if !n.is_finite() {
                    return None;
                }
                if *n == 0.0 {
                    return Some("0".to_owned());
                }
                const MAX_SAFE_INT_F64: f64 = 9_007_199_254_740_991.0;
                if n.fract() == 0.0 && (-MAX_SAFE_INT_F64..=MAX_SAFE_INT_F64).contains(n) {
                    Some((*n as i64).to_string())
                } else {
                    Some(n.to_string())
                }
            }
            Self::Bool(b) => Some(if *b { "true".to_owned() } else { "false".to_owned() }),
            Self::Null => Some("null".to_owned()),
        }
    }

    fn cache_key(&self) -> String {
        match self {
            Self::Str(s) => format!("S:{s}"),
            Self::Num(n) => format!("N:{:016x}", n.to_bits()),
            Self::Bool(b) => format!("B:{b}"),
            Self::Null => "L".to_owned(),
        }
    }
}

// ---------------------------------------------------------------------------
// Closed-Capture Hermetic Slice Purity Prover
// ---------------------------------------------------------------------------

struct StmtPurityReport {
    declared_syms: Vec<SymbolId>,
    referenced_syms: HashSet<SymbolId>,
    written_syms: HashSet<SymbolId>,
    /// Symbols written via `sym = function(...) { ... }` strictly inside `sym`'s own body.
    self_memoized_syms: HashSet<SymbolId>,
    has_impure_construct: bool,
    callable_params: HashMap<SymbolId, usize>,
    decl_span: Span,
}

struct PurityScanner<'sc> {
    scoping: &'sc Scoping,
    report: StmtPurityReport,
    enclosing_fn_syms: Vec<Option<SymbolId>>,
    pending_fn_sym: Option<SymbolId>,
}

impl<'sc> PurityScanner<'sc> {
    fn scan_stmt(scoping: &'sc Scoping, stmt: &Statement<'_>) -> StmtPurityReport {
        let mut scanner = Self {
            scoping,
            report: StmtPurityReport {
                declared_syms: Vec::new(),
                referenced_syms: HashSet::new(),
                written_syms: HashSet::new(),
                self_memoized_syms: HashSet::new(),
                has_impure_construct: false,
                callable_params: HashMap::new(),
                decl_span: stmt.span(),
            },
            enclosing_fn_syms: Vec::new(),
            pending_fn_sym: None,
        };
        scanner.visit_statement(stmt);
        scanner.report
    }

    fn record_binding(&mut self, pat: &BindingPattern<'_>, is_top_decl: bool) {
        if let Some(id) = pat.get_binding_identifier()
            && let Some(sym) = id.symbol_id.get()
            && is_top_decl
        {
            self.report.declared_syms.push(sym);
        }
    }
}

impl<'a> Visit<'a> for PurityScanner<'_> {
    fn visit_variable_declarator(&mut self, decl: &oxc_ast::ast::VariableDeclarator<'a>) {
        let is_top = self.enclosing_fn_syms.is_empty();
        self.record_binding(&decl.id, is_top);
        let mut prev = None;
        let mut set = false;
        if let (Some(id), Some(init)) = (decl.id.get_binding_identifier(), decl.init.as_ref())
            && let Some(sym) = id.symbol_id.get()
        {
            match unwrap_parens(init) {
                Expression::FunctionExpression(f) => {
                    if is_top {
                        self.report.callable_params.insert(sym, f.params.items.len());
                    }
                    prev = self.pending_fn_sym.replace(sym);
                    set = true;
                }
                Expression::ArrowFunctionExpression(a) => {
                    if is_top {
                        self.report.callable_params.insert(sym, a.params.items.len());
                    }
                    prev = self.pending_fn_sym.replace(sym);
                    set = true;
                }
                _ => {}
            }
        }
        walk::walk_variable_declarator(self, decl);
        if set {
            self.pending_fn_sym = prev;
        }
    }

    fn visit_function(&mut self, func: &Function<'a>, flags: ScopeFlags) {
        let is_top = self.enclosing_fn_syms.is_empty();
        let sym = func
            .id
            .as_ref()
            .and_then(|id| id.symbol_id.get())
            .or_else(|| self.pending_fn_sym.take());
        if let Some(s) = sym
            && is_top
        {
            self.report.declared_syms.push(s);
            self.report
                .callable_params
                .insert(s, func.params.items.len());
        }
        if func.r#async || func.generator {
            self.report.has_impure_construct = true;
        }
        self.enclosing_fn_syms.push(sym);
        walk::walk_function(self, func, flags);
        let _ = self.enclosing_fn_syms.pop();
    }

    fn visit_arrow_function_expression(
        &mut self,
        arrow: &oxc_ast::ast::ArrowFunctionExpression<'a>,
    ) {
        let sym = self.pending_fn_sym.take();
        if arrow.r#async {
            self.report.has_impure_construct = true;
        }
        self.enclosing_fn_syms.push(sym);
        walk::walk_arrow_function_expression(self, arrow);
        let _ = self.enclosing_fn_syms.pop();
    }

    fn visit_identifier_reference(&mut self, id: &oxc_ast::ast::IdentifierReference<'a>) {
        if let Some(sym) = resolve_ident_symbol(self.scoping, id) {
            self.report.referenced_syms.insert(sym);
            if let Some(ref_id) = id.reference_id.get()
                && self.scoping.get_reference(ref_id).is_write()
            {
                self.report.written_syms.insert(sym);
            }
        } else if !PURE_GLOBAL_ALLOWLIST.contains(&id.name.as_str()) {
            self.report.has_impure_construct = true;
        }
        walk::walk_identifier_reference(self, id);
    }

    fn visit_assignment_expression(&mut self, assign: &AssignmentExpression<'a>) {
        if assign.operator.as_str() == "="
            && let Some(lhs_sym) = assign
                .left
                .as_simple_assignment_target()
                .and_then(|t| resolve_simple_target_symbol(self.scoping, t))
            && matches!(
                unwrap_parens(&assign.right),
                Expression::FunctionExpression(_) | Expression::ArrowFunctionExpression(_)
            )
            && self.enclosing_fn_syms.contains(&Some(lhs_sym))
        {
            self.report.self_memoized_syms.insert(lhs_sym);
        }
        walk::walk_assignment_expression(self, assign);
    }

    fn visit_static_member_expression(&mut self, stat: &oxc_ast::ast::StaticMemberExpression<'a>) {
        if let Expression::Identifier(obj) = unwrap_parens(&stat.object)
            && resolve_ident_symbol(self.scoping, obj).is_none()
            && obj.name.as_str() == "Math"
            && stat.property.name.as_str() == "random"
        {
            self.report.has_impure_construct = true;
        }
        walk::walk_static_member_expression(self, stat);
    }

    fn visit_computed_member_expression(
        &mut self,
        comp: &oxc_ast::ast::ComputedMemberExpression<'a>,
    ) {
        if let Expression::Identifier(obj) = unwrap_parens(&comp.object)
            && resolve_ident_symbol(self.scoping, obj).is_none()
            && obj.name.as_str() == "Math"
        {
            // Dynamic `Math[k]` could access `Math.random` -> fail closed.
            self.report.has_impure_construct = true;
        }
        walk::walk_computed_member_expression(self, comp);
    }

    fn visit_this_expression(&mut self, _this: &oxc_ast::ast::ThisExpression) {
        self.report.has_impure_construct = true;
    }

    fn visit_with_statement(&mut self, _stmt: &oxc_ast::ast::WithStatement<'a>) {
        self.report.has_impure_construct = true;
    }

    fn visit_await_expression(&mut self, _expr: &oxc_ast::ast::AwaitExpression<'a>) {
        self.report.has_impure_construct = true;
    }

    fn visit_yield_expression(&mut self, _expr: &oxc_ast::ast::YieldExpression<'a>) {
        self.report.has_impure_construct = true;
    }

    fn visit_import_expression(&mut self, _expr: &oxc_ast::ast::ImportExpression<'a>) {
        self.report.has_impure_construct = true;
    }

    fn visit_reg_exp_literal(&mut self, _re: &oxc_ast::ast::RegExpLiteral<'a>) {
        // Avoid unbounded regex execution inside hermetic sandbox.
        self.report.has_impure_construct = true;
    }
}

/// Extract statement block scopes eligible for closed-capture slice extraction:
/// program top-level plus nested function / arrow bodies (up to depth 8) so module-wrapped
/// and IIFE-wrapped pure decoder slices are all discovered safely.
fn collect_slice_statement_lists<'a>(program: &'a Program<'a>) -> Vec<&'a [Statement<'a>]> {
    fn collect_from_expr<'a>(
        expr: &'a Expression<'a>,
        depth: usize,
        out: &mut Vec<&'a [Statement<'a>]>,
    ) {
        if depth >= 8 {
            return;
        }
        match unwrap_parens(expr) {
            Expression::FunctionExpression(f) => {
                if let Some(body) = f.body.as_ref() {
                    out.push(body.statements.as_slice());
                    collect_from_stmts(body.statements.as_slice(), depth + 1, out);
                }
            }
            Expression::ArrowFunctionExpression(a) => {
                if let ArrowFunctionBody::FunctionBody(body) = &a.body {
                    out.push(body.statements.as_slice());
                    collect_from_stmts(body.statements.as_slice(), depth + 1, out);
                }
            }
            Expression::CallExpression(call) => {
                collect_from_expr(&call.callee, depth, out);
                for arg in &call.arguments {
                    if let Some(e) = arg.as_expression() {
                        collect_from_expr(e, depth, out);
                    }
                }
            }
            Expression::UnaryExpression(u) => collect_from_expr(&u.argument, depth, out),
            Expression::SequenceExpression(seq) => {
                for e in &seq.expressions {
                    collect_from_expr(e, depth, out);
                }
            }
            Expression::AssignmentExpression(a) => collect_from_expr(&a.right, depth, out),
            _ => {}
        }
    }

    fn collect_from_stmts<'a>(
        stmts: &'a [Statement<'a>],
        depth: usize,
        out: &mut Vec<&'a [Statement<'a>]>,
    ) {
        if depth >= 8 {
            return;
        }
        for stmt in stmts {
            match stmt {
                Statement::FunctionDeclaration(f) => {
                    if let Some(body) = f.body.as_ref() {
                        out.push(body.statements.as_slice());
                        collect_from_stmts(body.statements.as_slice(), depth + 1, out);
                    }
                }
                Statement::ExpressionStatement(es) => {
                    collect_from_expr(&es.expression, depth, out);
                }
                Statement::VariableDeclaration(vdecl) => {
                    for decl in &vdecl.declarations {
                        if let Some(init) = decl.init.as_ref() {
                            collect_from_expr(init, depth, out);
                        }
                    }
                }
                Statement::BlockStatement(b) => {
                    collect_from_stmts(b.body.as_slice(), depth + 1, out);
                }
                Statement::IfStatement(ifs) => {
                    collect_from_stmts(std::slice::from_ref(&ifs.consequent), depth + 1, out);
                    if let Some(alt) = ifs.alternate.as_ref() {
                        collect_from_stmts(std::slice::from_ref(alt), depth + 1, out);
                    }
                }
                Statement::TryStatement(tr) => {
                    collect_from_stmts(tr.block.body.as_slice(), depth + 1, out);
                    if let Some(h) = tr.handler.as_ref() {
                        collect_from_stmts(h.body.body.as_slice(), depth + 1, out);
                    }
                    if let Some(f) = tr.finalizer.as_ref() {
                        collect_from_stmts(f.body.as_slice(), depth + 1, out);
                    }
                }
                _ => {}
            }
        }
    }

    let mut lists = vec![program.body.as_slice()];
    collect_from_stmts(program.body.as_slice(), 0, &mut lists);
    lists
}

fn compute_hermetic_slice_indices(
    stmts: &[Statement<'_>],
    scoping: &Scoping,
    target_fn: SymbolId,
    observed_symbols: &HashSet<SymbolId>,
) -> Option<Vec<usize>> {
    if observed_symbols.contains(&target_fn) {
        return None;
    }
    let reports: Vec<StmtPurityReport> = stmts
        .iter()
        .map(|s| PurityScanner::scan_stmt(scoping, s))
        .collect();

    let mut decl_map: HashMap<SymbolId, Vec<usize>> = HashMap::new();
    let mut all_top_syms: HashSet<SymbolId> = HashSet::new();
    for (idx, rep) in reports.iter().enumerate() {
        for &sym in &rep.declared_syms {
            decl_map.entry(sym).or_default().push(idx);
            all_top_syms.insert(sym);
        }
    }
    if !decl_map.contains_key(&target_fn) {
        return None;
    }

    // Transitive closure over top-level/enclosing symbols referenced by `target_fn`.
    let mut slice_syms: HashSet<SymbolId> = HashSet::new();
    let mut slice_stmts: HashSet<usize> = HashSet::new();
    let mut worklist: Vec<SymbolId> = vec![target_fn];

    while let Some(sym) = worklist.pop() {
        if !slice_syms.insert(sym) {
            continue;
        }
        if observed_symbols.contains(&sym) {
            return None;
        }
        let stmt_indices = decl_map.get(&sym)?;
        // Reject bindings declared across multiple top-level declarators (ambiguous shadowing).
        if stmt_indices.len() > 1 {
            return None;
        }
        for &s_idx in stmt_indices {
            if reports[s_idx].has_impure_construct {
                return None;
            }
            if slice_stmts.insert(s_idx) {
                for &ref_sym in &reports[s_idx].referenced_syms {
                    if all_top_syms.contains(&ref_sym) && !slice_syms.contains(&ref_sym) {
                        worklist.push(ref_sym);
                    }
                }
            }
        }
    }

    // Include one-time pure init statements (e.g. rotation IIFEs / `for` rotation loops)
    // that touch ONLY slice symbols + pure allowlist globals and declare no unrelated globals.
    let mut changed = true;
    while changed {
        changed = false;
        for (idx, rep) in reports.iter().enumerate() {
            if slice_stmts.contains(&idx) || rep.has_impure_construct || !rep.declared_syms.is_empty() {
                continue;
            }
            let touches_slice = rep.referenced_syms.iter().any(|s| slice_syms.contains(s));
            if !touches_slice {
                continue;
            }
            // Only pull in statements that look like initialization (IIFE call or loop), not arbitrary code.
            let is_init_stmt = matches!(
                &stmts[idx],
                Statement::ForStatement(_)
                    | Statement::WhileStatement(_)
                    | Statement::DoWhileStatement(_)
                    | Statement::ExpressionStatement(_)
            );
            if !is_init_stmt {
                continue;
            }
            let mut only_pure_deps = true;
            for &ref_sym in &rep.referenced_syms {
                if all_top_syms.contains(&ref_sym) && !slice_syms.contains(&ref_sym) {
                    only_pure_deps = false;
                    break;
                }
            }
            if only_pure_deps {
                // Only include non-call expression statements if they mutate a slice symbol
                // (e.g., array rotation IIFE or `tbl[i] = ...`), never unrelated consumer calls.
                let is_mutating_init = matches!(
                    &stmts[idx],
                    Statement::ForStatement(_)
                        | Statement::WhileStatement(_)
                        | Statement::DoWhileStatement(_)
                ) || !rep.written_syms.is_empty()
                    || is_slice_mutating_iife(&stmts[idx], scoping, &slice_syms);
                if is_mutating_init {
                    slice_stmts.insert(idx);
                    changed = true;
                }
            }
        }
    }

    // Verify closed capture & referential transparency:
    // 1. Every reference inside the slice must resolve either to a `slice_sym` OR to a local
    //    binding declared strictly within that statement's own span (never an outer parameter/closure).
    // 2. No callable in the slice may mutate a captured `slice_sym` variable directly (except
    //    self-memoizing `dec = function(...)` recorded in `self_memoized_syms`).
    // 3. No statement outside the slice may write to any `slice_sym`.
    for (idx, rep) in reports.iter().enumerate() {
        if slice_stmts.contains(&idx) {
            for &ref_sym in &rep.referenced_syms {
                if observed_symbols.contains(&ref_sym) {
                    return None;
                }
                if !slice_syms.contains(&ref_sym) {
                    let sym_span = scoping.symbol_span(ref_sym);
                    let is_local_to_stmt = sym_span.start >= rep.decl_span.start
                        && sym_span.end <= rep.decl_span.end;
                    if !is_local_to_stmt {
                        return None;
                    }
                }
            }
            if !rep.callable_params.is_empty() {
                for &w_sym in &rep.written_syms {
                    if slice_syms.contains(&w_sym) && !rep.self_memoized_syms.contains(&w_sym) {
                        return None;
                    }
                }
            }
            continue;
        }
        for &w_sym in &rep.written_syms {
            if slice_syms.contains(&w_sym) {
                return None;
            }
        }
    }

    // Also confirm no outside statement mutates an array/object element belonging to `slice_syms`
    // (`arr.push(...)`, `arr[i] = ...`).
    for (idx, stmt) in stmts.iter().enumerate() {
        if slice_stmts.contains(&idx) {
            continue;
        }
        if stmt_mutates_any_symbol_container(scoping, stmt, &slice_syms) {
            return None;
        }
    }

    let mut ordered: Vec<usize> = slice_stmts.into_iter().collect();
    ordered.sort_unstable();
    Some(ordered)
}

fn is_slice_mutating_iife(
    stmt: &Statement<'_>,
    scoping: &Scoping,
    slice_syms: &HashSet<SymbolId>,
) -> bool {
    let Statement::ExpressionStatement(es) = stmt else {
        return false;
    };
    let expr = match unwrap_parens(&es.expression) {
        Expression::UnaryExpression(u) => unwrap_parens(&u.argument),
        other => other,
    };
    let Expression::CallExpression(call) = expr else {
        return false;
    };
    if !matches!(
        unwrap_parens(&call.callee),
        Expression::FunctionExpression(_) | Expression::ArrowFunctionExpression(_)
    ) {
        return false;
    }
    if stmt_mutates_any_symbol_container(scoping, stmt, slice_syms) {
        return true;
    }
    // Rotation IIFEs typically pass the string array / byte table symbol as an argument.
    call.arguments.iter().any(|arg| {
        arg.as_expression().is_some_and(|e| {
            matches!(
                unwrap_parens(e),
                Expression::Identifier(id)
                    if resolve_ident_symbol(scoping, id).is_some_and(|s| slice_syms.contains(&s))
            )
        })
    })
}

fn stmt_mutates_any_symbol_container(
    scoping: &Scoping,
    stmt: &Statement<'_>,
    slice_syms: &HashSet<SymbolId>,
) -> bool {
    struct MutCheck<'sc, 's> {
        scoping: &'sc Scoping,
        slice_syms: &'s HashSet<SymbolId>,
        mutated: bool,
    }
    impl<'a> Visit<'a> for MutCheck<'_, '_> {
        fn visit_assignment_expression(&mut self, assign: &AssignmentExpression<'a>) {
            if let Some(target) = assign.left.as_simple_assignment_target() {
                match target {
                    SimpleAssignmentTarget::ComputedMemberExpression(comp) => {
                        if let Expression::Identifier(id) = unwrap_parens(&comp.object)
                            && let Some(sym) = resolve_ident_symbol(self.scoping, id)
                            && self.slice_syms.contains(&sym)
                        {
                            self.mutated = true;
                        }
                    }
                    SimpleAssignmentTarget::StaticMemberExpression(stat) => {
                        if let Expression::Identifier(id) = unwrap_parens(&stat.object)
                            && let Some(sym) = resolve_ident_symbol(self.scoping, id)
                            && self.slice_syms.contains(&sym)
                        {
                            self.mutated = true;
                        }
                    }
                    SimpleAssignmentTarget::AssignmentTargetIdentifier(id) => {
                        if let Some(sym) = resolve_ident_symbol(self.scoping, id)
                            && self.slice_syms.contains(&sym)
                        {
                            self.mutated = true;
                        }
                    }
                    _ => {}
                }
            }
            walk::walk_assignment_expression(self, assign);
        }

        fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
            if let Expression::StaticMemberExpression(mem) = unwrap_parens(&call.callee)
                && matches!(
                    mem.property.name.as_str(),
                    "push" | "pop" | "shift" | "unshift" | "splice" | "reverse" | "sort" | "fill" | "set"
                )
                && let Expression::Identifier(id) = unwrap_parens(&mem.object)
                && let Some(sym) = resolve_ident_symbol(self.scoping, id)
                && self.slice_syms.contains(&sym)
            {
                self.mutated = true;
            }
            walk::walk_call_expression(self, call);
        }
    }

    let mut check = MutCheck {
        scoping,
        slice_syms,
        mutated: false,
    };
    check.visit_statement(stmt);
    check.mutated
}

/// Public closed-capture hermetic purity prover for a candidate function `SymbolId`.
#[must_use]
pub fn is_hermetic_decoder_slice(
    program: &Program<'_>,
    scoping: &Scoping,
    fn_symbol: SymbolId,
    observed_symbols: &HashSet<SymbolId>,
) -> bool {
    for stmts in collect_slice_statement_lists(program) {
        if compute_hermetic_slice_indices(stmts, scoping, fn_symbol, observed_symbols).is_some() {
            return true;
        }
    }
    false
}

// ---------------------------------------------------------------------------
// Pure-Rust Fuel-Bounded Oxc AST Micro-Sandbox
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ByteViewKind {
    ArrayBuffer,
    Uint8,
    Int8,
    Uint16,
    Int16,
    Uint32,
    Int32,
    DataView,
}

#[derive(Clone)]
struct ByteView {
    kind: ByteViewKind,
    buf: Rc<RefCell<Vec<u8>>>,
    byte_offset: usize,
    byte_len: usize,
}

impl ByteView {
    fn elem_size(&self) -> usize {
        match self.kind {
            ByteViewKind::ArrayBuffer | ByteViewKind::Uint8 | ByteViewKind::Int8 | ByteViewKind::DataView => 1,
            ByteViewKind::Uint16 | ByteViewKind::Int16 => 2,
            ByteViewKind::Uint32 | ByteViewKind::Int32 => 4,
        }
    }

    fn length(&self) -> usize {
        self.byte_len / self.elem_size()
    }

    fn get_index(&self, idx: usize) -> Option<f64> {
        let esz = self.elem_size();
        let off = self.byte_offset.checked_add(idx.checked_mul(esz)?)?;
        let end = off.checked_add(esz)?;
        let data = self.buf.borrow();
        if end > self.byte_offset.saturating_add(self.byte_len) || end > data.len() {
            return None;
        }
        match self.kind {
            ByteViewKind::Uint8 => Some(f64::from(data[off])),
            ByteViewKind::Int8 => Some(f64::from(data[off] as i8)),
            ByteViewKind::Uint16 => Some(f64::from(u16::from_le_bytes([data[off], data[off + 1]]))),
            ByteViewKind::Int16 => Some(f64::from(i16::from_le_bytes([data[off], data[off + 1]]))),
            ByteViewKind::Uint32 => Some(f64::from(u32::from_le_bytes([
                data[off],
                data[off + 1],
                data[off + 2],
                data[off + 3],
            ]))),
            ByteViewKind::Int32 => Some(f64::from(i32::from_le_bytes([
                data[off],
                data[off + 1],
                data[off + 2],
                data[off + 3],
            ]))),
            ByteViewKind::ArrayBuffer | ByteViewKind::DataView => None,
        }
    }

    fn set_index(&self, idx: usize, val: f64) {
        let esz = self.elem_size();
        let Some(off) = self.byte_offset.checked_add(idx.saturating_mul(esz)) else {
            return;
        };
        let Some(end) = off.checked_add(esz) else {
            return;
        };
        let mut data = self.buf.borrow_mut();
        if end > self.byte_offset.saturating_add(self.byte_len) || end > data.len() {
            return;
        }
        let bits = to_int32(val);
        match self.kind {
            ByteViewKind::Uint8 | ByteViewKind::Int8 => {
                data[off] = (bits & 0xff) as u8;
            }
            ByteViewKind::Uint16 | ByteViewKind::Int16 => {
                let bytes = (bits as u16).to_le_bytes();
                data[off..end].copy_from_slice(&bytes);
            }
            ByteViewKind::Uint32 | ByteViewKind::Int32 => {
                let bytes = (bits as u32).to_le_bytes();
                data[off..end].copy_from_slice(&bytes);
            }
            ByteViewKind::ArrayBuffer | ByteViewKind::DataView => {}
        }
    }
}

#[derive(Clone, Copy)]
enum ClosureBody<'a> {
    Block(&'a [Statement<'a>]),
    Expr(&'a Expression<'a>),
}

#[derive(Clone)]
struct JsClosure<'a> {
    name: Option<String>,
    params: &'a FormalParameters<'a>,
    body: ClosureBody<'a>,
    env: EnvRef<'a>,
    source_text: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BuiltinId {
    StringGlobal,
    NumberGlobal,
    BooleanGlobal,
    ArrayGlobal,
    ObjectGlobal,
    MathGlobal,
    Uint8ArrayGlobal,
    Int8ArrayGlobal,
    Uint16ArrayGlobal,
    Int16ArrayGlobal,
    Uint32ArrayGlobal,
    Int32ArrayGlobal,
    ArrayBufferGlobal,
    DataViewGlobal,
    TextDecoderGlobal,
    ParseInt,
    ParseFloat,
    IsNaN,
    IsFinite,
    DecodeURIComponent,
    EncodeURIComponent,
    Unescape,
    Escape,
    Atob,
    Btoa,
    ErrorCtor,
}

#[derive(Clone)]
enum JsVal<'a> {
    Undefined,
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Array(Rc<RefCell<Vec<JsVal<'a>>>>),
    Object(Rc<RefCell<HashMap<String, JsVal<'a>>>>),
    Bytes(ByteView),
    TextDecoder,
    Closure(Rc<JsClosure<'a>>),
    Builtin(BuiltinId),
}

struct EnvFrame<'a> {
    vars: HashMap<String, JsVal<'a>>,
    parent: Option<EnvRef<'a>>,
    is_fn_scope: bool,
}

type EnvRef<'a> = Rc<RefCell<EnvFrame<'a>>>;

fn new_env<'a>(parent: Option<EnvRef<'a>>, is_fn_scope: bool) -> EnvRef<'a> {
    Rc::new(RefCell::new(EnvFrame {
        vars: HashMap::new(),
        parent,
        is_fn_scope,
    }))
}

fn env_get<'a>(env: &EnvRef<'a>, name: &str) -> Option<JsVal<'a>> {
    let mut cursor = Some(Rc::clone(env));
    while let Some(frame_rc) = cursor {
        let frame = frame_rc.borrow();
        if let Some(val) = frame.vars.get(name) {
            return Some(val.clone());
        }
        cursor = frame.parent.clone();
    }
    None
}

fn env_define<'a>(env: &EnvRef<'a>, name: &str, val: JsVal<'a>) {
    env.borrow_mut().vars.insert(name.to_owned(), val);
}

fn env_define_var<'a>(env: &EnvRef<'a>, name: &str, val: JsVal<'a>) {
    let mut target = Rc::clone(env);
    loop {
        if target.borrow().is_fn_scope {
            break;
        }
        let next = target.borrow().parent.clone();
        match next {
            Some(p) => target = p,
            None => break,
        }
    }
    target.borrow_mut().vars.insert(name.to_owned(), val);
}

fn env_set<'a>(env: &EnvRef<'a>, name: &str, val: JsVal<'a>) {
    let mut cursor = Some(Rc::clone(env));
    while let Some(frame_rc) = cursor {
        if frame_rc.borrow().vars.contains_key(name) {
            frame_rc.borrow_mut().vars.insert(name.to_owned(), val);
            return;
        }
        cursor = frame_rc.borrow().parent.clone();
    }
    env_define_var(env, name, val);
}

enum Control<'a> {
    None,
    Return(JsVal<'a>),
    Break(Option<String>),
    Continue(Option<String>),
    Throw(JsVal<'a>),
    Abort,
}

struct MicroSandbox<'a> {
    source: &'a str,
    global_env: EnvRef<'a>,
    fuel: usize,
    depth: usize,
    alloc_bytes: usize,
}

impl<'a> MicroSandbox<'a> {
    fn new(source: &'a str, init_fuel: usize) -> Self {
        let global_env = new_env(None, true);
        let globals: &[(&str, JsVal<'a>)] = &[
            ("String", JsVal::Builtin(BuiltinId::StringGlobal)),
            ("Number", JsVal::Builtin(BuiltinId::NumberGlobal)),
            ("Boolean", JsVal::Builtin(BuiltinId::BooleanGlobal)),
            ("Array", JsVal::Builtin(BuiltinId::ArrayGlobal)),
            ("Object", JsVal::Builtin(BuiltinId::ObjectGlobal)),
            ("Math", JsVal::Builtin(BuiltinId::MathGlobal)),
            ("Uint8Array", JsVal::Builtin(BuiltinId::Uint8ArrayGlobal)),
            ("Int8Array", JsVal::Builtin(BuiltinId::Int8ArrayGlobal)),
            ("Uint16Array", JsVal::Builtin(BuiltinId::Uint16ArrayGlobal)),
            ("Int16Array", JsVal::Builtin(BuiltinId::Int16ArrayGlobal)),
            ("Uint32Array", JsVal::Builtin(BuiltinId::Uint32ArrayGlobal)),
            ("Int32Array", JsVal::Builtin(BuiltinId::Int32ArrayGlobal)),
            ("ArrayBuffer", JsVal::Builtin(BuiltinId::ArrayBufferGlobal)),
            ("DataView", JsVal::Builtin(BuiltinId::DataViewGlobal)),
            ("TextDecoder", JsVal::Builtin(BuiltinId::TextDecoderGlobal)),
            ("parseInt", JsVal::Builtin(BuiltinId::ParseInt)),
            ("parseFloat", JsVal::Builtin(BuiltinId::ParseFloat)),
            ("isNaN", JsVal::Builtin(BuiltinId::IsNaN)),
            ("isFinite", JsVal::Builtin(BuiltinId::IsFinite)),
            ("decodeURIComponent", JsVal::Builtin(BuiltinId::DecodeURIComponent)),
            ("encodeURIComponent", JsVal::Builtin(BuiltinId::EncodeURIComponent)),
            ("unescape", JsVal::Builtin(BuiltinId::Unescape)),
            ("escape", JsVal::Builtin(BuiltinId::Escape)),
            ("atob", JsVal::Builtin(BuiltinId::Atob)),
            ("btoa", JsVal::Builtin(BuiltinId::Btoa)),
            ("Error", JsVal::Builtin(BuiltinId::ErrorCtor)),
            ("TypeError", JsVal::Builtin(BuiltinId::ErrorCtor)),
            ("RangeError", JsVal::Builtin(BuiltinId::ErrorCtor)),
            ("undefined", JsVal::Undefined),
            ("NaN", JsVal::Num(f64::NAN)),
            ("Infinity", JsVal::Num(f64::INFINITY)),
        ];
        for (name, val) in globals {
            env_define(&global_env, name, val.clone());
        }
        Self {
            source,
            global_env,
            fuel: init_fuel,
            depth: 0,
            alloc_bytes: 0,
        }
    }

    fn consume_fuel(&mut self, cost: usize) -> bool {
        if self.fuel < cost {
            self.fuel = 0;
            return false;
        }
        self.fuel -= cost;
        true
    }

    fn track_alloc(&mut self, bytes: usize) -> bool {
        let Some(next) = self.alloc_bytes.checked_add(bytes) else {
            return false;
        };
        if next > MAX_ALLOC_BYTES {
            return false;
        }
        self.alloc_bytes = next;
        true
    }

    fn hoist_block(&mut self, stmts: &'a [Statement<'a>], env: &EnvRef<'a>) {
        for stmt in stmts {
            match stmt {
                Statement::FunctionDeclaration(f) => {
                    if let (Some(id), Some(body)) = (f.id.as_ref(), f.body.as_ref()) {
                        // Per ECMAScript, FunctionDeclarations bind in the enclosing env (not a
                        // shadowing inner binding), so self-memoizing `dec = function(...)` updates
                        // the outer binding cleanly.
                        let closure = JsVal::Closure(Rc::new(JsClosure {
                            name: None,
                            params: &f.params,
                            body: ClosureBody::Block(&body.statements),
                            env: Rc::clone(env),
                            source_text: safe_slice(self.source, f.span).to_owned(),
                        }));
                        env_define_var(env, id.name.as_str(), closure);
                    }
                }
                Statement::VariableDeclaration(vdecl)
                    if vdecl.kind == VariableDeclarationKind::Var =>
                {
                    for decl in &vdecl.declarations {
                        if let Some(id) = decl.id.get_binding_identifier()
                            && !env.borrow().vars.contains_key(id.name.as_str())
                        {
                            env_define_var(env, id.name.as_str(), JsVal::Undefined);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn exec_stmts(&mut self, stmts: &'a [Statement<'a>], env: &EnvRef<'a>) -> Control<'a> {
        for stmt in stmts {
            let ctrl = self.exec_stmt(stmt, env);
            if !matches!(ctrl, Control::None) {
                return ctrl;
            }
        }
        Control::None
    }

    fn exec_stmt(&mut self, stmt: &'a Statement<'a>, env: &EnvRef<'a>) -> Control<'a> {
        if !self.consume_fuel(1) {
            return Control::Abort;
        }
        match stmt {
            Statement::EmptyStatement(_) | Statement::FunctionDeclaration(_) => Control::None,
            Statement::BlockStatement(block) => {
                let child = new_env(Some(Rc::clone(env)), false);
                self.hoist_block(&block.body, &child);
                self.exec_stmts(&block.body, &child)
            }
            Statement::VariableDeclaration(vdecl) => self.exec_var_decl(vdecl, env),
            Statement::ExpressionStatement(es) => match self.eval_expr(&es.expression, env) {
                Ok(_) => Control::None,
                Err(c) => c,
            },
            Statement::ReturnStatement(ret) => {
                let val = match ret.argument.as_ref() {
                    Some(arg) => match self.eval_expr(arg, env) {
                        Ok(v) => v,
                        Err(c) => return c,
                    },
                    None => JsVal::Undefined,
                };
                Control::Return(val)
            }
            Statement::ThrowStatement(thr) => match self.eval_expr(&thr.argument, env) {
                Ok(v) => Control::Throw(v),
                Err(c) => c,
            },
            Statement::IfStatement(if_stmt) => {
                let cond = match self.eval_expr(&if_stmt.test, env) {
                    Ok(v) => to_bool(&v),
                    Err(c) => return c,
                };
                if cond {
                    self.exec_stmt(&if_stmt.consequent, env)
                } else if let Some(alt) = if_stmt.alternate.as_ref() {
                    self.exec_stmt(alt, env)
                } else {
                    Control::None
                }
            }
            Statement::WhileStatement(w) => {
                loop {
                    if !self.consume_fuel(1) {
                        return Control::Abort;
                    }
                    let cond = match self.eval_expr(&w.test, env) {
                        Ok(v) => to_bool(&v),
                        Err(c) => return c,
                    };
                    if !cond {
                        break;
                    }
                    match self.exec_stmt(&w.body, env) {
                        Control::None | Control::Continue(None) => {}
                        Control::Break(None) => break,
                        other => return other,
                    }
                }
                Control::None
            }
            Statement::DoWhileStatement(dw) => {
                loop {
                    if !self.consume_fuel(1) {
                        return Control::Abort;
                    }
                    match self.exec_stmt(&dw.body, env) {
                        Control::None | Control::Continue(None) => {}
                        Control::Break(None) => break,
                        other => return other,
                    }
                    let cond = match self.eval_expr(&dw.test, env) {
                        Ok(v) => to_bool(&v),
                        Err(c) => return c,
                    };
                    if !cond {
                        break;
                    }
                }
                Control::None
            }
            Statement::ForStatement(f) => {
                let loop_env = new_env(Some(Rc::clone(env)), false);
                if let Some(init) = f.init.as_ref() {
                    match init {
                        ForStatementInit::VariableDeclaration(vdecl) => {
                            let c = self.exec_var_decl(vdecl, &loop_env);
                            if !matches!(c, Control::None) {
                                return c;
                            }
                        }
                        other => {
                            if let Some(e) = other.as_expression()
                                && let Err(c) = self.eval_expr(e, &loop_env)
                            {
                                return c;
                            }
                        }
                    }
                }
                loop {
                    if !self.consume_fuel(1) {
                        return Control::Abort;
                    }
                    if let Some(test) = f.test.as_ref() {
                        let cond = match self.eval_expr(test, &loop_env) {
                            Ok(v) => to_bool(&v),
                            Err(c) => return c,
                        };
                        if !cond {
                            break;
                        }
                    }
                    match self.exec_stmt(&f.body, &loop_env) {
                        Control::None | Control::Continue(None) => {}
                        Control::Break(None) => break,
                        other => return other,
                    }
                    if let Some(upd) = f.update.as_ref()
                        && let Err(c) = self.eval_expr(upd, &loop_env)
                    {
                        return c;
                    }
                }
                Control::None
            }
            Statement::SwitchStatement(sw) => self.exec_switch(sw, env),
            Statement::BreakStatement(brk) => {
                Control::Break(brk.label.as_ref().map(|l| l.name.as_str().to_owned()))
            }
            Statement::ContinueStatement(cont) => {
                Control::Continue(cont.label.as_ref().map(|l| l.name.as_str().to_owned()))
            }
            Statement::LabeledStatement(lab) => {
                let label_name = lab.label.name.as_str();
                match self.exec_stmt(&lab.body, env) {
                    Control::Break(Some(ref l)) if l == label_name => Control::None,
                    other => other,
                }
            }
            Statement::TryStatement(tr) => {
                let mut res = {
                    let child = new_env(Some(Rc::clone(env)), false);
                    self.exec_stmts(&tr.block.body, &child)
                };
                if let Control::Throw(ref thrown) = res
                    && let Some(handler) = tr.handler.as_ref()
                {
                    let catch_env = new_env(Some(Rc::clone(env)), false);
                    if let Some(param) = handler.param.as_ref()
                        && let Some(id) = param.pattern.get_binding_identifier()
                    {
                        env_define(&catch_env, id.name.as_str(), thrown.clone());
                    }
                    res = self.exec_stmts(&handler.body.body, &catch_env);
                }
                if let Some(fin) = tr.finalizer.as_ref() {
                    let fin_env = new_env(Some(Rc::clone(env)), false);
                    let fin_res = self.exec_stmts(&fin.body, &fin_env);
                    if !matches!(fin_res, Control::None) {
                        return fin_res;
                    }
                }
                res
            }
            _ => Control::Abort,
        }
    }

    fn exec_var_decl(
        &mut self,
        vdecl: &'a VariableDeclaration<'a>,
        env: &EnvRef<'a>,
    ) -> Control<'a> {
        let is_var = vdecl.kind == VariableDeclarationKind::Var;
        for decl in &vdecl.declarations {
            let val = match decl.init.as_ref() {
                Some(init) => match self.eval_expr(init, env) {
                    Ok(v) => v,
                    Err(c) => return c,
                },
                None => JsVal::Undefined,
            };
            if let Some(id) = decl.id.get_binding_identifier() {
                if is_var {
                    env_define_var(env, id.name.as_str(), val);
                } else {
                    env_define(env, id.name.as_str(), val);
                }
            } else {
                return Control::Abort;
            }
        }
        Control::None
    }

    fn exec_switch(&mut self, sw: &'a SwitchStatement<'a>, env: &EnvRef<'a>) -> Control<'a> {
        let disc = match self.eval_expr(&sw.discriminant, env) {
            Ok(v) => v,
            Err(c) => return c,
        };
        let mut matched_idx = None;
        let mut default_idx = None;
        for (i, case) in sw.cases.iter().enumerate() {
            if let Some(test) = case.test.as_ref() {
                let tv = match self.eval_expr(test, env) {
                    Ok(v) => v,
                    Err(c) => return c,
                };
                if strict_eq(&disc, &tv) {
                    matched_idx = Some(i);
                    break;
                }
            } else {
                default_idx = Some(i);
            }
        }
        let Some(start) = matched_idx.or(default_idx) else {
            return Control::None;
        };
        let sw_env = new_env(Some(Rc::clone(env)), false);
        for case in &sw.cases[start..] {
            match self.exec_stmts(&case.consequent, &sw_env) {
                Control::None => {}
                Control::Break(None) => break,
                other => return other,
            }
        }
        Control::None
    }

    fn eval_expr(
        &mut self,
        expr: &'a Expression<'a>,
        env: &EnvRef<'a>,
    ) -> Result<JsVal<'a>, Control<'a>> {
        if !self.consume_fuel(1) {
            return Err(Control::Abort);
        }
        match expr {
            Expression::ParenthesizedExpression(p) => self.eval_expr(&p.expression, env),
            Expression::NumericLiteral(n) => Ok(JsVal::Num(n.value)),
            Expression::StringLiteral(s) => Ok(JsVal::Str(s.value.as_str().ok_or(Control::Abort)?.to_owned())),
            Expression::BooleanLiteral(b) => Ok(JsVal::Bool(b.value)),
            Expression::NullLiteral(_) => Ok(JsVal::Null),
            Expression::Identifier(id) => env_get(env, id.name.as_str()).ok_or(Control::Abort),
            Expression::TemplateLiteral(tpl) => {
                let mut out = String::new();
                for (i, q) in tpl.quasis.iter().enumerate() {
                    let piece = q
                        .value
                        .cooked
                        .as_ref()
                        .and_then(|c| c.as_str())
                        .ok_or(Control::Abort)?;
                    out.push_str(piece);
                    if let Some(sub) = tpl.expressions.get(i) {
                        let v = self.eval_expr(sub, env)?;
                        out.push_str(&to_string(&v));
                    }
                    if out.len() > MAX_RESULT_STRING_LEN {
                        return Err(Control::Abort);
                    }
                }
                if !self.track_alloc(out.len()) {
                    return Err(Control::Abort);
                }
                Ok(JsVal::Str(out))
            }
            Expression::ArrayExpression(arr) => {
                if arr.elements.len() > MAX_ARRAY_LEN
                    || !self.track_alloc(arr.elements.len().saturating_mul(16))
                {
                    return Err(Control::Abort);
                }
                let mut elems = Vec::with_capacity(arr.elements.len());
                for elem in &arr.elements {
                    match elem {
                        ArrayExpressionElement::Elision(_) => elems.push(JsVal::Undefined),
                        ArrayExpressionElement::SpreadElement(sp) => {
                            let val = self.eval_expr(&sp.argument, env)?;
                            match val {
                                JsVal::Array(a) => elems.extend(a.borrow().iter().cloned()),
                                JsVal::Str(s) => {
                                    for ch in s.chars() {
                                        elems.push(JsVal::Str(ch.to_string()));
                                    }
                                }
                                _ => return Err(Control::Abort),
                            }
                        }
                        other => {
                            let e = other.as_expression().ok_or(Control::Abort)?;
                            elems.push(self.eval_expr(e, env)?);
                        }
                    }
                }
                Ok(JsVal::Array(Rc::new(RefCell::new(elems))))
            }
            Expression::ObjectExpression(obj) => {
                let mut map = HashMap::with_capacity(obj.properties.len());
                for prop in &obj.properties {
                    match prop {
                        ObjectPropertyKind::ObjectProperty(p) => {
                            let key = self.eval_prop_key(&p.key, env)?;
                            let val = self.eval_expr(&p.value, env)?;
                            map.insert(key, val);
                        }
                        ObjectPropertyKind::SpreadProperty(sp) => {
                            if let JsVal::Object(other) = self.eval_expr(&sp.argument, env)? {
                                for (k, v) in other.borrow().iter() {
                                    map.insert(k.clone(), v.clone());
                                }
                            } else {
                                return Err(Control::Abort);
                            }
                        }
                        ObjectPropertyKind::MethodProperty(_) => return Err(Control::Abort),
                    }
                }
                Ok(JsVal::Object(Rc::new(RefCell::new(map))))
            }
            Expression::FunctionExpression(f) => {
                let body = f.body.as_ref().ok_or(Control::Abort)?;
                Ok(JsVal::Closure(Rc::new(JsClosure {
                    name: f.id.as_ref().map(|id| id.name.as_str().to_owned()),
                    params: &f.params,
                    body: ClosureBody::Block(&body.statements),
                    env: Rc::clone(env),
                    source_text: safe_slice(self.source, f.span).to_owned(),
                })))
            }
            Expression::ArrowFunctionExpression(a) => {
                let body = match &a.body {
                    ArrowFunctionBody::FunctionBody(block) => ClosureBody::Block(&block.statements),
                    other => ClosureBody::Expr(other.as_expression().ok_or(Control::Abort)?),
                };
                Ok(JsVal::Closure(Rc::new(JsClosure {
                    name: None,
                    params: &a.params,
                    body,
                    env: Rc::clone(env),
                    source_text: safe_slice(self.source, a.span).to_owned(),
                })))
            }
            Expression::UnaryExpression(u) => self.eval_unary(u, env),
            Expression::BinaryExpression(b) => self.eval_binary(b, env),
            Expression::LogicalExpression(l) => self.eval_logical(l, env),
            Expression::ConditionalExpression(c) => {
                let test = self.eval_expr(&c.test, env)?;
                if to_bool(&test) {
                    self.eval_expr(&c.consequent, env)
                } else {
                    self.eval_expr(&c.alternate, env)
                }
            }
            Expression::SequenceExpression(seq) => {
                let mut last = JsVal::Undefined;
                for e in &seq.expressions {
                    last = self.eval_expr(e, env)?;
                }
                Ok(last)
            }
            Expression::AssignmentExpression(a) => self.eval_assignment(a, env),
            Expression::UpdateExpression(u) => self.eval_update(u, env),
            Expression::StaticMemberExpression(stat) => {
                let obj = self.eval_expr(&stat.object, env)?;
                self.get_property(&obj, stat.property.name.as_str())
            }
            Expression::ComputedMemberExpression(comp) => {
                let obj = self.eval_expr(&comp.object, env)?;
                let key = self.eval_expr(&comp.expression, env)?;
                self.get_computed_property(&obj, &key)
            }
            Expression::CallExpression(call) => self.eval_call_expr(call, env),
            Expression::NewExpression(new_expr) => self.eval_new_expr(new_expr, env),
            _ => Err(Control::Abort),
        }
    }

    fn eval_prop_key(
        &mut self,
        key: &'a PropertyKey<'a>,
        env: &EnvRef<'a>,
    ) -> Result<String, Control<'a>> {
        match key {
            PropertyKey::StaticIdentifier(id) => Ok(id.name.as_str().to_owned()),
            PropertyKey::StaticStringLiteral(s) => {
                Ok(s.value.as_str().ok_or(Control::Abort)?.to_owned())
            }
            PropertyKey::StaticNumericLiteral(n) => Ok(format_js_num(n.value)),
            other => {
                let expr = other.as_expression().ok_or(Control::Abort)?;
                let v = self.eval_expr(expr, env)?;
                Ok(to_string(&v))
            }
        }
    }

    fn eval_unary(
        &mut self,
        u: &'a UnaryExpression<'a>,
        env: &EnvRef<'a>,
    ) -> Result<JsVal<'a>, Control<'a>> {
        let op = u.operator.as_str();
        if op == "typeof" {
            let val = match unwrap_parens(&u.argument) {
                Expression::Identifier(id) => env_get(env, id.name.as_str()).unwrap_or(JsVal::Undefined),
                other => self.eval_expr(other, env)?,
            };
            let ty = match val {
                JsVal::Undefined => "undefined",
                JsVal::Null | JsVal::Array(_) | JsVal::Object(_) | JsVal::Bytes(_) | JsVal::TextDecoder => "object",
                JsVal::Bool(_) => "boolean",
                JsVal::Num(_) => "number",
                JsVal::Str(_) => "string",
                JsVal::Closure(_) | JsVal::Builtin(_) => "function",
            };
            return Ok(JsVal::Str(ty.to_owned()));
        }
        let v = self.eval_expr(&u.argument, env)?;
        match op {
            "!" => Ok(JsVal::Bool(!to_bool(&v))),
            "-" => Ok(JsVal::Num(-to_number(&v))),
            "+" => Ok(JsVal::Num(to_number(&v))),
            "~" => Ok(JsVal::Num((!to_int32(to_number(&v))) as f64)),
            "void" => Ok(JsVal::Undefined),
            _ => Err(Control::Abort),
        }
    }

    fn eval_binary(
        &mut self,
        b: &'a BinaryExpression<'a>,
        env: &EnvRef<'a>,
    ) -> Result<JsVal<'a>, Control<'a>> {
        let lhs = self.eval_expr(&b.left, env)?;
        let rhs = self.eval_expr(&b.right, env)?;
        match b.operator.as_str() {
            "+" => {
                if matches!(lhs, JsVal::Str(_)) || matches!(rhs, JsVal::Str(_)) {
                    let a = to_string(&lhs);
                    let c = to_string(&rhs);
                    let total = a.len().saturating_add(c.len());
                    if total > MAX_RESULT_STRING_LEN || !self.track_alloc(total) {
                        return Err(Control::Abort);
                    }
                    let mut s = String::with_capacity(total);
                    s.push_str(&a);
                    s.push_str(&c);
                    Ok(JsVal::Str(s))
                } else {
                    Ok(JsVal::Num(to_number(&lhs) + to_number(&rhs)))
                }
            }
            "-" => Ok(JsVal::Num(to_number(&lhs) - to_number(&rhs))),
            "*" => Ok(JsVal::Num(to_number(&lhs) * to_number(&rhs))),
            "/" => Ok(JsVal::Num(to_number(&lhs) / to_number(&rhs))),
            "%" => Ok(JsVal::Num(to_number(&lhs) % to_number(&rhs))),
            "**" => Ok(JsVal::Num(to_number(&lhs).powf(to_number(&rhs)))),
            "&" => Ok(JsVal::Num(
                (to_int32(to_number(&lhs)) & to_int32(to_number(&rhs))) as f64,
            )),
            "|" => Ok(JsVal::Num(
                (to_int32(to_number(&lhs)) | to_int32(to_number(&rhs))) as f64,
            )),
            "^" => Ok(JsVal::Num(
                (to_int32(to_number(&lhs)) ^ to_int32(to_number(&rhs))) as f64,
            )),
            "<<" => {
                let l = to_int32(to_number(&lhs));
                let r = to_uint32(to_number(&rhs)) & 0x1f;
                Ok(JsVal::Num(l.wrapping_shl(r) as f64))
            }
            ">>" => {
                let l = to_int32(to_number(&lhs));
                let r = to_uint32(to_number(&rhs)) & 0x1f;
                Ok(JsVal::Num(l.wrapping_shr(r) as f64))
            }
            ">>>" => {
                let l = to_uint32(to_number(&lhs));
                let r = to_uint32(to_number(&rhs)) & 0x1f;
                Ok(JsVal::Num(l.wrapping_shr(r) as f64))
            }
            "===" => Ok(JsVal::Bool(strict_eq(&lhs, &rhs))),
            "!==" => Ok(JsVal::Bool(!strict_eq(&lhs, &rhs))),
            "==" => Ok(JsVal::Bool(loose_eq(&lhs, &rhs))),
            "!=" => Ok(JsVal::Bool(!loose_eq(&lhs, &rhs))),
            "<" => Ok(JsVal::Bool(js_less_than(&lhs, &rhs))),
            "<=" => Ok(JsVal::Bool(js_less_eq(&lhs, &rhs))),
            ">" => Ok(JsVal::Bool(js_less_than(&rhs, &lhs))),
            ">=" => Ok(JsVal::Bool(js_less_eq(&rhs, &lhs))),
            "in" => {
                let k = to_string(&lhs);
                match rhs {
                    JsVal::Object(o) => Ok(JsVal::Bool(o.borrow().contains_key(&k))),
                    JsVal::Array(a) => {
                        let has = k.parse::<usize>().is_ok_and(|i| i < a.borrow().len());
                        Ok(JsVal::Bool(has))
                    }
                    _ => Err(Control::Abort),
                }
            }
            _ => Err(Control::Abort),
        }
    }

    fn eval_logical(
        &mut self,
        l: &'a LogicalExpression<'a>,
        env: &EnvRef<'a>,
    ) -> Result<JsVal<'a>, Control<'a>> {
        let lhs = self.eval_expr(&l.left, env)?;
        match l.operator.as_str() {
            "&&" => {
                if to_bool(&lhs) {
                    self.eval_expr(&l.right, env)
                } else {
                    Ok(lhs)
                }
            }
            "||" => {
                if to_bool(&lhs) {
                    Ok(lhs)
                } else {
                    self.eval_expr(&l.right, env)
                }
            }
            "??" => {
                if matches!(lhs, JsVal::Null | JsVal::Undefined) {
                    self.eval_expr(&l.right, env)
                } else {
                    Ok(lhs)
                }
            }
            _ => Err(Control::Abort),
        }
    }

    fn eval_assignment(
        &mut self,
        a: &'a AssignmentExpression<'a>,
        env: &EnvRef<'a>,
    ) -> Result<JsVal<'a>, Control<'a>> {
        let op = a.operator.as_str();
        match &a.left {
            AssignmentTarget::AssignmentTargetIdentifier(id) => {
                let name = id.name.as_str();
                let new_val = if op == "=" {
                    self.eval_expr(&a.right, env)?
                } else {
                    let cur = env_get(env, name).ok_or(Control::Abort)?;
                    let rhs = self.eval_expr(&a.right, env)?;
                    self.apply_compound_op(op, cur, rhs)?
                };
                env_set(env, name, new_val.clone());
                Ok(new_val)
            }
            AssignmentTarget::ComputedMemberExpression(comp) => {
                let obj = self.eval_expr(&comp.object, env)?;
                let key = self.eval_expr(&comp.expression, env)?;
                let new_val = if op == "=" {
                    self.eval_expr(&a.right, env)?
                } else {
                    let cur = self.get_computed_property(&obj, &key)?;
                    let rhs = self.eval_expr(&a.right, env)?;
                    self.apply_compound_op(op, cur, rhs)?
                };
                self.set_computed_property(&obj, &key, new_val.clone())?;
                Ok(new_val)
            }
            AssignmentTarget::StaticMemberExpression(stat) => {
                let obj = self.eval_expr(&stat.object, env)?;
                let prop = stat.property.name.as_str();
                let new_val = if op == "=" {
                    self.eval_expr(&a.right, env)?
                } else {
                    let cur = self.get_property(&obj, prop)?;
                    let rhs = self.eval_expr(&a.right, env)?;
                    self.apply_compound_op(op, cur, rhs)?
                };
                self.set_property(&obj, prop, new_val.clone())?;
                Ok(new_val)
            }
            _ => Err(Control::Abort),
        }
    }

    fn apply_compound_op(
        &mut self,
        op: &str,
        lhs: JsVal<'a>,
        rhs: JsVal<'a>,
    ) -> Result<JsVal<'a>, Control<'a>> {
        match op {
            "+=" => {
                if matches!(lhs, JsVal::Str(_)) || matches!(rhs, JsVal::Str(_)) {
                    let a = to_string(&lhs);
                    let c = to_string(&rhs);
                    let total = a.len().saturating_add(c.len());
                    if total > MAX_RESULT_STRING_LEN || !self.track_alloc(total) {
                        return Err(Control::Abort);
                    }
                    let mut s = String::with_capacity(total);
                    s.push_str(&a);
                    s.push_str(&c);
                    Ok(JsVal::Str(s))
                } else {
                    Ok(JsVal::Num(to_number(&lhs) + to_number(&rhs)))
                }
            }
            "-=" => Ok(JsVal::Num(to_number(&lhs) - to_number(&rhs))),
            "*=" => Ok(JsVal::Num(to_number(&lhs) * to_number(&rhs))),
            "/=" => Ok(JsVal::Num(to_number(&lhs) / to_number(&rhs))),
            "%=" => Ok(JsVal::Num(to_number(&lhs) % to_number(&rhs))),
            "&=" => Ok(JsVal::Num(
                (to_int32(to_number(&lhs)) & to_int32(to_number(&rhs))) as f64,
            )),
            "|=" => Ok(JsVal::Num(
                (to_int32(to_number(&lhs)) | to_int32(to_number(&rhs))) as f64,
            )),
            "^=" => Ok(JsVal::Num(
                (to_int32(to_number(&lhs)) ^ to_int32(to_number(&rhs))) as f64,
            )),
            "<<=" => Ok(JsVal::Num(
                to_int32(to_number(&lhs)).wrapping_shl(to_uint32(to_number(&rhs)) & 0x1f) as f64,
            )),
            ">>=" => Ok(JsVal::Num(
                to_int32(to_number(&lhs)).wrapping_shr(to_uint32(to_number(&rhs)) & 0x1f) as f64,
            )),
            ">>>=" => Ok(JsVal::Num(
                to_uint32(to_number(&lhs)).wrapping_shr(to_uint32(to_number(&rhs)) & 0x1f) as f64,
            )),
            _ => Err(Control::Abort),
        }
    }

    fn eval_update(
        &mut self,
        u: &'a UpdateExpression<'a>,
        env: &EnvRef<'a>,
    ) -> Result<JsVal<'a>, Control<'a>> {
        let delta = match u.operator.as_str() {
            "++" => 1.0,
            "--" => -1.0,
            _ => return Err(Control::Abort),
        };
        match &u.argument {
            SimpleAssignmentTarget::AssignmentTargetIdentifier(id) => {
                let name = id.name.as_str();
                let old = to_number(&env_get(env, name).ok_or(Control::Abort)?);
                let new_v = old + delta;
                env_set(env, name, JsVal::Num(new_v));
                Ok(JsVal::Num(if u.prefix { new_v } else { old }))
            }
            SimpleAssignmentTarget::ComputedMemberExpression(comp) => {
                let obj = self.eval_expr(&comp.object, env)?;
                let key = self.eval_expr(&comp.expression, env)?;
                let old = to_number(&self.get_computed_property(&obj, &key)?);
                let new_v = old + delta;
                self.set_computed_property(&obj, &key, JsVal::Num(new_v))?;
                Ok(JsVal::Num(if u.prefix { new_v } else { old }))
            }
            SimpleAssignmentTarget::StaticMemberExpression(stat) => {
                let obj = self.eval_expr(&stat.object, env)?;
                let prop = stat.property.name.as_str();
                let old = to_number(&self.get_property(&obj, prop)?);
                let new_v = old + delta;
                self.set_property(&obj, prop, JsVal::Num(new_v))?;
                Ok(JsVal::Num(if u.prefix { new_v } else { old }))
            }
            _ => Err(Control::Abort),
        }
    }

    fn get_property(&self, obj: &JsVal<'a>, prop: &str) -> Result<JsVal<'a>, Control<'a>> {
        match obj {
            JsVal::Str(s) => match prop {
                "length" => Ok(JsVal::Num(s.encode_utf16().count() as f64)),
                _ => Ok(JsVal::Undefined),
            },
            JsVal::Array(arr) => match prop {
                "length" => Ok(JsVal::Num(arr.borrow().len() as f64)),
                _ => Ok(JsVal::Undefined),
            },
            JsVal::Object(map) => Ok(map.borrow().get(prop).cloned().unwrap_or(JsVal::Undefined)),
            JsVal::Bytes(bv) => match prop {
                "length" => Ok(JsVal::Num(bv.length() as f64)),
                "byteLength" => Ok(JsVal::Num(bv.byte_len as f64)),
                "byteOffset" => Ok(JsVal::Num(bv.byte_offset as f64)),
                "buffer" => Ok(JsVal::Bytes(ByteView {
                    kind: ByteViewKind::ArrayBuffer,
                    buf: Rc::clone(&bv.buf),
                    byte_offset: 0,
                    byte_len: bv.buf.borrow().len(),
                })),
                _ => Ok(JsVal::Undefined),
            },
            JsVal::Builtin(BuiltinId::MathGlobal) => match prop {
                "PI" => Ok(JsVal::Num(std::f64::consts::PI)),
                "E" => Ok(JsVal::Num(std::f64::consts::E)),
                "LN2" => Ok(JsVal::Num(std::f64::consts::LN_2)),
                "LN10" => Ok(JsVal::Num(std::f64::consts::LN_10)),
                "SQRT2" => Ok(JsVal::Num(std::f64::consts::SQRT_2)),
                _ => Err(Control::Abort),
            },
            JsVal::Builtin(BuiltinId::NumberGlobal) => match prop {
                "MAX_SAFE_INTEGER" => Ok(JsVal::Num(9_007_199_254_740_991.0)),
                "MIN_SAFE_INTEGER" => Ok(JsVal::Num(-9_007_199_254_740_991.0)),
                "NaN" => Ok(JsVal::Num(f64::NAN)),
                _ => Err(Control::Abort),
            },
            _ => Err(Control::Abort),
        }
    }

    fn get_computed_property(
        &self,
        obj: &JsVal<'a>,
        key: &JsVal<'a>,
    ) -> Result<JsVal<'a>, Control<'a>> {
        match obj {
            JsVal::Array(arr) => {
                if let Some(idx) = to_non_neg_index(key) {
                    Ok(arr.borrow().get(idx).cloned().unwrap_or(JsVal::Undefined))
                } else {
                    self.get_property(obj, &to_string(key))
                }
            }
            JsVal::Str(s) => {
                if let Some(idx) = to_non_neg_index(key) {
                    let ch = s.encode_utf16().nth(idx).and_then(|u| {
                        char::from_u32(u32::from(u)).map(|c| c.to_string())
                    });
                    Ok(ch.map_or(JsVal::Undefined, JsVal::Str))
                } else {
                    self.get_property(obj, &to_string(key))
                }
            }
            JsVal::Bytes(bv) => {
                if let Some(idx) = to_non_neg_index(key) {
                    Ok(bv.get_index(idx).map_or(JsVal::Undefined, JsVal::Num))
                } else {
                    self.get_property(obj, &to_string(key))
                }
            }
            JsVal::Object(map) => {
                let k = to_string(key);
                Ok(map.borrow().get(&k).cloned().unwrap_or(JsVal::Undefined))
            }
            _ => Err(Control::Abort),
        }
    }

    fn set_property(
        &mut self,
        obj: &JsVal<'a>,
        prop: &str,
        val: JsVal<'a>,
    ) -> Result<(), Control<'a>> {
        match obj {
            JsVal::Object(map) => {
                map.borrow_mut().insert(prop.to_owned(), val);
                Ok(())
            }
            JsVal::Array(arr) if prop == "length" => {
                let new_len = to_uint32(to_number(&val)) as usize;
                if new_len > MAX_ARRAY_LEN {
                    return Err(Control::Abort);
                }
                arr.borrow_mut().resize(new_len, JsVal::Undefined);
                Ok(())
            }
            _ => Err(Control::Abort),
        }
    }

    fn set_computed_property(
        &mut self,
        obj: &JsVal<'a>,
        key: &JsVal<'a>,
        val: JsVal<'a>,
    ) -> Result<(), Control<'a>> {
        match obj {
            JsVal::Array(arr) => {
                if let Some(idx) = to_non_neg_index(key) {
                    if idx >= MAX_ARRAY_LEN {
                        return Err(Control::Abort);
                    }
                    let mut borrow = arr.borrow_mut();
                    if idx >= borrow.len() {
                        let grow = idx + 1 - borrow.len();
                        if !self.track_alloc(grow.saturating_mul(16)) {
                            return Err(Control::Abort);
                        }
                        borrow.resize(idx + 1, JsVal::Undefined);
                    }
                    borrow[idx] = val;
                    Ok(())
                } else {
                    self.set_property(obj, &to_string(key), val)
                }
            }
            JsVal::Bytes(bv) => {
                if let Some(idx) = to_non_neg_index(key) {
                    bv.set_index(idx, to_number(&val));
                    Ok(())
                } else {
                    Err(Control::Abort)
                }
            }
            JsVal::Object(map) => {
                map.borrow_mut().insert(to_string(key), val);
                Ok(())
            }
            _ => Err(Control::Abort),
        }
    }

    fn eval_args(
        &mut self,
        arguments: &'a [oxc_ast::ast::Argument<'a>],
        env: &EnvRef<'a>,
    ) -> Result<Vec<JsVal<'a>>, Control<'a>> {
        let mut out = Vec::with_capacity(arguments.len());
        for arg in arguments {
            if let oxc_ast::ast::Argument::SpreadElement(sp) = arg {
                match self.eval_expr(&sp.argument, env)? {
                    JsVal::Array(arr) => out.extend(arr.borrow().iter().cloned()),
                    JsVal::Bytes(bv) => {
                        for i in 0..bv.length() {
                            if let Some(n) = bv.get_index(i) {
                                out.push(JsVal::Num(n));
                            }
                        }
                    }
                    _ => return Err(Control::Abort),
                }
            } else {
                let expr = arg.as_expression().ok_or(Control::Abort)?;
                out.push(self.eval_expr(expr, env)?);
            }
        }
        Ok(out)
    }

    fn eval_new_expr(
        &mut self,
        new_expr: &'a NewExpression<'a>,
        env: &EnvRef<'a>,
    ) -> Result<JsVal<'a>, Control<'a>> {
        let callee = self.eval_expr(&new_expr.callee, env)?;
        let args = self.eval_args(&new_expr.arguments, env)?;
        match callee {
            JsVal::Builtin(BuiltinId::TextDecoderGlobal) => Ok(JsVal::TextDecoder),
            JsVal::Builtin(BuiltinId::ArrayGlobal) => {
                if args.len() == 1
                    && let JsVal::Num(n) = args[0]
                    && n >= 0.0
                    && n.fract() == 0.0
                    && (n as usize) <= MAX_ARRAY_LEN
                {
                    let len = n as usize;
                    if !self.track_alloc(len.saturating_mul(16)) {
                        return Err(Control::Abort);
                    }
                    Ok(JsVal::Array(Rc::new(RefCell::new(vec![JsVal::Undefined; len]))))
                } else {
                    Ok(JsVal::Array(Rc::new(RefCell::new(args))))
                }
            }
            JsVal::Builtin(BuiltinId::ArrayBufferGlobal) => {
                let len = args.first().map_or(0, |v| to_uint32(to_number(v)) as usize);
                if len > MAX_ARRAY_LEN || !self.track_alloc(len) {
                    return Err(Control::Abort);
                }
                Ok(JsVal::Bytes(ByteView {
                    kind: ByteViewKind::ArrayBuffer,
                    buf: Rc::new(RefCell::new(vec![0u8; len])),
                    byte_offset: 0,
                    byte_len: len,
                }))
            }
            JsVal::Builtin(BuiltinId::DataViewGlobal) => {
                let Some(JsVal::Bytes(src)) = args.first() else {
                    return Err(Control::Abort);
                };
                let off = args.get(1).map_or(0, |v| to_uint32(to_number(v)) as usize);
                let total = src.buf.borrow().len();
                if off > total {
                    return Err(Control::Abort);
                }
                let len = args
                    .get(2)
                    .map_or(total - off, |v| to_uint32(to_number(v)) as usize);
                if off.saturating_add(len) > total {
                    return Err(Control::Abort);
                }
                Ok(JsVal::Bytes(ByteView {
                    kind: ByteViewKind::DataView,
                    buf: Rc::clone(&src.buf),
                    byte_offset: off,
                    byte_len: len,
                }))
            }
            JsVal::Builtin(
                b @ (BuiltinId::Uint8ArrayGlobal
                | BuiltinId::Int8ArrayGlobal
                | BuiltinId::Uint16ArrayGlobal
                | BuiltinId::Int16ArrayGlobal
                | BuiltinId::Uint32ArrayGlobal
                | BuiltinId::Int32ArrayGlobal),
            ) => self.construct_typed_array(b, &args),
            JsVal::Builtin(BuiltinId::ErrorCtor) => {
                let mut m = HashMap::new();
                let msg = args.first().map_or_else(String::new, to_string);
                m.insert("message".to_owned(), JsVal::Str(msg));
                Ok(JsVal::Object(Rc::new(RefCell::new(m))))
            }
            _ => Err(Control::Abort),
        }
    }

    fn construct_typed_array(
        &mut self,
        b: BuiltinId,
        args: &[JsVal<'a>],
    ) -> Result<JsVal<'a>, Control<'a>> {
        let kind = match b {
            BuiltinId::Uint8ArrayGlobal => ByteViewKind::Uint8,
            BuiltinId::Int8ArrayGlobal => ByteViewKind::Int8,
            BuiltinId::Uint16ArrayGlobal => ByteViewKind::Uint16,
            BuiltinId::Int16ArrayGlobal => ByteViewKind::Int16,
            BuiltinId::Uint32ArrayGlobal => ByteViewKind::Uint32,
            BuiltinId::Int32ArrayGlobal => ByteViewKind::Int32,
            _ => return Err(Control::Abort),
        };
        let esz = match kind {
            ByteViewKind::Uint8 | ByteViewKind::Int8 => 1usize,
            ByteViewKind::Uint16 | ByteViewKind::Int16 => 2usize,
            ByteViewKind::Uint32 | ByteViewKind::Int32 => 4usize,
            _ => 1usize,
        };
        match args.first() {
            None => Ok(JsVal::Bytes(ByteView {
                kind,
                buf: Rc::new(RefCell::new(Vec::new())),
                byte_offset: 0,
                byte_len: 0,
            })),
            Some(JsVal::Num(n)) => {
                let count = to_uint32(*n) as usize;
                let byte_len = count.checked_mul(esz).ok_or(Control::Abort)?;
                if byte_len > MAX_ARRAY_LEN || !self.track_alloc(byte_len) {
                    return Err(Control::Abort);
                }
                Ok(JsVal::Bytes(ByteView {
                    kind,
                    buf: Rc::new(RefCell::new(vec![0u8; byte_len])),
                    byte_offset: 0,
                    byte_len,
                }))
            }
            Some(JsVal::Array(arr)) => {
                let borrow = arr.borrow();
                let byte_len = borrow.len().checked_mul(esz).ok_or(Control::Abort)?;
                if byte_len > MAX_ARRAY_LEN || !self.track_alloc(byte_len) {
                    return Err(Control::Abort);
                }
                let bv = ByteView {
                    kind,
                    buf: Rc::new(RefCell::new(vec![0u8; byte_len])),
                    byte_offset: 0,
                    byte_len,
                };
                for (i, v) in borrow.iter().enumerate() {
                    bv.set_index(i, to_number(v));
                }
                Ok(JsVal::Bytes(bv))
            }
            Some(JsVal::Bytes(src)) => {
                if src.kind == ByteViewKind::ArrayBuffer {
                    let off = args.get(1).map_or(0, |v| to_uint32(to_number(v)) as usize);
                    let total = src.buf.borrow().len();
                    if off > total {
                        return Err(Control::Abort);
                    }
                    let byte_len = args
                        .get(2)
                        .map_or(total - off, |v| (to_uint32(to_number(v)) as usize).saturating_mul(esz));
                    if off.saturating_add(byte_len) > total {
                        return Err(Control::Abort);
                    }
                    Ok(JsVal::Bytes(ByteView {
                        kind,
                        buf: Rc::clone(&src.buf),
                        byte_offset: off,
                        byte_len,
                    }))
                } else {
                    let count = src.length();
                    let byte_len = count.checked_mul(esz).ok_or(Control::Abort)?;
                    if byte_len > MAX_ARRAY_LEN || !self.track_alloc(byte_len) {
                        return Err(Control::Abort);
                    }
                    let bv = ByteView {
                        kind,
                        buf: Rc::new(RefCell::new(vec![0u8; byte_len])),
                        byte_offset: 0,
                        byte_len,
                    };
                    for i in 0..count {
                        if let Some(v) = src.get_index(i) {
                            bv.set_index(i, v);
                        }
                    }
                    Ok(JsVal::Bytes(bv))
                }
            }
            _ => Err(Control::Abort),
        }
    }

    fn eval_call_expr(
        &mut self,
        call: &'a CallExpression<'a>,
        env: &EnvRef<'a>,
    ) -> Result<JsVal<'a>, Control<'a>> {
        match unwrap_parens(&call.callee) {
            Expression::StaticMemberExpression(stat) => {
                let recv = self.eval_expr(&stat.object, env)?;
                let args = self.eval_args(&call.arguments, env)?;
                self.invoke_method(recv, stat.property.name.as_str(), args)
            }
            Expression::ComputedMemberExpression(comp) => {
                let recv = self.eval_expr(&comp.object, env)?;
                let key = self.eval_expr(&comp.expression, env)?;
                let args = self.eval_args(&call.arguments, env)?;
                let prop_name = to_string(&key);
                if let JsVal::Object(ref map) = recv
                    && let Some(func) = map.borrow().get(&prop_name).cloned()
                {
                    return self.invoke_value(func, args);
                }
                if let JsVal::Array(ref arr) = recv
                    && let Some(idx) = to_non_neg_index(&key)
                    && let Some(func) = arr.borrow().get(idx).cloned()
                {
                    return self.invoke_value(func, args);
                }
                self.invoke_method(recv, &prop_name, args)
            }
            other => {
                let callee = self.eval_expr(other, env)?;
                let args = self.eval_args(&call.arguments, env)?;
                self.invoke_value(callee, args)
            }
        }
    }

    fn invoke_value(
        &mut self,
        callee: JsVal<'a>,
        args: Vec<JsVal<'a>>,
    ) -> Result<JsVal<'a>, Control<'a>> {
        match callee {
            JsVal::Closure(cl) => self.invoke_closure(&cl, args),
            JsVal::Builtin(b) => self.invoke_builtin(b, &args),
            _ => Err(Control::Abort),
        }
    }

    fn invoke_closure(
        &mut self,
        cl: &JsClosure<'a>,
        args: Vec<JsVal<'a>>,
    ) -> Result<JsVal<'a>, Control<'a>> {
        if self.depth >= MAX_CALL_DEPTH || !self.consume_fuel(2) {
            return Err(Control::Abort);
        }
        self.depth += 1;
        let call_env = new_env(Some(Rc::clone(&cl.env)), true);
        if let Some(ref name) = cl.name {
            env_define(&call_env, name, JsVal::Closure(Rc::new(cl.clone())));
        }
        env_define(
            &call_env,
            "arguments",
            JsVal::Array(Rc::new(RefCell::new(args.clone()))),
        );
        for (i, param) in cl.params.items.iter().enumerate() {
            let val = args.get(i).cloned().unwrap_or(JsVal::Undefined);
            let (id, init_expr) = match &param.pattern {
                BindingPattern::AssignmentPattern(ap) => {
                    let BindingPattern::BindingIdentifier(id) = &ap.left else {
                        self.depth -= 1;
                        return Err(Control::Abort);
                    };
                    (id, Some(&ap.right))
                }
                BindingPattern::BindingIdentifier(id) => {
                    (id, param.initializer.as_deref())
                }
                _ => {
                    self.depth -= 1;
                    return Err(Control::Abort);
                }
            };
            let bound = if matches!(val, JsVal::Undefined)
                && let Some(default_expr) = init_expr
            {
                match self.eval_expr(default_expr, &call_env) {
                    Ok(v) => v,
                    Err(c) => {
                        self.depth -= 1;
                        return Err(c);
                    }
                }
            } else {
                val
            };
            env_define(&call_env, id.name.as_str(), bound);
        }
        if let Some(rest) = cl.params.rest.as_ref()
            && let Some(id) = rest.rest.argument.get_binding_identifier()
        {
            let tail = if args.len() > cl.params.items.len() {
                args[cl.params.items.len()..].to_vec()
            } else {
                Vec::new()
            };
            env_define(&call_env, id.name.as_str(), JsVal::Array(Rc::new(RefCell::new(tail))));
        }

        let result = match cl.body {
            ClosureBody::Expr(expr) => self.eval_expr(expr, &call_env),
            ClosureBody::Block(stmts) => {
                self.hoist_block(stmts, &call_env);
                match self.exec_stmts(stmts, &call_env) {
                    Control::None => Ok(JsVal::Undefined),
                    Control::Return(v) => Ok(v),
                    Control::Throw(e) => Err(Control::Throw(e)),
                    _ => Err(Control::Abort),
                }
            }
        };
        self.depth -= 1;
        result
    }

    fn invoke_builtin(
        &mut self,
        b: BuiltinId,
        args: &[JsVal<'a>],
    ) -> Result<JsVal<'a>, Control<'a>> {
        match b {
            BuiltinId::StringGlobal => Ok(JsVal::Str(
                args.first().map_or_else(String::new, to_string),
            )),
            BuiltinId::NumberGlobal => Ok(JsVal::Num(
                args.first().map_or(0.0, to_number),
            )),
            BuiltinId::BooleanGlobal => Ok(JsVal::Bool(
                args.first().is_some_and(to_bool),
            )),
            BuiltinId::ArrayGlobal => Ok(JsVal::Array(Rc::new(RefCell::new(args.to_vec())))),
            BuiltinId::ParseInt => {
                let s = args.first().map_or_else(String::new, to_string);
                let radix = args.get(1).map_or(0, |v| to_int32(to_number(v)));
                Ok(JsVal::Num(js_parse_int(&s, radix)))
            }
            BuiltinId::ParseFloat => {
                let s = args.first().map_or_else(String::new, to_string);
                Ok(JsVal::Num(js_parse_float(&s)))
            }
            BuiltinId::IsNaN => Ok(JsVal::Bool(
                args.first().is_none_or(|v| to_number(v).is_nan()),
            )),
            BuiltinId::IsFinite => Ok(JsVal::Bool(
                args.first().is_some_and(|v| to_number(v).is_finite()),
            )),
            BuiltinId::DecodeURIComponent => {
                let s = args.first().map_or_else(String::new, to_string);
                let decoded = percent_decode_utf8(&s).ok_or(Control::Abort)?;
                Ok(JsVal::Str(decoded))
            }
            BuiltinId::EncodeURIComponent => {
                let s = args.first().map_or_else(String::new, to_string);
                Ok(JsVal::Str(percent_encode_component(&s)))
            }
            BuiltinId::Unescape => {
                let s = args.first().map_or_else(String::new, to_string);
                Ok(JsVal::Str(js_unescape(&s)))
            }
            BuiltinId::Escape => {
                let s = args.first().map_or_else(String::new, to_string);
                Ok(JsVal::Str(js_escape(&s)))
            }
            BuiltinId::Atob => {
                let s = args.first().map_or_else(String::new, to_string);
                let bytes = decode_std_base64(&s).ok_or(Control::Abort)?;
                if bytes.len() > MAX_RESULT_STRING_LEN || !self.track_alloc(bytes.len()) {
                    return Err(Control::Abort);
                }
                let latin1: String = bytes.into_iter().map(char::from).collect();
                Ok(JsVal::Str(latin1))
            }
            BuiltinId::Btoa => {
                let s = args.first().map_or_else(String::new, to_string);
                let mut bytes = Vec::with_capacity(s.len());
                for ch in s.chars() {
                    let b = u8::try_from(u32::from(ch)).map_err(|_| Control::Abort)?;
                    bytes.push(b);
                }
                Ok(JsVal::Str(encode_std_base64(&bytes)))
            }
            _ => Err(Control::Abort),
        }
    }

    fn invoke_method(
        &mut self,
        recv: JsVal<'a>,
        method: &str,
        args: Vec<JsVal<'a>>,
    ) -> Result<JsVal<'a>, Control<'a>> {
        match recv {
            JsVal::Closure(ref cl) => match method {
                "call" => {
                    let call_args = if args.len() > 1 {
                        args[1..].to_vec()
                    } else {
                        Vec::new()
                    };
                    self.invoke_closure(cl, call_args)
                }
                "apply" => {
                    let call_args = match args.get(1) {
                        Some(JsVal::Array(a)) => a.borrow().clone(),
                        None | Some(JsVal::Null | JsVal::Undefined) => Vec::new(),
                        _ => return Err(Control::Abort),
                    };
                    self.invoke_closure(cl, call_args)
                }
                "toString" => Ok(JsVal::Str(cl.source_text.clone())),
                _ => Err(Control::Abort),
            },
            JsVal::Builtin(BuiltinId::StringGlobal) => match method {
                "fromCharCode" => {
                    let mut units: Vec<u16> = Vec::with_capacity(args.len());
                    for a in &args {
                        units.push((to_uint32(to_number(a)) & 0xffff) as u16);
                    }
                    let s = String::from_utf16_lossy(&units);
                    if !self.track_alloc(s.len()) {
                        return Err(Control::Abort);
                    }
                    Ok(JsVal::Str(s))
                }
                "fromCodePoint" => {
                    let mut s = String::with_capacity(args.len());
                    for a in &args {
                        let cp = to_uint32(to_number(a));
                        let ch = char::from_u32(cp).ok_or(Control::Abort)?;
                        s.push(ch);
                    }
                    if !self.track_alloc(s.len()) {
                        return Err(Control::Abort);
                    }
                    Ok(JsVal::Str(s))
                }
                _ => Err(Control::Abort),
            },
            JsVal::Builtin(BuiltinId::MathGlobal) => invoke_math_method(method, &args),
            JsVal::Builtin(BuiltinId::ArrayGlobal) => match method {
                "isArray" => Ok(JsVal::Bool(matches!(args.first(), Some(JsVal::Array(_))))),
                "from" => match args.first() {
                    Some(JsVal::Array(a)) => {
                        Ok(JsVal::Array(Rc::new(RefCell::new(a.borrow().clone()))))
                    }
                    Some(JsVal::Str(s)) => {
                        let chars: Vec<JsVal<'a>> =
                            s.chars().map(|c| JsVal::Str(c.to_string())).collect();
                        Ok(JsVal::Array(Rc::new(RefCell::new(chars))))
                    }
                    Some(JsVal::Bytes(bv)) => {
                        let mut out = Vec::with_capacity(bv.length());
                        for i in 0..bv.length() {
                            if let Some(n) = bv.get_index(i) {
                                out.push(JsVal::Num(n));
                            }
                        }
                        Ok(JsVal::Array(Rc::new(RefCell::new(out))))
                    }
                    _ => Err(Control::Abort),
                },
                _ => Err(Control::Abort),
            },
            JsVal::Builtin(BuiltinId::ObjectGlobal) => match method {
                "keys" => {
                    if let Some(JsVal::Object(m)) = args.first() {
                        let mut keys: Vec<String> = m.borrow().keys().cloned().collect();
                        keys.sort();
                        let vals = keys.into_iter().map(JsVal::Str).collect();
                        Ok(JsVal::Array(Rc::new(RefCell::new(vals))))
                    } else {
                        Err(Control::Abort)
                    }
                }
                "values" => {
                    if let Some(JsVal::Object(m)) = args.first() {
                        let vals: Vec<JsVal<'a>> = m.borrow().values().cloned().collect();
                        Ok(JsVal::Array(Rc::new(RefCell::new(vals))))
                    } else {
                        Err(Control::Abort)
                    }
                }
                _ => Err(Control::Abort),
            },
            JsVal::Builtin(BuiltinId::NumberGlobal) => match method {
                "isNaN" => Ok(JsVal::Bool(
                    matches!(args.first(), Some(JsVal::Num(n)) if n.is_nan()),
                )),
                "isFinite" => Ok(JsVal::Bool(
                    matches!(args.first(), Some(JsVal::Num(n)) if n.is_finite()),
                )),
                "isInteger" => Ok(JsVal::Bool(
                    matches!(args.first(), Some(JsVal::Num(n)) if n.is_finite() && n.fract() == 0.0),
                )),
                _ => Err(Control::Abort),
            },
            JsVal::Builtin(
                b @ (BuiltinId::Uint8ArrayGlobal
                | BuiltinId::Int8ArrayGlobal
                | BuiltinId::Uint16ArrayGlobal
                | BuiltinId::Int16ArrayGlobal
                | BuiltinId::Uint32ArrayGlobal
                | BuiltinId::Int32ArrayGlobal),
            ) if method == "from" => self.construct_typed_array(b, &args),
            JsVal::Str(s) => self.invoke_string_method(&s, method, &args),
            JsVal::Array(arr) => self.invoke_array_method(arr, method, args),
            JsVal::Bytes(bv) => self.invoke_bytes_method(&bv, method, &args),
            JsVal::TextDecoder if method == "decode" => {
                let Some(JsVal::Bytes(bv)) = args.first() else {
                    return Err(Control::Abort);
                };
                let data = bv.buf.borrow();
                let end = bv.byte_offset.saturating_add(bv.byte_len).min(data.len());
                if bv.byte_offset > end {
                    return Err(Control::Abort);
                }
                let slice = &data[bv.byte_offset..end];
                let decoded = String::from_utf8_lossy(slice).into_owned();
                if decoded.len() > MAX_RESULT_STRING_LEN || !self.track_alloc(decoded.len()) {
                    return Err(Control::Abort);
                }
                Ok(JsVal::Str(decoded))
            }
            JsVal::Num(n) => match method {
                "toString" => {
                    let radix = args.first().map_or(10, |v| to_int32(to_number(v)));
                    if radix == 10 || !(2..=36).contains(&radix) {
                        Ok(JsVal::Str(format_js_num(n)))
                    } else if n.is_finite() && n.fract() == 0.0 {
                        Ok(JsVal::Str(format_int_radix(n as i64, radix as u32)))
                    } else {
                        Err(Control::Abort)
                    }
                }
                _ => Err(Control::Abort),
            },
            JsVal::Object(map) => {
                let maybe_fn = map.borrow().get(method).cloned();
                if let Some(f) = maybe_fn {
                    self.invoke_value(f, args)
                } else {
                    Err(Control::Abort)
                }
            }
            _ => Err(Control::Abort),
        }
    }

    fn invoke_string_method(
        &mut self,
        s: &str,
        method: &str,
        args: &[JsVal<'a>],
    ) -> Result<JsVal<'a>, Control<'a>> {
        let units: Vec<u16> = s.encode_utf16().collect();
        let len = units.len() as isize;
        match method {
            "charCodeAt" => {
                let idx = args.first().map_or(0, |v| to_int32(to_number(v)) as isize);
                if idx < 0 || idx >= len {
                    Ok(JsVal::Num(f64::NAN))
                } else {
                    Ok(JsVal::Num(f64::from(units[idx as usize])))
                }
            }
            "codePointAt" => {
                let idx = args.first().map_or(0, |v| to_int32(to_number(v)) as isize);
                if idx < 0 || idx >= len {
                    Ok(JsVal::Undefined)
                } else {
                    Ok(JsVal::Num(f64::from(units[idx as usize])))
                }
            }
            "charAt" => {
                let idx = args.first().map_or(0, |v| to_int32(to_number(v)) as isize);
                if idx < 0 || idx >= len {
                    Ok(JsVal::Str(String::new()))
                } else {
                    let ch = String::from_utf16_lossy(&units[idx as usize..idx as usize + 1]);
                    Ok(JsVal::Str(ch))
                }
            }
            "indexOf" => {
                let needle = args.first().map_or_else(String::new, to_string);
                let from = args
                    .get(1)
                    .map_or(0isize, |v| to_int32(to_number(v)) as isize)
                    .max(0) as usize;
                let needle_units: Vec<u16> = needle.encode_utf16().collect();
                if needle_units.is_empty() {
                    return Ok(JsVal::Num(from.min(units.len()) as f64));
                }
                if from >= units.len() || needle_units.len() > units.len() - from {
                    return Ok(JsVal::Num(-1.0));
                }
                for i in from..=(units.len() - needle_units.len()) {
                    if units[i..i + needle_units.len()] == needle_units[..] {
                        return Ok(JsVal::Num(i as f64));
                    }
                }
                Ok(JsVal::Num(-1.0))
            }
            "lastIndexOf" => {
                let needle = args.first().map_or_else(String::new, to_string);
                let needle_units: Vec<u16> = needle.encode_utf16().collect();
                if needle_units.len() > units.len() {
                    return Ok(JsVal::Num(-1.0));
                }
                for i in (0..=(units.len() - needle_units.len())).rev() {
                    if units[i..i + needle_units.len()] == needle_units[..] {
                        return Ok(JsVal::Num(i as f64));
                    }
                }
                Ok(JsVal::Num(-1.0))
            }
            "slice" => {
                let raw_start = args.first().map_or(0isize, |v| to_int32(to_number(v)) as isize);
                let raw_end = args.get(1).map_or(len, |v| {
                    if matches!(v, JsVal::Undefined) {
                        len
                    } else {
                        to_int32(to_number(v)) as isize
                    }
                });
                let start = if raw_start < 0 {
                    (len + raw_start).max(0) as usize
                } else {
                    raw_start.min(len) as usize
                };
                let end = if raw_end < 0 {
                    (len + raw_end).max(0) as usize
                } else {
                    raw_end.min(len) as usize
                };
                if end <= start {
                    Ok(JsVal::Str(String::new()))
                } else {
                    Ok(JsVal::Str(String::from_utf16_lossy(&units[start..end])))
                }
            }
            "substring" => {
                let mut a = args
                    .first()
                    .map_or(0isize, |v| to_int32(to_number(v)) as isize)
                    .clamp(0, len) as usize;
                let mut b = args
                    .get(1)
                    .map_or(len, |v| {
                        if matches!(v, JsVal::Undefined) {
                            len
                        } else {
                            to_int32(to_number(v)) as isize
                        }
                    })
                    .clamp(0, len) as usize;
                if a > b {
                    std::mem::swap(&mut a, &mut b);
                }
                Ok(JsVal::Str(String::from_utf16_lossy(&units[a..b])))
            }
            "substr" => {
                let raw_start = args.first().map_or(0isize, |v| to_int32(to_number(v)) as isize);
                let start = if raw_start < 0 {
                    (len + raw_start).max(0) as usize
                } else {
                    raw_start.min(len) as usize
                };
                let count = args
                    .get(1)
                    .map_or(units.len() - start, |v| {
                        if matches!(v, JsVal::Undefined) {
                            units.len() - start
                        } else {
                            to_int32(to_number(v)).max(0) as usize
                        }
                    })
                    .min(units.len() - start);
                Ok(JsVal::Str(String::from_utf16_lossy(
                    &units[start..start + count],
                )))
            }
            "split" => {
                let sep = match args.first() {
                    None | Some(JsVal::Undefined) => {
                        return Ok(JsVal::Array(Rc::new(RefCell::new(vec![JsVal::Str(
                            s.to_owned(),
                        )]))));
                    }
                    Some(v) => to_string(v),
                };
                let parts: Vec<JsVal<'a>> = if sep.is_empty() {
                    s.chars().map(|c| JsVal::Str(c.to_string())).collect()
                } else {
                    s.split(&sep).map(|p| JsVal::Str(p.to_owned())).collect()
                };
                if parts.len() > MAX_ARRAY_LEN || !self.track_alloc(parts.len().saturating_mul(16)) {
                    return Err(Control::Abort);
                }
                Ok(JsVal::Array(Rc::new(RefCell::new(parts))))
            }
            "replace" => {
                let pat = args.first().map_or_else(String::new, to_string);
                let rep = args.get(1).map_or_else(String::new, to_string);
                let out = s.replacen(&pat, &rep, 1);
                Ok(JsVal::Str(out))
            }
            "replaceAll" => {
                let pat = args.first().map_or_else(String::new, to_string);
                let rep = args.get(1).map_or_else(String::new, to_string);
                let out = s.replace(&pat, &rep);
                Ok(JsVal::Str(out))
            }
            "toLowerCase" => Ok(JsVal::Str(s.to_lowercase())),
            "toUpperCase" => Ok(JsVal::Str(s.to_uppercase())),
            "trim" => Ok(JsVal::Str(s.trim().to_owned())),
            "startsWith" => {
                let pat = args.first().map_or_else(String::new, to_string);
                Ok(JsVal::Bool(s.starts_with(&pat)))
            }
            "endsWith" => {
                let pat = args.first().map_or_else(String::new, to_string);
                Ok(JsVal::Bool(s.ends_with(&pat)))
            }
            "includes" => {
                let pat = args.first().map_or_else(String::new, to_string);
                Ok(JsVal::Bool(s.contains(&pat)))
            }
            "concat" => {
                let mut out = s.to_owned();
                for a in args {
                    out.push_str(&to_string(a));
                    if out.len() > MAX_RESULT_STRING_LEN {
                        return Err(Control::Abort);
                    }
                }
                Ok(JsVal::Str(out))
            }
            _ => Err(Control::Abort),
        }
    }

    fn invoke_array_method(
        &mut self,
        arr: Rc<RefCell<Vec<JsVal<'a>>>>,
        method: &str,
        args: Vec<JsVal<'a>>,
    ) -> Result<JsVal<'a>, Control<'a>> {
        match method {
            "push" => {
                let mut b = arr.borrow_mut();
                if b.len().saturating_add(args.len()) > MAX_ARRAY_LEN {
                    return Err(Control::Abort);
                }
                b.extend(args);
                Ok(JsVal::Num(b.len() as f64))
            }
            "pop" => Ok(arr.borrow_mut().pop().unwrap_or(JsVal::Undefined)),
            "shift" => {
                let mut b = arr.borrow_mut();
                if b.is_empty() {
                    Ok(JsVal::Undefined)
                } else {
                    Ok(b.remove(0))
                }
            }
            "unshift" => {
                let mut b = arr.borrow_mut();
                if b.len().saturating_add(args.len()) > MAX_ARRAY_LEN {
                    return Err(Control::Abort);
                }
                for (i, v) in args.into_iter().enumerate() {
                    b.insert(i, v);
                }
                Ok(JsVal::Num(b.len() as f64))
            }
            "reverse" => {
                arr.borrow_mut().reverse();
                Ok(JsVal::Array(arr))
            }
            "join" => {
                let sep = match args.first() {
                    None | Some(JsVal::Undefined) => ",".to_owned(),
                    Some(v) => to_string(v),
                };
                let b = arr.borrow();
                let mut out = String::new();
                for (i, el) in b.iter().enumerate() {
                    if i > 0 {
                        out.push_str(&sep);
                    }
                    if !matches!(el, JsVal::Null | JsVal::Undefined) {
                        out.push_str(&to_string(el));
                    }
                    if out.len() > MAX_RESULT_STRING_LEN {
                        return Err(Control::Abort);
                    }
                }
                Ok(JsVal::Str(out))
            }
            "slice" => {
                let b = arr.borrow();
                let len = b.len() as isize;
                let raw_s = args.first().map_or(0isize, |v| to_int32(to_number(v)) as isize);
                let raw_e = args.get(1).map_or(len, |v| {
                    if matches!(v, JsVal::Undefined) {
                        len
                    } else {
                        to_int32(to_number(v)) as isize
                    }
                });
                let start = if raw_s < 0 { (len + raw_s).max(0) as usize } else { raw_s.min(len) as usize };
                let end = if raw_e < 0 { (len + raw_e).max(0) as usize } else { raw_e.min(len) as usize };
                let sliced = if end <= start { Vec::new() } else { b[start..end].to_vec() };
                Ok(JsVal::Array(Rc::new(RefCell::new(sliced))))
            }
            "splice" => {
                let mut b = arr.borrow_mut();
                let len = b.len() as isize;
                let raw_s = args.first().map_or(0isize, |v| to_int32(to_number(v)) as isize);
                let start = if raw_s < 0 { (len + raw_s).max(0) as usize } else { raw_s.min(len) as usize };
                let del_count = args
                    .get(1)
                    .map_or(b.len() - start, |v| to_int32(to_number(v)).max(0) as usize)
                    .min(b.len() - start);
                let insert_items = if args.len() > 2 { args[2..].to_vec() } else { Vec::new() };
                let removed: Vec<JsVal<'a>> = b.splice(start..start + del_count, insert_items).collect();
                Ok(JsVal::Array(Rc::new(RefCell::new(removed))))
            }
            "concat" => {
                let mut out = arr.borrow().clone();
                for a in args {
                    match a {
                        JsVal::Array(other) => out.extend(other.borrow().iter().cloned()),
                        val => out.push(val),
                    }
                    if out.len() > MAX_ARRAY_LEN {
                        return Err(Control::Abort);
                    }
                }
                Ok(JsVal::Array(Rc::new(RefCell::new(out))))
            }
            "indexOf" => {
                let target = args.first().cloned().unwrap_or(JsVal::Undefined);
                let from = args
                    .get(1)
                    .map_or(0isize, |v| to_int32(to_number(v)) as isize)
                    .max(0) as usize;
                let b = arr.borrow();
                for (i, el) in b.iter().enumerate().skip(from) {
                    if strict_eq(el, &target) {
                        return Ok(JsVal::Num(i as f64));
                    }
                }
                Ok(JsVal::Num(-1.0))
            }
            "map" => {
                let Some(cb) = args.first().cloned() else {
                    return Err(Control::Abort);
                };
                let items = arr.borrow().clone();
                let mut out = Vec::with_capacity(items.len());
                for (i, item) in items.into_iter().enumerate() {
                    let mapped = self.invoke_value(
                        cb.clone(),
                        vec![item, JsVal::Num(i as f64), JsVal::Array(Rc::clone(&arr))],
                    )?;
                    out.push(mapped);
                }
                Ok(JsVal::Array(Rc::new(RefCell::new(out))))
            }
            "forEach" => {
                let Some(cb) = args.first().cloned() else {
                    return Err(Control::Abort);
                };
                let items = arr.borrow().clone();
                for (i, item) in items.into_iter().enumerate() {
                    let _ = self.invoke_value(
                        cb.clone(),
                        vec![item, JsVal::Num(i as f64), JsVal::Array(Rc::clone(&arr))],
                    )?;
                }
                Ok(JsVal::Undefined)
            }
            _ => Err(Control::Abort),
        }
    }

    fn invoke_bytes_method(
        &mut self,
        bv: &ByteView,
        method: &str,
        args: &[JsVal<'a>],
    ) -> Result<JsVal<'a>, Control<'a>> {
        let len = bv.length() as isize;
        match method {
            "subarray" | "slice" => {
                let raw_s = args.first().map_or(0isize, |v| to_int32(to_number(v)) as isize);
                let raw_e = args.get(1).map_or(len, |v| {
                    if matches!(v, JsVal::Undefined) {
                        len
                    } else {
                        to_int32(to_number(v)) as isize
                    }
                });
                let start = if raw_s < 0 { (len + raw_s).max(0) as usize } else { raw_s.min(len) as usize };
                let end = if raw_e < 0 { (len + raw_e).max(0) as usize } else { raw_e.min(len) as usize };
                let esz = bv.elem_size();
                let byte_start = bv.byte_offset.saturating_add(start.saturating_mul(esz));
                let byte_len = end.saturating_sub(start).saturating_mul(esz);
                if method == "subarray" {
                    Ok(JsVal::Bytes(ByteView {
                        kind: bv.kind,
                        buf: Rc::clone(&bv.buf),
                        byte_offset: byte_start,
                        byte_len,
                    }))
                } else {
                    let data = bv.buf.borrow();
                    let clamped_end = byte_start.saturating_add(byte_len).min(data.len());
                    let copy = if byte_start <= clamped_end {
                        data[byte_start..clamped_end].to_vec()
                    } else {
                        Vec::new()
                    };
                    let copy_len = copy.len();
                    Ok(JsVal::Bytes(ByteView {
                        kind: bv.kind,
                        buf: Rc::new(RefCell::new(copy)),
                        byte_offset: 0,
                        byte_len: copy_len,
                    }))
                }
            }
            "getUint8" | "getInt8" | "getUint16" | "getInt16" | "getUint32" | "getInt32" => {
                let rel = args.first().map_or(0, |v| to_uint32(to_number(v)) as usize);
                let little = args.get(1).is_some_and(to_bool);
                let off = bv.byte_offset.checked_add(rel).ok_or(Control::Abort)?;
                let data = bv.buf.borrow();
                let limit = bv.byte_offset.saturating_add(bv.byte_len).min(data.len());
                match method {
                    "getUint8" if off < limit => Ok(JsVal::Num(f64::from(data[off]))),
                    "getInt8" if off < limit => Ok(JsVal::Num(f64::from(data[off] as i8))),
                    "getUint16" if off + 2 <= limit => {
                        let b = [data[off], data[off + 1]];
                        let v = if little { u16::from_le_bytes(b) } else { u16::from_be_bytes(b) };
                        Ok(JsVal::Num(f64::from(v)))
                    }
                    "getInt16" if off + 2 <= limit => {
                        let b = [data[off], data[off + 1]];
                        let v = if little { i16::from_le_bytes(b) } else { i16::from_be_bytes(b) };
                        Ok(JsVal::Num(f64::from(v)))
                    }
                    "getUint32" if off + 4 <= limit => {
                        let b = [data[off], data[off + 1], data[off + 2], data[off + 3]];
                        let v = if little { u32::from_le_bytes(b) } else { u32::from_be_bytes(b) };
                        Ok(JsVal::Num(f64::from(v)))
                    }
                    "getInt32" if off + 4 <= limit => {
                        let b = [data[off], data[off + 1], data[off + 2], data[off + 3]];
                        let v = if little { i32::from_le_bytes(b) } else { i32::from_be_bytes(b) };
                        Ok(JsVal::Num(f64::from(v)))
                    }
                    _ => Err(Control::Abort),
                }
            }
            "setUint8" | "setUint16" | "setUint32" => {
                let rel = args.first().map_or(0, |v| to_uint32(to_number(v)) as usize);
                let raw = args.get(1).map_or(0, |v| to_uint32(to_number(v)));
                let little = args.get(2).is_some_and(to_bool);
                let off = bv.byte_offset.checked_add(rel).ok_or(Control::Abort)?;
                let mut data = bv.buf.borrow_mut();
                let limit = bv.byte_offset.saturating_add(bv.byte_len).min(data.len());
                match method {
                    "setUint8" if off < limit => {
                        data[off] = (raw & 0xff) as u8;
                        Ok(JsVal::Undefined)
                    }
                    "setUint16" if off + 2 <= limit => {
                        let b = if little { (raw as u16).to_le_bytes() } else { (raw as u16).to_be_bytes() };
                        data[off..off + 2].copy_from_slice(&b);
                        Ok(JsVal::Undefined)
                    }
                    "setUint32" if off + 4 <= limit => {
                        let b = if little { raw.to_le_bytes() } else { raw.to_be_bytes() };
                        data[off..off + 4].copy_from_slice(&b);
                        Ok(JsVal::Undefined)
                    }
                    _ => Err(Control::Abort),
                }
            }
            _ => Err(Control::Abort),
        }
    }
}

// ---------------------------------------------------------------------------
// JS Numeric, Conversion & Codec Helpers
// ---------------------------------------------------------------------------

fn to_bool(v: &JsVal<'_>) -> bool {
    match v {
        JsVal::Undefined | JsVal::Null => false,
        JsVal::Bool(b) => *b,
        JsVal::Num(n) => *n != 0.0 && !n.is_nan(),
        JsVal::Str(s) => !s.is_empty(),
        JsVal::Array(_)
        | JsVal::Object(_)
        | JsVal::Bytes(_)
        | JsVal::TextDecoder
        | JsVal::Closure(_)
        | JsVal::Builtin(_) => true,
    }
}

fn to_number(v: &JsVal<'_>) -> f64 {
    match v {
        JsVal::Undefined => f64::NAN,
        JsVal::Null => 0.0,
        JsVal::Bool(b) => if *b { 1.0 } else { 0.0 },
        JsVal::Num(n) => *n,
        JsVal::Str(s) => {
            let t = s.trim();
            if t.is_empty() {
                0.0
            } else if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
                u64::from_str_radix(hex, 16).map_or(f64::NAN, |u| u as f64)
            } else {
                t.parse::<f64>().unwrap_or(f64::NAN)
            }
        }
        _ => f64::NAN,
    }
}

fn to_int32(n: f64) -> i32 {
    if !n.is_finite() || n == 0.0 {
        return 0;
    }
    let truncated = n.trunc();
    let wrapped = truncated.rem_euclid(4_294_967_296.0) as u32;
    wrapped as i32
}

fn to_uint32(n: f64) -> u32 {
    to_int32(n) as u32
}

fn to_non_neg_index(v: &JsVal<'_>) -> Option<usize> {
    match v {
        JsVal::Num(n) if n.is_finite() && *n >= 0.0 && n.fract() == 0.0 && *n <= (usize::MAX as f64) => {
            Some(*n as usize)
        }
        JsVal::Str(s) => s.parse::<usize>().ok(),
        _ => None,
    }
}

fn format_js_num(n: f64) -> String {
    if n.is_nan() {
        return "NaN".to_owned();
    }
    if n.is_infinite() {
        return if n.is_sign_positive() {
            "Infinity".to_owned()
        } else {
            "-Infinity".to_owned()
        };
    }
    if n == 0.0 {
        return "0".to_owned();
    }
    if n.fract() == 0.0 && n.abs() < 9_007_199_254_740_992.0 {
        (n as i64).to_string()
    } else {
        n.to_string()
    }
}

fn to_string(v: &JsVal<'_>) -> String {
    match v {
        JsVal::Undefined => "undefined".to_owned(),
        JsVal::Null => "null".to_owned(),
        JsVal::Bool(b) => if *b { "true".to_owned() } else { "false".to_owned() },
        JsVal::Num(n) => format_js_num(*n),
        JsVal::Str(s) => s.clone(),
        JsVal::Array(arr) => arr
            .borrow()
            .iter()
            .map(|e| {
                if matches!(e, JsVal::Null | JsVal::Undefined) {
                    String::new()
                } else {
                    to_string(e)
                }
            })
            .collect::<Vec<_>>()
            .join(","),
        JsVal::Closure(c) => c.source_text.clone(),
        _ => "[object Object]".to_owned(),
    }
}

fn strict_eq<'a>(a: &JsVal<'a>, b: &JsVal<'a>) -> bool {
    match (a, b) {
        (JsVal::Undefined, JsVal::Undefined) | (JsVal::Null, JsVal::Null) => true,
        (JsVal::Bool(x), JsVal::Bool(y)) => x == y,
        (JsVal::Num(x), JsVal::Num(y)) => x == y,
        (JsVal::Str(x), JsVal::Str(y)) => x == y,
        (JsVal::Array(x), JsVal::Array(y)) => Rc::ptr_eq(x, y),
        (JsVal::Object(x), JsVal::Object(y)) => Rc::ptr_eq(x, y),
        (JsVal::Closure(x), JsVal::Closure(y)) => Rc::ptr_eq(x, y),
        (JsVal::Builtin(x), JsVal::Builtin(y)) => x == y,
        _ => false,
    }
}

fn loose_eq<'a>(a: &JsVal<'a>, b: &JsVal<'a>) -> bool {
    match (a, b) {
        (JsVal::Null, JsVal::Undefined) | (JsVal::Undefined, JsVal::Null) => true,
        (JsVal::Num(_), JsVal::Str(_)) | (JsVal::Str(_), JsVal::Num(_)) => {
            to_number(a) == to_number(b)
        }
        (JsVal::Bool(_), _) | (_, JsVal::Bool(_)) => to_number(a) == to_number(b),
        _ => strict_eq(a, b),
    }
}

fn js_less_than(a: &JsVal<'_>, b: &JsVal<'_>) -> bool {
    match (a, b) {
        (JsVal::Str(x), JsVal::Str(y)) => x < y,
        _ => to_number(a) < to_number(b),
    }
}

fn js_less_eq(a: &JsVal<'_>, b: &JsVal<'_>) -> bool {
    match (a, b) {
        (JsVal::Str(x), JsVal::Str(y)) => x <= y,
        _ => to_number(a) <= to_number(b),
    }
}

fn invoke_math_method<'a>(method: &str, args: &[JsVal<'a>]) -> Result<JsVal<'a>, Control<'a>> {
    // `Math.random` is strictly excluded from the deterministic pure allowlist.
    if method == "random" {
        return Err(Control::Abort);
    }
    let n0 = args.first().map_or(f64::NAN, to_number);
    let n1 = args.get(1).map_or(f64::NAN, to_number);
    let val = match method {
        "floor" => n0.floor(),
        "ceil" => n0.ceil(),
        "round" => (n0 + 0.5).floor(),
        "trunc" => n0.trunc(),
        "abs" => n0.abs(),
        "sqrt" => n0.sqrt(),
        "pow" => n0.powf(n1),
        "imul" => to_int32(n0).wrapping_mul(to_int32(n1)) as f64,
        "clz32" => to_uint32(n0).leading_zeros() as f64,
        "sign" => {
            if n0.is_nan() || n0 == 0.0 {
                n0
            } else if n0 > 0.0 {
                1.0
            } else {
                -1.0
            }
        }
        "min" => {
            let mut m = f64::INFINITY;
            for a in args {
                let x = to_number(a);
                if x.is_nan() {
                    m = f64::NAN;
                    break;
                }
                if x < m {
                    m = x;
                }
            }
            m
        }
        "max" => {
            let mut m = f64::NEG_INFINITY;
            for a in args {
                let x = to_number(a);
                if x.is_nan() {
                    m = f64::NAN;
                    break;
                }
                if x > m {
                    m = x;
                }
            }
            m
        }
        "sin" => n0.sin(),
        "cos" => n0.cos(),
        "tan" => n0.tan(),
        "log" => n0.ln(),
        "exp" => n0.exp(),
        _ => return Err(Control::Abort),
    };
    Ok(JsVal::Num(val))
}

fn format_int_radix(n: i64, radix: u32) -> String {
    const DIGITS: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    if n == 0 {
        return "0".to_owned();
    }
    let neg = n < 0;
    let mut mag = n.unsigned_abs();
    let r = u64::from(radix);
    let mut buf = Vec::new();
    while mag > 0 {
        buf.push(DIGITS[(mag % r) as usize] as char);
        mag /= r;
    }
    if neg {
        buf.push('-');
    }
    buf.into_iter().rev().collect()
}

fn js_parse_int(s: &str, radix_arg: i32) -> f64 {
    let mut t = s.trim_start();
    let neg = if let Some(rest) = t.strip_prefix('-') {
        t = rest;
        true
    } else if let Some(rest) = t.strip_prefix('+') {
        t = rest;
        false
    } else {
        false
    };
    let radix: u32 = if radix_arg == 0 {
        if let Some(rest) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
            t = rest;
            16
        } else {
            10
        }
    } else if (2..=36).contains(&radix_arg) {
        if radix_arg == 16
            && let Some(rest) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X"))
        {
            t = rest;
        }
        radix_arg as u32
    } else {
        return f64::NAN;
    };
    let mut acc: f64 = 0.0;
    let mut count = 0usize;
    for ch in t.chars() {
        let Some(d) = ch.to_digit(radix) else {
            break;
        };
        acc = acc * f64::from(radix) + f64::from(d);
        count += 1;
    }
    if count == 0 {
        f64::NAN
    } else if neg {
        -acc
    } else {
        acc
    }
}

fn js_parse_float(s: &str) -> f64 {
    let t = s.trim_start();
    let mut end = 0usize;
    for (i, ch) in t.char_indices() {
        if ch.is_ascii_digit() || matches!(ch, '+' | '-' | '.' | 'e' | 'E') {
            end = i + ch.len_utf8();
        } else {
            break;
        }
    }
    while end > 0 {
        if let Ok(v) = t[..end].parse::<f64>() {
            return v;
        }
        end -= 1;
    }
    f64::NAN
}

fn decode_std_base64(input: &str) -> Option<Vec<u8>> {
    const ALPHA: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut lut = [0xffu8; 128];
    for (i, &b) in ALPHA.iter().enumerate() {
        lut[usize::from(b)] = i as u8;
    }
    lut[usize::from(b'-')] = 62;
    lut[usize::from(b'_')] = 63;

    let mut out = Vec::with_capacity((input.len() / 4) * 3);
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for b in input.bytes() {
        if b >= 128 {
            return None;
        }
        let v = lut[usize::from(b)];
        if v == 0xff {
            if b == b'=' {
                break;
            }
            if b.is_ascii_whitespace() {
                continue;
            }
            return None;
        }
        buf = (buf << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

fn encode_std_base64(bytes: &[u8]) -> String {
    const ALPHA: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = chunk.get(1).copied().map_or(0, u32::from);
        let b2 = chunk.get(2).copied().map_or(0, u32::from);
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHA[((n >> 18) & 0x3f) as usize] as char);
        out.push(ALPHA[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(ALPHA[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(ALPHA[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_utf8(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hi = hex_val(*bytes.get(i + 1)?)?;
            let lo = hex_val(*bytes.get(i + 2)?)?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn percent_encode_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')')
        {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn js_unescape(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut units: Vec<u16> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if bytes.get(i + 1) == Some(&b'u')
                && i + 6 <= bytes.len()
                && let (Some(a), Some(b), Some(c), Some(d)) = (
                    hex_val(bytes[i + 2]),
                    hex_val(bytes[i + 3]),
                    hex_val(bytes[i + 4]),
                    hex_val(bytes[i + 5]),
                )
            {
                let v = (u16::from(a) << 12)
                    | (u16::from(b) << 8)
                    | (u16::from(c) << 4)
                    | u16::from(d);
                units.push(v);
                i += 6;
                continue;
            }
            if i + 3 <= bytes.len()
                && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
            {
                units.push(u16::from((hi << 4) | lo));
                i += 3;
                continue;
            }
        }
        units.push(u16::from(bytes[i]));
        i += 1;
    }
    String::from_utf16_lossy(&units)
}

fn js_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for u in input.encode_utf16() {
        if u < 128
            && ((u as u8).is_ascii_alphanumeric()
                || matches!(u as u8, b'@' | b'*' | b'_' | b'+' | b'-' | b'.' | b'/'))
        {
            out.push(u as u8 as char);
        } else if u < 256 {
            out.push_str(&format!("%{u:02X}"));
        } else {
            out.push_str(&format!("%u{u:04X}"));
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Public Hermetic Engine (Discover + Instantiate + Memoized Call Evaluation)
// ---------------------------------------------------------------------------

struct InstantiatedSlice<'a> {
    sandbox: MicroSandbox<'a>,
    fn_name: String,
    decl_spans: Vec<Span>,
}

pub struct HermeticEngine<'a> {
    slices: HashMap<SymbolId, InstantiatedSlice<'a>>,
    memo: HashMap<(SymbolId, String), Option<JsPrimitive>>,
}

impl<'a> HermeticEngine<'a> {
    /// Discover all proven-hermetic decoder functions across `program` (root scope
    /// and outer IIFE scopes), instantiate each slice once under `INIT_FUEL`, and
    /// prepare memoized pure call evaluation.
    pub fn build(
        source: &'a str,
        program: &'a Program<'a>,
        scoping: &Scoping,
        observed_symbols: &HashSet<SymbolId>,
    ) -> Self {
        let mut slices: HashMap<SymbolId, InstantiatedSlice<'a>> = HashMap::new();

        for stmts in collect_slice_statement_lists(program) {
            let reports: Vec<StmtPurityReport> = stmts
                .iter()
                .map(|s| PurityScanner::scan_stmt(scoping, s))
                .collect();

            // Candidate callable symbols taking 1..=4 arguments.
            let mut candidates: Vec<SymbolId> = Vec::new();
            for rep in &reports {
                for (&sym, &param_count) in &rep.callable_params {
                    if (1..=4).contains(&param_count) && !slices.contains_key(&sym) {
                        candidates.push(sym);
                    }
                }
            }

            for fn_sym in candidates {
                let Some(slice_indices) =
                    compute_hermetic_slice_indices(stmts, scoping, fn_sym, observed_symbols)
                else {
                    continue;
                };
                let mut sandbox = MicroSandbox::new(source, INIT_FUEL);
                let global_env = Rc::clone(&sandbox.global_env);
                // Hoist functions/vars across the slice first.
                for &idx in &slice_indices {
                    sandbox.hoist_block(std::slice::from_ref(&stmts[idx]), &global_env);
                }
                let mut init_ok = true;
                for &idx in &slice_indices {
                    let ctrl = sandbox.exec_stmt(&stmts[idx], &global_env);
                    if !matches!(ctrl, Control::None) {
                        init_ok = false;
                        break;
                    }
                }
                if !init_ok {
                    continue;
                }
                let fn_name = scoping.symbol_name(fn_sym).to_owned();
                if env_get(&sandbox.global_env, &fn_name).is_none() {
                    continue;
                }
                let decl_spans: Vec<Span> = slice_indices
                    .iter()
                    .map(|&i| reports[i].decl_span)
                    .collect();
                slices.insert(
                    fn_sym,
                    InstantiatedSlice {
                        sandbox,
                        fn_name,
                        decl_spans,
                    },
                );
            }
        }

        Self {
            slices,
            memo: HashMap::new(),
        }
    }

    #[must_use]
    pub fn contains(&self, sym: SymbolId) -> bool {
        self.slices.contains_key(&sym)
    }

    #[must_use]
    pub fn is_inside_slice_def(&self, sym: SymbolId, span: Span) -> bool {
        self.slices.get(&sym).is_some_and(|slice| {
            slice
                .decl_spans
                .iter()
                .any(|d| span.start >= d.start && span.end <= d.end)
        })
    }

    #[must_use]
    pub fn slice_count(&self) -> usize {
        self.slices.len()
    }

    pub fn eval_call(&mut self, fn_sym: SymbolId, args: &[JsPrimitive]) -> Option<JsPrimitive> {
        let mut key = String::new();
        for (i, a) in args.iter().enumerate() {
            if i > 0 {
                key.push('|');
            }
            key.push_str(&a.cache_key());
        }
        let cache_key = (fn_sym, key);
        if let Some(cached) = self.memo.get(&cache_key) {
            return cached.clone();
        }

        let slice = self.slices.get_mut(&fn_sym)?;
        let callee = env_get(&slice.sandbox.global_env, &slice.fn_name)?;
        let js_args: Vec<JsVal<'a>> = args
            .iter()
            .map(|p| match p {
                JsPrimitive::Str(s) => JsVal::Str(s.clone()),
                JsPrimitive::Num(n) => JsVal::Num(*n),
                JsPrimitive::Bool(b) => JsVal::Bool(*b),
                JsPrimitive::Null => JsVal::Null,
            })
            .collect();

        slice.sandbox.fuel = CALL_FUEL;
        slice.sandbox.depth = 0;
        let eval_res = slice.sandbox.invoke_value(callee, js_args).ok().and_then(|v| {
            match v {
                JsVal::Str(s) if s.len() <= MAX_RESULT_STRING_LEN => Some(JsPrimitive::Str(s)),
                JsVal::Num(n) if n.is_finite() => Some(JsPrimitive::Num(n)),
                JsVal::Bool(b) => Some(JsPrimitive::Bool(b)),
                _ => None,
            }
        });

        if self.memo.len() < MAX_SANDBOX_CACHE_ENTRIES {
            self.memo.insert(cache_key, eval_res.clone());
        }
        eval_res
    }
}
