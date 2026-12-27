//! Sound JS Expression Tree Folder & Call/Constructor Idiom Recovery (WP3.3).
//!
//! Operates on statement blocks with strict left-to-right ECMAScript effect ordering:
//! - Single-use local temporary folding (`v = rhs; ... v ...`) gated by `can_commute_across`
//! - Indirect-call `this` preservation (`m = obj.getX; m()` -> `(0, obj.getX)()`)
//! - `new` operator member-of-call precedence guard (`new (getNs("WebAssembly").Module)(bytes)`)
//! - Safe `.apply` unpacking (`arr = []; arr.push(a); arr.push(b); fn.apply(recv, arr)`)
//! - Exception-preserving dead-store elimination (`dead = null[0];` -> `null[0];`)

use std::collections::{HashMap, HashSet};

use oxc_allocator::Allocator;
use oxc_ast::ast::{
    ArrayExpressionElement, ArrowFunctionBody, ArrowFunctionExpression, AssignmentTarget,
    BlockStatement, CallExpression, Expression, Function, Statement,
};
use oxc_ast_visit::{Visit, walk};
use oxc_semantic::{ScopeId, Scoping, SemanticBuilder, SymbolId};
use oxc_span::{GetSpan, Span};
use oxc_syntax::scope::ScopeFlags;

use crate::facts::{analyze_functions_and_self_reflection, resolve_ident_symbol, safe_slice, unwrap_parens};
use crate::ir::effect::{
    EffectKind, ExprAccess, can_commute_across, classify_expr, classify_stmt,
    collect_captured_symbols, compute_stmt_prefix_before_span, sym_is_local_to_fn,
};
use crate::parse_js_auto;
use crate::types::TransformStats;

const MAX_TREE_FOLD_PASSES: usize = 12;

#[derive(Debug, Clone)]
struct TextPatch {
    start: usize,
    end: usize,
    replacement: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SubContext {
    CallCallee,
    NewCallee,
    MemberObject,
    ReturnOrInitOrArg,
    General,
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
            for anc in scoping.scope_ancestors(scope_id) {
                tainted.insert(anc);
            }
            if flags.is_with() {
                with_scopes.push(scope_id);
            }
        }
    }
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

/// Returns `true` if `expr` contains any `CallExpression` (directly or nested inside member chains).
/// Used to enforce the `new (Callee)(args)` precedence guard.
#[must_use]
pub fn expr_contains_call(expr: &Expression<'_>) -> bool {
    struct CallFinder {
        found: bool,
    }
    impl<'a> Visit<'a> for CallFinder {
        fn visit_call_expression(&mut self, _call: &CallExpression<'a>) {
            self.found = true;
        }
    }
    let mut finder = CallFinder { found: false };
    finder.visit_expression(expr);
    finder.found
}

fn is_member_expr(expr: &Expression<'_>) -> bool {
    matches!(
        unwrap_parens(expr),
        Expression::StaticMemberExpression(_) | Expression::ComputedMemberExpression(_)
    )
}

fn is_atomic_expr(expr: &Expression<'_>) -> bool {
    matches!(
        expr,
        Expression::Identifier(_)
            | Expression::BooleanLiteral(_)
            | Expression::NullLiteral(_)
            | Expression::NumericLiteral(_)
            | Expression::StringLiteral(_)
            | Expression::BigIntLiteral(_)
            | Expression::RegExpLiteral(_)
            | Expression::ThisExpression(_)
            | Expression::ArrayExpression(_)
            | Expression::CallExpression(_)
            | Expression::StaticMemberExpression(_)
            | Expression::ComputedMemberExpression(_)
            | Expression::ParenthesizedExpression(_)
    )
}

fn format_substituted_expr(rhs_src: &str, rhs_expr: &Expression<'_>, ctx: SubContext) -> String {
    let trimmed = rhs_src.trim();
    match ctx {
        SubContext::CallCallee => {
            // Preserve indirect-call `this` binding (`m = obj.getX; m()` -> `(0, obj.getX)()`).
            if is_member_expr(rhs_expr) {
                format!("(0, {trimmed})")
            } else if matches!(
                rhs_expr,
                Expression::Identifier(_)
                    | Expression::CallExpression(_)
                    | Expression::ParenthesizedExpression(_)
            ) {
                trimmed.to_owned()
            } else {
                format!("({trimmed})")
            }
        }
        SubContext::NewCallee => {
            // Guard `new` precedence whenever callee contains any nested CallExpression.
            if expr_contains_call(rhs_expr) {
                format!("({trimmed})")
            } else if matches!(
                rhs_expr,
                Expression::Identifier(_)
                    | Expression::StaticMemberExpression(_)
                    | Expression::ComputedMemberExpression(_)
                    | Expression::ParenthesizedExpression(_)
            ) {
                trimmed.to_owned()
            } else {
                format!("({trimmed})")
            }
        }
        SubContext::MemberObject => {
            if matches!(
                rhs_expr,
                Expression::Identifier(_)
                    | Expression::ThisExpression(_)
                    | Expression::StaticMemberExpression(_)
                    | Expression::ComputedMemberExpression(_)
                    | Expression::CallExpression(_)
                    | Expression::ArrayExpression(_)
                    | Expression::StringLiteral(_)
                    | Expression::ParenthesizedExpression(_)
            ) {
                trimmed.to_owned()
            } else {
                format!("({trimmed})")
            }
        }
        SubContext::ReturnOrInitOrArg => {
            if matches!(unwrap_parens(rhs_expr), Expression::SequenceExpression(_)) {
                format!("({trimmed})")
            } else {
                trimmed.to_owned()
            }
        }
        SubContext::General => {
            if is_atomic_expr(rhs_expr) {
                trimmed.to_owned()
            } else {
                format!("({trimmed})")
            }
        }
    }
}

/// Determine the syntactic context of `target_span` inside `stmt`.
fn find_sub_context(stmt: &Statement<'_>, target_span: Span) -> SubContext {
    struct CtxFinder {
        target: Span,
        ctx: SubContext,
    }
    impl<'a> Visit<'a> for CtxFinder {
        fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
            if unwrap_parens(&call.callee).span() == self.target {
                self.ctx = SubContext::CallCallee;
                return;
            }
            for arg in &call.arguments {
                if let Some(e) = arg.as_expression()
                    && e.span() == self.target
                {
                    self.ctx = SubContext::ReturnOrInitOrArg;
                    return;
                }
            }
            walk::walk_call_expression(self, call);
        }

        fn visit_new_expression(&mut self, new_e: &oxc_ast::ast::NewExpression<'a>) {
            if unwrap_parens(&new_e.callee).span() == self.target {
                self.ctx = SubContext::NewCallee;
                return;
            }
            for arg in &new_e.arguments {
                if let Some(e) = arg.as_expression()
                    && e.span() == self.target
                {
                    self.ctx = SubContext::ReturnOrInitOrArg;
                    return;
                }
            }
            walk::walk_new_expression(self, new_e);
        }

        fn visit_static_member_expression(
            &mut self,
            stat: &oxc_ast::ast::StaticMemberExpression<'a>,
        ) {
            if stat.object.span() == self.target {
                self.ctx = SubContext::MemberObject;
                return;
            }
            walk::walk_static_member_expression(self, stat);
        }

        fn visit_computed_member_expression(
            &mut self,
            comp: &oxc_ast::ast::ComputedMemberExpression<'a>,
        ) {
            if comp.object.span() == self.target {
                self.ctx = SubContext::MemberObject;
                return;
            }
            if comp.expression.span() == self.target {
                self.ctx = SubContext::ReturnOrInitOrArg;
                return;
            }
            walk::walk_computed_member_expression(self, comp);
        }

        fn visit_return_statement(&mut self, ret: &oxc_ast::ast::ReturnStatement<'a>) {
            if ret.argument.as_ref().is_some_and(|e| e.span() == self.target) {
                self.ctx = SubContext::ReturnOrInitOrArg;
                return;
            }
            walk::walk_return_statement(self, ret);
        }

        fn visit_variable_declarator(&mut self, decl: &oxc_ast::ast::VariableDeclarator<'a>) {
            if decl.init.as_ref().is_some_and(|e| e.span() == self.target) {
                self.ctx = SubContext::ReturnOrInitOrArg;
                return;
            }
            walk::walk_variable_declarator(self, decl);
        }

        fn visit_assignment_expression(&mut self, assign: &oxc_ast::ast::AssignmentExpression<'a>) {
            if assign.right.span() == self.target && assign.operator.as_str() == "=" {
                self.ctx = SubContext::ReturnOrInitOrArg;
                return;
            }
            walk::walk_assignment_expression(self, assign);
        }

        fn visit_array_expression(&mut self, arr: &oxc_ast::ast::ArrayExpression<'a>) {
            for elem in &arr.elements {
                if let Some(e) = elem.as_expression()
                    && e.span() == self.target
                {
                    self.ctx = SubContext::ReturnOrInitOrArg;
                    return;
                }
            }
            walk::walk_array_expression(self, arr);
        }
    }

    let mut f = CtxFinder {
        target: target_span,
        ctx: SubContext::General,
    };
    f.visit_statement(stmt);
    f.ctx
}

#[derive(Clone, Copy)]
enum DefKind {
    VarDecl,
    AssignStmt,
}

struct SimpleDef<'a> {
    sym: SymbolId,
    kind: DefKind,
    rhs: &'a Expression<'a>,
    stmt_span: Span,
}

fn extract_simple_def<'a>(stmt: &'a Statement<'a>, scoping: &Scoping) -> Option<SimpleDef<'a>> {
    match stmt {
        Statement::VariableDeclaration(vdecl) if vdecl.declarations.len() == 1 => {
            let decl = &vdecl.declarations[0];
            let id = decl.id.get_binding_identifier()?;
            let sym = id.symbol_id.get()?;
            let rhs = decl.init.as_ref()?;
            Some(SimpleDef {
                sym,
                kind: DefKind::VarDecl,
                rhs,
                stmt_span: vdecl.span,
            })
        }
        Statement::ExpressionStatement(es) => {
            let Expression::AssignmentExpression(assign) = unwrap_parens(&es.expression) else {
                return None;
            };
            if assign.operator.as_str() != "=" {
                return None;
            }
            let AssignmentTarget::AssignmentTargetIdentifier(id) = &assign.left else {
                return None;
            };
            let sym = resolve_ident_symbol(scoping, id)?;
            Some(SimpleDef {
                sym,
                kind: DefKind::AssignStmt,
                rhs: &assign.right,
                stmt_span: es.span,
            })
        }
        _ => None,
    }
}

fn find_read_spans_in_stmt(stmt: &Statement<'_>, scoping: &Scoping, sym: SymbolId) -> Vec<Span> {
    struct ReadFinder<'sc> {
        scoping: &'sc Scoping,
        sym: SymbolId,
        spans: Vec<Span>,
    }
    impl<'a> Visit<'a> for ReadFinder<'_> {
        fn visit_identifier_reference(&mut self, id: &oxc_ast::ast::IdentifierReference<'a>) {
            if let Some(ref_id) = id.reference_id.get() {
                let r = self.scoping.get_reference(ref_id);
                if r.is_read() && r.symbol_id() == Some(self.sym) {
                    self.spans.push(id.span);
                }
            }
            walk::walk_identifier_reference(self, id);
        }
    }
    let mut f = ReadFinder {
        scoping,
        sym,
        spans: Vec::new(),
    };
    f.visit_statement(stmt);
    f.spans
}

fn is_plain_push_stmt<'a>(
    stmt: &'a Statement<'a>,
    scoping: &Scoping,
    arr_sym: SymbolId,
) -> Option<Vec<&'a Expression<'a>>> {
    let Statement::ExpressionStatement(es) = stmt else {
        return None;
    };
    let Expression::CallExpression(call) = unwrap_parens(&es.expression) else {
        return None;
    };
    if call.optional || call.arguments.is_empty() {
        return None;
    }
    let Expression::StaticMemberExpression(stat) = unwrap_parens(&call.callee) else {
        return None;
    };
    if stat.optional || stat.property.name.as_str() != "push" {
        return None;
    }
    let Expression::Identifier(obj_id) = unwrap_parens(&stat.object) else {
        return None;
    };
    if resolve_ident_symbol(scoping, obj_id) != Some(arr_sym) {
        return None;
    }
    let mut args = Vec::with_capacity(call.arguments.len());
    for arg in &call.arguments {
        let e = arg.as_expression()?;
        // Do not collapse if the pushed argument itself reads or mutates `arr_sym`.
        let acc = classify_expr(e, scoping, None, &HashSet::new());
        if acc.reads.contains(&arr_sym) || acc.writes.contains(&arr_sym) {
            return None;
        }
        args.push(e);
    }
    Some(args)
}

fn extract_dense_array_args<'a>(expr: &'a Expression<'a>) -> Option<Vec<&'a Expression<'a>>> {
    let Expression::ArrayExpression(arr) = unwrap_parens(expr) else {
        return None;
    };
    let mut items = Vec::with_capacity(arr.elements.len());
    for elem in &arr.elements {
        match elem {
            ArrayExpressionElement::SpreadElement(_) | ArrayExpressionElement::Elision(_) => {
                return None;
            }
            other => {
                items.push(other.as_expression()?);
            }
        }
    }
    Some(items)
}

fn same_pure_receiver(
    a: &Expression<'_>,
    b: &Expression<'_>,
    scoping: &Scoping,
    fn_scope: Option<ScopeId>,
    captured_syms: &HashSet<SymbolId>,
) -> bool {
    match (unwrap_parens(a), unwrap_parens(b)) {
        (Expression::ThisExpression(_), Expression::ThisExpression(_)) => true,
        (Expression::Identifier(id1), Expression::Identifier(id2)) => {
            if let (Some(s1), Some(s2)) = (
                resolve_ident_symbol(scoping, id1),
                resolve_ident_symbol(scoping, id2),
            ) {
                s1 == s2 && sym_is_local_to_fn(scoping, s1, fn_scope) && !captured_syms.contains(&s1)
            } else {
                false
            }
        }
        _ => false,
    }
}

fn is_null_or_undefined(expr: &Expression<'_>, scoping: &Scoping) -> bool {
    match unwrap_parens(expr) {
        Expression::NullLiteral(_) => true,
        Expression::Identifier(id) => {
            id.name.as_str() == "undefined" && resolve_ident_symbol(scoping, id).is_none()
        }
        Expression::UnaryExpression(u) if u.operator.as_str() == "void" => {
            matches!(unwrap_parens(&u.argument), Expression::NumericLiteral(_))
        }
        _ => false,
    }
}

fn format_expr_stmt(rhs_src: &str, rhs_expr: &Expression<'_>) -> String {
    let trimmed = rhs_src.trim();
    let needs_parens = matches!(
        rhs_expr,
        Expression::ObjectExpression(_)
            | Expression::FunctionExpression(_)
            | Expression::ClassExpression(_)
    ) || trimmed.starts_with('{')
        || trimmed.starts_with("function");
    if needs_parens {
        format!("({trimmed});")
    } else {
        format!("{trimmed};")
    }
}

struct BlockFolder<'src, 'sc> {
    source: &'src str,
    scoping: &'sc Scoping,
    tainted_scopes: HashSet<ScopeId>,
    protected_spans: &'sc [Span],
    fn_scope_stack: Vec<(ScopeId, HashSet<SymbolId>)>,
    patches: Vec<TextPatch>,
}

impl<'src, 'sc> BlockFolder<'src, 'sc> {
    fn current_fn_ctx(&self) -> (Option<ScopeId>, Option<&HashSet<SymbolId>>) {
        match self.fn_scope_stack.last() {
            Some((sid, cap)) => (Some(*sid), Some(cap)),
            None => (None, None),
        }
    }

    fn is_protected(&self, span: Span) -> bool {
        span_overlaps_any(span, self.protected_spans)
    }

    fn process_stmt_list(&mut self, stmts: &[Statement<'_>]) {
        if stmts.is_empty() {
            return;
        }
        let (fn_scope, captured_opt) = self.current_fn_ctx();
        let empty_cap = HashSet::new();
        let captured = captured_opt.unwrap_or(&empty_cap);

        // Only fold inside function bodies (never top-level script globals that external code may read).
        let Some(active_fn_scope) = fn_scope else {
            return;
        };
        if self.tainted_scopes.contains(&active_fn_scope) {
            return;
        }

        // 1. Contiguous `arr = []; arr.push(a0); arr.push(a1);` -> `arr = [a0, a1];`
        let mut idx = 0usize;
        while idx < stmts.len() {
            if let Some(def) = extract_simple_def(&stmts[idx], self.scoping)
                && !self.is_protected(def.stmt_span)
                && sym_is_local_to_fn(self.scoping, def.sym, Some(active_fn_scope))
                && !captured.contains(&def.sym)
                && let Expression::ArrayExpression(arr) = unwrap_parens(def.rhs)
                && arr.elements.is_empty()
            {
                let mut pushed_args: Vec<String> = Vec::new();
                let mut end_idx = idx;
                while end_idx + 1 < stmts.len() {
                    if self.is_protected(stmts[end_idx + 1].span()) {
                        break;
                    }
                    if let Some(args) = is_plain_push_stmt(&stmts[end_idx + 1], self.scoping, def.sym)
                    {
                        for a in args {
                            pushed_args.push(safe_slice(self.source, a.span()).trim().to_owned());
                        }
                        end_idx += 1;
                    } else {
                        break;
                    }
                }
                if end_idx > idx {
                    let prefix = safe_slice(
                        self.source,
                        Span::new(def.stmt_span.start, def.rhs.span().start),
                    );
                    let replacement = format!("{prefix}[{}];", pushed_args.join(", "));
                    self.patches.push(TextPatch {
                        start: def.stmt_span.start as usize,
                        end: stmts[end_idx].span().end as usize,
                        replacement,
                    });
                    // Emit one structural patch per pass in this block to avoid overlapping edits.
                    return;
                }
            }
            idx += 1;
        }

        // Pre-classify each statement in this block for exact commutation checks.
        let stmt_accesses: Vec<ExprAccess> = stmts
            .iter()
            .map(|s| classify_stmt(s, self.scoping, Some(active_fn_scope), captured))
            .collect();

        // Pre-count references per symbol across the entire program for exact liveness.
        let mut sym_ref_counts: HashMap<SymbolId, (usize, usize)> = HashMap::new();
        for (i, stmt) in stmts.iter().enumerate() {
            if let Some(def) = extract_simple_def(stmt, self.scoping) {
                if self.is_protected(def.stmt_span) {
                    continue;
                }
                if !sym_is_local_to_fn(self.scoping, def.sym, Some(active_fn_scope))
                    || captured.contains(&def.sym)
                {
                    continue;
                }
                let sym_scope = self.scoping.symbol_scope_id(def.sym);
                if self.tainted_scopes.contains(&sym_scope) {
                    continue;
                }
                let (read_count, write_count) = *sym_ref_counts.entry(def.sym).or_insert_with(|| {
                    let mut r = 0usize;
                    let mut w = 0usize;
                    for reference in self.scoping.get_resolved_references(def.sym) {
                        if reference.is_read() {
                            r += 1;
                        }
                        if reference.is_write() {
                            w += 1;
                        }
                    }
                    (r, w)
                });

                let def_access = classify_expr(def.rhs, self.scoping, Some(active_fn_scope), captured);

                // 2. Exception-Preserving Dead-Store Elimination (`read_count == 0`).
                let is_const = self.scoping.symbol_flags(def.sym).is_const_variable();
                if read_count == 0 {
                    let safe_to_drop_lhs = match def.kind {
                        DefKind::VarDecl => write_count == 0,
                        // Reassigning a `const` throws `TypeError` at runtime -> never strip LHS.
                        DefKind::AssignStmt => !is_const,
                    };
                    if safe_to_drop_lhs {
                        let replacement = if def_access.effect == EffectKind::Pure {
                            String::new()
                        } else {
                            // Keep side-effecting or exception-throwing RHS verbatim (e.g. `null[0];`).
                            let rhs_src = safe_slice(self.source, def.rhs.span());
                            format_expr_stmt(rhs_src, def.rhs)
                        };
                        self.patches.push(TextPatch {
                            start: def.stmt_span.start as usize,
                            end: def.stmt_span.end as usize,
                            replacement,
                        });
                        return;
                    }
                }

                // 3. Single-Use Sound Left-to-Right Expression Tree Folding.
                // Allow folding when `def` is the sole live definition reaching a single read in `stmts[j]`.
                let is_unique_def = match def.kind {
                    DefKind::VarDecl => read_count == 1 && write_count == 0,
                    DefKind::AssignStmt => !is_const && read_count == 1 && write_count == 1,
                };
                if !is_unique_def {
                    continue;
                }

                // Find the unique statement `j > i` in the SAME block containing the read of `def.sym`.
                let mut target_j: Option<(usize, Span)> = None;
                for (j, target_stmt) in stmts.iter().enumerate().skip(i + 1) {
                    if self.is_protected(target_stmt.span()) {
                        break;
                    }
                    let reads_here = find_read_spans_in_stmt(target_stmt, self.scoping, def.sym);
                    if !reads_here.is_empty() {
                        if reads_here.len() == 1 {
                            target_j = Some((j, reads_here[0]));
                        }
                        break;
                    }
                }
                let Some((j, target_span)) = target_j else {
                    continue;
                };

                // Check commutation across all intervening statements `i+1 .. j`.
                let mut can_move = true;
                for mid in &stmt_accesses[(i + 1)..j] {
                    if !can_commute_across(&def_access, mid) {
                        can_move = false;
                        break;
                    }
                }
                if !can_move {
                    continue;
                }

                // Check strict left-to-right prefix inside `stmts[j]` before `target_span`.
                let prefix_check = compute_stmt_prefix_before_span(
                    &stmts[j],
                    target_span,
                    self.scoping,
                    Some(active_fn_scope),
                    captured,
                );
                if !prefix_check.found {
                    continue;
                }
                if prefix_check.inside_conditional_or_nested && def_access.effect != EffectKind::Pure
                {
                    continue;
                }
                // Never duplicate an allocating literal into a conditional/loop/closure.
                if prefix_check.inside_conditional_or_nested
                    && matches!(
                        unwrap_parens(def.rhs),
                        Expression::ArrayExpression(_)
                            | Expression::ObjectExpression(_)
                            | Expression::FunctionExpression(_)
                            | Expression::ArrowFunctionExpression(_)
                    )
                {
                    continue;
                }
                if !can_commute_across(&def_access, &prefix_check.prefix) {
                    continue;
                }

                let sub_ctx = find_sub_context(&stmts[j], target_span);
                let rhs_src = safe_slice(self.source, def.rhs.span());
                let formatted = format_substituted_expr(rhs_src, def.rhs, sub_ctx);

                // Emit non-overlapping pair: remove `stmts[i]` and substitute at `target_span`.
                self.patches.push(TextPatch {
                    start: def.stmt_span.start as usize,
                    end: def.stmt_span.end as usize,
                    replacement: String::new(),
                });
                self.patches.push(TextPatch {
                    start: target_span.start as usize,
                    end: target_span.end as usize,
                    replacement: formatted,
                });
                return;
            }
        }
    }

    fn try_unpack_apply(&mut self, call: &CallExpression<'_>) {
        if call.optional || call.arguments.len() != 2 || self.is_protected(call.span) {
            return;
        }
        let Expression::StaticMemberExpression(stat) = unwrap_parens(&call.callee) else {
            return;
        };
        if stat.optional || stat.property.name.as_str() != "apply" {
            return;
        }
        let (Some(recv_arg), Some(args_arg)) = (
            call.arguments[0].as_expression(),
            call.arguments[1].as_expression(),
        ) else {
            return;
        };
        let Some(dense_args) = extract_dense_array_args(args_arg) else {
            return;
        };
        let arg_list: String = dense_args
            .iter()
            .map(|e| safe_slice(self.source, e.span()).trim())
            .collect::<Vec<_>>()
            .join(", ");

        let (fn_scope, captured_opt) = self.current_fn_ctx();
        let empty_cap = HashSet::new();
        let captured = captured_opt.unwrap_or(&empty_cap);

        let fn_target = unwrap_parens(&stat.object);
        // Case 1: `fn.apply(null, [a0, a1])` or `fn.apply(undefined, [a0, a1])`
        if is_null_or_undefined(recv_arg, self.scoping) {
            let fn_src = safe_slice(self.source, fn_target.span()).trim();
            let replacement = if matches!(fn_target, Expression::Identifier(_)) {
                format!("{fn_src}({arg_list})")
            } else if is_member_expr(fn_target) {
                format!("(0, {fn_src})({arg_list})")
            } else {
                return;
            };
            self.patches.push(TextPatch {
                start: call.span.start as usize,
                end: call.span.end as usize,
                replacement,
            });
            return;
        }

        // Case 2: `(recv.m).apply(recv, [a0, a1])` -> `recv.m(a0, a1)` (when `recv` is pure local/this)
        let unwrapped_fn = match fn_target {
            Expression::SequenceExpression(seq) if seq.expressions.len() == 2 => {
                unwrap_parens(&seq.expressions[1])
            }
            other => other,
        };
        match unwrapped_fn {
            Expression::StaticMemberExpression(m)
                if !m.optional
                    && same_pure_receiver(&m.object, recv_arg, self.scoping, fn_scope, captured) =>
            {
                let callee_src = safe_slice(self.source, m.span).trim();
                self.patches.push(TextPatch {
                    start: call.span.start as usize,
                    end: call.span.end as usize,
                    replacement: format!("{callee_src}({arg_list})"),
                });
            }
            Expression::ComputedMemberExpression(m)
                if !m.optional
                    && matches!(
                        unwrap_parens(&m.expression),
                        Expression::StringLiteral(_) | Expression::NumericLiteral(_)
                    )
                    && same_pure_receiver(&m.object, recv_arg, self.scoping, fn_scope, captured) =>
            {
                let callee_src = safe_slice(self.source, m.span).trim();
                self.patches.push(TextPatch {
                    start: call.span.start as usize,
                    end: call.span.end as usize,
                    replacement: format!("{callee_src}({arg_list})"),
                });
            }
            _ => {}
        }
    }
}

impl<'a> Visit<'a> for BlockFolder<'_, '_> {
    fn visit_function(&mut self, func: &Function<'a>, flags: ScopeFlags) {
        if self.is_protected(func.span) {
            return;
        }
        let pushed = if let Some(sid) = func.scope_id.get() {
            let cap = collect_captured_symbols(self.scoping, sid);
            self.fn_scope_stack.push((sid, cap));
            true
        } else {
            false
        };
        if let Some(body) = func.body.as_ref() {
            self.process_stmt_list(&body.statements);
        }
        walk::walk_function(self, func, flags);
        if pushed {
            let _ = self.fn_scope_stack.pop();
        }
    }

    fn visit_arrow_function_expression(&mut self, arrow: &ArrowFunctionExpression<'a>) {
        if self.is_protected(arrow.span) {
            return;
        }
        let pushed = if let Some(sid) = arrow.scope_id.get() {
            let cap = collect_captured_symbols(self.scoping, sid);
            self.fn_scope_stack.push((sid, cap));
            true
        } else {
            false
        };
        if let ArrowFunctionBody::FunctionBody(body) = &arrow.body {
            self.process_stmt_list(&body.statements);
        }
        walk::walk_arrow_function_expression(self, arrow);
        if pushed {
            let _ = self.fn_scope_stack.pop();
        }
    }

    fn visit_block_statement(&mut self, block: &BlockStatement<'a>) {
        if !self.is_protected(block.span) {
            self.process_stmt_list(&block.body);
        }
        walk::walk_block_statement(self, block);
    }

    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        self.try_unpack_apply(call);
        walk::walk_call_expression(self, call);
    }
}

fn apply_non_overlapping_patches(source: &str, mut patches: Vec<TextPatch>) -> Option<(String, usize)> {
    if patches.is_empty() {
        return None;
    }
    patches.sort_by_key(|p| (p.start, p.end));
    let mut filtered: Vec<TextPatch> = Vec::with_capacity(patches.len());
    let mut cursor = 0usize;
    for p in patches {
        if p.start < cursor || p.end > source.len() || p.start > p.end {
            continue;
        }
        if !source.is_char_boundary(p.start) || !source.is_char_boundary(p.end) {
            continue;
        }
        cursor = p.end;
        filtered.push(p);
    }
    if filtered.is_empty() {
        return None;
    }

    let count = filtered.len();
    let mut out = String::with_capacity(source.len());
    let mut pos = 0usize;
    for p in filtered {
        out.push_str(&source[pos..p.start]);
        out.push_str(&p.replacement);
        pos = p.end;
    }
    out.push_str(&source[pos..]);
    Some((out, count))
}

/// Run bounded fixed-point sound JS expression tree folding and `.apply`/`new`/DSE passes
/// on `source`, skipping all functions in `protected_fn_ids` (and `SOURCE_TEXT_OBSERVED`).
pub fn fold_expression_trees(
    source: &str,
    protected_fn_ids: &HashSet<u32>,
    stats: &mut TransformStats,
) -> String {
    let mut current = source.to_owned();

    for _ in 0..MAX_TREE_FOLD_PASSES {
        let alloc = Allocator::default();
        let parsed = parse_js_auto(&alloc, &current);
        if !parsed.diagnostics.is_empty() {
            break;
        }
        let sem = SemanticBuilder::new().build(&parsed.program);
        let scoping = sem.semantic.scoping();
        let (indexed_fns, _, _) =
            analyze_functions_and_self_reflection(&parsed.program, scoping, &[]);
        let protected_spans: Vec<Span> = indexed_fns
            .iter()
            .filter(|f| f.source_text_observed || protected_fn_ids.contains(&f.function_id))
            .map(|f| f.span)
            .collect();

        let mut folder = BlockFolder {
            source: &current,
            scoping,
            tainted_scopes: collect_tainted_scopes(scoping),
            protected_spans: &protected_spans,
            fn_scope_stack: Vec::new(),
            patches: Vec::new(),
        };
        folder.visit_program(&parsed.program);

        let Some((candidate, patch_count)) =
            apply_non_overlapping_patches(&current, folder.patches)
        else {
            break;
        };
        if candidate == current {
            break;
        }

        // Fail-closed syntax validation on the transformed source before committing.
        let check_alloc = Allocator::default();
        let check = parse_js_auto(&check_alloc, &candidate);
        if !check.diagnostics.is_empty() {
            break;
        }

        stats.ssa_expressions_folded += patch_count;
        current = candidate;
    }

    current
}
