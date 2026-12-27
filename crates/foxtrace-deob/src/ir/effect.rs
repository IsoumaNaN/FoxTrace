//! ECMAScript effect classification and strict left-to-right commutation rules (WP3.3).
//!
//! Ensures expression folding and dead-store elimination never reorder side effects,
//! never suppress getter / `Proxy` traps, and never drop intentional exception probes
//! such as `null[0]`.

use std::collections::HashSet;

use oxc_ast::ast::{
    ArrayExpressionElement, AssignmentExpression, AssignmentTarget, BinaryExpression,
    ChainElement, Expression, ObjectPropertyKind, SimpleAssignmentTarget, Statement,
    UnaryExpression, UpdateExpression,
};
use oxc_ast_visit::{Visit, walk};
use oxc_semantic::{ScopeId, Scoping, SymbolId};
use oxc_span::{GetSpan, Span};

use crate::facts::{resolve_ident_symbol, resolve_simple_target_symbol, unwrap_parens};

/// Ordered effect lattice for ECMAScript expressions and statements.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum EffectKind {
    /// Literals, non-captured local identifier reads, pure primitive ops, function literals.
    #[default]
    Pure,
    /// Reads of outer closure variables, captured locals, or `typeof undeclaredGlobal`.
    ReadsEnv,
    /// Property reads (`a.b`, `a[k]`), undeclared globals (may throw `ReferenceError`),
    /// `in`, `instanceof`, unknown-type arithmetic/relational ops (`.valueOf()` / `toPrimitive`).
    MayTriggerAccessorOrThrow,
    /// Function calls, `new`, assignments, updates (`++`/`--`), `delete`, `await`, `yield`,
    /// or control-flow transfers (`return`, `throw`, `break`, `continue`).
    MutatesOrCalls,
}

impl EffectKind {
    #[must_use]
    pub fn join(self, other: Self) -> Self {
        self.max(other)
    }

    #[must_use]
    pub const fn is_pure(self) -> bool {
        matches!(self, Self::Pure)
    }
}

/// Summary of an expression's or statement's effects and read/written bound symbols.
#[derive(Debug, Clone, Default)]
pub struct ExprAccess {
    pub effect: EffectKind,
    pub reads: HashSet<SymbolId>,
    pub writes: HashSet<SymbolId>,
    pub reads_env_or_global: bool,
}

impl ExprAccess {
    pub fn merge(&mut self, other: &Self) {
        self.effect = self.effect.join(other.effect);
        self.reads.extend(other.reads.iter().copied());
        self.writes.extend(other.writes.iter().copied());
        self.reads_env_or_global |= other.reads_env_or_global;
    }
}

/// Returns `true` if `sym` is declared inside `fn_scope` (or one of its descendants).
#[must_use]
pub fn sym_is_local_to_fn(scoping: &Scoping, sym: SymbolId, fn_scope: Option<ScopeId>) -> bool {
    let Some(target_fn_scope) = fn_scope else {
        return false;
    };
    let sym_scope = scoping.symbol_scope_id(sym);
    scoping
        .scope_ancestors(sym_scope)
        .any(|anc| anc == target_fn_scope)
}

/// Collect all symbols declared inside `fn_scope` that are referenced from a nested function
/// scope (i.e. closure-captured symbols whose values could be observed or mutated by calls).
#[must_use]
pub fn collect_captured_symbols(scoping: &Scoping, fn_scope: ScopeId) -> HashSet<SymbolId> {
    let mut captured = HashSet::new();
    for sym in scoping.symbol_ids() {
        if !sym_is_local_to_fn(scoping, sym, Some(fn_scope)) {
            continue;
        }
        let sym_scope = scoping.symbol_scope_id(sym);
        for reference in scoping.get_resolved_references(sym) {
            let ref_scope = reference.scope_id();
            // Walk from `ref_scope` up to `sym_scope`; if we cross a nested function boundary,
            // `sym` is captured by an inner closure.
            for anc in scoping.scope_ancestors(ref_scope) {
                if anc == sym_scope || anc == fn_scope {
                    break;
                }
                if scoping.scope_flags(anc).is_function() {
                    captured.insert(sym);
                    break;
                }
            }
        }
    }
    captured
}

fn is_primitive_literal(expr: &Expression<'_>) -> bool {
    matches!(
        unwrap_parens(expr),
        Expression::BooleanLiteral(_)
            | Expression::NullLiteral(_)
            | Expression::NumericLiteral(_)
            | Expression::StringLiteral(_)
    )
}

fn is_immutable_global(name: &str) -> bool {
    matches!(name, "undefined" | "NaN" | "Infinity")
}

/// Classify an ECMAScript expression's `EffectKind` and bound symbol reads/writes.
#[must_use]
pub fn classify_expr(
    expr: &Expression<'_>,
    scoping: &Scoping,
    fn_scope: Option<ScopeId>,
    captured_syms: &HashSet<SymbolId>,
) -> ExprAccess {
    let mut access = ExprAccess::default();
    classify_expr_into(expr, scoping, fn_scope, captured_syms, &mut access);
    access
}

fn classify_expr_into(
    expr: &Expression<'_>,
    scoping: &Scoping,
    fn_scope: Option<ScopeId>,
    captured_syms: &HashSet<SymbolId>,
    out: &mut ExprAccess,
) {
    match expr {
        Expression::BooleanLiteral(_)
        | Expression::NullLiteral(_)
        | Expression::NumericLiteral(_)
        | Expression::StringLiteral(_)
        | Expression::BigIntLiteral(_)
        | Expression::RegExpLiteral(_)
        | Expression::ThisExpression(_)
        | Expression::FunctionExpression(_)
        | Expression::ArrowFunctionExpression(_) => {}

        Expression::ParenthesizedExpression(p) => {
            classify_expr_into(&p.expression, scoping, fn_scope, captured_syms, out);
        }

        Expression::Identifier(id) => {
            if let Some(sym) = resolve_ident_symbol(scoping, id) {
                out.reads.insert(sym);
                if !sym_is_local_to_fn(scoping, sym, fn_scope) || captured_syms.contains(&sym) {
                    out.effect = out.effect.join(EffectKind::ReadsEnv);
                    out.reads_env_or_global = true;
                }
            } else if is_immutable_global(id.name.as_str()) {
                // `undefined`, `NaN`, `Infinity` are non-writable global properties.
            } else {
                // Reading an undeclared global outside `typeof` can throw `ReferenceError`.
                out.effect = out.effect.join(EffectKind::MayTriggerAccessorOrThrow);
                out.reads_env_or_global = true;
            }
        }

        Expression::UnaryExpression(u) => {
            classify_unary_into(u, scoping, fn_scope, captured_syms, out);
        }

        Expression::BinaryExpression(b) => {
            classify_binary_into(b, scoping, fn_scope, captured_syms, out);
        }

        Expression::LogicalExpression(l) => {
            classify_expr_into(&l.left, scoping, fn_scope, captured_syms, out);
            classify_expr_into(&l.right, scoping, fn_scope, captured_syms, out);
        }

        Expression::ConditionalExpression(c) => {
            classify_expr_into(&c.test, scoping, fn_scope, captured_syms, out);
            classify_expr_into(&c.consequent, scoping, fn_scope, captured_syms, out);
            classify_expr_into(&c.alternate, scoping, fn_scope, captured_syms, out);
        }

        Expression::SequenceExpression(seq) => {
            for e in &seq.expressions {
                classify_expr_into(e, scoping, fn_scope, captured_syms, out);
            }
        }

        Expression::ArrayExpression(arr) => {
            for elem in &arr.elements {
                match elem {
                    ArrayExpressionElement::SpreadElement(sp) => {
                        out.effect = out.effect.join(EffectKind::MayTriggerAccessorOrThrow);
                        classify_expr_into(&sp.argument, scoping, fn_scope, captured_syms, out);
                    }
                    ArrayExpressionElement::Elision(_) => {}
                    other => {
                        if let Some(e) = other.as_expression() {
                            classify_expr_into(e, scoping, fn_scope, captured_syms, out);
                        }
                    }
                }
            }
        }

        Expression::ObjectExpression(obj) => {
            for prop in &obj.properties {
                match prop {
                    ObjectPropertyKind::SpreadProperty(sp) => {
                        out.effect = out.effect.join(EffectKind::MayTriggerAccessorOrThrow);
                        classify_expr_into(&sp.argument, scoping, fn_scope, captured_syms, out);
                    }
                    ObjectPropertyKind::ObjectProperty(p) => {
                        if let Some(key_expr) = p.key.as_expression() {
                            out.effect = out.effect.join(EffectKind::MayTriggerAccessorOrThrow);
                            classify_expr_into(key_expr, scoping, fn_scope, captured_syms, out);
                        }
                        classify_expr_into(&p.value, scoping, fn_scope, captured_syms, out);
                    }
                    ObjectPropertyKind::MethodProperty(m) => {
                        if let Some(key_expr) = m.key.as_expression() {
                            out.effect = out.effect.join(EffectKind::MayTriggerAccessorOrThrow);
                            classify_expr_into(key_expr, scoping, fn_scope, captured_syms, out);
                        }
                    }
                }
            }
        }

        Expression::TemplateLiteral(tpl) => {
            for e in &tpl.expressions {
                if !is_primitive_literal(e) {
                    out.effect = out.effect.join(EffectKind::MayTriggerAccessorOrThrow);
                }
                classify_expr_into(e, scoping, fn_scope, captured_syms, out);
            }
        }

        Expression::StaticMemberExpression(stat) => {
            out.effect = out.effect.join(EffectKind::MayTriggerAccessorOrThrow);
            classify_expr_into(&stat.object, scoping, fn_scope, captured_syms, out);
        }

        Expression::ComputedMemberExpression(comp) => {
            out.effect = out.effect.join(EffectKind::MayTriggerAccessorOrThrow);
            classify_expr_into(&comp.object, scoping, fn_scope, captured_syms, out);
            classify_expr_into(&comp.expression, scoping, fn_scope, captured_syms, out);
        }

        Expression::PrivateFieldExpression(priv_f) => {
            out.effect = out.effect.join(EffectKind::MayTriggerAccessorOrThrow);
            classify_expr_into(&priv_f.object, scoping, fn_scope, captured_syms, out);
        }

        Expression::ChainExpression(chain) => match &chain.expression {
            ChainElement::CallExpression(call) => {
                out.effect = out.effect.join(EffectKind::MutatesOrCalls);
                classify_expr_into(&call.callee, scoping, fn_scope, captured_syms, out);
                for arg in &call.arguments {
                    if let Some(e) = arg.as_expression() {
                        classify_expr_into(e, scoping, fn_scope, captured_syms, out);
                    } else if let oxc_ast::ast::Argument::SpreadElement(sp) = arg {
                        classify_expr_into(&sp.argument, scoping, fn_scope, captured_syms, out);
                    }
                }
            }
            ChainElement::StaticMemberExpression(stat) => {
                out.effect = out.effect.join(EffectKind::MayTriggerAccessorOrThrow);
                classify_expr_into(&stat.object, scoping, fn_scope, captured_syms, out);
            }
            ChainElement::ComputedMemberExpression(comp) => {
                out.effect = out.effect.join(EffectKind::MayTriggerAccessorOrThrow);
                classify_expr_into(&comp.object, scoping, fn_scope, captured_syms, out);
                classify_expr_into(&comp.expression, scoping, fn_scope, captured_syms, out);
            }
            ChainElement::PrivateFieldExpression(pf) => {
                out.effect = out.effect.join(EffectKind::MayTriggerAccessorOrThrow);
                classify_expr_into(&pf.object, scoping, fn_scope, captured_syms, out);
            }
            _ => {
                out.effect = out.effect.join(EffectKind::MutatesOrCalls);
            }
        },

        Expression::CallExpression(call) => {
            out.effect = out.effect.join(EffectKind::MutatesOrCalls);
            classify_expr_into(&call.callee, scoping, fn_scope, captured_syms, out);
            for arg in &call.arguments {
                if let Some(e) = arg.as_expression() {
                    classify_expr_into(e, scoping, fn_scope, captured_syms, out);
                } else if let oxc_ast::ast::Argument::SpreadElement(sp) = arg {
                    classify_expr_into(&sp.argument, scoping, fn_scope, captured_syms, out);
                }
            }
        }

        Expression::NewExpression(new_e) => {
            out.effect = out.effect.join(EffectKind::MutatesOrCalls);
            classify_expr_into(&new_e.callee, scoping, fn_scope, captured_syms, out);
            for arg in &new_e.arguments {
                if let Some(e) = arg.as_expression() {
                    classify_expr_into(e, scoping, fn_scope, captured_syms, out);
                } else if let oxc_ast::ast::Argument::SpreadElement(sp) = arg {
                    classify_expr_into(&sp.argument, scoping, fn_scope, captured_syms, out);
                }
            }
        }

        Expression::AssignmentExpression(assign) => {
            classify_assign_into(assign, scoping, fn_scope, captured_syms, out);
        }

        Expression::UpdateExpression(upd) => {
            classify_update_into(upd, scoping, fn_scope, captured_syms, out);
        }

        _ => {
            out.effect = out.effect.join(EffectKind::MutatesOrCalls);
            collect_fallback_refs_expr(expr, scoping, out);
        }
    }
}

fn classify_unary_into(
    u: &UnaryExpression<'_>,
    scoping: &Scoping,
    fn_scope: Option<ScopeId>,
    captured_syms: &HashSet<SymbolId>,
    out: &mut ExprAccess,
) {
    match u.operator.as_str() {
        "typeof" => {
            if let Expression::Identifier(id) = unwrap_parens(&u.argument)
                && resolve_ident_symbol(scoping, id).is_none()
            {
                // `typeof undeclaredGlobal` never throws ReferenceError.
                out.effect = out.effect.join(EffectKind::ReadsEnv);
                out.reads_env_or_global = true;
                return;
            }
            classify_expr_into(&u.argument, scoping, fn_scope, captured_syms, out);
        }
        "delete" => {
            out.effect = out.effect.join(EffectKind::MutatesOrCalls);
            classify_expr_into(&u.argument, scoping, fn_scope, captured_syms, out);
        }
        "!" | "void" => {
            classify_expr_into(&u.argument, scoping, fn_scope, captured_syms, out);
        }
        "+" | "-" | "~" => {
            if !is_primitive_literal(&u.argument) {
                out.effect = out.effect.join(EffectKind::MayTriggerAccessorOrThrow);
            }
            classify_expr_into(&u.argument, scoping, fn_scope, captured_syms, out);
        }
        _ => {
            out.effect = out.effect.join(EffectKind::MayTriggerAccessorOrThrow);
            classify_expr_into(&u.argument, scoping, fn_scope, captured_syms, out);
        }
    }
}

fn classify_binary_into(
    b: &BinaryExpression<'_>,
    scoping: &Scoping,
    fn_scope: Option<ScopeId>,
    captured_syms: &HashSet<SymbolId>,
    out: &mut ExprAccess,
) {
    classify_expr_into(&b.left, scoping, fn_scope, captured_syms, out);
    classify_expr_into(&b.right, scoping, fn_scope, captured_syms, out);
    match b.operator.as_str() {
        "===" | "!==" => {}
        "in" | "instanceof" => {
            out.effect = out.effect.join(EffectKind::MayTriggerAccessorOrThrow);
        }
        _ => {
            if !(is_primitive_literal(&b.left) && is_primitive_literal(&b.right)) {
                out.effect = out.effect.join(EffectKind::MayTriggerAccessorOrThrow);
            }
        }
    }
}

fn classify_assign_into(
    assign: &AssignmentExpression<'_>,
    scoping: &Scoping,
    fn_scope: Option<ScopeId>,
    captured_syms: &HashSet<SymbolId>,
    out: &mut ExprAccess,
) {
    out.effect = out.effect.join(EffectKind::MutatesOrCalls);
    match &assign.left {
        AssignmentTarget::AssignmentTargetIdentifier(id) => {
            if let Some(sym) = resolve_ident_symbol(scoping, id) {
                out.writes.insert(sym);
                if assign.operator.as_str() != "=" {
                    out.reads.insert(sym);
                }
            } else {
                out.reads_env_or_global = true;
            }
        }
        AssignmentTarget::StaticMemberExpression(stat) => {
            classify_expr_into(&stat.object, scoping, fn_scope, captured_syms, out);
        }
        AssignmentTarget::ComputedMemberExpression(comp) => {
            classify_expr_into(&comp.object, scoping, fn_scope, captured_syms, out);
            classify_expr_into(&comp.expression, scoping, fn_scope, captured_syms, out);
        }
        _ => {
            collect_fallback_refs_assign_target(&assign.left, scoping, out);
        }
    }
    classify_expr_into(&assign.right, scoping, fn_scope, captured_syms, out);
}

fn classify_update_into(
    upd: &UpdateExpression<'_>,
    scoping: &Scoping,
    fn_scope: Option<ScopeId>,
    captured_syms: &HashSet<SymbolId>,
    out: &mut ExprAccess,
) {
    out.effect = out.effect.join(EffectKind::MutatesOrCalls);
    match &upd.argument {
        SimpleAssignmentTarget::AssignmentTargetIdentifier(id) => {
            if let Some(sym) = resolve_ident_symbol(scoping, id) {
                out.reads.insert(sym);
                out.writes.insert(sym);
            } else {
                out.reads_env_or_global = true;
            }
        }
        SimpleAssignmentTarget::StaticMemberExpression(stat) => {
            classify_expr_into(&stat.object, scoping, fn_scope, captured_syms, out);
        }
        SimpleAssignmentTarget::ComputedMemberExpression(comp) => {
            classify_expr_into(&comp.object, scoping, fn_scope, captured_syms, out);
            classify_expr_into(&comp.expression, scoping, fn_scope, captured_syms, out);
        }
        _ => {
            if let Some(sym) = resolve_simple_target_symbol(scoping, &upd.argument) {
                out.reads.insert(sym);
                out.writes.insert(sym);
            }
        }
    }
}

fn collect_fallback_refs_expr(expr: &Expression<'_>, scoping: &Scoping, out: &mut ExprAccess) {
    struct RefWalk<'sc, 'o> {
        scoping: &'sc Scoping,
        out: &'o mut ExprAccess,
    }
    impl<'a> Visit<'a> for RefWalk<'_, '_> {
        fn visit_identifier_reference(&mut self, id: &oxc_ast::ast::IdentifierReference<'a>) {
            if let Some(ref_id) = id.reference_id.get() {
                let r = self.scoping.get_reference(ref_id);
                if let Some(sym) = r.symbol_id() {
                    if r.is_read() {
                        self.out.reads.insert(sym);
                    }
                    if r.is_write() {
                        self.out.writes.insert(sym);
                    }
                } else {
                    self.out.reads_env_or_global = true;
                }
            }
            walk::walk_identifier_reference(self, id);
        }
    }
    let mut w = RefWalk { scoping, out };
    w.visit_expression(expr);
}

fn collect_fallback_refs_assign_target(
    target: &AssignmentTarget<'_>,
    scoping: &Scoping,
    out: &mut ExprAccess,
) {
    struct RefWalk<'sc, 'o> {
        scoping: &'sc Scoping,
        out: &'o mut ExprAccess,
    }
    impl<'a> Visit<'a> for RefWalk<'_, '_> {
        fn visit_identifier_reference(&mut self, id: &oxc_ast::ast::IdentifierReference<'a>) {
            if let Some(ref_id) = id.reference_id.get() {
                let r = self.scoping.get_reference(ref_id);
                if let Some(sym) = r.symbol_id() {
                    if r.is_read() {
                        self.out.reads.insert(sym);
                    }
                    if r.is_write() {
                        self.out.writes.insert(sym);
                    }
                }
            }
            walk::walk_identifier_reference(self, id);
        }
    }
    let mut w = RefWalk { scoping, out };
    w.visit_assignment_target(target);
}

/// Classify a full statement's effect and read/written bound symbols.
#[must_use]
pub fn classify_stmt(
    stmt: &Statement<'_>,
    scoping: &Scoping,
    fn_scope: Option<ScopeId>,
    captured_syms: &HashSet<SymbolId>,
) -> ExprAccess {
    let mut out = ExprAccess::default();
    match stmt {
        Statement::EmptyStatement(_) => {}
        Statement::ExpressionStatement(es) => {
            classify_expr_into(&es.expression, scoping, fn_scope, captured_syms, &mut out);
        }
        Statement::VariableDeclaration(vdecl) => {
            for decl in &vdecl.declarations {
                if let Some(id) = decl.id.get_binding_identifier()
                    && let Some(sym) = id.symbol_id.get()
                {
                    out.writes.insert(sym);
                }
                if let Some(init) = decl.init.as_ref() {
                    classify_expr_into(init, scoping, fn_scope, captured_syms, &mut out);
                }
            }
        }
        Statement::FunctionDeclaration(f) => {
            if let Some(id) = f.id.as_ref()
                && let Some(sym) = id.symbol_id.get()
            {
                out.writes.insert(sym);
            }
        }
        _ => {
            out.effect = EffectKind::MutatesOrCalls;
            struct StmtRefWalk<'sc, 'o> {
                scoping: &'sc Scoping,
                out: &'o mut ExprAccess,
            }
            impl<'a> Visit<'a> for StmtRefWalk<'_, '_> {
                fn visit_binding_identifier(&mut self, id: &oxc_ast::ast::BindingIdentifier<'a>) {
                    if let Some(sym) = id.symbol_id.get() {
                        self.out.writes.insert(sym);
                    }
                    walk::walk_binding_identifier(self, id);
                }
                fn visit_identifier_reference(
                    &mut self,
                    id: &oxc_ast::ast::IdentifierReference<'a>,
                ) {
                    if let Some(ref_id) = id.reference_id.get() {
                        let r = self.scoping.get_reference(ref_id);
                        if let Some(sym) = r.symbol_id() {
                            if r.is_read() {
                                self.out.reads.insert(sym);
                            }
                            if r.is_write() {
                                self.out.writes.insert(sym);
                            }
                        } else {
                            self.out.reads_env_or_global = true;
                        }
                    }
                    walk::walk_identifier_reference(self, id);
                }
            }
            let mut w = StmtRefWalk {
                scoping,
                out: &mut out,
            };
            w.visit_statement(stmt);
        }
    }
    out
}

/// Strict left-to-right ECMAScript commutation check:
/// returns `true` iff `def` (occurring before `mid`) can safely move past `mid`
/// without altering observable evaluation order, exceptions, getters, or data dependencies.
#[must_use]
pub fn can_commute_across(def: &ExprAccess, mid: &ExprAccess) -> bool {
    // 1. Data-dependency hazards (RAW / WAR / WAW).
    if !def.reads.is_disjoint(&mid.writes) {
        return false;
    }
    if !def.writes.is_disjoint(&mid.reads) || !def.writes.is_disjoint(&mid.writes) {
        return false;
    }

    // 2. Effect ordering discipline.
    match def.effect {
        EffectKind::Pure => true,
        EffectKind::ReadsEnv => mid.effect <= EffectKind::ReadsEnv,
        EffectKind::MayTriggerAccessorOrThrow | EffectKind::MutatesOrCalls => {
            mid.effect == EffectKind::Pure
        }
    }
}

/// Result of inspecting the exact left-to-right evaluation prefix inside a target statement
/// leading up to a unique read occurrence `target_span`.
#[derive(Debug, Clone)]
pub struct PrefixCheck {
    pub found: bool,
    /// True if `target_span` lies inside a conditionally-executed branch (`&&`/`||`/`??`/`?:`),
    /// loop body, nested function, or `try`/`catch` — where non-`Pure` defs must not move.
    pub inside_conditional_or_nested: bool,
    /// Combined effect and read/write summary of all subexpressions evaluated strictly BEFORE `target_span`.
    pub prefix: ExprAccess,
}

fn span_contains(outer: Span, inner: Span) -> bool {
    inner.start >= outer.start && inner.end <= outer.end
}

/// Compute the exact left-to-right ECMAScript prefix evaluated inside `stmt` before `target_span`.
#[must_use]
pub fn compute_stmt_prefix_before_span(
    stmt: &Statement<'_>,
    target_span: Span,
    scoping: &Scoping,
    fn_scope: Option<ScopeId>,
    captured_syms: &HashSet<SymbolId>,
) -> PrefixCheck {
    let mut check = PrefixCheck {
        found: false,
        inside_conditional_or_nested: false,
        prefix: ExprAccess::default(),
    };
    walk_stmt_prefix(stmt, target_span, scoping, fn_scope, captured_syms, &mut check);
    check
}

fn walk_stmt_prefix(
    stmt: &Statement<'_>,
    target: Span,
    scoping: &Scoping,
    fn_scope: Option<ScopeId>,
    captured_syms: &HashSet<SymbolId>,
    out: &mut PrefixCheck,
) {
    if out.found || !span_contains(stmt.span(), target) {
        return;
    }
    match stmt {
        Statement::ExpressionStatement(es) => {
            walk_expr_prefix(&es.expression, target, scoping, fn_scope, captured_syms, out);
        }
        Statement::ReturnStatement(ret) => {
            if let Some(arg) = ret.argument.as_ref() {
                walk_expr_prefix(arg, target, scoping, fn_scope, captured_syms, out);
            }
        }
        Statement::ThrowStatement(th) => {
            walk_expr_prefix(&th.argument, target, scoping, fn_scope, captured_syms, out);
        }
        Statement::VariableDeclaration(vdecl) => {
            for decl in &vdecl.declarations {
                if out.found {
                    break;
                }
                if let Some(init) = decl.init.as_ref() {
                    if span_contains(init.span(), target) {
                        walk_expr_prefix(init, target, scoping, fn_scope, captured_syms, out);
                        return;
                    }
                    let acc = classify_expr(init, scoping, fn_scope, captured_syms);
                    out.prefix.merge(&acc);
                    if let Some(id) = decl.id.get_binding_identifier()
                        && let Some(sym) = id.symbol_id.get()
                    {
                        out.prefix.writes.insert(sym);
                    }
                }
            }
        }
        Statement::IfStatement(ifs) => {
            if span_contains(ifs.test.span(), target) {
                walk_expr_prefix(&ifs.test, target, scoping, fn_scope, captured_syms, out);
            } else {
                // Inside consequent/alternate -> conditionally executed.
                out.inside_conditional_or_nested = true;
                let acc = classify_expr(&ifs.test, scoping, fn_scope, captured_syms);
                out.prefix.merge(&acc);
                out.found = true;
            }
        }
        Statement::SwitchStatement(sw) => {
            if span_contains(sw.discriminant.span(), target) {
                walk_expr_prefix(
                    &sw.discriminant,
                    target,
                    scoping,
                    fn_scope,
                    captured_syms,
                    out,
                );
            } else {
                out.inside_conditional_or_nested = true;
                let acc = classify_expr(&sw.discriminant, scoping, fn_scope, captured_syms);
                out.prefix.merge(&acc);
                out.found = true;
            }
        }
        _ => {
            // Loops, try/catch, blocks, nested functions: conservatively mark nested/conditional.
            out.inside_conditional_or_nested = true;
            out.prefix.effect = out.prefix.effect.join(EffectKind::MutatesOrCalls);
            out.found = true;
        }
    }
}

fn walk_expr_prefix(
    expr: &Expression<'_>,
    target: Span,
    scoping: &Scoping,
    fn_scope: Option<ScopeId>,
    captured_syms: &HashSet<SymbolId>,
    out: &mut PrefixCheck,
) {
    if out.found {
        return;
    }
    if expr.span() == target {
        out.found = true;
        return;
    }
    if !span_contains(expr.span(), target) {
        let acc = classify_expr(expr, scoping, fn_scope, captured_syms);
        out.prefix.merge(&acc);
        return;
    }

    match expr {
        Expression::ParenthesizedExpression(p) => {
            walk_expr_prefix(&p.expression, target, scoping, fn_scope, captured_syms, out);
        }
        Expression::UnaryExpression(u) => {
            walk_expr_prefix(&u.argument, target, scoping, fn_scope, captured_syms, out);
        }
        Expression::BinaryExpression(b) => {
            walk_expr_prefix(&b.left, target, scoping, fn_scope, captured_syms, out);
            walk_expr_prefix(&b.right, target, scoping, fn_scope, captured_syms, out);
        }
        Expression::LogicalExpression(l) => {
            if span_contains(l.left.span(), target) {
                walk_expr_prefix(&l.left, target, scoping, fn_scope, captured_syms, out);
            } else {
                let acc = classify_expr(&l.left, scoping, fn_scope, captured_syms);
                out.prefix.merge(&acc);
                out.inside_conditional_or_nested = true;
                walk_expr_prefix(&l.right, target, scoping, fn_scope, captured_syms, out);
            }
        }
        Expression::ConditionalExpression(c) => {
            if span_contains(c.test.span(), target) {
                walk_expr_prefix(&c.test, target, scoping, fn_scope, captured_syms, out);
            } else {
                let acc = classify_expr(&c.test, scoping, fn_scope, captured_syms);
                out.prefix.merge(&acc);
                out.inside_conditional_or_nested = true;
                if span_contains(c.consequent.span(), target) {
                    walk_expr_prefix(&c.consequent, target, scoping, fn_scope, captured_syms, out);
                } else {
                    walk_expr_prefix(&c.alternate, target, scoping, fn_scope, captured_syms, out);
                }
            }
        }
        Expression::SequenceExpression(seq) => {
            for e in &seq.expressions {
                walk_expr_prefix(e, target, scoping, fn_scope, captured_syms, out);
                if out.found {
                    return;
                }
            }
        }
        Expression::StaticMemberExpression(stat) => {
            walk_expr_prefix(&stat.object, target, scoping, fn_scope, captured_syms, out);
        }
        Expression::ComputedMemberExpression(comp) => {
            walk_expr_prefix(&comp.object, target, scoping, fn_scope, captured_syms, out);
            walk_expr_prefix(&comp.expression, target, scoping, fn_scope, captured_syms, out);
        }
        Expression::CallExpression(call) => {
            walk_expr_prefix(&call.callee, target, scoping, fn_scope, captured_syms, out);
            for arg in &call.arguments {
                if out.found {
                    return;
                }
                if let Some(e) = arg.as_expression() {
                    walk_expr_prefix(e, target, scoping, fn_scope, captured_syms, out);
                } else if let oxc_ast::ast::Argument::SpreadElement(sp) = arg {
                    walk_expr_prefix(&sp.argument, target, scoping, fn_scope, captured_syms, out);
                }
            }
        }
        Expression::NewExpression(new_e) => {
            walk_expr_prefix(&new_e.callee, target, scoping, fn_scope, captured_syms, out);
            for arg in &new_e.arguments {
                if out.found {
                    return;
                }
                if let Some(e) = arg.as_expression() {
                    walk_expr_prefix(e, target, scoping, fn_scope, captured_syms, out);
                } else if let oxc_ast::ast::Argument::SpreadElement(sp) = arg {
                    walk_expr_prefix(&sp.argument, target, scoping, fn_scope, captured_syms, out);
                }
            }
        }
        Expression::ArrayExpression(arr) => {
            for elem in &arr.elements {
                if out.found {
                    return;
                }
                match elem {
                    ArrayExpressionElement::SpreadElement(sp) => {
                        walk_expr_prefix(&sp.argument, target, scoping, fn_scope, captured_syms, out);
                    }
                    ArrayExpressionElement::Elision(_) => {}
                    other => {
                        if let Some(e) = other.as_expression() {
                            walk_expr_prefix(e, target, scoping, fn_scope, captured_syms, out);
                        }
                    }
                }
            }
        }
        Expression::ObjectExpression(obj) => {
            for prop in &obj.properties {
                if out.found {
                    return;
                }
                match prop {
                    ObjectPropertyKind::SpreadProperty(sp) => {
                        walk_expr_prefix(&sp.argument, target, scoping, fn_scope, captured_syms, out);
                    }
                    ObjectPropertyKind::ObjectProperty(p) => {
                        if let Some(key_e) = p.key.as_expression() {
                            walk_expr_prefix(key_e, target, scoping, fn_scope, captured_syms, out);
                            if out.found {
                                return;
                            }
                        }
                        walk_expr_prefix(&p.value, target, scoping, fn_scope, captured_syms, out);
                    }
                    ObjectPropertyKind::MethodProperty(m) => {
                        if let Some(key_e) = m.key.as_expression() {
                            walk_expr_prefix(key_e, target, scoping, fn_scope, captured_syms, out);
                            if out.found {
                                return;
                            }
                        }
                        if span_contains(m.value.span, target) {
                            out.inside_conditional_or_nested = true;
                            out.prefix.effect = out.prefix.effect.join(EffectKind::MutatesOrCalls);
                            out.found = true;
                            return;
                        }
                    }
                }
            }
        }
        Expression::AssignmentExpression(assign) => {
            // Left-hand member object/key evaluates before right-hand side in ECMAScript.
            match &assign.left {
                AssignmentTarget::StaticMemberExpression(stat) => {
                    walk_expr_prefix(&stat.object, target, scoping, fn_scope, captured_syms, out);
                    if out.found {
                        return;
                    }
                }
                AssignmentTarget::ComputedMemberExpression(comp) => {
                    walk_expr_prefix(&comp.object, target, scoping, fn_scope, captured_syms, out);
                    if out.found {
                        return;
                    }
                    walk_expr_prefix(
                        &comp.expression,
                        target,
                        scoping,
                        fn_scope,
                        captured_syms,
                        out,
                    );
                    if out.found {
                        return;
                    }
                }
                AssignmentTarget::AssignmentTargetIdentifier(id) => {
                    if assign.operator.as_str() != "="
                        && let Some(sym) = resolve_ident_symbol(scoping, id)
                    {
                        out.prefix.reads.insert(sym);
                    }
                }
                _ => {
                    out.prefix.effect = out.prefix.effect.join(EffectKind::MutatesOrCalls);
                }
            }
            walk_expr_prefix(&assign.right, target, scoping, fn_scope, captured_syms, out);
        }
        Expression::TemplateLiteral(tpl) => {
            for e in &tpl.expressions {
                walk_expr_prefix(e, target, scoping, fn_scope, captured_syms, out);
                if out.found {
                    return;
                }
            }
        }
        Expression::FunctionExpression(_) | Expression::ArrowFunctionExpression(_) => {
            // Never fold an enclosing expression inside a nested closure body.
            out.inside_conditional_or_nested = true;
            out.prefix.effect = out.prefix.effect.join(EffectKind::MutatesOrCalls);
            out.found = true;
        }
        _ => {
            out.inside_conditional_or_nested = true;
            out.prefix.effect = out.prefix.effect.join(EffectKind::MutatesOrCalls);
            out.found = true;
        }
    }
}
