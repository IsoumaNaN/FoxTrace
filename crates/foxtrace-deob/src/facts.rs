use std::collections::{HashMap, HashSet};

use oxc_ast::ast::{
    ArrayExpression, ArrowFunctionBody, ArrowFunctionExpression, AssignmentExpression,
    CallExpression, DoWhileStatement, Expression, ForStatement, Function, IdentifierReference,
    IfStatement, ObjectExpression, ObjectMethodKind, ObjectPropertyKind, Program,
    SimpleAssignmentTarget, Statement, StringLiteral, SwitchStatement, UpdateExpression,
    VariableDeclarator, WhileStatement,
};
use oxc_ast_visit::{Visit, walk};
use oxc_semantic::{Scoping, SemanticBuilder, SymbolId};
use oxc_span::{GetSpan, Span};
use oxc_syntax::scope::ScopeFlags;

use crate::types::{
    CallSiteFact, FunctionFact, SourceFacts, SpanRange, StringFact, VmDispatcherCandidate,
};

const MAX_FUNCTIONS: usize = 2_000;
const MAX_CALL_SITES: usize = 4_000;
const MAX_STRINGS: usize = 2_000;
const MAX_DISPATCHERS: usize = 256;
const MAX_SNIPPET_BYTES: usize = 160;
const MIN_HANDLER_TABLE_ENTRIES: usize = 8;
const MIN_IF_ELSE_OPCODE_BRANCHES: usize = 8;
const MIN_RECURSIVE_SWITCH_CASES: usize = 6;
const MIN_DECISION_TREE_LEAVES: usize = 12;

pub(crate) fn safe_slice(source: &str, span: Span) -> &str {
    let start = (span.start as usize).min(source.len());
    let end = (span.end as usize).min(source.len());
    if start <= end && source.is_char_boundary(start) && source.is_char_boundary(end) {
        &source[start..end]
    } else {
        ""
    }
}

fn truncate_snippet(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.len() <= MAX_SNIPPET_BYTES {
        return trimmed.to_owned();
    }
    let mut end = MAX_SNIPPET_BYTES;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &trimmed[..end])
}

pub(crate) fn unwrap_parens<'a>(mut expr: &'a Expression<'a>) -> &'a Expression<'a> {
    while let Expression::ParenthesizedExpression(p) = expr {
        expr = &p.expression;
    }
    expr
}

fn is_function_like_expr(expr: &Expression<'_>) -> bool {
    matches!(
        unwrap_parens(expr),
        Expression::FunctionExpression(_) | Expression::ArrowFunctionExpression(_)
    )
}

fn is_literal_like_expr(expr: &Expression<'_>) -> bool {
    match unwrap_parens(expr) {
        Expression::NumericLiteral(_)
        | Expression::StringLiteral(_)
        | Expression::BooleanLiteral(_)
        | Expression::NullLiteral(_)
        | Expression::BigIntLiteral(_) => true,
        Expression::UnaryExpression(u)
            if matches!(u.operator.as_str(), "-" | "+")
                && matches!(unwrap_parens(&u.argument), Expression::NumericLiteral(_)) =>
        {
            true
        }
        _ => false,
    }
}

pub(crate) fn resolve_ident_symbol(
    scoping: &Scoping,
    id: &IdentifierReference<'_>,
) -> Option<SymbolId> {
    let ref_id = id.reference_id.get()?;
    scoping.get_reference(ref_id).symbol_id()
}

pub(crate) fn resolve_simple_target_symbol(
    scoping: &Scoping,
    target: &SimpleAssignmentTarget<'_>,
) -> Option<SymbolId> {
    match target {
        SimpleAssignmentTarget::AssignmentTargetIdentifier(id) => resolve_ident_symbol(scoping, id),
        _ => None,
    }
}

fn resolve_expr_symbol(scoping: &Scoping, expr: &Expression<'_>) -> Option<SymbolId> {
    match unwrap_parens(expr) {
        Expression::Identifier(id) => resolve_ident_symbol(scoping, id),
        Expression::AssignmentExpression(assign) if assign.operator.as_str() == "=" => {
            resolve_expr_symbol(scoping, &assign.right).or_else(|| {
                assign
                    .left
                    .as_simple_assignment_target()
                    .and_then(|t| resolve_simple_target_symbol(scoping, t))
            })
        }
        Expression::UpdateExpression(upd) => resolve_simple_target_symbol(scoping, &upd.argument),
        _ => None,
    }
}

fn extract_eq_operands(source: &str, expr: &Expression<'_>) -> Option<(String, bool, String, bool)> {
    let Expression::BinaryExpression(bin) = unwrap_parens(expr) else {
        return None;
    };
    if !matches!(bin.operator.as_str(), "===" | "==") {
        return None;
    }
    let lhs = safe_slice(source, unwrap_parens(&bin.left).span())
        .trim()
        .to_owned();
    let rhs = safe_slice(source, unwrap_parens(&bin.right).span())
        .trim()
        .to_owned();
    if lhs.is_empty() || rhs.is_empty() {
        return None;
    }
    Some((
        lhs,
        is_literal_like_expr(&bin.left),
        rhs,
        is_literal_like_expr(&bin.right),
    ))
}

fn next_chained_if<'a>(stmt: &'a Statement<'a>) -> Option<&'a IfStatement<'a>> {
    match stmt {
        Statement::IfStatement(if_stmt) => Some(if_stmt),
        Statement::BlockStatement(block) if block.body.len() == 1 => {
            if let Statement::IfStatement(if_stmt) = &block.body[0] {
                Some(if_stmt)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn extract_called_fn_name<'a>(expr: &'a Expression<'a>) -> Option<&'a str> {
    match unwrap_parens(expr) {
        Expression::Identifier(id) => Some(id.name.as_str()),
        Expression::StaticMemberExpression(mem)
            if matches!(mem.property.name.as_str(), "call" | "apply" | "bind") =>
        {
            if let Expression::Identifier(id) = unwrap_parens(&mem.object) {
                Some(id.name.as_str())
            } else {
                None
            }
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// WP1: Universal Syntax-Agnostic Decision-Tree & CFG Hub Analyzer
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DispatchOpClass {
    Equality,
    RelationalOrBit,
}

/// Extract the tested discriminant `SymbolId` from a branch condition, unwrapping
/// parentheses, unary `!`, comma sequences, and inline assignments `(tmp = op < 128)`.
fn extract_compared_symbol(
    scoping: &Scoping,
    expr: &Expression<'_>,
    flag_aliases: &mut HashMap<SymbolId, (SymbolId, DispatchOpClass)>,
) -> Option<(SymbolId, DispatchOpClass)> {
    let inner = unwrap_parens(expr);
    match inner {
        Expression::UnaryExpression(u) if u.operator.as_str() == "!" => {
            extract_compared_symbol(scoping, &u.argument, flag_aliases)
        }
        Expression::SequenceExpression(seq) => {
            // Propagate any inline flag assignments in earlier elements, test on final element.
            let len = seq.expressions.len();
            if len == 0 {
                return None;
            }
            for e in &seq.expressions[..len - 1] {
                let _ = extract_compared_symbol(scoping, e, flag_aliases);
            }
            extract_compared_symbol(scoping, &seq.expressions[len - 1], flag_aliases)
        }
        Expression::AssignmentExpression(assign) if assign.operator.as_str() == "=" => {
            let res = extract_compared_symbol(scoping, &assign.right, flag_aliases)?;
            if let Some(lhs_sym) = assign
                .left
                .as_simple_assignment_target()
                .and_then(|t| resolve_simple_target_symbol(scoping, t))
            {
                flag_aliases.insert(lhs_sym, res);
            }
            Some(res)
        }
        Expression::Identifier(id) => {
            let sym = resolve_ident_symbol(scoping, id)?;
            flag_aliases.get(&sym).copied()
        }
        Expression::BinaryExpression(bin) => {
            let op_class = match bin.operator.as_str() {
                "===" | "==" | "!==" | "!=" => DispatchOpClass::Equality,
                "<" | "<=" | ">" | ">=" | "&" => DispatchOpClass::RelationalOrBit,
                _ => return None,
            };
            let left = unwrap_parens(&bin.left);
            let right = unwrap_parens(&bin.right);
            let left_sym = resolve_expr_symbol(scoping, left);
            let right_sym = resolve_expr_symbol(scoping, right);
            let left_lit = is_literal_like_expr(left);
            let right_lit = is_literal_like_expr(right);

            if let Some(sym) = left_sym
                && (right_lit || right_sym.is_none())
            {
                return Some((sym, op_class));
            }
            if let Some(sym) = right_sym
                && (left_lit || left_sym.is_none())
            {
                return Some((sym, op_class));
            }
            // Handle bitmask test `(op & mask) === k` or `(op & mask) !== 0`
            if matches!(op_class, DispatchOpClass::Equality) {
                if let Some((sym, _)) = extract_compared_symbol(scoping, left, flag_aliases)
                    && right_lit
                {
                    return Some((sym, DispatchOpClass::RelationalOrBit));
                }
                if let Some((sym, _)) = extract_compared_symbol(scoping, right, flag_aliases)
                    && left_lit
                {
                    return Some((sym, DispatchOpClass::RelationalOrBit));
                }
            }
            left_sym.map(|s| (s, op_class))
        }
        _ => None,
    }
}

/// Scan a subtree for monotonic induction variables (`ip++`, `++ip`, `ip += k`, `ip = ip + k`)
/// that index an array, typed-array, string (`charCodeAt`/`codePointAt`), or `DataView` (`getUint8`...).
#[derive(Default)]
struct VipInductionScanner<'sc> {
    scoping: Option<&'sc Scoping>,
    stepped_syms: HashSet<SymbolId>,
    indexed_syms: HashSet<SymbolId>,
}

impl<'sc> VipInductionScanner<'sc> {
    fn scan_stmt(scoping: &'sc Scoping, stmt: &Statement<'_>) -> Option<SymbolId> {
        let mut scanner = Self {
            scoping: Some(scoping),
            stepped_syms: HashSet::new(),
            indexed_syms: HashSet::new(),
        };
        scanner.visit_statement(stmt);
        scanner.pick_vip()
    }

    fn scan_stmts(scoping: &'sc Scoping, stmts: &[Statement<'_>]) -> Option<SymbolId> {
        let mut scanner = Self {
            scoping: Some(scoping),
            stepped_syms: HashSet::new(),
            indexed_syms: HashSet::new(),
        };
        for s in stmts {
            scanner.visit_statement(s);
        }
        scanner.pick_vip()
    }

    fn pick_vip(&self) -> Option<SymbolId> {
        let mut matches: Vec<SymbolId> = self
            .stepped_syms
            .iter()
            .copied()
            .filter(|s| self.indexed_syms.contains(s))
            .collect();
        matches.sort_by_key(|s| s.index());
        matches.into_iter().next()
    }

    fn mark_indexed_expr(&mut self, expr: &Expression<'_>) {
        let Some(scoping) = self.scoping else {
            return;
        };
        match unwrap_parens(expr) {
            Expression::Identifier(id) => {
                if let Some(sym) = resolve_ident_symbol(scoping, id) {
                    self.indexed_syms.insert(sym);
                }
            }
            Expression::UpdateExpression(upd) => {
                if let Some(sym) = resolve_simple_target_symbol(scoping, &upd.argument) {
                    self.indexed_syms.insert(sym);
                    self.stepped_syms.insert(sym);
                }
            }
            Expression::BinaryExpression(bin) if matches!(bin.operator.as_str(), "+" | "-" | "|") => {
                self.mark_indexed_expr(&bin.left);
                self.mark_indexed_expr(&bin.right);
            }
            _ => {}
        }
    }
}

impl<'a> Visit<'a> for VipInductionScanner<'_> {
    fn visit_update_expression(&mut self, upd: &UpdateExpression<'a>) {
        if let Some(scoping) = self.scoping
            && matches!(upd.operator.as_str(), "++" | "--")
            && let Some(sym) = resolve_simple_target_symbol(scoping, &upd.argument)
        {
            self.stepped_syms.insert(sym);
        }
        walk::walk_update_expression(self, upd);
    }

    fn visit_assignment_expression(&mut self, assign: &AssignmentExpression<'a>) {
        if let Some(scoping) = self.scoping
            && let Some(lhs_sym) = assign
                .left
                .as_simple_assignment_target()
                .and_then(|t| resolve_simple_target_symbol(scoping, t))
        {
            match assign.operator.as_str() {
                "+=" | "-=" => {
                    self.stepped_syms.insert(lhs_sym);
                }
                "=" => {
                    if let Expression::BinaryExpression(bin) = unwrap_parens(&assign.right)
                        && matches!(bin.operator.as_str(), "+" | "-")
                        && (resolve_expr_symbol(scoping, &bin.left) == Some(lhs_sym)
                            || resolve_expr_symbol(scoping, &bin.right) == Some(lhs_sym))
                    {
                        self.stepped_syms.insert(lhs_sym);
                    }
                }
                _ => {}
            }
        }
        walk::walk_assignment_expression(self, assign);
    }

    fn visit_computed_member_expression(
        &mut self,
        comp: &oxc_ast::ast::ComputedMemberExpression<'a>,
    ) {
        self.mark_indexed_expr(&comp.expression);
        walk::walk_computed_member_expression(self, comp);
    }

    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        if let Expression::StaticMemberExpression(mem) = unwrap_parens(&call.callee)
            && matches!(
                mem.property.name.as_str(),
                "charCodeAt"
                    | "codePointAt"
                    | "charAt"
                    | "getUint8"
                    | "getInt8"
                    | "getUint16"
                    | "getInt16"
                    | "getUint32"
                    | "getInt32"
            )
            && let Some(arg0) = call.arguments.first().and_then(|a| a.as_expression())
        {
            self.mark_indexed_expr(arg0);
        }
        walk::walk_call_expression(self, call);
    }
}

/// Collect candidate VState `SymbolId`s read/written inside a leaf handler branch
/// (member bases, array push/pop targets, or mutated local state objects/arrays).
struct LeafStateCollector<'sc> {
    scoping: &'sc Scoping,
    syms: HashSet<SymbolId>,
}

impl<'sc> LeafStateCollector<'sc> {
    fn from_expr(scoping: &'sc Scoping, expr: &Expression<'_>) -> HashSet<SymbolId> {
        let mut c = Self {
            scoping,
            syms: HashSet::new(),
        };
        c.visit_expression(expr);
        c.syms
    }

    fn from_stmt(scoping: &'sc Scoping, stmt: &Statement<'_>) -> HashSet<SymbolId> {
        let mut c = Self {
            scoping,
            syms: HashSet::new(),
        };
        c.visit_statement(stmt);
        c.syms
    }

    fn from_stmts(scoping: &'sc Scoping, stmts: &[Statement<'_>]) -> HashSet<SymbolId> {
        let mut c = Self {
            scoping,
            syms: HashSet::new(),
        };
        for s in stmts {
            c.visit_statement(s);
        }
        c.syms
    }

    fn record_base_object(&mut self, expr: &Expression<'_>) {
        if let Expression::Identifier(id) = unwrap_parens(expr)
            && let Some(sym) = resolve_ident_symbol(self.scoping, id)
        {
            self.syms.insert(sym);
        }
    }
}

impl<'a> Visit<'a> for LeafStateCollector<'_> {
    fn visit_computed_member_expression(
        &mut self,
        comp: &oxc_ast::ast::ComputedMemberExpression<'a>,
    ) {
        self.record_base_object(&comp.object);
        walk::walk_computed_member_expression(self, comp);
    }

    fn visit_static_member_expression(&mut self, stat: &oxc_ast::ast::StaticMemberExpression<'a>) {
        self.record_base_object(&stat.object);
        walk::walk_static_member_expression(self, stat);
    }

    fn visit_assignment_expression(&mut self, assign: &AssignmentExpression<'a>) {
        if let Some(target) = assign.left.as_simple_assignment_target() {
            match target {
                SimpleAssignmentTarget::ComputedMemberExpression(comp) => {
                    self.record_base_object(&comp.object);
                }
                SimpleAssignmentTarget::StaticMemberExpression(stat) => {
                    self.record_base_object(&stat.object);
                }
                SimpleAssignmentTarget::AssignmentTargetIdentifier(id) => {
                    if let Some(sym) = resolve_ident_symbol(self.scoping, id) {
                        self.syms.insert(sym);
                    }
                }
                _ => {}
            }
        }
        walk::walk_assignment_expression(self, assign);
    }

    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        // Also track shared helper calls passing a state variable, e.g. `h0(state)`.
        for arg in &call.arguments {
            if let Some(Expression::Identifier(id)) = arg.as_expression().map(unwrap_parens)
                && let Some(sym) = resolve_ident_symbol(self.scoping, id)
            {
                self.syms.insert(sym);
            }
        }
        walk::walk_call_expression(self, call);
    }
}

#[derive(Default)]
struct DecisionTreeAcc {
    decision_nodes: usize,
    leaf_states: Vec<HashSet<SymbolId>>,
    has_relational_or_logical: bool,
    min_start: u32,
    max_end: u32,
}

impl DecisionTreeAcc {
    fn record_span(&mut self, span: Span) {
        if self.min_start == 0 && self.max_end == 0 {
            self.min_start = span.start;
            self.max_end = span.end;
        } else {
            self.min_start = self.min_start.min(span.start);
            self.max_end = self.max_end.max(span.end);
        }
    }
}

struct DecisionTreeAnalyzer<'sc> {
    scoping: &'sc Scoping,
    by_sym: HashMap<SymbolId, DecisionTreeAcc>,
    flag_aliases: HashMap<SymbolId, (SymbolId, DispatchOpClass)>,
}

impl<'sc> DecisionTreeAnalyzer<'sc> {
    fn new(scoping: &'sc Scoping) -> Self {
        Self {
            scoping,
            by_sym: HashMap::new(),
            flag_aliases: HashMap::new(),
        }
    }

    fn record_decision(&mut self, sym: SymbolId, span: Span, relational_or_logical: bool) {
        let acc = self.by_sym.entry(sym).or_default();
        acc.decision_nodes += 1;
        acc.record_span(span);
        if relational_or_logical {
            acc.has_relational_or_logical = true;
        }
    }

    fn record_leaf_expr(&mut self, sym: SymbolId, expr: &Expression<'_>) {
        let state = LeafStateCollector::from_expr(self.scoping, expr);
        let acc = self.by_sym.entry(sym).or_default();
        acc.record_span(expr.span());
        acc.leaf_states.push(state);
    }

    fn record_leaf_stmt(&mut self, sym: SymbolId, stmt: &Statement<'_>) {
        let state = LeafStateCollector::from_stmt(self.scoping, stmt);
        let acc = self.by_sym.entry(sym).or_default();
        acc.record_span(stmt.span());
        acc.leaf_states.push(state);
    }

    fn analyze_stmt(&mut self, stmt: &Statement<'_>, active: Option<SymbolId>) {
        match stmt {
            Statement::BlockStatement(block) => {
                if block.body.len() == 1 {
                    self.analyze_stmt(&block.body[0], active);
                    return;
                }
                let mut found_sub_decision = false;
                for s in &block.body {
                    let prev_decisions = active
                        .and_then(|sym| self.by_sym.get(&sym))
                        .map_or(0, |a| a.decision_nodes);
                    self.analyze_stmt(s, None);
                    if let Some(sym) = active {
                        let after = self.by_sym.get(&sym).map_or(0, |a| a.decision_nodes);
                        if after > prev_decisions {
                            found_sub_decision = true;
                        }
                    }
                }
                if let Some(sym) = active
                    && !found_sub_decision
                {
                    self.record_leaf_stmt(sym, stmt);
                }
            }
            Statement::ExpressionStatement(es) => {
                self.analyze_expr(&es.expression, active);
            }
            Statement::IfStatement(if_stmt) => {
                if let Some((sym, op_class)) =
                    extract_compared_symbol(self.scoping, &if_stmt.test, &mut self.flag_aliases)
                {
                    self.record_decision(
                        sym,
                        if_stmt.span,
                        op_class == DispatchOpClass::RelationalOrBit,
                    );
                    self.analyze_stmt(&if_stmt.consequent, Some(sym));
                    if let Some(alt) = if_stmt.alternate.as_ref() {
                        self.analyze_stmt(alt, Some(sym));
                    }
                    return;
                }
                if let Some(sym) = active {
                    self.record_leaf_stmt(sym, stmt);
                }
            }
            Statement::SwitchStatement(sw) => {
                if let Some(sym) = resolve_expr_symbol(self.scoping, &sw.discriminant) {
                    self.record_decision(sym, sw.span, false);
                    for case in &sw.cases {
                        let prev = self.by_sym.get(&sym).map_or(0, |a| a.decision_nodes);
                        for s in &case.consequent {
                            self.analyze_stmt(s, None);
                        }
                        let after = self.by_sym.get(&sym).map_or(0, |a| a.decision_nodes);
                        if after == prev {
                            let state = LeafStateCollector::from_stmts(self.scoping, &case.consequent);
                            let acc = self.by_sym.entry(sym).or_default();
                            acc.record_span(case.span);
                            acc.leaf_states.push(state);
                        }
                    }
                    return;
                }
                if let Some(sym) = active {
                    self.record_leaf_stmt(sym, stmt);
                }
            }
            _ => {
                if let Some(sym) = active {
                    self.record_leaf_stmt(sym, stmt);
                }
            }
        }
    }

    fn analyze_expr(&mut self, expr: &Expression<'_>, active: Option<SymbolId>) {
        let inner = unwrap_parens(expr);
        match inner {
            Expression::SequenceExpression(seq) => {
                let mut found_decision = false;
                for e in &seq.expressions {
                    let prev = active
                        .and_then(|s| self.by_sym.get(&s))
                        .map_or(0, |a| a.decision_nodes);
                    self.analyze_expr(e, active);
                    if let Some(sym) = active
                        && self.by_sym.get(&sym).map_or(0, |a| a.decision_nodes) > prev
                    {
                        found_decision = true;
                    }
                }
                if let Some(sym) = active
                    && !found_decision
                    && seq.expressions.is_empty()
                {
                    self.record_leaf_expr(sym, inner);
                }
            }
            Expression::ConditionalExpression(cond) => {
                if let Some((sym, _)) =
                    extract_compared_symbol(self.scoping, &cond.test, &mut self.flag_aliases)
                {
                    self.record_decision(sym, cond.span, true);
                    self.analyze_expr(&cond.consequent, Some(sym));
                    self.analyze_expr(&cond.alternate, Some(sym));
                    return;
                }
                if let Some(sym) = active {
                    self.record_leaf_expr(sym, inner);
                }
            }
            Expression::LogicalExpression(log) => {
                match log.operator.as_str() {
                    "||" => {
                        // Pattern 1: `(cond) && true_branch || false_branch`
                        if let Expression::LogicalExpression(lhs_and) = unwrap_parens(&log.left)
                            && lhs_and.operator.as_str() == "&&"
                            && let Some((sym, _)) = extract_compared_symbol(
                                self.scoping,
                                &lhs_and.left,
                                &mut self.flag_aliases,
                            )
                        {
                            self.record_decision(sym, log.span, true);
                            self.analyze_expr(&lhs_and.right, Some(sym));
                            self.analyze_expr(&log.right, Some(sym));
                            return;
                        }
                        // Pattern 2: `(cond) || fallback_branch`
                        if let Some((sym, _)) = extract_compared_symbol(
                            self.scoping,
                            &log.left,
                            &mut self.flag_aliases,
                        ) {
                            self.record_decision(sym, log.span, true);
                            self.analyze_expr(&log.right, Some(sym));
                            return;
                        }
                        // Pattern 3: Chain `(op === 0 && h0()) || (op === 1 && h1()) || hDefault()`
                        let before_keys: HashMap<SymbolId, usize> = self
                            .by_sym
                            .iter()
                            .map(|(&k, v)| (k, v.decision_nodes))
                            .collect();
                        self.analyze_expr(&log.left, active);
                        let dominant_sym = active.or_else(|| {
                            self.by_sym
                                .iter()
                                .filter(|(k, v)| {
                                    v.decision_nodes > before_keys.get(k).copied().unwrap_or(0)
                                })
                                .max_by_key(|(_, v)| v.leaf_states.len())
                                .map(|(&k, _)| k)
                        });
                        if let Some(sym) = dominant_sym {
                            self.analyze_expr(&log.right, Some(sym));
                            return;
                        }
                        if let Some(sym) = active {
                            self.record_leaf_expr(sym, inner);
                        }
                    }
                    "&&" => {
                        if let Some((sym, _)) = extract_compared_symbol(
                            self.scoping,
                            &log.left,
                            &mut self.flag_aliases,
                        ) {
                            self.record_decision(sym, log.span, true);
                            self.analyze_expr(&log.right, Some(sym));
                            return;
                        }
                        if let Some(sym) = active {
                            self.record_leaf_expr(sym, inner);
                        }
                    }
                    _ => {
                        if let Some(sym) = active {
                            self.record_leaf_expr(sym, inner);
                        }
                    }
                }
            }
            _ => {
                if let Some(sym) = active {
                    self.record_leaf_expr(sym, inner);
                }
            }
        }
    }

    fn into_candidates(
        self,
        loop_kind: &str,
        vip: Option<SymbolId>,
        has_back_edge: bool,
    ) -> Vec<VmDispatcherCandidate> {
        let mut out = Vec::new();
        let vip_name = vip.map(|s| self.scoping.symbol_name(s).to_owned());

        let mut entries: Vec<(SymbolId, DecisionTreeAcc)> = self.by_sym.into_iter().collect();
        entries.sort_by_key(|(sym, _)| sym.index());

        for (disc_sym, acc) in entries {
            let leaf_count = acc.leaf_states.len();
            if leaf_count < MIN_DECISION_TREE_LEAVES || acc.decision_nodes < 2 {
                continue;
            }

            // Universal Invariant #3: Shared VState (>= 50% of leaves share an array/object SymbolId).
            let mut state_freq: HashMap<SymbolId, usize> = HashMap::new();
            for leaf_set in &acc.leaf_states {
                for &st_sym in leaf_set {
                    if st_sym == disc_sym || Some(st_sym) == vip {
                        continue;
                    }
                    *state_freq.entry(st_sym).or_insert(0) += 1;
                }
            }
            let mut shared_syms: Vec<(SymbolId, usize)> = state_freq
                .into_iter()
                .filter(|&(_, count)| count * 2 >= leaf_count)
                .collect();
            shared_syms.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.index().cmp(&b.0.index())));
            let shared_state_symbols: Vec<String> = shared_syms
                .into_iter()
                .take(8)
                .map(|(s, _)| self.scoping.symbol_name(s).to_owned())
                .collect();

            let mut score: f32 = if leaf_count >= 32 { 0.45 } else { 0.35 };
            if has_back_edge {
                score += 0.20;
            }
            if vip.is_some() {
                score += 0.20;
            }
            if !shared_state_symbols.is_empty() {
                score += 0.15;
            }
            score = score.min(1.0);

            let kind = if acc.has_relational_or_logical {
                "binary_search_tree_dispatcher"
            } else {
                "cfg_hub_dispatcher"
            };

            out.push(VmDispatcherCandidate {
                kind: kind.to_owned(),
                loop_kind: loop_kind.to_owned(),
                switch_cases: leaf_count,
                start: acc.min_start,
                end: acc.max_end,
                discriminant: truncate_snippet(self.scoping.symbol_name(disc_sym)),
                confidence_score: score,
                vip_symbol: vip_name.clone(),
                shared_state_symbols,
            });
        }
        out
    }
}

fn compute_switch_invariants(
    scoping: &Scoping,
    stmt: &SwitchStatement<'_>,
    loop_vip: Option<SymbolId>,
    has_back_edge: bool,
) -> (f32, Option<String>, Vec<String>) {
    let case_count = stmt.cases.len();
    let disc_sym = resolve_expr_symbol(scoping, &stmt.discriminant);
    let mut state_freq: HashMap<SymbolId, usize> = HashMap::new();
    let mut non_empty_cases = 0usize;
    for case in &stmt.cases {
        if case.consequent.is_empty() {
            continue;
        }
        non_empty_cases += 1;
        let leaf_set = LeafStateCollector::from_stmts(scoping, &case.consequent);
        for st_sym in leaf_set {
            if Some(st_sym) == disc_sym || Some(st_sym) == loop_vip {
                continue;
            }
            *state_freq.entry(st_sym).or_insert(0) += 1;
        }
    }
    let threshold = non_empty_cases.max(1);
    let mut shared: Vec<(SymbolId, usize)> = state_freq
        .into_iter()
        .filter(|&(_, c)| c * 2 >= threshold)
        .collect();
    shared.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.index().cmp(&b.0.index())));
    let shared_state_symbols: Vec<String> = shared
        .into_iter()
        .take(8)
        .map(|(s, _)| scoping.symbol_name(s).to_owned())
        .collect();

    let mut score: f32 = if case_count >= 12 {
        0.45
    } else if case_count >= 4 {
        0.30
    } else {
        0.20
    };
    if has_back_edge {
        score += 0.20;
    }
    if loop_vip.is_some() {
        score += 0.20;
    }
    if !shared_state_symbols.is_empty() {
        score += 0.15;
    }
    (
        score.min(1.0),
        loop_vip.map(|s| scoping.symbol_name(s).to_owned()),
        shared_state_symbols,
    )
}

// ---------------------------------------------------------------------------
// Self-Reflection (`Function.prototype.toString`) Static + Runtime Detector
// ---------------------------------------------------------------------------

/// Preorder function metadata used by WP2, WP3, and WP6 (`FunctionId = 0..N`).
#[derive(Debug, Clone)]
pub(crate) struct IndexedFunction {
    pub function_id: u32,
    pub name: String,
    pub span: Span,
    pub symbol_id: Option<SymbolId>,
    pub source_text_observed: bool,
}

pub(crate) fn analyze_functions_and_self_reflection(
    program: &Program<'_>,
    scoping: &Scoping,
    runtime_spans: &[SpanRange],
) -> (Vec<IndexedFunction>, HashSet<SymbolId>, Vec<String>) {
    struct SelfReflScanner<'sc> {
        scoping: &'sc Scoping,
        functions: Vec<IndexedFunction>,
        fn_stack: Vec<usize>,
        observed_fn_indices: HashSet<usize>,
        observed_symbols: HashSet<SymbolId>,
        pending_fn_binding: Option<(String, Option<SymbolId>)>,
    }

    impl<'sc> SelfReflScanner<'sc> {
        fn mark_expr_observed(&mut self, expr: &Expression<'_>) {
            match unwrap_parens(expr) {
                Expression::Identifier(id) => {
                    if let Some(sym) = resolve_ident_symbol(self.scoping, id) {
                        self.observed_symbols.insert(sym);
                    }
                }
                Expression::StaticMemberExpression(mem)
                    if mem.property.name.as_str() == "callee"
                        && matches!(unwrap_parens(&mem.object), Expression::Identifier(id) if id.name.as_str() == "arguments") =>
                {
                    if let Some(&idx) = self.fn_stack.last() {
                        self.observed_fn_indices.insert(idx);
                    }
                }
                _ => {}
            }
        }
    }

    impl<'a> Visit<'a> for SelfReflScanner<'_> {
        fn visit_variable_declarator(&mut self, decl: &VariableDeclarator<'a>) {
            let mut prev = None;
            let mut set = false;
            if let (Some(ident), Some(init)) =
                (decl.id.get_binding_identifier(), decl.init.as_ref())
                && is_function_like_expr(init)
            {
                prev = self
                    .pending_fn_binding
                    .replace((ident.name.as_str().to_owned(), ident.symbol_id.get()));
                set = true;
            }
            walk::walk_variable_declarator(self, decl);
            if set {
                self.pending_fn_binding = prev;
            }
        }

        fn visit_function(&mut self, func: &Function<'a>, flags: ScopeFlags) {
            let bound = self.pending_fn_binding.take();
            let (name, sym) = if let Some(id) = func.id.as_ref() {
                (
                    id.name.as_str().to_owned(),
                    id.symbol_id.get().or_else(|| bound.and_then(|(_, s)| s)),
                )
            } else if let Some((bname, bsym)) = bound {
                (bname, bsym)
            } else {
                ("<anonymous>".to_owned(), None)
            };
            let idx = self.functions.len();
            self.functions.push(IndexedFunction {
                function_id: idx as u32,
                name,
                span: func.span,
                symbol_id: sym,
                source_text_observed: false,
            });
            self.fn_stack.push(idx);
            walk::walk_function(self, func, flags);
            let _ = self.fn_stack.pop();
        }

        fn visit_arrow_function_expression(&mut self, arrow: &ArrowFunctionExpression<'a>) {
            let (name, sym) = self
                .pending_fn_binding
                .take()
                .unwrap_or_else(|| ("<arrow>".to_owned(), None));
            let idx = self.functions.len();
            self.functions.push(IndexedFunction {
                function_id: idx as u32,
                name,
                span: arrow.span,
                symbol_id: sym,
                source_text_observed: false,
            });
            self.fn_stack.push(idx);
            walk::walk_arrow_function_expression(self, arrow);
            let _ = self.fn_stack.pop();
        }

        fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
            match unwrap_parens(&call.callee) {
                // `fn.toString()` or `arguments.callee.toString()`
                Expression::StaticMemberExpression(mem)
                    if mem.property.name.as_str() == "toString" =>
                {
                    self.mark_expr_observed(&mem.object);
                }
                // `Function.prototype.toString.call(fn)` / `.apply(fn, ...)`
                Expression::StaticMemberExpression(mem)
                    if matches!(mem.property.name.as_str(), "call" | "apply") =>
                {
                    if let Expression::StaticMemberExpression(inner) = unwrap_parens(&mem.object)
                        && inner.property.name.as_str() == "toString"
                        && let Some(arg0) = call.arguments.first().and_then(|a| a.as_expression())
                    {
                        self.mark_expr_observed(arg0);
                    }
                }
                // `String(fn)`
                Expression::Identifier(id) if id.name.as_str() == "String" => {
                    if let Some(arg0) = call.arguments.first().and_then(|a| a.as_expression()) {
                        self.mark_expr_observed(arg0);
                    }
                }
                _ => {}
            }
            walk::walk_call_expression(self, call);
        }

        fn visit_binary_expression(&mut self, bin: &oxc_ast::ast::BinaryExpression<'a>) {
            // `"" + fn` or `fn + ""`
            if bin.operator.as_str() == "+" {
                if matches!(unwrap_parens(&bin.left), Expression::StringLiteral(_)) {
                    self.mark_expr_observed(&bin.right);
                }
                if matches!(unwrap_parens(&bin.right), Expression::StringLiteral(_)) {
                    self.mark_expr_observed(&bin.left);
                }
            }
            walk::walk_binary_expression(self, bin);
        }
    }

    let mut scanner = SelfReflScanner {
        scoping,
        functions: Vec::new(),
        fn_stack: Vec::new(),
        observed_fn_indices: HashSet::new(),
        observed_symbols: HashSet::new(),
        pending_fn_binding: None,
    };
    scanner.visit_program(program);

    let mut warnings = Vec::new();
    for (idx, func) in scanner.functions.iter_mut().enumerate() {
        let sym_hit = func
            .symbol_id
            .is_some_and(|s| scanner.observed_symbols.contains(&s));
        let idx_hit = scanner.observed_fn_indices.contains(&idx);
        let runtime_hit = runtime_spans
            .iter()
            .any(|r| r.start < func.span.end && r.end > func.span.start);
        if sym_hit || idx_hit || runtime_hit {
            func.source_text_observed = true;
            if let Some(sym) = func.symbol_id {
                scanner.observed_symbols.insert(sym);
            }
            warnings.push(format!(
                "SOURCE_TEXT_OBSERVED: preserved function '{}' (id={}, {}..{}) against toString tampering",
                func.name, func.function_id, func.span.start, func.span.end
            ));
        }
    }

    (scanner.functions, scanner.observed_symbols, warnings)
}

struct PendingSwitch {
    case_count: usize,
    start: u32,
    end: u32,
    discriminant: String,
    confidence_score: f32,
    vip_symbol: Option<String>,
    shared_state_symbols: Vec<String>,
}

struct FnFrame {
    names: Vec<String>,
    has_self_call: bool,
    non_loop_switches: Vec<PendingSwitch>,
    recursive_tree_candidates: Vec<VmDispatcherCandidate>,
}

struct PendingHandlerCall {
    table_name: String,
    discriminant: String,
    loop_kind: &'static str,
    start: u32,
    end: u32,
}

struct FactsCollector<'src, 'sc> {
    source: &'src str,
    scoping: &'sc Scoping,
    facts: SourceFacts,
    loop_stack: Vec<(&'static str, Option<SymbolId>)>,
    fn_stack: Vec<FnFrame>,
    pending_fn_name: Option<String>,
    pending_table_name: Option<String>,
    handler_tables: HashMap<String, usize>,
    pending_handler_calls: Vec<PendingHandlerCall>,
    visited_else_if_starts: HashSet<u32>,
    next_fn_id: u32,
    observed_fn_ids: HashSet<u32>,
}

impl<'src, 'sc> FactsCollector<'src, 'sc> {
    fn new(
        source: &'src str,
        scoping: &'sc Scoping,
        symbol_count: usize,
        observed_fn_ids: HashSet<u32>,
        self_reflection_warnings: Vec<String>,
    ) -> Self {
        Self {
            source,
            scoping,
            facts: SourceFacts {
                symbol_count,
                self_reflection_warnings,
                ..SourceFacts::default()
            },
            loop_stack: Vec::new(),
            fn_stack: Vec::new(),
            pending_fn_name: None,
            pending_table_name: None,
            handler_tables: HashMap::new(),
            pending_handler_calls: Vec::new(),
            visited_else_if_starts: HashSet::new(),
            next_fn_id: 0,
            observed_fn_ids,
        }
    }

    fn push_dispatcher(&mut self, cand: VmDispatcherCandidate) {
        if self.facts.vm_dispatchers.len() >= MAX_DISPATCHERS {
            return;
        }
        let duplicate = self.facts.vm_dispatchers.iter().any(|existing| {
            existing.start == cand.start
                && existing.end == cand.end
                && existing.kind == cand.kind
                && existing.discriminant == cand.discriminant
        });
        if !duplicate {
            self.facts.vm_dispatchers.push(cand);
        }
    }

    fn flush_fn_frame(&mut self, frame: FnFrame) {
        for sw in frame.non_loop_switches {
            if self.facts.vm_dispatchers.len() >= MAX_DISPATCHERS {
                break;
            }
            if frame.has_self_call {
                self.push_dispatcher(VmDispatcherCandidate {
                    kind: "recursive_switch_dispatcher".to_owned(),
                    loop_kind: "recursive".to_owned(),
                    switch_cases: sw.case_count,
                    start: sw.start,
                    end: sw.end,
                    discriminant: sw.discriminant,
                    confidence_score: (sw.confidence_score + 0.20).min(1.0),
                    vip_symbol: sw.vip_symbol,
                    shared_state_symbols: sw.shared_state_symbols,
                });
            } else if sw.case_count >= 8 {
                self.push_dispatcher(VmDispatcherCandidate {
                    kind: "large_switch_table".to_owned(),
                    loop_kind: "none".to_owned(),
                    switch_cases: sw.case_count,
                    start: sw.start,
                    end: sw.end,
                    discriminant: sw.discriminant,
                    confidence_score: sw.confidence_score,
                    vip_symbol: sw.vip_symbol,
                    shared_state_symbols: sw.shared_state_symbols,
                });
            }
        }
        if frame.has_self_call {
            for cand in frame.recursive_tree_candidates {
                self.push_dispatcher(cand);
            }
        }
    }

    fn check_if_else_opcode_chain(&mut self, head: &IfStatement<'_>) {
        if self.facts.vm_dispatchers.len() >= MAX_DISPATCHERS {
            return;
        }
        let Some((lhs, lhs_lit, rhs, rhs_lit)) = extract_eq_operands(self.source, &head.test)
        else {
            return;
        };

        let mut candidates: Vec<String> = Vec::with_capacity(2);
        if !lhs_lit {
            candidates.push(lhs);
        }
        if !rhs_lit && !candidates.contains(&rhs) {
            candidates.push(rhs);
        }
        if candidates.is_empty() {
            return;
        }

        let mut chain_len = 1usize;
        let mut chain_end = head.span.end;
        let mut cursor = head;

        while let Some(alt) = cursor.alternate.as_ref() {
            let Some(next_if) = next_chained_if(alt) else {
                chain_end = alt.span().end;
                break;
            };
            let Some((nl, _, nr, _)) = extract_eq_operands(self.source, &next_if.test) else {
                break;
            };
            let narrowed: Vec<String> = candidates
                .iter()
                .filter(|c| *c == &nl || *c == &nr)
                .cloned()
                .collect();
            if narrowed.is_empty() {
                break;
            }
            self.visited_else_if_starts.insert(next_if.span.start);
            candidates = narrowed;
            chain_len += 1;
            chain_end = next_if.span.end;
            cursor = next_if;
        }

        if chain_len >= MIN_IF_ELSE_OPCODE_BRANCHES
            && let Some(discriminant) = candidates.into_iter().next()
        {
            let (loop_kind, loop_vip) = self
                .loop_stack
                .last()
                .copied()
                .unwrap_or(("none", None));
            let score = if loop_kind != "none" { 0.65 } else { 0.45 };
            self.push_dispatcher(VmDispatcherCandidate {
                kind: "if_else_opcode_chain".to_owned(),
                loop_kind: loop_kind.to_owned(),
                switch_cases: chain_len,
                start: head.span.start,
                end: chain_end,
                discriminant: truncate_snippet(&discriminant),
                confidence_score: score,
                vip_symbol: loop_vip.map(|s| self.scoping.symbol_name(s).to_owned()),
                shared_state_symbols: Vec::new(),
            });
        }
    }

    fn finalize_handler_calls(&mut self) {
        let calls = std::mem::take(&mut self.pending_handler_calls);
        for call in calls {
            if self.facts.vm_dispatchers.len() >= MAX_DISPATCHERS {
                break;
            }
            if let Some(&handler_count) = self.handler_tables.get(&call.table_name) {
                let score = if call.loop_kind != "none" { 0.70 } else { 0.50 };
                self.push_dispatcher(VmDispatcherCandidate {
                    kind: "handler_table_dispatcher".to_owned(),
                    loop_kind: call.loop_kind.to_owned(),
                    switch_cases: handler_count,
                    start: call.start,
                    end: call.end,
                    discriminant: call.discriminant,
                    confidence_score: score,
                    vip_symbol: None,
                    shared_state_symbols: Vec::new(),
                });
            }
        }
    }

    fn analyze_loop_body(&mut self, loop_kind: &'static str, body: &Statement<'_>, vip: Option<SymbolId>) {
        let mut analyzer = DecisionTreeAnalyzer::new(self.scoping);
        analyzer.analyze_stmt(body, None);
        for cand in analyzer.into_candidates(loop_kind, vip, true) {
            self.push_dispatcher(cand);
        }
    }
}

impl<'a> Visit<'a> for FactsCollector<'_, '_> {
    fn visit_function(&mut self, func: &Function<'a>, flags: ScopeFlags) {
        let fn_id = self.next_fn_id;
        self.next_fn_id = self.next_fn_id.saturating_add(1);

        let mut names = Vec::with_capacity(2);
        if let Some(id) = func.id.as_ref() {
            names.push(id.name.as_str().to_owned());
        }
        if let Some(bound_name) = self.pending_fn_name.take()
            && !names.contains(&bound_name)
        {
            names.push(bound_name);
        }

        if self.facts.functions.len() < MAX_FUNCTIONS {
            let name = names
                .first()
                .cloned()
                .unwrap_or_else(|| "<anonymous>".to_owned());
            self.facts.functions.push(FunctionFact {
                name,
                start: func.span.start,
                end: func.span.end,
                param_count: func.params.items.len(),
                is_async: func.r#async,
                is_generator: func.generator,
                function_id: fn_id,
                source_text_observed: self.observed_fn_ids.contains(&fn_id),
            });
        }

        let recursive_tree_candidates = if let Some(body) = func.body.as_ref() {
            let vip = VipInductionScanner::scan_stmts(self.scoping, &body.statements);
            let mut analyzer = DecisionTreeAnalyzer::new(self.scoping);
            for s in &body.statements {
                analyzer.analyze_stmt(s, None);
            }
            analyzer.into_candidates("recursive", vip, true)
        } else {
            Vec::new()
        };

        let saved_loops = std::mem::take(&mut self.loop_stack);
        self.fn_stack.push(FnFrame {
            names,
            has_self_call: false,
            non_loop_switches: Vec::new(),
            recursive_tree_candidates,
        });
        walk::walk_function(self, func, flags);
        if let Some(frame) = self.fn_stack.pop() {
            self.flush_fn_frame(frame);
        }
        self.loop_stack = saved_loops;
    }

    fn visit_arrow_function_expression(&mut self, arrow: &ArrowFunctionExpression<'a>) {
        let fn_id = self.next_fn_id;
        self.next_fn_id = self.next_fn_id.saturating_add(1);

        let mut names = Vec::with_capacity(1);
        if let Some(bound_name) = self.pending_fn_name.take() {
            if self.facts.functions.len() < MAX_FUNCTIONS {
                self.record_arrow(&bound_name, arrow, fn_id);
            }
            names.push(bound_name);
        }

        let recursive_tree_candidates = match &arrow.body {
            ArrowFunctionBody::FunctionBody(block) => {
                let vip = VipInductionScanner::scan_stmts(self.scoping, &block.statements);
                let mut analyzer = DecisionTreeAnalyzer::new(self.scoping);
                for s in &block.statements {
                    analyzer.analyze_stmt(s, None);
                }
                analyzer.into_candidates("recursive", vip, true)
            }
            other => {
                if let Some(expr) = other.as_expression() {
                    let mut analyzer = DecisionTreeAnalyzer::new(self.scoping);
                    analyzer.analyze_expr(expr, None);
                    analyzer.into_candidates("recursive", None, true)
                } else {
                    Vec::new()
                }
            }
        };

        let saved_loops = std::mem::take(&mut self.loop_stack);
        self.fn_stack.push(FnFrame {
            names,
            has_self_call: false,
            non_loop_switches: Vec::new(),
            recursive_tree_candidates,
        });
        walk::walk_arrow_function_expression(self, arrow);
        if let Some(frame) = self.fn_stack.pop() {
            self.flush_fn_frame(frame);
        }
        self.loop_stack = saved_loops;
    }

    fn visit_variable_declarator(&mut self, decl: &VariableDeclarator<'a>) {
        let mut prev_fn = None;
        let mut prev_tbl = None;
        let mut set_fn = false;
        let mut set_tbl = false;

        if let (Some(ident), Some(init)) = (decl.id.get_binding_identifier(), decl.init.as_ref()) {
            let unwrapped = unwrap_parens(init);
            if is_function_like_expr(unwrapped) {
                prev_fn = self
                    .pending_fn_name
                    .replace(ident.name.as_str().to_owned());
                set_fn = true;
            } else if matches!(
                unwrapped,
                Expression::ArrayExpression(_) | Expression::ObjectExpression(_)
            ) {
                prev_tbl = self
                    .pending_table_name
                    .replace(ident.name.as_str().to_owned());
                set_tbl = true;
            }
        }

        walk::walk_variable_declarator(self, decl);

        if set_fn {
            self.pending_fn_name = prev_fn;
        }
        if set_tbl {
            self.pending_table_name = prev_tbl;
        }
    }

    fn visit_assignment_expression(&mut self, assign: &AssignmentExpression<'a>) {
        let mut prev_fn = None;
        let mut prev_tbl = None;
        let mut set_fn = false;
        let mut set_tbl = false;

        if assign.operator.as_str() == "="
            && let Some(name) = assign
                .left
                .as_simple_assignment_target()
                .and_then(SimpleAssignmentTarget::get_identifier_name)
        {
            let unwrapped = unwrap_parens(&assign.right);
            if is_function_like_expr(unwrapped) {
                prev_fn = self.pending_fn_name.replace(name.to_owned());
                set_fn = true;
            } else if matches!(
                unwrapped,
                Expression::ArrayExpression(_) | Expression::ObjectExpression(_)
            ) {
                prev_tbl = self.pending_table_name.replace(name.to_owned());
                set_tbl = true;
            }
        }

        walk::walk_assignment_expression(self, assign);

        if set_fn {
            self.pending_fn_name = prev_fn;
        }
        if set_tbl {
            self.pending_table_name = prev_tbl;
        }
    }

    fn visit_array_expression(&mut self, arr: &ArrayExpression<'a>) {
        let table_name = self.pending_table_name.take();
        let fn_count = arr
            .elements
            .iter()
            .filter(|el| el.as_expression().is_some_and(is_function_like_expr))
            .count();
        if fn_count >= MIN_HANDLER_TABLE_ENTRIES {
            if let Some(ref name) = table_name {
                self.handler_tables.insert(name.clone(), fn_count);
            }
            let loop_kind = self.loop_stack.last().map_or("none", |(k, _)| *k);
            self.push_dispatcher(VmDispatcherCandidate {
                kind: "handler_table_dispatcher".to_owned(),
                loop_kind: loop_kind.to_owned(),
                switch_cases: fn_count,
                start: arr.span.start,
                end: arr.span.end,
                discriminant: table_name.unwrap_or_else(|| "array_handler_table".to_owned()),
                confidence_score: 0.55,
                vip_symbol: None,
                shared_state_symbols: Vec::new(),
            });
        }
        walk::walk_array_expression(self, arr);
    }

    fn visit_object_expression(&mut self, obj: &ObjectExpression<'a>) {
        let table_name = self.pending_table_name.take();
        let fn_count = obj
            .properties
            .iter()
            .filter(|prop| match prop {
                ObjectPropertyKind::ObjectProperty(p) => is_function_like_expr(&p.value),
                ObjectPropertyKind::MethodProperty(m) => m.kind == ObjectMethodKind::Method,
                ObjectPropertyKind::SpreadProperty(_) => false,
            })
            .count();
        if fn_count >= MIN_HANDLER_TABLE_ENTRIES {
            if let Some(ref name) = table_name {
                self.handler_tables.insert(name.clone(), fn_count);
            }
            let loop_kind = self.loop_stack.last().map_or("none", |(k, _)| *k);
            self.push_dispatcher(VmDispatcherCandidate {
                kind: "handler_table_dispatcher".to_owned(),
                loop_kind: loop_kind.to_owned(),
                switch_cases: fn_count,
                start: obj.span.start,
                end: obj.span.end,
                discriminant: table_name.unwrap_or_else(|| "object_handler_table".to_owned()),
                confidence_score: 0.55,
                vip_symbol: None,
                shared_state_symbols: Vec::new(),
            });
        }
        walk::walk_object_expression(self, obj);
    }

    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        if self.facts.call_sites.len() < MAX_CALL_SITES {
            let callee = truncate_snippet(safe_slice(self.source, call.callee.span()));
            self.facts.call_sites.push(CallSiteFact {
                callee,
                arg_count: call.arguments.len(),
                start: call.span.start,
                end: call.span.end,
            });
        }

        if let Some(called_name) = extract_called_fn_name(&call.callee) {
            for frame in self.fn_stack.iter_mut().rev() {
                if frame.names.iter().any(|n| n == called_name) {
                    frame.has_self_call = true;
                    break;
                }
            }
        }

        let computed_callee = match unwrap_parens(&call.callee) {
            Expression::ComputedMemberExpression(comp) => Some(comp),
            Expression::StaticMemberExpression(mem)
                if matches!(mem.property.name.as_str(), "call" | "apply") =>
            {
                if let Expression::ComputedMemberExpression(comp) = unwrap_parens(&mem.object) {
                    Some(comp)
                } else {
                    None
                }
            }
            _ => None,
        };
        if let Some(comp) = computed_callee
            && let Expression::Identifier(tbl_id) = unwrap_parens(&comp.object)
        {
            self.pending_handler_calls.push(PendingHandlerCall {
                table_name: tbl_id.name.as_str().to_owned(),
                discriminant: truncate_snippet(safe_slice(self.source, comp.span)),
                loop_kind: self.loop_stack.last().map_or("none", |(k, _)| *k),
                start: call.span.start,
                end: call.span.end,
            });
        }

        walk::walk_call_expression(self, call);
    }

    fn visit_string_literal(&mut self, lit: &StringLiteral<'a>) {
        if self.facts.strings.len() < MAX_STRINGS {
            let value = match lit.value.as_str() {
                Some(s) => truncate_snippet(s),
                None => truncate_snippet(safe_slice(self.source, lit.span)),
            };
            self.facts.strings.push(StringFact {
                value,
                start: lit.span.start,
                end: lit.span.end,
            });
        }
        walk::walk_string_literal(self, lit);
    }

    fn visit_while_statement(&mut self, stmt: &WhileStatement<'a>) {
        let vip = VipInductionScanner::scan_stmt(self.scoping, &stmt.body);
        self.loop_stack.push(("while", vip));
        self.analyze_loop_body("while", &stmt.body, vip);
        walk::walk_while_statement(self, stmt);
        let _ = self.loop_stack.pop();
    }

    fn visit_do_while_statement(&mut self, stmt: &DoWhileStatement<'a>) {
        let vip = VipInductionScanner::scan_stmt(self.scoping, &stmt.body);
        self.loop_stack.push(("do_while", vip));
        self.analyze_loop_body("do_while", &stmt.body, vip);
        walk::walk_do_while_statement(self, stmt);
        let _ = self.loop_stack.pop();
    }

    fn visit_for_statement(&mut self, stmt: &ForStatement<'a>) {
        let mut scanner = VipInductionScanner {
            scoping: Some(self.scoping),
            stepped_syms: HashSet::new(),
            indexed_syms: HashSet::new(),
        };
        if let Some(test) = stmt.test.as_ref() {
            scanner.visit_expression(test);
        }
        if let Some(upd) = stmt.update.as_ref() {
            scanner.visit_expression(upd);
        }
        scanner.visit_statement(&stmt.body);
        let vip = scanner.pick_vip();

        self.loop_stack.push(("for", vip));
        self.analyze_loop_body("for", &stmt.body, vip);
        walk::walk_for_statement(self, stmt);
        let _ = self.loop_stack.pop();
    }

    fn visit_if_statement(&mut self, stmt: &IfStatement<'a>) {
        if !self.visited_else_if_starts.contains(&stmt.span.start) {
            self.check_if_else_opcode_chain(stmt);
        }
        walk::walk_if_statement(self, stmt);
    }

    fn visit_switch_statement(&mut self, stmt: &SwitchStatement<'a>) {
        let case_count = stmt.cases.len();
        if let Some((loop_kind, loop_vip)) = self.loop_stack.last().copied() {
            if self.facts.vm_dispatchers.len() < MAX_DISPATCHERS && case_count >= 2 {
                let discriminant =
                    truncate_snippet(safe_slice(self.source, stmt.discriminant.span()));
                let (confidence_score, vip_symbol, shared_state_symbols) =
                    compute_switch_invariants(self.scoping, stmt, loop_vip, true);
                self.push_dispatcher(VmDispatcherCandidate {
                    kind: "loop_switch_dispatcher".to_owned(),
                    loop_kind: loop_kind.to_owned(),
                    switch_cases: case_count,
                    start: stmt.span.start,
                    end: stmt.span.end,
                    discriminant,
                    confidence_score,
                    vip_symbol,
                    shared_state_symbols,
                });
            }
        } else if let Some(frame) = self.fn_stack.last_mut() {
            if case_count >= MIN_RECURSIVE_SWITCH_CASES {
                let discriminant =
                    truncate_snippet(safe_slice(self.source, stmt.discriminant.span()));
                let (confidence_score, vip_symbol, shared_state_symbols) =
                    compute_switch_invariants(self.scoping, stmt, None, false);
                frame.non_loop_switches.push(PendingSwitch {
                    case_count,
                    start: stmt.span.start,
                    end: stmt.span.end,
                    discriminant,
                    confidence_score,
                    vip_symbol,
                    shared_state_symbols,
                });
            }
        } else if self.facts.vm_dispatchers.len() < MAX_DISPATCHERS && case_count >= 8 {
            let discriminant = truncate_snippet(safe_slice(self.source, stmt.discriminant.span()));
            let (confidence_score, vip_symbol, shared_state_symbols) =
                compute_switch_invariants(self.scoping, stmt, None, false);
            self.push_dispatcher(VmDispatcherCandidate {
                kind: "large_switch_table".to_owned(),
                loop_kind: "none".to_owned(),
                switch_cases: case_count,
                start: stmt.span.start,
                end: stmt.span.end,
                discriminant,
                confidence_score,
                vip_symbol,
                shared_state_symbols,
            });
        }
        walk::walk_switch_statement(self, stmt);
    }
}

impl FactsCollector<'_, '_> {
    fn record_arrow(&mut self, name: &str, arrow: &ArrowFunctionExpression<'_>, fn_id: u32) {
        self.facts.functions.push(FunctionFact {
            name: name.to_owned(),
            start: arrow.span.start,
            end: arrow.span.end,
            param_count: arrow.params.items.len(),
            is_async: arrow.r#async,
            is_generator: false,
            function_id: fn_id,
            source_text_observed: self.observed_fn_ids.contains(&fn_id),
        });
    }
}

pub fn extract_facts(source: &str, program: &Program<'_>) -> SourceFacts {
    extract_facts_with_runtime_spans(source, program, &[])
}

pub fn extract_facts_with_runtime_spans(
    source: &str,
    program: &Program<'_>,
    runtime_reflection_spans: &[SpanRange],
) -> SourceFacts {
    let semantic_ret = SemanticBuilder::new().build(program);
    let scoping = semantic_ret.semantic.scoping();
    let symbol_count = scoping.symbol_ids().count();
    let (indexed_fns, _obs_syms, warnings) =
        analyze_functions_and_self_reflection(program, scoping, runtime_reflection_spans);
    let observed_fn_ids: HashSet<u32> = indexed_fns
        .iter()
        .filter(|f| f.source_text_observed)
        .map(|f| f.function_id)
        .collect();
    let mut collector = FactsCollector::new(source, scoping, symbol_count, observed_fn_ids, warnings);
    collector.visit_program(program);
    collector.finalize_handler_calls();
    collector.facts
}
