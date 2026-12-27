//! General Region-Based CFG Structurer for flattened `switch($pc)` dispatchers (WP3.4).
//!
//! Recovers structured `if / else / while / do-while / ?: / && / ||` from arbitrary
//! state-machine `for (;;) switch ($pc)` / `while (...) switch ($pc)` loops via:
//! - Rule A: Unreachable block pruning
//! - Rule B: Jump-threading / empty trampoline elimination
//! - Rule C: Linear sequence merging
//! - Rule D: Self-loop (`do..while` / `for(;;)`) reduction
//! - Rule E: Natural `while` loop & loop-with-break reduction
//! - Rule F: Acyclic guard `return`/`throw`/`break`, one-sided `if`, full diamond `if-else`
//!   with `&&` / `||` / `?:` recovery
//! - Zero-failure fallback: Irreducible multi-entry cycle isolation into a minimal local `switch`.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use oxc_allocator::Allocator;
use oxc_ast::ast::{
    ArrowFunctionBody, ArrowFunctionExpression, AssignmentTarget, Expression, Function, Program,
    Statement, SwitchStatement,
};
use oxc_ast_visit::{Visit, walk};
use oxc_semantic::{Scoping, SemanticBuilder, SymbolId};
use oxc_span::{GetSpan, Span};
use oxc_syntax::scope::ScopeFlags;

use crate::facts::{
    analyze_functions_and_self_reflection, resolve_ident_symbol, safe_slice, unwrap_parens,
};
use crate::parse_js_auto;
use crate::types::TransformStats;

const MAX_CFG_REDUCE_ITERS: usize = 512;
const MAX_CFG_PASSES: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum StateKey {
    Int(i64),
    Str(String),
}

impl StateKey {
    fn to_js_literal(&self) -> String {
        match self {
            Self::Int(n) => n.to_string(),
            Self::Str(s) => serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_owned()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum EdgeTarget {
    Block(StateKey),
    ExitLoop,
    Return(Option<String>),
    Throw(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Terminator {
    Goto(EdgeTarget),
    Branch {
        test: String,
        t_target: EdgeTarget,
        f_target: EdgeTarget,
        t_extra: Vec<String>,
        f_extra: Vec<String>,
    },
}

impl Terminator {
    fn targets(&self) -> Vec<&EdgeTarget> {
        match self {
            Self::Goto(t) => vec![t],
            Self::Branch {
                t_target, f_target, ..
            } => vec![t_target, f_target],
        }
    }

    fn rewrite_block_target(&mut self, from: &StateKey, to: &EdgeTarget) -> bool {
        let mut changed = false;
        match self {
            Self::Goto(t) => {
                if *t == EdgeTarget::Block(from.clone()) {
                    *t = to.clone();
                    changed = true;
                }
            }
            Self::Branch {
                t_target, f_target, ..
            } => {
                if *t_target == EdgeTarget::Block(from.clone()) {
                    *t_target = to.clone();
                    changed = true;
                }
                if *f_target == EdgeTarget::Block(from.clone()) {
                    *f_target = to.clone();
                    changed = true;
                }
            }
        }
        changed
    }
}

#[derive(Debug, Clone)]
struct CfgBlock {
    stmts: Vec<String>,
    term: Terminator,
}

fn eval_state_key(expr: &Expression<'_>) -> Option<StateKey> {
    match unwrap_parens(expr) {
        Expression::NumericLiteral(n)
            if n.value.is_finite() && n.value.fract() == 0.0 && n.value.abs() < 9e15 =>
        {
            Some(StateKey::Int(n.value as i64))
        }
        Expression::UnaryExpression(u) if u.operator.as_str() == "-" => {
            if let Expression::NumericLiteral(n) = unwrap_parens(&u.argument)
                && n.value.is_finite()
                && n.value.fract() == 0.0
                && n.value.abs() < 9e15
            {
                Some(StateKey::Int(-(n.value as i64)))
            } else {
                None
            }
        }
        Expression::StringLiteral(s) => s.value.as_str().map(|v| StateKey::Str(v.to_owned())),
        _ => None,
    }
}

fn negate_cond(cond: &str) -> String {
    let trimmed = cond.trim();
    if let Some(inner) = trimmed.strip_prefix('!') {
        let inner_t = inner.trim();
        if inner_t.starts_with('(') && inner_t.ends_with(')') && parens_balanced(inner_t) {
            return inner_t[1..inner_t.len() - 1].trim().to_owned();
        }
        if inner_t
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
            && !inner_t.is_empty()
        {
            return inner_t.to_owned();
        }
    }
    format!("!({trimmed})")
}

fn parens_balanced(s: &str) -> bool {
    let mut depth = 0i32;
    let bytes = s.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 && i + 1 < bytes.len() {
                    return false;
                }
                if depth < 0 {
                    return false;
                }
            }
            _ => {}
        }
    }
    depth == 0
}

fn format_terminal_stmt(target: &EdgeTarget) -> Option<String> {
    match target {
        EdgeTarget::Return(Some(expr)) => Some(format!("return {expr};")),
        EdgeTarget::Return(None) => Some("return;".to_owned()),
        EdgeTarget::Throw(expr) => Some(format!("throw {expr};")),
        EdgeTarget::ExitLoop => Some("break;".to_owned()),
        EdgeTarget::Block(_) => None,
    }
}

fn format_final_exit_stmt(target: &EdgeTarget) -> Option<String> {
    match target {
        EdgeTarget::Return(Some(expr)) => Some(format!("return {expr};")),
        EdgeTarget::Return(None) => Some("return;".to_owned()),
        EdgeTarget::Throw(expr) => Some(format!("throw {expr};")),
        EdgeTarget::ExitLoop | EdgeTarget::Block(_) => None,
    }
}

fn join_stmts(stmts: &[String]) -> String {
    stmts.join("\n")
}

/// Attempt to parse a single simple assignment statement `lhs = rhs;` for `&&` / `||` / `?:` recovery.
fn parse_simple_assign_stmt(stmt_src: &str) -> Option<(String, String)> {
    let trimmed = stmt_src.trim().trim_end_matches(';').trim();
    let eq_pos = trimmed.find('=')?;
    // Reject `==`, `!=`, `<=`, `>=`, `+=`, etc.
    if eq_pos == 0 || trimmed.as_bytes().get(eq_pos + 1) == Some(&b'=') {
        return None;
    }
    let prev = trimmed.as_bytes()[eq_pos - 1];
    if matches!(prev, b'!' | b'<' | b'>' | b'+' | b'-' | b'*' | b'/' | b'%' | b'&' | b'|' | b'^') {
        return None;
    }
    let lhs = trimmed[..eq_pos].trim();
    let rhs = trimmed[eq_pos + 1..].trim();
    if lhs.is_empty() || rhs.is_empty() {
        return None;
    }
    if !lhs
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
    {
        return None;
    }
    if rhs.contains(';') || rhs.contains('\n') {
        return None;
    }
    Some((lhs.to_owned(), rhs.to_owned()))
}

fn format_diamond_if_else(test: &str, then_stmts: &[String], else_stmts: &[String]) -> String {
    if then_stmts.len() == 1
        && else_stmts.len() == 1
        && let (Some((lhs_t, rhs_t)), Some((lhs_f, rhs_f))) = (
            parse_simple_assign_stmt(&then_stmts[0]),
            parse_simple_assign_stmt(&else_stmts[0]),
        )
        && lhs_t == lhs_f
    {
        let cond = test.trim();
        // Rule F short-circuit / ternary idioms (`need_update.md` §2.4):
        // - `if (!a) { x = a; } else { x = b; }` -> `x = a && b;`
        // - `if (a) { x = a; } else { x = b; }` -> `x = a || b;`
        if cond == format!("!{rhs_t}") || cond == format!("!({rhs_t})") {
            return format!("{lhs_t} = ({rhs_t}) && ({rhs_f});");
        }
        if cond == rhs_t {
            return format!("{lhs_t} = ({rhs_t}) || ({rhs_f});");
        }
        return format!("{lhs_t} = ({cond}) ? ({rhs_t}) : ({rhs_f});");
    }
    format!(
        "if ({}) {{\n{}\n}} else {{\n{}\n}}",
        test.trim(),
        join_stmts(then_stmts),
        join_stmts(else_stmts)
    )
}

fn stmt_mentions_sym(stmt: &Statement<'_>, scoping: &Scoping, sym: SymbolId) -> bool {
    struct MentionCheck<'sc> {
        scoping: &'sc Scoping,
        sym: SymbolId,
        hit: bool,
    }
    impl<'a> Visit<'a> for MentionCheck<'_> {
        fn visit_identifier_reference(&mut self, id: &oxc_ast::ast::IdentifierReference<'a>) {
            if resolve_ident_symbol(self.scoping, id) == Some(self.sym) {
                self.hit = true;
            }
            walk::walk_identifier_reference(self, id);
        }
    }
    let mut c = MentionCheck {
        scoping,
        sym,
        hit: false,
    };
    c.visit_statement(stmt);
    c.hit
}

fn resolve_state_edge(key: StateKey, exit_state: Option<&StateKey>) -> EdgeTarget {
    if exit_state.is_some_and(|e| *e == key) {
        EdgeTarget::ExitLoop
    } else {
        EdgeTarget::Block(key)
    }
}

/// Extract `$pc = CONST` or `$pc = cond ? A : B` from an assignment statement.
fn extract_pc_transition(
    source: &str,
    stmt: &Statement<'_>,
    scoping: &Scoping,
    pc_sym: SymbolId,
    exit_state: Option<&StateKey>,
) -> Option<Terminator> {
    let Statement::ExpressionStatement(es) = stmt else {
        return None;
    };
    let Expression::AssignmentExpression(assign) = unwrap_parens(&es.expression) else {
        return None;
    };
    if assign.operator.as_str() != "=" {
        return None;
    }
    let AssignmentTarget::AssignmentTargetIdentifier(id) = &assign.left else {
        return None;
    };
    if resolve_ident_symbol(scoping, id) != Some(pc_sym) {
        return None;
    }
    if let Some(key) = eval_state_key(&assign.right) {
        return Some(Terminator::Goto(resolve_state_edge(key, exit_state)));
    }
    if let Expression::ConditionalExpression(cond) = unwrap_parens(&assign.right)
        && let (Some(t_key), Some(f_key)) = (
            eval_state_key(&cond.consequent),
            eval_state_key(&cond.alternate),
        )
    {
        let test = safe_slice(source, cond.test.span()).trim().to_owned();
        return Some(Terminator::Branch {
            test,
            t_target: resolve_state_edge(t_key, exit_state),
            f_target: resolve_state_edge(f_key, exit_state),
            t_extra: Vec::new(),
            f_extra: Vec::new(),
        });
    }
    None
}

fn unpack_stmt_slice<'a>(stmt: &'a Statement<'a>) -> &'a [Statement<'a>] {
    match stmt {
        Statement::BlockStatement(b) => &b.body,
        other => std::slice::from_ref(other),
    }
}

/// Extract a straight-line branch arm ending in `$pc = CONST [; break/continue]`, `return`, or `throw`.
fn extract_arm_transition(
    source: &str,
    stmts: &[Statement<'_>],
    scoping: &Scoping,
    pc_sym: SymbolId,
    exit_state: Option<&StateKey>,
) -> Option<(Vec<String>, EdgeTarget)> {
    let mut trimmed = stmts;
    // Strip trailing unlabeled `break;` or `continue;`
    while let Some(last) = trimmed.last() {
        match last {
            Statement::BreakStatement(b) if b.label.is_none() => {
                trimmed = &trimmed[..trimmed.len() - 1];
            }
            Statement::ContinueStatement(c) if c.label.is_none() => {
                trimmed = &trimmed[..trimmed.len() - 1];
            }
            Statement::EmptyStatement(_) => {
                trimmed = &trimmed[..trimmed.len() - 1];
            }
            _ => break,
        }
    }
    let last = trimmed.last()?;
    let prefix = &trimmed[..trimmed.len() - 1];
    for s in prefix {
        if stmt_mentions_sym(s, scoping, pc_sym) {
            return None;
        }
    }
    let extra: Vec<String> = prefix
        .iter()
        .map(|s| safe_slice(source, s.span()).trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();

    match last {
        Statement::ReturnStatement(ret) => {
            let arg = ret
                .argument
                .as_ref()
                .map(|e| safe_slice(source, e.span()).trim().to_owned());
            Some((extra, EdgeTarget::Return(arg)))
        }
        Statement::ThrowStatement(th) => {
            let arg = safe_slice(source, th.argument.span()).trim().to_owned();
            Some((extra, EdgeTarget::Throw(arg)))
        }
        other => {
            let Terminator::Goto(target) =
                extract_pc_transition(source, other, scoping, pc_sym, exit_state)?
            else {
                return None;
            };
            Some((extra, target))
        }
    }
}

/// Parse one switch case body into a `CfgBlock`.
fn parse_case_block(
    source: &str,
    consequent: &[Statement<'_>],
    scoping: &Scoping,
    pc_sym: SymbolId,
    exit_state: Option<&StateKey>,
    is_last_case: bool,
) -> Option<CfgBlock> {
    // Unwrap single block statement `{ ... }` if case wrapped its body in braces.
    let raw_stmts = if consequent.len() == 1
        && let Statement::BlockStatement(b) = &consequent[0]
    {
        b.body.as_slice()
    } else {
        consequent
    };

    // Strip trailing unlabeled `break;` or `continue;` (and empty statements).
    let mut trimmed = raw_stmts;
    let mut had_trailing_break_or_continue = false;
    while let Some(last) = trimmed.last() {
        match last {
            Statement::BreakStatement(b) if b.label.is_none() => {
                had_trailing_break_or_continue = true;
                trimmed = &trimmed[..trimmed.len() - 1];
            }
            Statement::ContinueStatement(c) if c.label.is_none() => {
                had_trailing_break_or_continue = true;
                trimmed = &trimmed[..trimmed.len() - 1];
            }
            Statement::EmptyStatement(_) => {
                trimmed = &trimmed[..trimmed.len() - 1];
            }
            _ => break,
        }
    }

    if trimmed.is_empty() {
        return None;
    }

    // Pattern 1: Last statement is `return` / `throw` / `$pc = CONST` / `$pc = cond ? A : B`.
    let last = trimmed.last()?;
    let prefix = &trimmed[..trimmed.len() - 1];

    // Check if an earlier `if (cond) { ... $pc = A; break; }` guards the tail transition.
    if !prefix.is_empty()
        && let Statement::IfStatement(ifs) = prefix.last()?
        && ifs.alternate.is_none()
        && let Some((t_extra, t_target)) = extract_arm_transition(
            source,
            unpack_stmt_slice(&ifs.consequent),
            scoping,
            pc_sym,
            exit_state,
        )
        && let Some((f_extra, f_target)) =
            extract_arm_transition(source, std::slice::from_ref(last), scoping, pc_sym, exit_state)
    {
        let head = &prefix[..prefix.len() - 1];
        if head.iter().any(|s| stmt_mentions_sym(s, scoping, pc_sym)) {
            return None;
        }
        let stmts: Vec<String> = head
            .iter()
            .map(|s| safe_slice(source, s.span()).trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect();
        return Some(CfgBlock {
            stmts,
            term: Terminator::Branch {
                test: safe_slice(source, ifs.test.span()).trim().to_owned(),
                t_target,
                f_target,
                t_extra,
                f_extra,
            },
        });
    }

    // Ensure no prefix statement touches `$pc`.
    if prefix.iter().any(|s| stmt_mentions_sym(s, scoping, pc_sym)) {
        return None;
    }
    let stmts: Vec<String> = prefix
        .iter()
        .map(|s| safe_slice(source, s.span()).trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();

    match last {
        Statement::ReturnStatement(ret) => {
            let arg = ret
                .argument
                .as_ref()
                .map(|e| safe_slice(source, e.span()).trim().to_owned());
            Some(CfgBlock {
                stmts,
                term: Terminator::Goto(EdgeTarget::Return(arg)),
            })
        }
        Statement::ThrowStatement(th) => {
            let arg = safe_slice(source, th.argument.span()).trim().to_owned();
            Some(CfgBlock {
                stmts,
                term: Terminator::Goto(EdgeTarget::Throw(arg)),
            })
        }
        Statement::IfStatement(ifs) => {
            let alt = ifs.alternate.as_ref()?;
            let (t_extra, t_target) = extract_arm_transition(
                source,
                unpack_stmt_slice(&ifs.consequent),
                scoping,
                pc_sym,
                exit_state,
            )?;
            let (f_extra, f_target) = extract_arm_transition(
                source,
                unpack_stmt_slice(alt),
                scoping,
                pc_sym,
                exit_state,
            )?;
            Some(CfgBlock {
                stmts,
                term: Terminator::Branch {
                    test: safe_slice(source, ifs.test.span()).trim().to_owned(),
                    t_target,
                    f_target,
                    t_extra,
                    f_extra,
                },
            })
        }
        other => {
            if !had_trailing_break_or_continue && !is_last_case {
                return None;
            }
            let term = extract_pc_transition(source, other, scoping, pc_sym, exit_state)?;
            Some(CfgBlock { stmts, term })
        }
    }
}

struct StateMachineCfg {
    pc_name: String,
    entry: StateKey,
    blocks: BTreeMap<StateKey, CfgBlock>,
    original_block_count: usize,
}

impl StateMachineCfg {
    fn compute_preds(&self) -> HashMap<StateKey, HashSet<StateKey>> {
        let mut preds: HashMap<StateKey, HashSet<StateKey>> = self
            .blocks
            .keys()
            .map(|k| (k.clone(), HashSet::new()))
            .collect();
        for (src, blk) in &self.blocks {
            for target in blk.term.targets() {
                if let EdgeTarget::Block(dst) = target
                    && let Some(set) = preds.get_mut(dst)
                {
                    set.insert(src.clone());
                }
            }
        }
        preds
    }

    fn rule_a_prune_unreachable(&mut self) -> bool {
        let mut visited: HashSet<StateKey> = HashSet::new();
        let mut queue: VecDeque<StateKey> = VecDeque::new();
        if self.blocks.contains_key(&self.entry) {
            visited.insert(self.entry.clone());
            queue.push_back(self.entry.clone());
        }
        while let Some(id) = queue.pop_front() {
            if let Some(blk) = self.blocks.get(&id) {
                for target in blk.term.targets() {
                    if let EdgeTarget::Block(dst) = target
                        && self.blocks.contains_key(dst)
                        && visited.insert(dst.clone())
                    {
                        queue.push_back(dst.clone());
                    }
                }
            }
        }
        let before = self.blocks.len();
        self.blocks.retain(|k, _| visited.contains(k));
        self.blocks.len() < before
    }

    fn rule_b_jump_threading(&mut self) -> bool {
        let preds = self.compute_preds();
        // If entry itself is an empty trampoline with no back-edges to entry, advance entry.
        if let Some(entry_blk) = self.blocks.get(&self.entry)
            && entry_blk.stmts.is_empty()
            && let Terminator::Goto(EdgeTarget::Block(next)) = &entry_blk.term
            && *next != self.entry
            && preds.get(&self.entry).is_some_and(HashSet::is_empty)
            && self.blocks.contains_key(next)
        {
            let old = self.entry.clone();
            self.entry = next.clone();
            self.blocks.remove(&old);
            return true;
        }

        // Find any non-entry empty trampoline block `T -> target` (`target != T`).
        let trampoline = self.blocks.iter().find_map(|(k, blk)| {
            if *k != self.entry
                && blk.stmts.is_empty()
                && let Terminator::Goto(target) = &blk.term
                && *target != EdgeTarget::Block(k.clone())
            {
                Some((k.clone(), target.clone()))
            } else {
                None
            }
        });
        let Some((tramp_id, target)) = trampoline else {
            return false;
        };
        for blk in self.blocks.values_mut() {
            blk.term.rewrite_block_target(&tramp_id, &target);
        }
        self.blocks.remove(&tramp_id);
        true
    }

    fn rule_c_linear_sequence(&mut self) -> bool {
        let preds = self.compute_preds();
        let candidate = self.blocks.iter().find_map(|(a_id, a_blk)| {
            if let Terminator::Goto(EdgeTarget::Block(b_id)) = &a_blk.term
                && b_id != a_id
                && *b_id != self.entry
                && preds
                    .get(b_id)
                    .is_some_and(|p| p.len() == 1 && p.contains(a_id))
            {
                Some((a_id.clone(), b_id.clone()))
            } else {
                None
            }
        });
        let Some((a_id, b_id)) = candidate else {
            return false;
        };
        let Some(b_blk) = self.blocks.remove(&b_id) else {
            return false;
        };
        if let Some(a_blk) = self.blocks.get_mut(&a_id) {
            a_blk.stmts.extend(b_blk.stmts);
            a_blk.term = b_blk.term;
            return true;
        }
        false
    }

    fn rule_d_self_loop(&mut self) -> bool {
        let candidate = self.blocks.iter().find_map(|(a_id, a_blk)| match &a_blk.term {
            Terminator::Goto(EdgeTarget::Block(t)) if t == a_id => Some((a_id.clone(), 0u8)),
            Terminator::Branch {
                t_target, f_target, ..
            } if *t_target == EdgeTarget::Block(a_id.clone())
                && *f_target != EdgeTarget::Block(a_id.clone()) =>
            {
                Some((a_id.clone(), 1u8))
            }
            Terminator::Branch {
                t_target, f_target, ..
            } if *f_target == EdgeTarget::Block(a_id.clone())
                && *t_target != EdgeTarget::Block(a_id.clone()) =>
            {
                Some((a_id.clone(), 2u8))
            }
            _ => None,
        });
        let Some((a_id, mode)) = candidate else {
            return false;
        };
        let Some(a_blk) = self.blocks.get_mut(&a_id) else {
            return false;
        };
        match mode {
            0 => {
                let body = join_stmts(&a_blk.stmts);
                a_blk.stmts = vec![format!("for (;;) {{\n{body}\n}}")];
                a_blk.term = Terminator::Goto(EdgeTarget::ExitLoop);
                true
            }
            1 => {
                let Terminator::Branch {
                    test,
                    f_target,
                    t_extra,
                    f_extra,
                    ..
                } = a_blk.term.clone()
                else {
                    return false;
                };
                if t_extra.is_empty() && f_extra.is_empty() {
                    let body = join_stmts(&a_blk.stmts);
                    a_blk.stmts = vec![format!("do {{\n{body}\n}} while ({test});")];
                } else {
                    let mut loop_stmts = a_blk.stmts.clone();
                    let mut exit_body = f_extra;
                    exit_body.push("break;".to_owned());
                    loop_stmts.push(format!(
                        "if ({}) {{\n{}\n}}",
                        negate_cond(&test),
                        join_stmts(&exit_body)
                    ));
                    loop_stmts.extend(t_extra);
                    a_blk.stmts = vec![format!("for (;;) {{\n{}\n}}", join_stmts(&loop_stmts))];
                }
                a_blk.term = Terminator::Goto(f_target);
                true
            }
            2 => {
                let Terminator::Branch {
                    test,
                    t_target,
                    t_extra,
                    f_extra,
                    ..
                } = a_blk.term.clone()
                else {
                    return false;
                };
                let neg = negate_cond(&test);
                if t_extra.is_empty() && f_extra.is_empty() {
                    let body = join_stmts(&a_blk.stmts);
                    a_blk.stmts = vec![format!("do {{\n{body}\n}} while ({neg});")];
                } else {
                    let mut loop_stmts = a_blk.stmts.clone();
                    let mut exit_body = t_extra;
                    exit_body.push("break;".to_owned());
                    loop_stmts.push(format!("if ({test}) {{\n{}\n}}", join_stmts(&exit_body)));
                    loop_stmts.extend(f_extra);
                    a_blk.stmts = vec![format!("for (;;) {{\n{}\n}}", join_stmts(&loop_stmts))];
                }
                a_blk.term = Terminator::Goto(t_target);
                true
            }
            _ => false,
        }
    }

    fn rule_e_natural_while_loop(&mut self) -> bool {
        let preds = self.compute_preds();
        let candidate = self.blocks.iter().find_map(|(h_id, h_blk)| {
            let Terminator::Branch {
                t_target, f_target, ..
            } = &h_blk.term
            else {
                return None;
            };
            // E1: true arm goes to body `B` which loops back to `H`.
            if let EdgeTarget::Block(b_id) = t_target
                && b_id != h_id
                && *b_id != self.entry
                && preds
                    .get(b_id)
                    .is_some_and(|p| p.len() == 1 && p.contains(h_id))
                && let Some(b_blk) = self.blocks.get(b_id)
                && b_blk.term == Terminator::Goto(EdgeTarget::Block(h_id.clone()))
            {
                return Some((h_id.clone(), b_id.clone(), true));
            }
            // E2: false arm goes to body `B` which loops back to `H`.
            if let EdgeTarget::Block(b_id) = f_target
                && b_id != h_id
                && *b_id != self.entry
                && preds
                    .get(b_id)
                    .is_some_and(|p| p.len() == 1 && p.contains(h_id))
                && let Some(b_blk) = self.blocks.get(b_id)
                && b_blk.term == Terminator::Goto(EdgeTarget::Block(h_id.clone()))
            {
                return Some((h_id.clone(), b_id.clone(), false));
            }
            None
        });

        let Some((h_id, b_id, body_on_true)) = candidate else {
            return false;
        };
        let Some(b_blk) = self.blocks.remove(&b_id) else {
            return false;
        };
        let Some(h_blk) = self.blocks.get_mut(&h_id) else {
            return false;
        };
        let Terminator::Branch {
            test,
            t_target,
            f_target,
            t_extra,
            f_extra,
        } = h_blk.term.clone()
        else {
            return false;
        };

        let (loop_cond, exit_target, body_extra, exit_extra) = if body_on_true {
            (test, f_target, t_extra, f_extra)
        } else {
            (negate_cond(&test), t_target, f_extra, t_extra)
        };

        if h_blk.stmts.is_empty() && body_extra.is_empty() {
            let loop_stmt = format!("while ({loop_cond}) {{\n{}\n}}", join_stmts(&b_blk.stmts));
            let mut next_stmts = vec![loop_stmt];
            next_stmts.extend(exit_extra);
            h_blk.stmts = next_stmts;
        } else {
            let mut loop_body = h_blk.stmts.clone();
            let mut break_arm = exit_extra;
            break_arm.push("break;".to_owned());
            loop_body.push(format!(
                "if ({}) {{\n{}\n}}",
                negate_cond(&loop_cond),
                join_stmts(&break_arm)
            ));
            loop_body.extend(body_extra);
            loop_body.extend(b_blk.stmts);
            h_blk.stmts = vec![format!("for (;;) {{\n{}\n}}", join_stmts(&loop_body))];
        }
        h_blk.term = Terminator::Goto(exit_target);
        true
    }

    fn rule_f_acyclic_regions(&mut self) -> bool {
        let preds = self.compute_preds();

        // F0: Degenerate identical targets (`t_target == f_target`).
        let f0 = self.blocks.iter().find_map(|(a_id, a_blk)| {
            if let Terminator::Branch {
                t_target, f_target, ..
            } = &a_blk.term
                && t_target == f_target
            {
                Some(a_id.clone())
            } else {
                None
            }
        });
        if let Some(a_id) = f0
            && let Some(a_blk) = self.blocks.get_mut(&a_id)
            && let Terminator::Branch {
                test,
                t_target,
                t_extra,
                f_extra,
                ..
            } = a_blk.term.clone()
        {
            if !t_extra.is_empty() && !f_extra.is_empty() {
                a_blk
                    .stmts
                    .push(format_diamond_if_else(&test, &t_extra, &f_extra));
            } else if !t_extra.is_empty() {
                a_blk
                    .stmts
                    .push(format!("if ({test}) {{\n{}\n}}", join_stmts(&t_extra)));
            } else if !f_extra.is_empty() {
                a_blk.stmts.push(format!(
                    "if ({}) {{\n{}\n}}",
                    negate_cond(&test),
                    join_stmts(&f_extra)
                ));
            } else {
                a_blk.stmts.push(format!("if ({test}) {{}}"));
            }
            a_blk.term = Terminator::Goto(t_target);
            return true;
        }

        // F2/F3: One-sided `if` (`A -> T -> M` and `A -> M`).
        let one_sided = self.blocks.iter().find_map(|(a_id, a_blk)| {
            let Terminator::Branch {
                t_target,
                f_target,
                t_extra,
                f_extra,
                ..
            } = &a_blk.term
            else {
                return None;
            };
            if f_extra.is_empty()
                && let EdgeTarget::Block(t_id) = t_target
                && t_id != a_id
                && *t_id != self.entry
                && preds
                    .get(t_id)
                    .is_some_and(|p| p.len() == 1 && p.contains(a_id))
                && let Some(t_blk) = self.blocks.get(t_id)
                && t_blk.term == Terminator::Goto(f_target.clone())
            {
                return Some((a_id.clone(), t_id.clone(), true));
            }
            if t_extra.is_empty()
                && let EdgeTarget::Block(f_id) = f_target
                && f_id != a_id
                && *f_id != self.entry
                && preds
                    .get(f_id)
                    .is_some_and(|p| p.len() == 1 && p.contains(a_id))
                && let Some(f_blk) = self.blocks.get(f_id)
                && f_blk.term == Terminator::Goto(t_target.clone())
            {
                return Some((a_id.clone(), f_id.clone(), false));
            }
            None
        });
        if let Some((a_id, branch_id, on_true)) = one_sided {
            let Some(branch_blk) = self.blocks.remove(&branch_id) else {
                return false;
            };
            if let Some(a_blk) = self.blocks.get_mut(&a_id)
                && let Terminator::Branch {
                    test,
                    t_target,
                    f_target,
                    t_extra,
                    f_extra,
                } = a_blk.term.clone()
            {
                let (cond, mut body, merge) = if on_true {
                    (test, t_extra, f_target)
                } else {
                    (negate_cond(&test), f_extra, t_target)
                };
                body.extend(branch_blk.stmts);
                a_blk
                    .stmts
                    .push(format!("if ({cond}) {{\n{}\n}}", join_stmts(&body)));
                a_blk.term = Terminator::Goto(merge);
                return true;
            }
        }

        // F4: Full diamond `if/else` (`A -> T -> M`, `A -> F -> M`) with `&&`/`||`/`?:` recovery.
        let diamond = self.blocks.iter().find_map(|(a_id, a_blk)| {
            let Terminator::Branch {
                t_target: EdgeTarget::Block(t_id),
                f_target: EdgeTarget::Block(f_id),
                ..
            } = &a_blk.term
            else {
                return None;
            };
            if t_id == f_id || t_id == a_id || f_id == a_id || *t_id == self.entry || *f_id == self.entry
            {
                return None;
            }
            let t_single = preds
                .get(t_id)
                .is_some_and(|p| p.len() == 1 && p.contains(a_id));
            let f_single = preds
                .get(f_id)
                .is_some_and(|p| p.len() == 1 && p.contains(a_id));
            if !(t_single && f_single) {
                return None;
            }
            let (Some(t_blk), Some(f_blk)) = (self.blocks.get(t_id), self.blocks.get(f_id)) else {
                return None;
            };
            match (&t_blk.term, &f_blk.term) {
                (Terminator::Goto(m1), Terminator::Goto(m2)) if m1 == m2 => {
                    Some((a_id.clone(), t_id.clone(), f_id.clone(), m1.clone(), false))
                }
                (Terminator::Goto(m1), Terminator::Goto(m2))
                    if !matches!(m1, EdgeTarget::Block(_)) && !matches!(m2, EdgeTarget::Block(_)) =>
                {
                    Some((
                        a_id.clone(),
                        t_id.clone(),
                        f_id.clone(),
                        EdgeTarget::ExitLoop,
                        true,
                    ))
                }
                _ => None,
            }
        });
        if let Some((a_id, t_id, f_id, merge_target, embed_terms)) = diamond {
            let (Some(t_blk), Some(f_blk)) = (self.blocks.remove(&t_id), self.blocks.remove(&f_id))
            else {
                return false;
            };
            if let Some(a_blk) = self.blocks.get_mut(&a_id)
                && let Terminator::Branch {
                    test,
                    t_extra,
                    f_extra,
                    ..
                } = a_blk.term.clone()
            {
                let mut then_stmts = t_extra;
                then_stmts.extend(t_blk.stmts);
                let mut else_stmts = f_extra;
                else_stmts.extend(f_blk.stmts);
                if embed_terms {
                    if let Terminator::Goto(t_term) = t_blk.term
                        && let Some(s) = format_terminal_stmt(&t_term)
                    {
                        then_stmts.push(s);
                    }
                    if let Terminator::Goto(f_term) = f_blk.term
                        && let Some(s) = format_terminal_stmt(&f_term)
                    {
                        else_stmts.push(s);
                    }
                }
                a_blk
                    .stmts
                    .push(format_diamond_if_else(&test, &then_stmts, &else_stmts));
                a_blk.term = Terminator::Goto(merge_target);
                return true;
            }
        }

        // F1: Guard `return` / `throw` / `break` on one or both arms (ONLY if NOT a loop header).
        let guard = self.blocks.iter().find_map(|(a_id, a_blk)| {
            let Terminator::Branch {
                t_target, f_target, ..
            } = &a_blk.term
            else {
                return None;
            };
            let t_term = !matches!(t_target, EdgeTarget::Block(_));
            let f_term = !matches!(f_target, EdgeTarget::Block(_));
            if t_term && f_term {
                return Some((a_id.clone(), 0u8));
            }
            // Do not convert a loop-exit guard prematurely if the other arm is a single-pred loop body
            // (Rule E already ran before Rule F, so any collapsible loop header already collapsed!).
            let is_loop_header = preds.get(a_id).is_some_and(|p| !p.is_empty());
            if t_term && !f_term && !is_loop_header {
                return Some((a_id.clone(), 1u8));
            }
            if f_term && !t_term && !is_loop_header {
                return Some((a_id.clone(), 2u8));
            }
            None
        });
        if let Some((a_id, mode)) = guard
            && let Some(a_blk) = self.blocks.get_mut(&a_id)
            && let Terminator::Branch {
                test,
                t_target,
                f_target,
                mut t_extra,
                mut f_extra,
            } = a_blk.term.clone()
        {
            match mode {
                0 => {
                    if let Some(s) = format_terminal_stmt(&t_target) {
                        t_extra.push(s);
                    }
                    if let Some(s) = format_terminal_stmt(&f_target) {
                        f_extra.push(s);
                    }
                    a_blk
                        .stmts
                        .push(format_diamond_if_else(&test, &t_extra, &f_extra));
                    a_blk.term = Terminator::Goto(EdgeTarget::ExitLoop);
                    return true;
                }
                1 => {
                    if let Some(s) = format_terminal_stmt(&t_target) {
                        t_extra.push(s);
                    }
                    a_blk
                        .stmts
                        .push(format!("if ({test}) {{\n{}\n}}", join_stmts(&t_extra)));
                    a_blk.stmts.extend(f_extra);
                    a_blk.term = Terminator::Goto(f_target);
                    return true;
                }
                2 => {
                    if let Some(s) = format_terminal_stmt(&f_target) {
                        f_extra.push(s);
                    }
                    a_blk.stmts.push(format!(
                        "if ({}) {{\n{}\n}}",
                        negate_cond(&test),
                        join_stmts(&f_extra)
                    ));
                    a_blk.stmts.extend(t_extra);
                    a_blk.term = Terminator::Goto(t_target);
                    return true;
                }
                _ => {}
            }
        }

        false
    }

    fn reduce(&mut self) {
        for _ in 0..MAX_CFG_REDUCE_ITERS {
            let changed = self.rule_a_prune_unreachable()
                || self.rule_b_jump_threading()
                || self.rule_c_linear_sequence()
                || self.rule_d_self_loop()
                || self.rule_e_natural_while_loop()
                || self.rule_f_acyclic_regions();
            if !changed {
                break;
            }
        }
    }

    fn emit_edge_transition(&self, target: &EdgeTarget) -> String {
        match target {
            EdgeTarget::Block(k) => format!("{} = {}; break;", self.pc_name, k.to_js_literal()),
            EdgeTarget::ExitLoop => "break __ft_cfg;".to_owned(),
            EdgeTarget::Return(Some(e)) => format!("return {e};"),
            EdgeTarget::Return(None) => "return;".to_owned(),
            EdgeTarget::Throw(e) => format!("throw {e};"),
        }
    }

    /// Emit structured JS. Returns `(js_code, fully_collapsed, made_progress)`.
    fn emit(&mut self) -> Option<(String, bool, bool)> {
        if self.blocks.is_empty() {
            return None;
        }
        if self.blocks.len() == 1 {
            let blk = self.blocks.get(&self.entry)?;
            let mut lines = blk.stmts.clone();
            if let Terminator::Goto(target) = &blk.term
                && let Some(term_s) = format_final_exit_stmt(target)
            {
                lines.push(term_s);
            }
            return Some((join_stmts(&lines), true, true));
        }

        // Irreducible subgraph isolation: lift acyclic entry node outside the minimal local switch
        // whenever `entry` has zero incoming edges from the cycle.
        let preds = self.compute_preds();
        let mut prefix_lines: Vec<String> = Vec::new();
        let mut lifted_entry = false;
        if preds.get(&self.entry).is_some_and(HashSet::is_empty)
            && let Some(entry_blk) = self.blocks.remove(&self.entry)
        {
            lifted_entry = true;
            prefix_lines.extend(entry_blk.stmts);
            match entry_blk.term {
                Terminator::Goto(EdgeTarget::Block(k)) => {
                    prefix_lines.push(format!("{} = {};", self.pc_name, k.to_js_literal()));
                }
                Terminator::Branch {
                    test,
                    t_target: EdgeTarget::Block(tk),
                    f_target: EdgeTarget::Block(fk),
                    t_extra,
                    f_extra,
                } => {
                    if t_extra.is_empty() && f_extra.is_empty() {
                        prefix_lines.push(format!(
                            "{} = ({test}) ? {} : {};",
                            self.pc_name,
                            tk.to_js_literal(),
                            fk.to_js_literal()
                        ));
                    } else {
                        let mut ts = t_extra;
                        ts.push(format!("{} = {};", self.pc_name, tk.to_js_literal()));
                        let mut fs = f_extra;
                        fs.push(format!("{} = {};", self.pc_name, fk.to_js_literal()));
                        prefix_lines.push(format_diamond_if_else(&test, &ts, &fs));
                    }
                }
                other => {
                    // Put entry back if it doesn't cleanly feed the cycle.
                    self.blocks.insert(
                        self.entry.clone(),
                        CfgBlock {
                            stmts: prefix_lines.split_off(0),
                            term: other,
                        },
                    );
                    lifted_entry = false;
                }
            }
        }

        let made_progress = lifted_entry || self.blocks.len() < self.original_block_count;
        let needs_label = self.blocks.values().any(|b| {
            b.term
                .targets()
                .iter()
                .any(|t| matches!(t, EdgeTarget::ExitLoop))
        });

        let mut cases = Vec::with_capacity(self.blocks.len());
        for (id, blk) in &self.blocks {
            let mut body_lines = blk.stmts.clone();
            match &blk.term {
                Terminator::Goto(target) => {
                    body_lines.push(self.emit_edge_transition(target));
                }
                Terminator::Branch {
                    test,
                    t_target,
                    f_target,
                    t_extra,
                    f_extra,
                } => {
                    let mut ts = t_extra.clone();
                    ts.push(self.emit_edge_transition(t_target));
                    let mut fs = f_extra.clone();
                    fs.push(self.emit_edge_transition(f_target));
                    body_lines.push(format_diamond_if_else(test, &ts, &fs));
                }
            }
            cases.push(format!(
                "case {}:\n{}\n",
                id.to_js_literal(),
                join_stmts(&body_lines)
            ));
        }

        let loop_hdr = if needs_label {
            "__ft_cfg: for (;;)"
        } else {
            "for (;;)"
        };
        let switch_code = format!(
            "{loop_hdr} {{\nswitch ({}) {{\n{}\n}}\n}}",
            self.pc_name,
            cases.join("")
        );
        if prefix_lines.is_empty() {
            Some((switch_code, false, made_progress))
        } else {
            prefix_lines.push(switch_code);
            Some((join_stmts(&prefix_lines), false, made_progress))
        }
    }
}

fn extract_loop_switch_parts<'a>(
    stmt: &'a Statement<'a>,
    scoping: &Scoping,
) -> Option<(&'a SwitchStatement<'a>, SymbolId, String, Option<StateKey>)> {
    let (body, exit_state_expr) = match stmt {
        Statement::ForStatement(f)
            if f.init.is_none() && f.test.is_none() && f.update.is_none() =>
        {
            (&f.body, None)
        }
        Statement::WhileStatement(w) => {
            let exit_expr = match unwrap_parens(&w.test) {
                Expression::BooleanLiteral(b) if b.value => None,
                Expression::NumericLiteral(n) if n.value != 0.0 => None,
                Expression::BinaryExpression(bin)
                    if matches!(bin.operator.as_str(), "!==" | "!=") =>
                {
                    Some((&bin.left, &bin.right))
                }
                _ => return None,
            };
            (&w.body, exit_expr)
        }
        _ => return None,
    };

    let sw = match body {
        Statement::SwitchStatement(sw) => sw.as_ref(),
        Statement::BlockStatement(block) if block.body.len() == 1 => {
            if let Statement::SwitchStatement(sw) = &block.body[0] {
                sw.as_ref()
            } else {
                return None;
            }
        }
        _ => return None,
    };

    let Expression::Identifier(disc_id) = unwrap_parens(&sw.discriminant) else {
        return None;
    };
    let pc_sym = resolve_ident_symbol(scoping, disc_id)?;
    let pc_name = disc_id.name.as_str().to_owned();

    let exit_state = if let Some((l, r)) = exit_state_expr {
        if let Expression::Identifier(id) = unwrap_parens(l)
            && resolve_ident_symbol(scoping, id) == Some(pc_sym)
        {
            eval_state_key(r)
        } else if let Expression::Identifier(id) = unwrap_parens(r)
            && resolve_ident_symbol(scoping, id) == Some(pc_sym)
        {
            eval_state_key(l)
        } else {
            return None;
        }
    } else {
        None
    };

    Some((sw, pc_sym, pc_name, exit_state))
}

fn extract_pc_init(stmt: &Statement<'_>, scoping: &Scoping, pc_sym: SymbolId) -> Option<StateKey> {
    match stmt {
        Statement::VariableDeclaration(vdecl) if vdecl.declarations.len() == 1 => {
            let decl = &vdecl.declarations[0];
            let id = decl.id.get_binding_identifier()?;
            if id.symbol_id.get() != Some(pc_sym) {
                return None;
            }
            eval_state_key(decl.init.as_ref()?)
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
            if resolve_ident_symbol(scoping, id) != Some(pc_sym) {
                return None;
            }
            eval_state_key(&assign.right)
        }
        _ => None,
    }
}

fn build_state_machine_cfg(
    source: &str,
    sw: &SwitchStatement<'_>,
    scoping: &Scoping,
    pc_sym: SymbolId,
    pc_name: String,
    entry: StateKey,
    exit_state: Option<StateKey>,
) -> Option<StateMachineCfg> {
    if sw.cases.len() < 2 {
        return None;
    }
    let mut blocks: BTreeMap<StateKey, CfgBlock> = BTreeMap::new();
    let mut pending_empty_keys: Vec<StateKey> = Vec::new();

    let case_count = sw.cases.len();
    for (case_idx, case) in sw.cases.iter().enumerate() {
        let Some(test_expr) = case.test.as_ref() else {
            // Allow an empty/trivial `default: break;` / `default: return;` fallback.
            if case.consequent.is_empty()
                || case.consequent.iter().all(|s| {
                    matches!(
                        s,
                        Statement::BreakStatement(_)
                            | Statement::EmptyStatement(_)
                            | Statement::ReturnStatement(_)
                    )
                })
            {
                continue;
            }
            return None;
        };
        let key = eval_state_key(test_expr)?;
        if case.consequent.is_empty() {
            pending_empty_keys.push(key);
            continue;
        }
        let is_last_case = case_idx + 1 == case_count;
        let blk = parse_case_block(
            source,
            &case.consequent,
            scoping,
            pc_sym,
            exit_state.as_ref(),
            is_last_case,
        )?;
        for empty_key in pending_empty_keys.drain(..) {
            blocks.insert(
                empty_key,
                CfgBlock {
                    stmts: Vec::new(),
                    term: Terminator::Goto(EdgeTarget::Block(key.clone())),
                },
            );
        }
        if blocks.insert(key, blk).is_some() {
            // Duplicate case keys -> fail closed.
            return None;
        }
    }

    if !pending_empty_keys.is_empty() || !blocks.contains_key(&entry) {
        return None;
    }
    let original_block_count = blocks.len();
    Some(StateMachineCfg {
        pc_name,
        entry,
        blocks,
        original_block_count,
    })
}

fn count_sym_refs_in_stmt(stmt: &Statement<'_>, scoping: &Scoping, sym: SymbolId) -> usize {
    struct RefCounter<'sc> {
        scoping: &'sc Scoping,
        sym: SymbolId,
        count: usize,
    }
    impl<'a> Visit<'a> for RefCounter<'_> {
        fn visit_identifier_reference(&mut self, id: &oxc_ast::ast::IdentifierReference<'a>) {
            if resolve_ident_symbol(self.scoping, id) == Some(self.sym) {
                self.count += 1;
            }
            walk::walk_identifier_reference(self, id);
        }
    }
    let mut counter = RefCounter {
        scoping,
        sym,
        count: 0,
    };
    counter.visit_statement(stmt);
    counter.count
}

fn sym_confined_to_pair(
    scoping: &Scoping,
    sym: SymbolId,
    combined_span: Span,
    init_stmt: &Statement<'_>,
    loop_stmt: &Statement<'_>,
) -> bool {
    let decl_span = scoping.symbol_span(sym);
    if decl_span.start < combined_span.start || decl_span.end > combined_span.end {
        return false;
    }
    if !scoping.symbol_redeclarations(sym).is_empty() {
        return false;
    }
    let total_refs = scoping.get_resolved_references(sym).count();
    let in_pair_refs = count_sym_refs_in_stmt(init_stmt, scoping, sym)
        + count_sym_refs_in_stmt(loop_stmt, scoping, sym);
    in_pair_refs == total_refs
}

#[derive(Debug, Clone)]
struct CfgPatch {
    start: usize,
    end: usize,
    replacement: String,
}

fn span_overlaps_any(span: Span, protected: &[Span]) -> bool {
    protected
        .iter()
        .any(|p| span.start < p.end && span.end > p.start)
}

struct CfgStructurer<'src, 'sc> {
    source: &'src str,
    scoping: &'sc Scoping,
    protected_spans: &'sc [Span],
    patches: Vec<CfgPatch>,
}

impl<'src, 'sc> CfgStructurer<'src, 'sc> {
    fn scan_stmt_list(&mut self, stmts: &[Statement<'_>]) {
        for idx in 0..stmts.len() {
            let loop_stmt = &stmts[idx];
            if span_overlaps_any(loop_stmt.span(), self.protected_spans) {
                continue;
            }
            let Some((sw, pc_sym, pc_name, exit_state)) =
                extract_loop_switch_parts(loop_stmt, self.scoping)
            else {
                continue;
            };
            // Look immediately before the loop for `$pc = INIT` / `let $pc = INIT;`.
            let (entry, init_idx) = if idx > 0
                && !span_overlaps_any(stmts[idx - 1].span(), self.protected_spans)
                && let Some(k) = extract_pc_init(&stmts[idx - 1], self.scoping, pc_sym)
            {
                (k, Some(idx - 1))
            } else {
                continue;
            };

            let Some(mut cfg) = build_state_machine_cfg(
                self.source,
                sw,
                self.scoping,
                pc_sym,
                pc_name,
                entry,
                exit_state,
            ) else {
                continue;
            };

            cfg.reduce();
            let Some((emitted, fully_collapsed, made_progress)) = cfg.emit() else {
                continue;
            };
            if !made_progress {
                continue;
            }

            // If fully collapsed and `pc_sym` is strictly confined to `[init_stmt, loop_stmt]`
            // (zero references anywhere else in the program, including after a nested block for `var`),
            // drop the dead `$pc` initializer too.
            let combined_span = if let Some(ii) = init_idx {
                Span::new(stmts[ii].span().start, loop_stmt.span().end)
            } else {
                loop_stmt.span()
            };
            let drop_init = fully_collapsed
                && init_idx.is_some_and(|ii| {
                    sym_confined_to_pair(self.scoping, pc_sym, combined_span, &stmts[ii], loop_stmt)
                });

            let (start, end) = if drop_init {
                (combined_span.start as usize, combined_span.end as usize)
            } else {
                (loop_stmt.span().start as usize, loop_stmt.span().end as usize)
            };

            self.patches.push(CfgPatch {
                start,
                end,
                replacement: emitted,
            });
            return;
        }
    }
}

impl<'a> Visit<'a> for CfgStructurer<'_, '_> {
    fn visit_program(&mut self, program: &Program<'a>) {
        self.scan_stmt_list(&program.body);
        walk::walk_program(self, program);
    }

    fn visit_function(&mut self, func: &Function<'a>, flags: ScopeFlags) {
        if span_overlaps_any(func.span, self.protected_spans) {
            return;
        }
        if let Some(body) = func.body.as_ref() {
            self.scan_stmt_list(&body.statements);
        }
        walk::walk_function(self, func, flags);
    }

    fn visit_arrow_function_expression(&mut self, arrow: &ArrowFunctionExpression<'a>) {
        if span_overlaps_any(arrow.span, self.protected_spans) {
            return;
        }
        if let ArrowFunctionBody::FunctionBody(body) = &arrow.body {
            self.scan_stmt_list(&body.statements);
        }
        walk::walk_arrow_function_expression(self, arrow);
    }

    fn visit_block_statement(&mut self, block: &oxc_ast::ast::BlockStatement<'a>) {
        if !span_overlaps_any(block.span, self.protected_spans) {
            self.scan_stmt_list(&block.body);
        }
        walk::walk_block_statement(self, block);
    }
}

fn apply_cfg_patches(source: &str, mut patches: Vec<CfgPatch>) -> Option<(String, usize)> {
    if patches.is_empty() {
        return None;
    }
    patches.sort_by_key(|p| (p.start, p.end));
    let mut filtered = Vec::with_capacity(patches.len());
    let mut cursor = 0usize;
    for p in patches {
        if p.start < cursor || p.end > source.len() || p.start >= p.end {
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

/// Structure flattened `switch($pc)` state-machine loops in `source`, skipping all functions
/// in `protected_fn_ids` (plus any `SOURCE_TEXT_OBSERVED` functions). Fail-closed via Oxc re-parse.
pub fn structure_flattened_switches(
    source: &str,
    protected_fn_ids: &HashSet<u32>,
    stats: &mut TransformStats,
) -> String {
    let mut current = source.to_owned();

    for _ in 0..MAX_CFG_PASSES {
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

        let mut structurer = CfgStructurer {
            source: &current,
            scoping,
            protected_spans: &protected_spans,
            patches: Vec::new(),
        };
        structurer.visit_program(&parsed.program);

        let Some((candidate, count)) = apply_cfg_patches(&current, structurer.patches) else {
            break;
        };
        if candidate == current {
            break;
        }

        // Fail-closed Oxc syntax check before committing structured CFG output.
        let check_alloc = Allocator::default();
        let check = parse_js_auto(&check_alloc, &candidate);
        if !check.diagnostics.is_empty() {
            break;
        }

        stats.cfg_switches_structured += count;
        current = candidate;
    }

    current
}
