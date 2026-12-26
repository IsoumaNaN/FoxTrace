use std::collections::{HashMap, HashSet};

use oxc_ast::ast::{
    ArrayExpression, ArrowFunctionExpression, AssignmentExpression, CallExpression,
    DoWhileStatement, Expression, ForStatement, Function, IfStatement, ObjectExpression,
    ObjectMethodKind, ObjectPropertyKind, Program, SimpleAssignmentTarget, Statement,
    StringLiteral, SwitchStatement, VariableDeclarator, WhileStatement,
};
use oxc_ast_visit::{Visit, walk};
use oxc_semantic::SemanticBuilder;
use oxc_span::{GetSpan, Span};
use oxc_syntax::scope::ScopeFlags;

use crate::types::{
    CallSiteFact, FunctionFact, SourceFacts, StringFact, VmDispatcherCandidate,
};

const MAX_FUNCTIONS: usize = 2_000;
const MAX_CALL_SITES: usize = 4_000;
const MAX_STRINGS: usize = 2_000;
const MAX_DISPATCHERS: usize = 256;
const MAX_SNIPPET_BYTES: usize = 160;
const MIN_HANDLER_TABLE_ENTRIES: usize = 8;
const MIN_IF_ELSE_OPCODE_BRANCHES: usize = 8;
const MIN_RECURSIVE_SWITCH_CASES: usize = 6;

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

fn unwrap_parens<'a>(mut expr: &'a Expression<'a>) -> &'a Expression<'a> {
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

struct PendingSwitch {
    case_count: usize,
    start: u32,
    end: u32,
    discriminant: String,
}

struct FnFrame {
    names: Vec<String>,
    has_self_call: bool,
    non_loop_switches: Vec<PendingSwitch>,
}

struct PendingHandlerCall {
    table_name: String,
    discriminant: String,
    loop_kind: &'static str,
    start: u32,
    end: u32,
}

struct FactsCollector<'src> {
    source: &'src str,
    facts: SourceFacts,
    loop_stack: Vec<&'static str>,
    fn_stack: Vec<FnFrame>,
    pending_fn_name: Option<String>,
    pending_table_name: Option<String>,
    handler_tables: HashMap<String, usize>,
    pending_handler_calls: Vec<PendingHandlerCall>,
    visited_else_if_starts: HashSet<u32>,
}

impl<'src> FactsCollector<'src> {
    fn new(source: &'src str, symbol_count: usize) -> Self {
        Self {
            source,
            facts: SourceFacts {
                symbol_count,
                ..SourceFacts::default()
            },
            loop_stack: Vec::new(),
            fn_stack: Vec::new(),
            pending_fn_name: None,
            pending_table_name: None,
            handler_tables: HashMap::new(),
            pending_handler_calls: Vec::new(),
            visited_else_if_starts: HashSet::new(),
        }
    }

    fn flush_fn_frame(&mut self, frame: FnFrame) {
        for sw in frame.non_loop_switches {
            if self.facts.vm_dispatchers.len() >= MAX_DISPATCHERS {
                break;
            }
            if frame.has_self_call {
                self.facts.vm_dispatchers.push(VmDispatcherCandidate {
                    kind: "recursive_switch_dispatcher".to_owned(),
                    loop_kind: "recursive".to_owned(),
                    switch_cases: sw.case_count,
                    start: sw.start,
                    end: sw.end,
                    discriminant: sw.discriminant,
                });
            } else if sw.case_count >= 8 {
                self.facts.vm_dispatchers.push(VmDispatcherCandidate {
                    kind: "large_switch_table".to_owned(),
                    loop_kind: "none".to_owned(),
                    switch_cases: sw.case_count,
                    start: sw.start,
                    end: sw.end,
                    discriminant: sw.discriminant,
                });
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
            let loop_kind = self.loop_stack.last().copied().unwrap_or("none");
            self.facts.vm_dispatchers.push(VmDispatcherCandidate {
                kind: "if_else_opcode_chain".to_owned(),
                loop_kind: loop_kind.to_owned(),
                switch_cases: chain_len,
                start: head.span.start,
                end: chain_end,
                discriminant: truncate_snippet(&discriminant),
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
                self.facts.vm_dispatchers.push(VmDispatcherCandidate {
                    kind: "handler_table_dispatcher".to_owned(),
                    loop_kind: call.loop_kind.to_owned(),
                    switch_cases: handler_count,
                    start: call.start,
                    end: call.end,
                    discriminant: call.discriminant,
                });
            }
        }
    }
}

impl<'a> Visit<'a> for FactsCollector<'_> {
    fn visit_function(&mut self, func: &Function<'a>, flags: ScopeFlags) {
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
            });
        }

        let saved_loops = std::mem::take(&mut self.loop_stack);
        self.fn_stack.push(FnFrame {
            names,
            has_self_call: false,
            non_loop_switches: Vec::new(),
        });
        walk::walk_function(self, func, flags);
        if let Some(frame) = self.fn_stack.pop() {
            self.flush_fn_frame(frame);
        }
        self.loop_stack = saved_loops;
    }

    fn visit_arrow_function_expression(&mut self, arrow: &ArrowFunctionExpression<'a>) {
        let mut names = Vec::with_capacity(1);
        if let Some(bound_name) = self.pending_fn_name.take() {
            names.push(bound_name);
        }
        let saved_loops = std::mem::take(&mut self.loop_stack);
        self.fn_stack.push(FnFrame {
            names,
            has_self_call: false,
            non_loop_switches: Vec::new(),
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
            if let Expression::ArrowFunctionExpression(arrow) = unwrapped
                && self.facts.functions.len() < MAX_FUNCTIONS
            {
                self.record_arrow(ident.name.as_str(), arrow);
            }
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
            if self.facts.vm_dispatchers.len() < MAX_DISPATCHERS {
                let loop_kind = self.loop_stack.last().copied().unwrap_or("none");
                self.facts.vm_dispatchers.push(VmDispatcherCandidate {
                    kind: "handler_table_dispatcher".to_owned(),
                    loop_kind: loop_kind.to_owned(),
                    switch_cases: fn_count,
                    start: arr.span.start,
                    end: arr.span.end,
                    discriminant: table_name
                        .unwrap_or_else(|| "array_handler_table".to_owned()),
                });
            }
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
            if self.facts.vm_dispatchers.len() < MAX_DISPATCHERS {
                let loop_kind = self.loop_stack.last().copied().unwrap_or("none");
                self.facts.vm_dispatchers.push(VmDispatcherCandidate {
                    kind: "handler_table_dispatcher".to_owned(),
                    loop_kind: loop_kind.to_owned(),
                    switch_cases: fn_count,
                    start: obj.span.start,
                    end: obj.span.end,
                    discriminant: table_name
                        .unwrap_or_else(|| "object_handler_table".to_owned()),
                });
            }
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

        // Track direct and trampoline-nested recursive calls to any enclosing function frame.
        if let Some(called_name) = extract_called_fn_name(&call.callee) {
            for frame in self.fn_stack.iter_mut().rev() {
                if frame.names.iter().any(|n| n == called_name) {
                    frame.has_self_call = true;
                    break;
                }
            }
        }

        // Record computed handler-table call sites (`tbl[op](...)` or `tbl[op].call(...)`).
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
                loop_kind: self.loop_stack.last().copied().unwrap_or("none"),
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
        self.loop_stack.push("while");
        walk::walk_while_statement(self, stmt);
        let _ = self.loop_stack.pop();
    }

    fn visit_do_while_statement(&mut self, stmt: &DoWhileStatement<'a>) {
        self.loop_stack.push("do_while");
        walk::walk_do_while_statement(self, stmt);
        let _ = self.loop_stack.pop();
    }

    fn visit_for_statement(&mut self, stmt: &ForStatement<'a>) {
        self.loop_stack.push("for");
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
        if let Some(loop_kind) = self.loop_stack.last().copied() {
            if self.facts.vm_dispatchers.len() < MAX_DISPATCHERS && case_count >= 2 {
                let discriminant =
                    truncate_snippet(safe_slice(self.source, stmt.discriminant.span()));
                self.facts.vm_dispatchers.push(VmDispatcherCandidate {
                    kind: "loop_switch_dispatcher".to_owned(),
                    loop_kind: loop_kind.to_owned(),
                    switch_cases: case_count,
                    start: stmt.span.start,
                    end: stmt.span.end,
                    discriminant,
                });
            }
        } else if let Some(frame) = self.fn_stack.last_mut() {
            if case_count >= MIN_RECURSIVE_SWITCH_CASES {
                let discriminant =
                    truncate_snippet(safe_slice(self.source, stmt.discriminant.span()));
                frame.non_loop_switches.push(PendingSwitch {
                    case_count,
                    start: stmt.span.start,
                    end: stmt.span.end,
                    discriminant,
                });
            }
        } else if self.facts.vm_dispatchers.len() < MAX_DISPATCHERS && case_count >= 8 {
            let discriminant = truncate_snippet(safe_slice(self.source, stmt.discriminant.span()));
            self.facts.vm_dispatchers.push(VmDispatcherCandidate {
                kind: "large_switch_table".to_owned(),
                loop_kind: "none".to_owned(),
                switch_cases: case_count,
                start: stmt.span.start,
                end: stmt.span.end,
                discriminant,
            });
        }
        walk::walk_switch_statement(self, stmt);
    }
}

impl FactsCollector<'_> {
    fn record_arrow(&mut self, name: &str, arrow: &ArrowFunctionExpression<'_>) {
        self.facts.functions.push(FunctionFact {
            name: name.to_owned(),
            start: arrow.span.start,
            end: arrow.span.end,
            param_count: arrow.params.items.len(),
            is_async: arrow.r#async,
            is_generator: false,
        });
    }
}

pub fn extract_facts(source: &str, program: &Program<'_>) -> SourceFacts {
    let semantic_ret = SemanticBuilder::new().build(program);
    let symbol_count = semantic_ret.semantic.scoping().symbol_ids().count();
    let mut collector = FactsCollector::new(source, symbol_count);
    collector.visit_program(program);
    collector.finalize_handler_calls();
    collector.facts
}
