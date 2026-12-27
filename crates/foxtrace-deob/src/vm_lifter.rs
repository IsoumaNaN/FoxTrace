//! Dynamic-Assisted Universal JSVMP Trace Lifter & Symbolic Handler Summarizer (WP5).
//!
//! Lifts recorded `(virtual_pc, virtual_opcode)` execution slices (from WP4/SpiderMonkey)
//! and/or static dispatcher ASTs (from WP1) into clean, readable, effect-folded JavaScript
//! without any per-site opcode table hardcoding.

use std::collections::{BTreeMap, HashMap, HashSet};

use oxc_allocator::Allocator;
use oxc_ast::ast::{
    ArrowFunctionBody, Expression, IfStatement, ObjectMethodKind, ObjectPropertyKind, PropertyKey,
    Statement, SwitchStatement, VariableDeclarator,
};
use oxc_ast_visit::{Visit, walk};
use oxc_span::GetSpan;
use serde::{Deserialize, Serialize};

use crate::facts::{safe_slice, unwrap_parens};
use crate::format::pretty_format_with_map;
use crate::ir::run_ir_passes;
use crate::normalize::is_valid_ascii_identifier_name;
use crate::parse_js_auto;
use crate::types::{DeobError, DeobLevel, TransformStats};

const DEFAULT_MAX_TRACE_STEPS: usize = 50_000;
const MAX_LOOP_PATTERN_LEN: usize = 64;
const MAX_SIMPLE_HANDLER_STMTS: usize = 6;

const fn default_max_trace_steps() -> usize {
    DEFAULT_MAX_TRACE_STEPS
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VmLiftMode {
    /// Mode A: Lift recorded dynamic `(virtual_pc, virtual_opcode)` execution trace slices
    /// with repeated-PC loop recovery and WP3 effect-token expression tree folding.
    #[default]
    DynamicTrace,
    /// Mode B: Symbolically summarize each opcode handler from `dispatcher_source`,
    /// emitting `__vm_op_<id>(state, ...)` fallbacks for complex handlers.
    SymbolicHandlers,
    /// Combine symbolic handler summarization with dynamic trace decompilation.
    Hybrid,
}

/// A single primitive JS operation captured within a VM dispatch slice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmTraceOp {
    /// Operation kind: `"load_const"`, `"assign"`, `"binary"`, `"unary"`, `"get_prop"`,
    /// `"set_prop"`, `"call"`, `"new"`, `"return"`, `"throw"`, `"raw_js"`, or custom.
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
}

/// One recorded dispatch iteration from WP4 (`JsDispatchObservation`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmTraceStep {
    pub step_index: u64,
    pub virtual_pc: i64,
    pub virtual_opcode: i64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub frame_slots: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stack_top: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ops: Vec<VmTraceOp>,
}

/// Symbolic or observed summary of one virtual opcode handler.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpcodeSummary {
    pub virtual_opcode: i64,
    pub hit_count: usize,
    pub template: String,
    pub is_helper_fallback: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handler_span: Option<(u32, u32)>,
}

/// Input request for `lift_vm_dispatch_trace`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmTraceLiftRequest {
    #[serde(default)]
    pub mode: VmLiftMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dispatcher_source: Option<String>,
    #[serde(default)]
    pub trace: Vec<VmTraceStep>,
    #[serde(default = "default_max_trace_steps")]
    pub max_steps: usize,
}

impl Default for VmTraceLiftRequest {
    fn default() -> Self {
        Self {
            mode: VmLiftMode::DynamicTrace,
            function_name: None,
            dispatcher_source: None,
            trace: Vec::new(),
            max_steps: DEFAULT_MAX_TRACE_STEPS,
        }
    }
}

/// Output from `lift_vm_dispatch_trace`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmTraceLiftResult {
    pub mode: VmLiftMode,
    pub lifted_js: String,
    pub opcode_summaries: Vec<OpcodeSummary>,
    pub recovered_loops: usize,
    pub folded_expressions: usize,
    pub total_steps_processed: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

fn sanitize_js_ident(raw: &str, fallback: &str) -> String {
    let trimmed = raw.trim();
    if is_valid_ascii_identifier_name(trimmed) {
        return trimmed.to_owned();
    }
    let mut cleaned = String::with_capacity(trimmed.len().min(48));
    for (i, ch) in trimmed.chars().enumerate() {
        if i == 0 && !(ch.is_ascii_alphabetic() || ch == '_' || ch == '$') {
            cleaned.push('_');
        }
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '$' {
            cleaned.push(ch);
        } else {
            cleaned.push('_');
        }
        if cleaned.len() >= 48 {
            break;
        }
    }
    if cleaned.is_empty() || !is_valid_ascii_identifier_name(&cleaned) {
        fallback.to_owned()
    } else {
        cleaned
    }
}

fn helper_fallback_call(opcode: i64, extra_args: &[String]) -> String {
    let id = if opcode < 0 {
        format!("neg_{}", opcode.unsigned_abs())
    } else {
        opcode.to_string()
    };
    if extra_args.is_empty() {
        format!("__vm_op_{id}(state)")
    } else {
        format!("__vm_op_{id}(state, {})", extra_args.join(", "))
    }
}

fn is_safe_binary_op(op: &str) -> bool {
    matches!(
        op,
        "+" | "-"
            | "*"
            | "/"
            | "%"
            | "**"
            | "&"
            | "|"
            | "^"
            | "<<"
            | ">>"
            | ">>>"
            | "=="
            | "!="
            | "==="
            | "!=="
            | "<"
            | "<="
            | ">"
            | ">="
            | "&&"
            | "||"
            | "??"
            | "in"
            | "instanceof"
    )
}

fn is_safe_unary_op(op: &str) -> bool {
    matches!(op, "!" | "~" | "-" | "+" | "typeof" | "void" | "delete")
}

/// Lift one `VmTraceOp` into a JS statement (without `let` prefix yet; caller handles binding).
fn lift_op_raw(op: &VmTraceOp, opcode: i64) -> (Option<String>, String) {
    let dst = op
        .dst
        .as_deref()
        .map(|d| sanitize_js_ident(d, "v_tmp"));

    let bind = |expr: String| -> (Option<String>, String) {
        match &dst {
            Some(name) => (Some(name.clone()), format!("{name} = {expr};")),
            None => (None, format!("{expr};")),
        }
    };

    match op.kind.trim().to_ascii_lowercase().as_str() {
        "load_const" | "assign" | "load_var" | "mov" => {
            let val = op.args.first().map(String::as_str).unwrap_or("undefined");
            bind(val.to_owned())
        }
        "binary" => {
            let lhs = op.args.first().map(String::as_str).unwrap_or("undefined");
            let rhs = op.args.get(1).map(String::as_str).unwrap_or("undefined");
            let bin_op = op.op.as_deref().unwrap_or("+").trim();
            if is_safe_binary_op(bin_op) {
                bind(format!("({lhs} {bin_op} {rhs})"))
            } else {
                bind(helper_fallback_call(opcode, &op.args))
            }
        }
        "unary" => {
            let arg = op.args.first().map(String::as_str).unwrap_or("undefined");
            let un_op = op.op.as_deref().unwrap_or("!").trim();
            if is_safe_unary_op(un_op) {
                if un_op.chars().all(|c| c.is_ascii_alphabetic()) {
                    bind(format!("({un_op} {arg})"))
                } else {
                    bind(format!("({un_op}({arg}))"))
                }
            } else {
                bind(helper_fallback_call(opcode, &op.args))
            }
        }
        "get_prop" => {
            let obj = op.args.first().map(String::as_str).unwrap_or("state");
            let key = op.args.get(1).map(String::as_str).unwrap_or("0");
            if let Ok(serde_json::Value::String(prop_name)) = serde_json::from_str(key)
                && is_valid_ascii_identifier_name(&prop_name)
                && prop_name != "__proto__"
            {
                bind(format!("{obj}.{prop_name}"))
            } else {
                bind(format!("{obj}[{key}]"))
            }
        }
        "set_prop" => {
            let obj = op.args.first().map(String::as_str).unwrap_or("state");
            let key = op.args.get(1).map(String::as_str).unwrap_or("0");
            let val = op.args.get(2).map(String::as_str).unwrap_or("undefined");
            if let Ok(serde_json::Value::String(prop_name)) = serde_json::from_str(key)
                && is_valid_ascii_identifier_name(&prop_name)
                && prop_name != "__proto__"
            {
                (None, format!("{obj}.{prop_name} = {val};"))
            } else {
                (None, format!("{obj}[{key}] = {val};"))
            }
        }
        "call" => {
            let callee = op.op.as_deref().unwrap_or("__vm_callee").trim();
            let args_s = op.args.join(", ");
            // Guard indirect member call when op explicitly marks receiver-free call or normal call.
            bind(format!("{callee}({args_s})"))
        }
        "new" => {
            let callee = op.op.as_deref().unwrap_or("Object").trim();
            let args_s = op.args.join(", ");
            // Guard `new` precedence whenever callee contains a call (`(`).
            if callee.contains('(') {
                bind(format!("new ({callee})({args_s})"))
            } else {
                bind(format!("new {callee}({args_s})"))
            }
        }
        "return" => {
            if let Some(arg) = op.args.first() {
                (None, format!("return {arg};"))
            } else {
                (None, "return;".to_owned())
            }
        }
        "throw" => {
            let arg = op.args.first().map(String::as_str).unwrap_or("new Error()");
            (None, format!("throw {arg};"))
        }
        "raw_js" => {
            let snippet = op.args.first().map(String::as_str).unwrap_or("").trim();
            if snippet.is_empty() {
                (None, String::new())
            } else if snippet.ends_with(';') || snippet.ends_with('}') {
                (None, snippet.to_owned())
            } else {
                (None, format!("{snippet};"))
            }
        }
        _ => bind(helper_fallback_call(opcode, &op.args)),
    }
}

fn lift_step_stmts(step: &VmTraceStep) -> (Vec<String>, Vec<String>) {
    if step.ops.is_empty() {
        let mut extra = vec![step.virtual_pc.to_string()];
        if !step.frame_slots.is_empty() {
            extra.push(format!("[{}]", step.frame_slots.join(", ")));
        }
        return (
            Vec::new(),
            vec![format!("{};", helper_fallback_call(step.virtual_opcode, &extra))],
        );
    }
    let mut vars = Vec::new();
    let mut stmts = Vec::new();
    for op in &step.ops {
        let (var_opt, stmt) = lift_op_raw(op, step.virtual_opcode);
        if let Some(v) = var_opt {
            vars.push(v);
        }
        if !stmt.is_empty() {
            stmts.push(stmt);
        }
    }
    (vars, stmts)
}

/// Detect contiguous repeated `virtual_pc` cycles at index `pos` and collapse uniform iterations
/// into a structured `for (let __vm_iter_N = 0; __vm_iter_N < reps; __vm_iter_N++) { ... }` loop.
fn try_collapse_pc_loop(
    steps: &[VmTraceStep],
    step_stmts: &[Vec<String>],
    pos: usize,
) -> Option<(usize, usize, Vec<String>)> {
    let remaining = steps.len().saturating_sub(pos);
    if remaining < 2 {
        return None;
    }
    let max_len = (remaining / 2).min(MAX_LOOP_PATTERN_LEN);

    for pat_len in 1..=max_len {
        // Count how many consecutive iterations share identical `(virtual_pc, virtual_opcode)`
        // AND identical lifted statements (guaranteeing exact loop semantics without fabricating vars).
        let mut reps = 1usize;
        while pos + (reps + 1) * pat_len <= steps.len() {
            let mut same = true;
            for k in 0..pat_len {
                let a = pos + k;
                let b = pos + reps * pat_len + k;
                if steps[a].virtual_pc != steps[b].virtual_pc
                    || steps[a].virtual_opcode != steps[b].virtual_opcode
                    || step_stmts[a] != step_stmts[b]
                {
                    same = false;
                    break;
                }
            }
            if same {
                reps += 1;
            } else {
                break;
            }
        }
        if reps >= 2 {
            let mut body = Vec::new();
            for k in 0..pat_len {
                body.extend(step_stmts[pos + k].iter().cloned());
            }
            return Some((pat_len * reps, reps, body));
        }
    }
    None
}

fn lift_dynamic_trace(
    fn_name: &str,
    trace: &[VmTraceStep],
    max_steps: usize,
    warnings: &mut Vec<String>,
) -> (String, Vec<OpcodeSummary>, usize, usize, usize) {
    let limit = max_steps.max(1);
    let slice = if trace.len() > limit {
        warnings.push(format!(
            "trace truncated from {} to {} steps by max_steps budget",
            trace.len(),
            limit
        ));
        &trace[..limit]
    } else {
        trace
    };

    let mut hit_counts: BTreeMap<i64, usize> = BTreeMap::new();
    let mut op_example_template: HashMap<i64, String> = HashMap::new();
    let mut declared_vars: Vec<String> = Vec::new();
    let mut declared_set: HashSet<String> = HashSet::new();
    let mut per_step_stmts: Vec<Vec<String>> = Vec::with_capacity(slice.len());

    for step in slice {
        *hit_counts.entry(step.virtual_opcode).or_insert(0) += 1;
        let (vars, stmts) = lift_step_stmts(step);
        for v in vars {
            if declared_set.insert(v.clone()) {
                declared_vars.push(v);
            }
        }
        op_example_template
            .entry(step.virtual_opcode)
            .or_insert_with(|| stmts.join(" "));
        per_step_stmts.push(stmts);
    }

    // Build function body with contiguous `virtual_pc` loop recovery.
    let mut body_lines: Vec<String> = Vec::new();
    if !declared_vars.is_empty() {
        body_lines.push(format!("let {};", declared_vars.join(", ")));
    }

    let mut recovered_loops = 0usize;
    let mut pos = 0usize;
    while pos < slice.len() {
        if let Some((consumed, reps, loop_body)) =
            try_collapse_pc_loop(slice, &per_step_stmts, pos)
        {
            let iter_var = format!("__vm_iter_{recovered_loops}");
            recovered_loops += 1;
            body_lines.push(format!(
                "for (let {iter_var} = 0; {iter_var} < {reps}; {iter_var}++) {{\n{}\n}}",
                loop_body.join("\n")
            ));
            pos += consumed;
        } else {
            body_lines.extend(per_step_stmts[pos].iter().cloned());
            pos += 1;
        }
    }

    let raw_js = format!("function {fn_name}(state) {{\n{}\n}}\n", body_lines.join("\n"));

    // Run WP3 EffectKind expression tree folder + `.apply`/`new`/DSE over lifted JS!
    let mut ir_stats = TransformStats::default();
    let folded_js = {
        let alloc = Allocator::default();
        if parse_js_auto(&alloc, &raw_js).diagnostics.is_empty() {
            run_ir_passes(&raw_js, DeobLevel::SsaFold, &HashSet::new(), &mut ir_stats)
        } else {
            warnings.push(
                "lifted trace JS had syntax diagnostics before IR folding; emitted raw lifted JS"
                    .to_owned(),
            );
            raw_js
        }
    };

    let (pretty_js, _) = pretty_format_with_map(&folded_js, &folded_js, "vm_lifted.js", false);

    let summaries: Vec<OpcodeSummary> = hit_counts
        .into_iter()
        .map(|(opcode, hits)| {
            let tpl = op_example_template
                .remove(&opcode)
                .unwrap_or_else(|| helper_fallback_call(opcode, &[]));
            let is_fallback = tpl.contains("__vm_op_");
            OpcodeSummary {
                virtual_opcode: opcode,
                hit_count: hits,
                template: tpl,
                is_helper_fallback: is_fallback,
                handler_span: None,
            }
        })
        .collect();

    (
        pretty_js,
        summaries,
        recovered_loops,
        ir_stats.ssa_expressions_folded,
        slice.len(),
    )
}

fn eval_int_const(expr: &Expression<'_>) -> Option<i64> {
    match unwrap_parens(expr) {
        Expression::NumericLiteral(n)
            if n.value.is_finite() && n.value.fract() == 0.0 && n.value.abs() < 9e15 =>
        {
            Some(n.value as i64)
        }
        Expression::UnaryExpression(u) if u.operator.as_str() == "-" => {
            if let Expression::NumericLiteral(n) = unwrap_parens(&u.argument)
                && n.value.is_finite()
                && n.value.fract() == 0.0
                && n.value.abs() < 9e15
            {
                Some(-(n.value as i64))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn is_complex_stmt(stmt: &Statement<'_>) -> bool {
    matches!(
        stmt,
        Statement::ForStatement(_)
            | Statement::ForInStatement(_)
            | Statement::ForOfStatement(_)
            | Statement::WhileStatement(_)
            | Statement::DoWhileStatement(_)
            | Statement::SwitchStatement(_)
            | Statement::TryStatement(_)
            | Statement::WithStatement(_)
    )
}

fn summarize_handler_stmts(
    source: &str,
    opcode: i64,
    stmts: &[Statement<'_>],
    span: (u32, u32),
) -> OpcodeSummary {
    let meaningful: Vec<&Statement<'_>> = stmts
        .iter()
        .filter(|s| {
            !matches!(
                s,
                Statement::BreakStatement(_)
                    | Statement::ContinueStatement(_)
                    | Statement::EmptyStatement(_)
            )
        })
        .collect();

    let is_complex = meaningful.is_empty()
        || meaningful.len() > MAX_SIMPLE_HANDLER_STMTS
        || meaningful.iter().any(|s| is_complex_stmt(s));

    if is_complex {
        return OpcodeSummary {
            virtual_opcode: opcode,
            hit_count: 0,
            template: helper_fallback_call(opcode, &[]),
            is_helper_fallback: true,
            handler_span: Some(span),
        };
    }

    let parts: Vec<String> = meaningful
        .iter()
        .map(|s| safe_slice(source, s.span()).trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    if parts.is_empty() {
        return OpcodeSummary {
            virtual_opcode: opcode,
            hit_count: 0,
            template: helper_fallback_call(opcode, &[]),
            is_helper_fallback: true,
            handler_span: Some(span),
        };
    }
    OpcodeSummary {
        virtual_opcode: opcode,
        hit_count: 0,
        template: parts.join(" "),
        is_helper_fallback: false,
        handler_span: Some(span),
    }
}

fn summarize_symbolic_handlers(
    fn_name: &str,
    dispatcher_source: &str,
    warnings: &mut Vec<String>,
) -> Result<(String, Vec<OpcodeSummary>), DeobError> {
    let alloc = Allocator::default();
    let parsed = parse_js_auto(&alloc, dispatcher_source);
    if !parsed.diagnostics.is_empty() {
        warnings.push(format!(
            "dispatcher_source had {} parse diagnostic(s)",
            parsed.diagnostics.len()
        ));
    }

    struct HandlerExtractor<'src> {
        source: &'src str,
        handlers: BTreeMap<i64, OpcodeSummary>,
    }

    impl<'src> HandlerExtractor<'src> {
        fn insert_if_absent(&mut self, summary: OpcodeSummary) {
            self.handlers
                .entry(summary.virtual_opcode)
                .or_insert(summary);
        }

        fn summarize_fn_expr(&mut self, opcode: i64, expr: &Expression<'_>) {
            let span = (expr.span().start, expr.span().end);
            match unwrap_parens(expr) {
                Expression::FunctionExpression(f) => {
                    if let Some(body) = f.body.as_ref() {
                        let s = summarize_handler_stmts(self.source, opcode, &body.statements, span);
                        self.insert_if_absent(s);
                    }
                }
                Expression::ArrowFunctionExpression(a) => match &a.body {
                    ArrowFunctionBody::FunctionBody(body) => {
                        let s = summarize_handler_stmts(self.source, opcode, &body.statements, span);
                        self.insert_if_absent(s);
                    }
                    other => {
                        if let Some(body_expr) = other.as_expression() {
                            let snippet = safe_slice(self.source, body_expr.span()).trim();
                            self.insert_if_absent(OpcodeSummary {
                                virtual_opcode: opcode,
                                hit_count: 0,
                                template: format!("return {snippet};"),
                                is_helper_fallback: false,
                                handler_span: Some(span),
                            });
                        }
                    }
                },
                _ => {}
            }
        }
    }

    impl<'a> Visit<'a> for HandlerExtractor<'_> {
        fn visit_switch_statement(&mut self, sw: &SwitchStatement<'a>) {
            for case in &sw.cases {
                if let Some(test) = case.test.as_ref()
                    && let Some(opcode) = eval_int_const(test)
                {
                    let summary = summarize_handler_stmts(
                        self.source,
                        opcode,
                        &case.consequent,
                        (case.span.start, case.span.end),
                    );
                    self.insert_if_absent(summary);
                }
            }
            walk::walk_switch_statement(self, sw);
        }

        fn visit_if_statement(&mut self, ifs: &IfStatement<'a>) {
            if let Expression::BinaryExpression(bin) = unwrap_parens(&ifs.test)
                && matches!(bin.operator.as_str(), "===" | "==")
            {
                let opcode = eval_int_const(&bin.right).or_else(|| eval_int_const(&bin.left));
                if let Some(op) = opcode {
                    let stmts = match &ifs.consequent {
                        Statement::BlockStatement(b) => b.body.as_slice(),
                        other => std::slice::from_ref(other),
                    };
                    let summary = summarize_handler_stmts(
                        self.source,
                        op,
                        stmts,
                        (ifs.consequent.span().start, ifs.consequent.span().end),
                    );
                    self.insert_if_absent(summary);
                }
            }
            walk::walk_if_statement(self, ifs);
        }

        fn visit_variable_declarator(&mut self, decl: &VariableDeclarator<'a>) {
            if let Some(init) = decl.init.as_ref() {
                match unwrap_parens(init) {
                    Expression::ArrayExpression(arr) if arr.elements.len() >= 4 => {
                        let fn_count = arr
                            .elements
                            .iter()
                            .filter(|e| {
                                e.as_expression().is_some_and(|ex| {
                                    matches!(
                                        unwrap_parens(ex),
                                        Expression::FunctionExpression(_)
                                            | Expression::ArrowFunctionExpression(_)
                                    )
                                })
                            })
                            .count();
                        if fn_count * 2 >= arr.elements.len() {
                            for (idx, elem) in arr.elements.iter().enumerate() {
                                if let Some(ex) = elem.as_expression() {
                                    self.summarize_fn_expr(idx as i64, ex);
                                }
                            }
                        }
                    }
                    Expression::ObjectExpression(obj) if obj.properties.len() >= 4 => {
                        for prop in &obj.properties {
                            match prop {
                                ObjectPropertyKind::ObjectProperty(p) => {
                                    if let PropertyKey::StaticNumericLiteral(n)
                                    | PropertyKey::NumericLiteral(n) = &p.key
                                        && n.value.is_finite()
                                        && n.value.fract() == 0.0
                                    {
                                        self.summarize_fn_expr(n.value as i64, &p.value);
                                    }
                                }
                                ObjectPropertyKind::MethodProperty(m)
                                    if m.kind == ObjectMethodKind::Method =>
                                {
                                    if let PropertyKey::StaticNumericLiteral(n)
                                    | PropertyKey::NumericLiteral(n) = &m.key
                                        && n.value.is_finite()
                                        && n.value.fract() == 0.0
                                        && let Some(body) = m.value.body.as_ref()
                                    {
                                        let summary = summarize_handler_stmts(
                                            self.source,
                                            n.value as i64,
                                            &body.statements,
                                            (m.span.start, m.span.end),
                                        );
                                        self.insert_if_absent(summary);
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                    _ => {}
                }
            }
            walk::walk_variable_declarator(self, decl);
        }
    }

    let mut extractor = HandlerExtractor {
        source: dispatcher_source,
        handlers: BTreeMap::new(),
    };
    extractor.visit_program(&parsed.program);

    let summaries: Vec<OpcodeSummary> = extractor.handlers.into_values().collect();
    let mut cases = Vec::with_capacity(summaries.len());
    for s in &summaries {
        let stmt = if s.template.ends_with(';') || s.template.ends_with('}') {
            s.template.clone()
        } else {
            format!("{};", s.template)
        };
        cases.push(format!("case {}:\n{stmt}\nbreak;", s.virtual_opcode));
    }
    let raw_js = format!(
        "function {fn_name}(opcode, state) {{\nswitch (opcode) {{\n{}\ndefault:\nbreak;\n}}\n}}\n",
        cases.join("\n")
    );
    let (pretty_js, _) = pretty_format_with_map(&raw_js, &raw_js, "vm_handlers.js", false);
    Ok((pretty_js, summaries))
}

/// Lift a recorded VM dispatch trace (Mode A), symbolically summarize dispatcher AST handlers
/// (Mode B), or combine both (`Hybrid`).
pub fn lift_vm_dispatch_trace(req: &VmTraceLiftRequest) -> Result<VmTraceLiftResult, DeobError> {
    let fn_name = sanitize_js_ident(
        req.function_name.as_deref().unwrap_or("liftedVm"),
        "liftedVm",
    );
    let mut warnings = Vec::new();

    match req.mode {
        VmLiftMode::DynamicTrace => {
            if req.trace.is_empty() {
                return Err(DeobError::InvalidLiftRequest(
                    "dynamic_trace mode requires at least one VmTraceStep".to_owned(),
                ));
            }
            let (lifted_js, opcode_summaries, recovered_loops, folded_expressions, processed) =
                lift_dynamic_trace(&fn_name, &req.trace, req.max_steps, &mut warnings);
            Ok(VmTraceLiftResult {
                mode: VmLiftMode::DynamicTrace,
                lifted_js,
                opcode_summaries,
                recovered_loops,
                folded_expressions,
                total_steps_processed: processed,
                warnings,
            })
        }
        VmLiftMode::SymbolicHandlers => {
            let Some(src) = req.dispatcher_source.as_deref() else {
                return Err(DeobError::InvalidLiftRequest(
                    "symbolic_handlers mode requires dispatcher_source".to_owned(),
                ));
            };
            let (lifted_js, opcode_summaries) =
                summarize_symbolic_handlers(&fn_name, src, &mut warnings)?;
            Ok(VmTraceLiftResult {
                mode: VmLiftMode::SymbolicHandlers,
                lifted_js,
                opcode_summaries,
                recovered_loops: 0,
                folded_expressions: 0,
                total_steps_processed: 0,
                warnings,
            })
        }
        VmLiftMode::Hybrid => {
            if req.trace.is_empty() && req.dispatcher_source.is_none() {
                return Err(DeobError::InvalidLiftRequest(
                    "hybrid mode requires trace and/or dispatcher_source".to_owned(),
                ));
            }
            let mut sym_map: BTreeMap<i64, OpcodeSummary> = BTreeMap::new();
            let mut symbolic_js = String::new();
            if let Some(src) = req.dispatcher_source.as_deref() {
                let (js, sums) = summarize_symbolic_handlers(&fn_name, src, &mut warnings)?;
                symbolic_js = js;
                for s in sums {
                    sym_map.insert(s.virtual_opcode, s);
                }
            }
            if req.trace.is_empty() {
                return Ok(VmTraceLiftResult {
                    mode: VmLiftMode::Hybrid,
                    lifted_js: symbolic_js,
                    opcode_summaries: sym_map.into_values().collect(),
                    recovered_loops: 0,
                    folded_expressions: 0,
                    total_steps_processed: 0,
                    warnings,
                });
            }
            let (trace_js, trace_sums, recovered_loops, folded_expressions, processed) =
                lift_dynamic_trace(&fn_name, &req.trace, req.max_steps, &mut warnings);
            for ts in trace_sums {
                sym_map
                    .entry(ts.virtual_opcode)
                    .and_modify(|existing| {
                        existing.hit_count += ts.hit_count;
                    })
                    .or_insert(ts);
            }
            Ok(VmTraceLiftResult {
                mode: VmLiftMode::Hybrid,
                lifted_js: trace_js,
                opcode_summaries: sym_map.into_values().collect(),
                recovered_loops,
                folded_expressions,
                total_steps_processed: processed,
                warnings,
            })
        }
    }
}
