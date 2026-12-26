use std::collections::{HashMap, HashSet};

use oxc_allocator::Allocator;
use oxc_ast::ast::{
    ArrowFunctionBody, AssignmentExpression, BinaryExpression, CallExpression,
    ComputedMemberExpression, Expression, Function, Program, Statement, UnaryExpression,
    VariableDeclarator,
};
use oxc_ast_visit::{Visit, walk};
use oxc_span::{GetSpan, Span};
use oxc_syntax::scope::ScopeFlags;

use crate::facts::safe_slice;
use crate::parse_js_auto;
use crate::types::TransformStats;

const MAX_FOLDED_STRING_LEN: usize = 64 * 1024;
const MAX_ROTATE_STEPS: usize = 10_000;
const STD_BASE64_ALPHABET: &str =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL_BASE64_ALPHABET: &str =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

#[derive(Debug, Clone)]
struct TextEdit {
    start: usize,
    end: usize,
    replacement: String,
    kind: EditKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EditKind {
    ConstantFold,
    StringLookup,
    MemberSimplify,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RotationDir {
    Left,
    Right,
}

#[derive(Debug, Clone)]
struct ArrayRotation {
    array_name: String,
    steps: usize,
    dir: RotationDir,
}

#[derive(Debug, Clone)]
struct StringArrayDecoder {
    array_name: String,
    offset: i64,
    wrapper_fn: Option<String>,
}

fn decode_base64_str(input: &str) -> Option<String> {
    let mut out = Vec::with_capacity((input.len() / 4) * 3);
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for b in input.bytes() {
        if b == b'=' {
            break;
        }
        if b.is_ascii_whitespace() {
            continue;
        }
        let val = match b {
            b'A'..=b'Z' => u32::from(b - b'A'),
            b'a'..=b'z' => u32::from(b - b'a' + 26),
            b'0'..=b'9' => u32::from(b - b'0' + 52),
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            if out.len() >= MAX_FOLDED_STRING_LEN {
                return None;
            }
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    match String::from_utf8(out) {
        Ok(s) => Some(s),
        Err(err) => Some(err.into_bytes().into_iter().map(char::from).collect()),
    }
}

#[derive(Debug, Clone)]
enum ConstValue {
    Str(String),
    Num(f64),
    Bool(bool),
}

impl ConstValue {
    fn to_js_literal(&self) -> Option<String> {
        match self {
            Self::Str(s) => {
                if s.len() > MAX_FOLDED_STRING_LEN {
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
                // Keep within exact JS safe integer range (|n| <= 2^53 - 1) to avoid float/i64 saturation.
                const MAX_SAFE_INT_F64: f64 = 9_007_199_254_740_991.0;
                if n.fract() == 0.0 && *n >= -MAX_SAFE_INT_F64 && *n <= MAX_SAFE_INT_F64 {
                    let i = *n as i64;
                    Some(i.to_string())
                } else {
                    Some(n.to_string())
                }
            }
            Self::Bool(b) => Some(if *b { "true".to_owned() } else { "false".to_owned() }),
        }
    }
}

fn eval_const_expr(expr: &Expression<'_>) -> Option<ConstValue> {
    match expr {
        Expression::StringLiteral(s) => Some(ConstValue::Str(s.value.as_str()?.to_owned())),
        Expression::NumericLiteral(n) => Some(ConstValue::Num(n.value)),
        Expression::BooleanLiteral(b) => Some(ConstValue::Bool(b.value)),
        Expression::ParenthesizedExpression(p) => eval_const_expr(&p.expression),
        Expression::UnaryExpression(u) => eval_unary(u),
        Expression::BinaryExpression(b) => eval_binary(b),
        _ => None,
    }
}

fn eval_unary(u: &UnaryExpression<'_>) -> Option<ConstValue> {
    let op = u.operator.as_str();
    match op {
        "!" => match &u.argument {
            Expression::NumericLiteral(n) => Some(ConstValue::Bool(n.value == 0.0 || n.value.is_nan())),
            Expression::BooleanLiteral(b) => Some(ConstValue::Bool(!b.value)),
            Expression::StringLiteral(s) => Some(ConstValue::Bool(s.value.is_empty())),
            Expression::ArrayExpression(arr) if arr.elements.is_empty() => {
                Some(ConstValue::Bool(false))
            }
            Expression::UnaryExpression(inner) => {
                let v = eval_unary(inner)?;
                match v {
                    ConstValue::Bool(b) => Some(ConstValue::Bool(!b)),
                    ConstValue::Num(n) => Some(ConstValue::Bool(n == 0.0 || n.is_nan())),
                    ConstValue::Str(s) => Some(ConstValue::Bool(s.is_empty())),
                }
            }
            _ => None,
        },
        "-" => match eval_const_expr(&u.argument)? {
            ConstValue::Num(n) => Some(ConstValue::Num(-n)),
            _ => None,
        },
        "+" => match eval_const_expr(&u.argument)? {
            ConstValue::Num(n) => Some(ConstValue::Num(n)),
            ConstValue::Bool(b) => Some(ConstValue::Num(if b { 1.0 } else { 0.0 })),
            _ => None,
        },
        "~" => match eval_const_expr(&u.argument)? {
            ConstValue::Num(n) if n.is_finite() => Some(ConstValue::Num((!(n as i64 as i32)) as f64)),
            _ => None,
        },
        "typeof" => match eval_const_expr(&u.argument)? {
            ConstValue::Str(_) => Some(ConstValue::Str("string".to_owned())),
            ConstValue::Num(_) => Some(ConstValue::Str("number".to_owned())),
            ConstValue::Bool(_) => Some(ConstValue::Str("boolean".to_owned())),
        },
        _ => None,
    }
}

fn eval_binary(b: &BinaryExpression<'_>) -> Option<ConstValue> {
    let lhs = eval_const_expr(&b.left)?;
    let rhs = eval_const_expr(&b.right)?;
    let op = b.operator.as_str();

    match (lhs, rhs, op) {
        (ConstValue::Str(a), ConstValue::Str(c), "+") => {
            if a.len().saturating_add(c.len()) > MAX_FOLDED_STRING_LEN {
                return None;
            }
            let mut out = String::with_capacity(a.len() + c.len());
            out.push_str(&a);
            out.push_str(&c);
            Some(ConstValue::Str(out))
        }
        (ConstValue::Str(a), ConstValue::Num(c), "+") if c.is_finite() => {
            let ns = ConstValue::Num(c).to_js_literal()?;
            if a.len().saturating_add(ns.len()) > MAX_FOLDED_STRING_LEN {
                return None;
            }
            Some(ConstValue::Str(format!("{a}{ns}")))
        }
        (ConstValue::Num(a), ConstValue::Str(c), "+") if a.is_finite() => {
            let ns = ConstValue::Num(a).to_js_literal()?;
            if ns.len().saturating_add(c.len()) > MAX_FOLDED_STRING_LEN {
                return None;
            }
            Some(ConstValue::Str(format!("{ns}{c}")))
        }
        (ConstValue::Num(a), ConstValue::Num(c), "+") => Some(ConstValue::Num(a + c)),
        (ConstValue::Num(a), ConstValue::Num(c), "-") => Some(ConstValue::Num(a - c)),
        (ConstValue::Num(a), ConstValue::Num(c), "*") => Some(ConstValue::Num(a * c)),
        (ConstValue::Num(a), ConstValue::Num(c), "/") if c != 0.0 => Some(ConstValue::Num(a / c)),
        (ConstValue::Num(a), ConstValue::Num(c), "%") if c != 0.0 => Some(ConstValue::Num(a % c)),
        (ConstValue::Num(a), ConstValue::Num(c), "&") if a.is_finite() && c.is_finite() => {
            Some(ConstValue::Num(((a as i64 as i32) & (c as i64 as i32)) as f64))
        }
        (ConstValue::Num(a), ConstValue::Num(c), "|") if a.is_finite() && c.is_finite() => {
            Some(ConstValue::Num(((a as i64 as i32) | (c as i64 as i32)) as f64))
        }
        (ConstValue::Num(a), ConstValue::Num(c), "^") if a.is_finite() && c.is_finite() => {
            Some(ConstValue::Num(((a as i64 as i32) ^ (c as i64 as i32)) as f64))
        }
        (ConstValue::Num(a), ConstValue::Num(c), "<<") if a.is_finite() && c.is_finite() => {
            let shift = (c as i64 as u32) & 0x1f;
            Some(ConstValue::Num(((a as i64 as i32).wrapping_shl(shift)) as f64))
        }
        (ConstValue::Num(a), ConstValue::Num(c), ">>") if a.is_finite() && c.is_finite() => {
            let shift = (c as i64 as u32) & 0x1f;
            Some(ConstValue::Num(((a as i64 as i32).wrapping_shr(shift)) as f64))
        }
        (ConstValue::Num(a), ConstValue::Num(c), ">>>") if a.is_finite() && c.is_finite() => {
            let shift = (c as i64 as u32) & 0x1f;
            Some(ConstValue::Num(((a as i64 as u32).wrapping_shr(shift)) as f64))
        }
        (ConstValue::Num(a), ConstValue::Num(c), "===") => Some(ConstValue::Bool(a == c)),
        (ConstValue::Num(a), ConstValue::Num(c), "!==") => Some(ConstValue::Bool(a != c)),
        (ConstValue::Num(a), ConstValue::Num(c), "<") => Some(ConstValue::Bool(a < c)),
        (ConstValue::Num(a), ConstValue::Num(c), "<=") => Some(ConstValue::Bool(a <= c)),
        (ConstValue::Num(a), ConstValue::Num(c), ">") => Some(ConstValue::Bool(a > c)),
        (ConstValue::Num(a), ConstValue::Num(c), ">=") => Some(ConstValue::Bool(a >= c)),
        (ConstValue::Str(a), ConstValue::Str(c), "===") => Some(ConstValue::Bool(a == c)),
        (ConstValue::Str(a), ConstValue::Str(c), "!==") => Some(ConstValue::Bool(a != c)),
        (ConstValue::Bool(a), ConstValue::Bool(c), "===") => Some(ConstValue::Bool(a == c)),
        (ConstValue::Bool(a), ConstValue::Bool(c), "!==") => Some(ConstValue::Bool(a != c)),
        _ => None,
    }
}

fn eval_const_i64(expr: &Expression<'_>) -> Option<i64> {
    const MAX_SAFE_INT_F64: f64 = 9_007_199_254_740_991.0;
    match eval_const_expr(expr)? {
        ConstValue::Num(n)
            if n.is_finite()
                && n.fract() == 0.0
                && (-MAX_SAFE_INT_F64..=MAX_SAFE_INT_F64).contains(&n) =>
        {
            Some(n as i64)
        }
        _ => None,
    }
}

fn is_valid_js_identifier(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_' || first == '$') {
        return false;
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$') {
        return false;
    }
    !matches!(
        s,
        "break"
            | "case"
            | "catch"
            | "class"
            | "const"
            | "continue"
            | "debugger"
            | "default"
            | "delete"
            | "do"
            | "else"
            | "enum"
            | "export"
            | "extends"
            | "false"
            | "finally"
            | "for"
            | "function"
            | "if"
            | "import"
            | "in"
            | "instanceof"
            | "new"
            | "null"
            | "return"
            | "super"
            | "switch"
            | "this"
            | "throw"
            | "true"
            | "try"
            | "typeof"
            | "var"
            | "void"
            | "while"
            | "with"
            | "yield"
            | "let"
            | "static"
            | "await"
    )
}

/// Pass 1 collector: discovers immutable string arrays, decoder wrapper functions
/// (including Base64-decoding wrappers), and static rotations
/// (`arr.push(arr.shift())` / `arr.unshift(arr.pop())`).
struct StringArrayAnalyzer<'src> {
    source: &'src str,
    string_arrays: HashMap<String, Vec<String>>,
    reassigned: HashSet<String>,
    decoders: HashMap<String, StringArrayDecoder>,
    base64_helpers: HashSet<String>,
    rotations: Vec<ArrayRotation>,
}

impl<'src> StringArrayAnalyzer<'src> {
    fn new(source: &'src str) -> Self {
        let mut base64_helpers = HashSet::new();
        base64_helpers.insert("atob".to_owned());
        Self {
            source,
            string_arrays: HashMap::new(),
            reassigned: HashSet::new(),
            decoders: HashMap::new(),
            base64_helpers,
            rotations: Vec::new(),
        }
    }

    fn body_is_base64_helper(&self, span: Span) -> bool {
        let text = safe_slice(self.source, span);
        text.contains(STD_BASE64_ALPHABET)
            || text.contains(URL_BASE64_ALPHABET)
            || text.contains("atob(")
    }

    fn extract_string_array(expr: &Expression<'_>) -> Option<Vec<String>> {
        let Expression::ArrayExpression(arr) = expr else {
            return None;
        };
        if arr.elements.len() < 2 {
            return None;
        }
        let mut out = Vec::with_capacity(arr.elements.len());
        for elem in &arr.elements {
            let expr = elem.as_expression()?;
            match eval_const_expr(expr)? {
                ConstValue::Str(s) => out.push(s),
                _ => return None,
            }
        }
        Some(out)
    }

    fn extract_getter_array(&mut self, fn_name: &str, stmts: &[Statement<'_>]) {
        for stmt in stmts {
            if let Statement::VariableDeclaration(vdecl) = stmt {
                for decl in &vdecl.declarations {
                    if let Some(init) = decl.init.as_ref()
                        && let Some(strings) = Self::extract_string_array(init)
                    {
                        self.string_arrays.insert(fn_name.to_owned(), strings);
                    }
                }
            } else if let Statement::ReturnStatement(ret) = stmt
                && let Some(arg) = ret.argument.as_ref()
                && let Some(strings) = Self::extract_string_array(arg)
            {
                self.string_arrays.insert(fn_name.to_owned(), strings);
            }
        }
    }

    fn match_decoder_expr(
        expr: &Expression<'_>,
        param_name: &str,
        base_offset: i64,
        local_arr_alias: &HashMap<String, String>,
        local_elem_lookup: &HashMap<String, (String, i64)>,
    ) -> Option<StringArrayDecoder> {
        match expr {
            Expression::ParenthesizedExpression(p) => Self::match_decoder_expr(
                &p.expression,
                param_name,
                base_offset,
                local_arr_alias,
                local_elem_lookup,
            ),
            Expression::ComputedMemberExpression(comp) => {
                let Expression::Identifier(obj_id) = &comp.object else {
                    return None;
                };
                let delta = extract_param_offset(&comp.expression, param_name)?;
                let target_arr = local_arr_alias
                    .get(obj_id.name.as_str())
                    .cloned()
                    .unwrap_or_else(|| obj_id.name.as_str().to_owned());
                Some(StringArrayDecoder {
                    array_name: target_arr,
                    offset: base_offset.saturating_add(delta),
                    wrapper_fn: None,
                })
            }
            Expression::CallExpression(call) if call.arguments.len() == 1 => {
                let callee_name = match &call.callee {
                    Expression::Identifier(id) => id.name.as_str().to_owned(),
                    Expression::StaticMemberExpression(mem)
                        if mem.property.name.as_str() == "atob" =>
                    {
                        "atob".to_owned()
                    }
                    _ => return None,
                };
                let arg0 = call.arguments[0].as_expression()?;
                if let Expression::Identifier(var_id) = arg0
                    && let Some((arr_name, total_off)) = local_elem_lookup.get(var_id.name.as_str())
                {
                    return Some(StringArrayDecoder {
                        array_name: arr_name.clone(),
                        offset: *total_off,
                        wrapper_fn: Some(callee_name),
                    });
                }
                let mut inner = Self::match_decoder_expr(
                    arg0,
                    param_name,
                    base_offset,
                    local_arr_alias,
                    local_elem_lookup,
                )?;
                if inner.wrapper_fn.is_none() {
                    inner.wrapper_fn = Some(callee_name);
                    return Some(inner);
                }
                None
            }
            _ => None,
        }
    }

    fn inspect_decoder_body(&mut self, fn_name: &str, param_name: &str, stmts: &[Statement<'_>]) {
        // Pattern 1: `return _arr[idx];` or `return _arr[idx - OFFSET];`
        // Pattern 2: `idx = idx - OFFSET; return _arr[idx];`
        // Pattern 3: `var a = _arrFn(); return a[idx - OFFSET];`
        // Pattern 4: `return _b64(_arr[idx - OFFSET]);` or `var s = _arr[idx]; return _b64(s);`
        let mut offset: i64 = 0;
        let mut local_arr_alias: HashMap<String, String> = HashMap::new();
        let mut local_elem_lookup: HashMap<String, (String, i64)> = HashMap::new();

        for stmt in stmts {
            match stmt {
                Statement::VariableDeclaration(vdecl) => {
                    for decl in &vdecl.declarations {
                        let Some(id) = decl.id.get_binding_identifier() else {
                            continue;
                        };
                        let Some(init) = decl.init.as_ref() else {
                            continue;
                        };
                        if let Expression::CallExpression(call) = init
                            && call.arguments.is_empty()
                            && let Expression::Identifier(callee) = &call.callee
                        {
                            local_arr_alias.insert(
                                id.name.as_str().to_owned(),
                                callee.name.as_str().to_owned(),
                            );
                        } else if let Some(dec) = Self::match_decoder_expr(
                            init,
                            param_name,
                            offset,
                            &local_arr_alias,
                            &local_elem_lookup,
                        ) && dec.wrapper_fn.is_none()
                        {
                            local_elem_lookup
                                .insert(id.name.as_str().to_owned(), (dec.array_name, dec.offset));
                        }
                    }
                }
                Statement::ExpressionStatement(es) => {
                    if let Expression::AssignmentExpression(assign) = &es.expression
                        && safe_slice(self.source, assign.left.span()).trim() == param_name
                        && let Some(delta) = extract_param_offset(&assign.right, param_name)
                    {
                        offset = offset.saturating_add(delta);
                    }
                }
                Statement::ReturnStatement(ret) => {
                    if let Some(arg) = ret.argument.as_ref()
                        && let Some(dec) = Self::match_decoder_expr(
                            arg,
                            param_name,
                            offset,
                            &local_arr_alias,
                            &local_elem_lookup,
                        )
                    {
                        self.decoders.insert(fn_name.to_owned(), dec);
                    }
                }
                _ => {}
            }
        }
    }
}

fn extract_param_offset(expr: &Expression<'_>, param_name: &str) -> Option<i64> {
    match expr {
        Expression::Identifier(id) if id.name.as_str() == param_name => Some(0),
        Expression::ParenthesizedExpression(p) => extract_param_offset(&p.expression, param_name),
        Expression::BinaryExpression(bin) => {
            let op = bin.operator.as_str();
            if let Expression::Identifier(id) = &bin.left
                && id.name.as_str() == param_name
            {
                let rhs = eval_const_i64(&bin.right)?;
                return match op {
                    "-" => Some(-rhs),
                    "+" => Some(rhs),
                    _ => None,
                };
            }
            None
        }
        _ => None,
    }
}

impl<'a> Visit<'a> for StringArrayAnalyzer<'_> {
    fn visit_variable_declarator(&mut self, decl: &VariableDeclarator<'a>) {
        if let (Some(id), Some(init)) = (decl.id.get_binding_identifier(), decl.init.as_ref()) {
            let name = id.name.as_str();
            if let Some(strings) = Self::extract_string_array(init) {
                self.string_arrays.insert(name.to_owned(), strings);
            } else if let Expression::ArrowFunctionExpression(arrow) = init
                && arrow.params.items.len() == 1
                && let Some(param_id) = arrow.params.items[0].pattern.get_binding_identifier()
            {
                let param = param_id.name.as_str();
                if self.body_is_base64_helper(arrow.span) {
                    self.base64_helpers.insert(name.to_owned());
                }
                match &arrow.body {
                    ArrowFunctionBody::FunctionBody(block) => {
                        self.inspect_decoder_body(name, param, &block.statements);
                    }
                    other => {
                        if let Some(expr) = other.as_expression() {
                            let empty_alias = HashMap::new();
                            let empty_lookup = HashMap::new();
                            if let Some(dec) = Self::match_decoder_expr(
                                expr,
                                param,
                                0,
                                &empty_alias,
                                &empty_lookup,
                            ) {
                                self.decoders.insert(name.to_owned(), dec);
                            }
                        }
                    }
                }
            } else if let Expression::FunctionExpression(func) = init
                && let Some(body) = func.body.as_ref()
            {
                if func.params.items.is_empty() {
                    self.extract_getter_array(name, &body.statements);
                } else if func.params.items.len() == 1
                    && let Some(param_id) = func.params.items[0].pattern.get_binding_identifier()
                {
                    if self.body_is_base64_helper(body.span) {
                        self.base64_helpers.insert(name.to_owned());
                    }
                    self.inspect_decoder_body(name, param_id.name.as_str(), &body.statements);
                }
            }
        }
        walk::walk_variable_declarator(self, decl);
    }

    fn visit_function(&mut self, func: &Function<'a>, flags: ScopeFlags) {
        if let (Some(id), Some(body)) = (func.id.as_ref(), func.body.as_ref()) {
            let fn_name = id.name.as_str();
            if func.params.items.is_empty() {
                self.extract_getter_array(fn_name, &body.statements);
            } else if func.params.items.len() == 1
                && let Some(param_id) = func.params.items[0].pattern.get_binding_identifier()
            {
                if self.body_is_base64_helper(body.span) {
                    self.base64_helpers.insert(fn_name.to_owned());
                }
                self.inspect_decoder_body(fn_name, param_id.name.as_str(), &body.statements);
            }
        }
        walk::walk_function(self, func, flags);
    }

    fn visit_assignment_expression(&mut self, assign: &AssignmentExpression<'a>) {
        let lhs = safe_slice(self.source, assign.left.span()).trim();
        if !lhs.is_empty() && !lhs.contains('[') && !lhs.contains('.') {
            // Allow self-memoizing getter function `_0xarr = function() { return a; }`
            let is_fn_reassign = matches!(assign.right, Expression::FunctionExpression(_));
            if !is_fn_reassign {
                self.reassigned.insert(lhs.to_owned());
            }
        }
        walk::walk_assignment_expression(self, assign);
    }

    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        // Detect bounded static rotation IIFEs:
        // `(function(arr, n){ while(--n >= 0) arr.push(arr.shift()); })(_arr, 7)`
        // `(function(arr, n){ while(--n) arr.push(arr.shift()); })(_arr, 3)`
        // `(function(arr, n){ while(n--) arr.unshift(arr.pop()); })(_arr, 5)`
        if call.arguments.len() == 2 {
            let callee_text = safe_slice(self.source, call.callee.span());
            let dir = if callee_text.contains(".push(") && callee_text.contains(".shift()") {
                Some(RotationDir::Left)
            } else if callee_text.contains(".unshift(") && callee_text.contains(".pop()") {
                Some(RotationDir::Right)
            } else {
                None
            };
            if let Some(dir) = dir
                && let (Some(Expression::Identifier(arr_id)), Some(arg1)) = (
                    call.arguments[0].as_expression(),
                    call.arguments[1].as_expression(),
                )
                && let Some(count) = eval_const_i64(arg1)
                && count > 0
                && (count as usize) <= MAX_ROTATE_STEPS
            {
                let compact: String = callee_text
                    .chars()
                    .filter(|c| !c.is_ascii_whitespace())
                    .collect();
                let pre_dec_strict = compact.contains("while(--")
                    && !compact.contains(">=0")
                    && !compact.contains(">-1");
                let steps = if pre_dec_strict {
                    (count as usize).saturating_sub(1)
                } else {
                    count as usize
                };
                self.rotations.push(ArrayRotation {
                    array_name: arr_id.name.as_str().to_owned(),
                    steps,
                    dir,
                });
            }
        }
        walk::walk_call_expression(self, call);
    }
}

struct EditCollector<'src> {
    source: &'src str,
    string_arrays: &'src HashMap<String, Vec<String>>,
    decoders: &'src HashMap<String, StringArrayDecoder>,
    edits: Vec<TextEdit>,
    skip_until: usize,
}

impl<'src> EditCollector<'src> {
    fn new(
        source: &'src str,
        string_arrays: &'src HashMap<String, Vec<String>>,
        decoders: &'src HashMap<String, StringArrayDecoder>,
    ) -> Self {
        Self {
            source,
            string_arrays,
            decoders,
            edits: Vec::new(),
            skip_until: 0,
        }
    }

    fn push_edit(&mut self, span: Span, replacement: String, kind: EditKind) -> bool {
        let start = span.start as usize;
        let end = span.end as usize;
        if start < self.skip_until || end > self.source.len() || start >= end {
            return false;
        }
        let current = safe_slice(self.source, span);
        if current == replacement {
            return false;
        }
        self.edits.push(TextEdit {
            start,
            end,
            replacement,
            kind,
        });
        self.skip_until = end;
        true
    }
}

impl<'a> Visit<'a> for EditCollector<'_> {
    fn visit_expression(&mut self, expr: &Expression<'a>) {
        let span = expr.span();
        if (span.start as usize) < self.skip_until {
            return;
        }

        // 1. Direct string-array lookup: `_arr[0x2]`
        if let Expression::ComputedMemberExpression(comp) = expr {
            if let Expression::Identifier(obj_id) = &comp.object
                && let Some(arr) = self.string_arrays.get(obj_id.name.as_str())
                && let Some(idx) = eval_const_i64(&comp.expression)
                && idx >= 0
                && let Some(val) = arr.get(idx as usize)
                && let Ok(lit) = serde_json::to_string(val)
                && self.push_edit(comp.span, lit, EditKind::StringLookup)
            {
                return;
            }
            // Simplify `obj["prop"]` -> `obj.prop` when safe
            if !comp.optional
                && let Some(ConstValue::Str(prop)) = eval_const_expr(&comp.expression)
                && is_valid_js_identifier(&prop)
                && !matches!(
                    comp.object,
                    Expression::NumericLiteral(_)
                        | Expression::BinaryExpression(_)
                        | Expression::UnaryExpression(_)
                )
            {
                let obj_src = safe_slice(self.source, comp.object.span());
                if !obj_src.is_empty() && !self.string_arrays.contains_key(obj_src) {
                    let replacement = format!("{obj_src}.{prop}");
                    if self.push_edit(comp.span, replacement, EditKind::MemberSimplify) {
                        return;
                    }
                }
            }
        }

        // 2. Decoder function call: `_0xdec(0x102)` (plain or Base64-wrapped)
        if let Expression::CallExpression(call) = expr
            && call.arguments.len() == 1
            && let (Expression::Identifier(callee_id), Some(arg0)) =
                (&call.callee, call.arguments[0].as_expression())
            && let Some(dec) = self.decoders.get(callee_id.name.as_str())
            && let Some(arr) = self.string_arrays.get(&dec.array_name)
            && let Some(raw_idx) = eval_const_i64(arg0)
        {
            let adjusted = raw_idx.saturating_add(dec.offset);
            if adjusted >= 0
                && let Some(raw_val) = arr.get(adjusted as usize)
            {
                let resolved = if dec.wrapper_fn.is_some() {
                    decode_base64_str(raw_val)
                } else {
                    Some(raw_val.clone())
                };
                if let Some(decoded) = resolved
                    && let Ok(lit) = serde_json::to_string(&decoded)
                    && self.push_edit(call.span, lit, EditKind::StringLookup)
                {
                    return;
                }
            }
        }

        // 3. Constant folding on binary/unary/parenthesized expressions
        let foldable = matches!(
            expr,
            Expression::BinaryExpression(_)
                | Expression::UnaryExpression(_)
                | Expression::ParenthesizedExpression(_)
        );
        if foldable {
            // Avoid rewriting bare `-5` negative numeric literals endlessly.
            let is_simple_neg_literal = matches!(
                expr,
                Expression::UnaryExpression(u)
                    if u.operator.as_str() == "-"
                        && matches!(u.argument, Expression::NumericLiteral(_))
            );
            if !is_simple_neg_literal
                && let Some(val) = eval_const_expr(expr)
                && let Some(lit) = val.to_js_literal()
                && self.push_edit(span, lit, EditKind::ConstantFold)
            {
                return;
            }
        }

        // 4. Normalize hex/unicode escaped string literals (`"\x61"` -> `"a"`)
        if let Expression::StringLiteral(s) = expr
            && let Some(val_str) = s.value.as_str()
        {
            let raw = safe_slice(self.source, s.span);
            if (raw.contains("\\x") || raw.contains("\\u"))
                && val_str.len() <= MAX_FOLDED_STRING_LEN
                && let Ok(normalized) = serde_json::to_string(val_str)
                && self.push_edit(s.span, normalized, EditKind::ConstantFold)
            {
                return;
            }
        }

        walk::walk_expression(self, expr);
    }

    fn visit_computed_member_expression(&mut self, comp: &ComputedMemberExpression<'a>) {
        walk::walk_computed_member_expression(self, comp);
    }
}

fn is_js_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '$'
}

fn needs_token_separator(left: Option<char>, right: Option<char>) -> bool {
    match (left, right) {
        (Some(l), Some(r)) if is_js_word_char(l) && is_js_word_char(r) => true,
        (Some('+'), Some('+')) | (Some('-'), Some('-')) => true,
        _ => false,
    }
}

fn apply_edits(source: &str, mut edits: Vec<TextEdit>) -> Option<String> {
    edits.sort_by_key(|e| e.start);
    // Reject any overlapping edits fail-closed.
    let mut prev_end = 0usize;
    for edit in &edits {
        if edit.start < prev_end || edit.end > source.len() {
            return None;
        }
        if !source.is_char_boundary(edit.start) || !source.is_char_boundary(edit.end) {
            return None;
        }
        prev_end = edit.end;
    }

    let mut out = String::with_capacity(source.len());
    let mut cursor = 0usize;
    for (idx, edit) in edits.iter().enumerate() {
        out.push_str(&source[cursor..edit.start]);
        let prev_char = out.chars().next_back();
        let rep_first = edit.replacement.chars().next();
        if needs_token_separator(prev_char, rep_first) {
            out.push(' ');
        }
        out.push_str(&edit.replacement);
        let next_is_adjacent_edit = edits
            .get(idx + 1)
            .is_some_and(|next| next.start == edit.end);
        if !next_is_adjacent_edit {
            let rep_last = out.chars().next_back();
            let next_char = source[edit.end..].chars().next();
            if needs_token_separator(rep_last, next_char) {
                out.push(' ');
            }
        }
        cursor = edit.end;
    }
    out.push_str(&source[cursor..]);
    Some(out)
}

fn run_single_pass(
    current: &str,
    program: &Program<'_>,
    stats: &mut TransformStats,
    seen_arrays: &mut HashSet<String>,
) -> Option<String> {
    let mut analyzer = StringArrayAnalyzer::new(current);
    analyzer.visit_program(program);

    // Filter out any string array or decoder that was reassigned elsewhere.
    analyzer
        .string_arrays
        .retain(|name, _| !analyzer.reassigned.contains(name));
    analyzer.decoders.retain(|name, dec| {
        !analyzer.reassigned.contains(name)
            && dec
                .wrapper_fn
                .as_deref()
                .is_none_or(|w| analyzer.base64_helpers.contains(w))
    });

    // Apply detected static array rotations (`push(shift())` / `unshift(pop())`).
    for rot in &analyzer.rotations {
        if let Some(arr) = analyzer.string_arrays.get_mut(&rot.array_name)
            && !arr.is_empty()
        {
            let shift = rot.steps % arr.len();
            match rot.dir {
                RotationDir::Left => arr.rotate_left(shift),
                RotationDir::Right => arr.rotate_right(shift),
            }
        }
    }

    for name in analyzer.string_arrays.keys() {
        seen_arrays.insert(name.clone());
    }

    let mut collector = EditCollector::new(current, &analyzer.string_arrays, &analyzer.decoders);
    collector.visit_program(program);

    if collector.edits.is_empty() {
        return None;
    }

    let mut folded = 0usize;
    let mut lookups = 0usize;
    let mut members = 0usize;
    for edit in &collector.edits {
        match edit.kind {
            EditKind::ConstantFold => folded += 1,
            EditKind::StringLookup => lookups += 1,
            EditKind::MemberSimplify => members += 1,
        }
    }

    let candidate = apply_edits(current, collector.edits)?;

    // Fail-closed syntax validation on the rewritten code before committing this pass.
    let alloc = Allocator::default();
    let check = parse_js_auto(&alloc, &candidate);
    if !check.diagnostics.is_empty() {
        return None;
    }

    stats.constants_folded += folded;
    stats.string_lookups_replaced += lookups;
    stats.member_accesses_simplified += members;
    Some(candidate)
}

/// Runs non-destructive fixed-point deobfuscation passes on `original`,
/// returning `(deobfuscated_source, stats)`. Never mutates `original`.
pub fn run_deobfuscation_passes(
    original: &str,
    max_passes: usize,
) -> (String, TransformStats) {
    let mut current = original.to_owned();
    let mut stats = TransformStats::default();
    let mut seen_arrays = HashSet::new();

    for _ in 0..max_passes.max(1) {
        let allocator = Allocator::default();
        let parsed = parse_js_auto(&allocator, &current);
        if !parsed.diagnostics.is_empty() {
            break;
        }
        stats.passes_run += 1;
        match run_single_pass(&current, &parsed.program, &mut stats, &mut seen_arrays) {
            Some(next) if next != current => current = next,
            _ => break,
        }
    }

    stats.string_arrays_decoded = seen_arrays.len();
    (current, stats)
}
