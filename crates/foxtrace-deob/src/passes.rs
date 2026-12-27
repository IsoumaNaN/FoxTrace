use std::collections::{HashMap, HashSet};

use oxc_allocator::Allocator;
use oxc_ast::ast::{
    ArrowFunctionBody, ArrowFunctionExpression, AssignmentExpression, BinaryExpression,
    CallExpression, ComputedMemberExpression, DoWhileStatement, Expression, ForStatement,
    ForStatementInit, Function, IfStatement, LogicalExpression, Program, SimpleAssignmentTarget,
    Statement, StringLiteral, SwitchStatement, TryStatement, UnaryExpression, UpdateExpression,
    VariableDeclarator, WhileStatement,
};
use oxc_ast_visit::{Visit, walk};
use oxc_semantic::{ScopeId, Scoping, SemanticBuilder, SymbolId};
use oxc_span::{GetSpan, Span};
use oxc_syntax::scope::ScopeFlags;

use crate::facts::{
    analyze_functions_and_self_reflection, resolve_ident_symbol, resolve_simple_target_symbol,
    safe_slice,
};
use crate::hermetic_eval::{HermeticEngine, JsPrimitive};
use crate::parse_js_auto;
use crate::types::{DeobOptions, MonomorphicCallSiteFact, TransformStats};

const MAX_FOLDED_STRING_LEN: usize = 64 * 1024;
const MAX_ROTATE_STEPS: usize = 10_000;
const MAX_BYTE_TABLE_LEN: usize = 262_144;
const STD_BASE64_ALPHABET: &str =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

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
    HermeticCall,
    RuntimeCall,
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
struct StringTransformSpec {
    base64_alphabet: Option<String>,
    xor_key: Option<u8>,
}

#[derive(Debug, Clone)]
struct StringArrayDecoder {
    array_name: String,
    offset: i64,
    /// Ordered innermost-first (e.g. `_xor(_b64(_arr[i]))` -> `["_b64", "_xor"]`).
    wrapper_fns: Vec<String>,
    inline_transform: Option<StringTransformSpec>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ByteSliceMode {
    /// 2 args: `(offset, len)`
    OffsetLen,
    /// 2 args: `(len, offset)`
    LenOffset,
    /// 2 args: `(start, end)`
    StartEnd,
    /// 1 arg `(offset)` (or 2 args `(offset, key)` when paired with `ParamKey`)
    LengthPrefixed { len_xor: u8 },
    /// 1 arg `(offset)` (or 2 args `(offset, key)` when paired with `ParamKey`)
    NullTerminated { check_decoded: bool },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RollingUpdate {
    Linear { mul: u8, add: u8 },
    Ciphertext,
    XorCiphertext,
    Plaintext,
    XorPlaintext,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ByteXorMode {
    None,
    Const(u8),
    ParamKey,
    AddIndex {
        key: u8,
        sub: bool,
        abs_index: bool,
    },
    XorIndex {
        key: u8,
        abs_index: bool,
    },
    Rolling {
        init: u8,
        update: RollingUpdate,
        update_before_xor: bool,
    },
}

#[derive(Debug, Clone)]
struct ByteTableDecoder {
    table_name: String,
    slice_mode: ByteSliceMode,
    xor_mode: ByteXorMode,
}

fn unwrap_parens<'a>(mut expr: &'a Expression<'a>) -> &'a Expression<'a> {
    while let Expression::ParenthesizedExpression(p) = expr {
        expr = &p.expression;
    }
    expr
}

fn unwrap_byte_mask<'a>(mut expr: &'a Expression<'a>) -> &'a Expression<'a> {
    loop {
        expr = unwrap_parens(expr);
        if let Expression::BinaryExpression(bin) = expr {
            let op = bin.operator.as_str();
            if op == "&" && eval_const_i64(&bin.right) == Some(0xff) {
                expr = &bin.left;
                continue;
            }
            if op == "&" && eval_const_i64(&bin.left) == Some(0xff) {
                expr = &bin.right;
                continue;
            }
            if op == "%" && eval_const_i64(&bin.right) == Some(256) {
                expr = &bin.left;
                continue;
            }
        }
        return expr;
    }
}

fn is_valid_base64_alphabet(candidate: &str) -> Option<String> {
    let bytes = candidate.as_bytes();
    let core = if bytes.len() == 64 {
        bytes
    } else if bytes.len() == 65 && bytes[64] == b'=' && !bytes[..64].contains(&b'=') {
        &bytes[..64]
    } else {
        return None;
    };

    let mut seen = [false; 128];
    for &b in core {
        if !(0x21..=0x7e).contains(&b) {
            return None;
        }
        let idx = usize::from(b);
        if seen[idx] {
            return None;
        }
        seen[idx] = true;
    }
    std::str::from_utf8(core).ok().map(str::to_owned)
}

fn decode_custom_base64_bytes(input: &str, alphabet: &str) -> Option<Vec<u8>> {
    if alphabet.len() != 64 {
        return None;
    }
    let mut lut = [0xffu8; 128];
    for (idx, b) in alphabet.bytes().enumerate() {
        if b >= 128 {
            return None;
        }
        lut[usize::from(b)] = idx as u8;
    }
    if alphabet == STD_BASE64_ALPHABET {
        lut[usize::from(b'-')] = 62;
        lut[usize::from(b'_')] = 63;
    }

    let mut out = Vec::with_capacity((input.len() / 4) * 3);
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for b in input.bytes() {
        if b >= 128 {
            return None;
        }
        let mapped = lut[usize::from(b)];
        if mapped == 0xff {
            if b == b'=' {
                break;
            }
            if b.is_ascii_whitespace() {
                continue;
            }
            return None;
        }
        buf = (buf << 6) | u32::from(mapped);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            if out.len() >= MAX_FOLDED_STRING_LEN {
                return None;
            }
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

fn bytes_to_js_string(bytes: Vec<u8>) -> String {
    match String::from_utf8(bytes) {
        Ok(s) => s,
        Err(err) => err.into_bytes().into_iter().map(char::from).collect(),
    }
}

fn apply_string_transform(raw: &str, spec: &StringTransformSpec) -> Option<String> {
    let mut bytes = if let Some(ref alphabet) = spec.base64_alphabet {
        decode_custom_base64_bytes(raw, alphabet)?
    } else {
        if raw.len() > MAX_FOLDED_STRING_LEN {
            return None;
        }
        let mut out = Vec::with_capacity(raw.len());
        for ch in raw.chars() {
            let byte = u8::try_from(u32::from(ch)).ok()?;
            out.push(byte);
        }
        out
    };
    if let Some(k) = spec.xor_key {
        for b in &mut bytes {
            *b ^= k;
        }
    }
    Some(bytes_to_js_string(bytes))
}

#[derive(Default)]
struct TransformBodyInspector {
    uses_atob: bool,
    alphabets: Vec<String>,
    has_index_lookup: bool,
    has_bit_shift: bool,
    has_text_emit: bool,
    xor_keys: Vec<u8>,
    has_non_const_xor: bool,
    const_vars: HashMap<String, i64>,
}

impl TransformBodyInspector {
    fn into_spec(self) -> Option<StringTransformSpec> {
        // Fail closed if dynamic/multi-key XOR appears in the helper body.
        if self.has_non_const_xor {
            return None;
        }

        let mut unique_alphabets: Vec<String> = Vec::new();
        for alpha in self.alphabets {
            if !unique_alphabets.contains(&alpha) {
                unique_alphabets.push(alpha);
            }
        }

        let base64_alphabet = if unique_alphabets.len() == 1
            && (self.uses_atob || (self.has_index_lookup && self.has_bit_shift))
        {
            unique_alphabets.into_iter().next()
        } else if self.uses_atob {
            Some(STD_BASE64_ALPHABET.to_owned())
        } else {
            None
        };

        let mut unique_keys: Vec<u8> = Vec::new();
        for k in self.xor_keys {
            if !unique_keys.contains(&k) {
                unique_keys.push(k);
            }
        }
        let xor_key = if unique_keys.len() == 1 && self.has_text_emit {
            Some(unique_keys[0])
        } else if unique_keys.len() > 1 {
            // Multiple distinct XOR constants in the same helper -> fail closed.
            return None;
        } else {
            None
        };

        if base64_alphabet.is_none() && xor_key.is_none() {
            return None;
        }
        Some(StringTransformSpec {
            base64_alphabet,
            xor_key,
        })
    }
}

impl<'a> Visit<'a> for TransformBodyInspector {
    fn visit_variable_declarator(&mut self, decl: &VariableDeclarator<'a>) {
        if let (Some(id), Some(init)) = (decl.id.get_binding_identifier(), decl.init.as_ref())
            && let Some(val) = eval_const_i64(init)
        {
            self.const_vars.insert(id.name.as_str().to_owned(), val);
        }
        walk::walk_variable_declarator(self, decl);
    }

    fn visit_assignment_expression(&mut self, assign: &AssignmentExpression<'a>) {
        if let Some(name) = assign
            .left
            .as_simple_assignment_target()
            .and_then(SimpleAssignmentTarget::get_identifier_name)
        {
            self.const_vars.remove(name);
        }
        walk::walk_assignment_expression(self, assign);
    }

    fn visit_update_expression(&mut self, upd: &oxc_ast::ast::UpdateExpression<'a>) {
        if let Some(name) = upd.argument.get_identifier_name() {
            self.const_vars.remove(name);
        }
        walk::walk_update_expression(self, upd);
    }

    fn visit_string_literal(&mut self, lit: &StringLiteral<'a>) {
        if let Some(val) = lit.value.as_str()
            && let Some(alpha) = is_valid_base64_alphabet(val)
        {
            self.alphabets.push(alpha);
        }
        walk::walk_string_literal(self, lit);
    }

    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        match unwrap_parens(&call.callee) {
            Expression::Identifier(id) if id.name.as_str() == "atob" => {
                self.uses_atob = true;
                self.has_text_emit = true;
            }
            Expression::StaticMemberExpression(mem) => {
                match mem.property.name.as_str() {
                    "atob" => {
                        self.uses_atob = true;
                        self.has_text_emit = true;
                    }
                    "indexOf" | "charCodeAt" => {
                        self.has_index_lookup = true;
                    }
                    "fromCharCode" | "fromCodePoint" => {
                        self.has_text_emit = true;
                    }
                    "decode" => {
                        self.has_text_emit = true;
                    }
                    _ => {}
                }
            }
            _ => {}
        }
        walk::walk_call_expression(self, call);
    }

    fn visit_computed_member_expression(&mut self, comp: &ComputedMemberExpression<'a>) {
        self.has_index_lookup = true;
        walk::walk_computed_member_expression(self, comp);
    }

    fn visit_binary_expression(&mut self, bin: &BinaryExpression<'a>) {
        match bin.operator.as_str() {
            "<<" | ">>" | ">>>" => {
                self.has_bit_shift = true;
            }
            "^" => {
                let lhs_const = extract_const_or_var(&bin.left, &self.const_vars);
                let rhs_const = extract_const_or_var(&bin.right, &self.const_vars);
                match (lhs_const, rhs_const) {
                    (Some(_), Some(_)) => {}
                    (Some(k), None) | (None, Some(k)) if (1..=255).contains(&k) => {
                        self.xor_keys.push(k as u8);
                    }
                    _ => {
                        self.has_non_const_xor = true;
                    }
                }
            }
            _ => {}
        }
        walk::walk_binary_expression(self, bin);
    }
}

fn extract_transform_spec_from_stmts(stmts: &[Statement<'_>]) -> Option<StringTransformSpec> {
    let mut inspector = TransformBodyInspector::default();
    for stmt in stmts {
        inspector.visit_statement(stmt);
    }
    inspector.into_spec()
}

fn extract_transform_spec_from_expr(expr: &Expression<'_>) -> Option<StringTransformSpec> {
    let mut inspector = TransformBodyInspector::default();
    inspector.visit_expression(expr);
    inspector.into_spec()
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
            Expression::NumericLiteral(n) => {
                Some(ConstValue::Bool(n.value == 0.0 || n.value.is_nan()))
            }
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
            ConstValue::Num(n) if n.is_finite() => {
                Some(ConstValue::Num((!(n as i64 as i32)) as f64))
            }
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
            Some(ConstValue::Num(
                ((a as i64 as i32).wrapping_shl(shift)) as f64,
            ))
        }
        (ConstValue::Num(a), ConstValue::Num(c), ">>") if a.is_finite() && c.is_finite() => {
            let shift = (c as i64 as u32) & 0x1f;
            Some(ConstValue::Num(
                ((a as i64 as i32).wrapping_shr(shift)) as f64,
            ))
        }
        (ConstValue::Num(a), ConstValue::Num(c), ">>>") if a.is_finite() && c.is_finite() => {
            let shift = (c as i64 as u32) & 0x1f;
            Some(ConstValue::Num(
                ((a as i64 as u32).wrapping_shr(shift)) as f64,
            ))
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

fn is_ident(expr: &Expression<'_>, name: &str) -> bool {
    matches!(unwrap_parens(expr), Expression::Identifier(id) if id.name.as_str() == name)
}

fn ident_name<'a>(expr: &'a Expression<'a>) -> Option<&'a str> {
    match unwrap_parens(expr) {
        Expression::Identifier(id) => Some(id.name.as_str()),
        _ => None,
    }
}

fn extract_const_or_var(expr: &Expression<'_>, const_vars: &HashMap<String, i64>) -> Option<i64> {
    if let Some(v) = eval_const_i64(expr) {
        return Some(v);
    }
    if let Some(name) = ident_name(expr) {
        return const_vars.get(name).copied();
    }
    None
}

fn extract_for_step(update: &Expression<'_>, var_name: &str) -> Option<i64> {
    match unwrap_parens(update) {
        Expression::UpdateExpression(u)
            if u.argument.get_identifier_name() == Some(var_name) =>
        {
            match u.operator.as_str() {
                "++" => Some(1),
                "--" => Some(-1),
                _ => None,
            }
        }
        Expression::AssignmentExpression(a)
            if a.left
                .as_simple_assignment_target()
                .and_then(SimpleAssignmentTarget::get_identifier_name)
                == Some(var_name) =>
        {
            match a.operator.as_str() {
                "+=" => eval_const_i64(&a.right).filter(|&k| k != 0),
                "-=" => eval_const_i64(&a.right)
                    .filter(|&k| k != 0)
                    .and_then(i64::checked_neg),
                "=" => extract_param_offset(&a.right, var_name).filter(|&k| k != 0),
                _ => None,
            }
        }
        _ => None,
    }
}

fn extract_for_loop_iterations(stmt: &ForStatement<'_>) -> Option<usize> {
    let init = stmt.init.as_ref()?;
    let (var_name, start) = match init {
        ForStatementInit::VariableDeclaration(vdecl) if vdecl.declarations.len() == 1 => {
            let decl = &vdecl.declarations[0];
            let id = decl.id.get_binding_identifier()?;
            let init_expr = decl.init.as_ref()?;
            (id.name.as_str(), eval_const_i64(init_expr)?)
        }
        other => {
            let Expression::AssignmentExpression(a) = unwrap_parens(other.as_expression()?) else {
                return None;
            };
            if a.operator.as_str() != "=" {
                return None;
            }
            let name = a
                .left
                .as_simple_assignment_target()
                .and_then(SimpleAssignmentTarget::get_identifier_name)?;
            (name, eval_const_i64(&a.right)?)
        }
    };

    let step = extract_for_step(stmt.update.as_ref()?, var_name)?;
    let Expression::BinaryExpression(test) = unwrap_parens(stmt.test.as_ref()?) else {
        return None;
    };

    let (op, bound) = if is_ident(&test.left, var_name) {
        (test.operator.as_str(), eval_const_i64(&test.right)?)
    } else if is_ident(&test.right, var_name) {
        let flipped = match test.operator.as_str() {
            "<" => ">",
            "<=" => ">=",
            ">" => "<",
            ">=" => "<=",
            "!=" => "!=",
            "!==" => "!==",
            _ => return None,
        };
        (flipped, eval_const_i64(&test.left)?)
    } else {
        return None;
    };

    let iters_i64 = if step > 0 {
        match op {
            "<" => {
                if bound <= start {
                    0
                } else {
                    let span = bound.checked_sub(start)?.checked_sub(1)?;
                    span.checked_div(step)?.checked_add(1)?
                }
            }
            "<=" => {
                if bound < start {
                    0
                } else {
                    let span = bound.checked_sub(start)?;
                    span.checked_div(step)?.checked_add(1)?
                }
            }
            "!=" | "!==" if step == 1 && bound >= start => bound.checked_sub(start)?,
            _ => return None,
        }
    } else {
        let dec = step.checked_neg()?;
        match op {
            ">" => {
                if start <= bound {
                    0
                } else {
                    let span = start.checked_sub(bound)?.checked_sub(1)?;
                    span.checked_div(dec)?.checked_add(1)?
                }
            }
            ">=" => {
                if start < bound {
                    0
                } else {
                    let span = start.checked_sub(bound)?;
                    span.checked_div(dec)?.checked_add(1)?
                }
            }
            "!=" | "!==" if dec == 1 && start >= bound => start.checked_sub(bound)?,
            _ => return None,
        }
    };

    let iters = usize::try_from(iters_i64).ok()?;
    if (1..=MAX_ROTATE_STEPS).contains(&iters) {
        Some(iters)
    } else {
        None
    }
}

fn extract_single_rotation_call(stmt: &Statement<'_>) -> Option<(String, RotationDir)> {
    let expr_stmt = match stmt {
        Statement::ExpressionStatement(es) => es,
        Statement::BlockStatement(block) if block.body.len() == 1 => {
            if let Statement::ExpressionStatement(es) = &block.body[0] {
                es
            } else {
                return None;
            }
        }
        _ => return None,
    };

    let Expression::CallExpression(outer_call) = unwrap_parens(&expr_stmt.expression) else {
        return None;
    };
    if outer_call.arguments.len() != 1 {
        return None;
    }
    let Expression::StaticMemberExpression(outer_mem) = unwrap_parens(&outer_call.callee) else {
        return None;
    };
    let outer_obj = ident_name(&outer_mem.object)?;
    let (expected_inner, dir) = match outer_mem.property.name.as_str() {
        "push" => ("shift", RotationDir::Left),
        "unshift" => ("pop", RotationDir::Right),
        _ => return None,
    };

    let inner_arg = outer_call.arguments[0].as_expression()?;
    let Expression::CallExpression(inner_call) = unwrap_parens(inner_arg) else {
        return None;
    };
    if !inner_call.arguments.is_empty() {
        return None;
    }
    let Expression::StaticMemberExpression(inner_mem) = unwrap_parens(&inner_call.callee) else {
        return None;
    };
    if inner_mem.property.name.as_str() != expected_inner {
        return None;
    }
    let inner_obj = ident_name(&inner_mem.object)?;
    if outer_obj != inner_obj {
        return None;
    }
    Some((outer_obj.to_owned(), dir))
}

fn extract_u8_array(arr: &oxc_ast::ast::ArrayExpression<'_>) -> Option<Vec<u8>> {
    if arr.elements.len() < 2 || arr.elements.len() > MAX_BYTE_TABLE_LEN {
        return None;
    }
    let mut out = Vec::with_capacity(arr.elements.len());
    for elem in &arr.elements {
        let expr = elem.as_expression()?;
        let val = eval_const_i64(expr)?;
        if !(0..=255).contains(&val) {
            return None;
        }
        out.push(val as u8);
    }
    Some(out)
}

fn extract_byte_table(expr: &Expression<'_>) -> Option<Vec<u8>> {
    match unwrap_parens(expr) {
        Expression::ArrayExpression(arr) => extract_u8_array(arr),
        Expression::NewExpression(new_expr) if new_expr.arguments.len() == 1 => {
            let is_u8_ctor = match unwrap_parens(&new_expr.callee) {
                Expression::Identifier(id) => id.name.as_str() == "Uint8Array",
                Expression::StaticMemberExpression(mem) => {
                    mem.property.name.as_str() == "Uint8Array"
                }
                _ => false,
            };
            if !is_u8_ctor {
                return None;
            }
            let Expression::ArrayExpression(arr) =
                unwrap_parens(new_expr.arguments[0].as_expression()?)
            else {
                return None;
            };
            extract_u8_array(arr)
        }
        Expression::CallExpression(call) if call.arguments.len() == 1 => {
            let Expression::StaticMemberExpression(mem) = unwrap_parens(&call.callee) else {
                return None;
            };
            if mem.property.name.as_str() != "from"
                || !matches!(unwrap_parens(&mem.object), Expression::Identifier(id) if id.name.as_str() == "Uint8Array")
            {
                return None;
            }
            let Expression::ArrayExpression(arr) =
                unwrap_parens(call.arguments[0].as_expression()?)
            else {
                return None;
            };
            extract_u8_array(arr)
        }
        _ => None,
    }
}

#[derive(Default)]
struct TextEmitDetector {
    has_from_char_code: bool,
    has_text_decoder: bool,
}

impl<'a> Visit<'a> for TextEmitDetector {
    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        if let Expression::StaticMemberExpression(mem) = unwrap_parens(&call.callee) {
            match mem.property.name.as_str() {
                "fromCharCode" | "fromCodePoint" => self.has_from_char_code = true,
                "decode" => self.has_text_decoder = true,
                _ => {}
            }
        }
        walk::walk_call_expression(self, call);
    }

    fn visit_new_expression(&mut self, expr: &oxc_ast::ast::NewExpression<'a>) {
        let is_td = match unwrap_parens(&expr.callee) {
            Expression::Identifier(id) => id.name.as_str() == "TextDecoder",
            Expression::StaticMemberExpression(mem) => mem.property.name.as_str() == "TextDecoder",
            _ => false,
        };
        if is_td {
            self.has_text_decoder = true;
        }
        walk::walk_new_expression(self, expr);
    }
}

fn check_subarray_text_decoder_expr(
    expr: &Expression<'_>,
    params: &[&str],
    local_aliases: &HashMap<String, String>,
) -> Option<ByteTableDecoder> {
    if params.len() != 2 {
        return None;
    }
    let Expression::CallExpression(call) = unwrap_parens(expr) else {
        return None;
    };
    let Expression::StaticMemberExpression(mem) = unwrap_parens(&call.callee) else {
        return None;
    };
    if mem.property.name.as_str() != "decode" || call.arguments.len() != 1 {
        return None;
    }
    let Expression::CallExpression(slice_call) =
        unwrap_parens(call.arguments[0].as_expression()?)
    else {
        return None;
    };
    let Expression::StaticMemberExpression(slice_mem) = unwrap_parens(&slice_call.callee) else {
        return None;
    };
    if !matches!(slice_mem.property.name.as_str(), "subarray" | "slice")
        || slice_call.arguments.len() != 2
    {
        return None;
    }
    let raw_tbl = ident_name(&slice_mem.object)?;
    let table_name = local_aliases
        .get(raw_tbl)
        .cloned()
        .unwrap_or_else(|| raw_tbl.to_owned());
    let arg0 = slice_call.arguments[0].as_expression()?;
    let arg1 = slice_call.arguments[1].as_expression()?;
    if is_ident(arg0, params[0]) && is_ident(arg1, params[1]) {
        return Some(ByteTableDecoder {
            table_name,
            slice_mode: ByteSliceMode::StartEnd,
            xor_mode: ByteXorMode::None,
        });
    }
    if is_ident(arg0, params[0]) && expr_is_sum_of_idents(arg1, params[0], params[1]) {
        return Some(ByteTableDecoder {
            table_name,
            slice_mode: ByteSliceMode::OffsetLen,
            xor_mode: ByteXorMode::None,
        });
    }
    None
}

fn expr_is_sum_of_idents(expr: &Expression<'_>, a: &str, b: &str) -> bool {
    let Expression::BinaryExpression(bin) = unwrap_parens(expr) else {
        return false;
    };
    if bin.operator.as_str() != "+" {
        return false;
    }
    (is_ident(&bin.left, a) && is_ident(&bin.right, b))
        || (is_ident(&bin.left, b) && is_ident(&bin.right, a))
}

fn expr_is_sum_of_idents_plus_one(expr: &Expression<'_>, a: &str, b: &str) -> bool {
    let Expression::BinaryExpression(bin) = unwrap_parens(expr) else {
        return false;
    };
    if bin.operator.as_str() != "+" {
        return false;
    }
    if (eval_const_i64(&bin.right) == Some(1) && expr_is_sum_of_idents(&bin.left, a, b))
        || (eval_const_i64(&bin.left) == Some(1) && expr_is_sum_of_idents(&bin.right, a, b))
    {
        return true;
    }
    // Also support `(a + 1) + b` or `b + (a + 1)`
    (extract_param_offset(&bin.left, a) == Some(1) && is_ident(&bin.right, b))
        || (extract_param_offset(&bin.right, a) == Some(1) && is_ident(&bin.left, b))
        || (extract_param_offset(&bin.left, b) == Some(1) && is_ident(&bin.right, a))
        || (extract_param_offset(&bin.right, b) == Some(1) && is_ident(&bin.left, a))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IndexPattern {
    Direct,
    Param0Plus,
    Param0PlusOne,
    Param1Plus,
}

fn classify_table_index(
    expr: &Expression<'_>,
    idx_var: &str,
    params: &[&str],
) -> Option<IndexPattern> {
    if is_ident(expr, idx_var) {
        return Some(IndexPattern::Direct);
    }
    if let Some(&p0) = params.first() {
        if expr_is_sum_of_idents(expr, p0, idx_var) {
            return Some(IndexPattern::Param0Plus);
        }
        if expr_is_sum_of_idents_plus_one(expr, p0, idx_var) {
            return Some(IndexPattern::Param0PlusOne);
        }
    }
    if let Some(&p1) = params.get(1)
        && expr_is_sum_of_idents(expr, p1, idx_var)
    {
        return Some(IndexPattern::Param1Plus);
    }
    None
}

fn extract_table_read(
    expr: &Expression<'_>,
    idx_var: &str,
    params: &[&str],
    local_aliases: &HashMap<String, String>,
) -> Option<(String, IndexPattern)> {
    let Expression::ComputedMemberExpression(comp) = unwrap_parens(expr) else {
        return None;
    };
    let raw_obj = ident_name(&comp.object)?;
    let pattern = classify_table_index(&comp.expression, idx_var, params)?;
    let resolved = local_aliases
        .get(raw_obj)
        .cloned()
        .unwrap_or_else(|| raw_obj.to_owned());
    Some((resolved, pattern))
}

fn find_table_read_in_expr(
    expr: &Expression<'_>,
    idx_var: &str,
    params: &[&str],
    local_aliases: &HashMap<String, String>,
) -> Option<(String, IndexPattern)> {
    struct Finder<'a> {
        idx_var: &'a str,
        params: &'a [&'a str],
        local_aliases: &'a HashMap<String, String>,
        found: Option<(String, IndexPattern)>,
    }
    impl<'b> Visit<'b> for Finder<'_> {
        fn visit_assignment_expression(&mut self, assign: &AssignmentExpression<'b>) {
            // Skip assignment LHS (e.g. `buf[i] = T[off + i] ^ k`) so writes are not mistaken for table reads.
            self.visit_expression(&assign.right);
        }

        fn visit_computed_member_expression(&mut self, comp: &ComputedMemberExpression<'b>) {
            if self.found.is_none()
                && let Some(raw_obj) = ident_name(&comp.object)
                && let Some(pat) = classify_table_index(&comp.expression, self.idx_var, self.params)
            {
                let resolved = self
                    .local_aliases
                    .get(raw_obj)
                    .cloned()
                    .unwrap_or_else(|| raw_obj.to_owned());
                self.found = Some((resolved, pat));
                return;
            }
            walk::walk_computed_member_expression(self, comp);
        }
    }
    let mut finder = Finder {
        idx_var,
        params,
        local_aliases,
        found: None,
    };
    finder.visit_expression(expr);
    finder.found
}

fn is_raw_byte_expr(
    expr: &Expression<'_>,
    table_name: &str,
    raw_var: Option<&str>,
    idx_var: &str,
    params: &[&str],
    local_aliases: &HashMap<String, String>,
) -> bool {
    let inner = unwrap_byte_mask(expr);
    if let Some(rv) = raw_var
        && is_ident(inner, rv)
    {
        return true;
    }
    if let Some((t, _)) = extract_table_read(inner, idx_var, params, local_aliases) {
        return t == table_name;
    }
    false
}

fn expr_is_idx_or_rel_idx(expr: &Expression<'_>, idx_var: &str, p0: &str) -> Option<bool> {
    let inner = unwrap_parens(expr);
    if is_ident(inner, idx_var) {
        return Some(true);
    }
    if let Expression::BinaryExpression(bin) = inner
        && bin.operator.as_str() == "-"
        && is_ident(&bin.left, idx_var)
        && is_ident(&bin.right, p0)
    {
        return Some(false);
    }
    None
}

fn parse_rolling_update_expr(
    rhs: &Expression<'_>,
    k_var: &str,
    raw_var: Option<&str>,
    plain_var: Option<&str>,
    const_vars: &HashMap<String, i64>,
) -> Option<RollingUpdate> {
    let inner = unwrap_byte_mask(rhs);
    if let Some(rv) = raw_var
        && is_ident(inner, rv)
    {
        return Some(RollingUpdate::Ciphertext);
    }
    if let Some(pv) = plain_var
        && is_ident(inner, pv)
    {
        return Some(RollingUpdate::Plaintext);
    }
    let Expression::BinaryExpression(bin) = inner else {
        return None;
    };
    match bin.operator.as_str() {
        "+" => {
            // `k + C`, `C + k`, or `(k * M) + C`
            if is_ident(&bin.left, k_var)
                && let Some(c) = extract_const_or_var(&bin.right, const_vars)
            {
                return Some(RollingUpdate::Linear {
                    mul: 1,
                    add: (c & 0xff) as u8,
                });
            }
            if is_ident(&bin.right, k_var)
                && let Some(c) = extract_const_or_var(&bin.left, const_vars)
            {
                return Some(RollingUpdate::Linear {
                    mul: 1,
                    add: (c & 0xff) as u8,
                });
            }
            if let Some(c) = extract_const_or_var(&bin.right, const_vars)
                && let Some(mul) = extract_mul_k(&bin.left, k_var, const_vars)
            {
                return Some(RollingUpdate::Linear {
                    mul,
                    add: (c & 0xff) as u8,
                });
            }
            if let Some(c) = extract_const_or_var(&bin.left, const_vars)
                && let Some(mul) = extract_mul_k(&bin.right, k_var, const_vars)
            {
                return Some(RollingUpdate::Linear {
                    mul,
                    add: (c & 0xff) as u8,
                });
            }
            None
        }
        "-" => {
            if is_ident(&bin.left, k_var)
                && let Some(c) = extract_const_or_var(&bin.right, const_vars)
            {
                return Some(RollingUpdate::Linear {
                    mul: 1,
                    add: (c.wrapping_neg() & 0xff) as u8,
                });
            }
            None
        }
        "^" => {
            let other = if is_ident(&bin.left, k_var) {
                unwrap_byte_mask(&bin.right)
            } else if is_ident(&bin.right, k_var) {
                unwrap_byte_mask(&bin.left)
            } else {
                return None;
            };
            if let Some(rv) = raw_var
                && is_ident(other, rv)
            {
                return Some(RollingUpdate::XorCiphertext);
            }
            if let Some(pv) = plain_var
                && is_ident(other, pv)
            {
                return Some(RollingUpdate::XorPlaintext);
            }
            None
        }
        _ => None,
    }
}

fn extract_mul_k(
    expr: &Expression<'_>,
    k_var: &str,
    const_vars: &HashMap<String, i64>,
) -> Option<u8> {
    let Expression::BinaryExpression(bin) = unwrap_parens(expr) else {
        return None;
    };
    if bin.operator.as_str() != "*" {
        return None;
    }
    if is_ident(&bin.left, k_var) {
        return extract_const_or_var(&bin.right, const_vars).map(|m| (m & 0xff) as u8);
    }
    if is_ident(&bin.right, k_var) {
        return extract_const_or_var(&bin.left, const_vars).map(|m| (m & 0xff) as u8);
    }
    None
}

#[derive(Debug, Clone)]
struct LoopXorScan<'a> {
    xor_stmt_idx: usize,
    mask_expr: &'a Expression<'a>,
    plain_var: Option<String>,
}

fn find_raw_xor_in_expr<'a>(
    expr: &'a Expression<'a>,
    ctx: &RawByteContext<'_>,
) -> Option<&'a Expression<'a>> {
    match expr {
        Expression::ParenthesizedExpression(p) => find_raw_xor_in_expr(&p.expression, ctx),
        Expression::UnaryExpression(u) => find_raw_xor_in_expr(&u.argument, ctx),
        Expression::BinaryExpression(bin) => {
            if bin.operator.as_str() == "^" {
                let left_is_raw = is_raw_byte_expr(
                    &bin.left,
                    ctx.table_name,
                    ctx.raw_var,
                    ctx.idx_var,
                    ctx.params,
                    ctx.local_aliases,
                );
                let right_is_raw = is_raw_byte_expr(
                    &bin.right,
                    ctx.table_name,
                    ctx.raw_var,
                    ctx.idx_var,
                    ctx.params,
                    ctx.local_aliases,
                );
                if left_is_raw && !right_is_raw {
                    return Some(&bin.right);
                }
                if right_is_raw && !left_is_raw {
                    return Some(&bin.left);
                }
            }
            find_raw_xor_in_expr(&bin.left, ctx).or_else(|| find_raw_xor_in_expr(&bin.right, ctx))
        }
        Expression::AssignmentExpression(assign) => find_raw_xor_in_expr(&assign.right, ctx),
        Expression::CallExpression(call) => {
            for arg in &call.arguments {
                if let Some(arg_expr) = arg.as_expression()
                    && let Some(found) = find_raw_xor_in_expr(arg_expr, ctx)
                {
                    return Some(found);
                }
            }
            None
        }
        Expression::ConditionalExpression(cond) => find_raw_xor_in_expr(&cond.consequent, ctx)
            .or_else(|| find_raw_xor_in_expr(&cond.alternate, ctx)),
        Expression::SequenceExpression(seq) => seq
            .expressions
            .iter()
            .find_map(|e| find_raw_xor_in_expr(e, ctx)),
        _ => None,
    }
}

struct RawByteContext<'a> {
    table_name: &'a str,
    raw_var: Option<&'a str>,
    idx_var: &'a str,
    params: &'a [&'a str],
    local_aliases: &'a HashMap<String, String>,
}

fn find_k_updates_in_body(
    body_stmts: &[Statement<'_>],
    k_var: &str,
    raw_var: Option<&str>,
    plain_var: Option<&str>,
    const_vars: &HashMap<String, i64>,
) -> Option<Vec<(usize, RollingUpdate)>> {
    let mut updates = Vec::new();
    for (stmt_idx, stmt) in body_stmts.iter().enumerate() {
        let Statement::ExpressionStatement(es) = stmt else {
            continue;
        };
        match unwrap_parens(&es.expression) {
            Expression::UpdateExpression(u)
                if u.argument.get_identifier_name() == Some(k_var) =>
            {
                let upd = match u.operator.as_str() {
                    "++" => RollingUpdate::Linear { mul: 1, add: 1 },
                    "--" => RollingUpdate::Linear { mul: 1, add: 255 },
                    _ => return None,
                };
                updates.push((stmt_idx, upd));
            }
            Expression::AssignmentExpression(a)
                if a.left
                    .as_simple_assignment_target()
                    .and_then(SimpleAssignmentTarget::get_identifier_name)
                    == Some(k_var) =>
            {
                let upd = match a.operator.as_str() {
                    "=" => parse_rolling_update_expr(
                        &a.right, k_var, raw_var, plain_var, const_vars,
                    )?,
                    "+=" => {
                        let c = extract_const_or_var(&a.right, const_vars)?;
                        RollingUpdate::Linear {
                            mul: 1,
                            add: (c & 0xff) as u8,
                        }
                    }
                    "-=" => {
                        let c = extract_const_or_var(&a.right, const_vars)?;
                        RollingUpdate::Linear {
                            mul: 1,
                            add: (c.wrapping_neg() & 0xff) as u8,
                        }
                    }
                    "^=" => {
                        let other = unwrap_byte_mask(&a.right);
                        if raw_var.is_some_and(|rv| is_ident(other, rv)) {
                            RollingUpdate::XorCiphertext
                        } else if plain_var.is_some_and(|pv| is_ident(other, pv)) {
                            RollingUpdate::XorPlaintext
                        } else {
                            return None;
                        }
                    }
                    _ => return None,
                };
                updates.push((stmt_idx, upd));
            }
            _ => {}
        }
    }
    Some(updates)
}

fn stmt_mentions_ident_write(stmt: &Statement<'_>, name: &str) -> bool {
    struct WriteFinder<'a> {
        name: &'a str,
        found: bool,
    }
    impl<'a> Visit<'a> for WriteFinder<'_> {
        fn visit_assignment_expression(&mut self, assign: &AssignmentExpression<'a>) {
            if assign
                .left
                .as_simple_assignment_target()
                .and_then(SimpleAssignmentTarget::get_identifier_name)
                == Some(self.name)
            {
                self.found = true;
            }
            walk::walk_assignment_expression(self, assign);
        }
        fn visit_update_expression(&mut self, upd: &oxc_ast::ast::UpdateExpression<'a>) {
            if upd.argument.get_identifier_name() == Some(self.name) {
                self.found = true;
            }
            walk::walk_update_expression(self, upd);
        }
    }
    let mut finder = WriteFinder { name, found: false };
    finder.visit_statement(stmt);
    finder.found
}

struct ByteLoopInputs<'a> {
    params: &'a [&'a str],
    idx_var: &'a str,
    abs_index: bool,
    slice_mode: ByteSliceMode,
    table_name: String,
    body_stmts: &'a [Statement<'a>],
    const_vars: &'a HashMap<String, i64>,
    local_aliases: &'a HashMap<String, String>,
}

fn analyze_byte_loop_xor(inputs: &ByteLoopInputs<'_>) -> Option<ByteTableDecoder> {
    let mut raw_var: Option<String> = None;
    for stmt in inputs.body_stmts {
        if let Statement::VariableDeclaration(vdecl) = stmt {
            for decl in &vdecl.declarations {
                if let (Some(id), Some(init)) =
                    (decl.id.get_binding_identifier(), decl.init.as_ref())
                    && let Some((t, _)) =
                        extract_table_read(init, inputs.idx_var, inputs.params, inputs.local_aliases)
                    && t == inputs.table_name
                {
                    raw_var = Some(id.name.as_str().to_owned());
                }
            }
        }
    }

    let raw_ctx = RawByteContext {
        table_name: &inputs.table_name,
        raw_var: raw_var.as_deref(),
        idx_var: inputs.idx_var,
        params: inputs.params,
        local_aliases: inputs.local_aliases,
    };

    let mut xor_scan: Option<LoopXorScan<'_>> = None;
    for (stmt_idx, stmt) in inputs.body_stmts.iter().enumerate() {
        match stmt {
            Statement::VariableDeclaration(vdecl) => {
                for decl in &vdecl.declarations {
                    if let (Some(id), Some(init)) =
                        (decl.id.get_binding_identifier(), decl.init.as_ref())
                        && let Some(mask) = find_raw_xor_in_expr(init, &raw_ctx)
                    {
                        xor_scan = Some(LoopXorScan {
                            xor_stmt_idx: stmt_idx,
                            mask_expr: mask,
                            plain_var: Some(id.name.as_str().to_owned()),
                        });
                        break;
                    }
                }
            }
            Statement::ExpressionStatement(es) => {
                if let Some(mask) = find_raw_xor_in_expr(&es.expression, &raw_ctx) {
                    xor_scan = Some(LoopXorScan {
                        xor_stmt_idx: stmt_idx,
                        mask_expr: mask,
                        plain_var: None,
                    });
                }
            }
            _ => {}
        }
        if xor_scan.is_some() {
            break;
        }
    }

    let Some(scan) = xor_scan else {
        // No XOR on raw byte: only accept ByteXorMode::None if no non-XOR arithmetic
        // transforms the raw byte inside the loop body.
        let direct_emit = inputs.body_stmts.iter().any(|stmt| {
            let Statement::ExpressionStatement(es) = stmt else {
                return false;
            };
            match unwrap_parens(&es.expression) {
                Expression::AssignmentExpression(a) => {
                    if is_raw_byte_expr(
                        &a.right,
                        &inputs.table_name,
                        raw_var.as_deref(),
                        inputs.idx_var,
                        inputs.params,
                        inputs.local_aliases,
                    ) {
                        return true;
                    }
                    if let Expression::CallExpression(call) = unwrap_parens(&a.right)
                        && let Expression::StaticMemberExpression(mem) = unwrap_parens(&call.callee)
                        && matches!(
                            mem.property.name.as_str(),
                            "fromCharCode" | "fromCodePoint"
                        )
                        && call.arguments.len() == 1
                        && let Some(arg0) = call.arguments[0].as_expression()
                    {
                        return is_raw_byte_expr(
                            arg0,
                            &inputs.table_name,
                            raw_var.as_deref(),
                            inputs.idx_var,
                            inputs.params,
                            inputs.local_aliases,
                        );
                    }
                    false
                }
                Expression::CallExpression(call) => {
                    if let Expression::StaticMemberExpression(mem) = unwrap_parens(&call.callee)
                        && mem.property.name.as_str() == "push"
                        && call.arguments.len() == 1
                        && let Some(arg0) = call.arguments[0].as_expression()
                    {
                        return is_raw_byte_expr(
                            arg0,
                            &inputs.table_name,
                            raw_var.as_deref(),
                            inputs.idx_var,
                            inputs.params,
                            inputs.local_aliases,
                        );
                    }
                    false
                }
                _ => false,
            }
        });
        if direct_emit {
            return Some(ByteTableDecoder {
                table_name: inputs.table_name.clone(),
                slice_mode: inputs.slice_mode,
                xor_mode: ByteXorMode::None,
            });
        }
        return None;
    };

    let mut mask = unwrap_byte_mask(scan.mask_expr);
    if let Some(local_name) = ident_name(mask) {
        for stmt in &inputs.body_stmts[..scan.xor_stmt_idx] {
            if let Statement::VariableDeclaration(vdecl) = stmt {
                for decl in &vdecl.declarations {
                    if let (Some(id), Some(init)) =
                        (decl.id.get_binding_identifier(), decl.init.as_ref())
                        && id.name.as_str() == local_name
                    {
                        mask = unwrap_byte_mask(init);
                    }
                }
            }
        }
    }

    // 1. Constant literal XOR mask (`T[off + i] ^ 0x5a`)
    if let Some(k) = eval_const_i64(mask)
        && (0..=255).contains(&k)
    {
        return Some(ByteTableDecoder {
            table_name: inputs.table_name.clone(),
            slice_mode: inputs.slice_mode,
            xor_mode: ByteXorMode::Const(k as u8),
        });
    }

    // 2. Index-dependent XOR mask (`(K + i) & 0xff`, `(i + K)`, `(K - i)`, `(K ^ i)`)
    if let Expression::BinaryExpression(bin) = mask {
        let p0 = inputs.params[0];
        let op = bin.operator.as_str();
        if matches!(op, "+" | "-" | "^") {
            let left_const = extract_const_or_var(&bin.left, inputs.const_vars);
            let right_const = extract_const_or_var(&bin.right, inputs.const_vars);
            let left_idx = expr_is_idx_or_rel_idx(&bin.left, inputs.idx_var, p0);
            let right_idx = expr_is_idx_or_rel_idx(&bin.right, inputs.idx_var, p0);

            if let (Some(k), Some(uses_raw_idx)) = (left_const, right_idx) {
                let abs = uses_raw_idx && inputs.abs_index;
                let xor_mode = match op {
                    "+" => ByteXorMode::AddIndex {
                        key: (k & 0xff) as u8,
                        sub: false,
                        abs_index: abs,
                    },
                    "-" => ByteXorMode::AddIndex {
                        key: (k & 0xff) as u8,
                        sub: true,
                        abs_index: abs,
                    },
                    "^" => ByteXorMode::XorIndex {
                        key: (k & 0xff) as u8,
                        abs_index: abs,
                    },
                    _ => return None,
                };
                return Some(ByteTableDecoder {
                    table_name: inputs.table_name.clone(),
                    slice_mode: inputs.slice_mode,
                    xor_mode,
                });
            }
            if let (Some(uses_raw_idx), Some(k)) = (left_idx, right_const)
                && matches!(op, "+" | "^")
            {
                let abs = uses_raw_idx && inputs.abs_index;
                let xor_mode = if op == "+" {
                    ByteXorMode::AddIndex {
                        key: (k & 0xff) as u8,
                        sub: false,
                        abs_index: abs,
                    }
                } else {
                    ByteXorMode::XorIndex {
                        key: (k & 0xff) as u8,
                        abs_index: abs,
                    }
                };
                return Some(ByteTableDecoder {
                    table_name: inputs.table_name.clone(),
                    slice_mode: inputs.slice_mode,
                    xor_mode,
                });
            }
        }
    }

    // 3. Variable key (`k`): either immutable const, param key, or rolling XOR state
    if let Some(k_var) = ident_name(mask) {
        // 3a. Second parameter used as key for 1-arg length-prefixed / null-terminated slice
        if inputs.params.len() == 2
            && k_var == inputs.params[1]
            && matches!(
                inputs.slice_mode,
                ByteSliceMode::LengthPrefixed { .. } | ByteSliceMode::NullTerminated { .. }
            )
            && !inputs
                .body_stmts
                .iter()
                .any(|s| stmt_mentions_ident_write(s, k_var))
        {
            return Some(ByteTableDecoder {
                table_name: inputs.table_name.clone(),
                slice_mode: inputs.slice_mode,
                xor_mode: ByteXorMode::ParamKey,
            });
        }

        // 3b. Local key initialized to a constant before the loop
        if let Some(&init) = inputs.const_vars.get(k_var) {
            let updates = find_k_updates_in_body(
                inputs.body_stmts,
                k_var,
                raw_var.as_deref(),
                scan.plain_var.as_deref(),
                inputs.const_vars,
            )?;
            let total_writes = inputs
                .body_stmts
                .iter()
                .filter(|s| stmt_mentions_ident_write(s, k_var))
                .count();
            if total_writes != updates.len() {
                return None;
            }
            if updates.is_empty() {
                return Some(ByteTableDecoder {
                    table_name: inputs.table_name.clone(),
                    slice_mode: inputs.slice_mode,
                    xor_mode: ByteXorMode::Const((init & 0xff) as u8),
                });
            }
            if updates.len() == 1 {
                let (upd_idx, update) = updates[0];
                let update_before_xor = upd_idx < scan.xor_stmt_idx;
                if update_before_xor
                    && matches!(
                        update,
                        RollingUpdate::Plaintext | RollingUpdate::XorPlaintext
                    )
                {
                    return None;
                }
                return Some(ByteTableDecoder {
                    table_name: inputs.table_name.clone(),
                    slice_mode: inputs.slice_mode,
                    xor_mode: ByteXorMode::Rolling {
                        init: (init & 0xff) as u8,
                        update,
                        update_before_xor,
                    },
                });
            }
        }
    }

    None
}

fn body_statements<'a>(stmt: &'a Statement<'a>) -> &'a [Statement<'a>] {
    match stmt {
        Statement::BlockStatement(block) => &block.body,
        other => std::slice::from_ref(other),
    }
}

fn extract_len_prefix_init(
    init: &Expression<'_>,
    p0: &str,
    local_aliases: &HashMap<String, String>,
) -> Option<(String, u8, bool)> {
    let mut xor_key = 0u8;
    let target_expr = match unwrap_byte_mask(init) {
        Expression::BinaryExpression(bin) if bin.operator.as_str() == "^" => {
            if let Some(k) = eval_const_i64(&bin.right).filter(|k| (0..=255).contains(k)) {
                xor_key = k as u8;
                &bin.left
            } else {
                let k = eval_const_i64(&bin.left).filter(|k| (0..=255).contains(k))?;
                xor_key = k as u8;
                &bin.right
            }
        }
        other => other,
    };

    let Expression::ComputedMemberExpression(comp) = unwrap_parens(target_expr) else {
        return None;
    };
    let raw_tbl = ident_name(&comp.object)?;
    let table_name = local_aliases
        .get(raw_tbl)
        .cloned()
        .unwrap_or_else(|| raw_tbl.to_owned());

    let post_inc = match unwrap_parens(&comp.expression) {
        Expression::Identifier(id) if id.name.as_str() == p0 => false,
        Expression::UpdateExpression(u)
            if !u.prefix
                && u.operator.as_str() == "++"
                && u.argument.get_identifier_name() == Some(p0) =>
        {
            true
        }
        _ => return None,
    };
    Some((table_name, xor_key, post_inc))
}

fn inspect_byte_table_decoder(params: &[&str], stmts: &[Statement<'_>]) -> Option<ByteTableDecoder> {
    if params.is_empty() || params.len() > 2 {
        return None;
    }

    let mut emitter = TextEmitDetector::default();
    for stmt in stmts {
        emitter.visit_statement(stmt);
    }
    if !emitter.has_from_char_code && !emitter.has_text_decoder {
        return None;
    }

    let mut local_aliases: HashMap<String, String> = HashMap::new();
    let mut const_vars: HashMap<String, i64> = HashMap::new();
    let mut len_prefix: Option<(String, String, u8, bool)> = None;
    let mut idx_pre_init: HashMap<String, String> = HashMap::new();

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
                    let name = id.name.as_str();
                    if let Expression::CallExpression(call) = unwrap_parens(init)
                        && call.arguments.is_empty()
                        && let Some(callee) = ident_name(&call.callee)
                    {
                        local_aliases.insert(name.to_owned(), callee.to_owned());
                    } else if let Some(val) = eval_const_i64(init) {
                        const_vars.insert(name.to_owned(), val);
                    } else if let Some((tbl, len_xor, post_inc)) =
                        extract_len_prefix_init(init, params[0], &local_aliases)
                    {
                        len_prefix = Some((name.to_owned(), tbl, len_xor, post_inc));
                    } else if let Some(src_ident) = ident_name(init) {
                        idx_pre_init.insert(name.to_owned(), src_ident.to_owned());
                    }
                }
            }
            Statement::ExpressionStatement(es) => {
                // Track `p0++` / `++p0` / `p0 += 1` between `const len = T[p0]` and the loop.
                if let Some((_, _, _, ref mut post_inc)) = len_prefix
                    && extract_for_step(&es.expression, params[0]) == Some(1)
                {
                    *post_inc = true;
                }
            }
            Statement::ReturnStatement(ret) => {
                if let Some(arg) = ret.argument.as_ref()
                    && let Some(dec) = check_subarray_text_decoder_expr(arg, params, &local_aliases)
                {
                    return Some(dec);
                }
            }
            Statement::ForStatement(for_stmt) => {
                if let Some(dec) = inspect_for_byte_loop(
                    for_stmt,
                    params,
                    &const_vars,
                    &local_aliases,
                    len_prefix.as_ref(),
                ) {
                    return Some(dec);
                }
            }
            Statement::WhileStatement(while_stmt) => {
                if let Some(dec) = inspect_while_byte_loop(
                    while_stmt,
                    params,
                    &const_vars,
                    &local_aliases,
                    &idx_pre_init,
                ) {
                    return Some(dec);
                }
            }
            _ => {}
        }
    }

    None
}

fn inspect_for_byte_loop(
    for_stmt: &ForStatement<'_>,
    params: &[&str],
    const_vars: &HashMap<String, i64>,
    local_aliases: &HashMap<String, String>,
    len_prefix: Option<&(String, String, u8, bool)>,
) -> Option<ByteTableDecoder> {
    let init = for_stmt.init.as_ref()?;
    let (idx_var, init_expr) = match init {
        ForStatementInit::VariableDeclaration(vdecl) if vdecl.declarations.len() == 1 => {
            let decl = &vdecl.declarations[0];
            (decl.id.get_binding_identifier()?.name.as_str(), decl.init.as_ref()?)
        }
        other => {
            let Expression::AssignmentExpression(a) = unwrap_parens(other.as_expression()?) else {
                return None;
            };
            if a.operator.as_str() != "=" {
                return None;
            }
            let name = a
                .left
                .as_simple_assignment_target()
                .and_then(SimpleAssignmentTarget::get_identifier_name)?;
            (name, &a.right)
        }
    };

    if extract_for_step(for_stmt.update.as_ref()?, idx_var) != Some(1) {
        return None;
    }

    let body_stmts = body_statements(&for_stmt.body);
    let mut table_read: Option<(String, IndexPattern)> = None;
    for stmt in body_stmts {
        match stmt {
            Statement::VariableDeclaration(vdecl) => {
                for decl in &vdecl.declarations {
                    if let Some(init_e) = decl.init.as_ref()
                        && let Some(found) =
                            find_table_read_in_expr(init_e, idx_var, params, local_aliases)
                    {
                        table_read = Some(found);
                        break;
                    }
                }
            }
            Statement::ExpressionStatement(es) => {
                if let Some(found) =
                    find_table_read_in_expr(&es.expression, idx_var, params, local_aliases)
                {
                    table_read = Some(found);
                }
            }
            _ => {}
        }
        if table_read.is_some() {
            break;
        }
    }
    let (table_name, idx_pat) = table_read?;

    let test_expr = unwrap_parens(for_stmt.test.as_ref()?);

    // Check null-terminated `for (let i = off; T[i] !== 0; i++)`
    if is_ident(init_expr, params[0]) && idx_pat == IndexPattern::Direct {
        let is_null_test = match test_expr {
            Expression::BinaryExpression(bin)
                if matches!(bin.operator.as_str(), "!==" | "!=") =>
            {
                (eval_const_i64(&bin.right) == Some(0)
                    && extract_table_read(&bin.left, idx_var, params, local_aliases)
                        .is_some_and(|(t, p)| t == table_name && p == IndexPattern::Direct))
                    || (eval_const_i64(&bin.left) == Some(0)
                        && extract_table_read(&bin.right, idx_var, params, local_aliases)
                            .is_some_and(|(t, p)| t == table_name && p == IndexPattern::Direct))
            }
            _ => extract_table_read(test_expr, idx_var, params, local_aliases)
                .is_some_and(|(t, p)| t == table_name && p == IndexPattern::Direct),
        };
        if is_null_test {
            return analyze_byte_loop_xor(&ByteLoopInputs {
                params,
                idx_var,
                abs_index: true,
                slice_mode: ByteSliceMode::NullTerminated {
                    check_decoded: false,
                },
                table_name,
                body_stmts,
                const_vars,
                local_aliases,
            });
        }
    }

    let Expression::BinaryExpression(test_bin) = test_expr else {
        return None;
    };
    let bound_expr = if test_bin.operator.as_str() == "<" && is_ident(&test_bin.left, idx_var) {
        &test_bin.right
    } else if test_bin.operator.as_str() == ">" && is_ident(&test_bin.right, idx_var) {
        &test_bin.left
    } else {
        return None;
    };

    let (slice_mode, abs_index) = if eval_const_i64(init_expr) == Some(0) {
        if let Some((len_var, len_tbl, len_xor, post_inc)) = len_prefix
            && is_ident(bound_expr, len_var)
            && len_tbl == &table_name
            && ((*post_inc && idx_pat == IndexPattern::Param0Plus)
                || (!*post_inc && idx_pat == IndexPattern::Param0PlusOne))
        {
            (ByteSliceMode::LengthPrefixed { len_xor: *len_xor }, false)
        } else if params.len() == 2
            && is_ident(bound_expr, params[1])
            && idx_pat == IndexPattern::Param0Plus
        {
            (ByteSliceMode::OffsetLen, false)
        } else if params.len() == 2
            && is_ident(bound_expr, params[0])
            && idx_pat == IndexPattern::Param1Plus
        {
            (ByteSliceMode::LenOffset, false)
        } else {
            return None;
        }
    } else if params.len() == 2
        && is_ident(init_expr, params[0])
        && is_ident(bound_expr, params[1])
        && idx_pat == IndexPattern::Direct
    {
        (ByteSliceMode::StartEnd, true)
    } else if params.len() == 2
        && is_ident(init_expr, params[0])
        && expr_is_sum_of_idents(bound_expr, params[0], params[1])
        && idx_pat == IndexPattern::Direct
    {
        (ByteSliceMode::OffsetLen, true)
    } else {
        return None;
    };

    analyze_byte_loop_xor(&ByteLoopInputs {
        params,
        idx_var,
        abs_index,
        slice_mode,
        table_name,
        body_stmts,
        const_vars,
        local_aliases,
    })
}

fn inspect_while_byte_loop(
    while_stmt: &WhileStatement<'_>,
    params: &[&str],
    const_vars: &HashMap<String, i64>,
    local_aliases: &HashMap<String, String>,
    idx_pre_init: &HashMap<String, String>,
) -> Option<ByteTableDecoder> {
    // Support null-terminated `let i = off; while (T[i] !== 0) { ... i++; }`
    let test = unwrap_parens(&while_stmt.test);
    let comp = match test {
        Expression::BinaryExpression(bin) if matches!(bin.operator.as_str(), "!==" | "!=") => {
            if eval_const_i64(&bin.right) == Some(0) {
                if let Expression::ComputedMemberExpression(c) = unwrap_parens(&bin.left) {
                    c
                } else {
                    return None;
                }
            } else if eval_const_i64(&bin.left) == Some(0) {
                if let Expression::ComputedMemberExpression(c) = unwrap_parens(&bin.right) {
                    c
                } else {
                    return None;
                }
            } else {
                return None;
            }
        }
        Expression::ComputedMemberExpression(c) => c,
        _ => return None,
    };

    let raw_tbl = ident_name(&comp.object)?;
    let idx_var = ident_name(&comp.expression)?;
    if idx_var != params[0]
        && idx_pre_init
            .get(idx_var)
            .is_none_or(|src| src != params[0])
    {
        return None;
    }

    let body_stmts = body_statements(&while_stmt.body);
    let increments_idx = body_stmts.iter().any(|s| {
        matches!(s, Statement::ExpressionStatement(es) if extract_for_step(&es.expression, idx_var) == Some(1))
    });
    if !increments_idx {
        return None;
    }

    let table_name = local_aliases
        .get(raw_tbl)
        .cloned()
        .unwrap_or_else(|| raw_tbl.to_owned());

    analyze_byte_loop_xor(&ByteLoopInputs {
        params,
        idx_var,
        abs_index: true,
        slice_mode: ByteSliceMode::NullTerminated {
            check_decoded: false,
        },
        table_name,
        body_stmts,
        const_vars,
        local_aliases,
    })
}

fn step_rolling_key(state: u8, update: RollingUpdate, cipher: u8, plain: u8) -> u8 {
    match update {
        RollingUpdate::Linear { mul, add } => state.wrapping_mul(mul).wrapping_add(add),
        RollingUpdate::Ciphertext => cipher,
        RollingUpdate::XorCiphertext => state ^ cipher,
        RollingUpdate::Plaintext => plain,
        RollingUpdate::XorPlaintext => state ^ plain,
    }
}

fn decode_byte_table_call(
    table: &[u8],
    dec: &ByteTableDecoder,
    args: &[i64],
) -> Option<String> {
    let param_key: u8 = if dec.xor_mode == ByteXorMode::ParamKey {
        let raw_k = *args.get(1)?;
        (raw_k & 0xff) as u8
    } else {
        0
    };

    let (data_start, len, null_terminated) = match dec.slice_mode {
        ByteSliceMode::OffsetLen => {
            if args.len() != 2 {
                return None;
            }
            let off = usize::try_from(args[0]).ok()?;
            let len = usize::try_from(args[1]).ok()?;
            (off, len, false)
        }
        ByteSliceMode::LenOffset => {
            if args.len() != 2 {
                return None;
            }
            let len = usize::try_from(args[0]).ok()?;
            let off = usize::try_from(args[1]).ok()?;
            (off, len, false)
        }
        ByteSliceMode::StartEnd => {
            if args.len() != 2 {
                return None;
            }
            let start = usize::try_from(args[0]).ok()?;
            let end = usize::try_from(args[1]).ok()?;
            if end < start {
                return None;
            }
            (start, end - start, false)
        }
        ByteSliceMode::LengthPrefixed { len_xor } => {
            let expected_args = if dec.xor_mode == ByteXorMode::ParamKey {
                2
            } else {
                1
            };
            if args.len() != expected_args {
                return None;
            }
            let off = usize::try_from(args[0]).ok()?;
            let raw_len = *table.get(off)?;
            let len = usize::from(raw_len ^ len_xor);
            (off.checked_add(1)?, len, false)
        }
        ByteSliceMode::NullTerminated { .. } => {
            let expected_args = if dec.xor_mode == ByteXorMode::ParamKey {
                2
            } else {
                1
            };
            if args.len() != expected_args {
                return None;
            }
            let off = usize::try_from(args[0]).ok()?;
            if off >= table.len() {
                return None;
            }
            (off, table.len() - off, true)
        }
    };

    if !null_terminated && (len > MAX_FOLDED_STRING_LEN || data_start.checked_add(len)? > table.len())
    {
        return None;
    }

    let check_decoded_null = matches!(
        dec.slice_mode,
        ByteSliceMode::NullTerminated {
            check_decoded: true
        }
    );

    let mut out = Vec::with_capacity(len.min(1024));
    let mut state: u8 = match dec.xor_mode {
        ByteXorMode::Rolling { init, .. } => init,
        _ => 0,
    };

    let mut hit_null = false;
    let slice = &table[data_start..data_start.checked_add(len)?];
    for (rel_i, &cipher) in slice.iter().enumerate() {
        if null_terminated && !check_decoded_null && cipher == 0 {
            hit_null = true;
            break;
        }
        if out.len() >= MAX_FOLDED_STRING_LEN {
            return None;
        }
        let plain = match dec.xor_mode {
            ByteXorMode::None => cipher,
            ByteXorMode::Const(k) => cipher ^ k,
            ByteXorMode::ParamKey => cipher ^ param_key,
            ByteXorMode::AddIndex {
                key,
                sub,
                abs_index,
            } => {
                let idx_u8 = if abs_index {
                    data_start.wrapping_add(rel_i) as u8
                } else {
                    rel_i as u8
                };
                let mask = if sub {
                    key.wrapping_sub(idx_u8)
                } else {
                    key.wrapping_add(idx_u8)
                };
                cipher ^ mask
            }
            ByteXorMode::XorIndex { key, abs_index } => {
                let idx_u8 = if abs_index {
                    data_start.wrapping_add(rel_i) as u8
                } else {
                    rel_i as u8
                };
                cipher ^ (key ^ idx_u8)
            }
            ByteXorMode::Rolling {
                update,
                update_before_xor,
                ..
            } => {
                if update_before_xor {
                    state = step_rolling_key(state, update, cipher, 0);
                }
                let p = cipher ^ state;
                if !update_before_xor {
                    state = step_rolling_key(state, update, cipher, p);
                }
                p
            }
        };
        if null_terminated && check_decoded_null && plain == 0 {
            hit_null = true;
            break;
        }
        out.push(plain);
    }

    if null_terminated && !hit_null {
        return None;
    }

    Some(bytes_to_js_string(out))
}

/// Pass 1 collector: discovers immutable string arrays, decoder wrapper functions
/// (standard/custom Base64 + single-byte XOR), static rotations (both IIFE `while`
/// and constant-bound `for` loops), and immutable integer byte tables + decoders.
struct StringArrayAnalyzer<'src> {
    source: &'src str,
    string_arrays: HashMap<String, Vec<String>>,
    byte_tables: HashMap<String, Vec<u8>>,
    reassigned: HashSet<String>,
    mutated_tables: HashSet<String>,
    decoders: HashMap<String, StringArrayDecoder>,
    byte_decoders: HashMap<String, ByteTableDecoder>,
    string_transforms: HashMap<String, StringTransformSpec>,
    rotations: Vec<ArrayRotation>,
}

impl<'src> StringArrayAnalyzer<'src> {
    fn new(source: &'src str) -> Self {
        let mut string_transforms = HashMap::new();
        string_transforms.insert(
            "atob".to_owned(),
            StringTransformSpec {
                base64_alphabet: Some(STD_BASE64_ALPHABET.to_owned()),
                xor_key: None,
            },
        );
        Self {
            source,
            string_arrays: HashMap::new(),
            byte_tables: HashMap::new(),
            reassigned: HashSet::new(),
            mutated_tables: HashSet::new(),
            decoders: HashMap::new(),
            byte_decoders: HashMap::new(),
            string_transforms,
            rotations: Vec::new(),
        }
    }

    fn extract_string_array(expr: &Expression<'_>) -> Option<Vec<String>> {
        let Expression::ArrayExpression(arr) = unwrap_parens(expr) else {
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
                    if let Some(init) = decl.init.as_ref() {
                        if let Some(strings) = Self::extract_string_array(init) {
                            self.string_arrays.insert(fn_name.to_owned(), strings);
                        } else if let Some(bytes) = extract_byte_table(init) {
                            self.byte_tables.insert(fn_name.to_owned(), bytes);
                        }
                    }
                }
            } else if let Statement::ReturnStatement(ret) = stmt
                && let Some(arg) = ret.argument.as_ref()
            {
                if let Some(strings) = Self::extract_string_array(arg) {
                    self.string_arrays.insert(fn_name.to_owned(), strings);
                } else if let Some(bytes) = extract_byte_table(arg) {
                    self.byte_tables.insert(fn_name.to_owned(), bytes);
                }
            }
        }
    }

    fn match_decoder_expr(
        expr: &Expression<'_>,
        param_name: &str,
        base_offset: i64,
        local_arr_alias: &HashMap<String, String>,
        local_elem_lookup: &HashMap<String, StringArrayDecoder>,
    ) -> Option<StringArrayDecoder> {
        match expr {
            Expression::ParenthesizedExpression(p) => Self::match_decoder_expr(
                &p.expression,
                param_name,
                base_offset,
                local_arr_alias,
                local_elem_lookup,
            ),
            Expression::Identifier(var_id) => local_elem_lookup.get(var_id.name.as_str()).cloned(),
            Expression::ComputedMemberExpression(comp) => {
                let Expression::Identifier(obj_id) = unwrap_parens(&comp.object) else {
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
                    wrapper_fns: Vec::new(),
                    inline_transform: None,
                })
            }
            Expression::CallExpression(call) if call.arguments.len() == 1 => {
                let callee_name = match unwrap_parens(&call.callee) {
                    Expression::Identifier(id) => id.name.as_str().to_owned(),
                    Expression::StaticMemberExpression(mem)
                        if mem.property.name.as_str() == "atob" =>
                    {
                        "atob".to_owned()
                    }
                    _ => return None,
                };
                let arg0 = call.arguments[0].as_expression()?;
                let mut inner = Self::match_decoder_expr(
                    arg0,
                    param_name,
                    base_offset,
                    local_arr_alias,
                    local_elem_lookup,
                )?;
                if inner.wrapper_fns.len() < 4 {
                    inner.wrapper_fns.push(callee_name);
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
        // Pattern 4: `return _b64(_arr[idx - OFFSET]);` or `_xor(_b64(_arr[idx]))`
        // Pattern 5: `var s = _b64(_arr[idx]); for (...) { out += String.fromCharCode(s.charCodeAt(j) ^ K); } return out;`
        let mut offset: i64 = 0;
        let mut local_arr_alias: HashMap<String, String> = HashMap::new();
        let mut local_elem_lookup: HashMap<String, StringArrayDecoder> = HashMap::new();
        let mut matched_return = false;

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
                        if let Expression::CallExpression(call) = unwrap_parens(init)
                            && call.arguments.is_empty()
                            && let Expression::Identifier(callee) = unwrap_parens(&call.callee)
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
                        ) {
                            local_elem_lookup.insert(id.name.as_str().to_owned(), dec);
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
                        matched_return = true;
                    }
                }
                _ => {}
            }
        }

        // Pattern 5: inline Base64/XOR loop inside the string-array decoder itself.
        if !matched_return
            && local_elem_lookup.len() == 1
            && let Some((_, mut base_dec)) = local_elem_lookup.into_iter().next()
            && let Some(mut spec) = extract_transform_spec_from_stmts(stmts)
        {
            if !base_dec.wrapper_fns.is_empty() {
                // Wrapper already runs first (e.g. `_b64(_arr[i])` or `atob(_arr[i])`),
                // so only apply any additional inline XOR pass (don't double-decode Base64).
                if spec.xor_key.is_some() {
                    spec.base64_alphabet = None;
                    base_dec.inline_transform = Some(spec);
                    self.decoders.insert(fn_name.to_owned(), base_dec);
                }
            } else {
                base_dec.inline_transform = Some(spec);
                self.decoders.insert(fn_name.to_owned(), base_dec);
            }
        }
    }

    fn inspect_callable_stmts(&mut self, fn_name: &str, params: &[&str], stmts: &[Statement<'_>]) {
        if params.is_empty() {
            self.extract_getter_array(fn_name, stmts);
            return;
        }
        if params.len() == 1 {
            if let Some(spec) = extract_transform_spec_from_stmts(stmts) {
                self.string_transforms.insert(fn_name.to_owned(), spec);
            }
            self.inspect_decoder_body(fn_name, params[0], stmts);
        }
        if let Some(byte_dec) = inspect_byte_table_decoder(params, stmts) {
            self.byte_decoders.insert(fn_name.to_owned(), byte_dec);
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
            } else if let Some(bytes) = extract_byte_table(init) {
                self.byte_tables.insert(name.to_owned(), bytes);
            } else if let Expression::ArrowFunctionExpression(arrow) = unwrap_parens(init) {
                let param_names: Option<Vec<&str>> = arrow
                    .params
                    .items
                    .iter()
                    .map(|p| p.pattern.get_binding_identifier().map(|id| id.name.as_str()))
                    .collect();
                if let Some(params) = param_names {
                    match &arrow.body {
                        ArrowFunctionBody::FunctionBody(block) => {
                            self.inspect_callable_stmts(name, &params, &block.statements);
                        }
                        other => {
                            if let Some(expr) = other.as_expression() {
                                if params.is_empty() {
                                    if let Some(strings) = Self::extract_string_array(expr) {
                                        self.string_arrays.insert(name.to_owned(), strings);
                                    } else if let Some(bytes) = extract_byte_table(expr) {
                                        self.byte_tables.insert(name.to_owned(), bytes);
                                    }
                                } else if params.len() == 1 {
                                    if let Some(spec) = extract_transform_spec_from_expr(expr) {
                                        self.string_transforms.insert(name.to_owned(), spec);
                                    }
                                    let empty_alias = HashMap::new();
                                    let empty_lookup = HashMap::new();
                                    if let Some(dec) = Self::match_decoder_expr(
                                        expr,
                                        params[0],
                                        0,
                                        &empty_alias,
                                        &empty_lookup,
                                    ) {
                                        self.decoders.insert(name.to_owned(), dec);
                                    }
                                } else if params.len() == 2 {
                                    let empty_alias = HashMap::new();
                                    if let Some(byte_dec) = check_subarray_text_decoder_expr(
                                        expr,
                                        &params,
                                        &empty_alias,
                                    ) {
                                        self.byte_decoders.insert(name.to_owned(), byte_dec);
                                    }
                                }
                            }
                        }
                    }
                }
            } else if let Expression::FunctionExpression(func) = unwrap_parens(init)
                && let Some(body) = func.body.as_ref()
            {
                let param_names: Option<Vec<&str>> = func
                    .params
                    .items
                    .iter()
                    .map(|p| p.pattern.get_binding_identifier().map(|id| id.name.as_str()))
                    .collect();
                if let Some(params) = param_names {
                    self.inspect_callable_stmts(name, &params, &body.statements);
                }
            }
        }
        walk::walk_variable_declarator(self, decl);
    }

    fn visit_function(&mut self, func: &Function<'a>, flags: ScopeFlags) {
        if let (Some(id), Some(body)) = (func.id.as_ref(), func.body.as_ref()) {
            let fn_name = id.name.as_str();
            let param_names: Option<Vec<&str>> = func
                .params
                .items
                .iter()
                .map(|p| p.pattern.get_binding_identifier().map(|id| id.name.as_str()))
                .collect();
            if let Some(params) = param_names {
                self.inspect_callable_stmts(fn_name, &params, &body.statements);
            }
        }
        walk::walk_function(self, func, flags);
    }

    fn visit_assignment_expression(&mut self, assign: &AssignmentExpression<'a>) {
        if let Some(SimpleAssignmentTarget::ComputedMemberExpression(comp)) =
            assign.left.as_simple_assignment_target()
            && let Some(tbl_name) = ident_name(&comp.object)
        {
            self.mutated_tables.insert(tbl_name.to_owned());
        }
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

    fn visit_for_statement(&mut self, stmt: &ForStatement<'a>) {
        if let Some(steps) = extract_for_loop_iterations(stmt)
            && let Some((array_name, dir)) = extract_single_rotation_call(&stmt.body)
        {
            self.rotations.push(ArrayRotation {
                array_name,
                steps,
                dir,
            });
        }
        walk::walk_for_statement(self, stmt);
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

#[derive(Debug, Clone)]
enum DecoderTarget {
    Hermetic(SymbolId),
    FastString(String),
    FastByte(String),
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

fn has_any_read_ref(scoping: &Scoping, sym: SymbolId) -> bool {
    scoping
        .get_resolved_references(sym)
        .any(|r| r.is_read())
}

fn has_any_write_ref(scoping: &Scoping, sym: SymbolId) -> bool {
    scoping
        .get_resolved_references(sym)
        .any(|r| r.is_write())
}

fn eval_const_primitive(expr: &Expression<'_>) -> Option<JsPrimitive> {
    match unwrap_parens(expr) {
        Expression::NullLiteral(_) => Some(JsPrimitive::Null),
        other => match eval_const_expr(other)? {
            ConstValue::Str(s) => Some(JsPrimitive::Str(s)),
            ConstValue::Num(n) => Some(JsPrimitive::Num(n)),
            ConstValue::Bool(b) => Some(JsPrimitive::Bool(b)),
        },
    }
}

fn validate_runtime_call_values(
    source: &str,
    facts: &[MonomorphicCallSiteFact],
) -> HashMap<(u32, u32), String> {
    let mut map = HashMap::new();
    for fact in facts {
        let start = fact.byte_start as usize;
        let end = fact.byte_end as usize;
        if start >= end
            || end > source.len()
            || !source.is_char_boundary(start)
            || !source.is_char_boundary(end)
        {
            continue;
        }
        let Ok(val) = serde_json::from_str::<serde_json::Value>(&fact.literal_json) else {
            continue;
        };
        let literal = match val {
            serde_json::Value::String(s) if s.len() <= MAX_FOLDED_STRING_LEN => {
                serde_json::to_string(&s).ok()
            }
            serde_json::Value::Number(n) => n
                .as_f64()
                .filter(|f| f.is_finite())
                .and_then(|f| JsPrimitive::Num(f).to_js_literal()),
            serde_json::Value::Bool(b) => Some(if b { "true".to_owned() } else { "false".to_owned() }),
            serde_json::Value::Null => Some("null".to_owned()),
            _ => None,
        };
        if let Some(lit) = literal {
            map.insert((fact.byte_start, fact.byte_end), lit);
        }
    }
    map
}

struct WrittenSymbolCollector<'sc> {
    scoping: &'sc Scoping,
    written: HashSet<SymbolId>,
}

impl<'sc> WrittenSymbolCollector<'sc> {
    fn from_stmt(scoping: &'sc Scoping, stmt: &Statement<'_>) -> HashSet<SymbolId> {
        let mut c = Self {
            scoping,
            written: HashSet::new(),
        };
        c.visit_statement(stmt);
        c.written
    }

    fn from_stmts(scoping: &'sc Scoping, stmts: &[Statement<'_>]) -> HashSet<SymbolId> {
        let mut c = Self {
            scoping,
            written: HashSet::new(),
        };
        for stmt in stmts {
            c.visit_statement(stmt);
        }
        c.written
    }

    fn from_expr(scoping: &'sc Scoping, expr: &Expression<'_>) -> HashSet<SymbolId> {
        let mut c = Self {
            scoping,
            written: HashSet::new(),
        };
        c.visit_expression(expr);
        c.written
    }
}

impl<'a> Visit<'a> for WrittenSymbolCollector<'_> {
    fn visit_binding_identifier(&mut self, id: &oxc_ast::ast::BindingIdentifier<'a>) {
        if let Some(sym) = id.symbol_id.get() {
            self.written.insert(sym);
        }
        walk::walk_binding_identifier(self, id);
    }

    fn visit_identifier_reference(&mut self, id: &oxc_ast::ast::IdentifierReference<'a>) {
        if let Some(ref_id) = id.reference_id.get() {
            let reference = self.scoping.get_reference(ref_id);
            if reference.is_write()
                && let Some(sym) = reference.symbol_id()
            {
                self.written.insert(sym);
            }
        }
        walk::walk_identifier_reference(self, id);
    }
}

struct EditCollector<'src, 'a, 'sc> {
    source: &'src str,
    scoping: &'sc Scoping,
    tainted_scopes: HashSet<ScopeId>,
    name_counts: HashMap<String, usize>,
    protected_spans: &'sc [Span],
    runtime_call_map: &'sc HashMap<(u32, u32), String>,
    hermetic: &'sc mut HermeticEngine<'a>,
    string_arrays: &'src HashMap<String, Vec<String>>,
    decoders: &'src HashMap<String, StringArrayDecoder>,
    string_transforms: &'src HashMap<String, StringTransformSpec>,
    byte_tables: &'src HashMap<String, Vec<u8>>,
    byte_decoders: &'src HashMap<String, ByteTableDecoder>,
    sym_aliases: HashMap<SymbolId, DecoderTarget>,
    edits: Vec<TextEdit>,
    skip_until: usize,
}

impl<'src, 'a, 'sc> EditCollector<'src, 'a, 'sc> {
    fn new(
        source: &'src str,
        scoping: &'sc Scoping,
        protected_spans: &'sc [Span],
        runtime_call_map: &'sc HashMap<(u32, u32), String>,
        hermetic: &'sc mut HermeticEngine<'a>,
        analyzer: &'src StringArrayAnalyzer<'src>,
    ) -> Self {
        let mut name_counts: HashMap<String, usize> = HashMap::new();
        for name in scoping.symbol_names() {
            *name_counts.entry(name.to_owned()).or_insert(0) += 1;
        }
        Self {
            source,
            scoping,
            tainted_scopes: collect_tainted_scopes(scoping),
            name_counts,
            protected_spans,
            runtime_call_map,
            hermetic,
            string_arrays: &analyzer.string_arrays,
            decoders: &analyzer.decoders,
            string_transforms: &analyzer.string_transforms,
            byte_tables: &analyzer.byte_tables,
            byte_decoders: &analyzer.byte_decoders,
            sym_aliases: HashMap::new(),
            edits: Vec::new(),
            skip_until: 0,
        }
    }

    fn is_unshadowed_name(&self, name: &str) -> bool {
        self.name_counts.get(name).copied().unwrap_or(0) <= 1
    }

    fn push_edit(&mut self, span: Span, replacement: String, kind: EditKind) -> bool {
        let start = span.start as usize;
        let end = span.end as usize;
        if start < self.skip_until
            || end > self.source.len()
            || start >= end
            || span_overlaps_any(span, self.protected_spans)
        {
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

    fn resolve_decoder_target(&self, expr: &Expression<'_>) -> Option<DecoderTarget> {
        let Expression::Identifier(id) = unwrap_parens(expr) else {
            return None;
        };
        if let Some(sym) = resolve_ident_symbol(self.scoping, id) {
            if let Some(aliased) = self.sym_aliases.get(&sym) {
                return Some(aliased.clone());
            }
            if self.hermetic.contains(sym) {
                return Some(DecoderTarget::Hermetic(sym));
            }
        }
        let name = id.name.as_str();
        if self.is_unshadowed_name(name) {
            if self.decoders.contains_key(name) {
                return Some(DecoderTarget::FastString(name.to_owned()));
            }
            if self.byte_decoders.contains_key(name) {
                return Some(DecoderTarget::FastByte(name.to_owned()));
            }
        }
        None
    }

    fn eval_decoder_call(
        &mut self,
        target: &DecoderTarget,
        call: &CallExpression<'_>,
    ) -> Option<(String, EditKind)> {
        match target {
            DecoderTarget::FastString(name) => {
                if call.arguments.len() != 1 {
                    return None;
                }
                let arg0 = call.arguments[0].as_expression()?;
                let dec = self.decoders.get(name.as_str())?;
                let arr = self.string_arrays.get(&dec.array_name)?;
                let raw_idx = eval_const_i64(arg0)?;
                let adjusted = raw_idx.saturating_add(dec.offset);
                if adjusted < 0 {
                    return None;
                }
                let raw_val = arr.get(adjusted as usize)?;
                let mut current = Some(raw_val.clone());
                for wrapper_name in &dec.wrapper_fns {
                    let spec = self.string_transforms.get(wrapper_name)?;
                    current = current.and_then(|s| apply_string_transform(&s, spec));
                }
                if let Some(ref inline_spec) = dec.inline_transform {
                    current = current.and_then(|s| apply_string_transform(&s, inline_spec));
                }
                let decoded = current?;
                let lit = serde_json::to_string(&decoded).ok()?;
                Some((lit, EditKind::StringLookup))
            }
            DecoderTarget::FastByte(name) => {
                if !(1..=2).contains(&call.arguments.len()) {
                    return None;
                }
                let byte_dec = self.byte_decoders.get(name.as_str())?;
                let table = self.byte_tables.get(&byte_dec.table_name)?;
                let mut const_args = Vec::with_capacity(call.arguments.len());
                for arg in &call.arguments {
                    let arg_expr = arg.as_expression()?;
                    const_args.push(eval_const_i64(arg_expr)?);
                }
                let decoded = decode_byte_table_call(table, byte_dec, &const_args)?;
                let lit = serde_json::to_string(&decoded).ok()?;
                Some((lit, EditKind::StringLookup))
            }
            DecoderTarget::Hermetic(sym) => {
                if !(1..=4).contains(&call.arguments.len()) {
                    return None;
                }
                if self.hermetic.is_inside_slice_def(*sym, call.span) {
                    return None;
                }
                let mut prim_args = Vec::with_capacity(call.arguments.len());
                for arg in &call.arguments {
                    let arg_expr = arg.as_expression()?;
                    prim_args.push(eval_const_primitive(arg_expr)?);
                }
                let result = self.hermetic.eval_call(*sym, &prim_args)?;
                let lit = result.to_js_literal()?;
                Some((lit, EditKind::HermeticCall))
            }
        }
    }

    fn try_fold_dead_alias_sequence(&self, expr: &Expression<'_>) -> Option<String> {
        let Expression::SequenceExpression(seq) = unwrap_parens(expr) else {
            return None;
        };
        if seq.expressions.len() != 2 {
            return None;
        }
        let Expression::AssignmentExpression(assign) = unwrap_parens(&seq.expressions[0]) else {
            return None;
        };
        if assign.operator.as_str() != "=" {
            return None;
        }
        let lhs_sym = assign
            .left
            .as_simple_assignment_target()
            .and_then(|t| resolve_simple_target_symbol(self.scoping, t))?;
        let sym_scope = self.scoping.symbol_scope_id(lhs_sym);
        if self.scoping.scope_flags(sym_scope).is_top() || self.tainted_scopes.contains(&sym_scope)
        {
            return None;
        }
        if has_any_read_ref(self.scoping, lhs_sym) {
            return None;
        }
        // Only drop pure RHS (bound identifier read or primitive constant).
        let rhs_is_pure = match unwrap_parens(&assign.right) {
            Expression::Identifier(id) => resolve_ident_symbol(self.scoping, id).is_some(),
            other => eval_const_primitive(other).is_some(),
        };
        if !rhs_is_pure {
            return None;
        }
        let tail = eval_const_primitive(&seq.expressions[1])?;
        tail.to_js_literal()
    }
}

impl<'a> Visit<'a> for EditCollector<'_, '_, '_> {
    fn visit_variable_declarator(&mut self, decl: &VariableDeclarator<'a>) {
        // Strict left-to-right evaluation: visit RHS BEFORE binding/re-binding LHS
        // so `var d = outerDec, d = [d(0), d(1)];` resolves `d(0)` and `d(1)` against `outerDec`.
        if let Some(init) = decl.init.as_ref() {
            self.visit_expression(init);
        }
        if let Some(id) = decl.id.get_binding_identifier()
            && let Some(sym) = id.symbol_id.get()
        {
            if let Some(init) = decl.init.as_ref()
                && let Some(target) = self.resolve_decoder_target(init)
            {
                self.sym_aliases.insert(sym, target);
            } else {
                self.sym_aliases.remove(&sym);
            }
        }
    }

    fn visit_assignment_expression(&mut self, assign: &AssignmentExpression<'a>) {
        self.visit_assignment_target(&assign.left);
        self.visit_expression(&assign.right);
        if let Some(lhs_sym) = assign
            .left
            .as_simple_assignment_target()
            .and_then(|t| resolve_simple_target_symbol(self.scoping, t))
        {
            if assign.operator.as_str() == "="
                && let Some(target) = self.resolve_decoder_target(&assign.right)
            {
                self.sym_aliases.insert(lhs_sym, target);
            } else {
                self.sym_aliases.remove(&lhs_sym);
            }
        }
    }

    fn visit_update_expression(&mut self, upd: &UpdateExpression<'a>) {
        if let Some(sym) = resolve_simple_target_symbol(self.scoping, &upd.argument) {
            self.sym_aliases.remove(&sym);
        }
        walk::walk_update_expression(self, upd);
    }

    fn visit_if_statement(&mut self, stmt: &IfStatement<'a>) {
        self.visit_expression(&stmt.test);
        let saved = self.sym_aliases.clone();
        self.visit_statement(&stmt.consequent);
        let mut written = WrittenSymbolCollector::from_stmt(self.scoping, &stmt.consequent);
        if let Some(alt) = stmt.alternate.as_ref() {
            self.sym_aliases = saved.clone();
            self.visit_statement(alt);
            written.extend(WrittenSymbolCollector::from_stmt(self.scoping, alt));
        }
        self.sym_aliases = saved;
        for sym in written {
            self.sym_aliases.remove(&sym);
        }
    }

    fn visit_for_statement(&mut self, stmt: &ForStatement<'a>) {
        if let Some(init) = stmt.init.as_ref() {
            self.visit_for_statement_init(init);
        }
        let mut written = WrittenSymbolCollector::from_stmt(self.scoping, &stmt.body);
        if let Some(test) = stmt.test.as_ref() {
            written.extend(WrittenSymbolCollector::from_expr(self.scoping, test));
        }
        if let Some(upd) = stmt.update.as_ref() {
            written.extend(WrittenSymbolCollector::from_expr(self.scoping, upd));
        }
        for sym in written {
            self.sym_aliases.remove(&sym);
        }
        if let Some(test) = stmt.test.as_ref() {
            self.visit_expression(test);
        }
        if let Some(upd) = stmt.update.as_ref() {
            self.visit_expression(upd);
        }
        self.visit_statement(&stmt.body);
    }

    fn visit_while_statement(&mut self, stmt: &WhileStatement<'a>) {
        let mut written = WrittenSymbolCollector::from_expr(self.scoping, &stmt.test);
        written.extend(WrittenSymbolCollector::from_stmt(self.scoping, &stmt.body));
        for sym in written {
            self.sym_aliases.remove(&sym);
        }
        self.visit_expression(&stmt.test);
        self.visit_statement(&stmt.body);
    }

    fn visit_do_while_statement(&mut self, stmt: &DoWhileStatement<'a>) {
        let mut written = WrittenSymbolCollector::from_stmt(self.scoping, &stmt.body);
        written.extend(WrittenSymbolCollector::from_expr(self.scoping, &stmt.test));
        for sym in written {
            self.sym_aliases.remove(&sym);
        }
        self.visit_statement(&stmt.body);
        self.visit_expression(&stmt.test);
    }

    fn visit_switch_statement(&mut self, stmt: &SwitchStatement<'a>) {
        self.visit_expression(&stmt.discriminant);
        let mut written = HashSet::new();
        for case in &stmt.cases {
            if let Some(test) = case.test.as_ref() {
                written.extend(WrittenSymbolCollector::from_expr(self.scoping, test));
            }
            written.extend(WrittenSymbolCollector::from_stmts(self.scoping, &case.consequent));
        }
        for sym in &written {
            self.sym_aliases.remove(sym);
        }
        let saved = self.sym_aliases.clone();
        for case in &stmt.cases {
            self.sym_aliases = saved.clone();
            if let Some(test) = case.test.as_ref() {
                self.visit_expression(test);
            }
            for s in &case.consequent {
                self.visit_statement(s);
            }
        }
        self.sym_aliases = saved;
    }

    fn visit_try_statement(&mut self, stmt: &TryStatement<'a>) {
        let mut written = WrittenSymbolCollector::from_stmts(self.scoping, &stmt.block.body);
        if let Some(h) = stmt.handler.as_ref() {
            written.extend(WrittenSymbolCollector::from_stmts(self.scoping, &h.body.body));
        }
        if let Some(f) = stmt.finalizer.as_ref() {
            written.extend(WrittenSymbolCollector::from_stmts(self.scoping, &f.body));
        }
        let saved = self.sym_aliases.clone();
        self.visit_block_statement(&stmt.block);
        if let Some(h) = stmt.handler.as_ref() {
            self.sym_aliases = saved.clone();
            for sym in &written {
                self.sym_aliases.remove(sym);
            }
            self.visit_catch_clause(h);
        }
        if let Some(f) = stmt.finalizer.as_ref() {
            self.sym_aliases = saved.clone();
            for sym in &written {
                self.sym_aliases.remove(sym);
            }
            self.visit_block_statement(f);
        }
        self.sym_aliases = saved;
        for sym in written {
            self.sym_aliases.remove(&sym);
        }
    }

    fn visit_logical_expression(&mut self, log: &LogicalExpression<'a>) {
        self.visit_expression(&log.left);
        let saved = self.sym_aliases.clone();
        let written_right = WrittenSymbolCollector::from_expr(self.scoping, &log.right);
        self.visit_expression(&log.right);
        self.sym_aliases = saved;
        for sym in written_right {
            self.sym_aliases.remove(&sym);
        }
    }

    fn visit_function(&mut self, func: &Function<'a>, flags: ScopeFlags) {
        let saved = self.sym_aliases.clone();
        // Retain only immutable outer aliases inside nested function scopes.
        self.sym_aliases
            .retain(|sym, _| !has_any_write_ref(self.scoping, *sym));
        walk::walk_function(self, func, flags);
        self.sym_aliases = saved;
    }

    fn visit_arrow_function_expression(&mut self, arrow: &ArrowFunctionExpression<'a>) {
        let saved = self.sym_aliases.clone();
        self.sym_aliases
            .retain(|sym, _| !has_any_write_ref(self.scoping, *sym));
        walk::walk_arrow_function_expression(self, arrow);
        self.sym_aliases = saved;
    }

    fn visit_expression(&mut self, expr: &Expression<'a>) {
        let span = expr.span();
        if (span.start as usize) < self.skip_until {
            return;
        }
        if span_overlaps_any(span, self.protected_spans) {
            return;
        }

        // 0. Pass-1 runtime ground-truth monomorphic call replacement (WP2/WP4).
        if let Expression::CallExpression(call) = expr
            && let Some(lit) = self.runtime_call_map.get(&(call.span.start, call.span.end))
            && self.push_edit(call.span, lit.clone(), EditKind::RuntimeCall)
        {
            return;
        }

        // 0b. Clean up dead local inline-alias sequence `((alias = outerDec), "lit")` -> `"lit"`
        // once all subsequent calls to `alias` have been folded away.
        if matches!(
            expr,
            Expression::ParenthesizedExpression(_) | Expression::SequenceExpression(_)
        ) && let Some(lit) = self.try_fold_dead_alias_sequence(expr)
            && self.push_edit(span, lit, EditKind::ConstantFold)
        {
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
                        | Expression::AssignmentExpression(_)
                        | Expression::ConditionalExpression(_)
                        | Expression::LogicalExpression(_)
                        | Expression::SequenceExpression(_)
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

        // 2. Decoder call evaluation (fast-path string/byte decoders, scope-exact SymbolId
        // aliases, inline assignment `(alias = outerDec)(arg)`, and pure HermeticEngine).
        if let Expression::CallExpression(call) = expr {
            // 2a. Inline assignment call target: `(alias = outerDec)(2)`
            if let Expression::AssignmentExpression(assign) = unwrap_parens(&call.callee)
                && assign.operator.as_str() == "="
                && let Some(target) = self.resolve_decoder_target(&assign.right)
                && let Some(lhs_sym) = assign
                    .left
                    .as_simple_assignment_target()
                    .and_then(|t| resolve_simple_target_symbol(self.scoping, t))
            {
                self.sym_aliases.insert(lhs_sym, target.clone());
                if let Some((lit, kind)) = self.eval_decoder_call(&target, call) {
                    let assign_src = safe_slice(self.source, assign.span);
                    let replacement = format!("(({assign_src}), {lit})");
                    if self.push_edit(call.span, replacement, kind) {
                        return;
                    }
                }
            }

            // 2b. Identifier call target: direct fast-path, SymbolId alias, or HermeticEngine.
            if let Expression::Identifier(callee_id) = unwrap_parens(&call.callee) {
                let callee_sym = resolve_ident_symbol(self.scoping, callee_id);
                let aliased = callee_sym.and_then(|s| self.sym_aliases.get(&s).cloned());
                let name = callee_id.name.as_str();

                // Prefer aliased target first (handles self-shadowing `var d = outerDec, d = [d(0)]`).
                if let Some(target) = aliased {
                    if let Some((lit, kind)) = self.eval_decoder_call(&target, call)
                        && self.push_edit(call.span, lit, kind)
                    {
                        return;
                    }
                } else {
                    // Fast-path string-array decoder (only when name is unshadowed across scopes).
                    let fast_str = if self.is_unshadowed_name(name) && self.decoders.contains_key(name) {
                        self.eval_decoder_call(&DecoderTarget::FastString(name.to_owned()), call)
                    } else {
                        None
                    };
                    if let Some((lit, kind)) = fast_str
                        && self.push_edit(call.span, lit, kind)
                    {
                        return;
                    }

                    let fast_byte =
                        if self.is_unshadowed_name(name) && self.byte_decoders.contains_key(name) {
                            self.eval_decoder_call(&DecoderTarget::FastByte(name.to_owned()), call)
                        } else {
                            None
                        };
                    if let Some((lit, kind)) = fast_byte
                        && self.push_edit(call.span, lit, kind)
                    {
                        return;
                    }

                    if let Some(sym) = callee_sym
                        && self.hermetic.contains(sym)
                        && let Some((lit, kind)) =
                            self.eval_decoder_call(&DecoderTarget::Hermetic(sym), call)
                        && self.push_edit(call.span, lit, kind)
                    {
                        return;
                    }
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

fn run_single_pass<'a>(
    current: &'a str,
    program: &'a Program<'a>,
    protected_fn_ids: &HashSet<u32>,
    runtime_call_map: &HashMap<(u32, u32), String>,
    stats: &mut TransformStats,
    seen_arrays: &mut HashSet<String>,
) -> Option<String> {
    let semantic_ret = SemanticBuilder::new().build(program);
    let scoping = semantic_ret.semantic.scoping();
    let (indexed_fns, mut observed_syms, _) =
        analyze_functions_and_self_reflection(program, scoping, &[]);
    let mut protected_spans = Vec::new();
    for f in &indexed_fns {
        if f.source_text_observed || protected_fn_ids.contains(&f.function_id) {
            protected_spans.push(f.span);
            if let Some(sym) = f.symbol_id {
                observed_syms.insert(sym);
            }
        }
    }

    let mut hermetic = HermeticEngine::build(current, program, scoping, &observed_syms);

    let mut analyzer = StringArrayAnalyzer::new(current);
    analyzer.visit_program(program);

    // Filter out any string array, byte table, or decoder that was reassigned/mutated.
    analyzer
        .string_arrays
        .retain(|name, _| !analyzer.reassigned.contains(name));
    analyzer
        .byte_tables
        .retain(|name, _| !analyzer.reassigned.contains(name) && !analyzer.mutated_tables.contains(name));
    analyzer
        .string_transforms
        .retain(|name, _| name == "atob" || !analyzer.reassigned.contains(name));
    analyzer.decoders.retain(|name, dec| {
        !analyzer.reassigned.contains(name)
            && dec
                .wrapper_fns
                .iter()
                .all(|w| analyzer.string_transforms.contains_key(w))
    });
    analyzer.byte_decoders.retain(|name, dec| {
        !analyzer.reassigned.contains(name) && analyzer.byte_tables.contains_key(&dec.table_name)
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
    for dec in analyzer.byte_decoders.values() {
        seen_arrays.insert(dec.table_name.clone());
    }

    let mut collector = EditCollector::new(
        current,
        scoping,
        &protected_spans,
        runtime_call_map,
        &mut hermetic,
        &analyzer,
    );
    collector.visit_program(program);

    if collector.edits.is_empty() {
        return None;
    }

    let mut folded = 0usize;
    let mut lookups = 0usize;
    let mut hermetic_calls = 0usize;
    let mut runtime_calls = 0usize;
    let mut members = 0usize;
    for edit in &collector.edits {
        match edit.kind {
            EditKind::ConstantFold => folded += 1,
            EditKind::StringLookup => lookups += 1,
            EditKind::HermeticCall => {
                hermetic_calls += 1;
                lookups += 1;
            }
            EditKind::RuntimeCall => {
                runtime_calls += 1;
                lookups += 1;
            }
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
    stats.hermetic_calls_decoded += hermetic_calls;
    stats.runtime_calls_replaced += runtime_calls;
    stats.member_accesses_simplified += members;
    Some(candidate)
}

/// Runs non-destructive fixed-point deobfuscation passes on `original`,
/// honoring `options.runtime_call_values` (on Pass 1) and `protected_fn_ids`
/// (`SOURCE_TEXT_OBSERVED` and skipped functions). Never mutates `original`.
pub fn run_deobfuscation_passes_with_options(
    original: &str,
    options: &DeobOptions,
    protected_fn_ids: &HashSet<u32>,
) -> (String, TransformStats) {
    let mut current = original.to_owned();
    let mut stats = TransformStats::default();
    let mut seen_arrays = HashSet::new();
    let pass0_runtime = validate_runtime_call_values(original, &options.runtime_call_values);
    let empty_runtime = HashMap::new();

    for pass_idx in 0..options.max_passes.max(1) {
        let allocator = Allocator::default();
        let parsed = parse_js_auto(&allocator, &current);
        if !parsed.diagnostics.is_empty() {
            break;
        }
        stats.passes_run += 1;
        let runtime_map = if pass_idx == 0 {
            &pass0_runtime
        } else {
            &empty_runtime
        };
        match run_single_pass(
            &current,
            &parsed.program,
            protected_fn_ids,
            runtime_map,
            &mut stats,
            &mut seen_arrays,
        ) {
            Some(next) if next != current => current = next,
            _ => break,
        }
    }

    stats.string_arrays_decoded = seen_arrays.len();
    (current, stats)
}

/// Runs non-destructive fixed-point deobfuscation passes on `original`,
/// returning `(deobfuscated_source, stats)`. Never mutates `original`.
pub fn run_deobfuscation_passes(
    original: &str,
    max_passes: usize,
) -> (String, TransformStats) {
    let opts = DeobOptions {
        max_passes,
        ..DeobOptions::default()
    };
    run_deobfuscation_passes_with_options(original, &opts, &HashSet::new())
}
