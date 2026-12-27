//! Non-destructive JavaScript AST analyzer, deobfuscator, and pretty-formatter
//! powered by Oxc (`oxc_parser`, `oxc_semantic`, `oxc_ast_visit`, `oxc_codegen`).

pub mod facts;
pub mod format;
pub mod hermetic_eval;
pub mod ir;
pub mod normalize;
pub mod passes;
pub mod types;
pub mod vm_lifter;

use std::collections::HashSet;

use oxc_allocator::Allocator;
use oxc_parser::Parser;
use oxc_span::SourceType;

pub use types::{
    CallSiteFact, DEFAULT_MAX_INPUT_BYTES, DEFAULT_MAX_PASSES, DeobError, DeobLevel, DeobOptions,
    DeobOutput, FunctionFact, MonomorphicCallSiteFact, OffsetMapping, SourceFacts, SpanRange,
    StringFact, TransformStats, VmDispatcherCandidate,
};
pub use vm_lifter::{
    OpcodeSummary, VmLiftMode, VmTraceLiftRequest, VmTraceLiftResult, VmTraceOp, VmTraceStep,
    lift_vm_dispatch_trace,
};

/// Analyze, non-destructively deobfuscate, and pretty-format raw JS bytes.
/// The input slice is never mutated.
pub fn analyze_js_bytes(bytes: &[u8], options: &DeobOptions) -> Result<DeobOutput, DeobError> {
    if bytes.len() > options.max_bytes {
        return Err(DeobError::InputTooLarge {
            actual: bytes.len(),
            limit: options.max_bytes,
        });
    }
    let source = String::from_utf8(bytes.to_vec())?;
    analyze_js(&source, options)
}

pub(crate) fn parse_js_auto<'a>(
    allocator: &'a Allocator,
    source: &'a str,
) -> oxc_parser::ParserReturn<'a> {
    let parsed = Parser::new(allocator, source, SourceType::unambiguous()).parse();
    if parsed.diagnostics.is_empty() {
        return parsed;
    }
    let script_parsed = Parser::new(allocator, source, SourceType::script()).parse();
    if script_parsed.diagnostics.len() < parsed.diagnostics.len() {
        return script_parsed;
    }
    parsed
}

/// Analyze, non-destructively deobfuscate, and pretty-format a JS source string.
pub fn analyze_js(source: &str, options: &DeobOptions) -> Result<DeobOutput, DeobError> {
    if source.len() > options.max_bytes {
        return Err(DeobError::InputTooLarge {
            actual: source.len(),
            limit: options.max_bytes,
        });
    }

    let allocator = Allocator::default();
    let parsed = parse_js_auto(&allocator, source);
    let parse_errors: Vec<String> = parsed.diagnostics.iter().map(ToString::to_string).collect();
    let original_facts =
        facts::extract_facts_with_runtime_spans(source, &parsed.program, &options.self_reflection_spans);

    // Identify `SOURCE_TEXT_OBSERVED` functions (static + runtime self-reflection spans)
    // and collect their exact original substrings so anti-tamper self-hashers are preserved verbatim.
    let mut observed_fn_ids: HashSet<u32> = HashSet::new();
    let mut observed_original_slices: Vec<&str> = Vec::new();
    for f in &original_facts.functions {
        if f.source_text_observed {
            observed_fn_ids.insert(f.function_id);
            let s = f.start as usize;
            let e = f.end as usize;
            if s < e && e <= source.len() && source.is_char_boundary(s) && source.is_char_boundary(e)
            {
                observed_original_slices.push(&source[s..e]);
            }
        }
    }

    let mut aggressive_skip_ids = observed_fn_ids.clone();
    aggressive_skip_ids.extend(options.skip_aggressive_fn_ids.iter().copied());

    let effective_level = options.effective_level();
    let (deobfuscated_code, transforms) =
        if effective_level == DeobLevel::PrettyOnly || !parse_errors.is_empty() {
            let stats = TransformStats {
                self_reflection_guarded_fns: observed_fn_ids.len(),
                ..TransformStats::default()
            };
            (source.to_owned(), stats)
        } else {
            let (mut code, mut stats) =
                passes::run_deobfuscation_passes_with_options(source, options, &observed_fn_ids);
            code = normalize::normalize_identifiers_and_members(&code, &observed_fn_ids, &mut stats);
            if matches!(
                effective_level,
                DeobLevel::SsaFold | DeobLevel::StructuredClean
            ) {
                code = ir::run_ir_passes(&code, effective_level, &aggressive_skip_ids, &mut stats);
            }
            stats.self_reflection_guarded_fns = observed_fn_ids.len();

            // Fail-closed invariant: every `SOURCE_TEXT_OBSERVED` function substring MUST remain verbatim.
            let all_observed_preserved = observed_original_slices
                .iter()
                .all(|orig_slice| code.contains(orig_slice));
            if !all_observed_preserved {
                code = source.to_owned();
                stats = TransformStats {
                    self_reflection_guarded_fns: observed_fn_ids.len(),
                    ..TransformStats::default()
                };
            }
            (code, stats)
        };

    // Re-extract facts after deobfuscation so newly decoded strings/calls are visible,
    // preserving `self_reflection_warnings` and `source_text_observed` annotations from original source.
    let final_facts = if deobfuscated_code != source {
        let post_alloc = Allocator::default();
        let post_parsed = parse_js_auto(&post_alloc, &deobfuscated_code);
        if post_parsed.diagnostics.is_empty() {
            let mut post_facts = facts::extract_facts(&deobfuscated_code, &post_parsed.program);
            for f in &mut post_facts.functions {
                if observed_fn_ids.contains(&f.function_id) {
                    f.source_text_observed = true;
                }
            }
            for warn in &original_facts.self_reflection_warnings {
                if !post_facts.self_reflection_warnings.contains(warn) {
                    post_facts.self_reflection_warnings.push(warn.clone());
                }
            }
            post_facts
        } else {
            original_facts
        }
    } else {
        original_facts
    };

    let (pretty_code, offset_map) = format::pretty_format_with_map(
        &deobfuscated_code,
        &deobfuscated_code,
        &options.source_filename,
        options.include_offset_map,
    );

    Ok(DeobOutput {
        original_bytes: source.len(),
        parse_errors,
        facts: final_facts,
        transforms,
        deobfuscated_code,
        pretty_code,
        offset_map,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn folds_constants_and_hex_strings_without_mutating_original() {
        let input = r#"
const key = "tok" + "en_" + (0x10 + 0x20);
const greeting = "\x68\x65\x6c\x6c\x6f";
const flag = !0;
const ua = window["navigator"]["userAgent"];
"#;
        let snapshot = input.to_owned();
        let out = analyze_js(input, &DeobOptions::default()).expect("deobfuscation succeeds");
        assert_eq!(input, snapshot, "original source must remain untouched");
        assert!(out.parse_errors.is_empty());
        assert!(out.deobfuscated_code.contains("\"token_48\""));
        assert!(out.deobfuscated_code.contains("\"hello\""));
        assert!(out.deobfuscated_code.contains("const flag = true;"));
        assert!(out.deobfuscated_code.contains("window.navigator.userAgent"));
        assert!(out.transforms.constants_folded >= 3);
        assert!(out.transforms.member_accesses_simplified >= 2);
        assert!(!out.offset_map.is_empty());
    }

    #[test]
    fn decodes_string_array_and_offset_helper_function() {
        let obfuscated = r#"
const _0x1234 = ["userAgent", "fetch", "https://api.example.test/v1", "POST"];
function _0x5678(idx) {
    idx = idx - 0x100;
    return _0x1234[idx];
}
function sendToken() {
    const method = _0x5678(0x103);
    const url = _0x5678(0x102);
    const ua = navigator[_0x5678(0x100)];
    return window[_0x5678(0x101)](url, { method, ua });
}
"#;
        let out = analyze_js(obfuscated, &DeobOptions::default()).expect("deobfuscation succeeds");
        assert!(out.parse_errors.is_empty());
        assert_eq!(out.transforms.string_arrays_decoded, 1);
        assert!(out.transforms.string_lookups_replaced >= 4);
        assert!(out.deobfuscated_code.contains("\"POST\""));
        assert!(out.deobfuscated_code.contains("\"https://api.example.test/v1\""));
        assert!(out.deobfuscated_code.contains("navigator.userAgent"));
        assert!(out.deobfuscated_code.contains("window.fetch"));
        assert!(out.facts.functions.iter().any(|f| f.name == "sendToken"));
    }

    #[test]
    fn detects_vm_switch_while_dispatcher_and_facts() {
        let vm_fixture = r#"
function runVm(ops) {
    let ip = 0;
    const stack = [];
    while (ip < ops.length) {
        switch (ops[ip++]) {
            case 0:
                stack.push("init");
                break;
            case 1:
                stack.push(42);
                break;
            case 2:
                return stack.pop();
            default:
                break;
        }
    }
}
runVm([0, 1, 2]);
"#;
        let out = analyze_js(vm_fixture, &DeobOptions::default()).expect("vm fixture succeeds");
        assert!(out.parse_errors.is_empty());
        assert_eq!(out.facts.vm_dispatchers.len(), 1);
        let disp = &out.facts.vm_dispatchers[0];
        assert_eq!(disp.loop_kind, "while");
        assert_eq!(disp.switch_cases, 4);
        assert!(disp.discriminant.contains("ops[ip++]"));
        assert!(out.facts.call_sites.iter().any(|c| c.callee == "runVm"));
    }

    #[test]
    fn enforces_max_input_bytes_fail_closed() {
        let opts = DeobOptions {
            max_bytes: 16,
            ..DeobOptions::default()
        };
        let err = analyze_js("const x = 'this string is longer than 16 bytes';", &opts)
            .expect_err("oversized input must fail");
        assert!(matches!(err, DeobError::InputTooLarge { .. }));
    }

    #[test]
    fn folds_unary_booleans_after_keywords_without_token_merge() {
        let input = "function f(){return!1}function g(){return!0}switch(x){case!0:break;}function h(a,b){if((!0)in b)throw!1;return(1+2)+(a-(-5));}";
        let out = analyze_js(input, &DeobOptions::default()).expect("deobfuscation succeeds");
        assert!(out.parse_errors.is_empty());
        assert!(out.deobfuscated_code.contains("return false"));
        assert!(out.deobfuscated_code.contains("return true"));
        assert!(out.deobfuscated_code.contains("case true:"));
        assert!(out.deobfuscated_code.contains("throw false"));
        assert!(out.deobfuscated_code.contains("true in b"));
        assert!(out.deobfuscated_code.contains("return 3"));
        assert!(!out.deobfuscated_code.contains("returnfalse"));
        assert!(!out.deobfuscated_code.contains("returntrue"));
        assert!(!out.deobfuscated_code.contains("casetrue"));
        assert!(!out.deobfuscated_code.contains("throwfalse"));
        assert!(!out.deobfuscated_code.contains("truein"));

        // Confirm rewritten output still parses with zero diagnostics.
        let alloc = Allocator::default();
        let reparsed = parse_js_auto(&alloc, &out.deobfuscated_code);
        assert!(
            reparsed.diagnostics.is_empty(),
            "deobfuscated output had parse errors: {:?}",
            reparsed.diagnostics
        );
    }

    #[test]
    fn decodes_rotated_base64_string_array_with_function_expression_wrapper() {
        let fixture = r#"
(function(root) {
  var _0x4a1f = ["L2FwaS8=", "c2ln", "ZmV0Y2g=", "Og==", "L3N0YXRpYy9oZWxwZXIud2FzbQ==", "bWl4X3RhZw=="];
  (function(arr, rot) {
    var dec = function(n) { while (--n >= 0) { arr.push(arr.shift()); } };
    dec(rot);
  })(_0x4a1f, 3);
  function _0x3c9a(b64) {
    var ch = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    return atob(b64) + ch.slice(0, 0);
  }
  var _0x1b2c = function(idx) { return _0x3c9a(_0x4a1f[idx]); };
  var url = _0x1b2c(1);
  var fnName = _0x1b2c(2);
  var sep = _0x1b2c(0);
  var f = root[_0x1b2c(5)];
  return f(url + sep + _0x1b2c(3) + _0x1b2c(4) + fnName);
})(globalThis);
"#;
        let out = analyze_js(fixture, &DeobOptions::default()).expect("deobfuscation succeeds");
        assert!(out.parse_errors.is_empty());
        assert_eq!(out.transforms.string_arrays_decoded, 1);
        assert!(out.transforms.string_lookups_replaced >= 6);
        assert!(out.deobfuscated_code.contains("\":\""));
        assert!(out.deobfuscated_code.contains("\"/static/helper.wasm\""));
        assert!(out.deobfuscated_code.contains("\"mix_tag\""));
        assert!(out.deobfuscated_code.contains("\"/api/\""));
        assert!(out.deobfuscated_code.contains("\"sig\""));
        assert!(out.deobfuscated_code.contains("root.fetch"));
    }

    #[test]
    fn decodes_right_rotated_atob_string_array() {
        let fixture = r#"
const _arr = ["Z29vZA==", "YmFk", "aGVsbG8="];
(function(a, n) { while (n--) { a.unshift(a.pop()); } })(_arr, 1);
const pick = (i) => window.atob(_arr[i]);
const msg = pick(0) + "_" + pick(1);
"#;
        let out = analyze_js(fixture, &DeobOptions::default()).expect("right-rot deob succeeds");
        assert!(out.parse_errors.is_empty());
        assert!(out.transforms.string_lookups_replaced >= 2);
        assert!(out.deobfuscated_code.contains("\"hello_good\""));
    }

    #[test]
    fn decodes_for_loop_left_and_right_rotations() {
        let fixture = r#"
const _left = ["c", "d", "a", "b"];
for (let i = 0; i < 2; i++) {
    _left.push(_left.shift());
}
const _right = ["two", "three", "one"];
for (var j = 1; j <= 1; j += 1) {
    _right.unshift(_right.pop());
}
const pickL = (idx) => _left[idx];
const pickR = (idx) => _right[idx];
const combined = pickL(0) + pickL(1) + "_" + pickR(0) + pickR(1);
"#;
        let out = analyze_js(fixture, &DeobOptions::default()).expect("for-rot deob succeeds");
        assert!(out.parse_errors.is_empty());
        assert!(out.deobfuscated_code.contains("\"ab_onetwo\""));
        let alloc = Allocator::default();
        assert!(parse_js_auto(&alloc, &out.deobfuscated_code).diagnostics.is_empty());
    }

    #[test]
    fn decodes_custom_base64_alphabet_and_single_byte_xor() {
        let fixture = r#"
const _tbl = ["XOnY", "Uc0F"];
function _customB64Xor(s) {
    const a = "zyxwvutsrqponmlkjihgfedcbaZYXWVUTSRQPONMLKJIHGFEDCBA9876543210-_";
    let out = "", buf = 0, bits = 0;
    for (let i = 0; i < s.length; i++) {
        const v = a.indexOf(s[i]);
        if (v < 0) continue;
        buf = (buf << 6) | v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out += String.fromCharCode(((buf >> bits) & 255) ^ 0x3a);
        }
    }
    return out;
}
function _dec(idx) {
    return _customB64Xor(_tbl[idx - 10]);
}
const msg = _dec(10);
const method = _dec(11);
"#;
        let out = analyze_js(fixture, &DeobOptions::default()).expect("custom b64 xor succeeds");
        assert!(out.parse_errors.is_empty());
        assert!(out.deobfuscated_code.contains("const msg = \"Hi!\";"));
        assert!(out.deobfuscated_code.contains("const method = \"GET\";"));
        let alloc = Allocator::default();
        assert!(parse_js_auto(&alloc, &out.deobfuscated_code).diagnostics.is_empty());
    }

    #[test]
    fn decodes_integer_byte_table_xor_add_index_rolling_and_length_prefixed() {
        let fixture = r#"
const T1 = new Uint8Array([0x2e, 0x35, 0x31, 0x3f, 0x34]);
function decConst(off, len) {
    const buf = new Uint8Array(len);
    for (let i = 0; i < len; i++) {
        buf[i] = T1[off + i] ^ 0x5a;
    }
    return new TextDecoder().decode(buf);
}

const T2 = [0x52, 0x4b, 0x44, 0x4a];
function decAddIdx(off, len) {
    let out = "";
    for (let i = 0; i < len; i++) {
        out += String.fromCharCode(T2[off + i] ^ ((0x21 + i) & 0xff));
    }
    return out;
}

const T3 = new Uint8Array([0x60, 0x78, 0x6d, 0x51]);
function decRollLinear(off, len) {
    let k = 0x10;
    let out = "";
    for (let i = 0; i < len; i++) {
        out += String.fromCharCode(T3[off + i] ^ k);
        k = (k + 7) & 0xff;
    }
    return out;
}

const T4 = [0x20, 0x50, 0x39];
function decRollCipher(off, len) {
    let k = 0x41;
    let out = "";
    for (let i = 0; i < len; i++) {
        const b = T4[off + i];
        out += String.fromCharCode(b ^ k);
        k = b;
    }
    return out;
}

const T5 = [2, 0x45, 0x02, 2, 0x5c, 0x58];
function decLenPrefixed(off) {
    const len = T5[off];
    let out = "";
    for (let i = 0; i < len; i++) {
        out += String.fromCharCode(T5[off + 1 + i] ^ 0x33);
    }
    return out;
}

const T6 = [0x78, 0x75, 0];
function decNullTerm(off) {
    let out = "";
    for (let i = off; T6[i] !== 0; i++) {
        out += String.fromCharCode(T6[i] ^ 0x11);
    }
    return out;
}

const a = decConst(0, 5);
const b = decAddIdx(0, 4);
const c = decRollLinear(0, 4);
const d = decRollCipher(0, 3);
const e = decLenPrefixed(0) + "_" + decLenPrefixed(3);
const f = decNullTerm(0);
"#;
        let out = analyze_js(fixture, &DeobOptions::default()).expect("byte-table deob succeeds");
        assert!(out.parse_errors.is_empty());
        assert!(out.deobfuscated_code.contains("const a = \"token\";"));
        assert!(out.deobfuscated_code.contains("const b = \"sign\";"));
        assert!(out.deobfuscated_code.contains("const c = \"post\";"));
        assert!(out.deobfuscated_code.contains("const d = \"api\";"));
        assert!(out.deobfuscated_code.contains("const e = \"v1_ok\";"));
        assert!(out.deobfuscated_code.contains("const f = \"id\";"));
        assert_eq!(out.transforms.string_arrays_decoded, 6);
        let alloc = Allocator::default();
        assert!(parse_js_auto(&alloc, &out.deobfuscated_code).diagnostics.is_empty());
    }

    #[test]
    fn detects_non_loop_jsvmp_dispatchers_in_facts() {
        let fixture = r#"
const opTable = [
    (s) => s + 1,
    (s) => s + 2,
    (s) => s + 3,
    (s) => s + 4,
    (s) => s + 5,
    (s) => s + 6,
    (s) => s + 7,
    (s) => s + 8
];
const objHandlers = {
    h0() { return 0; },
    h1() { return 1; },
    h2: () => 2,
    h3: () => 3,
    h4: () => 4,
    h5: () => 5,
    h6: () => 6,
    h7: () => 7
};
function runTable(op, st) {
    return opTable[op](st);
}
function runIfElse(opcode) {
    if (opcode === 0) { return 10; }
    else if (opcode === 1) { return 11; }
    else if (opcode === 2) { return 12; }
    else if (opcode === 3) { return 13; }
    else if (opcode === 4) { return 14; }
    else if (opcode === 5) { return 15; }
    else if (opcode === 6) { return 16; }
    else if (opcode === 7) { return 17; }
    else { return -1; }
}
function stepVm(op, acc) {
    switch (op) {
        case 0: return stepVm(1, acc + 1);
        case 1: return () => stepVm(2, acc * 2);
        case 2: return acc + 2;
        case 3: return acc + 3;
        case 4: return acc + 4;
        case 5: return acc + 5;
        default: return acc;
    }
}
"#;
        let out = analyze_js(fixture, &DeobOptions::default()).expect("facts extraction succeeds");
        assert!(out.parse_errors.is_empty());

        let table_disps: Vec<_> = out
            .facts
            .vm_dispatchers
            .iter()
            .filter(|d| d.kind == "handler_table_dispatcher")
            .collect();
        assert!(
            table_disps.iter().any(|d| d.discriminant == "opTable" && d.switch_cases == 8),
            "expected opTable handler_table_dispatcher: {table_disps:?}"
        );
        assert!(
            table_disps.iter().any(|d| d.discriminant == "objHandlers" && d.switch_cases == 8),
            "expected objHandlers handler_table_dispatcher: {table_disps:?}"
        );
        assert!(
            table_disps.iter().any(|d| d.discriminant == "opTable[op]" && d.switch_cases == 8),
            "expected opTable[op] call-site handler_table_dispatcher: {table_disps:?}"
        );

        let if_chains: Vec<_> = out
            .facts
            .vm_dispatchers
            .iter()
            .filter(|d| d.kind == "if_else_opcode_chain")
            .collect();
        assert_eq!(if_chains.len(), 1, "head-only emission expected: {if_chains:?}");
        assert_eq!(if_chains[0].discriminant, "opcode");
        assert_eq!(if_chains[0].switch_cases, 8);

        let rec_switches: Vec<_> = out
            .facts
            .vm_dispatchers
            .iter()
            .filter(|d| d.kind == "recursive_switch_dispatcher")
            .collect();
        assert_eq!(rec_switches.len(), 1, "expected recursive_switch_dispatcher: {rec_switches:?}");
        assert_eq!(rec_switches[0].loop_kind, "recursive");
        assert_eq!(rec_switches[0].discriminant, "op");
        assert_eq!(rec_switches[0].switch_cases, 7);
    }

    // -----------------------------------------------------------------------
    // Milestone M7 Mandatory Multi-Site Edge-Case Test Matrix (WP1-WP3, WP5)
    // -----------------------------------------------------------------------

    #[test]
    fn edge_case_1_left_to_right_side_effect_ordering() {
        let input = r#"
function ordered() {
    let t0 = log("A");
    let t1 = log("B");
    return t1 + t0;
}
"#;
        let opts = DeobOptions {
            level: DeobLevel::SsaFold,
            ..DeobOptions::default()
        };
        let out = analyze_js(input, &opts).expect("ssa fold succeeds");
        assert!(out.parse_errors.is_empty());
        let pos_a = out
            .deobfuscated_code
            .find("log(\"A\")")
            .expect("log(A) must be present");
        let pos_b = out
            .deobfuscated_code
            .find("log(\"B\")")
            .expect("log(B) must be present");
        assert!(
            pos_a < pos_b,
            "log(\"A\") MUST remain strictly before log(\"B\"): {}",
            out.deobfuscated_code
        );
        let alloc = Allocator::default();
        assert!(parse_js_auto(&alloc, &out.deobfuscated_code).diagnostics.is_empty());
    }

    #[test]
    fn edge_case_2_indirect_call_receiver_this_preservation_and_apply_unpack() {
        let input = r#"
function indirect(obj) {
    let m = obj.getX;
    return m();
}
function applyMember(a, x, y) {
    let t0 = a.compute;
    let t1 = [];
    t1.push(x);
    t1.push(y);
    return t0.apply(a, t1);
}
function applyNull(fn, x, y) {
    return fn.apply(null, [x, y]);
}
"#;
        let opts = DeobOptions {
            level: DeobLevel::SsaFold,
            ..DeobOptions::default()
        };
        let out = analyze_js(input, &opts).expect("ssa fold succeeds");
        assert!(out.parse_errors.is_empty());
        assert!(
            out.deobfuscated_code.contains("(0, obj.getX)()"),
            "indirect call must preserve undefined receiver: {}",
            out.deobfuscated_code
        );
        assert!(
            out.deobfuscated_code.contains("a.compute(x, y)"),
            "same-receiver .apply with pushed array must unpack cleanly: {}",
            out.deobfuscated_code
        );
        assert!(
            out.deobfuscated_code.contains("fn(x, y)"),
            "null-receiver .apply on identifier must unpack cleanly: {}",
            out.deobfuscated_code
        );
        let alloc = Allocator::default();
        assert!(parse_js_auto(&alloc, &out.deobfuscated_code).diagnostics.is_empty());
    }

    #[test]
    fn edge_case_3_intentional_exception_stack_probe_preserved() {
        let input = r#"
function probeStack() {
    let dead;
    let pureUnused = 12345;
    try {
        dead = null[0];
    } catch (e) {
        return e.stack.length;
    }
    return 0;
}
"#;
        let opts = DeobOptions {
            level: DeobLevel::SsaFold,
            ..DeobOptions::default()
        };
        let out = analyze_js(input, &opts).expect("ssa fold succeeds");
        assert!(out.parse_errors.is_empty());
        assert!(
            out.deobfuscated_code.contains("null[0];"),
            "intentional exception probe null[0] MUST be preserved: {}",
            out.deobfuscated_code
        );
        assert!(
            !out.deobfuscated_code.contains("dead = null[0]"),
            "dead LHS assignment should be stripped while keeping null[0]: {}",
            out.deobfuscated_code
        );
        assert!(
            !out.deobfuscated_code.contains("pureUnused"),
            "pure dead store should be eliminated: {}",
            out.deobfuscated_code
        );
        let alloc = Allocator::default();
        assert!(parse_js_auto(&alloc, &out.deobfuscated_code).diagnostics.is_empty());
    }

    #[test]
    fn edge_case_4_new_member_of_call_precedence_guard() {
        let input = r#"
function loadMod(bytes) {
    let g = getNs("WebAssembly");
    let C = g.Module;
    let x = new C(bytes);
    return x;
}
"#;
        let opts = DeobOptions {
            level: DeobLevel::SsaFold,
            ..DeobOptions::default()
        };
        let out = analyze_js(input, &opts).expect("ssa fold succeeds");
        assert!(out.parse_errors.is_empty());
        assert!(
            out.deobfuscated_code
                .contains("new (getNs(\"WebAssembly\").Module)(bytes)"),
            "new callee containing call must be parenthesized: {}",
            out.deobfuscated_code
        );
        let alloc = Allocator::default();
        assert!(parse_js_auto(&alloc, &out.deobfuscated_code).diagnostics.is_empty());
    }

    #[test]
    fn edge_case_5_self_shadowing_inline_assign_and_multilayer_hermetic_decoders() {
        let input = r#"
const _pool = ["alpha", "beta", "gamma_", "delta"];
function outerDec(i) {
    return _pool[i];
}
function testShadow() {
    var d = outerDec, d = [d(0), d(1)];
    return d;
}
function testInlineAssign() {
    var alias;
    return (alias = outerDec)(2) + alias(3);
}
const _xorTbl = new Uint8Array([0x29, 0x3b, 0x3e, 0x3e, 0x32]);
function memoDec(idx) {
    const k = 0x5a;
    memoDec = function(j) {
        let out = "";
        for (let i = 0; i < _xorTbl.length; i++) {
            out += String.fromCharCode(_xorTbl[i] ^ ((k + j + i) & 0xff));
        }
        return out;
    };
    return memoDec(idx);
}
function w0(x, mask = 0x5a) {
    return memoDec(x ^ mask);
}
function w1(x) {
    return w0(x + 1);
}
const layered = w1(0x59);
const layered2 = w1(0x5a);
function impure(n) {
    return _pool[n] + Math.random();
}
const keepImpure = impure(0);
"#;
        let out = analyze_js(input, &DeobOptions::default()).expect("hermetic decode succeeds");
        assert!(out.parse_errors.is_empty());
        assert!(
            out.deobfuscated_code.contains("[\"alpha\", \"beta\"]"),
            "self-shadowing var declarator must resolve left-to-right: {}",
            out.deobfuscated_code
        );
        assert!(
            out.deobfuscated_code.contains("return \"gamma_delta\";"),
            "inline assignment call + subsequent alias must fold cleanly: {}",
            out.deobfuscated_code
        );
        assert!(
            out.transforms.hermetic_calls_decoded >= 2,
            "multi-layer wrapper + self-memoizing rolling XOR must decode hermetically: {}",
            out.deobfuscated_code
        );
        let expected: String = [0x29u8, 0x3b, 0x3e, 0x3e, 0x32]
            .iter()
            .enumerate()
            .map(|(i, &b)| char::from(b ^ ((0x5au8).wrapping_add(i as u8))))
            .collect();
        let expected_lit = serde_json::to_string(&expected).expect("serialize");
        let expected2: String = [0x29u8, 0x3b, 0x3e, 0x3e, 0x32]
            .iter()
            .enumerate()
            .map(|(i, &b)| char::from(b ^ ((0x5au8).wrapping_add(1).wrapping_add(i as u8))))
            .collect();
        let expected2_lit = serde_json::to_string(&expected2).expect("serialize");
        assert!(
            out.deobfuscated_code
                .contains(&format!("const layered = {expected_lit};")),
            "expected multi-layer hermetic result {expected_lit}, got:\n{}",
            out.deobfuscated_code
        );
        assert!(
            out.deobfuscated_code
                .contains(&format!("const layered2 = {expected2_lit};")),
            "expected second self-memoized hermetic result {expected2_lit}, got:\n{}",
            out.deobfuscated_code
        );
        assert!(
            out.deobfuscated_code.contains("impure(0)"),
            "impure Math.random() function must NEVER be folded hermetically: {}",
            out.deobfuscated_code
        );
        let alloc = Allocator::default();
        assert!(parse_js_auto(&alloc, &out.deobfuscated_code).diagnostics.is_empty());
    }

    #[test]
    fn edge_case_6_binary_search_logical_tree_vm_dispatcher() {
        // Synthesize a 32-leaf binary-search logical-expression dispatcher using `(cN = op < K) && (...) || (...)`
        fn build_tree(lo: usize, hi: usize, depth: usize) -> String {
            if lo + 1 == hi {
                return format!("(st[0] = st[0] + {lo})");
            }
            let mid = (lo + hi) / 2;
            let left = build_tree(lo, mid, depth + 1);
            let right = build_tree(mid, hi, depth + 1);
            format!("((c{depth} = op < {mid}) && ({left}) || ({right}))")
        }
        let tree_expr = build_tree(0, 32, 0);
        let fixture = format!(
            r#"
function runBstVm(code) {{
    let vip = 0;
    const st = [0, 0, 0];
    let c0, c1, c2, c3, c4;
    while (vip < code.length) {{
        let op = code[vip++];
        {tree_expr};
    }}
    return st[0];
}}
"#
        );
        let out = analyze_js(&fixture, &DeobOptions::default()).expect("bst vm analysis succeeds");
        assert!(out.parse_errors.is_empty());
        let bst = out
            .facts
            .vm_dispatchers
            .iter()
            .find(|d| d.kind == "binary_search_tree_dispatcher")
            .expect("must detect binary_search_tree_dispatcher");
        assert!(
            bst.switch_cases >= 32,
            "expected >= 32 dispatch leaves, got {}",
            bst.switch_cases
        );
        assert_eq!(bst.vip_symbol.as_deref(), Some("vip"));
        assert!(
            bst.shared_state_symbols.iter().any(|s| s == "st"),
            "expected shared VState 'st': {:?}",
            bst.shared_state_symbols
        );
        assert!(
            bst.confidence_score >= 0.85,
            "expected high 3-invariant confidence score, got {}",
            bst.confidence_score
        );
    }

    #[test]
    fn edge_case_7_trampoline_while_loop_and_irreducible_switch_fallback() {
        let trampoline_loop = r#"
function sumPositive(arr) {
    let i = 0;
    let sum = 0;
    let pc = 0;
    for (;;) {
        switch (pc) {
            case 0:
                if (i < arr.length) { pc = 10; } else { pc = 99; }
                break;
            case 10:
                pc = 20;
                break;
            case 20:
                if (arr[i] > 0) { pc = 30; } else { pc = 40; }
                break;
            case 30:
                sum += arr[i];
                pc = 40;
                break;
            case 40:
                i++;
                pc = 0;
                break;
            case 99:
                return sum;
        }
    }
}
"#;
        let opts = DeobOptions {
            level: DeobLevel::StructuredClean,
            ..DeobOptions::default()
        };
        let out = analyze_js(trampoline_loop, &opts).expect("trampoline structuring succeeds");
        assert!(out.parse_errors.is_empty());
        assert!(
            out.transforms.cfg_switches_structured >= 1,
            "expected cfg_switches_structured >= 1"
        );
        assert!(
            !out.deobfuscated_code.contains("switch"),
            "trampoline loop switch MUST collapse 100% into native while/if:\n{}",
            out.deobfuscated_code
        );
        assert!(
            out.deobfuscated_code.contains("while (i < arr.length)"),
            "expected native while loop:\n{}",
            out.deobfuscated_code
        );
        assert!(
            out.deobfuscated_code.contains("if (arr[i] > 0)"),
            "expected nested native if:\n{}",
            out.deobfuscated_code
        );
        let alloc = Allocator::default();
        assert!(parse_js_auto(&alloc, &out.deobfuscated_code).diagnostics.is_empty());

        // Irreducible 2-entry cycle: entry(0) -> 1 | 2, 1 <-> 2, 1|2 -> 3(return)
        let irreducible = r#"
function irred(flag, x) {
    let pc = 0;
    for (;;) {
        switch (pc) {
            case 0:
                pc = flag ? 1 : 2;
                break;
            case 1:
                x += 1;
                if (x > 10) { pc = 3; } else { pc = 2; }
                break;
            case 2:
                x *= 2;
                if (x > 20) { pc = 3; } else { pc = 1; }
                break;
            case 3:
                return x;
        }
    }
}
"#;
        let out_ir = analyze_js(irreducible, &opts).expect("irreducible CFG must not hang");
        assert!(out_ir.parse_errors.is_empty());
        assert!(
            out_ir.deobfuscated_code.contains("switch (pc)"),
            "irreducible cycle must isolate into minimal local switch:\n{}",
            out_ir.deobfuscated_code
        );
        assert!(
            !out_ir.deobfuscated_code.contains("case 0:")
                && !out_ir.deobfuscated_code.contains("case 3:"),
            "entry (0) and return trampoline (3) should be lifted/folded out of minimal switch:\n{}",
            out_ir.deobfuscated_code
        );
        let alloc2 = Allocator::default();
        assert!(parse_js_auto(&alloc2, &out_ir.deobfuscated_code).diagnostics.is_empty());
    }

    #[test]
    fn edge_case_8_function_prototype_tostring_self_hash_guard() {
        let protected_fn = "function guardedFn() { const x = 1 + 2; const y = window[\"navigator\"]; return x; }";
        let normal_fn = "function normalFn() { const a = 1 + 2; return a; }";
        let input = format!(
            "{protected_fn}\n{normal_fn}\nconst sig = guardedFn.toString().length;\n"
        );
        let opts = DeobOptions {
            level: DeobLevel::StructuredClean,
            ..DeobOptions::default()
        };
        let out = analyze_js(&input, &opts).expect("self-reflection guarded deob succeeds");
        assert!(out.parse_errors.is_empty());
        assert!(
            out.deobfuscated_code.contains(protected_fn),
            "SOURCE_TEXT_OBSERVED function MUST remain verbatim byte-for-byte:\n{}",
            out.deobfuscated_code
        );
        assert!(
            out.deobfuscated_code.contains("return 3;"),
            "non-observed sibling function should still be folded:\n{}",
            out.deobfuscated_code
        );
        assert!(out.transforms.self_reflection_guarded_fns >= 1);
        assert!(!out.facts.self_reflection_warnings.is_empty());
        assert!(
            out.facts
                .functions
                .iter()
                .any(|f| f.name == "guardedFn" && f.source_text_observed)
        );
    }

    #[test]
    fn normalizes_hostile_unicode_homoglyphs_preserves_shorthand_eval_proto_and_numeric_member() {
        assert!(normalize::is_hostile_identifier("\u{E001}"));
        assert!(normalize::is_hostile_identifier("\u{FC5E}"));
        assert!(normalize::is_hostile_identifier("a\u{200C}b"));
        assert!(normalize::is_hostile_identifier("Il1O0_Il1O0_Il1O"));
        assert!(!normalize::is_hostile_identifier("normalVar123"));

        let input = "function demo(obj) {\n  const a\u{200C}b = 1[\"toString\"]();\n  const \u{FC5E} = 42;\n  const Il1O0_Il1O0_Il1O = a\u{200C}b + \u{FC5E};\n  const { \u{FC5F} = a\u{200C}b } = obj;\n  const packed = { \u{FC5E}, [\"__proto__\"]: obj };\n  return [Il1O0_Il1O0_Il1O, \u{FC5F}, packed];\n}\nfunction withEval() {\n  const \u{FB50} = 7;\n  return eval(\"1\");\n}\n";
        let out = analyze_js(input, &DeobOptions::default()).expect("normalize succeeds");
        assert!(out.parse_errors.is_empty());
        assert!(
            out.transforms.identifiers_normalized >= 4,
            "expected >= 4 hostile identifiers renamed, got {}",
            out.transforms.identifiers_normalized
        );
        assert!(
            out.deobfuscated_code.contains("\"\u{FC5F}\": _u")
                && !out.deobfuscated_code.contains("= a\u{200C}b"),
            "destructuring default initializer must also be renamed:\n{}",
            out.deobfuscated_code
        );
        assert!(
            out.deobfuscated_code.contains("(1).toString()"),
            "numeric literal computed member must parenthesize as (1).toString():\n{}",
            out.deobfuscated_code
        );
        assert!(
            out.deobfuscated_code.contains("[\"__proto__\"]: obj"),
            "computed __proto__ object literal property MUST remain untouched:\n{}",
            out.deobfuscated_code
        );
        assert!(
            out.deobfuscated_code.contains("\"\u{FC5E}\": _u"),
            "shorthand property key MUST be preserved when renaming hostile identifier:\n{}",
            out.deobfuscated_code
        );
        assert!(
            out.deobfuscated_code.contains("const \u{FB50} = 7;"),
            "direct eval scope MUST NOT have its local bindings renamed:\n{}",
            out.deobfuscated_code
        );
        let alloc = Allocator::default();
        assert!(parse_js_auto(&alloc, &out.deobfuscated_code).diagnostics.is_empty());
    }

    #[test]
    fn respects_runtime_call_values_and_skip_aggressive_fn_ids() {
        let input = "function fnZero(obj) { let m = obj.a; return m(); }\nfunction fnOne(obj) { let n = obj.b; return n(); }\nconst tok = opaqueRuntimeDec(99);\n";
        let call_start = input.find("opaqueRuntimeDec(99)").expect("call span") as u32;
        let call_end = call_start + "opaqueRuntimeDec(99)".len() as u32;

        let mut skip_ids = HashSet::new();
        skip_ids.insert(0u32);
        let opts = DeobOptions {
            level: DeobLevel::SsaFold,
            skip_aggressive_fn_ids: skip_ids,
            runtime_call_values: vec![
                MonomorphicCallSiteFact {
                    byte_start: call_start,
                    byte_end: call_end,
                    literal_json: "\"live_secret_token\"".to_owned(),
                },
                // Malformed non-primitive JSON must be rejected fail-closed.
                MonomorphicCallSiteFact {
                    byte_start: 0,
                    byte_end: 5,
                    literal_json: "{\"bad\":true}".to_owned(),
                },
            ],
            ..DeobOptions::default()
        };
        let out = analyze_js(input, &opts).expect("runtime + skip_fn_ids succeeds");
        assert!(out.parse_errors.is_empty());
        assert_eq!(out.transforms.runtime_calls_replaced, 1);
        assert!(out.deobfuscated_code.contains("const tok = \"live_secret_token\";"));
        assert!(
            out.deobfuscated_code.contains("let m = obj.a; return m();"),
            "function_id 0 must skip aggressive SsaFold:\n{}",
            out.deobfuscated_code
        );
        assert!(
            out.deobfuscated_code.contains("return (0, obj.b)();"),
            "function_id 1 must still be aggressively folded:\n{}",
            out.deobfuscated_code
        );
    }

    #[test]
    fn lifts_vm_dispatch_trace_dynamic_symbolic_and_hybrid() {
        // Mode A: DynamicTrace with a 3x repeated virtual_pc loop and foldable temporaries.
        let mut trace = Vec::new();
        let mut step_idx = 0u64;
        for _ in 0..3 {
            trace.push(VmTraceStep {
                step_index: step_idx,
                virtual_pc: 10,
                virtual_opcode: 1,
                frame_slots: vec!["10".to_owned(), "1".to_owned()],
                stack_top: Vec::new(),
                ops: vec![VmTraceOp {
                    kind: "binary".to_owned(),
                    dst: Some("acc".to_owned()),
                    op: Some("^".to_owned()),
                    args: vec!["acc".to_owned(), "0x5a".to_owned()],
                }],
            });
            step_idx += 1;
            trace.push(VmTraceStep {
                step_index: step_idx,
                virtual_pc: 11,
                virtual_opcode: 2,
                frame_slots: vec!["11".to_owned(), "2".to_owned()],
                stack_top: Vec::new(),
                ops: vec![VmTraceOp {
                    kind: "binary".to_owned(),
                    dst: Some("acc".to_owned()),
                    op: Some("+".to_owned()),
                    args: vec!["acc".to_owned(), "1".to_owned()],
                }],
            });
            step_idx += 1;
        }
        trace.push(VmTraceStep {
            step_index: step_idx,
            virtual_pc: 20,
            virtual_opcode: 9,
            frame_slots: Vec::new(),
            stack_top: Vec::new(),
            ops: vec![
                VmTraceOp {
                    kind: "get_prop".to_owned(),
                    dst: Some("m".to_owned()),
                    op: None,
                    args: vec!["state".to_owned(), "\"emit\"".to_owned()],
                },
                VmTraceOp {
                    kind: "call".to_owned(),
                    dst: Some("res".to_owned()),
                    op: Some("m".to_owned()),
                    args: vec!["acc".to_owned()],
                },
                VmTraceOp {
                    kind: "return".to_owned(),
                    dst: None,
                    op: None,
                    args: vec!["res".to_owned()],
                },
            ],
        });

        let dyn_res = lift_vm_dispatch_trace(&VmTraceLiftRequest {
            mode: VmLiftMode::DynamicTrace,
            function_name: Some("recoverAlgo".to_owned()),
            dispatcher_source: None,
            trace: trace.clone(),
            max_steps: 1000,
        })
        .expect("dynamic trace lift succeeds");
        assert_eq!(dyn_res.recovered_loops, 1);
        assert!(dyn_res.lifted_js.contains("for (let __vm_iter_0 = 0; __vm_iter_0 < 3; __vm_iter_0++)"));
        assert!(
            dyn_res.lifted_js.contains("(0, state.emit)(acc)"),
            "WP3 EffectKind folder must preserve indirect-call receiver in lifted VM trace:\n{}",
            dyn_res.lifted_js
        );
        let alloc = Allocator::default();
        assert!(parse_js_auto(&alloc, &dyn_res.lifted_js).diagnostics.is_empty());

        // Mode B: SymbolicHandlers with simple + complex loop handler fallback.
        let disp_src = r#"
function vm(op, state) {
    switch (op) {
        case 1:
            state.acc ^= 0x5a;
            break;
        case 2:
            state.acc += 1;
            break;
        case 3:
            for (let k = 0; k < 8; k++) { state.buf[k] ^= k; }
            break;
    }
}
"#;
        let sym_res = lift_vm_dispatch_trace(&VmTraceLiftRequest {
            mode: VmLiftMode::SymbolicHandlers,
            function_name: Some("symVm".to_owned()),
            dispatcher_source: Some(disp_src.to_owned()),
            trace: Vec::new(),
            max_steps: 1000,
        })
        .expect("symbolic handler summary succeeds");
        assert_eq!(sym_res.opcode_summaries.len(), 3);
        assert!(sym_res.opcode_summaries.iter().any(|s| s.virtual_opcode == 1 && !s.is_helper_fallback));
        assert!(sym_res.opcode_summaries.iter().any(|s| {
            s.virtual_opcode == 3 && s.is_helper_fallback && s.template.contains("__vm_op_3")
        }));

        // Hybrid combines symbolic summaries with trace hit counts.
        let hyb_res = lift_vm_dispatch_trace(&VmTraceLiftRequest {
            mode: VmLiftMode::Hybrid,
            function_name: Some("hybridVm".to_owned()),
            dispatcher_source: Some(disp_src.to_owned()),
            trace,
            max_steps: 1000,
        })
        .expect("hybrid lift succeeds");
        assert!(hyb_res.opcode_summaries.iter().any(|s| s.virtual_opcode == 1 && s.hit_count == 3));
        assert_eq!(hyb_res.recovered_loops, 1);
    }
}
