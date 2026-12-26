//! Non-destructive JavaScript AST analyzer, deobfuscator, and pretty-formatter
//! powered by Oxc (`oxc_parser`, `oxc_semantic`, `oxc_ast_visit`, `oxc_codegen`).

pub mod facts;
pub mod format;
pub mod passes;
pub mod types;

use oxc_allocator::Allocator;
use oxc_parser::Parser;
use oxc_span::SourceType;

pub use types::{
    CallSiteFact, DEFAULT_MAX_INPUT_BYTES, DEFAULT_MAX_PASSES, DeobError, DeobOptions, DeobOutput,
    FunctionFact, OffsetMapping, SourceFacts, StringFact, TransformStats, VmDispatcherCandidate,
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
    let original_facts = facts::extract_facts(source, &parsed.program);

    let (deobfuscated_code, transforms) = if options.pretty_only || !parse_errors.is_empty() {
        (source.to_owned(), TransformStats::default())
    } else {
        passes::run_deobfuscation_passes(source, options.max_passes)
    };

    // Re-extract facts after deobfuscation so newly decoded strings/calls are visible,
    // keeping original VM dispatchers if post-pass extraction fails.
    let final_facts = if deobfuscated_code != source {
        let post_alloc = Allocator::default();
        let post_parsed = parse_js_auto(&post_alloc, &deobfuscated_code);
        if post_parsed.diagnostics.is_empty() {
            facts::extract_facts(&deobfuscated_code, &post_parsed.program)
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
}
