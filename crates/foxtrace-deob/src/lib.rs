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
}
