use std::path::PathBuf;

use oxc_allocator::Allocator;
use oxc_codegen::{Codegen, CodegenOptions, CodegenReturn};

use crate::parse_js_auto;
use crate::types::OffsetMapping;

const MAX_OFFSET_MAPPINGS: usize = 50_000;

fn compute_line_starts(text: &str) -> Vec<usize> {
    let mut starts = vec![0usize];
    for (idx, byte) in text.bytes().enumerate() {
        if byte == b'\n' {
            starts.push(idx + 1);
        }
    }
    starts
}

fn line_col_to_byte_offset(text: &str, line_starts: &[usize], line: u32, col: u32) -> u32 {
    let line_idx = line as usize;
    let base = match line_starts.get(line_idx) {
        Some(&pos) => pos,
        None => return text.len().min(u32::MAX as usize) as u32,
    };
    let slice = &text[base..];
    // SourceMap columns count UTF-16 code units; advance safely across UTF-8 chars.
    let mut utf16_units = 0u32;
    let mut byte_delta = 0usize;
    for ch in slice.chars() {
        if utf16_units >= col || ch == '\n' {
            break;
        }
        utf16_units = utf16_units.saturating_add(ch.len_utf16() as u32);
        byte_delta += ch.len_utf8();
    }
    let abs = base.saturating_add(byte_delta).min(text.len());
    abs.min(u32::MAX as usize) as u32
}

/// Pretty-formats `code` with `oxc_codegen` and builds byte-offset mappings back to `reference_source`.
pub fn pretty_format_with_map(
    code: &str,
    reference_source: &str,
    filename: &str,
    include_offset_map: bool,
) -> (String, Vec<OffsetMapping>) {
    let allocator = Allocator::default();
    let parsed = parse_js_auto(&allocator, code);
    if !parsed.diagnostics.is_empty() && parsed.program.body.is_empty() {
        return (code.to_owned(), Vec::new());
    }

    let options = CodegenOptions {
        source_map_path: if include_offset_map {
            Some(PathBuf::from(filename))
        } else {
            None
        },
        ..CodegenOptions::default()
    };

    let CodegenReturn {
        code: formatted,
        map,
        ..
    } = Codegen::new().with_options(options).build(&parsed.program);

    if !include_offset_map {
        return (formatted, Vec::new());
    }

    let Some(sourcemap) = map else {
        return (formatted, Vec::new());
    };

    let dst_starts = compute_line_starts(&formatted);
    let src_starts = compute_line_starts(reference_source);

    let mut raw_points: Vec<(u32, u32)> = Vec::new();
    for token in sourcemap.get_tokens() {
        let src_line = token.get_src_line();
        if src_line == u32::MAX {
            continue;
        }
        let dst_off =
            line_col_to_byte_offset(&formatted, &dst_starts, token.get_dst_line(), token.get_dst_col());
        let src_off = line_col_to_byte_offset(
            reference_source,
            &src_starts,
            src_line,
            token.get_src_col(),
        );
        raw_points.push((dst_off, src_off));
        if raw_points.len() >= MAX_OFFSET_MAPPINGS {
            break;
        }
    }

    let formatted_len = formatted.len().min(u32::MAX as usize) as u32;
    let src_len = reference_source.len().min(u32::MAX as usize) as u32;
    let mut mappings = Vec::with_capacity(raw_points.len());

    for (idx, &(fmt_start, orig_start)) in raw_points.iter().enumerate() {
        let fmt_end = raw_points
            .get(idx + 1)
            .map(|p| p.0.max(fmt_start))
            .unwrap_or(formatted_len);
        let orig_end = raw_points
            .get(idx + 1)
            .map(|p| {
                if p.1 >= orig_start {
                    p.1
                } else {
                    orig_start
                }
            })
            .unwrap_or(src_len);
        mappings.push(OffsetMapping {
            formatted_start: fmt_start,
            formatted_end: fmt_end,
            original_start: orig_start,
            original_end: orig_end,
        });
    }

    (formatted, mappings)
}
