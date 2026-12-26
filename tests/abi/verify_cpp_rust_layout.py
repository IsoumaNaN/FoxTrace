#!/usr/bin/env python3
"""Verify byte-for-byte C++ <-> Rust wire ABI parity and common module invariants.

Checks performed:
  1. Compiles `tests/abi/layout_probe.cpp` + `FoxTracePolicy.cpp` under BOTH
     C++17 and C++20 with strict warnings (`-Wall -Wextra -Wconversion -Werror`).
  2. Syntax-checks `parent/FoxTracePipeClient.cpp` under C++17 and C++20.
  3. Runs `layout_probe --self-test` (lock-free policy, first-hit bitmask,
     UTF-8 truncation, StreamEnd JSON, concurrent MPSC SHM ring).
  4. Extracts the live `#[repr(C, align(8))]` struct definitions and constants
     directly from `crates/foxtrace-proto/src/{event.rs,ipc.rs,artifact.rs}`,
     compiles a temporary Rust `offset_of!` probe via `rustc`, and compares
     every `sizeof`, `alignof`, field `offsetof`, and wire constant against C++.
  5. Validates `browser/additions/foxtrace/codegen/fingerprint_allowlist.json`.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FOXTRACE_DIR = ROOT / "browser" / "additions" / "foxtrace"
COMMON_DIR = FOXTRACE_DIR / "common"
PARENT_DIR = FOXTRACE_DIR / "parent"
ALLOWLIST_JSON = FOXTRACE_DIR / "codegen" / "fingerprint_allowlist.json"
PROTO_SRC = ROOT / "crates" / "foxtrace-proto" / "src"
LAYOUT_PROBE_CPP = Path(__file__).resolve().parent / "layout_probe.cpp"

VALID_CATEGORIES = {
    "Canvas",
    "WebGl",
    "WebAudio",
    "Navigator",
    "Permissions",
    "Storage",
    "WebRtc",
    "Wasm",
    "Network",
    "Vm",
    "Artifact",
    "Runtime",
}

RUST_CONST_SPECS = [
    ("event.rs", "PROTOCOL_VERSION"),
    ("event.rs", "INLINE_PAYLOAD_SIZE"),
    ("event.rs", "EVENT_HEADER_SIZE"),
    ("event.rs", "EVENT_RECORD_SIZE"),
    ("ipc.rs", "LOCAL_IPC_MAGIC"),
    ("ipc.rs", "LOCAL_IPC_VERSION"),
    ("ipc.rs", "LOCAL_IPC_TOKEN_SIZE"),
    ("ipc.rs", "LOCAL_IPC_HELLO_SIZE"),
    ("artifact.rs", "ARTIFACT_MAGIC"),
    ("artifact.rs", "ARTIFACT_VERSION"),
    ("artifact.rs", "ARTIFACT_HEADER_SIZE"),
    ("artifact.rs", "ARTIFACT_ACK_SIZE"),
    ("artifact.rs", "MAX_ARTIFACT_META_BYTES"),
    ("artifact.rs", "MAX_ARTIFACT_BYTES"),
    ("recording.rs", "FTREC_VERSION"),
    ("recording.rs", "FTREC_FILE_HEADER_SIZE"),
    ("recording.rs", "FTREC_CHUNK_HEADER_SIZE"),
    ("recording.rs", "FTREC_FOOTER_SIZE"),
    ("recording.rs", "MAX_RECORDING_CHUNK_BYTES"),
    ("recording.rs", "DEFAULT_MAX_RECORDING_BYTES"),
]

STRUCT_FIELDS = [
    (
        "EventHeader",
        [
            "protocol_version",
            "header_size",
            "category",
            "event_type",
            "payload_size",
            "tab_id",
            "sequence_number",
            "monotonic_time_ns",
            "session_id",
            "process_id",
            "thread_id",
            "navigation_id",
            "frame_id",
            "artifact_id",
            "parent_event_id",
            "request_id",
            "invocation_id",
            "encoded_data_length",
            "decoded_body_length",
            "status_code",
            "error_code",
            "resource_type",
            "flags",
            "stream_id",
            "site_id",
            "reserved_pad",
            "reserved",
        ],
    ),
    ("EventRecord", ["header", "inline_payload"]),
    (
        "LocalIpcHello",
        ["magic", "version", "size", "session_id", "token", "reserved"],
    ),
    (
        "ArtifactFrameHeader",
        [
            "magic",
            "version",
            "header_size",
            "kind",
            "flags",
            "meta_json_len",
            "session_id",
            "artifact_id",
            "creator_event_id",
            "request_id",
            "declared_len",
            "reserved",
        ],
    ),
    ("ArtifactAck", ["magic", "status", "artifact_id", "sha256"]),
    (
        "RecordingFileHeader",
        [
            "magic",
            "version",
            "header_size",
            "mode",
            "flags",
            "session_id",
            "process_id",
            "thread_id",
            "started_monotonic_ns",
            "reserved",
        ],
    ),
    (
        "RecordingChunkHeader",
        [
            "kind",
            "flags",
            "payload_len",
            "sequence_number",
            "monotonic_time_ns",
            "invocation_id",
            "site_id",
            "reserved",
        ],
    ),
    (
        "RecordingFooter",
        ["magic", "chunk_count", "total_payload_bytes", "sha256"],
    ),
]


def run_checked(
    cmd: list[str], cwd: Path | None = None
) -> subprocess.CompletedProcess[str]:
    res = subprocess.run(  # noqa: S603
        cmd,
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        msg = f"[FAIL] command failed ({res.returncode}): {' '.join(cmd)}"
        print(msg, file=sys.stderr)
        if res.stdout:
            print("--- stdout ---\n" + res.stdout, file=sys.stderr)
        if res.stderr:
            print("--- stderr ---\n" + res.stderr, file=sys.stderr)
        raise SystemExit(1)
    return res


def find_cpp_compiler() -> tuple[str, str]:
    """Returns (kind, exe_path) where kind is 'clang++' or 'clang-cl'."""
    clangxx = shutil.which("clang++")
    if clangxx:
        return ("clang++", clangxx)
    clang_cl = shutil.which("clang-cl")
    if clang_cl:
        return ("clang-cl", clang_cl)
    raise RuntimeError("Neither clang++ nor clang-cl found on PATH")


def build_and_run_cpp_probe(tmp_dir: Path, std_ver: str) -> dict:
    kind, compiler = find_cpp_compiler()
    exe_path = tmp_dir / f"layout_probe_{std_ver}.exe"
    policy_cpp = COMMON_DIR / "FoxTracePolicy.cpp"
    pipe_cpp = PARENT_DIR / "FoxTracePipeClient.cpp"
    ctl_cpp = PARENT_DIR / "FoxTraceControlServer.cpp"

    if kind == "clang++":
        compile_cmd = [
            compiler,
            f"-std={std_ver}",
            "-Wall",
            "-Wextra",
            "-Wconversion",
            "-Werror",
            f"-I{COMMON_DIR}",
            f"-I{PARENT_DIR}",
            str(LAYOUT_PROBE_CPP),
            str(policy_cpp),
            str(ctl_cpp),
            "-ladvapi32",
            "-o",
            str(exe_path),
        ]
        pipe_check_cmd = [
            compiler,
            f"-std={std_ver}",
            "-fsyntax-only",
            "-Wall",
            "-Wextra",
            "-Wconversion",
            "-Werror",
            f"-I{COMMON_DIR}",
            f"-I{PARENT_DIR}",
            str(pipe_cpp),
        ]
    else:
        std_flag = "/std:c++20" if std_ver == "c++20" else "/std:c++17"
        compile_cmd = [
            compiler,
            std_flag,
            "/EHsc",
            "/W4",
            "/WX",
            f"/I{COMMON_DIR}",
            f"/I{PARENT_DIR}",
            str(LAYOUT_PROBE_CPP),
            str(policy_cpp),
            str(ctl_cpp),
            f"/Fe:{exe_path}",
            "/link",
            "advapi32.lib",
        ]
        pipe_check_cmd = [
            compiler,
            std_flag,
            "/EHsc",
            "/W4",
            "/WX",
            "/Zs",
            f"/I{COMMON_DIR}",
            f"/I{PARENT_DIR}",
            str(pipe_cpp),
        ]

    run_checked(compile_cmd)
    run_checked(pipe_check_cmd)
    run_checked([str(exe_path), "--self-test"])
    res = run_checked([str(exe_path)])
    return json.loads(res.stdout)


def extract_rust_const(source: str, name: str) -> str:
    pat = rf"pub\s+const\s+{re.escape(name)}\s*:\s*[^=]+=\s*([^;]+);"
    m = re.search(pat, source)
    if not m:
        raise RuntimeError(f"Could not extract Rust constant {name}")
    return m.group(0)


def extract_rust_struct(source: str, struct_name: str) -> str:
    pattern = re.compile(
        rf"(#\[repr\(C,\s*align\(8\)\)\]\s*(?:#\[[^\]]+\]\s*)*"
        rf"pub\s+struct\s+{re.escape(struct_name)}\s*\{{[^}}]+\}})",
        re.MULTILINE,
    )
    m = pattern.search(source)
    if not m:
        raise RuntimeError(
            f"Could not extract #[repr(C, align(8))] struct {struct_name}"
        )
    block = m.group(1)
    return re.sub(r"#\[derive\([^\]]+\)\]", "#[derive(Clone, Copy)]", block)


def build_rust_probe_source(sources: dict[str, str]) -> str:
    consts = "\n".join(
        extract_rust_const(sources[fname], cname)
        for fname, cname in RUST_CONST_SPECS
    )
    structs = "\n\n".join(
        [
            extract_rust_struct(sources["event.rs"], "EventHeader"),
            extract_rust_struct(sources["event.rs"], "EventRecord"),
            extract_rust_struct(sources["ipc.rs"], "LocalIpcHello"),
            extract_rust_struct(sources["artifact.rs"], "ArtifactFrameHeader"),
            extract_rust_struct(sources["artifact.rs"], "ArtifactAck"),
            extract_rust_struct(sources["recording.rs"], "RecordingFileHeader"),
            extract_rust_struct(sources["recording.rs"], "RecordingChunkHeader"),
            extract_rust_struct(sources["recording.rs"], "RecordingFooter"),
        ]
    )

    lines = [
        "#![allow(dead_code)]",
        "use std::mem::{align_of, offset_of, size_of};",
        "",
        consts,
        "",
        structs,
        "",
        "fn main() {",
        '    println!("{{");',
        '    println!("  \\"constants\\": {{");',
    ]
    for idx, (_, cname) in enumerate(RUST_CONST_SPECS):
        comma = "," if idx + 1 < len(RUST_CONST_SPECS) else ""
        lines.append(f'    println!("    \\"{cname}\\": {{}}{comma}", {cname});')
    lines.append('    println!("  }},");')
    lines.append('    println!("  \\"structs\\": {{");')

    for s_idx, (sname, fields) in enumerate(STRUCT_FIELDS):
        s_comma = "," if s_idx + 1 < len(STRUCT_FIELDS) else ""
        lines.append(f'    println!("    \\"{sname}\\": {{{{");')
        lines.append(
            f'    println!("      \\"size\\": {{}}, \\"align\\": {{}},", '
            f"size_of::<{sname}>(), align_of::<{sname}>());"
        )
        lines.append('    println!("      \\"offsets\\": {{");')
        for f_idx, fname in enumerate(fields):
            f_comma = "," if f_idx + 1 < len(fields) else ""
            lines.append(
                f'    println!("        \\"{fname}\\": {{}}{f_comma}", '
                f"offset_of!({sname}, {fname}));"
            )
        lines.append('    println!("      }}");')
        lines.append(f'    println!("    }}}}{s_comma}");')

    lines.append('    println!("  }}");')
    lines.append('    println!("}}");')
    lines.append("}")
    return "\n".join(lines) + "\n"


def build_and_run_rust_probe(tmp_dir: Path) -> dict:
    rustc = shutil.which("rustc")
    if not rustc:
        raise RuntimeError("rustc not found on PATH")

    sources = {
        fname: (PROTO_SRC / fname).read_text(encoding="utf-8")
        for fname in ("event.rs", "ipc.rs", "artifact.rs", "recording.rs")
    }
    probe_rs = tmp_dir / "rust_abi_probe.rs"
    exe_name = "rust_abi_probe.exe" if os.name == "nt" else "rust_abi_probe"
    probe_exe = tmp_dir / exe_name
    probe_rs.write_text(build_rust_probe_source(sources), encoding="utf-8")

    run_checked([rustc, "--edition=2021", str(probe_rs), "-o", str(probe_exe)])
    res = run_checked([str(probe_exe)])
    return json.loads(res.stdout)


def validate_allowlist() -> tuple[int, int]:
    data = json.loads(ALLOWLIST_JSON.read_text(encoding="utf-8"))
    if data.get("schema") != "foxtrace.fingerprint_allowlist.v1":
        raise AssertionError(f"Unexpected allowlist schema: {data.get('schema')}")
    max_site_id = int(data.get("max_webidl_site_id", 0))
    if max_site_id <= 0 or max_site_id >= 1500:
        raise AssertionError(f"Invalid max_webidl_site_id: {max_site_id}")

    interfaces = data.get("interfaces", [])
    seen_ifaces: set[str] = set()
    total_sites = 0
    for entry in interfaces:
        name = entry["interface"]
        cat = entry["category"]
        if name in seen_ifaces:
            raise AssertionError(f"Duplicate interface in allowlist: {name}")
        seen_ifaces.add(name)
        if cat not in VALID_CATEGORIES:
            raise AssertionError(f"Invalid category {cat!r} for {name}")
        members = list(entry.get("methods", [])) + list(entry.get("attributes", []))
        if not members:
            raise AssertionError(f"Interface {name} has zero allowlisted members")
        if len(members) != len(set(members)):
            raise AssertionError(f"Duplicate member in allowlist for {name}")
        total_sites += len(members)

    if len(interfaces) != 90:
        raise AssertionError(
            f"Expected 90 curated interfaces, found {len(interfaces)}"
        )
    if total_sites > max_site_id:
        raise AssertionError(
            f"Total allowlisted WebIDL sites ({total_sites}) exceeds "
            f"max_webidl_site_id ({max_site_id})"
        )
    return (len(interfaces), total_sites)


def compare_layouts(label: str, cpp_layout: dict, rust_layout: dict) -> None:
    if cpp_layout["constants"] != rust_layout["constants"]:
        print(f"[FAIL] Constant mismatch ({label}):", file=sys.stderr)
        all_keys = sorted(
            set(cpp_layout["constants"]) | set(rust_layout["constants"])
        )
        for k in all_keys:
            cv = cpp_layout["constants"].get(k)
            rv = rust_layout["constants"].get(k)
            if cv != rv:
                print(f"  {k}: C++={cv!r} != Rust={rv!r}", file=sys.stderr)
        raise SystemExit(1)

    if cpp_layout["structs"] != rust_layout["structs"]:
        print(f"[FAIL] Struct layout mismatch ({label}):", file=sys.stderr)
        all_structs = sorted(
            set(cpp_layout["structs"]) | set(rust_layout["structs"])
        )
        for sname in all_structs:
            cs = cpp_layout["structs"].get(sname)
            rs = rust_layout["structs"].get(sname)
            if cs != rs:
                print(f"  {sname}:\n    C++ ={cs}\n    Rust={rs}", file=sys.stderr)
        raise SystemExit(1)


def main() -> int:
    iface_count, site_count = validate_allowlist()
    print(
        f"[ok] fingerprint_allowlist.json validated "
        f"({iface_count} interfaces, {site_count} sites)"
    )

    with tempfile.TemporaryDirectory(prefix="foxtrace_abi_") as tmp:
        tmp_dir = Path(tmp)
        rust_layout = build_and_run_rust_probe(tmp_dir)
        print("[ok] Rust foxtrace-proto layout extracted and probed via rustc")

        for std_ver in ("c++17", "c++20"):
            cpp_layout = build_and_run_cpp_probe(tmp_dir, std_ver)
            compare_layouts(std_ver, cpp_layout, rust_layout)
            st = cpp_layout["structs"]
            print(
                f"[ok] C++ ({std_ver}) <-> Rust ABI parity verified "
                f"(EventHeader={st['EventHeader']['size']}B, "
                f"EventRecord={st['EventRecord']['size']}B, "
                f"LocalIpcHello={st['LocalIpcHello']['size']}B, "
                f"ArtifactFrameHeader={st['ArtifactFrameHeader']['size']}B, "
                f"ArtifactAck={st['ArtifactAck']['size']}B, "
                f"RecordingFileHeader={st['RecordingFileHeader']['size']}B, "
                f"RecordingChunkHeader={st['RecordingChunkHeader']['size']}B, "
                f"RecordingFooter={st['RecordingFooter']['size']}B) + self-test PASS"
            )

    return 0


if __name__ == "__main__":
    sys.exit(main())
