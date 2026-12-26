#!/usr/bin/env python3
"""Package FoxTrace Windows x86_64 browser (and optional Rust services) into dist/.

Produces:
  - dist/foxtrace-win64/
      foxtrace.exe, camoucat.exe, xul.dll, camoucat.cfg, properties.json,
      MSVC CRT redist DLLs, optional fonts/, all 6 Rust companion services,
      foxtrace-desktop.exe, manifest.json, and SHA256SUMS.txt
  - Optional self-contained zip archive (`--zip dist/FoxTrace-win64.zip`)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
BROWSER_DIR = ROOT / "browser"
WORKTREE_DIR = BROWSER_DIR / "worktree"
CAMOUFOX_DIR = WORKTREE_DIR / "camoufox"
UPSTREAM_JSON = BROWSER_DIR / "upstream.json"
DEFAULT_OUT_DIR = ROOT / "dist" / "foxtrace-win64"
DEFAULT_RUST_BIN_DIR = ROOT / "target" / "release"
DEFAULT_DESKTOP_EXE = (
    ROOT
    / "apps"
    / "foxtrace-desktop"
    / "src-tauri"
    / "target"
    / "release"
    / "foxtrace-desktop.exe"
)

UNNEEDED_FILES = {"pingsender.exe", "pingsender", "uninstall"}

COMPANION_BINARIES = [
    "foxtrace-broker.exe",
    "foxtrace-artifact-receiver.exe",
    "foxtrace-recorder.exe",
    "foxtrace-backend.exe",
    "foxtrace-deob.exe",
    "foxtrace-mcp.exe",
]


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest().lower()


def _find_msvc_crt_dlls() -> list[Path]:
    """Locate x64 MSVC CRT redistributable DLLs (vcruntime140/msvcp140/etc.)."""
    roots = [
        Path(r"C:\Program Files\Microsoft Visual Studio\18\Community\VC\Redist\MSVC"),
        Path(r"C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Redist\MSVC"),
        Path(
            r"C:\Program Files (x86)\Microsoft Visual Studio\2022"
            r"\BuildTools\VC\Redist\MSVC"
        ),
    ]
    for base in roots:
        if not base.is_dir():
            continue
        versions = sorted(
            (p for p in base.iterdir() if p.is_dir() and p.name[0].isdigit()),
            key=lambda p: p.name,
            reverse=True,
        )
        for ver_dir in versions:
            x64_dir = ver_dir / "x64"
            if not x64_dir.is_dir():
                continue
            crt_dirs = sorted(
                (p for p in x64_dir.iterdir() if p.is_dir() and p.name.endswith("CRT")),
                key=lambda p: p.name,
                reverse=True,
            )
            for crt_dir in crt_dirs:
                dlls = sorted(crt_dir.glob("*.dll"))
                if dlls:
                    return dlls
    return []


def _validate_safe_out_dir(out_dir: Path) -> None:
    resolved = out_dir.resolve()
    root_resolved = ROOT.resolve()
    if resolved == resolved.parent:
        raise ValueError(f"Refusing to wipe filesystem root: {resolved}")
    if resolved == root_resolved or resolved in root_resolved.parents:
        raise ValueError(
            f"Refusing to wipe workspace root or ancestor directory: {resolved}"
        )


def _copy_browser_tree(dist_bin: Path, out_dir: Path) -> None:
    _validate_safe_out_dir(out_dir)
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    for entry in dist_bin.iterdir():
        if entry.name.lower() in UNNEEDED_FILES:
            continue
        dest = out_dir / entry.name
        if entry.is_dir():
            shutil.copytree(entry, dest, symlinks=False, dirs_exist_ok=True)
        else:
            shutil.copy2(entry, dest)


def _stage_camoucat_settings(out_dir: Path) -> None:
    settings_dir = CAMOUFOX_DIR / "browser" / "settings"
    for fname in ("camoucat.cfg", "properties.json"):
        src = settings_dir / fname
        if src.exists():
            shutil.copy2(src, out_dir / fname)


def _stage_fonts(fonts_src: Path, out_dir: Path) -> int:
    """Flatten font faces into out_dir/fonts with ASCII-safe filenames (DirectWrite)."""
    if not fonts_src.is_dir():
        return 0
    fonts_dst = out_dir / "fonts"
    fonts_dst.mkdir(parents=True, exist_ok=True)
    seen: set[str] = set()
    copied = 0
    for root, _, files in os.walk(fonts_src):
        for fname in sorted(files):
            src_file = Path(root) / fname
            font_exts = {".ttf", ".otf", ".ttc", ".woff", ".woff2"}
            if src_file.suffix.lower() not in font_exts:
                continue
            digest = _sha256_file(src_file)
            if digest in seen:
                continue
            seen.add(digest)
            if fname.isascii():
                out_name = fname
            else:
                stem, ext = os.path.splitext(fname)
                kept = "".join(
                    c for c in stem if c.isascii() and (c.isalnum() or c in "_-")
                ).rstrip("_-")
                out_name = f"{kept}_u{digest[:12]}{ext}"
            shutil.copy2(src_file, fonts_dst / out_name)
            copied += 1
    return copied


def _stage_companion_services(
    rust_bin_dir: Path, desktop_exe: Path | None, out_dir: Path
) -> list[str]:
    """Stage all 6 Rust services + Desktop app alongside foxtrace.exe (fail-closed)."""
    missing: list[Path] = []
    sources: list[Path] = []
    for name in COMPANION_BINARIES:
        src = rust_bin_dir / name
        if not src.exists():
            missing.append(src)
        else:
            sources.append(src)
    if desktop_exe is None or not desktop_exe.exists():
        missing.append(desktop_exe if desktop_exe is not None else DEFAULT_DESKTOP_EXE)
    else:
        sources.append(desktop_exe)

    if missing:
        missing_str = "\n  ".join(str(p) for p in missing)
        raise FileNotFoundError(
            f"Missing required companion/desktop binaries (use --browser-only to "
            f"skip):\n  {missing_str}"
        )

    staged: list[str] = []
    for src in sources:
        shutil.copy2(src, out_dir / src.name)
        staged.append(src.name)
    return staged


def _write_manifest_and_sums(
    out_dir: Path,
    cfg: dict[str, Any],
    profile: str,
    staged_services: list[str],
    fonts_copied: int,
) -> Path:
    entries: list[dict[str, Any]] = []
    sum_lines: list[str] = []
    for path in sorted(out_dir.rglob("*")):
        if not path.is_file():
            continue
        if path.name in {"manifest.json", "SHA256SUMS.txt"}:
            continue
        rel = path.relative_to(out_dir).as_posix()
        digest = _sha256_file(path)
        size = path.stat().st_size
        entries.append({"path": rel, "size": size, "sha256": digest})
        sum_lines.append(f"{digest}  {rel}")

    manifest = {
        "schema": "foxtrace.package.v1",
        "built_at_utc": datetime.now(timezone.utc).isoformat(),
        "profile": profile,
        "target": "x86_64-pc-windows-msvc",
        "firefox_version": cfg["firefox"]["version"],
        "camoufox_commit": cfg["camoufox"]["commit"],
        "camoufox_release": cfg["camoufox"]["release_label"],
        "companion_services": staged_services,
        "fonts_count": fonts_copied,
        "file_count": len(entries),
        "files": entries,
    }
    manifest_path = out_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    (out_dir / "SHA256SUMS.txt").write_text(
        "\n".join(sum_lines) + "\n", encoding="utf-8"
    )
    return manifest_path


def _create_zip(out_dir: Path, zip_path: Path) -> str:
    zip_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for file_path in sorted(out_dir.rglob("*")):
            if file_path.is_file():
                arcname = file_path.relative_to(out_dir).as_posix()
                zf.write(file_path, arcname=arcname)
    return _sha256_file(zip_path)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Package FoxTrace Windows x86_64 browser into dist/."
    )
    parser.add_argument("--profile", choices=["dev", "release"], default="dev")
    parser.add_argument(
        "--out-dir",
        "--out",
        dest="out_dir",
        type=Path,
        default=DEFAULT_OUT_DIR,
    )
    parser.add_argument("--fonts-dir", type=Path, default=None)
    parser.add_argument(
        "--with-services",
        type=Path,
        default=DEFAULT_RUST_BIN_DIR,
        help="Cargo target bin dir (default: target/release)",
    )
    parser.add_argument(
        "--desktop-exe",
        type=Path,
        default=DEFAULT_DESKTOP_EXE,
        help="Path to foxtrace-desktop.exe",
    )
    parser.add_argument(
        "--browser-only",
        action="store_true",
        help="Package browser binaries only (skip Rust services and Desktop app)",
    )
    parser.add_argument(
        "--zip",
        type=Path,
        default=None,
        help="Optional output ZIP archive path (e.g. dist/FoxTrace-win64.zip)",
    )
    args = parser.parse_args()

    cfg = json.loads(UPSTREAM_JSON.read_text(encoding="utf-8"))
    ff_ver = cfg["firefox"]["version"]
    obj_dir = WORKTREE_DIR / f"firefox-{ff_ver}" / f"obj-foxtrace-{args.profile}"
    dist_bin = obj_dir / "dist" / "bin"
    browser_exe = (
        dist_bin / "foxtrace.exe"
        if (dist_bin / "foxtrace.exe").exists()
        else dist_bin / "camoucat.exe"
    )
    if not browser_exe.exists() or not (dist_bin / "xul.dll").exists():
        print(
            f"ERROR: Missing built foxtrace.exe/camoucat.exe or xul.dll "
            f"under {dist_bin}.\n"
            f"Run: python browser/scripts/win_build.py --profile {args.profile} "
            "--step build",
            file=sys.stderr,
        )
        return 2

    print(f"[stage] copying {dist_bin} -> {args.out_dir}", flush=True)
    _copy_browser_tree(dist_bin, args.out_dir)
    if not (args.out_dir / "foxtrace.exe").exists() and (
        args.out_dir / "camoucat.exe"
    ).exists():
        shutil.copy2(args.out_dir / "camoucat.exe", args.out_dir / "foxtrace.exe")
    _stage_camoucat_settings(args.out_dir)

    crt_dlls = _find_msvc_crt_dlls()
    for dll in crt_dlls:
        shutil.copy2(dll, args.out_dir / dll.name)
    print(f"[ok] staged {len(crt_dlls)} MSVC CRT redist DLLs", flush=True)

    fonts_copied = _stage_fonts(args.fonts_dir, args.out_dir) if args.fonts_dir else 0
    if fonts_copied:
        print(f"[ok] staged {fonts_copied} flattened fonts", flush=True)

    staged_services: list[str] = []
    if not args.browser_only:
        staged_services = _stage_companion_services(
            args.with_services, args.desktop_exe, args.out_dir
        )
        print(
            f"[ok] staged companion & desktop binaries: {staged_services}",
            flush=True,
        )

    manifest = _write_manifest_and_sums(
        args.out_dir, cfg, args.profile, staged_services, fonts_copied
    )
    print(f"[ok] wrote {manifest}", flush=True)

    if args.zip:
        zip_sha = _create_zip(args.out_dir, args.zip)
        print(f"[ok] archive {args.zip} sha256={zip_sha}", flush=True)
        (args.zip.with_suffix(args.zip.suffix + ".sha256")).write_text(
            f"{zip_sha}  {args.zip.name}\n", encoding="utf-8"
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
