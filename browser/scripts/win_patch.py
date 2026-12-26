#!/usr/bin/env python3
"""Extract Firefox 159.0, copy Camoucat + FoxTrace additions, and apply patches.

Patch application order (deterministic, sorted by basename):
  1. Camoucat patches (browser/worktree/camoufox/browser/patches/**/*.patch)
  2. FoxTrace patches (browser/patches/zzz-foxtrace/*.patch)
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BROWSER_DIR = ROOT / "browser"
WORKTREE_DIR = BROWSER_DIR / "worktree"
DOWNLOADS_DIR = WORKTREE_DIR / "downloads"
CAMOUFOX_DIR = WORKTREE_DIR / "camoufox"
UPSTREAM_JSON = BROWSER_DIR / "upstream.json"


def resolve_exe(name: str) -> str:
    exe = shutil.which(name)
    if not exe:
        raise RuntimeError(f"Required executable not found on PATH: {name}")
    return exe


def find_patch_exe() -> str:
    candidates = [
        shutil.which("patch"),
        r"C:\mozilla-build\msys2\usr\bin\patch.exe",
        r"C:\Program Files\Git\usr\bin\patch.exe",
        r"C:\msys64\usr\bin\patch.exe",
    ]
    for c in candidates:
        if c and Path(c).exists():
            return c
    raise RuntimeError(
        "GNU patch.exe not found (checked PATH, MozillaBuild, Git usr/bin, MSYS2)"
    )


def run(cmd: list[str], cwd: Path | None = None) -> None:
    print(f"+ {' '.join(cmd)}", flush=True)
    subprocess.run(  # noqa: S603
        cmd,
        cwd=str(cwd) if cwd else None,
        check=True,
    )


def copy_tree_overwrite(src: Path, dst: Path) -> None:
    if not src.exists():
        return
    for root, _, files in os.walk(src):
        rel = Path(root).relative_to(src)
        target_dir = dst / rel
        target_dir.mkdir(parents=True, exist_ok=True)
        for fname in files:
            shutil.copy2(Path(root) / fname, target_dir / fname)


def collect_patches(
    camoufox_browser_dir: Path,
    foxtrace_patches_dir: Path,
) -> list[Path]:
    patches: list[Path] = []
    camou_patches = camoufox_browser_dir / "patches"
    if camou_patches.exists():
        for root, _, files in os.walk(camou_patches):
            for fname in fnmatch.filter(files, "*.patch"):
                patches.append(Path(root) / fname)
    if foxtrace_patches_dir.exists():
        for root, _, files in os.walk(foxtrace_patches_dir):
            for fname in fnmatch.filter(files, "*.patch"):
                patches.append(Path(root) / fname)
    return sorted(patches, key=lambda p: p.name)


def extract_firefox(tarball: Path, src_dir: Path, force: bool) -> None:
    marker = src_dir / ".foxtrace_unpatched_ready"
    if marker.exists() and not force:
        print(f"[ok] Firefox source tree already extracted at {src_dir}", flush=True)
        return

    if src_dir.exists():
        print(f"[clean] removing existing {src_dir}...", flush=True)
        shutil.rmtree(src_dir)
    src_dir.mkdir(parents=True, exist_ok=True)

    tar_exe = shutil.which("tar.exe") or resolve_exe("tar")
    git_exe = resolve_exe("git")
    print(f"[extract] {tarball.name} -> {src_dir} (~1-3 min)...", flush=True)
    run([tar_exe, "-xJf", str(tarball), "-C", str(src_dir), "--strip-components=1"])

    run([git_exe, "init", "-b", "main"], cwd=src_dir)
    run([git_exe, "config", "core.autocrlf", "false"], cwd=src_dir)
    run([git_exe, "config", "core.filemode", "false"], cwd=src_dir)
    run([git_exe, "config", "core.longpaths", "true"], cwd=src_dir)
    run([git_exe, "config", "user.name", "FoxTrace Builder"], cwd=src_dir)
    run([git_exe, "config", "user.email", "builder@foxtrace.local"], cwd=src_dir)
    run([git_exe, "add", "-f", "-A"], cwd=src_dir)
    run([git_exe, "commit", "-q", "-m", "Upstream Firefox unpatched"], cwd=src_dir)
    run([git_exe, "tag", "-f", "unpatched"], cwd=src_dir)
    marker.write_text("ok\n", encoding="utf-8")
    print(f"[ok] unpatched git checkpoint tagged at {src_dir}", flush=True)


def reset_tree(src_dir: Path) -> None:
    git_exe = resolve_exe("git")
    print("[reset] restoring Firefox tree to 'unpatched' tag...", flush=True)
    run([git_exe, "reset", "--hard", "unpatched"], cwd=src_dir)
    # Keep objdir intact across patch refreshes so incremental builds stay fast.
    run(
        [
            git_exe,
            "clean",
            "-fdx",
            "-e",
            "obj-foxtrace-*",
            "-e",
            ".foxtrace_unpatched_ready",
            "-e",
            "mozconfig",
        ],
        cwd=src_dir,
    )


def copy_all_additions(
    src_dir: Path,
    camou_browser: Path,
    version: str,
    release: str,
) -> None:
    lw_dir = src_dir / "lw"
    lw_dir.mkdir(parents=True, exist_ok=True)
    settings_dir = camou_browser / "settings"
    shutil.copy2(settings_dir / "camoucat.cfg", lw_dir / "camoucat.cfg")
    shutil.copy2(
        settings_dir / "defaults" / "pref" / "local-settings.js",
        lw_dir / "local-settings.js",
    )
    shutil.copy2(settings_dir / "properties.json", lw_dir / "properties.json")
    (lw_dir / "moz.build").touch()

    copy_tree_overwrite(camou_browser / "additions", src_dir)

    foxtrace_additions = BROWSER_DIR / "additions"
    if foxtrace_additions.exists():
        copy_tree_overwrite(foxtrace_additions, src_dir)

    (src_dir / "browser" / "config" / "version.txt").write_text(
        f"{version}-{release}\n",
        encoding="utf-8",
    )
    (src_dir / "browser" / "config" / "version_display.txt").write_text(
        f"{version}-{release}-foxtrace\n",
        encoding="utf-8",
    )


def apply_patches(src_dir: Path, patches: list[Path]) -> None:
    patch_exe = find_patch_exe()
    failures: list[tuple[Path, int]] = []

    for idx, patch_file in enumerate(patches, start=1):
        rel_display = patch_file.name
        cmd = [
            patch_exe,
            "-p1",
            "--forward",
            "-l",
            "--binary",
            "--batch",
            "-i",
            str(patch_file),
        ]

        res = subprocess.run(  # noqa: S603
            cmd,
            cwd=str(src_dir),
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode != 0:
            print(f"[FAIL {idx}/{len(patches)}] {rel_display}", flush=True)
            print(res.stdout[-2000:], flush=True)
            print(res.stderr[-2000:], flush=True)
            failures.append((patch_file, res.returncode))
            break
        print(f"[ok {idx:02d}/{len(patches)}] {rel_display}", flush=True)

    rej_files = list(src_dir.rglob("*.rej"))
    if failures or rej_files:
        print("\n=== PATCH APPLICATION FAILED ===", flush=True)
        for pf, code in failures:
            print(f"  FAILED ({code}): {pf}", flush=True)
        for rf in rej_files:
            print(f"  REJECT: {rf}", flush=True)
        raise SystemExit(1)

    print(f"\n[ok] All {len(patches)} patches applied cleanly!", flush=True)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Prepare and patch Firefox 159.0 for FoxTrace Windows."
    )
    parser.add_argument(
        "--force-extract",
        action="store_true",
        help="Re-extract tarball from scratch",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify cumulative sequential patch application cleanly, then reset tree",
    )
    parser.add_argument(
        "--no-reset",
        action="store_true",
        help="Skip git reset to unpatched (cannot be combined with --check)",
    )
    parser.add_argument(
        "--skip-foxtrace-patches",
        action="store_true",
        help="Apply only Camoucat patches (baseline verification)",
    )
    args = parser.parse_args()
    if args.check and args.no_reset:
        parser.error("--check cannot be combined with --no-reset")

    cfg = json.loads(UPSTREAM_JSON.read_text(encoding="utf-8"))
    ff_ver = cfg["firefox"]["version"]
    release = cfg["camoufox"]["release_label"]
    tarball = DOWNLOADS_DIR / cfg["firefox"]["tarball_name"]
    if not tarball.exists():
        raise RuntimeError(
            f"Missing {tarball}. Run: python browser/scripts/win_bootstrap.py"
        )

    camou_browser = CAMOUFOX_DIR / "browser"
    if not camou_browser.exists():
        raise RuntimeError(
            f"Missing {camou_browser}. Run: python browser/scripts/win_bootstrap.py"
        )

    src_dir = WORKTREE_DIR / f"firefox-{ff_ver}"
    extract_firefox(tarball, src_dir, force=args.force_extract)

    if not args.no_reset:
        reset_tree(src_dir)

    copy_all_additions(src_dir, camou_browser, ff_ver, release)

    foxtrace_patches_dir = (
        Path("__nonexistent__")
        if args.skip_foxtrace_patches
        else (BROWSER_DIR / "patches" / "zzz-foxtrace")
    )
    patches = collect_patches(camou_browser, foxtrace_patches_dir)
    mode_label = "Verifying" if args.check else "Applying"
    print(f"{mode_label} {len(patches)} patches (Camoucat + FoxTrace)...", flush=True)
    try:
        apply_patches(src_dir, patches)
    finally:
        if args.check:
            print("[check] cleaning worktree back to 'unpatched'...", flush=True)
            reset_tree(src_dir)

    if not args.check:
        (src_dir / "_FOXTRACE_PATCHED").write_text(
            f"{ff_ver}-{release}\n",
            encoding="utf-8",
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
