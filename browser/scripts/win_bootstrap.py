#!/usr/bin/env python3
"""Bootstrap local Windows sources and build tools for FoxTrace.

Downloads and verifies:
  1. Pinned daijro/camoufox checkout under browser/worktree/camoufox
  2. Official Firefox 159.0 source tarball (verified against SHA-256)
  3. Prebuilt sccache Windows x86_64 binary under browser/worktree/tools/sccache
  4. MozillaBuild installer under browser/worktree/downloads/
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BROWSER_DIR = ROOT / "browser"
WORKTREE_DIR = BROWSER_DIR / "worktree"
DOWNLOADS_DIR = WORKTREE_DIR / "downloads"
TOOLS_DIR = WORKTREE_DIR / "tools"
CAMOUFOX_DIR = WORKTREE_DIR / "camoufox"
UPSTREAM_JSON = BROWSER_DIR / "upstream.json"


def resolve_exe(name: str) -> str:
    exe = shutil.which(name)
    if not exe:
        raise RuntimeError(f"Required executable not found on PATH: {name}")
    return exe


def run(cmd: list[str], cwd: Path | None = None) -> None:
    print(f"+ {' '.join(cmd)}", flush=True)
    subprocess.run(  # noqa: S603
        cmd,
        cwd=str(cwd) if cwd else None,
        check=True,
    )


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest().lower()


def download_file(
    url: str,
    dest: Path,
    expected_sha256: str | None = None,
) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists():
        if expected_sha256:
            actual = sha256_file(dest)
            if actual == expected_sha256.lower():
                short = actual[:16]
                print(f"[ok] {dest.name} verified (sha256={short}...)", flush=True)
                return dest
            print(f"[warn] {dest.name} hash mismatch, re-downloading...", flush=True)
            dest.unlink()
        else:
            size = dest.stat().st_size
            print(f"[ok] {dest.name} already present ({size} bytes)", flush=True)
            return dest

    part = dest.with_suffix(dest.suffix + ".part")
    curl = shutil.which("curl.exe") or resolve_exe("curl")

    cmd = [
        curl,
        "-L",
        "--fail",
        "--retry",
        "4",
        "--retry-delay",
        "2",
        "-C",
        "-",
        "--progress-bar",
        "-o",
        str(part),
        url,
    ]
    run(cmd)

    if expected_sha256:
        actual = sha256_file(part)
        if actual != expected_sha256.lower():
            part.unlink(missing_ok=True)
            raise RuntimeError(
                f"SHA-256 mismatch for {dest.name}: "
                f"expected {expected_sha256}, got {actual}"
            )
        print(f"[verified] {dest.name} sha256={actual}", flush=True)

    part.replace(dest)
    return dest


def sync_camoufox(repo_url: str, commit: str) -> None:
    git_exe = resolve_exe("git")
    if not (CAMOUFOX_DIR / ".git").exists():
        CAMOUFOX_DIR.mkdir(parents=True, exist_ok=True)
        run([git_exe, "init", str(CAMOUFOX_DIR)])

    origin_check = subprocess.run(  # noqa: S603
        [git_exe, "remote", "get-url", "origin"],
        cwd=str(CAMOUFOX_DIR),
        capture_output=True,
        text=True,
        check=False,
    )
    if origin_check.returncode != 0:
        run([git_exe, "remote", "add", "origin", repo_url], cwd=CAMOUFOX_DIR)
    elif origin_check.stdout.strip() != repo_url:
        run([git_exe, "remote", "set-url", "origin", repo_url], cwd=CAMOUFOX_DIR)

    head = subprocess.run(  # noqa: S603
        [git_exe, "rev-parse", "HEAD"],
        cwd=str(CAMOUFOX_DIR),
        capture_output=True,
        text=True,
        check=False,
    )
    if head.returncode == 0 and head.stdout.strip().lower() == commit.lower():
        print(f"[ok] camoufox already at pinned commit {commit[:12]}", flush=True)
        return

    run([git_exe, "fetch", "--depth", "1", "origin", commit], cwd=CAMOUFOX_DIR)
    run([git_exe, "checkout", "--force", "FETCH_HEAD"], cwd=CAMOUFOX_DIR)
    print(f"[ok] camoufox synced to {commit[:12]}", flush=True)


def install_sccache(url: str, version: str, expected_sha256: str) -> Path:
    sccache_exe = TOOLS_DIR / "sccache" / "sccache.exe"
    if sccache_exe.exists():
        print(f"[ok] sccache already present at {sccache_exe}", flush=True)
        return sccache_exe

    zip_path = DOWNLOADS_DIR / f"sccache-{version}-win64.zip"
    download_file(url, zip_path, expected_sha256=expected_sha256)
    out_dir = TOOLS_DIR / "sccache"
    out_dir.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zip_path, "r") as zf:
        for member in zf.infolist():
            if member.filename.endswith("sccache.exe"):
                with zf.open(member) as src, sccache_exe.open("wb") as dst:
                    shutil.copyfileobj(src, dst)
                break
    if not sccache_exe.exists():
        raise RuntimeError(f"sccache.exe not found inside {zip_path}")
    print(f"[ok] extracted sccache to {sccache_exe}", flush=True)
    return sccache_exe


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Bootstrap FoxTrace Windows build sources."
    )
    parser.add_argument(
        "--skip-firefox",
        action="store_true",
        help="Skip Firefox source tarball",
    )
    parser.add_argument(
        "--skip-camoufox",
        action="store_true",
        help="Skip Camoufox clone",
    )
    parser.add_argument(
        "--skip-tools",
        action="store_true",
        help="Skip sccache and MozillaBuild download",
    )
    args = parser.parse_args()

    cfg = json.loads(UPSTREAM_JSON.read_text(encoding="utf-8"))

    if not args.skip_camoufox:
        sync_camoufox(cfg["camoufox"]["repo_url"], cfg["camoufox"]["commit"])

    if not args.skip_firefox:
        ff = cfg["firefox"]
        download_file(
            ff["tarball_url"],
            DOWNLOADS_DIR / ff["tarball_name"],
            expected_sha256=ff["tarball_sha256"],
        )

    if not args.skip_tools:
        tools = cfg["tools"]
        install_sccache(
            tools["sccache_url"],
            tools["sccache_version"],
            expected_sha256=tools["sccache_sha256"],
        )
        mb_root = Path(os.environ.get("MOZILLABUILD", r"C:\mozilla-build"))
        if mb_root.exists():
            print(f"[ok] MozillaBuild already installed at {mb_root}", flush=True)
        else:
            mb_name = tools.get("mozillabuild_name", "MozillaBuildSetup-4.2.1.exe")
            mb_installer = DOWNLOADS_DIR / mb_name
            download_file(
                tools["mozillabuild_url"],
                mb_installer,
                expected_sha256=tools["mozillabuild_sha256"],
            )
            print(
                f"[action] MozillaBuild installer downloaded to {mb_installer}.\n"
                f"         Install to C:\\mozilla-build (Administrator PowerShell):\n"
                f"         & '{mb_installer}' /S /D=C:\\mozilla-build",
                flush=True,
            )

    print("\nBootstrap complete.", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
