#!/usr/bin/env python3
"""Drive native Windows Firefox compilation inside MozillaBuild.

Supports:
  --profile dev      : Fast local build (sccache, no LTO/PGO)
  --profile release  : ThinLTO + PGO + Rust SIMD release build
  --step bootstrap   : Run ./mach --no-interactive bootstrap
  --step configure   : Run ./mach configure (fast toolchain/VS SDK check)
  --step build       : Run full ./mach build
  --step binaries    : Fast incremental C++ rebuild (./mach build binaries)
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BROWSER_DIR = ROOT / "browser"
WORKTREE_DIR = BROWSER_DIR / "worktree"
CAMOUFOX_DIR = WORKTREE_DIR / "camoufox"
TOOLS_DIR = WORKTREE_DIR / "tools"
UPSTREAM_JSON = BROWSER_DIR / "upstream.json"


def to_msys_path(p: Path) -> str:
    s = str(p.resolve()).replace("\\", "/")
    if len(s) >= 2 and s[1] == ":":
        return f"/{s[0].lower()}{s[2:]}"
    return s


def find_mozillabuild_bash() -> tuple[Path, Path]:
    mb_root = Path(os.environ.get("MOZILLABUILD", r"C:\mozilla-build"))
    bash = mb_root / "msys2" / "usr" / "bin" / "bash.exe"
    if not bash.exists():
        raise RuntimeError(
            f"MozillaBuild not found at {mb_root}.\n"
            "Install browser/worktree/downloads/MozillaBuildSetup-4.2.1.exe "
            "to C:\\mozilla-build first."
        )
    return mb_root, bash


def mozilla_rust_version(src_dir: Path) -> str:
    """Resolve the pinned Rust version Mozilla builds this Firefox tree with.

    Cross-language LTO (--enable-lto=cross,thin) requires rustc's LLVM major
    version to match the clang fetched by `mach bootstrap`.
    """
    rust_yml = src_dir / "taskcluster" / "kinds" / "toolchain" / "rust.yml"
    if not rust_yml.exists():
        raise RuntimeError(f"Missing Mozilla toolchain descriptor: {rust_yml}")
    text = rust_yml.read_text(encoding="utf-8")
    for alias in ("win64-rust", "linux64-rust"):
        versions: set[str] = set()
        for entry in re.split(r"^(?=\S)", text, flags=re.MULTILINE):
            if re.search(
                rf"^\s+(?:toolchain-alias|default):\s*{re.escape(alias)}$",
                entry,
                re.MULTILINE,
            ):
                versions.update(re.findall(r"'--channel',\s*'(\d+\.\d+\.\d+)'", entry))
        if len(versions) == 1:
            return versions.pop()
        if len(versions) > 1:
            raise RuntimeError(
                f"{rust_yml}: multiple Rust versions aliased {alias}: "
                f"{sorted(versions)}"
            )
    raise RuntimeError(
        f"{rust_yml}: expected one Rust release aliased win64-rust or linux64-rust"
    )


def ensure_rust_toolchain(rust_version: str) -> None:
    rustup = shutil.which("rustup")
    if not rustup:
        raise RuntimeError(
            f"rustup not found on PATH; release LTO build requires Rust {rust_version}"
        )
    res = subprocess.run(  # noqa: S603
        [rustup, "toolchain", "list"],
        capture_output=True,
        text=True,
        check=True,
    )
    installed = any(
        line.split()[0] == rust_version or line.startswith(f"{rust_version}-")
        for line in res.stdout.splitlines()
        if line.strip()
    )
    if not installed:
        raise RuntimeError(
            f"Required Mozilla Rust toolchain '{rust_version}' is not installed.\n"
            f"Install with: rustup toolchain install {rust_version} --profile minimal "
            f"--target x86_64-pc-windows-msvc"
        )


def verify_llvm_major_match(rust_version: str, mozbuild_state: Path) -> None:
    """Fail fast if pinned rustc LLVM major disagrees with bootstrapped clang-cl."""
    rustc = shutil.which("rustc")
    if not rustc:
        raise RuntimeError("rustc not found on PATH")
    rust_res = subprocess.run(  # noqa: S603
        [rustc, f"+{rust_version}", "-vV"],
        capture_output=True,
        text=True,
        check=True,
    )
    rust_llvm_match = re.search(
        r"^LLVM version:\s*(\d+)\.(\d+(?:\.\d+)?)",
        rust_res.stdout,
        re.MULTILINE,
    )
    if not rust_llvm_match:
        raise RuntimeError(
            f"Could not determine LLVM version from rustc +{rust_version} -vV"
        )
    rust_llvm_major = int(rust_llvm_match.group(1))
    rust_llvm_str = f"{rust_llvm_match.group(1)}.{rust_llvm_match.group(2)}"

    clang_cl = mozbuild_state / "clang" / "bin" / "clang-cl.exe"
    if not clang_cl.exists():
        print(
            f"[info] clang-cl not yet bootstrapped; rustc +{rust_version} "
            f"uses LLVM {rust_llvm_str}",
            flush=True,
        )
        return

    clang_res = subprocess.run(  # noqa: S603
        [str(clang_cl), "--version"],
        capture_output=True,
        text=True,
        check=True,
    )
    clang_match = re.search(r"clang version\s+(\d+)\.(\d+(?:\.\d+)?)", clang_res.stdout)
    if not clang_match:
        raise RuntimeError(f"Could not parse clang version from {clang_cl} --version")
    clang_major = int(clang_match.group(1))
    clang_str = f"{clang_match.group(1)}.{clang_match.group(2)}"

    if rust_llvm_major != clang_major:
        raise RuntimeError(
            f"Cross-LTO LLVM major mismatch: clang-cl is {clang_str} (LLVM "
            f"{clang_major}) but rustc +{rust_version} uses LLVM {rust_llvm_str} "
            f"(LLVM {rust_llvm_major})."
        )
    print(
        f"[ok] LLVM major matched: clang-cl {clang_str} <-> "
        f"rustc {rust_version} (LLVM {rust_llvm_str})",
        flush=True,
    )


def ensure_pgo_profile(ff_version: str, mozbuild_state: Path) -> Path:
    """Resolve (or fetch + SHA-256 verify) Mozilla's win64 PGO profile."""
    pgo_script = CAMOUFOX_DIR / "browser" / "scripts" / "pgo.py"
    pgo_pins = CAMOUFOX_DIR / "browser" / "scripts" / "data" / "pgo-profiles.json"
    if not pgo_script.exists() or not pgo_pins.exists():
        raise RuntimeError(
            f"Missing Camoucat PGO files under {CAMOUFOX_DIR / 'browser' / 'scripts'}"
        )
    pin = json.loads(pgo_pins.read_text(encoding="utf-8"))
    if pin.get("firefox") != ff_version:
        raise RuntimeError(
            f"Camoucat PGO pins are for Firefox {pin.get('firefox')}, not {ff_version}"
        )
    win64_pin = pin.get("profiles", {}).get("win64")
    if not isinstance(win64_pin, dict) or not win64_pin.get("sha256"):
        raise RuntimeError(f"Missing win64 PGO pin in {pgo_pins}")

    profile_dir = mozbuild_state / "camoucat-pgo" / str(win64_pin["sha256"])
    profdata = profile_dir / "merged.profdata"
    jarlog = profile_dir / "en-US.log"
    if not (profdata.is_file() and jarlog.is_file()):
        env = os.environ.copy()
        env["MOZBUILD_STATE_PATH"] = str(mozbuild_state)
        print(
            f"[pgo] fetching Mozilla Firefox {ff_version} win64 PGO profile...",
            flush=True,
        )
        subprocess.run(  # noqa: S603
            [sys.executable, str(pgo_script), "fetch", "windows", "x86_64"],
            env=env,
            check=True,
        )
    if not profdata.is_file() or profdata.stat().st_size == 0:
        raise RuntimeError(f"Missing or empty PGO profile data: {profdata}")
    if not jarlog.is_file() or jarlog.stat().st_size == 0:
        raise RuntimeError(f"Missing or empty PGO jarlog: {jarlog}")
    print(
        f"[ok] win64 PGO profile ready: {profile_dir} "
        f"(profdata={profdata.stat().st_size} B, jarlog={jarlog.stat().st_size} B)",
        flush=True,
    )
    return profile_dir


def write_mozconfig(
    src_dir: Path,
    profile: str,
    rust_toolchain: str | None = None,
    pgo_dir: Path | None = None,
) -> Path:
    template = BROWSER_DIR / "mozconfig" / f"windows-{profile}.mozconfig"
    if not template.exists():
        raise RuntimeError(f"Missing mozconfig template: {template}")
    content = template.read_text(encoding="utf-8")

    if rust_toolchain:
        content = f"export RUSTUP_TOOLCHAIN={rust_toolchain}\n\n" + content

    if pgo_dir is not None and profile == "release":
        profdata_win = str((pgo_dir / "merged.profdata").resolve()).replace("\\", "/")
        jarlog_win = str((pgo_dir / "en-US.log").resolve()).replace("\\", "/")
        content += (
            "\nac_add_options --enable-profile-use=cross\n"
            f'ac_add_options --with-pgo-profile-path="{profdata_win}"\n'
            f'ac_add_options --with-pgo-jarlog="{jarlog_win}"\n'
        )

    sccache_exe = TOOLS_DIR / "sccache" / "sccache.exe"
    if sccache_exe.exists() and profile == "dev":
        # Native Windows forward-slash path (mach configure runs native Python,
        # which cannot resolve MSYS /f/... paths).
        sccache_win = str(sccache_exe.resolve()).replace("\\", "/")
        content += f'\nac_add_options --with-ccache="{sccache_win}"\n'

    dest = src_dir / "mozconfig"
    dest.write_text(content, encoding="utf-8")
    pgo_enabled = pgo_dir is not None
    print(f"[ok] wrote {dest} (profile={profile}, pgo={pgo_enabled})", flush=True)
    return dest


def run_in_mozillabuild(
    mb_root: Path,
    bash: Path,
    src_dir: Path,
    mach_cmd: str,
    rust_toolchain: str | None = None,
) -> None:
    sccache_dir = WORKTREE_DIR / "sccache-cache"
    sccache_dir.mkdir(parents=True, exist_ok=True)
    mozbuild_state = WORKTREE_DIR / "mozbuild-state"
    mozbuild_state.mkdir(parents=True, exist_ok=True)

    env = os.environ.copy()
    env["MOZILLABUILD"] = str(mb_root)
    env["MSYSTEM"] = "MINGW64"
    env["MSYS2_PATH_TYPE"] = "inherit"
    env["CHERE_INVOKING"] = "1"
    env["MOZBUILD_STATE_PATH"] = str(mozbuild_state)
    env["SCCACHE_DIR"] = str(sccache_dir)
    env["SCCACHE_CACHE_SIZE"] = "20G"
    if rust_toolchain:
        env["RUSTUP_TOOLCHAIN"] = rust_toolchain
    extra_paths = [
        str(TOOLS_DIR / "sccache"),
        str(mb_root / "bin"),
        str(mb_root / "python3"),
        str(mb_root / "python3" / "Scripts"),
        str(mb_root / "msys2" / "usr" / "bin"),
    ]
    env["PATH"] = ";".join(extra_paths) + ";" + env.get("PATH", "")

    src_msys = to_msys_path(src_dir)
    shell_script = f'set -euo pipefail; cd "{src_msys}"; {mach_cmd}'
    print(f"+ [MozillaBuild] {mach_cmd}", flush=True)
    subprocess.run(  # noqa: S603
        [str(bash), "-lc", shell_script],
        env=env,
        check=True,
    )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Build FoxTrace Firefox natively on Windows."
    )
    parser.add_argument("--profile", choices=["dev", "release"], default="dev")
    parser.add_argument(
        "--step",
        choices=["bootstrap", "configure", "build", "binaries", "package"],
        default="build",
    )
    parser.add_argument(
        "--no-pgo",
        action="store_true",
        help="Disable Mozilla win64 PGO profile-use on release builds",
    )
    args = parser.parse_args()

    cfg = json.loads(UPSTREAM_JSON.read_text(encoding="utf-8"))
    ff_version = str(cfg["firefox"]["version"])
    src_dir = WORKTREE_DIR / f"firefox-{ff_version}"
    if not src_dir.exists():
        raise RuntimeError(
            f"Missing patched source tree at {src_dir}. Run win_patch.py first."
        )

    mb_root, bash = find_mozillabuild_bash()
    mozbuild_state = WORKTREE_DIR / "mozbuild-state"
    mozbuild_state.mkdir(parents=True, exist_ok=True)
    rust_toolchain: str | None = None
    pgo_dir: Path | None = None
    if args.profile == "release":
        rust_toolchain = mozilla_rust_version(src_dir)
        ensure_rust_toolchain(rust_toolchain)
        verify_llvm_major_match(rust_toolchain, mozbuild_state)
        print(
            f"[ok] release profile pinned to Mozilla Rust toolchain {rust_toolchain}",
            flush=True,
        )
        if not args.no_pgo:
            pgo_dir = ensure_pgo_profile(ff_version, mozbuild_state)

    write_mozconfig(
        src_dir,
        args.profile,
        rust_toolchain=rust_toolchain,
        pgo_dir=pgo_dir,
    )

    if args.step == "bootstrap":
        run_in_mozillabuild(
            mb_root,
            bash,
            src_dir,
            "./mach --no-interactive bootstrap --application-choice=browser",
            rust_toolchain=rust_toolchain,
        )
    elif args.step == "configure":
        run_in_mozillabuild(
            mb_root,
            bash,
            src_dir,
            "./mach configure",
            rust_toolchain=rust_toolchain,
        )
    elif args.step == "build":
        run_in_mozillabuild(
            mb_root,
            bash,
            src_dir,
            "./mach build",
            rust_toolchain=rust_toolchain,
        )
    elif args.step == "binaries":
        run_in_mozillabuild(
            mb_root,
            bash,
            src_dir,
            "./mach build binaries",
            rust_toolchain=rust_toolchain,
        )
    elif args.step == "package":
        run_in_mozillabuild(
            mb_root,
            bash,
            src_dir,
            "./mach package",
            rust_toolchain=rust_toolchain,
        )

    return 0


if __name__ == "__main__":
    sys.exit(main())
