"""Build the Rust parts for a checkout and put them where the package finds them.

    python tools/build_native.py [--profile release|dist] [--fixtures] [--target-dir DIR] [--offline] [--jobs N]

src/hydralysis/_native.pyd          the extension (crate native/)
src/hydralysis/bin/hy_agent_dll.dll the injected agent (crate hy-agent-dll)
src/hydralysis/bin/hydralysis-mcp.exe the MCP host (crate hydralysis-mcp)

--fixtures also builds the test targets that the live runtime tests look for in target/<profile> (hy-fixture.exe).

A process that has the extension loaded keeps the file locked. Windows refuses the copy then, and a stale extension gives hangs
that look like anything else, so a failed or unequal copy is an error here and names the process's file. None of these files are
committed; tools/build_wheel.py uses this script for the release build.
"""

from __future__ import annotations

import argparse
import filecmp
import hashlib
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKAGE = ROOT / "src" / "hydralysis"
CRATES = ("hydralysis-native", "hy-agent-dll", "hydralysis-mcp")


def copy_exact(built: Path, destination: Path) -> None:
    """Copy and compare: a locked destination or a short copy stops the build."""
    if not built.is_file():
        raise SystemExit("build finished but %s is missing" % built)
    destination.parent.mkdir(parents=True, exist_ok=True)
    try:
        shutil.copy2(built, destination)
    except OSError as exc:
        raise SystemExit("cannot replace %s (a process that has it loaded?): %s" % (destination, exc)) from exc
    if not filecmp.cmp(built, destination, shallow=False):
        raise SystemExit("%s differs from %s after the copy" % (destination, built))
    print(destination)


def cargo_env(target_dir: str | None = None) -> dict[str, str]:
    """The environment for building these crates.

    The host and the extension link capstone and SQLite, which cc-rs compiles from C. A compiler wrapper from a machine's cargo
    config (rustc-wrapper, CC_KNOWN_WRAPPER_CUSTOM) cannot take cl.exe, so the build runs without one; an empty variable overrides
    the config.
    """
    env = dict(os.environ, RUSTC_WRAPPER="", CC_KNOWN_WRAPPER_CUSTOM="")
    if target_dir:
        env["CARGO_TARGET_DIR"] = target_dir
    return env


def record_hash(library: Path) -> None:
    """`<library>.sha256`: what the runtime checks before it injects this library into a target."""
    digest = hashlib.sha256(library.read_bytes()).hexdigest()
    library.with_name(library.name + ".sha256").write_text(digest + "\n", encoding="ascii")


def build(profile: str = "release", *, fixtures: bool = False, target_dir: str | None = None, offline: bool = False,
          jobs: int | None = None, extension: bool = True) -> None:
    env = cargo_env(target_dir)
    subprocess.run([sys.executable, str(ROOT / "tools" / "gen_mcp_catalog.py")], check=True)
    subprocess.run([sys.executable, str(ROOT / "tools" / "gen_mcp_help.py")], check=True)
    command = ["cargo", "build", "--locked", "--profile", profile, "--manifest-path", str(ROOT / "Cargo.toml")]
    for crate in (CRATES if extension else CRATES[1:]):
        command += ["-p", crate]
    if fixtures:
        command += ["-p", "hy-runtime", "--bins", "--lib"]
    if offline:
        command.append("--offline")
    if jobs:
        command += ["--jobs", str(jobs)]
    subprocess.run(command, check=True, env=env, cwd=ROOT)
    out = Path(env.get("CARGO_TARGET_DIR") or ROOT / "target") / profile
    if extension:
        copy_exact(out / "_native.dll", PACKAGE / "_native.pyd")
    copy_exact(out / "hy_agent_dll.dll", PACKAGE / "bin" / "hy_agent_dll.dll")
    record_hash(PACKAGE / "bin" / "hy_agent_dll.dll")
    copy_exact(out / "hydralysis-mcp.exe", PACKAGE / "bin" / "hydralysis-mcp.exe")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--profile", default="release", choices=("release", "dist"))
    parser.add_argument("--fixtures", action="store_true", help="also build the runtime test targets")
    parser.add_argument("--target-dir", help="CARGO_TARGET_DIR (default: the workspace's target/)")
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--jobs", type=int)
    args = parser.parse_args(argv)
    build(args.profile, fixtures=args.fixtures, target_dir=args.target_dir, offline=args.offline, jobs=args.jobs)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
