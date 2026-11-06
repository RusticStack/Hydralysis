"""Build the release: the cp313-abi3-win_amd64 wheel and the sdist, and check what they hold.

    python tools/build_wheel.py [--out dist] [--jobs N] [--no-sdist] [--target-dir DIR] [--offline]
    python tools/build_wheel.py --check dist/hydralysis-*.whl

The wheel carries the package, the extension, and hydralysis/bin/{hy_agent_dll.dll,hy_agent_dll32.dll,hydralysis.exe}, hydralysis/resources (what the Python fallback reads). Neither it nor the sdist
carries tests, fixtures or test data. Needs Rust and maturin (`pip install "maturin>=1.7,<2"`).
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_native  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
WHEEL_NAME = re.compile(r"hydralysis-[^-]+-cp313-abi3-win_amd64\.whl$")
REQUIRED_IN_WHEEL = ("hydralysis/_native.pyd", "hydralysis/bin/hy_agent_dll.dll", "hydralysis/bin/hy_agent_dll.dll.sha256",
                     "hydralysis/bin/hy_agent_dll32.dll", "hydralysis/bin/hy_agent_dll32.dll.sha256",
                     "hydralysis/bin/hydralysis.exe",
                     "hydralysis/_mode.py", "hydralysis/cli.py", "hydralysis/resources/scripts/RusticQuery.java",
                     "hydralysis/resources/trace_schema/event.schema.json", "hydralysis/resources/profiles/baseline_fixtures.toml",
                     "hydralysis/resources/skills/hydralysis/SKILL.md")
# What hy-trace compiles in from the package tree: a source build fails without them.
REQUIRED_IN_SDIST = ("native/hydralysis-mcp/resources/trace_schema/event.schema.json", "native/hydralysis-mcp/resources/profiles/baseline_fixtures.toml",
                     "native/hydralysis-mcp/resources/scripts/RusticQuery.java", "native/hydralysis-mcp/resources/scripts/RusticSetup.java")
# A path part that says test or fixture, a Rust unit-test file, or a test map. `hydralysis/resources/scripts` and the like do not match.
FORBIDDEN = re.compile(r"(^|/)(tests?|test[-_]work|testdata|fixtures?|benchmarks)(/|$)|(^|/)tests?\.rs$|(^|/)test_[^/]*\.py$|(^|/)TESTMAP[^/]*$"
                       r"|(^|/)hy-recorder-worker(\.exe)?$|__pycache__|\.py[co]$", re.I)


def forbidden(names) -> list[str]:
    return sorted(name for name in names if FORBIDDEN.search(name))


def check_wheel(path: Path) -> list[str]:
    problems = []
    if not WHEEL_NAME.search(path.name):
        problems.append("%s is not a cp313-abi3-win_amd64 wheel of hydralysis" % path.name)
    with zipfile.ZipFile(path) as archive:
        names = archive.namelist()
    problems += ["missing from the wheel: " + name for name in REQUIRED_IN_WHEEL if name not in names]
    problems += ["test material in the wheel: " + name for name in forbidden(names)]
    return problems


def check_sdist(path: Path) -> list[str]:
    with tarfile.open(path) as archive:
        names = [name.split("/", 1)[1] for name in archive.getnames() if "/" in name]
    return (["missing from the sdist: " + name for name in REQUIRED_IN_SDIST if name not in names]
            + ["test material in the sdist: " + name for name in forbidden(names)])


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", default=str(ROOT / "dist"))
    parser.add_argument("--jobs", type=int)
    parser.add_argument("--target-dir")
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--no-sdist", action="store_true")
    parser.add_argument("--check", nargs="*", help="only check these built files")
    args = parser.parse_args(argv)
    if args.check is None:
        # The agent and the host are not what maturin builds; they go into the package tree first, and the wheel takes them from there.
        build_native.build("dist", target_dir=args.target_dir, offline=args.offline, jobs=args.jobs, extension=False)
        out = Path(args.out)
        common = [sys.executable, "-m", "maturin"]
        command = common + ["build", "--locked", "--profile", "dist", "--out", str(out), "--interpreter", sys.executable,
                            "--compatibility", "off"]
        if args.target_dir:
            command += ["--target-dir", args.target_dir]
        if args.jobs:
            command += ["--jobs", str(args.jobs)]
        if args.offline:
            command.append("--offline")
        subprocess.run(command, check=True, cwd=ROOT, env=build_native.cargo_env())
        built =sorted(out.glob("hydralysis-*.whl"), key=lambda path: path.stat().st_mtime)[-1:]
        if not args.no_sdist:
            subprocess.run(common + ["sdist", "--out", str(out)], check=True, cwd=ROOT)
            built += sorted(out.glob("hydralysis-*.tar.gz"), key=lambda path: path.stat().st_mtime)[-1:]
    else:
        built = [Path(path) for path in args.check]
    problems = []
    for path in built:
        problems += check_wheel(path) if path.suffix == ".whl" else check_sdist(path)
        print(path, path.stat().st_size)
    print("\n".join(problems), file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
