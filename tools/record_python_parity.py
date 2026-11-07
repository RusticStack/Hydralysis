"""Python's answers for the in-process parity tests, frozen as fixtures the cargo tests read.

The tests `tests/test_rust_parity*.py` (and the others listed in `tools/python_parity/__init__.py`) compared a Python function
with its Rust port in one process, through the extension `hydralysis._native`. Both the package and the extension are deleted
before V1.0, so the Python half of each comparison is recorded here, while Python still exists, as
`rust/tests-data/python-parity/<name>.json`; the Rust half moves to a cargo test in the crate that owns the function, which
reads the inputs and Python's answer from the fixture and asserts equality as the Python test did.

    python tools/record_python_parity.py                 record every fixture
    python tools/record_python_parity.py --only NAME     record one (repeatable)
    python tools/record_python_parity.py --check         record into a scratch folder and compare byte for byte with the tree

A recorder is a module `tools/python_parity/<name>.py` with a function `record()` that returns a JSON value (plain JSON: the
module turns bytes, tuples and exceptions into JSON itself, with the helpers below). It runs the Python implementation only
(`HYDRALYSIS_IMPL=python`), with an isolated `HYDRALYSIS_ROOT` / `HYDRALYSIS_CONFIG`, and must be deterministic: fixed seeds,
no clock, no path of this run in an answer. The process is re-run with `PYTHONHASHSEED=0` so set order is fixed as well.
"""

from __future__ import annotations

import argparse
import importlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPOSITORY = Path(__file__).resolve().parent.parent
OUT = REPOSITORY / "rust" / "tests-data" / "python-parity"
RECORDERS = REPOSITORY / "tools" / "python_parity"
WORK = Path(os.environ.get("HYDRALYSIS_PARITY_WORK") or (REPOSITORY / "test-work" / "python-parity"))


def dumps(value) -> str:
    """The one spelling of a fixture: key order kept, UTF-8, one space indent, LF, a final newline."""
    return json.dumps(value, ensure_ascii=False, indent=1, allow_nan=False) + "\n"


def names() -> list[str]:
    return sorted(path.stem for path in RECORDERS.glob("*.py") if not path.stem.startswith("_"))


def _isolate() -> None:
    """Never the owner's configuration: a fresh root and config under the work folder."""
    root = WORK / "root"
    shutil.rmtree(root, ignore_errors=True)
    root.mkdir(parents=True)
    config = root / "config.json"
    config.write_text("{}", encoding="utf-8")
    os.environ.update({"HYDRALYSIS_ROOT": str(root), "HYDRALYSIS_CONFIG": str(config), "HYDRALYSIS_TEST_ROOT": str(WORK / "tests"),
                       "HYDRALYSIS_IMPL": "python", "HYDRALYSIS_NATIVE": "0", "HYDRALYSIS_MCP": "python"})
    (WORK / "tests").mkdir(parents=True, exist_ok=True)
    # tools/ first even though it is already on the path as the script's folder: tests/python_parity.py must not shadow the
    # package tools/python_parity.
    for folder in (REPOSITORY / "src", REPOSITORY / "tests", REPOSITORY / "tools"):
        while str(folder) in sys.path:
            sys.path.remove(str(folder))
        sys.path.insert(0, str(folder))


def record(name: str, out: Path) -> Path:
    module = importlib.import_module("python_parity." + name)
    value = module.record()
    document = {"fixture": name, "reference": "the Python implementation (src/hydralysis), recorded by tools/record_python_parity.py",
                "replaces": getattr(module, "REPLACES", ""), "value": value}
    text = dumps(document)
    path = out / (name + ".json")
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
    return path


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--only", action="append", help="record this fixture only (repeatable)")
    parser.add_argument("--check", action="store_true", help="record into a scratch folder and compare with the tree")
    parser.add_argument("--out", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if os.environ.get("PYTHONHASHSEED") != "0":
        env = dict(os.environ, PYTHONHASHSEED="0")
        return subprocess.call([sys.executable, *sys.argv], env=env)
    if not (REPOSITORY / "src" / "hydralysis" / "__init__.py").is_file():
        print("the Python implementation (src/hydralysis) is gone: the fixtures can no longer be recorded", file=sys.stderr)
        return 2
    selected = args.only or names()
    unknown = sorted(set(selected) - set(names()))
    if unknown:
        parser.error("no recorder %s in %s" % (unknown, RECORDERS))
    _isolate()
    if args.check:
        scratch = Path(tempfile.mkdtemp(prefix="parity-check-", dir=WORK))
        failed = []
        try:
            for name in selected:
                fresh = record(name, scratch)
                kept = OUT / fresh.name
                same = kept.is_file() and kept.read_bytes() == fresh.read_bytes()
                print("%-28s %s" % (name, "identical" if same else "DIFFERS"))
                if not same:
                    failed.append(name)
        finally:
            shutil.rmtree(scratch, ignore_errors=True)
        return 1 if failed else 0
    out = Path(args.out) if args.out else OUT
    for name in selected:
        path = record(name, out)
        print("%-28s %8d bytes  %s" % (name, path.stat().st_size, path.relative_to(REPOSITORY).as_posix() if path.is_relative_to(REPOSITORY) else path))
    return 0


if __name__ == "__main__":
    sys.exit(main())
