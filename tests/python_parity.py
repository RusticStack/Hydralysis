"""The in-process parity tests (Python function against its Rust port through `hydralysis._native`) once Python is gone.

Each such module calls `replaced_by(...)` before it imports `hydralysis`: with no importable `hydralysis` package the whole
module is skipped, and the reason names the cargo test that holds the same comparison against Python's recorded answers
(`tools/record_python_parity.py`, fixtures in `rust/tests-data/python-parity/`). The module is deleted with the package.
"""

from __future__ import annotations

import importlib.util
import unittest


def python_importable() -> bool:
    try:
        return importlib.util.find_spec("hydralysis") is not None
    except (ImportError, ValueError):
        return False


def replaced_by(*cargo_tests: str) -> None:
    """Skips the calling module (raised at import) when the Python package is not importable."""
    if not python_importable():
        raise unittest.SkipTest("in-process parity with the Python implementation, which is not here; the comparison is now %s"
                                % ", ".join(cargo_tests))
