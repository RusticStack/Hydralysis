"""Shared by the trace and runtime recorders: Python inputs with the type distinctions their bindings saw, and the answer text.

The pyo3 bindings of `hy-trace` and `hy-rt-py` looked at the exact Python type of each argument (a tuple is not a list, an
integer beyond 64 bits is not a float, bytes are not text). `tagged` keeps those distinctions in plain JSON so the cargo test
can rebuild the very input the binding received:

    {"$tuple": [...]}     a tuple
    {"$bigint": "123"}    an int outside [-2**63, 2**64)
    {"$float": "nan"}     a non-finite float ("nan", "inf", "-inf")
    {"$hex": "..."}       bytes

Everything else is JSON as it is (bool stays bool, int stays int, float stays float, dict key order is kept).
`answer` is what the Python tests compared: `{"ok": json.dumps(result)}` (default separators, insertion order, `NaN` and
`Infinity` as Python writes them) or `{"error": [type name, str(error)]}`.
"""

from __future__ import annotations

import copy
import importlib
import importlib.util
import json
import math
import sys
from pathlib import Path

TESTS = Path(__file__).resolve().parents[2] / "tests"


def tagged(value):
    if value is None or isinstance(value, (bool, str)):
        return value
    if isinstance(value, int):
        return value if -(2 ** 63) <= value < 2 ** 64 else {"$bigint": str(value)}
    if isinstance(value, float):
        if math.isfinite(value):
            return value
        return {"$float": "nan" if math.isnan(value) else ("inf" if value > 0 else "-inf")}
    if isinstance(value, (bytes, bytearray)):
        return {"$hex": bytes(value).hex()}
    if isinstance(value, tuple):
        return {"$tuple": [tagged(item) for item in value]}
    if isinstance(value, list):
        return [tagged(item) for item in value]
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            if not isinstance(key, str) or key.startswith("$"):
                raise TypeError("a fixture key must be text without a leading $, not %r" % (key,))
            out[key] = tagged(item)
        return out
    raise TypeError("a fixture cannot hold %s" % type(value).__name__)


def answer(function, *args, **kwargs) -> dict:
    """The Python tests' `outcome`: the arguments are deep-copied, the result is its `json.dumps` text."""
    args, kwargs = copy.deepcopy(args), copy.deepcopy(kwargs)
    try:
        return {"ok": json.dumps(function(*args, **kwargs))}
    except Exception as error:  # noqa: BLE001 - the type and text are the comparison
        return {"error": [type(error).__name__, str(error)]}


def test_module(name: str):
    """Import tests/NAME. The test modules import `python_parity` from tests/, which the tools package of the same name
    shadows while recording, so tests/python_parity.py stands in for it during the import."""
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location("python_parity", TESTS / "python_parity.py")
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    saved = sys.modules.get("python_parity")
    sys.modules["python_parity"] = helper
    try:
        return importlib.import_module(name)
    finally:
        if saved is not None:
            sys.modules["python_parity"] = saved
        else:
            sys.modules.pop("python_parity", None)
