"""Recorders of Python's answers for the in-process parity tests (see tools/record_python_parity.py).

One module per fixture, `record()` returns plain JSON. The helpers below give every recorder the same spelling for the
things JSON has no word for, so the cargo side reads them one way:

    outcome(f, *args)  {"ok": <value>} or {"error": [<exception type name>, <str(exception)>]}
    data(b)            {"$hex": "..."} for bytes (lower-case hex, one form: no base64 crate in the workspace)
    plain(v)           v with bytes -> {"$hex"}, tuple -> list, set/frozenset -> sorted list, float nan/inf -> {"$float": "nan"|"inf"|"-inf"}
"""

from __future__ import annotations

import math


def data(raw: bytes) -> dict:
    return {"$hex": bytes(raw).hex()}


def plain(value):
    if isinstance(value, (bytes, bytearray, memoryview)):
        return data(bytes(value))
    if isinstance(value, float) and not math.isfinite(value):
        return {"$float": "nan" if math.isnan(value) else ("inf" if value > 0 else "-inf")}
    if isinstance(value, (list, tuple)):
        return [plain(item) for item in value]
    if isinstance(value, (set, frozenset)):
        return sorted(plain(item) for item in value)
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError("a fixture key must be a string, not %r" % (key,))
            out[key] = plain(item)
        return out
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    raise TypeError("a fixture cannot hold %s" % type(value).__name__)


def outcome(function, *args, **kwargs) -> dict:
    """What FUNCTION(*ARGS) answers, or the type and text of what it raises (as the Python tests compared them)."""
    try:
        return {"ok": plain(function(*args, **kwargs))}
    except Exception as error:  # noqa: BLE001 - the type and text are the comparison
        return {"error": [type(error).__name__, str(error)]}


# The test modules call `python_parity.replaced_by(...)` (tests/python_parity.py) at import. A recorder imports those modules
# with tools/ ahead of tests/ on the path, so this package answers that import: the package is importable here, nothing to skip.
def python_importable() -> bool:
    return True


def replaced_by(*cargo_tests: str) -> None:
    return None
