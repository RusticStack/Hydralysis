"""`durable._frame_lines_py` and `durable.scan_bytes` (Python twin, no native helper) over the corpora of tests/test_native.py.

Same inputs as the test: `test_native.corpus(7)` and `corpus(11)` (9 fixed cases + 300 generated each). Each case: the bytes,
Python's frame lines `[start, end, crc_ok]`, the scan's `as_status()` and its records.
"""

from __future__ import annotations

from unittest.mock import patch

from python_parity import data, plain

REPLACES = "tests/test_native.py"


def record():
    import test_native as t
    from hydralysis import durable

    out = {}
    with patch.object(durable, "_native", None):
        for seed in (7, 11):
            cases = []
            for raw in t.corpus(seed):
                scan = durable.scan_bytes(raw)
                cases.append({"data": data(raw), "frame_lines": plain(durable._frame_lines_py(raw)),
                              "status": plain(scan.as_status()), "records": plain(scan.records)})
            out["corpus_%d" % seed] = cases
    return out
