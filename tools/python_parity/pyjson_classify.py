"""`durable._classify` of the known refusals and of mutated documents (tests/test_rust_pyjson.py).

Same inputs as the test: DOCUMENTS, then the mutated documents of seed HYDRALYSIS_PARITY_SEED's default 20261102 + 11
(24 seed documents x 60 mutations, the test's generator replayed). Each case: the bytes and Python's (kind, value, reason).
"""

from __future__ import annotations

import json
import random

from python_parity import data, plain

REPLACES = "tests/test_rust_pyjson.py"
SEED = 20261102


def mutated() -> list[bytes]:
    """The inputs of test_mutated_documents_read_the_same, in its order (its loop, with the check replaced by a collect)."""
    rng = random.Random(SEED + 11)
    pieces = [b"", b"{", b"}", b"[", b"]", b",", b":", b'"', b"\\", b"\n", b"\x01", b"\xc3", b"\xff", b"1", b"-", b"tr", b"\\u"]
    shapes = [{"a": 1, "b": [1, 2, {"c": "é"}], "d": None}, [1, "x", True, 2.5], {"k": "line\nbreak\t\"q\" \\  "},
              {"nested": {"deeper": {"deepest": [[], {}, ""]}}}]
    seeds = [json.dumps(shape, ensure_ascii=ascii_only, indent=indent).encode()
             for shape in shapes for ascii_only in (True, False) for indent in (None, 1, 2)]
    out = []
    for seed in seeds:
        for _ in range(60):
            raw = bytearray(seed)
            for _ in range(rng.randint(1, 3)):
                at = rng.randint(0, len(raw))
                kind = rng.choice(["insert", "delete", "cut"])
                if kind == "insert":
                    raw[at:at] = rng.choice(pieces)
                elif kind == "delete" and raw:
                    del raw[min(at, len(raw) - 1)]
                else:
                    del raw[at:]
            out.append(bytes(raw))
    return out


def case(raw: bytes) -> dict:
    from hydralysis import durable

    kind, value, reason = durable._classify(raw)
    return {"raw": data(raw), "kind": kind, "value": plain(value), "reason": reason}


def record():
    import test_rust_pyjson as t

    return {"documents": [case(raw) for raw in t.DOCUMENTS], "mutated": [case(raw) for raw in mutated()]}
