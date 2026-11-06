"""Python's evidence identity on the values of tests/test_evidence_parity.py (class IdentityVectors).

That test checks Python against the TypeScript reference checkout (node); hy-store's tests/evidence_parity.rs checks Rust
against the same reference. This fixture adds the third side: Rust against Python itself, so the two stay identical
when no checkout or node is there. Recorded: `canonical_digest` of the test's hard values, the two claims it builds
(`build_content`), their `compute_evidence_id`, and `verify_content` of each claim and of the flipped one.
"""

from __future__ import annotations

from python_parity import outcome, plain

REPLACES = "tests/test_evidence_parity.py"


def hard_values(evidence) -> list:
    """The values of test_the_canonical_digest_equals_the_references_on_hard_values, in its order."""
    pinned = evidence.build_content(game="cp", build="2.5", kind="function", name="ForceMoveTo", address="rva:0x2e3270",
                                    note="moves the vehicle", source="decompile line 12", subsystem="vehicles")
    return [
        pinned,
        {"b": [1, "x \u0001\U0001F600", None, True, False, -7, 0], "a": {"￮": 1, "\U00010000": 2}},
        {"": "", "z": [], "y": {}, "control": "".join(chr(i) for i in range(32)) + "\x7f\"\\/"},
        {"Z": 1, "a": 2, "_": 3, "é": 4, "e": 5, "́": 6, "10": 7, "9": 8},
        [[], [[]], {"nested": {"deeper": {"deepest": [1, 2, {"k": "v"}]}}}],
        "plain string", None, 12345678901234, 0,
    ]


def record():
    from hydralysis import evidence

    values = hard_values(evidence)
    pinned = values[0]
    plain_claim = evidence.build_content(game="g", build="b", kind="k", name="n", note="a", source="s")
    plain_id = evidence.compute_evidence_id(plain_claim)
    return {
        "hard_values": [{"value": plain(value), "digest": evidence.canonical_digest(value)} for value in values],
        "pinned": {"content": plain(pinned), "evidence_id": evidence.compute_evidence_id(pinned)},
        "claim": {"content": plain(plain_claim), "evidence_id": plain_id,
                  "verify": outcome(evidence.verify_content, plain_claim, plain_id),
                  "verify_flipped": outcome(evidence.verify_content, {**plain_claim, "note": "b"}, plain_id),
                  "verify_malformed": outcome(evidence.verify_content, plain_claim, "ev_nope")},
    }
