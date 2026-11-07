"""Python's answers for the decode half of tests/test_rust_parity_runtime.py: `runtime_decode` (hy-runtime `decode`).

The cargo test `rust/crates/hy-runtime/tests/python_parity_runtime_decode.rs` reads each case's arguments as the pyo3 binding
did (rust/crates/hy-rt-py/src/decode.rs: `decode_normalize`, `decode_value`, `decode_event`, `decode_layout_values`), runs
them on the `hy_runtime::decode` primitives and compares the `json.dumps` text, or the exception type and message, with
Python's. An `Unmodelled` case may fall back (never answer differently) unless it says `must_answer`. Arguments are
`_tagged.tagged` JSON (`{"$hex"}` bytes, `{"$bigint"}` integers beyond 64 bits).

Sections, with the seeds and generators of the Python test (imported from it):
    normalize_random      seed 7: 3000 random capture lists, 30% mutated; > 600 answered and > 300 refused (ValueError)
    normalize_edge        33 edge cases
    decode_event_random   seed 11: 4000 random valid specs (normalised by Python) and captured rows; > 3000 answered
    decode_lengths        seed 3: every decoder (28), with and without names, buffers of 0..19 random bytes (1120 cases);
                          `must_answer` for a buffer of 16 bytes or more unless the decoder is f32
    decode_text           utf8 (11) and utf16 (10) invalid sequences; every one must answer
    nonfinite             f32/f64 infinities, NaN, -0.0, 1e16, 1.5e-7 through `decode` and `layout_values` (7 + 14); must answer
    negative_offset       the struct spec with a negative offset (Python's answer; the binding declined it)
    float_repr            seed 21: 3000 doubles (NaN skipped) as f64 fields named by their repr; every one must answer
    decode_event_edge     29 capture lists against one u32 spec
    layout_random         seed 5: 1500 random field lists over random buffers
    layout_edge           14 malformed field lists over bytes(range(40))
"""

from __future__ import annotations

import random
import struct

from python_parity._tagged import answer, tagged, test_module

REPLACES = "tests/test_rust_parity_runtime.py"


def _case(function, args, **flags):
    return {"args": [tagged(a) for a in args], **flags, "python": answer(function, *args)}


def record():
    from hydralysis import runtime_decode as py

    t = test_module("test_rust_parity_runtime")
    norm, dec, event, layout = py._normalize_py, py._decode_py, py._decode_event_py, py._layout_values_py

    rng = random.Random(7)
    normalize_random = []
    for _ in range(3000):
        captures = [t.random_capture(rng) for _ in range(rng.randint(0, 5))]
        if rng.random() < 0.3 and captures:
            item = rng.choice(captures)
            key = rng.choice(["arg", "deref", "size", "as", "names", "label", "reg", "fields", "extra"])
            item[key] = rng.choice([None, True, 1.5, "7", -1, 2 ** 70, [], {}, "0x10", [1, "a"], {"1": 2}, 3])
        normalize_random.append(_case(norm, [captures]))

    normalize_edge = [_case(norm, [captures]) for captures in (
        None, [], {}, "x", 3, [1], [{}], [{"arg": 0, "as": "int", "size": 3}], [{"arg": True}], [{"arg": 0, "deref": [1 << 20]}],
        [{"arg": 0, "deref": [-1]}], [{"arg": 0, "as": "struct", "fields": [{"name": "a", "offset": 4, "type": "u8"}]}],
        [{"arg": 0, "as": "struct", "fields": [{"name": "a", "offset": -4, "type": "u32"}], "size": 8}],
        [{"arg": 0, "as": "struct", "fields": []}], [{"arg": 0, "as": "struct", "fields": [{"name": 1, "type": "u8"}]}],
        [{"arg": 0, "as": "struct", "fields": [{"name": "a", "type": "nope"}]}], [{"reg": "AX"}], [{"reg": "a"}],
        [{"reg": "abcdef"}], [{"reg": "r15", "as": "pointer"}], [{"arg": 0, "names": {"1": "x", "0x1": "y"}}],
        [{"arg": 0, "names": {"zz": "x"}}], [{"arg": 0, "names": []}], [{"arg": 0, "names": {"1": 5, "2": None, "3": True}}],
        [{"arg": 0, "label": 5}], [{"arg": 0, "label": "é" * 70}], [{"arg": 0, "as": " u8"}], [{"arg": 0, "as": "U8"}],
        [{"arg": 0, "as": "u64*"}], [{"arg": 0, "as": "bool"}], [{"arg": 0, "as": "utf8", "size": 4096}],
        [{"arg": 0, "as": "utf8", "size": 0}], [{"arg": 0, "unknown": 1}])]

    rng = random.Random(11)
    decode_event_random = []
    for _ in range(4000):
        while True:
            try:
                specs = norm([t.random_capture(rng) for _ in range(rng.randint(1, 4))])
                break
            except ValueError:
                continue
        decode_event_random.append(_case(event, [specs, t.captured_for(rng, specs)]))

    rng = random.Random(3)
    decode_lengths = []
    for kind in t.KINDS:
        spec = {"arg": 0, "as": kind}
        if kind == "struct":
            spec["fields"] = [{"name": "a", "offset": 0, "type": "u32"}, {"name": "b", "offset": 4, "type": "f64"},
                              {"name": "a", "offset": 12, "type": "i8"}]
        for names in (None, {"1": "one", "-1": "minus", "0": "zero"}):
            if names:
                spec["names"] = names
            [clean] = norm([spec])
            for length in range(0, 20):
                data = bytes(rng.randrange(256) for _ in range(length))
                decode_lengths.append(_case(dec, [clean, data], must_answer=length >= 16 and kind != "f32"))

    [text8], [text16] = norm([{"arg": 0, "as": "utf8"}]), norm([{"arg": 0, "as": "utf16"}])
    decode_text = [_case(dec, [text8, data], must_answer=True) for data in (
        b"", b"\0", b"abc\0def", b"\xff\xfe", b"\xed\xa0\x80", b"\xf0\x9f", b"\xe3\x81", b"\xc0\xaf", b"ok\xf0\x9f\x98",
        b"\xf4\x90\x80\x80", "é日\U0001F600".encode())]
    decode_text += [_case(dec, [text16, data], must_answer=True) for data in (
        b"", b"\0\0", b"a\0b\0", b"a\0\0", b"\x00\xd8", b"\x00\xd8a\0", b"\x00\xdc\x00\xd8", "😀x".encode("utf-16-le"),
        b"a\0\0\0b\0", b"a")]

    nonfinite = []
    for kind, packed in (("f32", struct.pack("<f", float("inf"))), ("f32", struct.pack("<f", float("-inf"))),
                         ("f32", struct.pack("<f", float("nan"))), ("f64", struct.pack("<d", float("nan"))),
                         ("f64", struct.pack("<d", -0.0)), ("f64", struct.pack("<d", 1e16)), ("f64", struct.pack("<d", 1.5e-7))):
        [spec] = norm([{"arg": 0, "as": kind, "names": {"1": "one"}}])
        nonfinite.append({"function": "decode", **_case(dec, [spec, packed], must_answer=True)})
        for names in ({"-0.0": "negzero", "inf": "i", "nan": "n", "1e+16": "big"}, None):
            field = {"name": "f", "offset": 0, "type": kind, **({"names": names} if names else {})}
            nonfinite.append({"function": "layout_values", **_case(layout, [[field], packed], must_answer=True)})

    negative = {"arg": 0, "as": "struct", "fields": [{"name": "a", "offset": -4, "type": "u32"}], "names": {}, "label": ""}
    negative_offset = [_case(dec, [negative, b"\1\2\3\4\5\6\7\x08"])]

    rng = random.Random(21)
    float_repr = []
    for _ in range(3000):
        if rng.random() < 0.5:
            packed = struct.pack("<Q", rng.getrandbits(64))
        else:
            packed = struct.pack("<d", rng.uniform(-1, 1) * 10 ** rng.randint(-30, 30))
        value = struct.unpack("<d", packed)[0]
        if value != value:
            continue
        field = {"name": "f", "offset": 0, "type": "f64", "names": {repr(value): "hit"}}
        float_repr.append(_case(layout, [[field], packed], must_answer=True))

    [u32] = norm([{"arg": 0, "as": "u32", "label": "n"}])
    decode_event_edge = [_case(event, [[u32], captures]) for captures in (
        None, [], [None], [{}], [{"hex": "01000000"}], [{"hex": ""}], [{"hex": "0100000"}], [{"hex": " 01 00 00 00 "}],
        [{"hex": "01 00 0 0 00"}], [{"hex": "ZZ"}], [{"hex": 5}], [{"hex": None}], [{"error": ""}], [{"error": "", "hex": "01000000"}],
        [{"error": 0, "pointer": "p", "hex": "01000000"}], [{"error": ["x"]}], [0], [""], [[]], [[1]], [5], [True],
        [{"pointer": 1, "hex": "01000000"}], {}, {"a": 1}, "ab", [{"hex": "ÿ"}], [{"hex": "0١"}], [{"hex": "FFFFFFFF"}])]

    rng = random.Random(5)
    names = {"0": "zero", "1": "one", "-3": "minus three"}
    layout_random = []
    for _ in range(1500):
        fields = []
        for i in range(rng.randint(0, 5)):
            field = {"name": "f%d" % i, "offset": rng.choice([0, 1, 4, 8, 12, 30, 100]), "type": rng.choice(t.TYPES + ["Blob", "", "SomeStruct"])}
            if rng.random() < 0.3:
                field["size"] = rng.choice([0, 1, 3, 4, 16, 100])
            if rng.random() < 0.3:
                field["names"] = names
            if rng.random() < 0.2:
                field["enum"] = "EKind"
            fields.append(field)
        data = t.random_buffer(rng) + bytes(rng.randrange(256) for _ in range(rng.choice([0, 8, 32])))
        layout_random.append(_case(layout, [fields, data]))
    layout_edge = [_case(layout, [fields, bytes(range(40))]) for fields in (
        [{"offset": 0}], [{"name": "x"}], [{"name": "x", "offset": "4", "type": "u8"}], [{"name": "x", "offset": 1.5, "type": "u8"}],
        [{"name": "x", "offset": -1, "type": "u8"}], [{"name": "x", "offset": 0, "type": None}], [{"name": "x", "offset": 0, "type": 5}],
        [{"name": "x", "offset": 0, "type": "f32", "names": {"1": "x"}}], [{"name": "x", "offset": 0, "type": "bool", "names": {}}],
        [{"name": "x", "offset": 0, "type": "u8", "size": -2}], [1], "x", None, [{"name": "x", "offset": 0, "type": "u8", "size": "2"}])]

    # The exe never calls `decode` by itself: hy-recorder decodes a hit's captures through `decode_event` (hooks.rs), with
    # the bytes the agent sent as hex. Every `decode` case above, as the event the exe decodes it in.
    decode_as_event = []
    for name, cases in (("decode_lengths", decode_lengths), ("decode_text", decode_text), ("negative_offset", negative_offset)):
        for index, case in enumerate(cases):
            spec, data = case["args"][0], bytes.fromhex(case["args"][1]["$hex"])
            captured = [{"pointer": "0x1000", "hex": data.hex()}]
            decode_as_event.append({"source": name, "index": index, "captured": captured, "python": answer(event, [spec], captured)})
    for index, case in enumerate(nonfinite):
        if case["function"] == "decode":
            spec, data = case["args"][0], bytes.fromhex(case["args"][1]["$hex"])
            captured = [{"pointer": "0x1000", "hex": data.hex()}]
            decode_as_event.append({"source": "nonfinite", "index": index, "captured": captured, "python": answer(event, [spec], captured)})

    return {"thresholds": {"normalize_random_answered": 601, "normalize_random_refused": 301, "decode_event_random_answered": 3001},
            "normalize_random": normalize_random, "normalize_edge": normalize_edge, "decode_event_random": decode_event_random,
            "decode_lengths": decode_lengths, "decode_text": decode_text, "nonfinite": nonfinite, "negative_offset": negative_offset,
            "float_repr": float_repr, "decode_event_edge": decode_event_edge, "layout_random": layout_random, "layout_edge": layout_edge,
            "decode_as_event": decode_as_event}
