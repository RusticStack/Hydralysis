"""Python's answers for tests/test_trace_hashes_native.py: `hydralysis.trace_hashes` (hy-trace `hashes`).

The cargo test `rust/crates/hy-trace/tests/python_parity_trace_hashes.rs` runs the same inputs through the public
`hy_trace::hashes` API (primitives, `Registry`, `Dictionary`, `annotate_constants`, `interpretation`, `scan_constants`), with
the thin glue the Python wrapper put around the pyo3 binding (`add_lines`, `add_manifest`, `resolve`'s number parse, the
shaping of `annotate_constants` / `interpretation` / `interpret_events` / `find_name_users`) rebuilt in the test, and compares
with Python's answers: values as JSON text (key order kept), errors as `[type, HashError code or null, str(error)]`.

Sections, one per test method, with the seeds and counts of the Python test (inputs imported from it):
    primitives    Random(7): 5 fixed + 60 random byte strings, 13 calls each (845 answers)
    errors        the 4 refused primitive calls
    builtins      6 built-in algorithms x 17 texts, plus one bytes input each (108 answers)
    codecs        the 4 profile codecs x 10 texts (40 answers)
    bad_codecs    7 codecs refused (or not)
    dictionary    the word list / manifest / repeated-source dictionary: 21 names x 4 algorithms resolved, + 1
    repeated      a dictionary over ["fnv1a64", "crc32", "fnv1a64"]
    refusals      13 refused dictionary calls and the size after them
    collision     the forced crc16 collision (search over sha256(str(i))[:12], i < 5000)
    annotation    annotate_constants / interpretation / interpret_events on one dictionary
    annotation_errors   5 refused annotation calls
    scan          the synthetic image (its bytes, sections and `_bounds` as data) x limits (50, 1, 2, 3, 0) x functions (2)
    name_search   find_name_users for "Inventory", limits 50 and 1
    bulk          Random(3): 3000 generated names, one add_lines, 200 probes
"""

from __future__ import annotations

import hashlib
import random

from python_parity import data, plain
from python_parity._tagged import test_module

REPLACES = "tests/test_trace_hashes_native.py"


def outcome(function, *args, **kwargs) -> dict:
    """{"ok": plain value} or {"error": [type, HashError code or None, str(error)]}."""
    from hydralysis.trace_hashes import HashError

    try:
        return {"ok": plain(function(*args, **kwargs))}
    except Exception as error:  # noqa: BLE001 - the type, code and text are the comparison
        return {"error": [type(error).__name__, error.code if isinstance(error, HashError) else None, str(error)]}


def record():
    from hydralysis import trace_hashes
    from hydralysis.trace_hashes import Dictionary, Registry

    t = test_module("test_trace_hashes_native")
    case = t.RustMatchesPython("test_the_name_search_agrees")
    names = list(case.NAMES)

    # primitives: the 13 calls of test_primitives_agree_on_generated_bytes, in its order
    calls = (lambda d: trace_hashes.fnv(d, 32), lambda d: trace_hashes.fnv(d, 64), lambda d: trace_hashes.fnv(d, 32, variant="1"),
             lambda d: trace_hashes.fnv(d, 64, variant="1"),
             lambda d: trace_hashes.fnv(d, 32, basis=0x12345678, prime=0x01000193),
             lambda d: trace_hashes.fnv(d, 64, basis=0x1_0000_0000, prime=3),
             trace_hashes.crc_generic, lambda d: trace_hashes.crc_generic(d, width=16, poly=0x1021, init=0xFFFF, xorout=0, refin=False, refout=False),
             lambda d: trace_hashes.crc_generic(d, width=64, poly=0x42F0E1EBA9EA3693, init=0, xorout=0, refin=False, refout=False),
             lambda d: trace_hashes.crc_generic(d, width=8, poly=7, init=0, xorout=0, refin=True, refout=False),
             lambda d: trace_hashes.murmur3_32(d), lambda d: trace_hashes.murmur3_32(d, 0x9747B28C),
             lambda d: trace_hashes.murmur3_32(d, 2 ** 40 + 5))
    rng = random.Random(7)
    samples = [b"", b"a", b"abc", b"123456789", bytes(range(256))] + [rng.randbytes(rng.randrange(0, 70)) for _ in range(60)]
    primitives = [{"data": data(sample), "answers": [outcome(call, sample) for call in calls]} for sample in samples]

    errors = [outcome(lambda: trace_hashes.fnv(b"x", 16)), outcome(lambda: trace_hashes.fnv(b"x", 32, variant="2")),
              outcome(lambda: trace_hashes.crc_generic(b"x", width=7)), outcome(lambda: trace_hashes.crc_generic(b"x", width=65))]

    texts = names + [""]
    builtins = []
    for name in Registry().names():
        builtins.append({"algorithm": name, "texts": [outcome(lambda: Registry().compute(name, text)) for text in texts],
                         "bytes": data(b"\x00\xffabc"), "bytes_answer": outcome(lambda: Registry().compute(name, b"\x00\xffabc"))})

    codec_texts = names[:8] + ["", "ABC"]
    codecs = [{"id": codec["id"], "answers": [outcome(lambda: case.codec_registry().compute(codec["id"], text)) for text in codec_texts]}
              for codec in case.CODECS]

    base = case.CODECS
    bad = [{**base[0], "id": "x1", "vectors": []}, {**base[0], "id": "x2", "vectors": [{"input": "A", "output": "0x1"}]},
           {**base[0], "id": "fnv1a64"}, {**base[0], "id": "x3", "base": "sha1"}, {**base[0], "id": "X4"},
           {**base[2], "id": "x5", "bits": 7}, {**base[0], "id": "x6", "bits": 16}]
    bad_codecs = [{"codec": codec, "answer": outcome(lambda: Registry().add_codec(codec) and "ok")} for codec in bad]

    # test_dictionaries_answer_alike
    word_list = "\n".join(names[:6]) + "\n# comment\n\n  spaced name  \n"
    manifest = ["data/archive/Items.tbl", "data\\archive\\Spells.tbl", "noext"]
    probes = names + ["spaced name", "Items", "Items.tbl", "Spells", "nothing"]
    dictionary = case.dictionary()
    rows = []
    for name in probes:
        for algorithm in dictionary.algorithms:
            rows.append(dictionary.resolve(algorithm, dictionary.registry.compute(algorithm, name)))
    rows.append(dictionary.resolve("crc32", "0x1234"))
    dictionary_section = {
        "algorithms": list(dictionary.algorithms), "word_list": word_list, "word_list_source": "fixture word list",
        "manifest": manifest, "manifest_source": "archive manifest", "names": names, "probes": probes,
        "answer": plain({"len": len(dictionary), "rows": rows, "digest": dictionary.digest(), "collisions": dictionary.collisions(),
                         "sources": [[name, sorted(sources)] for name, sources in sorted(dictionary.sources.items())]})}

    def repeated_run():
        d = Dictionary(algorithms=["fnv1a64", "crc32", "fnv1a64"])
        d.add("one", "s")
        return d.digest(), d.resolve("fnv1a64", 5)
    repeated = outcome(repeated_run)

    # test_refusals_are_the_same: each call's input, then its answer
    refusal_calls = [("add", "x", " "), ("add", "x", "\x1c"), ("add", "", "s"), ("add", "a\0b", "s"), ("add", "n" * 513, "s"),
                     ("add", 5, "s"), ("add", "x", None), ("resolve", "nope", 1), ("resolve", "fnv1a64", "zz"),
                     ("resolve", "fnv1a64", -1), ("resolve", "fnv1a64", 1 << 64), ("resolve", "fnv1a64", True),
                     ("add_lines", "ok\n" + "n" * 600, "s")]
    d = Dictionary(algorithms=["fnv1a64"])
    refusal_rows = []
    for op, first, second in refusal_calls:
        answer = outcome(lambda: getattr(d, op)(first, second))
        if "ok" in answer:
            answer = {"ok": "ok"}
        # 1 << 64 does not fit a JSON number the cargo side reads exactly: it is written as its decimal digits, tagged
        second_value = {"$bigint": str(second)} if isinstance(second, int) and not isinstance(second, bool) and second >= 1 << 64 else second
        refusal_rows.append({"op": op, "args": [first, second_value], "answer": answer})
    refusals = {"algorithms": ["fnv1a64"], "calls": refusal_rows, "len": len(d)}

    # test_a_forced_collision_is_ambiguous_in_both
    registry = case.codec_registry()
    seen, pair = {}, None
    for index in range(5000):
        name = hashlib.sha256(str(index).encode()).hexdigest()[:12]
        value = registry.compute("crc16", name)
        if value in seen:
            pair = (seen[value], name, value)
            break
        seen[value] = name
    cd = Dictionary(registry, algorithms=["crc16"])
    cd.add(pair[0], "list one")
    cd.add(pair[1], "list two")
    collision = {"first": pair[0], "second": pair[1], "value": pair[2], "found_at": index,
                 "answer": plain([cd.resolve("crc16", pair[2]), cd.collisions(),
                                  trace_hashes.annotate_constants(cd, [{"value": pair[2], "where": "rva:0x1000"}])])}

    # test_annotation_and_interpretation_agree
    ad = case.dictionary(("fnv1a64", "fnv1a32", "crc32"))
    reg = ad.registry
    values = [reg.compute("fnv1a64", "Door"), 0x77, reg.compute("fnv1a64", "Enemy"), reg.compute("fnv1a64", "Door")]
    constants = [{"value": reg.compute("fnv1a64", "Enemy"), "where": "rva:0x1010"}, {"value": 0xDEAD, "where": "rva:0x2000"},
                 {"value": "0x%x" % reg.compute("fnv1a32", "Door")}, {"value": reg.compute("crc32", "Weapon")}]
    events = [{"event_id": "ev_1", "payload": {"record": values[0], "n": 3, "list": [1], "map": {}}},
              {"event_id": "ev_2", "payload": {"record": 0x77}}, {"event_id": "ev_3", "payload": {"record": "0x%x" % values[2]}},
              {"event_id": "ev_4"}, {"event_id": "ev_5", "payload": {}}, {"event_id": "ev_6", "payload": {"record": True}},
              {"event_id": "ev_7", "payload": {"record": -4}}, {"event_id": "ev_8", "payload": {"record": 1.5}},
              {"event_id": "ev_9", "payload": {"record": "junk"}}, {"payload": {"record": values[0]}}]
    out = {"annotate": trace_hashes.annotate_constants(ad, constants),
           "annotate_named": trace_hashes.annotate_constants(ad, constants, ["fnv1a64"]),
           "interpretation": trace_hashes.interpretation(ad, "fnv1a64", values, parent="hn_parent"),
           "events": trace_hashes.interpret_events(ad, "fnv1a64", events, ["record", "absent"]),
           "empty": trace_hashes.interpretation(ad, "nope", [])}
    ad.add("Window", "later list")
    out["changed"] = trace_hashes.interpret_events(ad, "fnv1a64", events, ["record"])
    annotation = {"algorithms": ["fnv1a64", "fnv1a32", "crc32"], "values": values, "constants": constants, "events": events,
                  "fields": ["record", "absent"], "parent": "hn_parent", "later": ["Window", "later list"], "answer": plain(out)}

    # test_annotation_errors_are_the_same
    ed = case.dictionary(("fnv1a64", "crc32"))
    annotation_errors = {"algorithms": ["fnv1a64", "crc32"], "cases": [
        {"call": "annotate", "constants": [{"value": 1}], "algorithms": ["nope"],
         "answer": outcome(lambda: trace_hashes.annotate_constants(ed, [{"value": 1}], ["nope"]))},
        {"call": "annotate", "constants": [{"value": 1}], "algorithms": ["fnv1a32"],
         "answer": outcome(lambda: trace_hashes.annotate_constants(ed, [{"value": 1}], ["fnv1a32"]))},
        {"call": "annotate", "constants": [{"value": "x"}], "algorithms": None,
         "answer": outcome(lambda: trace_hashes.annotate_constants(ed, [{"value": "x"}]))},
        {"call": "annotate", "constants": [{}], "algorithms": None, "answer": outcome(lambda: trace_hashes.annotate_constants(ed, [{}]))},
        {"call": "interpretation", "algorithm": "fnv1a32", "values": [1],
         "answer": outcome(lambda: trace_hashes.interpretation(ed, "fnv1a32", [1]))}]}

    # test_the_constant_scan_agrees: the image as data
    image, value, other = case.image()
    sections = [{"name": data(bytes(s.Name)), "rva": s.VirtualAddress, "pointer": s.PointerToRawData, "size": s.SizeOfRawData,
                 "characteristics": s.Characteristics} for s in image.sections]
    bounds = []
    for section in image.sections:
        for rva in range(section.VirtualAddress, section.VirtualAddress + max(section.SizeOfRawData, 64)):
            try:
                found = image._bounds(rva)
            except ValueError:
                bounds.append([rva, "raises"])
                continue
            if found is not None:
                bounds.append([rva, list(found)])
    hashes = [(value, 64), (other, 32), (0, 64)]
    scans = []
    for limit in (50, 1, 2, 3, 0):
        for functions in (None, [(0x1000, 0x1100)]):
            scans.append({"limit": limit, "functions": plain(functions),
                          "answer": outcome(lambda: trace_hashes.scan_constants(image, hashes, limit=limit, functions=functions))})
    scan = {"data": data(image.data), "sections": sections, "bounds": bounds,
            "bounds_note": "image._bounds(rva) for every RVA a hit can have: listed RVAs answer the range or raise; others answer None",
            "hashes": plain(hashes), "cases": scans}

    def name_search():
        nd = Dictionary(algorithms=["fnv1a64", "crc32"])
        nd.add("Inventory", "word list")
        return [trace_hashes.find_name_users(nd, "Inventory", image, algorithms=["fnv1a64"], limit=limit) for limit in (50, 1)]
    names_answer = {"dictionary": ["fnv1a64", "crc32"], "add": ["Inventory", "word list"], "name": "Inventory",
                    "algorithms": ["fnv1a64"], "limits": [50, 1], "answer": outcome(name_search)}

    # test_a_bulk_dictionary_agrees
    rng = random.Random(3)
    bulk_names = ["".join(chr(rng.choice([rng.randrange(97, 123), rng.randrange(0xC0, 0x250), rng.randrange(0x4E00, 0x4E40)]))
                          for _ in range(rng.randrange(1, 20))) for _ in range(3000)]
    bd = Dictionary(algorithms=["fnv1a64", "fnv1a32", "crc32", "murmur3_32"])
    bd.add_lines("\n".join(bulk_names), "bulk")
    probe = [bd.resolve("fnv1a32", bd.registry.compute("fnv1a32", name)) for name in bulk_names[:200]]
    bulk = {"algorithms": ["fnv1a64", "fnv1a32", "crc32", "murmur3_32"], "names": bulk_names, "source": "bulk",
            "answer": plain([len(bd), bd.digest(), probe, bd.collisions()])}

    return {"names": names, "codecs": case.CODECS, "primitives": primitives, "errors": errors, "builtins": builtins,
            "codec_texts": codec_texts, "codec_answers": codecs, "bad_codecs": bad_codecs, "dictionary": dictionary_section,
            "repeated": repeated, "refusals": refusals, "collision": collision, "annotation": annotation,
            "annotation_errors": annotation_errors, "scan": scan, "name_search": names_answer, "bulk": bulk}
