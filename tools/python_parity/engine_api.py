"""Python's answers for the api.py classes of tests/test_rust_parity_engine.py: CatalogParity, CallParity, AddressParity
(cargo test -p hy-engine --test python_parity_engine).

`args` is the JSON text the test handed engine_call_rs (non-ASCII written as is: the same value), `python` Python's outcome.
The generators are the test's own (same seeds, same counts).
"""

from __future__ import annotations

import json
import random
import re

from python_parity import data, plain
from python_parity._engine_common import REPLACES, original, python  # noqa: F401 - REPLACES is read

import test_rust_parity_engine as t
from hydralysis import api, pe


def dumps(*args) -> str:
    return json.dumps(list(args), ensure_ascii=False)


def catalog() -> dict:
    table = original(api.tool_table)()
    digest = original(api.catalog_hash)()
    not_available = []
    for detail in ({}, {"tool": "job", "options": ["a", "b"]}, {"op": "list", "later": "now", "catalog": 1}, {"text": "a\u00e7\u00e3o \U0001F600"}):
        for message in ("m", "a\u00e7\u00e3o", ""):
            want = python(api.not_available, "doctor", message, **detail)
            not_available.append({"args": dumps("doctor", message, detail, api.CATALOG_EPOCH, digest), "python": want})
    rng = random.Random(1)
    altered_tables = []
    for _ in range(20):
        altered = json.loads(json.dumps(table))
        altered[rng.randrange(len(altered))]["description"] = rng.choice(t.WORDS) + str(rng.random())
        changed = [index for index, (a, b) in enumerate(zip(altered, table)) if a != b]
        assert len(changed) == 1
        hashed = original(api.catalog_hash)(altered)
        assert hashed != digest
        altered_tables.append({"index": changed[0], "description": altered[changed[0]]["description"], "python": hashed})
    return {"hash": digest, "table": plain(table), "version": api.__version__, "instructions": original(api.instructions)(),
            "not_available": not_available, "altered_tables": altered_tables}


def checks() -> dict:
    rng = random.Random(9)
    names = list(api.TOOL_NAMES) + list(api.CLI_ONLY) + ["nope", "", "Fingerprint"]
    values = [None, 0, 1, 40, 200, 201, 65536, 65537, -1, True, False, 1.9, 0.5, "7", "x", "", " 8 ", [], {}, "1_0", 10**30, 2.5e30]
    cases = []
    for _ in range(1500):
        args = rng.choice([None, {}, [], "x", 3] + [{key: rng.choice(values) for key in rng.sample(["limit", "count", "size", "other"], rng.randrange(0, 4))}
                                                   for _ in range(6)])
        name = rng.choice(names)
        want = python(api._check_call, name, args)
        sub = {key: args[key] for key in ("limit", "count", "size") if key in args} if isinstance(args, dict) else args
        cases.append({"args": dumps(name, sub), "python": want, "rust_ok_means": plain(args or {})})
    unknown = {"args": dumps(5, {}), "python": python(api._check_call, 5, {})}
    assert unknown["python"] == {"error": ["ValueError", "unknown tool 5"]}
    return {"cases": cases, "unknown_name": unknown}


def hex_bytes() -> list:
    rng = random.Random(2)
    cases = []
    for size in (0, 1, 2, 3, 31, 32, 255, 4096, 65536):
        raw = bytes(rng.randrange(256) for _ in range(size))
        cases.append({"data": data(raw), "python": original(api._hex)(raw)})
    return cases


def job_listings() -> list:
    rng = random.Random(4)
    cases = []
    for index in range(300):
        records = []
        for _ in range(rng.randrange(0, 30)):
            record = {}
            for key in ("id", "job_id", "kind", "state", "created_at", "started_at", "owner", "log_path", "extra", "elapsed_s", "complete"):
                if rng.random() < 0.5:
                    if key in ("created_at", "started_at"):
                        record[key] = rng.choice([1, 2, 3, 1.5, 2.5, 3, 1_700_000_000.25, True, 0])
                    else:
                        record[key] = rng.choice(t.WORDS + [1, None, {"client": "c"}, [1, 2]])
            records.append(record)
        limit = rng.choice([1, 5, 20, 100])
        want = python(api._job_listing, [dict(r) for r in records], limit)
        cases.append({"label": "case %d" % index, "args": dumps(records, limit), "python": want})
    for label, odd in (("odd", [{"created_at": None}, {"id": 1}]), ("mixed", [{"created_at": "2026"}, {"id": 1}])):
        cases.append({"label": label, "args": dumps(odd, 5), "python": python(api._job_listing, odd, 5)})
    return cases


def prologue() -> dict:
    sha256 = [{"args": dumps(value), "python": python(api._sha256_arg, value)}
              for value in ("a" * 64, "A" * 64, "g" * 64, "a" * 63, "a" * 65, "", None, 5, "a" * 64 + "\n", "\u0661" * 64, "aB" * 32)]
    image_base = [{"args": dumps(value), "python": python(api._image_base_arg, value)}
                  for value in ("0x140000000", "5368709120", " 0x10 ", "0b101", "0o17", "1_000", "0x", "", "base", "0x_ff", "00", "012", -5, 7,
                                "1.5", "-0x10", "\u0663", "it's", "a\\b")]
    md_path = [{"args": dumps(path), "python": python(api._md_path, path)}
               for path in ("C:\\a\\b.md", "C:/a/b.md", "C:\\a\\b.MD", "C:\\a\\.md", "C:\\a\\b.", "C:\\a\\b", "C:\\", "C:", "C:b.md", "\\a\\b.md",
                            "a\\b.md", "b.md", "", "C:\\a\\b.md\\", "C:\\a\\.\\b.md", "C:\\a\\..\\b.md", "C:\\a.b\\c", "D:\\x\\y.tar.md", "C:\\a\\b..md",
                            "C:\\a\\.hidden.md", "c:/A/B.md", "C:\\a b\\c d.md", "C:\\a\\b.md ", "C:\\a\\b.md.", "C:\\a\\md", "\\\\srv\\share\\x.md",
                            "//srv/share/x.md", "C:\\a:b.md")]
    return {"sha256": sha256, "image_base": image_base, "md_path": md_path}


def small_helpers() -> dict:
    job_ids = [{"args": dumps(job), "test": bool(re.fullmatch(r"job-[0-9a-f]{12}", job))}
               for job in ("export-1", "decompile-1", "overlay-1", "job-0123456789ab", "job-0123456789AB", "job-0123456789a", "job-0123456789ab\n", "x", "",
                           "job-")]
    list_of = [{"args": dumps(value), "python": python(api._list, value)}
               for value in (None, "a b\tc", " ", "", ["x", 1], {"a": 1}, 5, "a\x1cb", "caf\u00e9\u00a0x")]
    options_bag = [{"args": dumps(args), "python": python(api._options_bag, args)}
                   for args in ({}, {"options": None}, {"options": {"a": 1}}, {"options": []}, {"options": "x"}, {"options": {}})]
    script_options = []
    for options in (None, {}, {"isolation": "private"}, {"isolation": "x"}, {"isolation": 3}, {"isolation": None}, {"readonly": True},
                    {"readonly": 1}, {"readonly": "yes"}, [1], "x", {"as": "me"}, {"isolation": [], "readonly": 5}):
        want = python(api._script_options, options)
        validation = "error" in want and want["error"][0] == "ValueError" and want["error"][1].startswith(
            ("options must be", "ghidra_run options.isolation", "ghidra_run options.readonly"))
        # empty options run the script as before; anything else reaches the capability dispatch
        expected = want if validation else {"ok": bool(options)}
        script_options.append({"args": dumps(options), "python": want, "expected": expected})
    backups = []
    for options in ({}, {"op": "list"}, {"op": "verify"}, {"op": "remove"}, {"op": "x"}, {"op": None}, {"op": 3}):
        op = options.get("op", "list")
        expected = {"ok": op} if op in ("list", "verify", "remove") else {"error": ["ValueError", "backups options.op must be list, verify or remove"]}
        backups.append({"args": dumps(options), "test": expected})
    return {"script_job_id_ok": job_ids, "list_of": list_of, "options_bag": options_bag, "script_options": script_options, "backups_op": backups}


def addresses() -> list:
    base = 0x140000000
    cases = []
    for text in ("name:main", " hash:0x12 ", "rva:0x1000", "va:0x140001000", "va:0x1000", "0x1000", "0x140001000", " 4096 ", "seg:1", "", ":",
                 "rva:", "rva:-1", "-5", "0x", "1_000", "0b11", "0o7", "0x_1", "RVA:0X10", "Va:0x140000010", "1e3", "\u0663"):
        stripped = text.strip()
        if stripped.startswith(("name:", "hash:")):
            cases.append({"args": dumps(text, base), "python": "mapped"})
            continue
        want = python(pe.parse_rva, stripped, base)
        case = {"args": dumps(text, base), "python": want}
        if "ok" in want:
            case["bare"] = None if ":" in stripped else int(stripped, 0)
        cases.append(case)
    return cases


def record():
    return {"catalog": catalog(), "check_call": checks(), "hex_bytes": hex_bytes(), "job_listing": job_listings(), "prologue": prologue(),
            "small_helpers": small_helpers(), "parse_address": addresses()}
