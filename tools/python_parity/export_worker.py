"""export_worker (replay, partial, decompile_row, keys_sha256, parity, body_hash) and crossbuild.match.

Same inputs as tests/test_rust_parity_export.py: its replay contents (written to `decompile.jsonl` beside a valid
`imports.json` in a fresh folder; the folder is written {FOLDER} in an answer), the 3000-row file (written as a recipe:
one row template plus the per-row overrides; the recorder checks the recipe gives the same bytes, and records each file's
sha256 so the cargo test checks its rebuild too), the pure-helper cases with the parity sample of seed 5 (100 cases), the
body_hash cases over tests/test_pe.image (its bytes recorded) and the crossbuild builds of seeds 0..59.
"""

from __future__ import annotations

import copy
import hashlib
import json
import random
import tempfile
from pathlib import Path
from unittest.mock import patch

from python_parity import data, outcome, plain

REPLACES = "tests/test_rust_parity_export.py"


def _replay(t, ew, content, completed_before=0, max_row=None):
    with tempfile.TemporaryDirectory() as folder:
        base = Path(folder)
        job = base / "job.json"
        out = base / "decompile.jsonl"
        if content is not None:
            out.write_bytes(content)
        (base / "imports.json").write_text(json.dumps({"build_sha256": t.BUILD, "state": "done", "imports": []}))
        record = {"id": "export-0123456789ab", "options": {"mode": "decompile"}, "output_path": str(out),
                  "provenance": t.PROV, "completed": completed_before}
        with patch.object(ew, "MAX_ROW_BYTES", max_row or ew.MAX_ROW_BYTES):
            answer = outcome(ew.replay, job, record)
            limit = ew.MAX_ROW_BYTES
        text = json.dumps(answer, ensure_ascii=False)
        for spelling in (json.dumps(str(base), ensure_ascii=False)[1:-1], json.dumps(base.as_posix(), ensure_ascii=False)[1:-1]):
            text = text.replace(spelling, "{FOLDER}")
        return {"completed_before": completed_before, "max_row": limit, "answer": json.loads(text)}


def _template(t):
    """The 3000-row lines: `row("k%d", c="int f%d(){}")` with the three per-row texts as placeholders."""
    line = json.dumps(t.row("@KEY@", c="@C@"))
    return line.replace(hashlib.sha256(b"@C@").hexdigest(), "@CSHA@")


def _rebuild(template, count, overrides, cut):
    rows = []
    for i in range(count):
        key, c = "k%d" % i, "int f%d(){}" % i
        fields = {"key": key, "c_sha256": hashlib.sha256(c.encode()).hexdigest(), **overrides.get(i, {})}
        rows.append(template.replace("@KEY@", fields["key"]).replace("@CSHA@", fields["c_sha256"]).replace("@C@", c) + "\n")
    content = "".join(rows).encode()
    return content[:-1] if cut else content


def record():
    import test_rust_parity_export as t
    from hydralysis import crossbuild, export_worker as ew

    good = t.lines(t.row("a"), t.row("b", state="failed", result={"error": "x"}, c_sha256=hashlib.sha256(b"").hexdigest()),
                   t.row("c", truncated=True))
    contents = [
        None, b"", good, good + b'{"torn"', b"not json\n", b"[1]\n", t.lines(t.row("a"), t.row("a")),
        t.lines(t.row("a", job="other")), t.lines(t.row("a", build_sha256="c" * 64)), t.lines(t.row("a", mode="functions")),
        t.lines(t.row("a", provenance={"sha256": t.BUILD})), t.lines(t.row(1)), t.lines({**t.row("a"), "key": None}),
        t.lines(t.row("a", state="odd")), t.lines(t.row("a", result=None)), t.lines(t.row("a", c_sha256="0" * 64)),
        t.lines(t.row("a", c_sha256="Z")), t.lines({k: v for k, v in t.row("a").items() if k != "c_sha256"}),
        t.lines(t.row("a", state="failed", result={"error": "e"}, truncated=0)),
        t.lines(t.row("a", state="failed", result=None)), t.lines(t.row("a", c="é€𐍈 text")),
        t.lines(t.row("a", state="failed", result={"error": "e"}, c_sha256="x")),
    ]
    replay = []
    for content in contents:
        replay.append({"content": None if content is None else data(content), **_replay(t, ew, content)})
    replay.append({"content": None, **_replay(t, ew, None, completed_before=3)})
    replay.append({"content": data(good), **_replay(t, ew, good, max_row=20)})
    replay.append({"content": data(good + b"x" * 30), **_replay(t, ew, good + b"x" * 30, max_row=20)})

    template = _template(t)
    rows = [t.row("k%d" % i, c="int f%d(){}" % i) for i in range(3000)]
    broken = list(rows)
    broken[2500] = dict(broken[2500], c_sha256="0" * 64)
    broken[100] = dict(broken[100], key="k5")
    many = []
    for content, overrides, cut in ((t.lines(*rows), {}, False), (t.lines(*rows)[:-1], {}, True),
                                    (t.lines(*broken), {2500: {"c_sha256": "0" * 64}, 100: {"key": "k5"}}, False)):
        assert _rebuild(template, 3000, overrides, cut) == content, "the 3000-row recipe does not give the test's bytes"
        many.append({"overrides": [[index, fields] for index, fields in sorted(overrides.items())], "cut_last_byte": cut,
                     "sha256": hashlib.sha256(content).hexdigest(), **_replay(t, ew, content)})

    rng = random.Random(5)
    responses = [{}, {"truncated": True}, {"a": [{"b": {"body_truncated": True}}]}, {"a": [1, {"truncated": False}]},
                 {"fragments": [{"start": 0, "end": 4, "class": "data"}], "truncated": True, "c": "x"}, {"partial": True},
                 {"truncated": "yes"}]
    helpers = [{"response": plain(response), "partial": outcome(ew.partial, copy.deepcopy(response)),
                "decompile_row": outcome(ew.decompile_row, copy.deepcopy(response))} for response in responses]
    keys = [{"keys": plain(sample), "answer": outcome(ew.keys_sha256, sample)} for sample in (["a", "b", "é"], [], ["x"], [1, 2])]
    parity = []
    for _ in range(100):
        listed = ["k%d" % i for i in range(rng.randint(0, 8))]
        snapshot = {"keys": listed, "count": len(listed), "engine_function_total": rng.choice([None, 12, True, 5.5])}
        progress = {"keys": set(rng.sample(listed + ["z1", "z2"], rng.randint(0, len(listed) + 2)) if listed else ["z1"]),
                    "succeeded": rng.randint(0, 5), "failed": rng.randint(0, 3)}
        selected = {"limit": rng.randint(1, 10)}
        parity.append({"snapshot": plain(snapshot), "limit": selected["limit"], "progress_keys": list(progress["keys"]),
                       "succeeded": progress["succeeded"], "failed": progress["failed"],
                       "answer": outcome(ew.parity, copy.deepcopy(snapshot), dict(selected), copy.deepcopy(progress))})

    from test_pe import image
    pe = image(b"\x90" * 31 + b"\xc3")
    base = "0x400000"
    body_cases = [
        {"function": {"body": ["[401000, 40101f]"]}, "image_base": base}, {"function": {"body": ["[401000,40101f]"]}, "image_base": base},
        {"function": {"body": ["[401000, 40101f]", "[402000,402003]"]}, "image_base": base},
        {"function": {"body": ["[401000, 401020]"]}, "image_base": base}, {"function": {"body": ["[400000, 400010]"]}, "image_base": base},
        {"function": {"body": ["[401010, 401000]"]}, "image_base": base}, {"function": {"body": ["nope"]}, "image_base": base},
        {"function": {"body": ["[401000, 40101f]"]}}, {"function": {"body": ["[401000, 40101f]"]}, "image_base": "zz"},
        {"function": {"body": ["[401000, 40101f]"]}, "image_base": " 0x400000 "}, {"function": {"body": []}, "image_base": base},
        {"function": {"body_truncated": True, "body": ["[401000, 40101f]"]}, "image_base": base}, {"image_base": base},
        {"function": {"body": ["[401000, 7fffffff]"]}, "image_base": base},
    ]
    body = [{"response": plain(response), "with_image": outcome(ew.body_hash, copy.deepcopy(response), pe),
             "without_image": outcome(ew.body_hash, copy.deepcopy(response), None)} for response in body_cases]

    builds = []
    for seed in range(60):
        rng = random.Random(seed)
        count = rng.randint(5, 80)
        pool = {"rvas": ["0x%x" % (0x1000 + 16 * i) for i in range(count)], "shapes": ["s%d" % i for i in range(max(3, count // 3))],
                "bytes": ["aa%02x" % i for i in range(max(3, count // 2))], "strings": ["a", "b", "c", "d", "e"],
                "imports": ["i1", "i2", "i3", "i4"], "constants": [1, 2, 3, 4, 5, 255], "heads": ["h%d" % i for i in range(6)]}
        source = {pool["rvas"][i]: t.fingerprint(rng, i, pool) for i in range(count)}
        shift = rng.randint(0, 3)
        dest_rvas = ["0x%x" % (0x2000 + 16 * i) for i in range(count + shift)]
        pool2 = dict(pool, rvas=dest_rvas)
        destination = {}
        for i in range(count + shift):
            base_row = source.get(pool["rvas"][i - shift]) if 0 <= i - shift < count and rng.random() < 0.8 else None
            if base_row is None:
                destination[dest_rvas[i]] = t.fingerprint(rng, i, pool2)
            else:
                twin = dict(base_row, rva=dest_rvas[i])
                twin["callees"] = [dest_rvas[min(count + shift - 1, pool["rvas"].index(c) + shift)] for c in base_row["callees"]]
                if rng.random() < 0.3:
                    twin["size"] += rng.randint(0, 20)
                destination[dest_rvas[i]] = twin
        answer = outcome(lambda a, b: list(crossbuild.match(a, b).items()), copy.deepcopy(source), copy.deepcopy(destination))
        # the rows as compact JSON text (key order kept): 60 builds of up to 83 rows each stay small that way
        builds.append({"seed": seed, "source": json.dumps(source, separators=(",", ":")),
                       "destination": json.dumps(destination, separators=(",", ":")), "answer": answer})

    return {
        "job": "export-0123456789ab", "build_sha256": t.BUILD, "mode": "decompile", "provenance": t.PROV,
        "max_output_bytes": ew.MAX_OUTPUT_BYTES,
        "replay": replay,
        "many_rows": {"count": 3000, "template": template, "files": many},
        "helpers": helpers, "keys_sha256": keys, "parity": parity,
        "body_hash_image": {"name": "fixture.exe", "bytes": data(pe.data)}, "body_hash": body,
        "crossbuild": builds,
    }
