"""Python's answers for LeafParity of tests/test_rust_parity_engine.py (address_maps, red4ext, integrity, jobowner,
paths.forbidden_drives, localio) (cargo test -p hy-engine --test python_parity_engine).

The generators are the test's own (same seeds, same counts). The address maps are normalised against a fixed, absent file
path (the record carries `file` and hashes it, so a temporary path would make the answer depend on the run); the two bulk maps
are not stored: the cargo test rebuilds them from the test's formula and checks their SHA-256 against the one recorded here.
"""

from __future__ import annotations

import hashlib
import json
import os
import random
from pathlib import Path

from python_parity import data, plain
from python_parity._engine_common import REPLACES, Root, original, python  # noqa: F401 - REPLACES is read

import test_rust_parity_engine as t
from hydralysis import address_maps, integrity, jobowner, localio, paths, red4ext

MAP_FILE = Path("C:\\hydralysis-parity\\address-maps\\in.json")
EMOJI_FILE = Path("C:\\hydralysis-parity\\address-maps\\emoji.json")
BIG_FILE = Path("C:\\hydralysis-parity\\address-maps\\big.json")


def normalised(raw: bytes, source: Path) -> dict:
    """The test's `want`: `(hash, count, make())` of an accepted map, else the exception's type and text."""
    try:
        content_hash, count, make = original(address_maps._normalize)(raw, t.DIGEST, source)
    except Exception as error:  # noqa: BLE001 - the type and text are the comparison
        return {"error": [type(error).__name__, str(error)]}
    return {"ok": [content_hash, count, plain(make())]}


def address_map_cases() -> dict:
    assert str(MAP_FILE.resolve()) == str(MAP_FILE), "the fixed map path must not exist"
    rng = random.Random(8)
    cases = []
    for index in range(1500):
        text = t.address_map_text(rng)
        raw = text.encode("utf-8")
        if index % 50 == 0:
            raw = rng.choice([b"\xef\xbb\xbf" + raw, b"\xff\xfe" + raw, raw[: len(raw) // 2], b"", b"[]", b"null", b"{\"sha256\": NaN}"])
        try:
            spelled = {"text": raw.decode("utf-8")}
        except UnicodeDecodeError:
            spelled = {"raw": data(raw)}
        cases.append({**spelled, "python": normalised(raw, MAP_FILE)})
    return {"digest": t.DIGEST, "file": str(MAP_FILE), "cases": cases}


def bulk_maps() -> dict:
    name = chr(0x1F600) * 20
    rows = [{"name": name, "hash": "0x%x" % i, "rva": "0x10", "source": "s"} for i in range(address_maps.MAX_ROWS)]
    raw = json.dumps({"sha256": t.DIGEST, "source": "bulk", "entries": rows}, ensure_ascii=False).encode()
    assert len(raw) < address_maps.MAX_BYTES
    emoji = {"max_rows": address_maps.MAX_ROWS, "max_bytes": address_maps.MAX_BYTES, "file": str(EMOJI_FILE), "raw_sha256": hashlib.sha256(raw).hexdigest(),
             "raw_len": len(raw), "python": python(address_maps._normalize, raw, t.DIGEST, EMOJI_FILE)}
    assert emoji["python"] == {"error": ["ValueError", "normalized address map exceeds 32 MiB"]}
    rows = [{"name": "n%d" % i, "hash": "0x%x" % (i * 7), "rva": "rva:0x%x" % (i % 65535), "source": "s%d" % (i % 9)} for i in range(20000)]
    raw = json.dumps({"sha256": t.DIGEST, "source": "bulk", "entries": rows}).encode()
    content_hash, count, make = original(address_maps._normalize)(raw, t.DIGEST, BIG_FILE)
    record = make()
    spaced = json.dumps(record, ensure_ascii=False)
    big = {"file": str(BIG_FILE), "raw_sha256": hashlib.sha256(raw).hexdigest(), "raw_len": len(raw), "map_sha256": content_hash, "entries": count,
           "record_keys": list(record), "record_sha256": record["record_sha256"], "first_entries": record["entries"][:3],
           "record_dumps_sha256": hashlib.sha256(spaced.encode("utf-8")).hexdigest()}
    return {"emoji": emoji, "big": big}


def red4ext_tables(root: Root) -> list:
    rng = random.Random(6)
    tables = []
    for index in range(60):
        lines = []
        if rng.random() < 0.7:
            lines.append('{"Code constant offset": "%x"}' % rng.choice([0x1000, 0x2000, 0]))
        for _ in range(rng.randrange(0, 40)):
            row = '{"hash": "%d"%s, "symbol": "%s", "offset": "%s:%x"}' % (
                rng.randrange(0, 50), rng.choice(['', ', "secondary hash": "ab12"', ',\n "secondary hash": "ab"']),
                rng.choice(["Alpha", "caf\u00e9", "", "q"]), rng.choice(["0001", "0002", "00ff"]), rng.randrange(0, 0x10000))
            if rng.random() < 0.15:
                row = row.replace('"symbol": "%s", ' % "Alpha", "")
            if rng.random() < 0.1:
                row = row.replace('"hash":', '"hash" :')
            if rng.random() < 0.3:
                spot = rng.randrange(len(row))
                row = rng.choice([row[:spot] + row[spot + 1:], row[:spot] + rng.choice([" ", "\t", "\n", "\x0b", "\x0c", '"', "{", "}", ":", ",", "a", "G", "9"]) + row[spot:]])
            lines.append(row)
        body = rng.choice(["\n", ",\n", " "]).join(lines).encode("utf-8")
        path = root.path / ("t%d.json" % index)
        path.write_bytes(body)
        checks = []
        for chunk in (1, 5, 24, 100, 4096, 4 * 1024 * 1024):
            wanted = {rng.randrange(0, 50) for _ in range(5)}
            rvas = {rng.randrange(0x1000, 0x12000) for _ in range(40)}
            checks.append({"chunk": chunk, "wanted": [str(item) for item in wanted],
                           "hashes": root.scrub(python(red4ext.lookup_hashes, path, wanted, chunk_size=chunk)),
                           "rvas": [str(item) for item in rvas],
                           "rva_hits": root.scrub(python(red4ext.lookup_rvas, path, rvas, chunk_size=chunk))})
        tables.append({"file": path.name, "body": data(body), "checks": checks})
    return tables


def integrity_scans(root: Root) -> list:
    rng = random.Random(10)
    cases = []
    for index in range(40):
        project = root.path / ("p%d" % index)
        project.mkdir()
        (project / "p.gpr").write_text("gpr")
        for rep in rng.sample(["a.rep", "B.rep", "c.REP", "d.repx", "e"], rng.randrange(0, 4)):
            for group in rng.sample(["idata", "user"], rng.randrange(0, 3)):
                for bucket in rng.sample(["00", "01", "ff"], rng.randrange(0, 3)):
                    for number in rng.sample(range(0, 4), rng.randrange(0, 3)):
                        database = project / rep / group / bucket / ("~%08x.db" % number)
                        database.mkdir(parents=True, exist_ok=True)
                        for version in rng.sample([1, 2, 3, 10, 11, 100], rng.randrange(0, 4)):
                            content = rng.choice([integrity.GBF_MAGIC, b"\x00" * 8, b"/01", b"", integrity.GBF_MAGIC + b"x"])
                            (database / ("db.%d.gbf" % version)).write_bytes(content)
                        if rng.random() < 0.2:
                            (database / "db.1.gbf.tmp").write_bytes(b"x")
                        if rng.random() < 0.2:
                            (database / "db.007.gbf").write_bytes(integrity.GBF_MAGIC)
                    if rng.random() < 0.1:
                        (project / rep / group / bucket).mkdir(parents=True, exist_ok=True)
                        (project / rep / group / bucket / "~stray.db").write_bytes(b"x")
        want = python(integrity.scan, project / "p.gpr")
        cases.append({"label": "project %d" % index, "args": root.args(str(project)), "python": root.scrub(want), "tree": root.tree(project.name)})
    return cases


def owner_checks() -> list:
    def token_hash(token):
        return hashlib.sha256(token.encode()).hexdigest()
    records = [{"id": "overlay-1"}, {"id": "x", "owner": {"client": "c", "harness": "h", "token_sha256": token_hash("t")}},
               {"job_id": "j", "id": "i", "owner": {"token_sha256": token_hash("t")}}, {"owner": {"token_sha256": token_hash("t")}},
               {"id": "x", "owner": {"token_sha256": ""}}, {"id": "x", "owner": "text"}, {"id": "x", "owner": {"client": 5, "token_sha256": "ab"}},
               {"id": 7, "owner": {"token_sha256": "ab"}}, {"id": "x", "owner": {"token_sha256": "\u00e9"}}, {"id": "x", "owner": {"token_sha256": 5}}]
    cases = []
    try:
        for record in records:
            for token in ("", "t", "u"):
                for remembered in ("", "t", "u"):
                    jobowner._TOKENS.clear()
                    if remembered:
                        jobowner._TOKENS[jobowner._id(record)] = remembered
                    want = python(jobowner.check, record, token)
                    cases.append({"args": json.dumps([record, token, remembered], ensure_ascii=False), "python": want})
    finally:
        jobowner._TOKENS.clear()
    return cases


def forbidden_drives() -> dict:
    absent = object()
    cases = []
    saved = os.environ.get("HYDRALYSIS_FORBIDDEN_DRIVES")
    try:
        for setting in (absent, None, "", "c:", "c:;d:\\ , e:/", ["c:", " d:\\"], [], ["c:", 1], 5, {"a": 1}, "  ", ",,;", ["", " "], ["\u00e9:"]):
            for env in ("", "x:;y:", " "):
                settings = {} if setting is absent else {"forbidden_drives": setting}
                os.environ["HYDRALYSIS_FORBIDDEN_DRIVES"] = env
                try:
                    want = python(paths.forbidden_drives, settings)
                finally:
                    del os.environ["HYDRALYSIS_FORBIDDEN_DRIVES"]
                cases.append({"args": json.dumps([None if setting is absent else setting, env], ensure_ascii=False), "python": want})
    finally:
        if saved is not None:
            os.environ["HYDRALYSIS_FORBIDDEN_DRIVES"] = saved
    dots = [{"args": json.dumps([path]), "test": any(part.startswith(".") for part in Path(path).parts)}
            for path in ("C:\\a\\b", "C:\\a\\.b\\c", "C:\\.hidden", "\\\\srv\\share\\.x", "C:/a/.b", "C:\\a.b\\c")]
    return {"forbidden_drives": cases, "dot_component": dots}


def bounded_reads(root: Root) -> dict:
    target = root.path / "metadata.bin"
    cases = []
    for size in (0, 1, 5, 6, 100):
        target.write_bytes(b"x" * size)
        for budget in (1, 5, 6, 100, 101, localio.DEFAULT_MAX_BYTES):
            want = python(localio.read_bytes, target, max_bytes=budget)
            cases.append({"label": "size %d budget %d" % (size, budget), "size": size, "budget": budget, "python": root.scrub(want)})
    return {"file": target.name, "default_max_bytes": localio.DEFAULT_MAX_BYTES, "cases": cases}


def record():
    with Root() as root:
        return {"address_map": address_map_cases(), "bulk_maps": bulk_maps(), "red4ext": red4ext_tables(root), "integrity": integrity_scans(root),
                "owner_check": owner_checks(), "paths": forbidden_drives(), "bounded_read": bounded_reads(root)}
