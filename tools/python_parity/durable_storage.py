"""The durable layer (encoding, log scans, appends and repairs, sealed records, damage reads, inspect) of
tests/test_rust_storage_parity.py, classes Encoding, Logs and SealedRecords. The StoreLog class is `storelog_storage`.

Same inputs as the test, from its own generators (`rand_value`, `rand_object`, `rand_text`, `mutate_log`) with its seeds
(20261102 + 0..5) and counts, replayed in the test's order so the random stream is the same. Python only: where the test
had Rust write a twin file, the Rust side is the cargo test, which compares with what Python wrote here.
Files are written under a scratch folder; a path in an answer is recorded as `<dir>` / `<name>` / `<path>`.
"""

from __future__ import annotations

import os
import random
import shutil
import tempfile
from pathlib import Path

from python_parity import data, outcome, plain

REPLACES = "tests/test_rust_storage_parity.py"
SEED = 20261102


def _scratch() -> Path:
    root = Path(os.environ.get("HYDRALYSIS_TEST_ROOT") or tempfile.gettempdir())
    root.mkdir(parents=True, exist_ok=True)
    return Path(tempfile.mkdtemp(prefix="durable-storage-", dir=root))


def _status(scan) -> dict:
    return {"records": scan.records, "valid_end": scan.valid_end, "size": scan.size, "torn_tail": scan.torn_tail,
            "corrupt": scan.corrupt}


def encoding(t, durable) -> dict:
    rng = random.Random(SEED)
    values = []
    for _ in range(600):
        value = t.rand_value(rng)
        values.append({"value": plain(value), "canonical": data(durable.canonical(value)), "frame": data(durable.frame(value))})
    sealed = []
    for _ in range(300):
        obj = t.rand_object(rng)
        sealed.append({"object": plain(obj), "indents": [{"indent": indent, "sealed": outcome(durable.dumps_sealed, obj, indent)}
                                                         for indent in (2, 4, None)]})
    rng = random.Random(SEED + 1)
    floats = []
    for _ in range(3000):
        number = rng.choice([rng.random() * 10 ** rng.randint(-30, 30), float(rng.randint(-10 ** 18, 10 ** 18)), rng.uniform(-1, 1) * 1e-5])
        floats.append({"number": number, "repr": repr(number)})
    refusal = outcome(durable.dumps_sealed, {"seal": 1})
    return {"values": values, "sealed": sealed, "floats": floats, "refusal": refusal}


def scans(t, durable, folder: Path) -> list:
    rng = random.Random(SEED + 2)
    cases = []
    for case in range(400):
        raw = b"".join(durable.frame(t.rand_value(rng)) for _ in range(rng.randint(0, 6)))
        for _ in range(rng.randint(0, 3)):
            raw = t.mutate_log(rng, raw)
        bytes_status = _status(durable.scan_bytes(raw))
        target = folder / ("log%d" % case)
        target.write_bytes(raw)
        start = rng.choice([0, 0, rng.randint(0, len(raw))])
        file_status = _status(durable.scan_file(target, start, True))
        cases.append({"data": data(raw), "scan_bytes": plain(bytes_status), "start": start, "scan_file": plain(file_status)})
    return cases


def appends(t, durable, folder: Path) -> list:
    rng = random.Random(SEED + 3)
    cases = []
    for case in range(25):
        path = folder / ("py%d.log" % case)
        log = durable.AppendLog(path)
        records = [t.rand_object(rng) for _ in range(rng.randint(1, 6))]
        offsets, fragment = [], None
        for index, row in enumerate(records):
            offsets.append(log.append(row))
            if index == 0 and rng.random() < 0.7:
                fragment = durable.frame({"torn": t.rand_text(rng)})[: rng.randint(1, 12)]
                with open(path, "ab") as handle:
                    handle.write(fragment)
        written = path.read_bytes()
        repairs = [{k: v for k, v in row.items() if k not in ("at", "by")} for row in log.repairs()]
        last = log.last()
        tail_offset = log.append({"tail": "py"})
        cases.append({"records": plain(records), "fragment": None if fragment is None else data(fragment), "offsets": offsets,
                      "bytes": data(written), "repairs": plain(repairs), "last": plain(last), "tail_offset": tail_offset,
                      "bytes_after_tail": data(path.read_bytes()), "read": plain(durable.AppendLog(path).read())})
    return cases


def mid_log_corruption(durable, folder: Path) -> dict:
    good = durable.frame({"i": 1})
    path = folder / "bad.log"
    path.write_bytes(good + b"junk\n" + good)
    try:
        durable.AppendLog(path).append({"i": 2})
    except ValueError as error:
        return {"data": data(path.read_bytes()), "type": type(error).__name__, "code": getattr(error, "code", None),
                "message": str(error).replace(str(path), "<path>"), "offset": error.offset}
    raise AssertionError("the corrupt log was appended to")


def sealed_writes(t, durable, folder: Path) -> list:
    rng = random.Random(SEED + 4)
    cases = []
    for case in range(40):
        path = folder / ("py%d.json" % case)
        writes = []
        for _ in range(rng.randint(1, 4)):
            value = t.rand_object(rng)
            writes.append({"value": plain(value), "written": outcome(durable.write_sealed, path, value)})
        backup = durable.backup_path(path)
        record, source = durable.read_sealed_info(path)
        cases.append({"writes": writes, "bytes": data(path.read_bytes()), "backup": data(backup.read_bytes()) if backup.exists() else None,
                      "read": {"record": plain(record), "source": source}})
    return cases


def damage(durable, folder: Path) -> list:
    rng = random.Random(SEED + 5)
    value = {"a": 1, "b": [1, 2, 3], "c": "é"}
    cases = []
    for case in range(120):
        path = folder / ("py%d.json" % case)
        break_backup = rng.random() < 0.3
        # The test damaged two files (py and rs) the same way, both written by Python; the second one is replayed for the
        # random stream only (random.Random(case) is fresh per file, so both received the same damage).
        for target in (path, folder / ("rs%d.json" % case)):
            durable.write_sealed(target, {"v": 1})
            durable.write_sealed(target, value)
            raw = bytearray(target.read_bytes())
            kind = random.Random(case).choice(["cut", "flip", "zero", "text"])
            if kind == "cut":
                del raw[random.Random(case).randint(0, len(raw) - 1):]
            elif kind == "flip":
                raw[random.Random(case).randrange(len(raw))] ^= 1
            elif kind == "zero":
                raw.clear()
            else:
                raw = bytearray(b"[1, 2]")
            target.write_bytes(bytes(raw))
            if break_backup:
                durable.backup_path(target).write_bytes(b"{broken")
        try:
            record, source = durable.read_sealed_info(path)
            answer = {"ok": {"record": plain(record), "source": source}}
        except ValueError as error:
            text = str(error).replace(str(path.parent), "<dir>").replace(path.name, "<name>")
            answer = {"error": {"type": type(error).__name__, "code": getattr(error, "code", None), "text": text}}
        cases.append({"bytes": data(path.read_bytes()), "backup": data(durable.backup_path(path).read_bytes()), "answer": answer})
    return cases


def inspect(durable, folder: Path) -> list:
    cases = []
    raws = [None, b"", b"[1]", b"{", b'{"a": 1}', durable.dumps_sealed({"a": 1}),
            b'{"a": 1, "seal": {"algo": "md5", "value": "x"}}', b'{"a": 1, "seal": {"algo": "sha256", "value": "00"}}']
    for index, raw in enumerate(raws):
        path = folder / ("i%d.json" % index)
        if raw is not None:
            path.write_bytes(raw)
        for require in (False, True):
            kind, value, reason = durable.inspect_file(path, None, require)
            cases.append({"raw": None if raw is None else data(raw), "require_seal": require, "kind": kind, "value": plain(value),
                          "reason": reason})
    return cases


def record():
    import test_rust_storage_parity as t
    from hydralysis import durable

    folder = _scratch()
    for name in ("scans", "appends", "bad", "sealed", "damage", "inspect"):
        (folder / name).mkdir()
    try:
        return {"encoding": encoding(t, durable), "scans": scans(t, durable, folder / "scans"),
                "appends": appends(t, durable, folder / "appends"), "mid_log_corruption": mid_log_corruption(durable, folder / "bad"),
                "sealed_writes": sealed_writes(t, durable, folder / "sealed"), "damage": damage(durable, folder / "damage"),
                "inspect": inspect(durable, folder / "inspect")}
    finally:
        shutil.rmtree(folder, ignore_errors=True)
