"""The store log of tests/test_rust_storage_parity.py, class StoreLog: diff, saves, mixed writers, the budget refusal.

Same inputs as the test, from its generators (`step`, `base_store`, `rand_value`) with its seeds (20261102 + 6..8) and
counts, replayed in the test's order. Python only. The snapshot anchors (`uuid.uuid4().hex` in storelog) are replaced by a
counter so the recorded files are the same on every run; the anchors are opaque ids to every reader and writer.

`mixed`: the test alternated writers every 7 saves (Rust for index // 7 even). Here Python writes every save; for each
segment the test gave to Rust the store files as Python left them before it (the Rust side starts from these) and the
state after Python's own continuation (anchors named by order of appearance) are recorded, so the cargo test can have
Rust continue Python's files and compare with what Python's continuation produced.
"""

from __future__ import annotations

import json
import os
import random
import shutil
import tempfile
from pathlib import Path
from unittest.mock import patch

from python_parity import data, outcome, plain

REPLACES = "tests/test_rust_storage_parity.py"
SEED = 20261102


class _Anchors:
    """A stand-in for the `uuid` module of storelog: uuid4().hex is a counter, 32 hex digits."""

    def __init__(self):
        self.n = 0

    def uuid4(self):
        self.n += 1
        return type("U", (), {"hex": "%032x" % self.n})()


def _scratch() -> Path:
    root = Path(os.environ.get("HYDRALYSIS_TEST_ROOT") or tempfile.gettempdir())
    root.mkdir(parents=True, exist_ok=True)
    return Path(tempfile.mkdtemp(prefix="storelog-storage-", dir=root))


def normalised_state(path: Path, storelog, durable) -> dict:
    """Log rows, snapshot and backup bodies without seals, with every anchor named by its order of appearance
    (log rows first, then the snapshot's log_anchor/log_prev, then the backup's)."""
    seen: dict = {}

    def name(anchor):
        return seen.setdefault(anchor, "A%d" % len(seen))

    rows = []
    log = storelog.log_path(path)
    if log.exists():
        for line in log.read_bytes().split(b"\n"):
            if not line:
                continue
            row = json.loads(line[9:])
            for key in ("a", "prev"):
                if key in row:
                    row[key] = name(row[key])
            rows.append(row)
    bodies = []
    for target in (path, durable.backup_path(path)):
        body = json.loads(target.read_bytes()) if target.exists() else None
        if body is not None:
            body.pop("seal")
            for key in ("log_anchor", "log_prev"):
                if key in body:
                    body[key] = name(body[key])
        bodies.append(body)
    return {"log": rows, "snapshot": bodies[0], "backup": bodies[1]}


def diffs(t, storelog) -> list:
    rng = random.Random(SEED + 6)
    store = t.base_store()
    cases = []
    for index in range(500):
        new = t.step(store, rng, index)
        row = storelog.diff(store, new)
        kept = rng.random() < 0.8
        cases.append({"new": plain(new), "diff": plain(row), "kept": kept})
        store = new if kept else t.base_store()
    return cases


def saves(t, storelog, durable, folder: Path) -> dict:
    rng = random.Random(SEED + 7)
    path = folder / "py.json"
    store = t.base_store()
    steps = []
    for index in range(200):
        store = t.step(store, rng, index)
        storelog.save(path, store, max_bytes=None, too_large=None)
        step = {"store": plain(store)}
        if index % 17 == 0:
            step["read"] = plain(t.bare(storelog.read(path, durable.read_sealed(path))))
        steps.append(step)
    log_rows = t.anchors_normalised(storelog.log_path(path).read_bytes())
    bodies = []
    for target in (path, durable.backup_path(path)):
        body = json.loads(target.read_bytes())
        body.pop("seal"), body.pop("log_anchor"), body.pop("log_prev", None)
        bodies.append(body)
    return {"steps": steps, "log_rows": plain(log_rows), "snapshot_body": plain(bodies[0]), "backup_body": plain(bodies[1]),
            "final_read": plain(t.bare(storelog.read(path, durable.read_sealed(path))))}


def _files(folder: Path) -> dict:
    return {item.name: data(item.read_bytes()) for item in sorted(folder.iterdir())
            if item.is_file() and not item.name.endswith(".lock")}


def mixed(t, storelog, durable, folder: Path) -> dict:
    rng = random.Random(SEED + 8)
    path = folder / "mixed.json"
    store = t.base_store()
    stores, segments = [], []
    for index in range(150):
        if index % 7 == 0 and (index // 7) % 2 == 0:
            segments.append({"start": index, "end": min(index + 7, 150), "files_before": _files(folder)})
        store = t.step(store, rng, index)
        storelog.save(path, store, max_bytes=None, too_large=None)
        stores.append(plain(store))
        if index % 5 == 0:
            assert t.bare(storelog.read(path, durable.read_sealed(path))) == t.bare(store)
        if segments and index + 1 == segments[-1]["end"]:
            segments[-1]["state_after"] = plain(normalised_state(path, storelog, durable))
    return {"stores": stores, "segments": segments, "files_end": _files(folder),
            "final_read": plain(t.bare(storelog.read(path, durable.read_sealed(path))))}


def budget(t, storelog, folder: Path) -> dict:
    big = t.base_store()
    big["blob"] = "x" * 5000
    path = folder / "budget"
    refused = outcome(lambda: storelog.save(path, big, max_bytes=1000, too_large="store too big"))
    return {"record": plain(big), "max_bytes": 1000, "too_large": "store too big", "outcome": refused, "exists": path.exists()}


def record():
    import test_rust_storage_parity as t
    from hydralysis import durable, storelog

    folder = _scratch()
    for name in ("saves", "mixed", "budget"):
        (folder / name).mkdir()
    try:
        with patch.object(storelog, "uuid", _Anchors()):
            storelog._CACHE.clear()
            out = {"diffs": diffs(t, storelog)}
            storelog._CACHE.clear()
            out["saves"] = saves(t, storelog, durable, folder / "saves")
            storelog._CACHE.clear()
            out["mixed"] = mixed(t, storelog, durable, folder / "mixed")
            storelog._CACHE.clear()
            out["budget"] = budget(t, storelog, folder / "budget")
        return out
    finally:
        storelog._CACHE.clear()
        shutil.rmtree(folder, ignore_errors=True)
