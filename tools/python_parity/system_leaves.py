"""Python's answers for tests/test_rust_parity_system.py: the filesystem leaves of `backends` and `doctor`.

The cargo test `rust/crates/hy-query/tests/python_parity_system_leaves.rs` compares `hy_query::system` with them. Each case
builds its files in a scratch folder exactly as the Python test does; the folder is recorded as its final tree (relative
names, directories and file bytes) so the cargo test rebuilds it in its own temp dir. Paths in Python's answers are recorded
relative to that folder. `test_machine` compares with the live machine and has no fixture (the cargo test applies
`backends._machine`'s rule to the environment).
"""

from __future__ import annotations

import json
import os
import shutil
import tempfile
from pathlib import Path

from python_parity import data

REPLACES = "tests/test_rust_parity_system.py"


def _tree(folder: Path) -> list:
    """The folder's final content: directories and files with their bytes, in a fixed order (parents first)."""
    out = []
    for path in sorted(folder.rglob("*"), key=lambda p: p.relative_to(folder).as_posix()):
        name = path.relative_to(folder).as_posix()
        out.append({"path": name, "dir": True} if path.is_dir() else {"path": name, "bytes": data(path.read_bytes())})
    return out


def _scratch() -> Path:
    return Path(tempfile.mkdtemp(prefix="system-leaves-"))


def record():
    from hydralysis import backends, doctor

    value = {"os_name": os.name}
    folder = _scratch()
    try:
        text = 'A=1\n# c=2\n  #d=3\nB = "x y" \nnoeq\nC=a=b\r\nD="q"\rE=\x0bF=9 G=1\n'
        (folder / "release").write_bytes(text.encode("utf-8") + b"\xff\xfeH=z\n")
        value["properties"] = {"tree": _tree(folder), "file": "release", "python": backends._python_properties(folder / "release"),
                               "missing": "none", "python_missing": backends._python_properties(folder / "none")}
    finally:
        shutil.rmtree(folder, ignore_errors=True)

    folder = _scratch()
    try:
        for name in ("jdk-21", "JDK-25.0.1", "jdk-25", "hydra-12", "hydra-x", "Hydra-9", "other"):
            (folder / name).mkdir()
        (folder / "jdkfile").write_text("x")
        value["children"] = {"tree": _tree(folder), "cases": [
            {"pattern": pattern, "python": [p.relative_to(folder).as_posix() for p in backends._python_children(folder, pattern)]}
            for pattern in ("jdk*", "hydra-[0-9]*")], "missing": "none",
            "python_missing": [str(p) for p in backends._python_children(folder / "none", "jdk*")]}
    finally:
        shutil.rmtree(folder, ignore_errors=True)

    folder = _scratch()
    try:
        good = bytearray(b"MZ" + bytes(62) + bytes(64))
        good[60:64] = (64).to_bytes(4, "little")
        good[64:70] = b"PE\0\0\x64\x86"
        cases = {"good": bytes(good), "arm": bytes(good).replace(b"\x64\x86", b"\x64\xaa"), "short": b"MZ",
                 "empty": b"", "elf": b"\x7fELF\x02" + bytes(30), "macho": b"\xcf\xfa\xed\xfe" + bytes(8),
                 "far": b"MZ" + bytes(58) + (10**6).to_bytes(4, "little")}
        for name, raw in cases.items():
            (folder / name).write_bytes(raw)
        value["native_compatible"] = {"tree": _tree(folder), "cases": [
            {"file": name, "python": backends._python_native_compatible(folder / name)} for name in cases]}
    finally:
        shutil.rmtree(folder, ignore_errors=True)

    folder = _scratch()
    try:
        (folder / "ok.json").write_text('{"a": 1}', encoding="utf-8")
        (folder / "list.json").write_text("[1]", encoding="utf-8")
        (folder / "bad.json").write_text("{", encoding="utf-8")
        (folder / "bom.json").write_bytes(b'\xef\xbb\xbf{"a":1}')
        for name in ("ok", "list", "a.launch", "x.supervisor", "supervisor", "B", ".json"[:0] + "z.y"):
            (folder / (name + ".json")).write_text("{}")
            (folder / (name + ".lock")).write_text("")
        value["read_json_and_instances"] = {
            "tree": _tree(folder),
            "read_json": [{"file": name + ".json", "python": doctor._python_read_json(folder / (name + ".json"))}
                          for name in ("ok", "list", "bad", "bom", "missing", "B")],
            "instances": doctor._python_instances(folder), "missing": "none",
            "instances_missing": doctor._python_instances(folder / "none")}
    finally:
        shutil.rmtree(folder, ignore_errors=True)

    folder = _scratch()
    try:
        (folder / "a" / "b").mkdir(parents=True)
        (folder / "a" / "x").write_bytes(b"1" * 10)
        (folder / "a" / "b" / "y").write_bytes(b"2" * 7)
        count_value = {"k": 1, "a": [{"k": 0}, {"k": "x", "n": {"k": [1]}}, {"k": []}, {"k": None}], "b": {"k": True}}
        value["dir_size_and_count_key"] = {
            "tree": _tree(folder), "dir_size": doctor._python_dir_size(folder), "missing": "none",
            "dir_size_missing": doctor._python_dir_size(folder / "none"),
            "count_key": [{"json": json.dumps(count_value), "key": "k", "python": doctor._python_count_key(count_value, "k")},
                          {"json": "5", "key": "k", "python": doctor._python_count_key(5, "k")}]}
    finally:
        shutil.rmtree(folder, ignore_errors=True)
    return value
