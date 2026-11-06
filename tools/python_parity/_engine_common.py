"""Shared by the engine_* recorders (tests/test_rust_parity_engine.py): the Python originals, temporary roots, file trees.

A case that needs files records them as a tree `[[relative posix path, {"$hex": bytes} | null for a folder], ...]` and the
cargo test rebuilds it under its own temporary root. A path of this run in an argument or an answer is written with a
placeholder: `{root2}` for the root with every backslash doubled (as `repr` and JSON escapes write it), `{root}` for the root
itself, `{rootp}` for its forward-slash spelling. The recorders refuse to write an answer that still names this run's root.
"""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import zipfile
from pathlib import Path

from python_parity import data, outcome

# a fixed modification time for the zip entries (the test let `writestr` stamp the current time; no answer reads it)
ZIP_TIME = (2026, 1, 1, 0, 0, 0)

REPLACES = "tests/test_rust_parity_engine.py"


def original(function):
    """The Python function behind a wrapper installed by `HYDRALYSIS_IMPL=rust` (as the test's `original`)."""
    return getattr(function, "python_function", function)


def python(function, *args, **kwargs) -> dict:
    return outcome(original(function), *args, **kwargs)


class Root:
    """A temporary folder for one recorder; `scrub` puts the placeholders in."""

    def __init__(self):
        base = Path(os.environ.get("HYDRALYSIS_TEST_ROOT") or tempfile.gettempdir())
        base.mkdir(parents=True, exist_ok=True)
        self.path = Path(tempfile.mkdtemp(prefix="engine-", dir=base)).resolve()
        self.text = str(self.path)
        self.marker = self.path.name

    def close(self):
        shutil.rmtree(self.path, ignore_errors=True)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def scrub(self, value):
        if isinstance(value, str):
            out = value.replace(self.text.replace("\\", "\\\\"), "{root2}").replace(self.text, "{root}").replace(
                self.path.as_posix(), "{rootp}")
            if self.marker in out:
                raise AssertionError("the answer still names this run's root: %r" % value[:300])
            return out
        if isinstance(value, list):
            return [self.scrub(item) for item in value]
        if isinstance(value, dict):
            return {key: self.scrub(item) for key, item in value.items()}
        return value

    def args(self, *args) -> str:
        """The JSON text the test handed `engine_call_rs` (`json.dumps(args)`), with the placeholders."""
        return json.dumps(self.scrub(json.loads(json.dumps(list(args)))), ensure_ascii=False)

    def tree(self, *relatives) -> list:
        """The files and folders under ROOT/<relative> (each relative a file or a folder), parents first."""
        entries = []
        for relative in relatives:
            start = self.path / relative
            if start.is_file():
                entries.append([start.relative_to(self.path).as_posix(), data(start.read_bytes())])
                continue
            for folder, dirs, files in os.walk(start):
                dirs.sort()
                here = Path(folder)
                entries.append([here.relative_to(self.path).as_posix(), None])
                for name in sorted(files):
                    entries.append([(here / name).relative_to(self.path).as_posix(), data((here / name).read_bytes())])
        return entries


def jar(path: Path, text: str, compression=zipfile.ZIP_DEFLATED, name: str = "hydra.properties"):
    """The test's `jar` (one entry `hydra.properties`), with a fixed entry time."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w", compression) as archive:
        info = zipfile.ZipInfo(name, date_time=ZIP_TIME)
        info.compress_type = compression
        info.external_attr = 0o600 << 16
        archive.writestr(info, text)


def engine_install(folder: Path, release, application, decompiler=True, other_entry=False):
    """The test's `engine_install`, with fixed zip entry times."""
    (folder / "Ghidra").mkdir(parents=True, exist_ok=True)
    if application is not None:
        (folder / "Ghidra" / "application.properties").write_text(application, encoding="utf-8")
    if release is not None:
        text = "other=1\nhydra.version=%s\n" % release
        path = folder / "Ghidra" / "Features" / "HeadlessSession" / "lib" / "HeadlessSession.jar"
        if other_entry:
            jar(path, text, zipfile.ZIP_STORED, "other.txt")
        else:
            jar(path, text)
    if decompiler:
        (folder / "Ghidra" / "Features" / "Decompiler" / "os" / "win_x86_64").mkdir(parents=True, exist_ok=True)
        (folder / "Ghidra" / "Features" / "Decompiler" / "os" / "win_x86_64" / "decompile.exe").write_bytes(b"x")
