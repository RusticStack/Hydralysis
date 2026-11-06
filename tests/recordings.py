"""Python's answers, frozen: the reference side of the differential tests once the Python implementation is gone.

A differential test compares the Rust product with the Python implementation (`src/hydralysis`). That package is deleted
before V1.0, so its answers are recorded first, under `tests/recordings/<module>/<case>.json`, and read back in its place.

    live    (the default while src/hydralysis exists)   Python runs, nothing is written.
    record  (HYDRALYSIS_RECORD=1)                        Python runs and every reference answer is written as well.
    replay  (HYDRALYSIS_REPLAY=1, or src/hydralysis gone) Python never runs: the answer is read from the recording.

What a test compares does not change with the mode: `Recording.reference` gives back the very value the Python side gave
(already normalised by the test, as before), and the test compares the Rust side with it as it always did.

What differs per run but is not normalised by the test (the temporary folder a test works in, the interpreter, the digest of
a fixture built on this machine) is stored as a token and put back on replay: `relocate` names each value. A path is
matched in the forms a reply can hold it in: as is, with forward slashes, JSON-escaped once or twice, and lower-cased. A
recording that still holds the random part of a temporary folder is refused when it is written, so a token can't be
missed silently. A recording keeps the types the test compares (bytes, tuples, dicts with their key order), and is
written the same way every time: two record runs give the same bytes.
"""

from __future__ import annotations

import base64
import json
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
REPOSITORY = TESTS.parent
FOLDER = TESTS / "recordings"
PACKAGE = REPOSITORY / "src" / "hydralysis" / "__init__.py"
FORMAT = 1


def python_present() -> bool:
    """The Python implementation can be run: its package is in the tree."""
    return PACKAGE.is_file()


def mode() -> str:
    if os.environ.get("HYDRALYSIS_RECORD") == "1":
        if os.environ.get("HYDRALYSIS_REPLAY") == "1":
            raise RuntimeError("HYDRALYSIS_RECORD and HYDRALYSIS_REPLAY are both set")
        if not python_present():
            raise RuntimeError("HYDRALYSIS_RECORD=1 needs the Python implementation (%s)" % PACKAGE)
        return "record"
    if os.environ.get("HYDRALYSIS_REPLAY") == "1" or not python_present():
        return "replay"
    return "live"


def replaying() -> bool:
    return mode() == "replay"


def needs_python(reason: str):
    """For a test that runs Python for something other than a reference answer: skipped once Python is gone, and in replay."""
    return unittest.skipIf(replaying(), "the Python implementation is not run in replay mode: %s" % reason)


CONSTANTS = FOLDER / "constants.json"


def constant(name: str, produce):
    """A value of the Python implementation a test module needs at import (a release name, a protocol number): PRODUCE() while
    Python runs (written to tests/recordings/constants.json in record mode), the recorded value in replay."""
    current = mode()
    if current == "replay":
        try:
            return decode(json.loads(CONSTANTS.read_text(encoding="utf-8"))[name])
        except (OSError, KeyError, ValueError) as error:
            raise RuntimeError("no recorded constant %r in %s: record it with HYDRALYSIS_RECORD=1" % (name, CONSTANTS)) from error
    value = produce()
    if current == "record":
        try:
            known = json.loads(CONSTANTS.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            known = {}
        known[name] = encode(value)
        _write(CONSTANTS, json.dumps(dict(sorted(known.items())), ensure_ascii=False, indent=1) + "\n")
    return value


def _write(path: Path, text: str) -> None:
    """TEXT as PATH, replaced whole (a reader never sees half a recording), with LF line ends. Record runs are serial: two
    processes recording the same file at once would each write a whole file, the last one wins."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(path.name + ".%d.tmp" % os.getpid())
    with open(temp, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
    os.replace(temp, path)


# ---- the value codec ----------------------------------------------------------------------------------------------

_TAGS = ("$bytes", "$b64", "$tuple", "$dict")


def encode(value):
    """VALUE as JSON that decodes back to an equal value of the same types."""
    if isinstance(value, bytes):
        try:
            return {"$bytes": value.decode("utf-8")}
        except UnicodeDecodeError:
            return {"$b64": base64.b64encode(value).decode("ascii")}
    if isinstance(value, tuple):
        return {"$tuple": [encode(item) for item in value]}
    if isinstance(value, list):
        return [encode(item) for item in value]
    if isinstance(value, dict):
        if all(isinstance(key, str) for key in value) and not (len(value) == 1 and next(iter(value)) in _TAGS):
            return {key: encode(item) for key, item in value.items()}
        return {"$dict": [[encode(key), encode(item)] for key, item in value.items()]}
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    raise TypeError("a recording cannot hold %s" % type(value).__name__)


def decode(value):
    if isinstance(value, list):
        return [decode(item) for item in value]
    if isinstance(value, dict):
        if len(value) == 1:
            (tag, item), = value.items()
            if tag == "$bytes":
                return item.encode("utf-8")
            if tag == "$b64":
                return base64.b64decode(item)
            if tag == "$tuple":
                return tuple(decode(entry) for entry in item)
            if tag == "$dict":
                return {_hashable(decode(key)): decode(entry) for key, entry in item}
        return {key: decode(item) for key, item in value.items()}
    return value


def _hashable(key):
    return tuple(_hashable(item) for item in key) if isinstance(key, list) else key


# ---- relocation ---------------------------------------------------------------------------------------------------


def _forms(value: str) -> list[tuple[str, str]]:
    """(form name, text) of VALUE in each way a reply can spell it."""
    def escaped(text: str, times: int) -> str:
        for _ in range(times):
            text = json.dumps(text, ensure_ascii=False)[1:-1]
        return text
    base = [("", value)]
    if "\\" in value:
        base.append(("fwd", value.replace("\\", "/")))
    def joined(*parts: str) -> str:
        return ".".join(part for part in parts if part)
    forms = []
    for name, text in base:
        for times in (0, 1, 2, 3):
            forms.append((joined(name, "json%d" % times if times else ""), escaped(text, times)))
    forms += [(joined(name, "lower"), text.lower()) for name, text in forms if text.lower() != text]
    seen, unique = set(), []
    for name, text in forms:
        if text not in seen:
            seen.add(text)
            unique.append((name, text))
    return unique


class Relocation:
    """Values of this run, each stored as `<<NAME>>` (or `<<NAME|form>>`) and put back on replay."""

    def __init__(self, values: dict[str, str] | None = None):
        self.values: dict[str, str] = {}
        for name, value in (values or {}).items():
            self[name] = value

    def __setitem__(self, name: str, value) -> None:
        if not re.fullmatch(r"[A-Z][A-Z0-9_]*", name):
            raise ValueError("a relocation name is upper case: %r" % name)
        self.values[name] = str(value)

    def _pairs(self) -> list[tuple[str, str]]:
        """(token, text), longest text first, so an escaped form is taken before a shorter form inside it."""
        pairs = []
        for name, value in self.values.items():
            if len(value) < 4:
                raise ValueError("%s=%r is too short to stand for itself in a recording" % (name, value))
            for form, text in _forms(value):
                pairs.append(("<<%s%s>>" % (name, "|" + form if form else ""), text))
        return sorted(pairs, key=lambda pair: (-len(pair[1]), pair[0]))

    def tokenize(self, text: str) -> str:
        for token, value in self._pairs():
            text = text.replace(value, token)
        return text

    def restore(self, text: str) -> str:
        known = dict(self._pairs())

        def back(found):
            token = found.group(0)
            if token not in known:
                raise KeyError("the recording names %s, which this run does not relocate" % token)
            return known[token]
        return re.sub(r"<<[A-Z][A-Z0-9_]*(?:\|[a-z0-9.]+)?>>", back, text)

    def fragments(self) -> list[str]:
        """The random part of each value under the temporary folder: none may be left in a recording."""
        temp = os.path.normcase(os.path.realpath(tempfile.gettempdir()))
        out = []
        for value in self.values.values():
            try:
                normal = os.path.normcase(os.path.realpath(value))
            except (OSError, ValueError):
                continue
            if normal.startswith(temp + os.sep):
                first = normal[len(temp) + 1:].split(os.sep)[0]
                if len(first) >= 8:
                    out.append(first)
        return out


ENVIRONMENT = ("HYDRALYSIS_ROOT", "HYDRALYSIS_CONFIG", "HYDRALYSIS_TEST_ROOT", "JAVA_HOME")


def environment_values() -> dict[str, str]:
    """The folders of the run's environment a reply can name (a server inherits them): relocated, so a recording does not hold
    this machine's layout. The JDK's version (JAVA_VERSION in JAVA_HOME's `release` file) is relocated too, so a recording made
    on one JDK replays on another: which JDK a run uses is the machine's, not the answer's."""
    out = {}
    for name in ENVIRONMENT:
        value = os.environ.get(name)
        if value and len(value) >= 4:
            out[name] = os.path.normpath(value)
    version = _jdk_version(os.environ.get("JAVA_HOME"))
    if version and len(version) >= 4:
        out["JDK_VERSION"] = version
    return out


def _jdk_version(home: str | None) -> str | None:
    if not home:
        return None
    try:
        text = (Path(home) / "release").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    found = re.search(r'^JAVA_VERSION="([^"]+)"', text, re.MULTILINE)
    return found.group(1) if found else None


def _walk(value, change):
    """VALUE (encoded) with CHANGE applied to every text in it, keys included."""
    if isinstance(value, str):
        return change(value)
    if isinstance(value, list):
        return [_walk(item, change) for item in value]
    if isinstance(value, dict):
        if len(value) == 1 and "$b64" in value:
            return value
        return {change(key): _walk(item, change) for key, item in value.items()}
    return value


# ---- a recording --------------------------------------------------------------------------------------------------


class Recording:
    """The reference answers of one test, by key. `reference(key, produce)` is the one call a test makes.

    `engine` names the engine whose answers are in the recording (none for a fake one); it is written down, not checked."""

    def __init__(self, test: unittest.TestCase, *, case: str | None = None, relocate: dict | None = None, engine: str | None = None):
        self.test = test
        self.module = type(test).__module__.rsplit(".", 1)[-1]
        self.case = case or "%s.%s" % (type(test).__name__, test._testMethodName)
        self.path = FOLDER / self.module / (re.sub(r"[^A-Za-z0-9_.-]", "_", self.case) + ".json")
        self.mode = mode()
        # the checkout, the interpreter and the folders the run's environment names are this machine's: every recording relocates them
        self.relocation = Relocation({"REPO": str(REPOSITORY), "PYTHON": sys.executable, **environment_values(), **(relocate or {})})
        self.engine = engine
        self.entries: dict = {}
        self.loaded: dict | None = None
        if self.mode == "record":
            test.addCleanup(self.save)

    def relocate(self, name: str, value) -> None:
        self.relocation[name] = value

    def reference(self, key: str, produce, *, verbatim: bool = False):
        """Python's answer for KEY: PRODUCE() in live and record mode (written down in record mode), the recording in replay.

        VERBATIM keeps the answer's texts as they are, with no relocation: for bytes that a hash or a checksum seals, which a
        replaced path would break. Such an answer must hold no path of this run (the check below still refuses one)."""
        if self.mode == "live":
            return produce()
        key = self.relocation.tokenize(key)     # a key may name a path of this run
        tokenize = (lambda text: text) if verbatim else self.relocation.tokenize
        restore = (lambda text: text) if verbatim else self.relocation.restore
        if self.mode == "record":
            value = produce()
            stored = _walk(encode(value), tokenize)
            if key in self.entries:
                # asked again: the same answer, or the recording could not stand for both
                if self.entries[key] != stored:
                    raise AssertionError("%s: Python answered %r twice, differently" % (self.case, key))
                return value
            text = json.dumps(stored, ensure_ascii=False)
            left = [fragment for fragment in self.relocation.fragments() if fragment.lower() in text.lower()]
            if left:
                raise AssertionError("%s %r: the recording still holds %s; name the value that holds it in `relocate`:\n%s"
                                     % (self.case, key, left, text[:2000]))
            if decode(_walk(stored, restore)) != value:
                raise AssertionError("%s %r: the value does not read back equal from its recording" % (self.case, key))
            self.entries[key] = stored
            return value
        return self._replayed(key, restore)

    def tree(self, key: str, folder: Path, produce, *, verbatim: bool = False) -> None:
        """The files PRODUCE (run by Python) writes under FOLDER, for a setup that only Python could do: recorded with their bytes,
        written back in replay. VERBATIM as in `reference`: for files that seal what they hold."""
        folder = Path(folder)

        def files() -> dict:
            produce()
            return {path.relative_to(folder).as_posix(): path.read_bytes() for path in sorted(folder.rglob("*")) if path.is_file()}
        stored = self.reference(key, files, verbatim=verbatim)
        if self.mode == "replay":
            for name, content in stored.items():
                path = folder / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(content)

    def _replayed(self, key: str, restore):
        if self.loaded is None:
            if not self.path.is_file():
                self.test.fail("no recording %s: record it with HYDRALYSIS_RECORD=1 while src/hydralysis exists" % self.path.relative_to(REPOSITORY))
            self.loaded = json.loads(self.path.read_text(encoding="utf-8"))["entries"]
        if key not in self.loaded:
            self.test.fail("%s holds no answer for %r: record it again" % (self.path.relative_to(REPOSITORY), key))
        return decode(_walk(self.loaded[key], restore))

    def save(self) -> None:
        """Writes the recording. Two recordings of one case in one run (a test that makes two) are one file: their entries are joined."""
        if not self.entries:
            return
        entries = dict(_SAVED.get(self.path, {}))
        for key, value in self.entries.items():
            if key in entries and entries[key] != value:
                raise AssertionError("%s: Python answered %r twice, differently" % (self.case, key))
            entries[key] = value
        _SAVED[self.path] = entries
        relocated = sorted(set(self.relocation.values) | set(_RELOCATED.get(self.path, ())))
        _RELOCATED[self.path] = relocated
        document = {"format": FORMAT, "module": self.module, "case": self.case,
                    "reference": "the Python implementation (src/hydralysis), run by the test before its deletion",
                    "engine": self.engine or "none (no engine, or the test's fake daemon)",
                    "relocated": relocated, "entries": entries}
        _write(self.path, json.dumps(document, ensure_ascii=False, indent=1) + "\n")


_SAVED: dict = {}       # path -> the entries written to it in this run
_RELOCATED: dict = {}

