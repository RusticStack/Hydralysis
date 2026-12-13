"""Python's answers, frozen: the reference side of the differential tests, now that the Python implementation is gone.

A differential test compares `hydralysis.exe` with the Python implementation that it replaced. That implementation was deleted
after its answers were recorded under `tests/recordings/<module>/<case>.json` (and `constants.json`) by its own tests, at commit
b8dd152 (the last tree with `src/hydralysis`). A test reads them back here; nothing runs Python's code any more.

What a test compares did not change: `Recording.reference` gives back the very value the Python side gave (already normalised
by the test when it was recorded), and the test compares the executable's side with it as it always did. The one deliberate
exception is catalog epoch 8: catalog-bearing reference answers carry the inserted `ida` tool, because the deleted Python
implementation cannot supply a reference for a feature it never had. `tests/data/catalog-epoch7-tools.json` and
`test_tool_mapping` hold every legacy schema unchanged; no other reply semantics were rewritten.

What differs per run but is not normalised by the test (the temporary folder a test works in, the interpreter, the digest of
a fixture built on this machine, the JDK, the build of a Windows system image) was stored as a token and is put back here:
`relocate` names each value. A path is matched in the forms a reply can hold it in: as is, with forward slashes,
JSON-escaped once or twice, and lower-cased.

To record again, check out b8dd152 in a separate worktree, build it there, and run the module with HYDRALYSIS_RECORD=1 (that
tree's `tests/recordings.py` has the record mode); copy the files it writes back here.
"""

from __future__ import annotations

import base64
import ctypes
import hashlib
import json
import os
import re
import struct
import sys
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
REPOSITORY = TESTS.parent
FOLDER = TESTS / "recordings"
FORMAT = 1
CONSTANTS = FOLDER / "constants.json"

#: What the environment of the recording runs held that a reply reflects without naming its value. `backend inspect` and `doctor`
#: list a set GHIDRA_INSTALL_DIR as ignored (by its presence alone: the value is never shown), and the recordings were made with one
#: set. A replay sets one when the run has none (cargo xtask run-tests removes every GHIDRA* variable), so it sees what they saw.
#: The other condition of the recordings: the work folders a test makes with `tempfile` were on the system drive (the default
#: TEMP), which the `environment` and `doctor` findings describe (`root_on_system_drive`); run them with TEMP there.
RECORDED_ENVIRONMENT = {"GHIDRA_INSTALL_DIR": r"C:\stock-ghidra-the-recordings-saw-set"}
for _name, _value in RECORDED_ENVIRONMENT.items():
    if not os.environ.get(_name):
        os.environ[_name] = _value


def constant(name: str):
    """A value of the Python implementation a test module needs at import (a release name, a protocol number), as recorded."""
    try:
        return decode(json.loads(CONSTANTS.read_text(encoding="utf-8"))[name])
    except (OSError, KeyError, ValueError) as error:
        raise RuntimeError("no recorded constant %r in %s" % (name, CONSTANTS)) from error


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


ENVIRONMENT = ("HYDRALYSIS_ROOT", "HYDRALYSIS_CONFIG", "HYDRALYSIS_TEST_ROOT", "JAVA_HOME")


def environment_values() -> dict[str, str]:
    """The folders of the run's environment a reply can name (a server inherits them): relocated, so a recording does not hold
    this machine's layout. The JDK's version (JAVA_VERSION in JAVA_HOME's `release` file) is relocated too, so a recording made
    on one JDK replays on another: which JDK a run uses is the machine's, not the answer's. So is the build of the system images
    a reply describes (`SYSTEM_IMAGES`): a Windows update changes their digest, link stamp and version, not the answer."""
    out = {}
    for name in ENVIRONMENT:
        value = os.environ.get(name)
        if value and len(value) >= 4:
            out[name] = os.path.normpath(value)
    version = _jdk_version(os.environ.get("JAVA_HOME"))
    if version and len(version) >= 4:
        out["JDK_VERSION"] = version
    out.update(system_image_values())
    return out


#: The Windows images whose build a recording may hold as tokens: `<<KERNEL32_DLL_SHA256>>`, `<<KERNEL32_DLL_TDS>>` (the PE
#: TimeDateStamp as `0x%08x`) and `<<KERNEL32_DLL_VERSION>>` (the file version, four numbers). A recording that names one of these
#: images by its build holds the tokens in place of the values of the machine that recorded it.
SYSTEM_IMAGES = ("kernel32.dll",)
SYSTEM = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"


def system_image_values() -> dict[str, str]:
    out = {}
    for name in SYSTEM_IMAGES:
        path = SYSTEM / name
        try:
            data = path.read_bytes()
        except OSError:
            continue
        stem = re.sub(r"[^A-Z0-9]", "_", name.upper())
        out[stem + "_SHA256"] = hashlib.sha256(data).hexdigest()
        out[stem + "_TDS"] = "0x%08x" % _time_date_stamp(data)
        version = _file_version(path)
        if version:
            out[stem + "_VERSION"] = version
    return out


def _time_date_stamp(data: bytes) -> int:
    header = struct.unpack_from("<I", data, 0x3C)[0]
    return struct.unpack_from("<I", data, header + 8)[0]


def _file_version(path: Path) -> str | None:
    """The four numbers of the file version (VS_FIXEDFILEINFO), which a version resource's text starts with."""
    if sys.platform != "win32":
        return None
    version = ctypes.windll.version
    size = version.GetFileVersionInfoSizeW(str(path), None)
    if not size:
        return None
    block = ctypes.create_string_buffer(size)
    if not version.GetFileVersionInfoW(str(path), 0, size, block):
        return None
    fixed, length = ctypes.c_void_p(), ctypes.c_uint()
    if not version.VerQueryValueW(block, "\\", ctypes.byref(fixed), ctypes.byref(length)) or length.value < 52:
        return None
    ms, ls = struct.unpack_from("<II", ctypes.string_at(fixed.value, 52), 8)
    return "%d.%d.%d.%d" % (ms >> 16, ms & 0xFFFF, ls >> 16, ls & 0xFFFF)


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


def _release_migrated(text: str) -> str:
    """TEXT of a recorded answer with environment-dependent stamps moved to this run.

    The fake engines a differential test builds must claim the executable's current pin, or every backend check fails before
    the behavior under test starts. Release stamps inside the frozen reference answers therefore move with the pin. Two mentions
    of hydra.6 are not pin stamps and stay unchanged: the minimum release named by the trace-capability refusal, and the
    provenance string of the vendored hydra.6 trace library.

    The machine that recorded Python also spoke Portuguese. Windows error text is environmental, like a path or JDK build: move
    the two frozen phrases present in the recordings to the English words current runners and the native implementation produce.
    """
    out = text
    try:
        recorded = json.loads(CONSTANTS.read_text(encoding="utf-8"))["hydra.RELEASE"]
        from testlib import RELEASE as current
    except (OSError, KeyError, ValueError):
        recorded = current = None
    if recorded and recorded != current:
        out = out.replace(recorded, current)
        out = out.replace("it needs %s or later" % current, "it needs %s or later" % recorded)
        out = out.replace("hydra-trace library of engine v%s, in-process" % current,
                          "hydra-trace library of engine v%s, in-process" % recorded)
    # Both the raw UTF-8 and the JSON-escaped spellings occur inside `$bytes` entries.
    for notfound in ("não", "n\\u00e3o"):
        out = out.replace("O sistema %s conseguiu localizar o ficheiro especificado" % notfound, "The system cannot find the file specified")
        out = out.replace("O sistema %s conseguiu localizar o caminho especificado" % notfound, "The system cannot find the path specified")
    return out



class Recording:
    """The reference answers of one test, by key. `reference(key)` is the one call a test makes."""

    def __init__(self, test: unittest.TestCase, *, case: str | None = None, relocate: dict | None = None, engine: str | None = None):
        self.test = test
        self.module = type(test).__module__.rsplit(".", 1)[-1]
        self.case = case or "%s.%s" % (type(test).__name__, test._testMethodName)
        self.path = FOLDER / self.module / (re.sub(r"[^A-Za-z0-9_.-]", "_", self.case) + ".json")
        # the checkout, the interpreter and the folders the run's environment names are this machine's: every recording relocates them
        self.relocation = Relocation({"REPO": str(REPOSITORY), "PYTHON": sys.executable, **environment_values(), **(relocate or {})})
        self.engine = engine    # the engine whose answers are in the recording (none for a fake one); written down, not checked
        self.loaded: dict | None = None

    def relocate(self, name: str, value) -> None:
        self.relocation[name] = value

    def reference(self, key: str, *, verbatim: bool = False):
        """Python's answer for KEY. VERBATIM: the answer's texts were recorded as they were, with no relocation (bytes that a hash
        or a checksum seals, which a replaced path would break)."""
        key = self.relocation.tokenize(key)     # a key may name a path of this run
        return self._replayed(key, (lambda text: text) if verbatim else lambda text: _release_migrated(self.relocation.restore(text)))

    def tree(self, key: str, folder: Path, *, verbatim: bool = False) -> None:
        """The files Python wrote under FOLDER for a setup only Python could do, written back with their recorded bytes."""
        folder = Path(folder)
        for name, content in self.reference(key, verbatim=verbatim).items():
            path = folder / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)

    def _replayed(self, key: str, restore):
        if self.loaded is None:
            if not self.path.is_file():
                self.test.fail("no recording %s (recorded at b8dd152, see tests/recordings.py)" % self.path.relative_to(REPOSITORY))
            self.loaded = json.loads(self.path.read_text(encoding="utf-8"))["entries"]
        if key not in self.loaded:
            self.test.fail("%s holds no answer for %r" % (self.path.relative_to(REPOSITORY), key))
        return decode(_walk(self.loaded[key], restore))
