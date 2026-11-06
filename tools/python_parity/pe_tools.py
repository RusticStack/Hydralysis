"""Python's answers for tests/test_rust_parity.py: every `hydralysis.pe.Image` text tool, and the prologue helpers.

The cargo test `rust/crates/hy-query/tests/python_parity_pe_tools.rs` runs the same calls through hy-query / hy-pe and
compares them with these answers. Every call of the Python test's `check_image` is recorded, with its arguments, for:

* the system PEs of its corpus (System32 whoami, notepad, kernel32, ntdll, advapi32; SysWOW64 cmd, kernel32) and the
  optional extra exe (HYDRALYSIS_PARITY_EXTRA, default as in the test). Their bytes are not recorded: a Windows update
  changes them. Each carries its sha256; the cargo test reads the live file and skips it when it differs or is absent;
* the synthetic images of `tests/test_pe.image()` (bytes recorded), with the extra read_rva / disasm / find_strings cases.

The addresses `interesting_rvas` picks (it reads pefile) are recorded as plain arguments, so the cargo test needs no pefile.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

from python_parity import data, outcome, plain

REPLACES = "tests/test_rust_parity.py"


def _cases(image):
    """The calls of `RustPeParity.check_image`, in its order: (method, args)."""
    import test_rust_parity as t
    calls = [("header", ()), ("fingerprint", ()), ("sections_text", ()),
             ("imports_text", (100000,)), ("imports_text", (7, "file|Heap")), ("imports_text", (3, "", 2)),
             ("imports_text", (3, "", 100000)), ("imports_text", (3, "no_such_import")),
             ("exports_text", (100000,)), ("exports_text", (3,)), ("exports_text", (3, 2)),
             ("exports_text", (3, 0, "^[A-Z]")), ("exports_text", (3, 0, "no_such_export")),
             ("functions_text", (5,)), ("functions_text", (5, 3)), ("functions_text", (5, 100000))]
    for pattern, limit in (("Windows|error", 25), ("^[A-Z]{6,}", 5), ("zzzzqqq", 5)):
        calls += [("find_strings", (pattern, limit)), ("find_strings", (pattern, limit, 2)),
                  ("find_strings", (pattern, limit, 0, 9)), ("find_strings", (pattern, limit, 0, 2))]
    for sig in ("48 89 5C 24 ??", "55 8B EC", "CC CC CC", "E8 ?? ?? ?? ??"):
        calls += [("sigscan", (sig, 12)), ("sigscan", (sig, 12, 5))]
    for rva in t.interesting_rvas(image):
        for method in ("disasm", "callees", "inspect", "function_of", "string_at", "rva_to_offset", "_available"):
            calls.append((method, (rva,)))
        calls += [("disasm", (rva, 60)), ("callers", (rva, 5)), ("callers", (rva, 5, 1)), ("callees", (rva, 2, 1)),
                  ("xrefs", (rva, 5)), ("xrefs", (rva, 5, 1)), ("read_rva", (rva, 33)),
                  ("loaded_bytes", (rva, 64, image.base + 0x10000))]
    return calls


def _run(image, calls) -> list:
    return [{"method": method, "args": list(args), "python": outcome(getattr(image, method), *args)}
            for method, args in calls]


def _capture(function, *args) -> dict:
    """`test_rust_parity._capture`: a ValueError subclass is spelled ValueError."""
    try:
        return {"ok": plain(function(*args))}
    except Exception as error:  # noqa: BLE001 - the type and text are the comparison
        return {"error": ["ValueError" if isinstance(error, ValueError) else type(error).__name__, str(error)]}


def record():
    import test_rust_parity as t
    from test_pe import image as make

    from hydralysis import pe, prologue

    root = Path(os.environ.get("SystemRoot", "C:/Windows"))
    system = []
    for index, path in enumerate(t.CORPUS):
        if not path.is_file():
            continue
        image = pe.Image(path)
        extra = index >= 7
        entry = {"path": path.name if extra else path.relative_to(root).as_posix(), "extra": extra,
                 "sha256": hashlib.sha256(image.data).hexdigest(), "size": len(image.data)}
        entry["cases"] = _run(image, _cases(image))
        system.append(entry)

    synthetic = []
    for kwargs in ({}, {"machine": 0x1C4}, {"machine": 0x8664}):
        image = make(**kwargs)
        calls = _cases(image)
        calls += [("read_rva", (rva, size)) for rva, size in ((0x101F, 2), (0x1020, 4), (0x1000, -1), (-1, 4), (0x2000, 4))]
        calls += [("disasm", (0x1000, 0)), ("disasm", (0x101F,))]
        synthetic.append({"kwargs": kwargs, "name": image.path.name, "bytes": data(image.data), "cases": _run(image, calls)})
    image = make(b"\0prefixSuffix\0\0" + "Wide".encode("utf-16le") + b"\0\0")
    synthetic.append({"kwargs": {"text": "prefixSuffix/Wide"}, "name": image.path.name, "bytes": data(image.data),
                      "cases": _run(image, [("find_strings", ("Suffix|Wide", 10))])})

    expect = [{"text": text, "python": _capture(prologue.parse_expect, text)}
              for text in ("48 89 5C 24 ??", "0x48,0x89", "\\x55\\x8b\\xec", "?? ??", "", "4889zz", "488", "48??89", "0x")]
    haystack = bytes(range(256)) * 4 + b"\x48\x89\x5c\x24\x08" * 3
    patterns = []
    for pattern in ([0x48, 0x89, None, 0x24], [None, 0x89, 0x5C], [0x00, 0x01], [0xFF, 0x00, None, 0x02]):
        for limit in (1, 3, 100):
            patterns.append({"pattern": pattern, "limit": limit, "python": prologue.find_pattern(haystack, pattern, limit)})
    rvas = [{"text": text, "image_base": 0x140000000, "python": _capture(pe.parse_rva, text, 0x140000000)}
            for text in ("rva:0x10", "va:0x140000010", "0x140000010", "0x10", "va:0x10", "zz:1", "-3", "rva:abc", "12")]
    return {"system_root_relative": "paths of non-extra images are relative to %SystemRoot% (default C:/Windows)",
            "system": system, "synthetic": synthetic,
            "prologue": {"parse_expect": expect, "find_pattern": {"haystack": data(haystack), "cases": patterns},
                         "parse_rva": rvas}}
