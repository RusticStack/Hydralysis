"""hydralysis.client.Client over a scripted dispatch: the answers (or the error) and the exact dispatch log.

Same cases as tests/test_rust_parity_client.py (each `self.same(build, script)` there is one case here, in the same order).
A case is the list of facade calls (`steps`: method, positional args, keyword args), what the dispatch answered to each call
in order (`answers`: {"text": ...} or {"raise": [type, str()]}), the dispatch log (`log`: [tool, args as parsed from
Python's json.dumps]) and Python's status as the test compared it: ["ok", value] (bytes as {"$hex"}, several calls as a
list), ["RusticError", str, result, type(__cause__).__name__, str(__cause__)] or [type, str].
"""

from __future__ import annotations

import json

from python_parity import plain

REPLACES = "tests/test_rust_parity_client.py"


def _step(method, *args, **kwargs):
    return {"method": method, "args": list(args), "kwargs": kwargs}


def _cases(t):
    """(steps, script) in the order of the test's `same` calls."""
    cases = [
        ([_step("fingerprint", "x.exe")], t.SCRIPTS["fingerprint"]),
        ([_step("read", "x.exe", "rva:0x1000", 3)], t.SCRIPTS["bytes"]),
        ([_step("read", "x.exe", "rva:0x1000", 0)], t.SCRIPTS["bytes"]),
        ([_step("fingerprint", "x.exe")], lambda tool, args: "no json here"),
        ([_step("read", "x.exe", "rva:0x1", 3)], lambda tool, args: "one line"),
        ([_step("read", "x.exe", "rva:0x1", 3)], lambda tool, args: "h\nzz"),
        ([_step("disasm", "x", "rva:1"), _step("inspect", "x", "rva:1"), _step("sigscan", "x", "55 ??", 5)],
         lambda tool, args: "text " + tool),
        ([_step("call", "anything", exe="x", gone=None, n=3)], lambda tool, args: json.dumps({"a": [1, 2]})),
        ([_step("call", "anything")], lambda tool, args: " [1, 2]"),
        ([_step("call", "anything")], lambda tool, args: "{not json"),
        ([_step("call", "anything")], lambda tool, args: "plain"),
    ]
    refusal = json.dumps({"ok": False, "error_kind": "not_found", "error": "none"})
    for error in (RuntimeError(refusal), ValueError("bad"), OSError("disk"), KeyError("k"), RuntimeError("[1]")):
        cases.append(([_step("call", "t", a=1)], lambda tool, args, e=error: e))
        cases.append(([_step("query", "t", "function", "0x1")], lambda tool, args, e=error: e))
        cases.append(([_step("try_query", "t", "function", "0x1")], lambda tool, args, e=error: e))
    timeout = RuntimeError(json.dumps({"ok": False, "error_kind": "timeout"}))
    cases.append(([_step("try_query", "t", "decompile", "0x1")], lambda tool, args: timeout))
    cases.append(([_step("call", "t")], lambda tool, args: TypeError("not caught")))
    for action in ("function", "export"):
        cases.append(([_step("query", "t", action, "0x1", contains="x", cursor="c", limit=5, timeout_s=9, mode="decompile")],
                      t.SCRIPTS["ghidra_query"]))
        cases.append(([_step("query", "t", action, "0x1")], t.SCRIPTS["ghidra_query"]))
        cases.append(([_step("query", "t", action, timeout_s=3)], t.SCRIPTS["ghidra_query"]))
    cases.append(([_step("runtime", "status", pid=4)], lambda tool, args: json.dumps({"ok": True})))
    cases.append(([_step("evidence", kind="claim", limit=3)], lambda tool, args: "[]"))
    rows = [{"name": "r%d" % i, "address": "rva:0x1000", "expect": "55"} for i in range(450)]
    cases.append(([_step("check_prologues", "x.exe", rows)], t.table_script()))
    cases.append(([_step("check_prologues", "x.exe", rows, sha256="0" * 64)], t.table_script()))
    cases.append(([_step("check_prologues", "x.exe", rows)], t.table_script(mismatch_from="r200")))
    cases.append(([_step("check_prologues", "x.exe", rows[:5])], t.table_script(mismatch_from="r0")))
    cases.append(([_step("check_prologues", "x.exe", [])], t.table_script()))
    cases.append(([_step("check_prologues", "x.exe", rows[:3])], lambda tool, args: ValueError("SHA-256 mismatch")))
    return cases


def record():
    import test_rust_parity_client as t

    out = []
    for steps, script in _cases(t):
        answers = []

        def logged(tool, args, script=script, answers=answers):
            answer = script(tool, args)
            answers.append({"raise": [type(answer).__name__, str(answer)]} if isinstance(answer, BaseException)
                           else {"text": answer})
            return answer

        def build(client, steps=steps):
            values = tuple(getattr(client, step["method"])(*step["args"], **step["kwargs"]) for step in steps)
            return values if len(values) > 1 else values[0]

        status, log = t.run("python", build, logged)
        out.append({"steps": plain(steps), "answers": answers, "log": [[tool, json.loads(text)] for tool, text in log],
                    "status": plain(status)})
    return {"cases": out}
