"""The engine's own Python client (`ghidra_session.py`) and Python's `json.dumps`, against the scripted daemon of
tests/test_engine_client.py, for the cargo tests of the hydra-client crate (native/vendor/hydra-client/tests).

tests/test_engine_client.py drove `hydralysis._native.Session` (the crate through pyo3) and asserted, besides literal
values, that it wrote a request "as json.dumps writes it" and answered "as ghidra_session.py does" (class `Parity`). Those
two references are recorded here:

- `requests`: request lines Python writes, `json.dumps({"id": 2, "cmd": "probe", **fields})`, with the fields as the
  crate can hold them (`fields`; a dict with int/None/bool/float keys is given with the string keys json.dumps writes);
- `hello_line`: the `hello` line the library writes (labels "c"/"h", token "tok");
- `scripts`: the library's hello, protocol, outcomes and `last_ms` over the script of `Parity.test_values_errors_and_the_hello_agree`
  (as in the test, `with_big`; and the same with no 2**70 in the result, `without_big`). Each outcome is
  ["ok", result] or ["error", code, message, details, trace, str(exc)], and `text` is its `json.dumps`, the strict form;
  `answers` are the daemon's answer lines per command, `"@ID@"` standing for the request id;
- `deadlines`: the library's outcome of `call("hang", deadline)` on a daemon that never answers, one fresh session per
  deadline (1, 0.25, 1e-05 * 5000, 0.3: the Session test's and the Parity test's);
- `incompatible`: the library's IncompatibleError (code, str) for the two hellos of the Session test.

The library is the published copy of 12.3-hydra.6 (HYDRALYSIS_PARITY_CLIENT overrides); its version is recorded.
"""

from __future__ import annotations

import json
import os

from python_parity import plain

REPLACES = "tests/test_engine_client.py"

LIBRARY = os.environ.get("HYDRALYSIS_PARITY_CLIENT") or \
    "C:/dev-overflow/hydra-engines/v12.3-hydra.6-published/client/hydra-client-12.3-hydra.6/ghidra_session.py"

# The fields of Session.test_a_request_is_written_as_json_dumps_writes_it, in its order.
FIELDS = {"text": "café ☃ \U0001f600 \"q\" \\ \n\t\x00\x7f", "n": 2 ** 70, "neg": -3, "f": 0.1, "big": 1e300, "tiny": 1e-7,
          "t": True, "none": None, "list": [1, (2, 3), {"k": [None]}], "empty": {}, "nested": {"a": {"b": []}}}


def _line(fields: dict) -> str:
    return json.dumps({"id": 2, "cmd": "probe", **fields})


def _requests() -> list:
    without = {key: value for key, value in FIELDS.items() if key != "n"}
    int_keys = {"k": {1: "x", None: 2, True: 3, 1.5: 4}}
    # True == 1, so the dict has three keys, the first written "1" with the value 3
    as_strings = {"k": {"1": 3, "null": 2, "1.5": 4}}
    assert _line(int_keys) == _line(as_strings)
    return [
        {"name": "as_in_the_test", "fields": plain(FIELDS), "line": _line(FIELDS)},
        {"name": "without_the_big_int", "fields": plain(without), "line": _line(without)},
        {"name": "int_none_bool_float_keys", "fields": as_strings, "line": _line(int_keys)},
    ]


def _outcome(module, session, *args, **kw) -> list:
    try:
        return ["ok", session.call(*args, **kw)]
    except module.SessionError as exc:
        return ["error", exc.code, exc.message, exc.details, exc.trace, str(exc)]


def _script(big: bool):
    def answer(m):
        if m["cmd"] == "fail":
            return [{"id": m["id"], "ok": False, "error": {"code": "not_found", "message": "no", "details": {"k": [1, 2]}}}]
        if m["cmd"] == "bare":
            return [{"id": m["id"], "ok": False, "error": {}}]
        result = {"z": 1.5, "a": [None, True, "é"]}
        if big:
            result["big"] = 2 ** 70
        return [{"id": m["id"], "ok": True, "ms": 3, "result": result}]
    return answer


def _answers(answer) -> dict:
    return {cmd: [json.dumps(item) for item in answer({"id": "@ID@", "cmd": cmd})] for cmd in ("get", "fail", "bare")}


CALLS = (("get", {"x": 1}), ("fail", {}), ("bare", {}), ("get", {"text": "café ☃", "n": [1, 2.5]}))


def _run_script(module, Daemon, big: bool) -> dict:
    answer = _script(big)
    daemon = Daemon(answer)
    try:
        session = module.SocketSession(daemon.endpoint, client="c", harness="h")
        try:
            outcomes = []
            for cmd, fields in CALLS:
                found = _outcome(module, session, cmd, **fields)
                outcomes.append({"cmd": cmd, "fields": plain(fields), "outcome": plain(found), "text": json.dumps(found)})
            return {"answers": _answers(answer), "hello": plain(session.hello), "hello_text": json.dumps(session.hello),
                    "protocol": session.protocol, "outcomes": outcomes, "last_ms": session.last_ms}
        finally:
            session.close()
    finally:
        daemon.stop()


def _deadlines(module, Daemon) -> list:
    out = []
    for deadline in (1, 0.25, 1e-05 * 5000, 0.3):
        daemon = Daemon(lambda m: [])
        try:
            session = module.SocketSession(daemon.endpoint, client="c", harness="h")
            try:
                found = _outcome(module, session, "hang", deadline)
            finally:
                session.close()
        finally:
            daemon.stop()
        out.append({"deadline": deadline, "outcome": plain(found), "text": json.dumps(found)})
    return out


def _incompatible(module, Daemon, HELLO) -> list:
    out = []
    for hello in ({**HELLO, "protocol": 1, "protocolMin": 1, "protocolMax": 1}, {**HELLO, "minClient": "9.0.0"}):
        daemon = Daemon(hello=hello)
        try:
            try:
                module.SocketSession(daemon.endpoint, client="c", harness="h").close()
                found = ["ok"]
            except module.IncompatibleError as exc:
                found = [type(exc).__name__, exc.code, str(exc)]
        finally:
            daemon.stop()
        out.append({"hello": plain(hello), "outcome": found})
    return out


def _hello_line(module, Daemon) -> str:
    daemon = Daemon()
    try:
        module.SocketSession(daemon.endpoint, client="c", harness="h").close()
        return daemon.raw[0]
    finally:
        daemon.stop()


def record():
    import test_engine_client as t
    module = t.library(LIBRARY)
    return {
        "library": {"client_version": module.CLIENT_VERSION, "protocol": module.PROTOCOL,
                    "hydra_release": getattr(module, "HYDRA_RELEASE", None)},
        "hello": plain(t.HELLO),
        "requests": _requests(),
        "hello_line": _hello_line(module, t.Daemon),
        "scripts": {"with_big": _run_script(module, t.Daemon, True), "without_big": _run_script(module, t.Daemon, False)},
        "deadlines": _deadlines(module, t.Daemon),
        "incompatible": _incompatible(module, t.Daemon, t.HELLO),
    }
