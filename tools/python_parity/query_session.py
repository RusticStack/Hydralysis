"""query.accepted / _public / reader_lanes / engine_decompile, decompile_job.job_path and the Windows path spelling.

Same inputs as tests/test_rust_parity_session.py: its RESPONSES, REQUESTS and ENGINES (a stand-in engine that answers a
fixed reply or raises a fixed hydra.EngineError, and logs every call), the full grid (10 engines x 10 requests x 9 responses x
inline False/True) and the 300 random option mutations of seed 7. An engine is written as the reply it gives or the error it
raises (code, message, details, command and str()); an engine_decompile answer equal to its response is "unchanged", and the
measured `fallback.engine_s` is dropped as the Python test dropped it.
"""

from __future__ import annotations

import copy
import json
import pathlib
import random

from python_parity import outcome, plain

REPLACES = "tests/test_rust_parity_session.py"


def _engine(make):
    engine = make()
    if engine.error is None:
        return {"reply": plain(engine.reply)}
    error = engine.error
    return {"error": {"code": error.code, "message": error.message, "details": plain(error.details), "command": error.command,
                      "text": str(error)}}


def _decompile(t, make, request, response, inline):
    engine = make()
    try:
        answer = t.normalise(t.run_decompile(make, request, 30, response, inline))
    except Exception as error:  # noqa: BLE001 - the Python test would have failed on it; recorded so the cargo test sees it
        answer = ("raised", type(error).__name__, str(error), engine.calls)
    answer = plain(answer)
    if answer[0] == "ok" and json.dumps(answer[1]) == json.dumps(plain(response)):
        answer[1] = "unchanged"
    return answer


def record():
    import test_rust_parity_session as t
    from hydralysis import decompile_job, decompile_result as dr, query
    from hydralysis.paths import root_path

    accepted = [{"action": action, "response": index, "answer": outcome(query.accepted, action, copy.deepcopy(response))}
                for action in ("decompile", "xrefs", "function") for index, response in enumerate(t.RESPONSES)]
    public = [outcome(query._public, copy.deepcopy(response)) for response in t.RESPONSES]
    merged = []
    for base in ({"id": "x", "ok": True, "c": "script"}, {"id": "x", "ok": False, "error": "e"}):
        for reply in (t.PIECES, t.PAGE, t.OVERFLOW):
            value = dr.merge(copy.deepcopy(base), copy.deepcopy(reply))
            merged.append({"response": plain(value), "answer": outcome(query.accepted, "decompile", copy.deepcopy(value))})

    lanes = []
    for value in (None, 0, 1, 2, 64, 65, -1, True, False, 3.0, "4", [], {}, 2 ** 70):
        for name in ("readerLanes", "reader_lanes"):
            settings = {} if value is None else {name: value}
            lanes.append({"settings": plain(settings), "answer": outcome(query.reader_lanes, copy.deepcopy(settings))})
    for settings in ({"readerLanes": 5, "reader_lanes": 6}, {"readerLanes": None, "reader_lanes": 6}):
        lanes.append({"settings": plain(settings), "answer": outcome(query.reader_lanes, copy.deepcopy(settings))})

    grid = []
    for e, make in enumerate(t.ENGINES):
        for q, request in enumerate(t.REQUESTS):
            for r, response in enumerate(t.RESPONSES[:9]):
                for inline in (False, True):
                    grid.append({"engine": e, "request": q, "response": r, "inline": inline,
                                 "answer": _decompile(t, make, request, response, inline)})
    rng = random.Random(7)
    mutations = []
    values = [None, 0, 1, 2, 7, 20, 1.5, True, "3", [], {}, 10 ** 12]
    for _ in range(300):
        options = {name: rng.choice(values) for name in rng.sample(
            ["max_characters", "max_result_mb", "max_result_kb", "offset", "other"], rng.randint(0, 5))}
        request = {"action": rng.choice(["decompile", "xrefs"]), "address": rng.choice(["0x1", 5, None]), "options": options}
        response = rng.choice(t.RESPONSES[:9])
        make = rng.choice(t.ENGINES)
        inline = rng.random() < 0.5
        mutations.append({"engine": t.ENGINES.index(make), "request": plain(request), "response": next(i for i, item in enumerate(t.RESPONSES) if item is response),  # not index(): {"ok": 0} == {"ok": False}
                          "inline": inline, "answer": _decompile(t, make, request, response, inline)})

    settings = {"root": "D:/x/root"}
    jobs = []
    for job_id in ("decompile-0123456789ab", "decompile-0123456789AB", "decompile-0123456789a", "decompile-0123456789abc",
                   "x", "", "decompile-0123456789ab\n", "../decompile-0123456789ab", "decompile-０１２３４５６７８９ab"):
        answer = outcome(lambda s, j: str(decompile_job.job_path(s, j)), settings, job_id)
        jobs.append({"job_id": job_id, "answer": answer})

    paths = [{"text": text, "answer": str(pathlib.PureWindowsPath(text))}
             for text in ("C:/views/a/a.gpr", "C:\\views\\a\\.\\a.gpr", "c:/a//b/", "", ".", "rel/x", "//srv/share/x", "\\\\srv\\share",
                          "C:", "C:x", "C:/", "/rooted/x", "a/../b", "D:/x/./y/..", "//srv/share", "//srv/share/", "//./pipe/x",
                          "//?/C:/x", "/", "a/../..")]

    return {
        "program_key": "k",
        "timeout_s": 30,
        "responses": plain(t.RESPONSES),
        "requests": plain(t.REQUESTS),
        "engines": [_engine(make) for make in t.ENGINES],
        "accepted": accepted,
        "public": public,
        "accepted_merged": merged,
        "reader_lanes": lanes,
        "engine_decompile_grid": grid,
        "engine_decompile_mutations": mutations,
        "job_path_root": str(root_path(settings)),
        "job_path": jobs,
        "windows_path": paths,
    }
