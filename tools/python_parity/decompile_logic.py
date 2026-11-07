"""decompile_result (summarize, limitations, coverage, fragments, from_error, merge, annotate) and analysis.validate_options.

Same inputs as tests/test_rust_parity_logic.py: its hand-written REPLIES / RESPONSES / ENGINE_REPLIES / OPTION_CASES and its
seeded `mutations` (seed 7: 400 replies; seed 11: 300 engine replies then 30 responses; seed 3: 1500 option mutations).
Long runs of one character and lists of one repeated item are written as {"$str_repeat": [text, n]} /
{"$list_repeat": [item, n]} (the cargo test expands them) so the fixture stays small; a merge answer equal to its response
is the text "unchanged".
"""

from __future__ import annotations

import copy
import json
import random

from python_parity import outcome, plain

REPLACES = "tests/test_rust_parity_logic.py"


def squeeze(value):
    if isinstance(value, str) and len(value) >= 256 and len(set(value)) == 1:
        return {"$str_repeat": [value[0], len(value)]}
    if isinstance(value, list):
        if len(value) >= 64 and all(item == value[0] for item in value):
            return {"$list_repeat": [squeeze(value[0]), len(value)]}
        return [squeeze(item) for item in value]
    if isinstance(value, dict):
        return {key: squeeze(item) for key, item in value.items()}
    return value


def _out(function, *args, **kwargs):
    return squeeze(outcome(function, *copy.deepcopy(args), **kwargs))


def record():
    import test_rust_parity_logic as t
    from hydralysis import analysis, decompile_result as dr

    replies = []
    rng = random.Random(7)
    pool = list(t.REPLIES) + [t.mutations(rng, rng.choice(t.REPLIES)) for _ in range(400)]
    for reply in pool:
        message = json.dumps(reply)
        replies.append({
            "reply": squeeze(plain(reply)),
            "summarize": _out(dr.summarize, reply),
            "limitations": _out(dr.limitations, reply),
            "coverage": _out(dr.coverage, reply),
            "fragments": _out(dr.fragments, reply.get("fragments")),
            "message": message,
            "from_error": _out(dr.from_error, message),
        })
    not_json = {"message": "not json", "from_error": _out(dr.from_error, "not json")}

    rng = random.Random(11)
    engine_replies = list(t.ENGINE_REPLIES) + [t.mutations(rng, rng.choice(t.ENGINE_REPLIES)) for _ in range(300)]
    responses = list(t.RESPONSES) + [t.mutations(rng, rng.choice(t.RESPONSES)) for _ in range(30)]
    # An answer equal to the response is written "unchanged" (most pairs: the reply carries nothing to fold in).
    merge = [["unchanged" if json.dumps(answer) == json.dumps({"ok": squeeze(plain(response))}) else answer
              for answer in (_out(dr.merge, response, reply) for reply in engine_replies)] for response in responses]
    annotate = [{"reply": squeeze(plain(reply)), "annotate": _out(dr.annotate, reply)} for reply in t.REPLIES]

    cases = []
    for action, options in t.OPTION_CASES:
        cases.append({"action": action, "options": squeeze(plain(options)),
                      "record_false": _out(analysis.validate_options, action, options, _record=False),
                      "record_true": _out(analysis.validate_options, action, options, _record=True)})
    rng = random.Random(3)
    mutated = []
    for _ in range(1500):
        action, options = rng.choice(t.OPTION_CASES)
        if isinstance(options, dict):
            options = t.mutations(rng, options)
        mutated.append({"action": action, "options": squeeze(plain(options)),
                        "answer": _out(analysis.validate_options, action, options)})

    return {
        "counts": {"replies": len(replies), "engine_replies": len(engine_replies), "responses": len(responses),
                   "merge_pairs": len(engine_replies) * len(responses), "annotate": len(annotate),
                   "option_cases": len(cases), "option_mutations": len(mutated)},
        "replies": replies,
        "not_json": not_json,
        "engine_replies": [squeeze(plain(reply)) for reply in engine_replies],
        "responses": [squeeze(plain(response)) for response in responses],
        "merge": merge,
        "annotate": annotate,
        "option_cases": cases,
        "option_mutations": mutated,
    }
