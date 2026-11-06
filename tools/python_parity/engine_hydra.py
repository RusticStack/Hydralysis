"""Python's answers for the hydra.py classes of tests/test_rust_parity_engine.py: EngineErrorParity, RetryParity,
EngineInstallParity (cargo test -p hy-engine --test python_parity_engine).

Each case is `{"args": <the JSON text the test handed engine_call_rs, non-ASCII unescaped>, "python": outcome, "tree": files}`; the generators are
the test's own (same seeds, same counts), the files are the test's, the jars carry a fixed entry time.
"""

from __future__ import annotations

import json
import random

from python_parity import data
from python_parity._engine_common import REPLACES, Root, engine_install, jar, original, python  # noqa: F401 - REPLACES is read

import test_rust_parity_engine as t
from hydralysis import hydra


def pins():
    return (hydra.RELEASE, hydra.PROTOCOL, hydra.PROTOCOL_MIN, hydra.CLIENT_VERSION)


def error_texts() -> dict:
    rng = random.Random(7)
    keys = ["holder", "holderInfo", "suggest", "suggestion", "alternatives", "reason", "program", "project", "current",
            "running", "ambiguous", "heldMs", "queue", "output", "other"]
    cases = []
    for _ in range(1500):
        details = {rng.choice(keys): t.random_json(rng) for _ in range(rng.randrange(0, 7))}
        if rng.random() < 0.3:
            details["output"] = "é" * rng.choice([5, 2000, 2600]) + "tail"
        queue = rng.choice([None, details.get("queue"), {"waiting": list(range(rng.choice([3, 64, 70]))), "position": 1}])
        held = details.get("heldMs")
        if held is None and isinstance(details.get("holderInfo"), dict):
            held = details["holderInfo"].get("heldMs")
        args = (rng.choice(t.WORDS), rng.choice(t.WORDS), details, rng.choice(["script", "", "open_program"]), queue, held,
                rng.choice([None, 2000, 1.5]), rng.choice([None, {"cmd": "x", "args": list(range(9))}]))
        want = python(hydra._error_text, *args)
        cases.append({"args": json.dumps([args[0], args[1], details, args[3], args[6], args[7], queue], ensure_ascii=False), "python": want})
    error = hydra.EngineError("busy", "locked", {"holderInfo": {"heldMs": 7}, "reason": "pool_full"}, "open_program", retry_after_ms=2500)
    engine_error = {"args": json.dumps([error.code, error.message, error.details, error.command, error.retry_after_ms, error.next, error.queue]),
                    "python": {"ok": str(error)}, "held_ms": error.held_ms}
    return {"cases": cases, "engine_error": engine_error}


def script_actions(root: Root) -> list:
    folder = root.path
    file = folder / "request.json"
    bodies = [json.dumps({"action": "decompile"}), json.dumps({"action": "apply_overlays"}), json.dumps({"action": 4}), "{}", "[1]",
              "\"x\"", "not json", "", "{\"action\": \"x\",", json.dumps({"action": "caf\u00e9"}), "  {\"action\":\"scan\"}\n",
              "{\"action\": \"decompile\", \"action\": \"types\"}", "{\"action\": NaN}", "{\"n\": 1e999, \"action\": \"data\"}",
              "{\"action\": \"fingerprints\", \"big\": 123456789012345678901234567890}", "\ufeff{\"action\":\"data\"}"]
    cases = []

    def case(argument, label, tree=()):
        want = python(hydra._script_action, {"script": "RusticQuery.java", "args": [argument]})
        cases.append({"label": label, "args": root.args(argument), "python": root.scrub(want), "tree": list(tree)})

    for body in bodies:
        case(body, repr(body))
        file.write_text(body, encoding="utf-8", newline="")
        case("@" + str(file), "file " + repr(body), root.tree("request.json"))
    file.write_bytes(b"\xff\xfe{")
    case("@" + str(file), "file ff fe", root.tree("request.json"))
    case("@" + str(folder / "nothing.json"), "missing file")
    return cases


def command_lists() -> list:
    return [{"command": command, "python": hydra.idempotent(command),
             "test": command in ("ping", "hello", "health", "status", "decompile", "trace_bundle")}
            for command in ("ping", "hello", "health", "status", "decompile", "trace_bundle", "trace_open", "save", "script", "", "frobnicate")]


def wedge_signals() -> list:
    rng = random.Random(11)
    cases = [None, {}, {"state": "suspect"}, {"state": "ok"}, {"schedulerLockOk": False}, {"schedulerLockOk": True}, {"schedulerLockOk": 0},
             {"tick": {"ageMs": 31_000}}, {"tick": {"ageMs": 30_000}}, {"tick": {"ageMs": 30_000.5}}, {"tick": {"ageMs": True}, "watchdogStallMs": 0},
             {"tick": {"ageMs": "5"}}, {"tick": []}, {"tick": 0}, {"tick": {"ageMs": 5}, "watchdogStallMs": "x"}, {"watchdogStallMs": "x"},
             {"tick": {"ageMs": 10**15}, "watchdogStallMs": 10**15 + 1}, {"tick": {"ageMs": None}}]
    for _ in range(300):
        reply = {rng.choice(["state", "tick", "watchdogStallMs", "schedulerLockOk", "x"]): rng.choice(
            ["suspect", {"ageMs": rng.choice([0, 29_999, 30_000, 30_001, 1e5, -1])}, rng.choice([0, 5000, 60_000]), True, False, None, "s"])
            for _ in range(rng.randrange(1, 4))}
        cases.append(reply)
    out = []
    for reply in cases:
        for stall in (30_000, 1, 0):
            want = python(hydra.wedge_signal, reply, stall)
            out.append({"args": json.dumps([reply, stall]), "python": want})
    return out


def installs(root: Root) -> list:
    good = "application.version=12.3\napplication.java.min=21\napplication.java.max=25\n"
    variants = [
        (hydra.RELEASE, good, True), (hydra.RELEASE, good, False), (None, good, True), ("12.3-hydra.3", good, True),
        (hydra.RELEASE, "application.version=\n", True), (hydra.RELEASE, "# nothing\n", True), (hydra.RELEASE, None, True),
        (hydra.RELEASE, "application.version=12\napplication.java.min=x\n", True),
        (hydra.RELEASE, "application.version=12\napplication.java.min= 17 \napplication.java.max=\n", True),
        (hydra.RELEASE, "application.version=12\r\napplication.java.max=\"25\"\r\n", True),
        (hydra.RELEASE, "application.version = 12.3 # c\nignored\n#k=v\n", True),
        ("12.3-hydra.4x", good, True),
    ]
    cases = []
    for index, (release, application, decompiler) in enumerate(variants):
        for allow in (False, True):
            folder = root.path / ("i%d" % index)
            if not folder.exists():
                engine_install(folder, release, application, decompiler)
            want = python(hydra.inspect_engine, str(folder), allow)
            cases.append({"label": "variant %d allow=%s" % (index, allow), "args": root.args(str(folder.resolve()), allow, *pins()),
                          "python": root.scrub(want), "tree": root.tree("i%d" % index)})
    empty = root.path / "empty"
    empty.mkdir()
    want = python(hydra.inspect_engine, str(empty))
    cases.append({"label": "empty", "args": root.args(str(empty.resolve()), False, *pins()), "python": root.scrub(want), "tree": root.tree("empty")})
    return cases


def releases(root: Root) -> list:
    cases = []

    def case(folder, label, tree):
        want = python(hydra.engine_release, folder)
        cases.append({"label": label, "args": root.args(str(folder)), "python": root.scrub(want), "tree": tree})

    for index, text in enumerate(["hydra.version=1\n", "x\nhydra.version=2 \nhydra.version=3", "  hydra.version=4", "hydra.version=\n",
                                  "hydra.version=a b\n", "\r\nhydra.version=5\r\n", "hydra.version=6\x1d7\n", "caf\u00e9\nhydra.version=7\u00a08\n",
                                  "hydra.version=\u00e98\n", "Hydra.Version=9\n", ""]):
        folder = root.path / ("j%d" % index)
        jar(folder / "Ghidra" / "Features" / "HeadlessSession" / "lib" / "HeadlessSession.jar", text)
        case(folder, repr(text), root.tree("j%d" % index))
    broken = root.path / "broken"
    target = broken / "Ghidra" / "Features" / "HeadlessSession" / "lib"
    target.mkdir(parents=True)
    (target / "HeadlessSession.jar").write_bytes(b"PK\x03\x04 not really")
    case(broken, "broken jar", root.tree("broken"))
    other = root.path / "other"
    engine_install(other, "12.3", "application.version=1\n", other_entry=True)
    case(other, "jar without hydra.properties", root.tree("other"))
    case(root.path / "nowhere", "no install", [])
    return cases


def client_stamps(root: Root) -> list:
    rng = random.Random(3)
    pieces = ["PROTOCOL = %s\n", "PROTOCOL=\"%s\"\n", "PROTOCOL_MIN = %s\n", "  PROTOCOL = %s\n", "PROTOCOL\t=\t%s\r\n", "PROTOCOL %s\n",
              "# PROTOCOL = %s\n", "PROTOCOL = '%s'\n"]
    values = ["3", "2", "1", "03", "x", "", "3 ", "\u0663", "9" * 40, "3.0", "-3", "+3", "\u00b2"]
    releases_ = [hydra.RELEASE, "12.3-hydra.5", "", hydra.RELEASE + " "]
    versions = [hydra.CLIENT_VERSION, "1.0.0", "", "'1.1.0'"]
    cases = []
    count = 0
    for _ in range(400):
        text = ""
        for _ in range(rng.randrange(0, 4)):
            text += rng.choice(pieces) % rng.choice(values)
        if rng.random() < 0.8:
            text += "CLIENT_VERSION = \"%s\"\n" % rng.choice(versions)
        if rng.random() < 0.8:
            text += rng.choice(["HYDRA_RELEASE = \"%s\"\n", "HYDRA_RELEASE=%s\r\n", "HYDRA_RELEASE = '%s'\n"]) % rng.choice(releases_)
        for allow in (False, True):
            file = root.path / ("lib%d.py" % count)
            count += 1
            file.write_bytes(text.encode("utf-8"))
            want = python(hydra._client_stamps, file, allow)
            cases.append({"label": repr(text), "args": root.args(str(file), str(file), allow, *pins()), "python": root.scrub(want),
                          "tree": root.tree(file.name)})
    broken = root.path / "broken.py"
    broken.write_bytes(b"PROTOCOL = 3\nCLIENT_VERSION = \"\xff\"\nHYDRA_RELEASE = \"" + hydra.RELEASE.encode() + b"\"\n")
    want = python(hydra._client_stamps, broken, False)
    cases.append({"label": "broken.py", "args": root.args(str(broken), str(broken), False, *pins()), "python": root.scrub(want),
                  "tree": root.tree("broken.py")})
    return cases


def daemon_configs(root: Root) -> list:
    rng = random.Random(5)
    folder = root.path / "root"
    cases = []
    for index in range(500):
        settings = {"root": str(folder)}
        for key, choices in (("hydra_idle_s", [None, 60, "90", 5.5, True, "x", 10**30, -1, []]),
                             ("hydra_keep_warm_s", [None, 5, "7", 1.9, "", {}]),
                             ("java_home", [None, "C:\\jdk", "", 7, 0, False, "ação"]),
                             ("hydra_max_heap", [None, "8G", "", 8, False]),
                             ("expected_agents", [None, 1, 2, 10, 11, 16, 40, 256, 257, 0, -1, True, "16", 1.5, [], 10**30]),
                             ("hydra", [None, {}, {"maxLong": 5, "maxQuick": 7, "other": 1}, {"maxImports": 3, "forkCopyLimitMb": 9}, [], "x", {"maxLong": None}])):
            if rng.random() < 0.5:
                value = rng.choice(choices)
                if value is not None or rng.random() < 0.3:
                    settings[key] = value
        want = python(hydra.daemon_config, settings)
        cases.append({"label": "case %d" % index, "args": root.args(settings, str(hydra.root_path(settings))), "python": root.scrub(want)})
    return cases


def record():
    with Root() as root:
        return {
            "pins": {"release": hydra.RELEASE, "protocol": hydra.PROTOCOL, "protocol_min": hydra.PROTOCOL_MIN, "client_version": hydra.CLIENT_VERSION},
            "error_text": error_texts(),
            "script_action": script_actions(root),
            "command_lists": command_lists(),
            "wedge_signal": wedge_signals(),
            "inspect_engine": installs(root),
            "engine_release": releases(root),
            "client_stamps": client_stamps(root),
            "daemon_config": daemon_configs(root),
        }
