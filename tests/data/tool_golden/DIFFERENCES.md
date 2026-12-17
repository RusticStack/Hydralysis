# tool_golden: Rust host vs Python, the differences that stay

`py-baseline.jsonl` is the Python server (`HYDRALYSIS_IMPL=python`) on the released engine v12.3-hydra.6, pinned
(`HYDRALYSIS_GOLDEN_PINNED=1`), with the release client (`--client` / `HYDRALYSIS_GOLDEN_CLIENT`) and a data root on D:.
It was recorded twice and both runs were byte-identical. The Rust host is recorded the way the single executable is
registered, `hydralysis.exe mcp`, with `hy_agent_dll.dll` and `hy_agent_dll32.dll` in the same folder, the same
engine, client, JDK, PINNED value and data drive:

    HYDRALYSIS_GOLDEN_PINNED=1 HYDRALYSIS_GOLDEN_CLIENT=<release>/client/hydra-client-12.3-hydra.6/ghidra_session.py \
    HYDRALYSIS_GOLDEN_DATA=D:/Projects/Hydra/_data/golden-lane python tests/tool_golden.py record --out rust.jsonl \
        --engine <release>/install/ghidra_12.3_DEV -- <folder>/hydralysis.exe mcp
    python tests/tool_golden.py compare tests/data/tool_golden/py-baseline.jsonl rust.jsonl

Last run, 2026-11-06, on r/h8-golden: 136 lines, 5 differences, all class (b) below. Any other difference is a defect.

Classes: (a) setup artefact, the two runs were not made the same way; (b) intended and documented; (c) defect, fixed.

## What stays: (b)

| Case | Python | Rust | Why it stays |
|---|---|---|---|
| `backend-inspect-runtime` | `ready: false`, Frida 17.24.3 not installed under `<ROOT>\runtime-backend`, "run backend action=install component=runtime" | `ready: true`, `path` is the agent library next to the executable, `version` and `expected_version` are the Hydralysis version | Frida is removed (V1.0: "No Frida"; owner 2026-11-05, Frida cannot ship in one executable; `docs/python-removal-inventory.md`). The runtime backend is now the `hy_agent_dll` agent shipped beside the executable, so there is nothing to install and it is always ready. Python's answer would send the agent to install a backend that no longer exists. |
| `gq-function-va`, `gq-functions`, `gq-functions-contains`, `gq-xrefs-entry` | `engine: {mode: contained, program: p2:/cc_issues_pe.exe}` | `engine: {mode: static, program: null}` | The static read plane (`hy_static`, routed by `hy_host::query`) answers these reads from the saved project files with no JVM. Python had the same plane: with its default Rust mode it answered `mode: static, program: null` too (`staticplane`, `query._static`, asserted by `tests/test_static_plane.py`). The baseline is recorded with `HYDRALYSIS_IMPL=python`, which turns the plane off. Everything else in the four replies is identical. The `engine` block says where the answer came from, so `static` is the true provenance. Reporting `contained` with a program key would be false. |

## Fixed: (c)

| Cases | What was wrong | Fix |
|---|---|---|
| 31 refusals: `fp-bad-detail`, `fp-missing-exe`, `fp-no-exe`, `disasm-count-bad`, `inspect-outside`, `function-entry`, `bytes-size-bad`, `strings-limit-bad`, `prologue-mismatch`, `prologue-no-expect`, `prologue-sha-bad`, `prologue-table-bad`, `evidence-add-no-source`, `evidence-export-relative`, `backend-action-bad`, `prepare-plan-no-exe`, `job-status-unknown`, `job-status-limit-bad`, `job-cancel-no-id`, `gq-name-no-map`, `gq-action-bad`, `gq-limit-bad`, `run-contained-missing`, `run-isolation-option`, `trace-query-no-session`, `trace-action-bad`, `trace-evict-no-session`, `dispatch-adb-rejected`, `dispatch-cli-only`, `dispatch-count-bool`, `dispatch-size-too-big` | `hydralysis mcp` dropped the `next:` line of every refusal. `cli::main` switched the process to the command line's bare refusals (`tools::plain_refusals`) before it saw that the command was `mcp`. The bare `hydralysis-mcp` host, which the differential tests start, was not affected, so no test caught it. | `rust/crates/hydralysis-mcp/src/cli/mod.rs`: bare refusals only for commands other than `mcp`. Regression test `rust/crates/hydralysis-mcp/tests/mcp_refusal_next.rs` starts the built host as `hydralysis-mcp mcp` and as `hydralysis-mcp`, and checks that both keep the `next:` line and that a command-line refusal stays bare. Without the fix it fails. |

| (teardown, not a recorded line) closing `backend action=stop` | Python's `Engine.stop` closes its pool before it asks the engine to stop, and answers `{"stopped": true}`. The Rust host kept its query-reader connection (`hy_host::link`) and its trace connection open. The engine counted them as other clients and refused: `OSError: conflict: 2 other client(s) are connected; pass "force":true to stop anyway`. The JVM kept running after the host exited, a leaked daemon on every golden run. | The host closes its own connections before the stop: `hy_host::link::close_all`, `TraceHost::reset`, called from `server.rs` for `backend action=stop`, and `hy_orch::connection::Connection::stop` closes every link of its table. `tool_golden.py record` now fails its contract when the closing stop does not answer `{"stopped": true}`. Live regression test `rust/crates/hydralysis-mcp/tests/stop_with_own_connections.rs` (runs when `HYDRALYSIS_INTEGRATION_ENGINE` is set): it fails without the fix ("1 other client(s) are connected") and passes with it. |

## Setup artefacts of the first comparison: (a)

These came from how the first comparison (`_logs/h8/recordings/golden-compare.log`, 40 differences) was run. They are
gone when both sides are recorded the same way.

| Cases | Cause |
|---|---|
| `runtime-status`, `runtime-modules-no-session`, `runtime-continue-no-session`, `runtime-action-bad` (Rust: "this package has no runtime agent library"), and `backend-inspect-runtime`'s `NotImplementedError` | The exe was copied away from `hy_agent_dll.dll`. Beside its DLLs, the four runtime refusals are byte-identical to Python's. |
| `initialize`, `backend-status`, `backend-doctor`: `root_on_system_drive` warnings, drive `C:` vs `D:` | The data root was on C: for one side and D: for the baseline. Both now use `D:\Projects\Hydra\_data\golden-lane`. |
| `backend-inspect`, `prepare-plan`: JDK `25.0.4.1` vs `25.0.5` | The machine's `JAVA_HOME` (Temurin 25.0.4.1) vs the JDK the old baseline used. `tool_golden.py` now masks the `version` of every `jdk` object as `<JDK_VERSION>`, at record time and on both sides in `compare`. |
| Old baseline vs new Python: `backend-inspect`/`prepare-plan` client `checks` and path, `prepare-start.awaited`/`job-status-prepare`/`job-cancel-finished` `engine_request` 4 vs 5 | The old baseline used the unpinned dev engine with no `hydra_client`. The baseline is re-recorded pinned on the release, with its client. The path now shows as `<CLIENT>`. |
