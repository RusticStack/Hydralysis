# hydralysis-mcp porting notes

The host answers the same stdio MCP as `hydralysis/mcp.py`. `src/tools.rs` follows `hydralysis.api.call`, on `hy-pe`,
`hy-query`, `hy-store` and `hy-engine`. `tests/test_mcp_differential.py` is the definition of "same": it sends the same
requests to the Python server and to the host and compares reply bytes.

## API mapping

| Python | Rust |
| --- | --- |
| `mcp.Server.handle`, `serve`, `_read_envelope` | `server.rs`, `wire.rs` |
| the `json.loads` and UTF-8 error texts of a bad message | `pyerror.rs` |
| `api._check_call` | `hy_engine::api::validate_call` |
| `api._image`, `_addr`, `_exported_name` | `tools::image_of`, `resolve_address`, `exported_address` |
| `api._cursor`, `_regex`, `refusal_text` | `tools::cursor_of`, `pyregex.rs`, `tools::refusal_text` |
| `api.call` PE branches | `hy_query::tools`, `hy_query::prologue` through `tools::body` |
| `api.call` evidence branches | `hy_store::evidence` through `tools::evidence_add`, `evidence_list` |
| `api._workflow` checks, `backend action=help` | `tools::backend`, `prepare`, `job`, `help.json` |
| `api._workflow` bodies of `prepare`, `job`, `backend`; `preparation_worker.py` | `hy_orch::tools`, `hy_orch::worker` (see `rust/crates/hy-orch/PORTING.md`), through `tools::orchestrated`; `--preparation-worker` in `main.rs` |
| `environment.describe`, `banner`, `announce` | `hy_engine::environment`, `env.rs` |
| `hydra.set_harness` | `tools::harness_label` |

## Native and delegated

Fully native for ordinary calls: `fingerprint`, `imports`, `disasm`, `inspect`, `xrefs`, `callers`, `callees`, `function`,
`bytes`, `strings`, `sigscan`, `prologue`, `evidence_add`, `evidence_list`, `ghidra_run` (`hy_host::run`), and on Windows `prepare`, `job`, `backend` (`hy_orch`).

`ghidra_run` joins the running daemon itself and starts no process. The one call that goes to the worker is a run with no daemon to join
(only the argument refusals of `_check_call` come first): Python's reply names what is missing, and starting a daemon takes the engine's Python launcher. With a
daemon up the engine-readiness check of `backends.resolved` is not repeated: a client or JDK path gone from the config while its daemon runs is not refused. So do arguments that are neither a line
nor a list and a `view` that is not a string, where the reply stays Python's. `test_native_host.GhidraRunDifferential` compares each reply, refusal, engine
question and job record with the Python server; `GhidraRunStartsNoPython` proves the session starts no process.

The host is also the publish and overlay worker: `hydralysis-mcp publish-job <job.json>` and `hydralysis-mcp overlay-job <job.json>`
(`hy_host::jobs`), which `views.start_job` and `overlayjobs.start` launch instead of a Python worker.

Every tool's `_check_call` refusals are native.

Delegated, with what is missing in Rust:

| What | Missing |
| --- | --- |
| `ghidra_query` | `QueryRunner` and target selection, view routing (`query.py`); `hy-static` is only reachable through it |
| `ghidra_scripts`, `ghidra_jobs` (CLI names, not in the MCP catalog) | not called through MCP |
| `runtime`, only: `setup`, `writers`, a `read` or a snapshot region that names a `type`, a session a Python worker started, an install with a Frida stand-in or no agent library | `setup` installs the Python binding; `QueryRunner` for the saved analysis (`query.py`) |
| `trace`, only: an import file that is not clean, `options.report`, `mode=pair`, no daemon to join, an install the host cannot read plainly | Damage wording and `trace_reports` builders, `trace_pairing`, the daemon launcher (`ghidra_session.py` until the engine ships its Rust one) |
| `backend component=runtime`, inspect and install | the runtime setup is Frida's (`runtime.setup`, `runtime.inspect`) |
| `job` with `options` | `jobOptions` is the commit lane's (`hydralysis.commits`) |

Corners of the native tools that also go to Python, so the reply stays the reference: a `hash:` address, a `name:` address on a
build with an address map (Python checks its provenance) or one the file does not export (the refusal's words depend on the engine
state), `prologue` with a runtime `session`, a regex outside the common subset (`pyregex.rs`: extensions, possessive repeats,
backreferences, exotic escapes, a bad range), a non-text help topic, a `cursor` past half of `i64`, an image `hy-pe` calls `Unsure`,
a UNC or drive-relative path, an address with `_` or non-ASCII digits or quotes, a configuration that cannot be read, and any I/O or
SQLite failure.

`cursor`, `truncated=true next_cursor=N`, `min_length`, `fingerprint limit/pattern/detail=functions`, `name:<export>`, every `next:`
line of a refusal (`api.refusal_next` in `hy_engine`, from the catalog's table) and `options.topic` are native.

`trace` is `hy_trace::action` over `src/trace_tool.rs`: a connection of its own to the running daemon (`hydra-client`) and the recorder
(`hy_recorder`, in a child `hydralysis-mcp.exe --runtime-worker <folder>`). A session of an x64 target starts no Python, ingest at
`stop` included (`tests/test_trace_native.py`, `tests/test_trace_native_live.py`).

`runtime` is `hy_recorder::Runner` over the same worker, for every other action on an x64 target. `tests/test_runtime_native.py` compares
each action's success, refusals and errors with the Python server on the same device, and proves the no-Python claim: with
`HYDRALYSIS_PYTHON` naming nothing, all its scenarios still answer and no process under the host is Python. A session a Python worker
started stays with it: the host notes it when it delegates a `spawn` or `attach`, and passes a session's token along when a call
is handed over.

Corners of `prepare`, `job` and `backend` that go to Python (`Fail::Delegate`), each because Python's words cannot be reproduced or the
record is not one a worker writes:

| What | Why |
| --- | --- |
| A client library whose stamps are not (protocol 3, client 1.1.0) | the worker speaks that library only |
| A launcher failure that is not a `LaunchError`, as starting a stub `java.exe` in `adopt` (`test_adopt_launching_a_stub_java_goes_to_python` asserts the delegation with no interpreter) | such a failure is an `OSError` in the system's words. That the stub takes this branch is read from the mapping in `Engine::connect_failure`; the host's own error text was not captured |
| `backend action=stop` failing in a way other than a `LaunchError` | the same |
| A path `pathlib` reads in its own way (UNC, drive-relative), an image `hy-pe` calls `Unsure`, I/O failure reading the executable | as for the other native tools |
| A record a worker never writes: no `log_path`, no numeric `created_at`, `targets.json` holding a non-object, a decompile status not an object | Python raises `KeyError` or `TypeError` on these |
| `backend status` with a configuration `describe` cannot word | `hy_engine::environment::describe` answers `None` |

## Deliberate differences

- A request holding a lone surrogate escape or the literals `NaN` and `Infinity` is a -32700 parse error: serde_json does
  not take them, Python does. A lone surrogate is also the only way to reach Python's `-32603`: its reply cannot be encoded
  as UTF-8. No client sends these.
- The launch report is no longer cached in the temp folder: computing it natively takes less time than reading the cache
  did, so `HYDRALYSIS_MCP_ENV_TTL_S` is gone. It costs nothing to keep setting it.

- `trace` joining the daemon: the check is TCP plus the token's `hello`, where the Python also reads the JVM's lock file; it does not
  copy scripts or write the daemon configuration, which only starting a daemon needs. A running daemon is the host's to join; none, or
  another install's, goes to the worker.
- `trace` and cancellation: `notifications/cancelled` during a native `trace` call stops nothing in the engine. The Python sends the
  engine a `cancel`. Native `trace` calls are bounded by the engine's own patience, and long work comes back as a job.
- A profile that is not valid TOML: `profile_unreadable` in both, with the Rust parser's words after `not valid TOML: `.

## Preserved quirks

- `resolve` failing for any reason falls back to the export table, so a `name:` the file exports needs no engine. The host assumes
  that failure when the build has no map; `backends.resolved` raising something other than `ValueError` on a broken engine install
  would be an error in Python and an answer here.
- A tool's limits accept what `int()` takes: `"5"` and `5.9` pass, `true` is refused, `null` is a `TypeError`.
- `PEFormatError: 'text'`: `str()` of that exception is the `repr` of its value.
- A VA-looking bare address that maps both ways is refused as ambiguous.

## Verification

`python tools/run_tests.py -k test_mcp`, `cargo test`, `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check`.
`NORMALISED` in the differential test lists what is normalised: the process id and the time in a claim.

## Verification of prepare, job and backend

Results on the release host of this branch (`tools/build_native.py --fixtures --jobs 2`, the copies checked with `cmp`), each Python module
run in the default mode and with `HYDRALYSIS_IMPL=python`, same counts in both:

| Module | Tests | Result |
| --- | --- | --- |
| `test_preparation` | 14 | OK |
| `test_backends` | 14 | OK |
| `test_doctor` | 14 | OK |
| `test_environment` | 21 | OK, 3 skipped |
| `test_mcp_native` | 18 | OK |
| `test_mcp_differential` | 7 | OK |
| `test_mcp_differential_orch` | 25 | OK |
| `test_engine_prepare_native` (`HYDRALYSIS_ORCH_REAL=1`, real engines, run once) | 6 | OK in 117 s |

`test_engine_prepare_native`: `create_project` on the h8-launcher engine and the `script RusticSetup.java` fallback on h7-jvm; status, doctor,
adopt and stop of a real daemon; 4 Rust and 2 Python processes preparing one target get one job; a killed worker turns `interrupted` and
prepare-again works; cancel in the middle of an import, also followed by prepare-again.

`cargo fmt --check`, `cargo clippy -p hy-orch -p hydralysis-mcp --all-targets --jobs 2 -- -D warnings`, and
`cargo test -p hy-orch -p hydralysis-mcp --jobs 2` (backends 20, doctor 7, preparation 17, host 14) pass.

Normalised in `test_mcp_differential_orch`, besides ids, times and hashes: the number in `the daemon exited with code N`.
`ghidra_session.py` gives -1 once the exited process cannot be opened and the real code while it still can; over ten runs per server
Python gave -1 eight times and 1 twice, the host nine times and once.

Unexplained: `test_preparation` failed once (1 of 14), on its first run, during a cargo build. The output was discarded, so which test is
not known. It did not recur in about 15 further runs, 6 of them under build load.

Not exercised is listed in `rust/crates/hy-orch/PORTING.md`.
