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
| `api._workflow` checks, `backend action=help`, script job records | `tools::backend`, `prepare`, `job`, `help.json` |
| `environment.describe`, `banner`, `announce` | `hy_engine::environment`, `env.rs` |
| `hydra.set_harness` | `tools::harness_label` |

## Native and delegated

Fully native for ordinary calls: `fingerprint`, `imports`, `disasm`, `inspect`, `xrefs`, `callers`, `callees`, `function`,
`bytes`, `strings`, `sigscan`, `prologue`, `evidence_add`, `evidence_list`, `ghidra_run` (`hy_host::run`), and the CLI names `sections`, `exports`, `ghidra_scripts`.

`ghidra_run` joins the running daemon itself and starts no process. The one call that goes to the worker is a run with no daemon to join
(only the argument refusals of `_check_call` come first): Python's reply names what is missing, and starting a daemon takes the engine's Python launcher. With a
daemon up the engine-readiness check of `backends.resolved` is not repeated: a client or JDK path gone from the config while its daemon runs is not refused. So do arguments that are neither a line
nor a list and a `view` that is not a string, where the reply stays Python's. `test_native_host.GhidraRunDifferential` compares each reply, refusal, engine
question and job record with the Python server; `GhidraRunStartsNoPython` proves the session starts no process.

The host is also the publish and overlay worker: `hydralysis-mcp publish-job <job.json>` and `hydralysis-mcp overlay-job <job.json>`
(`hy_host::jobs`), which `views.start_job` and `overlayjobs.start` launch instead of a Python worker.

Partly native: `backend` (help and every refusal), `prepare` (refusals), `job` (refusals, `job-<12 hex>` records). Every tool's
`_check_call` refusals are native.

Delegated, with what is missing in Rust:

| What | Missing |
| --- | --- |
| `ghidra_query` | `QueryRunner` and target selection, view routing (`query.py`); `hy-static` is only reachable through it |
| `ghidra_jobs` (a CLI name, not in the MCP catalog) | `job` listing, as below |
| `runtime`, only: `writers`, a `read` or a snapshot region that names a `type`, a session a Python worker started, an install with a Frida stand-in or no agent library | `QueryRunner` for the saved analysis (`query.py`) |
| `trace`, only: an import file that is not clean, a report input of a shape the builders do not model (a frame that is a float, a payload that is not an object, an `int()` of odd text), no daemon to join, an install the host cannot read plainly | Damage wording, the daemon launcher (`ghidra_session.py` until the engine ships its Rust one) |
| `backend` inspect, status, stop, doctor, backups, install of the analysis engine | `hydra.load_client`, `inspect_engine` with `_settings`, the engine client, `preparation.start_install`, `backups.handle` |
| `prepare` plan, start, adopt | `preparation.py` |
| `job` listing, status and cancel of prepare, export, decompile and overlay jobs | `preparation`, `exporting`, `decompile_job`, `overlayjobs` |

`prologue session=` asks this host's recorder (`patches`) for the live bytes (`TraceHost::prologue_call`), as `api._live` does.

Corners of the native tools that also go to Python, so the reply stays the reference: a `hash:` address, a `name:` address on a
build with an address map, or one the file does not export. `api._addr` asks `backends.resolved` before any map (with no engine ready the map is not read, and the refusal is about the engine), and that check is on lane r/h8-orch. `hy_engine::address_map::resolve` is ready for it, with unit tests. Also
`prologue session=` of a session a Python worker started or with no agent library, a regex outside the common subset (`pyregex.rs`: extensions, possessive repeats,
backreferences, exotic escapes, a bad range), a non-text help topic, a `cursor` past half of `i64`, an image `hy-pe` calls `Unsure`,
a UNC or drive-relative path, an address with `_` or non-ASCII digits or quotes, a configuration that cannot be read, and any I/O or
SQLite failure.

`cursor`, `truncated=true next_cursor=N`, `min_length`, `fingerprint limit/pattern/detail=functions`, `name:<export>`, every `next:`
line of a refusal (`api.refusal_next` in `hy_engine`, from the catalog's table) and `options.topic` are native. Not part of the host:
`_with_next` shapes `prepare` and `job` records, which are Python's bodies.

`trace` is `hy_trace::action` over `src/trace_tool.rs`: a connection of its own to the running daemon (`hydra-client`) and the recorder
(`hy_recorder`, in a child `hydralysis-mcp.exe --runtime-worker <folder>`). A session of an x64 target starts no Python, ingest at
`stop` included (`tests/test_trace_native.py`, `tests/test_trace_native_live.py`).

`runtime` is `hy_recorder::Runner` over the same worker, for every other action on an x64 target. `tests/test_runtime_native.py` compares
each action's success, refusals and errors with the Python server on the same device, and proves the no-Python claim: with
`HYDRALYSIS_PYTHON` naming nothing, all its scenarios still answer and no process under the host is Python. A session a Python worker
started stays with it: the host notes it when it delegates a `spawn` or `attach`, and passes a session's token along when a call
is handed over.

## The command line

`hydralysis <command>` is this binary: `src/cli/` is `hydralysis/cli.py` and `_entry.py`. `_entry.py` stays only so the console script of a Python install reaches it.
`tests/test_cli_differential.py` is the definition of "same": every parser's refusals and help, every command's success, refusal and error, in the same bytes
as `cli.py`, with `DIFFERS` empty; a copy of the binary named `hydralysis.exe` beside no Python proves the rest (`NoPython`).

| Python | Rust |
| --- | --- |
| `argparse`, as Python 3.15 behaves | `cli/argparse.rs` |
| `cli.main`'s parser tables | `cli/table.rs`, and the help text `cli_help.json` (from `tools/gen_cli_help.py`, which `CommandLine.test_generated_help_is_current` checks) |
| `cli._pair`, `_options`, reading a checks file | `cli/payload.rs` |
| the `OSError` words | `cli/pyos.rs` |
| `cli.main`'s commands, `_await_decompile_job` | `cli/mod.rs` |
| `_entry.main`, `mcp_launch` for `hydralysis mcp` | `main.rs`, `cli::main` |

A command runs on the tool the MCP host would answer with (`tools::body`), and what that delegates goes to the worker's op `api` (`Worker::api_call`) and starts Python. So a command is native
exactly when its tool is. Without a host in the package `_entry.py` keeps the Python `cli.py`; `HYDRALYSIS_IMPL=python` asks for it and exits 2 when there is no Python to ask.

Differences of the command line:

- `hydralysis --version` is new; Python's parser refuses it with exit 2.
- `hydralysis environment` and `hydralysis evidence-bundle` are new names for `python -m hydralysis.environment` and `.evidence_bundle`, in `cli/extra.rs` and in `cli.py` alike. `ExtraCommands` compares them; only the `exported_at`, ids and digests of a bundle are masked, because they differ per run.
- Help and usage are the bytes of Python 3.15's `argparse` at 80 columns with no colour, whatever `COLUMNS` or the terminal say. Python's own text moves between 3.13, 3.14 and 3.15.
- Output is always UTF-8. Python writes the console's code page, or `?` and a `UnicodeEncodeError` when a name does not fit it.
- A Python exception nothing catches (`TypeError` on `--options 5`, `OverflowError` on a huge offset) is `Type: message` and exit 1, or `call`'s JSON envelope. Python prints a traceback.
- `hydralysis mode` reports `extension: null` and this binary as `host`.
- `int()` takes ASCII digits here, not any Unicode digit. `--options` refuses `NaN` and `Infinity`. `difflib`'s autojunk rule is not applied (it needs 200 characters).
- `hydralysis-mcp --help` is now the command line's help (was one line), and `hydralysis-mcp` with no arguments still serves MCP. `hydralysis` with no arguments prints help.
- A `RUSTICRE_` deprecation note can print twice on a command that delegates: once here, once in the worker.
- An argument holding a lone surrogate is read lossily.

## Deliberate differences

- `runtime action=setup` and `backend inspect|install component=runtime`, on a package with its agent library: the host answers `ready` and names the library, and starts no job.
  The Python installs a pinned Frida with pip and, for `install`, answers a job record: with no Python there is no pip and no Frida, and the recorder needs neither. `HYDRALYSIS_IMPL=python` still does.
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
