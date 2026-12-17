# Where the exe does not give Python's answer

The rule for the single executable is that it gives Python's answer: the same result, or the same exception class and
message. The parity tests (`python_parity*.rs`) hold it to the recordings in this folder. This file lists the only
exceptions. Each one is either a case where Python's own behaviour was a crash or a bug that no caller could rely on, or an
input that cannot reach the exe. Each test that allows a difference names the entry below that allows it.

## Integers past 64 bits

The exe reads JSON with `serde_json` without `arbitrary_precision`, so it holds an integer past 64 bits as a float. That
covers MCP arguments, settings files and engine replies. `arbitrary_precision` stays off. It changes how every number in
the workspace is held and compared, and it puts byte-exact output at risk everywhere for inputs no producer sends. Each
place where such an integer could matter is handled one by one:

- **`daemon_config`, the integer settings and the `hydra` overrides** (`hy-engine` `hydra.rs`): the exe refuses up front
  with `ValueError: <key> must be an integer the engine can read (64 bits at most), not <repr>`. Python wrote the value
  into the daemon configuration, and the engine's launcher (`Long.parseLong`, `HeadlessSession.java:629`, `-idleTimeout`)
  then refused it, so the daemon never started. That was a failure with no usable answer, and the exe now refuses earlier
  with a message the user can act on. Test: `exe_daemon_config_of_unusual_settings`.
- **MCP arguments that hold such an integer** (`check_call`/`validate_call`, the runtime `normalize` of a capture spec,
  the `image_base` of a prologue): both refuse, but the message may differ. For example, Python quotes
  `1180591620717411303424` where the exe quotes `1.1805916207174113e+21`, or Python says "mismatch" where the exe says
  "invalid literal". Tests: `exe_check_call_of_every_call` (both must refuse), `normalize_refuses_with_python_words`
  (11 cases, each checked to hold a `$bigint` and to refuse with Python's exception class).
- **`engine_error_text` with a big-integer detail**: this cannot reach the exe, because the Java engine writes 64-bit
  numbers only.
- **An address-map `sha256` that is a 64-digit decimal integer equal to the digest**: practically unreachable. Python
  compares `str(value).lower()`, and the exe compares the float's text.
- **The engine client (`native/vendor/hydra-client`)**: a request or a result that holds `2**70` is sent or read as
  `1.1805916207174113e21`. The engine's protocol carries 64-bit numbers only. The two tests that show this are ignored
  and cite this entry.
- **A trace row's payload `rva` past 64 bits** (`action_reports::event_of_row`): the exe refuses it as not modelled. No
  module is that large, and the engine stores RVAs as 64-bit values.

## Text Python held and serde cannot

- **An address map with an unpaired surrogate in a kept text** (`hy-engine` `address_map.rs`): Python read the map, and
  then `_record_hash` raised `UnicodeEncodeError`. The exe refuses with `address map must be UTF-8 JSON`. Raw surrogate
  bytes in the file are refused the same way. Python's import failed in both cases, so neither gave a usable answer.
  Test: `exe_import_map_of_every_map`.
- **A trace import line whose string holds an unpaired surrogate** (`hy-trace` `pyload.rs`): such a line is always
  refused (`not canonical: unpaired surrogate`). When the schema also refuses it, the reason is computed with each
  surrogate read as U+FFFD for pattern matching. The length, the key order and equality use the real code points. A
  pattern that matched a surrogate itself could word the reason differently, and the event schema has no such pattern.
- **A trace import line nested deeper than 900 levels**: Python's `json.loads` raised `RecursionError`. `_scan_lines`
  does not catch it, so the import crashed. The exe refuses the call (`NotImplementedError: the native host has no exact
  answer for an import line nested deeper than Python reads, ...`).

## Python answers that failed later

- **A non-finite float in a live read** (`hy-recorder` `layout_values`, the `read` action's `layout`): Python returned
  the float, and its worker then failed the whole reply (`runtime_ipc.send` uses `allow_nan=False`). The exe answers the
  float's repr text (`"nan"`, `"inf"`), which is how the hit log has always written these values. Test:
  `layout_values_match_python` (layout_random 298 and 1034, nonfinite 0..7).
- **An engine answer `ok: false` with an empty error object** (`hydra-client` `Session::call`): the Python library gave
  code `None` and message `None`, which reads as `None: None`. The crate gives `failed` with an empty message. The engine
  always sends a code and a message. Test (ignored, cites this entry):
  `the_crates_call_agrees_with_the_library_on_an_empty_error`.

## Not observable

- **The bytes of an engine request** (`hydra-client`): the crate writes compact `serde_json`, and Python wrote
  `json.dumps` text. The daemon parses the line, and the document is the same key for key
  (`a_request_is_the_document_json_dumps_writes`). Test (ignored, cites this entry):
  `a_request_is_written_byte_for_byte_as_json_dumps_writes_it`.

## Inputs that cannot reach the exe

- **`layout_values` with a layout that is not a list** (layout_edge 11 and 12, `"x"` and `None`): the `read` action
  refuses a non-list layout first (`runtime_actions.py` and `agent.rs` alike) and skips `None`.
- **`decode_event` captures in a shape the agent never sends** (odd or non-hex `hex` text, a row that is a list or a
  number): the agent writes `bytes.hex()` text. `decode_event_matches_python_on_the_agents_shapes` counts these cases and
  compares every other one.
- **A binding-table script name that starts with NUL** (`hy-trace` `action_reports::dict_key`): a non-text key is held
  as text with a NUL prefix, so such a name could collide with a number key. Script names come from the engine's
  binding table and never start with NUL.

## Hydralysis has no engine scripts of its own

Python copied `RusticQuery.java` and `RusticSetup.java` into `<root>/hydra/scripts` and had the engine compile them. The
engine now has that code as its `query` and `create_project` commands, so the daemon configuration lists only
`hydra/user-scripts`, and a recorded `script` command of a query is a `query` command. Tests: `daemon_config_of_random_settings`,
`exe_daemon_config_of_unusual_settings`, `compare_queries` (`query_native.rs`).
