# Golden decompile diff harness

The golden harness (`cargo xtask golden`) compares two captures of what a decompiler says about every function of an
analysed program. It is the evidence gate for anything that can change decompiler
output: a Hydra Engine release, an upstream Ghidra merge (the decompiler's C++ and the type
system change there), a change of the engine's `query` command. The question it answers is not "does it build" but
"did the C that agents read change, and did any function stop decompiling".

Stock Ghidra is **not** a dependency of Hydralysis or Hydra. The export script also runs in a stock
Ghidra install, only so that a baseline from the old engine can be compared with the new one.

## What a capture holds

A capture is a directory:

| File | Holds |
| --- | --- |
| `rows.jsonl` | Line 1, a header; then one row per function. |
| `c.jsonl.gz` | `{entry, c}` for every function that decompiled (the C text, needed to normalise again and to show a diff). |
| `header.json` | The header again, for reading. |

The header names the engine (Ghidra version and build date, Hydra release, revision), the SHA-256
of the native `decompile.exe` and of `Decompiler.jar`, the program's SHA-256, the function count
and its breakdown, the decompile path, the decompiler options (and their SHA-256), and the date. Each row is
`{entry, name, size, status, ms, c_sha256, normalized_c_sha256, error}`; the production path
adds `engine_ms` (time inside the engine, without the request round trip).

`status` is `ok`, `failed` (the decompiler refused), `timeout` or `error` (the request itself
failed). Entries are canonical lower-case hex (`0x401000`), so captures from different drivers
line up.

### Two decompile paths, labelled separately

| `path` | What runs | Why it exists |
| --- | --- | --- |
| `production` | One `query` `decompile` request per function, as the MCP tools and the export job send it. It decompiles on the program's own options (`DecompileOptions.grabFromProgram`). Hydra only. | This is what agents get. |
| `explicit` | `tools/golden/GoldenExport.java`, one script run for the whole program, with `DecompileOptions` set explicitly. Its argument `fixed` (default) sets the list in the script and reads nothing from the program; `program` also calls `grabFromProgram`. The header carries every option value. | The same source runs under Hydra's `script` command and under stock `analyzeHeadless`, so two engines are compared with one driver and identical options. |

The options change the output (calling conventions printed on the signature, `in_ECX` versus a
`this` parameter, constants in read-only memory folded or left as `DAT_` names). `production` and
`explicit` in `program` mode use the same options and produce the same C; `explicit` in the default
`fixed` mode reads nothing from the program, so it loses the calling conventions (`in_ECX` locals instead of
`this`) and differs from both. Never diff captures of different options for a gate: `diff` only warns about them.

## Running it

The C text comes from `tools/golden/GoldenExport.java`, run in the engine to be recorded, stock Ghidra included. The script writes
one JSONL file with the C text inline, and `cargo xtask golden capture` turns that file into a capture directory. Give it the install the
script ran in (`--engine`), so that the header names the engine and the hashes of its decompiler. No command drives the production path.

```text
rem A COPY of the analysed project, proven identical, source proven untouched:
cargo xtask golden project-copy <project> <copy>

rem In the engine, on the copy: GoldenExport.java <out.jsonl> [timeout seconds] [entries file or -] [fixed or program]
cargo xtask golden capture <out.jsonl> <new capture> --engine <install> --label <name>

cargo xtask golden diff <baseline capture> <new capture> --profile corpus --report report.json
cargo xtask golden timing <capture>
```

Always capture from a **copy** of the project: open the original
with an older engine only, never with the one under test, and check with `treehash` that it did
not change.

Both captures of a comparison must cover the same functions; `diff` warns when they do not.

### Reading a diff

Every function present in either capture lands in exactly one class:

| Class | Meaning |
| --- | --- |
| `identical` | Same C text (`c_sha256`). |
| `identical_after_normalisation` | Different text, same after the normaliser below. |
| `changed` | Different after normalisation. The report keeps a bounded list with a unified diff. |
| `failed_only_in_B` | Decompiled in A, not in B. The regression that matters most. |
| `failed_only_in_A` | The opposite (a fix). |
| `failed_in_both` | Decompiled in neither. |
| `missing_in_B` / `missing_in_A` | The function set differs (analysis changed, or a different sample). |

### The normaliser

`identical_after_normalisation` is a passing class, so the normaliser must never hide a real
change. Every rule is a formatting rule or an alpha-renaming:

- **whitespace**: line endings, trailing blanks, runs of blank lines, leading and trailing blank lines.
- **standard** (the default) adds: standalone comment lines and blocks (banners) are dropped,
  except `/* WARNING ... */`, which are kept with their `0x...` addresses masked; temporaries
  (`iVar3`, `pcVar2`, any `...Var<n>`) and stack names (`local_10`, `uStack_8`,
  `in_stack_ffffffc8`, `local_res4`) are renumbered by first appearance, per family, outside
  string and character literals.

It does not touch: `DAT_`, `FUN_`, `LAB_`, `PTR_` names and every other address, types, casts,
operators, statement order, parameter names (`param_1`), function names, end-of-line comments,
or the text of a WARNING (so "could not recover jumptable" appearing is a change). Use
`--level whitespace` for a stricter pass, `--level raw` for none.

### The gate

`diff` exits 0 when the gate passes, 1 when it fails (2 on usage errors). Defaults:

| Profile | `failed_only_in_B` | identical or normalised, of the functions that decompiled in A |
| --- | --- | --- |
| `corpus` (default) | 0 | at least 98% |
| `fixtures` | 0 | 100% |

`--min-match-pct` and `--max-failed-only-in-b` override them. A different program SHA-256 or
decompile path between the two captures fails the gate (`--allow-mismatch` makes it a warning).
The thresholds are a starting proposal: when you tune them after a real merge gate, write down why.

## Tiers

1. **Public fixtures, anywhere.** The MSVC fixtures (`tests/fixtures`, see
   [verification-fixtures.md](verification-fixtures.md)) are built reproducibly (`/Brepro`) from
   source in this repository, so their captures contain nothing proprietary. Gate with `--profile fixtures`.
2. **A real game, local only.** A large analysed project (KotOR 1, about 9,000 functions) catches
   what small fixtures cannot: the corpus gate. Its captures hold C text derived from a binary
   you do not own the rights to publish, so they stay on the machine, outside any repository.
   Do not commit them, attach them to an issue or paste excerpts of
   them into a pull request; share counts and hashes. `diff --no-text` writes a report with no C.

CI runs only the harness tests (the normaliser, diff and gate on invented captures).

## Timing

Each row's `ms` is wall time. On the production path it includes the request round trip
(`engine_ms` is the time inside the engine); on the explicit path it is the decompile call alone.
`cargo xtask golden timing <capture>` prints min, median, p95 and max per size bucket (1-byte, small 2-64
bytes, medium 65-512, large over 512). A decompile time is a function of the function's size:
quote it per bucket, not as one number.

## Files

- `rust/crates/hy-golden`: the normaliser, diff, gate and timing, with their tests; `cargo xtask golden` runs them.
- `tools/golden/GoldenExport.java`: the explicit-options driver (plain GhidraScript, runs under
  stock `analyzeHeadless` and under Hydra's `script`).
