# Hydralysis language inventory

Counted from `git ls-files` on `main` after the xtask tool ports merged (tracked files only; generated build output excluded). Line counts count newline-terminated lines plus a final unterminated line.

## Programming languages

| Language | Files | Lines | Where |
|---|---:|---:|---|
| Rust | 414 | 162,192 | `rust/`: 107,196 lines; `native/` product and vendored Rust: 54,996 lines |
| Python | 56 | 19,872 | test harness: 44 files/15,560 lines; test fixtures: 7 files/2,221 lines; development tools: 3 files/1,772 lines; benchmark: 1 file/177 lines; generated Python binding: 1 file/142 lines |
| Java | 3 | 3,006 | engine scripts: 2 files/2,801 lines; development oracle: 1 file/205 lines |
| C | 19 | 1,719 | test fixtures |
| C/C++ header | 2 | 113 | test fixtures |
| C++ | 1 | 82 | test fixtures |

## Python inventory

| Area | Files | Lines | Notes |
|---|---:|---:|---|
| tests | 44 | 15,560 | unittest harness, fake engine/runtime, orchestration and assertions |
| test fixtures | 7 | 2,221 | fixture builders and expected-output generators |
| development tools | 3 | 1,772 | golden/soak utilities |
| benchmark | 1 | 177 | Windows-only engine benchmark driver |
| generated Python binding | 1 | 142 | rust-anything PyO3 wrapper, generated rather than handwritten product code |
| **Total** | **56** | **19,872** | |

Progress since the first inventory: `tools/count_surfaces.py`, `.github/scripts/ci_engine.py`, `tools/run_tests.py` and `tools/bump_hydra.py` are replaced by `cargo xtask surfaces`, `ci-engine`, `run-tests` and `bump-hydra`. The CI workflows invoke those Rust implementations.

## Java inventory

| File | Lines | Role | Portability blocker |
|---|---:|---|---|
| `native/hydralysis-mcp/resources/scripts/RusticQuery.java` | 2,783 | Engine-side GhidraScript implementing contained analysis queries | Executes inside Ghidra/Hydra JVM and directly uses Ghidra Java APIs; a Rust replacement needs new engine protocol/native API coverage before behavior can move client-side. |
| `tools/golden/GoldenExport.java` | 205 | Golden harness export GhidraScript | Runs inside stock Ghidra/Hydra for byte-comparable decompiler output; moving it out of Java changes the oracle boundary. |
| `native/hydralysis-mcp/resources/scripts/RusticSetup.java` | 18 | Fallback project-creation GhidraScript | Small, but same JVM constraint; modern engines already have a native `create_project` command fallback path. |

## Non-programming tracked formats

| Format/language | Files | Lines |
|---|---:|---:|
| JSON | 146 | 3,220,207 |
| Text | 10 | 38,205 |
| Ghidra binary | 2 | 6,238 |
| Markdown | 57 | 6,064 |
| Lockfile | 1 | 1,256 |
| TOML | 33 | 1,117 |
| No extension | 13 | 702 |
| JSONL | 3 | 378 |
| Windows executable | 2 | 303 |
| YAML | 2 | 265 |
| Ghidra cspec | 1 | 245 |
| PRP | 4 | 34 |
| Data | 6 | 26 |
| Backup/data | 6 | 20 |
| Ghidra project | 2 | 0 |

## Migration assessment

- The production host and most product logic are already Rust. Python is concentrated in the test harness (about 15.6k lines), not the shipped executable. Porting it means rewriting the test orchestration itself while preserving Windows-only end-to-end coverage.

- Java is small in file count but architecturally load-bearing: `RusticQuery.java` runs inside the Hydra/Ghidra JVM. Deleting Java literally is not just translation work; it requires engine protocol capabilities or engine-side Rust embedding that do not exist in this repository today.

- The two open GitHub issues (#8 IDA backend, #9 IDA/Hydra fact consistency) are large product features. This VM currently has neither `idat` nor the Python `idapro`/`ida_domain` modules, so real acceptance testing is externally blocked unless an IDA-equipped Windows analysis host or credentials/image is provided.
