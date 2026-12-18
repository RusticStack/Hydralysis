<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/logo-dark.svg">
    <img src=".github/assets/logo-light.svg" width="560" alt="Hydralysis logo: the word HYDRALYSIS in green block letters with box-drawing shadows, as a terminal banner">
  </picture>
</p>

<h1 align="center">Hydralysis</h1>

<p align="center"><b>Reverse engineering for AI agents, on programs you own.</b><br>
One Windows executable: an MCP server and a command line over the same 22 tools, with one warm decompiler shared by all your agents.</p>

<p align="center">
  <a href="#quick-start"><img src="https://img.shields.io/badge/Quick_start-build_%26_connect-15803D?style=for-the-badge" height="40" alt="Quick start: build and connect"></a>
  <a href="https://www.hydrare.dev"><img src="https://img.shields.io/badge/Website-docs_%26_showcase-1F6A3C?style=for-the-badge" height="40" alt="Website: docs and showcase"></a>
  <a href="https://github.com/RusticStack/hydra-engine"><img src="https://img.shields.io/badge/Runs_on-Hydra_Engine-15803D?style=for-the-badge&labelColor=0B0D0D" height="40" alt="Runs on Hydra Engine"></a>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-2A2A30?style=flat-square" alt="MIT license"></a>
  <img src="https://img.shields.io/badge/Windows-x64-2A2A30?style=flat-square" alt="Windows x64">
  <img src="https://img.shields.io/badge/Rust-single_executable-2A2A30?style=flat-square" alt="Rust, a single executable">
  <img src="https://img.shields.io/badge/MCP-22_tools-2A2A30?style=flat-square" alt="MCP server with 22 tools">
  <img src="https://img.shields.io/badge/JDK-25_for_the_engine-2A2A30?style=flat-square" alt="JDK 25, for the engine">
</p>

<p align="center">
  <img src="https://raw.githubusercontent.com/RusticStack/hydra-engine/main/.github/assets/how-it-works.gif" width="900" alt="Animated: several agent harnesses, each through the Hydralysis MCP server, send requests into one Hydra Engine daemon, which works on programs in several projects at the same time.">
</p>

<p align="center"><sub>Illustrative, not a recorded session.</sub></p>

Give Hydralysis an executable and your agent can ask about it: what it imports, who calls a function, what the function does in C, what it did when it ran. Programs are analysed once. After that the decompiler stays open, and Claude Code, Codex, your scripts and your terminal all use the same one.

## What it does

- **Answers from the file at once.** Identity, imports, strings, disassembly, callers, references and byte signatures come straight from the PE, with no project and no engine running.
- **Decompiles on a warm engine.** A native decompile takes about 1 to 45 ms by function size. Functions, references and types are often answered from the saved analysis without starting Java.
- **Analyses once.** `prepare` imports and analyses a program as a background job, or adopts a project you already analysed, in place and without copying it. The same build is never imported twice.
- **Follows values and calls.** Trace where a value comes from through memory and calls, find virtual call sites, list who writes a field, and match functions between two builds.
- **Keeps corrections safe.** Names, types, prototypes and comments need a source, go into a working copy and can be reverted. Your analysed project is never written. Each agent edits in its own view, and an edit based on old state is rebased or refused.
- **Checks before it hooks.** Find a hook site by signature, then verify its bytes against the exact build. The runtime tools attach to your own process to read memory, probe functions and record traces you can query afterwards.
- **Remembers with sources.** A finding is stored only with the evidence that proves it, and stays readable across sessions and builds.
- **Built for agents.** The tool list is small (about 14 KB), answers are bounded and say when there is more, and a refusal names the call to make instead.

IDA Pro is not needed. If you have IDA Pro 9 installed, Hydralysis finds it and the `ida` tool can ask it too: decompile the same function with both, or list where the two disagree. Names you give with `ghidra_query` in Hydralysis are carried into the IDA database.

## Quick start

You need Windows x64. A JDK 25 is found or installed for you.

**1. Download** `hydralysis.exe` from the [latest release](https://github.com/RusticStack/Hydralysis/releases/latest). It is a single file: put it in a folder on your `PATH`. To build it yourself, see [Development](#development).

**2. Install the engine.**

```sh
hydralysis backend install
hydralysis job <setup-id>
```

`backend install` installs the pinned Hydra release (**12.3-hydra.8**: the engine and its client), about 380 MB, and checks its SHA-256. It needs no administrator rights and writes only to Hydralysis's data folder, `%LOCALAPPDATA%\Hydralysis`. Set `HYDRALYSIS_ROOT` to use another drive; an import is refused when the drive is nearly full.

**3. Connect your agent.** For Claude Code:

```sh
claude mcp add hydralysis -s user -- C:/path/to/hydralysis.exe mcp
```

For any other MCP client:

```json
{ "mcpServers": { "hydralysis": { "command": "C:/path/to/hydralysis.exe", "args": ["mcp"] } } }
```

Then ask: *"Prepare C:/games/MyGame/MyGame.exe and tell me what it does at startup."* More about clients, scripts and settings: [docs/clients.md](docs/clients.md). The [`skills/`](skills) folder has guides your agent can load for each kind of task.

## A first session

The same tools work from a terminal. This is the test program [`diff_fixture.c`](tests/fixtures/diff_fixture.c), built without symbols:

```text
> hydralysis inspect --exe sample.exe va:0x140001090
rva:0x00001090: mov eax, 0x64
rva:0x00001095: cmp ecx, eax
rva:0x00001097: cmovg ecx, eax
rva:0x0000109a: mov eax, ecx
rva:0x0000109c: ret
...
1 byte candidate(s) -> 0x1090; instruction boundaries unverified; limit 12
rva:0x1319 E8 call candidate -> rva:0x1090
```

Analyse it once, then ask for C:

```text
> hydralysis prepare --exe sample.exe --target sample
> hydralysis job <prepare-id>
> hydralysis ghidra-query --target sample 0x140001090
```

The answer is JSON. Its `c` field holds the decompiled function:

```c
int FUN_140001090(int param_1)

{
  if (100 < param_1) {
    param_1 = 100;
  }
  return param_1;
}
```

Analysing this 142 KB program took 46 seconds on the development PC; a large game can take hours, once. The first question then took 0.7 seconds and later ones 17 to 40 ms inside Hydralysis. Already have an analysed Ghidra project? Use it where it is:

```sh
hydralysis prepare --adopt C:/re/MyGame --exe C:/games/MyGame/MyGame.exe --target mygame
```

## Tools

| Tools | Use them to |
| --- | --- |
| `fingerprint`, `imports`, `strings` | See what a file is, which build, and what it uses |
| `inspect`, `function`, `disasm`, `bytes` | Read one function or address without an engine |
| `callers`, `callees`, `xrefs` | Find direct calls and references |
| `sigscan`, `prologue` | Find a hook site and verify its bytes |
| `prepare`, `job`, `backend` | Analyse or adopt a program, follow jobs, manage the engine |
| `ghidra_query` | Decompile, trace values, read types, correct names and types, compare builds, export |
| `ghidra_run` | Run your own Ghidra script; its changes are rolled back |
| `runtime`, `trace` | Watch your own process live, then query what it did |
| `evidence_add`, `evidence_list` | Record a finding with its source and read it back |
| `ida` | Ask the IDA Pro 9 you have installed (optional) |

Every tool is also callable from scripts: `hydralysis call <tool> --args '<json>'` prints one JSON reply. `hydralysis --help` lists the commands.

## How it works

```text
 Claude Code ─┐
 Codex ───────┤ MCP ┌────────────┐         ┌───────────────────┐
 any client ──┼────▶│ hydralysis │────────▶│ Hydra Engine      │
 scripts ─────┤     │ (Rust)     │         │ one shared daemon │
 terminal ────┘ CLI └─────┬──────┘         └───────────────────┘
                          │
                          └─▶ PE files, saved analysis, evidence, live processes
```

[Hydra Engine](https://github.com/RusticStack/hydra-engine) is a headless fork of Ghidra (12.3 DEV). It does the import, the analysis and the decompiling; Hydralysis adds the tools, the safety checks, the views and the runtime side. Each client starts its own `hydralysis` process, and they share one engine, which stops by itself after two idle hours by default.

It uses no stock Ghidra and needs none: a `GHIDRA_INSTALL_DIR` variable is ignored.

## Limits

- **Windows x64 only.** It reads x86 and x64 PE files (`.exe`, `.dll`, `.sys`).
- **There is no GUI.** Projects the engine writes cannot be opened by Ghidra 12.2 or 12.1.4; the projects you adopt are not changed.
- **Packed programs must be unpacked first.** Hydralysis detects common wrappers and stops; it does not unpack or launch the program for you.
- **Writing to live memory is off by default.** You allow it per build and address range ([policy](docs/runtime-memory-policy.md)).
- **Several agents at once** means what was measured: one engine, tested with up to 4 clients at the same time. Writes are serialized, and no corruption was seen in the tests listed in [the CI notes](docs/ci.md).

The full list, with the reasons, is in [the reference](docs/reference.md#limits).

## Documentation

| | |
| --- | --- |
| [Reference](docs/reference.md) | Setup, queries, edits, views, runtime and limits in detail |
| [Clients and scripts](docs/clients.md) | Registering the server, using the CLI and JSON calls |
| [Trace profiles](docs/trace-profiles.md) | Describing what to record for a program |
| [Exports](docs/exports.md), [type corpus](docs/type-corpus.md), [type archives](docs/type-archives.md), [address maps](docs/address-maps.md) | Bulk work in and out |
| [Comparing builds](docs/crossbuild-transfer.md) | Moving names and hooks to a new build |
| [Versioning](docs/versioning.md), [changelog](CHANGELOG.md) | Engine pins, upgrades and backups, what changed |

## Development

Building needs [Rust](https://rustup.rs) with the Visual C++ build tools. `rust-toolchain.toml` selects the compiler, and `rustup` installs it.

```sh
cargo xtask dist                        # the release executable, in target/dist
cargo xtask dev --fixtures              # the build the tests drive, plus the test programs
cargo nextest run --workspace           # needs cargo-nextest
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
```

| Folder | Holds |
| --- | --- |
| `rust/crates/hydralysis-mcp` | The executable: CLI, MCP server, tool catalog |
| `rust/crates/hy-*`, `xtask` | The libraries, the injected agent, the build tasks |
| `rust/vendor` | Code taken from Hydra Engine: its client and file-format readers |
| `tests`, `rust/tests-data` | Test programs and recorded answers |
| `skills`, `docs` | Guides for agents and for people |

What CI runs, and how to run the tests that need the real engine, is in [docs/ci.md](docs/ci.md).

Built something with it? Add it to the [showcase](https://github.com/RusticStack/hydra-re-showcase).

## Credits and license

Hydralysis is [MIT](LICENSE) licensed. Its engine, Hydra Engine, is a fork of NSA's [Ghidra](https://github.com/NationalSecurityAgency/ghidra) under Apache-2.0; neither project is affiliated with or endorsed by the NSA or the Ghidra project. All third-party code is listed in [THIRD_PARTY.md](THIRD_PARTY.md).

Use it only on software you own or are allowed to analyse.
