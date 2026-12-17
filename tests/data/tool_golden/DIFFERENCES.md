# tool-golden: the Python server's baseline, and the differences that stay

`py-baseline.jsonl` holds the replies of the Python server on the released engine v12.3-hydra.6, pinned
(`HYDRALYSIS_GOLDEN_PINNED=1`), with the release client. Record the executable on the same engine, client and JDK, with the
data root on the same kind of drive, and compare:

    HYDRALYSIS_GOLDEN_PINNED=1 cargo xtask tool-golden record --out rust.jsonl --data <folder> \
        --engine <release>/install/ghidra_12.3_DEV --client <release>/client/hydra-client-12.3-hydra.6/ghidra_session.py
    cargo xtask tool-golden compare tests/data/tool_golden/py-baseline.jsonl rust.jsonl

`record` starts the `cargo xtask dev` build, or the one `HYDRALYSIS_MCP_BIN` names; `-- <command>` starts another server.
`cargo xtask tool-golden selfcheck` records twice and compares the two. These differences from the baseline are intended:

| Case | Python | Executable | Why it stays |
|---|---|---|---|
| `backend-inspect-runtime` | `ready: false`: the runtime backend is to be installed | `ready: true`, with the agent library's path and the Hydralysis version | The agent library belongs to the executable, so there is nothing to install. |
| `gq-function-va`, `gq-functions`, `gq-functions-contains`, `gq-xrefs-entry` | `engine: {mode: contained, program: p2:/cc_issues_pe.exe}` | `engine: {mode: static, program: null}` | The static read plane (`hy-static`) answers these reads from the saved project files with no JVM, and the `engine` block says where an answer came from. The baseline was recorded with that plane off. The rest of the four replies is identical. |
