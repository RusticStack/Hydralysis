# Python's answers for the cargo parity tests

Each `<name>.json` here is the Python implementation's answer to the inputs of one in-process parity test: the test that used to
call a Python function and its Rust port side by side through the extension `hydralysis._native`. The cargo tests
`python_parity_*.rs` (in the crate that owns the function) read the inputs and Python's answer from the file and assert that the
Rust code gives the same answer. Where the executable deliberately answers otherwise, the test names the entry of
[DECISIONS.md](DECISIONS.md) that allows it.

The Python implementation (`src/hydralysis`), the extension and the recorders are no longer in this tree. They were deleted after
these files were written. The last commit that has them is **b8dd152**.

## How the files were made

`tools/record_python_parity.py` ran each recorder `tools/python_parity/<name>.py`. A recorder ran the Python implementation only
(`HYDRALYSIS_IMPL=python`), with an isolated `HYDRALYSIS_ROOT` and `HYDRALYSIS_CONFIG`, fixed seeds, no clock and no path of the
run in an answer, in a process started with `PYTHONHASHSEED=0`. Each file is written with key order kept, UTF-8, a one-space
indent, LF line ends and a final newline (`.gitattributes` keeps it LF), so two record runs give the same bytes.

## Recording again

Only needed when a Python answer itself has to change, which should not happen now that the Python implementation is history.
Re-recording needs that history:

```
git worktree add E:\Projects\Hydra\wt\pyref b8dd152
cd E:\Projects\Hydra\wt\pyref
python tools/build_native.py --offline          # the extension the recorders import
python tools/record_python_parity.py            # every fixture
python tools/record_python_parity.py --only NAME   # one fixture (repeatable)
```

Then copy the changed `rust/tests-data/python-parity/*.json` from that worktree into this folder, run the cargo tests that read
them, and remove the worktree (`git worktree remove`). `--check` (record into a scratch folder and compare byte for byte) is a
tool of that tree only; it is no longer part of any gate here.

`trace_keys.json` has no cargo test: the Rust `annotate` it was compared with lived in the deleted extension and no path of
`hydralysis.exe` calls it. It stays as Python's reference for a future port.
