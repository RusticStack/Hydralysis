# hy-query: deliberate differences from the Python

> The Python originals this file maps were removed with the Python product (lane `r/h8-nopy`); b8dd152 is the last tree that has them. Kept as the port's history.

Only what differs on purpose is listed here; everything else in this crate answers as the Python does (`TESTMAP.md`).

## `crossbuild.match`: a non-text rva key goes to Python

`crossbuild_match_rs` reads the rows from the Python dicts, with no JSON at the boundary. The old route ran `json.dumps` on both builds
first, and `json.dumps` turns a non-text key into text (`4096` becomes `"4096"`). The Rust route now declines such a row table and returns
`None`, so `crossbuild.match` runs the Python implementation, which keeps the key as it was given.

Why: going through JSON cost 3.02 s CPU against 1.73 s on `benchmarks/crossbuild_match.py` and returned a different key type from the
Python for such a table. Rows the extractor writes always have text keys, so only a hand-made table reaches the fallback.
