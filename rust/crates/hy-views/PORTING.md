# hy-views: deliberate differences from the Python

> The Python originals this file maps were removed with the Python product (lane `r/h8-nopy`); b8dd152 is the last tree that has them. Kept as the port's history.

The test map and the quirks that are kept are in `TESTMAP.md`. This page lists what differs on purpose.

## The store a mutation holds (`store::OpenStore`, `hy_store::storelog::Held`)

Python's `edit`, `revert` and `add_proposals` load the whole store, clean every record and compare two trees to find the log row.
The Rust ones hold one parsed store per path between mutations and build the row from what they changed. What differs:

* **Nothing on disk.** The row is the one `storelog.diff` gives, byte for byte, including its surprises: a revert of a record in
  the middle is `lists.edits {drop: <all>, push: <kept>}`, a revert of the oldest records is a shift, and only a revert of every
  record is `set.edits: []`. `tests/held_store.rs` compares each row with `diff` over the same two stores, and
  `tests/py_workcopy.rs` compares results and stores with the Python.
* **Time and memory.** See `PORT-STATUS.md`.
* **What is not held.** A store with no snapshot yet, an older format, `HYDRALYSIS_STORE_LOG=0`, a record or field that cleaning
  would change, a store with no records (it may follow the head, which depends on the target), or files replaced while the lock
  was held: these go through `load_store` and `save_store`, with the same result on disk as before.
* **A concurrent reader in the same process** during a mutation finds no cached store and reads the files, so it sees the last
  durable state, as it does in Python.
* **Keeping a store parsed costs its tree.** It stays in `storelog`'s cache (at most `CACHE_ENTRIES` stores) until the files change
  or the cache is cleared; Python's `_LOADED` keeps the text. A read does not add a store to the cache: only a mutation does.

`edit` does not consume the caller's `options` (see `TESTMAP.md`); `query.py` and `overlayjobs.py` do not read them afterwards.

## Flushes

- `queue::write_done` takes one flush for `done/<csid>.json`, where Python's takes one write-through replace and one fsync, and Rust took two. Its `CURRENT.log`
  line is forced first, so `publish::reconcile` rebuilds a lost result from the manifest (`test_a_power_cut_that_loses_the_result_and_the_job_state_loses_nothing`).
  `declined/` stays fully forced: nothing can rebuild it, and its caller may have acted on the refusal.
- `publish.leader.json` is not forced: it is a label and the OS lock is the truth.
- A `.bak` is not forced anywhere. `atomic_write_point(sync=false)` said so (H16) but the replace flushed it all the same, which was 30 to 43 of the 235 flushes of a burst of eight on E:.
