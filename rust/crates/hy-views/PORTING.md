# hy-views: deliberate differences from the Python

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
