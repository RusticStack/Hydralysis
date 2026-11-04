//! The store a mutation holds in place (`store::OpenStore`): its log row must be the one `storelog::diff` gives for the same
//! change, byte for byte, because the Python reader and writer share the files; and what is cached must be what is on disk.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use hy_core::appendlog;
use hy_store::storelog;
use hy_views::layout::Settings;
use hy_views::revisions::{self, MAX_JOURNAL};
use hy_views::store::{self, Target};
use hy_views::{gens, workcopy};
use serde_json::{Map, Value, json};

mod common;
use common::{Fake, L, id, rec, target};

/// The tests drop the process's store cache, which is one per process.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn settings(root: &Path) -> Settings {
    json!({"root": root.to_str().unwrap()}).as_object().unwrap().clone()
}

fn selected() -> Target {
    store::with_view(&target(), "shared").unwrap()
}

fn fake() -> Fake {
    Fake { live: HashMap::new(), no_effects: false, lineage: json!({"id": L}), resolved: selected(), mode: "" }
}

/// A view with COUNT records and a journal of JOURNAL entries.
fn world(base: &Path, count: usize, journal: usize) -> (Settings, PathBuf) {
    let root = base.join("root");
    std::fs::create_dir_all(&root).unwrap();
    let s = settings(&root);
    let line = json!({"gen": 0, "reason": "origin", "gpr": base.join("g0").join("p.gpr").display().to_string()});
    gens::append_current(&s, L, line.as_object().unwrap(), false).unwrap();
    let mut st = store::load_store(&s, &selected()).unwrap();
    let records: Vec<Value> = (1..=count).map(rec).collect();
    let entries: Vec<Value> = (0..journal).map(|i| revisions::journal_entry(i as i64 + 1, "edit", &["a".to_string()], None, 1.5)).collect();
    st.insert("edits".into(), json!(records));
    st.insert("revision".into(), json!(count.max(journal)));
    st.insert("journal".into(), json!(entries));
    st.insert("base".into(), json!({"lineage": L, "generation": 3}));
    store::save_store(&s, &selected(), &st).unwrap();
    let path = store::store_path(&s, &selected()).unwrap();
    (s, path)
}

/// The store as the files hold it, whatever this process has cached.
fn on_disk(path: &Path) -> Value {
    let snapshot = store::store_record(path).unwrap();
    let mut record = storelog::read(path, snapshot, None).unwrap().unwrap();
    let map = record.as_object_mut().unwrap();
    map.retain(|field, _| field != "log_anchor" && field != "log_prev");
    record
}

/// The `set` and `lists` of the last row of the log, in the order they were written.
fn last_body(path: &Path) -> Map<String, Value> {
    let scan = appendlog::scan_file(&storelog::log_path(path), 0, true).unwrap();
    let mut row = scan.records.last().unwrap().as_object().unwrap().clone();
    row.retain(|field, _| field != "a" && field != "n" && field != "prev");
    row
}

/// Run OP, then check the row against `diff` and the cached store against the files.
fn check(path: &Path, s: &Settings, what: &str, op: impl FnOnce() -> Value) -> Value {
    let before = on_disk(path);
    let out = op();
    assert!(out.get("raised").is_none(), "{what}: {out}");
    let after = on_disk(path);
    let expected = storelog::diff(&before, &after);
    assert_eq!(Value::Object(last_body(path)).to_string(), Value::Object(expected).to_string(), "{what}: the row");
    assert!(storelog::read_clean(path, |_| Some(())).is_some(), "{what}: the store stays held clean");
    let cached = store::load_store(s, &selected()).unwrap();
    storelog::clear_cache();
    let read = store::load_store(s, &selected()).unwrap();
    assert_eq!(Value::Object(cached).to_string(), Value::Object(read).to_string(), "{what}: cached against read");
    out
}

fn revision(s: &Settings) -> i64 {
    store::load_store(s, &selected()).unwrap()["revision"].as_i64().unwrap()
}

fn edit_options(name: &str, expect: i64) -> Value {
    json!({"kind": "rename", "source": "t", "name": name, "expect_revision": expect})
}

fn proposal(number: usize) -> Value {
    json!({"id": format!("{:032x}", 0xa000 + number), "address": format!("0x{:x}", 0x9000 + number * 16),
           "options": {"kind": "rename", "source": "t", "name": format!("p{number}")}, "source_by": "them"})
}

#[test]
fn edit_writes_the_row_diff_gives() {
    let _serial = SERIAL.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let base = tempfile::tempdir().unwrap();
    let (s, path) = world(base.path(), 4, 4);
    let host = fake();
    for number in 0..3 {
        let expect = revision(&s);
        // A warm hold, then (after the check drops the cache) a cold one, each row checked.
        check(&path, &s, "edit", || {
            workcopy::edit(&host, &s, &selected(), &format!("0x{:x}", 0x9000 + number), edit_options("fresh", expect), 30).unwrap()
        });
        // Warm: the edit before this one leaves the store held, with the check's own read dropped.
        let expect = revision(&s);
        workcopy::edit(&host, &s, &selected(), &format!("0x{:x}", 0xa000 + number), edit_options("once", expect), 30).unwrap();
        let expect = expect + 1;
        check(&path, &s, "edit warm", || {
            workcopy::edit(&host, &s, &selected(), &format!("0x{:x}", 0xb000 + number), edit_options("twice", expect), 30).unwrap()
        });
    }
}

#[test]
fn a_full_journal_shifts() {
    let _serial = SERIAL.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let base = tempfile::tempdir().unwrap();
    let (s, path) = world(base.path(), 2, MAX_JOURNAL);
    let host = fake();
    let expect = revision(&s);
    check(&path, &s, "edit on a full journal", || {
        workcopy::edit(&host, &s, &selected(), "0x9000", edit_options("fresh", expect), 30).unwrap()
    });
    let records: Vec<Value> = (0..3).map(proposal).collect();
    let expect = revision(&s);
    check(&path, &s, "proposals on a full journal", || {
        workcopy::add_proposals(&host, &s, &selected(), &records, Some(expect), 30, &json!({"bundle": "b"})).unwrap()
    });
    let expect = revision(&s);
    let ids = vec![id(1)];
    check(&path, &s, "revert on a full journal", || workcopy::revert(&host, &s, &selected(), &ids, Some(expect), false).unwrap());
}

#[test]
fn proposals_write_the_row_diff_gives() {
    let _serial = SERIAL.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let base = tempfile::tempdir().unwrap();
    let (s, path) = world(base.path(), 3, 3);
    let host = fake();
    let records: Vec<Value> = (0..5).map(proposal).collect();
    let expect = revision(&s);
    let out = check(&path, &s, "proposals", || {
        workcopy::add_proposals(&host, &s, &selected(), &records, Some(expect), 30, &json!({"bundle": "b"})).unwrap()
    });
    assert_eq!(out["revision"], json!(expect + 5));
}

#[test]
fn no_proposals_write_nothing() {
    let _serial = SERIAL.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let base = tempfile::tempdir().unwrap();
    let (s, path) = world(base.path(), 3, 3);
    let before = std::fs::read(storelog::log_path(&path)).ok();
    let expect = revision(&s);
    let out = workcopy::add_proposals(&fake(), &s, &selected(), &[], Some(expect), 30, &json!({"bundle": "b"})).unwrap();
    assert_eq!(out["revision"], json!(expect));
    assert_eq!(std::fs::read(storelog::log_path(&path)).ok(), before);
}

#[test]
fn revert_writes_the_row_diff_gives() {
    let _serial = SERIAL.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let base = tempfile::tempdir().unwrap();
    let (s, path) = world(base.path(), 6, 6);
    let host = fake();
    for (what, ids) in
        [("the oldest", vec![id(1)]), ("the middle", vec![id(4)]), ("the oldest two", vec![id(2), id(3)]), ("the rest", vec![id(5), id(6)])]
    {
        let expect = revision(&s);
        check(&path, &s, what, || workcopy::revert(&host, &s, &selected(), &ids, Some(expect), false).unwrap());
    }
    assert!(store::load_store(&s, &selected()).unwrap()["edits"].as_array().unwrap().is_empty());
}

#[test]
fn a_refused_mutation_leaves_the_store() {
    let _serial = SERIAL.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let base = tempfile::tempdir().unwrap();
    let (s, path) = world(base.path(), 3, 3);
    let host = fake();
    let expect = revision(&s);
    workcopy::revert(&host, &s, &selected(), &[id(1)], Some(expect), false).unwrap();
    let held = on_disk(&path);
    let refused = workcopy::revert(&host, &s, &selected(), &["f".repeat(32)], Some(expect + 1), false).unwrap_err();
    assert!(refused.to_string().contains("no overlay record"), "{refused}");
    assert_eq!(on_disk(&path), held);
    assert!(storelog::read_clean(&path, |_| Some(())).is_some(), "a refusal gives the store back");
}

#[test]
fn files_replaced_while_held_go_through_the_writer() {
    let _serial = SERIAL.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let base = tempfile::tempdir().unwrap();
    let (s, path) = world(base.path(), 3, 3);
    let target = selected();
    let open = store::open_store(&s, &target).unwrap();
    // Another writer in this process, under the same lock (a seam of the engine step).
    let mut other = store::load_store(&s, &target).unwrap();
    other.insert("stale".into(), json!("moved"));
    store::save_store(&s, &target, &other).unwrap();
    let mut set = Map::new();
    set.insert("revision".into(), json!(99));
    let mut body = Map::new();
    body.insert("set".into(), Value::Object(set));
    open.commit(&s, &target, body).unwrap();
    // The caller's store wins, as it does in Python: `stale` goes back to what the mutation loaded.
    let read = on_disk(&path);
    assert_eq!(read["revision"], json!(99));
    assert_eq!(read["stale"], Value::Null);
}

#[test]
fn a_record_cleaning_would_change_is_not_held() {
    let _serial = SERIAL.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let base = tempfile::tempdir().unwrap();
    let (s, path) = world(base.path(), 2, 2);
    // A store written by something else, with a field `load_store` drops.
    let mut extra = on_disk(&path);
    extra["unknown_field"] = json!(1);
    storelog::save(&path, &extra, None, None).unwrap();
    storelog::clear_cache();
    let host = fake();
    let expect = revision(&s);
    let out = workcopy::edit(&host, &s, &selected(), "0x9000", edit_options("fresh", expect), 30).unwrap();
    assert_eq!(out["revision"], json!(expect + 1));
    let read = on_disk(&path);
    // The generic writer dropped it, with a row that sets it to null, as `diff` says.
    assert!(read.get("unknown_field").is_none_or(Value::is_null), "{read}");
    // A null field stays in the record, so the next row says so again: such a store keeps going through the writer.
    let expect = revision(&s);
    workcopy::edit(&host, &s, &selected(), "0x9010", edit_options("next", expect), 30).unwrap();
    assert_eq!(last_body(&path)["set"]["unknown_field"], Value::Null);
    assert_eq!(last_body(&path)["set"]["revision"], json!(expect + 1));
}
