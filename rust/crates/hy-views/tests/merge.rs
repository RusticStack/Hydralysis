//! What a merge writes into the destination: its records in the source's order, numbered after the last one there.

mod common;

use common::{L, rec, target};
use hy_views::layout::Settings;
use hy_views::revisions::{MAX_JOURNAL, journal_entry};
use hy_views::store::{Store, Target, load_store, save_store, with_view};
use hy_views::views;
use serde_json::{Value, json};

fn view(s: &Settings, name: &str, revision: i64, records: Vec<Value>, journal: Vec<Value>) -> Target {
    let selected = with_view(&target(), name).unwrap();
    let mut store = load_store(s, &selected).unwrap();
    for (field, value) in [
        ("revision", json!(revision)),
        ("edits", json!(records)),
        ("journal", json!(journal)),
        ("base", json!({"lineage": L, "generation": 3})),
    ] {
        store.insert(field.into(), value);
    }
    save_store(s, &selected, &store).unwrap();
    selected
}

/// Merge MORE records into a destination at REVISION whose records have the numbers SEQS and whose journal has ENTRIES entries.
fn merged(more: usize, revision: i64, seqs: &[i64], entries: i64, no_effects: bool) -> (Store, Store) {
    let d = tempfile::Builder::new().prefix("hm").tempdir().unwrap();
    let s = json!({"root": d.path().to_str().unwrap()}).as_object().unwrap().clone();
    let numbered = |n: usize, seq: i64| {
        let mut record = rec(n);
        record["seq"] = json!(seq);
        record
    };
    let source = view(&s, "one", more as i64, (1..=more).map(|n| numbered(5000 + n, n as i64)).collect(), Vec::new());
    let held = seqs.iter().enumerate().map(|(n, seq)| numbered(n + 1, *seq)).collect();
    let journal = (1..=entries).map(|n| journal_entry(n, "edit", &[], None, 1.0)).collect();
    let destination = view(&s, "two", revision, held, journal);
    let live = (1..=more).map(|n| (format!("{}|name", rec(5000 + n)["effects"][0]["subject"].as_str().unwrap()), json!("a"))).collect();
    let host = common::Fake { live, no_effects, lineage: json!({"id": L}), resolved: destination.clone(), mode: "" };
    let before = load_store(&s, &destination).unwrap();
    let options = json!({"kind": "merge", "from": "one", "expect_revision": revision});
    let out = views::merge(&host, &s, &source, &destination, options.as_object().unwrap(), 30).unwrap();
    assert_eq!((&out["merged"], &out["revision"]), (&json!(more), &json!(revision + more as i64)), "{out}");
    (before, load_store(&s, &destination).unwrap())
}

#[test]
fn merged_records_are_numbered_after_the_last_revision_and_the_last_record() {
    let numbers = |store: &Store, list: &str, field: &str| -> Vec<i64> {
        store[list].as_array().unwrap().iter().map(|r| r[field].as_i64().unwrap()).collect()
    };
    for (more, revision, seqs, entries) in [
        (3, 0, vec![], 0),
        (3, 2, vec![1, 2], 2),
        (3, 9, vec![1, 2], 2),  // the revision is ahead of the records
        (4, 2, vec![1, 20], 2), // a record is ahead of the revision
        (3, MAX_JOURNAL as i64 - 1, vec![1], MAX_JOURNAL as i64 - 1),
    ] {
        let (before, after) = merged(more, revision, &seqs, entries, false);
        // one record after another, as each would be numbered on its own
        let (mut at, mut all) = (revision, seqs.clone());
        let mut journal = before["journal"].as_array().unwrap().clone();
        for n in 1..=more {
            at += 1;
            all.push(at.max(all.iter().max().unwrap_or(&0) + 1));
            let merged = &after["edits"][seqs.len() + n - 1];
            assert_eq!(merged["merged_from"]["id"], rec(5000 + n)["id"]);
            assert_eq!(merged["effects"], rec(5000 + n)["effects"]);
            let subject = merged["effects"][0]["subject"].as_str().unwrap().to_string();
            journal = hy_views::revisions::append(&journal, journal_entry(at, "merge", &[subject], Some(&merged["by"]), 0.0));
        }
        assert_eq!(numbers(&after, "edits", "seq"), all);
        assert_eq!(after["edits"].as_array().unwrap()[..seqs.len()], before["edits"].as_array().unwrap()[..]);
        let written = after["journal"].as_array().unwrap();
        assert_eq!(written.len(), journal.len());
        for (written, expected) in written.iter().zip(&journal) {
            for field in ["revision", "op", "subjects", "by"] {
                assert_eq!(written[field], expected[field]);
            }
        }
        assert_eq!(after.keys().collect::<Vec<_>>(), before.keys().collect::<Vec<_>>());
    }
}

#[test]
fn a_merged_record_without_effects_says_so() {
    let (_, after) = merged(2, 1, &[1], 1, true);
    for record in &after["edits"].as_array().unwrap()[1..] {
        assert_eq!((&record["effects"], &record["before_unknown"]), (&Value::Null, &json!(true)));
    }
}
