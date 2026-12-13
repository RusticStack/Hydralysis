use hy_facts::{ChangeEntry, ChangeKind, ChangeLog, EngineSource, NameSource};
use serde_json::json;

const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn change(origin: EngineSource) -> ChangeEntry {
    ChangeEntry {
        seq: 0,
        id: String::new(),
        sha256: SHA.into(),
        origin,
        kind: ChangeKind::Rename,
        rva: Some(0x142a0),
        before: Some("FUN_004142a0".into()),
        after: Some("CServerExoApp::Update".into()),
        name_source: Some(NameSource::UserLabel),
        payload: json!({}),
        author: json!({"client": "test"}),
        ts: String::new(),
    }
}

#[test]
fn changes_are_sequenced_and_replayed_after_a_cursor() {
    let dir = tempfile::tempdir().unwrap();
    let log = ChangeLog::open(dir.path().join("changelog.log"));
    let mut first = change(EngineSource::Hydra);
    let mut second = change(EngineSource::Ida);
    log.append(&mut first).unwrap();
    log.append(&mut second).unwrap();
    assert_eq!((first.seq, second.seq), (1, 2));
    assert!(!first.id.is_empty());
    let entries = log.entries_after(1).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].origin, EngineSource::Ida);
    assert_eq!(entries[0].after.as_deref(), Some("CServerExoApp::Update"));
}

#[test]
fn a_torn_tail_is_repaired_before_the_next_append() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("changelog.log");
    let log = ChangeLog::open(&path);
    let mut first = change(EngineSource::Hydra);
    log.append(&mut first).unwrap();
    let mut bytes = std::fs::read(&path).unwrap();
    bytes.extend_from_slice(b"abc123 not-a-full-line");
    std::fs::write(&path, bytes).unwrap();
    let mut second = change(EngineSource::Ida);
    log.append(&mut second).unwrap();
    assert_eq!(second.seq, 2);
    assert_eq!(log.entries().unwrap().len(), 2);
}

#[test]
fn a_preallocated_sequence_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let log = ChangeLog::open(dir.path().join("changelog.log"));
    let mut bad = change(EngineSource::Hydra);
    bad.seq = 7;
    assert!(log.append(&mut bad).is_err());
}
