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

#[test]
fn a_hydra_rename_is_applied_to_the_ida_side_once() {
    use hy_facts::{BuildFingerprint, FactStore, apply_change};

    let dir = tempfile::tempdir().unwrap();
    let fingerprint = BuildFingerprint { sha256: SHA.into(), pe_timestamp: 42, pe_size: 4096, image_base: 0x140000000, bits: 64 };
    let mut store = FactStore::open(&dir.path().join("facts.sqlite"), &fingerprint).unwrap();
    let log = ChangeLog::open(dir.path().join("changelog.log"));
    let mut entry = change(EngineSource::Hydra);
    log.append(&mut entry).unwrap();

    assert!(!apply_change(&mut store, &entry, EngineSource::Hydra).unwrap());
    assert!(apply_change(&mut store, &entry, EngineSource::Ida).unwrap());
    let names = store.names_at(0x142a0, EngineSource::Ida).unwrap();
    assert_eq!(names.len(), 1);
    assert_eq!(names[0].name, "CServerExoApp::Update");
    assert_eq!(names[0].name_source, NameSource::UserLabel);
}

#[test]
fn a_type_definition_change_is_applied_as_canonical_ir() {
    use hy_facts::{BuildFingerprint, FactStore, FieldDef, TypeDef, TypeKind, apply_change};

    let dir = tempfile::tempdir().unwrap();
    let fingerprint = BuildFingerprint { sha256: SHA.into(), pe_timestamp: 42, pe_size: 4096, image_base: 0x140000000, bits: 64 };
    let mut store = FactStore::open(&dir.path().join("facts.sqlite"), &fingerprint).unwrap();
    let mut entry = change(EngineSource::Ida);
    entry.kind = ChangeKind::TypeDef;
    entry.rva = None;
    entry.payload = serde_json::to_value(TypeDef {
        name: "Widget".into(),
        kind: TypeKind::Struct,
        size: 8,
        alignment: 4,
        fields: vec![FieldDef { offset: 4, size: 4, bit_offset: None, bit_width: None, field_type: "int".into(), name: "count".into() }],
        extra: json!({}),
    })
    .unwrap();
    assert!(apply_change(&mut store, &entry, EngineSource::Hydra).unwrap());
    let stored = store.type_named("Widget", EngineSource::Hydra).unwrap().unwrap();
    assert_eq!(stored.definition.fields[0].offset, 4);
}

#[test]
fn sync_cursors_advance_without_regressing() {
    use hy_facts::sync::{advance_cursor, read_cursor};

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sync.json");
    assert_eq!(read_cursor(&path, EngineSource::Ida).unwrap(), 0);
    advance_cursor(&path, EngineSource::Ida, 2).unwrap();
    advance_cursor(&path, EngineSource::Hydra, 1).unwrap();
    assert_eq!(read_cursor(&path, EngineSource::Ida).unwrap(), 2);
    assert_eq!(read_cursor(&path, EngineSource::Hydra).unwrap(), 1);
    assert!(advance_cursor(&path, EngineSource::Ida, 1).is_err());
    advance_cursor(&path, EngineSource::Ida, 2).unwrap();
}

fn framed(seq: u64) -> Vec<u8> {
    let mut entry = change(EngineSource::Ida);
    (entry.seq, entry.id, entry.ts) = (seq, format!("other-{seq}"), "t".into());
    hy_core::appendlog::frame(&serde_json::to_value(entry).unwrap())
}

/// The sequence an append gets, which must be one above everything the file then holds.
fn next(log: &ChangeLog) -> u64 {
    let expected = log.entries().unwrap().iter().map(|entry| entry.seq).max().unwrap_or(0) + 1;
    let mut entry = change(EngineSource::Hydra);
    log.append(&mut entry).unwrap();
    assert_eq!(entry.seq, expected);
    assert_eq!(log.entries().unwrap().last().unwrap(), &entry);
    expected
}

#[test]
fn a_sequence_follows_the_log_whatever_another_process_did_to_it() {
    use std::io::Write;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("changelog.log");
    let log = ChangeLog::open(&path);
    assert_eq!((next(&log), next(&log)), (1, 2));

    // Another process appends, not in the order of the sequences.
    let add = |bytes: &[u8]| std::fs::OpenOptions::new().append(true).open(&path).unwrap().write_all(bytes).unwrap();
    add(&framed(50));
    add(&framed(7));
    assert_eq!((next(&log), next(&log)), (51, 52));

    // A torn line is repaired before the append.
    add(b"deadbeef {\"seq\":90");
    assert_eq!(next(&log), 53);

    // The file is replaced: by a shorter one, by one that is as long but ends in another line, by none.
    std::fs::write(&path, framed(3)).unwrap();
    assert_eq!(next(&log), 4);
    let long = std::fs::read(&path).unwrap().len();
    let mut same = framed(8);
    same.extend(framed(9));
    let padding = long.checked_sub(same.len()).expect("the replaced lines are shorter");
    let mut entry = change(EngineSource::Ida);
    (entry.seq, entry.id, entry.ts) = (9, format!("other-9{}", "x".repeat(padding)), "t".into());
    same.truncate(framed(8).len());
    same.extend(hy_core::appendlog::frame(&serde_json::to_value(entry).unwrap()));
    assert_eq!(same.len(), long);
    std::fs::write(&path, same).unwrap();
    assert_eq!(next(&log), 10);
    std::fs::remove_file(&path).unwrap();
    assert_eq!(next(&log), 1);
}

#[test]
fn corruption_another_process_left_is_refused_and_nothing_is_appended() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("changelog.log");
    let log = ChangeLog::open(&path);
    next(&log);
    let mut bytes = std::fs::read(&path).unwrap();
    bytes.extend_from_slice(b"00000000 {}\n");
    bytes.extend(framed(5));
    std::fs::write(&path, &bytes).unwrap();
    for _ in 0..2 {
        let refused = log.append(&mut change(EngineSource::Hydra)).unwrap_err().to_string();
        assert_eq!(refused, log.entries().unwrap_err().to_string());
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
    }
}
