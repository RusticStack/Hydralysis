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

#[test]
fn synchronization_drains_only_new_entries_and_persists_its_cursor() {
    use hy_facts::sync::synchronize;
    use hy_facts::{BuildFingerprint, FactStore};

    let dir = tempfile::tempdir().unwrap();
    let log_path = dir.path().join("sync.jsonl");
    let cursor_path = dir.path().join("sync-cursor.json");
    let fingerprint = BuildFingerprint { sha256: SHA.into(), pe_timestamp: 42, pe_size: 4096, image_base: 0x140000000, bits: 64 };
    let mut store = FactStore::open(&dir.path().join("facts.db"), &fingerprint).unwrap();
    let log = ChangeLog::open(&log_path);
    let mut append = |rva, name: &str| {
        let mut entry = change(EngineSource::Hydra);
        entry.rva = Some(rva);
        entry.after = Some(name.into());
        log.append(&mut entry).unwrap();
    };
    append(0x1000, "first");
    append(0x2000, "second");

    let first = synchronize(&mut store, &log, &cursor_path, EngineSource::Ida).unwrap();
    assert_eq!((first.entries_seen, first.applied, first.through), (2, 2, 2));
    assert_eq!(store.names_at(0x1000, EngineSource::Ida).unwrap()[0].name, "first");

    let second = synchronize(&mut store, &log, &cursor_path, EngineSource::Ida).unwrap();
    assert_eq!((second.entries_seen, second.applied, second.through), (0, 0, 2));
    append(0x3000, "third");
    let third = synchronize(&mut store, &log, &cursor_path, EngineSource::Ida).unwrap();
    assert_eq!((third.entries_seen, third.applied, third.through), (1, 1, 3));
}
