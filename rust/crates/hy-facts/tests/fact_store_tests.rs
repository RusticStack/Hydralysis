use hy_facts::{
    BuildFingerprint, CodeChunk, DecompileFact, EngineSource, FactStore, FieldDef, FunctionFact, NameFact, NameSource, TypeDef, TypeFact,
    TypeKind, VtableFact, VtableSlot, XrefFact, XrefKind,
};
use serde_json::json;

const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn fingerprint() -> BuildFingerprint {
    BuildFingerprint { sha256: SHA.into(), pe_timestamp: 42, pe_size: 4096, image_base: 0x140000000, bits: 64 }
}

fn store(test: &str) -> (tempfile::TempDir, FactStore) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(format!("{test}.sqlite"));
    (dir, FactStore::open(&path, &fingerprint()).unwrap())
}

#[test]
fn a_build_fingerprint_is_stable_once_recorded() {
    let (_dir, store) = store("build");
    assert_eq!(store.fingerprint().sha256, SHA);
    let path = _dir.path().join("build.sqlite");
    drop(store);
    FactStore::open(&path, &fingerprint()).unwrap();
    let changed = BuildFingerprint { pe_size: 8192, ..fingerprint() };
    assert!(FactStore::open(&path, &changed).is_err());
}

#[test]
fn hydra_and_ida_facts_coexist_without_overwriting() {
    let (_dir, mut store) = store("coexist");
    for engine in [EngineSource::Hydra, EngineSource::Ida] {
        store
            .upsert_xrefs(&[XrefFact {
                sha256: SHA.into(),
                from_rva: 0x2000,
                to_rva: 0x1000,
                source_engine: engine,
                kind: XrefKind::Call,
                is_indirect: engine == EngineSource::Ida,
                resolved_via: (engine == EngineSource::Ida).then(|| "vtable".to_string()),
            }])
            .unwrap();
    }
    assert_eq!(store.xrefs_to(0x1000, EngineSource::Hydra).unwrap().len(), 1);
    assert_eq!(store.xrefs_to(0x1000, EngineSource::Ida).unwrap().len(), 1);
    assert!(store.xrefs_to(0x1000, EngineSource::Ida).unwrap()[0].is_indirect);
}

#[test]
fn a_bitfield_type_round_trips_its_bit_offset_and_width() {
    let (_dir, mut store) = store("bitfield");
    let definition = TypeDef {
        name: "flags_t".into(),
        kind: TypeKind::Struct,
        size: 4,
        alignment: 4,
        fields: vec![FieldDef {
            offset: 0,
            size: 4,
            bit_offset: Some(3),
            bit_width: Some(5),
            field_type: "unsigned int".into(),
            name: "mode".into(),
        }],
        extra: json!({}),
    };
    store.upsert_type(&TypeFact { sha256: SHA.into(), source_engine: EngineSource::Ida, definition: definition.clone() }).unwrap();
    assert_eq!(store.type_named("flags_t", EngineSource::Ida).unwrap().unwrap().definition, definition);
}

#[test]
fn facts_from_another_build_are_refused() {
    let (_dir, mut store) = store("wrong-build");
    let fact = TypeFact {
        sha256: "b".repeat(64),
        source_engine: EngineSource::Hydra,
        definition: TypeDef { name: "x".into(), kind: TypeKind::Struct, size: 1, alignment: 1, fields: vec![], extra: json!(null) },
    };
    assert!(store.upsert_type(&fact).is_err());
    assert_eq!(NameSource::UserLabel.as_str(), "user_label");
}

fn vtable(rva: u32, slots: &[(u32, u32)]) -> VtableFact {
    VtableFact {
        sha256: SHA.into(),
        vtable_rva: rva,
        source_engine: EngineSource::Hydra,
        class_name: format!("C{rva:x}"),
        name_source: NameSource::MsvcRtti,
        slot_count: 8,
        slots: slots.iter().map(|&(slot_index, fn_rva)| VtableSlot { slot_index, fn_rva, fn_name: None }).collect(),
    }
}

fn xref(sha256: &str, from: u32) -> XrefFact {
    XrefFact {
        sha256: sha256.into(),
        from_rva: from,
        to_rva: 0x1000,
        source_engine: EngineSource::Hydra,
        kind: XrefKind::Call,
        is_indirect: false,
        resolved_via: None,
    }
}

/// One fact of each kind, some of them twice so that the second replaces the first.
fn write_each_kind(store: &mut FactStore) -> hy_facts::Result<()> {
    for end in [0x1010, 0x1020] {
        store.upsert_function(&FunctionFact {
            sha256: SHA.into(),
            rva: 0x1000,
            source_engine: EngineSource::Hydra,
            end_rva: end,
            size: end - 0xfff,
            chunks: vec![CodeChunk { start_rva: 0x1000, end_rva: end }],
            prologue_hex: "4889".into(),
        })?;
    }
    for name in ["old", "new"] {
        store.set_name(&NameFact {
            sha256: SHA.into(),
            rva: 0x1000,
            source_engine: EngineSource::Hydra,
            name_source: NameSource::Auto,
            name: name.into(),
            demangled: None,
        })?;
    }
    store.upsert_xrefs(&[xref(SHA, 0x2000), xref(SHA, 0x2000), xref(SHA, 0x3000)])?;
    store.upsert_xrefs(&[])?;
    store.upsert_decompile(&DecompileFact {
        sha256: SHA.into(),
        rva: 0x1000,
        source_engine: EngineSource::Hydra,
        signature: "int f()".into(),
        pseudocode: "int f() { return 1; }".into(),
        truncated: true,
        revision: 3,
    })?;
    store.upsert_vtable(&vtable(0x5000, &[(0, 0x1000)]))
}

/// Every row of every table without its times, as text.
fn rows(path: &std::path::Path) -> Vec<String> {
    let db = rusqlite::Connection::open(path).unwrap();
    let mut out = Vec::new();
    for table in ["metadata", "builds", "functions", "names", "types", "xrefs", "vtables", "decompiles"] {
        let mut statement = db.prepare(&format!("SELECT * FROM {table}")).unwrap();
        let names: Vec<String> = statement.column_names().into_iter().map(str::to_owned).collect();
        let mut found = statement.query([]).unwrap();
        while let Some(row) = found.next().unwrap() {
            let cells = names.iter().enumerate().filter(|(_, name)| !matches!(name.as_str(), "updated_at" | "first_seen"));
            let cells: Vec<String> =
                cells.map(|(index, name)| format!("{name}={:?}", row.get::<_, rusqlite::types::Value>(index).unwrap())).collect();
            out.push(format!("{table} {}", cells.join(" ")));
        }
    }
    out.sort();
    out
}

#[test]
fn a_batch_stores_what_separate_writes_store() {
    let (plain_dir, mut plain) = store("plain");
    let (batch_dir, mut batched) = store("batched");
    write_each_kind(&mut plain).unwrap();
    batched.batch(write_each_kind).unwrap();
    batched.batch(|_| Ok(())).unwrap();
    let stored = rows(&batch_dir.path().join("batched.sqlite"));
    assert_eq!(stored, rows(&plain_dir.path().join("plain.sqlite")));
    assert_eq!(stored.len(), 8, "{stored:?}");
}

#[test]
fn a_failed_batch_keeps_what_was_written_before_the_failure() {
    let other = "b".repeat(64);
    let fail = |store: &mut FactStore| {
        write_each_kind(store)?;
        store.upsert_xrefs(&[xref(SHA, 0x9000), xref(&other, 0x9100)])
    };
    let (plain_dir, mut plain) = store("plain");
    let (batch_dir, mut batched) = store("batched");
    let expected = fail(&mut plain).unwrap_err().to_string();
    assert_eq!(batched.batch(fail).unwrap_err().to_string(), expected);
    let path = batch_dir.path().join("batched.sqlite");
    assert_eq!(rows(&path), rows(&plain_dir.path().join("plain.sqlite")));
    assert!(rows(&path).iter().any(|row| row.starts_with("decompiles")));
    batched.batch(|store| store.upsert_xrefs(&[xref(SHA, 0x9000)])).unwrap();
    assert_eq!(batched.xrefs_to(0x1000, EngineSource::Hydra).unwrap().len(), 3);
}

#[test]
fn vtables_are_found_by_any_of_several_functions() {
    let (dir, mut store) = store("vtables");
    let tables = [
        vtable(0x5000, &[(0, 0x1000), (1, 0x2000), (2, 0x1000)]),
        vtable(0x4000, &[(0, 0x1000)]),
        vtable(0x6000, &[(3, 0x3000)]),
        vtable(0x7000, &[]),
    ];
    for table in &tables {
        store.upsert_vtable(table).unwrap();
    }
    store.upsert_vtable(&VtableFact { source_engine: EngineSource::Ida, ..vtable(0x5000, &[(0, 0x2000)]) }).unwrap();
    let asked = [0x2000, 0x1000, 0x1000, 0x9999];
    let found = store.vtables_pointing_at(&asked, EngineSource::Hydra).unwrap();
    for rva in asked {
        let alone = store.vtables_pointing_at(&[rva], EngineSource::Hydra).unwrap().pointing_at(rva).unwrap();
        let mut expected: Vec<VtableFact> =
            tables.iter().filter(|table| table.slots.iter().any(|slot| slot.fn_rva == rva)).cloned().collect();
        expected.sort_by_key(|table| table.vtable_rva);
        assert_eq!(found.pointing_at(rva).unwrap(), expected, "{rva:#x}");
        assert_eq!(alone, expected, "{rva:#x}");
    }
    assert!(found.pointing_at(0x3000).unwrap().is_empty(), "it was not asked for");
    assert!(store.vtables_pointing_at(&[], EngineSource::Hydra).unwrap().pointing_at(0x1000).unwrap().is_empty());

    let db = rusqlite::Connection::open(dir.path().join("vtables.sqlite")).unwrap();
    db.execute("UPDATE vtables SET slots_json = 'x' WHERE vtable_rva = ?1", [0x7000]).unwrap();
    assert!(store.vtables_pointing_at(&[0x1000], EngineSource::Hydra).is_err(), "a damaged table is not passed over");
}
