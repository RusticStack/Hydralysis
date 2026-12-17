use hy_facts::{
    BuildFingerprint, EngineSource, FactStore, FieldDef, NameSource, TypeDef, TypeFact, TypeKind, VtableFact, VtableSlot, XrefFact,
    XrefKind,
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
