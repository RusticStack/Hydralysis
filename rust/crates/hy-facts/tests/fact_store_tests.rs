use hy_facts::{BuildFingerprint, EngineSource, FactStore, FieldDef, NameSource, TypeDef, TypeFact, TypeKind, XrefFact, XrefKind};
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
