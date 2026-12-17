use hy_facts::diff::{DiffRequest, Disagreement, diff_rvas};
use hy_facts::{
    BuildFingerprint, CodeChunk, EngineSource, FactStore, FieldDef, FunctionFact, NameFact, NameSource, TypeDef, TypeFact, TypeKind,
    VtableFact, VtableSlot, XrefFact, XrefKind,
};
use serde_json::json;

const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn fingerprint() -> BuildFingerprint {
    BuildFingerprint { sha256: SHA.into(), pe_timestamp: 42, pe_size: 4096, image_base: 0x140000000, bits: 64 }
}

fn store() -> (tempfile::TempDir, FactStore) {
    let dir = tempfile::tempdir().unwrap();
    let store = FactStore::open(&dir.path().join("facts.sqlite"), &fingerprint()).unwrap();
    (dir, store)
}

fn function(rva: u32, end: u32, prologue: &str, engine: EngineSource) -> FunctionFact {
    FunctionFact {
        sha256: SHA.into(),
        rva,
        source_engine: engine,
        end_rva: end,
        size: end - rva + 1,
        chunks: vec![CodeChunk { start_rva: rva, end_rva: end }],
        prologue_hex: prologue.into(),
    }
}

fn xref(from: u32, to: u32, engine: EngineSource, indirect: bool) -> XrefFact {
    XrefFact {
        sha256: SHA.into(),
        from_rva: from,
        to_rva: to,
        source_engine: engine,
        kind: XrefKind::Call,
        is_indirect: indirect,
        resolved_via: indirect.then(|| "vtable".to_string()),
    }
}

#[test]
fn exact_agreement_reports_no_invented_disagreement() {
    let (_dir, mut store) = store();
    for engine in [EngineSource::Hydra, EngineSource::Ida] {
        store.upsert_function(&function(0x1000, 0x103f, "48 89 5c", engine)).unwrap();
        store.upsert_xrefs(&[xref(0x2000, 0x1000, engine, false)]).unwrap();
    }
    let report = diff_rvas(&store, &DiffRequest { rvas: vec![0x1000], ..DiffRequest::default() }).unwrap();
    assert_eq!(report.disagreements_count, 0, "{report:?}");
    assert_eq!(report.coverage.agreed_rvas, 1);
}

#[test]
fn boundary_prologue_caller_vtable_type_and_missing_facts_are_reported() {
    let (_dir, mut store) = store();
    store.upsert_function(&function(0x1000, 0x1040, "48 89 5c", EngineSource::Hydra)).unwrap();
    store.upsert_function(&function(0x1000, 0x103f, "55 48 8b", EngineSource::Ida)).unwrap();
    store.upsert_xrefs(&[xref(0x2000, 0x1000, EngineSource::Hydra, false)]).unwrap();
    store.upsert_xrefs(&[xref(0x2100, 0x1000, EngineSource::Ida, false), xref(0x2200, 0x1000, EngineSource::Ida, true)]).unwrap();

    for (engine, index, target) in [(EngineSource::Hydra, 0, 0x3000), (EngineSource::Ida, 1, 0x3000)] {
        store
            .upsert_vtable(&VtableFact {
                sha256: SHA.into(),
                vtable_rva: 0x5000,
                source_engine: engine,
                class_name: "Widget".into(),
                name_source: NameSource::MsvcRtti,
                slot_count: 2,
                slots: vec![VtableSlot { slot_index: index, fn_rva: target, fn_name: None }],
            })
            .unwrap();
    }

    let hydra_type = TypeDef {
        name: "Widget".into(),
        kind: TypeKind::Struct,
        size: 8,
        alignment: 4,
        fields: vec![FieldDef { offset: 4, size: 4, bit_offset: None, bit_width: None, field_type: "int".into(), name: "count".into() }],
        extra: json!({}),
    };
    let mut ida_type = hydra_type.clone();
    ida_type.fields[0].offset = 8;
    store.upsert_type(&TypeFact { sha256: SHA.into(), source_engine: EngineSource::Hydra, definition: hydra_type }).unwrap();
    store.upsert_type(&TypeFact { sha256: SHA.into(), source_engine: EngineSource::Ida, definition: ida_type }).unwrap();

    let report =
        diff_rvas(&store, &DiffRequest { rvas: vec![0x1000, 0x5000], type_names: vec!["Widget".into()], ..DiffRequest::default() })
            .unwrap();
    let kinds = report
        .items
        .iter()
        .flat_map(|item| item.disagreements.iter())
        .map(|disagreement| match disagreement {
            Disagreement::FunctionBoundary { .. } => "function_boundary",
            Disagreement::PrologueBytes { .. } => "prologue_bytes",
            Disagreement::FunctionName { .. } => "function_name",
            Disagreement::CallerCount { .. } => "caller_count",
            Disagreement::VtableSlot { .. } => "vtable_slot",
            Disagreement::VtableSlotCount { .. } => "vtable_slot_count",
            Disagreement::StructFieldOffset { .. } => "struct_field_offset",
            Disagreement::MissingInEngine { .. } => "missing_in_engine",
        })
        .collect::<Vec<_>>();
    for expected in ["function_boundary", "prologue_bytes", "caller_count", "vtable_slot", "struct_field_offset"] {
        assert!(kinds.contains(&expected), "{expected} missing from {kinds:?}");
    }
}

#[test]
fn a_name_difference_is_explicitly_labelled_with_its_source() {
    let (_dir, mut store) = store();
    for engine in [EngineSource::Hydra, EngineSource::Ida] {
        store.upsert_function(&function(0x1000, 0x103f, "48", engine)).unwrap();
    }
    store
        .upsert_name(&NameFact {
            sha256: SHA.into(),
            rva: 0x1000,
            source_engine: EngineSource::Hydra,
            name_source: NameSource::MsvcRtti,
            name: "Widget::run".into(),
            demangled: None,
        })
        .unwrap();
    let report = diff_rvas(&store, &DiffRequest { rvas: vec![0x1000], ..DiffRequest::default() }).unwrap();
    assert_eq!(report.disagreements_count, 1);
    assert!(matches!(report.items[0].disagreements[0], Disagreement::FunctionName { .. }));
}

#[test]
fn decompile_both_returns_labelled_engine_outputs_without_matching_text() {
    use hy_facts::{DecompileFact, decompile_both};

    let (_dir, mut store) = store();
    for (engine, text) in [(EngineSource::Hydra, "int entry(void) { return 1; }"), (EngineSource::Ida, "__int64 entry() { return 1i64; }")]
    {
        store
            .upsert_decompile(&DecompileFact {
                sha256: SHA.into(),
                rva: 0x1000,
                source_engine: engine,
                signature: "entry".into(),
                pseudocode: text.into(),
                truncated: false,
                revision: 1,
            })
            .unwrap();
    }
    let both = decompile_both(&store, 0x1000).unwrap();
    assert_eq!(both.hydra.unwrap().pseudocode, "int entry(void) { return 1; }");
    assert_eq!(both.ida.unwrap().pseudocode, "__int64 entry() { return 1i64; }");
    let missing = decompile_both(&store, 0x2000).unwrap();
    assert!(missing.hydra.is_none());
    assert!(missing.ida.is_none());
}

fn name(text: &str, engine: EngineSource, source: NameSource) -> NameFact {
    NameFact { sha256: SHA.into(), rva: 0x1000, source_engine: engine, name_source: source, name: text.into(), demangled: None }
}

/// What the two real engines store about one short function they agree on.
#[test]
fn the_same_function_told_in_two_ways_is_agreement() {
    let (_dir, mut store) = store();
    store.upsert_function(&function(0x1000, 0x100a, "b8640000003bc80f4ec1c3cc48895c24", EngineSource::Hydra)).unwrap();
    let mut ida = function(0x1000, 0x100a, "B8 64 00 00 00 3B C8 0F 4E C1 C3", EngineSource::Ida);
    ida.chunks = vec![CodeChunk { start_rva: 0x1006, end_rva: 0x100a }, CodeChunk { start_rva: 0x1000, end_rva: 0x1005 }];
    store.upsert_function(&ida).unwrap();
    store.upsert_name(&name("clamp100", EngineSource::Hydra, NameSource::EngineReflection)).unwrap();
    store.upsert_name(&name("clamp100", EngineSource::Ida, NameSource::Export)).unwrap();
    let request = DiffRequest { rvas: vec![0x1000], ..DiffRequest::default() };
    assert_eq!(diff_rvas(&store, &request).unwrap().disagreements_count, 0);

    store.set_name(&name("sub_1000", EngineSource::Ida, NameSource::Auto)).unwrap();
    assert_eq!(store.names_at(0x1000, EngineSource::Ida).unwrap().len(), 1, "the name it showed before is gone");
    assert_eq!(diff_rvas(&store, &request).unwrap().disagreements_count, 1, "one engine has a name, the other has none");
    store.set_name(&name("FUN_140001000", EngineSource::Hydra, NameSource::EngineReflection)).unwrap();
    assert_eq!(diff_rvas(&store, &request).unwrap().disagreements_count, 0, "two made-up names are no disagreement");
}

#[test]
fn callers_only_one_engine_was_asked_for_are_a_gap_not_a_count() {
    let (_dir, mut store) = store();
    store.upsert_xrefs(&[xref(0x2000, 0x1000, EngineSource::Ida, false)]).unwrap();
    let report = diff_rvas(&store, &DiffRequest { rvas: vec![0x1000], ..DiffRequest::default() }).unwrap();
    assert!(
        matches!(&report.items[0].disagreements[0], Disagreement::MissingInEngine { dimension, missing_in, .. } if dimension == "callers" && missing_in == "hydra"),
        "{report:?}"
    );
}
