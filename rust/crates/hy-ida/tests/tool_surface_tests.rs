mod common;

use common::{FakeIdaTransport, SharedFakeTransport, sample_config};
use hy_facts::key::{BuildFingerprint, EngineSource};
use hy_facts::store::FactStore;
use hy_ida::cache::{AnalysisCache, CachedDecompile};
use hy_ida::error::IdaError;
use hy_ida::lifecycle::{IdaPool, OpenIdbRequest, PoolConfig};
use hy_ida::sandbox::SandboxPolicy;
use hy_ida::tools::IdaContext;
use hy_store::evidence::{Filter, list_claims};
use std::sync::Arc;
use std::sync::atomic::Ordering;

#[test]
fn all_eight_tools_carry_sha256_engine_and_citations() {
    let dir = tempfile::tempdir().unwrap();
    let sha = "f".repeat(64);
    let fake = FakeIdaTransport::new(&sha);
    let pool = Arc::new(IdaPool::new(sample_config(dir.path()), PoolConfig::default(), Arc::new(SharedFakeTransport(Arc::clone(&fake)))));
    let evidence_db = dir.path().join("evidence.db");
    let ctx = IdaContext::new(pool, dir.path(), SandboxPolicy::default(), Some(evidence_db.clone()));
    let idb = dir.path().join("swkotor.i64");

    let opened = ctx
        .open(
            "swkotor",
            &OpenIdbRequest {
                exe: None,
                idb: idb.clone(),
                expected_sha256: Some(sha.clone()),
                reanalyze: false,
                timeout_s: Some(60),
                load: Default::default(),
            },
            true,
        )
        .unwrap();
    assert_eq!(opened["sha256"], sha);
    assert_eq!(opened["engine"], "ida");
    assert_eq!(opened["functions"], 8966);

    let funcs = ctx.functions(&idb, Some("Update"), 20, None).unwrap();
    assert_eq!(funcs["sha256"], sha);
    assert_eq!(funcs["engine"], "ida");
    assert_eq!(funcs["functions"][0]["name"], "CServerExoApp__Update");

    let dec = ctx.decompile(&idb, "swkotor", &["rva:0x142a0".into()], false, true).unwrap();
    assert_eq!(dec["sha256"], sha);
    assert_eq!(dec["engine"], "ida");
    assert_eq!(dec["cached"], false);
    assert_eq!(dec["citation"]["rva"], "0x142a0");
    assert!(dec["evidence"].is_string());

    let dis = ctx.disasm(&idb, "rva:0x142a0", 10).unwrap();
    assert_eq!(dis["sha256"], sha);
    assert_eq!(dis["citation"]["line"], "push ebp");

    let xrefs = ctx.xrefs(&idb, "rva:0x142a0", "both", 20).unwrap();
    assert_eq!(xrefs["sha256"], sha);
    assert_eq!(xrefs["indirect_resolved"].as_array().unwrap().len(), 1);

    let strings = ctx.strings(&idb, Some("swk"), 4, true, 20, None).unwrap();
    assert_eq!(strings["sha256"], sha);
    assert_eq!(strings["strings"][0]["text"], "swkotor");

    let types = ctx.types(&idb, "list", None, None, None, (None, None, 20)).unwrap();
    assert_eq!(types["sha256"], sha);
    assert_eq!(types["action"], "list");

    for (tool, reply) in [("functions", &funcs), ("decompile", &dec), ("xrefs", &xrefs), ("types", &types)] {
        assert!(reply.get("facts_error").is_none(), "{tool} did not record shared facts: {reply}");
    }
    let fingerprint = BuildFingerprint { sha256: sha.clone(), pe_timestamp: 0x5f5e1000, pe_size: 4096, image_base: 0x0040_0000, bits: 32 };
    let facts = FactStore::open(&dir.path().join("facts.db"), &fingerprint).unwrap();
    let function = facts.function_at(0x142a0, EngineSource::Ida).unwrap().unwrap();
    assert_eq!(function.end_rva, 0x1430f, "stored boundaries are the last byte, as the Hydra side stores them");
    assert_eq!(facts.names_at(0x142a0, EngineSource::Ida).unwrap()[0].name, "CServerExoApp__Update");
    assert_eq!(
        facts.decompile_at(0x142a0, EngineSource::Ida).unwrap().unwrap().signature,
        "int __thiscall CServerExoApp__Update(void *this)"
    );
    assert!(facts.xrefs_to(0x142a0, EngineSource::Ida).unwrap().iter().any(|edge| edge.from_rva == 0x10010));
    assert_eq!(facts.type_named("CServerExoApp", EngineSource::Ida).unwrap().unwrap().definition.size, 64);
    let vtable = facts.vtable_at(0x50000, EngineSource::Ida).unwrap().unwrap();
    assert_eq!(vtable.slots.iter().map(|slot| (slot.slot_index, slot.fn_rva)).collect::<Vec<_>>(), [(0, 0x142a0), (2, 0x142b0)]);

    let script = ctx.script(&idb, "print('hello')", &[], Some(10), Some(true)).unwrap();
    assert_eq!(script["sha256"], sha);
    assert_eq!(script["truncated"], false);
    assert!(script["script_sha256"].as_str().unwrap().len() == 64);

    let claims = list_claims(&evidence_db, "swkotor", 20, &Filter::default()).unwrap();
    assert!(claims.contains("CServerExoApp__Update"), "evidence missing decompile claim: {claims}");
    assert!(claims.contains("ida:9.5.0"), "evidence missing ida source: {claims}");

    let closed = ctx.close(&idb).unwrap();
    assert_eq!(closed["saved"], true);
    assert_eq!(closed["closed"], true);
}

#[test]
fn a_reply_whose_facts_fail_midway_keeps_those_before_the_failure() {
    let dir = tempfile::tempdir().unwrap();
    let sha = "e".repeat(64);
    let fake = FakeIdaTransport::new(&sha);
    let pool = Arc::new(IdaPool::new(sample_config(dir.path()), PoolConfig::default(), Arc::new(SharedFakeTransport(Arc::clone(&fake)))));
    let ctx = IdaContext::new(pool, dir.path(), SandboxPolicy::default(), None);
    let idb = dir.path().join("partial.i64");
    ctx.open(
        "t",
        &OpenIdbRequest {
            exe: None,
            idb: idb.clone(),
            expected_sha256: Some(sha.clone()),
            reanalyze: false,
            timeout_s: None,
            load: Default::default(),
        },
        false,
    )
    .unwrap();

    let reply = ctx.types(&idb, "get", Some("Broken"), None, None, (None, None, 10)).unwrap();
    let error = reply["facts_error"].as_str().expect("the failing vtable is reported");
    assert!(error.contains("outside its slot count"), "{error}");
    assert_eq!(reply["result"]["types"].as_array().unwrap().len(), 3, "the reply itself is whole");

    let fingerprint = BuildFingerprint { sha256: sha, pe_timestamp: 0x5f5e1000, pe_size: 4096, image_base: 0x0040_0000, bits: 32 };
    let facts = FactStore::open(&dir.path().join("facts.db"), &fingerprint).unwrap();
    assert_eq!(facts.type_named("Before", EngineSource::Ida).unwrap().unwrap().definition.size, 8);
    assert!(facts.type_named("Broken::vtable", EngineSource::Ida).unwrap().is_some(), "the row is stored before its vtable fails");
    assert!(facts.vtable_at(0x60000, EngineSource::Ida).unwrap().is_none());
    assert!(facts.type_named("After", EngineSource::Ida).unwrap().is_none(), "ingestion stops at the failure");

    // the store is usable afterwards: no transaction was left open
    let again = ctx.functions(&idb, None, 10, None).unwrap();
    assert!(again.get("facts_error").is_none(), "{again}");
    drop(facts);
    let facts = FactStore::open(&dir.path().join("facts.db"), &fingerprint).unwrap();
    assert!(facts.function_at(0x142a0, EngineSource::Ida).unwrap().is_some());
}

#[test]
fn decompile_caches_by_sha256_and_rva_and_invalidates_on_types_apply() {
    let dir = tempfile::tempdir().unwrap();
    let sha = "9".repeat(64);
    let fake = FakeIdaTransport::new(&sha);
    let pool = Arc::new(IdaPool::new(sample_config(dir.path()), PoolConfig::default(), Arc::new(SharedFakeTransport(Arc::clone(&fake)))));
    let ctx = IdaContext::new(pool, dir.path(), SandboxPolicy::default(), None);
    let idb = dir.path().join("cache_test.i64");

    ctx.open(
        "t",
        &OpenIdbRequest {
            exe: None,
            idb: idb.clone(),
            expected_sha256: Some(sha),
            reanalyze: false,
            timeout_s: None,
            load: Default::default(),
        },
        false,
    )
    .unwrap();

    let first = ctx.decompile(&idb, "t", &["rva:0x142a0".into()], false, false).unwrap();
    assert_eq!(first["cached"], false);
    assert_eq!(fake.counters.decompiles.load(Ordering::SeqCst), 1);

    let second = ctx.decompile(&idb, "t", &["rva:0x142a0".into()], false, false).unwrap();
    assert_eq!(second["cached"], true);
    assert_eq!(fake.counters.decompiles.load(Ordering::SeqCst), 1);

    ctx.types(&idb, "apply", Some("Foo"), Some("struct Foo { int x; };"), None, (None, None, 10)).unwrap();
    let third = ctx.decompile(&idb, "t", &["rva:0x142a0".into()], false, false).unwrap();
    assert_eq!(third["cached"], false);
    assert_eq!(fake.counters.decompiles.load(Ordering::SeqCst), 2);

    let batch = ctx.decompile(&idb, "t", &["rva:0x142a0".into(), "rva:0x142b0".into()], false, false).unwrap();
    assert_eq!(batch["count"], 2);
    assert_eq!(batch["results"][0]["cached"], true);
    assert_eq!(batch["results"][1]["cached"], false);
}

#[test]
fn sandbox_enforces_size_timeout_denied_patterns_readonly_and_output_cap() {
    let dir = tempfile::tempdir().unwrap();
    let sha = "7".repeat(64);
    let fake = FakeIdaTransport::new(&sha);
    let pool = Arc::new(IdaPool::new(sample_config(dir.path()), PoolConfig::default(), Arc::new(SharedFakeTransport(Arc::clone(&fake)))));
    let policy = SandboxPolicy { max_script_bytes: 128, max_timeout_s: 30, max_output_bytes: 64, ..SandboxPolicy::default() };
    let ctx = IdaContext::new(pool, dir.path(), policy, None);
    let idb = dir.path().join("sandbox.i64");

    ctx.open(
        "s",
        &OpenIdbRequest {
            exe: None,
            idb: idb.clone(),
            expected_sha256: Some(sha),
            reanalyze: false,
            timeout_s: None,
            load: Default::default(),
        },
        false,
    )
    .unwrap();

    let err = ctx.script(&idb, &"x".repeat(200), &[], None, None).unwrap_err();
    assert!(matches!(err, IdaError::SandboxRefused(_)));

    let err = ctx.script(&idb, "print(1)", &[], Some(99), None).unwrap_err();
    assert!(matches!(err, IdaError::SandboxRefused(_)));

    let err = ctx.script(&idb, "import subprocess; subprocess.run(['id'])", &[], Some(5), None).unwrap_err();
    assert!(matches!(err, IdaError::SandboxRefused(_)));

    let err = ctx.script(&idb, "ida_name.set_name(0x401000, 'foo')", &[], Some(5), Some(true)).unwrap_err();
    assert!(matches!(err, IdaError::SandboxRefused(_)));
    assert_eq!(fake.counters.script_calls.load(Ordering::SeqCst), 0);

    let res = ctx.script(&idb, "# BIG_OUTPUT", &[], Some(5), Some(true)).unwrap();
    assert_eq!(res["truncated"], true);
    assert_eq!(res["output"].as_str().unwrap().len(), 64);
}

#[test]
fn cache_rejects_cross_build_sha256_and_revision_mismatch() {
    let dir = tempfile::tempdir().unwrap();
    let cache = AnalysisCache::new(dir.path());
    let sha_a = "a".repeat(64);
    let sha_b = "b".repeat(64);

    let entry = CachedDecompile {
        sha256: sha_a.clone(),
        rva: 0x1000,
        va: 0x401000,
        name: "fn_a".into(),
        signature: "void fn_a()".into(),
        pseudocode: "void fn_a() {}".into(),
        cited_line: "void fn_a() {}".into(),
        revision: 3,
        engine_version: "9.5.0".into(),
    };
    cache.save_decompile(&entry).unwrap();

    assert!(cache.load_decompile(&sha_a, 0x1000, Some(3)).unwrap().is_some());
    assert!(cache.load_decompile(&sha_a, 0x1000, Some(4)).unwrap().is_none());
    assert!(cache.load_decompile(&sha_b, 0x1000, Some(3)).unwrap().is_none());
}

#[test]
fn hydra_changelog_replays_into_ida_on_next_open() {
    use hy_facts::key::NameSource;
    use hy_facts::{ChangeEntry, ChangeKind, ChangeLog, FieldDef, TypeDef, TypeKind};
    use hy_ida::sync::{changelog_path, cursor_path};
    use serde_json::json;

    let dir = tempfile::tempdir().unwrap();
    let sha = "a".repeat(64);
    let fake = FakeIdaTransport::new(&sha);
    let pool = Arc::new(IdaPool::new(sample_config(dir.path()), PoolConfig::default(), Arc::new(SharedFakeTransport(Arc::clone(&fake)))));
    let ctx = IdaContext::new(pool, dir.path(), SandboxPolicy::default(), None);
    let idb = dir.path().join("sync_test.i64");
    let facts_db = dir.path().join("facts.db");

    let request = OpenIdbRequest {
        exe: None,
        idb: idb.clone(),
        expected_sha256: Some(sha.clone()),
        reanalyze: false,
        timeout_s: None,
        load: Default::default(),
    };
    let first = ctx.open("t", &request, false).unwrap();
    assert_eq!(first["sync"]["entries_seen"], 0, "no changelog exists yet: {first}");
    ctx.close(&idb).unwrap();

    let log = ChangeLog::open(changelog_path(&facts_db));
    let mut rename = ChangeEntry {
        seq: 0,
        id: "hydra-rename-1".into(),
        sha256: sha.clone(),
        origin: EngineSource::Hydra,
        kind: ChangeKind::Rename,
        rva: Some(0x142a0),
        before: Some("sub_4142A0".into()),
        after: Some("Widget_run".into()),
        name_source: Some(NameSource::UserLabel),
        payload: json!({}),
        author: json!({}),
        ts: String::new(),
    };
    log.append(&mut rename).unwrap();
    let definition = TypeDef {
        name: "Widget".into(),
        kind: TypeKind::Struct,
        size: 8,
        alignment: 4,
        fields: vec![
            FieldDef { offset: 0, size: 4, bit_offset: None, bit_width: None, field_type: "int".into(), name: "count".into() },
            FieldDef { offset: 4, size: 4, bit_offset: None, bit_width: None, field_type: "int".into(), name: "flags".into() },
        ],
        extra: json!({}),
    };
    let mut typedef = ChangeEntry {
        seq: 0,
        id: "hydra-type-1".into(),
        sha256: sha.clone(),
        origin: EngineSource::Hydra,
        kind: ChangeKind::TypeDef,
        rva: None,
        before: None,
        after: None,
        name_source: None,
        payload: serde_json::to_value(&definition).unwrap(),
        author: json!({}),
        ts: String::new(),
    };
    log.append(&mut typedef).unwrap();
    // An entry for another build only advances the cursor; it is never replayed here.
    let mut foreign = ChangeEntry { sha256: "b".repeat(64), id: "hydra-rename-foreign".into(), ..rename.clone() };
    foreign.seq = 0;
    log.append(&mut foreign).unwrap();

    let reopened = ctx.open("t", &request, false).unwrap();
    assert_eq!(reopened["sync"]["applied"], 2, "rename and type replayed: {reopened}");
    assert_eq!(reopened["sync"]["through"], 3, "foreign entry still advances the cursor: {reopened}");
    assert!(reopened["sync"]["error"].is_null() || reopened["sync"].get("error").is_none(), "{reopened}");
    let methods = fake.counters.methods.lock().unwrap();
    let rename_count = methods.iter().filter(|method| *method == "rename").count();
    assert_eq!(rename_count, 1, "rename replayed exactly once: {methods:?}");
    assert!(methods.iter().any(|method| method == "types"), "type apply replayed: {methods:?}");
    drop(methods);

    let fingerprint = BuildFingerprint { sha256: sha.clone(), pe_timestamp: 0x5f5e1000, pe_size: 4096, image_base: 0x0040_0000, bits: 32 };
    let facts = FactStore::open(&facts_db, &fingerprint).unwrap();
    assert_eq!(facts.names_at(0x142a0, EngineSource::Ida).unwrap()[0].name, "Widget_run");
    assert_eq!(facts.type_named("Widget", EngineSource::Ida).unwrap().unwrap().definition.fields.len(), 2);

    ctx.close(&idb).unwrap();
    fake.counters.methods.lock().unwrap().clear();
    let third = ctx.open("t", &request, false).unwrap();
    assert_eq!(third["sync"]["applied"], 0, "{third}");
    assert!(!fake.counters.methods.lock().unwrap().iter().any(|method| method == "rename"));
    assert!(cursor_path(&facts_db).exists());
}
