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

    // 1. ida.open
    let opened = ctx
        .open(
            "swkotor",
            &OpenIdbRequest { exe: None, idb: idb.clone(), expected_sha256: Some(sha.clone()), reanalyze: false, timeout_s: Some(60) },
            true,
        )
        .unwrap();
    assert_eq!(opened["sha256"], sha);
    assert_eq!(opened["engine"], "ida");
    assert_eq!(opened["functions"], 8966);

    // 2. ida.functions
    let funcs = ctx.functions(&idb, Some("Update"), 20, None).unwrap();
    assert_eq!(funcs["sha256"], sha);
    assert_eq!(funcs["engine"], "ida");
    assert_eq!(funcs["functions"][0]["name"], "CServerExoApp__Update");

    // 3. ida.decompile (single) + evidence recording
    let dec = ctx.decompile(&idb, "swkotor", &["rva:0x142a0".into()], false, true).unwrap();
    assert_eq!(dec["sha256"], sha);
    assert_eq!(dec["engine"], "ida");
    assert_eq!(dec["cached"], false);
    assert_eq!(dec["citation"]["rva"], "0x142a0");
    assert!(dec["evidence"].is_string());

    // 4. ida.disasm
    let dis = ctx.disasm(&idb, "rva:0x142a0", 10).unwrap();
    assert_eq!(dis["sha256"], sha);
    assert_eq!(dis["citation"]["line"], "push ebp");

    // 5. ida.xrefs
    let xrefs = ctx.xrefs(&idb, "rva:0x142a0", "both", 20).unwrap();
    assert_eq!(xrefs["sha256"], sha);
    assert_eq!(xrefs["indirect_resolved"].as_array().unwrap().len(), 1);

    // 6. ida.strings
    let strings = ctx.strings(&idb, Some("swk"), 4, true, 20, None).unwrap();
    assert_eq!(strings["sha256"], sha);
    assert_eq!(strings["strings"][0]["text"], "swkotor");

    // 7. ida.types
    let types = ctx.types(&idb, "list", None, None, None, 20).unwrap();
    assert_eq!(types["sha256"], sha);
    assert_eq!(types["action"], "list");

    for (tool, reply) in [("functions", &funcs), ("decompile", &dec), ("xrefs", &xrefs), ("types", &types)] {
        assert!(reply.get("facts_error").is_none(), "{tool} did not record shared facts: {reply}");
    }
    let fingerprint = BuildFingerprint { sha256: sha.clone(), pe_timestamp: 0x5f5e1000, pe_size: 4096, image_base: 0x0040_0000, bits: 32 };
    let facts = FactStore::open(&dir.path().join("facts.db"), &fingerprint).unwrap();
    let function = facts.function_at(0x142a0, EngineSource::Ida).unwrap().unwrap();
    assert_eq!(function.end_rva, 0x14310);
    assert_eq!(facts.names_at(0x142a0, EngineSource::Ida).unwrap()[0].name, "CServerExoApp__Update");
    assert_eq!(
        facts.decompile_at(0x142a0, EngineSource::Ida).unwrap().unwrap().signature,
        "int __thiscall CServerExoApp__Update(void *this)"
    );
    assert!(facts.xrefs_to(0x142a0, EngineSource::Ida).unwrap().iter().any(|edge| edge.from_rva == 0x10010));
    assert_eq!(facts.type_named("CServerExoApp", EngineSource::Ida).unwrap().unwrap().definition.size, 64);
    let vtable = facts.vtable_at(0x50000, EngineSource::Ida).unwrap().unwrap();
    assert_eq!(vtable.slots.iter().map(|slot| (slot.slot_index, slot.fn_rva)).collect::<Vec<_>>(), [(0, 0x142a0), (2, 0x142b0)]);

    // 8. ida.script
    let script = ctx.script(&idb, "print('hello')", &[], Some(10), Some(true)).unwrap();
    assert_eq!(script["sha256"], sha);
    assert_eq!(script["truncated"], false);
    assert!(script["script_sha256"].as_str().unwrap().len() == 64);

    // Verify evidence ledger recorded both ida.open and ida.decompile claims with sha256.
    let claims = list_claims(&evidence_db, "swkotor", 20, &Filter::default()).unwrap();
    assert!(claims.contains("CServerExoApp__Update"), "evidence missing decompile claim: {claims}");
    assert!(claims.contains("ida:9.5.0"), "evidence missing ida source: {claims}");

    // Close cleanly.
    let closed = ctx.close(&idb).unwrap();
    assert_eq!(closed["saved"], true);
    assert_eq!(closed["closed"], true);
}

#[test]
fn decompile_caches_by_sha256_and_rva_and_invalidates_on_types_apply() {
    let dir = tempfile::tempdir().unwrap();
    let sha = "9".repeat(64);
    let fake = FakeIdaTransport::new(&sha);
    let pool = Arc::new(IdaPool::new(sample_config(dir.path()), PoolConfig::default(), Arc::new(SharedFakeTransport(Arc::clone(&fake)))));
    let ctx = IdaContext::new(pool, dir.path(), SandboxPolicy::default(), None);
    let idb = dir.path().join("cache_test.i64");

    ctx.open("t", &OpenIdbRequest { exe: None, idb: idb.clone(), expected_sha256: Some(sha), reanalyze: false, timeout_s: None }, false)
        .unwrap();

    // First call misses cache -> hits worker.
    let first = ctx.decompile(&idb, "t", &["rva:0x142a0".into()], false, false).unwrap();
    assert_eq!(first["cached"], false);
    assert_eq!(fake.counters.decompiles.load(Ordering::SeqCst), 1);

    // Second call hits cache -> zero extra worker calls.
    let second = ctx.decompile(&idb, "t", &["rva:0x142a0".into()], false, false).unwrap();
    assert_eq!(second["cached"], true);
    assert_eq!(fake.counters.decompiles.load(Ordering::SeqCst), 1);

    // Applying a type invalidates decompile cache.
    ctx.types(&idb, "apply", Some("Foo"), Some("struct Foo { int x; };"), None, 10).unwrap();
    let third = ctx.decompile(&idb, "t", &["rva:0x142a0".into()], false, false).unwrap();
    assert_eq!(third["cached"], false);
    assert_eq!(fake.counters.decompiles.load(Ordering::SeqCst), 2);

    // Batch decompile returns array of 2 items.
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

    ctx.open("s", &OpenIdbRequest { exe: None, idb: idb.clone(), expected_sha256: Some(sha), reanalyze: false, timeout_s: None }, false)
        .unwrap();

    // Oversized script refused before touching worker.
    let err = ctx.script(&idb, &"x".repeat(200), &[], None, None).unwrap_err();
    assert!(matches!(err, IdaError::SandboxRefused(_)));

    // Timeout out of bounds refused.
    let err = ctx.script(&idb, "print(1)", &[], Some(99), None).unwrap_err();
    assert!(matches!(err, IdaError::SandboxRefused(_)));

    // Denied pattern refused.
    let err = ctx.script(&idb, "import subprocess; subprocess.run(['id'])", &[], Some(5), None).unwrap_err();
    assert!(matches!(err, IdaError::SandboxRefused(_)));

    // Readonly script calling mutating API refused.
    let err = ctx.script(&idb, "ida_name.set_name(0x401000, 'foo')", &[], Some(5), Some(true)).unwrap_err();
    assert!(matches!(err, IdaError::SandboxRefused(_)));
    assert_eq!(fake.counters.script_calls.load(Ordering::SeqCst), 0);

    // Output capping works on valid script.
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
