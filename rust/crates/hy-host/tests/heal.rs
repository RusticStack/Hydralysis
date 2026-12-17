//! What a view does before it is used: a publish whose leader died between its `CURRENT.log` line and the store write is
//! finished there. No engine is needed, because the view has no working copy to close.

use hy_host::host::NativeHost;
use hy_views::views::Host;
use hy_views::{generations, gens, store};
use serde_json::{Map, Value, json};

const LINEAGE: &str = "L-0000abcd";

fn object(value: Value) -> Map<String, Value> {
    value.as_object().cloned().expect("an object")
}

fn record(id: &str, options: &Value) -> Value {
    json!({"id": id, "address": "0x401000", "seq": 1, "by": {"client": "c"}, "at": 1.5, "options": options,
           "effects": [{"subject": "address:0x401000", "field": "name", "before": "a", "after": "n"}]})
}

#[test]
fn a_publish_its_leader_did_not_finish_is_settled_before_the_view_is_used() {
    let base = tempfile::tempdir().expect("a folder");
    let settings = object(json!({"root": base.path().join("root").to_string_lossy()}));
    let target = object(json!({"key": "k1", "sha256": "ab".repeat(32), "name": "prog", "gpr": "x.gpr", "program": "prog",
                               "lineage": {"id": LINEAGE, "generation": 1, "origin_key": "k1"}}));
    let selected = store::with_view(&target, "shared").expect("the shared view");
    let (id, csid) = ("1".repeat(32), "cs-0001");

    let folder = base.path().join("g1");
    std::fs::create_dir_all(&folder).expect("the generation's folder");
    let manifest = json!({"store": {"ids": [id], "subjects": ["address:0x401000"], "by_changeset": {csid: {"ids": [id], "snapshot": 1}}}});
    generations::write_manifest(&folder, &object(manifest)).expect("the manifest");
    let gpr = |name: &str| base.path().join(name).join("p.gpr").to_string_lossy().into_owned();
    let lines = [
        json!({"gen": 0, "reason": "origin", "gpr": gpr("g0")}),
        json!({"gen": 1, "reason": "commit", "via": "publish", "gpr": gpr("g1"), "changesets": [{"csid": csid, "view_key": selected["key"]}]}),
    ];
    for line in lines {
        gens::append_current(&settings, LINEAGE, &object(line), false).expect("a CURRENT.log line");
    }

    let host = NativeHost::new(&settings);
    let mut held = store::load_store(&settings, &selected).expect("an empty store");
    held.insert("edits".into(), json!([record(&id, &json!({"kind": "rename", "source": "t", "name": "n"}))]));
    held.insert("revision".into(), json!(1));
    held.insert("base".into(), json!({"lineage": LINEAGE, "generation": 0}));
    store::save_store(&settings, &selected, &held).expect("the view's store");

    assert!(host.heal(&settings, &selected).expect("the heal"), "the store was not written");
    let settled = store::load_store(&settings, &selected).expect("the settled store");
    assert_eq!(settled["base"]["generation"], 1);
    assert_eq!(settled["changesets"][0]["csid"], csid);
    assert!(store::pending_of(&settled).is_empty(), "the published record is still pending");
    assert!(!host.heal(&settings, &selected).expect("a second heal"), "a settled publish was settled again");

    // the host's own check of a record is in force: what `type_edit` refuses, a stored record may not hold either
    let wrong = record(&"2".repeat(32), &json!({"kind": "rename", "source": "t", "name": "n", "surprise": 1}));
    let refused = store::clean_record(&wrong, 0, 0).expect_err("an unknown option");
    assert!(refused.to_string().contains("surprise"), "{refused}");
}
