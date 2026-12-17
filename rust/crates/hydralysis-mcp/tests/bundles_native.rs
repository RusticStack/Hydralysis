//! `tests/test_bundles_native.py` ported: annotation bundles (`type_edit kind=export_bundle` /
//! `import_bundle`) through `hydralysis.exe`, against Python's recorded answers.
//!
//! At b8dd152 the Python package had `annotations.export_bundle` and `annotations.import_bundle`,
//! but no tool, command or client reached them: `ghidra_query type_edit` validated `options.kind`
//! against its edit kinds first, and the help listed both kinds as planned. A caller of the Python
//! server or CLI got the refusal recorded here, and so does a caller of the executable.

use hy_test_harness::pyjson::py_dumps_sorted;
use hy_test_harness::recordings::Recording;
use hy_test_harness::views::ViewWorld;
use serde_json::{json, Value};

const KINDS: [&str; 2] = ["export_bundle", "import_bundle"];

fn extras() -> Vec<Value> {
    vec![
        json!({}),
        json!({"path": "x.hydralysis-annot.json"}),
        json!({"view": "one", "path": "x.hydralysis-annot.json"}),
        json!({"bundle": "x.hydralysis-annot.json", "apply": true, "view": "one", "expect_revision": 0}),
    ]
}

macro_rules! world {
    () => {
        match ViewWorld::new(json!({})) {
            Some(world) => world,
            None => {
                eprintln!("hydralysis.exe is not built or this host cannot run it; skipping");
                return;
            }
        }
    };
}

#[test]
fn the_bundle_kinds_are_refused_as_python_refused_them() {
    let mut world = world!();
    let mut recording = Recording::new(
        "test_bundles_native",
        "BundleKinds.test_the_bundle_kinds_are_refused_as_python_refused_them",
    )
    .expect("recording");
    for kind in KINDS {
        for extra in extras() {
            let mut options = json!({"kind": kind, "source": "cited test evidence"});
            if let (Value::Object(target), Value::Object(extra)) = (&mut options, &extra) {
                for (key, value) in extra {
                    target.insert(key.clone(), value.clone());
                }
            }
            let reply = world.host.call(
                "ghidra_query",
                Some(json!({"target": "owned", "action": "type_edit", "options": options})),
            );
            let expected = recording
                .reference(&py_dumps_sorted(&options), false)
                .unwrap_or_else(|error| panic!("reference: {error}"));
            assert!(
                reply
                    .get("isError")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                "{reply}"
            );
            assert_eq!(
                expected.as_str().expect("a refusal is text"),
                reply["content"][0]["text"].as_str().unwrap_or(""),
                "{options}"
            );
        }
    }
}

#[test]
fn a_refused_bundle_kind_changes_nothing() {
    let mut world = world!();
    world.edit("Kept", "0x140001000", "one", json!({}));
    let before = world.status("one");
    for kind in KINDS {
        let reply = world.host.call(
            "ghidra_query",
            Some(json!({"target": "owned", "action": "type_edit",
                        "options": {"kind": kind, "source": "s", "view": "one"}})),
        );
        assert!(
            reply
                .get("isError")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            "{reply}"
        );
    }
    assert_eq!(
        before["overlays"]["revision"],
        world.status("one")["overlays"]["revision"]
    );
    assert_eq!("Kept", world.name_of("0x140001000", "one"));
}
