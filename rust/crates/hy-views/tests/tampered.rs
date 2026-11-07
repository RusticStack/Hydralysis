//! `generations::tampered` hashes every generation in one parallel pass: each generation is still judged on its own files.

use std::path::Path;

use hy_views::generations::{tampered, write_manifest};
use hy_views::gens;
use hy_views::layout::{Settings, generation_dir};
use serde_json::{Value, json};

const L: &str = "L-0123abcd";

fn settings(root: &Path) -> Settings {
    json!({"root": root.to_str().unwrap()}).as_object().unwrap().clone()
}

/// Generations 1..=COUNT, each a project folder of a few files of different sizes, with its manifest and its log line.
fn lineage(root: &Path, count: u64) -> Settings {
    let s = settings(root);
    gens::append_current(&s, L, json!({"gen": 0, "reason": "origin", "gpr": "G0"}).as_object().unwrap(), false).unwrap();
    for generation in 1..=count {
        let folder = generation_dir(&s, L, generation).unwrap();
        std::fs::create_dir_all(folder.join("analysis.rep").join("idata")).unwrap();
        std::fs::write(folder.join("analysis.gpr"), format!("gpr {generation}")).unwrap();
        std::fs::write(folder.join("analysis.rep").join("idata").join("db.1.gbf"), vec![generation as u8; 300_000]).unwrap();
        std::fs::write(folder.join("analysis.rep").join("project.prp"), b"prp").unwrap();
        write_manifest(&folder, json!({"cid": format!("c-{generation}"), "via": "publish"}).as_object().unwrap()).unwrap();
        let line = json!({"gen": generation, "reason": "commit", "gpr": folder.join("analysis.gpr").display().to_string()});
        gens::append_current(&s, L, line.as_object().unwrap(), false).unwrap();
    }
    s
}

fn generations(found: &[Value]) -> Vec<(i64, Vec<String>)> {
    found
        .iter()
        .map(|row| {
            let problems = row["problems"].as_array().unwrap().iter().map(|p| p.as_str().unwrap().to_string()).collect();
            (row["generation"].as_i64().unwrap(), problems)
        })
        .collect()
}

#[test]
fn untouched_generations_are_not_tampered() {
    let dir = tempfile::tempdir().unwrap();
    let s = lineage(dir.path(), 5);
    assert_eq!(tampered(&s, L).unwrap(), Vec::<Value>::new());
}

#[test]
fn each_change_is_held_against_its_own_generation_only() {
    let dir = tempfile::tempdir().unwrap();
    let s = lineage(dir.path(), 5);
    let folder = |g| generation_dir(&s, L, g).unwrap();
    std::fs::write(folder(2).join("analysis.rep").join("idata").join("db.1.gbf"), vec![9u8; 300_000]).unwrap();
    std::fs::remove_file(folder(4).join("analysis.rep").join("project.prp")).unwrap();
    std::fs::write(folder(5).join("extra.bin"), b"planted").unwrap();
    assert_eq!(
        generations(&tampered(&s, L).unwrap()),
        vec![
            (2, vec!["changed file analysis.rep/idata/db.1.gbf".to_string()]),
            (4, vec!["missing file analysis.rep/project.prp".to_string()]),
            (5, vec!["unlisted file extra.bin".to_string()]),
        ]
    );
}

#[test]
fn a_generation_without_its_manifest_is_tampered() {
    let dir = tempfile::tempdir().unwrap();
    let s = lineage(dir.path(), 3);
    std::fs::remove_file(generation_dir(&s, L, 3).unwrap().join("MANIFEST.json")).unwrap();
    assert_eq!(generations(&tampered(&s, L).unwrap()), vec![(3, vec!["no valid MANIFEST.json".to_string()])]);
}
