//! `golden.py`'s tree hashing and proven copy.

use std::path::Path;

use serde_json::{Map, Value, json};
use sha2::Digest;

use crate::capture::sha256_file;

/// `tree_hash`: sorted (relative posix path, size, sha256) of every file, one digest over the list.
pub fn tree_hash(root: &Path) -> Map<String, Value> {
    let mut rows: Vec<(String, u64, String)> = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(directory) = stack.pop() {
        for entry in std::fs::read_dir(&directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else {
                let relative = path.strip_prefix(root).unwrap().iter().map(|part| part.to_string_lossy()).collect::<Vec<_>>().join("/");
                rows.push((relative, std::fs::metadata(&path).unwrap().len(), sha256_file(&path)));
            }
        }
    }
    rows.sort();
    let body = rows.iter().map(|(path, size, hash)| format!("{path}\t{size}\t{hash}")).collect::<Vec<_>>().join("\n");
    let digest = format!("{:x}", sha2::Sha256::digest(body.as_bytes()));
    let mut out = Map::new();
    out.insert("root".into(), json!(root.to_string_lossy()));
    out.insert("files".into(), json!(rows.len()));
    out.insert("bytes".into(), json!(rows.iter().map(|(_, size, _)| size).sum::<u64>()));
    out.insert("tree_sha256".into(), json!(digest));
    out.insert("entries".into(), json!(rows.iter().map(|(path, size, hash)| json!([path, size, hash])).collect::<Vec<_>>()));
    out
}

fn copy_tree(source: &Path, destination: &Path) {
    std::fs::create_dir_all(destination).unwrap();
    for entry in std::fs::read_dir(source).unwrap() {
        let entry = entry.unwrap();
        let target = destination.join(entry.file_name());
        if entry.path().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).unwrap();
        }
    }
}

/// `project_copy`: copy and prove byte-identity; refuses an existing destination or a moved source.
pub fn project_copy(source: &Path, destination: &Path) -> Result<Map<String, Value>, String> {
    let before = tree_hash(source);
    if destination.exists() {
        return Err(format!("{} exists; refusing to overwrite", destination.display()));
    }
    copy_tree(source, destination);
    let copy = tree_hash(destination);
    let after = tree_hash(source);
    if copy["tree_sha256"] != before["tree_sha256"] {
        return Err("copy differs from the source".to_string());
    }
    if after["tree_sha256"] != before["tree_sha256"] {
        return Err("the source changed while it was copied".to_string());
    }
    let mut out = Map::new();
    out.insert("source".into(), json!(source.to_string_lossy()));
    out.insert("destination".into(), json!(destination.to_string_lossy()));
    out.insert("files".into(), before["files"].clone());
    out.insert("bytes".into(), before["bytes"].clone());
    out.insert("tree_sha256".into(), before["tree_sha256"].clone());
    out.insert("source_unchanged".into(), json!(true));
    Ok(out)
}
