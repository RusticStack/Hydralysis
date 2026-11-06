//! What each [`Durability`] level forces, and in what order, read from the IO trace. A kill test cannot show this: a killed process loses
//! nothing the OS accepted, so only the flushes themselves say what a power cut would keep. Its own test binary because the trace's folder
//! is read once per process.

use std::path::Path;

use hy_core::fsio::{Durability, atomic_write_as};
use hy_core::sealed::{write_sealed, write_sealed_as};
use serde_json::json;

/// `(kind, file name without its temporary suffix)` of what the trace holds so far.
fn events(folder: &Path) -> Vec<(String, String)> {
    let text = std::fs::read_to_string(folder.join(format!("{}.tsv", std::process::id()))).unwrap_or_default();
    text.lines()
        .filter_map(|line| {
            let mut parts = line.split('\t').skip(2);
            let (kind, name) = (parts.next()?.to_string(), parts.next()?);
            let name = Path::new(name).file_name()?.to_string_lossy().into_owned();
            let name = if name.ends_with(".tmp") { name.split('.').take(2).collect::<Vec<_>>().join(".") + ".tmp" } else { name };
            (kind.starts_with("flush") || kind == "rename").then_some((kind, name))
        })
        .collect()
}

fn since(folder: &Path, seen: &mut usize) -> Vec<(String, String)> {
    let all = events(folder);
    let fresh = all[*seen..].to_vec();
    *seen = all.len();
    fresh
}

fn pairs(rows: &[(&str, &str)]) -> Vec<(String, String)> {
    rows.iter().map(|(kind, name)| ((*kind).to_string(), (*name).to_string())).collect()
}

#[test]
fn each_level_forces_what_it_promises_in_order() {
    let base = std::env::temp_dir().join(format!("hy-core-flush-{}", uuid::Uuid::new_v4().simple()));
    let (trace, work) = (base.join("trace"), base.join("work"));
    std::fs::create_dir_all(&trace).expect("a folder");
    std::fs::create_dir_all(&work).expect("a folder");
    // SAFETY: this binary's only test sets them before anything reads the environment.
    unsafe {
        std::env::set_var("HYDRALYSIS_TEST_MODE", "1");
        std::env::set_var("HYDRALYSIS_IO_TRACE", &trace);
    }
    let mut seen = 0;
    let file = work.join("a.json");

    atomic_write_as(&file, b"1", "p", Durability::Acknowledged).expect("written");
    let expected = pairs(&[("flush-data", "a.json.tmp"), ("rename", "a.json"), ("flush-name", "a.json")]);
    assert_eq!(since(&trace, &mut seen), expected, "the bytes are on the disk before the rename, the name after it");

    atomic_write_as(&file, b"2", "p", Durability::Whole).expect("written");
    let expected = pairs(&[("flush-data", "a.json.tmp"), ("rename", "a.json")]);
    assert_eq!(since(&trace, &mut seen), expected, "the old version or the whole new one");

    atomic_write_as(&file, b"3", "p", Durability::Cached).expect("written");
    assert_eq!(since(&trace, &mut seen), pairs(&[("rename", "a.json")]));

    let record = work.join("r.json");
    write_sealed(&record, &json!({"v": 1}), Some(2), None, None).expect("written");
    let _ = since(&trace, &mut seen);
    write_sealed(&record, &json!({"v": 2}), Some(2), None, None).expect("written");
    let expected = pairs(&[("rename", "r.json.bak"), ("flush-data", "r.json.tmp"), ("rename", "r.json"), ("flush-name", "r.json")]);
    assert_eq!(
        since(&trace, &mut seen),
        expected,
        "the previous version stays on the disk until the new one is whole, so its copy is not forced"
    );

    write_sealed_as(&record, &json!({"v": 3}), Some(2), None, None, Durability::Whole).expect("written");
    let expected = pairs(&[("rename", "r.json.bak"), ("flush-data", "r.json.tmp"), ("rename", "r.json")]);
    assert_eq!(since(&trace, &mut seen), expected);
    let _ = std::fs::remove_dir_all(&base);
}
