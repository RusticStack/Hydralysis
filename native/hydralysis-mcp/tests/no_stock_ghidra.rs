//! Hydralysis never uses a stock Ghidra: the shipped source and skills do not even name its hooks.
//!
//! Port of `tests/test_no_stock_ghidra.py`; see that file's history for the contract. The only place in the shipped
//! source allowed to name the old stock-Ghidra settings is the notice that tells a user they are ignored
//! (`ignored` in `rust/crates/hy-orch/src/backends.rs`).

use std::path::{Path, PathBuf};

fn repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

fn forbidden(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    lower.contains("ghidra_install_dir")
        || lower.contains("analyzeheadless")
        || lower.contains("ghidra_dir")
}

fn notice_lines(repo: &Path) -> (usize, usize) {
    let file = repo.join("rust/crates/hy-orch/src/backends.rs");
    let text = std::fs::read_to_string(&file).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    for (index, line) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("fn ignored(")
            || trimmed.starts_with("pub fn ignored(")
            || trimmed.starts_with("pub(crate) fn ignored(")
        {
            let mut end = index + 1;
            while end < lines.len() && lines[end] != "}" {
                end += 1;
            }
            return (index + 1, end + 1); // 1-based inclusive, matching the Python range
        }
    }
    panic!("backends.rs no longer defines ignored");
}

fn text_files_under(root: &Path, out: &mut Vec<PathBuf>) {
    const TEXT_SUFFIXES: [&str; 10] = [
        ".rs", ".py", ".java", ".md", ".json", ".txt", ".toml", ".cfg", ".ps1", ".sh",
    ];
    if root.is_file() {
        out.push(root.to_path_buf());
        return;
    }
    for entry in walkdir(root) {
        if entry.is_file()
            && entry.extension().is_some_and(|ext| {
                TEXT_SUFFIXES.contains(&format!(".{}", ext.to_string_lossy()).as_str())
            })
            && !entry.components().any(|c| c.as_os_str() == "__pycache__")
        {
            out.push(entry);
        }
    }
}

fn walkdir(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else {
                    out.push(path);
                }
            }
        }
    }
    out.sort();
    out
}

fn hits(path: &Path) -> Vec<(usize, String)> {
    let text = std::fs::read_to_string(path).unwrap_or_else(|_| String::new());
    text.lines()
        .enumerate()
        .filter(|(_, line)| forbidden(line))
        .map(|(i, line)| (i + 1, line.to_string()))
        .collect()
}

#[test]
fn no_stock_ghidra_hook_is_named_outside_the_ignored_notice() {
    let repo = repository();
    let (notice_start, notice_end) = notice_lines(&repo);
    let notice_file = repo
        .join("rust/crates/hy-orch/src/backends.rs")
        .canonicalize()
        .unwrap();

    let mut roots: Vec<PathBuf> = vec![
        repo.join("native/hydralysis-mcp/src"),
        repo.join("native/hydralysis-mcp/resources"),
        repo.join("skills"),
    ];
    for entry in std::fs::read_dir(repo.join("rust/crates"))
        .unwrap()
        .flatten()
    {
        let src = entry.path().join("src");
        if src.is_dir() {
            roots.push(src);
        }
    }

    let mut files = Vec::new();
    for root in &roots {
        text_files_under(root, &mut files);
    }
    let mut found = Vec::new();
    for path in &files {
        let text = std::fs::read_to_string(path).unwrap_or_default();
        for (number, line) in text.lines().enumerate() {
            let number = number + 1;
            if forbidden(line) {
                let in_notice = path.canonicalize().unwrap() == notice_file
                    && number >= notice_start
                    && number <= notice_end;
                if !in_notice {
                    found.push(format!(
                        "{}:{}: {}",
                        path.strip_prefix(&repo).unwrap().display(),
                        number,
                        line.trim()
                    ));
                }
            }
        }
    }
    assert!(
        files.len() > 20,
        "the scan found no shipped files; the roots moved"
    );
    assert!(
        found.is_empty(),
        "stock Ghidra hooks must not appear outside hy-orch backends::ignored:\n{}",
        found.join("\n")
    );
}

#[test]
fn docs_and_tools_do_not_name_stock_ghidra_hooks_outside_the_allow_list() {
    let repo = repository();
    const ALLOWED_FILES: [&str; 3] = [
        "docs/golden-harness.md",
        "tools/golden.py",
        "tools/golden/GoldenExport.java",
    ];
    const ALLOWED_NOTICE_FILES: [&str; 2] = ["README.md", "THIRD_PARTY.md"];

    let mut files = Vec::new();
    for root in ["README.md", "THIRD_PARTY.md", "docs", "tools"] {
        text_files_under(&repo.join(root), &mut files);
    }
    let mut found = Vec::new();
    for path in &files {
        let relative = path
            .strip_prefix(&repo)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        if ALLOWED_FILES.contains(&relative.as_str()) {
            continue;
        }
        for (number, line) in hits(path) {
            if ALLOWED_NOTICE_FILES.contains(&relative.as_str())
                && line.to_ascii_lowercase().contains("ignored")
            {
                continue;
            }
            found.push(format!("{relative}:{number}: {}", line.trim()));
        }
    }
    assert!(
        files.len() > 15,
        "the scan found too few documents; the roots moved"
    );
    assert!(
        found.is_empty(),
        "stock Ghidra hooks must not appear in docs/tools:\n{}",
        found.join("\n")
    );
}

#[test]
fn the_allow_list_has_no_stale_entries() {
    let repo = repository();
    for relative in [
        "docs/golden-harness.md",
        "tools/golden.py",
        "tools/golden/GoldenExport.java",
    ] {
        let path = repo.join(relative);
        assert!(
            path.is_file(),
            "{relative} is allow-listed but no longer exists",
            relative = relative
        );
        assert!(
            !hits(&path).is_empty(),
            "{relative} no longer names a stock hook; remove it from the allow list",
            relative = relative
        );
    }
    for relative in ["README.md", "THIRD_PARTY.md"] {
        let noticed = hits(&repo.join(relative))
            .into_iter()
            .any(|(_, line)| line.to_ascii_lowercase().contains("ignored"));
        assert!(
            noticed,
            "{relative} no longer carries its 'ignored' notice",
            relative = relative
        );
    }
}

#[test]
fn the_notice_is_the_only_place_and_it_does_exist() {
    let repo = repository();
    let (start, end) = notice_lines(&repo);
    let text = std::fs::read_to_string(repo.join("rust/crates/hy-orch/src/backends.rs")).unwrap();
    let body: String = text
        .lines()
        .skip(start - 1)
        .take(end - start + 1)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        body.contains("GHIDRA_INSTALL_DIR"),
        "the notice must name GHIDRA_INSTALL_DIR"
    );
    assert!(
        body.contains("ghidra_dir"),
        "the notice must name ghidra_dir"
    );
}
