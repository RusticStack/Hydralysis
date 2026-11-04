//! What an agent reads from the PE listings: where they continue, whether more exists, and that the rows do not change with
//! the page size. `tests/test_rust_parity.py` compares every line to the Python tools; `tests/test_agent_surface.py` is the
//! Python side of these.

use hy_query::{Image, tools};
use std::path::Path;

const MORE: &str = "[limit reached; results may be incomplete] truncated=true next_cursor=";

fn flow() -> Image {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../hy-static/tests/fixtures/flow_fixture.exe");
    Image::from_vec("flow_fixture.exe", std::fs::read(path).unwrap()).unwrap()
}

fn rows(text: &str) -> Vec<String> {
    text.lines().filter(|line| line.starts_with("rva:")).map(str::to_string).collect()
}

fn next_cursor(text: &str) -> Option<i64> {
    text.lines().find_map(|line| line.strip_prefix(MORE)).map(|value| value.parse().unwrap())
}

/// One listing: `(limit, cursor)` to the reply text.
type Page<'a> = Box<dyn FnMut(i64, i64) -> String + 'a>;

fn walk(limit: i64, mut page: impl FnMut(i64, i64) -> String) -> Vec<String> {
    let (mut all, mut cursor) = (Vec::new(), 0);
    loop {
        let text = page(limit, cursor);
        all.extend(rows(&text));
        match next_cursor(&text) {
            Some(next) => cursor = next,
            None => return all,
        }
    }
}

#[test]
fn following_next_cursor_gives_the_whole_listing_once() {
    let image = flow();
    let mut listing: Vec<(&str, Page)> = vec![
        ("imports", Box::new(|limit, cursor| tools::imports_text(&image, limit, "", cursor).unwrap())),
        ("sigscan", Box::new(|limit, cursor| tools::sigscan(&image, "48 89 5C 24 ??", limit, cursor).unwrap())),
        ("strings", Box::new(|limit, cursor| tools::find_strings(&image, "^[a-z]{5,}$", limit, cursor, 4).unwrap())),
        ("callers", Box::new(|limit, cursor| tools::callers(&image, 0x1000, limit, cursor).unwrap())),
        ("xrefs", Box::new(|limit, cursor| tools::xrefs(&image, 0x10008, limit, cursor).unwrap())),
    ];
    for (name, page) in &mut listing {
        let whole = rows(&page(200, 0));
        assert!(!whole.is_empty() && whole.len() < 200, "{name}: {}", whole.len());
        assert_eq!(walk(3, page), whole, "{name}");
    }
}

#[test]
fn a_page_that_holds_everything_is_not_marked_truncated() {
    let image = flow();
    let count = rows(&tools::imports_text(&image, 200, "", 0).unwrap()).len() as i64;
    assert_eq!(next_cursor(&tools::imports_text(&image, count, "", 0).unwrap()), None);
    assert_eq!(next_cursor(&tools::imports_text(&image, count - 1, "", 0).unwrap()), Some(count - 1));
}

#[test]
fn a_filter_that_matches_nothing_says_so() {
    let text = tools::imports_text(&flow(), 80, "NoSuchImport", 0).unwrap();
    assert!(text.ends_with("(no imports match NoSuchImport)"), "{text}");
}

#[test]
fn xrefs_finds_the_calls_through_an_import_slot() {
    assert!(!rows(&tools::xrefs(&flow(), 0x10008, 40, 0).unwrap()).is_empty());
}

#[test]
fn strings_lists_data_sections_first_and_keeps_the_floor() {
    let image = flow();
    let all = rows(&tools::find_strings(&image, ".", 40, 0, 4).unwrap());
    assert_eq!(all.len(), 40);
    assert!(!all[0].starts_with("rva:0x1000 "), "{}", all[0]);
    let long = rows(&tools::find_strings(&image, "^[a-z]+$", 200, 0, 8).unwrap());
    assert!(!long.is_empty());
    assert!(long.iter().all(|row| row.split(' ').next_back().unwrap().len() >= 8));
}

#[test]
fn functions_enumerates_pdata() {
    let text = tools::functions_text(&flow(), 2, 0).unwrap();
    assert!(text.contains("341 pdata function(s); leaf functions have no row; limit 2"), "{text}");
    assert_eq!(rows(&text), ["rva:0x1030-0x1075 size 0x45", "rva:0x10f0-0x1271 size 0x181"]);
    assert_eq!(next_cursor(&text), Some(2));
}

#[test]
fn callees_of_a_leaf_stop_at_its_padding() {
    let text = tools::callees(&flow(), 0x1000, 30, 0).unwrap();
    assert!(text.contains("stops at int3 padding") && text.contains("0 decoded direct call(s)"), "{text}");
}

#[test]
fn disasm_says_where_to_continue() {
    let text = tools::disasm(&flow(), 0x1000, 2).unwrap();
    assert!(text.lines().last().unwrap().starts_with("[count reached; continue at rva:0x"), "{text}");
}

#[test]
fn the_header_is_two_lines() {
    let text = tools::imports_text(&flow(), 1, "", 0).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert!(lines[0].starts_with("# exe ") && lines[1].starts_with("# bits ") && !lines[2].starts_with('#'), "{text}");
}
