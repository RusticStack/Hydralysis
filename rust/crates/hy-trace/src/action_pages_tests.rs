//! Pages of reports at the size of a real session (200,000 engine rows), against the report built whole.

use super::super::{Engine, EngineFailure, Runtime, State, Stop, Tool};
use super::{Cursor, PAIR_LISTS, Pager, Shared, answer, cut_within, longest_within, report_lists};
use crate::shape::{MAX_REPLY_BYTES, json_len, shape_owned};
use serde_json::{Map, Value, json};

#[path = "action_pages_scale.rs"]
mod scale;

use scale::{KINDS, NoRuntime, Workload, workload};

const ROWS: usize = 200_000;

fn lists_of(work: &Workload) -> &'static [&'static [&'static str]] {
    match work.options.get("report").and_then(Value::as_str) {
        Some(kind) => report_lists(kind),
        None => PAIR_LISTS,
    }
}

fn command(work: &Workload) -> &'static str {
    if work.action == "diff" { "trace_diff" } else { "trace_query" }
}

fn at<'v>(value: &'v Value, path: &[&str]) -> Option<&'v Value> {
    path.iter().try_fold(value, |value, key| value.get(*key))
}

fn at_mut<'v>(value: &'v mut Value, path: &[&str]) -> Option<&'v mut Value> {
    path.iter().try_fold(value, |value, key| value.get_mut(*key))
}

fn length(list: Option<&Value>) -> usize {
    match list {
        Some(Value::Array(rows)) => rows.len(),
        Some(Value::Object(rows)) => rows.len(),
        _ => 0,
    }
}

/// Rows FROM.. of LIST, at most COUNT of them, as the list they came from.
fn window(list: &Value, from: usize, count: usize) -> Value {
    match list {
        Value::Array(rows) => Value::Array(rows.iter().skip(from).take(count).cloned().collect()),
        Value::Object(rows) => Value::Object(rows.iter().skip(from).take(count).map(|(key, row)| (key.clone(), row.clone())).collect()),
        other => other.clone(),
    }
}

fn rows_in(list: &Value) -> Vec<&Value> {
    match list {
        Value::Array(rows) => rows.iter().collect(),
        Value::Object(rows) => rows.values().collect(),
        _ => Vec::new(),
    }
}

/// VALUE with each of its LISTS emptied.
fn skeleton(value: &Value, lists: &[&[&str]]) -> Value {
    let mut out = value.clone();
    for path in lists {
        if let Some(slot) = at_mut(&mut out, path) {
            *slot = window(slot, 0, 0);
        }
    }
    out
}

/// The options of WORK with EXTRA.
fn options(work: &Workload, extra: &Value) -> Map<String, Value> {
    let mut options = work.options.clone();
    options.extend(extra.as_object().expect("options").clone());
    options
}

/// The report the tool pages: built whole, before any shaping.
fn whole(work: &Workload, extra: &Value) -> Value {
    let state = State::default();
    let settings = json!({});
    let tool = Tool { engine: &work.engine, runtime: &NoRuntime, state: &state, settings: &settings };
    let options = options(work, extra);
    let built = if work.action == "diff" { tool.pair("s1", "s2", &options) } else { tool.report("s1", &options) };
    built.unwrap_or_else(|stop| panic!("the report is built: {stop:?}"))
}

/// PAGE is the window of FULL at OFFSET: it fits, its lists are that window of FULL's, its `bounds.truncated` counts
/// the rows it does not hold, and every member that is no list of rows is FULL's. Its rows.
fn check_page(full: &Value, page: &Value, lists: &[&[&str]], offset: usize) -> usize {
    check_page_of(full, &skeleton(full, lists), page, lists, offset)
}

/// [`check_page`] with the skeleton of FULL made once.
fn check_page_of(full: &Value, bare: &Value, page: &Value, lists: &[&[&str]], offset: usize) -> usize {
    assert!(page.get("error").is_none(), "{}", page["message"]);
    assert!(json_len(page) <= MAX_REPLY_BYTES, "a page fits: {}", json_len(page));
    let rows = usize::try_from(page["page"]["rows"].as_u64().expect("the page says its rows")).unwrap();
    assert_eq!(page["page"]["offset"], json!(offset));
    // a page whose rows do not fit alone holds them with the lists inside them cut to the same length
    let inner = page["page"]
        .get("note")
        .map(|_| lists.iter().filter_map(|path| at(page, path)).flat_map(rows_in).map(longest_within).max().expect("a cut page has rows"));
    for path in lists {
        let Some(all) = at(full, path) else { continue };
        let label = path.join(".");
        let mut expected = window(all, offset, rows);
        if let Some(most) = inner {
            let (mut label, mut cut) = (String::new(), Vec::new());
            expected = match expected {
                Value::Array(rows) => Value::Array(rows.iter().map(|row| cut_within(row, most, &mut label, &mut cut)).collect()),
                Value::Object(rows) => {
                    Value::Object(rows.iter().map(|(key, row)| (key.clone(), cut_within(row, most, &mut label, &mut cut))).collect())
                }
                other => other,
            };
        }
        assert!(at(page, path) == Some(&expected), "{label} at {offset}: the page holds other rows");
        assert_eq!(page["page"]["of"][&label], json!(length(Some(all))), "{label}");
        let cut = (length(Some(all)) - length(Some(&expected))) as u64;
        assert_eq!(page["bounds"]["truncated"].get(&label).and_then(Value::as_u64).unwrap_or(0), cut, "{label}");
    }
    let members: Map<String, Value> =
        full.as_object().unwrap().keys().map(|key| (key.clone(), page.get(key).cloned().unwrap_or(Value::Null))).collect();
    assert!(skeleton(&Value::Object(members), lists) == *bare, "the page keeps every member that is no list");
    assert_eq!(page["bounds"]["complete"], json!(false));
    assert!(page["coverage"].is_object());
    assert_eq!(page["truncated"] == json!(true), page.get("next_cursor").is_some());
    rows
}

/// Page FULL from its first row to its last as the tool pages it. The number of pages.
fn page_through(work: &Workload, full: &Value, explicit: Option<usize>) -> usize {
    let lists = lists_of(work);
    let longest = lists.iter().map(|path| length(at(full, path))).max().unwrap_or(0);
    let mut pager = Pager::new(full.clone(), lists, None, Some("s1"), command(work), explicit.unwrap_or(25), Vec::new());
    let bare = skeleton(full, lists);
    let (mut offset, mut pages) = (0, 0);
    loop {
        pager.at(offset);
        let page = pager.answer(explicit.is_some());
        let rows = check_page_of(full, &bare, &page, lists, offset);
        if let Some(most) = explicit {
            assert!(rows <= most);
        }
        // only a footprint has rows too large alone (each holds every write of the session)
        assert!(page["page"].get("note").is_none() || work.options.get("report") == Some(&json!("footprint")));
        if page["page"].get("note").is_none() && page["truncated"] == json!(true) && explicit.is_none_or(|most| rows < most) {
            assert!(!pager.page(rows + 1, None).1, "a page holds the most rows that fit: {rows} at {offset}");
        }
        pages += 1;
        offset += rows;
        if page["truncated"] == json!(false) {
            assert_eq!(offset, longest, "the last page ends the rows");
            return pages;
        }
        assert!(rows > 0, "a page that is not the last has rows");
        let cursor = Cursor::parse(page["next_cursor"].as_str().unwrap()).expect("a cursor");
        assert_eq!((cursor.offset, cursor.digest), (offset, pager.digest));
    }
}

/// The first page through the tool, the second through its cursor, then every page to the end.
fn pages_at_scale(kind: &str) {
    let work = workload(kind, ROWS);
    let full = whole(&work, &json!({}));
    let lists = lists_of(&work);
    assert!(json_len(&full) > 100 * MAX_REPLY_BYTES, "{kind} is a large report");
    assert!(full.get("events_cut").is_none(), "{kind}: a session of as many rows as a report reads is read whole");
    let first = work.run(&json!({})).expect("a page");
    check_page(&full, &first, lists, 0);
    let cited = first["citations"].as_array().expect("citations");
    // the rows of a discovery and of a pairing name no event the citations take
    assert_eq!(cited.is_empty(), matches!(kind, "discovery" | "pair"), "{kind} cites the events its rows name");
    if kind == "footprint" {
        // four rows, each too large alone: one page holds them all, the lists inside them cut
        assert_eq!(first["truncated"], json!(false));
        assert_eq!(page_through(&work, &full, None), 1);
        // the cursor of a later page holds the digest of the report: built again, the report is the same
        assert!(whole(&work, &json!({})) == full);
        return;
    }
    assert_eq!(first["truncated"], json!(true));
    let second = work.run(&json!({"cursor": first["next_cursor"]})).expect("the next page");
    let asked = options(&work, &json!({"cursor": first["next_cursor"]}));
    assert!(second == answer(full.clone(), lists, None, &asked, Some("s1"), command(&work), 25).unwrap());
    check_page(&full, &second, lists, usize::try_from(first["page"]["rows"].as_u64().unwrap()).unwrap());
    assert!(page_through(&work, &full, None) > 1);
}

#[test]
fn survival_at_scale_pages() {
    pages_at_scale("survival");
}

#[test]
fn writers_at_scale_pages() {
    pages_at_scale("writers");
}

#[test]
fn bypass_at_scale_pages() {
    pages_at_scale("bypass");
}

#[test]
fn links_at_scale_pages() {
    pages_at_scale("links");
}

#[test]
fn footprint_at_scale_pages() {
    pages_at_scale("footprint");
}

#[test]
fn names_at_scale_pages() {
    pages_at_scale("names");
}

#[test]
fn discovery_at_scale_pages() {
    pages_at_scale("discovery");
}

#[test]
fn pair_at_scale_pages() {
    pages_at_scale("pair");
}

#[test]
fn small_reports_are_answered_whole_as_before() {
    for kind in KINDS {
        for rows in [0, 40] {
            for extra in [json!({}), json!({"limit": 3})] {
                let work = workload(kind, rows);
                let full = whole(&work, &extra);
                let limit = if extra.get("limit").is_some() { 3 } else { 25 };
                let before = shape_owned(full, Some("s1"), command(&work), limit, None);
                assert!(before.get("error").is_none(), "{kind} {rows} fits");
                assert!(work.run(&extra).unwrap() == before, "{kind} {rows} {extra}");
            }
        }
    }
}

#[test]
fn a_limit_bounds_the_rows_of_each_page() {
    let work = workload("links", 3000);
    let full = whole(&work, &json!({}));
    let lists = lists_of(&work);
    let first = work.run(&json!({"limit": 7})).unwrap();
    assert_eq!(check_page(&full, &first, lists, 0), 7);
    assert_eq!(first["next_cursor"].as_str().unwrap().split('.').next(), Some("7"));
    let longest = lists.iter().map(|path| length(at(&full, path))).max().unwrap();
    assert_eq!(page_through(&work, &full, Some(50)), longest.div_ceil(50));
}

#[test]
fn a_cursor_of_another_answer_is_refused() {
    let work = workload("discovery", 20_000);
    let first = work.run(&json!({})).unwrap();
    let cursor = first["next_cursor"].clone();
    // other params: another answer
    let refused = work.run(&json!({"cursor": cursor, "params": {"candidates": []}})).unwrap_err();
    assert!(matches!(&refused, Stop::Answer(found) if found["error"] == "stale_cursor"), "{refused:?}");
    // the same question at another revision
    work.engine.revision.set(8);
    let refused = work.run(&json!({"cursor": cursor})).unwrap_err();
    let Stop::Answer(found) = refused else { panic!("a refusal") };
    assert!(found["message"].as_str().unwrap().contains("next: ask again without options.cursor"));
    // asked again without the cursor, the pages start over
    let again = work.run(&json!({})).unwrap();
    assert_eq!(again["page"]["offset"], json!(0));
    assert_ne!(again["next_cursor"], cursor);
    for bad in [json!("7"), json!("x.0000000000000000"), json!(7), json!(["7"])] {
        assert!(matches!(work.run(&json!({"cursor": bad})), Err(Stop::Raise { kind, .. }) if kind == "ValueError"), "{bad}");
    }
}

#[test]
fn a_cursor_at_the_end_answers_no_rows_and_no_cursor() {
    let work = workload("discovery", 20_000);
    let full = whole(&work, &json!({}));
    let first = work.run(&json!({})).unwrap();
    let digest = first["next_cursor"].as_str().unwrap().split_once('.').unwrap().1.to_owned();
    let end = work.run(&json!({"cursor": format!("20000.{digest}")})).unwrap();
    assert_eq!(check_page(&full, &end, lists_of(&work), 20_000), 0);
    assert_eq!(end["truncated"], json!(false));
    let past = work.run(&json!({"cursor": format!("99999.{digest}")})).unwrap();
    assert_eq!(past["page"]["rows"], json!(0));
    assert_eq!(past["truncated"], json!(false));
}

/// Each row of a footprint holds every write of the session: no row fits alone, so the lists inside the rows are cut.
#[test]
fn a_row_too_large_alone_has_the_lists_inside_it_cut_and_says_so() {
    let work = workload("footprint", 50_000);
    let full = whole(&work, &json!({}));
    let page = work.run(&json!({})).unwrap();
    assert!(page.get("error").is_none());
    assert!(json_len(&page) <= MAX_REPLY_BYTES);
    let caused = page["result"]["caused"].as_array().unwrap();
    assert!(!caused.is_empty());
    let kept = caused[0]["attribution"].as_array().unwrap().len();
    let writes = full["result"]["caused"][0]["attribution"].as_array().unwrap();
    assert!(kept > 0 && kept < writes.len());
    for (index, row) in caused.iter().enumerate() {
        let mut whole_row = full["result"]["caused"][index].clone();
        whole_row["attribution"] = Value::Array(writes[..kept].to_vec());
        assert_eq!(row, &whole_row, "a cut row is the head of the row");
    }
    let cut = page["bounds"]["truncated"]["result.caused[].attribution"].as_u64().unwrap();
    assert_eq!(cut, ((writes.len() - kept) * caused.len()) as u64);
    assert!(page["page"]["note"].as_str().unwrap().contains("next: narrow the question"));
    // the lists of rows still page
    assert_eq!(page["result"]["verdict"], full["result"]["verdict"]);
    assert_eq!(page["result"]["removal"], full["result"]["removal"]);
}

/// A failure of the report is answered as before, at any size.
#[test]
fn a_report_that_fails_still_fails() {
    let work = workload("survival", 20_000);
    let failed = work.run(&json!({"params": {"field": "Actor.speed"}})).unwrap_err();
    let small = workload("survival", 10).run(&json!({"params": {"field": "Actor.speed"}})).unwrap_err();
    assert_eq!(failed, small);
}

/// A session longer than a report reads: the reply says where the report stopped, how many events it left, and how to
/// narrow the question; every page carries it.
#[test]
fn a_report_that_stops_before_the_session_ends_says_so() {
    let work = workload("links", 250_000);
    let first = work.run(&json!({})).unwrap();
    let cut = &first["events_cut"];
    assert_eq!(cut["read"], json!(200_000));
    assert_eq!(cut["unread"], json!(50_000));
    assert_eq!(cut["last_read"], json!("e199999"));
    assert!(cut["next"].as_str().unwrap().contains("the 50000 after e199999 are in none of its rows"));
    assert!(cut["next"].as_str().unwrap().contains("next: narrow the question with options.kinds"));
    assert_eq!(first["events_read"], json!(200_000));
    assert_eq!(first["bounds"]["truncated"]["events_cut"], json!(50_000));
    assert_eq!(first["bounds"]["complete"], json!(false));
    let second = work.run(&json!({"cursor": first["next_cursor"]})).unwrap();
    assert_eq!(second["events_cut"], *cut);
    assert_eq!(second["bounds"]["truncated"]["events_cut"], json!(50_000));
    // a report that fits one reply says it too
    let narrow = work.run(&json!({"kinds": ["core.function.enter"]})).unwrap();
    assert!(narrow.get("events_cut").is_none(), "125,000 rows of one kind are read whole");
}

#[test]
fn a_pairing_that_stops_before_a_session_ends_says_which() {
    // the owner holds 210,020 rows, the replica 140,020
    let work = workload("pair", 350_000);
    let page = work.run(&json!({})).unwrap();
    let cut = &page["events_cut"];
    assert_eq!(cut["owner"]["read"], json!(200_000));
    assert_eq!(cut["owner"]["unread"], json!(10_020));
    assert!(cut["owner"]["next"].as_str().unwrap().contains("next: pair shorter captures"));
    assert!(cut.get("replica").is_none());
    assert_eq!(page["bounds"]["truncated"]["events_cut.owner"], json!(10_020));
}

/// A footprint of PATHS caused rows and WRITES attributed writes, without the attribution in its rows, and that attribution.
fn footprint_parts_of(paths: usize, writes: usize) -> (Value, Value) {
    let caused: Vec<Value> = (0..paths)
        .map(|path| {
            json!({"path": format!("HKCU\\Software\\App\\value{path:05}"), "change": "added", "survives_removal": path % 3 == 0,
                   "classification": "intervention-caused, gone with the intervention"})
        })
        .collect();
    let attribution: Vec<Value> =
        (0..writes).map(|write| json!({"event_id": format!("e{write}"), "site": format!("app.exe+0x{write:x}")})).collect();
    let reply = json!({"report": "footprint", "result": {"ordinary": ["a.cfg"], "caused": caused, "removal": {"verdict": "round-trips"},
                       "verdict": "caused"}, "events_read": writes, "revision": 7});
    (reply, Value::Array(attribution))
}

/// Every page of the report with its attribution held once is the page of the report built whole, from the first page
/// to the last through each one's cursor; only the cursor's digest differs.
#[test]
fn an_attribution_held_once_pages_as_the_whole_report() {
    let lists = report_lists("footprint");
    // fits whole; many rows that page; rows too large alone
    for (paths, writes) in [(3, 4), (2_000, 3), (40, 5_000)] {
        let (bare, attribution) = footprint_parts_of(paths, writes);
        let shared = || Some(Shared { list: &["result", "caused"], key: "attribution", value: attribution.clone() });
        let mut whole = bare.clone();
        shared().unwrap().expand(&mut whole);
        let (mut held_cursor, mut whole_cursor, mut pages) = (Value::Null, Value::Null, 0);
        loop {
            let ask = |cursor: &Value| -> Map<String, Value> {
                let mut options = Map::new();
                options.insert("report".into(), json!("footprint"));
                if !cursor.is_null() {
                    options.insert("cursor".into(), cursor.clone());
                }
                options
            };
            let held = answer(bare.clone(), lists, shared(), &ask(&held_cursor), Some("s1"), "trace_query", 25).unwrap();
            let built = answer(whole.clone(), lists, None, &ask(&whole_cursor), Some("s1"), "trace_query", 25).unwrap();
            let strip = |page: &Value| {
                let mut page = page.clone();
                page.as_object_mut().unwrap().remove("next_cursor");
                page
            };
            assert!(strip(&held) == strip(&built), "{paths} paths, {writes} writes: page {pages} differs");
            assert_eq!(held.get("next_cursor").is_some(), built.get("next_cursor").is_some());
            pages += 1;
            if held["truncated"] != json!(true) {
                break;
            }
            held_cursor = held["next_cursor"].clone();
            whole_cursor = built["next_cursor"].clone();
        }
        assert_eq!(pages == 1, paths == 3, "{paths} paths, {writes} writes: {pages} pages");
    }
}
