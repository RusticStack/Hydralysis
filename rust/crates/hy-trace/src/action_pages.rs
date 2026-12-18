//! A report's reply in pages.
//!
//! A report is built whole (its lists are known only once every event is read), and its rows sit under `result`, where
//! [`shape_owned`] cuts nothing. A report whose reply does not fit [`MAX_REPLY_BYTES`] is answered one page at a time:
//! every list of rows the report has is cut to the same window `[offset, offset + rows)`, the most rows that fit (no
//! more than `limit` when the caller gave one), and every other member (counts, verdicts, summaries, coverage) is kept
//! whole. The page says `truncated` while rows remain and gives `next_cursor`, which the caller passes back as
//! `options.cursor`.
//!
//! The cursor holds the window's offset and a digest of the whole reply, so the pages of one chain are cuts of one
//! answer: a call whose report differs (new events, another revision, other options) is refused rather than paged.
//!
//! A row too large for a page of its own has the lists inside it cut to their first items. Those cuts are named in
//! `bounds.truncated`; no cursor pages them.

use super::{Step, Stop};
use crate::pyfmt::json_string_len;
use crate::shape::{MAX_REPLY_BYTES, json_len, shape_cut, too_large};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

/// The lists of rows of a pairing, as paths from the reply's root. `objects` is an object: its members are its rows.
pub(super) const PAIR_LISTS: &[&[&str]] = &[&["objects"], &["owner_only"], &["replica_only"]];

/// The lists of rows of each report. A list the builder bounds itself (`bypasses`, `representatives`) is no row list.
pub(super) fn report_lists(report: &str) -> &'static [&'static [&'static str]] {
    match report {
        "survival" => &[&["result", "per_frame"], &["result", "overwriters"]],
        "writers" => &[&["result", "observed"], &["result", "may_access"], &["result", "unresolved"]],
        "bypass" => &[&["result", "edges", "observed"], &["result", "edges", "unobserved_candidates"]],
        "links" => &[&["result", "links"], &["result", "unlinked"]],
        "footprint" => &[
            &["result", "caused"],
            &["result", "ordinary"],
            &["result", "removal", "paths"],
            &["result", "removal", "ignored_ordinary"],
            &["result", "round_trip", "dropped"],
            &["result", "round_trip", "changed"],
            &["result", "round_trip", "appeared"],
        ],
        "names" => &[&["result", "annotations"], &["result", "dictionary", "collisions"]],
        "discovery" => &[
            &["result", "exercised_behavior", "items"],
            &["result", "unobserved_candidates", "items"],
            &["result", "observation_gaps", "items"],
        ],
        _ => &[],
    }
}

/// A member every row of one list holds with the same value (the writes a footprint attributes to each path). The
/// report holds it once: only the rows a page shows get it, as their last member, so the rows are never all built.
pub(super) struct Shared {
    pub(super) list: &'static [&'static str],
    pub(super) key: &'static str,
    pub(super) value: Value,
}

impl Shared {
    fn rows_mut<'a>(&self, reply: &'a mut Value) -> Option<&'a mut Vec<Value>> {
        let Value::Object(root) = reply else { return None };
        member_mut(root, self.list)?.as_array_mut()
    }

    /// The text the member adds to ROW.
    fn added_len(&self, row: &Value, value_len: usize) -> usize {
        let comma = usize::from(row.as_object().is_some_and(|map| !map.is_empty()));
        json_string_len(self.key) + 1 + value_len + comma
    }

    /// REPLY as the report is whole: every row of the list holds the member.
    pub(super) fn expand(&self, reply: &mut Value) {
        if let Some(rows) = self.rows_mut(reply) {
            for row in rows {
                if let Value::Object(map) = row {
                    map.insert(self.key.to_owned(), self.value.clone());
                }
            }
        }
    }
}

/// Where a page starts, and the digest of the answer it is a page of.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Cursor {
    offset: usize,
    digest: u64,
}

impl Cursor {
    fn text(self) -> String {
        format!("{}.{:016x}", self.offset, self.digest)
    }

    fn parse(text: &str) -> Option<Cursor> {
        let (offset, digest) = text.split_once('.')?;
        let decimal = !offset.is_empty() && offset.bytes().all(|b| b.is_ascii_digit());
        let hex = digest.len() == 16 && digest.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !decimal || !hex {
            return None;
        }
        Some(Cursor { offset: offset.parse().ok()?, digest: u64::from_str_radix(digest, 16).ok()? })
    }
}

/// The first 64 bits of the SHA-256 of the JSON texts of PARTS, one after the other.
fn digest_of(parts: &[&Value]) -> u64 {
    struct Hashing(Sha256);
    impl std::io::Write for Hashing {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.update(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut hashing = Hashing(Sha256::new());
    for part in parts {
        serde_json::to_writer(&mut hashing, part).expect("a JSON value always serializes");
    }
    let sum = hashing.0.finalize();
    u64::from_be_bytes(sum[..8].try_into().expect("a SHA-256 has 8 bytes"))
}

/// One list of rows, taken out of the reply.
struct Rows {
    path: &'static [&'static str],
    label: String,
    kind: Kind,
    /// The text lengths of the rows from the page's offset on, measured until the list ends or they pass
    /// [`MAX_REPLY_BYTES`] (the row that passes it is measured no further than that).
    lengths: Vec<usize>,
    /// Whether `lengths` reaches the end of the list.
    to_end: bool,
    /// The member every row holds, apart from the rows, with the length of its text.
    shared: Option<(Shared, usize)>,
}

enum Kind {
    List(Vec<Value>),
    Members(Vec<(String, Value)>),
}

impl Rows {
    fn len(&self) -> usize {
        match &self.kind {
            Kind::List(rows) => rows.len(),
            Kind::Members(rows) => rows.len(),
        }
    }

    fn row(&self, index: usize) -> (Option<&str>, &Value) {
        match &self.kind {
            Kind::List(rows) => (None, &rows[index]),
            Kind::Members(rows) => (Some(rows[index].0.as_str()), &rows[index].1),
        }
    }

    /// Measure the rows from OFFSET on, as far as a page could hold them.
    fn measure(&mut self, offset: usize) {
        self.lengths.clear();
        self.to_end = true;
        let mut total = 0usize;
        for index in offset..self.len() {
            let (key, row) = self.row(index);
            let key = key.map_or(0, |key| json_string_len(key) + 1);
            let added = self.shared.as_ref().map_or(0, |(shared, len)| shared.added_len(row, *len));
            let length = key + bounded_len(row, (MAX_REPLY_BYTES + 1).saturating_sub(total + key)) + added;
            self.lengths.push(length);
            total += length + 1;
            if total > MAX_REPLY_BYTES {
                self.to_end = index + 1 == self.len();
                break;
            }
        }
    }

    /// The text length of the first ROWS rows from the offset, with their separators; more than [`MAX_REPLY_BYTES`]
    /// when they were not all measured.
    fn bytes(&self, rows: usize) -> usize {
        let shown = self.lengths.len().min(rows);
        let sum = self.lengths[..shown].iter().sum::<usize>() + shown.saturating_sub(1);
        if shown < rows && !self.to_end { usize::MAX } else { sum }
    }

    /// The rows FROM..TO as the reply's value; with INNER, the lists inside each row are cut to that many items.
    fn window(&self, from: usize, to: usize, inner: Option<usize>, cut: &mut Vec<(String, u64)>) -> Value {
        let (from, to) = (from.min(self.len()), to.min(self.len()));
        let mut label = format!("{}[]", self.label);
        // The member every row holds is cut once, and its cuts are counted for each row that gets it.
        let shared = self.shared.as_ref().map(|(shared, _)| {
            let mut counted = Vec::new();
            let value = match inner {
                None => shared.value.clone(),
                Some(most) => cut_within(&shared.value, most, &mut format!("{label}.{}", shared.key), &mut counted),
            };
            (shared.key, value, counted)
        });
        let mut copy = |row: &Value| {
            let mut out = match inner {
                None => row.clone(),
                Some(most) => cut_within(row, most, &mut label, cut),
            };
            if let (Some((key, value, counted)), Value::Object(map)) = (&shared, &mut out) {
                map.insert((*key).to_owned(), value.clone());
                for (name, items) in counted {
                    count(cut, name, *items);
                }
            }
            out
        };
        match &self.kind {
            Kind::List(rows) => Value::Array(rows[from..to].iter().map(&mut copy).collect()),
            Kind::Members(rows) => Value::Object(rows[from..to].iter().map(|(key, row)| (key.clone(), copy(row))).collect()),
        }
    }

    /// The longest list inside the rows FROM..TO.
    fn longest(&self, from: usize, to: usize) -> Option<usize> {
        let (from, to) = (from.min(self.len()), to.min(self.len()));
        let own = match &self.kind {
            Kind::List(rows) => rows[from..to].iter().map(longest_within).max(),
            Kind::Members(rows) => rows[from..to].iter().map(|(_, row)| longest_within(row)).max(),
        }?;
        // In a row, the member is a list inside it like any other.
        Some(own.max(self.shared.as_ref().map_or(0, |(shared, _)| longest_within(&shared.value))))
    }
}

/// VALUE with every list inside it cut to its first MOST items; each cut is counted under its path from LABEL.
fn cut_within(value: &Value, most: usize, label: &mut String, cut: &mut Vec<(String, u64)>) -> Value {
    match value {
        Value::Array(items) => {
            if items.len() > most {
                count(cut, label, (items.len() - most) as u64);
            }
            let at = label.len();
            label.push_str("[]");
            let kept = items.iter().take(most).map(|item| cut_within(item, most, label, cut)).collect();
            label.truncate(at);
            Value::Array(kept)
        }
        Value::Object(map) => {
            let mut out = Map::new();
            for (key, item) in map {
                let at = label.len();
                label.push('.');
                label.push_str(key);
                out.insert(key.clone(), cut_within(item, most, label, cut));
                label.truncate(at);
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

fn count(cut: &mut Vec<(String, u64)>, label: &str, items: u64) {
    match cut.iter_mut().find(|(name, _)| name == label) {
        Some(slot) => slot.1 += items,
        None => cut.push((label.to_owned(), items)),
    }
}

/// [`json_len`] of VALUE, or a length past CAP once the text is known to be longer than CAP.
fn bounded_len(value: &Value, cap: usize) -> usize {
    match value {
        Value::Array(items) => {
            let mut total = 2 + items.len().saturating_sub(1);
            for item in items {
                if total > cap {
                    break;
                }
                total += bounded_len(item, cap - total);
            }
            total
        }
        Value::Object(map) => {
            let mut total = 2 + map.len().saturating_sub(1);
            for (key, item) in map {
                if total > cap {
                    break;
                }
                total += json_string_len(key) + 1;
                total += bounded_len(item, cap.saturating_sub(total));
            }
            total
        }
        other => json_len(other),
    }
}

/// The largest N in LOW..=HIGH whose page fits, given BEST, the page of LOW, that fits. The search starts at GUESS and
/// gallops from there, so that a good guess costs two or three pages and a large HIGH costs no large page.
fn largest(low: usize, high: usize, best: (Value, bool), guess: usize, page: impl Fn(usize) -> (Value, bool)) -> (usize, Value) {
    let (mut low, mut high, mut best) = (low, high, best);
    let guess = guess.clamp(low, high);
    if guess > low {
        let tried = page(guess);
        if tried.1 {
            (low, best) = (guess, tried);
        } else {
            high = guess - 1;
            let mut step = 1;
            while low < high {
                let at = high.saturating_sub(step).max(low);
                if at == low {
                    break;
                }
                let tried = page(at);
                if tried.1 {
                    (low, best) = (at, tried);
                    break;
                }
                high = at - 1;
                step = step.saturating_mul(2);
            }
        }
    }
    let mut step = 1;
    while low < high {
        let at = low.saturating_add(step).min(high);
        let tried = page(at);
        if !tried.1 {
            high = at - 1;
            break;
        }
        (low, best) = (at, tried);
        step = step.saturating_mul(2);
    }
    while low < high {
        let middle = low + (high - low).div_ceil(2);
        let tried = page(middle);
        if tried.1 {
            (low, best) = (middle, tried);
        } else {
            high = middle - 1;
        }
    }
    (low, best.0)
}

/// The longest list inside VALUE (VALUE itself not counted).
fn longest_within(value: &Value) -> usize {
    match value {
        Value::Array(items) => items.iter().map(longest_within).max().unwrap_or(0).max(items.len()),
        Value::Object(map) => map.values().map(longest_within).max().unwrap_or(0),
        _ => 0,
    }
}

fn member_mut<'a>(root: &'a mut Map<String, Value>, path: &[&str]) -> Option<&'a mut Value> {
    let (last, parents) = path.split_last()?;
    let mut holder = root;
    for key in parents {
        holder = holder.get_mut(*key)?.as_object_mut()?;
    }
    holder.get_mut(*last)
}

/// The shaped page of a reply too large to answer whole.
struct Pager<'a> {
    /// The reply with every row list emptied, in place.
    base: Map<String, Value>,
    lists: Vec<Rows>,
    offset: usize,
    digest: u64,
    session: Option<&'a str>,
    command: &'a str,
    limit: usize,
    /// The events the report did not read, first in every page's `bounds.truncated`.
    unread: Vec<(String, u64)>,
}

impl<'a> Pager<'a> {
    /// The pager of REPLY at its first row, with the LISTS taken out of it.
    fn new(
        reply: Value,
        lists: &'static [&'static [&'static str]],
        shared: Option<Shared>,
        session: Option<&'a str>,
        command: &'a str,
        limit: usize,
        unread: Vec<(String, u64)>,
    ) -> Self {
        let digest = match &shared {
            Some(shared) => digest_of(&[&reply, &Value::String(shared.key.to_owned()), &shared.value]),
            None => digest_of(&[&reply]),
        };
        let mut shared = shared;
        let mut base = match reply {
            Value::Object(map) => map,
            other => Map::from_iter([("result".to_owned(), other)]),
        };
        let mut taken = Vec::new();
        for path in lists {
            let Some(slot) = member_mut(&mut base, path) else { continue };
            let kind = match slot {
                Value::Array(rows) => Kind::List(std::mem::take(rows)),
                Value::Object(rows) => Kind::Members(std::mem::take(rows).into_iter().collect()),
                _ => continue,
            };
            let shared = match (&kind, shared.take_if(|shared| shared.list == *path)) {
                (Kind::List(_), Some(shared)) => {
                    let len = json_len(&shared.value);
                    Some((shared, len))
                }
                (_, other) => {
                    shared = other;
                    None
                }
            };
            taken.push(Rows { path, label: path.join("."), kind, lengths: Vec::new(), to_end: true, shared });
        }
        let mut pager = Pager { base, lists: taken, offset: 0, digest, session, command, limit, unread };
        pager.at(0);
        pager
    }

    /// The rows from the offset on, in the longest list.
    fn remaining(&self) -> usize {
        self.lists.iter().map(|rows| rows.len().saturating_sub(self.offset)).max().unwrap_or(0)
    }

    /// The page of ROWS rows (no more than remain), and whether it fits.
    fn page(&self, rows: usize, inner: Option<usize>) -> (Value, bool) {
        let rows = rows.min(self.remaining());
        let (from, to) = (self.offset, self.offset + rows);
        let mut out = self.base.clone();
        let (mut cut, mut within) = (self.unread.clone(), Vec::new());
        let mut totals = Map::new();
        for list in &self.lists {
            let window = list.window(from, to, inner, &mut within);
            if let Some(slot) = member_mut(&mut out, list.path) {
                *slot = window;
            }
            let shown = to.min(list.len()).saturating_sub(from.min(list.len()));
            if list.len() > shown {
                cut.push((list.label.clone(), (list.len() - shown) as u64));
            }
            totals.insert(list.label.clone(), json!(list.len()));
        }
        let mut page = Map::new();
        page.insert("offset".into(), json!(from));
        page.insert("rows".into(), json!(rows));
        page.insert("of".into(), Value::Object(totals));
        if let Some(most) = inner.filter(|_| !within.is_empty()) {
            page.insert(
                "note".into(),
                json!(format!(
                    "a row of this page does not fit alone: the lists inside its rows are cut to their first {most} items \
                     (bounds.truncated names them) and no cursor pages them; next: narrow the question (options.kinds, \
                     options.params, options.pair)"
                )),
            );
        }
        cut.extend(within);
        out.insert("page".into(), Value::Object(page));
        let more = to < self.offset + self.remaining();
        out.insert("truncated".into(), Value::Bool(more));
        if more {
            out.insert("next_cursor".into(), json!(Cursor { offset: to, digest: self.digest }.text()));
        }
        let shaped = shape_cut(Value::Object(out), self.session, self.command, self.limit, None, cut);
        let fits = shaped.get("error").is_none() && json_len(&shaped) <= MAX_REPLY_BYTES;
        (shaped, fits)
    }

    /// The most rows, of at most MOST, whose items alone fit BUDGET bytes.
    fn most_rows(&self, most: usize, budget: usize) -> usize {
        let fits = |rows: usize| {
            let items = self.lists.iter().fold(0usize, |sum, list| sum.saturating_add(list.bytes(rows)));
            items <= budget
        };
        let (mut low, mut high) = (0, most);
        while low < high {
            let middle = low + (high - low).div_ceil(2);
            if fits(middle) { low = middle } else { high = middle - 1 }
        }
        low
    }

    /// The largest cut of the lists inside rows that lets ROWS rows fit, and that page.
    fn inner_cut(&self, rows: usize) -> Option<(usize, Value)> {
        let longest = self.lists.iter().filter_map(|list| list.longest(self.offset, self.offset + rows)).max()?;
        let first = self.page(rows, Some(0));
        first.1.then(|| largest(0, longest, first, 0, |most| self.page(rows, Some(most))))
    }

    /// Start the page at OFFSET.
    fn at(&mut self, offset: usize) {
        self.offset = offset;
        for list in &mut self.lists {
            list.measure(offset);
        }
    }

    /// The page at the offset: the most rows that fit, and no more than `limit` when the caller gave one (EXPLICIT).
    fn answer(&self, explicit: bool) -> Value {
        let most = if explicit { self.limit.min(self.remaining()) } else { self.remaining() };
        let empty = self.page(0, None);
        if !empty.1 {
            return empty.0;
        }
        // The rows' own text is most of a page: what the empty page holds besides them is a close guess of the rest.
        let high = self.most_rows(most, MAX_REPLY_BYTES);
        let guess = self.most_rows(most, MAX_REPLY_BYTES.saturating_sub(json_len(&empty.0)));
        let (rows, page) = largest(0, high, empty, guess, |rows| self.page(rows, None));
        if rows > 0 || self.remaining() == 0 {
            return page;
        }
        // Not even one row fits whole: cut the lists inside the rows, for a page of the usual size where that fits.
        let mut wanted = most.min(self.limit).max(1);
        loop {
            if let Some((inner, found)) = self.inner_cut(wanted) {
                return largest(wanted, most, (found, true), wanted, |rows| self.page(rows, Some(inner))).1;
            }
            if wanted == 1 {
                break;
            }
            wanted /= 2;
        }
        let label = self.lists.iter().find(|list| list.len() > self.offset).map_or("", |list| list.label.as_str());
        too_large(
            format!(
                "row {} of {label} does not fit {MAX_REPLY_BYTES} bytes even with the lists inside it cut; next: narrow the \
                 question (options.kinds, options.params)",
                self.offset
            ),
            self.base.get("revision").cloned().unwrap_or(Value::Null),
            self.limit,
            Vec::new(),
        )
    }
}

/// The events a report stopped before (its `events_cut`, or one per session of a pairing), by the path of the member that
/// says so.
fn unread_of(reply: &Value) -> Vec<(String, u64)> {
    let Some(cut) = reply.get("events_cut").and_then(Value::as_object) else { return Vec::new() };
    if let Some(unread) = cut.get("unread").and_then(Value::as_u64) {
        return vec![("events_cut".to_owned(), unread)];
    }
    cut.iter().filter_map(|(side, stopped)| Some((format!("events_cut.{side}"), stopped.get("unread")?.as_u64()?))).collect()
}

/// REPLY shaped as [`shape_owned`] shapes it when it fits, else its page at `options.cursor` (the first page without one).
/// LISTS are the paths of its lists of rows.
pub(super) fn answer(
    reply: Value,
    lists: &'static [&'static [&'static str]],
    shared: Option<Shared>,
    options: &Map<String, Value>,
    session: Option<&str>,
    command: &str,
    limit: usize,
) -> Step<Value> {
    let cursor = match options.get("cursor") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) if text.is_empty() => None,
        Some(Value::String(text)) => Some(Cursor::parse(text).ok_or_else(|| {
            Stop::value_error("options.cursor of a report is the next_cursor of its previous page; ask without it for the first page")
        })?),
        Some(_) => return Err(Stop::value_error("options.cursor of a report is the next_cursor text of its previous page")),
    };
    // A report or a pairing has no member `shape_cut` cuts, so a reply twice the bound never fits whole.
    let unread = unread_of(&reply);
    let mut reply = reply;
    let added = match (&shared, shared.as_ref().and_then(|shared| shared.rows_mut(&mut reply))) {
        (Some(shared), Some(rows)) => {
            let len = json_len(&shared.value);
            rows.iter().fold(0usize, |sum, row| sum.saturating_add(shared.added_len(row, len)))
        }
        _ => 0,
    };
    if cursor.is_none() && bounded_len(&reply, 2 * MAX_REPLY_BYTES).saturating_add(added) <= 2 * MAX_REPLY_BYTES {
        let mut whole = reply.clone();
        if let Some(shared) = &shared {
            shared.expand(&mut whole);
        }
        let whole = shape_cut(whole, session, command, limit, None, unread.clone());
        if whole.get("error").is_none() {
            return Ok(whole);
        }
    }
    let mut pager = Pager::new(reply, lists, shared, session, command, limit, unread);
    if let Some(cursor) = cursor {
        if cursor.digest != pager.digest {
            return Err(Stop::trace_error(
                "stale_cursor",
                "options.cursor is a page of another answer: the session or the options changed since that page; next: ask again \
                 without options.cursor",
            ));
        }
        pager.at(cursor.offset);
    }
    Ok(pager.answer(options.contains_key("limit")))
}

#[cfg(test)]
#[path = "action_pages_tests.rs"]
mod scale_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cursor_is_read_back_as_it_was_written() {
        let cursor = Cursor { offset: 1234, digest: 0x00ab_cdef_0123_4567 };
        assert_eq!(cursor.text(), "1234.00abcdef01234567");
        assert_eq!(Cursor::parse(&cursor.text()), Some(cursor));
        for bad in ["", "1234", ".00abcdef01234567", "-1.00abcdef01234567", "1.00ABCDEF01234567", "1.00abcdef0123456", "x.00abcdef01234567"]
        {
            assert_eq!(Cursor::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn rows_cut_within_count_each_list_by_its_path() {
        let mut cut = Vec::new();
        let mut label = "result.caused[]".to_owned();
        let row = json!({"path": "a", "attribution": [{"e": [1, 2, 3]}, 2, 3], "more": {"x": [1, 2]}});
        let kept = cut_within(&row, 1, &mut label, &mut cut);
        assert_eq!(kept, json!({"path": "a", "attribution": [{"e": [1]}], "more": {"x": [1]}}));
        assert_eq!(
            cut,
            [
                ("result.caused[].attribution".to_owned(), 2),
                ("result.caused[].attribution[].e".to_owned(), 2),
                ("result.caused[].more.x".to_owned(), 1)
            ]
        );
        assert_eq!(label, "result.caused[]");
        assert_eq!(longest_within(&row), 3);
    }
}
