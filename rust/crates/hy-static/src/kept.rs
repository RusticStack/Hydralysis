//! Whole tables of a program as plain data, kept between calls by the [`crate::cache`].
//!
//! Each part is read by the first question that needs it and holds only what the answers use. Like everything the cache
//! holds, a part has no file handle and no reference to the database. The parts are optional: without them the same
//! questions read the tables again.

use std::collections::HashMap;
use std::mem::size_of;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use ghidra_fmt_field::Field;
use ghidra_progdb::{Address, SymbolTable};

use crate::error::{Error, Result};
use crate::program::StaticProgram;

/// One kept table and the estimate of the bytes it holds.
struct Part<T>(Mutex<Option<(Arc<T>, usize)>>);

impl<T> Default for Part<T> {
    fn default() -> Self {
        Self(Mutex::new(None))
    }
}

impl<T> Part<T> {
    fn lock(&self) -> MutexGuard<'_, Option<(Arc<T>, usize)>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn size(&self) -> usize {
        self.lock().as_ref().map_or(0, |(_, size)| *size)
    }

    fn clear(&self) {
        *self.lock() = None;
    }

    /// The kept table, or the one BUILD reads. It is kept only while the files are the ones PROGRAM was opened on, so a
    /// table read across a change never outlives its call (whose answer the caller refuses).
    fn get(&self, program: &StaticProgram, build: impl FnOnce() -> Result<(T, usize)>) -> Result<Arc<T>> {
        if let Some((held, _)) = self.lock().as_ref() {
            return Ok(Arc::clone(held));
        }
        let (built, size) = build()?;
        let built = Arc::new(built);
        if program.meta().unchanged() {
            *self.lock() = Some((Arc::clone(&built), size));
        }
        Ok(built)
    }
}

/// The parts of one program version.
#[derive(Default)]
pub struct Kept {
    code: Part<Code>,
    bodies: Part<Bodies>,
    flow: Part<FlowRefs>,
    labelled: Part<Vec<u64>>,
    data: Part<DataRows>,
    symbols: Part<SymbolTable>,
}

impl Kept {
    /// An estimate of the bytes held.
    pub fn size(&self) -> usize {
        self.code.size() + self.bodies.size() + self.flow.size() + self.labelled.size() + self.data.size() + self.symbols.size()
    }

    pub fn clear(&self) {
        self.code.clear();
        self.bodies.clear();
        self.flow.clear();
        self.labelled.clear();
        self.data.clear();
        self.symbols.clear();
    }
}

/// The stored instructions of the default space, by address.
pub struct Code {
    starts: Vec<u64>,
    flags: Vec<u8>,
}

impl Code {
    /// Every instruction address, ascending.
    pub fn starts(&self) -> &[u64] {
        &self.starts
    }

    /// The instructions that start in `min..=max`, with their flags.
    pub fn within(&self, min: u64, max: u64) -> impl Iterator<Item = (u64, u8)> + '_ {
        let from = self.starts.partition_point(|&at| at < min);
        let to = self.starts.partition_point(|&at| at <= max).max(from);
        self.starts[from..to].iter().copied().zip(self.flags[from..to].iter().copied())
    }

    pub fn starts_at(&self, address: u64) -> bool {
        self.starts.binary_search(&address).is_ok()
    }
}

/// One function of [`Bodies`].
pub struct Body {
    /// The entry point, when it lies in the default space.
    pub entry: Option<u64>,
    /// The name Ghidra shows; `None` when it cannot be computed.
    pub name: Option<String>,
    /// The entry offset in whatever space it has one.
    pub offset: Option<u64>,
    pub no_return: bool,
    /// The body ranges in the default space, `(min, max)`.
    pub ranges: Vec<(u64, u64)>,
}

impl Body {
    pub fn contains(&self, address: u64) -> bool {
        self.ranges.iter().any(|&(min, max)| min <= address && address <= max)
    }
}

/// Every function with its body, in id order.
pub struct Bodies {
    pub functions: Vec<Body>,
    /// The ranges of all bodies, sorted.
    pub ranges: Vec<(u64, u64)>,
}

/// A stored reference from an address of the default space.
pub struct FlowRef {
    from: u64,
    pub to: u64,
    /// The index in [`FlowRefs::spaces`]; 0 is the default space.
    space: u16,
    pub ref_type: i8,
}

impl FlowRef {
    pub fn in_default_space(&self) -> bool {
        self.space == 0
    }
}

/// The references between addresses, as the block model asks for them.
pub struct FlowRefs {
    /// By from address, each address's references in stored order.
    refs: Vec<FlowRef>,
    /// The addresses of the default space something in it refers to, ascending.
    targets: Vec<u64>,
    spaces: Vec<String>,
}

impl FlowRefs {
    pub fn from(&self, address: u64) -> &[FlowRef] {
        let start = self.refs.partition_point(|r| r.from < address);
        let rest = &self.refs[start..];
        &rest[..rest.partition_point(|r| r.from == address)]
    }

    pub fn is_target(&self, address: u64) -> bool {
        self.targets.binary_search(&address).is_ok()
    }

    /// The target as the engine prints it; one outside the default space prints its space name and a padded offset.
    pub fn target_text(&self, r: &FlowRef) -> String {
        if r.in_default_space() { format!("0x{:x}", r.to) } else { format!("0x{}:{:08x}", self.spaces[usize::from(r.space)], r.to) }
    }
}

/// One defined data row: its start, the bytes it spans (0 when no length is known) and its type.
struct DataRow {
    start: u64,
    length: u64,
    datatype_id: i64,
}

/// The defined data of the default space in stored order.
pub struct DataRows {
    rows: Vec<DataRow>,
    /// The rows ascend and none reaches into the next, so the last one starting at or before an address is the only one that can
    /// hold it.
    disjoint: bool,
}

impl DataRows {
    fn new(rows: Vec<DataRow>) -> Self {
        let disjoint = rows
            .windows(2)
            .all(|pair| pair[0].start < pair[1].start && pair[0].start.checked_add(pair[0].length).is_some_and(|end| end <= pair[1].start));
        Self { rows, disjoint }
    }

    /// The type and the start of the first row in stored order that holds ADDRESS.
    pub fn containing(&self, address: u64) -> Option<(i64, u64)> {
        let holds = |row: &&DataRow| address == row.start || (address > row.start && address - row.start < row.length);
        let found = if self.disjoint {
            self.rows[..self.rows.partition_point(|row| row.start <= address)].last().filter(holds)
        } else {
            self.rows.iter().take_while(|row| row.start <= address).find(holds)
        };
        found.map(|row| (row.datatype_id, row.start))
    }

    pub fn starts_at(&self, address: u64) -> bool {
        if self.disjoint {
            self.rows.binary_search_by_key(&address, |row| row.start).is_ok()
        } else {
            self.rows.iter().any(|row| row.start == address)
        }
    }
}

impl StaticProgram {
    /// The offset of ADDRESS in the default space.
    fn offset_of(&self, address: &Address) -> Option<u64> {
        match address {
            Address::Space { space, offset } if space == self.default_space() => Some(*offset),
            _ => None,
        }
    }

    pub(crate) fn code(&self) -> Result<Arc<Code>> {
        self.kept().code.get(self, || {
            let rows = self.db().instructions().map_err(|e| Error::failed(format!("instructions: {e}")))?;
            let mut found: Vec<(u64, u8)> = rows.iter().filter_map(|r| Some((self.offset_of(&r.address)?, r.flags))).collect();
            drop(rows);
            found.sort_unstable();
            let size = found.len() * (size_of::<u64>() + 1);
            let (starts, flags) = found.into_iter().unzip();
            Ok((Code { starts, flags }, size))
        })
    }

    pub(crate) fn bodies(&self) -> Result<Arc<Bodies>> {
        self.kept().bodies.get(self, || {
            let found = self.facade().functions();
            // The facade answers with nothing after a failed read; that must not be kept as "no functions".
            if let Some(why) = self.facade().deferred_error() {
                return Err(Error::failed(format!("functions: {why}")));
            }
            let space = self.default_space();
            let functions: Vec<Body> = found
                .iter()
                .map(|f| Body {
                    entry: self.offset_of(&f.entry),
                    name: f.name.clone(),
                    offset: match &f.entry {
                        Address::Space { offset, .. } => Some(*offset),
                        _ => None,
                    },
                    no_return: f.has_no_return(),
                    ranges: f.body.iter().filter(|r| r.space == space).map(|r| (r.min, r.max)).collect(),
                })
                .collect();
            let mut ranges: Vec<(u64, u64)> = functions.iter().flat_map(|f| f.ranges.iter().copied()).collect();
            ranges.sort_unstable();
            let names: usize = functions.iter().filter_map(|f| f.name.as_ref()).map(String::len).sum();
            let size = functions.len() * size_of::<Body>() + names + ranges.len() * 2 * size_of::<(u64, u64)>();
            Ok((Bodies { functions, ranges }, size))
        })
    }

    pub(crate) fn flow_refs(&self) -> Result<Arc<FlowRefs>> {
        self.kept().flow.get(self, || {
            let stored = self.db().references_from().map_err(|e| Error::failed(format!("references: {e}")))?;
            let mut spaces = vec![self.default_space().to_owned()];
            let mut refs = Vec::new();
            for (owner, list) in &stored {
                let Some(from) = self.offset_of(owner) else { continue };
                for r in list {
                    let Address::Space { space, offset } = &r.to else { continue };
                    let index = spaces.iter().position(|known| known == space).unwrap_or_else(|| {
                        spaces.push(space.clone());
                        spaces.len() - 1
                    });
                    let space = u16::try_from(index).map_err(|_| Error::unsupported("more address spaces than the index holds"))?;
                    refs.push(FlowRef { from, to: *offset, space, ref_type: r.ref_type });
                }
            }
            drop(stored);
            refs.sort_by_key(|r| r.from);
            refs.shrink_to_fit();
            let mut targets: Vec<u64> = refs.iter().filter(|r| r.in_default_space()).map(|r| r.to).collect();
            targets.sort_unstable();
            targets.dedup();
            targets.shrink_to_fit();
            let size = refs.len() * size_of::<FlowRef>() + targets.len() * size_of::<u64>();
            Ok((FlowRefs { refs, targets, spaces }, size))
        })
    }

    /// The addresses of the default space that hold a stored symbol, ascending.
    pub(crate) fn labelled(&self) -> Result<Arc<Vec<u64>>> {
        self.kept().labelled.get(self, || {
            let symbols = self.db().symbols().map_err(|e| Error::failed(format!("symbols: {e}")))?;
            let mut found: Vec<u64> = symbols.iter().filter_map(|s| self.offset_of(&s.address)).collect();
            found.sort_unstable();
            found.dedup();
            found.shrink_to_fit();
            let size = found.len() * size_of::<u64>();
            Ok((found, size))
        })
    }

    pub(crate) fn data_rows(&self) -> Result<Arc<DataRows>> {
        self.kept().data.get(self, || {
            let stored = self.db().data().map_err(Error::from)?;
            let types = self.facade().data_types().map_err(Error::from)?;
            let stored_lengths = self.stored_lengths()?;
            // `DataDB.computeLength`: dynamic rows span their stored length, fixed rows the datatype size.
            let length = |start: u64, datatype_id: i64| {
                let t = types.get(datatype_id);
                let length = t.and_then(|t| t.size).unwrap_or(0);
                if length < 1
                    && t.is_some_and(|t| !t.name.starts_with("undefined"))
                    && let Some(&stored) = stored_lengths.get(&start)
                {
                    return stored;
                }
                length
            };
            let rows: Vec<DataRow> = stored
                .iter()
                .filter_map(|row| {
                    let start = self.offset_of(&row.address)?;
                    let length = u64::try_from(length(start, row.datatype_id)).unwrap_or(0);
                    Some(DataRow { start, length, datatype_id: row.datatype_id })
                })
                .collect();
            let size = rows.len() * size_of::<DataRow>();
            Ok((DataRows::new(rows), size))
        })
    }

    /// Every stored dynamic data length, by address: `ProgramDb::data_length_at` for the whole table at once.
    fn stored_lengths(&self) -> Result<HashMap<u64, i32>> {
        let mut out = HashMap::new();
        let Ok(table) = self.db().database().table("Property Map - Lengths") else {
            return Ok(out);
        };
        let column = table.schema().field_names().iter().position(|name| name == "Value");
        let column = column.ok_or_else(|| Error::unsupported("data lengths of another shape"))?;
        for rec in table.records()? {
            let rec = rec?;
            let key = rec.key.long_value().ok_or_else(|| Error::failed("data length key"))?;
            let address = self.db().address_map().decode(key)?;
            if let (Some(at), Some(Some(Field::Int(length)))) = (self.offset_of(&address), rec.values.get(column)) {
                out.insert(at, *length);
            }
        }
        Ok(out)
    }

    pub(crate) fn symbol_table(&self) -> Result<Arc<SymbolTable>> {
        self.kept().symbols.get(self, || {
            let table = self.db().symbol_table().map_err(Error::from)?;
            let size = table.all().iter().map(symbol_size).sum();
            Ok((table, size))
        })
    }
}

/// An estimate of what one symbol costs its table: the row, its texts, and its place in the id, address and parent indexes.
fn symbol_size(symbol: &ghidra_progdb::Symbol) -> usize {
    const INDEXES: usize = 160;
    let optional = [&symbol.original_imported_name, &symbol.external_program_address, &symbol.comment, &symbol.library_path];
    let texts: usize = optional.into_iter().flatten().map(String::len).sum();
    size_of::<ghidra_progdb::Symbol>() + symbol.name.len() + texts + INDEXES
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What [`DataRows::containing`] stands for: the first row in stored order that holds the address, the walk ending at the
    /// first row that starts after it.
    fn walk(rows: &[(u64, u64)], address: u64) -> Option<(i64, u64)> {
        for (id, &(start, length)) in rows.iter().enumerate() {
            if start > address {
                break;
            }
            if address == start || (length > 0 && address < start + length) {
                return Some((id as i64, start));
            }
        }
        None
    }

    fn rows_of(rows: &[(u64, u64)]) -> DataRows {
        DataRows::new(rows.iter().enumerate().map(|(id, &(start, length))| DataRow { start, length, datatype_id: id as i64 }).collect())
    }

    #[test]
    fn the_containing_row_is_the_one_a_walk_finds() {
        let cases: [(&[(u64, u64)], bool); 7] = [
            (&[], true),
            (&[(10, 4)], true),
            (&[(10, 4), (14, 1), (20, 0), (21, 8)], true),
            (&[(10, 0), (10, 4)], false),
            (&[(10, 10), (12, 2), (30, 1)], false),
            (&[(30, 4), (10, 4), (40, 4)], false),
            (&[(0, 2), (2, 2), (4, 2)], true),
        ];
        for (rows, disjoint) in cases {
            let index = rows_of(rows);
            assert_eq!(index.disjoint, disjoint, "{rows:?}");
            for address in 0..50 {
                assert_eq!(index.containing(address), walk(rows, address), "{rows:?} at {address}");
                assert_eq!(index.starts_at(address), rows.iter().any(|row| row.0 == address), "{rows:?} at {address}");
            }
        }
        let last = rows_of(&[(u64::MAX - 3, 4)]);
        assert_eq!(last.containing(u64::MAX), Some((0, u64::MAX - 3)));
    }

    #[test]
    fn the_lengths_read_at_once_are_the_ones_found_by_address() {
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/legacy-12.1.4-analysed");
        let program = StaticProgram::open(&fixture, "/flow_fixture.exe").unwrap();
        let lengths = program.stored_lengths().unwrap();
        assert!(!lengths.is_empty());
        for row in program.db().data().unwrap() {
            let start = program.offset_of(&row.address).unwrap();
            assert_eq!(program.db().data_length_at(&row.address).unwrap(), lengths.get(&start).copied(), "{start:#x}");
        }
    }

    #[test]
    fn references_are_found_by_their_from_address_in_stored_order() {
        let r = |from, to, space, ref_type| FlowRef { from, to, space, ref_type };
        let refs = FlowRefs {
            refs: vec![r(1, 9, 0, 3), r(5, 8, 0, 1), r(5, 7, 1, 2), r(5, 8, 0, 9), r(6, 1, 0, 1)],
            targets: vec![1, 8, 9],
            spaces: vec!["ram".into(), "EXTERNAL".into()],
        };
        let kinds = |address| refs.from(address).iter().map(|r| r.ref_type).collect::<Vec<_>>();
        assert!(kinds(0).is_empty() && kinds(7).is_empty());
        assert_eq!(kinds(1), [3]);
        assert_eq!(kinds(5), [1, 2, 9]);
        assert_eq!(kinds(6), [1]);
        assert_eq!(refs.target_text(&refs.from(5)[1]), "0xEXTERNAL:00000007");
        assert_eq!(refs.target_text(&refs.from(5)[0]), "0x8");
        assert!(refs.is_target(8) && !refs.is_target(7));
    }

    #[test]
    fn instructions_within_a_range_include_both_ends() {
        let code = Code { starts: vec![2, 4, 7], flags: vec![20, 40, 70] };
        let within = |min, max| code.within(min, max).collect::<Vec<_>>();
        assert_eq!(within(2, 7), [(2, 20), (4, 40), (7, 70)]);
        assert_eq!(within(3, 6), [(4, 40)]);
        assert_eq!(within(5, 6), []);
        assert_eq!(within(8, 9), []);
        assert_eq!(within(7, 2), []);
        assert!(code.starts_at(4) && !code.starts_at(5));
    }
}
