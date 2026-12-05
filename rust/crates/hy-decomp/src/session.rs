//! A decompile session over one analysed program: owns the byte snapshot, spec strings, seed
//! answer table and store lifecycle, and runs the miss/refill loop the callback-free host ABI
//! needs. The product path drives this; the sweep harness proves it byte-exact against the
//! engine oracle.

use std::path::{Path, PathBuf};

use ghidra_progdb::query::Program;

use crate::feed::answer_query;
use crate::render::render_c;
use crate::specs::{coretypes_xml, options_packed, sla_registers, sla_userops, tspec_xml, write_snapshot, x86_64_spaces};
use crate::{DecompError, Library, Store};

/// A decompile the session could not finish.
#[derive(Debug)]
pub enum Failure {
    /// The host binding or the worker pool failed.
    Host(DecompError),
    /// The host reported rc=FAILED or rc=CRASHED; the payload is its message text.
    Crashed(String),
    /// A query nothing can answer blocked the run; the packed query document rides along.
    Unanswerable(Vec<u8>),
    /// Thirty refill rounds were not enough: answers keep depending on answers.
    RoundsExhausted,
    /// The response document held no renderable result frame.
    NoResult,
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Failure::Host(e) => write!(f, "host: {e}"),
            Failure::Crashed(msg) => write!(f, "decompiler: {}", msg.trim()),
            Failure::Unanswerable(q) => write!(f, "unanswerable query ({} bytes)", q.len()),
            Failure::RoundsExhausted => f.write_str("refill rounds exhausted"),
            Failure::NoResult => f.write_str("no result frame in the response document"),
        }
    }
}

impl std::error::Error for Failure {}

impl From<DecompError> for Failure {
    fn from(e: DecompError) -> Self {
        Failure::Host(e)
    }
}

/// One analysed program open for native decompiles. The snapshot file is unique per session
/// and removed on drop.
pub struct Session {
    prog: Program<ghidra_fmt_gbf::BufferFile>,
    lib: Library,
    pspec: Vec<u8>,
    cspec: Vec<u8>,
    tspec: Vec<u8>,
    coretypes: Vec<u8>,
    options: Vec<u8>,
    snap_path: PathBuf,
    snap_path_str: Vec<u8>,
    sla_path_str: Vec<u8>,
    program_key: Vec<u8>,
    userops: Vec<String>,
    registers: Vec<(String, u64, u64, u64)>,
    context_blob: Vec<u8>,
    decode_blob: Vec<u8>,
    answers: Vec<u8>,
}

impl Session {
    /// Open the program database at `gbf`, read the x86-64 spec files of the hydra engine
    /// distribution at `engine`, write the byte snapshot, and build the seed answer table
    /// (userops, registers and every function-entry mapped symbol, as production pre-seeds).
    pub fn open(lib: &Library, engine: &Path, gbf: &Path, program_key: &[u8], generation: u64) -> Result<Self, Failure> {
        let prog = Program::open_file_lazy(gbf, x86_64_spaces()).map_err(|e| Failure::Host(DecompError(format!("progdb: {e}"))))?;
        let snap = write_snapshot(&prog, generation);

        let langdir = engine.join(r"Ghidra\Processors\x86\data\languages");
        let read = |name: &str| std::fs::read(langdir.join(name)).map_err(|e| Failure::Host(DecompError(format!("{name}: {e}"))));
        let pspec = read("x86-64.pspec")?;
        let cspec = read("x86-64-win.cspec")?;
        let sla = read("x86-64.sla")?;

        let snap_path = std::env::temp_dir().join(format!("hy-decomp-{}-{:x}.hysnap", std::process::id(), rand_suffix()));
        std::fs::write(&snap_path, &snap).map_err(|e| Failure::Host(DecompError(format!("snapshot: {e}"))))?;
        let snap_path_str = snap_path.to_string_lossy().as_bytes().to_vec();
        let sla_path_str = langdir.join("x86-64.sla").to_string_lossy().as_bytes().to_vec();

        let userops = sla_userops(&sla);
        let registers = sla_registers(&sla);

        // x86-64 sleigh context words; do not regress (see STATUS.md).
        let mut context_blob: Vec<u8> = Vec::new();
        context_blob.extend_from_slice(&2u32.to_le_bytes());
        context_blob.extend_from_slice(&0x89000000u32.to_le_bytes());
        context_blob.extend_from_slice(&0u32.to_le_bytes());
        context_blob.extend_from_slice(&0u32.to_le_bytes());

        let mut decode_blob: Vec<u8> = Vec::new();
        {
            let rows = prog.db().instructions().map_err(|e| Failure::Host(DecompError(format!("instructions: {e}"))))?;
            let mut offsets: Vec<u64> = Vec::new();
            for row in &rows {
                if let ghidra_progdb::Address::Space { space, offset, .. } = &row.address {
                    if space.as_str() == "ram" {
                        offsets.push(*offset as u64);
                    }
                }
            }
            offsets.sort_unstable();
            decode_blob.extend_from_slice(&3u32.to_le_bytes());
            decode_blob.extend_from_slice(b"ram");
            decode_blob.extend_from_slice(&(offsets.len() as u32).to_le_bytes());
            for off in &offsets {
                decode_blob.extend_from_slice(&off.to_le_bytes());
            }
        }

        let mut session = Session {
            prog,
            lib: lib.clone(),
            pspec,
            cspec,
            tspec: tspec_xml(3543808).into_bytes(),
            coretypes: coretypes_xml().into_bytes(),
            options: options_packed(),
            snap_path,
            snap_path_str,
            sla_path_str,
            program_key: program_key.to_vec(),
            userops,
            registers,
            context_blob,
            decode_blob,
            answers: Vec::new(),
        };
        session.seed_global()?;
        Ok(session)
    }

    fn make_store(&self) -> Result<Store, Failure> {
        let s = self
            .lib
            .store_new(&self.pspec, &self.cspec, &self.tspec, &self.coretypes, &self.options, &self.snap_path_str, &self.sla_path_str)?;
        s.set_program(&self.program_key);
        Ok(s)
    }

    fn frame(answers: &mut Vec<u8>, query: &[u8], resp: &[u8]) {
        answers.extend_from_slice(&0u32.to_le_bytes());
        answers.extend_from_slice(&(query.len() as u32).to_le_bytes());
        answers.extend_from_slice(query);
        answers.extend_from_slice(&(resp.len() as u32).to_le_bytes());
        answers.extend_from_slice(resp);
    }

    /// The function-independent seeds: userop enumeration, every register, and a mapped-symbol
    /// answer at every function entry (production pre-seeds these; tail-call conversion and
    /// prototype recovery query callees without necessarily exposing a miss).
    fn seed_global(&mut self) -> Result<(), Failure> {
        use ghidra_packed::{AttrValue, Encoder};
        let mut answers = std::mem::take(&mut self.answers);
        for index in 0..=self.userops.len() {
            let mut q = Encoder::new();
            q.open_element(257);
            q.attribute(10, &AttrValue::Signed(index as i64));
            q.close_element(257);
            let query = q.finish();
            let resp = answer_query(&query, &self.userops, &self.registers, None).ok_or_else(|| Failure::Unanswerable(query.clone()))?;
            Self::frame(&mut answers, &query, &resp);
        }
        let register_names: Vec<String> = self.registers.iter().map(|(name, ..)| name.clone()).collect();
        for name in register_names {
            let mut q = Encoder::new();
            q.open_element(253);
            q.attribute(14, &AttrValue::String(name));
            q.close_element(253);
            let query = q.finish();
            let resp = answer_query(&query, &self.userops, &self.registers, None).ok_or_else(|| Failure::Unanswerable(query.clone()))?;
            Self::frame(&mut answers, &query, &resp);
        }
        let entries: Vec<u64> = self
            .prog
            .functions()
            .iter()
            .filter_map(|f| match &f.entry {
                ghidra_progdb::Address::Space { space, offset } if space == "ram" => Some(*offset as u64),
                _ => None,
            })
            .collect();
        for offset in entries {
            let mut q = Encoder::new();
            q.open_element(249); // command_getmappedsymbols
            q.open_element(11); // addr
            q.attribute(20, &AttrValue::SpaceIndex(3)); // ram
            q.attribute(16, &AttrValue::Unsigned(offset));
            q.close_element(11);
            q.close_element(249);
            let query = q.finish();
            let resp = answer_query(&query, &self.userops, &self.registers, Some(&self.prog)).ok_or_else(|| Failure::Unanswerable(query.clone()))?;
            capture_pair(&query, &resp, "seed");
            Self::frame(&mut answers, &query, &resp);
        }
        self.answers = answers;
        Ok(())
    }

    /// Decompile the function at `entry_off` (a ram offset) and render the result as C text,
    /// running the miss/refill loop: stores are immutable, so each refill round starts a fresh
    /// store over the enlarged answer table.
    pub fn decompile(&mut self, entry_off: u64) -> Result<String, Failure> {
        use ghidra_packed::{AttrValue, Encoder};
        let mut enc = Encoder::new();
        enc.open_element(11);
        enc.attribute(20, &AttrValue::SpaceIndex(3));
        enc.attribute(16, &AttrValue::Unsigned(entry_off));
        enc.close_element(11);
        let entry = enc.finish();

        // Upstream DecompileCallback answers the target function's own mapped-symbol query with
        // includeDefaultNames=true (namelocking even generated parameter names). The seed table
        // is target-independent, so re-encode that one frame here and swap it in before the bulk load.
        let mut answers = self.answers.clone();
        {
            let mut q = Encoder::new();
            q.open_element(249);
            q.open_element(11);
            q.attribute(20, &AttrValue::SpaceIndex(3));
            q.attribute(16, &AttrValue::Unsigned(entry_off));
            q.close_element(11);
            q.close_element(249);
            let target_query = q.finish();
            if let Some(resp) = crate::feed::answer_query_with_target(&target_query, &self.userops, &self.registers, Some(&self.prog), Some(entry_off)) {
                let mut rebuilt: Vec<u8> = Vec::with_capacity(answers.len() + resp.len());
                let mut pos = 0usize;
                let mut replaced = false;
                while pos + 8 <= answers.len() {
                    let zero = u32::from_le_bytes(answers[pos..pos+4].try_into().unwrap());
                    let qlen = u32::from_le_bytes(answers[pos+4..pos+8].try_into().unwrap()) as usize;
                    let qstart = pos + 8;
                    let qend = qstart + qlen;
                    if qend + 4 > answers.len() { break }
                    let rlen = u32::from_le_bytes(answers[qend..qend+4].try_into().unwrap()) as usize;
                    let rend = qend + 4 + rlen;
                    if rend > answers.len() { break }
                    if !replaced && answers[qstart..qend] == target_query[..] {
                        Self::frame(&mut rebuilt, &target_query, &resp);
                        replaced = true;
                    } else {
                        rebuilt.extend_from_slice(&answers[pos..rend]);
                    }
                    let _ = zero;
                    pos = rend;
                }
                if replaced {
                    answers = rebuilt;
                }
            }
        }

        let mut store = self.make_store()?;
        store.put_bulk(&answers)?;
        store.put_context(&self.context_blob)?;
        store.put_decode(&self.decode_blob)?;

        for _round in 0..30 {
            let outcome = store.decompile(&entry)?;
            if outcome.rc == crate::OK {
                let Some(result) = &outcome.result else { return Err(Failure::NoResult) };
                if std::env::var_os("HY_DECOMP_TREE").is_some() {
                    dump_result_tree(result, entry_off);
                }
                return render_result(result).ok_or(Failure::NoResult);
            }
            if outcome.rc != crate::MISSES {
                let msg = outcome.result.as_ref().map(|r| String::from_utf8_lossy(r).into_owned()).unwrap_or_default();
                return Err(Failure::Crashed(msg));
            }
            let mut additions: Vec<u8> = Vec::new();
            let mut answered_any = false;
            let mut first_unanswerable: Option<Vec<u8>> = None;
            for pair in outcome.misses.chunks(2) {
                let query = &pair[0];
                if query.is_empty() {
                    continue;
                }
                if std::env::var_os("HY_DECOMP_DEBUG").is_some() {
                    let root_id = ghidra_packed::Decoder::new(query.as_slice())
                        .document()
                        .ok()
                        .and_then(|r| r.first().map(|e| e.id))
                        .unwrap_or(0);
                    eprintln!("miss query root={root_id} len={}", query.len());
                    if root_id == 247 {
                        if let Ok(doc) = ghidra_packed::Decoder::new(query.as_slice()).document() {
                            if let Some(el) = doc.first() {
                                let mut attrs = String::new();
                                for (an, v) in &el.attributes {
                                    attrs.push_str(&format!(" {an}={v:?}"));
                                }
                                for c in &el.children {
                                    for (an, v) in &c.attributes {
                                        attrs.push_str(&format!(" child{an}={v:?}"));
                                    }
                                }
                                eprintln!("  query247:{attrs}");
                            }
                        }
                    }
                }
                if let Some(resp) = answer_query(query, &self.userops, &self.registers, Some(&self.prog)) {
                    capture_pair(query, &resp, "refill");
                    Self::frame(&mut additions, query, &resp);
                    answered_any = true;
                } else if first_unanswerable.is_none() {
                    first_unanswerable = Some(query.clone());
                }
            }
            if !answered_any {
                return Err(Failure::Unanswerable(first_unanswerable.unwrap_or_default()));
            }
            self.answers.extend_from_slice(&additions);
            store = self.make_store()?;
            store.put_bulk(&self.answers)?;
            store.put_context(&self.context_blob)?;
            store.put_decode(&self.decode_blob)?;
        }
        Err(Failure::RoundsExhausted)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.snap_path);
    }
}

/// Extract the result frame of a response document (`[0,0,1,14]` start marker) and render the
/// clang markup into C text with a trailing newline, exactly as the harness does.
/// Decode the result document into a readable indented tree at /tmp/hy_tree_<addr>.txt —
/// observability for type-lattice investigation: type ids on every printed type element.
fn dump_result_tree(result: &[u8], entry_off: u64) {
    fn dump(el: &ghidra_packed::Element, depth: usize, out: &mut String) {
        use ghidra_packed::ids;
        let name = ids::element_name(el.id).map(|s| s.to_owned()).unwrap_or(format!("el{}", el.id));
        out.push_str(&"  ".repeat(depth));
        out.push_str(&name);
        for (a, v) in &el.attributes {
            let an = ids::attribute_name(*a).map(|s| s.to_owned()).unwrap_or(format!("at{}", a));
            out.push_str(&format!(" {}={:?}", an, v));
        }
        out.push('\n');
        for c in &el.children {
            dump(c, depth + 1, out);
        }
    }
    let mut i = 0usize;
    while i + 4 <= result.len() {
        if result[i] == 0 && result[i + 1] == 0 && result[i + 2] == 1 && result[i + 3] == 14 {
            let start = i + 4;
            let mut end = start;
            while end + 4 <= result.len() {
                if result[end] == 0 && result[end + 1] == 0 && result[end + 2] == 1 {
                    break;
                }
                end += 1;
            }
            let packed = &result[start..end];
            if let Ok(roots) = ghidra_packed::Decoder::new(packed).document() {
                let mut tree = String::new();
                for r in &roots {
                    dump(r, 0, &mut tree);
                }
                std::fs::write(format!("hy_tree_{entry_off:x}.txt"), &tree).ok();
            }
            return;
        }
        i += 1;
    }
}

/// Decode a packed document into a stable text form for stream captures.
fn describe_packed_tree(blob_in: &[u8]) -> String {
    // Answers carry string framing (STRING_START/END markers): decode the innermost slice.
    let mut blob = blob_in;
    let mut i = 0usize;
    while i + 4 <= blob_in.len() {
        if blob_in[i] == 0 && blob_in[i + 1] == 0 && blob_in[i + 2] == 1 && blob_in[i + 3] == 14 {
            let start = i + 4;
            let mut end = start;
            while end + 4 <= blob_in.len() {
                if blob_in[end] == 0 && blob_in[end + 1] == 0 && blob_in[end + 2] == 1 {
                    break;
                }
                end += 1;
            }
            blob = &blob_in[start..end];
            break;
        }
        i += 1;
    }
    fn dump(el: &ghidra_packed::Element, depth: usize, out: &mut String) {
        for _ in 0..depth {
            out.push_str("  ");
        }
        out.push_str(&format!("el{}", el.id));
        for (an, v) in &el.attributes {
            out.push_str(&format!(" {an}={v:?}"));
        }
        out.push('\n');
        for c in &el.children {
            dump(c, depth + 1, out);
        }
    }
    if let Ok(roots) = ghidra_packed::Decoder::new(blob).document() {
        let mut t = String::new();
        for r in &roots {
            dump(r, 0, &mut t);
        }
        t
    } else {
        format!("undecodable len={}", blob.len())
    }
}

/// Capture one query/answer pair into the directory named by HY_DECOMP_CAPTURE, as decoded text.
fn capture_pair(query: &[u8], resp: &[u8], tag: &str) {
    let Some(dir) = std::env::var_os("HY_DECOMP_CAPTURE") else { return };
    let dir = std::path::PathBuf::from(dir);
    std::fs::create_dir_all(&dir).ok();
    static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let qroot = ghidra_packed::Decoder::new(query).document().ok().and_then(|r| r.first().map(|e| e.id)).unwrap_or(0);
    let body = format!("== query root={qroot} len={}
{}
== answer len={}
{}", query.len(), describe_packed_tree(query), resp.len(), describe_packed_tree(resp));
    std::fs::write(dir.join(format!("{:04}-{}-r{qroot}.txt", n, tag)), body).ok();
}

fn render_result(result: &[u8]) -> Option<String> {
    let mut i = 0usize;
    while i + 4 <= result.len() {
        if result[i] == 0 && result[i + 1] == 0 && result[i + 2] == 1 && result[i + 3] == 14 {
            let start = i + 4;
            let mut end = start;
            while end + 4 <= result.len() {
                if result[end] == 0 && result[end + 1] == 0 && result[end + 2] == 1 {
                    break;
                }
                end += 1;
            }
            let packed = &result[start..end];
            if let Ok(roots) = ghidra_packed::Decoder::new(packed).document() {
                let mut ctext = String::new();
                for r in &roots {
                    render_c(r, &mut ctext);
                }
                ctext.push('\n');
                // Ghidra's DecompiledFunction.getC() prints with the platform line separator;
                // the oracle the JVM recorded is \r\n throughout.
                return Some(ctext.replace('\n', "\r\n"));
            }
            return None;
        }
        i += 1;
    }
    None
}

/// A unique-enough suffix for the snapshot temp file: time in nanos plus a counter.
fn rand_suffix() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.subsec_nanos() as u64).unwrap_or(0);
    (nanos << 16) ^ COUNTER.fetch_add(1, Ordering::Relaxed)
}
