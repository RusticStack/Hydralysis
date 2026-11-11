//! The `trace action=diff mode=pair` path of the product on a recorded workload, for the memory and time benchmark of the
//! pairing (`_logs/h8/opt3`, `benchmarks`): an engine stand-in answers each `trace_query` with the next page of a JSON-lines
//! file, parsed from its text as the engine client parses a reply, and `trace_info` with a revision.
//!
//!     pair_mem <owner.jsonl> <replica.jsonl> [repeat]
//!
//! Each line of a file is one `trace_query` reply (`rows`, `next`, `up_to`). Prints the report's length and wall time per run;
//! the driver reads the process's peak working set after it exits.

use std::cell::RefCell;
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::time::Instant;

use hy_trace::action::{Engine, EngineFailure, Runtime, State, Stop, Tool};
use serde_json::{Map, Value, json};

/// A session's pages: the file and where each line starts, read one line per reply (the engine sends one page at a time).
struct Session {
    name: String,
    file: RefCell<BufReader<std::fs::File>>,
    starts: Vec<u64>,
}

impl Session {
    fn open(name: &str, path: &str) -> Session {
        let mut file = BufReader::new(std::fs::File::open(path).expect("a pages file"));
        let (mut starts, mut at, mut line) = (Vec::new(), 0u64, Vec::new());
        loop {
            line.clear();
            let read = file.read_until(b'\n', &mut line).expect("readable") as u64;
            if read == 0 {
                break;
            }
            starts.push(at);
            at += read;
        }
        Session { name: name.into(), file: RefCell::new(file), starts }
    }

    fn page(&self, index: usize) -> Value {
        let mut file = self.file.borrow_mut();
        file.seek(SeekFrom::Start(self.starts[index.min(self.starts.len() - 1)])).expect("seekable");
        let mut line = String::new();
        file.read_line(&mut line).expect("a line");
        serde_json::from_str(&line).expect("a page is JSON")
    }
}

struct Pages {
    sessions: Vec<Session>,
    next: RefCell<Vec<usize>>,
}

impl Engine for Pages {
    fn capabilities(&self) -> Option<Map<String, Value>> {
        json!({"trace": 1}).as_object().cloned()
    }

    fn call(&self, command: &str, fields: Map<String, Value>) -> Result<Value, EngineFailure> {
        let session = fields.get("session").and_then(Value::as_str).unwrap_or_default();
        let index = self.sessions.iter().position(|known| known.name == session).expect("a known session");
        match command {
            "trace_query" => {
                let mut next = self.next.borrow_mut();
                if fields.get("after").is_none_or(Value::is_null) {
                    next[index] = 0;
                }
                let page = self.sessions[index].page(next[index]);
                next[index] += 1;
                Ok(page)
            }
            _ => Ok(json!({"revision": 7})),
        }
    }
}

struct NoRuntime;

impl Runtime for NoRuntime {
    fn serves(&self, _launch: &Map<String, Value>) -> bool {
        false
    }

    fn call(&self, _action: &str, _args: Map<String, Value>) -> Result<Value, Stop> {
        Err(Stop::value_error("no runtime"))
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let repeat: usize = args.get(3).map_or(1, |text| text.parse().expect("a count"));
    let engine =
        Pages { sessions: vec![Session::open("owner", &args[1]), Session::open("replica", &args[2])], next: RefCell::new(vec![0, 0]) };
    let state = State::default();
    let settings = json!({});
    let tool = Tool { engine: &engine, runtime: &NoRuntime, state: &state, settings: &settings, python: None };
    for _ in 0..repeat {
        let options = json!({"against": "replica", "mode": "pair"}).as_object().cloned().expect("an object");
        let started = Instant::now();
        let reply = tool.handle("diff", Some(&json!("owner")), options).map_err(|_| "the pairing stopped").expect("a report");
        let text = serde_json::to_string(&reply).expect("JSON");
        if std::env::var_os("PAIR_MEM_PRINT").is_some() {
            eprintln!("{}", &text[..text.len().min(2000)]);
        }
        let digest = text.bytes().fold(0u32, |hash, byte| hash.wrapping_mul(31).wrapping_add(u32::from(byte)));
        println!("{{\"wall_ms\": {:.3}, \"length\": {}, \"digest\": {digest}}}", started.elapsed().as_secs_f64() * 1000.0, text.len());
    }
}
