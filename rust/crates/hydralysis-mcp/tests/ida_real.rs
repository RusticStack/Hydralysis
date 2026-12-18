//! The `ida` tool on an installed IDA Pro 9, with nothing configured. CI has no IDA: set `HY_IDA_REAL=1` to run it.

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

fn skip() -> bool {
    let skipped = std::env::var("HY_IDA_REAL").as_deref() != Ok("1");
    if skipped {
        eprintln!("SKIPPED: needs an installed IDA Pro 9; set HY_IDA_REAL=1");
    }
    skipped
}

/// One `hydralysis call ida` in its own process, so that everything it shows was saved by the one before.
fn ida(root: &Path, args: &Value) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_hydralysis"))
        .args(["call", "ida", "--args", &args.to_string()])
        .env("HYDRALYSIS_ROOT", root)
        .env("IDADIR", "")
        .output()
        .expect("the executable runs");
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    let reply: Value = serde_json::from_str(&text).unwrap_or_else(|_| panic!("{args}: {text} {}", String::from_utf8_lossy(&output.stderr)));
    assert_eq!(reply["ok"], json!(true), "{args}: {reply}");
    reply["result"].clone()
}

/// One `hydralysis mcp` server, so that a call can find what the calls before it left in the same IDA.
struct Server {
    child: Child,
    input: Option<ChildStdin>,
    output: BufReader<ChildStdout>,
    id: u64,
}

impl Server {
    fn start(root: &Path) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_hydralysis"))
            .arg("mcp")
            .env("HYDRALYSIS_ROOT", root)
            .env("IDADIR", "")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("the server starts");
        let (input, output) = (child.stdin.take(), BufReader::new(child.stdout.take().unwrap()));
        let mut server = Self { child, input, output, id: 0 };
        server.send(
            "initialize",
            json!({"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}}),
        );
        server
    }

    fn send(&mut self, method: &str, params: Value) -> Value {
        self.id += 1;
        let line = json!({"jsonrpc": "2.0", "id": self.id, "method": method, "params": params}).to_string() + "\n";
        self.input.as_mut().unwrap().write_all(line.as_bytes()).unwrap();
        self.input.as_mut().unwrap().flush().unwrap();
        let mut reply = String::new();
        self.output.read_line(&mut reply).unwrap();
        serde_json::from_str(&reply).unwrap_or_else(|_| panic!("{method}: {reply}"))
    }

    fn ida(&mut self, args: &Value) -> Value {
        let reply = self.send("tools/call", json!({"name": "ida", "arguments": args}));
        assert_eq!(reply["result"]["isError"], json!(false), "{args}: {reply}");
        serde_json::from_str(reply["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        drop(self.input.take());
        let _ = self.child.wait();
    }
}

/// Every page of ACTION with LIMIT and MORE, cursor after cursor: the rows of FIELD as (rva, KEY), and the totals shown.
fn all_pages(
    ask: &mut dyn FnMut(Value) -> Value,
    action: &str,
    field: &str,
    key: &str,
    more: &Value,
) -> (Vec<(String, String)>, Vec<Value>) {
    let (mut rows, mut totals, mut cursor) = (Vec::new(), Vec::new(), Value::Null);
    loop {
        let mut args = json!({"action": action, "limit": 37, "cursor": cursor});
        args.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        let page = ask(args);
        totals.push(page["total"].clone());
        rows.extend(
            page[field]
                .as_array()
                .unwrap()
                .iter()
                .map(|row| (row["rva"].as_str().unwrap().to_owned(), row[key].as_str().unwrap().to_owned())),
        );
        cursor = page["next_cursor"].clone();
        if cursor.is_null() {
            return (rows, totals);
        }
    }
}

/// What IDA's own Python lists, as (rva, text) pairs; SCRIPT sets `result` to them.
fn listed(ask: &mut dyn FnMut(Value) -> Value, script: &str) -> Vec<(String, String)> {
    let code = format!("import ida_bytes, ida_funcs, ida_nalt, idautils\nbase = ida_nalt.get_imagebase()\n{script}");
    let reply = ask(json!({"action": "script", "code": code}));
    serde_json::from_value(reply["result"].clone()).unwrap_or_else(|_| panic!("{reply}"))
}

/// Paged functions and strings list what IDA lists, filtered or not, and a string a script changes is shown changed.
fn pages_match_ida(root: &Path, exe: &Path) {
    let mut server = Server::start(root);
    let mut ask = |args: Value| {
        let mut args = args;
        args["exe"] = json!(exe.to_string_lossy());
        server.ida(&args)
    };
    let functions = listed(&mut ask, "result = [[hex(ea - base), ida_funcs.get_func_name(ea)] for ea in idautils.Functions()]");
    assert!(functions.len() > 37, "more than one page: {}", functions.len());
    let (paged, totals) = all_pages(&mut ask, "functions", "functions", "name", &json!({}));
    assert_eq!(paged, functions);
    assert!(totals.iter().all(|total| *total == json!(functions.len())), "{totals:?}");
    let wanted = |name: &str| name.to_lowercase().contains("ma");
    let (filtered, _) = all_pages(&mut ask, "functions", "functions", "name", &json!({"contains": "mA"}));
    assert_eq!(filtered, functions.iter().filter(|(_, name)| wanted(name)).cloned().collect::<Vec<_>>());

    let strings = "found = idautils.Strings()\nfound.setup(strtypes=[ida_nalt.STRTYPE_C, ida_nalt.STRTYPE_C_16], minlen=4)\n\
                   result = [[hex(one.ea - base), (ida_bytes.get_strlit_contents(one.ea, one.length, one.strtype) or b'').decode('utf-8', 'replace')] for one in found]";
    let texts = listed(&mut ask, strings);
    assert!(texts.len() > 37, "more than one page: {}", texts.len());
    for round in 0..2 {
        // the second round reads what the first one kept
        let (paged, _) = all_pages(&mut ask, "strings", "strings", "text", &json!({"with_xrefs": false}));
        assert_eq!(paged, texts, "round {round}");
        let (filtered, _) = all_pages(&mut ask, "strings", "strings", "text", &json!({"with_xrefs": false, "contains": "E"}));
        assert_eq!(
            filtered,
            texts.iter().filter(|(_, text)| text.to_lowercase().contains('e')).cloned().collect::<Vec<_>>(),
            "round {round}"
        );
    }
    let (rva, text) = texts.iter().find(|(_, text)| text.is_ascii() && text.len() > 4).unwrap().clone();
    let patch = format!("import ida_bytes, ida_nalt\nida_bytes.patch_byte(ida_nalt.get_imagebase() + {rva}, ord('#'))");
    ask(json!({"action": "script", "code": patch, "readonly": false}));
    let (paged, _) = all_pages(&mut ask, "strings", "strings", "text", &json!({"with_xrefs": false, "contains": &text[1..]}));
    assert!(paged.contains(&(rva, format!("#{}", &text[1..]))), "a changed string is shown changed: {paged:?}");
}

fn windows(folder: &str) -> PathBuf {
    Path::new(&std::env::var_os("SystemRoot").expect("Windows")).join(folder).join("where.exe")
}

fn a_session_on(program: &Path, bits: u64) {
    // IDA and the shell both have to cope with a space in the path
    let root = std::env::temp_dir().join(format!("hydralysis ida {bits} {}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    // a copy: where.exe of the system folder must not get a database beside it
    let exe = root.join("where.exe");
    std::fs::copy(program, &exe).unwrap();
    let ask = |action: &str, more: Value| {
        let mut args = json!({"action": action, "exe": exe.to_string_lossy()});
        args.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        ida(&root, &args)
    };

    let opened = ask("open", json!({}));
    assert_eq!((opened["state"].clone(), opened["bits"].clone()), (json!("ready"), json!(bits)), "{opened}");
    let functions = ask("functions", json!({"limit": 200}));
    let rows = functions["functions"].as_array().unwrap();
    assert!(rows.len() > 20, "{functions}");
    let image = hy_pe::Image::open(&exe).unwrap();
    for row in rows {
        let rva = i64::from_str_radix(row["rva"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
        let shown = row["prologue_hex"].as_str().unwrap();
        let bytes: String =
            image.read_rva(rva, i64::try_from(shown.len() / 2).unwrap()).unwrap().iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(bytes, shown, "{row}");
    }

    let row = rows.iter().find(|row| row["size"].as_u64() > Some(64) && row["thunk"] == json!(false)).expect("a real function");
    let address = format!("rva:{}", row["rva"].as_str().unwrap());
    let code = ask("decompile", json!({"address": address}));
    assert!(code["pseudocode"].as_str().unwrap().contains('{'), "{code}");
    assert!(!ask("disasm", json!({"address": address, "count": 5}))["instructions"].as_array().unwrap().is_empty());

    let rename = format!("import idc, ida_nalt\nidc.set_name(ida_nalt.get_imagebase() + {}, 'hy_renamed')", row["rva"].as_str().unwrap());
    let name = || ask("decompile", json!({"address": address}))["name"].clone();
    ask("script", json!({"code": rename.replace("idc.set_name", "getattr(idc, 'set' + '_name')")}));
    assert_eq!(name(), row["name"], "a script changes nothing unless told to");
    ask("script", json!({"code": rename, "readonly": false}));
    assert_eq!(name(), json!("hy_renamed"), "a change is saved, and no cached answer hides it");
    pages_match_ida(&root, &exe);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_session_on_a_64_bit_program() {
    if !skip() {
        a_session_on(&windows("System32"), 64);
    }
}

#[test]
fn a_session_on_a_32_bit_program() {
    if !skip() {
        a_session_on(&windows("SysWOW64"), 32);
    }
}

/// A server that ends does not wait for its IDA, which goes on saving the database: the next server's open waits for that IDA
/// instead of failing on files it still holds.
#[test]
fn a_server_that_ends_hands_its_database_to_the_next() {
    if skip() {
        return;
    }
    let root = std::env::temp_dir().join(format!("hydralysis ida handover {}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let exe = root.join("kernel32.dll");
    std::fs::copy(windows("System32").with_file_name("kernel32.dll"), &exe).unwrap();
    let args = |action: &str| json!({"action": action, "exe": exe.to_string_lossy(), "limit": 50});
    ida(&root, &args("open"));
    for round in 0..6 {
        let mut server = Server::start(&root);
        assert!(!server.ida(&args("functions"))["functions"].as_array().unwrap().is_empty(), "round {round}");
        // a change, so that the IDA left behind has a database to save
        let mut change = args("script");
        change["code"] = json!(format!("import idc, ida_nalt\nidc.set_cmt(ida_nalt.get_imagebase() + 0x1000, 'round {round}', 0)"));
        change["readonly"] = json!(false);
        server.ida(&change);
        drop(server);
        let mut next = Server::start(&root);
        assert!(!next.ida(&args("functions"))["functions"].as_array().unwrap().is_empty(), "round {round}: the next server opens it");
    }
    let _ = std::fs::remove_dir_all(&root);
}
