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

/// One `hydralysis call TOOL` with ENV added, its `result`; a refusal fails the test.
fn call_with(tool: &str, args: &Value, env: &[(&str, &std::ffi::OsStr)]) -> Value {
    let mut command = Command::new(env!("CARGO_BIN_EXE_hydralysis"));
    command.args(["call", tool, "--args", &args.to_string()]).env("IDADIR", "");
    for (key, value) in env {
        command.env(key, value);
    }
    let output = command.output().expect("the executable runs");
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    let reply: Value = serde_json::from_str(&text).unwrap_or_else(|_| panic!("{tool} {args}: {text}"));
    assert_eq!(reply["ok"], json!(true), "{tool} {args}: {reply}");
    reply["result"].clone()
}

fn changes(root: &Path) -> Vec<Value> {
    std::fs::read_to_string(root.join("facts-changes.jsonl"))
        .unwrap_or_default()
        .lines()
        .filter_map(|line| line.split_once(' ').and_then(|(_, entry)| serde_json::from_str(entry).ok()))
        .collect()
}

/// A script that changes names, comments and types in IDA: the struct's fields sit at 0, 4 and 8.
fn changes_in_ida(rva: &str) -> String {
    format!(
        "import idc, ida_nalt, ida_typeinf\nea = ida_nalt.get_imagebase() + {rva}\nidc.set_name(ea, 'hy_from_ida')\n\
         idc.set_cmt(ea + 4, 'ida says hi', 0)\nidc.set_func_cmt(ea, 'whole function note', 0)\n\
         ida_typeinf.parse_decls(ida_typeinf.get_idati(), 'struct HyThing {{ int a; char pad[4]; void *p; }};', None, ida_typeinf.HTI_DCL)\n"
    )
}

/// What changes in IDA goes to the shared change log once, and only that: not the analysis of a new database, and not what a
/// readonly script took back.
#[test]
fn what_changes_in_ida_is_recorded_once() {
    if skip() {
        return;
    }
    let root = std::env::temp_dir().join(format!("hydralysis ida journal {}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let exe = root.join("where.exe");
    std::fs::copy(windows("System32"), &exe).unwrap();
    let ask = |action: &str, more: Value| {
        let mut args = json!({"action": action, "exe": exe.to_string_lossy()});
        args.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        ida(&root, &args)
    };
    assert_eq!(ask("open", json!({}))["state"], json!("ready"));
    assert!(changes(&root).is_empty(), "the analysis is not a change: {:?}", changes(&root));
    let row = ask("functions", json!({"limit": 50}))["functions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["size"].as_u64() > Some(64) && row["thunk"] == json!(false))
        .cloned()
        .expect("a real function");
    let rva = row["rva"].as_str().unwrap().to_owned();
    let hidden = changes_in_ida(&rva).replace("idc.set_name(", "getattr(idc, 'set' + '_name')(");
    let taken_back = ask("script", json!({"code": hidden}));
    assert!(taken_back.get("changes_from_ida").is_none(), "{taken_back}");
    let kept = ask("script", json!({"code": changes_in_ida(&rva), "readonly": false}));
    assert_eq!(kept["changes_from_ida"], json!({"recorded": 4}), "{kept}");
    let found = changes(&root);
    let kinds: Vec<(&str, &str)> = found.iter().map(|entry| (entry["origin"].as_str().unwrap(), entry["kind"].as_str().unwrap())).collect();
    assert_eq!(kinds, [("ida", "rename"), ("ida", "comment"), ("ida", "comment"), ("ida", "type_def")], "{found:?}");
    assert_eq!(found[0]["after"], json!("hy_from_ida"));
    assert_eq!(found[2]["payload"]["function"], json!(true));
    let offsets: Vec<u64> =
        found[3]["payload"]["fields"].as_array().unwrap().iter().map(|field| field["offset"].as_u64().unwrap()).collect();
    assert_eq!((found[3]["payload"]["size"].clone(), offsets), (json!(16), vec![0, 4, 8]));
    // asked again, nothing is new
    assert!(ask("script", json!({"code": "result = 1", "readonly": false})).get("changes_from_ida").is_none());
    assert_eq!(changes(&root).len(), 4);
    let _ = std::fs::remove_dir_all(&root);
}

/// `ida action=install` puts the window plugin where IDA loads it, and an IDA that opens a database announces itself beside it
/// (its PID, port and token) for as long as the database is open.
#[test]
fn an_ida_window_announces_the_database_it_has_open() {
    if skip() {
        return;
    }
    let root = std::env::temp_dir().join(format!("hydralysis ida window {}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let user = root.join("idausr");
    std::fs::create_dir_all(&user).unwrap();
    // the user's own IDA folder stays second: its licence and settings are read from there
    let own = Path::new(&std::env::var_os("APPDATA").expect("Windows")).join("Hex-Rays").join("IDA Pro");
    let idausr = std::env::join_paths([user.clone(), own]).unwrap();
    let env = [("HYDRALYSIS_ROOT", root.as_os_str()), ("IDAUSR", idausr.as_os_str())];
    let installed = call_with("ida", &json!({"action": "install"}), &env);
    assert_eq!(installed["window_plugin"]["state"], json!("current"), "{installed}");
    assert!(user.join("plugins").join("hydralysis_ida.py").is_file());
    let status = call_with("ida", &json!({"action": "status"}), &env);
    assert_eq!(status["window_plugin"], json!("current"), "{status}");

    let exe = root.join("where.exe");
    std::fs::copy(windows("System32"), &exe).unwrap();
    let opened = call_with("ida", &json!({"action": "open", "exe": exe.to_string_lossy()}), &env);
    assert_eq!(opened["state"], json!("ready"), "{opened}");
    let idb = PathBuf::from(opened["idb"].as_str().expect("the database"));
    // the IDA that made the database ends on its own: its unpacked files go once it has saved
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    while idb.with_extension("id0").exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    let probe = root.join("probe.py");
    std::fs::write(
        &probe,
        "import os, json, ida_loader, ida_pro\nm = ida_loader.get_path(ida_loader.PATH_TYPE_IDB) + '.hydralysis'\n\
         seen = json.load(open(m)) if os.path.exists(m) else {}\n\
         print('HYPROBE', json.dumps({'pid': seen.get('pid') == os.getpid(), 'keys': sorted(seen)}))\nida_pro.qexit(0)\n",
    )
    .unwrap();
    let log = root.join("idat.log");
    let idat = PathBuf::from(status["idat_path"].as_str().expect("idat"));
    let ended = Command::new(idat)
        .arg("-A")
        .arg(format!("-L{}", log.display()))
        .arg(format!("-S\"{}\"", probe.display()))
        .arg(&idb)
        .env("IDAUSR", &idausr)
        .env("TVHEADLESS", "1")
        .status()
        .expect("idat runs");
    assert!(ended.success(), "{ended}");
    let text = std::fs::read_to_string(&log).unwrap_or_default();
    assert!(text.contains(r#"HYPROBE {"pid": true, "keys": ["pid", "port", "release", "token"]}"#), "{text}");
    let mut announced = idb.into_os_string();
    announced.push(".hydralysis");
    assert!(!Path::new(&announced).exists(), "the announcement goes with the window");
    let _ = std::fs::remove_dir_all(&root);
}

/// With the Hydra engine as well (`HYDRALYSIS_INTEGRATION_ENGINE` and `_CLIENT`): renames, comments and structs made in either
/// engine reach the other with every field at its offset, and `engine=both` answers both decompilers for a function IDA never
/// decompiled before.
#[test]
fn changes_cross_between_ida_and_hydra() {
    if skip() {
        return;
    }
    let (Ok(engine), Ok(client)) = (std::env::var("HYDRALYSIS_INTEGRATION_ENGINE"), std::env::var("HYDRALYSIS_INTEGRATION_CLIENT")) else {
        eprintln!("SKIPPED: needs HYDRALYSIS_INTEGRATION_ENGINE and HYDRALYSIS_INTEGRATION_CLIENT as well");
        return;
    };
    let root = std::env::temp_dir().join(format!("hydralysis ida hydra {}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("data")).unwrap();
    let mut settings = json!({"hydra_dir": engine, "hydra_client": client, "hydra_idle_s": 900});
    if std::env::var_os("HYDRALYSIS_INTEGRATION_PINNED").is_none() {
        settings["hydra_allow_unpinned"] = json!(true);
    }
    if let Ok(java) = std::env::var("JAVA_HOME") {
        settings["java_home"] = json!(java.trim_end_matches(['\\', '/']));
    }
    std::fs::write(root.join("config.json"), settings.to_string()).unwrap();
    let (data, config) = (root.join("data"), root.join("config.json"));
    let env = [
        ("HYDRALYSIS_ROOT", data.as_os_str()),
        ("HYDRALYSIS_CONFIG", config.as_os_str()),
        ("HYDRALYSIS_AGENT_ID", std::ffi::OsStr::new("ida-hydra-test")),
    ];
    let call = |tool: &str, args: Value| call_with(tool, &args, &env);
    let exe = root.join("where.exe");
    std::fs::copy(windows("System32"), &exe).unwrap();
    let job = call("prepare", json!({"exe": exe.to_string_lossy(), "target": "w"}))["job_id"].as_str().unwrap().to_owned();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(600);
    loop {
        let state = call("job", json!({"action": "status", "id": job}))["state"].clone();
        if state == json!("done") {
            break;
        }
        assert!(["queued", "starting", "running"].contains(&state.as_str().unwrap()), "{state}");
        assert!(std::time::Instant::now() < deadline, "prepare took too long");
        std::thread::sleep(std::time::Duration::from_secs(2));
    }
    let functions = call("ida", json!({"action": "functions", "target": "w", "limit": 50}))["functions"].as_array().unwrap().clone();
    let real: Vec<&Value> = functions.iter().filter(|row| row["size"].as_u64() > Some(64) && row["thunk"] == json!(false)).collect();
    let (first, second) = (real[0]["rva"].as_str().unwrap().to_owned(), real[1]["rva"].as_str().unwrap().to_owned());

    // IDA to Hydra
    call("ida", json!({"action": "script", "target": "w", "code": changes_in_ida(&first), "readonly": false}));
    let seen = call("ghidra_query", json!({"target": "w", "action": "decompile", "address": format!("rva:{first}")}));
    assert_eq!(seen["ida_sync"], json!({"applied": 4, "refused": []}), "{seen}");
    assert_eq!(seen["function"]["name"], json!("hy_from_ida"));
    assert!(seen["c"].as_str().unwrap().contains("whole function note"), "{seen}");
    let again = call("ghidra_query", json!({"target": "w", "action": "decompile", "address": format!("rva:{first}")}));
    assert!(again.get("ida_sync").is_none(), "applied once: {again}");
    let layout = call("ghidra_query", json!({"target": "w", "action": "type", "options": {"path": "/ida/HyThing"}}));
    let fields: Vec<(u64, u64, String)> = layout["type"]["fields"]
        .as_array()
        .unwrap()
        .iter()
        .map(|field| (field["offset"].as_u64().unwrap(), field["length"].as_u64().unwrap(), field["field"].as_str().unwrap().to_owned()))
        .collect();
    assert_eq!(fields, [(0, 4, "a".to_owned()), (4, 4, "pad".to_owned()), (8, 8, "p".to_owned())], "{layout}");

    // Hydra to IDA
    let second_va = format!("{:#x}", 0x1_4000_0000_u64 + u64::from_str_radix(second.trim_start_matches("0x"), 16).unwrap());
    let mut revision = call("ghidra_query", json!({"target": "w", "action": "status"}))["view_revision"].clone();
    for options in [
        json!({"kind": "comment", "comment": "plate from hydra"}),
        json!({"kind": "rename", "name": "hy_from_hydra"}),
        json!({"kind": "struct", "path": "/hy/HyFromHydra", "size": 24,
               "fields": [{"offset": 0, "type": "int", "name": "count"}, {"offset": 8, "type": "pointer", "name": "next"},
                          {"offset": 16, "type": "ushort", "name": "flags"}]}),
    ] {
        let mut options = options;
        options["source"] = json!("ida and hydra test");
        options["expect_revision"] = revision;
        let address = if options["kind"] == json!("struct") { String::new() } else { second_va.clone() };
        let edited = call("ghidra_query", json!({"target": "w", "action": "type_edit", "address": address, "options": options}));
        assert_eq!(edited["ok"], json!(true), "{edited}");
        revision = edited["view_revision"].clone();
    }
    let read = format!(
        "import idc, ida_nalt, ida_funcs, ida_typeinf\nea = ida_nalt.get_imagebase() + {second}\nt = ida_typeinf.tinfo_t()\n\
         t.get_named_type(ida_typeinf.get_idati(), 'HyFromHydra')\nudt = ida_typeinf.udt_type_data_t()\nt.get_udt_details(udt)\n\
         result = [idc.get_name(ea), ida_funcs.get_func_cmt(ida_funcs.get_func(ea), 0), t.get_size(), [[m.name, m.offset // 8] for m in udt]]"
    );
    let in_ida = call("ida", json!({"action": "script", "target": "w", "code": read}))["result"].clone();
    assert_eq!(
        in_ida,
        json!(["hy_from_hydra", "plate from hydra", 24, [["count", 0], ["gap_4", 4], ["next", 8], ["flags", 16], ["gap_12", 18]]]),
        "{in_ida}"
    );

    // both decompilers, for a function IDA never decompiled
    let both = call(
        "ida",
        json!({"action": "decompile", "target": "w", "address": format!("rva:{}", real[2]["rva"].as_str().unwrap()), "engine": "both"}),
    );
    assert!(both["hydra"].is_object() && both["ida"].is_object(), "{both}");
    assert!(both["ida"]["pseudocode"].as_str().unwrap().contains('{'), "{both}");
    call("backend", json!({"action": "stop"}));
    let _ = std::fs::remove_dir_all(&root);
}

/// `hydralysis call ida` that is expected to be refused: its error text.
fn ida_refused(root: &Path, args: &Value) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_hydralysis"))
        .args(["call", "ida", "--args", &args.to_string()])
        .env("HYDRALYSIS_ROOT", root)
        .env("IDADIR", "")
        .output()
        .expect("the executable runs");
    let reply: Value = serde_json::from_slice(&output.stdout).expect("a JSON reply");
    assert_eq!(reply["ok"], json!(false), "{args}: {reply}");
    reply["error"].as_str().unwrap().to_owned()
}

/// The polynomial hash `for (; *text; ++text) sum = sum * 31 + *text;` as x86-64 code, position-independent.
const HASH_CODE: &str =
    "0fb60f84c97432554889e54883c70131c0662e0f1f8400000000000f1f44000089c2c1e20529c20fbec101d00fb60f4883c70184c975e95dc331c0c3";

fn hash_code() -> Vec<u8> {
    (0..HASH_CODE.len()).step_by(2).map(|at| u8::from_str_radix(&HASH_CODE[at..at + 2], 16).unwrap()).collect()
}

/// The smallest Linux x86-64 executable that holds CODE at its entry: an ELF header, one loadable segment, the code.
fn elf_with(code: &[u8]) -> Vec<u8> {
    const BASE: u64 = 0x40_0000;
    const HEADERS: u64 = 64 + 56;
    let size = HEADERS + code.len() as u64;
    let mut elf = Vec::new();
    elf.extend_from_slice(b"\x7fELF\x02\x01\x01\x00");
    elf.extend_from_slice(&[0; 8]);
    elf.extend_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    elf.extend_from_slice(&0x3eu16.to_le_bytes()); // x86-64
    elf.extend_from_slice(&1u32.to_le_bytes());
    elf.extend_from_slice(&(BASE + HEADERS).to_le_bytes()); // entry
    elf.extend_from_slice(&64u64.to_le_bytes()); // program headers
    elf.extend_from_slice(&0u64.to_le_bytes()); // no section headers
    elf.extend_from_slice(&0u32.to_le_bytes());
    for half in [64u16, 56, 1, 64, 0, 0] {
        elf.extend_from_slice(&half.to_le_bytes());
    }
    elf.extend_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    elf.extend_from_slice(&5u32.to_le_bytes()); // read, execute
    for word in [0, BASE, BASE, size, size, 0x1000] {
        elf.extend_from_slice(&word.to_le_bytes());
    }
    elf.extend_from_slice(code);
    elf
}

/// What the official IDA server does through Python, asked by name: renames (of locals too), comments, patches checked
/// against the bytes there, prototypes, definitions and a save; each shows in the next answer, and the ones Hydra keeps go to
/// the shared change log.
#[test]
fn the_edits_an_agent_asks_for_are_made_checked_and_logged() {
    if skip() {
        return;
    }
    let root = std::env::temp_dir().join(format!("hydralysis ida edits {}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let exe = root.join("where.exe");
    std::fs::copy(windows("System32"), &exe).unwrap();
    let ask = |action: &str, more: Value| {
        let mut args = json!({"action": action, "exe": exe.to_string_lossy()});
        args.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        ida(&root, &args)
    };
    ask("open", json!({}));
    let functions = ask("functions", json!({"limit": 200}));
    let row = functions["functions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["size"].as_u64() > Some(64) && row["thunk"] == json!(false))
        .expect("a real function")
        .clone();
    let address = format!("rva:{}", row["rva"].as_str().unwrap());
    let code = || ask("decompile", json!({"address": address}));

    let renamed = ask("rename", json!({"address": address, "name": "hy_edited"}));
    assert_eq!(renamed["result"]["name"], json!("hy_edited"), "{renamed}");
    assert_eq!(renamed["changes_from_ida"]["recorded"], json!(1), "a rename an agent asks for reaches Hydra: {renamed}");
    assert_eq!(code()["name"], json!("hy_edited"));

    let pseudocode = code()["pseudocode"].as_str().unwrap().to_owned();
    let local = pseudocode
        .lines()
        .find_map(|line| line.trim().split(';').next().and_then(|decl| decl.split([' ', '*']).rfind(|word| word.starts_with('v'))))
        .expect("a local variable")
        .to_owned();
    ask("rename", json!({"address": address, "local": local, "name": "hy_local"}));
    assert!(code()["pseudocode"].as_str().unwrap().contains("hy_local"), "the local {local} is renamed");

    let noted = ask("comment", json!({"address": address, "text": "checked by hand", "function": true}));
    assert_eq!(noted["changes_from_ida"]["recorded"], json!(1), "{noted}");
    assert!(code()["pseudocode"].as_str().unwrap().starts_with("// checked by hand"));

    let first = row["prologue_hex"].as_str().unwrap()[..2].to_owned();
    let other = if first == "cc" { "90" } else { "cc" };
    let refused =
        ida_refused(&root, &json!({"action": "patch", "exe": exe.to_string_lossy(), "address": address, "bytes": "c3", "expect": other}));
    assert!(refused.contains("bytes_differ") && refused.contains("nothing was written"), "{refused}");
    let patched = ask("patch", json!({"address": address, "bytes": "c3", "expect": first}));
    assert_eq!((patched["result"]["before"].clone(), patched["result"]["after"].clone()), (json!(first), json!("c3")), "{patched}");
    assert_eq!(ask("disasm", json!({"address": address, "count": 1}))["instructions"][0]["mnemonic"], json!("retn"));
    let reverted = ask("patch", json!({"address": address, "revert": true, "size": 1}));
    assert_eq!(reverted["result"]["after"], json!(first), "{reverted}");
    assert_eq!(reverted["result"]["original"], json!(first));

    let typed = ask("set_type", json!({"address": address, "declaration": "int __fastcall hy_edited(void *context, int flags);"}));
    assert_eq!(typed["result"]["type"], json!("int __fastcall hy_edited(void *context, int flags)"), "{typed}");
    assert!(code()["signature"].as_str().unwrap().contains("void *context, int flags"));

    let gone = ask("define", json!({"address": address, "kind": "undefine"}));
    assert_eq!(gone["result"]["function"], Value::Null, "{gone}");
    let back = ask("define", json!({"address": address, "kind": "function"}));
    assert_eq!(back["result"]["function"]["start"]["rva"], row["rva"], "{back}");
    assert_eq!(ask("save", json!({}))["result"]["saved"], json!(true));

    let domain = ask("script", json!({"code": "result = [type(db).__name__, len(list(db.functions)) > 20]"}));
    assert_eq!(domain["result"], json!(["Database", true]), "scripts get the ida-domain Database: {domain}");
    let _ = std::fs::remove_dir_all(&root);
}

/// Not only Windows programs: an ELF, and a raw image loaded with the processor, loader and base IDA's command line takes.
#[test]
fn other_formats_and_raw_images_are_loaded_as_told() {
    if skip() {
        return;
    }
    let root = std::env::temp_dir().join(format!("hydralysis ida formats {}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();

    let elf = root.join("hash.elf");
    std::fs::write(&elf, elf_with(&hash_code())).unwrap();
    let opened = ida(&root, &json!({"action": "open", "exe": elf.to_string_lossy()}));
    assert_eq!(opened["state"], json!("ready"), "{opened}");
    let entry = ida(&root, &json!({"action": "decompile", "exe": elf.to_string_lossy(), "address": "va:0x400078"}));
    assert!(entry["pseudocode"].as_str().unwrap().contains("31 *"), "{entry}");

    let raw = root.join("firmware.bin");
    std::fs::write(&raw, hash_code()).unwrap();
    let image = |action: &str, more: Value| {
        let mut args = json!({"action": action, "exe": raw.to_string_lossy()});
        args.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        ida(&root, &args)
    };
    let loaded = image("open", json!({"processor": "metapc", "loader": "Binary file", "base": "0x10000"}));
    assert_eq!((loaded["state"].clone(), loaded["bits"].clone()), (json!("ready"), json!(64)), "{loaded}");
    let made = image("define", json!({"address": "va:0x10000", "kind": "function"}));
    assert_eq!(made["result"]["function"]["end"]["va"], json!(format!("{:#x}", 0x10000 + hash_code().len())), "{made}");
    assert!(image("decompile", json!({"address": "va:0x10000"}))["pseudocode"].as_str().unwrap().contains("31 *"));
    let _ = std::fs::remove_dir_all(&root);
}

/// A server keeps what a script session defined, lists its databases, takes the only one open when a call names none, and
/// answers questions about IDA's Python API without any.
#[test]
fn a_server_keeps_script_sessions_and_knows_its_databases() {
    if skip() {
        return;
    }
    let root = std::env::temp_dir().join(format!("hydralysis ida server {}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let exe = root.join("where.exe");
    std::fs::copy(windows("System32"), &exe).unwrap();
    let mut server = Server::start(&root);

    let found = server.ida(&json!({"action": "reference", "query": "decompile function", "limit": 3}));
    let names: Vec<&str> = found["entries"].as_array().unwrap().iter().map(|entry| entry["module"].as_str().unwrap()).collect();
    assert!(!names.is_empty() && names.iter().all(|module| module.starts_with("ida_")), "{found}");
    assert!(found["entries"][0]["signature"].as_str().unwrap().contains("decompile"), "{found}");

    assert_eq!(server.ida(&json!({"action": "databases"}))["total"], json!(0));
    server.ida(&json!({"action": "open", "exe": exe.to_string_lossy()}));
    let open = server.ida(&json!({"action": "databases"}));
    assert_eq!(open["total"], json!(1), "{open}");
    let named = server.ida(&json!({"action": "functions", "limit": 5}));
    assert_eq!(named["sha256"], open["databases"][0]["sha256"], "the only database is the one a call without exe is about");

    server.ida(&json!({"action": "script", "session": "mine", "code": "kept = len(list(db.functions))"}));
    let again = server.ida(&json!({"action": "script", "session": "mine", "code": "result = kept"}));
    assert_eq!(again["result"], named["total"], "a session keeps what its scripts defined: {again}");
    let apart = server.send("tools/call", json!({"name": "ida", "arguments": {"action": "script", "code": "result = kept"}}));
    assert_eq!(apart["result"]["isError"], json!(true), "a script outside the session does not see it: {apart}");
    drop(server);
    let _ = std::fs::remove_dir_all(&root);
}
