use hy_ida::config::IdaConfig;
use hy_ida::error::{IdaError, Result};
use hy_ida::protocol::{
    METHOD_CLOSE_DATABASE, METHOD_DECOMPILE, METHOD_DISASM, METHOD_EXECUTE_PYTHON, METHOD_FUNCTIONS, METHOD_OPEN_DATABASE, METHOD_PING,
    METHOD_RENAME, METHOD_SAVE_DATABASE, METHOD_STRINGS, METHOD_TYPES, METHOD_XREFS, WorkerRequest,
};
use hy_ida::transport::{IdaTransport, IdaWorkerHandle};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Debug, Default)]
pub struct FakeCounters {
    pub spawns: AtomicUsize,
    pub opens: AtomicUsize,
    pub saves: AtomicUsize,
    pub closes: AtomicUsize,
    pub pings: AtomicUsize,
    pub decompiles: AtomicUsize,
    pub script_calls: AtomicUsize,
    pub methods: Mutex<Vec<String>>,
}

pub struct FakeIdaTransport {
    pub reported_sha256: Mutex<String>,
    pub image_base: u64,
    pub bits: u32,
    pub functions: u64,
    pub open_delay: Duration,
    pub fail_next_call_dead: AtomicBool,
    pub fail_next_ping_dead: AtomicBool,
    pub write_idb_on_save: bool,
    pub counters: Arc<FakeCounters>,
    next_pid: AtomicU32,
    handles: Mutex<Vec<Arc<FakeHandle>>>,
}

impl FakeIdaTransport {
    pub fn new(sha256: &str) -> Arc<Self> {
        Arc::new(Self {
            reported_sha256: Mutex::new(sha256.to_owned()),
            image_base: 0x0040_0000,
            bits: 32,
            functions: 8966,
            open_delay: Duration::ZERO,
            fail_next_call_dead: AtomicBool::new(false),
            fail_next_ping_dead: AtomicBool::new(false),
            write_idb_on_save: true,
            counters: Arc::new(FakeCounters::default()),
            next_pid: AtomicU32::new(41_000),
            handles: Mutex::new(Vec::new()),
        })
    }

    #[allow(dead_code)]
    pub fn kill_all_live_handles(&self) {
        for h in self.handles.lock().unwrap().iter() {
            h.alive.store(false, Ordering::SeqCst);
        }
    }
}

pub struct FakeHandle {
    pid: u32,
    idb_path: PathBuf,
    alive: AtomicBool,
    transport: Arc<FakeIdaTransport>,
}

impl IdaTransport for FakeIdaTransport {
    fn spawn(&self, _config: &IdaConfig, idb_path: &Path) -> Result<Arc<dyn IdaWorkerHandle>> {
        self.counters.spawns.fetch_add(1, Ordering::SeqCst);
        let pid = self.next_pid.fetch_add(1, Ordering::SeqCst);
        let _ = (pid, idb_path);
        unreachable!("use FakeIdaTransportArc wrapper")
    }
}

/// The handles share the state of the one `FakeIdaTransport`.
pub struct SharedFakeTransport(pub Arc<FakeIdaTransport>);

impl IdaTransport for SharedFakeTransport {
    fn spawn(&self, _config: &IdaConfig, idb_path: &Path) -> Result<Arc<dyn IdaWorkerHandle>> {
        self.0.counters.spawns.fetch_add(1, Ordering::SeqCst);
        let pid = self.0.next_pid.fetch_add(1, Ordering::SeqCst);
        let handle =
            Arc::new(FakeHandle { pid, idb_path: idb_path.to_path_buf(), alive: AtomicBool::new(true), transport: Arc::clone(&self.0) });
        self.0.handles.lock().unwrap().push(Arc::clone(&handle));
        Ok(handle)
    }
}

impl IdaWorkerHandle for FakeHandle {
    fn call(&self, req: &WorkerRequest, cancel: Option<&dyn Fn() -> bool>) -> Result<Value> {
        if cancel.is_some_and(|c| c()) {
            return Err(IdaError::Cancelled(format!("{} cancelled", req.method)));
        }
        if !self.alive.load(Ordering::SeqCst) {
            return Err(IdaError::WorkerDead("simulated dead worker".into()));
        }
        self.transport.counters.methods.lock().unwrap().push(req.method.clone());

        if req.method == METHOD_PING {
            self.transport.counters.pings.fetch_add(1, Ordering::SeqCst);
            if self.transport.fail_next_ping_dead.swap(false, Ordering::SeqCst) {
                self.alive.store(false, Ordering::SeqCst);
                return Err(IdaError::WorkerDead("simulated ping failure".into()));
            }
            return Ok(json!({"pong": true}));
        }

        if req.method != METHOD_OPEN_DATABASE
            && req.method != METHOD_SAVE_DATABASE
            && req.method != METHOD_CLOSE_DATABASE
            && self.transport.fail_next_call_dead.swap(false, Ordering::SeqCst)
        {
            self.alive.store(false, Ordering::SeqCst);
            return Err(IdaError::WorkerDead("simulated mid-call crash".into()));
        }

        match req.method.as_str() {
            METHOD_OPEN_DATABASE => {
                if !self.transport.open_delay.is_zero() {
                    std::thread::sleep(self.transport.open_delay);
                }
                self.transport.counters.opens.fetch_add(1, Ordering::SeqCst);
                let sha = self.transport.reported_sha256.lock().unwrap().clone();
                let resumed = req.params.get("resumed").and_then(Value::as_bool).unwrap_or(false);
                Ok(json!({
                    "sha256": sha,
                    "image_base": format!("{:#x}", self.transport.image_base),
                    "bits": self.transport.bits,
                    "functions": self.transport.functions,
                    "pe_timestamp": 0x5f5e1000u32,
                    "pe_size": 4096u32,
                    "resumed": resumed,
                }))
            }
            METHOD_SAVE_DATABASE => {
                self.transport.counters.saves.fetch_add(1, Ordering::SeqCst);
                if self.transport.write_idb_on_save {
                    if let Some(parent) = self.idb_path.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    std::fs::write(&self.idb_path, b"FAKE-I64-SAVED")?;
                }
                Ok(json!({"saved": true}))
            }
            METHOD_CLOSE_DATABASE => {
                self.transport.counters.closes.fetch_add(1, Ordering::SeqCst);
                Ok(json!({"closed": true}))
            }
            METHOD_FUNCTIONS => Ok(json!({
                "total": self.transport.functions,
                "functions": [
                    {
                        "rva": "0x142a0",
                        "va": "0x4142a0",
                        "end_rva": "0x14310",
                        "size": 112,
                        "name": "CServerExoApp__Update",
                        "name_source": "msvc_rtti",
                        "flags": 0,
                        "chunks": [{"start_rva": "0x142a0", "end_rva": "0x14310"}]
                    }
                ],
                "next_cursor": null
            })),
            METHOD_DECOMPILE => {
                self.transport.counters.decompiles.fetch_add(1, Ordering::SeqCst);
                let addr = req.params.get("address").and_then(Value::as_str).unwrap_or("rva:0x142a0");
                let rva = if addr.contains("142b0") { 0x142b0u64 } else { 0x142a0u64 };
                let va = self.transport.image_base + rva;
                let name = if rva == 0x142b0 { "sub_4142B0" } else { "CServerExoApp__Update" };
                Ok(json!({
                    "rva": format!("{rva:#x}"),
                    "va": format!("{va:#x}"),
                    "name": name,
                    "signature": format!("int __thiscall {name}(void *this)"),
                    "pseudocode": format!("int __thiscall {name}(void *this)\n{{\n  return 1;\n}}\n"),
                }))
            }
            METHOD_DISASM => Ok(json!({
                "rva": "0x142a0",
                "va": "0x4142a0",
                "instructions": [
                    {"rva": "0x142a0", "va": "0x4142a0", "bytes": "55", "mnemonic": "push", "operands": "ebp", "text": "push ebp"},
                    {"rva": "0x142a1", "va": "0x4142a1", "bytes": "8B EC", "mnemonic": "mov", "operands": "ebp, esp", "text": "mov ebp, esp"}
                ]
            })),
            METHOD_XREFS => Ok(json!({
                "rva": "0x142a0",
                "callers": [{"rva": "0x10010", "kind": "call", "is_indirect": false}],
                "callees": [{"rva": "0x20020", "kind": "call", "is_indirect": false}],
                "data_refs": [],
                "indirect_resolved": [{"rva": "0x30040", "via": "vtable:0x50000[2]"}]
            })),
            METHOD_STRINGS => Ok(json!({
                "strings": [
                    {"rva": "0x90000", "va": "0x490000", "encoding": "ascii", "text": "swkotor", "xref_count": 3, "sample_xref_rvas": ["0x142a0"]}
                ],
                "next_cursor": null
            })),
            METHOD_RENAME => Ok(json!({
                "renamed": true,
                "rva": req.params.get("rva").cloned().unwrap_or(Value::Null),
                "name": req.params.get("name").cloned().unwrap_or(Value::Null),
            })),
            METHOD_TYPES if req.params.get("name").and_then(Value::as_str) == Some("Broken") => Ok(json!({
                "types": [
                    {"name": "Before", "kind": "struct", "size": 8},
                    {"name": "Broken", "kind": "vtable", "vtable_rva": "0x60000", "slot_count": 1, "slots": [{"slot_index": 5, "fn_rva": "0x142a0"}]},
                    {"name": "After", "kind": "struct", "size": 16}
                ]
            })),
            METHOD_TYPES => Ok(json!({
                "types": [
                    {"name": "CServerExoApp", "kind": "struct", "size": 64},
                    {
                        "name": "CServerExoApp",
                        "kind": "vtable",
                        "vtable_rva": "0x50000",
                        "slot_count": 3,
                        "slots": [
                            {"slot_index": 0, "fn_rva": "0x142a0", "fn_name": "CServerExoApp__Update"},
                            {"slot_index": 2, "fn_rva": "0x142b0", "fn_name": "sub_4142B0"}
                        ]
                    }
                ],
                "applied": req.params.get("action").and_then(Value::as_str) == Some("apply")
            })),
            METHOD_EXECUTE_PYTHON => {
                self.transport.counters.script_calls.fetch_add(1, Ordering::SeqCst);
                let code = req.params.get("code").and_then(Value::as_str).unwrap_or("");
                let output = if code.contains("BIG_OUTPUT") { "A".repeat(4096) } else { format!("ran {} bytes", code.len()) };
                Ok(json!({"output": output, "result": {"ok": true}}))
            }
            other => Err(IdaError::WorkerFailed {
                code: "unknown_method".into(),
                message: format!("unknown method {other}"),
                details: Default::default(),
            }),
        }
    }

    fn is_alive(&self) -> bool {
        self.alive.load(Ordering::SeqCst)
    }

    fn pid(&self) -> Option<u32> {
        Some(self.pid)
    }

    fn terminate(&self) -> Result<()> {
        self.alive.store(false, Ordering::SeqCst);
        Ok(())
    }
}

pub fn sample_config(ida_dir: &Path) -> IdaConfig {
    IdaConfig {
        ida_dir: ida_dir.to_path_buf(),
        idat_path: None,
        worker_command: Vec::new(),
        engine_version: "9.5.0".into(),
        mode: "idalib".into(),
        seal: None,
    }
}
