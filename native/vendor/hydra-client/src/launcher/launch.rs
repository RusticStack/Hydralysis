/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
//! `Launch`: the JVM command of one session. The flags are the shipped defaults of `JVM-FLOOR.md`;
//! why each one is there is written there and beside the same code in `ghidra_session.py`. The
//! text of the command must stay byte-identical to Python's (`tests/launcher_diff.rs`).

use std::fmt::Write as _;
use std::os::windows::fs::MetadataExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;

use super::config::{Config, IfBusy, heap_bytes, user_state_dir, user_state_root, write_shared};
use super::environ::{Environ, Machine, list2cmdline, path_eq, pure, resolve, show};
use super::error::{LaunchCode, LaunchError};
use super::install::{Install, Jdk, LaunchProperties, find_jdk};
use super::pyjson::{Dict, PyValue};
use crate::error::Error;
use crate::json::sha256_hex;

/// The class the fast mode starts.
const FAST_MAIN_CLASS: &str = "ghidra.app.util.headless.session.SessionMain";
/// The class the standard mode starts through `ghidra.Ghidra`.
const MAIN_CLASS: &str = "ghidra.app.util.headless.session.HeadlessSession";
/// `CREATE_NO_WINDOW`.
pub(super) const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Code a daemon runs once or in one short burst, whose C2 compiles cost more CPU than they save
/// (`JIT_ONE_SHOT`; the measurements are in `ghidra_session.py`).
const JIT_ONE_SHOT: [&str; 7] = [
    "com/sun/msv/*.*",
    "org/iso_relax/*.*",
    "ghidra/sleigh/grammar/*.*",
    "ghidra/pcodeCPort/*.*",
    "org/antlr/*.*",
    "com/sun/org/apache/xerces/*.*",
    "org/apache/logging/log4j/core/config/*.*",
];

/// The JVM option variables, which the launcher passes on to the daemon.
pub(super) const JVM_OPTION_VARS: [&str; 3] =
    ["JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS"];

/// How [`Launch::command`] treats the AOT cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AotUse<'a> {
    /// Use the cache when the configuration allows and one exists.
    Auto,
    /// Do not use one (`use_aot=False`).
    Off,
    /// A training run: `-XX:AOTCacheOutput=<path>`.
    Train(&'a Path),
}

/// A JVM command: `(argv, info)` of `Launch.command`.
#[derive(Debug, Clone)]
pub struct JvmCommand {
    /// The whole command line, the java executable first.
    pub argv: Vec<String>,
    /// What the launcher chose, as `Launch.command`'s `info`.
    pub info: Dict,
}

impl JvmCommand {
    /// `subprocess.list2cmdline(argv)`, what `ghidra_session.py command` prints.
    #[must_use]
    pub fn command_line(&self) -> String {
        list2cmdline(&self.argv)
    }
}

/// Everything needed to start one session JVM.
#[derive(Debug, Clone)]
pub struct Launch {
    /// The install.
    pub install: Arc<Install>,
    /// The effective configuration.
    pub cfg: Config,
    /// The state dir.
    pub state: PathBuf,
    /// The daemon instance this JVM is (its settings dir is named by it); `None`: not a daemon.
    pub instance: Option<String>,
    /// `launch.properties`.
    pub props: LaunchProperties,
    /// The JDK.
    pub jdk: Jdk,
    /// `<jdk>\bin\java.exe`.
    pub java: PathBuf,
    /// The JVM's environment: the caller's plus `ENVVARS` where the caller has not set them.
    pub env: Environ,
    /// The caller's environment, for the per-user paths.
    environ: Environ,
    /// CPU count and memory; tests set any profile.
    pub machine: Machine,
}

impl Launch {
    /// Chooses the JDK and reads `launch.properties`.
    ///
    /// # Errors
    /// `no_jdk` or `jdk_too_old`.
    pub fn new(
        install: Arc<Install>,
        cfg: Config,
        state: &Path,
        instance: Option<&str>,
        environ: &Environ,
        machine: Machine,
    ) -> Result<Self, LaunchError> {
        let props = install.launch_properties();
        let explicit = cfg.get("java");
        let explicit = explicit.truthy().then(|| explicit.py_str());
        let jdk = find_jdk(&install, explicit.as_deref(), &props, environ)?;
        let java = jdk.home.join("bin").join("java.exe");
        let mut env = environ.clone();
        for (k, v) in &props.envvars {
            if env.get(k).is_none() {
                env.set(k, v);
            }
        }
        Ok(Self {
            install,
            cfg,
            state: state.to_path_buf(),
            instance: instance.map(str::to_owned),
            props,
            jdk,
            java,
            env,
            environ: environ.clone(),
            machine,
        })
    }

    fn caller_vmargs(&self) -> Vec<String> {
        self.cfg.strings("vmargs")
    }

    /// The daemon's own settings dir, or `None` when it uses the user's (not a daemon, `settingsDir`
    /// shared, or a JVM option names one).
    fn settings_root(&self) -> Option<PathBuf> {
        let mode = self
            .cfg
            .text_or_none("settingsDir")
            .unwrap_or_else(|| "auto".to_owned());
        let instance = self.instance.as_ref()?;
        if mode == "shared" {
            return None;
        }
        let named = self
            .props
            .vmargs
            .iter()
            .chain(self.caller_vmargs().iter())
            .any(|a| a.starts_with("-Dapplication.settingsdir="));
        if named {
            return None;
        }
        Some(if mode == "auto" {
            self.state.join("settings").join(instance)
        } else {
            pure(&mode)
        })
    }

    /// `-Dapplication.settingsdir=...` for a daemon JVM, or `None`. Each daemon gets its own, so
    /// that concurrent daemons do not contend for the `OSGi` bundle cache. The user's `Extensions`
    /// are linked into it, so the same modules are found.
    fn settings_dir_arg(&self) -> Option<String> {
        let root = self.settings_root()?;
        if std::fs::create_dir_all(&root).is_err() || self.link_extensions(&root).is_err() {
            return None; // the daemon then uses the shared dir, as before
        }
        Some(format!("-Dapplication.settingsdir={}", show(&root)))
    }

    /// `<root>/<app>/<versioned>/Extensions` -> the user's own, when the user has any. Ghidra names
    /// the parent `<app>` below the home dir and `<user>-<app>` elsewhere.
    fn link_extensions(&self, root: &Path) -> std::io::Result<()> {
        let real = self
            .install
            .settings_dir(&self.props.vmargs, &self.environ)
            .join("Extensions");
        if !real.is_dir() {
            return Ok(());
        }
        let app = self.install.name.to_lowercase().replace(' ', "");
        let home = resolve(&self.environ.home());
        let inside = resolve(root).ancestors().any(|p| path_eq(p, &home));
        let parent = if inside {
            app
        } else {
            format!("{}-{app}", self.environ.user())
        };
        let Some(versioned) = real.parent().and_then(Path::file_name) else {
            return Ok(());
        };
        let link = root.join(parent).join(versioned).join("Extensions");
        if link.symlink_metadata().is_ok() {
            return Ok(());
        }
        if let Some(dir) = link.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let mklink = list2cmdline(&[
            "cmd.exe".to_owned(),
            "/d".to_owned(),
            "/c".to_owned(),
            "mklink".to_owned(),
            "/J".to_owned(),
            show(&link),
            show(&real),
        ]);
        let mut cmd = Command::new("cmd.exe");
        // `raw_arg` appends to the program's name; everything after it is the Python text.
        cmd.raw_arg(mklink.trim_start_matches("cmd.exe "))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW);
        let _ = cmd.status(); // a failed link is what Python ignores too
        Ok(())
    }

    /// The JVM's garbage collector options.
    ///
    /// # Errors
    /// A `gcTimeRatio` or `gcThreads` that is not a number.
    pub fn gc_args(&self) -> Result<Vec<String>, LaunchError> {
        Ok(match self.cfg.get("gc").as_str().unwrap_or("") {
            "g1" => {
                let ratio = self.cfg.int_or("gcTimeRatio", 0)?;
                let mut out: Vec<String> = [
                    "-XX:+UseG1GC",
                    "-XX:+UseStringDeduplication",
                    "-XX:G1PeriodicGCInterval=300000",
                    "-XX:MinHeapFreeRatio=10",
                    "-XX:MaxHeapFreeRatio=25",
                    "-XX:MarkStackSize=1m",
                ]
                .map(str::to_owned)
                .to_vec();
                if ratio > 0 {
                    out.push(format!("-XX:GCTimeRatio={ratio}"));
                }
                out.extend(self.gc_thread_args()?);
                out
            }
            "zgc" => vec![
                "-XX:+UseZGC".to_owned(),
                "-XX:ZUncommitDelay=300".to_owned(),
            ],
            "parallel" => vec!["-XX:+UseParallelGC".to_owned()],
            _ => Vec::new(),
        })
    }

    /// G1's `-XX:ParallelGCThreads`: the JDK's count up to 8 CPUs, above that `max(4, CPUs / 4)`;
    /// `gcThreads` -1 is the JDK's, n is n.
    fn gc_thread_args(&self) -> Result<Vec<String>, LaunchError> {
        let mut n = self.cfg.int_or("gcThreads", 0)?;
        if n < 0 {
            return Ok(Vec::new());
        }
        if n == 0 {
            if self.machine.cpus <= 8 {
                return Ok(Vec::new());
            }
            n = i64::try_from(self.machine.cpus / 4)
                .unwrap_or(i64::MAX)
                .max(4);
        }
        Ok(vec![format!("-XX:ParallelGCThreads={n}")])
    }

    /// `jitTier4Scale` n multiplies the JDK's C2 thresholds by n, unless the caller's JVM options
    /// set `TieredStopAtLevel` or `CompileThresholdScaling`.
    fn jit_tier_args(&self) -> Result<Vec<String>, LaunchError> {
        let n = self.cfg.int_or("jitTier4Scale", 1)?;
        if n <= 1
            || self.caller_vmargs().iter().any(|a| {
                a.starts_with("-XX:TieredStopAtLevel")
                    || a.starts_with("-XX:CompileThresholdScaling")
            })
        {
            return Ok(Vec::new());
        }
        Ok(vec![
            format!("-XX:Tier4InvocationThreshold={}", 5000 * n),
            format!("-XX:Tier4MinInvocationThreshold={}", 600 * n),
            format!("-XX:Tier4CompileThreshold={}", 15000 * n),
            format!("-XX:Tier4BackEdgeThreshold={}", 40000 * n),
        ])
    }

    /// `-XX:CICompilerCount`: `jitThreads` 0 is a quarter of the CPUs, 2 to 4; -1 is the JDK's.
    fn jit_thread_args(&self) -> Result<Vec<String>, LaunchError> {
        let mut n = self.cfg.int_or("jitThreads", 0)?;
        if n < 0 {
            return Ok(Vec::new());
        }
        if n == 0 {
            n = i64::try_from(self.machine.cpus / 4)
                .unwrap_or(4)
                .clamp(2, 4);
        }
        Ok(vec![format!("-XX:CICompilerCount={}", n.max(2))])
    }

    /// Identity of this JVM and class path: names the AOT cache and the class search cache.
    fn key(&self, classpath: &[String]) -> String {
        let mut text = format!(
            "{}|{}|{}|{}",
            show(&self.jdk.home),
            self.jdk.version,
            show(&self.install.dir),
            self.install.version
        );
        for p in classpath {
            match std::fs::metadata(p) {
                Ok(st) => {
                    let _ = write!(text, "|{p}|{}|{}", st.file_size(), mtime_ns(&st));
                }
                Err(_) => {
                    let _ = write!(text, "|{p}|-");
                }
            }
        }
        let mut hash = sha256_hex(text.as_bytes());
        hash.truncate(16);
        hash
    }

    /// `-Xmx`: the configuration's, else a quarter of physical memory.
    #[must_use]
    pub fn heap(&self) -> String {
        self.cfg
            .text_or_none("maxHeap")
            .unwrap_or_else(|| self.machine.default_max_heap())
    }

    /// An explicit `maxHeap` above the physical memory that is free now is refused (the JVM would
    /// start and then be paged to death or killed). The default heap is never checked, and
    /// `heapCheck: false` turns it off.
    ///
    /// # Errors
    /// `heap_too_large`.
    pub fn check_heap(&self) -> Result<(), LaunchError> {
        let max = self.cfg.get("maxHeap");
        if !max.truthy() || !self.cfg.flag("heapCheck") {
            return Ok(());
        }
        let text = max.py_str();
        let (Some(want), Some(free)) = (heap_bytes(&text), self.machine.available) else {
            return Ok(());
        };
        let free_i = i128::from(free);
        if want <= free_i {
            return Ok(());
        }
        let total = self.machine.physical;
        let mut details = Dict::new();
        details.insert("maxHeap", text.as_str());
        details.insert("heapBytes", PyValue::Int(want));
        details.insert("freeBytes", free);
        details.insert("totalBytes", total);
        details.insert(
            "suggest",
            format!(
                "use maxHeap up to {}g, or set heapCheck false",
                (free >> 30).max(1)
            ),
        );
        Err(LaunchError::coded(
            format!(
                "maxHeap {text} ({} MiB) is more than the free physical memory ({} MiB of {} MiB); \
                 lower maxHeap, free memory, or set heapCheck to false",
                want >> 20,
                free >> 20,
                total.unwrap_or(0) >> 20
            ),
            LaunchCode::HeapTooLarge,
            details,
        ))
    }

    /// True when `args` already carry `--enable-native-access` for unnamed code.
    fn grants_native_access(args: &[String]) -> bool {
        let names_unnamed = |list: &str| list.split(',').any(|m| m == "ALL-UNNAMED");
        args.iter().enumerate().any(|(i, a)| {
            if let Some(list) = a.strip_prefix("--enable-native-access=") {
                names_unnamed(list)
            } else {
                a == "--enable-native-access"
                    && args.get(i + 1).is_some_and(|next| names_unnamed(next))
            }
        })
    }

    /// The JIT directive of `jitOneShot`: a compiler directives file in `<state>/launch` that
    /// excludes [`JIT_ONE_SHOT`] from C2 only. Nothing when it is off or when the JVM options
    /// already name a directives file (the JVM reads only one).
    fn jit_args(&self, vm: &[String]) -> Vec<String> {
        const OPTION: &str = "-XX:CompilerDirectivesFile=";
        if !self.cfg.flag("jitOneShot")
            || vm
                .iter()
                .chain(self.caller_vmargs().iter())
                .any(|a| a.starts_with(OPTION))
            || JVM_OPTION_VARS
                .iter()
                .any(|k| self.env.get(k).is_some_and(|v| v.contains(OPTION)))
        {
            return Vec::new();
        }
        let mut c2 = Dict::new();
        c2.insert("Exclude", true);
        let mut rule = Dict::new();
        rule.insert("match", JIT_ONE_SHOT.map(PyValue::from).to_vec());
        rule.insert("c2", c2);
        let mut text = PyValue::List(vec![rule.into()]).dumps(Some(1));
        text.push('\n');
        let dir = self.state.join("launch");
        let mut hash = sha256_hex(text.as_bytes());
        hash.truncate(8);
        let file = dir.join(format!("jit-one-shot-{hash}.json"));
        if !file.is_file() {
            // the daemon then compiles everything, as before
            if std::fs::create_dir_all(&dir).is_err()
                || write_shared(&file, &text, IfBusy::SameIsFine).is_err()
            {
                return Vec::new();
            }
        }
        vec![
            "-XX:+UnlockDiagnosticVMOptions".to_owned(),
            format!("{OPTION}{}", show(&file)),
        ]
    }

    /// A short hash of the daemon's own settings dir when the user has extension modules (which
    /// the daemon then finds below that dir); `None` when the module roots are the same for every
    /// daemon of the install.
    fn extension_root_tag(&self) -> Option<String> {
        let root = self.settings_root()?;
        let real = self
            .install
            .settings_dir(&self.props.vmargs, &self.environ)
            .join("Extensions");
        let has_any = std::fs::read_dir(&real)
            .ok()?
            .filter_map(Result::ok)
            .any(|e| e.path().is_dir());
        if !has_any {
            return None;
        }
        // `Path.absolute()`: made absolute without being resolved or normalised further
        let absolute = if root.is_absolute() {
            root
        } else {
            std::env::current_dir().map_or(root.clone(), |d| d.join(&root))
        };
        let mut hash = sha256_hex(show(&absolute).as_bytes());
        hash.truncate(8);
        Some(hash)
    }

    /// The class search cache file: the state dir's own when it exists, else the shared one.
    fn class_cache_file(&self, key: &str) -> PathBuf {
        let own = self.state.join("classcache").join(format!("{key}.json"));
        let where_ = self.cfg.get("classCacheDir");
        let none = where_
            .as_str()
            .is_some_and(|w| w.trim().eq_ignore_ascii_case("none"));
        if own.is_file() || none {
            return own;
        }
        let shared = if where_.truthy() {
            resolve(&self.expand_user(&where_.py_str()))
        } else {
            user_state_root(&self.environ).join("classcache")
        };
        match self.extension_root_tag() {
            Some(tag) => shared.join(format!("{key}-{tag}.json")),
            None => shared.join(format!("{key}.json")),
        }
    }

    /// `Path(text).expanduser()`.
    fn expand_user(&self, text: &str) -> PathBuf {
        match text.strip_prefix('~') {
            Some(rest) if rest.is_empty() || rest.starts_with(['/', '\\']) => {
                pure(&format!("{}{rest}", show(&self.environ.home())))
            }
            _ => pure(text),
        }
    }

    /// The JVM options an AOT cache must have been recorded with: the JVM refuses a cache made
    /// with another collector, object header layout or compressed-pointer mode and then silently
    /// runs without it, so each set of options gets its own cache file.
    fn aot_flavor(&self, base_vm: &[String]) -> Result<String, LaunchError> {
        let size = heap_bytes(&self.heap()).unwrap_or(0);
        let gc = self.gc_args()?;
        let vmargs = self.caller_vmargs();
        let mut opts: Vec<String> = base_vm
            .iter()
            .chain(gc.iter())
            .chain(vmargs.iter())
            .filter(|a| is_shaping_option(a))
            .cloned()
            .collect();
        let coops = if size < 32 << 30 { "True" } else { "False" };
        opts.push(format!("coops={coops}"));
        let mut hash = sha256_hex(opts.join("|").as_bytes());
        hash.truncate(8);
        Ok(hash)
    }

    /// Where an AOT cache is looked for, in order: the state dir's own `aot`, then the shared store.
    #[must_use]
    pub fn aot_dirs(&self) -> Vec<PathBuf> {
        let own = self.state.join("aot");
        let shared = match self.cfg.get("aotDir") {
            PyValue::Null => user_state_dir(&self.environ).join("aot"),
            value => {
                let text = value.py_str();
                let low = text.trim().to_lowercase();
                if low.is_empty() || low == "none" || low == "off" {
                    return vec![own];
                }
                pure(&text)
            }
        };
        if path_eq(&resolve(&shared), &resolve(&own)) {
            vec![own]
        } else {
            vec![own, shared]
        }
    }

    fn aot_file(&self, aot_key: &str) -> Option<PathBuf> {
        self.aot_dirs()
            .into_iter()
            .map(|d| d.join(format!("{aot_key}.aot")))
            .find(|f| f.is_file())
    }

    /// `Launch.command`: the argv and what was chosen. Fast mode passes the class path through an
    /// `@argfile` in the state dir.
    ///
    /// # Errors
    /// A file that cannot be written, or a value the options cannot be built from.
    #[expect(
        clippy::too_many_lines,
        reason = "one ordered list of JVM arguments, kept in the order of Python's"
    )]
    pub fn command(&self, app_args: &[String], aot: AotUse<'_>) -> Result<JvmCommand, Error> {
        let mode = self.cfg.get("mode").py_str();
        let mut vm: Vec<String> = self.props.vmargs.clone();
        let mut info = Dict::new();
        info.insert("mode", mode.as_str());
        info.insert("java", show(&self.java));
        info.insert("jdk", self.jdk.version.as_str());
        let head: Vec<String>;
        let main: Vec<String>;
        if mode == "fast" {
            vm.retain(|a| !a.starts_with("-Djava.system.class.loader=") && a != "-Xshare:off");
            let mut cp = vec![show(&self.install.utility_jar)];
            cp.extend(self.install.classpath(&vm, &self.environ));
            let key = self.key(&cp);
            let argdir = self.state.join("launch");
            std::fs::create_dir_all(&argdir)?;
            let argfile = argdir.join(format!("classpath-{key}.args"));
            if !argfile.is_file() {
                let quoted = cp.join(";").replace('\\', "\\\\");
                write_shared(&argfile, &format!("-cp \"{quoted}\"\n"), IfBusy::SameIsFine)?;
            }
            info.insert("key", key.as_str());
            info.insert("classpathEntries", cp.len());
            head = vec![format!("@{}", show(&argfile))];
            main = vec![FAST_MAIN_CLASS.to_owned()];
            let aot_key = format!("{key}-{}", self.aot_flavor(&vm)?);
            info.insert("aotKey", aot_key.as_str());
            let auto = aot == AotUse::Auto && self.cfg.get("aot").as_str() == Some("auto");
            let found = if auto { self.aot_file(&aot_key) } else { None };
            if let AotUse::Train(output) = aot {
                vm.push(format!("-XX:AOTCacheOutput={}", show(output)));
                info.insert("aot", "training");
            } else if let Some(file) = found {
                let text = show(&file);
                vm.push(format!("-XX:AOTCache={text}"));
                vm.push(format!("-Dghidra.session.aot={text}"));
                info.insert("aot", text);
            } else {
                info.insert("aot", PyValue::Null);
            }
            if self.cfg.flag("classCache") {
                let cache = show(&self.class_cache_file(&key));
                vm.push(format!("-Dghidra.session.classCache={cache}"));
                info.insert("classCacheFile", cache);
            }
        } else {
            head = vec!["-cp".to_owned(), show(&self.install.utility_jar)];
            main = vec!["ghidra.Ghidra".to_owned(), MAIN_CLASS.to_owned()];
            info.insert("aot", PyValue::Null);
        }
        let vmargs = self.caller_vmargs();
        let all: Vec<String> = vm.iter().chain(vmargs.iter()).cloned().collect();
        if !Self::grants_native_access(&all) {
            vm.push("--enable-native-access=ALL-UNNAMED".to_owned());
        }
        let max_heap = self.heap();
        vm.push(format!("-Xmx{max_heap}"));
        vm.push(format!(
            "-Xms{}",
            self.cfg
                .text_or_none("minHeap")
                .unwrap_or_else(|| "64m".to_owned())
        ));
        vm.extend(self.gc_args()?);
        let jit = self.jit_args(&vm);
        vm.extend(jit);
        vm.extend(self.jit_thread_args()?);
        vm.extend(self.jit_tier_args()?);
        vm.extend(
            [
                "-Xlog:disable",
                "-Xlog:all=warning:stderr",
                "-Djava.awt.headless=true",
            ]
            .map(str::to_owned),
        );
        if let Some(tmpdir) = self.cfg.text_or_none("tmpdir") {
            std::fs::create_dir_all(pure(&tmpdir))?;
            vm.push(format!("-Djava.io.tmpdir={tmpdir}"));
        }
        if let Some(arg) = self.settings_dir_arg() {
            if let Some((_, dir)) = arg.split_once('=') {
                info.insert("settingsDir", dir);
            }
            vm.push(arg);
        }
        vm.extend(vmargs);
        info.insert("maxHeap", max_heap.as_str());
        let mut args: Vec<String> = app_args.to_vec();
        if self.cfg.flag("upgradeCache") {
            args.push("-upgradeCache".to_owned());
            args.push(
                self.cfg
                    .text_or_none("upgradeCacheDir")
                    .unwrap_or_else(|| show(&self.state.join("upgrade-cache"))),
            );
        }
        let limit = self.cfg.get("forkCopyLimitMb");
        if !matches!(limit, PyValue::Null) {
            let mb = limit
                .py_int()
                .map_err(|e| LaunchError::plain(format!("forkCopyLimitMb: {e}")))?;
            args.push("-forkCopyLimitMb".to_owned());
            args.push(mb.to_string());
        }
        args.extend(super::config::engine_flags(self.cfg.get("engine"))?);
        let mut line = vec![show(&self.java)];
        line.extend(vm);
        line.extend(head);
        line.extend(main);
        line.extend(args);
        Ok(JvmCommand { argv: line, info })
    }
}

/// `os.stat(p).st_mtime_ns`.
fn mtime_ns(st: &std::fs::Metadata) -> i128 {
    (i128::from(st.last_write_time()) - 116_444_736_000_000_000) * 100
}

/// `-XX:[+-]?(Use\w*GC|UseCompactObjectHeaders|UseCompressed\w+|ObjectAlignmentInBytes=\S+)$`.
fn is_shaping_option(arg: &str) -> bool {
    let Some(rest) = arg.strip_prefix("-XX:") else {
        return false;
    };
    let rest = rest.strip_prefix(['+', '-']).unwrap_or(rest);
    let word = |s: &str| s.chars().all(|c| c.is_alphanumeric() || c == '_');
    if let Some(value) = rest.strip_prefix("ObjectAlignmentInBytes=") {
        return !value.is_empty() && !value.contains(char::is_whitespace);
    }
    if rest == "UseCompactObjectHeaders" {
        return true;
    }
    if let Some(tail) = rest.strip_prefix("UseCompressed") {
        return !tail.is_empty() && word(tail);
    }
    rest.strip_prefix("Use")
        .and_then(|t| t.strip_suffix("GC"))
        .is_some_and(word)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shaping_options_match_the_python_pattern() {
        for yes in [
            "-XX:+UseG1GC",
            "-XX:-UseZGC",
            "-XX:UseParallelGC",
            "-XX:+UseCompactObjectHeaders",
            "-XX:-UseCompressedOops",
            "-XX:ObjectAlignmentInBytes=16",
        ] {
            assert!(is_shaping_option(yes), "{yes}");
        }
        for no in [
            "-XX:+UseStringDeduplication",
            "-XX:+UseCompressed",
            "-Xmx1g",
            "-XX:ObjectAlignmentInBytes=",
            "-XX:+UseG1GCx",
        ] {
            assert!(!is_shaping_option(no), "{no}");
        }
    }

    #[test]
    fn native_access_any_spelling() {
        let v = |a: &[&str]| a.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert!(Launch::grants_native_access(&v(&[
            "--enable-native-access=ALL-UNNAMED"
        ])));
        assert!(Launch::grants_native_access(&v(&[
            "--enable-native-access=x,ALL-UNNAMED"
        ])));
        assert!(Launch::grants_native_access(&v(&[
            "--enable-native-access",
            "ALL-UNNAMED"
        ])));
        assert!(!Launch::grants_native_access(&v(&[
            "--enable-native-access=x"
        ])));
        assert!(!Launch::grants_native_access(&v(&[
            "--enable-native-access"
        ])));
    }
}
