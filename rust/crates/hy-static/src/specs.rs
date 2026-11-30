//! The x86-64 Windows compiler spec the plane answers for, embedded as data so the read
//! path stays free of any engine installation. `registers-x86-64.txt` is the register
//! table the engine's own oracle dumped from the stock language (name/offset/size per
//! line); `x86-64-win.cspec` is the unmodified engine data file (Apache-2.0, like the
//! vendored crates). Parsing is `ghidra-lang`, validated byte for byte against the Java
//! engine in the engine repo.

use ghidra_lang::assign::DataTypeSpec;
use ghidra_lang::cspec::{CompilerSpec, LanguageInfo, PrototypeModel, RegisterTable};
use std::sync::OnceLock;

const REGISTERS: &str = include_str!("../data/registers-x86-64.txt");
const WIN_CSPEC: &str = include_str!("../data/x86-64-win.cspec");

fn language_info() -> LanguageInfo {
    let table = RegisterTable::parse_oracle_text(REGISTERS).expect("embedded register table parses");
    LanguageInfo {
        big_endian: false,
        stack_grows_negative: true,
        stack_right_justified: false,
        registers: table,
    }
}

/// The parsed `x86-64-win.cspec`, parsed once.
pub fn win_cspec() -> &'static CompilerSpec {
    static SPEC: OnceLock<CompilerSpec> = OnceLock::new();
    SPEC.get_or_init(|| CompilerSpec::parse(WIN_CSPEC, &language_info()).expect("embedded cspec parses"))
}

/// The prototype model of a calling convention, following model aliases (`__cdecl` and
/// friends alias the default model in this spec).
pub fn prototype_model(name: &str) -> Option<&'static PrototypeModel> {
    let spec = win_cspec();
    let mut name = name;
    for _ in 0..8 {
        if let Some(model) = spec.prototypes.iter().find(|p| p.name == name) {
            return Some(model);
        }
        match spec.aliases.iter().find(|(alias, _)| alias == name) {
            Some((_, parent)) => name = parent,
            None => return None,
        }
    }
    None
}

/// The prototype model the spec uses when the function does not name one.
pub fn default_model() -> &'static PrototypeModel {
    let spec = win_cspec();
    let name = spec.default_proto.clone();
    prototype_model(&name).expect("the default prototype resolves")
}
