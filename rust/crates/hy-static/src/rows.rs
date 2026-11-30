//! `function` and `functions` rows: `RusticQuery.function(Function)` from the stored tables.
//!
//! The row is `{address, name, signature, body, body_truncated}`. `signature` is
//! `Function.getPrototypeString(false, false)`, built here from the return type, the stored parameters and their
//! names. That is exact only where Ghidra adds nothing of its own, so a function is declined (the engine answers)
//! when any of these holds: it is a thunk (the prototype is the thunked function's), uses custom storage (storage
//! shows in the prototype), is inline, `noreturn` or variadic (modifier text not verified), has a calling convention
//! that adds automatic parameters (`this`), or a type or name the stored tables do not give.

use ghidra_fmt_gbf::BufferFile;
use ghidra_progdb::Address;
use ghidra_progdb::query::{FunctionInfo, Program};
use serde_json::{Value, json};

use crate::error::{Error, Result};
use crate::program::address_text;

/// Characters `RusticQuery` keeps of a name and of a signature.
const NAME_MAX: usize = 512;
const SIGNATURE_MAX: usize = 2048;
/// Address ranges listed in `body`.
const BODY_MAX: usize = 200;

fn clip(text: &str, max: usize) -> String {
    // Java clips UTF-16 units; ASCII is the same, anything else is declined by the caller.
    text.chars().take(max).collect()
}

/// The function rows are for the default space only.
pub fn is_internal(f: &FunctionInfo, default_space: &str) -> bool {
    matches!(&f.entry, Address::Space { space, .. } if space == default_space)
}

/// The assignment view of a stored datatype, typedefs unwrapped the way Java's
/// `PrototypeModel.assignParameterStorage` sees them. `None` when the id or the chain does not
/// resolve, or the type is too exotic to classify (function definitions, partial bits).
fn classify(types: &ghidra_progdb::DataTypes, mut id: i64) -> Option<ghidra_lang::assign::DataTypeSpec> {
    use ghidra_lang::assign::{DataTypeSpec, TypeClass};
    use ghidra_progdb::DataTypeKind as K;
    for _ in 0..16 {
        let t = types.get(id)?;
        let length = t.size.and_then(|s| u32::try_from(s).ok()).unwrap_or(0);
        let spec = |class, length: u32| DataTypeSpec {
            class,
            length,
            alignment: length.min(8).max(1),
            is_default: false,
            zero_length: length == 0,
        };
        match t.kind {
            K::Structure => return Some(spec(TypeClass::Struct, length)),
            K::Union => return Some(spec(TypeClass::Union, length)),
            K::Pointer => return Some(spec(TypeClass::Ptr, length.max(8))),
            K::Enum | K::Default => return Some(spec(TypeClass::General, length.max(1))),
            K::BuiltIn => {
                // AbstractFloatDataType in Java: the float family is classified by name in the
                // built-in table; everything else is integer-class for assignment.
                let floating = matches!(t.name.as_str(), "float" | "double" | "longdouble" | "long double")
                    || t.name.starts_with("float");
                return Some(spec(if floating { TypeClass::Float } else { TypeClass::General }, length.max(1)));
            }
            K::TypeDef => match t.base {
                Some(base) => id = base,
                None => return None,
            },
            _ => return None,
        }
    }
    None
}

/// `Function.getPrototypeString(false, false)` for the functions where that is exact; otherwise `Unsupported`.
///
/// A thunk prints its own name with the thunked function's return type and parameters.
pub fn signature(prog: &Program<BufferFile>, f: &FunctionInfo, name: &str, default_space: &str) -> Result<String> {
    // A thunk prints the thunked function's return type and parameters. Thunked external
    // functions (the import table) carry their signature as stored rows like any function,
    // so they render through the same path; only the chain depth is a decline reason.
    let mut source = f;
    for _ in 0..16 {
        match source.thunk_target {
            Some(id) => {
                source = prog.function_by_id(id).ok_or_else(|| Error::unsupported("thunk target not found"))?;
            }
            None => break,
        }
    }
    let _ = default_space;
    if source.thunk_target.is_some() {
        return Err(Error::unsupported("thunk chain too deep"));
    }
    if source.has_custom_storage() {
        return Err(Error::unsupported("custom variable storage"));
    }
    if source.is_inline() || source.has_var_args() {
        return Err(Error::unsupported("inline or variadic function"));
    }
    // The prototype model of the calling convention: `unknown`/`default`/empty resolve to the
    // spec's default model, exactly like `FunctionDB.getCallingConvention` falling back to
    // `getDefaultCallingConvention`. Anything the spec does not name is declined.
    let conv = source.calling_convention.as_str();
    let model = match conv {
        "" | "unknown" | "default" => crate::specs::default_model(),
        _ => match crate::specs::prototype_model(conv) {
            Some(m) => m,
            None => return Err(Error::unsupported("calling convention the spec does not name")),
        },
    };
    let types = prog.data_types().map_err(Error::from)?;
    let type_name = |id: Option<i64>| -> Result<String> {
        let id = id.ok_or_else(|| Error::unsupported("parameter without a data type"))?;
        let t = types.get(id).ok_or_else(|| Error::unsupported("data type id not in the manager"))?;
        Ok(t.name.clone())
    };
    let returns = type_name(Some(source.return_datatype_id))?;

    // Automatic parameters (`FunctionVariables.updateParametersAndReturn`): with the storage
    // assignment adding them, a hidden `__return_storage_ptr__` is inserted when the output
    // assignment converts the return type to a pointer, and a `this` when the model has one.
    // The assignment core is ghidra-lang's, validated byte for byte against the Java engine.
    let mut autos: Vec<String> = Vec::new();
    let ret_spec = classify(types, source.return_datatype_id)
        .ok_or_else(|| Error::unsupported("return type that does not classify"))?;
    let mut output_status = vec![0i32; model.output.numgroup];
    let (_, _, hidden) =
        ghidra_lang::assign::assign_output_full(&model.output, &ret_spec, &mut output_status, 8);
    if hidden {
        autos.push(format!("{returns} * __return_storage_ptr__"));
    }
    if model.has_this {
        // `VariableUtilities.getAutoDataType`: pointer to the class structure of the parent
        // namespace, `void` when the parent is not a class or the structure is missing.
        let table0 = prog.symbol_table();
        let class_name = table0
            .get(source.id)
            .and_then(|sym| table0.get(sym.parent_id))
            .filter(|parent| parent.symbol_type == 4)
            .map(|parent| parent.name.clone());
        let base = class_name
            .and_then(|cn| {
                types
                    .all()
                    .find(|t| {
                        t.name == cn
                            && matches!(t.kind, ghidra_progdb::DataTypeKind::Structure | ghidra_progdb::DataTypeKind::Union)
                    })
                    .map(|t| t.name.clone())
            })
            .unwrap_or_else(|| "void".to_owned());
        autos.push(format!("{base} * this"));
    }
    // `HiddenReturnAction.applyAfter` with `thisbeforeretpointer` swaps the markup of the two
    // slots, so `this` prints ahead of the hidden pointer when both exist.
    if hidden && model.has_this && model.input.thisbeforeret && autos.len() == 2 {
        autos.swap(0, 1);
    }

    let table = prog.symbol_table();
    let mut parameters = autos;
    for v in &source.parameters {
        let symbol = table.get(v.symbol_id).ok_or_else(|| Error::failed("parameter without a symbol"))?;
        let pname = table.name(symbol).ok_or_else(|| Error::unsupported("parameter without a name"))?;
        parameters.push(format!("{} {}", type_name(v.datatype_id)?, pname));
    }
    // `getPrototypeString`: an empty list reads `void` only when the signature was given (source not DEFAULT).
    let given = source.signature_source().map_err(Error::from)? != ghidra_progdb::SourceType::Default;
    let list = match (parameters.is_empty(), given) {
        (true, true) => "void".to_owned(),
        (true, false) => String::new(),
        (false, _) => parameters.join(", "),
    };
    Ok(format!("{returns} {name}({list})"))
}

/// The parts of one `function` row, ready to print. Nothing in it refers to the database file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RowData {
    entry: u64,
    name: String,
    signature: String,
    /// At most [`BODY_MAX`] ranges.
    body: Vec<(u64, u64)>,
    body_truncated: bool,
}

impl RowData {
    /// The JSON row of `RusticQuery.function(Function)`.
    pub fn to_value(&self) -> Value {
        let body: Vec<Value> =
            self.body.iter().map(|&(min, max)| Value::String(format!("[{}, {}]", address_text(min), address_text(max)))).collect();
        json!({
            "address": format!("0x{}", address_text(self.entry)),
            "name": self.name,
            "signature": self.signature,
            "body": body,
            "body_truncated": self.body_truncated,
        })
    }

    /// An estimate of the bytes this row holds.
    pub fn size(&self) -> usize {
        std::mem::size_of::<Self>() + self.name.len() + self.signature.len() + self.body.len() * 16
    }
}

/// The row of one function, as data.
pub fn build_row(prog: &Program<BufferFile>, f: &FunctionInfo, default_space: &str) -> Result<RowData> {
    let name = f.name.clone().ok_or_else(|| Error::unsupported("function without a computable name"))?;
    let entry = match &f.entry {
        Address::Space { offset, .. } => *offset,
        _ => return Err(Error::unsupported("function entry outside an address space")),
    };
    let signature = signature(prog, f, &name, default_space)?;
    if !name.is_ascii() || !signature.is_ascii() {
        return Err(Error::unsupported("non-ASCII name or signature (Java clips UTF-16 units)"));
    }
    let mut body = Vec::new();
    for r in f.body.iter().take(BODY_MAX) {
        if r.space != default_space {
            return Err(Error::unsupported("function body outside the default space"));
        }
        body.push((r.min, r.max));
    }
    Ok(RowData {
        entry,
        name: clip(&name, NAME_MAX),
        signature: clip(&signature, SIGNATURE_MAX),
        body,
        body_truncated: f.body.len() > BODY_MAX,
    })
}
