//! The element and attribute id registries of the PackedFormat protocols, machine-extracted from
//! the decompiler C++ sources. Registrations are scoped: scope 0 is the decompiler wire protocol
//! (and the XML marshal default), scope 1 is FORMAT_SCOPE — the .sla language-specification encoding.

/// One registered id: Rust constant name, protocol spelling, wire number.
pub struct Id {
    pub constant: &'static str,
    pub name: &'static str,
    pub id: u32,
}

/// Protocol-scope (0) element registrations, sorted by wire number.
pub static PROTOCOL_ELEMENTS: &[Id] = &[
    Id {
        constant: "ELEM_DATA",
        name: "data",
        id: 1,
    },
    Id {
        constant: "ELEM_INPUT",
        name: "input",
        id: 2,
    },
    Id {
        constant: "ELEM_OFF",
        name: "off",
        id: 3,
    },
    Id {
        constant: "ELEM_OUTPUT",
        name: "output",
        id: 4,
    },
    Id {
        constant: "ELEM_RETURNADDRESS",
        name: "returnaddress",
        id: 5,
    },
    Id {
        constant: "ELEM_SYMBOL",
        name: "symbol",
        id: 6,
    },
    Id {
        constant: "ELEM_TARGET",
        name: "target",
        id: 7,
    },
    Id {
        constant: "ELEM_VAL",
        name: "val",
        id: 8,
    },
    Id {
        constant: "ELEM_VALUE",
        name: "value",
        id: 9,
    },
    Id {
        constant: "ELEM_VOID",
        name: "void",
        id: 10,
    },
    Id {
        constant: "ELEM_ADDR",
        name: "addr",
        id: 11,
    },
    Id {
        constant: "ELEM_RANGE",
        name: "range",
        id: 12,
    },
    Id {
        constant: "ELEM_RANGELIST",
        name: "rangelist",
        id: 13,
    },
    Id {
        constant: "ELEM_REGISTER",
        name: "register",
        id: 14,
    },
    Id {
        constant: "ELEM_SEQNUM",
        name: "seqnum",
        id: 15,
    },
    Id {
        constant: "ELEM_VARNODE",
        name: "varnode",
        id: 16,
    },
    Id {
        constant: "ELEM_BREAK",
        name: "break",
        id: 17,
    },
    Id {
        constant: "ELEM_CLANG_DOCUMENT",
        name: "clang_document",
        id: 18,
    },
    Id {
        constant: "ELEM_FUNCNAME",
        name: "funcname",
        id: 19,
    },
    Id {
        constant: "ELEM_FUNCPROTO",
        name: "funcproto",
        id: 20,
    },
    Id {
        constant: "ELEM_LABEL",
        name: "label",
        id: 21,
    },
    Id {
        constant: "ELEM_RETURN_TYPE",
        name: "return_type",
        id: 22,
    },
    Id {
        constant: "ELEM_STATEMENT",
        name: "statement",
        id: 23,
    },
    Id {
        constant: "ELEM_SYNTAX",
        name: "syntax",
        id: 24,
    },
    Id {
        constant: "ELEM_VARDECL",
        name: "vardecl",
        id: 25,
    },
    Id {
        constant: "ELEM_VARIABLE",
        name: "variable",
        id: 26,
    },
    Id {
        constant: "ELEM_OP",
        name: "op",
        id: 27,
    },
    Id {
        constant: "ELEM_SLEIGH",
        name: "sleigh",
        id: 28,
    },
    Id {
        constant: "ELEM_SPACE",
        name: "space",
        id: 29,
    },
    Id {
        constant: "ELEM_SPACEID",
        name: "spaceid",
        id: 30,
    },
    Id {
        constant: "ELEM_SPACES",
        name: "spaces",
        id: 31,
    },
    Id {
        constant: "ELEM_SPACE_BASE",
        name: "space_base",
        id: 32,
    },
    Id {
        constant: "ELEM_SPACE_OTHER",
        name: "space_other",
        id: 33,
    },
    Id {
        constant: "ELEM_SPACE_OVERLAY",
        name: "space_overlay",
        id: 34,
    },
    Id {
        constant: "ELEM_SPACE_UNIQUE",
        name: "space_unique",
        id: 35,
    },
    Id {
        constant: "ELEM_TRUNCATE_SPACE",
        name: "truncate_space",
        id: 36,
    },
    Id {
        constant: "ELEM_ABSOLUTE_MAX_ALIGNMENT",
        name: "absolute_max_alignment",
        id: 37,
    },
    Id {
        constant: "ELEM_BITFIELD_PACKING",
        name: "bitfield_packing",
        id: 38,
    },
    Id {
        constant: "ELEM_CHAR_SIZE",
        name: "char_size",
        id: 39,
    },
    Id {
        constant: "ELEM_CHAR_TYPE",
        name: "char_type",
        id: 40,
    },
    Id {
        constant: "ELEM_CORETYPES",
        name: "coretypes",
        id: 41,
    },
    Id {
        constant: "ELEM_DATA_ORGANIZATION",
        name: "data_organization",
        id: 42,
    },
    Id {
        constant: "ELEM_DEF",
        name: "def",
        id: 43,
    },
    Id {
        constant: "ELEM_DEFAULT_ALIGNMENT",
        name: "default_alignment",
        id: 44,
    },
    Id {
        constant: "ELEM_DEFAULT_POINTER_ALIGNMENT",
        name: "default_pointer_alignment",
        id: 45,
    },
    Id {
        constant: "ELEM_DOUBLE_SIZE",
        name: "double_size",
        id: 46,
    },
    Id {
        constant: "ELEM_ENTRY",
        name: "entry",
        id: 47,
    },
    Id {
        constant: "ELEM_ENUM",
        name: "enum",
        id: 48,
    },
    Id {
        constant: "ELEM_FIELD",
        name: "field",
        id: 49,
    },
    Id {
        constant: "ELEM_FLOAT_SIZE",
        name: "float_size",
        id: 50,
    },
    Id {
        constant: "ELEM_INTEGER_SIZE",
        name: "integer_size",
        id: 51,
    },
    Id {
        constant: "ELEM_LONG_DOUBLE_SIZE",
        name: "long_double_size",
        id: 52,
    },
    Id {
        constant: "ELEM_LONG_LONG_SIZE",
        name: "long_long_size",
        id: 53,
    },
    Id {
        constant: "ELEM_LONG_SIZE",
        name: "long_size",
        id: 54,
    },
    Id {
        constant: "ELEM_MACHINE_ALIGNMENT",
        name: "machine_alignment",
        id: 55,
    },
    Id {
        constant: "ELEM_POINTER_SHIFT",
        name: "pointer_shift",
        id: 56,
    },
    Id {
        constant: "ELEM_POINTER_SIZE",
        name: "pointer_size",
        id: 57,
    },
    Id {
        constant: "ELEM_SHORT_SIZE",
        name: "short_size",
        id: 58,
    },
    Id {
        constant: "ELEM_SIZE_ALIGNMENT_MAP",
        name: "size_alignment_map",
        id: 59,
    },
    Id {
        constant: "ELEM_TYPE",
        name: "type",
        id: 60,
    },
    Id {
        constant: "ELEM_TYPE_ALIGNMENT_ENABLED",
        name: "type_alignment_enabled",
        id: 61,
    },
    Id {
        constant: "ELEM_TYPEGRP",
        name: "typegrp",
        id: 62,
    },
    Id {
        constant: "ELEM_TYPEREF",
        name: "typeref",
        id: 63,
    },
    Id {
        constant: "ELEM_USE_MS_CONVENTION",
        name: "use_MS_convention",
        id: 64,
    },
    Id {
        constant: "ELEM_WCHAR_SIZE",
        name: "wchar_size",
        id: 65,
    },
    Id {
        constant: "ELEM_ZERO_LENGTH_BOUNDARY",
        name: "zero_length_boundary",
        id: 66,
    },
    Id {
        constant: "ELEM_COLLISION",
        name: "collision",
        id: 67,
    },
    Id {
        constant: "ELEM_DB",
        name: "db",
        id: 68,
    },
    Id {
        constant: "ELEM_EQUATESYMBOL",
        name: "equatesymbol",
        id: 69,
    },
    Id {
        constant: "ELEM_EXTERNREFSYMBOL",
        name: "externrefsymbol",
        id: 70,
    },
    Id {
        constant: "ELEM_FACETSYMBOL",
        name: "facetsymbol",
        id: 71,
    },
    Id {
        constant: "ELEM_FUNCTIONSHELL",
        name: "functionshell",
        id: 72,
    },
    Id {
        constant: "ELEM_HASH",
        name: "hash",
        id: 73,
    },
    Id {
        constant: "ELEM_HOLE",
        name: "hole",
        id: 74,
    },
    Id {
        constant: "ELEM_LABELSYM",
        name: "labelsym",
        id: 75,
    },
    Id {
        constant: "ELEM_MAPSYM",
        name: "mapsym",
        id: 76,
    },
    Id {
        constant: "ELEM_PARENT",
        name: "parent",
        id: 77,
    },
    Id {
        constant: "ELEM_PROPERTY_CHANGEPOINT",
        name: "property_changepoint",
        id: 78,
    },
    Id {
        constant: "ELEM_RANGEEQUALSSYMBOLS",
        name: "rangeequalssymbols",
        id: 79,
    },
    Id {
        constant: "ELEM_SCOPE",
        name: "scope",
        id: 80,
    },
    Id {
        constant: "ELEM_SYMBOLLIST",
        name: "symbollist",
        id: 81,
    },
    Id {
        constant: "ELEM_HIGH",
        name: "high",
        id: 82,
    },
    Id {
        constant: "ELEM_BYTES",
        name: "bytes",
        id: 83,
    },
    Id {
        constant: "ELEM_STRING",
        name: "string",
        id: 84,
    },
    Id {
        constant: "ELEM_STRINGMANAGE",
        name: "stringmanage",
        id: 85,
    },
    Id {
        constant: "ELEM_COMMENT",
        name: "comment",
        id: 86,
    },
    Id {
        constant: "ELEM_COMMENTDB",
        name: "commentdb",
        id: 87,
    },
    Id {
        constant: "ELEM_TEXT",
        name: "text",
        id: 88,
    },
    Id {
        constant: "ELEM_ADDR_PCODE",
        name: "addr_pcode",
        id: 89,
    },
    Id {
        constant: "ELEM_BODY",
        name: "body",
        id: 90,
    },
    Id {
        constant: "ELEM_CALLFIXUP",
        name: "callfixup",
        id: 91,
    },
    Id {
        constant: "ELEM_CALLOTHERFIXUP",
        name: "callotherfixup",
        id: 92,
    },
    Id {
        constant: "ELEM_CASE_PCODE",
        name: "case_pcode",
        id: 93,
    },
    Id {
        constant: "ELEM_CONTEXT",
        name: "context",
        id: 94,
    },
    Id {
        constant: "ELEM_DEFAULT_PCODE",
        name: "default_pcode",
        id: 95,
    },
    Id {
        constant: "ELEM_INJECT",
        name: "inject",
        id: 96,
    },
    Id {
        constant: "ELEM_INJECTDEBUG",
        name: "injectdebug",
        id: 97,
    },
    Id {
        constant: "ELEM_INST",
        name: "inst",
        id: 98,
    },
    Id {
        constant: "ELEM_PAYLOAD",
        name: "payload",
        id: 99,
    },
    Id {
        constant: "ELEM_PCODE",
        name: "pcode",
        id: 100,
    },
    Id {
        constant: "ELEM_SIZE_PCODE",
        name: "size_pcode",
        id: 101,
    },
    Id {
        constant: "ELEM_BHEAD",
        name: "bhead",
        id: 102,
    },
    Id {
        constant: "ELEM_BLOCK",
        name: "block",
        id: 103,
    },
    Id {
        constant: "ELEM_BLOCKEDGE",
        name: "blockedge",
        id: 104,
    },
    Id {
        constant: "ELEM_EDGE",
        name: "edge",
        id: 105,
    },
    Id {
        constant: "ELEM_PARAMMEASURES",
        name: "parammeasures",
        id: 106,
    },
    Id {
        constant: "ELEM_PROTO",
        name: "proto",
        id: 107,
    },
    Id {
        constant: "ELEM_RANK",
        name: "rank",
        id: 108,
    },
    Id {
        constant: "ELEM_CONSTANTPOOL",
        name: "constantpool",
        id: 109,
    },
    Id {
        constant: "ELEM_CPOOLREC",
        name: "cpoolrec",
        id: 110,
    },
    Id {
        constant: "ELEM_REF",
        name: "ref",
        id: 111,
    },
    Id {
        constant: "ELEM_TOKEN",
        name: "token",
        id: 112,
    },
    Id {
        constant: "ELEM_IOP",
        name: "iop",
        id: 113,
    },
    Id {
        constant: "ELEM_UNIMPL",
        name: "unimpl",
        id: 114,
    },
    Id {
        constant: "ELEM_AST",
        name: "ast",
        id: 115,
    },
    Id {
        constant: "ELEM_FUNCTION",
        name: "function",
        id: 116,
    },
    Id {
        constant: "ELEM_HIGHLIST",
        name: "highlist",
        id: 117,
    },
    Id {
        constant: "ELEM_JUMPTABLELIST",
        name: "jumptablelist",
        id: 118,
    },
    Id {
        constant: "ELEM_VARNODES",
        name: "varnodes",
        id: 119,
    },
    Id {
        constant: "ELEM_CONTEXT_DATA",
        name: "context_data",
        id: 120,
    },
    Id {
        constant: "ELEM_CONTEXT_POINTS",
        name: "context_points",
        id: 121,
    },
    Id {
        constant: "ELEM_CONTEXT_POINTSET",
        name: "context_pointset",
        id: 122,
    },
    Id {
        constant: "ELEM_CONTEXT_SET",
        name: "context_set",
        id: 123,
    },
    Id {
        constant: "ELEM_SET",
        name: "set",
        id: 124,
    },
    Id {
        constant: "ELEM_TRACKED_POINTSET",
        name: "tracked_pointset",
        id: 125,
    },
    Id {
        constant: "ELEM_TRACKED_SET",
        name: "tracked_set",
        id: 126,
    },
    Id {
        constant: "ELEM_CONSTRESOLVE",
        name: "constresolve",
        id: 127,
    },
    Id {
        constant: "ELEM_JUMPASSIST",
        name: "jumpassist",
        id: 128,
    },
    Id {
        constant: "ELEM_SEGMENTOP",
        name: "segmentop",
        id: 129,
    },
    Id {
        constant: "ELEM_ADDRESS_SHIFT_AMOUNT",
        name: "address_shift_amount",
        id: 130,
    },
    Id {
        constant: "ELEM_AGGRESSIVETRIM",
        name: "aggressivetrim",
        id: 131,
    },
    Id {
        constant: "ELEM_COMPILER_SPEC",
        name: "compiler_spec",
        id: 132,
    },
    Id {
        constant: "ELEM_DATA_SPACE",
        name: "data_space",
        id: 133,
    },
    Id {
        constant: "ELEM_DEFAULT_MEMORY_BLOCKS",
        name: "default_memory_blocks",
        id: 134,
    },
    Id {
        constant: "ELEM_DEFAULT_PROTO",
        name: "default_proto",
        id: 135,
    },
    Id {
        constant: "ELEM_DEFAULT_SYMBOLS",
        name: "default_symbols",
        id: 136,
    },
    Id {
        constant: "ELEM_EVAL_CALLED_PROTOTYPE",
        name: "eval_called_prototype",
        id: 137,
    },
    Id {
        constant: "ELEM_EVAL_CURRENT_PROTOTYPE",
        name: "eval_current_prototype",
        id: 138,
    },
    Id {
        constant: "ELEM_EXPERIMENTAL_RULES",
        name: "experimental_rules",
        id: 139,
    },
    Id {
        constant: "ELEM_FLOWOVERRIDELIST",
        name: "flowoverridelist",
        id: 140,
    },
    Id {
        constant: "ELEM_FUNCPTR",
        name: "funcptr",
        id: 141,
    },
    Id {
        constant: "ELEM_GLOBAL",
        name: "global",
        id: 142,
    },
    Id {
        constant: "ELEM_INCIDENTALCOPY",
        name: "incidentalcopy",
        id: 143,
    },
    Id {
        constant: "ELEM_INFERPTRBOUNDS",
        name: "inferptrbounds",
        id: 144,
    },
    Id {
        constant: "ELEM_MODELALIAS",
        name: "modelalias",
        id: 145,
    },
    Id {
        constant: "ELEM_NOHIGHPTR",
        name: "nohighptr",
        id: 146,
    },
    Id {
        constant: "ELEM_PROCESSOR_SPEC",
        name: "processor_spec",
        id: 147,
    },
    Id {
        constant: "ELEM_PROGRAMCOUNTER",
        name: "programcounter",
        id: 148,
    },
    Id {
        constant: "ELEM_PROPERTIES",
        name: "properties",
        id: 149,
    },
    Id {
        constant: "ELEM_PROPERTY",
        name: "property",
        id: 150,
    },
    Id {
        constant: "ELEM_READONLY",
        name: "readonly",
        id: 151,
    },
    Id {
        constant: "ELEM_REGISTER_DATA",
        name: "register_data",
        id: 152,
    },
    Id {
        constant: "ELEM_RULE",
        name: "rule",
        id: 153,
    },
    Id {
        constant: "ELEM_SAVE_STATE",
        name: "save_state",
        id: 154,
    },
    Id {
        constant: "ELEM_SEGMENTED_ADDRESS",
        name: "segmented_address",
        id: 155,
    },
    Id {
        constant: "ELEM_SPACEBASE",
        name: "spacebase",
        id: 156,
    },
    Id {
        constant: "ELEM_SPECEXTENSIONS",
        name: "specextensions",
        id: 157,
    },
    Id {
        constant: "ELEM_STACKPOINTER",
        name: "stackpointer",
        id: 158,
    },
    Id {
        constant: "ELEM_VOLATILE",
        name: "volatile",
        id: 159,
    },
    Id {
        constant: "ELEM_GROUP",
        name: "group",
        id: 160,
    },
    Id {
        constant: "ELEM_INTERNALLIST",
        name: "internallist",
        id: 161,
    },
    Id {
        constant: "ELEM_KILLEDBYCALL",
        name: "killedbycall",
        id: 162,
    },
    Id {
        constant: "ELEM_LIKELYTRASH",
        name: "likelytrash",
        id: 163,
    },
    Id {
        constant: "ELEM_LOCALRANGE",
        name: "localrange",
        id: 164,
    },
    Id {
        constant: "ELEM_MODEL",
        name: "model",
        id: 165,
    },
    Id {
        constant: "ELEM_PARAM",
        name: "param",
        id: 166,
    },
    Id {
        constant: "ELEM_PARAMRANGE",
        name: "paramrange",
        id: 167,
    },
    Id {
        constant: "ELEM_PENTRY",
        name: "pentry",
        id: 168,
    },
    Id {
        constant: "ELEM_PROTOTYPE",
        name: "prototype",
        id: 169,
    },
    Id {
        constant: "ELEM_RESOLVEPROTOTYPE",
        name: "resolveprototype",
        id: 170,
    },
    Id {
        constant: "ELEM_RETPARAM",
        name: "retparam",
        id: 171,
    },
    Id {
        constant: "ELEM_RETURNSYM",
        name: "returnsym",
        id: 172,
    },
    Id {
        constant: "ELEM_UNAFFECTED",
        name: "unaffected",
        id: 173,
    },
    Id {
        constant: "ELEM_ALIASBLOCK",
        name: "aliasblock",
        id: 174,
    },
    Id {
        constant: "ELEM_ALLOWCONTEXTSET",
        name: "allowcontextset",
        id: 175,
    },
    Id {
        constant: "ELEM_ANALYZEFORLOOPS",
        name: "analyzeforloops",
        id: 176,
    },
    Id {
        constant: "ELEM_COMMENTHEADER",
        name: "commentheader",
        id: 177,
    },
    Id {
        constant: "ELEM_COMMENTINDENT",
        name: "commentindent",
        id: 178,
    },
    Id {
        constant: "ELEM_COMMENTINSTRUCTION",
        name: "commentinstruction",
        id: 179,
    },
    Id {
        constant: "ELEM_COMMENTSTYLE",
        name: "commentstyle",
        id: 180,
    },
    Id {
        constant: "ELEM_CONVENTIONPRINTING",
        name: "conventionprinting",
        id: 181,
    },
    Id {
        constant: "ELEM_CURRENTACTION",
        name: "currentaction",
        id: 182,
    },
    Id {
        constant: "ELEM_DEFAULTPROTOTYPE",
        name: "defaultprototype",
        id: 183,
    },
    Id {
        constant: "ELEM_ERRORREINTERPRETED",
        name: "errorreinterpreted",
        id: 184,
    },
    Id {
        constant: "ELEM_ERRORTOOMANYINSTRUCTIONS",
        name: "errortoomanyinstructions",
        id: 185,
    },
    Id {
        constant: "ELEM_ERRORUNIMPLEMENTED",
        name: "errorunimplemented",
        id: 186,
    },
    Id {
        constant: "ELEM_EXTRAPOP",
        name: "extrapop",
        id: 187,
    },
    Id {
        constant: "ELEM_IGNOREUNIMPLEMENTED",
        name: "ignoreunimplemented",
        id: 188,
    },
    Id {
        constant: "ELEM_INDENTINCREMENT",
        name: "indentincrement",
        id: 189,
    },
    Id {
        constant: "ELEM_INFERCONSTPTR",
        name: "inferconstptr",
        id: 190,
    },
    Id {
        constant: "ELEM_INLINE",
        name: "inline",
        id: 191,
    },
    Id {
        constant: "ELEM_INPLACEOPS",
        name: "inplaceops",
        id: 192,
    },
    Id {
        constant: "ELEM_INTEGERFORMAT",
        name: "integerformat",
        id: 193,
    },
    Id {
        constant: "ELEM_JUMPLOAD",
        name: "jumpload",
        id: 194,
    },
    Id {
        constant: "ELEM_MAXINSTRUCTION",
        name: "maxinstruction",
        id: 195,
    },
    Id {
        constant: "ELEM_MAXLINEWIDTH",
        name: "maxlinewidth",
        id: 196,
    },
    Id {
        constant: "ELEM_NAMESPACESTRATEGY",
        name: "namespacestrategy",
        id: 197,
    },
    Id {
        constant: "ELEM_NOCASTPRINTING",
        name: "nocastprinting",
        id: 198,
    },
    Id {
        constant: "ELEM_NORETURN",
        name: "noreturn",
        id: 199,
    },
    Id {
        constant: "ELEM_NULLPRINTING",
        name: "nullprinting",
        id: 200,
    },
    Id {
        constant: "ELEM_OPTIONSLIST",
        name: "optionslist",
        id: 201,
    },
    Id {
        constant: "ELEM_PARAM1",
        name: "param1",
        id: 202,
    },
    Id {
        constant: "ELEM_PARAM2",
        name: "param2",
        id: 203,
    },
    Id {
        constant: "ELEM_PARAM3",
        name: "param3",
        id: 204,
    },
    Id {
        constant: "ELEM_PROTOEVAL",
        name: "protoeval",
        id: 205,
    },
    Id {
        constant: "ELEM_SETACTION",
        name: "setaction",
        id: 206,
    },
    Id {
        constant: "ELEM_SETLANGUAGE",
        name: "setlanguage",
        id: 207,
    },
    Id {
        constant: "ELEM_STRUCTALIGN",
        name: "structalign",
        id: 208,
    },
    Id {
        constant: "ELEM_TOGGLERULE",
        name: "togglerule",
        id: 209,
    },
    Id {
        constant: "ELEM_WARNING",
        name: "warning",
        id: 210,
    },
    Id {
        constant: "ELEM_BASICOVERRIDE",
        name: "basicoverride",
        id: 211,
    },
    Id {
        constant: "ELEM_DEST",
        name: "dest",
        id: 212,
    },
    Id {
        constant: "ELEM_JUMPTABLE",
        name: "jumptable",
        id: 213,
    },
    Id {
        constant: "ELEM_LOADTABLE",
        name: "loadtable",
        id: 214,
    },
    Id {
        constant: "ELEM_NORMADDR",
        name: "normaddr",
        id: 215,
    },
    Id {
        constant: "ELEM_NORMHASH",
        name: "normhash",
        id: 216,
    },
    Id {
        constant: "ELEM_STARTVAL",
        name: "startval",
        id: 217,
    },
    Id {
        constant: "ELEM_DEADCODEDELAY",
        name: "deadcodedelay",
        id: 218,
    },
    Id {
        constant: "ELEM_FLOW",
        name: "flow",
        id: 219,
    },
    Id {
        constant: "ELEM_FORCEGOTO",
        name: "forcegoto",
        id: 220,
    },
    Id {
        constant: "ELEM_CALLDEST",
        name: "calldest",
        id: 221,
    },
    Id {
        constant: "ELEM_MULTISTAGEJUMP",
        name: "multistagejump",
        id: 222,
    },
    Id {
        constant: "ELEM_OVERRIDE",
        name: "override",
        id: 223,
    },
    Id {
        constant: "ELEM_PROTOOVERRIDE",
        name: "protooverride",
        id: 224,
    },
    Id {
        constant: "ELEM_PREFERSPLIT",
        name: "prefersplit",
        id: 225,
    },
    Id {
        constant: "ELEM_CALLGRAPH",
        name: "callgraph",
        id: 226,
    },
    Id {
        constant: "ELEM_NODE",
        name: "node",
        id: 227,
    },
    Id {
        constant: "ELEM_LOCALDB",
        name: "localdb",
        id: 228,
    },
    Id {
        constant: "ELEM_DOC",
        name: "doc",
        id: 229,
    },
    Id {
        constant: "ELEM_BINARYIMAGE",
        name: "binaryimage",
        id: 230,
    },
    Id {
        constant: "ELEM_BYTECHUNK",
        name: "bytechunk",
        id: 231,
    },
    Id {
        constant: "ELEM_COMPILER",
        name: "compiler",
        id: 232,
    },
    Id {
        constant: "ELEM_DESCRIPTION",
        name: "description",
        id: 233,
    },
    Id {
        constant: "ELEM_LANGUAGE",
        name: "language",
        id: 234,
    },
    Id {
        constant: "ELEM_LANGUAGE_DEFINITIONS",
        name: "language_definitions",
        id: 235,
    },
    Id {
        constant: "ELEM_XML_SAVEFILE",
        name: "xml_savefile",
        id: 236,
    },
    Id {
        constant: "ELEM_RAW_SAVEFILE",
        name: "raw_savefile",
        id: 237,
    },
    Id {
        constant: "ELEM_BFD_SAVEFILE",
        name: "bfd_savefile",
        id: 238,
    },
    Id {
        constant: "ELEM_COMMAND_ISNAMEUSED",
        name: "command_isnameused",
        id: 239,
    },
    Id {
        constant: "ELEM_COMMAND_GETBYTES",
        name: "command_getbytes",
        id: 240,
    },
    Id {
        constant: "ELEM_COMMAND_GETCALLFIXUP",
        name: "command_getcallfixup",
        id: 241,
    },
    Id {
        constant: "ELEM_COMMAND_GETCALLMECH",
        name: "command_getcallmech",
        id: 242,
    },
    Id {
        constant: "ELEM_COMMAND_GETCALLOTHERFIXUP",
        name: "command_getcallotherfixup",
        id: 243,
    },
    Id {
        constant: "ELEM_COMMAND_GETCODELABEL",
        name: "command_getcodelabel",
        id: 244,
    },
    Id {
        constant: "ELEM_COMMAND_GETCOMMENTS",
        name: "command_getcomments",
        id: 245,
    },
    Id {
        constant: "ELEM_COMMAND_GETCPOOLREF",
        name: "command_getcpoolref",
        id: 246,
    },
    Id {
        constant: "ELEM_COMMAND_GETDATATYPE",
        name: "command_getdatatype",
        id: 247,
    },
    Id {
        constant: "ELEM_COMMAND_GETEXTERNALREF",
        name: "command_getexternalref",
        id: 248,
    },
    Id {
        constant: "ELEM_COMMAND_GETMAPPEDSYMBOLS",
        name: "command_getmappedsymbols",
        id: 249,
    },
    Id {
        constant: "ELEM_COMMAND_GETNAMESPACEPATH",
        name: "command_getnamespacepath",
        id: 250,
    },
    Id {
        constant: "ELEM_COMMAND_GETPCODE",
        name: "command_getpcode",
        id: 251,
    },
    Id {
        constant: "ELEM_COMMAND_GETPCODEEXECUTABLE",
        name: "command_getpcodeexecutable",
        id: 252,
    },
    Id {
        constant: "ELEM_COMMAND_GETREGISTER",
        name: "command_getregister",
        id: 253,
    },
    Id {
        constant: "ELEM_COMMAND_GETREGISTERNAME",
        name: "command_getregistername",
        id: 254,
    },
    Id {
        constant: "ELEM_COMMAND_GETSTRINGDATA",
        name: "command_getstringdata",
        id: 255,
    },
    Id {
        constant: "ELEM_COMMAND_GETTRACKEDREGISTERS",
        name: "command_gettrackedregisters",
        id: 256,
    },
    Id {
        constant: "ELEM_COMMAND_GETUSEROPNAME",
        name: "command_getuseropname",
        id: 257,
    },
    Id {
        constant: "ELEM_BLOCKSIG",
        name: "blocksig",
        id: 258,
    },
    Id {
        constant: "ELEM_CALL",
        name: "call",
        id: 259,
    },
    Id {
        constant: "ELEM_GENSIG",
        name: "gensig",
        id: 260,
    },
    Id {
        constant: "ELEM_MAJOR",
        name: "major",
        id: 261,
    },
    Id {
        constant: "ELEM_MINOR",
        name: "minor",
        id: 262,
    },
    Id {
        constant: "ELEM_COPYSIG",
        name: "copysig",
        id: 263,
    },
    Id {
        constant: "ELEM_SETTINGS",
        name: "settings",
        id: 264,
    },
    Id {
        constant: "ELEM_SIG",
        name: "sig",
        id: 265,
    },
    Id {
        constant: "ELEM_SIGNATUREDESC",
        name: "signaturedesc",
        id: 266,
    },
    Id {
        constant: "ELEM_SIGNATURES",
        name: "signatures",
        id: 267,
    },
    Id {
        constant: "ELEM_SIGSETTINGS",
        name: "sigsettings",
        id: 268,
    },
    Id {
        constant: "ELEM_VARSIG",
        name: "varsig",
        id: 269,
    },
    Id {
        constant: "ELEM_SPLITDATATYPE",
        name: "splitdatatype",
        id: 270,
    },
    Id {
        constant: "ELEM_JUMPTABLEMAX",
        name: "jumptablemax",
        id: 271,
    },
    Id {
        constant: "ELEM_NANIGNORE",
        name: "nanignore",
        id: 272,
    },
    Id {
        constant: "ELEM_DATATYPE",
        name: "datatype",
        id: 273,
    },
    Id {
        constant: "ELEM_CONSUME",
        name: "consume",
        id: 274,
    },
    Id {
        constant: "ELEM_CONSUME_EXTRA",
        name: "consume_extra",
        id: 275,
    },
    Id {
        constant: "ELEM_CONVERT_TO_PTR",
        name: "convert_to_ptr",
        id: 276,
    },
    Id {
        constant: "ELEM_GOTO_STACK",
        name: "goto_stack",
        id: 277,
    },
    Id {
        constant: "ELEM_JOIN",
        name: "join",
        id: 278,
    },
    Id {
        constant: "ELEM_DATATYPE_AT",
        name: "datatype_at",
        id: 279,
    },
    Id {
        constant: "ELEM_POSITION",
        name: "position",
        id: 280,
    },
    Id {
        constant: "ELEM_VARARGS",
        name: "varargs",
        id: 281,
    },
    Id {
        constant: "ELEM_HIDDEN_RETURN",
        name: "hidden_return",
        id: 282,
    },
    Id {
        constant: "ELEM_JOIN_PER_PRIMITIVE",
        name: "join_per_primitive",
        id: 283,
    },
    Id {
        constant: "ELEM_BRACEFORMAT",
        name: "braceformat",
        id: 284,
    },
    Id {
        constant: "ELEM_JOIN_DUAL_CLASS",
        name: "join_dual_class",
        id: 285,
    },
    Id {
        constant: "ELEM_INTERNAL_STORAGE",
        name: "internal_storage",
        id: 286,
    },
    Id {
        constant: "ELEM_EXTRA_STACK",
        name: "extra_stack",
        id: 287,
    },
    Id {
        constant: "ELEM_CONSUME_REMAINING",
        name: "consume_remaining",
        id: 288,
    },
    Id {
        constant: "ELEM_BITFIELD",
        name: "bitfield",
        id: 289,
    },
    Id {
        constant: "ELEM_BADDATACOUNT",
        name: "baddatacount",
        id: 290,
    },
    Id {
        constant: "ELEM_SHARESTACK",
        name: "sharestack",
        id: 291,
    },
    Id {
        constant: "ELEM_UNKNOWN",
        name: "XMLunknown",
        id: 292,
    },
];

/// Format-scope (1) element registrations, sorted by wire number.
pub static SLA_ELEMENTS: &[Id] = &[
    Id {
        constant: "ELEM_CONST_REAL",
        name: "const_real",
        id: 1,
    },
    Id {
        constant: "ELEM_VARNODE_TPL",
        name: "varnode_tpl",
        id: 2,
    },
    Id {
        constant: "ELEM_CONST_SPACEID",
        name: "const_spaceid",
        id: 3,
    },
    Id {
        constant: "ELEM_CONST_HANDLE",
        name: "const_handle",
        id: 4,
    },
    Id {
        constant: "ELEM_OP_TPL",
        name: "op_tpl",
        id: 5,
    },
    Id {
        constant: "ELEM_MASK_WORD",
        name: "mask_word",
        id: 6,
    },
    Id {
        constant: "ELEM_PAT_BLOCK",
        name: "pat_block",
        id: 7,
    },
    Id {
        constant: "ELEM_PRINT",
        name: "print",
        id: 8,
    },
    Id {
        constant: "ELEM_PAIR",
        name: "pair",
        id: 9,
    },
    Id {
        constant: "ELEM_CONTEXT_PAT",
        name: "context_pat",
        id: 10,
    },
    Id {
        constant: "ELEM_NULL",
        name: "null",
        id: 11,
    },
    Id {
        constant: "ELEM_OPERAND_EXP",
        name: "operand_exp",
        id: 12,
    },
    Id {
        constant: "ELEM_OPERAND_SYM",
        name: "operand_sym",
        id: 13,
    },
    Id {
        constant: "ELEM_OPERAND_SYM_HEAD",
        name: "operand_sym_head",
        id: 14,
    },
    Id {
        constant: "ELEM_OPER",
        name: "oper",
        id: 15,
    },
    Id {
        constant: "ELEM_DECISION",
        name: "decision",
        id: 16,
    },
    Id {
        constant: "ELEM_OPPRINT",
        name: "opprint",
        id: 17,
    },
    Id {
        constant: "ELEM_INSTRUCT_PAT",
        name: "instruct_pat",
        id: 18,
    },
    Id {
        constant: "ELEM_COMBINE_PAT",
        name: "combine_pat",
        id: 19,
    },
    Id {
        constant: "ELEM_CONSTRUCTOR",
        name: "constructor",
        id: 20,
    },
    Id {
        constant: "ELEM_CONSTRUCT_TPL",
        name: "construct_tpl",
        id: 21,
    },
    Id {
        constant: "ELEM_SCOPE",
        name: "scope",
        id: 22,
    },
    Id {
        constant: "ELEM_VARNODE_SYM",
        name: "varnode_sym",
        id: 23,
    },
    Id {
        constant: "ELEM_VARNODE_SYM_HEAD",
        name: "varnode_sym_head",
        id: 24,
    },
    Id {
        constant: "ELEM_USEROP",
        name: "userop",
        id: 25,
    },
    Id {
        constant: "ELEM_USEROP_HEAD",
        name: "userop_head",
        id: 26,
    },
    Id {
        constant: "ELEM_TOKENFIELD",
        name: "tokenfield",
        id: 27,
    },
    Id {
        constant: "ELEM_VAR",
        name: "var",
        id: 28,
    },
    Id {
        constant: "ELEM_CONTEXTFIELD",
        name: "contextfield",
        id: 29,
    },
    Id {
        constant: "ELEM_HANDLE_TPL",
        name: "handle_tpl",
        id: 30,
    },
    Id {
        constant: "ELEM_CONST_RELATIVE",
        name: "const_relative",
        id: 31,
    },
    Id {
        constant: "ELEM_CONTEXT_OP",
        name: "context_op",
        id: 32,
    },
    Id {
        constant: "ELEM_SLEIGH",
        name: "sleigh",
        id: 33,
    },
    Id {
        constant: "ELEM_SPACES",
        name: "spaces",
        id: 34,
    },
    Id {
        constant: "ELEM_SOURCEFILES",
        name: "sourcefiles",
        id: 35,
    },
    Id {
        constant: "ELEM_SOURCEFILE",
        name: "sourcefile",
        id: 36,
    },
    Id {
        constant: "ELEM_SPACE",
        name: "space",
        id: 37,
    },
    Id {
        constant: "ELEM_SYMBOL_TABLE",
        name: "symbol_table",
        id: 38,
    },
    Id {
        constant: "ELEM_VALUE_SYM",
        name: "value_sym",
        id: 39,
    },
    Id {
        constant: "ELEM_VALUE_SYM_HEAD",
        name: "value_sym_head",
        id: 40,
    },
    Id {
        constant: "ELEM_CONTEXT_SYM",
        name: "context_sym",
        id: 41,
    },
    Id {
        constant: "ELEM_CONTEXT_SYM_HEAD",
        name: "context_sym_head",
        id: 42,
    },
    Id {
        constant: "ELEM_END_SYM",
        name: "end_sym",
        id: 43,
    },
    Id {
        constant: "ELEM_END_SYM_HEAD",
        name: "end_sym_head",
        id: 44,
    },
    Id {
        constant: "ELEM_SPACE_OTHER",
        name: "space_other",
        id: 45,
    },
    Id {
        constant: "ELEM_SPACE_UNIQUE",
        name: "space_unique",
        id: 46,
    },
    Id {
        constant: "ELEM_AND_EXP",
        name: "and_exp",
        id: 47,
    },
    Id {
        constant: "ELEM_DIV_EXP",
        name: "div_exp",
        id: 48,
    },
    Id {
        constant: "ELEM_LSHIFT_EXP",
        name: "lshift_exp",
        id: 49,
    },
    Id {
        constant: "ELEM_MINUS_EXP",
        name: "minus_exp",
        id: 50,
    },
    Id {
        constant: "ELEM_MULT_EXP",
        name: "mult_exp",
        id: 51,
    },
    Id {
        constant: "ELEM_NOT_EXP",
        name: "not_exp",
        id: 52,
    },
    Id {
        constant: "ELEM_OR_EXP",
        name: "or_exp",
        id: 53,
    },
    Id {
        constant: "ELEM_PLUS_EXP",
        name: "plus_exp",
        id: 54,
    },
    Id {
        constant: "ELEM_RSHIFT_EXP",
        name: "rshift_exp",
        id: 55,
    },
    Id {
        constant: "ELEM_SUB_EXP",
        name: "sub_exp",
        id: 56,
    },
    Id {
        constant: "ELEM_XOR_EXP",
        name: "xor_exp",
        id: 57,
    },
    Id {
        constant: "ELEM_INTB",
        name: "intb",
        id: 58,
    },
    Id {
        constant: "ELEM_END_EXP",
        name: "end_exp",
        id: 59,
    },
    Id {
        constant: "ELEM_NEXT2_EXP",
        name: "next2_exp",
        id: 60,
    },
    Id {
        constant: "ELEM_START_EXP",
        name: "start_exp",
        id: 61,
    },
    Id {
        constant: "ELEM_EPSILON_SYM",
        name: "epsilon_sym",
        id: 62,
    },
    Id {
        constant: "ELEM_EPSILON_SYM_HEAD",
        name: "epsilon_sym_head",
        id: 63,
    },
    Id {
        constant: "ELEM_NAME_SYM",
        name: "name_sym",
        id: 64,
    },
    Id {
        constant: "ELEM_NAME_SYM_HEAD",
        name: "name_sym_head",
        id: 65,
    },
    Id {
        constant: "ELEM_NAMETAB",
        name: "nametab",
        id: 66,
    },
    Id {
        constant: "ELEM_NEXT2_SYM",
        name: "next2_sym",
        id: 67,
    },
    Id {
        constant: "ELEM_NEXT2_SYM_HEAD",
        name: "next2_sym_head",
        id: 68,
    },
    Id {
        constant: "ELEM_START_SYM",
        name: "start_sym",
        id: 69,
    },
    Id {
        constant: "ELEM_START_SYM_HEAD",
        name: "start_sym_head",
        id: 70,
    },
    Id {
        constant: "ELEM_SUBTABLE_SYM",
        name: "subtable_sym",
        id: 71,
    },
    Id {
        constant: "ELEM_SUBTABLE_SYM_HEAD",
        name: "subtable_sym_head",
        id: 72,
    },
    Id {
        constant: "ELEM_VALUEMAP_SYM",
        name: "valuemap_sym",
        id: 73,
    },
    Id {
        constant: "ELEM_VALUEMAP_SYM_HEAD",
        name: "valuemap_sym_head",
        id: 74,
    },
    Id {
        constant: "ELEM_VALUETAB",
        name: "valuetab",
        id: 75,
    },
    Id {
        constant: "ELEM_VARLIST_SYM",
        name: "varlist_sym",
        id: 76,
    },
    Id {
        constant: "ELEM_VARLIST_SYM_HEAD",
        name: "varlist_sym_head",
        id: 77,
    },
    Id {
        constant: "ELEM_OR_PAT",
        name: "or_pat",
        id: 78,
    },
    Id {
        constant: "ELEM_COMMIT",
        name: "commit",
        id: 79,
    },
    Id {
        constant: "ELEM_CONST_START",
        name: "const_start",
        id: 80,
    },
    Id {
        constant: "ELEM_CONST_NEXT",
        name: "const_next",
        id: 81,
    },
    Id {
        constant: "ELEM_CONST_NEXT2",
        name: "const_next2",
        id: 82,
    },
    Id {
        constant: "ELEM_CONST_CURSPACE",
        name: "const_curspace",
        id: 83,
    },
    Id {
        constant: "ELEM_CONST_CURSPACE_SIZE",
        name: "const_curspace_size",
        id: 84,
    },
    Id {
        constant: "ELEM_CONST_FLOWREF",
        name: "const_flowref",
        id: 85,
    },
    Id {
        constant: "ELEM_CONST_FLOWREF_SIZE",
        name: "const_flowref_size",
        id: 86,
    },
    Id {
        constant: "ELEM_CONST_FLOWDEST",
        name: "const_flowdest",
        id: 87,
    },
    Id {
        constant: "ELEM_CONST_FLOWDEST_SIZE",
        name: "const_flowdest_size",
        id: 88,
    },
];

/// Protocol-scope (0) attribute registrations, sorted by wire number.
pub static PROTOCOL_ATTRIBUTES: &[Id] = &[
    Id {
        constant: "ATTRIB_CONTENT",
        name: "XMLcontent",
        id: 1,
    },
    Id {
        constant: "ATTRIB_ALIGN",
        name: "align",
        id: 2,
    },
    Id {
        constant: "ATTRIB_BIGENDIAN",
        name: "bigendian",
        id: 3,
    },
    Id {
        constant: "ATTRIB_CONSTRUCTOR",
        name: "constructor",
        id: 4,
    },
    Id {
        constant: "ATTRIB_DESTRUCTOR",
        name: "destructor",
        id: 5,
    },
    Id {
        constant: "ATTRIB_EXTRAPOP",
        name: "extrapop",
        id: 6,
    },
    Id {
        constant: "ATTRIB_FORMAT",
        name: "format",
        id: 7,
    },
    Id {
        constant: "ATTRIB_HIDDENRETPARM",
        name: "hiddenretparm",
        id: 8,
    },
    Id {
        constant: "ATTRIB_ID",
        name: "id",
        id: 9,
    },
    Id {
        constant: "ATTRIB_INDEX",
        name: "index",
        id: 10,
    },
    Id {
        constant: "ATTRIB_INDIRECTSTORAGE",
        name: "indirectstorage",
        id: 11,
    },
    Id {
        constant: "ATTRIB_METATYPE",
        name: "metatype",
        id: 12,
    },
    Id {
        constant: "ATTRIB_MODEL",
        name: "model",
        id: 13,
    },
    Id {
        constant: "ATTRIB_NAME",
        name: "name",
        id: 14,
    },
    Id {
        constant: "ATTRIB_NAMELOCK",
        name: "namelock",
        id: 15,
    },
    Id {
        constant: "ATTRIB_OFFSET",
        name: "offset",
        id: 16,
    },
    Id {
        constant: "ATTRIB_READONLY",
        name: "readonly",
        id: 17,
    },
    Id {
        constant: "ATTRIB_REF",
        name: "ref",
        id: 18,
    },
    Id {
        constant: "ATTRIB_SIZE",
        name: "size",
        id: 19,
    },
    Id {
        constant: "ATTRIB_SPACE",
        name: "space",
        id: 20,
    },
    Id {
        constant: "ATTRIB_THISPTR",
        name: "thisptr",
        id: 21,
    },
    Id {
        constant: "ATTRIB_TYPE",
        name: "type",
        id: 22,
    },
    Id {
        constant: "ATTRIB_TYPELOCK",
        name: "typelock",
        id: 23,
    },
    Id {
        constant: "ATTRIB_VAL",
        name: "val",
        id: 24,
    },
    Id {
        constant: "ATTRIB_VALUE",
        name: "value",
        id: 25,
    },
    Id {
        constant: "ATTRIB_WORDSIZE",
        name: "wordsize",
        id: 26,
    },
    Id {
        constant: "ATTRIB_FIRST",
        name: "first",
        id: 27,
    },
    Id {
        constant: "ATTRIB_LAST",
        name: "last",
        id: 28,
    },
    Id {
        constant: "ATTRIB_UNIQ",
        name: "uniq",
        id: 29,
    },
    Id {
        constant: "ATTRIB_ADDRTIED",
        name: "addrtied",
        id: 30,
    },
    Id {
        constant: "ATTRIB_GRP",
        name: "grp",
        id: 31,
    },
    Id {
        constant: "ATTRIB_INPUT",
        name: "input",
        id: 32,
    },
    Id {
        constant: "ATTRIB_PERSISTS",
        name: "persists",
        id: 33,
    },
    Id {
        constant: "ATTRIB_UNAFF",
        name: "unaff",
        id: 34,
    },
    Id {
        constant: "ATTRIB_BLOCKREF",
        name: "blockref",
        id: 35,
    },
    Id {
        constant: "ATTRIB_CLOSE",
        name: "close",
        id: 36,
    },
    Id {
        constant: "ATTRIB_COLOR",
        name: "color",
        id: 37,
    },
    Id {
        constant: "ATTRIB_INDENT",
        name: "indent",
        id: 38,
    },
    Id {
        constant: "ATTRIB_OFF",
        name: "off",
        id: 39,
    },
    Id {
        constant: "ATTRIB_OPEN",
        name: "open",
        id: 40,
    },
    Id {
        constant: "ATTRIB_OPREF",
        name: "opref",
        id: 41,
    },
    Id {
        constant: "ATTRIB_VARREF",
        name: "varref",
        id: 42,
    },
    Id {
        constant: "ATTRIB_CODE",
        name: "code",
        id: 43,
    },
    Id {
        constant: "ATTRIB_CONTAIN",
        name: "contain",
        id: 44,
    },
    Id {
        constant: "ATTRIB_DEFAULTSPACE",
        name: "defaultspace",
        id: 45,
    },
    Id {
        constant: "ATTRIB_UNIQBASE",
        name: "uniqbase",
        id: 46,
    },
    Id {
        constant: "ATTRIB_ALIGNMENT",
        name: "alignment",
        id: 47,
    },
    Id {
        constant: "ATTRIB_ARRAYSIZE",
        name: "arraysize",
        id: 48,
    },
    Id {
        constant: "ATTRIB_CHAR",
        name: "char",
        id: 49,
    },
    Id {
        constant: "ATTRIB_CORE",
        name: "core",
        id: 50,
    },
    Id {
        constant: "ATTRIB_ENUM",
        name: "enum",
        id: 51,
    },
    Id {
        constant: "ATTRIB_INCOMPLETE",
        name: "incomplete",
        id: 52,
    },
    Id {
        constant: "ATTRIB_ENUMSIZE",
        name: "enumsize",
        id: 53,
    },
    Id {
        constant: "ATTRIB_INTSIZE",
        name: "intsize",
        id: 54,
    },
    Id {
        constant: "ATTRIB_LONGSIZE",
        name: "longsize",
        id: 55,
    },
    Id {
        constant: "ATTRIB_OPAQUESTRING",
        name: "opaquestring",
        id: 56,
    },
    Id {
        constant: "ATTRIB_SIGNED",
        name: "signed",
        id: 57,
    },
    Id {
        constant: "ATTRIB_STRUCTALIGN",
        name: "structalign",
        id: 58,
    },
    Id {
        constant: "ATTRIB_UTF",
        name: "utf",
        id: 59,
    },
    Id {
        constant: "ATTRIB_VARLENGTH",
        name: "varlength",
        id: 60,
    },
    Id {
        constant: "ATTRIB_CAT",
        name: "cat",
        id: 61,
    },
    Id {
        constant: "ATTRIB_FIELD",
        name: "field",
        id: 62,
    },
    Id {
        constant: "ATTRIB_MERGE",
        name: "merge",
        id: 63,
    },
    Id {
        constant: "ATTRIB_SCOPEIDBYNAME",
        name: "scopeidbyname",
        id: 64,
    },
    Id {
        constant: "ATTRIB_VOLATILE",
        name: "volatile",
        id: 65,
    },
    Id {
        constant: "ATTRIB_CLASS",
        name: "class",
        id: 66,
    },
    Id {
        constant: "ATTRIB_REPREF",
        name: "repref",
        id: 67,
    },
    Id {
        constant: "ATTRIB_SYMREF",
        name: "symref",
        id: 68,
    },
    Id {
        constant: "ATTRIB_TRUNC",
        name: "trunc",
        id: 69,
    },
    Id {
        constant: "ATTRIB_DYNAMIC",
        name: "dynamic",
        id: 70,
    },
    Id {
        constant: "ATTRIB_INCIDENTALCOPY",
        name: "incidentalcopy",
        id: 71,
    },
    Id {
        constant: "ATTRIB_INJECT",
        name: "inject",
        id: 72,
    },
    Id {
        constant: "ATTRIB_PARAMSHIFT",
        name: "paramshift",
        id: 73,
    },
    Id {
        constant: "ATTRIB_TARGETOP",
        name: "targetop",
        id: 74,
    },
    Id {
        constant: "ATTRIB_ALTINDEX",
        name: "altindex",
        id: 75,
    },
    Id {
        constant: "ATTRIB_DEPTH",
        name: "depth",
        id: 76,
    },
    Id {
        constant: "ATTRIB_END",
        name: "end",
        id: 77,
    },
    Id {
        constant: "ATTRIB_OPCODE",
        name: "opcode",
        id: 78,
    },
    Id {
        constant: "ATTRIB_REV",
        name: "rev",
        id: 79,
    },
    Id {
        constant: "ATTRIB_A",
        name: "a",
        id: 80,
    },
    Id {
        constant: "ATTRIB_B",
        name: "b",
        id: 81,
    },
    Id {
        constant: "ATTRIB_LENGTH",
        name: "length",
        id: 82,
    },
    Id {
        constant: "ATTRIB_TAG",
        name: "tag",
        id: 83,
    },
    Id {
        constant: "ATTRIB_NOCODE",
        name: "nocode",
        id: 84,
    },
    Id {
        constant: "ATTRIB_FARPOINTER",
        name: "farpointer",
        id: 85,
    },
    Id {
        constant: "ATTRIB_INPUTOP",
        name: "inputop",
        id: 86,
    },
    Id {
        constant: "ATTRIB_OUTPUTOP",
        name: "outputop",
        id: 87,
    },
    Id {
        constant: "ATTRIB_USEROP",
        name: "userop",
        id: 88,
    },
    Id {
        constant: "ATTRIB_BASE",
        name: "base",
        id: 89,
    },
    Id {
        constant: "ATTRIB_DEADCODEDELAY",
        name: "deadcodedelay",
        id: 90,
    },
    Id {
        constant: "ATTRIB_DELAY",
        name: "delay",
        id: 91,
    },
    Id {
        constant: "ATTRIB_LOGICALSIZE",
        name: "logicalsize",
        id: 92,
    },
    Id {
        constant: "ATTRIB_PHYSICAL",
        name: "physical",
        id: 93,
    },
    Id {
        constant: "ATTRIB_PIECE",
        name: "piece",
        id: 94,
    },
    Id {
        constant: "ATTRIB_ADJUSTVMA",
        name: "adjustvma",
        id: 103,
    },
    Id {
        constant: "ATTRIB_ENABLE",
        name: "enable",
        id: 104,
    },
    Id {
        constant: "ATTRIB_GROUP",
        name: "group",
        id: 105,
    },
    Id {
        constant: "ATTRIB_GROWTH",
        name: "growth",
        id: 106,
    },
    Id {
        constant: "ATTRIB_KEY",
        name: "key",
        id: 107,
    },
    Id {
        constant: "ATTRIB_LOADERSYMBOLS",
        name: "loadersymbols",
        id: 108,
    },
    Id {
        constant: "ATTRIB_PARENT",
        name: "parent",
        id: 109,
    },
    Id {
        constant: "ATTRIB_REGISTER",
        name: "register",
        id: 110,
    },
    Id {
        constant: "ATTRIB_REVERSEJUSTIFY",
        name: "reversejustify",
        id: 111,
    },
    Id {
        constant: "ATTRIB_SIGNEXT",
        name: "signext",
        id: 112,
    },
    Id {
        constant: "ATTRIB_STYLE",
        name: "style",
        id: 113,
    },
    Id {
        constant: "ATTRIB_CUSTOM",
        name: "custom",
        id: 114,
    },
    Id {
        constant: "ATTRIB_DOTDOTDOT",
        name: "dotdotdot",
        id: 115,
    },
    Id {
        constant: "ATTRIB_EXTENSION",
        name: "extension",
        id: 116,
    },
    Id {
        constant: "ATTRIB_HASTHIS",
        name: "hasthis",
        id: 117,
    },
    Id {
        constant: "ATTRIB_INLINE",
        name: "inline",
        id: 118,
    },
    Id {
        constant: "ATTRIB_KILLEDBYCALL",
        name: "killedbycall",
        id: 119,
    },
    Id {
        constant: "ATTRIB_MAXSIZE",
        name: "maxsize",
        id: 120,
    },
    Id {
        constant: "ATTRIB_MINSIZE",
        name: "minsize",
        id: 121,
    },
    Id {
        constant: "ATTRIB_MODELLOCK",
        name: "modellock",
        id: 122,
    },
    Id {
        constant: "ATTRIB_NORETURN",
        name: "noreturn",
        id: 123,
    },
    Id {
        constant: "ATTRIB_POINTERMAX",
        name: "pointermax",
        id: 124,
    },
    Id {
        constant: "ATTRIB_SEPARATEFLOAT",
        name: "separatefloat",
        id: 125,
    },
    Id {
        constant: "ATTRIB_STACKSHIFT",
        name: "stackshift",
        id: 126,
    },
    Id {
        constant: "ATTRIB_STRATEGY",
        name: "strategy",
        id: 127,
    },
    Id {
        constant: "ATTRIB_THISBEFORERETPOINTER",
        name: "thisbeforeretpointer",
        id: 128,
    },
    Id {
        constant: "ATTRIB_VOIDLOCK",
        name: "voidlock",
        id: 129,
    },
    Id {
        constant: "ATTRIB_VECTOR_LANE_SIZES",
        name: "vector_lane_sizes",
        id: 130,
    },
    Id {
        constant: "ATTRIB_LABEL",
        name: "label",
        id: 131,
    },
    Id {
        constant: "ATTRIB_NUM",
        name: "num",
        id: 132,
    },
    Id {
        constant: "ATTRIB_LOCK",
        name: "lock",
        id: 133,
    },
    Id {
        constant: "ATTRIB_MAIN",
        name: "main",
        id: 134,
    },
    Id {
        constant: "ATTRIB_ARCH",
        name: "arch",
        id: 135,
    },
    Id {
        constant: "ATTRIB_DEPRECATED",
        name: "deprecated",
        id: 136,
    },
    Id {
        constant: "ATTRIB_ENDIAN",
        name: "endian",
        id: 137,
    },
    Id {
        constant: "ATTRIB_PROCESSOR",
        name: "processor",
        id: 138,
    },
    Id {
        constant: "ATTRIB_PROCESSORSPEC",
        name: "processorspec",
        id: 139,
    },
    Id {
        constant: "ATTRIB_SLAFILE",
        name: "slafile",
        id: 140,
    },
    Id {
        constant: "ATTRIB_SPEC",
        name: "spec",
        id: 141,
    },
    Id {
        constant: "ATTRIB_TARGET",
        name: "target",
        id: 142,
    },
    Id {
        constant: "ATTRIB_VARIANT",
        name: "variant",
        id: 143,
    },
    Id {
        constant: "ATTRIB_VERSION",
        name: "version",
        id: 144,
    },
    Id {
        constant: "ATTRIB_BADDATA",
        name: "baddata",
        id: 145,
    },
    Id {
        constant: "ATTRIB_HASH",
        name: "hash",
        id: 146,
    },
    Id {
        constant: "ATTRIB_UNIMPL",
        name: "unimpl",
        id: 147,
    },
    Id {
        constant: "ATTRIB_ADDRESS",
        name: "address",
        id: 148,
    },
    Id {
        constant: "ATTRIB_STORAGE",
        name: "storage",
        id: 149,
    },
    Id {
        constant: "ATTRIB_STACKSPILL",
        name: "stackspill",
        id: 150,
    },
    Id {
        constant: "ATTRIB_SIZES",
        name: "sizes",
        id: 151,
    },
    Id {
        constant: "ATTRIB_BACKFILL",
        name: "backfill",
        id: 152,
    },
    Id {
        constant: "ATTRIB_MAX_PRIMITIVES",
        name: "maxprimitives",
        id: 153,
    },
    Id {
        constant: "ATTRIB_REVERSESIGNIF",
        name: "reversesignif",
        id: 154,
    },
    Id {
        constant: "ATTRIB_MATCHSIZE",
        name: "matchsize",
        id: 155,
    },
    Id {
        constant: "ATTRIB_AFTER_BYTES",
        name: "afterbytes",
        id: 156,
    },
    Id {
        constant: "ATTRIB_AFTER_STORAGE",
        name: "afterstorage",
        id: 157,
    },
    Id {
        constant: "ATTRIB_FILL_ALTERNATE",
        name: "fillalternate",
        id: 158,
    },
    Id {
        constant: "ATTRIB_MINELEMENTS",
        name: "minelements",
        id: 159,
    },
    Id {
        constant: "ATTRIB_MAXELEMENTS",
        name: "maxelements",
        id: 160,
    },
    Id {
        constant: "ATTRIB_UNKNOWN",
        name: "XMLunknown",
        id: 161,
    },
];

/// Format-scope (1) attribute registrations, sorted by wire number.
pub static SLA_ATTRIBUTES: &[Id] = &[
    Id {
        constant: "ATTRIB_VAL",
        name: "val",
        id: 2,
    },
    Id {
        constant: "ATTRIB_ID",
        name: "id",
        id: 3,
    },
    Id {
        constant: "ATTRIB_SPACE",
        name: "space",
        id: 4,
    },
    Id {
        constant: "ATTRIB_S",
        name: "s",
        id: 5,
    },
    Id {
        constant: "ATTRIB_OFF",
        name: "off",
        id: 6,
    },
    Id {
        constant: "ATTRIB_CODE",
        name: "code",
        id: 7,
    },
    Id {
        constant: "ATTRIB_MASK",
        name: "mask",
        id: 8,
    },
    Id {
        constant: "ATTRIB_INDEX",
        name: "index",
        id: 9,
    },
    Id {
        constant: "ATTRIB_NONZERO",
        name: "nonzero",
        id: 10,
    },
    Id {
        constant: "ATTRIB_PIECE",
        name: "piece",
        id: 11,
    },
    Id {
        constant: "ATTRIB_NAME",
        name: "name",
        id: 12,
    },
    Id {
        constant: "ATTRIB_SCOPE",
        name: "scope",
        id: 13,
    },
    Id {
        constant: "ATTRIB_STARTBIT",
        name: "startbit",
        id: 14,
    },
    Id {
        constant: "ATTRIB_SIZE",
        name: "size",
        id: 15,
    },
    Id {
        constant: "ATTRIB_TABLE",
        name: "table",
        id: 16,
    },
    Id {
        constant: "ATTRIB_CT",
        name: "ct",
        id: 17,
    },
    Id {
        constant: "ATTRIB_MINLEN",
        name: "minlen",
        id: 18,
    },
    Id {
        constant: "ATTRIB_BASE",
        name: "base",
        id: 19,
    },
    Id {
        constant: "ATTRIB_NUMBER",
        name: "number",
        id: 20,
    },
    Id {
        constant: "ATTRIB_CONTEXT",
        name: "context",
        id: 21,
    },
    Id {
        constant: "ATTRIB_PARENT",
        name: "parent",
        id: 22,
    },
    Id {
        constant: "ATTRIB_SUBSYM",
        name: "subsym",
        id: 23,
    },
    Id {
        constant: "ATTRIB_LINE",
        name: "line",
        id: 24,
    },
    Id {
        constant: "ATTRIB_SOURCE",
        name: "source",
        id: 25,
    },
    Id {
        constant: "ATTRIB_LENGTH",
        name: "length",
        id: 26,
    },
    Id {
        constant: "ATTRIB_FIRST",
        name: "first",
        id: 27,
    },
    Id {
        constant: "ATTRIB_PLUS",
        name: "plus",
        id: 28,
    },
    Id {
        constant: "ATTRIB_SHIFT",
        name: "shift",
        id: 29,
    },
    Id {
        constant: "ATTRIB_ENDBIT",
        name: "endbit",
        id: 30,
    },
    Id {
        constant: "ATTRIB_SIGNBIT",
        name: "signbit",
        id: 31,
    },
    Id {
        constant: "ATTRIB_ENDBYTE",
        name: "endbyte",
        id: 32,
    },
    Id {
        constant: "ATTRIB_STARTBYTE",
        name: "startbyte",
        id: 33,
    },
    Id {
        constant: "ATTRIB_VERSION",
        name: "version",
        id: 34,
    },
    Id {
        constant: "ATTRIB_BIGENDIAN",
        name: "bigendian",
        id: 35,
    },
    Id {
        constant: "ATTRIB_ALIGN",
        name: "align",
        id: 36,
    },
    Id {
        constant: "ATTRIB_UNIQBASE",
        name: "uniqbase",
        id: 37,
    },
    Id {
        constant: "ATTRIB_MAXDELAY",
        name: "maxdelay",
        id: 38,
    },
    Id {
        constant: "ATTRIB_UNIQMASK",
        name: "uniqmask",
        id: 39,
    },
    Id {
        constant: "ATTRIB_NUMSECTIONS",
        name: "numsections",
        id: 40,
    },
    Id {
        constant: "ATTRIB_DEFAULTSPACE",
        name: "defaultspace",
        id: 41,
    },
    Id {
        constant: "ATTRIB_DELAY",
        name: "delay",
        id: 42,
    },
    Id {
        constant: "ATTRIB_WORDSIZE",
        name: "wordsize",
        id: 43,
    },
    Id {
        constant: "ATTRIB_PHYSICAL",
        name: "physical",
        id: 44,
    },
    Id {
        constant: "ATTRIB_SCOPESIZE",
        name: "scopesize",
        id: 45,
    },
    Id {
        constant: "ATTRIB_SYMBOLSIZE",
        name: "symbolsize",
        id: 46,
    },
    Id {
        constant: "ATTRIB_VARNODE",
        name: "varnode",
        id: 47,
    },
    Id {
        constant: "ATTRIB_LOW",
        name: "low",
        id: 48,
    },
    Id {
        constant: "ATTRIB_HIGH",
        name: "high",
        id: 49,
    },
    Id {
        constant: "ATTRIB_FLOW",
        name: "flow",
        id: 50,
    },
    Id {
        constant: "ATTRIB_CONTAIN",
        name: "contain",
        id: 51,
    },
    Id {
        constant: "ATTRIB_I",
        name: "i",
        id: 52,
    },
    Id {
        constant: "ATTRIB_NUMCT",
        name: "numct",
        id: 53,
    },
    Id {
        constant: "ATTRIB_SECTION",
        name: "section",
        id: 54,
    },
    Id {
        constant: "ATTRIB_LABELS",
        name: "labels",
        id: 55,
    },
];

fn lookup(table: &'static [Id], id: u32) -> Option<&'static str> {
    table.iter().find(|e| e.id == id).map(|e| e.name)
}

/// The protocol-scope spelling of an element wire number, when registered.
pub fn element_name(id: u32) -> Option<&'static str> {
    lookup(PROTOCOL_ELEMENTS, id)
}
/// The format-scope (.sla) spelling of an element wire number, when registered.
pub fn sla_element_name(id: u32) -> Option<&'static str> {
    lookup(SLA_ELEMENTS, id)
}
/// The protocol-scope spelling of an attribute wire number, when registered.
pub fn attribute_name(id: u32) -> Option<&'static str> {
    lookup(PROTOCOL_ATTRIBUTES, id)
}
/// The format-scope (.sla) spelling of an attribute wire number, when registered.
pub fn sla_attribute_name(id: u32) -> Option<&'static str> {
    lookup(SLA_ATTRIBUTES, id)
}
