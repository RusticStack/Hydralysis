//! SQLite schema of one build-keyed fact database.

pub const MODEL: &str = "hydralysis.typed-facts/1";

pub const SCHEMA: &str = "
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS metadata (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS builds (
    sha256 TEXT PRIMARY KEY,
    pe_timestamp INTEGER NOT NULL,
    pe_size INTEGER NOT NULL,
    image_base INTEGER NOT NULL,
    bits INTEGER NOT NULL,
    first_seen TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS functions (
    sha256 TEXT NOT NULL,
    rva INTEGER NOT NULL,
    source_engine TEXT NOT NULL,
    end_rva INTEGER NOT NULL,
    size INTEGER NOT NULL,
    chunks_json TEXT NOT NULL,
    prologue_hex TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (sha256, rva, source_engine)
);
CREATE INDEX IF NOT EXISTS functions_by_build ON functions (sha256, source_engine, rva);

CREATE TABLE IF NOT EXISTS names (
    sha256 TEXT NOT NULL,
    rva INTEGER NOT NULL,
    source_engine TEXT NOT NULL,
    name_source TEXT NOT NULL,
    name TEXT NOT NULL,
    demangled TEXT,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (sha256, rva, source_engine, name_source)
);
CREATE INDEX IF NOT EXISTS names_by_build ON names (sha256, source_engine, rva);

CREATE TABLE IF NOT EXISTS types (
    sha256 TEXT NOT NULL,
    type_name TEXT NOT NULL,
    source_engine TEXT NOT NULL,
    kind TEXT NOT NULL,
    size INTEGER NOT NULL,
    alignment INTEGER NOT NULL,
    definition_json TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (sha256, type_name, source_engine)
);
CREATE INDEX IF NOT EXISTS types_by_build ON types (sha256, source_engine, type_name);

CREATE TABLE IF NOT EXISTS xrefs (
    sha256 TEXT NOT NULL,
    from_rva INTEGER NOT NULL,
    to_rva INTEGER NOT NULL,
    source_engine TEXT NOT NULL,
    kind TEXT NOT NULL,
    is_indirect INTEGER NOT NULL,
    resolved_via TEXT,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (sha256, from_rva, to_rva, source_engine, kind)
);
CREATE INDEX IF NOT EXISTS xrefs_to ON xrefs (sha256, to_rva, source_engine);
CREATE INDEX IF NOT EXISTS xrefs_from ON xrefs (sha256, from_rva, source_engine);

CREATE TABLE IF NOT EXISTS vtables (
    sha256 TEXT NOT NULL,
    vtable_rva INTEGER NOT NULL,
    source_engine TEXT NOT NULL,
    class_name TEXT NOT NULL,
    name_source TEXT NOT NULL,
    slots_json TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (sha256, vtable_rva, source_engine)
);
CREATE INDEX IF NOT EXISTS vtables_by_build ON vtables (sha256, source_engine, vtable_rva);

CREATE TABLE IF NOT EXISTS decompiles (
    sha256 TEXT NOT NULL,
    rva INTEGER NOT NULL,
    source_engine TEXT NOT NULL,
    signature TEXT NOT NULL,
    pseudocode TEXT NOT NULL,
    truncated INTEGER NOT NULL,
    revision INTEGER NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (sha256, rva, source_engine)
);
CREATE INDEX IF NOT EXISTS decompiles_by_build ON decompiles (sha256, source_engine, rva);
";
