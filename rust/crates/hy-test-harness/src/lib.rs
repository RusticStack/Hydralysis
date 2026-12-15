//! Shared test-only helpers ported from `tests/support.py`, `tests/testlib.py`,
//! `tests/recordings.py`, and the stdio MCP host helpers of `tests/test_mcp_differential.py`
//! and `tests/engine_world.py`.

pub mod clidriver;
pub mod engineclient;
pub mod env;
pub mod fakehydra;
pub mod faketrace;
pub mod fakewire;
pub mod fixtures;
pub mod host;
pub mod nativehost;
pub mod oracle;
pub mod pe;
pub mod processes;
pub mod pyjson;
pub mod recordings;
pub mod tcpdaemon;
pub mod testlib;
pub mod views;
pub mod workdir;
pub mod workspace;

pub use env::{Pins, exe_path, pins, read_json, write_json};
pub use host::{Host, HostError, INITIALIZE, Pipe, Refused, request_line};
pub use recordings::{FORMAT, RECORDED_ENVIRONMENT, RecordedValue, Recording, Relocation, constant};
pub use workdir::{WorkDir, repository, test_root, workdir};
