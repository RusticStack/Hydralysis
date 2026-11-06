//! The session core of the Hydra Engine's Rust client, vendored for `hydralysis-native`.
//!
//! Original: `Ghidra/Features/HeadlessSession/rust/crates/hydra-client` of the Hydra Engine (Apache-2.0). The session core
//! (`session.rs`, `version.rs`) is engine commit 674636bd9d5b; the launcher (`launcher/`, `json.rs`, `error.rs`) is engine
//! branch `r/h8-launcher` at e493804fbb. Dropped: the typed command wrappers (`client.rs`), the trace helpers and the `hydra`
//! command line, which Hydralysis does not use.
//!
//! Changes against the original, each small and additive unless noted:
//! - progress events now reach the installed handler (the original stored them and never called it), as raw lines too
//!   (`set_raw_event_handler`, `event_lines`), so the Python side builds the dict from the engine's own bytes;
//! - `Session::connect` keeps the raw `hello` answer (`hello_raw`);
//! - `send_with` writes a request line the caller built (it gets the id), so Python values are serialised under the GIL
//!   in the order Python's `json.dumps` would use; `abandon` marks the answer as dropped (`_send_request(abandon=True)`);
//! - `close_ref` shuts the connection down through a shared reference;
//! - `session.rs` stays this crate's own (the raw-line reader above); for the launcher `answer_error` is `pub(crate)`.

#![deny(unsafe_code)]

pub mod error;
pub mod json;
#[cfg(windows)]
#[expect(
    unsafe_code,
    reason = "the launcher's Windows calls, all of them in `launcher::sys`"
)]
pub mod launcher;
pub mod session;
pub mod version;

pub use error::{Error, Result, SessionError};
pub use session::{ConnectOptions, Endpoint, Reply, Session};
pub use version::{CLIENT_VERSION, PROTOCOL, PROTOCOL_MIN};
