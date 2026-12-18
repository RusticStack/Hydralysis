//! Newline-delimited JSON RPC wire types for the IDA worker boundary.

use crate::error::{IdaError, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

pub const METHOD_OPEN_DATABASE: &str = "open_database";
pub const METHOD_SAVE_DATABASE: &str = "save_database";
pub const METHOD_CLOSE_DATABASE: &str = "close_database";
pub const METHOD_PING: &str = "ping";
pub const METHOD_FUNCTIONS: &str = "functions";
pub const METHOD_DECOMPILE: &str = "decompile";
pub const METHOD_DISASM: &str = "disasm";
pub const METHOD_XREFS: &str = "xrefs";
pub const METHOD_STRINGS: &str = "strings";
pub const METHOD_TYPES: &str = "types";
pub const METHOD_RENAME: &str = "rename";
pub const METHOD_COMMENT: &str = "comment";
pub const METHOD_PATCH: &str = "patch";
pub const METHOD_DEFINE: &str = "define";
/// The renames, comments and local types changed in IDA since the last ask.
pub const METHOD_CHANGES: &str = "changes";
pub const METHOD_EXECUTE_PYTHON: &str = "execute_python";

/// The error code of a worker that is alive and busy with its analysis.
pub const STILL_ANALYZING: &str = "analyzing";

/// Methods safe to retry once after transparent worker crash recovery.
pub fn is_idempotent_method(method: &str) -> bool {
    matches!(method, METHOD_PING | METHOD_FUNCTIONS | METHOD_DECOMPILE | METHOD_DISASM | METHOD_XREFS | METHOD_STRINGS)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WorkerRequest {
    pub id: u64,
    pub method: String,
    #[serde(default)]
    pub params: Map<String, Value>,
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WorkerError {
    pub code: String,
    pub message: String,
    #[serde(default)]
    pub details: Map<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WorkerResponse {
    pub id: u64,
    pub ok: bool,
    #[serde(default)]
    pub result: Option<Value>,
    #[serde(default)]
    pub error: Option<WorkerError>,
}

/// Encode a worker request as a single JSON line terminated by `\n`.
pub fn encode_request(req: &WorkerRequest) -> Result<String> {
    let mut line = serde_json::to_string(req).map_err(|err| IdaError::WorkerProtocol(format!("failed to serialize request: {err}")))?;
    line.push('\n');
    Ok(line)
}

pub fn decode_response(line: &str) -> Result<WorkerResponse> {
    serde_json::from_str(line.trim()).map_err(|err| IdaError::WorkerProtocol(format!("invalid worker JSON response: {err}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn request_and_response_roundtrip() {
        let mut params = Map::new();
        params.insert("address".into(), json!("rva:0x1000"));
        let req = WorkerRequest { id: 7, method: METHOD_DECOMPILE.into(), params, timeout_ms: 30_000 };
        let line = encode_request(&req).unwrap();
        assert!(line.ends_with('\n'));
        let decoded_req: WorkerRequest = serde_json::from_str(line.trim()).unwrap();
        assert_eq!(decoded_req, req);

        let resp = decode_response(r#"{"id":7,"ok":true,"result":{"name":"fn_1000"}}"#).unwrap();
        assert_eq!(resp.id, 7);
        assert!(resp.ok);
        assert_eq!(resp.result.unwrap()["name"], "fn_1000");

        let err_resp = decode_response(r#"{"id":8,"ok":false,"error":{"code":"hexrays_failed","message":"no pseudocode"}}"#).unwrap();
        assert!(!err_resp.ok);
        assert_eq!(err_resp.error.unwrap().code, "hexrays_failed");
    }

    #[test]
    fn malformed_response_is_protocol_error() {
        let err = decode_response("{not json").unwrap_err();
        assert!(matches!(err, IdaError::WorkerProtocol(_)));
    }
}
