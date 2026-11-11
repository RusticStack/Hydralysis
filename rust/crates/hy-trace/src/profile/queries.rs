//! Profile queries. A declarative `[[queries]]` entry compiles into the `trace_query` request the engine already serves. An
//! entry that names a `module` (a script file of the profile's author) is never run: hydralysis is one executable and starts no
//! interpreter, so such a query is refused (`query_is_module` here, `QueryModuleError` in the trace tool).

use super::Profile;
use crate::pyvalue::repr_str;
use serde_json::{Map, Value, json};

/// Why a query could not be compiled or run; `code` is stable.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct QueryModuleError {
    pub code: String,
    pub message: String,
}

impl QueryModuleError {
    fn new(code: &str, message: impl Into<String>) -> Self {
        Self { code: code.to_owned(), message: message.into() }
    }

    /// `{error, message}`.
    pub fn payload(&self) -> Value {
        json!({"error": self.code, "message": self.message})
    }
}

fn find<'p>(profile: &'p Profile, query_id: &str) -> Result<&'p Value, QueryModuleError> {
    let queries = profile.data["queries"].as_array().map_or(&[][..], Vec::as_slice);
    queries
        .iter()
        .find(|query| query["id"] == query_id)
        .ok_or_else(|| QueryModuleError::new("query_unknown", format!("profile {} has no query {}", profile.id, repr_str(query_id))))
}

/// The engine `trace_query` fields for a declarative profile query. A zero LIMIT, like none, takes the query's own.
///
/// # Errors
/// `query_unknown`, or `query_is_module` for a query that is a Python module.
pub fn compile_query(
    profile: &Profile,
    query_id: &str,
    session: &str,
    limit: Option<i64>,
    cursor: Option<&str>,
) -> Result<Value, QueryModuleError> {
    let query = find(profile, query_id)?;
    if query.get("module").is_some() {
        return Err(QueryModuleError::new(
            "query_is_module",
            format!("{query_id} names a module, which is not run: only declarative queries compile"),
        ));
    }
    let chosen = limit.filter(|limit| *limit != 0).or_else(|| query["limit"].as_i64()).unwrap_or(0);
    let mut request = Map::new();
    request.insert("session".into(), json!(session));
    request.insert("kinds".into(), query["kinds"].clone());
    request.insert("filter".into(), query["filter"].clone());
    request.insert("group_by".into(), query["group_by"].clone());
    request.insert("limit".into(), json!(chosen.min(200)));
    if let Some(cursor) = cursor.filter(|cursor| !cursor.is_empty()) {
        request.insert("cursor".into(), json!(cursor));
    }
    Ok(Value::Object(request))
}
