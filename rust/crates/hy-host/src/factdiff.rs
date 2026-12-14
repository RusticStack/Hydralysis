//! Cross-engine fact comparison for one analysed target.

use hy_facts::diff::{DiffRequest, diff_rvas};
use hy_store::evidence::{EvidenceError, Result};
use serde_json::Value;
use std::path::Path;

fn fact_error(error: hy_facts::FactError) -> EvidenceError {
    EvidenceError::value(error.to_string())
}

/// Compare Hydra and IDA facts of TARGET at RVAS. The reply is the serialized `hy-facts` report; missing facts are explicit
/// one_sided coverage, never zero-filled agreement.
pub fn diff_target(db: &Path, target: &Value, rvas: Vec<u32>, type_names: Vec<String>) -> Result<Value> {
    let Some((store, _image)) = crate::facts::typed_store_for_target(db, target)? else {
        return Err(EvidenceError::value("diff requires a target whose executable is recorded"));
    };
    let report = diff_rvas(&store, &DiffRequest { rvas, type_names, ..DiffRequest::default() }).map_err(fact_error)?;
    serde_json::to_value(report).map_err(|error| EvidenceError::value(error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const SHA: &str = "73ffdcdbc344c0d19a88f6f1b331a8dc552133f1d938d408b448b7d91d2b5b56";

    #[test]
    fn a_target_diff_is_build_keyed_and_reports_one_sided_coverage() {
        let root = std::env::temp_dir().join(format!("hy-host-factdiff-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let db = root.join("facts.sqlite");
        let exe = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../tests/data/tool_golden/fixtures/cc_issues_pe.exe");
        let target = json!({"exe": exe.to_string_lossy(), "sha256": SHA});
        let reply = json!({
            "sha256": SHA,
            "image_base": "0x140000000",
            "function": {"address": "0x140001000", "body": ["[140001000, 140001038]"], "name": "entry"}
        });
        assert_eq!(crate::facts::ingest_reply_for_target(&db, &target, "function", &reply).unwrap(), 2);
        let report = diff_target(&db, &target, vec![0x1000], vec![]).unwrap();
        assert_eq!(report["schema"], "hydralysis.facts.diff/1");
        assert_eq!(report["coverage"]["rvas_with_facts"], 1);
        assert_eq!(report["disagreements_count"], 2);
        let kinds =
            report["items"][0]["disagreements"].as_array().unwrap().iter().map(|row| row["kind"].as_str().unwrap()).collect::<Vec<_>>();
        assert_eq!(kinds, ["missing_in_engine", "function_name"]);
    }

    #[test]
    fn a_target_without_its_executable_is_refused() {
        let root = std::env::temp_dir().join(format!("hy-host-factdiff-noexe-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let error = diff_target(&root.join("facts.sqlite"), &json!({"sha256": SHA}), vec![0x1000], vec![]).unwrap_err();
        assert!(error.to_string().contains("executable is recorded"), "{error}");
    }
}
