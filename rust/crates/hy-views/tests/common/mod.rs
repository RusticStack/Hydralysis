//! Helpers shared by the integration tests of this crate: worlds on disk, a fake engine, normalised records.
#![allow(dead_code)]

use hy_views::layout::Settings;
use hy_views::store::{self, Target};
use serde_json::{Value, json};

pub const L: &str = "L-0000abcd";

pub fn target() -> Target {
    json!({"key": "k1", "sha256": "ab".repeat(32), "name": "prog", "gpr": "x.gpr", "program": "prog", "lineage": {"id": L, "generation": 3, "origin_key": "k1"}})
        .as_object()
        .unwrap()
        .clone()
}

pub fn id(n: usize) -> String {
    format!("{n:032x}")
}

pub fn rec(n: usize) -> Value {
    json!({"id": id(n), "address": format!("0x{:x}", 0x401000 + n * 16), "options": {"kind": "rename", "source": "t", "name": format!("n{n}")}, "seq": n, "by": {"client": "c"}, "at": 1.5,
           "effects": [{"subject": format!("address:0x{:x}", 0x401000 + n * 16), "field": "name", "before": "a", "after": format!("n{n}")}]})
}

/// The engine, as a table of live values keyed `subject|field`; a rebuilt copy (`fork` programs) answers nothing.
#[derive(Default)]
pub struct Fake {
    pub live: std::collections::HashMap<String, Value>,
    pub no_effects: bool,
    pub lineage: Value,
    pub resolved: Target,
    /// What `publish_candidate` does: "" refuses, "ok" builds a generation, "fail" fails counted, "append_only" builds the
    /// generation and its log line and then dies (no results written).
    pub mode: &'static str,
}

impl hy_views::views::Host for Fake {
    fn heal(&self, _: &Settings, _: &Target) -> hy_views::Result<bool> {
        Ok(false)
    }
    fn ensure_lineage(&self, _: &Settings, _: &Target) -> hy_views::Result<Value> {
        Ok(self.lineage.clone())
    }
    fn resolve_target(&self, _: &Settings, _: &str) -> hy_views::Result<Target> {
        Ok(self.resolved.clone())
    }
    fn open_program(&self, _: &str, _: &str, _: &str, refresh: bool) -> hy_views::Result<Value> {
        Ok(json!({"fork": refresh}))
    }
    fn probe(
        &self,
        program: &Value,
        pairs: &[hy_views::classify::Pair],
    ) -> hy_views::Result<std::collections::HashMap<hy_views::classify::Pair, Value>> {
        if program["fork"] == true {
            return Ok(Default::default());
        }
        Ok(pairs.iter().filter_map(|p| self.live.get(&format!("{}|{}", p.0, p.1)).map(|v| (p.clone(), v.clone()))).collect())
    }
    fn sync(&self, _: &Settings, _: &Target, _: &store::Store, _: i64, extra: Option<&[Value]>, _: bool) -> hy_views::Result<Value> {
        let mut effects = serde_json::Map::new();
        if !self.no_effects {
            for r in extra.unwrap_or_default() {
                let address = r["address"].as_str().unwrap_or_default();
                effects.insert(
                    r["id"].as_str().unwrap_or_default().to_string(),
                    json!([{"subject": format!("address:{address}"), "field": "name", "before": "a", "after": r["options"]["name"]}]),
                );
            }
        }
        Ok(json!({"fork_gpr": "", "effects": effects, "last_sync": {"n": extra.map_or(0, <[Value]>::len)}}))
    }
    fn abandon_copy(&self, _: &Settings, _: &Target, _: Option<&Value>) {}
    fn adopt_copy(&self, _: &Settings, _: &Target, _: &Value) -> hy_views::Result<()> {
        Ok(())
    }
    fn publish_candidate(
        &self,
        request: &hy_views::publish::CandidateRequest<'_>,
        settles: &mut Vec<hy_views::publish::Settle>,
    ) -> Result<hy_views::publish::Built, hy_views::publish::PublishError> {
        use hy_views::publish::{Built, PublishError, Settle};
        let (settings, lineage_id) = (request.settings, request.lineage_id);
        let first = request.accepted[0].cs["csid"].as_str().unwrap().to_string();
        if self.mode == "fail" {
            return Err(PublishError::from(
                hy_views::PublishFailure::new("candidate_failed", "refused", true).with_csid(&first).with("candidate", json!("C")),
            ));
        }
        if self.mode.is_empty() {
            return Err(PublishError::Other(hy_views::Error::Runtime("no engine".into())));
        }
        let generation = hy_views::generations::reserve_generation(settings, lineage_id)?;
        let folder = hy_views::layout::generation_dir(settings, lineage_id, generation as u64)?;
        std::fs::create_dir_all(&folder).map_err(hy_views::Error::from)?;
        let gpr = folder.join("p.gpr");
        std::fs::write(&gpr, format!("generation {generation}")).map_err(hy_views::Error::from)?;
        let mut by_changeset = serde_json::Map::new();
        let mut all_ids: Vec<String> = Vec::new();
        let mut subjects: std::collections::BTreeSet<String> = Default::default();
        let mut per_cs: Vec<(Vec<String>, &hy_views::publish::Decided)> = Vec::new();
        for item in request.accepted {
            let mut ids: Vec<String> = item.records.iter().filter(|(_, kind)| *kind != "conflict").map(|(id, _)| id.clone()).collect();
            ids.sort();
            all_ids.extend(ids.clone());
            for r in &item.apply {
                subjects.extend(hy_views::revisions::subjects_of(r["address"].as_str().unwrap_or_default(), &r["options"]));
            }
            by_changeset.insert(
                item.cs["csid"].as_str().unwrap().to_string(),
                json!({"outcome": item.outcome, "ids": ids, "records": item.records, "view": item.cs["view"],
                       "view_key": item.cs["view_key"], "snapshot": item.cs["store_revision"]}),
            );
            per_cs.push((ids, item));
        }
        all_ids.sort();
        let body = json!({"cid": first, "via": "publish", "base": {"generation": request.head["gen"]},
                          "store": {"ids": all_ids, "subjects": subjects, "by_changeset": by_changeset}});
        hy_views::generations::write_manifest(&folder, body.as_object().unwrap())?;
        let sha = hy_views::generations::manifest_file_sha256(&folder).unwrap();
        let csids: Vec<Value> = request.accepted.iter().map(|d| d.cs["csid"].clone()).collect();
        let changesets: Vec<Value> =
            request.accepted.iter().map(|d| json!({"csid": d.cs["csid"], "view": d.cs["view"], "view_key": d.cs["view_key"]})).collect();
        let line = json!({"gen": generation, "cid": first, "reason": "commit", "via": "publish", "csids": csids,
                          "changesets": changesets, "gpr": gpr.display().to_string(), "manifestSha256": sha});
        let line = hy_views::gens::append_current(settings, lineage_id, line.as_object().unwrap(), false)?;
        if self.mode == "append_only" {
            return Err(PublishError::Other(hy_views::Error::Core(hy_core::Error::FaultInjected("after_append".into()))));
        }
        for (ids, item) in &per_cs {
            let record = json!({"outcome": item.outcome, "generation": generation, "gpr": gpr.display().to_string(), "manifestSha256": sha,
                                "record_outcomes": item.records, "seq": line["seq"], "base_generation": request.head["gen"], "build_ms": 0,
                                "unverified": item.unverified, "converged": item.converged, "in_master": item.in_master, "spot_check": {}});
            hy_views::queue::write_done(settings, lineage_id, item.cs["csid"].as_str().unwrap(), record.as_object().unwrap())?;
            settles.push(Settle {
                cs: item.cs.clone(),
                generation: Some(generation),
                ids: ids.clone(),
                subjects: Some(subjects.iter().cloned().collect()),
            });
        }
        Ok(Built {
            generation: Some(generation),
            csids: request.accepted.iter().map(|d| d.cs["csid"].as_str().unwrap().to_string()).collect(),
            manifest_sha256: Some(sha),
            warm: None,
        })
    }
}
