//! The engine-bound half of a publish (`views._publish_candidate`, `views._verify_candidate`): fork the head, replay the accepted
//! changesets, save, write the manifest, verify, seal, append the `CURRENT.log` line (the commit point) and write the results.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use hy_core::fault::fault;
use hy_query::session::{EngineError, OpenOptions};
use hy_views::classify::WILDCARD;
use hy_views::error::{Error, PublishFailure, Result};
use hy_views::generations::{manifest_file_sha256, reserve_generation, write_manifest};
use hy_views::layout::{Settings, generation_dir, root_path};
use hy_views::publish::{Built, CandidateRequest, PublishError, Settle, Warm};
use hy_views::queue::write_done;
use hy_views::records::truthy;
use hy_views::revisions::subjects_of;
use hy_views::store::{Target, digest_of, directory};
use serde_json::{Map, Value, json};

use crate::copies::{self, ApplyError, check_fork, engine_err, fork_project, open_program, random_hex, rows_of};
use crate::link::Link;
use crate::proof::{self, store_err};

fn point(name: &str) -> Result<()> {
    fault(&format!("publish.{name}"))?;
    Ok(())
}

fn text(value: &Value) -> Value {
    if value.is_null() { json!(hy_views::classify::ABSENT) } else { value.clone() }
}

fn s_of<'a>(map: &'a Map<String, Value>, key: &str) -> &'a str {
    map.get(key).and_then(Value::as_str).unwrap_or_default()
}

fn failure(code: &str, message: impl Into<String>) -> PublishFailure {
    PublishFailure::new(code, message, true)
}

/// A clone's `busy` refusal is retried: a fork copies the saved state and changes nothing, and the destination is this
/// publish's own scratch folder.
fn verification_clone(
    settings: &Settings,
    job: &Link,
    candidate_gpr: &str,
    clone_folder: &Path,
    purposes: bool,
) -> std::result::Result<Value, EngineError> {
    let mut delay = 0.25_f64;
    let mut attempt = 1;
    loop {
        match fork_project(job, settings, candidate_gpr, clone_folder, purposes.then_some("fork")) {
            Ok(forked) => return Ok(forked),
            Err(error) if error.code == "busy" && attempt < 4 => {
                let _ = std::fs::remove_dir_all(clone_folder);
                let retry = error.details.get("retryAfterMs").and_then(Value::as_f64).unwrap_or(0.0) / 1000.0;
                let wait = if retry > 0.0 { retry } else { delay };
                std::thread::sleep(Duration::from_secs_f64(wait.clamp(0.05, 2.0)));
                delay = (delay * 2.0).min(2.0);
                attempt += 1;
            }
            Err(error) => return Err(error),
        }
    }
}

fn effects(record: &Value) -> impl Iterator<Item = &Value> {
    record.get("effects").and_then(Value::as_array).into_iter().flatten()
}

fn subject_of(effect: &Value) -> &str {
    effect.get("subject").and_then(Value::as_str).unwrap_or_default()
}

fn field_of(effect: &Value) -> &str {
    effect.get("field").and_then(Value::as_str).unwrap_or_default()
}

struct Verify<'a> {
    settings: &'a Settings,
    engine: &'a Link,
    job: &'a Link,
    target: &'a Target,
    candidate_gpr: &'a str,
    clone_folder: &'a Path,
    source_gpr: &'a str,
    applied: &'a [Value],
    purposes: bool,
}

/// 4.10 step 4: K2 and K3 on the candidate's files and on a disposable clone (the candidate itself is never opened again).
fn verify_candidate(v: &Verify<'_>) -> std::result::Result<Value, PublishError> {
    let report = copies::scan(v.candidate_gpr)?;
    if report["ok"] != true {
        return Err(failure("candidate_failed", "the candidate has a database version without a valid header")
            .with("report", report)
            .into());
    }
    if let Some(parent) = v.clone_folder.parent() {
        std::fs::create_dir_all(parent).map_err(Error::from)?;
    }
    let clone = verification_clone(v.settings, v.job, v.candidate_gpr, v.clone_folder, v.purposes).map_err(engine_err)?;
    let clone_gpr = clone["gpr"].as_str().unwrap_or_default().to_string();
    let answer = verify_on_clone(v, &clone_gpr);
    let wanted = hy_views::workcopy::norm(&clone_gpr);
    let rows: Vec<_> = rows_of(v.engine).into_iter().filter(|row| hy_views::workcopy::norm(&row.gpr) == wanted).collect();
    let _ = proof::release(v.engine, &rows);
    let _ = v.engine.ask("close_project", &[("project", clone.get("project").cloned().unwrap_or(Value::Null)), ("discard", json!(true))]);
    answer
}

fn verify_on_clone(v: &Verify<'_>, clone_gpr: &str) -> std::result::Result<Value, PublishError> {
    let default = OpenOptions::default();
    let parent = open_program(v.engine, v.source_gpr, v.target, &default)?;
    let read_only = open_program(v.engine, clone_gpr, v.target, &OpenOptions { refresh: true, ..OpenOptions::default() })?;
    if (&read_only.functions, &read_only.analyzed) != (&parent.functions, &parent.analyzed) {
        return Err(failure("candidate_failed", "the candidate's function count or analysed flag differs from its parent's").into());
    }
    let mut last: Vec<((String, String), Value)> = Vec::new();
    for effect in v.applied.iter().flat_map(effects) {
        if subject_of(effect) == WILDCARD {
            continue;
        }
        let pair = (subject_of(effect).to_string(), field_of(effect).to_string());
        let after = effect.get("after").cloned().unwrap_or(Value::Null);
        match last.iter_mut().find(|(known, _)| *known == pair) {
            Some(slot) => slot.1 = after,
            None => last.push((pair, after)),
        }
    }
    // The probe, the sampled decompiles and the parent's listing are independent reads: they are asked at once, and decided below
    // in the order a one-at-a-time check takes them (the first refusal in that order is the one reported).
    let pairs: Vec<(String, String)> = last.iter().map(|(pair, _)| pair.clone()).collect();
    let sampled = proof::sample(v.applied);
    let (probed, decompiled, listing) = std::thread::scope(|scope| {
        let probed = (!pairs.is_empty()).then(|| scope.spawn(|| copies::probe(v.settings, v.engine, &read_only.key, &pairs, 60)));
        let listing = scope.spawn(|| copies::listing(v.settings, v.engine, &parent.key));
        let decompiled = proof::decompile_each(v.engine, &read_only.key, &sampled);
        let panicked = || Error::Runtime("a verification thread panicked".into());
        let probed = probed.map(|h| h.join().unwrap_or_else(|_| Err(panicked())));
        (probed, decompiled, listing.join().unwrap_or_else(|_| Err(panicked())))
    });
    if let Some(probed) = probed {
        let live = probed?;
        // A pair the probe could not read (null) is not a mismatch: null means "could not probe", never "holds a wrong value".
        let wrong: Vec<Value> = last
            .iter()
            .filter_map(|(pair, after)| {
                let found = live.get(pair).filter(|f| !f.is_null())?;
                (*found != text(after)).then(|| json!({"subject": pair.0, "field": pair.1, "expected": after, "found": found}))
            })
            .collect();
        if !wrong.is_empty() {
            let message = format!("{} applied effect(s) are not what the candidate holds", wrong.len());
            return Err(failure("candidate_failed", message).with("mismatches", json!(wrong.iter().take(20).collect::<Vec<_>>())).into());
        }
    }
    let mut names: BTreeMap<String, String> = BTreeMap::new();
    for effect in v.applied.iter().flat_map(effects) {
        if field_of(effect) == "name"
            && let (Some(address), Some(after)) =
                (subject_of(effect).strip_prefix("address:"), effect.get("after").and_then(Value::as_str).filter(|a| !a.is_empty()))
        {
            names.insert(address.to_string(), after.to_string());
        }
    }
    for (address, decompiled) in sampled.into_iter().zip(decompiled) {
        let decompiled = match decompiled {
            Ok(decompiled) => decompiled,
            Err(Error::View(error)) => return Err(failure("candidate_failed", error.message).with("address", json!(address)).into()),
            Err(error) => return Err(error.into()),
        };
        if let Some(name) = names.get(&address)
            && !decompiled.contains(name.as_str())
        {
            let message = format!("the decompile of {address} does not carry the current name {name}");
            return Err(failure("candidate_failed", message).with("address", json!(address)).into());
        }
    }
    let touched: BTreeSet<String> = proof::touched(v.applied).into_values().flatten().collect();
    let listing = listing?;
    // A caller of a function the changeset renamed prints the new name: that difference is explained by the records and passes;
    // any other difference fails the candidate.
    let spot = proof::spot_check(v.engine, &parent.key, &read_only.key, v.applied, &listing, &touched)?;
    let mut shown = spot.as_object().cloned().unwrap_or_default();
    let diverged = shown.remove("diverged").unwrap_or(Value::Null);
    if let Some(address) = diverged.as_str() {
        let message = format!(
            "untouched function {address} decompiles differently in the candidate, and the changeset's renames do not explain the difference"
        );
        return Err(failure("candidate_failed", message).with("address", diverged.clone()).with("spot_check", Value::Object(shown)).into());
    }
    let writable = OpenOptions { writable: true, upgrade: false, refresh: true, ..OpenOptions::default() };
    let opened = match open_program(v.job, clone_gpr, v.target, &writable) {
        Ok(opened) => opened,
        Err(Error::Engine(error)) if !matches!(error.code.as_str(), "closed" | "busy") => {
            let message = format!("the candidate's clone does not open writable: {error}");
            return Err(failure("candidate_failed", message).with("engine_error", json!(error.code)).into());
        }
        Err(error) => return Err(error.into()),
    };
    v.job.ask("close_project", &[("project", opened.project), ("discard", json!(true))]).map_err(engine_err)?;
    v.job.reset();
    copies::forget(v.job);
    Ok(Value::Object(shown))
}

/// `views._append_line`: under the `append_torn` fault only the first bytes of the line reach the disk.
fn append_line(settings: &Settings, lineage_id: &str, line: &Map<String, Value>) -> Result<Value> {
    if let Some(torn) = fault("publish.append_torn")? {
        let store_settings = Value::Object(settings.clone());
        let log = hy_store::lineage::current_log(&store_settings, lineage_id).map_err(store_err)?;
        let _guard = hy_core::lock::lock(&log.lock_path, log.lock_timeout_s, "log CURRENT.log")?;
        log.repair(true)?;
        let previous = log.last(true)?.unwrap_or(Value::Null);
        let mut full = Map::new();
        full.insert("seq".into(), json!(previous["seq"].as_i64().unwrap_or(0) + 1));
        full.extend(line.clone());
        full.insert("at".into(), json!(hy_views::layout::now_iso()));
        full.insert("prevHash".into(), json!(hy_views::gens::canonical_sha256(&previous)));
        let framed = hy_core::appendlog::frame(&Value::Object(full));
        hy_core::appendlog::raw_append(&log.path, &framed[..torn.min(framed.len())], false, false)?;
        hy_core::fault::die();
    }
    hy_views::gens::append_current(settings, lineage_id, line, false)
}

fn engine_refused(error: &hy_views::error::EngineFailure) -> PublishFailure {
    let command = if error.command.is_empty() { "a call" } else { error.command.as_str() };
    PublishFailure::new("engine_refused", format!("the engine refused {command}: {}", error.text), false)
        .with("engine_error", json!(error.code))
}

/// `views._publish_candidate`. A simulated kill raises through untouched: the next leader decides from the files.
pub fn publish_candidate(
    request: &CandidateRequest<'_>,
    engine: &Link,
    settles: &mut Vec<Settle>,
) -> std::result::Result<Built, PublishError> {
    let settings = request.settings;
    let first = s_of(&request.accepted[0].cs, "csid").to_string();
    let generation = reserve_generation(settings, request.lineage_id)?;
    let candidate_folder = generation_dir(settings, request.lineage_id, u64::try_from(generation).unwrap_or(0))?;
    let mut leader = request.target.clone();
    leader.insert(
        "key".into(),
        json!(format!("publish-{}", first.strip_prefix("c-").unwrap_or(&first).chars().take(10).collect::<String>())),
    );
    std::fs::create_dir_all(directory(settings, &leader)).map_err(Error::from)?;
    let job = Link::new(settings, "publish", &first, true);
    let mut clone_folder: Option<PathBuf> = None;
    let mut culprit = first.clone();
    let result = build(request, engine, &job, generation, &candidate_folder, &leader, &first, &mut clone_folder, &mut culprit, settles);
    job.reset();
    copies::forget(&job);
    if let Some(folder) = &clone_folder {
        let _ = std::fs::remove_dir_all(folder);
    }
    result.map_err(|error| match error {
        PublishError::Other(Error::Engine(failure)) => engine_refused(&failure).into(),
        PublishError::Other(Error::View(failure)) => {
            let mut counted = PublishFailure::new(&failure.code, failure.message, false).with_csid(&culprit);
            counted.detail = failure.detail;
            counted.into()
        }
        other => other,
    })
}

#[allow(clippy::too_many_arguments)]
fn build(
    request: &CandidateRequest<'_>,
    engine: &Link,
    job: &Link,
    generation: i64,
    candidate_folder: &Path,
    leader: &Target,
    first: &str,
    clone_folder: &mut Option<PathBuf>,
    culprit: &mut String,
    settles: &mut Vec<Settle>,
) -> std::result::Result<Built, PublishError> {
    let (settings, lineage_id, head, target, accepted) =
        (request.settings, request.lineage_id, request.head, request.target, request.accepted);
    let head_gpr = s_of(head, "gpr").to_string();
    let head_gen = head.get("gen").and_then(Value::as_i64).unwrap_or(0);
    let cs_options = |item: &hy_views::publish::Decided| item.cs.get("options").cloned().unwrap_or_else(|| json!({}));
    let mut options = Map::new();
    options.insert("backup".into(), cs_options(&accepted[0]).get("backup").cloned().unwrap_or(json!("auto")));
    options.insert("confirm_large".into(), json!(accepted.iter().any(|item| cs_options(item).get("confirm_large").is_some_and(truthy))));
    let master = engine.ask("open_project", &[("path", json!(head_gpr))]).map_err(engine_err)?;
    let revision =
        master.get("revision").filter(|r| truthy(r)).map_or_else(String::new, |r| r.as_str().map_or_else(|| r.to_string(), str::to_string));
    let made = proof::backup(settings, engine, lineage_id, &head_gpr, &revision, head_gen, &options)?;
    point("after_backup")?;
    if let Some(parent) = candidate_folder.parent() {
        std::fs::create_dir_all(parent).map_err(Error::from)?;
    }
    let capabilities = engine.capabilities();
    let purposes = capabilities.contains_key("forkPurposes");
    let forked = fork_project(job, settings, &head_gpr, candidate_folder, purposes.then_some("generation")).map_err(engine_err)?;
    let candidate_gpr = forked["gpr"].as_str().unwrap_or_default().to_string();
    // hydra.2/3 has no `purpose`: the sidecar is rewritten so a later engine takes the generation for neither a disposable fork
    // nor a sealed one. The candidate is writable on purpose until it is verified.
    hy_store::backups::rewrite_sidecar(
        candidate_folder,
        &[("disposable", json!(false)), ("purpose", json!("generation")), ("state", json!("candidate"))],
    )
    .map_err(store_err)?;
    check_fork(&candidate_gpr).map_err(|damaged| Error::value(damaged.message))?;
    let gate = capabilities
        .contains_key("upgradeGate")
        .then(|| Path::new(made["backup"]["folder"].as_str().unwrap_or_default()).join("backup.json").to_string_lossy().into_owned());
    let open = OpenOptions { writable: true, upgrade: true, refresh: true, unshared: true, backup: gate, ..OpenOptions::default() };
    let program = open_program(job, &candidate_gpr, target, &open)?;
    point("after_fork")?;
    let mut applied: Vec<Value> = Vec::new();
    for item in accepted {
        let csid = s_of(&item.cs, "csid").to_string();
        culprit.clone_from(&csid);
        point("mid_apply")?;
        let shown = candidate_folder.to_string_lossy().into_owned();
        match copies::apply(settings, job, &program.key, &item.apply, &Value::Null, request.timeout_s, Some(leader), true) {
            Ok(_) => {}
            Err(ApplyError::Mismatch { message, detail }) => {
                let refused = failure("candidate_failed", format!("the candidate refused a record: {message}"))
                    .with_csid(&csid)
                    .with("effect", detail)
                    .with("candidate", json!(shown));
                return Err(refused.into());
            }
            Err(ApplyError::Refused(error @ (Error::Runtime(_) | Error::Engine(_) | Error::Core(hy_core::Error::Value(_))))) => {
                let refused = failure("candidate_failed", format!("the engine refused the replay: {error}"))
                    .with_csid(&csid)
                    .with("candidate", json!(shown));
                return Err(refused.into());
            }
            Err(ApplyError::Refused(error)) => return Err(error.into()),
        }
        applied.extend_from_slice(&item.apply);
    }
    culprit.clear();
    culprit.push_str(first);
    let before_save = proof::file_state(candidate_folder);
    job.ask(
        "save",
        &[("program", json!(program.key)), ("comment", json!(format!("Hydralysis publish {first}"))), ("wait", json!(600_000))],
    )
    .map_err(engine_err)?;
    point("after_save")?;
    job.ask("close_project", &[("project", program.project.clone())]).map_err(engine_err)?;
    job.reset();
    copies::forget(job);
    proof::force_files(candidate_folder, &before_save);
    point("after_force")?;
    // The manifest: the ids the generation applied, per changeset, so an acknowledged publish is resolved by reading it.
    let mut settled_all: Vec<String> = Vec::new();
    let mut by_changeset = Map::new();
    let mut ids_of: Vec<Vec<String>> = Vec::new();
    for item in accepted {
        let mut ids: Vec<String> =
            item.records.iter().filter(|(_, kind)| kind.as_str() != Some("conflict")).map(|(id, _)| id.clone()).collect();
        ids.sort();
        settled_all.extend_from_slice(&ids);
        by_changeset.insert(
            s_of(&item.cs, "csid").to_string(),
            json!({"outcome": item.outcome, "ids": ids, "records": item.records, "view": item.cs.get("view"), "view_key": item.cs.get("view_key"), "snapshot": item.cs.get("store_revision")}),
        );
        ids_of.push(ids);
    }
    let merged: BTreeSet<&str> =
        applied.iter().filter_map(|r| r.get("merged_from")?.get("id")?.as_str()).filter(|i| !i.is_empty()).collect();
    let mut subjects: BTreeSet<String> = BTreeSet::new();
    for record in &applied {
        subjects.extend(subjects_of(record["address"].as_str().unwrap_or_default(), &record["options"]));
    }
    let subjects: Vec<String> = subjects.into_iter().collect();
    let bundle: Vec<Value> = applied
        .iter()
        .map(|r| json!({"id": r.get("id"), "address": r.get("address"), "options": r.get("options"), "effects": r.get("effects")}))
        .collect();
    let bundle_sha = hy_views::gens::canonical_sha256(&Value::Array(bundle));
    let hello = engine.hello().map_err(engine_err)?;
    let mut engine_row = Map::new();
    for key in ["hydraVersion", "ghidraVersion"] {
        if let Some(value) = hello.get(key).filter(|v| truthy(v)) {
            engine_row.insert(key.into(), value.clone());
        }
    }
    settled_all.sort();
    let ids_sha = digest_of(&settled_all);
    let mut applied_ids: Vec<&str> = applied.iter().filter_map(|r| r["id"].as_str()).collect();
    applied_ids.sort_unstable();
    let revision_field = accepted[0].cs.get("store_revision").cloned().unwrap_or(Value::Null);
    let csids: Vec<String> = accepted.iter().map(|item| s_of(&item.cs, "csid").to_string()).collect();
    let db_versions = hello
        .get("dbVersions")
        .filter(|v| truthy(v))
        .or_else(|| hello.get("analysisIdentity").and_then(|a| a.get("dbVersions")))
        .cloned()
        .unwrap_or(Value::Null);
    let body = json!({
        "cid": first, "via": "publish", "changesets": csids,
        "base": {"generation": head_gen, "revision": master.get("revision")},
        "engine": engine_row, "dbVersions": db_versions,
        "backups": [made["backup"]["manifestSha256"]],
        "store": {"view": accepted[0].cs.get("view"), "revision": revision_field, "snapshot": revision_field, "ids": settled_all,
                  "applied": applied_ids, "skipped": [], "ids_sha256": ids_sha, "bundle_sha256": bundle_sha, "by_changeset": by_changeset,
                  "subjects": subjects, "merged_from_ids": merged},
        "hydralysis_commit": {"cid": first, "lineage": lineage_id, "base_generation": head_gen, "ids_sha256": ids_sha, "bundle_sha256": bundle_sha},
    });
    let Value::Object(body) = body else { unreachable!("a JSON object literal") };
    write_manifest(candidate_folder, &body)?;
    let manifest_sha = manifest_file_sha256(candidate_folder).unwrap_or_default();
    point("after_manifest")?;
    let scratch =
        settings.get("tmp_dir").and_then(Value::as_str).filter(|t| !t.is_empty()).map_or_else(|| root_path(settings), PathBuf::from);
    let folder = scratch.join("publish-verify").join(format!("{first}-{}", random_hex(3)));
    *clone_folder = Some(folder.clone());
    let verify = Verify {
        settings,
        engine,
        job,
        target,
        candidate_gpr: &candidate_gpr,
        clone_folder: &folder,
        source_gpr: &head_gpr,
        applied: &applied,
        purposes,
    };
    let spot = match verify_candidate(&verify) {
        Ok(spot) => spot,
        Err(PublishError::Failure(mut error)) => {
            if error.csid.is_none() {
                error.csid = Some(first.to_string());
            }
            error.detail.entry("candidate").or_insert_with(|| json!(candidate_folder.to_string_lossy()));
            return Err(PublishError::Failure(error));
        }
        Err(other) => return Err(other),
    };
    point("after_verify")?;
    // Sealed before it can be head: from here every writable path on the candidate is refused.
    if capabilities.contains_key("sealProject") {
        engine.ask("seal_project", &[("project", json!(candidate_gpr))]).map_err(engine_err)?;
    }
    hy_store::backups::seal(candidate_folder, &manifest_sha).map_err(store_err)?;
    point("after_seal")?;
    // Commit point: one CURRENT.log line that names the changesets, then the results.
    point("before_append")?;
    let changesets: Vec<Value> = accepted
        .iter()
        .map(|item| json!({"csid": item.cs.get("csid"), "view": item.cs.get("view"), "view_key": item.cs.get("view_key")}))
        .collect();
    let line = json!({"gen": generation, "cid": first, "reason": "commit", "via": "publish", "csids": csids, "changesets": changesets,
                      "gpr": candidate_gpr, "manifestSha256": manifest_sha, "engine": body["engine"]});
    let Value::Object(line) = line else { unreachable!("a JSON object literal") };
    let appended = append_line(settings, lineage_id, &line)?;
    point("after_append")?;
    let build_ms = i64::try_from(request.started.elapsed().as_millis()).unwrap_or(i64::MAX);
    for item in accepted {
        let done = json!({"outcome": item.outcome, "generation": generation, "gpr": candidate_gpr, "manifestSha256": manifest_sha,
                          "record_outcomes": item.records, "seq": appended.get("seq"), "base_generation": head_gen, "build_ms": build_ms,
                          "unverified": item.unverified, "converged": item.converged, "in_master": item.in_master, "spot_check": spot,
                          "conflicts": item.conflicts});
        let Value::Object(done) = done else { unreachable!("a JSON object literal") };
        write_done(settings, lineage_id, s_of(&item.cs, "csid"), &done)?;
        point("after_done")?;
    }
    for (item, ids) in accepted.iter().zip(ids_of) {
        settles.push(Settle { cs: item.cs.clone(), generation: Some(generation), ids, subjects: Some(subjects.clone()) });
    }
    // The shared base of this generation is warmed by the leader after the settles (`Host::warm_base`), while it still holds the
    // engine: the publishers have their answer and a final view first, and a reader that needs the base meanwhile waits for this
    // one build (its lease).
    let warm = Warm { target: target.clone(), gpr: candidate_gpr, generation };
    Ok(Built { generation: Some(generation), csids, manifest_sha256: Some(manifest_sha), warm: Some(warm) })
}
