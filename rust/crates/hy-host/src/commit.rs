//! `commits.run_commit` and its dry run: generation N from the pending records of a view, on the native path.
//!
//! The order of the steps, what each writes to the intent log, and which errors abort and which leave recovery to roll forward
//! are `commits._commit`'s. A simulated kill raises through untouched, as `durable.FaultInjected` does there.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use hy_core::fault::{die, fault};
use hy_query::session::{OpenOptions, Row};
use hy_store::backups;
use hy_views::classify::WILDCARD;
use hy_views::commits::{
    CONFIRMATION, CommitError, Intent, SNAPSHOT_BUDGET_S, SPOT_CHECK, STEPS, VERIFY_PARALLEL, drift_pairs, drift_verdicts,
    later_dependents, new_cid, next_attempt, select, validate,
};
use hy_views::error::{Error, Result};
use hy_views::generations::{manifest_file_sha256, next_generation, tampered, verify_manifest, write_manifest};
use hy_views::gens::{self, canonical_sha256};
use hy_views::layout::{Settings, generation_dir, lineage_dir, root_path};
use hy_views::lifecycle::{commit_lock_path, heal, recover};
use hy_views::locks::LaneLock;
use hy_views::records::truthy;
use hy_views::settle::{finalize_commit, view_lock};
use hy_views::store::{Store, Target, digest_of, load_store, pending_of, state_of};
use hy_views::workcopy::norm;
use serde_json::{Map, Value, json};

use crate::copies::{self, ApplyError, GONE, check_fork, engine_err, fork_project, open_program, random_hex, rows_of};
use crate::host::NativeHost;
use crate::link::Link;
use crate::proof::{self, store_err};
use crate::targets;

fn point(name: &str) -> Result<()> {
    fault(&format!("commit.{name}"))?;
    Ok(())
}

fn object(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(map) => map,
        _ => Map::new(),
    }
}

fn id_of(record: &Value) -> &str {
    record.get("id").and_then(Value::as_str).unwrap_or_default()
}

fn ids_of(records: &[Value]) -> Vec<String> {
    records.iter().map(|r| id_of(r).to_string()).collect()
}

fn sorted_digest(ids: &[String]) -> String {
    let mut sorted = ids.to_vec();
    sorted.sort();
    digest_of(&sorted)
}

fn flag(options: &Map<String, Value>, name: &str) -> bool {
    options.get(name).is_some_and(truthy)
}

fn view_of(selected: &Target) -> Value {
    selected.get("view").cloned().unwrap_or(json!("shared"))
}

/// The facts `preconditions` found.
struct Facts {
    store: Store,
    lineage_id: Option<String>,
    head: Map<String, Value>,
    chosen: Vec<Value>,
    added: Vec<String>,
}

impl Facts {
    fn head_gpr(&self) -> &str {
        self.head.get("gpr").and_then(Value::as_str).unwrap_or_default()
    }

    fn head_gen(&self) -> i64 {
        self.head.get("gen").and_then(Value::as_i64).unwrap_or(0)
    }
}

fn head_for(settings: &Settings, selected: &Target) -> Result<(Option<String>, Map<String, Value>)> {
    let Some(id) = selected.get("lineage").filter(|l| truthy(l)).and_then(|l| l.get("id")).and_then(Value::as_str) else {
        return Ok((
            None,
            object(json!({"gen": 0, "gpr": selected.get("gpr"), "seq": 0, "cid": null, "torn_tail": null, "corrupt": null})),
        ));
    };
    let top = gens::head(settings, id)?;
    if let Some(corrupt) = top.get("corrupt").filter(|c| truthy(c)) {
        let offset = corrupt.get("offset").map_or_else(|| "None".to_string(), Value::to_string);
        let message = format!(
            "CURRENT.log has a damaged line in the middle (offset {offset}); reads use the last good line and commits are refused until the owner repairs it"
        );
        return Err(CommitError::new("lineage_corrupt", message).with("corrupt", corrupt.clone()).into());
    }
    Ok((Some(id.to_string()), top))
}

/// What `query._commit` refuses before a worker is started: `commits._preconditions`.
pub(crate) fn check_preconditions(settings: &Settings, selected: &Target, options: &Map<String, Value>) -> Result<()> {
    preconditions(settings, selected, options).map(|_| ())
}

/// `commits._plan_confirmation(options, None)`: with no engine asked the format is unknown, and unknown needs the confirmation.
pub(crate) fn require_confirmation(options: &Map<String, Value>) -> Result<()> {
    if flag(options, "confirm_one_way_upgrade") {
        return Ok(());
    }
    Err(CommitError::new("confirmation_required", CONFIRMATION).with("confirm", json!("confirm_one_way_upgrade")).into())
}

fn preconditions(settings: &Settings, selected: &Target, options: &Map<String, Value>) -> Result<Facts> {
    let store = load_store(settings, selected)?;
    let (lineage_id, top) = head_for(settings, selected)?;
    if let Some(id) = &lineage_id {
        let bad = tampered(settings, id)?;
        if !bad.is_empty() {
            return Err(CommitError::new(
                "tampered",
                "a published generation no longer matches its manifest; commits are refused until the owner re-adopts",
            )
            .with("tampered", json!(bad))
            .into());
        }
    }
    let revision = store.get("revision").and_then(Value::as_i64).unwrap_or(0);
    let expected = options.get("expect_revision").and_then(Value::as_i64).unwrap_or(-1);
    if revision != expected {
        return Err(CommitError::new("revision_changed", format!("the store is at revision {revision}, not {expected}"))
            .with("current_revision", json!(revision))
            .into());
    }
    let binding = store.get("base").filter(|b| truthy(b)).cloned().unwrap_or_else(|| json!({}));
    let base = binding.get("generation").and_then(Value::as_i64).unwrap_or(0);
    let head = top.get("gen").and_then(Value::as_i64).unwrap_or(0);
    if lineage_id.is_some() && base != head {
        return Err(CommitError::new(
            "master_drifted",
            format!("this view is based on generation {base} and the head is generation {head}; rebase it first"),
        )
        .with("base", binding)
        .with("head", json!(head))
        .into());
    }
    let (chosen, added) = select(&store, options.get("only"), flag(options, "include_dependencies"))?;
    if chosen.is_empty() {
        return Err(CommitError::new("nothing_to_commit", "no pending record to commit").into());
    }
    let unknown: Vec<String> =
        chosen.iter().filter(|r| r.get("before_unknown").is_some_and(truthy)).map(|r| id_of(r).to_string()).collect();
    if !unknown.is_empty() && !flag(options, "allow_unverified_before") {
        let message = format!(
            "{} record(s) predate the subject record and cannot be drift-checked; pass allow_unverified_before:true to commit them",
            unknown.len()
        );
        return Err(CommitError::new("before_unknown", message).with("ids", json!(unknown)).into());
    }
    Ok(Facts { store, lineage_id, head: top, chosen, added })
}

fn drift(settings: &Settings, engine: &Link, program: &str, records: &[Value]) -> Result<Vec<Value>> {
    let pairs = drift_pairs(records);
    let live = if pairs.is_empty() { Default::default() } else { copies::probe(settings, engine, program, &pairs, 60)? };
    Ok(drift_verdicts(records, &live))
}

fn seq_of(records: &[Value], ident: &str) -> i64 {
    records.iter().find(|r| id_of(r) == ident).and_then(|r| r.get("seq")).and_then(Value::as_i64).unwrap_or(0)
}

/// `commits.plan`: preconditions, closure and the drift pre-pass against a read-only probe; no side effects at all.
fn plan(settings: &Settings, selected: &Target, options: &Map<String, Value>, engine: &Link) -> Result<Value> {
    let facts = preconditions(settings, selected, options)?;
    let chosen = &facts.chosen;
    let program = open_program(engine, facts.head_gpr(), selected, &OpenOptions::default())?;
    let drifted = drift(settings, engine, &program.key, chosen)?;
    let skipping = options.get("on_drift").and_then(Value::as_str) == Some("skip");
    let dropped: BTreeSet<String> = if skipping {
        let ids: BTreeSet<String> = drifted.iter().map(|d| id_of(d).to_string()).collect();
        later_dependents(chosen, &ids)
    } else {
        BTreeSet::new()
    };
    let committing: Vec<&str> = chosen.iter().map(id_of).filter(|id| !dropped.contains(*id)).collect();
    let mut ordered: Vec<&String> = dropped.iter().collect();
    ordered.sort_by_key(|ident| seq_of(chosen, ident));
    let skipped: Vec<Value> = ordered
        .iter()
        .map(|ident| {
            let reason = drifted
                .iter()
                .find(|d| id_of(d) == ident.as_str())
                .and_then(|d| d.get("reason"))
                .cloned()
                .unwrap_or(json!("depends_on_drifted"));
            json!({"id": ident, "reason": reason})
        })
        .collect();
    let chosen_ids: BTreeSet<&str> = chosen.iter().map(id_of).collect();
    let outside: Vec<Value> = pending_of(&facts.store).into_iter().filter(|r| !chosen_ids.contains(id_of(r))).collect();
    let sampled: BTreeSet<String> = proof::sample(chosen).into_iter().collect();
    let excluded: Vec<String> = proof::excluded(&outside).intersection(&sampled).cloned().collect();
    let preview = backups::preview(&Value::Object(settings.clone()), facts.lineage_id.as_deref().unwrap_or("L-00000000"), facts.head_gpr())
        .map_err(store_err)?;
    Ok(json!({"dry_run": true, "ok": drifted.is_empty() || skipping, "ids": committing, "skipped": skipped, "drift": drifted,
              "closure_added": facts.added, "excluded_functions": excluded, "generation_from": facts.head_gen(), "backup_cost": preview,
              "confirmation": CONFIRMATION, "revision": facts.store.get("revision")}))
}

fn plan_confirmation(options: &Map<String, Value>, engine: &Link, source_gpr: &str) -> Result<()> {
    if flag(options, "confirm_one_way_upgrade") {
        return Ok(());
    }
    // `open_project.format.upgradeRequired` is unknown on hydra.2/3, and unknown needs the confirmation.
    let mut info = None;
    if engine.capabilities().contains_key("format") {
        info = engine
            .ask("open_project", &[("path", json!(source_gpr))])
            .ok()
            .and_then(|opened| opened.get("format").cloned())
            .filter(Value::is_object);
    }
    if info.as_ref().and_then(|i| i.get("upgradeRequired")) == Some(&Value::Bool(false)) {
        return Ok(());
    }
    let mut refusal = CommitError::new("confirmation_required", CONFIRMATION).with("confirm", json!("confirm_one_way_upgrade"));
    if let Some(info) = info {
        refusal = refusal.with("format", info);
    }
    Err(refusal.into())
}

/// `commits.already_committed`: a resubmission of a published cid is answered, not repeated.
fn already_committed(settings: &Settings, selected: &Target, lineage_id: &str, cid: &str) -> Result<Option<Value>> {
    let history = gens::history(settings, lineage_id)?;
    let Some(row) = history
        .iter()
        .rev()
        .find(|r| r.get("cid").and_then(Value::as_str) == Some(cid) && r.get("reason").and_then(Value::as_str) == Some("commit"))
    else {
        return Ok(None);
    };
    let store = load_store(settings, selected)?;
    let entry = ["commits", "archived"]
        .iter()
        .flat_map(|key| store.get(*key).and_then(Value::as_array).into_iter().flatten())
        .find(|item| item.get("cid").and_then(Value::as_str) == Some(cid));
    Ok(Some(json!({"ok": true, "reused": true, "cid": cid, "generation": row.get("gen"), "committed": entry.is_some(),
                   "ids": entry.and_then(|e| e.get("ids")), "note": "this cid was already published; nothing was repeated"})))
}

/// `commits.run_commit`. Returns the report; a refusal or an abort is a `CommitError` (the intent log then ends in `ABORTED` and
/// nothing was published).
pub fn run_commit(
    host: &NativeHost,
    settings: &Settings,
    selected: &Target,
    options: &Value,
    timeout_s: i64,
    progress: Option<&dyn Fn(&str)>,
) -> Result<Value> {
    let options = validate(options)?;
    let engine = host.link();
    if flag(&options, "dry_run") {
        return plan(settings, selected, &options, engine);
    }
    if let Some(id) = selected.get("lineage").filter(|l| truthy(l)).and_then(|l| l.get("id")).and_then(Value::as_str) {
        // What an earlier commit left between its CURRENT.log line and its store write is settled first, and a resubmission of a
        // published cid is answered before the caller's stale revision is held against it.
        heal(settings, selected)?;
        if let Some(cid) = options.get("cid").and_then(Value::as_str).filter(|c| !c.is_empty())
            && let Some(prior) = already_committed(settings, selected, id, cid)?
        {
            return Ok(prior);
        }
    }
    let facts = preconditions(settings, selected, &options)?;
    plan_confirmation(&options, engine, facts.head_gpr())?;
    let mut with_origin = selected.clone();
    let origin = selected.get("origin_key").filter(|o| truthy(o)).or_else(|| selected.get("key")).cloned().unwrap_or(Value::Null);
    with_origin.insert("origin_key".into(), origin);
    let link = hy_store::lineage::ensure(&Value::Object(settings.clone()), &Value::Object(with_origin), Some(&targets::Registered))
        .map_err(store_err)?;
    let lineage_id = link.get("id").and_then(Value::as_str).unwrap_or_default().to_string();
    let cid = options.get("cid").and_then(Value::as_str).filter(|c| !c.is_empty()).map_or_else(new_cid, str::to_string);
    std::fs::create_dir_all(lineage_dir(settings, &lineage_id)?)?;
    let mut lock = LaneLock::new(commit_lock_path(settings, &lineage_id)?);
    if !lock.acquire() {
        return Err(CommitError::new("commit_busy", "another commit holds this lineage's commit lock; retry when it finishes")
            .with("retryAfterMs", json!(5000))
            .into());
    }
    // Every acquisition repairs a torn tail before any append, then settles what an earlier commit left half done.
    gens::current_log(settings, &lineage_id)?.repair(false)?;
    recover(settings, selected, &lineage_id)?;
    if let Some(already) = already_committed(settings, selected, &lineage_id, &cid)? {
        return Ok(already);
    }
    let facts = preconditions(settings, selected, &options)?;
    let run = Run { host, settings, selected, options: &options, engine, lineage_id: &lineage_id, cid: &cid, timeout_s, progress };
    let answer = run.commit(&facts);
    lock.release();
    answer
}

struct Run<'a> {
    host: &'a NativeHost,
    settings: &'a Settings,
    selected: &'a Target,
    options: &'a Map<String, Value>,
    engine: &'a Link,
    lineage_id: &'a str,
    cid: &'a str,
    timeout_s: i64,
    progress: Option<&'a dyn Fn(&str)>,
}

fn row_id(row: &Row) -> (String, String) {
    (norm(&row.gpr), row.key.clone())
}

fn held(engine: &Link) -> BTreeSet<(String, String)> {
    rows_of(engine).iter().map(row_id).collect()
}

/// `commits._left_open`: added to the error under way, or raised.
fn left_open(answer: Result<Value>, failed: Vec<Value>) -> Result<Value> {
    if failed.is_empty() {
        return answer;
    }
    match answer {
        Err(Error::View(mut view)) => {
            view.detail.entry("left_open").or_insert(json!(failed));
            Err(Error::View(view))
        }
        Ok(_) => {
            let message = format!("{} program(s) the commit opened could not be closed on the caller's connection", failed.len());
            Err(CommitError::new("release_failed", message).with("left_open", json!(failed)).into())
        }
        other => other,
    }
}

/// What the steps left for the error handling and the cleanup.
#[derive(Default)]
struct Scratch {
    candidate: Option<PathBuf>,
    clone: Option<PathBuf>,
    superseded: BTreeSet<String>,
    before: BTreeSet<(String, String)>,
}

impl Run<'_> {
    fn note(&self, step: &str) -> Result<()> {
        if let Some(report) = self.progress {
            report(step);
        }
        let flag_file = lineage_dir(self.settings, self.lineage_id)?.join("commits").join(format!("{}.abort", self.cid));
        if flag_file.exists() && STEPS[..10].contains(&step) {
            return Err(CommitError::new("aborted", "commit_abort was requested").with("cid", json!(self.cid)).into());
        }
        Ok(())
    }

    fn published(&self) -> bool {
        gens::history(self.settings, self.lineage_id).map_or(true, |rows| {
            rows.iter().any(|r| {
                r.get("cid").and_then(Value::as_str) == Some(self.cid) && r.get("reason").and_then(Value::as_str) == Some("commit")
            })
        })
    }

    /// The line is written and the store write failed: the intent log stays at `PUBLISHED` so recovery rolls forward.
    fn finalize_pending(&self, kind: &str, message: &str) -> Error {
        CommitError::new("finalize_pending", format!("the generation of {} is published; finalizing the store failed ({kind}: {message}). The next use of this view completes it", self.cid))
            .with("cid", json!(self.cid))
            .with("lineage", json!(self.lineage_id))
            .into()
    }

    fn abort(&self, intent: &Intent, code: &str, message: &str, candidate: Option<&PathBuf>) {
        let line = json!({"code": code, "message": message.chars().take(500).collect::<String>(), "candidate": candidate.map(|c| c.to_string_lossy())});
        let _ = intent.write("ABORTED", object(line));
    }

    fn let_go(&self, scratch: &mut Scratch) -> Vec<Value> {
        let rows: Vec<Row> = rows_of(self.engine)
            .into_iter()
            .filter(|row| scratch.superseded.contains(&norm(&row.gpr)) || !scratch.before.contains(&row_id(row)))
            .collect();
        let unreleased = proof::release(self.engine, &rows);
        scratch.before.extend(held(self.engine));
        unreleased
    }

    fn commit(&self, facts: &Facts) -> Result<Value> {
        let attempt = next_attempt(self.settings, self.lineage_id, self.cid)?;
        let intent = Intent::new(self.settings, self.lineage_id, self.cid, attempt)?;
        let job = Link::new(self.settings, "commit", self.cid, true);
        let mut scratch = Scratch { before: held(self.engine), ..Scratch::default() };
        scratch.superseded.insert(norm(facts.head_gpr()));
        let answer = self.steps(facts, &intent, attempt, &job, &mut scratch);
        let answer = match answer {
            Err(Error::Core(hy_core::Error::FaultInjected(message))) => Err(Error::Core(hy_core::Error::FaultInjected(message))),
            Err(Error::View(view)) => {
                if self.published() {
                    if view.code == "finalize_pending" {
                        Err(Error::View(view))
                    } else {
                        Err(self.finalize_pending(&view.code, &view.message))
                    }
                } else {
                    if view.code == "aborted" {
                        // The request is consumed: a resubmission of the same cid must not be aborted again at PREPARE.
                        if let Ok(folder) = lineage_dir(self.settings, self.lineage_id) {
                            let _ = std::fs::remove_file(folder.join("commits").join(format!("{}.abort", self.cid)));
                        }
                    }
                    self.abort(&intent, &view.code, &view.message, scratch.candidate.as_ref());
                    Err(Error::View(view))
                }
            }
            Err(Error::Engine(error)) => {
                let command = if error.command.is_empty() { "a call" } else { error.command.as_str() };
                let refusal = CommitError::new("engine_refused", format!("the engine refused {command}: {}", error.text))
                    .with("engine_error", json!(error.code));
                if self.published() {
                    Err(self.finalize_pending("engine_refused", &refusal.message))
                } else {
                    self.abort(&intent, "engine_refused", &refusal.message, scratch.candidate.as_ref());
                    Err(refusal.into())
                }
            }
            Err(other) => {
                let kind = crate::jobs::error_class(&other);
                if self.published() {
                    Err(self.finalize_pending(kind, &other.to_string()))
                } else {
                    self.abort(&intent, "failed", &format!("{kind}: {other}"), scratch.candidate.as_ref());
                    Err(other)
                }
            }
            ok => ok,
        };
        job.reset();
        copies::forget(&job);
        if let Some(clone) = &scratch.clone {
            let _ = std::fs::remove_dir_all(clone);
        }
        let leftover: Vec<Row> = rows_of(self.engine).into_iter().filter(|row| !scratch.before.contains(&row_id(row))).collect();
        let failed = proof::release(self.engine, &leftover);
        left_open(answer, failed)
    }

    #[allow(clippy::too_many_lines)]
    fn steps(&self, facts: &Facts, intent: &Intent, attempt: i64, job: &Link, scratch: &mut Scratch) -> Result<Value> {
        let (settings, selected, options, engine) = (self.settings, self.selected, self.options, self.engine);
        let started = Instant::now();
        let source_gpr = facts.head_gpr().to_string();
        let head_gen = facts.head_gen();
        // 1. PREPARE: the only moment edits are held up (the committing view's lock), bounded by snapshot_budget_s.
        self.note("PREPARE")?;
        let (chosen, added, up_to, reference, mut excluded_all) = {
            let _lock = view_lock(settings, selected, None)?;
            let store = load_store(settings, selected)?;
            let revision = store.get("revision").and_then(Value::as_i64).unwrap_or(0);
            let expected = options.get("expect_revision").and_then(Value::as_i64).unwrap_or(-1);
            if revision != expected {
                return Err(CommitError::new("revision_changed", format!("the store moved to revision {revision}"))
                    .with("current_revision", json!(revision))
                    .into());
            }
            let (chosen, added) = select(&store, options.get("only"), flag(options, "include_dependencies"))?;
            let ids = ids_of(&chosen);
            let ids_sha = sorted_digest(&ids);
            let sync = self.host.copies().sync(settings, selected, &store, self.timeout_s, None, true)?;
            let fork_gpr = sync.get("fork_gpr").and_then(Value::as_str).unwrap_or_default().to_string();
            if !fork_gpr.is_empty() {
                scratch.superseded.insert(norm(&fork_gpr));
            }
            let budget = options.get("snapshot_budget_s").and_then(Value::as_f64).unwrap_or(SNAPSHOT_BUDGET_S);
            let (reference, marker) = self.capture_reference(&fork_gpr, &chosen, &store, budget)?;
            let chosen_ids: BTreeSet<&str> = chosen.iter().map(id_of).collect();
            let outside: Vec<Value> = pending_of(&store).into_iter().filter(|r| !chosen_ids.contains(id_of(r))).collect();
            let excluded_all = proof::excluded(&outside);
            let reference_names: Vec<&String> = reference.keys().collect();
            // Written while the view lock is held: from this line on, a revert of a selected record is refused, so the records the
            // manifest will name are still in the store when FINALIZED reads them.
            intent.write(
                "PREPARE",
                object(json!({"upTo": revision, "ids": ids, "ids_sha256": ids_sha, "marker": marker, "reference_functions": reference_names, "excluded": excluded_all,
                              "view": view_of(selected), "expect_revision": expected, "from_generation": head_gen})),
            )?;
            (chosen, added, revision, reference, excluded_all)
        };
        point("after_prepare")?;
        if flag(options, "resume_verified")
            && let Some(reuse) = self.resumable(attempt, &chosen)?
        {
            // Opt-in: the verified candidate of the earlier attempt, re-hashed above, published without rebuilding.
            self.note("SEALED")?;
            if !reuse.folder.join("SEALED.json").is_file() {
                backups::seal(&reuse.folder, &reuse.manifest_sha).map_err(store_err)?;
            }
            intent.write("CANDIDATE_RESERVED", object(json!({"gen": reuse.generation, "resumed": true})))?;
            intent.write("SEALED", object(json!({"manifest_sha256": reuse.manifest_sha, "resumed": true})))?;
            self.note("PUBLISHED")?;
            let summary = reuse.manifest.get("engine").filter(|e| truthy(e)).cloned().unwrap_or_else(|| json!({}));
            let finalized = self.publish(reuse.generation, &reuse.gpr, &reuse.manifest_sha, &summary, intent)?;
            let store_facts = reuse.manifest.get("store").cloned().unwrap_or_else(|| json!({}));
            let unreleased = self.let_go(scratch);
            let skipped: Vec<Value> = store_facts
                .get("skipped")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .map(|id| json!({"id": id, "reason": "left_pending"}))
                .collect();
            let mut out = object(json!({"ok": true}));
            if !unreleased.is_empty() {
                out.insert("unreleased".into(), json!(unreleased));
            }
            out.extend(object(json!({"cid": self.cid, "attempt": attempt, "generation": reuse.generation, "gpr": reuse.gpr, "ids": store_facts.get("ids"),
                "skipped": skipped, "closure_added": added, "resumed": true, "manifestSha256": reuse.manifest_sha, "revision": finalized.get("revision"),
                "seconds": copies::seconds_since(started)})));
            return Ok(Value::Object(out));
        }
        // 2. BACKUP_DONE: a fresh, re-hashed backup of the current generation, per policy.
        self.note("BACKUP_DONE")?;
        let master = engine.ask("open_project", &[("path", json!(source_gpr))]).map_err(engine_err)?;
        let revision = master
            .get("revision")
            .filter(|r| truthy(r))
            .map_or_else(String::new, |r| r.as_str().map_or_else(|| r.to_string(), str::to_string));
        let made = proof::backup(settings, engine, self.lineage_id, &source_gpr, &revision, head_gen, options)?;
        intent.write("BACKUP_DONE", object(json!({"backup": made["backup"]["id"], "backup_manifest_sha256": made["backup"]["manifestSha256"], "backup_folder": made["backup"]["folder"]})))?;
        point("after_backup")?;
        // 3. CANDIDATE_RESERVED: the number is reserved in the log before the folder exists.
        self.note("CANDIDATE_RESERVED")?;
        let generation = next_generation(settings, self.lineage_id)?;
        intent.write("CANDIDATE_RESERVED", object(json!({"gen": generation})))?;
        point("after_reserve")?;
        // 4. Fork the current generation into the candidate folder and open it writable, owned by this job alone.
        self.note("FORKED")?;
        let candidate_folder = generation_dir(settings, self.lineage_id, u64::try_from(generation).unwrap_or(0))?;
        scratch.candidate = Some(candidate_folder.clone());
        if let Some(parent) = candidate_folder.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let capabilities = engine.capabilities();
        let purposes = capabilities.contains_key(backups::ENGINE_BACKUP_CAPABILITY);
        let forked = fork_project(job, settings, &source_gpr, &candidate_folder, purposes.then_some("generation")).map_err(engine_err)?;
        let candidate_gpr = forked["gpr"].as_str().unwrap_or_default().to_string();
        // hydra.2/3 has no purpose: the sidecar is rewritten so a later engine takes the generation for neither a disposable fork nor
        // a sealed one. It happens before step 7 hashes the folder.
        backups::rewrite_sidecar(
            &candidate_folder,
            &[("disposable", json!(false)), ("purpose", json!("generation")), ("state", json!("candidate"))],
        )
        .map_err(store_err)?;
        check_fork(&candidate_gpr).map_err(|damaged| Error::value(damaged.message))?;
        let upgrade_required = master.get("format").and_then(|f| f.get("upgradeRequired")).cloned();
        let (program, gate_backup) =
            self.open_candidate(job, &candidate_gpr, &forked, &made, generation, upgrade_required.as_ref(), &capabilities)?;
        let mut line = object(json!({"gen": generation, "gpr": candidate_gpr}));
        if let Some(gate) = &gate_backup {
            line.insert("gate_backup".into(), gate["id"].clone());
            line.insert("gate_backup_manifest_sha256".into(), gate["manifestSha256"].clone());
        }
        intent.write("FORKED", line)?;
        point("after_fork")?;
        // 5. APPLIED: drift pre-pass (read-only), then one transaction with verify_before.
        self.note("APPLIED")?;
        let drifted = drift(settings, job, &program.key, &chosen)?;
        let mut skipped: Vec<Value> = Vec::new();
        let mut committing = chosen.clone();
        if !drifted.is_empty() {
            if options.get("on_drift").and_then(Value::as_str).unwrap_or("refuse") == "refuse" {
                let message = format!(
                    "{} record(s) no longer find the value they saw; nothing was published. Rebase, or commit with on_drift:skip",
                    drifted.len()
                );
                return Err(CommitError::new("drift", message).with("drift", json!(drifted)).into());
            }
            let ids: BTreeSet<String> = drifted.iter().map(|d| id_of(d).to_string()).collect();
            let dropped = later_dependents(&chosen, &ids);
            for record in chosen.iter().filter(|r| dropped.contains(id_of(r))) {
                let found = drifted.iter().find(|d| id_of(d) == id_of(record));
                let mut row = object(
                    json!({"id": id_of(record), "reason": found.and_then(|d| d.get("reason")).cloned().unwrap_or(json!("depends_on_drifted"))}),
                );
                if let Some(found) = found {
                    row.insert("subject".into(), found["subject"].clone());
                    row.insert("field".into(), found["field"].clone());
                }
                skipped.push(Value::Object(row));
            }
            committing.retain(|r| !dropped.contains(id_of(r)));
            if committing.is_empty() {
                return Err(CommitError::new("nothing_to_commit", "every selected record drifted or depends on one that did")
                    .with("drift", json!(drifted))
                    .into());
            }
            // What a skipped record touches stays pending, so the working copy differs from the candidate there by design.
            let left: Vec<Value> = chosen.iter().filter(|r| dropped.contains(id_of(r))).cloned().collect();
            excluded_all.extend(proof::excluded(&left));
        }
        point("mid_apply")?;
        match copies::apply(settings, job, &program.key, &committing, &Value::Null, self.timeout_s, Some(selected), true) {
            Ok(_) => {}
            Err(ApplyError::Mismatch { message, detail }) => {
                return Err(CommitError::new("verify_before", format!("the candidate refused a record: {message}"))
                    .with("effect", detail)
                    .into());
            }
            Err(ApplyError::Refused(error @ (Error::Runtime(_) | Error::Engine(_) | Error::Core(hy_core::Error::Value(_))))) => {
                return Err(
                    CommitError::new("apply_refused", format!("the engine refused the replay, so nothing was published: {error}")).into()
                );
            }
            Err(ApplyError::Refused(error)) => return Err(error),
        }
        let final_ids = ids_of(&committing);
        let ids_sha = sorted_digest(&final_ids);
        let before_save = proof::file_state(&candidate_folder);
        job.ask(
            "save",
            &[("program", json!(program.key)), ("comment", json!(format!("Hydralysis commit {}", self.cid))), ("wait", json!(600_000))],
        )
        .map_err(engine_err)?;
        intent.write("APPLIED", object(json!({"ids_sha256": ids_sha, "n": final_ids.len(), "skipped": skipped})))?;
        point("after_save")?;
        job.ask("close_project", &[("project", program.project.clone())]).map_err(engine_err)?;
        job.reset();
        copies::forget(job);
        // 6. FILES_FORCED
        self.note("FILES_FORCED")?;
        let forced = proof::force_files(&candidate_folder, &before_save);
        intent.write("FILES_FORCED", object(forced))?;
        point("after_force")?;
        // 7. MANIFEST, then VERIFIED on a disposable clone (the candidate itself is never opened again).
        self.note("MANIFEST")?;
        let bundle: Vec<Value> = committing
            .iter()
            .map(|r| json!({"id": r.get("id"), "address": r.get("address"), "options": r.get("options"), "effects": r.get("effects")}))
            .collect();
        let bundle_sha = canonical_sha256(&Value::Array(bundle));
        let hello = engine.hello().map_err(engine_err)?;
        let mut summary = Map::new();
        for key in ["hydraVersion", "ghidraVersion"] {
            if let Some(value) = hello.get(key).filter(|v| truthy(v)) {
                summary.insert(key.into(), value.clone());
            }
        }
        let summary = Value::Object(summary);
        let db_versions = hello
            .get("dbVersions")
            .filter(|v| truthy(v))
            .or_else(|| hello.get("analysisIdentity").and_then(|a| a.get("dbVersions")))
            .cloned()
            .unwrap_or(Value::Null);
        let mut manifests = vec![made["backup"]["manifestSha256"].clone()];
        if let Some(gate) = &gate_backup {
            manifests.push(gate["manifestSha256"].clone());
        }
        let skipped_ids: Vec<Value> = skipped.iter().map(|s| s["id"].clone()).collect();
        let body = object(json!({
            "cid": self.cid, "base": {"generation": head_gen, "revision": master.get("revision")}, "engine": summary, "dbVersions": db_versions, "backups": manifests,
            "store": {"view": view_of(selected), "revision": up_to, "snapshot": up_to, "ids": final_ids, "skipped": skipped_ids, "ids_sha256": ids_sha, "bundle_sha256": bundle_sha},
            "hydralysis_commit": {"cid": self.cid, "lineage": self.lineage_id, "base_generation": head_gen, "snapshot": up_to, "ids_sha256": ids_sha, "bundle_sha256": bundle_sha},
        }));
        let manifest = write_manifest(&candidate_folder, &body)?;
        let manifest_sha = manifest_file_sha256(&candidate_folder).unwrap_or_default();
        intent.write("MANIFEST", object(json!({"manifest_sha256": manifest_sha, "filesetSha256": manifest.get("filesetSha256")})))?;
        point("after_manifest")?;
        let scratch_root =
            settings.get("tmp_dir").and_then(Value::as_str).filter(|t| !t.is_empty()).map_or_else(|| root_path(settings), PathBuf::from);
        let clone_folder = scratch_root.join("commit-verify").join(format!("{}-{}", self.cid, random_hex(3)));
        scratch.clone = Some(clone_folder.clone());
        let spot =
            self.verify_candidate(job, &candidate_gpr, &clone_folder, &source_gpr, &committing, &reference, &excluded_all, purposes)?;
        intent.write("VERIFIED", object(json!({"manifest_sha256": manifest_sha})))?;
        point("after_verify")?;
        // 7b. SEALED: from here a writable open, save, analyze or owner script on the candidate is refused.
        self.note("SEALED")?;
        if capabilities.contains_key("sealProject") {
            engine.ask("seal_project", &[("project", json!(candidate_gpr))]).map_err(engine_err)?;
        }
        backups::seal(&candidate_folder, &manifest_sha).map_err(store_err)?;
        intent.write("SEALED", object(json!({"manifest_sha256": manifest_sha})))?;
        point("after_seal")?;
        self.note("PUBLISHED")?;
        let finalized = self.publish(generation, &candidate_gpr, &manifest_sha, &body["engine"], intent)?;
        let unreleased = self.let_go(scratch);
        let shown_excluded: Vec<&String> = reference.keys().filter(|address| excluded_all.contains(*address)).collect();
        let mut out = object(json!({"ok": true}));
        if !unreleased.is_empty() {
            out.insert("unreleased".into(), json!(unreleased));
        }
        out.extend(object(json!({"cid": self.cid, "attempt": attempt, "generation": generation, "gpr": candidate_gpr, "ids": final_ids, "skipped": skipped,
            "closure_added": added, "backup": made["backup"]["id"], "manifestSha256": manifest_sha, "excluded_functions": shown_excluded, "spot_check": spot,
            "revision": finalized.get("revision"), "stale_views": "other views of this target are behind the new generation; each must rebase before it edits",
            "seconds": copies::seconds_since(started)})));
        Ok(Value::Object(out))
    }

    /// `commits._capture_reference`: the decompile text of the sampled functions, from the working copy at `upTo`, and its marker.
    fn capture_reference(
        &self,
        fork_gpr: &str,
        chosen: &[Value],
        store: &Store,
        budget_s: f64,
    ) -> Result<(BTreeMap<String, String>, Value)> {
        let deadline = Instant::now() + Duration::from_secs_f64(budget_s.max(0.0));
        let refresh = OpenOptions { refresh: true, ..OpenOptions::default() };
        let reader = open_program(self.engine, fork_gpr, self.selected, &refresh)?;
        let marker = copies::marker(self.settings, self.engine, &reader.key)?.unwrap_or(Value::Null);
        let wanted = state_of(store);
        if marker != wanted {
            return Err(CommitError::new("working_copy_out_of_sync", "the working copy does not hold the store's state at the snapshot")
                .with("marker", marker)
                .with("wanted", wanted)
                .into());
        }
        let mut reference = BTreeMap::new();
        for (index, address) in proof::sample(chosen).into_iter().enumerate() {
            if Instant::now() > deadline && index > 0 {
                break; // the sample shrinks once the budget is spent
            }
            let text = proof::decompile(self.engine, &reader.key, &address)?;
            reference.insert(address, text);
        }
        Ok((reference, marker))
    }

    /// `commits._open_candidate`: the candidate writable, upgrading, owned by the job alone, past the engine's upgrade gate. A fork
    /// that copies the files has another revision than the generation that step 2 backed up, so when the format needs the one-way
    /// upgrade (or does not say), the candidate itself is backed up and named to the gate.
    #[allow(clippy::too_many_arguments)]
    fn open_candidate(
        &self,
        job: &Link,
        candidate_gpr: &str,
        forked: &Value,
        made: &Value,
        generation: i64,
        upgrade_required: Option<&Value>,
        capabilities: &BTreeMap<String, i64>,
    ) -> Result<(Row, Option<Value>)> {
        let open = OpenOptions { writable: true, upgrade: true, refresh: true, unshared: true, ..OpenOptions::default() };
        if !capabilities.contains_key("upgradeGate") {
            return Ok((open_program(job, candidate_gpr, self.selected, &open)?, None));
        }
        let mut backup_json = Path::new(made["backup"]["folder"].as_str().unwrap_or_default()).join("backup.json");
        let mut gate_backup = None;
        if upgrade_required != Some(&Value::Bool(false)) {
            if let Some(project) = forked.get("project").filter(|p| truthy(p)) {
                job.ask("close_project", &[("project", project.clone())]).map_err(engine_err)?;
            }
            let opened = self.engine.ask("open_project", &[("path", json!(candidate_gpr))]).map_err(engine_err)?;
            let revision = opened.get("revision").and_then(Value::as_str).unwrap_or_default().to_string();
            let confirm = flag(self.options, "confirm_large");
            let made = backups::make(
                &Value::Object(self.settings.clone()),
                self.engine,
                self.lineage_id,
                candidate_gpr,
                "pre-upgrade",
                &revision,
                generation,
                confirm,
                None,
            )
            .map_err(store_err);
            let failed = self.close_project(candidate_gpr)?;
            if !failed.is_empty() {
                let message = format!("{} program(s) the commit opened could not be closed on the caller's connection", failed.len());
                match made {
                    Err(Error::View(mut view)) => {
                        view.detail.entry("left_open").or_insert(json!(failed));
                        return Err(Error::View(view));
                    }
                    Err(other) => return Err(other),
                    Ok(_) => return Err(CommitError::new("release_failed", message).with("left_open", json!(failed)).into()),
                }
            }
            let gate = made?["backup"].clone();
            backup_json = Path::new(gate["folder"].as_str().unwrap_or_default()).join("backup.json");
            gate_backup = Some(gate);
        }
        let gated = OpenOptions { backup: Some(backup_json.to_string_lossy().into_owned()), ..open };
        Ok((open_program(job, candidate_gpr, self.selected, &gated)?, gate_backup))
    }

    fn close_project(&self, gpr: &str) -> Result<Vec<Value>> {
        let wanted = norm(gpr);
        let mut failed = Vec::new();
        let status = self.engine.ask("status", &[]).map_err(engine_err)?;
        for project in status.get("projects").and_then(Value::as_array).into_iter().flatten() {
            if project.get("gpr").and_then(Value::as_str).filter(|g| !g.is_empty()).map(norm).as_deref() != Some(wanted.as_str()) {
                continue;
            }
            if let Err(error) = self.engine.ask("close_project", &[("project", project["id"].clone())])
                && !GONE.contains(&error.code.as_str())
            {
                failed.push(json!({"project": project["id"], "gpr": gpr, "error": error.code, "message": error.text.chars().take(300).collect::<String>()}));
            }
        }
        Ok(failed)
    }

    /// `commits._verify_candidate`: K2, K3 on the candidate's files and on a disposable clone of it.
    #[allow(clippy::too_many_arguments)]
    fn verify_candidate(
        &self,
        job: &Link,
        candidate_gpr: &str,
        clone_folder: &Path,
        source_gpr: &str,
        committing: &[Value],
        reference: &BTreeMap<String, String>,
        excluded: &BTreeSet<String>,
        purposes: bool,
    ) -> Result<Value> {
        let report = copies::scan(candidate_gpr)?;
        if report["ok"] != true {
            return Err(CommitError::new("verify_failed", "the candidate has a database version without a valid header")
                .with("report", report)
                .into());
        }
        if let Some(parent) = clone_folder.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let clone = fork_project(job, self.settings, candidate_gpr, clone_folder, purposes.then_some("fork")).map_err(engine_err)?;
        let clone_gpr = clone["gpr"].as_str().unwrap_or_default().to_string();
        let mut read_only: Option<Row> = None;
        let answer = self.verify_on_clone(job, &clone_gpr, source_gpr, committing, reference, excluded, &mut read_only);
        let wanted = norm(&clone_gpr);
        let rows: Vec<Row> = rows_of(self.engine).into_iter().filter(|row| norm(&row.gpr) == wanted).collect();
        let mut failed = proof::release(self.engine, &rows);
        if let Some(read_only) = &read_only
            && let Err(error) = self.engine.ask("close_project", &[("project", read_only.project.clone()), ("discard", json!(true))])
            && !GONE.contains(&error.code.as_str())
        {
            failed.push(json!({"project": read_only.project, "gpr": clone_gpr, "error": error.code, "message": error.text.chars().take(300).collect::<String>()}));
        }
        left_open(answer, failed)
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_on_clone(
        &self,
        job: &Link,
        clone_gpr: &str,
        source_gpr: &str,
        committing: &[Value],
        reference: &BTreeMap<String, String>,
        excluded: &BTreeSet<String>,
        opened: &mut Option<Row>,
    ) -> Result<Value> {
        let (settings, selected, engine) = (self.settings, self.selected, self.engine);
        let master = open_program(engine, source_gpr, selected, &OpenOptions::default())?;
        let read_only = open_program(engine, clone_gpr, selected, &OpenOptions { refresh: true, ..OpenOptions::default() })?;
        *opened = Some(read_only.clone());
        if (&read_only.functions, &read_only.analyzed) != (&master.functions, &master.analyzed) {
            return Err(CommitError::new("verify_failed", "the candidate's function count or analysed flag differs from its parent's")
                .with("candidate", json!({"functions": read_only.functions, "analyzed": read_only.analyzed}))
                .with("parent", json!({"functions": master.functions, "analyzed": master.analyzed}))
                .into());
        }
        let mut last: Vec<((String, String), Value)> = Vec::new();
        for effect in committing.iter().filter_map(|r| r.get("effects")).filter_map(Value::as_array).flatten() {
            let subject = effect.get("subject").and_then(Value::as_str).unwrap_or_default();
            if subject == WILDCARD {
                continue;
            }
            let pair = (subject.to_string(), effect.get("field").and_then(Value::as_str).unwrap_or_default().to_string());
            let after = effect.get("after").cloned().unwrap_or(Value::Null);
            match last.iter_mut().find(|(known, _)| *known == pair) {
                Some(slot) => slot.1 = after,
                None => last.push((pair, after)),
            }
        }
        if !last.is_empty() {
            let pairs: Vec<(String, String)> = last.iter().map(|(pair, _)| pair.clone()).collect();
            let live = copies::probe(settings, engine, &read_only.key, &pairs, 60)?;
            let wrong: Vec<Value> = last
                .iter()
                .filter_map(|(pair, after)| {
                    let found = live.get(pair).filter(|f| !f.is_null())?;
                    let expected = if after.is_null() { json!("absent") } else { after.clone() };
                    (*found != expected).then(|| json!({"subject": pair.0, "field": pair.1, "expected": after, "found": found}))
                })
                .collect();
            if !wrong.is_empty() {
                let message = format!("{} applied effect(s) are not what the candidate holds", wrong.len());
                return Err(CommitError::new("verify_failed", message)
                    .with("mismatches", json!(wrong.iter().take(20).collect::<Vec<_>>()))
                    .into());
            }
        }
        let everything = excluded.contains(WILDCARD);
        let want: Vec<(&String, &String)> = reference.iter().filter(|(address, _)| !everything && !excluded.contains(*address)).collect();
        let addresses: Vec<String> = want.iter().map(|(address, _)| (*address).clone()).collect();
        let texts = proof::decompile_many(engine, &read_only.key, &addresses)?;
        for ((address, expected), actual) in want.iter().zip(&texts) {
            if actual != *expected {
                let message = format!("the decompile of {address} differs from the reference taken at the snapshot");
                return Err(CommitError::new("verify_failed", message).with("address", json!(address)).into());
            }
        }
        // Regression guard for the engine upgrade: functions the commit did not touch decompile as in the parent.
        let touched: BTreeSet<String> = proof::touched(committing).into_values().flatten().collect();
        let listing = copies::listing(settings, engine, &master.key)?;
        let shown = proof::shown_names(committing, &listing, &proof::SHOWN_ELSEWHERE);
        let rows: Vec<&str> = listing.iter().map(|row| row.get("address").and_then(Value::as_str).unwrap_or_default()).collect();
        let (mut compared, mut affected): (Vec<String>, Vec<String>) = (Vec::new(), Vec::new());
        let mut index = 0;
        while index < rows.len() && compared.len() < SPOT_CHECK {
            let mut window: Vec<String> = Vec::new();
            while index < rows.len() && window.len() < VERIFY_PARALLEL {
                let address = rows[index];
                index += 1;
                if !touched.contains(address) {
                    window.push(address.to_string());
                }
            }
            if window.is_empty() {
                continue;
            }
            let before = proof::decompile_many(engine, &master.key, &window)?;
            let mut keep: Vec<(&String, &String)> = Vec::new();
            let mut budget = SPOT_CHECK - compared.len();
            for (address, text) in window.iter().zip(&before) {
                if budget == 0 {
                    break; // the one-at-a-time loop stops visiting rows once SPOT_CHECK are compared
                }
                if shown.iter().any(|pattern| pattern.found_in(text)) {
                    affected.push(address.clone());
                } else {
                    keep.push((address, text));
                    budget -= 1;
                }
            }
            let kept: Vec<String> = keep.iter().map(|(address, _)| (*address).clone()).collect();
            let after = proof::decompile_many(engine, &read_only.key, &kept)?;
            for ((address, text), actual) in keep.iter().zip(&after) {
                if actual != *text {
                    let message = format!("untouched function {address} decompiles differently in the candidate");
                    return Err(CommitError::new("verify_failed", message).with("address", json!(address)).into());
                }
                compared.push((*address).clone());
            }
        }
        // K3: a disposable clone of a candidate opens writable too (discarded; the clone is deleted by the caller).
        let writable = OpenOptions { writable: true, upgrade: false, refresh: true, ..OpenOptions::default() };
        let opened_writable = open_program(job, clone_gpr, selected, &writable)?;
        job.ask("close_project", &[("project", opened_writable.project), ("discard", json!(true))]).map_err(engine_err)?;
        job.reset();
        copies::forget(job);
        affected.truncate(SPOT_CHECK);
        Ok(json!({"compared": compared.len(), "users_of_changed_symbols": affected}))
    }

    /// Steps 8 and 9: the `CURRENT.log` line (the commit point of the publish), then `FINALIZED`.
    fn publish(&self, generation: i64, candidate_gpr: &str, manifest_sha: &str, summary: &Value, intent: &Intent) -> Result<Value> {
        point("before_publish")?;
        intent.write("PUBLISHED", object(json!({"gen": generation, "manifest_sha256": manifest_sha})))?;
        let line = object(
            json!({"gen": generation, "cid": self.cid, "reason": "commit", "gpr": candidate_gpr, "manifestSha256": manifest_sha, "engine": summary}),
        );
        self.append_published(&line)?;
        point("after_publish")?;
        finalize_commit(self.settings, self.selected, self.lineage_id, self.cid, generation, Some(intent), true)
    }

    /// `commits._append_published`: under `publish_torn` only the first bytes of the line reach the disk, then the process ends.
    fn append_published(&self, line: &Map<String, Value>) -> Result<()> {
        let Some(torn) = fault("commit.publish_torn")? else {
            gens::append_current(self.settings, self.lineage_id, line, false)?;
            return Ok(());
        };
        let log = gens::current_log(self.settings, self.lineage_id)?;
        let _guard = hy_core::lock::lock(&log.lock_path, log.lock_timeout_s, "log CURRENT.log")?;
        log.repair(true)?;
        let previous = log.last(true)?.unwrap_or(Value::Null);
        let mut full = Map::new();
        full.insert("seq".into(), json!(previous["seq"].as_i64().unwrap_or(0) + 1));
        full.extend(line.clone());
        full.insert("at".into(), json!(hy_views::layout::now_iso()));
        full.insert("prevHash".into(), json!(canonical_sha256(&previous)));
        let framed = hy_core::appendlog::frame(&Value::Object(full));
        hy_core::appendlog::raw_append(&log.path, &framed[..torn.min(framed.len())], false, false)?;
        die();
    }

    /// `commits._resumable`: an earlier attempt of this cid ended with a verified (or sealed), unpublished candidate that still
    /// verifies against its manifest and was built for exactly this selection.
    fn resumable(&self, attempt: i64, chosen: &[Value]) -> Result<Option<Resume>> {
        let rows = hy_views::commits::intent_log(self.settings, self.lineage_id, self.cid)?.scan()?.records;
        let attempt_of = |row: &Value| row.get("attempt").and_then(Value::as_i64).unwrap_or(0);
        let mut earlier: Vec<i64> = rows.iter().map(attempt_of).filter(|a| *a < attempt).collect::<BTreeSet<_>>().into_iter().collect();
        earlier.reverse();
        let wanted = {
            let mut ids = ids_of(chosen);
            ids.sort();
            ids
        };
        let history = gens::history(self.settings, self.lineage_id)?;
        for number in earlier {
            let mine: Vec<&Value> = rows.iter().filter(|row| attempt_of(row) == number).collect();
            let step = |name: &str| mine.iter().find(|row| row.get("step").and_then(Value::as_str) == Some(name));
            let Some(reserved) = step("CANDIDATE_RESERVED").and_then(|row| row.get("gen")).and_then(Value::as_i64) else {
                continue;
            };
            if step("VERIFIED").is_none() {
                continue;
            }
            let folder = generation_dir(self.settings, self.lineage_id, u64::try_from(reserved).unwrap_or(0))?;
            let check = verify_manifest(&folder);
            let Some(manifest) = check.manifest.filter(|m| check.ok && m.get("cid").and_then(Value::as_str) == Some(self.cid)) else {
                continue;
            };
            if history.iter().any(|row| {
                row.get("reason").and_then(Value::as_str) == Some("commit") && row.get("gen").and_then(Value::as_i64) == Some(reserved)
            }) {
                continue;
            }
            let store = manifest.get("store").cloned().unwrap_or_else(|| json!({}));
            let mut built: Vec<String> = ["ids", "skipped"]
                .iter()
                .flat_map(|key| store.get(*key).and_then(Value::as_array).into_iter().flatten())
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect();
            built.sort();
            if built != wanted {
                continue;
            }
            let mut projects: Vec<PathBuf> =
                std::fs::read_dir(&folder)?.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "gpr")).collect();
            projects.sort();
            if let Some(gpr) = projects.first() {
                let manifest_sha = manifest_file_sha256(&folder).unwrap_or_default();
                return Ok(Some(Resume { generation: reserved, gpr: gpr.to_string_lossy().into_owned(), folder, manifest, manifest_sha }));
            }
        }
        Ok(None)
    }
}

struct Resume {
    generation: i64,
    folder: PathBuf,
    gpr: String,
    manifest: Map<String, Value>,
    manifest_sha: String,
}
