//! The native [`Host`]: what the view machinery needs from the engine and the other modules, answered by this crate.

use std::collections::HashMap;

use hy_query::session::OpenOptions;
use hy_views::classify::Pair;
use hy_views::error::{Error, Result};
use hy_views::layout::Settings;
use hy_views::publish::{Built, CandidateRequest, PublishError, Settle, Warm};
use hy_views::queue::JobLookup;
use hy_views::store::{Store, Target, directory};
use hy_views::views::Host;
use hy_views::workcopy::superseded_forks;
use serde_json::{Value, json};

use crate::copies::{Copies, ReaderHook, open_named, probe as probe_values};
use crate::jobs;
use crate::link::Link;
use crate::proof::store_err;
use crate::{candidate, targets};

/// One process's or one call's view of the engine. The reader connection is shared by every `NativeHost` of the process.
pub struct NativeHost {
    settings: Settings,
    copies: Copies,
    link: Link,
    jobs: JobStore,
    who: Option<Value>,
}

pub struct JobStore;

impl JobLookup for JobStore {
    fn publish_job_of(&self, settings: &Settings, csid: &str) -> Option<Value> {
        jobs::publish_job_of(settings, csid)
    }
}

impl NativeHost {
    #[must_use]
    pub fn new(settings: &Settings) -> Self {
        hy_views::store::set_validator(record_options);
        Self { settings: settings.clone(), copies: Copies::default(), link: Link::reader(settings), jobs: JobStore, who: None }
    }

    /// A process that keeps its own program rows has them closed before a copy is discarded.
    #[must_use]
    pub fn with_readers(mut self, hook: ReaderHook) -> Self {
        self.copies.readers = Some(hook);
        self
    }

    #[must_use]
    pub fn link(&self) -> &Link {
        &self.link
    }

    #[must_use]
    pub fn copies(&self) -> &Copies {
        &self.copies
    }
}

/// The check of a stored record's options: the one `type_edit` makes, with the fields only a record may hold.
fn record_options(options: &Value) -> Result<Value> {
    let options = match options {
        Value::Object(found) => Some(found),
        Value::Null => None,
        _ => return Err(Error::value("options must be an object")),
    };
    hy_query::analysis::validate_options("type_edit", options, true).map_err(|refused| match refused {
        hy_query::analysis::Invalid::Value(message) => Error::value(message),
        raised @ hy_query::analysis::Invalid::Raise { .. } => Error::Runtime(raised.to_string()),
    })
}

impl Host for NativeHost {
    fn heal(&self, settings: &Settings, target: &Target) -> Result<bool> {
        self.copies.heal(settings, target)
    }

    /// A lineage that already exists, with its generation 0 registered, is read without any lock. A stale or damaged row falls
    /// to `lineage::ensure`, which serialises creation per origin key.
    fn ensure_lineage(&self, settings: &Settings, selected: &Target) -> Result<Value> {
        let store_settings = Value::Object(settings.clone());
        let key = selected.get("key").cloned().unwrap_or(Value::Null);
        let origin = selected.get("origin_key").filter(|o| hy_views::records::truthy(o)).cloned().unwrap_or(key);
        let link = selected.get("lineage");
        if let Some(id) = link.and_then(|l| l.get("id")).and_then(Value::as_str).filter(|i| !i.is_empty())
            && link.and_then(|l| l.get("origin_key")).unwrap_or(&origin) == &origin
            && let Ok(record) = hy_store::lineage::load(&store_settings, id)
            && record.get("origin_key") == Some(&origin)
            && hy_store::lineage::current_log(&store_settings, id).is_ok_and(|log| log.last(false).is_ok_and(|row| row.is_some()))
        {
            return Ok(Value::Object(record));
        }
        let mut with_origin = selected.clone();
        with_origin.insert("origin_key".into(), origin);
        let registry = targets::Registered;
        let record = hy_store::lineage::ensure(&store_settings, &Value::Object(with_origin), Some(&registry)).map_err(store_err)?;
        Ok(Value::Object(record))
    }

    fn resolve_target(&self, settings: &Settings, name: &str) -> Result<Target> {
        targets::resolve(settings, name)
    }

    fn open_program(&self, gpr: &str, program: &str, sha256: &str, refresh: bool) -> Result<Value> {
        let row = open_named(&self.link, gpr, program, sha256, &OpenOptions { refresh, ..OpenOptions::default() })?;
        Ok(row.to_json())
    }

    fn probe(&self, program: &Value, pairs: &[Pair]) -> Result<HashMap<Pair, Value>> {
        let key = program.get("key").and_then(Value::as_str).unwrap_or_default();
        probe_values(&self.settings, &self.link, key, pairs, 60)
    }

    fn sync(
        &self,
        settings: &Settings,
        target: &Target,
        store: &Store,
        timeout_s: i64,
        extra: Option<&[Value]>,
        sweep: bool,
    ) -> Result<Value> {
        self.copies.sync(settings, target, store, timeout_s, extra, sweep)
    }

    fn abandon_copy(&self, settings: &Settings, selected: &Target, state: Option<&Value>) {
        let Some(gpr) = state.and_then(|s| s.get("fork_gpr")).and_then(Value::as_str).filter(|g| !g.is_empty()) else {
            return;
        };
        self.copies.abandon(settings, selected, gpr);
    }

    fn adopt_copy(&self, settings: &Settings, selected: &Target, built: &Value) -> Result<()> {
        let Some(state) = built.get("state").filter(|s| hy_views::records::truthy(s)) else {
            // Nothing to replay or a bulk replay the reader starts: the old copy holds records the store no longer has pending
            // on this base. A failure here is swept by the next sync of the view.
            let _ = self.copies.retire_copies(settings, selected, &[]);
            return Ok(());
        };
        let gpr = state.get("fork_gpr").and_then(Value::as_str).unwrap_or_default().to_string();
        let also: Vec<String> =
            state.get("retired").and_then(Value::as_array).into_iter().flatten().filter_map(|v| v.as_str().map(str::to_string)).collect();
        let retired = superseded_forks(settings, selected, std::slice::from_ref(&gpr), &also)?;
        let retired = self.copies.discard_and_retire(settings, selected, &retired);
        let mut written = state.as_object().cloned().unwrap_or_default();
        written.insert("retired".into(), json!(retired));
        hy_core::sealed::write_sealed_default(&directory(settings, selected).join("state.json"), &Value::Object(written))?;
        Ok(())
    }

    fn attribution(&self) -> Value {
        self.who.clone().unwrap_or_else(|| {
            let (client, harness) = crate::link::identity();
            json!({"client": client, "harness": harness})
        })
    }

    fn jobs(&self) -> &dyn JobLookup {
        &self.jobs
    }

    fn retire_copies(&self, settings: &Settings, target: &Target) -> Result<()> {
        self.copies.retire_copies(settings, target, &[]).map(|_| ())
    }

    fn warm_base(&self, settings: &Settings, lineage_id: &str, warm: &Warm) {
        crate::copies::warm_base(settings, &self.link, &warm.target, &warm.gpr, lineage_id, warm.generation);
    }

    fn publish_candidate(&self, request: &CandidateRequest<'_>, settles: &mut Vec<Settle>) -> std::result::Result<Built, PublishError> {
        candidate::publish_candidate(request, &self.link, settles)
    }
}
