//! Analyses (and collections followed by an analysis) running in the
//! background. One runs at a time (a large collection can take most of the
//! machine's memory); the browser polls its progress.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use pathwarden_core::analyze::{self, Evaluated, Phase};
use pathwarden_core::config::Config;
use pathwarden_core::record::RecordProgress;
use pathwarden_core::IngestError;
use serde::Serialize;

use pathwarden_core::logs::{By, JobLog, Kind, Outcome};

use crate::environments::{self, Assigned, Choice, Placement, Settling};
use crate::workspace::{CollectionInfo, RunSummary, Workspace};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "snake_case", tag = "status")]
pub enum JobStatus {
    /// Collecting from Active Directory (collection jobs, before analysis).
    Collecting,
    Running {
        phase: Phase,
    },
    Done {
        run: String,
    },
    Failed {
        error: String,
    },
    /// Cancelled by the user.
    Stopped,
    /// The data is the same collection as an earlier run: nothing was saved,
    /// and the user chooses to open that run or analyze anyway.
    Duplicate {
        /// The UI run with the same data, if it is one (else a run the CLI
        /// or a schedule recorded).
        #[serde(skip_serializing_if = "Option::is_none")]
        run: Option<String>,
        /// When that run was analyzed (Unix time).
        at: i64,
        /// "the run of CONTOSO.LOCAL" or "the scheduled run".
        what: String,
    },
    /// Something's off with the environment ([`environments::decide`]):
    /// the data's domains match two environments, or one only partly.
    /// Nothing was saved; the user picks where the run goes.
    Ask {
        /// The domains the data collected.
        domains: Vec<String>,
        /// "FABRIKAM.LOCAL matches Lab; WOODGROVE.LOCAL is new."
        reason: String,
    },
    /// A finding action running ([`ActionProgress`]): not an analysis,
    /// so it never holds up a collection or an analysis.
    Acting,
    /// A finding action that ended: its result is in
    /// [`ActionProgress::result`].
    Acted,
}

impl JobStatus {
    /// Still collecting or analyzing.
    pub fn is_active(&self) -> bool {
        matches!(self, JobStatus::Collecting | JobStatus::Running { .. })
    }
}

/// What a demo job analyzes, in words ([`Job::source`]).
pub const DEMO_SOURCE: &str = "Demo data";

#[derive(Debug, Clone, Serialize)]
pub struct Job {
    pub id: String,
    #[serde(flatten)]
    pub status: JobStatus,
    /// Unix time the analysis started.
    pub started_at: i64,
    pub source: String,
    /// Collection jobs: what the collector is doing and has done.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub collect: Option<CollectProgress>,
    /// While reading the data: bytes read and the total.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reading: Option<ReadProgress>,
    /// The demo's first run: its earlier runs recorded so far, while they
    /// are built and after ([`crate::demo_runs`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub earlier: Option<EarlierProgress>,
    /// Collection jobs: set to stop the collector.
    #[serde(skip)]
    pub cancel: Option<Arc<AtomicBool>>,
    /// Finding actions: the program's progress lines and, once it ended,
    /// the result ([`crate::actions_app`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<ActionProgress>,
    /// Finding actions: stops the program.
    #[serde(skip)]
    pub stop: Option<pathwarden_core::actions::CancelHandle>,
    /// Its log's file name in the logs folder ([`Jobs::open_log`]): what
    /// Open log opens.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log: Option<String>,
}

/// A finding action's run, as the progress view shows it: the program's
/// lines as they come (text only), and once it ended, what it did.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ActionProgress {
    /// The action's label: "Open a service request".
    pub label: String,
    /// A dry run (Test only, or Test on the settings page).
    pub dry_run: bool,
    /// The program's latest lines ([`ACTION_LINES`]).
    pub lines: Vec<String>,
    /// Lines so far (`lines` keeps only the last ones).
    pub lines_total: usize,
    /// What it did ([`crate::actions_ui::outcome_json`]), once it ended.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
}

/// Lines of a finding action's output kept for the progress view.
pub const ACTION_LINES: usize = 40;

/// A collection's progress, as the Collect page shows it. Holds no secrets:
/// only phases, counts, collector output lines and warnings.
#[derive(Debug, Clone, Default, Serialize)]
pub struct CollectProgress {
    /// "Built-in collector" or "SharpHound".
    pub method: String,
    /// "Quick" or "Full".
    pub depth: String,
    /// The run's domain, upper case: the Collect page's title for one
    /// domain ("Collecting CONTOSO.COM").
    #[serde(skip_serializing_if = "String::is_empty")]
    pub domain: String,
    /// The collector's current step, in its words.
    pub phase: String,
    /// Objects written, by type (`users`, `computers`, ...).
    pub objects: BTreeMap<String, usize>,
    /// The collector's latest status: step, counts, expected totals, percent
    /// and ETA.
    pub status: Option<pathwarden_collect::Status>,
    /// The last lines of collector output.
    pub log: Vec<String>,
    /// Lines of output so far (the log keeps only the last ones).
    pub log_total: usize,
    pub warnings: Vec<String>,
    /// Unix time the collection finished (the analysis starts then).
    pub collected_at: Option<i64>,
    /// Where the raw collection was kept, if the user asked to keep it.
    pub kept: Option<String>,
    /// A run of several domains: each, in order, and how it is
    /// going. Empty for one domain.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub domains: Vec<DomainRun>,
    /// The collection failed and its read is kept on disk to resume.
    pub resumable: bool,
    /// Other collectors' files analyzed with the collection: their
    /// names, as the page lists them while collecting.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub also: Vec<String>,
}

/// One domain of a collection of several, as the Collect page lists it.
#[derive(Debug, Clone, Default, Serialize)]
pub struct DomainRun {
    pub name: String,
    /// `waiting`, `active`, `done` or `failed`.
    pub state: &'static str,
    /// "Done · 1 min", or why it failed.
    pub text: String,
}

/// How far reading the collector files has got.
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct ReadProgress {
    pub read: u64,
    pub total: u64,
}

/// How many of the demo's earlier runs are recorded.
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct EarlierProgress {
    pub done: usize,
    pub total: usize,
}

/// Lines of collector output kept for the page.
pub const LOG_LINES: usize = 80;

#[derive(Default)]
pub struct Jobs {
    jobs: Mutex<HashMap<String, Job>>,
    /// A connection check (Collect wizard) is running.
    pub(crate) checking: AtomicBool,
    /// Analyses stopped as duplicates, kept until the user decides.
    pending: Mutex<HashMap<String, JobSpec>>,
    /// `pathwarden ui --state DIR` (see [`crate::history_ui`]).
    state_dir: Mutex<Option<PathBuf>>,
    /// Files uploaded on the Collect page to analyze with the collection,
    /// waiting for Start collecting: one set at a time.
    also: Mutex<Option<AlsoFiles>>,
    /// The logs folder ([`pathwarden_core::logs`]); `None` writes none.
    logs_dir: Mutex<Option<PathBuf>>,
    /// The log of each job still running, by job.
    logs: Mutex<HashMap<String, Arc<JobLog>>>,
    /// The trusted domains the Collect page's last read of each domain's
    /// trusts offered, by browser session and domain (lower case): what a
    /// request may tick ([`crate::collect::all_offered`]).
    trusts_offered: Mutex<HashMap<String, Vec<String>>>,
    /// What runs the connection checks of the Trusted domains step, when
    /// not [`pathwarden_collect::test_domains`] (tests, with no domain
    /// controller to reach).
    trust_checks: Mutex<Option<crate::collect::TrustChecks>>,
}

/// Other collectors' files uploaded on the Collect page, kept until
/// the collection they go with starts ([`Jobs::stage_also`]).
#[derive(Debug, Clone)]
pub struct AlsoFiles {
    /// What Start collecting names them by.
    pub id: String,
    /// The upload folder (deleted after the analysis, unless uploads are
    /// kept), when files were uploaded.
    pub dir: Option<PathBuf>,
    pub inputs: Vec<PathBuf>,
    /// The files' names, as the page lists them.
    pub names: Vec<String>,
}

impl AlsoFiles {
    /// Deletes the upload folder, unless uploads are kept.
    pub fn discard(&self, keep_uploads: bool) {
        if let (Some(dir), false) = (&self.dir, keep_uploads) {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

/// What to analyze.
pub struct JobSpec {
    pub id: String,
    pub inputs: Vec<PathBuf>,
    /// An upload folder to delete afterwards (unless uploads are kept).
    pub scratch: Option<PathBuf>,
    /// A second one: other collectors' files uploaded to analyze with a
    /// collection, deleted the same way.
    pub also_scratch: Option<PathBuf>,
    pub source: String,
    pub demo: bool,
    /// The environment the run goes to (an ID), or with `new_env` a new
    /// one by that name; neither lets [`environments::decide`] pick by the
    /// data's domains, asking when something's off.
    pub env: Option<String>,
    pub new_env: Option<String>,
    /// The choice is the one the page made by itself (from the domains it
    /// could read beforehand): the data's own domains decide, and the
    /// choice is used only when they would ask.
    pub env_auto: bool,
    /// The run's label ([`crate::workspace::clean_label`]).
    pub label: Option<String>,
    /// How the data was collected, for runs from the Collect wizard.
    pub collection: Option<CollectionInfo>,
    /// Where the collection's time went (`timings.json`), for runs from
    /// the Collect wizard.
    pub timings: Option<pathwarden_core::diagnostics::CollectionTimings>,
    /// Analyze even data already analyzed ("Re-analyze", "Analyze
    /// anyway"), kept for when the analysis is started again after
    /// [`JobStatus::Ask`].
    pub force: bool,
    /// Analyzed again from a run's latest data ([`RunSummary::kept_latest`]):
    /// that folder, which stays the latest run's.
    pub kept_latest: Option<String>,
}

impl JobSpec {
    /// Deletes the upload folders, unless uploads are kept.
    pub fn remove_uploads(&self, keep_uploads: bool) {
        if keep_uploads {
            return;
        }
        for dir in [&self.scratch, &self.also_scratch].into_iter().flatten() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

impl Jobs {
    /// Keeps what a read of `domain`'s trusts offered to the browser
    /// session `session` ([`crate::security::session_tag`]).
    pub fn offer_trusts(&self, session: &str, domain: &str, offered: Vec<String>) {
        self.trusts_offered
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                format!("{session}|{}", crate::collect::domain_key(domain)),
                offered,
            );
    }

    /// What the session's last read of `domain`'s trusts offered, if one
    /// was made.
    pub fn offered_trusts(&self, session: &str, domain: &str) -> Option<Vec<String>> {
        self.trusts_offered
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&format!("{session}|{}", crate::collect::domain_key(domain)))
            .cloned()
    }

    /// Runs the Trusted domains step's checks with `checks` instead of
    /// contacting domain controllers. For tests.
    #[doc(hidden)]
    pub fn set_trust_checks(&self, checks: crate::collect::TrustChecks) {
        *self.trust_checks.lock().unwrap_or_else(|e| e.into_inner()) = Some(checks);
    }

    /// What runs the Trusted domains step's checks.
    pub fn trust_checks(&self) -> crate::collect::TrustChecks {
        self.trust_checks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .unwrap_or(crate::collect::live_checks)
    }

    /// The logs folder jobs write their logs to.
    pub fn logs_dir(&self) -> Option<PathBuf> {
        self.logs_dir
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn set_logs_dir(&self, dir: Option<PathBuf>) {
        *self.logs_dir.lock().unwrap_or_else(|e| e.into_inner()) = dir;
    }

    /// Opens job `id`'s log (once: its log when it has one), named in the
    /// job for Open log. `None` without a logs folder.
    pub fn open_log(&self, id: &str, kind: Kind, subject: &str) -> Option<Arc<JobLog>> {
        if let Some(l) = self.log(id) {
            // An analysis going on after a choice: the same log.
            if let Some(j) = self.lock().get_mut(id) {
                j.log = Some(l.name().to_string());
            }
            return Some(l);
        }
        let log = JobLog::open_in(&self.logs_dir()?, kind, By::App, subject).ok()?;
        self.logs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id.to_string(), log.clone());
        if let Some(j) = self.lock().get_mut(id) {
            j.log = Some(log.name().to_string());
        }
        Some(log)
    }

    /// Job `id`'s log while it runs.
    pub fn log(&self, id: &str) -> Option<Arc<JobLog>> {
        self.logs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(id)
            .cloned()
    }

    /// Writes `text` to job `id`'s log, if it has one.
    pub fn log_line(&self, id: &str, text: &str) {
        if let Some(l) = self.log(id) {
            l.line(text);
        }
    }

    /// Ends job `id`'s log with how it ended; a failure is said in the
    /// session's log too.
    pub(crate) fn end_log(&self, id: &str, outcome: Outcome, detail: &str) {
        let log = self
            .logs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(id);
        if let Some(l) = log {
            l.end(outcome, detail);
            if outcome == Outcome::Failed {
                // The kind only: the details stay in the job's log.
                pathwarden_core::logs::session_line(&format!(
                    "{} failed (see its job log, {})",
                    l.kind().title(),
                    l.name()
                ));
            }
        }
    }

    /// Keeps files uploaded to analyze with the next collection,
    /// in place of any kept before (deleted unless uploads are kept).
    pub fn stage_also(&self, files: AlsoFiles, keep_uploads: bool) {
        let old = self
            .also
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .replace(files);
        if let Some(old) = old {
            old.discard(keep_uploads);
        }
    }

    /// Takes the files staged as `id` ([`Jobs::stage_also`]), if they are
    /// still waiting.
    pub fn take_also(&self, id: &str) -> Option<AlsoFiles> {
        let mut also = self.also.lock().unwrap_or_else(|e| e.into_inner());
        if also.as_ref().is_some_and(|a| a.id == id) {
            also.take()
        } else {
            None
        }
    }

    /// The run history folder from `--state`, over the workspace config's.
    pub fn state_dir(&self) -> Option<PathBuf> {
        self.state_dir
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// [`Jobs::state_dir`] for the environment `ws` is scoped to: `--state`
    /// is the Default environment's only, so another environment's history
    /// is never written into it.
    pub fn state_dir_for(&self, ws: &Workspace) -> Option<PathBuf> {
        if ws.is_default_env() {
            self.state_dir()
        } else {
            None
        }
    }

    pub fn set_state_dir(&self, dir: Option<PathBuf>) {
        *self.state_dir.lock().unwrap_or_else(|e| e.into_inner()) = dir;
    }

    /// Keeps a stopped analysis until the user decides
    /// ([`JobStatus::Duplicate`], [`JobStatus::Ask`]).
    pub(crate) fn keep_pending(&self, id: &str, spec: JobSpec) {
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id.to_string(), spec);
    }

    /// Takes an analysis stopped as a duplicate (to analyze anyway, or to
    /// discard it).
    pub fn take_pending(&self, id: &str) -> Option<JobSpec> {
        let spec = self
            .pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(id);
        if spec.is_some() {
            self.lock().remove(id);
        }
        spec
    }

    pub fn get(&self, id: &str) -> Option<Job> {
        self.lock().get(id).cloned()
    }

    /// The analysis in progress, if any.
    pub fn running(&self) -> Option<Job> {
        self.lock().values().find(|j| j.status.is_active()).cloned()
    }

    /// The finding action running, if any: one runs at a time.
    pub fn acting(&self) -> Option<Job> {
        self.lock()
            .values()
            .find(|j| matches!(j.status, JobStatus::Acting))
            .cloned()
    }

    /// Registers a finding action's run, unless one is running already
    /// (false then). An action runs beside nothing else of its kind, and
    /// never during a collection or an analysis: the caller checks
    /// [`Jobs::running`] first.
    pub fn try_begin_action(
        &self,
        id: &str,
        progress: ActionProgress,
        stop: pathwarden_core::actions::CancelHandle,
    ) -> bool {
        let mut jobs = self.lock();
        if jobs
            .values()
            .any(|j| j.status.is_active() || matches!(j.status, JobStatus::Acting))
        {
            return false;
        }
        if jobs.len() > 50 {
            jobs.retain(|_, j| j.status.is_active() || matches!(j.status, JobStatus::Acting));
        }
        jobs.insert(
            id.to_string(),
            Job {
                id: id.to_string(),
                status: JobStatus::Acting,
                started_at: analyze::now(),
                source: progress.label.clone(),
                collect: None,
                reading: None,
                earlier: None,
                cancel: None,
                action: Some(progress),
                stop: Some(stop),
                log: None,
            },
        );
        true
    }

    /// Adds a line of a running finding action's output.
    pub fn action_line(&self, id: &str, line: &str) {
        self.log_line(id, line);
        if let Some(p) = self.lock().get_mut(id).and_then(|j| j.action.as_mut()) {
            if p.lines.len() == ACTION_LINES {
                p.lines.remove(0);
            }
            p.lines.push(line.to_string());
            p.lines_total += 1;
        }
    }

    /// A finding action ended: its result, and the job is done.
    pub fn action_done(&self, id: &str, result: serde_json::Value) {
        let ok = result["ok"].as_bool() == Some(true);
        let said = result["message"].as_str().unwrap_or_default().to_string();
        let outcome = match result["ended"].as_str() {
            Some("cancelled") => Outcome::Stopped,
            _ if ok => Outcome::Ok,
            _ => Outcome::Failed,
        };
        if let Some(details) = result["details"].as_str().filter(|d| !d.trim().is_empty()) {
            self.log_line(id, &format!("the program's error output:\n{details}"));
        }
        self.end_log(id, outcome, &said);
        if let Some(j) = self.lock().get_mut(id) {
            if let Some(p) = j.action.as_mut() {
                p.result = Some(result);
            }
            j.status = JobStatus::Acted;
            j.stop = None;
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Job>> {
        // A panic while holding the lock leaves the map usable.
        self.jobs.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn set(&self, id: &str, status: JobStatus) {
        let before = self.lock().get(id).map(|j| j.status.clone());
        match &status {
            JobStatus::Running { phase } => {
                let was = matches!(before, Some(JobStatus::Running { phase: p }) if p == *phase);
                if !was {
                    self.log_line(id, &format!("analysis: {}", phase.as_str()));
                }
            }
            JobStatus::Collecting | JobStatus::Acting | JobStatus::Acted => {}
            JobStatus::Done { run } => self.end_log(id, Outcome::Ok, &format!("run {run} saved")),
            JobStatus::Failed { error } => self.end_log(id, Outcome::Failed, error),
            JobStatus::Stopped => self.end_log(id, Outcome::Stopped, ""),
            JobStatus::Duplicate { what, .. } => self.end_log(
                id,
                Outcome::Ok,
                &format!("the same collection as {what}: nothing saved"),
            ),
            // The analysis waits for the choice, and goes on in the same log.
            JobStatus::Ask { reason, .. } => self.log_line(
                id,
                &format!("waiting: the environment needs a choice: {reason}"),
            ),
        }
        if let Some(j) = self.lock().get_mut(id) {
            j.status = status;
        }
    }

    fn set_reading(&self, id: &str, reading: Option<ReadProgress>) {
        if let Some(j) = self.lock().get_mut(id) {
            j.reading = reading;
        }
    }

    fn set_earlier(&self, id: &str, done: usize) {
        if let Some(j) = self.lock().get_mut(id) {
            let total = crate::demo_runs::EARLIER.len();
            // Only forward.
            let done = j.earlier.map_or(done, |e| e.done.max(done));
            j.earlier = Some(EarlierProgress { done, total });
        }
    }

    /// Changes a collection job's progress.
    pub(crate) fn update_collect(&self, id: &str, f: impl FnOnce(&mut CollectProgress)) {
        if let Some(p) = self.lock().get_mut(id).and_then(|j| j.collect.as_mut()) {
            f(p);
        }
    }

    /// Asks a running collection to stop. False if there is no such job, or
    /// it is past collecting (an analysis cannot be stopped).
    pub fn cancel(&self, id: &str) -> bool {
        let jobs = self.lock();
        match jobs.get(id) {
            Some(Job {
                status: JobStatus::Collecting,
                cancel: Some(flag),
                ..
            }) => {
                flag.store(true, Ordering::SeqCst);
                true
            }
            Some(Job {
                status: JobStatus::Acting,
                stop: Some(stop),
                ..
            }) => {
                stop.cancel();
                true
            }
            _ => false,
        }
    }

    /// Registers the job, unless another one is running. Returns false then.
    pub fn try_begin(&self, spec: &JobSpec) -> bool {
        self.insert_if_idle(Job {
            id: spec.id.clone(),
            status: JobStatus::Running {
                phase: Phase::Reading,
            },
            started_at: analyze::now(),
            source: spec.source.clone(),
            collect: None,
            reading: None,
            earlier: None,
            cancel: None,
            action: None,
            stop: None,
            log: None,
        })
    }

    /// Registers a collection job, unless another job is running.
    pub(crate) fn try_begin_collect(
        &self,
        id: &str,
        source: String,
        progress: CollectProgress,
        cancel: Arc<AtomicBool>,
    ) -> bool {
        self.insert_if_idle(Job {
            id: id.to_string(),
            status: JobStatus::Collecting,
            started_at: analyze::now(),
            source,
            collect: Some(progress),
            reading: None,
            earlier: None,
            cancel: Some(cancel),
            action: None,
            stop: None,
            log: None,
        })
    }

    fn insert_if_idle(&self, job: Job) -> bool {
        let mut jobs = self.lock();
        if jobs.values().any(|j| j.status.is_active()) {
            return false;
        }
        // Keep the map small: forget finished jobs from long ago (never
        // a running action's, which runs beside a collection's).
        if jobs.len() > 50 {
            jobs.retain(|_, j| j.status.is_active() || matches!(j.status, JobStatus::Acting));
        }
        jobs.insert(job.id.clone(), job);
        true
    }
}

/// Runs a registered job on its own thread. With `check_duplicate`, data
/// that is the same collection as an earlier run stops before anything is
/// saved ([`JobStatus::Duplicate`]); the demo and deliberate re-runs skip
/// the check.
pub fn spawn(
    jobs: Arc<Jobs>,
    ws: Workspace,
    spec: JobSpec,
    keep_uploads: bool,
    check_duplicate: bool,
) {
    std::thread::spawn(move || {
        let id = spec.id.clone();
        let log = jobs.open_log(&id, Kind::Analyze, &spec.source);
        if let Some(l) = &log {
            l.line(&format!(
                "analysis: reading {}",
                pathwarden_core::text::count(spec.inputs.len(), "input", "inputs")
            ));
        }
        let _in = log.as_ref().map(|l| l.enter());
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            analyze_checked(&jobs, &ws, &spec, check_duplicate && !spec.demo)
        }))
        .unwrap_or_else(|_| {
            Err(
                "The analysis stopped unexpectedly. Try again; Settings › Logs has the details."
                    .into(),
            )
        });
        let status = match result {
            Ok(None) => JobStatus::Done { run: id.clone() },
            Ok(Some(stopped)) => stopped,
            Err(error) => JobStatus::Failed { error },
        };
        if matches!(status, JobStatus::Duplicate { .. } | JobStatus::Ask { .. }) {
            // Kept (uploads too) until the user decides.
            jobs.keep_pending(&id, spec);
        } else {
            spec.remove_uploads(keep_uploads);
        }
        jobs.set(&id, status);
    });
}

/// Analyzes `spec`'s inputs and saves the run (the Collect wizard's
/// collections). `Some` when it stopped for the user to pick the
/// environment ([`JobStatus::Ask`]): nothing was saved.
pub(crate) fn analyze_with(
    jobs: &Jobs,
    ws: &Workspace,
    spec: &JobSpec,
) -> Result<Option<JobStatus>, String> {
    analyze_checked(jobs, ws, spec, false)
}

/// The environment's config and its bytes (`None`: no file, the defaults),
/// to tell whether two environments analyze the same way.
fn config_of(ws: &Workspace) -> Result<(Config, Option<Vec<u8>>), String> {
    Ok((
        ws.config().map_err(|e| format!("{e:#}"))?,
        std::fs::read(ws.config_path()).ok(),
    ))
}

/// The choice a job carries ([`JobSpec::env`], [`JobSpec::new_env`]).
fn choice_of(ws: &Workspace, spec: &JobSpec) -> Option<Choice> {
    let reg = ws.registry();
    match (&spec.env, &spec.new_env) {
        (Some(id), _) if reg.get(id).is_some() => Some(Choice::Env(id.clone())),
        (_, Some(name)) => Some(Choice::New(name.clone())),
        _ => None,
    }
}

/// [`analyze_with`]; with `check_duplicate`, returns the duplicate status
/// instead of saving when the data is the same collection as an earlier run.
fn analyze_checked(
    jobs: &Jobs,
    ws: &Workspace,
    spec: &JobSpec,
    check_duplicate: bool,
) -> Result<Option<JobStatus>, String> {
    let started_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or_default();
    let mut progress = JobProgress::new(jobs, &spec.id);
    // What it reads in `collections\` is kept while it reads it, from any
    // process's prune.
    // A prune may have taken a folder before the marker was written: then
    // it says so, and nothing is analyzed.
    let _reading = crate::add_data::InUse::mark_checked(&ws.collections_dir(), &spec.inputs)?;
    // Analyzed first with the settings of the environment it most likely
    // goes to: the one chosen, else the current one (a new one starts
    // with the defaults).
    let choice = choice_of(ws, spec);
    let (mut config, used) = match &choice {
        Some(Choice::Env(id)) => config_of(&ws.in_env(id))?,
        Some(Choice::New(_)) => (Config::default(), None),
        None => config_of(ws)?,
    };
    let mut ev = analyze::evaluate(&spec.inputs, &config, &[], &mut progress)
        .map_err(|e| spec_error(&e, spec))?;
    let domains = analyze::domain_names(&ev.graph);
    let trusted = analyze::trusted_domain_names(&ev.graph);
    let reg = ws.registry();
    let all = ws.all_runs();
    let runs = environments::run_domains_for(&reg, &all, Some((&domains, &trusted)));
    // Where it goes: the demo to its own environment; anything else by
    // the choice and its domains, stopping to ask when something's off.
    let placement = if spec.demo {
        Placement::Demo(environments::Registry::update(ws.root(), |r| {
            Ok(r.ensure_demo())
        })?)
    } else {
        environments::place(&reg, &domains, &runs, choice.as_ref(), spec.env_auto)
    };
    // No domain at all: the current environment, unless that is the demo's.
    let current = if reg.demo_id() == Some(ws.env_id()) {
        environments::DEFAULT_ENV.to_string()
    } else {
        ws.env_id().to_string()
    };
    let existing = match &placement {
        Placement::Ask(ask) => {
            return Ok(Some(JobStatus::Ask {
                domains,
                reason: ask.reason(&reg.clone().with_names(&all)),
            }))
        }
        Placement::Demo(id) => Some(id.clone()),
        Placement::Current => Some(current.clone()),
        Placement::Settle(Choice::Env(id), ..) => Some(id.clone()),
        Placement::Settle(Choice::New(_), ..) => None,
    };
    // A collection already analyzed stops before anything is made.
    if let (Some(id), true) = (&existing, check_duplicate) {
        let target = ws.in_env(id);
        if let Some(dup) = duplicate_of(&target, jobs.state_dir_for(&target).as_deref(), &ev) {
            return Ok(Some(dup));
        }
    }
    let (target, how) = match placement {
        Placement::Demo(id) => (id, Assigned::Current),
        Placement::Current => (current, Assigned::Current),
        Placement::Settle(c, how, automatic) => {
            #[cfg(test)]
            tests::before_settle(ws.root());
            match environments::settle(ws.root(), &c, how, &domains, &runs, automatic)? {
                Settling::Settled(s) => (s.id, s.how),
                // The environments changed meanwhile: asked as above (the
                // upload or collection is kept until the user picks).
                Settling::Ask(ask) => {
                    let all = ws.all_runs();
                    return Ok(Some(JobStatus::Ask {
                        domains,
                        reason: ask.reason(&ws.registry().with_names(&all)),
                    }));
                }
            }
        }
        Placement::Ask(_) => unreachable!("returned above"),
    };
    let ws = ws.in_env(&target);
    // Analyzed with other settings than the environment's own: again with
    // its own.
    let (own, own_bytes) = config_of(&ws)?;
    if own_bytes != used {
        config = own;
        ev = analyze::evaluate(&spec.inputs, &config, &[], &mut progress)
            .map_err(|e| spec_error(&e, spec))?;
    }
    let state_dir = jobs.state_dir_for(&ws);
    // The demo's first run: its zone, and its earlier runs before it.
    if spec.demo && crate::demo_runs::needed(&ws) {
        crate::demo_runs::ensure_zone(&ws)?;
        let (own, _) = config_of(&ws)?;
        config = own;
        let scratch = spec.scratch.clone().unwrap_or_else(std::env::temp_dir);
        progress.held = true;
        jobs.set_earlier(&spec.id, 0);
        crate::demo_runs::record(
            &ws,
            &config,
            state_dir.as_deref(),
            &scratch,
            analyze::now(),
            &mut progress,
            &mut |done| jobs.set_earlier(&spec.id, done),
        )?;
        progress.held = false;
        ev = analyze::evaluate(&spec.inputs, &config, &[], &mut progress)
            .map_err(|e| spec_error(&e, spec))?;
    }
    // Data `pathwarden collect` wrote has its timings with it.
    let collected = spec
        .timings
        .is_none()
        .then(|| pathwarden_core::diagnostics::collected_timings(&spec.inputs))
        .flatten();
    // The data stays until a newer run of the environment arrives, so the
    // run can be analyzed again with new settings.
    let Kept {
        inputs,
        kept_latest,
        guard: _moved,
        lock,
    } = keep_latest(&ws, spec);
    let saved = save_analysis(
        &ws,
        &config,
        ev,
        SaveRun {
            id: &spec.id,
            source: spec.source.clone(),
            demo: spec.demo,
            label: spec.label.clone(),
            collection: spec.collection.clone(),
            timings: spec
                .timings
                .clone()
                .or_else(|| collected.as_ref().map(|c| c.timings.clone())),
            how,
            state_dir: state_dir.as_deref(),
            started_ms,
            recorded_by: pathwarden_core::record::by::UI,
            finished_at: None,
            inputs: &inputs,
            kept_latest: kept_latest.clone(),
        },
        &mut progress,
    );
    let saved = match saved {
        Ok(s) => s,
        Err(e) => {
            // Nothing refers to it: deleted as the upload would have been.
            if let Some(dir) = kept_latest.filter(|_| inputs != spec.inputs) {
                crate::add_data::discard_moved(std::path::Path::new(&dir));
            }
            return Err(e);
        }
    };
    if let Some(c) = &collected {
        c.mark_recorded();
    }
    // A move holds the lock until its run is saved, and prunes with it.
    match &lock {
        Some(l) => crate::add_data::prune_latest_locked(&ws, &saved, l),
        None => crate::add_data::prune_latest(&ws, &saved),
    };
    Ok(None)
}

/// Where `spec`'s data is kept as the latest run's
/// ([`RunSummary::kept_latest`]), the inputs as they are then, and what
/// keeps the folder from a prune while the run is saved. An upload or a
/// collection whose files are all in its own folder (nothing added from
/// elsewhere) is moved to the workspace's `collections` folder and marked
/// as moved there ([`crate::add_data::mark_moved`]); a run's latest data
/// analyzed again stays the folder it was. A folder already in
/// `collections` is never adopted otherwise (a typed path to a collection
/// kept for good stays the user's). Not for the demo, nor for a
/// collection the user chose to keep.
fn keep_latest(ws: &Workspace, spec: &JobSpec) -> Kept {
    let unchanged = || Kept {
        inputs: spec.inputs.clone(),
        kept_latest: None,
        guard: crate::add_data::InUse::default(),
        lock: None,
    };
    if spec.demo || spec.collection.as_ref().is_some_and(|c| c.kept.is_some()) {
        return unchanged();
    }
    let collections = ws.collections_dir();
    // A run's latest data analyzed again ("Re-analyze with current settings").
    if let (Some(k), [one]) = (&spec.kept_latest, spec.inputs.as_slice()) {
        if std::path::Path::new(k) == one.as_path()
            && one.parent() == Some(collections.as_path())
            && crate::add_data::moved_here(one)
        {
            return Kept {
                kept_latest: Some(k.clone()),
                ..unchanged()
            };
        }
    }
    let Some(scratch) = &spec.scratch else {
        return unchanged();
    };
    if spec.also_scratch.is_some()
        || spec.inputs.is_empty()
        || !spec.inputs.iter().all(|p| p.starts_with(scratch))
    {
        return unchanged();
    }
    let dest = collections.join(&spec.id);
    if std::fs::create_dir_all(&collections).is_err() || dest.exists() {
        return unchanged();
    }
    // From the move until the run that refers to it is saved, no prune
    // in any process reads the runs ([`crate::add_data::PruneLock`]); it
    // is marked in use too, before it is there.
    let lock = crate::add_data::PruneLock::wait(&collections);
    let mut guard = crate::add_data::InUse::default();
    guard.add(&dest);
    if std::fs::rename(scratch, &dest).is_err() {
        return unchanged();
    }
    // Without the mark it is never deleted: left, not lost.
    let _ = crate::add_data::mark_moved(&dest);
    let inputs = spec
        .inputs
        .iter()
        .map(|p| match p.strip_prefix(scratch) {
            Ok(rel) => dest.join(rel),
            Err(_) => p.clone(),
        })
        .collect();
    Kept {
        inputs,
        kept_latest: Some(dest.display().to_string()),
        guard,
        lock,
    }
}

/// What [`keep_latest`] decided: the inputs as they are now, the folder kept
/// as the latest run's, its in-use marker and, after a move, the prune
/// lock, both held until the run is saved.
struct Kept {
    inputs: Vec<PathBuf>,
    kept_latest: Option<String>,
    guard: crate::add_data::InUse,
    lock: Option<crate::add_data::PruneLock>,
}

/// Notes the job's log (this thread's) as of run `id`, for that run's
/// diagnostics bundle.
fn note_run(id: &str) {
    pathwarden_core::logs::note_run_current(id);
}

/// How [`save_analysis`] saves a run.
pub struct SaveRun<'a> {
    /// The run's folder ID ([`crate::workspace::new_run_id`]).
    pub id: &'a str,
    /// What was analyzed, in words.
    pub source: String,
    pub demo: bool,
    pub label: Option<String>,
    pub collection: Option<CollectionInfo>,
    /// Saved as the run's `timings.json` ([`pathwarden_core::diagnostics`]).
    pub timings: Option<pathwarden_core::diagnostics::CollectionTimings>,
    /// How the run got its environment.
    pub how: Assigned,
    /// `pathwarden ui --state DIR` ([`Jobs::state_dir_for`]).
    pub state_dir: Option<&'a std::path::Path>,
    pub started_ms: i64,
    /// What records it ([`pathwarden_core::record::by`]).
    pub recorded_by: &'a str,
    /// When it finished, for a run dated in the past (the demo's earlier
    /// runs, [`crate::demo_runs`]); `None`, now.
    pub finished_at: Option<i64>,
    /// The collector files analyzed, hashed into the run's
    /// [`crate::evidence_ui::INPUTS_FILE`] for its evidence packs; empty for
    /// none.
    pub inputs: &'a [std::path::PathBuf],
    /// Where the data is kept as the latest run's
    /// ([`RunSummary::kept_latest`]).
    pub kept_latest: Option<String>,
}

/// Saves an evaluated analysis as a run of the environment `ws` is scoped
/// to, as the UI does (also `pathwarden collect --save` and `run --save`):
/// recorded in the environment's run history (the demo's in its own), the
/// report and its data in the run's folder. The report is stored without
/// the label; it is added when the report is served, so a label changed
/// later shows there too.
pub fn save_analysis<P: RecordProgress>(
    ws: &Workspace,
    config: &Config,
    ev: Evaluated,
    run: SaveRun,
    p: &mut P,
) -> Result<RunSummary, String> {
    env_still_there(ws)?;
    let mut p = KeepWarnings {
        inner: p,
        warnings: Vec::new(),
    };
    // The demo too: its environment has a run history of its own, with its
    // earlier runs ([`crate::demo_runs`]).
    // The history stays locked until the run's full run is in too (`held`).
    let (analysis, mut link, earlier, held) = crate::history_ui::record_analysis_held(
        ws,
        run.state_dir,
        config,
        ev,
        &crate::history_ui::Recording {
            started_ms: run.started_ms,
            recorded_by: run.recorded_by,
            label: run.label.as_deref(),
            finished_at: run.finished_at,
        },
        &mut p,
    );
    // No full run to follow: the history is free again at once.
    let held = held.filter(|_| !run.demo && crate::shared_runs::wanted(config));
    link.warnings = std::mem::take(&mut p.warnings);
    let history = Some(link);
    let finished = run.finished_at.unwrap_or_else(analyze::now);
    // The account lists, made once for the report and the run's files.
    let lists = analysis.exposure_lists(&earlier);
    let html = analysis.report_html_lists(finished, &earlier, &lists, &mut p);
    let mut summary = RunSummary::new(run.id, finished, run.source, run.demo, &analysis);
    summary.collection = run.collection;
    summary.kept_latest = run.kept_latest;
    summary.history = history;
    summary.environment = (!ws.is_default_env()).then(|| ws.env_id().to_string());
    summary.assigned = Some(run.how.as_str().to_string());
    summary.label = run.label;
    // The object index and event document the configuration screens use.
    // The event carries the run ID users see (the history's).
    let mut extra = crate::run_data::files_with(&summary.run_id(), &analysis, finished, &lists);
    drop(lists);
    // The earlier run's graph the lists read, if any, is let go.
    pathwarden_core::exposed::release_earlier();
    summary.tier_zero_lists = extra
        .iter()
        .any(|(n, _)| *n == crate::run_data::EXPOSED_FILE);
    summary.tier_zero_change = pathwarden_core::report::opens_change(&html);
    if let Some(b) = run
        .timings
        .as_ref()
        .and_then(|t| serde_json::to_vec_pretty(t).ok())
    {
        extra.push((pathwarden_core::diagnostics::TIMINGS_FILE, b));
    }
    drop(analysis);
    // With "Full runs and settings", the run goes into the history in full
    // too, in a commit of its own after its point's, under the same lock.
    // Marked pending first: a crash before it is in is caught up by the
    // next recording or pull from here.
    let run_id = crate::history_ui::recorded_id(&summary).map(str::to_string);
    let share = run_id.is_some() && held.is_some();
    if share {
        if let Some(h) = summary.history.as_mut() {
            h.full_run = Some(crate::shared_runs::FullRunLink {
                state: crate::shared_runs::FullRunState::Pending,
                why: None,
                left_out: Vec::new(),
            });
        }
    }
    env_still_there(ws)?;
    ws.save_run_with(&summary, &html, &extra)
        .map_err(|e| format!("Couldn't save the report: {e:#}"))?;
    note_run(&summary.id);
    // The collector files' hashes, for the run's evidence packs. Kept on
    // this computer only, not in the full run.
    if let Some(dir) = ws.run_dir(&summary.id) {
        crate::evidence_ui::save_inputs(&dir, run.inputs);
    }
    if let (true, Some(run_id), Some(held)) = (share, run_id, held.as_ref()) {
        let config_text = std::fs::read_to_string(ws.config_path()).ok();
        let bundle = crate::shared_runs::Bundle::build(
            crate::shared_runs::Parts {
                run_id: &run_id,
                summary: &summary,
                report_html: &html,
                extra,
                config_text: config_text.as_deref(),
                recorded_from: run.recorded_by,
                folder: Some(&summary.id),
            },
            crate::shared_runs::file_limit(&config.state, &held.loc.store),
        );
        drop(html);
        let link = crate::shared_runs::share_saved(ws, held, config, bundle);
        if let Some(h) = summary.history.as_mut() {
            h.full_run = link.map(|(l, _)| l);
        }
        // The run is saved either way; this only says how sharing went.
        let _ = ws.update_summary(&summary);
    }
    // What waits to be pushed now, noted for History storage and the
    // footer (they never work it out themselves).
    if !run.demo {
        if let Ok(loc) = crate::history_ui::locate_with(ws, run.state_dir, config) {
            crate::shared_runs::record_waiting(ws, &loc);
            // The history's checks made for its new commits now, so pages
            // showing it run no git.
            let _ = pathwarden_core::store::check_readable(&loc.dir);
        }
    }
    Ok(summary)
}

/// A run is never saved for an environment removed while it was analyzed
/// ([`crate::env_remove`]); one saved in the moment between this check and
/// the save is listed nowhere and joins the removed environment later.
fn env_still_there(ws: &Workspace) -> Result<(), String> {
    environments::still_listed(ws).map_err(|e| match e {
        environments::NotListed::Removed => {
            "The run's environment was removed during the analysis, so the run wasn't saved."
                .to_string()
        }
        environments::NotListed::Unreadable(why) => why,
    })
}

/// Passes progress on, and keeps the comparison's warnings for the run.
struct KeepWarnings<'a, P> {
    inner: &'a mut P,
    warnings: Vec<String>,
}

impl<P: RecordProgress> RecordProgress for KeepWarnings<'_, P> {
    fn warn(&mut self, message: String) {
        self.warnings.push(message.clone());
        self.inner.warn(message);
    }
}

impl<P: RecordProgress> analyze::Progress for KeepWarnings<'_, P> {
    fn phase(&mut self, phase: Phase) {
        self.inner.phase(phase);
    }

    fn bytes(&mut self, read: u64, total: u64) {
        self.inner.bytes(read, total);
    }
}

// The earlier run this data is the same collection as: a (non-demo) UI run
/// of the same domains with the same collection time, or the history's last
/// run. Only collections whose file names carry the time can be told apart.
fn duplicate_of(
    ws: &Workspace,
    state_dir: Option<&std::path::Path>,
    ev: &analyze::Evaluated,
) -> Option<JobStatus> {
    let collected = ev.stats.collected_at?;
    let norm = |d: &[String]| {
        let mut a: Vec<String> = d.iter().map(|x| x.to_ascii_uppercase()).collect();
        a.sort();
        a.dedup();
        a
    };
    let domains = norm(&analyze::domain_names(&ev.graph));
    // Runs saved before trusted domains were left out list them too.
    let known = norm(&analyze::known_domain_names(&ev.graph));
    let same = |d: &[String], legacy: bool| {
        let d = norm(d);
        d == domains || (legacy && d == known)
    };
    if let Some(r) = ws.runs().into_iter().find(|r| {
        !r.demo
            && r.collected_at == Some(collected)
            && same(&r.domains, r.trusted_domains.is_none())
    }) {
        return Some(JobStatus::Duplicate {
            run: Some(r.id.clone()),
            at: r.created_at,
            what: format!("the run of {}", r.environment()),
        });
    }
    let loc = crate::history_ui::locate(ws, state_dir).ok()?;
    let last = pathwarden_core::store::last_run(&loc.store)?;
    let legacy = last.trusted_domains.is_none();
    (last.collected_at == Some(collected) && same(&last.domains, legacy)).then(|| {
        JobStatus::Duplicate {
            run: None,
            at: last.finished_at,
            what: "the run recorded in the history".into(),
        }
    })
}

/// An analysis's progress, into the job: the phase, and bytes read while
/// reading. It only goes forward: data read again (with the environment's
/// own settings, or after the demo's earlier runs) keeps the step shown.
struct JobProgress<'a> {
    jobs: &'a Jobs,
    id: &'a str,
    /// The furthest phase shown, by its place in [`Phase::ALL`].
    furthest: usize,
    /// Nothing is shown (the demo's earlier runs, [`crate::demo_runs`]).
    held: bool,
}

impl<'a> JobProgress<'a> {
    fn new(jobs: &'a Jobs, id: &'a str) -> Self {
        Self {
            jobs,
            id,
            furthest: 0,
            held: false,
        }
    }
}

impl pathwarden_core::record::RecordProgress for JobProgress<'_> {
    // The run keeps them ([`save_analysis`]); the log too.
    fn warn(&mut self, message: String) {
        self.jobs.log_line(self.id, &format!("warning: {message}"));
    }
}

impl analyze::Progress for JobProgress<'_> {
    fn phase(&mut self, phase: Phase) {
        let at = Phase::ALL.iter().position(|&p| p == phase).unwrap_or(0);
        if self.held || at < self.furthest {
            return;
        }
        self.furthest = at;
        if phase != Phase::Reading {
            self.jobs.set_reading(self.id, None);
        }
        self.jobs.set(self.id, JobStatus::Running { phase });
    }

    fn bytes(&mut self, read: u64, total: u64) {
        if self.held || self.furthest > 0 {
            return;
        }
        self.jobs
            .set_reading(self.id, Some(ReadProgress { read, total }));
    }
}

/// Ingest errors in plain words, without the upload folder's path.
fn friendly_error(e: &IngestError, scratch: Option<&std::path::Path>) -> String {
    let text = match e {
        IngestError::Empty => {
            return "No collector files found. Use the .zip that SharpHound or RustHound-CE creates, or the .json files inside it.".into()
        }
        // The parser's words go to the log; the page names the file.
        IngestError::Json { path, .. } => {
            pathwarden_core::logs::note(&e.to_string());
            format!(
                "{} couldn't be read as collector data. Is it SharpHound or RustHound-CE output?",
                file_name(std::path::Path::new(path))
            )
        }
        IngestError::Zip { path, .. } => {
            pathwarden_core::logs::note(&e.to_string());
            format!(
                "{} couldn't be opened. It may be damaged or not a zip.",
                file_name(path)
            )
        }
        _ => e.to_string(),
    };
    match scratch {
        Some(dir) => strip_scratch(text, dir),
        None => text,
    }
}

/// The last part of `path`, for a message.
fn file_name(path: &std::path::Path) -> String {
    path.file_name().map_or_else(
        || path.display().to_string(),
        |n| n.to_string_lossy().into_owned(),
    )
}

/// [`friendly_error`] for a job: neither of its upload folders named.
fn spec_error(e: &IngestError, spec: &JobSpec) -> String {
    let text = friendly_error(e, spec.scratch.as_deref());
    match &spec.also_scratch {
        Some(dir) => strip_scratch(text, dir),
        None => text,
    }
}

/// Upload folders look like `uploads/<id>/<n>/<name>`: keep just `<name>`.
fn strip_scratch(mut t: String, dir: &std::path::Path) -> String {
    let seps = ['/', '\\'];
    for prefix in [
        dir.display().to_string(),
        dir.to_string_lossy().replace('\\', "/"),
    ] {
        if prefix.is_empty() {
            continue;
        }
        while let Some(at) = t.find(&prefix) {
            let after = at + prefix.len();
            let rest = &t[after..];
            let name = rest
                .trim_start_matches(seps)
                .trim_start_matches(|c: char| c.is_ascii_digit())
                .trim_start_matches(seps);
            let end = after + rest.len() - name.len();
            t.replace_range(at..end, "");
        }
    }
    t
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use std::path::Path;

    /// A change to make to a workspace's environments just before its next
    /// run is settled, by workspace folder.
    type Hook = (PathBuf, Box<dyn FnOnce() + Send>);
    static BEFORE_SETTLE: Mutex<Vec<Hook>> = Mutex::new(Vec::new());

    /// Runs the change set for the workspace at `root`, if any (the
    /// environments changing while the run was analyzed).
    pub(super) fn before_settle(root: &Path) {
        let hook = {
            let mut hooks = BEFORE_SETTLE.lock().unwrap_or_else(|e| e.into_inner());
            hooks
                .iter()
                .position(|(r, _)| r == root)
                .map(|i| hooks.remove(i).1)
        };
        if let Some(change) = hook {
            change();
        }
    }

    /// The latest data is only ever a folder the job moved in itself, or
    /// a run's latest data analyzed again: a folder already in
    /// `collections` (a typed path to a collection kept for good) is never
    /// adopted, so never pruned.
    #[test]
    fn only_a_folder_moved_in_is_kept_as_the_latest_runs() {
        let root =
            std::env::temp_dir().join(format!("pathwarden-keep-latest-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let ws = Workspace::open(&root).unwrap();
        let k = ws.collections_dir().join("20261105-100000-aaaaaa");
        std::fs::create_dir_all(&k).unwrap();
        std::fs::write(k.join("a.json"), "{}").unwrap();
        let mut spec = JobSpec {
            id: "20261105-100100-bbbbbb".into(),
            inputs: vec![k.clone()],
            scratch: None,
            also_scratch: None,
            source: "x".into(),
            demo: false,
            env: None,
            new_env: None,
            env_auto: false,
            label: None,
            collection: None,
            timings: None,
            force: true,
            kept_latest: None,
        };
        assert_eq!(keep_latest(&ws, &spec).kept_latest, None, "a typed path");
        spec.kept_latest = Some(k.display().to_string());
        assert_eq!(
            keep_latest(&ws, &spec).kept_latest,
            None,
            "not moved in by Pathwarden"
        );
        crate::add_data::mark_moved(&k).unwrap();
        assert_eq!(
            keep_latest(&ws, &spec).kept_latest,
            Some(k.display().to_string()),
            "a run's latest data, analyzed again"
        );
        // An upload: moved in, marked, and kept from prunes while saved.
        let up = ws.uploads_dir().join(&spec.id);
        std::fs::create_dir_all(up.join("0")).unwrap();
        std::fs::write(up.join("0").join("a.json"), "{}").unwrap();
        spec.inputs = vec![up.join("0").join("a.json")];
        spec.scratch = Some(up.clone());
        spec.kept_latest = None;
        let Kept {
            inputs,
            kept_latest: kept,
            guard,
            lock,
        } = keep_latest(&ws, &spec);
        assert!(lock.is_some(), "a move holds the prune lock");
        drop(lock);
        let dest = ws.collections_dir().join(&spec.id);
        assert_eq!(kept, Some(dest.display().to_string()));
        assert_eq!(inputs, [dest.join("0").join("a.json")]);
        assert!(!up.exists() && crate::add_data::moved_here(&dest));
        assert!(crate::add_data::in_use(&dest));
        drop(guard);
        assert!(!crate::add_data::in_use(&dest));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Runs `spec` as the server does and waits for it to stop.
    fn run(jobs: &Arc<Jobs>, ws: &Workspace, spec: JobSpec) -> JobStatus {
        let id = spec.id.clone();
        assert!(jobs.try_begin(&spec));
        spawn(jobs.clone(), ws.clone(), spec, false, true);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        loop {
            let status = jobs.get(&id).unwrap().status;
            if !status.is_active() {
                return status;
            }
            assert!(std::time::Instant::now() < deadline, "still running");
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    /// Environments changed between the decision and the registry's lock,
    /// so that something's off by then: the user is asked, as before the
    /// lock, and the upload is kept to save once they pick.
    #[test]
    fn environments_changing_under_the_lock_ask() {
        let root = std::env::temp_dir().join(format!("pw-jobs-lock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let ws = Workspace::open(&root).unwrap();
        // The upload: ESSOS.LOCAL, which no environment has yet (a new one).
        let scratch = ws.uploads_dir().join("lock");
        std::fs::create_dir_all(&scratch).unwrap();
        let data = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/rusthound");
        let mut inputs = Vec::new();
        for f in [
            "20261011195626_essos-local_domains.json",
            "20261011195626_essos-local_users.json",
        ] {
            std::fs::copy(data.join(f), scratch.join(f)).unwrap();
            inputs.push(scratch.join(f));
        }
        let spec = |id: &str| JobSpec {
            id: id.into(),
            inputs: inputs.clone(),
            scratch: Some(scratch.clone()),
            also_scratch: None,
            source: "upload".into(),
            demo: false,
            env: None,
            new_env: None,
            env_auto: false,
            label: None,
            collection: None,
            timings: None,
            force: false,
            kept_latest: None,
        };
        // Meanwhile two environments came to list ESSOS.LOCAL.
        let r = root.clone();
        BEFORE_SETTLE
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((
                root.clone(),
                Box::new(move || {
                    environments::Registry::update(&r, |reg| {
                        reg.create("GOAD lab", &["ESSOS.LOCAL".into()])?;
                        reg.create("Production", &["ESSOS.LOCAL".into()])
                    })
                    .unwrap();
                }),
            ));
        let jobs = Arc::new(Jobs::default());
        let id = crate::workspace::new_run_id(analyze::now());
        match run(&jobs, &ws, spec(&id)) {
            JobStatus::Ask { domains, reason } => {
                assert_eq!(domains, ["ESSOS.LOCAL"]);
                assert_eq!(reason, "ESSOS.LOCAL matches GOAD lab and Production.");
            }
            other => panic!("{other:?}"),
        }
        assert!(ws.all_runs().is_empty(), "nothing saved");
        assert!(inputs.iter().all(|f| f.is_file()), "the upload is kept");
        // The user picks; the kept upload is saved there.
        let mut picked = jobs.take_pending(&id).expect("kept until the user picks");
        picked.env = Some("goad-lab".into());
        let status = run(&jobs, &ws, picked);
        assert!(matches!(status, JobStatus::Done { .. }), "{status:?}");
        let saved = ws.all_runs();
        assert_eq!(saved.len(), 1);
        assert_eq!(saved[0].environment.as_deref(), Some("goad-lab"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn errors_hide_the_upload_folder() {
        let dir = std::path::Path::new("C:/ws/uploads/x");
        let e = IngestError::TooLarge {
            path: "C:/ws/uploads/x/0/big.zip!a.json".into(),
            detail: "huge".into(),
        };
        let msg = friendly_error(&e, Some(dir));
        assert!(msg.starts_with("big.zip!a.json is too large"), "{msg}");
    }
}
