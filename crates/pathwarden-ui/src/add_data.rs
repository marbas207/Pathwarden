//! Other collectors' files analyzed with a collection: AzureHound,
//! OpenGraph or SharpHound files read in the same analysis as a built-in
//! collection, before it starts (the Collect page) or afterwards, from a
//! run whose raw collection was kept (Run details' "Add other data").
//!
//! Afterwards is the Analyze page with the run's kept collection as its
//! first input (`/analyze?from=<run>`); the command line names the same
//! collection with `-i run:<ID>` ([`resolve_inputs`]). Both find it here
//! ([`kept_collection`], [`find_kept`]), so they agree on which runs can
//! be added to and say why not in the same words.
//!
//! The latest run of each environment keeps its data too, until a newer
//! run arrives ([`prune_latest`]): what "Re-analyze with current
//! settings" ([`reanalyze_of`]) and `-i run:latest` read again.

use std::path::{Path, PathBuf};

use crate::workspace::{RunSummary, Workspace};

/// The section's heading in Run details.
pub const TITLE: &str = "Add other data";
/// Its button.
pub const BUTTON: &str = "Add files and analyze again";
/// The line beside the button, when the collection is there.
pub const READY: &str = "Analyzes this run's collection again with AzureHound, OpenGraph or \
SharpHound files, as a new run.";
/// The line when the raw collection wasn't kept.
pub const NOT_KEPT: &str =
    "The raw collection wasn't kept. Tick Keep the raw collection next time.";
/// The line when it was kept, but is no longer where it was.
pub const GONE: &str = "The kept collection was moved or deleted, so there is nothing to add to.";
/// The line when it was kept as the latest run's, and a newer run arrived.
pub const REPLACED: &str = "Pathwarden keeps only the latest run's collection, so it deleted \
this one when a newer run arrived.";

/// The button that analyzes a run's data again with the current settings.
pub const REANALYZE_BUTTON: &str = "Re-analyze with current settings";
/// Its heading in Run details.
pub const REANALYZE_TITLE: &str = "Analyze again";
/// The line beside it, when the data is there.
pub const REANALYZE_READY: &str = "Pathwarden analyzes this run's collection again with the \
current settings, as a new run. Nothing is collected again.";
/// Settings, after a change: the latest run was analyzed with the earlier
/// settings. Two sentences: the first is in bold.
pub const REANALYZE_T0: (&str, &str) = (
    "Your latest run still uses the earlier Tier Zero.",
    "Re-analyze it to see the paths and findings with these settings. Nothing is collected again.",
);

/// The input prefix that names a run's kept collection on the command line.
pub const INPUT_PREFIX: &str = "run:";
/// `run:latest`: the environment's newest run.
pub const LATEST: &str = "latest";

/// What a run's raw collection is to "Add other data".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kept {
    /// Kept, and still there.
    Here(PathBuf),
    /// Collected here, but not kept.
    NotKept,
    /// Kept, but no longer where it was kept.
    Gone,
    /// Kept as the latest run's, and deleted when a newer run arrived.
    Replaced,
}

impl Kept {
    /// The line Run details shows beside the button.
    pub fn line(&self) -> &'static str {
        match self {
            Kept::Here(_) => READY,
            Kept::NotKept => NOT_KEPT,
            Kept::Gone => GONE,
            Kept::Replaced => REPLACED,
        }
    }

    /// The line beside "Re-analyze with current settings".
    pub fn reanalyze_line(&self) -> &'static str {
        match self {
            Kept::Here(_) => REANALYZE_READY,
            Kept::NotKept => {
                "The raw collection wasn't kept, so this run can't be analyzed again. Collect \
                 again to see the change."
            }
            Kept::Gone => {
                "The run's collection is gone, so it can't be analyzed again. Collect again to \
                 see the change."
            }
            Kept::Replaced => REPLACED,
        }
    }
}

/// Whether `r`'s collection can be analyzed again with other files: `None`
/// for a run that didn't come from a collection on this computer (an
/// upload, the demo, a run loaded from the run history), which has
/// nothing to say about it.
pub fn kept_collection(r: &RunSummary) -> Option<Kept> {
    if r.shared.is_some() || r.demo {
        return None;
    }
    let explicit = r
        .collection
        .as_ref()
        .and_then(|c| c.kept.as_deref())
        .map(str::trim)
        .filter(|k| !k.is_empty());
    let latest = r
        .kept_latest
        .as_deref()
        .map(str::trim)
        .filter(|k| !k.is_empty());
    let kept = match (explicit, latest) {
        (Some(k), _) => k,
        (None, Some(k)) => {
            let path = PathBuf::from(k);
            return Some(if !remote(k) && path.is_dir() {
                Kept::Here(path)
            } else {
                Kept::Replaced
            });
        }
        (None, None) => {
            r.collection.as_ref()?;
            return Some(Kept::NotKept);
        }
    };
    // Looking at a network path signs in to its server: never here.
    if remote(kept) {
        return Some(Kept::Gone);
    }
    let path = PathBuf::from(kept);
    Some(if path.exists() {
        Kept::Here(path)
    } else {
        Kept::Gone
    })
}

/// The run `id` (its folder ID, or the history's run ID) among `runs`;
/// `latest` is the newest run analyzed on this computer whose data is
/// still here (runs loaded from the run history are skipped), else the
/// newest local one, to say why it can't be read.
fn find<'a>(runs: &'a [RunSummary], id: &str) -> Option<&'a RunSummary> {
    if id.eq_ignore_ascii_case(LATEST) {
        let newest = |with_data: bool| {
            runs.iter()
                .filter(|r| r.shared.is_none())
                .filter(|r| !with_data || matches!(kept_collection(r), Some(Kept::Here(_))))
                .max_by_key(|r| (r.created_at, r.created_ms))
        };
        return newest(true).or_else(|| newest(false));
    }
    runs.iter().find(|r| r.id == id).or_else(|| {
        crate::workspace::looks_like_history_id(id)
            .then(|| runs.iter().find(|r| r.run_id() == id))
            .flatten()
    })
}

/// The kept collection of run `id` in `ws`'s environment, or with
/// `every_env` in any environment of the workspace: the run and the
/// folder, or why there is none, in words.
pub fn find_kept(
    ws: &Workspace,
    id: &str,
    every_env: bool,
) -> Result<(RunSummary, PathBuf), String> {
    let runs = if every_env { ws.all_runs() } else { ws.runs() };
    let Some(r) = find(&runs, id) else {
        return Err(format!("There is no run {id}."));
    };
    match kept_collection(r) {
        Some(Kept::Here(p)) => Ok((r.clone(), p)),
        Some(other) => Err(other.line().to_string()),
        None => Err("That run wasn't collected here, so there is nothing to add to.".into()),
    }
}

/// The run ID an input names with [`INPUT_PREFIX`] (`run:ID`), if it does.
pub fn input_run(p: &Path) -> Option<&str> {
    let s = p.to_str()?;
    let (head, id) = s.split_at_checked(INPUT_PREFIX.len())?;
    (head.eq_ignore_ascii_case(INPUT_PREFIX) && !id.trim().is_empty()).then(|| id.trim())
}

/// Replaces every `run:ID` among `inputs` with that run's kept collection,
/// found in `ws` (its environment, or with `every_env` any): the runs, and
/// the other inputs' names (for [`source_with`]). An input that names no
/// run, or a run whose collection is not kept, is an error.
pub fn resolve_inputs(
    inputs: &mut [PathBuf],
    ws: &Workspace,
    every_env: bool,
) -> Result<Resolved, String> {
    let mut out = Resolved::default();
    for p in inputs.iter_mut() {
        // Not a run's (or a file or folder that is really named so): read
        // as it is.
        let Some(id) = input_run(p).filter(|_| !p.exists()).map(str::to_string) else {
            out.added.push(
                p.file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| p.display().to_string()),
            );
            continue;
        };
        // The latest run is the environment's, never another's.
        let latest = id.eq_ignore_ascii_case(LATEST);
        let runs = if every_env && !latest {
            ws.all_runs()
        } else {
            ws.runs()
        };
        let Some(run) = find(&runs, &id) else {
            if latest {
                return Err(format!(
                    "{INPUT_PREFIX}{id}: this environment has no run yet."
                ));
            }
            return Err(format!("{INPUT_PREFIX}{id}: there is no run {id}."));
        };
        // Said for any command `-i` goes with, not only for adding files.
        let why = match kept_collection(run) {
            Some(Kept::Here(dir)) => {
                *p = dir;
                out.runs.push(run.clone());
                continue;
            }
            Some(Kept::NotKept) => "its raw collection wasn't kept",
            Some(Kept::Gone) => "its kept collection was moved or deleted",
            Some(Kept::Replaced) => {
                "its collection was deleted when a newer run arrived (Pathwarden keeps only the latest run's)"
            }
            None => "it has no raw collection on this computer (it wasn't collected here)",
        };
        return Err(format!(
            "{INPUT_PREFIX}{id}: {why}, so -i can't read it. {SAVED_RUN_HINT}"
        ));
    }
    Ok(out)
}

/// What `-i run:ID` says when the run has no collection to read.
pub const SAVED_RUN_HINT: &str = "A saved run is read with --run ID by summary, reach, search, \
query, path, zones suggest and zones preview; `runs show ID` shows its exposure, findings and \
plan steps, as its page does.";

/// What [`resolve_inputs`] found.
#[derive(Debug, Default)]
pub struct Resolved {
    /// The runs whose kept collections are read, in order.
    pub runs: Vec<RunSummary>,
    /// The names of the other inputs.
    pub added: Vec<String>,
}

impl Resolved {
    /// The source a saved run says it came from, and how it was collected,
    /// as the app saves a run analyzed again with other files: the first
    /// run's. `None` when no input named a run.
    pub fn saved_as(&self) -> Option<(String, Option<crate::workspace::CollectionInfo>)> {
        let r = self.runs.first()?;
        Some((source_with(&r.source, &self.added), r.collection.clone()))
    }

    /// The data a saved run keeps as the latest run's: a run's data kept so
    /// ([`RunSummary::kept_latest`]) read again alone (`inputs`, after
    /// [`resolve_inputs`]), as the app's "Re-analyze with current
    /// settings" keeps it.
    pub fn kept_latest(&self, inputs: &[PathBuf]) -> Option<String> {
        let (r, [one]) = (self.runs.first()?, inputs) else {
            return None;
        };
        let kept = r.kept_latest.as_deref()?;
        (Path::new(kept) == one.as_path() && moved_here(one)).then(|| kept.to_string())
    }
}

/// Whether any of `inputs` names a run's kept collection.
pub fn names_a_run(inputs: &[PathBuf]) -> bool {
    inputs.iter().any(|p| input_run(p).is_some())
}

/// The source of a run analyzed with other files: what was analyzed first
/// (the collection, without the files an earlier run added to it), then
/// the files.
pub fn source_with(source: &str, files: &[String]) -> String {
    let source = source.split_once(WITH).map_or(source, |(base, _)| base);
    match files {
        [] => source.to_string(),
        [one] => format!("{source}{WITH}{one}"),
        many => format!("{source}{WITH}{} other files", many.len()),
    }
}

/// What [`source_with`] puts between the collection and the files.
const WITH: &str = ", with ";

/// What "Re-analyze with current settings" can do for a run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reanalyze {
    /// Analyze its kept collection again (`from=<run>` on Analyze, `-i
    /// run:<ID>` on the command line).
    Kept,
    /// The demo: "Re-analyze the demo".
    Demo,
    /// It analyzed a folder on this computer that is still there.
    Path(String),
    /// It can't: why, in a sentence.
    Not(&'static str),
}

/// Whether `r`'s data can be analyzed again here, and how.
pub fn reanalyze_of(r: &RunSummary) -> Reanalyze {
    if r.demo {
        return Reanalyze::Demo;
    }
    match kept_collection(r) {
        Some(Kept::Here(_)) => Reanalyze::Kept,
        Some(other) => Reanalyze::Not(other.reanalyze_line()),
        None if r.shared.is_some() => Reanalyze::Not(
            "This run was loaded from the run history, so its collection isn't on this computer.",
        ),
        // A folder it read where it is (a typed path); a network path is
        // never even looked at (that would sign in to it).
        None if !crate::security::is_network_path(&r.source)
            && std::path::Path::new(&r.source).exists() =>
        {
            Reanalyze::Path(r.source.clone())
        }
        None => Reanalyze::Not(
            "The run's collection is gone, so it can't be analyzed again. Collect again to see \
             the change.",
        ),
    }
}

/// Whether looking at `p` would reach another computer: a network or
/// device path, but not `\\?\C:\...`, a local disk named the long way (as
/// a workspace may be).
fn remote(p: &str) -> bool {
    let t = p.trim().trim_matches('"').trim();
    let local_long = t.strip_prefix(r"\\?\").is_some_and(|r| {
        r.as_bytes().get(1) == Some(&b':') && r.as_bytes()[0].is_ascii_alphabetic()
    });
    crate::security::is_network_path(t) && !local_long
}

// ------------------------------------------------- the latest run's data
//
// A folder of `collections\` is deleted by this module only when Pathwarden
// moved it there itself as a run's latest data: the marker beside it
// (`<id>.pathwarden-latest`, written at the move) says so. A folder without
// one, such as a collection the user chose to keep, is never deleted here.
//
// While an analysis reads a folder, a marker beside it
// (`<id>.pathwarden-in-use-<pid>-<n>`) keeps it, for every process: a
// prune skips it and deletes it at a later prune. A marker is a stopped
// process's once its process has ended (or, when that can't be told, after
// [`IN_USE_UNKNOWN_STALE`]).
//
// Moving a folder in and saving the run that refers to it, and every
// prune, hold one lock (`collections\.pathwarden-prune.lock`), so a prune
// never reads the runs while another process is between the two. A prune
// that can't have the lock at once skips: a later one does the work.

/// The marker beside a folder Pathwarden moved into `collections\`.
const LATEST_MARK: &str = ".pathwarden-latest";
/// The prefix of an in-use marker's suffix.
const IN_USE_MARK: &str = ".pathwarden-in-use-";
/// The lock moves and prunes hold, in `collections\`.
const PRUNE_LOCK: &str = ".pathwarden-prune.lock";
/// An in-use marker whose process can't be looked at counts until this
/// old.
pub const IN_USE_UNKNOWN_STALE: std::time::Duration = std::time::Duration::from_secs(7 * 24 * 3600);
/// A marked folder no run refers to is swept only once its mark is this
/// old: the run that will refer to it may still be being saved.
pub const SWEEP_GRACE: std::time::Duration = std::time::Duration::from_secs(3600);

/// What a reader says when the folder it was about to read was deleted.
pub const READ_GONE: &str = "The run's collection was deleted just now, because a newer run \
arrived. Analyze again from the newer run.";

fn sibling(dir: &Path, suffix: &str) -> Option<PathBuf> {
    let name = dir.file_name()?.to_str()?;
    Some(dir.with_file_name(format!("{name}{suffix}")))
}

/// How long ago `p` was changed: zero when its time is in the future (a
/// clock set back), so it counts as new.
fn age(p: &Path) -> Option<std::time::Duration> {
    let t = std::fs::metadata(p).and_then(|m| m.modified()).ok()?;
    Some(t.elapsed().unwrap_or_default())
}

/// The lock moves into `collections\` and prunes hold ([`PRUNE_LOCK`]),
/// released when dropped.
#[derive(Debug)]
pub struct PruneLock {
    _file: std::fs::File,
}

impl PruneLock {
    fn open(collections: &Path) -> Option<std::fs::File> {
        std::fs::create_dir_all(collections).ok()?;
        std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(collections.join(PRUNE_LOCK))
            .ok()
    }

    /// Waits for the lock: what a save that moves a folder in holds until
    /// its run is saved. `None` when the lock file can't be opened.
    pub fn wait(collections: &Path) -> Option<PruneLock> {
        let file = Self::open(collections)?;
        file.lock().ok()?;
        Some(PruneLock { _file: file })
    }

    /// The lock if it can be had within `within`, else `None`.
    pub fn try_for(collections: &Path, within: std::time::Duration) -> Option<PruneLock> {
        let file = Self::open(collections)?;
        let until = std::time::Instant::now() + within;
        loop {
            if file.try_lock().is_ok() {
                return Some(PruneLock { _file: file });
            }
            if std::time::Instant::now() >= until {
                return None;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }
}

/// How long a prune waits for the lock before it skips.
const PRUNE_WAIT: std::time::Duration = std::time::Duration::from_millis(500);

/// Marks `dir` (in `collections\`) as moved there by Pathwarden as a run's
/// latest data: [`prune_latest`] may delete it once no run needs it.
pub fn mark_moved(dir: &Path) -> std::io::Result<()> {
    let mark = sibling(dir, LATEST_MARK).ok_or_else(|| std::io::Error::other("no name"))?;
    std::fs::write(
        mark,
        "Pathwarden moved this folder here as a run's latest data.\n",
    )
}

/// Deletes a folder just moved in for a run that wasn't saved, and its
/// mark.
pub fn discard_moved(dir: &Path) {
    let _ = std::fs::remove_dir_all(dir);
    if let Some(m) = sibling(dir, LATEST_MARK) {
        let _ = std::fs::remove_file(m);
    }
}

/// Takes the mark off a folder that leaves `collections\` (an environment
/// removed).
pub fn unmark(dir: &Path) {
    if let Some(m) = sibling(dir, LATEST_MARK) {
        let _ = std::fs::remove_file(m);
    }
}

/// Whether Pathwarden moved `dir` there itself ([`mark_moved`]).
pub fn moved_here(dir: &Path) -> bool {
    sibling(dir, LATEST_MARK).is_some_and(|m| m.is_file())
}

/// Whether an in-use marker named `name` (its suffix after the folder's
/// name) at `path` still counts: its process runs, or can't be looked at
/// and the marker is younger than [`IN_USE_UNKNOWN_STALE`].
fn marker_counts(suffix: &str, path: &Path) -> bool {
    let pid = suffix
        .strip_prefix(IN_USE_MARK)
        .and_then(|r| r.split('-').next())
        .and_then(|p| p.parse::<u32>().ok());
    if pid == Some(std::process::id()) {
        return true;
    }
    match pid.and_then(pathwarden_core::spawn::process_running) {
        Some(running) => running,
        None => age(path).is_none_or(|a| a < IN_USE_UNKNOWN_STALE),
    }
}

/// Whether an analysis (in this process or another) reads `dir` now.
/// Markers of processes that ended are removed on the way.
pub fn in_use(dir: &Path) -> bool {
    let (Some(parent), Some(name)) = (dir.parent(), dir.file_name().and_then(|n| n.to_str()))
    else {
        return false;
    };
    let prefix = format!("{name}{IN_USE_MARK}");
    let Ok(entries) = std::fs::read_dir(parent) else {
        return false;
    };
    let mut used = false;
    for e in entries.flatten() {
        let file = e.file_name().to_string_lossy().into_owned();
        let Some(rest) = file.strip_prefix(name) else {
            continue;
        };
        if !file.starts_with(&prefix) {
            continue;
        }
        if marker_counts(rest, &e.path()) {
            used = true;
        } else {
            let _ = std::fs::remove_file(e.path());
        }
    }
    used
}

/// Keeps the folders of `collections\` an analysis reads while it reads
/// them ([`in_use`]); dropped when it is done.
#[derive(Debug, Default)]
pub struct InUse {
    marks: Vec<PathBuf>,
    /// Each folder marked, and whether Pathwarden had moved it there.
    dirs: Vec<(PathBuf, bool)>,
}

impl InUse {
    /// Marks the folder of `collections` that each of `inputs` is in.
    /// Check the folders are still there with [`InUse::still_there`].
    pub fn mark(collections: &Path, inputs: &[PathBuf]) -> InUse {
        let mut out = InUse::default();
        let Ok(root) = std::fs::canonicalize(collections) else {
            return out;
        };
        let mut dirs: Vec<PathBuf> = Vec::new();
        for p in inputs {
            let Ok(real) = std::fs::canonicalize(p) else {
                continue;
            };
            if let Some(d) = real
                .ancestors()
                .find(|a| a.parent() == Some(root.as_path()))
            {
                if !dirs.iter().any(|x| x == d) {
                    dirs.push(d.to_path_buf());
                }
            }
        }
        for d in dirs {
            out.add(&d);
        }
        out
    }

    /// [`InUse::mark`], then [`InUse::still_there`]: the guard, or what to
    /// say when a prune took a folder before the marker was written.
    pub fn mark_checked(collections: &Path, inputs: &[PathBuf]) -> Result<InUse, String> {
        let guard = Self::mark(collections, inputs);
        guard.still_there()?;
        Ok(guard)
    }

    /// Marks `dir` (which may not be there yet: a folder about to be moved
    /// in).
    pub fn add(&mut self, dir: &Path) {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let ours = moved_here(dir);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let suffix = format!("{IN_USE_MARK}{}-{n}", std::process::id());
        if let Some(mark) = sibling(dir, &suffix) {
            if std::fs::write(&mark, "An analysis reads this folder now.\n").is_ok() {
                self.marks.push(mark);
                self.dirs.push((dir.to_path_buf(), ours));
            }
        }
    }

    /// Whether every folder marked is still there (and still Pathwarden's,
    /// if it was): a prune that checked before the marker was written may
    /// have deleted it. Says so in a sentence when not.
    pub fn still_there(&self) -> Result<(), String> {
        for (dir, ours) in &self.dirs {
            if !dir.is_dir() || (*ours && !moved_here(dir)) {
                return Err(READ_GONE.to_string());
            }
        }
        Ok(())
    }
}

impl Drop for InUse {
    fn drop(&mut self) {
        for m in &self.marks {
            let _ = std::fs::remove_file(m);
        }
    }
}

/// Deletes `dir` and its markers, if Pathwarden moved it there, it is in
/// `root` itself, and nothing reads it now. The folder is first renamed
/// aside, then checked again: a reader that wrote its marker meanwhile
/// gets it back, or finds it gone ([`InUse::still_there`]) and says so.
fn delete_ours(root: &Path, dir: &Path) -> bool {
    if dir.parent() != Some(root)
        || !moved_here(dir)
        || in_use(dir)
        || !std::fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir())
    {
        return false;
    }
    let Some(name) = dir.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let aside = root.join(format!(".{name}.deleting"));
    if std::fs::rename(dir, &aside).is_err() {
        return false;
    }
    if in_use(dir) {
        let _ = std::fs::rename(&aside, dir);
        return false;
    }
    unmark(dir);
    let _ = std::fs::remove_dir_all(&aside);
    true
}

/// A path as the file system names it, to compare: `None` when it isn't
/// there. Every path is compared this way, a workspace on a share or named
/// `\\?\` the long way too: these are the workspace's own folders, and a
/// path left out would read as no run's.
fn real(p: &str) -> Option<PathBuf> {
    std::fs::canonicalize(p.trim()).ok()
}

/// What the workspace's runs hold, as real paths: the collections kept for
/// good, every folder a run reads, and those the latest local run of each
/// environment reads.
struct Held {
    root: PathBuf,
    for_good: Vec<PathBuf>,
    referenced: Vec<PathBuf>,
    needed: Vec<PathBuf>,
}

fn held(ws: &Workspace, all: &[RunSummary], also_needed: Option<&RunSummary>) -> Option<Held> {
    let root = std::fs::canonicalize(ws.collections_dir()).ok()?;
    // The latest local run of every environment: a run analyzed again may
    // have gone to another environment than its data's first, and a run
    // loaded from the history (a teammate's) never takes this computer's
    // latest data's place.
    let reg = ws.registry();
    let mut latest: std::collections::HashMap<String, &RunSummary> = Default::default();
    for r in all.iter().filter(|r| r.shared.is_none()) {
        let e = crate::environments::run_env(&reg, r);
        let newer = latest
            .get(&e)
            .is_none_or(|l| (r.created_at, r.created_ms) > (l.created_at, l.created_ms));
        if newer {
            latest.insert(e, r);
        }
    }
    Some(Held {
        root,
        for_good: all
            .iter()
            .filter_map(|r| r.collection.as_ref()?.kept.as_deref())
            .filter_map(real)
            .collect(),
        referenced: all
            .iter()
            .flat_map(RunSummary::kept_dirs)
            .filter_map(real)
            .collect(),
        needed: latest
            .values()
            .copied()
            .chain(also_needed)
            .flat_map(RunSummary::kept_dirs)
            .filter_map(real)
            .collect(),
    })
}

/// Deletes the data kept for runs that are no longer their environment's
/// latest ([`RunSummary::kept_latest`]), now that `newest` arrived, and
/// the folders a crash left behind ([`sweep`]). A folder is deleted only
/// when Pathwarden moved it there ([`moved_here`]), no run holds it as a
/// collection kept for good, no environment's latest local run reads it,
/// and no analysis reads it now ([`in_use`]; a later prune tries again).
/// Skipped when another process holds the lock ([`PruneLock`]). Returns
/// how many were deleted.
pub fn prune_latest(ws: &Workspace, newest: &RunSummary) -> usize {
    match PruneLock::try_for(&ws.collections_dir(), PRUNE_WAIT) {
        Some(lock) => prune_latest_locked(ws, newest, &lock),
        None => 0,
    }
}

/// [`prune_latest`] under a lock the caller already holds (a save that
/// moved its data in).
pub fn prune_latest_locked(ws: &Workspace, newest: &RunSummary, _lock: &PruneLock) -> usize {
    // Read under the lock: no save is between its move and its summary.
    let all = ws.all_runs();
    let Some(h) = held(ws, &all, Some(newest)) else {
        return 0;
    };
    let mut deleted = 0;
    let mut seen: Vec<PathBuf> = Vec::new();
    for r in &all {
        let Some(dir) = r.kept_latest.as_deref().filter(|k| !k.trim().is_empty()) else {
            continue;
        };
        let Some(dir) = real(dir) else { continue };
        if seen.contains(&dir) || h.needed.contains(&dir) || h.for_good.contains(&dir) {
            continue;
        }
        seen.push(dir.clone());
        if delete_ours(&h.root, &dir) {
            deleted += 1;
        }
    }
    deleted + sweep(&h)
}

/// Deletes the folders of `collections\` Pathwarden moved there that no
/// run refers to (a crash between the move and the run's save, a run
/// removed while its folder was read), once their mark is older than
/// [`SWEEP_GRACE`].
fn sweep(h: &Held) -> usize {
    let Ok(entries) = std::fs::read_dir(&h.root) else {
        return 0;
    };
    let mut deleted = 0;
    for e in entries.flatten() {
        let path = e.path();
        let name = e.file_name().to_string_lossy().into_owned();
        if !crate::workspace::valid_run_id(&name)
            || h.referenced.contains(&path)
            || h.needed.contains(&path)
            || h.for_good.contains(&path)
        {
            continue;
        }
        let old = sibling(&path, LATEST_MARK)
            .and_then(|m| age(&m))
            .is_some_and(|a| a >= SWEEP_GRACE);
        if old && delete_ours(&h.root, &path) {
            deleted += 1;
        }
    }
    deleted
}

/// Deletes the data kept as `removed`'s latest, now that the run is gone,
/// with the same guards as [`prune_latest`]: never while another run
/// refers to it or an analysis reads it, and not while another process
/// holds the lock (a later prune's sweep does it then).
pub fn remove_kept_latest(ws: &Workspace, removed: &RunSummary) -> bool {
    let Some(dir) = removed
        .kept_latest
        .as_deref()
        .filter(|k| !k.trim().is_empty())
        .and_then(real)
    else {
        return false;
    };
    let Some(_lock) = PruneLock::try_for(&ws.collections_dir(), PRUNE_WAIT) else {
        return false;
    };
    let all: Vec<RunSummary> = ws
        .all_runs()
        .into_iter()
        .filter(|r| r.id != removed.id)
        .collect();
    let Some(h) = held(ws, &all, None) else {
        return false;
    };
    !h.referenced.contains(&dir) && !h.for_good.contains(&dir) && delete_ours(&h.root, &dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workspace::CollectionInfo;

    /// A fresh, empty folder for one test.
    fn temp(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("pathwarden-add-data-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn collected(kept: Option<String>) -> RunSummary {
        let p: pathwarden_core::state::HistoryPoint = serde_json::from_value(serde_json::json!({
            "version": 1, "run_id": "r1", "at": 1, "collected_at": null,
            "tier_zero_exposure_percent": 1.0, "tier_zero_exposed": 1,
            "tier_zero_population": 100, "tier_zero_objects": 1,
            "protection_score": null,
            "findings": {"attack_path": 0, "hygiene": 0, "suppressed": 0,
                "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
            "changes": {"new": 0, "open": 0, "regressed": 0, "suppressed": 0,
                "resolved": 0},
            "recorded_by": "app",
        }))
        .unwrap();
        let mut r = crate::history_ui::point_summary(&p, &[]);
        r.id = "20261105-101500-abcdef".into();
        r.source = "Collected from contoso.local (Full, built-in)".into();
        r.domains = vec!["CONTOSO.LOCAL".into()];
        r.collection = Some(CollectionInfo {
            method: "builtin".into(),
            scope: "all".into(),
            domain: "contoso.local".into(),
            server: None,
            ldaps: false,
            current_user: true,
            warnings: Vec::new(),
            kept,
            kerberos_only: None,
            smb_signing: None,
            domains: Vec::new(),
            read_started: None,
            plain_allowed: false,
            plain_fallback: false,
            trusted_servers: Default::default(),
        });
        r
    }

    #[test]
    fn what_a_run_can_add_to() {
        let dir = temp("what");
        let here = collected(Some(dir.display().to_string()));
        assert_eq!(kept_collection(&here), Some(Kept::Here(dir.clone())));
        assert_eq!(kept_collection(&here).unwrap().line(), READY);
        let gone = collected(Some(dir.join("moved").display().to_string()));
        assert_eq!(kept_collection(&gone), Some(Kept::Gone));
        let not_kept = collected(None);
        assert_eq!(kept_collection(&not_kept), Some(Kept::NotKept));
        assert!(NOT_KEPT.contains("Tick Keep the raw collection next time."));
        // Never looked at: a network path.
        let unc = collected(Some(r"\\fileserver\share\collection".into()));
        assert_eq!(kept_collection(&unc), Some(Kept::Gone));
        // An upload, the demo: nothing to say.
        let mut upload = collected(None);
        upload.collection = None;
        assert_eq!(kept_collection(&upload), None);
        let mut demo = collected(Some(dir.display().to_string()));
        demo.demo = true;
        assert_eq!(kept_collection(&demo), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_latest_runs_data_is_kept_until_a_newer_run() {
        let root = temp("latest");
        let ws = Workspace::open(&root).unwrap();
        let collections = ws.collections_dir();
        let dir = |name: &str| {
            let d = collections.join(name);
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("x.json"), "{}").unwrap();
            d
        };
        let run = |id: &str, at: i64, kept: Option<&PathBuf>, latest: Option<&PathBuf>| {
            let mut r = collected(kept.map(|k| k.display().to_string()));
            r.id = id.into();
            r.created_at = at;
            r.kept_latest = latest.map(|k| k.display().to_string());
            ws.save_run(&r, "<html></html>").unwrap();
            r
        };
        let (a, b, c) = (dir("a"), dir("b"), dir("c"));
        for d in [&a, &b, &c] {
            mark_moved(d).unwrap();
        }
        let chosen = dir("chosen");
        // Outside the collections folder: never deleted.
        let outside = root.join("elsewhere");
        std::fs::create_dir_all(&outside).unwrap();
        let ra = run("20261105-101500-aaaaaa", 10, None, Some(&a));
        let _kept = run("20261105-101600-cccccc", 11, Some(&chosen), None);
        let _out = run("20261105-101700-dddddd", 12, None, Some(&outside));
        let rb = run("20261105-101800-bbbbbb", 13, None, Some(&b));
        assert_eq!(kept_collection(&ra), Some(Kept::Here(a.clone())));
        assert_eq!(reanalyze_of(&rb), Reanalyze::Kept);
        // Analyzed again from b: b stays, a goes.
        let rc = run("20261105-101900-eeeeee", 14, None, Some(&b));
        assert_eq!(prune_latest(&ws, &rc), 1);
        assert!(!a.exists() && b.exists() && chosen.exists() && outside.exists() && c.exists());
        assert_eq!(kept_collection(&ra), Some(Kept::Replaced));
        assert_eq!(Kept::Replaced.line(), REPLACED);
        assert_eq!(reanalyze_of(&ra), Reanalyze::Not(REPLACED));
        // `run:latest` names the newest run of the environment.
        let mut inputs = vec![PathBuf::from("run:latest")];
        let found = resolve_inputs(&mut inputs, &ws, true).unwrap();
        assert_eq!(inputs, std::slice::from_ref(&b));
        assert_eq!(found.runs[0].id, rc.id);
        assert_eq!(found.kept_latest(&inputs), Some(b.display().to_string()));
        // A newer run with its own data: b goes too.
        let rd = run("20261105-102000-ffffff", 15, None, Some(&c));
        prune_latest(&ws, &rd);
        assert!(!b.exists() && c.exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A workspace with runs saved in it, for the guards below.
    struct Lab {
        root: PathBuf,
        ws: Workspace,
    }

    impl Lab {
        fn new(name: &str) -> Lab {
            let root = temp(name);
            let ws = Workspace::open(&root).unwrap();
            std::fs::create_dir_all(ws.collections_dir()).unwrap();
            Lab { root, ws }
        }
        fn dir(&self, name: &str, ours: bool) -> PathBuf {
            let d = self.ws.collections_dir().join(name);
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("x.json"), "{}").unwrap();
            if ours {
                mark_moved(&d).unwrap();
            }
            d
        }
        fn run(&self, id: &str, at: i64, kept: Option<&Path>, latest: Option<&Path>) -> RunSummary {
            let mut r = collected(kept.map(|k| k.display().to_string()));
            r.id = id.into();
            r.created_at = at;
            r.kept_latest = latest.map(|k| k.display().to_string());
            self.ws.save_run(&r, "<html></html>").unwrap();
            r
        }
    }

    impl Drop for Lab {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    /// A collection kept for good is never deleted, even when a later run
    /// read it by a typed path and so refers to it as its latest data.
    #[test]
    fn a_collection_kept_for_good_is_never_pruned() {
        let l = Lab::new("for-good");
        let k = l.dir("20261105-100000-aaaaaa", false);
        l.run("20261105-100000-aaaaaa", 10, Some(&k), None);
        l.run("20261105-100100-bbbbbb", 11, None, Some(&k));
        // Even marked as Pathwarden's, a run holds it for good.
        let k2 = l.dir("20261105-100200-cccccc", true);
        l.run("20261105-100200-cccccc", 12, Some(&k2), None);
        l.run("20261105-100300-dddddd", 13, None, Some(&k2));
        let newest = l.run("20261105-100400-eeeeee", 14, None, None);
        prune_latest(&l.ws, &newest);
        assert!(k.is_dir() && k2.is_dir());
        // Removing the run that read it by path leaves it too.
        assert!(l.ws.delete_run("20261105-100100-bbbbbb").unwrap());
        assert!(k.is_dir());
    }

    /// A folder an analysis reads (in any process) is kept, and goes at a
    /// later prune; a marker a stopped process left is ignored.
    #[test]
    fn a_folder_being_read_is_kept_until_a_later_prune() {
        let l = Lab::new("in-use");
        let d = l.dir("20261105-100000-aaaaaa", true);
        l.run("20261105-100000-aaaaaa", 10, None, Some(&d));
        let newest = l.run("20261105-100100-bbbbbb", 11, None, None);
        let reading = InUse::mark(&l.ws.collections_dir(), &[d.join("x.json")]);
        assert!(in_use(&d));
        assert_eq!(prune_latest(&l.ws, &newest), 0);
        assert!(d.is_dir());
        drop(reading);
        assert!(!in_use(&d));
        // A marker of a process that has ended no longer counts.
        let stale = l.ws.collections_dir().join(format!(
            "20261105-100000-aaaaaa.pathwarden-in-use-{}-1",
            dead_pid()
        ));
        std::fs::write(&stale, "").unwrap();
        assert!(!in_use(&d));
        std::fs::write(&stale, "").unwrap();
        assert_eq!(prune_latest(&l.ws, &newest), 1);
        assert!(!d.exists() && !stale.exists());
        assert!(!moved_here(&d), "its mark goes with it");
    }

    /// Folders Pathwarden moved in that no run refers to (a crash before
    /// the run was saved) are swept; nothing without the mark is.
    #[test]
    fn orphans_are_swept_only_with_the_mark() {
        let l = Lab::new("sweep");
        let orphan = l.dir("20261105-100000-aaaaaa", true);
        let foreign = l.dir("20261105-100100-bbbbbb", false);
        let named = l.dir("my-collection", true);
        let busy = l.dir("20261105-100200-cccccc", true);
        let young = l.dir("20261105-100250-eeeeee", true);
        for d in [&orphan, &named, &busy] {
            set_age(
                &d.with_file_name(format!(
                    "{}.pathwarden-latest",
                    d.file_name().unwrap().to_string_lossy()
                )),
                2 * 3600,
            );
        }
        let _reading = InUse::mark(&l.ws.collections_dir(), std::slice::from_ref(&busy));
        let newest = l.run("20261105-100300-dddddd", 13, None, None);
        assert_eq!(prune_latest(&l.ws, &newest), 1);
        assert!(
            young.is_dir(),
            "within the grace period: a run may be being saved"
        );
        assert!(!orphan.exists());
        assert!(foreign.is_dir() && named.is_dir() && busy.is_dir());
    }

    /// A process that has run and ended: its ID.
    fn dead_pid() -> u32 {
        let mut c = if cfg!(windows) {
            let mut c = std::process::Command::new("cmd");
            c.args(["/C", "exit"]);
            c
        } else {
            std::process::Command::new("true")
        };
        let mut child = c.spawn().unwrap();
        let pid = child.id();
        child.wait().unwrap();
        pid
    }

    /// Sets `p`'s time `secs` seconds back (forward, when negative).
    fn set_age(p: &Path, secs: i64) {
        let now = std::time::SystemTime::now();
        let d = std::time::Duration::from_secs(secs.unsigned_abs());
        let t = if secs >= 0 { now - d } else { now + d };
        std::fs::File::options()
            .write(true)
            .open(p)
            .unwrap()
            .set_modified(t)
            .unwrap();
    }

    /// A marker whose process can't be told counts by its age: one dated
    /// in the future (a clock set back) is new, one older than a week is a
    /// stopped process's.
    #[test]
    fn markers_of_unknown_processes_count_by_age() {
        let l = Lab::new("unknown-pid");
        let d = l.dir("20261105-100000-aaaaaa", true);
        let m =
            l.ws.collections_dir()
                .join("20261105-100000-aaaaaa.pathwarden-in-use-x-1");
        std::fs::write(&m, "").unwrap();
        set_age(&m, -3600);
        assert!(in_use(&d), "a time in the future is new");
        set_age(&m, 8 * 24 * 3600);
        assert!(!in_use(&d));
        assert!(!m.exists());
        // This process's own marker counts while it is there.
        let mine = InUse::mark(&l.ws.collections_dir(), std::slice::from_ref(&d));
        assert!(in_use(&d));
        drop(mine);
    }

    /// A reader whose folder a prune took before its marker was written
    /// says so, in a sentence; a reader marked first keeps it.
    #[test]
    fn a_reader_finds_out_its_folder_went() {
        let l = Lab::new("reader");
        let d = l.dir("20261105-100000-aaaaaa", true);
        l.run("20261105-100000-aaaaaa", 10, None, Some(&d));
        let first = InUse::mark_checked(&l.ws.collections_dir(), std::slice::from_ref(&d)).unwrap();
        // While read, a prune keeps it, even renamed aside and back.
        let newest = l.run("20261105-100100-bbbbbb", 11, None, None);
        assert_eq!(prune_latest(&l.ws, &newest), 0);
        assert!(d.is_dir() && moved_here(&d));
        // Its mark taken (deleted meanwhile): the reader says so.
        let late = InUse::mark(&l.ws.collections_dir(), std::slice::from_ref(&d));
        unmark(&d);
        assert_eq!(late.still_there().unwrap_err(), READ_GONE);
        drop(first);
    }

    /// A teammate's run loaded from the history never takes the place of
    /// this computer's latest data.
    #[test]
    fn a_shared_run_doesnt_evict_local_latest_data() {
        let l = Lab::new("shared");
        let d = l.dir("20261105-100000-aaaaaa", true);
        l.run("20261105-100000-aaaaaa", 10, None, Some(&d));
        let mut theirs = collected(None);
        theirs.id = "20261105-100100-bbbbbb".into();
        theirs.created_at = 20;
        theirs.shared = Some(
            serde_json::from_value(serde_json::json!({
                "remote": "https://git.example.test/history.git",
                "recorded_from": "cli", "pathwarden": "1.0.0",
                "mirrored_at": 20, "manifest_sha256": "0"
            }))
            .unwrap(),
        );
        l.ws.save_run(&theirs, "<html></html>").unwrap();
        prune_latest(&l.ws, &theirs);
        assert!(d.is_dir());
    }

    /// A workspace named the long way (`\\?\C:\...`): the latest data of
    /// each environment is still recognised, never swept.
    #[cfg(windows)]
    #[test]
    fn a_long_named_workspace_keeps_its_latest_data() {
        let plain = temp("long");
        let root = PathBuf::from(format!(r"\\?\{}", plain.display()));
        let ws = Workspace::open(&root).unwrap();
        let d = ws.collections_dir().join("20261105-100000-aaaaaa");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("x.json"), "{}").unwrap();
        mark_moved(&d).unwrap();
        set_age(
            &d.with_file_name("20261105-100000-aaaaaa.pathwarden-latest"),
            2 * 3600,
        );
        let mut r = collected(None);
        r.id = "20261105-100000-aaaaaa".into();
        r.created_at = 10;
        r.kept_latest = Some(d.display().to_string());
        ws.save_run(&r, "<html></html>").unwrap();
        assert_eq!(kept_collection(&r), Some(Kept::Here(d.clone())));
        assert_eq!(prune_latest(&ws, &r), 0);
        assert!(d.is_dir(), "the latest run's data stays");
        let _ = std::fs::remove_dir_all(&plain);
    }

    /// Deleting a run deletes the data it kept as the latest run's, unless
    /// another run reads it.
    #[test]
    fn a_deleted_runs_latest_data_goes_with_it() {
        let l = Lab::new("delete");
        let shared = l.dir("20261105-100000-aaaaaa", true);
        l.run("20261105-100000-aaaaaa", 10, None, Some(&shared));
        l.run("20261105-100100-bbbbbb", 11, None, Some(&shared));
        assert!(l.ws.delete_run("20261105-100100-bbbbbb").unwrap());
        assert!(shared.is_dir(), "the other run reads it");
        assert!(l.ws.delete_run("20261105-100000-aaaaaa").unwrap());
        assert!(!shared.exists());
    }

    #[test]
    fn inputs_name_runs() {
        assert_eq!(
            input_run(Path::new("run:20261105-101500-abcdef")),
            Some("20261105-101500-abcdef")
        );
        assert_eq!(input_run(Path::new("RUN:x")), Some("x"));
        assert_eq!(input_run(Path::new("run:")), None);
        assert_eq!(input_run(Path::new("runs/x.json")), None);
        assert_eq!(input_run(Path::new("demo:")), None);
        assert!(names_a_run(&["a.zip".into(), "run:x".into()]));
        assert!(!names_a_run(&["a.zip".into()]));
    }

    #[test]
    fn sources_say_what_was_added() {
        let s = "Collected from contoso.local (Full, built-in)";
        assert_eq!(source_with(s, &[]), s);
        assert_eq!(
            source_with(s, &["contoso-azurehound.json".into()]),
            "Collected from contoso.local (Full, built-in), with contoso-azurehound.json"
        );
        assert_eq!(
            source_with(s, &["a.json".into(), "b.json".into()]),
            "Collected from contoso.local (Full, built-in), with 2 other files"
        );
        // Added to again: the collection, with the files added now.
        assert_eq!(
            source_with(
                "Collected from contoso.local (Full, built-in), with a.json",
                &["b.json".into()]
            ),
            "Collected from contoso.local (Full, built-in), with b.json"
        );
    }

    #[test]
    fn runs_are_found_in_the_workspace() {
        let root = temp("find");
        let ws = Workspace::open(&root).unwrap();
        let kept = root.join("collections").join("x");
        std::fs::create_dir_all(&kept).unwrap();
        let r = collected(Some(kept.display().to_string()));
        ws.save_run(&r, "<html></html>").unwrap();
        let mut not_kept = collected(None);
        not_kept.id = "20261105-111500-fedcba".into();
        ws.save_run(&not_kept, "<html></html>").unwrap();

        let (found, dir) = find_kept(&ws, &r.id, true).unwrap();
        assert_eq!(
            (found.id.as_str(), dir.as_path()),
            (r.id.as_str(), kept.as_path())
        );
        assert_eq!(find_kept(&ws, &not_kept.id, true).unwrap_err(), NOT_KEPT);
        assert_eq!(
            find_kept(&ws, "20990101-000000-000000", true).unwrap_err(),
            "There is no run 20990101-000000-000000."
        );

        let mut inputs = vec![
            PathBuf::from("contoso-azurehound.json"),
            PathBuf::from(format!("run:{}", r.id)),
        ];
        let found = resolve_inputs(&mut inputs, &ws, true).unwrap();
        assert_eq!(inputs[1], kept);
        assert_eq!(found.added, ["contoso-azurehound.json"]);
        let (source, collection) = found.saved_as().unwrap();
        assert_eq!(
            source,
            "Collected from contoso.local (Full, built-in), with contoso-azurehound.json"
        );
        assert_eq!(collection, r.collection);
        let mut bad = vec![PathBuf::from(format!("run:{}", not_kept.id))];
        let e = resolve_inputs(&mut bad, &ws, true).unwrap_err();
        assert!(
            e.starts_with("run:20261105-111500-fedcba: its raw collection wasn't kept"),
            "{e}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
