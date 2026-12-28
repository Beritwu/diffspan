//! Directory watch monitor: durable, gap-aware reconciliation of raw
//! filesystem watch notifications into verified content changes.
//!
//! The monitor turns unordered, possibly duplicated watch notifications into
//! an ordered stream of [`ReconciledWatchChange`] verdicts whose revisions are
//! always verified against live disk bytes via [`ContentRevision::of_bytes`].
//!
//! Design rules enforced here:
//!
//! * **No false deletes.** A file that disappears from knowledge because its
//!   enclosing directory could not be read is reported as
//!   [`ObservedChangeKind::UnknownGap`], never as
//!   [`ObservedChangeKind::Removed`].
//! * **No fabricated history.** Only the current on-disk revision is ever
//!   reported; intermediate overwrites between checkpoints are never
//!   reconstructed.
//! * **Explicit gaps.** Pausing records an explicit gap marker so callers know
//!   events observed during the pause may be missing, and catch-up rescans
//!   record the reason they were needed.
//! * **Excluded prefixes are invisible.** Events for excluded subdirectories
//!   are dropped completely: they emit zero changes and never touch
//!   known-revision knowledge.
//!
//! Checkpoints use deterministic hex-tagged line records so a restarted
//! process can resume cleanly with zero external serialization dependencies.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use diff_core::ContentRevision;
use notify::event::{ModifyKind, RenameMode};
use notify::{
    Config as NotifyConfig, Event as NotifyEvent, EventKind as NotifyEventKind, RecommendedWatcher,
    RecursiveMode, Watcher as NotifyWatcher,
};
use serde::{Deserialize, Serialize};

/// Lifecycle state of a watch subscription.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WatchState {
    /// Actively consuming watch events.
    Active,
    /// Intentionally paused. Events are rejected while paused;
    /// [`WatchSubscription::resume`] records an explicit gap marker because
    /// events observed during the pause may be missing.
    Paused,
    /// Permanently stopped and released. Further event intake is rejected
    /// cleanly with an error.
    Stopped,
    /// The underlying watch handle requires reauthentication (for example for
    /// remote or credential-backed roots) before it can deliver events.
    ReauthRequired,
}

/// Kind of a raw filesystem watch notification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MonitorEventKind {
    /// An existing file's content changed.
    Modify,
    /// A new file appeared.
    Create,
    /// A file was deleted.
    Remove,
    /// An editor-style atomic save: a temporary file was written and renamed
    /// over the target. The live bytes at the target path are authoritative.
    AtomicTempReplace,
    /// A batch rename whose source path is recorded in `from`.
    BatchRename {
        /// Relative path (root-relative, `/`-separated) the entry was moved
        /// from.
        from: String,
    },
}

/// One raw watch notification as delivered by an OS watch backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawWatchEvent {
    /// Monotonic sequence number assigned by the watch backend. Numbering
    /// starts at 1. Events with a sequence number at or below the
    /// subscription's last processed sequence number are duplicates or stale
    /// and are coalesced away.
    pub seq: u64,
    /// Root-relative path of the affected entry, `/`-separated. Backslashes
    /// and a leading `./` are normalized away on ingest.
    pub rel_path: String,
    /// What the watch backend believes happened.
    pub kind: MonitorEventKind,
    /// Optional source path for rename-like events, `/`-separated. Takes
    /// precedence over [`MonitorEventKind::BatchRename::from`] when present.
    pub from_path: Option<String>,
}

/// Verified change verdict produced by reconciling watch knowledge against
/// live disk bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ObservedChangeKind {
    /// The file exists and its verified revision differs from the known
    /// revision (or the file is newly observed).
    Updated,
    /// The file is known but verifiably absent from a fully readable
    /// directory tree.
    ///
    /// This verdict is never emitted for files whose enclosing directory was
    /// unreadable; those become [`ObservedChangeKind::UnknownGap`] instead.
    Removed,
    /// The entry was moved: it no longer exists under its old name.
    /// `from` is the normalized source path.
    MovedFrom {
        /// Normalized root-relative source path of the moved entry.
        from: String,
    },
    /// A subtree could not be observed, so no verdict about its contents is
    /// possible. `reason` explains the gap.
    UnknownGap {
        /// Human-readable explanation of why the subtree is unknown.
        reason: String,
    },
}

/// One reconciled change paired with the verified revision of the live file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconciledWatchChange {
    /// Root-relative path of the affected entry, `/`-separated. Empty for
    /// whole-subscription gaps (for example the gap recorded by a catch-up
    /// rescan's `missed_reason`).
    pub rel_path: String,
    /// The verified verdict for this entry.
    pub kind: ObservedChangeKind,
    /// Verified revision of the live file, or `None` when the file is absent
    /// or unreadable.
    pub revision: Option<ContentRevision>,
    /// True when the live file could be read and hashed.
    pub readable: bool,
}

/// Durable knowledge state of a subscription, persisted between restarts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchCheckpoint {
    /// Identifier of the subscription this checkpoint belongs to.
    pub subscription_id: String,
    /// Display string of the watched root at checkpoint time.
    pub root_path: String,
    /// Excluded path prefixes; events and walks skip them completely.
    pub exclude_prefixes: Vec<String>,
    /// Lifecycle state captured at checkpoint time.
    pub state: WatchState,
    /// Highest watch sequence number processed so far.
    pub last_seq: u64,
    /// Explicit gap markers (pause notes, rescan reasons) recorded so callers
    /// know which windows may hold missing events.
    pub gap_markers: Vec<String>,
    /// Last verified revision per known root-relative path.
    pub known_revisions: BTreeMap<String, ContentRevision>,
    /// Directories that were unreadable during the latest catch-up rescan.
    pub unreadable_dirs: Vec<String>,
    /// True once [`WatchSubscription::stop_and_release`] has run.
    pub handle_released: bool,
}

/// Result of one event-intake or catch-up-rescan cycle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchPollOutcome {
    /// Reconciled changes produced by this cycle, in sequence order (event
    /// intake) or by walk order (catch-up rescan).
    pub changes: Vec<ReconciledWatchChange>,
    /// Number of raw events coalesced away as duplicates or stale
    /// (sequence number at or below the last processed one).
    pub coalesced_count: usize,
    /// True when a hole was detected in the watch sequence numbers.
    pub gap_detected: bool,
    /// True when this outcome came from a catch-up rescan rather than event
    /// intake.
    pub rescan_performed: bool,
    /// Snapshot of the subscription's durable knowledge after this cycle.
    pub checkpoint: WatchCheckpoint,
}

/// Normalize a root-relative path: `/`-separated, no leading `./`, no leading
/// `/`, no empty segments.
fn normalize_rel(path: &str) -> String {
    let trimmed = path.replace('\\', "/");
    let mut out = String::with_capacity(trimmed.len());
    let mut at_segment_start = true;
    for segment in trimmed.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if !at_segment_start {
            out.push('/');
        }
        out.push_str(segment);
        at_segment_start = false;
    }
    out
}

/// True when `rel` is `prefix` itself or lives inside `prefix/`.
fn is_within(rel: &str, prefix: &str) -> bool {
    !prefix.is_empty() && (rel == prefix || rel.starts_with(&format!("{prefix}/")))
}

/// True when `rel` matches any excluded prefix. Matching is exact-segment:
/// `ignored` excludes `ignored` and `ignored/x` but not `ignored2`.
fn is_excluded(rel: &str, prefixes: &[String]) -> bool {
    let rel_norm = rel.replace('\\', "/");
    let rel_trim = rel_norm.trim_matches('/');
    let case_insensitive = cfg!(any(windows, target_os = "macos"));
    prefixes.iter().any(|prefix| {
        let prefix_norm = prefix.replace('\\', "/");
        let prefix_trim = prefix_norm.trim_matches('/');
        if prefix_trim.is_empty() {
            return false;
        }
        let matches_exact = if case_insensitive {
            rel_trim.eq_ignore_ascii_case(prefix_trim)
        } else {
            rel_trim == prefix_trim
        };
        if matches_exact {
            return true;
        }
        let Some(head) = rel_trim.get(..prefix_trim.len()) else {
            return false;
        };
        let head_matches = if case_insensitive {
            head.eq_ignore_ascii_case(prefix_trim)
        } else {
            head == prefix_trim
        };
        head_matches && rel_trim.as_bytes().get(prefix_trim.len()) == Some(&b'/')
    })
}

/// Verification strategy used when polling [`LiveOsDirectoryWatcher`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WatchVerifyMode {
    /// Routine low-overhead scan that reuses cached digest when size + mtime stamp matches.
    IncrementalStamp,
    /// Explicit verification that recomputes file content hash even when size + mtime match (catches G19 rewrites).
    ForceHashVerify,
}

/// Hard recursion depth cap for directory walks so even exotic directory
/// cycles terminate safely instead of exhausting the stack.
pub const MAX_WATCH_DEPTH: usize = 128;

/// True when a single path segment is one of the always-excluded internal/export/VCS directories.
pub fn is_hard_excluded_segment(segment: &str) -> bool {
    segment.eq_ignore_ascii_case(".git")
        || segment.eq_ignore_ascii_case(".diffspan-fts")
        || segment.eq_ignore_ascii_case("_clean_export")
        || segment.eq_ignore_ascii_case("sanitized_exports")
        || segment.eq_ignore_ascii_case("offline-cache")
}

/// True when any slash-separated segment in `rel` is a hard-excluded directory.
pub fn has_hard_excluded_segment(rel: &str) -> bool {
    rel.split('/').any(is_hard_excluded_segment)
}

/// True when `rel` matches any user-configured excluded prefix (exact-segment matching).
pub fn is_excluded_rel_path(rel: &str, prefixes: &[String]) -> bool {
    is_excluded(rel, prefixes)
}

/// True when metadata describes a symlink or, on Windows, any reparse point
/// (which includes NTFS directory junctions created with `mklink /J`).
#[cfg(windows)]
fn is_link_like(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

/// True when metadata describes a symbolic link.
#[cfg(not(windows))]
fn is_link_like(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

/// Identity used for cycle detection during recursive walks: the canonical
/// path when resolvable, otherwise the lexical path.
fn directory_identity(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Validate that `root` is a real directory and not itself a symlink or
/// reparse point. Only `root` is inspected with `symlink_metadata`, so a real
/// directory whose ancestor components contain junctions or symlinks (common
/// for Windows temporary paths) remains watchable.
fn validate_watch_root(root: &Path) -> Result<(), String> {
    let metadata = fs::symlink_metadata(root)
        .map_err(|e| format!("cannot stat watch root '{}': {e}", root.display()))?;
    if is_link_like(&metadata) {
        return Err(format!(
            "watch root '{}' is a symlink or reparse point; refusing to follow links",
            root.display()
        ));
    }
    if !metadata.is_dir() {
        return Err(format!(
            "watch root '{}' is not a directory",
            root.display()
        ));
    }
    Ok(())
}

/// Build the checkpoint file name for a subscription id. Characters outside
/// `[A-Za-z0-9_-]` are replaced with `_` so the id can never escape the state
/// directory. (Two ids differing only in replaced characters would collide;
/// callers should keep ids filesystem-safe.)
fn checkpoint_file_name(subscription_id: &str) -> String {
    let mut name = String::with_capacity(subscription_id.len() + 5);
    for ch in subscription_id.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            name.push(ch);
        } else {
            name.push('_');
        }
    }
    name.push_str(".json");
    name
}

/// Compare two paths for checkpoint-root equality, falling back to canonical
/// comparison when the literal strings differ.
fn paths_match(stored: &Path, current: &Path) -> bool {
    if stored == current {
        return true;
    }
    match (stored.canonicalize(), current.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// A durable watch subscription over a local directory root.
///
/// # Example
///
/// ```no_run
/// use diff_local::watch_monitor::WatchSubscription;
/// # fn demo() -> Result<(), String> {
/// let sub = WatchSubscription::new(
///     "demo",
///     std::path::Path::new("/watched/root"),
///     Vec::new(),
/// )?;
/// let _ = sub.state();
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct WatchSubscription {
    subscription_id: String,
    root: PathBuf,
    exclude_prefixes: Vec<String>,
    state: WatchState,
    last_seq: u64,
    gap_markers: Vec<String>,
    known_revisions: BTreeMap<String, ContentRevision>,
    unreadable_dirs: Vec<String>,
    handle_released: bool,
}

impl WatchSubscription {
    /// Create a subscription and seed known-revision knowledge with a
    /// baseline walk of the root (excluding excluded prefixes).
    ///
    /// # Errors
    ///
    /// Returns an error when the id is empty or the root does not exist as a
    /// directory.
    pub fn new(
        subscription_id: &str,
        root: &Path,
        exclude_prefixes: Vec<String>,
    ) -> Result<Self, String> {
        if subscription_id.is_empty() {
            return Err("subscription id must not be empty".to_string());
        }
        validate_watch_root(root)?;
        let exclude_prefixes: Vec<String> = exclude_prefixes
            .into_iter()
            .map(|p| normalize_rel(&p))
            .filter(|p| !p.is_empty())
            .collect();
        let mut subscription = Self {
            subscription_id: subscription_id.to_string(),
            root: root.to_path_buf(),
            exclude_prefixes,
            state: WatchState::Active,
            last_seq: 0,
            gap_markers: Vec::new(),
            known_revisions: BTreeMap::new(),
            unreadable_dirs: Vec::new(),
            handle_released: false,
        };
        let (files, _unreadable) = subscription.walk_snapshot(&[]);
        subscription.known_revisions = files;
        Ok(subscription)
    }

    /// Identifier of this subscription.
    pub fn subscription_id(&self) -> &str {
        &self.subscription_id
    }

    /// Watched root directory.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Current lifecycle state.
    pub fn state(&self) -> WatchState {
        self.state.clone()
    }

    /// Highest watch sequence number processed so far.
    pub fn last_seq(&self) -> u64 {
        self.last_seq
    }

    /// Explicit gap markers recorded by pauses and catch-up rescans.
    pub fn gap_markers(&self) -> &[String] {
        &self.gap_markers
    }

    /// Last verified revision per known root-relative path.
    pub fn known_revisions(&self) -> &BTreeMap<String, ContentRevision> {
        &self.known_revisions
    }

    /// True once the watch handle has been released via
    /// [`WatchSubscription::stop_and_release`].
    pub fn handle_released(&self) -> bool {
        self.handle_released
    }

    /// Pause the subscription. Events are rejected while paused. Only
    /// transitions from [`WatchState::Active`]; other states are untouched.
    pub fn pause(&mut self) {
        if self.state == WatchState::Active {
            self.state = WatchState::Paused;
        }
    }

    /// Resume from [`WatchState::Paused`], recording `gap_note` as an
    /// explicit gap marker: events observed during the pause may be missing,
    /// so callers should reconcile with a catch-up rescan. Only transitions
    /// from [`WatchState::Paused`]; other states are untouched.
    pub fn resume(&mut self, gap_note: &str) {
        if self.state == WatchState::Paused {
            self.state = WatchState::Active;
            self.gap_markers.push(gap_note.to_string());
        }
    }

    /// Stop permanently and release the watch handle. The subscription
    /// rejects all further event intake cleanly with an error.
    pub fn stop_and_release(&mut self) {
        self.state = WatchState::Stopped;
        self.handle_released = true;
    }

    /// Ingest a batch of raw watch events.
    ///
    /// Events for excluded prefixes are dropped completely. Events are
    /// deduplicated by sequence number, ordered by sequence number, and
    /// reconciled against live disk bytes: every
    /// [`ObservedChangeKind::Updated`] revision is verified with
    /// [`ContentRevision::of_bytes`]. Sequence holes set `gap_detected`.
    /// Duplicates and stale events are counted in `coalesced_count`.
    ///
    /// # Errors
    ///
    /// Returns an error while the subscription is [`WatchState::Paused`],
    /// [`WatchState::Stopped`], or [`WatchState::ReauthRequired`].
    pub fn ingest_raw_events(
        &mut self,
        events: Vec<RawWatchEvent>,
    ) -> Result<WatchPollOutcome, String> {
        match self.state {
            WatchState::Active => {}
            WatchState::Paused => {
                return Err(
                    "subscription is paused: resume with a gap note, then run a catch-up rescan"
                        .to_string(),
                )
            }
            WatchState::Stopped => {
                return Err("subscription is stopped and its watch handle is released".to_string())
            }
            WatchState::ReauthRequired => {
                return Err(
                    "subscription requires reauthentication before it can ingest events"
                        .to_string(),
                )
            }
        }
        let mut ordered: BTreeMap<u64, RawWatchEvent> = BTreeMap::new();
        let mut coalesced = 0usize;
        for event in events {
            if event.seq <= self.last_seq {
                coalesced += 1;
                continue;
            }
            if ordered.contains_key(&event.seq) {
                coalesced += 1;
                continue;
            }
            ordered.insert(event.seq, event);
        }
        let mut changes = Vec::new();
        let mut gap_detected = false;
        for (seq, event) in ordered {
            if seq > self.last_seq + 1 {
                gap_detected = true;
            }
            self.last_seq = seq;
            let rel = normalize_rel(&event.rel_path);
            if is_excluded(&rel, &self.exclude_prefixes) || has_hard_excluded_segment(&rel) {
                coalesced += 1;
                continue;
            }
            changes.push(self.reconcile_event(&event));
        }
        Ok(WatchPollOutcome {
            changes,
            coalesced_count: coalesced,
            gap_detected,
            rescan_performed: false,
            checkpoint: self.snapshot(),
        })
    }

    /// Walk the live root, hash every readable file, and reconcile the result
    /// against known revisions. Detects files modified or created while the
    /// subscription was offline, after dropped events, or after a restart.
    ///
    /// Files inside directories that could not be read are never reported as
    /// [`ObservedChangeKind::Removed`]; the whole subtree is reported as
    /// [`ObservedChangeKind::UnknownGap`] instead, so missing knowledge never
    /// becomes a false delete verdict. Intermediate overwrites between
    /// checkpoints are never reconstructed: only the current revision is
    /// reported.
    ///
    /// # Errors
    ///
    /// Returns an error when the subscription is stopped or released.
    pub fn catchup_rescan(&mut self, missed_reason: &str) -> Result<WatchPollOutcome, String> {
        self.catchup_rescan_inner(missed_reason, &[])
    }

    /// Like [`WatchSubscription::catchup_rescan`], but treats the listed
    /// directories as unreadable: they are not walked, files inside them are
    /// excluded from live knowledge, and their subtrees are reported as
    /// [`ObservedChangeKind::UnknownGap`] rather than false deletes. Used to
    /// exercise the no-false-delete guarantee deterministically.
    ///
    /// # Errors
    ///
    /// Returns an error when the subscription is stopped or released.
    pub fn catchup_rescan_with_unreadable(
        &mut self,
        missed_reason: &str,
        simulated_unreadable_dirs: &[&str],
    ) -> Result<WatchPollOutcome, String> {
        let simulated: Vec<String> = simulated_unreadable_dirs
            .iter()
            .map(|d| normalize_rel(d))
            .collect();
        self.catchup_rescan_inner(missed_reason, &simulated)
    }

    /// Guard shared by intake and rescan entry points: a stopped-and-released
    /// subscription rejects everything.
    fn guard_intake(&self) -> Result<(), String> {
        match self.state {
            WatchState::Active | WatchState::Paused | WatchState::ReauthRequired => Ok(()),
            WatchState::Stopped => {
                Err("subscription is stopped and its watch handle is released".to_string())
            }
        }
    }

    fn catchup_rescan_inner(
        &mut self,
        missed_reason: &str,
        simulated_unreadable: &[String],
    ) -> Result<WatchPollOutcome, String> {
        self.guard_intake()?;
        self.gap_markers.push(missed_reason.to_string());
        let (live, unreadable) = self.walk_snapshot(simulated_unreadable);
        let mut changes = Vec::new();
        // The whole window between checkpoints is a gap: record the reason as
        // an explicit subscription-wide verdict.
        changes.push(ReconciledWatchChange {
            rel_path: String::new(),
            kind: ObservedChangeKind::UnknownGap {
                reason: missed_reason.to_string(),
            },
            revision: None,
            readable: false,
        });
        let mut updates: Vec<(String, ContentRevision)> = Vec::new();
        for (rel, revision) in &live {
            if self.known_revisions.get(rel.as_str()) == Some(revision) {
                continue;
            }
            updates.push((rel.clone(), revision.clone()));
        }
        for (rel, revision) in updates {
            self.known_revisions.insert(rel.clone(), revision.clone());
            changes.push(ReconciledWatchChange {
                rel_path: rel,
                kind: ObservedChangeKind::Updated,
                revision: Some(revision),
                readable: true,
            });
        }
        let mut removals: Vec<String> = Vec::new();
        let mut preserved: Vec<String> = Vec::new();
        for rel in self.known_revisions.keys() {
            if live.contains_key(rel.as_str()) {
                continue;
            }
            if unreadable.iter().any(|dir| is_within(rel.as_str(), dir)) {
                preserved.push(rel.clone());
            } else {
                removals.push(rel.clone());
            }
        }
        for rel in removals {
            if self.known_revisions.remove(&rel).is_some() {
                changes.push(ReconciledWatchChange {
                    rel_path: rel,
                    kind: ObservedChangeKind::Removed,
                    revision: None,
                    readable: false,
                });
            }
        }
        // Tracked files under an unreadable subtree keep their knowledge and
        // report UnknownGap: their absence could not be observed, so a
        // deletion verdict would be fabricated.
        for rel in preserved {
            let dir = unreadable
                .iter()
                .find(|d| is_within(rel.as_str(), d))
                .cloned()
                .unwrap_or_default();
            changes.push(ReconciledWatchChange {
                rel_path: rel,
                kind: ObservedChangeKind::UnknownGap {
                    reason: format!(
                        "tracked file under unreadable directory '{dir}': absence cannot be \
                         verified during this rescan"
                    ),
                },
                revision: None,
                readable: false,
            });
        }
        for dir in &unreadable {
            changes.push(ReconciledWatchChange {
                rel_path: dir.clone(),
                kind: ObservedChangeKind::UnknownGap {
                    reason: format!(
                        "directory subtree '{dir}' was unreadable during rescan; its contents \
                         could not be verified ({missed_reason})"
                    ),
                },
                revision: None,
                readable: false,
            });
        }
        self.unreadable_dirs = unreadable;
        Ok(WatchPollOutcome {
            changes,
            coalesced_count: 0,
            gap_detected: true,
            rescan_performed: true,
            checkpoint: self.snapshot(),
        })
    }

    /// Reconcile one raw event against live disk bytes.
    fn reconcile_event(&mut self, event: &RawWatchEvent) -> ReconciledWatchChange {
        let rel = normalize_rel(&event.rel_path);
        match &event.kind {
            MonitorEventKind::BatchRename { from } => {
                let from_rel = normalize_rel(event.from_path.as_deref().unwrap_or(from));
                self.known_revisions.remove(&from_rel);
                let (revision, readable) = self.read_live_file(&rel);
                if let Some(rev) = &revision {
                    self.known_revisions.insert(rel.clone(), rev.clone());
                }
                ReconciledWatchChange {
                    rel_path: rel,
                    kind: ObservedChangeKind::MovedFrom { from: from_rel },
                    revision,
                    readable,
                }
            }
            MonitorEventKind::Remove => {
                self.known_revisions.remove(&rel);
                ReconciledWatchChange {
                    rel_path: rel,
                    kind: ObservedChangeKind::Removed,
                    revision: None,
                    readable: false,
                }
            }
            MonitorEventKind::Modify
            | MonitorEventKind::Create
            | MonitorEventKind::AtomicTempReplace => {
                let (revision, readable) = self.read_live_file(&rel);
                if let Some(rev) = &revision {
                    self.known_revisions.insert(rel.clone(), rev.clone());
                }
                ReconciledWatchChange {
                    rel_path: rel,
                    kind: ObservedChangeKind::Updated,
                    revision: revision.clone(),
                    readable: readable && revision.is_some(),
                }
            }
        }
    }

    /// Read and hash the live file at a normalized root-relative path.
    ///
    /// Symlinks and Windows reparse points (including NTFS junctions) are
    /// never followed or hashed; they report an unreadable verdict instead.
    fn read_live_file(&self, rel: &str) -> (Option<ContentRevision>, bool) {
        let path = self.abs_path(rel);
        match fs::symlink_metadata(&path) {
            Ok(meta) if !is_link_like(&meta) && meta.is_file() => match fs::read(&path) {
                Ok(bytes) => (Some(ContentRevision::of_bytes(&bytes)), true),
                Err(_) => (None, false),
            },
            _ => (None, false),
        }
    }

    /// Absolute path for a normalized root-relative path.
    fn abs_path(&self, rel: &str) -> PathBuf {
        let mut path = self.root.clone();
        for segment in rel.split('/') {
            if segment.is_empty() {
                continue;
            }
            path = path.join(segment);
        }
        path
    }

    /// Walk the root, hashing readable files and recording unreadable
    /// directories. Excluded prefixes and simulated-unreadable directories
    /// are skipped entirely; their subtrees contribute no live knowledge.
    /// Symlinks, Windows reparse points and directory cycles are recorded as
    /// gaps instead of being followed.
    fn walk_snapshot(
        &self,
        simulated_unreadable: &[String],
    ) -> (BTreeMap<String, ContentRevision>, Vec<String>) {
        let mut files = BTreeMap::new();
        let mut unreadable = Vec::new();
        let mut visited = BTreeSet::new();
        self.walk_into(
            &self.root,
            "",
            simulated_unreadable,
            0,
            &mut visited,
            &mut files,
            &mut unreadable,
        );
        (files, unreadable)
    }

    /// Recursive walk helper guarded by a hard depth cap, canonical directory
    /// identity cycle detection, and a no-follow metadata check.
    #[allow(clippy::too_many_arguments)]
    fn walk_into(
        &self,
        abs: &Path,
        rel: &str,
        simulated_unreadable: &[String],
        depth: usize,
        visited: &mut BTreeSet<PathBuf>,
        files: &mut BTreeMap<String, ContentRevision>,
        unreadable: &mut Vec<String>,
    ) {
        if depth > MAX_WATCH_DEPTH {
            unreadable.push(rel.to_string());
            return;
        }
        if !visited.insert(directory_identity(abs)) {
            unreadable.push(rel.to_string());
            return;
        }
        let entries = match fs::read_dir(abs) {
            Ok(entries) => entries,
            Err(_) => {
                unreadable.push(rel.to_string());
                return;
            }
        };
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(_) => continue,
            };
            let name = entry.file_name().to_string_lossy().into_owned();
            let child_rel = if rel.is_empty() {
                name.clone()
            } else {
                format!("{rel}/{name}")
            };
            if is_excluded(&child_rel, &self.exclude_prefixes)
                || has_hard_excluded_segment(&child_rel)
            {
                continue;
            }
            // A directory inside a simulated-unreadable subtree stops here:
            // the whole subtree is opaque, so it contributes no live files.
            if simulated_unreadable
                .iter()
                .any(|dir| is_within(&child_rel, dir) || *dir == child_rel)
            {
                unreadable.push(child_rel);
                continue;
            }
            let child_abs = abs.join(&name);
            let meta = match fs::symlink_metadata(&child_abs) {
                Ok(meta) => meta,
                Err(_) => {
                    unreadable.push(child_rel);
                    continue;
                }
            };
            if crate::is_cloud_placeholder(&meta) {
                // Never read a dehydrated cloud-placeholder stub; record a
                // gap so tracked state is preserved without hydration.
                unreadable.push(child_rel);
                continue;
            }
            if is_link_like(&meta) {
                // Never follow symlinks or NTFS junctions/reparse points:
                // record a gap so tracked entries beneath them are preserved
                // and cycles can never recurse.
                unreadable.push(child_rel);
                continue;
            }
            if meta.is_dir() {
                if depth >= MAX_WATCH_DEPTH {
                    unreadable.push(child_rel);
                    continue;
                }
                self.walk_into(
                    &child_abs,
                    &child_rel,
                    simulated_unreadable,
                    depth + 1,
                    visited,
                    files,
                    unreadable,
                );
            } else if meta.is_file() {
                match fs::read(&child_abs) {
                    Ok(bytes) => {
                        files.insert(child_rel, ContentRevision::of_bytes(&bytes));
                    }
                    Err(_) => unreadable.push(child_rel),
                }
            }
        }
    }

    /// Serialize the current knowledge state as a checkpoint.
    fn snapshot(&self) -> WatchCheckpoint {
        WatchCheckpoint {
            subscription_id: self.subscription_id.clone(),
            root_path: self.root.display().to_string(),
            exclude_prefixes: self.exclude_prefixes.clone(),
            state: self.state.clone(),
            last_seq: self.last_seq,
            gap_markers: self.gap_markers.clone(),
            known_revisions: self.known_revisions.clone(),
            unreadable_dirs: self.unreadable_dirs.clone(),
            handle_released: self.handle_released,
        }
    }

    /// Persist the checkpoint as `<state_dir>/<sanitized-id>.json`.
    ///
    /// # Errors
    ///
    /// Returns an error when the state directory cannot be created, the
    /// checkpoint cannot be serialized, or the file cannot be written.
    pub fn save_checkpoint(&self, state_dir: &Path) -> Result<(), String> {
        fs::create_dir_all(state_dir)
            .map_err(|e| format!("cannot create state dir '{}': {e}", state_dir.display()))?;
        let path = state_dir.join(checkpoint_file_name(&self.subscription_id));
        let encoded = encode_checkpoint(&self.snapshot());
        fs::write(&path, encoded)
            .map_err(|e| format!("cannot write checkpoint '{}': {e}", path.display()))
    }

    /// Load a persisted checkpoint and rebuild a subscription from it.
    ///
    /// # Errors
    ///
    /// Returns an error when the checkpoint file is missing, unparsable,
    /// belongs to a different subscription id, or was created for a different
    /// root.
    pub fn load_checkpoint(
        subscription_id: &str,
        state_dir: &Path,
        root: &Path,
    ) -> Result<Self, String> {
        let path = state_dir.join(checkpoint_file_name(subscription_id));
        let text = fs::read_to_string(&path)
            .map_err(|e| format!("cannot read checkpoint '{}': {e}", path.display()))?;
        let checkpoint = decode_checkpoint(&text)
            .map_err(|e| format!("cannot parse checkpoint '{}': {e}", path.display()))?;
        if checkpoint.subscription_id != subscription_id {
            return Err(format!(
                "checkpoint '{}' belongs to subscription '{}' but was requested for '{}'",
                path.display(),
                checkpoint.subscription_id,
                subscription_id
            ));
        }
        if !paths_match(Path::new(&checkpoint.root_path), root) {
            return Err(format!(
                "checkpoint '{}' was created for root '{}' which does not match '{}'",
                path.display(),
                checkpoint.root_path,
                root.display()
            ));
        }
        Ok(Self {
            subscription_id: checkpoint.subscription_id,
            root: root.to_path_buf(),
            exclude_prefixes: checkpoint.exclude_prefixes,
            state: checkpoint.state,
            last_seq: checkpoint.last_seq,
            gap_markers: checkpoint.gap_markers,
            known_revisions: checkpoint.known_revisions,
            unreadable_dirs: checkpoint.unreadable_dirs,
            handle_released: checkpoint.handle_released,
        })
    }
}

fn hex_str(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(input.len() * 2);
    for &b in input.as_bytes() {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn unhex_str(hex: &str) -> Result<String, String> {
    if !hex.len().is_multiple_of(2) {
        return Err("odd hex length".to_string());
    }
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut idx = 0;
    while idx + 1 < bytes.len() {
        let hi = match bytes[idx] {
            b'0'..=b'9' => bytes[idx] - b'0',
            b'a'..=b'f' => bytes[idx] - b'a' + 10,
            b'A'..=b'F' => bytes[idx] - b'A' + 10,
            other => return Err(format!("bad hex byte {}", other as char)),
        };
        let lo = match bytes[idx + 1] {
            b'0'..=b'9' => bytes[idx + 1] - b'0',
            b'a'..=b'f' => bytes[idx + 1] - b'a' + 10,
            b'A'..=b'F' => bytes[idx + 1] - b'A' + 10,
            other => return Err(format!("bad hex byte {}", other as char)),
        };
        out.push((hi << 4) | lo);
        idx += 2;
    }
    String::from_utf8(out).map_err(|e| format!("invalid utf-8: {e}"))
}

fn encode_checkpoint(cp: &WatchCheckpoint) -> String {
    let state_tag = match cp.state {
        WatchState::Active => "Active",
        WatchState::Paused => "Paused",
        WatchState::Stopped => "Stopped",
        WatchState::ReauthRequired => "ReauthRequired",
    };
    let mut out = format!(
        "H|{}|{}|{}|{}|{}\n",
        hex_str(&cp.subscription_id),
        hex_str(&cp.root_path),
        state_tag,
        cp.last_seq,
        u8::from(cp.handle_released),
    );
    for p in &cp.exclude_prefixes {
        out.push_str(&format!("X|{}\n", hex_str(p)));
    }
    for g in &cp.gap_markers {
        out.push_str(&format!("G|{}\n", hex_str(g)));
    }
    for (k, v) in &cp.known_revisions {
        out.push_str(&format!("K|{}|{}\n", hex_str(k), hex_str(&v.0)));
    }
    for u in &cp.unreadable_dirs {
        out.push_str(&format!("U|{}\n", hex_str(u)));
    }
    out
}

fn decode_checkpoint(raw: &str) -> Result<WatchCheckpoint, String> {
    let mut lines = raw.lines().filter(|l| !l.is_empty());
    let header = lines.next().ok_or_else(|| "missing header".to_string())?;
    let h: Vec<&str> = header.split('|').collect();
    if h.len() != 6 || h[0] != "H" {
        return Err("invalid checkpoint header".to_string());
    }
    let subscription_id = unhex_str(h[1])?;
    let root_path = unhex_str(h[2])?;
    let state = match h[3] {
        "Active" => WatchState::Active,
        "Paused" => WatchState::Paused,
        "Stopped" => WatchState::Stopped,
        "ReauthRequired" => WatchState::ReauthRequired,
        other => return Err(format!("invalid state {other}")),
    };
    let last_seq = h[4]
        .parse::<u64>()
        .map_err(|e| format!("bad last_seq: {e}"))?;
    let handle_released = h[5] == "1";

    let mut exclude_prefixes = Vec::new();
    let mut gap_markers = Vec::new();
    let mut known_revisions = BTreeMap::new();
    let mut unreadable_dirs = Vec::new();
    for line in lines {
        let p: Vec<&str> = line.split('|').collect();
        match p.as_slice() {
            ["X", v] => exclude_prefixes.push(unhex_str(v)?),
            ["G", v] => gap_markers.push(unhex_str(v)?),
            ["K", k, v] => {
                known_revisions.insert(unhex_str(k)?, ContentRevision(unhex_str(v)?));
            }
            ["U", v] => unreadable_dirs.push(unhex_str(v)?),
            _ => return Err("invalid checkpoint record".to_string()),
        }
    }

    Ok(WatchCheckpoint {
        subscription_id,
        root_path,
        exclude_prefixes,
        state,
        last_seq,
        gap_markers,
        known_revisions,
        unreadable_dirs,
        handle_released,
    })
}

/// Racy timestamp window (2 seconds) during which files with matching
/// `(size_bytes, modified_nanos)` are still re-hashed so rapid same-tick,
/// same-length edits are never missed on coarse-timestamp filesystems.
const RACY_MTIME_WINDOW_NANOS: i128 = 2_000_000_000;

/// Default gap note recorded when [`LiveOsDirectoryWatcher::resume`] runs.
const DEFAULT_RESUME_GAP_NOTE: &str = "live OS watcher paused; catch-up rescan performed on resume";

/// Bound for the non-blocking channel between the OS watcher callback thread
/// and the polling/reconciliation loop. The callback uses `try_send` and
/// records overflow instead of ever blocking the OS notification thread.
const NOTIFY_CHANNEL_CAPACITY: usize = 1024;

/// Errors returned by [`LiveOsDirectoryWatcher`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WatchError {
    /// The watched root does not exist, is not a directory, or mismatches a checkpoint.
    InvalidRoot(String),
    /// The watcher is currently paused and must be resumed before polling.
    Paused,
    /// The watcher has been stopped and released.
    Stopped,
    /// Saving or loading the watcher checkpoint failed.
    Checkpoint(String),
    /// Underlying subscription or I/O operation failed.
    Io(String),
}

impl fmt::Display for WatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WatchError::InvalidRoot(msg) => write!(f, "invalid watch root: {msg}"),
            WatchError::Paused => {
                write!(f, "watcher is paused; call resume() before polling")
            }
            WatchError::Stopped => write!(f, "watcher is stopped and its handle is released"),
            WatchError::Checkpoint(msg) => write!(f, "checkpoint error: {msg}"),
            WatchError::Io(msg) => write!(f, "watch I/O error: {msg}"),
        }
    }
}

impl std::error::Error for WatchError {}

/// Last observed on-disk metadata stamp paired with a verified content revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskEntrySnapshot {
    /// Observed file size in bytes.
    pub size_bytes: u64,
    /// Modification timestamp in nanoseconds since `UNIX_EPOCH`, when available.
    pub modified_nanos: Option<i128>,
    /// Content revision verified by streaming the file bytes.
    pub revision: ContentRevision,
}

/// Configuration for pure event-driven directory watching (zero full-tree walk when idle).
#[derive(Clone, Debug)]
pub struct EventWatcherConfig {
    /// Coalesce burst window (default 300ms); read via
    /// [`LiveOsDirectoryWatcher::settle_window`] so callers never hardcode a
    /// mismatched debounce interval.
    pub settle_window: Duration,
    /// Trigger single-root rescan instead of per-path updates once raw events exceed this cap.
    pub burst_limit: usize,
}

impl Default for EventWatcherConfig {
    fn default() -> Self {
        Self {
            settle_window: Duration::from_millis(300),
            burst_limit: 4096,
        }
    }
}

/// Summary of draining OS notifications into a DirtyLedger without walking the filesystem.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DrainSummary {
    /// Total raw OS notify events drained in this call.
    pub raw_events: usize,
    /// Distinct dirty relative paths added to the ledger.
    pub dirty_paths_added: usize,
    /// Rename pairs added to the ledger.
    pub rename_pairs_added: usize,
    /// Whether an OS event overflow/rescan signal or channel disconnect occurred.
    pub overflow_or_gap: bool,
    /// Whether event count exceeded `burst_limit` and marked `ledger.need_rescan = true`.
    pub burst_triggered_rescan: bool,
}

struct LiveWatchCore {
    subscription: WatchSubscription,
    next_seq: u64,
    disk_snapshots: BTreeMap<String, DiskEntrySnapshot>,
    notify_rx: Option<mpsc::Receiver<notify::Result<NotifyEvent>>>,
    notify_overflow: Arc<AtomicBool>,
    event_config: EventWatcherConfig,
}

/// Real OS filesystem watch and reconciliation watcher built on top of
/// [`WatchSubscription`].
///
/// Holds a live `notify::RecommendedWatcher` recursive OS watch stream feeding
/// a bounded non-blocking channel, drains and translates notifications during
/// polling, and reconciles them against a verified disk walk
/// (`std::fs::read_dir`, skipping excluded prefixes completely, preserving
/// knowledge across unreadable subtrees as [`ObservedChangeKind::UnknownGap`],
/// and verifying content changes via size+mtime prechecks paired with
/// [`ContentRevision::of_reader`]). Can optionally run a background polling
/// thread stopped cleanly by [`LiveOsDirectoryWatcher::stop`].
pub struct LiveOsDirectoryWatcher {
    core: Arc<Mutex<LiveWatchCore>>,
    root: PathBuf,
    checkpoint_path: Option<PathBuf>,
    paused_flag: Arc<AtomicBool>,
    stopped_flag: Arc<AtomicBool>,
    wake_tx: Option<mpsc::Sender<()>>,
    worker_handle: Option<JoinHandle<()>>,
    event_rx: Option<mpsc::Receiver<Vec<ReconciledWatchChange>>>,
    os_watcher: Option<RecommendedWatcher>,
}

impl fmt::Debug for LiveOsDirectoryWatcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LiveOsDirectoryWatcher")
            .field("root", &self.root)
            .field("checkpoint_path", &self.checkpoint_path)
            .field("polling_active", &self.worker_handle.is_some())
            .field("os_watcher_active", &self.os_watcher.is_some())
            .finish()
    }
}

impl Drop for LiveOsDirectoryWatcher {
    fn drop(&mut self) {
        self.stop_worker_thread();
        self.release_os_watcher();
    }
}

impl LiveOsDirectoryWatcher {
    /// Create a live OS watcher for `root`, seeding its baseline snapshot from
    /// the current disk state.
    ///
    /// # Errors
    ///
    /// Returns [`WatchError::InvalidRoot`] when `root` does not exist or is not
    /// a directory, or [`WatchError::Io`] when the OS watch stream cannot be
    /// initialized.
    pub fn new(
        root: &Path,
        exclude_prefixes: Vec<String>,
        checkpoint_path: Option<PathBuf>,
    ) -> Result<Self, WatchError> {
        Self::with_subscription_id("live-os-watcher", root, exclude_prefixes, checkpoint_path)
    }

    /// Create a live OS watcher with an explicit subscription identifier.
    ///
    /// # Errors
    ///
    /// Returns [`WatchError::InvalidRoot`] when `root` is invalid or `subscription_id`
    /// is empty, or [`WatchError::Io`] when the OS watch stream cannot be
    /// initialized.
    pub fn with_subscription_id(
        subscription_id: &str,
        root: &Path,
        exclude_prefixes: Vec<String>,
        checkpoint_path: Option<PathBuf>,
    ) -> Result<Self, WatchError> {
        let mut subscription = WatchSubscription::new(subscription_id, root, exclude_prefixes)
            .map_err(WatchError::InvalidRoot)?;
        let walk = walk_live_disk(
            root,
            &subscription.exclude_prefixes,
            &BTreeMap::new(),
            &[],
            now_unix_nanos(),
            WatchVerifyMode::IncrementalStamp,
        );
        subscription.known_revisions = walk
            .entries
            .iter()
            .map(|(k, v)| (k.clone(), v.revision.clone()))
            .collect();
        subscription.unreadable_dirs = walk.unreadable_dirs;

        let (os_watcher, notify_rx, notify_overflow) = open_os_watch(root)?;
        let core = LiveWatchCore {
            subscription,
            next_seq: 1,
            disk_snapshots: walk.entries,
            notify_rx: Some(notify_rx),
            notify_overflow,
            event_config: EventWatcherConfig::default(),
        };
        Ok(Self {
            core: Arc::new(Mutex::new(core)),
            root: root.to_path_buf(),
            checkpoint_path,
            paused_flag: Arc::new(AtomicBool::new(false)),
            stopped_flag: Arc::new(AtomicBool::new(false)),
            wake_tx: None,
            worker_handle: None,
            event_rx: None,
            os_watcher: Some(os_watcher),
        })
    }

    /// Start a pure event-driven watcher without walking the filesystem or hashing
    /// files during initialization.
    ///
    /// # Errors
    ///
    /// Returns [`WatchError::InvalidRoot`] when `root` is invalid or `subscription_id`
    /// is empty, or [`WatchError::Io`] when the OS watch stream cannot be initialized.
    pub fn start_event_driven(
        subscription_id: &str,
        root: &Path,
        exclude_prefixes: Vec<String>,
        checkpoint_path: Option<PathBuf>,
        config: EventWatcherConfig,
    ) -> Result<Self, WatchError> {
        if subscription_id.is_empty() {
            return Err(WatchError::InvalidRoot(
                "subscription id must not be empty".to_string(),
            ));
        }
        validate_watch_root(root).map_err(WatchError::InvalidRoot)?;
        let exclude_prefixes: Vec<String> = exclude_prefixes
            .into_iter()
            .map(|p| normalize_rel(&p))
            .filter(|p| !p.is_empty())
            .collect();
        let subscription = WatchSubscription {
            subscription_id: subscription_id.to_string(),
            root: root.to_path_buf(),
            exclude_prefixes,
            state: WatchState::Active,
            last_seq: 0,
            gap_markers: Vec::new(),
            known_revisions: BTreeMap::new(),
            unreadable_dirs: Vec::new(),
            handle_released: false,
        };
        let (os_watcher, notify_rx, notify_overflow) = open_os_watch(root)?;
        let core = LiveWatchCore {
            subscription,
            next_seq: 1,
            disk_snapshots: BTreeMap::new(),
            notify_rx: Some(notify_rx),
            notify_overflow,
            event_config: config,
        };
        Ok(Self {
            core: Arc::new(Mutex::new(core)),
            root: root.to_path_buf(),
            checkpoint_path,
            paused_flag: Arc::new(AtomicBool::new(false)),
            stopped_flag: Arc::new(AtomicBool::new(false)),
            wake_tx: None,
            worker_handle: None,
            event_rx: None,
            os_watcher: Some(os_watcher),
        })
    }

    /// Drain queued OS notifications directly into `ledger` without walking the filesystem.
    ///
    /// Returns a [`DrainSummary`] describing events consumed. When paused or stopped
    /// this is an O(1) no-op; otherwise it performs only non-blocking channel reads.
    ///
    /// # Errors
    ///
    /// Returns [`WatchError::Io`] if the internal watch core lock is poisoned.
    pub fn drain_into_dirty_ledger(
        &mut self,
        ledger: &mut crate::index_watch::DirtyLedger,
    ) -> Result<DrainSummary, WatchError> {
        let guard = self
            .core
            .lock()
            .map_err(|_| WatchError::Io("watch core lock poisoned".to_string()))?;
        if matches!(
            &guard.subscription.state,
            WatchState::Paused | WatchState::Stopped
        ) {
            return Ok(DrainSummary::default());
        }

        let mut summary = DrainSummary::default();
        let overflowed = guard.notify_overflow.swap(false, Ordering::AcqRel);
        if overflowed {
            ledger.need_rescan = true;
            summary.overflow_or_gap = true;
        }
        let pairs_before = ledger.rename_pairs.len();
        let mut newly_added = BTreeSet::new();
        let mut disconnected = false;
        let mut stop_recording = false;
        let burst_limit = guard.event_config.burst_limit;

        if let Some(rx) = guard.notify_rx.as_ref() {
            loop {
                match rx.try_recv() {
                    Ok(item) => {
                        summary.raw_events += 1;
                        match item {
                            Err(_) => {
                                ledger.need_rescan = true;
                                summary.overflow_or_gap = true;
                            }
                            Ok(event) => {
                                if event.need_rescan() {
                                    ledger.need_rescan = true;
                                    summary.overflow_or_gap = true;
                                }
                                if matches!(&event.kind, NotifyEventKind::Access(_)) {
                                    continue;
                                }
                                if summary.raw_events > burst_limit {
                                    ledger.need_rescan = true;
                                    summary.burst_triggered_rescan = true;
                                    stop_recording = true;
                                }
                                if stop_recording {
                                    continue;
                                }
                                match &event.kind {
                                    NotifyEventKind::Modify(ModifyKind::Name(RenameMode::Both))
                                        if event.paths.len() >= 2 =>
                                    {
                                        let from_rel = rel_path_from_event_path(
                                            &guard.subscription.root,
                                            &event.paths[0],
                                        );
                                        let to_rel = rel_path_from_event_path(
                                            &guard.subscription.root,
                                            &event.paths[1],
                                        );
                                        if let (Some(from), Some(to)) = (from_rel, to_rel) {
                                            if is_excluded(
                                                &from,
                                                &guard.subscription.exclude_prefixes,
                                            ) || is_excluded(
                                                &to,
                                                &guard.subscription.exclude_prefixes,
                                            ) || has_hard_excluded_segment(&from)
                                                || has_hard_excluded_segment(&to)
                                            {
                                                continue;
                                            }
                                            for p in [&from, &to] {
                                                let norm = normalize_rel(p);
                                                if !ledger.dirty_paths.contains(&norm) {
                                                    newly_added.insert(norm);
                                                }
                                            }
                                            ledger.record_event(
                                                crate::index_watch::WatchEvent::PairedRename {
                                                    from,
                                                    to,
                                                },
                                            );
                                        }
                                    }
                                    NotifyEventKind::Create(_)
                                    | NotifyEventKind::Remove(_)
                                    | NotifyEventKind::Modify(_)
                                    | NotifyEventKind::Any
                                    | NotifyEventKind::Other => {
                                        for path in &event.paths {
                                            let Some(rel) = rel_path_from_event_path(
                                                &guard.subscription.root,
                                                path,
                                            ) else {
                                                continue;
                                            };
                                            if is_excluded(
                                                &rel,
                                                &guard.subscription.exclude_prefixes,
                                            ) || has_hard_excluded_segment(&rel)
                                            {
                                                continue;
                                            }
                                            let norm = normalize_rel(&rel);
                                            if !ledger.dirty_paths.contains(&norm) {
                                                newly_added.insert(norm);
                                            }
                                            let watch_event = match &event.kind {
                                                NotifyEventKind::Create(_) => {
                                                    crate::index_watch::WatchEvent::Create {
                                                        rel_path: rel,
                                                    }
                                                }
                                                NotifyEventKind::Remove(_) => {
                                                    crate::index_watch::WatchEvent::Remove {
                                                        rel_path: rel,
                                                    }
                                                }
                                                _ => crate::index_watch::WatchEvent::Modify {
                                                    rel_path: rel,
                                                },
                                            };
                                            ledger.record_event(watch_event);
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                    Err(mpsc::TryRecvError::Empty) => break,
                    Err(mpsc::TryRecvError::Disconnected) => {
                        disconnected = true;
                        break;
                    }
                }
            }
        } else {
            disconnected = true;
        }

        if disconnected {
            ledger.need_rescan = true;
            summary.overflow_or_gap = true;
        }
        if summary.raw_events == 0 && !overflowed && !disconnected {
            return Ok(DrainSummary::default());
        }
        summary.dirty_paths_added = newly_added.len();
        summary.rename_pairs_added = ledger.rename_pairs.len().saturating_sub(pairs_before);
        // Do not rewrite `dirty_paths` here: one logical batch can span several
        // 250ms drain polls, and re-applying retained rename pairs on each poll
        // would double-rewrite paths. The consumer (`apply_dirty_ledger`) calls
        // `rewrite_paths_after_renames()` exactly once on a settled batch.
        Ok(summary)
    }

    /// Reopen a watcher from a persisted checkpoint file so the next poll
    /// detects edits, creations, and deletions made while offline.
    ///
    /// # Errors
    ///
    /// Returns [`WatchError::InvalidRoot`] when `root` is missing/not a directory
    /// or disagrees with the checkpoint root, [`WatchError::Checkpoint`] when
    /// the checkpoint cannot be read or parsed, or [`WatchError::Io`] when the
    /// OS watch stream cannot be initialized.
    pub fn open_from_checkpoint(root: &Path, checkpoint_path: &Path) -> Result<Self, WatchError> {
        validate_watch_root(root).map_err(WatchError::InvalidRoot)?;
        let raw = fs::read_to_string(checkpoint_path).map_err(|e| {
            WatchError::Checkpoint(format!(
                "cannot read checkpoint '{}': {e}",
                checkpoint_path.display()
            ))
        })?;
        let (checkpoint, next_seq, disk_snapshots) =
            decode_live_checkpoint(&raw).map_err(WatchError::Checkpoint)?;
        if !paths_match(Path::new(&checkpoint.root_path), root) {
            return Err(WatchError::InvalidRoot(format!(
                "checkpoint root '{}' does not match '{}'",
                checkpoint.root_path,
                root.display()
            )));
        }

        let mut gap_markers = checkpoint.gap_markers;
        gap_markers.push("reopened from checkpoint; offline edits may have occurred".to_string());
        let subscription = WatchSubscription {
            subscription_id: checkpoint.subscription_id,
            root: root.to_path_buf(),
            exclude_prefixes: checkpoint.exclude_prefixes,
            state: WatchState::Active,
            last_seq: checkpoint.last_seq,
            gap_markers,
            known_revisions: checkpoint.known_revisions,
            unreadable_dirs: checkpoint.unreadable_dirs,
            handle_released: false,
        };
        let effective_next_seq = next_seq.max(subscription.last_seq.saturating_add(1)).max(1);
        let (os_watcher, notify_rx, notify_overflow) = open_os_watch(root)?;
        let core = LiveWatchCore {
            subscription,
            next_seq: effective_next_seq,
            disk_snapshots,
            notify_rx: Some(notify_rx),
            notify_overflow,
            event_config: EventWatcherConfig::default(),
        };
        Ok(Self {
            core: Arc::new(Mutex::new(core)),
            root: root.to_path_buf(),
            checkpoint_path: Some(checkpoint_path.to_path_buf()),
            paused_flag: Arc::new(AtomicBool::new(false)),
            stopped_flag: Arc::new(AtomicBool::new(false)),
            wake_tx: None,
            worker_handle: None,
            event_rx: None,
            os_watcher: Some(os_watcher),
        })
    }

    /// Persist the current watcher state and disk snapshot to `checkpoint_path`.
    ///
    /// # Errors
    ///
    /// Returns [`WatchError::Checkpoint`] when no checkpoint path is configured
    /// or writing fails.
    pub fn save_checkpoint(&self) -> Result<(), WatchError> {
        let path = self.checkpoint_path.as_ref().ok_or_else(|| {
            WatchError::Checkpoint("no checkpoint path configured on watcher".to_string())
        })?;
        let guard = self
            .core
            .lock()
            .map_err(|_| WatchError::Io("watcher state lock poisoned".to_string()))?;
        persist_live_checkpoint(path, &guard)
    }

    /// Poll the real OS directory once and reconcile all verified changes.
    ///
    /// # Errors
    ///
    /// Returns [`WatchError::Paused`] while paused or [`WatchError::Stopped`]
    /// after [`LiveOsDirectoryWatcher::stop`].
    pub fn poll_once(&mut self) -> Result<Vec<ReconciledWatchChange>, WatchError> {
        self.poll_once_with_mode(WatchVerifyMode::IncrementalStamp)
    }

    /// Poll the real OS directory once using the requested verification mode.
    ///
    /// # Errors
    ///
    /// Returns [`WatchError::Paused`] while paused or [`WatchError::Stopped`]
    /// after [`LiveOsDirectoryWatcher::stop`].
    pub fn poll_once_with_mode(
        &mut self,
        mode: WatchVerifyMode,
    ) -> Result<Vec<ReconciledWatchChange>, WatchError> {
        self.poll_once_with_mode_and_unreadable(mode, &[])
    }

    /// Like [`LiveOsDirectoryWatcher::poll_once`], while treating the named
    /// relative directories as unreadable so no-false-delete behavior can be
    /// exercised deterministically on all platforms.
    ///
    /// # Errors
    ///
    /// Returns [`WatchError::Paused`] while paused or [`WatchError::Stopped`]
    /// after [`LiveOsDirectoryWatcher::stop`].
    pub fn poll_once_with_unreadable(
        &mut self,
        simulated_unreadable_dirs: &[&str],
    ) -> Result<Vec<ReconciledWatchChange>, WatchError> {
        self.poll_once_with_mode_and_unreadable(
            WatchVerifyMode::IncrementalStamp,
            simulated_unreadable_dirs,
        )
    }

    /// Like [`LiveOsDirectoryWatcher::poll_once_with_mode`], while treating the
    /// named relative directories as unreadable so no-false-delete behavior can
    /// be exercised deterministically on all platforms.
    ///
    /// # Errors
    ///
    /// Returns [`WatchError::Paused`] while paused or [`WatchError::Stopped`]
    /// after [`LiveOsDirectoryWatcher::stop`].
    pub fn poll_once_with_mode_and_unreadable(
        &mut self,
        mode: WatchVerifyMode,
        simulated_unreadable_dirs: &[&str],
    ) -> Result<Vec<ReconciledWatchChange>, WatchError> {
        let simulated: Vec<String> = simulated_unreadable_dirs
            .iter()
            .map(|d| normalize_rel(d))
            .filter(|d| !d.is_empty())
            .collect();
        let mut guard = self
            .core
            .lock()
            .map_err(|_| WatchError::Io("watcher state lock poisoned".to_string()))?;
        poll_core_once(&mut guard, &simulated, mode)
    }

    /// Start a background OS polling thread that emits reconciled change
    /// batches every `poll_interval` until [`LiveOsDirectoryWatcher::stop`] or
    /// drop.
    ///
    /// # Errors
    ///
    /// Returns [`WatchError::Stopped`] if already stopped or [`WatchError::Io`]
    /// if spawning the polling thread fails.
    pub fn spawn_polling(&mut self, poll_interval: Duration) -> Result<(), WatchError> {
        {
            let guard = self
                .core
                .lock()
                .map_err(|_| WatchError::Io("watcher state lock poisoned".to_string()))?;
            if guard.subscription.state == WatchState::Stopped {
                return Err(WatchError::Stopped);
            }
        }
        self.stop_worker_thread();
        self.stopped_flag.store(false, Ordering::Release);

        let (event_tx, event_rx) = mpsc::channel();
        let (wake_tx, wake_rx) = mpsc::channel();
        let core = Arc::clone(&self.core);
        let paused = Arc::clone(&self.paused_flag);
        let stopped = Arc::clone(&self.stopped_flag);
        let interval = if poll_interval.is_zero() {
            Duration::from_millis(10)
        } else {
            poll_interval
        };

        let handle = thread::Builder::new()
            .name("diff-local-live-watch".to_string())
            .spawn(move || {
                while !stopped.load(Ordering::Acquire) {
                    if !paused.load(Ordering::Acquire) {
                        let poll_res = {
                            match core.lock() {
                                Ok(mut guard) => {
                                    if guard.subscription.state == WatchState::Active {
                                        Some(poll_core_once(
                                            &mut guard,
                                            &[],
                                            WatchVerifyMode::IncrementalStamp,
                                        ))
                                    } else {
                                        None
                                    }
                                }
                                Err(_) => break,
                            }
                        };
                        if let Some(Ok(changes)) = poll_res {
                            if !changes.is_empty() && event_tx.send(changes).is_err() {
                                break;
                            }
                        }
                    }
                    match wake_rx.recv_timeout(interval) {
                        Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
                        Err(mpsc::RecvTimeoutError::Timeout) => {}
                    }
                }
            })
            .map_err(|e| WatchError::Io(format!("failed to spawn polling thread: {e}")))?;

        self.wake_tx = Some(wake_tx);
        self.worker_handle = Some(handle);
        self.event_rx = Some(event_rx);
        Ok(())
    }

    /// Drain all change verdicts currently queued by the background polling
    /// thread without blocking.
    pub fn drain_events(&mut self) -> Vec<ReconciledWatchChange> {
        let mut out = Vec::new();
        if let Some(rx) = &self.event_rx {
            while let Ok(batch) = rx.try_recv() {
                out.extend(batch);
            }
        }
        out
    }

    /// Poll until at least one change is observed and the directory remains
    /// quiet for `settle_window`, or until `timeout` elapses.
    ///
    /// # Errors
    ///
    /// Returns [`WatchError::Paused`] or [`WatchError::Stopped`] when not active.
    pub fn poll_until_settled(
        &mut self,
        timeout: Duration,
        settle_window: Duration,
    ) -> Result<Vec<ReconciledWatchChange>, WatchError> {
        let start = std::time::Instant::now();
        let step = settle_window
            .min(Duration::from_millis(15))
            .max(Duration::from_millis(2));
        let mut collected = Vec::new();
        let mut last_change_at: Option<std::time::Instant> = None;

        loop {
            let batch = self.poll_once()?;
            if !batch.is_empty() {
                collected.extend(batch);
                last_change_at = Some(std::time::Instant::now());
            } else if let Some(t) = last_change_at {
                if t.elapsed() >= settle_window {
                    break;
                }
            }
            if start.elapsed() >= timeout {
                break;
            }
            thread::sleep(step);
        }
        Ok(collected)
    }

    /// Pause the watcher. Subsequent [`LiveOsDirectoryWatcher::poll_once`]
    /// calls fail with [`WatchError::Paused`] until resumed.
    pub fn pause(&mut self) {
        self.paused_flag.store(true, Ordering::Release);
        if let Ok(mut guard) = self.core.lock() {
            guard.subscription.pause();
        }
    }

    /// Resume from pause, recording an explicit pause gap and immediately
    /// running a catch-up rescan to detect edits that occurred while paused.
    ///
    /// # Errors
    ///
    /// Returns [`WatchError::Stopped`] if already stopped.
    pub fn resume(&mut self) -> Result<Vec<ReconciledWatchChange>, WatchError> {
        self.resume_with_note(DEFAULT_RESUME_GAP_NOTE)
    }

    /// Resume from pause with an explicit gap note and immediately run a
    /// catch-up rescan.
    ///
    /// # Errors
    ///
    /// Returns [`WatchError::Stopped`] if already stopped.
    pub fn resume_with_note(
        &mut self,
        gap_note: &str,
    ) -> Result<Vec<ReconciledWatchChange>, WatchError> {
        let mut guard = self
            .core
            .lock()
            .map_err(|_| WatchError::Io("watcher state lock poisoned".to_string()))?;
        match guard.subscription.state {
            WatchState::Stopped => return Err(WatchError::Stopped),
            WatchState::ReauthRequired => {
                return Err(WatchError::Io(
                    "watcher requires reauthentication before resuming".to_string(),
                ))
            }
            WatchState::Active => return Ok(Vec::new()),
            WatchState::Paused => {}
        }
        guard.subscription.resume(gap_note);
        let outcome = guard
            .subscription
            .catchup_rescan(gap_note)
            .map_err(WatchError::Io)?;
        let walk = walk_live_disk(
            &guard.subscription.root,
            &guard.subscription.exclude_prefixes,
            &guard.disk_snapshots,
            &[],
            now_unix_nanos(),
            WatchVerifyMode::IncrementalStamp,
        );
        guard.disk_snapshots = walk.entries;
        // The catch-up rescan above already reconciled the pause window; drop
        // any stale notifications queued during the pause and any overflow
        // marker from that period so the resume gap is recorded exactly once.
        guard.notify_overflow.store(false, Ordering::Release);
        if let Some(rx) = guard.notify_rx.as_ref() {
            while rx.try_recv().is_ok() {}
        }
        self.paused_flag.store(false, Ordering::Release);
        Ok(outcome.changes)
    }

    /// Stop the watcher, cleanly join any background polling thread, persist the
    /// checkpoint if configured, release watcher state, and reject future polls.
    ///
    /// # Errors
    ///
    /// Returns [`WatchError::Checkpoint`] if persisting the configured
    /// checkpoint fails.
    pub fn stop(&mut self) -> Result<(), WatchError> {
        self.stop_worker_thread();
        self.release_os_watcher();
        let mut guard = self
            .core
            .lock()
            .map_err(|_| WatchError::Io("watcher state lock poisoned".to_string()))?;
        guard.subscription.stop_and_release();
        guard.notify_rx = None;
        guard.notify_overflow.store(false, Ordering::Release);
        let persist_res = if let Some(path) = &self.checkpoint_path {
            persist_live_checkpoint(path, &guard)
        } else {
            Ok(())
        };
        guard.disk_snapshots.clear();
        persist_res
    }

    /// Current lifecycle state of the watcher.
    pub fn state(&self) -> WatchState {
        self.core
            .lock()
            .map(|g| g.subscription.state())
            .unwrap_or(WatchState::Stopped)
    }

    /// Watched directory root.
    pub fn root(&self) -> PathBuf {
        self.root.clone()
    }

    /// Coalesce/settle window currently configured for this watcher.
    ///
    /// Callers should read this instead of hardcoding a debounce interval so
    /// OS event coalescing and downstream batch consumption stay aligned.
    pub fn settle_window(&self) -> Duration {
        self.core
            .lock()
            .map(|guard| guard.event_config.settle_window)
            .unwrap_or_else(|_| EventWatcherConfig::default().settle_window)
    }

    /// Snapshot of currently known verified revisions keyed by root-relative path.
    pub fn known_revisions(&self) -> BTreeMap<String, ContentRevision> {
        self.core
            .lock()
            .map(|g| g.subscription.known_revisions().clone())
            .unwrap_or_default()
    }

    /// Snapshot of cached on-disk metadata stamps and revisions.
    pub fn disk_snapshots(&self) -> BTreeMap<String, DiskEntrySnapshot> {
        self.core
            .lock()
            .map(|g| g.disk_snapshots.clone())
            .unwrap_or_default()
    }

    /// Explicit gap markers recorded across pauses, resumptions, and restarts.
    pub fn gap_markers(&self) -> Vec<String> {
        self.core
            .lock()
            .map(|g| g.subscription.gap_markers().to_vec())
            .unwrap_or_default()
    }

    /// Next synthetic watch sequence number to be assigned.
    pub fn next_seq(&self) -> u64 {
        self.core.lock().map(|g| g.next_seq).unwrap_or(0)
    }

    fn release_os_watcher(&mut self) {
        if let Some(mut watcher) = self.os_watcher.take() {
            let _ = watcher.unwatch(&self.root);
            drop(watcher);
        }
    }

    fn stop_worker_thread(&mut self) {
        self.stopped_flag.store(true, Ordering::Release);
        if let Some(tx) = self.wake_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.worker_handle.take() {
            let _ = handle.join();
        }
    }
}

struct LiveDiskWalk {
    entries: BTreeMap<String, DiskEntrySnapshot>,
    unreadable_dirs: Vec<String>,
    unreadable_files: Vec<(String, String)>,
}

fn now_unix_nanos() -> Option<i128> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_nanos() as i128)
}

fn stamp_modified_nanos(meta: &fs::Metadata) -> Option<i128> {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos() as i128)
}

fn walk_live_disk(
    root: &Path,
    exclude_prefixes: &[String],
    previous_stamps: &BTreeMap<String, DiskEntrySnapshot>,
    simulated_unreadable: &[String],
    scan_now_nanos: Option<i128>,
    verify_mode: WatchVerifyMode,
) -> LiveDiskWalk {
    let mut walk = LiveDiskWalk {
        entries: BTreeMap::new(),
        unreadable_dirs: Vec::new(),
        unreadable_files: Vec::new(),
    };
    walk_live_dir(
        root,
        "",
        exclude_prefixes,
        previous_stamps,
        simulated_unreadable,
        scan_now_nanos,
        verify_mode,
        0,
        &mut walk,
    );
    walk
}

#[allow(clippy::too_many_arguments)]
fn walk_live_dir(
    abs: &Path,
    rel: &str,
    exclude_prefixes: &[String],
    previous_stamps: &BTreeMap<String, DiskEntrySnapshot>,
    simulated_unreadable: &[String],
    scan_now_nanos: Option<i128>,
    verify_mode: WatchVerifyMode,
    depth: usize,
    out: &mut LiveDiskWalk,
) {
    if depth > MAX_WATCH_DEPTH {
        out.unreadable_dirs.push(rel.to_string());
        return;
    }
    let entries = match fs::read_dir(abs) {
        Ok(entries) => entries,
        Err(err) => {
            let _is_locked = crate::is_file_locked_or_sharing_error(&err);
            out.unreadable_dirs.push(rel.to_string());
            return;
        }
    };
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(_) => continue,
        };
        let name = entry.file_name().to_string_lossy().into_owned();
        let child_rel = if rel.is_empty() {
            name.clone()
        } else {
            format!("{rel}/{name}")
        };
        if is_excluded(&child_rel, exclude_prefixes) || has_hard_excluded_segment(&child_rel) {
            continue;
        }
        if simulated_unreadable
            .iter()
            .any(|dir| is_within(&child_rel, dir) || *dir == child_rel)
        {
            out.unreadable_dirs.push(child_rel);
            continue;
        }
        let child_abs = abs.join(&name);
        let meta = match fs::symlink_metadata(&child_abs) {
            Ok(meta) => meta,
            Err(err) => {
                let reason = if crate::is_file_locked_or_sharing_error(&err) {
                    format!("file locked or sharing contention: {err}")
                } else {
                    err.to_string()
                };
                out.unreadable_files.push((child_rel, reason));
                continue;
            }
        };
        if crate::is_cloud_placeholder(&meta) {
            // Never open or read a dehydrated cloud-placeholder stub; surface
            // it as an unreadable file so tracked state is preserved.
            out.unreadable_files.push((
                child_rel,
                "cloud placeholder skipped (hydration avoided)".to_string(),
            ));
            continue;
        }
        if is_link_like(&meta) {
            // Symlinks and Windows reparse points (including NTFS junctions)
            // are never followed or hashed; surface a gap instead of
            // recursing forever or reporting false removals beneath them.
            out.unreadable_dirs.push(child_rel);
            continue;
        }
        if meta.is_dir() {
            if depth >= MAX_WATCH_DEPTH {
                out.unreadable_dirs.push(child_rel);
                continue;
            }
            walk_live_dir(
                &child_abs,
                &child_rel,
                exclude_prefixes,
                previous_stamps,
                simulated_unreadable,
                scan_now_nanos,
                verify_mode,
                depth + 1,
                out,
            );
        } else if meta.is_file() {
            let size_bytes = meta.len();
            let modified_nanos = stamp_modified_nanos(&meta);
            let can_reuse = verify_mode == WatchVerifyMode::IncrementalStamp
                && matches!(
                    (previous_stamps.get(&child_rel), modified_nanos, scan_now_nanos),
                    (Some(prev), Some(cur_mtime), Some(now_ns))
                        if prev.size_bytes == size_bytes
                            && prev.modified_nanos == Some(cur_mtime)
                            && now_ns.saturating_sub(cur_mtime) > RACY_MTIME_WINDOW_NANOS
                );
            if can_reuse {
                if let Some(prev) = previous_stamps.get(&child_rel) {
                    out.entries.insert(child_rel, prev.clone());
                    continue;
                }
            }
            let rev = match fs::File::open(&child_abs).and_then(ContentRevision::of_reader) {
                Ok(rev) => rev,
                Err(err) => {
                    let reason = if crate::is_file_locked_or_sharing_error(&err) {
                        format!("file locked or sharing contention: {err}")
                    } else {
                        err.to_string()
                    };
                    out.unreadable_files.push((child_rel, reason));
                    continue;
                }
            };
            out.entries.insert(
                child_rel,
                DiskEntrySnapshot {
                    size_bytes,
                    modified_nanos,
                    revision: rev,
                },
            );
        }
    }
}

type OpenedOsWatch = (
    RecommendedWatcher,
    mpsc::Receiver<notify::Result<NotifyEvent>>,
    Arc<AtomicBool>,
);

/// Create a live recursive OS watch over `root` feeding a bounded,
/// non-blocking channel. `follow_symlinks` is explicitly disabled so kernel
/// watchers never traverse symlinked directories or Windows junctions.
fn open_os_watch(root: &Path) -> Result<OpenedOsWatch, WatchError> {
    let (tx, rx) = mpsc::sync_channel::<notify::Result<NotifyEvent>>(NOTIFY_CHANNEL_CAPACITY);
    let overflow = Arc::new(AtomicBool::new(false));
    let overflow_cb = Arc::clone(&overflow);
    let config = NotifyConfig::default()
        .with_follow_symlinks(false)
        .with_event_kinds(notify::EventKindMask::CORE);
    let mut watcher = RecommendedWatcher::new(
        move |res: notify::Result<NotifyEvent>| {
            if tx.try_send(res).is_err() {
                overflow_cb.store(true, Ordering::Release);
            }
        },
        config,
    )
    .map_err(|e| {
        WatchError::Io(format!(
            "cannot initialize OS directory watcher for '{}': {e}",
            root.display()
        ))
    })?;
    watcher.watch(root, RecursiveMode::Recursive).map_err(|e| {
        WatchError::Io(format!(
            "cannot register OS directory watcher on '{}': {e}",
            root.display()
        ))
    })?;
    Ok((watcher, rx, overflow))
}

/// Strip a Windows verbatim path prefix (`\\?\` or `//?/`) after separator
/// normalization so lexically identical paths compare equal. UNC verbatim
/// prefixes (`//?/UNC/`) are rewritten to a normal UNC path (`//server/share`).
fn strip_verbatim_prefix(normalized: &str) -> String {
    if let Some(head) = normalized.get(..8) {
        if head.eq_ignore_ascii_case("//?/unc/") {
            return format!("//{}", &normalized[8..]);
        }
    }
    normalized
        .strip_prefix("//?/")
        .unwrap_or(normalized)
        .to_string()
}

/// Remove the macOS `/private` alias prefix from `/private/var`, `/private/tmp`,
/// and `/private/etc` paths unconditionally.
///
/// This helper is pure and platform-agnostic; only
/// [`strip_macos_private_alias`] gates it to macOS.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn strip_macos_private_alias_unconditional(normalized: &str) -> &str {
    const ALIASES: [&str; 3] = ["/private/var", "/private/tmp", "/private/etc"];
    for alias in ALIASES {
        if normalized == alias
            || normalized
                .strip_prefix(alias)
                .is_some_and(|rest| rest.starts_with('/'))
        {
            return &normalized["/private".len()..];
        }
    }
    normalized
}

/// Remove the macOS `/private` alias prefix from `/private/var`, `/private/tmp`,
/// and `/private/etc` paths on macOS only.
///
/// On non-macOS targets the input is returned unchanged so alias folding never
/// affects path identity on those platforms.
#[cfg(target_os = "macos")]
fn strip_macos_private_alias(normalized: &str) -> &str {
    strip_macos_private_alias_unconditional(normalized)
}

/// Remove the macOS `/private` alias prefix from `/private/var`, `/private/tmp`,
/// and `/private/etc` paths on macOS only.
///
/// On non-macOS targets the input is returned unchanged so alias folding never
/// affects path identity on those platforms.
#[cfg(not(target_os = "macos"))]
fn strip_macos_private_alias(normalized: &str) -> &str {
    normalized
}

fn normalize_lexical_path(path: &Path) -> String {
    let replaced = path.to_string_lossy().replace('\\', "/");
    let stripped = strip_verbatim_prefix(&replaced);
    strip_macos_private_alias(&stripped).to_string()
}

/// Lexically relativize `path` against `root` after separator normalization,
/// tolerating Windows verbatim prefixes, macOS `/private` aliases, and
/// Windows/macOS directory case differences.
fn lexical_rel_from_root(root: &Path, path: &Path) -> Option<PathBuf> {
    let root_norm = normalize_lexical_path(root);
    let path_norm = normalize_lexical_path(path);
    let root_trim = root_norm.trim_end_matches('/');
    let prefix_len = root_trim.len();
    let path_prefix = path_norm.get(..prefix_len)?;
    let boundary_matches = if cfg!(any(windows, target_os = "macos")) {
        path_prefix.eq_ignore_ascii_case(root_trim)
    } else {
        path_prefix == root_trim
    };
    if !root_trim.is_empty() && !boundary_matches {
        return None;
    }
    if root_trim.is_empty() {
        let trimmed = path_norm.trim_start_matches('/');
        if trimmed.is_empty() {
            None
        } else {
            Some(PathBuf::from(trimmed))
        }
    } else if path_norm.as_bytes().get(prefix_len) != Some(&b'/') {
        None
    } else {
        path_norm
            .get(prefix_len + 1..)
            .map(PathBuf::from)
            .filter(|rel| !rel.as_os_str().is_empty())
    }
}

/// Normalize an OS notification path to a root-relative `/`-separated path,
/// returning `None` for the root itself, paths outside the root, or empty
/// paths.
fn rel_path_from_event_path(root: &Path, path: &Path) -> Option<String> {
    if path.as_os_str().is_empty() {
        return None;
    }
    let rel = if path.is_absolute() {
        if let Some(stripped) = path
            .strip_prefix(root)
            .ok()
            .filter(|p| !p.as_os_str().is_empty())
        {
            stripped.to_path_buf()
        } else if let Ok(canon_root) = root.canonicalize() {
            if let Some(stripped) = path
                .strip_prefix(&canon_root)
                .ok()
                .filter(|p| !p.as_os_str().is_empty())
            {
                stripped.to_path_buf()
            } else if let Ok(canon_path) = path.canonicalize() {
                if let Some(stripped) = canon_path
                    .strip_prefix(&canon_root)
                    .ok()
                    .filter(|p| !p.as_os_str().is_empty())
                {
                    stripped.to_path_buf()
                } else {
                    lexical_rel_from_root(&canon_root, &canon_path)
                        .or_else(|| lexical_rel_from_root(&canon_root, path))?
                }
            } else {
                lexical_rel_from_root(&canon_root, path)?
            }
        } else if let Ok(canon_path) = path.canonicalize() {
            lexical_rel_from_root(root, &canon_path)?
        } else {
            lexical_rel_from_root(root, path)?
        }
    } else {
        path.to_path_buf()
    };
    let rel = normalize_rel(&rel.to_string_lossy());
    if rel.is_empty() {
        None
    } else {
        Some(rel)
    }
}

/// A translated OS notification hint, ready to be paired with a sequence
/// number and fed through [`WatchSubscription::ingest_raw_events`].
struct NotifyHint {
    rel_path: String,
    kind: MonitorEventKind,
}

fn is_under_unreadable(rel: &str, walk: &LiveDiskWalk) -> bool {
    walk.unreadable_dirs
        .iter()
        .any(|dir| dir.is_empty() || is_within(rel, dir))
}

fn is_unreadable_file(rel: &str, walk: &LiveDiskWalk) -> bool {
    walk.unreadable_files.iter().any(|(path, _)| path == rel)
}

/// Translate one `notify` event into root-relative hints, filtered against the
/// verified disk walk so excluded paths, unreadable subtrees, directory
/// events, and no-op metadata notifications never fabricate verdicts.
fn translate_notify_event(
    event: &NotifyEvent,
    root: &Path,
    exclude_prefixes: &[String],
    walk: &LiveDiskWalk,
    known_revisions: &BTreeMap<String, ContentRevision>,
) -> Vec<NotifyHint> {
    let mut hints = Vec::new();
    if event.paths.iter().any(|path| {
        rel_path_from_event_path(root, path).is_some_and(|rel| has_hard_excluded_segment(&rel))
    }) {
        return hints;
    }
    match &event.kind {
        NotifyEventKind::Access(_) => {}
        NotifyEventKind::Modify(ModifyKind::Name(RenameMode::Both)) if event.paths.len() >= 2 => {
            let Some(from_rel) = rel_path_from_event_path(root, &event.paths[0]) else {
                return hints;
            };
            let Some(to_rel) = rel_path_from_event_path(root, &event.paths[1]) else {
                return hints;
            };
            if from_rel == to_rel
                || is_excluded(&from_rel, exclude_prefixes)
                || is_excluded(&to_rel, exclude_prefixes)
                || has_hard_excluded_segment(&from_rel)
                || has_hard_excluded_segment(&to_rel)
                || !walk.entries.contains_key(&to_rel)
            {
                return hints;
            }
            let target_known = known_revisions.contains_key(&to_rel);
            if target_known {
                // Rename over an existing tracked target is an editor-style
                // atomic replace: the live bytes at the target are
                // authoritative. Require a verified revision change so a
                // delayed notification for an already-reconciled rename emits
                // nothing; a retired tracked source is reported by the
                // verified disk walk below.
                let target_changed = known_revisions.get(&to_rel)
                    != walk.entries.get(&to_rel).map(|snap| &snap.revision);
                if target_changed {
                    hints.push(NotifyHint {
                        rel_path: to_rel,
                        kind: MonitorEventKind::AtomicTempReplace,
                    });
                }
            } else if is_under_unreadable(&from_rel, walk) || is_unreadable_file(&from_rel, walk) {
                // The source subtree is unreadable, so moving knowledge away
                // from it could hide a file that still exists. Report the
                // destination as a verified create/update instead.
                hints.push(NotifyHint {
                    rel_path: to_rel,
                    kind: MonitorEventKind::Create,
                });
            } else {
                hints.push(NotifyHint {
                    rel_path: to_rel,
                    kind: MonitorEventKind::BatchRename { from: from_rel },
                });
            }
        }
        NotifyEventKind::Remove(_) => {
            for path in &event.paths {
                let Some(rel) = rel_path_from_event_path(root, path) else {
                    continue;
                };
                if is_excluded(&rel, exclude_prefixes) || has_hard_excluded_segment(&rel) {
                    continue;
                }
                if !known_revisions.contains_key(&rel)
                    || walk.entries.contains_key(&rel)
                    || is_under_unreadable(&rel, walk)
                    || is_unreadable_file(&rel, walk)
                {
                    continue;
                }
                hints.push(NotifyHint {
                    rel_path: rel,
                    kind: MonitorEventKind::Remove,
                });
            }
        }
        NotifyEventKind::Create(_)
        | NotifyEventKind::Modify(_)
        | NotifyEventKind::Any
        | NotifyEventKind::Other => {
            for path in &event.paths {
                let Some(rel) = rel_path_from_event_path(root, path) else {
                    continue;
                };
                if is_excluded(&rel, exclude_prefixes) {
                    continue;
                }
                let Some(snapshot) = walk.entries.get(&rel) else {
                    continue;
                };
                match known_revisions.get(&rel) {
                    None => hints.push(NotifyHint {
                        rel_path: rel,
                        kind: MonitorEventKind::Create,
                    }),
                    Some(previous) if previous != &snapshot.revision => hints.push(NotifyHint {
                        rel_path: rel,
                        kind: MonitorEventKind::Modify,
                    }),
                    Some(_) => {}
                }
            }
        }
    }
    hints
}

fn poll_core_once(
    core: &mut LiveWatchCore,
    simulated_unreadable: &[String],
    verify_mode: WatchVerifyMode,
) -> Result<Vec<ReconciledWatchChange>, WatchError> {
    match core.subscription.state {
        WatchState::Active => {}
        WatchState::Paused => return Err(WatchError::Paused),
        WatchState::Stopped => return Err(WatchError::Stopped),
        WatchState::ReauthRequired => {
            return Err(WatchError::Io(
                "watcher requires reauthentication before polling".to_string(),
            ))
        }
    }

    let walk = walk_live_disk(
        &core.subscription.root,
        &core.subscription.exclude_prefixes,
        &core.disk_snapshots,
        simulated_unreadable,
        now_unix_nanos(),
        verify_mode,
    );

    // Drain the bounded OS watcher channel without ever blocking, then
    // translate notifications against the verified disk walk below.
    let mut drained = Vec::new();
    let mut notify_disconnected = false;
    match core.notify_rx.as_ref() {
        Some(rx) => loop {
            match rx.try_recv() {
                Ok(item) => drained.push(item),
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    notify_disconnected = true;
                    break;
                }
            }
        },
        None => notify_disconnected = true,
    }

    let mut hints = Vec::new();
    let mut notify_gap_reasons = Vec::new();
    let mut first_error: Option<String> = None;
    let mut error_count = 0usize;
    for item in drained {
        match item {
            Ok(event) => hints.extend(translate_notify_event(
                &event,
                &core.subscription.root,
                &core.subscription.exclude_prefixes,
                &walk,
                &core.subscription.known_revisions,
            )),
            Err(err) => {
                error_count += 1;
                if first_error.is_none() {
                    first_error = Some(err.to_string());
                }
            }
        }
    }
    if let Some(detail) = first_error {
        let detail = if error_count > 1 {
            format!("{detail} (and {} more errors)", error_count - 1)
        } else {
            detail
        };
        notify_gap_reasons.push(format!(
            "OS watch backend reported an error: {detail}; live disk rescan reconciled surviving files"
        ));
    }
    if core.notify_overflow.swap(false, Ordering::AcqRel) {
        notify_gap_reasons.push(
            "OS watch event queue overflowed and dropped notifications; live disk rescan reconciled surviving files"
                .to_string(),
        );
    }
    if notify_disconnected {
        notify_gap_reasons.push(
            "OS watch event stream disconnected; live disk rescan reconciled surviving files"
                .to_string(),
        );
    }

    // Prefer rename hints over overlapping create/remove notifications for the
    // same paths emitted by the same rename batch.
    let mut rename_sources: BTreeSet<String> = BTreeSet::new();
    for hint in &hints {
        if let MonitorEventKind::BatchRename { from } = &hint.kind {
            rename_sources.insert(from.clone());
        }
    }
    let mut selected: Vec<NotifyHint> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for hint in &hints {
        if matches!(&hint.kind, MonitorEventKind::BatchRename { .. })
            && seen.insert(hint.rel_path.clone())
        {
            selected.push(NotifyHint {
                rel_path: hint.rel_path.clone(),
                kind: hint.kind.clone(),
            });
        }
    }
    for hint in hints {
        if rename_sources.contains(&hint.rel_path)
            || matches!(&hint.kind, MonitorEventKind::BatchRename { .. })
        {
            continue;
        }
        if seen.insert(hint.rel_path.clone()) {
            selected.push(hint);
        }
    }

    let mut events = Vec::new();
    let mut covered: BTreeSet<String> = BTreeSet::new();
    for hint in selected {
        covered.insert(hint.rel_path.clone());
        if let MonitorEventKind::BatchRename { from } = &hint.kind {
            if !walk.entries.contains_key(from.as_str()) {
                covered.insert(from.clone());
            }
        }
        let seq = core.next_seq;
        core.next_seq = core.next_seq.saturating_add(1);
        events.push(RawWatchEvent {
            seq,
            rel_path: hint.rel_path,
            kind: hint.kind,
            from_path: None,
        });
    }

    for (rel, snap) in &walk.entries {
        if covered.contains(rel) {
            continue;
        }
        match core.subscription.known_revisions.get(rel.as_str()) {
            None => {
                let seq = core.next_seq;
                core.next_seq = core.next_seq.saturating_add(1);
                events.push(RawWatchEvent {
                    seq,
                    rel_path: rel.clone(),
                    kind: MonitorEventKind::Create,
                    from_path: None,
                });
            }
            Some(prev_rev) if prev_rev != &snap.revision => {
                let seq = core.next_seq;
                core.next_seq = core.next_seq.saturating_add(1);
                events.push(RawWatchEvent {
                    seq,
                    rel_path: rel.clone(),
                    kind: MonitorEventKind::Modify,
                    from_path: None,
                });
            }
            Some(_) => {}
        }
    }

    let mut gap_changes = Vec::new();
    let known_keys: Vec<String> = core.subscription.known_revisions.keys().cloned().collect();
    for rel in known_keys {
        if covered.contains(&rel) || walk.entries.contains_key(rel.as_str()) {
            continue;
        }
        if let Some((_, reason)) = walk.unreadable_files.iter().find(|(p, _)| p == &rel) {
            gap_changes.push(ReconciledWatchChange {
                rel_path: rel,
                kind: ObservedChangeKind::UnknownGap {
                    reason: format!("file could not be read during live poll: {reason}"),
                },
                revision: None,
                readable: false,
            });
            continue;
        }
        if let Some(dir) = walk
            .unreadable_dirs
            .iter()
            .find(|dir| dir.is_empty() || is_within(rel.as_str(), dir))
        {
            let label = if dir.is_empty() { "." } else { dir.as_str() };
            gap_changes.push(ReconciledWatchChange {
                rel_path: rel,
                kind: ObservedChangeKind::UnknownGap {
                    reason: format!(
                        "directory subtree '{label}' was unreadable during live poll; absence cannot be verified"
                    ),
                },
                revision: None,
                readable: false,
            });
            continue;
        }
        let seq = core.next_seq;
        core.next_seq = core.next_seq.saturating_add(1);
        events.push(RawWatchEvent {
            seq,
            rel_path: rel.clone(),
            kind: MonitorEventKind::Remove,
            from_path: None,
        });
        core.disk_snapshots.remove(&rel);
    }

    for (rel, reason) in &walk.unreadable_files {
        if !core.subscription.known_revisions.contains_key(rel.as_str()) {
            gap_changes.push(ReconciledWatchChange {
                rel_path: rel.clone(),
                kind: ObservedChangeKind::UnknownGap {
                    reason: format!("file could not be read during live poll: {reason}"),
                },
                revision: None,
                readable: false,
            });
        }
    }
    for dir in &walk.unreadable_dirs {
        let label = if dir.is_empty() { "." } else { dir.as_str() };
        gap_changes.push(ReconciledWatchChange {
            rel_path: dir.clone(),
            kind: ObservedChangeKind::UnknownGap {
                reason: format!("directory subtree '{label}' was unreadable during live poll"),
            },
            revision: None,
            readable: false,
        });
    }

    // Keep cached metadata snapshots consistent with notification-driven
    // removals and rename sources.
    for event in &events {
        match &event.kind {
            MonitorEventKind::Remove => {
                core.disk_snapshots.remove(&event.rel_path);
            }
            MonitorEventKind::BatchRename { from } if !walk.entries.contains_key(from.as_str()) => {
                core.disk_snapshots.remove(from);
            }
            _ => {}
        }
    }

    for reason in &notify_gap_reasons {
        core.subscription.gap_markers.push(reason.clone());
    }

    let mut outcome = core
        .subscription
        .ingest_raw_events(events)
        .map_err(WatchError::Io)?;
    core.subscription.unreadable_dirs = walk.unreadable_dirs;

    for (rel, mut snap) in walk.entries {
        if let Some(verified) = core.subscription.known_revisions.get(&rel) {
            snap.revision = verified.clone();
        }
        core.disk_snapshots.insert(rel, snap);
    }

    if !notify_gap_reasons.is_empty() {
        outcome.gap_detected = true;
    }
    let mut changes = outcome.changes;
    changes.extend(gap_changes);
    for reason in notify_gap_reasons {
        changes.push(ReconciledWatchChange {
            rel_path: String::new(),
            kind: ObservedChangeKind::UnknownGap { reason },
            revision: None,
            readable: false,
        });
    }
    Ok(changes)
}

fn persist_live_checkpoint(path: &Path, core: &LiveWatchCore) -> Result<(), WatchError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| {
                WatchError::Checkpoint(format!(
                    "cannot create checkpoint parent '{}': {e}",
                    parent.display()
                ))
            })?;
        }
    }
    let mut encoded = encode_checkpoint(&core.subscription.snapshot());
    encoded.push_str(&format!("N|{}\n", core.next_seq));
    for (rel, snap) in &core.disk_snapshots {
        let mtime = snap
            .modified_nanos
            .map(|n| n.to_string())
            .unwrap_or_else(|| "-".to_string());
        encoded.push_str(&format!(
            "D|{}|{}|{}|{}\n",
            hex_str(rel),
            snap.size_bytes,
            mtime,
            hex_str(&snap.revision.0),
        ));
    }
    fs::write(path, encoded).map_err(|e| {
        WatchError::Checkpoint(format!("cannot write checkpoint '{}': {e}", path.display()))
    })
}

fn decode_live_checkpoint(
    raw: &str,
) -> Result<(WatchCheckpoint, u64, BTreeMap<String, DiskEntrySnapshot>), String> {
    let mut base_lines = Vec::new();
    let mut next_seq = 1_u64;
    let mut disk_snapshots = BTreeMap::new();

    for line in raw.lines().filter(|l| !l.is_empty()) {
        if let Some(rest) = line.strip_prefix("N|") {
            next_seq = rest
                .parse::<u64>()
                .map_err(|e| format!("bad next_seq in checkpoint: {e}"))?;
        } else if line.starts_with("D|") {
            let parts: Vec<&str> = line.split('|').collect();
            if parts.len() != 5 {
                return Err("invalid disk snapshot record in checkpoint".to_string());
            }
            let rel = unhex_str(parts[1])?;
            let size_bytes = parts[2]
                .parse::<u64>()
                .map_err(|e| format!("bad snapshot size_bytes: {e}"))?;
            let modified_nanos = if parts[3] == "-" {
                None
            } else {
                Some(
                    parts[3]
                        .parse::<i128>()
                        .map_err(|e| format!("bad snapshot modified_nanos: {e}"))?,
                )
            };
            let revision = ContentRevision(unhex_str(parts[4])?);
            disk_snapshots.insert(
                rel,
                DiskEntrySnapshot {
                    size_bytes,
                    modified_nanos,
                    revision,
                },
            );
        } else {
            base_lines.push(line);
        }
    }

    let checkpoint = decode_checkpoint(&base_lines.join("\n"))?;
    Ok((checkpoint, next_seq, disk_snapshots))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    static NEXT_WATCH_TEMP: AtomicU64 = AtomicU64::new(0);

    struct TempWatchRoot {
        root: PathBuf,
    }

    impl TempWatchRoot {
        fn new(label: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let seq = NEXT_WATCH_TEMP.fetch_add(1, Ordering::Relaxed);
            let root = std::env::temp_dir().join(format!(
                "diff_local_live_watch_{label}_{}_{seq}_{nanos}",
                std::process::id()
            ));
            fs::create_dir_all(&root).expect("create watch test root");
            Self { root }
        }

        fn path(&self) -> &Path {
            &self.root
        }
    }

    impl Drop for TempWatchRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn write_test_file(root: &Path, rel: &str, bytes: &[u8]) {
        let full = root.join(rel.replace('/', std::path::MAIN_SEPARATOR_STR));
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("create parent dir");
        }
        fs::write(&full, bytes).expect("write test file");
    }

    /// Removes a directory link created for a loop test without traversing or
    /// deleting its target. Declared after the temp root so it drops first.
    struct LoopGuard {
        path: PathBuf,
    }

    impl Drop for LoopGuard {
        fn drop(&mut self) {
            #[cfg(windows)]
            {
                let _ = fs::remove_dir(&self.path);
            }
            #[cfg(unix)]
            {
                let _ = fs::remove_file(&self.path);
            }
        }
    }

    fn create_directory_loop(link: &Path, target: &Path) -> LoopGuard {
        #[cfg(windows)]
        {
            // `mklink /J` creates an NTFS directory junction and requires no
            // elevation, unlike a symbolic link.
            let status = std::process::Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .arg(link)
                .arg(target)
                .status()
                .expect("run mklink /J");
            assert!(
                status.success(),
                "mklink /J failed for '{}' -> '{}'",
                link.display(),
                target.display()
            );
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(target, link).expect("create symlink loop");
        }
        LoopGuard {
            path: link.to_path_buf(),
        }
    }

    #[test]
    fn live_watcher_polls_create_modify_remove_and_ignores_excluded() {
        let temp = TempWatchRoot::new("poll_basic");
        let watch_root = temp.path().join("watched");
        fs::create_dir_all(&watch_root).expect("create watched dir");
        write_test_file(&watch_root, "alpha.txt", b"alpha v1");
        write_test_file(&watch_root, "ignored/skip.txt", b"skip v1");

        let mut watcher =
            LiveOsDirectoryWatcher::new(&watch_root, vec!["ignored".to_string()], None)
                .expect("create live watcher");

        assert_eq!(watcher.state(), WatchState::Active);
        assert!(watcher.known_revisions().contains_key("alpha.txt"));
        assert!(!watcher.known_revisions().contains_key("ignored/skip.txt"));

        // Clean poll yields no spurious changes.
        let clean = watcher.poll_once().expect("clean poll");
        assert!(clean.is_empty());

        // Same-length rapid modify, new file creation, excluded edit, and removal.
        write_test_file(&watch_root, "alpha.txt", b"alpha v2");
        write_test_file(&watch_root, "sub/new.txt", b"brand new");
        write_test_file(&watch_root, "ignored/skip.txt", b"skip v2");
        write_test_file(&watch_root, "temp_del.txt", b"to remove");
        let first = watcher.poll_once().expect("poll after creates/modifies");
        let updated: Vec<&str> = first
            .iter()
            .filter_map(|c| match c.kind {
                ObservedChangeKind::Updated => Some(c.rel_path.as_str()),
                _ => None,
            })
            .collect();
        assert!(updated.contains(&"alpha.txt"));
        assert!(updated.contains(&"sub/new.txt"));
        assert!(updated.contains(&"temp_del.txt"));
        assert!(!updated.contains(&"ignored/skip.txt"));
        assert_eq!(
            watcher.known_revisions().get("alpha.txt"),
            Some(&ContentRevision::of_bytes(b"alpha v2"))
        );

        fs::remove_file(watch_root.join("temp_del.txt")).expect("remove temp_del");
        let second = watcher.poll_once().expect("poll after removal");
        assert_eq!(second.len(), 1);
        assert_eq!(second[0].rel_path, "temp_del.txt");
        assert_eq!(second[0].kind, ObservedChangeKind::Removed);
        assert!(!watcher.known_revisions().contains_key("temp_del.txt"));
    }

    #[test]
    fn live_watcher_pause_resume_stop_and_checkpoint_restart() {
        let temp = TempWatchRoot::new("lifecycle");
        let watch_root = temp.path().join("watched");
        let ckpt_path = temp.path().join("state").join("live.ckpt");
        fs::create_dir_all(&watch_root).expect("create watched dir");
        write_test_file(&watch_root, "doc.txt", b"v1");

        let mut watcher =
            LiveOsDirectoryWatcher::new(&watch_root, Vec::new(), Some(ckpt_path.clone()))
                .expect("create live watcher");

        watcher.pause();
        assert_eq!(watcher.state(), WatchState::Paused);
        assert_eq!(watcher.poll_once(), Err(WatchError::Paused));

        // Offline edit during pause must surface immediately upon resume.
        write_test_file(&watch_root, "doc.txt", b"v2-during-pause");
        let resume_changes = watcher.resume().expect("resume watcher");
        assert_eq!(watcher.state(), WatchState::Active);
        assert!(resume_changes.iter().any(|c| {
            c.rel_path == "doc.txt"
                && c.kind == ObservedChangeKind::Updated
                && c.revision == Some(ContentRevision::of_bytes(b"v2-during-pause"))
        }));
        assert!(!watcher.gap_markers().is_empty());

        // Stop persists checkpoint and rejects future polls.
        watcher.stop().expect("stop watcher");
        assert_eq!(watcher.state(), WatchState::Stopped);
        assert_eq!(watcher.poll_once(), Err(WatchError::Stopped));
        assert!(ckpt_path.exists());

        // Offline edits while stopped are detected on reopen + poll_once.
        write_test_file(&watch_root, "doc.txt", b"v3-offline");
        write_test_file(&watch_root, "added_offline.txt", b"offline create");
        let mut reopened = LiveOsDirectoryWatcher::open_from_checkpoint(&watch_root, &ckpt_path)
            .expect("reopen from checkpoint");
        assert_eq!(reopened.state(), WatchState::Active);
        let offline_changes = reopened.poll_once().expect("poll after restart");
        assert!(offline_changes.iter().any(|c| {
            c.rel_path == "doc.txt"
                && c.kind == ObservedChangeKind::Updated
                && c.revision == Some(ContentRevision::of_bytes(b"v3-offline"))
        }));
        assert!(offline_changes.iter().any(|c| {
            c.rel_path == "added_offline.txt"
                && c.kind == ObservedChangeKind::Updated
                && c.revision == Some(ContentRevision::of_bytes(b"offline create"))
        }));
    }

    #[test]
    fn live_watcher_unreadable_subtree_never_emits_false_delete() {
        let temp = TempWatchRoot::new("unreadable");
        let watch_root = temp.path().join("watched");
        fs::create_dir_all(&watch_root).expect("create watched dir");
        write_test_file(&watch_root, "vault/secret.txt", b"sealed");
        write_test_file(&watch_root, "open.txt", b"open");

        let mut watcher =
            LiveOsDirectoryWatcher::new(&watch_root, Vec::new(), None).expect("create watcher");

        fs::remove_file(watch_root.join("open.txt")).expect("remove open.txt");
        let changes = watcher
            .poll_once_with_unreadable(&["vault"])
            .expect("poll with unreadable vault");

        assert!(changes
            .iter()
            .any(|c| { c.rel_path == "open.txt" && c.kind == ObservedChangeKind::Removed }));
        assert!(changes.iter().any(|c| {
            c.rel_path == "vault/secret.txt"
                && matches!(c.kind, ObservedChangeKind::UnknownGap { .. })
        }));
        assert!(!changes.iter().any(|c| {
            c.rel_path == "vault/secret.txt" && c.kind == ObservedChangeKind::Removed
        }));
        assert!(watcher.known_revisions().contains_key("vault/secret.txt"));
    }

    #[test]
    fn live_watcher_background_thread_detects_atomic_replace_and_joins_on_stop() {
        let temp = TempWatchRoot::new("bg_thread");
        let watch_root = temp.path().join("watched");
        fs::create_dir_all(&watch_root).expect("create watched dir");
        write_test_file(&watch_root, "config.txt", b"initial");

        let mut watcher =
            LiveOsDirectoryWatcher::new(&watch_root, Vec::new(), None).expect("create watcher");
        watcher
            .spawn_polling(Duration::from_millis(15))
            .expect("spawn background polling");

        // Perform an atomic temp-file write + rename.
        let tmp_file = watch_root.join("config.txt.tmp");
        let target_file = watch_root.join("config.txt");
        fs::write(&tmp_file, b"atomically replaced content").expect("write tmp");
        fs::rename(&tmp_file, &target_file).expect("rename over target");

        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        let mut observed = Vec::new();
        while std::time::Instant::now() < deadline {
            observed.extend(watcher.drain_events());
            if observed.iter().any(|c| {
                c.rel_path == "config.txt"
                    && c.kind == ObservedChangeKind::Updated
                    && c.revision == Some(ContentRevision::of_bytes(b"atomically replaced content"))
            }) {
                break;
            }
            thread::sleep(Duration::from_millis(15));
        }

        assert!(
            observed.iter().any(|c| {
                c.rel_path == "config.txt"
                    && c.kind == ObservedChangeKind::Updated
                    && c.revision == Some(ContentRevision::of_bytes(b"atomically replaced content"))
            }),
            "background watcher must detect atomic replace, got {observed:?}"
        );

        watcher
            .stop()
            .expect("stop joins background thread cleanly");
        assert_eq!(watcher.state(), WatchState::Stopped);
        assert_eq!(watcher.poll_once(), Err(WatchError::Stopped));
    }

    #[test]
    fn directory_loop_is_not_followed_and_utf8_paths_still_observe_changes() {
        let temp = TempWatchRoot::new("loop_utf8");
        let watch_root = temp.path().join("watched");
        fs::create_dir_all(&watch_root).expect("create watched dir");
        write_test_file(&watch_root, "top.txt", b"top v1");
        write_test_file(&watch_root, "中文/测试.txt", b"utf8 v1");
        let _loop_guard = create_directory_loop(&watch_root.join("loop"), &watch_root);

        // WatchSubscription baseline + catch-up rescan must terminate without
        // following the loop and still observe the Chinese UTF-8 path.
        let mut subscription = WatchSubscription::new("loop-sub", &watch_root, Vec::new())
            .expect("create subscription with loop junction");
        assert_eq!(
            subscription.known_revisions().get("中文/测试.txt"),
            Some(&ContentRevision::of_bytes(b"utf8 v1"))
        );
        assert!(!subscription.known_revisions().contains_key("loop"));

        write_test_file(&watch_root, "中文/测试.txt", b"utf8 v2 after rescan");
        let outcome = subscription
            .catchup_rescan("loop cycle probe")
            .expect("catchup rescan completes safely");
        assert!(outcome.changes.len() < 64, "walk must stay finite");
        assert!(outcome.changes.iter().any(|c| {
            c.rel_path == "中文/测试.txt"
                && c.kind == ObservedChangeKind::Updated
                && c.revision == Some(ContentRevision::of_bytes(b"utf8 v2 after rescan"))
        }));
        assert!(!outcome
            .changes
            .iter()
            .any(|c| c.rel_path == "中文/测试.txt" && c.kind == ObservedChangeKind::Removed));
        assert_eq!(
            subscription.known_revisions().get("中文/测试.txt"),
            Some(&ContentRevision::of_bytes(b"utf8 v2 after rescan"))
        );

        // Live OS watcher must also terminate, never follow the loop, and
        // report the UTF-8 modification.
        let mut watcher = LiveOsDirectoryWatcher::new(&watch_root, Vec::new(), None)
            .expect("create live watcher");
        assert!(watcher.known_revisions().contains_key("中文/测试.txt"));
        write_test_file(&watch_root, "中文/测试.txt", b"utf8 v3 live");
        let changes = watcher
            .poll_once()
            .expect("live poll completes safely with loop junction");
        assert!(changes.len() < 64, "live walk must stay finite");
        assert!(changes.iter().any(|c| {
            c.rel_path == "中文/测试.txt"
                && c.kind == ObservedChangeKind::Updated
                && c.revision == Some(ContentRevision::of_bytes(b"utf8 v3 live"))
        }));
        assert!(!changes
            .iter()
            .any(|c| c.kind == ObservedChangeKind::Removed));
        assert_eq!(
            watcher.known_revisions().get("中文/测试.txt"),
            Some(&ContentRevision::of_bytes(b"utf8 v3 live"))
        );
    }

    /// Replace the live notify receiver with a test-controlled channel so
    /// error and overflow paths can be exercised deterministically.
    fn install_test_notify_channel(
        watcher: &mut LiveOsDirectoryWatcher,
    ) -> mpsc::SyncSender<notify::Result<NotifyEvent>> {
        let (tx, rx) = mpsc::sync_channel::<notify::Result<NotifyEvent>>(8);
        let mut guard = watcher.core.lock().expect("lock watcher core");
        guard.notify_rx = Some(rx);
        guard.notify_overflow = Arc::new(AtomicBool::new(false));
        tx
    }

    fn sample_notify_error() -> notify::Error {
        let missing = std::env::temp_dir().join(format!(
            "diff_local_missing_watch_root_{}_{}",
            std::process::id(),
            NEXT_WATCH_TEMP.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&missing);
        let mut throwaway = RecommendedWatcher::new(
            |_res: notify::Result<NotifyEvent>| {},
            NotifyConfig::default(),
        )
        .expect("create throwaway");
        throwaway
            .watch(&missing, RecursiveMode::Recursive)
            .expect_err("watching a missing path must report a notify error")
    }

    #[test]
    fn live_watcher_holds_and_releases_notify_os_watch_handle() {
        let temp = TempWatchRoot::new("notify_handle");
        let watch_root = temp.path().join("watched");
        fs::create_dir_all(&watch_root).expect("create watched dir");
        write_test_file(&watch_root, "watched.txt", b"v1");

        let mut watcher = LiveOsDirectoryWatcher::new(&watch_root, Vec::new(), None)
            .expect("create live watcher with notify handle");
        assert!(
            watcher.os_watcher.is_some(),
            "live watcher must hold a RecommendedWatcher OS watch handle"
        );
        assert!(
            watcher
                .core
                .lock()
                .expect("lock watcher core")
                .notify_rx
                .is_some(),
            "live watcher must wire a notify event receiver"
        );
        assert!(watcher.poll_once().expect("clean poll").is_empty());

        watcher.stop().expect("stop releases notify handle");
        assert!(
            watcher.os_watcher.is_none(),
            "stop must drop the RecommendedWatcher handle"
        );
        assert!(
            watcher
                .core
                .lock()
                .expect("lock watcher core")
                .notify_rx
                .is_none(),
            "stop must release the notify receiver"
        );
        assert_eq!(watcher.poll_once(), Err(WatchError::Stopped));
    }

    #[test]
    fn notify_overflow_and_errors_emit_explicit_gap_and_never_false_delete() {
        let temp = TempWatchRoot::new("notify_gap");
        let watch_root = temp.path().join("watched");
        fs::create_dir_all(&watch_root).expect("create watched dir");
        write_test_file(&watch_root, "kept.txt", b"kept v1");
        write_test_file(&watch_root, "vault/secret.txt", b"sealed");

        let mut watcher =
            LiveOsDirectoryWatcher::new(&watch_root, Vec::new(), None).expect("create watcher");
        let tx = install_test_notify_channel(&mut watcher);
        tx.send(Err(sample_notify_error()))
            .expect("inject notify error");

        let error_changes = watcher
            .poll_once_with_unreadable(&["vault"])
            .expect("poll after notify error");
        assert!(
            error_changes.iter().any(|c| {
                c.rel_path.is_empty()
                    && matches!(
                        &c.kind,
                        ObservedChangeKind::UnknownGap { reason }
                            if reason.contains("OS watch backend")
                    )
            }),
            "notify error must surface a subscription-wide UnknownGap, got {error_changes:?}"
        );
        assert!(error_changes.iter().any(|c| {
            c.rel_path == "vault/secret.txt"
                && matches!(c.kind, ObservedChangeKind::UnknownGap { .. })
        }));
        assert!(!error_changes
            .iter()
            .any(|c| c.rel_path == "vault/secret.txt" && c.kind == ObservedChangeKind::Removed));
        assert!(watcher.known_revisions().contains_key("vault/secret.txt"));
        assert!(watcher
            .gap_markers()
            .iter()
            .any(|marker| marker.contains("OS watch backend")));

        watcher
            .core
            .lock()
            .expect("lock watcher core")
            .notify_overflow
            .store(true, Ordering::Release);
        write_test_file(&watch_root, "kept.txt", b"kept v2");
        let overflow_changes = watcher
            .poll_once_with_unreadable(&["vault"])
            .expect("poll after notify overflow");
        assert!(
            overflow_changes.iter().any(|c| {
                c.rel_path.is_empty()
                    && matches!(
                        &c.kind,
                        ObservedChangeKind::UnknownGap { reason }
                            if reason.contains("overflow")
                    )
            }),
            "overflow must surface a subscription-wide UnknownGap, got {overflow_changes:?}"
        );
        assert!(
            overflow_changes.iter().any(|c| {
                c.rel_path == "kept.txt"
                    && c.kind == ObservedChangeKind::Updated
                    && c.revision == Some(ContentRevision::of_bytes(b"kept v2"))
            }),
            "verified disk reconciliation must still run after overflow"
        );
        assert!(!overflow_changes
            .iter()
            .any(|c| c.rel_path == "vault/secret.txt" && c.kind == ObservedChangeKind::Removed));
        assert!(watcher
            .gap_markers()
            .iter()
            .any(|marker| marker.contains("overflow")));
    }

    #[test]
    fn poll_force_hash_verify_detects_same_size_same_mtime_rewrite() {
        let root = std::env::temp_dir().join(format!(
            "diffspan-watch-g19-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&root).expect("create g19 watch root");
        let path = root.join("g19.txt");
        std::fs::write(&path, b"AlphaToken1234").expect("write initial g19 content");
        let one_hour_ago = std::time::SystemTime::now()
            .checked_sub(std::time::Duration::from_secs(3600))
            .expect("one hour ago");
        std::fs::File::options()
            .write(true)
            .open(&path)
            .expect("open g19 for initial mtime update")
            .set_modified(one_hour_ago)
            .expect("set initial g19 mtime");

        let mut watcher = LiveOsDirectoryWatcher::with_subscription_id(
            "g19-verify-mode-test",
            &root,
            Vec::new(),
            None,
        )
        .expect("initialize g19 watcher");

        std::fs::write(&path, b"OmegaToken1234").expect("overwrite g19 content");
        std::fs::File::options()
            .write(true)
            .open(&path)
            .expect("open g19 for mtime restore")
            .set_modified(one_hour_ago)
            .expect("restore g19 mtime");

        std::thread::sleep(std::time::Duration::from_millis(50));
        {
            let guard = watcher.core.lock().expect("lock watcher core");
            if let Some(rx) = guard.notify_rx.as_ref() {
                while rx.try_recv().is_ok() {}
            }
        }

        let incremental = watcher
            .poll_once_with_mode(WatchVerifyMode::IncrementalStamp)
            .expect("poll incremental stamp");
        assert!(
            incremental.is_empty(),
            "IncrementalStamp must reuse cached digest when size + mtime match, got {incremental:?}"
        );

        let forced = watcher
            .poll_once_with_mode(WatchVerifyMode::ForceHashVerify)
            .expect("poll force hash verify");
        assert_eq!(
            forced.len(),
            1,
            "expected exactly one force-verified change, got {forced:?}"
        );
        assert_eq!(forced[0].rel_path, "g19.txt");
        assert_eq!(forced[0].kind, ObservedChangeKind::Updated);
        assert_eq!(
            forced[0].revision,
            Some(ContentRevision::of_bytes(b"OmegaToken1234"))
        );

        drop(watcher);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn strip_verbatim_prefix_handles_unc_and_drive_prefixes() {
        assert_eq!(
            strip_verbatim_prefix("//?/UNC/srv/share/a.txt"),
            "//srv/share/a.txt"
        );
        assert_eq!(
            strip_verbatim_prefix("//?/unc/srv/share/a.txt"),
            "//srv/share/a.txt"
        );
        assert_eq!(strip_verbatim_prefix("//?/C:/temp/a.txt"), "C:/temp/a.txt");
        assert_eq!(strip_verbatim_prefix("/tmp/a.txt"), "/tmp/a.txt");
    }

    #[test]
    fn lexical_rel_from_root_handles_unc_private_alias_and_case() {
        use std::path::{Path, PathBuf};

        assert_eq!(
            lexical_rel_from_root(
                Path::new("//?/unc/srv/share/root"),
                Path::new("//?/UNC/srv/share/root/a.txt")
            ),
            Some(PathBuf::from("a.txt"))
        );
        let private_alias_expected = if cfg!(target_os = "macos") {
            Some(PathBuf::from("a.txt"))
        } else {
            None
        };
        assert_eq!(
            lexical_rel_from_root(
                Path::new("/private/var/folders/work"),
                Path::new("/var/folders/work/a.txt")
            ),
            private_alias_expected
        );
        assert_eq!(
            lexical_rel_from_root(
                Path::new("/var/folders/work"),
                Path::new("/private/var/folders/work/a.txt")
            ),
            private_alias_expected
        );
        assert_eq!(
            lexical_rel_from_root(Path::new("/private/tmp"), Path::new("/private/tmp/a.txt")),
            Some(PathBuf::from("a.txt"))
        );
        assert_eq!(
            lexical_rel_from_root(Path::new("/private/etc"), Path::new("/private/etc/hosts")),
            Some(PathBuf::from("hosts"))
        );

        let root = Path::new("/Users/Shared/Root");
        let path = Path::new("/users/shared/root/File.txt");
        let expected = if cfg!(any(windows, target_os = "macos")) {
            Some(PathBuf::from("File.txt"))
        } else {
            None
        };
        assert_eq!(lexical_rel_from_root(root, path), expected);
    }

    #[test]
    fn is_excluded_normalizes_separators_and_respects_platform_case() {
        let prefixes = vec![
            "ignored".to_string(),
            "Build/Out".to_string(),
            "cache\\nested".to_string(),
            "/slash/".to_string(),
        ];
        assert!(is_excluded("ignored", &prefixes));
        assert!(is_excluded("ignored/x", &prefixes));
        assert!(!is_excluded("ignored2", &prefixes));
        assert!(is_excluded("ignored\\x", &prefixes));
        assert!(is_excluded("/ignored/x/", &prefixes));
        assert!(is_excluded("cache/nested/file.txt", &prefixes));
        assert!(is_excluded("cache\\nested\\file.txt", &prefixes));
        assert!(is_excluded("slash/file.txt", &prefixes));

        let case_prefixes = vec!["Build/Out".to_string()];
        let exact_prefixes = vec!["ignored".to_string()];
        if cfg!(any(windows, target_os = "macos")) {
            assert!(is_excluded("build/out/file.txt", &case_prefixes));
            assert!(is_excluded("IGNORED", &exact_prefixes));
        } else {
            assert!(!is_excluded("build/out/file.txt", &case_prefixes));
            assert!(!is_excluded("IGNORED", &exact_prefixes));
        }
    }

    #[test]
    fn strip_macos_private_alias_is_strictly_gated_to_macos() {
        assert_eq!(
            strip_macos_private_alias_unconditional("/private/var/folders/work"),
            "/var/folders/work"
        );
        assert_eq!(
            strip_macos_private_alias_unconditional("/private/tmp/a.txt"),
            "/tmp/a.txt"
        );
        assert_eq!(
            strip_macos_private_alias_unconditional("/private/etc/hosts"),
            "/etc/hosts"
        );
        assert_eq!(
            strip_macos_private_alias_unconditional("/private/foo"),
            "/private/foo"
        );
        assert_eq!(
            strip_macos_private_alias_unconditional("/private/variable"),
            "/private/variable"
        );

        #[cfg(not(target_os = "macos"))]
        {
            assert_eq!(strip_macos_private_alias("/private/foo"), "/private/foo");
            assert_eq!(
                strip_macos_private_alias("/private/var/folders/work"),
                "/private/var/folders/work"
            );
            assert_eq!(
                lexical_rel_from_root(
                    std::path::Path::new("/private/foo"),
                    std::path::Path::new("/private/foo/a.txt")
                ),
                Some(std::path::PathBuf::from("a.txt"))
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn live_watcher_locked_file_preserves_known_revision_and_emits_unknown_gap() {
        use std::os::windows::fs::OpenOptionsExt;

        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "diff-local-locked-file-test-{}-{unique}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).expect("create temp root");
        let tracked = root.join("tracked.txt");
        std::fs::write(&tracked, b"version-1").expect("write initial tracked file");

        let mut watcher = LiveOsDirectoryWatcher::with_subscription_id(
            "locked-file-test",
            &root,
            Vec::new(),
            None,
        )
        .expect("init watcher");

        let _initial = watcher
            .poll_once_with_mode(WatchVerifyMode::ForceHashVerify)
            .expect("initial poll");
        assert!(
            watcher
                .known_revisions()
                .keys()
                .any(|key| key.ends_with("tracked.txt")),
            "tracked file should be known after the initial poll"
        );

        let exclusive_lock = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&tracked)
            .expect("open tracked file with exclusive share mode");
        let locked_changes = watcher
            .poll_once_with_mode(WatchVerifyMode::ForceHashVerify)
            .expect("poll while locked");
        let locked_debug = format!("{locked_changes:?}");
        assert!(
            locked_debug.contains("UnknownGap"),
            "locked poll should emit UnknownGap, got: {locked_debug}"
        );
        assert!(
            locked_debug.contains("locked") || locked_debug.contains("sharing"),
            "UnknownGap reason should mention locked/sharing contention, got: {locked_debug}"
        );
        assert!(
            !locked_debug.contains("Removed"),
            "locked poll must not emit Removed, got: {locked_debug}"
        );
        assert!(
            watcher
                .known_revisions()
                .keys()
                .any(|key| key.ends_with("tracked.txt")),
            "locked file must remain in known_revisions"
        );

        drop(exclusive_lock);
        std::fs::write(&tracked, b"version-2-updated").expect("rewrite tracked file");
        let updated_changes = watcher
            .poll_once_with_mode(WatchVerifyMode::ForceHashVerify)
            .expect("poll after unlock");
        let updated_debug = format!("{updated_changes:?}");
        assert!(
            updated_debug.contains("Updated"),
            "unlocked rewrite should emit Updated, got: {updated_debug}"
        );

        drop(watcher);
        let _ = std::fs::remove_dir_all(&root);
    }
}
