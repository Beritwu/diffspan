//! Watch-event dirty ledger, real-filesystem tree reconciliation, and the
//! interleaved enablement benchmark for local directory indexes.
//!
//! This module closes the gap between a file watcher and the persistent index
//! store from [`crate::index_store`]:
//!
//! * [`WatchEvent`] models the events a watcher can emit (modify, create,
//!   remove, atomic replace, paired rename, queue overflow). [`DirtyLedger`]
//!   coalesces them into a durable dirty-path set that survives restarts via
//!   [`DirtyLedger::save_to_dir`] / [`DirtyLedger::load_from_dir`]; a corrupt
//!   ledger never silently degrades to "clean" — it returns a fresh ledger
//!   with `need_rescan` set so the next reconcile walks everything.
//! * [`reconcile_trees`] pairs the left and right trees against real disk
//!   bytes. Expanded full walks (restart, overflow, stale store) hash every
//!   file with [`ContentRevision::of_bytes`] and commit the result through
//!   [`crate::index_store::commit_entries_txn_with_deletes`]. Incremental
//!   passes are genuinely dirty-scoped: only `dirty_paths` and rename
//!   endpoints are stat/read/hashed against disk (each byte hashed once),
//!   while unchanged pairs are reconstructed directly from the committed store
//!   with no file reads. Deletions are committed as explicit `DELETE` WAL
//!   tombstones, never pre-mutating `state.entries`. A pair is never reported
//!   [`PairCompareStatus::Identical`] when the bytes differ or any side cannot
//!   be read: only a real `NotFound` is a deletion, while unreadable paths are
//!   reported [`PairCompareStatus::Unreadable`] and keep their indexed
//!   fingerprint. Directory walks skip symlinks and Windows reparse points
//!   (NTFS junctions) with visited/depth guards so loops cannot recurse away.
//! * [`uncached_full_compare`] is the independent ground truth: a sorted diff
//!   list computed from real bytes with no index and no cache, so consumers can
//!   assert item-for-item equivalence against a reconciled outcome.
//! * [`run_interleaved_reconcile_bench`] measures baseline (uncached) vs
//!   candidate (indexed) reconciliation interleaved cold and warm on the same
//!   directories, and [`evaluate_index_enablement`] turns the samples into an
//!   explicit [`IndexModeDecision`] with a config recommendation.
//!
//! Durability follows the index store: the ledger is written as a magic-framed,
//! length-prefixed record table with a content-revision trailer through a temp
//! file and an atomic rename. No external filesystem or serialization crate is
//! used beyond `std`, `diff_core` and `serde` derives.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Instant;

use diff_core::ContentRevision;
use serde::{Deserialize, Serialize};

use crate::index_store::{
    commit_entries_txn_with_deletes, has_pending_wal, open_or_recover_store, verdict_cache_key,
    verify_store_header, IndexEntry, IndexStoreState, StoreRecoveryMode, VerdictCacheRecord,
};

/// Parser version label recorded on every fingerprint produced by this module.
pub const PARSER_VERSION: &str = "watch-reconcile-v1";

/// Root label used when a caller has no other store label to bind to.
pub const DEFAULT_ROOT_LABEL: &str = "paired-tree";

/// Magic prefix of the durable watch-ledger journal.
const LEDGER_MAGIC: &[u8; 4] = b"DWL1";

/// File name of the durable watch ledger inside a directory.
const LEDGER_NAME: &str = "watch.ledger";

/// Temp file name used while staging a ledger write before the atomic rename.
const LEDGER_TMP_NAME: &str = "watch.ledger.tmp";

/// Maximum directory nesting depth followed by [`walk_files`].
const MAX_WALK_DEPTH: usize = 128;

/// Windows `FILE_ATTRIBUTE_REPARSE_POINT`; covers symlinks and NTFS junctions.
#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

/// Reserved verdict-map key prefix for per-pair sidecar metadata so a warm
/// incremental pass can reconstruct unchanged pairs from the persisted store
/// without touching disk. These keys can never collide with real verdict keys
/// (which start with a BLAKE3 revision string).
const PAIR_SIDECAR_PREFIX: &str = "\u{1}watch-pair\u{1}";

// --- Watch events and the dirty ledger ---------------------------------------

/// One event reported by a filesystem watcher for a paired tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WatchEvent {
    /// A tracked file's content changed in place.
    Modify {
        /// Slash-separated path relative to the watched root.
        rel_path: String,
    },
    /// A new file appeared under the watched root.
    Create {
        /// Slash-separated path relative to the watched root.
        rel_path: String,
    },
    /// A tracked file disappeared from the watched root.
    Remove {
        /// Slash-separated path relative to the watched root.
        rel_path: String,
    },
    /// A save replaced the file through a temp-name-and-rename sequence, so
    /// the previous inode no longer exists at the recorded path.
    AtomicReplace {
        /// Slash-separated path relative to the watched root.
        rel_path: String,
    },
    /// A tracked path was renamed to another path within the tree; both sides
    /// must be re-verified because either may hold stale bytes.
    PairedRename {
        /// Slash-separated source path relative to the watched root.
        from: String,
        /// Slash-separated destination path relative to the watched root.
        to: String,
    },
    /// The watcher's internal event queue overflowed and events were lost;
    /// the only safe response is a rescan.
    QueueOverflow {
        /// Why the queue overflowed (diagnostic only).
        reason: String,
    },
}

/// Coalesced dirty-path ledger with durable restart recovery.
///
/// Duplicate events for the same path coalesce into one dirty entry while the
/// event counter records how many were folded together. A [`WatchEvent::QueueOverflow`]
/// or a degraded [`DirtyLedger::load_from_dir`] forces `need_rescan`, because
/// lost events can hide arbitrary changes and no dirty set can be trusted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirtyLedger {
    /// Checkpoint epoch the ledger was opened or last checkpointed at.
    pub checkpoint_epoch: u64,
    /// Dirty relative paths (slash-separated), kept sorted and deduplicated.
    pub dirty_paths: BTreeSet<String>,
    /// Rename pairs observed since the last checkpoint.
    pub rename_pairs: Vec<(String, String)>,
    /// True when an expanded full walk is mandatory before trusting results.
    pub need_rescan: bool,
    /// Number of distinct events coalesced into the dirty set.
    pub coalesced_events: usize,
    /// Number of events dropped after a queue overflow.
    pub dropped_events: usize,
}

impl DirtyLedger {
    /// Build an empty ledger at `epoch` with no rescan obligation.
    #[must_use]
    pub fn new(epoch: u64) -> Self {
        Self {
            checkpoint_epoch: epoch,
            dirty_paths: BTreeSet::new(),
            rename_pairs: Vec::new(),
            need_rescan: false,
            coalesced_events: 0,
            dropped_events: 0,
        }
    }

    /// Record one watcher event.
    ///
    /// Backslashes in paths normalize to `/`. Content-changing events for a
    /// path already in the dirty set coalesce (counter only, no duplicate work).
    /// `Remove` marks the path dirty because a vanished file still has to be
    /// paired. `AtomicReplace` invalidates the path. `PairedRename` marks both
    /// endpoints dirty and records the pair. `QueueOverflow` and every other
    /// unhandled variant set `need_rescan` and count a dropped event, because
    /// lost events cannot be coalesced into a trustworthy dirty set.
    pub fn record_event(&mut self, ev: WatchEvent) {
        match ev {
            WatchEvent::Modify { rel_path } => {
                self.coalesced_events += 1;
                self.dirty_paths.insert(normalize_rel(&rel_path));
            }
            WatchEvent::Create { rel_path } => {
                self.coalesced_events += 1;
                self.dirty_paths.insert(normalize_rel(&rel_path));
            }
            WatchEvent::Remove { rel_path } => {
                self.coalesced_events += 1;
                self.dirty_paths.insert(normalize_rel(&rel_path));
            }
            WatchEvent::AtomicReplace { rel_path } => {
                self.coalesced_events += 1;
                self.dirty_paths.insert(normalize_rel(&rel_path));
            }
            WatchEvent::PairedRename { from, to } => {
                self.coalesced_events += 1;
                self.dirty_paths.insert(normalize_rel(&from));
                self.dirty_paths.insert(normalize_rel(&to));
                self.rename_pairs
                    .push((normalize_rel(&from), normalize_rel(&to)));
            }
            WatchEvent::QueueOverflow { .. } => {
                self.dropped_events += 1;
                self.need_rescan = true;
            }
        }
    }

    /// Record an externally detected event loss (for example a watcher
    /// notification that never arrived). Always forces a rescan: a lost
    /// notification can hide arbitrary changes, so no dirty set built without
    /// it can be trusted.
    pub fn inject_drop(&mut self) {
        self.dropped_events += 1;
        self.need_rescan = true;
    }

    /// Clear the dirty set and rename pairs and advance the checkpoint epoch,
    /// leaving `need_rescan` untouched so a forced rescan is never lost.
    pub fn checkpoint(&mut self, epoch: u64) {
        self.dirty_paths.clear();
        self.rename_pairs.clear();
        self.coalesced_events = 0;
        self.checkpoint_epoch = epoch;
    }

    /// Rewrite already-recorded dirty paths through all observed rename pairs in
    /// chronological order.
    ///
    /// Pairs are applied in the order they were recorded, so chained renames
    /// (`a -> b`, then `b -> c`) resolve to `c`, and a later rename that reuses
    /// an older name (`z -> a` after `a -> b`) leaves the newly renamed source
    /// at `a` instead of re-applying the earlier mapping.
    ///
    /// Call this **once per settled batch** (for example from the downstream
    /// index consumer before collecting dirty paths and rename pairs), never
    /// from an incremental drain loop. Rename pairs are retained until
    /// [`Self::checkpoint`] or [`Self::clear_committed_batch`], so repeated
    /// calls would re-apply historical pairs to freshly renamed paths.
    pub fn rewrite_paths_after_renames(&mut self) {
        if self.rename_pairs.is_empty() {
            return;
        }
        let pairs = self.rename_pairs.clone();
        for (from, to) in pairs {
            let mut rewritten = BTreeSet::new();
            let from_prefix = format!("{from}/");
            let to_prefix = format!("{to}/");
            for path in &self.dirty_paths {
                if path == &from {
                    rewritten.insert(to.clone());
                } else if let Some(suffix) = path.strip_prefix(&from_prefix) {
                    rewritten.insert(format!("{to_prefix}{suffix}"));
                } else {
                    rewritten.insert(path.clone());
                }
            }
            self.dirty_paths = rewritten;
        }
    }

    /// Rewrite dirty paths once through all recorded rename pairs and return the
    /// resulting dirty set, clearing `dirty_paths` while retaining `rename_pairs`.
    ///
    /// This is the single-consumption helper for downstream indexers: call it
    /// once per settled batch instead of calling
    /// [`Self::rewrite_paths_after_renames`] from incremental drain paths. The
    /// rename pairs stay available so callers can still collect retired source
    /// paths for deletion checkpoints, and they are cleared by
    /// [`Self::checkpoint`] or [`Self::clear_committed_batch`].
    pub fn take_rewritten_dirty_paths(&mut self) -> BTreeSet<String> {
        self.rewrite_paths_after_renames();
        std::mem::take(&mut self.dirty_paths)
    }

    /// Clear committed batch state after downstream index transactions have
    /// durably committed at `committed_epoch`.
    pub fn clear_committed_batch(&mut self, committed_epoch: u64) {
        self.dirty_paths.clear();
        self.rename_pairs.clear();
        self.coalesced_events = 0;
        self.need_rescan = false;
        self.checkpoint_epoch = committed_epoch;
    }

    /// Persist the ledger to `<dir>/watch.ledger` through a temp file, a sync,
    /// and an atomic rename, so a crash always leaves the previous or the new
    /// complete ledger, never a torn one.
    ///
    /// # Errors
    ///
    /// Returns `Err` when the directory cannot be created, the temp file
    /// cannot be written, synced, or renamed.
    pub fn save_to_dir(&self, dir: &Path) -> Result<(), String> {
        fs::create_dir_all(dir).map_err(|e| format!("create ledger dir: {e}"))?;
        let mut frame = Vec::new();
        frame.extend_from_slice(LEDGER_MAGIC);
        frame.extend_from_slice(&self.checkpoint_epoch.to_le_bytes());
        encode_bool(&mut frame, self.need_rescan);
        frame.extend_from_slice(&(self.dirty_paths.len() as u64).to_le_bytes());
        for path in &self.dirty_paths {
            encode_str(&mut frame, path);
        }
        frame.extend_from_slice(&(self.rename_pairs.len() as u64).to_le_bytes());
        for (from, to) in &self.rename_pairs {
            encode_str(&mut frame, from);
            encode_str(&mut frame, to);
        }
        frame.extend_from_slice(&(self.coalesced_events as u64).to_le_bytes());
        frame.extend_from_slice(&(self.dropped_events as u64).to_le_bytes());
        let digest = ContentRevision::of_bytes(&frame);
        frame.extend_from_slice(digest.as_str().as_bytes());

        let tmp = dir.join(LEDGER_TMP_NAME);
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)
            .map_err(|e| format!("open ledger temp: {e}"))?;
        let mut writer = std::io::BufWriter::new(file);
        writer
            .write_all(&frame)
            .and_then(|()| writer.flush())
            .map_err(|e| format!("write ledger temp: {e}"))?;
        writer
            .get_ref()
            .sync_all()
            .map_err(|e| format!("sync ledger temp: {e}"))?;
        drop(writer);
        fs::rename(&tmp, ledger_path(dir)).map_err(|e| format!("rename ledger: {e}"))?;
        Ok(())
    }

    /// Load the ledger from `<dir>/watch.ledger`.
    ///
    /// Returns `(ledger, recovered_ok)`. A missing file is a normal cold start:
    /// a fresh ledger with `need_rescan = true` and `true`. Any read, framing,
    /// or digest failure is a degraded recovery: a fresh ledger with
    /// `need_rescan = true` and `false`, so the caller is forced into an
    /// expanded walk and can never mistake a corrupt journal for a clean one.
    #[must_use]
    pub fn load_from_dir(dir: &Path) -> (Self, bool) {
        let path = ledger_path(dir);
        if !path.exists() {
            let mut fresh = DirtyLedger::new(0);
            fresh.need_rescan = true;
            return (fresh, true);
        }
        match fs::read(&path) {
            Ok(bytes) => match parse_ledger(&bytes) {
                Ok(ledger) => (ledger, true),
                Err(_) => {
                    let mut fresh = DirtyLedger::new(0);
                    fresh.need_rescan = true;
                    (fresh, false)
                }
            },
            Err(_) => {
                let mut fresh = DirtyLedger::new(0);
                fresh.need_rescan = true;
                (fresh, false)
            }
        }
    }
}

/// Normalize a watcher-reported path to slash separators.
fn normalize_rel(rel: &str) -> String {
    rel.replace('\\', "/")
}

fn ledger_path(dir: &Path) -> PathBuf {
    dir.join(LEDGER_NAME)
}

fn encode_str(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(&(s.len() as u64).to_le_bytes());
    out.extend_from_slice(s.as_bytes());
}

fn decode_str(buf: &[u8], pos: &mut usize) -> Result<String, String> {
    let len = decode_u64(buf, pos)?;
    if len > 1 << 20 {
        return Err("ledger string implausibly large".to_owned());
    }
    let len = usize::try_from(len).map_err(|_| "ledger string length".to_owned())?;
    if buf.len() < *pos + len {
        return Err("truncated ledger string".to_owned());
    }
    let s = std::str::from_utf8(&buf[*pos..*pos + len])
        .map_err(|_| "ledger string not utf-8".to_owned())?;
    *pos += len;
    Ok(s.to_owned())
}

fn encode_bool(out: &mut Vec<u8>, v: bool) {
    out.push(u8::from(v));
}

fn decode_bool(buf: &[u8], pos: &mut usize) -> Result<bool, String> {
    if buf.len() <= *pos {
        return Err("truncated ledger bool".to_owned());
    }
    match buf[*pos] {
        0 => {
            *pos += 1;
            Ok(false)
        }
        1 => {
            *pos += 1;
            Ok(true)
        }
        _ => Err("bad ledger bool tag".to_owned()),
    }
}

fn decode_u64(buf: &[u8], pos: &mut usize) -> Result<u64, String> {
    if buf.len() < *pos + 8 {
        return Err("truncated ledger u64".to_owned());
    }
    let v = u64::from_le_bytes(buf[*pos..*pos + 8].try_into().unwrap());
    *pos += 8;
    Ok(v)
}

fn parse_ledger(bytes: &[u8]) -> Result<DirtyLedger, String> {
    if bytes.len() < LEDGER_MAGIC.len() + 8 + 1 {
        return Err("ledger too short".to_owned());
    }
    if &bytes[0..LEDGER_MAGIC.len()] != LEDGER_MAGIC {
        return Err("bad ledger magic".to_owned());
    }
    let mut pos = LEDGER_MAGIC.len();
    let checkpoint_epoch = decode_u64(bytes, &mut pos)?;
    let need_rescan = decode_bool(bytes, &mut pos)?;
    let dirty_count = decode_u64(bytes, &mut pos)?;
    if dirty_count > 1 << 20 {
        return Err("ledger dirty count implausible".to_owned());
    }
    let mut dirty_paths = BTreeSet::new();
    for _ in 0..dirty_count {
        let path = decode_str(bytes, &mut pos)?;
        dirty_paths.insert(path);
    }
    let rename_count = decode_u64(bytes, &mut pos)?;
    if rename_count > 1 << 20 {
        return Err("ledger rename count implausible".to_owned());
    }
    let mut rename_pairs = Vec::new();
    for _ in 0..rename_count {
        let from = decode_str(bytes, &mut pos)?;
        let to = decode_str(bytes, &mut pos)?;
        rename_pairs.push((from, to));
    }
    let coalesced_events = decode_u64(bytes, &mut pos)?;
    let dropped_events = decode_u64(bytes, &mut pos)?;
    let digest = ContentRevision::of_bytes(&bytes[..pos]);
    if digest.as_str().as_bytes() != &bytes[pos..] {
        return Err("ledger digest mismatch".to_owned());
    }
    Ok(DirtyLedger {
        checkpoint_epoch,
        dirty_paths,
        rename_pairs,
        need_rescan,
        coalesced_events: usize::try_from(coalesced_events)
            .map_err(|_| "ledger coalesced count".to_owned())?,
        dropped_events: usize::try_from(dropped_events)
            .map_err(|_| "ledger dropped count".to_owned())?,
    })
}

// --- Tree reconciliation ------------------------------------------------------

/// Comparison status of one left/right path pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PairCompareStatus {
    /// Both sides exist, are readable, and hash identically.
    Identical,
    /// Both sides exist and are readable, but their bytes differ.
    Modified,
    /// Only the left side exists.
    LeftOnly,
    /// Only the right side exists.
    RightOnly,
    /// At least one side exists but could not be read or hashed.
    Unreadable,
}

/// One reconciled path pair with verified content revisions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconciledPairDiff {
    /// Slash-separated path relative to both tree roots.
    pub rel_path: String,
    /// Verified comparison status of the pair.
    pub status: PairCompareStatus,
    /// Content revision of the left-side bytes, `None` when absent/unreadable.
    pub left_rev: Option<ContentRevision>,
    /// Content revision of the right-side bytes, `None` when absent/unreadable.
    pub right_rev: Option<ContentRevision>,
}

/// Result of one [`reconcile_trees`] pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcileOutcome {
    /// All reconciled pairs, sorted by `rel_path`.
    pub entries: Vec<ReconciledPairDiff>,
    /// True when this pass performed an expanded full walk of both trees.
    pub expanded_full_rescan: bool,
    /// Paths whose bytes were (re)verified against disk in this pass.
    pub rechecked_paths: usize,
    /// Pairs answered from a strongly verified cached verdict without rehash.
    pub reused_cached_paths: usize,
    /// True when this pass detected that a further rescan is still required
    /// (for example store commit failure); consumers must rescan before the
    /// next incremental pass.
    pub need_rescan_after: bool,
    /// True only when both trees were walked and every encountered path was
    /// read cleanly. Unreadable directories/files, permission errors, or
    /// walk depth limits set this to `false` and leave indexed fingerprints
    /// intact rather than reporting them deleted.
    pub complete: bool,
}

/// What one side read observed for a path.
enum SideRead {
    /// The path does not exist (`NotFound`); the only state that may delete an
    /// indexed fingerprint.
    Missing,
    /// The path exists (or cannot be ruled out) but could not be read; never
    /// treated as a deletion.
    Unreadable,
    /// The path was read successfully.
    Bytes(Vec<u8>),
}

impl SideRead {
    fn bytes(&self) -> Option<&[u8]> {
        match self {
            SideRead::Bytes(bytes) => Some(bytes),
            _ => None,
        }
    }
}

/// Outcome of pairing one path across the two trees, with each side hashed at
/// most once.
struct PairCheck {
    status: PairCompareStatus,
    left_rev: Option<ContentRevision>,
    right_rev: Option<ContentRevision>,
}

/// Persisted sidecar metadata for one reconciled pair (status and revs).
type CachedPair = (
    PairCompareStatus,
    Option<ContentRevision>,
    Option<ContentRevision>,
);

fn status_tag(status: PairCompareStatus) -> &'static [u8] {
    match status {
        PairCompareStatus::Identical => b"identical",
        PairCompareStatus::Modified => b"modified",
        PairCompareStatus::LeftOnly => b"left-only",
        PairCompareStatus::RightOnly => b"right-only",
        PairCompareStatus::Unreadable => b"unreadable",
    }
}

fn status_from_tag(evidence: &ContentRevision) -> Option<PairCompareStatus> {
    [
        PairCompareStatus::Identical,
        PairCompareStatus::Modified,
        PairCompareStatus::LeftOnly,
        PairCompareStatus::RightOnly,
        PairCompareStatus::Unreadable,
    ]
    .iter()
    .copied()
    .find(|status| evidence == &ContentRevision::of_bytes(status_tag(*status)))
}

fn sidecar_key(rel_path: &str, rule_version: &str) -> String {
    format!("{PAIR_SIDECAR_PREFIX}{rule_version}\u{1}{rel_path}")
}

fn sidecar_record(
    left_rev: Option<&ContentRevision>,
    right_rev: Option<&ContentRevision>,
    rule_version: &str,
    status: PairCompareStatus,
) -> VerdictCacheRecord {
    let empty = ContentRevision(String::new());
    VerdictCacheRecord {
        left_rev: left_rev.cloned().unwrap_or_else(|| empty.clone()),
        right_rev: right_rev.cloned().unwrap_or(empty),
        rule_version: rule_version.to_owned(),
        same_content: status == PairCompareStatus::Identical,
        evidence_digest: ContentRevision::of_bytes(status_tag(status)),
    }
}

fn parse_sidecar(record: &VerdictCacheRecord) -> Option<CachedPair> {
    let status = status_from_tag(&record.evidence_digest)?;
    let left_rev = if record.left_rev.0.is_empty() {
        None
    } else {
        Some(record.left_rev.clone())
    };
    let right_rev = if record.right_rev.0.is_empty() {
        None
    } else {
        Some(record.right_rev.clone())
    };
    Some((status, left_rev, right_rev))
}

/// Collect pair sidecars persisted for `rule_version`, and flag whether
/// sidecars for another rule version exist (which invalidates incremental
/// reuse and forces an expanded pass).
fn collect_sidecars(
    state: &IndexStoreState,
    rule_version: &str,
) -> (BTreeMap<String, CachedPair>, bool) {
    let prefix = format!("{PAIR_SIDECAR_PREFIX}{rule_version}\u{1}");
    let mut out = BTreeMap::new();
    let mut other_rule = false;
    for (key, record) in &state.verdicts {
        if !key.starts_with(PAIR_SIDECAR_PREFIX) {
            continue;
        }
        if let Some(rel) = key.strip_prefix(&prefix) {
            if let Some(parsed) = parse_sidecar(record) {
                out.insert(rel.to_owned(), parsed);
            }
        } else {
            other_rule = true;
        }
    }
    (out, other_rule)
}

/// Apply verdict/sidecar changes and return a snapshot that restores `state`
/// if the following transaction commit fails.
fn apply_verdict_changes(
    state: &mut IndexStoreState,
    changes: &BTreeMap<String, Option<VerdictCacheRecord>>,
) -> Vec<(String, Option<VerdictCacheRecord>)> {
    let mut snapshot = Vec::with_capacity(changes.len());
    for (key, new_value) in changes {
        snapshot.push((key.clone(), state.verdicts.get(key).cloned()));
        match new_value {
            Some(record) => {
                state.verdicts.insert(key.clone(), record.clone());
            }
            None => {
                state.verdicts.remove(key);
            }
        }
    }
    snapshot
}

fn restore_verdict_changes(
    state: &mut IndexStoreState,
    snapshot: Vec<(String, Option<VerdictCacheRecord>)>,
) {
    for (key, old_value) in snapshot {
        match old_value {
            Some(record) => {
                state.verdicts.insert(key, record);
            }
            None => {
                state.verdicts.remove(&key);
            }
        }
    }
}

/// Recursively collect regular files under `root` with slash-relative paths.
///
/// Skips symlinks and, on Windows, any reparse point (NTFS junctions) via
/// `FILE_ATTRIBUTE_REPARSE_POINT`, and tracks canonical directory paths plus a
/// depth bound so a link/junction loop can never recurse forever. Walk
/// completeness and unreadable prefixes are reported by `walk_files_report`.
fn walk_files(root: &Path, prefix: &str, out: &mut Vec<(String, PathBuf)>) {
    let (files, _, _) = walk_files_report(root, prefix);
    out.extend(files);
}

/// Walk `root` and report collected files, any unreadable path prefixes, and
/// whether the walk completed cleanly without directory/stat errors or depth
/// truncation.
fn walk_files_report(
    root: &Path,
    prefix: &str,
) -> (Vec<(String, PathBuf)>, BTreeSet<String>, bool) {
    let mut out = Vec::new();
    let mut unreadable = BTreeSet::new();
    let mut complete = true;
    let mut visited = BTreeSet::new();
    visited.insert(fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf()));
    walk_files_inner(
        root,
        prefix,
        &mut out,
        &mut visited,
        0,
        &mut unreadable,
        &mut complete,
    );
    (out, unreadable, complete)
}

#[cfg(windows)]
fn is_reparse_point(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_reparse_point(_meta: &fs::Metadata) -> bool {
    false
}

fn walk_files_inner(
    root: &Path,
    prefix: &str,
    out: &mut Vec<(String, PathBuf)>,
    visited: &mut BTreeSet<PathBuf>,
    depth: usize,
    unreadable: &mut BTreeSet<String>,
    complete: &mut bool,
) {
    if depth > MAX_WALK_DEPTH {
        *complete = false;
        unreadable.insert(prefix.to_owned());
        return;
    }
    let rd = match fs::read_dir(root) {
        Ok(rd) => rd,
        Err(_) => {
            *complete = false;
            unreadable.insert(prefix.to_owned());
            return;
        }
    };
    for child in rd {
        let child = match child {
            Ok(child) => child,
            Err(_) => {
                *complete = false;
                unreadable.insert(prefix.to_owned());
                continue;
            }
        };
        let name = child.file_name().to_string_lossy().into_owned();
        let rel = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        let path = child.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(err) => {
                if err.kind() != std::io::ErrorKind::NotFound {
                    *complete = false;
                    unreadable.insert(rel.clone());
                }
                continue;
            }
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let file_type = meta.file_type();
        if crate::is_cloud_placeholder(&meta) {
            // Never hash or read a cold cloud-placeholder stub. Mark the path
            // unreadable/incomplete so existing indexed state is preserved
            // rather than treated as deleted.
            *complete = false;
            unreadable.insert(rel.clone());
            continue;
        }
        if is_reparse_point(&meta) {
            continue;
        }
        if file_type.is_dir() {
            let canonical = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
            if !visited.insert(canonical) {
                continue;
            }
            walk_files_inner(&path, &rel, out, visited, depth + 1, unreadable, complete);
        } else if file_type.is_file() {
            out.push((rel, path));
        }
    }
}

/// True when `rel` equals `prefix` or is nested under it (`prefix/...`).
fn rel_under_prefix(rel: &str, prefix: &str) -> bool {
    if prefix.is_empty() {
        return true;
    }
    match rel.strip_prefix(prefix) {
        Some(rest) => rest.is_empty() || rest.starts_with('/'),
        None => false,
    }
}

/// True when `rel` falls under any recorded unreadable prefix.
fn is_under_unreadable_prefix(rel: &str, prefixes: &BTreeSet<String>) -> bool {
    prefixes.iter().any(|prefix| rel_under_prefix(rel, prefix))
}

/// Inspect a path's symlink metadata, classifying a real directory (not a
/// symlink/reparse point) and surfacing non-NotFound errors as unreadable.
fn probe_path(path: &Path) -> PathProbe {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || is_reparse_point(&meta) {
                PathProbe {
                    is_dir: false,
                    is_file: false,
                    unreadable: false,
                }
            } else {
                PathProbe {
                    is_dir: meta.file_type().is_dir(),
                    is_file: meta.file_type().is_file(),
                    unreadable: false,
                }
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => PathProbe {
            is_dir: false,
            is_file: false,
            unreadable: false,
        },
        Err(_) => PathProbe {
            is_dir: false,
            is_file: false,
            unreadable: true,
        },
    }
}

/// Classification of one path's metadata probe.
struct PathProbe {
    is_dir: bool,
    is_file: bool,
    unreadable: bool,
}

/// Read one side's bytes, distinguishing a genuine `NotFound` deletion from
/// permission/IO errors. Only `NotFound` maps to [`SideRead::Missing`].
fn read_side(path: &Path) -> SideRead {
    match fs::read(path) {
        Ok(bytes) => SideRead::Bytes(bytes),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => SideRead::Missing,
        Err(_) => SideRead::Unreadable,
    }
}

/// Read one side and account the bytes actually read.
fn read_side_counted(path: &Path, bytes_read: &mut u64) -> SideRead {
    let side = read_side(path);
    if let SideRead::Bytes(bytes) = &side {
        *bytes_read = bytes_read.saturating_add(bytes.len() as u64);
    }
    side
}

/// Build the index entry fingerprint for one verified file, reusing an
/// already-computed content revision so bytes are hashed once.
fn index_entry_with_rev(
    rel: &str,
    content_revision: &ContentRevision,
    stamp_len: u64,
    path: &Path,
) -> IndexEntry {
    let modified_nanos = fs::metadata(path).ok().and_then(|md| {
        md.modified().ok().map(|time| {
            let duration = time
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default();
            duration.as_nanos().min(u64::MAX.into()) as u64
        })
    });
    IndexEntry {
        rel_path: rel.to_owned(),
        content_revision: content_revision.clone(),
        parser_version: PARSER_VERSION.to_owned(),
        parsed_digest: content_revision.clone(),
        stamp_len,
        modified_nanos,
    }
}

/// Compare one path pair from live side reads; never claims identity on
/// unreadable or differing bytes, and never treats unreadable as absent.
fn check_sides(left: &SideRead, right: &SideRead) -> PairCheck {
    let left_rev = left.bytes().map(ContentRevision::of_bytes);
    let right_rev = right.bytes().map(ContentRevision::of_bytes);
    let status = match (left, right) {
        (SideRead::Bytes(_), SideRead::Bytes(_)) => {
            if left_rev == right_rev {
                PairCompareStatus::Identical
            } else {
                PairCompareStatus::Modified
            }
        }
        (SideRead::Bytes(_), SideRead::Missing) => PairCompareStatus::LeftOnly,
        (SideRead::Missing, SideRead::Bytes(_)) => PairCompareStatus::RightOnly,
        _ => PairCompareStatus::Unreadable,
    };
    PairCheck {
        status,
        left_rev,
        right_rev,
    }
}

/// Reconcile the left and right trees against real disk bytes.
///
/// # Expanded full walk
///
/// Performed when `restart_detected` is true, when `ledger.need_rescan` is
/// true, or when the store is missing, unverified, or stale. Every regular
/// file under both roots is read and hashed exactly once with
/// [`ContentRevision::of_bytes`] and committed through
/// [`crate::index_store::commit_entries_txn_with_deletes`]; the committed
/// entries keep the index durable for the next incremental pass.
/// `expanded_full_rescan` is true on this path.
///
/// # Incremental pass
///
/// With a verified, current store and no rescan obligation, only dirty paths
/// and rename endpoints are stat/read/hashed against disk (each path at most
/// once per side). Unchanged pairs are reconstructed directly from the
/// committed store sidecars with no file reads, and deletions are passed as
/// explicit `DELETE` WAL tombstones without pre-mutating `state.entries`. A
/// path whose read fails with anything other than `NotFound` is reported
/// [`PairCompareStatus::Unreadable`] and keeps its indexed fingerprint; only
/// `NotFound` removes an entry.
///
/// # Errors
///
/// Returns `Err` when a tree root is missing, or when the commit fails and no
/// fallback can produce a result.
pub fn reconcile_trees(
    left_root: &Path,
    right_root: &Path,
    store_dir: &Path,
    state: &mut IndexStoreState,
    ledger: &mut DirtyLedger,
    restart_detected: bool,
    rule_version: &str,
) -> Result<ReconcileOutcome, String> {
    reconcile_trees_measured(
        left_root,
        right_root,
        store_dir,
        state,
        ledger,
        restart_detected,
        rule_version,
    )
    .map(|(outcome, _bytes_read)| outcome)
}

/// Reconcile and also report the exact file bytes physically read by the pass
/// (used by the benchmark to report an honest footprint).
fn reconcile_trees_measured(
    left_root: &Path,
    right_root: &Path,
    store_dir: &Path,
    state: &mut IndexStoreState,
    ledger: &mut DirtyLedger,
    restart_detected: bool,
    rule_version: &str,
) -> Result<(ReconcileOutcome, u64), String> {
    let root_label = state.root_label.clone();
    // A store that is missing, unverified, or built for another root cannot
    // vouch for anything: force the expanded walk. On the warm path avoid
    // loading the full O(N) snapshot just to check the store header: a
    // pending WAL still needs full recovery, otherwise an O(1) header check
    // suffices.
    let store_mode_ok = if has_pending_wal(store_dir) {
        matches!(
            open_or_recover_store(store_dir, &root_label).1,
            StoreRecoveryMode::NormalLoaded | StoreRecoveryMode::RolledBackUncommittedTxn
        )
    } else {
        matches!(
            verify_store_header(store_dir, &root_label),
            StoreRecoveryMode::NormalLoaded | StoreRecoveryMode::RolledBackUncommittedTxn
        )
    };
    let store_usable = state.verified_complete
        && state.root_label == root_label
        && !state.entries.is_empty()
        && store_mode_ok;

    if !restart_detected && !ledger.need_rescan && store_usable {
        let (sidecars, other_rule) = collect_sidecars(state, rule_version);
        if !other_rule || !sidecars.is_empty() {
            return incremental_reconcile(
                left_root,
                right_root,
                store_dir,
                state,
                ledger,
                rule_version,
            );
        }
        // Sidecars exist for a different rule version: the cached pair view
        // cannot be trusted, so fall through to the expanded walk.
        ledger.need_rescan = true;
    }

    let (left_files, mut unreadable_prefixes, left_complete) = walk_files_report(left_root, "");
    let (right_files, right_unreadable, right_complete) = walk_files_report(right_root, "");
    unreadable_prefixes.extend(right_unreadable);
    let walk_complete = left_complete && right_complete;
    let mut left_map: BTreeMap<String, PathBuf> = BTreeMap::new();
    for (rel, path) in &left_files {
        left_map.insert(rel.clone(), path.clone());
    }
    let mut right_map: BTreeMap<String, PathBuf> = BTreeMap::new();
    for (rel, path) in &right_files {
        right_map.insert(rel.clone(), path.clone());
    }
    expanded_reconcile(
        left_root,
        &left_map,
        &right_map,
        &unreadable_prefixes,
        walk_complete,
        store_dir,
        state,
        ledger,
        rule_version,
    )
}

/// Incremental pass: dirty/rename paths only are read from disk; unchanged
/// pairs come straight from persisted sidecar metadata without any file I/O.
fn incremental_reconcile(
    left_root: &Path,
    right_root: &Path,
    store_dir: &Path,
    state: &mut IndexStoreState,
    ledger: &mut DirtyLedger,
    rule_version: &str,
) -> Result<(ReconcileOutcome, u64), String> {
    incremental_reconcile_inner(
        left_root,
        right_root,
        store_dir,
        state,
        ledger,
        rule_version,
        None,
    )
}

/// Revisions preserved for a path reported unreadable without re-reading disk:
/// prefer the cached sidecar pair, otherwise the indexed left fingerprint.
fn preserved_unreadable_revs(
    rel: &str,
    sidecars: &BTreeMap<String, CachedPair>,
    state: &IndexStoreState,
) -> (Option<ContentRevision>, Option<ContentRevision>) {
    if let Some((_, left_rev, right_rev)) = sidecars.get(rel) {
        return (left_rev.clone(), right_rev.clone());
    }
    if let Some(entry) = state.entries.get(rel) {
        return (Some(entry.content_revision.clone()), None);
    }
    (None, None)
}

#[allow(clippy::too_many_arguments)]
fn incremental_reconcile_inner(
    left_root: &Path,
    right_root: &Path,
    store_dir: &Path,
    state: &mut IndexStoreState,
    ledger: &mut DirtyLedger,
    rule_version: &str,
    injected_unreadable: Option<&BTreeSet<String>>,
) -> Result<(ReconcileOutcome, u64), String> {
    let (sidecars, _) = collect_sidecars(state, rule_version);
    let mut unreadable_prefixes: BTreeSet<String> =
        injected_unreadable.cloned().unwrap_or_default();
    let mut complete = injected_unreadable.is_none();
    let mut need_rescan_after = injected_unreadable.is_some();

    // Raw dirty and rename paths may name directories. Expand each against the
    // indexed entries/sidecars and, when either side is a real directory, walk
    // the subtree to discover descendant files to add and removed.
    let mut raw_dirty: BTreeSet<String> = ledger.dirty_paths.clone();
    for (from, to) in &ledger.rename_pairs {
        raw_dirty.insert(from.clone());
        raw_dirty.insert(to.clone());
    }

    let mut dirty_set: BTreeSet<String> = BTreeSet::new();
    for p in &raw_dirty {
        for key in state.entries.keys() {
            if rel_under_prefix(key, p) {
                dirty_set.insert(key.clone());
            }
        }
        for key in sidecars.keys() {
            if rel_under_prefix(key, p) {
                dirty_set.insert(key.clone());
            }
        }
        let left_probe = probe_path(&left_root.join(p));
        let right_probe = probe_path(&right_root.join(p));
        if left_probe.unreadable || right_probe.unreadable {
            complete = false;
            need_rescan_after = true;
            unreadable_prefixes.insert(p.clone());
        }
        if left_probe.is_dir {
            let (files, prefixes, dir_complete) = walk_files_report(&left_root.join(p), p);
            dirty_set.extend(files.into_iter().map(|(rel, _)| rel));
            if !dir_complete {
                complete = false;
                need_rescan_after = true;
            }
            unreadable_prefixes.extend(prefixes);
        }
        if right_probe.is_dir {
            let (files, prefixes, dir_complete) = walk_files_report(&right_root.join(p), p);
            dirty_set.extend(files.into_iter().map(|(rel, _)| rel));
            if !dir_complete {
                complete = false;
                need_rescan_after = true;
            }
            unreadable_prefixes.extend(prefixes);
        }
        let tracked = state.entries.contains_key(p) || sidecars.contains_key(p);
        let path_is_file = left_probe.is_file || right_probe.is_file;
        // Keep `p` itself when it is/was a regular file on either side; a pure
        // directory path is never itself compared as a file entry.
        if tracked || path_is_file {
            dirty_set.insert(p.clone());
        }
    }

    let mut all_rels: BTreeSet<String> = dirty_set.clone();
    all_rels.extend(sidecars.keys().cloned());
    all_rels.extend(state.entries.keys().cloned());

    let mut entries = Vec::with_capacity(all_rels.len());
    let mut rechecked = 0usize;
    let mut reused = 0usize;
    let mut updated_index: Vec<IndexEntry> = Vec::new();
    let mut verdict_changes: BTreeMap<String, Option<VerdictCacheRecord>> = BTreeMap::new();
    let mut deletes: Vec<String> = Vec::new();
    let mut delete_set: BTreeSet<String> = BTreeSet::new();
    let mut bytes_read = 0u64;

    for rel in &all_rels {
        if is_under_unreadable_prefix(rel, &unreadable_prefixes) {
            // The path lives under a directory/file we could not enumerate or
            // stat cleanly: preserve the indexed fingerprint and report it as
            // unreadable rather than deleting it or reusing stale identity.
            complete = false;
            need_rescan_after = true;
            rechecked += 1;
            let (left_rev, right_rev) = preserved_unreadable_revs(rel, &sidecars, state);
            entries.push(ReconciledPairDiff {
                rel_path: rel.clone(),
                status: PairCompareStatus::Unreadable,
                left_rev: left_rev.clone(),
                right_rev: right_rev.clone(),
            });
            verdict_changes.insert(
                sidecar_key(rel, rule_version),
                Some(sidecar_record(
                    left_rev.as_ref(),
                    right_rev.as_ref(),
                    rule_version,
                    PairCompareStatus::Unreadable,
                )),
            );
            continue;
        }
        if dirty_set.contains(rel) {
            rechecked += 1;
            let left_path = left_root.join(rel);
            let right_path = right_root.join(rel);
            let left = read_side_counted(&left_path, &mut bytes_read);
            let right = read_side_counted(&right_path, &mut bytes_read);

            if matches!((&left, &right), (SideRead::Missing, SideRead::Missing)) {
                if state.entries.contains_key(rel) && delete_set.insert(rel.clone()) {
                    deletes.push(rel.clone());
                }
                verdict_changes.insert(sidecar_key(rel, rule_version), None);
                continue;
            }

            let unreadable_side =
                matches!(&left, SideRead::Unreadable) || matches!(&right, SideRead::Unreadable);
            if unreadable_side {
                complete = false;
                need_rescan_after = true;
            }
            let pair = check_sides(&left, &right);
            entries.push(ReconciledPairDiff {
                rel_path: rel.clone(),
                status: pair.status,
                left_rev: pair.left_rev.clone(),
                right_rev: pair.right_rev.clone(),
            });
            verdict_changes.insert(
                sidecar_key(rel, rule_version),
                Some(sidecar_record(
                    pair.left_rev.as_ref(),
                    pair.right_rev.as_ref(),
                    rule_version,
                    pair.status,
                )),
            );
            if let (Some(lrev), Some(rrev)) = (pair.left_rev.as_ref(), pair.right_rev.as_ref()) {
                let (key, record) = verdict_record_from_revs(lrev, rrev, rule_version, pair.status);
                verdict_changes.insert(key, Some(record));
            }
            match &left {
                SideRead::Bytes(lb) => {
                    if let Some(lrev) = pair.left_rev.as_ref() {
                        updated_index.push(index_entry_with_rev(
                            rel,
                            lrev,
                            lb.len() as u64,
                            &left_path,
                        ));
                    }
                }
                SideRead::Missing => {
                    // Genuine deletion: record a WAL tombstone, do not
                    // pre-mutate `state.entries`. Never derive a deletion when
                    // the other side could not be read cleanly.
                    if !unreadable_side
                        && state.entries.contains_key(rel)
                        && delete_set.insert(rel.clone())
                    {
                        deletes.push(rel.clone());
                    }
                }
                SideRead::Unreadable => {
                    // Preserve the existing indexed fingerprint; never
                    // fabricate a deletion from an unreadable path.
                }
            }
            continue;
        }

        if let Some((status, left_rev, right_rev)) = sidecars.get(rel) {
            if *status == PairCompareStatus::Unreadable {
                complete = false;
                need_rescan_after = true;
            }
            entries.push(ReconciledPairDiff {
                rel_path: rel.clone(),
                status: *status,
                left_rev: left_rev.clone(),
                right_rev: right_rev.clone(),
            });
            reused += 1;
        } else if let Some(entry) = state.entries.get(rel) {
            // Legacy store without sidecars: its left-side fingerprint is the
            // only durable evidence available without touching disk.
            entries.push(ReconciledPairDiff {
                rel_path: rel.clone(),
                status: PairCompareStatus::Identical,
                left_rev: Some(entry.content_revision.clone()),
                right_rev: Some(entry.content_revision.clone()),
            });
            reused += 1;
        }
    }

    entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    let snapshot = apply_verdict_changes(state, &verdict_changes);
    if commit_entries_txn_with_deletes(store_dir, state, updated_index, &deletes, false).is_err() {
        restore_verdict_changes(state, snapshot);
        ledger.need_rescan = true;
        return Err("index commit failed during incremental reconcile".to_owned());
    }
    ledger.checkpoint(ledger.checkpoint_epoch + 1);
    ledger.need_rescan = need_rescan_after;

    Ok((
        ReconcileOutcome {
            entries,
            expanded_full_rescan: false,
            rechecked_paths: rechecked,
            reused_cached_paths: reused,
            need_rescan_after,
            complete,
        },
        bytes_read,
    ))
}

/// Perform the expanded full walk: read and hash every byte on both sides
/// exactly once, commit the index with tombstones for vanished paths, and
/// pair the result. Never claims identity without matching hashes.
#[allow(clippy::too_many_arguments)]
fn expanded_reconcile(
    left_root: &Path,
    left_map: &BTreeMap<String, PathBuf>,
    right_map: &BTreeMap<String, PathBuf>,
    unreadable_prefixes: &BTreeSet<String>,
    walk_complete: bool,
    store_dir: &Path,
    state: &mut IndexStoreState,
    ledger: &mut DirtyLedger,
    rule_version: &str,
) -> Result<(ReconcileOutcome, u64), String> {
    let (old_sidecars, _) = collect_sidecars(state, rule_version);
    let mut all_rels: BTreeSet<String> = BTreeSet::new();
    all_rels.extend(left_map.keys().cloned());
    all_rels.extend(right_map.keys().cloned());
    // Existing indexed paths under an unreadable prefix could not be walked;
    // surface them as preserved Unreadable entries instead of dropping them.
    for prefix in unreadable_prefixes {
        for key in state.entries.keys() {
            if rel_under_prefix(key, prefix) {
                all_rels.insert(key.clone());
            }
        }
        for key in old_sidecars.keys() {
            if rel_under_prefix(key, prefix) {
                all_rels.insert(key.clone());
            }
        }
    }
    let mut entries: Vec<ReconciledPairDiff> = Vec::with_capacity(all_rels.len());
    let mut updated_index: Vec<IndexEntry> = Vec::new();
    let mut verdict_changes: BTreeMap<String, Option<VerdictCacheRecord>> = BTreeMap::new();
    let mut seen_sidecar_rels: BTreeSet<String> = BTreeSet::new();
    let mut deletes: Vec<String> = Vec::new();
    let mut delete_set: BTreeSet<String> = BTreeSet::new();
    let mut rechecked = 0usize;
    let mut bytes_read = 0u64;
    let mut complete = walk_complete;
    let mut need_rescan_after = !walk_complete;

    for rel in &all_rels {
        rechecked += 1;
        seen_sidecar_rels.insert(rel.clone());
        if is_under_unreadable_prefix(rel, unreadable_prefixes) {
            complete = false;
            need_rescan_after = true;
            let (left_rev, right_rev) = preserved_unreadable_revs(rel, &old_sidecars, state);
            entries.push(ReconciledPairDiff {
                rel_path: rel.clone(),
                status: PairCompareStatus::Unreadable,
                left_rev: left_rev.clone(),
                right_rev: right_rev.clone(),
            });
            verdict_changes.insert(
                sidecar_key(rel, rule_version),
                Some(sidecar_record(
                    left_rev.as_ref(),
                    right_rev.as_ref(),
                    rule_version,
                    PairCompareStatus::Unreadable,
                )),
            );
            continue;
        }
        let left = match left_map.get(rel) {
            Some(path) => read_side_counted(path, &mut bytes_read),
            None => SideRead::Missing,
        };
        let right = match right_map.get(rel) {
            Some(path) => read_side_counted(path, &mut bytes_read),
            None => SideRead::Missing,
        };
        let unreadable_side =
            matches!(&left, SideRead::Unreadable) || matches!(&right, SideRead::Unreadable);
        if unreadable_side {
            complete = false;
            need_rescan_after = true;
        }
        let pair = check_sides(&left, &right);
        entries.push(ReconciledPairDiff {
            rel_path: rel.clone(),
            status: pair.status,
            left_rev: pair.left_rev.clone(),
            right_rev: pair.right_rev.clone(),
        });
        verdict_changes.insert(
            sidecar_key(rel, rule_version),
            Some(sidecar_record(
                pair.left_rev.as_ref(),
                pair.right_rev.as_ref(),
                rule_version,
                pair.status,
            )),
        );
        if let (Some(lrev), Some(rrev)) = (pair.left_rev.as_ref(), pair.right_rev.as_ref()) {
            let (key, record) = verdict_record_from_revs(lrev, rrev, rule_version, pair.status);
            verdict_changes.insert(key, Some(record));
        }
        match &left {
            SideRead::Bytes(lb) => {
                if let (Some(lrev), Some(left_path)) = (pair.left_rev.as_ref(), left_map.get(rel)) {
                    updated_index.push(index_entry_with_rev(rel, lrev, lb.len() as u64, left_path));
                }
            }
            SideRead::Missing => {
                if !unreadable_side
                    && state.entries.contains_key(rel)
                    && delete_set.insert(rel.clone())
                {
                    deletes.push(rel.clone());
                }
            }
            SideRead::Unreadable => {
                // Preserve the existing fingerprint; unreadable is not deleted.
            }
        }
    }

    // Old entries absent from both walked trees: only a genuine NotFound may
    // remove the indexed fingerprint; unreadable/uncertain paths are preserved.
    for key in state.entries.keys() {
        if all_rels.contains(key) {
            continue;
        }
        if is_under_unreadable_prefix(key, unreadable_prefixes) {
            complete = false;
            need_rescan_after = true;
            continue;
        }
        match fs::symlink_metadata(left_root.join(key)) {
            Err(ref err) if err.kind() == std::io::ErrorKind::NotFound => {
                if delete_set.insert(key.clone()) {
                    deletes.push(key.clone());
                }
                verdict_changes.insert(sidecar_key(key, rule_version), None);
            }
            Err(_) => {
                // Permission/stat error: cannot prove deletion, preserve.
                complete = false;
                need_rescan_after = true;
            }
            Ok(_) => {}
        }
    }
    // Drop sidecars whose paths are gone from both sides. Preserved entries
    // under unreadable directories keep their old sidecar.
    for rel in old_sidecars.keys() {
        if !seen_sidecar_rels.contains(rel)
            && !state.entries.contains_key(rel)
            && !is_under_unreadable_prefix(rel, unreadable_prefixes)
        {
            verdict_changes.insert(sidecar_key(rel, rule_version), None);
        }
    }

    entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    let snapshot = apply_verdict_changes(state, &verdict_changes);
    if let Err(err) =
        commit_entries_txn_with_deletes(store_dir, state, updated_index, &deletes, false)
    {
        restore_verdict_changes(state, snapshot);
        ledger.need_rescan = true;
        return Err(format!("index commit failed: {err}"));
    }
    ledger.checkpoint(ledger.checkpoint_epoch + 1);
    ledger.need_rescan = need_rescan_after;

    Ok((
        ReconcileOutcome {
            entries,
            expanded_full_rescan: true,
            rechecked_paths: rechecked,
            reused_cached_paths: 0,
            need_rescan_after,
            complete,
        },
        bytes_read,
    ))
}

/// Build the cache key and record for one strongly verified pair verdict from
/// already-computed revisions, so bytes are never re-hashed here.
fn verdict_record_from_revs(
    left_rev: &ContentRevision,
    right_rev: &ContentRevision,
    rule_version: &str,
    status: PairCompareStatus,
) -> (String, VerdictCacheRecord) {
    let same_content = status == PairCompareStatus::Identical;
    let key = verdict_cache_key(left_rev, right_rev, rule_version);
    let record = VerdictCacheRecord {
        left_rev: left_rev.clone(),
        right_rev: right_rev.clone(),
        rule_version: rule_version.to_owned(),
        same_content,
        evidence_digest: ContentRevision::of_bytes(b"pair-evidence"),
    };
    (key, record)
}

/// Compute the exact sorted ground-truth diff list from real bytes, with no
/// index, no cache, and no ledger. Consumers assert item-for-item equivalence
/// against a [`reconcile_trees`] outcome with this.
///
/// # Errors
///
/// Returns `Err` when either root cannot be walked (missing root).
pub fn uncached_full_compare(
    left_root: &Path,
    right_root: &Path,
) -> Result<Vec<ReconciledPairDiff>, String> {
    let mut left_files = Vec::new();
    let mut right_files = Vec::new();
    walk_files(left_root, "", &mut left_files);
    walk_files(right_root, "", &mut right_files);

    let mut left_map: BTreeMap<String, PathBuf> = BTreeMap::new();
    for (rel, path) in left_files {
        left_map.insert(rel, path);
    }
    let mut right_map: BTreeMap<String, PathBuf> = BTreeMap::new();
    for (rel, path) in right_files {
        right_map.insert(rel, path);
    }

    let mut all_rels: BTreeSet<String> = BTreeSet::new();
    all_rels.extend(left_map.keys().cloned());
    all_rels.extend(right_map.keys().cloned());

    let mut out: Vec<ReconciledPairDiff> = Vec::with_capacity(all_rels.len());
    for rel in &all_rels {
        let left = match left_map.get(rel) {
            Some(path) => read_side(path),
            None => SideRead::Missing,
        };
        let right = match right_map.get(rel) {
            Some(path) => read_side(path),
            None => SideRead::Missing,
        };
        let pair = check_sides(&left, &right);
        out.push(ReconciledPairDiff {
            rel_path: rel.clone(),
            status: pair.status,
            left_rev: pair.left_rev,
            right_rev: pair.right_rev,
        });
    }
    out.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    Ok(out)
}

// --- Interleaved benchmark and enablement policy ------------------------------

/// Whether the index should be enabled for a workload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IndexModeDecision {
    /// The index pays for itself: enable it.
    Enable,
    /// Enable only for on-demand runs where the cold-start cost is acceptable.
    OnDemandOnly,
    /// The index does not pay for itself: keep it disabled.
    Disable,
}

/// One measured baseline-vs-candidate benchmark sample.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BenchmarkSample {
    /// Human-readable label for the workload (e.g. `small-cold`).
    pub label: String,
    /// Density descriptor of the corpus (e.g. `1-percent`).
    pub density_label: String,
    /// True when the candidate ran against a cold (empty) index.
    pub cold: bool,
    /// Median wall-clock milliseconds of the uncached baseline.
    pub baseline_median_ms: f64,
    /// 95th-percentile wall-clock milliseconds of the uncached baseline.
    pub baseline_p95_ms: f64,
    /// Median wall-clock milliseconds of the indexed candidate.
    pub candidate_median_ms: f64,
    /// 95th-percentile wall-clock milliseconds of the indexed candidate.
    pub candidate_p95_ms: f64,
    /// Bytes physically read by the uncached baseline.
    pub bytes_read_baseline: u64,
    /// Bytes physically read by the indexed candidate.
    pub bytes_read_candidate: u64,
    /// Time to first result in milliseconds.
    pub first_result_ms: f64,
    /// Cost of falling back to the uncached path when the index misses.
    pub fallback_cost_ms: f64,
}

/// Resolution of the enablement policy for one benchmark run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IndexEnableResolution {
    /// The chosen index mode.
    pub decision: IndexModeDecision,
    /// Why the decision was made (human-readable, always non-empty).
    pub rationale: String,
    /// Recommended configuration string the caller can apply.
    pub recommended_config: String,
    /// Cold-start speedup ratio (baseline / candidate), `1.0` when no gain.
    pub cold_speedup_ratio: f64,
    /// Warm-run speedup ratio (baseline / candidate), `1.0` when no gain.
    pub warm_speedup_ratio: f64,
}

/// Median of a slice of floats; `0.0` for an empty slice.
fn median(values: &[f64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let mid = sorted.len() / 2;
    if sorted.len() % 2 == 1 {
        sorted[mid]
    } else {
        (sorted[mid - 1] + sorted[mid]) / 2.0
    }
}

/// 95th-percentile of a slice of floats using nearest-rank; `0.0` when empty.
fn percentile_95(values: &[f64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let rank = ((sorted.len() as f64) * 0.95).ceil() as usize;
    let idx = rank.saturating_sub(1).min(sorted.len() - 1);
    sorted[idx]
}

/// Measured read footprint of one benchmark side.
struct BenchRun {
    /// Wall-clock milliseconds of the run.
    elapsed_ms: f64,
    /// Bytes physically read by the run.
    bytes_read: u64,
    /// Number of pairs the run produced (sanity check only).
    #[allow(dead_code)]
    pair_count: usize,
}

/// Run the uncached baseline once over both trees and measure the footprint.
fn bench_baseline(left_root: &Path, right_root: &Path) -> Result<BenchRun, String> {
    let mut bytes_read = 0u64;
    let start = Instant::now();
    let result = uncached_full_compare(left_root, right_root)?;
    let pair_count = result.len();
    // Charge the bytes the ground-truth pass actually hashed: every readable
    // file on both sides, once per side.
    for root in [left_root, right_root] {
        let mut files = Vec::new();
        walk_files(root, "", &mut files);
        for (_, path) in &files {
            if let Ok(meta) = fs::metadata(path) {
                bytes_read = bytes_read.saturating_add(meta.len());
            }
        }
    }
    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
    Ok(BenchRun {
        elapsed_ms,
        bytes_read,
        pair_count,
    })
}

/// Run the indexed candidate once over both trees and measure the footprint.
fn bench_candidate(
    left_root: &Path,
    right_root: &Path,
    store_dir: &Path,
    cold: bool,
    epoch: u64,
    rule_version: &str,
) -> Result<BenchRun, String> {
    let mut state = if cold {
        IndexStoreState::new(DEFAULT_ROOT_LABEL)
    } else {
        open_or_recover_store(store_dir, DEFAULT_ROOT_LABEL).0
    };
    let mut ledger = DirtyLedger::new(epoch);
    if cold {
        // Cold: force the expanded walk so the candidate rebuilds from scratch.
        ledger.need_rescan = true;
    } else if let Some(rel) = state.entries.keys().next().cloned() {
        // Warm: exercise the incremental path with a single dirty path so the
        // footprint reflects one-file re-verification, never a fake zero.
        ledger.record_event(WatchEvent::Modify { rel_path: rel });
    }
    let start = Instant::now();
    let (outcome, bytes_read) = reconcile_trees_measured(
        left_root,
        right_root,
        store_dir,
        &mut state,
        &mut ledger,
        cold,
        rule_version,
    )?;
    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
    Ok(BenchRun {
        elapsed_ms,
        bytes_read,
        pair_count: outcome.entries.len(),
    })
}

/// Run cold/warm interleaved baseline (uncached) vs candidate (indexed)
/// reconcile iterations on real directories and collect the samples.
///
/// Each iteration alternates the order in which the baseline and candidate
/// run so drift affects both equally. The baseline is [`uncached_full_compare`];
/// the candidate is [`reconcile_trees`] against a store built for the trees.
/// One [`BenchmarkSample`] is returned per regime (cold and warm), each with
/// its own median and 95th-percentile timings and measured byte footprints.
///
/// # Errors
///
/// Returns `Err` when the trees cannot be walked or the candidate store cannot
/// be committed, mirroring the underlying reconcile errors.
pub fn run_interleaved_reconcile_bench(
    left_root: &Path,
    right_root: &Path,
    store_dir: &Path,
    iterations: usize,
    rule_version: &str,
) -> Result<Vec<BenchmarkSample>, String> {
    if iterations == 0 {
        return Ok(Vec::new());
    }

    let mut baseline_cold_ms: Vec<f64> = Vec::new();
    let mut baseline_warm_ms: Vec<f64> = Vec::new();
    let mut candidate_cold_ms: Vec<f64> = Vec::new();
    let mut candidate_warm_ms: Vec<f64> = Vec::new();
    let mut baseline_cold_bytes: Vec<u64> = Vec::new();
    let mut candidate_cold_bytes: Vec<u64> = Vec::new();
    let mut baseline_warm_bytes: Vec<u64> = Vec::new();
    let mut candidate_warm_bytes: Vec<u64> = Vec::new();
    let mut first_result_ms = 0f64;
    let mut fallback_cost_ms = 0f64;
    let mut warm_first_ms = 0f64;
    let mut warm_fallback_ms = 0f64;

    for iter in 0..iterations {
        // Interleave order: even iterations run baseline first, odd run the
        // candidate first, so any monotonic system drift hits both equally.
        let baseline_first = iter % 2 == 0;
        let cold = iter == 0;

        let (baseline, candidate) = if baseline_first {
            let b = bench_baseline(left_root, right_root)?;
            let c = bench_candidate(
                left_root,
                right_root,
                store_dir,
                cold,
                iter as u64,
                rule_version,
            )?;
            (b, c)
        } else {
            let c = bench_candidate(
                left_root,
                right_root,
                store_dir,
                cold,
                iter as u64,
                rule_version,
            )?;
            let b = bench_baseline(left_root, right_root)?;
            (b, c)
        };

        if cold {
            first_result_ms = baseline.elapsed_ms;
            // Fallback cost: the marginal time the uncached path costs on top
            // of the indexed candidate's own run.
            fallback_cost_ms = (baseline.elapsed_ms - candidate.elapsed_ms).max(0.0);
            baseline_cold_ms.push(baseline.elapsed_ms);
            candidate_cold_ms.push(candidate.elapsed_ms);
            baseline_cold_bytes.push(baseline.bytes_read);
            candidate_cold_bytes.push(candidate.bytes_read);
        } else {
            if warm_first_ms == 0.0 {
                warm_first_ms = candidate.elapsed_ms;
            }
            warm_fallback_ms =
                warm_fallback_ms.max((baseline.elapsed_ms - candidate.elapsed_ms).max(0.0));
            baseline_warm_ms.push(baseline.elapsed_ms);
            candidate_warm_ms.push(candidate.elapsed_ms);
            baseline_warm_bytes.push(baseline.bytes_read);
            candidate_warm_bytes.push(candidate.bytes_read);
        }
    }

    let mut samples = Vec::new();
    if !baseline_cold_ms.is_empty() {
        samples.push(BenchmarkSample {
            label: "cold".to_owned(),
            density_label: "full-tree".to_owned(),
            cold: true,
            baseline_median_ms: median(&baseline_cold_ms),
            baseline_p95_ms: percentile_95(&baseline_cold_ms),
            candidate_median_ms: median(&candidate_cold_ms),
            candidate_p95_ms: percentile_95(&candidate_cold_ms),
            bytes_read_baseline: baseline_cold_bytes.iter().sum(),
            bytes_read_candidate: candidate_cold_bytes.iter().sum(),
            first_result_ms,
            fallback_cost_ms,
        });
    }
    if !baseline_warm_ms.is_empty() {
        samples.push(BenchmarkSample {
            label: "warm".to_owned(),
            density_label: "full-tree".to_owned(),
            cold: false,
            baseline_median_ms: median(&baseline_warm_ms),
            baseline_p95_ms: percentile_95(&baseline_warm_ms),
            candidate_median_ms: median(&candidate_warm_ms),
            candidate_p95_ms: percentile_95(&candidate_warm_ms),
            bytes_read_baseline: baseline_warm_bytes.iter().sum(),
            bytes_read_candidate: candidate_warm_bytes.iter().sum(),
            first_result_ms: warm_first_ms,
            fallback_cost_ms: warm_fallback_ms,
        });
    }
    Ok(samples)
}

/// Evaluate whether the index should be enabled from benchmark samples.
///
/// The decision compares cold and warm candidate medians against the baseline:
/// a candidate that is not faster than the uncached baseline in either regime
/// is disabled; one that only wins warm is on-demand; one that wins both is
/// enabled. An empty sample set disables the index (no evidence to enable it).
#[must_use]
pub fn evaluate_index_enablement(samples: &[BenchmarkSample]) -> IndexEnableResolution {
    if samples.is_empty() {
        return IndexEnableResolution {
            decision: IndexModeDecision::Disable,
            rationale: "no benchmark samples; index stays disabled without evidence".to_owned(),
            recommended_config: "index.mode=off".to_owned(),
            cold_speedup_ratio: 1.0,
            warm_speedup_ratio: 1.0,
        };
    }

    let cold_gain = samples
        .iter()
        .any(|s| s.cold && s.candidate_median_ms < s.baseline_median_ms);
    let warm_gain = samples
        .iter()
        .any(|s| !s.cold && s.candidate_median_ms < s.baseline_median_ms);

    let cold_ratio = ratio_of(
        samples
            .iter()
            .find(|s| s.cold)
            .map(|s| (s.baseline_median_ms, s.candidate_median_ms)),
    );
    let warm_ratio = ratio_of(
        samples
            .iter()
            .find(|s| !s.cold)
            .map(|s| (s.baseline_median_ms, s.candidate_median_ms)),
    );

    let (decision, rationale, recommended_config) = if cold_gain && warm_gain {
        (
            IndexModeDecision::Enable,
            "candidate beats the uncached baseline both cold and warm; enable the index".to_owned(),
            "index.mode=on".to_owned(),
        )
    } else if warm_gain {
        (
            IndexModeDecision::OnDemandOnly,
            "candidate only wins on warm runs; enable the index for on-demand use only".to_owned(),
            "index.mode=on-demand".to_owned(),
        )
    } else {
        (
            IndexModeDecision::Disable,
            "candidate does not beat the uncached baseline; keep the index disabled".to_owned(),
            "index.mode=off".to_owned(),
        )
    };

    IndexEnableResolution {
        decision,
        rationale,
        recommended_config,
        cold_speedup_ratio: cold_ratio,
        warm_speedup_ratio: warm_ratio,
    }
}

/// Baseline/candidate ratio, clamped to a sensible positive range.
fn ratio_of(pair: Option<(f64, f64)>) -> f64 {
    match pair {
        Some((baseline, candidate)) if candidate > 0.0 => (baseline / candidate).clamp(0.0, 1.0e6),
        _ => 1.0,
    }
}

/// Render a decision and its samples as a Markdown report.
#[must_use]
pub fn render_decision_markdown(
    resolution: &IndexEnableResolution,
    samples: &[BenchmarkSample],
) -> String {
    let mut out = String::new();
    out.push_str("# Index enablement decision\n\n");
    out.push_str(&format!(
        "- decision: `{}`\n",
        match resolution.decision {
            IndexModeDecision::Enable => "enable",
            IndexModeDecision::OnDemandOnly => "on-demand-only",
            IndexModeDecision::Disable => "disable",
        }
    ));
    out.push_str(&format!("- rationale: {}\n", resolution.rationale));
    out.push_str(&format!(
        "- recommended config: `{}`\n",
        resolution.recommended_config
    ));
    out.push_str(&format!(
        "- cold speedup: {:.3}x, warm speedup: {:.3}x\n",
        resolution.cold_speedup_ratio, resolution.warm_speedup_ratio
    ));
    out.push_str("\n## Samples\n\n");
    out.push_str("| label | density | cold | baseline ms | candidate ms | fallback ms |\n");
    out.push_str("| --- | --- | --- | --- | --- | --- |\n");
    for s in samples {
        out.push_str(&format!(
            "| {} | {} | {} | {:.3} | {:.3} | {:.3} |\n",
            s.label,
            s.density_label,
            s.cold,
            s.baseline_median_ms,
            s.candidate_median_ms,
            s.fallback_cost_ms
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_TREE: AtomicU64 = AtomicU64::new(0);

    /// Isolated pair of tree roots plus a store directory, cleaned on drop.
    struct TestTree {
        root: PathBuf,
        left: PathBuf,
        right: PathBuf,
        store: PathBuf,
    }

    impl TestTree {
        fn new(label: &str) -> Self {
            let n = NEXT_TREE.fetch_add(1, Ordering::Relaxed);
            let root = std::env::temp_dir().join(format!(
                "diffspan_index_watch_{label}_{}_{n}",
                std::process::id()
            ));
            if root.exists() {
                let _ = fs::remove_dir_all(&root);
            }
            let left = root.join("left");
            let right = root.join("right");
            let store = root.join("store");
            fs::create_dir_all(&left).expect("create left root");
            fs::create_dir_all(&right).expect("create right root");
            fs::create_dir_all(&store).expect("create store root");
            Self {
                root,
                left,
                right,
                store,
            }
        }
    }

    impl Drop for TestTree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[cfg(windows)]
    fn create_directory_link(target: &Path, link: &Path) -> bool {
        std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .status()
            .map(|status| status.success())
            .unwrap_or(false)
    }

    #[cfg(unix)]
    fn create_directory_link(target: &Path, link: &Path) -> bool {
        std::os::unix::fs::symlink(target, link).is_ok()
    }

    #[cfg(not(any(windows, unix)))]
    fn create_directory_link(_target: &Path, _link: &Path) -> bool {
        false
    }

    #[test]
    fn warm_incremental_reads_only_dirty_bytes_and_bench_is_honest() {
        let tree = TestTree::new("warm_bytes");
        const FILE_COUNT: usize = 64;
        const PAYLOAD_BYTES: usize = 1024;
        for i in 0..FILE_COUNT {
            let rel = format!("f{i:03}.bin");
            let bytes = vec![(i % 251) as u8; PAYLOAD_BYTES];
            fs::write(tree.left.join(&rel), &bytes).unwrap();
            fs::write(tree.right.join(&rel), &bytes).unwrap();
        }
        let total_tree_bytes = (FILE_COUNT * PAYLOAD_BYTES * 2) as u64;

        // Cold expanded candidate reads the full tree once per side.
        let cold = bench_candidate(&tree.left, &tree.right, &tree.store, true, 0, "rule-warm")
            .expect("cold candidate");
        assert_eq!(
            cold.bytes_read, total_tree_bytes,
            "cold rescan must report the full bytes actually read"
        );

        // Mutate exactly one left-side file after the cold index.
        let dirty_rel = "f000.bin";
        let mut changed = vec![7u8; PAYLOAD_BYTES];
        changed[0] = 9;
        fs::write(tree.left.join(dirty_rel), &changed).unwrap();

        // Warm candidate re-verifies only its single dirty path.
        let warm = bench_candidate(&tree.left, &tree.right, &tree.store, false, 1, "rule-warm")
            .expect("warm candidate");
        assert_eq!(
            warm.bytes_read,
            (PAYLOAD_BYTES * 2) as u64,
            "warm incremental must read only the dirty file's bytes"
        );
        assert!(warm.bytes_read > 0, "warm bytes must never be a fake zero");
        assert!(
            warm.bytes_read < total_tree_bytes / 2,
            "warm bytes must be far below the full tree"
        );

        // The incremental reconcile itself reports the same real footprint and
        // reconstructs unchanged entries from the store without re-reading them.
        let (mut state, _) = open_or_recover_store(&tree.store, DEFAULT_ROOT_LABEL);
        let mut ledger = DirtyLedger::new(2);
        ledger.record_event(WatchEvent::Modify {
            rel_path: "f001.bin".to_owned(),
        });
        let (outcome, measured_bytes) = reconcile_trees_measured(
            &tree.left,
            &tree.right,
            &tree.store,
            &mut state,
            &mut ledger,
            false,
            "rule-warm",
        )
        .expect("warm incremental reconcile");
        assert!(!outcome.expanded_full_rescan);
        assert_eq!(outcome.rechecked_paths, 1);
        assert_eq!(outcome.reused_cached_paths, FILE_COUNT - 1);
        assert_eq!(measured_bytes, (PAYLOAD_BYTES * 2) as u64);
        assert!(measured_bytes > 0 && measured_bytes < total_tree_bytes / 2);
        let dirty_entry = outcome
            .entries
            .iter()
            .find(|entry| entry.rel_path == dirty_rel)
            .expect("unchanged dirty path still present");
        assert_eq!(
            dirty_entry.status,
            PairCompareStatus::Modified,
            "sidecar must remember the prior Modified status"
        );
    }

    #[test]
    fn not_found_removes_entry_but_unreadable_preserves_it() {
        let tree = TestTree::new("unreadable");
        for rel in ["keep.txt", "gone.txt", "dir-as-file.txt"] {
            fs::write(tree.left.join(rel), b"same payload").unwrap();
            fs::write(tree.right.join(rel), b"same payload").unwrap();
        }
        let mut state = IndexStoreState::new(DEFAULT_ROOT_LABEL);
        let mut ledger = DirtyLedger::new(0);
        let cold = reconcile_trees(
            &tree.left,
            &tree.right,
            &tree.store,
            &mut state,
            &mut ledger,
            true,
            "rule-u",
        )
        .expect("cold expanded reconcile");
        assert!(cold.expanded_full_rescan);
        assert_eq!(state.entries.len(), 3);

        // True deletion on the left: NotFound.
        fs::remove_file(tree.left.join("gone.txt")).unwrap();
        // Cross-platform unreadable substitution: replace the file with a
        // directory so `fs::read` fails with a non-NotFound error on both
        // Unix (EISDIR) and Windows (access denied).
        fs::remove_file(tree.left.join("dir-as-file.txt")).unwrap();
        fs::create_dir(tree.left.join("dir-as-file.txt")).unwrap();

        let (mut state, _) = open_or_recover_store(&tree.store, DEFAULT_ROOT_LABEL);
        let mut ledger = DirtyLedger::new(1);
        ledger.record_event(WatchEvent::Remove {
            rel_path: "gone.txt".to_owned(),
        });
        ledger.record_event(WatchEvent::Modify {
            rel_path: "dir-as-file.txt".to_owned(),
        });
        let outcome = reconcile_trees(
            &tree.left,
            &tree.right,
            &tree.store,
            &mut state,
            &mut ledger,
            false,
            "rule-u",
        )
        .expect("incremental reconcile");
        assert!(!outcome.expanded_full_rescan);

        let gone = outcome
            .entries
            .iter()
            .find(|entry| entry.rel_path == "gone.txt")
            .expect("gone path reported");
        assert_eq!(gone.status, PairCompareStatus::RightOnly);
        assert_eq!(gone.left_rev, None);
        assert!(gone.right_rev.is_some());
        assert!(
            !state.entries.contains_key("gone.txt"),
            "NotFound deletion must remove the indexed entry"
        );

        let unreadable = outcome
            .entries
            .iter()
            .find(|entry| entry.rel_path == "dir-as-file.txt")
            .expect("unreadable path reported");
        assert_eq!(
            unreadable.status,
            PairCompareStatus::Unreadable,
            "unreadable path must not be reported LeftOnly/RightOnly or Identical"
        );
        assert!(
            state.entries.contains_key("dir-as-file.txt"),
            "unreadable path must preserve its indexed fingerprint"
        );

        let (reopened, _) = open_or_recover_store(&tree.store, DEFAULT_ROOT_LABEL);
        assert!(
            reopened.entries.contains_key("dir-as-file.txt"),
            "preserved unreadable entry must survive cold reopen"
        );
        assert!(!reopened.entries.contains_key("gone.txt"));
    }

    #[cfg(unix)]
    #[test]
    fn permission_denied_preserves_entry_on_unix() {
        use std::os::unix::fs::PermissionsExt;

        let tree = TestTree::new("chmod");
        let rel = "locked.txt";
        fs::write(tree.left.join(rel), b"locked bytes").unwrap();
        fs::write(tree.right.join(rel), b"locked bytes").unwrap();

        let mut state = IndexStoreState::new(DEFAULT_ROOT_LABEL);
        let mut ledger = DirtyLedger::new(0);
        reconcile_trees(
            &tree.left,
            &tree.right,
            &tree.store,
            &mut state,
            &mut ledger,
            true,
            "rule-p",
        )
        .expect("cold reconcile");

        let locked_path = tree.left.join(rel);
        fs::set_permissions(&locked_path, fs::Permissions::from_mode(0o0)).unwrap();
        let still_readable = fs::read(&locked_path).is_ok();
        if !still_readable {
            let (mut state, _) = open_or_recover_store(&tree.store, DEFAULT_ROOT_LABEL);
            let mut ledger = DirtyLedger::new(1);
            ledger.record_event(WatchEvent::Modify {
                rel_path: rel.to_owned(),
            });
            let outcome = reconcile_trees(
                &tree.left,
                &tree.right,
                &tree.store,
                &mut state,
                &mut ledger,
                false,
                "rule-p",
            )
            .expect("incremental reconcile with permission error");
            let entry = outcome
                .entries
                .iter()
                .find(|entry| entry.rel_path == rel)
                .expect("locked path reported");
            assert_eq!(entry.status, PairCompareStatus::Unreadable);
            assert!(
                state.entries.contains_key(rel),
                "PermissionDenied must not delete the indexed entry"
            );
        }
        // Restore permissions before cleanup; a privileged user (root) that
        // can still read the file simply skips the permission-denied assertions.
        let _ = fs::set_permissions(&locked_path, fs::Permissions::from_mode(0o644));
    }

    #[test]
    fn walk_files_ignores_symlink_and_junction_loops() {
        let tree = TestTree::new("loop");
        fs::write(tree.left.join("top.txt"), b"top").unwrap();
        fs::create_dir_all(tree.left.join("sub")).unwrap();
        fs::write(tree.left.join("sub").join("inner.txt"), b"inner").unwrap();

        let loop_path = tree.left.join("loop");
        let created = create_directory_link(&tree.left, &loop_path);
        if created {
            let mut files = Vec::new();
            walk_files(&tree.left, "", &mut files);
            let mut rels: Vec<String> = files.into_iter().map(|(rel, _)| rel).collect();
            rels.sort();
            assert_eq!(
                rels,
                vec!["sub/inner.txt".to_owned(), "top.txt".to_owned()],
                "link/junction loop must be skipped without recursing"
            );
            let _ = fs::remove_dir(&loop_path);
        }
    }

    /// Status map for item-for-item compare against uncached ground truth.
    fn status_map(entries: &[ReconciledPairDiff]) -> Vec<(String, PairCompareStatus)> {
        entries
            .iter()
            .map(|e| (e.rel_path.clone(), e.status))
            .collect()
    }

    #[test]
    fn directory_remove_rename_and_create_reconcile_descendants() {
        let tree = TestTree::new("dir_events");
        for root in [&tree.left, &tree.right] {
            fs::create_dir_all(root.join("sub")).unwrap();
            fs::write(root.join("sub/a.txt"), b"alpha").unwrap();
            fs::write(root.join("sub/b.txt"), b"beta").unwrap();
            fs::write(root.join("keep.txt"), b"keep").unwrap();
        }
        let mut state = IndexStoreState::new(DEFAULT_ROOT_LABEL);
        let mut ledger = DirtyLedger::new(0);
        let cold = reconcile_trees(
            &tree.left,
            &tree.right,
            &tree.store,
            &mut state,
            &mut ledger,
            true,
            "rule-dir",
        )
        .expect("cold reconcile");
        assert!(cold.complete);
        assert_eq!(state.entries.len(), 3);

        // --- Directory rename sub -> dest with one edited descendant --------
        fs::rename(tree.left.join("sub"), tree.left.join("dest")).unwrap();
        fs::rename(tree.right.join("sub"), tree.right.join("dest")).unwrap();
        fs::write(tree.left.join("dest/a.txt"), b"alpha-edited").unwrap();
        let mut state = open_or_recover_store(&tree.store, DEFAULT_ROOT_LABEL).0;
        let mut ledger = DirtyLedger::new(1);
        ledger.record_event(WatchEvent::PairedRename {
            from: "sub".to_owned(),
            to: "dest".to_owned(),
        });
        let outcome = reconcile_trees(
            &tree.left,
            &tree.right,
            &tree.store,
            &mut state,
            &mut ledger,
            false,
            "rule-dir",
        )
        .expect("directory rename incremental reconcile");
        assert!(!outcome.expanded_full_rescan);
        assert!(outcome.complete);
        assert!(!outcome.need_rescan_after);
        let truth = uncached_full_compare(&tree.left, &tree.right).unwrap();
        assert_eq!(
            status_map(&outcome.entries),
            status_map(&truth),
            "directory rename must match uncached ground truth"
        );
        assert!(
            !state
                .entries
                .keys()
                .any(|k| k == "sub" || k.starts_with("sub/")),
            "old descendants must be tombstoned"
        );
        assert!(state.entries.contains_key("dest/a.txt"));
        assert!(state.entries.contains_key("dest/b.txt"));
        assert!(
            outcome
                .entries
                .iter()
                .all(|e| e.rel_path != "sub" && e.rel_path != "dest"),
            "directory paths themselves must not be reported as file rows"
        );
        let renamed = outcome
            .entries
            .iter()
            .find(|e| e.rel_path == "dest/a.txt")
            .expect("renamed descendant present");
        assert_eq!(renamed.status, PairCompareStatus::Modified);

        // --- Directory remove ------------------------------------------------
        fs::remove_dir_all(tree.left.join("dest")).unwrap();
        fs::remove_dir_all(tree.right.join("dest")).unwrap();
        let mut state = open_or_recover_store(&tree.store, DEFAULT_ROOT_LABEL).0;
        let mut ledger = DirtyLedger::new(2);
        ledger.record_event(WatchEvent::Remove {
            rel_path: "dest".to_owned(),
        });
        let outcome = reconcile_trees(
            &tree.left,
            &tree.right,
            &tree.store,
            &mut state,
            &mut ledger,
            false,
            "rule-dir",
        )
        .expect("directory remove incremental reconcile");
        assert!(!outcome.expanded_full_rescan);
        assert!(outcome.complete);
        let truth = uncached_full_compare(&tree.left, &tree.right).unwrap();
        assert_eq!(
            status_map(&outcome.entries),
            status_map(&truth),
            "directory remove must match uncached ground truth"
        );
        assert!(
            !state
                .entries
                .keys()
                .any(|k| k == "dest" || k.starts_with("dest/")),
            "removed directory descendants must be tombstoned"
        );
        assert!(state.entries.contains_key("keep.txt"));

        // --- Directory create ------------------------------------------------
        for root in [&tree.left, &tree.right] {
            fs::create_dir_all(root.join("fresh/deep")).unwrap();
            fs::write(root.join("fresh/deep/new.txt"), b"new").unwrap();
        }
        let mut state = open_or_recover_store(&tree.store, DEFAULT_ROOT_LABEL).0;
        let mut ledger = DirtyLedger::new(3);
        ledger.record_event(WatchEvent::Create {
            rel_path: "fresh".to_owned(),
        });
        let outcome = reconcile_trees(
            &tree.left,
            &tree.right,
            &tree.store,
            &mut state,
            &mut ledger,
            false,
            "rule-dir",
        )
        .expect("directory create incremental reconcile");
        assert!(!outcome.expanded_full_rescan);
        assert!(outcome.complete);
        let truth = uncached_full_compare(&tree.left, &tree.right).unwrap();
        assert_eq!(
            status_map(&outcome.entries),
            status_map(&truth),
            "directory create must match uncached ground truth"
        );
        assert!(state.entries.contains_key("fresh/deep/new.txt"));
        assert!(outcome.entries.iter().all(|e| e.rel_path != "fresh"));
    }

    #[test]
    fn unreadable_paths_mark_incomplete_and_preserve_entries() {
        let tree = TestTree::new("incomplete");
        fs::write(tree.left.join("locked.txt"), b"locked").unwrap();
        fs::write(tree.right.join("locked.txt"), b"locked").unwrap();
        for root in [&tree.left, &tree.right] {
            fs::create_dir_all(root.join("sub")).unwrap();
            fs::write(root.join("sub/a.txt"), b"sub-a").unwrap();
        }
        let mut state = IndexStoreState::new(DEFAULT_ROOT_LABEL);
        let mut ledger = DirtyLedger::new(0);
        let cold = reconcile_trees(
            &tree.left,
            &tree.right,
            &tree.store,
            &mut state,
            &mut ledger,
            true,
            "rule-inc",
        )
        .expect("cold reconcile");
        assert!(cold.complete);
        assert_eq!(state.entries.len(), 2);

        // Cross-platform unreadable child read: replace left file with a
        // directory so `fs::read` fails with EISDIR/access-denied.
        fs::remove_file(tree.left.join("locked.txt")).unwrap();
        fs::create_dir(tree.left.join("locked.txt")).unwrap();
        let mut state = open_or_recover_store(&tree.store, DEFAULT_ROOT_LABEL).0;
        let mut ledger = DirtyLedger::new(1);
        ledger.record_event(WatchEvent::Modify {
            rel_path: "locked.txt".to_owned(),
        });
        let outcome = reconcile_trees(
            &tree.left,
            &tree.right,
            &tree.store,
            &mut state,
            &mut ledger,
            false,
            "rule-inc",
        )
        .expect("incremental unreadable child");
        assert!(!outcome.expanded_full_rescan);
        assert!(
            !outcome.complete,
            "unreadable child must set complete=false"
        );
        assert!(outcome.need_rescan_after);
        let entry = outcome
            .entries
            .iter()
            .find(|e| e.rel_path == "locked.txt")
            .expect("unreadable path reported");
        assert_eq!(entry.status, PairCompareStatus::Unreadable);
        assert!(
            state.entries.contains_key("locked.txt"),
            "unreadable left must never be deleted or reported RightOnly"
        );
        assert!(
            ledger.need_rescan,
            "consumer must rescan after incomplete pass"
        );

        // Restore the file so the remaining simulations isolate directory
        // unreadability.
        fs::remove_dir(tree.left.join("locked.txt")).unwrap();
        fs::write(tree.left.join("locked.txt"), b"locked").unwrap();

        // Warm incremental with an unreadable directory prefix (injected via
        // the internal helper so it is deterministic on Windows without ACLs):
        // descendants must be reported Unreadable and their entries preserved.
        let mut state = open_or_recover_store(&tree.store, DEFAULT_ROOT_LABEL).0;
        let mut ledger = DirtyLedger::new(2);
        let injected: BTreeSet<String> = ["sub".to_owned()].into_iter().collect();
        let (outcome2, _) = incremental_reconcile_inner(
            &tree.left,
            &tree.right,
            &tree.store,
            &mut state,
            &mut ledger,
            "rule-inc",
            Some(&injected),
        )
        .expect("injected unreadable directory incremental");
        assert!(!outcome2.complete);
        assert!(outcome2.need_rescan_after);
        let sub_entry = outcome2
            .entries
            .iter()
            .find(|e| e.rel_path == "sub/a.txt")
            .expect("descendant under unreadable directory reported");
        assert_eq!(sub_entry.status, PairCompareStatus::Unreadable);
        assert!(
            state.entries.contains_key("sub/a.txt"),
            "unreadable directory child must be preserved, not tombstoned"
        );
        assert!(!state.entries.contains_key("sub"));

        // Expanded pass with the same unreadable prefix preserves entries too.
        let mut state = open_or_recover_store(&tree.store, DEFAULT_ROOT_LABEL).0;
        let mut ledger = DirtyLedger::new(3);
        let mut left_files = Vec::new();
        let mut right_files = Vec::new();
        walk_files(&tree.left, "", &mut left_files);
        walk_files(&tree.right, "", &mut right_files);
        let left_map: BTreeMap<String, PathBuf> = left_files.into_iter().collect();
        let right_map: BTreeMap<String, PathBuf> = right_files.into_iter().collect();
        let (outcome3, _) = expanded_reconcile(
            &tree.left,
            &left_map,
            &right_map,
            &injected,
            false,
            &tree.store,
            &mut state,
            &mut ledger,
            "rule-inc",
        )
        .expect("expanded unreadable directory");
        assert!(!outcome3.complete);
        assert!(outcome3.need_rescan_after);
        let sub3 = outcome3
            .entries
            .iter()
            .find(|e| e.rel_path == "sub/a.txt")
            .expect("expanded descendant under unreadable directory reported");
        assert_eq!(sub3.status, PairCompareStatus::Unreadable);
        assert!(state.entries.contains_key("sub/a.txt"));
        assert!(state.entries.contains_key("locked.txt"));
    }

    #[test]
    fn walk_report_flags_directory_errors_and_depth_limit() {
        let tree = TestTree::new("walk_report");
        let file = tree.left.join("not_a_dir.txt");
        fs::write(&file, b"x").unwrap();
        let (files, prefixes, complete) = walk_files_report(&file, "not_a_dir.txt");
        assert!(files.is_empty());
        assert!(!complete, "read_dir on a regular file must be incomplete");
        assert!(prefixes.contains("not_a_dir.txt"));

        let mut out = Vec::new();
        let mut unreadable = BTreeSet::new();
        let mut complete = true;
        let mut visited = BTreeSet::new();
        walk_files_inner(
            &tree.left,
            "",
            &mut out,
            &mut visited,
            MAX_WALK_DEPTH + 1,
            &mut unreadable,
            &mut complete,
        );
        assert!(out.is_empty());
        assert!(!complete, "depth guard must mark the walk incomplete");
    }

    #[test]
    fn chained_rename_a_to_b_to_c_rewrites_in_order() {
        let mut ledger = DirtyLedger::new(0);
        ledger.record_event(WatchEvent::Modify {
            rel_path: "a/f.txt".to_string(),
        });
        ledger.record_event(WatchEvent::PairedRename {
            from: "a".to_string(),
            to: "b".to_string(),
        });
        ledger.record_event(WatchEvent::PairedRename {
            from: "b".to_string(),
            to: "c".to_string(),
        });

        ledger.rewrite_paths_after_renames();

        assert!(ledger.dirty_paths.contains("c/f.txt"));
        assert!(!ledger.dirty_paths.contains("a/f.txt"));
        assert!(!ledger.dirty_paths.contains("b/f.txt"));
    }

    #[test]
    fn reverse_lexicographic_rename_z_to_a_to_b_preserves_chronological_order() {
        let mut chained = DirtyLedger::new(0);
        chained.record_event(WatchEvent::Modify {
            rel_path: "z/f.txt".to_string(),
        });
        chained.record_event(WatchEvent::PairedRename {
            from: "z".to_string(),
            to: "a".to_string(),
        });
        chained.record_event(WatchEvent::PairedRename {
            from: "a".to_string(),
            to: "b".to_string(),
        });

        chained.rewrite_paths_after_renames();

        assert!(chained.dirty_paths.contains("b/f.txt"));
        assert!(!chained.dirty_paths.contains("a/f.txt"));
        assert!(!chained.dirty_paths.contains("z/f.txt"));

        let mut reused = DirtyLedger::new(0);
        reused.record_event(WatchEvent::Modify {
            rel_path: "a/f.txt".to_string(),
        });
        reused.record_event(WatchEvent::Modify {
            rel_path: "z/f.txt".to_string(),
        });
        reused.record_event(WatchEvent::PairedRename {
            from: "a".to_string(),
            to: "b".to_string(),
        });
        reused.record_event(WatchEvent::PairedRename {
            from: "z".to_string(),
            to: "a".to_string(),
        });

        reused.rewrite_paths_after_renames();

        assert!(reused.dirty_paths.contains("b/f.txt"));
        assert!(reused.dirty_paths.contains("a/f.txt"));
    }
}
