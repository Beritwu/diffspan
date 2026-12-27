//! Three-way directory merge: conflict detection, resolution, isolated
//! journal-backed execution and full undo.
//!
//! [`compute_three_way_conflict_graph`] classifies every divergence between
//! `base`, `left` and `right` into explicit conflict classes, preserves files
//! that only one side touched, and records metadata-only differences.
//! [`build_merge_plan`] turns the graph plus explicit [`Resolution`]s into an
//! ordered [`MergePlan`]; unresolved conflicts produce **no** steps.
//! [`execute_merge_plan`] then writes step-by-step into an isolated target
//! directory under a persistent JSONL journal: every item is digest-verified
//! before anything is touched, externally modified targets are preserved and
//! reported instead of overwritten, each item commits at most once, an
//! interrupted run resumes per item, and [`undo_merge_plan`] reverses every
//! committed item exactly.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use diff_core::ContentRevision;
use serde::{Deserialize, Serialize};

/// Version of the tree-merge schema written into plans, receipts and journals.
pub const TREE_MERGE_SCHEMA_VERSION: &str = "diff-sdk/tree-three-way-merge/1";

/// Atomically replaces `target_path` with `prev_bytes`, keeping a sibling
/// backup until the written bytes have been read back and verified.
fn atomic_restore_with_bak(target_path: &Path, prev_bytes: &[u8]) -> Result<(), MergeError> {
    static RESTORE_COUNTER: AtomicU64 = AtomicU64::new(0);

    if let Some(parent) = target_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let file_name = target_path.file_name().ok_or_else(|| {
        MergeError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "target path has no file name",
        ))
    })?;
    let pid = std::process::id();

    let (tmp_path, mut tmp_file) = loop {
        let seq = RESTORE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let mut tmp_name = std::ffi::OsString::from(".");
        tmp_name.push(file_name);
        tmp_name.push(format!(".{pid}.{seq}.tmp"));
        let candidate = target_path.with_file_name(tmp_name);
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => break (candidate, file),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(MergeError::Io(err)),
        }
    };

    if let Err(err) = tmp_file.write_all(prev_bytes) {
        drop(tmp_file);
        let _ = std::fs::remove_file(&tmp_path);
        return Err(MergeError::Io(err));
    }
    if let Err(err) = tmp_file.sync_all() {
        drop(tmp_file);
        let _ = std::fs::remove_file(&tmp_path);
        return Err(MergeError::Io(err));
    }
    drop(tmp_file);

    let bak_path = loop {
        let seq = RESTORE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let mut bak_name = std::ffi::OsString::from(".");
        bak_name.push(file_name);
        bak_name.push(format!(".{pid}.{seq}.bak"));
        let candidate = target_path.with_file_name(bak_name);
        if std::fs::symlink_metadata(&candidate).is_err() {
            break candidate;
        }
    };

    if let Err(err) = std::fs::rename(target_path, &bak_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(MergeError::Io(err));
    }

    if let Err(err) = std::fs::rename(&tmp_path, target_path) {
        let _ = std::fs::rename(&bak_path, target_path);
        let _ = std::fs::remove_file(&tmp_path);
        return Err(MergeError::Io(err));
    }

    let expected = ContentRevision::of_bytes(prev_bytes);
    let readback = match std::fs::read(target_path) {
        Ok(bytes) => bytes,
        Err(err) => {
            let _ = std::fs::remove_file(target_path);
            let _ = std::fs::rename(&bak_path, target_path);
            return Err(MergeError::Io(err));
        }
    };
    let actual = ContentRevision::of_bytes(&readback);
    if expected == actual {
        std::fs::remove_file(&bak_path)?;
        Ok(())
    } else {
        let _ = std::fs::remove_file(target_path);
        let _ = std::fs::rename(&bak_path, target_path);
        Err(MergeError::DigestMismatch {
            target: target_path.display().to_string(),
            expected,
            observed: actual,
        })
    }
}

// ---------------------------------------------------------------------------
// Tree snapshot types
// ---------------------------------------------------------------------------

/// Node kind inside a tree snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NodeKind {
    /// A regular file with content.
    File,
    /// A directory (no content revision).
    Directory,
}

/// One node of a tree snapshot, keyed by its slash-separated relative path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeNode {
    /// File or directory.
    pub kind: NodeKind,
    /// Content revision of a file; `None` for directories.
    pub revision: Option<ContentRevision>,
    /// Observed metadata (mode, timestamps, custom fields) of this node.
    pub metadata: BTreeMap<String, String>,
}

impl TreeNode {
    /// Build a file node from a content revision and metadata.
    pub fn file(revision: ContentRevision, metadata: BTreeMap<String, String>) -> Self {
        Self {
            kind: NodeKind::File,
            revision: Some(revision),
            metadata,
        }
    }

    /// Build a directory node.
    pub fn directory() -> Self {
        Self {
            kind: NodeKind::Directory,
            revision: None,
            metadata: BTreeMap::new(),
        }
    }
}

/// A whole tree, keyed by relative path.
pub type TreeSnapshot = BTreeMap<String, TreeNode>;

// ---------------------------------------------------------------------------
// Conflict detection
// ---------------------------------------------------------------------------

/// Class of a detected divergence between the three trees.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConflictClass {
    /// One side deleted a path the other side modified.
    DeleteVsModify,
    /// One side renamed (or moved) a path the other side edited in place.
    RenameVsEdit,
    /// A path is a file on one side and a directory on the other.
    TypeCollision,
    /// The same base content exists at different paths on the two sides.
    IdenticalContentDifferentPath,
    /// Both sides rewrote the same path away from base with different content.
    SameRegionRewrite,
}

/// One detected conflict, addressed by the base path it centers on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Conflict {
    /// Conflict class.
    pub class: ConflictClass,
    /// Path the conflict centers on (the base path when one exists).
    pub path: String,
    /// Left-side path involved, when the left side contributes one.
    pub left_path: Option<String>,
    /// Right-side path involved, when the right side contributes one.
    pub right_path: Option<String>,
    /// Human-readable explanation.
    pub description: String,
}

/// A metadata-only divergence between the two sides.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetadataDifference {
    /// Path both sides carry with equal content.
    pub path: String,
    /// Metadata keys whose values differ between left and right.
    pub fields: Vec<String>,
}

/// Outcome of [`compute_three_way_conflict_graph`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictGraph {
    /// Detected conflicts, ordered by path.
    pub conflicts: Vec<Conflict>,
    /// Paths only one side added or modified; preserved without conflict.
    pub unique_preserved: Vec<String>,
    /// Metadata-only differences between the two sides.
    pub metadata_differences: Vec<MetadataDifference>,
}

// ---------------------------------------------------------------------------
// Resolution and merge plan
// ---------------------------------------------------------------------------

/// Explicit caller decision for one conflict, keyed by [`Conflict::path`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Resolution {
    /// Take the left side.
    TakeLeft,
    /// Take the right side.
    TakeRight,
    /// Keep both sides; the right variant gets an explicit `.right` suffix.
    /// The left variant keeps the original path. For a file-vs-directory
    /// [`ConflictClass::TypeCollision`] only the file variant is materialized
    /// at the original path (the directory variant has no file content).
    KeepBoth,
}

/// Which side a merge step reads its content from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Side {
    /// The left tree.
    Left,
    /// The right tree.
    Right,
}

/// What one merge step does to its target path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MergeAction {
    /// Write the file found at `source` inside `side` into the target.
    Write {
        /// Relative path within the source tree.
        source: String,
        /// Which source tree provides the content.
        side: Side,
    },
    /// Quarantine a confirmed-surplus target into `.quarantine/` under the
    /// target root, but only when its current digest equals `expected_digest`.
    Quarantine {
        /// Content revision the target must match before moving.
        expected_digest: ContentRevision,
    },
}

/// One ordered, individually committed step of a merge plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeStep {
    /// Target path relative to the target root.
    pub target: String,
    /// What to do with the target.
    pub action: MergeAction,
    /// Digest the target must have before the step may touch it
    /// (`None` when the plan expects the target to be absent).
    pub expected_target: Option<ContentRevision>,
    /// Digest the written content must have, verified before the target is
    /// touched (`None` for quarantine steps).
    pub new_digest: Option<ContentRevision>,
}

/// An ordered plan produced by [`build_merge_plan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergePlan {
    /// Steps to execute: writes first (sorted by target), then quarantines.
    pub steps: Vec<MergeStep>,
    /// Sorted, deduplicated conflict paths that have no recorded resolution.
    #[serde(default)]
    pub unresolved_conflicts: Vec<String>,
}

/// Root directories the executor reads merge content from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeSourceRoots {
    /// Root of the left tree on disk.
    pub left: PathBuf,
    /// Root of the right tree on disk.
    pub right: PathBuf,
}

/// Compatibility alias for [`MergeSourceRoots`].
pub type MergeSources = MergeSourceRoots;

// ---------------------------------------------------------------------------
// Execution receipt and errors
// ---------------------------------------------------------------------------

/// One externally modified item that the executor preserved untouched.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalPreservation {
    /// Target path relative to the target root.
    pub target: String,
    /// Digest the plan expected, if any.
    pub expected: Option<ContentRevision>,
    /// Digest actually observed on disk.
    pub observed: ContentRevision,
    /// Always `false`: preserved items are never overwritten or quarantined.
    pub quarantined: bool,
}

/// Receipt of one [`execute_merge_plan`] run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeReceipt {
    /// Number of items in the plan.
    pub plan_items: usize,
    /// Targets committed during this run (including no-op quarantine commits
    /// for targets that were already absent).
    pub committed: Vec<String>,
    /// Targets the journal already showed as committed from an earlier run.
    pub already_committed: Vec<String>,
    /// Targets preserved because they were externally modified.
    pub external_preserved: Vec<ExternalPreservation>,
    /// Previously committed targets whose content no longer matches the
    /// digest recorded in the journal.
    #[serde(default)]
    pub externally_modified: Vec<String>,
    /// Previously committed targets that are no longer present on disk.
    #[serde(default)]
    pub missing_or_moved: Vec<String>,
    /// Sorted, deduplicated conflict paths the plan could not resolve.
    #[serde(default)]
    pub unresolved_conflicts: Vec<String>,
    /// `true` when the run stopped early because `stop_after` was reached.
    pub interrupted: bool,
    /// Batch identifier bound to this run's journal records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch_id: Option<String>,
    /// Digest of the plan this receipt was produced from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan_digest: Option<String>,
}

impl MergeReceipt {
    /// Whether every plan item is accounted for: committed, already
    /// committed, preserved, externally modified, or missing/moved.
    pub fn reconciled(&self) -> bool {
        self.committed.len()
            + self.already_committed.len()
            + self.external_preserved.len()
            + self.externally_modified.len()
            + self.missing_or_moved.len()
            == self.plan_items
    }

    /// Whether the run finished cleanly with every plan item accounted for
    /// and no unresolved conflicts.
    pub fn is_complete(&self) -> bool {
        !self.interrupted
            && self.external_preserved.is_empty()
            && self.externally_modified.is_empty()
            && self.missing_or_moved.is_empty()
            && self.unresolved_conflicts.is_empty()
            && self.reconciled()
    }
}

/// Receipt of one [`undo_merge_plan_detailed`] run.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct UndoMergeReceipt {
    /// Targets successfully restored or removed during this run.
    pub undone_paths: Vec<String>,
    /// Targets skipped because they were modified after the merge.
    pub skipped_modified_paths: Vec<String>,
    /// Targets skipped because the journaled backup or target was absent.
    pub skipped_missing_paths: Vec<String>,
    /// Targets skipped because an unexpected file occupied the restore path.
    pub skipped_occupied_paths: Vec<String>,
    /// `true` when the undo processed every journaled item.
    pub completed: bool,
}

/// Failure of plan building or execution.
#[derive(Debug)]
pub enum MergeError {
    /// A filesystem operation failed.
    Io(std::io::Error),
    /// A plan step referenced a source file that does not exist.
    SourceMissing(String),
    /// Written content did not match the digest the plan verified.
    DigestMismatch {
        /// Target path relative to the target root.
        target: String,
        /// Digest expected by the merge plan.
        expected: ContentRevision,
        /// Digest observed in the source file.
        observed: ContentRevision,
    },
    /// The journal does not belong to the requested target root, plan, or
    /// batch.
    JournalMismatch(String),
}

impl std::fmt::Display for MergeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "io error: {error}"),
            Self::SourceMissing(path) => write!(f, "merge source missing: {path}"),
            Self::DigestMismatch {
                target,
                expected,
                observed,
            } => write!(
                f,
                "digest mismatch for {target}: expected {expected}, observed {observed}"
            ),
            Self::JournalMismatch(message) => write!(f, "journal mismatch: {message}"),
        }
    }
}

impl std::error::Error for MergeError {}

impl From<std::io::Error> for MergeError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<serde_json::Error> for MergeError {
    fn from(error: serde_json::Error) -> Self {
        Self::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, error))
    }
}

// ---------------------------------------------------------------------------
// Persistent journal
// ---------------------------------------------------------------------------

/// Journal record persisted per committed item (append-only JSONL).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct JournalRecord {
    target: String,
    /// `"write"`, `"quarantine"` or `"undo"`.
    action: String,
    /// Previous target content in hex, for undo of write steps.
    previous_hex: Option<String>,
    /// Digest committed for this item; `None` for no-op or undo records.
    committed_digest: Option<ContentRevision>,
    /// Quarantine location relative to the target root, when quarantined.
    quarantine_path: Option<String>,
    /// Set by [`undo_merge_plan`] so the item may be re-merged.
    undone: bool,
    /// Batch identifier bound to this record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    batch_id: Option<String>,
    /// Normalized target root bound to this record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    target_root: Option<String>,
    /// Plan digest bound to this record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    plan_digest: Option<String>,
}

/// Append `record` as one JSONL line and flush.
fn append_journal(journal_path: &Path, record: &JournalRecord) -> Result<(), MergeError> {
    if let Some(parent) = journal_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut line = serde_json::to_string(record)?;
    line.push('\n');
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(journal_path)?
        .write_all(line.as_bytes())?;
    Ok(())
}

/// Read all journal records from `journal_path` (empty when absent).
fn read_journal(journal_path: &Path) -> Result<Vec<JournalRecord>, MergeError> {
    if !journal_path.exists() {
        return Ok(Vec::new());
    }
    let text = std::fs::read_to_string(journal_path)?;
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| Ok::<JournalRecord, MergeError>(serde_json::from_str(line)?))
        .collect()
}

/// Fold journal records into the live committed map: committed, not undone,
/// newest record wins.
fn committed_map_from_records(records: &[JournalRecord]) -> BTreeMap<String, JournalRecord> {
    let mut map = BTreeMap::new();
    for record in records {
        if record.action == "undo" || record.undone {
            map.remove(&record.target);
        } else {
            map.insert(record.target.clone(), record.clone());
        }
    }
    map
}

/// Generate a fresh batch identifier unique across processes and calls.
pub fn generate_batch_id() -> String {
    static BATCH_COUNTER: std::sync::atomic::AtomicU64 =
        std::sync::atomic::AtomicU64::new(0);
    let sequence = BATCH_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    format!("batch-{}-{}-{}", std::process::id(), nanos, sequence)
}

/// Normalize `target_root` into a stable, slash-separated string used to bind
/// journal records to a target directory.
pub fn normalize_target_root(target_root: &Path) -> String {
    let rendered = target_root.to_string_lossy().replace('\\', "/");
    let trimmed = rendered.trim_end_matches('/');
    if trimmed.is_empty() {
        rendered
    } else {
        trimmed.to_string()
    }
}

/// Build the canonical digest payload shared by both plan-digest helpers.
fn plan_digest_from_parts(
    plan: &MergePlan,
    source_digests: Vec<Option<ContentRevision>>,
) -> String {
    let canonical = serde_json::json!({
        "schema": TREE_MERGE_SCHEMA_VERSION,
        "steps": &plan.steps,
        "unresolved_conflicts": &plan.unresolved_conflicts,
        "source_digests": &source_digests,
    });
    let bytes = serde_json::to_vec(&canonical).expect("plan digest payload is serializable");
    ContentRevision::of_bytes(&bytes).0
}

/// Digest of `plan` bound to the current source bytes on disk under
/// `sources`. Falls back to each step's `new_digest` when a source file is
/// absent.
pub fn compute_plan_digest(plan: &MergePlan, sources: &MergeSourceRoots) -> String {
    let source_digests: Vec<Option<ContentRevision>> = plan
        .steps
        .iter()
        .map(|step| match &step.action {
            MergeAction::Write { source, side } => {
                let root = match side {
                    Side::Left => &sources.left,
                    Side::Right => &sources.right,
                };
                match std::fs::read(root.join(source)) {
                    Ok(bytes) => Some(ContentRevision::of_bytes(&bytes)),
                    Err(_) => step.new_digest.clone(),
                }
            }
            MergeAction::Quarantine { .. } => step.new_digest.clone(),
        })
        .collect();
    plan_digest_from_parts(plan, source_digests)
}

/// Digest of `plan` computed solely from the plan's recorded `new_digest`
/// values, without touching the filesystem.
pub fn compute_plan_digest_from_plan(plan: &MergePlan) -> String {
    let source_digests: Vec<Option<ContentRevision>> = plan
        .steps
        .iter()
        .map(|step| step.new_digest.clone())
        .collect();
    plan_digest_from_parts(plan, source_digests)
}

/// Verify that every journal record is bound to `expected_target_root`,
/// `expected_plan_digest`, and a single consistent batch id. Returns the
/// existing batch id when the journal is non-empty.
fn validate_journal_binding(
    records: &[JournalRecord],
    expected_target_root: &str,
    expected_plan_digest: &str,
    requested_batch_id: Option<&str>,
) -> Result<Option<String>, MergeError> {
    if records.is_empty() {
        return Ok(None);
    }
    let mut existing_batch_id: Option<&str> = None;
    for record in records {
        let target_root = record.target_root.as_deref().ok_or_else(|| {
            MergeError::JournalMismatch(
                "legacy journal lacks target/plan binding; refusing to reuse".to_string(),
            )
        })?;
        let plan_digest = record.plan_digest.as_deref().ok_or_else(|| {
            MergeError::JournalMismatch(
                "legacy journal lacks target/plan binding; refusing to reuse".to_string(),
            )
        })?;
        if target_root != expected_target_root {
            return Err(MergeError::JournalMismatch(format!(
                "journal target root {target_root} does not match {expected_target_root}"
            )));
        }
        if plan_digest != expected_plan_digest {
            return Err(MergeError::JournalMismatch(format!(
                "journal plan digest {plan_digest} does not match {expected_plan_digest}"
            )));
        }
        let record_batch = record.batch_id.as_deref().ok_or_else(|| {
            MergeError::JournalMismatch(
                "legacy journal lacks batch binding; refusing to reuse".to_string(),
            )
        })?;
        if let Some(existing) = existing_batch_id {
            if existing != record_batch {
                return Err(MergeError::JournalMismatch(format!(
                    "journal batch id {record_batch} conflicts with {existing}"
                )));
            }
        } else {
            existing_batch_id = Some(record_batch);
        }
        if let Some(requested) = requested_batch_id {
            if requested != record_batch {
                return Err(MergeError::JournalMismatch(format!(
                    "requested batch id {requested} does not match journal batch id {record_batch}"
                )));
            }
        }
    }
    Ok(existing_batch_id.map(str::to_string))
}

/// Encode bytes as lowercase hex.
fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Digest and raw bytes of the file at `path`, or `(None, None)` when absent.
fn read_digest_and_bytes(
    path: &Path,
) -> Result<(Option<ContentRevision>, Option<Vec<u8>>), MergeError> {
    match std::fs::read(path) {
        Ok(bytes) => Ok((Some(ContentRevision::of_bytes(&bytes)), Some(bytes))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok((None, None)),
        Err(error) => Err(MergeError::Io(error)),
    }
}

/// Insert `suffix` before the extension of `path` (`a/b.txt` -> `a/b.right.txt`).
fn keep_both_name(path: &str, suffix: &str) -> String {
    match path.rfind('.') {
        Some(dot) if dot > path.rfind('/').unwrap_or(0) => {
            format!("{}.{}{}", &path[..dot], suffix, &path[dot..])
        }
        _ => format!("{path}.{suffix}"),
    }
}

/// Quarantine location for `target` under the target root: the full relative
/// path below `.quarantine/`, so nested targets never collide.
fn quarantine_relative(target: &str) -> String {
    format!(".quarantine/{target}")
}

/// Deterministic rename mapping for one side: for every base path absent from
/// the side, the alphabetically-first side-only path carrying the same content
/// revision. Each side-only path is consumed by at most one base path, so
/// mappings are one-to-one and reproducible.
fn rename_map(base: &TreeSnapshot, side: &TreeSnapshot) -> BTreeMap<String, String> {
    let mut used = BTreeSet::new();
    let mut map = BTreeMap::new();
    for (path, node) in base {
        if node.kind != NodeKind::File {
            continue;
        }
        let Some(revision) = &node.revision else {
            continue;
        };
        if side.contains_key(path) {
            continue;
        }
        let Some(candidate) = side
            .iter()
            .filter(|(candidate, candidate_node)| {
                candidate_node.kind == NodeKind::File
                    && !base.contains_key(candidate.as_str())
                    && !used.contains(candidate.as_str())
                    && candidate_node.revision.as_ref() == Some(revision)
            })
            .map(|(candidate, _)| candidate.as_str())
            .min()
            .map(str::to_string)
        else {
            continue;
        };
        used.insert(candidate.clone());
        map.insert(path.clone(), candidate);
    }
    map
}

/// Metadata keys whose values differ between two nodes of equal content.
fn metadata_diff(path: &str, left: &TreeNode, right: &TreeNode) -> Option<MetadataDifference> {
    if left.kind != NodeKind::File || right.kind != NodeKind::File {
        return None;
    }
    let fields: BTreeSet<String> = left
        .metadata
        .iter()
        .filter_map(|(key, left_value)| match right.metadata.get(key) {
            Some(right_value) if right_value == left_value => None,
            _ => Some(key.clone()),
        })
        .chain(
            left.metadata
                .keys()
                .filter(|key| !right.metadata.contains_key(*key))
                .cloned(),
        )
        .collect();
    if fields.is_empty() {
        None
    } else {
        Some(MetadataDifference {
            path: path.to_string(),
            fields: fields.into_iter().collect(),
        })
    }
}

// ---------------------------------------------------------------------------
// Conflict graph
// ---------------------------------------------------------------------------

/// Build the three-way conflict graph for `base`, `left` and `right`.
///
/// Unique files (added or modified by exactly one side) are preserved in
/// [`ConflictGraph::unique_preserved`] and never folded by filename. Conflicts
/// of the five classes above are reported with exact dual-side paths; nothing
/// is resolved here.
pub fn compute_three_way_conflict_graph(
    base: &TreeSnapshot,
    left: &TreeSnapshot,
    right: &TreeSnapshot,
) -> ConflictGraph {
    let left_renames = rename_map(base, left);
    let right_renames = rename_map(base, right);
    let mut conflicts = Vec::new();
    let mut unique = BTreeSet::new();
    let mut metadata = Vec::new();

    let mut paths: BTreeSet<&String> = BTreeSet::new();
    paths.extend(base.keys());
    paths.extend(left.keys());
    paths.extend(right.keys());

    for path in paths {
        let base_node = base.get(path.as_str());
        let left_node = left.get(path.as_str());
        let right_node = right.get(path.as_str());
        let base_rev = base_node.and_then(|node| node.revision.as_ref());
        let left_rev = left_node.and_then(|node| node.revision.as_ref());
        let right_rev = right_node.and_then(|node| node.revision.as_ref());

        // Type collision: a path that is a file on one side and a directory on
        // the other.
        if let (Some(left_node), Some(right_node)) = (left_node, right_node) {
            if left_node.kind != right_node.kind {
                conflicts.push(Conflict {
                    class: ConflictClass::TypeCollision,
                    path: path.to_string(),
                    left_path: Some(path.to_string()),
                    right_path: Some(path.to_string()),
                    description: format!(
                        "path is a {:?} on the left and {:?} on the right",
                        left_node.kind, right_node.kind
                    ),
                });
                continue;
            }
            if left_node.kind == NodeKind::Directory {
                continue; // Directories without content never conflict here.
            }
        }

        // Left-side rename: the base path was deleted on the left.
        if base_node.is_some() && left_node.is_none() {
            if let Some(moved_to) = left_renames.get(path.as_str()) {
                if let Some(right_target) = right_renames.get(path.as_str()) {
                    if right_target == moved_to {
                        unique.insert(path.to_string()); // Converged rename.
                        continue;
                    }
                    conflicts.push(Conflict {
                        class: ConflictClass::IdenticalContentDifferentPath,
                        path: path.to_string(),
                        left_path: Some(moved_to.clone()),
                        right_path: Some(right_target.clone()),
                        description:
                            "the same base content was moved to different paths on the two sides"
                                .to_string(),
                    });
                    continue;
                }
                let edited = right_node.is_some() && right_rev != base_rev;
                if edited {
                    conflicts.push(Conflict {
                        class: ConflictClass::RenameVsEdit,
                        path: path.to_string(),
                        left_path: Some(moved_to.clone()),
                        right_path: Some(path.to_string()),
                        description:
                            "the left side renamed the file while the right side edited it in place"
                                .to_string(),
                    });
                } else {
                    unique.insert(path.to_string()); // Clean rename.
                }
                continue;
            }
        }

        // Right-side rename: the base path was deleted on the right.
        if base_node.is_some() && right_node.is_none() {
            if let Some(moved_to) = right_renames.get(path.as_str()) {
                let edited = left_node.is_some() && left_rev != base_rev;
                if edited {
                    conflicts.push(Conflict {
                        class: ConflictClass::RenameVsEdit,
                        path: path.to_string(),
                        left_path: Some(path.to_string()),
                        right_path: Some(moved_to.clone()),
                        description:
                            "the right side renamed the file while the left side edited it in place"
                                .to_string(),
                    });
                } else {
                    unique.insert(path.to_string()); // Clean rename.
                }
                continue;
            }
        }

        // Both sides carry the path.
        if let (Some(l), Some(r)) = (left_node, right_node) {
            if left_rev == right_rev {
                let has_metadata_diff = if let Some(difference) = metadata_diff(path, l, r) {
                    metadata.push(difference);
                    true
                } else {
                    false
                };
                if left_rev != base_rev || has_metadata_diff {
                    unique.insert(path.to_string()); // Converged rewrite or metadata-only difference.
                }
                continue;
            }
            if left_rev == base_rev {
                unique.insert(path.to_string()); // Fast-forward to the right side.
                continue;
            }
            if right_rev == base_rev {
                unique.insert(path.to_string()); // Fast-forward to the left side.
                continue;
            }
            conflicts.push(Conflict {
                class: ConflictClass::SameRegionRewrite,
                path: path.to_string(),
                left_path: Some(path.to_string()),
                right_path: Some(path.to_string()),
                description: "both sides rewrote the same path with different content".to_string(),
            });
            continue;
        }

        // Deleted on one side, carried (and modified) by the other.
        if base_node.is_some() && left_node.is_some() && right_node.is_none() {
            if left_rev == base_rev {
                continue; // Confirmed deletion.
            }
            conflicts.push(Conflict {
                class: ConflictClass::DeleteVsModify,
                path: path.to_string(),
                left_path: Some(path.to_string()),
                right_path: None,
                description: "the right side deleted the file while the left side modified it"
                    .to_string(),
            });
            continue;
        }
        if base_node.is_some() && right_node.is_some() && left_node.is_none() {
            if right_rev == base_rev {
                continue; // Confirmed deletion.
            }
            conflicts.push(Conflict {
                class: ConflictClass::DeleteVsModify,
                path: path.to_string(),
                left_path: None,
                right_path: Some(path.to_string()),
                description: "the left side deleted the file while the right side modified it"
                    .to_string(),
            });
            continue;
        }

        // Deleted on both sides (present in base only).
        if base_node.is_some() && left_node.is_none() && right_node.is_none() {
            continue;
        }

        // Added by one or both sides (path absent from base).
        match (left_rev, right_rev) {
            (Some(left_rev), Some(right_rev)) => {
                if left_rev == right_rev {
                    unique.insert(path.to_string());
                } else {
                    conflicts.push(Conflict {
                        class: ConflictClass::SameRegionRewrite,
                        path: path.to_string(),
                        left_path: Some(path.to_string()),
                        right_path: Some(path.to_string()),
                        description: "both sides added different content at the same new path"
                            .to_string(),
                    });
                }
            }
            _ => {
                unique.insert(path.to_string());
            }
        }
    }

    conflicts.sort_by(|a, b| a.path.cmp(&b.path));
    ConflictGraph {
        conflicts,
        unique_preserved: unique.into_iter().collect(),
        metadata_differences: metadata,
    }
}

// ---------------------------------------------------------------------------
// Merge plan
// ---------------------------------------------------------------------------

/// Whether `path` is a rename destination whose materialization is owned by
/// the base-path plan branch: either a clean rename or a `RenameVsEdit`
/// conflict resolution. Such destinations must not also be emitted as orphan
/// one-sided additions in the no-conflict branch.
fn rename_destination_owned_by_base(
    path: &str,
    left_renames: &BTreeMap<String, String>,
    right_renames: &BTreeMap<String, String>,
    graph: &ConflictGraph,
) -> bool {
    left_renames
        .iter()
        .chain(right_renames.iter())
        .any(|(base_path, destination)| {
            destination == path
                && match graph
                    .conflicts
                    .iter()
                    .find(|conflict| &conflict.path == base_path)
                {
                    None => true,
                    Some(conflict) => conflict.class == ConflictClass::RenameVsEdit,
                }
        })
}

/// Append a quarantine step for a renamed destination that is not part of the
/// chosen resolution, using the renaming side's node revision as the digest the
/// target root must match before quarantine. Destinations absent from the
/// target root commit as no-ops in [`execute_merge_plan`].
fn push_rename_destination_quarantine(
    quarantines: &mut Vec<MergeStep>,
    side_tree: &TreeSnapshot,
    source: Option<&str>,
    base_path: &str,
) {
    let Some(source) = source else {
        return;
    };
    if source == base_path {
        return;
    }
    if let Some(revision) = side_tree.get(source).and_then(|node| node.revision.clone()) {
        quarantines.push(quarantine_step(source, Some(revision)));
    }
}

/// Build the ordered merge plan for the three trees under the given
/// resolutions. Unresolved conflicts contribute **no** steps.
///
/// Writes are emitted first (sorted by target), then quarantine steps, so
/// content renamed into place lands before the old base path is quarantined.
/// Directory nodes are never written as files: for a file-vs-directory
/// [`ConflictClass::TypeCollision`], only a resolution selecting the file
/// variant emits a write step.
pub fn build_merge_plan(
    base: &TreeSnapshot,
    left: &TreeSnapshot,
    right: &TreeSnapshot,
    graph: &ConflictGraph,
    resolutions: &BTreeMap<String, Resolution>,
) -> MergePlan {
    let left_renames = rename_map(base, left);
    let right_renames = rename_map(base, right);
    let mut writes: Vec<MergeStep> = Vec::new();
    let mut quarantines: Vec<MergeStep> = Vec::new();

    let mut paths: BTreeSet<&String> = BTreeSet::new();
    paths.extend(base.keys());
    paths.extend(left.keys());
    paths.extend(right.keys());

    for path in paths {
        let path = path.as_str();
        let base_node = base.get(path);
        let left_node = left.get(path);
        let right_node = right.get(path);
        let base_rev = base_node.and_then(|node| node.revision.as_ref());
        let left_rev = left_node.and_then(|node| node.revision.as_ref());
        let right_rev = right_node.and_then(|node| node.revision.as_ref());

        let conflict = graph
            .conflicts
            .iter()
            .find(|conflict| conflict.path == path);
        let resolution = conflict.and_then(|_conflict| resolutions.get(path));
        let is_type_collision =
            conflict.is_some_and(|conflict| conflict.class == ConflictClass::TypeCollision);

        // Type collisions are resolved explicitly below. Every other path that
        // involves a directory node is never materialized or written as a
        // file.
        if !is_type_collision
            && (left_node.is_some_and(|node| node.kind != NodeKind::File)
                || right_node.is_some_and(|node| node.kind != NodeKind::File))
        {
            continue;
        }

        // Clean rename: apply at the new path, quarantine the old base path
        // (only when this base path is not already part of a conflict). The
        // renamed file lives at `moved_to` inside the renaming side's tree and
        // the destination is absent from base, so `expected_target` is `None`.
        if conflict.is_none() && base_node.is_some() && left_node.is_none() {
            if let Some(moved_to) = left_renames.get(path) {
                push_write(&mut writes, moved_to, None, Side::Left, left, moved_to);
                quarantines.push(quarantine_step(path, base_rev.cloned()));
                continue;
            }
        }
        if conflict.is_none() && base_node.is_some() && right_node.is_none() {
            if let Some(moved_to) = right_renames.get(path) {
                push_write(&mut writes, moved_to, None, Side::Right, right, moved_to);
                quarantines.push(quarantine_step(path, base_rev.cloned()));
                continue;
            }
        }

        match conflict.map(|conflict| conflict.class) {
            Some(ConflictClass::SameRegionRewrite) => match resolution {
                Some(Resolution::TakeLeft) => {
                    push_write(&mut writes, path, base_rev.cloned(), Side::Left, left, path);
                }
                Some(Resolution::TakeRight) => {
                    push_write(
                        &mut writes,
                        path,
                        base_rev.cloned(),
                        Side::Right,
                        right,
                        path,
                    );
                }
                Some(Resolution::KeepBoth) => {
                    push_write(&mut writes, path, base_rev.cloned(), Side::Left, left, path);
                    let target = keep_both_name(path, "right");
                    push_write(&mut writes, &target, None, Side::Right, right, path);
                }
                None => {} // Unresolved: never silently resolved.
            },
            Some(ConflictClass::DeleteVsModify) => {
                // The modified side must be resolved explicitly; the deleted
                // side has no second copy to keep. Taking a deleted side is a
                // real decision: quarantine the base path to accept deletion.
                let modified_on_left = left_node.is_some();
                match resolution {
                    Some(Resolution::TakeLeft) if modified_on_left => {
                        push_write(&mut writes, path, base_rev.cloned(), Side::Left, left, path);
                    }
                    Some(Resolution::TakeRight) if !modified_on_left => {
                        push_write(
                            &mut writes,
                            path,
                            base_rev.cloned(),
                            Side::Right,
                            right,
                            path,
                        );
                    }
                    Some(Resolution::TakeLeft) => {
                        // Left deleted the file: accept the deletion.
                        quarantines.push(quarantine_step(path, base_rev.cloned()));
                    }
                    Some(Resolution::TakeRight) => {
                        // Right deleted the file: accept the deletion.
                        quarantines.push(quarantine_step(path, base_rev.cloned()));
                    }
                    Some(Resolution::KeepBoth) => {
                        if modified_on_left {
                            // The left variant keeps the original path; the
                            // right side deleted the file and has no copy.
                            push_write(
                                &mut writes,
                                path,
                                base_rev.cloned(),
                                Side::Left,
                                left,
                                path,
                            );
                        } else {
                            // Left deleted the original path while the right
                            // variant is preserved under the `.right` suffix.
                            let target = keep_both_name(path, "right");
                            push_write(&mut writes, &target, None, Side::Right, right, path);
                            quarantines.push(quarantine_step(path, base_rev.cloned()));
                        }
                    }
                    None => {}
                }
            }
            Some(ConflictClass::RenameVsEdit) => {
                // `left_path` is where the left side's version actually lives
                // in `left`; `right_path` is where the right side's version
                // lives in `right`. One side renamed (its path differs from
                // `path`), the other edited `path` in place.
                let left_source = conflict.and_then(|conflict| conflict.left_path.clone());
                let right_source = conflict.and_then(|conflict| conflict.right_path.clone());
                match resolution {
                    Some(Resolution::TakeLeft) => {
                        if let Some(source) = left_source.as_deref() {
                            let expected = if source == path {
                                base_rev.cloned()
                            } else {
                                None
                            };
                            push_write(&mut writes, source, expected, Side::Left, left, source);
                            if source != path {
                                // Left renamed away: the edited base path is
                                // superseded and quarantined.
                                quarantines.push(quarantine_step(path, base_rev.cloned()));
                            }
                        }
                        // If the left side edited in place, the right side's
                        // rename destination is not part of the result; move
                        // it aside only if the target root already carries it.
                        push_rename_destination_quarantine(
                            &mut quarantines,
                            right,
                            right_source.as_deref(),
                            path,
                        );
                    }
                    Some(Resolution::TakeRight) => {
                        if let Some(source) = right_source.as_deref() {
                            let expected = if source == path {
                                base_rev.cloned()
                            } else {
                                None
                            };
                            push_write(&mut writes, source, expected, Side::Right, right, source);
                            if source != path {
                                // Right renamed away: accept the move and
                                // quarantine the edited base path.
                                quarantines.push(quarantine_step(path, base_rev.cloned()));
                            }
                        }
                        // Symmetric handling for the left side's rename
                        // destination when the right side edited in place.
                        push_rename_destination_quarantine(
                            &mut quarantines,
                            left,
                            left_source.as_deref(),
                            path,
                        );
                    }
                    Some(Resolution::KeepBoth) => {
                        // Preserve both real variants at their actual paths:
                        // the in-place edit stays at `path` and the renamed
                        // file lands at its rename destination.
                        if let Some(source) = left_source.as_deref() {
                            let expected = if source == path {
                                base_rev.cloned()
                            } else {
                                None
                            };
                            push_write(&mut writes, source, expected, Side::Left, left, source);
                        }
                        if let Some(source) = right_source.as_deref() {
                            let expected = if source == path {
                                base_rev.cloned()
                            } else {
                                None
                            };
                            push_write(&mut writes, source, expected, Side::Right, right, source);
                        }
                    }
                    None => {}
                }
            }
            Some(ConflictClass::IdenticalContentDifferentPath) => {
                let left_target = conflict.expect("matched above").left_path.clone();
                let right_target = conflict.expect("matched above").right_path.clone();
                match resolution {
                    Some(Resolution::TakeLeft) => {
                        if let Some(source) = left_target {
                            push_write(
                                &mut writes,
                                path,
                                base_rev.cloned(),
                                Side::Left,
                                left,
                                &source,
                            );
                        }
                        quarantines.push(quarantine_step(path, base_rev.cloned()));
                    }
                    Some(Resolution::TakeRight) => {
                        if let Some(source) = right_target {
                            push_write(
                                &mut writes,
                                path,
                                base_rev.cloned(),
                                Side::Right,
                                right,
                                &source,
                            );
                        }
                        quarantines.push(quarantine_step(path, base_rev.cloned()));
                    }
                    Some(Resolution::KeepBoth) => {
                        if let Some(source) = left_target {
                            push_write(&mut writes, &source, None, Side::Left, left, &source);
                        }
                        if let Some(source) = right_target {
                            push_write(&mut writes, &source, None, Side::Right, right, &source);
                        }
                        quarantines.push(quarantine_step(path, base_rev.cloned()));
                    }
                    None => {}
                }
            }
            Some(ConflictClass::TypeCollision) => {
                // A type collision is a file on one side and a directory on
                // the other. The executor materializes only regular files, so
                // a resolution that selects the file variant writes it at
                // `path`; selecting the directory variant (or leaving the
                // conflict unresolved) emits no step rather than writing a
                // file over a directory node.
                let selected: Option<(Side, &TreeSnapshot)> = match resolution {
                    None => None,
                    Some(Resolution::TakeLeft) => left_node
                        .filter(|node| node.kind == NodeKind::File)
                        .map(|_| (Side::Left, left)),
                    Some(Resolution::TakeRight) => right_node
                        .filter(|node| node.kind == NodeKind::File)
                        .map(|_| (Side::Right, right)),
                    Some(Resolution::KeepBoth) => {
                        if left_node.is_some_and(|node| node.kind == NodeKind::File) {
                            Some((Side::Left, left))
                        } else if right_node.is_some_and(|node| node.kind == NodeKind::File) {
                            Some((Side::Right, right))
                        } else {
                            None
                        }
                    }
                };
                if let Some((side, source_tree)) = selected {
                    push_write(
                        &mut writes,
                        path,
                        base_rev.cloned(),
                        side,
                        source_tree,
                        path,
                    );
                }
            }
            None => {
                // No conflict: clean merge outcomes.
                if left_node.is_some() && right_node.is_some() {
                    if left_rev == right_rev && left_rev != base_rev {
                        // Converged rewrite: either side carries the same content.
                        push_write(&mut writes, path, base_rev.cloned(), Side::Left, left, path);
                    } else if left_rev != base_rev && right_rev == base_rev {
                        // Fast-forward to the left side.
                        push_write(&mut writes, path, base_rev.cloned(), Side::Left, left, path);
                    } else if right_rev != base_rev && left_rev == base_rev {
                        // Fast-forward to the right side.
                        push_write(
                            &mut writes,
                            path,
                            base_rev.cloned(),
                            Side::Right,
                            right,
                            path,
                        );
                    }
                    continue;
                }
                if base_node.is_some() && left_node.is_none() && right_node.is_none() {
                    quarantines.push(quarantine_step(path, base_rev.cloned()));
                    continue;
                }
                if base_node.is_some() && left_node.is_some() && right_node.is_none() {
                    if left_rev == base_rev {
                        quarantines.push(quarantine_step(path, base_rev.cloned()));
                    } else {
                        push_write(&mut writes, path, base_rev.cloned(), Side::Left, left, path);
                    }
                    continue;
                }
                if base_node.is_some() && right_node.is_some() && left_node.is_none() {
                    if right_rev == base_rev {
                        quarantines.push(quarantine_step(path, base_rev.cloned()));
                    } else {
                        push_write(
                            &mut writes,
                            path,
                            base_rev.cloned(),
                            Side::Right,
                            right,
                            path,
                        );
                    }
                    continue;
                }
                // Added by one side only (or a directory on one side): the
                // file is unique to one tree and lands at its own path.
                // Rename destinations owned by the base-path branch are
                // skipped so they are never written twice or behind an
                // unresolved conflict's back.
                if let Some((side, source)) = match (left_node, right_node) {
                    (Some(_), _) => Some((Side::Left, left)),
                    (_, Some(_)) => Some((Side::Right, right)),
                    _ => None,
                } {
                    if !rename_destination_owned_by_base(path, &left_renames, &right_renames, graph)
                    {
                        push_write(&mut writes, path, base_rev.cloned(), side, source, path);
                    }
                }
            }
        }
    }

    writes.sort_by(|a, b| a.target.cmp(&b.target));
    quarantines.sort_by(|a, b| a.target.cmp(&b.target));
    let mut unresolved_conflicts: Vec<String> = graph
        .conflicts
        .iter()
        .filter(|conflict| !resolutions.contains_key(&conflict.path))
        .map(|conflict| conflict.path.to_string())
        .collect();
    unresolved_conflicts.sort();
    unresolved_conflicts.dedup();
    // Writes are emitted before quarantines so content renamed into place
    // lands before the old base path is quarantined, even when the targets
    // sort in the other order.
    writes.extend(quarantines);
    MergePlan {
        steps: writes,
        unresolved_conflicts,
    }
}

/// Append one write step: source `source` inside tree `side` becomes the new
/// content at `target` (relative to the target root).
fn push_write(
    writes: &mut Vec<MergeStep>,
    target: &str,
    expected_target: Option<ContentRevision>,
    side: Side,
    source_tree: &TreeSnapshot,
    source: &str,
) {
    let digest = source_tree
        .get(source)
        .and_then(|node| node.revision.clone())
        .expect("write step references an existing file node");
    writes.push(MergeStep {
        target: target.to_string(),
        action: MergeAction::Write {
            source: source.to_string(),
            side,
        },
        expected_target,
        new_digest: Some(digest),
    });
}

/// Append one quarantine step for a confirmed-surplus base path. The digest
/// is mandatory: a quarantine step without an expected digest would move an
/// unverified file, so the plan builder never emits one.
fn quarantine_step(target: &str, expected_digest: Option<ContentRevision>) -> MergeStep {
    let expected_digest = expected_digest.expect("quarantine steps always carry the base digest");
    MergeStep {
        target: target.to_string(),
        action: MergeAction::Quarantine {
            expected_digest: expected_digest.clone(),
        },
        expected_target: Some(expected_digest),
        new_digest: None,
    }
}

// ---------------------------------------------------------------------------
// Execution
// ---------------------------------------------------------------------------

/// Execute `plan` into `target_root`, reading source content from `sources`
/// and journaling under `journal_path`.
///
/// Guarantees:
/// * every step verifies the current target digest (or absence) against
///   `expected_target` **before** touching anything; a mismatch preserves the
///   target as an [`ExternalPreservation`] instead of overwriting it;
/// * each item commits at most once: a target with a live journal record is
///   skipped as [`MergeReceipt::already_committed`];
/// * an interrupted run (`stop_after = Some(n)`, `n` > 0) commits at most `n`
///   items and returns [`MergeReceipt::interrupted`] = `true`; a later call
///   resumes the remaining items;
/// * every plan item is accounted for in the receipt.
pub fn execute_merge_plan(
    plan: &MergePlan,
    sources: &MergeSourceRoots,
    target_root: &Path,
    journal_path: &Path,
    stop_after: Option<usize>,
) -> Result<MergeReceipt, MergeError> {
    execute_merge_plan_with_batch(plan, sources, target_root, journal_path, stop_after, None)
}

/// Execute `plan` into `target_root` under an explicit `batch_id`.
///
/// The journal is validated against the normalized `target_root` and the plan
/// digest before any target directory is created or file is touched. When
/// `batch_id` is `Some`, it must match the batch already bound in the journal,
/// if any; passing `None` reuses the journal batch or generates a new one.
pub fn execute_merge_plan_with_batch(
    plan: &MergePlan,
    sources: &MergeSourceRoots,
    target_root: &Path,
    journal_path: &Path,
    stop_after: Option<usize>,
    batch_id: Option<&str>,
) -> Result<MergeReceipt, MergeError> {
    let existing_records = read_journal(journal_path)?;
    let norm_target = normalize_target_root(target_root);
    let plan_digest = compute_plan_digest_from_plan(plan);
    let existing_batch =
        validate_journal_binding(&existing_records, &norm_target, &plan_digest, batch_id)?;
    let active_batch_id = existing_batch
        .or_else(|| batch_id.map(str::to_string))
        .unwrap_or_else(generate_batch_id);

    std::fs::create_dir_all(target_root)?;
    let committed = committed_map_from_records(&existing_records);
    let mut receipt = MergeReceipt {
        plan_items: plan.steps.len(),
        committed: Vec::new(),
        already_committed: Vec::new(),
        external_preserved: Vec::new(),
        externally_modified: Vec::new(),
        missing_or_moved: Vec::new(),
        unresolved_conflicts: plan.unresolved_conflicts.clone(),
        interrupted: false,
        batch_id: Some(active_batch_id.clone()),
        plan_digest: Some(plan_digest.clone()),
    };

    let mut executed = 0usize;
    for step in &plan.steps {
        if stop_after.is_some_and(|limit| executed >= limit) {
            receipt.interrupted = true;
            break;
        }
        let target_path = target_root.join(&step.target);
        let (observed, prev_bytes) = read_digest_and_bytes(&target_path)?;

        if let Some(record) = committed.get(&step.target) {
            match record.action.as_str() {
                "write" => match (&observed, &record.committed_digest) {
                    (Some(obs), Some(exp)) if obs == exp => {
                        receipt.already_committed.push(step.target.clone());
                    }
                    (Some(_), _) => {
                        receipt.externally_modified.push(step.target.clone());
                    }
                    (None, _) => {
                        receipt.missing_or_moved.push(step.target.clone());
                    }
                },
                "quarantine" => {
                    if observed.is_some() {
                        receipt.externally_modified.push(step.target.clone());
                    } else {
                        let quarantine_observed = match record.quarantine_path.as_deref() {
                            Some(relative) => read_digest_and_bytes(&target_root.join(relative))?.0,
                            None => None,
                        };
                        if quarantine_observed.is_some()
                            && quarantine_observed == record.committed_digest
                        {
                            receipt.already_committed.push(step.target.clone());
                        } else if quarantine_observed.is_some() {
                            receipt.externally_modified.push(step.target.clone());
                        } else {
                            receipt.missing_or_moved.push(step.target.clone());
                        }
                    }
                }
                _ => {
                    receipt.already_committed.push(step.target.clone());
                }
            }
            continue;
        }

        // External-modification guard: the target must still match the digest
        // the plan expects (or be absent). Anything else is preserved.
        match (&step.expected_target, &observed) {
            (Some(expected), Some(observed)) if expected == observed => {}
            (None, None) => {}
            (_, Some(observed)) => {
                receipt.external_preserved.push(ExternalPreservation {
                    target: step.target.clone(),
                    expected: step.expected_target.clone(),
                    observed: observed.clone(),
                    quarantined: false,
                });
                continue;
            }
            _ => {}
        }

        match &step.action {
            MergeAction::Write { source, side } => {
                let source_root = match side {
                    Side::Left => &sources.left,
                    Side::Right => &sources.right,
                };
                let source_path = source_root.join(source);
                let bytes = std::fs::read(&source_path).map_err(|error| {
                    if error.kind() == std::io::ErrorKind::NotFound {
                        MergeError::SourceMissing(source_path.display().to_string())
                    } else {
                        MergeError::Io(error)
                    }
                })?;
                let digest = ContentRevision::of_bytes(&bytes);
                if step.new_digest.as_ref() != Some(&digest) {
                    return Err(MergeError::DigestMismatch {
                        target: step.target.clone(),
                        expected: step.new_digest.clone().expect("write steps carry a digest"),
                        observed: digest,
                    });
                }
                if let Some(parent) = target_path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(&target_path, &bytes)?;
                append_journal(
                    journal_path,
                    &JournalRecord {
                        target: step.target.clone(),
                        action: "write".to_string(),
                        previous_hex: prev_bytes.as_deref().map(to_hex),
                        committed_digest: Some(digest),
                        quarantine_path: None,
                        undone: false,
                        batch_id: Some(active_batch_id.clone()),
                        target_root: Some(norm_target.clone()),
                        plan_digest: Some(plan_digest.clone()),
                    },
                )?;
            }
            MergeAction::Quarantine { expected_digest } => {
                if observed.as_ref() == Some(expected_digest) {
                    let quarantine_path = target_root.join(quarantine_relative(&step.target));
                    if let Some(parent) = quarantine_path.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    std::fs::rename(&target_path, &quarantine_path)?;
                    append_journal(
                        journal_path,
                        &JournalRecord {
                            target: step.target.clone(),
                            action: "quarantine".to_string(),
                            previous_hex: prev_bytes.as_deref().map(to_hex),
                            committed_digest: Some(expected_digest.clone()),
                            quarantine_path: Some(quarantine_relative(&step.target)),
                            undone: false,
                            batch_id: Some(active_batch_id.clone()),
                            target_root: Some(norm_target.clone()),
                            plan_digest: Some(plan_digest.clone()),
                        },
                    )?;
                }
                // Absent targets commit as no-ops: nothing to quarantine.
            }
        }
        receipt.committed.push(step.target.clone());
        executed += 1;
    }
    Ok(receipt)
}

/// Undo every committed item of `plan` in strict reverse journal commit order.
///
/// Delegates to [`undo_merge_plan_detailed`] and discards the detailed receipt.
pub fn undo_merge_plan(
    plan: &MergePlan,
    target_root: &Path,
    journal_path: &Path,
) -> Result<(), MergeError> {
    undo_merge_plan_detailed(plan, target_root, journal_path)?;
    Ok(())
}

/// Undo every committed item and return the paths that were actually undone.
pub fn undo_merge_plan_with_paths(
    plan: &MergePlan,
    target_root: &Path,
    journal_path: &Path,
) -> Result<Vec<String>, MergeError> {
    Ok(undo_merge_plan_detailed(plan, target_root, journal_path)?.undone_paths)
}

/// Undo every committed item and return the detailed undo receipt.
pub fn undo_merge_plan_detailed(
    plan: &MergePlan,
    target_root: &Path,
    journal_path: &Path,
) -> Result<UndoMergeReceipt, MergeError> {
    undo_merge_plan_with_batch(plan, target_root, journal_path, None)
}

/// Undo every committed item of `plan` in strict reverse journal commit order
/// under the given `batch_id`.
///
/// Write steps restore the previous target bytes recorded in the journal only
/// when the on-disk content still matches `committed_digest`; hand-edited
/// targets are preserved untouched and reported in
/// [`UndoMergeReceipt::skipped_modified_paths`]. Quarantine steps move the item
/// back from `.quarantine/` only when the target path is unoccupied and the
/// quarantined content is unmodified; user files at the target path are
/// preserved and reported in [`UndoMergeReceipt::skipped_occupied_paths`]. Each
/// undone item gets an `undo` journal record so re-execution can re-merge it.
pub fn undo_merge_plan_with_batch(
    plan: &MergePlan,
    target_root: &Path,
    journal_path: &Path,
    batch_id: Option<&str>,
) -> Result<UndoMergeReceipt, MergeError> {
    let existing_records = read_journal(journal_path)?;
    if existing_records.is_empty() {
        return Err(MergeError::SourceMissing(
            "no undoable journal entries".to_string(),
        ));
    }
    let norm_target = normalize_target_root(target_root);
    let plan_digest = compute_plan_digest_from_plan(plan);
    let existing_batch =
        validate_journal_binding(&existing_records, &norm_target, &plan_digest, batch_id)?;
    let active_batch_id = existing_batch
        .or_else(|| batch_id.map(str::to_string))
        .unwrap_or_else(generate_batch_id);

    // Reconstruct live records in actual journal commit order.
    let mut live_order: Vec<String> = Vec::new();
    let mut live_map: BTreeMap<String, JournalRecord> = BTreeMap::new();
    for record in existing_records {
        if record.action == "undo" || record.undone {
            live_map.remove(&record.target);
            live_order.retain(|target| target != &record.target);
        } else {
            live_order.retain(|target| target != &record.target);
            live_order.push(record.target.clone());
            live_map.insert(record.target.clone(), record);
        }
    }
    if live_order.is_empty() {
        return Err(MergeError::SourceMissing(
            "no undoable journal entries".to_string(),
        ));
    }

    let mut receipt = UndoMergeReceipt::default();
    for target in live_order.into_iter().rev() {
        let Some(record) = live_map.get(&target) else {
            continue;
        };
        let target_path = target_root.join(&record.target);
        match record.action.as_str() {
            "write" => {
                let (observed, _) = read_digest_and_bytes(&target_path)?;
                if observed.is_none() {
                    receipt.skipped_missing_paths.push(record.target.clone());
                    continue;
                }
                if observed.as_ref() != record.committed_digest.as_ref() {
                    // User hand-edited the committed file: preserve it untouched.
                    receipt.skipped_modified_paths.push(record.target.clone());
                    continue;
                }
                match &record.previous_hex {
                    Some(previous_hex) => {
                        let prev_bytes = from_hex(previous_hex)?;
                        atomic_restore_with_bak(&target_path, &prev_bytes)?;
                    }
                    None => {
                        if target_path.exists() {
                            std::fs::remove_file(&target_path)?;
                        }
                    }
                }
                append_journal(
                    journal_path,
                    &JournalRecord {
                        target: record.target.clone(),
                        action: "undo".to_string(),
                        previous_hex: None,
                        committed_digest: None,
                        quarantine_path: None,
                        undone: true,
                        batch_id: Some(active_batch_id.clone()),
                        target_root: Some(norm_target.clone()),
                        plan_digest: Some(plan_digest.clone()),
                    },
                )?;
                receipt.undone_paths.push(record.target.clone());
            }
            "quarantine" => {
                if std::fs::symlink_metadata(&target_path).is_ok() {
                    // A user file now occupies the target path: preserve it.
                    receipt.skipped_occupied_paths.push(record.target.clone());
                    continue;
                }
                let Some(qrel) = &record.quarantine_path else {
                    receipt.skipped_missing_paths.push(record.target.clone());
                    continue;
                };
                let from = target_root.join(qrel);
                let (q_obs, _) = read_digest_and_bytes(&from)?;
                if q_obs.is_none() {
                    receipt.skipped_missing_paths.push(record.target.clone());
                    continue;
                }
                if record.committed_digest.is_some()
                    && q_obs.as_ref() != record.committed_digest.as_ref()
                {
                    receipt.skipped_modified_paths.push(record.target.clone());
                    continue;
                }
                if let Some(parent) = target_path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::rename(&from, &target_path)?;
                append_journal(
                    journal_path,
                    &JournalRecord {
                        target: record.target.clone(),
                        action: "undo".to_string(),
                        previous_hex: None,
                        committed_digest: None,
                        quarantine_path: None,
                        undone: true,
                        batch_id: Some(active_batch_id.clone()),
                        target_root: Some(norm_target.clone()),
                        plan_digest: Some(plan_digest.clone()),
                    },
                )?;
                receipt.undone_paths.push(record.target.clone());
            }
            _ => continue,
        }
    }
    receipt.completed = receipt.skipped_modified_paths.is_empty()
        && receipt.skipped_missing_paths.is_empty()
        && receipt.skipped_occupied_paths.is_empty()
        && !receipt.undone_paths.is_empty();
    Ok(receipt)
}

/// Decode lowercase hex bytes; `Err` on odd length or invalid digits.
fn from_hex(hex: &str) -> Result<Vec<u8>, MergeError> {
    if !hex.len().is_multiple_of(2) {
        return Err(MergeError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "hex string has odd length",
        )));
    }
    (0..hex.len() / 2)
        .map(|index| {
            u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).map_err(|error| {
                MergeError::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, error))
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn file(bytes: &[u8]) -> TreeNode {
        TreeNode::file(ContentRevision::of_bytes(bytes), BTreeMap::new())
    }

    fn snapshot(entries: &[(&str, &[u8])]) -> TreeSnapshot {
        entries
            .iter()
            .map(|&(path, bytes)| (path.to_string(), file(bytes)))
            .collect()
    }

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let unique = format!(
                "diff-sdk-ttm-unit-{label}-{}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .expect("clock")
                    .as_nanos(),
                TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
            );
            let path = std::env::temp_dir().join(unique);
            std::fs::create_dir_all(&path).expect("create temp root");
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn seed_file(root: &Path, relative: &str, bytes: &[u8]) {
        let path = root.join(relative);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("create parent");
        }
        std::fs::write(path, bytes).expect("seed file");
    }

    fn read_file(root: &Path, relative: &str) -> Vec<u8> {
        std::fs::read(root.join(relative)).expect("read file")
    }

    /// Execute `plan` against fresh left/right/target roots seeded with the
    /// provided files, returning the temp directory (kept alive by caller).
    fn execute_against(
        plan: &MergePlan,
        left_files: &[(&str, &[u8])],
        right_files: &[(&str, &[u8])],
        target_files: &[(&str, &[u8])],
        label: &str,
    ) -> (TempDir, PathBuf) {
        let temp = TempDir::new(label);
        let left_root = temp.path().join("left");
        let right_root = temp.path().join("right");
        let target_root = temp.path().join("target");
        std::fs::create_dir_all(&left_root).expect("left root");
        std::fs::create_dir_all(&right_root).expect("right root");
        std::fs::create_dir_all(&target_root).expect("target root");
        for &(path, bytes) in left_files {
            seed_file(&left_root, path, bytes);
        }
        for &(path, bytes) in right_files {
            seed_file(&right_root, path, bytes);
        }
        for &(path, bytes) in target_files {
            seed_file(&target_root, path, bytes);
        }
        let sources = MergeSourceRoots {
            left: left_root,
            right: right_root,
        };
        let journal = temp.path().join("journal.jsonl");
        let receipt = execute_merge_plan(plan, &sources, &target_root, &journal, None)
            .expect("execute merge plan");
        assert!(receipt.reconciled(), "receipt must reconcile: {receipt:?}");
        (temp, target_root)
    }

    #[test]
    fn clean_rename_writes_new_path_and_quarantines_old_path() {
        let body = b"renamed body\n";
        let base = snapshot(&[("old.txt", body)]);
        let left = snapshot(&[("sub/new.txt", body)]);
        let right = snapshot(&[("old.txt", body)]);
        let graph = compute_three_way_conflict_graph(&base, &left, &right);
        assert!(
            graph.conflicts.is_empty(),
            "clean rename must not conflict: {graph:?}"
        );
        let plan = build_merge_plan(&base, &left, &right, &graph, &BTreeMap::new());
        let writes: Vec<&MergeStep> = plan
            .steps
            .iter()
            .filter(|step| matches!(&step.action, MergeAction::Write { .. }))
            .collect();
        assert_eq!(
            writes.len(),
            1,
            "clean rename emits one write: {:?}",
            plan.steps
        );
        assert_eq!(writes[0].target, "sub/new.txt");
        match &writes[0].action {
            MergeAction::Write { source, side } => {
                assert_eq!(source, "sub/new.txt");
                assert_eq!(*side, Side::Left);
            }
            other => panic!("unexpected action {other:?}"),
        }

        let (temp, target_root) = execute_against(
            &plan,
            &[("sub/new.txt", body)],
            &[("old.txt", body)],
            &[("old.txt", body)],
            "clean-rename",
        );
        assert_eq!(read_file(&target_root, "sub/new.txt"), body);
        assert!(
            !target_root.join("old.txt").exists(),
            "old path quarantined"
        );
        assert_eq!(read_file(&target_root, ".quarantine/old.txt"), body);

        let journal = temp.path().join("journal.jsonl");
        undo_merge_plan(&plan, &target_root, &journal).expect("undo clean rename");
        assert_eq!(read_file(&target_root, "old.txt"), body);
        assert!(!target_root.join("sub/new.txt").exists());
    }

    #[test]
    fn rename_vs_edit_left_renamed_resolutions_execute_cleanly() {
        let base_bytes = b"moved\n";
        let left_bytes = b"moved\n";
        let right_bytes = b"moved-edited\n";
        for resolution in [
            Resolution::TakeLeft,
            Resolution::TakeRight,
            Resolution::KeepBoth,
        ] {
            let base = snapshot(&[("moved.txt", base_bytes)]);
            let left = snapshot(&[("moved-left.txt", left_bytes)]);
            let right = snapshot(&[("moved.txt", right_bytes)]);
            let graph = compute_three_way_conflict_graph(&base, &left, &right);
            let conflict = graph
                .conflicts
                .iter()
                .find(|conflict| conflict.class == ConflictClass::RenameVsEdit)
                .expect("RenameVsEdit conflict");
            assert_eq!(conflict.path, "moved.txt");
            assert_eq!(conflict.left_path.as_deref(), Some("moved-left.txt"));
            assert_eq!(conflict.right_path.as_deref(), Some("moved.txt"));

            let mut resolutions = BTreeMap::new();
            resolutions.insert("moved.txt".to_string(), resolution);
            let plan = build_merge_plan(&base, &left, &right, &graph, &resolutions);
            let (temp, target_root) = execute_against(
                &plan,
                &[("moved-left.txt", left_bytes)],
                &[("moved.txt", right_bytes)],
                &[("moved.txt", base_bytes)],
                &format!("rve-left-{resolution:?}"),
            );
            match resolution {
                Resolution::TakeLeft => {
                    assert_eq!(read_file(&target_root, "moved-left.txt"), left_bytes);
                    assert!(
                        !target_root.join("moved.txt").exists(),
                        "old base path is quarantined"
                    );
                    assert_eq!(read_file(&target_root, ".quarantine/moved.txt"), base_bytes);
                }
                Resolution::TakeRight => {
                    assert_eq!(read_file(&target_root, "moved.txt"), right_bytes);
                    assert!(!target_root.join("moved-left.txt").exists());
                }
                Resolution::KeepBoth => {
                    assert_eq!(read_file(&target_root, "moved-left.txt"), left_bytes);
                    assert_eq!(read_file(&target_root, "moved.txt"), right_bytes);
                }
            }
            drop(temp);
        }
    }

    #[test]
    fn rename_vs_edit_right_renamed_resolutions_execute_cleanly() {
        let base_bytes = b"moved\n";
        let left_bytes = b"left-edited\n";
        let right_bytes = b"moved\n";
        for resolution in [
            Resolution::TakeLeft,
            Resolution::TakeRight,
            Resolution::KeepBoth,
        ] {
            let base = snapshot(&[("moved.txt", base_bytes)]);
            let left = snapshot(&[("moved.txt", left_bytes)]);
            let right = snapshot(&[("moved-right.txt", right_bytes)]);
            let graph = compute_three_way_conflict_graph(&base, &left, &right);
            let conflict = graph
                .conflicts
                .iter()
                .find(|conflict| conflict.class == ConflictClass::RenameVsEdit)
                .expect("RenameVsEdit conflict");
            assert_eq!(conflict.path, "moved.txt");
            assert_eq!(conflict.left_path.as_deref(), Some("moved.txt"));
            assert_eq!(conflict.right_path.as_deref(), Some("moved-right.txt"));

            let mut resolutions = BTreeMap::new();
            resolutions.insert("moved.txt".to_string(), resolution);
            let plan = build_merge_plan(&base, &left, &right, &graph, &resolutions);
            let (temp, target_root) = execute_against(
                &plan,
                &[("moved.txt", left_bytes)],
                &[("moved-right.txt", right_bytes)],
                &[("moved.txt", base_bytes)],
                &format!("rve-right-{resolution:?}"),
            );
            match resolution {
                Resolution::TakeLeft => {
                    assert_eq!(read_file(&target_root, "moved.txt"), left_bytes);
                    assert!(!target_root.join("moved-right.txt").exists());
                }
                Resolution::TakeRight => {
                    assert_eq!(read_file(&target_root, "moved-right.txt"), right_bytes);
                    assert!(
                        !target_root.join("moved.txt").exists(),
                        "old base path is quarantined"
                    );
                    assert_eq!(read_file(&target_root, ".quarantine/moved.txt"), base_bytes);
                }
                Resolution::KeepBoth => {
                    assert_eq!(read_file(&target_root, "moved.txt"), left_bytes);
                    assert_eq!(read_file(&target_root, "moved-right.txt"), right_bytes);
                }
            }
            drop(temp);
        }
    }

    #[test]
    fn delete_vs_modify_explicit_delete_resolutions_quarantine_path() {
        let base_bytes = b"secret-base\n";
        let left_bytes = b"secret-left\n";
        let right_bytes = b"secret-right\n";

        // Modified on left, deleted on right: TakeRight accepts the deletion.
        let base = snapshot(&[("secret.txt", base_bytes)]);
        let left = snapshot(&[("secret.txt", left_bytes)]);
        let right = snapshot(&[]);
        let graph = compute_three_way_conflict_graph(&base, &left, &right);
        let conflict = graph
            .conflicts
            .iter()
            .find(|conflict| conflict.class == ConflictClass::DeleteVsModify)
            .expect("DeleteVsModify conflict");
        assert_eq!(conflict.path, "secret.txt");
        let mut resolutions = BTreeMap::new();
        resolutions.insert("secret.txt".to_string(), Resolution::TakeRight);
        let plan = build_merge_plan(&base, &left, &right, &graph, &resolutions);
        assert!(
            plan.steps
                .iter()
                .all(|step| !matches!(&step.action, MergeAction::Write { .. })),
            "accepting delete must not write: {:?}",
            plan.steps
        );
        let (_temp, target_root) = execute_against(
            &plan,
            &[("secret.txt", left_bytes)],
            &[],
            &[("secret.txt", base_bytes)],
            "dvm-take-right",
        );
        assert!(!target_root.join("secret.txt").exists());
        assert_eq!(
            read_file(&target_root, ".quarantine/secret.txt"),
            base_bytes
        );

        // Modified on right, deleted on left: TakeLeft accepts the deletion.
        let left = snapshot(&[]);
        let right = snapshot(&[("secret.txt", right_bytes)]);
        let graph = compute_three_way_conflict_graph(&base, &left, &right);
        let mut resolutions = BTreeMap::new();
        resolutions.insert("secret.txt".to_string(), Resolution::TakeLeft);
        let plan = build_merge_plan(&base, &left, &right, &graph, &resolutions);
        assert!(
            plan.steps
                .iter()
                .all(|step| !matches!(&step.action, MergeAction::Write { .. })),
            "accepting delete must not write: {:?}",
            plan.steps
        );
        let (_temp, target_root) = execute_against(
            &plan,
            &[],
            &[("secret.txt", right_bytes)],
            &[("secret.txt", base_bytes)],
            "dvm-take-left",
        );
        assert!(!target_root.join("secret.txt").exists());
        assert_eq!(
            read_file(&target_root, ".quarantine/secret.txt"),
            base_bytes
        );

        // KeepBoth preserves the surviving modified side.
        let mut resolutions = BTreeMap::new();
        resolutions.insert("secret.txt".to_string(), Resolution::KeepBoth);
        let plan = build_merge_plan(&base, &left, &right, &graph, &resolutions);
        let (_temp, target_root) = execute_against(
            &plan,
            &[],
            &[("secret.txt", right_bytes)],
            &[("secret.txt", base_bytes)],
            "dvm-keep-both-right",
        );
        assert_eq!(read_file(&target_root, "secret.right.txt"), right_bytes);
        assert!(!target_root.join("secret.txt").exists());
        assert_eq!(
            read_file(&target_root, ".quarantine/secret.txt"),
            base_bytes
        );
    }

    fn snapshot_with_directory(files: &[(&str, &[u8])], directories: &[&str]) -> TreeSnapshot {
        let mut snapshot = snapshot(files);
        for directory in directories {
            snapshot.insert((*directory).to_string(), TreeNode::directory());
        }
        snapshot
    }

    fn single_write(plan: &MergePlan) -> &MergeStep {
        assert_eq!(plan.steps.len(), 1, "expected one step: {:?}", plan.steps);
        assert!(
            matches!(plan.steps[0].action, MergeAction::Write { .. }),
            "expected a write step: {:?}",
            plan.steps
        );
        &plan.steps[0]
    }

    #[test]
    fn type_collision_file_vs_directory_resolutions_are_kind_checked() {
        let left_bytes = b"left-file\n";
        let right_bytes = b"right-file\n";
        let base_bytes = b"base-file\n";

        // Orientation A: left is a file, right is a directory.
        let base = snapshot(&[]);
        let left = snapshot(&[("node", left_bytes)]);
        let right = snapshot_with_directory(&[], &["node"]);
        let graph = compute_three_way_conflict_graph(&base, &left, &right);
        let conflict = graph
            .conflicts
            .iter()
            .find(|conflict| conflict.path == "node")
            .expect("TypeCollision conflict");
        assert_eq!(conflict.class, ConflictClass::TypeCollision);

        // Unresolved: no steps at all.
        let plan = build_merge_plan(&base, &left, &right, &graph, &BTreeMap::new());
        assert!(plan.steps.is_empty(), "unresolved: {:?}", plan.steps);

        // TakeLeft selects the file variant and writes it.
        let mut resolutions = BTreeMap::new();
        resolutions.insert("node".to_string(), Resolution::TakeLeft);
        let plan = build_merge_plan(&base, &left, &right, &graph, &resolutions);
        let write = single_write(&plan);
        assert_eq!(write.target, "node");
        assert_eq!(
            write.new_digest,
            Some(ContentRevision::of_bytes(left_bytes))
        );
        match &write.action {
            MergeAction::Write { source, side } => {
                assert_eq!(source, "node");
                assert_eq!(*side, Side::Left);
            }
            other => panic!("unexpected action: {other:?}"),
        }
        let (temp, target_root) = execute_against(
            &plan,
            &[("node", left_bytes)],
            &[],
            &[],
            "type-collision-left-file",
        );
        assert_eq!(read_file(&target_root, "node"), left_bytes);
        drop(temp);

        // TakeRight selects the directory variant: nothing is materialized
        // and no file is written over the directory node.
        let mut resolutions = BTreeMap::new();
        resolutions.insert("node".to_string(), Resolution::TakeRight);
        let plan = build_merge_plan(&base, &left, &right, &graph, &resolutions);
        assert!(
            plan.steps.is_empty(),
            "directory variant emits no file write: {:?}",
            plan.steps
        );

        // KeepBoth preserves the only file variant (left).
        let mut resolutions = BTreeMap::new();
        resolutions.insert("node".to_string(), Resolution::KeepBoth);
        let plan = build_merge_plan(&base, &left, &right, &graph, &resolutions);
        let write = single_write(&plan);
        assert_eq!(write.target, "node");
        let (temp, target_root) = execute_against(
            &plan,
            &[("node", left_bytes)],
            &[],
            &[],
            "type-collision-keep-both-left-file",
        );
        assert_eq!(read_file(&target_root, "node"), left_bytes);
        drop(temp);

        // Orientation B: left is a directory, right is a file.
        let left = snapshot_with_directory(&[], &["node"]);
        let right = snapshot(&[("node", right_bytes)]);
        let graph = compute_three_way_conflict_graph(&base, &left, &right);
        let conflict = graph
            .conflicts
            .iter()
            .find(|conflict| conflict.path == "node")
            .expect("TypeCollision conflict");
        assert_eq!(conflict.class, ConflictClass::TypeCollision);

        // TakeLeft (directory) emits no write.
        let mut resolutions = BTreeMap::new();
        resolutions.insert("node".to_string(), Resolution::TakeLeft);
        let plan = build_merge_plan(&base, &left, &right, &graph, &resolutions);
        assert!(
            plan.steps.is_empty(),
            "directory selection emits no file write: {:?}",
            plan.steps
        );

        // TakeRight selects the file variant.
        let mut resolutions = BTreeMap::new();
        resolutions.insert("node".to_string(), Resolution::TakeRight);
        let plan = build_merge_plan(&base, &left, &right, &graph, &resolutions);
        let write = single_write(&plan);
        assert_eq!(write.target, "node");
        assert_eq!(
            write.new_digest,
            Some(ContentRevision::of_bytes(right_bytes))
        );
        match &write.action {
            MergeAction::Write { source, side } => {
                assert_eq!(source, "node");
                assert_eq!(*side, Side::Right);
            }
            other => panic!("unexpected action: {other:?}"),
        }
        let (temp, target_root) = execute_against(
            &plan,
            &[],
            &[("node", right_bytes)],
            &[],
            "type-collision-right-file",
        );
        assert_eq!(read_file(&target_root, "node"), right_bytes);
        drop(temp);

        // KeepBoth still preserves the file variant (right) because the left
        // variant is a directory.
        let mut resolutions = BTreeMap::new();
        resolutions.insert("node".to_string(), Resolution::KeepBoth);
        let plan = build_merge_plan(&base, &left, &right, &graph, &resolutions);
        let write = single_write(&plan);
        assert_eq!(write.target, "node");
        let (temp, target_root) = execute_against(
            &plan,
            &[],
            &[("node", right_bytes)],
            &[],
            "type-collision-keep-both-right-file",
        );
        assert_eq!(read_file(&target_root, "node"), right_bytes);
        drop(temp);

        // Base file present: taking the file variant replaces the expected
        // base digest and execute verifies it before writing.
        let base = snapshot(&[("node", base_bytes)]);
        let left = snapshot(&[("node", left_bytes)]);
        let right = snapshot_with_directory(&[], &["node"]);
        let graph = compute_three_way_conflict_graph(&base, &left, &right);
        let mut resolutions = BTreeMap::new();
        resolutions.insert("node".to_string(), Resolution::TakeLeft);
        let plan = build_merge_plan(&base, &left, &right, &graph, &resolutions);
        let write = single_write(&plan);
        assert_eq!(
            write.expected_target,
            Some(ContentRevision::of_bytes(base_bytes))
        );
        let (temp, target_root) = execute_against(
            &plan,
            &[("node", left_bytes)],
            &[],
            &[("node", base_bytes)],
            "type-collision-base-file",
        );
        assert_eq!(read_file(&target_root, "node"), left_bytes);
        drop(temp);
    }

    // ------------------------------------------------------------------
        // P2-2: undo, resume, journal isolation, and unresolved conflicts
    // ------------------------------------------------------------------

    const P22_A: &[u8] = b"alpha-left\n";
    const P22_B: &[u8] = b"beta-left\n";
    const P22_C: &[u8] = b"gamma-left\n";
    const P22_DROP: &[u8] = b"drop-me\n";

    fn p22_write_tree(root: &std::path::Path, files: &[(&str, &[u8])]) {
        for (rel, bytes) in files {
            let path = root.join(rel);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            std::fs::write(&path, bytes).unwrap();
        }
    }

    fn p22_read(root: &std::path::Path, rel: &str) -> Vec<u8> {
        std::fs::read(root.join(rel)).unwrap()
    }

    fn p22_plan(
        base: &[(&str, &[u8])],
        left: &[(&str, &[u8])],
        right: &[(&str, &[u8])],
        resolutions: &BTreeMap<String, Resolution>,
    ) -> MergePlan {
        let base = snapshot(base);
        let left = snapshot(left);
        let right = snapshot(right);
        let graph = compute_three_way_conflict_graph(&base, &left, &right);
        build_merge_plan(&base, &left, &right, &graph, resolutions)
    }

    fn p22_execute(
        plan: &MergePlan,
        left_root: &std::path::Path,
        right_root: &std::path::Path,
        target_root: &std::path::Path,
        journal: &std::path::Path,
        batch_id: Option<&str>,
        stop_after: Option<usize>,
    ) -> Result<MergeReceipt, MergeError> {
        let sources = MergeSourceRoots {
            left: left_root.to_path_buf(),
            right: right_root.to_path_buf(),
        };
        execute_merge_plan_with_batch(
            plan,
            &sources,
            target_root,
            journal,
            stop_after,
            batch_id,
        )
    }

    struct P22Env {
        _dir: TempDir,
        left: std::path::PathBuf,
        right: std::path::PathBuf,
        target: std::path::PathBuf,
        journal: std::path::PathBuf,
    }

    impl P22Env {
        fn new(left_files: &[(&str, &[u8])], right_files: &[(&str, &[u8])]) -> Self {
            let dir = TempDir::new("p22");
            let root = dir.path().to_path_buf();
            let left = root.join("left");
            let right = root.join("right");
            let target = root.join("target");
            let journal = root.join("journal.jsonl");
            std::fs::create_dir_all(&left).unwrap();
            std::fs::create_dir_all(&right).unwrap();
            std::fs::create_dir_all(&target).unwrap();
            p22_write_tree(&left, left_files);
            p22_write_tree(&right, right_files);
            Self {
                _dir: dir,
                left,
                right,
                target,
                journal,
            }
        }

        fn root(&self) -> &std::path::Path {
            self._dir.path()
        }
    }

    #[test]
    fn undo_preserves_user_modified_file_and_marks_incomplete() {
        let env = P22Env::new(&[("a.txt", P22_A), ("b.txt", P22_B)], &[]);
        let plan = p22_plan(
            &[],
            &[("a.txt", P22_A), ("b.txt", P22_B)],
            &[],
            &BTreeMap::new(),
        );
        assert_eq!(plan.steps.len(), 2);

        let receipt = p22_execute(
            &plan,
            &env.left,
            &env.right,
            &env.target,
            &env.journal,
            None,
            None,
        )
        .unwrap();
        assert!(receipt.is_complete());
        assert_eq!(p22_read(&env.target, "a.txt"), P22_A);
        assert_eq!(p22_read(&env.target, "b.txt"), P22_B);

        // The user edits file A after the merge committed.
        let user_bytes = b"user-edited-alpha\n";
        std::fs::write(env.target.join("a.txt"), user_bytes).unwrap();

        let undo = undo_merge_plan_detailed(&plan, &env.target, &env.journal).unwrap();

        assert_eq!(p22_read(&env.target, "a.txt"), user_bytes);
        assert!(
            !env.target.join("b.txt").exists(),
            "b.txt should have been undone"
        );
        assert_eq!(undo.undone_paths, vec!["b.txt".to_string()]);
        assert_eq!(
            undo.skipped_modified_paths,
            vec!["a.txt".to_string()]
        );
        assert!(!undo.completed);
    }

    #[test]
    fn undo_quarantine_preserves_user_occupied_target_path() {
        let env = P22Env::new(&[], &[("drop.txt", P22_DROP)]);
        let plan = p22_plan(
            &[("drop.txt", P22_DROP)],
            &[],
            &[("drop.txt", P22_DROP)],
            &BTreeMap::new(),
        );
        assert_eq!(plan.steps.len(), 1);
        assert_eq!(plan.steps[0].target, "drop.txt");

        p22_write_tree(&env.target, &[("drop.txt", P22_DROP)]);

        let receipt = p22_execute(
            &plan,
            &env.left,
            &env.right,
            &env.target,
            &env.journal,
            None,
            None,
        )
        .unwrap();
        assert!(receipt.is_complete());
        assert!(!env.target.join("drop.txt").exists());

        let quarantine = env.target.join(".quarantine").join("drop.txt");
        assert!(
            quarantine.exists(),
            "quarantine copy expected at {quarantine:?}"
        );

        // The user creates a brand-new file at the vacated path.
        let user_bytes = b"user-created-drop\n";
        std::fs::write(env.target.join("drop.txt"), user_bytes).unwrap();

        let undo = undo_merge_plan_detailed(&plan, &env.target, &env.journal).unwrap();

        assert_eq!(p22_read(&env.target, "drop.txt"), user_bytes);
        assert!(
            quarantine.exists(),
            "quarantine must survive an occupied-target undo"
        );
        assert_eq!(
            undo.skipped_occupied_paths,
            vec!["drop.txt".to_string()]
        );
        assert!(undo.undone_paths.is_empty());
        assert!(!undo.completed);
    }

    #[test]
    fn resume_verifies_disk_digest_m1_m2_m3() {
        // M1: interrupt after the first step, then resume and complete.
        {
            let env = P22Env::new(&[("a.txt", P22_A), ("b.txt", P22_B)], &[]);
            let plan = p22_plan(
                &[],
                &[("a.txt", P22_A), ("b.txt", P22_B)],
                &[],
                &BTreeMap::new(),
            );
            assert_eq!(plan.steps.len(), 2);
            let first = plan.steps[0].target.clone();
            let second = plan.steps[1].target.clone();

            let interrupted = p22_execute(
                &plan,
                &env.left,
                &env.right,
                &env.target,
                &env.journal,
                None,
                Some(1),
            )
            .unwrap();
            assert_eq!(interrupted.committed, vec![first.clone()]);
            assert!(!interrupted.is_complete());
            assert!(env.target.join(&first).exists());
            assert!(!env.target.join(&second).exists());

            let resumed = p22_execute(
                &plan,
                &env.left,
                &env.right,
                &env.target,
                &env.journal,
                None,
                None,
            )
            .unwrap();

            assert_eq!(resumed.already_committed, vec![first]);
            assert_eq!(resumed.committed, vec![second]);
            assert!(resumed.externally_modified.is_empty());
            assert!(resumed.missing_or_moved.is_empty());
            assert!(resumed.is_complete());
        }

        // M2: an externally modified committed file is preserved, not
        // rewritten, and is reported separately from already_committed.
        {
            let env = P22Env::new(&[("a.txt", P22_A), ("b.txt", P22_B)], &[]);
            let plan = p22_plan(
                &[],
                &[("a.txt", P22_A), ("b.txt", P22_B)],
                &[],
                &BTreeMap::new(),
            );
            let first = p22_execute(
                &plan,
                &env.left,
                &env.right,
                &env.target,
                &env.journal,
                None,
                None,
            )
            .unwrap();
            assert!(first.is_complete());

            let user_bytes = b"user-changed-after-commit\n";
            std::fs::write(env.target.join("a.txt"), user_bytes).unwrap();

            let rerun = p22_execute(
                &plan,
                &env.left,
                &env.right,
                &env.target,
                &env.journal,
                None,
                None,
            )
            .unwrap();

            assert_eq!(p22_read(&env.target, "a.txt"), user_bytes);
            assert!(rerun
                .externally_modified
                .contains(&"a.txt".to_string()));
            assert!(!rerun
                .already_committed
                .contains(&"a.txt".to_string()));
            assert!(rerun
                .already_committed
                .contains(&"b.txt".to_string()));
            assert!(!rerun.is_complete());
        }

        // M3: a deleted or moved committed file is reported as
        // missing_or_moved and is never rewritten by resume.
        {
            let env = P22Env::new(&[("a.txt", P22_A), ("b.txt", P22_B)], &[]);
            let plan = p22_plan(
                &[],
                &[("a.txt", P22_A), ("b.txt", P22_B)],
                &[],
                &BTreeMap::new(),
            );
            let first = p22_execute(
                &plan,
                &env.left,
                &env.right,
                &env.target,
                &env.journal,
                None,
                None,
            )
            .unwrap();
            assert!(first.is_complete());

            // Move one committed file and delete another.
            std::fs::rename(
                env.target.join("a.txt"),
                env.target.join("a.txt.moved"),
            )
            .unwrap();
            std::fs::remove_file(env.target.join("b.txt")).unwrap();

            let rerun = p22_execute(
                &plan,
                &env.left,
                &env.right,
                &env.target,
                &env.journal,
                None,
                None,
            )
            .unwrap();

            assert!(!env.target.join("a.txt").exists());
            assert!(env.target.join("a.txt.moved").exists());
            assert!(!env.target.join("b.txt").exists());
            assert!(rerun
                .missing_or_moved
                .contains(&"a.txt".to_string()));
            assert!(rerun
                .missing_or_moved
                .contains(&"b.txt".to_string()));
            assert!(!rerun
                .already_committed
                .contains(&"a.txt".to_string()));
            assert!(!rerun
                .already_committed
                .contains(&"b.txt".to_string()));
            assert!(!rerun.is_complete());
        }
    }

    #[test]
    fn journal_isolation_rejects_mismatched_target_plan_source_resolution_batch_and_legacy()
    {
        let env = P22Env::new(&[("a.txt", P22_A), ("b.txt", P22_B)], &[]);
        let plan = p22_plan(
            &[],
            &[("a.txt", P22_A), ("b.txt", P22_B)],
            &[],
            &BTreeMap::new(),
        );
        let receipt = p22_execute(
            &plan,
            &env.left,
            &env.right,
            &env.target,
            &env.journal,
            Some("batch-1"),
            None,
        )
        .unwrap();
        assert!(receipt.is_complete());

        // Different target root.
        let target_b = env.root().join("target-b");
        std::fs::create_dir_all(&target_b).unwrap();
        let err = p22_execute(
            &plan,
            &env.left,
            &env.right,
            &target_b,
            &env.journal,
            Some("batch-1"),
            None,
        )
        .unwrap_err();
        assert!(
            matches!(err, MergeError::JournalMismatch(_)),
            "target mismatch: {err:?}"
        );
        assert!(std::fs::read_dir(&target_b).unwrap().next().is_none());

        // Different plan because the source content changed.
        let changed_left = env.root().join("left-changed");
        std::fs::create_dir_all(&changed_left).unwrap();
        let changed_bytes = b"alpha-left-v2\n";
        p22_write_tree(
            &changed_left,
            &[("a.txt", &changed_bytes[..]), ("b.txt", P22_B)],
        );
        let changed_plan = p22_plan(
            &[],
            &[("a.txt", &changed_bytes[..]), ("b.txt", P22_B)],
            &[],
            &BTreeMap::new(),
        );
        let err = p22_execute(
            &changed_plan,
            &changed_left,
            &env.right,
            &env.target,
            &env.journal,
            Some("batch-1"),
            None,
        )
        .unwrap_err();
        assert!(
            matches!(err, MergeError::JournalMismatch(_)),
            "source-content mismatch: {err:?}"
        );

        // Different plan because the resolution differs.
        let env2 = P22Env::new(
            &[("c.txt", b"left-c\n")],
            &[("c.txt", b"right-c\n")],
        );
        let base_c: &[(&str, &[u8])] = &[("c.txt", &b"base-c\n"[..])];
        let left_c: &[(&str, &[u8])] = &[("c.txt", &b"left-c\n"[..])];
        let right_c: &[(&str, &[u8])] = &[("c.txt", &b"right-c\n"[..])];

        let mut take_left = BTreeMap::new();
        take_left.insert("c.txt".to_string(), Resolution::TakeLeft);
        let plan_left = p22_plan(base_c, left_c, right_c, &take_left);
        let left_receipt = p22_execute(
            &plan_left,
            &env2.left,
            &env2.right,
            &env2.target,
            &env2.journal,
            Some("batch-c"),
            None,
        )
        .unwrap();
        assert!(left_receipt.is_complete());
        assert_eq!(p22_read(&env2.target, "c.txt"), b"left-c\n");

        let mut take_right = BTreeMap::new();
        take_right.insert("c.txt".to_string(), Resolution::TakeRight);
        let plan_right = p22_plan(base_c, left_c, right_c, &take_right);
        let err = p22_execute(
            &plan_right,
            &env2.left,
            &env2.right,
            &env2.target,
            &env2.journal,
            Some("batch-c"),
            None,
        )
        .unwrap_err();
        assert!(
            matches!(err, MergeError::JournalMismatch(_)),
            "resolution mismatch: {err:?}"
        );

        // Different batch id.
        let err = p22_execute(
            &plan,
            &env.left,
            &env.right,
            &env.target,
            &env.journal,
            Some("batch-2"),
            None,
        )
        .unwrap_err();
        assert!(
            matches!(err, MergeError::JournalMismatch(_)),
            "batch mismatch: {err:?}"
        );

        // Legacy journal line lacking target_root / plan_digest.
        let legacy_journal = env.root().join("legacy.jsonl");
        let legacy_line = "{\"target\":\"a.txt\",\"action\":\"write\",\"previous_hex\":null,\"committed_digest\":\"blake3:legacy\",\"quarantine_path\":null,\"undone\":false}\n";
        std::fs::write(&legacy_journal, legacy_line).unwrap();
        let legacy_before = std::fs::read(&legacy_journal).unwrap();
        let legacy_target = env.root().join("legacy-target");
        std::fs::create_dir_all(&legacy_target).unwrap();

        let err = p22_execute(
            &plan,
            &env.left,
            &env.right,
            &legacy_target,
            &legacy_journal,
            None,
            None,
        )
        .unwrap_err();
        assert!(
            matches!(err, MergeError::JournalMismatch(_)),
            "legacy execute: {err:?}"
        );

        let err = undo_merge_plan_detailed(&plan, &legacy_target, &legacy_journal).unwrap_err();
        assert!(
            matches!(err, MergeError::JournalMismatch(_)),
            "legacy undo: {err:?}"
        );

        assert_eq!(std::fs::read(&legacy_journal).unwrap(), legacy_before);
    }

    #[test]
    fn empty_journal_undo_errors_with_zero_writes() {
        let dir = TempDir::new("p22");
        let target_root = dir.path().join("target");
        std::fs::create_dir_all(&target_root).unwrap();
        let plan = p22_plan(&[], &[], &[], &BTreeMap::new());

        // Missing journal file.
        let missing = dir.path().join("no-such-journal.jsonl");
        let err = undo_merge_plan_detailed(&plan, &target_root, &missing).unwrap_err();
        match err {
            MergeError::SourceMissing(message) => {
                assert!(
                    message.contains("no undoable journal entries"),
                    "unexpected message: {message}"
                );
            }
            other => panic!("unexpected error: {other:?}"),
        }
        assert!(
            std::fs::read_dir(&target_root).unwrap().next().is_none(),
            "missing journal must not write into target_root"
        );

        // Existing but empty journal file.
        let empty = dir.path().join("empty.jsonl");
        std::fs::write(&empty, b"").unwrap();
        let err = undo_merge_plan_detailed(&plan, &target_root, &empty).unwrap_err();
        match err {
            MergeError::SourceMissing(message) => {
                assert!(
                    message.contains("no undoable journal entries"),
                    "unexpected message: {message}"
                );
            }
            other => panic!("unexpected error: {other:?}"),
        }
        assert!(
            std::fs::read_dir(&target_root).unwrap().next().is_none(),
            "empty journal must not write into target_root"
        );
    }

    #[test]
    fn unresolved_conflicts_propagated_and_prevent_completion() {
        const CLEAN_BASE: &[u8] = b"clean-base\n";
        const CLEAN_LEFT: &[u8] = b"clean-left\n";
        const CONFLICT_BASE: &[u8] = b"conflict-base\n";
        const CONFLICT_LEFT: &[u8] = b"conflict-left\n";
        const CONFLICT_RIGHT: &[u8] = b"conflict-right\n";

        let base: &[(&str, &[u8])] = &[
            ("clean.txt", CLEAN_BASE),
            ("conflict.txt", CONFLICT_BASE),
        ];
        let left: &[(&str, &[u8])] = &[
            ("clean.txt", CLEAN_LEFT),
            ("conflict.txt", CONFLICT_LEFT),
        ];
        let right: &[(&str, &[u8])] = &[
            ("clean.txt", CLEAN_BASE),
            ("conflict.txt", CONFLICT_RIGHT),
        ];

        let plan = p22_plan(base, left, right, &BTreeMap::new());
        assert!(plan
            .unresolved_conflicts
            .contains(&"conflict.txt".to_string()));
        assert!(!plan
            .unresolved_conflicts
            .contains(&"clean.txt".to_string()));
        assert_eq!(plan.steps.len(), 1);
        assert_eq!(plan.steps[0].target, "clean.txt");

        let env = P22Env::new(left, right);
        let receipt = p22_execute(
            &plan,
            &env.left,
            &env.right,
            &env.target,
            &env.journal,
            None,
            None,
        )
        .unwrap();

        assert_eq!(p22_read(&env.target, "clean.txt"), CLEAN_LEFT);
        assert!(!env.target.join("conflict.txt").exists());
        assert!(receipt
            .unresolved_conflicts
            .contains(&"conflict.txt".to_string()));
        assert!(!receipt.is_complete());
    }

    #[test]
    fn undo_executes_in_strict_reverse_journal_commit_order() {
        let env = P22Env::new(
            &[("a.txt", P22_A), ("b.txt", P22_B), ("c.txt", P22_C)],
            &[],
        );
        let plan = p22_plan(
            &[],
            &[("a.txt", P22_A), ("b.txt", P22_B), ("c.txt", P22_C)],
            &[],
            &BTreeMap::new(),
        );
        assert_eq!(plan.steps.len(), 3);

        let committed = p22_execute(
            &plan,
            &env.left,
            &env.right,
            &env.target,
            &env.journal,
            None,
            None,
        )
        .unwrap();
        assert!(committed.is_complete());

        let planned_order: Vec<String> = plan
            .steps
            .iter()
            .map(|step| step.target.clone())
            .collect();
        assert_eq!(committed.committed, planned_order);

        let mut expected_undo = committed.committed.clone();
        expected_undo.reverse();
        assert_eq!(
            expected_undo,
            vec![
                "c.txt".to_string(),
                "b.txt".to_string(),
                "a.txt".to_string()
            ]
        );

        let undo = undo_merge_plan_detailed(&plan, &env.target, &env.journal).unwrap();

        assert_eq!(undo.undone_paths, expected_undo);
        assert!(undo.completed);
        for path in ["a.txt", "b.txt", "c.txt"] {
            assert!(
                !env.target.join(path).exists(),
                "{path} should have been undone"
            );
        }
    }

    #[test]
    fn undo_succeeds_after_step2_source_drift_abort() {
        let base_a: &[u8] = b"alpha-base\n";
        let env = P22Env::new(&[("a.txt", P22_A), ("b.txt", P22_B)], &[("a.txt", base_a)]);
        std::fs::create_dir_all(&env.left).unwrap();
        std::fs::create_dir_all(&env.target).unwrap();
        std::fs::write(env.target.join("a.txt"), base_a).unwrap();

        let plan = p22_plan(
            &[("a.txt", base_a)],
            &[("a.txt", P22_A), ("b.txt", P22_B)],
            &[("a.txt", base_a)],
            &BTreeMap::new(),
        );

        std::fs::write(env.left.join("b.txt"), b"beta-drifted\n").unwrap();

        match p22_execute(
            &plan,
            &env.left,
            &env.right,
            &env.target,
            &env.journal,
            None,
            None,
        ) {
            Err(MergeError::DigestMismatch { target, .. }) => assert_eq!(target, "b.txt"),
            Err(_) => panic!("expected digest mismatch for b.txt"),
            Ok(_) => panic!("step 2 source drift must abort"),
        }

        assert_eq!(p22_read(&env.target, "a.txt"), P22_A);
        assert!(!env.target.join("b.txt").exists());

        let undo = undo_merge_plan_detailed(&plan, &env.target, &env.journal).unwrap();
        assert!(undo.completed);
        assert_eq!(undo.undone_paths, vec!["a.txt".to_string()]);
        assert_eq!(p22_read(&env.target, "a.txt"), b"alpha-base\n");
        assert!(!env.target.join("b.txt").exists());

        let mut remaining: Vec<String> = std::fs::read_dir(&env.target)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        remaining.sort();
        assert_eq!(remaining, vec!["a.txt".to_string()]);
    }
}
