//! Cleanup dry-run preflight, authorized sandbox quarantine, and
//! recoverable undo for local content directories.
//!
//! The module exposes two cooperating surfaces:
//!
//! * [`plan_cleanup_preflight`] builds a [`CleanupPreflightPlan`] that
//!   computes the reclaimable byte range, protected items, conflicts, the
//!   execution order, and the recovery cost. It never writes: the plan is a
//!   pure function of the caller-declared [`CleanupRequest`] and the
//!   filesystem observation taken by [`observe_entries`]. When any hard
//!   blocker applies — missing authorization, read-only item,
//!   approximate/non-exact match, renamed/replaced target since plan
//!   creation, keep-marked item, insufficient quarantine or recovery disk
//!   budget, or last remaining copy — the plan carries the matching
//!   [`BlockerCode`] and [`executable`](CleanupPreflightPlan::executable) is
//!   `false`, so the caller must not execute. Canceling a blocked plan leaves
//!   originals and directory metadata unchanged because no write ever occurs.
//! * [`QuarantineSandboxExecutor`] executes an authorized plan into a sandbox
//!   staging root: files (and nested directories) are isolated there, every
//!   step is journaled as structured JSON records under
//!   `<staging_root>/_journal`, interrupted runs resume from the journal,
//!   duplicate undos are idempotent, and restore returns bytes bit-for-bit to
//!   the original path or to an alternate path.
//!
//! Same-volume quarantine is a move: `quarantined_bytes` counts the bytes
//! placed into staging while `reclaimed_bytes` stays `0`, because the bytes
//! still live on the same volume. Only cross-volume staging (copy + verified
//! delete of the original) reclaims space. The executor never deletes data on
//! its own: quarantine is always reversible via
//! [`restore_item`](QuarantineSandboxExecutor::restore_item).
//!
//! This module does not touch comparison semantics; it uses
//! [`crate::compare`] purely as a bytewise equality oracle so a restore is
//! only reported as verified when the engine's own `bytes` layer says `Same`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use diff_core::ContentRevision;
use serde::{Deserialize, Serialize};

use crate::{ByteInput, CompareInput, CompareMode, CompareOutcome, CompareRequest, SourceInput};

/// Version tag stamped into every preflight plan and journal record.
pub const CLEANUP_QUARANTINE_SCHEMA: &str = "diff-sdk/cleanup-quarantine/1";

/// Digest algorithm used for manifest and physical-identity digests.
pub const DIGEST_ALGORITHM: &str = "blake3";

/// Name of the journal directory inside a staging root.
pub const JOURNAL_DIR_NAME: &str = "_journal";

/// Stable file name of the executor journal inside the journal directory.
pub const JOURNAL_FILE_NAME: &str = "journal.json";

/// Stable file name of the staging budget snapshot.
pub const BUDGET_FILE_NAME: &str = "budget.json";

// ---------------------------------------------------------------------------
// Request / plan types
// ---------------------------------------------------------------------------

/// One item the cleanup candidate set proposes to quarantine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupItemRequest {
    /// Relative path of the item under the cleanup root (files or directories).
    pub rel_path: String,
    /// Physical identity digest recorded at plan creation, in `algorithm:hex` form.
    pub physical_identity: ContentRevision,
    /// Expected source content revision at plan creation; drives stale checks.
    pub source_revision: ContentRevision,
    /// Observed size in bytes at plan creation.
    pub declared_bytes: u64,
    /// `true` when the match against the candidate manifest is exact.
    pub exact_match: bool,
    /// `true` when the item must never be quarantined (keep-marked).
    pub keep_marked: bool,
}

/// Explicit authorization record bound to a cleanup plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupAuthorization {
    /// `true` when the acting principal is authorized for this cleanup.
    pub authorized: bool,
    /// Subject (actor) performing the cleanup.
    pub actor_subject: String,
    /// Canonical digest of the confirmed manifest, in `algorithm:hex` form.
    pub manifest_digest: ContentRevision,
    /// Deadline (Unix epoch seconds) after which the authorization is void.
    pub deadline_unix_seconds: i64,
    /// Actions the authorization permits; must contain `"quarantine"`.
    pub allowed_actions: Vec<String>,
}

/// Disk budget constraints checked before execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupBudget {
    /// Free bytes available on the staging volume.
    pub staging_free_bytes: u64,
    /// Free bytes available on the recovery (original) volume.
    pub recovery_free_bytes: u64,
    /// Required free bytes after quarantine completes.
    pub required_staging_free_bytes: u64,
    /// Required free bytes after a full undo completes.
    pub required_recovery_free_bytes: u64,
}

/// Everything the caller declares for one preflight plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupRequest {
    /// Root directory the cleanup operates on.
    pub root: PathBuf,
    /// Sandbox staging root that will hold quarantined bytes.
    pub staging_root: PathBuf,
    /// Items proposed for quarantine.
    pub items: Vec<CleanupItemRequest>,
    /// Explicit authorization record; `None` means missing authorization.
    pub authorization: Option<CleanupAuthorization>,
    /// Disk budget constraints.
    pub budget: CleanupBudget,
    /// `true` when staging and original paths share one volume (a move).
    pub same_volume: bool,
    /// Current Unix epoch seconds used for deadline checks.
    pub now_unix_seconds: i64,
    /// Relative paths inside the cleanup root that must never be touched,
    /// evaluated against every item and every planned directory.
    pub protected_rel_paths: Vec<String>,
}

/// Reclaimable byte accounting for one plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReclaimEstimate {
    /// Bytes the plan would place into staging when executed.
    pub quarantined_bytes: u64,
    /// Bytes actually reclaimed from the original volume; `0` on one volume.
    pub reclaimed_bytes: u64,
    /// Bytes that would still need restoring on a full undo.
    pub recovery_cost_bytes: u64,
    /// Worst-case journal growth in bytes for a full execution plus undo.
    pub journal_overhead_bytes: u64,
}

/// Execution order entry: directories first so empty parents can be removed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedItem {
    /// Relative path of the item under the cleanup root.
    pub rel_path: String,
    /// Size in bytes of the item.
    pub size_bytes: u64,
    /// Position in the deterministic execution order (zero-based).
    pub order: usize,
}

/// Hard blocker that prevents execution with zero filesystem writes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreflightBlocker {
    /// Machine-readable blocker code (see [`BlockerCode::as_str`]).
    pub code: String,
    /// Item the blocker applies to, when it is per-item.
    pub rel_path: Option<String>,
    /// Human-readable explanation.
    pub message: String,
}

/// Result of a dry-run preflight; never performs any filesystem write.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupPreflightPlan {
    /// Schema version tag.
    pub schema_version: String,
    /// Canonical digest of the planned manifest, in `algorithm:hex` form.
    pub manifest_digest: ContentRevision,
    /// True when the plan is fully executable (no blockers).
    pub executable: bool,
    /// All hard blockers observed, in deterministic order.
    pub blockers: Vec<PreflightBlocker>,
    /// Items protected from quarantine, with the protection reason.
    pub protected_items: Vec<ProtectedItem>,
    /// Per-item conflicts (renamed/replaced targets, missing items, ...).
    pub conflicts: Vec<PreflightConflict>,
    /// Byte accounting for the planned execution.
    pub reclaim: ReclaimEstimate,
    /// Deterministic execution order (directories before files).
    pub execution_order: Vec<PlannedItem>,
}

/// One protected item and why it is protected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectedItem {
    /// Relative path of the protected item.
    pub rel_path: String,
    /// Protection reason code (see [`ProtectionReason::as_str`]).
    pub reason: String,
}

/// One per-item conflict detected during preflight.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreflightConflict {
    /// Relative path of the conflicting item.
    pub rel_path: String,
    /// Conflict kind code (see [`ConflictKind::as_str`]).
    pub kind: String,
    /// Human-readable explanation.
    pub message: String,
}

/// Machine-readable blocker codes emitted by [`plan_cleanup_preflight`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockerCode {
    /// No explicit authorization record was supplied.
    MissingAuthorization,
    /// The supplied authorization is not active.
    AuthorizationInactive,
    /// The acting subject does not match the authorized subject.
    ActorSubjectMismatch,
    /// The manifest digest does not bind the planned items.
    ManifestDigestMismatch,
    /// The authorization deadline has passed.
    DeadlineExpired,
    /// The authorization does not permit the `quarantine` action.
    ActionNotAllowed,
    /// The item is read-only and must not be quarantined.
    ReadOnlyItem,
    /// The item match is approximate, not exact.
    ApproximateMatch,
    /// The target was renamed or replaced since plan creation.
    TargetRenamedOrReplaced,
    /// The item is keep-marked.
    KeepMarked,
    /// The staging volume lacks the required quarantine budget.
    InsufficientQuarantineBudget,
    /// The recovery volume lacks the required undo budget.
    InsufficientRecoveryBudget,
    /// The item is the last remaining copy and must not be quarantined.
    LastRemainingCopy,
}

/// Machine-readable protection reason codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionReason {
    /// The item is keep-marked.
    KeepMarked,
    /// The item is read-only.
    ReadOnly,
    /// The item match is approximate.
    ApproximateMatch,
    /// The item lies on the protected rel-path list.
    ProtectedPath,
    /// The item is the last remaining copy.
    LastRemainingCopy,
}

/// Machine-readable conflict kind codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictKind {
    /// The target was renamed or replaced since plan creation.
    TargetRenamedOrReplaced,
    /// The declared item is missing from the filesystem.
    ItemMissing,
    /// The physical identity or source revision drifted.
    IdentityDrift,
    /// The staging root already occupies the planned destination.
    StagingDestinationOccupied,
}

impl BlockerCode {
    /// Stable snake-case code name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            BlockerCode::MissingAuthorization => "missing_authorization",
            BlockerCode::AuthorizationInactive => "authorization_inactive",
            BlockerCode::ActorSubjectMismatch => "actor_subject_mismatch",
            BlockerCode::ManifestDigestMismatch => "manifest_digest_mismatch",
            BlockerCode::DeadlineExpired => "deadline_expired",
            BlockerCode::ActionNotAllowed => "action_not_allowed",
            BlockerCode::ReadOnlyItem => "read_only_item",
            BlockerCode::ApproximateMatch => "approximate_match",
            BlockerCode::TargetRenamedOrReplaced => "target_renamed_or_replaced",
            BlockerCode::KeepMarked => "keep_marked",
            BlockerCode::InsufficientQuarantineBudget => "insufficient_quarantine_budget",
            BlockerCode::InsufficientRecoveryBudget => "insufficient_recovery_budget",
            BlockerCode::LastRemainingCopy => "last_remaining_copy",
        }
    }
}

impl ProtectionReason {
    /// Stable snake-case code name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            ProtectionReason::KeepMarked => "keep_marked",
            ProtectionReason::ReadOnly => "read_only",
            ProtectionReason::ApproximateMatch => "approximate_match",
            ProtectionReason::ProtectedPath => "protected_path",
            ProtectionReason::LastRemainingCopy => "last_remaining_copy",
        }
    }
}

impl ConflictKind {
    /// Stable snake-case code name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            ConflictKind::TargetRenamedOrReplaced => "target_renamed_or_replaced",
            ConflictKind::ItemMissing => "item_missing",
            ConflictKind::IdentityDrift => "identity_drift",
            ConflictKind::StagingDestinationOccupied => "staging_destination_occupied",
        }
    }
}

/// Observation of one filesystem entry taken by [`observe_entries`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedEntry {
    /// Physical identity digest of the entry (file bytes or directory tree).
    pub physical_identity: ContentRevision,
    /// Source content revision recorded for the entry.
    pub source_revision: ContentRevision,
    /// Observed size in bytes.
    pub size_bytes: u64,
    /// `true` when the entry is a directory.
    pub is_dir: bool,
    /// `true` when the entry is read-only.
    pub read_only: bool,
}

/// Full filesystem observation for one cleanup root.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Observation {
    /// Per relative-path observation, sorted by path.
    pub entries: BTreeMap<String, ObservedEntry>,
}

/// Optional caller-supplied read-only override for one relative path.
///
/// Platform permission bits do not express read-only on every OS, so the
/// caller may declare additional read-only items explicitly. When present,
/// the declared path is treated as read-only regardless of platform.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReadOnlyOverrides {
    /// Relative paths that must be treated as read-only.
    pub paths: BTreeSet<String>,
}

impl ReadOnlyOverrides {
    /// Build an override set from an iterator of relative paths.
    #[must_use]
    pub fn new<I, S>(paths: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            paths: paths.into_iter().map(Into::into).collect(),
        }
    }

    /// Whether `rel_path` is declared read-only.
    #[must_use]
    pub fn contains(&self, rel_path: &str) -> bool {
        self.paths.contains(rel_path)
    }
}

/// Snapshot of the executor journal, persisted under the staging root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Journal {
    /// Schema version tag.
    pub schema_version: String,
    /// Monotonic sequence number of the next record.
    pub next_sequence: u64,
    /// All journal records in application order.
    pub records: Vec<JournalRecord>,
}

/// One structured journal record describing a quarantine or undo step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalRecord {
    /// Monotonic sequence number within the journal.
    pub sequence: u64,
    /// Step kind.
    pub kind: JournalRecordKind,
    /// Relative path of the item the record applies to.
    pub rel_path: String,
    /// Relative path inside the staging root, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staging_rel: Option<String>,
    /// Bytes moved for this step.
    pub bytes: u64,
    /// Whether the step moved bytes across volumes (copy + delete).
    pub cross_volume: bool,
    /// Whether the item is a directory.
    pub is_dir: bool,
    /// `true` when the record completes an undo (restore) step.
    pub undone: bool,
    /// Unix epoch seconds when the record was appended.
    pub recorded_unix_seconds: i64,
    /// Recursive manifest of every regular file inside a quarantined directory
    /// (canonical relative POSIX path -> content revision captured before the
    /// move). Empty for file items and for legacy records written before tree
    /// manifests existed.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tree_entries: BTreeMap<String, ContentRevision>,
    /// Original content revision captured before quarantine. `None` for legacy
    /// records and directories; legacy file records cannot be verified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_revision: Option<ContentRevision>,
    /// Recursive manifest of every subdirectory inside a quarantined directory
    /// (canonical relative POSIX paths, including empty directories). Empty for
    /// file items and for legacy records written before tree manifests existed.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub tree_dirs: BTreeSet<String>,
    /// Destination path recorded when an item is restored (especially to an
    /// alternate path), so idempotent restore re-runs verify the actual
    /// restored destination.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restored_to: Option<String>,
}

/// Journal record kind discriminator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JournalRecordKind {
    /// A file or directory was isolated into staging.
    Quarantined,
    /// A quarantined item was restored to its original path.
    Restored,
    /// A quarantined item was restored to an alternate path.
    RestoredAlternate,
    /// A quarantined item was permanently purged from staging.
    Purged,
}

/// Deterministic BLAKE3 digest over a directory manifest. The digest covers
/// the schema tag, every subdirectory, and every regular-file revision in
/// canonical order so even a legitimately empty directory has a non-`None`
/// manifest proof.
fn digest_tree_manifest(
    entries: &BTreeMap<String, ContentRevision>,
    dirs: &BTreeSet<String>,
) -> ContentRevision {
    let mut buf = Vec::new();
    buf.extend_from_slice(b"diff-sdk/tree-manifest/1\0");
    for dir in dirs {
        buf.extend_from_slice(b"D\0");
        buf.extend_from_slice(dir.as_bytes());
        buf.push(0);
    }
    for (rel, rev) in entries {
        buf.extend_from_slice(b"F\0");
        buf.extend_from_slice(rel.as_bytes());
        buf.push(0);
        buf.extend_from_slice(rev.as_str().as_bytes());
        buf.push(0);
    }
    ContentRevision::of_bytes(&buf)
}

/// Receipt describing an unverified, read-only copy exported from quarantine
/// staging. Such a copy is intentionally marked unverified because legacy
/// quarantine records may lack an original content revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnverifiedCopyReceipt {
    /// Canonical cleanup-relative path of the quarantined item.
    pub rel_path: String,
    /// Destination path the unverified copy was written to.
    pub destination: PathBuf,
    /// Whether the exported item is a directory tree.
    pub is_dir: bool,
    /// Total logical bytes copied into `destination`.
    pub copied_bytes: u64,
    /// Always `false`: the copy was not verified against the original bytes.
    pub verified_against_original: bool,
    /// Human-readable provenance note naming the quarantine staging source.
    pub provenance_note: String,
    /// Content revision of the exported copy (file revision or tree digest).
    pub exported_revision: ContentRevision,
}

/// One item included in a confirmed quarantine purge plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurgePlanItem {
    /// Canonical cleanup-relative path of the quarantined item.
    pub rel_path: String,
    /// Relative path inside the staging root.
    pub staging_rel: String,
    /// Whether the item is a directory tree.
    pub is_dir: bool,
    /// Logical bytes represented by the staged item.
    pub bytes: u64,
    /// Content revision observed for the staged item at preview time.
    pub expected_revision: ContentRevision,
}

/// A previewed, deterministic purge plan. The confirmation token binds the
/// plan contents so a stale or altered plan cannot execute deletions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurgePlan {
    /// Sorted items that would be permanently removed from staging.
    pub items: Vec<PurgePlanItem>,
    /// Deterministic confirmation token over `items`.
    pub confirmation_token: String,
    /// Total logical bytes represented by the planned items.
    pub total_bytes: u64,
}

/// Compact summary of the persisted long-term savings ledger after a confirmed purge.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurgeLedgerSummary {
    /// Total bytes actually freed across all recorded ledger entries.
    pub actually_freed_bytes: u64,
    /// Number of `PurgedFromQuarantine` events recorded in the ledger.
    pub purged_events: usize,
    /// Total number of entries currently recorded in the ledger.
    pub total_entries: usize,
    /// Most recent ledger entry timestamp in Unix milliseconds, when any exists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_updated_unix_ms: Option<u64>,
}

/// Result of a confirmed quarantine purge with three-metric space release
/// accounting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurgeReceipt {
    /// Relative paths removed from the staging root.
    pub purged: Vec<String>,
    /// Total logical bytes represented by the purged items.
    pub total_bytes: u64,
    /// Three-metric space release accounting for the purge.
    pub space_release_metrics: SpaceReleaseMetrics,
    /// Persisted savings ledger file path updated by this purge, when recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ledger_path: Option<String>,
    /// Deterministic idempotency event id recorded in the savings ledger, when recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ledger_event_id: Option<String>,
    /// Summary of the persisted savings ledger after recording this purge, when recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ledger_summary: Option<PurgeLedgerSummary>,
    /// Diagnostic warning recorded when the purge succeeded on disk and in the
    /// quarantine journal, but persisting the long-term savings ledger failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ledger_warning: Option<String>,
}

/// Three-metric space release accounting shared across feature builds.
#[cfg(feature = "directory")]
pub use diff_local::space_dups::SpaceReleaseMetrics;

/// Three-metric space release accounting used when the directory feature is
/// unavailable.
#[cfg(not(feature = "directory"))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceReleaseMetrics {
    /// Logical file bytes unlinked from the directory tree.
    pub deleted_logical_bytes: u64,
    /// OS-allocated bytes freed once hard-link survival is accounted.
    pub freed_allocated_bytes: u64,
    /// Observed change in volume free bytes, when both probes are available.
    pub volume_free_delta_bytes: Option<i64>,
    /// Whether `freed_allocated_bytes` was backed by real OS allocation and
    /// hard-link probes (`true` on supported probes, `false` when physical
    /// block release could not be verified).
    #[serde(default)]
    pub allocated_bytes_verified: bool,
}

/// Probe one volume's free bytes for purge accounting. Under the directory
/// feature this delegates to the platform probe; otherwise it honestly returns
/// `None`.
#[cfg(feature = "directory")]
pub(crate) fn probe_volume_free_bytes_for_purge(path: &Path) -> Option<u64> {
    diff_local::space_dups::probe_volume_free_bytes(path)
}

/// Probe one volume's free bytes for purge accounting. Under the directory
/// feature this delegates to the platform probe; otherwise it honestly returns
/// `None`.
#[cfg(not(feature = "directory"))]
pub(crate) fn probe_volume_free_bytes_for_purge(_path: &Path) -> Option<u64> {
    None
}

/// Snapshot of one regular file captured immediately before a purge.
#[cfg(feature = "directory")]
pub(crate) type PurgeFileProbe = diff_local::space_dups::DeletedFileSnapshot;

/// Snapshot of one regular file captured immediately before a purge.
#[cfg(not(feature = "directory"))]
pub(crate) struct PurgeFileProbe {
    /// Physical device/inode identity when the platform exposes it.
    pub(crate) physical_id: Option<(u64, u64)>,
    /// Logical file length in bytes.
    pub(crate) logical_bytes: u64,
    /// OS-allocated bytes for the file.
    pub(crate) allocated_bytes: u64,
    /// Hard-link count observed before unlink.
    pub(crate) link_count: u64,
}

/// Snapshot a regular file for purge release accounting, rejecting symlinks,
/// reparse points, and non-file paths.
#[cfg(feature = "directory")]
pub(crate) fn snapshot_file_for_purge(path: &Path) -> Result<PurgeFileProbe, String> {
    let meta =
        fs::symlink_metadata(path).map_err(|e| format!("metadata {}: {e}", path.display()))?;
    if is_symlink_or_reparse(&meta) {
        return Err(format!(
            "symlink or reparse point {} is not supported for purge",
            path.display()
        ));
    }
    if !meta.is_file() {
        return Err(format!(
            "path {} is not a regular file for purge accounting",
            path.display()
        ));
    }
    diff_local::space_dups::snapshot_file_for_release_metrics(path).ok_or_else(|| {
        format!(
            "could not snapshot {} for purge release metrics",
            path.display()
        )
    })
}

/// Snapshot a regular file for purge release accounting, rejecting symlinks,
/// reparse points, and non-file paths.
#[cfg(all(not(feature = "directory"), unix))]
pub(crate) fn snapshot_file_for_purge(path: &Path) -> Result<PurgeFileProbe, String> {
    use std::os::unix::fs::MetadataExt;

    let meta =
        fs::symlink_metadata(path).map_err(|e| format!("metadata {}: {e}", path.display()))?;
    if is_symlink_or_reparse(&meta) {
        return Err(format!(
            "symlink or reparse point {} is not supported for purge",
            path.display()
        ));
    }
    if !meta.is_file() {
        return Err(format!(
            "path {} is not a regular file for purge accounting",
            path.display()
        ));
    }
    Ok(PurgeFileProbe {
        physical_id: Some((meta.dev(), meta.ino())),
        logical_bytes: meta.len(),
        allocated_bytes: meta.blocks().saturating_mul(512),
        link_count: meta.nlink(),
    })
}

/// Snapshot a regular file for purge release accounting, rejecting symlinks,
/// reparse points, and non-file paths.
#[cfg(all(not(feature = "directory"), not(unix)))]
pub(crate) fn snapshot_file_for_purge(path: &Path) -> Result<PurgeFileProbe, String> {
    let meta =
        fs::symlink_metadata(path).map_err(|e| format!("metadata {}: {e}", path.display()))?;
    if is_symlink_or_reparse(&meta) {
        return Err(format!(
            "symlink or reparse point {} is not supported for purge",
            path.display()
        ));
    }
    if !meta.is_file() {
        return Err(format!(
            "path {} is not a regular file for purge accounting",
            path.display()
        ));
    }
    Ok(PurgeFileProbe {
        physical_id: None,
        logical_bytes: meta.len(),
        allocated_bytes: 0,
        link_count: 0,
    })
}

/// Collect purge probes for every regular file below `root` using an iterative
/// DFS, sorted by path and rejecting any symlink, reparse point, or cycle.
pub(crate) fn collect_tree_purge_probes(root: &Path) -> Result<Vec<PurgeFileProbe>, String> {
    let root_meta =
        fs::symlink_metadata(root).map_err(|e| format!("metadata {}: {e}", root.display()))?;
    if is_symlink_or_reparse(&root_meta) {
        return Err(format!(
            "symlink or reparse point {} is not supported for purge",
            root.display()
        ));
    }
    if root_meta.is_file() {
        return Ok(vec![snapshot_file_for_purge(root)?]);
    }
    if !root_meta.is_dir() {
        return Err(format!(
            "path {} is neither a regular file nor a directory",
            root.display()
        ));
    }

    let mut stack = vec![root.to_path_buf()];
    let mut visited = BTreeSet::new();
    let mut probes: Vec<(PathBuf, PurgeFileProbe)> = Vec::new();
    while let Some(dir) = stack.pop() {
        let canon =
            fs::canonicalize(&dir).map_err(|e| format!("canonicalize {}: {e}", dir.display()))?;
        if !visited.insert(canon) {
            return Err(format!("directory cycle detected at {}", dir.display()));
        }
        let mut entries = fs::read_dir(&dir)
            .map_err(|e| format!("read dir {}: {e}", dir.display()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("read dir entry in {}: {e}", dir.display()))?;
        entries.sort_by_key(|entry| entry.path());
        for entry in entries {
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)
                .map_err(|e| format!("metadata {}: {e}", path.display()))?;
            if is_symlink_or_reparse(&meta) {
                return Err(format!(
                    "directory tree contains symlink or reparse point {}",
                    path.display()
                ));
            }
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                let probe = snapshot_file_for_purge(&path)?;
                probes.push((path, probe));
            } else {
                return Err(format!(
                    "directory tree contains unsupported entry {}",
                    path.display()
                ));
            }
        }
    }
    probes.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(probes.into_iter().map(|(_, probe)| probe).collect())
}

/// Compute three-metric purge release accounting from file probes.
#[cfg(feature = "directory")]
pub(crate) fn compute_purge_release_metrics(
    probes: &[PurgeFileProbe],
    before_free: Option<u64>,
    after_free: Option<u64>,
) -> SpaceReleaseMetrics {
    diff_local::space_dups::compute_space_release_metrics(probes, before_free, after_free)
}

/// Compute three-metric purge release accounting from file probes.
#[cfg(not(feature = "directory"))]
pub(crate) fn compute_purge_release_metrics(
    probes: &[PurgeFileProbe],
    before_free: Option<u64>,
    after_free: Option<u64>,
) -> SpaceReleaseMetrics {
    let mut deleted_logical_bytes = 0u64;
    let mut freed_allocated_bytes = 0u64;
    let mut all_verified = true;
    let mut groups: BTreeMap<(u64, u64), (u64, u64, u64)> = BTreeMap::new();

    for probe in probes {
        deleted_logical_bytes = deleted_logical_bytes.saturating_add(probe.logical_bytes);
        if probe.link_count == 0 {
            all_verified = false;
            continue;
        }
        match probe.physical_id {
            Some(id) => {
                let entry =
                    groups
                        .entry(id)
                        .or_insert((0, probe.allocated_bytes, probe.link_count));
                entry.0 = entry.0.saturating_add(1);
                entry.1 = entry.1.min(probe.allocated_bytes);
                entry.2 = entry.2.min(probe.link_count);
            }
            None => {
                if probe.link_count == 1 {
                    freed_allocated_bytes =
                        freed_allocated_bytes.saturating_add(probe.allocated_bytes);
                }
            }
        }
    }
    for (_, (removed_count, allocated_bytes, min_link_count)) in groups {
        if removed_count >= min_link_count {
            freed_allocated_bytes = freed_allocated_bytes.saturating_add(allocated_bytes);
        }
    }
    let mut volume_free_delta_bytes = match (before_free, after_free) {
        (Some(before), Some(after)) => {
            let delta = (after as i128) - (before as i128);
            Some(delta.clamp(i64::MIN as i128, i64::MAX as i128) as i64)
        }
        _ => None,
    };
    if !all_verified {
        freed_allocated_bytes = 0;
        volume_free_delta_bytes = None;
    }
    SpaceReleaseMetrics {
        deleted_logical_bytes,
        freed_allocated_bytes,
        volume_free_delta_bytes,
        allocated_bytes_verified: all_verified,
    }
}

/// Remove a file or directory tree without following symlinks or reparse
/// points. Directory trees are verified to contain zero symlinks/reparse
/// points before any deletion begins.
pub(crate) fn remove_path_no_symlink_follow(path: &Path) -> Result<(), String> {
    let meta =
        fs::symlink_metadata(path).map_err(|e| format!("metadata {}: {e}", path.display()))?;
    if is_symlink_or_reparse(&meta) {
        return Err(format!(
            "refusing to remove symlink or reparse point {}",
            path.display()
        ));
    }
    if meta.is_file() {
        return fs::remove_file(path).map_err(|e| format!("remove file {}: {e}", path.display()));
    }
    if !meta.is_dir() {
        return Err(format!(
            "path {} is neither a regular file nor a directory",
            path.display()
        ));
    }

    let mut stack = vec![path.to_path_buf()];
    let mut visited = BTreeSet::new();
    let mut files = Vec::new();
    let mut dirs = Vec::new();
    while let Some(dir) = stack.pop() {
        let canon =
            fs::canonicalize(&dir).map_err(|e| format!("canonicalize {}: {e}", dir.display()))?;
        if !visited.insert(canon) {
            return Err(format!("directory cycle detected at {}", dir.display()));
        }
        dirs.push(dir.clone());
        let mut entries = fs::read_dir(&dir)
            .map_err(|e| format!("read dir {}: {e}", dir.display()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("read dir entry in {}: {e}", dir.display()))?;
        entries.sort_by_key(|entry| entry.path());
        for entry in entries {
            let child = entry.path();
            let child_meta = fs::symlink_metadata(&child)
                .map_err(|e| format!("metadata {}: {e}", child.display()))?;
            if is_symlink_or_reparse(&child_meta) {
                return Err(format!(
                    "refusing to purge tree containing symlink or reparse point {}",
                    child.display()
                ));
            }
            if child_meta.is_dir() {
                stack.push(child);
            } else if child_meta.is_file() {
                files.push(child);
            } else {
                return Err(format!(
                    "refusing to purge unsupported entry {}",
                    child.display()
                ));
            }
        }
    }

    for file in files {
        fs::remove_file(&file).map_err(|e| format!("remove file {}: {e}", file.display()))?;
    }
    dirs.sort_by_key(|dir| std::cmp::Reverse(dir.components().count()));
    for dir in dirs {
        fs::remove_dir(&dir).map_err(|e| format!("remove dir {}: {e}", dir.display()))?;
    }
    Ok(())
}

/// Compute a deterministic confirmation token binding every purge plan item.
pub(crate) fn compute_purge_confirmation_token(items: &[PurgePlanItem]) -> String {
    let mut sorted: Vec<&PurgePlanItem> = items.iter().collect();
    sorted.sort_by(|a, b| {
        (
            a.rel_path.as_str(),
            a.staging_rel.as_str(),
            a.is_dir,
            a.bytes,
            a.expected_revision.as_str(),
        )
            .cmp(&(
                b.rel_path.as_str(),
                b.staging_rel.as_str(),
                b.is_dir,
                b.bytes,
                b.expected_revision.as_str(),
            ))
    });
    let mut buf = Vec::new();
    buf.extend_from_slice(b"diff-sdk/purge-confirmation/1\0");
    buf.extend_from_slice(b"purge\0");
    for item in sorted {
        buf.extend_from_slice(b"I\0");
        buf.extend_from_slice(item.rel_path.as_bytes());
        buf.push(0);
        buf.extend_from_slice(item.staging_rel.as_bytes());
        buf.push(0);
        buf.push(if item.is_dir { b'D' } else { b'F' });
        buf.push(0);
        buf.extend_from_slice(item.bytes.to_string().as_bytes());
        buf.push(0);
        buf.extend_from_slice(item.expected_revision.as_str().as_bytes());
        buf.push(0);
    }
    ContentRevision::of_bytes(&buf).as_str().to_string()
}

/// Copy a staged file or directory tree to a new destination without mutating
/// the source. Symlinks/reparse points anywhere in the tree are rejected, and
/// empty subdirectories are preserved.
pub(crate) fn copy_unverified_path_readonly(
    staged: &Path,
    dest: &Path,
) -> Result<(bool, u64, ContentRevision), String> {
    let staged_meta = fs::symlink_metadata(staged)
        .map_err(|e| format!("metadata staged {}: {e}", staged.display()))?;
    if is_symlink_or_reparse(&staged_meta) {
        return Err(format!(
            "staged path {} is a symlink or reparse point",
            staged.display()
        ));
    }
    if !staged_meta.is_file() && !staged_meta.is_dir() {
        return Err(format!(
            "staged path {} is neither a regular file nor a directory",
            staged.display()
        ));
    }
    if fs::symlink_metadata(dest).is_ok() {
        return Err(format!("destination {} already exists", dest.display()));
    }
    if staged_meta.is_file() {
        if let Some(parent) = dest.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("create destination parent: {e}"))?;
            }
        }
        let bytes = fs::read(staged).map_err(|e| format!("read staged: {e}"))?;
        let revision = ContentRevision::of_bytes(&bytes);
        fs::copy(staged, dest).map_err(|e| format!("copy staged file: {e}"))?;
        return Ok((false, bytes.len() as u64, revision));
    }

    let mut stack = vec![(staged.to_path_buf(), String::new())];
    let mut visited = BTreeSet::new();
    let mut dir_rels = BTreeSet::new();
    let mut file_rels: Vec<(PathBuf, String)> = Vec::new();
    while let Some((dir, rel)) = stack.pop() {
        let canon =
            fs::canonicalize(&dir).map_err(|e| format!("canonicalize {}: {e}", dir.display()))?;
        if !visited.insert(canon) {
            return Err(format!("directory cycle detected at {}", dir.display()));
        }
        let mut entries = fs::read_dir(&dir)
            .map_err(|e| format!("read dir {}: {e}", dir.display()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("read dir entry in {}: {e}", dir.display()))?;
        entries.sort_by_key(|entry| entry.path());
        for entry in entries {
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)
                .map_err(|e| format!("metadata {}: {e}", path.display()))?;
            if is_symlink_or_reparse(&meta) {
                return Err(format!(
                    "staged tree contains symlink or reparse point {}",
                    path.display()
                ));
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let child_rel = if rel.is_empty() {
                name
            } else {
                format!("{rel}/{name}")
            };
            if meta.is_dir() {
                dir_rels.insert(child_rel.clone());
                stack.push((path, child_rel));
            } else if meta.is_file() {
                file_rels.push((path, child_rel));
            } else {
                return Err(format!(
                    "staged tree contains unsupported entry {}",
                    path.display()
                ));
            }
        }
    }
    if fs::symlink_metadata(dest).is_ok() {
        return Err(format!("destination {} already exists", dest.display()));
    }
    fs::create_dir_all(dest).map_err(|e| format!("create destination dir: {e}"))?;
    for rel in &dir_rels {
        fs::create_dir_all(dest.join(rel))
            .map_err(|e| format!("create destination subdir `{rel}`: {e}"))?;
    }
    file_rels.sort_by(|a, b| a.1.cmp(&b.1));
    let mut entries_map = BTreeMap::new();
    let mut copied_bytes = 0u64;
    for (src, rel) in file_rels {
        let dst = dest.join(&rel);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("create destination parent: {e}"))?;
        }
        let bytes = fs::read(&src).map_err(|e| format!("read staged: {e}"))?;
        fs::copy(&src, &dst).map_err(|e| format!("copy staged file: {e}"))?;
        let revision = ContentRevision::of_bytes(&bytes);
        copied_bytes = copied_bytes.saturating_add(bytes.len() as u64);
        entries_map.insert(rel, revision);
    }
    let exported_revision = digest_tree_manifest(&entries_map, &dir_rels);
    Ok((true, copied_bytes, exported_revision))
}

/// Persisted disk-budget snapshot bound to a staging root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetSnapshot {
    /// Schema version tag.
    pub schema_version: String,
    /// Whether staging and originals share one volume.
    pub same_volume: bool,
    /// Budget constraints captured at executor construction.
    pub budget: CleanupBudget,
}

/// Outcome of executing one quarantine step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineOutcome {
    /// Relative path of the quarantined item.
    pub rel_path: String,
    /// Relative path of the item inside the staging root.
    pub staging_rel: String,
    /// Bytes placed into staging.
    pub quarantined_bytes: u64,
    /// Bytes reclaimed from the original volume; `0` on one volume.
    pub reclaimed_bytes: u64,
    /// `true` when this step found the item already quarantined (idempotent).
    pub already_quarantined: bool,
}

/// Outcome of restoring one quarantined item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreOutcome {
    /// Relative path of the restored item.
    pub rel_path: String,
    /// Path the item was restored to (original or alternate).
    pub restored_to: PathBuf,
    /// Bytes restored.
    pub restored_bytes: u64,
    /// `true` when the restore was already applied (idempotent no-op).
    pub already_restored: bool,
    /// `true` when the original path was occupied and an alternate path was used.
    pub used_alternate_path: bool,
    /// `true` when a bytewise restore verification ran and passed.
    pub verified: bool,
}

/// Result of a full executor run (quarantine + undo replay).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunReport {
    /// Per-item quarantine outcomes in execution order.
    pub quarantined: Vec<QuarantineOutcome>,
    /// Total bytes placed into staging.
    pub quarantined_bytes: u64,
    /// Total bytes reclaimed from the original volume.
    pub reclaimed_bytes: u64,
    /// Per-item restore outcomes.
    pub restored: Vec<RestoreOutcome>,
    /// Journal records appended during the run.
    pub journal_appended: usize,
}

// ---------------------------------------------------------------------------
// Path helpers
// ---------------------------------------------------------------------------

/// Normalize a relative path by collapsing `.` components and rejecting
/// traversal outside the root.
fn normalize_rel_path(rel: &str) -> Result<PathBuf, String> {
    let path = Path::new(rel);
    if !path.is_relative() {
        return Err(format!("rel_path `{rel}` must be relative"));
    }
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(part) => out.push(part),
            Component::ParentDir => return Err(format!("rel_path `{rel}` escapes the root")),
            Component::Prefix(_) | Component::RootDir => {
                return Err(format!("rel_path `{rel}` must be relative"))
            }
        }
    }
    if out.as_os_str().is_empty() {
        return Err("rel_path must not be empty".to_string());
    }
    Ok(out)
}

fn canonical_rel_string(path: &Path) -> String {
    path.components()
        .filter_map(|c| match c {
            Component::Normal(part) => Some(part.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

const MAX_WALK_DEPTH: usize = 64;

#[cfg(windows)]
fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

fn now_unix_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Read a file and compute its physical identity via the engine's own
/// blake3-based [`ContentRevision`].
fn digest_file(path: &Path) -> Result<ContentRevision, String> {
    let bytes = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    Ok(ContentRevision::of_bytes(&bytes))
}

/// Compute the physical identity of a directory tree by hashing the sorted
/// `(rel_path, file_digest)` stream deterministically.
fn digest_tree(root: &Path) -> Result<ContentRevision, String> {
    let mut files: Vec<(String, ContentRevision)> = Vec::new();
    let mut visited: HashSet<PathBuf> = HashSet::new();
    collect_tree_files(root, root, 0, &mut visited, &mut files)?;
    files.sort();
    let mut stream = Vec::new();
    for (rel, digest) in &files {
        stream.extend_from_slice(rel.as_bytes());
        stream.push(0);
        stream.extend_from_slice(digest.as_str().as_bytes());
        stream.push(0);
    }
    Ok(ContentRevision::of_bytes(&stream))
}

fn collect_tree_files(
    root: &Path,
    dir: &Path,
    depth: usize,
    visited: &mut HashSet<PathBuf>,
    out: &mut Vec<(String, ContentRevision)>,
) -> Result<(), String> {
    if depth > MAX_WALK_DEPTH {
        return Ok(());
    }
    let identity = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    if !visited.insert(identity) {
        return Ok(());
    }
    let read = fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
    for entry in read {
        let entry = entry.map_err(|e| format!("read_dir entry: {e}"))?;
        let path = entry.path();
        let meta =
            fs::symlink_metadata(&path).map_err(|e| format!("metadata {}: {e}", path.display()))?;
        if is_symlink_or_reparse(&meta) {
            continue;
        }
        if meta.is_dir() {
            if depth < MAX_WALK_DEPTH {
                collect_tree_files(root, &path, depth + 1, visited, out)?;
            }
        } else if meta.is_file() {
            let rel_path = path
                .strip_prefix(root)
                .map_err(|e| format!("strip_prefix: {e}"))?;
            let rel = canonical_rel_string(rel_path);
            out.push((rel, digest_file(&path)?));
        }
    }
    Ok(())
}

/// Observe one cleanup root read-only, recording physical identity, source
/// revision, size, directory flag, and read-only flag for every entry.
///
/// `overrides` lets the caller declare additional read-only paths that the
/// platform permission bits do not express (see [`ReadOnlyOverrides`]).
///
/// # Errors
///
/// Returns an error when the root cannot be walked or an entry cannot be read.
pub fn observe_entries(root: &Path, overrides: &ReadOnlyOverrides) -> Result<Observation, String> {
    if !root.is_dir() {
        return Err(format!(
            "cleanup root {} is not a directory",
            root.display()
        ));
    }
    let mut entries = BTreeMap::new();
    let mut visited: HashSet<PathBuf> = HashSet::new();
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        if depth > MAX_WALK_DEPTH {
            continue;
        }
        let identity = fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
        if !visited.insert(identity) {
            continue;
        }
        let read = fs::read_dir(&dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
        for entry in read {
            let entry = entry.map_err(|e| format!("read_dir entry: {e}"))?;
            let path = entry.path();
            let rel_path = path
                .strip_prefix(root)
                .map_err(|e| format!("strip_prefix: {e}"))?;
            let rel = canonical_rel_string(rel_path);
            let meta = fs::symlink_metadata(&path)
                .map_err(|e| format!("metadata {}: {e}", path.display()))?;
            if is_symlink_or_reparse(&meta) {
                continue;
            }
            let read_only = overrides.contains(&rel) || is_read_only(&path, meta.is_dir());
            if meta.is_dir() {
                let identity = digest_tree(&path)?;
                entries.insert(
                    rel.clone(),
                    ObservedEntry {
                        physical_identity: identity.clone(),
                        source_revision: identity,
                        size_bytes: 0,
                        is_dir: true,
                        read_only,
                    },
                );
                if depth < MAX_WALK_DEPTH {
                    stack.push((path, depth + 1));
                }
            } else if meta.is_file() {
                let identity = digest_file(&path)?;
                entries.insert(
                    rel,
                    ObservedEntry {
                        physical_identity: identity.clone(),
                        source_revision: identity,
                        size_bytes: meta.len(),
                        is_dir: false,
                        read_only,
                    },
                );
            }
        }
    }
    Ok(Observation { entries })
}

fn is_read_only(path: &Path, is_dir: bool) -> bool {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => return false,
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode();
        if is_dir {
            // A directory needs write permission on itself to be removable.
            return mode & 0o200 == 0;
        }
        mode & 0o222 == 0
    }
    #[cfg(not(unix))]
    {
        let _ = (meta, is_dir);
        false
    }
}

/// Compute the canonical manifest digest that binds the planned items.
#[must_use]
pub fn canonical_manifest_digest(request: &CleanupRequest) -> ContentRevision {
    let mut items: Vec<&CleanupItemRequest> = request.items.iter().collect();
    items.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    let mut stream = Vec::new();
    stream.extend_from_slice(CLEANUP_QUARANTINE_SCHEMA.as_bytes());
    stream.push(0);
    for item in items {
        stream.extend_from_slice(item.rel_path.as_bytes());
        stream.push(0);
        stream.extend_from_slice(item.physical_identity.as_str().as_bytes());
        stream.push(0);
        stream.extend_from_slice(item.source_revision.as_str().as_bytes());
        stream.push(0);
        stream.extend_from_slice(&item.declared_bytes.to_le_bytes());
        stream.push(item.exact_match as u8);
        stream.push(item.keep_marked as u8);
    }
    ContentRevision::of_bytes(&stream)
}

// ---------------------------------------------------------------------------
// Preflight planner
// ---------------------------------------------------------------------------

/// Build a dry-run [`CleanupPreflightPlan`] from a request and the current
/// filesystem observation. Pure and read-only: it never writes.
///
/// The plan is executable only when no blocker applies. Blockers are
/// deterministic: authorization first, then per-item hazards in rel-path
/// order, then budget checks.
#[must_use]
pub fn plan_cleanup_preflight(
    request: &CleanupRequest,
    observation: &Observation,
) -> CleanupPreflightPlan {
    let mut blockers: Vec<PreflightBlocker> = Vec::new();
    let mut protected: Vec<ProtectedItem> = Vec::new();
    let mut conflicts: Vec<PreflightConflict> = Vec::new();

    let manifest_digest = canonical_manifest_digest(request);
    let protected_set: BTreeSet<String> = request
        .protected_rel_paths
        .iter()
        .filter_map(|p| normalize_rel_path(p).ok())
        .map(|p| canonical_rel_string(&p))
        .collect();

    // --- Authorization binding ------------------------------------------------
    match &request.authorization {
        None => blockers.push(blocker(
            BlockerCode::MissingAuthorization,
            None,
            "no explicit authorization record was supplied",
        )),
        Some(auth) => {
            if !auth.authorized {
                blockers.push(blocker(
                    BlockerCode::AuthorizationInactive,
                    None,
                    "authorization record is not active",
                ));
            }
            if auth.manifest_digest != manifest_digest {
                blockers.push(blocker(
                    BlockerCode::ManifestDigestMismatch,
                    None,
                    "authorization manifest digest does not bind the planned items",
                ));
            }
            if auth.deadline_unix_seconds <= request.now_unix_seconds {
                blockers.push(blocker(
                    BlockerCode::DeadlineExpired,
                    None,
                    "authorization deadline has passed",
                ));
            }
            if !auth.allowed_actions.iter().any(|a| a == "quarantine") {
                blockers.push(blocker(
                    BlockerCode::ActionNotAllowed,
                    None,
                    "authorization does not permit the `quarantine` action",
                ));
            }
        }
    }

    // --- Per-item hazards ------------------------------------------------------
    let mut sorted_items: Vec<&CleanupItemRequest> = request.items.iter().collect();
    sorted_items.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

    let mut executable_items: Vec<&CleanupItemRequest> = Vec::new();
    for item in sorted_items {
        let rel = &item.rel_path;
        let normalized = match normalize_rel_path(rel) {
            Ok(p) => p,
            Err(e) => {
                blockers.push(blocker(
                    BlockerCode::TargetRenamedOrReplaced,
                    Some(rel.clone()),
                    &e,
                ));
                continue;
            }
        };
        let rel_norm = canonical_rel_string(&normalized);

        if protected_set.contains(&rel_norm) || is_under_protected(&rel_norm, &protected_set) {
            protected.push(ProtectedItem {
                rel_path: rel_norm.clone(),
                reason: ProtectionReason::ProtectedPath.as_str().to_string(),
            });
            continue;
        }
        if item.keep_marked {
            protected.push(ProtectedItem {
                rel_path: rel_norm.clone(),
                reason: ProtectionReason::KeepMarked.as_str().to_string(),
            });
            blockers.push(blocker(
                BlockerCode::KeepMarked,
                Some(rel_norm.clone()),
                "item is keep-marked",
            ));
            continue;
        }
        if !item.exact_match {
            protected.push(ProtectedItem {
                rel_path: rel_norm.clone(),
                reason: ProtectionReason::ApproximateMatch.as_str().to_string(),
            });
            blockers.push(blocker(
                BlockerCode::ApproximateMatch,
                Some(rel_norm.clone()),
                "item match is approximate, not exact",
            ));
            continue;
        }

        let observed = observation.entries.get(&rel_norm);
        match observed {
            None => {
                conflicts.push(PreflightConflict {
                    rel_path: rel_norm.clone(),
                    kind: ConflictKind::ItemMissing.as_str().to_string(),
                    message: "declared item is missing from the filesystem".to_string(),
                });
                blockers.push(blocker(
                    BlockerCode::TargetRenamedOrReplaced,
                    Some(rel_norm.clone()),
                    "declared item is missing (renamed or removed since plan creation)",
                ));
            }
            Some(obs) => {
                if obs.read_only {
                    protected.push(ProtectedItem {
                        rel_path: rel_norm.clone(),
                        reason: ProtectionReason::ReadOnly.as_str().to_string(),
                    });
                    blockers.push(blocker(
                        BlockerCode::ReadOnlyItem,
                        Some(rel_norm.clone()),
                        "item is read-only",
                    ));
                    continue;
                }
                if obs.physical_identity != item.physical_identity
                    || obs.source_revision != item.source_revision
                {
                    conflicts.push(PreflightConflict {
                        rel_path: rel_norm.clone(),
                        kind: ConflictKind::IdentityDrift.as_str().to_string(),
                        message: "physical identity or source revision drifted since plan creation"
                            .to_string(),
                    });
                    blockers.push(blocker(
                        BlockerCode::TargetRenamedOrReplaced,
                        Some(rel_norm.clone()),
                        "target was renamed or replaced since plan creation",
                    ));
                    continue;
                }
                executable_items.push(item);
            }
        }
    }

    // --- Last remaining copy (directory level) --------------------------------
    // An item whose parent directory contains no other observed sibling is the
    // last remaining copy of that content location.
    for item in &executable_items {
        let rel = normalize_rel_path(&item.rel_path).expect("normalized above");
        let rel_norm = canonical_rel_string(&rel);
        if let Some(parent) = rel.parent() {
            let parent_norm = canonical_rel_string(parent);
            let siblings = observation
                .entries
                .keys()
                .filter(|k| {
                    Path::new(k.as_str())
                        .parent()
                        .map(canonical_rel_string)
                        .as_deref()
                        == Some(parent_norm.as_str())
                        && **k != rel_norm
                })
                .count();
            if siblings == 0 {
                protected.push(ProtectedItem {
                    rel_path: rel_norm.clone(),
                    reason: ProtectionReason::LastRemainingCopy.as_str().to_string(),
                });
                blockers.push(blocker(
                    BlockerCode::LastRemainingCopy,
                    Some(rel_norm),
                    "item is the last remaining copy in its directory",
                ));
            }
        }
    }

    // --- Budget checks ---------------------------------------------------------
    let quarantined_bytes: u64 = executable_items.iter().map(|i| i.declared_bytes).sum();
    let reclaimed_bytes = if request.same_volume {
        0
    } else {
        quarantined_bytes
    };
    if request.budget.staging_free_bytes < request.budget.required_staging_free_bytes {
        blockers.push(blocker(
            BlockerCode::InsufficientQuarantineBudget,
            None,
            "staging volume lacks the required quarantine budget",
        ));
    }
    if request.budget.recovery_free_bytes < request.budget.required_recovery_free_bytes {
        blockers.push(blocker(
            BlockerCode::InsufficientRecoveryBudget,
            None,
            "recovery volume lacks the required undo budget",
        ));
    }

    // --- Staging destination occupancy ----------------------------------------
    for item in &executable_items {
        let rel = normalize_rel_path(&item.rel_path).expect("normalized above");
        let staging_rel = canonical_rel_string(&rel);
        if request.staging_root.join(&staging_rel).exists() {
            conflicts.push(PreflightConflict {
                rel_path: staging_rel.clone(),
                kind: ConflictKind::StagingDestinationOccupied
                    .as_str()
                    .to_string(),
                message: "staging root already occupies the planned destination".to_string(),
            });
        }
    }

    // --- Execution order: directories (deepest first) before files ------------
    let mut order_items: Vec<(bool, usize, String, u64)> = executable_items
        .iter()
        .map(|i| {
            let rel = normalize_rel_path(&i.rel_path).expect("normalized above");
            let rel_norm = canonical_rel_string(&rel);
            let is_dir = observation
                .entries
                .get(&rel_norm)
                .map(|o| o.is_dir)
                .unwrap_or(false);
            (
                !is_dir,
                rel.components().count(),
                rel_norm,
                i.declared_bytes,
            )
        })
        .collect();
    order_items.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| a.2.cmp(&b.2))
    });
    let execution_order: Vec<PlannedItem> = order_items
        .into_iter()
        .enumerate()
        .map(|(order, (_, _, rel, size))| PlannedItem {
            rel_path: rel,
            size_bytes: size,
            order,
        })
        .collect();

    let reclaim = ReclaimEstimate {
        quarantined_bytes,
        reclaimed_bytes,
        recovery_cost_bytes: quarantined_bytes,
        journal_overhead_bytes: journal_overhead_estimate(executable_items.len()),
    };

    CleanupPreflightPlan {
        schema_version: CLEANUP_QUARANTINE_SCHEMA.to_string(),
        manifest_digest,
        executable: blockers.is_empty(),
        blockers,
        protected_items: protected,
        conflicts,
        reclaim,
        execution_order,
    }
}

fn blocker(code: BlockerCode, rel_path: Option<String>, message: &str) -> PreflightBlocker {
    PreflightBlocker {
        code: code.as_str().to_string(),
        rel_path,
        message: message.to_string(),
    }
}

fn journal_overhead_estimate(item_count: usize) -> u64 {
    // Conservative per-record overhead: sequence + kind + paths + flags.
    (item_count as u64) * 256
}

fn is_under_protected(rel_norm: &str, protected_set: &BTreeSet<String>) -> bool {
    protected_set
        .iter()
        .any(|p| Path::new(rel_norm).starts_with(Path::new(p)))
}

// ---------------------------------------------------------------------------
// Sandbox quarantine executor
// ---------------------------------------------------------------------------

/// Sandbox executor that isolates confirmed items into a staging root with a
/// structured journal, resume support, idempotent undos, and bit-for-bit
/// restore verification.
pub struct QuarantineSandboxExecutor {
    cleanup_root: PathBuf,
    staging_root: PathBuf,
    journal_dir: PathBuf,
    journal_path: PathBuf,
    journal: Journal,
    budget: BudgetSnapshot,
    cancelled: bool,
    /// Relative paths that must never be quarantined (read-only defense).
    read_only: ReadOnlyOverrides,
    /// Relative paths in the staging root that are not journaled (concurrent
    /// new siblings); the executor never overwrites these.
    protected_siblings: BTreeSet<String>,
}

impl QuarantineSandboxExecutor {
    /// Open (or create) the executor for one staging root, loading any
    /// existing journal and budget snapshot for interrupted resume.
    ///
    /// `read_only` lists relative paths that must never be quarantined
    /// (defense in depth beyond the preflight plan).
    ///
    /// # Errors
    ///
    /// Returns an error when the staging root cannot be created or an
    /// existing journal/budget file is unreadable or corrupt.
    pub fn open(
        cleanup_root: &Path,
        staging_root: &Path,
        budget: BudgetSnapshot,
        read_only: ReadOnlyOverrides,
    ) -> Result<Self, String> {
        fs::create_dir_all(staging_root)
            .map_err(|e| format!("create staging root {}: {e}", staging_root.display()))?;
        let journal_dir = staging_root.join(JOURNAL_DIR_NAME);
        fs::create_dir_all(&journal_dir).map_err(|e| format!("create journal dir: {e}"))?;
        let journal_path = journal_dir.join(JOURNAL_FILE_NAME);
        let budget_path = journal_dir.join(BUDGET_FILE_NAME);

        let journal = if journal_path.exists() {
            let raw =
                fs::read_to_string(&journal_path).map_err(|e| format!("read journal: {e}"))?;
            serde_json::from_str::<Journal>(&raw).map_err(|e| format!("decode journal: {e}"))?
        } else {
            Journal {
                schema_version: CLEANUP_QUARANTINE_SCHEMA.to_string(),
                next_sequence: 1,
                records: Vec::new(),
            }
        };

        // Persist the budget snapshot so a resumed run uses the same budgets.
        if budget_path.exists() {
            let raw = fs::read_to_string(&budget_path)
                .map_err(|e| format!("read budget snapshot: {e}"))?;
            let existing: BudgetSnapshot =
                serde_json::from_str(&raw).map_err(|e| format!("decode budget snapshot: {e}"))?;
            if existing.budget != budget.budget {
                return Err(
                    "staging root already has a different budget snapshot; refusing to mix budgets"
                        .to_string(),
                );
            }
        } else {
            let raw = serde_json::to_string_pretty(&budget)
                .map_err(|e| format!("encode budget snapshot: {e}"))?;
            fs::write(&budget_path, raw.as_bytes())
                .map_err(|e| format!("write budget snapshot: {e}"))?;
        }

        let mut executor = Self {
            cleanup_root: cleanup_root.to_path_buf(),
            staging_root: staging_root.to_path_buf(),
            journal_dir,
            journal_path,
            journal,
            budget,
            cancelled: false,
            read_only,
            protected_siblings: BTreeSet::new(),
        };
        executor.scan_protected_siblings()?;
        Ok(executor)
    }

    /// The staging root this executor isolates items into.
    #[must_use]
    pub fn staging_root(&self) -> &Path {
        &self.staging_root
    }

    /// The cleanup root this executor reads originals from.
    #[must_use]
    pub fn cleanup_root(&self) -> &Path {
        &self.cleanup_root
    }

    /// A snapshot of the current journal (for inspection and resume checks).
    #[must_use]
    pub fn journal(&self) -> &Journal {
        &self.journal
    }

    /// Request cancellation; the executor stops between items, leaving
    /// already-quarantined items intact and resumable.
    pub fn cancel(&mut self) {
        self.cancelled = true;
    }

    /// Whether cancellation has been requested.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancelled
    }

    /// Relative paths in the staging root that are not journaled and must
    /// never be overwritten by quarantine or restore.
    #[must_use]
    pub fn protected_siblings(&self) -> &BTreeSet<String> {
        &self.protected_siblings
    }

    /// Persist the journal to disk (atomic rewrite via a sibling temp file).
    fn flush_journal(&self) -> Result<(), String> {
        let raw = serde_json::to_string_pretty(&self.journal)
            .map_err(|e| format!("encode journal: {e}"))?;
        let tmp = self.journal_path.with_extension("json.tmp");
        fs::write(&tmp, raw.as_bytes()).map_err(|e| format!("write journal temp: {e}"))?;
        fs::rename(&tmp, &self.journal_path).map_err(|e| format!("rename journal: {e}"))?;
        Ok(())
    }

    /// Re-scan the staging root for concurrent new siblings that were never
    /// journaled, so they are never overwritten.
    fn scan_protected_siblings(&mut self) -> Result<(), String> {
        self.protected_siblings.clear();
        let journaled: BTreeSet<String> = self
            .journal
            .records
            .iter()
            .filter_map(|r| r.staging_rel.clone())
            .collect();
        let mut visited: HashSet<PathBuf> = HashSet::new();
        let mut stack = vec![(self.staging_root.clone(), 0usize)];
        while let Some((dir, depth)) = stack.pop() {
            if depth > MAX_WALK_DEPTH {
                continue;
            }
            let identity = fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
            if !visited.insert(identity) {
                continue;
            }
            let read =
                fs::read_dir(&dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
            for entry in read {
                let entry = entry.map_err(|e| format!("read_dir entry: {e}"))?;
                let path = entry.path();
                let name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                if path == self.journal_dir || name == JOURNAL_DIR_NAME {
                    continue;
                }
                let rel_path = path
                    .strip_prefix(&self.staging_root)
                    .map_err(|e| format!("strip_prefix: {e}"))?;
                let rel = canonical_rel_string(rel_path);
                let meta = fs::symlink_metadata(&path)
                    .map_err(|e| format!("metadata {}: {e}", path.display()))?;
                if is_symlink_or_reparse(&meta) {
                    continue;
                }
                if meta.is_dir() {
                    if depth < MAX_WALK_DEPTH {
                        stack.push((path, depth + 1));
                    }
                } else if !journaled.contains(&rel) {
                    self.protected_siblings.insert(rel);
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn append_record_with_revision(
        &mut self,
        kind: JournalRecordKind,
        rel_path: &str,
        staging_rel: Option<String>,
        bytes: u64,
        cross_volume: bool,
        is_dir: bool,
        tree_entries: BTreeMap<String, ContentRevision>,
        tree_dirs: BTreeSet<String>,
        original_revision: Option<ContentRevision>,
        restored_to: Option<String>,
    ) -> Result<u64, String> {
        let sequence = self.journal.next_sequence;
        self.journal.next_sequence += 1;
        self.journal.records.push(JournalRecord {
            sequence,
            kind,
            rel_path: rel_path.to_string(),
            staging_rel,
            bytes,
            cross_volume,
            is_dir,
            undone: false,
            recorded_unix_seconds: now_unix_seconds(),
            tree_entries,
            tree_dirs,
            original_revision,
            restored_to,
        });
        self.flush_journal()?;
        Ok(sequence)
    }

    /// Find the active (not undone) quarantine record for `rel_path`. Only the
    /// latest non-undone record counts, so restored or purged items are no
    /// longer active quarantines.
    fn active_quarantine(&self, rel_path: &str) -> Option<&JournalRecord> {
        self.journal
            .records
            .iter()
            .rev()
            .find(|r| r.rel_path == rel_path && !r.undone)
            .filter(|r| r.kind == JournalRecordKind::Quarantined)
    }

    /// Find the active (not undone) restore record for `rel_path`. Only the
    /// latest non-undone record counts.
    fn active_restore(&self, rel_path: &str) -> Option<&JournalRecord> {
        self.journal
            .records
            .iter()
            .rev()
            .find(|r| r.rel_path == rel_path && !r.undone)
            .filter(|r| {
                matches!(
                    r.kind,
                    JournalRecordKind::Restored | JournalRecordKind::RestoredAlternate
                )
            })
    }

    /// Return `true` when the latest non-undone record for `rel_path` is a
    /// purge record.
    fn is_purged(&self, rel_path: &str) -> bool {
        self.journal
            .records
            .iter()
            .rev()
            .find(|r| r.rel_path == rel_path && !r.undone)
            .is_some_and(|r| r.kind == JournalRecordKind::Purged)
    }

    /// Quarantine one item into the staging root.
    ///
    /// Files are moved (same volume) or copied-then-deleted (cross volume);
    /// directories are isolated recursively. Concurrent new siblings in the
    /// staging root are never overwritten. Re-quarantining an already
    /// quarantined item is an idempotent no-op.
    ///
    /// # Errors
    ///
    /// Returns an error when the original cannot be read, the staging
    /// destination is occupied by a non-journaled sibling, or a move/copy
    /// fails. The journal is flushed before and after each step so an
    /// interrupted run resumes cleanly.
    pub fn quarantine_item(&mut self, rel_path: &str) -> Result<QuarantineOutcome, String> {
        if self.cancelled {
            return Err("executor is cancelled".to_string());
        }
        let rel = normalize_rel_path(rel_path)?;
        let rel_norm = canonical_rel_string(&rel);
        if self.read_only.contains(&rel_norm) {
            return Err(format!(
                "item `{rel_norm}` is read-only and must not be quarantined"
            ));
        }
        // Idempotent: already quarantined and not yet undone.
        if let Some(record) = self.active_quarantine(&rel_norm) {
            let staging_rel = record
                .staging_rel
                .clone()
                .unwrap_or_else(|| rel_norm.clone());
            return Ok(QuarantineOutcome {
                rel_path: rel_norm,
                staging_rel,
                quarantined_bytes: record.bytes,
                reclaimed_bytes: if self.budget.same_volume {
                    0
                } else {
                    record.bytes
                },
                already_quarantined: true,
            });
        }
        let original = self.cleanup_root.join(&rel);
        if !original.exists() {
            return Err(format!("original {} does not exist", original.display()));
        }
        let original_meta = fs::symlink_metadata(&original)
            .map_err(|e| format!("metadata {}: {e}", original.display()))?;
        if is_symlink_or_reparse(&original_meta) {
            return Err(format!(
                "symlink or reparse point {} is not supported for quarantine",
                original.display()
            ));
        }
        let is_dir = original_meta.is_dir();

        // Capture the recursive directory manifest from the original BEFORE
        // any bytes are moved into staging so restore can prove integrity.
        let (tree_entries, tree_dirs) = if is_dir {
            capture_tree_manifest(&original)?
        } else {
            (BTreeMap::new(), BTreeSet::new())
        };
        let bytes = if is_dir {
            tree_size(&original)?
        } else {
            file_size(&original)?
        };
        let original_revision = if is_dir {
            Some(digest_tree_manifest(&tree_entries, &tree_dirs))
        } else {
            let file = fs::File::open(&original)
                .map_err(|e| format!("open original {}: {e}", original.display()))?;
            Some(
                ContentRevision::of_reader(file)
                    .map_err(|e| format!("revision {}: {e}", original.display()))?,
            )
        };

        let staging_rel = self.reserve_staging_destination(&rel_norm)?;
        let staging_dest = self.staging_root.join(&staging_rel);
        if let Some(parent) = staging_dest.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("create staging parent: {e}"))?;
        }

        // Write the intent record first so an interrupted move is resumable.
        self.append_record_with_revision(
            JournalRecordKind::Quarantined,
            &rel_norm,
            Some(staging_rel.clone()),
            bytes,
            !self.budget.same_volume,
            is_dir,
            tree_entries,
            tree_dirs,
            original_revision,
            None,
        )?;

        if is_dir {
            quarantine_tree(&original, &staging_dest, &self.protected_siblings)?;
            fs::remove_dir_all(&original)
                .map_err(|e| format!("remove original dir {}: {e}", original.display()))?;
        } else if self.budget.same_volume {
            fs::rename(&original, &staging_dest)
                .map_err(|e| format!("rename into staging: {e}"))?;
        } else {
            fs::copy(&original, &staging_dest).map_err(|e| format!("copy into staging: {e}"))?;
            fs::remove_file(&original).map_err(|e| format!("remove original file: {e}"))?;
        }

        let quarantined_bytes = bytes;
        let reclaimed_bytes = if self.budget.same_volume {
            0
        } else {
            quarantined_bytes
        };
        Ok(QuarantineOutcome {
            rel_path: rel_norm,
            staging_rel,
            quarantined_bytes,
            reclaimed_bytes,
            already_quarantined: false,
        })
    }

    /// Quarantine every item in a plan's execution order, stopping cleanly on
    /// cancellation. Returns a run report.
    ///
    /// # Errors
    ///
    /// Propagates errors from [`quarantine_item`](Self::quarantine_item).
    pub fn quarantine_plan(&mut self, plan: &CleanupPreflightPlan) -> Result<RunReport, String> {
        if !plan.executable {
            return Err("plan is not executable; refusing to quarantine".to_string());
        }
        let mut quarantined = Vec::new();
        let mut quarantined_bytes = 0u64;
        let mut reclaimed_bytes = 0u64;
        for item in &plan.execution_order {
            if self.cancelled {
                break;
            }
            let outcome = self.quarantine_item(&item.rel_path)?;
            quarantined_bytes = quarantined_bytes.saturating_add(outcome.quarantined_bytes);
            reclaimed_bytes = reclaimed_bytes.saturating_add(outcome.reclaimed_bytes);
            quarantined.push(outcome);
        }
        Ok(RunReport {
            quarantined,
            quarantined_bytes,
            reclaimed_bytes,
            restored: Vec::new(),
            journal_appended: self.journal.records.len(),
        })
    }

    /// Restore one quarantined item to its original path, or to an alternate
    /// path when the original is occupied. Restores are verified bytewise
    /// through [`crate::compare`] and are idempotent.
    ///
    /// # Errors
    ///
    /// Returns an error when the item was never quarantined, the staged bytes
    /// are missing, the alternate path is occupied, or verification fails.
    pub fn restore_item(
        &mut self,
        rel_path: &str,
        alternate_path: Option<&Path>,
    ) -> Result<RestoreOutcome, String> {
        if self.cancelled {
            return Err("executor is cancelled".to_string());
        }
        let rel = normalize_rel_path(rel_path)?;
        let rel_norm = canonical_rel_string(&rel);
        if self.is_purged(&rel_norm) {
            return Err(format!(
                "item `{rel_norm}` was already purged from quarantine"
            ));
        }

        // Idempotent: an active restore record already exists.
        if let Some(record) = self.active_restore(&rel_norm) {
            let target = record
                .restored_to
                .as_deref()
                .map(PathBuf::from)
                .unwrap_or_else(|| self.cleanup_root.join(&rel));
            let verified = match fs::symlink_metadata(&target) {
                Ok(meta) if !is_symlink_or_reparse(&meta) => {
                    if record.is_dir {
                        if meta.is_dir() {
                            let (entries, dirs) = capture_tree_manifest(&target)?;
                            entries == record.tree_entries
                                && dirs == record.tree_dirs
                                && (!(entries.is_empty() && dirs.is_empty())
                                    || record.original_revision.as_ref()
                                        == Some(&digest_tree_manifest(&entries, &dirs)))
                        } else {
                            false
                        }
                    } else if meta.is_file() {
                        match record.original_revision.as_ref() {
                            Some(expected) => {
                                let file = fs::File::open(&target)
                                    .map_err(|e| format!("open restored: {e}"))?;
                                ContentRevision::of_reader(file)
                                    .map_err(|e| format!("revision restored: {e}"))?
                                    == *expected
                            }
                            None => false,
                        }
                    } else {
                        false
                    }
                }
                _ => false,
            };
            if !verified {
                return Err(format!(
                    "recorded restore for `{rel_norm}` cannot be verified"
                ));
            }
            return Ok(RestoreOutcome {
                rel_path: rel_norm,
                restored_to: target,
                restored_bytes: record.bytes,
                already_restored: true,
                used_alternate_path: record.kind == JournalRecordKind::RestoredAlternate,
                verified: true,
            });
        }

        let quarantine = self
            .active_quarantine(&rel_norm)
            .ok_or_else(|| format!("no active quarantine for `{rel_norm}`"))?;
        let staging_rel = quarantine
            .staging_rel
            .clone()
            .unwrap_or_else(|| rel_norm.clone());
        let staged = self.staging_root.join(&staging_rel);
        if !staged.exists() {
            return Err(format!("staged item {} is missing", staged.display()));
        }
        let is_dir = quarantine.is_dir;
        let journal_tree_entries = quarantine.tree_entries.clone();
        let journal_tree_dirs = quarantine.tree_dirs.clone();
        let original_revision = quarantine.original_revision.clone();
        let staged_bytes = if is_dir {
            tree_size(&staged)?
        } else {
            file_size(&staged)?
        };

        let original = self.cleanup_root.join(&rel);
        let (target, used_alternate) = if original.exists() {
            match alternate_path {
                Some(alt) => {
                    let alt_normalized = alt.to_path_buf();
                    if alt_normalized.exists() {
                        return Err(format!(
                            "alternate path {} is occupied",
                            alt_normalized.display()
                        ));
                    }
                    (alt_normalized, true)
                }
                None => {
                    return Err(format!(
                        "original path {} is occupied and no alternate path was given",
                        original.display()
                    ))
                }
            }
        } else {
            (original.clone(), false)
        };

        // Read both sides before moving so verification can compare bytes.
        let staged_snapshot = if is_dir {
            Vec::new()
        } else {
            fs::read(&staged).map_err(|e| format!("read staged: {e}"))?
        };
        if !is_dir {
            let expected = original_revision.as_ref().ok_or_else(|| {
                format!("legacy quarantine for `{rel_norm}` has no original revision")
            })?;
            let staged_file = fs::File::open(&staged).map_err(|e| format!("open staged: {e}"))?;
            let staged_revision = ContentRevision::of_reader(staged_file)
                .map_err(|e| format!("revision staged: {e}"))?;
            if &staged_revision != expected {
                return Err(format!(
                    "staged item for `{rel_norm}` does not match original revision"
                ));
            }
        }
        // Complete pre-move byte snapshot of a staged directory tree.
        let (staged_tree_files, staged_tree_dirs) = if is_dir {
            let scan = scan_tree_bytes(&staged)
                .map_err(|e| format!("restore verification failed for `{rel_norm}`: {e}"))?
                .ok_or_else(|| {
                    format!(
                        "restore verification failed for `{rel_norm}`: staged directory tree \
                         contains unsupported entries or is missing"
                    )
                })?;
            (scan.files, scan.dirs)
        } else {
            (BTreeMap::new(), BTreeSet::new())
        };
        let staged_tree_entries: BTreeMap<String, ContentRevision> = staged_tree_files
            .iter()
            .map(|(rel, bytes)| (rel.clone(), ContentRevision::of_bytes(bytes)))
            .collect();
        let empty_tree_digest = digest_tree_manifest(&BTreeMap::new(), &BTreeSet::new());
        let journal_manifest_present =
            !journal_tree_entries.is_empty() || !journal_tree_dirs.is_empty();
        if is_dir {
            if journal_manifest_present {
                // Tampering inside quarantine staging must fail BEFORE any move.
                if staged_tree_dirs != journal_tree_dirs
                    || staged_tree_entries != journal_tree_entries
                {
                    return Err(format!(
                        "restore verification failed for `{rel_norm}`: staged directory tree \
                         does not match the journaled quarantine manifest"
                    ));
                }
                if let Some(expected) = &original_revision {
                    if digest_tree_manifest(&staged_tree_entries, &staged_tree_dirs) != *expected {
                        return Err(format!(
                            "restore verification failed for `{rel_norm}`: staged directory \
                             tree does not match the original revision"
                        ));
                    }
                }
            } else {
                // Empty legacy quarantines have no manifest proof and must fail closed
                // unless the original revision proves an intentionally empty tree.
                let legacy_empty_ok = original_revision.as_ref() == Some(&empty_tree_digest)
                    && staged_tree_entries.is_empty()
                    && staged_tree_dirs.is_empty();
                if !legacy_empty_ok {
                    return Err(format!(
                        "legacy quarantine for `{rel_norm}` has no directory manifest"
                    ));
                }
            }
        }

        // Record the manifest that later verify_restored_item checks on disk.
        let (record_tree_entries, record_tree_dirs) = if is_dir {
            if journal_manifest_present {
                (journal_tree_entries.clone(), journal_tree_dirs.clone())
            } else {
                (BTreeMap::new(), BTreeSet::new())
            }
        } else {
            (BTreeMap::new(), BTreeSet::new())
        };

        // Record the intent before moving so an interrupted restore replays.
        let kind = if used_alternate {
            JournalRecordKind::RestoredAlternate
        } else {
            JournalRecordKind::Restored
        };
        self.append_record_with_revision(
            kind,
            &rel_norm,
            Some(staging_rel.clone()),
            staged_bytes,
            false,
            is_dir,
            record_tree_entries,
            record_tree_dirs,
            original_revision.clone(),
            Some(target.to_string_lossy().into_owned()),
        )?;

        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("create restore parent: {e}"))?;
        }
        move_path(&staged, &target)?;

        // Bytewise verification through the SDK compare oracle. For files the
        // snapshot was taken before the move and the restored file is also
        // checked against the original revision; for directories the pre-move
        // byte snapshot is compared recursively against the restored tree.
        let verified = if is_dir {
            verify_tree_restore(
                &target,
                &staged_tree_files,
                &staged_tree_dirs,
                &journal_tree_entries,
                &journal_tree_dirs,
            )
            .map_err(|e| format!("restore verification failed for `{rel_norm}`: {e}"))?
        } else {
            let exact_ok = verify_restore_bit_for_bit(&target, &staged_snapshot)?;
            let expected = original_revision.as_ref().ok_or_else(|| {
                format!("legacy quarantine for `{rel_norm}` has no original revision")
            })?;
            let restored_file =
                fs::File::open(&target).map_err(|e| format!("open restored: {e}"))?;
            let restored_revision = ContentRevision::of_reader(restored_file)
                .map_err(|e| format!("revision restored: {e}"))?;
            exact_ok && &restored_revision == expected
        };
        if !verified {
            return Err(format!("restore verification failed for `{rel_norm}`"));
        }

        Ok(RestoreOutcome {
            rel_path: rel_norm,
            restored_to: target,
            restored_bytes: staged_bytes,
            already_restored: false,
            used_alternate_path: used_alternate,
            verified,
        })
    }

    /// Replay every not-yet-restored quarantine, completing an interrupted
    /// restore run. Items already back at their original path are marked done
    /// idempotently; items restored to an alternate path are left in place.
    ///
    /// # Errors
    ///
    /// Propagates errors from [`restore_item`](Self::restore_item).
    pub fn resume_interrupted_restores(&mut self) -> Result<Vec<RestoreOutcome>, String> {
        let pending: Vec<String> = self
            .journal
            .records
            .iter()
            .filter(|r| {
                r.kind == JournalRecordKind::Quarantined
                    && !r.undone
                    && self.active_restore(&r.rel_path).is_none()
                    && self.active_quarantine(&r.rel_path).is_some()
            })
            .map(|r| r.rel_path.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let mut outcomes = Vec::new();
        for rel in pending {
            if self.cancelled {
                break;
            }
            if self.cleanup_root.join(&rel).exists() {
                let record = self
                    .active_quarantine(&rel)
                    .ok_or_else(|| format!("no active quarantine for `{rel}`"))?;
                let staged_rel = record
                    .staging_rel
                    .clone()
                    .unwrap_or_else(|| rel.to_string());
                let staged = self.staging_root.join(staged_rel);
                if staged.exists() {
                    return Err(format!(
                        "original path {} is occupied; restore must not overwrite it",
                        self.cleanup_root.join(&rel).display()
                    ));
                }
                let original = self.cleanup_root.join(&rel);
                let verified = if record.is_dir {
                    let (entries, dirs) = capture_tree_manifest(&original)?;
                    let manifest_proof = !record.tree_entries.is_empty()
                        || !record.tree_dirs.is_empty()
                        || record.original_revision.as_ref()
                            == Some(&digest_tree_manifest(&BTreeMap::new(), &BTreeSet::new()));
                    manifest_proof && entries == record.tree_entries && dirs == record.tree_dirs
                } else {
                    let expected = record.original_revision.as_ref().ok_or_else(|| {
                        format!("legacy quarantine for `{rel}` has no original revision")
                    })?;
                    let file =
                        fs::File::open(&original).map_err(|e| format!("open restored: {e}"))?;
                    let revision = ContentRevision::of_reader(file)
                        .map_err(|e| format!("revision restored: {e}"))?;
                    &revision == expected
                };
                if !verified {
                    return Err(format!(
                        "restore for `{rel}` cannot be verified at the original path"
                    ));
                }
                self.append_restore_done_record(&rel)?;
                continue;
            }
            outcomes.push(self.restore_item(&rel, None)?);
        }
        Ok(outcomes)
    }

    /// Append a `Restored` journal record marking `rel_path` as restored to
    /// its original path without moving any bytes (used when a resume finds
    /// the item already back in place).
    fn append_restore_done_record(&mut self, rel_path: &str) -> Result<(), String> {
        let (bytes, is_dir, tree_entries, tree_dirs, original_revision) =
            match self.active_quarantine(rel_path) {
                Some(record) => (
                    record.bytes,
                    record.is_dir,
                    record.tree_entries.clone(),
                    record.tree_dirs.clone(),
                    record.original_revision.clone(),
                ),
                None => (0, false, BTreeMap::new(), BTreeSet::new(), None),
            };
        self.append_record_with_revision(
            JournalRecordKind::Restored,
            rel_path,
            None,
            bytes,
            false,
            is_dir,
            tree_entries,
            tree_dirs,
            original_revision,
            Some(
                self.cleanup_root
                    .join(rel_path)
                    .to_string_lossy()
                    .into_owned(),
            ),
        )
        .map(|_| ())
    }

    /// Verify the restored directory tree for `rel_path` on disk against the
    /// manifest recorded in the journal (the latest restore record, falling
    /// back to the quarantine record).
    ///
    /// Returns `Ok(false)` when the restored directory is missing or contains
    /// a modified, deleted or injected file, or has missing/injected
    /// subdirectories. Returns an error when no record exists for `rel_path`,
    /// the item is not a directory tree, or it was restored to an alternate
    /// path (which cannot be resolved from `rel_path` alone).
    ///
    /// # Errors
    ///
    /// Returns an error when the manifest cannot be resolved or the
    /// filesystem cannot be walked.
    pub fn verify_restored_item(&self, rel_path: &str) -> Result<bool, String> {
        let rel = normalize_rel_path(rel_path)?;
        let rel_norm = canonical_rel_string(&rel);
        if self.is_purged(&rel_norm) {
            return Err(format!("item `{rel_norm}` was purged from quarantine"));
        }

        let mut latest_dir_record: Option<&JournalRecord> = None;
        let mut latest_manifest_record: Option<&JournalRecord> = None;
        let mut any_record = false;
        for record in self.journal.records.iter().rev() {
            if record.rel_path != rel_norm || record.undone {
                continue;
            }
            if !matches!(
                record.kind,
                JournalRecordKind::Quarantined
                    | JournalRecordKind::Restored
                    | JournalRecordKind::RestoredAlternate
            ) {
                continue;
            }
            any_record = true;
            if !record.is_dir {
                continue;
            }
            if latest_dir_record.is_none() {
                latest_dir_record = Some(record);
            }
            if !record.tree_entries.is_empty() || !record.tree_dirs.is_empty() {
                latest_manifest_record = Some(record);
                break;
            }
        }
        if !any_record {
            return Err(format!("no quarantine or restore record for `{rel_norm}`"));
        }
        let Some(latest) = latest_dir_record else {
            return Err(format!(
                "item `{rel_norm}` is not a directory tree and has no tree manifest"
            ));
        };
        if latest.kind == JournalRecordKind::RestoredAlternate {
            return Err(format!(
                "item `{rel_norm}` was restored to an alternate path; cannot verify by \
                 relative path alone"
            ));
        }
        let manifest = latest_manifest_record.unwrap_or(latest);
        let target = self.cleanup_root.join(&rel);
        verify_tree_manifest(&target, &manifest.tree_entries, &manifest.tree_dirs)
    }

    /// Export an unverified copy of a quarantined item out of staging.
    ///
    /// # Errors
    ///
    /// Returns an error when the executor is cancelled, the item is not
    /// actively quarantined, the staging source is missing or a symlink, or
    /// the destination is occupied or points into quarantine storage.
    pub fn save_unverified_copy(
        &self,
        rel_path: &str,
        dest_path: &Path,
    ) -> Result<UnverifiedCopyReceipt, String> {
        if self.cancelled {
            return Err("executor is cancelled".to_string());
        }
        let rel = normalize_rel_path(rel_path)?;
        let rel_norm = canonical_rel_string(&rel);
        let quarantine = self
            .active_quarantine(&rel_norm)
            .ok_or_else(|| format!("no active quarantine for `{rel_norm}`"))?;
        let staging_rel = quarantine
            .staging_rel
            .clone()
            .unwrap_or_else(|| rel_norm.clone());
        let staged = self.staging_root.join(&staging_rel);
        let meta = fs::symlink_metadata(&staged)
            .map_err(|e| format!("staged item {} is missing: {e}", staged.display()))?;
        if is_symlink_or_reparse(&meta) {
            return Err(format!(
                "staged item {} is a symlink or reparse point",
                staged.display()
            ));
        }
        if fs::symlink_metadata(dest_path).is_ok() {
            return Err(format!(
                "destination {} already exists",
                dest_path.display()
            ));
        }
        let same_target = |candidate: &Path, reference: &Path| -> bool {
            if candidate == reference {
                return true;
            }
            let (Some(candidate_parent), Some(reference_parent)) =
                (candidate.parent(), reference.parent())
            else {
                return false;
            };
            if candidate.file_name() != reference.file_name() {
                return false;
            }
            match (
                fs::canonicalize(candidate_parent),
                fs::canonicalize(reference_parent),
            ) {
                (Ok(left), Ok(right)) => left == right,
                _ => false,
            }
        };
        let original = self.cleanup_root.join(&rel);
        if same_target(dest_path, &original) {
            return Err(format!(
                "destination {} targets the cleanup root item",
                dest_path.display()
            ));
        }
        let inside_staged = {
            if dest_path == staged.as_path() || dest_path.starts_with(&staged) {
                true
            } else {
                match (
                    fs::canonicalize(dest_path.parent().unwrap_or(dest_path)),
                    fs::canonicalize(&staged),
                ) {
                    (Ok(dest_parent), Ok(staged_canon)) => dest_parent.starts_with(&staged_canon),
                    _ => false,
                }
            }
        };
        if inside_staged {
            return Err(format!(
                "destination {} targets the quarantine staging item",
                dest_path.display()
            ));
        }
        let (is_dir, copied_bytes, exported_revision) =
            copy_unverified_path_readonly(&staged, dest_path)?;
        Ok(UnverifiedCopyReceipt {
            rel_path: rel_norm.clone(),
            destination: dest_path.to_path_buf(),
            is_dir,
            copied_bytes,
            verified_against_original: false,
            provenance_note: format!(
                "unverified copy exported from quarantine staging `{staging_rel}` for \
                 `{rel_norm}`; not verified against original pre-quarantine revision"
            ),
            exported_revision,
        })
    }

    /// Build a deterministic purge plan without deleting anything.
    ///
    /// # Errors
    ///
    /// Returns an error when the executor is cancelled, no active quarantine
    /// item matches the requested paths, or a staged item cannot be verified.
    pub fn prepare_purge(&self, rel_paths: Option<&[String]>) -> Result<PurgePlan, String> {
        if self.cancelled {
            return Err("executor is cancelled".to_string());
        }
        let targets: BTreeSet<String> = match rel_paths {
            None => self
                .journal
                .records
                .iter()
                .filter(|r| self.active_quarantine(&r.rel_path).is_some())
                .map(|r| r.rel_path.clone())
                .collect(),
            Some(paths) => {
                if paths.is_empty() {
                    return Err("purge requires at least one path".to_string());
                }
                let mut set = BTreeSet::new();
                for raw in paths {
                    let rel = normalize_rel_path(raw)?;
                    let norm = canonical_rel_string(&rel);
                    if self.active_quarantine(&norm).is_none() {
                        return Err(format!("no active quarantine for `{norm}`"));
                    }
                    set.insert(norm);
                }
                set
            }
        };
        if targets.is_empty() {
            return Err("no active quarantine items to purge".to_string());
        }
        let mut items = Vec::with_capacity(targets.len());
        for rel_norm in targets {
            let (staging_rel, is_dir, journal_tree_entries, journal_tree_dirs, original_revision) =
                match self.active_quarantine(&rel_norm) {
                    Some(record) => (
                        record
                            .staging_rel
                            .clone()
                            .unwrap_or_else(|| rel_norm.clone()),
                        record.is_dir,
                        record.tree_entries.clone(),
                        record.tree_dirs.clone(),
                        record.original_revision.clone(),
                    ),
                    None => {
                        return Err(format!("no active quarantine for `{rel_norm}`"));
                    }
                };
            let staged = self.staging_root.join(&staging_rel);
            let meta = fs::symlink_metadata(&staged)
                .map_err(|e| format!("staged item {} is missing: {e}", staged.display()))?;
            if is_symlink_or_reparse(&meta) {
                return Err(format!(
                    "staged item {} is a symlink or reparse point",
                    staged.display()
                ));
            }
            if is_dir && !meta.is_dir() {
                return Err(format!(
                    "staged item {} is not a directory",
                    staged.display()
                ));
            }
            if !is_dir && !meta.is_file() {
                return Err(format!("staged item {} is not a file", staged.display()));
            }
            let (expected_revision, bytes) = if is_dir {
                let (entries, dirs) = capture_tree_manifest(&staged)?;
                let journal_manifest_present =
                    !journal_tree_entries.is_empty() || !journal_tree_dirs.is_empty();
                if journal_manifest_present
                    && (entries != journal_tree_entries || dirs != journal_tree_dirs)
                {
                    return Err(format!(
                        "staged directory tree for `{rel_norm}` does not match journal manifest"
                    ));
                }
                let revision = digest_tree_manifest(&entries, &dirs);
                if let Some(expected) = &original_revision {
                    if &revision != expected {
                        return Err(format!(
                            "staged directory tree for `{rel_norm}` does not match original \
                             revision"
                        ));
                    }
                }
                (revision, tree_size(&staged)?)
            } else {
                let revision = digest_file(&staged)?;
                if let Some(expected) = &original_revision {
                    if &revision != expected {
                        return Err(format!(
                            "staged file for `{rel_norm}` does not match original revision"
                        ));
                    }
                }
                (revision, meta.len())
            };
            items.push(PurgePlanItem {
                rel_path: rel_norm,
                staging_rel,
                is_dir,
                bytes,
                expected_revision,
            });
        }
        items.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        let total_bytes: u64 = items.iter().map(|item| item.bytes).sum();
        let confirmation_token = compute_purge_confirmation_token(&items);
        Ok(PurgePlan {
            items,
            confirmation_token,
            total_bytes,
        })
    }

    /// Execute a previously previewed purge plan after explicit confirmation.
    ///
    /// Every item is re-validated before any deletion. Token, confirmation,
    /// plan-shape, or staging-drift failures abort with zero deletions.
    ///
    /// # Errors
    ///
    /// Returns an error when confirmation is missing or invalid, the plan is
    /// stale or tampered with, or any staged item fails re-validation.
    pub fn confirm_purge(
        &mut self,
        plan: &PurgePlan,
        confirmation_token: &str,
        explicit_confirm: bool,
    ) -> Result<PurgeReceipt, String> {
        if self.cancelled {
            return Err("executor is cancelled".to_string());
        }
        if !explicit_confirm {
            return Err("purge requires explicit confirmation".to_string());
        }
        if plan.items.is_empty() {
            return Err("purge plan is empty".to_string());
        }
        if confirmation_token != plan.confirmation_token {
            return Err("purge confirmation token does not match plan".to_string());
        }
        if plan.confirmation_token != compute_purge_confirmation_token(&plan.items) {
            return Err("purge plan token is invalid".to_string());
        }

        struct ValidatedPurgeItem {
            rel_path: String,
            staged: PathBuf,
            probes: Vec<PurgeFileProbe>,
        }
        let mut validated: Vec<ValidatedPurgeItem> = Vec::with_capacity(plan.items.len());
        for item in &plan.items {
            let (staging_rel, is_dir, journal_tree_entries, journal_tree_dirs, original_revision) =
                match self.active_quarantine(&item.rel_path) {
                    Some(record) => (
                        record
                            .staging_rel
                            .clone()
                            .unwrap_or_else(|| item.rel_path.clone()),
                        record.is_dir,
                        record.tree_entries.clone(),
                        record.tree_dirs.clone(),
                        record.original_revision.clone(),
                    ),
                    None => {
                        return Err(format!("no active quarantine for `{}`", item.rel_path));
                    }
                };
            if staging_rel != item.staging_rel || is_dir != item.is_dir {
                return Err(format!(
                    "purge plan item `{}` no longer matches active quarantine",
                    item.rel_path
                ));
            }
            let staged = self.staging_root.join(&item.staging_rel);
            let meta = fs::symlink_metadata(&staged)
                .map_err(|e| format!("staged item {} is missing: {e}", staged.display()))?;
            if is_symlink_or_reparse(&meta) {
                return Err(format!(
                    "staged item {} is a symlink or reparse point",
                    staged.display()
                ));
            }
            let (actual_revision, probes) = if is_dir {
                if !meta.is_dir() {
                    return Err(format!(
                        "staged item {} is not a directory",
                        staged.display()
                    ));
                }
                let (entries, dirs) = capture_tree_manifest(&staged)?;
                let journal_manifest_present =
                    !journal_tree_entries.is_empty() || !journal_tree_dirs.is_empty();
                if journal_manifest_present
                    && (entries != journal_tree_entries || dirs != journal_tree_dirs)
                {
                    return Err(format!(
                        "staged directory tree for `{}` does not match journal manifest",
                        item.rel_path
                    ));
                }
                let revision = digest_tree_manifest(&entries, &dirs);
                if let Some(expected) = &original_revision {
                    if &revision != expected {
                        return Err(format!(
                            "staged directory tree for `{}` does not match original revision",
                            item.rel_path
                        ));
                    }
                }
                let probes = collect_tree_purge_probes(&staged)?;
                (revision, probes)
            } else {
                if !meta.is_file() {
                    return Err(format!("staged item {} is not a file", staged.display()));
                }
                let revision = digest_file(&staged)?;
                if let Some(expected) = &original_revision {
                    if &revision != expected {
                        return Err(format!(
                            "staged file for `{}` does not match original revision",
                            item.rel_path
                        ));
                    }
                }
                let probes = vec![snapshot_file_for_purge(&staged)?];
                (revision, probes)
            };
            if actual_revision != item.expected_revision {
                return Err(format!(
                    "staged item for `{}` drifted since preview",
                    item.rel_path
                ));
            }
            validated.push(ValidatedPurgeItem {
                rel_path: item.rel_path.clone(),
                staged,
                probes,
            });
        }

        let mut all_probes = Vec::new();
        for item in &mut validated {
            all_probes.append(&mut item.probes);
        }
        let before_free = probe_volume_free_bytes_for_purge(&self.staging_root);
        for item in &validated {
            remove_path_no_symlink_follow(&item.staged)?;
        }
        let after_free = probe_volume_free_bytes_for_purge(&self.staging_root);
        let space_release_metrics =
            compute_purge_release_metrics(&all_probes, before_free, after_free);

        let mut purged = Vec::with_capacity(validated.len());
        let mut total_bytes = 0u64;
        for item in &validated {
            let (staging_rel, bytes, is_dir, tree_entries, tree_dirs, original_revision) =
                match self.active_quarantine(&item.rel_path) {
                    Some(record) => (
                        record.staging_rel.clone(),
                        record.bytes,
                        record.is_dir,
                        record.tree_entries.clone(),
                        record.tree_dirs.clone(),
                        record.original_revision.clone(),
                    ),
                    None => {
                        return Err(format!("no active quarantine for `{}`", item.rel_path));
                    }
                };
            self.append_record_with_revision(
                JournalRecordKind::Purged,
                &item.rel_path,
                staging_rel,
                bytes,
                false,
                is_dir,
                tree_entries,
                tree_dirs,
                original_revision,
                None,
            )?;
            total_bytes += bytes;
            purged.push(item.rel_path.clone());
        }
        Ok(PurgeReceipt {
            purged,
            total_bytes,
            space_release_metrics,
            ledger_path: None,
            ledger_event_id: None,
            ledger_summary: None,
            ledger_warning: None,
        })
    }

    /// Reserve a staging destination that is not occupied by a protected
    /// (non-journaled) sibling. Falls back to a numbered suffix when the
    /// canonical destination is taken by an unowned entry.
    fn reserve_staging_destination(&self, rel_norm: &str) -> Result<String, String> {
        let canonical = self.staging_root.join(rel_norm);
        if !canonical.exists() || self.journaled_staging_rel(rel_norm) {
            return Ok(rel_norm.to_string());
        }
        // Occupied by something we did not journal: never overwrite. Find a
        // free numbered sibling in the same directory.
        let parent = canonical
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| self.staging_root.clone());
        let stem = canonical
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "item".to_string());
        let ext = canonical
            .extension()
            .map(|e| format!(".{}", e.to_string_lossy()))
            .unwrap_or_default();
        for index in 1..=1024u32 {
            let candidate = parent.join(format!("{stem}-{index}{ext}"));
            let candidate_rel_path = candidate
                .strip_prefix(&self.staging_root)
                .map_err(|e| format!("strip_prefix: {e}"))?;
            let candidate_rel = canonical_rel_string(candidate_rel_path);
            if !candidate.exists() && !self.protected_siblings.contains(&candidate_rel) {
                return Ok(candidate_rel);
            }
        }
        Err(format!("no free staging destination for `{rel_norm}`"))
    }

    fn journaled_staging_rel(&self, rel_norm: &str) -> bool {
        self.journal
            .records
            .iter()
            .any(|r| r.staging_rel.as_deref() == Some(rel_norm))
    }
}

fn file_size(path: &Path) -> Result<u64, String> {
    fs::metadata(path)
        .map(|m| m.len())
        .map_err(|e| format!("metadata {}: {e}", path.display()))
}

fn tree_size(root: &Path) -> Result<u64, String> {
    let mut total = 0u64;
    let mut visited: HashSet<PathBuf> = HashSet::new();
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        if depth > MAX_WALK_DEPTH {
            continue;
        }
        let identity = fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
        if !visited.insert(identity) {
            continue;
        }
        let read = fs::read_dir(&dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
        for entry in read {
            let entry = entry.map_err(|e| format!("read_dir entry: {e}"))?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)
                .map_err(|e| format!("metadata {}: {e}", path.display()))?;
            if is_symlink_or_reparse(&meta) {
                continue;
            }
            if meta.is_dir() {
                if depth < MAX_WALK_DEPTH {
                    stack.push((path, depth + 1));
                }
            } else if meta.is_file() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    Ok(total)
}

/// Move `from` to `to`, preferring a same-volume rename and falling back to
/// copy + delete across volumes. Never overwrites an existing `to`.
fn move_path(from: &Path, to: &Path) -> Result<(), String> {
    if to.exists() {
        return Err(format!("destination {} already exists", to.display()));
    }
    match fs::rename(from, to) {
        Ok(()) => Ok(()),
        Err(_) => {
            fs::copy(from, to).map_err(|e| format!("copy {}: {e}", from.display()))?;
            fs::remove_dir_all(from)
                .or_else(|_| fs::remove_file(from))
                .map_err(|e| format!("remove source {}: {e}", from.display()))?;
            Ok(())
        }
    }
}

/// Recursively quarantine `src` into `dest`, refusing to overwrite any
/// pre-existing unowned entry under `dest`.
fn quarantine_tree(
    src: &Path,
    dest: &Path,
    protected_siblings: &BTreeSet<String>,
) -> Result<(), String> {
    let mut visited: HashSet<PathBuf> = HashSet::new();
    quarantine_tree_inner(src, dest, protected_siblings, 0, &mut visited)
}

fn quarantine_tree_inner(
    src: &Path,
    dest: &Path,
    protected_siblings: &BTreeSet<String>,
    depth: usize,
    visited: &mut HashSet<PathBuf>,
) -> Result<(), String> {
    if depth > MAX_WALK_DEPTH {
        return Err(format!(
            "directory depth limit exceeded at {}",
            src.display()
        ));
    }
    let identity = fs::canonicalize(src).unwrap_or_else(|_| src.to_path_buf());
    if !visited.insert(identity) {
        return Err(format!("directory cycle detected at {}", src.display()));
    }
    if dest.exists() {
        return Err(format!(
            "staging destination {} already exists",
            dest.display()
        ));
    }
    fs::create_dir_all(dest).map_err(|e| format!("create staging dir: {e}"))?;
    let read = fs::read_dir(src).map_err(|e| format!("read_dir {}: {e}", src.display()))?;
    for entry in read {
        let entry = entry.map_err(|e| format!("read_dir entry: {e}"))?;
        let from = entry.path();
        let meta =
            fs::symlink_metadata(&from).map_err(|e| format!("metadata {}: {e}", from.display()))?;
        if is_symlink_or_reparse(&meta) {
            return Err(format!(
                "symlink or reparse point {} is not supported in directory tree quarantine",
                from.display()
            ));
        }
        let to = dest.join(entry.file_name());
        let to_rel_path = to
            .strip_prefix(dest)
            .map_err(|e| format!("strip_prefix: {e}"))?;
        let to_rel = canonical_rel_string(to_rel_path);
        if protected_siblings.iter().any(|p| p == &to_rel) {
            // A concurrent new sibling occupies this slot; never overwrite.
            return Err(format!(
                "staging slot {} is occupied by a concurrent sibling",
                to.display()
            ));
        }
        if meta.is_dir() {
            quarantine_tree_inner(&from, &to, protected_siblings, depth + 1, visited)?;
            fs::remove_dir_all(&from)
                .map_err(|e| format!("remove source dir {}: {e}", from.display()))?;
        } else {
            fs::rename(&from, &to)
                .or_else(|_| {
                    fs::copy(&from, &to)?;
                    fs::remove_file(&from)
                })
                .map_err(|e| format!("move {} -> {}: {e}", from.display(), to.display()))?;
        }
    }
    Ok(())
}

struct TreeScan {
    files: BTreeMap<String, Vec<u8>>,
    dirs: BTreeSet<String>,
}

fn join_manifest_path(prefix: &str, name: &str) -> String {
    if prefix.is_empty() {
        name.to_string()
    } else {
        format!("{prefix}/{name}")
    }
}

/// Capture the recursive manifest of a directory tree (regular file revisions
/// and subdirectory paths, including empty subdirectories) before moving it.
/// Symlinks and non-regular entries are rejected rather than followed.
fn capture_tree_manifest(
    root: &Path,
) -> Result<(BTreeMap<String, ContentRevision>, BTreeSet<String>), String> {
    let meta =
        fs::symlink_metadata(root).map_err(|e| format!("metadata {}: {e}", root.display()))?;
    if is_symlink_or_reparse(&meta) {
        return Err(format!(
            "symlink or reparse point {} is not supported in directory tree quarantine",
            root.display()
        ));
    }
    if !meta.is_dir() {
        return Err(format!(
            "directory tree root {} is not a directory",
            root.display()
        ));
    }
    let mut files = BTreeMap::new();
    let mut dirs = BTreeSet::new();
    let mut visited: HashSet<PathBuf> = HashSet::new();
    let mut stack: Vec<(PathBuf, String, usize)> = vec![(root.to_path_buf(), String::new(), 0)];
    while let Some((dir, prefix, depth)) = stack.pop() {
        if depth > MAX_WALK_DEPTH {
            return Err(format!(
                "directory depth limit exceeded at {}",
                dir.display()
            ));
        }
        let identity = fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
        if !visited.insert(identity) {
            return Err(format!("directory cycle detected at {}", dir.display()));
        }
        let read = fs::read_dir(&dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
        for entry in read {
            let entry = entry.map_err(|e| format!("read_dir entry: {e}"))?;
            let path = entry.path();
            let entry_meta = fs::symlink_metadata(&path)
                .map_err(|e| format!("metadata {}: {e}", path.display()))?;
            if is_symlink_or_reparse(&entry_meta) {
                return Err(format!(
                    "symlink or reparse point {} is not supported in directory tree quarantine",
                    path.display()
                ));
            }
            let name = entry.file_name();
            let rel = join_manifest_path(&prefix, &name.to_string_lossy());
            if entry_meta.is_dir() {
                dirs.insert(rel.clone());
                stack.push((path, rel, depth + 1));
            } else if entry_meta.is_file() {
                let bytes = fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
                files.insert(rel, ContentRevision::of_bytes(&bytes));
            } else {
                return Err(format!(
                    "unsupported filesystem entry {} in directory tree quarantine",
                    path.display()
                ));
            }
        }
    }
    Ok((files, dirs))
}

/// Walk `root` and read every regular file's bytes plus the set of relative
/// subdirectory paths. Returns `Ok(None)` when `root` is missing, is not a
/// directory, or contains a symlink/unsupported entry so callers treat the
/// manifest as non-matching.
fn scan_tree_bytes(root: &Path) -> Result<Option<TreeScan>, String> {
    let meta = match fs::symlink_metadata(root) {
        Ok(meta) => meta,
        Err(_) => return Ok(None),
    };
    if is_symlink_or_reparse(&meta) || !meta.is_dir() {
        return Ok(None);
    }
    let mut files = BTreeMap::new();
    let mut dirs = BTreeSet::new();
    let mut visited: HashSet<PathBuf> = HashSet::new();
    let mut stack: Vec<(PathBuf, String, usize)> = vec![(root.to_path_buf(), String::new(), 0)];
    while let Some((dir, prefix, depth)) = stack.pop() {
        if depth > MAX_WALK_DEPTH {
            return Ok(None);
        }
        let identity = fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
        if !visited.insert(identity) {
            return Ok(None);
        }
        let read = fs::read_dir(&dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
        for entry in read {
            let entry = entry.map_err(|e| format!("read_dir entry: {e}"))?;
            let path = entry.path();
            let entry_meta = fs::symlink_metadata(&path)
                .map_err(|e| format!("metadata {}: {e}", path.display()))?;
            if is_symlink_or_reparse(&entry_meta) {
                return Ok(None);
            }
            let name = entry.file_name();
            let rel = join_manifest_path(&prefix, &name.to_string_lossy());
            if entry_meta.is_dir() {
                dirs.insert(rel.clone());
                stack.push((path, rel, depth + 1));
            } else if entry_meta.is_file() {
                let bytes = fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
                files.insert(rel, bytes);
            } else {
                return Ok(None);
            }
        }
    }
    Ok(Some(TreeScan { files, dirs }))
}

/// Recursively verify a restored directory tree on disk against an expected
/// manifest of relative file revisions and relative subdirectory paths.
///
/// Returns `Ok(true)` only when the observed subdirectory set and relative
/// file path set exactly equal the expected sets and every file's bytes hash
/// to the expected [`ContentRevision`]. Missing, extra, or modified entries
/// yield `Ok(false)`.
///
/// # Errors
///
/// Returns an error when a directory entry cannot be walked or read.
pub fn verify_tree_manifest(
    root: &Path,
    expected_files: &BTreeMap<String, ContentRevision>,
    expected_dirs: &BTreeSet<String>,
) -> Result<bool, String> {
    let Some(scan) = scan_tree_bytes(root)? else {
        return Ok(false);
    };
    if &scan.dirs != expected_dirs {
        return Ok(false);
    }
    if scan.files.len() != expected_files.len() {
        return Ok(false);
    }
    for (rel, bytes) in &scan.files {
        match expected_files.get(rel) {
            Some(expected) if *expected == ContentRevision::of_bytes(bytes) => {}
            _ => return Ok(false),
        }
    }
    Ok(true)
}

/// Verify a restored directory tree after a move: exact subdirectory set and
/// relative file path set equality plus per-file bit-for-bit byte equality
/// (through [`verify_restore_bit_for_bit`]) and `ContentRevision` equality
/// against the journaled quarantine manifest.
fn verify_tree_restore(
    restored: &Path,
    staged_tree_files: &BTreeMap<String, Vec<u8>>,
    staged_tree_dirs: &BTreeSet<String>,
    journal_tree_entries: &BTreeMap<String, ContentRevision>,
    journal_tree_dirs: &BTreeSet<String>,
) -> Result<bool, String> {
    let journal_present = !journal_tree_entries.is_empty() || !journal_tree_dirs.is_empty();

    if journal_present {
        let staged_revisions: BTreeMap<String, ContentRevision> = staged_tree_files
            .iter()
            .map(|(rel, bytes)| (rel.clone(), ContentRevision::of_bytes(bytes)))
            .collect();
        if &staged_revisions != journal_tree_entries || staged_tree_dirs != journal_tree_dirs {
            return Ok(false);
        }
    }

    let Some(scan) = scan_tree_bytes(restored)? else {
        return Ok(false);
    };

    let expected_dirs = if journal_present {
        journal_tree_dirs
    } else {
        staged_tree_dirs
    };
    if &scan.dirs != expected_dirs {
        return Ok(false);
    }

    let expected_files: BTreeSet<&String> = if journal_present {
        journal_tree_entries.keys().collect()
    } else {
        staged_tree_files.keys().collect()
    };
    let actual_files: BTreeSet<&String> = scan.files.keys().collect();
    if actual_files != expected_files {
        return Ok(false);
    }

    for rel in expected_files {
        let Some(expected_bytes) = staged_tree_files.get(rel) else {
            return Ok(false);
        };
        let restored_file = restored.join(rel.as_str());
        if !verify_restore_bit_for_bit(&restored_file, expected_bytes)? {
            return Ok(false);
        }
        let Some(actual_bytes) = scan.files.get(rel) else {
            return Ok(false);
        };
        let actual_revision = ContentRevision::of_bytes(actual_bytes);
        if journal_present {
            if journal_tree_entries.get(rel) != Some(&actual_revision) {
                return Ok(false);
            }
        } else if actual_revision != ContentRevision::of_bytes(expected_bytes) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Verify restored bytes match the pre-move staged snapshot bytewise using
/// the SDK's own exact-mode compare. Returns `true` only when the engine's
/// `bytes` layer reports `Same`.
fn verify_restore_bit_for_bit(restored: &Path, staged_snapshot: &[u8]) -> Result<bool, String> {
    let restored_bytes =
        fs::read(restored).map_err(|e| format!("read restored {}: {e}", restored.display()))?;
    let request = crate::SdkRequest {
        format: None,
        request: CompareRequest::new(
            "cleanup-quarantine-restore-verify",
            "restore-verification",
            CompareMode::Exact,
            SourceInput::new("restored"),
            SourceInput::new("staged"),
        ),
        input: CompareInput::Inline {
            left: ByteInput::bytes(&restored_bytes),
            right: ByteInput::bytes(staged_snapshot),
        },
    };
    let response = crate::compare(&request);
    match &response.outcome {
        CompareOutcome::Pair { result } => {
            Ok(result.bytes.verdict == diff_core::BytesVerdict::Same)
        }
        #[cfg(feature = "directory")]
        CompareOutcome::Directory { .. } => Ok(false),
        CompareOutcome::Error { .. } => Ok(false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    fn temp_root(tag: &str) -> PathBuf {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "diff-sdk-cleanup-quarantine-{tag}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp root");
        path
    }

    fn new_executor(tag: &str) -> (PathBuf, QuarantineSandboxExecutor) {
        let root = temp_root(tag);
        let cleanup_root = root.join("cleanup");
        let staging_root = root.join("staging");
        fs::create_dir_all(&cleanup_root).expect("create cleanup root");
        fs::create_dir_all(&staging_root).expect("create staging root");
        let executor = QuarantineSandboxExecutor::open(
            &cleanup_root,
            &staging_root,
            BudgetSnapshot {
                schema_version: CLEANUP_QUARANTINE_SCHEMA.to_string(),
                same_volume: true,
                budget: CleanupBudget {
                    staging_free_bytes: 1_000_000,
                    recovery_free_bytes: 1_000_000,
                    required_staging_free_bytes: 1_000_000,
                    required_recovery_free_bytes: 1_000_000,
                },
            },
            ReadOnlyOverrides::default(),
        )
        .expect("create quarantine executor");
        (root, executor)
    }

    #[test]
    fn alternate_restore_is_idempotent_via_restored_to() {
        let (root, mut executor) = new_executor("alt-idempotent");
        fs::write(executor.cleanup_root.join("data.txt"), b"hello alternate").unwrap();
        executor.quarantine_item("data.txt").unwrap();
        fs::write(executor.cleanup_root.join("data.txt"), b"occupied").unwrap();
        let alt = root.join("restored-alt.txt");
        let first = executor.restore_item("data.txt", Some(&alt)).unwrap();
        assert!(first.used_alternate_path);
        assert!(!first.already_restored);
        assert!(alt.exists());

        let second = executor.restore_item("data.txt", None).unwrap();
        assert!(second.already_restored);
        assert!(second.used_alternate_path);
        assert!(second.verified);
        assert_eq!(second.restored_to, alt);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn tampered_staged_file_is_rejected_before_move() {
        let (root, mut executor) = new_executor("tamper-file");
        let original = b"0123456789abcd";
        assert_eq!(original.len(), 14);
        fs::write(executor.cleanup_root.join("t.bin"), original).unwrap();
        executor.quarantine_item("t.bin").unwrap();
        let staging_rel = executor
            .active_quarantine("t.bin")
            .unwrap()
            .staging_rel
            .clone()
            .unwrap();
        let staged = executor.staging_root.join(staging_rel);

        // 14B -> 8B tampering.
        fs::write(&staged, b"01234567").unwrap();
        let err = executor.restore_item("t.bin", None).unwrap_err();
        assert!(
            err.contains("does not match original revision")
                || err.contains("restore verification failed"),
            "unexpected error: {err}"
        );
        assert!(!executor.cleanup_root.join("t.bin").exists());
        assert!(staged.exists());

        // 14B -> 14B tampering (same size, different content).
        fs::write(&staged, b"0123456789abce").unwrap();
        let err = executor.restore_item("t.bin", None).unwrap_err();
        assert!(
            err.contains("does not match original revision")
                || err.contains("restore verification failed"),
            "unexpected error: {err}"
        );
        assert!(!executor.cleanup_root.join("t.bin").exists());
        assert!(staged.exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn empty_legacy_directory_fails_closed_while_new_empty_dir_restores() {
        let (root, mut executor) = new_executor("empty-dir");

        let new_empty = executor.cleanup_root.join("empty-new");
        fs::create_dir_all(&new_empty).unwrap();
        executor.quarantine_item("empty-new").unwrap();
        let restored = executor.restore_item("empty-new", None).unwrap();
        assert!(restored.verified);
        assert!(new_empty.is_dir());

        let legacy_empty = executor.cleanup_root.join("empty-legacy");
        fs::create_dir_all(&legacy_empty).unwrap();
        executor.quarantine_item("empty-legacy").unwrap();
        {
            let record = executor
                .journal
                .records
                .iter_mut()
                .rev()
                .find(|r| r.rel_path == "empty-legacy" && r.kind == JournalRecordKind::Quarantined)
                .expect("legacy quarantine record");
            record.original_revision = None;
            record.tree_entries.clear();
            record.tree_dirs.clear();
        }
        let err = executor.restore_item("empty-legacy", None).unwrap_err();
        assert!(
            err.contains("legacy quarantine for `empty-legacy` has no directory manifest"),
            "unexpected error: {err}"
        );
        assert!(!legacy_empty.exists());
        assert!(executor.staging_root.join("empty-legacy").exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn save_unverified_copy_allows_legacy_missing_revision() {
        let (root, mut executor) = new_executor("unverified-legacy");
        fs::write(executor.cleanup_root.join("legacy.bin"), b"legacy bytes").unwrap();
        executor.quarantine_item("legacy.bin").unwrap();
        {
            let record = executor
                .journal
                .records
                .iter_mut()
                .rev()
                .find(|r| r.rel_path == "legacy.bin")
                .expect("legacy quarantine record");
            record.original_revision = None;
        }
        let dest = root.join("exported.bin");
        let receipt = executor.save_unverified_copy("legacy.bin", &dest).unwrap();
        assert!(!receipt.verified_against_original);
        assert!(!receipt.is_dir);
        assert_eq!(receipt.copied_bytes, b"legacy bytes".len() as u64);
        assert!(receipt.provenance_note.contains("unverified copy"));
        assert_eq!(fs::read(&dest).unwrap(), b"legacy bytes");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn confirmed_purge_rejects_bad_confirmation_and_drift_then_deletes() {
        let (root, mut executor) = new_executor("purge");
        fs::write(executor.cleanup_root.join("a.bin"), b"aaaa").unwrap();
        fs::write(executor.cleanup_root.join("b.bin"), b"bbbbbb").unwrap();
        executor.quarantine_item("a.bin").unwrap();
        executor.quarantine_item("b.bin").unwrap();
        let plan = executor.prepare_purge(None).unwrap();
        assert_eq!(plan.items.len(), 2);
        assert_eq!(plan.total_bytes, 10);
        let a_staged = executor.staging_root.join(&plan.items[0].staging_rel);
        let b_staged = executor.staging_root.join(&plan.items[1].staging_rel);

        assert!(executor
            .confirm_purge(&plan, &plan.confirmation_token, false)
            .is_err());
        assert!(a_staged.exists() && b_staged.exists());

        assert!(executor.confirm_purge(&plan, "bad-token", true).is_err());
        assert!(a_staged.exists() && b_staged.exists());

        // Drift after preview must abort before deleting any item.
        let original_b = fs::read(&b_staged).unwrap();
        fs::write(&b_staged, b"drifted").unwrap();
        let err = executor
            .confirm_purge(&plan, &plan.confirmation_token, true)
            .unwrap_err();
        assert!(
            err.contains("drifted") || err.contains("does not match"),
            "unexpected error: {err}"
        );
        assert!(
            a_staged.exists(),
            "drift must abort before deleting any item"
        );
        assert!(b_staged.exists());
        fs::write(&b_staged, original_b).unwrap();

        let receipt = executor
            .confirm_purge(&plan, &plan.confirmation_token, true)
            .unwrap();
        assert_eq!(
            receipt.purged,
            vec!["a.bin".to_string(), "b.bin".to_string()]
        );
        assert_eq!(receipt.total_bytes, 10);
        assert!(!a_staged.exists() && !b_staged.exists());
        assert!(executor
            .journal
            .records
            .iter()
            .any(|r| r.kind == JournalRecordKind::Purged));

        let err = executor.restore_item("a.bin", None).unwrap_err();
        assert!(err.contains("already purged"), "unexpected error: {err}");

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(any(unix, feature = "directory"))]
    #[test]
    fn purge_hardlink_three_metric_accounting() {
        let (root, mut executor) = new_executor("purge-hardlink");
        let payload = vec![b'h'; 4096];
        fs::write(executor.cleanup_root.join("one.bin"), &payload).unwrap();
        fs::hard_link(
            executor.cleanup_root.join("one.bin"),
            executor.cleanup_root.join("two.bin"),
        )
        .unwrap();
        executor.quarantine_item("one.bin").unwrap();
        executor.quarantine_item("two.bin").unwrap();
        let first_plan = executor
            .prepare_purge(Some(&["one.bin".to_string()]))
            .unwrap();
        let first = executor
            .confirm_purge(&first_plan, &first_plan.confirmation_token, true)
            .unwrap();
        assert_eq!(first.purged.len(), 1);
        assert_eq!(first.space_release_metrics.deleted_logical_bytes, 4096);
        assert_eq!(first.space_release_metrics.freed_allocated_bytes, 0);
        assert!(first.space_release_metrics.allocated_bytes_verified);

        let second_plan = executor
            .prepare_purge(Some(&["two.bin".to_string()]))
            .unwrap();
        let second = executor
            .confirm_purge(&second_plan, &second_plan.confirmation_token, true)
            .unwrap();
        assert_eq!(second.purged.len(), 1);
        assert_eq!(second.space_release_metrics.deleted_logical_bytes, 4096);
        assert!(second.space_release_metrics.freed_allocated_bytes > 0);
        assert!(second.space_release_metrics.allocated_bytes_verified);

        let (root2, mut control_executor) = new_executor("purge-hardlink-control");
        fs::write(control_executor.cleanup_root.join("one.bin"), &payload).unwrap();
        fs::write(control_executor.cleanup_root.join("two.bin"), &payload).unwrap();
        control_executor.quarantine_item("one.bin").unwrap();
        control_executor.quarantine_item("two.bin").unwrap();
        let control_plan = control_executor.prepare_purge(None).unwrap();
        let control = control_executor
            .confirm_purge(&control_plan, &control_plan.confirmation_token, true)
            .unwrap();
        assert_eq!(control.total_bytes, 8192);
        assert_ne!(first.space_release_metrics, control.space_release_metrics);

        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&root2);
    }

    #[cfg(all(not(feature = "directory"), not(unix)))]
    #[test]
    fn purge_hardlink_without_directory_feature_reports_unverified_zero_allocated() {
        let (root, mut executor) = new_executor("purge-hardlink-unverified");
        let payload = vec![b'h'; 4096];
        fs::write(executor.cleanup_root.join("one.bin"), &payload).unwrap();
        fs::hard_link(
            executor.cleanup_root.join("one.bin"),
            executor.cleanup_root.join("two.bin"),
        )
        .unwrap();
        executor.quarantine_item("one.bin").unwrap();
        let plan = executor
            .prepare_purge(Some(&["one.bin".to_string()]))
            .unwrap();
        let first = executor
            .confirm_purge(&plan, &plan.confirmation_token, true)
            .unwrap();
        assert_eq!(first.purged.len(), 1);
        assert!(!first.space_release_metrics.allocated_bytes_verified);
        assert_eq!(first.space_release_metrics.deleted_logical_bytes, 4096);
        assert_eq!(first.space_release_metrics.freed_allocated_bytes, 0);
        assert_ne!(
            first.space_release_metrics.freed_allocated_bytes,
            first.space_release_metrics.deleted_logical_bytes
        );
        assert!(first
            .space_release_metrics
            .volume_free_delta_bytes
            .is_none());

        let (root2, mut single_executor) = new_executor("purge-single-unverified");
        fs::write(single_executor.cleanup_root.join("single.bin"), &payload).unwrap();
        single_executor.quarantine_item("single.bin").unwrap();
        let single_plan = single_executor.prepare_purge(None).unwrap();
        let single = single_executor
            .confirm_purge(&single_plan, &single_plan.confirmation_token, true)
            .unwrap();
        assert_eq!(single.purged.len(), 1);
        assert!(!single.space_release_metrics.allocated_bytes_verified);
        assert_eq!(single.space_release_metrics.deleted_logical_bytes, 4096);
        assert_eq!(single.space_release_metrics.freed_allocated_bytes, 0);
        assert_ne!(
            single.space_release_metrics.freed_allocated_bytes,
            single.space_release_metrics.deleted_logical_bytes
        );
        assert!(single
            .space_release_metrics
            .volume_free_delta_bytes
            .is_none());

        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&root2);
    }
}
