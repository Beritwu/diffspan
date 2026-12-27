//! Host workspace pilot: file-level asset identity, exclusion rules and
//! sequential edit replay over the read-only SDK comparison surface.
//!
//! The pilot models one host project as a set of stable-identity
//! [`HostAssetEntry`] rows (content revision, size, cache-exclusion flag and
//! caller-declared metadata-change flag), classifies a left/right asset pair
//! into a [`WorkspacePilotReport`] (added, removed, renamed with a stable
//! `asset_id` across paths, attribute-changed, cache-only exclusions with the
//! original path and reason), and replays a sequence of workspace edits over
//! [`compare`] with revision-guarded drift checks ([`replay_workspace_edits`]).
//!
//! Two invariants keep the pilot honest:
//!
//! * **Fail closed on drift.** Every replayed edit declares its expected
//!   [`ContentRevision`] and observed size on both sides. A response that is
//!   not `completed`, an error envelope, a drift (`stale`) signal, or a
//!   file-layer/standalone parity mismatch aborts the replay with
//!   [`WorkspacePilotReplayError`] (which carries the partial report) instead
//!   of returning a verdict.
//! * **File-level capability depth.** The pilot only ever claims file-level
//!   classification; format-depth (structured) comparison capability is
//!   reported explicitly through [`WorkspacePilotReport::capability_gaps`],
//!   never silently downgraded or claimed.
//!
//! The module is pure over caller-supplied inputs: it never opens files and
//! never writes anything.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use diff_core::ContentRevision;
use serde::{Deserialize, Serialize};

use crate::{
    compare, ByteInput, CompareInput, CompareMode, CompareRequest, ResponseStatus, SdkRequest,
    SourceInput,
};

/// One host asset row in a workspace snapshot.
///
/// `asset_id` is the host-stable identity: it survives renames, so a rename
/// keeps the same `asset_id` under a different
/// [`relative_path`][Self::relative_path]. `cache_excluded` marks assets the
/// host keeps outside the comparison cache; excluded assets never take part
/// in replay and are only reported with their
/// [`exclusion_reason`][Self::exclusion_reason].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostAssetEntry {
    /// Host-stable asset identity; survives renames.
    pub asset_id: String,
    /// Workspace-relative path of the asset in this snapshot.
    pub relative_path: String,
    /// Caller-supplied imported artifact reference (an opaque label; this
    /// module never resolves it).
    pub imported_artifact: String,
    /// Whether the host excludes this asset from the comparison cache.
    pub cache_excluded: bool,
    /// Why the asset is cache-excluded; `None` for included assets.
    pub exclusion_reason: Option<String>,
    /// Caller-declared metadata-change flag (host-observed; never derived
    /// from content here).
    pub metadata_changed: bool,
    /// Content revision of the asset bytes observed in this snapshot.
    pub revision: ContentRevision,
    /// Observed size of the asset bytes in bytes.
    pub size_bytes: u64,
}

impl HostAssetEntry {
    /// Build an included (not cache-excluded) asset entry.
    pub fn new(
        asset_id: impl Into<String>,
        relative_path: impl Into<String>,
        imported_artifact: impl Into<String>,
        revision: ContentRevision,
        size_bytes: u64,
    ) -> Self {
        Self {
            asset_id: asset_id.into(),
            relative_path: relative_path.into(),
            imported_artifact: imported_artifact.into(),
            cache_excluded: false,
            exclusion_reason: None,
            metadata_changed: false,
            revision,
            size_bytes,
        }
    }

    /// Mark this asset as cache-excluded with an explicit reason.
    pub fn cache_excluded(mut self, reason: impl Into<String>) -> Self {
        self.cache_excluded = true;
        self.exclusion_reason = Some(reason.into());
        self
    }

    /// Mark this asset as metadata-changed.
    pub fn with_metadata_changed(mut self) -> Self {
        self.metadata_changed = true;
        self
    }
}

/// Classify one asset pair into the workspace pilot report categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetDisposition {
    /// Asset only exists on the left (removed from the right snapshot).
    Removed,
    /// Asset only exists on the right (added to the right snapshot).
    Added,
    /// Asset exists on both sides with a changed path.
    Renamed,
    /// Asset exists on both sides; content revision differs.
    ContentChanged,
    /// Asset exists on both sides; content is equal and the host declared a
    /// metadata change.
    AttributeChanged,
    /// Asset is untouched on both sides (equal revision, no metadata change).
    Unchanged,
}

/// One classified asset pair row of a [`WorkspacePilotReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceAssetDisposition {
    /// Host-stable asset identity.
    pub asset_id: String,
    /// Classification of this pair.
    pub disposition: AssetDisposition,
    /// Path on the left side; `None` for assets that only exist on the right.
    pub left_path: Option<String>,
    /// Path on the right side; `None` for assets that only exist on the left.
    pub right_path: Option<String>,
    /// Content revision on the left side, when the asset exists there.
    pub left_revision: Option<ContentRevision>,
    /// Content revision on the right side, when the asset exists there.
    pub right_revision: Option<ContentRevision>,
    /// Whether the host declared a metadata change for the asset.
    pub metadata_changed: bool,
}

/// One cache-exclusion report row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceExclusionReport {
    /// Host-stable asset identity.
    pub asset_id: String,
    /// Workspace-relative path of the excluded asset (the original path the
    /// host observed before any exclusion).
    pub original_path: String,
    /// Explicit reason the asset is excluded from the comparison cache.
    pub exclusion_reason: String,
}

/// One explicit capability gap of the pilot report.
///
/// The pilot claims file-level classification only; whenever format-depth
/// (structured) comparison capability is unavailable for the workspace scope,
/// the gap is reported here instead of being silently ignored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceCapabilityGap {
    /// Machine-readable gap identifier.
    pub gap: String,
    /// Human-readable explanation of what cannot be compared and why.
    pub detail: String,
    /// Relative paths of the assets the gap affects.
    pub affected_paths: Vec<String>,
}

/// False-positive count of the pilot report.
///
/// A false positive is a report entry that claims a change although the
/// compared revisions are equal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct WorkspaceFalsePositiveCount {
    /// Number of false positives observed during classification and replay.
    pub count: u64,
}

/// False-negative count of the pilot report.
///
/// A false negative is a changed revision that was not classified as changed
/// (for example a content change hidden behind an equal revision).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct WorkspaceFalseNegativeCount {
    /// Number of false negatives observed during classification and replay.
    pub count: u64,
}

/// Timing measurements of one pilot operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspacePilotTiming {
    /// Wall-clock duration of the measured operation.
    pub duration: Duration,
    /// Start instant as milliseconds since the Unix epoch.
    pub started_at_ms: u128,
}

/// Re-checkable locator of one located change in a replayed edit.
///
/// The locator pins a half-open byte span to the exact
/// [`ContentRevision`][diff_core::ContentRevision] the span was computed
/// against, so a later edit to the asset invalidates the locator instead of
/// silently re-pointing it at new bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecheckableLocator {
    /// Content revision of the side input the span was computed against.
    pub input_revision: ContentRevision,
    /// Side the locator refers to (`"left"` or `"right"`).
    pub side: String,
    /// Half-open byte range `[start, end)` inside the side input.
    pub byte_span: crate::ByteSpan,
    /// Original bytes of the located region, captured so the locator can be
    /// re-checked without re-reading the asset.
    pub original_bytes: Vec<u8>,
}

/// One sequential edit step of a [`replay_workspace_edits`] replay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceEditStep {
    /// Caller-assigned step identifier, echoed in the report.
    pub step_id: String,
    /// Scope label of the edit (typically the asset path or `old -> new`).
    pub scope: String,
    /// Left (baseline) input bytes.
    pub left: Vec<u8>,
    /// Left (baseline) locator label.
    pub left_label: String,
    /// Left (baseline) content revision the caller expects.
    pub left_revision: ContentRevision,
    /// Right (candidate) input bytes.
    pub right: Vec<u8>,
    /// Right (candidate) locator label.
    pub right_label: String,
    /// Right (candidate) content revision the caller expects.
    pub right_revision: ContentRevision,
}

/// File-level comparison verdict of one replay step or parity check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplayVerdict {
    /// Inputs are byte-identical (and revisions match when both declared).
    Same,
    /// Inputs differ under exact byte verification.
    Different,
    /// No byte-layer conclusion was established.
    Unknown,
}

impl std::fmt::Display for ReplayVerdict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl ReplayVerdict {
    /// Snake-case verdict name as used on the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            ReplayVerdict::Same => "same",
            ReplayVerdict::Different => "different",
            ReplayVerdict::Unknown => "unknown",
        }
    }
}

/// Outcome of one successfully executed replay step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayStepOutcome {
    /// Step identifier echoed from the edit step.
    pub step_id: String,
    /// Scope echoed from the edit step.
    pub scope: String,
    /// Overall verdict of the file-layer comparison.
    pub file_layer_verdict: ReplayVerdict,
    /// Verdict of the standalone comparison cross-check for this step.
    pub standalone_verdict: ReplayVerdict,
    /// Number of located changes returned by the file layer.
    pub change_count: u64,
    /// Whether the file-layer change list was truncated by a budget.
    pub changes_truncated: bool,
    /// Re-checkable locators for every located change of the file layer.
    pub locators: Vec<RecheckableLocator>,
}

/// Report of one executed [`replay_workspace_edits`] replay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayReport {
    /// Per-step outcomes in execution order.
    pub steps: Vec<ReplayStepOutcome>,
    /// Total edits replayed.
    pub edit_count: usize,
    /// Total comparisons executed (file layer plus standalone parity checks).
    pub comparison_count: usize,
    /// Number of file-layer/standalone parity mismatches detected.
    pub parity_mismatches: usize,
    /// Total returned payload bytes across all comparisons (span sums).
    pub returned_bytes: u64,
    /// Wall-clock duration of the whole replay.
    pub duration: Duration,
}

/// Structured abort of a workspace pilot replay.
///
/// Returned whenever the replay fails closed: a response that is not
/// `completed`, an error envelope, a drift/stale signal, or a
/// file-layer/standalone parity mismatch. The partial report carries every
/// step executed before the abort.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspacePilotReplayError {
    /// Machine-readable abort reason.
    pub reason: WorkspacePilotFailure,
    /// Human-readable explanation.
    pub message: String,
    /// Partial report of the steps executed before the abort.
    pub partial_report: ReplayReport,
}

impl std::fmt::Display for WorkspacePilotReplayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.reason, self.message)
    }
}

impl std::error::Error for WorkspacePilotReplayError {}

/// Machine-readable abort reasons of a replay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspacePilotFailure {
    /// The file-layer response was not `completed`.
    NonSuccessfulResponse,
    /// The file-layer response carried an error envelope.
    ErrorOutcome,
    /// A declared revision or size drifted from the compared bytes.
    RevisionDrift,
    /// The file-layer and standalone verdicts disagree (parity mismatch).
    ParityMismatch,
    /// A comparison could not produce a byte verdict for the edit.
    NoByteVerdict,
}

impl std::fmt::Display for WorkspacePilotFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl WorkspacePilotFailure {
    /// Snake-case failure name as used on the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            WorkspacePilotFailure::NonSuccessfulResponse => "non_successful_response",
            WorkspacePilotFailure::ErrorOutcome => "error_outcome",
            WorkspacePilotFailure::RevisionDrift => "revision_drift",
            WorkspacePilotFailure::ParityMismatch => "parity_mismatch",
            WorkspacePilotFailure::NoByteVerdict => "no_byte_verdict",
        }
    }
}

/// Classification of one host workspace pair (left vs right snapshots).
///
/// Added, removed, renamed (stable `asset_id` across paths), content-changed
/// and attribute-changed assets are reported explicitly, as are cache-only
/// exclusions with their original path and reason. The pilot counts report
/// entries whose revisions are equal but which are classified as changed
/// (false positives) and changed-revision rows that were classified as not
/// changed (false negatives); both counts are expected to stay zero for a
/// correct classification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspacePilotReport {
    /// Stable workspace identity label of the left snapshot.
    pub left_label: String,
    /// Stable workspace identity label of the right snapshot.
    pub right_label: String,
    /// Classified asset pairs, sorted by `asset_id` then left path.
    pub dispositions: Vec<WorkspaceAssetDisposition>,
    /// Cache-only exclusion rows with original path and reason.
    pub exclusions: Vec<WorkspaceExclusionReport>,
    /// Explicit capability gaps (for example unavailable format depth).
    pub capability_gaps: Vec<WorkspaceCapabilityGap>,
    /// False positives observed (changed classification over equal revisions).
    pub false_positives: WorkspaceFalsePositiveCount,
    /// False negatives observed (equal classification over changed revisions).
    pub false_negatives: WorkspaceFalseNegativeCount,
    /// Number of fallback classifications applied (an asset pair that could
    /// not be paired by `asset_id` and fell back to content-revision pairing).
    pub fallback_count: u64,
    /// Wall-clock duration of the classification run.
    pub timing: WorkspacePilotTiming,
}

impl WorkspacePilotReport {
    /// Whether the classification produced no false positives or false
    /// negatives.
    pub fn is_consistent(&self) -> bool {
        self.false_positives.count == 0 && self.false_negatives.count == 0
    }

    /// Dispositions whose classification is `disposition`.
    pub fn with_disposition(
        &self,
        disposition: AssetDisposition,
    ) -> Vec<&WorkspaceAssetDisposition> {
        self.dispositions
            .iter()
            .filter(|row| row.disposition == disposition)
            .collect()
    }
}

/// Build an empty report skeleton for `left_label`/`right_label` with the
/// standard explicit format-depth capability gap pre-registered.
///
/// The pilot never claims structured (format-depth) comparison capability for
/// a workspace; the gap is recorded here so every report carries it unless a
/// caller removes it explicitly.
pub fn workspace_pilot_report(
    left_label: impl Into<String>,
    right_label: impl Into<String>,
) -> WorkspacePilotReport {
    WorkspacePilotReport {
        left_label: left_label.into(),
        right_label: right_label.into(),
        dispositions: Vec::new(),
        exclusions: Vec::new(),
        capability_gaps: vec![WorkspaceCapabilityGap {
            gap: "format_depth_unavailable".to_string(),
            detail: "workspace pilot classification is file-level only; structured \
                     (format-depth) comparison capability is not claimed for this scope"
                .to_string(),
            affected_paths: Vec::new(),
        }],
        false_positives: WorkspaceFalsePositiveCount::default(),
        false_negatives: WorkspaceFalseNegativeCount::default(),
        fallback_count: 0,
        timing: WorkspacePilotTiming {
            duration: Duration::ZERO,
            started_at_ms: 0,
        },
    }
}

fn unix_ms_now() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis())
        .unwrap_or(0)
}

fn empty_report() -> ReplayReport {
    ReplayReport {
        steps: Vec::new(),
        edit_count: 0,
        comparison_count: 0,
        parity_mismatches: 0,
        returned_bytes: 0,
        duration: Duration::ZERO,
    }
}

/// Classify a left/right host asset snapshot pair.
///
/// * Assets only on the right are reported as added.
/// * Assets only on the left are reported as removed.
/// * Assets present on both sides are paired by stable `asset_id`; a changed
///   path with an equal `asset_id` is a rename. Content changes (differing
///   revisions) and attribute changes (equal revisions plus a declared
///   metadata change) are reported explicitly.
/// * Cache-excluded assets never take part in classification; they are
///   reported with their original path and explicit exclusion reason.
/// * False positives (a changed classification over equal revisions) and
///   false negatives (an equal classification over changed revisions) are
///   counted; a correct classification keeps both at zero.
pub fn classify_workspace_assets(
    left: &[HostAssetEntry],
    right: &[HostAssetEntry],
    left_label: &str,
    right_label: &str,
) -> WorkspacePilotReport {
    let started = Instant::now();
    let started_at_ms = unix_ms_now();
    let mut report = workspace_pilot_report(left_label, right_label);

    let left_by_id: BTreeMap<&str, &HostAssetEntry> = left
        .iter()
        .filter(|entry| !entry.cache_excluded)
        .map(|entry| (entry.asset_id.as_str(), entry))
        .collect();
    let right_by_id: BTreeMap<&str, &HostAssetEntry> = right
        .iter()
        .filter(|entry| !entry.cache_excluded)
        .map(|entry| (entry.asset_id.as_str(), entry))
        .collect();

    let mut left_paths: BTreeMap<&str, &HostAssetEntry> = left
        .iter()
        .filter(|entry| !entry.cache_excluded)
        .map(|entry| (entry.relative_path.as_str(), entry))
        .collect();
    let mut right_paths: BTreeMap<&str, &HostAssetEntry> = right
        .iter()
        .filter(|entry| !entry.cache_excluded)
        .map(|entry| (entry.relative_path.as_str(), entry))
        .collect();

    // Pass 1: pair by stable asset_id.
    let all_ids: BTreeSet<&str> = left_by_id
        .keys()
        .chain(right_by_id.keys())
        .copied()
        .collect();
    for id in &all_ids {
        match (left_by_id.get(id), right_by_id.get(id)) {
            (Some(left_entry), Some(right_entry)) => {
                let disposition = if left_entry.revision != right_entry.revision {
                    AssetDisposition::ContentChanged
                } else if left_entry.metadata_changed || right_entry.metadata_changed {
                    AssetDisposition::AttributeChanged
                } else if left_entry.relative_path != right_entry.relative_path {
                    AssetDisposition::Renamed
                } else {
                    AssetDisposition::Unchanged
                };
                left_paths.remove(left_entry.relative_path.as_str());
                right_paths.remove(right_entry.relative_path.as_str());
                report.dispositions.push(WorkspaceAssetDisposition {
                    asset_id: (*id).to_string(),
                    disposition,
                    left_path: Some(left_entry.relative_path.clone()),
                    right_path: Some(right_entry.relative_path.clone()),
                    left_revision: Some(left_entry.revision.clone()),
                    right_revision: Some(right_entry.revision.clone()),
                    metadata_changed: left_entry.metadata_changed || right_entry.metadata_changed,
                });
            }
            (Some(left_entry), None) => {
                left_paths.remove(left_entry.relative_path.as_str());
                report.dispositions.push(WorkspaceAssetDisposition {
                    asset_id: left_entry.asset_id.clone(),
                    disposition: AssetDisposition::Removed,
                    left_path: Some(left_entry.relative_path.clone()),
                    right_path: None,
                    left_revision: Some(left_entry.revision.clone()),
                    right_revision: None,
                    metadata_changed: left_entry.metadata_changed,
                });
            }
            (None, Some(right_entry)) => {
                right_paths.remove(right_entry.relative_path.as_str());
                report.dispositions.push(WorkspaceAssetDisposition {
                    asset_id: right_entry.asset_id.clone(),
                    disposition: AssetDisposition::Added,
                    left_path: None,
                    right_path: Some(right_entry.relative_path.clone()),
                    left_revision: None,
                    right_revision: Some(right_entry.revision.clone()),
                    metadata_changed: right_entry.metadata_changed,
                });
            }
            (None, None) => unreachable!("all_ids was built from both maps"),
        }
    }

    // Pass 2: unpaired left assets fall back to content-revision pairing
    // against unpaired right assets (a path change without a shared
    // asset_id), counting one fallback per fallback pair.
    let unpaired_left: Vec<&str> = left_paths.keys().copied().collect();
    for left_path in unpaired_left {
        let left_entry = *left_paths.get(left_path).expect("key present");
        if let Some(right_path) = right_paths
            .keys()
            .copied()
            .find(|path| right_paths[*path].revision == left_entry.revision)
        {
            let right_entry = *right_paths.get(right_path).expect("key present");
            right_paths.remove(right_path);
            left_paths.remove(left_path);
            report.fallback_count += 1;
            report.dispositions.push(WorkspaceAssetDisposition {
                asset_id: right_entry.asset_id.clone(),
                disposition: AssetDisposition::Renamed,
                left_path: Some(left_path.to_string()),
                right_path: Some(right_path.to_string()),
                left_revision: Some(left_entry.revision.clone()),
                right_revision: Some(right_entry.revision.clone()),
                metadata_changed: left_entry.metadata_changed || right_entry.metadata_changed,
            });
        }
    }
    for left_path in left_paths.keys().copied().collect::<Vec<_>>() {
        let left_entry = *left_paths.get(left_path).expect("key present");
        report.dispositions.push(WorkspaceAssetDisposition {
            asset_id: left_entry.asset_id.clone(),
            disposition: AssetDisposition::Removed,
            left_path: Some(left_path.to_string()),
            right_path: None,
            left_revision: Some(left_entry.revision.clone()),
            right_revision: None,
            metadata_changed: left_entry.metadata_changed,
        });
    }
    for right_path in right_paths.keys().copied().collect::<Vec<_>>() {
        let right_entry = *right_paths.get(right_path).expect("key present");
        report.dispositions.push(WorkspaceAssetDisposition {
            asset_id: right_entry.asset_id.clone(),
            disposition: AssetDisposition::Added,
            left_path: None,
            right_path: Some(right_path.to_string()),
            left_revision: None,
            right_revision: Some(right_entry.revision.clone()),
            metadata_changed: right_entry.metadata_changed,
        });
    }

    // Pass 3: cache-only exclusions (reported, never classified) and the
    // explicit format-depth capability gap over the included asset paths.
    let mut affected_paths: BTreeSet<String> = BTreeSet::new();
    for entry in left.iter().chain(right.iter()) {
        if entry.cache_excluded {
            report.exclusions.push(WorkspaceExclusionReport {
                asset_id: entry.asset_id.clone(),
                original_path: entry.relative_path.clone(),
                exclusion_reason: entry
                    .exclusion_reason
                    .clone()
                    .unwrap_or_else(|| "cache_excluded".to_string()),
            });
        } else {
            affected_paths.insert(entry.relative_path.clone());
        }
    }
    if !affected_paths.is_empty() {
        if let Some(gap) = report.capability_gaps.first_mut() {
            gap.affected_paths = affected_paths.into_iter().collect();
        }
    }
    report
        .exclusions
        .sort_by(|a, b| (&a.asset_id, &a.original_path).cmp(&(&b.asset_id, &b.original_path)));
    report.exclusions.dedup();

    // Consistency counters: a content-changed classification over an equal
    // revision is a false positive; a non-content-changed classification over
    // differing revisions is a false negative.
    for row in &report.dispositions {
        let content_changed = matches!(row.disposition, AssetDisposition::ContentChanged);
        if let (Some(left_rev), Some(right_rev)) = (&row.left_revision, &row.right_revision) {
            if left_rev == right_rev && content_changed {
                report.false_positives.count += 1;
            }
            if left_rev != right_rev && !content_changed {
                report.false_negatives.count += 1;
            }
        }
    }

    report.dispositions.sort_by(|a, b| {
        (
            &a.asset_id,
            a.left_path.as_deref().unwrap_or(""),
            a.right_path.as_deref().unwrap_or(""),
        )
            .cmp(&(
                &b.asset_id,
                b.left_path.as_deref().unwrap_or(""),
                b.right_path.as_deref().unwrap_or(""),
            ))
    });
    report.timing = WorkspacePilotTiming {
        duration: started.elapsed(),
        started_at_ms,
    };
    report
}

fn compare_inline(
    request_id: &str,
    scope: &str,
    left: &SourceInput,
    right: &SourceInput,
    left_bytes: &[u8],
    right_bytes: &[u8],
) -> crate::CompareResponse {
    let request = SdkRequest {
        format: None,
        request: CompareRequest::new(
            request_id,
            scope,
            CompareMode::Semantic,
            left.clone(),
            right.clone(),
        ),
        input: CompareInput::Inline {
            left: ByteInput::bytes(left_bytes),
            right: ByteInput::bytes(right_bytes),
        },
    };
    compare(&request)
}

fn verdict_of(response: &crate::CompareResponse) -> ReplayVerdict {
    match &response.outcome {
        crate::CompareOutcome::Pair { result } => match result.bytes.verdict {
            diff_core::BytesVerdict::Same => ReplayVerdict::Same,
            diff_core::BytesVerdict::Different => ReplayVerdict::Different,
            diff_core::BytesVerdict::Unknown => ReplayVerdict::Unknown,
        },
        crate::CompareOutcome::Error { .. } => ReplayVerdict::Unknown,
        #[cfg(feature = "directory")]
        crate::CompareOutcome::Directory { .. } => ReplayVerdict::Unknown,
    }
}

fn returned_bytes_of(response: &crate::CompareResponse) -> u64 {
    match &response.outcome {
        crate::CompareOutcome::Pair { result } => result
            .changes
            .iter()
            .map(|change| {
                let left = change
                    .left
                    .as_ref()
                    .map_or(0, |loc| loc.span.end.saturating_sub(loc.span.start));
                let right = change
                    .right
                    .as_ref()
                    .map_or(0, |loc| loc.span.end.saturating_sub(loc.span.start));
                left.saturating_add(right)
            })
            .sum(),
        crate::CompareOutcome::Error { .. } => 0,
        #[cfg(feature = "directory")]
        crate::CompareOutcome::Directory { .. } => 0,
    }
}

fn locators_of(
    response: &crate::CompareResponse,
    side: &str,
    bytes: &[u8],
) -> Vec<RecheckableLocator> {
    let crate::CompareOutcome::Pair { result } = &response.outcome else {
        return Vec::new();
    };
    let revision = match side {
        "left" => result
            .left
            .revision
            .clone()
            .unwrap_or_else(|| ContentRevision::of_bytes(bytes)),
        _ => result
            .right
            .revision
            .clone()
            .unwrap_or_else(|| ContentRevision::of_bytes(bytes)),
    };
    result
        .changes
        .iter()
        .filter_map(|change| {
            let location = match side {
                "left" => change.left.as_ref(),
                _ => change.right.as_ref(),
            }?;
            let span = location.span;
            if span.end as usize > bytes.len() {
                return None;
            }
            Some(RecheckableLocator {
                input_revision: revision.clone(),
                side: side.to_string(),
                byte_span: span,
                original_bytes: bytes[span.start as usize..span.end as usize].to_vec(),
            })
        })
        .collect()
}

fn drift_message(response: &crate::CompareResponse, step_id: &str, side_label: &str) -> String {
    let detail = match &response.outcome {
        crate::CompareOutcome::Pair { result } => result
            .errors
            .iter()
            .map(|error| error.message.as_str())
            .collect::<Vec<_>>()
            .join("; "),
        crate::CompareOutcome::Error { error } => error.message.clone(),
        #[cfg(feature = "directory")]
        crate::CompareOutcome::Directory { .. } => String::new(),
    };
    format!(
        "step `{step_id}` {side_label} reported drift (stale revision or size){detail}",
        detail = if detail.is_empty() {
            String::new()
        } else {
            format!(": {detail}")
        }
    )
}

/// Replay sequential workspace edits over [`compare`] and cross-check
/// file-layer vs standalone comparison parity.
///
/// Each step is executed twice: once as the file layer (with the caller's
/// declared revisions and sizes as drift guards on both sides) and once
/// standalone (same inputs, no declared guards). The replay fails closed —
/// returning [`WorkspacePilotReplayError`] with the partial report — when a
/// response is not `completed`, carries an error envelope, reports revision
/// drift (`stale`), or when the file-layer and standalone verdicts disagree
/// on equality, change count or truncation.
///
/// Every located change of the file layer is exposed as a
/// [`RecheckableLocator`] pinned to the side's content revision and carrying
/// the original bytes, so the locator can be re-checked without re-reading
/// the asset. The pilot only claims file-level verdicts; format-depth
/// capability is never asserted here.
///
/// # Errors
///
/// Returns [`WorkspacePilotReplayError`] on the first fail-closed condition;
/// `partial_report` carries every step completed before the abort.
pub fn replay_workspace_edits(
    edits: &[WorkspaceEditStep],
) -> Result<ReplayReport, WorkspacePilotReplayError> {
    let started = Instant::now();
    let mut report = empty_report();

    for (index, step) in edits.iter().enumerate() {
        let left_source = SourceInput::new(step.left_label.clone())
            .with_revision(step.left_revision.clone())
            .with_metadata(step.left.len() as u64, None);
        let right_source = SourceInput::new(step.right_label.clone())
            .with_revision(step.right_revision.clone())
            .with_metadata(step.right.len() as u64, None);

        let file_response = compare_inline(
            &format!("pilot-step-{index}-file"),
            &step.scope,
            &left_source,
            &right_source,
            &step.left,
            &step.right,
        );

        if file_response.status == ResponseStatus::Stale {
            report.duration = started.elapsed();
            return Err(WorkspacePilotReplayError {
                reason: WorkspacePilotFailure::RevisionDrift,
                message: drift_message(&file_response, &step.step_id, "file layer"),
                partial_report: report,
            });
        }
        if file_response.status != ResponseStatus::Completed {
            let (reason, message) = match &file_response.outcome {
                crate::CompareOutcome::Error { error } => (
                    WorkspacePilotFailure::ErrorOutcome,
                    format!(
                        "step `{}` file layer failed: {}",
                        step.step_id, error.message
                    ),
                ),
                _ => (
                    WorkspacePilotFailure::NonSuccessfulResponse,
                    format!(
                        "step `{}` file layer returned status `{}`",
                        step.step_id, file_response.status
                    ),
                ),
            };
            report.duration = started.elapsed();
            return Err(WorkspacePilotReplayError {
                reason,
                message,
                partial_report: report,
            });
        }

        let crate::CompareOutcome::Pair { result } = &file_response.outcome else {
            report.duration = started.elapsed();
            return Err(WorkspacePilotReplayError {
                reason: WorkspacePilotFailure::NonSuccessfulResponse,
                message: format!("step `{}` file layer produced no pair result", step.step_id),
                partial_report: report,
            });
        };
        let file_verdict = verdict_of(&file_response);
        if file_verdict == ReplayVerdict::Unknown {
            report.duration = started.elapsed();
            return Err(WorkspacePilotReplayError {
                reason: WorkspacePilotFailure::NoByteVerdict,
                message: format!(
                    "step `{}` file layer produced no byte verdict",
                    step.step_id
                ),
                partial_report: report,
            });
        }

        let standalone_response = compare_inline(
            &format!("pilot-step-{index}-standalone"),
            &step.scope,
            &SourceInput::new(step.left_label.clone()),
            &SourceInput::new(step.right_label.clone()),
            &step.left,
            &step.right,
        );
        report.comparison_count += 1;
        if standalone_response.status != ResponseStatus::Completed {
            report.duration = started.elapsed();
            return Err(WorkspacePilotReplayError {
                reason: WorkspacePilotFailure::NonSuccessfulResponse,
                message: format!(
                    "step `{}` standalone comparison failed with status `{}`",
                    step.step_id, standalone_response.status
                ),
                partial_report: report,
            });
        }
        let standalone_verdict = verdict_of(&standalone_response);

        let standalone_truncated = match &standalone_response.outcome {
            crate::CompareOutcome::Pair { result: standalone } => standalone.changes_truncated,
            _ => false,
        };
        let parity_ok = standalone_verdict == file_verdict
            && result.changes_truncated == standalone_truncated
            && result.total_changes == Some(result.changes.len() as u64);
        if !parity_ok {
            report.parity_mismatches += 1;
            report.duration = started.elapsed();
            return Err(WorkspacePilotReplayError {
                reason: WorkspacePilotFailure::ParityMismatch,
                message: format!(
                    "step `{}` file layer verdict `{}` does not match standalone verdict `{}`",
                    step.step_id, file_verdict, standalone_verdict
                ),
                partial_report: report,
            });
        }

        let mut locators = locators_of(&file_response, "left", &step.left);
        locators.extend(locators_of(&file_response, "right", &step.right));
        report.returned_bytes += returned_bytes_of(&file_response);
        report.steps.push(ReplayStepOutcome {
            step_id: step.step_id.clone(),
            scope: step.scope.clone(),
            file_layer_verdict: file_verdict,
            standalone_verdict,
            change_count: result.total_changes.unwrap_or(result.changes.len() as u64),
            changes_truncated: result.changes_truncated,
            locators,
        });
        report.comparison_count += 1;
        report.edit_count += 1;
    }

    report.duration = started.elapsed();
    Ok(report)
}
