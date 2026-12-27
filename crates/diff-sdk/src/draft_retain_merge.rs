//! Draft version retention and selective unique-content merge preview.
//!
//! Two cooperating, read-only lanes share one schema version:
//!
//! * **Retention** ([`retain_drafts`]): per-item draft selection, explicit
//!   source locking, jumping to unique paragraphs
//!   ([`jump_to_unique_parts`]), project-copy cleanup grouping
//!   ([`group_project_copies`]) and batch retain lists
//!   ([`BatchRetainReport::retain_list`]). An explicit source lock is
//!   resolved by exact revision identity and verified against every supplied
//!   constraint; when a lock cannot be resolved or a constraint fails, the
//!   item reports `LockedRevisionMissing` / `LockedSourceMismatch` with no
//!   selection and is **never** silently swapped to a newer revision, a
//!   same-name fork, or another branch across a history gap. History chains
//!   and the optional [`LineageGraph`] are attached on a best-effort basis
//!   when [`BatchRetainRequest::include_history`] is set; selection, locking,
//!   unique-part jumps and cleanup grouping stay fully functional for two
//!   local drafts when history is incomplete, branched, or disabled.
//! * **Merge preview** ([`detect_merge_hunks`], [`build_merge_preview`],
//!   [`preview_merge`]): selective merge into a separate synthetic target
//!   buffer represented by [`MergeDraftPreview`]. Originals are copied once
//!   and never modified. Paragraph-level hunks support explicit per-hunk
//!   accept, reject, and conflict resolution; same-paragraph conflicts across
//!   the two versions halt the preview with `HaltedOnConflict` and require a
//!   [`ConflictResolution`]; accepted additions never duplicate paragraphs
//!   that already exist in the target; rejected paragraph sources remain
//!   intact in both the hunk record and the source mapping; and every built
//!   preview verifies its source coverage and synthetic comparison through
//!   [`crate::compare`]. [`MergeDraftPreview::recompare`] re-runs
//!   [`crate::compare`] against the original left draft.
//!
//! Nothing in this module writes to the filesystem or mutates input bytes.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::lineage_history::{
    build_lineage_graph, ExplicitParentRef, LineageGraph, LineageObservation,
};
use crate::{
    compare, ByteInput, ByteSpan, CompareInput, CompareMode, CompareOutcome, CompareRequest,
    CompareResponse, CompareResult, ContentRevision, RunState, SdkRequest, SourceInput,
};

/// Version of the draft-retention and merge-preview schema.
pub const DRAFT_RETAIN_MERGE_SCHEMA_VERSION: &str = "diff-sdk/draft-retain-merge/1";

// ---------------------------------------------------------------------------
// Retention inputs
// ---------------------------------------------------------------------------

/// One observed revision of a draft item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DraftRevision {
    /// Caller-assigned revision identifier, unique within its item.
    pub revision_id: String,
    /// Object identity the revision belongs to. Two same-name forks carry
    /// different object ids at the same path.
    pub object_id: String,
    /// Display path of the draft when this revision was observed.
    pub path: String,
    /// Raw draft content bytes.
    pub content: Vec<u8>,
    /// Content digest of [`DraftRevision::content`].
    pub content_revision: ContentRevision,
    /// Observation time in milliseconds since the Unix epoch.
    pub observed_at_ms: i64,
    /// Parent revision identifiers in the same item's history, when known.
    /// Missing parents are history gaps; multiple parents are merges.
    pub parent_revision_ids: Vec<String>,
}

impl DraftRevision {
    /// Build a revision, computing its content digest from `content`.
    pub fn new(
        revision_id: impl Into<String>,
        object_id: impl Into<String>,
        path: impl Into<String>,
        content: impl AsRef<[u8]>,
        observed_at_ms: i64,
    ) -> Self {
        let content = content.as_ref().to_vec();
        let content_revision = ContentRevision::of_bytes(&content);
        Self {
            revision_id: revision_id.into(),
            object_id: object_id.into(),
            path: path.into(),
            content,
            content_revision,
            observed_at_ms,
            parent_revision_ids: Vec::new(),
        }
    }

    /// Add one parent revision identifier to this revision's history.
    pub fn with_parent(mut self, parent_revision_id: impl Into<String>) -> Self {
        self.parent_revision_ids.push(parent_revision_id.into());
        self
    }

    /// Replace the parent revision identifier list.
    pub fn with_parents(mut self, parent_revision_ids: Vec<String>) -> Self {
        self.parent_revision_ids = parent_revision_ids;
        self
    }
}

/// One logical draft item carrying all observed revisions in its history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DraftRetainItem {
    /// Stable item identifier across revisions.
    pub item_id: String,
    /// Project or workspace the item belongs to; used for copy-cleanup
    /// grouping across projects.
    pub project_id: String,
    /// Observed revisions of this item, in caller order.
    pub revisions: Vec<DraftRevision>,
}

impl DraftRetainItem {
    /// Build an item from its identifier, project and observed revisions.
    pub fn new(
        item_id: impl Into<String>,
        project_id: impl Into<String>,
        revisions: Vec<DraftRevision>,
    ) -> Self {
        Self {
            item_id: item_id.into(),
            project_id: project_id.into(),
            revisions,
        }
    }
}

/// Per-item selection request.
///
/// * [`ItemDraftSelection::latest`] selects the newest observed revision.
/// * [`ItemDraftSelection::select`] selects an explicit revision id without a
///   source lock; a missing revision never falls back.
/// * [`ItemDraftSelection::lock`] creates an explicit source lock. The lock
///   is honored only when the exact revision exists and every supplied
///   expected constraint matches; it is never silently swapped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemDraftSelection {
    /// Item this selection applies to.
    pub item_id: String,
    /// Requested revision identifier. `None` with `source_lock == false`
    /// requests the newest observed revision; `None` with `source_lock == true`
    /// is an unresolved lock.
    pub revision_id: Option<String>,
    /// Whether this selection is an explicit user source lock.
    pub source_lock: bool,
    /// Optional expected object identity for a source lock.
    pub expected_object_id: Option<String>,
    /// Optional expected content digest for a source lock (verified against
    /// the bytes actually carried by the revision).
    pub expected_content_revision: Option<ContentRevision>,
    /// Optional expected path for a source lock.
    pub expected_path: Option<String>,
}

impl ItemDraftSelection {
    /// Select the newest observed revision of `item_id`.
    pub fn latest(item_id: impl Into<String>) -> Self {
        Self {
            item_id: item_id.into(),
            revision_id: None,
            source_lock: false,
            expected_object_id: None,
            expected_content_revision: None,
            expected_path: None,
        }
    }

    /// Select an explicit revision of `item_id` without locking the source.
    pub fn select(item_id: impl Into<String>, revision_id: impl Into<String>) -> Self {
        Self {
            item_id: item_id.into(),
            revision_id: Some(revision_id.into()),
            source_lock: false,
            expected_object_id: None,
            expected_content_revision: None,
            expected_path: None,
        }
    }

    /// Create an explicit source lock for `revision_id` of `item_id`.
    pub fn lock(item_id: impl Into<String>, revision_id: impl Into<String>) -> Self {
        Self {
            item_id: item_id.into(),
            revision_id: Some(revision_id.into()),
            source_lock: true,
            expected_object_id: None,
            expected_content_revision: None,
            expected_path: None,
        }
    }

    /// Require the locked revision to have this object identity.
    pub fn with_expected_object_id(mut self, object_id: impl Into<String>) -> Self {
        self.expected_object_id = Some(object_id.into());
        self
    }

    /// Require the locked revision content to match this digest.
    pub fn with_expected_content_revision(mut self, revision: ContentRevision) -> Self {
        self.expected_content_revision = Some(revision);
        self
    }

    /// Require the locked revision to occupy this path.
    pub fn with_expected_path(mut self, path: impl Into<String>) -> Self {
        self.expected_path = Some(path.into());
        self
    }
}

/// Batch request for draft retention.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchRetainRequest {
    /// Draft items to select from, in output order.
    pub items: Vec<DraftRetainItem>,
    /// Per-item selections. Items without a selection default to their newest
    /// observed revision.
    pub selections: Vec<ItemDraftSelection>,
    /// Whether to attach best-effort history chains and the lineage graph.
    /// When `false` (including when optional enhancements are unavailable),
    /// selection, locking, unique-part jumps and cleanup grouping still run.
    pub include_history: bool,
}

// ---------------------------------------------------------------------------
// Retention report types
// ---------------------------------------------------------------------------

/// Resolution outcome of one item's draft selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetainStatus {
    /// An explicit source lock was resolved and all constraints matched.
    Locked,
    /// An explicit non-lock revision selection was resolved.
    Selected,
    /// No explicit selection; the newest observed revision was chosen.
    LatestSelected,
    /// An explicit source lock could not be resolved: the revision id is
    /// missing or absent. No fallback selection is made.
    LockedRevisionMissing,
    /// An explicit source lock resolved a revision, but at least one expected
    /// object/path/digest constraint did not match. No fallback selection is
    /// made.
    LockedSourceMismatch,
    /// An explicit non-lock revision selection did not exist. No fallback
    /// selection is made.
    SelectedRevisionMissing,
    /// The item carries no revisions.
    Empty,
}

impl RetainStatus {
    /// Whether this status produced a concrete selected revision.
    pub fn is_resolved(self) -> bool {
        matches!(
            self,
            RetainStatus::Locked | RetainStatus::Selected | RetainStatus::LatestSelected
        )
    }

    /// Snake-case status name as used on the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            RetainStatus::Locked => "locked",
            RetainStatus::Selected => "selected",
            RetainStatus::LatestSelected => "latest_selected",
            RetainStatus::LockedRevisionMissing => "locked_revision_missing",
            RetainStatus::LockedSourceMismatch => "locked_source_mismatch",
            RetainStatus::SelectedRevisionMissing => "selected_revision_missing",
            RetainStatus::Empty => "empty",
        }
    }
}

/// The concrete revision selected for one item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectedDraft {
    /// Selected revision identifier.
    pub revision_id: String,
    /// Object identity of the selected revision.
    pub object_id: String,
    /// Path of the selected revision.
    pub path: String,
    /// Content bytes of the selected revision.
    pub content: Vec<u8>,
    /// Digest computed from the selected content bytes.
    pub content_revision: ContentRevision,
    /// Observation time of the selected revision.
    pub observed_at_ms: i64,
}

/// A paragraph of the selected revision that appears in no sibling revision
/// of the same item, with a revision-bound jump span in the original bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UniquePartLocator {
    /// Item the unique paragraph belongs to.
    pub item_id: String,
    /// Revision the locator was computed against.
    pub revision_id: String,
    /// 1-based line number in the selected revision.
    pub line: u64,
    /// Half-open byte span of the paragraph text in the selected revision's
    /// original bytes (line terminators excluded).
    pub span: ByteSpan,
    /// Paragraph text.
    pub text: String,
}

/// Completeness of the observed history chain for the selected revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HistoryState {
    /// History attachment was disabled for the request.
    Disabled,
    /// All parent links resolved and no branch or same-name fork was observed.
    Complete,
    /// At least one parent link points at an unobserved revision.
    Incomplete,
    /// No missing parent link was observed, but the item carries branches,
    /// merges or same-name forks.
    Branched,
    /// Both a missing parent link and a branch/merge/fork were observed.
    IncompleteAndBranched,
}

/// Attached history chain for one selected revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryChain {
    /// Completeness classification of the observed history.
    pub state: HistoryState,
    /// Resolved ancestor revision identifiers, nearest-first.
    pub ancestor_revision_ids: Vec<String>,
    /// Parent revision identifiers referenced but not observed in the item.
    pub missing_parent_ids: Vec<String>,
    /// Revision identifiers that are branch, merge, root-split or same-name
    /// fork points.
    pub branch_point_revision_ids: Vec<String>,
}

/// Non-fatal observation recorded while building a retention report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RetainWarning {
    /// A selection referenced an item id that was not present in the request.
    SelectionForUnknownItem {
        /// Unknown item id.
        item_id: String,
    },
    /// A source lock was requested without a revision id.
    LockMissingRevisionId {
        /// Item whose lock lacked a revision id.
        item_id: String,
    },
    /// A revision's declared digest did not match its content bytes.
    DeclaredRevisionDigestMismatch {
        /// Item carrying the revision.
        item_id: String,
        /// Revision with the mismatched digest.
        revision_id: String,
    },
    /// The selected revision's history chain references unobserved parents.
    HistoryGap {
        /// Item carrying the gap.
        item_id: String,
        /// Unobserved parent revision identifiers.
        missing_parent_ids: Vec<String>,
    },
    /// The selected revision's history contains branches, merges or forks.
    HistoryBranched {
        /// Item carrying the branch.
        item_id: String,
    },
}

/// Retention result for one item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetainEntry {
    /// Item identifier.
    pub item_id: String,
    /// Project or workspace of the item.
    pub project_id: String,
    /// Resolution status of the item's selection.
    pub status: RetainStatus,
    /// Whether an explicit source lock was requested for this item.
    pub source_lock_requested: bool,
    /// Whether an explicit source lock was requested and honored exactly.
    pub lock_honored: bool,
    /// Revision id the caller requested, when one was supplied.
    pub requested_revision_id: Option<String>,
    /// Concrete selected draft, absent when resolution failed.
    pub selected: Option<SelectedDraft>,
    /// Unique paragraph locators of the selected revision relative to the
    /// item's sibling revisions. Empty when no revision was selected.
    pub unique_parts: Vec<UniquePartLocator>,
    /// Attached history chain when history attachment was requested and a
    /// revision was selected.
    pub history: Option<HistoryChain>,
}

impl RetainEntry {
    /// Whether this entry resolved a concrete selected revision.
    pub fn is_resolved(&self) -> bool {
        self.status.is_resolved() && self.selected.is_some()
    }
}

/// One member of a project-copy cleanup group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectCopyMember {
    /// Project or workspace of the member.
    pub project_id: String,
    /// Item identifier of the member.
    pub item_id: String,
    /// Selected revision identifier of the member.
    pub revision_id: String,
    /// Selected path of the member.
    pub path: String,
    /// Whether the member is protected by an honored explicit source lock.
    pub source_locked: bool,
}

/// A group of at least two selected drafts across projects sharing one exact
/// content digest. Grouping is content-addressed, never name-addressed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectCopyGroup {
    /// Exact content digest shared by every member.
    pub content_revision: ContentRevision,
    /// Number of members in the group.
    pub size: usize,
    /// Every member, in first-appearance order.
    pub members: Vec<ProjectCopyMember>,
    /// Members protected from cleanup by an honored explicit source lock.
    pub protected_members: Vec<ProjectCopyMember>,
    /// Members not protected by a source lock; cleanup previews may consider
    /// only these.
    pub removable_members: Vec<ProjectCopyMember>,
}

/// Compact list row for one retained item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetainListEntry {
    /// Item identifier.
    pub item_id: String,
    /// Project or workspace of the item.
    pub project_id: String,
    /// Selected revision id, when resolved.
    pub revision_id: Option<String>,
    /// Selected path, when resolved.
    pub path: Option<String>,
    /// Resolution status.
    pub status: RetainStatus,
    /// Whether a source lock was requested.
    pub source_locked: bool,
    /// Whether the source lock was honored.
    pub lock_honored: bool,
    /// Number of unique paragraph locators attached to the entry.
    pub unique_part_count: usize,
}

/// Complete batch retention report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchRetainReport {
    /// Schema version (`diff-sdk/draft-retain-merge/1`).
    pub schema_version: String,
    /// Per-item retention entries, in request order.
    pub entries: Vec<RetainEntry>,
    /// Exact-content copy groups across projects (groups of two or more).
    pub cleanup_groups: Vec<ProjectCopyGroup>,
    /// Compact batch retain list, in request order.
    pub retain_list: Vec<RetainListEntry>,
    /// Non-fatal observations.
    pub warnings: Vec<RetainWarning>,
    /// Best-effort lineage graph over every observed revision when history
    /// attachment was requested; `None` when disabled.
    pub lineage_graph: Option<LineageGraph>,
    /// Number of entries that resolved a concrete selected revision.
    pub resolved_count: usize,
    /// Number of entries that did not resolve a selected revision.
    pub unresolved_count: usize,
    /// Number of entries whose explicit source lock was honored.
    pub locked_count: usize,
    /// Total number of unique-part locators over all entries.
    pub unique_parts_total: usize,
}

// ---------------------------------------------------------------------------
// Retention internals
// ---------------------------------------------------------------------------

/// A paragraph or line with its exact byte span in the original content.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RawParagraph {
    text: String,
    span: ByteSpan,
    line: u64,
}

/// Split UTF-8 content into lines with exact spans excluding line terminators.
fn split_paragraphs(text: &str) -> Vec<RawParagraph> {
    let mut paragraphs = Vec::new();
    let bytes = text.as_bytes();
    let mut start = 0usize;
    let mut line_number = 1u64;
    for (index, byte) in bytes.iter().enumerate() {
        if *byte != b'\n' {
            continue;
        }
        let mut end = index;
        if end > start && bytes[end - 1] == b'\r' {
            end -= 1;
        }
        paragraphs.push(RawParagraph {
            text: text[start..end].to_string(),
            span: ByteSpan::new(start as u64, end as u64),
            line: line_number,
        });
        start = index + 1;
        line_number += 1;
    }
    if start < bytes.len() {
        paragraphs.push(RawParagraph {
            text: text[start..].to_string(),
            span: ByteSpan::new(start as u64, bytes.len() as u64),
            line: line_number,
        });
    }
    paragraphs
}

struct SelectionOutcome<'a> {
    status: RetainStatus,
    requested_revision_id: Option<String>,
    source_lock_requested: bool,
    lock_honored: bool,
    revision: Option<&'a DraftRevision>,
}

fn select_revision<'a>(
    item: &'a DraftRetainItem,
    selection: Option<&ItemDraftSelection>,
    warnings: &mut Vec<RetainWarning>,
) -> SelectionOutcome<'a> {
    let source_lock_requested = selection.is_some_and(|selection| selection.source_lock);
    let requested_revision_id = selection.and_then(|selection| selection.revision_id.clone());

    if let Some(selection) = selection {
        if selection.source_lock {
            let Some(revision_id) = selection.revision_id.as_deref() else {
                warnings.push(RetainWarning::LockMissingRevisionId {
                    item_id: item.item_id.clone(),
                });
                return SelectionOutcome {
                    status: RetainStatus::LockedRevisionMissing,
                    requested_revision_id: None,
                    source_lock_requested,
                    lock_honored: false,
                    revision: None,
                };
            };
            let Some(revision) = item
                .revisions
                .iter()
                .find(|revision| revision.revision_id == revision_id)
            else {
                return SelectionOutcome {
                    status: RetainStatus::LockedRevisionMissing,
                    requested_revision_id,
                    source_lock_requested,
                    lock_honored: false,
                    revision: None,
                };
            };
            // Constraints are checked against the exact revision found by id;
            // a mismatch fails closed and never selects another revision.
            let actual_revision = ContentRevision::of_bytes(&revision.content);
            let object_matches = selection
                .expected_object_id
                .as_deref()
                .is_none_or(|expected| expected == revision.object_id.as_str());
            let path_matches = selection
                .expected_path
                .as_deref()
                .is_none_or(|expected| expected == revision.path.as_str());
            let digest_matches = selection
                .expected_content_revision
                .as_ref()
                .is_none_or(|expected| expected == &actual_revision);
            if !(object_matches && path_matches && digest_matches) {
                return SelectionOutcome {
                    status: RetainStatus::LockedSourceMismatch,
                    requested_revision_id,
                    source_lock_requested,
                    lock_honored: false,
                    revision: None,
                };
            }
            return SelectionOutcome {
                status: RetainStatus::Locked,
                requested_revision_id,
                source_lock_requested,
                lock_honored: true,
                revision: Some(revision),
            };
        }
        if let Some(revision_id) = selection.revision_id.as_deref() {
            let revision = item
                .revisions
                .iter()
                .find(|revision| revision.revision_id == revision_id);
            let status = if revision.is_some() {
                RetainStatus::Selected
            } else {
                RetainStatus::SelectedRevisionMissing
            };
            return SelectionOutcome {
                status,
                requested_revision_id,
                source_lock_requested: false,
                lock_honored: false,
                revision,
            };
        }
    }

    if item.revisions.is_empty() {
        return SelectionOutcome {
            status: RetainStatus::Empty,
            requested_revision_id,
            source_lock_requested: false,
            lock_honored: false,
            revision: None,
        };
    }
    let mut newest = &item.revisions[0];
    for revision in item.revisions.iter().skip(1) {
        if revision.observed_at_ms >= newest.observed_at_ms {
            newest = revision;
        }
    }
    SelectionOutcome {
        status: RetainStatus::LatestSelected,
        requested_revision_id,
        source_lock_requested: false,
        lock_honored: false,
        revision: Some(newest),
    }
}

/// Locate paragraphs of `revision_id` that appear in no sibling revision of
/// the same item.
///
/// Returns an empty list when the revision is absent or its bytes are not
/// valid UTF-8. Spans cover paragraph text bytes in the selected revision's
/// original content.
#[must_use]
pub fn jump_to_unique_parts(item: &DraftRetainItem, revision_id: &str) -> Vec<UniquePartLocator> {
    let Some((target_index, target)) = item
        .revisions
        .iter()
        .enumerate()
        .find(|(_, revision)| revision.revision_id == revision_id)
    else {
        return Vec::new();
    };
    let Ok(target_text) = std::str::from_utf8(&target.content) else {
        return Vec::new();
    };
    let mut sibling_paragraphs: BTreeSet<String> = BTreeSet::new();
    for (index, revision) in item.revisions.iter().enumerate() {
        if index == target_index {
            continue;
        }
        let Ok(text) = std::str::from_utf8(&revision.content) else {
            continue;
        };
        for paragraph in split_paragraphs(text) {
            sibling_paragraphs.insert(paragraph.text);
        }
    }
    let mut locators = Vec::new();
    for paragraph in split_paragraphs(target_text) {
        if paragraph.text.trim().is_empty() {
            continue;
        }
        if sibling_paragraphs.contains(&paragraph.text) {
            continue;
        }
        locators.push(UniquePartLocator {
            item_id: item.item_id.clone(),
            revision_id: revision_id.to_string(),
            line: paragraph.line,
            span: paragraph.span,
            text: paragraph.text,
        });
    }
    locators
}

fn compute_history_chain(item: &DraftRetainItem, revision_id: &str) -> Option<HistoryChain> {
    let selected = item
        .revisions
        .iter()
        .find(|revision| revision.revision_id == revision_id)?;
    let by_id: BTreeMap<&str, &DraftRevision> = item
        .revisions
        .iter()
        .map(|revision| (revision.revision_id.as_str(), revision))
        .collect();

    let mut ancestor_revision_ids = Vec::new();
    let mut ancestor_seen: BTreeSet<String> = BTreeSet::new();
    let mut missing_parent_ids = Vec::new();
    let mut missing_seen: BTreeSet<String> = BTreeSet::new();
    let mut queue: VecDeque<String> = selected.parent_revision_ids.iter().cloned().collect();
    while let Some(parent_id) = queue.pop_front() {
        match by_id.get(parent_id.as_str()) {
            Some(parent) => {
                if ancestor_seen.insert(parent_id.clone()) {
                    ancestor_revision_ids.push(parent_id);
                    for grandparent in &parent.parent_revision_ids {
                        queue.push_back(grandparent.clone());
                    }
                }
            }
            None => {
                if missing_seen.insert(parent_id.clone()) {
                    missing_parent_ids.push(parent_id);
                }
            }
        }
    }

    let mut branch_points: BTreeSet<String> = BTreeSet::new();
    let mut child_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for revision in &item.revisions {
        if revision.parent_revision_ids.len() > 1 {
            branch_points.insert(revision.revision_id.clone());
        }
        for parent_id in &revision.parent_revision_ids {
            *child_counts.entry(parent_id.as_str()).or_default() += 1;
        }
    }
    for (parent_id, child_count) in child_counts {
        if child_count > 1 {
            branch_points.insert(parent_id.to_string());
        }
    }
    let roots: Vec<&str> = item
        .revisions
        .iter()
        .filter(|revision| revision.parent_revision_ids.is_empty())
        .map(|revision| revision.revision_id.as_str())
        .collect();
    if roots.len() > 1 {
        for root in roots {
            branch_points.insert(root.to_string());
        }
    }
    let mut objects_by_path: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for revision in &item.revisions {
        objects_by_path
            .entry(revision.path.as_str())
            .or_default()
            .insert(revision.object_id.as_str());
    }
    for revision in &item.revisions {
        let same_name_fork = objects_by_path
            .get(revision.path.as_str())
            .is_some_and(|objects| objects.len() > 1);
        if same_name_fork {
            branch_points.insert(revision.revision_id.clone());
        }
    }

    let missing_gap = !missing_parent_ids.is_empty();
    let branched = !branch_points.is_empty();
    let state = match (missing_gap, branched) {
        (true, true) => HistoryState::IncompleteAndBranched,
        (true, false) => HistoryState::Incomplete,
        (false, true) => HistoryState::Branched,
        (false, false) => HistoryState::Complete,
    };
    Some(HistoryChain {
        state,
        ancestor_revision_ids,
        missing_parent_ids,
        branch_point_revision_ids: branch_points.into_iter().collect(),
    })
}

fn build_report_lineage(items: &[DraftRetainItem]) -> LineageGraph {
    let mut observations = Vec::new();
    for item in items {
        for revision in &item.revisions {
            let mut explicit_parents = Vec::new();
            for parent_id in &revision.parent_revision_ids {
                match item
                    .revisions
                    .iter()
                    .find(|candidate| &candidate.revision_id == parent_id)
                {
                    Some(parent) => explicit_parents.push(ExplicitParentRef {
                        object_id: format!("{}:{}", item.item_id, parent.object_id),
                        revision: ContentRevision::of_bytes(&parent.content),
                    }),
                    None => explicit_parents.push(ExplicitParentRef {
                        object_id: format!("{}:unresolved", item.item_id),
                        revision: ContentRevision(format!("unresolved:{parent_id}")),
                    }),
                }
            }
            observations.push(LineageObservation {
                observation_id: format!("{}:{}", item.item_id, revision.revision_id),
                object_id: format!("{}:{}", item.item_id, revision.object_id),
                logical_path: revision.path.clone(),
                revision: ContentRevision::of_bytes(&revision.content),
                observed_at_ms: revision.observed_at_ms,
                explicit_parents,
            });
        }
    }
    build_lineage_graph(&observations)
}

/// Group selected drafts across projects by exact content digest.
///
/// Only groups of two or more selected drafts are returned. Members with an
/// honored explicit source lock appear in
/// [`ProjectCopyGroup::protected_members`] and are excluded from
/// [`ProjectCopyGroup::removable_members`]. Names and paths never participate
/// in grouping.
#[must_use]
pub fn group_project_copies(entries: &[RetainEntry]) -> Vec<ProjectCopyGroup> {
    let mut order: Vec<ContentRevision> = Vec::new();
    let mut by_revision: BTreeMap<ContentRevision, Vec<ProjectCopyMember>> = BTreeMap::new();
    for entry in entries {
        let Some(selected) = &entry.selected else {
            continue;
        };
        let member = ProjectCopyMember {
            project_id: entry.project_id.clone(),
            item_id: entry.item_id.clone(),
            revision_id: selected.revision_id.clone(),
            path: selected.path.clone(),
            source_locked: entry.source_lock_requested && entry.lock_honored,
        };
        let members = by_revision
            .entry(selected.content_revision.clone())
            .or_default();
        if members.is_empty() {
            order.push(selected.content_revision.clone());
        }
        members.push(member);
    }
    let mut groups = Vec::new();
    for revision in order {
        let Some(members) = by_revision.remove(&revision) else {
            continue;
        };
        if members.len() < 2 {
            continue;
        }
        let protected_members: Vec<ProjectCopyMember> = members
            .iter()
            .filter(|member| member.source_locked)
            .cloned()
            .collect();
        let removable_members: Vec<ProjectCopyMember> = members
            .iter()
            .filter(|member| !member.source_locked)
            .cloned()
            .collect();
        groups.push(ProjectCopyGroup {
            content_revision: revision,
            size: members.len(),
            members,
            protected_members,
            removable_members,
        });
    }
    groups
}

/// Run draft selection, locking, unique-part jump location, cleanup grouping
/// and batch retain-list construction for a whole request.
///
/// Items without a selection choose their newest observed revision. Every
/// explicit source lock resolves only its exact revision and verifies all
/// optional expected constraints; an unresolved or mismatched lock produces
/// no selection and never falls back. History chains and the lineage graph
/// are attached only when [`BatchRetainRequest::include_history`] is `true`,
/// and history gaps/branches never block selection or locking.
#[must_use]
pub fn retain_drafts(request: &BatchRetainRequest) -> BatchRetainReport {
    let mut warnings: Vec<RetainWarning> = Vec::new();

    let item_ids: BTreeSet<&str> = request
        .items
        .iter()
        .map(|item| item.item_id.as_str())
        .collect();
    for selection in &request.selections {
        if !item_ids.contains(selection.item_id.as_str()) {
            warnings.push(RetainWarning::SelectionForUnknownItem {
                item_id: selection.item_id.clone(),
            });
        }
    }
    let mut selection_by_item: BTreeMap<&str, &ItemDraftSelection> = BTreeMap::new();
    for selection in &request.selections {
        selection_by_item
            .entry(selection.item_id.as_str())
            .or_insert(selection);
    }

    let mut entries = Vec::with_capacity(request.items.len());
    for item in &request.items {
        let selection = selection_by_item.get(item.item_id.as_str()).copied();
        let outcome = select_revision(item, selection, &mut warnings);

        let mut selected = None;
        if let Some(revision) = outcome.revision {
            let actual_revision = ContentRevision::of_bytes(&revision.content);
            if revision.content_revision != actual_revision {
                warnings.push(RetainWarning::DeclaredRevisionDigestMismatch {
                    item_id: item.item_id.clone(),
                    revision_id: revision.revision_id.clone(),
                });
            }
            selected = Some(SelectedDraft {
                revision_id: revision.revision_id.clone(),
                object_id: revision.object_id.clone(),
                path: revision.path.clone(),
                content: revision.content.clone(),
                content_revision: actual_revision,
                observed_at_ms: revision.observed_at_ms,
            });
        }

        let unique_parts = match &selected {
            Some(selected) => jump_to_unique_parts(item, &selected.revision_id),
            None => Vec::new(),
        };

        let history = if request.include_history {
            selected
                .as_ref()
                .and_then(|selected| compute_history_chain(item, &selected.revision_id))
        } else {
            None
        };
        if let Some(chain) = &history {
            if !chain.missing_parent_ids.is_empty() {
                warnings.push(RetainWarning::HistoryGap {
                    item_id: item.item_id.clone(),
                    missing_parent_ids: chain.missing_parent_ids.clone(),
                });
            }
            if matches!(
                chain.state,
                HistoryState::Branched | HistoryState::IncompleteAndBranched
            ) {
                warnings.push(RetainWarning::HistoryBranched {
                    item_id: item.item_id.clone(),
                });
            }
        }

        entries.push(RetainEntry {
            item_id: item.item_id.clone(),
            project_id: item.project_id.clone(),
            status: outcome.status,
            source_lock_requested: outcome.source_lock_requested,
            lock_honored: outcome.lock_honored,
            requested_revision_id: outcome.requested_revision_id,
            selected,
            unique_parts,
            history,
        });
    }

    let cleanup_groups = group_project_copies(&entries);
    let retain_list = entries
        .iter()
        .map(|entry| RetainListEntry {
            item_id: entry.item_id.clone(),
            project_id: entry.project_id.clone(),
            revision_id: entry
                .selected
                .as_ref()
                .map(|selected| selected.revision_id.clone()),
            path: entry
                .selected
                .as_ref()
                .map(|selected| selected.path.clone()),
            status: entry.status,
            source_locked: entry.source_lock_requested,
            lock_honored: entry.lock_honored,
            unique_part_count: entry.unique_parts.len(),
        })
        .collect();
    let resolved_count = entries.iter().filter(|entry| entry.is_resolved()).count();
    let unresolved_count = entries.len().saturating_sub(resolved_count);
    let locked_count = entries.iter().filter(|entry| entry.lock_honored).count();
    let unique_parts_total = entries.iter().map(|entry| entry.unique_parts.len()).sum();
    let lineage_graph = if request.include_history {
        Some(build_report_lineage(&request.items))
    } else {
        None
    };

    BatchRetainReport {
        schema_version: DRAFT_RETAIN_MERGE_SCHEMA_VERSION.to_string(),
        entries,
        cleanup_groups,
        retain_list,
        warnings,
        lineage_graph,
        resolved_count,
        unresolved_count,
        locked_count,
        unique_parts_total,
    }
}

// ---------------------------------------------------------------------------
// Merge preview types
// ---------------------------------------------------------------------------

/// Which original draft a paragraph source belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MergeSide {
    /// The left (current) draft.
    Left,
    /// The right (incoming) draft.
    Right,
}

/// One input draft handed to the merge preview.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeDraftInput {
    /// Item identifier of the draft.
    pub item_id: String,
    /// Revision identifier of the draft.
    pub revision_id: String,
    /// Display path of the draft.
    pub path: String,
    /// Raw draft content bytes. Never mutated by the preview.
    pub content: Vec<u8>,
}

impl MergeDraftInput {
    /// Build a merge input from identity fields and raw content.
    pub fn new(
        item_id: impl Into<String>,
        revision_id: impl Into<String>,
        path: impl Into<String>,
        content: impl AsRef<[u8]>,
    ) -> Self {
        Self {
            item_id: item_id.into(),
            revision_id: revision_id.into(),
            path: path.into(),
            content: content.as_ref().to_vec(),
        }
    }

    /// Content digest of this input's bytes.
    #[must_use]
    pub fn revision(&self) -> ContentRevision {
        ContentRevision::of_bytes(&self.content)
    }
}

/// Exact source mapping for one paragraph in an original draft.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParagraphSource {
    /// Item identifier of the source draft.
    pub item_id: String,
    /// Revision identifier of the source draft.
    pub revision_id: String,
    /// Path of the source draft.
    pub path: String,
    /// Which original draft the paragraph comes from.
    pub side: MergeSide,
    /// Half-open byte span of the paragraph text in the original bytes
    /// (line terminators excluded).
    pub span: ByteSpan,
    /// 1-based line number in the original draft.
    pub line: u64,
    /// Paragraph text.
    pub text: String,
}

/// Classification of one merge hunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MergeHunkKind {
    /// Only the right draft contributes paragraphs at this position.
    Addition,
    /// Only the left draft contributes paragraphs at this position; the right
    /// draft omitted them.
    Deletion,
    /// Both drafts contribute different paragraphs at the same position;
    /// this is a same-paragraph conflict requiring explicit resolution.
    Conflict,
}

/// One detected hunk between the left and right drafts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeHunk {
    /// Deterministic hunk identifier (`hunk-0001`, ...).
    pub hunk_id: String,
    /// Hunk classification.
    pub kind: MergeHunkKind,
    /// Left-draft paragraph sources for this hunk, in original order.
    pub left_paragraphs: Vec<ParagraphSource>,
    /// Right-draft paragraph sources for this hunk, in original order.
    pub right_paragraphs: Vec<ParagraphSource>,
}

/// Result of detecting merge hunks between two drafts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeHunkPlan {
    /// Schema version (`diff-sdk/draft-retain-merge/1`).
    pub schema_version: String,
    /// Left item identifier.
    pub left_item_id: String,
    /// Left revision identifier.
    pub left_revision_id: String,
    /// Right item identifier.
    pub right_item_id: String,
    /// Right revision identifier.
    pub right_revision_id: String,
    /// Digest of the left original bytes the plan was computed from.
    pub left_content_revision: ContentRevision,
    /// Digest of the right original bytes the plan was computed from.
    pub right_content_revision: ContentRevision,
    /// Detected hunks in document order.
    pub hunks: Vec<MergeHunk>,
    /// Number of conflict hunks in [`MergeHunkPlan::hunks`].
    pub conflict_count: usize,
    /// State of the baseline [`crate::compare`] run.
    pub compare_state: RunState,
    /// Number of located changes the baseline comparison reported.
    pub compare_change_count: usize,
}

/// Explicit resolution of a same-paragraph conflict hunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictResolution {
    /// Keep the left draft's paragraphs for the conflicting region.
    TakeLeft,
    /// Keep the right draft's paragraphs for the conflicting region.
    TakeRight,
}

/// Caller decision for one merge hunk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum HunkAction {
    /// Accept an addition (apply right paragraphs with dedup) or a deletion
    /// (omit the left paragraphs).
    Accept,
    /// Reject an addition (apply nothing) or a deletion (keep the left
    /// paragraphs with their sources intact).
    Reject,
    /// Resolve a same-paragraph conflict. Only valid on a conflict hunk.
    Resolve {
        /// Which side wins the conflict.
        resolution: ConflictResolution,
    },
}

/// One caller decision bound to a hunk identifier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeHunkDecision {
    /// Hunk identifier the decision applies to.
    pub hunk_id: String,
    /// Decision action.
    pub action: HunkAction,
}

impl MergeHunkDecision {
    /// Build a decision for `hunk_id`.
    pub fn new(hunk_id: impl Into<String>, action: HunkAction) -> Self {
        Self {
            hunk_id: hunk_id.into(),
            action,
        }
    }
}

/// Preview lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MergePreviewState {
    /// All conflicts were resolved and a synthetic target was built and
    /// verified.
    Ready,
    /// At least one same-paragraph conflict lacks an explicit resolution; no
    /// target buffer was synthesized.
    HaltedOnConflict,
}

/// Decision actually applied to one hunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppliedHunkDecision {
    /// A non-conflict hunk was accepted.
    Accepted,
    /// A non-conflict hunk was rejected or left undecided (default reject).
    Rejected,
    /// A conflict hunk was resolved explicitly.
    Resolved(ConflictResolution),
    /// A conflict hunk had no valid explicit resolution.
    UnresolvedConflict,
}

/// Outcome record for one hunk in a merge preview.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeHunkOutcome {
    /// The detected hunk, including all original paragraph sources whether or
    /// not the hunk was accepted.
    pub hunk: MergeHunk,
    /// Explicit decision supplied by the caller, when any.
    pub decision: Option<HunkAction>,
    /// Decision actually applied.
    pub applied: AppliedHunkDecision,
    /// Whether the caller supplied an explicit decision for this hunk.
    pub explicit: bool,
    /// Number of paragraphs this hunk wrote into the synthetic target.
    pub applied_paragraph_count: usize,
    /// Number of added paragraphs skipped because an identical paragraph was
    /// already present in the target.
    pub deduplicated_paragraph_count: usize,
}

/// One paragraph in the synthetic target with its exact original source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetParagraph {
    /// Zero-based paragraph index in the synthetic target.
    pub index: usize,
    /// 1-based line number in the synthetic target.
    pub line: u64,
    /// Paragraph text.
    pub text: String,
    /// Exact source mapping back to one original draft.
    pub source: ParagraphSource,
    /// Hunk that produced this paragraph, or `None` for an unchanged left
    /// paragraph.
    pub from_hunk_id: Option<String>,
    /// Conflict resolution that selected this paragraph, when applicable.
    pub resolution: Option<ConflictResolution>,
}

/// Verification summary attached to every ready merge preview.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeVerification {
    /// Whether both original drafts still hash to their initial revisions.
    pub originals_unchanged: bool,
    /// Digest of the left original at preview start.
    pub left_original_revision: ContentRevision,
    /// Digest of the right original at preview start.
    pub right_original_revision: ContentRevision,
    /// Digest of the synthetic target bytes.
    pub target_revision: ContentRevision,
    /// Number of target paragraphs covered by the source map.
    pub target_paragraph_count: usize,
    /// Whether every target paragraph maps to an exact in-bounds source span
    /// in one of the two originals.
    pub source_coverage_complete: bool,
    /// Number of target paragraphs whose source mapping failed validation.
    pub invalid_source_spans: usize,
    /// Whether the verification [`crate::compare`] result validated.
    pub compare_valid: bool,
    /// State of the verification [`crate::compare`] run.
    pub compare_state: RunState,
    /// Number of located changes the verification comparison reported.
    pub compare_change_count: usize,
}

/// Selective merge preview into a separate synthetic target buffer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeDraftPreview {
    /// Schema version (`diff-sdk/draft-retain-merge/1`).
    pub schema_version: String,
    /// Snapshot of the untouched left original.
    pub left_original: MergeDraftInput,
    /// Snapshot of the untouched right original.
    pub right_original: MergeDraftInput,
    /// Digest of the left original.
    pub left_original_revision: ContentRevision,
    /// Digest of the right original.
    pub right_original_revision: ContentRevision,
    /// Preview state.
    pub state: MergePreviewState,
    /// Per-hunk outcomes in document order.
    pub hunks: Vec<MergeHunkOutcome>,
    /// Conflict hunk identifiers lacking a valid resolution.
    pub unresolved_hunk_ids: Vec<String>,
    /// Synthetic merged target text when [`MergeDraftPreview::state`] is
    /// [`MergePreviewState::Ready`]; `None` when halted.
    pub target_content: Option<String>,
    /// Digest of the synthetic target when ready.
    pub target_revision: Option<ContentRevision>,
    /// Source-mapped paragraphs of the synthetic target when ready.
    pub target_paragraphs: Vec<TargetParagraph>,
    /// Total number of added paragraphs skipped as duplicates.
    pub deduplicated_paragraph_count: usize,
    /// Number of non-conflict hunks accepted.
    pub accepted_hunk_count: usize,
    /// Number of non-conflict hunks rejected or left undecided.
    pub rejected_hunk_count: usize,
    /// Number of conflict hunks resolved explicitly.
    pub resolved_conflict_count: usize,
    /// Verification summary when a target was built.
    pub verification: Option<MergeVerification>,
}

/// Error produced by merge preview operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MergePreviewError {
    /// A merge input carried an empty required identity field.
    InvalidInput {
        /// Human-readable explanation.
        message: String,
    },
    /// One draft input is not valid UTF-8 and cannot be merged by paragraph.
    NonUtf8Input {
        /// Which input was not UTF-8.
        side: MergeSide,
    },
    /// An internal [`crate::compare`] call failed.
    CompareFailed {
        /// Human-readable explanation.
        message: String,
    },
    /// A plan was not produced from the supplied draft inputs.
    PlanMismatch {
        /// Human-readable explanation.
        message: String,
    },
    /// A decision referenced an unknown hunk, duplicated a hunk, or used a
    /// conflict resolution on a non-conflict hunk.
    InvalidDecision {
        /// Human-readable explanation.
        message: String,
    },
    /// Re-comparison was requested on a preview halted by conflicts.
    HaltedOnConflict {
        /// Number of unresolved conflict hunks.
        unresolved: usize,
    },
    /// The synthetic target failed source-coverage or comparison
    /// verification.
    VerificationFailed {
        /// Human-readable explanation.
        message: String,
    },
}

impl fmt::Display for MergePreviewError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MergePreviewError::InvalidInput { message } => {
                write!(formatter, "invalid merge preview input: {message}")
            }
            MergePreviewError::NonUtf8Input { side } => match side {
                MergeSide::Left => write!(formatter, "left draft input is not valid UTF-8"),
                MergeSide::Right => write!(formatter, "right draft input is not valid UTF-8"),
            },
            MergePreviewError::CompareFailed { message } => {
                write!(formatter, "comparison failed: {message}")
            }
            MergePreviewError::PlanMismatch { message } => {
                write!(formatter, "merge plan mismatch: {message}")
            }
            MergePreviewError::InvalidDecision { message } => {
                write!(formatter, "invalid merge hunk decision: {message}")
            }
            MergePreviewError::HaltedOnConflict { unresolved } => write!(
                formatter,
                "merge preview halted on {unresolved} unresolved conflict hunk(s)"
            ),
            MergePreviewError::VerificationFailed { message } => {
                write!(formatter, "merge verification failed: {message}")
            }
        }
    }
}

impl std::error::Error for MergePreviewError {}

// ---------------------------------------------------------------------------
// Merge preview internals
// ---------------------------------------------------------------------------

enum LcsOp {
    Equal(usize, usize),
    Delete(usize),
    Insert(usize),
}

enum AlignBlock {
    Equal {
        left: usize,
    },
    Hunk {
        kind: MergeHunkKind,
        left: Vec<usize>,
        right: Vec<usize>,
    },
}

struct HunkSpec {
    hunk_id: String,
    kind: MergeHunkKind,
    left_indices: Vec<usize>,
    right_indices: Vec<usize>,
}

fn lcs_ops(left: &[RawParagraph], right: &[RawParagraph]) -> Vec<LcsOp> {
    let mut input: imara_diff::intern::InternedInput<&str> =
        imara_diff::intern::InternedInput::default();
    input.update_before(left.iter().map(|paragraph| paragraph.text.as_str()));
    input.update_after(right.iter().map(|paragraph| paragraph.text.as_str()));

    let mut ops = Vec::with_capacity(left.len() + right.len());
    let mut left_cursor = 0u32;
    let mut right_cursor = 0u32;
    imara_diff::diff(
        imara_diff::Algorithm::Myers,
        &input,
        |before: std::ops::Range<u32>, after: std::ops::Range<u32>| {
            // Reconstruct the unchanged gap preceding this change hunk as
            // paired equal operations.
            let gap = before.start.saturating_sub(left_cursor);
            debug_assert_eq!(gap, after.start.saturating_sub(right_cursor));
            for offset in 0..gap {
                ops.push(LcsOp::Equal(
                    (left_cursor + offset) as usize,
                    (right_cursor + offset) as usize,
                ));
            }
            for left_index in before.start..before.end {
                ops.push(LcsOp::Delete(left_index as usize));
            }
            for right_index in after.start..after.end {
                ops.push(LcsOp::Insert(right_index as usize));
            }
            left_cursor = before.end;
            right_cursor = after.end;
        },
    );

    // Trailing unchanged gap after the final change hunk, followed by any
    // degenerate leftovers.
    while (left_cursor as usize) < left.len() && (right_cursor as usize) < right.len() {
        ops.push(LcsOp::Equal(left_cursor as usize, right_cursor as usize));
        left_cursor += 1;
        right_cursor += 1;
    }
    while (left_cursor as usize) < left.len() {
        ops.push(LcsOp::Delete(left_cursor as usize));
        left_cursor += 1;
    }
    while (right_cursor as usize) < right.len() {
        ops.push(LcsOp::Insert(right_cursor as usize));
        right_cursor += 1;
    }
    ops
}

fn flush_hunk(
    blocks: &mut Vec<AlignBlock>,
    pending_left: &mut Vec<usize>,
    pending_right: &mut Vec<usize>,
) {
    if pending_left.is_empty() && pending_right.is_empty() {
        return;
    }
    let kind = match (pending_left.is_empty(), pending_right.is_empty()) {
        (false, false) => MergeHunkKind::Conflict,
        (false, true) => MergeHunkKind::Deletion,
        (true, false) => MergeHunkKind::Addition,
        (true, true) => return,
    };
    blocks.push(AlignBlock::Hunk {
        kind,
        left: std::mem::take(pending_left),
        right: std::mem::take(pending_right),
    });
}

fn align_blocks(left: &[RawParagraph], right: &[RawParagraph]) -> Vec<AlignBlock> {
    let ops = lcs_ops(left, right);
    let mut blocks = Vec::new();
    let mut pending_left = Vec::new();
    let mut pending_right = Vec::new();
    for op in ops {
        match op {
            LcsOp::Equal(left_index, _right_index) => {
                flush_hunk(&mut blocks, &mut pending_left, &mut pending_right);
                blocks.push(AlignBlock::Equal { left: left_index });
            }
            LcsOp::Delete(left_index) => pending_left.push(left_index),
            LcsOp::Insert(right_index) => pending_right.push(right_index),
        }
    }
    flush_hunk(&mut blocks, &mut pending_left, &mut pending_right);
    blocks
}

fn hunk_specs(blocks: &[AlignBlock]) -> Vec<HunkSpec> {
    let mut specs = Vec::new();
    for block in blocks {
        if let AlignBlock::Hunk { kind, left, right } = block {
            specs.push(HunkSpec {
                hunk_id: format!("hunk-{:04}", specs.len() + 1),
                kind: *kind,
                left_indices: left.clone(),
                right_indices: right.clone(),
            });
        }
    }
    specs
}

fn paragraph_sources(
    input: &MergeDraftInput,
    side: MergeSide,
    paragraphs: &[RawParagraph],
    indices: &[usize],
) -> Vec<ParagraphSource> {
    indices
        .iter()
        .filter_map(|index| paragraphs.get(*index))
        .map(|paragraph| ParagraphSource {
            item_id: input.item_id.clone(),
            revision_id: input.revision_id.clone(),
            path: input.path.clone(),
            side,
            span: paragraph.span,
            line: paragraph.line,
            text: paragraph.text.clone(),
        })
        .collect()
}

fn validate_merge_input(input: &MergeDraftInput, label: &str) -> Result<(), MergePreviewError> {
    if input.item_id.trim().is_empty()
        || input.revision_id.trim().is_empty()
        || input.path.trim().is_empty()
    {
        return Err(MergePreviewError::InvalidInput {
            message: format!(
                "{label} draft input requires non-empty item_id, revision_id and path"
            ),
        });
    }
    Ok(())
}

fn extract_pair_result(response: &CompareResponse) -> Result<CompareResult, MergePreviewError> {
    match &response.outcome {
        CompareOutcome::Pair { result } => Ok(result.clone()),
        #[cfg(feature = "directory")]
        CompareOutcome::Directory { .. } => Err(MergePreviewError::CompareFailed {
            message: "inline comparison returned a directory outcome".to_string(),
        }),
        CompareOutcome::Error { error } => Err(MergePreviewError::CompareFailed {
            message: error.message.clone(),
        }),
    }
}

#[allow(clippy::too_many_arguments)]
fn compare_bytes_inline(
    request_id: &str,
    scope: &str,
    left_locator: &str,
    left: &[u8],
    right_locator: &str,
    right: &[u8],
    mode: CompareMode,
) -> Result<CompareResult, MergePreviewError> {
    let request = SdkRequest {
        format: None,
        request: CompareRequest::new(
            request_id,
            scope,
            mode,
            SourceInput::new(left_locator),
            SourceInput::new(right_locator),
        ),
        input: CompareInput::Inline {
            left: ByteInput::bytes(left),
            right: ByteInput::bytes(right),
        },
    };
    let response = compare(&request);
    extract_pair_result(&response)
}

fn compare_drafts(
    left: &MergeDraftInput,
    right: &MergeDraftInput,
    mode: CompareMode,
) -> Result<CompareResult, MergePreviewError> {
    compare_bytes_inline(
        "draft-retain-merge-baseline",
        "draft-merge-preview",
        &left.path,
        &left.content,
        &right.path,
        &right.content,
        mode,
    )
}

/// Detect paragraph-level merge hunks between two drafts.
///
/// Both inputs must be valid UTF-8 and carry non-empty identity fields. A
/// baseline [`crate::compare`] run in semantic mode must complete before the
/// paragraph alignment is returned. Each hunk carries exact original byte
/// spans and source identities for both sides.
///
/// # Errors
///
/// Returns [`MergePreviewError::InvalidInput`] for empty identity fields,
/// [`MergePreviewError::NonUtf8Input`] for non-UTF-8 content, and
/// [`MergePreviewError::CompareFailed`] when the baseline comparison cannot
/// complete.
pub fn detect_merge_hunks(
    left: &MergeDraftInput,
    right: &MergeDraftInput,
) -> Result<MergeHunkPlan, MergePreviewError> {
    validate_merge_input(left, "left")?;
    validate_merge_input(right, "right")?;
    let left_text =
        std::str::from_utf8(&left.content).map_err(|_| MergePreviewError::NonUtf8Input {
            side: MergeSide::Left,
        })?;
    let right_text =
        std::str::from_utf8(&right.content).map_err(|_| MergePreviewError::NonUtf8Input {
            side: MergeSide::Right,
        })?;
    let compare_result = compare_drafts(left, right, CompareMode::Semantic)?;
    if compare_result.state != RunState::Completed {
        return Err(MergePreviewError::CompareFailed {
            message: "baseline comparison did not complete".to_string(),
        });
    }
    let left_paragraphs = split_paragraphs(left_text);
    let right_paragraphs = split_paragraphs(right_text);
    let blocks = align_blocks(&left_paragraphs, &right_paragraphs);
    let specs = hunk_specs(&blocks);
    let hunks = specs
        .iter()
        .map(|spec| MergeHunk {
            hunk_id: spec.hunk_id.clone(),
            kind: spec.kind,
            left_paragraphs: paragraph_sources(
                left,
                MergeSide::Left,
                &left_paragraphs,
                &spec.left_indices,
            ),
            right_paragraphs: paragraph_sources(
                right,
                MergeSide::Right,
                &right_paragraphs,
                &spec.right_indices,
            ),
        })
        .collect::<Vec<_>>();
    let conflict_count = hunks
        .iter()
        .filter(|hunk| hunk.kind == MergeHunkKind::Conflict)
        .count();
    Ok(MergeHunkPlan {
        schema_version: DRAFT_RETAIN_MERGE_SCHEMA_VERSION.to_string(),
        left_item_id: left.item_id.clone(),
        left_revision_id: left.revision_id.clone(),
        right_item_id: right.item_id.clone(),
        right_revision_id: right.revision_id.clone(),
        left_content_revision: ContentRevision::of_bytes(&left.content),
        right_content_revision: ContentRevision::of_bytes(&right.content),
        hunks,
        conflict_count,
        compare_state: compare_result.state,
        compare_change_count: compare_result.changes.len(),
    })
}

fn push_target_paragraph(
    target: &mut Vec<TargetParagraph>,
    seen_texts: &mut BTreeSet<String>,
    source: ParagraphSource,
    from_hunk_id: Option<String>,
    resolution: Option<ConflictResolution>,
) {
    if !source.text.trim().is_empty() {
        seen_texts.insert(source.text.clone());
    }
    let index = target.len();
    target.push(TargetParagraph {
        index,
        line: index as u64 + 1,
        text: source.text.clone(),
        source,
        from_hunk_id,
        resolution,
    });
}

fn build_target_text(
    target_paragraphs: &[TargetParagraph],
    left_text: &str,
    right_text: &str,
) -> String {
    let trailing_newline =
        left_text.ends_with('\n') || (left_text.is_empty() && right_text.ends_with('\n'));
    let mut target = String::new();
    for (position, paragraph) in target_paragraphs.iter().enumerate() {
        if position > 0 {
            target.push('\n');
        }
        target.push_str(&paragraph.text);
    }
    if trailing_newline && !target_paragraphs.is_empty() {
        target.push('\n');
    }
    target
}

fn span_text_matches(content: &[u8], span: ByteSpan, text: &str) -> bool {
    let Ok(start) = usize::try_from(span.start) else {
        return false;
    };
    let Ok(end) = usize::try_from(span.end) else {
        return false;
    };
    if start > end || end > content.len() {
        return false;
    }
    &content[start..end] == text.as_bytes()
}

fn verify_source_coverage(
    target_paragraphs: &[TargetParagraph],
    left: &MergeDraftInput,
    right: &MergeDraftInput,
    target_text: &str,
) -> (bool, usize) {
    let mut invalid = 0usize;
    let parsed = split_paragraphs(target_text);
    if parsed.len() != target_paragraphs.len() {
        invalid += 1;
    }
    for (position, paragraph) in target_paragraphs.iter().enumerate() {
        let mut valid = paragraph.index == position && paragraph.line == position as u64 + 1;
        match parsed.get(position) {
            Some(parsed_paragraph) => {
                valid = valid
                    && parsed_paragraph.text == paragraph.text
                    && parsed_paragraph.line == paragraph.line;
            }
            None => valid = false,
        }
        let source = &paragraph.source;
        valid = valid && paragraph.text == source.text;
        match source.side {
            MergeSide::Left => {
                valid = valid
                    && source.item_id == left.item_id
                    && source.revision_id == left.revision_id
                    && source.path == left.path
                    && span_text_matches(&left.content, source.span, &source.text);
            }
            MergeSide::Right => {
                valid = valid
                    && source.item_id == right.item_id
                    && source.revision_id == right.revision_id
                    && source.path == right.path
                    && span_text_matches(&right.content, source.span, &source.text);
            }
        }
        if !valid {
            invalid += 1;
        }
    }
    (invalid == 0, invalid)
}

/// Build a selective merge preview from a previously detected plan and
/// per-hunk decisions.
///
/// Non-conflict hunks without a decision default to rejected, preserving the
/// left draft. An addition hunk only writes a paragraph when no identical
/// non-empty paragraph is already present in the target, so already-added
/// paragraphs are never duplicated. A deletion hunk that is rejected keeps
/// the left paragraphs with their sources intact. A conflict hunk requires an
/// explicit [`HunkAction::Resolve`]; if any conflict lacks one, the preview
/// stops in [`MergePreviewState::HaltedOnConflict`] with no target and no
/// verification.
///
/// When a target is built it is verified by comparing the original left draft
/// against the synthetic target through [`crate::compare`] and by checking
/// every target paragraph's source span against the original bytes. Neither
/// original input is modified.
///
/// # Errors
///
/// Returns [`MergePreviewError::PlanMismatch`] when `plan` was not computed
/// from `left` and `right`, [`MergePreviewError::InvalidDecision`] for
/// unknown/duplicate hunk ids or conflict resolutions on non-conflict hunks,
/// and [`MergePreviewError::VerificationFailed`] when source coverage or the
/// synthetic comparison cannot be verified.
pub fn build_merge_preview(
    left: &MergeDraftInput,
    right: &MergeDraftInput,
    plan: &MergeHunkPlan,
    decisions: &[MergeHunkDecision],
) -> Result<MergeDraftPreview, MergePreviewError> {
    validate_merge_input(left, "left")?;
    validate_merge_input(right, "right")?;
    let left_revision = ContentRevision::of_bytes(&left.content);
    let right_revision = ContentRevision::of_bytes(&right.content);
    let plan_matches = plan.left_item_id == left.item_id
        && plan.left_revision_id == left.revision_id
        && plan.right_item_id == right.item_id
        && plan.right_revision_id == right.revision_id
        && plan.left_content_revision == left_revision
        && plan.right_content_revision == right_revision;
    if !plan_matches {
        return Err(MergePreviewError::PlanMismatch {
            message: "plan was not produced from these draft inputs".to_string(),
        });
    }
    let left_text =
        std::str::from_utf8(&left.content).map_err(|_| MergePreviewError::NonUtf8Input {
            side: MergeSide::Left,
        })?;
    let right_text =
        std::str::from_utf8(&right.content).map_err(|_| MergePreviewError::NonUtf8Input {
            side: MergeSide::Right,
        })?;
    let left_paragraphs = split_paragraphs(left_text);
    let right_paragraphs = split_paragraphs(right_text);
    let blocks = align_blocks(&left_paragraphs, &right_paragraphs);
    let specs = hunk_specs(&blocks);
    if specs.len() != plan.hunks.len() {
        return Err(MergePreviewError::PlanMismatch {
            message: "plan hunk count does not match the aligned paragraphs".to_string(),
        });
    }
    for (spec, planned) in specs.iter().zip(&plan.hunks) {
        let matches = spec.hunk_id == planned.hunk_id
            && spec.kind == planned.kind
            && spec.left_indices.len() == planned.left_paragraphs.len()
            && spec.right_indices.len() == planned.right_paragraphs.len();
        if !matches {
            return Err(MergePreviewError::PlanMismatch {
                message: "plan hunks do not match the aligned paragraphs".to_string(),
            });
        }
    }

    let mut decision_map: BTreeMap<&str, &MergeHunkDecision> = BTreeMap::new();
    for decision in decisions {
        if decision_map
            .insert(decision.hunk_id.as_str(), decision)
            .is_some()
        {
            return Err(MergePreviewError::InvalidDecision {
                message: format!("duplicate decision for hunk `{}`", decision.hunk_id),
            });
        }
    }
    let known_hunks: BTreeSet<&str> = specs.iter().map(|spec| spec.hunk_id.as_str()).collect();
    for hunk_id in decision_map.keys() {
        if !known_hunks.contains(*hunk_id) {
            return Err(MergePreviewError::InvalidDecision {
                message: format!("unknown hunk id `{hunk_id}`"),
            });
        }
    }

    let mut seen_texts: BTreeSet<String> = left_paragraphs
        .iter()
        .filter(|paragraph| !paragraph.text.trim().is_empty())
        .map(|paragraph| paragraph.text.clone())
        .collect();
    let mut target_paragraphs: Vec<TargetParagraph> = Vec::new();
    let mut outcomes: Vec<MergeHunkOutcome> = Vec::with_capacity(specs.len());
    let mut unresolved_hunk_ids: Vec<String> = Vec::new();
    let mut deduplicated_total = 0usize;
    let mut accepted_hunk_count = 0usize;
    let mut rejected_hunk_count = 0usize;
    let mut resolved_conflict_count = 0usize;
    let mut hunk_cursor = 0usize;

    for block in blocks {
        match block {
            AlignBlock::Equal {
                left: left_index, ..
            } => {
                let Some(paragraph) = left_paragraphs.get(left_index) else {
                    continue;
                };
                let source = ParagraphSource {
                    item_id: left.item_id.clone(),
                    revision_id: left.revision_id.clone(),
                    path: left.path.clone(),
                    side: MergeSide::Left,
                    span: paragraph.span,
                    line: paragraph.line,
                    text: paragraph.text.clone(),
                };
                push_target_paragraph(&mut target_paragraphs, &mut seen_texts, source, None, None);
            }
            AlignBlock::Hunk { .. } => {
                let Some(spec) = specs.get(hunk_cursor) else {
                    return Err(MergePreviewError::PlanMismatch {
                        message: "internal hunk alignment mismatch".to_string(),
                    });
                };
                let Some(planned) = plan.hunks.get(hunk_cursor) else {
                    return Err(MergePreviewError::PlanMismatch {
                        message: "internal plan hunk mismatch".to_string(),
                    });
                };
                hunk_cursor += 1;
                let decision = decision_map.get(spec.hunk_id.as_str()).copied();
                let explicit = decision.is_some();
                let action = decision.map(|decision| &decision.action);
                let mut applied_paragraph_count = 0usize;
                let mut deduplicated_paragraph_count = 0usize;
                let applied = match spec.kind {
                    MergeHunkKind::Conflict => match action {
                        Some(HunkAction::Resolve { resolution }) => {
                            let resolution = *resolution;
                            let sources = match resolution {
                                ConflictResolution::TakeLeft => &planned.left_paragraphs,
                                ConflictResolution::TakeRight => &planned.right_paragraphs,
                            };
                            for source in sources {
                                push_target_paragraph(
                                    &mut target_paragraphs,
                                    &mut seen_texts,
                                    source.clone(),
                                    Some(spec.hunk_id.clone()),
                                    Some(resolution),
                                );
                                applied_paragraph_count += 1;
                            }
                            resolved_conflict_count += 1;
                            AppliedHunkDecision::Resolved(resolution)
                        }
                        _ => {
                            unresolved_hunk_ids.push(spec.hunk_id.clone());
                            AppliedHunkDecision::UnresolvedConflict
                        }
                    },
                    MergeHunkKind::Addition => match action {
                        Some(HunkAction::Accept) => {
                            accepted_hunk_count += 1;
                            for source in &planned.right_paragraphs {
                                let is_non_empty = !source.text.trim().is_empty();
                                if is_non_empty && seen_texts.contains(&source.text) {
                                    deduplicated_paragraph_count += 1;
                                    deduplicated_total += 1;
                                    continue;
                                }
                                push_target_paragraph(
                                    &mut target_paragraphs,
                                    &mut seen_texts,
                                    source.clone(),
                                    Some(spec.hunk_id.clone()),
                                    None,
                                );
                                applied_paragraph_count += 1;
                            }
                            AppliedHunkDecision::Accepted
                        }
                        Some(HunkAction::Reject) | None => {
                            rejected_hunk_count += 1;
                            AppliedHunkDecision::Rejected
                        }
                        Some(HunkAction::Resolve { .. }) => {
                            return Err(MergePreviewError::InvalidDecision {
                                message: format!(
                                    "conflict resolution supplied for non-conflict hunk `{}`",
                                    spec.hunk_id
                                ),
                            });
                        }
                    },
                    MergeHunkKind::Deletion => match action {
                        Some(HunkAction::Accept) => {
                            accepted_hunk_count += 1;
                            AppliedHunkDecision::Accepted
                        }
                        Some(HunkAction::Reject) | None => {
                            rejected_hunk_count += 1;
                            for source in &planned.left_paragraphs {
                                push_target_paragraph(
                                    &mut target_paragraphs,
                                    &mut seen_texts,
                                    source.clone(),
                                    Some(spec.hunk_id.clone()),
                                    None,
                                );
                                applied_paragraph_count += 1;
                            }
                            AppliedHunkDecision::Rejected
                        }
                        Some(HunkAction::Resolve { .. }) => {
                            return Err(MergePreviewError::InvalidDecision {
                                message: format!(
                                    "conflict resolution supplied for non-conflict hunk `{}`",
                                    spec.hunk_id
                                ),
                            });
                        }
                    },
                };
                outcomes.push(MergeHunkOutcome {
                    hunk: planned.clone(),
                    decision: decision.map(|decision| decision.action.clone()),
                    applied,
                    explicit,
                    applied_paragraph_count,
                    deduplicated_paragraph_count,
                });
            }
        }
    }

    let left_original = left.clone();
    let right_original = right.clone();
    let originals_unchanged = ContentRevision::of_bytes(&left_original.content) == left_revision
        && ContentRevision::of_bytes(&right_original.content) == right_revision;
    if !unresolved_hunk_ids.is_empty() {
        return Ok(MergeDraftPreview {
            schema_version: DRAFT_RETAIN_MERGE_SCHEMA_VERSION.to_string(),
            left_original,
            right_original,
            left_original_revision: left_revision,
            right_original_revision: right_revision,
            state: MergePreviewState::HaltedOnConflict,
            hunks: outcomes,
            unresolved_hunk_ids,
            target_content: None,
            target_revision: None,
            target_paragraphs: Vec::new(),
            deduplicated_paragraph_count: 0,
            accepted_hunk_count,
            rejected_hunk_count,
            resolved_conflict_count,
            verification: None,
        });
    }

    let target_text = build_target_text(&target_paragraphs, left_text, right_text);
    let target_revision = ContentRevision::of_bytes(target_text.as_bytes());
    let (coverage_complete, invalid_source_spans) =
        verify_source_coverage(&target_paragraphs, left, right, &target_text);
    let target_locator = format!("{}#merge-target", left.path);
    let compare_result = compare_bytes_inline(
        "draft-retain-merge-verify",
        "draft-merge-preview",
        &left.path,
        &left.content,
        &target_locator,
        target_text.as_bytes(),
        CompareMode::Semantic,
    )?;
    let compare_valid =
        compare_result.state == RunState::Completed && compare_result.validate().is_ok();
    if !originals_unchanged || !coverage_complete || !compare_valid {
        return Err(MergePreviewError::VerificationFailed {
            message: format!(
                "synthetic merge verification failed (originals unchanged: {originals_unchanged}, source coverage: {coverage_complete}, invalid source spans: {invalid_source_spans}, comparison valid: {compare_valid})"
            ),
        });
    }
    let verification = MergeVerification {
        originals_unchanged,
        left_original_revision: left_revision.clone(),
        right_original_revision: right_revision.clone(),
        target_revision: target_revision.clone(),
        target_paragraph_count: target_paragraphs.len(),
        source_coverage_complete: coverage_complete,
        invalid_source_spans,
        compare_valid,
        compare_state: compare_result.state,
        compare_change_count: compare_result.changes.len(),
    };
    Ok(MergeDraftPreview {
        schema_version: DRAFT_RETAIN_MERGE_SCHEMA_VERSION.to_string(),
        left_original,
        right_original,
        left_original_revision: left_revision,
        right_original_revision: right_revision,
        state: MergePreviewState::Ready,
        hunks: outcomes,
        unresolved_hunk_ids,
        target_content: Some(target_text),
        target_revision: Some(target_revision),
        target_paragraphs,
        deduplicated_paragraph_count: deduplicated_total,
        accepted_hunk_count,
        rejected_hunk_count,
        resolved_conflict_count,
        verification: Some(verification),
    })
}

/// Detect merge hunks and immediately build a preview with the supplied
/// decisions.
///
/// This is the convenience entry point equivalent to calling
/// [`detect_merge_hunks`] followed by [`build_merge_preview`].
///
/// # Errors
///
/// Propagates errors from [`detect_merge_hunks`] and [`build_merge_preview`].
pub fn preview_merge(
    left: &MergeDraftInput,
    right: &MergeDraftInput,
    decisions: &[MergeHunkDecision],
) -> Result<MergeDraftPreview, MergePreviewError> {
    let plan = detect_merge_hunks(left, right)?;
    build_merge_preview(left, right, &plan, decisions)
}

impl MergeDraftPreview {
    /// Whether the preview halted because at least one conflict lacks an
    /// explicit resolution.
    #[must_use]
    pub fn is_halted(&self) -> bool {
        self.state == MergePreviewState::HaltedOnConflict
    }

    /// Look up the exact original source of one synthetic target paragraph.
    #[must_use]
    pub fn source_for_paragraph(&self, index: usize) -> Option<&ParagraphSource> {
        self.target_paragraphs
            .get(index)
            .map(|paragraph| &paragraph.source)
    }

    /// Re-compare the untouched left original against the synthetic target
    /// through [`crate::compare`].
    ///
    /// # Errors
    ///
    /// Returns [`MergePreviewError::HaltedOnConflict`] when the preview was
    /// halted and carries no target, and [`MergePreviewError::CompareFailed`]
    /// when the comparison cannot complete.
    pub fn recompare(&self) -> Result<CompareResponse, MergePreviewError> {
        let Some(target) = self.target_content.as_deref() else {
            return Err(MergePreviewError::HaltedOnConflict {
                unresolved: self.unresolved_hunk_ids.len(),
            });
        };
        let target_locator = format!("{}#merge-target", self.left_original.path);
        let request = SdkRequest {
            format: None,
            request: CompareRequest::new(
                "draft-retain-merge-recompare",
                "draft-merge-preview",
                CompareMode::Semantic,
                SourceInput::new(self.left_original.path.clone()),
                SourceInput::new(target_locator),
            ),
            input: CompareInput::Inline {
                left: ByteInput::bytes(&self.left_original.content),
                right: ByteInput::bytes(target.as_bytes()),
            },
        };
        let response = compare(&request);
        let completed = match &response.outcome {
            CompareOutcome::Pair { result } => result.state == RunState::Completed,
            #[cfg(feature = "directory")]
            CompareOutcome::Directory { .. } => {
                return Err(MergePreviewError::CompareFailed {
                    message: "re-comparison returned a directory outcome".to_string(),
                });
            }
            CompareOutcome::Error { error } => {
                return Err(MergePreviewError::CompareFailed {
                    message: error.message.clone(),
                });
            }
        };
        if !completed {
            return Err(MergePreviewError::CompareFailed {
                message: "re-comparison did not complete".to_string(),
            });
        }
        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lcs_ops_aligns_large_paragraph_input_without_quadratic_matrix() {
        let left_lines: Vec<String> = (0..500).map(|index| format!("paragraph {index}")).collect();
        let mut right_lines = left_lines.clone();
        right_lines[10] = "changed paragraph 10".to_string();
        right_lines.remove(200);
        right_lines.push("appended paragraph".to_string());

        let left_paragraphs = split_paragraphs(&left_lines.join("\n"));
        let right_paragraphs = split_paragraphs(&right_lines.join("\n"));

        let started = std::time::Instant::now();
        let ops = lcs_ops(&left_paragraphs, &right_paragraphs);
        let elapsed = started.elapsed();
        assert!(
            elapsed < std::time::Duration::from_secs(5),
            "500x500 paragraph alignment should complete quickly, took {elapsed:?}"
        );

        let mut equal_count = 0usize;
        let mut delete_indices = Vec::new();
        let mut insert_indices = Vec::new();
        for op in &ops {
            match *op {
                LcsOp::Equal(left_index, right_index) => {
                    equal_count += 1;
                    assert_eq!(
                        left_paragraphs[left_index].text,
                        right_paragraphs[right_index].text
                    );
                }
                LcsOp::Delete(left_index) => delete_indices.push(left_index),
                LcsOp::Insert(right_index) => insert_indices.push(right_index),
            }
        }

        assert_eq!(equal_count, 498);
        assert_eq!(delete_indices, vec![10, 200]);
        assert!(!insert_indices.is_empty());
        assert!(ops.iter().any(|op| matches!(*op, LcsOp::Insert(index) if right_paragraphs[index].text == "changed paragraph 10")));
        assert!(ops.iter().any(|op| matches!(*op, LcsOp::Insert(index) if right_paragraphs[index].text == "appended paragraph")));
    }

    #[test]
    fn lcs_ops_preserves_pure_insert_and_pure_delete_hunks() {
        let left_paragraphs = split_paragraphs("keep-a\nkeep-b\n");
        let right_paragraphs = split_paragraphs("keep-a\nadded\nkeep-b\n");
        let blocks = align_blocks(&left_paragraphs, &right_paragraphs);
        assert_eq!(blocks.len(), 3);
        assert!(matches!(blocks[0], AlignBlock::Equal { left: 0 }));
        assert!(matches!(
            &blocks[1],
            AlignBlock::Hunk {
                kind: MergeHunkKind::Addition,
                left,
                right
            } if left.is_empty() && right.len() == 1 && right[0] == 1
        ));
        assert!(matches!(blocks[2], AlignBlock::Equal { left: 1 }));

        let left_deleted = split_paragraphs("keep-a\nremoved\nkeep-b\n");
        let right_deleted = split_paragraphs("keep-a\nkeep-b\n");
        let blocks = align_blocks(&left_deleted, &right_deleted);
        assert_eq!(blocks.len(), 3);
        assert!(matches!(
            &blocks[1],
            AlignBlock::Hunk {
                kind: MergeHunkKind::Deletion,
                left,
                right
            } if left.len() == 1 && left[0] == 1 && right.is_empty()
        ));
    }
}
