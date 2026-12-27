//! Contextual contradiction detection and stale-candidate recheck queueing.
//!
//! This lane covers two related review-lane guarantees:
//!
//! * [`classify_historical_claims`] compares [`MaterialClaim`]s across topic,
//!   time window, applicability scope, project, branch and exception clauses.
//!   It prevents false contradictions for archived old references, distinct
//!   projects, explicit exception clauses, same-name parameters declared in
//!   disjoint modules, and disjoint validity windows (half-open `[start, end)`
//!   intervals that merely abut). A [`ClaimClassification::ActiveContradiction`]
//!   is emitted only when topic, project and applicability scope align, the
//!   branches are comparable, the validity windows overlap and the claim
//!   values actually conflict; every such pair carries exact dual-side
//!   locators (`left_locator`, `right_locator`).
//! * [`reconcile_recheck_queue`] intersects incoming [`ChangeDelta`]s with a
//!   prior-reviewed [`RecheckQueue`]. Branch-merge deltas whose event ids were
//!   already counted are deduplicated (never double-counted). When a config
//!   artifact of a reviewed pair is fixed cleanly while its associated test
//!   artifact stays stale, only the fixed config item is revoked
//!   ([`RecheckStatus::RevokedAfterFix`]) and the test item stays
//!   [`RecheckStatus::NeedsRecheck`]. A deleted source moves to
//!   [`RecheckStatus::UnknownDeletedSource`] — it is never silently dropped.
//!   The queue never emits acceptance PASS decisions and never rewrites
//!   source files (there is no such field or operation on this surface).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

/// Version of the stale-recheck schema written into every report.
pub const STALE_RECHECK_SCHEMA_VERSION: &str = "diff-sdk/stale-recheck/1";

/// Half-open validity window `[start_ms, end_ms)` of one material claim.
///
/// Windows are half-open intervals of milliseconds: a window ends exactly
/// where the next one may begin, so `[10, 20)` and `[20, 30)` are disjoint
/// (they abut but never overlap). A `None` bound is unbounded on that side.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidityWindow {
    /// First millisecond of the window, inclusive; `None` is unbounded.
    pub start_ms: Option<i64>,
    /// One past the last millisecond of the window, exclusive; `None` is
    /// unbounded.
    pub end_ms: Option<i64>,
}

impl ValidityWindow {
    /// Build a window from explicit half-open millisecond bounds.
    pub fn new(start_ms: Option<i64>, end_ms: Option<i64>) -> Self {
        Self { start_ms, end_ms }
    }

    /// Whether the two windows overlap in at least one millisecond.
    ///
    /// Half-open semantics: `[10, 20)` and `[20, 30)` do NOT overlap because
    /// the first window ends exactly where the second begins. An unbounded
    /// `None` side never blocks overlap.
    pub fn overlaps(&self, other: &Self) -> bool {
        let left_start = self.start_ms.unwrap_or(i64::MIN);
        let left_end = self.end_ms.unwrap_or(i64::MAX);
        let right_start = other.start_ms.unwrap_or(i64::MIN);
        let right_end = other.end_ms.unwrap_or(i64::MAX);
        left_start < right_end && right_start < left_end
    }
}

/// One material claim recorded against a topic in some validity window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaterialClaim {
    /// Stable claim identifier.
    pub claim_id: String,
    /// Topic the claim is about (for example `retention_days`).
    pub topic: String,
    /// The asserted value, compared verbatim for conflicts.
    pub value: String,
    /// Validity window of the claim; `None` means valid for all time.
    pub validity: Option<ValidityWindow>,
    /// Project the claim belongs to; a distinct project is never a
    /// contradiction source.
    pub project: Option<String>,
    /// Branch the claim was recorded on; claims on disjoint branches are
    /// never directly comparable.
    pub branch: Option<String>,
    /// Applicability scope of the claim (for example `module:ingest`);
    /// same-name parameters in disjoint scopes never contradict.
    pub scope: Option<String>,
    /// Whether the claim was archived (an old reference kept for history).
    /// Archived claims are excluded from contradiction detection.
    pub archived: bool,
    /// Whether this claim is an explicit exception clause. Exception claims
    /// carve out their scope from every other claim in the same window.
    pub exception_clause: bool,
    /// Exact locator of the claim inside its source, for dual-side reporting.
    pub locator: String,
}

impl MaterialClaim {
    /// Build a live, non-exception claim without project, branch, scope or
    /// validity window; set the optional context fields explicitly for
    /// full-context claims.
    pub fn new(
        claim_id: impl Into<String>,
        topic: impl Into<String>,
        value: impl Into<String>,
    ) -> Self {
        Self {
            claim_id: claim_id.into(),
            topic: topic.into(),
            value: value.into(),
            validity: None,
            project: None,
            branch: None,
            scope: None,
            archived: false,
            exception_clause: false,
            locator: String::new(),
        }
    }
}

/// Classification of one claim pair by [`classify_historical_claims`].
///
/// The variants are mutually exclusive per pair; the first matching rule
/// wins, checked in the order archived -> exception -> project -> scope ->
/// branch -> validity -> value agreement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimClassification {
    /// Scope, topic and project align and the validity windows overlap with
    /// conflicting values; the pair carries exact dual-side locators.
    ActiveContradiction,
    /// One side is an archived old reference kept for history only.
    OldReference,
    /// The two claims belong to distinct projects.
    DifferentProject,
    /// One side is an explicit exception clause that carves its scope out.
    ExceptionClause,
    /// Same-name parameters declared in disjoint applicability scopes.
    SameNameScopedParam,
    /// The two validity windows are disjoint, including abutting windows
    /// such as `[t1, t2)` versus `[t2, t3)`; claims on disjoint branches are
    /// also not comparable and fall here.
    DisjointValidity,
    /// Both claims carry the same value in an overlapping aligned window:
    /// the record agrees, so no contradiction exists.
    Archived,
    /// The relation between the claims could not be established (for example
    /// a missing or empty claim value on either side).
    PendingConfirmation,
}

/// One classified pair of material claims.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContradictionPair {
    /// Identifier of the left (earlier input order) claim.
    pub left_claim_id: String,
    /// Identifier of the right (later input order) claim.
    pub right_claim_id: String,
    /// Topic both claims were compared under.
    pub topic: String,
    /// Classification of the pair.
    pub classification: ClaimClassification,
    /// Human-readable reason for the classification.
    pub reason: String,
    /// Exact locator of the left claim; always set for
    /// [`ClaimClassification::ActiveContradiction`].
    pub left_locator: String,
    /// Exact locator of the right claim; always set for
    /// [`ClaimClassification::ActiveContradiction`].
    pub right_locator: String,
}

/// Report of one [`classify_historical_claims`] run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContradictionReport {
    /// Schema version; set to [`STALE_RECHECK_SCHEMA_VERSION`].
    pub schema_version: String,
    /// Every classified pair, in stable topic/claim order.
    pub pairs: Vec<ContradictionPair>,
    /// Number of [`ClaimClassification::ActiveContradiction`] pairs.
    pub contradiction_count: usize,
    /// Whether any pair remains [`ClaimClassification::PendingConfirmation`].
    pub has_pending_confirmations: bool,
}

/// Topics two claims share, if any.
fn shared_topic(left: &MaterialClaim, right: &MaterialClaim) -> bool {
    left.topic == right.topic
}

/// Whether two claims sit on comparable branches (`None` matches anything;
/// two different explicit branches are disjoint).
fn branches_comparable(left: &MaterialClaim, right: &MaterialClaim) -> bool {
    match (&left.branch, &right.branch) {
        (None, _) | (_, None) => true,
        (Some(a), Some(b)) => a == b,
    }
}

/// Classify every same-topic pair of claims.
///
/// Pairs are emitted for every unordered pair of input claims that share a
/// topic. A pair is an [`ClaimClassification::ActiveContradiction`] only when
/// all of the following hold: neither side is archived, neither side is an
/// exception clause, both sides declare the same project (or both declare
/// none), both applicability scopes match exactly, the branches are
/// comparable, the validity windows overlap, and the values conflict. Every
/// other pair is classified by the first matching false-contradiction guard
/// (archived old reference, distinct project, exception clause, same-name
/// disjoint scope, disjoint validity, archived) or falls through to
/// [`ClaimClassification::PendingConfirmation`]. Active contradictions always
/// carry the exact dual-side locators of both claims.
pub fn classify_historical_claims(claims: &[MaterialClaim]) -> ContradictionReport {
    let mut pairs: Vec<ContradictionPair> = Vec::new();
    for (i, left) in claims.iter().enumerate() {
        for right in claims.iter().skip(i + 1) {
            if !shared_topic(left, right) {
                continue;
            }
            let classification;
            let reason;
            if left.archived && right.archived {
                classification = ClaimClassification::OldReference;
                reason = "both claims are archived old references".to_string();
            } else if left.archived || right.archived {
                classification = ClaimClassification::OldReference;
                reason = "one side is an archived old reference".to_string();
            } else if left.exception_clause || right.exception_clause {
                classification = ClaimClassification::ExceptionClause;
                reason = "one side is an explicit exception clause".to_string();
            } else if !projects_match(left, right) {
                classification = ClaimClassification::DifferentProject;
                reason = "claims belong to distinct projects".to_string();
            } else if !scopes_match(left, right) {
                classification = ClaimClassification::SameNameScopedParam;
                reason = "same-name parameters declared in disjoint scopes".to_string();
            } else if !branches_comparable(left, right) {
                classification = ClaimClassification::DisjointValidity;
                reason = "claims sit on disjoint branches and are not comparable".to_string();
            } else {
                // Validity and value comparison; a missing value on either
                // side blocks a definitive judgment.
                let left_value = left.value.trim();
                let right_value = right.value.trim();
                if left_value.is_empty() || right_value.is_empty() {
                    classification = ClaimClassification::PendingConfirmation;
                    reason = "claim value is missing or empty".to_string();
                } else {
                    let overlap = match (&left.validity, &right.validity) {
                        (Some(a), Some(b)) => a.overlaps(b),
                        // A claim with no recorded window is treated as valid
                        // for all time and overlaps any explicit window.
                        _ => true,
                    };
                    if !overlap {
                        classification = ClaimClassification::DisjointValidity;
                        reason = "validity windows are disjoint".to_string();
                    } else if left_value == right_value {
                        classification = ClaimClassification::Archived;
                        reason = "values agree in an overlapping aligned window".to_string();
                    } else {
                        classification = ClaimClassification::ActiveContradiction;
                        reason = "aligned scope/topic/project with overlapping windows and \
                                  conflicting values"
                            .to_string();
                    }
                }
            }
            pairs.push(ContradictionPair {
                left_claim_id: left.claim_id.clone(),
                right_claim_id: right.claim_id.clone(),
                topic: left.topic.clone(),
                classification,
                reason,
                left_locator: left.locator.clone(),
                right_locator: right.locator.clone(),
            });
        }
    }
    let contradiction_count = pairs
        .iter()
        .filter(|pair| pair.classification == ClaimClassification::ActiveContradiction)
        .count();
    let has_pending_confirmations = pairs
        .iter()
        .any(|pair| pair.classification == ClaimClassification::PendingConfirmation);
    ContradictionReport {
        schema_version: STALE_RECHECK_SCHEMA_VERSION.to_string(),
        pairs,
        contradiction_count,
        has_pending_confirmations,
    }
}

/// Whether both claims declare the same project (or both declare none).
fn projects_match(left: &MaterialClaim, right: &MaterialClaim) -> bool {
    match (&left.project, &right.project) {
        (None, None) => true,
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

/// Whether both applicability scopes match exactly (`None` matches `None`;
/// two different explicit scopes are disjoint).
fn scopes_match(left: &MaterialClaim, right: &MaterialClaim) -> bool {
    match (&left.scope, &right.scope) {
        (None, None) => true,
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

/// One object whose review must be tracked for staleness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewedObject {
    /// Stable object identifier (for example `config` or `test_fixture`).
    pub object_id: String,
    /// Review revision the object was accepted against.
    pub reviewed_revision: String,
    /// Identifier of the review that accepted this object.
    pub review_id: String,
    /// Whether the object still exists at review time.
    pub present: bool,
}

impl ReviewedObject {
    /// Build a present reviewed object.
    pub fn new(
        object_id: impl Into<String>,
        reviewed_revision: impl Into<String>,
        review_id: impl Into<String>,
    ) -> Self {
        Self {
            object_id: object_id.into(),
            reviewed_revision: reviewed_revision.into(),
            review_id: review_id.into(),
            present: true,
        }
    }
}

/// What kind of change a [`ChangeDelta`] describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    /// The object content changed.
    Modified,
    /// The object was deleted.
    Deleted,
    /// The object was added.
    Added,
}

/// One incoming change against a reviewed object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeDelta {
    /// Event identifier; identical event ids are deduplicated across merges
    /// and re-deliveries (never double-counted).
    pub event_id: String,
    /// Object the change touches.
    pub object_id: String,
    /// Change classification.
    pub kind: ChangeKind,
    /// Revision after the change, when known.
    pub revision: Option<String>,
    /// Branch the change originated from, when it came through a merge.
    pub source_branch: Option<String>,
    /// Whether the change was produced by a branch merge event.
    pub is_merge: bool,
    /// Whether this change fixes a previously flagged stale artifact of the
    /// object cleanly (the fix is reported, never applied by this lane).
    pub fixed_clean: bool,
    /// Identifier of the review batch that introduced this delta.
    pub batch_id: Option<String>,
}

impl ChangeDelta {
    /// Build a modification delta without merge or fix markers.
    pub fn modified(
        event_id: impl Into<String>,
        object_id: impl Into<String>,
        revision: impl Into<String>,
    ) -> Self {
        Self {
            event_id: event_id.into(),
            object_id: object_id.into(),
            kind: ChangeKind::Modified,
            revision: Some(revision.into()),
            source_branch: None,
            is_merge: false,
            fixed_clean: false,
            batch_id: None,
        }
    }

    /// Build a deletion delta for `object_id`.
    pub fn deleted(event_id: impl Into<String>, object_id: impl Into<String>) -> Self {
        Self {
            event_id: event_id.into(),
            object_id: object_id.into(),
            kind: ChangeKind::Deleted,
            revision: None,
            source_branch: None,
            is_merge: false,
            fixed_clean: false,
            batch_id: None,
        }
    }
}

/// Terminal recheck status of one reviewed object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecheckStatus {
    /// The object is affected by a change and still needs re-review.
    NeedsRecheck,
    /// The object was fixed cleanly after its flag was raised.
    RevokedAfterFix,
    /// The object's source was deleted; the item is kept visible and never
    /// silently dropped.
    UnknownDeletedSource,
    /// A previously resolved object was touched again by a new change.
    Reopened,
}

/// One queue entry tracking a reviewed object through recheck events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecheckItem {
    /// Object identifier this item tracks.
    pub object_id: String,
    /// Current recheck status.
    pub status: RecheckStatus,
    /// Explicit human-readable reasons the item entered recheck
    /// (`why_recheck`); always non-empty for [`RecheckStatus::NeedsRecheck`].
    pub why_recheck: Vec<String>,
    /// Event identifiers already counted for this object (dedup record).
    pub seen_event_ids: BTreeSet<String>,
    /// Revision the object was reviewed against.
    pub reviewed_revision: String,
}

impl RecheckItem {
    /// Build a fresh [`RecheckStatus::NeedsRecheck`] item from a reviewed
    /// object.
    pub fn from_reviewed(reviewed: &ReviewedObject, why: impl Into<String>) -> Self {
        Self {
            object_id: reviewed.object_id.clone(),
            status: RecheckStatus::NeedsRecheck,
            why_recheck: vec![why.into()],
            seen_event_ids: BTreeSet::new(),
            reviewed_revision: reviewed.reviewed_revision.clone(),
        }
    }
}

/// Prior-reviewed recheck queue for one review lane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecheckQueue {
    /// Schema version; set to [`STALE_RECHECK_SCHEMA_VERSION`].
    pub schema_version: String,
    /// One item per reviewed object, keyed by object id.
    pub items: BTreeMap<String, RecheckItem>,
}

impl RecheckQueue {
    /// Build an empty queue stamped with [`STALE_RECHECK_SCHEMA_VERSION`].
    pub fn new() -> Self {
        Self {
            schema_version: STALE_RECHECK_SCHEMA_VERSION.to_string(),
            items: BTreeMap::new(),
        }
    }

    /// Whether any item still carries [`RecheckStatus::NeedsRecheck`] or
    /// [`RecheckStatus::Reopened`].
    pub fn has_outstanding(&self) -> bool {
        self.items.values().any(|item| {
            matches!(
                item.status,
                RecheckStatus::NeedsRecheck | RecheckStatus::Reopened
            )
        })
    }

    /// Number of items whose status is [`RecheckStatus::NeedsRecheck`] or
    /// [`RecheckStatus::Reopened`].
    pub fn outstanding_count(&self) -> usize {
        self.items
            .values()
            .filter(|item| {
                matches!(
                    item.status,
                    RecheckStatus::NeedsRecheck | RecheckStatus::Reopened
                )
            })
            .count()
    }
}

impl Default for RecheckQueue {
    fn default() -> Self {
        Self::new()
    }
}

/// Outcome of one [`reconcile_recheck_queue`] run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecheckReport {
    /// Schema version; set to [`STALE_RECHECK_SCHEMA_VERSION`].
    pub schema_version: String,
    /// Reconciled queue after the deltas were applied.
    pub queue: RecheckQueue,
    /// Number of deltas skipped because their event id was already counted.
    pub deduplicated_deltas: usize,
    /// Object ids whose items were revoked with
    /// [`RecheckStatus::RevokedAfterFix`].
    pub revoked_after_fix: Vec<String>,
    /// Object ids whose items moved to
    /// [`RecheckStatus::UnknownDeletedSource`].
    pub deleted_sources: Vec<String>,
}

/// Intersect incoming deltas with a prior-reviewed queue.
///
/// The reconciliation starts from the items already present in `queue`
/// (their `seen_event_ids` dedup records survive across calls); any object
/// in `reviewed` that is not yet tracked is added as a fresh
/// [`RecheckStatus::NeedsRecheck`] item. Every delta whose `event_id` was
/// already counted for its object is skipped and counted in
/// `deduplicated_deltas` — branch merges that re-deliver the same event ids
/// never double-count. Every remaining delta is intersected with the
/// reviewed objects: an object that was reviewed and is touched (modified,
/// added, or fixed) becomes or stays [`RecheckStatus::NeedsRecheck`] with an
/// explicit `why_recheck` reason; an object whose source was deleted moves
/// to [`RecheckStatus::UnknownDeletedSource`] and is never dropped; an
/// object that was already resolved (`RevokedAfterFix`) and is touched again
/// moves to [`RecheckStatus::Reopened`]. Deltas whose object was never
/// reviewed are skipped and do not create recheck items. The function is
/// read-only with respect to its inputs: it never emits acceptance PASS
/// decisions and never rewrites source files.
pub fn reconcile_recheck_queue(
    queue: &RecheckQueue,
    reviewed: &[ReviewedObject],
    deltas: &[ChangeDelta],
) -> RecheckReport {
    let mut items: BTreeMap<String, RecheckItem> = queue.items.clone();
    for object in reviewed {
        items.entry(object.object_id.clone()).or_insert_with(|| {
            RecheckItem::from_reviewed(object, "reviewed object tracked for staleness")
        });
    }

    let mut deduplicated_deltas = 0usize;
    let mut revoked_after_fix: Vec<String> = Vec::new();
    let mut deleted_sources: Vec<String> = Vec::new();

    for delta in deltas {
        let item = match items.get_mut(&delta.object_id) {
            Some(item) => item,
            // Unreviewed object: recorded for audit, never recheck-tracked.
            None => continue,
        };
        if !item.seen_event_ids.insert(delta.event_id.clone()) {
            // Already-counted event (branch merge re-delivery): skip.
            deduplicated_deltas = deduplicated_deltas.saturating_add(1);
            continue;
        }
        match delta.kind {
            ChangeKind::Deleted => {
                item.status = RecheckStatus::UnknownDeletedSource;
                item.why_recheck
                    .push("source deleted; item kept visible as unknown".to_string());
                deleted_sources.push(delta.object_id.clone());
            }
            ChangeKind::Modified | ChangeKind::Added => {
                if delta.fixed_clean {
                    // A clean fix revokes ONLY this object's flag; associated
                    // stale items keep their own NeedsRecheck status.
                    item.status = RecheckStatus::RevokedAfterFix;
                    item.why_recheck
                        .push("artifact fixed cleanly after flag".to_string());
                    revoked_after_fix.push(delta.object_id.clone());
                } else {
                    item.status = if item.status == RecheckStatus::RevokedAfterFix {
                        RecheckStatus::Reopened
                    } else {
                        RecheckStatus::NeedsRecheck
                    };
                    item.why_recheck.push(match &delta.source_branch {
                        Some(branch) => format!(
                            "touched by change from branch `{branch}`{}",
                            if delta.is_merge { " (merge)" } else { "" }
                        ),
                        None => "touched by incoming change".to_string(),
                    });
                }
                if let Some(revision) = &delta.revision {
                    item.reviewed_revision = revision.clone();
                }
            }
        }
    }

    RecheckReport {
        schema_version: STALE_RECHECK_SCHEMA_VERSION.to_string(),
        queue: RecheckQueue {
            schema_version: STALE_RECHECK_SCHEMA_VERSION.to_string(),
            items,
        },
        deduplicated_deltas,
        revoked_after_fix,
        deleted_sources,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An item that was revoked after a clean fix and later touched again
    /// transitions to [`RecheckStatus::Reopened`], which must count as
    /// outstanding work.
    #[test]
    fn reopened_item_counts_as_outstanding() {
        let reviewed = vec![ReviewedObject::new("config", "rev-1", "review-1")];
        let fixed = reconcile_recheck_queue(
            &RecheckQueue::new(),
            &reviewed,
            &[ChangeDelta {
                event_id: "evt-fix".to_string(),
                object_id: "config".to_string(),
                kind: ChangeKind::Modified,
                revision: Some("rev-2".to_string()),
                source_branch: None,
                is_merge: false,
                fixed_clean: true,
                batch_id: None,
            }],
        );
        assert_eq!(
            fixed.queue.items["config"].status,
            RecheckStatus::RevokedAfterFix
        );
        assert!(!fixed.queue.has_outstanding());
        assert_eq!(fixed.queue.outstanding_count(), 0);

        let reopened = reconcile_recheck_queue(
            &fixed.queue,
            &reviewed,
            &[ChangeDelta::modified("evt-reopen", "config", "rev-3")],
        );
        assert_eq!(
            reopened.queue.items["config"].status,
            RecheckStatus::Reopened
        );
        assert!(
            reopened.queue.has_outstanding(),
            "Reopened item must be reported as outstanding"
        );
        assert_eq!(reopened.queue.outstanding_count(), 1);
    }
}
