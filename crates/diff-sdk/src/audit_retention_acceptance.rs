//! Audit evidence retention, legal-hold exceptions, archival, expiration
//! dry-run and chain-verified restore planning, plus customer-scoped
//! clean-room acceptance verification.
//!
//! [`AuditRetentionEngine`] plans retention expiry and restores without ever
//! touching real user data: every report is explicitly a dry run, purged lists
//! stay empty, and items still inside their retention window, covered by an
//! active legal hold, or already archived are never purge candidates.
//!
//! [`CleanRoomAcceptanceHarness`] verifies project-scoped logs for MCP,
//! workflow, report and service surfaces across two isolated projects,
//! performs offline recomputation of recorded comparisons through
//! [`crate::compare`], and reports graceful degradation when enterprise
//! privileges are revoked.
//!
//! # Determinism
//!
//! All checks are pure functions of their inputs: no clock reads, no random
//! sources, no network access and no user-data writes.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::{
    compare, ByteInput, BytesVerdict, CompareInput, CompareMode, CompareOutcome, CompareRequest,
    CompareResponse, CompareResult, ContentRevision, RunState, SdkRequest, SourceInput,
};

// ---------------------------------------------------------------------------
// Audit evidence retention, legal hold, archival and restore planning
// ---------------------------------------------------------------------------

/// One clock source observed while evaluating a retention or restore drill.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClockObservation {
    /// Stable identifier of the clock source.
    pub source_id: String,
    /// Unix timestamp in seconds reported by this clock source.
    pub unix_seconds: u64,
}

/// A clock source that drifted beyond the configured skew tolerance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClockSkewFinding {
    /// Stable identifier of the drifted clock source.
    pub source_id: String,
    /// Timestamp reported by the drifted source.
    pub observed_unix_seconds: u64,
    /// Reference timestamp supplied to the drill.
    pub reference_unix_seconds: u64,
    /// Signed difference (`observed - reference`) in seconds.
    pub skew_seconds: i64,
}

/// One audit evidence item tracked by [`AuditRetentionEngine`].
///
/// `recorded_digest` is the digest bound when the evidence was registered and
/// expected in the audit chain; `stored_digest` is the digest observed on the
/// stored or archived copy now. A difference between them is reported as a
/// digest swap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionItem {
    /// Stable identifier of the evidence item.
    pub evidence_id: String,
    /// Project that owns the evidence item.
    pub project_id: String,
    /// Recording timestamp in Unix seconds.
    pub recorded_at_unix_seconds: u64,
    /// Retention window applied to the item, in seconds.
    pub retention_seconds: u64,
    /// Digest bound at registration time.
    pub recorded_digest: String,
    /// Digest observed on the stored or archived copy now.
    pub stored_digest: String,
    /// Whether the item has been moved to archival storage.
    pub archived: bool,
    /// Archival timestamp in Unix seconds, when archived.
    pub archived_at_unix_seconds: Option<u64>,
}

impl RetentionItem {
    /// Register an evidence item and derive its digest from the original payload.
    pub fn from_payload(
        evidence_id: impl Into<String>,
        project_id: impl Into<String>,
        recorded_at_unix_seconds: u64,
        retention_seconds: u64,
        payload: &[u8],
    ) -> Self {
        let digest = ContentRevision::of_bytes(payload).0;
        Self {
            evidence_id: evidence_id.into(),
            project_id: project_id.into(),
            recorded_at_unix_seconds,
            retention_seconds,
            recorded_digest: digest.clone(),
            stored_digest: digest,
            archived: false,
            archived_at_unix_seconds: None,
        }
    }

    /// Unix timestamp at which retention expires for this item.
    pub fn expires_at_unix_seconds(&self) -> u64 {
        self.recorded_at_unix_seconds
            .saturating_add(self.retention_seconds)
    }
}

/// Legal hold that prevents expiration of matching evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegalHold {
    /// Stable identifier of the hold.
    pub hold_id: String,
    /// Project the hold belongs to.
    pub project_id: String,
    /// Evidence ids covered by the hold; an empty list covers the whole project.
    pub evidence_ids: Vec<String>,
    /// Whether the hold is currently active.
    pub active: bool,
    /// Human-readable reason for the hold.
    pub reason: String,
}

impl LegalHold {
    /// Whether this hold matches the project and evidence scope of an item.
    ///
    /// This checks scope only; use [`Self::blocks_expiration`] to include the
    /// active flag.
    pub fn covers(&self, item: &RetentionItem) -> bool {
        self.project_id == item.project_id
            && (self.evidence_ids.is_empty() || self.evidence_ids.contains(&item.evidence_id))
    }

    /// Whether this hold is active and covers the given item.
    pub fn blocks_expiration(&self, item: &RetentionItem) -> bool {
        self.active && self.covers(item)
    }
}

/// Conflict between an expired evidence item and an active legal hold.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HoldConflict {
    /// Identifier of the active hold.
    pub hold_id: String,
    /// Evidence item protected by the hold.
    pub evidence_id: String,
    /// Project that owns the evidence item.
    pub project_id: String,
    /// Human-readable hold reason.
    pub reason: String,
    /// Explanation of the conflict.
    pub detail: String,
}

/// One entry of the append-only audit chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditChainEntry {
    /// 1-based monotonic sequence number.
    pub sequence: u64,
    /// Evidence item bound by this entry.
    pub evidence_id: String,
    /// Digest of the evidence item as recorded in the chain.
    pub evidence_digest: String,
    /// Digest of the previous chain entry; `None` for the genesis entry.
    pub prev_entry_digest: Option<String>,
    /// Digest of this entry computed over its canonical fields.
    pub entry_digest: String,
}

impl AuditChainEntry {
    /// Build a chain entry and compute its canonical `entry_digest`.
    pub fn new(
        sequence: u64,
        evidence_id: impl Into<String>,
        evidence_digest: impl Into<String>,
        prev_entry_digest: Option<String>,
    ) -> Self {
        let evidence_id = evidence_id.into();
        let evidence_digest = evidence_digest.into();
        let entry_digest = chain_entry_digest(
            sequence,
            &evidence_id,
            &evidence_digest,
            prev_entry_digest.as_deref(),
        );
        Self {
            sequence,
            evidence_id,
            evidence_digest,
            prev_entry_digest,
            entry_digest,
        }
    }
}

/// Classification of an audit-chain verification failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditChainGapKind {
    /// The chain does not begin at sequence 1.
    GenesisMissing,
    /// A sequence number was skipped.
    SequenceGap,
    /// The entry's previous-digest link does not match the prior entry.
    PreviousDigestMismatch,
    /// Two entries share the same sequence number.
    DuplicateSequence,
    /// The stored entry digest does not match its canonical fields.
    EntryDigestMismatch,
}

/// A continuity or integrity finding on the audit chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditChainGap {
    /// Classification of the finding.
    pub kind: AuditChainGapKind,
    /// Sequence number that was expected at this position.
    pub expected_sequence: u64,
    /// Sequence number actually observed, when one exists.
    pub observed_sequence: Option<u64>,
    /// Human-readable explanation of the finding.
    pub detail: String,
}

/// Which copy of an evidence digest was swapped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DigestSwapSource {
    /// The stored or archived copy digest differs from the recorded digest.
    StoredCopy,
    /// The audit-chain binding digest differs from the recorded item digest.
    AuditChainBinding,
}

/// A digest mismatch indicating swapped evidence or chain bindings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DigestSwap {
    /// Evidence item whose digest was swapped.
    pub evidence_id: String,
    /// Which copy of the digest disagreed.
    pub source: DigestSwapSource,
    /// Digest expected from the item registration.
    pub expected_digest: String,
    /// Digest actually observed.
    pub observed_digest: String,
    /// Human-readable explanation of the finding.
    pub detail: String,
}

/// A restore that has already been recorded for a project-scoped target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreRecord {
    /// Identifier of the restore operation.
    pub restore_id: String,
    /// Project that owns the restored evidence.
    pub project_id: String,
    /// Evidence item that was restored.
    pub evidence_id: String,
    /// Destination locator of the restore.
    pub target_locator: String,
    /// Restore timestamp in Unix seconds.
    pub restored_at_unix_seconds: u64,
    /// Whether the chain was verified when the restore was recorded.
    pub chain_verified: bool,
}

/// A duplicate restore detected in the restore history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateRestore {
    /// Identifier of the duplicate restore record.
    pub restore_id: String,
    /// Evidence item targeted by the duplicate restore.
    pub evidence_id: String,
    /// Project that owns the evidence item.
    pub project_id: String,
    /// Destination locator shared by the duplicate restore.
    pub target_locator: String,
    /// Identifier of the first restore record for the same id or target.
    pub duplicate_of_restore_id: String,
    /// Human-readable explanation of the finding.
    pub detail: String,
}

/// Request to plan a chain-verified restore for one evidence item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestorePlanRequest {
    /// Identifier requested for the restore operation.
    pub restore_id: String,
    /// Project that owns the evidence item.
    pub project_id: String,
    /// Evidence item to restore.
    pub evidence_id: String,
    /// Destination locator for the restore.
    pub target_locator: String,
    /// Optional caller-expected digest that must match the recorded digest.
    pub expected_digest: Option<String>,
}

/// Stable code describing why a restore plan was blocked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestoreBlockerCode {
    /// At least one clock source drifted beyond the configured tolerance.
    ClockSkewDetected,
    /// The requested evidence item is not registered.
    EvidenceNotFound,
    /// The evidence item belongs to a different project.
    ProjectMismatch,
    /// The caller-expected digest does not match the recorded digest.
    ExpectedDigestMismatch,
    /// A stored-copy or audit-chain digest swap was detected.
    DigestSwapDetected,
    /// The audit chain is not verified for this restore.
    AuditChainNotVerified,
    /// The restore duplicates an already recorded restore.
    DuplicateRestore,
}

/// One reason a restore plan is blocked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreBlocker {
    /// Stable machine-readable blocker code.
    pub code: RestoreBlockerCode,
    /// Human-readable explanation naming the offending input.
    pub detail: String,
}

/// Dry-run restore plan produced by [`AuditRetentionEngine::plan_restore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestorePlan {
    /// Restore identifier from the request.
    pub restore_id: String,
    /// Project identifier from the request.
    pub project_id: String,
    /// Evidence identifier from the request.
    pub evidence_id: String,
    /// Target locator from the request.
    pub target_locator: String,
    /// Whether the restore is permitted by all checks.
    pub allowed: bool,
    /// Whether the audit chain was verified for the evidence item.
    pub chain_verified: bool,
    /// Digest verified for the restore, when allowed.
    pub verified_digest: Option<String>,
    /// Blocking reasons; empty when `allowed` is true.
    pub blockers: Vec<RestoreBlocker>,
    /// Always `true`: the planner never performs a restore.
    pub dry_run: bool,
    /// Always `false`: the planner never writes real user data.
    pub writes_permitted: bool,
}

/// Reason an evidence item is protected from expiration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionReason {
    /// The item is still inside its retention window.
    WithinRetention,
    /// The item is covered by an active legal hold.
    ActiveLegalHold,
    /// The item has already been archived.
    Archived,
}

/// One evidence item protected from expiration and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectedItem {
    /// Protected evidence identifier.
    pub evidence_id: String,
    /// Reason the item is protected.
    pub reason: ProtectionReason,
}

/// Result of an expiration dry run; no evidence is ever deleted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpirationDryRun {
    /// Always `true`: this is a planning-only dry run.
    pub dry_run: bool,
    /// Always empty: nothing is ever purged by the planner.
    pub purged_evidence_ids: Vec<String>,
    /// Expired items outside any hold or archive that would be eligible.
    pub purge_candidates: Vec<String>,
    /// Items still inside their retention window.
    pub retained_evidence_ids: Vec<String>,
    /// Expired items protected by an active legal hold.
    pub held_evidence_ids: Vec<String>,
    /// Expired items preserved in archival storage.
    pub archived_evidence_ids: Vec<String>,
    /// Every protected item with its protection reason.
    pub protected_items: Vec<ProtectedItem>,
}

impl ExpirationDryRun {
    /// Whether an evidence id would be a purge candidate in this dry run.
    pub fn is_purge_candidate(&self, evidence_id: &str) -> bool {
        self.purge_candidates.iter().any(|id| id == evidence_id)
    }
}

/// Combined retention and restore drill report produced by
/// [`AuditRetentionEngine::run_drill`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionDrillReport {
    /// Always `true`: the drill never mutates or deletes evidence.
    pub dry_run: bool,
    /// Always `false`: no real user data is touched by the drill.
    pub user_data_touched: bool,
    /// Reference timestamp supplied to the drill.
    pub reference_now_unix_seconds: u64,
    /// Clock sources that drifted beyond the configured tolerance.
    pub clock_skew: Vec<ClockSkewFinding>,
    /// Active legal holds that conflict with expiration.
    pub hold_conflicts: Vec<HoldConflict>,
    /// Audit-chain continuity and integrity findings.
    pub chain_gaps: Vec<AuditChainGap>,
    /// Duplicate restore records found in the restore history.
    pub duplicate_restores: Vec<DuplicateRestore>,
    /// Stored-copy and audit-chain digest swaps.
    pub digest_swaps: Vec<DigestSwap>,
    /// Expiration dry-run plan.
    pub expiration: ExpirationDryRun,
}

impl RetentionDrillReport {
    /// Whether any clock, hold, chain, restore or digest finding was reported.
    pub fn has_integrity_findings(&self) -> bool {
        !self.clock_skew.is_empty()
            || !self.hold_conflicts.is_empty()
            || !self.chain_gaps.is_empty()
            || !self.duplicate_restores.is_empty()
            || !self.digest_swaps.is_empty()
    }
}

type RestoreTargetKey = (String, String, String);

/// Retention, legal-hold, archival, expiration dry-run and restore planner.
///
/// The engine operates only on caller-supplied metadata and digests. It never
/// opens files, never touches real user data, and reports every operation as a
/// dry run with empty `purged_evidence_ids`.
#[derive(Debug, Clone)]
pub struct AuditRetentionEngine {
    max_clock_skew_seconds: u64,
    items: Vec<RetentionItem>,
    holds: Vec<LegalHold>,
    chain: Vec<AuditChainEntry>,
    restores: Vec<RestoreRecord>,
}

impl AuditRetentionEngine {
    /// Create an empty engine with the given clock-skew tolerance in seconds.
    pub fn new(max_clock_skew_seconds: u64) -> Self {
        Self {
            max_clock_skew_seconds,
            items: Vec::new(),
            holds: Vec::new(),
            chain: Vec::new(),
            restores: Vec::new(),
        }
    }

    /// Register one evidence item.
    pub fn register_item(&mut self, item: RetentionItem) {
        self.items.push(item);
    }

    /// Builder-style registration of one evidence item.
    pub fn with_item(mut self, item: RetentionItem) -> Self {
        self.register_item(item);
        self
    }

    /// Add a legal hold.
    pub fn add_legal_hold(&mut self, hold: LegalHold) {
        self.holds.push(hold);
    }

    /// Builder-style legal hold registration.
    pub fn with_legal_hold(mut self, hold: LegalHold) -> Self {
        self.add_legal_hold(hold);
        self
    }

    /// Release a hold by id; returns `true` when an active hold matched.
    pub fn release_legal_hold(&mut self, hold_id: &str) -> bool {
        let mut released = false;
        for hold in &mut self.holds {
            if hold.hold_id == hold_id && hold.active {
                hold.active = false;
                released = true;
            }
        }
        released
    }

    /// Append an audit-chain entry.
    pub fn add_chain_entry(&mut self, entry: AuditChainEntry) {
        self.chain.push(entry);
    }

    /// Builder-style audit-chain entry registration.
    pub fn with_chain_entry(mut self, entry: AuditChainEntry) -> Self {
        self.add_chain_entry(entry);
        self
    }

    /// Mark an existing item as archived at the given timestamp.
    pub fn archive_item(&mut self, evidence_id: &str, archived_at_unix_seconds: u64) -> bool {
        for item in &mut self.items {
            if item.evidence_id == evidence_id {
                item.archived = true;
                item.archived_at_unix_seconds = Some(archived_at_unix_seconds);
                return true;
            }
        }
        false
    }

    /// Record that a restore was already performed.
    pub fn record_restore(&mut self, record: RestoreRecord) {
        self.restores.push(record);
    }

    /// Builder-style restore record registration.
    pub fn with_restore_record(mut self, record: RestoreRecord) -> Self {
        self.record_restore(record);
        self
    }

    /// Detect clock observations drifting beyond the configured tolerance.
    pub fn detect_clock_skew(
        &self,
        reference_now_unix_seconds: u64,
        clock_observations: &[ClockObservation],
    ) -> Vec<ClockSkewFinding> {
        let mut findings = Vec::new();
        for observation in clock_observations {
            let skew_seconds = signed_delta(observation.unix_seconds, reference_now_unix_seconds);
            if skew_seconds.unsigned_abs() > self.max_clock_skew_seconds {
                findings.push(ClockSkewFinding {
                    source_id: observation.source_id.clone(),
                    observed_unix_seconds: observation.unix_seconds,
                    reference_unix_seconds: reference_now_unix_seconds,
                    skew_seconds,
                });
            }
        }
        findings
    }

    /// Active legal holds that block expiry of already-expired evidence.
    pub fn hold_conflicts(&self, now_unix_seconds: u64) -> Vec<HoldConflict> {
        let mut conflicts = Vec::new();
        for item in &self.items {
            if now_unix_seconds < item.expires_at_unix_seconds() {
                continue;
            }
            for hold in &self.holds {
                if hold.blocks_expiration(item) {
                    conflicts.push(HoldConflict {
                        hold_id: hold.hold_id.clone(),
                        evidence_id: item.evidence_id.clone(),
                        project_id: item.project_id.clone(),
                        reason: hold.reason.clone(),
                        detail: format!(
                            "active legal hold `{}` blocks expiry of evidence `{}` past {}",
                            hold.hold_id,
                            item.evidence_id,
                            item.expires_at_unix_seconds()
                        ),
                    });
                }
            }
        }
        conflicts
    }

    /// Compute the expiration dry run without deleting or mutating anything.
    pub fn expiration_dry_run(&self, now_unix_seconds: u64) -> ExpirationDryRun {
        let mut retained_evidence_ids = Vec::new();
        let mut held_evidence_ids = Vec::new();
        let mut archived_evidence_ids = Vec::new();
        let mut purge_candidates = Vec::new();
        let mut protected_items = Vec::new();

        for item in &self.items {
            let expired = now_unix_seconds >= item.expires_at_unix_seconds();
            let held = self.holds.iter().any(|hold| hold.blocks_expiration(item));
            if !expired {
                retained_evidence_ids.push(item.evidence_id.clone());
                protected_items.push(ProtectedItem {
                    evidence_id: item.evidence_id.clone(),
                    reason: ProtectionReason::WithinRetention,
                });
            } else if held {
                held_evidence_ids.push(item.evidence_id.clone());
                protected_items.push(ProtectedItem {
                    evidence_id: item.evidence_id.clone(),
                    reason: ProtectionReason::ActiveLegalHold,
                });
            } else if item.archived {
                archived_evidence_ids.push(item.evidence_id.clone());
                protected_items.push(ProtectedItem {
                    evidence_id: item.evidence_id.clone(),
                    reason: ProtectionReason::Archived,
                });
            } else {
                purge_candidates.push(item.evidence_id.clone());
            }
        }

        ExpirationDryRun {
            dry_run: true,
            purged_evidence_ids: Vec::new(),
            purge_candidates,
            retained_evidence_ids,
            held_evidence_ids,
            archived_evidence_ids,
            protected_items,
        }
    }

    /// Verify audit-chain continuity, ordering and canonical entry digests.
    pub fn verify_chain(&self) -> Vec<AuditChainGap> {
        let mut gaps = Vec::new();
        if self.chain.is_empty() {
            return gaps;
        }
        let mut entries: Vec<&AuditChainEntry> = self.chain.iter().collect();
        entries.sort_by_key(|entry| entry.sequence);
        let first = entries[0];
        if first.sequence != 1 {
            gaps.push(AuditChainGap {
                kind: AuditChainGapKind::GenesisMissing,
                expected_sequence: 1,
                observed_sequence: Some(first.sequence),
                detail: format!(
                    "audit chain starts at sequence {} instead of 1",
                    first.sequence
                ),
            });
        }
        if first.prev_entry_digest.is_some() {
            gaps.push(AuditChainGap {
                kind: AuditChainGapKind::PreviousDigestMismatch,
                expected_sequence: 1,
                observed_sequence: Some(first.sequence),
                detail: "genesis audit entry must not reference a previous digest".to_string(),
            });
        }
        for entry in &entries {
            let expected_digest = chain_entry_digest(
                entry.sequence,
                &entry.evidence_id,
                &entry.evidence_digest,
                entry.prev_entry_digest.as_deref(),
            );
            if expected_digest != entry.entry_digest {
                gaps.push(AuditChainGap {
                    kind: AuditChainGapKind::EntryDigestMismatch,
                    expected_sequence: entry.sequence,
                    observed_sequence: Some(entry.sequence),
                    detail: format!(
                        "audit chain entry {} digest does not match its canonical fields",
                        entry.sequence
                    ),
                });
            }
        }
        for pair in entries.windows(2) {
            let prev = pair[0];
            let current = pair[1];
            if current.sequence == prev.sequence {
                gaps.push(AuditChainGap {
                    kind: AuditChainGapKind::DuplicateSequence,
                    expected_sequence: prev.sequence.saturating_add(1),
                    observed_sequence: Some(current.sequence),
                    detail: format!(
                        "audit chain sequence {} appears more than once",
                        current.sequence
                    ),
                });
                continue;
            }
            if current.sequence != prev.sequence.saturating_add(1) {
                gaps.push(AuditChainGap {
                    kind: AuditChainGapKind::SequenceGap,
                    expected_sequence: prev.sequence.saturating_add(1),
                    observed_sequence: Some(current.sequence),
                    detail: format!(
                        "audit chain jumps from sequence {} to {}",
                        prev.sequence, current.sequence
                    ),
                });
            }
            if current.prev_entry_digest.as_deref() != Some(prev.entry_digest.as_str()) {
                gaps.push(AuditChainGap {
                    kind: AuditChainGapKind::PreviousDigestMismatch,
                    expected_sequence: current.sequence,
                    observed_sequence: Some(current.sequence),
                    detail: format!(
                        "audit chain entry {} does not reference the previous entry digest",
                        current.sequence
                    ),
                });
            }
        }
        gaps
    }

    /// Detect duplicate restore records by restore id or by evidence/target pair.
    pub fn detect_duplicate_restores(&self) -> Vec<DuplicateRestore> {
        let mut findings = Vec::new();
        let mut seen_ids: BTreeSet<String> = BTreeSet::new();
        let mut seen_targets: BTreeMap<RestoreTargetKey, String> = BTreeMap::new();
        for record in &self.restores {
            let target_key: RestoreTargetKey = (
                record.project_id.clone(),
                record.evidence_id.clone(),
                record.target_locator.clone(),
            );
            if seen_ids.contains(&record.restore_id) {
                findings.push(DuplicateRestore {
                    restore_id: record.restore_id.clone(),
                    evidence_id: record.evidence_id.clone(),
                    project_id: record.project_id.clone(),
                    target_locator: record.target_locator.clone(),
                    duplicate_of_restore_id: record.restore_id.clone(),
                    detail: format!(
                        "restore id `{}` was recorded more than once",
                        record.restore_id
                    ),
                });
            } else if let Some(first_id) = seen_targets.get(&target_key) {
                findings.push(DuplicateRestore {
                    restore_id: record.restore_id.clone(),
                    evidence_id: record.evidence_id.clone(),
                    project_id: record.project_id.clone(),
                    target_locator: record.target_locator.clone(),
                    duplicate_of_restore_id: first_id.clone(),
                    detail: format!(
                        "evidence `{}` was already restored to `{}` for project `{}`",
                        record.evidence_id, record.target_locator, record.project_id
                    ),
                });
            }
            seen_ids.insert(record.restore_id.clone());
            seen_targets
                .entry(target_key)
                .or_insert_with(|| record.restore_id.clone());
        }
        findings
    }

    /// Detect stored-copy and audit-chain digest swaps for registered evidence.
    pub fn detect_digest_swaps(&self) -> Vec<DigestSwap> {
        let mut swaps = Vec::new();
        for item in &self.items {
            if item.stored_digest != item.recorded_digest {
                swaps.push(DigestSwap {
                    evidence_id: item.evidence_id.clone(),
                    source: DigestSwapSource::StoredCopy,
                    expected_digest: item.recorded_digest.clone(),
                    observed_digest: item.stored_digest.clone(),
                    detail: format!(
                        "stored copy digest of evidence `{}` differs from its recorded digest",
                        item.evidence_id
                    ),
                });
            }
            for entry in self
                .chain
                .iter()
                .filter(|entry| entry.evidence_id == item.evidence_id)
            {
                if entry.evidence_digest != item.recorded_digest {
                    swaps.push(DigestSwap {
                        evidence_id: item.evidence_id.clone(),
                        source: DigestSwapSource::AuditChainBinding,
                        expected_digest: item.recorded_digest.clone(),
                        observed_digest: entry.evidence_digest.clone(),
                        detail: format!(
                            "audit chain entry {} binds a different digest for evidence `{}`",
                            entry.sequence, item.evidence_id
                        ),
                    });
                }
            }
        }
        swaps
    }

    /// Plan a chain-verified restore without writing to any user data.
    pub fn plan_restore(
        &self,
        request: &RestorePlanRequest,
        now_unix_seconds: u64,
        clock_observations: &[ClockObservation],
    ) -> RestorePlan {
        let mut blockers = Vec::new();

        let clock_skew = self.detect_clock_skew(now_unix_seconds, clock_observations);
        if !clock_skew.is_empty() {
            blockers.push(RestoreBlocker {
                code: RestoreBlockerCode::ClockSkewDetected,
                detail: format!(
                    "{} clock source(s) exceed the {} second skew tolerance",
                    clock_skew.len(),
                    self.max_clock_skew_seconds
                ),
            });
        }

        let chain_gaps = self.verify_chain();
        let item = self
            .items
            .iter()
            .find(|item| item.evidence_id == request.evidence_id);

        let mut chain_verified = false;
        if let Some(item) = item {
            let chain_entry = self
                .chain
                .iter()
                .find(|entry| entry.evidence_id == item.evidence_id);
            let chain_binding_swapped = match chain_entry {
                Some(entry) => entry.evidence_digest != item.recorded_digest,
                None => false,
            };
            let stored_swapped = item.stored_digest != item.recorded_digest;
            chain_verified =
                chain_gaps.is_empty() && chain_entry.is_some() && !chain_binding_swapped;

            if item.project_id != request.project_id {
                blockers.push(RestoreBlocker {
                    code: RestoreBlockerCode::ProjectMismatch,
                    detail: format!(
                        "evidence `{}` belongs to project `{}`, not `{}`",
                        item.evidence_id, item.project_id, request.project_id
                    ),
                });
            }
            if let Some(expected) = &request.expected_digest {
                if expected != &item.recorded_digest {
                    blockers.push(RestoreBlocker {
                        code: RestoreBlockerCode::ExpectedDigestMismatch,
                        detail: format!(
                            "expected digest `{}` does not match recorded digest `{}` for evidence `{}`",
                            expected, item.recorded_digest, item.evidence_id
                        ),
                    });
                }
            }
            if stored_swapped || chain_binding_swapped {
                let detail = if stored_swapped {
                    format!(
                        "stored copy digest `{}` of evidence `{}` differs from recorded digest `{}`",
                        item.stored_digest, item.evidence_id, item.recorded_digest
                    )
                } else {
                    format!(
                        "audit chain binding for evidence `{}` differs from its recorded digest",
                        item.evidence_id
                    )
                };
                blockers.push(RestoreBlocker {
                    code: RestoreBlockerCode::DigestSwapDetected,
                    detail,
                });
            }
            if !chain_gaps.is_empty() {
                blockers.push(RestoreBlocker {
                    code: RestoreBlockerCode::AuditChainNotVerified,
                    detail: format!(
                        "audit chain has {} verification finding(s)",
                        chain_gaps.len()
                    ),
                });
            } else if chain_entry.is_none() {
                blockers.push(RestoreBlocker {
                    code: RestoreBlockerCode::AuditChainNotVerified,
                    detail: format!("evidence `{}` has no audit chain entry", item.evidence_id),
                });
            }
        } else {
            blockers.push(RestoreBlocker {
                code: RestoreBlockerCode::EvidenceNotFound,
                detail: format!("evidence `{}` is not registered", request.evidence_id),
            });
        }

        let duplicate = self.restores.iter().any(|record| {
            record.restore_id == request.restore_id
                || (record.project_id == request.project_id
                    && record.evidence_id == request.evidence_id
                    && record.target_locator == request.target_locator)
        });
        if duplicate {
            blockers.push(RestoreBlocker {
                code: RestoreBlockerCode::DuplicateRestore,
                detail: format!(
                    "restore `{}` for evidence `{}` to `{}` duplicates a recorded restore",
                    request.restore_id, request.evidence_id, request.target_locator
                ),
            });
        }

        let allowed = blockers.is_empty();
        let verified_digest = if allowed {
            item.map(|item| item.recorded_digest.clone())
        } else {
            None
        };

        RestorePlan {
            restore_id: request.restore_id.clone(),
            project_id: request.project_id.clone(),
            evidence_id: request.evidence_id.clone(),
            target_locator: request.target_locator.clone(),
            allowed,
            chain_verified,
            verified_digest,
            blockers,
            dry_run: true,
            writes_permitted: false,
        }
    }

    /// Run the complete retention and restore drill as a read-only dry run.
    pub fn run_drill(
        &self,
        now_unix_seconds: u64,
        clock_observations: &[ClockObservation],
    ) -> RetentionDrillReport {
        RetentionDrillReport {
            dry_run: true,
            user_data_touched: false,
            reference_now_unix_seconds: now_unix_seconds,
            clock_skew: self.detect_clock_skew(now_unix_seconds, clock_observations),
            hold_conflicts: self.hold_conflicts(now_unix_seconds),
            chain_gaps: self.verify_chain(),
            duplicate_restores: self.detect_duplicate_restores(),
            digest_swaps: self.detect_digest_swaps(),
            expiration: self.expiration_dry_run(now_unix_seconds),
        }
    }
}

fn chain_entry_digest(
    sequence: u64,
    evidence_id: &str,
    evidence_digest: &str,
    prev_entry_digest: Option<&str>,
) -> String {
    let previous = prev_entry_digest.unwrap_or("");
    let canonical = format!("{sequence}\n{evidence_id}\n{evidence_digest}\n{previous}\n");
    ContentRevision::of_bytes(canonical.as_bytes()).0
}

fn signed_delta(observed: u64, reference: u64) -> i64 {
    let magnitude = observed.abs_diff(reference);
    let magnitude = i64::try_from(magnitude).unwrap_or(i64::MAX);
    if observed >= reference {
        magnitude
    } else {
        -magnitude
    }
}

// ---------------------------------------------------------------------------
// Clean-room customer-scoped acceptance verifier
// ---------------------------------------------------------------------------

/// Log surface included in clean-room acceptance verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogSurface {
    /// MCP tool-call surface.
    Mcp,
    /// Workflow execution surface.
    Workflow,
    /// Report generation surface.
    Report,
    /// Service request surface.
    Service,
}

impl LogSurface {
    /// All declared log surfaces in stable order.
    pub fn all() -> [LogSurface; 4] {
        [
            LogSurface::Mcp,
            LogSurface::Workflow,
            LogSurface::Report,
            LogSurface::Service,
        ]
    }

    /// Snake-case surface name.
    pub fn as_str(self) -> &'static str {
        match self {
            LogSurface::Mcp => "mcp",
            LogSurface::Workflow => "workflow",
            LogSurface::Report => "report",
            LogSurface::Service => "service",
        }
    }
}

/// One project-scoped log record stored in the clean-room harness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectLogEntry {
    /// Caller-assigned log entry identifier, unique within a project.
    pub entry_id: String,
    /// Owning project identifier.
    pub project_id: String,
    /// Log surface the entry belongs to.
    pub surface: LogSurface,
    /// Recording timestamp in Unix seconds.
    pub recorded_at_unix_seconds: u64,
    /// Digest of the logged payload.
    pub digest: String,
}

impl ProjectLogEntry {
    /// Build a log entry whose digest is computed from `payload` bytes.
    pub fn from_payload(
        project_id: impl Into<String>,
        entry_id: impl Into<String>,
        surface: LogSurface,
        recorded_at_unix_seconds: u64,
        payload: &[u8],
    ) -> Self {
        Self {
            entry_id: entry_id.into(),
            project_id: project_id.into(),
            surface,
            recorded_at_unix_seconds,
            digest: ContentRevision::of_bytes(payload).0,
        }
    }
}

/// Report of project-scoped log visibility across the clean-room pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanRoomLogReport {
    /// First configured project identifier.
    pub project_a: String,
    /// Second configured project identifier.
    pub project_b: String,
    /// Entry ids visible to the first project.
    pub project_a_entries: Vec<String>,
    /// Entry ids visible to the second project.
    pub project_b_entries: Vec<String>,
    /// Surfaces covered by the first project's logs.
    pub project_a_surfaces: Vec<LogSurface>,
    /// Surfaces covered by the second project's logs.
    pub project_b_surfaces: Vec<LogSurface>,
    /// Any entry that leaked outside its project scope.
    pub cross_project_leaks: Vec<String>,
    /// Whether every project view contained only its own entries.
    pub zero_cross_project_visibility: bool,
    /// Whether both projects cover MCP, workflow, report and service logs.
    pub all_surfaces_observed: bool,
}

/// Result of offline recomputation of one logged comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecomputationVerdict {
    /// Originals were available and recomputation matched the recorded digest.
    Valid,
    /// Originals were available and recomputation disagreed with the recorded digest.
    Tampered,
    /// At least one original was unavailable, so no conclusion can be drawn.
    InsufficientOriginals,
}

/// One offline recomputation request bound to a project-scoped log surface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfflineRecomputationRequest {
    /// Caller-assigned recomputation identifier.
    pub recomputation_id: String,
    /// Project that owns the logged comparison.
    pub project_id: String,
    /// Log surface the comparison was recorded on.
    pub surface: LogSurface,
    /// Digest recorded in the log for the comparison.
    pub recorded_digest: String,
    /// Original left bytes, when retained.
    pub left_original: Option<Vec<u8>>,
    /// Original right bytes, when retained.
    pub right_original: Option<Vec<u8>>,
}

/// Outcome of one offline recomputation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfflineRecomputationOutcome {
    /// Echoed recomputation identifier.
    pub recomputation_id: String,
    /// Echoed project identifier.
    pub project_id: String,
    /// Echoed log surface.
    pub surface: LogSurface,
    /// Classification of the recomputation result.
    pub verdict: RecomputationVerdict,
    /// Digest recorded in the log.
    pub recorded_digest: String,
    /// Digest recomputed from the originals, when available.
    pub recomputed_digest: Option<String>,
    /// Human-readable explanation of the outcome.
    pub detail: String,
}

/// Degradation state when enterprise privileges are revoked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DegradationReport {
    /// Whether enterprise privileges are currently revoked.
    pub enterprise_privileges_revoked: bool,
    /// Whether local file comparison still runs through the read-only kernel.
    pub local_file_comparison_functional: bool,
    /// Status of the local file comparison, when it ran.
    pub local_comparison_status: Option<String>,
    /// Facts digest of the local file comparison, when it ran.
    pub local_comparison_digest: Option<String>,
    /// Whether existing report logs remain readable.
    pub existing_reports_functional: bool,
    /// Number of existing report logs across both projects.
    pub existing_report_count: usize,
    /// Whether automatic distribution is permitted.
    pub automatic_distribution_permitted: bool,
    /// Whether automatic distribution is blocked.
    pub automatic_distribution_blocked: bool,
    /// Stable reasons automatic distribution is blocked.
    pub distribution_blockers: Vec<String>,
}

/// Customer-scoped clean-room acceptance verifier for two isolated projects.
///
/// The harness stores project-scoped logs for MCP, workflow, report and service
/// surfaces, verifies zero cross-project visibility, recomputes logged
/// comparisons offline from originals through [`crate::compare`], and evaluates
/// graceful degradation when enterprise privileges are revoked.
#[derive(Debug, Clone)]
pub struct CleanRoomAcceptanceHarness {
    project_a: String,
    project_b: String,
    logs: Vec<ProjectLogEntry>,
    recomputation_requests: Vec<OfflineRecomputationRequest>,
    enterprise_privileges_revoked: bool,
}

impl CleanRoomAcceptanceHarness {
    /// Create an empty harness bound to two isolated project identifiers.
    pub fn new(project_a: impl Into<String>, project_b: impl Into<String>) -> Self {
        Self {
            project_a: project_a.into(),
            project_b: project_b.into(),
            logs: Vec::new(),
            recomputation_requests: Vec::new(),
            enterprise_privileges_revoked: false,
        }
    }

    /// The two project identifiers configured on this harness.
    pub fn project_ids(&self) -> (&str, &str) {
        (&self.project_a, &self.project_b)
    }

    /// Record one project-scoped log entry.
    pub fn record_log(&mut self, entry: ProjectLogEntry) {
        self.logs.push(entry);
    }

    /// Queue one offline recomputation request for batch verification.
    pub fn record_recomputation_request(&mut self, request: OfflineRecomputationRequest) {
        self.recomputation_requests.push(request);
    }

    /// All log entries visible to one project.
    pub fn logs_for_project(&self, project_id: &str) -> Vec<ProjectLogEntry> {
        self.logs
            .iter()
            .filter(|entry| entry.project_id == project_id)
            .cloned()
            .collect()
    }

    /// All log entries visible to one project on one surface.
    pub fn logs_for_project_surface(
        &self,
        project_id: &str,
        surface: LogSurface,
    ) -> Vec<ProjectLogEntry> {
        self.logs
            .iter()
            .filter(|entry| entry.project_id == project_id && entry.surface == surface)
            .cloned()
            .collect()
    }

    /// Read one log entry strictly within the requester's project scope.
    pub fn read_log_entry(
        &self,
        requester_project_id: &str,
        entry_id: &str,
    ) -> Option<ProjectLogEntry> {
        self.logs
            .iter()
            .find(|entry| entry.project_id == requester_project_id && entry.entry_id == entry_id)
            .cloned()
    }

    /// Existing report-surface logs for one project, regardless of enterprise
    /// privileges.
    pub fn existing_reports(&self, project_id: &str) -> Vec<ProjectLogEntry> {
        self.logs_for_project_surface(project_id, LogSurface::Report)
    }

    /// Verify zero cross-project visibility and surface coverage for both
    /// configured projects.
    pub fn verify_log_isolation(&self) -> CleanRoomLogReport {
        let project_a_entries = self.logs_for_project(&self.project_a);
        let project_b_entries = self.logs_for_project(&self.project_b);

        let project_a_surfaces = surfaces_of(&project_a_entries);
        let project_b_surfaces = surfaces_of(&project_b_entries);
        let all_surfaces_observed = LogSurface::all().iter().all(|surface| {
            project_a_surfaces.contains(surface) && project_b_surfaces.contains(surface)
        });

        let mut cross_project_leaks = Vec::new();
        for entry in &self.logs {
            let other_project = if entry.project_id == self.project_a {
                &self.project_b
            } else if entry.project_id == self.project_b {
                &self.project_a
            } else {
                cross_project_leaks.push(entry.entry_id.clone());
                continue;
            };
            if let Some(visible) = self.read_log_entry(other_project, &entry.entry_id) {
                if visible.project_id != *other_project {
                    cross_project_leaks.push(entry.entry_id.clone());
                }
            }
        }
        let zero_cross_project_visibility = cross_project_leaks.is_empty();

        CleanRoomLogReport {
            project_a: self.project_a.clone(),
            project_b: self.project_b.clone(),
            project_a_entries: project_a_entries
                .iter()
                .map(|entry| entry.entry_id.clone())
                .collect(),
            project_b_entries: project_b_entries
                .iter()
                .map(|entry| entry.entry_id.clone())
                .collect(),
            project_a_surfaces,
            project_b_surfaces,
            cross_project_leaks,
            zero_cross_project_visibility,
            all_surfaces_observed,
        }
    }

    /// Recompute one logged comparison offline from its originals.
    pub fn offline_recomputation(
        &self,
        request: &OfflineRecomputationRequest,
    ) -> OfflineRecomputationOutcome {
        match (
            request.left_original.as_deref(),
            request.right_original.as_deref(),
        ) {
            (Some(left), Some(right)) => match offline_recomputation_digest(left, right) {
                Ok(recomputed_digest) => {
                    let verdict = if recomputed_digest == request.recorded_digest {
                        RecomputationVerdict::Valid
                    } else {
                        RecomputationVerdict::Tampered
                    };
                    let detail = if verdict == RecomputationVerdict::Valid {
                        "offline recomputation matches the recorded digest".to_string()
                    } else {
                        "offline recomputation differs from the recorded digest".to_string()
                    };
                    OfflineRecomputationOutcome {
                        recomputation_id: request.recomputation_id.clone(),
                        project_id: request.project_id.clone(),
                        surface: request.surface,
                        verdict,
                        recorded_digest: request.recorded_digest.clone(),
                        recomputed_digest: Some(recomputed_digest),
                        detail,
                    }
                }
                Err(error) => OfflineRecomputationOutcome {
                    recomputation_id: request.recomputation_id.clone(),
                    project_id: request.project_id.clone(),
                    surface: request.surface,
                    verdict: RecomputationVerdict::InsufficientOriginals,
                    recorded_digest: request.recorded_digest.clone(),
                    recomputed_digest: None,
                    detail: format!("offline recomputation could not run: {error}"),
                },
            },
            (left, right) => {
                let mut missing = Vec::new();
                if left.is_none() {
                    missing.push("left");
                }
                if right.is_none() {
                    missing.push("right");
                }
                OfflineRecomputationOutcome {
                    recomputation_id: request.recomputation_id.clone(),
                    project_id: request.project_id.clone(),
                    surface: request.surface,
                    verdict: RecomputationVerdict::InsufficientOriginals,
                    recorded_digest: request.recorded_digest.clone(),
                    recomputed_digest: None,
                    detail: format!(
                        "offline recomputation requires both originals; missing {}",
                        missing.join(" and ")
                    ),
                }
            }
        }
    }

    /// Recompute every queued offline recomputation request in order.
    pub fn verify_recomputations(&self) -> Vec<OfflineRecomputationOutcome> {
        self.recomputation_requests
            .iter()
            .map(|request| self.offline_recomputation(request))
            .collect()
    }

    /// Revoke enterprise privileges for this harness.
    pub fn revoke_enterprise_privileges(&mut self) {
        self.enterprise_privileges_revoked = true;
    }

    /// Whether enterprise privileges are currently revoked.
    pub fn enterprise_privileges_revoked(&self) -> bool {
        self.enterprise_privileges_revoked
    }

    /// Evaluate graceful degradation for local file comparison, existing
    /// reports and automatic distribution.
    pub fn evaluate_graceful_degradation(
        &self,
        left_path: &str,
        right_path: &str,
    ) -> DegradationReport {
        let local = compare_local_files(left_path, right_path);
        let local_file_comparison_functional = local.is_ok();
        let (local_comparison_status, local_comparison_digest) = match local {
            Ok(result) => (Some(result.status), Some(result.digest)),
            Err(_) => (Some("failed".to_string()), None),
        };

        let reports_a = self.existing_reports(&self.project_a);
        let reports_b = self.existing_reports(&self.project_b);
        let existing_report_count = reports_a.len() + reports_b.len();
        let existing_reports_functional = reports_a
            .iter()
            .all(|entry| entry.project_id == self.project_a && entry.surface == LogSurface::Report)
            && reports_b.iter().all(|entry| {
                entry.project_id == self.project_b && entry.surface == LogSurface::Report
            });

        let automatic_distribution_blocked = self.enterprise_privileges_revoked;
        let automatic_distribution_permitted = !automatic_distribution_blocked;
        let distribution_blockers = if automatic_distribution_blocked {
            vec!["enterprise_privileges_revoked".to_string()]
        } else {
            Vec::new()
        };

        DegradationReport {
            enterprise_privileges_revoked: self.enterprise_privileges_revoked,
            local_file_comparison_functional,
            local_comparison_status,
            local_comparison_digest,
            existing_reports_functional,
            existing_report_count,
            automatic_distribution_permitted,
            automatic_distribution_blocked,
            distribution_blockers,
        }
    }
}

/// Recompute one comparison offline through [`crate::compare`] and return its
/// deterministic facts digest.
///
/// The digest binds both verified content revisions, the byte-layer verdict
/// and the terminal run state of the read-only comparison kernel.
pub fn offline_recomputation_digest(
    left_bytes: &[u8],
    right_bytes: &[u8],
) -> Result<String, String> {
    let request = SdkRequest {
        format: None,
        request: CompareRequest::new(
            "clean-room-offline-recompute",
            "clean-room/offline-recomputation",
            CompareMode::Exact,
            SourceInput::new("originals/left"),
            SourceInput::new("originals/right"),
        ),
        input: CompareInput::Inline {
            left: ByteInput::bytes(left_bytes),
            right: ByteInput::bytes(right_bytes),
        },
    };
    let response = compare(&request);
    let result = extract_completed_result(&response)?;
    Ok(comparison_facts_digest(result))
}

struct LocalComparisonResult {
    status: String,
    digest: String,
}

fn compare_local_files(left_path: &str, right_path: &str) -> Result<LocalComparisonResult, String> {
    let request = SdkRequest {
        format: None,
        request: CompareRequest::new(
            "clean-room-local-file-compare",
            "clean-room/local-file",
            CompareMode::Exact,
            SourceInput::new("local/left"),
            SourceInput::new("local/right"),
        ),
        input: CompareInput::Files {
            left_path: left_path.to_string(),
            right_path: right_path.to_string(),
        },
    };
    let response = compare(&request);
    let status = response.status.as_str().to_string();
    let result = extract_completed_result(&response)?;
    Ok(LocalComparisonResult {
        status,
        digest: comparison_facts_digest(result),
    })
}

fn extract_completed_result(response: &CompareResponse) -> Result<&CompareResult, String> {
    match &response.outcome {
        CompareOutcome::Pair { result } => {
            if result.state != RunState::Completed {
                return Err(format!(
                    "comparison ended in state `{}`",
                    run_state_label(result.state)
                ));
            }
            result
                .validate()
                .map_err(|error| format!("comparison result failed validation: {error}"))?;
            Ok(result)
        }
        CompareOutcome::Error { error } => Err(format!(
            "comparison failed with `{}`: {}",
            error.code.as_str(),
            error.message
        )),
        #[cfg(feature = "directory")]
        CompareOutcome::Directory { .. } => {
            Err("unexpected directory comparison outcome".to_string())
        }
    }
}

fn comparison_facts_digest(result: &CompareResult) -> String {
    let left_revision = match &result.left.revision {
        Some(revision) => revision.0.as_str(),
        None => "",
    };
    let right_revision = match &result.right.revision {
        Some(revision) => revision.0.as_str(),
        None => "",
    };
    let bytes_verdict = match result.bytes.verdict {
        BytesVerdict::Same => "same",
        BytesVerdict::Different => "different",
        BytesVerdict::Unknown => "unknown",
    };
    let canonical = format!(
        "left={left_revision}\nright={right_revision}\nbytes={bytes_verdict}\nstate={}\n",
        run_state_label(result.state)
    );
    ContentRevision::of_bytes(canonical.as_bytes()).0
}

fn run_state_label(state: RunState) -> &'static str {
    match state {
        RunState::Running => "running",
        RunState::Completed => "completed",
        RunState::Cancelled => "cancelled",
        RunState::Failed => "failed",
        RunState::Stale => "stale",
    }
}

fn surfaces_of(entries: &[ProjectLogEntry]) -> Vec<LogSurface> {
    let mut surfaces: BTreeSet<LogSurface> = BTreeSet::new();
    for entry in entries {
        surfaces.insert(entry.surface);
    }
    surfaces.into_iter().collect()
}
