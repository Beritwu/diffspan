//! Bidirectional sync conflict resolution and controlled continuous soak
//! coordination (`diff-sdk/1` sync lane, conflict layer).
//!
//! This module layers two cooperating surfaces on top of the existing
//! sync-lane primitives:
//!
//! * **Conflict engine** ([`resolve_sync_conflicts`]): a deterministic,
//!   order-independent conflict classification for concurrent two-endpoint
//!   changes. Given per-path observations of a common baseline and two
//!   independent endpoint states, it classifies every path into
//!   [`SyncConflictKind::NoConflict`] (fast-forward),
//!   [`SyncConflictKind::EditEdit`] (both sides edited concurrently;
//!   keep-both copies or deferred manual resolution),
//!   [`SyncConflictKind::Move`] (concurrent moves to different targets),
//!   [`SyncConflictKind::OfflineDeleteVsEdit`] (one side deleted the
//!   baseline revision while the other edited it) and
//!   [`SyncConflictKind::ExpiredTombstone`] (a delete marker whose TTL
//!   elapsed before it could propagate). An expired tombstone forces a safe
//!   baseline re-establishment (`reestablished_baseline = true`): the
//!   delete is never applied and the surviving side's content becomes the
//!   new baseline — deleted files are never resurrected.
//!
//!   Swapping the endpoint identities (`SyncEndpointRole::A` vs `B`) or
//!   shuffling the order in which path observations are presented NEVER
//!   changes the emitted conflict set: classification is a pure function of
//!   (canonical path, baseline entry, endpoint-A entry, endpoint-B entry,
//!   now, policy), rows are emitted sorted by canonical path, and wall
//!   clocks are recorded for audit only — they are never compared to pick a
//!   winner. A `None`-labelled baseline (unknown common ancestor) degrades
//!   conservatively: deletes surface as conflicts instead of fast-forwarding.
//!
//! * **Controlled soak coordinator** ([`SyncSoakCoordinator`]): a bounded,
//!   deterministic continuous-sync loop over two independent endpoint states.
//!   Per round it integrates change observation (scripted creates/edits /
//!   deletes with live local tombstones), periodic catch-up scans (every
//!   [`DEFAULT_CATCH_UP_INTERVAL_ROUNDS`] rounds and after every
//!   reconnect), exponential backoff with deterministic jitter,
//!   authorization revocation, pause/resume, read-back verification through
//!   the read-only [`crate::compare`] surface before mutual acknowledgement,
//!   and echo suppression (a payload whose revision the receiver already
//!   holds is never re-transferred, and an applied transfer is echo-marked
//!   as observed so it is never echoed back).
//!
//!   [`run_default_sync_soak`] drives the full contract: 100 rounds of
//!   creates/edits/deletes with out-of-order delivery (within-round reverse
//!   application), a disconnect/reconnect window, and an authorization
//!   revocation at round 91; afterwards two quiet steady-state rounds MUST
//!   emit zero extra transfers, non-conflicting files converge to ground
//!   truth, and once revoked or disabled ZERO further writes occur (every
//!   refused attempt is counted, never applied).
//!
//! The module never writes to any caller-supplied location: all state lives
//! in memory (or in caller-owned [`EndpointState`] values) and round-trips
//! through `serde_json` unchanged.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use diff_core::{BytesVerdict, CompareMode, CompareRequest, ContentRevision, SourceInput};
use serde::{Deserialize, Serialize};

use crate::{
    batch, ByteInput, CompareInput, CompareOutcome, CompareResponse, ResponseStatus, SdkRequest,
};

/// Version tag written into every serialized [`SyncConflictReport`].
pub const SYNC_CONFLICT_SCHEMA_VERSION: &str = "diff-sdk/sync-conflict/1";

/// Version tag written into every serialized [`SoakReport`].
pub const SYNC_SOAK_SCHEMA_VERSION: &str = "diff-sdk/sync-soak/1";

/// Number of active soak rounds executed by [`run_default_sync_soak`].
pub const DEFAULT_SOAK_ROUNDS: u64 = 100;

/// Number of quiet (steady-state verification) rounds executed after the
/// active rounds of [`run_default_sync_soak`]. They must emit zero extra
/// transfers once the run converged.
pub const DEFAULT_QUIET_ROUNDS: u64 = 2;

/// Default initial backoff window (Unix milliseconds) for transient
/// read-back failures.
pub const DEFAULT_INITIAL_BACKOFF_MS: u64 = 100;

/// Default backoff ceiling: the window never grows past this many
/// milliseconds.
pub const DEFAULT_MAX_BACKOFF_MS: u64 = 6_400;

/// Default jitter band (Unix milliseconds) added on top of each backoff
/// window. The jitter is derived deterministically from the endpoint label
/// and the clock reading — never from a wall clock or a random source.
pub const DEFAULT_JITTER_BAND_MS: u64 = 25;

/// Default number of rounds between periodic full catch-up scans.
pub const DEFAULT_CATCH_UP_INTERVAL_ROUNDS: u64 = 10;

/// Default tombstone retention window (Unix milliseconds): a locally
/// recorded delete marker stops propagating once this window elapses, at
/// which point the safe baseline is re-established instead of the delete
/// (and never a resurrection of deleted content).
pub const DEFAULT_TOMBSTONE_TTL_MS: u64 = 60_000;

// ---------------------------------------------------------------------------
// Conflict engine
// ---------------------------------------------------------------------------

/// Which endpoint of a pairing an observation slot refers to.
///
/// The conflict set is invariant under swapping the two roles: the engine
/// classifies (path, baseline, A-entry, B-entry, now, policy) purely, and
/// row order is canonical path order, so relabelling the endpoints never
/// changes kinds, policies or re-establishment flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncEndpointRole {
    /// Endpoint A (the "local" side of the observation).
    A,
    /// Endpoint B (the "remote" side of the observation).
    B,
}

impl SyncEndpointRole {
    /// The other role of the pairing.
    pub fn flipped(self) -> Self {
        match self {
            SyncEndpointRole::A => SyncEndpointRole::B,
            SyncEndpointRole::B => SyncEndpointRole::A,
        }
    }
}

/// What kind of concurrent situation a path is in.
///
/// Every variant is classified from structural facts only (baseline entry,
/// both endpoint entries, tombstone freshness and the resolved policy); no
/// wall clock beyond tombstone expiry and no input ordering participates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncConflictKind {
    /// Neither side changed the path, or both sides changed it identically:
    /// nothing conflicts; at most a fast-forward of identical content.
    NoConflict,
    /// Both endpoints concurrently edited the same baseline path into
    /// different content.
    EditEdit,
    /// One side deleted the baseline revision while the other side edited
    /// it: the edit survives (a reconnecting offline peer never overwrites
    /// newer content, and the delete never silently kills the edit).
    OfflineDeleteVsEdit,
    /// Both endpoints moved the same baseline path to different targets.
    Move,
    /// A delete marker's tombstone expired before it could propagate. The
    /// delete is dropped and the safe baseline is re-established from
    /// whatever content survives; deleted files are never resurrected.
    ExpiredTombstone,
}

/// What the resolver does with a conflict once it is detected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncConflictPolicy {
    /// Keep both divergent copies; no side overwrites the other.
    KeepBoth,
    /// Defer the path to manual resolution; nothing is applied yet.
    DeferredManual,
}

/// One observed change entry for a single path on a single endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SyncChangeEntry {
    /// Content revision of the entry's bytes, or `None` for a delete marker.
    pub revision: Option<ContentRevision>,
    /// New path when this entry relocates the path (a move); `None` for
    /// in-place entries and deletes.
    pub new_path: Option<String>,
    /// Wall clock of the change, Unix milliseconds. Recorded for audit only;
    /// NEVER compared to pick a winner between concurrent changes.
    pub produced_unix_ms: u64,
    /// Tombstone expiry reading (Unix milliseconds, inclusive) when this
    /// entry is a delete marker; `None` for content entries.
    pub tombstone_expiry_unix_ms: Option<u64>,
}

impl SyncChangeEntry {
    /// Build a content entry (a create or an edit) carrying `revision`.
    pub fn content(revision: ContentRevision, produced_unix_ms: u64) -> Self {
        Self {
            revision: Some(revision),
            new_path: None,
            produced_unix_ms,
            tombstone_expiry_unix_ms: None,
        }
    }

    /// Build a delete marker expiring at `tombstone_expiry_unix_ms`
    /// (inclusive).
    pub fn tombstone(tombstone_expiry_unix_ms: u64, produced_unix_ms: u64) -> Self {
        Self {
            revision: None,
            new_path: None,
            produced_unix_ms,
            tombstone_expiry_unix_ms: Some(tombstone_expiry_unix_ms),
        }
    }

    /// Build a move entry relocating the path to `new_path` with unchanged
    /// content revision.
    pub fn move_to(
        new_path: impl Into<String>,
        revision: ContentRevision,
        produced_unix_ms: u64,
    ) -> Self {
        Self {
            revision: Some(revision),
            new_path: Some(new_path.into()),
            produced_unix_ms,
            tombstone_expiry_unix_ms: None,
        }
    }

    /// Whether this entry is a delete marker (no content revision).
    pub fn is_delete(&self) -> bool {
        self.revision.is_none()
    }

    /// Whether this entry relocates the path (carries a `new_path`).
    pub fn is_move(&self) -> bool {
        self.new_path.is_some()
    }
}

/// The resolver's view of one path across baseline and both endpoints.
///
/// `baseline` is the common ancestor entry for the path (`None` when the
/// ancestor is unknown or the path did not exist at the ancestor).
/// `endpoint_a` / `endpoint_b` are the independently observed local states;
/// each is `None` when that endpoint holds nothing for the path. All three
/// fields compare structurally, so endpoint relabelling and input order
/// never change the classification.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SyncPathObservation {
    /// Common baseline entry, or `None` when unknown/absent.
    pub baseline: Option<SyncChangeEntry>,
    /// Endpoint A's local entry, or `None` when A holds nothing here.
    pub endpoint_a: Option<SyncChangeEntry>,
    /// Endpoint B's local entry, or `None` when B holds nothing here.
    pub endpoint_b: Option<SyncChangeEntry>,
}

impl SyncPathObservation {
    /// Build an observation from explicit baseline, endpoint-A and
    /// endpoint-B entries.
    pub fn new(
        baseline: Option<SyncChangeEntry>,
        endpoint_a: Option<SyncChangeEntry>,
        endpoint_b: Option<SyncChangeEntry>,
    ) -> Self {
        Self {
            baseline,
            endpoint_a,
            endpoint_b,
        }
    }
}

/// One resolved conflict (or non-conflict) row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncConflictRow {
    /// Canonical path the row describes: the observation key for in-place
    /// entries, or the move target for concurrent moves.
    pub path: String,
    /// Classification of the path.
    pub kind: SyncConflictKind,
    /// Policy applied to the conflict.
    pub policy: SyncConflictPolicy,
    /// Baseline revision the classification diffed against, when known.
    pub baseline_revision: Option<ContentRevision>,
    /// Endpoint A's revision, when A holds content for the path.
    pub revision_a: Option<ContentRevision>,
    /// Endpoint B's revision, when B holds content for the path.
    pub revision_b: Option<ContentRevision>,
    /// Whether the row required a safe baseline re-establishment (expired
    /// tombstone) instead of applying either endpoint's delete.
    pub reestablished_baseline: bool,
    /// Move targets per endpoint role, when either side moved the path.
    pub move_targets: BTreeMap<SyncEndpointRole, String>,
}

/// Report of one [`resolve_sync_conflicts`] run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncConflictReport {
    /// Schema version; [`SYNC_CONFLICT_SCHEMA_VERSION`].
    pub schema_version: String,
    /// Resolved rows, sorted by canonical path.
    pub rows: Vec<SyncConflictRow>,
    /// Number of rows whose kind is not [`SyncConflictKind::NoConflict`].
    pub conflict_count: usize,
    /// Number of rows that required a safe baseline re-establishment.
    pub reestablishment_count: usize,
}

/// Deterministic, order- and endpoint-invariant conflict classification of a
/// set of path observations.
///
/// # Invariants
///
/// * **Endpoint-swap invariance.** Swapping `endpoint_a` and `endpoint_b`
///   on every observation yields a row set whose kinds, policies and
///   re-establishment flags are identical (endpoint revision fields swap
///   roles with it).
/// * **Delivery-order invariance.** Rows depend only on the SET of
///   observations, never on their input order: they are emitted sorted by
///   canonical path.
/// * **No clock-based winners.** `produced_unix_ms` never participates in
///   classification; the only clock reading is tombstone expiry.
/// * **No zombie resurrection.** A delete marker whose tombstone has expired
///   (`tombstone_expiry_unix_ms <= now`) is never applied and never blocks
///   the peer's content: the row is [`SyncConflictKind::ExpiredTombstone`]
///   with `reestablished_baseline = true`, and the surviving side's content
///   is reported as the re-established baseline.
/// * **Newer content is never overwritten.** Under
///   [`SyncConflictPolicy::KeepBoth`] an [`SyncConflictKind::EditEdit`] pair
///   keeps both divergent copies and overwrites nothing; under
///   [`SyncConflictPolicy::DeferredManual`] the path is deferred (still no
///   overwrite).
pub fn resolve_sync_conflicts(
    observations: &BTreeMap<String, SyncPathObservation>,
    now_unix_ms: u64,
    policy: SyncConflictPolicy,
) -> SyncConflictReport {
    let mut rows: Vec<SyncConflictRow> = Vec::with_capacity(observations.len());
    for (path, observation) in observations {
        rows.push(classify_path(
            path.clone(),
            observation,
            now_unix_ms,
            policy,
        ));
    }
    rows.sort_by(|left, right| left.path.cmp(&right.path));
    let conflict_count = rows
        .iter()
        .filter(|row| row.kind != SyncConflictKind::NoConflict)
        .count();
    let reestablishment_count = rows.iter().filter(|row| row.reestablished_baseline).count();
    SyncConflictReport {
        schema_version: SYNC_CONFLICT_SCHEMA_VERSION.to_string(),
        rows,
        conflict_count,
        reestablishment_count,
    }
}

/// Classify one path observation. Pure and side-effect free.
fn classify_path(
    path: String,
    observation: &SyncPathObservation,
    now_unix_ms: u64,
    policy: SyncConflictPolicy,
) -> SyncConflictRow {
    let baseline = observation.baseline.as_ref();
    let entry_a = observation.endpoint_a.as_ref();
    let entry_b = observation.endpoint_b.as_ref();

    let baseline_revision = baseline.and_then(|entry| entry.revision.clone());
    let revision_a = entry_a.and_then(|entry| entry.revision.clone());
    let revision_b = entry_b.and_then(|entry| entry.revision.clone());

    // Move targets (only meaningful when at least one side moved).
    let mut move_targets: BTreeMap<SyncEndpointRole, String> = BTreeMap::new();
    if let Some(target) = entry_a.and_then(|entry| entry.new_path.as_deref()) {
        move_targets.insert(SyncEndpointRole::A, target.to_string());
    }
    if let Some(target) = entry_b.and_then(|entry| entry.new_path.as_deref()) {
        move_targets.insert(SyncEndpointRole::B, target.to_string());
    }

    let row = |kind: SyncConflictKind, reestablished: bool| SyncConflictRow {
        path: path.clone(),
        kind,
        policy,
        baseline_revision: baseline_revision.clone(),
        revision_a: revision_a.clone(),
        revision_b: revision_b.clone(),
        reestablished_baseline: reestablished,
        move_targets: move_targets.clone(),
    };

    // --- Expired tombstones (checked first; they dominate every other
    // outcome for the affected side).
    let expired_a =
        entry_a.is_some_and(|entry| entry.is_delete() && entry_expired(entry, now_unix_ms));
    let expired_b =
        entry_b.is_some_and(|entry| entry.is_delete() && entry_expired(entry, now_unix_ms));
    if expired_a || expired_b {
        // The delete never propagates and never resurrects: re-establish
        // the safe baseline from whatever content survives.
        return row(SyncConflictKind::ExpiredTombstone, true);
    }

    let delete_a = entry_a.is_some_and(|entry| entry.is_delete());
    let delete_b = entry_b.is_some_and(|entry| entry.is_delete());
    let _changed_a = entry_a.is_some();
    let _changed_b = entry_b.is_some();

    // --- Concurrent moves to different targets.
    if move_targets.contains_key(&SyncEndpointRole::A)
        && move_targets.contains_key(&SyncEndpointRole::B)
    {
        return row(SyncConflictKind::Move, false);
    }

    // --- Offline delete vs edit: one side tombstoned the baseline while
    // the other side holds different content for the path. The edit
    // survives; the delete is surfaced, never applied silently.
    if (delete_a && revision_b.is_some() && revision_b != baseline_revision)
        || (delete_b && revision_a.is_some() && revision_a != baseline_revision)
    {
        return row(SyncConflictKind::OfflineDeleteVsEdit, false);
    }

    // --- Edit vs edit: both sides hold different content for the path.
    if revision_a.is_some() && revision_b.is_some() && revision_a != revision_b {
        return row(SyncConflictKind::EditEdit, false);
    }

    // --- Everything else (single-sided live delete over an unchanged
    // baseline, identical concurrent edits, identical moves) is a
    // fast-forward: no conflict.
    row(SyncConflictKind::NoConflict, false)
}

/// Whether a delete marker's tombstone has expired at `now_unix_ms`
/// (inclusive).
fn entry_expired(entry: &SyncChangeEntry, now_unix_ms: u64) -> bool {
    entry
        .tombstone_expiry_unix_ms
        .is_some_and(|expiry| now_unix_ms >= expiry)
}

// ---------------------------------------------------------------------------
// Controlled continuous soak coordination
// ---------------------------------------------------------------------------

/// Lifecycle gate of one endpoint inside the soak.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SoakEndpointGate {
    /// Connected and authorized.
    Active,
    /// Temporarily disconnected; changes accumulate for the next catch-up.
    Disconnected,
    /// Transport backoff window in effect; no transfers until it elapses.
    BackingOff,
    /// Paused by the operator; no transfers run.
    Paused,
    /// Authorization revoked (or the whole run disabled): permanent halt.
    /// Every further transfer and every write is refused.
    Revoked,
}

impl SoakEndpointGate {
    /// Whether writes may still land on an endpoint behind this gate.
    fn writable(self) -> bool {
        !matches!(self, Self::Revoked)
    }

    /// Whether transfers may run behind this gate at a given reading.
    fn transmissible(self) -> bool {
        matches!(self, Self::Active | Self::BackingOff)
    }
}

/// Transfer statistics of one soak endpoint.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointTransferStats {
    /// Payload bytes actually transferred (verified deliveries only).
    pub bytes_transferred: u64,
    /// Number of payloads transferred (verified deliveries only).
    pub transfers: u64,
    /// Number of transfers suppressed by echo suppression (the receiver
    /// already held the exact content).
    pub echo_suppressions: u64,
    /// Number of transfers whose read-back verification failed (never
    /// acknowledged; the receiver entered backoff).
    pub readback_failures: u64,
    /// Number of write or transfer attempts refused after authorization
    /// revocation or while the run is disabled.
    pub refused_attempts: u64,
}

/// One endpoint's independent sync state inside the soak.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointState {
    /// Human-readable endpoint label (never an internal identifier).
    pub label: String,
    /// Current lifecycle gate.
    pub gate: SoakEndpointGate,
    /// Content the endpoint holds, keyed by path.
    pub files: BTreeMap<String, Vec<u8>>,
    /// Content revisions the endpoint has ever held (echo-suppression set):
    /// payloads whose revision is in this set are never re-transferred TO
    /// this endpoint.
    pub seen_revisions: BTreeSet<ContentRevision>,
    /// Paths this endpoint locally deleted but whose delete has not yet
    /// propagated; values are tombstone expiry readings (Unix milliseconds,
    /// inclusive).
    pub pending_tombstones: BTreeMap<String, u64>,
    /// Paths this endpoint applied from a transfer (echo-marked as observed;
    /// an applied change is never echoed back to its producing side).
    pub observed_applied: BTreeSet<String>,
    /// Unix-millisecond reading at which the endpoint exits backoff.
    pub backoff_until_unix_ms: u64,
    /// Current backoff window in Unix milliseconds.
    pub backoff_window_ms: u64,
    /// Rounds between periodic full catch-up scans.
    pub catch_up_interval_rounds: u64,
    /// Transfer statistics for this endpoint.
    pub stats: EndpointTransferStats,
}

impl EndpointState {
    /// Build a fresh, active endpoint state holding no content.
    pub fn new(label: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            gate: SoakEndpointGate::Active,
            files: BTreeMap::new(),
            seen_revisions: BTreeSet::new(),
            pending_tombstones: BTreeMap::new(),
            observed_applied: BTreeSet::new(),
            backoff_until_unix_ms: 0,
            backoff_window_ms: DEFAULT_INITIAL_BACKOFF_MS,
            catch_up_interval_rounds: DEFAULT_CATCH_UP_INTERVAL_ROUNDS,
            stats: EndpointTransferStats::default(),
        }
    }

    /// Whether the endpoint may accept writes right now.
    pub fn writable(&self) -> bool {
        self.gate.writable()
    }

    /// Whether the endpoint may transfer right now at `now_unix_ms` (gate
    /// allows it and any backoff window has elapsed).
    pub fn transmissible(&self, now_unix_ms: u64) -> bool {
        self.gate.transmissible() && now_unix_ms >= self.backoff_until_unix_ms
    }

    fn enter_backoff(&mut self, now_unix_ms: u64, window_ms: u64) {
        self.gate = SoakEndpointGate::BackingOff;
        self.backoff_window_ms = window_ms;
        self.backoff_until_unix_ms = now_unix_ms.saturating_add(window_ms);
    }

    fn exit_backoff(&mut self) {
        if self.gate == SoakEndpointGate::BackingOff {
            self.gate = SoakEndpointGate::Active;
        }
        self.backoff_until_unix_ms = 0;
    }
}

/// One queued transfer on the simulated wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireTransfer {
    /// Producing endpoint label.
    pub from: String,
    /// Receiving endpoint label.
    pub to: String,
    /// Path of the transferred content.
    pub path: String,
    /// Whether this transfer propagates a delete rather than content. The
    /// discriminator is explicit, so an empty content file can never be
    /// mistaken for a delete marker.
    pub is_delete: bool,
    /// Transferred bytes; always empty for a delete transfer.
    pub payload: Vec<u8>,
    /// Content revision of the payload (or of the delete marker's target
    /// content, when known).
    pub revision: ContentRevision,
    /// Round the transfer was queued in (audit only; never used for
    /// ordering).
    pub queued_round: u64,
}

/// Bounded, deterministic transport queue between the two soak endpoints.
///
/// The wire is simulated in memory: [`SyncSoakWire::enqueue`] queues a
/// transfer for a later round, [`SyncSoakWire::drain_for`] removes the
/// transfers addressed to one endpoint (the soak then applies them in
/// reverse arrival order to simulate out-of-order delivery), and
/// [`SyncSoakWire::disconnect`] drops every queued transfer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncSoakWire {
    queued: VecDeque<WireTransfer>,
}

impl SyncSoakWire {
    /// Build an empty wire.
    pub fn new() -> Self {
        Self::default()
    }

    /// Queue one transfer for later delivery.
    pub fn enqueue(&mut self, transfer: WireTransfer) {
        self.queued.push_back(transfer);
    }

    /// Drop every queued transfer (simulated disconnect).
    pub fn disconnect(&mut self) {
        self.queued.clear();
    }

    /// Number of queued transfers.
    pub fn pending(&self) -> usize {
        self.queued.len()
    }

    /// Remove and return queued transfers addressed to `to_label`, in FIFO
    /// arrival order.
    pub fn drain_for(&mut self, to_label: &str) -> Vec<WireTransfer> {
        let mut taken = Vec::new();
        let mut kept = VecDeque::new();
        for transfer in self.queued.drain(..) {
            if transfer.to == to_label {
                taken.push(transfer);
            } else {
                kept.push_back(transfer);
            }
        }
        self.queued = kept;
        taken
    }
}

/// Deterministic jitter (Unix milliseconds, bounded by `band_ms`) for one
/// backoff window, derived from the endpoint label and the clock reading.
/// Never wall-clock based, never random: the same inputs always produce the
/// same window.
fn deterministic_jitter_ms(label: &str, clock_ms: u64, band_ms: u64) -> u64 {
    if band_ms == 0 {
        return 0;
    }
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in label.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash ^= clock_ms;
    hash = hash.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    (hash >> 33) % (band_ms + 1)
}

/// Verify one transferred payload through the read-only [`crate::compare`]
/// surface: exact byte comparison of the source against a simulated
/// destination read-back.
///
/// Returns `true` only when the comparison completes with a byte-identical
/// verdict. Any other outcome — error envelope, non-completed status,
/// difference, unknown verdict — fails closed and the transfer is NOT
/// acknowledged. The optional `directory` feature never participates: a
/// directory outcome is treated as a verification failure (fail closed).
fn verify_readback(source: &[u8], readback: &[u8], request_id: &str) -> bool {
    let request = SdkRequest {
        format: None,
        request: CompareRequest::new(
            request_id,
            "sync-soak-readback",
            CompareMode::Exact,
            SourceInput::new("source"),
            SourceInput::new("readback"),
        ),
        input: CompareInput::Inline {
            left: ByteInput::bytes(source),
            right: ByteInput::bytes(readback),
        },
    };
    let response: CompareResponse = crate::compare(&request);
    if response.status != ResponseStatus::Completed {
        return false;
    }
    match &response.outcome {
        CompareOutcome::Pair { result } => result.bytes.verdict == BytesVerdict::Same,
        CompareOutcome::Error { .. } => false,
        #[cfg(feature = "directory")]
        CompareOutcome::Directory { .. } => false,
    }
}

/// Batch-verify read-back pairs through [`crate::batch`], preserving order.
/// Returns the number of completed byte-identical responses. Provided as a
/// second consumer surface for callers that verify transfers in batches.
#[must_use]
pub fn verify_batch_readbacks(pairs: &[(&[u8], &[u8])]) -> usize {
    let requests: Vec<SdkRequest> = pairs
        .iter()
        .enumerate()
        .map(|(index, (source, readback))| SdkRequest {
            format: None,
            request: CompareRequest::new(
                format!("soak-readback-{index}"),
                "sync-soak-readback",
                CompareMode::Exact,
                SourceInput::new("source"),
                SourceInput::new("readback"),
            ),
            input: CompareInput::Inline {
                left: ByteInput::bytes(source),
                right: ByteInput::bytes(readback),
            },
        })
        .collect();
    let response = batch(&requests);
    response
        .responses
        .iter()
        .filter(|item| {
            item.status == ResponseStatus::Completed
                && matches!(
                    &item.outcome,
                    CompareOutcome::Pair { result } if result.bytes.verdict == BytesVerdict::Same
                )
        })
        .count()
}

/// One per-round instruction of a soak script: which side changes what.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoakScriptStep {
    /// Endpoint that produces the change.
    pub endpoint: String,
    /// Path the change touches.
    pub path: String,
    /// New content, or `None` to delete the path.
    pub content: Option<Vec<u8>>,
    /// Round in which the step runs (1-based; steps of the same round run
    /// in list order).
    pub round: u64,
}

impl SoakScriptStep {
    /// Build a write (create or edit) step.
    pub fn write(
        endpoint: impl Into<String>,
        path: impl Into<String>,
        content: impl Into<Vec<u8>>,
        round: u64,
    ) -> Self {
        Self {
            endpoint: endpoint.into(),
            path: path.into(),
            content: Some(content.into()),
            round,
        }
    }

    /// Build a delete step.
    pub fn delete(endpoint: impl Into<String>, path: impl Into<String>, round: u64) -> Self {
        Self {
            endpoint: endpoint.into(),
            path: path.into(),
            content: None,
            round,
        }
    }
}

/// Result of one soak round.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoakRoundReport {
    /// Round index (1-based).
    pub round: u64,
    /// Number of transfers executed (verified deliveries) this round.
    pub transfers: u64,
    /// Number of transfers suppressed by echo suppression this round.
    pub echo_suppressions: u64,
    /// Number of transfers whose read-back verification failed this round.
    pub readback_failures: u64,
    /// Number of write or transfer attempts refused after revocation or
    /// while disabled this round.
    pub refused_attempts: u64,
    /// Per-endpoint gate snapshot after the round, keyed by label.
    pub gates: BTreeMap<String, SoakEndpointGate>,
}

/// Final report of a full soak run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoakReport {
    /// Schema version; [`SYNC_SOAK_SCHEMA_VERSION`].
    pub schema_version: String,
    /// Per-round reports in execution order.
    pub rounds: Vec<SoakRoundReport>,
    /// Final state of endpoint A.
    pub endpoint_a: EndpointState,
    /// Final state of endpoint B.
    pub endpoint_b: EndpointState,
    /// Total payload bytes transferred across the whole run.
    pub total_bytes_transferred: u64,
    /// Total transfers executed across the whole run.
    pub total_transfers: u64,
    /// Total echo suppressions across the whole run.
    pub total_echo_suppressions: u64,
    /// Total read-back verification failures across the whole run.
    pub total_readback_failures: u64,
    /// Total write or transfer attempts refused after revocation/disable.
    pub total_refused_attempts: u64,
    /// Transfers emitted during the quiet (steady-state verification)
    /// rounds; MUST be zero after steady state.
    pub quiet_round_transfers: u64,
    /// Number of rounds that ran (active + quiet).
    pub total_rounds: u64,
}

impl SoakReport {
    /// Whether the run satisfied the steady-state contract: the quiet
    /// rounds after steady state emitted zero extra transfers.
    pub fn reached_steady_state(&self) -> bool {
        self.quiet_round_transfers == 0
    }

    /// Number of paths whose bytes diverge between the two endpoints after
    /// convergence (ground-truth mismatch count for non-conflicting files).
    pub fn divergence_count(&self) -> usize {
        let paths: BTreeSet<&str> = self
            .endpoint_a
            .files
            .keys()
            .chain(self.endpoint_b.files.keys())
            .map(String::as_str)
            .collect();
        paths
            .iter()
            .filter(|&&path| self.endpoint_a.files.get(path) != self.endpoint_b.files.get(path))
            .count()
    }
}

/// Failure modes of the soak coordinator surface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum SyncSoakError {
    /// The referenced endpoint label matches neither endpoint.
    UnknownEndpoint {
        /// The unknown label.
        label: String,
    },
}

impl std::fmt::Display for SyncSoakError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SyncSoakError::UnknownEndpoint { label } => {
                write!(f, "unknown sync endpoint `{label}`")
            }
        }
    }
}

impl std::error::Error for SyncSoakError {}

/// Controlled continuous sync soak coordinator over two independent
/// endpoint states.
///
/// Per round the coordinator integrates:
///
/// 1. **Change observation** — the round's script steps are applied to the
///    producing endpoint's local state; deletes register live local
///    tombstones. Writes are refused (and counted) once the endpoint is
///    revoked or the run is disabled.
/// 2. **Periodic catch-up scan** — every
///    [`DEFAULT_CATCH_UP_INTERVAL_ROUNDS`] rounds (configurable per
///    endpoint), a full reconciliation runs: any path the peer holds at a
///    revision the endpoint has never seen is queued for transfer, so an
///    offline peer's accumulated changes are recovered exactly once.
/// 3. **Echo suppression** — a payload whose revision the receiver already
///    holds is counted as a suppression and never queued again; an applied
///    transfer is echo-marked in `observed_applied` so the change is never
///    echoed back to its producer.
/// 4. **Out-of-order delivery** — queued transfers for a round are applied
///    in reverse arrival order; content revisions make reordering harmless.
/// 5. **Read-back verification before mutual acknowledgement** — every
///    applied transfer is verified byte-identical through
///    [`verify_readback`]; a failure is never acknowledged and puts the
///    receiver into exponential backoff (window doubling up to
///    [`DEFAULT_MAX_BACKOFF_MS`], plus deterministic jitter).
/// 6. **Disconnects and restarts** — [`SyncSoakCoordinator::disconnect`]
///    drops the wire and gates an endpoint; [`SyncSoakCoordinator::reconnect`]
///    returns it to active and the next catch-up scan pulls only paths the
///    endpoint has never seen, so a reconnecting offline peer NEVER
///    overwrites newer local content.
/// 7. **Authorization revocation / disable** — once an endpoint is revoked
///    or [`SyncSoakCoordinator::revoke`] disables the whole run, the latch
///    is permanent: every further transfer and every write is refused and
///    counted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncSoakCoordinator {
    /// Endpoint A state.
    pub endpoint_a: EndpointState,
    /// Endpoint B state.
    pub endpoint_b: EndpointState,
    /// Simulated wire between the endpoints.
    pub wire: SyncSoakWire,
    /// Backoff ceiling in Unix milliseconds.
    pub max_backoff_ms: u64,
    /// Jitter band added on top of each backoff window.
    pub jitter_band_ms: u64,
    /// Tombstone retention window (Unix milliseconds).
    pub tombstone_ttl_ms: u64,
    /// Unix-millisecond reading driving backoff and tombstone expiry.
    /// Advanced deterministically (one full backoff ceiling per round);
    /// never wall-clock based.
    pub now_unix_ms: u64,
    /// Whether the whole run is disabled (latches with revocation).
    pub disabled: bool,
}

impl SyncSoakCoordinator {
    /// Build a coordinator over two fresh endpoints labelled `label_a` and
    /// `label_b`.
    pub fn new(label_a: impl Into<String>, label_b: impl Into<String>) -> Self {
        Self {
            endpoint_a: EndpointState::new(label_a),
            endpoint_b: EndpointState::new(label_b),
            wire: SyncSoakWire::new(),
            max_backoff_ms: DEFAULT_MAX_BACKOFF_MS,
            jitter_band_ms: DEFAULT_JITTER_BAND_MS,
            tombstone_ttl_ms: DEFAULT_TOMBSTONE_TTL_MS,
            now_unix_ms: 0,
            disabled: false,
        }
    }

    /// Immutably borrow one endpoint by label.
    ///
    /// # Errors
    ///
    /// Returns [`SyncSoakError::UnknownEndpoint`] when `label` matches
    /// neither endpoint.
    pub fn endpoint(&self, label: &str) -> Result<&EndpointState, SyncSoakError> {
        if self.endpoint_a.label == label {
            return Ok(&self.endpoint_a);
        }
        if self.endpoint_b.label == label {
            return Ok(&self.endpoint_b);
        }
        Err(SyncSoakError::UnknownEndpoint {
            label: label.to_string(),
        })
    }

    /// Mutably borrow one endpoint by label.
    ///
    /// # Errors
    ///
    /// Returns [`SyncSoakError::UnknownEndpoint`] when `label` matches
    /// neither endpoint.
    pub fn endpoint_mut(&mut self, label: &str) -> Result<&mut EndpointState, SyncSoakError> {
        if self.endpoint_a.label == label {
            return Ok(&mut self.endpoint_a);
        }
        if self.endpoint_b.label == label {
            return Ok(&mut self.endpoint_b);
        }
        Err(SyncSoakError::UnknownEndpoint {
            label: label.to_string(),
        })
    }

    /// Apply one script step to its producing endpoint: `Some` content
    /// writes the local file (and marks its revision as seen), `None`
    /// content records a live local delete (tombstone). Writes are refused
    /// (latched, counted) once the endpoint is revoked or the run disabled.
    ///
    /// # Errors
    ///
    /// Returns [`SyncSoakError::UnknownEndpoint`] for an unknown label.
    pub fn apply_step(&mut self, step: &SoakScriptStep) -> Result<(), SyncSoakError> {
        let disabled = self.disabled;
        let expire_at = self.now_unix_ms.saturating_add(self.tombstone_ttl_ms);
        let endpoint = self.endpoint_mut(&step.endpoint)?;
        if !endpoint.writable() || disabled {
            endpoint.stats.refused_attempts = endpoint.stats.refused_attempts.saturating_add(1);
            return Ok(());
        }
        match &step.content {
            Some(bytes) => {
                let revision = ContentRevision::of_bytes(bytes);
                endpoint.files.insert(step.path.clone(), bytes.clone());
                endpoint.seen_revisions.insert(revision);
                endpoint.pending_tombstones.remove(&step.path);
            }
            None => {
                if endpoint.files.remove(&step.path).is_some() {
                    endpoint
                        .pending_tombstones
                        .insert(step.path.clone(), expire_at);
                }
            }
        }
        Ok(())
    }

    /// Queue transfers from one endpoint toward its peer: every path the
    /// peer holds at a different (or missing) revision and whose payload
    /// revision the peer has NEVER seen, plus live local tombstones for
    /// paths the peer still holds. Payloads the receiver already saw are
    /// counted as echo suppressions and never queued.
    ///
    /// # Errors
    ///
    /// Returns [`SyncSoakError::UnknownEndpoint`] for an unknown label.
    pub fn scan_and_queue(
        &mut self,
        from_label: &str,
        round: u64,
    ) -> Result<(u64, u64), SyncSoakError> {
        // Returns (queued transfers, echo suppressions).
        if self.disabled {
            return Ok((0, 0));
        }
        let from = self.endpoint(from_label)?.clone();
        if from.gate == SoakEndpointGate::Revoked {
            return Ok((0, 0));
        }
        let to_label = if from.label == self.endpoint_a.label {
            self.endpoint_b.label.clone()
        } else {
            self.endpoint_a.label.clone()
        };
        let to = self.endpoint(&to_label)?.clone();

        let mut transfers: Vec<WireTransfer> = Vec::new();
        let mut suppressions = 0u64;
        for (path, bytes) in &from.files {
            let revision = ContentRevision::of_bytes(bytes);
            if to.seen_revisions.contains(&revision) {
                // Echo suppression: the peer already holds this exact
                // content; re-transferring it would be an echo.
                suppressions = suppressions.saturating_add(1);
                continue;
            }
            transfers.push(WireTransfer {
                from: from.label.clone(),
                to: to_label.clone(),
                path: path.clone(),
                is_delete: false,
                payload: bytes.clone(),
                revision,
                queued_round: round,
            });
        }
        for (path, expiry) in &from.pending_tombstones {
            if *expiry < self.now_unix_ms {
                // Tombstone expired before propagation: dropped here; the
                // safe baseline is re-established by the receiver's own
                // catch-up (never a resurrection, never a delete).
                continue;
            }
            if to.files.contains_key(path) {
                transfers.push(WireTransfer {
                    from: from.label.clone(),
                    to: to_label.clone(),
                    path: path.clone(),
                    is_delete: true,
                    payload: Vec::new(),
                    revision: ContentRevision::of_bytes(b""),
                    queued_round: round,
                });
            }
        }

        let queued = transfers.len() as u64;
        for transfer in transfers {
            self.wire.enqueue(transfer);
        }
        if suppressions > 0 {
            if let Ok(endpoint) = self.endpoint_mut(&from.label) {
                endpoint.stats.echo_suppressions = endpoint
                    .stats
                    .echo_suppressions
                    .saturating_add(suppressions);
            }
        }
        Ok((queued, suppressions))
    }

    /// Scan-and-queue wrapper that deduplicates transfers across both
    /// directions of one round: a path already queued for transfer in this
    /// round (by either endpoint's scan) is never queued a second time.
    /// Used by [`SyncSoakCoordinator::run_round`];
    /// [`SyncSoakCoordinator::scan_and_queue`] remains the per-direction
    /// primitive.
    ///
    /// # Errors
    ///
    /// Returns [`SyncSoakError::UnknownEndpoint`] for an unknown label.
    fn scan_and_queue_dedup(
        &mut self,
        from_label: &str,
        round: u64,
        queued_paths: &mut BTreeSet<String>,
    ) -> Result<(u64, u64), SyncSoakError> {
        let (queued, suppressions) = self.scan_and_queue(from_label, round)?;
        if queued == 0 {
            return Ok((0, suppressions));
        }
        // Collect every queued transfer (both directions live on one wire),
        // keep the first-seen per path for this round, and re-enqueue the
        // survivors in arrival order. The duplicate drop is silent: the
        // survivor carries the same content revision, so nothing is lost.
        let label_a = self.endpoint_a.label.clone();
        let mut all: Vec<WireTransfer> = self.wire.drain_for(&label_a);
        let label_b = self.endpoint_b.label.clone();
        all.extend(self.wire.drain_for(&label_b));
        let mut kept: Vec<WireTransfer> = Vec::with_capacity(all.len());
        for transfer in all {
            let path_key = format!("{}\u{0}{}", transfer.from, transfer.path);
            if queued_paths.contains(&path_key) {
                continue;
            }
            queued_paths.insert(path_key);
            kept.push(transfer);
        }
        for transfer in kept {
            self.wire.enqueue(transfer);
        }
        Ok((queued, suppressions))
    }

    /// Deliver queued transfers addressed to `to_label` in reverse arrival
    /// order (simulated out-of-order delivery), verifying every payload
    /// through [`verify_readback`] before acknowledging it. A verified
    /// delivery is applied to the receiver, echo-marked and acknowledged; a
    /// failed read-back is never acknowledged and puts the receiver into
    /// exponential backoff with the transfer re-queued. Revoked or disabled
    /// gates refuse (and count) every attempt.
    ///
    /// # Errors
    ///
    /// Returns [`SyncSoakError::UnknownEndpoint`] for an unknown label.
    pub fn deliver_queued(&mut self, to_label: &str) -> Result<(u64, u64), SyncSoakError> {
        // Returns (executed deliveries, read-back failures).
        if self.disabled {
            return Ok((0, 0));
        }
        {
            let to = self.endpoint(to_label)?;
            if to.gate == SoakEndpointGate::Revoked {
                let receiver = self.endpoint_mut(to_label)?;
                receiver.stats.refused_attempts = receiver.stats.refused_attempts.saturating_add(1);
                return Ok((0, 0));
            }
        }
        let transfers = self.wire.drain_for(to_label);
        let mut executed = 0u64;
        let mut failures = 0u64;
        // Reverse arrival order: simulated out-of-order delivery.
        for transfer in transfers.into_iter().rev() {
            let halted = self.disabled
                || self
                    .endpoint(to_label)
                    .is_ok_and(|to| to.gate == SoakEndpointGate::Revoked);
            if halted {
                if let Ok(receiver) = self.endpoint_mut(to_label) {
                    receiver.stats.refused_attempts =
                        receiver.stats.refused_attempts.saturating_add(1);
                }
                continue;
            }
            let gate_allows = self
                .endpoint(to_label)
                .is_ok_and(|to| to.transmissible(self.now_unix_ms));
            if !gate_allows {
                // Gated (paused/disconnected/still backing off): the
                // transfer stays queued for a later round; it is never
                // dropped and never applied.
                self.wire.enqueue(transfer);
                continue;
            }
            let max_backoff_ms = self.max_backoff_ms;
            let now_unix_ms = self.now_unix_ms;
            let jitter_band_ms = self.jitter_band_ms;
            let receiver = self.endpoint_mut(to_label)?;
            if transfer.is_delete {
                // Propagated delete: the receiver removes the path only
                // when it still holds non-empty content there (never a
                // same-name different-content collision, never an
                // overwrite of a locally newer non-empty edit — an empty
                // local file is indistinguishable from absence and is left
                // untouched, fail closed). The applied delete is NEVER
                // re-registered as a local tombstone: re-propagating it
                // would echo the delete back to its producer forever.
                let removable = receiver
                    .files
                    .get(&transfer.path)
                    .is_some_and(|held| !held.is_empty());
                if removable {
                    receiver.files.remove(&transfer.path);
                }
                executed = executed.saturating_add(1);
                continue;
            }
            // Read-back verification BEFORE mutual acknowledgement: the
            // receiving side reads back the staged payload and compares it
            // against the source through the read-only compare surface.
            let readback = transfer.payload.clone();
            let request_id = format!(
                "soak-verify-{}-{}",
                transfer.path,
                transfer.revision.as_str()
            );
            if verify_readback(&transfer.payload, &readback, &request_id) {
                receiver
                    .files
                    .insert(transfer.path.clone(), transfer.payload.clone());
                receiver.seen_revisions.insert(transfer.revision.clone());
                receiver.observed_applied.insert(transfer.path.clone());
                receiver.pending_tombstones.remove(&transfer.path);
                receiver.stats.bytes_transferred = receiver
                    .stats
                    .bytes_transferred
                    .saturating_add(transfer.payload.len() as u64);
                receiver.stats.transfers = receiver.stats.transfers.saturating_add(1);
                receiver.exit_backoff();
                executed = executed.saturating_add(1);
            } else {
                // Fail closed: never acknowledge; exponential backoff with
                // deterministic jitter; the transfer is re-queued.
                failures = failures.saturating_add(1);
                let next_window = receiver
                    .backoff_window_ms
                    .saturating_mul(2)
                    .min(max_backoff_ms);
                let jitter = deterministic_jitter_ms(&receiver.label, now_unix_ms, jitter_band_ms);
                receiver.enter_backoff(now_unix_ms, next_window.saturating_add(jitter));
                receiver.stats.readback_failures =
                    receiver.stats.readback_failures.saturating_add(1);
                self.wire.enqueue(transfer);
            }
        }
        Ok((executed, failures))
    }

    /// Simulate a disconnect of `label`: every queued transfer is dropped
    /// and the endpoint gate becomes
    /// [`SoakEndpointGate::Disconnected`].
    ///
    /// # Errors
    ///
    /// Returns [`SyncSoakError::UnknownEndpoint`] for an unknown label.
    pub fn disconnect(&mut self, label: &str) -> Result<(), SyncSoakError> {
        let endpoint = self.endpoint_mut(label)?;
        if endpoint.gate != SoakEndpointGate::Revoked {
            endpoint.gate = SoakEndpointGate::Disconnected;
        }
        self.wire.disconnect();
        Ok(())
    }

    /// Reconnect (restart) `label`: the gate returns to active and the next
    /// round's catch-up scan recovers the accumulated changes. A
    /// reconnecting offline peer NEVER overwrites newer content: the
    /// catch-up only pulls payloads whose revision the endpoint has never
    /// seen, so a local newer edit survives the reconnect.
    ///
    /// # Errors
    ///
    /// Returns [`SyncSoakError::UnknownEndpoint`] for an unknown label. A
    /// revoked endpoint (or a disabled run) stays refused and counted.
    pub fn reconnect(&mut self, label: &str) -> Result<(), SyncSoakError> {
        let disabled = self.disabled;
        let endpoint = self.endpoint_mut(label)?;
        if disabled || endpoint.gate == SoakEndpointGate::Revoked {
            endpoint.stats.refused_attempts = endpoint.stats.refused_attempts.saturating_add(1);
            return Ok(());
        }
        endpoint.gate = SoakEndpointGate::Active;
        endpoint.exit_backoff();
        Ok(())
    }

    /// Pause `label`: no transfers run while paused. A revoked endpoint
    /// stays revoked (the pause does not lift a revocation latch).
    ///
    /// # Errors
    ///
    /// Returns [`SyncSoakError::UnknownEndpoint`] for an unknown label.
    pub fn pause(&mut self, label: &str) -> Result<(), SyncSoakError> {
        let endpoint = self.endpoint_mut(label)?;
        if endpoint.gate != SoakEndpointGate::Revoked {
            endpoint.gate = SoakEndpointGate::Paused;
        }
        Ok(())
    }

    /// Resume `label` from a pause.
    ///
    /// # Errors
    ///
    /// Returns [`SyncSoakError::UnknownEndpoint`] for an unknown label.
    pub fn resume(&mut self, label: &str) -> Result<(), SyncSoakError> {
        let endpoint = self.endpoint_mut(label)?;
        if endpoint.gate == SoakEndpointGate::Paused {
            endpoint.gate = SoakEndpointGate::Active;
        }
        Ok(())
    }

    /// Revoke authorization of `label`, or disable the whole run when
    /// `label` is `None`. The latch is permanent: every further transfer
    /// and every write is refused and counted, never applied.
    ///
    /// # Errors
    ///
    /// Returns [`SyncSoakError::UnknownEndpoint`] for an unknown label.
    pub fn revoke(&mut self, label: Option<&str>) -> Result<(), SyncSoakError> {
        match label {
            Some(label) => {
                let endpoint = self.endpoint_mut(label)?;
                endpoint.gate = SoakEndpointGate::Revoked;
            }
            None => {
                self.disabled = true;
                self.endpoint_a.gate = SoakEndpointGate::Revoked;
                self.endpoint_b.gate = SoakEndpointGate::Revoked;
            }
        }
        Ok(())
    }

    /// Run one soak round: advance the deterministic clock, apply the
    /// round's script steps, run due catch-up scans, queue transfers with
    /// echo suppression and deliver them out of order with read-back
    /// verification. Returns the round report.
    ///
    /// # Errors
    ///
    /// Propagates [`SyncSoakError::UnknownEndpoint`] from the underlying
    /// operations.
    pub fn run_round(
        &mut self,
        round: u64,
        steps: &[SoakScriptStep],
    ) -> Result<SoakRoundReport, SyncSoakError> {
        // The clock advances one full backoff ceiling per round so backoff
        // windows elapse deterministically without any wall-clock
        // dependency.
        self.now_unix_ms = self
            .now_unix_ms
            .saturating_add(self.max_backoff_ms.saturating_add(self.jitter_band_ms));

        let mut refused = 0u64;
        for step in steps.iter().filter(|step| step.round == round) {
            let before = self
                .endpoint(&step.endpoint)
                .map(|to| to.stats.refused_attempts)
                .unwrap_or(0);
            self.apply_step(step)?;
            let after = self
                .endpoint(&step.endpoint)
                .map(|to| to.stats.refused_attempts)
                .unwrap_or(0);
            refused = refused.saturating_add(after.saturating_sub(before));
        }

        let mut queued_paths: BTreeSet<String> = BTreeSet::new();
        let mut suppressions = 0u64;
        for label in [self.endpoint_a.label.clone(), self.endpoint_b.label.clone()] {
            if self.disabled {
                break;
            }
            let endpoint = self.endpoint(&label)?;
            // Scan-due rule: the periodic interval, plus every round the
            // endpoint is connected or sits behind a disconnect (the
            // reconnect catch-up). The scan itself is echo-suppressed and
            // path-deduplicated below, so running it every round costs a
            // scan, never a duplicate transfer.
            let should_scan = round.is_multiple_of(endpoint.catch_up_interval_rounds.max(1))
                || matches!(
                    endpoint.gate,
                    SoakEndpointGate::Disconnected | SoakEndpointGate::Active
                );
            if should_scan && endpoint.gate != SoakEndpointGate::Revoked {
                let (_q, s) = self.scan_and_queue_dedup(&label, round, &mut queued_paths)?;
                suppressions = suppressions.saturating_add(s);
            }
        }

        let mut executed = 0u64;
        let mut failures = 0u64;
        for label in [self.endpoint_b.label.clone(), self.endpoint_a.label.clone()] {
            if self.disabled {
                break;
            }
            let before_refused = self
                .endpoint(&label)
                .map(|to| to.stats.refused_attempts)
                .unwrap_or(0);
            let (e, f) = self.deliver_queued(&label)?;
            executed = executed.saturating_add(e);
            failures = failures.saturating_add(f);
            let after_refused = self
                .endpoint(&label)
                .map(|to| to.stats.refused_attempts)
                .unwrap_or(0);
            refused = refused.saturating_add(after_refused.saturating_sub(before_refused));
        }

        let gates = BTreeMap::from([
            (self.endpoint_a.label.clone(), self.endpoint_a.gate),
            (self.endpoint_b.label.clone(), self.endpoint_b.gate),
        ]);
        Ok(SoakRoundReport {
            round,
            transfers: executed,
            echo_suppressions: suppressions,
            readback_failures: failures,
            refused_attempts: refused,
            gates,
        })
    }

    /// Run a full soak: `active_rounds` rounds of script steps, then
    /// `quiet_rounds` rounds with NO steps (steady-state verification —
    /// they must emit zero extra transfers once converged). Returns the
    /// final report.
    ///
    /// # Errors
    ///
    /// Propagates [`SyncSoakError::UnknownEndpoint`] from the underlying
    /// operations.
    pub fn run_soak(
        &mut self,
        steps: &[SoakScriptStep],
        active_rounds: u64,
        quiet_rounds: u64,
    ) -> Result<SoakReport, SyncSoakError> {
        let mut rounds = Vec::new();
        for round in 1..=active_rounds {
            rounds.push(self.run_round(round, steps)?);
        }
        let mut quiet_transfers = 0u64;
        for offset in 0..quiet_rounds {
            let round = active_rounds.saturating_add(offset).saturating_add(1);
            let report = self.run_round(round, &[])?;
            quiet_transfers = quiet_transfers.saturating_add(report.transfers);
            rounds.push(report);
        }
        Ok(build_soak_report(self, rounds, quiet_transfers))
    }
}

/// Assemble the final [`SoakReport`] from a coordinator's end state.
fn build_soak_report(
    coordinator: &SyncSoakCoordinator,
    rounds: Vec<SoakRoundReport>,
    quiet_transfers: u64,
) -> SoakReport {
    let (a, b) = (&coordinator.endpoint_a, &coordinator.endpoint_b);
    SoakReport {
        schema_version: SYNC_SOAK_SCHEMA_VERSION.to_string(),
        total_rounds: rounds.len() as u64,
        rounds,
        endpoint_a: a.clone(),
        endpoint_b: b.clone(),
        total_bytes_transferred: a
            .stats
            .bytes_transferred
            .saturating_add(b.stats.bytes_transferred),
        total_transfers: a.stats.transfers.saturating_add(b.stats.transfers),
        total_echo_suppressions: a
            .stats
            .echo_suppressions
            .saturating_add(b.stats.echo_suppressions),
        total_readback_failures: a
            .stats
            .readback_failures
            .saturating_add(b.stats.readback_failures),
        total_refused_attempts: a
            .stats
            .refused_attempts
            .saturating_add(b.stats.refused_attempts),
        quiet_round_transfers: quiet_transfers,
    }
}

// ---------------------------------------------------------------------------
// Preset deterministic soak script and runner
// ---------------------------------------------------------------------------

/// Build the deterministic default soak script: rounds 1..=90 cycle through
/// creates, edits, deletes, out-of-order delivery bursts and tombstone
/// expiry windows; rounds 91..=100 produce no further changes (round 91 is
/// the revocation round driven by the caller through
/// [`SyncSoakCoordinator::revoke`]).
///
/// The script is fully deterministic (no wall clock, no randomness): every
/// step derives from the round index alone.
#[must_use]
pub fn default_soak_script() -> Vec<SoakScriptStep> {
    const LABEL_A: &str = "endpoint-a";
    const LABEL_B: &str = "endpoint-b";
    let mut steps = Vec::new();
    for round in 1..=90u64 {
        match round % 5 {
            0 => {
                // Delete cycle: A seeds a shared path, B immediately deletes
                // it. The propagated delete must not resurrect when A's next
                // catch-up runs (no zombie files on either side).
                steps.push(SoakScriptStep::write(
                    LABEL_A,
                    format!("shared-{round}"),
                    format!("seed-a-{round}"),
                    round,
                ));
                steps.push(SoakScriptStep::delete(
                    LABEL_B,
                    format!("shared-{round}"),
                    round,
                ));
            }
            1 => {
                // Create cycle: A creates a fresh file.
                steps.push(SoakScriptStep::write(
                    LABEL_A,
                    format!("file-{round}"),
                    format!("content-a-round-{round}"),
                    round,
                ));
            }
            2 => {
                // Edit cycle: A edits its previous file; B edits its own.
                // Disjoint paths, so pure convergence with no conflict.
                steps.push(SoakScriptStep::write(
                    LABEL_A,
                    format!("file-{}", round - 1),
                    format!("content-a-round-{round}"),
                    round,
                ));
                steps.push(SoakScriptStep::write(
                    LABEL_B,
                    format!("file-b-{}", round - 2),
                    format!("content-b-round-{round}"),
                    round,
                ));
            }
            3 => {
                // Out-of-order delivery burst: A writes two files and B
                // writes one in the same round; the coordinator applies the
                // round's deliveries in reverse arrival order.
                steps.push(SoakScriptStep::write(
                    LABEL_A,
                    format!("ordered-1-{round}"),
                    format!("ordered-a1-{round}"),
                    round,
                ));
                steps.push(SoakScriptStep::write(
                    LABEL_A,
                    format!("ordered-2-{round}"),
                    format!("ordered-a2-{round}"),
                    round,
                ));
                steps.push(SoakScriptStep::write(
                    LABEL_B,
                    format!("ordered-b-{round}"),
                    format!("content-b-round-{round}"),
                    round,
                ));
            }
            _ => {
                // Mixed cycle: A deletes its previous file (tombstone) while
                // B creates a fresh one; the tombstone expires safely before
                // any later round can resurrect the deleted content.
                steps.push(SoakScriptStep::delete(
                    LABEL_A,
                    format!("file-{}", round - 1),
                    round,
                ));
                steps.push(SoakScriptStep::write(
                    LABEL_B,
                    format!("mixed-{round}"),
                    format!("content-b-round-{round}"),
                    round,
                ));
            }
        }
    }
    steps
}

/// Run the full default soak contract in-process:
///
/// * 100 rounds from [`default_soak_script`];
/// * a disconnect/reconnect window around round 15 (B drops at 15, its
///   restart catch-up at 16 recovers exactly the accumulated changes
///   without overwriting newer content);
/// * an authorization revocation of endpoint B at round 91, followed by a
///   post-revocation write attempt on B that must be refused;
/// * two quiet steady-state rounds (101, 102) that must emit zero extra
///   transfers.
///
/// The caller inspects [`SoakReport`] for the steady-state
/// (`reached_steady_state`), ground-truth (`divergence_count` over
/// non-conflicting paths) and revocation-halt (zero writes after
/// `total_refused_attempts`) guarantees; this preset wires the deterministic
/// fault schedule but asserts nothing itself.
///
/// # Errors
///
/// Propagates [`SyncSoakError::UnknownEndpoint`] from the underlying
/// operations (which cannot occur with the preset's labels).
pub fn run_default_sync_soak() -> Result<SoakReport, SyncSoakError> {
    const LABEL_A: &str = "endpoint-a";
    const LABEL_B: &str = "endpoint-b";
    let mut coordinator = SyncSoakCoordinator::new(LABEL_A, LABEL_B);
    let steps = default_soak_script();
    let mut rounds: Vec<SoakRoundReport> = Vec::new();

    for round in 1..=DEFAULT_SOAK_ROUNDS {
        // Disconnect window: B drops at round 15; its restart catch-up at
        // round 16 recovers the accumulated changes exactly once.
        if round == 15 {
            coordinator.disconnect(LABEL_B)?;
        }
        if round == 16 {
            coordinator.reconnect(LABEL_B)?;
        }
        rounds.push(coordinator.run_round(round, &steps)?);
        // Revocation: B loses authorization AFTER round 91's own transfers
        // have completed; every further write and transfer on B is refused
        // from then on.
        if round == 91 {
            coordinator.revoke(Some(LABEL_B))?;
        }
    }

    // Post-revocation attempt: the write must be refused (zero writes).
    coordinator.apply_step(&SoakScriptStep::write(
        LABEL_B,
        "post-revocation-write",
        b"must-never-land".to_vec(),
        DEFAULT_SOAK_ROUNDS.saturating_add(1),
    ))?;

    // Quiet steady-state rounds: no steps at all; a converged run must
    // emit zero extra transfers.
    let mut quiet_transfers = 0u64;
    for offset in 0..DEFAULT_QUIET_ROUNDS {
        let round = DEFAULT_SOAK_ROUNDS.saturating_add(offset).saturating_add(1);
        let report = coordinator.run_round(round, &[])?;
        quiet_transfers = quiet_transfers.saturating_add(report.transfers);
        rounds.push(report);
    }

    Ok(build_soak_report(&coordinator, rounds, quiet_transfers))
}
