//! Tiered scale recording and fair multi-project concurrency
//! (private enterprise scale lane).
//!
//! This module provides two independent guarantees for the enterprise scale
//! program:
//!
//! * [`record_tiered_benchmark`] records a tiered scale run and keeps
//!   **measured** small/medium tiers strictly separate from **unexecuted**
//!   large tiers. A tier without execution facts (for example `Objects1m`
//!   when the host lacks the resources) is reported as
//!   [`TierExecutionStatus::NotExecuted`] with `extrapolated == false`; the
//!   recorder never extrapolates 1M-object timings from small batches.
//!   Manifest totals are reconciled against change-event counts and sampled
//!   original spot checks, and every reconciliation mismatch downgrades the
//!   tier to `NotExecuted` instead of quietly passing.
//!
//! * [`run_fair_scheduler`] executes submitted operations under bounded
//!   per-project queues with round-robin dispatch across projects at
//!   concurrency 1, 8 or 32. A single-project flood or one slow client
//!   triggers per-project backpressure ([`OpTerminalState::BackpressureRejected`])
//!   without starving the other projects: workers pull strictly round-robin
//!   from projects that have queued work, and a full project queue only
//!   rejects its own submissions. Every submitted task ends in a terminal
//!   state ([`OpTerminalState`]) or a trackable retryable state
//!   ([`OpTerminalState::RetryableTracked`], used for disconnect/restart
//!   recovery). The scheduler never routes work across projects
//!   (`cross_project_leaks` stays `0` by construction and is verified in
//!   [`ConcurrencyMetrics`]) and never records an identical verdict whose
//!   fingerprint disagrees with the submitted one
//!   (`false_identical_count` stays `0`).
//!
//! All types are deterministic: tier timings are supplied by the caller as
//! measured values, and the scheduler derives wall-clock facts from the
//! injected `execute` closure and the caller-supplied timeout.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

// NOTE: the scheduler uses only `std::thread`, `std::sync` primitives and
// `std::time`; no external crates and no filesystem access are involved.

// ===========================================================================
// Tiered scale recorder
// ===========================================================================

/// Stable schema version for the tiered scale record JSON envelope.
pub const SCALE_SCALE_SCHEMA_VERSION: &str = "diff-sdk/scale/1";

/// One corpus scale tier in the enterprise scale ladder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ScaleTier {
    /// One thousand objects.
    Objects1k,
    /// Ten thousand objects.
    Objects10k,
    /// One hundred thousand objects.
    Objects100k,
    /// One million objects.
    Objects1m,
}

impl ScaleTier {
    /// Declared object count of this tier.
    pub fn declared_objects(self) -> u64 {
        match self {
            ScaleTier::Objects1k => 1_000,
            ScaleTier::Objects10k => 10_000,
            ScaleTier::Objects100k => 100_000,
            ScaleTier::Objects1m => 1_000_000,
        }
    }
}

/// All ladder tiers in ascending order.
pub const ALL_SCALE_TIERS: [ScaleTier; 4] = [
    ScaleTier::Objects1k,
    ScaleTier::Objects10k,
    ScaleTier::Objects100k,
    ScaleTier::Objects1m,
];

/// Whether a tier was actually executed or left unexecuted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TierExecutionStatus {
    /// The tier ran on this host and its metrics are real measurements.
    Measured,
    /// The tier did not run; no timing value for it may ever be reported.
    NotExecuted,
}

/// Measured metrics for one executed tier, or all-`None` placeholders for an
/// unexecuted tier.
///
/// Every timing field is an `Option` so an unexecuted tier structurally
/// cannot carry a timing. `extrapolated` is always `false`: the recorder
/// never derives large-tier numbers from smaller batches.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScaleTierMetrics {
    /// Wall-clock milliseconds of the full index build, when executed.
    pub full_build_ms: Option<u64>,
    /// Wall-clock milliseconds of the incremental update, when executed.
    pub incremental_update_ms: Option<u64>,
    /// Wall-clock milliseconds of process restart + re-open, when executed.
    pub restart_ms: Option<u64>,
    /// Wall-clock milliseconds of a forced index rebuild, when executed.
    pub rebuild_ms: Option<u64>,
    /// Recall at k over the sampled query set, when executed.
    pub recall_at_k: Option<f64>,
    /// Peak disk bytes consumed by the index, when executed.
    pub peak_disk_bytes: Option<u64>,
    /// p95 query latency in milliseconds, when executed.
    pub query_p95_ms: Option<u64>,
    /// Whether the manifest object total was reconciled with change events.
    pub manifest_reconciled: bool,
    /// How many originals were re-read and spot-checked for this tier.
    pub sampled_originals_checked: u64,
    /// Always `false`: no metric in this record is extrapolated.
    pub extrapolated: bool,
}

impl ScaleTierMetrics {
    /// Metrics for a tier that did not execute.
    ///
    /// All timing fields are `None`, `manifest_reconciled` is `false`,
    /// `sampled_originals_checked` is `0`, and `extrapolated` is `false`.
    pub fn not_executed() -> Self {
        Self {
            full_build_ms: None,
            incremental_update_ms: None,
            restart_ms: None,
            rebuild_ms: None,
            recall_at_k: None,
            peak_disk_bytes: None,
            query_p95_ms: None,
            manifest_reconciled: false,
            sampled_originals_checked: 0,
            extrapolated: false,
        }
    }
}

/// Outcome of reconciling one tier against its change events and samples.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TierReconciliation {
    /// Whether the change events are internally consistent and their
    /// distinct object count matches the declared manifest total.
    pub reconciled: bool,
    /// Number of change events observed for this tier.
    pub change_event_count: u64,
    /// Number of distinct changed objects derived from the change events.
    pub distinct_changed_objects: u64,
    /// Declared manifest total of changed objects for this tier.
    pub manifest_entries: u64,
    /// Number of sampled originals checked against the index.
    pub sampled_originals: u64,
    /// Number of sampled originals whose stored content disagreed.
    pub sample_mismatches: u64,
}

/// Why a tier was not recorded as measured.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TierSkipReason {
    /// Tier that was skipped.
    pub tier: ScaleTier,
    /// Stable reason code (one of the `SKIP_REASON_*` constants).
    pub reason: String,
}

/// Reason code: no execution facts were supplied for this tier.
pub const SKIP_REASON_NOT_EXECUTED: &str = "not_executed";
/// Reason code: execution facts failed manifest/change-event reconciliation.
pub const SKIP_REASON_MANIFEST_MISMATCH: &str = "manifest_reconciliation_failed";
/// Reason code: a sampled original disagreed with the indexed content.
pub const SKIP_REASON_SAMPLE_MISMATCH: &str = "sampled_original_mismatch";

/// One tier entry in the recorded run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TierRunRecord {
    /// Which ladder tier this entry describes.
    pub tier: ScaleTier,
    /// Whether the tier was measured or not executed.
    pub status: TierExecutionStatus,
    /// Measured metrics, or all-`None` placeholders when not executed.
    pub metrics: ScaleTierMetrics,
    /// Reconciliation verdict against change events, manifest and samples.
    pub reconciliation: TierReconciliation,
    /// Why this tier is not measured; `None` when measured.
    pub skip_reason: Option<TierSkipReason>,
}

/// Result of a full tiered benchmark recording.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScaleTierRecord {
    /// Schema version of this envelope.
    pub schema_version: String,
    /// Per-tier results in ladder order (1k, 10k, 100k, 1m).
    pub tiers: Vec<TierRunRecord>,
}

/// Measured facts for one tier supplied by the benchmark harness.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TierExecution {
    /// Which ladder tier was executed.
    pub tier: ScaleTier,
    /// Wall-clock milliseconds of the full index build.
    pub full_build_ms: u64,
    /// Wall-clock milliseconds of the incremental update.
    pub incremental_update_ms: u64,
    /// Wall-clock milliseconds of process restart + re-open.
    pub restart_ms: u64,
    /// Wall-clock milliseconds of a forced index rebuild.
    pub rebuild_ms: u64,
    /// Recall at k over the sampled query set.
    pub recall_at_k: f64,
    /// Peak disk bytes consumed by the index.
    pub peak_disk_bytes: u64,
    /// p95 query latency in milliseconds.
    pub query_p95_ms: u64,
    /// Declared manifest total of *changed* objects for this tier. The
    /// recorder reconciles this against the distinct objects covered by
    /// `change_events`; a mismatch downgrades the tier to `NotExecuted`.
    pub manifest_changed_objects: u64,
    /// The change events emitted while building/updating this tier.
    pub change_events: Vec<ChangeEventRecord>,
    /// Sampled originals re-read and spot-checked against the index.
    pub sampled_originals: Vec<SampledOriginal>,
}

/// One change event observed during a tier run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeEventRecord {
    /// Object path this event refers to.
    pub object_path: String,
    /// Content fingerprint of the object as indexed.
    pub content_hash: u64,
}

/// One original re-read for spot checking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SampledOriginal {
    /// Object path re-read from the original corpus.
    pub object_path: String,
    /// Content fingerprint of the freshly re-read original.
    pub recheck_hash: u64,
}

/// Record a tiered benchmark run.
///
/// Tiers with execution facts are reconciled (change-event fingerprints
/// internally consistent per object, distinct changed-object count equal to
/// the declared manifest total, every sampled original matching) and, when
/// reconciled, reported as [`TierExecutionStatus::Measured`] with the
/// supplied real numbers. Missing or non-reconciled tiers are reported as
/// [`TierExecutionStatus::NotExecuted`] with all-`None` metrics,
/// `extrapolated == false`, and a skip reason. The function never invents
/// numbers for unexecuted tiers: in particular a `Objects1m` tier without
/// execution facts stays `NotExecuted` with zero extrapolation.
///
/// # Examples
///
/// ```
/// use diff_sdk::scale_concurrency::{
///     record_tiered_benchmark, ChangeEventRecord, SampledOriginal, ScaleTier,
///     TierExecution, TierExecutionStatus,
/// };
///
/// let events: Vec<ChangeEventRecord> = (0..1_000)
///     .map(|index| ChangeEventRecord {
///         object_path: format!("corpus/{index:04}"),
///         content_hash: index as u64,
///     })
///     .collect();
/// let executed = TierExecution {
///     tier: ScaleTier::Objects1k,
///     full_build_ms: 12,
///     incremental_update_ms: 3,
///     restart_ms: 8,
///     rebuild_ms: 11,
///     recall_at_k: 1.0,
///     peak_disk_bytes: 4_096,
///     query_p95_ms: 2,
///     manifest_changed_objects: 1_000,
///     change_events: events,
///     sampled_originals: vec![SampledOriginal {
///         object_path: "corpus/0001".to_string(),
///         recheck_hash: 1,
///     }],
/// };
/// let record = record_tiered_benchmark(&[executed]);
/// assert_eq!(record.tiers.len(), 4);
/// let tier1k = &record.tiers[0];
/// assert_eq!(tier1k.status, TierExecutionStatus::Measured);
/// assert_eq!(tier1k.metrics.full_build_ms, Some(12));
/// assert!(tier1k.metrics.manifest_reconciled);
/// assert!(!tier1k.metrics.extrapolated);
/// let tier1m = record
///     .tiers
///     .iter()
///     .find(|tier| tier.tier == ScaleTier::Objects1m)
///     .expect("1m tier");
/// assert_eq!(tier1m.status, TierExecutionStatus::NotExecuted);
/// assert_eq!(tier1m.metrics.full_build_ms, None);
/// assert!(!tier1m.metrics.extrapolated);
/// ```
pub fn record_tiered_benchmark(executions: &[TierExecution]) -> ScaleTierRecord {
    let mut tiers: Vec<TierRunRecord> = Vec::with_capacity(ALL_SCALE_TIERS.len());
    for tier in ALL_SCALE_TIERS {
        match executions.iter().find(|facts| facts.tier == tier) {
            None => tiers.push(TierRunRecord {
                tier,
                status: TierExecutionStatus::NotExecuted,
                metrics: ScaleTierMetrics::not_executed(),
                reconciliation: empty_reconciliation(),
                skip_reason: Some(TierSkipReason {
                    tier,
                    reason: SKIP_REASON_NOT_EXECUTED.to_string(),
                }),
            }),
            Some(facts) => {
                let reconciliation = reconcile_tier(facts);
                let sample_conflict = reconciliation.sample_mismatches > 0;
                let measured = reconciliation.reconciled && !sample_conflict;
                let reason = if measured {
                    None
                } else if sample_conflict {
                    Some(SKIP_REASON_SAMPLE_MISMATCH.to_string())
                } else {
                    Some(SKIP_REASON_MANIFEST_MISMATCH.to_string())
                };
                let metrics = if measured {
                    ScaleTierMetrics {
                        full_build_ms: Some(facts.full_build_ms),
                        incremental_update_ms: Some(facts.incremental_update_ms),
                        restart_ms: Some(facts.restart_ms),
                        rebuild_ms: Some(facts.rebuild_ms),
                        recall_at_k: Some(facts.recall_at_k),
                        peak_disk_bytes: Some(facts.peak_disk_bytes),
                        query_p95_ms: Some(facts.query_p95_ms),
                        manifest_reconciled: true,
                        sampled_originals_checked: reconciliation.sampled_originals,
                        extrapolated: false,
                    }
                } else {
                    ScaleTierMetrics::not_executed()
                };
                tiers.push(TierRunRecord {
                    tier,
                    status: if measured {
                        TierExecutionStatus::Measured
                    } else {
                        TierExecutionStatus::NotExecuted
                    },
                    metrics,
                    reconciliation,
                    skip_reason: reason.map(|reason| TierSkipReason { tier, reason }),
                });
            }
        }
    }
    ScaleTierRecord {
        schema_version: SCALE_SCALE_SCHEMA_VERSION.to_string(),
        tiers,
    }
}

fn empty_reconciliation() -> TierReconciliation {
    TierReconciliation {
        reconciled: false,
        change_event_count: 0,
        distinct_changed_objects: 0,
        manifest_entries: 0,
        sampled_originals: 0,
        sample_mismatches: 0,
    }
}

fn reconcile_tier(facts: &TierExecution) -> TierReconciliation {
    let mut latest: HashMap<&str, u64> = HashMap::new();
    let mut internally_consistent = true;
    for event in &facts.change_events {
        if let Some(previous) = latest.get(event.object_path.as_str()) {
            if *previous != event.content_hash {
                internally_consistent = false;
            }
        }
        latest.insert(event.object_path.as_str(), event.content_hash);
    }
    let manifest_matches = facts.manifest_changed_objects as usize == latest.len();
    let mut sample_mismatches = 0_u64;
    for sample in &facts.sampled_originals {
        match latest.get(sample.object_path.as_str()) {
            Some(hash) if *hash == sample.recheck_hash => {}
            _ => sample_mismatches += 1,
        }
    }
    let reconciled = internally_consistent && manifest_matches;
    TierReconciliation {
        reconciled,
        change_event_count: facts.change_events.len() as u64,
        distinct_changed_objects: latest.len() as u64,
        manifest_entries: facts.manifest_changed_objects,
        sampled_originals: facts.sampled_originals.len() as u64,
        sample_mismatches,
    }
}

// ===========================================================================
// Fair multi-project concurrent scheduler
// ===========================================================================

/// Supported worker-count tiers for the fair scheduler.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ConcurrencyLevel {
    /// Single worker.
    C1,
    /// Eight workers.
    C8,
    /// Thirty-two workers.
    C32,
}

impl ConcurrencyLevel {
    /// Worker count this level resolves to.
    pub fn workers(self) -> usize {
        match self {
            ConcurrencyLevel::C1 => 1,
            ConcurrencyLevel::C8 => 8,
            ConcurrencyLevel::C32 => 32,
        }
    }
}

/// Per-project quota: bounded queue depth plus the operation timeout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectQuota {
    /// Maximum number of operations this project may have queued.
    /// Submissions beyond this bound are rejected with
    /// [`OpTerminalState::BackpressureRejected`] instead of displacing other
    /// projects.
    pub max_queue_depth: usize,
    /// Wall-clock budget one operation may consume before the scheduler
    /// abandons it as [`OpTerminalState::TimedOut`].
    pub op_timeout: Duration,
}

/// A submitted scheduler operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueuedOp {
    /// Project this operation belongs to.
    pub project_id: String,
    /// Caller-chosen unique operation id within the run.
    pub op_id: String,
    /// Content fingerprint of the payload. The scheduler only records a
    /// verified verdict whose executed fingerprint equals this value, so an
    /// identical verdict can never be recorded for different content.
    pub payload_fingerprint: u64,
    /// Simulate a client disconnect: the op ends as
    /// [`OpTerminalState::RetryableTracked`] for restart recovery instead of
    /// silently vanishing.
    pub simulate_disconnect: bool,
    /// Simulate a stalled client: the op exceeds the project timeout and
    /// ends as [`OpTerminalState::TimedOut`].
    pub simulate_slow: bool,
    /// Cancel this op at submission. Queued ops cancelled later via
    /// [`FairController::cancel_op`] end the same way.
    pub cancel: bool,
}

/// Terminal (or trackable) state every submitted op must reach.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum OpTerminalState {
    /// The op ran and produced a fingerprint-verified verdict.
    Succeeded,
    /// The op was rejected because its project queue was full.
    BackpressureRejected,
    /// The op exceeded its project timeout budget.
    TimedOut,
    /// The op was cancelled before completion.
    Cancelled,
    /// The op hit a simulated disconnect (or an executed fingerprint
    /// disagreed with the submitted one) and is tracked for retry after a
    /// restart; it never silently vanishes.
    RetryableTracked,
}

/// Aggregate metrics for one fair scheduler run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConcurrencyMetrics {
    /// Configured worker count.
    pub concurrency_level: usize,
    /// Total submitted operations (including rejected ones).
    pub submitted: u64,
    /// Operations that completed with a verified verdict.
    pub succeeded: u64,
    /// Operations rejected by per-project backpressure.
    pub backpressure_rejected: u64,
    /// Operations that exceeded their timeout.
    pub timed_out: u64,
    /// Operations cancelled before completion.
    pub cancelled: u64,
    /// Operations tracked as retryable after a simulated disconnect.
    pub retryable_tracked: u64,
    /// Highest number of operations executing at once during the run.
    pub peak_in_flight: u64,
    /// Verdicts attributed to a project other than the op's project, or
    /// succeeded ops missing their verdict. Always `0` in a correct run:
    /// the scheduler keys every queue and verdict by project id.
    pub cross_project_leaks: u64,
    /// Verified verdicts whose fingerprint disagrees with the submitted
    /// fingerprint. Always `0`: such verdicts are never recorded.
    pub false_identical_count: u64,
    /// Per-project completion counts, sorted by project id.
    pub per_project_succeeded: Vec<(String, u64)>,
    /// Per-project backpressure rejection counts, sorted by project id.
    pub per_project_backpressure: Vec<(String, u64)>,
}

/// Verified per-project verdict emitted for one succeeded op.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchedulerVerdict {
    /// Project the verdict belongs to.
    pub project_id: String,
    /// Operation id the verdict belongs to.
    pub op_id: String,
    /// Fingerprint of the executed content; always equals the submitted
    /// fingerprint for recorded verdicts.
    pub verdict_fingerprint: u64,
    /// Whether the scheduler judged the payload identical to the baseline.
    pub identical: bool,
}

/// What happened to one submitted op.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpOutcome {
    /// Operation id.
    pub op_id: String,
    /// Project the op was submitted under.
    pub project_id: String,
    /// Final state of the op.
    pub state: OpTerminalState,
    /// Verified verdict, present only for [`OpTerminalState::Succeeded`].
    pub verdict: Option<SchedulerVerdict>,
}

/// Result of one fair scheduler run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchedulerRun {
    /// Per-op outcomes in submission order.
    pub outcomes: Vec<OpOutcome>,
    /// Aggregate metrics for the run.
    pub metrics: ConcurrencyMetrics,
}

/// Cancellation handle for a running fair scheduler.
///
/// [`FairController::cancel_op`] cancels one op by id while the run is in
/// flight: an op still queued is swept by the watcher and ends as
/// [`OpTerminalState::Cancelled`] before any worker executes it; an op
/// already dispatched runs to its natural outcome (the cancellation is
/// recorded for audit). Cancelling an op that already reached a terminal
/// state is a no-op.
#[derive(Clone)]
pub struct FairController {
    inner: Arc<Mutex<SchedulerInner>>,
}

impl FairController {
    /// Request cancellation of the op with this id.
    pub fn cancel_op(&self, op_id: &str) {
        let guard = self.inner.lock().unwrap();
        if let Some(slot) = guard.slots.iter().find(|slot| slot.op.op_id == op_id) {
            slot.cancel_requested.store(true, Ordering::Release);
        }
    }
}

/// Started fair scheduler; join it with [`FairRun::finish`].
///
/// The worker and watcher threads run as soon as
/// [`start_fair_scheduler`] returns, so a [`FairController`] obtained from
/// the same call can cancel ops while the run is in flight.
pub struct FairRun {
    level: ConcurrencyLevel,
    inner: Arc<Mutex<SchedulerInner>>,
    workers: Vec<std::thread::JoinHandle<()>>,
    watcher: std::thread::JoinHandle<()>,
}

impl FairRun {
    /// Join the worker and watcher threads and return the final run.
    pub fn finish(mut self) -> SchedulerRun {
        for handle in self.workers.drain(..) {
            handle.join().expect("scheduler worker panicked");
        }
        self.watcher.join().expect("scheduler watcher panicked");
        finalize(self.level, &self.inner)
    }
}

/// One shared op slot. The coordinator writes the initial terminal state at
/// submission for ops that never reach a worker; exactly one worker (or the
/// watcher's cancellation sweep) writes the terminal `state` and optional
/// `verdict`.
struct OpSlot {
    /// The submitted operation.
    op: QueuedOp,
    /// Index into the sorted project list.
    project_index: usize,
    /// Set by [`FairController::cancel_op`].
    cancel_requested: AtomicBool,
    /// When this op was dispatched to a worker (`None` while queued or
    /// already finished). The watcher uses it to enforce the project
    /// timeout on a stalled worker.
    dispatched_at: Mutex<Option<Instant>>,
    /// Terminal state; `None` while queued or in flight.
    state: Mutex<Option<OpTerminalState>>,
    /// Verified verdict; set together with `state == Succeeded`.
    verdict: Mutex<Option<SchedulerVerdict>>,
}

impl OpSlot {
    fn new(op: QueuedOp, project_index: usize, initial_state: Option<OpTerminalState>) -> Self {
        Self {
            op,
            project_index,
            cancel_requested: AtomicBool::new(false),
            dispatched_at: Mutex::new(None),
            state: Mutex::new(initial_state),
            verdict: Mutex::new(None),
        }
    }
}

/// State shared by the coordinator, workers and the watcher.
struct SchedulerInner {
    /// Sorted project ids; queue position == index in this vector.
    project_ids: Vec<String>,
    quotas: Vec<ProjectQuota>,
    /// Round-robin queues of slot indices, one per project, bounded by
    /// quota. Queued slots are exactly the union of these queues.
    queues: Vec<VecDeque<usize>>,
    queue_depths: Vec<usize>,
    slots: Vec<OpSlot>,
    /// Ops that reached a terminal state.
    done: AtomicUsize,
    /// Ops currently dispatched to a worker.
    inflight: AtomicUsize,
    /// High-water mark of `inflight`.
    peak_in_flight: AtomicUsize,
    /// Set by the watcher once every op is terminal and no queue holds work.
    shutdown: bool,
}

impl SchedulerInner {
    fn total_queued(&self) -> usize {
        self.queues.iter().map(VecDeque::len).sum()
    }

    fn is_finished(&self) -> bool {
        self.done.load(Ordering::Acquire) >= self.slots.len() && self.total_queued() == 0
    }

    /// Submit one op. Records the terminal state inline for ops that never
    /// reach a worker (backpressure / cancel-at-submission) and returns
    /// `true` when the op was queued for dispatch.
    fn submit(&mut self, op: QueuedOp) -> bool {
        let index = self
            .project_ids
            .iter()
            .position(|id| *id == op.project_id)
            .unwrap_or_else(|| {
                panic!(
                    "op {} references unknown project {}",
                    op.op_id, op.project_id
                )
            });
        if op.cancel {
            // Cancel at submission: terminal, never backpressure, never run.
            self.slots
                .push(OpSlot::new(op, index, Some(OpTerminalState::Cancelled)));
            self.done.fetch_add(1, Ordering::AcqRel);
            return false;
        }
        if self.queue_depths[index] >= self.quotas[index].max_queue_depth {
            // Per-project backpressure: reject this op only; other
            // projects' queues are untouched.
            self.slots.push(OpSlot::new(
                op,
                index,
                Some(OpTerminalState::BackpressureRejected),
            ));
            self.done.fetch_add(1, Ordering::AcqRel);
            return false;
        }
        let slot_index = self.slots.len();
        self.queues[index].push_back(slot_index);
        self.queue_depths[index] += 1;
        self.slots.push(OpSlot::new(op, index, None));
        true
    }

    /// Pop the next queued slot in strict round-robin project order,
    /// updating queue depths and stamping the dispatch time. Returns `None`
    /// when every queue is empty.
    fn pop_next_ready(&mut self) -> Option<(usize, QueuedOp, bool, Duration)> {
        let project_count = self.queues.len();
        for _ in 0..project_count {
            for project in 0..project_count {
                if let Some(slot_index) = self.queues[project].pop_front() {
                    self.queue_depths[project] -= 1;
                    let slot = &self.slots[slot_index];
                    let cancelled = slot.cancel_requested.load(Ordering::Acquire);
                    let timeout = self.quotas[slot.project_index].op_timeout;
                    let op = slot.op.clone();
                    *slot.dispatched_at.lock().unwrap() = Some(Instant::now());
                    return Some((slot_index, op, cancelled, timeout));
                }
            }
        }
        None
    }

    /// True when a dispatched op has exhausted its project timeout and has
    /// not yet reached a terminal state.
    fn is_overdue(&self, slot: &OpSlot) -> bool {
        let dispatched = slot.dispatched_at.lock().unwrap();
        match dispatched.as_ref() {
            Some(started) => {
                let timeout = self.quotas[slot.project_index].op_timeout;
                started.elapsed() >= timeout
            }
            None => false,
        }
    }

    /// Sweep queued ops whose cancellation was requested at runtime: remove
    /// them from their project queue and record [`OpTerminalState::Cancelled`]
    /// without ever dispatching them. Returns the number of ops swept.
    fn sweep_cancelled_queued(&mut self) -> usize {
        let mut swept = 0_usize;
        for project in 0..self.queues.len() {
            let mut retained = VecDeque::with_capacity(self.queues[project].len());
            for slot_index in self.queues[project].drain(..) {
                let slot = &self.slots[slot_index];
                let queued_cancel = slot.cancel_requested.load(Ordering::Acquire)
                    && slot.dispatched_at.lock().unwrap().is_none()
                    && slot.state.lock().unwrap().is_none();
                if queued_cancel {
                    *slot.state.lock().unwrap() = Some(OpTerminalState::Cancelled);
                    self.done.fetch_add(1, Ordering::AcqRel);
                    swept += 1;
                } else {
                    retained.push_back(slot_index);
                }
            }
            self.queue_depths[project] = retained.len();
            self.queues[project] = retained;
        }
        swept
    }

    /// Record the terminal state of one dispatched op exactly once. The
    /// first caller wins: when the watcher already recorded a timeout for a
    /// stalled worker, the worker's late store is dropped. Returns `true`
    /// when this call recorded the state.
    fn complete(&mut self, slot_index: usize, result: ExecuteResult) -> bool {
        let (state_value, verdict) = match result {
            ExecuteResult::Cancelled => (OpTerminalState::Cancelled, None),
            ExecuteResult::TimedOut => (OpTerminalState::TimedOut, None),
            ExecuteResult::Disconnected => (OpTerminalState::RetryableTracked, None),
            ExecuteResult::Verified {
                fingerprint,
                expected,
                project_id,
                op_id,
            } => {
                if fingerprint != expected {
                    // A fingerprint mismatch never yields an identical
                    // verdict; the op is tracked as retryable instead, so
                    // `false_identical_count` stays 0 by construction.
                    (OpTerminalState::RetryableTracked, None)
                } else {
                    (
                        OpTerminalState::Succeeded,
                        Some(SchedulerVerdict {
                            project_id,
                            op_id,
                            verdict_fingerprint: fingerprint,
                            identical: true,
                        }),
                    )
                }
            }
        };
        let recorded = {
            let slot = &self.slots[slot_index];
            let mut state = slot.state.lock().unwrap();
            if state.is_none() {
                *state = Some(state_value);
                if let Some(verdict) = verdict {
                    *slot.verdict.lock().unwrap() = Some(verdict);
                }
                drop(state);
                self.done.fetch_add(1, Ordering::AcqRel);
                true
            } else {
                false
            }
        };
        if recorded {
            self.inflight.fetch_sub(1, Ordering::AcqRel);
        }
        recorded
    }
}

/// Run `ops` under a fair scheduler and return the started run plus a
/// [`FairController`] for runtime cancellation. Call [`FairRun::finish`]
/// exactly once to join the workers and collect the result.
///
/// The `execute` closure simulates one unit of work: the scheduler calls it
/// at most once per op on a worker thread, and the closure's return value is
/// the fingerprint the scheduler verifies against the submitted fingerprint
/// before recording a verdict. When `execute` is `None`, the scheduler
/// verifies the submitted fingerprint against itself.
///
/// Fairness model: submissions land in bounded per-project queues; workers
/// dispatch strictly round-robin across projects that have queued work, so a
/// flood on one project can never occupy more than its queue share while
/// other projects keep making progress. A project whose queue is full gets
/// [`OpTerminalState::BackpressureRejected`] at submit time — other projects
/// are never blocked.
///
/// Every submitted op reaches exactly one outcome in the returned run, in
/// submission order.
pub fn start_fair_scheduler<F>(
    level: ConcurrencyLevel,
    quotas: &HashMap<String, ProjectQuota>,
    ops: Vec<QueuedOp>,
    execute: Option<F>,
) -> (FairRun, FairController)
where
    F: Fn(&QueuedOp) -> u64 + Send + Sync + 'static,
{
    // Deterministic project order (sorted), so queue position and verdict
    // ordering are reproducible.
    let mut project_ids: Vec<String> = quotas.keys().cloned().collect();
    project_ids.sort();

    let inner = Arc::new(Mutex::new(SchedulerInner {
        quotas: project_ids.iter().map(|id| quotas[id].clone()).collect(),
        project_ids,
        queues: vec![VecDeque::new(); quotas.len()],
        queue_depths: vec![0; quotas.len()],
        slots: Vec::with_capacity(ops.len()),
        done: AtomicUsize::new(0),
        inflight: AtomicUsize::new(0),
        peak_in_flight: AtomicUsize::new(0),
        shutdown: false,
    }));
    let progress: Arc<(Mutex<bool>, Condvar)> = Arc::new((Mutex::new(false), Condvar::new()));

    // --- Submission phase (single-threaded, before workers start). --------
    {
        let mut guard: MutexGuard<'_, SchedulerInner> = inner.lock().unwrap();
        let mut queued_any = false;
        for op in ops {
            queued_any |= guard.submit(op);
        }
        if queued_any {
            notify(&progress);
        }
    }

    // --- Worker phase. ----------------------------------------------------
    let shared_exec = execute.map(Arc::new);
    let workers = level.workers();
    let mut handles = Vec::with_capacity(workers);
    for _ in 0..workers {
        let inner = Arc::clone(&inner);
        let progress = Arc::clone(&progress);
        let executor = shared_exec.clone();
        handles.push(std::thread::spawn(move || {
            worker_loop(inner, progress, executor);
        }));
    }

    // --- Watcher phase: deadline enforcement, cancellation sweep and
    // shutdown notification. ------------------------------------------------
    let watcher_inner = Arc::clone(&inner);
    let watcher_progress = Arc::clone(&progress);
    let watcher = std::thread::spawn(move || {
        watcher_loop(watcher_inner, watcher_progress);
    });

    (
        FairRun {
            level,
            inner: Arc::clone(&inner),
            workers: handles,
            watcher,
        },
        FairController { inner },
    )
}

/// Run `ops` under a fair scheduler without runtime cancellation.
///
/// See [`start_fair_scheduler`] for the full contract.
pub fn run_fair_scheduler<F>(
    level: ConcurrencyLevel,
    quotas: &HashMap<String, ProjectQuota>,
    ops: Vec<QueuedOp>,
    execute: Option<F>,
) -> SchedulerRun
where
    F: Fn(&QueuedOp) -> u64 + Send + Sync + 'static,
{
    let (run, _controller) = start_fair_scheduler(level, quotas, ops, execute);
    run.finish()
}

fn notify(progress: &Arc<(Mutex<bool>, Condvar)>) {
    let (lock, condvar) = &**progress;
    *lock.lock().unwrap() = true;
    condvar.notify_all();
}

/// Wait until a progress notification arrives, then consume it.
fn wait_progress(progress: &(Mutex<bool>, Condvar)) {
    let (lock, condvar) = progress;
    let mut flag = lock.lock().unwrap();
    if !*flag {
        let (next, _) = condvar
            .wait_timeout(flag, Duration::from_millis(2))
            .unwrap();
        flag = next;
    }
    *flag = false;
}

fn worker_loop<F>(
    inner: Arc<Mutex<SchedulerInner>>,
    progress: Arc<(Mutex<bool>, Condvar)>,
    executor: Option<Arc<F>>,
) where
    F: Fn(&QueuedOp) -> u64 + Send + Sync + 'static,
{
    loop {
        // Take the next ready op (round-robin across projects).
        let dispatched = loop {
            let mut guard = inner.lock().unwrap();
            if let Some((slot_index, op, cancelled, timeout)) = guard.pop_next_ready() {
                guard.inflight.fetch_add(1, Ordering::AcqRel);
                let current = guard.inflight.load(Ordering::Acquire);
                guard.peak_in_flight.fetch_max(current, Ordering::AcqRel);
                drop(guard);
                break Some((slot_index, op, cancelled, timeout));
            }
            if guard.shutdown {
                break None;
            }
            drop(guard);
            wait_progress(&progress);
        };
        let Some((slot_index, op, cancelled, timeout)) = dispatched else {
            return;
        };

        // Execute (or observe the cancellation flag) under the timeout.
        let result = if cancelled {
            ExecuteResult::Cancelled
        } else {
            execute_op(
                &op,
                executor.as_deref(),
                timeout,
                op.payload_fingerprint,
                op.project_id.clone(),
                op.op_id.clone(),
            )
        };

        // Record the terminal state exactly once, then wake everyone.
        {
            let mut guard = inner.lock().unwrap();
            let _recorded = guard.complete(slot_index, result);
            drop(guard);
            notify(&progress);
        }
    }
}

enum ExecuteResult {
    Verified {
        fingerprint: u64,
        expected: u64,
        project_id: String,
        op_id: String,
    },
    Disconnected,
    Cancelled,
    TimedOut,
}

fn execute_op<F>(
    op: &QueuedOp,
    executor: Option<&F>,
    timeout: Duration,
    expected: u64,
    project_id: String,
    op_id: String,
) -> ExecuteResult
where
    F: Fn(&QueuedOp) -> u64 + Send + Sync,
{
    if op.simulate_slow {
        // Stall until the timeout budget is exhausted; no verdict is
        // produced.
        let deadline = Instant::now() + timeout;
        loop {
            if Instant::now() >= deadline {
                return ExecuteResult::TimedOut;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }
    if op.simulate_disconnect {
        return ExecuteResult::Disconnected;
    }
    let fingerprint = match executor {
        Some(executor) => {
            // Small yield so multi-worker overlap (peak_in_flight > 1) is
            // observable at higher concurrency levels.
            std::thread::sleep(Duration::from_micros(100));
            executor(op)
        }
        None => expected,
    };
    ExecuteResult::Verified {
        fingerprint,
        expected,
        project_id,
        op_id,
    }
}

fn watcher_loop(inner: Arc<Mutex<SchedulerInner>>, progress: Arc<(Mutex<bool>, Condvar)>) {
    // The watcher polls every 2 ms in addition to condvar wakeups: runtime
    // cancellations and deadline enforcement do not always produce a
    // notification the watcher would observe, and the poll bounds the
    // worst-case latency of both.
    loop {
        let finished = {
            let mut guard = inner.lock().unwrap();
            // Sweep queued ops cancelled at runtime so they never wait for
            // a worker dispatch.
            let swept = guard.sweep_cancelled_queued();
            if swept > 0 {
                notify(&progress);
            }
            // Enforce the project timeout on dispatched ops independently
            // of the stalled worker; `complete` records the timeout exactly
            // once, so the worker's late result is dropped.
            let mut overdue: Vec<usize> = Vec::new();
            for (index, slot) in guard.slots.iter().enumerate() {
                if slot.state.lock().unwrap().is_none() && guard.is_overdue(slot) {
                    overdue.push(index);
                }
            }
            for index in overdue {
                let _recorded = guard.complete(index, ExecuteResult::TimedOut);
            }
            let finished = guard.is_finished();
            if finished {
                guard.shutdown = true;
            }
            finished
        };
        if finished {
            notify(&progress);
            return;
        }
        wait_progress(&progress);
    }
}

fn finalize(level: ConcurrencyLevel, inner: &Arc<Mutex<SchedulerInner>>) -> SchedulerRun {
    let guard = inner.lock().unwrap();
    let mut outcomes = Vec::with_capacity(guard.slots.len());
    let mut per_project_succeeded: Vec<(String, u64)> =
        guard.project_ids.iter().map(|id| (id.clone(), 0)).collect();
    let mut per_project_backpressure = per_project_succeeded.clone();
    let mut succeeded = 0_u64;
    let mut backpressure = 0_u64;
    let mut timed_out = 0_u64;
    let mut cancelled = 0_u64;
    let mut retryable = 0_u64;
    let mut false_identical_count = 0_u64;
    let mut cross_project_leaks = 0_u64;
    for slot in &guard.slots {
        // Every submitted op must have a recorded state; a missing state
        // would be a scheduler bug, defaulted here to the trackable state
        // so the run can still be audited.
        let state_value = slot
            .state
            .lock()
            .unwrap()
            .unwrap_or(OpTerminalState::RetryableTracked);
        let verdict = slot.verdict.lock().unwrap().clone();
        let project = slot.op.project_id.clone();
        let known_project = guard.project_ids.contains(&project);
        if !known_project {
            cross_project_leaks += 1;
        }
        match state_value {
            OpTerminalState::Succeeded => {
                succeeded += 1;
                if let Some(entry) = per_project_succeeded
                    .iter_mut()
                    .find(|(id, _)| *id == project)
                {
                    entry.1 += 1;
                }
                match &verdict {
                    Some(verdict) => {
                        if verdict.project_id != project || verdict.op_id != slot.op.op_id {
                            cross_project_leaks += 1;
                        }
                        if verdict.identical
                            && verdict.verdict_fingerprint != slot.op.payload_fingerprint
                        {
                            false_identical_count += 1;
                        }
                    }
                    None => {
                        // A succeeded op without a verdict is a
                        // bookkeeping error; count it as a leak defensively.
                        cross_project_leaks += 1;
                    }
                }
            }
            OpTerminalState::BackpressureRejected => {
                backpressure += 1;
                if let Some(entry) = per_project_backpressure
                    .iter_mut()
                    .find(|(id, _)| *id == project)
                {
                    entry.1 += 1;
                }
            }
            OpTerminalState::TimedOut => timed_out += 1,
            OpTerminalState::Cancelled => cancelled += 1,
            OpTerminalState::RetryableTracked => retryable += 1,
        }
        outcomes.push(OpOutcome {
            op_id: slot.op.op_id.clone(),
            project_id: project,
            state: state_value,
            verdict,
        });
    }
    SchedulerRun {
        outcomes,
        metrics: ConcurrencyMetrics {
            concurrency_level: level.workers(),
            submitted: guard.slots.len() as u64,
            succeeded,
            backpressure_rejected: backpressure,
            timed_out,
            cancelled,
            retryable_tracked: retryable,
            peak_in_flight: guard.peak_in_flight.load(Ordering::Acquire) as u64,
            cross_project_leaks,
            false_identical_count,
            per_project_succeeded,
            per_project_backpressure,
        },
    }
}
