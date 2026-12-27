//! In-process job runtime: lifecycle, cancellation, budgets, bounded queues
//! and streaming output for G2.2 (`diff-sdk/2`).
//!
//! Jobs live only inside the process that created them. There is no
//! persistence, database or network service. The runtime uses standard
//! library threads, mutexes and condition variables.

use std::collections::{BTreeMap, VecDeque};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use diff_core::{Cancel, ContentRevision, CoverageState, LimitKind, Side, SCHEMA_VERSION};
use serde::{Deserialize, Serialize};

use crate::page::{
    build_paged_result, next_page_from_result, ConsumptionProgress, ConsumptionState, Page,
    PageLimit, PageRequest, PageResponse, PagedResult, PAGE_ORDER_VERSION,
};
use crate::runner::{compare_controlled, RunnerControl, RunnerMeter};
use crate::types::{
    CompareOutcome, CompareResponse, ResponseStatus, SdkError, SdkErrorCode, SdkRequest,
};

#[path = "job_session.rs"]
mod session;
pub use session::{session_framing_error, JobSession};

/// Protocol version of the job/session surface.
pub const JOB_PROTOCOL_VERSION: &str = "diff-sdk/2";

/// Runtime configuration for [`JobRuntime`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobConfig {
    /// Number of fixed worker threads.
    pub workers: usize,
    /// Capacity of the waiting-job queue. `0` rejects submissions.
    pub queue_capacity: usize,
    /// Maximum number of released tombstones retained for status queries.
    pub tombstones: usize,
    /// Default page limit when a job or request does not specify one.
    pub default_page: PageLimit,
    /// Default cursor/job time-to-live in milliseconds.
    pub default_ttl_ms: u64,
    /// Default cancel wait in milliseconds for cancel calls.
    pub default_cancel_wait_ms: u64,
    /// Default stream channel capacity when `StreamOptions::capacity` is 0.
    pub default_stream_capacity: usize,
    /// Maximum number of live registry slots retained before `submit` starts
    /// rejecting new jobs with `queue_full` (after expired slots are swept).
    #[serde(default = "default_max_retained_jobs")]
    pub max_retained_jobs: usize,
    /// Maximum accounted (logical) bytes retained across all live registry
    /// slots before `submit` starts rejecting new jobs (after expired slots
    /// are swept).
    #[serde(default = "default_max_retained_bytes")]
    pub max_retained_bytes: u64,
}

/// Default for [`JobConfig::max_retained_jobs`].
fn default_max_retained_jobs() -> usize {
    1024
}

/// Default for [`JobConfig::max_retained_bytes`].
fn default_max_retained_bytes() -> u64 {
    256 * 1024 * 1024
}

impl Default for JobConfig {
    fn default() -> Self {
        Self {
            workers: 1,
            queue_capacity: 16,
            tombstones: 256,
            default_page: PageLimit::default(),
            default_ttl_ms: 300_000,
            default_cancel_wait_ms: 5_000,
            default_stream_capacity: 4,
            max_retained_jobs: default_max_retained_jobs(),
            max_retained_bytes: default_max_retained_bytes(),
        }
    }
}

/// Options for a streaming delivery channel attached to a job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StreamOptions {
    /// Page size used while producing stream pages.
    pub page_limit: PageLimit,
    /// Bounded channel capacity in events. `0` falls back to
    /// `JobConfig::default_stream_capacity` (at least 1).
    pub capacity: usize,
    /// Optional cumulative serialized item byte budget for streamed pages.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_budget_bytes: Option<u64>,
}

impl Default for StreamOptions {
    fn default() -> Self {
        Self {
            page_limit: PageLimit::default(),
            capacity: 4,
            output_budget_bytes: None,
        }
    }
}

/// Per-job options. Defaults keep legacy comparison semantics unless fields
/// are explicitly set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct JobOptions {
    /// Cursor/job TTL in milliseconds; `None` uses the runtime default and
    /// `Some(0)` expires immediately.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_ms: Option<u64>,
    /// Wall-clock deadline for the whole job in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline_ms: Option<u64>,
    /// Cumulative physical read bytes allowed across the job.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_total_read_bytes: Option<u64>,
    /// Cumulative snapshot-hash read bytes allowed across the job.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_snapshot_hash_bytes: Option<u64>,
    /// Default page limit for this job.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page: Option<PageLimit>,
    /// Optional bounded stream delivery.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream: Option<StreamOptions>,
}

/// Compute lifecycle state of a job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobState {
    /// Waiting in the bounded queue.
    Queued,
    /// A worker is executing the job.
    Running,
    /// Comparison completed (result status may be `partial`).
    Completed,
    /// Comparison or job-level execution failed, including resource limits.
    Failed,
    /// Job was canceled or disconnected before a usable result.
    Cancelled,
    /// Declared input revision or snapshot drifted.
    Stale,
    /// A time budget expired.
    TimedOut,
    /// Explicitly released; summary tombstone may remain queryable.
    Released,
}

/// Delivery/consumption state, kept separate from compute state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryState {
    /// No stream was attached or no page has been delivered.
    NotStarted,
    /// Bounded streaming is in progress.
    Streaming,
    /// All stream pages were delivered.
    Drained,
    /// Consumer disconnected while the job was delivering.
    Disconnected,
    /// Delivery stopped because cancellation was requested.
    AbortedCancelled,
    /// Delivery stopped at an explicit output budget.
    AbortedOutputBudget,
    /// Job resources were released.
    Released,
}

/// Terminal reason of a job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TerminalReason {
    /// Completed successfully.
    Completed,
    /// Explicit user cancellation.
    UserCancelled,
    /// The caller dropped the stream/handle and disconnected.
    CallerDisconnected,
    /// Runtime shutdown/cancel-all stopped the job.
    RuntimeShutdown,
    /// The job-level deadline elapsed.
    DeadlineExceeded,
    /// The request's `limits.time_ms` budget expired.
    TimeBudgetExhausted,
    /// A resource limit stopped execution.
    ResourceLimit {
        /// Which limit applied.
        limit: LimitKind,
    },
    /// Input revision/snapshot drifted.
    InputStale,
    /// Job/cursor validity window expired.
    JobExpired,
    /// Execution failed with a protocol/SDK error.
    ExecutionFailure {
        /// Error classification.
        code: SdkErrorCode,
    },
    /// Worker panicked; the runtime recovered the slot.
    WorkerPanicked,
}

/// Runtime measurements attached to a job (never part of deterministic wire
/// responses).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct JobMetrics {
    /// Time spent waiting in the queue, nanoseconds.
    #[serde(default)]
    pub queued_ns: Option<u64>,
    /// Time spent executing, nanoseconds.
    #[serde(default)]
    pub run_ns: Option<u64>,
    /// From first `cancel` request to observed terminal state, nanoseconds.
    #[serde(default)]
    pub cancel_latency_ns: Option<u64>,
    /// Deterministic poll count summary (`Some(1)` once a cancellation was
    /// observed by the runtime).
    #[serde(default)]
    pub polls_until_terminal: Option<u64>,
    /// Chunks observed after cancellation was requested.
    #[serde(default)]
    pub chunks_after_cancel: u64,
    /// Total physical bytes read by the runtime (file/snapshot/pair reads).
    #[serde(default)]
    pub bytes_read_total: u64,
    /// Bytes read while snapshot-hashing directories.
    #[serde(default)]
    pub snapshot_bytes_hashed: u64,
    /// Serialized page item bytes delivered.
    #[serde(default)]
    pub output_bytes: u64,
    /// Successful page deliveries.
    #[serde(default)]
    pub pages_served: u64,
    /// Number of stream sends that had to block on a full channel.
    #[serde(default)]
    pub blocked_stream_sends: u64,
    /// Peak number of queued stream events.
    #[serde(default)]
    pub stream_channel_high_water: u64,
    /// Peak accounted logical bytes retained by this job.
    #[serde(default)]
    pub peak_accounted_bytes: u64,
    /// Accounted bytes currently retained.
    #[serde(default)]
    pub retained_bytes: u64,
    /// Whether the worker panicked.
    #[serde(default)]
    pub worker_panicked: bool,
}

/// Snapshot of one job's state and progress.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobStatus {
    /// Job identifier.
    pub job_id: String,
    /// Original request identifier, when usable.
    pub request_id: Option<String>,
    /// Effective/requested format, when known.
    pub format: Option<String>,
    /// Overall job state.
    pub state: JobState,
    /// Compute state (kept separate from delivery).
    pub compute_state: JobState,
    /// Delivery state.
    pub delivery_state: DeliveryState,
    /// Whether cancel was requested.
    pub cancel_requested: bool,
    /// Terminal compute reason, when terminal.
    pub terminal: Option<TerminalReason>,
    /// Previous state for released tombstones.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_state: Option<JobState>,
    /// Consumption/pagination progress.
    pub progress: ConsumptionProgress,
    /// Total change count before truncation, when known.
    pub total_changes: Option<u64>,
    /// Number of pageable items stored.
    pub available_changes: u64,
    /// Whether the comparison result was truncated by request limits.
    pub changes_truncated: bool,
    /// Whether a summary result can be read via `status`/`next_page`.
    pub result_available: bool,
    /// Whether the TTL window has elapsed.
    pub expired: bool,
    /// Expiry time in Unix milliseconds.
    pub expires_at_unix_ms: u64,
    /// Summary comparison response (inline change arrays cleared; paged
    /// items are served through `next_page`).
    pub result: Option<CompareResponse>,
    /// Runtime metrics for this job.
    pub metrics: JobMetrics,
}

/// Outcome of a cancel call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CancelOutcome {
    /// Cancellation was requested but the worker had not terminated within
    /// the caller's wait window.
    Requested,
    /// Job reached the `cancelled` terminal state (first successful cancel).
    Cancelled,
    /// Cancel was already requested / job was already cancelled.
    AlreadyCancelled,
    /// Job had already completed or failed; terminal state is unchanged.
    AlreadyTerminal {
        /// Existing terminal/overall state.
        state: JobState,
    },
}

/// Receipt returned by `cancel`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CancelReceipt {
    /// Job identifier.
    pub job_id: String,
    /// What the cancel request did.
    pub outcome: CancelOutcome,
    /// Current overall state.
    pub state: JobState,
    /// Whether cancellation is requested.
    pub cancel_requested: bool,
    /// Terminal reason, when terminal.
    pub terminal: Option<TerminalReason>,
}

/// Receipt returned by `release`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseReceipt {
    /// Job identifier.
    pub job_id: String,
    /// Always true on a successful release.
    pub released: bool,
    /// State before release.
    pub previous_state: JobState,
    /// Terminal reason before release.
    pub terminal: Option<TerminalReason>,
    /// Accounted bytes freed by this release.
    pub freed_bytes: u64,
}

/// Event delivered through a bound stream channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum StreamEvent {
    /// One page of items.
    Page {
        /// Job identifier.
        job_id: String,
        /// The served page.
        page: PageResponse,
    },
    /// All pages were delivered.
    Completed {
        /// Job identifier.
        job_id: String,
        /// Items delivered across pages.
        delivered_items: u64,
        /// Total items in the paged result.
        total_items: u64,
    },
    /// Streaming stopped with an explicit error (never silent truncation).
    Failed {
        /// Job identifier.
        job_id: String,
        /// Structured error explaining why delivery stopped.
        error: SdkError,
        /// Items already delivered.
        delivered_items: u64,
        /// Items not delivered.
        remaining_items: u64,
    },
}

/// Timeout/disconnect result of a stream receive call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamRecvError {
    /// Timed out waiting for an event; the channel is still open.
    Timeout,
    /// The sender closed and no event remains.
    Disconnected,
}

/// Report of runtime shutdown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShutdownReport {
    /// Jobs cancelled by shutdown.
    pub cancelled: usize,
    /// Worker threads joined during shutdown.
    pub joined_workers: usize,
    /// Jobs still nonterminal after shutdown attempt (expected 0).
    pub remaining_jobs: usize,
    /// True when all workers are joined and no nonterminal jobs remain.
    pub all_clean: bool,
}

/// Point-in-time runtime counters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct RuntimeSnapshot {
    /// Jobs queued or running.
    pub active_jobs: usize,
    /// Slots retained in the registry plus tombstones.
    pub retained_jobs: usize,
    /// Released tombstones retained.
    pub tombstones: usize,
    /// Jobs waiting in the queue.
    pub queued: usize,
    /// Configured queue capacity.
    pub queue_capacity: usize,
    /// Maximum queue depth observed.
    pub queue_high_water: usize,
    /// Peak queued+running jobs observed.
    pub peak_queue_depth: usize,
    /// Live worker threads.
    pub live_workers: usize,
    /// Workers spawned in total.
    pub spawned_workers: usize,
    /// Workers joined in total.
    pub joined_workers: usize,
    /// Accounted logical bytes currently retained.
    pub accounted_bytes: u64,
    /// Peak accounted logical bytes observed.
    pub peak_accounted_bytes: u64,
    /// Stream channels currently attached to jobs.
    pub streams_active: usize,
}

/// Observer/test hook interface for deterministic fault injection.
pub trait JobHooks: Send + Sync {
    /// Called when a job enters a lifecycle phase.
    fn on_phase(&self, _job_id: &str, _phase: JobPhase) {}
    /// Called after each physical read chunk. Hooks may block to create a
    /// deterministic cancellation sync point.
    fn on_read_chunk(
        &self,
        _job_id: &str,
        _phase: ReadPhase,
        _path: &str,
        _chunk_index: u64,
        _bytes: u64,
    ) {
    }
    /// Called before a stream send (including when the channel is full).
    fn before_stream_send(&self, _job_id: &str, _pages_sent: u64, _channel_len: usize) {}
}

/// Lifecycle phase reported to [`JobHooks::on_phase`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobPhase {
    /// Enqueued.
    Queued,
    /// Worker started.
    Running,
    /// Reading inputs.
    Reading,
    /// Comparing.
    Comparing,
    /// Directory scanning.
    DirectoryScanning,
    /// Snapshot hashing.
    SnapshotHashing,
    /// Streaming pages.
    Streaming,
    /// Cancelled.
    Cancelled,
    /// Completed.
    Completed,
    /// Released.
    Released,
}

/// Physical read phase reported to [`JobHooks::on_read_chunk`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadPhase {
    /// SDK files input left side.
    FileLeft,
    /// SDK files input right side.
    FileRight,
    /// Directory before/after snapshot left.
    SnapshotLeft,
    /// Directory before/after snapshot right.
    SnapshotRight,
    /// Directory paired file read left.
    PairReadLeft,
    /// Directory paired file read right.
    PairReadRight,
}

/// Clock abstraction for TTL/expiry and evidence determinism.
pub trait JobClock: Send + Sync {
    /// Current time in Unix milliseconds.
    fn now_unix_ms(&self) -> u64;
}

/// Wall-clock implementation.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl JobClock for SystemClock {
    fn now_unix_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }
}

/// Manually advanced clock for deterministic tests/evidence.
#[derive(Debug)]
pub struct ManualClock {
    now_ms: AtomicU64,
}

impl ManualClock {
    /// Create a clock starting at `start_unix_ms`.
    pub fn new(start_unix_ms: u64) -> Self {
        Self {
            now_ms: AtomicU64::new(start_unix_ms),
        }
    }
    /// Advance the clock by `ms` milliseconds.
    pub fn advance_ms(&self, ms: u64) {
        self.now_ms.fetch_add(ms, Ordering::SeqCst);
    }
    /// Set the clock to an absolute Unix millisecond value.
    pub fn set_unix_ms(&self, ms: u64) {
        self.now_ms.store(ms, Ordering::SeqCst);
    }
}

impl JobClock for ManualClock {
    fn now_unix_ms(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }
}

/// Thread-safe cooperative cancellation token implementing `diff_core::Cancel`.
#[derive(Clone)]
struct CancelToken {
    flag: Arc<AtomicBool>,
    disconnect: Arc<AtomicBool>,
    deadline: Option<Instant>,
}

impl CancelToken {
    fn new(deadline_ms: Option<u64>) -> Self {
        Self {
            flag: Arc::new(AtomicBool::new(false)),
            disconnect: Arc::new(AtomicBool::new(false)),
            deadline: deadline_ms.map(|ms| Instant::now() + Duration::from_millis(ms)),
        }
    }
    fn cancel(&self) {
        self.flag.store(true, Ordering::SeqCst);
    }
    fn disconnect(&self) {
        self.disconnect.store(true, Ordering::SeqCst);
        self.flag.store(true, Ordering::SeqCst);
    }
    fn user_cancelled(&self) -> bool {
        self.flag.load(Ordering::SeqCst)
    }
    fn disconnect_requested(&self) -> bool {
        self.disconnect.load(Ordering::SeqCst)
    }
    fn deadline_passed(&self) -> bool {
        self.deadline.is_some_and(|d| Instant::now() >= d)
    }
}

impl diff_core::Cancel for CancelToken {
    fn is_cancelled(&self) -> bool {
        self.flag.load(Ordering::SeqCst) || self.deadline_passed()
    }
}

/// Post-completion cancel adapter for paging drift verification: responds to
/// explicit user cancellation and caller disconnect (AUD-026) while ignoring
/// the job's compute deadline once compute has already completed.
struct UserCancelOnly(CancelToken);

impl diff_core::Cancel for UserCancelOnly {
    fn is_cancelled(&self) -> bool {
        self.0.user_cancelled() || self.0.disconnect_requested()
    }
}

struct StreamChannelInner {
    queue: VecDeque<StreamEvent>,
    // Reserved terminal slot: a terminal Failed event accepted while the
    // consumer is connected is never dropped by capacity backpressure. It is
    // delivered after any pages already queued ahead of it.
    terminal: Option<StreamEvent>,
    capacity: usize,
    sender_closed: bool,
    receiver_closed: bool,
    high_water: usize,
    blocked_sends: u64,
    blocked_since: Option<Instant>,
    pages_sent: u64,
    delivered_items: u64,
    output_bytes: u64,
}

struct StreamChannel {
    inner: Mutex<StreamChannelInner>,
    not_empty: Condvar,
    not_full: Condvar,
    active_counted: AtomicBool,
}

impl StreamChannel {
    fn new(capacity: usize) -> Self {
        Self {
            inner: Mutex::new(StreamChannelInner {
                queue: VecDeque::new(),
                terminal: None,
                capacity,
                sender_closed: false,
                receiver_closed: false,
                high_water: 0,
                blocked_sends: 0,
                blocked_since: None,
                pages_sent: 0,
                delivered_items: 0,
                output_bytes: 0,
            }),
            not_empty: Condvar::new(),
            not_full: Condvar::new(),
            active_counted: AtomicBool::new(true),
        }
    }

    fn mark_receiver_closed(&self) {
        if let Ok(mut g) = self.inner.lock() {
            g.receiver_closed = true;
            self.not_full.notify_all();
            self.not_empty.notify_all();
        }
    }

    /// Wake producers blocked on a full channel so they re-check cancellation
    /// and exit promptly during shutdown/cancel-all.
    fn wake_producers(&self) {
        self.not_full.notify_all();
    }

    fn close_sender(&self) {
        if let Ok(mut g) = self.inner.lock() {
            g.sender_closed = true;
            self.not_empty.notify_all();
        }
    }
}

/// Receiver side of a job stream. Dropping it marks the consumer as
/// disconnected and wakes a blocked producer.
pub struct JobStream {
    channel: Arc<StreamChannel>,
    slot: Weak<Slot>,
}

impl JobStream {
    /// Receive the next event, waiting up to `timeout`.
    pub fn recv_timeout(&self, timeout: Duration) -> Result<StreamEvent, StreamRecvError> {
        let deadline = Instant::now() + timeout;
        let mut g = match self.channel.inner.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        loop {
            if let Some(event) = g.queue.pop_front() {
                self.channel.not_full.notify_one();
                return Ok(event);
            }
            if let Some(event) = g.terminal.take() {
                self.channel.not_full.notify_one();
                return Ok(event);
            }
            if g.sender_closed {
                return Err(StreamRecvError::Disconnected);
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(StreamRecvError::Timeout);
            }
            let wait = deadline
                .saturating_duration_since(now)
                .min(Duration::from_millis(50));
            let (next, _) = match self.channel.not_empty.wait_timeout(g, wait) {
                Ok(pair) => pair,
                Err(p) => p.into_inner(),
            };
            g = next;
        }
    }

    /// Non-blocking receive: returns `Err(Timeout)` when no event is ready.
    pub fn try_recv(&self) -> Result<StreamEvent, StreamRecvError> {
        self.recv_timeout(Duration::from_millis(0))
    }

    fn disconnect(&self) {
        self.channel.mark_receiver_closed();
        if let Some(slot) = self.slot.upgrade() {
            slot.mark_disconnected();
        }
    }
}

impl Drop for JobStream {
    fn drop(&mut self) {
        self.disconnect();
    }
}

struct QueueState {
    jobs: VecDeque<Arc<Slot>>,
}

struct Registry {
    slots: BTreeMap<String, Arc<Slot>>,
    tombstones: VecDeque<(String, JobStatus)>,
}

struct Slot {
    id: String,
    token: CancelToken,
    stream: Option<Arc<StreamChannel>>,
    hooks: Option<Arc<dyn JobHooks>>,
    queue: Arc<(Mutex<QueueState>, Condvar)>,
    streams_active: Arc<AtomicUsize>,
    releasing: AtomicBool,
    cv: Condvar,
    page_lock: Mutex<()>,
    inner: Mutex<SlotInner>,
}

struct SlotInner {
    request: SdkRequest,
    options: JobOptions,
    state: JobState,
    compute_state: JobState,
    delivery_state: DeliveryState,
    cancel_requested: bool,
    disconnect_requested: bool,
    terminal: Option<TerminalReason>,
    previous_state: Option<JobState>,
    request_id: Option<String>,
    format: Option<String>,
    paged: Option<PagedResult>,
    summary: Option<CompareResponse>,
    progress: ConsumptionProgress,
    metrics: JobMetrics,
    expires_at_unix_ms: u64,
    queued_at: Instant,
    started_at: Option<Instant>,
    cancel_requested_at: Option<Instant>,
    stale: bool,
    page_limit: PageLimit,
    accounted_bytes: u64,
    result_available: bool,
}

impl Slot {
    fn lock(&self) -> std::sync::MutexGuard<'_, SlotInner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn mark_disconnected(&self) {
        let was_queued = {
            let mut g = self.lock();
            g.disconnect_requested = true;
            let queued = g.state == JobState::Queued;
            if queued {
                g.cancel_requested = true;
                g.state = JobState::Cancelled;
                g.compute_state = JobState::Cancelled;
                g.terminal = Some(TerminalReason::CallerDisconnected);
                g.delivery_state = DeliveryState::Disconnected;
                g.progress.state = ConsumptionState::Stopped;
            }
            queued
        };
        if was_queued {
            if let Some(channel) = &self.stream {
                if channel.active_counted.swap(false, Ordering::SeqCst) {
                    self.streams_active.fetch_sub(1, Ordering::SeqCst);
                }
                channel.close_sender();
            }
            let mut queue = self.queue.0.lock().unwrap_or_else(|p| p.into_inner());
            let before = queue.jobs.len();
            queue.jobs.retain(|slot| slot.id != self.id);
            if queue.jobs.len() != before {
                self.queue.1.notify_one();
            }
        }
        self.token.disconnect();
        self.cv.notify_all();
    }
}

/// Shared runtime state, held via `Arc`/`Weak` by worker threads, job handles
/// and the owning [`RuntimeOwner`]. It intentionally does NOT hold worker
/// `JoinHandle`s: those live only in [`RuntimeOwner`], so dropping a worker's
/// clone (or the last handle) can never trigger a self-join (`EDEADLK`).
struct RuntimeShared {
    config: JobConfig,
    clock: Arc<dyn JobClock>,
    next_seq: AtomicU64,
    registry: Mutex<Registry>,
    queue: Arc<(Mutex<QueueState>, Condvar)>,
    shutdown: Arc<AtomicBool>,
    spawned_workers: AtomicUsize,
    joined_workers: AtomicUsize,
    live_workers: AtomicUsize,
    queue_high_water: AtomicUsize,
    peak_queue_depth: AtomicUsize,
    accounted_bytes: AtomicU64,
    peak_accounted_bytes: AtomicU64,
    streams_active: Arc<AtomicUsize>,
}

impl RuntimeShared {
    fn lock_registry(&self) -> std::sync::MutexGuard<'_, Registry> {
        self.registry.lock().unwrap_or_else(|p| p.into_inner())
    }
    fn lock_queue(&self) -> std::sync::MutexGuard<'_, QueueState> {
        self.queue.0.lock().unwrap_or_else(|p| p.into_inner())
    }
    fn notify_queue(&self) {
        self.queue.1.notify_one();
    }
    fn notify_queue_all(&self) {
        self.queue.1.notify_all();
    }
    fn worker_count(&self) -> usize {
        self.spawned_workers.load(Ordering::SeqCst)
    }

    /// Stop accepting work, cancel every live job slot, wake blocked
    /// producers/consumers and release stream backpressure. Called before
    /// workers are joined (by [`RuntimeOwner::drop`]) so every worker thread
    /// observes shutdown and exits without touching the owner's join list.
    fn cancel_all_slots(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let slots: Vec<Arc<Slot>> = {
            let registry = self.lock_registry();
            registry.slots.values().cloned().collect()
        };
        for slot in slots {
            slot.token.cancel();
            if let Some(channel) = &slot.stream {
                // Wake any producer blocked on a full channel without marking
                // the receiver closed, so the worker observes cancellation and
                // enqueues the terminal Failed event for a connected consumer
                // before the sender is closed (AUD-032 ordering).
                channel.wake_producers();
            }
            slot.cv.notify_all();
        }
        self.notify_queue_all();
    }

    /// Lazily free retained payloads of terminal jobs whose TTL window has
    /// elapsed. Called from `submit`, `status` and `next_page` so expired
    /// jobs never keep memory alive (AUD-017).
    fn sweep_expired_locked(&self, now_ms: u64, registry: &mut Registry) {
        let expired: Vec<Arc<Slot>> = registry
            .slots
            .iter()
            .filter(|(_, slot)| {
                let g = slot.lock();
                g.state != JobState::Queued
                    && g.state != JobState::Running
                    && now_ms >= g.expires_at_unix_ms
            })
            .map(|(_, slot)| slot.clone())
            .collect();
        for slot in expired {
            let snapshot = {
                let mut g = slot.lock();
                if g.state == JobState::Released {
                    None
                } else {
                    free_retained_locked(self, &mut g);
                    finalize_metrics_locked(&mut g);
                    g.result_available = false;
                    Some(JobStatus {
                        job_id: slot.id.clone(),
                        request_id: g.request_id.clone(),
                        format: g.format.clone(),
                        state: g.state,
                        compute_state: g.compute_state,
                        delivery_state: g.delivery_state,
                        cancel_requested: g.cancel_requested,
                        terminal: g.terminal.clone(),
                        previous_state: g.previous_state,
                        progress: g.progress.clone(),
                        total_changes: None,
                        available_changes: 0,
                        changes_truncated: false,
                        result_available: false,
                        expired: true,
                        expires_at_unix_ms: g.expires_at_unix_ms,
                        result: None,
                        metrics: g.metrics.clone(),
                    })
                }
            };
            slot.cv.notify_all();
            registry.slots.remove(&slot.id);
            if let Some(status) = snapshot {
                if self.config.tombstones > 0 {
                    while registry.tombstones.len() >= self.config.tombstones {
                        registry.tombstones.pop_front();
                    }
                    registry.tombstones.push_back((slot.id.clone(), status));
                }
            }
        }
    }
}

/// Exclusive owner of the worker join handles. Only [`JobRuntime`] holds this
/// (through `Arc<RuntimeOwner>`); worker threads and [`JobHandle`] only ever
/// see [`RuntimeShared`].
struct RuntimeOwner {
    shared: Arc<RuntimeShared>,
    workers: Mutex<Vec<std::thread::JoinHandle<()>>>,
}

impl RuntimeOwner {
    fn stop_workers(&self) -> usize {
        self.shared.cancel_all_slots();
        let handles: Vec<std::thread::JoinHandle<()>> = {
            let mut workers = self.workers.lock().unwrap_or_else(|p| p.into_inner());
            std::mem::take(&mut *workers)
        };
        let current = std::thread::current().id();
        let mut joined = 0usize;
        for handle in handles {
            // A worker thread dropping the runtime must never join itself:
            // `JoinHandle::join` from its own thread aborts with EDEADLK
            // (AUD-001). Such handles are detached; the worker is exiting
            // anyway and the process tears the thread down.
            if handle.thread().id() != current {
                let _ = handle.join();
                joined += 1;
            }
        }
        joined
    }
}

impl Drop for RuntimeOwner {
    fn drop(&mut self) {
        let joined = self.stop_workers();
        self.shared
            .joined_workers
            .fetch_add(joined, Ordering::SeqCst);
        self.shared.live_workers.store(0, Ordering::SeqCst);
    }
}

struct JobMeter {
    slot: Arc<Slot>,
}

impl RunnerMeter for JobMeter {
    fn charge_read(&self, bytes: u64) -> Result<(), ()> {
        let mut g = self.slot.lock();
        g.metrics.bytes_read_total = g.metrics.bytes_read_total.saturating_add(bytes);
        let over_total = g
            .options
            .max_total_read_bytes
            .is_some_and(|max| g.metrics.bytes_read_total > max);
        let over_snapshot = g
            .options
            .max_snapshot_hash_bytes
            .is_some_and(|max| g.metrics.snapshot_bytes_hashed > max);
        if over_total || over_snapshot {
            Err(())
        } else {
            Ok(())
        }
    }
    fn add_snapshot_bytes(&self, bytes: u64) {
        let mut g = self.slot.lock();
        g.metrics.snapshot_bytes_hashed = g.metrics.snapshot_bytes_hashed.saturating_add(bytes);
    }
    fn add_chunk(&self, after_cancel: bool) {
        if after_cancel {
            let mut g = self.slot.lock();
            g.metrics.chunks_after_cancel = g.metrics.chunks_after_cancel.saturating_add(1);
        }
    }
}

fn error_with_field(code: SdkErrorCode, message: impl Into<String>, field: &str) -> SdkError {
    SdkError::new(code, message).with_field(field)
}

fn error_with_side_path(
    code: SdkErrorCode,
    message: impl Into<String>,
    side: Side,
    path: &str,
    field: &str,
) -> SdkError {
    let mut error = SdkError::new(code, message).with_field(field);
    error.side = Some(side);
    error.path = Some(path.to_string());
    error
}

fn queue_full_error(message: &str) -> SdkError {
    error_with_field(SdkErrorCode::QueueFull, message, "queue")
}

/// Runtime for in-process comparison jobs.
#[derive(Clone)]
pub struct JobRuntime {
    inner: Arc<RuntimeShared>,
    owner: Option<Arc<RuntimeOwner>>,
}

impl JobRuntime {
    /// Create a runtime with the system wall clock.
    pub fn new(config: JobConfig) -> Result<Self, SdkError> {
        Self::with_clock(config, Arc::new(SystemClock))
    }

    /// Create a runtime with an injected clock (tests/evidence).
    pub fn with_clock(config: JobConfig, clock: Arc<dyn JobClock>) -> Result<Self, SdkError> {
        let shared = Arc::new(RuntimeShared {
            config: config.clone(),
            clock,
            next_seq: AtomicU64::new(0),
            registry: Mutex::new(Registry {
                slots: BTreeMap::new(),
                tombstones: VecDeque::new(),
            }),
            queue: Arc::new((
                Mutex::new(QueueState {
                    jobs: VecDeque::new(),
                }),
                Condvar::new(),
            )),
            shutdown: Arc::new(AtomicBool::new(false)),
            spawned_workers: AtomicUsize::new(0),
            joined_workers: AtomicUsize::new(0),
            live_workers: AtomicUsize::new(0),
            queue_high_water: AtomicUsize::new(0),
            peak_queue_depth: AtomicUsize::new(0),
            accounted_bytes: AtomicU64::new(0),
            peak_accounted_bytes: AtomicU64::new(0),
            streams_active: Arc::new(AtomicUsize::new(0)),
        });
        let owner = Arc::new(RuntimeOwner {
            shared: shared.clone(),
            workers: Mutex::new(Vec::new()),
        });
        let mut handles = Vec::new();
        for index in 0..config.workers {
            let weak = Arc::downgrade(&shared);
            match std::thread::Builder::new()
                .name(format!("diff-job-worker-{index}"))
                .spawn(move || worker_loop(weak))
            {
                Ok(handle) => {
                    shared.spawned_workers.fetch_add(1, Ordering::SeqCst);
                    shared.live_workers.fetch_add(1, Ordering::SeqCst);
                    handles.push(handle);
                }
                Err(error) => {
                    shared.shutdown.store(true, Ordering::SeqCst);
                    shared.notify_queue_all();
                    let current = std::thread::current().id();
                    for handle in handles {
                        if handle.thread().id() != current {
                            let _ = handle.join();
                        }
                    }
                    shared.live_workers.store(0, Ordering::SeqCst);
                    return Err(SdkError::new(
                        SdkErrorCode::WorkerPanicked,
                        format!("failed to spawn job worker: {error}"),
                    ));
                }
            }
        }
        *owner.workers.lock().unwrap_or_else(|p| p.into_inner()) = handles;
        Ok(Self {
            inner: shared,
            owner: Some(owner),
        })
    }

    /// Submit a request using runtime hooks disabled.
    pub fn submit(&self, request: SdkRequest, options: JobOptions) -> Result<JobHandle, SdkError> {
        self.submit_with_hooks(request, options, None)
    }

    /// Submit a request with optional deterministic test hooks.
    pub fn submit_with_hooks(
        &self,
        request: SdkRequest,
        options: JobOptions,
        hooks: Option<Arc<dyn JobHooks>>,
    ) -> Result<JobHandle, SdkError> {
        if self.inner.shutdown.load(Ordering::SeqCst) {
            return Err(queue_full_error("job runtime is shut down"));
        }
        if self.inner.worker_count() == 0 || self.inner.config.queue_capacity == 0 {
            return Err(queue_full_error(
                "job runtime has zero workers or zero queue capacity",
            ));
        }
        let request_id = crate::types::usable_request_id(&request.request.request_id);
        let format = request.format.clone();

        let mut registry = self.inner.lock_registry();
        let mut queue = self.inner.lock_queue();
        if self.inner.shutdown.load(Ordering::SeqCst) {
            return Err(queue_full_error("job runtime is shut down"));
        }
        if queue.jobs.len() >= self.inner.config.queue_capacity {
            return Err(queue_full_error("job queue is full"));
        }
        // AUD-017: lazily sweep expired terminal jobs before enforcing the
        // bounded-registry limits, so TTL-elapsed slots never leak retained
        // payloads or block new submissions.
        let now_ms = self.inner.clock.now_unix_ms();
        self.inner.sweep_expired_locked(now_ms, &mut registry);
        let retained_bytes_total = registry
            .slots
            .values()
            .map(|slot| slot.lock().accounted_bytes)
            .sum::<u64>();
        if registry.slots.len() >= self.inner.config.max_retained_jobs {
            return Err(queue_full_error(
                "retained job registry reached max_retained_jobs",
            ));
        }
        if retained_bytes_total.saturating_add(estimate_request_bytes(&request))
            >= self.inner.config.max_retained_bytes
        {
            return Err(queue_full_error(
                "retained job bytes reached max_retained_bytes",
            ));
        }

        let sequence = self.inner.next_seq.fetch_add(1, Ordering::SeqCst) + 1;
        let job_id = format!("job-{sequence}");
        let ttl = options.ttl_ms.unwrap_or(self.inner.config.default_ttl_ms);
        let expires_at_unix_ms = self.inner.clock.now_unix_ms().saturating_add(ttl);
        let page_limit = options.page.unwrap_or(self.inner.config.default_page);
        let token = CancelToken::new(options.deadline_ms);
        let stream_channel = options.stream.as_ref().map(|stream| {
            let capacity = if stream.capacity == 0 {
                self.inner.config.default_stream_capacity.max(1)
            } else {
                stream.capacity
            };
            Arc::new(StreamChannel::new(capacity))
        });
        if stream_channel.is_some() {
            self.inner.streams_active.fetch_add(1, Ordering::SeqCst);
        }
        let slot = Arc::new(Slot {
            id: job_id.clone(),
            token,
            stream: stream_channel.clone(),
            hooks,
            queue: self.inner.queue.clone(),
            streams_active: self.inner.streams_active.clone(),
            releasing: AtomicBool::new(false),
            cv: Condvar::new(),
            page_lock: Mutex::new(()),
            inner: Mutex::new(SlotInner {
                request,
                options,
                state: JobState::Queued,
                compute_state: JobState::Queued,
                delivery_state: DeliveryState::NotStarted,
                cancel_requested: false,
                disconnect_requested: false,
                terminal: None,
                previous_state: None,
                request_id,
                format,
                paged: None,
                summary: None,
                progress: ConsumptionProgress::default(),
                metrics: JobMetrics::default(),
                expires_at_unix_ms,
                queued_at: Instant::now(),
                started_at: None,
                cancel_requested_at: None,
                stale: false,
                page_limit,
                accounted_bytes: 0,
                result_available: false,
            }),
        });
        registry.slots.insert(job_id, slot.clone());
        queue.jobs.push_back(slot.clone());
        let queued = queue.jobs.len();
        let active = registry
            .slots
            .values()
            .filter(|slot| matches!(slot.lock().state, JobState::Queued | JobState::Running))
            .count();
        self.inner
            .queue_high_water
            .fetch_max(queued, Ordering::SeqCst);
        self.inner
            .peak_queue_depth
            .fetch_max(active, Ordering::SeqCst);
        drop(queue);
        drop(registry);
        self.inner.notify_queue();

        let stream = stream_channel.map(|channel| JobStream {
            channel,
            slot: Arc::downgrade(&slot),
        });
        Ok(JobHandle {
            inner: self.inner.clone(),
            slot,
            stream,
        })
    }

    /// Query job status by id.
    pub fn status(&self, job_id: &str) -> Result<JobStatus, SdkError> {
        let mut registry = self.inner.lock_registry();
        // AUD-017: lazy TTL sweep keeps expired jobs from leaking retained
        // payloads between submissions.
        let now_ms = self.inner.clock.now_unix_ms();
        self.inner.sweep_expired_locked(now_ms, &mut registry);
        if let Some(slot) = registry.slots.get(job_id) {
            return Ok(self.build_status(slot));
        }
        if let Some((_, status)) = registry.tombstones.iter().find(|(id, _)| id == job_id) {
            let mut status = status.clone();
            status.expired = now_ms >= status.expires_at_unix_ms;
            return Ok(status);
        }
        Err(error_with_field(
            SdkErrorCode::JobNotFound,
            format!("unknown job `{job_id}`"),
            "job_id",
        ))
    }

    fn build_status(&self, slot: &Arc<Slot>) -> JobStatus {
        let channel_metrics = slot.stream.as_ref().map(|channel| {
            let g = channel.inner.lock().unwrap_or_else(|p| p.into_inner());
            (g.blocked_sends, g.high_water, g.pages_sent, g.output_bytes)
        });
        let g = slot.lock();
        let mut metrics = g.metrics.clone();
        if let Some((blocked, high, pages, output)) = channel_metrics {
            metrics.blocked_stream_sends = metrics.blocked_stream_sends.max(blocked);
            metrics.stream_channel_high_water = metrics.stream_channel_high_water.max(high as u64);
            metrics.pages_served = metrics.pages_served.max(pages);
            metrics.output_bytes = metrics.output_bytes.max(output);
        }
        let expired = self.inner.clock.now_unix_ms() >= g.expires_at_unix_ms;
        let result = if g.result_available {
            g.summary.clone()
        } else {
            None
        };
        JobStatus {
            job_id: slot.id.clone(),
            request_id: g.request_id.clone(),
            format: g.format.clone(),
            state: g.state,
            compute_state: g.compute_state,
            delivery_state: g.delivery_state,
            cancel_requested: g.cancel_requested,
            terminal: g.terminal.clone(),
            previous_state: g.previous_state,
            progress: g.progress.clone(),
            total_changes: g.total_changes(),
            available_changes: g.available_changes(),
            changes_truncated: g.changes_truncated(),
            result_available: g.result_available,
            expired,
            expires_at_unix_ms: g.expires_at_unix_ms,
            result,
            metrics,
        }
    }

    /// Serve one page from a completed job.
    pub fn next_page(&self, request: &PageRequest) -> Result<PageResponse, SdkError> {
        let slot = {
            let mut registry = self.inner.lock_registry();
            // AUD-017: lazy TTL sweep also runs here so paging never keeps an
            // expired job's retained payload alive.
            let now_ms = self.inner.clock.now_unix_ms();
            self.inner.sweep_expired_locked(now_ms, &mut registry);
            if let Some(slot) = registry.slots.get(&request.job_id) {
                slot.clone()
            } else if let Some((_, status)) = registry
                .tombstones
                .iter()
                .find(|(id, _)| id == &request.job_id)
            {
                if status.state != JobState::Released && status.expired {
                    return Err(if request.cursor.is_some() {
                        error_with_field(
                            SdkErrorCode::CursorExpired,
                            "job/cursor validity window expired",
                            "cursor",
                        )
                    } else {
                        error_with_field(
                            SdkErrorCode::JobExpired,
                            "job validity window expired",
                            "job_id",
                        )
                    });
                }
                return Err(error_with_field(
                    SdkErrorCode::JobReleased,
                    format!("job `{}` was released; handle is closed", request.job_id),
                    "job_id",
                ));
            } else {
                return Err(error_with_field(
                    SdkErrorCode::JobNotFound,
                    format!("unknown job `{}`", request.job_id),
                    "job_id",
                ));
            }
        };
        let _page_guard = slot.page_lock.lock().unwrap_or_else(|p| p.into_inner());
        let wait_deadline = Instant::now() + Duration::from_millis(request.wait_ms);
        let mut g = slot.lock();
        if g.stale {
            return Err(error_with_field(
                SdkErrorCode::StaleRevision,
                "bound input revision changed since job creation",
                "binding",
            ));
        }
        match g.state {
            JobState::Released => {
                return Err(error_with_field(
                    SdkErrorCode::JobReleased,
                    format!("job `{}` was released", request.job_id),
                    "job_id",
                ));
            }
            JobState::Cancelled | JobState::TimedOut => {
                return Err(error_with_field(
                    SdkErrorCode::JobCancelled,
                    format!("job `{}` is not available", request.job_id),
                    "job_id",
                ));
            }
            _ => {}
        }
        let now_ms = self.inner.clock.now_unix_ms();
        if now_ms >= g.expires_at_unix_ms {
            return Err(if request.cursor.is_some() {
                error_with_field(
                    SdkErrorCode::CursorExpired,
                    "job/cursor validity window expired",
                    "cursor",
                )
            } else {
                error_with_field(
                    SdkErrorCode::JobExpired,
                    "job validity window expired",
                    "job_id",
                )
            });
        }
        while matches!(g.state, JobState::Queued | JobState::Running) {
            if request.wait_ms == 0 || Instant::now() >= wait_deadline {
                return Err(error_with_field(
                    SdkErrorCode::JobNotReady,
                    format!("job `{}` is not ready", request.job_id),
                    "job_id",
                ));
            }
            let remaining = wait_deadline.saturating_duration_since(Instant::now());
            let wait = remaining.min(Duration::from_millis(25));
            let (next, _) = slot
                .cv
                .wait_timeout(g, wait)
                .unwrap_or_else(|p| p.into_inner());
            g = next;
            let now_ms = self.inner.clock.now_unix_ms();
            if now_ms >= g.expires_at_unix_ms {
                return Err(if request.cursor.is_some() {
                    error_with_field(
                        SdkErrorCode::CursorExpired,
                        "job/cursor validity window expired",
                        "cursor",
                    )
                } else {
                    error_with_field(
                        SdkErrorCode::JobExpired,
                        "job validity window expired",
                        "job_id",
                    )
                });
            }
        }
        match g.state {
            JobState::Cancelled | JobState::TimedOut => Err(error_with_field(
                SdkErrorCode::JobCancelled,
                format!(
                    "job `{}` is not available: state is {:?}",
                    request.job_id, g.state
                ),
                "job_id",
            )),
            JobState::Completed | JobState::Failed | JobState::Stale => {
                let state = g.state;
                if state == JobState::Completed {
                    // Re-read Files inputs to detect content drift even when
                    // size and mtime are unchanged. The bounded re-read runs
                    // outside the slot mutex so status/cancel/release are not
                    // blocked; page_lock serializes pagination calls.
                    if let Some(paged) = g.paged.clone() {
                        let request_for_drift = g.request.clone();
                        // AUD-026: pass the slot's explicit user/disconnect
                        // cancellation signal so bounded drift re-read stays
                        // responsive to cancel/disconnect without tripping on
                        // an already-elapsed compute deadline after completion.
                        let drift_cancel = UserCancelOnly(slot.token.clone());
                        drop(g);
                        let drift_result =
                            check_files_drift(&request_for_drift, &paged.binding, &drift_cancel);
                        g = slot.lock();
                        if g.state == JobState::Released {
                            return Err(error_with_field(
                                SdkErrorCode::JobReleased,
                                format!("job `{}` was released", request.job_id),
                                "job_id",
                            ));
                        }
                        if g.state == JobState::Cancelled || g.state == JobState::TimedOut {
                            return Err(error_with_field(
                                SdkErrorCode::JobCancelled,
                                format!("job `{}` is not available", request.job_id),
                                "job_id",
                            ));
                        }
                        if let Err(error) = drift_result {
                            if error.code == SdkErrorCode::StaleRevision {
                                g.stale = true;
                                g.compute_state = JobState::Stale;
                                g.state = JobState::Stale;
                                g.terminal = Some(TerminalReason::InputStale);
                                g.result_available = false;
                                slot.cv.notify_all();
                            }
                            return Err(error);
                        }
                    }
                }
                let paged = match g.paged.clone() {
                    Some(paged) => paged,
                    None => {
                        return self.empty_terminal_page(&slot, request, &mut g);
                    }
                };
                let now_ms = self.inner.clock.now_unix_ms();
                let expires_at_ms = g.expires_at_unix_ms;
                let mut progress = g.progress.clone();
                let mut effective = request.clone();
                if effective.limit.is_none() {
                    effective.limit = Some(g.page_limit);
                }
                let response = next_page_from_result(
                    &paged,
                    &effective,
                    now_ms,
                    expires_at_ms,
                    &mut progress,
                )?;
                g.progress = progress;
                g.metrics.pages_served = g.metrics.pages_served.saturating_add(1);
                g.metrics.output_bytes = g
                    .metrics
                    .output_bytes
                    .saturating_add(response.page.returned_bytes);
                slot.cv.notify_all();
                Ok(response)
            }
            JobState::Released | JobState::Queued | JobState::Running => Err(error_with_field(
                SdkErrorCode::JobNotFound,
                "job state is not pageable",
                "job_id",
            )),
        }
    }

    fn empty_terminal_page(
        &self,
        slot: &Arc<Slot>,
        request: &PageRequest,
        g: &mut SlotInner,
    ) -> Result<PageResponse, SdkError> {
        let limit = request.limit.unwrap_or(g.page_limit);
        if limit.max_items == 0 {
            return Err(error_with_field(
                SdkErrorCode::InvalidRequest,
                "page limit max_items must be at least 1",
                "limit.max_items",
            ));
        }
        if limit.max_bytes == 0 {
            let mut error = SdkError::new(
                SdkErrorCode::LimitExceeded,
                "page byte budget 0 is too small for any item",
            )
            .with_field("limit.max_bytes");
            error.limit = Some(LimitKind::ReturnBytes);
            return Err(error);
        }
        if request.cursor.is_some() {
            return Err(error_with_field(
                SdkErrorCode::InvalidCursor,
                "cursor is not valid: this terminal result has no paged items",
                "cursor",
            ));
        }
        let mut progress = g.progress.clone();
        if progress.state == ConsumptionState::NotStarted
            || (progress.state == ConsumptionState::Stopped
                && !progress.drained
                && progress.pages_served == 0)
        {
            progress.pages_served = progress.pages_served.saturating_add(1);
            progress.state = ConsumptionState::Drained;
            progress.drained = true;
        }
        g.progress = progress.clone();
        let status = g.summary.as_ref().map(|summary| summary.status).unwrap_or(
            if g.state == JobState::Stale || g.compute_state == JobState::Stale {
                ResponseStatus::Stale
            } else {
                ResponseStatus::Failed
            },
        );
        Ok(PageResponse {
            schema_version: SCHEMA_VERSION.to_string(),
            job_id: slot.id.clone(),
            request_id: g.request_id.clone(),
            status,
            read_only: true,
            applicable: false,
            cursor_provided: false,
            page: Page {
                order_version: PAGE_ORDER_VERSION.to_string(),
                start_ordinal: 0,
                end_ordinal_exclusive: 0,
                items: Vec::new(),
                returned_bytes: 0,
                limit_applied: limit,
                budget_truncated: false,
                next_cursor: None,
                has_more: false,
            },
            total_changes: Some(0),
            available_changes: 0,
            changes_truncated: false,
            coverage_state: CoverageState::None,
            progress,
        })
    }

    /// Request cancellation and optionally wait for the terminal state.
    pub fn cancel(&self, job_id: &str, wait_ms: u64) -> Result<CancelReceipt, SdkError> {
        let slot = {
            let registry = self.inner.lock_registry();
            if let Some(slot) = registry.slots.get(job_id) {
                slot.clone()
            } else if let Some((_, status)) =
                registry.tombstones.iter().find(|(id, _)| id == job_id)
            {
                if status.state != JobState::Released && status.expired {
                    return Ok(CancelReceipt {
                        job_id: job_id.to_string(),
                        outcome: CancelOutcome::AlreadyTerminal {
                            state: status.state,
                        },
                        state: status.state,
                        cancel_requested: status.cancel_requested,
                        terminal: status.terminal.clone(),
                    });
                }
                return Err(error_with_field(
                    SdkErrorCode::JobReleased,
                    format!("job `{job_id}` was released; handle is closed"),
                    "job_id",
                ));
            } else {
                return Err(error_with_field(
                    SdkErrorCode::JobNotFound,
                    format!("unknown job `{job_id}`"),
                    "job_id",
                ));
            }
        };
        let mut g = slot.lock();
        match g.state {
            JobState::Released => Err(error_with_field(
                SdkErrorCode::JobReleased,
                format!("job `{job_id}` was released"),
                "job_id",
            )),
            JobState::Completed | JobState::Failed | JobState::Stale | JobState::TimedOut => {
                Ok(CancelReceipt {
                    job_id: job_id.to_string(),
                    outcome: CancelOutcome::AlreadyTerminal { state: g.state },
                    state: g.state,
                    cancel_requested: g.cancel_requested,
                    terminal: g.terminal.clone(),
                })
            }
            JobState::Cancelled => Ok(CancelReceipt {
                job_id: job_id.to_string(),
                outcome: CancelOutcome::AlreadyCancelled,
                state: JobState::Cancelled,
                cancel_requested: g.cancel_requested,
                terminal: g.terminal.clone(),
            }),
            JobState::Queued => {
                g.cancel_requested = true;
                g.cancel_requested_at = Some(Instant::now());
                g.state = JobState::Cancelled;
                g.compute_state = JobState::Cancelled;
                g.terminal = Some(if self.inner.shutdown.load(Ordering::SeqCst) {
                    TerminalReason::RuntimeShutdown
                } else {
                    TerminalReason::UserCancelled
                });
                g.delivery_state = if slot.stream.is_some() {
                    DeliveryState::AbortedCancelled
                } else {
                    DeliveryState::NotStarted
                };
                g.progress.state = ConsumptionState::Stopped;
                g.metrics.polls_until_terminal = Some(1);
                g.metrics.cancel_latency_ns = g
                    .cancel_requested_at
                    .map(|at| at.elapsed().as_nanos() as u64);
                slot.token.cancel();
                let terminal = g.terminal.clone();
                let cancel_requested = g.cancel_requested;
                drop(g);
                remove_from_queue(&self.inner, job_id);
                if let Some(ch) = &slot.stream {
                    let mut error = SdkError::new(
                        SdkErrorCode::JobCancelled,
                        format!("job `{job_id}` was cancelled before execution"),
                    );
                    error.code = SdkErrorCode::JobCancelled;
                    send_terminal_stream_event(
                        ch,
                        StreamEvent::Failed {
                            job_id: job_id.to_string(),
                            error,
                            delivered_items: 0,
                            remaining_items: 0,
                        },
                    );
                    deactivate_stream(&self.inner, ch);
                    ch.close_sender();
                }
                slot.cv.notify_all();
                Ok(CancelReceipt {
                    job_id: job_id.to_string(),
                    outcome: CancelOutcome::Cancelled,
                    state: JobState::Cancelled,
                    cancel_requested,
                    terminal,
                })
            }
            JobState::Running => {
                if g.cancel_requested {
                    return Ok(CancelReceipt {
                        job_id: job_id.to_string(),
                        outcome: CancelOutcome::AlreadyCancelled,
                        state: g.state,
                        cancel_requested: true,
                        terminal: g.terminal.clone(),
                    });
                }
                g.cancel_requested = true;
                g.cancel_requested_at = Some(Instant::now());
                slot.token.cancel();
                let wait_deadline = Instant::now() + Duration::from_millis(wait_ms);
                loop {
                    if g.state != JobState::Running {
                        let state = g.state;
                        let terminal = g.terminal.clone();
                        if state == JobState::Cancelled {
                            return Ok(CancelReceipt {
                                job_id: job_id.to_string(),
                                outcome: CancelOutcome::Cancelled,
                                state,
                                cancel_requested: true,
                                terminal,
                            });
                        }
                        if state == JobState::Released {
                            return Err(error_with_field(
                                SdkErrorCode::JobReleased,
                                format!("job `{job_id}` was released"),
                                "job_id",
                            ));
                        }
                        // The job reached a non-cancelled terminal state
                        // before the cancellation took effect; a late cancel
                        // must not invalidate or relabel it.
                        g.cancel_requested = false;
                        g.cancel_requested_at = None;
                        return Ok(CancelReceipt {
                            job_id: job_id.to_string(),
                            outcome: CancelOutcome::AlreadyTerminal { state },
                            state,
                            cancel_requested: false,
                            terminal,
                        });
                    }
                    if wait_ms == 0 || Instant::now() >= wait_deadline {
                        return Ok(CancelReceipt {
                            job_id: job_id.to_string(),
                            outcome: CancelOutcome::Requested,
                            state: g.state,
                            cancel_requested: true,
                            terminal: g.terminal.clone(),
                        });
                    }
                    let remaining = wait_deadline.saturating_duration_since(Instant::now());
                    let (next, _) = slot
                        .cv
                        .wait_timeout(g, remaining.min(Duration::from_millis(25)))
                        .unwrap_or_else(|p| p.into_inner());
                    g = next;
                }
            }
        }
    }

    /// Release a job, stopping it if needed and freeing retained resources.
    pub fn release(&self, job_id: &str) -> Result<ReleaseReceipt, SdkError> {
        let slot = {
            let mut registry = self.inner.lock_registry();
            if let Some(slot) = registry.slots.get(job_id) {
                slot.clone()
            } else if let Some((_, status)) =
                registry.tombstones.iter_mut().find(|(id, _)| id == job_id)
            {
                if status.state != JobState::Released && status.expired {
                    let previous_state = status.state;
                    let terminal = status.terminal.clone();
                    status.previous_state = Some(previous_state);
                    status.state = JobState::Released;
                    status.compute_state = JobState::Released;
                    status.delivery_state = DeliveryState::Released;
                    return Ok(ReleaseReceipt {
                        job_id: job_id.to_string(),
                        released: true,
                        previous_state,
                        terminal,
                        freed_bytes: 0,
                    });
                }
                return Err(error_with_field(
                    SdkErrorCode::AlreadyReleased,
                    format!("job `{job_id}` was already released"),
                    "job_id",
                ));
            } else {
                return Err(error_with_field(
                    SdkErrorCode::JobNotFound,
                    format!("unknown job `{job_id}`"),
                    "job_id",
                ));
            }
        };
        if slot.releasing.swap(true, Ordering::SeqCst) {
            return Err(error_with_field(
                SdkErrorCode::AlreadyReleased,
                format!("job `{job_id}` is already being released"),
                "job_id",
            ));
        }
        let mut g = slot.lock();
        if g.state == JobState::Released {
            return Err(error_with_field(
                SdkErrorCode::AlreadyReleased,
                format!("job `{job_id}` was already released"),
                "job_id",
            ));
        }
        if g.state == JobState::Queued {
            g.cancel_requested = true;
            g.cancel_requested_at = Some(Instant::now());
            g.state = JobState::Cancelled;
            g.compute_state = JobState::Cancelled;
            g.terminal = Some(TerminalReason::UserCancelled);
            g.progress.state = ConsumptionState::Stopped;
            slot.token.cancel();
            drop(g);
            remove_from_queue(&self.inner, job_id);
            slot.cv.notify_all();
            g = slot.lock();
        } else if g.state == JobState::Running {
            g.cancel_requested = true;
            if g.cancel_requested_at.is_none() {
                g.cancel_requested_at = Some(Instant::now());
            }
            slot.token.cancel();
            // AUD-016: honor the caller's configured wait window exactly;
            // there is no hardcoded minimum floor.
            let wait_limit =
                Instant::now() + Duration::from_millis(self.inner.config.default_cancel_wait_ms);
            while g.state == JobState::Running && Instant::now() < wait_limit {
                let remaining = wait_limit.saturating_duration_since(Instant::now());
                let (next, _) = slot
                    .cv
                    .wait_timeout(g, remaining.min(Duration::from_millis(25)))
                    .unwrap_or_else(|p| p.into_inner());
                g = next;
            }
            if g.state == JobState::Running {
                // Bounded release: stop waiting for a non-cooperative worker
                // and mark the slot released so its registry entry and
                // retained resources are freed now.
                g.terminal.get_or_insert(TerminalReason::UserCancelled);
                g.progress.state = ConsumptionState::Stopped;
            }
        }
        let previous_state = g.state;
        let terminal = g.terminal.clone();
        let freed_bytes = g.accounted_bytes;
        let next_state = JobState::Released;
        let snapshot = {
            let expired = self.inner.clock.now_unix_ms() >= g.expires_at_unix_ms;
            JobStatus {
                job_id: slot.id.clone(),
                request_id: g.request_id.clone(),
                format: g.format.clone(),
                state: next_state,
                compute_state: next_state,
                delivery_state: DeliveryState::Released,
                cancel_requested: g.cancel_requested,
                terminal: terminal.clone(),
                previous_state: Some(previous_state),
                progress: {
                    let mut p = g.progress.clone();
                    p.state = ConsumptionState::Stopped;
                    p
                },
                total_changes: g.total_changes(),
                available_changes: 0,
                changes_truncated: g.changes_truncated(),
                result_available: false,
                expired,
                expires_at_unix_ms: g.expires_at_unix_ms,
                result: None,
                metrics: {
                    let mut m = g.metrics.clone();
                    m.retained_bytes = 0;
                    m
                },
            }
        };
        g.previous_state = Some(previous_state);
        g.state = next_state;
        g.compute_state = next_state;
        g.delivery_state = DeliveryState::Released;
        g.paged = None;
        g.summary = None;
        g.result_available = false;
        g.accounted_bytes = 0;
        g.metrics.retained_bytes = 0;
        g.progress.state = ConsumptionState::Stopped;
        drop(g);
        if let Some(ch) = &slot.stream {
            ch.mark_receiver_closed();
            deactivate_stream(&self.inner, ch);
            ch.close_sender();
        }
        if freed_bytes > 0 {
            self.inner
                .accounted_bytes
                .fetch_sub(freed_bytes, Ordering::SeqCst);
        }
        {
            let mut registry = self.inner.lock_registry();
            registry.slots.remove(job_id);
            if self.inner.config.tombstones > 0 {
                while registry.tombstones.len() >= self.inner.config.tombstones {
                    registry.tombstones.pop_front();
                }
                registry
                    .tombstones
                    .push_back((job_id.to_string(), snapshot));
            }
        }
        slot.cv.notify_all();
        safe_on_phase(&slot, JobPhase::Released);
        Ok(ReleaseReceipt {
            job_id: job_id.to_string(),
            released: true,
            previous_state,
            terminal,
            freed_bytes,
        })
    }

    /// Runtime counters snapshot.
    pub fn snapshot(&self) -> RuntimeSnapshot {
        let registry = self.inner.lock_registry();
        let queue = self.inner.lock_queue();
        let active_jobs = registry
            .slots
            .values()
            .filter(|slot| matches!(slot.lock().state, JobState::Queued | JobState::Running))
            .count();
        RuntimeSnapshot {
            active_jobs,
            retained_jobs: registry.slots.len() + registry.tombstones.len(),
            tombstones: registry.tombstones.len(),
            queued: queue.jobs.len(),
            queue_capacity: self.inner.config.queue_capacity,
            queue_high_water: self.inner.queue_high_water.load(Ordering::SeqCst),
            peak_queue_depth: self.inner.peak_queue_depth.load(Ordering::SeqCst),
            live_workers: self.inner.live_workers.load(Ordering::SeqCst),
            spawned_workers: self.inner.spawned_workers.load(Ordering::SeqCst),
            joined_workers: self.inner.joined_workers.load(Ordering::SeqCst),
            accounted_bytes: self.inner.accounted_bytes.load(Ordering::SeqCst),
            peak_accounted_bytes: self.inner.peak_accounted_bytes.load(Ordering::SeqCst),
            streams_active: self.inner.streams_active.load(Ordering::SeqCst),
        }
    }

    /// Stop all jobs and join worker threads.
    pub fn shutdown(self) -> ShutdownReport {
        // AUD-032 ordering: broadcast cancellation and wake blocked stream
        // producers FIRST, so every worker observes shutdown, settles its job
        // into a terminal state and publishes the terminal Failed event while
        // channels are still open. Only then are senders closed and workers
        // joined; consumers therefore see Failed(JobCancelled), never a
        // premature Disconnected.
        self.inner.cancel_all_slots();
        let slots: Vec<Arc<Slot>> = {
            let registry = self.inner.lock_registry();
            registry.slots.values().cloned().collect()
        };
        let mut cancelled = 0usize;
        for slot in &slots {
            let mut g = slot.lock();
            if matches!(g.state, JobState::Queued | JobState::Running) {
                if g.state == JobState::Queued {
                    g.state = JobState::Cancelled;
                    g.compute_state = JobState::Cancelled;
                    g.terminal = Some(TerminalReason::RuntimeShutdown);
                    g.progress.state = ConsumptionState::Stopped;
                }
                g.cancel_requested = true;
                cancelled += 1;
            }
            slot.cv.notify_all();
        }
        drop(slots);
        let joined = self
            .owner
            .as_ref()
            .map(|owner| owner.stop_workers())
            .unwrap_or(0);
        self.inner
            .joined_workers
            .fetch_add(joined, Ordering::SeqCst);
        self.inner.live_workers.store(0, Ordering::SeqCst);
        // Workers have exited: close every stream sender so consumers drain
        // queued events and then observe Disconnected.
        let registry = self.inner.lock_registry();
        for slot in registry.slots.values() {
            if let Some(channel) = &slot.stream {
                deactivate_stream(&self.inner, channel);
                channel.close_sender();
            }
        }
        let remaining_jobs = registry
            .slots
            .values()
            .filter(|slot| matches!(slot.lock().state, JobState::Queued | JobState::Running))
            .count();
        let live_workers = self.inner.live_workers.load(Ordering::SeqCst);
        ShutdownReport {
            cancelled,
            joined_workers: joined,
            remaining_jobs,
            all_clean: remaining_jobs == 0 && live_workers == 0,
        }
    }
}

impl SlotInner {
    fn total_changes(&self) -> Option<u64> {
        self.paged
            .as_ref()
            .and_then(|paged| paged.total_changes)
            .or(Some(0))
    }
    fn available_changes(&self) -> u64 {
        self.paged
            .as_ref()
            .map(|paged| paged.items.len() as u64)
            .unwrap_or(0)
    }
    fn changes_truncated(&self) -> bool {
        self.paged
            .as_ref()
            .map(|paged| paged.changes_truncated)
            .unwrap_or(false)
    }
}

/// Handle to one submitted job.
pub struct JobHandle {
    inner: Arc<RuntimeShared>,
    slot: Arc<Slot>,
    stream: Option<JobStream>,
}

impl JobHandle {
    /// Job identifier.
    pub fn id(&self) -> &str {
        &self.slot.id
    }
    /// Query this job's status.
    pub fn status(&self) -> Result<JobStatus, SdkError> {
        JobRuntime::from_shared(self.inner.clone()).status(&self.slot.id)
    }
    /// Serve a page for this job. `request.job_id` is ignored and filled with
    /// this handle's id.
    pub fn next_page(&self, request: &PageRequest) -> Result<PageResponse, SdkError> {
        let mut request = request.clone();
        request.job_id = self.slot.id.clone();
        JobRuntime::from_shared(self.inner.clone()).next_page(&request)
    }
    /// Cancel this job.
    pub fn cancel(&self, wait_ms: u64) -> Result<CancelReceipt, SdkError> {
        JobRuntime::from_shared(self.inner.clone()).cancel(&self.slot.id, wait_ms)
    }
    /// Release this job.
    pub fn release(self) -> Result<ReleaseReceipt, SdkError> {
        JobRuntime::from_shared(self.inner.clone()).release(&self.slot.id)
    }
    /// Take the streaming receiver, when the job was created with stream
    /// options.
    pub fn take_stream(&mut self) -> Option<JobStream> {
        self.stream.take()
    }
    /// Simulate caller disconnect: cancel the job and drop any stream.
    pub fn disconnect(self) {
        let slot = self.slot.clone();
        let stream = self.stream;
        drop(stream);
        if !slot.token.disconnect_requested() {
            slot.mark_disconnected();
        }
    }
}

impl JobRuntime {
    /// Build a handle-facing runtime view from shared state only. The view
    /// never references worker join handles, so it can be created (and
    /// dropped) from any thread, including worker threads, without risking a
    /// self-join.
    fn from_shared(inner: Arc<RuntimeShared>) -> Self {
        // Non-owning view over `RuntimeShared`: `owner` is `None`, so dropping
        // this temporary view never triggers `RuntimeOwner::drop`, never sets
        // `shutdown`, and never touches worker join handles (AUD-001).
        Self { inner, owner: None }
    }
}

fn remove_from_queue(inner: &RuntimeShared, job_id: &str) {
    let mut queue = inner.lock_queue();
    let before = queue.jobs.len();
    queue.jobs.retain(|slot| slot.id != job_id);
    if queue.jobs.len() != before {
        inner.notify_queue();
    }
}

fn worker_loop(weak: Weak<RuntimeShared>) {
    loop {
        let (queue, shutdown) = match weak.upgrade() {
            Some(inner) => (inner.queue.clone(), inner.shutdown.clone()),
            None => break,
        };
        if shutdown.load(Ordering::SeqCst) {
            break;
        }
        let slot = {
            let mut q = queue.0.lock().unwrap_or_else(|p| p.into_inner());
            loop {
                if shutdown.load(Ordering::SeqCst) {
                    break None;
                }
                if let Some(slot) = q.jobs.pop_front() {
                    break Some(slot);
                }
                let (next, _) = queue
                    .1
                    .wait_timeout(q, Duration::from_millis(50))
                    .unwrap_or_else(|p| p.into_inner());
                q = next;
            }
        };
        if shutdown.load(Ordering::SeqCst) {
            break;
        }
        if let Some(slot) = slot {
            match weak.upgrade() {
                Some(inner) => {
                    let result =
                        catch_unwind(AssertUnwindSafe(|| run_job(inner.clone(), slot.clone())));
                    if result.is_err() {
                        panic_finalize(&inner, &slot);
                    }
                }
                None => break,
            }
        }
    }
    if let Some(inner) = weak.upgrade() {
        inner.live_workers.fetch_sub(1, Ordering::SeqCst);
    }
}
fn classify_response(
    response: &CompareResponse,
    token: &CancelToken,
    shutdown: &AtomicBool,
) -> (JobState, TerminalReason) {
    match response.status {
        ResponseStatus::Completed | ResponseStatus::Partial => {
            (JobState::Completed, TerminalReason::Completed)
        }
        ResponseStatus::Stale => (JobState::Stale, TerminalReason::InputStale),
        ResponseStatus::Cancelled => {
            if token.disconnect_requested() {
                (JobState::Cancelled, TerminalReason::CallerDisconnected)
            } else if token.user_cancelled() {
                if shutdown.load(Ordering::SeqCst) {
                    (JobState::Cancelled, TerminalReason::RuntimeShutdown)
                } else {
                    (JobState::Cancelled, TerminalReason::UserCancelled)
                }
            } else if token.deadline_passed() {
                (JobState::TimedOut, TerminalReason::DeadlineExceeded)
            } else {
                (JobState::Cancelled, TerminalReason::UserCancelled)
            }
        }
        ResponseStatus::Failed => {
            let (limit, code) = failure_detail(response);
            if let Some(limit) = limit {
                if limit == LimitKind::Time {
                    return (JobState::TimedOut, TerminalReason::TimeBudgetExhausted);
                }
                return (JobState::Failed, TerminalReason::ResourceLimit { limit });
            }
            if token.disconnect_requested() {
                return (JobState::Cancelled, TerminalReason::CallerDisconnected);
            }
            if token.user_cancelled() {
                return (
                    JobState::Cancelled,
                    if shutdown.load(Ordering::SeqCst) {
                        TerminalReason::RuntimeShutdown
                    } else {
                        TerminalReason::UserCancelled
                    },
                );
            }
            if token.deadline_passed() {
                (JobState::TimedOut, TerminalReason::DeadlineExceeded)
            } else {
                (
                    JobState::Failed,
                    TerminalReason::ExecutionFailure {
                        code: code.unwrap_or(SdkErrorCode::InvalidRequest),
                    },
                )
            }
        }
    }
}

fn failure_detail(response: &CompareResponse) -> (Option<LimitKind>, Option<SdkErrorCode>) {
    match &response.outcome {
        CompareOutcome::Pair { result } => result
            .errors
            .first()
            .map(|error| (error.limit, Some(SdkErrorCode::from(error.code))))
            .unwrap_or((None, None)),
        CompareOutcome::Error { error } => (error.limit, Some(error.code)),
        #[cfg(feature = "directory")]
        CompareOutcome::Directory { report } => report
            .request_errors
            .first()
            .map(|error| (error.limit, Some(SdkErrorCode::from(error.code))))
            .unwrap_or((None, Some(SdkErrorCode::ReadError))),
    }
}

fn build_summary(response: &CompareResponse, paged: &PagedResult) -> CompareResponse {
    let mut summary = response.clone();
    match &mut summary.outcome {
        CompareOutcome::Pair { result } => {
            let had_items = !paged.items.is_empty();
            result.changes.clear();
            // Summary keeps lightweight metadata only: `has_more` is set only
            // when the paged result actually holds items that remain to be
            // served (or the change array was truncated).
            if had_items || result.changes_truncated {
                result.has_more = true;
            }
        }
        #[cfg(feature = "directory")]
        CompareOutcome::Directory { report } => {
            // AUD-027: per-file `has_more`. Only subfiles whose own change
            // arrays were actually cleared get `has_more = true`; unchanged
            // (`Same`) subfiles must never advertise more pages.
            let changed_paths: std::collections::HashSet<String> = paged
                .items
                .iter()
                .map(|item| normalize_rel_for_summary(&item.path))
                .collect();
            for entry in &mut report.entries {
                if let diff_local::scan::PairOutcome::Compared { result, .. } = &mut entry.outcome {
                    let rel = normalize_rel_for_summary(&entry.rel);
                    let had_changes_for_file =
                        !result.changes.is_empty() || changed_paths.contains(&rel);
                    result.changes.clear();
                    result.has_more = had_changes_for_file || result.changes_truncated;
                }
            }
        }
        CompareOutcome::Error { .. } => {}
    }
    summary
}

/// Normalized relative path used to match directory page items back to their
/// report entry in [`build_summary`]. Directory paging stores normalized
/// relative paths (forward slashes), so entries are normalized the same way.
#[cfg(feature = "directory")]
fn normalize_rel_for_summary(path: &str) -> String {
    path.replace('\\', "/")
}

fn serialized_len<T: Serialize>(value: &T) -> u64 {
    serde_json::to_vec(value)
        .map(|bytes| bytes.len() as u64)
        .unwrap_or(0)
}

/// Conservative pre-admission estimate of the logical bytes an incoming
/// request will retain (AUD-017 bounded registry). Inline payloads are
/// measured directly; file/directory inputs contribute their declared
/// read-byte budget when known, otherwise a small fixed placeholder.
fn estimate_request_bytes(request: &SdkRequest) -> u64 {
    match &request.input {
        crate::types::CompareInput::Inline { left, right } => {
            (left.data.len() as u64).saturating_add(right.data.len() as u64)
        }
        crate::types::CompareInput::Files { .. }
        | crate::types::CompareInput::LocalDirectory { .. } => {
            request.request.limits.read_bytes.min(64 * 1024 * 1024)
        }
    }
}

fn computed_accounted(g: &SlotInner) -> u64 {
    let paged_bytes: u64 = g
        .paged
        .as_ref()
        .map(|paged| paged.items.iter().map(serialized_len).sum())
        .unwrap_or(0);
    let summary_bytes = g.summary.as_ref().map(serialized_len).unwrap_or(0);
    g.metrics
        .bytes_read_total
        .saturating_add(paged_bytes)
        .saturating_add(summary_bytes)
}

fn update_accounting_locked(inner: &RuntimeShared, g: &mut SlotInner) {
    let desired = computed_accounted(g);
    let total_after = if desired >= g.accounted_bytes {
        let delta = desired - g.accounted_bytes;
        inner.accounted_bytes.fetch_add(delta, Ordering::SeqCst) + delta
    } else {
        let delta = g.accounted_bytes - desired;
        inner.accounted_bytes.fetch_sub(delta, Ordering::SeqCst) - delta
    };
    g.accounted_bytes = desired;
    g.metrics.retained_bytes = desired;
    g.metrics.peak_accounted_bytes = g.metrics.peak_accounted_bytes.max(desired);
    inner
        .peak_accounted_bytes
        .fetch_max(total_after, Ordering::SeqCst);
}

fn free_retained_locked(inner: &RuntimeShared, g: &mut SlotInner) {
    if g.accounted_bytes > 0 {
        inner
            .accounted_bytes
            .fetch_sub(g.accounted_bytes, Ordering::SeqCst);
        g.accounted_bytes = 0;
    }
    g.metrics.retained_bytes = 0;
    g.paged = None;
    g.summary = None;
    g.result_available = false;
}

fn finalize_metrics_locked(g: &mut SlotInner) {
    if g.metrics.cancel_latency_ns.is_none() {
        if let Some(at) = g.cancel_requested_at {
            g.metrics.cancel_latency_ns = Some(at.elapsed().as_nanos() as u64);
            g.metrics.polls_until_terminal = Some(1);
        }
    }
    if g.metrics.run_ns.is_none() {
        if let Some(started) = g.started_at {
            g.metrics.run_ns = Some(started.elapsed().as_nanos() as u64);
        }
    }
}

fn safe_on_phase(slot: &Slot, phase: JobPhase) -> bool {
    if let Some(hooks) = &slot.hooks {
        catch_unwind(AssertUnwindSafe(|| hooks.on_phase(&slot.id, phase))).is_ok()
    } else {
        true
    }
}

fn terminal_error_locked(g: &SlotInner, state: JobState, reason: &TerminalReason) -> SdkError {
    if let Some(summary) = &g.summary {
        match &summary.outcome {
            CompareOutcome::Error { error } => return error.clone(),
            CompareOutcome::Pair { result } => {
                if let Some(error) = result.errors.first() {
                    let mut sdk =
                        SdkError::new(SdkErrorCode::from(error.code), error.message.clone());
                    sdk.side = error.side;
                    sdk.span = error.span;
                    sdk.limit = error.limit;
                    return sdk;
                }
            }
            #[cfg(feature = "directory")]
            CompareOutcome::Directory { report } => {
                if let Some(error) = report.request_errors.first() {
                    let mut sdk =
                        SdkError::new(SdkErrorCode::from(error.code), error.message.clone());
                    sdk.side = error.side;
                    sdk.span = error.span;
                    sdk.limit = error.limit;
                    return sdk;
                }
            }
        }
    }
    match reason {
        TerminalReason::DeadlineExceeded | TerminalReason::TimeBudgetExhausted => {
            let mut error =
                SdkError::new(SdkErrorCode::LimitExceeded, "job time budget was exhausted");
            error.limit = Some(LimitKind::Time);
            error
        }
        TerminalReason::ResourceLimit { limit } => {
            let mut error = SdkError::new(
                SdkErrorCode::LimitExceeded,
                format!("job stopped at resource limit {limit:?}"),
            );
            error.limit = Some(*limit);
            error
        }
        TerminalReason::ExecutionFailure { code } => {
            SdkError::new(*code, format!("job execution failed with {code}"))
        }
        TerminalReason::WorkerPanicked => {
            SdkError::new(SdkErrorCode::WorkerPanicked, "job worker panicked")
        }
        TerminalReason::InputStale => {
            SdkError::new(SdkErrorCode::StaleRevision, "job input revision is stale")
        }
        _ => {
            if state == JobState::Stale {
                SdkError::new(SdkErrorCode::StaleRevision, "job input revision is stale")
            } else {
                SdkError::new(SdkErrorCode::JobCancelled, "job did not complete")
            }
        }
    }
}

fn send_terminal_stream_event(channel: &StreamChannel, event: StreamEvent) {
    let mut g = channel.inner.lock().unwrap_or_else(|p| p.into_inner());
    if g.receiver_closed || g.terminal.is_some() {
        return;
    }
    g.terminal = Some(event);
    channel.not_empty.notify_one();
}

fn abort_delivery_for(reason: &TerminalReason) -> DeliveryState {
    if matches!(reason, TerminalReason::CallerDisconnected) {
        DeliveryState::Disconnected
    } else {
        DeliveryState::AbortedCancelled
    }
}

fn cancel_state_and_reason(
    token: &CancelToken,
    shutdown: &AtomicBool,
) -> (JobState, TerminalReason) {
    if token.disconnect_requested() {
        (JobState::Cancelled, TerminalReason::CallerDisconnected)
    } else if shutdown.load(Ordering::SeqCst) {
        (JobState::Cancelled, TerminalReason::RuntimeShutdown)
    } else if token.deadline_passed() && !token.user_cancelled() {
        (JobState::TimedOut, TerminalReason::DeadlineExceeded)
    } else {
        (JobState::Cancelled, TerminalReason::UserCancelled)
    }
}

fn finish_compute(
    inner: &RuntimeShared,
    slot: &Arc<Slot>,
    state: JobState,
    reason: TerminalReason,
) {
    let mut g = slot.lock();
    if g.state == JobState::Released {
        return;
    }
    let remaining = g
        .paged
        .as_ref()
        .map(|paged| paged.items.len() as u64)
        .unwrap_or(0);
    g.compute_state = state;
    g.state = state;
    g.terminal = Some(reason.clone());
    g.result_available = state != JobState::Cancelled && g.summary.is_some();
    if state == JobState::Cancelled {
        g.progress.state = ConsumptionState::Stopped;
        free_retained_locked(inner, &mut g);
    } else {
        if state == JobState::TimedOut {
            g.progress.state = ConsumptionState::Stopped;
        }
        update_accounting_locked(inner, &mut g);
    }
    if slot.stream.is_some() && matches!(state, JobState::Cancelled | JobState::TimedOut) {
        g.delivery_state = abort_delivery_for(&reason);
    }
    let stream_error = if slot.stream.is_some() && state != JobState::Completed {
        Some(terminal_error_locked(&g, state, &reason))
    } else {
        None
    };
    finalize_metrics_locked(&mut g);
    drop(g);
    slot.cv.notify_all();
    safe_on_phase(
        slot,
        if state == JobState::Completed {
            JobPhase::Completed
        } else {
            JobPhase::Cancelled
        },
    );
    if let (Some(error), Some(channel)) = (stream_error, slot.stream.as_ref()) {
        send_terminal_stream_event(
            channel,
            StreamEvent::Failed {
                job_id: slot.id.clone(),
                error,
                delivered_items: 0,
                remaining_items: remaining,
            },
        );
        close_stream_and_count(inner, slot);
    }
}

fn panic_finalize(inner: &RuntimeShared, slot: &Arc<Slot>) {
    let remaining = {
        let mut g = slot.lock();
        if g.state == JobState::Released {
            return;
        }
        g.metrics.worker_panicked = true;
        g.compute_state = JobState::Failed;
        g.state = JobState::Failed;
        g.terminal = Some(TerminalReason::WorkerPanicked);
        g.result_available = false;
        g.progress.state = ConsumptionState::Stopped;
        if slot.stream.is_some() {
            g.delivery_state = DeliveryState::AbortedCancelled;
        }
        let remaining = g
            .paged
            .as_ref()
            .map(|paged| paged.items.len() as u64)
            .unwrap_or(0);
        free_retained_locked(inner, &mut g);
        finalize_metrics_locked(&mut g);
        remaining
    };
    slot.cv.notify_all();
    safe_on_phase(slot, JobPhase::Cancelled);
    if let Some(channel) = slot.stream.as_ref() {
        send_terminal_stream_event(
            channel,
            StreamEvent::Failed {
                job_id: slot.id.clone(),
                error: SdkError::new(SdkErrorCode::WorkerPanicked, "job worker panicked"),
                delivered_items: 0,
                remaining_items: remaining,
            },
        );
        close_stream_and_count(inner, slot);
    }
}

fn run_job(inner: Arc<RuntimeShared>, slot: Arc<Slot>) {
    let id = slot.id.clone();
    let (request, page_limit) = {
        let mut g = slot.lock();
        if g.state != JobState::Queued {
            return;
        }
        if inner.shutdown.load(Ordering::SeqCst) {
            g.state = JobState::Cancelled;
            g.compute_state = JobState::Cancelled;
            g.terminal = Some(TerminalReason::RuntimeShutdown);
            g.progress.state = ConsumptionState::Stopped;
            drop(g);
            slot.cv.notify_all();
            return;
        }
        let started = Instant::now();
        g.state = JobState::Running;
        g.compute_state = JobState::Running;
        g.started_at = Some(started);
        g.metrics.queued_ns = Some(started.duration_since(g.queued_at).as_nanos() as u64);
        let page_limit = g
            .options
            .stream
            .as_ref()
            .map(|stream| stream.page_limit)
            .unwrap_or(g.page_limit);
        (g.request.clone(), page_limit)
    };
    if !safe_on_phase(&slot, JobPhase::Running) {
        panic_finalize(&inner, &slot);
        return;
    }
    let meter = JobMeter { slot: slot.clone() };
    let result = catch_unwind(AssertUnwindSafe(|| {
        let control = RunnerControl {
            cancel: &slot.token,
            meter: &meter,
            hooks: slot.hooks.as_deref(),
            job_id: &id,
        };
        compare_controlled(&request, &control)
    }));
    let response = match result {
        Ok(response) => response,
        Err(_) => {
            panic_finalize(&inner, &slot);
            return;
        }
    };
    let paged = build_paged_result(&id, &request, &response);
    let summary = build_summary(&response, &paged);
    let (mapped_state, reason) = classify_response(&response, &slot.token, &inner.shutdown);
    let released_while_running = {
        let mut g = slot.lock();
        if g.state == JobState::Released {
            true
        } else {
            g.summary = Some(summary);
            g.paged = Some(paged.clone());
            g.compute_state = mapped_state;
            g.result_available = matches!(
                mapped_state,
                JobState::Completed | JobState::Failed | JobState::Stale
            );
            if mapped_state == JobState::Cancelled {
                free_retained_locked(&inner, &mut g);
            } else {
                update_accounting_locked(&inner, &mut g);
            }
            false
        }
    };
    if released_while_running {
        // release() already removed the slot and freed its accounting; the
        // late worker must not re-add retained bytes or publish results.
        return;
    }
    if slot.stream.is_some() && mapped_state == JobState::Completed {
        stream_job_pages(inner.clone(), slot.clone(), paged, page_limit);
        return;
    }
    finish_compute(&inner, &slot, mapped_state, reason);
}

enum SendOutcome {
    Sent,
    Disconnected,
    Cancelled,
}

fn send_stream_event(
    inner: &RuntimeShared,
    token: &CancelToken,
    channel: &StreamChannel,
    event: StreamEvent,
) -> SendOutcome {
    let mut g = channel.inner.lock().unwrap_or_else(|p| p.into_inner());
    loop {
        if g.receiver_closed {
            return SendOutcome::Disconnected;
        }
        if token.is_cancelled() || inner.shutdown.load(Ordering::SeqCst) {
            return SendOutcome::Cancelled;
        }
        if g.queue.len() < g.capacity {
            g.queue.push_back(event);
            g.high_water = g.high_water.max(g.queue.len());
            g.blocked_since = None;
            channel.not_empty.notify_one();
            return SendOutcome::Sent;
        }
        if g.blocked_since.is_none() {
            g.blocked_sends = g.blocked_sends.saturating_add(1);
            g.blocked_since = Some(Instant::now());
        }
        let (next, _) = channel
            .not_full
            .wait_timeout(g, Duration::from_millis(5))
            .unwrap_or_else(|p| p.into_inner());
        g = next;
    }
}

fn deactivate_stream(inner: &RuntimeShared, channel: &StreamChannel) {
    if channel.active_counted.swap(false, Ordering::SeqCst) {
        inner.streams_active.fetch_sub(1, Ordering::SeqCst);
    }
}

fn close_stream_and_count(inner: &RuntimeShared, slot: &Slot) {
    if let Some(channel) = &slot.stream {
        // Decrement before publishing sender closure so an observer that sees
        // Disconnected also observes streams_active already released.
        deactivate_stream(inner, channel);
        channel.close_sender();
    }
}

fn finalize_stream_state(
    inner: &RuntimeShared,
    slot: &Arc<Slot>,
    state: JobState,
    delivery: DeliveryState,
    reason: TerminalReason,
    free: bool,
) {
    let mut g = slot.lock();
    if g.state == JobState::Released {
        return;
    }
    g.compute_state = JobState::Completed;
    g.state = state;
    g.delivery_state = delivery;
    g.terminal = Some(reason);
    if free || matches!(state, JobState::Cancelled | JobState::TimedOut) {
        g.result_available = false;
        if matches!(state, JobState::Cancelled | JobState::TimedOut) {
            g.progress.state = ConsumptionState::Stopped;
        }
        free_retained_locked(inner, &mut g);
    } else {
        g.result_available =
            matches!(state, JobState::Completed | JobState::Failed) && g.summary.is_some();
        update_accounting_locked(inner, &mut g);
    }
    finalize_metrics_locked(&mut g);
    drop(g);
    slot.cv.notify_all();
    safe_on_phase(
        slot,
        if state == JobState::Completed {
            JobPhase::Completed
        } else {
            JobPhase::Cancelled
        },
    );
}

fn stream_abort_error(state: JobState, reason: &TerminalReason) -> SdkError {
    match reason {
        TerminalReason::DeadlineExceeded | TerminalReason::TimeBudgetExhausted => {
            let mut error = SdkError::new(
                SdkErrorCode::LimitExceeded,
                "job time budget expired during stream delivery",
            );
            error.limit = Some(LimitKind::Time);
            error
        }
        TerminalReason::ResourceLimit { limit } => {
            let mut error = SdkError::new(
                SdkErrorCode::LimitExceeded,
                format!("job stopped at resource limit {limit:?} during stream delivery"),
            );
            error.limit = Some(*limit);
            error
        }
        TerminalReason::WorkerPanicked => {
            SdkError::new(SdkErrorCode::WorkerPanicked, "job worker panicked")
        }
        TerminalReason::InputStale => {
            SdkError::new(SdkErrorCode::StaleRevision, "job input revision is stale")
        }
        TerminalReason::ExecutionFailure { code } => {
            SdkError::new(*code, format!("job execution failed with {code}"))
        }
        _ => {
            let code = if state == JobState::TimedOut {
                let mut error = SdkError::new(SdkErrorCode::LimitExceeded, "job timed out");
                error.limit = Some(LimitKind::Time);
                return error;
            } else {
                SdkErrorCode::JobCancelled
            };
            SdkError::new(code, "stream delivery stopped before completion")
        }
    }
}

fn finish_stream_abort(
    inner: &RuntimeShared,
    slot: &Arc<Slot>,
    state: JobState,
    delivery: DeliveryState,
    reason: TerminalReason,
    delivered_items: u64,
    remaining_items: u64,
) {
    let error = stream_abort_error(state, &reason);
    finalize_stream_state(inner, slot, state, delivery, reason, true);
    if let Some(channel) = &slot.stream {
        send_terminal_stream_event(
            channel,
            StreamEvent::Failed {
                job_id: slot.id.clone(),
                error,
                delivered_items,
                remaining_items,
            },
        );
    }
    close_stream_and_count(inner, slot);
}

fn stream_job_pages(
    inner: Arc<RuntimeShared>,
    slot: Arc<Slot>,
    paged: PagedResult,
    page_limit: PageLimit,
) {
    let Some(channel) = slot.stream.clone() else {
        finish_compute(
            &inner,
            &slot,
            JobState::Completed,
            TerminalReason::Completed,
        );
        return;
    };
    let job_id = slot.id.clone();
    let output_budget = slot
        .lock()
        .options
        .stream
        .as_ref()
        .and_then(|s| s.output_budget_bytes);
    {
        let mut g = slot.lock();
        g.delivery_state = DeliveryState::Streaming;
    }
    if !safe_on_phase(&slot, JobPhase::Streaming) {
        panic_finalize(&inner, &slot);
        return;
    }
    let total_items = paged.items.len() as u64;
    let mut stream_progress = ConsumptionProgress::default();
    let mut delivered_items: u64 = 0;
    let mut output_bytes: u64 = 0;
    let mut pages_sent: u64 = 0;
    let mut cursor: Option<String> = None;
    loop {
        if slot.token.is_cancelled() {
            let (state, reason) = cancel_state_and_reason(&slot.token, &inner.shutdown);
            let remaining = total_items.saturating_sub(delivered_items);
            finish_stream_abort(
                &inner,
                &slot,
                state,
                abort_delivery_for(&reason),
                reason,
                delivered_items,
                remaining,
            );
            return;
        }
        let now_ms = inner.clock.now_unix_ms();
        let expires_at_ms = slot.lock().expires_at_unix_ms;
        let request = PageRequest {
            job_id: job_id.clone(),
            cursor: cursor.clone(),
            limit: Some(page_limit),
            wait_ms: 0,
        };
        let page_result = next_page_from_result(
            &paged,
            &request,
            now_ms,
            expires_at_ms,
            &mut stream_progress,
        );
        let response = match page_result {
            Ok(response) => response,
            Err(error) => {
                let remaining = total_items.saturating_sub(delivered_items);
                let event = StreamEvent::Failed {
                    job_id: job_id.clone(),
                    error: error.clone(),
                    delivered_items,
                    remaining_items: remaining,
                };
                send_terminal_stream_event(&channel, event);
                finalize_stream_state(
                    &inner,
                    &slot,
                    JobState::Failed,
                    DeliveryState::AbortedCancelled,
                    TerminalReason::ExecutionFailure { code: error.code },
                    false,
                );
                close_stream_and_count(&inner, &slot);
                return;
            }
        };
        let page_bytes = response.page.returned_bytes;
        if let Some(budget) = output_budget {
            if output_bytes.saturating_add(page_bytes) > budget {
                let remaining = total_items.saturating_sub(delivered_items);
                let mut error = SdkError::new(
                    SdkErrorCode::LimitExceeded,
                    format!(
                        "stream output budget {budget} bytes exceeded: already {output_bytes}, next page {page_bytes}"
                    ),
                )
                .with_field("stream.output_budget_bytes");
                error.limit = Some(LimitKind::ReturnBytes);
                let event = StreamEvent::Failed {
                    job_id: job_id.clone(),
                    error,
                    delivered_items,
                    remaining_items: remaining,
                };
                let outcome = send_stream_event(&inner, &slot.token, &channel, event);
                match outcome {
                    SendOutcome::Sent => {
                        finalize_stream_state(
                            &inner,
                            &slot,
                            JobState::Completed,
                            DeliveryState::AbortedOutputBudget,
                            TerminalReason::Completed,
                            false,
                        );
                        close_stream_and_count(&inner, &slot);
                    }
                    SendOutcome::Disconnected => finish_stream_abort(
                        &inner,
                        &slot,
                        JobState::Cancelled,
                        DeliveryState::Disconnected,
                        TerminalReason::CallerDisconnected,
                        delivered_items,
                        remaining,
                    ),
                    SendOutcome::Cancelled => {
                        let (state, reason) = cancel_state_and_reason(&slot.token, &inner.shutdown);
                        finish_stream_abort(
                            &inner,
                            &slot,
                            state,
                            abort_delivery_for(&reason),
                            reason,
                            delivered_items,
                            remaining,
                        );
                    }
                }
                return;
            }
        }
        if let Some(hooks) = &slot.hooks {
            let len = channel.inner.lock().map(|g| g.queue.len()).unwrap_or(0);
            if catch_unwind(AssertUnwindSafe(|| {
                hooks.before_stream_send(&job_id, pages_sent, len)
            }))
            .is_err()
            {
                panic_finalize(&inner, &slot);
                return;
            }
        }
        let item_count = response.page.items.len() as u64;
        let event = StreamEvent::Page {
            job_id: job_id.clone(),
            page: response.clone(),
        };
        match send_stream_event(&inner, &slot.token, &channel, event) {
            SendOutcome::Sent => {
                delivered_items = delivered_items.saturating_add(item_count);
                output_bytes = output_bytes.saturating_add(page_bytes);
                pages_sent = pages_sent.saturating_add(1);
                if let Ok(mut cg) = channel.inner.lock() {
                    cg.pages_sent = cg.pages_sent.saturating_add(1);
                    cg.delivered_items = cg.delivered_items.saturating_add(item_count);
                    cg.output_bytes = cg.output_bytes.saturating_add(page_bytes);
                }
                {
                    let mut g = slot.lock();
                    g.progress = stream_progress.clone();
                    g.metrics.pages_served = g.metrics.pages_served.saturating_add(1);
                    g.metrics.output_bytes = g.metrics.output_bytes.saturating_add(page_bytes);
                }
                cursor = response.page.next_cursor.clone();
                if !response.page.has_more {
                    break;
                }
            }
            SendOutcome::Disconnected => {
                let remaining = total_items.saturating_sub(delivered_items);
                finish_stream_abort(
                    &inner,
                    &slot,
                    JobState::Cancelled,
                    DeliveryState::Disconnected,
                    TerminalReason::CallerDisconnected,
                    delivered_items,
                    remaining,
                );
                return;
            }
            SendOutcome::Cancelled => {
                let (state, reason) = cancel_state_and_reason(&slot.token, &inner.shutdown);
                let remaining = total_items.saturating_sub(delivered_items);
                finish_stream_abort(
                    &inner,
                    &slot,
                    state,
                    abort_delivery_for(&reason),
                    reason,
                    delivered_items,
                    remaining,
                );
                return;
            }
        }
    }
    // Deliver the explicit Completed sentinel with bounded backpressure.
    let event = StreamEvent::Completed {
        job_id: job_id.clone(),
        delivered_items,
        total_items,
    };
    match send_stream_event(&inner, &slot.token, &channel, event) {
        SendOutcome::Sent => {
            {
                let mut g = slot.lock();
                g.progress = stream_progress.clone();
            }
            finalize_stream_state(
                &inner,
                &slot,
                JobState::Completed,
                DeliveryState::Drained,
                TerminalReason::Completed,
                false,
            );
        }
        SendOutcome::Disconnected => {
            let remaining = total_items.saturating_sub(delivered_items);
            finish_stream_abort(
                &inner,
                &slot,
                JobState::Cancelled,
                DeliveryState::Disconnected,
                TerminalReason::CallerDisconnected,
                delivered_items,
                remaining,
            );
        }
        SendOutcome::Cancelled => {
            let (state, reason) = cancel_state_and_reason(&slot.token, &inner.shutdown);
            let remaining = total_items.saturating_sub(delivered_items);
            finish_stream_abort(
                &inner,
                &slot,
                state,
                abort_delivery_for(&reason),
                reason,
                delivered_items,
                remaining,
            );
        }
    }
    close_stream_and_count(&inner, &slot);
}

fn check_files_drift(
    request: &SdkRequest,
    binding: &crate::page::CursorBinding,
    cancel: &dyn diff_core::Cancel,
) -> Result<(), SdkError> {
    let crate::types::CompareInput::Files {
        left_path,
        right_path,
    } = &request.input
    else {
        return Ok(());
    };
    let checks = [
        (
            left_path.as_str(),
            Side::Left,
            binding.left_revision.as_str(),
            "binding.left_revision",
        ),
        (
            right_path.as_str(),
            Side::Right,
            binding.right_revision.as_str(),
            "binding.right_revision",
        ),
    ];
    let side_cap = request.request.limits.read_bytes;
    for (path, side, expected, field) in checks {
        if !expected.starts_with("blake3:") {
            continue;
        }
        let metadata = std::fs::metadata(path).map_err(|error| {
            error_with_side_path(
                SdkErrorCode::StaleRevision,
                format!("bound input could not be re-read: {error}"),
                side,
                path,
                field,
            )
        })?;
        if metadata.len() > side_cap {
            return Err(error_with_side_path(
                SdkErrorCode::StaleRevision,
                format!(
                    "bound input grew to {} bytes, exceeding the per-side read_bytes budget {side_cap}; input drifted",
                    metadata.len()
                ),
                side,
                path,
                field,
            ));
        }
        let mut charged: u64 = 0;
        let file = std::fs::File::open(path).map_err(|error| {
            error_with_side_path(
                SdkErrorCode::StaleRevision,
                format!("bound input could not be re-read: {error}"),
                side,
                path,
                field,
            )
        })?;
        let revision = ContentRevision::of_reader_controlled(
            file,
            cancel,
            |_, _| {},
            |bytes| {
                charged = charged.saturating_add(bytes);
                if charged > side_cap {
                    Err(())
                } else {
                    Ok(())
                }
            },
        );
        match revision {
            Ok(revision) => {
                if revision.0 != expected {
                    return Err(error_with_side_path(
                        SdkErrorCode::StaleRevision,
                        format!(
                            "bound input revision drifted: expected {expected}, observed {}",
                            revision.0
                        ),
                        side,
                        path,
                        field,
                    ));
                }
            }
            Err(diff_core::RevisionReadError::BudgetExceeded) => {
                let _ = charged;
                return Err(error_with_side_path(
                    SdkErrorCode::StaleRevision,
                    format!(
                        "bound input grew beyond the per-side read_bytes budget {side_cap} while re-reading; input drifted"
                    ),
                    side,
                    path,
                    field,
                ));
            }
            Err(diff_core::RevisionReadError::Cancelled) => {
                return Err(error_with_side_path(
                    SdkErrorCode::JobCancelled,
                    "bound input re-read was cancelled by user/disconnect",
                    side,
                    path,
                    field,
                ));
            }
            Err(diff_core::RevisionReadError::Io(error)) => {
                return Err(error_with_side_path(
                    SdkErrorCode::StaleRevision,
                    format!("bound input could not be re-read: {error}"),
                    side,
                    path,
                    field,
                ));
            }
        }
    }
    Ok(())
}
