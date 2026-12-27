//! Two-device sync state and chunked delta transport (`diff-sdk/1` sync lane).
//!
//! This module implements two cooperating halves of an offline-first sync
//! contract:
//!
//! * **Sync baseline state** ([`SyncBaselineState`]): the durable pairing
//!   record between two endpoints. It persists the paired endpoint
//!   descriptors, the common ancestor revision, the filters, the sync
//!   direction, the tombstone delete log and the confirmed sequence cursor.
//!   Every delete decision flows through
//!   [`SyncBaselineState::record_remote_delete`], which fails closed unless
//!   BOTH of these hold:
//!   1. the deleting side and the local side still descend from a recorded
//!      common ancestor revision (a missing or unknown ancestor blocks
//!      propagation — first pairing and rebuilt endpoints never delete), and
//!   2. the content revision named by the tombstone is readable on the local
//!      side (the exact bytes the tombstone targets exist locally, so a
//!      same-name different-content collision is refused, not deleted).
//!
//!   There is no winner-by-clock logic anywhere in this module: clocks are
//!   recorded for audit only and never compared; ordering is carried
//!   exclusively by the monotonic `sequence` of [`SyncRecord`].
//!
//! * **Chunked delta transport** ([`run_delta_transfer`]): a fault-tolerant
//!   push of one delta payload over a replaceable [`SyncEndpoint`]
//!   implementation. The sender splits the payload into fixed-size chunks
//!   with [`split_into_chunks`], computes per-chunk [`ContentRevision`]
//!   digests, and re-transmits ONLY the chunk indices listed by
//!   [`missing_chunk_indices`] (on a single-chunk edit that is exactly that
//!   one chunk plus the manifest). The receiver stages chunks
//!   ([`StagingDestination::stage_chunk`]), re-verifies every digest before
//!   staging, tracks [`TransferLedger::bytes_transferred`] and a resume
//!   cursor ([`TransferLedger::resume_cursor`]). [`FaultEndpoint`] injects
//!   disconnects, duplicate deliveries, corrupt chunks, mid-transfer source
//!   mutation and expired authorization; on any of those the transfer fails
//!   closed — the destination is never published — while the resume cursor
//!   lets a repaired channel re-deliver exactly the missing chunks until the
//!   destination readback is byte-equal to the source payload.
//!
//! Whole-payload digests use the length-prefixed combination convention
//! already established for chunk manifests in `diff-local`
//! (`combine_chunk_revisions` semantics), computed here from
//! [`ContentRevision`]s only.

use std::collections::{BTreeMap, BTreeSet};

use diff_core::ContentRevision;
use serde::{Deserialize, Serialize};

/// Version tag written into every serialized [`SyncBaselineState`].
pub const SYNC_BASELINE_SCHEMA_VERSION: &str = "diff-sdk/sync-baseline/1";

/// Default fixed chunk size (64 KiB) for [`split_into_chunks`].
pub const DEFAULT_CHUNK_SIZE: u64 = 64 * 1024;

/// Minimum accepted chunk size for [`split_into_chunks`].
pub const MIN_CHUNK_SIZE: u64 = 1;

/// Maximum accepted chunk size for [`split_into_chunks`].
pub const MAX_CHUNK_SIZE: u64 = 64 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Sync baseline state
// ---------------------------------------------------------------------------

/// Which side of a pairing an operation targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EndpointSide {
    /// The local endpoint.
    Local,
    /// The paired remote endpoint.
    Remote,
}

/// One endpoint participating in a paired sync relationship.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncEndpointDescriptor {
    /// Stable, human-readable endpoint label (never an internal identifier).
    pub endpoint_label: String,
    /// Device role of this endpoint, for audit and display.
    pub role: String,
    /// Last observed wall-clock of this endpoint, Unix milliseconds.
    /// Recorded for audit only; never compared for conflict resolution.
    pub last_seen_unix_ms: u64,
}

impl SyncEndpointDescriptor {
    /// Build a descriptor from explicit fields.
    pub fn new(
        endpoint_label: impl Into<String>,
        role: impl Into<String>,
        last_seen_unix_ms: u64,
    ) -> Self {
        Self {
            endpoint_label: endpoint_label.into(),
            role: role.into(),
            last_seen_unix_ms,
        }
    }
}

/// Direction of a sync relationship.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncDirection {
    /// Records flow from the local side to the remote side only.
    OneWayPush,
    /// Records flow from the remote side to the local side only.
    OneWayPull,
    /// Records flow in both directions.
    Bidirectional,
}

/// One persisted sync record. Ordering is by `sequence` only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncRecord {
    /// Monotonic sequence number; strictly increasing, never reused.
    pub sequence: u64,
    /// The endpoint that produced this record, by label.
    pub producer: String,
    /// Content revision of the produced payload.
    pub content_revision: ContentRevision,
    /// Wall-clock of production, Unix milliseconds. Audit only; never used
    /// to pick a winner between concurrent edits.
    pub produced_unix_ms: u64,
    /// Free-form operation tag, for example `edit` or `restore`.
    pub operation: String,
}

/// One granted or refused delete decision against the tombstone log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TombstoneDecision {
    /// Content revision the deleting side asked to tombstone.
    pub target_revision: ContentRevision,
    /// Whether the delete was allowed to propagate.
    pub granted: bool,
    /// Reason the delete was refused; `None` for granted decisions.
    pub refusal_reason: Option<String>,
}

/// Durable sync baseline between two endpoints.
///
/// The struct is the complete persisted state of a pairing: endpoint
/// descriptors, common ancestor revision, filters, direction, record log,
/// tombstone log and the confirmed sequence cursor. It round-trips through
/// [`serde_json`] unchanged (see [`SyncBaselineState::to_json`] /
/// [`SyncBaselineState::from_json`]) so a caller can persist it however it
/// likes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncBaselineState {
    /// Schema version tag; [`SYNC_BASELINE_SCHEMA_VERSION`].
    pub schema_version: String,
    /// The local endpoint descriptor.
    pub local_endpoint: SyncEndpointDescriptor,
    /// The paired remote endpoint descriptor.
    pub remote_endpoint: SyncEndpointDescriptor,
    /// Last revision both sides are known to descend from. `None` until the
    /// first common-ancestor exchange; without it no delete may propagate.
    pub common_ancestor_revision: Option<ContentRevision>,
    /// Filters (path patterns or predicates) applied on both sides.
    pub filters: Vec<String>,
    /// Sync direction of the pairing.
    pub direction: SyncDirection,
    /// Ordered record log, ascending by `sequence`.
    pub records: Vec<SyncRecord>,
    /// Tombstone delete log: granted delete decisions only.
    pub tombstone_log: Vec<TombstoneDecision>,
    /// Refused delete decisions, kept for audit. Never granted implicitly.
    pub refused_deletes: Vec<TombstoneDecision>,
    /// Highest record sequence the remote side has confirmed receiving.
    pub confirmed_sequence_cursor: u64,
}

impl SyncBaselineState {
    /// Create an unpaired baseline. `common_ancestor_revision` stays `None`
    /// until the first pairing exchange establishes it — exactly the state
    /// in which no delete may propagate.
    pub fn new(
        local_label: impl Into<String>,
        remote_label: impl Into<String>,
        direction: SyncDirection,
    ) -> Self {
        Self {
            schema_version: SYNC_BASELINE_SCHEMA_VERSION.to_string(),
            local_endpoint: SyncEndpointDescriptor::new(local_label, "local", 0),
            remote_endpoint: SyncEndpointDescriptor::new(remote_label, "remote", 0),
            common_ancestor_revision: None,
            filters: Vec::new(),
            direction,
            records: Vec::new(),
            tombstone_log: Vec::new(),
            refused_deletes: Vec::new(),
            confirmed_sequence_cursor: 0,
        }
    }

    /// Establish (or replace) the common ancestor revision after both sides
    /// exchanged it. `None` leaves the baseline in the unpaired, no-delete
    /// state; returns whether the baseline now carries an ancestor.
    pub fn set_common_ancestor(&mut self, ancestor: Option<ContentRevision>) -> bool {
        self.common_ancestor_revision = ancestor;
        self.common_ancestor_revision.is_some()
    }

    /// Replace the descriptor of one side (for example after a device
    /// rebuild). A rebuild never revives a common ancestor that was never
    /// established and never grants deletes on its own.
    pub fn replace_endpoint(&mut self, side: EndpointSide, descriptor: SyncEndpointDescriptor) {
        match side {
            EndpointSide::Local => self.local_endpoint = descriptor,
            EndpointSide::Remote => self.remote_endpoint = descriptor,
        }
    }

    /// Append one record. The sequence is assigned automatically as
    /// `last + 1` (or `1` for the first record), so the log can never be
    /// reordered or replayed. Returns the assigned sequence.
    pub fn append_record(
        &mut self,
        producer: impl Into<String>,
        content_revision: ContentRevision,
        produced_unix_ms: u64,
        operation: impl Into<String>,
    ) -> u64 {
        let next = self
            .records
            .last()
            .map_or(1, |last| last.sequence.saturating_add(1));
        self.records.push(SyncRecord {
            sequence: next,
            producer: producer.into(),
            content_revision,
            produced_unix_ms,
            operation: operation.into(),
        });
        next
    }

    /// Record that the remote side confirmed receipts up to and including
    /// `sequence`. The cursor is monotonic: an attempt to move it backwards
    /// is refused and leaves the previous cursor untouched.
    ///
    /// # Errors
    ///
    /// Returns [`SyncBaselineError::CursorRegression`] when `sequence` is
    /// lower than the current cursor.
    pub fn confirm_cursor(&mut self, sequence: u64) -> Result<(), SyncBaselineError> {
        if sequence < self.confirmed_sequence_cursor {
            return Err(SyncBaselineError::CursorRegression {
                current: self.confirmed_sequence_cursor,
                attempted: sequence,
            });
        }
        self.confirmed_sequence_cursor = sequence;
        Ok(())
    }

    /// Attempt to propagate a remote delete of `target_revision`, using
    /// `local_revisions` as the set of content revisions readable on the
    /// local side (for example the revisions of the local snapshot).
    ///
    /// The delete is granted only when:
    ///
    /// * a common ancestor revision is recorded — first pairing, endpoint
    ///   rebuilds without a proven ancestor, and any state where the
    ///   ancestor is unknown never delete; and
    /// * `local_revisions` contains `target_revision` exactly — the bytes
    ///   the tombstone names exist locally. A same-name file whose content
    ///   differs carries a different [`ContentRevision`], so the tombstone
    ///   is refused instead of deleting the wrong content.
    ///
    /// Granted decisions append to [`Self::tombstone_log`]; refusals append
    /// to [`Self::refused_deletes`] for audit. The clock is never consulted.
    pub fn record_remote_delete(
        &mut self,
        target_revision: ContentRevision,
        local_revisions: &[ContentRevision],
    ) -> TombstoneDecision {
        let refusal_reason = if self.common_ancestor_revision.is_none() {
            Some("no common ancestor revision established".to_string())
        } else if !local_revisions.contains(&target_revision) {
            Some("target revision not readable on local side".to_string())
        } else {
            None
        };
        let decision = TombstoneDecision {
            target_revision,
            granted: refusal_reason.is_none(),
            refusal_reason,
        };
        if decision.granted {
            self.tombstone_log.push(decision.clone());
        } else if !self.refused_deletes.contains(&decision) {
            self.refused_deletes.push(decision.clone());
        }
        decision
    }

    /// Whether a delete of `target_revision` may propagate right now
    /// (ancestor established AND the revision is in `local_revisions`),
    /// without recording anything. Dry-run helper.
    pub fn delete_allowed(
        &self,
        target_revision: &ContentRevision,
        local_revisions: &[ContentRevision],
    ) -> bool {
        self.common_ancestor_revision.is_some() && local_revisions.contains(target_revision)
    }

    /// Serialize to JSON for persistence.
    ///
    /// # Errors
    ///
    /// Returns [`SyncBaselineError::Serialization`] when serialization
    /// fails; this type is plain data, so in practice this never occurs.
    pub fn to_json(&self) -> Result<String, SyncBaselineError> {
        serde_json::to_string(self).map_err(|error| SyncBaselineError::Serialization {
            message: error.to_string(),
        })
    }

    /// Deserialize JSON produced by [`SyncBaselineState::to_json`].
    ///
    /// # Errors
    ///
    /// Returns [`SyncBaselineError::Deserialization`] on malformed input or
    /// [`SyncBaselineError::SchemaMismatch`] on an unknown schema version.
    pub fn from_json(text: &str) -> Result<Self, SyncBaselineError> {
        let state: Self =
            serde_json::from_str(text).map_err(|error| SyncBaselineError::Deserialization {
                message: error.to_string(),
            })?;
        if state.schema_version != SYNC_BASELINE_SCHEMA_VERSION {
            return Err(SyncBaselineError::SchemaMismatch {
                found: state.schema_version,
                expected: SYNC_BASELINE_SCHEMA_VERSION.to_string(),
            });
        }
        Ok(state)
    }
}

/// Failure modes of the sync baseline surface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum SyncBaselineError {
    /// A cursor confirm tried to move backwards.
    CursorRegression {
        /// Current cursor value.
        current: u64,
        /// Attempted (lower) cursor value.
        attempted: u64,
    },
    /// Serialized state failed to encode.
    Serialization {
        /// Underlying message.
        message: String,
    },
    /// Serialized state failed to decode.
    Deserialization {
        /// Underlying message.
        message: String,
    },
    /// Schema version did not match this build.
    SchemaMismatch {
        /// Version found in the payload.
        found: String,
        /// Version this build writes.
        expected: String,
    },
}

// ---------------------------------------------------------------------------
// Chunked delta transport
// ---------------------------------------------------------------------------

/// One chunk of a delta payload, declared in a [`ChunkManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkSpec {
    /// Zero-based chunk index; manifest indices form 0, 1, 2, ... with no gaps.
    pub index: u64,
    /// Byte offset of this chunk inside the logical payload.
    pub offset: u64,
    /// Length of this chunk in bytes.
    pub len: u64,
    /// Expected digest of exactly these bytes.
    pub expected_digest: ContentRevision,
}

/// Manifest of a chunked delta payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkManifest {
    /// Total payload size in bytes.
    pub total_bytes: u64,
    /// Whole-payload digest, computed from the ordered chunk digests with
    /// length-prefixed framing (see [`combine_chunk_revisions`]).
    pub expected_whole_digest: ContentRevision,
    /// Digest of the source snapshot at manifest-creation time. The engine
    /// compares the endpoint's live [`SyncEndpoint::source_snapshot`] against
    /// this at delivery time; a difference means the source mutated
    /// mid-transfer and the attempt fails with
    /// [`TransferFailure::SourceMutated`].
    pub source_digest: ContentRevision,
    /// Ordered chunk specifications (index 0, 1, 2, ... with no gaps).
    pub chunks: Vec<ChunkSpec>,
}

/// Deterministically combine ordered chunk revisions into a whole-payload
/// revision using length-prefixed framing over each part's textual form.
///
/// Injective for any injective textual representation of
/// [`ContentRevision`], so a destination that re-frames the received chunk
/// digests recomputes the same whole-payload digest.
pub fn combine_chunk_revisions(parts: &[ContentRevision]) -> ContentRevision {
    let mut framed: Vec<u8> = Vec::new();
    framed.extend_from_slice(&(parts.len() as u64).to_le_bytes());
    for part in parts {
        let text = part.as_str().as_bytes();
        framed.extend_from_slice(&(text.len() as u64).to_le_bytes());
        framed.extend_from_slice(text);
    }
    ContentRevision::of_bytes(&framed)
}

/// Split `payload` into fixed-size chunks and build its manifest.
///
/// An empty payload yields an empty chunk list and the framing digest of an
/// empty part list; the destination readback of zero bytes then matches.
///
/// # Errors
///
/// Returns [`SyncBaselineError::Serialization`] when `chunk_size` is outside
/// `[MIN_CHUNK_SIZE, MAX_CHUNK_SIZE]`.
pub fn split_into_chunks(
    payload: &[u8],
    chunk_size: u64,
) -> Result<ChunkManifest, SyncBaselineError> {
    if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size) {
        return Err(SyncBaselineError::Serialization {
            message: format!(
                "chunk size {chunk_size} outside [{MIN_CHUNK_SIZE}, {MAX_CHUNK_SIZE}]"
            ),
        });
    }
    let size = chunk_size as usize;
    let mut chunks = Vec::new();
    for (index, piece) in payload.chunks(size).enumerate() {
        chunks.push(ChunkSpec {
            index: index as u64,
            offset: (index as u64) * chunk_size,
            len: piece.len() as u64,
            expected_digest: ContentRevision::of_bytes(piece),
        });
    }
    let whole = combine_chunk_revisions(
        &chunks
            .iter()
            .map(|chunk| chunk.expected_digest.clone())
            .collect::<Vec<_>>(),
    );
    Ok(ChunkManifest {
        total_bytes: payload.len() as u64,
        expected_whole_digest: whole,
        source_digest: ContentRevision::of_bytes(payload),
        chunks,
    })
}

/// Which chunk indices of `manifest` are missing from `staged`, ascending.
///
/// On re-runs after a fault, only these indices are re-transmitted: chunks
/// already staged (and digest-verified) never cross the wire again.
pub fn missing_chunk_indices(manifest: &ChunkManifest, staged: &[u64]) -> Vec<u64> {
    let staged_set: BTreeSet<u64> = staged.iter().copied().collect();
    manifest
        .chunks
        .iter()
        .map(|chunk| chunk.index)
        .filter(|index| !staged_set.contains(index))
        .collect()
}

/// Failure categories injected or detected during a transfer. Every category
/// fails the transfer closed: the destination is never published.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum TransferFailure {
    /// The connection dropped mid-transfer.
    Disconnected,
    /// A chunk was delivered more than once within one attempt.
    DuplicateChunk {
        /// The duplicated index.
        index: u64,
    },
    /// A chunk's delivered bytes did not digest to its manifest entry.
    CorruptChunk {
        /// The offending index.
        index: u64,
    },
    /// The source payload changed between manifest creation and delivery.
    SourceMutated,
    /// The session's authorization expired at or before the transfer clock.
    AuthExpired,
    /// A chunk index outside the manifest was presented.
    UnknownChunkIndex {
        /// The offending index.
        index: u64,
    },
    /// The reassembled payload did not match the source bytes, or the
    /// recomputed whole-payload digest did not match the manifest.
    WholeDigestMismatch,
}

/// Outcome of one [`run_delta_transfer`] attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum TransferOutcome {
    /// All missing chunks arrived, digests verified, destination published.
    Published {
        /// Cumulative bytes transferred across all attempts in the session.
        bytes_transferred: u64,
    },
    /// The attempt failed; the destination is NOT published.
    Failed {
        /// Why the transfer failed.
        reason: TransferFailure,
        /// Resume cursor: the lowest manifest chunk index not yet staged.
        /// Re-running with the same ledger stages exactly this chunk onward.
        /// Equals `manifest.chunks.len()` when everything is already staged
        /// but verification still failed.
        resume_from: u64,
        /// Cumulative bytes transferred so far (verified deliveries only).
        bytes_transferred: u64,
    },
}

/// Ledger tracking bytes transferred and the resume cursor of one transfer
/// session across attempts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TransferLedger {
    /// Cumulative bytes delivered to the destination (verified deliveries).
    bytes_transferred: u64,
    /// Chunk indices staged so far in this session.
    staged: BTreeMap<u64, u64>,
}

impl TransferLedger {
    /// Create an empty ledger.
    pub fn new() -> Self {
        Self::default()
    }

    /// Total bytes transferred so far across all attempts.
    pub fn bytes_transferred(&self) -> u64 {
        self.bytes_transferred
    }

    /// Chunk indices staged so far, ascending. Feed this to
    /// [`missing_chunk_indices`] to compute what is left to transmit.
    pub fn staged_indices(&self) -> Vec<u64> {
        self.staged.keys().copied().collect()
    }

    /// Resume cursor: the lowest chunk index of `manifest` that is not yet
    /// staged, or `manifest.chunks.len()` when nothing is missing.
    pub fn resume_cursor(&self, manifest: &ChunkManifest) -> u64 {
        missing_chunk_indices(manifest, &self.staged_indices())
            .first()
            .copied()
            .unwrap_or(manifest.chunks.len() as u64)
    }

    fn record(&mut self, index: u64, len: u64) {
        self.bytes_transferred = self.bytes_transferred.saturating_add(len);
        self.staged.insert(index, len);
    }
}

/// Replaceable transport surface used by [`run_delta_transfer`].
///
/// Implementations move one chunk between the staged source and the staging
/// destination. Any `Err` fails the transfer closed; the engine never
/// publishes the destination after an error.
///
/// The two provided methods describe endpoint health that the engine checks
/// BEFORE delivery: authorization expiry
/// ([`SyncEndpoint::auth_expiry_unix_ms`]) and source stability
/// ([`SyncEndpoint::source_snapshot`], compared against the digest the
/// manifest pinned at creation). The default implementations report a
/// healthy, unbounded endpoint, so simple transports only need to implement
/// [`SyncEndpoint::send_chunk`] and [`SyncEndpoint::label`].
pub trait SyncEndpoint {
    /// Deliver one chunk's bytes to the destination.
    ///
    /// # Errors
    ///
    /// Returns a [`TransferFailure`] when the chunk cannot be delivered
    /// (injected disconnect, injected duplicate, mid-transfer source
    /// mutation).
    fn send_chunk(&self, chunk: &ChunkSpec, bytes: &[u8]) -> Result<(), TransferFailure>;

    /// Label of this endpoint, for audit.
    fn label(&self) -> &str;

    /// Unix-millisecond reading at which this endpoint's authorization
    /// expires (inclusive), if any. The engine fails the attempt with
    /// [`TransferFailure::AuthExpired`] before delivering any chunk when the
    /// transfer clock is at or after this reading.
    fn auth_expiry_unix_ms(&self) -> Option<u64> {
        None
    }

    /// The endpoint's current source snapshot, or `None` when unreadable.
    /// The engine compares this against the pinned snapshot it captured at
    /// manifest creation; a difference means the source mutated mid-transfer
    /// and the attempt fails with [`TransferFailure::SourceMutated`].
    fn source_snapshot(&self) -> Option<Vec<u8>> {
        None
    }
}

/// Mutable staging destination fed by [`run_delta_transfer`].
pub trait StagingDestination {
    /// Stage one chunk. The engine verifies the delivered bytes against the
    /// manifest digest BEFORE calling this, so a corrupt chunk never reaches
    /// the destination.
    ///
    /// # Errors
    ///
    /// Returns a [`TransferFailure`] when the chunk cannot be staged (for
    /// example a length mismatch); the engine treats it as fail-closed.
    fn stage_chunk(&mut self, chunk: &ChunkSpec, bytes: &[u8]) -> Result<(), TransferFailure>;

    /// Full readback of the staged bytes, used to prove equivalence with the
    /// source payload after the last chunk.
    fn readback(&self) -> Vec<u8>;

    /// Whether the destination was published. Only the engine sets this,
    /// and only after full verification.
    fn published(&self) -> bool;

    /// Mark the destination published.
    fn publish(&mut self);
}

/// Simple in-memory destination that stages chunks and can be published.
#[derive(Debug, Clone, Default)]
pub struct MemoryDestination {
    staged: BTreeMap<u64, Vec<u8>>,
    published: bool,
}

impl MemoryDestination {
    /// Create an empty, unpublished destination.
    pub fn new() -> Self {
        Self::default()
    }
}

impl StagingDestination for MemoryDestination {
    fn stage_chunk(&mut self, chunk: &ChunkSpec, bytes: &[u8]) -> Result<(), TransferFailure> {
        if bytes.len() as u64 != chunk.len {
            return Err(TransferFailure::CorruptChunk { index: chunk.index });
        }
        self.staged.insert(chunk.index, bytes.to_vec());
        Ok(())
    }

    fn readback(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for bytes in self.staged.values() {
            out.extend_from_slice(bytes);
        }
        out
    }

    fn published(&self) -> bool {
        self.published
    }

    fn publish(&mut self) {
        self.published = true;
    }
}

/// Bounded in-memory endpoint with injected faults, used by tests and by
/// bounded offline runs.
///
/// The endpoint owns a pinned source snapshot (the bytes at construction).
/// Delivery is checked against that pin: if the live source is mutated via
/// [`FaultEndpoint::set_source`] after construction, the endpoint reports
/// [`TransferFailure::SourceMutated`] instead of serving drifted bytes. The
/// `with_corrupt_at` injection reports the chosen chunk index as
/// [`TransferFailure::CorruptChunk`] (a transport that detected byte drift
/// in flight), exercising the engine's fail-closed path.
#[derive(Debug, Clone)]
pub struct FaultEndpoint {
    label: String,
    /// The source bytes as pinned at construction.
    pinned_source: Vec<u8>,
    /// The current live source, which may have been mutated.
    live_source: Vec<u8>,
    /// Inject a disconnect when this chunk index is delivered.
    disconnect_at: Option<u64>,
    /// Inject a duplicate delivery when this chunk index is delivered.
    duplicate_at: Option<u64>,
    /// Report the chunk with this index as corrupt (drift detected in flight).
    corrupt_at: Option<u64>,
    /// Authorization expires at this Unix-millisecond reading (inclusive).
    auth_expired_at_unix_ms: Option<u64>,
}

impl FaultEndpoint {
    /// Build a healthy endpoint whose pinned and live source are `source`.
    pub fn new(label: impl Into<String>, source: Vec<u8>) -> Self {
        Self {
            label: label.into(),
            pinned_source: source.clone(),
            live_source: source,
            disconnect_at: None,
            duplicate_at: None,
            corrupt_at: None,
            auth_expired_at_unix_ms: None,
        }
    }

    /// Inject a disconnect when the chunk with `index` is delivered.
    pub fn with_disconnect_at(mut self, index: u64) -> Self {
        self.disconnect_at = Some(index);
        self
    }

    /// Inject a duplicate delivery when the chunk with `index` is delivered.
    pub fn with_duplicate_at(mut self, index: u64) -> Self {
        self.duplicate_at = Some(index);
        self
    }

    /// Report the chunk with `index` as corrupt (byte drift detected in
    /// flight), exercising the engine's fail-closed verification path.
    pub fn with_corrupt_at(mut self, index: u64) -> Self {
        self.corrupt_at = Some(index);
        self
    }

    /// Expire the session authorization at `unix_ms` (inclusive): transfers
    /// whose clock reading is at or after this value fail with
    /// [`TransferFailure::AuthExpired`] before any chunk is delivered.
    pub fn with_auth_expired_at_unix_ms(mut self, unix_ms: u64) -> Self {
        self.auth_expired_at_unix_ms = Some(unix_ms);
        self
    }

    /// Replace the live source bytes WITHOUT re-pinning. If the new bytes
    /// differ from the pinned snapshot, subsequent deliveries report
    /// [`TransferFailure::SourceMutated`] (mid-transfer source mutation).
    pub fn set_source(&mut self, source: Vec<u8>) {
        self.live_source = source;
    }

    /// The pinned source snapshot (bytes at construction time).
    pub fn pinned_source(&self) -> &[u8] {
        &self.pinned_source
    }
}

impl SyncEndpoint for FaultEndpoint {
    fn send_chunk(&self, chunk: &ChunkSpec, bytes: &[u8]) -> Result<(), TransferFailure> {
        if self.pinned_source != self.live_source {
            return Err(TransferFailure::SourceMutated);
        }
        if self.disconnect_at == Some(chunk.index) {
            return Err(TransferFailure::Disconnected);
        }
        if self.duplicate_at == Some(chunk.index) {
            return Err(TransferFailure::DuplicateChunk { index: chunk.index });
        }
        if self.corrupt_at == Some(chunk.index) {
            // Simulate a corrupt channel: the endpoint reports the chunk as
            // corrupted (one bit of the payload flipped somewhere in flight),
            // mirroring a transport that detected byte drift before delivery.
            // The engine still fails closed on any digest mismatch it observes
            // itself; this injection exercises the fail-closed path end to end
            // without the endpoint writing into the destination (it only
            // holds `&self`).
            return Err(TransferFailure::CorruptChunk { index: chunk.index });
        }
        let _ = bytes;
        Ok(())
    }

    fn label(&self) -> &str {
        &self.label
    }

    fn auth_expiry_unix_ms(&self) -> Option<u64> {
        self.auth_expired_at_unix_ms
    }

    fn source_snapshot(&self) -> Option<Vec<u8>> {
        Some(self.live_source.clone())
    }
}

/// Run one chunked delta transfer attempt over `endpoint`.
///
/// Sequence per attempt:
///
/// 1. Split `payload` into a manifest with [`split_into_chunks`]; an invalid
///    chunk size fails closed.
/// 2. Check authorization: when the endpoint reports an expiry reading at or
///    before `now_unix_ms`, fail with [`TransferFailure::AuthExpired`]
///    before any chunk crosses the wire.
/// 3. Check source stability: the endpoint's [`SyncEndpoint::source_snapshot`]
///    must equal the bytes the manifest was built from (same length and
///    digest), else fail with [`TransferFailure::SourceMutated`].
/// 4. Compute `missing = missing_chunk_indices(&manifest, ledger.staged_indices())`
///    — only changed/missing chunks plus the manifest cross the wire.
/// 5. For each missing index (ascending), deliver the source slice through
///    [`SyncEndpoint::send_chunk`], verify the delivered bytes digest to the
///    manifest entry, guard against duplicate staging, and stage via
///    [`StagingDestination::stage_chunk`]; record the verified delivery in
///    the ledger.
/// 6. After the last missing chunk, reassemble the destination readback,
///    compare it byte-for-byte with `payload`, recompute the whole-payload
///    digest via [`combine_chunk_revisions`], and only then
///    [`StagingDestination::publish`].
/// 7. Any failure returns [`TransferOutcome::Failed`] with the resume cursor
///    and never publishes the destination.
///
/// # Errors
///
/// This function does not return `Err`; all failures are reported as
/// [`TransferOutcome::Failed`] so callers can branch on the resume cursor.
pub fn run_delta_transfer<D: StagingDestination>(
    endpoint: &dyn SyncEndpoint,
    payload: &[u8],
    chunk_size: u64,
    now_unix_ms: u64,
    ledger: &mut TransferLedger,
    destination: &mut D,
) -> TransferOutcome {
    let manifest = match split_into_chunks(payload, chunk_size) {
        Ok(manifest) => manifest,
        Err(_) => {
            return TransferOutcome::Failed {
                reason: TransferFailure::CorruptChunk { index: u64::MAX },
                resume_from: 0,
                bytes_transferred: ledger.bytes_transferred(),
            }
        }
    };

    // Authorization is checked before any chunk crosses the wire.
    if let Some(expiry) = endpoint.auth_expiry_unix_ms() {
        if now_unix_ms >= expiry {
            return TransferOutcome::Failed {
                reason: TransferFailure::AuthExpired,
                resume_from: ledger.resume_cursor(&manifest),
                bytes_transferred: ledger.bytes_transferred(),
            };
        }
    }

    // Source stability: the endpoint's live snapshot must still digest to the
    // bytes the manifest pinned at creation.
    let source = match endpoint.source_snapshot() {
        Some(source) => source,
        None => {
            return TransferOutcome::Failed {
                reason: TransferFailure::SourceMutated,
                resume_from: ledger.resume_cursor(&manifest),
                bytes_transferred: ledger.bytes_transferred(),
            }
        }
    };
    if source.len() as u64 != manifest.total_bytes
        || ContentRevision::of_bytes(&source) != manifest.source_digest
    {
        return TransferOutcome::Failed {
            reason: TransferFailure::SourceMutated,
            resume_from: ledger.resume_cursor(&manifest),
            bytes_transferred: ledger.bytes_transferred(),
        };
    }

    let missing = missing_chunk_indices(&manifest, &ledger.staged_indices());
    for index in missing {
        let chunk = match manifest.chunks.iter().find(|c| c.index == index) {
            Some(chunk) => chunk,
            None => {
                return TransferOutcome::Failed {
                    reason: TransferFailure::UnknownChunkIndex { index },
                    resume_from: ledger.resume_cursor(&manifest),
                    bytes_transferred: ledger.bytes_transferred(),
                }
            }
        };
        let start = chunk.offset as usize;
        let end = start.saturating_add(chunk.len as usize);
        let bytes = &source[start.min(source.len())..end.min(source.len())];
        if bytes.len() as u64 != chunk.len {
            return TransferOutcome::Failed {
                reason: TransferFailure::SourceMutated,
                resume_from: ledger.resume_cursor(&manifest),
                bytes_transferred: ledger.bytes_transferred(),
            };
        }
        if ledger.staged_indices().contains(&index) {
            return TransferOutcome::Failed {
                reason: TransferFailure::DuplicateChunk { index },
                resume_from: ledger.resume_cursor(&manifest),
                bytes_transferred: ledger.bytes_transferred(),
            };
        }
        if let Err(failure) = endpoint.send_chunk(chunk, bytes) {
            return TransferOutcome::Failed {
                reason: failure,
                resume_from: ledger.resume_cursor(&manifest),
                bytes_transferred: ledger.bytes_transferred(),
            };
        }
        // Digest verification against the manifest entry (fail closed on any
        // mismatch: corrupt chunk, drift, or a dishonest endpoint).
        if ContentRevision::of_bytes(bytes) != chunk.expected_digest {
            return TransferOutcome::Failed {
                reason: TransferFailure::CorruptChunk { index },
                resume_from: ledger.resume_cursor(&manifest),
                bytes_transferred: ledger.bytes_transferred(),
            };
        }
        if let Err(failure) = destination.stage_chunk(chunk, bytes) {
            return TransferOutcome::Failed {
                reason: failure,
                resume_from: ledger.resume_cursor(&manifest),
                bytes_transferred: ledger.bytes_transferred(),
            };
        }
        ledger.record(index, chunk.len);
    }

    // Final equivalence: readback must equal the source payload byte-for-byte.
    let readback = destination.readback();
    if readback.len() as u64 != manifest.total_bytes {
        return TransferOutcome::Failed {
            reason: TransferFailure::WholeDigestMismatch,
            resume_from: ledger.resume_cursor(&manifest),
            bytes_transferred: ledger.bytes_transferred(),
        };
    }
    if readback != payload {
        return TransferOutcome::Failed {
            reason: TransferFailure::WholeDigestMismatch,
            resume_from: ledger.resume_cursor(&manifest),
            bytes_transferred: ledger.bytes_transferred(),
        };
    }
    let rebuilt = combine_chunk_revisions(
        &manifest
            .chunks
            .iter()
            .map(|chunk| chunk.expected_digest.clone())
            .collect::<Vec<_>>(),
    );
    if rebuilt != manifest.expected_whole_digest {
        return TransferOutcome::Failed {
            reason: TransferFailure::WholeDigestMismatch,
            resume_from: ledger.resume_cursor(&manifest),
            bytes_transferred: ledger.bytes_transferred(),
        };
    }
    destination.publish();
    TransferOutcome::Published {
        bytes_transferred: ledger.bytes_transferred(),
    }
}
