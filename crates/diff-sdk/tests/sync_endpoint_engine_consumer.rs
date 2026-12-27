//! Consumer-side integration tests for the two-device sync baseline state
//! and chunked delta transport contracts.
//!
//! Producer: `diff_sdk::sync_endpoint_engine`
//! (`SyncBaselineState`, `run_delta_transfer`, `FaultEndpoint`,
//! `MemoryDestination`, `TransferLedger`, `split_into_chunks`,
//! `missing_chunk_indices`, `combine_chunk_revisions`).
//!
//! Consumer surface exercised here (public API only; no crate-internal
//! items):
//!
//! 1. `sync_baseline_guards_offline_edits_skew_and_missing_ancestor_deletes`
//!    — first pairing, endpoint rebuild, wall-clock skew, and same-name
//!    different-content collisions never propagate deletions; only a
//!    recorded common ancestor plus a locally readable revision grants a
//!    tombstone. The persisted state round-trips through JSON unchanged and
//!    the confirmed sequence cursor never regresses.
//! 2. `chunked_delta_transfer_recovers_from_faults_without_publishing_partial_state`
//!    — injected disconnect, duplicate, corrupt chunk, mid-transfer source
//!    mutation and expired authorization each fail closed (destination never
//!    published), while the resume cursor re-delivers exactly the missing
//!    chunks until the readback is byte-equal to the source. A single-chunk
//!    edit re-transmits only that chunk.

#![forbid(unsafe_code)]

use diff_core::ContentRevision;
use diff_sdk::sync_endpoint_engine::{
    combine_chunk_revisions, missing_chunk_indices, run_delta_transfer, split_into_chunks,
    EndpointSide, FaultEndpoint, MemoryDestination, StagingDestination, SyncBaselineState,
    SyncDirection, SyncEndpointDescriptor, TransferFailure, TransferLedger, TransferOutcome,
    SYNC_BASELINE_SCHEMA_VERSION,
};

/// Deterministic clock readings used by the transfer tests. Values are far
/// apart so clock skew between the two simulated devices is obvious.
const DEVICE_A_NOW_MS: u64 = 1_000;
const DEVICE_B_NOW_MS: u64 = 900_000; // "skewed" device B clock, 15 min ahead.

/// Build a revision from explicit bytes (helper; keeps tests readable).
fn revision_of(bytes: &[u8]) -> ContentRevision {
    ContentRevision::of_bytes(bytes)
}

#[test]
fn sync_baseline_guards_offline_edits_skew_and_missing_ancestor_deletes() {
    // --- First pairing: no common ancestor yet, so no delete may propagate.
    let mut state = SyncBaselineState::new("device-a", "device-b", SyncDirection::Bidirectional);
    state.filters.push("*.log".to_string());

    let remote_delete_target = revision_of(b"shared-content-v1");
    let local_revisions = vec![revision_of(b"shared-content-v1")];

    // First pairing: even though the revision is readable locally, the
    // missing common ancestor blocks propagation.
    let decision = state.record_remote_delete(remote_delete_target.clone(), &local_revisions);
    assert!(!decision.granted);
    assert_eq!(
        decision.refusal_reason.as_deref(),
        Some("no common ancestor revision established")
    );
    assert!(
        state.tombstone_log.is_empty(),
        "first pairing must not tombstone"
    );
    assert_eq!(state.refused_deletes.len(), 1);

    // --- Endpoint rebuild: a fresh remote descriptor never revives deletes.
    state.replace_endpoint(
        EndpointSide::Remote,
        SyncEndpointDescriptor::new("device-b-rebuilt", "remote", DEVICE_B_NOW_MS),
    );
    let decision = state.record_remote_delete(remote_delete_target.clone(), &local_revisions);
    assert!(
        !decision.granted,
        "rebuilt endpoint without ancestor must not delete"
    );
    assert_eq!(state.tombstone_log.len(), 0);

    // --- Concurrent offline edits on both sides: clocks must never resolve
    // a winner. Device A appends at t=1_000; device B appends at t=900_000
    // (skewed 15 minutes ahead). Ordering is by sequence only.
    let edit_a = revision_of(b"edit-on-device-a");
    let edit_b = revision_of(b"edit-on-device-b");
    let seq_a = state.append_record("device-a", edit_a.clone(), DEVICE_A_NOW_MS, "edit");
    let seq_b = state.append_record("device-b", edit_b.clone(), DEVICE_B_NOW_MS, "edit");
    assert_eq!(seq_a, 1);
    assert_eq!(seq_b, 2, "sequence order, not clock order, decides");
    // Even though device B's clock is "later", neither edit deleted or
    // superseded the other: both records coexist.
    assert_eq!(state.records.len(), 2);
    assert_ne!(
        state.records[0].content_revision,
        state.records[1].content_revision
    );

    // Confirm the cursor, then verify monotonicity: a rollback is refused.
    state.confirm_cursor(seq_b).expect("forward cursor");
    assert_eq!(state.confirmed_sequence_cursor, 2);
    let regression = state.confirm_cursor(1);
    assert!(regression.is_err(), "cursor must never regress");

    // --- Establish the common ancestor; now a locally readable revision MAY
    // be tombstoned, and the grant is recorded.
    let ancestor = revision_of(b"common-ancestor-v0");
    assert!(state.set_common_ancestor(Some(ancestor.clone())));
    let granted = state.record_remote_delete(edit_a.clone(), &local_revisions_with(edit_a.clone()));
    assert!(granted.granted);
    assert_eq!(state.tombstone_log.len(), 1);
    assert_eq!(state.tombstone_log[0].target_revision, edit_a);

    // --- Same-name different-content collision: the remote side asks to
    // delete a revision that is NOT readable locally (local file has the
    // same name but different bytes). Refused, never deleted.
    let same_name_other_content = revision_of(b"same-name-but-different-bytes");
    let collision = state.record_remote_delete(
        same_name_other_content.clone(),
        &local_revisions_with(revision_of(b"different-local-bytes")),
    );
    assert!(!collision.granted);
    assert_eq!(
        collision.refusal_reason.as_deref(),
        Some("target revision not readable on local side")
    );
    assert_eq!(state.tombstone_log.len(), 1, "collision must not tombstone");
    assert_eq!(state.refused_deletes.len(), 2);

    // --- Dry-run agreement: delete_allowed mirrors record_remote_delete.
    assert!(state.delete_allowed(&edit_a, &local_revisions_with(edit_a.clone())));
    assert!(!state.delete_allowed(&same_name_other_content, &[]));

    // --- Persistence: the full baseline round-trips through JSON unchanged.
    let json = state.to_json().expect("serialize baseline");
    let restored = SyncBaselineState::from_json(&json).expect("deserialize baseline");
    assert_eq!(restored, state);
    assert_eq!(restored.schema_version, SYNC_BASELINE_SCHEMA_VERSION);
    assert_eq!(restored.common_ancestor_revision, Some(ancestor));
    assert_eq!(restored.confirmed_sequence_cursor, 2);

    // A tampered schema version is rejected, not silently accepted.
    let tampered = json.replacen(
        SYNC_BASELINE_SCHEMA_VERSION,
        "diff-sdk/sync-baseline/999",
        1,
    );
    assert!(SyncBaselineState::from_json(&tampered).is_err());
}

/// Helper: build a local revision list containing `revision`.
fn local_revisions_with(revision: ContentRevision) -> Vec<ContentRevision> {
    vec![revision]
}

#[test]
fn chunked_delta_transfer_recovers_from_faults_without_publishing_partial_state() {
    // A 10-byte payload split into 4-byte chunks: indices 0, 1, 2 (4+4+2).
    let payload: Vec<u8> = b"0123456789".to_vec();
    let chunk_size = 4;
    let manifest = split_into_chunks(&payload, chunk_size).expect("split payload");
    assert_eq!(manifest.chunks.len(), 3);
    assert_eq!(manifest.total_bytes, 10);

    // --- Happy path: full transfer publishes and readback equals source.
    let endpoint = FaultEndpoint::new("sender", payload.clone());
    let mut ledger = TransferLedger::new();
    let mut destination = MemoryDestination::new();
    let outcome = run_delta_transfer(
        &endpoint,
        &payload,
        chunk_size,
        DEVICE_A_NOW_MS,
        &mut ledger,
        &mut destination,
    );
    assert!(matches!(outcome, TransferOutcome::Published { .. }));
    assert!(destination.published());
    assert_eq!(destination.readback(), payload);
    assert_eq!(ledger.bytes_transferred(), 10);
    assert_eq!(ledger.staged_indices(), vec![0, 1, 2]);

    // --- Fault: disconnect on chunk 1. Fails closed; resume cursor is 1.
    let faulty = FaultEndpoint::new("sender", payload.clone()).with_disconnect_at(1);
    let mut ledger = TransferLedger::new();
    let mut destination = MemoryDestination::new();
    let outcome = run_delta_transfer(
        &faulty,
        &payload,
        chunk_size,
        DEVICE_A_NOW_MS,
        &mut ledger,
        &mut destination,
    );
    match outcome {
        TransferOutcome::Failed {
            reason,
            resume_from,
            ..
        } => {
            assert_eq!(reason, TransferFailure::Disconnected);
            assert_eq!(resume_from, 1, "resume at the first unstaged chunk");
        }
        other => panic!("expected failed transfer, got {other:?}"),
    }
    assert!(!destination.published(), "disconnect must not publish");
    assert_eq!(
        ledger.staged_indices(),
        vec![0],
        "chunk 0 was staged before the fault"
    );

    // --- Fault: duplicate chunk injection fails closed.
    let dup = FaultEndpoint::new("sender", payload.clone()).with_duplicate_at(2);
    let mut ledger = TransferLedger::new();
    let mut destination = MemoryDestination::new();
    let outcome = run_delta_transfer(
        &dup,
        &payload,
        chunk_size,
        DEVICE_A_NOW_MS,
        &mut ledger,
        &mut destination,
    );
    match outcome {
        TransferOutcome::Failed { reason, .. } => {
            assert_eq!(reason, TransferFailure::DuplicateChunk { index: 2 });
        }
        other => panic!("expected failed transfer, got {other:?}"),
    }
    assert!(!destination.published(), "duplicate chunk must not publish");

    // --- Fault: corrupt chunk injection fails closed.
    let corrupt = FaultEndpoint::new("sender", payload.clone()).with_corrupt_at(0);
    let mut ledger = TransferLedger::new();
    let mut destination = MemoryDestination::new();
    let outcome = run_delta_transfer(
        &corrupt,
        &payload,
        chunk_size,
        DEVICE_A_NOW_MS,
        &mut ledger,
        &mut destination,
    );
    match outcome {
        TransferOutcome::Failed {
            reason,
            resume_from,
            ..
        } => {
            assert_eq!(reason, TransferFailure::CorruptChunk { index: 0 });
            assert_eq!(resume_from, 0);
        }
        other => panic!("expected failed transfer, got {other:?}"),
    }
    assert!(!destination.published(), "corrupt chunk must not publish");

    // --- Fault: mid-transfer source mutation fails closed.
    let mut mutated = FaultEndpoint::new("sender", payload.clone());
    mutated.set_source(b"XXXXXXXXXX".to_vec()); // same length, different bytes
    let mut ledger = TransferLedger::new();
    let mut destination = MemoryDestination::new();
    let outcome = run_delta_transfer(
        &mutated,
        &payload,
        chunk_size,
        DEVICE_A_NOW_MS,
        &mut ledger,
        &mut destination,
    );
    match outcome {
        TransferOutcome::Failed { reason, .. } => {
            assert_eq!(reason, TransferFailure::SourceMutated);
        }
        other => panic!("expected failed transfer, got {other:?}"),
    }
    assert!(!destination.published(), "mutated source must not publish");

    // --- Fault: expired authorization fails closed before any delivery.
    let expired =
        FaultEndpoint::new("sender", payload.clone()).with_auth_expired_at_unix_ms(DEVICE_A_NOW_MS);
    let mut ledger = TransferLedger::new();
    let mut destination = MemoryDestination::new();
    let outcome = run_delta_transfer(
        &expired,
        &payload,
        chunk_size,
        DEVICE_A_NOW_MS, // clock reading equals the expiry: expired (inclusive).
        &mut ledger,
        &mut destination,
    );
    match outcome {
        TransferOutcome::Failed { reason, .. } => {
            assert_eq!(reason, TransferFailure::AuthExpired);
        }
        other => panic!("expected failed transfer, got {other:?}"),
    }
    assert!(!destination.published(), "expired auth must not publish");
    assert!(
        ledger.staged_indices().is_empty(),
        "no chunk may be staged after auth expiry"
    );

    // --- Recovery: a repaired channel (fresh healthy endpoint) re-delivers
    // exactly the missing chunks and reaches full readback equivalence.
    let mut ledger = TransferLedger::new();
    let mut destination = MemoryDestination::new();
    // Attempt 1: disconnect on chunk 1.
    let faulty = FaultEndpoint::new("sender", payload.clone()).with_disconnect_at(1);
    let outcome = run_delta_transfer(
        &faulty,
        &payload,
        chunk_size,
        DEVICE_A_NOW_MS,
        &mut ledger,
        &mut destination,
    );
    assert!(matches!(outcome, TransferOutcome::Failed { .. }));
    assert!(!destination.published());
    assert_eq!(ledger.staged_indices(), vec![0]);

    // Attempt 2: healthy endpoint resumes from chunk 1.
    let healthy = FaultEndpoint::new("sender", payload.clone());
    let outcome = run_delta_transfer(
        &healthy,
        &payload,
        chunk_size,
        DEVICE_A_NOW_MS,
        &mut ledger,
        &mut destination,
    );
    assert!(matches!(
        outcome,
        TransferOutcome::Published {
            bytes_transferred: 10
        }
    ));
    assert!(destination.published());
    assert_eq!(destination.readback(), payload, "full readback equivalence");
    assert_eq!(ledger.staged_indices(), vec![0, 1, 2]);

    // --- Single-chunk edit: only the changed chunk index is re-transmitted.
    // Stage chunks 0 and 2 first, then "edit" chunk 1: missing_chunk_indices
    // reports exactly [1].
    let mut edited = payload.clone();
    edited[4] = b'X';
    let edited_manifest = split_into_chunks(&edited, chunk_size).expect("split edited payload");
    let staged = vec![0, 2];
    let missing = missing_chunk_indices(&edited_manifest, &staged);
    assert_eq!(
        missing,
        vec![1],
        "single-chunk edit re-transmits only chunk 1"
    );

    // The unchanged chunks keep their digests; only chunk 1's digest changed.
    assert_eq!(
        edited_manifest.chunks[0].expected_digest,
        manifest.chunks[0].expected_digest
    );
    assert_eq!(
        edited_manifest.chunks[2].expected_digest,
        manifest.chunks[2].expected_digest
    );
    assert_ne!(
        edited_manifest.chunks[1].expected_digest,
        manifest.chunks[1].expected_digest
    );

    // Whole-payload digest framing is deterministic and injective over the
    // ordered chunk digests.
    let whole_a = combine_chunk_revisions(&[
        manifest.chunks[0].expected_digest.clone(),
        manifest.chunks[1].expected_digest.clone(),
        manifest.chunks[2].expected_digest.clone(),
    ]);
    assert_eq!(whole_a, manifest.expected_whole_digest);
    let whole_b = combine_chunk_revisions(&[
        manifest.chunks[0].expected_digest.clone(),
        revision_of(b"different"),
        manifest.chunks[2].expected_digest.clone(),
    ]);
    assert_ne!(whole_b, manifest.expected_whole_digest);
}
