//! Consumer coverage for the `scale_concurrency` lane (private enterprise
//! scale lane).
//!
//! Two scenarios, both written strictly from the consumer side (only the
//! public `scale_concurrency` surface is used; no crate-internal items):
//!
//! 1. [`tiered_scale_recorder_measures_tiers_without_large_scale_extrapolation`]:
//!    deterministic 1k/10k executions are recorded as `Measured` with real
//!    numbers and reconciled manifest/change-event/sample counts, while the
//!    100k and 1m tiers stay `NotExecuted` with all-`None` metrics and
//!    `extrapolated == false` — including a failing scenario where a
//!    manifest total disagrees with the change-event coverage, which
//!    downgrades that tier instead of passing it.
//! 2. [`fair_scheduler_prevents_starvation_under_flood_slow_client_and_cancel`]:
//!    real multi-threaded runs at concurrency 1, 8 and 32 under a
//!    single-project flood (bounded-queue backpressure), a slow client
//!    (timeout), a disconnect (retryable tracking) and cancellations (at
//!    submission and at runtime via `FairController::cancel_op`); healthy
//!    projects keep making progress, `cross_project_leaks` and
//!    `false_identical_count` stay zero, and every submitted op reaches a
//!    terminal or trackable retryable state.

use diff_sdk::scale_concurrency::{
    record_tiered_benchmark, run_fair_scheduler, start_fair_scheduler, ChangeEventRecord,
    ConcurrencyLevel, OpTerminalState, ProjectQuota, QueuedOp, SampledOriginal, ScaleTier,
    TierExecution, TierExecutionStatus,
};
use std::collections::HashMap;
use std::time::Duration;

// ---------------------------------------------------------------------------
// Tiered scale recorder
// ---------------------------------------------------------------------------

/// Build deterministic, reconciled change events for one tier: `count`
/// distinct objects, each with one event whose fingerprint is derived from
/// its index.
fn deterministic_events(count: u64) -> Vec<ChangeEventRecord> {
    (0..count)
        .map(|index| ChangeEventRecord {
            object_path: format!("corpus/{index:06}"),
            content_hash: index.wrapping_mul(31).wrapping_add(7),
        })
        .collect()
}

/// Build one fully specified tier execution with `event_count` change
/// events and two sampled originals taken from those events.
fn tier_facts(
    tier: ScaleTier,
    event_count: u64,
    full_build_ms: u64,
    incremental_update_ms: u64,
    restart_ms: u64,
    rebuild_ms: u64,
) -> TierExecution {
    let events = deterministic_events(event_count);
    let midpoint = events.len() / 2;
    let sampled_originals = vec![
        SampledOriginal {
            object_path: events[0].object_path.clone(),
            recheck_hash: events[0].content_hash,
        },
        SampledOriginal {
            object_path: events[midpoint].object_path.clone(),
            recheck_hash: events[midpoint].content_hash,
        },
    ];
    TierExecution {
        tier,
        full_build_ms,
        incremental_update_ms,
        restart_ms,
        rebuild_ms,
        recall_at_k: 1.0,
        peak_disk_bytes: 4096 * event_count.max(1),
        query_p95_ms: 2,
        manifest_changed_objects: event_count,
        change_events: events,
        sampled_originals,
    }
}

#[test]
fn tiered_scale_recorder_measures_tiers_without_large_scale_extrapolation() {
    // --- Positive scenario: 1k and 10k measured; 100k and 1m unexecuted. --
    let executions = vec![
        tier_facts(ScaleTier::Objects1k, 1_000, 12, 3, 8, 11),
        tier_facts(ScaleTier::Objects10k, 10_000, 140, 21, 55, 133),
    ];
    let record = record_tiered_benchmark(&executions);

    // The ladder is complete and in order.
    assert_eq!(record.tiers.len(), 4);
    let tiers: Vec<ScaleTier> = record.tiers.iter().map(|tier| tier.tier).collect();
    assert_eq!(
        tiers,
        vec![
            ScaleTier::Objects1k,
            ScaleTier::Objects10k,
            ScaleTier::Objects100k,
            ScaleTier::Objects1m,
        ]
    );

    // Measured tiers carry the exact supplied numbers and reconciled flags.
    let tier_1k = &record.tiers[0];
    assert_eq!(tier_1k.status, TierExecutionStatus::Measured);
    assert_eq!(tier_1k.metrics.full_build_ms, Some(12));
    assert_eq!(tier_1k.metrics.incremental_update_ms, Some(3));
    assert_eq!(tier_1k.metrics.restart_ms, Some(8));
    assert_eq!(tier_1k.metrics.rebuild_ms, Some(11));
    assert_eq!(tier_1k.metrics.recall_at_k, Some(1.0));
    assert_eq!(tier_1k.metrics.peak_disk_bytes, Some(4096 * 1_000));
    assert_eq!(tier_1k.metrics.query_p95_ms, Some(2));
    assert!(tier_1k.metrics.manifest_reconciled);
    assert_eq!(tier_1k.metrics.sampled_originals_checked, 2);
    assert!(!tier_1k.metrics.extrapolated);
    assert!(tier_1k.reconciliation.reconciled);
    assert_eq!(tier_1k.reconciliation.change_event_count, 1_000);
    assert_eq!(tier_1k.reconciliation.distinct_changed_objects, 1_000);
    assert_eq!(tier_1k.reconciliation.manifest_entries, 1_000);
    assert_eq!(tier_1k.reconciliation.sample_mismatches, 0);
    assert!(tier_1k.skip_reason.is_none());

    let tier_10k = &record.tiers[1];
    assert_eq!(tier_10k.status, TierExecutionStatus::Measured);
    assert_eq!(tier_10k.metrics.full_build_ms, Some(140));
    assert_eq!(tier_10k.metrics.incremental_update_ms, Some(21));
    assert!(tier_10k.metrics.manifest_reconciled);
    assert!(!tier_10k.metrics.extrapolated);

    // Unexecuted tiers: structurally no timings, never extrapolated.
    for tier in [&record.tiers[2], &record.tiers[3]] {
        assert_eq!(tier.status, TierExecutionStatus::NotExecuted);
        assert_eq!(tier.metrics.full_build_ms, None);
        assert_eq!(tier.metrics.incremental_update_ms, None);
        assert_eq!(tier.metrics.restart_ms, None);
        assert_eq!(tier.metrics.rebuild_ms, None);
        assert_eq!(tier.metrics.recall_at_k, None);
        assert_eq!(tier.metrics.peak_disk_bytes, None);
        assert_eq!(tier.metrics.query_p95_ms, None);
        assert!(!tier.metrics.manifest_reconciled);
        assert_eq!(tier.metrics.sampled_originals_checked, 0);
        assert!(
            !tier.metrics.extrapolated,
            "unexecuted tier must never be marked extrapolated"
        );
        let reason = tier.skip_reason.as_ref().expect("skip reason");
        assert_eq!(reason.reason, "not_executed");
    }

    // --- Failure scenario: manifest disagrees with change-event coverage. -
    let mut broken = tier_facts(ScaleTier::Objects10k, 10_000, 140, 21, 55, 133);
    // Declare a manifest total that does not match the events supplied.
    broken.manifest_changed_objects = 9_999;
    let record = record_tiered_benchmark(&[broken]);
    let tier_10k = &record.tiers[1];
    assert_eq!(tier_10k.status, TierExecutionStatus::NotExecuted);
    assert!(!tier_10k.reconciliation.reconciled);
    assert_eq!(tier_10k.reconciliation.sample_mismatches, 0);
    assert_eq!(tier_10k.metrics.full_build_ms, None);
    assert!(!tier_10k.metrics.extrapolated);
    let reason = tier_10k.skip_reason.as_ref().expect("skip reason");
    assert_eq!(reason.reason, "manifest_reconciliation_failed");

    // --- Failure scenario: a sampled original disagrees with the index. --
    let mut sample_conflict = tier_facts(ScaleTier::Objects1k, 1_000, 12, 3, 8, 11);
    sample_conflict.sampled_originals[0].recheck_hash ^= 0xFFFF;
    let record = record_tiered_benchmark(&[sample_conflict]);
    let tier_1k = &record.tiers[0];
    assert_eq!(tier_1k.status, TierExecutionStatus::NotExecuted);
    assert_eq!(tier_1k.reconciliation.sample_mismatches, 1);
    assert_eq!(tier_1k.metrics.full_build_ms, None);
    assert!(!tier_1k.metrics.extrapolated);
    let reason = tier_1k.skip_reason.as_ref().expect("skip reason");
    assert_eq!(reason.reason, "sampled_original_mismatch");
}

// ---------------------------------------------------------------------------
// Fair multi-project concurrent scheduler
// ---------------------------------------------------------------------------

/// Build one op with all simulation flags off.
fn op(project_id: &str, op_id: &str, fingerprint: u64) -> QueuedOp {
    QueuedOp {
        project_id: project_id.to_string(),
        op_id: op_id.to_string(),
        payload_fingerprint: fingerprint,
        simulate_disconnect: false,
        simulate_slow: false,
        cancel: false,
    }
}

/// Default quota used by the scheduler scenarios: generous queue, short
/// timeout so the slow-client scenario stays fast.
fn quota(max_queue_depth: usize, op_timeout_ms: u64) -> ProjectQuota {
    ProjectQuota {
        max_queue_depth,
        op_timeout: Duration::from_millis(op_timeout_ms),
    }
}

#[test]
fn fair_scheduler_prevents_starvation_under_flood_slow_client_and_cancel() {
    // --- Scenario matrix at concurrency 1, 8 and 32. ----------------------
    for level in [
        ConcurrencyLevel::C1,
        ConcurrencyLevel::C8,
        ConcurrencyLevel::C32,
    ] {
        // Projects: "flood" (the flooding client), "slow" (the stalled
        // client), "healthy-a" and "healthy-b" (must keep progressing).
        let mut quotas: HashMap<String, ProjectQuota> = HashMap::new();
        quotas.insert("flood".to_string(), quota(4, 5_000));
        quotas.insert("healthy-a".to_string(), quota(64, 5_000));
        quotas.insert("healthy-b".to_string(), quota(64, 5_000));
        quotas.insert("slow".to_string(), quota(4, 120));

        let mut ops: Vec<QueuedOp> = Vec::new();
        // Single-project flood: 16 ops against a queue depth of 4. The
        // coordinator submits everything before any worker starts, so the
        // queue holds at most 4 and at least 12 must be
        // backpressure-rejected while the rest run.
        for index in 0..16 {
            ops.push(op(
                "flood",
                &format!("flood-{index:02}"),
                1_000 + index as u64,
            ));
        }
        // Slow client: one op that stalls past its 120 ms timeout.
        let mut slow_op = op("slow", "slow-00", 9_000);
        slow_op.simulate_slow = true;
        ops.push(slow_op);
        // Disconnect: tracked as retryable, never silently dropped.
        let mut disconnect_op = op("healthy-a", "disconnect-00", 9_100);
        disconnect_op.simulate_disconnect = true;
        ops.push(disconnect_op);
        // Cancel at submission: terminal, never executed.
        let mut cancel_op = op("healthy-b", "cancel-submit", 9_200);
        cancel_op.cancel = true;
        ops.push(cancel_op);
        // Healthy traffic that must complete despite the flood.
        for index in 0..12 {
            ops.push(op(
                "healthy-a",
                &format!("healthy-a-{index:02}"),
                2_000 + index as u64,
            ));
        }
        for index in 0..12 {
            ops.push(op(
                "healthy-b",
                &format!("healthy-b-{index:02}"),
                3_000 + index as u64,
            ));
        }
        // Keep a pristine copy for the per-op order check below (the ops
        // vec is moved into the scheduler).
        let submitted_ops: Vec<QueuedOp> = ops.clone();

        // Runtime cancellation: cancel a queued healthy-a op shortly after
        // the run starts, via the FairController handle.
        let (run, controller) = start_fair_scheduler(
            level,
            &quotas,
            ops,
            Some(|submitted: &QueuedOp| submitted.payload_fingerprint),
        );
        let cancel_target = "healthy-a-03".to_string();
        let canceller = controller.clone();
        let canceller_thread = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(5));
            canceller.cancel_op(&cancel_target);
        });
        let result = run.finish();
        canceller_thread.join().expect("canceller thread panicked");

        let metrics = &result.metrics;
        assert_eq!(metrics.concurrency_level, level.workers());
        assert_eq!(
            metrics.submitted,
            result.outcomes.len() as u64,
            "every submitted op must have exactly one outcome"
        );

        // Zero cross-project leaks and zero false identical verdicts, at
        // every concurrency level.
        assert_eq!(metrics.cross_project_leaks, 0);
        assert_eq!(metrics.false_identical_count, 0);

        // Flood backpressure: the flood project absorbed rejections and
        // its successful ops never exceeded its queue share.
        let flood_backpressure = metrics
            .per_project_backpressure
            .iter()
            .find(|(id, _)| id == "flood")
            .map(|(_, count)| *count)
            .expect("flood project present in metrics");
        assert!(
            flood_backpressure >= 8,
            "flood must trigger backpressure, got {flood_backpressure}"
        );
        let flood_succeeded = metrics
            .per_project_succeeded
            .iter()
            .find(|(id, _)| id == "flood")
            .map(|(_, count)| *count)
            .expect("flood project present in metrics");
        assert!(flood_succeeded + flood_backpressure == 16);

        // Healthy projects kept making progress despite the flood: healthy-a
        // submitted 12 ops + 1 disconnect; healthy-b submitted 12 ops + 1
        // cancel-at-submission (13 total, so 12 complete).
        let healthy_a = metrics
            .per_project_succeeded
            .iter()
            .find(|(id, _)| id == "healthy-a")
            .map(|(_, count)| *count)
            .expect("healthy-a present");
        let healthy_b = metrics
            .per_project_succeeded
            .iter()
            .find(|(id, _)| id == "healthy-b")
            .map(|(_, count)| *count)
            .expect("healthy-b present");
        assert!(
            healthy_a >= 10,
            "healthy-a must keep progressing, got {healthy_a}"
        );
        assert_eq!(
            healthy_b, 12,
            "healthy-b: 13 submitted ops minus 1 cancel-at-submission"
        );

        // Slow client timed out; disconnect is tracked retryable; the
        // cancel-at-submission op is cancelled (and runtime cancel counts if
        // it won the race before dispatch).
        let runtime_cancelled = result.outcomes.iter().any(|outcome| {
            outcome.op_id == "healthy-a-03" && outcome.state == OpTerminalState::Cancelled
        });
        let expected_cancelled = if runtime_cancelled { 2 } else { 1 };
        assert_eq!(metrics.timed_out, 1, "slow client must time out");
        assert_eq!(metrics.retryable_tracked, 1, "disconnect must be tracked");
        assert_eq!(
            metrics.cancelled, expected_cancelled,
            "submission cancellation plus runtime cancellation when queued"
        );

        // State totals reconcile.
        assert_eq!(
            metrics.succeeded
                + metrics.backpressure_rejected
                + metrics.timed_out
                + metrics.cancelled
                + metrics.retryable_tracked,
            metrics.submitted
        );

        // Per-op verification: outcomes are in submission order, every
        // succeeded op carries a verdict matching its own project and op
        // id, and no op is in an unknown state.
        for (index, outcome) in result.outcomes.iter().enumerate() {
            assert_eq!(outcome.op_id, submitted_ops[index].op_id);
            assert_eq!(outcome.project_id, submitted_ops[index].project_id);
            match outcome.state {
                OpTerminalState::Succeeded => {
                    let verdict = outcome.verdict.as_ref().expect("succeeded verdict");
                    assert_eq!(verdict.project_id, outcome.project_id);
                    assert_eq!(verdict.op_id, outcome.op_id);
                    assert_eq!(
                        verdict.verdict_fingerprint,
                        submitted_ops[index].payload_fingerprint
                    );
                    assert!(verdict.identical);
                }
                OpTerminalState::BackpressureRejected
                | OpTerminalState::TimedOut
                | OpTerminalState::Cancelled
                | OpTerminalState::RetryableTracked => {
                    assert!(outcome.verdict.is_none());
                }
            }
        }

        // The runtime-cancelled op reached a terminal or trackable state.
        let cancelled_op = result
            .outcomes
            .iter()
            .find(|outcome| outcome.op_id == "healthy-a-03")
            .expect("runtime-cancelled op present");
        assert!(
            cancelled_op.state == OpTerminalState::Cancelled
                || cancelled_op.state == OpTerminalState::Succeeded,
            "runtime cancel races dispatch; either outcome is terminal, got {:?}",
            cancelled_op.state
        );

        // Peak in flight is bounded by the worker count (and at least 1 for
        // any run that executed work).
        assert!(metrics.peak_in_flight >= 1);
        assert!(
            metrics.peak_in_flight <= level.workers() as u64,
            "peak in flight {} exceeds worker count {}",
            metrics.peak_in_flight,
            level.workers()
        );

        // Deterministic re-run without the runtime cancellation: same
        // submission set, same invariants.
        let plain = run_fair_scheduler(
            level,
            &quotas,
            submitted_ops.clone(),
            Some(|submitted: &QueuedOp| submitted.payload_fingerprint),
        );
        assert_eq!(plain.metrics.cross_project_leaks, 0);
        assert_eq!(plain.metrics.false_identical_count, 0);
        assert_eq!(plain.metrics.cancelled, 1, "only cancel-at-submission");
        assert_eq!(plain.metrics.timed_out, 1);
        assert_eq!(plain.metrics.retryable_tracked, 1);
    }
}
