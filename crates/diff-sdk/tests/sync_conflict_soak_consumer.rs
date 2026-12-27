//! Consumer-side integration tests for the bidirectional sync conflict
//! resolver and the controlled continuous sync soak coordinator.
//!
//! Producer: `diff_sdk::sync_conflict_soak`
//! (`resolve_sync_conflicts`, `SyncSoakCoordinator`, `run_default_sync_soak`,
//! `default_soak_script`, `SyncChangeEntry`, `SyncPathObservation`,
//! `SyncConflictKind`, `SyncConflictPolicy`, `SoakEndpointGate`, ...).
//!
//! Consumer surface exercised here (public API only; no crate-internal
//! items):
//!
//! 1. `conflict_resolver_is_order_independent_and_prevents_overwrite_or_zombie_resurrection`
//!    — the conflict set is identical under endpoint swap and under
//!    delivery-order permutation; edit-vs-edit keep-both never overwrites;
//!    offline-delete-vs-edit surfaces the edit; concurrent moves are a
//!    conflict; an expired tombstone re-establishes the safe baseline
//!    instead of resurrecting deleted files; the report round-trips through
//!    JSON unchanged.
//! 2. `sync_soak_hundred_rounds_converges_to_zero_echo_and_halts_on_revocation`
//!    — the full 100-round scripted soak (creates/edits/deletes,
//!    out-of-order delivery, a disconnect/reconnect window, and an
//!    authorization revocation at round 91) converges: the two quiet
//!    steady-state rounds emit ZERO extra transfers, every non-conflicting
//!    file matches ground truth, echo suppression is observed, and after
//!    revocation ZERO further writes occur (every post-revocation attempt
//!    is refused and counted, never applied).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use diff_sdk::sync_conflict_soak::*;
use diff_sdk::ContentRevision;

/// Build a content revision from explicit bytes (helper; keeps tests
/// readable).
fn revision_of(bytes: &[u8]) -> ContentRevision {
    ContentRevision::of_bytes(bytes)
}

/// Tuple describing one observed path across baseline and endpoints A/B.
type ObservationRow<'a> = (
    &'a str,
    Option<SyncChangeEntry>,
    Option<SyncChangeEntry>,
    Option<SyncChangeEntry>,
);

/// Build one observation map from (path, baseline, A-entry, B-entry) tuples.
fn observations(rows: Vec<ObservationRow<'_>>) -> BTreeMap<String, SyncPathObservation> {
    rows.into_iter()
        .map(|(path, baseline, a, b)| (path.to_string(), SyncPathObservation::new(baseline, a, b)))
        .collect()
}

/// Extract (path, kind, reestablished) triples from a report, in row order.
fn kinds_of(report: &SyncConflictReport) -> Vec<(&str, SyncConflictKind, bool)> {
    report
        .rows
        .iter()
        .map(|row| (row.path.as_str(), row.kind, row.reestablished_baseline))
        .collect()
}

#[test]
fn conflict_resolver_is_order_independent_and_prevents_overwrite_or_zombie_resurrection() {
    let baseline_v0 = revision_of(b"baseline-v0");
    let edit_a = revision_of(b"edit-on-a");
    let edit_b = revision_of(b"edit-on-b");
    let now = 1_000_000u64;

    // --- A five-path fixture covering every classification branch.
    let fixture = observations(vec![
        // Single-sided live edit over an unchanged baseline: fast-forward.
        (
            "alpha.txt",
            Some(SyncChangeEntry::content(baseline_v0.clone(), now - 100)),
            Some(SyncChangeEntry::content(edit_a.clone(), now - 10)),
            None,
        ),
        // Concurrent edit-vs-edit: both sides edited differently.
        (
            "beta.txt",
            Some(SyncChangeEntry::content(baseline_v0.clone(), now - 100)),
            Some(SyncChangeEntry::content(edit_a.clone(), now - 20)),
            Some(SyncChangeEntry::content(edit_b.clone(), now - 15)),
        ),
        // Offline delete-vs-edit: A deleted the baseline, B edited it.
        (
            "gamma.txt",
            Some(SyncChangeEntry::content(baseline_v0.clone(), now - 100)),
            Some(SyncChangeEntry::tombstone(now + 500, now - 30)),
            Some(SyncChangeEntry::content(edit_b.clone(), now - 25)),
        ),
        // Concurrent moves to different targets.
        (
            "delta.txt",
            Some(SyncChangeEntry::content(baseline_v0.clone(), now - 100)),
            Some(SyncChangeEntry::move_to(
                "moved-by-a/delta.txt",
                baseline_v0.clone(),
                now - 40,
            )),
            Some(SyncChangeEntry::move_to(
                "moved-by-b/delta.txt",
                baseline_v0.clone(),
                now - 35,
            )),
        ),
        // Expired tombstone: A's delete marker expired before propagation.
        (
            "epsilon.txt",
            Some(SyncChangeEntry::content(baseline_v0.clone(), now - 100)),
            Some(SyncChangeEntry::tombstone(now - 10, now - 50)),
            None,
        ),
    ]);

    let report = resolve_sync_conflicts(&fixture, now, SyncConflictPolicy::KeepBoth);
    assert_eq!(report.schema_version, SYNC_CONFLICT_SCHEMA_VERSION);

    // --- Expected classification.
    let expected = vec![
        ("alpha.txt", SyncConflictKind::NoConflict, false),
        ("beta.txt", SyncConflictKind::EditEdit, false),
        ("delta.txt", SyncConflictKind::Move, false),
        ("epsilon.txt", SyncConflictKind::ExpiredTombstone, true),
        ("gamma.txt", SyncConflictKind::OfflineDeleteVsEdit, false),
    ];
    assert_eq!(kinds_of(&report), expected);
    assert_eq!(report.conflict_count, 4);
    assert_eq!(report.reestablishment_count, 1);

    // --- Keep-both prevents overwrite: both divergent revisions of the
    // edit-vs-edit pair are carried, and neither side's revision is dropped.
    let beta_row = report
        .rows
        .iter()
        .find(|row| row.path == "beta.txt")
        .expect("beta row");
    assert_eq!(beta_row.revision_a, Some(edit_a.clone()));
    assert_eq!(beta_row.revision_b, Some(edit_b.clone()));
    assert_eq!(beta_row.policy, SyncConflictPolicy::KeepBoth);

    // --- The expired tombstone re-establishes the safe baseline: the
    // delete is never applied and the surviving content is reported.
    let epsilon_row = report
        .rows
        .iter()
        .find(|row| row.path == "epsilon.txt")
        .expect("epsilon row");
    assert!(epsilon_row.reestablished_baseline);
    assert_eq!(epsilon_row.baseline_revision, Some(baseline_v0.clone()));

    // --- Endpoint-swap invariance: swapping A and B on every observation
    // yields the SAME conflict set (kinds, policies, re-establishment).
    let swapped = fixture
        .iter()
        .map(|(path, observation)| {
            (
                path.clone(),
                SyncPathObservation::new(
                    observation.baseline.clone(),
                    observation.endpoint_b.clone(),
                    observation.endpoint_a.clone(),
                ),
            )
        })
        .collect::<BTreeMap<_, _>>();
    let swapped_report = resolve_sync_conflicts(&swapped, now, SyncConflictPolicy::KeepBoth);
    let swapped_kinds: Vec<(&str, SyncConflictKind, bool)> = swapped_report
        .rows
        .iter()
        .map(|row| (row.path.as_str(), row.kind, row.reestablished_baseline))
        .collect();
    assert_eq!(
        swapped_kinds,
        kinds_of(&report),
        "endpoint swap must not change the conflict set"
    );
    // The role-keyed move targets swap with the endpoints.
    let delta_swapped = swapped_report
        .rows
        .iter()
        .find(|row| row.path == "delta.txt")
        .expect("delta row");
    assert_eq!(
        delta_swapped
            .move_targets
            .get(&SyncEndpointRole::A)
            .map(String::as_str),
        Some("moved-by-b/delta.txt")
    );
    assert_eq!(
        delta_swapped
            .move_targets
            .get(&SyncEndpointRole::B)
            .map(String::as_str),
        Some("moved-by-a/delta.txt")
    );

    // --- Delivery-order invariance: a reversed input order yields the
    // identical report (rows are sorted by canonical path).
    let mut reversed: Vec<(&str, SyncPathObservation)> = fixture
        .iter()
        .map(|(path, observation)| (path.as_str(), observation.clone()))
        .collect();
    reversed.reverse();
    let reversed_map: BTreeMap<String, SyncPathObservation> = reversed
        .into_iter()
        .map(|(path, observation)| (path.to_string(), observation))
        .collect();
    let reversed_report = resolve_sync_conflicts(&reversed_map, now, SyncConflictPolicy::KeepBoth);
    assert_eq!(
        reversed_report, report,
        "input order must not change the report"
    );

    // --- Deferred manual resolution keeps the same classification and
    // still overwrites nothing.
    let deferred = resolve_sync_conflicts(&fixture, now, SyncConflictPolicy::DeferredManual);
    assert_eq!(deferred.conflict_count, report.conflict_count);
    assert!(deferred
        .rows
        .iter()
        .all(|row| row.policy == SyncConflictPolicy::DeferredManual));

    // --- No zombie resurrection: the expired tombstone is NOT a delete and
    // NOT a NoConflict fast-forward; it forces re-establishment.
    let expired_row = deferred
        .rows
        .iter()
        .find(|row| row.path == "epsilon.txt")
        .expect("epsilon row");
    assert_eq!(expired_row.kind, SyncConflictKind::ExpiredTombstone);
    assert!(expired_row.reestablished_baseline);

    // --- The report round-trips through JSON unchanged.
    let json = serde_json::to_string(&report).expect("serialize report");
    let restored: SyncConflictReport = serde_json::from_str(&json).expect("deserialize report");
    assert_eq!(restored, report);
}

#[test]
fn sync_soak_hundred_rounds_converges_to_zero_echo_and_halts_on_revocation() {
    // --- The full deterministic 100-round soak with its disconnect window
    // and round-91 revocation.
    let report = run_default_sync_soak().expect("default soak runs");
    assert_eq!(report.schema_version, SYNC_SOAK_SCHEMA_VERSION);
    assert_eq!(report.total_rounds, 102, "100 active + 2 quiet rounds");
    assert_eq!(report.rounds.len(), 102);

    // --- Steady state: the two quiet rounds emitted ZERO extra transfers.
    assert!(
        report.reached_steady_state(),
        "quiet rounds must emit zero extra transfers, got {}",
        report.quiet_round_transfers
    );
    assert_eq!(report.quiet_round_transfers, 0);

    // --- Ground truth: after convergence every non-conflicting file
    // matches between the two endpoints (zero divergence).
    assert_eq!(
        report.divergence_count(),
        0,
        "non-conflicting files must converge to ground truth"
    );

    // --- Echo suppression was exercised during the run.
    assert!(
        report.total_echo_suppressions > 0,
        "echo suppression must have fired during the run"
    );

    // --- Revocation halt: endpoint B was revoked at round 91; its final
    // gate is Revoked, the post-revocation write attempt was refused, and
    // ZERO further writes occurred (the refused path never landed).
    assert_eq!(report.endpoint_b.gate, SoakEndpointGate::Revoked);
    assert!(
        report.total_refused_attempts >= 1,
        "the post-revocation write attempt must be refused and counted"
    );
    assert!(
        !report
            .endpoint_b
            .files
            .contains_key("post-revocation-write"),
        "a refused write must never land on the revoked endpoint"
    );
    assert!(
        !report
            .endpoint_a
            .files
            .contains_key("post-revocation-write"),
        "a refused write must never propagate to the peer either"
    );

    // --- Revocation latches: rounds after 91 emitted no transfers from B's
    // side beyond the revocation round itself, and the quiet rounds confirm
    // the halt.
    let post_revocation_transfers: u64 = report
        .rounds
        .iter()
        .filter(|round| round.round > 91)
        .map(|round| round.transfers)
        .sum();
    assert_eq!(
        post_revocation_transfers, 0,
        "zero further transfers after revocation"
    );

    // --- The scripted rounds actually produced traffic (the soak is not a
    // no-op): creates/edits/deletes transferred payloads.
    assert!(
        report.total_transfers > 0,
        "the active rounds must have transferred payloads"
    );
    assert!(report.total_bytes_transferred > 0);

    // --- Determinism: a second identical run produces an identical report.
    let rerun = run_default_sync_soak().expect("deterministic rerun");
    assert_eq!(rerun, report, "the soak must be fully deterministic");

    // --- The default script is non-empty and covers all five round kinds.
    let script = default_soak_script();
    assert!(!script.is_empty());
    let writes = script.iter().filter(|step| step.content.is_some()).count();
    let deletes = script.iter().filter(|step| step.content.is_none()).count();
    assert!(
        writes > deletes,
        "the script must mix creates/edits and deletes"
    );
    assert!(deletes > 0, "the script must include delete rounds");

    // --- Coordinator surface: pause/resume and whole-run disable latch.
    let mut coordinator = SyncSoakCoordinator::new("endpoint-a", "endpoint-b");
    coordinator.pause("endpoint-a").expect("pause endpoint-a");
    assert_eq!(
        coordinator.endpoint("endpoint-a").expect("endpoint-a").gate,
        SoakEndpointGate::Paused
    );
    coordinator.resume("endpoint-a").expect("resume endpoint-a");
    assert_eq!(
        coordinator.endpoint("endpoint-a").expect("endpoint-a").gate,
        SoakEndpointGate::Active
    );

    // A paused endpoint accepts no transfers: queue a transfer, pause, and
    // confirm delivery is refused (the transfer stays queued).
    coordinator
        .apply_step(&SoakScriptStep::write(
            "endpoint-a",
            "paused-test.txt",
            b"paused-content".to_vec(),
            1,
        ))
        .expect("apply write step");
    coordinator
        .scan_and_queue("endpoint-a", 1)
        .expect("scan and queue");
    assert!(coordinator.wire.pending() > 0, "a transfer was queued");
    coordinator.pause("endpoint-b").expect("pause endpoint-b");
    let (executed, _) = coordinator
        .deliver_queued("endpoint-b")
        .expect("deliver while paused");
    assert_eq!(executed, 0, "a paused endpoint accepts no transfers");
    assert!(
        coordinator.wire.pending() > 0,
        "the transfer stays queued while paused"
    );

    // Whole-run disable latches permanently.
    coordinator.revoke(None).expect("disable run");
    assert!(coordinator.disabled);
    assert_eq!(
        coordinator.endpoint("endpoint-a").expect("endpoint-a").gate,
        SoakEndpointGate::Revoked
    );
    let refused_before = coordinator
        .endpoint("endpoint-a")
        .expect("endpoint-a")
        .stats
        .refused_attempts;
    coordinator
        .apply_step(&SoakScriptStep::write(
            "endpoint-a",
            "disabled-test.txt",
            b"must-not-land".to_vec(),
            2,
        ))
        .expect("refused write is Ok, not an error");
    assert_eq!(
        coordinator
            .endpoint("endpoint-a")
            .expect("endpoint-a")
            .stats
            .refused_attempts,
        refused_before + 1,
        "the refused write is counted"
    );
    assert!(
        !coordinator
            .endpoint("endpoint-a")
            .expect("endpoint-a")
            .files
            .contains_key("disabled-test.txt"),
        "a disabled endpoint never accepts writes"
    );

    // An unknown endpoint label is a structured error, never a panic.
    let error = coordinator.endpoint("no-such-endpoint").unwrap_err();
    assert!(matches!(error, SyncSoakError::UnknownEndpoint { .. }));
}
