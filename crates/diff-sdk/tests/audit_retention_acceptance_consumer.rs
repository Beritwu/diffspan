//! Consumer coverage for the `audit_retention_acceptance` lane.
//!
//! Two consumer-side scenarios using only the public surface:
//!
//! 1. [`retention_drill_detects_skew_hold_conflict_gaps_duplicate_restore_and_digest_swap`]:
//!    retention/hold/archive dry-run protections, chain-verified restore
//!    planning, and detection of clock skew, active hold conflicts, audit chain
//!    gaps, duplicate restores and digest swaps without touching user data.
//! 2. [`clean_room_isolates_projects_distinguishes_tamper_vs_missing_and_blocks_distribution_on_revoke`]:
//!    zero cross-project log visibility across MCP, workflow, report and
//!    service surfaces, offline recomputation classifying valid, tampered and
//!    insufficient-originals records, and graceful degradation with blocked
//!    automatic distribution after enterprise privileges are revoked.

#![forbid(unsafe_code)]

use diff_sdk::audit_retention_acceptance::*;
use std::fs;
use std::path::PathBuf;

fn digest_of(bytes: &[u8]) -> String {
    diff_sdk::ContentRevision::of_bytes(bytes).0
}

fn unique_root(tag: &str) -> PathBuf {
    let unique = format!(
        "diff-sdk-audit-retention-acceptance-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let root = std::env::temp_dir().join(unique);
    fs::create_dir_all(&root).unwrap();
    root
}

#[test]
fn retention_drill_detects_skew_hold_conflict_gaps_duplicate_restore_and_digest_swap() {
    const DAY: u64 = 86_400;
    let now = 1_700_000_000u64 + 30 * DAY;
    let project = "audit-project";

    let retained = RetentionItem::from_payload(
        "retained",
        project,
        now - DAY,
        7 * DAY,
        b"retained audit evidence",
    );
    let expired = RetentionItem::from_payload(
        "expired",
        project,
        now - 10 * DAY,
        7 * DAY,
        b"expired audit evidence",
    );
    let held = RetentionItem::from_payload(
        "held",
        project,
        now - 10 * DAY,
        7 * DAY,
        b"held audit evidence",
    );
    let archived = RetentionItem::from_payload(
        "archived",
        project,
        now - 20 * DAY,
        7 * DAY,
        b"archived audit evidence",
    );
    let restorable = RetentionItem::from_payload(
        "restorable",
        project,
        now - DAY,
        30 * DAY,
        b"restorable audit evidence",
    );
    let restorable_digest = restorable.recorded_digest.clone();

    let all_items = vec![retained, expired, held, archived, restorable];
    let mut chain = Vec::new();
    let mut previous_digest: Option<String> = None;
    for (index, item) in all_items.iter().enumerate() {
        let entry = AuditChainEntry::new(
            (index as u64) + 1,
            item.evidence_id.clone(),
            item.recorded_digest.clone(),
            previous_digest,
        );
        previous_digest = Some(entry.entry_digest.clone());
        chain.push(entry);
    }

    let mut engine = AuditRetentionEngine::new(60);
    for item in all_items {
        engine.register_item(item);
    }
    for entry in chain {
        engine.add_chain_entry(entry);
    }
    engine.add_legal_hold(LegalHold {
        hold_id: "hold-held".to_string(),
        project_id: project.to_string(),
        evidence_ids: vec!["held".to_string()],
        active: true,
        reason: "active litigation hold".to_string(),
    });
    engine.add_legal_hold(LegalHold {
        hold_id: "hold-released".to_string(),
        project_id: project.to_string(),
        evidence_ids: vec!["expired".to_string()],
        active: true,
        reason: "released hold".to_string(),
    });
    assert!(engine.release_legal_hold("hold-released"));
    assert!(engine.archive_item("archived", now - DAY));

    let clean_clock = [ClockObservation {
        source_id: "primary-clock".to_string(),
        unix_seconds: now,
    }];
    let baseline = engine.run_drill(now, &clean_clock);

    // --- Positive: the drill is a dry run, protects retained/held/archived
    // items, reports the active hold conflict, and plans a chain-verified
    // restore for intact evidence.
    assert!(baseline.dry_run);
    assert!(!baseline.user_data_touched);
    assert!(baseline.expiration.dry_run);
    assert!(baseline.expiration.purged_evidence_ids.is_empty());
    assert_eq!(
        baseline.expiration.purge_candidates,
        vec!["expired".to_string()]
    );
    assert_eq!(
        baseline.expiration.retained_evidence_ids,
        vec!["retained".to_string(), "restorable".to_string()]
    );
    assert_eq!(
        baseline.expiration.held_evidence_ids,
        vec!["held".to_string()]
    );
    assert_eq!(
        baseline.expiration.archived_evidence_ids,
        vec!["archived".to_string()]
    );
    assert!(baseline.expiration.is_purge_candidate("expired"));
    assert!(!baseline.expiration.is_purge_candidate("retained"));
    assert!(!baseline.expiration.is_purge_candidate("held"));
    assert!(!baseline.expiration.is_purge_candidate("archived"));
    assert!(baseline.expiration.protected_items.iter().any(|item| {
        item.evidence_id == "held" && item.reason == ProtectionReason::ActiveLegalHold
    }));
    assert!(baseline.clock_skew.is_empty());
    assert!(baseline.chain_gaps.is_empty());
    assert!(baseline.duplicate_restores.is_empty());
    assert!(baseline.digest_swaps.is_empty());
    assert_eq!(baseline.hold_conflicts.len(), 1);
    assert_eq!(baseline.hold_conflicts[0].hold_id, "hold-held");
    assert_eq!(baseline.hold_conflicts[0].evidence_id, "held");
    assert!(baseline.has_integrity_findings());
    let baseline_json = serde_json::to_string(&baseline).unwrap();
    let baseline_roundtrip: RetentionDrillReport = serde_json::from_str(&baseline_json).unwrap();
    assert_eq!(baseline_roundtrip, baseline);

    let restore_request = RestorePlanRequest {
        restore_id: "restore-1".to_string(),
        project_id: project.to_string(),
        evidence_id: "restorable".to_string(),
        target_locator: "workspace/restored/restorable.evidence".to_string(),
        expected_digest: Some(restorable_digest.clone()),
    };
    let plan = engine.plan_restore(&restore_request, now, &clean_clock);
    assert!(plan.allowed);
    assert!(plan.chain_verified);
    assert!(plan.dry_run);
    assert!(!plan.writes_permitted);
    assert!(plan.blockers.is_empty());
    assert_eq!(
        plan.verified_digest.as_deref(),
        Some(restorable_digest.as_str())
    );

    // --- Failure: clock skew beyond the tolerance blocks the restore plan.
    let skewed_clock = [
        ClockObservation {
            source_id: "primary-clock".to_string(),
            unix_seconds: now,
        },
        ClockObservation {
            source_id: "drifted-replica".to_string(),
            unix_seconds: now + 3_600,
        },
    ];
    let skewed_report = engine.run_drill(now, &skewed_clock);
    assert_eq!(skewed_report.clock_skew.len(), 1);
    assert_eq!(skewed_report.clock_skew[0].source_id, "drifted-replica");
    assert_eq!(skewed_report.clock_skew[0].skew_seconds, 3_600);
    let skewed_plan = engine.plan_restore(&restore_request, now, &skewed_clock);
    assert!(!skewed_plan.allowed);
    assert!(skewed_plan
        .blockers
        .iter()
        .any(|blocker| blocker.code == RestoreBlockerCode::ClockSkewDetected));

    // --- Failure: an audit chain gap is detected and blocks restore.
    let gap_project = "gap-project";
    let gap_item_one = RetentionItem::from_payload(
        "gap-1",
        gap_project,
        now - DAY,
        30 * DAY,
        b"gap evidence one",
    );
    let gap_item_two = RetentionItem::from_payload(
        "gap-2",
        gap_project,
        now - DAY,
        30 * DAY,
        b"gap evidence two",
    );
    let gap_first = AuditChainEntry::new(1, "gap-1", gap_item_one.recorded_digest.clone(), None);
    let gap_skipped = AuditChainEntry::new(
        3,
        "gap-2",
        gap_item_two.recorded_digest.clone(),
        Some(gap_first.entry_digest.clone()),
    );
    let mut gapped = AuditRetentionEngine::new(60);
    gapped.register_item(gap_item_one);
    gapped.register_item(gap_item_two);
    gapped.add_chain_entry(gap_first);
    gapped.add_chain_entry(gap_skipped);
    let gap_report = gapped.run_drill(now, &clean_clock);
    assert_eq!(gap_report.chain_gaps.len(), 1);
    assert_eq!(
        gap_report.chain_gaps[0].kind,
        AuditChainGapKind::SequenceGap
    );
    assert_eq!(gap_report.chain_gaps[0].expected_sequence, 2);
    assert_eq!(gap_report.chain_gaps[0].observed_sequence, Some(3));
    let gap_plan = gapped.plan_restore(
        &RestorePlanRequest {
            restore_id: "restore-gap".to_string(),
            project_id: gap_project.to_string(),
            evidence_id: "gap-2".to_string(),
            target_locator: "workspace/restored/gap-2.evidence".to_string(),
            expected_digest: None,
        },
        now,
        &clean_clock,
    );
    assert!(!gap_plan.allowed);
    assert!(!gap_plan.chain_verified);
    assert!(gap_plan
        .blockers
        .iter()
        .any(|blocker| blocker.code == RestoreBlockerCode::AuditChainNotVerified));

    // --- Failure: duplicate restores are detected in history and blocked.
    let restore_record = RestoreRecord {
        restore_id: "restore-1".to_string(),
        project_id: project.to_string(),
        evidence_id: "restorable".to_string(),
        target_locator: restore_request.target_locator.clone(),
        restored_at_unix_seconds: now - 10,
        chain_verified: true,
    };
    engine.record_restore(restore_record.clone());
    engine.record_restore(RestoreRecord {
        restore_id: "restore-1-retry".to_string(),
        restored_at_unix_seconds: now,
        ..restore_record
    });
    let duplicate_report = engine.run_drill(now, &clean_clock);
    assert_eq!(duplicate_report.duplicate_restores.len(), 1);
    assert_eq!(
        duplicate_report.duplicate_restores[0].restore_id,
        "restore-1-retry"
    );
    assert_eq!(
        duplicate_report.duplicate_restores[0].duplicate_of_restore_id,
        "restore-1"
    );
    let duplicate_plan = engine.plan_restore(&restore_request, now, &clean_clock);
    assert!(!duplicate_plan.allowed);
    assert!(duplicate_plan
        .blockers
        .iter()
        .any(|blocker| blocker.code == RestoreBlockerCode::DuplicateRestore));

    // --- Failure: stored-copy and audit-chain digest swaps are detected and
    // block restore.
    let swap_project = "swap-project";
    let original_digest = digest_of(b"original evidence payload");
    let stored_digest = digest_of(b"swapped evidence payload");
    let chain_digest = digest_of(b"chain swapped evidence payload");
    let mut swapped_item = RetentionItem::from_payload(
        "swapped",
        swap_project,
        now - DAY,
        30 * DAY,
        b"original evidence payload",
    );
    swapped_item.stored_digest = stored_digest.clone();
    let swapped_entry = AuditChainEntry::new(1, "swapped", chain_digest.clone(), None);
    let mut swapped_engine = AuditRetentionEngine::new(60);
    swapped_engine.register_item(swapped_item);
    swapped_engine.add_chain_entry(swapped_entry);
    let swap_report = swapped_engine.run_drill(now, &clean_clock);
    assert_eq!(swap_report.digest_swaps.len(), 2);
    assert!(swap_report.digest_swaps.iter().any(|swap| {
        swap.source == DigestSwapSource::StoredCopy
            && swap.expected_digest == original_digest
            && swap.observed_digest == stored_digest
    }));
    assert!(swap_report.digest_swaps.iter().any(|swap| {
        swap.source == DigestSwapSource::AuditChainBinding && swap.observed_digest == chain_digest
    }));
    let swap_plan = swapped_engine.plan_restore(
        &RestorePlanRequest {
            restore_id: "restore-swap".to_string(),
            project_id: swap_project.to_string(),
            evidence_id: "swapped".to_string(),
            target_locator: "workspace/restored/swapped.evidence".to_string(),
            expected_digest: None,
        },
        now,
        &clean_clock,
    );
    assert!(!swap_plan.allowed);
    assert!(!swap_plan.chain_verified);
    assert!(swap_plan
        .blockers
        .iter()
        .any(|blocker| blocker.code == RestoreBlockerCode::DigestSwapDetected));
}

#[test]
fn clean_room_isolates_projects_distinguishes_tamper_vs_missing_and_blocks_distribution_on_revoke()
{
    let project_a = "project-alpha";
    let project_b = "project-beta";
    let mut harness = CleanRoomAcceptanceHarness::new(project_a, project_b);
    let recorded_at = 1_700_000_000u64;

    for surface in LogSurface::all() {
        harness.record_log(ProjectLogEntry::from_payload(
            project_a,
            format!("alpha-{}", surface.as_str()),
            surface,
            recorded_at,
            format!("alpha {} payload", surface.as_str()).as_bytes(),
        ));
        harness.record_log(ProjectLogEntry::from_payload(
            project_b,
            format!("beta-{}", surface.as_str()),
            surface,
            recorded_at,
            format!("beta {} payload", surface.as_str()).as_bytes(),
        ));
    }
    // Identical entry id in both projects resolves only to the requester's own
    // record, never to the other project's digest.
    harness.record_log(ProjectLogEntry::from_payload(
        project_a,
        "shared-report",
        LogSurface::Report,
        recorded_at + 1,
        b"alpha shared report",
    ));
    harness.record_log(ProjectLogEntry::from_payload(
        project_b,
        "shared-report",
        LogSurface::Report,
        recorded_at + 1,
        b"beta shared report",
    ));

    // --- Positive: each project sees only its own MCP, workflow, report and
    // service logs, with zero cross-project visibility.
    assert!(harness.read_log_entry(project_a, "beta-service").is_none());
    assert!(harness.read_log_entry(project_b, "alpha-mcp").is_none());
    let shared_a = harness.read_log_entry(project_a, "shared-report").unwrap();
    let shared_b = harness.read_log_entry(project_b, "shared-report").unwrap();
    assert_eq!(shared_a.project_id, project_a);
    assert_eq!(shared_b.project_id, project_b);
    assert_ne!(shared_a.digest, shared_b.digest);

    let alpha_view = harness.logs_for_project(project_a);
    let beta_view = harness.logs_for_project(project_b);
    assert_eq!(alpha_view.len(), 5);
    assert_eq!(beta_view.len(), 5);
    assert!(alpha_view.iter().all(|entry| entry.project_id == project_a));
    assert!(beta_view.iter().all(|entry| entry.project_id == project_b));
    assert!(alpha_view
        .iter()
        .all(|entry| !entry.entry_id.starts_with("beta-")));
    assert!(beta_view
        .iter()
        .all(|entry| !entry.entry_id.starts_with("alpha-")));

    let log_report = harness.verify_log_isolation();
    assert!(log_report.zero_cross_project_visibility);
    assert!(log_report.cross_project_leaks.is_empty());
    assert!(log_report.all_surfaces_observed);
    assert_eq!(log_report.project_a, project_a);
    assert_eq!(log_report.project_b, project_b);
    assert_eq!(log_report.project_a_surfaces.len(), 4);
    assert_eq!(log_report.project_b_surfaces.len(), 4);
    assert!(log_report
        .project_a_entries
        .contains(&"alpha-mcp".to_string()));
    assert!(log_report
        .project_a_entries
        .contains(&"shared-report".to_string()));
    assert!(!log_report
        .project_a_entries
        .contains(&"beta-service".to_string()));
    assert!(log_report
        .project_b_entries
        .contains(&"beta-service".to_string()));
    assert!(!log_report
        .project_b_entries
        .contains(&"alpha-mcp".to_string()));
    let log_json = serde_json::to_string(&log_report).unwrap();
    let log_roundtrip: CleanRoomLogReport = serde_json::from_str(&log_json).unwrap();
    assert_eq!(log_roundtrip, log_report);

    // --- Offline recomputation distinguishes valid, tampered and
    // insufficient-originals records.
    let original_left = b"alpha\nbeta\n".to_vec();
    let original_right = b"alpha\ngamma\n".to_vec();
    let valid_digest = offline_recomputation_digest(&original_left, &original_right)
        .expect("offline recomputation must succeed");
    let valid_request = OfflineRecomputationRequest {
        recomputation_id: "recompute-valid".to_string(),
        project_id: project_a.to_string(),
        surface: LogSurface::Workflow,
        recorded_digest: valid_digest.clone(),
        left_original: Some(original_left.clone()),
        right_original: Some(original_right),
    };
    let tampered_request = OfflineRecomputationRequest {
        recomputation_id: "recompute-tampered".to_string(),
        project_id: project_b.to_string(),
        surface: LogSurface::Service,
        recorded_digest: valid_digest.clone(),
        left_original: Some(original_left.clone()),
        right_original: Some(b"alpha\ntampered\n".to_vec()),
    };
    let missing_request = OfflineRecomputationRequest {
        recomputation_id: "recompute-missing".to_string(),
        project_id: project_a.to_string(),
        surface: LogSurface::Mcp,
        recorded_digest: valid_digest.clone(),
        left_original: Some(original_left),
        right_original: None,
    };
    harness.record_recomputation_request(valid_request.clone());
    harness.record_recomputation_request(tampered_request);
    harness.record_recomputation_request(missing_request.clone());

    let outcomes = harness.verify_recomputations();
    assert_eq!(outcomes.len(), 3);
    assert_eq!(outcomes[0].verdict, RecomputationVerdict::Valid);
    assert_eq!(
        outcomes[0].recomputed_digest.as_deref(),
        Some(valid_digest.as_str())
    );
    assert_eq!(outcomes[1].verdict, RecomputationVerdict::Tampered);
    assert!(outcomes[1].recomputed_digest.is_some());
    assert_ne!(
        outcomes[1].recomputed_digest.as_deref(),
        Some(valid_digest.as_str())
    );
    assert_eq!(
        outcomes[2].verdict,
        RecomputationVerdict::InsufficientOriginals
    );
    assert!(outcomes[2].recomputed_digest.is_none());
    assert_eq!(
        harness.offline_recomputation(&valid_request).verdict,
        RecomputationVerdict::Valid
    );
    assert_eq!(
        harness.offline_recomputation(&missing_request).verdict,
        RecomputationVerdict::InsufficientOriginals
    );
    let both_missing = OfflineRecomputationRequest {
        recomputation_id: "recompute-both-missing".to_string(),
        left_original: None,
        right_original: None,
        ..missing_request
    };
    assert_eq!(
        harness.offline_recomputation(&both_missing).verdict,
        RecomputationVerdict::InsufficientOriginals
    );

    // --- Graceful degradation: local file comparison and existing reports
    // stay functional while revoked enterprise privileges block automatic
    // distribution.
    let root = unique_root("clean-room");
    let left_path = root.join("left.txt");
    let right_path = root.join("right.txt");
    fs::write(&left_path, b"alpha\nbeta\n").unwrap();
    fs::write(&right_path, b"alpha\ngamma\n").unwrap();
    let left_text = left_path.to_string_lossy().into_owned();
    let right_text = right_path.to_string_lossy().into_owned();

    let healthy = harness.evaluate_graceful_degradation(&left_text, &right_text);
    assert!(!healthy.enterprise_privileges_revoked);
    assert!(healthy.local_file_comparison_functional);
    assert_eq!(
        healthy.local_comparison_status.as_deref(),
        Some("completed")
    );
    assert!(healthy.local_comparison_digest.is_some());
    assert!(healthy.existing_reports_functional);
    assert_eq!(healthy.existing_report_count, 4);
    assert!(healthy.automatic_distribution_permitted);
    assert!(!healthy.automatic_distribution_blocked);
    assert!(healthy.distribution_blockers.is_empty());

    harness.revoke_enterprise_privileges();
    assert!(harness.enterprise_privileges_revoked());
    let degraded = harness.evaluate_graceful_degradation(&left_text, &right_text);
    assert!(degraded.enterprise_privileges_revoked);
    assert!(degraded.local_file_comparison_functional);
    assert_eq!(
        degraded.local_comparison_status.as_deref(),
        Some("completed")
    );
    assert_eq!(
        degraded.local_comparison_digest,
        healthy.local_comparison_digest
    );
    assert!(degraded.existing_reports_functional);
    assert_eq!(
        degraded.existing_report_count,
        healthy.existing_report_count
    );
    assert!(!degraded.automatic_distribution_permitted);
    assert!(degraded.automatic_distribution_blocked);
    assert_eq!(
        degraded.distribution_blockers,
        vec!["enterprise_privileges_revoked".to_string()]
    );

    let alpha_reports = harness.existing_reports(project_a);
    let beta_reports = harness.existing_reports(project_b);
    assert_eq!(alpha_reports.len(), 2);
    assert_eq!(beta_reports.len(), 2);
    assert!(alpha_reports
        .iter()
        .all(|entry| entry.project_id == project_a && entry.surface == LogSurface::Report));
    assert!(beta_reports
        .iter()
        .all(|entry| entry.project_id == project_b && entry.surface == LogSurface::Report));
    assert!(harness.verify_log_isolation().zero_cross_project_visibility);

    let _ = fs::remove_dir_all(&root);
}
