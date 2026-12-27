//! Consumer-side integration tests for the evaluation CI suite and the
//! pre-release same-revision re-verification ledger.
//!
//! Producer: `diff_sdk::eval_ci_release` (selected-group evaluation over
//! frozen metric manifests and per-sample evidence; pure ledger-backed
//! pre-release verification).
//!
//! 1. [`selected_eval_groups_match_four_scenarios_and_block_unexecuted_required_checks`]:
//!    only caller-selected groups run, and the four canonical outcomes are
//!    reproduced exactly — a cost-only spike blocks, a single missing sample
//!    blocks and flags coverage incomplete, a boundary-equal degradation
//!    passes, and a complete all-pass group passes; unexecuted required checks
//!    never pass and unselected groups never run.
//! 2. [`pre_release_verifier_blocks_repack_rule_drift_missing_arch_and_expired_reports`]:
//!    identical-revision reruns and manual sign-off are allowed while
//!    repackaged binaries, rule drift, missing architecture coverage, expired
//!    reports, updated candidates and revocation block; the verifier has zero
//!    remote side effects and is deterministic.
//!
//! No test is ignored and no internal task, gate or case identifiers appear
//! here.

#![forbid(unsafe_code)]

use diff_sdk::eval_baseline::{
    canonical_digest_text, format_digest_hex, EvalBaselineManifest, EvalMetricEntry, EvalMetricUnit,
};
use diff_sdk::eval_ci_release::*;
use diff_sdk::eval_thresholds::{
    BudgetDimension, GateVerdict, MetricBudgetDecl, MetricDirection, MetricOutcome, MetricUnit,
    SampleMetricObservation,
};

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

/// Build a valid frozen baseline manifest over the expected samples.
fn frozen_manifest(group: &str, expected: &[&str], metric_names: &[&str]) -> EvalBaselineManifest {
    let mut manifest = EvalBaselineManifest::new(format!("manifest-{group}"));
    manifest.dataset = "corpus-alpha".to_string();
    manifest.model = "model-alpha".to_string();
    manifest.prompt_template = "template-alpha".to_string();
    manifest.run_batch = "batch-alpha".to_string();
    manifest.rule_version = "rules-v1".to_string();
    manifest.metric_units = metric_names
        .iter()
        .map(|name| EvalMetricEntry {
            name: (*name).to_string(),
            value: 0.0,
            unit: EvalMetricUnit::Fraction,
        })
        .collect();
    manifest.expected_sample_ids = expected.iter().map(|id| (*id).to_string()).collect();
    manifest.canonical_input_digest =
        Some(format_digest_hex(canonical_digest_text("canonical-inputs")));
    manifest.canonical_output_digest = Some(format_digest_hex(canonical_digest_text(
        "canonical-outputs",
    )));
    manifest
}

/// Build one metric budget declaration.
fn budget(
    name: &str,
    direction: MetricDirection,
    unit: MetricUnit,
    max_pp: Option<f64>,
    max_relative: Option<f64>,
) -> MetricBudgetDecl {
    MetricBudgetDecl {
        name: name.to_string(),
        label: name.to_string(),
        direction,
        unit,
        max_pp_degradation: max_pp,
        max_relative_degradation: max_relative,
    }
}

/// Build one registered rule group.
fn rule_group(
    name: &str,
    expected: &[&str],
    metric_names: &[&str],
    budgets: Vec<MetricBudgetDecl>,
    required_checks: &[&str],
) -> EvalCiRuleGroup {
    EvalCiRuleGroup {
        group: name.to_string(),
        label: format!("group {name}"),
        manifest: frozen_manifest(name, expected, metric_names),
        budgets,
        required_checks: required_checks
            .iter()
            .map(|check| (*check).to_string())
            .collect(),
    }
}

/// Build one per-sample observation.
fn observation(
    group: &str,
    sample_id: &str,
    metric: &str,
    baseline: f64,
    candidate: f64,
) -> SampleMetricObservation {
    SampleMetricObservation {
        sample_id: sample_id.to_string(),
        group: group.to_string(),
        metric: metric.to_string(),
        baseline: Some(baseline),
        candidate: Some(candidate),
    }
}

/// Build one required-check execution record.
fn check_record(group: &str, check_id: &str, ran: bool, passed: bool) -> EvalCiCheckRecord {
    EvalCiCheckRecord {
        group: group.to_string(),
        check_id: check_id.to_string(),
        ran,
        passed,
        detail: None,
    }
}

/// Find the report of one selected group.
fn group_report<'a>(report: &'a EvalCiSuiteReport, name: &str) -> &'a EvalGroupReport {
    report
        .groups
        .iter()
        .find(|group| group.group == name)
        .unwrap_or_else(|| panic!("group `{name}` must be present in report"))
}

/// Build one artifact digest.
fn artifact(name: &str, architecture: &str, digest: &str) -> ArtifactDigest {
    ArtifactDigest {
        artifact: name.to_string(),
        architecture: architecture.to_string(),
        digest: digest.to_string(),
    }
}

/// Base pre-release revision binding covering both required architectures.
fn base_binding() -> PreReleaseRevisionBinding {
    PreReleaseRevisionBinding {
        revision_id: "release-candidate-1".to_string(),
        source_commit: "commit-aaaa".to_string(),
        artifacts: vec![
            artifact("app-x86_64.bin", "x86_64", "sha256:aaa"),
            artifact("app-aarch64.bin", "aarch64", "sha256:bbb"),
        ],
        rule_digest: "rules:digest-1".to_string(),
        eval_results_digest: "eval:digest-1".to_string(),
        evidence_digest: "evidence:digest-1".to_string(),
        architectures: vec!["x86_64".to_string(), "aarch64".to_string()],
        issued_at_ms: 1_000,
        expires_at_ms: 10_000,
    }
}

/// Build a pre-release verification request requiring both architectures.
fn pre_release_request(
    binding: PreReleaseRevisionBinding,
    ledger: Vec<PreReleaseLedgerEvent>,
    now_ms: u64,
) -> PreReleaseVerificationRequest {
    PreReleaseVerificationRequest {
        binding,
        required_architectures: vec!["x86_64".to_string(), "aarch64".to_string()],
        ledger,
        now_ms,
        manual_signoff: None,
    }
}

// ---------------------------------------------------------------------------
// Consumer test 1: selected groups and the four canonical scenarios.
// ---------------------------------------------------------------------------

#[test]
fn selected_eval_groups_match_four_scenarios_and_block_unexecuted_required_checks() {
    let groups = vec![
        // Scenario 1: accuracy improves, cost spikes +25% against a 5% budget.
        rule_group(
            "cost-spike",
            &["s1", "s2"],
            &["accuracy", "cost"],
            vec![
                budget(
                    "accuracy",
                    MetricDirection::HigherBetter,
                    MetricUnit::PercentagePoints,
                    Some(1.0),
                    None,
                ),
                budget(
                    "cost",
                    MetricDirection::LowerBetter,
                    MetricUnit::CurrencyCost,
                    None,
                    Some(0.05),
                ),
            ],
            &["budget_gate"],
        ),
        // Scenario 2: expected s2 is missing from per-sample evidence.
        rule_group(
            "missing-sample",
            &["s1", "s2"],
            &["accuracy"],
            vec![budget(
                "accuracy",
                MetricDirection::HigherBetter,
                MetricUnit::PercentagePoints,
                Some(1.0),
                None,
            )],
            &["budget_gate"],
        ),
        // Scenario 3: degradation equals both budgets exactly (0.5pp and 20%).
        rule_group(
            "boundary-equal",
            &["s1", "s2"],
            &["accuracy", "cost"],
            vec![
                budget(
                    "accuracy",
                    MetricDirection::HigherBetter,
                    MetricUnit::PercentagePoints,
                    Some(0.5),
                    None,
                ),
                budget(
                    "cost",
                    MetricDirection::LowerBetter,
                    MetricUnit::CurrencyCost,
                    None,
                    Some(0.2),
                ),
            ],
            &["budget_gate"],
        ),
        // Scenario 4: complete evidence, all metrics within budget, all checks
        // executed and passed.
        rule_group(
            "all-pass",
            &["s1", "s2"],
            &["accuracy", "latency"],
            vec![
                budget(
                    "accuracy",
                    MetricDirection::HigherBetter,
                    MetricUnit::PercentagePoints,
                    Some(1.0),
                    None,
                ),
                budget(
                    "latency",
                    MetricDirection::LowerBetter,
                    MetricUnit::Milliseconds,
                    None,
                    Some(0.05),
                ),
            ],
            &["budget_gate"],
        ),
        // Required check `missing_check` is never executed.
        rule_group(
            "unexecuted-check",
            &["s1"],
            &["accuracy"],
            vec![budget(
                "accuracy",
                MetricDirection::HigherBetter,
                MetricUnit::PercentagePoints,
                Some(1.0),
                None,
            )],
            &["present_check", "missing_check"],
        ),
        // Declared but not selected: must never be evaluated.
        rule_group(
            "not-selected",
            &["s1"],
            &["accuracy"],
            vec![budget(
                "accuracy",
                MetricDirection::HigherBetter,
                MetricUnit::PercentagePoints,
                Some(0.1),
                None,
            )],
            &["never_run"],
        ),
    ];

    let samples = vec![
        observation("cost-spike", "s1", "accuracy", 95.2, 95.6),
        observation("cost-spike", "s1", "cost", 0.012, 0.015),
        observation("cost-spike", "s2", "accuracy", 96.0, 96.4),
        observation("cost-spike", "s2", "cost", 0.020, 0.025),
        observation("missing-sample", "s1", "accuracy", 90.0, 90.5),
        observation("boundary-equal", "s1", "accuracy", 80.0, 79.5),
        observation("boundary-equal", "s1", "cost", 10.0, 12.0),
        observation("boundary-equal", "s2", "accuracy", 80.0, 79.5),
        observation("boundary-equal", "s2", "cost", 10.0, 12.0),
        observation("all-pass", "s1", "accuracy", 90.0, 91.0),
        observation("all-pass", "s1", "latency", 100.0, 99.0),
        observation("all-pass", "s2", "accuracy", 92.0, 93.0),
        observation("all-pass", "s2", "latency", 110.0, 108.0),
        observation("unexecuted-check", "s1", "accuracy", 80.0, 81.0),
        observation("not-selected", "s1", "accuracy", 100.0, 10.0),
    ];
    let checks = vec![
        check_record("cost-spike", "budget_gate", true, true),
        check_record("missing-sample", "budget_gate", true, true),
        check_record("boundary-equal", "budget_gate", true, true),
        check_record("all-pass", "budget_gate", true, true),
        check_record("unexecuted-check", "present_check", true, true),
    ];

    let request = EvalCiSuiteRequest {
        selected_groups: vec![
            "cost-spike".to_string(),
            "missing-sample".to_string(),
            "boundary-equal".to_string(),
            "all-pass".to_string(),
            "unexecuted-check".to_string(),
        ],
        groups,
        samples,
        checks,
    };

    let report = evaluate_eval_ci_suite(&request);
    assert_eq!(report.schema_version, EVAL_CI_RELEASE_SCHEMA_VERSION);
    assert_eq!(report.groups_evaluated, 5);
    assert_eq!(report.groups.len(), 5);
    assert_eq!(report.status, EvalGroupStatus::Blocked);
    assert!(!report.all_selected_passed);
    assert!(report.incomplete);
    assert!(report
        .unselected_groups
        .contains(&"not-selected".to_string()));
    assert!(report
        .groups
        .iter()
        .all(|group| group.group != "not-selected"));

    // --- Scenario 1: cost-only spike blocks. ---
    let cost_spike = group_report(&report, "cost-spike");
    assert_eq!(cost_spike.status, EvalGroupStatus::Blocked);
    assert!(cost_spike
        .blocked_reasons
        .contains(&EvalGroupBlockReason::MetricBudgetBreached));
    assert!(cost_spike.sample_coverage_complete);
    assert!(!cost_spike.incomplete);
    let cost_budget = cost_spike
        .budget_report
        .as_ref()
        .expect("cost-spike budget report");
    assert_eq!(cost_budget.verdict, GateVerdict::Blocked);
    assert_eq!(cost_budget.breaches.len(), 1);
    assert_eq!(cost_budget.breaches[0].metric, "cost");
    assert_eq!(cost_budget.breaches[0].dimension, BudgetDimension::Relative);
    let accuracy_result = cost_budget
        .metrics
        .iter()
        .find(|metric| metric.name == "accuracy")
        .expect("accuracy metric present");
    assert_eq!(accuracy_result.outcome, MetricOutcome::WithinBudget);
    assert!(accuracy_result.improved);
    let cost_result = cost_budget
        .metrics
        .iter()
        .find(|metric| metric.name == "cost")
        .expect("cost metric present");
    assert_eq!(cost_result.outcome, MetricOutcome::Exceeded);

    // --- Scenario 2: single missing sample blocks and flags incomplete. ---
    let missing = group_report(&report, "missing-sample");
    assert_eq!(missing.status, EvalGroupStatus::Blocked);
    assert!(missing
        .blocked_reasons
        .contains(&EvalGroupBlockReason::SampleCoverageIncomplete));
    assert!(!missing.sample_coverage_complete);
    assert!(missing.incomplete);
    assert_eq!(missing.expected_sample_ids.len(), 2);
    assert_eq!(missing.covered_sample_count, 1);
    assert_eq!(missing.missing_sample_ids, vec!["s2".to_string()]);
    assert!(missing.added_sample_ids.is_empty());

    // --- Scenario 3: boundary-equal degradation passes. ---
    let boundary = group_report(&report, "boundary-equal");
    assert_eq!(boundary.status, EvalGroupStatus::Passed);
    assert!(boundary.blocked_reasons.is_empty());
    assert!(boundary.sample_coverage_complete);
    assert!(!boundary.incomplete);
    let boundary_budget = boundary
        .budget_report
        .as_ref()
        .expect("boundary budget report");
    assert_eq!(boundary_budget.verdict, GateVerdict::Passed);
    assert!(boundary_budget.breaches.is_empty());

    // --- Scenario 4: all-pass passes. ---
    let all_pass = group_report(&report, "all-pass");
    assert_eq!(all_pass.status, EvalGroupStatus::Passed);
    assert!(all_pass.blocked_reasons.is_empty());
    assert!(all_pass.sample_coverage_complete);
    assert!(!all_pass.incomplete);
    assert!(all_pass.unexecuted_required_checks.is_empty());
    assert!(all_pass.failed_required_checks.is_empty());
    assert_eq!(
        all_pass.executed_required_checks,
        vec!["budget_gate".to_string()]
    );

    // --- Unexecuted required checks never pass. ---
    let unexecuted = group_report(&report, "unexecuted-check");
    assert_eq!(unexecuted.status, EvalGroupStatus::Blocked);
    assert!(unexecuted
        .blocked_reasons
        .contains(&EvalGroupBlockReason::RequiredCheckNotExecuted));
    assert_eq!(
        unexecuted.unexecuted_required_checks,
        vec!["missing_check".to_string()]
    );
    assert!(unexecuted.failed_required_checks.is_empty());
    let missing_check_report = unexecuted
        .check_reports
        .iter()
        .find(|check| check.check_id == "missing_check")
        .expect("missing_check report present");
    assert!(!missing_check_report.ran);
    assert!(!missing_check_report.passed);
    assert!(report
        .unexecuted_required_checks
        .contains(&RequiredCheckRef {
            group: "unexecuted-check".to_string(),
            check_id: "missing_check".to_string(),
        }));

    // The suite report round-trips through JSON (allowing <= 1e-12 for decimal float parsing).
    let encoded = serde_json::to_string(&report).expect("serialize suite report");
    let decoded: EvalCiSuiteReport =
        serde_json::from_str(&encoded).expect("deserialize suite report");
    fn assert_json_roundtrip_eq(left: &serde_json::Value, right: &serde_json::Value, path: &str) {
        match (left, right) {
            (serde_json::Value::Object(a), serde_json::Value::Object(b)) => {
                assert_eq!(a.len(), b.len(), "key count mismatch at {path}");
                for (k, va) in a {
                    let vb = b
                        .get(k)
                        .unwrap_or_else(|| panic!("missing key {k} at {path}"));
                    assert_json_roundtrip_eq(va, vb, &format!("{path}.{k}"));
                }
            }
            (serde_json::Value::Array(a), serde_json::Value::Array(b)) => {
                assert_eq!(a.len(), b.len(), "array length mismatch at {path}");
                for (idx, (va, vb)) in a.iter().zip(b.iter()).enumerate() {
                    assert_json_roundtrip_eq(va, vb, &format!("{path}[{idx}]"));
                }
            }
            (serde_json::Value::Number(a), serde_json::Value::Number(b)) => {
                if let (Some(ia), Some(ib)) = (a.as_i64(), b.as_i64()) {
                    assert_eq!(ia, ib, "integer mismatch at {path}");
                } else if let (Some(ua), Some(ub)) = (a.as_u64(), b.as_u64()) {
                    assert_eq!(ua, ub, "uint mismatch at {path}");
                } else {
                    let fa = a.as_f64().expect("left f64");
                    let fb = b.as_f64().expect("right f64");
                    assert!(
                        (fa - fb).abs() <= 1e-12,
                        "float mismatch at {path}: {fa} vs {fb}"
                    );
                }
            }
            _ => assert_eq!(left, right, "value mismatch at {path}"),
        }
    }
    let decoded_val = serde_json::to_value(&decoded).expect("value decoded");
    let report_val = serde_json::to_value(&report).expect("value report");
    assert_json_roundtrip_eq(&decoded_val, &report_val, "$");
}

// ---------------------------------------------------------------------------
// Consumer test 2: pre-release same-revision re-verification ledger.
// ---------------------------------------------------------------------------

#[test]
fn pre_release_verifier_blocks_repack_rule_drift_missing_arch_and_expired_reports() {
    let base = base_binding();

    // --- First verification: approved, records a Verified event. ---
    let first = verify_pre_release_revision(&pre_release_request(base.clone(), Vec::new(), 5_000));
    assert!(first.is_approved());
    assert_eq!(first.verdict, PreReleaseVerdict::Approved);
    assert!(first.blocks.is_empty());
    assert!(!first.same_revision);
    assert!(!first.rerun_identical);
    assert!(!first.signed_off);
    assert!(!first.remote_side_effects);
    assert_eq!(first.schema_version, PRE_RELEASE_LEDGER_SCHEMA_VERSION);
    assert_eq!(first.binding_digest, base.digest());
    assert_eq!(first.ledger_events.len(), 1);
    assert_eq!(
        first.ledger_events[0].kind,
        PreReleaseLedgerEventKind::Verified
    );
    let ledger = first.ledger_events.clone();

    // --- Identical-revision rerun: accepted deterministically, zero effects. ---
    let rerun =
        verify_pre_release_revision(&pre_release_request(base.clone(), ledger.clone(), 5_500));
    assert!(rerun.is_approved());
    assert!(rerun.same_revision);
    assert!(rerun.rerun_identical);
    assert!(rerun.blocks.is_empty());
    assert!(!rerun.remote_side_effects);
    let rerun_again =
        verify_pre_release_revision(&pre_release_request(base.clone(), ledger.clone(), 5_500));
    assert_eq!(
        rerun, rerun_again,
        "verifier must be deterministic and pure"
    );

    // --- Manual sign-off on the identical revision is allowed. ---
    let mut signoff_request = pre_release_request(base.clone(), ledger.clone(), 6_000);
    signoff_request.manual_signoff = Some(ManualSignOff {
        signer: "release-owner".to_string(),
        at_ms: 6_500,
        note: "verified identical revision".to_string(),
    });
    let signed = verify_pre_release_revision(&signoff_request);
    assert!(signed.is_approved());
    assert!(signed.signed_off);
    assert!(!signed.remote_side_effects);
    let record = signed.signoff.as_ref().expect("sign-off record present");
    assert_eq!(record.revision_id, base.revision_id);
    assert_eq!(record.source_commit, base.source_commit);
    assert_eq!(record.binding_digest, base.digest());
    assert_eq!(record.signer, "release-owner");
    assert_eq!(record.signed_at_ms, 6_500);
    assert!(signed
        .ledger_events
        .iter()
        .any(|event| event.kind == PreReleaseLedgerEventKind::SignedOff));

    // Sign-off without a prior verified identical revision is refused.
    let mut unrecorded_signoff = pre_release_request(base.clone(), Vec::new(), 6_000);
    unrecorded_signoff.manual_signoff = Some(ManualSignOff {
        signer: "release-owner".to_string(),
        at_ms: 6_500,
        note: "no prior verification".to_string(),
    });
    let refused = verify_pre_release_revision(&unrecorded_signoff);
    assert!(!refused.is_approved());
    assert!(refused.has_block(PreReleaseBlockReason::SignOffMismatch));
    assert!(!refused.signed_off);

    // --- Repackaged binaries are blocked. ---
    let mut repacked = base.clone();
    repacked.artifacts[0].digest = "sha256:ccc".to_string();
    let mut repacked_request = pre_release_request(repacked, ledger.clone(), 6_000);
    repacked_request.manual_signoff = Some(ManualSignOff {
        signer: "release-owner".to_string(),
        at_ms: 6_500,
        note: "attempted sign-off".to_string(),
    });
    let repacked_report = verify_pre_release_revision(&repacked_request);
    assert_eq!(repacked_report.verdict, PreReleaseVerdict::Blocked);
    assert!(repacked_report.has_block(PreReleaseBlockReason::RepackagedArtifacts));
    assert!(!repacked_report.signed_off);
    assert!(!repacked_report.same_revision);

    // --- Rule drift is blocked. ---
    let mut rule_drift = base.clone();
    rule_drift.rule_digest = "rules:digest-2".to_string();
    let rule_drift_report =
        verify_pre_release_revision(&pre_release_request(rule_drift, ledger.clone(), 6_000));
    assert_eq!(rule_drift_report.verdict, PreReleaseVerdict::Blocked);
    assert!(rule_drift_report.has_block(PreReleaseBlockReason::RuleDrift));
    assert!(!rule_drift_report.has_block(PreReleaseBlockReason::RepackagedArtifacts));

    // --- Updated candidate (changed source commit) is blocked. ---
    let mut updated = base.clone();
    updated.source_commit = "commit-bbbb".to_string();
    let updated_report =
        verify_pre_release_revision(&pre_release_request(updated, ledger.clone(), 6_000));
    assert_eq!(updated_report.verdict, PreReleaseVerdict::Blocked);
    assert!(updated_report.has_block(PreReleaseBlockReason::UpdatedCandidate));

    // --- Missing architecture coverage is blocked. ---
    let mut narrow = base.clone();
    narrow.revision_id = "release-candidate-arch".to_string();
    narrow.artifacts = vec![artifact("app-x86_64.bin", "x86_64", "sha256:aaa")];
    narrow.architectures = vec!["x86_64".to_string()];
    let narrow_report =
        verify_pre_release_revision(&pre_release_request(narrow, Vec::new(), 5_000));
    assert_eq!(narrow_report.verdict, PreReleaseVerdict::Blocked);
    assert!(narrow_report.has_block(PreReleaseBlockReason::MissingArchitectureCoverage));
    assert_eq!(
        narrow_report.missing_architectures,
        vec!["aarch64".to_string()]
    );
    assert!(!narrow_report.has_block(PreReleaseBlockReason::RepackagedArtifacts));

    // --- Expired reports are blocked, including late sign-off. ---
    let expired_report =
        verify_pre_release_revision(&pre_release_request(base.clone(), ledger.clone(), 10_001));
    assert_eq!(expired_report.verdict, PreReleaseVerdict::Blocked);
    assert!(expired_report.has_block(PreReleaseBlockReason::ExpiredReport));

    let mut late_signoff = pre_release_request(base.clone(), ledger.clone(), 5_000);
    late_signoff.manual_signoff = Some(ManualSignOff {
        signer: "release-owner".to_string(),
        at_ms: 10_001,
        note: "late sign-off".to_string(),
    });
    let late_report = verify_pre_release_revision(&late_signoff);
    assert_eq!(late_report.verdict, PreReleaseVerdict::Blocked);
    assert!(late_report.has_block(PreReleaseBlockReason::ExpiredReport));
    assert!(!late_report.signed_off);

    // --- Revocation blocks verification and sign-off. ---
    let mut revoked_ledger = ledger.clone();
    revoked_ledger.push(PreReleaseLedgerEvent::revoked(
        base.revision_id.clone(),
        "superseded by newer candidate",
        7_000,
    ));
    let revoked_report = verify_pre_release_revision(&pre_release_request(
        base.clone(),
        revoked_ledger.clone(),
        7_500,
    ));
    assert_eq!(revoked_report.verdict, PreReleaseVerdict::Blocked);
    assert!(revoked_report.has_block(PreReleaseBlockReason::Revoked));

    let mut revoked_signoff = pre_release_request(base.clone(), revoked_ledger, 7_500);
    revoked_signoff.manual_signoff = Some(ManualSignOff {
        signer: "release-owner".to_string(),
        at_ms: 7_600,
        note: "attempted sign-off after revocation".to_string(),
    });
    let revoked_signoff_report = verify_pre_release_revision(&revoked_signoff);
    assert!(!revoked_signoff_report.is_approved());
    assert!(revoked_signoff_report.has_block(PreReleaseBlockReason::Revoked));
    assert!(!revoked_signoff_report.signed_off);

    // The verification report round-trips through JSON.
    let encoded = serde_json::to_string(&first).expect("serialize pre-release report");
    let decoded: PreReleaseVerificationReport =
        serde_json::from_str(&encoded).expect("deserialize pre-release report");
    assert_eq!(decoded, first);
}
