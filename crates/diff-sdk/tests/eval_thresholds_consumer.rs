//! Consumer-side integration tests for the multi-metric budget gate and
//! per-sample regression attribution pipeline.
//!
//! Producer: `diff_sdk::eval_thresholds` (budget evaluation, exact percentage
//! -point and relative deltas, regression attribution with completeness
//! flags).
//!
//! Consumer: this file drives the producer through its public API and asserts
//! the lane guarantees end-to-end:
//!
//! 1. [`multi_metric_budget_computes_pp_and_pct_precisely_and_blocks_cost_spike`]:
//!    the canonical accuracy / latency / cost check produces exact percentage
//!    -point and relative deltas without rounding or unit confusion, and the
//!    cost spike (+25% against a 5% budget) blocks the run even though accuracy
//!    and latency both improve.
//! 2. [`regression_attribution_exposes_critical_group_drop_and_incomplete_data_blocks_pass`]:
//!    an overall mean improvement never hides a critical-group regression, and
//!    an all-zero dataset, missing loss metrics, missing samples, truncated
//!    output and a threshold breach coexisting can never produce an
//!    unconditional pass.
//!
//! No test is ignored and no internal task or gate identifiers appear here.

#![forbid(unsafe_code)]

use diff_sdk::eval_thresholds::*;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Build a budget declaration with percentage-point and relative budgets.
fn decl(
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

/// Build one baseline-vs-candidate observation pair.
fn pair(
    name: &str,
    baseline_value: f64,
    baseline_unit: MetricUnit,
    candidate_value: f64,
    candidate_unit: MetricUnit,
) -> MetricObservationPair {
    MetricObservationPair {
        name: name.to_string(),
        baseline: MetricObservation {
            name: name.to_string(),
            value: baseline_value,
            unit: baseline_unit,
        },
        candidate: MetricObservation {
            name: name.to_string(),
            value: candidate_value,
            unit: candidate_unit,
        },
    }
}

/// Build one per-sample observation.
fn sample(
    sample_id: &str,
    group: &str,
    metric: &str,
    baseline: Option<f64>,
    candidate: Option<f64>,
) -> SampleMetricObservation {
    SampleMetricObservation {
        sample_id: sample_id.to_string(),
        group: group.to_string(),
        metric: metric.to_string(),
        baseline,
        candidate,
    }
}

/// Build one attribution metric declaration.
fn attr_metric(
    name: &str,
    direction: MetricDirection,
    unit: MetricUnit,
    max_pp: Option<f64>,
    max_relative: Option<f64>,
) -> AttributionMetricDecl {
    AttributionMetricDecl {
        name: name.to_string(),
        direction,
        unit,
        max_pp_degradation: max_pp,
        max_relative_degradation: max_relative,
    }
}

// ---------------------------------------------------------------------------
// Consumer test 1: exact percentage-point and relative deltas, and a cost
// spike blocking the run despite improvements elsewhere.
// ---------------------------------------------------------------------------

#[test]
fn multi_metric_budget_computes_pp_and_pct_precisely_and_blocks_cost_spike() {
    let decls = vec![
        // accuracy: higher is better, no degradation budget needed (it improves).
        decl(
            "accuracy",
            MetricDirection::HigherBetter,
            MetricUnit::PercentagePoints,
            Some(1.0),
            None,
        ),
        // latency: lower is better, 5% relative budget.
        decl(
            "latency",
            MetricDirection::LowerBetter,
            MetricUnit::Milliseconds,
            None,
            Some(0.05),
        ),
        // cost: lower is better, 5% relative budget.
        decl(
            "cost",
            MetricDirection::LowerBetter,
            MetricUnit::CurrencyCost,
            None,
            Some(0.05),
        ),
    ];
    let pairs = vec![
        // accuracy 95.2% -> 95.6%: +0.4pp improvement.
        pair(
            "accuracy",
            95.2,
            MetricUnit::PercentagePoints,
            95.6,
            MetricUnit::PercentagePoints,
        ),
        // latency 120ms -> 125ms: +4.167% relative, within the 5% budget.
        pair(
            "latency",
            120.0,
            MetricUnit::Milliseconds,
            125.0,
            MetricUnit::Milliseconds,
        ),
        // cost 0.012 -> 0.015: +25.0% relative, exceeds the 5% budget.
        pair(
            "cost",
            0.012,
            MetricUnit::CurrencyCost,
            0.015,
            MetricUnit::CurrencyCost,
        ),
    ];

    let report = evaluate_metrics(&decls, &pairs);

    // Overall verdict MUST block: the cost spike exceeds its budget.
    assert_eq!(report.verdict, GateVerdict::Blocked);
    assert!(!report.verdict.is_unconditional_pass());
    assert_eq!(report.metric_count, 3);
    assert_eq!(report.exceeded_count, 1);
    assert_eq!(report.within_budget_count, 2);
    assert_eq!(report.invalid_count, 0);

    let accuracy = report
        .metrics
        .iter()
        .find(|m| m.name == "accuracy")
        .unwrap();
    let latency = report.metrics.iter().find(|m| m.name == "latency").unwrap();
    let cost = report.metrics.iter().find(|m| m.name == "cost").unwrap();

    // accuracy: +0.4pp exact, improved, within budget.
    assert!(
        (accuracy.delta_pp - 0.4).abs() < 1e-12,
        "accuracy delta_pp must be +0.4pp, got {}",
        accuracy.delta_pp
    );
    assert!(accuracy.improved);
    assert!(!accuracy.degraded);
    assert_eq!(accuracy.outcome, MetricOutcome::WithinBudget);

    // latency: exact relative delta 5/120 = 0.041666..., within the 5% budget.
    let latency_relative = latency.relative_delta.expect("latency relative delta");
    assert!(
        (latency_relative - 5.0 / 120.0).abs() < 1e-12,
        "latency relative delta must be exactly 5/120, got {latency_relative}"
    );
    assert!(latency.degraded); // latency grew (worse under LowerBetter)
    assert_eq!(latency.outcome, MetricOutcome::WithinBudget);
    assert!(latency.breaches.is_empty());

    // cost: exact relative delta 0.003/0.012 = 0.25 (+25.0%), exceeds 5%.
    let cost_relative = cost.relative_delta.expect("cost relative delta");
    assert!(
        (cost_relative - 0.25).abs() < 1e-12,
        "cost relative delta must be exactly 0.25, got {cost_relative}"
    );
    assert_eq!(cost.outcome, MetricOutcome::Exceeded);
    assert_eq!(cost.breaches.len(), 1);
    assert_eq!(cost.breaches[0].dimension, BudgetDimension::Relative);
    assert_eq!(cost.breaches[0].metric, "cost");

    // Exactly one breach overall, and it belongs to cost.
    assert_eq!(report.breaches.len(), 1);
    assert_eq!(report.breaches[0].metric, "cost");
    assert_eq!(report.breaches[0].dimension, BudgetDimension::Relative);

    // Improvement on accuracy never offsets the cost breach: the verdict is
    // Blocked even though accuracy improved by +0.4pp.
    assert_eq!(report.verdict, GateVerdict::Blocked);

    // Unit-confusion prevention: a PercentagePoints baseline against a
    // Fraction candidate is refused, never silently mixed.
    let mixed = evaluate_metrics(
        &[decl(
            "accuracy",
            MetricDirection::HigherBetter,
            MetricUnit::PercentagePoints,
            Some(1.0),
            None,
        )],
        &[pair(
            "accuracy",
            0.952,
            MetricUnit::Fraction,
            95.6,
            MetricUnit::PercentagePoints,
        )],
    );
    assert_eq!(mixed.verdict, GateVerdict::Blocked);
    assert_eq!(mixed.invalid_count, 1);
    assert_eq!(mixed.metrics[0].outcome, MetricOutcome::Invalid);

    // Zero baseline: the relative delta is None (no division by zero), and
    // only the percentage-point budget applies. A degradation of 3pp against
    // a 1pp budget blocks; against a 5pp budget it does not.
    let zero_baseline = pair(
        "hits",
        0.0,
        MetricUnit::PercentagePoints,
        3.0,
        MetricUnit::PercentagePoints,
    );
    let tight = evaluate_metrics(
        &[decl(
            "hits",
            MetricDirection::LowerBetter,
            MetricUnit::PercentagePoints,
            Some(1.0),
            Some(0.05),
        )],
        std::slice::from_ref(&zero_baseline),
    );
    assert_eq!(tight.verdict, GateVerdict::Blocked);
    assert_eq!(tight.metrics[0].relative_delta, None);

    let loose = evaluate_metrics(
        &[decl(
            "hits",
            MetricDirection::LowerBetter,
            MetricUnit::PercentagePoints,
            Some(5.0),
            None,
        )],
        &[zero_baseline],
    );
    assert_eq!(loose.verdict, GateVerdict::Passed);
    assert_eq!(loose.metrics[0].relative_delta, None);

    // A missing observation for a declared metric is Invalid, never a pass.
    let missing = evaluate_metrics(
        &[decl(
            "never_seen",
            MetricDirection::LowerBetter,
            MetricUnit::Milliseconds,
            None,
            Some(0.05),
        )],
        &[],
    );
    assert_eq!(missing.verdict, GateVerdict::Blocked);
    assert_eq!(missing.invalid_count, 1);
}

// ---------------------------------------------------------------------------
// Consumer test 2: attribution exposes a critical-group drop that the overall
// mean hides, and incomplete data never yields an unconditional pass.
// ---------------------------------------------------------------------------

#[test]
fn regression_attribution_exposes_critical_group_drop_and_incomplete_data_blocks_pass() {
    // --- Overall mean improves, but the critical group regresses. ---
    let input = AttributionInput {
        metrics: vec![attr_metric(
            "quality",
            MetricDirection::HigherBetter,
            MetricUnit::PercentagePoints,
            Some(2.0),
            None,
        )],
        samples: vec![
            // Non-critical group improves a lot, lifting the overall mean.
            sample("g1-a", "stable", "quality", Some(80.0), Some(90.0)),
            sample("g1-b", "stable", "quality", Some(80.0), Some(90.0)),
            // Critical group drops; the mean above would hide it.
            sample("g2-a", "critical", "quality", Some(85.0), Some(70.0)),
        ],
        critical_group_names: vec!["critical".to_string()],
        top_n: 0,
    };
    let report = attribute_regression(&input);

    // The overall mean improved (80/85 -> 90/70 averages), but the run is
    // blocked because the critical group regressed.
    assert!(report.overall_improved, "overall mean must improve");
    assert_eq!(report.verdict, AttributionVerdict::Blocked);
    assert!(!report.verdict.is_unconditional_pass());

    // The critical-group contributor is present and attributed.
    let critical_entry = report
        .contributors
        .iter()
        .find(|entry| entry.delta.key.group == "critical")
        .expect("critical-group contributor must be reported");
    assert!(critical_entry.delta.degraded);
    assert_eq!(critical_entry.delta.key.metric, "quality");
    // Bilateral references preserved.
    assert_eq!(critical_entry.delta.baseline_refs, vec!["g2-a".to_string()]);
    assert_eq!(
        critical_entry.delta.candidate_refs,
        vec!["g2-a".to_string()]
    );
    // Total counts preserved even though the list is small.
    assert_eq!(report.total_contributor_count, 2);
    assert_eq!(report.included_contributor_count, 2);
    assert!(report.completeness_flags.is_empty());

    // --- All-zero dataset never yields an unconditional pass. ---
    let zero = attribute_regression(&AttributionInput {
        metrics: vec![attr_metric(
            "quality",
            MetricDirection::HigherBetter,
            MetricUnit::PercentagePoints,
            None,
            None,
        )],
        samples: vec![sample("z1", "stable", "quality", Some(0.0), Some(0.0))],
        critical_group_names: Vec::new(),
        top_n: 0,
    });
    assert_ne!(zero.verdict, AttributionVerdict::Passed);
    assert!(zero
        .completeness_flags
        .contains(&CompletenessFlag::AllZeroDataset));
    assert!(!zero.verdict.is_unconditional_pass());

    // --- Empty dataset never yields an unconditional pass. ---
    let empty = attribute_regression(&AttributionInput {
        metrics: vec![attr_metric(
            "quality",
            MetricDirection::HigherBetter,
            MetricUnit::PercentagePoints,
            None,
            None,
        )],
        samples: Vec::new(),
        critical_group_names: Vec::new(),
        top_n: 0,
    });
    assert_ne!(empty.verdict, AttributionVerdict::Passed);
    assert!(empty
        .completeness_flags
        .contains(&CompletenessFlag::EmptyDataset));

    // --- Missing loss metrics (one side absent) never yields an
    // unconditional pass. ---
    let missing_metric = attribute_regression(&AttributionInput {
        metrics: vec![attr_metric(
            "quality",
            MetricDirection::HigherBetter,
            MetricUnit::PercentagePoints,
            None,
            None,
        )],
        samples: vec![
            sample("m1", "stable", "quality", Some(80.0), None),
            sample("m1", "stable", "quality", Some(80.0), Some(81.0)),
        ],
        critical_group_names: Vec::new(),
        top_n: 0,
    });
    assert_ne!(missing_metric.verdict, AttributionVerdict::Passed);
    assert!(missing_metric
        .completeness_flags
        .contains(&CompletenessFlag::MissingLossMetrics));

    // --- Missing samples (present on one side only) never yields an
    // unconditional pass. ---
    let missing_samples = attribute_regression(&AttributionInput {
        metrics: vec![attr_metric(
            "quality",
            MetricDirection::HigherBetter,
            MetricUnit::PercentagePoints,
            None,
            None,
        )],
        samples: vec![
            sample("present", "stable", "quality", Some(80.0), Some(81.0)),
            sample("ghost", "stable", "quality", Some(70.0), None),
        ],
        critical_group_names: Vec::new(),
        top_n: 0,
    });
    assert_ne!(missing_samples.verdict, AttributionVerdict::Passed);
    assert!(missing_samples
        .completeness_flags
        .contains(&CompletenessFlag::MissingSamples));

    // --- Truncated output (top_n smaller than the contributor count) is
    // flagged and never an unconditional pass. ---
    let truncated = attribute_regression(&AttributionInput {
        metrics: vec![attr_metric(
            "quality",
            MetricDirection::HigherBetter,
            MetricUnit::PercentagePoints,
            None,
            None,
        )],
        samples: vec![
            sample("t1", "alpha", "quality", Some(80.0), Some(81.0)),
            sample("t2", "beta", "quality", Some(80.0), Some(81.0)),
            sample("t3", "gamma", "quality", Some(80.0), Some(81.0)),
        ],
        critical_group_names: Vec::new(),
        top_n: 2,
    });
    assert_ne!(truncated.verdict, AttributionVerdict::Passed);
    assert!(truncated
        .completeness_flags
        .contains(&CompletenessFlag::TruncatedOutput));
    // Total count preserved despite truncation.
    assert_eq!(truncated.total_contributor_count, 3);
    assert_eq!(truncated.included_contributor_count, 2);

    // --- Threshold breach coexisting with incomplete data: the verdict is
    // Blocked, never an unconditional pass. ---
    let breach_and_incomplete = attribute_regression(&AttributionInput {
        metrics: vec![attr_metric(
            "quality",
            MetricDirection::HigherBetter,
            MetricUnit::PercentagePoints,
            Some(1.0),
            None,
        )],
        samples: vec![
            sample("b1", "stable", "quality", Some(80.0), Some(70.0)),
            sample("b2", "stable", "quality", Some(80.0), None),
        ],
        critical_group_names: Vec::new(),
        top_n: 0,
    });
    assert_eq!(breach_and_incomplete.verdict, AttributionVerdict::Blocked);
    assert!(!breach_and_incomplete.verdict.is_unconditional_pass());

    // --- A clean, complete run with no regression is the only unconditional
    // pass. ---
    let clean = attribute_regression(&AttributionInput {
        metrics: vec![attr_metric(
            "quality",
            MetricDirection::HigherBetter,
            MetricUnit::PercentagePoints,
            Some(2.0),
            None,
        )],
        samples: vec![
            sample("c1", "stable", "quality", Some(80.0), Some(85.0)),
            sample("c2", "stable", "quality", Some(82.0), Some(86.0)),
        ],
        critical_group_names: Vec::new(),
        top_n: 0,
    });
    assert_eq!(clean.verdict, AttributionVerdict::Passed);
    assert!(clean.verdict.is_unconditional_pass());
    assert!(clean.completeness_flags.is_empty());
    assert!(clean.overall_improved);
}
