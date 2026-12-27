//! Consumer coverage for the `eval_baseline` lane.
//!
//! Both tests are written strictly from the consumer side: only the public
//! `diff_sdk::eval_baseline` surface is used, plus nothing else from the
//! crate (the payload comparison inside `pair_eval_samples` delegates to
//! `diff_sdk::compare` internally; the tests never call it directly).
//!
//! 1. [`frozen_baseline_tracks_identity_across_rename_detects_drift_and_blocks_missing_meta`]:
//!    a frozen baseline manifest validates; a renamed sample file with
//!    identical content still matches by canonical digest; dataset and rule
//!    drift force re-evaluation; and missing digests, an empty expected
//!    sample manifest and mismatched metric units all block comparison with
//!    structured refusal reasons.
//! 2. [`sample_pairing_ignores_shuffled_timestamps_catches_equal_count_gap_and_excludes_unpaired`]:
//!    shuffled row order and ignored timestamp fields never trigger false
//!    mismatches; one missing plus one duplicated sample (identical total row
//!    count!) is reported as an incomplete coverage gap; malformed and added
//!    rows are excluded with explicit reasons; and unpaired rows are never
//!    counted as metric improvements.

#![forbid(unsafe_code)]

use diff_sdk::eval_baseline::{
    canonical_digest_text, check_identity_drift, ensure_metric_units_match, format_digest_hex,
    pair_eval_samples, parse_digest_hex, payload_matches_baseline, validate_manifest,
    BaselineRefusalReason, EvalBaselineManifest, EvalMetricEntry, EvalMetricUnit, EvalRunParams,
    EvalSampleRecord, ExclusionReason, PairingStatus, DIGEST_ALGORITHM,
    EVAL_BASELINE_SCHEMA_VERSION,
};

/// Build one baseline sample record with a stable file name.
fn record(
    sample_id: &str,
    variant: &str,
    round: u32,
    input: &str,
    output: &str,
) -> EvalSampleRecord {
    EvalSampleRecord::new(sample_id, variant, round, input, output)
}

/// Build a metric entry with a fixed value.
fn metric(name: &str, value: f64, unit: EvalMetricUnit) -> EvalMetricEntry {
    EvalMetricEntry {
        name: name.to_string(),
        value,
        unit,
    }
}

/// Build a fully populated, valid frozen manifest over the three samples.
fn frozen_manifest() -> EvalBaselineManifest {
    let samples = vec![
        record("s1", "variant-a", 0, "alpha input", "alpha output"),
        record("s2", "variant-a", 0, "beta input", "beta output"),
        record("s3", "variant-b", 1, "gamma input", "gamma output"),
    ];
    let mut manifest = EvalBaselineManifest::new("baseline-frozen-1");
    manifest.dataset = "corpus-eval-1".to_string();
    manifest.model = "model-x".to_string();
    manifest.prompt_template = "template-std".to_string();
    manifest.params = EvalRunParams {
        temperature: Some(0.0),
        top_p: Some(1.0),
        max_output_tokens: Some(512),
        seed: Some(7),
    };
    manifest.run_batch = "batch-2026-01".to_string();
    manifest.rule_version = "rules-v3".to_string();
    manifest.metric_units = vec![metric("exact_match", 0.8, EvalMetricUnit::Fraction)];
    manifest.expected_sample_ids = vec!["s1".to_string(), "s2".to_string(), "s3".to_string()];
    manifest.set_digests_from_samples(&samples);
    manifest
}

#[test]
fn frozen_baseline_tracks_identity_across_rename_detects_drift_and_blocks_missing_meta() {
    let frozen = frozen_manifest();

    // The frozen manifest itself validates.
    validate_manifest(&frozen).expect("frozen manifest must validate");

    // Rename-invariant identity: the same canonical content under a different
    // file name is still the same payload.
    let original = record("s1", "variant-a", 0, "alpha input", "alpha output");
    let mut renamed = original.clone();
    renamed.file_name = "renamed-copy.txt".to_string();
    assert!(
        payload_matches_baseline(&original, &renamed),
        "identical content under a new file name must still match"
    );
    // A drifted payload does not match, even with the same file name.
    let drifted = record("s1", "variant-a", 0, "alpha input", "alpha OUTPUT");
    assert!(!payload_matches_baseline(&original, &drifted));

    // Digest helpers are deterministic and round-trip through hex.
    let digest = canonical_digest_text("alpha input");
    let hex = format_digest_hex(digest);
    assert_eq!(hex.len(), 16);
    assert_eq!(DIGEST_ALGORITHM, "fnv1a64");
    assert_eq!(parse_digest_hex(&hex), Some(digest));
    assert_eq!(EVAL_BASELINE_SCHEMA_VERSION, "diff-sdk/eval-baseline/1");

    // No drift: an identical manifest copy re-validates with no re-evaluation.
    let same = frozen.clone();
    let report = check_identity_drift(&frozen, &same);
    assert!(!report.reevaluation_required);
    assert!(report.drifts.is_empty());

    // Dataset drift: a new dataset requires baseline re-evaluation.
    let mut dataset_drift = frozen.clone();
    dataset_drift.dataset = "corpus-eval-2".to_string();
    let report = check_identity_drift(&frozen, &dataset_drift);
    assert!(report.reevaluation_required);
    assert!(report.drifts.iter().any(|d| d.field == "dataset"));

    // Rule drift: a new rule version requires baseline re-evaluation.
    let mut rule_drift = frozen.clone();
    rule_drift.rule_version = "rules-v4".to_string();
    let report = check_identity_drift(&frozen, &rule_drift);
    assert!(report.reevaluation_required);
    assert!(report.drifts.iter().any(|d| d.field == "rule_version"));

    // Parameter drift (seed change) also forces re-evaluation.
    let mut param_drift = frozen.clone();
    param_drift.params.seed = Some(8);
    let report = check_identity_drift(&frozen, &param_drift);
    assert!(report.reevaluation_required);

    // Missing digests block comparison.
    let mut missing_digest = frozen.clone();
    missing_digest.canonical_output_digest = None;
    let refusal = validate_manifest(&missing_digest).expect_err("missing digest must block");
    assert_eq!(refusal.reason, BaselineRefusalReason::MissingDigest);
    assert!(refusal
        .fields
        .contains(&"canonical_output_digest".to_string()));

    // A malformed digest string also blocks.
    let mut bad_digest = frozen.clone();
    bad_digest.canonical_input_digest = Some("not-a-digest".to_string());
    let refusal = validate_manifest(&bad_digest).expect_err("bad digest must block");
    assert_eq!(refusal.reason, BaselineRefusalReason::MissingDigest);

    // Empty expected sample manifest blocks comparison.
    let mut empty_manifest = frozen.clone();
    empty_manifest.expected_sample_ids = Vec::new();
    let refusal = validate_manifest(&empty_manifest).expect_err("empty manifest must block");
    assert_eq!(refusal.reason, BaselineRefusalReason::EmptySampleManifest);

    // Metric unit mismatch blocks comparison.
    let mut unit_mismatch = frozen.clone();
    unit_mismatch.metric_units = vec![metric("exact_match", 0.8, EvalMetricUnit::Percent)];
    let refusal =
        ensure_metric_units_match(&frozen, &unit_mismatch).expect_err("unit mismatch must block");
    assert_eq!(refusal.reason, BaselineRefusalReason::MetricUnitMismatch);

    // Matching units pass.
    ensure_metric_units_match(&frozen, &frozen).expect("identical units must pass");

    // Duplicate metric unit names are rejected at validation time.
    let mut duplicated_units = frozen.clone();
    duplicated_units
        .metric_units
        .push(metric("exact_match", 0.5, EvalMetricUnit::Fraction));
    let refusal = validate_manifest(&duplicated_units).expect_err("duplicate units must block");
    assert_eq!(refusal.reason, BaselineRefusalReason::MetricUnitMismatch);
}

#[test]
fn sample_pairing_ignores_shuffled_timestamps_catches_equal_count_gap_and_excludes_unpaired() {
    let frozen = frozen_manifest();
    let baseline_samples = vec![
        record("s1", "variant-a", 0, "line one\nalpha\n", "alpha output"),
        record("s2", "variant-a", 0, "line two\nbeta\n", "beta output"),
        record("s3", "variant-b", 1, "line three\ngamma\n", "gamma output"),
    ];
    let ignore_rules: Vec<String> = vec!["timestamp:".to_string()];

    // Happy path: candidate payloads identical apart from ignored timestamps.
    let candidate_identical = vec![
        record(
            "s1",
            "variant-a",
            0,
            "line one\nalpha\ntimestamp: 100",
            "alpha output",
        ),
        record(
            "s2",
            "variant-a",
            0,
            "line two\nbeta\ntimestamp: 200",
            "beta output",
        ),
        record(
            "s3",
            "variant-b",
            1,
            "line three\ngamma\ntimestamp: 300",
            "gamma output",
        ),
    ];
    let units = frozen.metric_units.clone();
    let report = pair_eval_samples(
        &frozen,
        &baseline_samples,
        &candidate_identical,
        Some(&units),
        &ignore_rules,
    );
    assert!(report.coverage_complete, "gaps: {:?}", report.coverage_gaps);
    assert_eq!(report.aligned_denominator, 3);
    assert_eq!(report.payloads_identical, 3);
    assert_eq!(report.payloads_differing, 0);
    assert_eq!(report.unpaired_baseline, 0);
    assert_eq!(report.unpaired_candidate, 0);

    // Shuffled row order on the candidate side changes nothing.
    let shuffled = vec![
        candidate_identical[2].clone(),
        candidate_identical[0].clone(),
        candidate_identical[1].clone(),
    ];
    let report = pair_eval_samples(
        &frozen,
        &baseline_samples,
        &shuffled,
        Some(&units),
        &ignore_rules,
    );
    assert!(report.coverage_complete, "gaps: {:?}", report.coverage_gaps);
    assert_eq!(report.aligned_denominator, 3);
    assert_eq!(report.payloads_identical, 3);

    // Equal-count gap: one sample missing, one sample duplicated (row count
    // stays at 3). Coverage MUST be reported as incomplete.
    let equal_count_gap = vec![
        candidate_identical[0].clone(),
        candidate_identical[0].clone(), // duplicate of s1
        candidate_identical[0].clone(),
    ];
    let report = pair_eval_samples(
        &frozen,
        &baseline_samples,
        &equal_count_gap,
        Some(&units),
        &ignore_rules,
    );
    assert!(
        !report.coverage_complete,
        "missing+duplicate at equal row count must be a coverage gap"
    );
    assert_eq!(report.aligned_denominator, 1, "only s1 pairs");
    assert_eq!(report.unpaired_baseline, 2, "s2 and s3 are missing");
    assert!(
        report
            .excluded_rows
            .iter()
            .any(|row| row.reason == ExclusionReason::DuplicateRow),
        "the duplicated s1 row must be excluded as DuplicateRow"
    );
    assert!(report
        .coverage_gaps
        .iter()
        .any(|gap| gap.contains("s2") && gap.contains("missing")));
    assert!(report
        .coverage_gaps
        .iter()
        .any(|gap| gap.contains("s3") && gap.contains("missing")));
    // Unpaired rows are never counted as improvements: only the one aligned
    // pair contributes to the identical count.
    assert_eq!(report.payloads_identical, 1);
    assert_eq!(report.payloads_differing, 0);

    // Real payload difference on an aligned pair is detected (timestamps
    // ignored, content changed).
    let mut changed = candidate_identical[1].clone();
    changed.output_text = "beta output v2".to_string();
    let report = pair_eval_samples(
        &frozen,
        &baseline_samples,
        &[
            candidate_identical[0].clone(),
            changed,
            candidate_identical[2].clone(),
        ],
        Some(&units),
        &ignore_rules,
    );
    assert_eq!(report.payloads_differing, 1);
    assert_eq!(report.payloads_identical, 2);
    let differing = report
        .pairs
        .iter()
        .find(|pair| pair.key.sample_id == "s2")
        .expect("s2 pair present");
    assert_eq!(differing.status, PairingStatus::Paired);
    let outcome = differing.comparison.as_ref().expect("paired comparison");
    assert!(!outcome.payloads_identical);
    assert!(outcome.mismatch_reason.is_some());

    // Added and malformed candidate rows are excluded with explicit reasons,
    // and never counted as metric improvements.
    let mut malformed = record("", "variant-a", 0, "x", "y");
    malformed.sample_id = "  ".to_string();
    let report = pair_eval_samples(
        &frozen,
        &baseline_samples,
        &[
            candidate_identical[0].clone(),
            candidate_identical[1].clone(),
            candidate_identical[2].clone(),
            record("s9", "variant-a", 0, "extra input", "extra output"),
            malformed,
        ],
        Some(&units),
        &ignore_rules,
    );
    assert!(report
        .excluded_rows
        .iter()
        .any(|row| row.reason == ExclusionReason::AddedRow && row.sample_id == "s9"));
    assert!(report
        .excluded_rows
        .iter()
        .any(|row| row.reason == ExclusionReason::MalformedRow));
    assert_eq!(report.aligned_denominator, 3, "only genuine pairs align");
    assert_eq!(report.unpaired_candidate, 2, "s9 + malformed row");
    assert!(!report.coverage_complete);

    // Metric unit mismatch on the candidate side blocks pairing per row.
    let wrong_units = vec![metric("exact_match", 0.8, EvalMetricUnit::Percent)];
    let report = pair_eval_samples(
        &frozen,
        &baseline_samples,
        &candidate_identical,
        Some(&wrong_units),
        &ignore_rules,
    );
    assert_eq!(report.aligned_denominator, 0);
    assert_eq!(report.payloads_identical, 0);
    assert!(report
        .excluded_rows
        .iter()
        .any(|row| row.reason == ExclusionReason::MetricUnitMismatch));
}
