//! Consumer-side integration tests for the evaluation-history timeline and
//! offline rule-pinned replay verifier.
//!
//! Producer: `diff_sdk::eval_history_replay` (directed lineage timeline with
//! SDK `compare` payload comparison and boundary classification; offline
//! rule-pinned replay with content-addressed archival).
//!
//! 1. [`eval_timeline_tracks_regression_recovery_branches_and_renames_by_directed_links`]:
//!    directed edges `(baseline -> candidate, rule_version, model_alias)` are
//!    preserved in order; adjacent and arbitrary run pairs are compared via
//!    the SDK; `A -> B` regression, `B -> C` recovery, a branched baseline and
//!    a model rename are all distinguished by directed links even though the
//!    recorded wall-clock timestamps disagree with the lineage order.
//! 2. [`offline_replay_preserves_old_verdicts_on_rule_change_and_flags_missing_evidence`]:
//!    a verified replay pins engine revision, dataset manifest digest and
//!    thresholds inside the isolated directory; updating thresholds creates a
//!    new result record while the prior archived conclusion stays unchanged;
//!    missing authorization, a corrupt manifest digest and a missing referenced
//!    synthetic sample each return structured `Unverifiable` instead of
//!    passing.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use diff_sdk::eval_history_replay::*;

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let seq = NEXT_TEMP.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "diff-sdk-eval-replay-{label}-{}-{nonce}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

// ---------------------------------------------------------------------------
// Timeline test
// ---------------------------------------------------------------------------

fn timeline_sample(sample_id: &str, input: &str, output: &str) -> EvalRunSample {
    EvalRunSample {
        sample_id: sample_id.to_string(),
        input_text: input.to_string(),
        output_text: output.to_string(),
    }
}

fn accuracy_observation(value: f64) -> MetricObservation {
    MetricObservation {
        name: "accuracy".to_string(),
        value,
        unit: MetricUnit::PercentagePoints,
    }
}

#[test]
fn eval_timeline_tracks_regression_recovery_branches_and_renames_by_directed_links() {
    let boundary = EvalMetricBoundary::new(
        "accuracy",
        MetricDirection::HigherBetter,
        MetricUnit::PercentagePoints,
        80.0,
    );
    let mut timeline = EvalHistoryTimeline::new(vec![boundary]);

    // Wall-clock timestamps are deliberately misleading: run-b has the
    // earliest timestamp, run-d the next earliest, and run-a (the true
    // lineage root) the latest. Registration order is also non-chronological.
    let run_a = EvalRunRecord {
        run_id: "run-a".to_string(),
        rule_version: "rules-1".to_string(),
        model_alias: "model-original".to_string(),
        recorded_at_ms: 9_000,
        samples: vec![
            timeline_sample("s1", "question one", "answer alpha"),
            timeline_sample("s2", "question two", "answer beta"),
        ],
        metrics: vec![accuracy_observation(92.0)],
    };
    let run_b = EvalRunRecord {
        run_id: "run-b".to_string(),
        rule_version: "rules-1".to_string(),
        model_alias: "model-renamed".to_string(),
        recorded_at_ms: 10,
        samples: vec![
            timeline_sample("s1", "question one", "answer alpha broken"),
            timeline_sample("s2", "question two", "answer beta"),
        ],
        metrics: vec![accuracy_observation(71.0)],
    };
    let run_c = EvalRunRecord {
        run_id: "run-c".to_string(),
        rule_version: "rules-1".to_string(),
        model_alias: "model-renamed".to_string(),
        recorded_at_ms: 5_000,
        samples: vec![
            timeline_sample("s1", "question one", "answer alpha"),
            timeline_sample("s2", "question two", "answer beta"),
        ],
        metrics: vec![accuracy_observation(86.0)],
    };
    let run_d = EvalRunRecord {
        run_id: "run-d".to_string(),
        rule_version: "rules-2".to_string(),
        model_alias: "model-original".to_string(),
        recorded_at_ms: 1,
        samples: vec![
            timeline_sample("s1", "question one", "answer gamma"),
            timeline_sample("s2", "question two", "answer delta"),
        ],
        metrics: vec![accuracy_observation(74.0)],
    };

    for run in [run_b, run_c, run_d, run_a] {
        timeline.add_run(run).expect("register run");
    }

    let edges = vec![
        EvalTransition::new("run-a", "run-b", "rules-1", "model-renamed"),
        EvalTransition::new("run-b", "run-c", "rules-1", "model-renamed"),
        EvalTransition::new("run-a", "run-d", "rules-2", "model-original"),
    ];
    for edge in &edges {
        timeline
            .add_transition(edge.clone())
            .expect("record directed transition");
    }

    // Directed edges are preserved verbatim and in insertion order.
    assert_eq!(timeline.transitions(), edges.as_slice());

    // Adjacent comparisons go through the SDK compare path.
    let adjacent = timeline.compare_adjacent();
    assert_eq!(adjacent.len(), 3);
    assert_eq!(adjacent[0].baseline_id, "run-a");
    assert_eq!(adjacent[0].candidate_id, "run-b");
    assert_eq!(adjacent[0].status.as_str(), "completed");
    assert!(adjacent[0].comparison_error.is_none());
    assert!(!adjacent[0].payloads_identical);
    assert!(adjacent[0].located_changes > 0);

    assert_eq!(adjacent[1].baseline_id, "run-b");
    assert_eq!(adjacent[1].candidate_id, "run-c");
    assert!(!adjacent[1].payloads_identical);
    assert!(adjacent[1].located_changes > 0);

    assert_eq!(adjacent[2].baseline_id, "run-a");
    assert_eq!(adjacent[2].candidate_id, "run-d");
    assert!(!adjacent[2].payloads_identical);

    // Arbitrary run pairs compare even when no direct edge links them:
    // run-a and run-c share identical payloads while run-b and run-c differ.
    let a_vs_c = timeline
        .compare_pair("run-a", "run-c")
        .expect("compare a/c");
    assert_eq!(a_vs_c.status.as_str(), "completed");
    assert!(a_vs_c.payloads_identical);
    assert_eq!(a_vs_c.located_changes, 0);
    assert!(a_vs_c.comparison_error.is_none());
    assert!(a_vs_c.compare_request_id.starts_with("eval-history-"));

    let b_vs_a = timeline
        .compare_pair("run-b", "run-a")
        .expect("compare b/a");
    assert!(!b_vs_a.payloads_identical);

    let missing = timeline
        .compare_pair("run-a", "run-missing")
        .expect_err("unknown run must fail");
    assert!(matches!(missing, TimelineError::UnknownRun { .. }));

    // Transition classification: A->B regression, B->C recovery, A->D
    // regression on the independent branch.
    let evaluated = timeline.evaluate_transitions();
    assert_eq!(evaluated.len(), 3);
    let outcomes: Vec<TransitionOutcome> = evaluated.iter().map(|edge| edge.outcome).collect();
    assert_eq!(
        outcomes,
        vec![
            TransitionOutcome::Regression,
            TransitionOutcome::Recovery,
            TransitionOutcome::Regression,
        ]
    );
    assert_eq!(evaluated[0].baseline_id, "run-a");
    assert_eq!(evaluated[0].candidate_id, "run-b");
    assert_eq!(evaluated[0].rule_version, "rules-1");
    assert_eq!(evaluated[0].model_alias, "model-renamed");
    assert!(evaluated[0].model_renamed);
    assert_eq!(evaluated[0].crossed_boundaries, vec!["accuracy"]);
    assert!(evaluated[0].recovered_boundaries.is_empty());

    assert_eq!(evaluated[1].baseline_id, "run-b");
    assert_eq!(evaluated[1].candidate_id, "run-c");
    assert!(!evaluated[1].model_renamed);
    assert_eq!(evaluated[1].recovered_boundaries, vec!["accuracy"]);
    assert!(evaluated[1].crossed_boundaries.is_empty());

    assert_eq!(evaluated[2].baseline_id, "run-a");
    assert_eq!(evaluated[2].candidate_id, "run-d");
    assert_eq!(evaluated[2].rule_version, "rules-2");
    assert!(!evaluated[2].model_renamed);
    assert_eq!(evaluated[2].crossed_boundaries, vec!["accuracy"]);

    // Branched baseline: run-a feeds both run-b and run-d.
    let branches = timeline.branch_points();
    assert_eq!(
        branches,
        vec![BranchPoint {
            baseline_id: "run-a".to_string(),
            candidates: vec!["run-b".to_string(), "run-d".to_string()],
        }]
    );

    // First boundary crossing is selected by directed traversal from the
    // root, not by wall-clock timestamp: run-a -> run-b wins even though
    // run-b has the earliest recorded timestamp.
    let crossing = timeline
        .first_boundary_crossing()
        .expect("boundary crossing exists");
    assert_eq!(crossing.metric, "accuracy");
    assert_eq!(crossing.baseline_id, "run-a");
    assert_eq!(crossing.candidate_id, "run-b");
    assert_eq!(crossing.baseline_value, Some(92.0));
    assert_eq!(crossing.candidate_value, 71.0);
    assert_eq!(crossing.boundary, 80.0);
    assert_eq!(crossing.direction, MetricDirection::HigherBetter);
    assert_eq!(crossing.unit, MetricUnit::PercentagePoints);
    assert_eq!(crossing.rule_version, "rules-1");
    assert_eq!(crossing.model_alias, "model-renamed");
    assert_eq!(crossing.transition_index, 0);
    assert_eq!(crossing.hop, 1);

    // Duplicate and dangling edges are rejected without mutating lineage.
    let duplicate = timeline
        .add_transition(EvalTransition::new(
            "run-a",
            "run-b",
            "rules-1",
            "model-renamed",
        ))
        .expect_err("duplicate directed edge must be rejected");
    assert!(matches!(
        duplicate,
        TimelineError::DuplicateTransition { .. }
    ));
    let dangling = timeline
        .add_transition(EvalTransition::new(
            "run-missing",
            "run-c",
            "rules-1",
            "model-renamed",
        ))
        .expect_err("dangling baseline must be rejected");
    assert!(matches!(dangling, TimelineError::UnknownRun { .. }));
    assert_eq!(timeline.transitions(), edges.as_slice());
}

// ---------------------------------------------------------------------------
// Offline replay test
// ---------------------------------------------------------------------------

fn replay_observation(value: f64) -> MetricObservation {
    MetricObservation {
        name: "accuracy".to_string(),
        value,
        unit: MetricUnit::PercentagePoints,
    }
}

fn replay_evidence(sample_id: &str, baseline: f64, candidate: f64) -> ReplaySampleEvidence {
    ReplaySampleEvidence {
        sample_id: sample_id.to_string(),
        input_text: format!("prompt for {sample_id}"),
        output_text: format!("answer for {sample_id}"),
        baseline_metrics: vec![replay_observation(baseline)],
        candidate_metrics: vec![replay_observation(candidate)],
    }
}

/// Write a valid isolated dataset (manifest + two synthetic sample files).
fn write_dataset(dir: &Path) -> ReplayDatasetManifest {
    fs::create_dir_all(dir).expect("create isolated dir");
    let synthetic = [("s1", 90.0_f64, 88.0_f64), ("s2", 80.0, 78.0)];
    let mut entries = Vec::new();
    for (sample_id, baseline, candidate) in synthetic {
        let evidence = replay_evidence(sample_id, baseline, candidate);
        let bytes = serde_json::to_vec(&evidence).expect("encode sample evidence");
        let relative_path = format!("samples/{sample_id}.json");
        let sample_path = dir.join(&relative_path);
        fs::create_dir_all(sample_path.parent().expect("sample parent"))
            .expect("create samples dir");
        fs::write(&sample_path, &bytes).expect("write sample evidence");
        entries.push(ReplayManifestEntry {
            sample_id: sample_id.to_string(),
            relative_path,
            content_digest: replay_content_digest(&bytes),
        });
    }
    let mut manifest = ReplayDatasetManifest {
        dataset_id: "synthetic-eval-set".to_string(),
        digest: String::new(),
        entries,
    };
    seal_manifest_digest(&mut manifest);
    let manifest_bytes = serde_json::to_vec_pretty(&manifest).expect("encode manifest");
    fs::write(dir.join(REPLAY_MANIFEST_FILE), manifest_bytes).expect("write manifest");
    manifest
}

fn replay_auth() -> ReplayAuthorization {
    ReplayAuthorization {
        principal: "evaluation-reviewer".to_string(),
        grant_id: "grant-offline-01".to_string(),
    }
}

fn replay_threshold(max_pp: f64) -> MetricBudgetDecl {
    MetricBudgetDecl {
        name: "accuracy".to_string(),
        label: "Accuracy".to_string(),
        direction: MetricDirection::HigherBetter,
        unit: MetricUnit::PercentagePoints,
        max_pp_degradation: Some(max_pp),
        max_relative_degradation: None,
    }
}

fn archived_record_count(dir: &Path) -> usize {
    let results_dir = dir.join(REPLAY_RESULTS_DIR);
    match fs::read_dir(results_dir) {
        Ok(entries) => entries
            .flatten()
            .filter(|entry| entry.path().extension().and_then(|ext| ext.to_str()) == Some("json"))
            .count(),
        Err(_) => 0,
    }
}

#[test]
fn offline_replay_preserves_old_verdicts_on_rule_change_and_flags_missing_evidence() {
    // --- Verified replay and threshold rule update ---
    let temp = TempDir::new("rule-update");
    write_dataset(temp.path());

    let initial_request = OfflineReplayRequest {
        isolated_dir: temp.path().to_path_buf(),
        engine_revision: "engine-rev-7".to_string(),
        rule_version: "rules-1".to_string(),
        thresholds: vec![replay_threshold(3.0)],
        authorization: Some(replay_auth()),
    };
    let first = replay_eval_offline(&initial_request);
    assert_eq!(first.status, ReplayStatus::Verified);
    assert_eq!(first.unverifiable_reason, None);
    let first_record = first.result.clone().expect("first verified result");
    assert_eq!(first_record.verdict, GateVerdict::Passed);
    assert_eq!(first_record.engine_revision, "engine-rev-7");
    assert_eq!(first_record.rule_version, "rules-1");
    assert_eq!(first_record.manifest_digest.len(), 16);
    assert_eq!(first_record.thresholds.len(), 1);
    assert_eq!(first_record.thresholds[0].max_pp_degradation, Some(3.0));
    assert!(first_record.result_id.starts_with("replay-"));
    assert!(first.created_new_record);
    assert!(first.preserved_prior_records.is_empty());
    let first_path = first.archived_record_path.clone().expect("archive path");
    let first_bytes = fs::read(&first_path).expect("read archived first record");
    let archived_first: ReplayResultRecord =
        serde_json::from_slice(&first_bytes).expect("parse archived first record");
    assert_eq!(archived_first.verdict, GateVerdict::Passed);
    assert_eq!(archived_record_count(temp.path()), 1);

    // Updating threshold rules must produce a new result record while leaving
    // the prior archived conclusion byte-for-byte unchanged.
    let updated_request = OfflineReplayRequest {
        rule_version: "rules-2".to_string(),
        thresholds: vec![replay_threshold(1.0)],
        ..initial_request.clone()
    };
    let second = replay_eval_offline(&updated_request);
    assert_eq!(second.status, ReplayStatus::Verified);
    let second_record = second.result.clone().expect("second verified result");
    assert_eq!(second_record.verdict, GateVerdict::Blocked);
    assert_eq!(second_record.rule_version, "rules-2");
    assert_eq!(second_record.thresholds[0].max_pp_degradation, Some(1.0));
    assert_ne!(second_record.result_id, first_record.result_id);
    assert!(second.created_new_record);
    assert_eq!(
        second.preserved_prior_records,
        vec![first_record.result_id.clone()]
    );
    let second_path = second.archived_record_path.clone().expect("archive path");
    assert_ne!(second_path, first_path);
    assert_eq!(archived_record_count(temp.path()), 2);

    // Prior archived conclusion is untouched in bytes and content.
    assert_eq!(
        fs::read(&first_path).expect("reread prior archive"),
        first_bytes
    );
    let prior_reloaded: ReplayResultRecord =
        serde_json::from_slice(&first_bytes).expect("reparse prior record");
    assert_eq!(prior_reloaded.verdict, GateVerdict::Passed);
    assert_eq!(prior_reloaded.thresholds[0].max_pp_degradation, Some(3.0));

    // New archived conclusion carries the pinned updated thresholds and verdict.
    let updated_archived: ReplayResultRecord =
        serde_json::from_slice(&fs::read(&second_path).expect("read second archive"))
            .expect("parse second archive");
    assert_eq!(updated_archived.verdict, GateVerdict::Blocked);
    assert_eq!(updated_archived.thresholds[0].max_pp_degradation, Some(1.0));
    assert_eq!(updated_archived.engine_revision, "engine-rev-7");

    // Re-running the updated rules is deterministic: same result id, no new
    // record, prior record still preserved.
    let rerun = replay_eval_offline(&updated_request);
    assert_eq!(rerun.status, ReplayStatus::Verified);
    assert_eq!(
        rerun.result.as_ref().expect("rerun result").result_id,
        second_record.result_id
    );
    assert!(!rerun.created_new_record);
    assert!(rerun
        .preserved_prior_records
        .contains(&first_record.result_id));
    assert_eq!(archived_record_count(temp.path()), 2);

    // --- Missing authorization must be Unverifiable ---
    let no_auth_dir = TempDir::new("no-auth");
    write_dataset(no_auth_dir.path());
    let mut no_auth_request = initial_request.clone();
    no_auth_request.isolated_dir = no_auth_dir.path().to_path_buf();
    no_auth_request.authorization = None;
    let no_auth_report = replay_eval_offline(&no_auth_request);
    assert_eq!(no_auth_report.status, ReplayStatus::Unverifiable);
    assert_eq!(
        no_auth_report.unverifiable_reason,
        Some(UnverifiableReason::MissingAuthorization)
    );
    assert!(no_auth_report.result.is_none());
    assert!(!no_auth_report.created_new_record);
    assert_eq!(archived_record_count(no_auth_dir.path()), 0);

    let mut blank_auth_request = initial_request.clone();
    blank_auth_request.isolated_dir = no_auth_dir.path().to_path_buf();
    blank_auth_request.authorization = Some(ReplayAuthorization {
        principal: " ".to_string(),
        grant_id: String::new(),
    });
    let blank_auth_report = replay_eval_offline(&blank_auth_request);
    assert_eq!(blank_auth_report.status, ReplayStatus::Unverifiable);
    assert_eq!(
        blank_auth_report.unverifiable_reason,
        Some(UnverifiableReason::MissingAuthorization)
    );

    // --- Corrupt manifest digest must be Unverifiable ---
    let corrupt_dir = TempDir::new("corrupt-digest");
    let mut corrupt_manifest = write_dataset(corrupt_dir.path());
    corrupt_manifest.digest = "0000000000000000".to_string();
    fs::write(
        corrupt_dir.path().join(REPLAY_MANIFEST_FILE),
        serde_json::to_vec_pretty(&corrupt_manifest).expect("encode corrupt manifest"),
    )
    .expect("write corrupt manifest");
    let mut corrupt_request = initial_request.clone();
    corrupt_request.isolated_dir = corrupt_dir.path().to_path_buf();
    let corrupt_report = replay_eval_offline(&corrupt_request);
    assert_eq!(corrupt_report.status, ReplayStatus::Unverifiable);
    assert_eq!(
        corrupt_report.unverifiable_reason,
        Some(UnverifiableReason::CorruptManifestDigest)
    );
    assert!(corrupt_report.result.is_none());
    assert_eq!(archived_record_count(corrupt_dir.path()), 0);

    // --- Missing referenced synthetic sample must be Unverifiable ---
    let missing_dir = TempDir::new("missing-sample");
    write_dataset(missing_dir.path());
    fs::remove_file(missing_dir.path().join("samples").join("s2.json"))
        .expect("remove referenced sample");
    let mut missing_request = initial_request.clone();
    missing_request.isolated_dir = missing_dir.path().to_path_buf();
    let missing_report = replay_eval_offline(&missing_request);
    assert_eq!(missing_report.status, ReplayStatus::Unverifiable);
    assert_eq!(
        missing_report.unverifiable_reason,
        Some(UnverifiableReason::MissingSyntheticSample)
    );
    assert!(missing_report.result.is_none());
    assert_eq!(archived_record_count(missing_dir.path()), 0);
}
