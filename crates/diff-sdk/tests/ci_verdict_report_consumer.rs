//! Consumer-side integration tests for the per-item machine verdict and
//! deterministic CI report pipeline.
//!
//! Producer: `diff_sdk::ci_verdict_report` (verdict computation, deterministic
//! renderers, semantic digests, report writing).
//!
//! Consumer: this file drives the producer through its public API and asserts
//! the CI guarantees end-to-end: exit-code enforcement when the child process
//! exits `0` despite failing checks, every inconclusive gap reason mapping to
//! a distinct machine code, deterministic rendering across item ordering and
//! ephemeral timing stripping, and explicit failure on report write errors.
//! No test is ignored and no internal task or gate identifiers appear here.

#![forbid(unsafe_code)]

use diff_sdk::ci_verdict_report::*;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn check(id: &str, ran: bool, passed: bool, reason: Option<&str>) -> RawChildCheck {
    RawChildCheck {
        id: id.to_string(),
        name: format!("check {id}"),
        ran,
        passed,
        failure_reason: reason.map(str::to_string),
    }
}

fn passing_item(id: &str) -> ItemReport {
    ItemReport {
        id: id.to_string(),
        name: format!("sample {id}"),
        verdict: ItemVerdict::Pass,
        checks: vec![check("schema", true, true, None)],
        effective_rules: None,
        result_digest: Some(format!("blake3:{id}")),
        ephemeral: EphemeralExecution::default(),
    }
}

fn run(items: Vec<ItemReport>) -> CiRunInput {
    CiRunInput {
        raw_child_exit: 0,
        raw_child_stdout: "6 checks".to_string(),
        raw_child_stderr: String::new(),
        child_failed: false,
        child_failure_reason: None,
        items,
    }
}

// ---------------------------------------------------------------------------
// Consumer test 1: exit codes are enforced across child-zero regressions and
// every inconclusive gap reason.
// ---------------------------------------------------------------------------

#[test]
fn ci_verdict_enforces_exit_codes_across_child_zero_regressions_and_all_gap_reasons() {
    // --- Pass: every check passes, child exits 0. ---
    let pass = compute_verdict(&run(vec![passing_item("alpha"), passing_item("beta")]));
    assert_eq!(pass.exit_code, CiExitCode::Pass);
    assert_eq!(pass.exit_code.as_i32(), 0);
    assert_eq!(pass.passed_items, 2);
    assert_eq!(pass.raw_child_exit, 0);

    // --- Child exits 0 while 2 of 6 checks fail: must NOT be a pass. ---
    let mut two_of_six = passing_item("mixed");
    two_of_six.checks = vec![
        check("c1", true, true, None),
        check("c2", true, true, None),
        check("c3", true, false, None),
        check("c4", true, true, None),
        check("c5", true, true, None),
        check("c6", true, false, Some("value drift")),
    ];
    let regression = compute_verdict(&run(vec![two_of_six]));
    assert_eq!(regression.exit_code, CiExitCode::RegressionExceeded);
    assert_ne!(
        regression.exit_code.as_i32(),
        0,
        "a child-zero run with 2 of 6 failed checks must not exit 0"
    );
    assert_eq!(regression.raw_child_exit, 0, "raw child exit is retained");
    assert_eq!(regression.raw_child_stdout, "6 checks");
    assert_eq!(regression.findings.len(), 2);
    assert_eq!(regression.failed_items, 1);

    // --- Regression AND coverage gap simultaneously: both retained. ---
    let mut both = passing_item("both");
    both.checks = vec![
        check("c1", true, false, None),
        check("c2", true, false, Some("limit")),
    ];
    let simultaneous = compute_verdict(&run(vec![both]));
    assert_eq!(simultaneous.exit_code, CiExitCode::RegressionExceeded);
    assert_eq!(simultaneous.findings.len(), 1);
    assert_eq!(simultaneous.gaps.len(), 1);
    assert_eq!(simultaneous.gaps[0].code, GapCode::Limit);
    assert_eq!(
        simultaneous.gaps[0].item_id.as_deref(),
        Some("both"),
        "gap stays attached to its item"
    );

    // --- Every gap reason maps to a distinct machine code and exit code 2. ---
    let gap_cases: [(&str, GapCode); 6] = [
        ("limit", GapCode::Limit),
        ("cancel", GapCode::Cancel),
        ("missing_page", GapCode::MissingPage),
        ("unknown_rule_version", GapCode::UnknownRuleVersion),
        ("short_results", GapCode::ShortResults),
        ("empty_sample_set", GapCode::EmptySampleSet),
    ];
    for (reason, expected) in gap_cases {
        let mut gapped = passing_item("gapped");
        gapped.checks = vec![check("c1", true, false, Some(reason))];
        let verdict = compute_verdict(&run(vec![gapped]));
        assert_eq!(
            verdict.exit_code,
            CiExitCode::InconclusiveGap,
            "reason `{reason}` must be inconclusive"
        );
        assert_eq!(verdict.exit_code.as_i32(), 2, "reason `{reason}` exits 2");
        assert_eq!(verdict.gaps.len(), 1, "reason `{reason}` yields one gap");
        assert_eq!(verdict.gaps[0].code, expected, "reason `{reason}` code");
        assert_eq!(verdict.inconclusive_items, 1);
        assert!(
            verdict.findings.is_empty(),
            "gap is not a regression finding"
        );
    }
    // The six machine reason codes are pairwise distinct.
    let distinct: std::collections::HashSet<GapCode> = ALL_GAP_CODES.into_iter().collect();
    assert_eq!(distinct.len(), 6);

    // --- Empty sample set: inconclusive with the empty-sample machine reason. ---
    let empty = compute_verdict(&CiRunInput::default());
    assert_eq!(empty.exit_code, CiExitCode::InconclusiveGap);
    assert_eq!(empty.gaps.len(), 1);
    assert_eq!(empty.gaps[0].code, GapCode::EmptySampleSet);
    assert_eq!(empty.gaps[0].item_id, None);

    // --- Missing result evidence: short-results gap, never a silent pass. ---
    let mut no_evidence = passing_item("no-evidence");
    no_evidence.result_digest = None;
    let missing_evidence = compute_verdict(&run(vec![no_evidence]));
    assert_eq!(missing_evidence.exit_code, CiExitCode::InconclusiveGap);
    assert_eq!(missing_evidence.gaps[0].code, GapCode::ShortResults);

    // --- Non-zero raw child exit: input/runtime error, raw exit retained. ---
    let mut crashed = run(vec![passing_item("crash")]);
    crashed.raw_child_exit = 137;
    crashed.child_failed = true;
    crashed.child_failure_reason = Some("killed by signal".to_string());
    let runtime_error = compute_verdict(&crashed);
    assert_eq!(runtime_error.exit_code, CiExitCode::InputOrRuntimeError);
    assert_eq!(runtime_error.exit_code.as_i32(), 3);
    assert_eq!(runtime_error.raw_child_exit, 137);
    assert!(runtime_error
        .findings
        .iter()
        .any(|finding| finding.kind == FailureKind::ChildFailure));
}

// ---------------------------------------------------------------------------
// Consumer test 2: reports stay deterministic across ordering and with
// ephemeral timings stripped; write failures are explicit.
// ---------------------------------------------------------------------------

#[test]
fn ci_reports_stay_deterministic_across_ordering_and_strip_ephemeral_timings() {
    // Baseline run with two items declared b, a.
    let baseline = compute_verdict(&run(vec![passing_item("b"), passing_item("alpha")]));

    // Reordered declaration must not change any rendered output or digest.
    let mut reordered = run(vec![passing_item("alpha"), passing_item("b")]);
    reordered.raw_child_stdout = "6 checks".to_string();
    let reordered_verdict = compute_verdict(&reordered);
    assert_eq!(
        baseline.semantic_digest, reordered_verdict.semantic_digest,
        "item declaration order must not change the semantic digest"
    );
    assert_eq!(
        render_json(&baseline).unwrap(),
        render_json(&reordered_verdict).unwrap()
    );
    assert_eq!(
        render_markdown(&baseline),
        render_markdown(&reordered_verdict)
    );
    assert_eq!(
        render_junit_xml(&baseline),
        render_junit_xml(&reordered_verdict)
    );

    // Concurrent-task order and cold/warm timings: build a verdict whose
    // items carry wildly different ephemeral evidence, then strip.
    let mut timed = compute_verdict(&run(vec![passing_item("b"), passing_item("alpha")]));
    for (index, item) in timed.items.iter_mut().enumerate() {
        item.ephemeral = EphemeralExecution {
            cold_ms: Some(1_000 + index as u64),
            warm_ms: Some(7),
            temp_root: Some(format!("/workspace/runner/tmp/run-{index}")),
            retry_attempts: Some(index as u32 + 1),
        };
    }
    strip_ephemeral(&mut timed);
    assert_eq!(timed.semantic_digest, baseline.semantic_digest);
    let timed_json = render_json(&timed).unwrap();
    assert_eq!(timed_json, render_json(&baseline).unwrap());
    assert!(!timed_json.contains("cold_ms"));
    assert!(!timed_json.contains("warm_ms"));
    assert!(!timed_json.contains("temp_root"));
    assert!(!timed_json.contains("retry_attempts"));
    assert!(!timed_json.contains("/workspace/runner"));
    assert!(!render_markdown(&timed).contains("run-0"));

    // Verify effective_rules_from_summary canonicalizes decimal parameters and
    // attaches the resulting receipt deterministically to a CI verdict.
    let summary_a = diff_sdk::EffectiveRuleReceiptSummary {
        schema_version: "diff-sdk/rule-receipt/1".to_string(),
        request_digest: "blake3:req-a".to_string(),
        effective_digest: "blake3:eff-a".to_string(),
        all_required_executed: true,
        complete_coverage: true,
        can_claim_equivalent: true,
        rules: vec![diff_sdk::RuleReceiptItemSummary {
            id: "csv_decimal".to_string(),
            version: "diff-rules/1".to_string(),
            required: true,
            scope: "score".to_string(),
            canonical_json: "{\"tolerance\":\"0.050\"}".to_string(),
            status: "executed".to_string(),
            matched_count: 1,
            ignored_scopes: Vec::new(),
            raw_ref: Some("blake3:req-a".to_string()),
            rejection_reason: None,
        }],
        ignored_ranges: Vec::new(),
    };
    let mut summary_b = summary_a.clone();
    summary_b.rules[0].canonical_json = "{\"tolerance\":\"0.05\"}".to_string();
    let receipt_a = effective_rules_from_summary(&summary_a);
    let receipt_b = effective_rules_from_summary(&summary_b);
    assert_eq!(receipt_a.effective_digest, receipt_b.effective_digest);
    assert!(receipt_a.can_claim_equivalent);

    let mut ruled_item = passing_item("ruled");
    ruled_item.effective_rules = Some(receipt_a);
    let ruled_verdict = compute_verdict(&run(vec![ruled_item]));
    assert_eq!(ruled_verdict.exit_code, CiExitCode::Pass);
    assert!(ruled_verdict.items[0].effective_rules.is_some());

    // JSON keys are sorted and stable across repeated renders.
    let json_first = render_json(&baseline).unwrap();
    let json_second = render_json(&baseline).unwrap();
    assert_eq!(json_first, json_second);
    let value: serde_json::Value = serde_json::from_str(&json_first).unwrap();
    assert_eq!(value["schema_version"], CI_VERDICT_SCHEMA_VERSION);
    assert_eq!(value["exit_code"], "pass");
    assert_eq!(value["raw_child_exit"], 0);

    // Semantic digest flips on any semantic change (verdict or evidence).
    let mut changed_input = run(vec![passing_item("b"), passing_item("alpha")]);
    changed_input.items[1].result_digest = Some("blake3:tampered".to_string());
    let changed = compute_verdict(&changed_input);
    assert_ne!(changed.semantic_digest, baseline.semantic_digest);

    // Failure path: writing into a missing directory fails explicitly and
    // never silently exits 0.
    let missing_dir = std::env::temp_dir().join("diff-sdk-ci-consumer-missing-dir");
    let target = missing_dir.join("verdict.json");
    let error = write_report(&baseline, &target, ReportFormat::Json)
        .expect_err("writing into a missing directory must fail explicitly");
    assert!(matches!(error, CiReportError::Io(_)));
    let _ = std::fs::remove_dir_all(&missing_dir);
}
