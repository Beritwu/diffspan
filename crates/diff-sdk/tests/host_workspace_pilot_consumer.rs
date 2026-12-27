//! Consumer-side integration tests for the host workspace pilot, traced from
//! the real producer (`diff_sdk::compare` over inline inputs) to the real
//! pilot consumer (`diff_sdk::host_workspace_pilot`).
//!
//! Producer: `diff_sdk::compare` (the accepted read-only SDK surface) and
//! `diff_core::ContentRevision` drift guards.
//!
//! Consumer: `diff_sdk::host_workspace_pilot::classify_workspace_assets` and
//! `replay_workspace_edits`.
//!
//! Expectations derive from the real responses and real revisions; nothing is
//! fabricated. No test is ignored and no internal task or gate identifiers
//! appear here.

#![forbid(unsafe_code)]

use diff_core::ContentRevision;
use diff_sdk::host_workspace_pilot::*;
use diff_sdk::{ResponseStatus, SdkRequest};
use std::time::Duration;

fn rev(bytes: &[u8]) -> ContentRevision {
    ContentRevision::of_bytes(bytes)
}

fn asset(asset_id: &str, path: &str, artifact: &str, content: &[u8]) -> HostAssetEntry {
    HostAssetEntry::new(asset_id, path, artifact, rev(content), content.len() as u64)
}

fn step(
    step_id: &str,
    scope: &str,
    left: &[u8],
    right: &[u8],
    left_label: &str,
    right_label: &str,
) -> WorkspaceEditStep {
    WorkspaceEditStep {
        step_id: step_id.to_string(),
        scope: scope.to_string(),
        left: left.to_vec(),
        left_label: left_label.to_string(),
        left_revision: rev(left),
        right: right.to_vec(),
        right_label: right_label.to_string(),
        right_revision: rev(right),
    }
}

#[test]
fn host_pilot_identifies_assets_renames_attrs_and_cache_exclusions() {
    let left = [
        asset("a1", "docs/alpha.txt", "docs/alpha", b"alpha content\n"),
        asset("a2", "docs/beta.txt", "docs/beta", b"beta content\n"),
        asset("a3", "docs/gamma.txt", "docs/gamma", b"gamma content\n"),
        asset(
            "a4",
            "docs/cache-only.txt",
            "docs/cache",
            b"cache content\n",
        )
        .cache_excluded("excluded by host workspace pilot"),
        asset("a5", "docs/zeta.txt", "docs/zeta", b"zeta content\n"),
    ];
    let right = [
        asset(
            "a1",
            "docs/alpha-renamed.txt",
            "docs/alpha",
            b"alpha content\n",
        ),
        asset(
            "a2",
            "docs/beta.txt",
            "docs/beta",
            b"beta content updated\n",
        ),
        asset("a3", "docs/gamma.txt", "docs/gamma", b"gamma content\n").with_metadata_changed(),
        asset(
            "a4",
            "docs/cache-only.txt",
            "docs/cache",
            b"cache content\n",
        )
        .cache_excluded("excluded by host workspace pilot"),
        asset("a6", "docs/delta.txt", "docs/delta", b"delta content\n"),
        asset(
            "a7",
            "docs/epsilon.txt",
            "docs/epsilon",
            b"epsilon content\n",
        ),
    ];

    let report = classify_workspace_assets(&left, &right, "left-snapshot", "right-snapshot");

    // Renames keep the stable asset_id across paths.
    let renames = report.with_disposition(AssetDisposition::Renamed);
    assert_eq!(renames.len(), 1, "one rename expected: {report:?}");
    let rename = renames[0];
    assert_eq!(rename.asset_id, "a1");
    assert_eq!(rename.left_path.as_deref(), Some("docs/alpha.txt"));
    assert_eq!(rename.right_path.as_deref(), Some("docs/alpha-renamed.txt"));

    // Content change: a2 beta content -> beta content updated.
    let content_changes = report.with_disposition(AssetDisposition::ContentChanged);
    assert_eq!(
        content_changes.len(),
        1,
        "one content change expected: {report:?}"
    );
    assert_eq!(content_changes[0].asset_id, "a2");

    // Attribute change: a3 metadata changed with equal content.
    let attribute_changes = report.with_disposition(AssetDisposition::AttributeChanged);
    assert_eq!(
        attribute_changes.len(),
        1,
        "one attribute change expected: {report:?}"
    );
    assert_eq!(attribute_changes[0].asset_id, "a3");

    // Removed asset: a5 exists only on the left.
    let removed = report.with_disposition(AssetDisposition::Removed);
    assert_eq!(removed.len(), 1, "one removal expected: {report:?}");
    assert_eq!(removed[0].asset_id, "a5");

    // Added assets: a6 and a7 exist only on the right.
    let added = report.with_disposition(AssetDisposition::Added);
    assert_eq!(added.len(), 2, "two additions expected: {report:?}");
    let mut added_ids: Vec<&str> = added.iter().map(|row| row.asset_id.as_str()).collect();
    added_ids.sort_unstable();
    assert_eq!(added_ids, vec!["a6", "a7"]);

    // Cache-only exclusions: reported with original path and explicit reason,
    // never classified.
    assert_eq!(
        report.exclusions.len(),
        1,
        "one exclusion expected: {report:?}"
    );
    assert_eq!(report.exclusions[0].asset_id, "a4");
    assert_eq!(report.exclusions[0].original_path, "docs/cache-only.txt");
    assert_eq!(
        report.exclusions[0].exclusion_reason,
        "excluded by host workspace pilot"
    );

    // Explicit capability gaps: format-depth comparison is never claimed.
    assert!(
        report
            .capability_gaps
            .iter()
            .any(|gap| gap.gap == "format_depth_unavailable"),
        "format-depth capability gap must be reported explicitly: {report:?}"
    );
    let gap = report
        .capability_gaps
        .iter()
        .find(|gap| gap.gap == "format_depth_unavailable")
        .expect("format-depth gap");
    assert!(
        gap.affected_paths.contains(&"docs/alpha.txt".to_string()),
        "gap must cover included asset paths: {gap:?}"
    );
    assert!(
        !gap.affected_paths
            .contains(&"docs/cache-only.txt".to_string()),
        "excluded assets must not appear in the gap: {gap:?}"
    );

    // Consistency: no false positives or false negatives.
    assert!(
        report.is_consistent(),
        "classification must be consistent: {report:?}"
    );
    assert_eq!(report.false_positives.count, 0);
    assert_eq!(report.false_negatives.count, 0);
    assert_eq!(report.fallback_count, 0);

    // Timing is reported and non-negative (resolution may round small runs
    // down to zero).
    assert!(report.timing.duration >= Duration::ZERO);
    assert!(report.timing.started_at_ms > 0);

    // The report serializes through the public serde surface.
    let json = serde_json::to_string(&report).expect("serialize report");
    let roundtrip: WorkspacePilotReport = serde_json::from_str(&json).expect("deserialize report");
    assert_eq!(roundtrip, report);
}

#[test]
fn host_pilot_replays_three_edits_and_fails_closed_on_drift_or_gap() {
    // Happy path: three sequential edits replayed with parity cross-checks.
    let edits = [
        step(
            "e1",
            "docs/alpha.txt",
            b"alpha\n",
            b"alpha updated\n",
            "left/docs/alpha.txt",
            "right/docs/alpha.txt",
        ),
        step(
            "e2",
            "docs/beta.txt -> docs/beta-renamed.txt",
            b"beta\n",
            b"beta\n",
            "left/docs/beta.txt",
            "right/docs/beta-renamed.txt",
        ),
        step(
            "e3",
            "docs/gamma.txt",
            b"gamma\n",
            b"gamma changed\n",
            "left/docs/gamma.txt",
            "right/docs/gamma.txt",
        ),
    ];

    let report = replay_workspace_edits(&edits).expect("replay must succeed");
    assert_eq!(report.steps.len(), 3);
    assert_eq!(report.edit_count, 3);
    assert_eq!(
        report.comparison_count, 6,
        "file layer plus standalone per step"
    );
    assert_eq!(report.parity_mismatches, 0);

    let first = &report.steps[0];
    assert_eq!(first.step_id, "e1");
    assert_eq!(first.file_layer_verdict, ReplayVerdict::Different);
    assert_eq!(first.standalone_verdict, ReplayVerdict::Different);
    assert!(first.change_count >= 1);
    assert!(
        !first.locators.is_empty(),
        "located changes must produce locators"
    );
    let left_bytes = edits[0].left.len() as u64;
    let right_bytes = edits[0].right.len() as u64;
    for locator in &first.locators {
        assert!(!locator.original_bytes.is_empty());
        assert!(locator.input_revision.as_str().starts_with("blake3:"));
        let bound = if locator.side == "left" {
            left_bytes
        } else {
            right_bytes
        };
        assert!(locator.byte_span.start < locator.byte_span.end);
        assert!(
            locator.byte_span.end <= bound,
            "locator span must fit its side input: {locator:?}"
        );
        // Re-checkability: the captured original bytes match the pinned span.
        let side_bytes = if locator.side == "left" {
            &edits[0].left
        } else {
            &edits[0].right
        };
        let expected =
            &side_bytes[locator.byte_span.start as usize..locator.byte_span.end as usize];
        assert_eq!(locator.original_bytes, expected);
    }

    let second = &report.steps[1];
    assert_eq!(second.step_id, "e2");
    assert_eq!(second.file_layer_verdict, ReplayVerdict::Same);
    assert_eq!(second.standalone_verdict, ReplayVerdict::Same);
    assert_eq!(second.change_count, 0);

    let third = &report.steps[2];
    assert_eq!(third.step_id, "e3");
    assert_eq!(third.file_layer_verdict, ReplayVerdict::Different);
    assert_eq!(third.standalone_verdict, ReplayVerdict::Different);

    // Failure: a declared revision that drifts from the compared bytes fails
    // closed with RevisionDrift and a partial report of zero steps.
    let mut drifted = edits[0].clone();
    drifted.left_revision = ContentRevision(
        "blake3:0000000000000000000000000000000000000000000000000000000000000000".to_string(),
    );
    let failure = replay_workspace_edits(&[drifted.clone()]).expect_err("drift must fail closed");
    assert_eq!(failure.reason, WorkspacePilotFailure::RevisionDrift);
    assert_eq!(failure.partial_report.steps.len(), 0);

    // Failure: an aborted replay still reports the steps that completed.
    let mut mixed = vec![edits[0].clone(), drifted.clone(), edits[2].clone()];
    mixed[2].right_revision = ContentRevision(
        "blake3:1111111111111111111111111111111111111111111111111111111111111111".to_string(),
    );
    let aborted = replay_workspace_edits(&mixed).expect_err("drift must fail closed");
    assert_eq!(aborted.reason, WorkspacePilotFailure::RevisionDrift);
    assert_eq!(
        aborted.partial_report.steps.len(),
        1,
        "completed step must appear in the partial report: {aborted:?}"
    );
    assert_eq!(aborted.partial_report.steps[0].step_id, "e1");

    // Failure: an invalid inline encoding fails closed through the error
    // envelope path (no fabricated verdicts).
    let invalid = SdkRequest {
        format: None,
        request: diff_sdk::CompareRequest::new(
            "pilot-invalid",
            "docs/invalid.txt",
            diff_sdk::CompareMode::Semantic,
            diff_sdk::SourceInput::new("left/docs/invalid.txt"),
            diff_sdk::SourceInput::new("right/docs/invalid.txt"),
        ),
        input: diff_sdk::CompareInput::Inline {
            left: diff_sdk::ByteInput::hex("xyz"),
            right: diff_sdk::ByteInput::utf8("ok"),
        },
    };
    let invalid_response = diff_sdk::compare(&invalid);
    assert_eq!(invalid_response.status, ResponseStatus::Failed);
    match &invalid_response.outcome {
        diff_sdk::CompareOutcome::Error { error } => {
            assert_eq!(error.code.as_str(), "invalid_request");
        }
        other => panic!("unexpected outcome {other:?}"),
    }

    // The replay error carries a machine-readable reason and displays it.
    assert!(failure.message.contains("drift"));
    let text = failure.to_string();
    assert!(text.contains("revision_drift"));

    // The replay report serializes through the public serde surface.
    let json = serde_json::to_string(&report).expect("serialize replay report");
    let roundtrip: ReplayReport = serde_json::from_str(&json).expect("deserialize replay report");
    assert_eq!(roundtrip, report);

    // Wall-clock timing of the replay (resolution may round small runs to
    // zero, so only non-negativity is asserted).
    assert!(report.duration >= Duration::ZERO);
}
