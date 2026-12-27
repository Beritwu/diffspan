#![forbid(unsafe_code)]
//! Consumer verification for the scoped-recomputation pipeline against real
//! on-disk directory truth.
//!
//! `index_scope` plans and executes a minimal incremental recomputation over
//! in-memory `(path, bytes)` sides. These tests exercise the same contract at
//! the real consumer boundary: a deterministic `CorpusSpec` materialized as
//! actual files under two temp roots, a scoped compare fed exact or partial
//! event hints, and an independent full `scan::compare_directories` run as the
//! ground truth. Partial event streams and zero budgets must surface gaps and
//! must never claim full completion.

#[cfg(feature = "directory")]
use std::collections::{BTreeMap, BTreeSet};
#[cfg(feature = "directory")]
use std::path::PathBuf;
#[cfg(feature = "directory")]
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(feature = "directory")]
use diff_core::{BytesVerdict, CompareMode, CompareRequest, RunState, SourceInput};
#[cfg(feature = "directory")]
use diff_local::{
    index_scope::{
        execute_scoped_compare, generate_corpus_bytes, ChangeDensity, CorpusSpec,
        PartialScopeReason,
    },
    scan::{
        compare_directories, DirectoryCancel, DirectoryOptions, DirectoryReport, DirectoryState,
        PairOutcome,
    },
};

#[cfg(feature = "directory")]
const FILE_COUNT: usize = 20;
#[cfg(feature = "directory")]
const PAYLOAD_BYTES: usize = 64;
#[cfg(feature = "directory")]
const TEST_SEED: u64 = 0x5C0FE1;

#[cfg(feature = "directory")]
static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

#[cfg(feature = "directory")]
struct CorpusFixture {
    root: PathBuf,
    left_root: PathBuf,
    right_root: PathBuf,
    /// Left-side `(rel_path, bytes)` in corpus index order.
    left: Vec<(String, Vec<u8>)>,
    /// Right-side `(rel_path, bytes)`; differs from `left` only at the
    /// requested mutated indices.
    right: Vec<(String, Vec<u8>)>,
    /// Paths the generator's ground truth marks as changed.
    truth_changed: Vec<String>,
}

#[cfg(feature = "directory")]
impl CorpusFixture {
    /// Materialize a deterministic 20-file corpus under `left/` and `right/`
    /// temp roots using `density` to select the changed indices. Ground truth
    /// is cross-checked against the materialized buffers themselves.
    fn new(label: &str, density: ChangeDensity) -> Self {
        let spec = CorpusSpec {
            file_count: FILE_COUNT,
            density,
            seed: TEST_SEED,
            payload_bytes: PAYLOAD_BYTES,
        };
        let (metadata, left, right, truth) = generate_corpus_bytes(&spec);
        let changed: Vec<usize> = (0..FILE_COUNT)
            .filter(|&i| left[i].1 != right[i].1)
            .collect();
        assert_eq!(
            changed.len(),
            metadata.changed_count,
            "generator metadata must agree with materialized bytes"
        );
        assert_eq!(
            changed.len(),
            truth.iter().filter(|p| p.expected_changed).count()
        );

        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let id = NEXT_TEMP.fetch_add(1, Ordering::SeqCst);
        let root = std::env::temp_dir().join(format!(
            "diff-engine-index-scope-{label}-{}-{nonce}-{id}",
            std::process::id()
        ));
        let left_root = root.join("left");
        let right_root = root.join("right");
        std::fs::create_dir_all(&left_root).unwrap();
        std::fs::create_dir_all(&right_root).unwrap();
        for (path, bytes) in &left {
            std::fs::write(left_root.join(path), bytes).unwrap();
        }
        for (path, bytes) in &right {
            std::fs::write(right_root.join(path), bytes).unwrap();
        }

        let truth_changed: Vec<String> = truth
            .iter()
            .filter(|pair| pair.expected_changed)
            .map(|pair| pair.rel_path.clone())
            .collect();
        Self {
            root,
            left_root,
            right_root,
            left,
            right,
            truth_changed,
        }
    }

    /// Indices whose right-side bytes differ from the left side.
    fn changed_indices(&self) -> Vec<usize> {
        (0..FILE_COUNT)
            .filter(|&i| self.left[i].1 != self.right[i].1)
            .collect()
    }

    /// Changed paths in corpus index order.
    fn changed_paths(&self) -> Vec<String> {
        self.changed_indices()
            .into_iter()
            .map(|i| self.left[i].0.clone())
            .collect()
    }
}

#[cfg(feature = "directory")]
impl Drop for CorpusFixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[cfg(feature = "directory")]
fn exact_template() -> CompareRequest {
    CompareRequest::new(
        "index-scope-consumer",
        "index-scope-consumer",
        CompareMode::Exact,
        SourceInput::new("left/index-scope-consumer"),
        SourceInput::new("right/index-scope-consumer"),
    )
}

#[cfg(feature = "directory")]
fn run_full_compare(fixture: &CorpusFixture, template: &CompareRequest) -> DirectoryReport {
    compare_directories(
        &fixture.left_root,
        &fixture.right_root,
        &DirectoryOptions::new(template.clone()),
        &DirectoryCancel::new(),
    )
}

#[cfg(feature = "directory")]
fn full_byte_verdicts(report: &DirectoryReport) -> BTreeMap<String, BytesVerdict> {
    report
        .entries
        .iter()
        .map(|entry| {
            let verdict = match &entry.outcome {
                PairOutcome::Compared { result, .. } => result.bytes.verdict,
                other => panic!("entry `{}` was not compared: {other:?}", entry.rel),
            };
            (entry.rel.clone(), verdict)
        })
        .collect()
}

#[cfg(feature = "directory")]
fn different_paths(report: &DirectoryReport) -> Vec<String> {
    let mut paths: Vec<String> = full_byte_verdicts(report)
        .into_iter()
        .filter(|(_, verdict)| *verdict == BytesVerdict::Different)
        .map(|(path, _)| path)
        .collect();
    paths.sort();
    paths
}

#[cfg(feature = "directory")]
#[test]
fn minimal_recomputation_matches_full_truth() {
    let fixture = CorpusFixture::new("minimal", ChangeDensity::TenPercent);
    let modified = fixture.changed_indices();
    assert_eq!(modified.len(), 2, "sparse 2-of-20 change set");
    assert_eq!(fixture.truth_changed.len(), 2);

    // Scoped recomputation with exact event hints must touch only the
    // impacted paths and report exact phase counters.
    let hints: Vec<String> = modified
        .iter()
        .map(|&index| fixture.left[index].0.clone())
        .collect();
    let (scoped_found, scope) =
        execute_scoped_compare(&fixture.left, &fixture.right, &hints, false);
    assert_eq!(scoped_found, hints);
    assert_eq!(scope.dirty_paths, hints);
    assert_eq!(scope.covered_only, hints);
    assert_eq!(scope.unverified_paths.len(), FILE_COUNT - hints.len());
    assert!(
        !scope.claims_full_tree_clean,
        "hint-scoped passes stay partial"
    );
    assert!(scope.partial_reason.is_some());
    assert_eq!(scope.metrics.scanned_paths, FILE_COUNT);
    assert_eq!(scope.metrics.impacted_paths, 2);
    assert_eq!(scope.metrics.objects_read, 2);
    assert_eq!(scope.metrics.bytes_read, (2 * 2 * PAYLOAD_BYTES) as u64);
    assert!(scope.metrics.first_diff_seen);

    // Independent consumer truth: a full on-disk scan must report exactly the
    // same changed paths and identical per-file content verdicts.
    let report = run_full_compare(&fixture, &exact_template());
    assert_eq!(report.state, DirectoryState::Complete);
    assert!(report.results_valid);
    let expected: BTreeSet<String> = fixture.truth_changed.iter().cloned().collect();
    assert_eq!(
        different_paths(&report)
            .into_iter()
            .collect::<BTreeSet<String>>(),
        expected,
        "full scan must find exactly the ground-truth changed paths"
    );
    let verdicts = full_byte_verdicts(&report);
    for (path, bytes) in &fixture.left {
        let verdict = verdicts
            .get(path.as_str())
            .copied()
            .unwrap_or_else(|| panic!("full report must cover {path}"));
        if fixture.truth_changed.iter().any(|changed| changed == path) {
            assert_eq!(verdict, BytesVerdict::Different, "{path} must differ");
        } else {
            assert_eq!(verdict, BytesVerdict::Same, "{path} must be identical");
        }
        assert_eq!(bytes.len(), PAYLOAD_BYTES);
    }
    // The hinted scoped pass and the full scan agree on every changed path.
    for path in &scoped_found {
        assert!(expected.contains(path), "scoped hit {path} not in truth");
    }
    assert_eq!(scoped_found.len(), 2);
}

#[cfg(feature = "directory")]
#[test]
fn partial_event_gap_cannot_claim_complete() {
    // TenPercent density over 20 files selects exactly 2 changed indices;
    // hinting only one of them is a partial event stream. The scoped pass may
    // see just the hinted path, but it must record an incomplete scope and the
    // independent full scan must still find BOTH real changes on disk.
    let fixture = CorpusFixture::new("partial-gap", ChangeDensity::TenPercent);
    let changed = fixture.changed_paths();
    assert_eq!(
        changed.len(),
        2,
        "density selects exactly two changed files"
    );

    let hints = vec![changed[0].clone()];
    let (scoped_found, scope) =
        execute_scoped_compare(&fixture.left, &fixture.right, &hints, false);
    assert_eq!(scoped_found, hints, "scoped pass only sees the hinted path");
    assert_eq!(scope.dirty_paths, hints);
    assert!(
        !scope.claims_full_tree_clean,
        "partial hints never claim clean"
    );
    match scope.partial_reason {
        Some(PartialScopeReason::IncompleteHintEvents {
            hinted,
            unverified_paths,
        }) => {
            assert_eq!(hinted, 1);
            assert_eq!(unverified_paths, FILE_COUNT - 1);
        }
        other => panic!("partial event stream must record a partial reason: {other:?}"),
    }
    let missed = changed[1].clone();
    assert!(
        scope.unverified_paths.contains(&missed),
        "the unhinted change {missed} must sit in unverified, never claimed clean"
    );
    assert_eq!(scope.metrics.impacted_paths, 1);
    assert!(scope.metrics.first_diff_seen);

    // Independent full scan over the real files must surface BOTH changes.
    let report = run_full_compare(&fixture, &exact_template());
    assert_eq!(report.state, DirectoryState::Complete);
    let found = different_paths(&report);
    assert_eq!(found.len(), 2, "full scan must surface both real changes");
    for path in &changed {
        assert!(
            found.iter().any(|f| f == path),
            "full scan must report {path} as different"
        );
    }

    // A zero time budget skips content hashing, so the report can never claim
    // the content-digest proof and must not be marked read-only-complete.
    let mut zero_template = exact_template();
    zero_template.limits.time_ms = 0;
    let zero_report = run_full_compare(&fixture, &zero_template);
    assert!(
        !zero_report.read_only,
        "zero time budget must not claim the content proof"
    );
    assert!(
        zero_report
            .left_before
            .entries
            .iter()
            .any(|entry| entry.content_hash_skipped),
        "zero budget must skip snapshot content hashing"
    );
    // No pair may carry a completed byte verdict under a zero budget.
    for entry in &zero_report.entries {
        if let PairOutcome::Compared { result, .. } = &entry.outcome {
            assert_ne!(
                result.state,
                RunState::Completed,
                "zero budget must not produce a completed verdict for `{}`",
                entry.rel
            );
        }
    }
}

#[cfg(not(feature = "directory"))]
#[test]
fn minimal_recomputation_matches_full_truth() {
    assert!(
        !diff_local::directory_feature_enabled(),
        "directory feature must be absent in this build"
    );
}

#[cfg(not(feature = "directory"))]
#[test]
fn partial_event_gap_cannot_claim_complete() {
    assert!(
        !diff_local::directory_feature_enabled(),
        "directory feature must be absent in this build"
    );
}
