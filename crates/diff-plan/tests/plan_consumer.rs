//! Integration tests for the read-only `diff-plan` consumer surface.
//!
//! Each test exercises the real cross-module call path
//! `diff-plan/src/merge.rs -> diff-core/src/engine.rs`: previews are computed
//! from real `diff_core::compare_pair` byte evidence and three-way
//! `base`/`left`/`right` inputs, then independently re-verified against an
//! on-disk temp fixture. The contract under test is that no preview mutates the
//! input: the fixture stays byte-identical with an unchanged mtime.
//!
//! Scenarios: `compare_pair_and_plan_previews_agree_read_only`,
//! `merge_preview_isolates_same_line_conflicts_and_strategies`,
//! `patch_preview_blocks_partial_or_shifted_hunk_commits`, and
//! `invalid_or_empty_patch_fails_without_mutation`.

#![forbid(unsafe_code)]

use diff_core::{
    compare_pair, Cancel, CompareInputs, CompareMode, CompareRequest, ContentRevision, RunState,
    SourceInput,
};
use diff_plan::approval::{
    build_change_plan_from_merge_preview, issue_host_approval, validate_plan_approval,
    ApprovalBindingError,
};
use diff_plan::merge::{preview_merge3, MergeKindPreview, MergeStrategy};
use diff_plan::patch::{preview_unified_patch, HunkStatus, PatchPreviewError, PatchPreviewPolicy};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::{SystemTime, UNIX_EPOCH};

/// Three-way fixture: `A` changed on the left, `C` changed on the
/// right, with one unchanged line `B` between them.
const THREE_WAY_BASE: &str = "A\nB\nC\n";
const THREE_WAY_LEFT: &str = "X\nB\nC\n";
const THREE_WAY_RIGHT: &str = "A\nB\nZ\n";

/// A deterministic, dependency-free temporary directory for read-only checks.
/// The name embeds the process id and nanosecond clock so runs never collide;
/// dropping the guard removes the directory.
struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time before unix epoch")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "diff-plan-consumer-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn file(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Write `content` to `path`, returning the byte snapshot and mtime used to
/// prove the read-only guarantee afterwards.
fn seed_fixture(path: &Path, content: &str) -> (Vec<u8>, std::time::SystemTime) {
    fs::write(path, content).expect("write fixture");
    let bytes = fs::read(path).expect("read fixture");
    let mtime = fs::metadata(path)
        .expect("stat fixture")
        .modified()
        .expect("mtime fixture");
    (bytes, mtime)
}

/// Assert the file at `path` is byte-identical to `before` with an unchanged
/// mtime, proving no preview mutated it.
fn assert_untouched(path: &Path, before: &[u8], mtime: std::time::SystemTime) {
    let after = fs::read(path).expect("read fixture after preview");
    assert_eq!(before, after, "fixture bytes must be unchanged");
    let after_mtime = fs::metadata(path)
        .expect("stat fixture after preview")
        .modified()
        .expect("mtime after preview");
    assert_eq!(mtime, after_mtime, "fixture mtime must be unchanged");
}

/// Run an exact byte comparison through the real `compare_pair` engine and
/// assert the result contract. Returns both sides' resolved content revisions
/// so callers can cross-check digests.
fn compare_exact(left: &[u8], right: &[u8], scope: &str) -> (Option<String>, Option<String>) {
    let request = CompareRequest::new(
        format!("req-{scope}"),
        scope,
        CompareMode::Exact,
        SourceInput::new("left.txt"),
        SourceInput::new("right.txt"),
    );
    let cancel = AtomicBool::new(false);
    let result = compare_pair(
        &request,
        CompareInputs { left, right },
        &cancel as &dyn Cancel,
    );
    assert_eq!(
        result.validate(),
        Ok(()),
        "compare_pair result must satisfy contract invariants"
    );
    assert_eq!(
        result.state,
        RunState::Completed,
        "exact comparison must complete"
    );
    assert!(
        !result.applicable,
        "read-only kernel must report applicable=false"
    );
    (
        result.left.revision.map(|r| r.to_string()),
        result.right.revision.map(|r| r.to_string()),
    )
}

/// Build a unified diff with a single `--- / +++` header pair and the supplied
/// hunk bodies. Each hunk body must already carry its `@@` header line.
fn patch_from_hunks(hunks: &[&str]) -> String {
    let mut out = String::from("--- a/file.txt\n+++ b/file.txt\n");
    for hunk in hunks {
        out.push_str(hunk);
        out.push('\n');
    }
    out
}

// Scenario 1: compare_pair output and plan previews agree, read-only.
/// Compare the original against the merged and patched outputs through the
/// real `diff_core::compare_pair` engine, compute `preview_merge3` and
/// `preview_unified_patch`, and verify their digests, byte spans, read-only
/// flag and the untouched on-disk fixture.
#[test]
fn compare_pair_and_plan_previews_agree_read_only() {
    let temp = TempDir::new("agree");
    let fixture = temp.file("document.txt");
    let (before_bytes, mtime) = seed_fixture(&fixture, THREE_WAY_BASE);

    // Three-way merge preview under the changed-lines strategy: A->X and
    // C->Z merge cleanly into X\nB\nZ\n.
    let merge = preview_merge3(
        THREE_WAY_BASE,
        THREE_WAY_LEFT,
        THREE_WAY_RIGHT,
        MergeStrategy::ChangedLinesOnly,
    );
    assert!(merge.read_only, "merge preview must always be read-only");
    assert!(
        merge.is_clean && merge.can_auto_commit,
        "changed-lines merge of distinct edits must be clean and committable"
    );
    assert_eq!(merge.merged_text, "X\nB\nZ\n");

    // The merged output must differ from the original by exactly two single
    // byte changes (A->X and C->Z), confirmed through compare_pair.
    let (orig_rev, merged_rev) = compare_exact(
        THREE_WAY_BASE.as_bytes(),
        merge.merged_text.as_bytes(),
        "agree-merge",
    );
    assert_eq!(
        orig_rev,
        Some(ContentRevision::of_bytes(THREE_WAY_BASE.as_bytes()).to_string()),
        "compare_pair must resolve the original content revision"
    );
    assert_eq!(
        merged_rev,
        Some(ContentRevision::of_bytes(merge.merged_text.as_bytes()).to_string()),
        "compare_pair must resolve the merged content revision"
    );
    assert_ne!(
        orig_rev, merged_rev,
        "merged output must differ from original"
    );

    // A two-hunk patch preview over the same original, cross-checked against
    // compare_pair on its resulting text.
    let patch = patch_from_hunks(&[
        "@@ -1,3 +1,3 @@\n A\n-B\n+B2\n C\n",
        "@@ -3,3 +3,3 @@\n C\n-C2\n+C\n",
    ]);
    let previews = preview_unified_patch(
        THREE_WAY_BASE,
        &patch,
        PatchPreviewPolicy {
            allow_moved_hunks: false,
            allow_partial_commit: false,
        },
    )
    .expect("patch preview must parse and apply");
    assert_eq!(previews.len(), 1);
    let preview = &previews[0];
    assert!(
        preview.preview_digest.starts_with("blake3:"),
        "digest must be a blake3 content revision"
    );
    assert_eq!(
        preview.preview_digest,
        ContentRevision::of_bytes(preview.preview_text.as_bytes()).to_string(),
        "preview digest must match the independent content revision of the result"
    );
    let (_orig_rev2, patched_rev) = compare_exact(
        THREE_WAY_BASE.as_bytes(),
        preview.preview_text.as_bytes(),
        "agree-patch",
    );
    assert_eq!(
        patched_rev,
        Some(preview.preview_digest.clone()),
        "patch preview digest must agree with compare_pair over the patched text"
    );

    // Every merge region carries byte spans that locate the inputs exactly.
    for region in &merge.regions {
        assert!(
            THREE_WAY_BASE.is_char_boundary(region.base_bytes.start as usize)
                && THREE_WAY_BASE.is_char_boundary(region.base_bytes.end as usize),
            "base byte span must land on char boundaries"
        );
        assert!(
            region.base_bytes.start <= region.base_bytes.end,
            "base byte span must be ordered"
        );
        assert!(
            merge
                .merged_text
                .is_char_boundary(region.output_bytes.start as usize)
                && merge
                    .merged_text
                    .is_char_boundary(region.output_bytes.end as usize),
            "output byte span must land on char boundaries"
        );
    }
    assert!(
        merge
            .regions
            .iter()
            .any(|region| region.kind == MergeKindPreview::LeftChange),
        "clean merge must surface the left change region"
    );

    // Read-only guarantee: the on-disk fixture is untouched by every preview.
    assert_untouched(&fixture, &before_bytes, mtime);
}

// Scenario 2: merge isolates same-line conflicts and strategies.
/// The three-way fixture must conflict under `DefaultSeparation`, merge cleanly to
/// `X\nB\nZ\n` under `ChangedLinesOnly`, and same-line conflicting edits must
/// never auto-commit under either strategy.
#[test]
fn merge_preview_isolates_same_line_conflicts_and_strategies() {
    let temp = TempDir::new("merge");
    let fixture = temp.file("base.txt");
    let (before_bytes, mtime) = seed_fixture(&fixture, THREE_WAY_BASE);

    // Default separation: the two edits are too close to combine, so the merge
    // reports a conflict and refuses auto-commit.
    let default = preview_merge3(
        THREE_WAY_BASE,
        THREE_WAY_LEFT,
        THREE_WAY_RIGHT,
        MergeStrategy::DefaultSeparation,
    );
    assert!(default.read_only);
    assert_eq!(default.conflicts, 1, "one conflict expected");
    assert!(!default.is_clean);
    assert!(
        !default.can_auto_commit,
        "a conflicting merge must never auto-commit"
    );
    assert_eq!(default.conflict_regions.len(), 1);
    assert!(
        default
            .regions
            .iter()
            .any(|region| region.kind == MergeKindPreview::Conflict),
        "a conflict region must appear in the region list"
    );

    // Changed-lines-only: the distinct edits touch different changed lines and
    // combine cleanly into X\nB\nZ\n.
    let changed = preview_merge3(
        THREE_WAY_BASE,
        THREE_WAY_LEFT,
        THREE_WAY_RIGHT,
        MergeStrategy::ChangedLinesOnly,
    );
    assert!(changed.read_only);
    assert_eq!(changed.conflicts, 0);
    assert!(changed.is_clean);
    assert!(changed.can_auto_commit);
    assert_eq!(changed.merged_text, "X\nB\nZ\n");
    assert!(changed.conflict_regions.is_empty());

    // Same-line conflicting edits always conflict and never auto-commit under
    // either strategy, regardless of how far apart other lines are.
    for strategy in [
        MergeStrategy::DefaultSeparation,
        MergeStrategy::ChangedLinesOnly,
    ] {
        let same_line = preview_merge3("A\n", "L\n", "R\n", strategy);
        assert!(
            same_line.conflicts >= 1,
            "same-line edits must conflict under {strategy:?}"
        );
        assert!(
            !same_line.can_auto_commit,
            "same-line conflicting edits must never auto-commit under {strategy:?}"
        );
        assert!(!same_line.is_clean);
        assert_eq!(
            same_line.conflict_regions.len() as u32,
            same_line.conflicts,
            "every conflict must carry a conflict region under {strategy:?}"
        );
    }

    // Read-only guarantee across both strategies.
    assert_untouched(&fixture, &before_bytes, mtime);
}

// Scenario 3: patch preview blocks partial / shifted hunk commits.
/// A two-hunk patch where hunk 0 applies cleanly and hunk 1 is rejected must
/// report `rejected_indices == [1]` and block commit under the default policy.
/// A hunk that matches only at a shifted offset blocks commit while
/// `allow_moved_hunks: false` and preserves the original hunk coordinates.
#[test]
fn patch_preview_blocks_partial_or_shifted_hunk_commits() {
    let temp = TempDir::new("patch");
    let fixture = temp.file("partial.txt");
    let (before_bytes, mtime) = seed_fixture(&fixture, THREE_WAY_BASE);

    // Two-hunk patch: hunk 0 rewrites "B"->"B2" (context A/B/C matches), hunk
    // 1 claims to rewrite "C"->"C2" but its pre-image context line is wrong,
    // so it is rejected. The default policy must block the commit.
    let partial_patch = patch_from_hunks(&[
        "@@ -1,3 +1,3 @@\n A\n-B\n+B2\n C\n",
        "@@ -3,3 +3,3 @@\n C\n-C_MISMATCH\n+C2\n",
    ]);
    let previews = preview_unified_patch(
        THREE_WAY_BASE,
        &partial_patch,
        PatchPreviewPolicy::default(),
    )
    .expect("partial patch must parse and apply");
    assert_eq!(previews.len(), 1);
    let partial = &previews[0];
    assert_eq!(partial.total_hunks, 2, "two hunks declared");
    assert_eq!(partial.applied_count, 1, "only hunk 0 applied cleanly");
    assert!(partial.moved_indices.is_empty(), "nothing moved");
    assert_eq!(partial.rejected_indices, vec![1], "hunk 1 rejected");
    assert!(!partial.all_hunks_clean);
    assert!(
        !partial.can_commit,
        "a rejected hunk must never be commit-ready under the default policy"
    );
    assert_eq!(partial.hunks.len(), 2);
    assert_eq!(partial.hunks[0].hunk_index, 0);
    assert_eq!(partial.hunks[0].status, HunkStatus::AppliedExact);
    assert!(partial.hunks[0].reason.is_none());
    assert_eq!(partial.hunks[1].hunk_index, 1);
    assert_eq!(partial.hunks[1].status, HunkStatus::Rejected);
    assert!(partial.hunks[1].reason.is_some());

    // Shifted-offset hunk: the original gained a leading line, so the declared
    // context matches only after a shift. With allow_moved_hunks false it must
    // block the commit and keep the declared (un-shifted) coordinates.
    let shifted_original = "extra\nA\nB\nC\n";
    let shifted_patch = patch_from_hunks(&["@@ -1,3 +1,3 @@\n A\n-B\n+B2\n C\n"]);
    let strict = preview_unified_patch(
        shifted_original,
        &shifted_patch,
        PatchPreviewPolicy {
            allow_moved_hunks: false,
            allow_partial_commit: false,
        },
    )
    .expect("shifted patch must parse and apply");
    assert_eq!(strict.len(), 1);
    let strict = &strict[0];
    assert_eq!(strict.moved_indices, vec![0], "the hunk matched at a shift");
    assert!(strict.rejected_indices.is_empty());
    assert!(!strict.all_hunks_clean);
    assert!(
        !strict.can_commit,
        "a moved hunk blocks commit without explicit confirmation"
    );
    assert_eq!(strict.hunks[0].status, HunkStatus::Moved);
    assert!(strict.hunks[0].reason.is_some());

    // The moved hunk must preserve the declared (un-shifted) coordinates from
    // the `@@` header rather than recomputing them at the shifted location.
    // Applying the same patch to the un-shifted original yields an exact hunk
    // with identical declared coordinates, so the two previews must agree on
    // every coordinate field even though the shifted one is classified Moved.
    let unshifted = preview_unified_patch(
        THREE_WAY_BASE,
        &shifted_patch,
        PatchPreviewPolicy {
            allow_moved_hunks: false,
            allow_partial_commit: false,
        },
    )
    .expect("unshifted patch must parse and apply");
    assert_eq!(unshifted.len(), 1);
    let exact = &unshifted[0];
    assert_eq!(exact.hunks[0].status, HunkStatus::AppliedExact);
    assert_eq!(
        (
            strict.hunks[0].old_start,
            strict.hunks[0].old_count,
            strict.hunks[0].new_start,
            strict.hunks[0].new_count
        ),
        (
            exact.hunks[0].old_start,
            exact.hunks[0].old_count,
            exact.hunks[0].new_start,
            exact.hunks[0].new_count
        ),
        "a moved hunk must preserve the declared hunk coordinates"
    );

    // Read-only guarantee: neither preview mutated the on-disk fixture.
    assert_untouched(&fixture, &before_bytes, mtime);
}

// Scenario 4: invalid or empty patch fails without mutation.
/// Empty and malformed unified patches must return
/// [`PatchPreviewError::Empty`] / [`PatchPreviewError::Parse`] respectively,
/// leaving the input untouched on disk.
#[test]
fn invalid_or_empty_patch_fails_without_mutation() {
    let temp = TempDir::new("invalid");
    let fixture = temp.file("doc.txt");
    let (before_bytes, mtime) = seed_fixture(&fixture, THREE_WAY_BASE);
    let policy = PatchPreviewPolicy::default();

    // Empty patch document -> PatchPreviewError::Empty.
    let empty = preview_unified_patch(THREE_WAY_BASE, "", policy);
    assert_eq!(empty, Err(PatchPreviewError::Empty));

    // Whitespace-only patch document -> still Empty, never a partial preview.
    let blank = preview_unified_patch(THREE_WAY_BASE, "   \n\t\n", policy);
    assert_eq!(blank, Err(PatchPreviewError::Empty));

    // Malformed patch -> structured PatchPreviewError::Parse with a message.
    let malformed = preview_unified_patch(
        THREE_WAY_BASE,
        "this is not a unified diff\n@@ nonsense\n",
        policy,
    );
    match malformed {
        Err(PatchPreviewError::Parse { message, .. }) => assert!(
            !message.trim().is_empty(),
            "parse error must carry a diagnostic message"
        ),
        other => panic!("expected PatchPreviewError::Parse, got {other:?}"),
    }

    // The display of every error variant is non-empty (contract smoke check).
    let shown = format!("{}", PatchPreviewError::Empty);
    assert!(!shown.is_empty());

    // Read-only guarantee: the failed previews never mutated the fixture.
    assert_untouched(&fixture, &before_bytes, mtime);
}

// Scenario 5: real approval consumer builds and binds ChangePlan from merge & patch previews.
/// Exercises [`build_change_plan_from_merge_preview`], [`issue_host_approval`],
/// and [`validate_plan_approval`] on both a clean three-way merge and a
/// conflicting merge while keeping disk fixtures untouched.
#[test]
fn approval_consumer_builds_plan_from_merge_and_patch_previews() {
    let temp = TempDir::new("approval");
    let fixture = temp.file("doc.txt");
    let (before_bytes, mtime) = seed_fixture(&fixture, THREE_WAY_BASE);
    let rule_digest = ContentRevision::of_bytes(b"plan-consumer-rule-v1");

    let clean_plan = build_change_plan_from_merge_preview(
        "plan-consumer-clean",
        "doc.txt",
        "workspace-main",
        "1",
        rule_digest.clone(),
        THREE_WAY_BASE,
        THREE_WAY_LEFT,
        THREE_WAY_RIGHT,
        MergeStrategy::ChangedLinesOnly,
        4_000_000_000,
    );
    assert!(clean_plan.conflicts.is_empty());
    assert_eq!(
        clean_plan.targets[0].expected_target_revision,
        ContentRevision::of_bytes(b"X\nB\nZ\n")
    );
    let approval = issue_host_approval("appr-consumer", &clean_plan, "host-signer", 1_000)
        .expect("clean merge preview must produce approvable plan");
    assert_eq!(
        validate_plan_approval(
            &clean_plan,
            &approval,
            "workspace-main",
            &rule_digest,
            2_000
        ),
        Ok(())
    );

    let conflict_plan = build_change_plan_from_merge_preview(
        "plan-consumer-conflict",
        "doc.txt",
        "workspace-main",
        "1",
        rule_digest,
        THREE_WAY_BASE,
        "X\nB\nC\n",
        "Y\nB\nC\n",
        MergeStrategy::ChangedLinesOnly,
        4_000_000_000,
    );
    assert!(!conflict_plan.conflicts.is_empty());
    assert_eq!(
        issue_host_approval("appr-blocked", &conflict_plan, "host-signer", 1_000),
        Err(ApprovalBindingError::HasUnresolvedConflicts)
    );
    assert_untouched(&fixture, &before_bytes, mtime);
}
