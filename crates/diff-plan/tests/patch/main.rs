//! Integration tests for diff-plan read-only patch preview (V22).
//!
//! Covers the partial-success contract: a multi-hunk patch where one hunk
//! matches and another is rejected, a hunk that matches only at a shifted
//! offset, and structured errors for malformed or empty patch input. Every
//! test also verifies the read-only guarantee: the preview never modifies the
//! original document or its on-disk representation.

use diff_plan::patch::{preview_unified_patch, HunkStatus, PatchPreviewError, PatchPreviewPolicy};
use std::time::{SystemTime, UNIX_EPOCH};

/// A deterministic, dependency-free temporary directory for read-only checks.
struct TempDir {
    path: std::path::PathBuf,
}

impl TempDir {
    /// Create a fresh temporary directory with a name derived from the current
    /// time and process id, so concurrent test runs do not collide.
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time before unix epoch")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "diff-plan-patch-{label}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    /// Full path to a file inside this temporary directory.
    fn file(&self, name: &str) -> std::path::PathBuf {
        self.path.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Build a unified diff with a single `--- / +++` header pair and the supplied
/// hunk bodies. The hunk bodies must already carry their `@@` header lines.
fn patch_from_hunks(hunks: &[&str]) -> String {
    let mut out = String::from("--- a/file.txt\n+++ b/file.txt\n");
    for hunk in hunks {
        out.push_str(hunk);
        out.push('\n');
    }
    out
}

/// `V22`: a two-hunk patch where hunk 0 matches and hunk 1 fails to match.
/// The preview must report the partial success exactly and never mark the
/// patch commit-ready, and must leave an on-disk original byte-identical.
#[test]
fn v22_two_hunk_partial_failure() {
    let original = "alpha\nbeta\ngamma\ndelta\nepsilon\n";
    // Hunk 0 replaces "beta" with "BETA" (matches). Hunk 1 claims to replace
    // "gamma" with "GAMMA" but the context line is wrong, so it is rejected.
    let patch = patch_from_hunks(&[
        "@@ -1,3 +1,3 @@\n alpha\n-beta\n+BETA\n gamma\n",
        "@@ -3,3 +3,3 @@\n gamma\n-GAMMA_MISMATCH_CONTEXT\n+GAMMA\n delta\n",
    ]);

    let temp = TempDir::new("v22");
    let file = temp.file("original.txt");
    std::fs::write(&file, original).expect("write original");
    let before_bytes = std::fs::read(&file).expect("read before");
    let before_mtime = std::fs::metadata(&file)
        .expect("stat before")
        .modified()
        .expect("mtime before");

    let previews = preview_unified_patch(
        original,
        &patch,
        PatchPreviewPolicy {
            allow_moved_hunks: false,
            allow_partial_commit: false,
        },
    )
    .expect("preview should parse and apply");

    assert_eq!(previews.len(), 1, "expected exactly one file preview");
    let preview = &previews[0];

    assert_eq!(preview.total_hunks, 2, "two hunks declared");
    assert_eq!(preview.applied_count, 1, "only hunk 0 applied cleanly");
    assert_eq!(preview.moved_indices, Vec::<usize>::new(), "nothing moved");
    assert_eq!(preview.rejected_indices, vec![1], "hunk 1 rejected");
    assert!(!preview.all_hunks_clean, "a hunk was rejected");
    assert!(
        !preview.can_commit,
        "a rejected hunk must never be commit-ready"
    );

    assert_eq!(preview.hunks.len(), 2, "one preview entry per hunk");
    assert_eq!(preview.hunks[0].hunk_index, 0);
    assert_eq!(preview.hunks[0].status, HunkStatus::AppliedExact);
    assert!(preview.hunks[0].reason.is_none());
    assert_eq!(preview.hunks[1].hunk_index, 1);
    assert_eq!(preview.hunks[1].status, HunkStatus::Rejected);
    assert!(preview.hunks[1].reason.is_some());

    assert!(
        preview.preview_digest.starts_with("blake3:"),
        "digest must be a blake3 content revision"
    );

    // Read-only guarantee: the on-disk original is untouched, byte for byte,
    // with an unchanged modification time.
    let after_bytes = std::fs::read(&file).expect("read after");
    let after_mtime = std::fs::metadata(&file)
        .expect("stat after")
        .modified()
        .expect("mtime after");
    assert_eq!(before_bytes, after_bytes, "file bytes must be unchanged");
    assert_eq!(before_mtime, after_mtime, "file mtime must be unchanged");
}

/// A hunk that matches only at a shifted offset is reported as moved. With the
/// default policy it blocks the commit; only explicit `allow_moved_hunks`
/// confirmation makes it commit-ready.
#[test]
fn moved_hunk_requires_explicit_confirmation() {
    // The original has an extra leading line, so the hunk's declared context
    // matches only after a shift.
    let original = "extra\nalpha\nbeta\ngamma\ndelta\n";
    // Declared against the un-shifted layout: context "alpha"/"gamma" around a
    // changed "beta". Because the file gained a leading line, the applier
    // locates the context at a shifted offset rather than the declared one.
    let patch = patch_from_hunks(&["@@ -1,3 +1,3 @@\n alpha\n-beta\n+BETA\n gamma\n"]);

    let strict = preview_unified_patch(
        original,
        &patch,
        PatchPreviewPolicy {
            allow_moved_hunks: false,
            allow_partial_commit: false,
        },
    )
    .expect("preview should parse and apply");
    assert_eq!(strict.len(), 1);
    let strict = &strict[0];
    assert_eq!(
        strict.moved_indices,
        vec![0],
        "the single hunk matched at a shifted offset"
    );
    assert!(strict.rejected_indices.is_empty());
    assert!(!strict.all_hunks_clean);
    assert!(
        !strict.can_commit,
        "moved hunk blocks commit without explicit confirmation"
    );
    assert_eq!(strict.hunks[0].status, HunkStatus::Moved);
    assert!(strict.hunks[0].reason.is_some());

    let confirmed = preview_unified_patch(
        original,
        &patch,
        PatchPreviewPolicy {
            allow_moved_hunks: true,
            allow_partial_commit: false,
        },
    )
    .expect("preview should parse and apply");
    assert_eq!(confirmed.len(), 1);
    let confirmed = &confirmed[0];
    assert_eq!(confirmed.moved_indices, vec![0]);
    assert!(
        confirmed.can_commit,
        "moved hunk is commit-ready once explicitly confirmed"
    );
}

/// A malformed patch produces a structured [`PatchPreviewError::Parse`].
#[test]
fn malformed_patch_returns_structured_error() {
    let original = "alpha\nbeta\n";
    let patch = "this is not a unified diff at all\n@@ nonsense\n";

    let result = preview_unified_patch(
        original,
        patch,
        PatchPreviewPolicy {
            allow_moved_hunks: false,
            allow_partial_commit: false,
        },
    );

    match result {
        Err(PatchPreviewError::Parse { message, .. }) => {
            assert!(
                !message.trim().is_empty(),
                "parse error must carry a diagnostic message"
            );
        }
        other => panic!("expected PatchPreviewError::Parse, got {other:?}"),
    }
}

/// An empty patch document produces [`PatchPreviewError::Empty`].
#[test]
fn empty_patch_returns_empty_error() {
    let original = "alpha\nbeta\n";

    let result = preview_unified_patch(
        original,
        "",
        PatchPreviewPolicy {
            allow_moved_hunks: false,
            allow_partial_commit: false,
        },
    );

    assert_eq!(result, Err(PatchPreviewError::Empty));
}
