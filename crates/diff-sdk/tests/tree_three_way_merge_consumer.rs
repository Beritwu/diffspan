//! Consumer coverage for the `tree_three_way_merge` lane (private write lane).
//!
//! Two scenarios, both written strictly from the consumer side (only the
//! public `tree_three_way_merge` surface is used; no crate-internal items):
//!
//! 1. [`conflict_graph_covers_all_conflict_classes_and_preserves_unique_files`]:
//!    one fixture tree pair exercises all five conflict classes at once;
//!    every class is detected with exact dual-side paths, unique files are
//!    preserved (never folded by filename), metadata-only differences are
//!    recorded, and the plan honors an explicit `KeepBoth` resolution without
//!    silently resolving any other conflict.
//! 2. [`isolated_merge_supports_interrupt_resume_external_preservation_and_undo`]:
//!    an interrupted run commits at most the budgeted items; a later run
//!    resumes per item (each item commits at most once); an externally
//!    modified target is preserved and reported instead of overwritten; and
//!    `undo_merge_plan` restores every committed item exactly.
//!
//! These tests exercise the module in isolation only. Integration with the
//! SDK compare surface, the CLI and the `directory` feature remains caller
//! wiring and is reported as such in the handoff, not claimed here.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use diff_sdk::tree_three_way_merge::*;
use diff_sdk::ContentRevision;

/// Build a file node from raw bytes and optional metadata.
fn file(bytes: &[u8], metadata: Vec<(&str, &str)>) -> TreeNode {
    TreeNode::file(
        ContentRevision::of_bytes(bytes),
        metadata
            .into_iter()
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect::<BTreeMap<_, _>>(),
    )
}

/// Build an empty tree snapshot.
fn tree() -> TreeSnapshot {
    TreeSnapshot::new()
}

/// Temp directory under `std::env::temp_dir()`, removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let unique = format!(
            "diff-sdk-ttm-{}-{}-{}",
            label,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let path = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Write `files` (relative path -> bytes) under `root`.
fn seed(root: &Path, files: &[(&str, &[u8])]) {
    for (path, bytes) in files {
        let full = root.join(path);
        std::fs::create_dir_all(full.parent().unwrap()).unwrap();
        std::fs::write(full, bytes).unwrap();
    }
}

/// Read a file under `root`, asserting it exists.
fn read(root: &Path, path: &str) -> Vec<u8> {
    std::fs::read(root.join(path)).unwrap_or_else(|error| panic!("read {path}: {error}"))
}

#[test]
fn conflict_graph_covers_all_conflict_classes_and_preserves_unique_files() {
    let mut base = tree();
    let mut left = tree();
    let mut right = tree();

    // 1. SameRegionRewrite: both sides rewrite `shared.txt` differently.
    base.insert("shared.txt".to_string(), file(b"base\n", vec![]));
    left.insert("shared.txt".to_string(), file(b"left\n", vec![]));
    right.insert("shared.txt".to_string(), file(b"right\n", vec![]));

    // 2. DeleteVsModify: right deletes `gone.txt`, left modifies it.
    base.insert("gone.txt".to_string(), file(b"gone\n", vec![]));
    left.insert("gone.txt".to_string(), file(b"gone-modified\n", vec![]));

    // 3. RenameVsEdit: left renames `moved.txt` to `moved-left.txt`,
    //    right edits `moved.txt` in place.
    base.insert("moved.txt".to_string(), file(b"moved\n", vec![]));
    left.insert("moved-left.txt".to_string(), file(b"moved\n", vec![]));
    right.insert("moved.txt".to_string(), file(b"moved-edited\n", vec![]));

    // 4. TypeCollision: left turns `spot` into a file, right keeps it a
    //    directory.
    left.insert("spot".to_string(), file(b"file\n", vec![]));
    right.insert("spot".to_string(), TreeNode::directory());

    // 5. IdenticalContentDifferentPath: left moves `twin.txt` to
    //    `twin-left.txt`; right moves it to `twin-right.txt` (same content).
    base.insert("twin.txt".to_string(), file(b"twin\n", vec![]));
    left.insert("twin-left.txt".to_string(), file(b"twin\n", vec![]));
    right.insert("twin-right.txt".to_string(), file(b"twin\n", vec![]));

    // Unique files: added by exactly one side; never folded by filename.
    // `same-name.txt` exists on both sides with *different* content, which
    // must stay an add-vs-add SameRegionRewrite, not a filename fold with the
    // unique `extra.txt`.
    left.insert("extra.txt".to_string(), file(b"left-only\n", vec![]));
    left.insert("same-name.txt".to_string(), file(b"left-name\n", vec![]));
    right.insert("same-name.txt".to_string(), file(b"right-name\n", vec![]));

    // Metadata-only difference: equal content, differing metadata.
    base.insert("meta.txt".to_string(), file(b"meta\n", vec![]));
    left.insert(
        "meta.txt".to_string(),
        file(b"meta\n", vec![("mode", "0644"), ("owner", "alice")]),
    );
    right.insert(
        "meta.txt".to_string(),
        file(b"meta\n", vec![("mode", "0644"), ("owner", "bob")]),
    );

    let graph = compute_three_way_conflict_graph(&base, &left, &right);

    let find = |class| {
        graph
            .conflicts
            .iter()
            .find(|conflict| conflict.class == class)
    };
    // `shared.txt` and `same-name.txt` are both SameRegionRewrite conflicts.
    let rewrite = find(ConflictClass::SameRegionRewrite).expect("SameRegionRewrite");
    let rewrite_paths: Vec<&str> = graph
        .conflicts
        .iter()
        .filter(|conflict| conflict.class == ConflictClass::SameRegionRewrite)
        .map(|conflict| conflict.path.as_str())
        .collect();
    assert!(rewrite_paths.contains(&"shared.txt"));
    assert!(rewrite_paths.contains(&"same-name.txt"));
    assert_eq!(rewrite.class, ConflictClass::SameRegionRewrite);

    let delete = find(ConflictClass::DeleteVsModify).expect("DeleteVsModify");
    assert_eq!(delete.path, "gone.txt");
    assert_eq!(delete.left_path.as_deref(), Some("gone.txt"));
    assert_eq!(delete.right_path, None);

    let rename = find(ConflictClass::RenameVsEdit).expect("RenameVsEdit");
    assert_eq!(rename.path, "moved.txt");
    assert_eq!(rename.left_path.as_deref(), Some("moved-left.txt"));
    assert_eq!(rename.right_path.as_deref(), Some("moved.txt"));

    let collision = find(ConflictClass::TypeCollision).expect("TypeCollision");
    assert_eq!(collision.path, "spot");

    let identical =
        find(ConflictClass::IdenticalContentDifferentPath).expect("IdenticalContentDifferentPath");
    assert_eq!(identical.path, "twin.txt");
    assert_eq!(identical.left_path.as_deref(), Some("twin-left.txt"));
    assert_eq!(identical.right_path.as_deref(), Some("twin-right.txt"));

    // Unique files are preserved as paths, never folded by filename.
    assert!(graph.unique_preserved.contains(&"extra.txt".to_string()));
    assert!(graph.unique_preserved.contains(&"meta.txt".to_string()));
    // `same-name.txt` diverges on both sides: it is a conflict, not unique.
    assert!(!graph
        .unique_preserved
        .contains(&"same-name.txt".to_string()));
    // `spot` is a conflict (type collision), not preserved as unique.
    assert!(!graph.unique_preserved.contains(&"spot".to_string()));

    // Metadata-only difference is recorded, with the differing field only.
    let meta = graph
        .metadata_differences
        .iter()
        .find(|difference| difference.path == "meta.txt")
        .expect("metadata difference");
    assert_eq!(meta.fields, vec!["owner".to_string()]);

    // An explicit KeepBoth on shared.txt produces both sides; every other
    // conflict is unresolved, so the plan contains no step that silently
    // resolves it.
    let mut resolutions = BTreeMap::new();
    resolutions.insert("shared.txt".to_string(), Resolution::KeepBoth);
    let plan = build_merge_plan(&base, &left, &right, &graph, &resolutions);
    let shared_right = plan
        .steps
        .iter()
        .find(|step| step.target == "shared.right.txt");
    assert!(
        shared_right.is_some(),
        "KeepBoth must keep the right variant"
    );
    match &shared_right.expect("keep-both step").action {
        MergeAction::Write { side, source } => {
            assert_eq!(*side, Side::Right);
            assert_eq!(source, "shared.txt");
        }
        other => panic!("unexpected action {other:?}"),
    }
    // The KeepBoth resolution also writes the left variant at the original
    // path; that single explicit step is expected. Every other conflict is
    // unresolved, so no step may silently resolve it.
    let keep_both_left = plan.steps.iter().find(|step| step.target == "shared.txt");
    assert!(
        keep_both_left.is_some(),
        "KeepBoth keeps the left variant in place"
    );
    for conflict in &graph.conflicts {
        if conflict.path == "shared.txt" {
            continue;
        }
        assert!(
            !plan.steps.iter().any(|step| step.target == conflict.path
                || step.target == format!("{}.right", conflict.path)),
            "unresolved conflict {} must not gain a plan step",
            conflict.path
        );
    }

    // The schema version string is exposed for evidence bundles.
    assert_eq!(TREE_MERGE_SCHEMA_VERSION, "diff-sdk/tree-three-way-merge/1");
}

#[test]
fn isolated_merge_supports_interrupt_resume_external_preservation_and_undo() {
    let temp = TempDir::new("isolated");
    let base_dir = temp.path().join("base");
    let left_dir = temp.path().join("left");
    let right_dir = temp.path().join("right");
    let target_dir = temp.path().join("target");
    seed(
        &base_dir,
        &[
            ("keep.txt", b"keep\n"),
            ("drop.txt", b"drop\n"),
            ("edit.txt", b"edit-base\n"),
        ],
    );
    seed(
        &left_dir,
        &[
            ("keep.txt", b"keep\n"),
            ("edit.txt", b"edit-left\n"),
            ("new.txt", b"new\n"),
        ],
    );
    seed(
        &right_dir,
        &[("keep.txt", b"keep\n"), ("edit.txt", b"edit-base\n")],
    );
    seed(
        &target_dir,
        &[
            ("keep.txt", b"keep\n"),
            ("drop.txt", b"drop\n"),
            ("edit.txt", b"edit-base\n"),
        ],
    );

    let mut base = tree();
    let mut left = tree();
    let mut right = tree();
    for (root, map) in [
        (&base_dir, &mut base),
        (&left_dir, &mut left),
        (&right_dir, &mut right),
    ] {
        for entry in std::fs::read_dir(root).unwrap() {
            let path = entry.unwrap().path();
            let relative = path
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            if path.is_file() {
                map.insert(relative, file(&std::fs::read(&path).unwrap(), vec![]));
            }
        }
    }

    let graph = compute_three_way_conflict_graph(&base, &left, &right);
    assert!(graph.conflicts.is_empty(), "clean merge fixture: {graph:?}");
    let plan = build_merge_plan(&base, &left, &right, &graph, &BTreeMap::new());
    // Steps: write edit.txt (left modified it, right kept base content, so
    // the left side fast-forwards), write new.txt (left-only addition),
    // quarantine drop.txt (confirmed deletion on the right).
    let targets: Vec<&str> = plan.steps.iter().map(|step| step.target.as_str()).collect();
    assert_eq!(targets, vec!["edit.txt", "new.txt", "drop.txt"]);

    let sources = MergeSourceRoots {
        left: left_dir.clone(),
        right: right_dir.clone(),
    };
    let journal = temp.path().join("journal.jsonl");

    // Interrupted run: commit only the first item.
    let first =
        execute_merge_plan(&plan, &sources, &target_dir, &journal, Some(1)).expect("first run");
    assert!(first.interrupted);
    assert_eq!(first.committed, vec!["edit.txt".to_string()]);
    assert_eq!(read(&target_dir, "edit.txt"), b"edit-left\n");
    assert!(!target_dir.join("new.txt").exists());
    assert!(
        target_dir.join("drop.txt").exists(),
        "quarantine not reached yet"
    );

    // Resume: the committed item is accounted for, not re-committed.
    let second =
        execute_merge_plan(&plan, &sources, &target_dir, &journal, None).expect("resume run");
    assert!(!second.interrupted);
    assert_eq!(
        second.committed,
        vec!["new.txt".to_string(), "drop.txt".to_string()]
    );
    assert_eq!(second.already_committed, vec!["edit.txt".to_string()]);
    assert!(second.is_complete(), "resume run completes: {second:?}");
    assert!(
        !target_dir.join("drop.txt").exists(),
        "drop.txt quarantined"
    );
    assert!(target_dir.join(".quarantine").join("drop.txt").exists());

    // External modification while the journal is live: an outsider rewrites
    // edit.txt. The next execution verifies disk digests, preserves the
    // outsider's bytes untouched, reports the path as externally modified
    // (not as already committed), and leaves the run incomplete.
    std::fs::write(target_dir.join("edit.txt"), b"external\n").unwrap();
    let third =
        execute_merge_plan(&plan, &sources, &target_dir, &journal, None).expect("third run");
    assert_eq!(read(&target_dir, "edit.txt"), b"external\n");
    assert_eq!(third.externally_modified, vec!["edit.txt"]);
    assert!(
        !third
            .already_committed
            .iter()
            .any(|path| path == "edit.txt"),
        "externally modified item must not be reported as already committed: {third:?}"
    );
    assert!(
        !third.is_complete(),
        "external modification prevents completion: {third:?}"
    );

    // Undo while edit.txt holds the outsider's edit: the modified file is
    // preserved and reported, the other committed items are undone, and the
    // undo reports itself incomplete.
    let partial_undo =
        undo_merge_plan_detailed(&plan, &target_dir, &journal).expect("partial undo");
    assert!(
        !partial_undo.completed,
        "undo must not claim completion while a modified item is skipped"
    );
    assert_eq!(partial_undo.skipped_modified_paths, vec!["edit.txt"]);
    assert_eq!(
        read(&target_dir, "edit.txt"),
        b"external\n",
        "outsider's edit.txt preserved on undo"
    );
    assert!(
        !target_dir.join("new.txt").exists(),
        "written file removed on undo"
    );
    assert!(
        target_dir.join("drop.txt").exists(),
        "quarantined file restored on undo"
    );
    assert_eq!(
        read(&target_dir, "drop.txt"),
        b"drop\n",
        "quarantined bytes restored on undo"
    );
    assert!(!target_dir.join(".quarantine").join("drop.txt").exists());

    // Restore edit.txt to its committed bytes: a second detailed undo now
    // cleanly restores the previous content and completes.
    std::fs::write(target_dir.join("edit.txt"), b"edit-left\n").unwrap();
    let full_undo =
        undo_merge_plan_detailed(&plan, &target_dir, &journal).expect("full undo");
    assert!(
        full_undo.completed,
        "undo completes once the modified item matches committed bytes"
    );
    assert_eq!(
        read(&target_dir, "edit.txt"),
        b"edit-base\n",
        "previous content restored on undo"
    );
    assert!(!target_dir.join("new.txt").exists());
    assert!(target_dir.join("drop.txt").exists());

    // Failure scenario: a different plan against the live journal is rejected
    // with JournalMismatch and commits nothing.
    let broken = MergePlan {
        steps: vec![MergeStep {
            target: "ghost.txt".to_string(),
            action: MergeAction::Write {
                source: "missing-source.txt".to_string(),
                side: Side::Right,
            },
            expected_target: None,
            new_digest: Some(diff_sdk::ContentRevision::of_bytes(b"x\n")),
        }],
        unresolved_conflicts: Vec::new(),
    };
    let mismatch = execute_merge_plan(&broken, &sources, &target_dir, &journal, None)
        .expect_err("a different plan against a live journal must be rejected");
    assert!(
        matches!(&mismatch, MergeError::JournalMismatch(_)),
        "expected JournalMismatch, got {mismatch:?}"
    );
    assert!(!target_dir.join("ghost.txt").exists());

    // With a fresh journal, the same plan fails with SourceMissing because
    // the source file is missing, and still commits nothing.
    let broken_journal = temp.path().join("broken-journal.jsonl");
    let error = execute_merge_plan(&broken, &sources, &target_dir, &broken_journal, None)
        .expect_err("missing source must fail");
    assert!(
        matches!(&error, MergeError::SourceMissing(_)),
        "expected SourceMissing, got {error:?}"
    );
    assert!(!target_dir.join("ghost.txt").exists());
}
