//! Consumer-side integration tests for manifest set-delta / move ambiguity
//! analysis and read-only Git commit-tree / worktree inspection.
//!
//! Pure `std` + workspace crates (`diff_core`, `diff_local`) only; every
//! scratch directory is created under `std::env::temp_dir()` and cleaned up on
//! drop.

#![cfg(feature = "directory")]
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use diff_core::manifest_delta::{
    analyze_moves, compute_set_delta, CollectionMode, DeltaChangeKind, DeltaEntry, DeltaEntryKind,
    ManifestSnapshot, MoveStatus, SetDeltaReport,
};
use diff_core::ContentRevision;
use diff_local::git_input::{
    read_commit_tree, scan_worktree_readonly, GitGapReason, GitObjectKind, GitTreeSnapshot,
    ReadMode, WorktreeItem, WorktreeScope,
};
use diff_local::manifest::{
    build_manifest_from_scan, manifest_can_claim_identical, DirectoryManifest, ManifestEntryKind,
    ManifestRules,
};

static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

/// RAII scratch directory under `std::env::temp_dir()`, removed on drop.
struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let seq = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "diffspan_manifest_git_{label}_{}_{seq}_{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        remove_tree_cleanly(&self.path);
    }
}

/// Remove a directory tree, clearing Windows read-only bits (e.g. `.git/objects`) if needed.
#[allow(clippy::permissions_set_readonly_false)]
fn remove_tree_cleanly(root: &Path) {
    if !root.exists() {
        return;
    }
    if fs::remove_dir_all(root).is_ok() {
        return;
    }
    if let Ok(entries) = fs::read_dir(root) {
        for entry in entries.flatten() {
            let child = entry.path();
            if let Ok(meta) = fs::symlink_metadata(&child) {
                let mut perms = meta.permissions();
                if perms.readonly() {
                    perms.set_readonly(false);
                    let _ = fs::set_permissions(&child, perms);
                }
                if meta.is_dir() {
                    remove_tree_cleanly(&child);
                } else {
                    let _ = fs::remove_file(&child);
                }
            }
        }
    }
    let _ = fs::remove_dir_all(root);
}

fn write_file(root: &Path, rel: &str, bytes: &[u8]) {
    let full = root.join(rel.replace('/', std::path::MAIN_SEPARATOR_STR));
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(&full, bytes).expect("write test file");
}

fn read_bytes(root: &Path, rel: &str) -> Vec<u8> {
    fs::read(root.join(rel.replace('/', std::path::MAIN_SEPARATOR_STR))).expect("read test file")
}

fn run_git(root: &Path, args: &[&str]) {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .output()
        .expect("spawn git");
    assert!(
        output.status.success(),
        "git {} failed in {}: {}",
        args.join(" "),
        root.display(),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn init_git_repo(label: &str) -> TempDirGuard {
    let guard = TempDirGuard::new(label);
    run_git(guard.path(), &["init", "-q"]);
    run_git(guard.path(), &["config", "user.name", "diffspan-consumer"]);
    run_git(
        guard.path(),
        &["config", "user.email", "consumer@diffspan.local"],
    );
    run_git(guard.path(), &["config", "core.autocrlf", "false"]);
    guard
}

fn snapshot_from_directory_manifest(label: &str, manifest: &DirectoryManifest) -> ManifestSnapshot {
    let entries = manifest
        .entries
        .iter()
        .filter_map(|entry| {
            let kind = match entry.kind {
                ManifestEntryKind::File => DeltaEntryKind::File,
                ManifestEntryKind::Directory => return None,
                ManifestEntryKind::Excluded => DeltaEntryKind::Excluded,
                ManifestEntryKind::Unreadable => DeltaEntryKind::Unreadable,
                ManifestEntryKind::Cancelled => DeltaEntryKind::Cancelled,
            };
            Some(DeltaEntry {
                path: entry.rel_path.clone(),
                kind,
                size_bytes: entry.size_bytes,
                revision: entry.content_revision.clone(),
                conflict_key: entry.rel_path.clone(),
                reason: entry.error_reason.clone(),
            })
        })
        .collect();
    ManifestSnapshot {
        revision_label: label.to_string(),
        entries,
        excluded_prefixes: Vec::new(),
        unreadable_prefixes: Vec::new(),
        incomplete_prefixes: Vec::new(),
    }
}

fn snapshot_from_git_tree(tree: &GitTreeSnapshot) -> ManifestSnapshot {
    let entries = tree
        .entries
        .iter()
        .filter(|entry| matches!(entry.kind, GitObjectKind::Blob | GitObjectKind::SymLink))
        .map(|entry| DeltaEntry {
            path: entry.path.clone(),
            kind: DeltaEntryKind::File,
            size_bytes: entry.size_bytes,
            revision: entry.content_revision.clone(),
            conflict_key: entry.path.clone(),
            reason: entry.gap.map(|reason| format!("{reason:?}")),
        })
        .collect();
    ManifestSnapshot {
        revision_label: tree.rev.clone(),
        entries,
        excluded_prefixes: Vec::new(),
        unreadable_prefixes: Vec::new(),
        incomplete_prefixes: Vec::new(),
    }
}

fn file_entry(path: &str, bytes: &[u8]) -> DeltaEntry {
    DeltaEntry {
        path: path.to_string(),
        kind: DeltaEntryKind::File,
        size_bytes: Some(bytes.len() as u64),
        revision: Some(ContentRevision::of_bytes(bytes)),
        conflict_key: path.to_string(),
        reason: None,
    }
}

fn find_delta_item<'a>(
    report: &'a SetDeltaReport,
    key: &str,
) -> &'a diff_core::manifest_delta::DeltaItem {
    report
        .items
        .iter()
        .find(|item| item.key == key)
        .unwrap_or_else(|| panic!("missing delta row for key {key}"))
}

fn find_worktree_item<'a>(items: &'a [WorktreeItem], path: &str) -> &'a WorktreeItem {
    items
        .iter()
        .find(|item| item.locator.path == path)
        .unwrap_or_else(|| panic!("missing worktree item for {path}"))
}

#[test]
fn manifest_delta_consumer_tracks_added_removed_and_unique_move() {
    let scratch = TempDirGuard::new("manifest_move");
    let left_dir = scratch.path().join("left");
    let right_dir = scratch.path().join("right");
    fs::create_dir_all(&left_dir).expect("create left dir");
    fs::create_dir_all(&right_dir).expect("create right dir");

    let keep_bytes = b"unchanged content across snapshots\n";
    let moved_bytes = b"unique moved payload bytes\n";
    let removed_bytes = b"deleted file payload\n";
    let added_bytes = b"newly introduced payload\n";
    let before_edit = b"line one\n";
    let after_edit = b"line one\nline two\n";

    write_file(&left_dir, "keep.txt", keep_bytes);
    write_file(&left_dir, "moved/source.txt", moved_bytes);
    write_file(&left_dir, "deleted.txt", removed_bytes);
    write_file(&left_dir, "edited.txt", before_edit);

    write_file(&right_dir, "keep.txt", keep_bytes);
    write_file(&right_dir, "relocated/target.txt", moved_bytes);
    write_file(&right_dir, "added.txt", added_bytes);
    write_file(&right_dir, "edited.txt", after_edit);

    let rules = ManifestRules::default();
    let left_manifest = build_manifest_from_scan(&left_dir, &rules).expect("scan left tree");
    let left_rescan = build_manifest_from_scan(&left_dir, &rules).expect("rescan left tree");
    let right_manifest = build_manifest_from_scan(&right_dir, &rules).expect("scan right tree");

    assert!(manifest_can_claim_identical(&left_manifest, &left_rescan));
    assert!(!manifest_can_claim_identical(
        &left_manifest,
        &right_manifest
    ));

    let left_snap = snapshot_from_directory_manifest("left", &left_manifest);
    let right_snap = snapshot_from_directory_manifest("right", &right_manifest);

    let delta = compute_set_delta(&left_snap, &right_snap, CollectionMode::UniqueKey);
    assert!(delta.complete, "clean manifests must yield complete delta");
    assert!(delta.duplicate_keys.is_empty());
    assert!(delta.unknown_subtrees.is_empty());
    assert_eq!(delta.items.len(), 6);

    assert_eq!(
        find_delta_item(&delta, "keep.txt").kind,
        DeltaChangeKind::Unchanged
    );
    assert_eq!(
        find_delta_item(&delta, "edited.txt").kind,
        DeltaChangeKind::Modified
    );
    assert_eq!(
        find_delta_item(&delta, "deleted.txt").kind,
        DeltaChangeKind::Removed
    );
    assert_eq!(
        find_delta_item(&delta, "added.txt").kind,
        DeltaChangeKind::Added
    );
    assert_eq!(
        find_delta_item(&delta, "moved/source.txt").kind,
        DeltaChangeKind::Removed
    );
    assert_eq!(
        find_delta_item(&delta, "relocated/target.txt").kind,
        DeltaChangeKind::Added
    );

    let moves = analyze_moves(&delta, &left_snap, &right_snap);
    assert_eq!(moves.deterministic_moves.len(), 1);
    assert!(moves.candidates.is_empty());
    assert_eq!(moves.symmetrical_pair_count, 1);

    let unique = &moves.deterministic_moves[0];
    assert_eq!(unique.status, MoveStatus::UniqueMove);
    assert_eq!(unique.left_path, "moved/source.txt");
    assert_eq!(unique.right_path, "relocated/target.txt");
    assert_eq!(unique.digest, Some(ContentRevision::of_bytes(moved_bytes)));
    assert!(!unique.case_only);

    // Reverse comparison preserves exact symmetry of the move pair.
    let reverse_delta = compute_set_delta(&right_snap, &left_snap, CollectionMode::UniqueKey);
    let reverse_moves = analyze_moves(&reverse_delta, &right_snap, &left_snap);
    assert_eq!(reverse_moves.deterministic_moves.len(), 1);
    assert_eq!(
        reverse_moves.deterministic_moves[0].left_path,
        "relocated/target.txt"
    );
    assert_eq!(
        reverse_moves.deterministic_moves[0].right_path,
        "moved/source.txt"
    );
    assert_eq!(reverse_moves.symmetrical_pair_count, 1);
}

#[test]
fn manifest_delta_failure_keeps_identical_twins_ambiguous() {
    let scratch = TempDirGuard::new("manifest_twins");
    let left_dir = scratch.path().join("left");
    let right_dir = scratch.path().join("right");
    fs::create_dir_all(&left_dir).expect("create left dir");
    fs::create_dir_all(&right_dir).expect("create right dir");

    let twin_bytes = b"identical twin content shared across multiple paths\n";
    write_file(&left_dir, "old_group/twin_a.txt", twin_bytes);
    write_file(&left_dir, "old_group/twin_b.txt", twin_bytes);
    write_file(&right_dir, "new_group/twin_x.txt", twin_bytes);
    write_file(&right_dir, "new_group/twin_y.txt", twin_bytes);

    let rules = ManifestRules::default();
    let left_manifest = build_manifest_from_scan(&left_dir, &rules).expect("scan left twins");
    let right_manifest = build_manifest_from_scan(&right_dir, &rules).expect("scan right twins");

    let left_snap = snapshot_from_directory_manifest("left-twins", &left_manifest);
    let right_snap = snapshot_from_directory_manifest("right-twins", &right_manifest);

    let delta = compute_set_delta(&left_snap, &right_snap, CollectionMode::UniqueKey);
    assert!(delta.complete);
    assert_eq!(delta.items.len(), 4);

    let moves = analyze_moves(&delta, &left_snap, &right_snap);
    assert!(
        moves.deterministic_moves.is_empty(),
        "identical-content twins must never produce a deterministic unique move"
    );
    assert_eq!(moves.candidates.len(), 2);
    assert_eq!(moves.symmetrical_pair_count, 2);
    for candidate in &moves.candidates {
        assert_eq!(candidate.status, MoveStatus::AmbiguousContent);
        assert_eq!(
            candidate.digest,
            Some(ContentRevision::of_bytes(twin_bytes))
        );
    }

    // Retained source copy also stays out of deterministic moves.
    let copy_left = ManifestSnapshot {
        revision_label: "copy-left".to_string(),
        entries: vec![
            file_entry("shared/kept.txt", twin_bytes),
            file_entry("shared/moved_away.txt", twin_bytes),
        ],
        excluded_prefixes: Vec::new(),
        unreadable_prefixes: Vec::new(),
        incomplete_prefixes: Vec::new(),
    };
    let copy_right = ManifestSnapshot {
        revision_label: "copy-right".to_string(),
        entries: vec![
            file_entry("shared/kept.txt", twin_bytes),
            file_entry("copy_dest/cloned.txt", twin_bytes),
        ],
        excluded_prefixes: Vec::new(),
        unreadable_prefixes: Vec::new(),
        incomplete_prefixes: Vec::new(),
    };
    let copy_delta = compute_set_delta(&copy_left, &copy_right, CollectionMode::UniqueKey);
    let copy_moves = analyze_moves(&copy_delta, &copy_left, &copy_right);
    assert!(copy_moves.deterministic_moves.is_empty());
    assert_eq!(copy_moves.candidates.len(), 1);
    assert_eq!(
        copy_moves.candidates[0].status,
        MoveStatus::CopyWithRetainedSource
    );

    // Unreadable prefix blocks false deletion and blocks move inference.
    let gap_left = ManifestSnapshot {
        revision_label: "gap-left".to_string(),
        entries: vec![file_entry("restricted/secret.txt", twin_bytes)],
        excluded_prefixes: Vec::new(),
        unreadable_prefixes: Vec::new(),
        incomplete_prefixes: Vec::new(),
    };
    let gap_right = ManifestSnapshot {
        revision_label: "gap-right".to_string(),
        entries: vec![file_entry("visible/copy.txt", twin_bytes)],
        excluded_prefixes: Vec::new(),
        unreadable_prefixes: vec!["restricted/".to_string()],
        incomplete_prefixes: Vec::new(),
    };
    let gap_delta = compute_set_delta(&gap_left, &gap_right, CollectionMode::UniqueKey);
    assert!(!gap_delta.complete);
    assert_eq!(
        find_delta_item(&gap_delta, "restricted/secret.txt").kind,
        DeltaChangeKind::BlockedUnknown
    );
    assert_eq!(gap_delta.unknown_subtrees, vec!["restricted/".to_string()]);
    let gap_moves = analyze_moves(&gap_delta, &gap_left, &gap_right);
    assert!(gap_moves.deterministic_moves.is_empty());
    assert!(gap_moves.candidates.is_empty());
}

#[test]
fn manifest_delta_exact_counts_and_reasons_preserved() {
    let mut left_entries = vec![
        file_entry("z_unchanged.txt", b"stay-z"),
        file_entry("m_modified.txt", b"before-m"),
        file_entry("a_removed.txt", b"gone-a"),
        DeltaEntry {
            path: "d_conflict".to_string(),
            kind: DeltaEntryKind::File,
            size_bytes: Some(4),
            revision: Some(ContentRevision::of_bytes(b"file")),
            conflict_key: "d_conflict".to_string(),
            reason: None,
        },
        file_entry("b_unchanged.txt", b"stay-b"),
        file_entry("g_blocked/sub.txt", b"blocked-g"),
    ];
    let mut right_entries = vec![
        file_entry("f_added.txt", b"new-f"),
        file_entry("b_unchanged.txt", b"stay-b"),
        file_entry("m_modified.txt", b"after-m"),
        DeltaEntry {
            path: "d_conflict".to_string(),
            kind: DeltaEntryKind::Directory,
            size_bytes: None,
            revision: None,
            conflict_key: "d_conflict".to_string(),
            reason: None,
        },
        file_entry("z_unchanged.txt", b"stay-z"),
    ];

    let left = ManifestSnapshot {
        revision_label: "forward-l".to_string(),
        entries: left_entries.clone(),
        excluded_prefixes: Vec::new(),
        unreadable_prefixes: Vec::new(),
        incomplete_prefixes: Vec::new(),
    };
    let right = ManifestSnapshot {
        revision_label: "forward-r".to_string(),
        entries: right_entries.clone(),
        excluded_prefixes: vec!["g_blocked/".to_string()],
        unreadable_prefixes: Vec::new(),
        incomplete_prefixes: Vec::new(),
    };

    let report = compute_set_delta(&left, &right, CollectionMode::UniqueKey);
    assert!(!report.complete, "blocked subtree makes report incomplete");
    assert_eq!(report.unknown_subtrees, vec!["g_blocked/".to_string()]);
    assert_eq!(report.items.len(), 7);

    // Keys must be emitted in deterministic sorted order regardless of input order.
    let keys: Vec<&str> = report.items.iter().map(|i| i.key.as_str()).collect();
    assert_eq!(
        keys,
        vec![
            "a_removed.txt",
            "b_unchanged.txt",
            "d_conflict",
            "f_added.txt",
            "g_blocked/sub.txt",
            "m_modified.txt",
            "z_unchanged.txt",
        ]
    );

    // Reversing input slices must produce the exact same report.
    left_entries.reverse();
    right_entries.reverse();
    let left_rev = ManifestSnapshot {
        entries: left_entries,
        ..left.clone()
    };
    let right_rev = ManifestSnapshot {
        entries: right_entries,
        ..right.clone()
    };
    let report_rev = compute_set_delta(&left_rev, &right_rev, CollectionMode::UniqueKey);
    assert_eq!(report, report_rev);

    // Exact unchanged vs changed breakdown.
    let unchanged_count = report
        .items
        .iter()
        .filter(|i| i.kind == DeltaChangeKind::Unchanged)
        .count();
    let changed_count = report
        .items
        .iter()
        .filter(|i| i.kind != DeltaChangeKind::Unchanged)
        .count();
    assert_eq!(unchanged_count, 2);
    assert_eq!(changed_count, 5);

    assert!(find_delta_item(&report, "b_unchanged.txt").reason.is_none());
    assert!(find_delta_item(&report, "z_unchanged.txt").reason.is_none());

    let conflict = find_delta_item(&report, "d_conflict");
    assert_eq!(conflict.kind, DeltaChangeKind::TypeConflict);
    let conflict_reason = conflict.reason.as_deref().expect("type conflict reason");
    assert!(conflict_reason.contains("File"));
    assert!(conflict_reason.contains("Directory"));

    let blocked = find_delta_item(&report, "g_blocked/sub.txt");
    assert_eq!(blocked.kind, DeltaChangeKind::BlockedUnknown);
    let blocked_reason = blocked.reason.as_deref().expect("blocked reason");
    assert!(blocked_reason.contains("g_blocked/"));

    // Move analysis excludes Unchanged, Modified, TypeConflict, and BlockedUnknown rows.
    let moves = analyze_moves(&report, &left, &right);
    assert!(moves.deterministic_moves.is_empty());
    assert!(moves.candidates.is_empty());
    assert_eq!(moves.symmetrical_pair_count, 0);

    // UniqueKey duplicate detection preserves duplicate key and reason.
    let dup_left = ManifestSnapshot {
        revision_label: "dup-l".to_string(),
        entries: vec![
            DeltaEntry {
                conflict_key: "shared_key".to_string(),
                ..file_entry("dup_1.txt", b"one")
            },
            DeltaEntry {
                conflict_key: "shared_key".to_string(),
                ..file_entry("dup_2.txt", b"two")
            },
        ],
        excluded_prefixes: Vec::new(),
        unreadable_prefixes: Vec::new(),
        incomplete_prefixes: Vec::new(),
    };
    let dup_right = ManifestSnapshot {
        revision_label: "dup-r".to_string(),
        entries: vec![file_entry("other.txt", b"three")],
        excluded_prefixes: Vec::new(),
        unreadable_prefixes: Vec::new(),
        incomplete_prefixes: Vec::new(),
    };
    let dup_report = compute_set_delta(&dup_left, &dup_right, CollectionMode::UniqueKey);
    assert!(!dup_report.complete);
    assert_eq!(dup_report.duplicate_keys, vec!["shared_key".to_string()]);
    let dup_item = find_delta_item(&dup_report, "shared_key");
    assert_eq!(dup_item.kind, DeltaChangeKind::DuplicateKey);
    assert!(dup_item
        .reason
        .as_deref()
        .is_some_and(|r| r.contains("UniqueKey")));
}

#[test]
fn git_input_consumer_reads_commit_tree_and_worktree_safely() {
    let repo = init_git_repo("consumer_safe");
    let root = repo.path();

    let lib_v1 = b"pub fn version() -> u32 { 1 }\n";
    let logo_bin = [0x00_u8, 0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x00];
    let readme_v1 = b"initial documentation\n";

    write_file(root, "src/lib.txt", lib_v1);
    write_file(root, "assets/logo.bin", &logo_bin);
    write_file(root, "docs/readme.txt", readme_v1);
    run_git(root, &["add", "-A"]);
    run_git(root, &["commit", "-q", "-m", "initial commit"]);

    let lib_v2_staged = b"pub fn version() -> u32 { 2 }\n";
    let readme_v2_unstaged = b"updated unstaged documentation\n";
    let todo_untracked = b"untracked work item\n";
    let ignored_artifact = b"build cache bytes\n";

    write_file(root, "src/lib.txt", lib_v2_staged);
    run_git(root, &["add", "src/lib.txt"]);
    write_file(root, "docs/readme.txt", readme_v2_unstaged);
    write_file(root, "notes/todo.txt", todo_untracked);
    write_file(root, "target/cache.bin", ignored_artifact);

    let index_before = fs::read(root.join(".git").join("index")).expect("read index before");
    let head_before = fs::read(root.join(".git").join("HEAD")).expect("read HEAD before");
    let lib_disk_before = read_bytes(root, "src/lib.txt");
    let readme_disk_before = read_bytes(root, "docs/readme.txt");
    let todo_disk_before = read_bytes(root, "notes/todo.txt");

    let tree = read_commit_tree(root, "HEAD", 4096).expect("read HEAD commit tree");
    assert_eq!(tree.rev, "HEAD");
    assert!(tree.complete);
    assert!(tree.gaps.is_empty());
    let tree_paths: Vec<&str> = tree.entries.iter().map(|e| e.path.as_str()).collect();
    assert_eq!(
        tree_paths,
        vec!["assets/logo.bin", "docs/readme.txt", "src/lib.txt"]
    );

    let committed_lib = tree
        .entries
        .iter()
        .find(|e| e.path == "src/lib.txt")
        .expect("committed src/lib.txt");
    assert_eq!(committed_lib.kind, GitObjectKind::Blob);
    assert!(!committed_lib.is_binary);
    assert_eq!(committed_lib.size_bytes, Some(lib_v1.len() as u64));
    assert_eq!(
        committed_lib.content_revision,
        Some(ContentRevision::of_bytes(lib_v1))
    );

    let committed_logo = tree
        .entries
        .iter()
        .find(|e| e.path == "assets/logo.bin")
        .expect("committed assets/logo.bin");
    assert!(committed_logo.is_binary);
    assert_eq!(
        committed_logo.content_revision,
        Some(ContentRevision::of_bytes(&logo_bin))
    );

    let ignore = vec!["target/".to_string()];
    let worktree = scan_worktree_readonly(
        root,
        &ignore,
        ReadMode::FullContent { max_bytes: 4096 },
        None,
        None,
    )
    .expect("scan worktree readonly");
    assert!(worktree.complete);
    assert!(!worktree.cancelled);
    assert!(!worktree.baseline_drifted);
    assert!(!worktree
        .items
        .iter()
        .any(|item| item.locator.path.starts_with("target/")));

    let staged = find_worktree_item(&worktree.items, "src/lib.txt");
    assert_eq!(staged.locator.scope, WorktreeScope::Staged);
    assert!(!staged.truncated_preview);
    assert_eq!(
        staged.content_revision,
        Some(ContentRevision::of_bytes(lib_v2_staged))
    );

    let unstaged = find_worktree_item(&worktree.items, "docs/readme.txt");
    assert_eq!(unstaged.locator.scope, WorktreeScope::Unstaged);
    assert_eq!(
        unstaged.content_revision,
        Some(ContentRevision::of_bytes(readme_v2_unstaged))
    );

    let untracked = find_worktree_item(&worktree.items, "notes/todo.txt");
    assert_eq!(untracked.locator.scope, WorktreeScope::Untracked);
    assert_eq!(
        untracked.content_revision,
        Some(ContentRevision::of_bytes(todo_untracked))
    );

    // Neither git metadata nor worktree files may be mutated.
    assert_eq!(
        fs::read(root.join(".git").join("index")).expect("read index after"),
        index_before
    );
    assert_eq!(
        fs::read(root.join(".git").join("HEAD")).expect("read HEAD after"),
        head_before
    );
    assert_eq!(read_bytes(root, "src/lib.txt"), lib_disk_before);
    assert_eq!(read_bytes(root, "docs/readme.txt"), readme_disk_before);
    assert_eq!(read_bytes(root, "notes/todo.txt"), todo_disk_before);
}

#[test]
#[allow(clippy::permissions_set_readonly_false)]
fn git_input_failure_rejects_broken_or_unreadable_repo_cleanly() {
    let scratch = TempDirGuard::new("git_failures");
    let missing = scratch.path().join("nonexistent_repo");
    assert!(read_commit_tree(&missing, "HEAD", 4096).is_err());
    assert!(scan_worktree_readonly(
        &missing,
        &[],
        ReadMode::FullContent { max_bytes: 4096 },
        None,
        None
    )
    .is_err());

    let plain_dir = scratch.path().join("not_a_git_repo");
    fs::create_dir_all(&plain_dir).expect("create plain dir");
    write_file(&plain_dir, "plain.txt", b"hello\n");
    assert!(read_commit_tree(&plain_dir, "HEAD", 4096).is_err());
    assert!(scan_worktree_readonly(
        &plain_dir,
        &[],
        ReadMode::FullContent { max_bytes: 4096 },
        None,
        None
    )
    .is_err());

    let repo = init_git_repo("broken_repo");
    let root = repo.path();
    write_file(root, "present.txt", b"still present\n");
    write_file(root, "vanished.txt", b"blob to delete from odb\n");
    write_file(root, "large.bin", &vec![b'B'; 512]);
    run_git(root, &["add", "-A"]);
    run_git(root, &["commit", "-q", "-m", "seed"]);

    // Unknown revision fails cleanly.
    assert!(read_commit_tree(root, "refs/heads/no_such_branch", 4096).is_err());

    // Oversized blob records ExceedsByteBudget and marks snapshot incomplete.
    let capped = read_commit_tree(root, "HEAD", 128).expect("capped tree read");
    assert!(!capped.complete);
    let large_entry = capped
        .entries
        .iter()
        .find(|e| e.path == "large.bin")
        .expect("large.bin");
    assert_eq!(large_entry.gap, Some(GitGapReason::ExceedsByteBudget));
    assert!(large_entry.content_revision.is_none());

    // Missing loose blob object records MissingObject instead of fabricating bytes.
    let vanished_oid = capped
        .entries
        .iter()
        .find(|e| e.path == "vanished.txt")
        .expect("vanished.txt")
        .oid
        .clone();
    let loose_obj = root
        .join(".git")
        .join("objects")
        .join(&vanished_oid[..2])
        .join(&vanished_oid[2..]);
    assert!(loose_obj.exists(), "expected loose object for vanished.txt");
    let mut perms = fs::metadata(&loose_obj).expect("stat obj").permissions();
    if perms.readonly() {
        perms.set_readonly(false);
        fs::set_permissions(&loose_obj, perms).expect("clear obj readonly");
    }
    fs::remove_file(&loose_obj).expect("remove loose blob object");

    let broken_tree = read_commit_tree(root, "HEAD", 4096).expect("tree with missing blob");
    assert!(!broken_tree.complete);
    assert!(broken_tree
        .gaps
        .contains(&("vanished.txt".to_string(), GitGapReason::MissingObject)));
    let vanished_entry = broken_tree
        .entries
        .iter()
        .find(|e| e.path == "vanished.txt")
        .expect("vanished entry");
    assert_eq!(vanished_entry.gap, Some(GitGapReason::MissingObject));
    assert!(vanished_entry.content_revision.is_none());

    // Worktree failures: deleted tracked file (UnreadableWorktreeFile), baseline drift,
    // full-content byte budget exceeded, and cancellation.
    fs::remove_file(root.join("present.txt")).expect("delete tracked file on disk");
    write_file(root, "large.bin", &vec![b'C'; 600]);
    write_file(root, "drift.txt", b"actual");
    let mut baseline = BTreeMap::new();
    baseline.insert("drift.txt".to_string(), 999_u64);

    let report = scan_worktree_readonly(
        root,
        &[],
        ReadMode::FullContent { max_bytes: 128 },
        Some(&baseline),
        None,
    )
    .expect("worktree report with gaps");
    assert!(!report.complete);
    assert!(report.baseline_drifted);

    let deleted_item = find_worktree_item(&report.items, "present.txt");
    assert_eq!(deleted_item.gap, Some(GitGapReason::UnreadableWorktreeFile));
    assert!(deleted_item.content_revision.is_none());

    let large_item = find_worktree_item(&report.items, "large.bin");
    assert_eq!(large_item.gap, Some(GitGapReason::ExceedsByteBudget));
    assert!(large_item.content_revision.is_none());

    let drift_item = find_worktree_item(&report.items, "drift.txt");
    assert_eq!(drift_item.gap, Some(GitGapReason::BaselineDrift));
    assert!(drift_item.content_revision.is_none());

    let cancel = AtomicBool::new(true);
    let cancelled = scan_worktree_readonly(
        root,
        &[],
        ReadMode::Preview { max_bytes: 128 },
        None,
        Some(&cancel),
    )
    .expect("cancelled scan");
    assert!(cancelled.cancelled);
    assert!(!cancelled.complete);
    assert!(cancelled.items.is_empty());
}

#[test]
fn git_input_git_compare_preserves_paths_and_revisions() {
    let repo = init_git_repo("git_compare");
    let root = repo.path();

    let stable_bytes = b"unchanged across commits\n";
    let edit_v1 = b"alpha line 1\nalpha line 2\n";
    let moved_bytes = b"moved across directories without edit\n";
    let dropped_bytes = b"removed in second commit\n";
    let spaced_bytes = b"deep spaced path content\n";

    write_file(root, "alpha/stable.txt", stable_bytes);
    write_file(root, "alpha/edit.txt", edit_v1);
    write_file(root, "alpha/moved.txt", moved_bytes);
    write_file(root, "alpha/dropped.txt", dropped_bytes);
    write_file(root, "nested/deep dir/space name.txt", spaced_bytes);
    run_git(root, &["add", "-A"]);
    run_git(root, &["commit", "-q", "-m", "commit 1"]);

    let edit_v2 = b"alpha line 1\nalpha line 2 modified\n";
    let created_bytes = b"added in second commit\n";
    fs::create_dir_all(root.join("beta")).expect("create beta dir");
    run_git(root, &["mv", "alpha/moved.txt", "beta/moved_here.txt"]);
    run_git(root, &["rm", "-q", "alpha/dropped.txt"]);
    write_file(root, "alpha/edit.txt", edit_v2);
    write_file(root, "beta/created.txt", created_bytes);
    run_git(root, &["add", "-A"]);
    run_git(root, &["commit", "-q", "-m", "commit 2"]);

    let tree_v1 = read_commit_tree(root, "HEAD~1", 4096).expect("read HEAD~1");
    let tree_v2 = read_commit_tree(root, "HEAD", 4096).expect("read HEAD");
    assert!(tree_v1.complete && tree_v2.complete);
    assert_eq!(tree_v1.rev, "HEAD~1");
    assert_eq!(tree_v2.rev, "HEAD");

    let v1_spaced = tree_v1
        .entries
        .iter()
        .find(|e| e.path == "nested/deep dir/space name.txt")
        .expect("spaced path in v1");
    let v2_spaced = tree_v2
        .entries
        .iter()
        .find(|e| e.path == "nested/deep dir/space name.txt")
        .expect("spaced path in v2");
    assert_eq!(v1_spaced.oid, v2_spaced.oid);
    assert_eq!(
        v1_spaced.content_revision,
        Some(ContentRevision::of_bytes(spaced_bytes))
    );
    assert_eq!(v1_spaced.content_revision, v2_spaced.content_revision);

    let snap_v1 = snapshot_from_git_tree(&tree_v1);
    let snap_v2 = snapshot_from_git_tree(&tree_v2);
    let delta = compute_set_delta(&snap_v1, &snap_v2, CollectionMode::UniqueKey);
    assert!(delta.complete);

    assert_eq!(
        find_delta_item(&delta, "alpha/stable.txt").kind,
        DeltaChangeKind::Unchanged
    );
    assert_eq!(
        find_delta_item(&delta, "nested/deep dir/space name.txt").kind,
        DeltaChangeKind::Unchanged
    );
    let edited = find_delta_item(&delta, "alpha/edit.txt");
    assert_eq!(edited.kind, DeltaChangeKind::Modified);
    assert_eq!(
        edited.left_revision,
        Some(ContentRevision::of_bytes(edit_v1))
    );
    assert_eq!(
        edited.right_revision,
        Some(ContentRevision::of_bytes(edit_v2))
    );
    assert_eq!(
        find_delta_item(&delta, "alpha/dropped.txt").kind,
        DeltaChangeKind::Removed
    );
    assert_eq!(
        find_delta_item(&delta, "beta/created.txt").kind,
        DeltaChangeKind::Added
    );

    let moves = analyze_moves(&delta, &snap_v1, &snap_v2);
    assert_eq!(moves.deterministic_moves.len(), 1);
    assert!(moves.candidates.is_empty());
    assert_eq!(moves.deterministic_moves[0].status, MoveStatus::UniqueMove);
    assert_eq!(moves.deterministic_moves[0].left_path, "alpha/moved.txt");
    assert_eq!(
        moves.deterministic_moves[0].right_path,
        "beta/moved_here.txt"
    );
    assert_eq!(
        moves.deterministic_moves[0].digest,
        Some(ContentRevision::of_bytes(moved_bytes))
    );

    // Worktree preview vs full read preserves exact path and byte-bounded revisions.
    let worktree_bytes = b"0123456789abcdef_extra_tail";
    write_file(root, "nested/deep dir/space name.txt", worktree_bytes);
    let preview =
        scan_worktree_readonly(root, &[], ReadMode::Preview { max_bytes: 16 }, None, None)
            .expect("preview worktree scan");
    let preview_item = find_worktree_item(&preview.items, "nested/deep dir/space name.txt");
    assert_eq!(preview_item.locator.scope, WorktreeScope::Unstaged);
    assert!(preview_item.truncated_preview);
    assert_eq!(
        preview_item.content_revision,
        Some(ContentRevision::of_bytes(&worktree_bytes[..16]))
    );

    let full = scan_worktree_readonly(
        root,
        &[],
        ReadMode::FullContent { max_bytes: 1024 },
        None,
        None,
    )
    .expect("full worktree scan");
    let full_item = find_worktree_item(&full.items, "nested/deep dir/space name.txt");
    assert!(!full_item.truncated_preview);
    assert_eq!(
        full_item.content_revision,
        Some(ContentRevision::of_bytes(worktree_bytes))
    );
}
