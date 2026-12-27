//! Stage 1 P0 Item 03a: real directory tree restore integrity verification
//! for `diff_sdk::cleanup_quarantine`.
//!
//! These tests exercise the public quarantine/restore surface with nested
//! directory trees:
//!
//! * Quarantine captures a recursive directory manifest (files and empty
//!   subdirectories) from the original before moving bytes, restore verifies
//!   the staged tree against that manifest, and post-restore verification
//!   passes.
//! * Tampering with a file inside quarantine staging makes `restore_item`
//!   fail before moving anything.
//! * Tampering with one byte after restore, deleting a nested file, or
//!   injecting an extra file/subdirectory after restore makes
//!   `verify_restored_item` return `Ok(false)`.
//! * Legacy journal records without the new manifest fields still decode.

#![forbid(unsafe_code)]
#![allow(clippy::bool_assert_comparison)]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use diff_core::ContentRevision;
use diff_sdk::cleanup_quarantine::{
    verify_tree_manifest, BudgetSnapshot, JournalRecord, JournalRecordKind,
    QuarantineSandboxExecutor, ReadOnlyOverrides, CLEANUP_QUARANTINE_SCHEMA,
};

/// A temp workspace removed on drop.
struct TempWorkspace {
    root: PathBuf,
}

impl TempWorkspace {
    fn new(label: &str) -> Self {
        let unique = format!(
            "diff-sdk-p0-03a-{}-{}-{}-{}",
            label,
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0),
            COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        );
        let root = std::env::temp_dir().join(unique);
        fs::create_dir_all(&root).expect("create temp workspace");
        Self { root }
    }

    fn join(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn open_executor(root: &Path, staging: &Path) -> QuarantineSandboxExecutor {
    QuarantineSandboxExecutor::open(
        root,
        staging,
        BudgetSnapshot {
            schema_version: CLEANUP_QUARANTINE_SCHEMA.to_string(),
            same_volume: true,
            budget: diff_sdk::cleanup_quarantine::CleanupBudget {
                staging_free_bytes: 1_000_000,
                recovery_free_bytes: 1_000_000,
                required_staging_free_bytes: 1_000_000,
                required_recovery_free_bytes: 1_000_000,
            },
        },
        ReadOnlyOverrides::default(),
    )
    .expect("open executor")
}

/// Create `root/<dir_rel>/a.txt`, `root/<dir_rel>/sub/b.bin` and the empty
/// subdirectory `root/<dir_rel>/empty_sub/`. Returns the file bytes.
fn write_nested_tree(root: &Path, dir_rel: &str) -> (Vec<u8>, Vec<u8>) {
    let a_bytes = b"nested alpha content\n".to_vec();
    let b_bytes = b"nested binary payload\x00\x01\x02".to_vec();
    let dir = root.join(dir_rel);
    fs::create_dir_all(dir.join("sub")).expect("create sub dir");
    fs::create_dir_all(dir.join("empty_sub")).expect("create empty sub dir");
    fs::write(dir.join("a.txt"), &a_bytes).expect("write a.txt");
    fs::write(dir.join("sub").join("b.bin"), &b_bytes).expect("write b.bin");
    (a_bytes, b_bytes)
}

fn workspace_with_tree(label: &str) -> (TempWorkspace, PathBuf, PathBuf, Vec<u8>, Vec<u8>) {
    let ws = TempWorkspace::new(label);
    let root = ws.join("root");
    let staging = ws.join("staging");
    fs::create_dir_all(&root).expect("create root");
    fs::create_dir_all(&staging).expect("create staging");
    let (a_bytes, b_bytes) = write_nested_tree(&root, "dir");
    (ws, root, staging, a_bytes, b_bytes)
}

/// Role: consumer. Nested directory quarantine captures the recursive manifest
/// (including the empty subdirectory), restore verifies the tree and succeeds,
/// and `verify_restored_item` reports `Ok(true)` both immediately and from a
/// freshly reopened executor reading the persisted journal.
#[test]
fn nested_directory_quarantine_restore_and_verify_passes() {
    let (_ws, root, staging, a_bytes, b_bytes) = workspace_with_tree("pass");
    let mut executor = open_executor(&root, &staging);

    let outcome = executor.quarantine_item("dir").expect("quarantine dir");
    assert!(outcome.quarantined_bytes > 0);
    assert_eq!(outcome.reclaimed_bytes, 0);
    assert!(!outcome.already_quarantined);

    let quarantine = executor
        .journal()
        .records
        .iter()
        .find(|r| r.kind == JournalRecordKind::Quarantined && r.rel_path == "dir")
        .expect("quarantine record")
        .clone();
    assert!(quarantine.is_dir);
    let expected_dirs: BTreeSet<String> = ["empty_sub".to_string(), "sub".to_string()]
        .into_iter()
        .collect();
    assert_eq!(quarantine.tree_dirs, expected_dirs);
    assert_eq!(quarantine.tree_entries.len(), 2);
    let expected_a = ContentRevision::of_bytes(&a_bytes);
    let expected_b = ContentRevision::of_bytes(&b_bytes);
    assert_eq!(quarantine.tree_entries.get("a.txt"), Some(&expected_a));
    assert_eq!(quarantine.tree_entries.get("sub/b.bin"), Some(&expected_b));

    // Staging holds the full tree including the empty subdir; original is gone.
    assert!(staging.join("dir/a.txt").is_file());
    assert!(staging.join("dir/sub/b.bin").is_file());
    assert!(staging.join("dir/empty_sub").is_dir());
    assert!(!root.join("dir").exists());

    let restored = executor.restore_item("dir", None).expect("restore dir");
    assert!(restored.verified);
    assert!(!restored.already_restored);
    assert!(!restored.used_alternate_path);
    assert_eq!(fs::read(root.join("dir/a.txt")).unwrap(), a_bytes);
    assert_eq!(fs::read(root.join("dir/sub/b.bin")).unwrap(), b_bytes);
    assert!(root.join("dir/empty_sub").is_dir());

    assert_eq!(
        executor
            .verify_restored_item("dir")
            .expect("verify restored item"),
        true
    );

    // A fresh executor reading the persisted journal verifies identically.
    let reopened = open_executor(&root, &staging);
    assert_eq!(
        reopened
            .verify_restored_item("dir")
            .expect("verify reopened item"),
        true
    );
}

/// Role: adversarial. Tampering with a file inside quarantine staging makes
/// `restore_item` fail with a verification error BEFORE moving any bytes.
#[test]
fn tampered_staging_file_fails_restore_before_move() {
    let (_ws, root, staging, _a_bytes, _b_bytes) = workspace_with_tree("staging-tamper");
    let mut executor = open_executor(&root, &staging);
    executor.quarantine_item("dir").expect("quarantine dir");

    let staged_b = staging.join("dir/sub/b.bin");
    let mut bytes = fs::read(&staged_b).expect("read staged b.bin");
    bytes[0] ^= 0x01;
    fs::write(&staged_b, &bytes).expect("tamper staged b.bin");

    let err = executor
        .restore_item("dir", None)
        .expect_err("tampered staged tree must fail restore");
    assert!(
        err.starts_with("restore verification failed"),
        "unexpected restore error: {err}"
    );

    // Pre-move verification failed: nothing was moved back to the root.
    assert!(!root.join("dir").exists());
    assert!(staging.join("dir/a.txt").is_file());
    assert_eq!(fs::read(&staged_b).unwrap(), bytes);
}

/// Role: adversarial. Flipping one byte of a nested restored file makes
/// `verify_restored_item` (and the public manifest helper) report `Ok(false)`.
#[test]
fn one_byte_tamper_after_restore_is_detected_by_verification() {
    let (_ws, root, staging, _a_bytes, _b_bytes) = workspace_with_tree("post-tamper");
    let mut executor = open_executor(&root, &staging);
    executor.quarantine_item("dir").expect("quarantine dir");
    executor.restore_item("dir", None).expect("restore dir");
    assert_eq!(
        executor
            .verify_restored_item("dir")
            .expect("verify clean restore"),
        true
    );

    let restored_b = root.join("dir/sub/b.bin");
    let mut bytes = fs::read(&restored_b).expect("read restored b.bin");
    bytes[0] ^= 0x01;
    fs::write(&restored_b, &bytes).expect("tamper restored b.bin");

    assert_eq!(
        executor
            .verify_restored_item("dir")
            .expect("verify tampered restore"),
        false
    );

    // The public manifest helper reports the same mismatch.
    let restore_record = executor
        .journal()
        .records
        .iter()
        .rev()
        .find(|r| r.kind == JournalRecordKind::Restored && r.rel_path == "dir")
        .expect("restore record");
    assert_eq!(
        verify_tree_manifest(
            &root.join("dir"),
            &restore_record.tree_entries,
            &restore_record.tree_dirs
        )
        .expect("verify manifest"),
        false
    );
}

/// Role: adversarial. Deleting a nested file or injecting an extra file or
/// subdirectory after restore makes `verify_restored_item` return `Ok(false)`.
#[test]
fn deleted_injected_files_and_injected_dirs_fail_verification() {
    // Scenario A: delete a nested file after restore.
    let (_ws_a, root_a, staging_a, _a_bytes, _b_bytes) = workspace_with_tree("delete");
    let mut executor_a = open_executor(&root_a, &staging_a);
    executor_a
        .quarantine_item("dir")
        .expect("quarantine dir (delete case)");
    executor_a
        .restore_item("dir", None)
        .expect("restore dir (delete case)");
    assert_eq!(
        executor_a
            .verify_restored_item("dir")
            .expect("verify before delete"),
        true
    );
    fs::remove_file(root_a.join("dir/a.txt")).expect("delete restored a.txt");
    assert_eq!(
        executor_a
            .verify_restored_item("dir")
            .expect("verify after delete"),
        false
    );

    // Scenario B: inject an extra file and then an extra subdirectory.
    let (_ws_b, root_b, staging_b, _a_bytes_b, _b_bytes_b) = workspace_with_tree("inject");
    let mut executor_b = open_executor(&root_b, &staging_b);
    executor_b
        .quarantine_item("dir")
        .expect("quarantine dir (inject case)");
    executor_b
        .restore_item("dir", None)
        .expect("restore dir (inject case)");
    assert_eq!(
        executor_b
            .verify_restored_item("dir")
            .expect("verify before inject"),
        true
    );

    let injected_file = root_b.join("dir/extra.txt");
    fs::write(&injected_file, b"injected").expect("inject extra file");
    assert_eq!(
        executor_b
            .verify_restored_item("dir")
            .expect("verify after injected file"),
        false
    );
    fs::remove_file(&injected_file).expect("remove injected file");
    assert_eq!(
        executor_b
            .verify_restored_item("dir")
            .expect("verify clean again"),
        true
    );

    fs::create_dir(root_b.join("dir/injected_sub")).expect("inject extra subdir");
    assert_eq!(
        executor_b
            .verify_restored_item("dir")
            .expect("verify after injected dir"),
        false
    );
}

/// Role: compatibility. A legacy journal record written before tree manifests
/// existed decodes with empty manifest fields and serializes without them.
#[test]
fn legacy_journal_record_without_tree_manifest_fields_decodes_with_defaults() {
    let raw = r#"{
        "sequence": 1,
        "kind": "quarantined",
        "rel_path": "dir",
        "staging_rel": "dir",
        "bytes": 12,
        "cross_volume": false,
        "is_dir": true,
        "undone": false,
        "recorded_unix_seconds": 123
    }"#;
    let record: JournalRecord = serde_json::from_str(raw).expect("decode legacy record");
    assert!(record.tree_entries.is_empty());
    assert!(record.tree_dirs.is_empty());
    let encoded = serde_json::to_string(&record).expect("encode legacy record");
    assert!(!encoded.contains("tree_entries"));
    assert!(!encoded.contains("tree_dirs"));
}
