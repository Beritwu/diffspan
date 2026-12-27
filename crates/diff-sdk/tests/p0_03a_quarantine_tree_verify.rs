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
    verify_tree_manifest, BudgetSnapshot, Journal, JournalRecord, JournalRecordKind,
    QuarantineSandboxExecutor, ReadOnlyOverrides, CLEANUP_QUARANTINE_SCHEMA, JOURNAL_DIR_NAME,
    JOURNAL_FILE_NAME,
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

fn p4a3_journal_path(staging: &Path) -> PathBuf {
    staging.join(JOURNAL_DIR_NAME).join(JOURNAL_FILE_NAME)
}

fn p4a3_read_journal(journal: &Path) -> Journal {
    let bytes = fs::read(journal).expect("read journal");
    serde_json::from_slice(&bytes).expect("decode journal")
}

fn p4a3_journal_to_value(journal: &Journal) -> serde_json::Value {
    serde_json::to_value(journal).expect("encode journal")
}

fn p4a3_write_journal(journal: &Path, value: &serde_json::Value) {
    let bytes = serde_json::to_vec(value).expect("encode journal");
    fs::write(journal, bytes).expect("write journal");
}

fn p4a3_record_object_mut<'a>(
    journal: &'a mut serde_json::Value,
    rel_path: &str,
) -> &'a mut serde_json::Map<String, serde_json::Value> {
    let records = journal
        .get_mut("records")
        .and_then(serde_json::Value::as_array_mut)
        .expect("journal records array");
    records
        .iter_mut()
        .find_map(|record| {
            let object = record.as_object_mut()?;
            if object.get("rel_path").and_then(serde_json::Value::as_str) == Some(rel_path) {
                Some(object)
            } else {
                None
            }
        })
        .expect("journal record for rel_path")
}

fn p4a3_has_purged_record(journal: &Journal, rel_path: &str) -> bool {
    let value = p4a3_journal_to_value(journal);
    let records = match value.get("records").and_then(serde_json::Value::as_array) {
        Some(records) => records,
        None => return false,
    };
    records.iter().any(|record| {
        let object = match record.as_object() {
            Some(object) => object,
            None => return false,
        };
        let is_target =
            object.get("rel_path").and_then(serde_json::Value::as_str) == Some(rel_path);
        let is_purged = match object.get("kind") {
            Some(serde_json::Value::String(kind)) => kind.eq_ignore_ascii_case("purged"),
            Some(serde_json::Value::Object(kind)) => {
                kind.keys().any(|key| key.eq_ignore_ascii_case("purged"))
            }
            _ => false,
        };
        is_target && is_purged
    })
}

/// P4a-3 Table 12: an existing conflicting file at the original path is never
/// overwritten; restoring to an alternate path is idempotent across reopen.
#[test]
fn e8_table12_conflict_preserves_new_file_and_alternate_restore_is_idempotent() {
    let ws = TempWorkspace::new("p4a3-t12");
    let root = ws.join("root");
    let staging = ws.join("staging");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&staging).unwrap();

    let rel = "conflict.txt";
    let original = b"original quarantined bytes".to_vec();
    fs::write(root.join(rel), &original).unwrap();
    fs::create_dir_all(root.join("tree/empty_sub")).unwrap();

    let mut exec = open_executor(&root, &staging);
    let _ = exec.quarantine_item(rel).expect("quarantine file");
    let _ = exec.quarantine_item("tree").expect("quarantine dir");
    assert!(!root.join(rel).exists());
    assert!(!root.join("tree").exists());

    let conflict = b"new conflicting file".to_vec();
    fs::write(root.join(rel), &conflict).unwrap();

    assert!(exec.restore_item(rel, None).is_err());
    assert_eq!(fs::read(root.join(rel)).unwrap(), conflict);

    let alternate = ws.join("alt/restored.txt");
    fs::create_dir_all(alternate.parent().expect("alternate parent")).unwrap();
    let first = exec
        .restore_item(rel, Some(alternate.as_path()))
        .expect("alternate restore");
    assert!(!first.already_restored);
    assert!(first.used_alternate_path);
    assert_eq!(first.restored_to, alternate);
    assert_eq!(fs::read(&alternate).unwrap(), original);
    assert_eq!(fs::read(root.join(rel)).unwrap(), conflict);

    let second = exec.restore_item(rel, None).expect("idempotent restore");
    assert!(second.already_restored);
    assert!(second.used_alternate_path);
    assert_eq!(second.restored_to, alternate);

    let mut reopened = open_executor(&root, &staging);
    let third = reopened
        .restore_item(rel, None)
        .expect("idempotent restore after reopen");
    assert!(third.already_restored);
    assert!(third.used_alternate_path);
    assert_eq!(third.restored_to, alternate);
    assert_eq!(fs::read(root.join(rel)).unwrap(), conflict);
    assert_eq!(fs::read(&alternate).unwrap(), original);
}

/// P4a-3 Table 13: tampered 8-byte and equal-length 14-byte staged files are
/// rejected before any move and remain untouched in staging.
#[test]
fn e8_table13_tampered_14b_to_8b_and_equal_length_rejected_before_move() {
    let ws = TempWorkspace::new("p4a3-t13-tamper");
    let root = ws.join("root");
    let staging = ws.join("staging");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&staging).unwrap();

    fs::write(root.join("short.bin"), b"0123456789abcd").unwrap();
    fs::write(root.join("equal.bin"), b"0123456789abcd").unwrap();
    let mut exec = open_executor(&root, &staging);
    let short_rec = exec.quarantine_item("short.bin").expect("quarantine short");
    let equal_rec = exec.quarantine_item("equal.bin").expect("quarantine equal");

    let short_staged = staging.join(&short_rec.staging_rel);
    let equal_staged = staging.join(&equal_rec.staging_rel);
    fs::write(&short_staged, b"01234567").unwrap();
    fs::write(&equal_staged, b"0123456789abce").unwrap();

    assert!(exec.restore_item("short.bin", None).is_err());
    assert!(exec.restore_item("equal.bin", None).is_err());
    assert!(!root.join("short.bin").exists());
    assert!(!root.join("equal.bin").exists());
    assert_eq!(fs::read(&short_staged).unwrap(), b"01234567");
    assert_eq!(fs::read(&equal_staged).unwrap(), b"0123456789abce");
}

/// P4a-3 Table 13: legacy file and legacy empty-directory records without
/// revision/manifest fail closed for restore, but unverified copy succeeds
/// with explicit provenance.
#[test]
fn e8_table13_legacy_missing_revision_or_empty_dir_manifest_refused_and_unverified_copy_succeeds() {
    let ws = TempWorkspace::new("p4a3-t13-legacy");
    let root = ws.join("root");
    let staging = ws.join("staging");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&staging).unwrap();

    let file_bytes = b"legacy file payload".to_vec();
    fs::write(root.join("legacy.txt"), &file_bytes).unwrap();
    fs::create_dir(root.join("legacy_empty_dir")).unwrap();

    let mut exec = open_executor(&root, &staging);
    let file_outcome = exec
        .quarantine_item("legacy.txt")
        .expect("quarantine legacy file");
    let dir_outcome = exec
        .quarantine_item("legacy_empty_dir")
        .expect("quarantine legacy empty dir");

    let staged_file = staging.join(&file_outcome.staging_rel);
    let staged_dir = staging.join(&dir_outcome.staging_rel);
    assert_eq!(fs::read(&staged_file).unwrap(), file_bytes);
    assert!(staged_dir.is_dir());
    assert!(fs::read_dir(&staged_dir).unwrap().next().is_none());

    let journal = p4a3_journal_path(&staging);
    let journal_doc = p4a3_read_journal(&journal);
    let mut journal_value = p4a3_journal_to_value(&journal_doc);

    {
        let file_object = p4a3_record_object_mut(&mut journal_value, "legacy.txt");
        let _ = file_object.remove("original_revision");
    }
    {
        let dir_object = p4a3_record_object_mut(&mut journal_value, "legacy_empty_dir");
        let _ = dir_object.remove("original_revision");
        let _ = dir_object.remove("tree_entries");
        let _ = dir_object.remove("tree_dirs");
    }
    p4a3_write_journal(&journal, &journal_value);
    let journal_before = fs::read(&journal).unwrap();

    let mut reopened = open_executor(&root, &staging);
    assert!(reopened.restore_item("legacy.txt", None).is_err());
    assert!(reopened
        .restore_item("legacy_empty_dir", None)
        .is_err());
    assert!(!root.join("legacy.txt").exists());
    assert!(!root.join("legacy_empty_dir").exists());
    assert_eq!(fs::read(&staged_file).unwrap(), file_bytes);
    assert!(staged_dir.is_dir());
    assert!(fs::read_dir(&staged_dir).unwrap().next().is_none());
    assert_eq!(fs::read(&journal).unwrap(), journal_before);

    let file_dest = ws.join("unverified_file.txt");
    let file_copy = reopened
        .save_unverified_copy("legacy.txt", &file_dest)
        .expect("unverified file copy");
    assert!(!file_copy.verified_against_original);
    assert!(!file_copy.is_dir);
    assert!(!file_copy.provenance_note.trim().is_empty());
    assert_eq!(fs::read(&file_dest).unwrap(), file_bytes);
    assert!(!root.join("legacy.txt").exists());
    assert_eq!(fs::read(&staged_file).unwrap(), file_bytes);
    assert_eq!(fs::read(&journal).unwrap(), journal_before);

    let dir_dest = ws.join("unverified_dir");
    let dir_copy = reopened
        .save_unverified_copy("legacy_empty_dir", &dir_dest)
        .expect("unverified empty dir copy");
    assert!(!dir_copy.verified_against_original);
    assert!(dir_copy.is_dir);
    assert!(!dir_copy.provenance_note.trim().is_empty());
    assert!(dir_dest.is_dir());
    assert!(fs::read_dir(&dir_dest).unwrap().next().is_none());
    assert!(!root.join("legacy_empty_dir").exists());
    assert!(staged_dir.is_dir());
    assert_eq!(fs::read(&journal).unwrap(), journal_before);
}

/// P4a-3: confirmed purge requires explicit confirmation plus matching token,
/// rejects post-preview drift, records Purged, and reports logical deletion.
#[test]
fn confirmed_purge_enforces_token_drift_and_three_metric_release() {
    let ws = TempWorkspace::new("p4a3-purge");
    let root = ws.join("root");
    let staging = ws.join("staging");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&staging).unwrap();

    let rel = "purge.bin";
    let content = b"purge me safely".to_vec();
    let file_len = content.len() as u64;
    fs::write(root.join(rel), &content).unwrap();
    let mut exec = open_executor(&root, &staging);
    let rec = exec.quarantine_item(rel).expect("quarantine");
    let staged = staging.join(&rec.staging_rel);
    let targets = [rel.to_string()];

    let plan = exec
        .prepare_purge(Some(&targets))
        .expect("prepare purge");
    assert!(exec
        .confirm_purge(&plan, &plan.confirmation_token, false)
        .is_err());
    assert!(exec
        .confirm_purge(&plan, "wrong-token", true)
        .is_err());
    assert!(staged.exists());

    let mutated = b"tampered after preview".to_vec();
    fs::write(&staged, &mutated).unwrap();
    assert!(exec
        .confirm_purge(&plan, &plan.confirmation_token, true)
        .is_err());
    assert!(staged.exists());
    assert!(!root.join(rel).exists());

    fs::write(&staged, &content).unwrap();
    let fresh = exec
        .prepare_purge(Some(&targets))
        .expect("fresh purge plan");
    let receipt = exec
        .confirm_purge(&fresh, &fresh.confirmation_token, true)
        .expect("confirmed purge");
    assert_eq!(receipt.total_bytes, file_len);
    let metrics = &receipt.space_release_metrics;
    assert!(!staged.exists());
    assert!(!root.join(rel).exists());

    let journal_path = p4a3_journal_path(&staging);
    let journal = p4a3_read_journal(&journal_path);
    assert!(p4a3_has_purged_record(&journal, rel));
    assert!(exec.restore_item(rel, None).is_err());
    assert!(exec.prepare_purge(Some(&targets)).is_err());

    assert_eq!(metrics.deleted_logical_bytes, file_len);
}

/// P4a-3: purging one hardlink while an external link survives releases no
/// allocated bytes even though logical bytes are removed.
#[cfg(any(unix, feature = "directory"))]
#[test]
fn confirmed_purge_hardlink_reports_logical_release_without_allocated_release() {
    let ws = TempWorkspace::new("p4a3-hardlink");
    let root = ws.join("root");
    let staging = ws.join("staging");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&staging).unwrap();

    let rel = "linked.bin";
    let content = b"shared hardlink payload".to_vec();
    let root_file = root.join(rel);
    let external = ws.join("external-link.bin");
    fs::write(&root_file, &content).unwrap();
    fs::hard_link(&root_file, &external).expect("create hardlink");

    let mut exec = open_executor(&root, &staging);
    let rec = exec.quarantine_item(rel).expect("quarantine hardlink");
    let staged = staging.join(&rec.staging_rel);
    let targets = [rel.to_string()];
    let plan = exec
        .prepare_purge(Some(&targets))
        .expect("prepare hardlink purge");
    let receipt = exec
        .confirm_purge(&plan, &plan.confirmation_token, true)
        .expect("confirm hardlink purge");
    let metrics = &receipt.space_release_metrics;

    assert!(!staged.exists());
    assert!(external.exists());
    assert_eq!(fs::read(&external).unwrap(), content);

    assert!(metrics.deleted_logical_bytes > 0);
    assert_eq!(metrics.freed_allocated_bytes, 0);
}
