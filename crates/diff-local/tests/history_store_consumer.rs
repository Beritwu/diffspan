//! Consumer-side coverage for the chunk-verified backup vault: exact
//! multi-file restore with empty directories and zero-byte files, chunk
//! corruption fail-closed behavior, incomplete snapshots never replacing a
//! complete restore point, and retention/pin/expiry GC protection of shared
//! chunks.
#![cfg(feature = "directory")]

use std::fs;
use std::path::Path;

use diff_local::history_store::{HistoryVault, RetentionPolicy, CHUNK_SIZE_DEFAULT};

/// Creates a unique temporary directory path (contents cleaned up at the end
/// of each test).
fn temp_dir(label: &str) -> std::path::PathBuf {
    let mut dir = std::env::temp_dir();
    dir.push(format!(
        "diffspan-history-store-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0),
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn write_file<P: AsRef<Path>>(path: P, bytes: &[u8]) {
    let path = path.as_ref();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dir");
    }
    fs::write(path, bytes).expect("write file");
}

fn list_files_recursive(dir: &Path, prefix: &str, out: &mut Vec<(String, Vec<u8>)>) {
    for entry in fs::read_dir(dir).expect("read dir") {
        let entry = entry.expect("dir entry");
        let rel = if prefix.is_empty() {
            entry.file_name().to_string_lossy().into_owned()
        } else {
            format!("{prefix}/{}", entry.file_name().to_string_lossy())
        };
        if entry.file_type().expect("file type").is_dir() {
            list_files_recursive(&entry.path(), &rel, out);
        } else {
            out.push((rel, fs::read(entry.path()).expect("read restored file")));
        }
    }
}

/// Verifies incremental backup, chunk dedup, exact restore, empty-directory
/// preservation, fail-closed chunk loss and incomplete-snapshot rejection.
#[test]
fn consumer_stores_verifies_incremental_chunks_empty_dirs_and_restores_exact() {
    let source = temp_dir("source");
    let vault_root = temp_dir("vault");
    let target = temp_dir("target");

    // Source tree: two files sharing a full identical first chunk, a
    // zero-byte file, an empty directory, and a nested multi-chunk file.
    let head = vec![b'H'; CHUNK_SIZE_DEFAULT];
    let mut alpha = head.clone();
    alpha.extend_from_slice(b"alpha tail bytes\n");
    let mut beta = head.clone();
    beta.extend_from_slice(b"beta tail bytes\n");
    let big: Vec<u8> = (0..CHUNK_SIZE_DEFAULT as u64 * 3)
        .map(|i| (i % 251) as u8)
        .collect();
    write_file(source.join("alpha.txt"), &alpha);
    write_file(source.join("beta.txt"), &beta);
    write_file(source.join("zero.bin"), b"");
    fs::create_dir_all(source.join("empty_dir")).expect("create empty dir");
    write_file(source.join("nested/deep.bin"), &big);

    let vault = HistoryVault::open(&vault_root, CHUNK_SIZE_DEFAULT).expect("open vault");

    // Full snapshot, then an incremental one that only changes beta.txt.
    let full = vault
        .create_full_snapshot("snap-full", 1_000, &source, true)
        .expect("full snapshot");
    assert!(full.complete);
    assert_eq!(full.entries.len(), 5);

    let mut beta_changed = head;
    beta_changed.extend_from_slice(b"beta tail CHANGED\n");
    write_file(source.join("beta.txt"), &beta_changed);
    let inc = vault
        .create_incremental_snapshot("snap-inc", 2_000, "snap-full", &source, true)
        .expect("incremental snapshot");
    assert_eq!(
        inc.parent_snapshot_id.as_deref(),
        Some("snap-full"),
        "incremental snapshot must record its parent"
    );

    // Shared prefix chunks: the first chunk of alpha and beta must be the
    // same content revision (identical bytes) and deduplicated on disk.
    let alpha_chunks = chunk_ids_of(&full.entries, "alpha.txt");
    let beta_chunks = chunk_ids_of(&full.entries, "beta.txt");
    assert_eq!(alpha_chunks.first(), beta_chunks.first());

    // Restore: byte-for-byte identity plus empty-directory preservation.
    let written = vault
        .restore_snapshot_to("snap-full", &target)
        .expect("restore snapshot");
    assert_eq!(written, 5);
    let mut restored = Vec::new();
    list_files_recursive(&target, "", &mut restored);
    restored.sort();
    let names: Vec<String> = restored.iter().map(|(n, _)| n.clone()).collect();
    assert!(names.contains(&"alpha.txt".to_string()));
    assert!(names.contains(&"beta.txt".to_string()));
    assert!(names.contains(&"zero.bin".to_string()));
    assert!(names.contains(&"nested/deep.bin".to_string()));
    let alpha_restored = file_bytes(&restored, "alpha.txt");
    assert_eq!(alpha_restored, alpha);
    let deep_restored = file_bytes(&restored, "nested/deep.bin");
    assert_eq!(deep_restored, big);
    let zero_restored = file_bytes(&restored, "zero.bin");
    assert!(
        zero_restored.is_empty(),
        "zero-byte file must restore empty"
    );
    assert!(
        target.join("empty_dir").is_dir(),
        "empty directory must be recreated on restore"
    );

    // Failure 1: deleting one chunk file makes restore fail closed.
    let victim = alpha_chunks.first().expect("alpha has chunks");
    let victim_path = vault_root
        .join("chunks")
        .join(victim.strip_prefix("blake3:").unwrap());
    fs::remove_file(&victim_path).expect("remove chunk");
    let err = vault
        .restore_snapshot_to("snap-full", &target)
        .expect_err("restore must fail when a chunk is missing");
    assert!(
        err.contains("missing"),
        "error should mention missing chunk: {err}"
    );

    // Failure 2: an incomplete snapshot is never restorable and cannot
    // replace the complete restore point.
    let broken = vault
        .create_incremental_snapshot("snap-broken", 3_000, "snap-inc", &source, false)
        .expect("incomplete snapshot");
    assert!(!broken.complete);
    assert!(!vault
        .is_restorable("snap-broken")
        .expect("restorable check"));
    let err = vault
        .restore_snapshot_to("snap-broken", &target)
        .expect_err("incomplete snapshot must not be restorable");
    assert!(err.contains("not restorable"), "unexpected error: {err}");

    fs::remove_dir_all(&source).ok();
    fs::remove_dir_all(&vault_root).ok();
    fs::remove_dir_all(&target).ok();
}

/// Verifies that pin, expiry and unauthorized GC protect shared chunks and
/// that a pinned older snapshot restores 100% after authorized GC.
#[test]
fn retention_pin_expiry_and_unauthorized_gc_protect_shared_chunks() {
    let source = temp_dir("ret-source");
    let vault_root = temp_dir("ret-vault");
    let pinned_target = temp_dir("ret-pinned");

    // Old snapshot: file A (unique) plus a shared pattern file S.
    let shared_bytes = vec![b'S'; CHUNK_SIZE_DEFAULT * 2];
    let unique_a = vec![b'U'; CHUNK_SIZE_DEFAULT];
    write_file(source.join("a.txt"), &unique_a);
    write_file(source.join("s.txt"), &shared_bytes);

    let vault = HistoryVault::open(&vault_root, CHUNK_SIZE_DEFAULT).expect("open vault");
    let old = vault
        .create_full_snapshot("snap-old", 1_000, &source, true)
        .expect("old snapshot");
    // Pin the older snapshot; it must survive expiry.
    let pinned = vault.set_pin("snap-old", true).expect("pin");
    assert!(pinned.pinned);

    // New snapshot: S removed, A kept (shared), and new_only.bin added so
    // snap-new has a unique unpinned expired chunk to reclaim once expired.
    fs::remove_file(source.join("s.txt")).expect("remove s.txt");
    write_file(source.join("new_only.bin"), &vec![b'N'; CHUNK_SIZE_DEFAULT]);
    let new = vault
        .create_full_snapshot("snap-new", 2_000, &source, true)
        .expect("new snapshot");
    let old_ids: Vec<String> = all_chunk_ids(&old.entries);
    let new_ids: Vec<String> = all_chunk_ids(&new.entries);
    assert!(
        old_ids.iter().any(|id| !new_ids.contains(id)),
        "old snapshot must own at least one unique chunk"
    );

    // Unauthorized GC: deletes zero chunks, reclaims zero bytes.
    let policy = RetentionPolicy {
        max_age_secs: 500,
        quota_bytes: 1,
        dry_run_authorized: true,
    };
    let before: Vec<String> = chunk_files(&vault_root);
    let plan = vault
        .plan_or_run_gc(10_000, &policy, false)
        .expect("unauthorized gc");
    assert!(
        !plan.reclaimable_chunks.is_empty(),
        "GC must have candidates"
    );
    assert_eq!(plan.bytes_reclaimed, 0, "unauthorized GC reclaims nothing");
    let after: Vec<String> = chunk_files(&vault_root);
    assert_eq!(before, after, "unauthorized GC deletes zero chunk files");
    assert!(plan.quota_alert, "retained bytes must trip the low quota");

    // Authorized GC past expiry: only unpinned expired unique chunks go.
    let run = vault
        .plan_or_run_gc(10_000, &policy, true)
        .expect("authorized gc");
    assert!(
        run.reclaimable_bytes > 0,
        "expired unpinned unique chunks must be reclaimable"
    );
    assert!(
        run.bytes_reclaimed > 0 && run.bytes_reclaimed <= run.reclaimable_bytes,
        "reclaimed bytes must be positive and bounded by the plan"
    );
    // Every chunk referenced by the pinned old snapshot must survive.
    for id in &old_ids {
        let path = vault_root
            .join("chunks")
            .join(id.strip_prefix("blake3:").unwrap());
        assert!(
            path.exists(),
            "pinned snapshot chunk {} must survive GC",
            id
        );
    }
    let unique_old_ids: std::collections::BTreeSet<&String> = old_ids.iter().collect();
    assert!(
        run.protected_chunks >= unique_old_ids.len(),
        "pinned chunks counted"
    );
    assert!(run.protected_snapshots_intact);

    // The pinned older snapshot still restores 100% after GC.
    let written = vault
        .restore_snapshot_to("snap-old", &pinned_target)
        .expect("pinned snapshot restores");
    assert_eq!(written, old.entries.len());
    let mut restored = Vec::new();
    list_files_recursive(&pinned_target, "", &mut restored);
    restored.sort();
    assert_eq!(file_bytes(&restored, "a.txt"), unique_a);
    assert_eq!(file_bytes(&restored, "s.txt"), shared_bytes);

    fs::remove_dir_all(&source).ok();
    fs::remove_dir_all(&vault_root).ok();
    fs::remove_dir_all(&pinned_target).ok();
}

fn chunk_files(vault_root: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(vault_root.join("chunks"))
        .expect("read chunks dir")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

fn chunk_ids_of(
    entries: &[diff_local::history_store::SnapshotFileEntry],
    rel: &str,
) -> Vec<String> {
    entries
        .iter()
        .find(|e| e.rel_path == rel)
        .map(|e| e.chunk_ids.iter().map(|r| r.0.clone()).collect())
        .unwrap_or_default()
}

fn all_chunk_ids(entries: &[diff_local::history_store::SnapshotFileEntry]) -> Vec<String> {
    entries
        .iter()
        .flat_map(|e| e.chunk_ids.iter().map(|r| r.0.clone()))
        .collect()
}

fn file_bytes(files: &[(String, Vec<u8>)], rel: &str) -> Vec<u8> {
    files
        .iter()
        .find(|(name, _)| name == rel)
        .map(|(_, bytes)| bytes.clone())
        .unwrap_or_default()
}
