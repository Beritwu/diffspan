//! Stage 1 P0 coverage for the space organizer scope, undo and delta fixes.
//!
//! Covers:
//! * P0-05a: first open without prior sizes reports `history_insufficient`
//!   with zeroed deltas, while a supplied prior snapshot still produces real
//!   deltas. Snapshot waterfalls require at least two snapshots.
//! * P0-03: selective per-item undo restores only the selected quarantined
//!   items, preserves non-selected staged items and their journal state,
//!   pre-validates all targeted items before moving anything, supports an
//!   alternate restore root, and verifies file/directory restores bit-for-bit.
//! * P0-04: auto-protected work products (model/ML/creative/experiment
//!   artifacts) are blocked even beneath `cache/` or `target/`.
//! * P0-05b: keep/exclude/protected rules and root containment are
//!   re-evaluated in `select`, `prepare_quarantine` and `confirm_quarantine`,
//!   so locking a path between prepare and confirm blocks with zero writes.
//!
//! Isolation note: this test exercises the public
//! `diff_sdk::desktop_organizer_flows` surface in the worker copy only. The
//! snapshot-waterfall test requires the `directory` feature because
//! `diff_local` is an optional dependency.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use diff_sdk::desktop_organizer_flows::*;
use diff_sdk::ContentRevision;

/// Temporary directory removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    /// Create a fresh unique temporary directory.
    fn new(label: &str) -> Self {
        let unique = format!(
            "p0-05-organizer-{label}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        );
        let path = std::env::temp_dir().join(unique);
        fs::create_dir_all(&path).expect("temp dir must be creatable");
        Self(path)
    }

    /// Join a relative path onto the temp root.
    fn join(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Write one file, creating parent directories as needed.
fn write_file(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("parent directory must be creatable");
    }
    fs::write(path, bytes).expect("file must be writable");
}

/// Snapshot every regular file under `root` as sorted `(rel_path, bytes)`.
fn snapshot_tree(root: &Path) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    if !root.exists() {
        return out;
    }
    let mut stack = vec![root.to_path_buf()];
    while let Some(directory) = stack.pop() {
        for entry in fs::read_dir(&directory).expect("read_dir") {
            let entry = entry.expect("dir entry");
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else {
                let rel = path
                    .strip_prefix(root)
                    .expect("strip_prefix")
                    .to_string_lossy()
                    .into_owned();
                out.push((rel, fs::read(&path).expect("read file")));
            }
        }
    }
    out.sort();
    out
}

/// Current Unix time in seconds.
fn now_unix_seconds() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0),
    )
    .unwrap_or(0)
}

/// Find one candidate by relative path.
fn candidate_for(flow: &DesktopSpaceFlow, rel_path: &str) -> SpaceCandidate {
    flow.candidates()
        .expect("candidates")
        .iter()
        .find(|candidate| candidate.rel_path == rel_path)
        .cloned()
        .unwrap_or_else(|| panic!("missing candidate {rel_path}"))
}

/// Find one cache item by relative path.
fn cache_for(flow: &DesktopSpaceFlow, rel_path: &str) -> CacheItem {
    flow.caches()
        .expect("caches")
        .iter()
        .find(|item| item.rel_path == rel_path)
        .cloned()
        .unwrap_or_else(|| panic!("missing cache item {rel_path}"))
}

/// Find one journal record by relative path.
fn record_for(flow: &DesktopSpaceFlow, rel_path: &str) -> QuarantineJournalRecord {
    flow.journal_records()
        .iter()
        .find(|record| record.rel_path == rel_path)
        .cloned()
        .unwrap_or_else(|| panic!("missing journal record {rel_path}"))
}

/// Quarantine `paths` (already selected) through prepare + confirm.
fn quarantine_selected(flow: &mut DesktopSpaceFlow, expected: usize) {
    let plan = flow.prepare_quarantine().expect("prepare quarantine");
    assert_eq!(plan.items.len(), expected);
    let report = flow
        .confirm_quarantine(plan.manifest_digest.as_str())
        .expect("confirm quarantine");
    assert_eq!(report.quarantined.len(), expected);
}

// ---------------------------------------------------------------------------
// P0-05a: zero fake first-open growth & real snapshot waterfall
// ---------------------------------------------------------------------------

#[test]
fn first_open_without_prior_snapshot_reports_insufficient_history() {
    let temp = TempDir::new("delta");
    let root = temp.join("root");
    let quarantine = temp.join("quarantine");
    fs::create_dir_all(&root).expect("create root");

    let cache_bytes = b"cache-a-bytes";
    let note_bytes = b"alpha\nbeta\n";
    write_file(&root.join("cache/a.tmp"), cache_bytes);
    write_file(&root.join("drafts/note.md"), note_bytes);

    let config = DesktopSpaceConfig::new(root.clone(), quarantine.clone(), now_unix_seconds() + 60);
    let mut flow = DesktopSpaceFlow::open(config).expect("open space flow");

    let analysis = flow.analyze(None).expect("analyze without prior");
    assert!(analysis.history_insufficient);
    assert!(analysis.deltas.is_empty());
    assert_eq!(analysis.recent_delta_bytes, 0);
    assert_eq!(analysis.recent_added_bytes, 0);
    assert_eq!(analysis.recent_removed_bytes, 0);

    // Serialized analysis carries the new field and round-trips.
    let encoded = serde_json::to_string(&analysis).expect("encode analysis");
    assert!(encoded.contains("\"history_insufficient\":true"));
    let decoded: SpaceAnalysis = serde_json::from_str(&encoded).expect("decode analysis");
    assert_eq!(decoded, analysis);

    let export = flow.export().expect("export");
    assert_eq!(export.ui_summary.recent_delta_count, 0);
    assert_eq!(export.ui_summary.recent_delta_bytes, 0);
    assert_eq!(export.ui_summary.recent_added_bytes, 0);
    assert_eq!(export.ui_summary.recent_removed_bytes, 0);

    // Supplying prior sizes restores real delta computation unchanged.
    let mut prior = BTreeMap::new();
    prior.insert("drafts/note.md".to_string(), 5u64);
    prior.insert("cache/a.tmp".to_string(), cache_bytes.len() as u64);
    prior.insert("gone/old.tmp".to_string(), 40u64);
    let with_prior = flow.analyze(Some(&prior)).expect("analyze with prior");
    assert!(!with_prior.history_insufficient);
    let delta_for = |path: &str| -> SpaceDelta {
        with_prior
            .deltas
            .iter()
            .find(|delta| delta.rel_path == path)
            .cloned()
            .unwrap_or_else(|| panic!("missing delta {path}"))
    };
    let note_delta = delta_for("drafts/note.md");
    assert_eq!(note_delta.before_bytes, 5);
    assert_eq!(note_delta.after_bytes, note_bytes.len() as u64);
    assert_eq!(note_delta.delta_bytes, note_bytes.len() as i64 - 5);
    let removed_delta = delta_for("gone/old.tmp");
    assert_eq!(removed_delta.before_bytes, 40);
    assert_eq!(removed_delta.after_bytes, 0);
    assert_eq!(removed_delta.delta_bytes, -40);
    // Same-size file yields no delta.
    assert!(with_prior
        .deltas
        .iter()
        .all(|delta| delta.rel_path != "cache/a.tmp"));
    assert_eq!(
        with_prior.recent_added_bytes,
        u64::try_from(note_delta.delta_bytes).expect("positive delta")
    );
    assert_eq!(with_prior.recent_removed_bytes, 40);
    assert_eq!(with_prior.recent_delta_bytes, note_delta.delta_bytes - 40);
    assert_eq!(with_prior.deltas.len(), 2);
}

#[cfg(feature = "directory")]
#[test]
fn snapshot_waterfall_requires_two_snapshots_and_reconciles_real_history() {
    use diff_sdk::space_timeline::{TimedSnapshot, TimelineObject};

    fn object(path: &str, physical_id: u64, physical_bytes: u64) -> TimelineObject {
        TimelineObject {
            path: path.to_string(),
            physical_id,
            volume_id: 1,
            logical_bytes: physical_bytes,
            physical_bytes,
            content_revision: None,
            mtime_days: 0,
            unreadable: false,
        }
    }

    fn snapshot(day_index: i64, objects: Vec<TimelineObject>) -> TimedSnapshot {
        TimedSnapshot {
            day_index,
            objects,
            unreadable_bytes_hint: 0,
        }
    }

    let start = snapshot(0, vec![object("data/a.bin", 1, 100)]);
    let end = snapshot(
        1,
        vec![object("data/a.bin", 1, 100), object("data/b.bin", 2, 50)],
    );

    let empty: Vec<TimedSnapshot> = Vec::new();
    assert_eq!(compute_waterfall_from_snapshots(&empty), Ok((true, None)));
    assert_eq!(
        compute_waterfall_from_snapshots(std::slice::from_ref(&start)),
        Ok((true, None))
    );

    let (insufficient, waterfall) =
        compute_waterfall_from_snapshots(&[start.clone(), end.clone()]).expect("two snapshots");
    assert!(!insufficient);
    let waterfall = waterfall.expect("two snapshots must produce a waterfall");
    assert_eq!(waterfall.created_bytes, 50);
    assert_eq!(waterfall.grown_bytes, 0);
    assert_eq!(waterfall.confirmed_released_bytes, 0);
    assert_eq!(waterfall.net_known_delta_bytes, 50);

    let out_of_order = vec![snapshot(2, Vec::new()), snapshot(1, Vec::new())];
    assert!(compute_waterfall_from_snapshots(&out_of_order).is_err());
}

// ---------------------------------------------------------------------------
// P0-03: selective per-item undo, preflight, alternate root, tree restore
// ---------------------------------------------------------------------------

#[test]
fn selective_undo_restores_only_selected_items_and_preserves_others() {
    let temp = TempDir::new("selective-undo");
    let root = temp.join("root");
    let quarantine = temp.join("quarantine");
    fs::create_dir_all(&root).expect("create root");

    let a_bytes = b"cache-a-bytes";
    let b_bytes = b"cache-b-bytes-longer";
    let c_bytes = b"cache-c-bytes";
    write_file(&root.join("cache/a.tmp"), a_bytes);
    write_file(&root.join("cache/b.tmp"), b_bytes);
    write_file(&root.join("cache/c.tmp"), c_bytes);
    let initial_root = snapshot_tree(&root);

    let config = DesktopSpaceConfig::new(root.clone(), quarantine.clone(), now_unix_seconds() + 60);
    let mut flow = DesktopSpaceFlow::open(config).expect("open");
    flow.analyze(None).expect("analyze");
    assert_eq!(flow.select_all_reclaimable().expect("select all"), 3);
    quarantine_selected(&mut flow, 3);

    let staged_a = quarantine.join("quarantine/cache/a.tmp");
    let staged_b = quarantine.join("quarantine/cache/b.tmp");
    let staged_c = quarantine.join("quarantine/cache/c.tmp");
    assert!(staged_a.exists() && staged_b.exists() && staged_c.exists());
    assert!(!root.join("cache/a.tmp").exists());
    assert!(!root.join("cache/b.tmp").exists());
    assert!(!root.join("cache/c.tmp").exists());

    // Empty targets and unknown targets fail without touching disk.
    assert_eq!(
        flow.undo_quarantine_items(&[]),
        Err(DesktopSpaceError::NothingToUndo)
    );
    let staged_before = snapshot_tree(&quarantine);
    assert_eq!(
        flow.undo_quarantine_items(&["cache/missing.tmp".to_string()]),
        Err(DesktopSpaceError::NotCandidate(
            "cache/missing.tmp".to_string()
        ))
    );
    assert_eq!(
        flow.undo_quarantine_items(&["cache/b.tmp".to_string(), "cache/missing.tmp".to_string(),]),
        Err(DesktopSpaceError::NotCandidate(
            "cache/missing.tmp".to_string()
        ))
    );
    assert_eq!(snapshot_tree(&quarantine), staged_before);
    assert!(
        staged_b.exists(),
        "failed target validation must not move b"
    );
    assert_eq!(
        flow.undo_quarantine_items(&["../escape.tmp".to_string()]),
        Err(DesktopSpaceError::PathEscapesRoot(
            "../escape.tmp".to_string()
        ))
    );

    // Verification before undo reports false for non-undone records.
    assert_eq!(flow.verify_restored_file_or_tree("cache/b.tmp"), Ok(false));
    assert_eq!(
        flow.verify_restored_file_or_tree("cache/unknown.tmp"),
        Err(DesktopSpaceError::NotCandidate(
            "cache/unknown.tmp".to_string()
        ))
    );

    // Selective undo restores ONLY cache/b.tmp.
    let report = flow
        .undo_quarantine_items(&["cache/b.tmp".to_string()])
        .expect("selective undo");
    assert!(report.all_verified);
    assert_eq!(report.restored.len(), 1);
    assert_eq!(report.restored[0].rel_path, "cache/b.tmp");
    assert_eq!(report.restored[0].bytes, b_bytes.len() as u64);
    assert!(report.restored[0].verified);
    assert_eq!(report.total_bytes, b_bytes.len() as u64);

    assert_eq!(
        fs::read(root.join("cache/b.tmp")).expect("restored b"),
        b_bytes
    );
    assert!(!root.join("cache/a.tmp").exists());
    assert!(!root.join("cache/c.tmp").exists());
    assert!(staged_a.exists(), "a must remain staged");
    assert!(!staged_b.exists(), "b must leave staging");
    assert!(staged_c.exists(), "c must remain staged");

    let record_a = record_for(&flow, "cache/a.tmp");
    let record_b = record_for(&flow, "cache/b.tmp");
    let record_c = record_for(&flow, "cache/c.tmp");
    assert!(!record_a.undone);
    assert!(record_b.undone);
    assert!(!record_c.undone);

    assert_eq!(
        candidate_for(&flow, "cache/a.tmp").status,
        SpaceCandidateStatus::Quarantined
    );
    assert_eq!(
        candidate_for(&flow, "cache/b.tmp").status,
        SpaceCandidateStatus::Restored
    );
    assert_eq!(
        candidate_for(&flow, "cache/c.tmp").status,
        SpaceCandidateStatus::Quarantined
    );
    let export = flow.export().expect("export after selective undo");
    assert_eq!(export.ui_summary.quarantined_count, 2);
    assert_eq!(
        export.ui_summary.quarantined_bytes,
        a_bytes.len() as u64 + c_bytes.len() as u64
    );
    assert_eq!(export.ui_summary.selectable_count, 0);

    // Post-restore verification detects tampering.
    assert_eq!(flow.verify_restored_file_or_tree("cache/b.tmp"), Ok(true));
    write_file(&root.join("cache/b.tmp"), b"tampered");
    assert_eq!(flow.verify_restored_file_or_tree("cache/b.tmp"), Ok(false));
    write_file(&root.join("cache/b.tmp"), b_bytes);
    assert_eq!(flow.verify_restored_file_or_tree("cache/b.tmp"), Ok(true));
    // Already-undone target has no active record.
    assert_eq!(
        flow.undo_quarantine_items(&["cache/b.tmp".to_string()]),
        Err(DesktopSpaceError::NotCandidate("cache/b.tmp".to_string()))
    );

    // Pre-validation is all-or-nothing: an occupied target blocks the batch.
    write_file(&root.join("cache/a.tmp"), b"occupied");
    let staged_before = snapshot_tree(&quarantine);
    let root_before = snapshot_tree(&root);
    assert_eq!(
        flow.undo_quarantine_items(&["cache/a.tmp".to_string(), "cache/c.tmp".to_string(),]),
        Err(DesktopSpaceError::RestoreTargetOccupied(
            "cache/a.tmp".to_string()
        ))
    );
    assert_eq!(snapshot_tree(&quarantine), staged_before);
    assert_eq!(snapshot_tree(&root), root_before);
    assert!(!record_for(&flow, "cache/a.tmp").undone);
    assert!(!record_for(&flow, "cache/c.tmp").undone);
    fs::remove_file(root.join("cache/a.tmp")).expect("remove occupied");

    // undo_last_quarantine still restores all remaining active records.
    let remaining = flow
        .undo_last_quarantine()
        .expect("undo remaining active records");
    assert!(remaining.all_verified);
    assert_eq!(remaining.restored.len(), 2);
    assert!(remaining
        .restored
        .iter()
        .all(|item| item.verified && item.rel_path != "cache/b.tmp"));
    assert_eq!(
        snapshot_tree(&root),
        initial_root,
        "all three originals must be restored bit-for-bit"
    );
    assert!(flow.journal_records().iter().all(|record| record.undone));
    assert_eq!(flow.verify_restored_file_or_tree("cache/a.tmp"), Ok(true));
    assert_eq!(flow.verify_restored_file_or_tree("cache/c.tmp"), Ok(true));
    assert_eq!(
        flow.undo_last_quarantine(),
        Err(DesktopSpaceError::NothingToUndo)
    );
}

#[test]
fn selective_undo_preflight_rejects_missing_staged_before_any_move() {
    let temp = TempDir::new("preflight-undo");
    let root = temp.join("root");
    let quarantine = temp.join("quarantine");
    fs::create_dir_all(&root).expect("create root");
    write_file(&root.join("cache/x.tmp"), b"x-bytes");
    write_file(&root.join("cache/y.tmp"), b"y-bytes");

    let config = DesktopSpaceConfig::new(root.clone(), quarantine.clone(), now_unix_seconds() + 60);
    let mut flow = DesktopSpaceFlow::open(config).expect("open");
    flow.analyze(None).expect("analyze");
    assert_eq!(flow.select_all_reclaimable().expect("select all"), 2);
    quarantine_selected(&mut flow, 2);

    let staged_x = quarantine.join("quarantine/cache/x.tmp");
    let staged_y = quarantine.join("quarantine/cache/y.tmp");
    fs::remove_file(&staged_x).expect("remove staged x");

    let root_before = snapshot_tree(&root);
    let staged_before = snapshot_tree(&quarantine);
    let error = flow
        .undo_quarantine_items(&["cache/x.tmp".to_string(), "cache/y.tmp".to_string()])
        .expect_err("missing staged bytes must fail verification");
    assert!(
        matches!(error, DesktopSpaceError::VerificationFailed(_)),
        "unexpected error: {error:?}"
    );
    assert_eq!(snapshot_tree(&root), root_before);
    assert_eq!(snapshot_tree(&quarantine), staged_before);
    assert!(
        staged_y.exists(),
        "y must stay staged after x preflight failure"
    );
    assert!(!record_for(&flow, "cache/x.tmp").undone);
    assert!(!record_for(&flow, "cache/y.tmp").undone);

    // Non-selected selective undo still works.
    let report = flow
        .undo_quarantine_items(&["cache/y.tmp".to_string()])
        .expect("restore y");
    assert!(report.all_verified);
    assert_eq!(report.restored.len(), 1);
    assert_eq!(fs::read(root.join("cache/y.tmp")).expect("y"), b"y-bytes");
    assert!(record_for(&flow, "cache/y.tmp").undone);
}

#[test]
fn undo_quarantine_items_with_alternate_root_restores_elsewhere() {
    let temp = TempDir::new("alternate-undo");
    let root = temp.join("root");
    let quarantine = temp.join("quarantine");
    let alternate = temp.join("alternate");
    fs::create_dir_all(&root).expect("create root");
    let x_bytes = b"x-original-bytes";
    let y_bytes = b"y-original-bytes";
    write_file(&root.join("cache/x.tmp"), x_bytes);
    write_file(&root.join("cache/y.tmp"), y_bytes);

    let config = DesktopSpaceConfig::new(root.clone(), quarantine.clone(), now_unix_seconds() + 60);
    let mut flow = DesktopSpaceFlow::open(config).expect("open");
    flow.analyze(None).expect("analyze");
    flow.select("cache/x.tmp").expect("select x");
    quarantine_selected(&mut flow, 1);

    let staged_x = quarantine.join("quarantine/cache/x.tmp");
    // Occupy the original path after quarantine.
    write_file(&root.join("cache/x.tmp"), b"occupied-original");
    assert_eq!(
        flow.undo_quarantine_items(&["cache/x.tmp".to_string()]),
        Err(DesktopSpaceError::RestoreTargetOccupied(
            "cache/x.tmp".to_string()
        ))
    );
    assert!(staged_x.exists());

    let report = flow
        .undo_quarantine_items_with_alternate(&["cache/x.tmp".to_string()], Some(&alternate))
        .expect("alternate restore");
    assert!(report.all_verified);
    assert_eq!(report.restored.len(), 1);
    assert_eq!(report.restored[0].rel_path, "cache/x.tmp");
    assert_eq!(
        fs::read(alternate.join("cache/x.tmp")).expect("alternate x"),
        x_bytes
    );
    assert_eq!(
        fs::read(root.join("cache/x.tmp")).expect("occupied original untouched"),
        b"occupied-original"
    );
    assert!(!staged_x.exists());
    assert!(record_for(&flow, "cache/x.tmp").undone);
    // Verification follows the actual restore destination.
    assert_eq!(flow.verify_restored_file_or_tree("cache/x.tmp"), Ok(true));

    // Alternate destination must itself be free.
    flow.select("cache/y.tmp").expect("select y");
    quarantine_selected(&mut flow, 1);
    let staged_y = quarantine.join("quarantine/cache/y.tmp");
    write_file(&alternate.join("cache/y.tmp"), b"alternate-occupied");
    assert_eq!(
        flow.undo_quarantine_items_with_alternate(&["cache/y.tmp".to_string()], Some(&alternate)),
        Err(DesktopSpaceError::RestoreTargetOccupied(
            "cache/y.tmp".to_string()
        ))
    );
    assert!(staged_y.exists());
    assert!(!record_for(&flow, "cache/y.tmp").undone);

    // Without an alternate root the same item restores to the original root.
    let original_undo = flow
        .undo_quarantine_items(&["cache/y.tmp".to_string()])
        .expect("original restore of y");
    assert!(original_undo.all_verified);
    assert_eq!(fs::read(root.join("cache/y.tmp")).expect("y"), y_bytes);
    assert_eq!(
        fs::read(alternate.join("cache/y.tmp")).expect("alternate y untouched"),
        b"alternate-occupied"
    );
    assert_eq!(flow.verify_restored_file_or_tree("cache/y.tmp"), Ok(true));
}

#[test]
fn undo_restores_directory_tree_and_verifies_recursively() {
    let temp = TempDir::new("tree-undo");
    let root = temp.join("root");
    let quarantine = temp.join("quarantine");
    fs::create_dir_all(&root).expect("create root");
    write_file(&root.join("keep.txt"), b"keep");

    // Stage a directory tree under the quarantine items directory.
    let staged_root = quarantine.join("quarantine/projects/bundle");
    write_file(&staged_root.join("alpha.txt"), b"alpha");
    write_file(&staged_root.join("nested/beta.bin"), b"beta-beta");
    fs::create_dir_all(staged_root.join("empty")).expect("empty dir");

    let total_bytes = b"alpha".len() as u64 + b"beta-beta".len() as u64;
    let journal_path = quarantine.join("journal/quarantine-journal.json");
    let legacy_journal = serde_json::json!({
        "schema_version": DESKTOP_SPACE_SCHEMA_VERSION,
        "records": [{
            "rel_path": "projects/bundle",
            "quarantine_rel": "projects/bundle",
            "source_root": fs::canonicalize(&root).unwrap_or_else(|_| root.clone()).to_string_lossy(),
            "bytes": total_bytes,
            "original_revision": ContentRevision::of_bytes(b"directory-record").to_string(),
            "undone": false
        }]
    });
    write_file(&journal_path, legacy_journal.to_string().as_bytes());

    let config = DesktopSpaceConfig::new(root.clone(), quarantine.clone(), now_unix_seconds());
    let mut flow = DesktopSpaceFlow::open(config).expect("open with preexisting journal");
    assert_eq!(flow.journal_records().len(), 1);
    assert_eq!(
        flow.verify_restored_file_or_tree("projects/bundle"),
        Ok(false)
    );
    assert_eq!(
        flow.verify_restored_file_or_tree("projects/missing"),
        Err(DesktopSpaceError::NotCandidate(
            "projects/missing".to_string()
        ))
    );

    // E8 fail-closed: a legacy directory record without a tree manifest is not restorable.
    assert!(matches!(
        flow.undo_quarantine_items(&["projects/bundle".to_string()]),
        Err(DesktopSpaceError::VerificationFailed(_))
    ));
    assert!(!root.join("projects/bundle").exists());
    assert!(staged_root.is_dir());
    assert_eq!(
        fs::read(staged_root.join("alpha.txt")).expect("staged alpha"),
        b"alpha"
    );
    assert_eq!(
        fs::read(staged_root.join("nested/beta.bin")).expect("staged beta"),
        b"beta-beta"
    );
    assert!(staged_root.join("empty").is_dir());
    let legacy_record = record_for(&flow, "projects/bundle");
    assert!(!legacy_record.undone);
    assert!(legacy_record.tree_manifest.is_none());

    // Unverified export remains available even when verified restore is refused.
    let export_root = temp.join("unverified_export/bundle");
    let export_report = flow
        .save_unverified_copy_to("projects/bundle", &export_root)
        .expect("unverified copy of staged directory");
    assert!(!export_report.verified_against_original);
    assert!(export_report.is_dir);
    assert_eq!(
        fs::read(export_root.join("alpha.txt")).expect("exported alpha"),
        b"alpha"
    );
    assert_eq!(
        fs::read(export_root.join("nested/beta.bin")).expect("exported beta"),
        b"beta-beta"
    );
    assert!(export_root.join("empty").is_dir());
    assert!(!root.join("projects/bundle").exists());
    assert!(staged_root.is_dir());
    let unchanged_record = record_for(&flow, "projects/bundle");
    assert!(!unchanged_record.undone);
    assert!(unchanged_record.tree_manifest.is_none());
    let persisted = serde_json::from_str::<serde_json::Value>(
        &fs::read_to_string(&journal_path).expect("read legacy journal"),
    )
    .expect("parse legacy journal");
    let persisted_record = &persisted["records"][0];
    assert_eq!(persisted_record["undone"], serde_json::json!(false));
    assert!(persisted_record["tree_manifest"].is_null());

    drop(flow);

    // A complete, sorted manifest allows verified directory restoration.
    let valid_journal = serde_json::json!({
        "schema_version": DESKTOP_SPACE_SCHEMA_VERSION,
        "records": [{
            "rel_path": "projects/bundle",
            "quarantine_rel": "projects/bundle",
            "bytes": total_bytes,
            "original_revision": null,
            "tree_manifest": [
                {
                    "rel_path": "alpha.txt",
                    "is_dir": false,
                    "bytes": 5,
                    "content_revision": ContentRevision::of_bytes(b"alpha").to_string()
                },
                {
                    "rel_path": "empty",
                    "is_dir": true,
                    "bytes": 0,
                    "content_revision": ContentRevision::of_bytes(&[]).to_string()
                },
                {
                    "rel_path": "nested",
                    "is_dir": true,
                    "bytes": 0,
                    "content_revision": ContentRevision::of_bytes(&[]).to_string()
                },
                {
                    "rel_path": "nested/beta.bin",
                    "is_dir": false,
                    "bytes": 9,
                    "content_revision": ContentRevision::of_bytes(b"beta-beta").to_string()
                }
            ],
            "source_root": fs::canonicalize(&root).unwrap_or_else(|_| root.clone()).to_string_lossy(),
            "undone": false
        }]
    });
    write_file(&journal_path, valid_journal.to_string().as_bytes());

    let mut flow = DesktopSpaceFlow::open(DesktopSpaceConfig::new(
        root.clone(),
        quarantine.clone(),
        now_unix_seconds(),
    ))
    .expect("reopen with complete tree manifest");

    let report = flow
        .undo_quarantine_items(&["projects/bundle".to_string()])
        .expect("directory tree undo");
    assert!(report.all_verified);
    assert_eq!(report.restored.len(), 1);
    assert_eq!(report.restored[0].rel_path, "projects/bundle");
    assert_eq!(report.restored[0].bytes, total_bytes);
    assert!(report.restored[0].verified);
    assert_eq!(report.total_bytes, total_bytes);

    let restored_root = root.join("projects/bundle");
    assert_eq!(
        fs::read(restored_root.join("alpha.txt")).expect("alpha"),
        b"alpha"
    );
    assert_eq!(
        fs::read(restored_root.join("nested/beta.bin")).expect("beta"),
        b"beta-beta"
    );
    assert!(restored_root.join("empty").is_dir(), "empty dir preserved");
    assert!(!quarantine.join("quarantine/projects/bundle").exists());
    let record = record_for(&flow, "projects/bundle");
    assert!(record.undone);
    assert!(record
        .tree_manifest
        .as_ref()
        .is_some_and(|entries| !entries.is_empty()));
    assert_eq!(
        flow.verify_restored_file_or_tree("projects/bundle"),
        Ok(true)
    );

    // The persisted tree manifest verifies the restored tree after reopen.
    let reopened = DesktopSpaceFlow::open(DesktopSpaceConfig::new(
        root.clone(),
        quarantine.clone(),
        now_unix_seconds(),
    ))
    .expect("reopen flow with persisted journal");
    assert!(reopened
        .journal_records()
        .iter()
        .all(|record| record.undone && record.tree_manifest.is_some()));
    assert_eq!(
        reopened.verify_restored_file_or_tree("projects/bundle"),
        Ok(true)
    );

    // Tampered bytes, missing files and extra files all fail verification.
    write_file(&restored_root.join("alpha.txt"), b"ALPHA");
    assert_eq!(
        flow.verify_restored_file_or_tree("projects/bundle"),
        Ok(false)
    );
    write_file(&restored_root.join("alpha.txt"), b"alpha");
    assert_eq!(
        flow.verify_restored_file_or_tree("projects/bundle"),
        Ok(true)
    );
    fs::remove_file(restored_root.join("nested/beta.bin")).expect("remove beta");
    assert_eq!(
        flow.verify_restored_file_or_tree("projects/bundle"),
        Ok(false)
    );
    write_file(&restored_root.join("nested/beta.bin"), b"beta-beta");
    write_file(&restored_root.join("extra.txt"), b"extra");
    assert_eq!(
        flow.verify_restored_file_or_tree("projects/bundle"),
        Ok(false)
    );

    // No active records remain.
    assert_eq!(
        flow.undo_quarantine_items(&["projects/bundle".to_string()]),
        Err(DesktopSpaceError::NotCandidate(
            "projects/bundle".to_string()
        ))
    );
}

// ---------------------------------------------------------------------------
// P0-04: automatic work-product protection
// ---------------------------------------------------------------------------

#[test]
fn auto_protected_work_products_are_blocked_even_under_cache() {
    // Helper-level coverage of every protected extension/directory.
    for path in [
        "x/file.safetensors",
        "x/a.gguf",
        "x/a.ckpt",
        "x/a.pt",
        "x/a.pth",
        "x/a.onnx",
        "x/a.tflite",
        "x/a.mar",
        "x/a.psd",
        "x/a.ai",
        "x/a.fig",
        "x/a.sketch",
        "x/a.blend",
        "x/a.xcf",
        "x/a.raw",
        "x/a.dng",
        "x/a.prproj",
        "x/a.aep",
        "cache/events.out.tfevents.12345",
        "cache/metrics.json",
        "cache/models/model.bin",
        "cache/weights/w.bin",
        "cache/checkpoints/c",
        "cache/experiments/e.txt",
        "cache/runs/r.log",
        "cache/renders/r.png",
        "cache/exports/e.zip",
        "cache/outputs/o.txt",
        "cache/Models/upper.txt",
        "cache/WEIGHTS.SAFETENSORS",
        "drafts/note.md",
        "src/main.rs",
        "docs/report.pdf",
        "scripts/tool.py",
        "web/app.ts",
        "config/app.json",
        "Cargo.toml",
        "cad/plan.dwg",
        "docs/spec.docx",
        "docs/budget.xlsx",
        "docs/deck.pptx",
        "cache/logo.png",
        "target/debug/clip.mp4",
        "build/app.rs",
        "dist/spec.json",
        "tmp/draft.dwg",
        "target/debug/report.pdf",
    ] {
        assert!(
            is_protected_work_product_rel_path(path),
            "{path} must be auto-protected"
        );
    }
    for path in [
        "cache/ordinary.tmp",
        "cache/model.bin",
        ".mypy_cache/3.12/metadata.json",
        "node_modules/.cache/babel-loader/abc.json",
        "target/debug/.fingerprint/pkg/dep-lib.json",
        "node_modules/lodash/index.js",
    ] {
        assert!(
            !is_protected_work_product_rel_path(path),
            "{path} must not be auto-protected"
        );
    }

    let temp = TempDir::new("auto-protect");
    let root = temp.join("root");
    let quarantine = temp.join("quarantine");
    fs::create_dir_all(&root).expect("create root");

    let protected = [
        "cache/weights.safetensors",
        "cache/design.psd",
        "cache/drawing.fig",
        "cache/scene.blend",
        "cache/models/model.bin",
        "cache/events.out.tfevents.12345",
        "cache/metrics.json",
        "cache/outputs/result.txt",
        "target/cache/model.gguf",
    ];
    for (index, path) in protected.iter().enumerate() {
        let path = *path;
        write_file(
            &root.join(path),
            format!("protected-content-{index}").as_bytes(),
        );
    }
    write_file(&root.join("cache/ordinary.tmp"), b"ordinary-cache-bytes");
    write_file(&root.join("models/big.gguf"), &vec![b'M'; 3000]);

    let mut config =
        DesktopSpaceConfig::new(root.clone(), quarantine.clone(), now_unix_seconds() + 60);
    config.large_file_threshold_bytes = 1024;
    let mut flow = DesktopSpaceFlow::open(config).expect("open");
    let analysis = flow.analyze(None).expect("analyze");

    for path in protected {
        let candidate = candidate_for(&flow, path);
        assert_eq!(
            candidate.block_reason,
            Some(SpaceBlockReason::Protected),
            "{path} candidate must be protected"
        );
        assert!(!candidate.reclaimable, "{path} must not be reclaimable");
        let cache = cache_for(&flow, path);
        assert_eq!(
            cache.block_reason,
            Some(SpaceBlockReason::Protected),
            "{path} cache entry must be protected"
        );
        assert!(!cache.reclaimable);
        assert_eq!(
            flow.select(path),
            Err(DesktopSpaceError::Blocked {
                rel_path: path.to_string(),
                reason: SpaceBlockReason::Protected,
            }),
            "{path} selection must be blocked"
        );
    }

    let ordinary = candidate_for(&flow, "cache/ordinary.tmp");
    assert_eq!(ordinary.block_reason, None);
    assert!(ordinary.reclaimable);
    assert!(cache_for(&flow, "cache/ordinary.tmp").reclaimable);
    flow.select("cache/ordinary.tmp")
        .expect("ordinary cache file remains selectable");

    let large = analysis
        .large_files
        .iter()
        .find(|item| item.rel_path == "models/big.gguf")
        .cloned()
        .expect("large protected work product must be surfaced");
    assert_eq!(large.block_reason, Some(SpaceBlockReason::Protected));
    assert_eq!(
        flow.select("models/big.gguf"),
        Err(DesktopSpaceError::NotCandidate(
            "models/big.gguf".to_string()
        ))
    );

    // Reclaimable totals exclude every protected work product.
    assert_eq!(
        analysis.reclaimable_max_bytes,
        b"ordinary-cache-bytes".len() as u64
    );
    assert_eq!(
        analysis.reclaimable_min_bytes, 0,
        "no duplicate copies are reclaimable"
    );
}

// ---------------------------------------------------------------------------
// P0-05b: dynamic scope rules and preflight/confirm enforcement
// ---------------------------------------------------------------------------

#[test]
fn dynamic_keep_path_after_prepare_blocks_confirm_with_zero_writes() {
    let temp = TempDir::new("dynamic-keep");
    let root = temp.join("root");
    let quarantine = temp.join("quarantine");
    fs::create_dir_all(&root).expect("create root");
    write_file(&root.join("cache/lock.tmp"), b"lock-bytes");
    let root_before = snapshot_tree(&root);

    let config = DesktopSpaceConfig::new(root.clone(), quarantine.clone(), now_unix_seconds() + 60);
    let mut flow = DesktopSpaceFlow::open(config).expect("open");
    flow.analyze(None).expect("analyze");
    flow.select("cache/lock.tmp").expect("select lock");
    let plan = flow.prepare_quarantine().expect("prepare plan");
    assert_eq!(plan.items.len(), 1);
    assert!(!quarantine.exists(), "prepare must not write");

    // Lock the file between prepare and confirm.
    flow.add_keep_path("cache/lock.tmp");
    let refreshed = candidate_for(&flow, "cache/lock.tmp");
    assert_eq!(refreshed.block_reason, Some(SpaceBlockReason::Keep));
    assert!(!refreshed.reclaimable);
    assert_eq!(
        flow.confirm_quarantine(plan.manifest_digest.as_str()),
        Err(DesktopSpaceError::Blocked {
            rel_path: "cache/lock.tmp".to_string(),
            reason: SpaceBlockReason::Keep,
        })
    );
    assert_eq!(
        snapshot_tree(&root),
        root_before,
        "blocked confirm must not move any file"
    );
    assert!(
        !quarantine.exists(),
        "blocked confirm must not create quarantine or journal storage"
    );
    assert!(flow.journal_records().is_empty());

    // Select and prepare also re-evaluate the new rule.
    assert_eq!(
        flow.select("cache/lock.tmp"),
        Err(DesktopSpaceError::Blocked {
            rel_path: "cache/lock.tmp".to_string(),
            reason: SpaceBlockReason::Keep,
        })
    );
    assert_eq!(
        flow.prepare_quarantine(),
        Err(DesktopSpaceError::Blocked {
            rel_path: "cache/lock.tmp".to_string(),
            reason: SpaceBlockReason::Keep,
        })
    );

    // Clearing the rule allows a fresh prepare + confirm to succeed.
    flow.update_config_rules(Vec::new(), Vec::new(), Vec::new());
    assert!(candidate_for(&flow, "cache/lock.tmp").reclaimable);
    flow.select("cache/lock.tmp").expect("reselect lock");
    quarantine_selected(&mut flow, 1);
    assert!(!root.join("cache/lock.tmp").exists());
    assert!(quarantine.join("quarantine/cache/lock.tmp").exists());
}

#[test]
fn dynamic_exclude_protected_and_escape_rules_are_revalidated_everywhere() {
    let temp = TempDir::new("dynamic-rules");
    let root = temp.join("root");
    let quarantine = temp.join("quarantine");
    fs::create_dir_all(&root).expect("create root");
    write_file(&root.join("cache/e.tmp"), b"exclude-bytes");
    write_file(&root.join("cache/p.tmp"), b"protected-bytes");
    let root_before = snapshot_tree(&root);

    let config = DesktopSpaceConfig::new(root.clone(), quarantine.clone(), now_unix_seconds() + 60);
    let mut flow = DesktopSpaceFlow::open(config).expect("open");
    flow.analyze(None).expect("analyze");

    // Escaping selection is rejected and escaping rules are ignored.
    assert_eq!(
        flow.select("../escape.tmp"),
        Err(DesktopSpaceError::NotCandidate("../escape.tmp".to_string()))
    );
    flow.add_keep_path("../escape.tmp");
    assert!(flow.config().keep_paths.is_empty());

    // Exclude added after select blocks prepare.
    flow.select("cache/e.tmp").expect("select e");
    flow.add_exclude_path("cache/e.tmp");
    let cached = candidate_for(&flow, "cache/e.tmp");
    assert_eq!(cached.block_reason, Some(SpaceBlockReason::Exclude));
    assert!(!cached.reclaimable);
    assert_eq!(
        flow.prepare_quarantine(),
        Err(DesktopSpaceError::Blocked {
            rel_path: "cache/e.tmp".to_string(),
            reason: SpaceBlockReason::Exclude,
        })
    );

    // Protected prefix replacement blocks select.
    flow.update_config_rules(
        Vec::new(),
        Vec::new(),
        vec!["cache".to_string(), "../ignored".to_string()],
    );
    assert_eq!(flow.config().protected_prefixes, vec!["cache".to_string()]);
    assert_eq!(
        flow.select("cache/e.tmp"),
        Err(DesktopSpaceError::Blocked {
            rel_path: "cache/e.tmp".to_string(),
            reason: SpaceBlockReason::Protected,
        })
    );

    // Clear rules, prepare, then add a protected prefix before confirm.
    flow.update_config_rules(Vec::new(), Vec::new(), Vec::new());
    flow.select("cache/e.tmp").expect("reselect e");
    let plan = flow.prepare_quarantine().expect("prepare e");
    flow.add_protected_prefix("cache/e.tmp");
    assert_eq!(
        flow.confirm_quarantine(plan.manifest_digest.as_str()),
        Err(DesktopSpaceError::Blocked {
            rel_path: "cache/e.tmp".to_string(),
            reason: SpaceBlockReason::Protected,
        })
    );
    assert_eq!(snapshot_tree(&root), root_before);
    assert!(!quarantine.exists());

    // Clearing the rules restores ordinary reclaimability for unrelated
    // cache files.
    flow.update_config_rules(Vec::new(), Vec::new(), Vec::new());
    assert!(flow.config().protected_prefixes.is_empty());
    assert!(candidate_for(&flow, "cache/p.tmp").reclaimable);
    assert!(candidate_for(&flow, "cache/e.tmp").reclaimable);
}

#[test]
fn p4a_1_desktop_space_flow_uses_unified_agent_junk_rules_and_guards_work_products() {
    let temp = TempDir::new("p4a1-unified-junk");
    let root = temp.join("root");
    let quarantine = temp.join("quarantine");
    fs::create_dir_all(&root).expect("create root");

    let config = DesktopSpaceConfig::new(root.clone(), quarantine.clone(), now_unix_seconds() + 60);
    for name in [
        ".venv",
        "node_modules",
        "target",
        "dist",
        "build",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".turbo",
        ".pnpm-store",
        "pnpm-store",
        "npm-cache",
        "cmake-build-debug",
        "cmake-build-release",
        "tmp",
        "temp",
        ".tmp",
        ".pytest_tmp",
    ] {
        assert!(
            config
                .cache_dir_names
                .iter()
                .any(|dir| dir.as_str() == name),
            "{name} must be an authoritative agent junk directory"
        );
    }

    let rebuildable = [
        "target/debug/deps/foo.d",
        ".mypy_cache/3.12/metadata.json",
        "node_modules/.cache/babel/abc.json",
        ".next/cache/chunk.bin",
        "win-unpacked/temp.bin",
        "test-sandbox-1/blob.dat",
        "cmake-build-debug/app.o",
    ];
    let work_products = [
        "target/debug/report.pdf",
        "build/app.rs",
        "dist/spec.json",
        "tmp/draft.dwg",
        "cache/logo.png",
        "target/debug/clip.mp4",
    ];

    for path in rebuildable.iter().chain(work_products.iter()) {
        let full = root.join(*path);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("create parent dir");
        }
        fs::write(&full, format!("payload-{path}").as_bytes()).expect("write fixture file");
    }

    let mut flow = DesktopSpaceFlow::open(config).expect("open desktop space flow");
    flow.analyze(None).expect("analyze desktop space");

    for path in rebuildable {
        let candidate = candidate_for(&flow, path);
        assert_eq!(
            candidate.block_reason, None,
            "{path} must be reclaimable junk"
        );
        assert!(candidate.reclaimable, "{path} must be reclaimable");

        let cache = cache_for(&flow, path);
        assert_eq!(
            cache.block_reason, None,
            "{path} must have a reclaimable cache entry"
        );
        assert!(cache.reclaimable, "{path} cache entry must be reclaimable");
    }

    for path in work_products {
        {
            let candidate = candidate_for(&flow, path);
            assert_eq!(
                candidate.block_reason,
                Some(SpaceBlockReason::Protected),
                "{path} must be auto-protected"
            );
            assert!(!candidate.reclaimable, "{path} must not be reclaimable");

            let cache = cache_for(&flow, path);
            assert_eq!(
                cache.block_reason,
                Some(SpaceBlockReason::Protected),
                "{path} must have an auto-protected cache entry"
            );
            assert!(
                !cache.reclaimable,
                "{path} cache entry must not be reclaimable"
            );
        }
        assert_eq!(
            flow.select(path),
            Err(DesktopSpaceError::Blocked {
                rel_path: path.to_string(),
                reason: SpaceBlockReason::Protected,
            })
        );
    }
}
