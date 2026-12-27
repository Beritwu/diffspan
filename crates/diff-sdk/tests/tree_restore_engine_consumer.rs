//! Consumer integration tests for `diff_sdk::tree_restore_engine`.
//!
//! These tests exercise the real producer (`preview_restore`,
//! `execute_staged_restore`, `detect_renames_between_generations`) through
//! its two required consumer contracts, exactly as an SDK caller would:
//!
//! * `restore_preview_exposes_missing_originals_case_conflicts_and_overwrite_blocks`
//!   — a full-tree preview over a destination with an accidental overwrite
//!   (newer edit), an accidental delete, a case-collision pair and
//!   unrepresentable metadata reports every hazard, blocks the overwrite
//!   without authorization, and proceeds when explicit authorization is
//!   given. Failure scenario: the same destination without authorization
//!   must be blocked, and an incomplete snapshot generation must be refused
//!   outright.
//! * `staged_restore_handles_cjk_empty_dirs_interrupts_resume_and_reconciles_exact_bytes`
//!   — a staged restore of a CJK/Unicode tree with empty directories, a
//!   renamed file across two snapshot generations, symlink metadata and a
//!   power-loss interruption; the resumed run reads back exact bytes and the
//!   independent final scan verifies completion. Failure scenario: injected
//!   staged corruption makes read-back fail and the run never claims
//!   completion.
//!
//! Everything runs inside a unique directory under `std::env::temp_dir()`
//! that is removed on drop; no external crates and no network access.
//!
//! NOTE: this test imports `diff_sdk::tree_restore_engine::*` directly per
//! the node contract. `crates/diff-sdk/src/lib.rs` is outside this node's
//! allowlist and does not yet declare `pub mod tree_restore_engine;`; the
//! integrator must add that declaration for this file to compile.

#![forbid(unsafe_code)]

use diff_core::ContentRevision;
use diff_sdk::tree_restore_engine::*;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

// ---------------------------------------------------------------------------
// Temp-directory harness (cleaned on drop)
// ---------------------------------------------------------------------------

struct TempRoot {
    path: PathBuf,
}

impl TempRoot {
    fn new(tag: &str) -> Self {
        let mut path = std::env::temp_dir();
        let unique = format!(
            "tree_restore_consumer_{tag}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        path.push(unique);
        std::fs::create_dir_all(&path).expect("create temp root");
        Self { path }
    }

    fn join(&self, rel: &str) -> PathBuf {
        self.path.join(rel)
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn write_file(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("create parent");
    }
    std::fs::write(path, bytes).expect("write fixture file");
}

fn snapshot_file(path: &str, bytes: &[u8], modified_unix_seconds: Option<i64>) -> SnapshotEntry {
    let mut entry = SnapshotEntry::new(
        path,
        SnapshotEntryKind::File,
        Some(bytes.to_vec()),
        Some(ContentRevision::of_bytes(bytes)),
    );
    entry.modified_unix_seconds = modified_unix_seconds;
    entry
}

// ---------------------------------------------------------------------------
// Consumer test 1: preview hazards (missing originals, case conflicts,
// overwrite blocks), plus the failure scenarios.
// ---------------------------------------------------------------------------

#[test]
fn restore_preview_exposes_missing_originals_case_conflicts_and_overwrite_blocks() {
    let tmp = TempRoot::new("preview");
    let destination = tmp.join("destination");
    std::fs::create_dir_all(&destination).expect("create destination");

    // Snapshot generation 1 captured three files and an empty dir.
    let kept = b"kept bytes".to_vec();
    let _deleted = b"deleted bytes".to_vec();
    let upper = b"UPPER name bytes".to_vec();
    let lower = b"lower name bytes".to_vec();
    let empty_dir = SnapshotEntry {
        path: "empty".to_string(),
        kind: SnapshotEntryKind::Directory,
        content: None,
        size_bytes: 0,
        revision: None,
        mode: EntryMode::ReadWrite,
        posix_mode_bits: None,
        modified_unix_seconds: None,
        link_target: None,
    };
    let mut missing = snapshot_file("missing_original.txt", b"never retained", Some(100));
    missing.content = None;
    let mut weird_meta = snapshot_file("weird_meta.txt", b"meta bytes", Some(100));
    weird_meta.posix_mode_bits = Some(0o4755); // setuid bit: unrepresentable
    let snapshot = TreeSnapshot::new(
        1,
        "generation-1",
        1_000,
        true,
        vec![
            empty_dir,
            missing,
            snapshot_file("keep.txt", &kept, Some(100)),
            snapshot_file("notes/Report.txt", &upper, Some(100)),
            snapshot_file("notes/report.txt", &lower, Some(100)),
            weird_meta,
        ],
    );

    // Destination state: keep.txt exists with a NEWER edit (accidental
    // overwrite), the snapshot's notes/ subtree is absent (accidental
    // delete), and unrelated_new.txt was created after the snapshot.
    write_file(&destination.join("keep.txt"), b"newer user edit!!");
    write_file(
        &destination.join("unrelated_new.txt"),
        b"created after snapshot",
    );

    let target = destination_state(&destination);

    // --- Consumer path: full-tree preview WITHOUT authorization. ---
    let report = preview_restore(
        &snapshot,
        &target,
        &RestoreScope::FullTree,
        &RestoreAuthorization::default(),
    )
    .expect("preview must plan, then block");

    // Missing original is reported and excluded from planning.
    assert_eq!(
        report.missing_originals,
        vec!["missing_original.txt".to_string()]
    );
    assert!(
        report
            .planned_entries
            .iter()
            .all(|p| p.path != "missing_original.txt"),
        "missing originals must never enter the plan"
    );

    // Case-sensitivity collision within notes/ is reported.
    let collision = report
        .case_sensitivity_collisions
        .iter()
        .find(|c| c.directory == "notes")
        .expect("case collision in notes/");
    assert_eq!(
        collision.names,
        vec!["Report.txt".to_string(), "report.txt".to_string()]
    );

    // Unrepresentable metadata (setuid bit) is reported.
    assert!(report
        .unrepresentable_metadata
        .iter()
        .any(|m| m.path == "weird_meta.txt"));

    // Accidental-overwrite hazard: keep.txt has a newer edit and the run is
    // blocked without explicit authorization.
    assert!(report.blocked, "newer edit must block the restore");
    assert!(report.overwrite_blocks.iter().any(|b| b.path == "keep.txt"));
    assert!(report
        .blocking_reasons
        .iter()
        .any(|r| r.contains("keep.txt")));

    // Required bytes exclude the missing original and already-present files.
    let expected_bytes: u64 = snapshot
        .entries
        .iter()
        .filter(|e| {
            e.kind == SnapshotEntryKind::File
                && !e.is_missing_original()
                && e.path != "keep.txt"
                && e.revision
                    != target
                        .entries
                        .iter()
                        .find(|t| t.path == e.path)
                        .and_then(|t| t.revision.clone())
        })
        .map(|e| e.size_bytes)
        .sum();
    assert_eq!(report.required_bytes, expected_bytes);

    // --- Failure scenario: broad authorization still blocks keep.txt ---
    let broad_only = preview_restore(
        &snapshot,
        &target,
        &RestoreScope::FullTree,
        &RestoreAuthorization {
            overwrite_newer_edits: true,
            authorized_overwrites: BTreeMap::new(),
        },
    )
    .expect("broad-only preview");
    assert!(broad_only.blocked);
    assert!(
        broad_only.overwrite_blocks.iter().any(|b| b.path == "keep.txt"),
        "broad authorization still reports keep.txt overwrite block"
    );
    assert!(
        broad_only
            .blocking_reasons
            .iter()
            .any(|r| r.contains("keep.txt")),
        "broad authorization still names keep.txt in blocking reasons"
    );

    // Per-path authorization clears the overwrite block for keep.txt, while
    // the missing original still keeps the preview blocked.
    let authorized = preview_restore(
        &snapshot,
        &target,
        &RestoreScope::FullTree,
        &RestoreAuthorization {
            overwrite_newer_edits: false,
            authorized_overwrites: BTreeMap::from([(
                "keep.txt".to_string(),
                ContentRevision::of_bytes(b"newer user edit!!"),
            )]),
        },
    )
    .expect("per-path authorized preview");
    assert!(
        authorized.overwrite_blocks.is_empty(),
        "per-path authorization clears keep.txt overwrite block"
    );
    assert!(
        authorized.planned_entries.iter().any(|p| p.path == "keep.txt"),
        "keep.txt remains planned after authorization"
    );
    assert!(
        authorized.blocked,
        "missing original.txt still blocks the preview"
    );

    // Failure scenario: an empty-scope restore is refused, never a silent
    // no-op success.
    let refused = preview_restore(
        &snapshot,
        &target,
        &RestoreScope::Subtree {
            prefix: "does_not_exist".to_string(),
        },
        &RestoreAuthorization::default(),
    )
    .expect("empty-scope preview returns a refusal");
    assert!(refused.blocked);
    assert!(refused.planned_entries.is_empty());
    assert!(
        refused
            .blocking_reasons
            .iter()
            .any(|r| r.contains("does_not_exist")),
        "refusal names the nonexistent subtree prefix"
    );

    // Failure scenario: an incomplete snapshot generation is refused.
    let incomplete = TreeSnapshot::new(2, "partial", 2_000, false, snapshot.entries.clone());
    assert_eq!(
        preview_restore(
            &incomplete,
            &target,
            &RestoreScope::FullTree,
            &RestoreAuthorization::default(),
        ),
        Err(PreviewError::IncompleteSnapshot)
    );

    // Deterministic ordering: directories first, then sorted files.
    let dirs: Vec<&PlannedEntry> = authorized
        .planned_entries
        .iter()
        .filter(|p| p.kind == SnapshotEntryKind::Directory)
        .collect();
    assert_eq!(dirs.len(), 1);
    assert_eq!(dirs[0].path, "empty");
    let first_file_idx = authorized
        .planned_entries
        .iter()
        .position(|p| p.kind != SnapshotEntryKind::Directory)
        .expect("files planned");
    assert!(first_file_idx > 0);
}

// ---------------------------------------------------------------------------
// Consumer test 2: staged restore with CJK names, empty dirs, renames,
// symlink metadata, power-loss interruption, resume, exact-byte
// reconciliation — plus the corruption failure scenario.
// ---------------------------------------------------------------------------

#[test]
fn staged_restore_handles_cjk_empty_dirs_interrupts_resume_and_reconciles_exact_bytes() {
    let tmp = TempRoot::new("staged");
    let source = tmp.join("source");
    let destination = tmp.join("destination");
    let checkpoints = tmp.join("checkpoints");
    std::fs::create_dir_all(&source).expect("create source");

    // Two snapshot generations; notes/old.txt was renamed to notes/新报告.txt
    // between them (identical bytes -> deterministic rename record).
    let report_bytes = b"# \xe6\x96\xb0\xe6\x8a\xa5\xe5\x91\x8a report\n".to_vec();
    let cjk_file = SnapshotEntry {
        path: "notes/新报告.txt".to_string(),
        kind: SnapshotEntryKind::File,
        content: Some(report_bytes.clone()),
        size_bytes: report_bytes.len() as u64,
        revision: Some(ContentRevision::of_bytes(&report_bytes)),
        mode: EntryMode::ReadWrite,
        posix_mode_bits: None,
        modified_unix_seconds: Some(5_000),
        link_target: None,
    };
    let earlier = TreeSnapshot::new(
        1,
        "gen-1",
        4_000,
        true,
        vec![
            snapshot_file("notes/old.txt", &report_bytes, Some(4_000)),
            snapshot_file("数据/表.csv", b"a,b\n1,2\n", Some(4_000)),
        ],
    );
    let later = TreeSnapshot::new(
        2,
        "gen-2",
        5_000,
        true,
        vec![
            cjk_file.clone(),
            snapshot_file("数据/表.csv", b"a,b\n1,2\n", Some(4_000)),
            snapshot_file("empty/.keep_dir", b"", Some(4_000)),
            SnapshotEntry {
                path: "空目录".to_string(),
                kind: SnapshotEntryKind::Directory,
                content: None,
                size_bytes: 0,
                revision: None,
                mode: EntryMode::ReadWrite,
                posix_mode_bits: None,
                modified_unix_seconds: None,
                link_target: None,
            },
            SnapshotEntry {
                path: "link.txt".to_string(),
                kind: SnapshotEntryKind::Symlink,
                content: None,
                size_bytes: 0,
                revision: None,
                mode: EntryMode::ReadWrite,
                posix_mode_bits: None,
                modified_unix_seconds: None,
                link_target: Some("数据/表.csv".to_string()),
            },
        ],
    );

    // Rename detection across the two generations.
    let renames = detect_renames_between_generations(&earlier, &later);
    assert_eq!(renames.len(), 1);
    assert_eq!(renames[0].from_path, "notes/old.txt");
    assert_eq!(renames[0].to_path, "notes/新报告.txt");
    assert_eq!(
        renames[0].revision,
        ContentRevision::of_bytes(&report_bytes)
    );

    // --- Failure scenario first: injected staged corruption must fail the
    // read-back and never claim completion. ---
    let corrupt_run = execute_staged_restore(
        &later,
        &destination,
        &checkpoints,
        &RestoreScope::FullTree,
        &RestoreAuthorization::default(),
        &FaultInjection {
            corrupt_staged_path: Some("数据/表.csv".to_string()),
            ..Default::default()
        },
    );
    assert!(
        matches!(corrupt_run, Err(RestoreError::ReadBackMismatch { .. })),
        "corrupted staged bytes must fail read-back, got {corrupt_run:?}"
    );

    // --- Power-loss interruption mid-run. ---
    let power_loss = execute_staged_restore(
        &later,
        &destination,
        &checkpoints,
        &RestoreScope::FullTree,
        &RestoreAuthorization::default(),
        &FaultInjection {
            power_loss_at_path: Some("notes/新报告.txt".to_string()),
            ..Default::default()
        },
    );
    assert!(
        matches!(power_loss, Err(RestoreError::PowerLoss { .. })),
        "power loss must stop the run, got {power_loss:?}"
    );
    // The checkpoint survives the interruption and can be reloaded.
    let checkpoint_path = checkpoints.join(CHECKPOINT_FILE_NAME);
    assert!(
        checkpoint_path.exists(),
        "checkpoint must survive power loss"
    );

    // --- Resume: same call without faults completes from the checkpoint. ---
    let outcome = execute_staged_restore(
        &later,
        &destination,
        &checkpoints,
        &RestoreScope::FullTree,
        &RestoreAuthorization::default(),
        &FaultInjection::default(),
    )
    .expect("resumed run must complete");

    // Every planned entry (except none skipped here) is verified.
    assert!(outcome.verified_entries.contains(&"空目录".to_string()));
    assert!(outcome
        .verified_entries
        .contains(&"notes/新报告.txt".to_string()));
    assert!(outcome
        .verified_entries
        .contains(&"数据/表.csv".to_string()));
    assert!(outcome.verified_entries.contains(&"link.txt".to_string()));

    // Exact bytes on disk for the CJK file and the empty directory exists.
    let on_disk = std::fs::read(destination.join("notes").join("新报告.txt"))
        .expect("read restored CJK file");
    assert_eq!(on_disk, report_bytes);
    assert!(destination.join("空目录").is_dir(), "empty dir must exist");
    assert!(destination.join("数据").is_dir());

    // The symlink was restored (real link, or degraded placeholder with the
    // target as content); either way the final scan verified it.
    let link_path = destination.join("link.txt");
    assert!(
        link_path.symlink_metadata().is_ok(),
        "link entry must exist"
    );
    if let Ok(target) = std::fs::read_link(&link_path) {
        assert_eq!(target.to_string_lossy(), "数据/表.csv");
        assert!(outcome.degraded_links.is_empty());
        assert!(
            outcome.verified_complete,
            "independent final scan must verify exact bytes when no links are degraded"
        );
    } else {
        // Degraded placeholder: content is the link target; the outcome must
        // record the degradation instead of claiming a real link.
        let degraded_content = std::fs::read(&link_path).expect("read degraded link");
        assert_eq!(degraded_content, "数据/表.csv".as_bytes());
        assert!(
            outcome.degraded_links.contains(&"link.txt".to_string()),
            "degraded link must be recorded"
        );
        assert!(
            !outcome.verified_complete,
            "a run with degraded links must not claim verified completion"
        );
    }

    // Checkpoint records exist for the committed entries.
    let checkpoint_text = std::fs::read_to_string(&checkpoint_path).expect("read checkpoint");
    let checkpoint: RestoreCheckpoint =
        serde_json::from_str(&checkpoint_text).expect("parse checkpoint");
    assert_eq!(checkpoint.snapshot_generation, 2);
    assert!(!checkpoint.records.is_empty());
    assert!(checkpoint
        .records
        .iter()
        .any(|r| r.path == "notes/新报告.txt" && r.committed_unix_seconds >= 0));

    // Re-running against the populated destination: on unprivileged Windows
    // the degraded symlink is a regular file on disk, so strict E6 requires
    // explicit per-path revision authorization to overwrite it.
    let re_run_auth = if outcome
        .degraded_links
        .contains(&"link.txt".to_string())
    {
        RestoreAuthorization {
            overwrite_newer_edits: false,
            authorized_overwrites: BTreeMap::from([(
                "link.txt".to_string(),
                ContentRevision::of_bytes("数据/表.csv".as_bytes()),
            )]),
        }
    } else {
        RestoreAuthorization::default()
    };

    // Re-running with a clean checkpoint directory is idempotent: the final
    // scan verifies the same bytes again.
    let checkpoint_dir2 = tmp.join("checkpoints2");
    let again = execute_staged_restore(
        &later,
        &destination,
        &checkpoint_dir2,
        &RestoreScope::FullTree,
        &re_run_auth,
        &FaultInjection::default(),
    )
    .expect("second run against populated destination");
    assert_eq!(again.verified_complete, outcome.verified_complete);
    assert_eq!(again.degraded_links, outcome.degraded_links);

    // Failure scenario: out-of-space injection stops the run with a typed
    // error and the checkpoint records remain intact for a later resume.
    let oos = execute_staged_restore(
        &later,
        &destination,
        &tmp.join("checkpoints3"),
        &RestoreScope::FullTree,
        &re_run_auth,
        &FaultInjection {
            out_of_space_at_path: Some("数据/表.csv".to_string()),
            ..Default::default()
        },
    );
    assert!(matches!(oos, Err(RestoreError::OutOfSpace { .. })));
}

#[test]
fn e4_scope_validation_and_sibling_isolation_zero_writes_on_invalid_or_missing() {
    let snapshot = TreeSnapshot::new(
        1,
        "e4-scope-validation",
        100,
        true,
        vec![
            snapshot_file("sub/a.txt", b"sub-a", Some(100)),
            snapshot_file("sub2/sibling.txt", b"sibling", Some(100)),
        ],
    );
    let root = TempRoot::new("e4-scope-validation");

    let invalid_scopes = [
        RestoreScope::Subtree {
            prefix: String::new(),
        },
        RestoreScope::Subtree {
            prefix: "../evil".to_string(),
        },
        RestoreScope::SelectedPaths { paths: Vec::new() },
        RestoreScope::SelectedPaths {
            paths: vec!["sub/a.txt".to_string(), "sub/missing.txt".to_string()],
        },
    ];

    for (index, scope) in invalid_scopes.into_iter().enumerate() {
        let dest = root.join(&format!("invalid-dest-{index}"));
        let ckpt = root.join(&format!("invalid-ckpt-{index}"));
        std::fs::create_dir_all(&dest).unwrap();
        let target = destination_state(&dest);

        let report = preview_restore(
            &snapshot,
            &target,
            &scope,
            &RestoreAuthorization::default(),
        )
        .unwrap();
        assert!(report.blocked);
        assert!(!report.blocking_reasons.is_empty());
        assert!(report.planned_entries.is_empty());

        let error = execute_staged_restore(
            &snapshot,
            &dest,
            &ckpt,
            &scope,
            &RestoreAuthorization::default(),
            &FaultInjection::default(),
        )
        .err()
        .expect("invalid or missing scope must block restore");
        assert!(matches!(error, RestoreError::Blocked { .. }));
        assert!(!dest.join("sub/a.txt").exists());
        assert!(!ckpt.exists());
    }

    let dest_ok = root.join("valid-dest");
    let ckpt_ok = root.join("valid-ckpt");
    std::fs::create_dir_all(&dest_ok).unwrap();
    let scope_ok = RestoreScope::Subtree {
        prefix: "sub".to_string(),
    };

    let outcome = execute_staged_restore(
        &snapshot,
        &dest_ok,
        &ckpt_ok,
        &scope_ok,
        &RestoreAuthorization::default(),
        &FaultInjection::default(),
    )
    .unwrap();
    assert!(outcome.verified_complete);
    assert_eq!(
        std::fs::read(dest_ok.join("sub/a.txt")).unwrap(),
        b"sub-a"
    );
    assert!(!dest_ok.join("sub2").exists());
}

#[test]
fn e6_r8_payload_corruption_and_r9_manifest_digest_mismatch_block_with_zero_checkpoint() {
    let root = TempRoot::new("e6-r8-r9-block");
    let dest = root.join("dest");
    std::fs::create_dir_all(&dest).unwrap();
    let ckpt = root.join("restore-checkpoint.json");
    let target = destination_state(&dest);
    let scope = RestoreScope::FullTree;
    let authorization = RestoreAuthorization::default();
    let faults = FaultInjection::default();

    let mut r9_snap = TreeSnapshot::new(
        1,
        "r9",
        100,
        true,
        vec![snapshot_file("data.txt", b"original-12345", Some(100))],
    );
    r9_snap.manifest_digest = ContentRevision::of_bytes(b"forged-manifest");
    let r9_preview = preview_restore(&r9_snap, &target, &scope, &authorization);
    assert!(
        format!("{r9_preview:?}").contains("snapshot manifest digest mismatch"),
        "R9 preview must block: {r9_preview:?}"
    );
    assert!(matches!(
        execute_staged_restore(&r9_snap, &dest, &ckpt, &scope, &authorization, &faults),
        Err(RestoreError::Blocked { .. })
    ));
    assert!(!dest.join("data.txt").exists());
    assert!(!ckpt.exists());

    let mut bad = snapshot_file("data.txt", b"original-12345", Some(100));
    bad.content = Some(b"short".to_vec());
    let r8a = TreeSnapshot::new(1, "r8a", 100, true, vec![bad]);
    let r8a_preview = preview_restore(&r8a, &target, &scope, &authorization);
    assert!(
        format!("{r8a_preview:?}").contains("manifest content mismatch: data.txt"),
        "R8a preview must block: {r8a_preview:?}"
    );
    assert!(matches!(
        execute_staged_restore(&r8a, &dest, &ckpt, &scope, &authorization, &faults),
        Err(RestoreError::Blocked { .. })
    ));
    assert!(!dest.join("data.txt").exists());
    assert!(!ckpt.exists());

    let mut flip = snapshot_file("data.txt", b"original-12345", Some(100));
    flip.content = Some(b"Original-12345".to_vec());
    let r8b = TreeSnapshot::new(1, "r8b", 100, true, vec![flip]);
    let r8b_preview = preview_restore(&r8b, &target, &scope, &authorization);
    assert!(
        format!("{r8b_preview:?}").contains("manifest content mismatch: data.txt"),
        "R8b preview must block: {r8b_preview:?}"
    );
    assert!(matches!(
        execute_staged_restore(&r8b, &dest, &ckpt, &scope, &authorization, &faults),
        Err(RestoreError::Blocked { .. })
    ));
    assert!(!dest.join("data.txt").exists());
    assert!(!ckpt.exists());
}

#[test]
fn e6_r12_r13_r14_r15_per_path_authorization_drift_and_identical_skip() {
    let root = TempRoot::new("e6_r12_r15_auth_drift_skip");
    let dest = root.join("dest");
    std::fs::create_dir_all(&dest).unwrap();
    std::fs::write(dest.join("target.txt"), b"live-disk-content").unwrap();

    let state = destination_state(&dest);
    let real_mtime = state
        .entries
        .iter()
        .find(|entry| entry.path == "target.txt")
        .unwrap()
        .modified_unix_seconds;

    let timestamps = [Some(100), real_mtime, Some(4_000_000_000), None];
    for (index, timestamp) in timestamps.into_iter().enumerate() {
        let snapshot = TreeSnapshot::new(
            1,
            "target",
            0,
            true,
            vec![snapshot_file("target.txt", b"snap-target", timestamp)],
        );
        let auths = [
            RestoreAuthorization::default(),
            RestoreAuthorization {
                overwrite_newer_edits: true,
                authorized_overwrites: BTreeMap::new(),
            },
        ];
        for (auth_index, auth) in auths.into_iter().enumerate() {
            let ckpt = root.join(&format!("step1-{index}-{auth_index}.restore-ckpt"));
            let result = execute_staged_restore(
                &snapshot,
                &dest,
                &ckpt,
                &RestoreScope::FullTree,
                &auth,
                &FaultInjection::default(),
            );
            assert!(matches!(result, Err(RestoreError::Blocked { .. })));
            assert!(!ckpt.exists());
            assert_eq!(
                std::fs::read(dest.join("target.txt")).unwrap(),
                b"live-disk-content"
            );
        }
    }

    let mut missing_timestamp_state = state;
    missing_timestamp_state
        .entries
        .iter_mut()
        .find(|entry| entry.path == "target.txt")
        .unwrap()
        .modified_unix_seconds = None;
    let missing_timestamp_snapshot = TreeSnapshot::new(
        1,
        "missing-ts",
        0,
        true,
        vec![snapshot_file("target.txt", b"snap-target", None)],
    );
    let missing_auths = [
        RestoreAuthorization::default(),
        RestoreAuthorization {
            overwrite_newer_edits: true,
            authorized_overwrites: BTreeMap::new(),
        },
    ];
    for auth in missing_auths {
        let preview = preview_restore(
            &missing_timestamp_snapshot,
            &missing_timestamp_state,
            &RestoreScope::FullTree,
            &auth,
        );
        assert!(
            format!("{preview:?}").to_lowercase().contains("block"),
            "expected R15 preview to be blocked: {preview:?}"
        );
    }

    let dest2 = root.join("dest2");
    std::fs::create_dir_all(&dest2).unwrap();
    std::fs::write(dest2.join("a.txt"), b"disk-a").unwrap();
    std::fs::write(dest2.join("b.txt"), b"disk-b").unwrap();
    let snapshot = TreeSnapshot::new(
        1,
        "dest2",
        0,
        true,
        vec![
            snapshot_file("a.txt", b"snap-a", None),
            snapshot_file("b.txt", b"snap-b", None),
        ],
    );

    let mut auth_a = RestoreAuthorization::default();
    auth_a.authorized_overwrites.insert(
        "a.txt".to_string(),
        ContentRevision::of_bytes(b"disk-a"),
    );
    let ckpt_full = root.join("full.restore-ckpt");
    let full_result = execute_staged_restore(
        &snapshot,
        &dest2,
        &ckpt_full,
        &RestoreScope::FullTree,
        &auth_a,
        &FaultInjection::default(),
    );
    assert!(matches!(full_result, Err(RestoreError::Blocked { .. })));
    assert!(!ckpt_full.exists());
    assert_eq!(std::fs::read(dest2.join("a.txt")).unwrap(), b"disk-a");
    assert_eq!(std::fs::read(dest2.join("b.txt")).unwrap(), b"disk-b");

    let selected_a = RestoreScope::SelectedPaths {
        paths: vec!["a.txt".to_string()],
    };
    let ckpt_a = root.join("a.restore-ckpt");
    execute_staged_restore(
        &snapshot,
        &dest2,
        &ckpt_a,
        &selected_a,
        &auth_a,
        &FaultInjection::default(),
    )
    .unwrap();
    assert_eq!(std::fs::read(dest2.join("a.txt")).unwrap(), b"snap-a");
    assert_eq!(std::fs::read(dest2.join("b.txt")).unwrap(), b"disk-b");

    let mut auth_b = RestoreAuthorization::default();
    auth_b.authorized_overwrites.insert(
        "b.txt".to_string(),
        ContentRevision::of_bytes(b"disk-b"),
    );
    std::fs::write(dest2.join("b.txt"), b"disk-b-mutated").unwrap();
    let selected_b = RestoreScope::SelectedPaths {
        paths: vec!["b.txt".to_string()],
    };
    let ckpt_drift = root.join("drift.restore-ckpt");
    let drift_result = execute_staged_restore(
        &snapshot,
        &dest2,
        &ckpt_drift,
        &selected_b,
        &auth_b,
        &FaultInjection::default(),
    );
    assert!(matches!(drift_result, Err(RestoreError::Blocked { .. })));
    assert!(!ckpt_drift.exists());
    assert_eq!(
        std::fs::read(dest2.join("b.txt")).unwrap(),
        b"disk-b-mutated"
    );

    let preview_state = destination_state(&dest2);
    let preview = preview_restore(
        &snapshot,
        &preview_state,
        &selected_a,
        &RestoreAuthorization::default(),
    )
    .unwrap();
    assert_eq!(preview.already_present, vec!["a.txt".to_string()]);
    let ckpt_skip = root.join("skip.restore-ckpt");
    let outcome = execute_staged_restore(
        &snapshot,
        &dest2,
        &ckpt_skip,
        &selected_a,
        &RestoreAuthorization::default(),
        &FaultInjection::default(),
    )
    .unwrap();
    assert_eq!(
        outcome.skipped_already_present,
        vec!["a.txt".to_string()]
    );
}

// ---------------------------------------------------------------------------
// The overwrite-hazard fixture relies on the destination file's real mtime
// being newer than the snapshot entry's fixed timestamp: `keep.txt` is
// written moments ago while the snapshot entry claims modification time 100
// (1970-01-01), so any real clock reports a newer edit. `std` cannot set
// mtimes, so no touch helper exists or is needed.
// ---------------------------------------------------------------------------
