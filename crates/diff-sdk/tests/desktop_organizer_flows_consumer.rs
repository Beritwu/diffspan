//! Consumer coverage for the standalone desktop organizer flows.
//!
//! Both tests exercise only the public `diff_sdk::desktop_organizer_flows`
//! surface with `std` and `serde_json`:
//!
//! 1. [`desktop_space_flow_drills_down_cancels_zero_write_quarantines_and_undoes_exact`]:
//!    drills down 7-day deltas, large files, caches, duplicate groups,
//!    block reasons (keep/exclude/protected) and the reclaimable range;
//!    cancels with zero writes; rejects a mismatched confirmation with zero
//!    writes; quarantines the selected items; exports UI summary totals that
//!    match every per-item array; and undoes byte-exact.
//! 2. [`desktop_drafts_flow_works_offline_tracks_unique_parts_and_readback_verifies_save_as`]:
//!    works completely offline across an eight-draft workspace; jumps from
//!    draft groups to substantive edits and unique paragraphs; marks keep
//!    locks; builds a merge preview; requires explicit confirmation plus
//!    read-back verification on Save-As; and leaves zero files written on
//!    cancel.
//!
//! Isolation note: these tests exercise the module in isolation only. The
//! module declaration in `crates/diff-sdk/src/lib.rs` and any embedding host
//! wiring are outside the assigned writable surface and are reported in the
//! handoff, not claimed here.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use diff_sdk::desktop_organizer_flows::*;

/// Temporary directory removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    /// Create a fresh unique temporary directory.
    fn new(label: &str) -> Self {
        let unique = format!(
            "desktop-organizer-flows-{label}-{}-{}",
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

/// Consumer: the first-run space flow drills down recent deltas, large files,
/// caches, duplicate groups and block reasons; cancels with zero writes;
/// quarantines a confirmed selection; exports matching UI totals; and undoes
/// byte-exact.
#[test]
fn desktop_space_flow_drills_down_cancels_zero_write_quarantines_and_undoes_exact() {
    let temp = TempDir::new("space");
    let root = temp.join("root");
    let quarantine = temp.join("quarantine");
    fs::create_dir_all(&root).expect("create analysis root");

    // Three byte-identical files form one duplicate group; the lexicographically
    // first member is the retained copy, one copy is reclaimable and one is
    // keep-marked.
    let duplicate = vec![b'D'; 300];
    write_file(&root.join("projects/alpha.bin"), &duplicate);
    write_file(&root.join("projects/alpha-copy.bin"), &duplicate);
    write_file(&root.join("projects/keep-marked.bin"), &duplicate);

    // Cache files: one reclaimable, one excluded, one under a protected prefix.
    write_file(&root.join("cache/AppCache/blob.dat"), b"cache-blob-unique");
    write_file(&root.join("cache/AppCache/excluded.tmp"), b"excluded-cache");
    write_file(
        &root.join("cache/AppCache/protected/state.db"),
        b"protected-cache",
    );

    // Large unique file and a recently modified draft note.
    let large = vec![b'L'; 5000];
    write_file(&root.join("media/large.mov"), &large);
    write_file(&root.join("drafts/note.md"), b"alpha\nbeta\n");

    let mut config =
        DesktopSpaceConfig::new(root.clone(), quarantine.clone(), now_unix_seconds() + 60);
    config.window_days = 7;
    config.large_file_threshold_bytes = 2048;
    config.keep_paths = vec!["projects/keep-marked.bin".to_string()];
    config.exclude_paths = vec!["cache/AppCache/excluded.tmp".to_string()];
    config.protected_prefixes = vec!["cache/AppCache/protected".to_string()];

    let before = snapshot_tree(&root);
    let mut prior = BTreeMap::new();
    prior.insert("drafts/note.md".to_string(), 7u64);
    prior.insert("old/removed.bin".to_string(), 100u64);
    prior.insert("media/large.mov".to_string(), large.len() as u64);

    let mut flow = DesktopSpaceFlow::open(config).expect("open space flow");
    assert!(!flow.is_cancelled());
    let analysis = flow.analyze(Some(&prior)).expect("analyze space");
    assert_eq!(analysis.schema_version, DESKTOP_SPACE_SCHEMA_VERSION);
    assert_eq!(analysis.window_days, 7);
    assert_eq!(analysis.scanned_file_count, 8);

    // --- Drilldown: large files -------------------------------------------
    let large_files = flow.large_files().expect("large files").to_vec();
    assert_eq!(large_files.len(), 1);
    assert_eq!(large_files[0].rel_path, "media/large.mov");
    assert_eq!(large_files[0].bytes, large.len() as u64);
    assert!(!large_files[0].is_duplicate);
    assert!(!large_files[0].is_cache);
    assert_eq!(
        large_files[0].block_reason,
        Some(SpaceBlockReason::Protected)
    );

    // --- Drilldown: caches -------------------------------------------------
    let caches = flow.caches().expect("caches").to_vec();
    assert_eq!(caches.len(), 3);
    let cache_item = |path: &str| -> CacheItem {
        caches
            .iter()
            .find(|item| item.rel_path == path)
            .cloned()
            .unwrap_or_else(|| panic!("missing cache item {path}"))
    };
    let blob = cache_item("cache/AppCache/blob.dat");
    assert_eq!(blob.cache_component, "cache");
    assert!(blob.reclaimable);
    assert_eq!(blob.block_reason, None);
    let excluded = cache_item("cache/AppCache/excluded.tmp");
    assert!(!excluded.reclaimable);
    assert_eq!(excluded.block_reason, Some(SpaceBlockReason::Exclude));
    let protected = cache_item("cache/AppCache/protected/state.db");
    assert!(!protected.reclaimable);
    assert_eq!(protected.block_reason, Some(SpaceBlockReason::Protected));

    // --- Drilldown: duplicate groups --------------------------------------
    let groups = flow.duplicate_groups().expect("duplicate groups").to_vec();
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].member_count, 3);
    assert_eq!(groups[0].retained, "projects/alpha-copy.bin");
    assert_eq!(
        groups[0].members,
        vec![
            "projects/alpha-copy.bin",
            "projects/alpha.bin",
            "projects/keep-marked.bin",
        ]
    );

    // --- Candidates and block reasons -------------------------------------
    let candidates = flow.candidates().expect("candidates").to_vec();
    assert_eq!(candidates.len(), 6);
    let candidate = |path: &str| -> SpaceCandidate {
        candidates
            .iter()
            .find(|item| item.rel_path == path)
            .cloned()
            .unwrap_or_else(|| panic!("missing candidate {path}"))
    };
    assert_eq!(
        candidate("projects/alpha-copy.bin").block_reason,
        Some(SpaceBlockReason::Keep)
    );
    assert!(candidate("projects/alpha-copy.bin")
        .kinds
        .contains(&SpaceCandidateKind::RetainedCopy));
    assert!(!candidate("projects/alpha-copy.bin").reclaimable);
    assert_eq!(candidate("projects/alpha.bin").block_reason, None);
    assert!(candidate("projects/alpha.bin").reclaimable);
    assert!(candidate("projects/alpha.bin")
        .kinds
        .contains(&SpaceCandidateKind::DuplicateCopy));
    assert_eq!(
        candidate("projects/keep-marked.bin").block_reason,
        Some(SpaceBlockReason::Keep)
    );
    assert_eq!(candidate("cache/AppCache/blob.dat").block_reason, None);
    assert_eq!(
        candidate("cache/AppCache/excluded.tmp").block_reason,
        Some(SpaceBlockReason::Exclude)
    );
    assert_eq!(
        candidate("cache/AppCache/protected/state.db").block_reason,
        Some(SpaceBlockReason::Protected)
    );

    // Reclaimable range: min is duplicate copies only, max adds caches.
    assert_eq!(analysis.reclaimable_min_bytes, duplicate.len() as u64);
    assert_eq!(
        analysis.reclaimable_max_bytes,
        duplicate.len() as u64 + b"cache-blob-unique".len() as u64
    );
    assert!(analysis.reclaimable_min_bytes <= analysis.reclaimable_max_bytes);

    // --- Drilldown: 7-day deltas ------------------------------------------
    let deltas = flow.deltas().expect("deltas").to_vec();
    let delta_for = |path: &str| -> SpaceDelta {
        deltas
            .iter()
            .find(|delta| delta.rel_path == path)
            .cloned()
            .unwrap_or_else(|| panic!("missing delta {path}"))
    };
    let note_delta = delta_for("drafts/note.md");
    assert_eq!(note_delta.before_bytes, 7);
    assert_eq!(note_delta.after_bytes, b"alpha\nbeta\n".len() as u64);
    assert!(note_delta.delta_bytes > 0);
    let removed_delta = delta_for("old/removed.bin");
    assert_eq!(removed_delta.before_bytes, 100);
    assert_eq!(removed_delta.after_bytes, 0);
    assert_eq!(removed_delta.delta_bytes, -100);
    // Same-size file with an equal prior size yields no delta.
    assert!(deltas
        .iter()
        .all(|delta| delta.rel_path != "media/large.mov"));
    assert_eq!(
        analysis.recent_delta_bytes,
        deltas.iter().map(|delta| delta.delta_bytes).sum::<i64>()
    );
    let added = deltas
        .iter()
        .filter(|delta| delta.delta_bytes > 0)
        .map(|delta| u64::try_from(delta.delta_bytes).expect("positive"))
        .sum::<u64>();
    let removed = deltas
        .iter()
        .filter(|delta| delta.delta_bytes < 0)
        .map(|delta| delta.delta_bytes.unsigned_abs())
        .sum::<u64>();
    assert_eq!(analysis.recent_added_bytes, added);
    assert_eq!(analysis.recent_removed_bytes, removed);
    assert_eq!(
        analysis.recent_delta_bytes as i128,
        added as i128 - removed as i128
    );

    // Blocked candidates cannot be selected.
    assert_eq!(
        flow.select("projects/keep-marked.bin"),
        Err(DesktopSpaceError::Blocked {
            rel_path: "projects/keep-marked.bin".to_string(),
            reason: SpaceBlockReason::Keep,
        })
    );
    assert_eq!(
        flow.select("cache/AppCache/protected/state.db"),
        Err(DesktopSpaceError::Blocked {
            rel_path: "cache/AppCache/protected/state.db".to_string(),
            reason: SpaceBlockReason::Protected,
        })
    );
    assert_eq!(
        flow.select("drafts/note.md"),
        Err(DesktopSpaceError::NotCandidate(
            "drafts/note.md".to_string()
        ))
    );

    // --- Cancel: zero filesystem writes -----------------------------------
    flow.select("projects/alpha.bin")
        .expect("select reclaimable duplicate copy");
    let cancelled_plan = flow.prepare_quarantine().expect("prepare before cancel");
    assert_eq!(cancelled_plan.items.len(), 1);
    assert!(!quarantine.exists(), "preparing must not create storage");
    flow.cancel();
    assert!(flow.is_cancelled());
    assert!(flow.selected_paths().is_empty());
    assert_eq!(
        flow.confirm_quarantine(cancelled_plan.manifest_digest.as_str()),
        Err(DesktopSpaceError::Cancelled)
    );
    assert_eq!(
        flow.select("projects/alpha.bin"),
        Err(DesktopSpaceError::Cancelled)
    );
    assert_eq!(
        snapshot_tree(&root),
        before,
        "cancel must not touch originals"
    );
    assert!(
        !quarantine.exists(),
        "cancel must not create quarantine storage"
    );

    // --- Re-analyze, select, confirm quarantine ---------------------------
    let analysis_again = flow.analyze(Some(&prior)).expect("re-analyze");
    assert_eq!(analysis_again.reclaimable_min_bytes, duplicate.len() as u64);
    assert!(!flow.is_cancelled());
    assert_eq!(flow.select_all_reclaimable().expect("select all"), 2);
    assert!(flow.deselect("cache/AppCache/blob.dat"));
    assert_eq!(
        flow.selected_paths(),
        vec!["projects/alpha.bin".to_string()]
    );
    flow.select("cache/AppCache/blob.dat")
        .expect("reselect cache blob");

    let plan = flow.prepare_quarantine().expect("prepare quarantine");
    assert_eq!(plan.items.len(), 2);
    assert_eq!(plan.items[0].rel_path, "cache/AppCache/blob.dat");
    assert_eq!(plan.items[1].rel_path, "projects/alpha.bin");
    assert_eq!(
        plan.total_bytes,
        duplicate.len() as u64 + b"cache-blob-unique".len() as u64
    );
    assert_eq!(
        snapshot_tree(&root),
        before,
        "preparing a quarantine plan must not write"
    );

    // Wrong confirmation digest is rejected with zero writes.
    assert_eq!(
        flow.confirm_quarantine("blake3:wrong-digest"),
        Err(DesktopSpaceError::ManifestMismatch)
    );
    assert_eq!(snapshot_tree(&root), before);
    assert!(!quarantine.exists());

    let report = flow
        .confirm_quarantine(plan.manifest_digest.as_str())
        .expect("confirm quarantine");
    assert_eq!(report.quarantined.len(), 2);
    assert_eq!(report.total_bytes, plan.total_bytes);
    assert!(report.journal_path.exists());
    assert!(!root.join("projects/alpha.bin").exists());
    assert!(!root.join("cache/AppCache/blob.dat").exists());
    assert_eq!(
        fs::read(quarantine.join("quarantine").join("projects/alpha.bin")).expect("staged bytes"),
        duplicate
    );
    assert!(root.join("projects/alpha-copy.bin").exists());
    assert!(root.join("projects/keep-marked.bin").exists());
    assert!(root.join("cache/AppCache/protected/state.db").exists());

    // --- Export: UI summary totals strictly match per-item totals ---------
    let export = flow.export().expect("export after quarantine");
    assert_eq!(export.schema_version, DESKTOP_SPACE_SCHEMA_VERSION);
    let ui = &export.ui_summary;
    assert_eq!(ui.scanned_file_count, analysis_again.scanned_file_count);
    assert_eq!(ui.total_scanned_bytes, analysis_again.total_scanned_bytes);
    assert_eq!(ui.recent_delta_count, export.deltas.len());
    assert_eq!(
        ui.recent_delta_bytes,
        export
            .deltas
            .iter()
            .map(|delta| delta.delta_bytes)
            .sum::<i64>()
    );
    assert_eq!(ui.large_file_count, export.large_files.len());
    assert_eq!(
        ui.large_file_bytes,
        export
            .large_files
            .iter()
            .map(|item| item.bytes)
            .sum::<u64>()
    );
    assert_eq!(ui.cache_count, export.caches.len());
    assert_eq!(
        ui.cache_bytes,
        export.caches.iter().map(|item| item.bytes).sum::<u64>()
    );
    assert_eq!(ui.duplicate_group_count, export.duplicate_groups.len());
    assert_eq!(
        ui.duplicate_member_count,
        export
            .duplicate_groups
            .iter()
            .map(|group| group.members.len())
            .sum::<usize>()
    );
    assert_eq!(ui.candidate_count, export.candidates.len());
    assert_eq!(
        ui.reclaimable_count,
        export
            .candidates
            .iter()
            .filter(|item| item.reclaimable)
            .count()
    );
    assert_eq!(
        ui.reclaimable_bytes,
        export
            .candidates
            .iter()
            .filter(|item| item.reclaimable)
            .map(|item| item.bytes)
            .sum::<u64>()
    );
    assert_eq!(
        ui.blocked_count,
        export
            .candidates
            .iter()
            .filter(|item| !item.reclaimable)
            .count()
    );
    assert_eq!(
        ui.blocked_bytes,
        export
            .candidates
            .iter()
            .filter(|item| !item.reclaimable)
            .map(|item| item.bytes)
            .sum::<u64>()
    );
    assert_eq!(
        ui.kept_count,
        export
            .candidates
            .iter()
            .filter(|item| item.block_reason == Some(SpaceBlockReason::Keep))
            .count()
    );
    assert_eq!(
        ui.kept_bytes,
        export
            .candidates
            .iter()
            .filter(|item| item.block_reason == Some(SpaceBlockReason::Keep))
            .map(|item| item.bytes)
            .sum::<u64>()
    );
    assert_eq!(
        ui.excluded_count,
        export
            .candidates
            .iter()
            .filter(|item| item.block_reason == Some(SpaceBlockReason::Exclude))
            .count()
    );
    assert_eq!(
        ui.excluded_bytes,
        export
            .candidates
            .iter()
            .filter(|item| item.block_reason == Some(SpaceBlockReason::Exclude))
            .map(|item| item.bytes)
            .sum::<u64>()
    );
    assert_eq!(
        ui.protected_count,
        export
            .candidates
            .iter()
            .filter(|item| item.block_reason == Some(SpaceBlockReason::Protected))
            .count()
    );
    assert_eq!(
        ui.protected_bytes,
        export
            .candidates
            .iter()
            .filter(|item| item.block_reason == Some(SpaceBlockReason::Protected))
            .map(|item| item.bytes)
            .sum::<u64>()
    );
    assert_eq!(
        ui.selectable_count,
        export
            .candidates
            .iter()
            .filter(|item| { item.reclaimable && item.status == SpaceCandidateStatus::Available })
            .count()
    );
    assert_eq!(ui.selectable_count, 0);
    assert_eq!(ui.selectable_bytes, 0);
    assert_eq!(ui.quarantined_count, 2);
    assert_eq!(ui.quarantined_bytes, plan.total_bytes);
    assert_eq!(ui.blocked_count + ui.reclaimable_count, ui.candidate_count);
    assert_eq!(
        ui.blocked_bytes + ui.reclaimable_bytes,
        export.candidates.iter().map(|item| item.bytes).sum::<u64>()
    );
    assert_eq!(ui.reclaimable_max_bytes, ui.reclaimable_bytes);
    assert_eq!(
        ui.reclaimable_min_bytes,
        analysis_again.reclaimable_min_bytes
    );
    assert_eq!(export.quarantine_journal.len(), 2);
    assert!(export
        .quarantine_journal
        .iter()
        .all(|record| !record.undone));

    // The export round-trips through JSON unchanged.
    let encoded = serde_json::to_string(&export).expect("encode export");
    let decoded: SpaceExport = serde_json::from_str(&encoded).expect("decode export");
    assert_eq!(decoded, export);

    // --- Byte-exact undo --------------------------------------------------
    let undo = flow.undo_last_quarantine().expect("undo quarantine");
    assert!(undo.all_verified);
    assert_eq!(undo.restored.len(), 2);
    assert_eq!(undo.total_bytes, plan.total_bytes);
    assert!(undo.restored.iter().all(|item| item.verified));
    assert_eq!(
        snapshot_tree(&root),
        before,
        "undo must restore originals bit-for-bit"
    );
    assert!(!quarantine
        .join("quarantine")
        .join("projects/alpha.bin")
        .exists());
    assert!(flow.journal_records().iter().all(|record| record.undone));
    assert_eq!(
        flow.undo_last_quarantine(),
        Err(DesktopSpaceError::NothingToUndo)
    );
    let export_after = flow.export().expect("export after undo");
    assert_eq!(export_after.ui_summary.quarantined_count, 0);
    assert_eq!(snapshot_tree(&root), before, "export must not write");
}

/// Consumer: the drafts flow works fully offline across eight drafts, jumps
/// from groups to substantive edits and unique paragraphs, tracks keep locks,
/// builds a merge preview, requires explicit confirmation and read-back
/// verification on Save-As, and leaves zero files written on cancel.
#[test]
fn desktop_drafts_flow_works_offline_tracks_unique_parts_and_readback_verifies_save_as() {
    let temp = TempDir::new("drafts");
    let workspace = temp.join("drafts");
    fs::create_dir_all(&workspace).expect("create workspace");

    let baseline = "alpha paragraph\nbeta paragraph\ngamma paragraph\n";
    write_file(&workspace.join("draft-01.md"), baseline.as_bytes());
    write_file(&workspace.join("draft-02.md"), baseline.as_bytes());
    write_file(&workspace.join("draft-03.md"), baseline.as_bytes());
    // Typography-equivalent variants (indentation, trailing whitespace, CRLF).
    write_file(
        &workspace.join("draft-04.md"),
        b"  alpha paragraph   \r\n\tbeta paragraph \r\n\tgamma paragraph\r\n",
    );
    write_file(
        &workspace.join("draft-05.md"),
        b"  alpha paragraph   \r\n  beta paragraph \r\n  gamma paragraph\r\n",
    );
    // Substantive variants.
    write_file(
        &workspace.join("draft-06.md"),
        b"alpha paragraph\nbeta paragraph\ndelta paragraph\n",
    );
    write_file(
        &workspace.join("draft-07.md"),
        b"alpha paragraph\nbeta paragraph\ngamma paragraph\nepsilon paragraph\n",
    );
    write_file(
        &workspace.join("draft-08.md"),
        b"omega paragraph\nbeta paragraph\ngamma paragraph\n",
    );

    // Offline capability declaration: no subscription and no external host.
    let offline = drafts_offline_status();
    assert!(offline.offline_only);
    assert!(!offline.requires_subscription);
    assert!(!offline.external_host_dependencies);
    assert!(!offline.subscription_detected);

    let workspace_before = snapshot_tree(&workspace);
    let config = DesktopDraftsConfig::new(workspace.clone());
    let mut flow = DesktopDraftsFlow::open(config).expect("open drafts flow");
    assert_eq!(flow.offline_status(), offline);
    assert_eq!(flow.draft_names().len(), 8);
    assert_eq!(flow.baseline_name(), "draft-01.md");
    assert_eq!(flow.workspace_root(), workspace.as_path());
    assert!(flow.normalization().ignore_line_endings);
    assert_eq!(snapshot_tree(&workspace), workspace_before);

    // --- Groups -----------------------------------------------------------
    let groups = flow.groups().to_vec();
    let duplicate_group = groups
        .iter()
        .find(|group| group.kind == DraftGroupKind::Exact && group.size == 3)
        .expect("exact duplicate group of three drafts");
    assert!(duplicate_group.has_duplicates);
    assert_eq!(
        duplicate_group.members,
        vec!["draft-01.md", "draft-02.md", "draft-03.md"]
    );
    let normalized_group = groups
        .iter()
        .find(|group| group.kind == DraftGroupKind::Normalized && group.size == 5)
        .expect("normalized group of five drafts");
    assert!(normalized_group
        .members
        .iter()
        .any(|name| name == "draft-04.md"));
    assert!(normalized_group
        .members
        .iter()
        .any(|name| name == "draft-05.md"));

    // --- Jumps: group -> draft -> substantive edits and unique parts -------
    let group_members = flow
        .jump_to_group(&duplicate_group.group_id)
        .expect("jump to duplicate group");
    assert_eq!(group_members.len(), 3);
    assert_eq!(
        flow.focused_group(),
        Some(duplicate_group.group_id.as_str())
    );

    let detail_06 = flow.jump_to_draft("draft-06.md").expect("jump to draft-06");
    assert_eq!(flow.focused_draft(), Some("draft-06.md"));
    assert_eq!(detail_06.draft_name, "draft-06.md");
    assert!(!detail_06.group_ids.is_empty());
    assert!(detail_06.group_ids.iter().all(|id| {
        groups.iter().any(|group| {
            group.group_id == *id && group.members.iter().any(|member| member == "draft-06.md")
        })
    }));
    let detail_04 = flow.jump_to_draft("draft-04.md").expect("jump to draft-04");
    assert_eq!(flow.focused_draft(), Some("draft-04.md"));
    assert!(detail_04
        .group_ids
        .iter()
        .any(|id| id == &normalized_group.group_id));
    assert!(
        !detail_06.substantive_edits.is_empty(),
        "draft-06 must expose a substantive edit"
    );
    assert!(detail_06.substantive_edits.iter().any(|change| {
        change
            .right_text
            .as_deref()
            .is_some_and(|text| text.contains("delta"))
    }));

    let detail_07 = flow.jump_to_draft("draft-07.md").expect("jump to draft-07");
    assert_eq!(detail_07.unique_paragraphs.len(), 1);
    assert_eq!(detail_07.unique_paragraphs[0].draft_name, "draft-07.md");
    assert_eq!(detail_07.unique_paragraphs[0].content, "epsilon paragraph");
    assert_eq!(detail_07.unique_paragraphs[0].line, Some(4));
    assert!(!detail_07.substantive_edits.is_empty());

    // Global views expose the substantive edits and unique paragraphs.
    let global_edits = flow.substantive_edits().to_vec();
    for name in ["draft-06.md", "draft-07.md", "draft-08.md"] {
        assert!(
            global_edits.iter().any(|edit| edit.draft_name == name),
            "missing substantive edit for {name}"
        );
    }
    let global_unique = flow.unique_paragraphs().to_vec();
    assert!(global_unique.iter().any(|paragraph| {
        paragraph.draft_name == "draft-07.md"
            && paragraph.content == "epsilon paragraph"
            && paragraph.line == Some(4)
    }));
    assert_eq!(
        flow.jump_to_group("exact:does-not-exist"),
        Err(DesktopDraftsError::GroupNotFound(
            "exact:does-not-exist".to_string()
        ))
    );
    assert_eq!(
        flow.jump_to_draft("missing.md"),
        Err(DesktopDraftsError::DraftNotFound("missing.md".to_string()))
    );

    // --- Keep locks -------------------------------------------------------
    assert!(flow.is_accepted("draft-08.md"));
    flow.lock_keep("draft-08.md").expect("lock draft-08 keep");
    assert!(flow.is_keep_locked("draft-08.md"));
    assert!(flow.keep_locked().contains(&"draft-08.md".to_string()));
    assert_eq!(
        flow.dismiss_edits("draft-08.md"),
        Err(DesktopDraftsError::KeepLocked("draft-08.md".to_string()))
    );
    assert_eq!(
        flow.lock_keep("missing.md"),
        Err(DesktopDraftsError::DraftNotFound("missing.md".to_string()))
    );
    // A non-locked draft can be dismissed and re-accepted.
    flow.dismiss_edits("draft-06.md").expect("dismiss draft-06");
    assert!(!flow.is_accepted("draft-06.md"));
    flow.accept_edits("draft-06.md")
        .expect("re-accept draft-06");
    assert!(flow.is_accepted("draft-06.md"));

    // --- Merge preview ----------------------------------------------------
    let preview = flow.build_merge_preview().expect("build merge preview");
    assert_eq!(preview.schema_version, DESKTOP_DRAFTS_SCHEMA_VERSION);
    assert_eq!(preview.baseline_name, "draft-01.md");
    assert!(preview.kept_locked.iter().any(|name| name == "draft-08.md"));
    assert!(preview
        .included_drafts
        .iter()
        .any(|name| name == "draft-06.md"));
    assert!(preview
        .included_drafts
        .iter()
        .any(|name| name == "draft-07.md"));
    assert!(preview
        .excluded_drafts
        .iter()
        .any(|name| name == "draft-02.md"));
    assert!(preview.merged_text.contains("delta paragraph"));
    assert!(preview.merged_text.contains("epsilon paragraph"));
    assert!(preview.merged_text.contains("omega paragraph"));
    assert_eq!(preview.merged_text.matches("epsilon paragraph").count(), 1);
    assert!(preview.unique_paragraphs_included.iter().any(|paragraph| {
        paragraph.draft_name == "draft-07.md" && paragraph.content == "epsilon paragraph"
    }));
    assert!(preview.conflicts.is_empty());
    assert!(preview.preview_digest.as_str().starts_with("blake3:"));
    assert_eq!(
        preview.preview_digest,
        diff_sdk::ContentRevision::of_bytes(preview.merged_text.as_bytes())
    );

    // --- Save-As: prepare writes nothing, confirmation is mandatory -------
    let target = temp.join("export").join("merged.md");
    let not_cancelled_target = temp.join("export").join("never-written.md");
    let plan = flow.prepare_save_as(&target).expect("prepare save-as");
    assert_eq!(plan.target_path, target);
    assert!(plan.requires_explicit_confirmation);
    assert_eq!(plan.preview_digest, preview.preview_digest);
    assert_eq!(plan.bytes, preview.merged_text.len() as u64);
    assert!(!target.exists(), "preparing save-as must not write");
    assert!(!not_cancelled_target.exists());
    assert_eq!(snapshot_tree(&workspace), workspace_before);

    // Missing explicit confirmation and mismatched digest both refuse to write.
    assert_eq!(
        flow.confirm_save_as(plan.preview_digest.as_str(), false),
        Err(DesktopDraftsError::ConfirmationRequired)
    );
    assert!(!target.exists(), "unconfirmed save-as must not write");
    assert_eq!(
        flow.confirm_save_as("blake3:wrong-digest", true),
        Err(DesktopDraftsError::PlanMismatch)
    );
    assert!(!target.exists(), "mismatched plan must not write");

    // Confirmed Save-As writes and verifies the read-back.
    let receipt = flow
        .confirm_save_as(plan.preview_digest.as_str(), true)
        .expect("confirm save-as");
    assert_eq!(receipt.schema_version, DESKTOP_DRAFTS_SCHEMA_VERSION);
    assert_eq!(receipt.target_path, target);
    assert!(receipt.readback_verified);
    assert_eq!(receipt.preview_digest, plan.preview_digest);
    assert_eq!(receipt.readback_digest, plan.preview_digest);
    assert_eq!(receipt.written_bytes, plan.bytes);
    assert_eq!(
        fs::read(&target).expect("read saved target"),
        plan.merged_text.as_bytes()
    );
    assert_eq!(flow.saved_target(), Some(target.as_path()));
    assert_eq!(snapshot_tree(&workspace), workspace_before);

    // --- Cancel: zero files written ---------------------------------------
    let cancel_target = temp.join("export").join("cancelled.md");
    let cancel_plan = flow
        .prepare_save_as(&cancel_target)
        .expect("prepare save-as before cancel");
    assert!(!cancel_target.exists());
    flow.cancel();
    assert!(flow.is_cancelled());
    assert_eq!(
        flow.confirm_save_as(cancel_plan.preview_digest.as_str(), true),
        Err(DesktopDraftsError::Cancelled)
    );
    assert_eq!(
        flow.prepare_save_as(&not_cancelled_target),
        Err(DesktopDraftsError::Cancelled)
    );
    assert!(
        !cancel_target.exists(),
        "cancel must leave zero files written"
    );
    assert!(
        !not_cancelled_target.exists(),
        "cancelled prepare must leave zero files written"
    );
    assert!(
        target.exists(),
        "cancel must not remove an already-saved target"
    );
    assert_eq!(
        fs::read(&target).expect("saved target remains readable"),
        plan.merged_text.as_bytes()
    );
    assert_eq!(snapshot_tree(&workspace), workspace_before);
}
