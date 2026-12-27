//! Space reporting, fold execution and transactional undo for the Git-style organizer.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use diff_core::manifest_delta::{
    analyze_moves, compute_set_delta, CollectionMode, DeltaEntry, DeltaEntryKind, ManifestSnapshot,
    MoveStatus,
};
use diff_core::ContentRevision;

use crate::proof_bundle::{mask_value, MaskingPolicy};
use crate::work_product_guard::discover_build_cache_projects;

use super::types::{
    is_ai_model_cache_path, ColdDriveCheckResult, CreatedFileRecord, DirectorySnapshot,
    DraftGroupPlan, ExemptReason, ExtractGraphOutput, FileStateSnapshot, KondoCacheFinding,
    MoveRebindReceipt, NestedDuplicateSuggestion, OrganizeReport, OrganizerOptions,
    OrganizerSnapshotInput, UndoEntry, UndoExecutionReport, UndoManifest, VisualDuplicateCluster,
};

#[cfg(feature = "directory")]
use {
    crate::desktop_organizer_flows::compute_waterfall_from_snapshots,
    crate::workspace_lifecycle::WorkspaceRegistry,
    diff_local::mirror_preview::{
        plan_directional_mirror, MirrorMode, MirrorRuleOptions, PreflightRiskKind,
    },
    diff_local::space_dups::{
        discover_near_duplicate_images, scan_real_directory, PerceptualHashAlg,
    },
    diff_local::space_timeline::{TimedSnapshot, TimelineObject},
    diff_local::tree_similarity::{confirm_duplicate_trees, TreeCandidate, TreeFileItem},
};

const INDEX_FILE: &str = "_目录索引.md";
const WORKSPACE_MANUAL_REL_PATH: &str = ".diffspan/WORKSPACE_MANUAL.md";
const ORGANIZER_DIR: &str = ".diffspan-organizer";
const RUNS_SUBDIR: &str = "runs";
const UNDO_MANIFEST_FILE: &str = "undo_manifest.json";
const UNDO_SCHEMA: &str = "diff-sdk/git-style-organizer/undo/1";
const TRUNCATION_MARKER: &str = "\n... [truncated <4KiB]";

/// Outcome of applying a workspace manual document.
pub(crate) struct WorkspaceManualOutcome {
    pub(crate) generated_index_path: Option<String>,
    pub(crate) index_byte_len: usize,
    pub(crate) undo_log_path: Option<String>,
    pub(crate) undo_manifest: Option<UndoManifest>,
    pub(crate) run_id: Option<String>,
    pub(crate) preserved_existing_files: Vec<String>,
    pub(crate) written_auxiliary_paths: Vec<String>,
}

fn capture_existing_auxiliary_file(
    workspace_root: &Path,
    rel_path: &str,
    kind: &str,
) -> Option<CreatedFileRecord> {
    let path = workspace_root.join(rel_path);
    let meta = fs::symlink_metadata(&path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    let bytes = fs::read(&path).ok()?;
    Some(CreatedFileRecord {
        rel_path: rel_path.to_string(),
        revision: ContentRevision::of_bytes(&bytes),
        size_bytes: bytes.len() as u64,
        created_by_organizer: false,
        kind: kind.to_string(),
    })
}

fn push_existing_aux(
    workspace_root: &Path,
    rel_path: &str,
    kind: &str,
    out: &mut Vec<CreatedFileRecord>,
) {
    if rel_path.is_empty() || out.iter().any(|record| record.rel_path == rel_path) {
        return;
    }
    if let Some(record) = capture_existing_auxiliary_file(workspace_root, rel_path, kind) {
        out.push(record);
    }
}

/// Write the workspace manual without overwriting an existing one, recording a
/// verified undo manifest for the newly created files.
pub(crate) fn apply_workspace_manual(
    workspace_root: &Path,
    manual_text: &str,
    opts: &OrganizerOptions,
) -> Result<WorkspaceManualOutcome, String> {
    let manual_path = workspace_root.join(WORKSPACE_MANUAL_REL_PATH);
    if fs::symlink_metadata(&manual_path).is_ok() {
        return Ok(WorkspaceManualOutcome {
            generated_index_path: None,
            index_byte_len: 0,
            undo_log_path: None,
            undo_manifest: None,
            run_id: None,
            preserved_existing_files: vec![WORKSPACE_MANUAL_REL_PATH.to_string()],
            written_auxiliary_paths: Vec::new(),
        });
    }

    let root_meta = fs::symlink_metadata(workspace_root)
        .map_err(|e| format!("inspect workspace root {}: {e}", workspace_root.display()))?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return Err(format!(
            "workspace root is not a real directory: {}",
            workspace_root.display()
        ));
    }
    let canon_root = fs::canonicalize(workspace_root)
        .map_err(|e| format!("canonicalize workspace root {}: {e}", workspace_root.display()))?;

    let (run_id, manifest_rel, uses_runs_dir) =
        inspect_manifest_slot(workspace_root, &canon_root)?;

    let diffspan_dir = workspace_root.join(".diffspan");
    match fs::symlink_metadata(&diffspan_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(format!(
                    ".diffspan path is not a real directory: {}",
                    diffspan_dir.display()
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!(
                "inspect .diffspan directory {}: {e}",
                diffspan_dir.display()
            ));
        }
    }

    let mut existed_before_dirs: Vec<String> = Vec::new();
    record_existed_before_ancestors(workspace_root, &diffspan_dir, &mut existed_before_dirs);
    record_existed_before_ancestors(
        workspace_root,
        &workspace_root.join(ORGANIZER_DIR),
        &mut existed_before_dirs,
    );
    if uses_runs_dir {
        record_existed_before_ancestors(
            workspace_root,
            &workspace_root.join(ORGANIZER_DIR).join(RUNS_SUBDIR),
            &mut existed_before_dirs,
        );
    }

    let mut auxiliary_files_before: Vec<CreatedFileRecord> = Vec::new();
    push_existing_aux(
        workspace_root,
        WORKSPACE_MANUAL_REL_PATH,
        "workspace_manual",
        &mut auxiliary_files_before,
    );
    let undo_manifest_rel = format!("{ORGANIZER_DIR}/{UNDO_MANIFEST_FILE}");
    push_existing_aux(
        workspace_root,
        &undo_manifest_rel,
        "undo_manifest",
        &mut auxiliary_files_before,
    );
    push_existing_aux(
        workspace_root,
        &manifest_rel,
        "undo_manifest",
        &mut auxiliary_files_before,
    );

    let mut newly_created_files: Vec<PathBuf> = Vec::new();
    let mut created_dirs: Vec<String> = Vec::new();
    let result = (|| -> Result<WorkspaceManualOutcome, String> {
        ensure_tracked_dir(workspace_root, &diffspan_dir, &mut created_dirs)?;

        let masked = apply_organizer_mask(opts.masking_policy.as_ref(), manual_text);
        let (rev, size_bytes) = write_file_create_new_atomic(&manual_path, masked.as_bytes())?;
        newly_created_files.push(manual_path.clone());

        let created_file_records = vec![CreatedFileRecord {
            rel_path: WORKSPACE_MANUAL_REL_PATH.to_string(),
            revision: rev,
            size_bytes,
            created_by_organizer: true,
            kind: "workspace_manual".to_string(),
        }];
        let created_files = vec![WORKSPACE_MANUAL_REL_PATH.to_string()];

        let manifest_path = workspace_root.join(&manifest_rel);
        let manifest_parent = manifest_path
            .parent()
            .ok_or_else(|| format!("undo manifest has no parent: {}", manifest_path.display()))?;
        ensure_tracked_dir(workspace_root, manifest_parent, &mut created_dirs)?;

        let dir_snapshot = DirectorySnapshot {
            existed_before_dirs: existed_before_dirs.clone(),
            created_dirs: created_dirs.clone(),
            moved_sources_before: Vec::new(),
            moved_destinations_after: Vec::new(),
            auxiliary_files_before: auxiliary_files_before.clone(),
            auxiliary_files_after: created_file_records.clone(),
        };

        let mut manifest = UndoManifest {
            schema_version: UNDO_SCHEMA.to_string(),
            workspace_root: workspace_root.to_string_lossy().into_owned(),
            created_at_nanos: unix_nanos_now(),
            moves: Vec::new(),
            created_files,
            created_dirs: created_dirs.clone(),
            run_id: Some(run_id.clone()),
            manifest_path_rel: Some(manifest_rel.clone()),
            created_file_records,
            directory_snapshot: Some(dir_snapshot),
            manifest_digest: None,
        };
        manifest.manifest_digest = Some(compute_manifest_digest(&manifest)?);

        let encoded = serde_json::to_string_pretty(&manifest)
            .map_err(|e| format!("encode undo manifest: {e}"))?;
        write_file_create_new_atomic(&manifest_path, encoded.as_bytes())?;
        newly_created_files.push(manifest_path);

        Ok(WorkspaceManualOutcome {
            generated_index_path: Some(WORKSPACE_MANUAL_REL_PATH.to_string()),
            index_byte_len: masked.len(),
            written_auxiliary_paths: vec![
                WORKSPACE_MANUAL_REL_PATH.to_string(),
                manifest_rel.clone(),
            ],
            undo_log_path: Some(manifest_rel),
            undo_manifest: Some(manifest),
            run_id: Some(run_id),
            preserved_existing_files: Vec::new(),
        })
    })();

    match result {
        Ok(outcome) => Ok(outcome),
        Err(e) => {
            rollback_apply(workspace_root, &[], &newly_created_files, &created_dirs);
            Err(e)
        }
    }
}

fn compute_manifest_digest(manifest: &UndoManifest) -> Result<String, String> {
    let mut cloned = manifest.clone();
    cloned.manifest_digest = None;
    let bytes = serde_json::to_vec(&cloned)
        .map_err(|e| format!("encode undo manifest for digest: {e}"))?;
    Ok(ContentRevision::of_bytes(&bytes).to_string())
}

fn manifest_is_verified_unmodified(
    manifest: &UndoManifest,
    raw: &str,
    expected_rel: &str,
) -> bool {
    let Some(digest) = manifest.manifest_digest.as_deref() else {
        return false;
    };
    if manifest.manifest_path_rel.as_deref() != Some(expected_rel) {
        return false;
    }
    if compute_manifest_digest(manifest).ok().as_deref() != Some(digest) {
        return false;
    }
    serde_json::to_string_pretty(manifest)
        .ok()
        .is_some_and(|pretty| raw.trim_end_matches('\n') == pretty.trim_end_matches('\n'))
}

fn write_file_create_new_atomic(
    target: &Path,
    bytes: &[u8],
) -> Result<(ContentRevision, u64), String> {
    if fs::symlink_metadata(target).is_ok() {
        return Err(format!(
            "target already exists (refusing overwrite): {}",
            target.display()
        ));
    }

    let parent = target
        .parent()
        .ok_or_else(|| format!("target has no parent: {}", target.display()))?;

    static TMP_SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let nanos = unix_nanos_now();
    let file_name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "target".to_string());
    let tmp_path = parent.join(format!(".{file_name}.{pid}.{nanos}.{seq}.tmp"));

    let write_tmp = || -> Result<(), String> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| format!("create temp file {}: {e}", tmp_path.display()))?;
        file.write_all(bytes)
            .map_err(|e| format!("write temp file {}: {e}", tmp_path.display()))?;
        file.sync_all()
            .map_err(|e| format!("sync temp file {}: {e}", tmp_path.display()))?;
        Ok(())
    };
    if let Err(e) = write_tmp() {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    struct VerificationCleanup<'a> {
        target: &'a std::path::Path,
        bytes: &'a [u8],
        armed: bool,
    }
    impl Drop for VerificationCleanup<'_> {
        fn drop(&mut self) {
            if !self.armed {
                return;
            }
            let keep = matches!(
                fs::read(self.target),
                Ok(disk) if disk.as_slice() == self.bytes
            );
            if !keep {
                let _ = fs::remove_file(self.target);
            }
        }
    }
    let mut verification_cleanup = VerificationCleanup {
        target,
        bytes,
        armed: false,
    };

    match fs::hard_link(&tmp_path, target) {
        Ok(()) => {
            verification_cleanup.armed = true;
            let _ = fs::remove_file(&tmp_path);
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "target already exists (refusing overwrite): {}",
                target.display()
            ));
        }
        Err(_) => {
            let _ = fs::remove_file(&tmp_path);
            let mut file = match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(target)
            {
                Ok(file) => {
                    verification_cleanup.armed = true;
                    file
                }
                Err(e) => {
                    return Err(format!("create target file {}: {e}", target.display()));
                }
            };
            if let Err(e) = file.write_all(bytes) {
                drop(file);
                let _ = fs::remove_file(target);
                return Err(format!("write target file {}: {e}", target.display()));
            }
            if let Err(e) = file.sync_all() {
                drop(file);
                let _ = fs::remove_file(target);
                return Err(format!("sync target file {}: {e}", target.display()));
            }
        }
    }

    let disk = fs::read(target)
        .map_err(|e| format!("read back target file {}: {e}", target.display()))?;
    if disk.as_slice() != bytes {
        return Err(format!(
            "read-back mismatch for target file {}",
            target.display()
        ));
    }
    Ok((ContentRevision::of_bytes(&disk), disk.len() as u64))
}

fn next_monotonic_run_id(organizer_dir: &Path) -> String {
    static RUN_SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = RUN_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut stamp = unix_nanos_now();

    let runs_dir = organizer_dir.join(RUNS_SUBDIR);
    let mut max_existing: Option<String> = None;
    if let Ok(read_dir) = fs::read_dir(&runs_dir) {
        for entry in read_dir.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                let stem_owned = stem.to_string();
                if max_existing
                    .as_deref()
                    .map_or(true, |current| stem_owned.as_str() > current)
                {
                    max_existing = Some(stem_owned);
                }
            }
        }
    }

    let mut candidate = format!("run-{stamp:020}-{seq:06}");
    while max_existing
        .as_deref()
        .is_some_and(|m| candidate.as_str() <= m)
    {
        stamp += 1;
        candidate = format!("run-{stamp:020}-{seq:06}");
    }
    candidate
}

fn inspect_manifest_slot(
    workspace_root: &Path,
    canon_root: &Path,
) -> Result<(String, String, bool), String> {
    let organizer_dir = workspace_root.join(ORGANIZER_DIR);
    match fs::symlink_metadata(&organizer_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(format!(
                    "organizer directory is not a real directory: {}",
                    organizer_dir.display()
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!(
                "inspect organizer directory {}: {e}",
                organizer_dir.display()
            ));
        }
    }

    let primary = organizer_dir.join(UNDO_MANIFEST_FILE);
    match fs::symlink_metadata(&primary) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok((
                next_monotonic_run_id(&organizer_dir),
                format!("{ORGANIZER_DIR}/{UNDO_MANIFEST_FILE}"),
                false,
            ));
        }
        Err(e) => {
            return Err(format!(
                "inspect undo manifest {}: {e}",
                primary.display()
            ));
        }
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(format!(
                    "undo manifest is not a regular file: {}",
                    primary.display()
                ));
            }
        }
    }

    let raw = fs::read_to_string(&primary)
        .map_err(|e| format!("read undo manifest {}: {e}", primary.display()))?;
    let existing: UndoManifest = serde_json::from_str(&raw)
        .map_err(|e| format!("decode undo manifest {}: {e}", primary.display()))?;
    if existing.schema_version != UNDO_SCHEMA {
        return Err(format!(
            "unsupported undo manifest schema in {}",
            primary.display()
        ));
    }
    if fs::canonicalize(Path::new(&existing.workspace_root)).ok().as_deref() != Some(canon_root) {
        return Err(format!(
            "undo manifest {} belongs to a different workspace root",
            primary.display()
        ));
    }
    if existing.manifest_digest.is_some()
        && !manifest_is_verified_unmodified(
            &existing,
            &raw,
            &format!("{ORGANIZER_DIR}/{UNDO_MANIFEST_FILE}"),
        )
    {
        return Err(format!(
            "undo manifest {} was modified or tampered with (refusing overwrite)",
            primary.display()
        ));
    }

    let runs_dir = organizer_dir.join(RUNS_SUBDIR);
    match fs::symlink_metadata(&runs_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(format!(
                    "runs directory is not a real directory: {}",
                    runs_dir.display()
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!(
                "inspect runs directory {}: {e}",
                runs_dir.display()
            ));
        }
    }

    let run_id = next_monotonic_run_id(&organizer_dir);
    Ok((
        run_id.clone(),
        format!("{ORGANIZER_DIR}/{RUNS_SUBDIR}/{run_id}.json"),
        true,
    ))
}

fn record_existed_before_ancestors(
    root: &Path,
    target_dir: &Path,
    existed_before_dirs: &mut Vec<String>,
) {
    let Ok(rel) = target_dir.strip_prefix(root) else {
        return;
    };
    let mut prefix = PathBuf::new();
    for component in rel.components() {
        if !matches!(component, Component::Normal(_)) {
            continue;
        }
        prefix.push(component.as_os_str());
        let candidate = root.join(&prefix);
        let exists_as_dir = fs::symlink_metadata(&candidate)
            .map(|m| m.is_dir() && !m.file_type().is_symlink())
            .unwrap_or(false);
        if exists_as_dir {
            let rel_slash = prefix
                .components()
                .filter_map(|c| c.as_os_str().to_str())
                .collect::<Vec<_>>()
                .join("/");
            push_unique(existed_before_dirs, &rel_slash);
        }
    }
}

fn rollback_apply(
    workspace_root: &Path,
    applied_moves: &[(PathBuf, PathBuf, ContentRevision)],
    newly_created_files: &[PathBuf],
    created_dirs: &[String],
) {
    for path in newly_created_files.iter().rev() {
        let _ = fs::remove_file(path);
    }
    for (from, to, rev) in applied_moves.iter().rev() {
        let _ = move_file(to, from, Some(rev));
    }
    let mut dirs_sorted: Vec<&String> = created_dirs.iter().collect();
    dirs_sorted.sort_by_key(|rel| std::cmp::Reverse(rel.matches('/').count()));
    for rel in dirs_sorted {
        let _ = fs::remove_dir(workspace_root.join(rel));
    }
}

/// Build the space report and optionally apply fold moves, generated files and
/// project-registry rebinding when `opts.apply_changes` is true.
pub(crate) fn execute_or_plan_organization(
    workspace_root: &Path,
    extracted: ExtractGraphOutput,
    plans: &[DraftGroupPlan],
    opts: &OrganizerOptions,
) -> Result<OrganizeReport, String> {
    let mut kondo_caches: Vec<KondoCacheFinding> =
        discover_build_cache_projects(workspace_root, false)
            .into_iter()
            .map(|p| {
                let ai = is_ai_model_cache_path(Path::new(&p.root_path)).is_some()
                    || p.artifact_dirs
                        .iter()
                        .any(|d| is_ai_model_cache_path(Path::new(d)).is_some());
                KondoCacheFinding {
                    project_name: p.project_name,
                    project_type: p.project_type,
                    root_path: p.root_path,
                    artifact_dirs: p.artifact_dirs,
                    estimated_bytes: p.estimated_bytes,
                    hard_protected: ai,
                }
            })
            .collect();
    for reason in &extracted.exempted {
        if let ExemptReason::AiModelCache { provider, rel_path } = reason {
            kondo_caches.push(KondoCacheFinding {
                project_name: rel_path.clone(),
                project_type: provider.clone(),
                root_path: workspace_root.join(rel_path).to_string_lossy().into_owned(),
                artifact_dirs: vec![rel_path.clone()],
                estimated_bytes: 0,
                hard_protected: true,
            });
        }
    }
    #[cfg(feature = "directory")]
    let duplicate_trees = discover_nested_duplicates(workspace_root, &extracted.exempted);
    #[cfg(not(feature = "directory"))]
    let duplicate_trees: Vec<NestedDuplicateSuggestion> = Vec::new();
    #[cfg(feature = "directory")]
    let visual_duplicate_clusters =
        discover_visual_duplicates(workspace_root, &extracted.exempted, opts.image_max_hamming);
    #[cfg(not(feature = "directory"))]
    let visual_duplicate_clusters: Vec<VisualDuplicateCluster> = Vec::new();

    let mut cold_drive_checks = Vec::new();
    let mut exempted_subtrees = extracted.exempted.clone();
    for target in &opts.cold_drive_targets {
        let check = check_cold_drive(workspace_root, target);
        if check.detached {
            exempted_subtrees.push(ExemptReason::ColdDriveStub {
                target: check.target_path.clone(),
                detail: check.detail.clone(),
            });
        }
        cold_drive_checks.push(check);
    }
    let exempt_workspace = extracted
        .exempted
        .iter()
        .find(|reason| match reason {
            ExemptReason::CodeRepository { rel_path, .. }
            | ExemptReason::AiModelCache { rel_path, .. }
            | ExemptReason::OrganizerArtifact { rel_path }
            | ExemptReason::SymlinkSkipped { rel_path } => {
                matches!(rel_path.trim(), "" | "." | "/")
            }
            ExemptReason::ColdDriveStub { .. } => false,
        })
        .cloned();
    let (waterfall_history_insufficient, waterfall_net_bytes) = match &opts.previous_snapshot {
        None => (true, 0),
        Some(prev) => compute_waterfall(&extracted.before_entries, prev, opts.snapshot_day_index)?,
    };
    let before_snapshot = snapshot(
        "before",
        extracted
            .before_entries
            .iter()
            .map(|(path, size, rev)| delta_entry(path, Some(*size), Some(rev.clone())))
            .collect(),
    );
    let mut after_entries = before_snapshot.entries.clone();
    for mv in plans.iter().flat_map(|plan| plan.moves.iter()) {
        let position = after_entries
            .iter()
            .position(|e| e.path == mv.from_rel_path);
        let moved_size = position.and_then(|i| after_entries.remove(i).size_bytes);
        after_entries.push(delta_entry(
            &mv.to_rel_path,
            moved_size,
            Some(mv.revision.clone()),
        ));
    }
    after_entries.sort_by(|a, b| a.path.cmp(&b.path));
    let after_snapshot = snapshot("after", after_entries);
    let delta = compute_set_delta(&before_snapshot, &after_snapshot, CollectionMode::UniqueKey);
    let move_analysis = analyze_moves(&delta, &before_snapshot, &after_snapshot);

    let total_planned_moves: usize = plans.iter().map(|p| p.moves.len()).sum();
    let (unresolved_conflicts, mut skipped_paths, mut preserved_existing_files) =
        collect_plan_scope(workspace_root, plans, total_planned_moves);

    if !opts.apply_changes {
        return Ok(OrganizeReport {
            workspace_root: workspace_root.to_string_lossy().into_owned(),
            exempt_workspace,
            exempted_subtrees,
            groups: plans.iter().map(|p| p.summary.clone()).collect(),
            association_edges: extracted.edges.clone(),
            kondo_caches,
            duplicate_trees,
            visual_duplicate_clusters,
            cold_drive_checks,
            move_receipts: Vec::new(),
            waterfall_history_insufficient,
            waterfall_net_bytes,
            generated_index_path: None,
            index_byte_len: 0,
            undo_log_path: None,
            undo_manifest: None,
            applied: false,
            preserved_existing_files,
            unresolved_conflicts,
            skipped_paths,
            completed: false,
            run_id: None,
            auxiliary_files_written: false,
            written_auxiliary_paths: Vec::new(),
        });
    }

    if opts.apply_changes && total_planned_moves == 0 {
        return Ok(OrganizeReport {
            workspace_root: workspace_root.to_string_lossy().into_owned(),
            exempt_workspace,
            exempted_subtrees,
            groups: plans.iter().map(|p| p.summary.clone()).collect(),
            association_edges: extracted.edges.clone(),
            kondo_caches,
            duplicate_trees,
            visual_duplicate_clusters,
            cold_drive_checks,
            move_receipts: Vec::new(),
            waterfall_history_insufficient,
            waterfall_net_bytes,
            generated_index_path: None,
            index_byte_len: 0,
            undo_log_path: None,
            undo_manifest: None,
            applied: false,
            preserved_existing_files,
            unresolved_conflicts,
            skipped_paths,
            completed: false,
            run_id: None,
            auxiliary_files_written: false,
            written_auxiliary_paths: Vec::new(),
        });
    }

    // Phase 0: pre-flight validation before any draft is moved or any file written.
    let workspace_meta = fs::symlink_metadata(workspace_root)
        .map_err(|e| format!("inspect workspace root {}: {e}", workspace_root.display()))?;
    if workspace_meta.file_type().is_symlink() {
        return Err(format!(
            "workspace root must not be a symlink: {}",
            workspace_root.display()
        ));
    }
    if !workspace_meta.is_dir() {
        return Err(format!(
            "workspace root is not a directory: {}",
            workspace_root.display()
        ));
    }
    let canon_root = fs::canonicalize(workspace_root)
        .map_err(|e| format!("canonicalize workspace root {}: {e}", workspace_root.display()))?;

    let (run_id, manifest_rel, uses_runs_dir) =
        inspect_manifest_slot(workspace_root, &canon_root)?;

    let mut seen_dests: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for plan in plans {
        for mv in &plan.moves {
            let from_rel = validate_strict_relative_path(&mv.from_rel_path, false)?;
            let to_rel = validate_strict_relative_path(&mv.to_rel_path, false)?;
            if !seen_dests.insert(mv.to_rel_path.clone()) {
                return Err(format!("duplicate move destination: {}", mv.to_rel_path));
            }
            let from_path =
                canonicalize_checked_target(&canon_root, workspace_root, &from_rel, false)?;
            let from_meta = fs::symlink_metadata(&from_path)
                .map_err(|e| format!("inspect move source {}: {e}", from_path.display()))?;
            if from_meta.file_type().is_symlink() {
                return Err(format!(
                    "move source is a symlink: {}",
                    from_path.display()
                ));
            }
            if !from_meta.is_file() {
                return Err(format!(
                    "move source is not a regular file: {}",
                    from_path.display()
                ));
            }
            let bytes = fs::read(&from_path)
                .map_err(|e| format!("read move source {}: {e}", from_path.display()))?;
            if ContentRevision::of_bytes(&bytes) != mv.revision {
                return Err(format!(
                    "move source revision mismatch: {}",
                    from_path.display()
                ));
            }
            let to_path =
                canonicalize_checked_target(&canon_root, workspace_root, &to_rel, false)?;
            match fs::symlink_metadata(&to_path) {
                Ok(_) => {
                    return Err(format!(
                        "move destination already exists: {}",
                        to_path.display()
                    ));
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(format!(
                        "inspect move destination {}: {e}",
                        to_path.display()
                    ));
                }
            }
            if let Some(parent) = to_path.parent() {
                match fs::symlink_metadata(parent) {
                    Ok(parent_meta) => {
                        if parent_meta.file_type().is_symlink() {
                            return Err(format!(
                                "move destination parent is a symlink: {}",
                                parent.display()
                            ));
                        }
                        if !parent_meta.is_dir() {
                            return Err(format!(
                                "move destination parent is not a directory: {}",
                                parent.display()
                            ));
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        return Err(format!(
                            "inspect move destination parent {}: {e}",
                            parent.display()
                        ));
                    }
                }
            }
        }
    }

    for plan in plans {
        if plan.moves.is_empty() {
            continue;
        }
        let folded_dir = workspace_root.join(&plan.summary.folded_dir_rel_path);
        match fs::symlink_metadata(&folded_dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "folded directory is a symlink: {}",
                        folded_dir.display()
                    ));
                }
                if !meta.is_dir() {
                    return Err(format!(
                        "folded directory is not a directory: {}",
                        folded_dir.display()
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!(
                    "inspect folded directory {}: {e}",
                    folded_dir.display()
                ));
            }
        }
        let history_path = workspace_root.join(&plan.summary.history_doc_rel_path);
        if fs::symlink_metadata(&history_path).is_ok() {
            push_unique(
                &mut preserved_existing_files,
                &plan.summary.history_doc_rel_path,
            );
            push_unique(&mut skipped_paths, &plan.summary.history_doc_rel_path);
        }
    }
    let index_path = workspace_root.join(INDEX_FILE);
    if fs::symlink_metadata(&index_path).is_ok() {
        push_unique(&mut preserved_existing_files, INDEX_FILE);
        push_unique(&mut skipped_paths, INDEX_FILE);
    }

    let mut existed_before_dirs: Vec<String> = Vec::new();
    for plan in plans {
        if plan.moves.is_empty() {
            continue;
        }
        record_existed_before_ancestors(
            workspace_root,
            &workspace_root.join(&plan.summary.folded_dir_rel_path),
            &mut existed_before_dirs,
        );
    }
    record_existed_before_ancestors(
        workspace_root,
        &workspace_root.join(ORGANIZER_DIR),
        &mut existed_before_dirs,
    );
    if uses_runs_dir {
        record_existed_before_ancestors(
            workspace_root,
            &workspace_root.join(ORGANIZER_DIR).join(RUNS_SUBDIR),
            &mut existed_before_dirs,
        );
    }

    let mut auxiliary_files_before: Vec<CreatedFileRecord> = Vec::new();
    push_existing_aux(
        workspace_root,
        INDEX_FILE,
        "index",
        &mut auxiliary_files_before,
    );
    for plan in plans {
        if plan.moves.is_empty() {
            continue;
        }
        if !plan.summary.history_doc_rel_path.is_empty() {
            push_existing_aux(
                workspace_root,
                &plan.summary.history_doc_rel_path,
                "history_log",
                &mut auxiliary_files_before,
            );
        }
    }
    push_existing_aux(
        workspace_root,
        WORKSPACE_MANUAL_REL_PATH,
        "workspace_manual",
        &mut auxiliary_files_before,
    );
    let undo_manifest_rel = format!("{ORGANIZER_DIR}/{UNDO_MANIFEST_FILE}");
    push_existing_aux(
        workspace_root,
        &undo_manifest_rel,
        "undo_manifest",
        &mut auxiliary_files_before,
    );
    push_existing_aux(
        workspace_root,
        &manifest_rel,
        "undo_manifest",
        &mut auxiliary_files_before,
    );

    // Transactional apply with full rollback on any failure.
    let mut move_receipts = Vec::new();
    let mut applied_moves: Vec<(PathBuf, PathBuf, ContentRevision)> = Vec::new();
    let mut newly_created_files: Vec<PathBuf> = Vec::new();
    let mut created_dirs: Vec<String> = Vec::new();
    let mut created_files: Vec<String> = Vec::new();
    let mut created_file_records: Vec<CreatedFileRecord> = Vec::new();
    let mut moved_sources_before: Vec<FileStateSnapshot> = Vec::new();
    let mut moved_destinations_after: Vec<FileStateSnapshot> = Vec::new();
    let mut undo_entries: Vec<UndoEntry> = Vec::new();
    let mut generated_index_path: Option<String> = None;
    let mut index_byte_len = 0usize;
    let mut undo_log_path: Option<String> = None;
    let mut undo_manifest: Option<UndoManifest> = None;

    let apply_result: Result<(), String> = (|| -> Result<(), String> {
        for plan in plans {
            for mv in &plan.moves {
                let from_path = workspace_root.join(&mv.from_rel_path);
                let to_path = workspace_root.join(&mv.to_rel_path);
                let size_bytes = fs::metadata(&from_path)
                    .map_err(|e| format!("stat move source {}: {e}", from_path.display()))?
                    .len();
                if let Some(parent) = to_path.parent().filter(|p| !p.as_os_str().is_empty()) {
                    ensure_tracked_dir(workspace_root, parent, &mut created_dirs)?;
                }
                move_file(&from_path, &to_path, Some(&mv.revision))?;
                applied_moves.push((from_path, to_path, mv.revision.clone()));
                moved_sources_before.push(FileStateSnapshot {
                    rel_path: mv.from_rel_path.clone(),
                    size_bytes,
                    revision: mv.revision.clone(),
                });
                moved_destinations_after.push(FileStateSnapshot {
                    rel_path: mv.to_rel_path.clone(),
                    size_bytes,
                    revision: mv.revision.clone(),
                });
                undo_entries.push(UndoEntry {
                    original_rel_path: mv.from_rel_path.clone(),
                    folded_rel_path: mv.to_rel_path.clone(),
                    revision: mv.revision.clone(),
                });
                let status = move_status_for(&move_analysis, &mv.from_rel_path, &mv.to_rel_path);
                move_receipts.push(MoveRebindReceipt {
                    from_rel_path: mv.from_rel_path.clone(),
                    to_rel_path: mv.to_rel_path.clone(),
                    revision: mv.revision.clone(),
                    move_status: status.to_string(),
                    registry_rebound: false,
                });
            }
        }
        for plan in plans {
            if plan.moves.is_empty() {
                continue;
            }
            ensure_tracked_dir(
                workspace_root,
                &workspace_root.join(&plan.summary.folded_dir_rel_path),
                &mut created_dirs,
            )?;
            if !preserved_existing_files
                .iter()
                .any(|p| p == &plan.summary.history_doc_rel_path)
            {
                let history_path = workspace_root.join(&plan.summary.history_doc_rel_path);
                let masked =
                    apply_organizer_mask(opts.masking_policy.as_ref(), &plan.history_markdown);
                let (rev, size_bytes) =
                    write_file_create_new_atomic(&history_path, masked.as_bytes())?;
                newly_created_files.push(history_path);
                push_unique(&mut created_files, &plan.summary.history_doc_rel_path);
                created_file_records.push(CreatedFileRecord {
                    rel_path: plan.summary.history_doc_rel_path.clone(),
                    revision: rev,
                    size_bytes,
                    created_by_organizer: true,
                    kind: "history_log".to_string(),
                });
            }
        }
        let rebound = rebind_registry(opts, workspace_root)?;
        for receipt in &mut move_receipts {
            receipt.registry_rebound = rebound;
        }
        if !preserved_existing_files.iter().any(|p| p == INDEX_FILE) {
            let index_text = render_index(workspace_root, plans, &move_receipts);
            let index_text = apply_organizer_mask(opts.masking_policy.as_ref(), &index_text);
            let index_text = truncate_index(index_text, opts.max_index_bytes);
            let index_path = workspace_root.join(INDEX_FILE);
            let (rev, size_bytes) =
                write_file_create_new_atomic(&index_path, index_text.as_bytes())?;
            newly_created_files.push(index_path);
            push_unique(&mut created_files, INDEX_FILE);
            created_file_records.push(CreatedFileRecord {
                rel_path: INDEX_FILE.to_string(),
                revision: rev,
                size_bytes,
                created_by_organizer: true,
                kind: "index".to_string(),
            });
            generated_index_path = Some(INDEX_FILE.to_string());
            index_byte_len = size_bytes as usize;
        }
        let manifest_path = workspace_root.join(&manifest_rel);
        if let Some(parent) = manifest_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
        {
            ensure_tracked_dir(workspace_root, parent, &mut created_dirs)?;
        }
        let dir_snapshot = DirectorySnapshot {
            existed_before_dirs: existed_before_dirs.clone(),
            created_dirs: created_dirs.clone(),
            moved_sources_before: moved_sources_before.clone(),
            moved_destinations_after: moved_destinations_after.clone(),
            auxiliary_files_before: auxiliary_files_before.clone(),
            auxiliary_files_after: created_file_records.clone(),
        };
        let mut manifest = UndoManifest {
            schema_version: UNDO_SCHEMA.to_string(),
            workspace_root: workspace_root.to_string_lossy().into_owned(),
            created_at_nanos: unix_nanos_now(),
            moves: undo_entries.clone(),
            created_files: created_files.clone(),
            created_dirs: created_dirs.clone(),
            run_id: Some(run_id.clone()),
            manifest_path_rel: Some(manifest_rel.clone()),
            created_file_records: created_file_records.clone(),
            directory_snapshot: Some(dir_snapshot),
            manifest_digest: None,
        };
        manifest.manifest_digest = Some(compute_manifest_digest(&manifest)?);
        let encoded = serde_json::to_string_pretty(&manifest)
            .map_err(|e| format!("encode undo manifest: {e}"))?;
        write_file_create_new_atomic(&manifest_path, encoded.as_bytes())?;
        newly_created_files.push(manifest_path);
        undo_log_path = Some(manifest_rel.clone());
        undo_manifest = Some(manifest);
        Ok(())
    })();

    if let Err(e) = apply_result {
        rollback_apply(
            workspace_root,
            &applied_moves,
            &newly_created_files,
            &created_dirs,
        );
        return Err(e);
    }

    let mut written_auxiliary_paths: Vec<String> = Vec::new();
    for created in &created_files {
        push_unique(&mut written_auxiliary_paths, created.as_str());
    }
    push_unique(&mut written_auxiliary_paths, manifest_rel.as_str());
    let auxiliary_files_written = !written_auxiliary_paths.is_empty();

    let completed = !move_receipts.is_empty()
        && unresolved_conflicts.is_empty()
        && skipped_paths.is_empty()
        && preserved_existing_files.is_empty();

    Ok(OrganizeReport {
        workspace_root: workspace_root.to_string_lossy().into_owned(),
        exempt_workspace,
        exempted_subtrees,
        groups: plans.iter().map(|p| p.summary.clone()).collect(),
        association_edges: extracted.edges.clone(),
        kondo_caches,
        duplicate_trees,
        visual_duplicate_clusters,
        cold_drive_checks,
        move_receipts,
        waterfall_history_insufficient,
        waterfall_net_bytes,
        generated_index_path,
        index_byte_len,
        undo_log_path,
        undo_manifest,
        applied: true,
        preserved_existing_files,
        unresolved_conflicts,
        skipped_paths,
        completed,
        run_id: Some(run_id),
        auxiliary_files_written,
        written_auxiliary_paths,
    })
}

struct CheckedMove {
    folded: PathBuf,
    original: PathBuf,
    original_rel: PathBuf,
}

/// Validate and normalize a manifest path that must stay strictly inside the
/// workspace root. Only `Normal` components are accepted (plus an optional
/// leading `.` when `allow_cur_dir` is set for directory-cleanup entries).
fn validate_strict_relative_path(raw: &str, allow_cur_dir: bool) -> Result<PathBuf, String> {
    if raw.is_empty() {
        return Err("relative path is empty".to_string());
    }
    if raw.contains('\0') {
        return Err("relative path contains a NUL byte".to_string());
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(format!("absolute path is not allowed: {raw}"));
    }
    if raw.contains('\\') {
        return Err(format!("backslash separator is not allowed: {raw}"));
    }
    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(format!("drive-qualified path is not allowed: {raw}"));
    }
    let mut normalized = PathBuf::new();
    for (index, component) in Path::new(raw).components().enumerate() {
        match component {
            Component::Normal(segment) => normalized.push(segment),
            Component::CurDir if allow_cur_dir && index == 0 => {}
            Component::CurDir => {
                return Err(format!("current-directory component is not allowed: {raw}"))
            }
            Component::ParentDir => {
                return Err(format!("parent-directory traversal is not allowed: {raw}"))
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(format!("absolute path is not allowed: {raw}"))
            }
        }
    }
    if normalized.as_os_str().is_empty() && !allow_cur_dir {
        return Err(format!(
            "relative path resolves to the workspace root: {raw}"
        ));
    }
    Ok(normalized)
}

/// Verify that every existing prefix of `root.join(rel)` (including `root`
/// itself) is free of symlinks and that the deepest existing ancestor
/// canonicalizes inside `canon_root`. Missing intermediate directories are only
/// created when `create_missing_parents` is true, which callers must do after
/// phase-0 validation has accepted the whole manifest.
fn canonicalize_checked_target(
    canon_root: &Path,
    root: &Path,
    rel: &Path,
    create_missing_parents: bool,
) -> Result<PathBuf, String> {
    let root_meta = fs::symlink_metadata(root)
        .map_err(|e| format!("inspect workspace root {}: {e}", root.display()))?;
    if root_meta.file_type().is_symlink() {
        return Err(format!("workspace root is a symlink: {}", root.display()));
    }
    if !root_meta.is_dir() {
        return Err(format!(
            "workspace root is not a directory: {}",
            root.display()
        ));
    }
    let component_count = rel.components().count();
    if component_count == 0 {
        return Err(format!("relative path is empty: {}", rel.display()));
    }
    let mut current = root.to_path_buf();
    let mut deepest_existing = root.to_path_buf();
    for (index, component) in rel.components().enumerate() {
        let Component::Normal(segment) = component else {
            return Err(format!(
                "invalid relative path component in {}",
                rel.display()
            ));
        };
        current.push(segment);
        let is_last = index + 1 == component_count;
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "refusing symlink in workspace path: {}",
                        current.display()
                    ));
                }
                if !is_last && !meta.is_dir() {
                    return Err(format!(
                        "workspace path component is not a directory: {}",
                        current.display()
                    ));
                }
                deepest_existing = current.clone();
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if create_missing_parents && !is_last {
                    fs::create_dir(&current)
                        .map_err(|e| format!("create directory {}: {e}", current.display()))?;
                    let created_meta = fs::symlink_metadata(&current)
                        .map_err(|e| format!("inspect created dir {}: {e}", current.display()))?;
                    if created_meta.file_type().is_symlink() {
                        return Err(format!(
                            "refusing symlink in workspace path: {}",
                            current.display()
                        ));
                    }
                    deepest_existing = current.clone();
                } else {
                    break;
                }
            }
            Err(err) => {
                return Err(format!("inspect path {}: {err}", current.display()));
            }
        }
    }
    let canon_ancestor = fs::canonicalize(&deepest_existing).map_err(|e| {
        format!(
            "canonicalize workspace path {}: {e}",
            deepest_existing.display()
        )
    })?;
    if !canon_ancestor.starts_with(canon_root) {
        return Err(format!(
            "path escapes workspace root: {}",
            root.join(rel).display()
        ));
    }
    Ok(root.join(rel))
}

/// Restore folded files from an undo manifest, verify digests and remove every
/// generated file and directory.
pub(crate) fn execute_undo(undo_manifest_path: &Path) -> Result<UndoExecutionReport, String> {
    let manifest_meta = fs::symlink_metadata(undo_manifest_path).map_err(|e| {
        format!(
            "inspect undo manifest {}: {e}",
            undo_manifest_path.display()
        )
    })?;
    if manifest_meta.file_type().is_symlink() {
        return Err(format!(
            "refusing symlink undo manifest: {}",
            undo_manifest_path.display()
        ));
    }
    if !manifest_meta.is_file() {
        return Err(format!(
            "undo manifest is not a regular file: {}",
            undo_manifest_path.display()
        ));
    }

    let manifest_file_name = undo_manifest_path.file_name().ok_or_else(|| {
        format!(
            "undo manifest path has no file name: {}",
            undo_manifest_path.display()
        )
    })?;
    let parent = undo_manifest_path.parent().ok_or_else(|| {
        format!(
            "undo manifest path has no parent directory: {}",
            undo_manifest_path.display()
        )
    })?;
    let is_organizer_parent = parent.file_name() == Some(std::ffi::OsStr::new(ORGANIZER_DIR));
    let is_runs_parent = parent.file_name() == Some(std::ffi::OsStr::new(RUNS_SUBDIR));

    let (is_primary, organizer_dir) = if manifest_file_name
        == std::ffi::OsStr::new(UNDO_MANIFEST_FILE)
        && is_organizer_parent
    {
        (true, parent)
    } else if manifest_file_name.to_string_lossy().ends_with(".json") && is_runs_parent {
        let grandparent = parent.parent().ok_or_else(|| {
            format!(
                "runs directory has no containing organizer directory: {}",
                parent.display()
            )
        })?;
        if grandparent.file_name() != Some(std::ffi::OsStr::new(ORGANIZER_DIR)) {
            return Err(format!(
                "runs directory is not inside {ORGANIZER_DIR}: {}",
                undo_manifest_path.display()
            ));
        }
        let runs_meta = fs::symlink_metadata(parent)
            .map_err(|e| format!("inspect runs directory {}: {e}", parent.display()))?;
        if runs_meta.file_type().is_symlink() {
            return Err(format!(
                "refusing symlink runs directory: {}",
                parent.display()
            ));
        }
        if !runs_meta.is_dir() {
            return Err(format!(
                "runs path is not a directory: {}",
                parent.display()
            ));
        }
        (false, grandparent)
    } else {
        return Err(format!(
            "undo manifest path must be {ORGANIZER_DIR}/{UNDO_MANIFEST_FILE} or {ORGANIZER_DIR}/{RUNS_SUBDIR}/*.json: {}",
            undo_manifest_path.display()
        ));
    };

    let org_meta = fs::symlink_metadata(organizer_dir).map_err(|e| {
        format!(
            "inspect organizer directory {}: {e}",
            organizer_dir.display()
        )
    })?;
    if org_meta.file_type().is_symlink() {
        return Err(format!(
            "refusing symlink organizer directory: {}",
            organizer_dir.display()
        ));
    }
    if !org_meta.is_dir() {
        return Err(format!(
            "organizer path is not a directory: {}",
            organizer_dir.display()
        ));
    }
    let manifest_workspace_dir = match organizer_dir.parent() {
        Some(parent) if parent.as_os_str().is_empty() => Path::new("."),
        Some(parent) => parent,
        None => {
            return Err(format!(
                "organizer directory has no containing workspace: {}",
                organizer_dir.display()
            ))
        }
    };
    let ws_meta = fs::symlink_metadata(manifest_workspace_dir).map_err(|e| {
        format!(
            "inspect manifest workspace {}: {e}",
            manifest_workspace_dir.display()
        )
    })?;
    if ws_meta.file_type().is_symlink() {
        return Err(format!(
            "refusing symlink manifest workspace: {}",
            manifest_workspace_dir.display()
        ));
    }
    if !ws_meta.is_dir() {
        return Err(format!(
            "manifest workspace is not a directory: {}",
            manifest_workspace_dir.display()
        ));
    }
    let canon_manifest_workspace = fs::canonicalize(manifest_workspace_dir).map_err(|e| {
        format!(
            "canonicalize manifest workspace {}: {e}",
            manifest_workspace_dir.display()
        )
    })?;
    let canon_organizer_dir = fs::canonicalize(organizer_dir).map_err(|e| {
        format!(
            "canonicalize organizer directory {}: {e}",
            organizer_dir.display()
        )
    })?;
    if canon_organizer_dir.parent() != Some(canon_manifest_workspace.as_path()) {
        return Err(format!(
            "organizer directory {} is not inside manifest workspace {}",
            organizer_dir.display(),
            manifest_workspace_dir.display()
        ));
    }

    let mut raw = fs::read_to_string(undo_manifest_path)
        .map_err(|e| format!("read undo manifest {}: {e}", undo_manifest_path.display()))?;
    let mut manifest: UndoManifest = serde_json::from_str(&raw)
        .map_err(|e| format!("decode undo manifest {}: {e}", undo_manifest_path.display()))?;

    let verify_manifest_workspace = |manifest: &UndoManifest,
                                     manifest_path: &Path|
     -> Result<(), String> {
        let root = PathBuf::from(manifest.workspace_root.as_str());
        let root_meta = fs::symlink_metadata(&root)
            .map_err(|e| format!("inspect workspace root {}: {e}", root.display()))?;
        if root_meta.file_type().is_symlink() {
            return Err(format!("workspace root is a symlink: {}", root.display()));
        }
        if !root_meta.is_dir() {
            return Err(format!(
                "workspace root is not a directory: {}",
                root.display()
            ));
        }
        let canon_root = fs::canonicalize(&root)
            .map_err(|e| format!("canonicalize workspace root {}: {e}", root.display()))?;
        if canon_root != canon_manifest_workspace {
            return Err(format!(
                "undo manifest {} workspace_root {} does not match containing workspace {}",
                manifest_path.display(),
                root.display(),
                manifest_workspace_dir.display()
            ));
        }
        Ok(())
    };
    verify_manifest_workspace(&manifest, undo_manifest_path)?;

    let mut effective_manifest_path = undo_manifest_path.to_path_buf();
    if is_primary {
        let runs_dir = organizer_dir.join(RUNS_SUBDIR);
        if let Ok(runs_meta) = fs::symlink_metadata(&runs_dir) {
            if runs_meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing symlink runs directory: {}",
                    runs_dir.display()
                ));
            }
            if !runs_meta.is_dir() {
                return Err(format!(
                    "runs path is not a directory: {}",
                    runs_dir.display()
                ));
            }
            let entries = fs::read_dir(&runs_dir)
                .map_err(|e| format!("read runs directory {}: {e}", runs_dir.display()))?;
            let mut candidates: Vec<(std::ffi::OsString, PathBuf)> = Vec::new();
            for entry in entries {
                let entry = entry.map_err(|e| {
                    format!(
                        "read runs directory entry {}: {e}",
                        runs_dir.display()
                    )
                })?;
                let entry_path = entry.path();
                let entry_meta = fs::symlink_metadata(&entry_path)
                    .map_err(|e| format!("inspect runs entry {}: {e}", entry_path.display()))?;
                if entry_meta.file_type().is_symlink() {
                    return Err(format!(
                        "refusing symlink runs entry: {}",
                        entry_path.display()
                    ));
                }
                if entry_meta.is_file() {
                    if let Some(name) = entry_path.file_name() {
                        if name.to_string_lossy().ends_with(".json") {
                            candidates.push((name.to_os_string(), entry_path));
                        }
                    }
                }
            }
            candidates.sort_by(|a, b| a.0.cmp(&b.0));
            if let Some((_, newest)) = candidates.last() {
                effective_manifest_path = newest.clone();
                raw = fs::read_to_string(&effective_manifest_path).map_err(|e| {
                    format!(
                        "read undo manifest {}: {e}",
                        effective_manifest_path.display()
                    )
                })?;
                manifest = serde_json::from_str(&raw).map_err(|e| {
                    format!(
                        "decode undo manifest {}: {e}",
                        effective_manifest_path.display()
                    )
                })?;
                verify_manifest_workspace(&manifest, &effective_manifest_path)?;
            }
        }
    }

    let effective_manifest_rel = if effective_manifest_path.as_path() == undo_manifest_path
        && is_primary
    {
        format!("{ORGANIZER_DIR}/{UNDO_MANIFEST_FILE}")
    } else {
        format!(
            "{ORGANIZER_DIR}/{RUNS_SUBDIR}/{}",
            effective_manifest_path
                .file_name()
                .unwrap()
                .to_string_lossy()
        )
    };

    let root = PathBuf::from(manifest.workspace_root.as_str());
    let canon_root = fs::canonicalize(&root)
        .map_err(|e| format!("canonicalize workspace root {}: {e}", root.display()))?;

    // Phase 0: validate the workspace root and every manifest path before any
    // file is read, moved, created, or deleted.
    canonicalize_checked_target(&canon_root, &root, Path::new(ORGANIZER_DIR), false)?;

    let mut checked_moves: Vec<CheckedMove> = Vec::with_capacity(manifest.moves.len());
    for entry in &manifest.moves {
        let folded_rel = validate_strict_relative_path(&entry.folded_rel_path, false)?;
        let original_rel = validate_strict_relative_path(&entry.original_rel_path, false)?;
        let folded = canonicalize_checked_target(&canon_root, &root, &folded_rel, false)?;
        let folded_meta = fs::symlink_metadata(&folded)
            .map_err(|e| format!("inspect folded {}: {e}", folded.display()))?;
        if folded_meta.file_type().is_symlink() {
            return Err(format!(
                "refusing symlink folded path: {}",
                folded.display()
            ));
        }
        if !folded_meta.is_file() {
            return Err(format!("folded path is not a file: {}", folded.display()));
        }
        let original = canonicalize_checked_target(&canon_root, &root, &original_rel, false)?;
        match fs::symlink_metadata(&original) {
            Ok(_) => {
                return Err(format!(
                    "destination already exists: {}",
                    original.display()
                ))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!("inspect destination {}: {e}", original.display()));
            }
        }
        if checked_moves
            .iter()
            .any(|checked| checked.original == original)
        {
            return Err(format!(
                "duplicate original destination: {}",
                original.display()
            ));
        }
        let bytes = fs::read(&folded)
            .map_err(|e| format!("read folded {}: {e}", folded.display()))?;
        if ContentRevision::of_bytes(&bytes) != entry.revision {
            return Err(format!(
                "folded revision mismatch for {}",
                entry.folded_rel_path
            ));
        }
        checked_moves.push(CheckedMove {
            folded,
            original,
            original_rel,
        });
    }

    let mut candidate_aux_files: Vec<String> = Vec::new();
    for rel in &manifest.created_files {
        if !candidate_aux_files
            .iter()
            .any(|existing| existing == rel)
        {
            candidate_aux_files.push(rel.clone());
        }
    }
    for record in &manifest.created_file_records {
        let rel = &record.rel_path;
        if !candidate_aux_files
            .iter()
            .any(|existing| existing == rel)
        {
            candidate_aux_files.push(rel.clone());
        }
    }

    let mut checked_aux_files: Vec<(String, PathBuf)> =
        Vec::with_capacity(candidate_aux_files.len());
    for rel in &candidate_aux_files {
        let rel_path = validate_strict_relative_path(rel, false)?;
        let path = canonicalize_checked_target(&canon_root, &root, &rel_path, false)?;
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_dir() => {
                return Err(format!(
                    "generated file path is a directory: {}",
                    path.display()
                ))
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!("inspect generated file {}: {e}", path.display()));
            }
        }
        checked_aux_files.push((rel.clone(), path));
    }

    let mut checked_created_dirs: Vec<(String, PathBuf)> =
        Vec::with_capacity(manifest.created_dirs.len());
    for rel in &manifest.created_dirs {
        let trimmed = rel.trim_matches('/');
        if trimmed.is_empty() || trimmed == "." {
            continue;
        }
        if rel.starts_with('/') || rel.starts_with('\\') {
            return Err(format!("absolute directory path is not allowed: {rel}"));
        }
        let rel_path = validate_strict_relative_path(trimmed, false)?;
        let path = canonicalize_checked_target(&canon_root, &root, &rel_path, false)?;
        checked_created_dirs.push((trimmed.to_string(), path));
    }

    let mut restored_files = 0usize;
    let mut restored_paths: Vec<String> = Vec::new();
    for (entry, checked) in manifest.moves.iter().zip(checked_moves.iter()) {
        canonicalize_checked_target(&canon_root, &root, &checked.original_rel, true)?;
        move_file(&checked.folded, &checked.original, Some(&entry.revision))?;
        let restored = fs::read(&checked.original)
            .map_err(|e| format!("read restored {}: {e}", checked.original.display()))?;
        if ContentRevision::of_bytes(&restored) != entry.revision {
            return Err(format!(
                "restored revision mismatch for {}",
                entry.original_rel_path
            ));
        }
        push_unique(&mut restored_paths, &entry.original_rel_path);
        restored_files += 1;
    }

    let records_by_rel = manifest
        .created_file_records
        .iter()
        .map(|record| (record.rel_path.as_str(), record))
        .collect::<std::collections::BTreeMap<_, _>>();
    let mut removed_generated_files = 0usize;
    let mut removed_generated_paths: Vec<String> = Vec::new();
    let mut preserved_auxiliary_files: Vec<String> = Vec::new();
    let mut skipped_unverified_files: Vec<String> = Vec::new();
    for (rel, path) in &checked_aux_files {
        match fs::symlink_metadata(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(format!(
                    "inspect generated file {}: {e}",
                    path.display()
                ))
            }
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    push_unique(&mut preserved_auxiliary_files, rel);
                    push_unique(&mut skipped_unverified_files, rel);
                    continue;
                }
                let verified = match records_by_rel.get(rel.as_str()) {
                    Some(rec) if rec.created_by_organizer => match fs::read(path) {
                        Ok(bytes) => {
                            ContentRevision::of_bytes(&bytes) == rec.revision
                                && bytes.len() as u64 == rec.size_bytes
                        }
                        Err(_) => false,
                    },
                    _ => false,
                };
                if verified {
                    match fs::remove_file(path) {
                        Ok(()) => {
                            removed_generated_files += 1;
                            push_unique(&mut removed_generated_paths, rel);
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Err(e) => {
                            return Err(format!(
                                "remove generated file {}: {e}",
                                path.display()
                            ))
                        }
                    }
                } else {
                    push_unique(&mut preserved_auxiliary_files, rel);
                    push_unique(&mut skipped_unverified_files, rel);
                }
            }
        }
    }

    if manifest_is_verified_unmodified(&manifest, &raw, &effective_manifest_rel) {
        match fs::remove_file(&effective_manifest_path) {
            Ok(()) => {
                removed_generated_files += 1;
                push_unique(&mut removed_generated_paths, &effective_manifest_rel);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!(
                    "remove undo manifest {}: {e}",
                    effective_manifest_path.display()
                ))
            }
        }
    } else {
        push_unique(&mut preserved_auxiliary_files, &effective_manifest_rel);
        push_unique(&mut skipped_unverified_files, &effective_manifest_rel);
    }

    checked_created_dirs.sort_by(|a, b| {
        let depth_b = b.1.components().count();
        let depth_a = a.1.components().count();
        depth_b.cmp(&depth_a).then_with(|| b.1.cmp(&a.1))
    });
    let mut removed_dirs = 0usize;
    let mut preserved_dirs: Vec<String> = Vec::new();
    for (rel, path) in &checked_created_dirs {
        if path.as_path() == root.as_path() {
            continue;
        }
        match fs::remove_dir(path) {
            Ok(()) => removed_dirs += 1,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => push_unique(&mut preserved_dirs, rel),
        }
    }
    if root.join(ORGANIZER_DIR).exists() {
        push_unique(&mut preserved_dirs, ORGANIZER_DIR);
    }
    if let Some(snap) = &manifest.directory_snapshot {
        for dir_rel in &snap.existed_before_dirs {
            if root.join(dir_rel).exists() {
                push_unique(&mut preserved_dirs, dir_rel);
            }
        }
    }

    let completed = skipped_unverified_files.is_empty()
        && preserved_auxiliary_files.is_empty()
        && (restored_files > 0 || removed_generated_files > 0 || removed_dirs > 0);

    Ok(UndoExecutionReport {
        restored_files,
        removed_generated_files,
        removed_dirs,
        verified_digests: restored_files,
        preserved_auxiliary_files,
        skipped_unverified_files,
        preserved_dirs,
        restored_paths,
        removed_generated_paths,
        completed,
    })
}

/// Mask organizer-generated text with the explicit policy markers plus every
/// leak detected by the text scanner (including `redact-core` PII/credentials
/// and local machine paths). Returns `text` unchanged when `policy` is `None`.
pub(crate) fn apply_organizer_mask(policy: Option<&MaskingPolicy>, text: &str) -> String {
    let Some(policy) = policy else {
        return text.to_string();
    };
    let mut detected = Vec::new();
    let _ = crate::leak_text_scan::scan_text_for_leaks("git_style_organizer", text, &mut detected);
    let mut markers = policy.sensitive_markers.clone();
    for raw in detected {
        if !raw.is_empty() && !markers.iter().any(|existing| existing == &raw) {
            markers.push(raw);
        }
    }
    let effective = MaskingPolicy {
        sensitive_markers: markers,
        authorized_ref_token: policy.authorized_ref_token.clone(),
    };
    mask_value(&effective, text)
}

fn push_unique(list: &mut Vec<String>, value: &str) {
    if !list.iter().any(|existing| existing == value) {
        list.push(value.to_string());
    }
}

fn unix_nanos_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn delta_entry(path: &str, size: Option<u64>, revision: Option<ContentRevision>) -> DeltaEntry {
    DeltaEntry {
        path: path.to_string(),
        kind: DeltaEntryKind::File,
        size_bytes: size,
        revision,
        conflict_key: path.to_string(),
        reason: None,
    }
}

fn snapshot(label: &str, entries: Vec<DeltaEntry>) -> ManifestSnapshot {
    ManifestSnapshot {
        revision_label: label.to_string(),
        entries,
        excluded_prefixes: Vec::new(),
        unreadable_prefixes: Vec::new(),
        incomplete_prefixes: Vec::new(),
    }
}

fn ensure_tracked_dir(root: &Path, dir: &Path, dirs: &mut Vec<String>) -> Result<(), String> {
    let rel = dir
        .strip_prefix(root)
        .map_err(|e| format!("directory {} escapes workspace: {e}", dir.display()))?;
    let mut current = root.to_path_buf();
    for component in rel.components() {
        current.push(component);
        if !current.exists() {
            fs::create_dir(&current)
                .map_err(|e| format!("create dir {}: {e}", current.display()))?;
            if let Ok(created) = current.strip_prefix(root) {
                push_unique(dirs, &created.to_string_lossy().replace('\\', "/"));
            }
        }
    }
    if !dir.exists() {
        fs::create_dir_all(dir).map_err(|e| format!("create dir {}: {e}", dir.display()))?;
    }
    Ok(())
}

fn move_file(from: &Path, to: &Path, rev: Option<&ContentRevision>) -> Result<(), String> {
    if fs::symlink_metadata(to).is_ok() {
        return Err(format!("destination already exists: {}", to.display()));
    }
    if let Some(parent) = to.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .map_err(|e| format!("create parent {}: {e}", parent.display()))?;
    }
    if let Some(expected) = rev {
        let bytes = fs::read(from).map_err(|e| format!("read source {}: {e}", from.display()))?;
        if ContentRevision::of_bytes(&bytes) != *expected {
            return Err(format!("source revision mismatch for {}", from.display()));
        }
    }
    if fs::rename(from, to).is_ok() {
        return Ok(());
    }
    if let Err(e) = fs::copy(from, to) {
        let _ = fs::remove_file(to);
        return Err(format!("copy {} -> {}: {e}", from.display(), to.display()));
    }
    let verify = (|| -> Result<(), String> {
        let copied = fs::read(to).map_err(|e| format!("read copy {}: {e}", to.display()))?;
        let copied_rev = ContentRevision::of_bytes(&copied);
        match rev {
            Some(expected) if copied_rev == *expected => Ok(()),
            Some(_) => Err(format!("copied revision mismatch for {}", to.display())),
            None => {
                let source =
                    fs::read(from).map_err(|e| format!("read source {}: {e}", from.display()))?;
                if copied_rev == ContentRevision::of_bytes(&source) {
                    Ok(())
                } else {
                    Err(format!("copied content mismatch for {}", to.display()))
                }
            }
        }
    })();
    if let Err(e) = verify {
        let _ = fs::remove_file(to);
        return Err(e);
    }
    fs::remove_file(from).map_err(|e| format!("remove source {}: {e}", from.display()))?;
    Ok(())
}

fn move_status_for(
    analysis: &diff_core::manifest_delta::MoveAnalysisReport,
    from: &str,
    to: &str,
) -> &'static str {
    let status = analysis
        .deterministic_moves
        .iter()
        .chain(analysis.candidates.iter())
        .find(|c| c.left_path.as_str() == from && c.right_path.as_str() == to)
        .map(|c| c.status);
    match status {
        Some(MoveStatus::UniqueMove) => "UniqueMove",
        Some(MoveStatus::CopyWithRetainedSource) => "CopyWithRetainedSource",
        Some(MoveStatus::AmbiguousContent) => "AmbiguousContent",
        Some(MoveStatus::CaseOnlyChange) => "CaseOnlyChange",
        Some(MoveStatus::RenameAndModifyHint) => "RenameAndModifyHint",
        None => "UnmatchedMove",
    }
}

fn render_index(
    workspace_root: &Path,
    plans: &[DraftGroupPlan],
    receipts: &[MoveRebindReceipt],
) -> String {
    let mut text = format!(
        "# 目录索引\n\n- 工作区: {}\n- 分组数: {}\n- 移动数: {}\n",
        workspace_root.display(),
        plans.len(),
        receipts.len()
    );
    if !plans.is_empty() {
        text.push_str("\n## 分组\n");
        for plan in plans {
            let s = &plan.summary;
            text.push_str(&format!(
                "- {}: {} -> {}\n",
                s.group_name, s.head_rel_path, s.folded_dir_rel_path
            ));
        }
    }
    if !receipts.is_empty() {
        text.push_str("\n## 移动\n");
        for r in receipts {
            text.push_str(&format!("- {} -> {}\n", r.from_rel_path, r.to_rel_path));
        }
    }
    text
}

fn truncate_index(mut text: String, max_index_bytes: usize) -> String {
    let limit = max_index_bytes.min(4095);
    if limit <= 1 {
        return String::new();
    }
    if text.len() < limit {
        return text;
    }
    let budget = limit - 1;
    if budget <= TRUNCATION_MARKER.len() {
        return String::new();
    }
    let mut end = (budget - TRUNCATION_MARKER.len()).min(text.len());
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
    text.push_str(TRUNCATION_MARKER);
    text
}

fn rebind_registry(opts: &OrganizerOptions, workspace_root: &Path) -> Result<bool, String> {
    #[cfg(feature = "directory")]
    if let (Some(file), Some(id)) = (
        opts.project_registry_file.as_deref(),
        opts.project_id.as_deref(),
    ) {
        let mut registry = WorkspaceRegistry::load_or_default(file)?;
        registry.rebind_path(id, workspace_root)?;
        registry.refresh_mount_states();
        registry.save_atomic(file)?;
        return Ok(true);
    }
    #[cfg(not(feature = "directory"))]
    let _ = (opts, workspace_root);
    Ok(false)
}

fn check_cold_drive(workspace_root: &Path, target: &Path) -> ColdDriveCheckResult {
    let target_path = target.to_string_lossy().into_owned();
    #[cfg(feature = "directory")]
    let reason = {
        let options = MirrorRuleOptions {
            mode: MirrorMode::SupplementMissingOnly,
            exclude_prefixes: vec![".git".to_string()],
            include_extensions: Vec::new(),
            available_dest_bytes: None,
            expected_source_manifest: None,
            expected_dest_manifest: None,
        };
        match plan_directional_mirror(workspace_root, target, &options) {
            Err(e) => Some(format!("mirror preflight failed: {e}")),
            Ok(_) if !target.is_dir() => Some("target is not a reachable directory".to_string()),
            Ok(report) if !report.safe_to_execute => Some(format!(
                "mirror preflight reported {} blocking risk(s)",
                report.risks.iter().filter(|risk| risk.blocking).count()
            )),
            Ok(report)
                if report
                    .risks
                    .iter()
                    .any(|r| r.kind == PreflightRiskKind::MissingSubtree) =>
            {
                Some("mirror preflight reported a missing subtree".to_string())
            }
            Ok(_) => None,
        }
    };
    #[cfg(not(feature = "directory"))]
    let reason = {
        let _ = workspace_root;
        (!target.is_dir()).then(|| "cold-drive target directory is not reachable".to_string())
    };
    cold_result(target_path, reason)
}

fn cold_result(target_path: String, reason: Option<String>) -> ColdDriveCheckResult {
    match reason {
        Some(detail) => ColdDriveCheckResult {
            target_path,
            reachable: false,
            detached: true,
            safe_stub_only: true,
            detail,
        },
        None => ColdDriveCheckResult {
            target_path,
            reachable: true,
            detached: false,
            safe_stub_only: false,
            detail: "cold-drive target reachable; mirror preflight safe".to_string(),
        },
    }
}

fn compute_waterfall(
    current_entries: &[(String, u64, ContentRevision)],
    previous: &OrganizerSnapshotInput,
    current_day_index: i64,
) -> Result<(bool, i64), String> {
    #[cfg(feature = "directory")]
    let result: Result<(bool, i64), String> = {
        fn timed(
            day_index: i64,
            entries: impl Iterator<Item = (String, u64, ContentRevision)>,
        ) -> TimedSnapshot {
            let objects: Vec<TimelineObject> = entries
                .map(|(path, size, revision)| {
                    let mut hash = 0xcbf2_9ce4_8422_2325u64;
                    for byte in path.as_bytes() {
                        hash ^= u64::from(*byte);
                        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
                    }
                    TimelineObject {
                        path,
                        physical_id: hash,
                        volume_id: 1,
                        logical_bytes: size,
                        physical_bytes: size,
                        content_revision: Some(revision),
                        mtime_days: 0,
                        unreadable: false,
                    }
                })
                .collect();
            TimedSnapshot {
                day_index,
                objects,
                unreadable_bytes_hint: 0,
            }
        }
        let before = timed(previous.day_index, previous.file_digests.iter().cloned());
        let after = timed(current_day_index, current_entries.iter().cloned());
        let (insufficient, waterfall) = compute_waterfall_from_snapshots(&[before, after])?;
        match waterfall {
            Some(report) if !insufficient => Ok((false, report.net_known_delta_bytes)),
            _ => Ok((true, 0)),
        }
    };
    #[cfg(not(feature = "directory"))]
    let result: Result<(bool, i64), String> = {
        let _ = current_day_index;
        let prev_sum: u64 = previous.file_digests.iter().map(|(_, s, _)| *s).sum();
        let curr_sum: u64 = current_entries.iter().map(|(_, s, _)| *s).sum();
        Ok((false, curr_sum as i64 - prev_sum as i64))
    };
    result
}

#[cfg(feature = "directory")]
fn is_exempt_segment(name: &str, skip_build_dirs: bool) -> bool {
    name == ".git"
        || name == ".diffspan"
        || name.starts_with("_历史版本_")
        || (skip_build_dirs && (name == "target" || name == "node_modules"))
}

#[cfg(feature = "directory")]
fn is_exempt_rel_path(rel_path: &str, exempted: &[ExemptReason], skip_build_dirs: bool) -> bool {
    let normalized = rel_path.replace('\\', "/");
    if normalized
        .split('/')
        .any(|s| is_exempt_segment(s, skip_build_dirs))
        || is_ai_model_cache_path(Path::new(&normalized)).is_some()
    {
        return true;
    }
    exempted.iter().any(|reason| {
        let prefix = match reason {
            ExemptReason::CodeRepository { rel_path, .. }
            | ExemptReason::AiModelCache { rel_path, .. }
            | ExemptReason::OrganizerArtifact { rel_path }
            | ExemptReason::SymlinkSkipped { rel_path } => rel_path.as_str(),
            ExemptReason::ColdDriveStub { .. } => return false,
        };
        let prefix = prefix.replace('\\', "/");
        let prefix = prefix.trim_matches('/');
        let slash_prefix = format!("{prefix}/");
        let under = normalized.as_str() == prefix || normalized.starts_with(slash_prefix.as_str());
        !prefix.is_empty() && under
    })
}

#[cfg(feature = "directory")]
fn tree_item(
    rel_path: &str,
    hidden: bool,
    is_dir: bool,
    bytes: Option<Vec<u8>>,
    unreadable: bool,
) -> TreeFileItem {
    TreeFileItem {
        rel_path: rel_path.to_string(),
        is_dir,
        is_symlink: false,
        symlink_target: None,
        hidden,
        unreadable,
        bytes,
    }
}

#[cfg(feature = "directory")]
fn collect_tree_item(dir: &Path, prefix: &str, items: &mut Vec<TreeFileItem>) {
    let Ok(read) = fs::read_dir(dir) else {
        if let Some(item) = items.iter_mut().rev().find(|i| i.rel_path == prefix) {
            item.unreadable = true;
        }
        return;
    };
    let mut entries: Vec<_> = read.flatten().collect();
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let name = entry.file_name().to_string_lossy().into_owned();
        let path = entry.path();
        let rel = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        let hidden = name.starts_with('.');
        let Ok(meta) = fs::symlink_metadata(&path) else {
            items.push(tree_item(&rel, hidden, false, None, true));
            continue;
        };
        if meta.file_type().is_symlink() {
            let target = fs::read_link(&path)
                .ok()
                .map(|p| p.to_string_lossy().into_owned());
            items.push(TreeFileItem {
                rel_path: rel,
                is_dir: false,
                is_symlink: true,
                symlink_target: target,
                hidden,
                unreadable: false,
                bytes: None,
            });
        } else if meta.is_dir() {
            if is_exempt_segment(&name, true) || is_ai_model_cache_path(&path).is_some() {
                continue;
            }
            items.push(tree_item(&rel, hidden, true, None, false));
            collect_tree_item(&path, &rel, items);
        } else if meta.is_file() {
            let (bytes, unreadable) = match fs::read(&path) {
                Ok(bytes) => (Some(bytes), false),
                Err(_) => (None, true),
            };
            items.push(tree_item(&rel, hidden, false, bytes, unreadable));
        }
    }
}

#[cfg(feature = "directory")]
fn collect_tree_candidates(
    dir: &Path,
    prefix: &str,
    depth: usize,
    exempted: &[ExemptReason],
    out: &mut Vec<TreeCandidate>,
) {
    let Ok(read) = fs::read_dir(dir) else {
        return;
    };
    let mut children: Vec<(String, PathBuf)> = read
        .flatten()
        .filter_map(|entry| {
            if !matches!(entry.file_type(), Ok(kind) if kind.is_dir()) {
                return None;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if is_exempt_segment(&name, true) || is_ai_model_cache_path(&entry.path()).is_some() {
                return None;
            }
            let child = if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            };
            (!is_exempt_rel_path(&child, exempted, true)).then(|| (child, entry.path()))
        })
        .collect();
    children.sort_by(|a, b| a.0.cmp(&b.0));
    for (child, path) in children {
        let mut items = Vec::new();
        collect_tree_item(&path, "", &mut items);
        if !items.is_empty() {
            let total_logical_bytes = items
                .iter()
                .filter_map(|i| i.bytes.as_ref())
                .map(|b| b.len() as u64)
                .sum();
            out.push(TreeCandidate {
                root_path: child.clone(),
                total_logical_bytes,
                items,
            });
        }
        if depth < 1 {
            collect_tree_candidates(&path, &child, depth + 1, exempted, out);
        }
    }
}

#[cfg(feature = "directory")]
fn discover_nested_duplicates(
    workspace_root: &Path,
    exempted: &[ExemptReason],
) -> Vec<NestedDuplicateSuggestion> {
    let mut candidates = Vec::new();
    collect_tree_candidates(workspace_root, "", 0, exempted, &mut candidates);
    let (groups, _statuses) = confirm_duplicate_trees(&candidates);
    groups
        .into_iter()
        .filter_map(|group| {
            let canonical_root = group.confirmed_roots.first()?.clone();
            let mut duplicate_roots: Vec<String> =
                group.confirmed_roots.iter().skip(1).cloned().collect();
            for nested in &group.collapsed_nested_roots {
                if !duplicate_roots.contains(nested) {
                    duplicate_roots.push(nested.clone());
                }
            }
            if duplicate_roots.is_empty() {
                None
            } else {
                Some(NestedDuplicateSuggestion {
                    canonical_root,
                    duplicate_roots,
                    reclaimable_bytes: group.reclaimable_bytes,
                    tree_digest: group.tree_digest,
                })
            }
        })
        .collect()
}

#[cfg(feature = "directory")]
fn discover_visual_duplicates(
    workspace_root: &Path,
    exempted: &[ExemptReason],
    max_hamming: u32,
) -> Vec<VisualDuplicateCluster> {
    let (space_records, _) = scan_real_directory(workspace_root);
    let records: Vec<_> = space_records
        .into_iter()
        .filter(|record| !is_exempt_rel_path(&record.rel_path, exempted, false))
        .collect();
    let report =
        discover_near_duplicate_images(&records, PerceptualHashAlg::Gradient, max_hamming, |rel| {
            fs::read(workspace_root.join(rel)).map_err(|e| e.to_string())
        });
    report
        .groups
        .into_iter()
        .map(|group| {
            let member_paths: Vec<String> = group
                .members
                .iter()
                .filter(|m| m.rel_path != group.anchor_path)
                .map(|m| m.rel_path.clone())
                .collect();
            VisualDuplicateCluster {
                anchor_path: group.anchor_path,
                member_paths,
                max_hamming_distance: group.max_distance_observed,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let path = std::env::temp_dir().join(format!(
                "diffspan-space-undo-{tag}-{}-{stamp}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed),
            ));
            fs::create_dir_all(&path).expect("create temp test directory");
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }

        fn join(&self, rel: &str) -> PathBuf {
            self.0.join(rel)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn manifest_for(
        workspace: &Path,
        moves: Vec<UndoEntry>,
        created_files: Vec<String>,
        created_dirs: Vec<String>,
    ) -> UndoManifest {
        UndoManifest {
            schema_version: UNDO_SCHEMA.to_string(),
            workspace_root: workspace.to_string_lossy().into_owned(),
            created_at_nanos: 0,
            moves,
            created_files,
            created_dirs,
            run_id: None,
            manifest_path_rel: None,
            created_file_records: Vec::new(),
            directory_snapshot: None,
            manifest_digest: None,
        }
    }

    fn write_manifest(workspace: &Path, manifest: &UndoManifest) -> PathBuf {
        let organizer_dir = workspace.join(ORGANIZER_DIR);
        fs::create_dir_all(&organizer_dir).expect("create organizer dir");
        let path = organizer_dir.join(UNDO_MANIFEST_FILE);
        let json = serde_json::to_string_pretty(manifest).expect("encode manifest");
        fs::write(&path, json).expect("write manifest");
        path
    }

    #[cfg(unix)]
    fn create_dir_symlink(target: &Path, link: &Path) -> std::io::Result<()> {
        std::os::unix::fs::symlink(target, link)
    }

    #[cfg(windows)]
    fn create_dir_symlink(target: &Path, link: &Path) -> std::io::Result<()> {
        match std::os::windows::fs::symlink_dir(target, link) {
            Ok(()) => Ok(()),
            Err(symlink_err) => {
                let status = std::process::Command::new("cmd")
                    .args(["/C", "mklink", "/J"])
                    .arg(link)
                    .arg(target)
                    .status()?;
                if status.success() {
                    Ok(())
                } else {
                    Err(symlink_err)
                }
            }
        }
    }

    #[cfg(not(any(unix, windows)))]
    fn create_dir_symlink(_target: &Path, _link: &Path) -> std::io::Result<()> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "directory symlinks are not supported on this platform",
        ))
    }

    #[cfg(unix)]
    fn create_file_symlink(target: &Path, link: &Path) -> std::io::Result<()> {
        std::os::unix::fs::symlink(target, link)
    }

    #[cfg(windows)]
    fn create_file_symlink(target: &Path, link: &Path) -> std::io::Result<()> {
        std::os::windows::fs::symlink_file(target, link)
    }

    #[cfg(not(any(unix, windows)))]
    fn create_file_symlink(_target: &Path, _link: &Path) -> std::io::Result<()> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "file symlinks are not supported on this platform",
        ))
    }

    fn remove_link(link: &Path) {
        let _ = fs::remove_dir(link);
        let _ = fs::remove_file(link);
    }

    #[test]
    fn execute_undo_rejects_parent_traversal_and_touches_nothing() {
        let temp = TempDir::new("parent-traversal");
        let workspace = temp.join("workspace");
        fs::create_dir_all(&workspace).expect("create workspace");
        let outside = temp.join("outside.txt");
        let outside_bytes = b"outside sentinel must remain untouched\n".to_vec();
        fs::write(&outside, &outside_bytes).expect("write outside sentinel");
        let traversal = "../outside.txt";

        let manifest = manifest_for(
            &workspace,
            vec![UndoEntry {
                original_rel_path: "restored.txt".to_string(),
                folded_rel_path: traversal.to_string(),
                revision: ContentRevision::of_bytes(&outside_bytes),
            }],
            Vec::new(),
            Vec::new(),
        );
        let manifest_path = write_manifest(&workspace, &manifest);
        assert!(
            execute_undo(&manifest_path).is_err(),
            "traversing folded path must be rejected"
        );
        assert_eq!(
            fs::read(&outside).expect("outside sentinel still readable"),
            outside_bytes
        );
        assert!(!workspace.join("restored.txt").exists());
        assert!(manifest_path.is_file());

        let manifest = manifest_for(
            &workspace,
            Vec::new(),
            vec![traversal.to_string()],
            Vec::new(),
        );
        let manifest_path = write_manifest(&workspace, &manifest);
        assert!(
            execute_undo(&manifest_path).is_err(),
            "traversing created file must be rejected"
        );
        assert_eq!(
            fs::read(&outside).expect("outside sentinel still readable"),
            outside_bytes
        );
        assert!(outside.is_file());
        assert!(manifest_path.is_file());

        let manifest = manifest_for(
            &workspace,
            Vec::new(),
            Vec::new(),
            vec![traversal.to_string()],
        );
        let manifest_path = write_manifest(&workspace, &manifest);
        assert!(
            execute_undo(&manifest_path).is_err(),
            "traversing created directory must be rejected"
        );
        assert!(outside.is_file());
        assert_eq!(
            fs::read(&outside).expect("outside sentinel still readable"),
            outside_bytes
        );
    }

    #[test]
    fn execute_undo_rejects_absolute_path_escape() {
        let temp = TempDir::new("absolute-escape");
        let workspace = temp.join("workspace");
        fs::create_dir_all(&workspace).expect("create workspace");
        let outside = temp.join("outside.txt");
        let outside_bytes = b"absolute escape sentinel\n".to_vec();
        fs::write(&outside, &outside_bytes).expect("write outside sentinel");
        let absolute = outside.to_string_lossy().into_owned();

        let manifest = manifest_for(
            &workspace,
            vec![UndoEntry {
                original_rel_path: "restored.txt".to_string(),
                folded_rel_path: absolute.clone(),
                revision: ContentRevision::of_bytes(&outside_bytes),
            }],
            Vec::new(),
            Vec::new(),
        );
        let manifest_path = write_manifest(&workspace, &manifest);
        assert!(
            execute_undo(&manifest_path).is_err(),
            "absolute folded path must be rejected"
        );
        assert_eq!(fs::read(&outside).expect("outside sentinel"), outside_bytes);
        assert!(!workspace.join("restored.txt").exists());
        assert!(outside.is_file());

        let manifest = manifest_for(&workspace, Vec::new(), vec![absolute.clone()], Vec::new());
        let manifest_path = write_manifest(&workspace, &manifest);
        assert!(
            execute_undo(&manifest_path).is_err(),
            "absolute created file must be rejected"
        );
        assert_eq!(fs::read(&outside).expect("outside sentinel"), outside_bytes);
        assert!(outside.is_file());

        let manifest = manifest_for(
            &workspace,
            vec![UndoEntry {
                original_rel_path: absolute,
                folded_rel_path: "folded.txt".to_string(),
                revision: ContentRevision::of_bytes(&outside_bytes),
            }],
            Vec::new(),
            Vec::new(),
        );
        let manifest_path = write_manifest(&workspace, &manifest);
        assert!(
            execute_undo(&manifest_path).is_err(),
            "absolute original destination must be rejected"
        );
        assert_eq!(fs::read(&outside).expect("outside sentinel"), outside_bytes);
        assert!(outside.is_file());
    }

    #[test]
    fn execute_undo_rejects_cross_workspace_manifest_pointing_at_victim_dir() {
        let temp = TempDir::new("cross-workspace");
        let dir_a = temp.join("dir_a");
        let dir_b = temp.join("dir_b");
        fs::create_dir_all(&dir_a).expect("create dir_a");
        fs::create_dir_all(&dir_b).expect("create dir_b");

        let victim_bytes = b"important victim key\n";
        fs::write(dir_b.join("victim.txt"), victim_bytes).expect("write victim file");
        fs::write(dir_b.join("source.txt"), b"source payload\n").expect("write source file");
        assert!(
            !dir_b.join(ORGANIZER_DIR).exists(),
            "victim workspace must not contain an organizer directory"
        );

        let manifest = manifest_for(
            &dir_b,
            vec![UndoEntry {
                original_rel_path: "restored.txt".to_string(),
                folded_rel_path: "source.txt".to_string(),
                revision: ContentRevision::of_bytes(b"source payload\n"),
            }],
            vec!["victim.txt".to_string()],
            Vec::new(),
        );
        let dir_a_manifest = write_manifest(&dir_a, &manifest);
        assert!(
            execute_undo(&dir_a_manifest).is_err(),
            "manifest in dir_a pointing at dir_b must be rejected"
        );
        assert_eq!(
            fs::read(dir_b.join("victim.txt")).expect("victim file still readable"),
            victim_bytes
        );
        assert_eq!(
            fs::read(dir_b.join("source.txt")).expect("source file still readable"),
            b"source payload\n"
        );
        assert!(!dir_b.join("restored.txt").exists());
        assert!(dir_a_manifest.is_file());

        let decoy_manifest = manifest_for(&dir_a, Vec::new(), Vec::new(), Vec::new());
        let decoy_path = dir_a.join("not_manifest.json");
        fs::write(
            &decoy_path,
            serde_json::to_string_pretty(&decoy_manifest).expect("encode decoy manifest"),
        )
        .expect("write decoy manifest");
        assert!(
            execute_undo(&decoy_path).is_err(),
            "manifest with unexpected file name must be rejected"
        );
        assert!(decoy_path.is_file());
        assert!(dir_a.join(ORGANIZER_DIR).join(UNDO_MANIFEST_FILE).is_file());
    }

    #[test]
    fn execute_undo_rejects_symlink_escape() {
        let temp = TempDir::new("symlink-escape");
        let workspace = temp.join("workspace");
        fs::create_dir_all(&workspace).expect("create workspace");
        let outside_dir = temp.join("outside_dir");
        fs::create_dir_all(&outside_dir).expect("create outside dir");
        let outside = outside_dir.join("sentinel.txt");
        let outside_bytes = b"symlink escape sentinel\n".to_vec();
        fs::write(&outside, &outside_bytes).expect("write outside sentinel");

        let link = workspace.join("escape");
        if let Err(err) = create_dir_symlink(&outside_dir, &link) {
            eprintln!("skipping symlink escape test: cannot create directory link: {err}");
            return;
        }
        let link_meta = fs::symlink_metadata(&link).expect("inspect directory link");
        assert!(
            link_meta.file_type().is_symlink(),
            "directory link must report as a symlink for validation"
        );

        let manifest = manifest_for(
            &workspace,
            vec![UndoEntry {
                original_rel_path: "restored.txt".to_string(),
                folded_rel_path: "escape/sentinel.txt".to_string(),
                revision: ContentRevision::of_bytes(&outside_bytes),
            }],
            vec!["escape/sentinel.txt".to_string()],
            Vec::new(),
        );
        let manifest_path = write_manifest(&workspace, &manifest);
        assert!(
            execute_undo(&manifest_path).is_err(),
            "manifest through a symlinked directory must be rejected"
        );
        assert_eq!(fs::read(&outside).expect("outside sentinel"), outside_bytes);
        assert!(!workspace.join("restored.txt").exists());
        assert!(manifest_path.is_file());

        let manifest = manifest_for(
            &workspace,
            Vec::new(),
            vec!["escape/sentinel.txt".to_string()],
            Vec::new(),
        );
        let manifest_path = write_manifest(&workspace, &manifest);
        assert!(
            execute_undo(&manifest_path).is_err(),
            "generated file through a symlinked directory must be rejected"
        );
        assert_eq!(fs::read(&outside).expect("outside sentinel"), outside_bytes);
        assert!(outside.is_file());

        let folded_bytes = b"legit folded payload\n".to_vec();
        fs::write(workspace.join("folded.txt"), &folded_bytes).expect("write folded file");
        let manifest = manifest_for(
            &workspace,
            vec![UndoEntry {
                original_rel_path: "escape/restored.txt".to_string(),
                folded_rel_path: "folded.txt".to_string(),
                revision: ContentRevision::of_bytes(&folded_bytes),
            }],
            Vec::new(),
            Vec::new(),
        );
        let manifest_path = write_manifest(&workspace, &manifest);
        assert!(
            execute_undo(&manifest_path).is_err(),
            "original destination through a symlinked directory must be rejected"
        );
        assert!(!outside_dir.join("restored.txt").exists());
        assert!(workspace.join("folded.txt").is_file());
        assert_eq!(fs::read(&outside).expect("outside sentinel"), outside_bytes);

        let real_root = temp.join("real_root");
        fs::create_dir_all(&real_root).expect("create real root");
        let root_link = temp.join("root_link");
        let linked_root = create_dir_symlink(&real_root, &root_link).is_ok();
        if linked_root {
            let manifest = manifest_for(
                &root_link,
                Vec::new(),
                vec!["generated.txt".to_string()],
                Vec::new(),
            );
            let manifest_path = write_manifest(&real_root, &manifest);
            assert!(
                execute_undo(&manifest_path).is_err(),
                "manifest whose workspace_root is a symlink must be rejected"
            );
            assert!(manifest_path.is_file());
            assert!(!real_root.join("generated.txt").exists());
            assert!(!root_link.join("generated.txt").exists());

            // Accessing the same manifest through the symlinked workspace dir
            // gives organizer_dir a parent that is itself the symlink root_link.
            let linked_manifest_path = root_link.join(ORGANIZER_DIR).join(UNDO_MANIFEST_FILE);
            assert!(
                execute_undo(&linked_manifest_path).is_err(),
                "manifest reached through a symlinked workspace directory must be rejected"
            );
            assert!(manifest_path.is_file());
            assert!(linked_manifest_path.is_file());
            assert!(!real_root.join("generated.txt").exists());
            assert!(!root_link.join("generated.txt").exists());
        } else {
            eprintln!("skipping symlinked-root subcase: link creation unavailable");
        }

        let file_link = workspace.join("file_link.txt");
        match create_file_symlink(&outside, &file_link) {
            Ok(()) => {
                let manifest = manifest_for(
                    &workspace,
                    Vec::new(),
                    vec!["file_link.txt".to_string()],
                    Vec::new(),
                );
                let manifest_path = write_manifest(&workspace, &manifest);
                assert!(
                    execute_undo(&manifest_path).is_err(),
                    "symlinked target file must be rejected"
                );
                assert_eq!(fs::read(&outside).expect("outside sentinel"), outside_bytes);
                assert!(outside.is_file());
            }
            Err(err) => {
                eprintln!("skipping file symlink subcase: {err}");
            }
        }

        remove_link(&link);
        remove_link(&root_link);
        let _ = fs::remove_file(&file_link);
    }

    #[test]
    fn default_options_mask_leaks_in_history_and_index_documents() {
        use crate::proof_bundle::REDACTION_PLACEHOLDER;

        let temp = TempDir::new("default-mask");
        let workspace = temp.join("workspace");
        fs::create_dir_all(&workspace).expect("create workspace");
        let v1 = "Shared baseline line\n\
            AWS key AKIAIOSFODNN7EXAMPLE\n\
            SECRET=ProdSecretToken998877\n\
            IBAN DE89370400440532013000\n\
            Email alice@example.org\n";
        let v2 = "Shared baseline line\nUpdated baseline line\n";
        fs::write(workspace.join("AKIAIOSFODNN7EXAMPLE-Notes_v1.txt"), v1).expect("write v1");
        fs::write(workspace.join("AKIAIOSFODNN7EXAMPLE-Notes_v2.txt"), v2).expect("write v2");

        let options = OrganizerOptions {
            apply_changes: true,
            ..OrganizerOptions::default()
        };
        assert!(
            options.masking_policy.is_some(),
            "default organizer options must enable masking"
        );
        let report =
            crate::git_style_organizer::organize_workspace(&workspace, &options).expect("organize");
        let group = report.groups.first().expect("notes group");
        let history = fs::read_to_string(workspace.join(&group.history_doc_rel_path))
            .expect("read history document");
        let index =
            fs::read_to_string(workspace.join(INDEX_FILE)).expect("read generated index document");

        for raw in [
            "AKIAIOSFODNN7EXAMPLE",
            "ProdSecretToken998877",
            "DE89370400440532013000",
            "alice@example.org",
            "CANARY_SECRET",
        ] {
            assert!(
                !history.contains(raw),
                "history leaked raw value {raw}: {history}"
            );
            assert!(
                !index.contains(raw),
                "index leaked raw value {raw}: {index}"
            );
        }
        assert!(
            history.contains(REDACTION_PLACEHOLDER),
            "history should contain redaction placeholders: {history}"
        );
        assert!(
            index.contains(REDACTION_PLACEHOLDER),
            "index should contain redaction placeholders: {index}"
        );
        assert!(index.len() < 4096, "index must stay below 4096 bytes");
        assert_eq!(report.index_byte_len, index.len());
        assert!(group
            .unique_clause_warnings
            .iter()
            .all(|warning| !warning.contains("ProdSecretToken998877")));
        assert!(
            group
                .unique_clause_warnings
                .iter()
                .any(|warning| warning.contains(REDACTION_PLACEHOLDER)),
            "sensitive unique clauses should be masked in warnings: {:?}",
            group.unique_clause_warnings
        );
    }

    #[test]
    fn p3_2_index_and_history_existing_edited_and_replaced_are_all_protected() {
        use crate::git_style_organizer::{organize_workspace, undo_organize, OrganizerOptions};

        const INDEX_FILE: &str = "_目录索引.md";
        const HISTORY_DIR: &str = "_历史版本_project";
        const HISTORY_REL: &str = "_历史版本_project/_版本演进记录.md";

        let setup_drafts = |root: &std::path::Path| {
            for n in 1..=3 {
                std::fs::write(
                    root.join(format!("project_v{n}.md")),
                    format!(
                        "## Project\n\nSample project price 30 USD for 80 kg shipping.\n\nVersion {n}"
                    ),
                )
                .unwrap();
            }
        };

        let assert_drafts_restored = |root: &std::path::Path| {
            for n in 1..=3 {
                assert!(
                    root.join(format!("project_v{n}.md")).is_file(),
                    "draft project_v{n}.md should exist after undo"
                );
            }
        };

        let opts = OrganizerOptions {
            apply_changes: true,
            minhash_jaccard_per_mille: 250,
            ..OrganizerOptions::default()
        };

        // 1. Existing index must be preserved through organize and undo.
        {
            let tmp = TempDir::new("p3-2-idx-hist");
            let root = tmp.path();
            setup_drafts(root);
            std::fs::write(root.join(INDEX_FILE), "My private memo").unwrap();

            let report = organize_workspace(root, &opts).expect("organize should succeed");
            assert_eq!(
                std::fs::read_to_string(root.join(INDEX_FILE)).unwrap(),
                "My private memo"
            );
            assert!(report
                .preserved_existing_files
                .iter()
                .any(|path| path == INDEX_FILE));
            assert!(report.generated_index_path.is_none());
            let manifest = report
                .undo_manifest
                .as_ref()
                .expect("undo manifest should exist");
            assert!(!manifest
                .created_files
                .iter()
                .any(|path| path == INDEX_FILE));
            assert!(!manifest
                .created_file_records
                .iter()
                .any(|record| record.rel_path == INDEX_FILE));

            let undo_report = undo_organize(
                &root.join(report.undo_log_path.as_deref().unwrap()),
            )
            .expect("undo should succeed");
            assert_eq!(
                std::fs::read_to_string(root.join(INDEX_FILE)).unwrap(),
                "My private memo"
            );
            assert_drafts_restored(root);
            let _ = undo_report;
        }

        // 2. Edited index must not be overwritten on undo.
        {
            let tmp = TempDir::new("p3-2-idx-hist");
            let root = tmp.path();
            setup_drafts(root);
            let report = organize_workspace(root, &opts).expect("organize should succeed");
            std::fs::write(root.join(INDEX_FILE), "My private memo").unwrap();

            let undo_report = undo_organize(
                &root.join(report.undo_log_path.as_deref().unwrap()),
            )
            .expect("undo should succeed");
            assert_eq!(
                std::fs::read_to_string(root.join(INDEX_FILE)).unwrap(),
                "My private memo"
            );
            assert!(undo_report
                .preserved_auxiliary_files
                .iter()
                .any(|path| path == INDEX_FILE));
            assert!(undo_report
                .skipped_unverified_files
                .iter()
                .any(|path| path == INDEX_FILE));
            assert_drafts_restored(root);
        }

        // 3. Replaced index must be preserved on undo.
        {
            let tmp = TempDir::new("p3-2-idx-hist");
            let root = tmp.path();
            setup_drafts(root);
            let report = organize_workspace(root, &opts).expect("organize should succeed");
            let index_path = root.join(INDEX_FILE);
            std::fs::remove_file(&index_path).unwrap();
            std::fs::write(&index_path, "Replaced index bytes").unwrap();

            let undo_report = undo_organize(
                &root.join(report.undo_log_path.as_deref().unwrap()),
            )
            .expect("undo should succeed");
            assert_eq!(
                std::fs::read_to_string(&index_path).unwrap(),
                "Replaced index bytes"
            );
            assert!(undo_report
                .preserved_auxiliary_files
                .iter()
                .any(|path| path == INDEX_FILE));
            assert!(undo_report
                .skipped_unverified_files
                .iter()
                .any(|path| path == INDEX_FILE));
            assert_drafts_restored(root);
        }

        // 4. Existing history file and directory must be preserved.
        {
            let tmp = TempDir::new("p3-2-idx-hist");
            let root = tmp.path();
            setup_drafts(root);
            std::fs::create_dir_all(root.join(HISTORY_DIR)).unwrap();
            std::fs::write(root.join(HISTORY_REL), "Handwritten history").unwrap();

            let report = organize_workspace(root, &opts).expect("organize should succeed");
            assert_eq!(
                std::fs::read_to_string(root.join(HISTORY_REL)).unwrap(),
                "Handwritten history"
            );
            assert!(report
                .preserved_existing_files
                .iter()
                .any(|path| path == HISTORY_REL));
            let snapshot = report
                .undo_manifest
                .as_ref()
                .expect("undo manifest should exist")
                .directory_snapshot
                .as_ref()
                .expect("directory snapshot should exist");
            assert!(snapshot
                .existed_before_dirs
                .iter()
                .any(|dir| dir == HISTORY_DIR));

            let undo_report = undo_organize(
                &root.join(report.undo_log_path.as_deref().unwrap()),
            )
            .expect("undo should succeed");
            assert_eq!(
                std::fs::read_to_string(root.join(HISTORY_REL)).unwrap(),
                "Handwritten history"
            );
            assert!(undo_report
                .preserved_dirs
                .iter()
                .any(|dir| dir == HISTORY_DIR));
            assert_drafts_restored(root);
        }

        // 5. Edited history must not be overwritten on undo.
        {
            let tmp = TempDir::new("p3-2-idx-hist");
            let root = tmp.path();
            setup_drafts(root);
            let report = organize_workspace(root, &opts).expect("organize should succeed");
            std::fs::write(root.join(HISTORY_REL), "Edited history").unwrap();

            let undo_report = undo_organize(
                &root.join(report.undo_log_path.as_deref().unwrap()),
            )
            .expect("undo should succeed");
            assert_eq!(
                std::fs::read_to_string(root.join(HISTORY_REL)).unwrap(),
                "Edited history"
            );
            assert!(undo_report
                .preserved_auxiliary_files
                .iter()
                .any(|path| path == HISTORY_REL));
            assert!(undo_report
                .skipped_unverified_files
                .iter()
                .any(|path| path == HISTORY_REL));
            assert!(undo_report
                .preserved_dirs
                .iter()
                .any(|dir| dir == HISTORY_DIR));
            assert_drafts_restored(root);
        }

        // 6. Replaced history must be preserved on undo.
        {
            let tmp = TempDir::new("p3-2-idx-hist");
            let root = tmp.path();
            setup_drafts(root);
            let report = organize_workspace(root, &opts).expect("organize should succeed");
            let history_path = root.join(HISTORY_REL);
            std::fs::remove_file(&history_path).unwrap();
            std::fs::write(&history_path, "Replaced history").unwrap();

            let undo_report = undo_organize(
                &root.join(report.undo_log_path.as_deref().unwrap()),
            )
            .expect("undo should succeed");
            assert_eq!(
                std::fs::read_to_string(&history_path).unwrap(),
                "Replaced history"
            );
            assert!(undo_report
                .preserved_auxiliary_files
                .iter()
                .any(|path| path == HISTORY_REL));
            assert!(undo_report
                .skipped_unverified_files
                .iter()
                .any(|path| path == HISTORY_REL));
            assert_drafts_restored(root);
        }
    }

    #[test]
    fn p3_2_undo_manifest_protection_legacy_v1_and_preexisting_dirs() {
        use crate::git_style_organizer::{organize_workspace, undo_organize, OrganizerOptions};

        const INDEX_FILE: &str = "_目录索引.md";
        const HISTORY_DIR: &str = "_历史版本_project";
        const MANIFEST_REL: &str = ".diffspan-organizer/undo_manifest.json";

        let setup_drafts = |root: &std::path::Path| {
            for n in 1..=3 {
                std::fs::write(
                    root.join(format!("project_v{n}.md")),
                    format!(
                        "## Project\n\nSample project price 30 USD for 80 kg shipping.\n\nVersion {n}"
                    ),
                )
                .unwrap();
            }
        };

        let assert_drafts_restored = |root: &std::path::Path| {
            for n in 1..=3 {
                assert!(
                    root.join(format!("project_v{n}.md")).is_file(),
                    "draft project_v{n}.md should exist after undo"
                );
            }
        };

        let opts = OrganizerOptions {
            apply_changes: true,
            minhash_jaccard_per_mille: 250,
            ..OrganizerOptions::default()
        };

        // 1. Existing external undo manifest must block organize and stay untouched.
        {
            let tmp = TempDir::new("p3-2-manifest-existing");
            let root = tmp.path();
            setup_drafts(root);
            std::fs::create_dir_all(root.join(".diffspan-organizer")).unwrap();
            let manifest_path = root.join(MANIFEST_REL);
            std::fs::write(&manifest_path, "My external private json note").unwrap();

            assert!(organize_workspace(root, &opts).is_err());
            for n in 1..=3 {
                assert!(root.join(format!("project_v{n}.md")).is_file());
            }
            assert!(!root.join(INDEX_FILE).exists());
            assert_eq!(
                std::fs::read_to_string(&manifest_path).unwrap(),
                "My external private json note"
            );
        }

        // 2. Edited valid JSON manifest is preserved on undo.
        {
            let tmp = TempDir::new("p3-2-manifest-edited");
            let root = tmp.path();
            setup_drafts(root);
            let report = organize_workspace(root, &opts).expect("organize should succeed");
            let undo_path = root.join(report.undo_log_path.as_deref().unwrap());
            let mut value: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(&undo_path).unwrap()).unwrap();
            value["user_note"] = serde_json::Value::String("keep this file".to_string());
            std::fs::write(
                &undo_path,
                serde_json::to_string_pretty(&value).unwrap(),
            )
            .unwrap();

            let undo = undo_organize(&undo_path).expect("undo should succeed");
            assert_eq!(undo.restored_files, 2);
            assert_drafts_restored(root);
            assert!(undo_path.is_file());
            assert!(std::fs::read_to_string(&undo_path)
                .unwrap()
                .contains("user_note"));
            assert!(undo
                .preserved_auxiliary_files
                .iter()
                .any(|path| path == MANIFEST_REL));
            assert!(undo
                .skipped_unverified_files
                .iter()
                .any(|path| path == MANIFEST_REL));
            assert!(undo
                .preserved_dirs
                .iter()
                .any(|dir| dir == ".diffspan-organizer"));
        }

        // 3a. Replaced non-JSON manifest must make undo fail and stay untouched.
        {
            let tmp = TempDir::new("p3-2-manifest-replaced-raw");
            let root = tmp.path();
            setup_drafts(root);
            let report = organize_workspace(root, &opts).expect("organize should succeed");
            let undo_path = root.join(report.undo_log_path.as_deref().unwrap());
            std::fs::write(&undo_path, "Replaced raw text").unwrap();

            assert!(undo_organize(&undo_path).is_err());
            assert_eq!(
                std::fs::read_to_string(&undo_path).unwrap(),
                "Replaced raw text"
            );
        }

        // 3b. Forged valid-JSON v1 manifest without digest still undoes but is preserved.
        {
            let tmp = TempDir::new("p3-2-manifest-replaced-forged");
            let root = tmp.path();
            setup_drafts(root);
            let report = organize_workspace(root, &opts).expect("organize should succeed");
            let undo_path = root.join(report.undo_log_path.as_deref().unwrap());
            let generated: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(&undo_path).unwrap()).unwrap();
            let forged = serde_json::json!({
                "schema_version": UNDO_SCHEMA,
                "workspace_root": generated
                    .get("workspace_root")
                    .cloned()
                    .unwrap_or(serde_json::Value::Null),
                "created_at_nanos": generated
                    .get("created_at_nanos")
                    .cloned()
                    .unwrap_or(serde_json::json!(0)),
                "moves": generated
                    .get("moves")
                    .cloned()
                    .unwrap_or(serde_json::json!([])),
                "created_files": generated
                    .get("created_files")
                    .cloned()
                    .unwrap_or(serde_json::json!([])),
                "created_dirs": generated
                    .get("created_dirs")
                    .cloned()
                    .unwrap_or(serde_json::json!([])),
            });
            std::fs::write(
                &undo_path,
                serde_json::to_string_pretty(&forged).unwrap(),
            )
            .unwrap();

            let undo = undo_organize(&undo_path).expect("forged v1 manifest should still undo");
            assert_drafts_restored(root);
            assert!(undo_path.is_file());
            assert!(undo
                .preserved_auxiliary_files
                .iter()
                .any(|path| path == MANIFEST_REL));
            assert!(undo
                .skipped_unverified_files
                .iter()
                .any(|path| path == MANIFEST_REL));
        }

        // 4. Legacy pure-v1 manifest still restores and preserves unverified auxiliary files.
        {
            let moves = serde_json::json!([UndoEntry {
                original_rel_path: "doc_v1.md".to_string(),
                folded_rel_path: "_历史版本_legacy/doc_v1.md".to_string(),
                revision: ContentRevision::of_bytes(b"legacy v1 body"),
            }]);

            let tmp = TempDir::new("p3-2-legacy-v1");
            let root = tmp.path();
            std::fs::create_dir_all(root.join("_历史版本_legacy")).unwrap();
            std::fs::write(
                root.join("_历史版本_legacy/doc_v1.md"),
                b"legacy v1 body",
            )
            .unwrap();
            std::fs::write(
                root.join("_历史版本_legacy/_版本演进记录.md"),
                b"legacy history",
            )
            .unwrap();
            std::fs::write(root.join(INDEX_FILE), b"legacy index").unwrap();
            std::fs::create_dir_all(root.join(".diffspan-organizer")).unwrap();
            let manifest_path = root.join(MANIFEST_REL);
            let legacy = serde_json::json!({
                "schema_version": UNDO_SCHEMA,
                "workspace_root": root.to_string_lossy().into_owned(),
                "created_at_nanos": 0u64,
                "moves": moves,
                "created_files": [INDEX_FILE, "_历史版本_legacy/_版本演进记录.md"],
                "created_dirs": ["_历史版本_legacy", ".diffspan-organizer"],
            });
            std::fs::write(
                &manifest_path,
                serde_json::to_string_pretty(&legacy).unwrap(),
            )
            .unwrap();

            let undo = undo_organize(&manifest_path).expect("legacy v1 undo should succeed");
            assert_eq!(
                std::fs::read(root.join("doc_v1.md")).unwrap(),
                b"legacy v1 body"
            );
            assert!(root.join(INDEX_FILE).is_file());
            assert_eq!(
                std::fs::read(root.join("_历史版本_legacy/_版本演进记录.md")).unwrap(),
                b"legacy history"
            );
            assert!(manifest_path.is_file());
            for rel in [
                INDEX_FILE,
                "_历史版本_legacy/_版本演进记录.md",
                MANIFEST_REL,
            ] {
                assert!(undo
                    .preserved_auxiliary_files
                    .iter()
                    .any(|path| path == rel));
                assert!(undo
                    .skipped_unverified_files
                    .iter()
                    .any(|path| path == rel));
            }
        }

        // 5. Pre-existing .diffspan-organizer and user files are protected.
        {
            let tmp = TempDir::new("p3-2-preexisting-dirs");
            let root = tmp.path();
            std::fs::create_dir_all(root.join(".diffspan-organizer")).unwrap();
            std::fs::write(
                root.join(".diffspan-organizer/user_note.txt"),
                "keep me",
            )
            .unwrap();
            setup_drafts(root);

            let report = organize_workspace(root, &opts).expect("organize should succeed");
            let manifest = report
                .undo_manifest
                .as_ref()
                .expect("undo manifest should exist");
            let snapshot = manifest
                .directory_snapshot
                .as_ref()
                .expect("directory snapshot should exist");
            assert!(snapshot
                .existed_before_dirs
                .iter()
                .any(|dir| dir == ".diffspan-organizer"));
            assert!(!manifest
                .created_dirs
                .iter()
                .any(|dir| dir == ".diffspan-organizer"));

            std::fs::write(
                root.join(HISTORY_DIR).join("user_extra.txt"),
                "extra user file",
            )
            .unwrap();

            let undo_path = root.join(report.undo_log_path.as_deref().unwrap());
            let undo = undo_organize(&undo_path).expect("undo should succeed");
            assert_drafts_restored(root);
            assert_eq!(
                std::fs::read_to_string(
                    root.join(".diffspan-organizer/user_note.txt")
                )
                .unwrap(),
                "keep me"
            );
            assert_eq!(
                std::fs::read_to_string(
                    root.join(HISTORY_DIR).join("user_extra.txt")
                )
                .unwrap(),
                "extra user file"
            );
            assert!(undo
                .preserved_dirs
                .iter()
                .any(|dir| dir == ".diffspan-organizer"));
            assert!(undo
                .preserved_dirs
                .iter()
                .any(|dir| dir == HISTORY_DIR));
        }
    }

    #[test]
    fn p3_3_honest_completion_and_remaining_scope() {
        fn organize(
            root: &TempDir,
            apply_changes: bool,
        ) -> Result<OrganizeReport, String> {
            crate::git_style_organizer::organize_workspace(
                root.path(),
                &OrganizerOptions {
                    apply_changes,
                    ..OrganizerOptions::default()
                },
            )
        }

        let root = TempDir::new("plan");
        std::fs::write(root.join("note_v1.md"), "v1").unwrap();
        std::fs::write(root.join("note_v2.md"), "v2").unwrap();
        let plan = organize(&root, false).unwrap();
        assert!(!plan.applied);
        assert!(!plan.completed);

        let clean_root = TempDir::new("clean");
        std::fs::write(clean_root.join("note_v1.md"), "v1").unwrap();
        std::fs::write(clean_root.join("note_v2.md"), "v2").unwrap();
        let applied = organize(&clean_root, true).unwrap();
        assert!(applied.applied);
        assert!(applied.completed);
        assert!(applied.unresolved_conflicts.is_empty());
        assert!(applied.skipped_paths.is_empty());

        let repeated = organize(&clean_root, true).unwrap();
        assert!(!repeated.applied);
        assert!(!repeated.completed);

        let conflict_root = TempDir::new("conflict");
        std::fs::write(conflict_root.join("terms_v1.txt"), "base").unwrap();
        std::fs::write(conflict_root.join("terms_v2_alice.txt"), "alice").unwrap();
        std::fs::write(conflict_root.join("terms_v2_bob.txt"), "bob").unwrap();
        let conflict = organize(&conflict_root, true).unwrap();
        assert!(!conflict.unresolved_conflicts.is_empty());
        assert!(!conflict.completed);

        let existing_root = TempDir::new("existing");
        std::fs::write(existing_root.join("note_v1.md"), "v1").unwrap();
        std::fs::write(existing_root.join("note_v2.md"), "v2").unwrap();
        std::fs::write(existing_root.join(INDEX_FILE), "existing index").unwrap();
        let existing = organize(&existing_root, true).unwrap();
        assert!(existing
            .preserved_existing_files
            .iter()
            .any(|path| path == INDEX_FILE));
        assert!(existing.skipped_paths.iter().any(|path| path == INDEX_FILE));
        assert!(!existing.completed);

        let undo_root = TempDir::new("undo");
        std::fs::write(undo_root.join("note_v1.md"), "v1").unwrap();
        std::fs::write(undo_root.join("note_v2.md"), "v2").unwrap();
        let undo_applied = organize(&undo_root, true).unwrap();
        assert!(undo_applied.applied);
        std::fs::write(undo_root.join(INDEX_FILE), "edited index").unwrap();
        let undo = crate::git_style_organizer::undo_organize(&undo_root.join(
            undo_applied.undo_log_path.as_deref().unwrap(),
        ))
        .unwrap();
        assert!(!undo.completed);
        assert!(undo
            .preserved_auxiliary_files
            .iter()
            .any(|path| path == INDEX_FILE));
        assert!(undo
            .restored_paths
            .iter()
            .any(|path| path == "note_v1.md"));
    }

    #[test]
    fn p3_rework1_k8_k12_auxiliary_before_snapshot_and_written_paths() {
        fn organize(root: &TempDir, apply_changes: bool) -> Result<OrganizeReport, String> {
            crate::git_style_organizer::organize_workspace(
                root.path(),
                &OrganizerOptions {
                    apply_changes,
                    ..OrganizerOptions::default()
                },
            )
        }

        let root = TempDir::new("rework1-index");
        std::fs::write(root.join("note_v1.md"), "v1").unwrap();
        std::fs::write(root.join("note_v2.md"), "v2").unwrap();
        let existing_index = b"existing-index-content".to_vec();
        std::fs::write(root.join(INDEX_FILE), &existing_index).unwrap();

        let report = organize(&root, true).unwrap();
        assert!(report.auxiliary_files_written);
        assert!(report
            .written_auxiliary_paths
            .iter()
            .all(|path| path.as_str() != INDEX_FILE));

        let manifest = report.undo_manifest.as_ref().expect("undo manifest");
        let snapshot = manifest
            .directory_snapshot
            .as_ref()
            .expect("directory snapshot");
        let index_before = snapshot
            .auxiliary_files_before
            .iter()
            .find(|record| record.rel_path.as_str() == INDEX_FILE)
            .expect("pre-existing index must be captured before writes");
        assert_eq!(
            index_before.revision,
            ContentRevision::of_bytes(&existing_index)
        );
        assert_eq!(index_before.size_bytes, existing_index.len() as u64);
        assert!(!index_before.created_by_organizer);

        let undo_manifest_rel = report
            .undo_log_path
            .clone()
            .expect("undo manifest path should be recorded");
        assert!(report
            .written_auxiliary_paths
            .iter()
            .any(|path| path == &undo_manifest_rel));
        let history_paths: Vec<String> = report
            .groups
            .iter()
            .map(|summary| summary.history_doc_rel_path.clone())
            .filter(|path| !path.is_empty())
            .collect();
        assert!(!history_paths.is_empty());
        for history_path in &history_paths {
            assert!(report
                .written_auxiliary_paths
                .iter()
                .any(|path| path == history_path));
        }

        let git_root = TempDir::new("rework1-git-fresh");
        std::fs::create_dir_all(git_root.join(".git")).unwrap();
        std::fs::write(
            git_root.join(".git").join("HEAD"),
            "ref: refs/heads/main\n",
        )
        .unwrap();
        std::fs::write(git_root.join("main.rs"), "fn main() {}\n").unwrap();
        let git_report = organize(&git_root, true).unwrap();
        assert!(!git_report.applied);
        assert!(git_report.groups.is_empty());
        assert!(git_report.auxiliary_files_written);
        assert!(git_report
            .written_auxiliary_paths
            .iter()
            .any(|path| path.as_str() == ".diffspan/WORKSPACE_MANUAL.md"));
        assert!(git_report
            .written_auxiliary_paths
            .iter()
            .any(|path| path.as_str() == ".diffspan-organizer/undo_manifest.json"));

        let git_root_existing = TempDir::new("rework1-git-manual");
        std::fs::create_dir_all(git_root_existing.join(".git")).unwrap();
        std::fs::write(
            git_root_existing.join(".git").join("HEAD"),
            "ref: refs/heads/main\n",
        )
        .unwrap();
        std::fs::write(git_root_existing.join("main.rs"), "fn main() {}\n").unwrap();
        std::fs::create_dir_all(git_root_existing.join(".diffspan")).unwrap();
        std::fs::write(
            git_root_existing
                .join(".diffspan")
                .join("WORKSPACE_MANUAL.md"),
            "existing manual",
        )
        .unwrap();
        let existing_report = organize(&git_root_existing, true).unwrap();
        assert!(!existing_report.applied);
        assert!(!existing_report.auxiliary_files_written);
        assert!(existing_report.written_auxiliary_paths.is_empty());
    }
}

fn collect_plan_scope(
    workspace_root: &Path,
    plans: &[DraftGroupPlan],
    total_planned_moves: usize,
) -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut unresolved_conflicts: Vec<String> = Vec::new();
    let mut skipped_paths: Vec<String> = Vec::new();
    let mut preserved_existing_files: Vec<String> = Vec::new();

    for plan in plans {
        if plan.summary.merge3_conflicts > 0 || plan.summary.parallel_branches_detected {
            let mut had_non_main_branch = false;
            for version in &plan.summary.versions {
                if version.branch_id != "main" {
                    push_unique(&mut unresolved_conflicts, &version.rel_path);
                    had_non_main_branch = true;
                }
            }
            if !had_non_main_branch {
                push_unique(&mut unresolved_conflicts, &plan.summary.head_rel_path);
            }
        }
        for version in &plan.summary.versions {
            if !version.is_head
                && !plan
                    .moves
                    .iter()
                    .any(|mv| mv.from_rel_path == version.rel_path)
            {
                push_unique(&mut skipped_paths, &version.rel_path);
            }
        }
        if !plan.moves.is_empty()
            && fs::symlink_metadata(workspace_root.join(&plan.summary.history_doc_rel_path))
                .is_ok()
        {
            push_unique(
                &mut preserved_existing_files,
                &plan.summary.history_doc_rel_path,
            );
            push_unique(&mut skipped_paths, &plan.summary.history_doc_rel_path);
        }
    }
    if total_planned_moves > 0
        && fs::symlink_metadata(workspace_root.join(INDEX_FILE)).is_ok()
    {
        push_unique(&mut preserved_existing_files, INDEX_FILE);
        push_unique(&mut skipped_paths, INDEX_FILE);
    }
    (
        unresolved_conflicts,
        skipped_paths,
        preserved_existing_files,
    )
}
