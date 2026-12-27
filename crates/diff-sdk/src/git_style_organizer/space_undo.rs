//! Space reporting, fold execution and transactional undo for the Git-style organizer.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use diff_core::manifest_delta::{
    analyze_moves, compute_set_delta, CollectionMode, DeltaEntry, DeltaEntryKind, ManifestSnapshot,
    MoveStatus,
};
use diff_core::ContentRevision;

use crate::proof_bundle::{mask_value, MaskingPolicy};
use crate::work_product_guard::discover_build_cache_projects;

use super::types::{
    detect_code_repo_marker, is_ai_model_cache_path, CodeRepoMarker, ColdDriveCheckResult,
    DraftGroupPlan, ExemptReason, ExtractGraphOutput, KondoCacheFinding, MoveRebindReceipt,
    NestedDuplicateSuggestion, OrganizeReport, OrganizerOptions, OrganizerSnapshotInput, UndoEntry,
    UndoExecutionReport, UndoManifest, VisualDuplicateCluster,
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
const UNDO_MANIFEST_FILE: &str = "undo_manifest.json";
const UNDO_SCHEMA: &str = "diff-sdk/git-style-organizer/undo/1";
const TRUNCATION_MARKER: &str = "\n... [truncated <4KiB]";

/// Return the relative path of the generated workspace document: the
/// `.diffspan/WORKSPACE_MANUAL.md` manual for `.git` repositories, otherwise
/// the root `_目录索引.md` index.
pub(crate) fn workspace_manual_rel_path(workspace_root: &Path) -> &'static str {
    if detect_code_repo_marker(workspace_root) == Some(CodeRepoMarker::Git) {
        WORKSPACE_MANUAL_REL_PATH
    } else {
        INDEX_FILE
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

    let mut move_receipts = Vec::new();
    let mut created_files: Vec<String> = Vec::new();
    let mut created_dirs: Vec<String> = Vec::new();
    let (mut generated_index_path, mut index_byte_len, mut undo_log_path) = (None, 0usize, None);
    let mut undo_manifest = None;
    if opts.apply_changes {
        let mut undo_entries = Vec::new();
        for plan in plans {
            for mv in &plan.moves {
                let from_path = workspace_root.join(&mv.from_rel_path);
                let to_path = workspace_root.join(&mv.to_rel_path);
                if let Some(parent) = to_path.parent().filter(|p| !p.as_os_str().is_empty()) {
                    ensure_tracked_dir(workspace_root, parent, &mut created_dirs)?;
                }
                move_file(&from_path, &to_path, Some(&mv.revision))?;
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
            let dir_path = workspace_root.join(&plan.summary.folded_dir_rel_path);
            ensure_tracked_dir(workspace_root, &dir_path, &mut created_dirs)?;
            let history_path = workspace_root.join(&plan.summary.history_doc_rel_path);
            let masked = apply_organizer_mask(opts.masking_policy.as_ref(), &plan.history_markdown);
            fs::write(&history_path, masked.as_bytes())
                .map_err(|e| format!("write history {}: {e}", history_path.display()))?;
            push_unique(&mut created_files, &plan.summary.history_doc_rel_path);
        }
        let rebound = rebind_registry(opts, workspace_root)?;
        for receipt in &mut move_receipts {
            receipt.registry_rebound = rebound;
        }
        let index_text = render_index(workspace_root, plans, &move_receipts);
        let index_text = apply_organizer_mask(opts.masking_policy.as_ref(), &index_text);
        let index_text = truncate_index(index_text, opts.max_index_bytes);
        let index_path = workspace_root.join(INDEX_FILE);
        fs::write(&index_path, index_text.as_bytes())
            .map_err(|e| format!("write index {}: {e}", index_path.display()))?;
        push_unique(&mut created_files, INDEX_FILE);
        generated_index_path = Some(INDEX_FILE.to_string());
        index_byte_len = index_text.len();
        let organizer_dir = workspace_root.join(ORGANIZER_DIR);
        ensure_tracked_dir(workspace_root, &organizer_dir, &mut created_dirs)?;
        let manifest = UndoManifest {
            schema_version: UNDO_SCHEMA.to_string(),
            workspace_root: workspace_root.to_string_lossy().into_owned(),
            created_at_nanos: unix_nanos_now(),
            moves: undo_entries,
            created_files: created_files.clone(),
            created_dirs: created_dirs.clone(),
        };
        let manifest_path = organizer_dir.join(UNDO_MANIFEST_FILE);
        let encoded = serde_json::to_string_pretty(&manifest)
            .map_err(|e| format!("encode undo manifest: {e}"))?;
        fs::write(&manifest_path, encoded.as_bytes())
            .map_err(|e| format!("write undo manifest {}: {e}", manifest_path.display()))?;
        undo_log_path = Some(format!("{ORGANIZER_DIR}/{UNDO_MANIFEST_FILE}"));
        undo_manifest = Some(manifest);
    }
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
        applied: opts.apply_changes,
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
    if undo_manifest_path.file_name() != Some(std::ffi::OsStr::new(UNDO_MANIFEST_FILE)) {
        return Err(format!(
            "undo manifest path does not end with {UNDO_MANIFEST_FILE}: {}",
            undo_manifest_path.display()
        ));
    }
    let organizer_dir = undo_manifest_path.parent().ok_or_else(|| {
        format!(
            "undo manifest path has no organizer directory: {}",
            undo_manifest_path.display()
        )
    })?;
    if organizer_dir.file_name() != Some(std::ffi::OsStr::new(ORGANIZER_DIR)) {
        return Err(format!(
            "undo manifest directory is not {ORGANIZER_DIR}: {}",
            organizer_dir.display()
        ));
    }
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

    let raw = fs::read_to_string(undo_manifest_path)
        .map_err(|e| format!("read undo manifest {}: {e}", undo_manifest_path.display()))?;
    let manifest: UndoManifest = serde_json::from_str(&raw)
        .map_err(|e| format!("decode undo manifest {}: {e}", undo_manifest_path.display()))?;
    let root = PathBuf::from(manifest.workspace_root.as_str());

    // Phase 0: validate the workspace root and every manifest path before any
    // file is read, moved, created, or deleted.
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
            undo_manifest_path.display(),
            root.display(),
            manifest_workspace_dir.display()
        ));
    }
    canonicalize_checked_target(&canon_root, &root, Path::new(ORGANIZER_DIR), false)?;

    let mut checked_moves = Vec::with_capacity(manifest.moves.len());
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
        checked_moves.push(CheckedMove {
            folded,
            original,
            original_rel,
        });
    }
    let mut checked_created_files = Vec::with_capacity(manifest.created_files.len());
    for rel in &manifest.created_files {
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
        checked_created_files.push(path);
    }
    let mut checked_created_dirs = Vec::with_capacity(manifest.created_dirs.len());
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
        checked_created_dirs.push(path);
    }

    for (entry, checked) in manifest.moves.iter().zip(checked_moves.iter()) {
        let bytes = fs::read(&checked.folded)
            .map_err(|e| format!("read folded {}: {e}", checked.folded.display()))?;
        if ContentRevision::of_bytes(&bytes) != entry.revision {
            return Err(format!(
                "folded revision mismatch for {}",
                entry.folded_rel_path
            ));
        }
    }
    let mut restored_files = 0usize;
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
        restored_files += 1;
    }
    let mut removed_generated_files = 0usize;
    for path in &checked_created_files {
        match fs::remove_file(path) {
            Ok(()) => removed_generated_files += 1,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("remove generated file {}: {e}", path.display())),
        }
    }
    match fs::remove_file(undo_manifest_path) {
        Ok(()) => removed_generated_files += 1,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!(
                "remove undo manifest {}: {e}",
                undo_manifest_path.display()
            ))
        }
    }
    let mut dirs = checked_created_dirs;
    dirs.sort_by(|a, b| {
        let depth_b = b.components().count();
        let depth_a = a.components().count();
        depth_b.cmp(&depth_a).then_with(|| b.cmp(a))
    });
    let mut removed_dirs = 0usize;
    for path in &dirs {
        if path.as_path() != root.as_path() && fs::remove_dir(path).is_ok() {
            removed_dirs += 1;
        }
    }
    if fs::remove_dir(root.join(ORGANIZER_DIR)).is_ok() {
        removed_dirs += 1;
    }
    Ok(UndoExecutionReport {
        restored_files,
        removed_generated_files,
        removed_dirs,
        verified_digests: restored_files,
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
}
