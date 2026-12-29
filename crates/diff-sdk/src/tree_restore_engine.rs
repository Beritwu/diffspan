//! Whole-tree and subtree restore preview plus checkpointed staged execution.
//!
//! This lane implements the accidental overwrite / accidental delete /
//! selected-subtree / full-tree restore contract over in-memory
//! [`TreeSnapshot`] generations and a [`TargetState`] describing what
//! currently exists at the destination:
//!
//! * [`preview_restore`] — pure, deterministic planning pass. It reports the
//!   required bytes, required permissions, missing originals, newly created
//!   files with the same name, case-sensitivity collisions, unrepresentable
//!   metadata and renames across two snapshot generations, and it **refuses**
//!   (blocks) overwriting newer edits without explicit
//!   [`RestoreAuthorization`].
//! * [`execute_staged_restore`] — the only side-effecting entry point. It
//!   stages every planned entry, reads each written entry back byte-for-byte,
//!   commits one checkpoint record per entry, supports injected faults
//!   (staged corruption, out-of-space, power loss), abort and resume from the
//!   durable [`RestoreCheckpoint`], and finishes with an **independent**
//!   destination scan + reconciliation. Partial failure is always reported as
//!   [`RestoreError`]: an `Ok` outcome never claims completion when anything
//!   failed, and a run is only `verified_complete` when the final scan proves
//!   exact bytes for every planned entry.
//!
//! # Guarantees
//!
//! * Deterministic order: planned entries execute directories-first (sorted),
//!   then files and links (sorted by path byte order).
//! * Exact-byte verification: every file write is read back and compared
//!   byte-for-byte and by [`ContentRevision`]; the final scan re-reads the
//!   destination independently of the checkpoint.
//! * Durable checkpoints: one JSON record per committed entry, atomically
//!   written (temp file + rename) after each entry; resume skips entries
//!   whose checkpoint record still matches the destination.
//! * Symlinks are represented as link metadata; on Windows without symlink
//!   privilege the engine degrades to a metadata placeholder file (target
//!   path as UTF-8 content) instead of panicking, recorded in
//!   [`RestoreOutcome::degraded_links`].
//! * No internal identifiers appear anywhere in the API: only user-visible
//!   paths, labels and revisions.
//!
//! Only `diff_core::ContentRevision`, `serde`, `serde_json` and `std` are
//! used; no external crates and no internal node ids.

use diff_core::ContentRevision;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::fs::OpenOptions;
use std::io;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::UNIX_EPOCH;

/// Version of the restore-preview / checkpoint / reconcile schema.
pub const RESTORE_SCHEMA_VERSION: &str = "diff-sdk/tree-restore/1";

/// Name of the durable checkpoint file inside the checkpoint directory.
pub const CHECKPOINT_FILE_NAME: &str = "restore_checkpoint.json";

/// POSIX permission bits this engine can represent on restore
/// (`rwxrwxrwx`). Bits outside this mask (setuid/setgid/sticky, file-type
/// bits) are reported as unrepresentable metadata.
pub const SUPPORTED_POSIX_BITS: u32 = 0o777;

/// Kind of one captured snapshot entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotEntryKind {
    /// A regular file with stored content bytes.
    File,
    /// A directory, possibly empty; recreated on restore.
    Directory,
    /// A symbolic link captured by its target path only.
    Symlink,
}

/// Permission classification carried by a snapshot entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryMode {
    /// Default read/write permissions.
    ReadWrite,
    /// Read-only (Windows readonly attribute / no write bit).
    ReadOnly,
}

/// One captured entry of a [`TreeSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotEntry {
    /// Slash-normalized path relative to the snapshot root.
    pub path: String,
    /// Object kind.
    pub kind: SnapshotEntryKind,
    /// Stored content bytes; `None` for directories, links and missing
    /// originals. A `File` entry with `content == None` is a **missing
    /// original**: its bytes were never retained, so it can never restore.
    pub content: Option<Vec<u8>>,
    /// Size in bytes of the file content when known.
    pub size_bytes: u64,
    /// Content revision of the file content, `None` for non-file entries.
    pub revision: Option<ContentRevision>,
    /// Permission classification.
    pub mode: EntryMode,
    /// Raw POSIX mode bits when captured; bits outside
    /// [`SUPPORTED_POSIX_BITS`] are reported as unrepresentable metadata.
    pub posix_mode_bits: Option<u32>,
    /// Modification time in whole Unix seconds, when known.
    pub modified_unix_seconds: Option<i64>,
    /// Filesystem path the link pointed at; `None` for non-link entries.
    pub link_target: Option<String>,
}

impl SnapshotEntry {
    /// Construct a snapshot entry with explicit core fields; metadata fields
    /// default to unknown / read-write.
    pub fn new(
        path: impl Into<String>,
        kind: SnapshotEntryKind,
        content: Option<Vec<u8>>,
        revision: Option<ContentRevision>,
    ) -> Self {
        let size_bytes = content.as_ref().map_or(0, Vec::len) as u64;
        Self {
            path: path.into(),
            kind,
            content,
            size_bytes,
            revision,
            mode: EntryMode::ReadWrite,
            posix_mode_bits: None,
            modified_unix_seconds: None,
            link_target: None,
        }
    }

    /// Whether this entry's original bytes are unavailable (missing original).
    pub fn is_missing_original(&self) -> bool {
        self.kind == SnapshotEntryKind::File && self.content.is_none()
    }
}

/// One immutable generation of a captured directory tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeSnapshot {
    /// Monotonic generation counter; later generations supersede earlier ones.
    pub generation: u64,
    /// Human-readable label of this generation.
    pub label: String,
    /// Capture time in whole Unix seconds.
    pub captured_unix_seconds: i64,
    /// Whether the whole tree was captured without interruption. An
    /// incomplete snapshot can never be restored and is refused everywhere.
    pub complete: bool,
    /// Captured entries sorted by `path` byte order.
    pub entries: Vec<SnapshotEntry>,
    /// Content revision of the canonical JSON encoding of `entries`.
    pub manifest_digest: ContentRevision,
}

impl TreeSnapshot {
    /// Build a snapshot generation; entries are sorted by path and the
    /// manifest digest is computed over the canonical encoding.
    pub fn new(
        generation: u64,
        label: impl Into<String>,
        captured_unix_seconds: i64,
        complete: bool,
        entries: Vec<SnapshotEntry>,
    ) -> Self {
        let mut entries = entries;
        entries.sort_by(|a, b| a.path.cmp(&b.path));
        let digest = manifest_digest_of(&entries);
        Self {
            generation,
            label: label.into(),
            captured_unix_seconds,
            complete,
            entries,
            manifest_digest: digest,
        }
    }

    /// Look up one entry by exact path.
    pub fn entry(&self, path: &str) -> Option<&SnapshotEntry> {
        self.entries.iter().find(|e| e.path == path)
    }
}

/// Content revision of the canonical JSON encoding of snapshot entries.
fn manifest_digest_of(entries: &[SnapshotEntry]) -> ContentRevision {
    let canonical = serde_json::to_vec(entries)
        .expect("snapshot manifest entries must serialize to canonical JSON");
    ContentRevision::of_bytes(&canonical)
}

/// Validate a manifest relative path and split it into safe components.
///
/// # Errors
///
/// Returns a message when the path is empty, contains NUL, a backslash, an
/// empty or relative segment, a Windows drive prefix, or any non-normal path
/// component.
pub fn validate_compact_rel_path(rel_path: &str) -> Result<Vec<String>, String> {
    if rel_path.is_empty() {
        return Err("unsafe restore path '': empty relative path".to_string());
    }
    if rel_path.contains('\0') {
        return Err(format!(
            "unsafe restore path '{rel_path}': contains NUL byte"
        ));
    }
    if rel_path.contains('\\') {
        return Err(format!(
            "unsafe restore path '{rel_path}': contains backslash"
        ));
    }
    let bytes = rel_path.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(format!(
            "unsafe restore path '{rel_path}': contains Windows drive prefix"
        ));
    }

    for component in std::path::Path::new(rel_path).components() {
        match component {
            std::path::Component::Normal(_) => {}
            _ => {
                return Err(format!(
                    "unsafe restore path '{rel_path}': contains a non-normal path component"
                ));
            }
        }
    }

    let mut segments = Vec::new();
    for segment in rel_path.split('/') {
        if segment.is_empty() {
            return Err(format!(
                "unsafe restore path '{rel_path}': contains an empty segment"
            ));
        }
        if segment == "." || segment == ".." {
            return Err(format!(
                "unsafe restore path '{rel_path}': contains relative segment '{segment}'"
            ));
        }
        let segment_bytes = segment.as_bytes();
        if segment_bytes.len() >= 2
            && segment_bytes[0].is_ascii_alphabetic()
            && segment_bytes[1] == b':'
        {
            return Err(format!(
                "unsafe restore path '{rel_path}': contains Windows drive prefix"
            ));
        }
        let mut components = std::path::Path::new(segment).components();
        match (components.next(), components.next()) {
            (Some(std::path::Component::Normal(part)), None) => {
                segments.push(part.to_string_lossy().into_owned());
            }
            _ => {
                return Err(format!(
                    "unsafe restore path '{rel_path}': contains a non-normal path component"
                ));
            }
        }
    }
    Ok(segments)
}

/// What part of the tree a restore targets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum RestoreScope {
    /// Restore every captured entry.
    FullTree,
    /// Restore everything under `prefix` (slash-normalized, no leading or
    /// trailing slash).
    Subtree {
        /// Slash-normalized directory prefix.
        prefix: String,
    },
    /// Restore exactly these paths plus everything beneath them.
    SelectedPaths {
        /// Exact entry paths or directory prefixes to restore.
        paths: Vec<String>,
    },
}

impl RestoreScope {
    /// Validate the scope's paths before planning.
    ///
    /// # Errors
    ///
    /// Returns a human-readable reason when a prefix or selected path is
    /// empty, whitespace, or otherwise unsafe.
    pub fn validate(&self) -> Result<(), String> {
        match self {
            RestoreScope::FullTree => Ok(()),
            RestoreScope::Subtree { prefix } => {
                if prefix.trim().is_empty() {
                    return Err(
                        "restore subtree prefix must not be empty or whitespace".to_string()
                    );
                }
                validate_compact_rel_path(prefix)?;
                Ok(())
            }
            RestoreScope::SelectedPaths { paths } => {
                if paths.is_empty() {
                    return Err("restore selected_paths must not be empty".to_string());
                }
                for p in paths {
                    if p.trim().is_empty() {
                        return Err(
                            "restore selected path must not be empty or whitespace".to_string()
                        );
                    }
                    validate_compact_rel_path(p)?;
                }
                Ok(())
            }
        }
    }

    /// Whether `path` (slash-normalized) is inside this scope.
    pub fn matches(&self, path: &str) -> bool {
        match self {
            RestoreScope::FullTree => true,
            RestoreScope::Subtree { prefix } => {
                !prefix.trim().is_empty()
                    && validate_compact_rel_path(prefix).is_ok()
                    && (path == prefix || path.starts_with(&format!("{prefix}/")))
            }
            RestoreScope::SelectedPaths { paths } => paths.iter().any(|p| {
                !p.trim().is_empty()
                    && validate_compact_rel_path(p).is_ok()
                    && (path == p || path.starts_with(&format!("{p}/")))
            }),
        }
    }

    /// Alias for [`matches`](Self::matches), expressing scope inclusion.
    pub fn includes(&self, path: &str) -> bool {
        self.matches(path)
    }
}

/// The currently observed state of a restore destination.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetState {
    /// Destination root, exactly as the caller gave it.
    pub root: PathBuf,
    /// Observed entries; directories, files (with content revision) and
    /// links (with target, never followed).
    pub entries: Vec<TargetEntry>,
}

/// One observed entry of a [`TargetState`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetEntry {
    /// Slash-normalized relative path.
    pub path: String,
    /// `true` for directories, `false` for files and links.
    pub is_dir: bool,
    /// `true` for symbolic links / reparse points; never followed.
    pub is_link: bool,
    /// Size in bytes for files; `0` otherwise.
    pub size_bytes: u64,
    /// Content revision for readable files; `None` otherwise.
    pub revision: Option<ContentRevision>,
    /// Modification time in whole Unix seconds, when known.
    pub modified_unix_seconds: Option<i64>,
    /// Link target as a lossy string; `None` for non-link entries.
    pub link_target: Option<String>,
    /// `true` when the observed entry is a cloud placeholder (never opened/read).
    #[serde(default)]
    pub is_cloud_placeholder: bool,
}

/// Explicit authorization required to overwrite destination content.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestoreAuthorization {
    /// Legacy broad flag retained only for deserialization compatibility; it
    /// never authorizes an overwrite by itself.
    #[serde(default)]
    pub overwrite_newer_edits: bool,
    /// Explicitly authorized overwrites: relative path mapped to the target
    /// [`ContentRevision`] observed at authorization time.
    #[serde(default)]
    pub authorized_overwrites: BTreeMap<String, ContentRevision>,
}

impl RestoreAuthorization {
    /// Whether overwriting `path` is authorized for the observed revision.
    pub fn is_overwrite_authorized(
        &self,
        path: &str,
        observed_revision: Option<&ContentRevision>,
    ) -> bool {
        matches!(
            (self.authorized_overwrites.get(path), observed_revision),
            (Some(expected), Some(actual)) if expected == actual
        )
    }
}

/// One newer-edit conflict that blocks overwrite without authorization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverwriteBlock {
    /// Planned path whose destination holds a newer edit.
    pub path: String,
    /// Modification time of the snapshot entry, when known.
    pub snapshot_modified_unix_seconds: Option<i64>,
    /// Modification time of the destination file, when known.
    pub destination_modified_unix_seconds: Option<i64>,
    /// Human-readable reason.
    pub reason: String,
}

/// One destination file newly created since the snapshot whose name matches
/// (case-insensitively) a planned path in the same directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewlyCreatedSameName {
    /// Planned snapshot path.
    pub planned_path: String,
    /// Destination path of the newly created same-name file.
    pub destination_path: String,
    /// Human-readable detail.
    pub detail: String,
}

/// A group of planned paths that differ only in filename case and would
/// collide on a case-insensitive filesystem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseCollision {
    /// Directory containing the colliding names.
    pub directory: String,
    /// The distinct filenames involved, sorted.
    pub names: Vec<String>,
}

/// Metadata that cannot be represented at the destination.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnrepresentableMetadata {
    /// Planned path carrying the unrepresentable metadata.
    pub path: String,
    /// Human-readable detail.
    pub detail: String,
}

/// Permission requirement for one planned entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionRequirement {
    /// Planned path.
    pub path: String,
    /// Required permission classification.
    pub mode: EntryMode,
}

/// A rename observed between two snapshot generations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenameRecord {
    /// Path in the earlier generation.
    pub from_path: String,
    /// Path in the later generation.
    pub to_path: String,
    /// Content revision proving the bytes are unchanged.
    pub revision: ContentRevision,
}

/// The full planning report of [`preview_restore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestorePreviewReport {
    /// Schema version, always [`RESTORE_SCHEMA_VERSION`].
    pub schema_version: String,
    /// Scope the report was planned for.
    pub scope: RestoreScope,
    /// Generation of the restored snapshot.
    pub snapshot_generation: u64,
    /// `true` when the restore must not execute as planned.
    pub blocked: bool,
    /// Human-readable blocking reasons; empty when not blocked.
    pub blocking_reasons: Vec<String>,
    /// Total bytes that must be written for planned files with retained
    /// content; missing originals contribute zero.
    pub required_bytes: u64,
    /// Entries whose destination differs from the snapshot and lacks
    /// explicit per-path target revision authorization.
    pub overwrite_blocks: Vec<OverwriteBlock>,
    /// Planned entries whose original bytes were never retained. They are
    /// reported and excluded from execution; they can never restore.
    pub missing_originals: Vec<String>,
    /// Planned entries with identical retained bytes already present at the
    /// destination; skipped during execution.
    pub already_present: Vec<String>,
    /// Destination files newly created since the snapshot whose name matches
    /// (case-insensitively) a planned path in the same directory.
    pub newly_created_same_name: Vec<NewlyCreatedSameName>,
    /// Planned paths that differ only in filename case and would collide on
    /// a case-insensitive filesystem.
    pub case_sensitivity_collisions: Vec<CaseCollision>,
    /// Metadata the destination cannot represent (unsupported POSIX bits).
    pub unrepresentable_metadata: Vec<UnrepresentableMetadata>,
    /// Permission requirements per planned entry.
    pub permission_requirements: Vec<PermissionRequirement>,
    /// Renames detected between two snapshot generations.
    pub renames: Vec<RenameRecord>,
    /// Planned entries in execution order (directories first, then files and
    /// links, both sorted by path byte order).
    pub planned_entries: Vec<PlannedEntry>,
}

/// One entry planned for restore, in execution order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedEntry {
    /// Slash-normalized destination-relative path.
    pub path: String,
    /// Object kind to create.
    pub kind: SnapshotEntryKind,
    /// Size in bytes to write (`0` for directories and links).
    pub size_bytes: u64,
    /// Expected content revision of the bytes to write.
    pub revision: Option<ContentRevision>,
    /// Permission classification to apply.
    pub mode: EntryMode,
    /// Link target for [`SnapshotEntryKind::Symlink`].
    pub link_target: Option<String>,
    /// `true` when the entry is restored because it was renamed from an
    /// earlier snapshot generation.
    pub is_renamed: bool,
}

/// Why [`preview_restore`] refused to produce a report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PreviewError {
    /// The snapshot generation is incomplete and can never be restored.
    IncompleteSnapshot,
    /// No planned entry matched the scope; the restore would be a no-op.
    EmptyScope,
}

impl std::fmt::Display for PreviewError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PreviewError::IncompleteSnapshot => {
                f.write_str("snapshot generation is incomplete; refusing restore")
            }
            PreviewError::EmptyScope => f.write_str("scope matches no snapshot entries"),
        }
    }
}

impl std::error::Error for PreviewError {}

// ---------------------------------------------------------------------------
// Preview
// ---------------------------------------------------------------------------

/// Plan a whole-tree or subtree restore without writing anything.
///
/// `snapshot` is the generation to restore, `target` describes what exists at
/// the destination, `scope` narrows the restore and `authorization` decides
/// whether differing destination content may be overwritten.
///
/// # Errors
///
/// Returns [`PreviewError::IncompleteSnapshot`] for a snapshot captured with
/// interruption, or [`PreviewError::EmptyScope`] when nothing matches.
pub fn preview_restore(
    snapshot: &TreeSnapshot,
    target: &TargetState,
    scope: &RestoreScope,
    authorization: &RestoreAuthorization,
) -> Result<RestorePreviewReport, PreviewError> {
    if !snapshot.complete {
        return Err(PreviewError::IncompleteSnapshot);
    }

    let blocked_without_plan = |blocking_reasons: Vec<String>| RestorePreviewReport {
        schema_version: RESTORE_SCHEMA_VERSION.to_string(),
        scope: scope.clone(),
        snapshot_generation: snapshot.generation,
        blocked: true,
        blocking_reasons,
        required_bytes: 0,
        overwrite_blocks: Vec::new(),
        missing_originals: Vec::new(),
        already_present: Vec::new(),
        newly_created_same_name: Vec::new(),
        case_sensitivity_collisions: Vec::new(),
        unrepresentable_metadata: Vec::new(),
        permission_requirements: Vec::new(),
        renames: Vec::new(),
        planned_entries: Vec::new(),
    };

    if let Err(reason) = scope.validate() {
        return Ok(blocked_without_plan(vec![reason]));
    }

    match scope {
        RestoreScope::FullTree => {}
        RestoreScope::Subtree { prefix } => {
            if !snapshot.entries.iter().any(|e| scope.matches(&e.path)) {
                return Ok(blocked_without_plan(vec![format!(
                    "missing subtree target in snapshot: {prefix}"
                )]));
            }
        }
        RestoreScope::SelectedPaths { paths } => {
            let missing: Vec<String> = paths
                .iter()
                .filter(|p| {
                    !snapshot.entries.iter().any(|e| {
                        e.path.as_str() == p.as_str()
                            || e.path.starts_with(&format!("{}/", p.as_str()))
                    })
                })
                .cloned()
                .collect();
            if !missing.is_empty() {
                return Ok(blocked_without_plan(
                    missing
                        .iter()
                        .map(|p| format!("missing selected path in snapshot: {p}"))
                        .collect(),
                ));
            }
        }
    }

    let planned_source: Vec<&SnapshotEntry> = snapshot
        .entries
        .iter()
        .filter(|e| scope.matches(&e.path))
        .collect();
    if planned_source.is_empty() {
        return Err(PreviewError::EmptyScope);
    }

    let target_by_path: BTreeMap<&str, &TargetEntry> = target
        .entries
        .iter()
        .map(|e| (e.path.as_str(), e))
        .collect();

    let mut blocking_reasons: Vec<String> = Vec::new();
    let manifest_mismatch = manifest_digest_of(&snapshot.entries) != snapshot.manifest_digest;
    if manifest_mismatch {
        blocking_reasons.push("snapshot manifest digest mismatch".to_string());
    }
    let mut overwrite_blocks: Vec<OverwriteBlock> = Vec::new();
    let mut missing_originals: Vec<String> = Vec::new();
    let mut already_present: Vec<String> = Vec::new();
    let mut newly_created_same_name: Vec<NewlyCreatedSameName> = Vec::new();
    let mut unrepresentable_metadata: Vec<UnrepresentableMetadata> = Vec::new();
    let mut permission_requirements: Vec<PermissionRequirement> = Vec::new();
    let mut required_bytes: u64 = 0;

    // Execution set excludes missing originals (they can never restore).
    let mut executable: Vec<&SnapshotEntry> = Vec::new();
    for entry in &planned_source {
        if let Err(err) = validate_compact_rel_path(&entry.path) {
            blocking_reasons.push(err);
            continue;
        }
        if entry.is_missing_original() {
            missing_originals.push(entry.path.clone());
            continue;
        }
        if entry.kind == SnapshotEntryKind::File {
            let bytes = entry.content.as_deref().unwrap_or(&[]);
            if entry.revision.as_ref() != Some(&ContentRevision::of_bytes(bytes))
                || entry.size_bytes != bytes.len() as u64
            {
                blocking_reasons.push(format!("manifest content mismatch: {}", entry.path));
                continue;
            }
        }
        permission_requirements.push(PermissionRequirement {
            path: entry.path.clone(),
            mode: entry.mode,
        });
        if let Some(bits) = entry.posix_mode_bits {
            if bits & !SUPPORTED_POSIX_BITS != 0 {
                unrepresentable_metadata.push(UnrepresentableMetadata {
                    path: entry.path.clone(),
                    detail: format!(
                        "POSIX mode bits {bits:o} contain bits outside {SUPPORTED_POSIX_BITS:o}"
                    ),
                });
            }
        }
        match target_by_path.get(entry.path.as_str()) {
            None => {
                if entry.kind == SnapshotEntryKind::File {
                    required_bytes += entry.size_bytes;
                }
                executable.push(entry);
            }
            Some(observed) => {
                if observed.is_cloud_placeholder {
                    blocking_reasons.push(format!(
                        "refusing to inspect or overwrite cloud placeholder: {}",
                        entry.path
                    ));
                    continue;
                }
                if entry_matches_observed(entry, observed) {
                    already_present.push(entry.path.clone());
                    continue;
                }
                if authorization.is_overwrite_authorized(&entry.path, observed.revision.as_ref()) {
                    if entry.kind == SnapshotEntryKind::File {
                        required_bytes += entry.size_bytes;
                    }
                    executable.push(entry);
                    continue;
                }
                let reason = if authorization
                    .authorized_overwrites
                    .contains_key(&entry.path)
                {
                    format!(
                        "destination content differs from the authorized revision for `{}`",
                        entry.path
                    )
                } else if authorization.overwrite_newer_edits {
                    format!(
                        "broad overwrite_newer_edits is insufficient; missing per-path authorization for `{}`",
                        entry.path
                    )
                } else {
                    format!(
                        "missing per-path overwrite authorization for `{}`",
                        entry.path
                    )
                };
                overwrite_blocks.push(OverwriteBlock {
                    path: entry.path.clone(),
                    snapshot_modified_unix_seconds: entry.modified_unix_seconds,
                    destination_modified_unix_seconds: observed.modified_unix_seconds,
                    reason,
                });
                continue;
            }
        }
    }

    // Newly created same-name files: destination names that match a planned
    // name case-insensitively but differ exactly (created after the snapshot).
    let planned_names: BTreeMap<String, Vec<&SnapshotEntry>> = {
        let mut m: BTreeMap<String, Vec<&SnapshotEntry>> = BTreeMap::new();
        for e in &planned_source {
            let dir = parent_dir_of(&e.path);
            let name = file_name_of(&e.path);
            m.entry(format!("{}/{}", dir.to_lowercase(), name.to_lowercase()))
                .or_default()
                .push(e);
        }
        m
    };
    for observed in &target.entries {
        if observed.is_dir || observed.is_link {
            continue;
        }
        let dir = parent_dir_of(&observed.path);
        let name = file_name_of(&observed.path);
        let key = format!("{}/{}", dir.to_lowercase(), name.to_lowercase());
        if let Some(planned) = planned_names.get(&key) {
            let exact_match = planned.iter().any(|p| p.path == observed.path);
            if !exact_match {
                for p in planned {
                    newly_created_same_name.push(NewlyCreatedSameName {
                        planned_path: p.path.clone(),
                        destination_path: observed.path.clone(),
                        detail: format!(
                            "destination file `{}` matches planned `{}` case-insensitively but \
                             was created after the snapshot",
                            observed.path, p.path
                        ),
                    });
                }
            }
        }
    }

    // Case-sensitivity collisions among planned paths within one directory.
    let mut case_sensitivity_collisions: Vec<CaseCollision> = Vec::new();
    let mut by_dir_lower: BTreeMap<String, BTreeMap<String, Vec<String>>> = BTreeMap::new();
    for e in &planned_source {
        let dir = parent_dir_of(&e.path).to_string();
        let name = file_name_of(&e.path).to_string();
        by_dir_lower
            .entry(dir.to_lowercase())
            .or_default()
            .entry(name.to_lowercase())
            .or_default()
            .push(e.path.clone());
    }
    for (dir, groups) in by_dir_lower {
        for (_, paths) in groups {
            if paths.len() > 1 {
                let mut names: Vec<String> =
                    paths.iter().map(|p| file_name_of(p).to_string()).collect();
                names.sort();
                case_sensitivity_collisions.push(CaseCollision {
                    directory: dir.clone(),
                    names,
                });
            }
        }
    }

    for block in &overwrite_blocks {
        blocking_reasons.push(format!(
            "overwrite requires explicit per-path target revision authorization: {}",
            block.path
        ));
    }
    if !missing_originals.is_empty() {
        blocking_reasons.push(format!(
            "{} planned entr(ies) have missing originals and can never restore",
            missing_originals.len()
        ));
    }

    let mut planned_entries: Vec<PlannedEntry> = executable
        .iter()
        .map(|entry| PlannedEntry {
            path: entry.path.clone(),
            kind: entry.kind,
            size_bytes: entry.size_bytes,
            revision: entry.revision.clone(),
            mode: entry.mode,
            link_target: entry.link_target.clone(),
            is_renamed: false,
        })
        .collect();
    planned_entries.sort_by(|a, b| {
        let rank = |p: &PlannedEntry| {
            if p.kind == SnapshotEntryKind::Directory {
                0u8
            } else {
                1u8
            }
        };
        rank(a).cmp(&rank(b)).then_with(|| a.path.cmp(&b.path))
    });

    if manifest_mismatch {
        planned_entries = Vec::new();
        required_bytes = 0;
    }

    Ok(RestorePreviewReport {
        schema_version: RESTORE_SCHEMA_VERSION.to_string(),
        scope: scope.clone(),
        snapshot_generation: snapshot.generation,
        blocked: !blocking_reasons.is_empty(),
        blocking_reasons,
        required_bytes,
        overwrite_blocks,
        missing_originals,
        already_present,
        newly_created_same_name,
        case_sensitivity_collisions,
        unrepresentable_metadata,
        permission_requirements,
        renames: Vec::new(),
        planned_entries,
    })
}

/// Detect renames between two snapshot generations: a path removed from the
/// earlier generation and reappearing under a new path with identical
/// retained content is reported as a rename record.
pub fn detect_renames_between_generations(
    earlier: &TreeSnapshot,
    later: &TreeSnapshot,
) -> Vec<RenameRecord> {
    let earlier_files: BTreeMap<&str, &SnapshotEntry> = earlier
        .entries
        .iter()
        .filter(|e| e.kind == SnapshotEntryKind::File && !e.is_missing_original())
        .map(|e| (e.path.as_str(), e))
        .collect();
    let mut renames = Vec::new();
    for e in &later.entries {
        if e.kind != SnapshotEntryKind::File {
            continue;
        }
        if earlier_files.contains_key(e.path.as_str()) {
            continue;
        }
        let Some(revision) = &e.revision else {
            continue;
        };
        for (old_path, old_entry) in &earlier_files {
            if old_entry.revision.as_ref() == Some(revision) {
                renames.push(RenameRecord {
                    from_path: (*old_path).to_string(),
                    to_path: e.path.clone(),
                    revision: revision.clone(),
                });
                break;
            }
        }
    }
    renames.sort_by(|a, b| {
        a.from_path
            .cmp(&b.from_path)
            .then(a.to_path.cmp(&b.to_path))
    });
    renames
}

fn parent_dir_of(path: &str) -> &str {
    match path.rfind('/') {
        Some(idx) => &path[..idx],
        None => "",
    }
}

fn file_name_of(path: &str) -> &str {
    match path.rfind('/') {
        Some(idx) => &path[idx + 1..],
        None => path,
    }
}

fn entry_matches_observed(entry: &SnapshotEntry, observed: &TargetEntry) -> bool {
    match entry.kind {
        SnapshotEntryKind::File => entry.revision.is_some() && entry.revision == observed.revision,
        SnapshotEntryKind::Directory => observed.is_dir,
        SnapshotEntryKind::Symlink => {
            observed.is_link
                && observed.link_target.is_some()
                && observed.link_target == entry.link_target
        }
    }
}

// ---------------------------------------------------------------------------
// Checkpointed staged execution
// ---------------------------------------------------------------------------

/// Per-entry checkpoint record; one record is appended per committed entry
/// and the whole record file is atomically rewritten (tmp + rename).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointRecord {
    /// Schema version of this checkpoint.
    pub schema_version: String,
    /// Generation of the snapshot being restored.
    pub snapshot_generation: u64,
    /// Path of the committed entry.
    pub path: String,
    /// Content revision of the committed bytes, `None` for directories and
    /// links.
    pub revision: Option<ContentRevision>,
    /// Byte length committed.
    pub size_bytes: u64,
    /// Whether the entry was restored as a degraded link placeholder.
    pub degraded: bool,
    /// Unix seconds when the record was committed.
    pub committed_unix_seconds: i64,
}

/// Durable checkpoint state for one restore run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreCheckpoint {
    /// Schema version.
    pub schema_version: String,
    /// Generation of the snapshot being restored.
    pub snapshot_generation: u64,
    /// Records of committed entries, in commit order.
    pub records: Vec<CheckpointRecord>,
}

/// Fault injection knobs for deterministic failure testing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FaultInjection {
    /// Path whose staged bytes are corrupted before the read-back check.
    pub corrupt_staged_path: Option<String>,
    /// Inject an out-of-space failure before writing this path.
    pub out_of_space_at_path: Option<String>,
    /// Inject a power-loss interruption before this path; the run stops
    /// immediately with [`RestoreError::PowerLoss`].
    pub power_loss_at_path: Option<String>,
    /// Request abort before processing this path; the run stops with
    /// [`RestoreError::Aborted`].
    pub abort_at_path: Option<String>,
    /// Inject a rename failure during authorized replacement of this path so
    /// tests can verify readonly permission restoration and stage cleanup.
    pub fail_replace_rename_path: Option<String>,
    /// Relative paths forced to be treated as cloud placeholders (never opened
    /// or hydrated) during destination observation and pre-overwrite checks.
    pub treat_paths_as_cloud_placeholder: std::collections::BTreeSet<String>,
}

/// Outcome of a successful (possibly resumed) restore run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreOutcome {
    /// Schema version.
    pub schema_version: String,
    /// Generation of the restored snapshot.
    pub snapshot_generation: u64,
    /// Whether the independent final scan proved exact bytes for every
    /// planned entry. `false` whenever anything was skipped or degraded; the
    /// run then never claims completion.
    pub verified_complete: bool,
    /// Entries verified byte-for-byte by the final independent scan.
    pub verified_entries: Vec<String>,
    /// Entries skipped because identical bytes were already present.
    pub skipped_already_present: Vec<String>,
    /// Entries whose original bytes were missing; never restored.
    pub missing_originals: Vec<String>,
    /// Entries restored as degraded link placeholders (Windows unprivileged).
    pub degraded_links: Vec<String>,
    /// Destination root.
    pub destination_root: PathBuf,
    /// Checkpoint directory used by the run.
    pub checkpoint_dir: PathBuf,
}

/// Failures of [`execute_staged_restore`]. A partial failure is always an
/// `Err`: an `Ok` outcome never claims completion when anything failed.
#[derive(Debug)]
pub enum RestoreError {
    /// Planning failed for the preview error given.
    Preview(PreviewError),
    /// An entry's staged bytes failed read-back verification.
    ReadBackMismatch {
        /// Relative path of the failing entry.
        path: String,
        /// Human-readable mismatch explanation.
        detail: String,
    },
    /// The injected out-of-space fault fired for this path.
    OutOfSpace {
        /// Relative path where the simulated fault fired.
        path: String,
    },
    /// The injected power-loss fault fired; checkpoint survives, run stops.
    PowerLoss {
        /// Relative path where the simulated power loss fired.
        path: String,
    },
    /// The caller-requested abort fired for this path.
    Aborted {
        /// Relative path where the abort fired.
        path: String,
    },
    /// Planning blocked the restore (e.g. a newer edit without explicit
    /// authorization, or missing originals); nothing was written.
    Blocked {
        /// Blocking reasons collected during planning.
        reasons: Vec<String>,
    },
    /// A write, create or remove operation failed.
    Io {
        /// Path associated with the I/O failure.
        path: String,
        /// Underlying I/O error.
        source: io::Error,
    },
    /// The final independent scan could not be completed.
    ReconcileFailed {
        /// Reconciliation failure description.
        detail: String,
    },
    /// The checkpoint file exists but cannot be parsed; resume refuses.
    CorruptCheckpoint(String),
}

impl std::fmt::Display for RestoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RestoreError::Preview(e) => write!(f, "preview failed: {e}"),
            RestoreError::ReadBackMismatch { path, detail } => {
                write!(f, "read-back mismatch at `{path}`: {detail}")
            }
            RestoreError::OutOfSpace { path } => {
                write!(f, "simulated out-of-space before writing `{path}`")
            }
            RestoreError::PowerLoss { path } => {
                write!(f, "simulated power loss before writing `{path}`")
            }
            RestoreError::Aborted { path } => write!(f, "abort requested before `{path}`"),
            RestoreError::Blocked { reasons } => {
                write!(f, "restore blocked: {}", reasons.join("; "))
            }
            RestoreError::Io { path, source } => {
                write!(f, "I/O failure at `{path}`: {source}")
            }
            RestoreError::ReconcileFailed { detail } => {
                write!(f, "final reconciliation failed: {detail}")
            }
            RestoreError::CorruptCheckpoint(detail) => {
                write!(f, "checkpoint file is corrupt: {detail}")
            }
        }
    }
}

impl std::error::Error for RestoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            RestoreError::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Check injected execution faults for a scoped restore path.
fn check_fault_injection(
    path: &str,
    faults: &FaultInjection,
    checkpoint_path: &Path,
    checkpoint: &RestoreCheckpoint,
) -> Result<(), RestoreError> {
    if faults.abort_at_path.as_deref() == Some(path) {
        return Err(RestoreError::Aborted {
            path: path.to_string(),
        });
    }
    if faults.power_loss_at_path.as_deref() == Some(path) {
        persist_checkpoint(checkpoint_path, checkpoint)?;
        return Err(RestoreError::PowerLoss {
            path: path.to_string(),
        });
    }
    if faults.out_of_space_at_path.as_deref() == Some(path) {
        return Err(RestoreError::OutOfSpace {
            path: path.to_string(),
        });
    }
    Ok(())
}

/// Monotonic sequence for unique staging file names.
static STAGE_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Return a sibling temporary staging path for atomic verified file writes.
fn staged_temp_path(dest_path: &Path) -> PathBuf {
    let name = dest_path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "entry".to_string());
    let pid = std::process::id();
    let seq = STAGE_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    dest_path.with_file_name(format!(".{name}.{pid}.{seq}.diffspan_stage.tmp"))
}

/// Returns `true` when metadata describes a symlink or a Windows reparse point.
pub(crate) fn is_link_or_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_type().is_symlink() || (meta.file_attributes() & 0x400) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

/// Returns `true` when metadata describes a cloud placeholder (never opens it).
fn is_cloud_placeholder_meta(meta: &fs::Metadata) -> bool {
    #[cfg(feature = "directory")]
    {
        diff_local::is_cloud_placeholder(meta)
    }
    #[cfg(not(feature = "directory"))]
    {
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            !meta.is_dir()
                && (meta.file_attributes() & (0x0040_0000 | 0x0004_0000 | 0x0000_1000)) != 0
        }
        #[cfg(target_os = "macos")]
        {
            use std::os::macos::fs::MetadataExt;
            meta.is_file() && (meta.st_flags() & 0x4000_0000) != 0
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            let _ = meta;
            false
        }
        #[cfg(not(any(windows, unix)))]
        {
            let _ = meta;
            false
        }
    }
}

/// Create a new, uniquely named staging file (never reuses an existing path).
pub(crate) fn create_unique_stage_file(dest_path: &Path) -> io::Result<(PathBuf, fs::File)> {
    for _ in 0..128 {
        let stage_path = staged_temp_path(dest_path);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&stage_path)
        {
            Ok(file) => return Ok((stage_path, file)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "cannot allocate a unique staging file",
    ))
}

/// Publish `tmp_path` at `dest_path` without ever overwriting an existing entry.
pub(crate) fn publish_file_no_overwrite(
    tmp_path: &Path,
    dest_path: &Path,
    expected_bytes: &[u8],
) -> Result<(), String> {
    match fs::symlink_metadata(dest_path) {
        Ok(_) => {
            let _ = fs::remove_file(tmp_path);
            return Err(format!(
                "destination already exists (refusing to overwrite without authorization): {}",
                dest_path.display()
            ));
        }
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            let _ = fs::remove_file(tmp_path);
            return Err(format!(
                "cannot inspect destination {}: {e}",
                dest_path.display()
            ));
        }
        Err(_) => {}
    }

    match fs::hard_link(tmp_path, dest_path) {
        Ok(()) => {
            let _ = fs::remove_file(tmp_path);
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            let _ = fs::remove_file(tmp_path);
            return Err(format!(
                "destination already exists (refusing to overwrite without authorization): {}",
                dest_path.display()
            ));
        }
        Err(_) => {
            let _ = fs::remove_file(tmp_path);
            let mut file = match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(dest_path)
            {
                Ok(file) => file,
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    return Err(format!(
                        "destination already exists (refusing to overwrite without authorization): {}",
                        dest_path.display()
                    ));
                }
                Err(e) => {
                    return Err(format!(
                        "cannot create destination {}: {e}",
                        dest_path.display()
                    ));
                }
            };
            if let Err(e) = file.write_all(expected_bytes) {
                drop(file);
                let _ = fs::remove_file(dest_path);
                return Err(format!(
                    "cannot write destination {}: {e}",
                    dest_path.display()
                ));
            }
            if let Err(e) = file.sync_all() {
                drop(file);
                let _ = fs::remove_file(dest_path);
                return Err(format!(
                    "cannot sync destination {}: {e}",
                    dest_path.display()
                ));
            }
            drop(file);
        }
    }

    let read_back = fs::read(dest_path)
        .map_err(|e| format!("cannot read back destination {}: {e}", dest_path.display()))?;
    if read_back.as_slice() != expected_bytes
        || ContentRevision::of_bytes(&read_back) != ContentRevision::of_bytes(expected_bytes)
    {
        return Err(format!(
            "read-back verification failed for destination {}",
            dest_path.display()
        ));
    }
    Ok(())
}

/// Fail-closed check that `root` plus every existing ancestor of `rel_path`
/// is a plain directory (no symlinks or Windows reparse points).
pub(crate) fn ensure_no_symlink_or_reparse_ancestors(
    root: &Path,
    rel_path: &str,
) -> Result<(), String> {
    let segments = validate_compact_rel_path(rel_path)?;
    match fs::symlink_metadata(root) {
        Ok(meta) => {
            if is_link_or_reparse(&meta) || !meta.is_dir() {
                return Err(format!(
                    "destination root is not a plain directory: {}",
                    root.display()
                ));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!(
                "cannot inspect destination root {}: {e}",
                root.display()
            ));
        }
    }
    let mut current = root.to_path_buf();
    let last_index = segments.len().saturating_sub(1);
    for (index, segment) in segments.iter().enumerate() {
        current.push(segment);
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if is_link_or_reparse(&meta) {
                    return Err(format!(
                        "refusing to traverse symlink or reparse point ancestor: {}",
                        current.display()
                    ));
                }
                if index != last_index && !meta.is_dir() {
                    return Err(format!(
                        "ancestor is not a directory: {}",
                        current.display()
                    ));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => break,
            Err(e) => {
                return Err(format!(
                    "cannot inspect ancestor {}: {e}",
                    current.display()
                ));
            }
        }
    }
    Ok(())
}

/// Safely create `root` and `segments` as plain directories, refusing to
/// follow symlinks or Windows reparse points at any step.
fn ensure_safe_dir_chain(root: &Path, segments: &[String]) -> Result<(), String> {
    match fs::symlink_metadata(root) {
        Ok(meta) => {
            if is_link_or_reparse(&meta) || !meta.is_dir() {
                return Err(format!(
                    "destination root is not a plain directory: {}",
                    root.display()
                ));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(root)
                .map_err(|e| format!("cannot create destination root {}: {e}", root.display()))?;
            let meta = fs::symlink_metadata(root)
                .map_err(|e| format!("cannot inspect destination root {}: {e}", root.display()))?;
            if is_link_or_reparse(&meta) || !meta.is_dir() {
                return Err(format!(
                    "destination root is not a plain directory: {}",
                    root.display()
                ));
            }
        }
        Err(e) => {
            return Err(format!(
                "cannot inspect destination root {}: {e}",
                root.display()
            ));
        }
    }
    let mut current = root.to_path_buf();
    for segment in segments {
        current.push(segment);
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if is_link_or_reparse(&meta) || !meta.is_dir() {
                    return Err(format!(
                        "refusing symlink or reparse point directory ancestor: {}",
                        current.display()
                    ));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                match fs::create_dir(&current) {
                    Ok(()) => {}
                    Err(create_err) if create_err.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(create_err) => {
                        return Err(format!(
                            "cannot create directory {}: {create_err}",
                            current.display()
                        ));
                    }
                }
                let meta = fs::symlink_metadata(&current)
                    .map_err(|e| format!("cannot inspect directory {}: {e}", current.display()))?;
                if is_link_or_reparse(&meta) || !meta.is_dir() {
                    return Err(format!(
                        "refusing symlink or reparse point directory ancestor: {}",
                        current.display()
                    ));
                }
            }
            Err(e) => {
                return Err(format!(
                    "cannot inspect directory {}: {e}",
                    current.display()
                ));
            }
        }
    }
    Ok(())
}

/// Decision returned by the pre-overwrite authorization check.
enum PreOverwriteDecision {
    CreateNew,
    AlreadyIdentical,
    AuthorizedReplace,
}

/// Returns `true` when `observed` reflects an entry already committed by
/// `checkpoint` for this restore generation (so resume skips re-blocking it).
fn observed_committed_by_checkpoint(
    checkpoint: &RestoreCheckpoint,
    snapshot: &TreeSnapshot,
    observed: &TargetEntry,
) -> bool {
    let Some(record) = checkpoint
        .records
        .iter()
        .rev()
        .find(|r| r.path == observed.path)
    else {
        return false;
    };
    let Some(entry) = snapshot.entry(&observed.path) else {
        return false;
    };
    if record.revision != entry.revision || record.size_bytes != entry.size_bytes {
        return false;
    }
    entry_matches_observed(entry, observed)
        || (record.degraded
            && entry.kind == SnapshotEntryKind::Symlink
            && !observed.is_dir
            && !observed.is_link)
}

/// Execute a staged, checkpointed restore.
///
/// `snapshot` and `scope`/`authorization` are re-planned through
/// [`preview_restore`]; every planned entry is written under
/// `destination_root`, read back byte-for-byte, and committed to the durable
/// checkpoint in `checkpoint_dir` (created if missing). `faults` injects
/// deterministic corruption, out-of-space, power-loss and abort points.
///
/// On any failure the checkpoint survives so a later call with the same
/// arguments **resumes** from it: entries whose checkpoint record still
/// matches the destination are skipped, everything else is re-executed.
///
/// The run only returns [`RestoreOutcome`] after an independent final scan of
/// the destination verifies exact bytes for every planned entry; any missing
/// or mismatched entry is a [`RestoreError::ReconcileFailed`], never a
/// completed outcome.
///
/// # Errors
///
/// Verifies that the destination has not drifted from the planned entry, or
/// that the current destination revision has explicit per-path authorization.
#[allow(dead_code)]
fn verify_pre_overwrite_authorization(
    dest_path: &Path,
    planned: &PlannedEntry,
    authorization: &RestoreAuthorization,
) -> Result<PreOverwriteDecision, RestoreError> {
    verify_pre_overwrite_authorization_with_faults(
        dest_path,
        planned,
        authorization,
        &FaultInjection::default(),
    )
}

fn verify_pre_overwrite_authorization_with_faults(
    dest_path: &Path,
    planned: &PlannedEntry,
    authorization: &RestoreAuthorization,
    faults: &FaultInjection,
) -> Result<PreOverwriteDecision, RestoreError> {
    match fs::symlink_metadata(dest_path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(PreOverwriteDecision::CreateNew),
        Err(e) => Err(RestoreError::Io {
            path: planned.path.clone(),
            source: e,
        }),
        Ok(meta) => {
            if is_link_or_reparse(&meta) {
                if planned.kind == SnapshotEntryKind::Symlink
                    && meta.file_type().is_symlink()
                    && fs::read_link(dest_path)
                        .ok()
                        .map(|t| t.to_string_lossy().to_string())
                        == planned.link_target
                {
                    return Ok(PreOverwriteDecision::AlreadyIdentical);
                }
                return Err(RestoreError::Blocked {
                    reasons: vec![format!(
                        "overwrite requires explicit per-path target revision authorization: {} (destination is a symlink or reparse point)",
                        planned.path
                    )],
                });
            }
            if meta.is_file() {
                if is_cloud_placeholder_meta(&meta)
                    || faults
                        .treat_paths_as_cloud_placeholder
                        .contains(&planned.path)
                {
                    return Err(RestoreError::Blocked {
                        reasons: vec![format!(
                            "refusing to inspect or overwrite cloud placeholder: {}",
                            planned.path
                        )],
                    });
                }
                let file = fs::File::open(dest_path).map_err(|e| RestoreError::Io {
                    path: planned.path.clone(),
                    source: e,
                })?;
                let current_rev =
                    ContentRevision::of_reader(file).map_err(|e| RestoreError::Io {
                        path: planned.path.clone(),
                        source: e,
                    })?;
                if planned.kind == SnapshotEntryKind::File
                    && planned.revision.as_ref() == Some(&current_rev)
                {
                    Ok(PreOverwriteDecision::AlreadyIdentical)
                } else if authorization.is_overwrite_authorized(&planned.path, Some(&current_rev)) {
                    Ok(PreOverwriteDecision::AuthorizedReplace)
                } else {
                    Err(RestoreError::Blocked {
                        reasons: vec![format!(
                            "overwrite requires explicit per-path target revision authorization: {} (destination drifted before commit)",
                            planned.path
                        )],
                    })
                }
            } else if meta.is_dir() && planned.kind == SnapshotEntryKind::Directory {
                Ok(PreOverwriteDecision::AlreadyIdentical)
            } else {
                Err(RestoreError::Blocked {
                    reasons: vec![format!(
                        "overwrite requires explicit per-path target revision authorization: {} (destination object type changed before commit)",
                        planned.path
                    )],
                })
            }
        }
    }
}

/// Returns the first [`RestoreError`] encountered; partial failure is never
/// reported as success.
pub fn execute_staged_restore(
    snapshot: &TreeSnapshot,
    destination_root: &Path,
    checkpoint_dir: &Path,
    scope: &RestoreScope,
    authorization: &RestoreAuthorization,
    faults: &FaultInjection,
) -> Result<RestoreOutcome, RestoreError> {
    if let Err(reason) = scope.validate() {
        return Err(RestoreError::Blocked {
            reasons: vec![reason],
        });
    }

    let checkpoint_path = checkpoint_dir.join(CHECKPOINT_FILE_NAME);
    let mut checkpoint = load_checkpoint(&checkpoint_path, snapshot.generation)?;

    let mut observed_state = destination_state_with_faults(destination_root, faults);
    observed_state
        .entries
        .retain(|obs| !observed_committed_by_checkpoint(&checkpoint, snapshot, obs));

    let report = preview_restore(snapshot, &observed_state, scope, authorization)
        .map_err(RestoreError::Preview)?;
    if report.blocked {
        return Err(RestoreError::Blocked {
            reasons: report.blocking_reasons.clone(),
        });
    }

    match fs::symlink_metadata(destination_root) {
        Ok(meta) => {
            if is_link_or_reparse(&meta) || !meta.is_dir() {
                return Err(RestoreError::Blocked {
                    reasons: vec![format!(
                        "destination root is not a plain directory: {}",
                        destination_root.display()
                    )],
                });
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(RestoreError::Io {
                path: destination_root.display().to_string(),
                source: e,
            });
        }
    }
    for planned in &report.planned_entries {
        match planned.kind {
            SnapshotEntryKind::File | SnapshotEntryKind::Directory => {
                if let Err(reason) =
                    ensure_no_symlink_or_reparse_ancestors(destination_root, &planned.path)
                {
                    return Err(RestoreError::Blocked {
                        reasons: vec![reason],
                    });
                }
            }
            SnapshotEntryKind::Symlink => {
                let segments = validate_compact_rel_path(&planned.path).map_err(|reason| {
                    RestoreError::Blocked {
                        reasons: vec![reason],
                    }
                })?;
                if segments.len() > 1 {
                    let parent_rel = segments[..segments.len() - 1].join("/");
                    if let Err(reason) =
                        ensure_no_symlink_or_reparse_ancestors(destination_root, &parent_rel)
                    {
                        return Err(RestoreError::Blocked {
                            reasons: vec![reason],
                        });
                    }
                }
            }
        }
    }

    fs::create_dir_all(checkpoint_dir).map_err(|e| RestoreError::Io {
        path: checkpoint_dir.display().to_string(),
        source: e,
    })?;

    for path in &report.already_present {
        check_fault_injection(path, faults, &checkpoint_path, &checkpoint)?;
    }

    for planned in &report.planned_entries {
        let dest_path = destination_root.join(&planned.path);

        check_fault_injection(&planned.path, faults, &checkpoint_path, &checkpoint)?;

        if resume_matches(&checkpoint, planned, &dest_path)? {
            continue;
        }

        match planned.kind {
            SnapshotEntryKind::Directory => {
                let segments = validate_compact_rel_path(&planned.path).map_err(|reason| {
                    RestoreError::Blocked {
                        reasons: vec![reason],
                    }
                })?;
                ensure_safe_dir_chain(destination_root, &segments).map_err(|reason| {
                    RestoreError::Blocked {
                        reasons: vec![reason],
                    }
                })?;
                commit_record(&mut checkpoint, &checkpoint_path, planned, false)?;
            }
            SnapshotEntryKind::File => {
                let content = snapshot
                    .entry(&planned.path)
                    .and_then(|e| e.content.clone())
                    .ok_or_else(|| RestoreError::ReadBackMismatch {
                        path: planned.path.clone(),
                        detail: "planned file has no staged bytes".to_string(),
                    })?;
                let content =
                    if faults.corrupt_staged_path.as_deref() == Some(planned.path.as_str()) {
                        let mut corrupted = content.clone();
                        if corrupted.is_empty() {
                            corrupted.push(b'\x00');
                        } else {
                            corrupted[0] ^= 0xFF;
                        }
                        corrupted
                    } else {
                        content
                    };
                let segments = validate_compact_rel_path(&planned.path).map_err(|reason| {
                    RestoreError::Blocked {
                        reasons: vec![reason],
                    }
                })?;
                ensure_safe_dir_chain(destination_root, &segments[..segments.len() - 1]).map_err(
                    |reason| RestoreError::Blocked {
                        reasons: vec![reason],
                    },
                )?;
                let (stage_path, mut stage_file) =
                    create_unique_stage_file(&dest_path).map_err(|e| RestoreError::Io {
                        path: planned.path.clone(),
                        source: e,
                    })?;
                if let Err(e) = stage_file.write_all(&content) {
                    drop(stage_file);
                    let _ = fs::remove_file(&stage_path);
                    return Err(RestoreError::Io {
                        path: planned.path.clone(),
                        source: e,
                    });
                }
                if let Err(e) = stage_file.sync_all() {
                    drop(stage_file);
                    let _ = fs::remove_file(&stage_path);
                    return Err(RestoreError::Io {
                        path: planned.path.clone(),
                        source: e,
                    });
                }
                drop(stage_file);
                let read_back = fs::read(&stage_path).map_err(|e| {
                    let _ = fs::remove_file(&stage_path);
                    RestoreError::Io {
                        path: planned.path.clone(),
                        source: e,
                    }
                })?;
                if read_back != content {
                    let _ = fs::remove_file(&stage_path);
                    return Err(RestoreError::ReadBackMismatch {
                        path: planned.path.clone(),
                        detail: format!(
                            "wrote {} bytes, read back {} bytes",
                            content.len(),
                            read_back.len()
                        ),
                    });
                }
                if planned.revision.is_some()
                    && planned.revision.as_ref() != Some(&ContentRevision::of_bytes(&read_back))
                {
                    let _ = fs::remove_file(&stage_path);
                    return Err(RestoreError::ReadBackMismatch {
                        path: planned.path.clone(),
                        detail: "read-back revision differs from planned revision".to_string(),
                    });
                }
                let decision = match verify_pre_overwrite_authorization_with_faults(
                    &dest_path,
                    planned,
                    authorization,
                    faults,
                ) {
                    Ok(decision) => decision,
                    Err(error) => {
                        let _ = fs::remove_file(&stage_path);
                        return Err(error);
                    }
                };
                match decision {
                    PreOverwriteDecision::CreateNew => {
                        if let Err(reason) =
                            publish_file_no_overwrite(&stage_path, &dest_path, &content)
                        {
                            return Err(RestoreError::Blocked {
                                reasons: vec![reason],
                            });
                        }
                    }
                    PreOverwriteDecision::AlreadyIdentical => {
                        let _ = fs::remove_file(&stage_path);
                    }
                    PreOverwriteDecision::AuthorizedReplace => {
                        let meta = fs::symlink_metadata(&dest_path).map_err(|e| {
                            let _ = fs::remove_file(&stage_path);
                            RestoreError::Io {
                                path: planned.path.clone(),
                                source: e,
                            }
                        })?;
                        if is_link_or_reparse(&meta) {
                            let _ = fs::remove_file(&stage_path);
                            return Err(RestoreError::Blocked {
                                reasons: vec![format!(
                                    "overwrite requires explicit per-path target revision authorization: {} (destination became a symlink or reparse point)",
                                    planned.path
                                )],
                            });
                        }
                        let original_permissions = meta.permissions();
                        let was_readonly = original_permissions.readonly();
                        if was_readonly {
                            if let Err(e) = clear_readonly_for_authorized_replace(&dest_path, &meta)
                            {
                                let _ = fs::remove_file(&stage_path);
                                return Err(RestoreError::Io {
                                    path: planned.path.clone(),
                                    source: e,
                                });
                            }
                        }
                        let rename_result = if faults.fail_replace_rename_path.as_deref()
                            == Some(planned.path.as_str())
                        {
                            Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                "injected replace rename failure",
                            ))
                        } else {
                            fs::rename(&stage_path, &dest_path)
                        };
                        if let Err(e) = rename_result {
                            let _ = fs::remove_file(&stage_path);
                            if was_readonly && fs::symlink_metadata(&dest_path).is_ok() {
                                let _ = fs::set_permissions(&dest_path, original_permissions);
                            }
                            return Err(RestoreError::Io {
                                path: planned.path.clone(),
                                source: e,
                            });
                        }
                        let read_back = fs::read(&dest_path).map_err(|e| RestoreError::Io {
                            path: planned.path.clone(),
                            source: e,
                        })?;
                        if read_back != content
                            || ContentRevision::of_bytes(&read_back)
                                != ContentRevision::of_bytes(&content)
                        {
                            return Err(RestoreError::ReadBackMismatch {
                                path: planned.path.clone(),
                                detail: "read-back after replace differs from staged bytes"
                                    .to_string(),
                            });
                        }
                    }
                }
                if planned.mode == EntryMode::ReadOnly {
                    let mut permissions = fs::metadata(&dest_path)
                        .map_err(|e| RestoreError::Io {
                            path: planned.path.clone(),
                            source: e,
                        })?
                        .permissions();
                    permissions.set_readonly(true);
                    fs::set_permissions(&dest_path, permissions).map_err(|e| RestoreError::Io {
                        path: planned.path.clone(),
                        source: e,
                    })?;
                }
                commit_record(&mut checkpoint, &checkpoint_path, planned, false)?;
            }
            SnapshotEntryKind::Symlink => {
                let target = planned
                    .link_target
                    .clone()
                    .unwrap_or_else(|| planned.path.clone());
                let segments = validate_compact_rel_path(&planned.path).map_err(|reason| {
                    RestoreError::Blocked {
                        reasons: vec![reason],
                    }
                })?;
                ensure_safe_dir_chain(destination_root, &segments[..segments.len() - 1]).map_err(
                    |reason| RestoreError::Blocked {
                        reasons: vec![reason],
                    },
                )?;
                let decision = verify_pre_overwrite_authorization_with_faults(
                    &dest_path,
                    planned,
                    authorization,
                    faults,
                )?;
                let degraded = match decision {
                    PreOverwriteDecision::AlreadyIdentical => false,
                    PreOverwriteDecision::CreateNew => {
                        create_link(&dest_path, &target).map_err(|e| RestoreError::Io {
                            path: planned.path.clone(),
                            source: e,
                        })?
                    }
                    PreOverwriteDecision::AuthorizedReplace => {
                        let meta =
                            fs::symlink_metadata(&dest_path).map_err(|e| RestoreError::Io {
                                path: planned.path.clone(),
                                source: e,
                            })?;
                        if is_link_or_reparse(&meta) || !meta.is_file() {
                            return Err(RestoreError::Blocked {
                                reasons: vec![format!(
                                    "overwrite requires explicit per-path target revision authorization: {} (destination object type changed before commit)",
                                    planned.path
                                )],
                            });
                        }
                        let original_permissions = meta.permissions();
                        let was_readonly = original_permissions.readonly();
                        if was_readonly {
                            clear_readonly_for_authorized_replace(&dest_path, &meta).map_err(
                                |e| RestoreError::Io {
                                    path: planned.path.clone(),
                                    source: e,
                                },
                            )?;
                        }
                        if let Err(e) = fs::remove_file(&dest_path) {
                            if was_readonly && fs::symlink_metadata(&dest_path).is_ok() {
                                let _ = fs::set_permissions(&dest_path, original_permissions);
                            }
                            return Err(RestoreError::Io {
                                path: planned.path.clone(),
                                source: e,
                            });
                        }
                        create_link(&dest_path, &target).map_err(|e| RestoreError::Io {
                            path: planned.path.clone(),
                            source: e,
                        })?
                    }
                };
                commit_record(&mut checkpoint, &checkpoint_path, planned, degraded)?;
            }
        }
    }

    persist_checkpoint(&checkpoint_path, &checkpoint)?;
    let outcome = reconcile_destination(destination_root, &report, checkpoint_dir, snapshot)
        .map_err(|detail| RestoreError::ReconcileFailed { detail })?;
    Ok(outcome)
}

/// Scan the real destination with plain filesystem reads, independent of the
/// checkpoint and of the preview plan, and verify every planned entry.
fn reconcile_destination(
    destination_root: &Path,
    report: &RestorePreviewReport,
    checkpoint_dir: &Path,
    snapshot: &TreeSnapshot,
) -> Result<RestoreOutcome, String> {
    let checkpoint_path = checkpoint_dir.join(CHECKPOINT_FILE_NAME);
    let degraded = degraded_link_paths(&checkpoint_path);

    let mut verified_entries = Vec::new();
    let skipped_already_present = report.already_present.clone();
    let missing_originals = report.missing_originals.clone();
    let mut degraded_links: Vec<String> = Vec::new();

    for planned in &report.planned_entries {
        let dest_path = destination_root.join(&planned.path);
        if degraded.contains(&planned.path) {
            degraded_links.push(planned.path.clone());
        }
        let ok = match planned.kind {
            SnapshotEntryKind::Directory => dest_path.is_dir(),
            SnapshotEntryKind::File => {
                let expected = snapshot
                    .entry(&planned.path)
                    .and_then(|e| e.content.as_deref());
                match (expected, fs::read(&dest_path).ok()) {
                    (Some(expected), Some(actual)) => actual == expected,
                    _ => false,
                }
            }
            SnapshotEntryKind::Symlink => {
                if degraded.contains(&planned.path) {
                    fs::read(&dest_path)
                        .map(|b| b == planned.link_target.as_deref().unwrap_or("").as_bytes())
                        .unwrap_or(false)
                } else {
                    fs::read_link(&dest_path)
                        .map(|t| Some(t.to_string_lossy().to_string()) == planned.link_target)
                        .unwrap_or(false)
                }
            }
        };
        if ok {
            verified_entries.push(planned.path.clone());
        } else if !skipped_already_present.contains(&planned.path) {
            return Err(format!(
                "final scan: entry `{}` is missing or does not match the planned bytes",
                planned.path
            ));
        }
    }

    let verified_complete = missing_originals.is_empty()
        && degraded_links.is_empty()
        && verified_entries.len() == report.planned_entries.len();

    Ok(RestoreOutcome {
        schema_version: RESTORE_SCHEMA_VERSION.to_string(),
        snapshot_generation: snapshot.generation,
        verified_complete,
        verified_entries,
        skipped_already_present,
        missing_originals,
        degraded_links,
        destination_root: destination_root.to_path_buf(),
        checkpoint_dir: checkpoint_dir.to_path_buf(),
    })
}

/// Paths recorded as degraded link placeholders in the checkpoint file.
fn degraded_link_paths(checkpoint_path: &Path) -> Vec<String> {
    match fs::read_to_string(checkpoint_path) {
        Ok(text) => match serde_json::from_str::<RestoreCheckpoint>(&text) {
            Ok(cp) => cp
                .records
                .iter()
                .filter(|r| r.degraded)
                .map(|r| r.path.clone())
                .collect(),
            Err(_) => Vec::new(),
        },
        Err(_) => Vec::new(),
    }
}

/// Create a symlink, degrading to a metadata placeholder when the platform
/// refuses it (Windows without privilege) instead of panicking.
fn create_link(dest_path: &Path, target: &str) -> io::Result<bool> {
    #[cfg(windows)]
    let symlink_result = std::os::windows::fs::symlink_file(target, dest_path);
    #[cfg(not(windows))]
    let symlink_result = std::os::unix::fs::symlink(target, dest_path);
    match symlink_result {
        Ok(()) => Ok(false),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Err(e),
        Err(_) => {
            let (stage_path, mut stage_file) = create_unique_stage_file(dest_path)?;
            if let Err(e) = stage_file.write_all(target.as_bytes()) {
                drop(stage_file);
                let _ = fs::remove_file(&stage_path);
                return Err(e);
            }
            if let Err(e) = stage_file.sync_all() {
                drop(stage_file);
                let _ = fs::remove_file(&stage_path);
                return Err(e);
            }
            drop(stage_file);
            publish_file_no_overwrite(&stage_path, dest_path, target.as_bytes()).map_err(
                |msg| {
                    if msg.contains("already exists") {
                        io::Error::new(io::ErrorKind::AlreadyExists, msg)
                    } else {
                        io::Error::other(msg)
                    }
                },
            )?;
            Ok(true)
        }
    }
}

/// Load the durable checkpoint, refusing to resume on a corrupt or foreign
/// one. A missing checkpoint file means a fresh run.
fn load_checkpoint(
    checkpoint_path: &Path,
    generation: u64,
) -> Result<RestoreCheckpoint, RestoreError> {
    if !checkpoint_path.exists() {
        return Ok(RestoreCheckpoint {
            schema_version: RESTORE_SCHEMA_VERSION.to_string(),
            snapshot_generation: generation,
            records: Vec::new(),
        });
    }
    let text = fs::read_to_string(checkpoint_path)
        .map_err(|e| RestoreError::CorruptCheckpoint(format!("cannot read: {e}")))?;
    let checkpoint: RestoreCheckpoint = serde_json::from_str(&text)
        .map_err(|e| RestoreError::CorruptCheckpoint(format!("cannot parse: {e}")))?;
    if checkpoint.schema_version != RESTORE_SCHEMA_VERSION
        || checkpoint.snapshot_generation != generation
    {
        return Err(RestoreError::CorruptCheckpoint(
            "checkpoint belongs to another schema or generation".to_string(),
        ));
    }
    Ok(checkpoint)
}

/// Append one commit record and persist the checkpoint atomically.
fn commit_record(
    checkpoint: &mut RestoreCheckpoint,
    checkpoint_path: &Path,
    planned: &PlannedEntry,
    degraded: bool,
) -> Result<(), RestoreError> {
    let now = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    checkpoint.records.push(CheckpointRecord {
        schema_version: RESTORE_SCHEMA_VERSION.to_string(),
        snapshot_generation: checkpoint.snapshot_generation,
        path: planned.path.clone(),
        revision: planned.revision.clone(),
        size_bytes: planned.size_bytes,
        degraded,
        committed_unix_seconds: now,
    });
    persist_checkpoint(checkpoint_path, checkpoint)
}

/// Atomically persist the checkpoint (write tmp, then rename over the target).
fn persist_checkpoint(
    checkpoint_path: &Path,
    checkpoint: &RestoreCheckpoint,
) -> Result<(), RestoreError> {
    let text = serde_json::to_string_pretty(checkpoint)
        .map_err(|e| RestoreError::CorruptCheckpoint(format!("cannot encode: {e}")))?;
    let (tmp_path, mut tmp_file) =
        create_unique_stage_file(checkpoint_path).map_err(|e| RestoreError::Io {
            path: checkpoint_path.display().to_string(),
            source: e,
        })?;
    if let Err(e) = tmp_file.write_all(text.as_bytes()) {
        drop(tmp_file);
        let _ = fs::remove_file(&tmp_path);
        return Err(RestoreError::Io {
            path: tmp_path.display().to_string(),
            source: e,
        });
    }
    if let Err(e) = tmp_file.sync_all() {
        drop(tmp_file);
        let _ = fs::remove_file(&tmp_path);
        return Err(RestoreError::Io {
            path: tmp_path.display().to_string(),
            source: e,
        });
    }
    drop(tmp_file);
    if let Err(e) = fs::rename(&tmp_path, checkpoint_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(RestoreError::Io {
            path: checkpoint_path.display().to_string(),
            source: e,
        });
    }
    Ok(())
}

/// Whether a committed checkpoint record still proves the destination holds
/// the planned bytes, allowing the entry to be skipped on resume.
fn resume_matches(
    checkpoint: &RestoreCheckpoint,
    planned: &PlannedEntry,
    dest_path: &Path,
) -> Result<bool, RestoreError> {
    let Some(record) = checkpoint
        .records
        .iter()
        .rev()
        .find(|r| r.path == planned.path)
    else {
        return Ok(false);
    };
    if record.revision != planned.revision || record.size_bytes != planned.size_bytes {
        return Ok(false);
    }
    Ok(match planned.kind {
        SnapshotEntryKind::Directory => dest_path.is_dir(),
        SnapshotEntryKind::File => fs::read(dest_path)
            .map(|b| {
                b.len() as u64 == planned.size_bytes
                    && Some(&ContentRevision::of_bytes(&b)) == planned.revision.as_ref()
            })
            .unwrap_or(false),
        SnapshotEntryKind::Symlink => {
            if record.degraded {
                fs::read(dest_path)
                    .map(|b| b == planned.link_target.as_deref().unwrap_or("").as_bytes())
                    .unwrap_or(false)
            } else {
                fs::read_link(dest_path)
                    .map(|t| Some(t.to_string_lossy().to_string()) == planned.link_target)
                    .unwrap_or(false)
            }
        }
    })
}

/// Observe the real destination with plain filesystem reads (never follows
/// links). Missing directories yield an empty entry list.
pub fn destination_state(root: &Path) -> TargetState {
    destination_state_with_faults(root, &FaultInjection::default())
}

fn destination_state_with_faults(root: &Path, faults: &FaultInjection) -> TargetState {
    let mut entries = Vec::new();
    let Ok(meta) = fs::symlink_metadata(root) else {
        return TargetState {
            root: root.to_path_buf(),
            entries,
        };
    };
    if is_link_or_reparse(&meta) || !meta.is_dir() {
        return TargetState {
            root: root.to_path_buf(),
            entries,
        };
    }
    let mut stack = vec![PathBuf::new()];
    while let Some(rel) = stack.pop() {
        let dir = root.join(&rel);
        let Ok(read) = fs::read_dir(&dir) else {
            continue;
        };
        for child in read.flatten() {
            let path = child.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            let rel_child = join_rel(&rel, child.file_name().to_string_lossy().as_ref());
            let modified = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64);
            if is_link_or_reparse(&meta) {
                let target = fs::read_link(&path)
                    .map(|t| t.to_string_lossy().to_string())
                    .ok();
                entries.push(TargetEntry {
                    path: rel_child,
                    is_dir: false,
                    is_link: true,
                    size_bytes: 0,
                    revision: None,
                    modified_unix_seconds: modified,
                    link_target: target,
                    is_cloud_placeholder: false,
                });
            } else if meta.is_dir() {
                entries.push(TargetEntry {
                    path: rel_child.clone(),
                    is_dir: true,
                    is_link: false,
                    size_bytes: 0,
                    revision: None,
                    modified_unix_seconds: modified,
                    link_target: None,
                    is_cloud_placeholder: false,
                });
                stack.push(PathBuf::from(&rel_child));
            } else if meta.is_file() {
                let size_bytes = meta.len();
                let is_cloud_placeholder = is_cloud_placeholder_meta(&meta)
                    || faults.treat_paths_as_cloud_placeholder.contains(&rel_child);
                let revision = if is_cloud_placeholder {
                    None
                } else {
                    fs::File::open(&path)
                        .ok()
                        .and_then(|f| ContentRevision::of_reader(f).ok())
                };
                entries.push(TargetEntry {
                    path: rel_child,
                    is_dir: false,
                    is_link: false,
                    size_bytes,
                    revision,
                    modified_unix_seconds: modified,
                    link_target: None,
                    is_cloud_placeholder,
                });
            }
        }
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    TargetState {
        root: root.to_path_buf(),
        entries,
    }
}

fn join_rel(parent: &Path, name: &str) -> String {
    if parent.as_os_str().is_empty() {
        name.to_string()
    } else {
        format!("{}/{}", parent.to_string_lossy(), name)
    }
}

fn clear_readonly_for_authorized_replace(
    path: &std::path::Path,
    meta: &std::fs::Metadata,
) -> std::io::Result<()> {
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt as _;
    let mut permissions = meta.permissions();
    #[cfg(unix)]
    {
        permissions.set_mode(permissions.mode() | 0o200);
    }
    #[cfg(not(unix))]
    {
        #[allow(clippy::permissions_set_readonly_false)]
        permissions.set_readonly(false);
    }
    fs::set_permissions(path, permissions)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn file_entry(path: &str, bytes: &[u8]) -> SnapshotEntry {
        SnapshotEntry::new(
            path,
            SnapshotEntryKind::File,
            Some(bytes.to_vec()),
            Some(ContentRevision::of_bytes(bytes)),
        )
    }

    #[test]
    fn missing_original_blocks_and_excludes_from_plan() {
        let mut missing = file_entry("gone.txt", b"x");
        missing.content = None;
        let snap = TreeSnapshot::new(1, "g1", 10, true, vec![missing, file_entry("ok.txt", b"y")]);
        let target = TargetState {
            root: PathBuf::from("."),
            entries: Vec::new(),
        };
        let report = preview_restore(
            &snap,
            &target,
            &RestoreScope::FullTree,
            &RestoreAuthorization::default(),
        )
        .expect("preview");
        assert!(report.blocked);
        assert_eq!(report.missing_originals, vec!["gone.txt".to_string()]);
        assert!(report.planned_entries.iter().all(|p| p.path != "gone.txt"));
    }

    #[test]
    fn empty_and_subtree_scopes() {
        let snap = TreeSnapshot::new(
            1,
            "g1",
            10,
            true,
            vec![
                SnapshotEntry::new("docs", SnapshotEntryKind::Directory, None, None),
                file_entry("docs/a.txt", b"a"),
                file_entry("other/b.txt", b"b"),
            ],
        );
        let target = TargetState {
            root: PathBuf::from("."),
            entries: Vec::new(),
        };
        let report = preview_restore(
            &snap,
            &target,
            &RestoreScope::Subtree {
                prefix: "docs".to_string(),
            },
            &RestoreAuthorization::default(),
        )
        .expect("subtree preview");
        assert_eq!(report.planned_entries.len(), 2);
        assert_eq!(report.planned_entries[0].path, "docs");
        assert_eq!(report.planned_entries[1].path, "docs/a.txt");

        let missing = preview_restore(
            &snap,
            &target,
            &RestoreScope::Subtree {
                prefix: "nope".to_string(),
            },
            &RestoreAuthorization::default(),
        )
        .expect("missing subtree preview");
        assert!(missing.blocked);
        assert!(missing.planned_entries.is_empty());
        assert!(missing
            .blocking_reasons
            .iter()
            .any(|reason| reason.contains("nope")));

        let empty = TreeSnapshot::new(1, "empty", 10, true, Vec::new());
        assert!(matches!(
            preview_restore(
                &empty,
                &target,
                &RestoreScope::FullTree,
                &RestoreAuthorization::default()
            ),
            Err(PreviewError::EmptyScope)
        ));
    }

    #[test]
    fn newer_edit_blocks_without_authorization_only() {
        let mut entry = file_entry("f.txt", b"old");
        entry.modified_unix_seconds = Some(100);
        let snap = TreeSnapshot::new(1, "g1", 100, true, vec![entry]);
        let target = TargetState {
            root: PathBuf::from("."),
            entries: vec![TargetEntry {
                path: "f.txt".to_string(),
                is_dir: false,
                is_link: false,
                size_bytes: 9,
                revision: Some(ContentRevision::of_bytes(b"newer edits")),
                modified_unix_seconds: Some(200),
                link_target: None,
                is_cloud_placeholder: false,
            }],
        };
        let blocked = preview_restore(
            &snap,
            &target,
            &RestoreScope::FullTree,
            &RestoreAuthorization::default(),
        )
        .expect("preview");
        assert!(blocked.blocked);
        assert_eq!(blocked.overwrite_blocks.len(), 1);

        let broad = preview_restore(
            &snap,
            &target,
            &RestoreScope::FullTree,
            &RestoreAuthorization {
                overwrite_newer_edits: true,
                authorized_overwrites: BTreeMap::new(),
            },
        )
        .expect("preview");
        assert!(broad.blocked);
        assert_eq!(broad.overwrite_blocks.len(), 1);
        assert!(broad.blocking_reasons.iter().any(|reason| {
            reason.contains(
                "overwrite requires explicit per-path target revision authorization: f.txt",
            )
        }));

        let authorized = preview_restore(
            &snap,
            &target,
            &RestoreScope::FullTree,
            &RestoreAuthorization {
                overwrite_newer_edits: false,
                authorized_overwrites: BTreeMap::from([(
                    "f.txt".to_string(),
                    ContentRevision::of_bytes(b"newer edits"),
                )]),
            },
        )
        .expect("preview");
        assert!(!authorized.blocked);
        assert!(authorized.overwrite_blocks.is_empty());
        assert!(!authorized.planned_entries.is_empty());
    }

    #[test]
    fn scope_validation_and_sibling_isolation() {
        for invalid in [
            RestoreScope::Subtree {
                prefix: String::new(),
            },
            RestoreScope::Subtree {
                prefix: "   ".to_string(),
            },
            RestoreScope::Subtree {
                prefix: "../evil".to_string(),
            },
            RestoreScope::SelectedPaths { paths: Vec::new() },
        ] {
            assert!(invalid.validate().is_err());
        }

        let subtree = RestoreScope::Subtree {
            prefix: "sub".to_string(),
        };
        assert!(subtree.matches("sub/a.txt"));
        assert!(!subtree.matches("sub2/sibling.txt"));
        assert!(subtree.includes("sub/a.txt"));
        assert!(!subtree.includes("sub2/sibling.txt"));

        let snap = TreeSnapshot::new(
            1,
            "g1",
            10,
            true,
            vec![
                file_entry("sub/a.txt", b"a"),
                file_entry("sub2/sibling.txt", b"b"),
            ],
        );
        let target = TargetState {
            root: PathBuf::from("."),
            entries: Vec::new(),
        };
        let report = preview_restore(
            &snap,
            &target,
            &RestoreScope::SelectedPaths {
                paths: vec!["sub/a.txt".to_string(), "sub/missing.txt".to_string()],
            },
            &RestoreAuthorization::default(),
        )
        .expect("mixed selected paths preview");
        assert!(report.blocked);
        assert!(report.planned_entries.is_empty());
    }

    #[test]
    fn serde_deny_unknown_fields_on_scope_and_authorization() {
        assert!(serde_json::from_str::<RestoreScope>(
            r#"{"subtree":{"prefix":"docs","unexpected":true}}"#
        )
        .is_err());
        assert!(serde_json::from_str::<RestoreAuthorization>(
            r#"{"overwrite_newer_edits":true,"unexpected":true}"#
        )
        .is_err());

        let parsed: RestoreAuthorization =
            serde_json::from_str(r#"{"overwrite_newer_edits": true}"#)
                .expect("minimal authorization");
        assert!(parsed.overwrite_newer_edits);
        assert!(parsed.authorized_overwrites.is_empty());
    }

    #[test]
    fn r8_and_r9_tampering_blocked_in_preview() {
        let target = TargetState {
            root: PathBuf::from("."),
            entries: Vec::new(),
        };

        let mut digest_snap = TreeSnapshot::new(1, "g1", 10, true, vec![file_entry("a.txt", b"a")]);
        // Adding an entry after construction leaves the stored manifest digest stale.
        digest_snap.entries.push(file_entry("b.txt", b"b"));
        let digest_report = preview_restore(
            &digest_snap,
            &target,
            &RestoreScope::FullTree,
            &RestoreAuthorization::default(),
        )
        .expect("digest preview");
        assert!(digest_report.blocked);
        assert!(digest_report.planned_entries.is_empty());
        assert!(digest_report
            .blocking_reasons
            .iter()
            .any(|reason| reason.contains("snapshot manifest digest mismatch")));

        for (label, tampered) in [
            ("length-changed", &b"abcd"[..]),
            ("equal-length", &b"abx"[..]),
        ] {
            let mut entry = file_entry("tampered.txt", b"abc");
            entry.content = Some(tampered.to_vec());
            let snap = TreeSnapshot::new(1, "g1", 10, true, vec![entry]);
            let report = preview_restore(
                &snap,
                &target,
                &RestoreScope::FullTree,
                &RestoreAuthorization::default(),
            )
            .expect("payload preview");
            assert!(report.blocked, "{label}");
            assert!(
                report
                    .blocking_reasons
                    .iter()
                    .any(|reason| reason.contains("manifest content mismatch: tampered.txt")),
                "{label}"
            );
        }
    }

    #[test]
    fn r12_r13_r14_r15_content_diff_blocks_and_identical_skips() {
        let mut entry = file_entry("f.txt", b"snapshot");
        entry.modified_unix_seconds = Some(100);
        let snap = TreeSnapshot::new(1, "g1", 100, true, vec![entry]);

        let make_differing_target = |modified_unix_seconds: Option<i64>| TargetState {
            root: PathBuf::from("."),
            entries: vec![TargetEntry {
                path: "f.txt".to_string(),
                is_dir: false,
                is_link: false,
                size_bytes: 4,
                revision: Some(ContentRevision::of_bytes(b"dest")),
                modified_unix_seconds,
                link_target: None,
                is_cloud_placeholder: false,
            }],
        };
        let broad_auth = RestoreAuthorization {
            overwrite_newer_edits: true,
            authorized_overwrites: BTreeMap::new(),
        };
        let cases = [
            ("newer", Some(200_i64)),
            ("same-second", Some(100_i64)),
            ("older", Some(50_i64)),
            ("missing-mtime", None),
        ];
        for (label, modified_unix_seconds) in cases {
            let target = make_differing_target(modified_unix_seconds);

            let default_report = preview_restore(
                &snap,
                &target,
                &RestoreScope::FullTree,
                &RestoreAuthorization::default(),
            )
            .expect("default preview");
            assert!(default_report.blocked, "{label}");
            assert_eq!(default_report.overwrite_blocks.len(), 1, "{label}");

            let broad_report =
                preview_restore(&snap, &target, &RestoreScope::FullTree, &broad_auth)
                    .expect("broad preview");
            assert!(broad_report.blocked, "{label}");
            assert_eq!(broad_report.overwrite_blocks.len(), 1, "{label}");
            assert!(
                broad_report.blocking_reasons.iter().any(|reason| {
                    reason.contains(
                        "overwrite requires explicit per-path target revision authorization: f.txt",
                    )
                }),
                "{label}"
            );
        }

        let newer_target = make_differing_target(Some(200));
        let drift_report = preview_restore(
            &snap,
            &newer_target,
            &RestoreScope::FullTree,
            &RestoreAuthorization {
                overwrite_newer_edits: false,
                authorized_overwrites: BTreeMap::from([(
                    "f.txt".to_string(),
                    ContentRevision::of_bytes(b"stale destination"),
                )]),
            },
        )
        .expect("drift preview");
        assert!(drift_report.blocked);
        assert_eq!(drift_report.overwrite_blocks.len(), 1);

        let exact_report = preview_restore(
            &snap,
            &newer_target,
            &RestoreScope::FullTree,
            &RestoreAuthorization {
                overwrite_newer_edits: false,
                authorized_overwrites: BTreeMap::from([(
                    "f.txt".to_string(),
                    ContentRevision::of_bytes(b"dest"),
                )]),
            },
        )
        .expect("exact preview");
        assert!(!exact_report.blocked);
        assert!(exact_report.overwrite_blocks.is_empty());
        assert!(!exact_report.planned_entries.is_empty());

        let identical_target = TargetState {
            root: PathBuf::from("."),
            entries: vec![TargetEntry {
                path: "f.txt".to_string(),
                is_dir: false,
                is_link: false,
                size_bytes: 8,
                revision: Some(ContentRevision::of_bytes(b"snapshot")),
                modified_unix_seconds: Some(200),
                link_target: None,
                is_cloud_placeholder: false,
            }],
        };
        let identical_report = preview_restore(
            &snap,
            &identical_target,
            &RestoreScope::FullTree,
            &RestoreAuthorization::default(),
        )
        .expect("identical preview");
        assert!(!identical_report.blocked);
        assert!(identical_report.overwrite_blocks.is_empty());
        assert!(identical_report
            .already_present
            .iter()
            .any(|path| path == "f.txt"));
        assert!(identical_report.planned_entries.is_empty());
    }

    #[test]
    fn rename_detection_across_generations() {
        let bytes = b"same bytes".to_vec();
        let earlier =
            TreeSnapshot::new(1, "g1", 10, true, vec![file_entry("old/name.txt", &bytes)]);
        let later = TreeSnapshot::new(
            2,
            "g2",
            20,
            true,
            vec![
                file_entry("new/名称.txt", &bytes),
                file_entry("untouched.txt", b"different"),
            ],
        );
        let renames = detect_renames_between_generations(&earlier, &later);
        assert_eq!(renames.len(), 1);
        assert_eq!(renames[0].from_path, "old/name.txt");
        assert_eq!(renames[0].to_path, "new/名称.txt");
    }

    #[test]
    fn case_collision_reported() {
        let snap = TreeSnapshot::new(
            1,
            "g1",
            10,
            true,
            vec![
                file_entry("dir/Report.txt", b"a"),
                file_entry("dir/report.txt", b"b"),
            ],
        );
        let target = TargetState {
            root: PathBuf::from("."),
            entries: Vec::new(),
        };
        let report = preview_restore(
            &snap,
            &target,
            &RestoreScope::FullTree,
            &RestoreAuthorization::default(),
        )
        .expect("preview");
        assert_eq!(report.case_sensitivity_collisions.len(), 1);
        assert_eq!(report.case_sensitivity_collisions[0].directory, "dir");
    }

    #[test]
    fn incomplete_snapshot_refused() {
        let snap = TreeSnapshot::new(1, "g1", 10, false, vec![file_entry("a", b"b")]);
        let target = TargetState {
            root: PathBuf::from("."),
            entries: Vec::new(),
        };
        assert!(matches!(
            preview_restore(
                &snap,
                &target,
                &RestoreScope::FullTree,
                &RestoreAuthorization::default()
            ),
            Err(PreviewError::IncompleteSnapshot)
        ));
    }

    fn test_temp_dir(label: &str) -> PathBuf {
        static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let sequence = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let pid = std::process::id();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "diffspan_tree_restore_{label}_{pid}_{nanos}_{sequence}"
        ));
        std::fs::create_dir_all(&dir).expect("create test temp dir");
        dir
    }

    fn has_stage_tmp_files(dir: &std::path::Path) -> bool {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return false;
        };
        entries.filter_map(|entry| entry.ok()).any(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .contains(".diffspan_stage.tmp")
        })
    }

    fn authorize_overwrite_revision(path: &str, bytes: &[u8]) -> RestoreAuthorization {
        let mut authorization = RestoreAuthorization::default();
        authorization
            .authorized_overwrites
            .insert(path.to_string(), ContentRevision::of_bytes(bytes));
        authorization
    }

    #[test]
    fn e3_later2_file_conflict_refused_atomically_without_overwriting() {
        let dest = test_temp_dir("e3_later2_conflict");
        let cp = test_temp_dir("cp_e3_later2_conflict");
        let snap = TreeSnapshot::new(1, "g1", 10, true, vec![file_entry("a.txt", b"record1")]);
        let target = TargetState {
            root: dest.clone(),
            entries: Vec::new(),
        };
        let report = preview_restore(
            &snap,
            &target,
            &RestoreScope::FullTree,
            &RestoreAuthorization::default(),
        )
        .expect("preview");
        assert!(!report.blocked);

        let dest_file = dest.join("a.txt");
        std::fs::write(&dest_file, b"later_2 user file").expect("write later_2 user file");
        let before_mtime = std::fs::metadata(&dest_file)
            .expect("metadata")
            .modified()
            .expect("mtime");
        let result = execute_staged_restore(
            &snap,
            &dest,
            &cp,
            &RestoreScope::FullTree,
            &RestoreAuthorization::default(),
            &FaultInjection::default(),
        );
        assert!(matches!(result, Err(RestoreError::Blocked { .. })));
        assert_eq!(
            std::fs::read(&dest_file).expect("read later_2"),
            b"later_2 user file"
        );
        let after_mtime = std::fs::metadata(&dest_file)
            .expect("metadata")
            .modified()
            .expect("mtime");
        assert_eq!(before_mtime, after_mtime);
        assert!(!has_stage_tmp_files(&dest));

        let (stage, mut stage_file) =
            create_unique_stage_file(&dest_file).expect("create unique stage file");
        stage_file
            .write_all(b"record1")
            .expect("write stage content");
        stage_file.sync_all().expect("sync stage");
        drop(stage_file);
        let publish = publish_file_no_overwrite(&stage, &dest_file, b"record1");
        assert!(publish.is_err());
        assert!(!stage.exists());
        assert_eq!(
            std::fs::read(&dest_file).expect("read later_2 after publish"),
            b"later_2 user file"
        );

        let _ = std::fs::remove_dir_all(&cp);
        let _ = std::fs::remove_dir_all(&dest);
    }

    #[test]
    fn e3_same_name_directory_conflict_refused_atomically() {
        let dest = test_temp_dir("e3_directory_conflict");
        let cp = test_temp_dir("cp_e3_directory_conflict");
        let snap = TreeSnapshot::new(1, "g1", 10, true, vec![file_entry("a.txt", b"record1")]);
        let target = TargetState {
            root: dest.clone(),
            entries: Vec::new(),
        };
        let report = preview_restore(
            &snap,
            &target,
            &RestoreScope::FullTree,
            &RestoreAuthorization::default(),
        )
        .expect("preview");
        assert!(!report.blocked);

        let conflicting_dir = dest.join("a.txt");
        std::fs::create_dir_all(&conflicting_dir).expect("create conflicting directory");
        std::fs::write(conflicting_dir.join("keep.txt"), b"dir-payload")
            .expect("write directory payload");

        let result = execute_staged_restore(
            &snap,
            &dest,
            &cp,
            &RestoreScope::FullTree,
            &RestoreAuthorization::default(),
            &FaultInjection::default(),
        );
        assert!(matches!(result, Err(RestoreError::Blocked { .. })));
        assert!(conflicting_dir.is_dir());
        assert_eq!(
            std::fs::read(conflicting_dir.join("keep.txt")).expect("read keep.txt"),
            b"dir-payload"
        );
        assert!(!has_stage_tmp_files(&dest));

        let _ = std::fs::remove_dir_all(&cp);
        let _ = std::fs::remove_dir_all(&dest);
    }

    #[test]
    fn e2_subtree_sibling_isolation_and_invalid_scopes_zero_writes() {
        let dest = test_temp_dir("e2_subtree_sibling");
        let cp = test_temp_dir("cp_e2_subtree_sibling");
        let snap = TreeSnapshot::new(
            1,
            "g1",
            10,
            true,
            vec![
                file_entry("sub/a.txt", b"in-sub"),
                file_entry("sub2/other.txt", b"in-sibling"),
            ],
        );
        let outcome = match execute_staged_restore(
            &snap,
            &dest,
            &cp,
            &RestoreScope::Subtree {
                prefix: "sub".to_string(),
            },
            &RestoreAuthorization::default(),
            &FaultInjection::default(),
        ) {
            Ok(outcome) => outcome,
            Err(_) => panic!("subtree restore should succeed"),
        };
        assert!(outcome.verified_complete);
        assert_eq!(
            std::fs::read(dest.join("sub").join("a.txt")).expect("read sub/a.txt"),
            b"in-sub"
        );
        assert!(!dest.join("sub2").exists());
        let _ = std::fs::remove_dir_all(&cp);
        let _ = std::fs::remove_dir_all(&dest);

        let dest_empty = test_temp_dir("e2_invalid_scopes");
        let cp_empty = test_temp_dir("cp_e2_invalid_scopes");
        let invalid_scopes = [
            RestoreScope::SelectedPaths { paths: Vec::new() },
            RestoreScope::SelectedPaths {
                paths: vec!["missing.txt".to_string()],
            },
            RestoreScope::Subtree {
                prefix: "../escape".to_string(),
            },
        ];
        for scope in invalid_scopes {
            let result = execute_staged_restore(
                &snap,
                &dest_empty,
                &cp_empty,
                &scope,
                &RestoreAuthorization::default(),
                &FaultInjection::default(),
            );
            assert!(matches!(result, Err(RestoreError::Blocked { .. })));
            let mut entries = std::fs::read_dir(&dest_empty).expect("read empty dest");
            assert!(entries.next().is_none());
        }
        assert!(!has_stage_tmp_files(&dest_empty));
        let _ = std::fs::remove_dir_all(&cp_empty);
        let _ = std::fs::remove_dir_all(&dest_empty);
    }

    #[test]
    fn authorized_overwrite_succeeds_but_revision_drift_and_link_escape_blocked() {
        let snap = TreeSnapshot::new(1, "g1", 10, true, vec![file_entry("f.txt", b"snapshot-v0")]);

        let dest1 = test_temp_dir("e3_authorized_overwrite");
        let cp1 = test_temp_dir("cp_e3_authorized_overwrite");
        std::fs::write(dest1.join("f.txt"), b"dest-v1").expect("write dest1");
        let auth1 = authorize_overwrite_revision("f.txt", b"dest-v1");
        let outcome = match execute_staged_restore(
            &snap,
            &dest1,
            &cp1,
            &RestoreScope::FullTree,
            &auth1,
            &FaultInjection::default(),
        ) {
            Ok(outcome) => outcome,
            Err(_) => panic!("authorized overwrite should succeed"),
        };
        assert!(outcome.verified_complete);
        assert_eq!(
            std::fs::read(dest1.join("f.txt")).expect("read authorized overwrite"),
            b"snapshot-v0"
        );
        assert!(!has_stage_tmp_files(&dest1));
        let _ = std::fs::remove_dir_all(&cp1);
        let _ = std::fs::remove_dir_all(&dest1);

        let dest2 = test_temp_dir("e3_revision_drift");
        let cp2 = test_temp_dir("cp_e3_revision_drift");
        std::fs::write(dest2.join("f.txt"), b"dest-v2-drifted").expect("write dest2");
        let stale_auth = authorize_overwrite_revision("f.txt", b"dest-v1");
        let result = execute_staged_restore(
            &snap,
            &dest2,
            &cp2,
            &RestoreScope::FullTree,
            &stale_auth,
            &FaultInjection::default(),
        );
        assert!(matches!(result, Err(RestoreError::Blocked { .. })));
        assert_eq!(
            std::fs::read(dest2.join("f.txt")).expect("read drifted destination"),
            b"dest-v2-drifted"
        );
        assert!(!has_stage_tmp_files(&dest2));
        let _ = std::fs::remove_dir_all(&cp2);
        let _ = std::fs::remove_dir_all(&dest2);

        let outside = test_temp_dir("e3_outside");
        let dest3 = test_temp_dir("e3_link_escape");
        let cp3 = test_temp_dir("cp_e3_link_escape");
        std::fs::write(outside.join("escape.txt"), b"ORIGINAL-OUTSIDE")
            .expect("write outside escape.txt");
        let snap3 = TreeSnapshot::new(
            1,
            "g1",
            10,
            true,
            vec![file_entry("sub/escape.txt", b"OVERWRITE")],
        );
        #[cfg(windows)]
        {
            let link = dest3.join("sub");
            let link_str = link.to_str().expect("link path utf8");
            let outside_str = outside.to_str().expect("outside path utf8");
            let status = std::process::Command::new("cmd")
                .args(["/C", "mklink", "/J", link_str, outside_str])
                .status()
                .expect("run mklink junction");
            assert!(status.success());
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside, dest3.join("sub"))
                .expect("create directory symlink");
        }
        let result = execute_staged_restore(
            &snap3,
            &dest3,
            &cp3,
            &RestoreScope::FullTree,
            &RestoreAuthorization::default(),
            &FaultInjection::default(),
        );
        assert!(matches!(result, Err(RestoreError::Blocked { .. })));
        assert_eq!(
            std::fs::read(outside.join("escape.txt")).expect("read outside escape.txt"),
            b"ORIGINAL-OUTSIDE"
        );
        #[cfg(windows)]
        {
            std::fs::remove_dir(dest3.join("sub")).expect("remove junction");
        }
        #[cfg(unix)]
        {
            std::fs::remove_file(dest3.join("sub")).expect("remove symlink");
        }
        let _ = std::fs::remove_dir_all(&cp3);
        let _ = std::fs::remove_dir_all(&dest3);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[test]
    fn clear_readonly_for_authorized_replace_allows_writable_replace_and_readonly_mode() {
        let root = std::env::temp_dir().join(format!(
            "diff-sdk-tree-restore-readonly-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("create temp root");

        let dest_path = root.join("dest.txt");
        std::fs::write(&dest_path, b"old").expect("write dest");
        let mut dest_permissions = std::fs::metadata(&dest_path)
            .expect("dest metadata")
            .permissions();
        dest_permissions.set_readonly(true);
        std::fs::set_permissions(&dest_path, dest_permissions).expect("set dest readonly");

        let meta = std::fs::symlink_metadata(&dest_path).expect("dest symlink metadata");
        assert!(!super::is_cloud_placeholder_meta(&meta));
        assert!(meta.permissions().readonly());

        super::clear_readonly_for_authorized_replace(&dest_path, &meta)
            .expect("clear readonly for authorized replace");

        let stage_path = root.join("stage.txt");
        std::fs::write(&stage_path, b"new").expect("write stage");
        std::fs::rename(&stage_path, &dest_path).expect("rename stage over dest");
        assert_eq!(std::fs::read(&dest_path).expect("read dest"), b"new");

        // Snapshot specifying EntryMode::ReadOnly leaves the destination readonly.
        let mut final_permissions = std::fs::metadata(&dest_path)
            .expect("final metadata")
            .permissions();
        final_permissions.set_readonly(true);
        std::fs::set_permissions(&dest_path, final_permissions).expect("set final readonly");
        assert!(std::fs::metadata(&dest_path)
            .expect("final metadata")
            .permissions()
            .readonly());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn k3_cloud_placeholder_destination_blocks_preview_and_execute_without_overwrite() {
        let snapshot = TreeSnapshot::new(
            1,
            "g1",
            10,
            true,
            vec![file_entry("cloud.txt", b"restored-bytes")],
        );
        let snapshot_revision = ContentRevision::of_bytes(b"restored-bytes");

        let unique = format!(
            "diffspan-k3-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        );
        let root = std::env::temp_dir().join(unique);
        let dest = root.join("dest");
        let ckpt = root.join("ckpt");
        std::fs::create_dir_all(&dest).expect("create dest");
        std::fs::create_dir_all(&ckpt).expect("create checkpoint");
        let dest_file = dest.join("cloud.txt");
        std::fs::write(&dest_file, b"cloud-stub-bytes").expect("write cloud stub");
        let before_meta = std::fs::symlink_metadata(&dest_file).expect("stat cloud stub");
        let before_size = before_meta.len();
        let before_modified = before_meta.modified().expect("modified before");

        let faults = FaultInjection {
            treat_paths_as_cloud_placeholder: std::collections::BTreeSet::from([
                "cloud.txt".to_string()
            ]),
            ..FaultInjection::default()
        };

        let observed = destination_state_with_faults(&dest, &faults);
        let cloud_entry = observed
            .entries
            .iter()
            .find(|entry| entry.path == "cloud.txt")
            .expect("cloud entry recorded");
        assert!(cloud_entry.is_cloud_placeholder);
        assert!(cloud_entry.revision.is_none());

        let default_report = preview_restore(
            &snapshot,
            &observed,
            &RestoreScope::FullTree,
            &RestoreAuthorization::default(),
        )
        .expect("preview");
        assert!(default_report.blocked);
        assert!(
            default_report
                .blocking_reasons
                .iter()
                .any(|reason| reason.contains("cloud placeholder")),
            "expected cloud placeholder reason, got {:?}",
            default_report.blocking_reasons
        );

        let mut cloud_auth = RestoreAuthorization::default();
        cloud_auth
            .authorized_overwrites
            .insert("cloud.txt".to_string(), snapshot_revision.clone());
        let authorized_report =
            preview_restore(&snapshot, &observed, &RestoreScope::FullTree, &cloud_auth)
                .expect("preview");
        assert!(authorized_report.blocked);
        assert!(
            authorized_report
                .blocking_reasons
                .iter()
                .any(|reason| reason.contains("cloud placeholder")),
            "expected cloud placeholder reason, got {:?}",
            authorized_report.blocking_reasons
        );

        let execute = execute_staged_restore(
            &snapshot,
            &dest,
            &ckpt,
            &RestoreScope::FullTree,
            &cloud_auth,
            &faults,
        );
        match execute {
            Err(RestoreError::Blocked { reasons }) => {
                assert!(
                    reasons
                        .iter()
                        .any(|reason| reason.contains("cloud placeholder")),
                    "expected cloud placeholder reason, got {reasons:?}"
                );
            }
            _ => panic!("expected Blocked error"),
        }

        let planned = PlannedEntry {
            path: "cloud.txt".to_string(),
            kind: SnapshotEntryKind::File,
            size_bytes: b"restored-bytes".len() as u64,
            revision: Some(snapshot_revision.clone()),
            mode: EntryMode::ReadWrite,
            link_target: None,
            is_renamed: false,
        };
        let verify = verify_pre_overwrite_authorization_with_faults(
            &dest_file,
            &planned,
            &cloud_auth,
            &faults,
        );
        match verify {
            Err(RestoreError::Blocked { reasons }) => {
                assert!(
                    reasons
                        .iter()
                        .any(|reason| reason.contains("cloud placeholder")),
                    "expected cloud placeholder reason, got {reasons:?}"
                );
            }
            _ => panic!("expected Blocked error"),
        }

        let after_meta = std::fs::symlink_metadata(&dest_file).expect("stat cloud stub after");
        assert!(!is_cloud_placeholder_meta(&after_meta));
        assert_eq!(after_meta.len(), before_size);
        assert_eq!(before_size, b"cloud-stub-bytes".len() as u64);
        assert_eq!(
            after_meta.modified().expect("modified after"),
            before_modified
        );
        assert_eq!(
            std::fs::read(&dest_file).expect("read cloud stub"),
            b"cloud-stub-bytes"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn k10_failed_authorized_replace_restores_readonly_and_cleans_stage() {
        let unique = format!(
            "diffspan-k10-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        );
        let root = std::env::temp_dir().join(unique);
        let dest = root.join("dest");
        let ckpt = root.join("ckpt");
        std::fs::create_dir_all(&dest).expect("create dest");
        std::fs::create_dir_all(&ckpt).expect("create checkpoint");

        let dest_file = dest.join("locked.txt");
        std::fs::write(&dest_file, b"original-readonly-bytes").expect("write original");
        let orig_rev = ContentRevision::of_bytes(b"original-readonly-bytes");

        let mut permissions = std::fs::metadata(&dest_file)
            .expect("metadata")
            .permissions();
        permissions.set_readonly(true);
        std::fs::set_permissions(&dest_file, permissions).expect("set readonly");

        let snapshot = TreeSnapshot::new(
            1,
            "g1",
            10,
            true,
            vec![file_entry("locked.txt", b"replacement-new-bytes")],
        );

        let mut auth = RestoreAuthorization::default();
        auth.authorized_overwrites
            .insert("locked.txt".to_string(), orig_rev);

        let faults = FaultInjection {
            fail_replace_rename_path: Some("locked.txt".to_string()),
            ..FaultInjection::default()
        };
        let error = match execute_staged_restore(
            &snapshot,
            &dest,
            &ckpt,
            &RestoreScope::FullTree,
            &auth,
            &faults,
        ) {
            Err(error) => error,
            Ok(_) => panic!("injected rename failure must surface"),
        };
        match error {
            RestoreError::Io { path, .. } => assert_eq!(path, "locked.txt"),
            _ => panic!("expected Io error"),
        }

        assert_eq!(
            std::fs::read(&dest_file).expect("read locked"),
            b"original-readonly-bytes"
        );
        assert!(std::fs::metadata(&dest_file)
            .expect("metadata after failure")
            .permissions()
            .readonly());

        let mut leftover: Vec<String> = std::fs::read_dir(&dest)
            .expect("read dest")
            .map(|entry| {
                entry
                    .expect("dir entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        leftover.sort();
        assert_eq!(leftover.len(), 1, "unexpected leftover files: {leftover:?}");
        assert_eq!(leftover[0], "locked.txt");

        let meta = std::fs::metadata(&dest_file).expect("metadata for cleanup");
        clear_readonly_for_authorized_replace(&dest_file, &meta).expect("clear readonly");
        let _ = std::fs::remove_dir_all(&root);
    }
}
