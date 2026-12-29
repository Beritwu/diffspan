//! Standalone desktop first-run flows: space cleanup and multi-draft organizer.
//!
//! Two controllers live here, both fully offline and built on the existing
//! read-only SDK surfaces:
//!
//! * [`DesktopSpaceFlow`] drives the first-run space cleanup: it scans a root
//!   read-only, drills down recent (default 7-day) space deltas, large files,
//!   cache directories and duplicate groups, surfaces the reclaimable byte
//!   range and per-item block reasons (`keep`, `exclude`, `protected`),
//!   supports cancellation with zero filesystem writes, executes a
//!   digest-confirmed quarantine into a journaled staging root, restores
//!   quarantined bytes bit-for-bit via [`crate::compare`], and exports a UI
//!   summary whose totals are derived strictly from the per-item arrays.
//! * [`DesktopDraftsFlow`] drives the offline multi-draft organizer over a
//!   workspace of drafts (for example eight drafts): it groups drafts through
//!   [`crate::ai_draft_groups`], jumps from draft groups to substantive edits
//!   and unique paragraphs, tracks keep locks, builds a deterministic merge
//!   preview, and writes a Save-As target only after an explicit confirmation
//!   and a read-back verified bytewise through [`crate::compare`]. Cancelling
//!   leaves zero files written.
//!
//! No subscription, external host integration, network access or environment
//! inspection is used anywhere in this module. Every comparison is an inline
//! [`crate::compare`] call; there are no extra dependencies beyond `std`,
//! `serde`, `serde_json` and the crate itself.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::UNIX_EPOCH;

use serde::{Deserialize, Serialize};

use crate::ai_draft_groups::{
    assess_removals, group_drafts, ContentDialect, DraftVariant, GroupMember, NormalizationRules,
    UniqueUnitKind,
};
use crate::{
    compare, ByteInput, BytesVerdict, ChangeKind, CompareInput, CompareMode, CompareOutcome,
    CompareRequest, ContentRevision, CoverageState, Importance, RunState, SdkRequest, SourceInput,
};

/// Schema version stamped into desktop space exports and quarantine journals.
pub const DESKTOP_SPACE_SCHEMA_VERSION: &str = "diff-sdk/desktop-space-flow/1";

/// Schema version stamped into desktop drafts merge previews and save receipts.
pub const DESKTOP_DRAFTS_SCHEMA_VERSION: &str = "diff-sdk/desktop-drafts-flow/1";

/// Default recent-growth drilldown window, in days.
pub const DEFAULT_SPACE_WINDOW_DAYS: u32 = 7;

/// Whether the drafts organizer is fully offline (`true`).
pub const DRAFTS_OFFLINE_ONLY: bool = true;

/// Whether the drafts organizer requires a subscription (`false`).
pub const DRAFTS_REQUIRES_SUBSCRIPTION: bool = false;

/// Name of the directory inside the quarantine root that holds staged bytes.
const QUARANTINE_ITEMS_DIR: &str = "quarantine";

/// Name of the directory inside the quarantine root that holds the journal.
const QUARANTINE_JOURNAL_DIR: &str = "journal";

/// File name of the quarantine journal.
const QUARANTINE_JOURNAL_FILE: &str = "quarantine-journal.json";

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

const MAX_WALK_DEPTH: usize = 64;

#[cfg(windows)]
fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

/// Convert a relative path into a slash-normalized string, rejecting paths
/// that are absolute or escape upward.
fn normalize_rel_path(rel: &str) -> Option<String> {
    let path = Path::new(rel);
    if !path.is_relative() {
        return None;
    }
    let mut parts: Vec<String> = Vec::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(part) => parts.push(part.to_string_lossy().into_owned()),
            Component::ParentDir | Component::Prefix(_) | Component::RootDir => return None,
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

/// Slash-normalize a relative filesystem path.
fn canonical_rel_string(path: &Path) -> String {
    path.components()
        .filter_map(|component| match component {
            Component::Normal(part) => Some(part.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// Normalize a list of caller-supplied relative paths into a sorted set,
/// silently dropping malformed entries.
fn normalized_rel_set(paths: &[String]) -> BTreeSet<String> {
    paths
        .iter()
        .filter_map(|path| normalize_rel_path(path))
        .collect()
}

/// Whether `rel` equals `prefix` or lies underneath it.
fn is_under_prefix(rel: &str, prefix: &str) -> bool {
    match rel.strip_prefix(prefix) {
        Some(rest) => rest.is_empty() || rest.starts_with('/'),
        None => false,
    }
}

/// Canonicalize a path that may not exist yet by resolving the longest
/// existing ancestor and re-appending the missing tail.
fn canonicalize_with_missing_tail(path: &Path) -> std::io::Result<PathBuf> {
    if path.exists() {
        return fs::canonicalize(path);
    }
    let mut missing: Vec<std::ffi::OsString> = Vec::new();
    let mut current = path.to_path_buf();
    loop {
        let Some(name) = current.file_name().map(|name| name.to_os_string()) else {
            return Ok(path.to_path_buf());
        };
        missing.push(name);
        if !current.pop() {
            return Ok(path.to_path_buf());
        }
        if current.exists() {
            let mut resolved = fs::canonicalize(&current)?;
            for part in missing.iter().rev() {
                resolved.push(part);
            }
            return Ok(resolved);
        }
    }
}

/// Resolve `normalized_rel` under `base` while rejecting `..`, absolute or
/// empty components and any symlink component whose target escapes `base`.
fn ensure_contained_under(
    base: &Path,
    normalized_rel: &str,
    label: &str,
) -> Result<PathBuf, DesktopSpaceError> {
    if normalized_rel.is_empty() {
        return Err(DesktopSpaceError::PathEscapesRoot(label.to_string()));
    }
    let canonical_base = canonicalize_with_missing_tail(base)
        .map_err(|error| DesktopSpaceError::Io(format!("resolve {}: {error}", base.display())))?;
    let mut current = base.to_path_buf();
    for part in normalized_rel.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return Err(DesktopSpaceError::PathEscapesRoot(label.to_string()));
        }
        current.push(part);
        match fs::symlink_metadata(&current) {
            Ok(metadata) => {
                if is_symlink_or_reparse(&metadata) {
                    let resolved = fs::canonicalize(&current).map_err(|error| {
                        DesktopSpaceError::Io(format!(
                            "resolve symlink {}: {error}",
                            current.display()
                        ))
                    })?;
                    if !resolved.starts_with(&canonical_base) {
                        return Err(DesktopSpaceError::PathEscapesRoot(label.to_string()));
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
            Err(error) => {
                return Err(DesktopSpaceError::Io(format!(
                    "inspect {}: {error}",
                    current.display()
                )))
            }
        }
    }
    Ok(base.join(normalized_rel))
}

/// Whether a slash-normalized relative path names a work product that must
/// never be reclaimed by the space organizer.
///
/// Delegates to `crate::work_product_guard`, covering models, experiment
/// outputs, office/design/code/CAD work-product files and generated media.
/// It is evaluated before every configuration rule so a parent `cache/` or
/// `target/` segment can never make a work product reclaimable.
pub fn is_protected_work_product_rel_path(rel_path: &str) -> bool {
    crate::work_product_guard::is_organizer_protected_work_product(rel_path)
}

/// Cross-volume file fallback: copy `from` to `to`, verify the copy's byte
/// length and content revision against the source, and only then unlink the
/// source. A partial or mismatched destination is removed before returning an
/// error so `from` stays intact.
fn move_file_cross_volume(from: &Path, to: &Path) -> Result<(), String> {
    if let Err(error) = fs::copy(from, to) {
        let _ = fs::remove_file(to);
        return Err(format!(
            "copy {} -> {}: {error}",
            from.display(),
            to.display()
        ));
    }
    let verify = || -> Result<(), String> {
        let source_meta =
            fs::metadata(from).map_err(|e| format!("stat source {}: {e}", from.display()))?;
        let copied_meta =
            fs::metadata(to).map_err(|e| format!("stat copy {}: {e}", to.display()))?;
        if copied_meta.len() != source_meta.len() {
            return Err(format!(
                "copy verification failed for {} -> {}: length {} != {}",
                from.display(),
                to.display(),
                copied_meta.len(),
                source_meta.len()
            ));
        }
        let source_bytes =
            fs::read(from).map_err(|e| format!("read source {}: {e}", from.display()))?;
        let copied_bytes = fs::read(to).map_err(|e| format!("read copy {}: {e}", to.display()))?;
        if copied_bytes.len() != source_bytes.len()
            || ContentRevision::of_bytes(&source_bytes) != ContentRevision::of_bytes(&copied_bytes)
            || !exact_bytes_same(&source_bytes, &copied_bytes)
        {
            return Err(format!(
                "copy verification failed for {} -> {}: content mismatch",
                from.display(),
                to.display()
            ));
        }
        Ok(())
    };
    if let Err(error) = verify() {
        let _ = fs::remove_file(to);
        return Err(error);
    }
    fs::remove_file(from).map_err(|e| format!("remove source {}: {e}", from.display()))?;
    Ok(())
}

/// Move a file from `from` to `to`, preferring a same-volume rename and
/// falling back to a verified copy-then-delete across volumes. Never
/// overwrites.
fn move_file(from: &Path, to: &Path) -> Result<(), String> {
    if to.exists() {
        return Err(format!("destination {} already exists", to.display()));
    }
    if let Some(parent) = to.parent().filter(|parent| !parent.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .map_err(|e| format!("create parent {}: {e}", parent.display()))?;
    }
    match fs::rename(from, to) {
        Ok(()) => Ok(()),
        Err(_) => move_file_cross_volume(from, to),
    }
}

/// Recursively copy a directory tree without following symlinks or Windows
/// NTFS reparse points/junctions.
fn copy_dir_recursive(from: &Path, to: &Path) -> Result<(), String> {
    let mut visited: HashSet<PathBuf> = HashSet::new();
    copy_dir_recursive_inner(from, to, 0, &mut visited)
}

fn copy_dir_recursive_inner(
    from: &Path,
    to: &Path,
    depth: usize,
    visited: &mut HashSet<PathBuf>,
) -> Result<(), String> {
    if depth > MAX_WALK_DEPTH {
        return Err(format!(
            "directory depth limit exceeded at {}",
            from.display()
        ));
    }
    let identity = fs::canonicalize(from).unwrap_or_else(|_| from.to_path_buf());
    if !visited.insert(identity) {
        return Err(format!("directory cycle detected at {}", from.display()));
    }
    fs::create_dir_all(to).map_err(|e| format!("create dir {}: {e}", to.display()))?;
    let entries = fs::read_dir(from).map_err(|e| format!("read_dir {}: {e}", from.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("read_dir entry {}: {e}", from.display()))?;
        let path = entry.path();
        let meta =
            fs::symlink_metadata(&path).map_err(|e| format!("metadata {}: {e}", path.display()))?;
        if is_symlink_or_reparse(&meta) {
            return Err(format!(
                "symlink or reparse point not supported at {}",
                path.display()
            ));
        }
        let target = to.join(entry.file_name());
        if meta.is_dir() {
            copy_dir_recursive_inner(&path, &target, depth + 1, visited)?;
        } else if meta.is_file() {
            fs::copy(&path, &target)
                .map_err(|e| format!("copy {} -> {}: {e}", path.display(), target.display()))?;
        } else {
            return Err(format!("unsupported entry type at {}", path.display()));
        }
    }
    Ok(())
}

/// Cross-volume directory fallback with injectable copy step: snapshot the
/// source tree, copy it, verify the copied tree bit-for-bit, and only then
/// remove the source. Any copy or verification failure removes the partial
/// destination so `from` stays intact.
fn move_dir_cross_volume_with<F>(from: &Path, to: &Path, copy: F) -> Result<(), String>
where
    F: FnOnce(&Path, &Path) -> Result<(), String>,
{
    let src_snapshot = collect_tree_snapshot(from)?;
    if let Err(error) = copy(from, to) {
        let _ = fs::remove_dir_all(to);
        return Err(error);
    }
    let copied_snapshot = match collect_tree_snapshot(to) {
        Ok(snapshot) => snapshot,
        Err(error) => {
            let _ = fs::remove_dir_all(to);
            return Err(error);
        }
    };
    if !tree_snapshot_equals(&src_snapshot, &copied_snapshot) {
        let _ = fs::remove_dir_all(to);
        return Err(format!(
            "cross-volume directory copy verification failed for {} -> {}",
            from.display(),
            to.display()
        ));
    }
    fs::remove_dir_all(from).map_err(|e| format!("remove source dir {}: {e}", from.display()))
}

/// Cross-volume directory fallback used by [`move_path`].
fn move_dir_cross_volume(from: &Path, to: &Path) -> Result<(), String> {
    move_dir_cross_volume_with(from, to, copy_dir_recursive)
}

/// Move a file or directory from `from` to `to`, never overwriting.
fn move_path(from: &Path, to: &Path, is_dir: bool) -> Result<(), String> {
    if fs::symlink_metadata(to).is_ok() {
        return Err(format!("destination {} already exists", to.display()));
    }
    if let Some(parent) = to.parent().filter(|parent| !parent.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .map_err(|e| format!("create parent {}: {e}", parent.display()))?;
    }
    if !is_dir {
        return move_file(from, to);
    }
    match fs::rename(from, to) {
        Ok(()) => Ok(()),
        Err(_) => move_dir_cross_volume(from, to),
    }
}

/// One entry in a quarantined directory tree manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineTreeEntry {
    /// Path relative to the quarantined directory root, slash-normalized.
    pub rel_path: String,
    /// Whether the entry is a directory.
    pub is_dir: bool,
    /// Size in bytes (`0` for directories).
    pub bytes: u64,
    /// Content revision of the entry (`ContentRevision::of_bytes(&[])` for
    /// directories).
    pub content_revision: ContentRevision,
}

/// Canonical digest of a directory tree manifest.
fn tree_manifest_revision(entries: &[QuarantineTreeEntry]) -> ContentRevision {
    let mut stream: Vec<u8> = Vec::new();
    for entry in entries {
        stream.extend_from_slice(entry.rel_path.as_bytes());
        stream.push(0);
        stream.push(u8::from(entry.is_dir));
        stream.extend_from_slice(&entry.bytes.to_le_bytes());
        stream.push(0);
        stream.extend_from_slice(entry.content_revision.as_str().as_bytes());
        stream.push(0);
    }
    ContentRevision::of_bytes(&stream)
}

/// In-memory snapshot of a directory tree used for recursive bit-for-bit
/// restore verification.
#[derive(Debug, Clone, PartialEq, Eq)]
struct TreeSnapshot {
    /// Sorted manifest entries (directories and files).
    entries: Vec<QuarantineTreeEntry>,
    /// Exact bytes of every file keyed by tree-relative path.
    files: BTreeMap<String, Vec<u8>>,
}

/// Recursively capture a directory tree, rejecting symlinks, Windows NTFS
/// reparse points/junctions, and unsupported entry types.
fn collect_tree_snapshot(base: &Path) -> Result<TreeSnapshot, String> {
    let metadata =
        fs::symlink_metadata(base).map_err(|e| format!("inspect {}: {e}", base.display()))?;
    if is_symlink_or_reparse(&metadata) {
        return Err(format!(
            "symlink or reparse point not supported in tree at {}",
            base.display()
        ));
    }
    if !metadata.is_dir() {
        return Err(format!("{} is not a directory", base.display()));
    }
    let mut entries: Vec<QuarantineTreeEntry> = Vec::new();
    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut visited: HashSet<PathBuf> = HashSet::new();
    let mut stack: Vec<(PathBuf, String, usize)> = vec![(base.to_path_buf(), String::new(), 0)];
    while let Some((directory, prefix, depth)) = stack.pop() {
        if depth > MAX_WALK_DEPTH {
            return Err(format!(
                "directory depth limit exceeded at {}",
                directory.display()
            ));
        }
        let identity = fs::canonicalize(&directory).unwrap_or_else(|_| directory.clone());
        if !visited.insert(identity) {
            return Err(format!(
                "directory cycle detected at {}",
                directory.display()
            ));
        }
        let read = fs::read_dir(&directory)
            .map_err(|e| format!("read_dir {}: {e}", directory.display()))?;
        for entry in read {
            let entry = entry.map_err(|e| format!("read_dir entry: {e}"))?;
            let path = entry.path();
            let entry_meta = fs::symlink_metadata(&path)
                .map_err(|e| format!("metadata {}: {e}", path.display()))?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let rel_path = if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            };
            if is_symlink_or_reparse(&entry_meta) {
                return Err(format!(
                    "symlink or reparse point not supported in tree at {}",
                    path.display()
                ));
            }
            if entry_meta.is_dir() {
                let revision = ContentRevision::of_bytes(&[]);
                entries.push(QuarantineTreeEntry {
                    rel_path: rel_path.clone(),
                    is_dir: true,
                    bytes: 0,
                    content_revision: revision,
                });
                stack.push((path, rel_path, depth + 1));
            } else if entry_meta.is_file() {
                let raw = fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
                entries.push(QuarantineTreeEntry {
                    rel_path: rel_path.clone(),
                    is_dir: false,
                    bytes: raw.len() as u64,
                    content_revision: ContentRevision::of_bytes(&raw),
                });
                files.insert(rel_path, raw);
            } else {
                return Err(format!("unsupported entry type at {}", path.display()));
            }
        }
    }
    entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    Ok(TreeSnapshot { entries, files })
}

/// Whether a live directory tree matches an expected snapshot bit-for-bit.
fn tree_snapshot_equals(expected: &TreeSnapshot, live: &TreeSnapshot) -> bool {
    if expected.entries != live.entries || expected.files.len() != live.files.len() {
        return false;
    }
    expected.files.iter().all(|(rel_path, expected_bytes)| {
        live.files
            .get(rel_path)
            .is_some_and(|live_bytes| exact_bytes_same(live_bytes, expected_bytes))
    })
}

/// Compute a real snapshot-to-snapshot space waterfall.
///
/// Returns `Ok((true, None))` when fewer than two snapshots are supplied
/// (`history_insufficient = true`) so no growth is fabricated on first open.
/// With two or more snapshots, reconciles the first and last snapshot through
/// [`diff_local::space_timeline::compute_space_waterfall`] and returns
/// `Ok((false, Some(waterfall)))`. Snapshots must be ordered by ascending
/// `day_index`; an out-of-order pair returns an error string.
///
/// Requires the `directory` feature because it reuses the optional
/// `diff-local` timeline implementation.
#[cfg(feature = "directory")]
pub fn compute_waterfall_from_snapshots(
    snapshots: &[diff_local::space_timeline::TimedSnapshot],
) -> Result<(bool, Option<diff_local::space_timeline::SpaceWaterfall>), String> {
    if snapshots.len() < 2 {
        return Ok((true, None));
    }
    for pair in snapshots.windows(2) {
        if pair[0].day_index > pair[1].day_index {
            return Err(format!(
                "snapshots must be ordered by ascending day_index ({} after {})",
                pair[1].day_index, pair[0].day_index
            ));
        }
    }
    let first = snapshots
        .first()
        .ok_or_else(|| "snapshots must not be empty".to_string())?;
    let last = snapshots
        .last()
        .ok_or_else(|| "snapshots must not be empty".to_string())?;
    Ok((
        false,
        Some(diff_local::space_timeline::compute_space_waterfall(
            first, last,
        )),
    ))
}

/// Verify two byte slices are bit-for-bit identical through the SDK's exact
/// comparison kernel. Returns `true` only for a completed exact pair result
/// whose byte layer reports `Same` with complete coverage.
fn exact_bytes_same(left: &[u8], right: &[u8]) -> bool {
    let request = SdkRequest {
        format: None,
        request: CompareRequest::new(
            "desktop-organizer-exact-verify",
            "desktop-organizer-verify",
            CompareMode::Exact,
            SourceInput::new("left"),
            SourceInput::new("right"),
        ),
        input: CompareInput::Inline {
            left: ByteInput::bytes(left),
            right: ByteInput::bytes(right),
        },
    };
    let response = compare(&request);
    match &response.outcome {
        CompareOutcome::Pair { result } => {
            result.state == RunState::Completed
                && result.bytes.verdict == BytesVerdict::Same
                && result.coverage.bytes == CoverageState::Complete
        }
        #[cfg(feature = "directory")]
        CompareOutcome::Directory { .. } => false,
        CompareOutcome::Error { .. } => false,
    }
}

// ---------------------------------------------------------------------------
// Space flow: types
// ---------------------------------------------------------------------------

/// Caller-facing configuration for the first-run space cleanup flow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopSpaceConfig {
    /// Directory analyzed read-only by the flow.
    pub root: PathBuf,
    /// Directory that receives quarantined files and the undo journal.
    pub quarantine_root: PathBuf,
    /// Length of the recent-growth window in days (defaults to 7).
    pub window_days: u32,
    /// Files at or above this size in bytes are surfaced as large files.
    pub large_file_threshold_bytes: u64,
    /// Directory component names treated as caches (matched case-insensitively).
    pub cache_dir_names: Vec<String>,
    /// Reference time in Unix seconds used to evaluate the recent window.
    pub now_unix_seconds: i64,
    /// Relative paths marked keep (never reclaimed).
    pub keep_paths: Vec<String>,
    /// Relative paths excluded from reclaim.
    pub exclude_paths: Vec<String>,
    /// Relative path prefixes protected from reclaim.
    pub protected_prefixes: Vec<String>,
    /// Optional explicit path for the persisted long-term savings ledger JSON.
    /// Defaults to `<root>/.diffspan/savings_ledger.json` when `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub savings_ledger_path: Option<PathBuf>,
    /// Whether legacy quarantine journal records without a recorded `source_root`
    /// are allowed to match this workspace root. Defaults to `false` (fail-closed).
    #[serde(default)]
    pub allow_legacy_unscoped_journal: bool,
}

impl DesktopSpaceConfig {
    /// Build a configuration with the 7-day window, a 1 MiB large-file
    /// threshold, the default cache directory names and no user marks.
    pub fn new(root: PathBuf, quarantine_root: PathBuf, now_unix_seconds: i64) -> Self {
        Self {
            root,
            quarantine_root,
            window_days: DEFAULT_SPACE_WINDOW_DAYS,
            large_file_threshold_bytes: 1_048_576,
            cache_dir_names: crate::work_product_guard::default_agent_junk_dir_names(),
            now_unix_seconds,
            keep_paths: Vec::new(),
            exclude_paths: Vec::new(),
            protected_prefixes: Vec::new(),
            savings_ledger_path: None,
            allow_legacy_unscoped_journal: false,
        }
    }
}

/// Why a space candidate is blocked from quarantine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpaceBlockReason {
    /// The item is keep-marked or is the retained copy of a duplicate group.
    Keep,
    /// The item was explicitly excluded by the caller.
    Exclude,
    /// The item matches a caller-declared protected path prefix or is an
    /// auto-protected work product (model/ML/creative/experiment artifact).
    Protected,
}

impl SpaceBlockReason {
    /// Stable snake-case label of the block reason.
    pub const fn as_str(self) -> &'static str {
        match self {
            SpaceBlockReason::Keep => "keep",
            SpaceBlockReason::Exclude => "exclude",
            SpaceBlockReason::Protected => "protected",
        }
    }
}

/// Category that surfaced a space candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpaceCandidateKind {
    /// A duplicate copy beyond the retained copy of its duplicate group.
    DuplicateCopy,
    /// The retained copy of a duplicate group.
    RetainedCopy,
    /// A file inside a cache directory component.
    CacheFile,
}

impl SpaceCandidateKind {
    /// Stable snake-case label of the candidate kind.
    pub const fn as_str(self) -> &'static str {
        match self {
            SpaceCandidateKind::DuplicateCopy => "duplicate_copy",
            SpaceCandidateKind::RetainedCopy => "retained_copy",
            SpaceCandidateKind::CacheFile => "cache_file",
        }
    }
}

/// Lifecycle status of one space candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpaceCandidateStatus {
    /// The item is present at its original path and available.
    Available,
    /// The item was moved into the quarantine staging root.
    Quarantined,
    /// The item was restored from quarantine to its original path.
    Restored,
}

/// One item surfaced for review by the space drilldown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceCandidate {
    /// Path relative to the analysis root, slash-normalized.
    pub rel_path: String,
    /// Size in bytes at analysis time.
    pub bytes: u64,
    /// Categories that surfaced this item, sorted.
    pub kinds: Vec<SpaceCandidateKind>,
    /// Content revision recorded at analysis time.
    pub content_revision: ContentRevision,
    /// Why the item is blocked, when it is blocked.
    pub block_reason: Option<SpaceBlockReason>,
    /// Whether the item is reclaimable (not blocked by keep/exclude/protected).
    /// This capability is independent of the current lifecycle status.
    pub reclaimable: bool,
    /// Current lifecycle status of the item.
    pub status: SpaceCandidateStatus,
}

/// Net byte change of one path across the recent window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceDelta {
    /// Path relative to the analysis root (or a removed prior path).
    pub rel_path: String,
    /// Size recorded before the window (`0` for a new file).
    pub before_bytes: u64,
    /// Size observed now (`0` for a removed file).
    pub after_bytes: u64,
    /// Signed byte change (`after_bytes - before_bytes`).
    pub delta_bytes: i64,
    /// Last modification time in Unix seconds (`0` for a removed file).
    pub modified_unix_seconds: i64,
}

/// One large file surfaced by the drilldown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LargeFileItem {
    /// Path relative to the analysis root.
    pub rel_path: String,
    /// Size in bytes.
    pub bytes: u64,
    /// Last modification time in Unix seconds.
    pub modified_unix_seconds: i64,
    /// Whether the file belongs to a duplicate group.
    pub is_duplicate: bool,
    /// Whether the file lies inside a cache directory component.
    pub is_cache: bool,
    /// Block reason applied to this file, when any.
    pub block_reason: Option<SpaceBlockReason>,
}

/// One cache file surfaced by the drilldown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheItem {
    /// Path relative to the analysis root.
    pub rel_path: String,
    /// Size in bytes.
    pub bytes: u64,
    /// Directory component that matched a cache name.
    pub cache_component: String,
    /// Whether the file belongs to a duplicate group.
    pub is_duplicate: bool,
    /// Block reason applied to this file, when any.
    pub block_reason: Option<SpaceBlockReason>,
    /// Whether the file is reclaimable (not blocked).
    pub reclaimable: bool,
}

/// One group of files with identical content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateGroup {
    /// Content revision shared by every member.
    pub content_revision: ContentRevision,
    /// Size in bytes of each member.
    pub size_bytes: u64,
    /// Number of members in the group.
    pub member_count: usize,
    /// Retained member (the first member in sorted path order).
    pub retained: String,
    /// All member paths in sorted order.
    pub members: Vec<String>,
}

/// Complete read-only analysis produced by [`DesktopSpaceFlow::analyze`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceAnalysis {
    /// Schema version (`diff-sdk/desktop-space-flow/1`).
    pub schema_version: String,
    /// Analysis root.
    pub root: PathBuf,
    /// Recent-window length in days.
    pub window_days: u32,
    /// Number of regular files scanned.
    pub scanned_file_count: usize,
    /// Sum of sizes of all scanned files.
    pub total_scanned_bytes: u64,
    /// Whether no prior size snapshot was supplied for the recent window.
    ///
    /// When `true`, recent delta fields are zeroed rather than treating every
    /// recently modified file as newly created.
    #[serde(default)]
    pub history_insufficient: bool,
    /// Per-path recent deltas, ordered by path.
    pub deltas: Vec<SpaceDelta>,
    /// Sum of signed deltas across the recent window.
    pub recent_delta_bytes: i64,
    /// Sum of positive deltas across the recent window.
    pub recent_added_bytes: u64,
    /// Sum of magnitude of negative deltas across the recent window.
    pub recent_removed_bytes: u64,
    /// Large files at or above the configured threshold, largest first.
    pub large_files: Vec<LargeFileItem>,
    /// Cache files, ordered by path.
    pub caches: Vec<CacheItem>,
    /// Duplicate groups with two or more members, ordered by retained path.
    pub duplicate_groups: Vec<DuplicateGroup>,
    /// All reclaimable candidates (duplicate copies and cache files),
    /// including blocked entries and retained copies, ordered by path.
    pub candidates: Vec<SpaceCandidate>,
    /// Lower bound of the reclaimable range: bytes of unblocked duplicate
    /// copies (deduplication alone, without cache deletion).
    pub reclaimable_min_bytes: u64,
    /// Upper bound of the reclaimable range: bytes of every unblocked
    /// candidate (duplicate copies plus cache files).
    pub reclaimable_max_bytes: u64,
    /// Directory cleanup audits for candidate cache directories.
    #[serde(default)]
    pub directory_audits: Vec<crate::work_product_guard::DirectoryCleanupAudit>,
}

/// One item included in a prepared quarantine plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantinePlanItem {
    /// Path relative to the analysis root.
    pub rel_path: String,
    /// Size in bytes at analysis time.
    pub bytes: u64,
    /// Content revision at analysis time.
    pub content_revision: ContentRevision,
}

/// Digest-bound preview of a pending quarantine; preparing it writes nothing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantinePlan {
    /// Digest binding the exact selected item set.
    pub manifest_digest: ContentRevision,
    /// Items that would be quarantined, ordered by path.
    pub items: Vec<QuarantinePlanItem>,
    /// Total bytes that would be quarantined.
    pub total_bytes: u64,
}

/// Normalize a workspace root string into a stable comparison key.
fn canonical_root_key_from_str(raw: &str) -> String {
    let mut key = raw.to_string();
    for prefix in ["\\\\?\\UNC\\", "//?/UNC/"] {
        if let Some(rest) = key.strip_prefix(prefix) {
            key = format!("//{rest}");
            break;
        }
    }
    if !key.starts_with("//") {
        for prefix in ["\\\\?\\", "//?/"] {
            if let Some(rest) = key.strip_prefix(prefix) {
                key = rest.to_owned();
                break;
            }
        }
    }
    let mut normalized = key.replace('\\', "/");
    while normalized.len() > 1 && normalized.ends_with('/') {
        let preserve = normalized.len() == 3
            && normalized.as_bytes()[1] == b':'
            && normalized.as_bytes()[2] == b'/';
        if preserve {
            break;
        }
        normalized.pop();
    }
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    {
        normalized = normalized.to_lowercase();
    }
    normalized
}

/// Canonicalize `path` when possible and return its stable root comparison key.
fn canonical_root_key(path: &Path) -> String {
    let canon = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    canonical_root_key_from_str(&canon.to_string_lossy())
}

/// Return whether `meta` describes an OS cloud placeholder or dataless file.
#[cfg(target_os = "windows")]
fn is_cloud_placeholder_meta(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x0004_0000;
    const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;
    const FILE_ATTRIBUTE_OFFLINE: u32 = 0x0000_1000;
    let mask = FILE_ATTRIBUTE_RECALL_ON_OPEN
        | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
        | FILE_ATTRIBUTE_OFFLINE;
    !meta.is_dir() && (meta.file_attributes() & mask) != 0
}

/// Return whether `meta` describes an OS cloud placeholder or dataless file.
#[cfg(target_os = "macos")]
fn is_cloud_placeholder_meta(meta: &fs::Metadata) -> bool {
    use std::os::macos::fs::MetadataExt;
    const SF_DATALESS: u32 = 0x4000_0000;
    meta.is_file() && (meta.st_flags() & SF_DATALESS) != 0
}

/// Return whether `meta` describes an OS cloud placeholder or dataless file.
#[cfg(all(unix, not(target_os = "macos")))]
fn is_cloud_placeholder_meta(_meta: &fs::Metadata) -> bool {
    false
}

/// Return whether `meta` describes an OS cloud placeholder or dataless file.
#[cfg(not(any(unix, target_os = "windows")))]
fn is_cloud_placeholder_meta(_meta: &fs::Metadata) -> bool {
    false
}

/// Build a unique sibling path used to park an authorized overwrite target.
fn unique_backup_path(destination: &Path, cancelled: bool) -> Result<PathBuf, DesktopSpaceError> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    const MAX_BACKUP_ATTEMPTS: usize = 64;
    let parent = destination.parent().unwrap_or_else(|| Path::new("."));
    let file_name = destination
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "restore".to_string());
    let pid = std::process::id();
    for _ in 0..MAX_BACKUP_ATTEMPTS {
        if cancelled {
            return Err(DesktopSpaceError::Cancelled);
        }
        let sequence = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or_default();
        let candidate_name = format!(".{file_name}.ds-restore-backup-{pid}-{nanos}-{sequence}");
        if candidate_name.len() > 255 {
            return Err(DesktopSpaceError::Io(format!(
                "backup filename exceeds 255-byte limit for {file_name}"
            )));
        }
        let candidate = parent.join(&candidate_name);
        match fs::symlink_metadata(&candidate) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(candidate),
            Ok(_) => continue,
            Err(error) => {
                return Err(DesktopSpaceError::Io(format!(
                    "probe restore backup for {file_name}: {error}"
                )));
            }
        }
    }
    Err(DesktopSpaceError::Io(format!(
        "exhausted {MAX_BACKUP_ATTEMPTS} restore backup filename attempts for {file_name}"
    )))
}

/// Restore a parked overwrite backup after a failed restore attempt.
fn restore_backup(backup: &Path, destination: &Path) -> Result<(), String> {
    if let Err(error) = fs::remove_file(destination) {
        if error.kind() != std::io::ErrorKind::NotFound {
            return Err(format!("remove partial target before rollback: {error}"));
        }
    }
    move_file(backup, destination)
}

/// Redacted basename label for a backup path, never exposing host directories.
fn backup_file_label(backup: &Path) -> String {
    backup
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "<backup>".to_string())
}

/// One durable quarantine journal record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineJournalRecord {
    /// Original path relative to the analysis root.
    pub rel_path: String,
    /// Path relative to the quarantine items directory.
    pub quarantine_rel: String,
    /// Size in bytes.
    pub bytes: u64,
    /// Content revision recorded when the file was quarantined. `None` for
    /// legacy journal records that lacked an original revision proof.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_revision: Option<ContentRevision>,
    /// Whether the record has been undone.
    pub undone: bool,
    /// Directory tree manifest recorded for directory quarantine records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tree_manifest: Option<Vec<QuarantineTreeEntry>>,
    /// Destination path recorded when an item is restored so verification
    /// survives process restarts (including alternate-root restores).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restored_to: Option<String>,
    /// Whether the quarantined item was explicitly confirmed and permanently
    /// purged from staging.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub purged: bool,
    /// Normalized canonical root key of the workspace this record belongs to.
    /// `None` for legacy records created before per-root journal isolation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_root: Option<String>,
}

/// One item moved into quarantine by a confirmed execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantinedItem {
    /// Original path relative to the analysis root.
    pub rel_path: String,
    /// Path relative to the quarantine items directory.
    pub quarantine_rel: String,
    /// Size in bytes.
    pub bytes: u64,
    /// Content revision before the move.
    pub original_revision: ContentRevision,
}

/// Result of a confirmed quarantine execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineReport {
    /// Digest that authorized the execution.
    pub manifest_digest: ContentRevision,
    /// Per-item quarantine outcomes, ordered by path.
    pub quarantined: Vec<QuarantinedItem>,
    /// Total bytes moved into quarantine.
    pub total_bytes: u64,
    /// Path of the durable journal file.
    pub journal_path: PathBuf,
}

/// One item restored by an undo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoredItem {
    /// Path relative to the analysis root.
    pub rel_path: String,
    /// Bytes restored.
    pub bytes: u64,
    /// Whether the restored bytes were verified bit-for-bit.
    pub verified: bool,
}

/// Result of a byte-exact undo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UndoReport {
    /// Per-item restore outcomes, ordered by path.
    pub restored: Vec<RestoredItem>,
    /// Total bytes restored.
    pub total_bytes: u64,
    /// Whether every restored item passed bitwise verification.
    pub all_verified: bool,
}

/// UI-facing summary totals for the space drilldown.
///
/// Every total is computed from the per-item arrays in [`SpaceExport`], so the
/// summary can never disagree with the items the UI renders.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceUiSummary {
    /// Number of scanned files.
    pub scanned_file_count: usize,
    /// Sum of scanned file sizes.
    pub total_scanned_bytes: u64,
    /// Number of recent delta entries.
    pub recent_delta_count: usize,
    /// Sum of signed recent deltas.
    pub recent_delta_bytes: i64,
    /// Sum of positive recent deltas.
    pub recent_added_bytes: u64,
    /// Sum of negative recent delta magnitudes.
    pub recent_removed_bytes: u64,
    /// Number of large files.
    pub large_file_count: usize,
    /// Sum of large file sizes.
    pub large_file_bytes: u64,
    /// Number of cache files.
    pub cache_count: usize,
    /// Sum of cache file sizes.
    pub cache_bytes: u64,
    /// Number of duplicate groups.
    pub duplicate_group_count: usize,
    /// Sum of members across duplicate groups.
    pub duplicate_member_count: usize,
    /// Number of candidate items.
    pub candidate_count: usize,
    /// Number of reclaimable candidates.
    pub reclaimable_count: usize,
    /// Sum of sizes of reclaimable candidates.
    pub reclaimable_bytes: u64,
    /// Number of blocked candidates.
    pub blocked_count: usize,
    /// Sum of sizes of blocked candidates.
    pub blocked_bytes: u64,
    /// Number of candidates blocked with reason `keep`.
    pub kept_count: usize,
    /// Sum of sizes of candidates blocked with reason `keep`.
    pub kept_bytes: u64,
    /// Number of candidates blocked with reason `exclude`.
    pub excluded_count: usize,
    /// Sum of sizes of candidates blocked with reason `exclude`.
    pub excluded_bytes: u64,
    /// Number of candidates blocked with reason `protected`.
    pub protected_count: usize,
    /// Sum of sizes of candidates blocked with reason `protected`.
    pub protected_bytes: u64,
    /// Number of candidates currently selectable (reclaimable and available).
    pub selectable_count: usize,
    /// Sum of sizes of currently selectable candidates.
    pub selectable_bytes: u64,
    /// Number of candidates currently quarantined.
    pub quarantined_count: usize,
    /// Sum of sizes of currently quarantined candidates.
    pub quarantined_bytes: u64,
    /// Lower bound of the reclaimable range.
    pub reclaimable_min_bytes: u64,
    /// Upper bound of the reclaimable range.
    pub reclaimable_max_bytes: u64,
}

/// Serializable export of the space flow with matching UI summary totals.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceExport {
    /// Schema version (`diff-sdk/desktop-space-flow/1`).
    pub schema_version: String,
    /// Recent-window length in days.
    pub window_days: u32,
    /// UI summary totals derived from the per-item arrays.
    pub ui_summary: SpaceUiSummary,
    /// Recent delta items.
    pub deltas: Vec<SpaceDelta>,
    /// Large file items.
    pub large_files: Vec<LargeFileItem>,
    /// Cache file items.
    pub caches: Vec<CacheItem>,
    /// Duplicate groups.
    pub duplicate_groups: Vec<DuplicateGroup>,
    /// Candidate items with their current statuses.
    pub candidates: Vec<SpaceCandidate>,
    /// Durable quarantine journal records.
    pub quarantine_journal: Vec<QuarantineJournalRecord>,
    /// Directory cleanup audits for candidate cache directories.
    #[serde(default)]
    pub directory_audits: Vec<crate::work_product_guard::DirectoryCleanupAudit>,
}

/// Structured failure raised by [`DesktopSpaceFlow`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DesktopSpaceError {
    /// Filesystem access failed (message carries context).
    Io(String),
    /// No analysis has been run yet.
    NotAnalyzed,
    /// No candidate exists at the requested path.
    NotCandidate(String),
    /// The candidate is blocked from quarantine for the stated reason.
    Blocked {
        /// Path relative to the analysis root.
        rel_path: String,
        /// Reason the candidate is blocked.
        reason: SpaceBlockReason,
    },
    /// The candidate is quarantined or already restored and not selectable.
    AlreadyQuarantined(String),
    /// The flow is cancelled.
    Cancelled,
    /// No reclaimable candidates were selected.
    NoSelection,
    /// No quarantine plan has been prepared.
    NoPlanPrepared,
    /// The confirmation digest does not match the prepared plan.
    ManifestMismatch,
    /// A selected file drifted since analysis.
    StaleCandidate(String),
    /// The quarantine destination is already occupied.
    DestinationOccupied(String),
    /// Nothing is available to undo.
    NothingToUndo,
    /// The restore target is already occupied.
    RestoreTargetOccupied(String),
    /// A path escapes the analysis, quarantine or restore root.
    PathEscapesRoot(String),
    /// Byte-exact verification failed.
    VerificationFailed(String),
    /// The staged files were physically purged and recorded in the quarantine
    /// journal, but persisting the long-term savings ledger failed. The full
    /// [`crate::cleanup_quarantine::PurgeReceipt`] is preserved so callers
    /// never lose the deleted-file manifest or byte metrics.
    LedgerWriteFailed {
        /// Completed purge receipt for the files already removed from disk.
        receipt: Box<crate::cleanup_quarantine::PurgeReceipt>,
        /// Underlying savings ledger I/O or serialization failure.
        error: String,
    },
}

impl fmt::Display for DesktopSpaceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DesktopSpaceError::Io(message) => write!(f, "space flow I/O failed: {message}"),
            DesktopSpaceError::NotAnalyzed => write!(f, "space analysis has not been run yet"),
            DesktopSpaceError::NotCandidate(path) => write!(f, "`{path}` is not a space candidate"),
            DesktopSpaceError::Blocked { rel_path, reason } => {
                write!(f, "candidate `{rel_path}` is blocked ({})", reason.as_str())
            }
            DesktopSpaceError::AlreadyQuarantined(path) => {
                write!(f, "candidate `{path}` is not available for selection")
            }
            DesktopSpaceError::Cancelled => write!(f, "space flow is cancelled"),
            DesktopSpaceError::NoSelection => write!(f, "no reclaimable candidates are selected"),
            DesktopSpaceError::NoPlanPrepared => {
                write!(f, "no quarantine plan has been prepared")
            }
            DesktopSpaceError::ManifestMismatch => {
                write!(f, "confirmation digest does not match the prepared plan")
            }
            DesktopSpaceError::StaleCandidate(path) => {
                write!(f, "candidate `{path}` changed since analysis")
            }
            DesktopSpaceError::DestinationOccupied(path) => {
                write!(f, "quarantine destination for `{path}` is already occupied")
            }
            DesktopSpaceError::NothingToUndo => {
                write!(f, "no quarantined items are available to undo")
            }
            DesktopSpaceError::RestoreTargetOccupied(path) => {
                write!(f, "restore target `{path}` is already occupied")
            }
            DesktopSpaceError::PathEscapesRoot(path) => {
                write!(f, "`{path}` escapes the allowed root")
            }
            DesktopSpaceError::VerificationFailed(path) => {
                write!(f, "byte-exact verification failed for `{path}`")
            }
            DesktopSpaceError::LedgerWriteFailed { receipt, error } => {
                write!(
                    f,
                    "purge completed ({} item(s), {} bytes) but savings ledger write failed: {error}",
                    receipt.purged.len(),
                    receipt.total_bytes
                )
            }
        }
    }
}

impl std::error::Error for DesktopSpaceError {}

// ---------------------------------------------------------------------------
// Space flow: internals
// ---------------------------------------------------------------------------

/// One regular file observed during the read-only scan.
#[derive(Debug, Clone)]
struct ScannedFile {
    /// Path relative to the analysis root, slash-normalized.
    rel_path: String,
    /// Size in bytes from metadata.
    bytes: u64,
    /// Last modification time in Unix seconds.
    modified_unix_seconds: i64,
    /// Content revision computed from the file bytes.
    content_revision: ContentRevision,
}

/// Durable quarantine journal persisted inside the quarantine root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct QuarantineJournal {
    /// Schema version tag.
    schema_version: String,
    /// Records in execution order.
    records: Vec<QuarantineJournalRecord>,
}

/// Digest-bound plan awaiting explicit confirmation.
#[derive(Debug, Clone)]
struct PendingQuarantine {
    /// Digest binding the selected item set.
    manifest_digest: ContentRevision,
    /// Selected items, sorted by path.
    items: Vec<QuarantinePlanItem>,
}

/// Pre-validated restore work item for undo execution.
#[derive(Debug, Clone)]
struct PendingRestore {
    /// Index of the journal record being restored.
    record_index: usize,
    /// Original relative path.
    rel_path: String,
    /// Journaled byte size.
    bytes: u64,
    /// Journaled pre-quarantine content revision.
    original_revision: ContentRevision,
    /// Staged path inside the quarantine items directory.
    staged: PathBuf,
    /// Destination path in the original or alternate root.
    destination: PathBuf,
    /// Whether the staged item is a directory tree.
    is_dir: bool,
    /// Pre-loaded staged bytes for regular files.
    staged_bytes: Option<Vec<u8>>,
    /// Pre-move staged tree snapshot for directories.
    staged_tree: Option<TreeSnapshot>,
    /// Live occupied-target revision authorized for replacement, when any.
    authorized_replace_revision: Option<ContentRevision>,
}

/// Pre-validated quarantine work item captured before any filesystem write.
enum PreparedQuarantine {
    /// Regular file whose bytes matched the plan revision.
    File {
        /// Plan item being quarantined.
        item: QuarantinePlanItem,
        /// Exact bytes read during pre-validation.
        bytes: Vec<u8>,
    },
    /// Directory tree whose manifest and total bytes matched the plan.
    Directory {
        /// Plan item being quarantined.
        item: QuarantinePlanItem,
        /// Pre-move tree snapshot verified against the plan.
        snapshot: TreeSnapshot,
    },
}

/// Scan `root` read-only for regular files, skipping anything under
/// `quarantine_root`.
fn scan_root(root: &Path, quarantine_root: &Path) -> Result<Vec<ScannedFile>, DesktopSpaceError> {
    if !root.is_dir() {
        return Err(DesktopSpaceError::Io(format!(
            "analysis root {} is not a directory",
            root.display()
        )));
    }
    let mut files: Vec<ScannedFile> = Vec::new();
    let mut visited: HashSet<PathBuf> = HashSet::new();
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    while let Some((directory, depth)) = stack.pop() {
        if depth > MAX_WALK_DEPTH {
            continue;
        }
        let identity = fs::canonicalize(&directory).unwrap_or_else(|_| directory.clone());
        if !visited.insert(identity) {
            continue;
        }
        let read = fs::read_dir(&directory).map_err(|error| {
            DesktopSpaceError::Io(format!("read_dir {}: {error}", directory.display()))
        })?;
        for entry in read {
            let entry =
                entry.map_err(|error| DesktopSpaceError::Io(format!("read_dir entry: {error}")))?;
            if entry
                .file_name()
                .to_string_lossy()
                .eq_ignore_ascii_case(".git")
            {
                continue;
            }
            let path = entry.path();
            if path.starts_with(quarantine_root) {
                continue;
            }
            if path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.eq_ignore_ascii_case(".git"))
            {
                continue;
            }
            let metadata = fs::symlink_metadata(&path).map_err(|error| {
                DesktopSpaceError::Io(format!("metadata {}: {error}", path.display()))
            })?;
            if is_symlink_or_reparse(&metadata) {
                continue;
            }
            if metadata.is_dir() {
                if depth < MAX_WALK_DEPTH {
                    stack.push((path, depth + 1));
                }
                continue;
            }
            if !metadata.is_file() {
                continue;
            }
            let relative = path.strip_prefix(root).map_err(|error| {
                DesktopSpaceError::Io(format!("strip_prefix {}: {error}", path.display()))
            })?;
            let rel_path = canonical_rel_string(relative);
            if rel_path.is_empty() {
                continue;
            }
            let modified_unix_seconds = metadata
                .modified()
                .ok()
                .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
                .map(|duration| i64::try_from(duration.as_secs()).unwrap_or(i64::MAX))
                .unwrap_or(0);
            let raw = fs::read(&path).map_err(|error| {
                DesktopSpaceError::Io(format!("read {}: {error}", path.display()))
            })?;
            files.push(ScannedFile {
                rel_path,
                bytes: metadata.len(),
                modified_unix_seconds,
                content_revision: ContentRevision::of_bytes(&raw),
            });
        }
    }
    files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    Ok(files)
}

/// Return the first directory component of `rel_path` matching a cache name
/// (compared case-insensitively), or `None`.
fn cache_component_for(rel_path: &str, cache_names: &BTreeSet<String>) -> Option<String> {
    let mut parts: Vec<&str> = rel_path.split('/').collect();
    if parts.len() <= 1 {
        return None;
    }
    parts.pop();
    for part in parts {
        if cache_names.contains(&part.to_ascii_lowercase()) {
            return Some(part.to_string());
        }
    }
    if !cache_names.is_empty() {
        return crate::work_product_guard::matching_agent_junk_pattern_or_pair(rel_path);
    }
    None
}

/// Top-most parent directory of `rel_path` that looks like a named cache,
/// dynamic staging directory, or agent junk directory pair.
fn candidate_cache_dir_for(rel_path: &str, cache_names: &BTreeSet<String>) -> Option<String> {
    let mut parents: Vec<&str> = rel_path.split('/').collect();
    if parents.len() <= 1 {
        return None;
    }
    parents.pop();
    for (idx, part) in parents.iter().enumerate() {
        let lower = part.to_ascii_lowercase();
        if cache_names.contains(&lower) {
            return Some(parents[..=idx].join("/"));
        }
    }
    if cache_names.is_empty() {
        return None;
    }
    for (idx, part) in parents.iter().enumerate() {
        let lower = part.to_ascii_lowercase();
        if lower.ends_with("-staging")
            || lower.ends_with("-unpacked")
            || lower.starts_with("extract-")
            || lower.starts_with("test-sandbox-")
        {
            return Some(parents[..=idx].join("/"));
        }
    }
    for idx in 0..parents.len().saturating_sub(1) {
        if crate::work_product_guard::is_agent_junk_dir_pair(parents[idx], parents[idx + 1]) {
            return Some(parents[..=idx + 1].join("/"));
        }
    }
    None
}

/// Apply block-reason precedence: auto-protected work products, then
/// protected prefix, then keep (user-marked or retained duplicate copy), then
/// explicit exclude.
fn block_reason_for(
    rel_path: &str,
    keep: &BTreeSet<String>,
    exclude: &BTreeSet<String>,
    protected: &BTreeSet<String>,
    retained: &BTreeSet<String>,
) -> Option<SpaceBlockReason> {
    if is_protected_work_product_rel_path(rel_path) {
        return Some(SpaceBlockReason::Protected);
    }
    if protected
        .iter()
        .any(|prefix| is_under_prefix(rel_path, prefix))
    {
        return Some(SpaceBlockReason::Protected);
    }
    if keep.contains(rel_path) || retained.contains(rel_path) {
        return Some(SpaceBlockReason::Keep);
    }
    if exclude.contains(rel_path) {
        return Some(SpaceBlockReason::Exclude);
    }
    None
}

/// Canonical manifest digest binding a quarantine item set.
fn quarantine_manifest_digest(schema: &str, items: &[QuarantinePlanItem]) -> ContentRevision {
    let mut stream: Vec<u8> = Vec::new();
    stream.extend_from_slice(schema.as_bytes());
    stream.push(0);
    for item in items {
        stream.extend_from_slice(item.rel_path.as_bytes());
        stream.push(0);
        stream.extend_from_slice(&item.bytes.to_le_bytes());
        stream.push(0);
        stream.extend_from_slice(item.content_revision.as_str().as_bytes());
        stream.push(0);
    }
    ContentRevision::of_bytes(&stream)
}

/// Derive UI summary totals strictly from the per-item arrays of an analysis.
fn build_ui_summary(analysis: &SpaceAnalysis) -> SpaceUiSummary {
    let large_file_count = analysis.large_files.len();
    let large_file_bytes: u64 = analysis.large_files.iter().map(|item| item.bytes).sum();
    let cache_count = analysis.caches.len();
    let cache_bytes: u64 = analysis.caches.iter().map(|item| item.bytes).sum();
    let duplicate_group_count = analysis.duplicate_groups.len();
    let duplicate_member_count: usize = analysis
        .duplicate_groups
        .iter()
        .map(|group| group.members.len())
        .sum();
    let candidate_count = analysis.candidates.len();
    let reclaimable_count = analysis
        .candidates
        .iter()
        .filter(|candidate| candidate.reclaimable)
        .count();
    let reclaimable_bytes: u64 = analysis
        .candidates
        .iter()
        .filter(|candidate| candidate.reclaimable)
        .map(|candidate| candidate.bytes)
        .sum();
    let blocked_count = candidate_count.saturating_sub(reclaimable_count);
    let blocked_bytes: u64 = analysis
        .candidates
        .iter()
        .filter(|candidate| !candidate.reclaimable)
        .map(|candidate| candidate.bytes)
        .sum();
    let kept_count = analysis
        .candidates
        .iter()
        .filter(|candidate| candidate.block_reason == Some(SpaceBlockReason::Keep))
        .count();
    let kept_bytes: u64 = analysis
        .candidates
        .iter()
        .filter(|candidate| candidate.block_reason == Some(SpaceBlockReason::Keep))
        .map(|candidate| candidate.bytes)
        .sum();
    let excluded_count = analysis
        .candidates
        .iter()
        .filter(|candidate| candidate.block_reason == Some(SpaceBlockReason::Exclude))
        .count();
    let excluded_bytes: u64 = analysis
        .candidates
        .iter()
        .filter(|candidate| candidate.block_reason == Some(SpaceBlockReason::Exclude))
        .map(|candidate| candidate.bytes)
        .sum();
    let protected_count = analysis
        .candidates
        .iter()
        .filter(|candidate| candidate.block_reason == Some(SpaceBlockReason::Protected))
        .count();
    let protected_bytes: u64 = analysis
        .candidates
        .iter()
        .filter(|candidate| candidate.block_reason == Some(SpaceBlockReason::Protected))
        .map(|candidate| candidate.bytes)
        .sum();
    let selectable_count = analysis
        .candidates
        .iter()
        .filter(|candidate| {
            candidate.reclaimable && candidate.status == SpaceCandidateStatus::Available
        })
        .count();
    let selectable_bytes: u64 = analysis
        .candidates
        .iter()
        .filter(|candidate| {
            candidate.reclaimable && candidate.status == SpaceCandidateStatus::Available
        })
        .map(|candidate| candidate.bytes)
        .sum();
    let quarantined_count = analysis
        .candidates
        .iter()
        .filter(|candidate| candidate.status == SpaceCandidateStatus::Quarantined)
        .count();
    let quarantined_bytes: u64 = analysis
        .candidates
        .iter()
        .filter(|candidate| candidate.status == SpaceCandidateStatus::Quarantined)
        .map(|candidate| candidate.bytes)
        .sum();

    SpaceUiSummary {
        scanned_file_count: analysis.scanned_file_count,
        total_scanned_bytes: analysis.total_scanned_bytes,
        recent_delta_count: analysis.deltas.len(),
        recent_delta_bytes: analysis.recent_delta_bytes,
        recent_added_bytes: analysis.recent_added_bytes,
        recent_removed_bytes: analysis.recent_removed_bytes,
        large_file_count,
        large_file_bytes,
        cache_count,
        cache_bytes,
        duplicate_group_count,
        duplicate_member_count,
        candidate_count,
        reclaimable_count,
        reclaimable_bytes,
        blocked_count,
        blocked_bytes,
        kept_count,
        kept_bytes,
        excluded_count,
        excluded_bytes,
        protected_count,
        protected_bytes,
        selectable_count,
        selectable_bytes,
        quarantined_count,
        quarantined_bytes,
        reclaimable_min_bytes: analysis.reclaimable_min_bytes,
        reclaimable_max_bytes: analysis.reclaimable_max_bytes,
    }
}

// ---------------------------------------------------------------------------
// Space flow: controller
// ---------------------------------------------------------------------------

/// First-run space cleanup controller.
///
/// `open` and `analyze` are read-only. Only
/// [`confirm_quarantine`](DesktopSpaceFlow::confirm_quarantine) and
/// [`undo_last_quarantine`](DesktopSpaceFlow::undo_last_quarantine) touch the
/// filesystem; [`cancel`](DesktopSpaceFlow::cancel) and
/// [`prepare_quarantine`](DesktopSpaceFlow::prepare_quarantine) perform zero
/// writes.
#[derive(Debug, Clone)]
pub struct DesktopSpaceFlow {
    /// Caller configuration.
    config: DesktopSpaceConfig,
    /// Read-only scan snapshot.
    files: Vec<ScannedFile>,
    /// Latest analysis.
    analysis: Option<SpaceAnalysis>,
    /// Paths selected for quarantine.
    selection: BTreeSet<String>,
    /// Directory cleanup audits captured for audited directory selections.
    selected_directory_audits: BTreeMap<String, crate::work_product_guard::DirectoryCleanupAudit>,
    /// Digest-bound plan awaiting confirmation.
    pending_plan: Option<PendingQuarantine>,
    /// Durable quarantine journal.
    journal: QuarantineJournal,
    /// Pre-move byte snapshots used for exact undo verification.
    quarantine_snapshots: BTreeMap<String, Vec<u8>>,
    /// Pre-move directory tree snapshots keyed by original relative path.
    quarantine_tree_snapshots: BTreeMap<String, TreeSnapshot>,
    /// Post-restore byte snapshots retained for verification.
    restored_snapshots: BTreeMap<String, Vec<u8>>,
    /// Post-restore directory tree snapshots retained for verification.
    restored_tree_snapshots: BTreeMap<String, TreeSnapshot>,
    /// Destination path used by the last restore of each relative path.
    restored_destinations: BTreeMap<String, PathBuf>,
    /// Journal records that belong to `config.root` only.
    scoped_records: Vec<QuarantineJournalRecord>,
    /// Cancellation flag.
    cancelled: bool,
}

impl DesktopSpaceFlow {
    /// Open the flow over `config.root` without writing anything.
    ///
    /// An existing quarantine journal under `config.quarantine_root` is loaded
    /// read-only when present.
    ///
    /// # Errors
    ///
    /// Returns [`DesktopSpaceError::Io`] when the root cannot be scanned or an
    /// existing journal cannot be decoded.
    pub fn open(config: DesktopSpaceConfig) -> Result<Self, DesktopSpaceError> {
        let files = scan_root(&config.root, &config.quarantine_root)?;
        let journal_path = config
            .quarantine_root
            .join(QUARANTINE_JOURNAL_DIR)
            .join(QUARANTINE_JOURNAL_FILE);
        let journal = if journal_path.exists() {
            let raw = fs::read_to_string(&journal_path).map_err(|error| {
                DesktopSpaceError::Io(format!("read journal {}: {error}", journal_path.display()))
            })?;
            serde_json::from_str::<QuarantineJournal>(&raw).map_err(|error| {
                DesktopSpaceError::Io(format!(
                    "decode quarantine journal {}: {error}",
                    journal_path.display()
                ))
            })?
        } else {
            QuarantineJournal {
                schema_version: DESKTOP_SPACE_SCHEMA_VERSION.to_string(),
                records: Vec::new(),
            }
        };
        let current_root_key = canonical_root_key(&config.root);
        let record_belongs = |record: &QuarantineJournalRecord| -> bool {
            match &record.source_root {
                None => config.allow_legacy_unscoped_journal,
                Some(root_key) => canonical_root_key_from_str(root_key) == current_root_key,
            }
        };
        let scoped_records: Vec<QuarantineJournalRecord> = journal
            .records
            .iter()
            .filter(|record| record_belongs(record))
            .cloned()
            .collect();
        let mut restored_destinations: BTreeMap<String, std::path::PathBuf> = BTreeMap::new();
        for record in &journal.records {
            if !record_belongs(record) {
                continue;
            }
            if record.undone && !record.purged {
                if let Some(dest) = &record.restored_to {
                    restored_destinations
                        .insert(record.rel_path.clone(), std::path::PathBuf::from(dest));
                }
            }
        }
        Ok(Self {
            config,
            files,
            analysis: None,
            selection: BTreeSet::new(),
            selected_directory_audits: BTreeMap::new(),
            pending_plan: None,
            journal,
            scoped_records,
            quarantine_snapshots: BTreeMap::new(),
            quarantine_tree_snapshots: BTreeMap::new(),
            restored_snapshots: BTreeMap::new(),
            restored_tree_snapshots: BTreeMap::new(),
            restored_destinations,
            cancelled: false,
        })
    }

    /// Run the read-only drilldown, computing recent deltas against an
    /// optional prior size snapshot, large files, caches, duplicate groups,
    /// block reasons and the reclaimable byte range.
    ///
    /// The caller's selection and any prepared plan are cleared and the
    /// cancelled state is reset; no filesystem writes occur.
    ///
    /// # Errors
    ///
    /// Returns [`DesktopSpaceError::Io`] if reading a filesystem entry fails.
    pub fn analyze(
        &mut self,
        prior_sizes: Option<&BTreeMap<String, u64>>,
    ) -> Result<SpaceAnalysis, DesktopSpaceError> {
        self.cancelled = false;
        self.selection.clear();
        self.selected_directory_audits.clear();
        self.pending_plan = None;

        let keep_set = normalized_rel_set(&self.config.keep_paths);
        let exclude_set = normalized_rel_set(&self.config.exclude_paths);
        let protected_set = normalized_rel_set(&self.config.protected_prefixes);
        let cache_names: BTreeSet<String> = self
            .config
            .cache_dir_names
            .iter()
            .map(|name| name.to_ascii_lowercase())
            .collect();

        // Duplicate groups keyed by content revision.
        let mut by_revision: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (index, file) in self.files.iter().enumerate() {
            by_revision
                .entry(file.content_revision.as_str().to_string())
                .or_default()
                .push(index);
        }
        let mut duplicate_groups: Vec<DuplicateGroup> = Vec::new();
        let mut retained_set: BTreeSet<String> = BTreeSet::new();
        let mut duplicate_members: BTreeSet<String> = BTreeSet::new();
        for indices in by_revision.values() {
            if indices.len() < 2 {
                continue;
            }
            let mut members: Vec<String> = indices
                .iter()
                .map(|&index| self.files[index].rel_path.clone())
                .collect();
            members.sort();
            let retained = members[0].clone();
            retained_set.insert(retained.clone());
            for member in &members {
                duplicate_members.insert(member.clone());
            }
            duplicate_groups.push(DuplicateGroup {
                content_revision: self.files[indices[0]].content_revision.clone(),
                size_bytes: self.files[indices[0]].bytes,
                member_count: members.len(),
                retained,
                members,
            });
        }
        duplicate_groups.sort_by(|a, b| a.retained.cmp(&b.retained));

        // Cache components.
        let mut cache_component_by_path: BTreeMap<String, String> = BTreeMap::new();
        for file in &self.files {
            if let Some(component) = cache_component_for(&file.rel_path, &cache_names) {
                cache_component_by_path.insert(file.rel_path.clone(), component);
            }
        }

        // Large files.
        let mut large_files: Vec<LargeFileItem> = Vec::new();
        for file in &self.files {
            if file.bytes >= self.config.large_file_threshold_bytes {
                let block_reason = block_reason_for(
                    &file.rel_path,
                    &keep_set,
                    &exclude_set,
                    &protected_set,
                    &retained_set,
                );
                large_files.push(LargeFileItem {
                    rel_path: file.rel_path.clone(),
                    bytes: file.bytes,
                    modified_unix_seconds: file.modified_unix_seconds,
                    is_duplicate: duplicate_members.contains(&file.rel_path),
                    is_cache: cache_component_by_path.contains_key(&file.rel_path),
                    block_reason,
                });
            }
        }
        large_files.sort_by(|a, b| {
            b.bytes
                .cmp(&a.bytes)
                .then_with(|| a.rel_path.cmp(&b.rel_path))
        });

        // Cache files.
        let mut caches: Vec<CacheItem> = Vec::new();
        for file in &self.files {
            if let Some(component) = cache_component_by_path.get(&file.rel_path) {
                let block_reason = block_reason_for(
                    &file.rel_path,
                    &keep_set,
                    &exclude_set,
                    &protected_set,
                    &retained_set,
                );
                caches.push(CacheItem {
                    rel_path: file.rel_path.clone(),
                    bytes: file.bytes,
                    cache_component: component.clone(),
                    is_duplicate: duplicate_members.contains(&file.rel_path),
                    block_reason,
                    reclaimable: block_reason.is_none(),
                });
            }
        }

        // Candidates: duplicate copies (including retained copies, which stay
        // surfaced with a `keep` block reason) and cache files.
        let mut candidates: Vec<SpaceCandidate> = Vec::new();
        for file in &self.files {
            let mut kinds: Vec<SpaceCandidateKind> = Vec::new();
            if retained_set.contains(&file.rel_path) {
                kinds.push(SpaceCandidateKind::RetainedCopy);
            } else if duplicate_members.contains(&file.rel_path) {
                kinds.push(SpaceCandidateKind::DuplicateCopy);
            }
            if cache_component_by_path.contains_key(&file.rel_path) {
                kinds.push(SpaceCandidateKind::CacheFile);
            }
            if kinds.is_empty() {
                continue;
            }
            kinds.sort();
            kinds.dedup();
            let block_reason = block_reason_for(
                &file.rel_path,
                &keep_set,
                &exclude_set,
                &protected_set,
                &retained_set,
            );
            let reclaimable = block_reason.is_none()
                && kinds.iter().any(|kind| {
                    matches!(
                        kind,
                        SpaceCandidateKind::DuplicateCopy | SpaceCandidateKind::CacheFile
                    )
                });
            candidates.push(SpaceCandidate {
                rel_path: file.rel_path.clone(),
                bytes: file.bytes,
                kinds,
                content_revision: file.content_revision.clone(),
                block_reason,
                reclaimable,
                status: SpaceCandidateStatus::Available,
            });
        }

        let reclaimable_min_bytes: u64 = candidates
            .iter()
            .filter(|candidate| {
                candidate.reclaimable
                    && candidate.kinds.contains(&SpaceCandidateKind::DuplicateCopy)
            })
            .map(|candidate| candidate.bytes)
            .sum();
        let reclaimable_max_bytes: u64 = candidates
            .iter()
            .filter(|candidate| candidate.reclaimable)
            .map(|candidate| candidate.bytes)
            .sum();

        // Recent-window deltas. Without a prior snapshot the history is
        // insufficient: report no deltas instead of fabricating growth from
        // files modified inside the window.
        let window_days = self.config.window_days.max(1);
        let window_seconds = i64::from(window_days) * 86_400;
        let now = self.config.now_unix_seconds;
        let (
            deltas,
            recent_delta_bytes,
            recent_added_bytes,
            recent_removed_bytes,
            history_insufficient,
        ) = match prior_sizes {
            None => (Vec::new(), 0i64, 0u64, 0u64, true),
            Some(prior) => {
                let scanned_paths: BTreeSet<&str> = self
                    .files
                    .iter()
                    .map(|file| file.rel_path.as_str())
                    .collect();
                let mut deltas: Vec<SpaceDelta> = Vec::new();
                for file in &self.files {
                    let age = now.saturating_sub(file.modified_unix_seconds);
                    if age > window_seconds {
                        continue;
                    }
                    let before = prior.get(&file.rel_path).copied().unwrap_or(0);
                    if before == file.bytes {
                        continue;
                    }
                    let before_signed = i64::try_from(before).unwrap_or(i64::MAX);
                    let after_signed = i64::try_from(file.bytes).unwrap_or(i64::MAX);
                    deltas.push(SpaceDelta {
                        rel_path: file.rel_path.clone(),
                        before_bytes: before,
                        after_bytes: file.bytes,
                        delta_bytes: after_signed.saturating_sub(before_signed),
                        modified_unix_seconds: file.modified_unix_seconds,
                    });
                }
                for (rel_path, before) in prior {
                    if scanned_paths.contains(rel_path.as_str()) || *before == 0 {
                        continue;
                    }
                    let before_signed = i64::try_from(*before).unwrap_or(i64::MAX);
                    deltas.push(SpaceDelta {
                        rel_path: rel_path.clone(),
                        before_bytes: *before,
                        after_bytes: 0,
                        delta_bytes: -before_signed,
                        modified_unix_seconds: 0,
                    });
                }
                deltas.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

                let mut recent_delta_bytes: i64 = 0;
                let mut recent_added_bytes: u64 = 0;
                let mut recent_removed_bytes: u64 = 0;
                for delta in &deltas {
                    recent_delta_bytes = recent_delta_bytes.saturating_add(delta.delta_bytes);
                    if delta.delta_bytes > 0 {
                        recent_added_bytes = recent_added_bytes
                            .saturating_add(u64::try_from(delta.delta_bytes).unwrap_or(u64::MAX));
                    } else if delta.delta_bytes < 0 {
                        recent_removed_bytes =
                            recent_removed_bytes.saturating_add(delta.delta_bytes.unsigned_abs());
                    }
                }
                (
                    deltas,
                    recent_delta_bytes,
                    recent_added_bytes,
                    recent_removed_bytes,
                    false,
                )
            }
        };

        let directory_audits = self.compute_directory_audits(&cache_names);
        let analysis = SpaceAnalysis {
            schema_version: DESKTOP_SPACE_SCHEMA_VERSION.to_string(),
            root: self.config.root.clone(),
            window_days,
            scanned_file_count: self.files.len(),
            total_scanned_bytes: self.files.iter().map(|file| file.bytes).sum(),
            history_insufficient,
            deltas,
            recent_delta_bytes,
            recent_added_bytes,
            recent_removed_bytes,
            large_files,
            caches,
            duplicate_groups,
            candidates,
            reclaimable_min_bytes,
            reclaimable_max_bytes,
            directory_audits,
        };
        self.analysis = Some(analysis.clone());
        Ok(analysis)
    }

    /// Latest analysis, or [`DesktopSpaceError::NotAnalyzed`].
    pub fn analysis(&self) -> Result<&SpaceAnalysis, DesktopSpaceError> {
        self.analysis.as_ref().ok_or(DesktopSpaceError::NotAnalyzed)
    }

    /// Recent delta entries from the latest analysis.
    pub fn deltas(&self) -> Result<&[SpaceDelta], DesktopSpaceError> {
        Ok(self.analysis()?.deltas.as_slice())
    }

    /// Large files from the latest analysis.
    pub fn large_files(&self) -> Result<&[LargeFileItem], DesktopSpaceError> {
        Ok(self.analysis()?.large_files.as_slice())
    }

    /// Cache files from the latest analysis.
    pub fn caches(&self) -> Result<&[CacheItem], DesktopSpaceError> {
        Ok(self.analysis()?.caches.as_slice())
    }

    /// Duplicate groups from the latest analysis.
    pub fn duplicate_groups(&self) -> Result<&[DuplicateGroup], DesktopSpaceError> {
        Ok(self.analysis()?.duplicate_groups.as_slice())
    }

    /// Candidate items from the latest analysis.
    pub fn candidates(&self) -> Result<&[SpaceCandidate], DesktopSpaceError> {
        Ok(self.analysis()?.candidates.as_slice())
    }

    /// Directory cleanup audits from the latest analysis.
    pub fn directory_audits(
        &self,
    ) -> Result<&[crate::work_product_guard::DirectoryCleanupAudit], DesktopSpaceError> {
        Ok(self.analysis()?.directory_audits.as_slice())
    }

    /// Directory audits that contain locked mixed or protected content.
    pub fn locked_mixed_directories(
        &self,
    ) -> Result<Vec<&crate::work_product_guard::DirectoryCleanupAudit>, DesktopSpaceError> {
        Ok(self
            .analysis()?
            .directory_audits
            .iter()
            .filter(|audit| audit.locked_mixed_directory)
            .collect())
    }

    /// Directory audits that are safe and preselected for cleanup.
    pub fn preselected_clean_directories(
        &self,
    ) -> Result<Vec<&crate::work_product_guard::DirectoryCleanupAudit>, DesktopSpaceError> {
        Ok(self
            .analysis()?
            .directory_audits
            .iter()
            .filter(|audit| audit.preselected && audit.safe_to_auto_delete)
            .collect())
    }

    /// Audit one candidate directory relative to the configured root.
    ///
    /// # Errors
    ///
    /// Returns [`DesktopSpaceError::PathEscapesRoot`] when `rel_dir` escapes
    /// the root, or another error from containment validation.
    pub fn audit_candidate_directory(
        &self,
        rel_dir: &str,
    ) -> Result<crate::work_product_guard::DirectoryCleanupAudit, DesktopSpaceError> {
        let normalized = normalize_rel_path(rel_dir)
            .ok_or_else(|| DesktopSpaceError::PathEscapesRoot(rel_dir.to_string()))?;
        ensure_contained_under(&self.config.root, &normalized, &normalized)?;
        let keep_rules = self.build_keep_rule_set();
        let dir_path = self.config.root.join(&normalized);
        Ok(
            crate::work_product_guard::audit_candidate_directory_cleanup(
                &self.config.root,
                &dir_path,
                &keep_rules,
            ),
        )
    }

    /// Reverify a previously audited directory before cleanup.
    ///
    /// # Errors
    ///
    /// Returns [`DesktopSpaceError::PathEscapesRoot`] when `rel_dir` escapes
    /// the root, or another error from containment validation.
    pub fn reverify_candidate_directory(
        &self,
        rel_dir: &str,
        prior_audit: &crate::work_product_guard::DirectoryCleanupAudit,
    ) -> Result<crate::work_product_guard::DirectoryCleanupReverify, DesktopSpaceError> {
        let normalized = normalize_rel_path(rel_dir)
            .ok_or_else(|| DesktopSpaceError::PathEscapesRoot(rel_dir.to_string()))?;
        ensure_contained_under(&self.config.root, &normalized, &normalized)?;
        let keep_rules = self.build_keep_rule_set();
        let dir_path = self.config.root.join(&normalized);
        Ok(
            crate::work_product_guard::reverify_directory_before_cleanup(
                &self.config.root,
                &dir_path,
                &keep_rules,
                prior_audit,
            ),
        )
    }

    /// Select an audited directory candidate for quarantine after verifying
    /// it is safe to auto-delete.
    ///
    /// # Errors
    ///
    /// Returns [`DesktopSpaceError::Cancelled`] while cancelled,
    /// [`DesktopSpaceError::NotAnalyzed`] before analysis,
    /// [`DesktopSpaceError::PathEscapesRoot`] when `rel_dir` escapes the root,
    /// [`DesktopSpaceError::Blocked`] for a mixed or protected directory, or
    /// [`DesktopSpaceError::VerificationFailed`] when the directory cannot be
    /// snapshotted.
    pub fn select_audited_directory(
        &mut self,
        rel_dir: &str,
    ) -> Result<crate::work_product_guard::DirectoryCleanupAudit, DesktopSpaceError> {
        if self.cancelled {
            return Err(DesktopSpaceError::Cancelled);
        }
        self.analysis()?;
        let normalized = normalize_rel_path(rel_dir)
            .ok_or_else(|| DesktopSpaceError::PathEscapesRoot(rel_dir.to_string()))?;
        ensure_contained_under(&self.config.root, &normalized, &normalized)?;
        let dir_path = self.config.root.join(&normalized);
        let keep_rules = self.build_keep_rule_set();
        let audit = crate::work_product_guard::audit_candidate_directory_cleanup(
            &self.config.root,
            &dir_path,
            &keep_rules,
        );
        if let Some(analysis) = self.analysis.as_mut() {
            if let Some(existing) = analysis
                .directory_audits
                .iter_mut()
                .find(|entry| entry.candidate_rel_path == audit.candidate_rel_path)
            {
                *existing = audit.clone();
            } else {
                analysis.directory_audits.push(audit.clone());
                analysis
                    .directory_audits
                    .sort_by(|left, right| left.candidate_rel_path.cmp(&right.candidate_rel_path));
            }
        }
        if !audit.safe_to_auto_delete {
            return Err(DesktopSpaceError::Blocked {
                rel_path: normalized,
                reason: SpaceBlockReason::Protected,
            });
        }
        let snapshot = collect_tree_snapshot(&dir_path).map_err(|error| {
            DesktopSpaceError::VerificationFailed(format!("{normalized} ({error})"))
        })?;
        let bytes: u64 = snapshot
            .entries
            .iter()
            .filter(|entry| !entry.is_dir)
            .map(|entry| entry.bytes)
            .sum();
        let content_revision = tree_manifest_revision(&snapshot.entries);
        let candidate = SpaceCandidate {
            rel_path: normalized.clone(),
            bytes,
            content_revision,
            kinds: vec![SpaceCandidateKind::CacheFile],
            block_reason: None,
            reclaimable: true,
            status: SpaceCandidateStatus::Available,
        };
        let analysis = self
            .analysis
            .as_mut()
            .ok_or(DesktopSpaceError::NotAnalyzed)?;
        if let Some(existing) = analysis
            .candidates
            .iter_mut()
            .find(|entry| entry.rel_path == normalized)
        {
            *existing = candidate;
        } else {
            analysis.candidates.push(candidate);
        }
        analysis
            .candidates
            .sort_by(|left, right| left.rel_path.cmp(&right.rel_path));
        self.selection.insert(normalized.clone());
        self.selected_directory_audits
            .insert(normalized, audit.clone());
        self.pending_plan = None;
        Ok(audit)
    }

    /// Sorted paths currently selected for quarantine.
    pub fn selected_paths(&self) -> Vec<String> {
        self.selection.iter().cloned().collect()
    }

    /// Whether the flow has been cancelled since the last analysis.
    pub fn is_cancelled(&self) -> bool {
        self.cancelled
    }

    /// Whether `record` belongs to the workspace root currently open.
    fn record_belongs_to_current_root(&self, record: &QuarantineJournalRecord) -> bool {
        match &record.source_root {
            None => self.config.allow_legacy_unscoped_journal,
            Some(root_key) => {
                canonical_root_key_from_str(root_key) == canonical_root_key(&self.config.root)
            }
        }
    }

    /// Refresh cached records belonging to the current root.
    fn refresh_scoped_records(&mut self) {
        let current_root_key = canonical_root_key(&self.config.root);
        let scoped: Vec<QuarantineJournalRecord> = self
            .journal
            .records
            .iter()
            .filter(|record| match &record.source_root {
                None => self.config.allow_legacy_unscoped_journal,
                Some(root_key) => canonical_root_key_from_str(root_key) == current_root_key,
            })
            .cloned()
            .collect();
        self.scoped_records = scoped;
    }

    /// Quarantine journal records recorded so far.
    pub fn journal_records(&self) -> &[QuarantineJournalRecord] {
        &self.scoped_records
    }

    /// Number of legacy journal records lacking `source_root` currently filtered out
    /// because `allow_legacy_unscoped_journal` is `false`.
    pub fn legacy_unscoped_record_count(&self) -> usize {
        if self.config.allow_legacy_unscoped_journal {
            0
        } else {
            self.journal
                .records
                .iter()
                .filter(|record| record.source_root.is_none())
                .count()
        }
    }

    /// Current space-flow configuration (read-only).
    pub fn config(&self) -> &DesktopSpaceConfig {
        &self.config
    }

    /// Normalized keep/exclude/protected rule sets currently in effect.
    fn current_rule_sets(&self) -> (BTreeSet<String>, BTreeSet<String>, BTreeSet<String>) {
        (
            normalized_rel_set(&self.config.keep_paths),
            normalized_rel_set(&self.config.exclude_paths),
            normalized_rel_set(&self.config.protected_prefixes),
        )
    }

    /// Retained duplicate paths from the latest analysis.
    fn current_retained_set(&self) -> BTreeSet<String> {
        self.analysis
            .as_ref()
            .map(|analysis| {
                analysis
                    .duplicate_groups
                    .iter()
                    .map(|group| group.retained.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Effective block reason for one path under the current configuration and
    /// analysis, including auto-protected work products.
    fn effective_block_reason(&self, rel_path: &str) -> Option<SpaceBlockReason> {
        let (keep, exclude, protected) = self.current_rule_sets();
        let retained = self.current_retained_set();
        block_reason_for(rel_path, &keep, &exclude, &protected, &retained)
    }

    /// Build the keep rule set implied by the current configuration.
    fn build_keep_rule_set(&self) -> crate::work_product_guard::KeepRuleSet {
        let mut rules = crate::work_product_guard::KeepRuleSet::default();
        for path in &self.config.keep_paths {
            rules.add_rule(crate::work_product_guard::KeepRule::permanent_object(
                format!("keep:{path}"),
                path.as_str(),
            ));
        }
        for path in &self.config.exclude_paths {
            rules.add_rule(crate::work_product_guard::KeepRule::permanent_object(
                format!("exclude:{path}"),
                path.as_str(),
            ));
        }
        for prefix in &self.config.protected_prefixes {
            rules.add_rule(crate::work_product_guard::KeepRule::permanent_prefix(
                format!("protected:{prefix}"),
                prefix.as_str(),
            ));
        }
        rules
    }

    /// Collect unique top-most candidate cache directories from the current
    /// scan and audit each against the configured keep rules.
    fn compute_directory_audits(
        &self,
        cache_names: &BTreeSet<String>,
    ) -> Vec<crate::work_product_guard::DirectoryCleanupAudit> {
        let mut candidates: BTreeSet<String> = BTreeSet::new();
        for file in &self.files {
            if let Some(dir) = candidate_cache_dir_for(&file.rel_path, cache_names) {
                candidates.insert(dir);
            }
        }
        let mut top_most: Vec<String> = Vec::new();
        for dir in candidates {
            if top_most.iter().any(|kept| is_under_prefix(&dir, kept)) {
                continue;
            }
            top_most.retain(|kept| !is_under_prefix(kept, &dir));
            top_most.push(dir);
        }
        let keep_rules = self.build_keep_rule_set();
        let mut audits: Vec<crate::work_product_guard::DirectoryCleanupAudit> = top_most
            .into_iter()
            .map(|dir_rel| {
                crate::work_product_guard::audit_candidate_directory_cleanup(
                    &self.config.root,
                    &self.config.root.join(&dir_rel),
                    &keep_rules,
                )
            })
            .collect();
        audits.sort_by(|left, right| left.candidate_rel_path.cmp(&right.candidate_rel_path));
        audits
    }

    /// Recompute block reasons and reclaimable flags in the cached analysis
    /// after configuration rules change, keeping exports consistent.
    fn refresh_analysis_block_state(&mut self) {
        let (keep, exclude, protected) = self.current_rule_sets();
        let keep_rules = self.build_keep_rule_set();
        let root = self.config.root.clone();
        let candidate_dirs: Vec<String> = self
            .analysis
            .as_ref()
            .map(|analysis| {
                analysis
                    .directory_audits
                    .iter()
                    .map(|audit| audit.candidate_rel_path.clone())
                    .collect()
            })
            .unwrap_or_default();
        let directory_audits: Vec<crate::work_product_guard::DirectoryCleanupAudit> =
            candidate_dirs
                .into_iter()
                .map(|dir_rel| {
                    crate::work_product_guard::audit_candidate_directory_cleanup(
                        &root,
                        &root.join(&dir_rel),
                        &keep_rules,
                    )
                })
                .collect();
        let Some(analysis) = self.analysis.as_mut() else {
            return;
        };
        let retained: BTreeSet<String> = analysis
            .duplicate_groups
            .iter()
            .map(|group| group.retained.clone())
            .collect();
        for item in &mut analysis.large_files {
            item.block_reason =
                block_reason_for(&item.rel_path, &keep, &exclude, &protected, &retained);
        }
        for item in &mut analysis.caches {
            let reason = block_reason_for(&item.rel_path, &keep, &exclude, &protected, &retained);
            item.block_reason = reason;
            item.reclaimable = reason.is_none();
        }
        for candidate in &mut analysis.candidates {
            let reason =
                block_reason_for(&candidate.rel_path, &keep, &exclude, &protected, &retained);
            candidate.block_reason = reason;
            candidate.reclaimable = reason.is_none()
                && candidate.kinds.iter().any(|kind| {
                    matches!(
                        kind,
                        SpaceCandidateKind::DuplicateCopy | SpaceCandidateKind::CacheFile
                    )
                });
        }
        analysis.reclaimable_min_bytes = analysis
            .candidates
            .iter()
            .filter(|candidate| {
                candidate.reclaimable
                    && candidate.kinds.contains(&SpaceCandidateKind::DuplicateCopy)
            })
            .map(|candidate| candidate.bytes)
            .sum();
        analysis.reclaimable_max_bytes = analysis
            .candidates
            .iter()
            .filter(|candidate| candidate.reclaimable)
            .map(|candidate| candidate.bytes)
            .sum();
        analysis.directory_audits = directory_audits;
    }

    /// Permanently mark one relative path as keep (never reclaimed).
    ///
    /// Paths that are absolute or contain `..` are ignored. The cached
    /// analysis is refreshed, and a previously prepared plan is retained so
    /// [`confirm_quarantine`](Self::confirm_quarantine) re-validates and
    /// rejects it with [`DesktopSpaceError::Blocked`].
    pub fn add_keep_path(&mut self, rel_path: impl Into<String>) {
        if let Some(normalized) = normalize_rel_path(&rel_path.into()) {
            if !self
                .config
                .keep_paths
                .iter()
                .any(|existing| existing == &normalized)
            {
                self.config.keep_paths.push(normalized);
                self.refresh_analysis_block_state();
            }
        }
    }

    /// Permanently mark one relative path as excluded from reclaim.
    ///
    /// Paths that are absolute or contain `..` are ignored.
    pub fn add_exclude_path(&mut self, rel_path: impl Into<String>) {
        if let Some(normalized) = normalize_rel_path(&rel_path.into()) {
            if !self
                .config
                .exclude_paths
                .iter()
                .any(|existing| existing == &normalized)
            {
                self.config.exclude_paths.push(normalized);
                self.refresh_analysis_block_state();
            }
        }
    }

    /// Mark one relative path prefix as protected from reclaim.
    ///
    /// Paths that are absolute or contain `..` are ignored.
    pub fn add_protected_prefix(&mut self, prefix: impl Into<String>) {
        if let Some(normalized) = normalize_rel_path(&prefix.into()) {
            if !self
                .config
                .protected_prefixes
                .iter()
                .any(|existing| existing == &normalized)
            {
                self.config.protected_prefixes.push(normalized);
                self.refresh_analysis_block_state();
            }
        }
    }

    /// Replace the keep, exclude and protected path rules.
    ///
    /// Invalid (absolute or escaping) entries are dropped. The cached analysis
    /// is refreshed, and any previously prepared plan is retained so
    /// [`confirm_quarantine`](Self::confirm_quarantine) re-validates it and
    /// returns [`DesktopSpaceError::Blocked`] for newly blocked items without
    /// moving files.
    pub fn update_config_rules(
        &mut self,
        keep_paths: Vec<String>,
        exclude_paths: Vec<String>,
        protected_prefixes: Vec<String>,
    ) {
        let normalize_all = |paths: Vec<String>| -> Vec<String> {
            let mut normalized = Vec::new();
            for path in paths {
                if let Some(value) = normalize_rel_path(&path) {
                    if !normalized.contains(&value) {
                        normalized.push(value);
                    }
                }
            }
            normalized
        };
        self.config.keep_paths = normalize_all(keep_paths);
        self.config.exclude_paths = normalize_all(exclude_paths);
        self.config.protected_prefixes = normalize_all(protected_prefixes);
        self.refresh_analysis_block_state();
    }

    /// Select one reclaimable, available candidate for quarantine.
    ///
    /// Keep/exclude/protected rules and root containment (including symlink
    /// escapes) are re-evaluated against the current configuration.
    ///
    /// # Errors
    ///
    /// Returns [`DesktopSpaceError::Cancelled`] while cancelled,
    /// [`DesktopSpaceError::NotCandidate`] for unknown paths,
    /// [`DesktopSpaceError::PathEscapesRoot`] for paths escaping the analysis
    /// root, [`DesktopSpaceError::Blocked`] for keep/exclude/protected and
    /// auto-protected work-product items and
    /// [`DesktopSpaceError::AlreadyQuarantined`] for non-available items.
    pub fn select(&mut self, rel_path: &str) -> Result<(), DesktopSpaceError> {
        if self.cancelled {
            return Err(DesktopSpaceError::Cancelled);
        }
        let normalized = normalize_rel_path(rel_path)
            .ok_or_else(|| DesktopSpaceError::NotCandidate(rel_path.to_string()))?;
        let candidate = self
            .candidates()?
            .iter()
            .find(|candidate| candidate.rel_path == normalized)
            .cloned()
            .ok_or_else(|| DesktopSpaceError::NotCandidate(rel_path.to_string()))?;
        ensure_contained_under(&self.config.root, &normalized, &normalized)?;
        if let Some(reason) = self.effective_block_reason(&normalized) {
            return Err(DesktopSpaceError::Blocked {
                rel_path: candidate.rel_path,
                reason,
            });
        }
        if !candidate.reclaimable {
            return Err(DesktopSpaceError::Blocked {
                rel_path: candidate.rel_path,
                reason: candidate.block_reason.unwrap_or(SpaceBlockReason::Keep),
            });
        }
        if candidate.status != SpaceCandidateStatus::Available {
            return Err(DesktopSpaceError::AlreadyQuarantined(candidate.rel_path));
        }
        self.selection.insert(normalized);
        self.pending_plan = None;
        Ok(())
    }

    /// Deselect one path, returning whether it was selected.
    pub fn deselect(&mut self, rel_path: &str) -> bool {
        let normalized = normalize_rel_path(rel_path).unwrap_or_else(|| rel_path.to_string());
        let removed = self.selection.remove(&normalized);
        if removed {
            self.pending_plan = None;
        }
        removed
    }

    /// Select every reclaimable, available candidate, returning how many are
    /// now selected.
    ///
    /// # Errors
    ///
    /// Returns [`DesktopSpaceError::Cancelled`] while cancelled or
    /// [`DesktopSpaceError::NotAnalyzed`] before analysis.
    pub fn select_all_reclaimable(&mut self) -> Result<usize, DesktopSpaceError> {
        if self.cancelled {
            return Err(DesktopSpaceError::Cancelled);
        }
        let paths: Vec<String> = self
            .candidates()?
            .iter()
            .filter(|candidate| {
                candidate.reclaimable && candidate.status == SpaceCandidateStatus::Available
            })
            .map(|candidate| candidate.rel_path.clone())
            .collect();
        let count = paths.len();
        self.selection.extend(paths);
        self.pending_plan = None;
        Ok(count)
    }

    /// Clear the selection and any prepared plan; performs no writes.
    pub fn clear_selection(&mut self) {
        self.selection.clear();
        self.selected_directory_audits.clear();
        self.pending_plan = None;
    }

    /// Cancel the pending cleanup: clears the selection and prepared plan and
    /// marks the flow cancelled. Performs zero filesystem writes.
    pub fn cancel(&mut self) {
        self.selection.clear();
        self.selected_directory_audits.clear();
        self.pending_plan = None;
        self.cancelled = true;
    }

    /// Prepare a digest-bound quarantine plan for the current selection.
    ///
    /// Performs zero filesystem writes. The returned digest must be passed to
    /// [`confirm_quarantine`](Self::confirm_quarantine) unchanged.
    ///
    /// # Errors
    ///
    /// Returns [`DesktopSpaceError::Cancelled`] while cancelled,
    /// [`DesktopSpaceError::NotAnalyzed`] before analysis,
    /// [`DesktopSpaceError::NoSelection`] for an empty selection, or
    /// [`DesktopSpaceError::Blocked`] /
    /// [`DesktopSpaceError::AlreadyQuarantined`] when a selected item cannot be
    /// quarantined.
    pub fn prepare_quarantine(&mut self) -> Result<QuarantinePlan, DesktopSpaceError> {
        if self.cancelled {
            return Err(DesktopSpaceError::Cancelled);
        }
        self.pending_plan = None;
        let analysis = self.analysis()?;
        let mut items: Vec<QuarantinePlanItem> = Vec::new();
        for rel_path in &self.selection {
            let normalized = normalize_rel_path(rel_path)
                .ok_or_else(|| DesktopSpaceError::PathEscapesRoot(rel_path.clone()))?;
            if &normalized != rel_path {
                return Err(DesktopSpaceError::PathEscapesRoot(rel_path.clone()));
            }
            ensure_contained_under(&self.config.root, &normalized, &normalized)?;
            let candidate = analysis
                .candidates
                .iter()
                .find(|candidate| &candidate.rel_path == rel_path)
                .ok_or_else(|| DesktopSpaceError::NotCandidate(rel_path.clone()))?;
            if let Some(reason) = self.effective_block_reason(&normalized) {
                return Err(DesktopSpaceError::Blocked {
                    rel_path: normalized,
                    reason,
                });
            }
            if !candidate.reclaimable {
                return Err(DesktopSpaceError::Blocked {
                    rel_path: rel_path.clone(),
                    reason: candidate.block_reason.unwrap_or(SpaceBlockReason::Keep),
                });
            }
            if candidate.status != SpaceCandidateStatus::Available {
                return Err(DesktopSpaceError::AlreadyQuarantined(rel_path.clone()));
            }
            items.push(QuarantinePlanItem {
                rel_path: rel_path.clone(),
                bytes: candidate.bytes,
                content_revision: candidate.content_revision.clone(),
            });
        }
        if items.is_empty() {
            return Err(DesktopSpaceError::NoSelection);
        }
        let manifest_digest = quarantine_manifest_digest(DESKTOP_SPACE_SCHEMA_VERSION, &items);
        let total_bytes: u64 = items.iter().map(|item| item.bytes).sum();
        let plan = QuarantinePlan {
            manifest_digest: manifest_digest.clone(),
            items: items.clone(),
            total_bytes,
        };
        self.pending_plan = Some(PendingQuarantine {
            manifest_digest,
            items,
        });
        Ok(plan)
    }

    /// Execute a prepared quarantine after explicit digest confirmation.
    ///
    /// All selected files are re-read and checked against their analysis-time
    /// content revision before any move happens. Files are moved into
    /// `<quarantine_root>/quarantine/<rel_path>` and journaled under
    /// `<quarantine_root>/journal/quarantine-journal.json`.
    ///
    /// # Errors
    ///
    /// Returns [`DesktopSpaceError::Cancelled`],
    /// [`DesktopSpaceError::NoPlanPrepared`],
    /// [`DesktopSpaceError::ManifestMismatch`],
    /// [`DesktopSpaceError::StaleCandidate`],
    /// [`DesktopSpaceError::DestinationOccupied`] or
    /// [`DesktopSpaceError::Io`].
    pub fn confirm_quarantine(
        &mut self,
        manifest_digest: &str,
    ) -> Result<QuarantineReport, DesktopSpaceError> {
        if self.cancelled {
            return Err(DesktopSpaceError::Cancelled);
        }
        let pending = self
            .pending_plan
            .clone()
            .ok_or(DesktopSpaceError::NoPlanPrepared)?;
        if pending.manifest_digest.as_str() != manifest_digest {
            return Err(DesktopSpaceError::ManifestMismatch);
        }
        let items_dir = self.config.quarantine_root.join(QUARANTINE_ITEMS_DIR);
        let journal_dir = self.config.quarantine_root.join(QUARANTINE_JOURNAL_DIR);

        // Re-validate configuration rules, root containment and candidate
        // status before any filesystem write.
        for item in &pending.items {
            let normalized = normalize_rel_path(&item.rel_path)
                .ok_or_else(|| DesktopSpaceError::PathEscapesRoot(item.rel_path.clone()))?;
            if normalized != item.rel_path {
                return Err(DesktopSpaceError::PathEscapesRoot(item.rel_path.clone()));
            }
            let candidate = self
                .analysis
                .as_ref()
                .ok_or(DesktopSpaceError::NotAnalyzed)?
                .candidates
                .iter()
                .find(|candidate| candidate.rel_path == item.rel_path)
                .cloned()
                .ok_or_else(|| DesktopSpaceError::NotCandidate(item.rel_path.clone()))?;
            if let Some(reason) = self.effective_block_reason(&item.rel_path) {
                return Err(DesktopSpaceError::Blocked {
                    rel_path: item.rel_path.clone(),
                    reason,
                });
            }
            if !candidate.reclaimable {
                return Err(DesktopSpaceError::Blocked {
                    rel_path: item.rel_path.clone(),
                    reason: candidate.block_reason.unwrap_or(SpaceBlockReason::Keep),
                });
            }
            if candidate.status != SpaceCandidateStatus::Available {
                return Err(DesktopSpaceError::AlreadyQuarantined(item.rel_path.clone()));
            }
        }

        // Pre-validate every item before any filesystem write. Directories
        // are captured as full tree snapshots (symlinks fail closed) and
        // checked against the plan manifest digest and total bytes.
        let mut snapshots: Vec<PreparedQuarantine> = Vec::with_capacity(pending.items.len());
        for item in &pending.items {
            let original =
                ensure_contained_under(&self.config.root, &item.rel_path, &item.rel_path)?;
            let metadata = fs::symlink_metadata(&original).map_err(|error| {
                DesktopSpaceError::Io(format!("inspect {}: {error}", original.display()))
            })?;
            if is_symlink_or_reparse(&metadata) {
                return Err(DesktopSpaceError::VerificationFailed(format!(
                    "{} (symlink or reparse point not supported)",
                    item.rel_path
                )));
            }
            let destination = items_dir.join(&item.rel_path);
            if fs::symlink_metadata(&destination).is_ok() {
                return Err(DesktopSpaceError::DestinationOccupied(
                    item.rel_path.clone(),
                ));
            }
            if metadata.is_dir() {
                if let Some(prior_audit) =
                    self.selected_directory_audits.get(&item.rel_path).cloned()
                {
                    let keep_rules = self.build_keep_rule_set();
                    let reverify = crate::work_product_guard::reverify_directory_before_cleanup(
                        &self.config.root,
                        &original,
                        &keep_rules,
                        &prior_audit,
                    );
                    if !reverify.allowed {
                        if let Some(analysis) = self.analysis.as_mut() {
                            let current = reverify.current_audit.clone();
                            if let Some(existing) =
                                analysis.directory_audits.iter_mut().find(|entry| {
                                    entry.candidate_rel_path == current.candidate_rel_path
                                })
                            {
                                *existing = current;
                            } else {
                                analysis.directory_audits.push(current);
                                analysis.directory_audits.sort_by(|left, right| {
                                    left.candidate_rel_path.cmp(&right.candidate_rel_path)
                                });
                            }
                        }
                        if !reverify.current_audit.safe_to_auto_delete {
                            return Err(DesktopSpaceError::Blocked {
                                rel_path: item.rel_path.clone(),
                                reason: SpaceBlockReason::Protected,
                            });
                        }
                        return Err(DesktopSpaceError::StaleCandidate(item.rel_path.clone()));
                    }
                }
                let snapshot = collect_tree_snapshot(&original).map_err(|error| {
                    DesktopSpaceError::VerificationFailed(format!("{} ({error})", item.rel_path))
                })?;
                let total_bytes: u64 = snapshot
                    .entries
                    .iter()
                    .filter(|entry| !entry.is_dir)
                    .map(|entry| entry.bytes)
                    .sum();
                if total_bytes != item.bytes
                    || tree_manifest_revision(&snapshot.entries) != item.content_revision
                {
                    return Err(DesktopSpaceError::StaleCandidate(item.rel_path.clone()));
                }
                snapshots.push(PreparedQuarantine::Directory {
                    item: item.clone(),
                    snapshot,
                });
            } else if metadata.is_file() {
                let bytes = fs::read(&original).map_err(|error| {
                    DesktopSpaceError::Io(format!("read {}: {error}", original.display()))
                })?;
                if ContentRevision::of_bytes(&bytes) != item.content_revision {
                    return Err(DesktopSpaceError::StaleCandidate(item.rel_path.clone()));
                }
                snapshots.push(PreparedQuarantine::File {
                    item: item.clone(),
                    bytes,
                });
            } else {
                return Err(DesktopSpaceError::VerificationFailed(format!(
                    "{} (unsupported entry type)",
                    item.rel_path
                )));
            }
        }

        fs::create_dir_all(&journal_dir).map_err(|error| {
            DesktopSpaceError::Io(format!(
                "create journal dir {}: {error}",
                journal_dir.display()
            ))
        })?;

        let mut quarantined: Vec<QuarantinedItem> = Vec::new();
        let mut total_bytes: u64 = 0;
        for prepared in snapshots {
            let item = match prepared {
                PreparedQuarantine::File { item, bytes } => {
                    let original = self.config.root.join(&item.rel_path);
                    let destination = items_dir.join(&item.rel_path);
                    move_file(&original, &destination).map_err(DesktopSpaceError::Io)?;
                    self.quarantine_snapshots
                        .insert(item.rel_path.clone(), bytes);
                    self.journal.records.push(QuarantineJournalRecord {
                        rel_path: item.rel_path.clone(),
                        quarantine_rel: item.rel_path.clone(),
                        bytes: item.bytes,
                        original_revision: Some(item.content_revision.clone()),
                        undone: false,
                        tree_manifest: None,
                        restored_to: None,
                        purged: false,
                        source_root: Some(canonical_root_key(&self.config.root)),
                    });
                    item
                }
                PreparedQuarantine::Directory { item, snapshot } => {
                    let original = self.config.root.join(&item.rel_path);
                    let destination = items_dir.join(&item.rel_path);
                    move_path(&original, &destination, true).map_err(DesktopSpaceError::Io)?;
                    let staged = match collect_tree_snapshot(&destination) {
                        Ok(staged) => staged,
                        Err(error) => {
                            let _ = move_path(&destination, &original, true);
                            return Err(DesktopSpaceError::VerificationFailed(format!(
                                "{} ({error})",
                                item.rel_path
                            )));
                        }
                    };
                    if !tree_snapshot_equals(&snapshot, &staged) {
                        let _ = move_path(&destination, &original, true);
                        return Err(DesktopSpaceError::VerificationFailed(item.rel_path));
                    }
                    self.quarantine_tree_snapshots
                        .insert(item.rel_path.clone(), snapshot.clone());
                    self.journal.records.push(QuarantineJournalRecord {
                        rel_path: item.rel_path.clone(),
                        quarantine_rel: item.rel_path.clone(),
                        bytes: item.bytes,
                        original_revision: Some(item.content_revision.clone()),
                        undone: false,
                        tree_manifest: Some(snapshot.entries),
                        restored_to: None,
                        purged: false,
                        source_root: Some(canonical_root_key(&self.config.root)),
                    });
                    item
                }
            };
            let quarantine_rel = item.rel_path.clone();
            self.flush_journal()?;
            if let Some(candidate) = self.analysis.as_mut().and_then(|analysis| {
                analysis
                    .candidates
                    .iter_mut()
                    .find(|candidate| candidate.rel_path == item.rel_path)
            }) {
                candidate.status = SpaceCandidateStatus::Quarantined;
            }
            total_bytes = total_bytes.saturating_add(item.bytes);
            quarantined.push(QuarantinedItem {
                rel_path: item.rel_path,
                quarantine_rel,
                bytes: item.bytes,
                original_revision: item.content_revision,
            });
        }

        self.selection.clear();
        self.selected_directory_audits.clear();
        self.pending_plan = None;
        let journal_path = journal_dir.join(QUARANTINE_JOURNAL_FILE);
        Ok(QuarantineReport {
            manifest_digest: pending.manifest_digest,
            quarantined,
            total_bytes,
            journal_path,
        })
    }

    /// Undo every active quarantine record, restoring bytes (or directory
    /// trees) to their original paths and verifying each restore bit-for-bit.
    ///
    /// Verification compares restored content with the pre-move staged bytes
    /// (and the in-session snapshot when present) through the SDK exact
    /// comparison kernel, and always checks the recorded content revision for
    /// files. Directory records are verified by full recursive tree equality.
    ///
    /// # Errors
    ///
    /// Returns [`DesktopSpaceError::NothingToUndo`],
    /// [`DesktopSpaceError::RestoreTargetOccupied`],
    /// [`DesktopSpaceError::PathEscapesRoot`],
    /// [`DesktopSpaceError::VerificationFailed`] or
    /// [`DesktopSpaceError::Io`].
    pub fn undo_last_quarantine(&mut self) -> Result<UndoReport, DesktopSpaceError> {
        self.undo_active_records(None, None, None)
    }

    /// Undo active quarantine records for the current root, allowing overwrite
    /// of occupied regular-file destinations only when `expected_revisions`
    /// supplies the exact live `ContentRevision` string for each occupied path.
    ///
    /// # Errors
    ///
    /// Returns [`DesktopSpaceError::NothingToUndo`],
    /// [`DesktopSpaceError::RestoreTargetOccupied`],
    /// [`DesktopSpaceError::PathEscapesRoot`],
    /// [`DesktopSpaceError::VerificationFailed`], or [`DesktopSpaceError::Io`].
    pub fn undo_last_quarantine_with_authorization(
        &mut self,
        expected_revisions: Option<&BTreeMap<String, String>>,
    ) -> Result<UndoReport, DesktopSpaceError> {
        self.undo_active_records(None, None, expected_revisions)
    }

    /// Undo only the selected active quarantine records.
    ///
    /// `targets` are relative paths matched in slash-normalized form against
    /// active (`!undone`) journal records. Non-selected quarantined items stay
    /// staged with `undone = false`. All targeted items are pre-validated
    /// before any file is moved.
    ///
    /// # Errors
    ///
    /// Returns [`DesktopSpaceError::NothingToUndo`] for an empty target list,
    /// [`DesktopSpaceError::NotCandidate`] when a requested target has no
    /// active quarantine record (no disk change occurs),
    /// [`DesktopSpaceError::PathEscapesRoot`] for escaping targets and the
    /// same errors as [`undo_last_quarantine`](Self::undo_last_quarantine).
    pub fn undo_quarantine_items(
        &mut self,
        targets: &[String],
    ) -> Result<UndoReport, DesktopSpaceError> {
        self.undo_quarantine_items_with_alternate(targets, None)
    }

    /// Undo only the selected active quarantine records, restoring into
    /// `alternate_root` when provided instead of the original analysis root.
    ///
    /// When `alternate_root` is `None`, occupied original paths fail with
    /// [`DesktopSpaceError::RestoreTargetOccupied`]. With an alternate root,
    /// the original path occupancy is ignored, the alternate destination must
    /// still be free, and every selected item is restored under
    /// `<alternate_root>/<rel_path>`.
    ///
    /// # Errors
    ///
    /// Returns [`DesktopSpaceError::NothingToUndo`] for an empty target list,
    /// [`DesktopSpaceError::NotCandidate`] when a requested target has no
    /// active quarantine record (no disk change occurs),
    /// [`DesktopSpaceError::PathEscapesRoot`] for escaping targets and the
    /// same errors as [`undo_last_quarantine`](Self::undo_last_quarantine).
    pub fn undo_quarantine_items_with_alternate(
        &mut self,
        targets: &[String],
        alternate_root: Option<&Path>,
    ) -> Result<UndoReport, DesktopSpaceError> {
        if targets.is_empty() {
            return Err(DesktopSpaceError::NothingToUndo);
        }
        let mut normalized_targets: BTreeSet<String> = BTreeSet::new();
        for target in targets {
            let normalized = normalize_rel_path(target)
                .ok_or_else(|| DesktopSpaceError::PathEscapesRoot(target.clone()))?;
            normalized_targets.insert(normalized);
        }
        self.undo_active_records(Some(&normalized_targets), alternate_root, None)
    }

    /// Undo selected active quarantine records for the current root, optionally
    /// targeting `alternate_root` and allowing overwrite of occupied regular-file
    /// destinations only when `expected_revisions` matches each occupied file's
    /// live `ContentRevision`.
    ///
    /// # Errors
    ///
    /// Returns [`DesktopSpaceError::NothingToUndo`],
    /// [`DesktopSpaceError::NotCandidate`],
    /// [`DesktopSpaceError::RestoreTargetOccupied`],
    /// [`DesktopSpaceError::PathEscapesRoot`],
    /// [`DesktopSpaceError::VerificationFailed`], or [`DesktopSpaceError::Io`].
    pub fn undo_quarantine_items_with_authorization(
        &mut self,
        targets: &[String],
        alternate_root: Option<&Path>,
        expected_revisions: Option<&BTreeMap<String, String>>,
    ) -> Result<UndoReport, DesktopSpaceError> {
        if targets.is_empty() {
            return Err(DesktopSpaceError::NothingToUndo);
        }
        let mut normalized_targets: BTreeSet<String> = BTreeSet::new();
        for target in targets {
            let normalized = normalize_rel_path(target)
                .ok_or_else(|| DesktopSpaceError::PathEscapesRoot(target.clone()))?;
            normalized_targets.insert(normalized);
        }
        self.undo_active_records(
            Some(&normalized_targets),
            alternate_root,
            expected_revisions,
        )
    }

    /// Shared undo implementation for all active records or a target subset.
    fn undo_active_records(
        &mut self,
        targets: Option<&BTreeSet<String>>,
        alternate_root: Option<&Path>,
        expected_revisions: Option<&BTreeMap<String, String>>,
    ) -> Result<UndoReport, DesktopSpaceError> {
        let mut normalized_expected: BTreeMap<String, String> = BTreeMap::new();
        if let Some(expected_revisions) = expected_revisions {
            for (key, value) in expected_revisions {
                let normalized = normalize_rel_path(key)
                    .ok_or_else(|| DesktopSpaceError::PathEscapesRoot(key.clone()))?;
                normalized_expected.insert(normalized, value.trim().to_string());
            }
        }
        let active_indices: Vec<usize> = self
            .journal
            .records
            .iter()
            .enumerate()
            .filter(|(_, record)| {
                !record.undone && !record.purged && self.record_belongs_to_current_root(record)
            })
            .map(|(index, _)| index)
            .collect();
        if active_indices.is_empty() {
            return if targets.is_none() {
                Err(DesktopSpaceError::NothingToUndo)
            } else {
                match targets.and_then(|set| set.iter().next()) {
                    Some(first) => Err(DesktopSpaceError::NotCandidate(first.clone())),
                    None => Err(DesktopSpaceError::NothingToUndo),
                }
            };
        }
        let chosen_indices: Vec<usize> = match targets {
            Some(targets) => {
                let mut found: BTreeSet<String> = BTreeSet::new();
                let mut indices: Vec<usize> = Vec::new();
                for &index in &active_indices {
                    let record = &self.journal.records[index];
                    if record.undone || record.purged {
                        continue;
                    }
                    let rel_path = &record.rel_path;
                    if targets.contains(rel_path) {
                        found.insert(rel_path.clone());
                        indices.push(index);
                    }
                }
                for target in targets {
                    if !found.contains(target) {
                        return Err(DesktopSpaceError::NotCandidate(target.clone()));
                    }
                }
                indices
            }
            None => active_indices,
        };
        if chosen_indices.is_empty() {
            return Err(DesktopSpaceError::NothingToUndo);
        }

        let items_dir = self.config.quarantine_root.join(QUARANTINE_ITEMS_DIR);
        let destination_root = alternate_root.unwrap_or(self.config.root.as_path());

        // Pre-validate every selected restore before moving anything.
        let mut pending: Vec<PendingRestore> = Vec::with_capacity(chosen_indices.len());
        for index in chosen_indices {
            let record = self.journal.records[index].clone();
            let normalized = normalize_rel_path(&record.rel_path)
                .ok_or_else(|| DesktopSpaceError::PathEscapesRoot(record.rel_path.clone()))?;
            if normalized != record.rel_path {
                return Err(DesktopSpaceError::PathEscapesRoot(record.rel_path.clone()));
            }
            let normalized_quarantine =
                normalize_rel_path(&record.quarantine_rel).ok_or_else(|| {
                    DesktopSpaceError::VerificationFailed(format!(
                        "{} (invalid quarantine path)",
                        record.rel_path
                    ))
                })?;
            if normalized_quarantine != record.quarantine_rel {
                return Err(DesktopSpaceError::VerificationFailed(format!(
                    "{} (invalid quarantine path)",
                    record.rel_path
                )));
            }
            let destination =
                ensure_contained_under(destination_root, &record.rel_path, &record.rel_path)?;
            let staged =
                ensure_contained_under(&items_dir, &record.quarantine_rel, &record.rel_path)?;
            let staged_meta = match fs::symlink_metadata(&staged) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    return Err(DesktopSpaceError::VerificationFailed(format!(
                        "{} (staged bytes missing)",
                        record.rel_path
                    )));
                }
                Err(error) => {
                    return Err(DesktopSpaceError::Io(format!(
                        "inspect staged {}: {error}",
                        staged.display()
                    )));
                }
            };
            if is_symlink_or_reparse(&staged_meta) {
                return Err(DesktopSpaceError::VerificationFailed(format!(
                    "{} (staged path is a symlink or reparse point)",
                    record.rel_path
                )));
            }
            let mut authorized_replace_revision: Option<ContentRevision> = None;
            match fs::symlink_metadata(&destination) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(DesktopSpaceError::Io(format!(
                        "inspect destination {}: {error}",
                        record.rel_path
                    )));
                }
                Ok(dest_meta) => {
                    if is_symlink_or_reparse(&dest_meta)
                        || dest_meta.is_dir()
                        || !dest_meta.is_file()
                        || is_cloud_placeholder_meta(&dest_meta)
                        || staged_meta.is_dir()
                    {
                        return Err(DesktopSpaceError::RestoreTargetOccupied(
                            record.rel_path.clone(),
                        ));
                    }
                    let mut live_file = fs::File::open(&destination).map_err(|error| {
                        DesktopSpaceError::Io(format!(
                            "open occupied destination {}: {error}",
                            record.rel_path
                        ))
                    })?;
                    let live_rev = ContentRevision::of_reader(&mut live_file).map_err(|error| {
                        DesktopSpaceError::Io(format!(
                            "hash occupied destination {}: {error}",
                            record.rel_path
                        ))
                    })?;
                    match normalized_expected.get(&record.rel_path) {
                        Some(expected_rev) if expected_rev.as_str() == live_rev.as_str() => {
                            authorized_replace_revision = Some(live_rev);
                        }
                        _ => {
                            return Err(DesktopSpaceError::RestoreTargetOccupied(
                                record.rel_path.clone(),
                            ));
                        }
                    }
                }
            }
            let is_dir = staged_meta.is_dir();
            if !is_dir && !staged_meta.is_file() {
                return Err(DesktopSpaceError::VerificationFailed(format!(
                    "{} (staged path has unsupported type)",
                    record.rel_path
                )));
            }
            let mut staged_bytes: Option<Vec<u8>> = None;
            let mut staged_tree: Option<TreeSnapshot> = None;
            let expected_revision = if is_dir {
                let manifest = match &record.tree_manifest {
                    Some(manifest) => manifest,
                    None => {
                        return Err(DesktopSpaceError::VerificationFailed(format!(
                            "{} (legacy directory record missing tree_manifest)",
                            record.rel_path
                        )));
                    }
                };
                let snapshot = collect_tree_snapshot(&staged).map_err(|error| {
                    DesktopSpaceError::VerificationFailed(format!("{} ({error})", record.rel_path))
                })?;
                if snapshot.entries != *manifest {
                    return Err(DesktopSpaceError::VerificationFailed(
                        record.rel_path.clone(),
                    ));
                }
                let manifest_revision = tree_manifest_revision(&snapshot.entries);
                if let Some(expected_rev) = &record.original_revision {
                    if manifest_revision != *expected_rev {
                        return Err(DesktopSpaceError::VerificationFailed(
                            record.rel_path.clone(),
                        ));
                    }
                }
                staged_tree = Some(snapshot);
                record
                    .original_revision
                    .clone()
                    .unwrap_or(manifest_revision)
            } else {
                let expected_rev = match &record.original_revision {
                    Some(revision) => revision,
                    None => {
                        return Err(DesktopSpaceError::VerificationFailed(format!(
                            "{} (legacy record missing original_revision)",
                            record.rel_path
                        )));
                    }
                };
                let bytes = fs::read(&staged).map_err(|error| {
                    DesktopSpaceError::Io(format!("read staged {}: {error}", staged.display()))
                })?;
                if ContentRevision::of_bytes(&bytes) != *expected_rev {
                    return Err(DesktopSpaceError::VerificationFailed(
                        record.rel_path.clone(),
                    ));
                }
                staged_bytes = Some(bytes);
                expected_rev.clone()
            };
            pending.push(PendingRestore {
                record_index: index,
                rel_path: record.rel_path,
                bytes: record.bytes,
                original_revision: expected_revision,
                staged,
                destination,
                is_dir,
                staged_bytes,
                staged_tree,
                authorized_replace_revision,
            });
        }

        let mut restored: Vec<RestoredItem> = Vec::new();
        let mut total_bytes: u64 = 0;
        let mut all_verified = true;
        for item in pending {
            let verified;
            if item.is_dir {
                let expected = item
                    .staged_tree
                    .as_ref()
                    .ok_or_else(|| DesktopSpaceError::VerificationFailed(item.rel_path.clone()))?;
                move_path(&item.staged, &item.destination, true).map_err(DesktopSpaceError::Io)?;
                let live = collect_tree_snapshot(&item.destination).map_err(|error| {
                    DesktopSpaceError::VerificationFailed(format!("{} ({error})", item.rel_path))
                })?;
                verified = tree_snapshot_equals(expected, &live);
                if !verified {
                    return Err(DesktopSpaceError::VerificationFailed(item.rel_path.clone()));
                }
                self.journal.records[item.record_index].undone = true;
                self.journal.records[item.record_index].restored_to =
                    Some(item.destination.to_string_lossy().into_owned());
                self.quarantine_tree_snapshots.remove(&item.rel_path);
                self.restored_tree_snapshots
                    .insert(item.rel_path.clone(), expected.clone());
                self.restored_destinations
                    .insert(item.rel_path.clone(), item.destination.clone());
            } else {
                let staged_bytes = item
                    .staged_bytes
                    .as_ref()
                    .ok_or_else(|| DesktopSpaceError::VerificationFailed(item.rel_path.clone()))?;
                let mut backup_path: Option<PathBuf> = None;
                if let Some(expected_live_rev) = item.authorized_replace_revision.as_ref() {
                    let dest_meta = fs::symlink_metadata(&item.destination).map_err(|error| {
                        DesktopSpaceError::Io(format!(
                            "re-inspect destination {}: {error}",
                            item.rel_path
                        ))
                    })?;
                    if is_symlink_or_reparse(&dest_meta)
                        || dest_meta.is_dir()
                        || !dest_meta.is_file()
                        || is_cloud_placeholder_meta(&dest_meta)
                    {
                        return Err(DesktopSpaceError::RestoreTargetOccupied(
                            item.rel_path.clone(),
                        ));
                    }
                    let mut live_file = fs::File::open(&item.destination).map_err(|error| {
                        DesktopSpaceError::Io(format!(
                            "re-open destination {}: {error}",
                            item.rel_path
                        ))
                    })?;
                    let live_rev = ContentRevision::of_reader(&mut live_file).map_err(|error| {
                        DesktopSpaceError::Io(format!(
                            "re-hash destination {}: {error}",
                            item.rel_path
                        ))
                    })?;
                    if live_rev != *expected_live_rev {
                        return Err(DesktopSpaceError::RestoreTargetOccupied(
                            item.rel_path.clone(),
                        ));
                    }
                    drop(live_file);
                    let backup = unique_backup_path(&item.destination, self.cancelled)?;
                    move_file(&item.destination, &backup).map_err(DesktopSpaceError::Io)?;
                    backup_path = Some(backup);
                }
                if let Err(error) = move_file(&item.staged, &item.destination) {
                    if let Some(backup) = backup_path.take() {
                        if let Err(rollback_err) = restore_backup(&backup, &item.destination) {
                            return Err(DesktopSpaceError::Io(format!(
                                "{error}; rollback failed (backup preserved as {}): {rollback_err}",
                                backup_file_label(&backup)
                            )));
                        }
                    }
                    return Err(DesktopSpaceError::Io(error));
                }
                let restored_bytes = match fs::read(&item.destination) {
                    Ok(bytes) => bytes,
                    Err(error) => {
                        if let Some(backup) = backup_path.take() {
                            if let Err(rollback_err) = restore_backup(&backup, &item.destination) {
                                return Err(DesktopSpaceError::Io(format!(
                                    "read restored {}: {error}; rollback failed (backup preserved as {}): {rollback_err}",
                                    item.rel_path,
                                    backup_file_label(&backup)
                                )));
                            }
                        }
                        return Err(DesktopSpaceError::Io(format!(
                            "read restored {}: {error}",
                            item.rel_path
                        )));
                    }
                };
                let digest_ok =
                    ContentRevision::of_bytes(&restored_bytes) == item.original_revision;
                let exact_ok = exact_bytes_same(&restored_bytes, staged_bytes);
                let snapshot_ok = match self.quarantine_snapshots.get(&item.rel_path) {
                    Some(snapshot) => exact_bytes_same(&restored_bytes, snapshot),
                    None => true,
                };
                verified = digest_ok && exact_ok && snapshot_ok;
                if !verified {
                    if let Some(backup) = backup_path.take() {
                        if let Err(rollback_err) = restore_backup(&backup, &item.destination) {
                            return Err(DesktopSpaceError::Io(format!(
                                "restore verification failed for {} and rollback failed (backup preserved as {}): {rollback_err}",
                                item.rel_path,
                                backup_file_label(&backup)
                            )));
                        }
                    }
                    return Err(DesktopSpaceError::VerificationFailed(item.rel_path.clone()));
                }
                if let Some(backup) = backup_path.take() {
                    let _ = fs::remove_file(&backup);
                }
                self.journal.records[item.record_index].undone = true;
                self.journal.records[item.record_index].restored_to =
                    Some(item.destination.to_string_lossy().into_owned());
                self.quarantine_snapshots.remove(&item.rel_path);
                self.restored_snapshots
                    .insert(item.rel_path.clone(), restored_bytes);
                self.restored_destinations
                    .insert(item.rel_path.clone(), item.destination.clone());
            }
            if let Some(candidate) = self.analysis.as_mut().and_then(|analysis| {
                analysis
                    .candidates
                    .iter_mut()
                    .find(|candidate| candidate.rel_path == item.rel_path)
            }) {
                candidate.status = SpaceCandidateStatus::Restored;
            }
            total_bytes = total_bytes.saturating_add(item.bytes);
            all_verified = all_verified && verified;
            restored.push(RestoredItem {
                rel_path: item.rel_path,
                bytes: item.bytes,
                verified,
            });
        }
        self.flush_journal()?;
        Ok(UndoReport {
            restored,
            total_bytes,
            all_verified,
        })
    }

    /// Copy a quarantined item to `dest_path` without claiming verification
    /// against the original path or mutating the quarantine journal.
    ///
    /// The staged item and the original path are never modified or removed.
    /// The returned receipt always records `verified_against_original: false`
    /// together with an explicit provenance note.
    ///
    /// # Errors
    ///
    /// Returns [`DesktopSpaceError::NotCandidate`] when no active quarantine
    /// record exists, [`DesktopSpaceError::RestoreTargetOccupied`] when
    /// `dest_path` already exists, [`DesktopSpaceError::PathEscapesRoot`] when
    /// `dest_path` aliases the original path or lies inside staged storage,
    /// and [`DesktopSpaceError::VerificationFailed`] or
    /// [`DesktopSpaceError::Io`] when the staged item is invalid or copying
    /// fails.
    pub fn save_unverified_copy_to(
        &self,
        rel_path: &str,
        dest_path: &Path,
    ) -> Result<crate::cleanup_quarantine::UnverifiedCopyReceipt, DesktopSpaceError> {
        let normalized = normalize_rel_path(rel_path)
            .ok_or_else(|| DesktopSpaceError::PathEscapesRoot(rel_path.to_string()))?;
        let record = self
            .journal
            .records
            .iter()
            .rev()
            .find(|record| {
                record.rel_path == normalized
                    && !record.undone
                    && !record.purged
                    && self.record_belongs_to_current_root(record)
            })
            .cloned()
            .ok_or_else(|| DesktopSpaceError::NotCandidate(normalized.clone()))?;
        let items_dir = self.config.quarantine_root.join(QUARANTINE_ITEMS_DIR);
        let staged = ensure_contained_under(&items_dir, &record.quarantine_rel, &record.rel_path)?;
        let staged_meta = match fs::symlink_metadata(&staged) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(DesktopSpaceError::VerificationFailed(format!(
                    "{} (staged bytes missing)",
                    record.rel_path
                )));
            }
            Err(error) => {
                return Err(DesktopSpaceError::Io(format!(
                    "inspect staged {}: {error}",
                    staged.display()
                )));
            }
        };
        if is_symlink_or_reparse(&staged_meta) {
            return Err(DesktopSpaceError::VerificationFailed(format!(
                "{} (staged path is a symlink or reparse point)",
                record.rel_path
            )));
        }
        let root_abs =
            fs::canonicalize(&self.config.root).unwrap_or_else(|_| self.config.root.clone());
        let original_path = root_abs.join(&normalized);
        let staged_abs = fs::canonicalize(&staged).unwrap_or_else(|_| staged.clone());
        let dest_abs = if dest_path.is_absolute() {
            dest_path.to_path_buf()
        } else {
            std::env::current_dir()
                .map(|cwd| cwd.join(dest_path))
                .unwrap_or_else(|_| dest_path.to_path_buf())
        };
        if dest_abs == original_path
            || dest_abs.starts_with(&staged_abs)
            || dest_path.starts_with(&staged)
        {
            return Err(DesktopSpaceError::PathEscapesRoot(normalized.clone()));
        }
        if fs::symlink_metadata(dest_path).is_ok() {
            return Err(DesktopSpaceError::RestoreTargetOccupied(normalized.clone()));
        }
        let (is_dir, copied_bytes, exported_revision) =
            crate::cleanup_quarantine::copy_unverified_path_readonly(&staged, dest_path).map_err(
                |error| {
                    DesktopSpaceError::Io(format!(
                        "copy unverified {} to {}: {error}",
                        staged.display(),
                        dest_path.display()
                    ))
                },
            )?;
        Ok(crate::cleanup_quarantine::UnverifiedCopyReceipt {
            rel_path: record.rel_path.clone(),
            destination: dest_path.to_path_buf(),
            is_dir,
            copied_bytes,
            verified_against_original: false,
            provenance_note: format!(
                "unverified read-only export of quarantined item `{}` (staged `{}`) to `{}`; not verified against original pre-quarantine revision",
                record.rel_path,
                record.quarantine_rel,
                dest_path.display()
            ),
            exported_revision,
        })
    }

    /// Build a reviewable purge plan for active quarantined items.
    ///
    /// # Errors
    ///
    /// Returns [`DesktopSpaceError::Cancelled`] when cancellation was
    /// requested, [`DesktopSpaceError::NothingToUndo`] when there are no active
    /// items to purge, [`DesktopSpaceError::NotCandidate`] when a requested
    /// target is not active, and [`DesktopSpaceError::VerificationFailed`] when
    /// staged content is missing, unsafe, or no longer matches its journal
    /// proof.
    pub fn prepare_purge_quarantine(
        &self,
        targets: Option<&[String]>,
    ) -> Result<crate::cleanup_quarantine::PurgePlan, DesktopSpaceError> {
        fn reject_symlinks_in_tree(root: &Path, label: &str) -> Result<(), DesktopSpaceError> {
            let mut stack = vec![root.to_path_buf()];
            while let Some(directory) = stack.pop() {
                let entries = fs::read_dir(&directory).map_err(|error| {
                    DesktopSpaceError::Io(format!(
                        "read quarantine tree {}: {error}",
                        directory.display()
                    ))
                })?;
                for entry in entries {
                    let entry = entry.map_err(|error| {
                        DesktopSpaceError::Io(format!(
                            "read quarantine tree entry in {}: {error}",
                            directory.display()
                        ))
                    })?;
                    let path = entry.path();
                    let metadata = fs::symlink_metadata(&path).map_err(|error| {
                        DesktopSpaceError::Io(format!(
                            "inspect quarantine tree entry {}: {error}",
                            path.display()
                        ))
                    })?;
                    if is_symlink_or_reparse(&metadata) {
                        return Err(DesktopSpaceError::VerificationFailed(format!(
                            "{label} (symlink or reparse point inside quarantine tree)"
                        )));
                    }
                    if metadata.is_dir() {
                        stack.push(path);
                    }
                }
            }
            Ok(())
        }

        if self.cancelled {
            return Err(DesktopSpaceError::Cancelled);
        }
        let mut active_indices: Vec<usize> = Vec::new();
        for (index, record) in self.journal.records.iter().enumerate() {
            if !record.undone && !record.purged && self.record_belongs_to_current_root(record) {
                active_indices.push(index);
            }
        }
        let chosen_indices: Vec<usize> = match targets {
            Some(targets) => {
                if targets.is_empty() {
                    return Err(DesktopSpaceError::NothingToUndo);
                }
                let mut requested: BTreeSet<String> = BTreeSet::new();
                for target in targets {
                    let normalized = normalize_rel_path(target)
                        .ok_or_else(|| DesktopSpaceError::NotCandidate(target.clone()))?;
                    requested.insert(normalized);
                }
                let mut found: BTreeSet<String> = BTreeSet::new();
                let mut indices: Vec<usize> = Vec::new();
                for &index in &active_indices {
                    let rel_path = &self.journal.records[index].rel_path;
                    if requested.contains(rel_path) {
                        found.insert(rel_path.clone());
                        indices.push(index);
                    }
                }
                for target in &requested {
                    if !found.contains(target) {
                        return Err(DesktopSpaceError::NotCandidate(target.clone()));
                    }
                }
                indices
            }
            None => active_indices,
        };
        if chosen_indices.is_empty() {
            return Err(DesktopSpaceError::NothingToUndo);
        }
        let items_dir = self.config.quarantine_root.join(QUARANTINE_ITEMS_DIR);
        let mut ordered: Vec<(String, usize)> = chosen_indices
            .into_iter()
            .map(|index| (self.journal.records[index].rel_path.clone(), index))
            .collect();
        ordered.sort_by(|left, right| left.0.cmp(&right.0));
        let mut items: Vec<crate::cleanup_quarantine::PurgePlanItem> = Vec::new();
        for (_, index) in ordered {
            let record = self.journal.records[index].clone();
            let normalized = normalize_rel_path(&record.rel_path)
                .ok_or_else(|| DesktopSpaceError::PathEscapesRoot(record.rel_path.clone()))?;
            if normalized != record.rel_path {
                return Err(DesktopSpaceError::PathEscapesRoot(record.rel_path.clone()));
            }
            let normalized_quarantine =
                normalize_rel_path(&record.quarantine_rel).ok_or_else(|| {
                    DesktopSpaceError::VerificationFailed(format!(
                        "{} (invalid quarantine path)",
                        record.rel_path
                    ))
                })?;
            if normalized_quarantine != record.quarantine_rel {
                return Err(DesktopSpaceError::VerificationFailed(format!(
                    "{} (invalid quarantine path)",
                    record.rel_path
                )));
            }
            let staged =
                ensure_contained_under(&items_dir, &record.quarantine_rel, &record.rel_path)?;
            let staged_meta = match fs::symlink_metadata(&staged) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    return Err(DesktopSpaceError::VerificationFailed(format!(
                        "{} (staged bytes missing)",
                        record.rel_path
                    )));
                }
                Err(error) => {
                    return Err(DesktopSpaceError::Io(format!(
                        "inspect staged {}: {error}",
                        staged.display()
                    )));
                }
            };
            if is_symlink_or_reparse(&staged_meta) {
                return Err(DesktopSpaceError::VerificationFailed(format!(
                    "{} (staged path is a symlink or reparse point)",
                    record.rel_path
                )));
            }
            let is_dir = staged_meta.is_dir();
            if !is_dir && !staged_meta.is_file() {
                return Err(DesktopSpaceError::VerificationFailed(format!(
                    "{} (staged path has unsupported type)",
                    record.rel_path
                )));
            }
            let expected_revision = if is_dir {
                reject_symlinks_in_tree(&staged, &record.rel_path)?;
                let snapshot = collect_tree_snapshot(&staged).map_err(|error| {
                    DesktopSpaceError::VerificationFailed(format!("{} ({error})", record.rel_path))
                })?;
                if let Some(manifest) = &record.tree_manifest {
                    if snapshot.entries != *manifest {
                        return Err(DesktopSpaceError::VerificationFailed(
                            record.rel_path.clone(),
                        ));
                    }
                }
                let revision = tree_manifest_revision(&snapshot.entries);
                if let Some(expected) = &record.original_revision {
                    if revision != *expected {
                        return Err(DesktopSpaceError::VerificationFailed(
                            record.rel_path.clone(),
                        ));
                    }
                }
                revision
            } else {
                let bytes = fs::read(&staged).map_err(|error| {
                    DesktopSpaceError::Io(format!("read staged {}: {error}", staged.display()))
                })?;
                let revision = ContentRevision::of_bytes(&bytes);
                if let Some(expected) = &record.original_revision {
                    if revision != *expected {
                        return Err(DesktopSpaceError::VerificationFailed(
                            record.rel_path.clone(),
                        ));
                    }
                }
                revision
            };
            items.push(crate::cleanup_quarantine::PurgePlanItem {
                rel_path: record.rel_path,
                staging_rel: record.quarantine_rel,
                bytes: record.bytes,
                is_dir,
                expected_revision,
            });
        }
        let total_bytes = items.iter().map(|item| item.bytes).sum();
        let confirmation_token =
            crate::cleanup_quarantine::compute_purge_confirmation_token(&items);
        Ok(crate::cleanup_quarantine::PurgePlan {
            items,
            confirmation_token,
            total_bytes,
        })
    }

    /// Permanently purge staged items after explicit confirmation.
    ///
    /// # Errors
    ///
    /// Returns [`DesktopSpaceError::Cancelled`] when cancellation was
    /// requested, [`DesktopSpaceError::ManifestMismatch`] when confirmation is
    /// missing or the plan token is invalid, and
    /// [`DesktopSpaceError::VerificationFailed`] or
    /// [`DesktopSpaceError::Io`] when any item drifts before deletion. All
    /// items are validated before anything is removed.
    pub fn confirm_purge_quarantine(
        &mut self,
        plan: &crate::cleanup_quarantine::PurgePlan,
        confirmation_token: &str,
        explicit_confirm: bool,
    ) -> Result<crate::cleanup_quarantine::PurgeReceipt, DesktopSpaceError> {
        fn reject_symlinks_in_tree(root: &Path, label: &str) -> Result<(), DesktopSpaceError> {
            let mut stack = vec![root.to_path_buf()];
            while let Some(directory) = stack.pop() {
                let entries = fs::read_dir(&directory).map_err(|error| {
                    DesktopSpaceError::Io(format!(
                        "read quarantine tree {}: {error}",
                        directory.display()
                    ))
                })?;
                for entry in entries {
                    let entry = entry.map_err(|error| {
                        DesktopSpaceError::Io(format!(
                            "read quarantine tree entry in {}: {error}",
                            directory.display()
                        ))
                    })?;
                    let path = entry.path();
                    let metadata = fs::symlink_metadata(&path).map_err(|error| {
                        DesktopSpaceError::Io(format!(
                            "inspect quarantine tree entry {}: {error}",
                            path.display()
                        ))
                    })?;
                    if is_symlink_or_reparse(&metadata) {
                        return Err(DesktopSpaceError::VerificationFailed(format!(
                            "{label} (symlink or reparse point inside quarantine tree)"
                        )));
                    }
                    if metadata.is_dir() {
                        stack.push(path);
                    }
                }
            }
            Ok(())
        }

        struct PreparedPurge {
            record_index: usize,
            rel_path: String,
            staged: PathBuf,
            bytes: u64,
            probes: Vec<crate::cleanup_quarantine::PurgeFileProbe>,
        }

        if self.cancelled {
            return Err(DesktopSpaceError::Cancelled);
        }
        let recomputed = crate::cleanup_quarantine::compute_purge_confirmation_token(&plan.items);
        if !explicit_confirm
            || plan.items.is_empty()
            || confirmation_token != plan.confirmation_token
            || plan.confirmation_token != recomputed
        {
            return Err(DesktopSpaceError::ManifestMismatch);
        }
        let items_dir = self.config.quarantine_root.join(QUARANTINE_ITEMS_DIR);
        let mut prepared: Vec<PreparedPurge> = Vec::new();
        for item in &plan.items {
            let normalized = normalize_rel_path(&item.rel_path).ok_or_else(|| {
                DesktopSpaceError::VerificationFailed(format!(
                    "{} (invalid purge path)",
                    item.rel_path
                ))
            })?;
            if normalized != item.rel_path {
                return Err(DesktopSpaceError::VerificationFailed(format!(
                    "{} (invalid purge path)",
                    item.rel_path
                )));
            }
            let record_index = self
                .journal
                .records
                .iter()
                .enumerate()
                .rev()
                .find(|(_, record)| {
                    record.rel_path == normalized
                        && !record.undone
                        && !record.purged
                        && self.record_belongs_to_current_root(record)
                })
                .map(|(index, _)| index)
                .ok_or_else(|| {
                    DesktopSpaceError::VerificationFailed(format!(
                        "{} (quarantine record is no longer active)",
                        item.rel_path
                    ))
                })?;
            let record = self.journal.records[record_index].clone();
            if record.quarantine_rel != item.staging_rel {
                return Err(DesktopSpaceError::VerificationFailed(format!(
                    "{} (quarantine path drifted)",
                    item.rel_path
                )));
            }
            let staged =
                ensure_contained_under(&items_dir, &record.quarantine_rel, &record.rel_path)?;
            let staged_meta = match fs::symlink_metadata(&staged) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    return Err(DesktopSpaceError::VerificationFailed(format!(
                        "{} (staged bytes missing)",
                        record.rel_path
                    )));
                }
                Err(error) => {
                    return Err(DesktopSpaceError::Io(format!(
                        "inspect staged {}: {error}",
                        staged.display()
                    )));
                }
            };
            if is_symlink_or_reparse(&staged_meta) {
                return Err(DesktopSpaceError::VerificationFailed(format!(
                    "{} (staged path is a symlink or reparse point)",
                    record.rel_path
                )));
            }
            let is_dir = staged_meta.is_dir();
            if !is_dir && !staged_meta.is_file() {
                return Err(DesktopSpaceError::VerificationFailed(format!(
                    "{} (staged path has unsupported type)",
                    record.rel_path
                )));
            }
            if is_dir != item.is_dir {
                return Err(DesktopSpaceError::VerificationFailed(format!(
                    "{} (staged type drifted)",
                    record.rel_path
                )));
            }
            let probes = if is_dir {
                reject_symlinks_in_tree(&staged, &record.rel_path)?;
                let snapshot = collect_tree_snapshot(&staged).map_err(|error| {
                    DesktopSpaceError::VerificationFailed(format!("{} ({error})", record.rel_path))
                })?;
                let actual = tree_manifest_revision(&snapshot.entries);
                if actual != item.expected_revision {
                    return Err(DesktopSpaceError::VerificationFailed(
                        record.rel_path.clone(),
                    ));
                }
                if let Some(manifest) = &record.tree_manifest {
                    if snapshot.entries != *manifest {
                        return Err(DesktopSpaceError::VerificationFailed(
                            record.rel_path.clone(),
                        ));
                    }
                }
                if let Some(expected) = &record.original_revision {
                    if actual != *expected {
                        return Err(DesktopSpaceError::VerificationFailed(
                            record.rel_path.clone(),
                        ));
                    }
                }
                crate::cleanup_quarantine::collect_tree_purge_probes(&staged).map_err(|error| {
                    DesktopSpaceError::Io(format!(
                        "probe staged tree {}: {error}",
                        staged.display()
                    ))
                })?
            } else {
                let bytes = fs::read(&staged).map_err(|error| {
                    DesktopSpaceError::Io(format!("read staged {}: {error}", staged.display()))
                })?;
                let actual = ContentRevision::of_bytes(&bytes);
                if actual != item.expected_revision {
                    return Err(DesktopSpaceError::VerificationFailed(
                        record.rel_path.clone(),
                    ));
                }
                if let Some(expected) = &record.original_revision {
                    if actual != *expected {
                        return Err(DesktopSpaceError::VerificationFailed(
                            record.rel_path.clone(),
                        ));
                    }
                }
                vec![
                    crate::cleanup_quarantine::snapshot_file_for_purge(&staged).map_err(
                        |error| {
                            DesktopSpaceError::Io(format!(
                                "probe staged file {}: {error}",
                                staged.display()
                            ))
                        },
                    )?,
                ]
            };
            prepared.push(PreparedPurge {
                record_index,
                rel_path: record.rel_path,
                staged,
                bytes: record.bytes,
                probes,
            });
        }

        let before_free = crate::cleanup_quarantine::probe_volume_free_bytes_for_purge(
            &self.config.quarantine_root,
        );
        let mut all_probes: Vec<crate::cleanup_quarantine::PurgeFileProbe> = Vec::new();
        let mut purged_paths: Vec<String> = Vec::new();
        let mut record_indices: Vec<(usize, String)> = Vec::new();
        let mut total_bytes: u64 = 0;
        for entry in prepared {
            crate::cleanup_quarantine::remove_path_no_symlink_follow(&entry.staged).map_err(
                |error| {
                    DesktopSpaceError::Io(format!(
                        "remove staged {}: {error}",
                        entry.staged.display()
                    ))
                },
            )?;
            all_probes.extend(entry.probes);
            total_bytes = total_bytes.saturating_add(entry.bytes);
            purged_paths.push(entry.rel_path.clone());
            record_indices.push((entry.record_index, entry.rel_path));
        }
        let after_free = crate::cleanup_quarantine::probe_volume_free_bytes_for_purge(
            &self.config.quarantine_root,
        );
        let release_metrics = crate::cleanup_quarantine::compute_purge_release_metrics(
            &all_probes,
            before_free,
            after_free,
        );
        for (record_index, rel_path) in record_indices {
            self.journal.records[record_index].purged = true;
            self.quarantine_snapshots.remove(&rel_path);
            self.quarantine_tree_snapshots.remove(&rel_path);
        }
        self.flush_journal()?;
        #[allow(unused_mut)]
        let mut receipt = crate::cleanup_quarantine::PurgeReceipt {
            purged: purged_paths,
            total_bytes,
            space_release_metrics: release_metrics,
            ledger_path: None,
            ledger_event_id: None,
            ledger_summary: None,
            ledger_warning: None,
        };
        #[cfg(feature = "directory")]
        {
            let ledger_file = self.config.savings_ledger_path.clone().unwrap_or_else(|| {
                self.config
                    .root
                    .join(".diffspan")
                    .join(crate::workbench_hub::SAVINGS_LEDGER_FILE_NAME)
            });
            let event_id = format!("purge-{}", plan.confirmation_token);
            let project_id = self
                .config
                .root
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "workspace".to_string());
            let rel_label = if receipt.purged.len() == 1 {
                receipt.purged[0].clone()
            } else {
                receipt.purged.join(",")
            };
            let timestamp_unix_ms = u64::try_from(self.config.now_unix_seconds.max(0))
                .unwrap_or(0)
                .saturating_mul(1_000);
            let ledger_result =
                crate::workbench_hub::LongTermSavingsLedger::load_from_path(&ledger_file)
                    .map_err(|error| error.to_string())
                    .and_then(|mut ledger| {
                        ledger
                            .record_purge_receipt(
                                &event_id,
                                &project_id,
                                &rel_label,
                                &receipt,
                                timestamp_unix_ms,
                            )
                            .map_err(|error| error.to_string())?;
                        ledger
                            .save_to_path(&ledger_file)
                            .map_err(|error| error.to_string())?;
                        Ok(ledger)
                    });
            match ledger_result {
                Ok(ledger) => {
                    let summary = ledger.summary();
                    receipt.ledger_path = Some(ledger_file.to_string_lossy().into_owned());
                    receipt.ledger_event_id = Some(event_id);
                    receipt.ledger_summary = Some(crate::cleanup_quarantine::PurgeLedgerSummary {
                        actually_freed_bytes: summary.actually_freed_bytes,
                        purged_events: summary.purged_events,
                        total_entries: summary.total_entries,
                        last_updated_unix_ms: summary.last_updated_unix_ms,
                    });
                }
                Err(error) => {
                    receipt.ledger_path = None;
                    receipt.ledger_event_id = None;
                    receipt.ledger_summary = None;
                    receipt.ledger_warning = Some(error.clone());
                    return Err(DesktopSpaceError::LedgerWriteFailed {
                        receipt: Box::new(receipt),
                        error,
                    });
                }
            }
        }
        Ok(receipt)
    }

    /// Verify that a restored file or directory on disk still matches its
    /// journaled post-restore state.
    ///
    /// Returns `Ok(true)` only when a journal record for `rel_path` is marked
    /// `undone`, the restored path exists (at the original root or the
    /// recorded alternate restore destination), and its content matches the
    /// journaled `original_revision` (and, when available, the exact in-session
    /// snapshot). Directory trees are compared recursively against their tree
    /// manifest. Returns `Ok(false)` when the record is not undone, the path is
    /// missing, or content differs; returns
    /// [`DesktopSpaceError::NotCandidate`] when no journal record exists.
    pub fn verify_restored_file_or_tree(&self, rel_path: &str) -> Result<bool, DesktopSpaceError> {
        let normalized = normalize_rel_path(rel_path)
            .ok_or_else(|| DesktopSpaceError::PathEscapesRoot(rel_path.to_string()))?;
        let record = self
            .journal
            .records
            .iter()
            .rev()
            .find(|record| record.rel_path == normalized)
            .cloned()
            .ok_or_else(|| DesktopSpaceError::NotCandidate(normalized.clone()))?;
        if !record.undone || record.purged {
            return Ok(false);
        }
        let path = match self.restored_destinations.get(&normalized) {
            Some(destination) => destination.clone(),
            None => match record.restored_to.as_deref() {
                Some(destination) => PathBuf::from(destination),
                None => self.config.root.join(&normalized),
            },
        };
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(error) => {
                return Err(DesktopSpaceError::Io(format!(
                    "inspect {}: {error}",
                    path.display()
                )));
            }
        };
        if is_symlink_or_reparse(&metadata) {
            return Ok(false);
        }
        if metadata.is_dir() {
            let manifest = match &record.tree_manifest {
                Some(manifest) => manifest,
                None => return Ok(false),
            };
            let live = match collect_tree_snapshot(&path) {
                Ok(snapshot) => snapshot,
                Err(_) => return Ok(false),
            };
            return Ok(live.entries == *manifest);
        }
        if !metadata.is_file() {
            return Ok(false);
        }
        let expected_rev = match &record.original_revision {
            Some(expected_rev) => expected_rev,
            None => return Ok(false),
        };
        let bytes = fs::read(&path).map_err(|error| {
            DesktopSpaceError::Io(format!("read restored {}: {error}", path.display()))
        })?;
        let mut verified = ContentRevision::of_bytes(&bytes) == *expected_rev;
        if let Some(snapshot) = self.restored_snapshots.get(&normalized) {
            verified = verified && exact_bytes_same(&bytes, snapshot);
        }
        Ok(verified)
    }

    /// Export the analysis, journal and UI summary for serialization.
    ///
    /// Summary totals are derived from the per-item arrays in the returned
    /// export, so they always match.
    ///
    /// # Errors
    ///
    /// Returns [`DesktopSpaceError::NotAnalyzed`] before analysis.
    pub fn export(&self) -> Result<SpaceExport, DesktopSpaceError> {
        let analysis = self.analysis()?;
        Ok(SpaceExport {
            schema_version: DESKTOP_SPACE_SCHEMA_VERSION.to_string(),
            window_days: analysis.window_days,
            ui_summary: build_ui_summary(analysis),
            deltas: analysis.deltas.clone(),
            large_files: analysis.large_files.clone(),
            caches: analysis.caches.clone(),
            duplicate_groups: analysis.duplicate_groups.clone(),
            candidates: analysis.candidates.clone(),
            quarantine_journal: self.scoped_records.clone(),
            directory_audits: analysis.directory_audits.clone(),
        })
    }

    /// Persist the quarantine journal under the quarantine root.
    fn flush_journal(&mut self) -> Result<(), DesktopSpaceError> {
        self.refresh_scoped_records();
        let journal_dir = self.config.quarantine_root.join(QUARANTINE_JOURNAL_DIR);
        fs::create_dir_all(&journal_dir).map_err(|error| {
            DesktopSpaceError::Io(format!(
                "create journal dir {}: {error}",
                journal_dir.display()
            ))
        })?;
        let journal_path = journal_dir.join(QUARANTINE_JOURNAL_FILE);
        let raw = serde_json::to_string_pretty(&self.journal).map_err(|error| {
            DesktopSpaceError::Io(format!("encode quarantine journal: {error}"))
        })?;
        fs::write(&journal_path, raw.as_bytes()).map_err(|error| {
            DesktopSpaceError::Io(format!(
                "write quarantine journal {}: {error}",
                journal_path.display()
            ))
        })?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Drafts flow: types
// ---------------------------------------------------------------------------

/// Caller-facing configuration for the offline multi-draft organizer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopDraftsConfig {
    /// Directory whose regular files are loaded as drafts at open time.
    pub workspace_root: PathBuf,
    /// Optional draft name selected as the baseline; defaults to the first
    /// draft in deterministic name order.
    pub baseline_name: Option<String>,
    /// Typography/formatting normalization used for grouping and edits.
    pub normalization: NormalizationRules,
    /// Dialect used for unique-content analysis.
    pub dialect: ContentDialect,
}

impl DesktopDraftsConfig {
    /// Build a text-dialect offline configuration with typography defaults.
    pub fn new(workspace_root: PathBuf) -> Self {
        Self {
            workspace_root,
            baseline_name: None,
            normalization: NormalizationRules::typography_defaults(),
            dialect: ContentDialect::Text,
        }
    }
}

/// Offline capability declaration of the drafts organizer.
///
/// The flow performs no network access, reads no subscription state and uses
/// no external host integration, so every field is constant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DraftsOfflineStatus {
    /// Always `true`: the flow performs no network access.
    pub offline_only: bool,
    /// Always `false`: no subscription gate exists.
    pub requires_subscription: bool,
    /// Always `false`: no external host integration is used.
    pub external_host_dependencies: bool,
    /// Always `false`: the flow never inspects subscription environment state.
    pub subscription_detected: bool,
}

/// Return the offline capability declaration for the drafts organizer.
pub fn drafts_offline_status() -> DraftsOfflineStatus {
    DraftsOfflineStatus {
        offline_only: DRAFTS_OFFLINE_ONLY,
        requires_subscription: DRAFTS_REQUIRES_SUBSCRIPTION,
        external_host_dependencies: false,
        subscription_detected: false,
    }
}

/// Kind of draft group exposed by the organizer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DraftGroupKind {
    /// Group sharing an exact content key.
    Exact,
    /// Group sharing a typography-normalized key.
    Normalized,
}

impl DraftGroupKind {
    /// Stable snake-case label of the group kind.
    pub const fn as_str(self) -> &'static str {
        match self {
            DraftGroupKind::Exact => "exact",
            DraftGroupKind::Normalized => "normalized",
        }
    }
}

/// One draft group the organizer can jump to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DraftGroupView {
    /// Stable group identifier (`exact:<key>` or `normalized:<key>`).
    pub group_id: String,
    /// Whether the group is exact-content or normalization-based.
    pub kind: DraftGroupKind,
    /// Grouping key of the underlying report.
    pub group_key: String,
    /// Member draft names in input order.
    pub members: Vec<String>,
    /// Number of members in the group.
    pub size: usize,
    /// Whether more than one draft shares this group key.
    pub has_duplicates: bool,
}

/// One major (substantive) located change in a draft relative to the baseline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubstantiveChange {
    /// Change kind label (`changed`, `left_only`, `right_only`).
    pub kind: String,
    /// 1-based baseline line, when known.
    pub left_line: Option<u64>,
    /// 1-based draft line, when known.
    pub right_line: Option<u64>,
    /// Baseline line text, when known.
    pub left_text: Option<String>,
    /// Draft line text, when known.
    pub right_text: Option<String>,
}

/// Substantive-edit summary of one draft against the baseline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubstantiveEdit {
    /// Draft name.
    pub draft_name: String,
    /// Draft index in deterministic name order.
    pub draft_index: usize,
    /// Major located changes, in result order.
    pub major_changes: Vec<SubstantiveChange>,
    /// Number of minor (rule-absorbed) changes in the same comparison.
    pub minor_change_count: usize,
}

/// One unique trailing paragraph carried by a single draft.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UniqueParagraph {
    /// Draft carrying the unique paragraph.
    pub draft_name: String,
    /// Draft index in deterministic name order.
    pub draft_index: usize,
    /// 1-based line number in the draft, when known.
    pub line: Option<usize>,
    /// Original paragraph content.
    pub content: String,
    /// Typography-normalized paragraph content.
    pub normalized_content: String,
}

/// Detail view returned after jumping to one draft.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DraftDetail {
    /// Draft name.
    pub draft_name: String,
    /// Draft index in deterministic name order.
    pub draft_index: usize,
    /// Identifiers of every group containing this draft.
    pub group_ids: Vec<String>,
    /// Major located changes of this draft against the baseline.
    pub substantive_edits: Vec<SubstantiveChange>,
    /// Unique trailing paragraphs carried by this draft.
    pub unique_paragraphs: Vec<UniqueParagraph>,
    /// Whether the draft holds a keep lock.
    pub keep_locked: bool,
    /// Whether the draft is accepted into the merge preview.
    pub accepted_for_merge: bool,
}

/// One conflict between two drafts editing the same baseline line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeConflict {
    /// 1-based baseline line both drafts edit.
    pub left_line: u64,
    /// Draft whose edit was applied first.
    pub first_draft: String,
    /// Draft whose edit was rejected by the conflict rule.
    pub second_draft: String,
    /// Effective text from the first draft (empty for a removal).
    pub first_text: String,
    /// Text the second draft wanted (empty for a removal).
    pub second_text: String,
}

/// Deterministic preview of the merged draft content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergePreview {
    /// Schema version (`diff-sdk/desktop-drafts-flow/1`).
    pub schema_version: String,
    /// Baseline draft name.
    pub baseline_name: String,
    /// Drafts included in the merge, in workspace order.
    pub included_drafts: Vec<String>,
    /// Drafts excluded from the merge, in workspace order.
    pub excluded_drafts: Vec<String>,
    /// Keep-locked drafts, in workspace order.
    pub kept_locked: Vec<String>,
    /// Merged lines.
    pub lines: Vec<String>,
    /// Merged text (`lines` joined by LF with a trailing LF when non-empty).
    pub merged_text: String,
    /// Unique head, middle, and tail paragraphs (and CSV cells) included in
    /// the merge, in report order.
    pub unique_paragraphs_included: Vec<UniqueParagraph>,
    /// Conflicts detected while applying edits; the first edit wins.
    pub conflicts: Vec<MergeConflict>,
    /// Content revision of `merged_text`.
    pub preview_digest: ContentRevision,
}

/// Digest-bound Save-As plan awaiting explicit confirmation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SaveAsPlan {
    /// Target path the merged text would be written to.
    pub target_path: PathBuf,
    /// Digest binding the exact previewed bytes.
    pub preview_digest: ContentRevision,
    /// Number of bytes that would be written.
    pub bytes: u64,
    /// Merged text that would be written.
    pub merged_text: String,
    /// Source-draft digests captured when the plan was prepared.
    #[serde(default)]
    pub source_revisions: BTreeMap<String, ContentRevision>,
    /// Number of substantive conflicts present when the plan was prepared.
    #[serde(default)]
    pub unresolved_conflict_count: usize,
    /// Always `true`: confirmation is required before any write.
    pub requires_explicit_confirmation: bool,
}

/// Receipt of a confirmed, read-back-verified Save-As write.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SaveAsReceipt {
    /// Schema version (`diff-sdk/desktop-drafts-flow/1`).
    pub schema_version: String,
    /// Target path that was written.
    pub target_path: PathBuf,
    /// Bytes read back from the target.
    pub written_bytes: u64,
    /// Whether the read-back matched the previewed bytes bit-for-bit.
    pub readback_verified: bool,
    /// Digest of the previewed bytes.
    pub preview_digest: ContentRevision,
    /// Digest of the bytes read back from the target.
    pub readback_digest: ContentRevision,
}

/// Structured failure raised by [`DesktopDraftsFlow`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DesktopDraftsError {
    /// Filesystem access failed (message carries context).
    Io(String),
    /// The workspace contains no drafts.
    EmptyWorkspace(String),
    /// The requested draft does not exist.
    DraftNotFound(String),
    /// The requested group does not exist.
    GroupNotFound(String),
    /// The draft holds a keep lock and cannot be dismissed.
    KeepLocked(String),
    /// Explicit confirmation was not supplied.
    ConfirmationRequired,
    /// No Save-As plan has been prepared.
    NoPreparedSave,
    /// The confirmation digest does not match the prepared plan.
    PlanMismatch,
    /// The flow is cancelled.
    Cancelled,
    /// The Save-As target already exists.
    TargetOccupied(String),
    /// The merged preview contains only whitespace.
    EmptyPreview,
    /// The merge preview has unresolved substantive conflicts that require
    /// explicit acknowledgement before Save-As.
    UnresolvedConflicts(usize),
    /// A source draft changed after the plan was prepared.
    StaleSource {
        /// Name of the changed draft.
        draft_name: String,
        /// Digest expected when the plan was prepared.
        expected: ContentRevision,
        /// Digest observed when re-reading the draft, if readable.
        actual: Option<ContentRevision>,
    },
    /// The read-back did not match the previewed bytes.
    ReadbackMismatch(String),
    /// A comparison request did not complete.
    CompareFailed(String),
}

impl fmt::Display for DesktopDraftsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DesktopDraftsError::Io(message) => write!(f, "drafts flow I/O failed: {message}"),
            DesktopDraftsError::EmptyWorkspace(root) => {
                write!(f, "workspace `{root}` contains no drafts")
            }
            DesktopDraftsError::DraftNotFound(name) => write!(f, "draft `{name}` does not exist"),
            DesktopDraftsError::GroupNotFound(id) => write!(f, "draft group `{id}` does not exist"),
            DesktopDraftsError::KeepLocked(name) => {
                write!(f, "draft `{name}` is keep-locked and cannot be dismissed")
            }
            DesktopDraftsError::ConfirmationRequired => {
                write!(f, "explicit confirmation is required before Save-As")
            }
            DesktopDraftsError::NoPreparedSave => write!(f, "no Save-As plan has been prepared"),
            DesktopDraftsError::PlanMismatch => {
                write!(
                    f,
                    "confirmation digest does not match the prepared Save-As plan"
                )
            }
            DesktopDraftsError::Cancelled => write!(f, "drafts flow is cancelled"),
            DesktopDraftsError::TargetOccupied(path) => {
                write!(f, "Save-As target `{path}` already exists")
            }
            DesktopDraftsError::EmptyPreview => write!(f, "Save-As preview is empty"),
            DesktopDraftsError::UnresolvedConflicts(count) => write!(
                f,
                "The merge preview has unresolved substantive conflicts that require explicit acknowledgement before Save-As ({count})"
            ),
            DesktopDraftsError::StaleSource {
                draft_name,
                expected,
                actual,
            } => match actual {
                Some(actual) => write!(
                    f,
                    "source draft `{draft_name}` changed: expected {}, found {}",
                    expected.as_str(),
                    actual.as_str()
                ),
                None => write!(
                    f,
                    "source draft `{draft_name}` is no longer readable (expected {})",
                    expected.as_str()
                ),
            },
            DesktopDraftsError::ReadbackMismatch(path) => {
                write!(f, "read-back verification failed for `{path}`")
            }
            DesktopDraftsError::CompareFailed(context) => {
                write!(f, "comparison did not complete: {context}")
            }
        }
    }
}

impl std::error::Error for DesktopDraftsError {}

// ---------------------------------------------------------------------------
// Drafts flow: internals
// ---------------------------------------------------------------------------

/// One draft loaded from the workspace.
#[derive(Debug, Clone)]
struct LoadedDraft {
    /// Slash-normalized name relative to the workspace root.
    name: String,
    /// Filesystem path the draft was loaded from.
    path: PathBuf,
    /// Digest of the draft bytes when loaded.
    revision: ContentRevision,
    /// Raw draft bytes.
    bytes: Vec<u8>,
    /// Raw display lines (LF-split, without a trailing empty line).
    lines: Vec<String>,
}

/// Load every regular file under `workspace_root`, sorted by name.
fn load_drafts(workspace_root: &Path) -> Result<Vec<LoadedDraft>, DesktopDraftsError> {
    if !workspace_root.is_dir() {
        return Err(DesktopDraftsError::Io(format!(
            "workspace root {} is not a directory",
            workspace_root.display()
        )));
    }
    let mut files: Vec<(String, PathBuf)> = Vec::new();
    let mut visited: HashSet<PathBuf> = HashSet::new();
    let mut stack: Vec<(PathBuf, usize)> = vec![(workspace_root.to_path_buf(), 0)];
    while let Some((directory, depth)) = stack.pop() {
        if depth > MAX_WALK_DEPTH {
            continue;
        }
        let identity = fs::canonicalize(&directory).unwrap_or_else(|_| directory.clone());
        if !visited.insert(identity) {
            continue;
        }
        let read = fs::read_dir(&directory).map_err(|error| {
            DesktopDraftsError::Io(format!("read_dir {}: {error}", directory.display()))
        })?;
        for entry in read {
            let entry = entry
                .map_err(|error| DesktopDraftsError::Io(format!("read_dir entry: {error}")))?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path).map_err(|error| {
                DesktopDraftsError::Io(format!("metadata {}: {error}", path.display()))
            })?;
            if is_symlink_or_reparse(&meta) {
                continue;
            }
            if meta.is_dir() {
                if depth < MAX_WALK_DEPTH {
                    stack.push((path, depth + 1));
                }
            } else if meta.is_file() {
                let relative = path.strip_prefix(workspace_root).map_err(|error| {
                    DesktopDraftsError::Io(format!("strip_prefix {}: {error}", path.display()))
                })?;
                let name = canonical_rel_string(relative);
                if !name.is_empty() {
                    files.push((name, path));
                }
            }
        }
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let mut drafts: Vec<LoadedDraft> = Vec::with_capacity(files.len());
    for (name, path) in files {
        let bytes = fs::read(&path).map_err(|error| {
            DesktopDraftsError::Io(format!("read draft {}: {error}", path.display()))
        })?;
        let revision = ContentRevision::of_bytes(&bytes);
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let lines: Vec<String> = text.lines().map(str::to_string).collect();
        drafts.push(LoadedDraft {
            name,
            path,
            revision,
            bytes,
            lines,
        });
    }
    Ok(drafts)
}

/// Run one semantic comparison of two loaded drafts under `rules`.
fn run_semantic_pair(
    left: &LoadedDraft,
    right: &LoadedDraft,
    rules: &NormalizationRules,
) -> Option<crate::CompareResult> {
    let request_id = format!("desktop-drafts-semantic-{}-{}", left.name, right.name);
    let request = SdkRequest {
        format: None,
        request: CompareRequest::new(
            request_id,
            left.name.clone(),
            CompareMode::Semantic,
            SourceInput::new(left.name.clone()),
            SourceInput::new(right.name.clone()),
        )
        .with_text_rules(rules.to_text_rules()),
        input: CompareInput::Inline {
            left: ByteInput::bytes(&left.bytes),
            right: ByteInput::bytes(&right.bytes),
        },
    };
    let response = compare(&request);
    match &response.outcome {
        CompareOutcome::Pair { result } if result.state == RunState::Completed => {
            Some(result.clone())
        }
        CompareOutcome::Pair { .. } => None,
        #[cfg(feature = "directory")]
        CompareOutcome::Directory { .. } => None,
        CompareOutcome::Error { .. } => None,
    }
}

/// Stable snake-case label of a located change kind.
fn change_kind_label(kind: ChangeKind) -> &'static str {
    match kind {
        ChangeKind::Changed => "changed",
        ChangeKind::LeftOnly => "left_only",
        ChangeKind::RightOnly => "right_only",
    }
}

/// Fetch the 1-based line text from a line list.
fn line_text(lines: &[String], line: Option<u64>) -> Option<String> {
    let one_based = line?;
    let index = usize::try_from(one_based.checked_sub(1)?).ok()?;
    lines.get(index).cloned()
}

/// Compute substantive-edit summaries for every draft against the baseline.
fn compute_substantive_edits(
    drafts: &[LoadedDraft],
    baseline_index: usize,
    rules: &NormalizationRules,
) -> Vec<SubstantiveEdit> {
    let Some(baseline) = drafts.get(baseline_index) else {
        return Vec::new();
    };
    let mut edits: Vec<SubstantiveEdit> = Vec::new();
    for (index, draft) in drafts.iter().enumerate() {
        if index == baseline_index {
            continue;
        }
        let Some(result) = run_semantic_pair(baseline, draft, rules) else {
            continue;
        };
        let mut major_changes: Vec<SubstantiveChange> = Vec::new();
        let mut minor_change_count: usize = 0;
        for change in &result.changes {
            match change.importance {
                Importance::Minor => minor_change_count += 1,
                Importance::Major => {
                    let left_line = change.left.as_ref().and_then(|location| location.line);
                    let right_line = change.right.as_ref().and_then(|location| location.line);
                    major_changes.push(SubstantiveChange {
                        kind: change_kind_label(change.kind).to_string(),
                        left_line,
                        right_line,
                        left_text: line_text(&baseline.lines, left_line),
                        right_text: line_text(&draft.lines, right_line),
                    });
                }
            }
        }
        if !major_changes.is_empty() {
            edits.push(SubstantiveEdit {
                draft_name: draft.name.clone(),
                draft_index: index,
                major_changes,
                minor_change_count,
            });
        }
    }
    edits
}

// ---------------------------------------------------------------------------
// Drafts flow: controller
// ---------------------------------------------------------------------------

/// Offline multi-draft organizer controller.
///
/// Open loads and analyzes the workspace read-only. Only
/// [`confirm_save_as`](DesktopDraftsFlow::confirm_save_as) writes a file, and
/// it does so only after explicit confirmation and then verifies the written
/// bytes by reading them back. [`cancel`](DesktopDraftsFlow::cancel) and
/// [`prepare_save_as`](DesktopDraftsFlow::prepare_save_as) perform zero writes.
#[derive(Debug, Clone)]
pub struct DesktopDraftsFlow {
    /// Caller configuration.
    config: DesktopDraftsConfig,
    /// Loaded drafts in deterministic name order.
    drafts: Vec<LoadedDraft>,
    /// Index of the baseline draft.
    baseline_index: usize,
    /// Group views.
    groups: Vec<DraftGroupView>,
    /// Substantive edits per draft (only drafts with major changes).
    substantive_edits: Vec<SubstantiveEdit>,
    /// Unique paragraph and cell units across the workspace.
    unique_paragraphs: Vec<UniqueParagraph>,
    /// Draft paths whose single-draft removal is hard-blocked.
    removal_blocked_paths: Vec<String>,
    /// Keep-locked draft names.
    keep_locks: BTreeSet<String>,
    /// Drafts accepted into the merge preview.
    accepted: BTreeSet<String>,
    /// Drafts explicitly confirmed by the caller via lock/accept.
    explicitly_accepted: BTreeSet<String>,
    /// Cached merge preview.
    preview: Option<MergePreview>,
    /// Pending Save-As plan.
    pending_save: Option<SaveAsPlan>,
    /// Focused group id after a jump.
    focus_group: Option<String>,
    /// Focused draft name after a jump.
    focus_draft: Option<String>,
    /// Cancellation flag.
    cancelled: bool,
    /// Last successfully saved target.
    saved_target: Option<PathBuf>,
}

impl DesktopDraftsFlow {
    /// Open and analyze the workspace read-only.
    ///
    /// # Errors
    ///
    /// Returns [`DesktopDraftsError::Io`] when the workspace cannot be read,
    /// [`DesktopDraftsError::EmptyWorkspace`] when it holds no drafts and
    /// [`DesktopDraftsError::DraftNotFound`] when a configured baseline is
    /// missing.
    pub fn open(config: DesktopDraftsConfig) -> Result<Self, DesktopDraftsError> {
        let drafts = load_drafts(&config.workspace_root)?;
        if drafts.is_empty() {
            return Err(DesktopDraftsError::EmptyWorkspace(
                config.workspace_root.display().to_string(),
            ));
        }
        let baseline_index = match &config.baseline_name {
            Some(name) => drafts
                .iter()
                .position(|draft| draft.name.as_str() == name.as_str())
                .ok_or_else(|| DesktopDraftsError::DraftNotFound(name.clone()))?,
            None => 0,
        };
        let members: Vec<GroupMember> = drafts
            .iter()
            .map(|draft| {
                GroupMember::new(
                    DraftVariant::new(draft.name.clone(), draft.bytes.clone()),
                    config.dialect,
                )
            })
            .collect();
        let group_report = group_drafts(&members, baseline_index, &config.normalization);
        let removal_report = assess_removals(&members, baseline_index, &config.normalization);

        let mut groups: Vec<DraftGroupView> = Vec::new();
        for group in &group_report.content_groups {
            let key = group.content_key.clone();
            groups.push(DraftGroupView {
                group_id: format!("exact:{key}"),
                kind: DraftGroupKind::Exact,
                group_key: key,
                members: group.members.clone(),
                size: group.size,
                has_duplicates: group.size > 1,
            });
        }
        for group in &group_report.normalized_groups {
            let key = group.normalized_key.clone();
            groups.push(DraftGroupView {
                group_id: format!("normalized:{key}"),
                kind: DraftGroupKind::Normalized,
                group_key: key,
                members: group.members.clone(),
                size: group.size,
                has_duplicates: group.size > 1,
            });
        }

        let substantive_edits =
            compute_substantive_edits(&drafts, baseline_index, &config.normalization);
        let unique_paragraphs: Vec<UniqueParagraph> = removal_report
            .unique_units
            .iter()
            .filter(|unit| {
                matches!(
                    unit.kind,
                    UniqueUnitKind::UniqueParagraph
                        | UniqueUnitKind::TrailingParagraph
                        | UniqueUnitKind::CsvCell
                )
            })
            .map(|unit| UniqueParagraph {
                draft_name: unit.draft_name.clone(),
                draft_index: unit.draft_index,
                line: unit.line,
                content: unit.original_content.clone(),
                normalized_content: unit.normalized_content.clone(),
            })
            .collect();

        let mut removal_blocked_paths: Vec<String> = Vec::new();
        for assessment in &removal_report.assessments {
            if !assessment.pair && !assessment.decision.is_allowed() {
                if let Some(name) = assessment.removed_names.first() {
                    if !removal_blocked_paths.contains(name) {
                        removal_blocked_paths.push(name.clone());
                    }
                }
            }
        }

        let mut accepted: BTreeSet<String> = BTreeSet::new();
        for edit in &substantive_edits {
            accepted.insert(edit.draft_name.clone());
        }
        accepted.remove(&drafts[baseline_index].name);

        Ok(Self {
            config,
            drafts,
            baseline_index,
            groups,
            substantive_edits,
            unique_paragraphs,
            removal_blocked_paths,
            keep_locks: BTreeSet::new(),
            accepted,
            explicitly_accepted: BTreeSet::new(),
            preview: None,
            pending_save: None,
            focus_group: None,
            focus_draft: None,
            cancelled: false,
            saved_target: None,
        })
    }

    /// Draft names in deterministic name order.
    pub fn draft_names(&self) -> Vec<String> {
        self.drafts.iter().map(|draft| draft.name.clone()).collect()
    }

    /// Name of the baseline draft.
    pub fn baseline_name(&self) -> &str {
        &self.drafts[self.baseline_index].name
    }

    /// All group views (exact groups followed by normalized groups).
    pub fn groups(&self) -> &[DraftGroupView] {
        &self.groups
    }

    /// Substantive-edit summaries (drafts with at least one major change).
    pub fn substantive_edits(&self) -> &[SubstantiveEdit] {
        &self.substantive_edits
    }

    /// Unique paragraph and cell units across all drafts.
    pub fn unique_paragraphs(&self) -> &[UniqueParagraph] {
        &self.unique_paragraphs
    }

    /// Draft paths whose single-draft removal is hard-blocked by content loss,
    /// substantive rewrite/order loss, or coverage gaps.
    pub fn removal_blocked_paths(&self) -> &[String] {
        &self.removal_blocked_paths
    }

    /// Unique trailing paragraphs carried by one draft.
    pub fn unique_paragraphs_for(&self, draft_name: &str) -> Vec<UniqueParagraph> {
        self.unique_paragraphs
            .iter()
            .filter(|paragraph| paragraph.draft_name.as_str() == draft_name)
            .cloned()
            .collect()
    }

    /// Keep-locked draft names in sorted order.
    pub fn keep_locked(&self) -> Vec<String> {
        self.keep_locks.iter().cloned().collect()
    }

    /// Whether a draft holds a keep lock.
    pub fn is_keep_locked(&self, draft_name: &str) -> bool {
        self.keep_locks.contains(draft_name)
    }

    /// Whether a draft is accepted into the merge preview.
    pub fn is_accepted(&self, draft_name: &str) -> bool {
        self.accepted.contains(draft_name)
    }

    /// Group id focused by the last group jump.
    pub fn focused_group(&self) -> Option<&str> {
        self.focus_group.as_deref()
    }

    /// Draft name focused by the last draft jump.
    pub fn focused_draft(&self) -> Option<&str> {
        self.focus_draft.as_deref()
    }

    /// Cached merge preview, when one has been built.
    pub fn preview(&self) -> Option<&MergePreview> {
        self.preview.as_ref()
    }

    /// Target of the last verified Save-As, when one succeeded.
    pub fn saved_target(&self) -> Option<&Path> {
        self.saved_target.as_deref()
    }

    /// Offline capability declaration (always fully offline).
    pub fn offline_status(&self) -> DraftsOfflineStatus {
        drafts_offline_status()
    }

    /// Whether the flow was cancelled.
    pub fn is_cancelled(&self) -> bool {
        self.cancelled
    }

    /// Look up the deterministic index of one loaded draft.
    fn draft_index(&self, draft_name: &str) -> Option<usize> {
        self.drafts
            .iter()
            .position(|draft| draft.name.as_str() == draft_name)
    }

    /// Fail with [`DesktopDraftsError::DraftNotFound`] unless the draft exists.
    fn ensure_draft(&self, draft_name: &str) -> Result<(), DesktopDraftsError> {
        if self.draft_index(draft_name).is_some() {
            Ok(())
        } else {
            Err(DesktopDraftsError::DraftNotFound(draft_name.to_string()))
        }
    }

    /// Invalidate cached preview and any pending Save-As plan.
    fn invalidate_pending(&mut self) {
        self.preview = None;
        self.pending_save = None;
    }

    /// Jump to one draft group, returning its member names.
    ///
    /// # Errors
    ///
    /// Returns [`DesktopDraftsError::GroupNotFound`] for unknown group ids.
    pub fn jump_to_group(&mut self, group_id: &str) -> Result<Vec<String>, DesktopDraftsError> {
        let group = self
            .groups
            .iter()
            .find(|group| group.group_id.as_str() == group_id)
            .cloned()
            .ok_or_else(|| DesktopDraftsError::GroupNotFound(group_id.to_string()))?;
        self.focus_group = Some(group.group_id.clone());
        self.focus_draft = None;
        Ok(group.members)
    }

    /// Jump to one draft, returning its groups, substantive edits and unique
    /// paragraphs.
    ///
    /// # Errors
    ///
    /// Returns [`DesktopDraftsError::DraftNotFound`] for unknown drafts.
    pub fn jump_to_draft(&mut self, draft_name: &str) -> Result<DraftDetail, DesktopDraftsError> {
        let draft_index = self
            .draft_index(draft_name)
            .ok_or_else(|| DesktopDraftsError::DraftNotFound(draft_name.to_string()))?;
        self.focus_draft = Some(draft_name.to_string());
        self.focus_group = None;
        let group_ids: Vec<String> = self
            .groups
            .iter()
            .filter(|group| {
                group
                    .members
                    .iter()
                    .any(|member| member.as_str() == draft_name)
            })
            .map(|group| group.group_id.clone())
            .collect();
        let substantive_edits = self
            .substantive_edits
            .iter()
            .find(|edit| edit.draft_name.as_str() == draft_name)
            .map(|edit| edit.major_changes.clone())
            .unwrap_or_default();
        let unique_paragraphs = self.unique_paragraphs_for(draft_name);
        Ok(DraftDetail {
            draft_name: draft_name.to_string(),
            draft_index,
            group_ids,
            substantive_edits,
            unique_paragraphs,
            keep_locked: self.keep_locks.contains(draft_name),
            accepted_for_merge: self.accepted.contains(draft_name),
        })
    }

    /// Mark a draft keep-locked. Keep locks force the draft into the merge
    /// preview and prevent [`dismiss_edits`](Self::dismiss_edits).
    ///
    /// # Errors
    ///
    /// Returns [`DesktopDraftsError::DraftNotFound`] for unknown drafts.
    pub fn lock_keep(&mut self, draft_name: &str) -> Result<(), DesktopDraftsError> {
        self.ensure_draft(draft_name)?;
        self.keep_locks.insert(draft_name.to_string());
        self.accepted.insert(draft_name.to_string());
        self.explicitly_accepted.insert(draft_name.to_string());
        self.invalidate_pending();
        Ok(())
    }

    /// Remove a keep lock from a draft.
    ///
    /// # Errors
    ///
    /// Returns [`DesktopDraftsError::DraftNotFound`] for unknown drafts.
    pub fn unlock_keep(&mut self, draft_name: &str) -> Result<(), DesktopDraftsError> {
        self.ensure_draft(draft_name)?;
        self.keep_locks.remove(draft_name);
        self.invalidate_pending();
        Ok(())
    }

    /// Accept a draft into the merge preview.
    ///
    /// # Errors
    ///
    /// Returns [`DesktopDraftsError::DraftNotFound`] for unknown drafts.
    pub fn accept_edits(&mut self, draft_name: &str) -> Result<(), DesktopDraftsError> {
        self.ensure_draft(draft_name)?;
        self.accepted.insert(draft_name.to_string());
        self.explicitly_accepted.insert(draft_name.to_string());
        self.invalidate_pending();
        Ok(())
    }

    /// Dismiss a draft from the merge preview.
    ///
    /// # Errors
    ///
    /// Returns [`DesktopDraftsError::DraftNotFound`] for unknown drafts and
    /// [`DesktopDraftsError::KeepLocked`] for keep-locked drafts.
    pub fn dismiss_edits(&mut self, draft_name: &str) -> Result<(), DesktopDraftsError> {
        self.ensure_draft(draft_name)?;
        if self.keep_locks.contains(draft_name) {
            return Err(DesktopDraftsError::KeepLocked(draft_name.to_string()));
        }
        self.accepted.remove(draft_name);
        self.explicitly_accepted.remove(draft_name);
        self.invalidate_pending();
        Ok(())
    }

    /// Cancel pending organizer work: clear the pending Save-As plan and the
    /// cached preview and mark the flow cancelled. Performs zero filesystem
    /// writes.
    pub fn cancel(&mut self) {
        self.pending_save = None;
        self.preview = None;
        self.cancelled = true;
    }
}

impl DesktopDraftsFlow {
    /// Workspace root the flow was opened on.
    pub fn workspace_root(&self) -> &Path {
        &self.config.workspace_root
    }

    /// Normalization rules configured for grouping and edits.
    pub fn normalization(&self) -> &NormalizationRules {
        &self.config.normalization
    }

    /// Build a deterministic merge preview from the baseline, accepted drafts
    /// and keep locks.
    ///
    /// Major changes of included drafts are applied in workspace order
    /// against baseline lines (the first edit wins; conflicting later edits
    /// are recorded in `conflicts`). Right-only changes and the unique
    /// head/middle/tail paragraphs and CSV cells of included drafts are
    /// appended in deterministic order. Keep-locked drafts are always
    /// included.
    ///
    /// # Errors
    ///
    /// Returns [`DesktopDraftsError::Cancelled`] while cancelled.
    pub fn build_merge_preview(&mut self) -> Result<MergePreview, DesktopDraftsError> {
        if self.cancelled {
            return Err(DesktopDraftsError::Cancelled);
        }
        let baseline_name = self.drafts[self.baseline_index].name.clone();
        let baseline_lines = self.drafts[self.baseline_index].lines.clone();
        let mut applied: BTreeMap<usize, (String, Option<String>)> = BTreeMap::new();
        let mut appended: Vec<String> = Vec::new();
        let mut conflicts: Vec<MergeConflict> = Vec::new();
        let mut included_drafts: Vec<String> = Vec::new();
        let mut excluded_drafts: Vec<String> = Vec::new();
        let mut kept_locked: Vec<String> = Vec::new();

        for (index, draft) in self.drafts.iter().enumerate() {
            let locked = self.keep_locks.contains(&draft.name);
            if index == self.baseline_index && locked {
                kept_locked.push(draft.name.clone());
            }
            if index == self.baseline_index {
                continue;
            }
            if locked {
                kept_locked.push(draft.name.clone());
            }
            let included = self.accepted.contains(&draft.name) || locked;
            if !included {
                excluded_drafts.push(draft.name.clone());
                continue;
            }
            included_drafts.push(draft.name.clone());
            let changes: Vec<SubstantiveChange> = self
                .substantive_edits
                .iter()
                .find(|edit| edit.draft_name == draft.name)
                .map(|edit| edit.major_changes.clone())
                .unwrap_or_default();
            for change in changes {
                let new_value: Option<String> = match change.kind.as_str() {
                    "changed" => {
                        let text = change
                            .right_text
                            .clone()
                            .or_else(|| line_text(&draft.lines, change.right_line));
                        match text {
                            Some(text) => Some(text),
                            None => continue,
                        }
                    }
                    "left_only" => None,
                    "right_only" => {
                        let text = change
                            .right_text
                            .clone()
                            .or_else(|| line_text(&draft.lines, change.right_line));
                        if let Some(text) = text {
                            appended.push(text);
                        }
                        continue;
                    }
                    _ => continue,
                };
                let Some(left_line) = change.left_line else {
                    continue;
                };
                let Ok(index_zero) = usize::try_from(left_line.saturating_sub(1)) else {
                    continue;
                };
                if index_zero >= baseline_lines.len() {
                    continue;
                }
                let existing = applied.get(&index_zero).cloned();
                match existing {
                    Some((first_draft, first_value)) => {
                        if first_value != new_value {
                            conflicts.push(MergeConflict {
                                left_line,
                                first_draft,
                                second_draft: draft.name.clone(),
                                first_text: first_value.unwrap_or_default(),
                                second_text: new_value.unwrap_or_default(),
                            });
                        }
                    }
                    None => {
                        applied.insert(index_zero, (draft.name.clone(), new_value.clone()));
                        let baseline_text = &baseline_lines[index_zero];
                        let substantive_rewrite = if baseline_text.trim().is_empty() {
                            false
                        } else {
                            match &new_value {
                                Some(cand_text) => {
                                    let baseline_tokens: Vec<&str> =
                                        baseline_text.split_whitespace().collect();
                                    let cand_tokens: Vec<&str> =
                                        cand_text.split_whitespace().collect();
                                    baseline_tokens != cand_tokens
                                        && crate::ai_draft_groups::normalized_key(
                                            baseline_text.as_bytes(),
                                            &self.config.normalization,
                                        ) != crate::ai_draft_groups::normalized_key(
                                            cand_text.as_bytes(),
                                            &self.config.normalization,
                                        )
                                }
                                None => true,
                            }
                        };
                        if substantive_rewrite
                            && !self.explicitly_accepted.contains(&draft.name)
                            && !locked
                        {
                            conflicts.push(MergeConflict {
                                left_line,
                                first_draft: baseline_name.clone(),
                                second_draft: draft.name.clone(),
                                first_text: baseline_text.clone(),
                                second_text: new_value.unwrap_or_default(),
                            });
                        }
                    }
                }
            }
        }

        let mut merged_lines: Vec<String> = Vec::new();
        for (index_zero, line) in baseline_lines.iter().enumerate() {
            match applied.get(&index_zero) {
                Some((_, Some(replacement))) => merged_lines.push(replacement.clone()),
                Some((_, None)) => {}
                None => merged_lines.push(line.clone()),
            }
        }
        merged_lines.extend(appended);

        let mut included_unique: Vec<UniqueParagraph> = Vec::new();
        let mut seen: BTreeSet<String> = merged_lines.iter().cloned().collect();
        for paragraph in &self.unique_paragraphs {
            let draft_included = included_drafts
                .iter()
                .any(|name| name.as_str() == paragraph.draft_name.as_str());
            if !draft_included {
                continue;
            }
            if seen.insert(paragraph.content.clone()) {
                merged_lines.push(paragraph.content.clone());
            }
            included_unique.push(paragraph.clone());
        }

        let merged_text = if merged_lines.is_empty() {
            String::new()
        } else {
            format!("{}\n", merged_lines.join("\n"))
        };
        let preview_digest = ContentRevision::of_bytes(merged_text.as_bytes());
        let preview = MergePreview {
            schema_version: DESKTOP_DRAFTS_SCHEMA_VERSION.to_string(),
            baseline_name,
            included_drafts,
            excluded_drafts,
            kept_locked,
            lines: merged_lines,
            merged_text,
            unique_paragraphs_included: included_unique,
            conflicts,
            preview_digest,
        };
        self.preview = Some(preview.clone());
        self.pending_save = None;
        Ok(preview)
    }

    /// Prepare a digest-bound Save-As plan for the merged preview. Performs
    /// zero filesystem writes.
    ///
    /// # Errors
    ///
    /// Returns [`DesktopDraftsError::Cancelled`],
    /// [`DesktopDraftsError::TargetOccupied`] when the target already exists,
    /// or a merge-preview error.
    pub fn prepare_save_as(&mut self, target: &Path) -> Result<SaveAsPlan, DesktopDraftsError> {
        if self.cancelled {
            return Err(DesktopDraftsError::Cancelled);
        }
        if fs::symlink_metadata(target).is_ok() {
            return Err(DesktopDraftsError::TargetOccupied(
                target.display().to_string(),
            ));
        }
        self.verify_source_revisions(&self.source_revisions_map())?;
        let preview = self.build_merge_preview()?;
        if preview.merged_text.trim().is_empty() {
            return Err(DesktopDraftsError::EmptyPreview);
        }
        let plan = SaveAsPlan {
            target_path: target.to_path_buf(),
            preview_digest: preview.preview_digest.clone(),
            bytes: u64::try_from(preview.merged_text.len()).unwrap_or(u64::MAX),
            merged_text: preview.merged_text.clone(),
            source_revisions: self.source_revisions_map(),
            unresolved_conflict_count: preview.conflicts.len(),
            requires_explicit_confirmation: true,
        };
        self.pending_save = Some(plan.clone());
        Ok(plan)
    }

    /// Confirm a prepared Save-As, write the merged text, then read it back
    /// and verify it bit-for-bit.
    ///
    /// `explicit_confirmation` must be `true`; otherwise no write occurs and
    /// [`DesktopDraftsError::ConfirmationRequired`] is returned. `plan_digest`
    /// must equal the digest returned by
    /// [`prepare_save_as`](Self::prepare_save_as). Unresolved substantive
    /// conflicts are not acknowledged by this shorthand; use
    /// [`confirm_save_as_with_options`](Self::confirm_save_as_with_options)
    /// when the caller has explicitly acknowledged them.
    ///
    /// # Errors
    ///
    /// Returns [`DesktopDraftsError::Cancelled`],
    /// [`DesktopDraftsError::ConfirmationRequired`],
    /// [`DesktopDraftsError::NoPreparedSave`],
    /// [`DesktopDraftsError::PlanMismatch`],
    /// [`DesktopDraftsError::UnresolvedConflicts`],
    /// [`DesktopDraftsError::TargetOccupied`],
    /// [`DesktopDraftsError::Io`] or
    /// [`DesktopDraftsError::ReadbackMismatch`].
    pub fn confirm_save_as(
        &mut self,
        plan_digest: &str,
        explicit_confirmation: bool,
    ) -> Result<SaveAsReceipt, DesktopDraftsError> {
        self.confirm_save_as_with_options(plan_digest, explicit_confirmation, false)
    }

    /// Confirm a prepared Save-As with explicit control over unresolved
    /// substantive conflicts.
    ///
    /// When `acknowledge_conflicts` is `false`, a plan with unresolved
    /// substantive conflicts is rejected with
    /// [`DesktopDraftsError::UnresolvedConflicts`] before any write occurs.
    ///
    /// # Errors
    ///
    /// Returns the same errors as
    /// [`confirm_save_as`](Self::confirm_save_as), plus
    /// [`DesktopDraftsError::UnresolvedConflicts`] when conflicts have not
    /// been acknowledged.
    pub fn confirm_save_as_with_options(
        &mut self,
        plan_digest: &str,
        explicit_confirmation: bool,
        acknowledge_conflicts: bool,
    ) -> Result<SaveAsReceipt, DesktopDraftsError> {
        if self.cancelled {
            return Err(DesktopDraftsError::Cancelled);
        }
        if !explicit_confirmation {
            return Err(DesktopDraftsError::ConfirmationRequired);
        }
        let plan = self
            .pending_save
            .clone()
            .ok_or(DesktopDraftsError::NoPreparedSave)?;
        if plan.preview_digest.as_str() != plan_digest {
            return Err(DesktopDraftsError::PlanMismatch);
        }
        if plan.unresolved_conflict_count > 0 && !acknowledge_conflicts {
            return Err(DesktopDraftsError::UnresolvedConflicts(
                plan.unresolved_conflict_count,
            ));
        }
        if plan.merged_text.trim().is_empty() {
            return Err(DesktopDraftsError::EmptyPreview);
        }
        self.verify_source_revisions(&plan.source_revisions)?;
        if fs::symlink_metadata(&plan.target_path).is_ok() {
            return Err(DesktopDraftsError::TargetOccupied(
                plan.target_path.display().to_string(),
            ));
        }
        if let Some(parent) = plan
            .target_path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            fs::create_dir_all(parent).map_err(|error| {
                DesktopDraftsError::Io(format!(
                    "create target parent {}: {error}",
                    parent.display()
                ))
            })?;
        }
        static SAVE_AS_SEQ: AtomicU64 = AtomicU64::new(0);
        let tmp_parent = plan
            .target_path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let tmp_path = tmp_parent.join(format!(
            ".{}.{}.{}.tmp",
            plan.target_path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("save-as"),
            std::process::id(),
            SAVE_AS_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let mut tmp_file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|error| {
                DesktopDraftsError::Io(format!(
                    "create temp target {}: {error}",
                    tmp_path.display()
                ))
            })?;
        if let Err(error) = tmp_file.write_all(plan.merged_text.as_bytes()) {
            drop(tmp_file);
            let _ = fs::remove_file(&tmp_path);
            return Err(DesktopDraftsError::Io(format!(
                "write temp target {}: {error}",
                tmp_path.display()
            )));
        }
        if let Err(error) = tmp_file.sync_all() {
            drop(tmp_file);
            let _ = fs::remove_file(&tmp_path);
            return Err(DesktopDraftsError::Io(format!(
                "sync temp target {}: {error}",
                tmp_path.display()
            )));
        }
        drop(tmp_file);
        if let Err(error) = self.verify_source_revisions(&plan.source_revisions) {
            let _ = fs::remove_file(&tmp_path);
            return Err(error);
        }
        match fs::hard_link(&tmp_path, &plan.target_path) {
            Ok(()) => {
                let _ = fs::remove_file(&tmp_path);
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                let _ = fs::remove_file(&tmp_path);
                return Err(DesktopDraftsError::TargetOccupied(
                    plan.target_path.display().to_string(),
                ));
            }
            Err(_) => {
                let _ = fs::remove_file(&tmp_path);
                let mut target_file = match fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&plan.target_path)
                {
                    Ok(file) => file,
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                        return Err(DesktopDraftsError::TargetOccupied(
                            plan.target_path.display().to_string(),
                        ));
                    }
                    Err(error) => {
                        return Err(DesktopDraftsError::Io(format!(
                            "write target {}: {error}",
                            plan.target_path.display()
                        )));
                    }
                };
                if let Err(error) = target_file.write_all(plan.merged_text.as_bytes()) {
                    drop(target_file);
                    let _ = fs::remove_file(&plan.target_path);
                    return Err(DesktopDraftsError::Io(format!(
                        "write target {}: {error}",
                        plan.target_path.display()
                    )));
                }
                if let Err(error) = target_file.sync_all() {
                    drop(target_file);
                    let _ = fs::remove_file(&plan.target_path);
                    return Err(DesktopDraftsError::Io(format!(
                        "sync target {}: {error}",
                        plan.target_path.display()
                    )));
                }
                drop(target_file);
            }
        }
        let readback = match fs::read(&plan.target_path) {
            Ok(bytes) => bytes,
            Err(error) => {
                let _ = fs::remove_file(&plan.target_path);
                return Err(DesktopDraftsError::Io(format!(
                    "read back {}: {error}",
                    plan.target_path.display()
                )));
            }
        };
        let readback_digest = ContentRevision::of_bytes(&readback);
        let verified = readback_digest == plan.preview_digest
            && exact_bytes_same(&readback, plan.merged_text.as_bytes());
        if !verified {
            let _ = fs::remove_file(&plan.target_path);
            return Err(DesktopDraftsError::ReadbackMismatch(
                plan.target_path.display().to_string(),
            ));
        }
        self.pending_save = None;
        self.saved_target = Some(plan.target_path.clone());
        Ok(SaveAsReceipt {
            schema_version: DESKTOP_DRAFTS_SCHEMA_VERSION.to_string(),
            target_path: plan.target_path,
            written_bytes: u64::try_from(readback.len()).unwrap_or(u64::MAX),
            readback_verified: true,
            preview_digest: plan.preview_digest,
            readback_digest,
        })
    }

    /// Capture the currently loaded source revisions keyed by draft name.
    fn source_revisions_map(&self) -> BTreeMap<String, ContentRevision> {
        self.drafts
            .iter()
            .map(|draft| (draft.name.clone(), draft.revision.clone()))
            .collect()
    }

    /// Re-read every expected source draft and reject stale or unreadable bytes.
    fn verify_source_revisions(
        &self,
        expected: &BTreeMap<String, ContentRevision>,
    ) -> Result<(), DesktopDraftsError> {
        for (draft_name, expected_revision) in expected {
            let draft = match self.drafts.iter().find(|draft| &draft.name == draft_name) {
                Some(draft) => draft,
                None => {
                    return Err(DesktopDraftsError::StaleSource {
                        draft_name: draft_name.clone(),
                        expected: expected_revision.clone(),
                        actual: None,
                    });
                }
            };
            let actual = fs::read(&draft.path)
                .ok()
                .map(|bytes| ContentRevision::of_bytes(&bytes));
            if actual.as_ref() != Some(expected_revision) {
                return Err(DesktopDraftsError::StaleSource {
                    draft_name: draft_name.clone(),
                    expected: expected_revision.clone(),
                    actual,
                });
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let unique = format!(
                "diff-sdk-desktop-unit-{label}-{}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .expect("clock")
                    .as_nanos(),
                TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
            );
            let path = std::env::temp_dir().join(unique);
            fs::create_dir_all(&path).expect("create temp root");
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn write_file(path: &Path, bytes: &[u8]) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent");
        }
        fs::write(path, bytes).expect("write fixture");
    }

    #[test]
    fn cross_volume_dir_copy_failure_cleans_partial_target_and_keeps_source() {
        let temp = TempDir::new("xvol-copy-fail");
        let from = temp.path().join("from");
        let to = temp.path().join("to");
        write_file(&from.join("a.txt"), b"alpha");
        write_file(&from.join("nested/b.txt"), b"beta");
        let before = collect_tree_snapshot(&from).expect("source snapshot");

        let error = move_dir_cross_volume_with(&from, &to, |src, dst| {
            fs::create_dir_all(dst.join("nested")).expect("partial dst");
            fs::copy(src.join("a.txt"), dst.join("a.txt")).expect("partial copy");
            Err("injected copy failure".to_string())
        })
        .expect_err("copy failure must propagate");
        assert!(error.contains("injected copy failure"), "{error}");
        assert!(!to.exists(), "partial destination must be removed");
        let after = collect_tree_snapshot(&from).expect("source still intact");
        assert!(tree_snapshot_equals(&before, &after));
        assert_eq!(fs::read(from.join("a.txt")).expect("a"), b"alpha");
        assert_eq!(fs::read(from.join("nested/b.txt")).expect("b"), b"beta");
    }

    #[test]
    fn cross_volume_dir_copy_verification_mismatch_cleans_target_and_keeps_source() {
        let temp = TempDir::new("xvol-verify-fail");
        let from = temp.path().join("from");
        let to = temp.path().join("to");
        write_file(&from.join("a.txt"), b"alpha");
        let before = collect_tree_snapshot(&from).expect("source snapshot");

        // Copy "succeeds" but silently corrupts one byte: verification must
        // reject the copy and scrub the destination.
        let error = move_dir_cross_volume_with(&from, &to, |src, dst| {
            fs::create_dir_all(dst).expect("dst");
            fs::copy(src.join("a.txt"), dst.join("a.txt")).expect("copy");
            fs::write(dst.join("a.txt"), b"ALPHA").expect("corrupt copy");
            Ok(())
        })
        .expect_err("mismatched tree must be rejected");
        assert!(error.contains("verification failed"), "{error}");
        assert!(!to.exists(), "mismatched destination must be removed");
        let after = collect_tree_snapshot(&from).expect("source still intact");
        assert!(tree_snapshot_equals(&before, &after));
        assert_eq!(fs::read(from.join("a.txt")).expect("a"), b"alpha");
    }

    #[test]
    fn cross_volume_dir_copy_fails_closed_before_copy_when_source_is_not_a_tree() {
        let temp = TempDir::new("xvol-not-dir");
        let from = temp.path().join("plain.txt");
        let to = temp.path().join("to");
        write_file(&from, b"not a directory");
        let copy_called = AtomicBool::new(false);

        let error = move_dir_cross_volume_with(&from, &to, |_, _| {
            copy_called.store(true, Ordering::SeqCst);
            Ok(())
        })
        .expect_err("non-directory source must fail snapshot capture");
        assert!(error.contains("not a directory"), "{error}");
        assert!(
            !copy_called.load(Ordering::SeqCst),
            "copy must never run when the source snapshot fails"
        );
        assert!(!to.exists(), "nothing may be created at the target");
        assert_eq!(fs::read(&from).expect("source intact"), b"not a directory");
    }

    #[cfg(unix)]
    #[test]
    fn cross_volume_dir_copy_rejects_symlink_inside_source_before_mutating() {
        let temp = TempDir::new("xvol-symlink");
        let from = temp.path().join("from");
        let to = temp.path().join("to");
        write_file(&from.join("a.txt"), b"alpha");
        write_file(&temp.path().join("outside.txt"), b"outside");
        std::os::unix::fs::symlink("../outside.txt", from.join("link.txt")).expect("symlink");
        let copy_called = AtomicBool::new(false);

        let error = move_dir_cross_volume_with(&from, &to, |_, _| {
            copy_called.store(true, Ordering::SeqCst);
            Ok(())
        })
        .expect_err("symlink inside source must fail closed");
        assert!(
            error.contains("symlink or reparse point not supported"),
            "{error}"
        );
        assert!(!copy_called.load(Ordering::SeqCst));
        assert!(!to.exists());
        assert_eq!(
            fs::read(from.join("a.txt")).expect("source intact"),
            b"alpha"
        );
        assert!(fs::symlink_metadata(from.join("link.txt")).is_ok());
    }

    #[test]
    fn cross_volume_dir_copy_success_moves_verified_tree() {
        let temp = TempDir::new("xvol-copy-ok");
        let from = temp.path().join("from");
        let to = temp.path().join("to");
        write_file(&from.join("a.txt"), b"alpha");
        write_file(&from.join("nested/b.txt"), b"beta");
        fs::create_dir_all(from.join("empty")).expect("empty directory");
        let before = collect_tree_snapshot(&from).expect("source snapshot");

        move_dir_cross_volume(&from, &to).expect("verified directory move");
        assert!(!from.exists(), "source removed only after verification");
        assert!(to.join("empty").is_dir(), "empty directory copied");
        let after = collect_tree_snapshot(&to).expect("destination snapshot");
        assert!(tree_snapshot_equals(&before, &after));
    }

    #[test]
    fn cross_volume_file_copy_failure_keeps_source_and_success_removes_it() {
        let temp = TempDir::new("xvol-file");
        let from = temp.path().join("payload.bin");
        write_file(&from, b"payload-bytes");

        let missing_parent_target = temp.path().join("missing/payload.bin");
        assert!(move_file_cross_volume(&from, &missing_parent_target).is_err());
        assert_eq!(fs::read(&from).expect("source intact"), b"payload-bytes");
        assert!(!missing_parent_target.exists());

        let ok_target = temp.path().join("out/payload.bin");
        fs::create_dir_all(ok_target.parent().expect("parent")).expect("target parent");
        move_file_cross_volume(&from, &ok_target).expect("verified file copy");
        assert!(!from.exists(), "source removed only after verification");
        assert_eq!(fs::read(&ok_target).expect("copy"), b"payload-bytes");
    }

    fn register_directory_candidate(flow: &mut DesktopSpaceFlow, rel_path: &str) -> TreeSnapshot {
        let original = flow.config().root.join(rel_path);
        let snapshot = collect_tree_snapshot(&original).expect("directory snapshot");
        let bytes: u64 = snapshot
            .entries
            .iter()
            .filter(|entry| !entry.is_dir)
            .map(|entry| entry.bytes)
            .sum();
        let revision = tree_manifest_revision(&snapshot.entries);
        flow.analysis
            .as_mut()
            .expect("flow analyzed")
            .candidates
            .push(SpaceCandidate {
                rel_path: rel_path.to_string(),
                bytes,
                kinds: vec![SpaceCandidateKind::CacheFile],
                content_revision: revision,
                block_reason: None,
                reclaimable: true,
                status: SpaceCandidateStatus::Available,
            });
        snapshot
    }

    #[test]
    fn directory_quarantine_roundtrips_through_undo_with_tree_manifest() {
        let temp = TempDir::new("dir-quarantine-roundtrip");
        let root = temp.path().join("root");
        let quarantine = temp.path().join("quarantine");
        write_file(&root.join("cache/bundle/alpha.txt"), b"alpha");
        write_file(&root.join("cache/bundle/nested/beta.bin"), b"beta-beta");
        fs::create_dir_all(root.join("cache/bundle/empty")).expect("empty directory");

        let config = DesktopSpaceConfig::new(root.clone(), quarantine.clone(), 1_700_000_000);
        let mut flow = DesktopSpaceFlow::open(config).expect("open space flow");
        flow.analyze(None).expect("analyze");
        let before = register_directory_candidate(&mut flow, "cache/bundle");
        let total_bytes: u64 = before.files.values().map(|bytes| bytes.len() as u64).sum();

        flow.select("cache/bundle").expect("select directory");
        let plan = flow.prepare_quarantine().expect("prepare directory plan");
        assert_eq!(plan.items.len(), 1);
        assert_eq!(plan.items[0].bytes, total_bytes);
        assert_eq!(
            plan.items[0].content_revision,
            tree_manifest_revision(&before.entries)
        );

        let report = flow
            .confirm_quarantine(plan.manifest_digest.as_str())
            .expect("confirm directory quarantine");
        assert_eq!(report.quarantined.len(), 1);
        assert_eq!(report.total_bytes, total_bytes);
        assert!(
            !root.join("cache/bundle").exists(),
            "original directory moved out"
        );
        let staged = quarantine.join("quarantine/cache/bundle");
        assert_eq!(
            fs::read(staged.join("alpha.txt")).expect("staged alpha"),
            b"alpha"
        );
        assert_eq!(
            fs::read(staged.join("nested/beta.bin")).expect("staged beta"),
            b"beta-beta"
        );
        assert!(staged.join("empty").is_dir(), "empty directory preserved");

        let record = flow
            .journal_records()
            .first()
            .expect("journal record")
            .clone();
        assert!(!record.undone);
        assert_eq!(record.bytes, total_bytes);
        assert_eq!(
            record.original_revision,
            Some(tree_manifest_revision(&before.entries))
        );
        assert_eq!(record.tree_manifest, Some(before.entries.clone()));
        assert_eq!(
            flow.quarantine_tree_snapshots.get("cache/bundle"),
            Some(&before)
        );
        assert_eq!(flow.verify_restored_file_or_tree("cache/bundle"), Ok(false));

        let journal_raw = fs::read_to_string(quarantine.join("journal/quarantine-journal.json"))
            .expect("read journal");
        assert!(
            journal_raw.contains("\"tree_manifest\""),
            "directory manifest persisted in journal: {journal_raw}"
        );

        let undo = flow
            .undo_last_quarantine()
            .expect("undo directory quarantine");
        assert!(undo.all_verified);
        assert_eq!(undo.restored.len(), 1);
        assert_eq!(undo.restored[0].bytes, total_bytes);
        assert!(undo.restored[0].verified);
        assert!(!staged.exists(), "staged directory moved back");
        let restored = root.join("cache/bundle");
        assert_eq!(
            fs::read(restored.join("alpha.txt")).expect("alpha"),
            b"alpha"
        );
        assert_eq!(
            fs::read(restored.join("nested/beta.bin")).expect("beta"),
            b"beta-beta"
        );
        assert!(restored.join("empty").is_dir(), "empty directory restored");
        let undone = flow
            .journal_records()
            .first()
            .expect("journal record")
            .clone();
        assert!(undone.undone);
        assert_eq!(undone.tree_manifest, Some(before.entries));
        assert_eq!(flow.verify_restored_file_or_tree("cache/bundle"), Ok(true));
    }

    #[test]
    fn directory_quarantine_fails_closed_on_stale_tree_before_any_write() {
        let temp = TempDir::new("dir-quarantine-stale");
        let root = temp.path().join("root");
        let quarantine = temp.path().join("quarantine");
        write_file(&root.join("cache/bundle/alpha.txt"), b"alpha");

        let config = DesktopSpaceConfig::new(root.clone(), quarantine.clone(), 1_700_000_000);
        let mut flow = DesktopSpaceFlow::open(config).expect("open space flow");
        flow.analyze(None).expect("analyze");
        register_directory_candidate(&mut flow, "cache/bundle");
        flow.select("cache/bundle").expect("select directory");
        let plan = flow.prepare_quarantine().expect("prepare plan");

        // Mutate after prepare: confirm must reject and touch nothing.
        fs::write(root.join("cache/bundle/alpha.txt"), b"alpha-changed").expect("drift");
        assert_eq!(
            flow.confirm_quarantine(plan.manifest_digest.as_str()),
            Err(DesktopSpaceError::StaleCandidate(
                "cache/bundle".to_string()
            ))
        );
        assert_eq!(
            fs::read(root.join("cache/bundle/alpha.txt")).expect("source intact"),
            b"alpha-changed"
        );
        assert!(
            !quarantine.exists(),
            "rejected confirm must create no quarantine storage"
        );
        assert!(flow.journal_records().is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn directory_quarantine_rejects_symlink_tree_before_any_write() {
        let temp = TempDir::new("dir-quarantine-symlink");
        let root = temp.path().join("root");
        let quarantine = temp.path().join("quarantine");
        write_file(&root.join("cache/bundle/alpha.txt"), b"alpha");
        write_file(&temp.path().join("outside.txt"), b"outside");
        std::os::unix::fs::symlink("../../../outside.txt", root.join("cache/bundle/link.txt"))
            .expect("symlink");

        let config = DesktopSpaceConfig::new(root.clone(), quarantine.clone(), 1_700_000_000);
        let mut flow = DesktopSpaceFlow::open(config).expect("open space flow");
        flow.analyze(None).expect("analyze");
        // Register the candidate manually: snapshot capture itself rejects
        // the symlink, so treat the manifest as opaque expected values.
        flow.analysis
            .as_mut()
            .expect("analyzed")
            .candidates
            .push(SpaceCandidate {
                rel_path: "cache/bundle".to_string(),
                bytes: 0,
                kinds: vec![SpaceCandidateKind::CacheFile],
                content_revision: ContentRevision::of_bytes(&[]),
                block_reason: None,
                reclaimable: true,
                status: SpaceCandidateStatus::Available,
            });
        flow.select("cache/bundle").expect("select directory");
        let plan = flow.prepare_quarantine().expect("prepare plan");

        let error = flow
            .confirm_quarantine(plan.manifest_digest.as_str())
            .expect_err("symlink tree must fail closed");
        assert!(
            matches!(&error, DesktopSpaceError::VerificationFailed(msg) if msg.contains("symlink")),
            "unexpected error: {error:?}"
        );
        assert_eq!(
            fs::read(root.join("cache/bundle/alpha.txt")).expect("source intact"),
            b"alpha"
        );
        assert!(fs::symlink_metadata(root.join("cache/bundle/link.txt")).is_ok());
        assert!(!quarantine.exists(), "no quarantine storage created");
        assert!(flow.journal_records().is_empty());
    }

    #[test]
    fn e1a_desktop_drafts_save_as_checks_source_freshness_empty_preview_and_no_overwrite() {
        let make_root = |label: &str| -> PathBuf {
            let root = std::env::temp_dir().join(format!(
                "diff-sdk-drafts-{label}-{}-{}",
                std::process::id(),
                TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(&root).expect("create temp root");
            root
        };

        let root = make_root("normal");
        fs::write(root.join("draft.txt"), "alpha\nbeta\n").expect("write draft");
        let mut flow = DesktopDraftsFlow::open(DesktopDraftsConfig::new(root.clone()))
            .expect("open drafts flow");
        let target = root.join("out/merged.txt");
        let plan = flow.prepare_save_as(&target).expect("prepare save as");
        assert!(!plan.source_revisions.is_empty());
        assert_eq!(
            plan.source_revisions.get("draft.txt"),
            Some(&ContentRevision::of_bytes(b"alpha\nbeta\n"))
        );
        let digest = plan.preview_digest.as_str().to_string();
        let receipt = flow
            .confirm_save_as(&digest, true)
            .expect("confirm save as");
        assert!(receipt.readback_verified);
        assert_eq!(
            fs::read(&target).expect("read target"),
            plan.merged_text.as_bytes()
        );
        fs::remove_dir_all(&root).expect("clean normal root");

        let root = make_root("stale");
        fs::write(root.join("draft.txt"), "before\n").expect("write draft");
        let mut flow = DesktopDraftsFlow::open(DesktopDraftsConfig::new(root.clone()))
            .expect("open drafts flow");
        let target = root.join("stale-target.txt");
        let plan = flow.prepare_save_as(&target).expect("prepare save as");
        let digest = plan.preview_digest.as_str().to_string();
        fs::write(root.join("draft.txt"), "after\n").expect("mutate draft");
        let error = flow
            .confirm_save_as(&digest, true)
            .expect_err("stale source must fail closed");
        assert!(
            matches!(&error, DesktopDraftsError::StaleSource { .. }),
            "unexpected error: {error:?}"
        );
        assert!(!target.exists(), "stale source must not create target");
        fs::remove_dir_all(&root).expect("clean stale root");

        let root = make_root("empty");
        fs::write(root.join("blank.txt"), "  \n\t\n").expect("write blank draft");
        let mut flow = DesktopDraftsFlow::open(DesktopDraftsConfig::new(root.clone()))
            .expect("open drafts flow");
        let error = flow
            .prepare_save_as(&root.join("empty-target.txt"))
            .expect_err("whitespace preview must fail");
        assert!(
            matches!(&error, DesktopDraftsError::EmptyPreview),
            "unexpected error: {error:?}"
        );
        fs::remove_dir_all(&root).expect("clean empty root");

        let root = make_root("occupied");
        fs::write(root.join("draft.txt"), "content\n").expect("write draft");
        let mut flow = DesktopDraftsFlow::open(DesktopDraftsConfig::new(root.clone()))
            .expect("open drafts flow");
        let occupied = root.join("occupied.txt");
        fs::write(&occupied, b"existing bytes").expect("write occupied target");
        let error = flow
            .prepare_save_as(&occupied)
            .expect_err("existing target must fail prepare");
        assert!(
            matches!(&error, DesktopDraftsError::TargetOccupied(_)),
            "unexpected error: {error:?}"
        );
        assert_eq!(
            fs::read(&occupied).expect("read occupied target"),
            b"existing bytes"
        );

        let raced = root.join("raced.txt");
        let plan = flow.prepare_save_as(&raced).expect("prepare save as");
        let digest = plan.preview_digest.as_str().to_string();
        fs::write(&raced, b"raced bytes").expect("race target into place");
        let error = flow
            .confirm_save_as(&digest, true)
            .expect_err("raced target must fail confirm");
        assert!(
            matches!(&error, DesktopDraftsError::TargetOccupied(_)),
            "unexpected error: {error:?}"
        );
        assert_eq!(fs::read(&raced).expect("read raced target"), b"raced bytes");
        fs::remove_dir_all(&root).expect("clean occupied root");
    }

    #[test]
    fn p3_1_desktop_drafts_preserves_head_middle_tail_unique_paragraphs() {
        let make_root = |label: &str| {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system clock after epoch")
                .as_nanos();
            let root = std::env::temp_dir().join(format!(
                "diff-sdk-desktop-drafts-{label}-{}-{nanos}",
                std::process::id()
            ));
            std::fs::create_dir_all(&root).expect("create temp workspace");
            root
        };

        let root = make_root("unique-units");
        std::fs::write(root.join("base.md"), "shared-1\nshared-2\nshared-3\n")
            .expect("write base draft");
        std::fs::write(
            root.join("head.md"),
            "unique-head\nshared-1\nshared-2\nshared-3\n",
        )
        .expect("write head draft");
        std::fs::write(
            root.join("middle.md"),
            "shared-1\nunique-mid\nshared-2\nshared-3\n",
        )
        .expect("write middle draft");
        std::fs::write(
            root.join("tail.md"),
            "shared-1\nshared-2\nshared-3\nunique-tail\n",
        )
        .expect("write tail draft");

        let mut config = DesktopDraftsConfig::new(root.clone());
        config.baseline_name = Some("base.md".to_string());
        let flow = DesktopDraftsFlow::open(config).expect("open drafts flow");

        for expected in ["unique-head", "unique-mid", "unique-tail"] {
            assert!(
                flow.unique_paragraphs()
                    .iter()
                    .any(|paragraph| paragraph.content.as_str() == expected),
                "missing unique paragraph `{expected}`"
            );
        }

        std::fs::remove_dir_all(&root).expect("clean unique-units root");
    }

    #[test]
    fn p3_1_desktop_drafts_blocks_30_to_90_removal_and_gates_unresolved_conflicts() {
        let make_root = |label: &str| {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system clock after epoch")
                .as_nanos();
            let root = std::env::temp_dir().join(format!(
                "diff-sdk-desktop-drafts-{label}-{}-{nanos}",
                std::process::id()
            ));
            std::fs::create_dir_all(&root).expect("create temp workspace");
            root
        };

        let root = make_root("conflict-gate");
        std::fs::write(root.join("d1.md"), "Title\nPrice: 30\nEnd\n").expect("write d1 draft");
        std::fs::write(root.join("d2.md"), "Title\nPrice: 60\nEnd\n").expect("write d2 draft");
        std::fs::write(root.join("d3.md"), "Title\nPrice: 90\nEnd\n").expect("write d3 draft");

        let mut config = DesktopDraftsConfig::new(root.clone());
        config.baseline_name = Some("d1.md".to_string());
        let mut flow = DesktopDraftsFlow::open(config).expect("open drafts flow");

        for name in ["d1.md", "d2.md", "d3.md"] {
            assert!(
                flow.removal_blocked_paths()
                    .iter()
                    .any(|path| path.as_str() == name),
                "missing blocked removal path `{name}`"
            );
        }

        let target = root.join("merged.md");
        let plan = flow.prepare_save_as(&target).expect("prepare save-as");
        assert_eq!(plan.unresolved_conflict_count, 2);

        let error = flow
            .confirm_save_as(plan.preview_digest.as_str(), true)
            .expect_err("unacknowledged conflict must fail");
        assert_eq!(error, DesktopDraftsError::UnresolvedConflicts(2));
        assert!(!target.exists());

        let receipt = flow
            .confirm_save_as_with_options(plan.preview_digest.as_str(), true, true)
            .expect("acknowledged save-as must succeed");
        assert!(receipt.readback_verified);
        assert!(target.exists());

        let swapped_root = make_root("swapped-numbers");
        std::fs::write(swapped_root.join("a.md"), "Item A\n30\nItem B\n90\n")
            .expect("write swapped a draft");
        std::fs::write(swapped_root.join("b.md"), "Item A\n90\nItem B\n30\n")
            .expect("write swapped b draft");

        let mut swapped_config = DesktopDraftsConfig::new(swapped_root.clone());
        swapped_config.baseline_name = Some("a.md".to_string());
        let swapped_flow =
            DesktopDraftsFlow::open(swapped_config).expect("open swapped drafts flow");
        for name in ["a.md", "b.md"] {
            assert!(
                swapped_flow
                    .removal_blocked_paths()
                    .iter()
                    .any(|path| path.as_str() == name),
                "missing swapped blocked removal path `{name}`"
            );
        }

        std::fs::remove_dir_all(&root).expect("clean conflict-gate root");
        std::fs::remove_dir_all(&swapped_root).expect("clean swapped-numbers root");
    }

    #[test]
    fn p3_rework1_two_draft_30_to_90_conflicts_and_gates_save_as() {
        let make_root = |label: &str| {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system clock after epoch")
                .as_nanos();
            let root = std::env::temp_dir().join(format!(
                "diff-sdk-desktop-drafts-{label}-{}-{nanos}",
                std::process::id()
            ));
            std::fs::create_dir_all(&root).expect("create temp workspace");
            root
        };

        let root = make_root("two-draft-30-to-90");
        std::fs::write(root.join("draft_a.md"), "Header\nTotal: 30\nFooter\n")
            .expect("write draft_a");
        std::fs::write(root.join("draft_b.md"), "Header\nTotal: 90\nFooter\n")
            .expect("write draft_b");

        let mut config = DesktopDraftsConfig::new(root.clone());
        config.baseline_name = Some("draft_a.md".to_string());
        let mut flow = DesktopDraftsFlow::open(config).expect("open drafts flow");

        let preview = flow.build_merge_preview().expect("build merge preview");
        assert_eq!(preview.conflicts.len(), 1);
        assert_eq!(preview.conflicts[0].left_line, 2);
        assert_eq!(preview.conflicts[0].first_draft, "draft_a.md");
        assert_eq!(preview.conflicts[0].second_draft, "draft_b.md");
        assert_eq!(preview.conflicts[0].first_text, "Total: 30");
        assert_eq!(preview.conflicts[0].second_text, "Total: 90");

        let target = root.join("merged.md");
        let plan = flow.prepare_save_as(&target).expect("prepare save-as");
        assert_eq!(plan.unresolved_conflict_count, 1);

        let error = flow
            .confirm_save_as(plan.preview_digest.as_str(), true)
            .expect_err("unacknowledged conflict must fail");
        assert_eq!(error, DesktopDraftsError::UnresolvedConflicts(1));
        assert!(!target.exists());

        let receipt = flow
            .confirm_save_as_with_options(plan.preview_digest.as_str(), true, true)
            .expect("acknowledged save-as must succeed");
        assert!(receipt.readback_verified);
        assert!(target.exists());

        std::fs::remove_dir_all(&root).expect("clean two-draft root");

        let unique_root = make_root("unique-paragraph");
        std::fs::write(unique_root.join("draft_a.md"), "Header\nBody\n")
            .expect("write unique draft_a");
        std::fs::write(
            unique_root.join("draft_b.md"),
            "Header\nBody\nExtra unique paragraph\n",
        )
        .expect("write unique draft_b");

        let mut unique_config = DesktopDraftsConfig::new(unique_root.clone());
        unique_config.baseline_name = Some("draft_a.md".to_string());
        let mut unique_flow =
            DesktopDraftsFlow::open(unique_config).expect("open unique drafts flow");
        unique_flow
            .accept_edits("draft_b.md")
            .expect("accept unique-paragraph draft");

        let unique_preview = unique_flow
            .build_merge_preview()
            .expect("build unique merge preview");
        assert!(unique_preview.conflicts.is_empty());

        let unique_target = unique_root.join("merged.md");
        let unique_plan = unique_flow
            .prepare_save_as(&unique_target)
            .expect("prepare unique save-as");
        assert_eq!(unique_plan.unresolved_conflict_count, 0);
        unique_flow
            .confirm_save_as(unique_plan.preview_digest.as_str(), true)
            .expect("save unique merge");
        assert!(unique_target.exists());

        std::fs::remove_dir_all(&unique_root).expect("clean unique-paragraph root");
    }

    fn p4a3_temp_root(label: &str) -> std::path::PathBuf {
        let mut root = std::env::temp_dir();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        root.push(format!(
            "diffspan-p4a3-{label}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).expect("create temp root");
        root
    }

    fn p4a3_config(root: &std::path::Path) -> DesktopSpaceConfig {
        DesktopSpaceConfig::new(root.to_path_buf(), root.join("quarantine"), 1_700_000_000)
    }

    fn p4a3_flow(root: &std::path::Path) -> DesktopSpaceFlow {
        DesktopSpaceFlow::open(p4a3_config(root)).expect("open space flow")
    }

    fn p4a3_seed_staged_file(
        flow: &mut DesktopSpaceFlow,
        rel_path: &str,
        bytes: &[u8],
    ) -> ContentRevision {
        let staged = flow
            .config
            .quarantine_root
            .join(QUARANTINE_ITEMS_DIR)
            .join(rel_path);
        if let Some(parent) = staged.parent() {
            std::fs::create_dir_all(parent).expect("create staged parent");
        }
        std::fs::write(&staged, bytes).expect("write staged file");
        let revision = ContentRevision::of_bytes(bytes);
        flow.journal.records.push(QuarantineJournalRecord {
            rel_path: rel_path.to_string(),
            quarantine_rel: rel_path.to_string(),
            bytes: bytes.len() as u64,
            original_revision: Some(revision.clone()),
            undone: false,
            tree_manifest: None,
            restored_to: None,
            purged: false,
            source_root: Some(canonical_root_key(&flow.config.root)),
        });
        flow.flush_journal().expect("flush journal");
        revision
    }

    fn p4a3_seed_staged_dir(
        flow: &mut DesktopSpaceFlow,
        rel_path: &str,
        files: &[(&str, &[u8])],
        empty_dirs: &[&str],
    ) {
        let staged = flow
            .config
            .quarantine_root
            .join(QUARANTINE_ITEMS_DIR)
            .join(rel_path);
        std::fs::create_dir_all(&staged).expect("create staged dir");
        for (name, bytes) in files {
            let path = staged.join(name);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).expect("create staged dir parent");
            }
            std::fs::write(&path, bytes).expect("write staged tree file");
        }
        for directory in empty_dirs {
            std::fs::create_dir_all(staged.join(directory)).expect("create empty staged dir");
        }
        let snapshot = collect_tree_snapshot(&staged).expect("tree snapshot");
        let revision = tree_manifest_revision(&snapshot.entries);
        flow.journal.records.push(QuarantineJournalRecord {
            rel_path: rel_path.to_string(),
            quarantine_rel: rel_path.to_string(),
            bytes: files.iter().map(|(_, bytes)| bytes.len() as u64).sum(),
            original_revision: Some(revision),
            undone: false,
            tree_manifest: Some(snapshot.entries),
            restored_to: None,
            purged: false,
            source_root: Some(canonical_root_key(&flow.config.root)),
        });
        flow.flush_journal().expect("flush journal");
    }

    #[test]
    fn p4a3_e8_file_restore_alternate_root_persists_restored_to() {
        let root = p4a3_temp_root("alt-root");
        let bytes = b"file payload\n";
        let mut flow = p4a3_flow(&root);
        p4a3_seed_staged_file(&mut flow, "docs/report.txt", bytes);
        let alternate = root.join("alternate");
        std::fs::create_dir_all(&alternate).expect("create alternate root");
        let report = flow
            .undo_active_records(None, Some(alternate.as_path()), None)
            .expect("undo to alternate root");
        assert!(report.all_verified);
        let restored = alternate.join("docs/report.txt");
        assert_eq!(std::fs::read(&restored).expect("read restored"), bytes);
        let record = flow.journal.records.last().expect("record").clone();
        assert!(record.undone);
        let restored_string = restored.to_string_lossy().into_owned();
        assert_eq!(
            record.restored_to.as_deref(),
            Some(restored_string.as_str())
        );
        drop(flow);
        let reopened = DesktopSpaceFlow::open(p4a3_config(&root)).expect("reopen");
        assert!(reopened
            .verify_restored_file_or_tree("docs/report.txt")
            .expect("verify after reopen"));
        std::fs::remove_dir_all(&root).expect("clean root");
    }

    #[test]
    fn p4a3_e8_directory_restore_preserves_empty_subdir() {
        let root = p4a3_temp_root("dir-restore");
        let mut flow = p4a3_flow(&root);
        p4a3_seed_staged_dir(
            &mut flow,
            "cache/bundle",
            &[("a.bin", b"alpha")],
            &["empty"],
        );
        let report = flow
            .undo_active_records(None, None, None)
            .expect("undo dir");
        assert!(report.all_verified);
        assert!(root.join("cache/bundle/a.bin").is_file());
        assert!(root.join("cache/bundle/empty").is_dir());
        assert!(flow
            .verify_restored_file_or_tree("cache/bundle")
            .expect("verify dir"));
        std::fs::remove_dir_all(&root).expect("clean root");
    }

    #[test]
    fn p4a3_e8_conflict_preserves_new_file() {
        let root = p4a3_temp_root("conflict");
        let mut flow = p4a3_flow(&root);
        p4a3_seed_staged_file(&mut flow, "docs/report.txt", b"quarantined");
        let original = root.join("docs/report.txt");
        std::fs::create_dir_all(original.parent().expect("parent")).expect("mkdir");
        std::fs::write(&original, b"new user file").expect("write conflict");
        let outcome = flow.undo_active_records(None, None, None);
        assert!(matches!(
            outcome,
            Err(DesktopSpaceError::RestoreTargetOccupied(_))
        ));
        assert_eq!(
            std::fs::read(&original).expect("read sentinel"),
            b"new user file"
        );
        let staged = flow
            .config
            .quarantine_root
            .join(QUARANTINE_ITEMS_DIR)
            .join("docs/report.txt");
        assert_eq!(std::fs::read(&staged).expect("read staged"), b"quarantined");
        assert!(!flow.journal.records[0].undone);
        std::fs::remove_dir_all(&root).expect("clean root");
    }

    #[test]
    fn p4a3_e8_file_tampering_rejected_before_move() {
        for (label, tampered) in [
            ("shrink", &b"01234567"[..]),
            ("same-length", &b"0123456789abce"[..]),
        ] {
            let root = p4a3_temp_root(label);
            let mut flow = p4a3_flow(&root);
            p4a3_seed_staged_file(&mut flow, "docs/tamper.txt", b"0123456789abcd");
            let staged = flow
                .config
                .quarantine_root
                .join(QUARANTINE_ITEMS_DIR)
                .join("docs/tamper.txt");
            std::fs::write(&staged, tampered).expect("tamper");
            let outcome = flow.undo_active_records(None, None, None);
            assert!(matches!(
                outcome,
                Err(DesktopSpaceError::VerificationFailed(_))
            ));
            assert!(!root.join("docs/tamper.txt").exists());
            assert_eq!(std::fs::read(&staged).expect("staged preserved"), tampered);
            assert!(!flow.journal.records[0].undone);
            std::fs::remove_dir_all(&root).expect("clean root");
        }
    }

    #[test]
    fn p4a3_e8_legacy_records_decode_fail_closed_and_export_unverified() {
        let root = p4a3_temp_root("legacy");
        let mut flow = p4a3_flow(&root);
        let items_dir = flow.config.quarantine_root.join(QUARANTINE_ITEMS_DIR);
        let file_staged = items_dir.join("legacy/file.bin");
        std::fs::create_dir_all(file_staged.parent().expect("parent")).expect("mkdir");
        std::fs::write(&file_staged, b"legacy bytes").expect("write");
        flow.journal.records.push(QuarantineJournalRecord {
            rel_path: "legacy/file.bin".to_string(),
            quarantine_rel: "legacy/file.bin".to_string(),
            bytes: 12,
            original_revision: None,
            undone: false,
            tree_manifest: None,
            restored_to: None,
            purged: false,
            source_root: Some(canonical_root_key(&flow.config.root)),
        });
        let dir_staged = items_dir.join("legacy/dir");
        std::fs::create_dir_all(dir_staged.join("empty")).expect("mkdir dir");
        std::fs::write(dir_staged.join("child.txt"), b"child").expect("write child");
        flow.journal.records.push(QuarantineJournalRecord {
            rel_path: "legacy/dir".to_string(),
            quarantine_rel: "legacy/dir".to_string(),
            bytes: 5,
            original_revision: None,
            undone: false,
            tree_manifest: None,
            restored_to: None,
            purged: false,
            source_root: Some(canonical_root_key(&flow.config.root)),
        });
        flow.flush_journal().expect("flush legacy journal");
        let raw = std::fs::read_to_string(
            flow.config
                .quarantine_root
                .join("journal/quarantine-journal.json"),
        )
        .expect("read journal");
        assert!(!raw.contains("original_revision"));
        assert!(!raw.contains("tree_manifest"));
        let mut reopened = DesktopSpaceFlow::open(p4a3_config(&root)).expect("reopen legacy");
        assert_eq!(reopened.journal.records.len(), 2);
        let file_targets = vec!["legacy/file.bin".to_string()];
        let file_err = reopened.undo_quarantine_items(&file_targets);
        assert!(matches!(
            file_err,
            Err(DesktopSpaceError::VerificationFailed(_))
        ));
        let dir_targets = vec!["legacy/dir".to_string()];
        let dir_err = reopened.undo_quarantine_items(&dir_targets);
        assert!(matches!(
            dir_err,
            Err(DesktopSpaceError::VerificationFailed(_))
        ));
        assert_eq!(reopened.journal.records[0].original_revision, None);
        assert_eq!(reopened.journal.records[0].tree_manifest, None);
        assert_eq!(reopened.journal.records[1].tree_manifest, None);
        assert!(!reopened.journal.records[0].undone);
        assert!(!reopened.journal.records[1].undone);
        assert!(!root.join("legacy/file.bin").exists());
        assert!(!root.join("legacy/dir").exists());
        std::fs::create_dir_all(root.join("exports")).expect("mkdir exports");
        let export_dest = root.join("exports/file-copy.bin");
        let receipt = reopened
            .save_unverified_copy_to("legacy/file.bin", &export_dest)
            .expect("save unverified file copy");
        assert!(!receipt.verified_against_original);
        assert!(!receipt.provenance_note.is_empty());
        assert_eq!(
            std::fs::read(&export_dest).expect("read export"),
            b"legacy bytes"
        );
        let dir_export = root.join("exports/dir-copy");
        let dir_receipt = reopened
            .save_unverified_copy_to("legacy/dir", &dir_export)
            .expect("save unverified dir copy");
        assert!(!dir_receipt.verified_against_original);
        assert!(dir_export.join("child.txt").is_file());
        assert!(dir_export.join("empty").is_dir());
        std::fs::remove_dir_all(&root).expect("clean root");
    }

    #[test]
    fn p4a3_confirmed_purge_requires_explicit_token_and_blocks_reuse() {
        let root = p4a3_temp_root("purge");
        let mut flow = p4a3_flow(&root);
        p4a3_seed_staged_file(&mut flow, "logs/a.txt", b"alpha");
        p4a3_seed_staged_file(&mut flow, "logs/b.txt", b"bravo");
        let plan = flow.prepare_purge_quarantine(None).expect("prepare purge");
        assert_eq!(plan.items.len(), 2);
        let wrong = format!("{}x", plan.confirmation_token);
        let no_confirm = flow.confirm_purge_quarantine(&plan, &plan.confirmation_token, false);
        assert!(matches!(
            no_confirm,
            Err(DesktopSpaceError::ManifestMismatch)
        ));
        let wrong_token = flow.confirm_purge_quarantine(&plan, &wrong, true);
        assert!(matches!(
            wrong_token,
            Err(DesktopSpaceError::ManifestMismatch)
        ));
        let staged_a = flow
            .config
            .quarantine_root
            .join(QUARANTINE_ITEMS_DIR)
            .join("logs/a.txt");
        assert!(staged_a.is_file());
        let receipt = flow
            .confirm_purge_quarantine(&plan, &plan.confirmation_token, true)
            .expect("confirm purge");
        assert_eq!(receipt.purged.len(), 2);
        assert_eq!(receipt.total_bytes, 10);
        #[cfg(feature = "directory")]
        {
            let ledger_file = root
                .join(".diffspan")
                .join(crate::workbench_hub::SAVINGS_LEDGER_FILE_NAME);
            assert!(ledger_file.is_file());
            assert_eq!(
                receipt.ledger_path.as_deref(),
                Some(ledger_file.to_string_lossy().as_ref())
            );
            let expected_event_id = format!("purge-{}", plan.confirmation_token);
            assert_eq!(
                receipt.ledger_event_id.as_deref(),
                Some(expected_event_id.as_str())
            );
            assert!(receipt.ledger_summary.is_some());
            let raw = std::fs::read_to_string(&ledger_file).expect("read ledger");
            assert!(
                raw.contains("purged_from_quarantine"),
                "ledger should record a purge entry: {raw}"
            );
        }
        assert!(!staged_a.exists());
        assert!(flow.prepare_purge_quarantine(None).is_err());
        let targets = vec!["logs/a.txt".to_string()];
        assert!(flow.undo_quarantine_items(&targets).is_err());
        assert!(!flow
            .verify_restored_file_or_tree("logs/a.txt")
            .expect("verify purged"));
        std::fs::remove_dir_all(&root).expect("clean root");
    }

    #[test]
    fn p4a3_confirmed_purge_rejects_post_preview_drift() {
        let root = p4a3_temp_root("purge-drift");
        let mut flow = p4a3_flow(&root);
        p4a3_seed_staged_file(&mut flow, "logs/drift.txt", b"stable");
        let plan = flow.prepare_purge_quarantine(None).expect("prepare purge");
        let staged = flow
            .config
            .quarantine_root
            .join(QUARANTINE_ITEMS_DIR)
            .join("logs/drift.txt");
        std::fs::write(&staged, b"changed").expect("drift staged");
        let outcome = flow.confirm_purge_quarantine(&plan, &plan.confirmation_token, true);
        assert!(matches!(
            outcome,
            Err(DesktopSpaceError::VerificationFailed(_))
        ));
        assert!(staged.is_file());
        assert!(!flow.journal.records[0].purged);
        std::fs::remove_dir_all(&root).expect("clean root");
    }

    #[cfg(any(unix, feature = "directory"))]
    #[test]
    fn p4a3_confirmed_purge_reports_three_metric_separation_with_hardlink() {
        let root = p4a3_temp_root("purge-hardlink");
        let mut flow = p4a3_flow(&root);
        p4a3_seed_staged_file(&mut flow, "links/a.bin", b"0123456789abcdef");
        let staged_a = flow
            .config
            .quarantine_root
            .join(QUARANTINE_ITEMS_DIR)
            .join("links/a.bin");
        let staged_b = staged_a.parent().expect("parent").join("b.bin");
        std::fs::hard_link(&staged_a, &staged_b).expect("create hard link");
        let surviving_external = root.join("surviving-external.bin");
        std::fs::hard_link(&staged_a, &surviving_external)
            .expect("create surviving external hard link");
        let revision = ContentRevision::of_bytes(b"0123456789abcdef");
        flow.journal.records.push(QuarantineJournalRecord {
            rel_path: "links/b.bin".to_string(),
            quarantine_rel: "links/b.bin".to_string(),
            bytes: 16,
            original_revision: Some(revision),
            undone: false,
            tree_manifest: None,
            restored_to: None,
            purged: false,
            source_root: Some(canonical_root_key(&flow.config.root)),
        });
        flow.flush_journal().expect("flush journal");
        let plan = flow.prepare_purge_quarantine(None).expect("prepare purge");
        let receipt = flow
            .confirm_purge_quarantine(&plan, &plan.confirmation_token, true)
            .expect("confirm purge");
        assert_eq!(receipt.purged.len(), 2);
        assert_eq!(receipt.total_bytes, 32);
        assert_eq!(receipt.space_release_metrics.deleted_logical_bytes, 32);
        assert!(receipt.space_release_metrics.deleted_logical_bytes > 0);
        assert_eq!(receipt.space_release_metrics.freed_allocated_bytes, 0);
        assert!(receipt.space_release_metrics.allocated_bytes_verified);
        assert!(surviving_external.is_file());
        std::fs::remove_dir_all(&root).expect("clean root");
    }

    #[cfg(feature = "directory")]
    #[test]
    fn p4a_rework1_confirm_purge_records_savings_ledger_idempotently_and_respects_hardlinks() {
        // 1. An ordinary purge persists the ledger under `<root>/.diffspan/`.
        let root = p4a3_temp_root("purge-ledger");
        let mut flow = p4a3_flow(&root);
        p4a3_seed_staged_file(&mut flow, "logs/a.txt", b"alpha");
        let plan = flow.prepare_purge_quarantine(None).expect("prepare purge");
        let receipt = flow
            .confirm_purge_quarantine(&plan, &plan.confirmation_token, true)
            .expect("confirm purge");
        let expected_event_id = format!("purge-{}", plan.confirmation_token);
        let ledger_file = root
            .join(".diffspan")
            .join(crate::workbench_hub::SAVINGS_LEDGER_FILE_NAME);
        assert_eq!(
            receipt.ledger_event_id.as_deref(),
            Some(expected_event_id.as_str())
        );
        assert_eq!(
            receipt.ledger_path.as_deref(),
            Some(ledger_file.to_string_lossy().as_ref())
        );
        assert!(ledger_file.is_file());
        let raw = std::fs::read_to_string(&ledger_file).expect("read ledger");
        assert!(
            raw.contains("purged_from_quarantine"),
            "ledger should record a purge entry: {raw}"
        );
        let recorded_summary = receipt
            .ledger_summary
            .clone()
            .expect("ledger summary populated");
        assert_eq!(
            recorded_summary.actually_freed_bytes,
            receipt.space_release_metrics.freed_allocated_bytes
        );
        assert_eq!(recorded_summary.purged_events, 1);
        let reloaded = crate::workbench_hub::LongTermSavingsLedger::load_from_path(&ledger_file)
            .expect("reload ledger");
        assert_eq!(
            reloaded.summary().actually_freed_bytes,
            receipt.space_release_metrics.freed_allocated_bytes
        );
        assert_eq!(reloaded.summary().purged_events, 1);

        // 2. Re-recording the same event id must not double-count bytes.
        let project_id = root
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "workspace".to_string());
        let timestamp_unix_ms = u64::try_from(flow.config.now_unix_seconds.max(0))
            .unwrap_or(0)
            .saturating_mul(1_000);
        let mut replay = crate::workbench_hub::LongTermSavingsLedger::load_from_path(&ledger_file)
            .expect("reload ledger for replay");
        let inserted = replay
            .record_purge_receipt(
                &expected_event_id,
                &project_id,
                "logs/a.txt",
                &receipt,
                timestamp_unix_ms,
            )
            .expect("replay record");
        assert!(!inserted);
        replay
            .save_to_path(&ledger_file)
            .expect("save replay ledger");
        let after_replay =
            crate::workbench_hub::LongTermSavingsLedger::load_from_path(&ledger_file)
                .expect("reload after replay");
        assert_eq!(
            after_replay.summary().actually_freed_bytes,
            receipt.space_release_metrics.freed_allocated_bytes
        );
        assert_eq!(after_replay.summary().purged_events, 1);
        std::fs::remove_dir_all(&root).expect("clean root");

        // 3. A hardlink purge (nlink 2 -> 1) contributes zero freed bytes.
        let link_root = p4a3_temp_root("purge-ledger-hardlink");
        let mut link_flow = p4a3_flow(&link_root);
        p4a3_seed_staged_file(&mut link_flow, "links/a.bin", b"0123456789abcdef");
        let staged_a = link_flow
            .config
            .quarantine_root
            .join(QUARANTINE_ITEMS_DIR)
            .join("links/a.bin");
        let surviving_external = link_root.join("surviving-external.bin");
        std::fs::hard_link(&staged_a, &surviving_external)
            .expect("create surviving external hard link");
        let link_plan = link_flow
            .prepare_purge_quarantine(None)
            .expect("prepare hardlink purge");
        let link_receipt = link_flow
            .confirm_purge_quarantine(&link_plan, &link_plan.confirmation_token, true)
            .expect("confirm hardlink purge");
        let link_ledger_file = link_root
            .join(".diffspan")
            .join(crate::workbench_hub::SAVINGS_LEDGER_FILE_NAME);
        assert!(link_ledger_file.is_file());
        let link_raw = std::fs::read_to_string(&link_ledger_file).expect("read hardlink ledger");
        assert!(
            link_raw.contains("purged_from_quarantine"),
            "hardlink purge should record a ledger entry: {link_raw}"
        );
        let link_reloaded =
            crate::workbench_hub::LongTermSavingsLedger::load_from_path(&link_ledger_file)
                .expect("reload hardlink ledger");
        assert_eq!(link_reloaded.summary().actually_freed_bytes, 0);
        assert_eq!(link_reloaded.summary().purged_events, 1);
        assert!(link_receipt.space_release_metrics.deleted_logical_bytes > 0);
        assert_eq!(link_receipt.space_release_metrics.freed_allocated_bytes, 0);
        assert!(link_receipt.space_release_metrics.allocated_bytes_verified);
        assert!(surviving_external.is_file());
        std::fs::remove_dir_all(&link_root).expect("clean root");
    }

    #[cfg(feature = "directory")]
    #[test]
    fn p4a_o1_confirm_purge_preserves_receipt_when_ledger_write_fails() {
        fn json_has_purged_record(value: &serde_json::Value, rel_path: &str) -> bool {
            match value {
                serde_json::Value::Object(map) => {
                    let matches_path = map.values().any(|v| v.as_str() == Some(rel_path));
                    let purged =
                        map.get("purged").and_then(serde_json::Value::as_bool) == Some(true);
                    (matches_path && purged)
                        || map.values().any(|v| json_has_purged_record(v, rel_path))
                }
                serde_json::Value::Array(items) => items
                    .iter()
                    .any(|item| json_has_purged_record(item, rel_path)),
                _ => false,
            }
        }

        fn file_has_purged_record(path: &std::path::Path, rel_path: &str) -> bool {
            let Ok(text) = std::fs::read_to_string(path) else {
                return false;
            };
            if let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) {
                return json_has_purged_record(&value, rel_path);
            }
            text.lines().any(|line| {
                serde_json::from_str::<serde_json::Value>(line)
                    .is_ok_and(|value| json_has_purged_record(&value, rel_path))
            })
        }

        fn dir_has_purged_record(dir: &std::path::Path, rel_path: &str) -> bool {
            let Ok(entries) = std::fs::read_dir(dir) else {
                return false;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    if dir_has_purged_record(&path, rel_path) {
                        return true;
                    }
                } else if file_has_purged_record(&path, rel_path) {
                    return true;
                }
            }
            false
        }

        let root = p4a3_temp_root("purge-ledger-write-fail");
        let mut flow = p4a3_flow(&root);
        p4a3_seed_staged_file(
            &mut flow,
            "logs/fail-ledger.txt",
            b"payload-for-ledger-failure-test",
        );
        let blocking_dir = root.join("ledger-is-dir");
        std::fs::create_dir_all(&blocking_dir).expect("blocking ledger dir");
        flow.config.savings_ledger_path = Some(blocking_dir);
        let plan = flow
            .prepare_purge_quarantine(None)
            .expect("prepare purge plan");
        let failure = match flow.confirm_purge_quarantine(&plan, &plan.confirmation_token, true) {
            Ok(receipt) => panic!("expected ledger write failure, got {receipt:?}"),
            Err(error) => error,
        };
        let (receipt, error) = match failure {
            DesktopSpaceError::LedgerWriteFailed { receipt, error } => (receipt, error),
            other => panic!("expected LedgerWriteFailed, got {other:?}"),
        };
        assert!(!error.is_empty());
        assert_eq!(receipt.purged, vec!["logs/fail-ledger.txt".to_string()]);
        assert_eq!(
            receipt.total_bytes,
            b"payload-for-ledger-failure-test".len() as u64
        );
        assert_eq!(
            receipt.space_release_metrics.deleted_logical_bytes,
            receipt.total_bytes
        );
        assert!(receipt.ledger_path.is_none());
        assert!(receipt.ledger_summary.is_none());
        assert_eq!(receipt.ledger_warning.as_deref(), Some(error.as_str()));
        let staged = flow
            .config
            .quarantine_root
            .join(QUARANTINE_ITEMS_DIR)
            .join("logs/fail-ledger.txt");
        assert!(!staged.exists(), "staged file must be physically purged");
        assert!(
            dir_has_purged_record(&root, "logs/fail-ledger.txt")
                || dir_has_purged_record(&flow.config.quarantine_root, "logs/fail-ledger.txt"),
            "purge journal must record purged == true"
        );
        std::fs::remove_dir_all(&root).expect("clean root");
    }

    fn unique_test_dir(tag: &str) -> std::path::PathBuf {
        let base = std::env::temp_dir();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or_default();
        let dir = base.join(format!(
            "ds-desktop-organizer-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create test dir");
        dir
    }

    fn stage_test_file_record(
        flow: &mut DesktopSpaceFlow,
        rel_path: &str,
        bytes: &[u8],
    ) -> ContentRevision {
        let staged = flow
            .config
            .quarantine_root
            .join(QUARANTINE_ITEMS_DIR)
            .join(rel_path);
        if let Some(parent) = staged.parent() {
            std::fs::create_dir_all(parent).expect("create staged parent");
        }
        std::fs::write(&staged, bytes).expect("write staged");
        let revision = ContentRevision::of_bytes(bytes);
        flow.quarantine_snapshots
            .insert(rel_path.to_string(), bytes.to_vec());
        flow.journal.records.push(QuarantineJournalRecord {
            rel_path: rel_path.to_string(),
            quarantine_rel: rel_path.to_string(),
            bytes: bytes.len() as u64,
            original_revision: Some(revision.clone()),
            undone: false,
            tree_manifest: None,
            restored_to: None,
            purged: false,
            source_root: Some(canonical_root_key(&flow.config.root)),
        });
        flow.flush_journal().expect("flush journal");
        revision
    }

    #[test]
    fn b14_quarantine_restore_requires_matching_revision_to_overwrite_occupied_target() {
        let root = unique_test_dir("b14-root");
        let quarantine_root = unique_test_dir("b14-quarantine");
        std::fs::create_dir_all(root.join("cache")).expect("create cache dir");

        let config = DesktopSpaceConfig::new(root.clone(), quarantine_root.clone(), 1_700_000_000);
        let mut flow = DesktopSpaceFlow::open(config).expect("open flow");

        let original = b"version-1-original";
        stage_test_file_record(&mut flow, "cache/a.txt", original);
        stage_test_file_record(&mut flow, "cache/b.txt", b"b-original");

        let v2 = b"version-2-new-work";
        std::fs::write(root.join("cache/a.txt"), v2).expect("write v2");
        std::fs::create_dir_all(root.join("cache/b.txt")).expect("create occupied dir b");

        assert!(matches!(
            flow.undo_last_quarantine(),
            Err(DesktopSpaceError::RestoreTargetOccupied(_))
        ));
        assert_eq!(
            std::fs::read(root.join("cache/a.txt")).expect("read v2"),
            v2
        );

        let mut wrong_map = std::collections::BTreeMap::new();
        wrong_map.insert(
            "cache/a.txt".to_string(),
            ContentRevision::of_bytes(b"wrong").as_str().to_string(),
        );
        assert!(matches!(
            flow.undo_last_quarantine_with_authorization(Some(&wrong_map)),
            Err(DesktopSpaceError::RestoreTargetOccupied(_))
        ));
        assert_eq!(
            std::fs::read(root.join("cache/a.txt")).expect("read v2"),
            v2
        );

        let mut matching = std::collections::BTreeMap::new();
        matching.insert(
            "cache/a.txt".to_string(),
            ContentRevision::of_bytes(v2).as_str().to_string(),
        );
        let report = flow
            .undo_quarantine_items_with_authorization(
                &["cache/a.txt".to_string()],
                None,
                Some(&matching),
            )
            .expect("authorized restore");
        assert!(report.all_verified);
        assert_eq!(
            std::fs::read(root.join("cache/a.txt")).expect("read restored"),
            original
        );

        let mut b_map = std::collections::BTreeMap::new();
        b_map.insert(
            "cache/b.txt".to_string(),
            ContentRevision::of_bytes(b"anything").as_str().to_string(),
        );
        assert!(matches!(
            flow.undo_quarantine_items_with_authorization(
                &["cache/b.txt".to_string()],
                None,
                Some(&b_map),
            ),
            Err(DesktopSpaceError::RestoreTargetOccupied(_))
        ));
        assert!(root.join("cache/b.txt").is_dir());

        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&quarantine_root);
    }

    #[test]
    fn n6_quarantine_journal_is_isolated_by_canonical_root() {
        let base = unique_test_dir("n6");
        let root_a = base.join("root-a");
        let root_b = base.join("root-b");
        let quarantine_root = base.join("quarantine");
        std::fs::create_dir_all(root_a.join("cache")).expect("create root a cache");
        std::fs::create_dir_all(root_b.join("cache")).expect("create root b cache");
        std::fs::create_dir_all(&quarantine_root).expect("create quarantine root");

        let payload = b"root-a-payload";
        let config_a =
            DesktopSpaceConfig::new(root_a.clone(), quarantine_root.clone(), 1_700_000_000);
        let mut flow_a = DesktopSpaceFlow::open(config_a).expect("open flow a");
        stage_test_file_record(&mut flow_a, "cache/a.txt", payload);
        drop(flow_a);

        let config_b =
            DesktopSpaceConfig::new(root_b.clone(), quarantine_root.clone(), 1_700_000_000);
        let mut flow_b = DesktopSpaceFlow::open(config_b).expect("open flow b");
        assert!(flow_b.journal_records().is_empty());
        assert!(matches!(
            flow_b.undo_last_quarantine(),
            Err(DesktopSpaceError::NothingToUndo)
        ));
        assert!(matches!(
            flow_b.undo_quarantine_items(&["cache/a.txt".to_string()]),
            Err(DesktopSpaceError::NotCandidate(_))
        ));
        assert!(matches!(
            flow_b.prepare_purge_quarantine(None),
            Err(DesktopSpaceError::NothingToUndo)
        ));
        let purge_target = ["cache/a.txt".to_string()];
        assert!(matches!(
            flow_b.prepare_purge_quarantine(Some(&purge_target)),
            Err(DesktopSpaceError::NotCandidate(_))
        ));
        drop(flow_b);

        let config_a2 =
            DesktopSpaceConfig::new(root_a.clone(), quarantine_root.clone(), 1_700_000_000);
        let mut flow_a2 = DesktopSpaceFlow::open(config_a2).expect("re-open flow a");
        assert_eq!(flow_a2.journal_records().len(), 1);
        let report = flow_a2.undo_last_quarantine().expect("restore root a");
        assert!(report.all_verified);
        assert_eq!(
            std::fs::read(root_a.join("cache/a.txt")).expect("read restored a"),
            payload
        );
        assert!(!root_b.join("cache/a.txt").exists());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn b3_legacy_unscoped_journal_record_fails_closed_by_default() {
        let base = unique_test_dir("b3_legacy");
        let root_a = base.join("root_a");
        let root_b = base.join("root_b");
        let quarantine_root = base.join("quarantine");
        std::fs::create_dir_all(root_a.join("cache")).expect("mkdir root a cache");
        std::fs::create_dir_all(root_b.join("cache")).expect("mkdir root b cache");
        std::fs::create_dir_all(&quarantine_root).expect("mkdir quarantine");

        let config_a =
            DesktopSpaceConfig::new(root_a.clone(), quarantine_root.clone(), 1_700_000_000);
        let mut flow_a = DesktopSpaceFlow::open(config_a).expect("open flow a");
        let _ = p4a3_seed_staged_file(&mut flow_a, "cache/legacy.txt", b"legacy");
        let record = flow_a
            .journal
            .records
            .last_mut()
            .expect("staged journal record");
        record.source_root = None;
        let _ = flow_a.flush_journal();

        let config_b =
            DesktopSpaceConfig::new(root_b.clone(), quarantine_root.clone(), 1_700_000_000);
        let mut flow_b = DesktopSpaceFlow::open(config_b).expect("open flow b");
        assert!(flow_b.journal_records().is_empty());
        assert_eq!(flow_b.legacy_unscoped_record_count(), 1);
        assert!(matches!(
            flow_b.undo_last_quarantine_with_authorization(None),
            Err(DesktopSpaceError::NothingToUndo)
        ));
        assert!(matches!(
            flow_b.undo_quarantine_items_with_authorization(
                &["cache/legacy.txt".to_string()],
                None,
                None,
            ),
            Err(DesktopSpaceError::NotCandidate(_))
        ));
        assert!(matches!(
            flow_b.prepare_purge_quarantine(None),
            Err(DesktopSpaceError::NothingToUndo)
        ));
        let selected = vec!["cache/legacy.txt".to_string()];
        assert!(matches!(
            flow_b.prepare_purge_quarantine(Some(selected.as_slice())),
            Err(DesktopSpaceError::NotCandidate(_))
        ));
        assert!(!root_b.join("cache/legacy.txt").exists());
        assert!(!root_a.join("cache/legacy.txt").exists());
        let staged = quarantine_root
            .join(QUARANTINE_ITEMS_DIR)
            .join("cache")
            .join("legacy.txt");
        assert_eq!(std::fs::read(&staged).expect("read staged"), b"legacy");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn m5_legacy_unscoped_journal_opt_in_allows_visibility_and_restore() {
        let base = unique_test_dir("m5_legacy_opt_in");
        let root_a = base.join("root_a");
        let root_b = base.join("root_b");
        let quarantine_root = base.join("quarantine");
        std::fs::create_dir_all(&root_a).expect("mkdir root a");
        std::fs::create_dir_all(&root_b).expect("mkdir root b");

        let config_a =
            DesktopSpaceConfig::new(root_a.clone(), quarantine_root.clone(), 1_700_000_000);
        let mut flow_a = DesktopSpaceFlow::open(config_a).expect("open flow a");
        let _ = p4a3_seed_staged_file(&mut flow_a, "cache/legacy.txt", b"legacy-opt-in");
        let record = flow_a
            .journal
            .records
            .last_mut()
            .expect("staged journal record");
        record.source_root = None;
        let _ = flow_a.flush_journal();

        let config_b =
            DesktopSpaceConfig::new(root_b.clone(), quarantine_root.clone(), 1_700_000_000);
        let flow_b = DesktopSpaceFlow::open(config_b).expect("open flow b");
        assert!(flow_b.journal_records().is_empty());
        assert_eq!(flow_b.legacy_unscoped_record_count(), 1);
        drop(flow_b);

        let mut config_opt_in =
            DesktopSpaceConfig::new(root_b.clone(), quarantine_root.clone(), 1_700_000_000);
        config_opt_in.allow_legacy_unscoped_journal = true;
        let mut flow_opt_in = DesktopSpaceFlow::open(config_opt_in).expect("open opt-in flow");
        assert_eq!(flow_opt_in.journal_records().len(), 1);
        assert_eq!(flow_opt_in.legacy_unscoped_record_count(), 0);
        let report = flow_opt_in
            .undo_last_quarantine()
            .expect("undo legacy record");
        assert!(report.all_verified);
        assert_eq!(
            std::fs::read(root_b.join("cache/legacy.txt")).expect("read restored"),
            b"legacy-opt-in"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn reg2_unique_backup_path_fails_fast_on_overlong_filename_and_preserves_original() {
        let base = unique_test_dir("reg2_overlong");
        let dir = base.join("dir");
        std::fs::create_dir_all(&dir).expect("mkdir dir");
        let overlong_name = "a".repeat(255);
        let overlong_path = dir.join(&overlong_name);
        assert!(matches!(
            unique_backup_path(&overlong_path, false),
            Err(DesktopSpaceError::Io(_))
        ));
        assert!(matches!(
            unique_backup_path(&dir.join("ok.txt"), true),
            Err(DesktopSpaceError::Cancelled)
        ));
        let keep_path = dir.join("keep.txt");
        std::fs::write(&keep_path, b"original-bytes").expect("write keep");
        assert_eq!(
            std::fs::read(&keep_path).expect("read keep"),
            b"original-bytes"
        );
        assert!(unique_backup_path(&keep_path, false).is_ok());
        let _ = std::fs::remove_dir_all(&base);
    }
}
