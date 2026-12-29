//! Physical-identity deduplicated space accounting and byte-verified duplicate discovery.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use diff_core::ContentRevision;
use serde::{Deserialize, Serialize};

/// Identity of a physical file object on a volume, mirroring Unix `dev`/`ino`
/// pairs and Windows NTFS volume serial number / file index pairs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PhysicalObjectId {
    /// Volume identifier (Unix `dev`, Windows NTFS volume serial number, or
    /// an explicit volume surrogate when platform metadata is unavailable).
    pub volume_id: u64,
    /// Object identifier within the volume (Unix `ino`, Windows NTFS file
    /// index, or a unique surrogate when platform metadata is unavailable).
    pub object_id: u64,
}

/// One file's contribution to space accounting, as produced by a directory
/// scan or supplied by the caller for synthetic analysis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceFileRecord {
    /// Path relative to the scanned root, using `/` separators.
    pub rel_path: String,
    /// Physical object identity, when platform metadata provides it.
    pub physical_id: Option<PhysicalObjectId>,
    /// Length the path reports for this file.
    pub logical_bytes: u64,
    /// Blocks actually allocated for the physical object.
    pub allocated_bytes: u64,
    /// Set when the filesystem marks the file sparse.
    pub is_sparse: bool,
    /// Set when the file could not be inspected.
    pub unreadable: bool,
    /// Set when a symlink loop or unresolvable link was detected.
    pub symlink_loop: bool,
    /// Captured content, when the producer read it eagerly.
    pub bytes: Option<Vec<u8>>,
    /// Optional content fingerprint used to short-circuit byte comparison.
    pub hint_digest: Option<ContentRevision>,
}

/// Per-top-level-directory accounting derived from [`SpaceFileRecord`] entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirSpaceSummary {
    /// Directory path label (`/`-separated relative path, or `"<root>"`).
    pub dir_path: String,
    /// Sum of reported lengths, counting each hardlink path.
    pub logical_bytes: u64,
    /// Allocated bytes deduplicated by physical identity within the directory.
    pub unique_physical_bytes: u64,
    /// Allocated bytes of duplicate hardlink paths inside the directory.
    pub hardlink_shared_bytes: u64,
    /// Logical bytes beyond allocated bytes for sparse files.
    pub sparse_logical_minus_allocated: u64,
    /// Count of unreadable or symlink-loop entries.
    pub unknown_count: usize,
    /// False when any entry was unknown or incomplete.
    pub complete: bool,
}

/// Tree-wide physical-identity space accounting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceTreeReport {
    /// Sum of logical lengths across all readable entries.
    pub total_logical_bytes: u64,
    /// Allocated bytes counted once per physical object across the tree.
    pub total_unique_physical_bytes: u64,
    /// Unique allocated bytes attributed per volume id.
    pub by_volume_physical: BTreeMap<u64, u64>,
    /// Relative paths of entries that could not be accounted for.
    pub unknown_entries: Vec<String>,
    /// Per-top-level-directory summaries.
    pub dirs: Vec<DirSpaceSummary>,
    /// False when any entry was unknown or incomplete.
    pub complete: bool,
}

/// Classification of one duplicate-group member's reclaim potential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DuplicateDisposition {
    /// Path is a hardlink alias; removing it reclaims nothing.
    HardlinkAliasNoReclaim,
    /// Independent byte-identical copy, safe to reclaim.
    ByteVerifiedDuplicateReclaimable,
    /// Hint digests matched but bytes differed; not reclaimable.
    SuspectedFingerprintCollision,
    /// The one retained original kept for content safety.
    LastRetainedOriginal,
    /// Member could not be read or drifted after scanning.
    UnreadableOrDrifted,
}

/// A verified group of equal-size, byte-identical files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateGroup {
    /// Shared file size in bytes.
    pub size_bytes: u64,
    /// Fingerprint anchor for the group's verified content.
    pub content_revision: ContentRevision,
    /// Path kept as the retained original.
    pub retained_original: String,
    /// Members with their reclaim disposition, original first.
    pub members: Vec<(String, DuplicateDisposition)>,
    /// Conservative reclaimable bytes: `min(allocated_bytes, logical_bytes)` of
    /// non-retained distinct physical objects, counted once per physical object.
    /// Capping at logical length keeps sparse files bounded by actual
    /// allocation while preventing filesystem metadata padding (e.g. NTFS
    /// resident-file rounding) from overclaiming beyond the verified payload.
    pub reclaimable_min_bytes: u64,
    /// Upper reclaimable bytes: equal to the conservative
    /// `min(allocated_bytes, logical_bytes)` total so sparse logical lengths or
    /// hardlink aliases are never overclaimed.
    pub reclaimable_max_bytes: u64,
}

/// Result of a duplicate scan, including anything that failed verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateScanReport {
    /// Verified duplicate groups.
    pub groups: Vec<DuplicateGroup>,
    /// Paths that drifted, were unreadable, or failed byte verification.
    pub unverified_or_drifted: Vec<String>,
    /// False when any member was unverified or drifted.
    pub complete: bool,
}

fn top_dir(rel_path: &str) -> String {
    match rel_path.find('/') {
        Some(idx) => rel_path[..idx].to_string(),
        None => "<root>".to_string(),
    }
}

/// Accumulator for per-top-level-directory space totals and completeness.
struct DirAcc {
    logical_bytes: u64,
    unique_physical_bytes: u64,
    hardlink_shared_bytes: u64,
    sparse_logical_minus_allocated: u64,
    unknown_count: usize,
    complete: bool,
    seen: HashMap<(u64, u64), ()>,
}

impl DirAcc {
    fn new() -> Self {
        DirAcc {
            logical_bytes: 0,
            unique_physical_bytes: 0,
            hardlink_shared_bytes: 0,
            sparse_logical_minus_allocated: 0,
            unknown_count: 0,
            complete: true,
            seen: HashMap::new(),
        }
    }

    fn add(&mut self, rec: &SpaceFileRecord) {
        if rec.unreadable || rec.symlink_loop {
            self.unknown_count += 1;
            self.complete = false;
            return;
        }
        self.logical_bytes = self.logical_bytes.saturating_add(rec.logical_bytes);
        let first_physical_path = match rec.physical_id {
            Some(pid) => {
                let key = (pid.volume_id, pid.object_id);
                if self.seen.insert(key, ()).is_none() {
                    self.unique_physical_bytes = self
                        .unique_physical_bytes
                        .saturating_add(rec.allocated_bytes);
                    true
                } else {
                    self.hardlink_shared_bytes = self
                        .hardlink_shared_bytes
                        .saturating_add(rec.allocated_bytes);
                    false
                }
            }
            None => {
                self.unique_physical_bytes = self
                    .unique_physical_bytes
                    .saturating_add(rec.allocated_bytes);
                true
            }
        };
        // Sparse logical-minus-allocated bytes belong to the physical object,
        // not to each hardlink path, so add them only for the first path seen
        // for that object inside this directory.
        let sparse = rec.is_sparse || rec.logical_bytes > rec.allocated_bytes;
        if sparse && first_physical_path {
            self.sparse_logical_minus_allocated = self
                .sparse_logical_minus_allocated
                .saturating_add(rec.logical_bytes.saturating_sub(rec.allocated_bytes));
        }
    }

    fn summary(self, dir_path: String) -> DirSpaceSummary {
        DirSpaceSummary {
            dir_path,
            logical_bytes: self.logical_bytes,
            unique_physical_bytes: self.unique_physical_bytes,
            hardlink_shared_bytes: self.hardlink_shared_bytes,
            sparse_logical_minus_allocated: self.sparse_logical_minus_allocated,
            unknown_count: self.unknown_count,
            complete: self.complete,
        }
    }
}

/// Computes physical-identity deduplicated space accounting over records.
///
/// Hardlink paths sharing a [`PhysicalObjectId`] count their logical bytes per
/// path while their allocated bytes count exactly once, tree-wide and per
/// volume. Unreadable or symlink-loop entries are surfaced in `unknown_entries`
/// and force `complete = false` so partial scans are never mistaken for zero
/// space usage.
pub fn compute_space_tree(records: &[SpaceFileRecord]) -> SpaceTreeReport {
    let mut total_logical = 0u64;
    let mut unique_physical = 0u64;
    let mut by_volume: BTreeMap<u64, u64> = BTreeMap::new();
    let mut unknown_entries = Vec::new();
    let mut complete = true;
    let mut seen: HashMap<(u64, u64), ()> = HashMap::new();
    let mut dirs: BTreeMap<String, DirAcc> = BTreeMap::new();

    for rec in records {
        if rec.unreadable || rec.symlink_loop {
            unknown_entries.push(rec.rel_path.clone());
            complete = false;
            dirs.entry(top_dir(&rec.rel_path))
                .or_insert_with(DirAcc::new)
                .add(rec);
            continue;
        }
        total_logical = total_logical.saturating_add(rec.logical_bytes);
        match rec.physical_id {
            Some(pid) => {
                let key = (pid.volume_id, pid.object_id);
                if seen.insert(key, ()).is_none() {
                    unique_physical = unique_physical.saturating_add(rec.allocated_bytes);
                    let vol = by_volume.entry(pid.volume_id).or_insert(0);
                    *vol = vol.saturating_add(rec.allocated_bytes);
                }
            }
            None => {
                unique_physical = unique_physical.saturating_add(rec.allocated_bytes);
            }
        }
        dirs.entry(top_dir(&rec.rel_path))
            .or_insert_with(DirAcc::new)
            .add(rec);
    }

    SpaceTreeReport {
        total_logical_bytes: total_logical,
        total_unique_physical_bytes: unique_physical,
        by_volume_physical: by_volume,
        unknown_entries,
        dirs: dirs
            .into_iter()
            .map(|(name, acc)| acc.summary(name))
            .collect(),
        complete,
    }
}

/// Hard recursion depth cap for directory scans so exotic directory cycles
/// terminate safely instead of exhausting the stack.
const MAX_SCAN_DEPTH: usize = 64;

/// True when metadata describes a symlink or, on Windows, any reparse point
/// (including NTFS directory junctions created with `mklink /J`).
#[cfg(windows)]
fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

/// True when metadata describes a symbolic link.
#[cfg(not(windows))]
fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

fn is_vcs_or_offline_skip_dir(name: &str) -> bool {
    name.eq_ignore_ascii_case(".git") || name.eq_ignore_ascii_case("offline-cache")
}

/// Returns true when a directory name matches a regenerable cache/build
/// directory pattern, using ASCII case-insensitive matching for both exact
/// names and dynamic staging/unpack/extract/sandbox prefixes and suffixes.
pub fn is_regenerable_cache_dir_name(name: &str) -> bool {
    const CACHE_DIRS: &[&str] = &[
        "target",
        "node_modules",
        ".venv",
        "venv",
        "dist",
        "build",
        ".cache",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".turbo",
        ".next",
        ".gradle",
        ".pnpm-store",
        "pnpm-store",
        "npm-cache",
        "intermediate",
        "deriveddatacache",
        "cmake-build-debug",
        "cmake-build-release",
    ];
    if CACHE_DIRS.iter().any(|dir| name.eq_ignore_ascii_case(dir)) {
        return true;
    }
    let lower = name.to_ascii_lowercase();
    lower.ends_with("-staging")
        || lower.ends_with("-unpacked")
        || lower.starts_with("extract-")
        || lower.starts_with("test-sandbox-")
}

fn is_regenerable_cache_dir(name: &str) -> bool {
    is_regenerable_cache_dir_name(name)
}

/// Returns true when `parent/child` matches a known nested regenerable cache
/// location (ASCII case-insensitive), such as `.cargo/registry`.
fn is_regenerable_cache_dir_pair(parent: &str, child: &str) -> bool {
    const CACHE_DIR_PAIRS: &[(&str, &str)] = &[
        (".cargo", "registry"),
        (".next", "cache"),
        (".gradle", "caches"),
        ("node_modules", ".cache"),
    ];
    CACHE_DIR_PAIRS
        .iter()
        .any(|(p, c)| parent.eq_ignore_ascii_case(p) && child.eq_ignore_ascii_case(c))
}

fn push_symlink_loop(records: &mut Vec<SpaceFileRecord>, rel: &str) {
    records.push(SpaceFileRecord {
        rel_path: rel.to_string(),
        physical_id: None,
        logical_bytes: 0,
        allocated_bytes: 0,
        is_sparse: false,
        unreadable: false,
        symlink_loop: true,
        bytes: None,
        hint_digest: None,
    });
}

fn push_unreadable(records: &mut Vec<SpaceFileRecord>, rel: &str) {
    records.push(SpaceFileRecord {
        rel_path: rel.to_string(),
        physical_id: None,
        logical_bytes: 0,
        allocated_bytes: 0,
        is_sparse: false,
        unreadable: true,
        symlink_loop: false,
        bytes: None,
        hint_digest: None,
    });
}

#[cfg(windows)]
trait NtfsIdValue {
    fn ntfs_u64(self) -> Option<u64>;
}

#[cfg(windows)]
impl NtfsIdValue for Option<u32> {
    fn ntfs_u64(self) -> Option<u64> {
        self.map(u64::from)
    }
}

#[cfg(windows)]
impl NtfsIdValue for u32 {
    fn ntfs_u64(self) -> Option<u64> {
        Some(u64::from(self))
    }
}

#[cfg(windows)]
impl NtfsIdValue for Option<u64> {
    fn ntfs_u64(self) -> Option<u64> {
        self
    }
}

#[cfg(windows)]
impl NtfsIdValue for u64 {
    fn ntfs_u64(self) -> Option<u64> {
        Some(self)
    }
}

#[cfg(windows)]
fn open_windows_file_for_identity(full_path: &Path) -> Option<fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

    // Try read access first because `fs2::FileExt::allocated_size` may require
    // it; if access is denied, retry metadata-only (access_mode 0), which still
    // permits querying file identity and attributes without reading content.
    fs::OpenOptions::new()
        .read(true)
        .share_mode(7)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(full_path)
        .or_else(|_| {
            fs::OpenOptions::new()
                .access_mode(0)
                .share_mode(7)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(full_path)
        })
        .ok()
}

/// Probes the physical volume/object identity of a regular file without
/// following symlinks, NTFS reparse points, or cloud placeholder stubs.
///
/// On Windows this opens the file with `FILE_FLAG_OPEN_REPARSE_POINT` and
/// queries the NTFS volume serial number and file index via `winapi_util`.
/// On Unix this returns `(dev, ino)` from `fs::symlink_metadata`. Returns
/// `None` for non-regular files, links/reparse points, cloud placeholders,
/// inaccessible paths, or unsupported platforms.
pub fn probe_physical_object_id(path: &Path) -> Option<PhysicalObjectId> {
    let meta = fs::symlink_metadata(path).ok()?;
    if is_symlink_or_reparse(&meta) || !meta.is_file() {
        return None;
    }
    #[cfg(windows)]
    {
        if crate::is_cloud_placeholder(&meta) {
            return None;
        }
        let file = open_windows_file_for_identity(path)?;
        let info = winapi_util::file::information(&file).ok()?;
        let volume_id = info.volume_serial_number().ntfs_u64()?;
        let object_id = info.file_index().ntfs_u64()?;
        Some(PhysicalObjectId {
            volume_id,
            object_id,
        })
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some(PhysicalObjectId {
            volume_id: meta.dev(),
            object_id: meta.ino(),
        })
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = meta;
        None
    }
}

/// Probes the real OS-allocated byte size and sparse flag for a regular file
/// without following symlinks/reparse points or hydrating cloud placeholders.
///
/// On Windows this opens the file with `FILE_FLAG_OPEN_REPARSE_POINT` and
/// queries `fs2::FileExt::allocated_size` (OS `GetCompressedFileSizeW`) and
/// `FILE_ATTRIBUTE_SPARSE_FILE`. On Unix it uses `MetadataExt::blocks() * 512`.
/// Falls back to `(meta.len(), false)` if the OS handle cannot be queried.
pub fn probe_allocated_and_sparse(path: &Path, meta: &fs::Metadata) -> (u64, bool) {
    if is_symlink_or_reparse(meta) || crate::is_cloud_placeholder(meta) || !meta.is_file() {
        return (0, false);
    }

    let _ = path;

    #[cfg(windows)]
    {
        const FILE_ATTRIBUTE_SPARSE_FILE: u64 = 0x200;
        let logical = meta.len();
        if let Some(file) = open_windows_file_for_identity(path) {
            let allocated = fs2::FileExt::allocated_size(&file).unwrap_or(logical);
            let has_sparse_attribute = winapi_util::file::information(&file)
                .map(|info| (info.file_attributes() & FILE_ATTRIBUTE_SPARSE_FILE) != 0)
                .unwrap_or(false);
            let is_sparse = has_sparse_attribute || allocated < logical;
            return (allocated, is_sparse);
        }
        (logical, false)
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let allocated = meta.blocks().saturating_mul(512);
        let is_sparse = allocated < meta.len();
        (allocated, is_sparse)
    }

    #[cfg(not(any(windows, unix)))]
    {
        (meta.len(), false)
    }
}

/// Probes the hard-link count of a regular file without following symlinks or
/// Windows reparse points, and without hydrating cloud placeholders.
///
/// Returns `None` when the path cannot be inspected, is not a regular file, is
/// a symlink/reparse point, or is a dehydrated cloud placeholder.
pub fn probe_link_count(path: &Path) -> Option<u64> {
    let meta = fs::symlink_metadata(path).ok()?;
    if is_symlink_or_reparse(&meta) || !meta.is_file() {
        return None;
    }

    #[cfg(windows)]
    {
        if crate::is_cloud_placeholder(&meta) {
            return None;
        }
        let file = open_windows_file_for_identity(path)?;
        winapi_util::file::information(&file)
            .ok()
            .map(|info| info.number_of_links())
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some(meta.nlink())
    }

    #[cfg(not(any(windows, unix)))]
    {
        let _ = meta;
        None
    }
}

/// Probes the free byte count of the volume containing `path`.
///
/// Returns `None` when the platform or path cannot provide a reliable probe.
pub fn probe_volume_free_bytes(path: &Path) -> Option<u64> {
    crate::probe_volume_free_bytes(path)
}

/// Three-metric accounting for space released by deleting files.
///
/// The three values are intentionally distinct and never fabricated from one
/// another: logical size, actual OS-allocated size freed, and the observed
/// volume free-space delta.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceReleaseMetrics {
    /// Sum of logical file lengths across all deleted files.
    pub deleted_logical_bytes: u64,
    /// OS-allocated bytes actually freed once hard-link survival is accounted.
    pub freed_allocated_bytes: u64,
    /// Observed change in volume free bytes, when both probes are available.
    pub volume_free_delta_bytes: Option<i64>,
    /// Whether `freed_allocated_bytes` was backed by real OS allocation and
    /// hard-link probes (`true` on supported probes, `false` when physical
    /// block release could not be verified).
    #[serde(default)]
    pub allocated_bytes_verified: bool,
}

/// Snapshot of a single deleted regular file used for release accounting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeletedFileSnapshot {
    /// Physical object identity (volume + inode/file index), when available.
    pub physical_id: Option<PhysicalObjectId>,
    /// Logical file length in bytes.
    pub logical_bytes: u64,
    /// OS-allocated byte size of the file.
    pub allocated_bytes: u64,
    /// Hard-link count observed at deletion time.
    pub link_count: u64,
}

/// Captures a release-accounting snapshot for a regular file at `path`.
///
/// Returns `None` for symlinks/reparse points, non-files, cloud placeholders,
/// or paths that cannot be inspected.
pub fn snapshot_file_for_release_metrics(path: &Path) -> Option<DeletedFileSnapshot> {
    let meta = fs::symlink_metadata(path).ok()?;
    if is_symlink_or_reparse(&meta) || !meta.is_file() || crate::is_cloud_placeholder(&meta) {
        return None;
    }
    let physical_id = probe_physical_object_id(path);
    let (allocated_bytes, _) = probe_allocated_and_sparse(path, &meta);
    let link_count = probe_link_count(path).unwrap_or(1).max(1);
    Some(DeletedFileSnapshot {
        physical_id,
        logical_bytes: meta.len(),
        allocated_bytes,
        link_count,
    })
}

/// Computes release metrics from deleted-file snapshots and optional volume
/// free-space probes.
///
/// Logical bytes always sum across every deleted file. Allocated bytes are
/// credited only when a physical object has no surviving external hard links
/// (i.e. the number of removed links reaches the observed link count). The
/// volume free-space delta is reported only when both probes succeed; it is
/// never synthesized from logical or allocated totals. If any snapshot reports
/// a zero link count the physical release cannot be verified, so allocated
/// bytes and the volume delta are withheld and `allocated_bytes_verified` is
/// `false`.
pub fn compute_space_release_metrics(
    deleted_files: &[DeletedFileSnapshot],
    volume_free_before: Option<u64>,
    volume_free_after: Option<u64>,
) -> SpaceReleaseMetrics {
    let mut deleted_logical_bytes: u64 = 0;
    let mut freed_allocated_bytes: u64 = 0;
    let mut all_verified = true;
    let mut grouped: std::collections::HashMap<(u64, u64), (u64, u64, u64)> =
        std::collections::HashMap::new();

    for entry in deleted_files {
        deleted_logical_bytes = deleted_logical_bytes.saturating_add(entry.logical_bytes);
        if entry.link_count == 0 {
            all_verified = false;
            continue;
        }
        let link_count = entry.link_count.max(1);
        match entry.physical_id {
            Some(pid) => {
                let key = (pid.volume_id, pid.object_id);
                let slot = grouped
                    .entry(key)
                    .or_insert((0, link_count, entry.allocated_bytes));
                slot.0 = slot.0.saturating_add(1);
                slot.1 = slot.1.min(link_count);
                slot.2 = slot.2.max(entry.allocated_bytes);
            }
            None => {
                if entry.link_count <= 1 {
                    freed_allocated_bytes =
                        freed_allocated_bytes.saturating_add(entry.allocated_bytes);
                }
            }
        }
    }

    for (_, (removed_count, min_link_count, allocated_bytes)) in grouped {
        if removed_count >= min_link_count {
            freed_allocated_bytes = freed_allocated_bytes.saturating_add(allocated_bytes);
        }
    }

    if !all_verified {
        freed_allocated_bytes = 0;
    }

    let volume_free_delta_bytes = if all_verified {
        match (volume_free_before, volume_free_after) {
            (Some(before), Some(after)) => {
                let delta = i128::from(after) - i128::from(before);
                Some(delta.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64)
            }
            _ => None,
        }
    } else {
        None
    };

    SpaceReleaseMetrics {
        deleted_logical_bytes,
        freed_allocated_bytes,
        volume_free_delta_bytes,
        allocated_bytes_verified: all_verified,
    }
}

#[cfg(windows)]
fn push_windows_file_record(
    full_path: &Path,
    rel: String,
    meta: &fs::Metadata,
    records: &mut Vec<SpaceFileRecord>,
    counter: &mut u64,
) {
    // Defense in depth: never open or read a dehydrated cloud-placeholder stub.
    // Opening one can trigger network hydration, and its recall/reparse
    // attributes must not be accounted like an ordinary file.
    if crate::is_cloud_placeholder(meta) {
        return;
    }

    const FILE_ATTRIBUTE_SPARSE_FILE: u64 = 0x200;
    let logical = meta.len();

    if let Some(file) = open_windows_file_for_identity(full_path) {
        if let Ok(info) = winapi_util::file::information(&file) {
            let volume_id = info.volume_serial_number().ntfs_u64();
            let object_id = info.file_index().ntfs_u64();
            if let (Some(volume_id), Some(object_id)) = (volume_id, object_id) {
                let allocated_bytes = fs2::FileExt::allocated_size(&file).unwrap_or(logical);
                let is_sparse = (info.file_attributes() & FILE_ATTRIBUTE_SPARSE_FILE) != 0
                    || allocated_bytes < logical;
                records.push(SpaceFileRecord {
                    rel_path: rel,
                    physical_id: Some(PhysicalObjectId {
                        volume_id,
                        object_id,
                    }),
                    logical_bytes: logical,
                    allocated_bytes,
                    is_sparse,
                    unreadable: false,
                    symlink_loop: false,
                    bytes: None,
                    hint_digest: None,
                });
                return;
            }
        }
    }

    // Handle open or metadata query failed: fall back to a per-path surrogate
    // identity so accounting degrades safely rather than dropping the entry.
    *counter += 1;
    records.push(SpaceFileRecord {
        rel_path: rel,
        physical_id: Some(PhysicalObjectId {
            volume_id: 0,
            object_id: *counter,
        }),
        logical_bytes: logical,
        allocated_bytes: logical,
        is_sparse: false,
        unreadable: false,
        symlink_loop: false,
        bytes: None,
        hint_digest: None,
    });
}

fn push_regular_file_record(
    full_path: &Path,
    rel: String,
    meta: &fs::Metadata,
    records: &mut Vec<SpaceFileRecord>,
    counter: &mut u64,
) {
    #[cfg(windows)]
    {
        push_windows_file_record(full_path, rel, meta, records, counter);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let _ = full_path;
        let _ = &counter;
        if crate::is_cloud_placeholder(meta) {
            return;
        }
        let logical_bytes = meta.len();
        let allocated_bytes = meta.blocks().saturating_mul(512);
        let is_sparse = allocated_bytes < logical_bytes;
        records.push(SpaceFileRecord {
            rel_path: rel,
            physical_id: Some(PhysicalObjectId {
                volume_id: meta.dev(),
                object_id: meta.ino(),
            }),
            logical_bytes,
            allocated_bytes,
            is_sparse,
            unreadable: false,
            symlink_loop: false,
            bytes: None,
            hint_digest: None,
        });
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = full_path;
        *counter += 1;
        records.push(SpaceFileRecord {
            rel_path: rel,
            // Portable surrogate identity: platforms without a queried file
            // identity treat each path as its own physical object.
            physical_id: Some(PhysicalObjectId {
                volume_id: 0,
                object_id: *counter,
            }),
            logical_bytes: meta.len(),
            allocated_bytes: meta.len(),
            is_sparse: false,
            unreadable: false,
            symlink_loop: false,
            bytes: None,
            hint_digest: None,
        });
    }
}

fn format_rel(rel_base: &str, name: &str) -> String {
    if rel_base.is_empty() {
        name.to_string()
    } else {
        format!("{rel_base}/{name}")
    }
}

fn entry_rel(entry: &fs::DirEntry, rel_base: &str) -> String {
    let os_name = entry.file_name();
    let name = os_name.to_string_lossy();
    format_rel(rel_base, &name)
}

#[allow(clippy::too_many_arguments)]
fn walk(
    dir: &Path,
    rel_base: &str,
    depth: usize,
    visited: &mut HashSet<PathBuf>,
    records: &mut Vec<SpaceFileRecord>,
    complete: &mut bool,
    counter: &mut u64,
) {
    if depth > MAX_SCAN_DEPTH {
        push_unreadable(records, &format!("scan depth limit exceeded: {rel_base}"));
        *complete = false;
        return;
    }
    let identity = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    if !visited.insert(identity) {
        push_symlink_loop(records, rel_base);
        return;
    }
    let read = match fs::read_dir(dir) {
        Ok(r) => r,
        Err(_) => {
            push_unreadable(records, rel_base);
            *complete = false;
            return;
        }
    };
    for entry in read {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => {
                *complete = false;
                continue;
            }
        };
        // DirEntry::metadata() never follows links (zero extra syscall on
        // Windows via WIN32_FIND_DATAW; lstat on Unix), so symlink cycles
        // cannot recurse and skipped entries avoid PathBuf/String allocations.
        let meta = match entry.metadata() {
            Ok(m) => m,
            Err(_) => {
                let rel = entry_rel(&entry, rel_base);
                push_unreadable(records, &rel);
                *complete = false;
                continue;
            }
        };
        if meta.file_type().is_symlink() {
            let rel = entry_rel(&entry, rel_base);
            push_symlink_loop(records, &rel);
            continue;
        }
        // Windows cloud-placeholder stubs (OneDrive / iCloud / Dropbox) carry
        // FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS together with
        // FILE_ATTRIBUTE_REPARSE_POINT. Check for them before the generic
        // reparse test so they neither corrupt scans with symlink_loop = true
        // nor get opened, which could trigger cloud hydration.
        if !meta.is_dir() && crate::is_cloud_placeholder(&meta) {
            continue;
        }
        // Any remaining link or Windows reparse point (junction) is surfaced
        // as a symlink_loop unknown instead of being followed.
        if is_symlink_or_reparse(&meta) {
            let rel = entry_rel(&entry, rel_base);
            push_symlink_loop(records, &rel);
            continue;
        }
        if meta.is_dir() {
            let rel = entry_rel(&entry, rel_base);
            if depth >= MAX_SCAN_DEPTH {
                push_unreadable(records, &format!("scan depth limit exceeded: {rel}"));
                *complete = false;
                continue;
            }
            let child_path = entry.path();
            walk(
                &child_path,
                &rel,
                depth + 1,
                visited,
                records,
                complete,
                counter,
            );
            continue;
        }
        if meta.is_file() {
            let rel = entry_rel(&entry, rel_base);
            let full_path = entry.path();
            push_regular_file_record(&full_path, rel, &meta, records, counter);
        }
    }
}

/// Iteratively scans a regenerable cache directory in full, with no file-count
/// cap and no bundling/truncation. Every regular file emits its own
/// [`SpaceFileRecord`] with its real relative path and physical attributes.
#[allow(clippy::too_many_arguments)]
fn scan_cache_dir_full(
    dir: &Path,
    rel_cache_dir: &str,
    start_depth: usize,
    visited: &mut HashSet<PathBuf>,
    records: &mut Vec<SpaceFileRecord>,
    complete: &mut bool,
    counter: &mut u64,
) {
    let mut stack: Vec<(PathBuf, String, usize)> =
        vec![(dir.to_path_buf(), rel_cache_dir.to_string(), start_depth)];
    while let Some((dir, rel_base, depth)) = stack.pop() {
        if depth > MAX_SCAN_DEPTH {
            push_unreadable(records, &format!("scan depth limit exceeded: {rel_base}"));
            *complete = false;
            continue;
        }
        let identity = fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
        if !visited.insert(identity) {
            continue;
        }
        let read = match fs::read_dir(&dir) {
            Ok(r) => r,
            Err(_) => {
                push_unreadable(records, &rel_base);
                *complete = false;
                continue;
            }
        };
        for entry in read {
            let entry = match entry {
                Ok(e) => e,
                Err(_) => {
                    *complete = false;
                    continue;
                }
            };
            // DirEntry::metadata() avoids PathBuf allocation and extra syscalls.
            let meta = match entry.metadata() {
                Ok(m) => m,
                Err(_) => {
                    let rel = entry_rel(&entry, rel_base.as_str());
                    push_unreadable(records, &rel);
                    *complete = false;
                    continue;
                }
            };
            if meta.file_type().is_symlink() {
                let rel = entry_rel(&entry, rel_base.as_str());
                push_symlink_loop(records, &rel);
                continue;
            }
            if !meta.is_dir() && crate::is_cloud_placeholder(&meta) {
                continue;
            }
            if is_symlink_or_reparse(&meta) {
                let rel = entry_rel(&entry, rel_base.as_str());
                push_symlink_loop(records, &rel);
                continue;
            }
            if meta.is_dir() {
                let os_name = entry.file_name();
                let name = os_name.to_string_lossy();
                let rel = format_rel(rel_base.as_str(), &name);
                if depth >= MAX_SCAN_DEPTH {
                    push_unreadable(records, &format!("scan depth limit exceeded: {rel}"));
                    *complete = false;
                    continue;
                }
                if is_vcs_or_offline_skip_dir(&name) {
                    continue;
                }
                let child_path = entry.path();
                stack.push((child_path, rel, depth + 1));
            } else if meta.is_file() {
                let rel = entry_rel(&entry, rel_base.as_str());
                let full_path = entry.path();
                push_regular_file_record(&full_path, rel, &meta, records, counter);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_workspace(
    dir: &Path,
    rel_base: &str,
    depth: usize,
    visited: &mut HashSet<PathBuf>,
    records: &mut Vec<SpaceFileRecord>,
    complete: &mut bool,
    counter: &mut u64,
) {
    if depth > MAX_SCAN_DEPTH {
        push_unreadable(records, &format!("scan depth limit exceeded: {rel_base}"));
        *complete = false;
        return;
    }
    let identity = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    if !visited.insert(identity) {
        push_symlink_loop(records, rel_base);
        return;
    }
    let read = match fs::read_dir(dir) {
        Ok(r) => r,
        Err(_) => {
            push_unreadable(records, rel_base);
            *complete = false;
            return;
        }
    };
    for entry in read {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => {
                *complete = false;
                continue;
            }
        };
        // DirEntry::metadata() never follows links (zero extra syscall on
        // Windows via WIN32_FIND_DATAW; lstat on Unix), so symlink cycles
        // cannot recurse and skipped entries avoid PathBuf/String allocations.
        let meta = match entry.metadata() {
            Ok(m) => m,
            Err(_) => {
                let rel = entry_rel(&entry, rel_base);
                push_unreadable(records, &rel);
                *complete = false;
                continue;
            }
        };
        if meta.file_type().is_symlink() {
            let rel = entry_rel(&entry, rel_base);
            push_symlink_loop(records, &rel);
            continue;
        }
        if !meta.is_dir() && crate::is_cloud_placeholder(&meta) {
            continue;
        }
        if is_symlink_or_reparse(&meta) {
            let rel = entry_rel(&entry, rel_base);
            push_symlink_loop(records, &rel);
            continue;
        }
        if meta.is_dir() {
            let os_name = entry.file_name();
            let name = os_name.to_string_lossy();
            if is_vcs_or_offline_skip_dir(&name) {
                continue;
            }
            if depth >= MAX_SCAN_DEPTH {
                let rel = format_rel(rel_base, &name);
                push_unreadable(records, &format!("scan depth limit exceeded: {rel}"));
                *complete = false;
                continue;
            }
            let parent_name = rel_base.rsplit('/').next().unwrap_or("");
            let is_cache = is_regenerable_cache_dir(&name)
                || (!parent_name.is_empty() && is_regenerable_cache_dir_pair(parent_name, &name));
            let rel = if rel_base.is_empty() {
                name.into_owned()
            } else {
                format!("{rel_base}/{name}")
            };
            let child_path = entry.path();
            if is_cache {
                scan_cache_dir_full(
                    &child_path,
                    &rel,
                    depth + 1,
                    visited,
                    records,
                    complete,
                    counter,
                );
                continue;
            }
            walk_workspace(
                &child_path,
                &rel,
                depth + 1,
                visited,
                records,
                complete,
                counter,
            );
            continue;
        }
        if meta.is_file() {
            let rel = entry_rel(&entry, rel_base);
            let full_path = entry.path();
            push_regular_file_record(&full_path, rel, &meta, records, counter);
        }
    }
}

/// Scans a real directory tree without following symlinks, capturing file
/// lengths and physical identities. On Windows each file is opened with
/// `FILE_FLAG_OPEN_REPARSE_POINT` to capture its NTFS volume serial number,
/// file index, sparse attribute, and allocated size; other platforms assign a
/// portable surrogate identity per path.
///
/// Returns the records plus a completeness flag; unreadable directories and
/// symlinks yield marker records so downstream accounting can never mistake
/// partial coverage for zero usage.
pub fn scan_real_directory(root: &Path) -> (Vec<SpaceFileRecord>, bool) {
    let mut records = Vec::new();
    let mut complete = true;
    let mut counter: u64 = 0;
    let mut visited = HashSet::new();
    walk(
        root,
        "",
        0,
        &mut visited,
        &mut records,
        &mut complete,
        &mut counter,
    );
    (records, complete)
}

/// Scans a workspace directory tree with VCS and regenerable-cache pruning.
///
/// Skips `.git` and `offline-cache` directories (ASCII case-insensitive), and
/// recognizes regenerable build/environment cache directories (`target`,
/// `node_modules`, `.venv`, `venv`, `dist`, `build`, `.cache`,
/// `__pycache__`, `.pytest_cache`, `.mypy_cache`, `.ruff_cache`, `.turbo`,
/// `.next`, `.gradle`, `.pnpm-store`, `pnpm-store`, `npm-cache`,
/// `intermediate`, `deriveddatacache`, `cmake-build-debug`,
/// `cmake-build-release`, dynamic `-staging`, `-unpacked`, `extract-`, and
/// `test-sandbox-` names, plus nested pair patterns such as
/// `.cargo/registry`).
///
/// Cache directories are traversed in full with no file-count cap and zero
/// 32-file collapse: every regular file, whether the 1st, 33rd, or 801st,
/// retains its own [`SpaceFileRecord`] with its real relative path, physical
/// identity, logical bytes, allocated bytes, and sparse flag. No aggregated
/// `__diffspan_cache_bundle__.tmp` record is ever synthesized.
///
/// Never follows symlinks or Windows NTFS reparse points/junctions and enforces
/// a maximum recursion depth of 64 plus a canonical visited-directory set.
pub fn scan_real_directory_for_workspace(root: &Path) -> (Vec<SpaceFileRecord>, bool) {
    let mut records = Vec::new();
    let mut complete = true;
    let mut counter: u64 = 0;
    let mut visited = HashSet::new();
    walk_workspace(
        root,
        "",
        0,
        &mut visited,
        &mut records,
        &mut complete,
        &mut counter,
    );
    (records, complete)
}

/// Returns true when a slash- or backslash-separated relative path lives
/// inside Git's internal `.git` metadata directory.
fn is_git_internal_rel_path(rel_path: &str) -> bool {
    rel_path
        .split(['/', '\\'])
        .any(|segment| segment.eq_ignore_ascii_case(".git"))
}

/// Groups byte-identical files by tiered checks: size, optional content
/// fingerprint hint, then byte-by-byte equality with a post-scan length
/// stability check.
///
/// The `read_bytes` closure re-reads content at verification time; read
/// errors or length mismatches against `logical_bytes` mark the member as
/// drifted in `unverified_or_drifted` and force `complete = false`. Members
/// sharing a [`PhysicalObjectId`] are hardlink aliases with zero reclaimable
/// bytes, and hint-digest matches whose bytes differ are reported as
/// [`DuplicateDisposition::SuspectedFingerprintCollision`] rather than
/// reclaimable duplicates. Git internal metadata (any path with a `.git`
/// segment, such as `.git/worktrees/<name>/ORIG_HEAD`) is excluded from
/// duplicate candidates before content is read.
pub fn discover_exact_duplicates<F>(
    records: &[SpaceFileRecord],
    mut read_bytes: F,
) -> DuplicateScanReport
where
    F: FnMut(&str) -> Result<Vec<u8>, String>,
{
    let mut unverified: Vec<String> = Vec::new();
    let mut complete = true;
    let mut size_buckets: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    for (idx, rec) in records.iter().enumerate() {
        if is_git_internal_rel_path(&rec.rel_path) {
            continue;
        }
        if rec.unreadable || rec.symlink_loop {
            unverified.push(rec.rel_path.clone());
            complete = false;
            continue;
        }
        size_buckets.entry(rec.logical_bytes).or_default().push(idx);
    }

    let mut groups: Vec<DuplicateGroup> = Vec::new();
    for (size, members) in size_buckets {
        if members.len() < 2 {
            continue;
        }
        // Read, drift-check and cluster each member as it is verified so only
        // one representative byte buffer per distinct content is retained.
        let mut byte_clusters: Vec<(Vec<u8>, Vec<usize>)> = Vec::new();
        for &idx in &members {
            let rec = &records[idx];
            match read_bytes(&rec.rel_path) {
                Ok(bytes) if bytes.len() as u64 == rec.logical_bytes => {
                    match byte_clusters.iter().position(|(b, _)| *b == bytes) {
                        Some(p) => byte_clusters[p].1.push(idx),
                        None => byte_clusters.push((bytes, vec![idx])),
                    }
                }
                Ok(bytes) => {
                    unverified.push(format!(
                        "{}: length {} after scan, expected {}",
                        rec.rel_path,
                        bytes.len(),
                        rec.logical_bytes
                    ));
                    complete = false;
                }
                Err(msg) => {
                    unverified.push(format!("{}: {}", rec.rel_path, msg));
                    complete = false;
                }
            }
        }

        // Hint-digest collisions: distinct byte contents sharing one
        // fingerprint hint are evidence of a broken digest, never duplicates,
        // so the group is flagged and nothing is marked reclaimable.
        let mut consumed = vec![false; byte_clusters.len()];
        let mut clusters_by_hint: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (cluster_idx, (_bytes, members)) in byte_clusters.iter().enumerate() {
            if members.is_empty() {
                continue;
            }
            if let Some(hint) = &records[members[0]].hint_digest {
                clusters_by_hint
                    .entry(hint.as_str().to_string())
                    .or_default()
                    .push(cluster_idx);
            }
        }
        for (_hint_key, cluster_indices) in clusters_by_hint {
            if cluster_indices.len() < 2 {
                continue;
            }
            let Some(hint) = records[byte_clusters[cluster_indices[0]].1[0]]
                .hint_digest
                .clone()
            else {
                continue;
            };
            for &cluster_idx in &cluster_indices {
                consumed[cluster_idx] = true;
            }
            let mut members: Vec<(String, DuplicateDisposition)> = Vec::new();
            for &cluster_idx in &cluster_indices {
                for &m in &byte_clusters[cluster_idx].1 {
                    members.push((
                        records[m].rel_path.clone(),
                        DuplicateDisposition::SuspectedFingerprintCollision,
                    ));
                }
            }
            groups.push(DuplicateGroup {
                size_bytes: size,
                content_revision: hint,
                retained_original: members[0].0.clone(),
                members,
                reclaimable_min_bytes: 0,
                reclaimable_max_bytes: 0,
            });
        }

        // Byte-identical clusters become reclaimable duplicate groups.
        for (cluster_idx, (bytes, members)) in byte_clusters.into_iter().enumerate() {
            if consumed[cluster_idx] || members.len() < 2 {
                continue;
            }
            let content_revision = ContentRevision::of_bytes(&bytes);
            if size > 0 && content_revision == ContentRevision::of_bytes(&[]) {
                unverified.push(format!(
                    "refusing to emit duplicate group for non-empty {size}-byte cluster: in-memory BLAKE3 revision equals the empty-input digest"
                ));
                complete = false;
                continue;
            }
            let retained = members[0];
            // Every physical identity seen among this cluster's members,
            // seeded with the retained original's identity. A member whose
            // identity is already present is a hardlink alias even when the
            // first path seen for that object was not the retained original.
            let mut seen_ids: BTreeSet<(u64, u64)> = BTreeSet::new();
            let mut reclaimable_allocated = 0u64;
            let mut member_list = vec![(
                records[retained].rel_path.clone(),
                DuplicateDisposition::LastRetainedOriginal,
            )];
            if let Some(pid) = records[retained].physical_id {
                seen_ids.insert((pid.volume_id, pid.object_id));
            }
            for &m in &members[1..] {
                let rec = &records[m];
                match rec.physical_id {
                    Some(pid) => {
                        let key = (pid.volume_id, pid.object_id);
                        if seen_ids.contains(&key) {
                            member_list.push((
                                rec.rel_path.clone(),
                                DuplicateDisposition::HardlinkAliasNoReclaim,
                            ));
                        } else {
                            seen_ids.insert(key);
                            // Removing this non-retained physical object
                            // reclaims at most its allocated blocks (bounded
                            // by logical size so NTFS resident padding cannot
                            // overclaim), never its sparse logical length and
                            // never once per hardlink path.
                            reclaimable_allocated = reclaimable_allocated
                                .saturating_add(rec.allocated_bytes.min(rec.logical_bytes));
                            member_list.push((
                                rec.rel_path.clone(),
                                DuplicateDisposition::ByteVerifiedDuplicateReclaimable,
                            ));
                        }
                    }
                    None => {
                        // Identity-less records are treated as distinct
                        // physical objects, each reclaiming its own allocation
                        // capped at the verified logical length.
                        reclaimable_allocated = reclaimable_allocated
                            .saturating_add(rec.allocated_bytes.min(rec.logical_bytes));
                        member_list.push((
                            rec.rel_path.clone(),
                            DuplicateDisposition::ByteVerifiedDuplicateReclaimable,
                        ));
                    }
                }
            }
            let min = reclaimable_allocated;
            let max = reclaimable_allocated;
            groups.push(DuplicateGroup {
                size_bytes: size,
                content_revision,
                retained_original: records[retained].rel_path.clone(),
                members: member_list,
                reclaimable_min_bytes: min,
                reclaimable_max_bytes: max,
            });
        }
    }

    DuplicateScanReport {
        groups,
        unverified_or_drifted: unverified,
        complete,
    }
}

/// Default aggregate read budget for [`discover_exact_duplicates_streaming`]:
/// 256 MiB across all file reads performed by a single scan call.
pub const DEFAULT_STREAMING_DUP_READ_BUDGET_BYTES: u64 = 256 * 1024 * 1024;

enum ByteCompareOutcome {
    Equal,
    Different,
    Error,
    BudgetExceeded,
}

#[allow(clippy::too_many_arguments)]
fn compare_duplicate_candidates(
    root: &Path,
    left_rel: &str,
    right_rel: &str,
    expected_len: u64,
    max_total_read_bytes: u64,
    total_bytes_read: &mut u64,
    buf_left: &mut [u8],
    buf_right: &mut [u8],
    unverified: &mut Vec<String>,
) -> ByteCompareOutcome {
    use std::io::Read;

    let mut left = match fs::File::open(root.join(left_rel)) {
        Ok(file) => file,
        Err(err) => {
            unverified.push(format!("{left_rel}: open failed: {err}"));
            return ByteCompareOutcome::Error;
        }
    };
    let mut right = match fs::File::open(root.join(right_rel)) {
        Ok(file) => file,
        Err(err) => {
            unverified.push(format!("{right_rel}: open failed: {err}"));
            return ByteCompareOutcome::Error;
        }
    };
    match left.metadata() {
        Ok(meta) if meta.len() == expected_len => {}
        Ok(meta) => {
            unverified.push(format!(
                "{left_rel}: length {} during comparison, expected {expected_len}",
                meta.len()
            ));
            return ByteCompareOutcome::Error;
        }
        Err(err) => {
            unverified.push(format!("{left_rel}: metadata failed: {err}"));
            return ByteCompareOutcome::Error;
        }
    }
    match right.metadata() {
        Ok(meta) if meta.len() == expected_len => {}
        Ok(meta) => {
            unverified.push(format!(
                "{right_rel}: length {} during comparison, expected {expected_len}",
                meta.len()
            ));
            return ByteCompareOutcome::Error;
        }
        Err(err) => {
            unverified.push(format!("{right_rel}: metadata failed: {err}"));
            return ByteCompareOutcome::Error;
        }
    }

    let mut remaining = expected_len;
    while remaining > 0 {
        let chunk = remaining.min(buf_left.len().min(buf_right.len()) as u64) as usize;
        if total_bytes_read.saturating_add((chunk as u64).saturating_mul(2)) > max_total_read_bytes
        {
            return ByteCompareOutcome::BudgetExceeded;
        }
        if let Err(err) = left.read_exact(&mut buf_left[..chunk]) {
            unverified.push(format!("{left_rel}: read failed: {err}"));
            return ByteCompareOutcome::Error;
        }
        *total_bytes_read = total_bytes_read.saturating_add(chunk as u64);
        if let Err(err) = right.read_exact(&mut buf_right[..chunk]) {
            unverified.push(format!("{right_rel}: read failed: {err}"));
            return ByteCompareOutcome::Error;
        }
        *total_bytes_read = total_bytes_read.saturating_add(chunk as u64);
        if buf_left[..chunk] != buf_right[..chunk] {
            return ByteCompareOutcome::Different;
        }
        remaining -= chunk as u64;
    }
    ByteCompareOutcome::Equal
}

fn duplicate_content_revision_from_blake3_digest(digest: &[u8; 32]) -> ContentRevision {
    use std::fmt::Write as _;
    let mut hex = String::with_capacity(64);
    for byte in digest {
        write!(&mut hex, "{byte:02x}").expect("writing hex digest into a String cannot fail");
    }
    ContentRevision(format!("blake3:{hex}"))
}

fn finalize_duplicate_groups_for_size(
    records: &[SpaceFileRecord],
    size: u64,
    clusters: &[(ContentRevision, Vec<usize>)],
    unverified: &mut Vec<String>,
    complete: &mut bool,
) -> Vec<DuplicateGroup> {
    let mut groups: Vec<DuplicateGroup> = Vec::new();

    // Hint-digest collisions: distinct byte contents sharing one
    // fingerprint hint are evidence of a broken digest, never duplicates,
    // so the group is flagged and nothing is marked reclaimable.
    let mut consumed = vec![false; clusters.len()];
    let mut clusters_by_hint: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (cluster_idx, (_full_revision, members)) in clusters.iter().enumerate() {
        if members.is_empty() {
            continue;
        }
        if let Some(hint) = &records[members[0]].hint_digest {
            clusters_by_hint
                .entry(hint.as_str().to_string())
                .or_default()
                .push(cluster_idx);
        }
    }
    for (_hint_key, cluster_indices) in clusters_by_hint {
        if cluster_indices.len() < 2 {
            continue;
        }
        let Some(hint) = records[clusters[cluster_indices[0]].1[0]]
            .hint_digest
            .clone()
        else {
            continue;
        };
        for &cluster_idx in &cluster_indices {
            consumed[cluster_idx] = true;
        }
        let mut members: Vec<(String, DuplicateDisposition)> = Vec::new();
        for &cluster_idx in &cluster_indices {
            for &m in &clusters[cluster_idx].1 {
                members.push((
                    records[m].rel_path.clone(),
                    DuplicateDisposition::SuspectedFingerprintCollision,
                ));
            }
        }
        groups.push(DuplicateGroup {
            size_bytes: size,
            content_revision: hint,
            retained_original: members[0].0.clone(),
            members,
            reclaimable_min_bytes: 0,
            reclaimable_max_bytes: 0,
        });
    }

    // Byte-identical clusters become reclaimable duplicate groups.
    for (cluster_idx, (full_revision, members)) in clusters.iter().enumerate() {
        if consumed[cluster_idx] || members.len() < 2 {
            continue;
        }
        if size > 0 && *full_revision == ContentRevision::of_bytes(&[]) {
            unverified.push(format!(
                "refusing to emit duplicate group for non-empty {size}-byte cluster: streaming BLAKE3 revision equals the empty-input digest"
            ));
            *complete = false;
            continue;
        }
        let retained = members[0];
        // Every physical identity seen among this cluster's members,
        // seeded with the retained original's identity. A member whose
        // identity is already present is a hardlink alias even when the
        // first path seen for that object was not the retained original.
        let mut seen_ids: BTreeSet<(u64, u64)> = BTreeSet::new();
        let mut reclaimable_allocated = 0u64;
        let mut member_list = vec![(
            records[retained].rel_path.clone(),
            DuplicateDisposition::LastRetainedOriginal,
        )];
        if let Some(pid) = records[retained].physical_id {
            seen_ids.insert((pid.volume_id, pid.object_id));
        }
        for &m in &members[1..] {
            let rec = &records[m];
            match rec.physical_id {
                Some(pid) => {
                    let key = (pid.volume_id, pid.object_id);
                    if seen_ids.contains(&key) {
                        member_list.push((
                            rec.rel_path.clone(),
                            DuplicateDisposition::HardlinkAliasNoReclaim,
                        ));
                    } else {
                        seen_ids.insert(key);
                        // Removing this non-retained physical object
                        // reclaims at most its allocated blocks (bounded
                        // by logical size so NTFS resident padding cannot
                        // overclaim), never its sparse logical length and
                        // never once per hardlink path.
                        reclaimable_allocated = reclaimable_allocated
                            .saturating_add(rec.allocated_bytes.min(rec.logical_bytes));
                        member_list.push((
                            rec.rel_path.clone(),
                            DuplicateDisposition::ByteVerifiedDuplicateReclaimable,
                        ));
                    }
                }
                None => {
                    // Identity-less records are treated as distinct
                    // physical objects, each reclaiming its own allocation
                    // capped at the verified logical length.
                    reclaimable_allocated = reclaimable_allocated
                        .saturating_add(rec.allocated_bytes.min(rec.logical_bytes));
                    member_list.push((
                        rec.rel_path.clone(),
                        DuplicateDisposition::ByteVerifiedDuplicateReclaimable,
                    ));
                }
            }
        }
        let min = reclaimable_allocated;
        let max = reclaimable_allocated;
        groups.push(DuplicateGroup {
            size_bytes: size,
            content_revision: full_revision.clone(),
            retained_original: records[retained].rel_path.clone(),
            members: member_list,
            reclaimable_min_bytes: min,
            reclaimable_max_bytes: max,
        });
    }

    groups
}

/// Discovers byte-identical duplicate files under `root` using bounded,
/// streaming 64 KiB reads instead of loading whole files into memory.
///
/// Candidate records are first filtered by metadata checks (regular file,
/// length match, no symlink/reparse point, no cloud placeholder), then
/// bucketed by [`SpaceFileRecord::logical_bytes`]. Multi-member buckets pass
/// through three tiers: a head+tail 64 KiB fast filter, a full streaming
/// `blake3` digest in 64 KiB chunks, and a chunked byte-by-byte equality
/// check. Aggregate bytes read are capped by `max_total_read_bytes`; when the
/// budget would be exceeded, scanning stops cleanly, `complete` becomes
/// `false`, and a budget-exceeded note is recorded in
/// `unverified_or_drifted`.
///
/// Git internal metadata (any path with a `.git` segment) is skipped
/// silently and does not mark the scan incomplete.
pub fn discover_exact_duplicates_streaming(
    root: &Path,
    records: &[SpaceFileRecord],
    max_total_read_bytes: u64,
) -> DuplicateScanReport {
    use std::io::{Read, Seek, SeekFrom};

    const CHUNK: usize = 64 * 1024;

    let mut unverified: Vec<String> = Vec::new();
    let mut complete = true;
    let mut size_buckets: BTreeMap<u64, Vec<usize>> = BTreeMap::new();

    for (idx, rec) in records.iter().enumerate() {
        if is_git_internal_rel_path(&rec.rel_path) {
            continue;
        }
        if rec.unreadable || rec.symlink_loop {
            unverified.push(rec.rel_path.clone());
            complete = false;
            continue;
        }
        match fs::symlink_metadata(root.join(&rec.rel_path)) {
            Ok(meta) => {
                if crate::is_cloud_placeholder(&meta) {
                    unverified.push(format!("{}: cloud placeholder not hydrated", rec.rel_path));
                    complete = false;
                    continue;
                }
                if is_symlink_or_reparse(&meta) {
                    unverified.push(format!("{}: symlink or reparse point", rec.rel_path));
                    complete = false;
                    continue;
                }
                if !meta.is_file() {
                    unverified.push(format!("{}: not a regular file", rec.rel_path));
                    complete = false;
                    continue;
                }
                if meta.len() != rec.logical_bytes {
                    unverified.push(format!(
                        "{}: length {} before read, expected {}",
                        rec.rel_path,
                        meta.len(),
                        rec.logical_bytes
                    ));
                    complete = false;
                    continue;
                }
            }
            Err(err) => {
                unverified.push(format!("{}: metadata failed: {err}", rec.rel_path));
                complete = false;
                continue;
            }
        }
        size_buckets.entry(rec.logical_bytes).or_default().push(idx);
    }

    let mut groups: Vec<DuplicateGroup> = Vec::new();
    let mut total_bytes_read: u64 = 0;
    let mut budget_exceeded = false;

    let mut buf = vec![0u8; CHUNK];
    let mut buf_a = vec![0u8; CHUNK];
    let mut buf_b = vec![0u8; CHUNK];

    'sizes: for (size, members) in size_buckets {
        if members.len() < 2 {
            continue;
        }

        // Step 1: head+tail 64 KiB fast filter.
        let mut head_tail_buckets: BTreeMap<[u8; 32], Vec<usize>> = BTreeMap::new();
        for &idx in &members {
            let rec = &records[idx];
            if size == 0 {
                let digest = *blake3::hash(&[]).as_bytes();
                head_tail_buckets.entry(digest).or_default().push(idx);
                continue;
            }
            let head_len = size.min(CHUNK as u64) as usize;
            if total_bytes_read.saturating_add(head_len as u64) > max_total_read_bytes {
                budget_exceeded = true;
                break 'sizes;
            }
            let path = root.join(&rec.rel_path);
            let mut file = match fs::File::open(&path) {
                Ok(file) => file,
                Err(err) => {
                    unverified.push(format!("{}: open failed: {err}", rec.rel_path));
                    complete = false;
                    continue;
                }
            };
            let mut hasher = blake3::Hasher::new();
            if let Err(err) = file.read_exact(&mut buf[..head_len]) {
                unverified.push(format!("{}: read failed: {err}", rec.rel_path));
                complete = false;
                continue;
            }
            total_bytes_read = total_bytes_read.saturating_add(head_len as u64);
            hasher.update(&buf[..head_len]);
            if size > CHUNK as u64 {
                let tail_len = CHUNK;
                if total_bytes_read.saturating_add(tail_len as u64) > max_total_read_bytes {
                    budget_exceeded = true;
                    break 'sizes;
                }
                if let Err(err) = file.seek(SeekFrom::Start(size - tail_len as u64)) {
                    unverified.push(format!("{}: seek failed: {err}", rec.rel_path));
                    complete = false;
                    continue;
                }
                if let Err(err) = file.read_exact(&mut buf[..tail_len]) {
                    unverified.push(format!("{}: tail read failed: {err}", rec.rel_path));
                    complete = false;
                    continue;
                }
                total_bytes_read = total_bytes_read.saturating_add(tail_len as u64);
                hasher.update(&buf[..tail_len]);
            }
            let digest = *hasher.finalize().as_bytes();
            head_tail_buckets.entry(digest).or_default().push(idx);
        }

        // Step 2: full streaming blake3 digest in 64 KiB chunks.
        let mut full_digest_buckets: BTreeMap<[u8; 32], Vec<usize>> = BTreeMap::new();
        for sub_members in head_tail_buckets.values() {
            if sub_members.len() < 2 {
                continue;
            }
            for &idx in sub_members {
                let rec = &records[idx];
                if total_bytes_read.saturating_add(rec.logical_bytes) > max_total_read_bytes {
                    budget_exceeded = true;
                    break 'sizes;
                }
                let path = root.join(&rec.rel_path);
                let mut file = match fs::File::open(&path) {
                    Ok(file) => file,
                    Err(err) => {
                        unverified.push(format!("{}: open failed: {err}", rec.rel_path));
                        complete = false;
                        continue;
                    }
                };
                let mut hasher = blake3::Hasher::new();
                let mut file_read: u64 = 0;
                let mut read_ok = true;
                while file_read < rec.logical_bytes {
                    let want = (rec.logical_bytes - file_read).min(CHUNK as u64) as usize;
                    match file.read(&mut buf[..want]) {
                        Ok(0) => break,
                        Ok(n) => {
                            hasher.update(&buf[..n]);
                            file_read += n as u64;
                            total_bytes_read = total_bytes_read.saturating_add(n as u64);
                        }
                        Err(err) => {
                            unverified.push(format!("{}: read failed: {err}", rec.rel_path));
                            complete = false;
                            read_ok = false;
                            break;
                        }
                    }
                }
                if !read_ok {
                    continue;
                }
                if file_read != rec.logical_bytes {
                    unverified.push(format!(
                        "{}: length {} after scan, expected {}",
                        rec.rel_path, file_read, rec.logical_bytes
                    ));
                    complete = false;
                    continue;
                }
                let digest = *hasher.finalize().as_bytes();
                full_digest_buckets.entry(digest).or_default().push(idx);
            }
        }

        // Step 3: chunked 64 KiB byte-by-byte equality check.
        let mut size_clusters: Vec<(ContentRevision, Vec<usize>)> = Vec::new();
        for (full_digest, sub_members) in &full_digest_buckets {
            if sub_members.len() < 2 {
                continue;
            }
            let full_revision = duplicate_content_revision_from_blake3_digest(full_digest);
            let mut clusters: Vec<Vec<usize>> = Vec::new();
            for &idx in sub_members {
                let mut matched = false;
                let mut skip_candidate = false;
                for cluster in &mut clusters {
                    let rep = cluster[0];
                    match compare_duplicate_candidates(
                        root,
                        &records[idx].rel_path,
                        &records[rep].rel_path,
                        size,
                        max_total_read_bytes,
                        &mut total_bytes_read,
                        &mut buf_a,
                        &mut buf_b,
                        &mut unverified,
                    ) {
                        ByteCompareOutcome::Equal => {
                            cluster.push(idx);
                            matched = true;
                            break;
                        }
                        ByteCompareOutcome::Different => {}
                        ByteCompareOutcome::Error => {
                            complete = false;
                            skip_candidate = true;
                            break;
                        }
                        ByteCompareOutcome::BudgetExceeded => {
                            budget_exceeded = true;
                            break 'sizes;
                        }
                    }
                }
                if skip_candidate {
                    continue;
                }
                if !matched {
                    clusters.push(vec![idx]);
                }
            }
            for cluster in clusters {
                size_clusters.push((full_revision.clone(), cluster));
            }
        }

        groups.extend(finalize_duplicate_groups_for_size(
            records,
            size,
            &size_clusters,
            &mut unverified,
            &mut complete,
        ));
    }

    if budget_exceeded {
        complete = false;
        unverified.push(format!(
            "streaming duplicate scan exceeded read budget of {max_total_read_bytes} bytes"
        ));
    }

    DuplicateScanReport {
        groups,
        unverified_or_drifted: unverified,
        complete,
    }
}

/// Default maximum file size, in bytes, that perceptual image hashing will
/// accept.
pub const DEFAULT_MAX_IMAGE_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// Default maximum width or height, in pixels, that perceptual image hashing
/// will decode.
pub const DEFAULT_MAX_IMAGE_DIMENSION: u32 = 16_384;

/// Hash algorithm used to compute perceptual image fingerprints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PerceptualHashAlg {
    /// Compares each pixel against the average pixel value
    /// (`image_hasher::HashAlg::Mean`).
    Average,
    /// Compares each pixel against its neighbours
    /// (`image_hasher::HashAlg::Gradient`).
    Gradient,
    /// Combines horizontal and vertical gradient comparisons
    /// (`image_hasher::HashAlg::DoubleGradient`).
    DoubleGradient,
    /// Thresholds luminance per block (`image_hasher::HashAlg::Blockhash`).
    Blockhash,
}

impl PerceptualHashAlg {
    fn to_hash_alg(self) -> image_hasher::HashAlg {
        match self {
            PerceptualHashAlg::Average => image_hasher::HashAlg::Mean,
            PerceptualHashAlg::Gradient => image_hasher::HashAlg::Gradient,
            PerceptualHashAlg::DoubleGradient => image_hasher::HashAlg::DoubleGradient,
            PerceptualHashAlg::Blockhash => image_hasher::HashAlg::Blockhash,
        }
    }
}

/// One near-duplicate image group member with its perceptual fingerprint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerceptualImageEntry {
    /// Path relative to the scanned root, using `/` separators.
    pub rel_path: String,
    /// Length reported by the directory record.
    pub logical_bytes: u64,
    /// Decoded image width in pixels.
    pub width: u32,
    /// Decoded image height in pixels.
    pub height: u32,
    /// Base64-encoded 8x8 perceptual hash.
    pub hash_base64: String,
    /// Hamming distance from this group's anchor hash.
    pub hamming_distance_from_anchor: u32,
}

/// A deterministic cluster of perceptually similar images.
///
/// Members only indicate visual similarity within a Hamming threshold; they
/// are never proof that files are byte-identical or safe to reclaim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NearDuplicateImageGroup {
    /// Relative path of the anchor image the group was clustered around.
    pub anchor_path: String,
    /// Hash algorithm used for this group.
    pub algorithm: PerceptualHashAlg,
    /// Largest Hamming distance between any member and the anchor.
    pub max_distance_observed: u32,
    /// Group members, with the anchor listed first at distance `0`.
    pub members: Vec<PerceptualImageEntry>,
}

/// Result of a perceptual near-duplicate image scan.
///
/// Perceptual groups are advisory similarity findings only; they make no
/// byte-identity or reclaimability claim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NearDuplicateImageReport {
    /// Hash algorithm used for the scan.
    pub algorithm: PerceptualHashAlg,
    /// Maximum Hamming distance from a cluster anchor allowed for membership.
    pub threshold: u32,
    /// Number of supported image entries that were read, decoded, and hashed.
    pub scanned_images: usize,
    /// Groups containing at least two members.
    pub groups: Vec<NearDuplicateImageGroup>,
    /// Supported image paths that could not be read, decoded, or hashed,
    /// each with a diagnostic reason.
    pub skipped_or_failed: Vec<String>,
    /// False when any supported image entry was skipped or failed.
    pub complete: bool,
}

/// Returns whether `rel_path` has a supported image file extension.
///
/// Matching is ASCII case-insensitive and considers only the final extension:
/// `.png`, `.jpg`, `.jpeg`, `.webp`, `.gif`, `.bmp`, `.tiff`, `.tif`, `.pnm`.
pub fn is_supported_image_extension(rel_path: &str) -> bool {
    let file_name = rel_path.rsplit('/').next().unwrap_or(rel_path);
    let extension = match file_name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() => ext,
        _ => return false,
    };
    const SUPPORTED: [&str; 9] = [
        "png", "jpg", "jpeg", "webp", "gif", "bmp", "tiff", "tif", "pnm",
    ];
    SUPPORTED
        .iter()
        .any(|candidate| extension.eq_ignore_ascii_case(candidate))
}

/// Computes an 8x8 perceptual hash of an encoded image.
///
/// The input is rejected before decoding when it exceeds
/// [`DEFAULT_MAX_IMAGE_FILE_BYTES`], and its declared dimensions are inspected
/// through `ImageReader::into_dimensions` before any pixel buffer is allocated
/// so decompression bombs wider or taller than [`DEFAULT_MAX_IMAGE_DIMENSION`]
/// fail closed. On success returns `(width, height, hash_base64)`.
pub fn compute_image_perceptual_hash(
    bytes: &[u8],
    alg: PerceptualHashAlg,
) -> Result<(u32, u32, String), String> {
    if bytes.len() as u64 > DEFAULT_MAX_IMAGE_FILE_BYTES {
        return Err(format!(
            "image is {} bytes, exceeding the maximum of {} bytes",
            bytes.len(),
            DEFAULT_MAX_IMAGE_FILE_BYTES
        ));
    }
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
        || -> Result<(u32, u32, String), String> {
            let (width, height) = image::ImageReader::new(std::io::Cursor::new(bytes))
                .with_guessed_format()
                .map_err(|err| format!("failed to detect image format: {err}"))?
                .into_dimensions()
                .map_err(|err| format!("failed to read image dimensions: {err}"))?;
            if width > DEFAULT_MAX_IMAGE_DIMENSION || height > DEFAULT_MAX_IMAGE_DIMENSION {
                return Err(format!(
                    "image dimensions {width}x{height} exceed the maximum of {} pixels per axis",
                    DEFAULT_MAX_IMAGE_DIMENSION
                ));
            }
            if width == 0 || height == 0 {
                return Err(format!(
                    "image has an invalid zero dimension: {width}x{height}"
                ));
            }
            let img = image::ImageReader::new(std::io::Cursor::new(bytes))
                .with_guessed_format()
                .map_err(|err| format!("failed to detect image format: {err}"))?
                .decode()
                .map_err(|err| format!("failed to decode image: {err}"))?;
            let hasher = image_hasher::HasherConfig::new()
                .hash_alg(alg.to_hash_alg())
                .hash_size(8, 8)
                .to_hasher();
            let hash = hasher.hash_image(&img);
            Ok((width, height, hash.to_base64()))
        },
    ));
    match result {
        Ok(inner) => inner,
        Err(_) => Err("image decoder panicked".to_string()),
    }
}

/// Computes the Hamming distance between two Base64-encoded perceptual hashes.
///
/// Returns an error when either hash is not a valid encoded perceptual hash.
pub fn perceptual_hamming_distance(left_base64: &str, right_base64: &str) -> Result<u32, String> {
    let left = image_hasher::ImageHash::<Box<[u8]>>::from_base64(left_base64)
        .map_err(|err| format!("invalid perceptual hash base64: {err:?}"))?;
    let right = image_hasher::ImageHash::<Box<[u8]>>::from_base64(right_base64)
        .map_err(|err| format!("invalid perceptual hash base64: {err:?}"))?;
    Ok(left.dist(&right))
}

struct CandidateImage {
    rel_path: String,
    logical_bytes: u64,
    width: u32,
    height: u32,
    hash_base64: String,
}

struct ImageCluster {
    anchor: usize,
    members: Vec<(usize, u32)>,
    max_distance_observed: u32,
}

/// Discovers perceptually similar images among directory scan records.
///
/// Only records with an extension accepted by [`is_supported_image_extension`]
/// are considered. Supported entries marked `unreadable` or `symlink_loop`,
/// larger than [`DEFAULT_MAX_IMAGE_FILE_BYTES`], or whose `read_bytes` call or
/// image decode/hash fails are recorded in `skipped_or_failed` and force
/// `complete = false`. Every remaining image is decoded and hashed once, then
/// clustered deterministically (candidates are ordered by relative path) into
/// groups whose members lie within `max_hamming_distance` of the group anchor.
/// Groups require at least two members; perceptual similarity never implies
/// byte-identical content or reclaimable space.
pub fn discover_near_duplicate_images<F>(
    records: &[SpaceFileRecord],
    alg: PerceptualHashAlg,
    max_hamming_distance: u32,
    mut read_bytes: F,
) -> NearDuplicateImageReport
where
    F: FnMut(&str) -> Result<Vec<u8>, String>,
{
    let mut skipped_or_failed: Vec<String> = Vec::new();
    let mut complete = true;
    let mut candidates: Vec<CandidateImage> = Vec::new();

    for rec in records {
        if !is_supported_image_extension(&rec.rel_path) {
            continue;
        }
        if rec.unreadable || rec.symlink_loop {
            let reason = if rec.unreadable {
                "record marked unreadable"
            } else {
                "symlink loop detected"
            };
            skipped_or_failed.push(format!("{}: {reason}", rec.rel_path));
            complete = false;
            continue;
        }
        if rec.logical_bytes > DEFAULT_MAX_IMAGE_FILE_BYTES {
            skipped_or_failed.push(format!(
                "{}: declared size {} exceeds the maximum of {} bytes",
                rec.rel_path, rec.logical_bytes, DEFAULT_MAX_IMAGE_FILE_BYTES
            ));
            complete = false;
            continue;
        }
        let bytes = match read_bytes(&rec.rel_path) {
            Ok(bytes) => bytes,
            Err(msg) => {
                skipped_or_failed.push(format!("{}: {msg}", rec.rel_path));
                complete = false;
                continue;
            }
        };
        if bytes.len() as u64 > DEFAULT_MAX_IMAGE_FILE_BYTES {
            skipped_or_failed.push(format!(
                "{}: read {} bytes, exceeding the maximum of {} bytes",
                rec.rel_path,
                bytes.len(),
                DEFAULT_MAX_IMAGE_FILE_BYTES
            ));
            complete = false;
            continue;
        }
        match compute_image_perceptual_hash(&bytes, alg) {
            Ok((width, height, hash_base64)) => {
                if let Err(msg) = perceptual_hamming_distance(&hash_base64, &hash_base64) {
                    skipped_or_failed.push(format!("{}: {msg}", rec.rel_path));
                    complete = false;
                    continue;
                }
                candidates.push(CandidateImage {
                    rel_path: rec.rel_path.clone(),
                    logical_bytes: rec.logical_bytes,
                    width,
                    height,
                    hash_base64,
                });
            }
            Err(msg) => {
                skipped_or_failed.push(format!("{}: {msg}", rec.rel_path));
                complete = false;
            }
        }
    }

    candidates.sort_by(|left, right| left.rel_path.cmp(&right.rel_path));
    let scanned_images = candidates.len();

    let mut clusters: Vec<ImageCluster> = Vec::new();
    for idx in 0..candidates.len() {
        let mut placed = false;
        for cluster in clusters.iter_mut() {
            let anchor_hash = &candidates[cluster.anchor].hash_base64;
            let candidate_hash = &candidates[idx].hash_base64;
            let distance =
                perceptual_hamming_distance(anchor_hash, candidate_hash).unwrap_or(u32::MAX);
            if distance <= max_hamming_distance {
                cluster.members.push((idx, distance));
                if distance > cluster.max_distance_observed {
                    cluster.max_distance_observed = distance;
                }
                placed = true;
                break;
            }
        }
        if !placed {
            clusters.push(ImageCluster {
                anchor: idx,
                members: vec![(idx, 0)],
                max_distance_observed: 0,
            });
        }
    }

    let mut groups: Vec<NearDuplicateImageGroup> = Vec::new();
    for cluster in clusters {
        if cluster.members.len() < 2 {
            continue;
        }
        let anchor = &candidates[cluster.anchor];
        let members: Vec<PerceptualImageEntry> = cluster
            .members
            .iter()
            .map(|&(idx, distance)| {
                let candidate = &candidates[idx];
                PerceptualImageEntry {
                    rel_path: candidate.rel_path.clone(),
                    logical_bytes: candidate.logical_bytes,
                    width: candidate.width,
                    height: candidate.height,
                    hash_base64: candidate.hash_base64.clone(),
                    hamming_distance_from_anchor: distance,
                }
            })
            .collect();
        groups.push(NearDuplicateImageGroup {
            anchor_path: anchor.rel_path.clone(),
            algorithm: alg,
            max_distance_observed: cluster.max_distance_observed,
            members,
        });
    }

    NearDuplicateImageReport {
        algorithm: alg,
        threshold: max_hamming_distance,
        scanned_images,
        groups,
        skipped_or_failed,
        complete,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(clippy::too_many_arguments)]
    fn rec(
        rel: &str,
        vol: u64,
        obj: u64,
        logical: u64,
        allocated: u64,
        sparse: bool,
        unreadable: bool,
        looped: bool,
    ) -> SpaceFileRecord {
        SpaceFileRecord {
            rel_path: rel.to_string(),
            physical_id: Some(PhysicalObjectId {
                volume_id: vol,
                object_id: obj,
            }),
            logical_bytes: logical,
            allocated_bytes: allocated,
            is_sparse: sparse,
            unreadable,
            symlink_loop: looped,
            bytes: None,
            hint_digest: None,
        }
    }

    #[test]
    fn hardlinks_and_sparse_are_deduplicated_by_physical_identity() {
        let records = vec![
            rec("a/x.bin", 1, 10, 100, 100, false, false, false),
            rec("b/x-link.bin", 1, 10, 100, 100, false, false, false),
            rec("a/sparse.bin", 1, 11, 1000, 40, true, false, false),
        ];
        let report = compute_space_tree(&records);
        assert_eq!(report.total_logical_bytes, 1200);
        assert_eq!(report.total_unique_physical_bytes, 140);
        assert_eq!(report.by_volume_physical[&1], 140);
        assert!(report.complete);
        let dir_a = report.dirs.iter().find(|d| d.dir_path == "a").unwrap();
        assert_eq!(dir_a.hardlink_shared_bytes, 0);
        assert_eq!(dir_a.sparse_logical_minus_allocated, 960);
        let dir_b = report.dirs.iter().find(|d| d.dir_path == "b").unwrap();
        assert_eq!(dir_b.logical_bytes, 100);
        assert_eq!(dir_b.unique_physical_bytes, 100);
        assert_eq!(dir_b.hardlink_shared_bytes, 0);
    }

    #[test]
    fn hardlink_shared_bytes_tracked_within_one_directory() {
        let records = vec![
            rec("d/x.bin", 1, 5, 64, 64, false, false, false),
            rec("d/y.bin", 1, 5, 64, 64, false, false, false),
        ];
        let report = compute_space_tree(&records);
        let dir = &report.dirs[0];
        assert_eq!(dir.logical_bytes, 128);
        assert_eq!(dir.unique_physical_bytes, 64);
        assert_eq!(dir.hardlink_shared_bytes, 64);
    }

    #[test]
    fn unknown_entries_force_incomplete_report() {
        let records = vec![
            rec("ok.bin", 1, 1, 10, 10, false, false, false),
            rec("bad.bin", 0, 0, 0, 0, false, true, false),
            rec("loop.bin", 0, 0, 0, 0, false, false, true),
        ];
        let report = compute_space_tree(&records);
        assert!(!report.complete);
        assert_eq!(report.unknown_entries, vec!["bad.bin", "loop.bin"]);
        assert_eq!(
            report.dirs.iter().map(|d| d.unknown_count).sum::<usize>(),
            2
        );
    }

    #[test]
    fn volumes_are_accounted_separately() {
        let records = vec![
            rec("v/x.bin", 7, 1, 32, 32, false, false, false),
            rec("v2/x.bin", 8, 1, 32, 32, false, false, false),
        ];
        let report = compute_space_tree(&records);
        assert_eq!(report.by_volume_physical[&7], 32);
        assert_eq!(report.by_volume_physical[&8], 32);
        assert_eq!(report.total_unique_physical_bytes, 64);
    }

    #[test]
    fn injected_digest_collision_is_rejected_by_byte_verification() {
        let digest = ContentRevision::of_bytes(b"same-hint");
        let mut records = vec![
            rec("c/a.bin", 1, 1, 8, 8, false, false, false),
            rec("c/b.bin", 1, 2, 8, 8, false, false, false),
        ];
        records[0].hint_digest = Some(digest.clone());
        records[1].hint_digest = Some(digest);
        let report = discover_exact_duplicates(&records, |rel| {
            if rel.ends_with("a.bin") {
                Ok(b"AAAAAAAA".to_vec())
            } else {
                Ok(b"BBBBBBBB".to_vec())
            }
        });
        assert!(report.complete);
        assert_eq!(report.groups.len(), 1);
        let group = &report.groups[0];
        assert_eq!(group.reclaimable_min_bytes, 0);
        assert_eq!(group.reclaimable_max_bytes, 0);
        assert!(group
            .members
            .iter()
            .all(|(_, d)| *d == DuplicateDisposition::SuspectedFingerprintCollision));
    }

    #[test]
    fn hardlink_only_pair_reclaims_nothing() {
        let records = vec![
            rec("h/one.bin", 1, 9, 16, 16, false, false, false),
            rec("h/two.bin", 1, 9, 16, 16, false, false, false),
        ];
        let report = discover_exact_duplicates(&records, |_| Ok(vec![7u8; 16]));
        assert!(report.complete);
        assert_eq!(report.groups.len(), 1);
        let group = &report.groups[0];
        assert_eq!(group.reclaimable_min_bytes, 0);
        assert_eq!(group.reclaimable_max_bytes, 0);
        assert_eq!(
            group.members[1].1,
            DuplicateDisposition::HardlinkAliasNoReclaim
        );
    }

    #[test]
    fn non_retained_hardlinks_reclaim_once_not_twice() {
        let records = vec![
            rec("h/retained.bin", 1, 1, 16, 16, false, false, false),
            rec("h/copy-a.bin", 1, 2, 16, 16, false, false, false),
            rec("h/copy-b.bin", 1, 2, 16, 16, false, false, false),
        ];
        let report = discover_exact_duplicates(&records, |_| Ok(vec![9u8; 16]));
        assert!(report.complete);
        assert_eq!(report.groups.len(), 1);
        let group = &report.groups[0];
        assert_eq!(group.retained_original, "h/retained.bin");
        assert_eq!(
            group.members[0].1,
            DuplicateDisposition::LastRetainedOriginal
        );
        assert_eq!(
            group.members[1].1,
            DuplicateDisposition::ByteVerifiedDuplicateReclaimable
        );
        assert_eq!(
            group.members[2].1,
            DuplicateDisposition::HardlinkAliasNoReclaim
        );
        assert_eq!(group.reclaimable_min_bytes, 16);
        assert_eq!(group.reclaimable_max_bytes, 16);
    }

    #[test]
    fn independent_duplicates_retain_one_original() {
        let records = vec![
            rec("d/a.bin", 1, 1, 12, 12, false, false, false),
            rec("d/b.bin", 1, 2, 12, 12, false, false, false),
            rec("d/c.bin", 1, 3, 12, 12, false, false, false),
        ];
        let report = discover_exact_duplicates(&records, |_| Ok(b"hello world!".to_vec()));
        assert!(report.complete);
        assert_eq!(report.groups.len(), 1);
        let group = &report.groups[0];
        assert_eq!(group.retained_original, "d/a.bin");
        assert_eq!(group.reclaimable_min_bytes, 24);
        assert_eq!(group.reclaimable_max_bytes, 24);
        assert!(group
            .members
            .iter()
            .skip(1)
            .all(|(_, d)| *d == DuplicateDisposition::ByteVerifiedDuplicateReclaimable));
    }

    #[test]
    fn post_scan_replacement_is_flagged_as_drifted() {
        let records = vec![
            rec("r/a.bin", 1, 1, 5, 5, false, false, false),
            rec("r/b.bin", 1, 2, 5, 5, false, false, false),
        ];
        let report = discover_exact_duplicates(&records, |rel| {
            if rel.ends_with("a.bin") {
                Ok(b"abcde".to_vec())
            } else {
                Ok(b"toolong-after-scan-replacement".to_vec())
            }
        });
        assert!(!report.complete);
        assert!(report.groups.is_empty());
        assert_eq!(report.unverified_or_drifted.len(), 1);
        assert!(report.unverified_or_drifted[0].contains("r/b.bin"));
    }

    #[test]
    fn discover_exact_duplicates_excludes_git_internal_metadata() {
        let records = vec![
            rec(
                ".git/worktrees/a/ORIG_HEAD",
                1,
                1,
                8,
                8,
                false,
                false,
                false,
            ),
            rec(
                ".git/worktrees/b/ORIG_HEAD",
                1,
                2,
                8,
                8,
                false,
                false,
                false,
            ),
            rec("docs/a.txt", 1, 3, 8, 8, false, false, false),
            rec("docs/b.txt", 1, 4, 8, 8, false, false, false),
        ];
        let report = discover_exact_duplicates(&records, |rel| {
            assert!(!rel.contains(".git"), "must not read git metadata: {rel}");
            Ok(b"12345678".to_vec())
        });
        assert!(report.complete);
        assert_eq!(report.groups.len(), 1);
        let members: Vec<&str> = report.groups[0]
            .members
            .iter()
            .map(|(path, _)| path.as_str())
            .collect();
        assert_eq!(members, vec!["docs/a.txt", "docs/b.txt"]);
    }

    #[test]
    fn discover_exact_duplicates_streaming_finds_large_duplicates_and_skips_git_and_unreadable() {
        let base = std::env::temp_dir().join(format!(
            "space_dups_streaming_{}_{}",
            std::process::id(),
            line!()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("docs")).unwrap();
        fs::create_dir_all(base.join(".git/worktrees/a")).unwrap();
        fs::create_dir_all(base.join(".git/worktrees/b")).unwrap();
        let big: Vec<u8> = (0..(160 * 1024)).map(|i| (i % 251) as u8).collect();
        fs::write(base.join("docs/a.bin"), &big).unwrap();
        fs::write(base.join("docs/b.bin"), &big).unwrap();
        fs::write(base.join("docs/c.bin"), &big).unwrap();
        let mut near = big.clone();
        let mid = near.len() / 2;
        near[mid] ^= 0xFF;
        fs::write(base.join("docs/near.bin"), &near).unwrap();
        fs::write(base.join("docs/unreadable.bin"), b"unreadable-canary").unwrap();
        fs::write(base.join("docs/loop.bin"), b"loop-canary").unwrap();
        fs::write(base.join(".git/worktrees/a/ORIG_HEAD"), b"samegit1").unwrap();
        fs::write(base.join(".git/worktrees/b/ORIG_HEAD"), b"samegit1").unwrap();

        let (mut records, scan_complete) = scan_real_directory(&base);
        assert!(scan_complete);
        let unreadable_idx = records
            .iter()
            .position(|r| r.rel_path == "docs/unreadable.bin")
            .expect("unreadable record must be scanned");
        records[unreadable_idx].unreadable = true;
        let loop_idx = records
            .iter()
            .position(|r| r.rel_path == "docs/loop.bin")
            .expect("loop record must be scanned");
        records[loop_idx].symlink_loop = true;

        let report = discover_exact_duplicates_streaming(
            &base,
            &records,
            DEFAULT_STREAMING_DUP_READ_BUDGET_BYTES,
        );
        assert!(!report.complete);
        assert!(report
            .unverified_or_drifted
            .iter()
            .any(|msg| msg.contains("docs/unreadable.bin")));
        assert!(report
            .unverified_or_drifted
            .iter()
            .any(|msg| msg.contains("docs/loop.bin")));
        assert!(report
            .unverified_or_drifted
            .iter()
            .all(|msg| !msg.contains(".git")));
        assert!(report
            .groups
            .iter()
            .all(|group| group.members.iter().all(|(path, _)| !path.contains(".git"))));

        let group = report
            .groups
            .iter()
            .find(|group| group.size_bytes == 160 * 1024)
            .expect("duplicate group for 160 KiB files");
        assert_eq!(group.members.len(), 3);
        let names: BTreeSet<&str> = group
            .members
            .iter()
            .map(|(path, _)| path.as_str())
            .collect();
        assert_eq!(
            names,
            BTreeSet::from(["docs/a.bin", "docs/b.bin", "docs/c.bin"])
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn discover_exact_duplicates_streaming_respects_read_budget() {
        let base = std::env::temp_dir().join(format!(
            "space_dups_streaming_budget_{}_{}",
            std::process::id(),
            line!()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("docs")).unwrap();
        let content = vec![7u8; 128 * 1024];
        fs::write(base.join("docs/x.bin"), &content).unwrap();
        fs::write(base.join("docs/y.bin"), &content).unwrap();

        let (records, scan_complete) = scan_real_directory(&base);
        assert!(scan_complete);
        let report = discover_exact_duplicates_streaming(&base, &records, 64 * 1024);
        assert!(!report.complete);
        assert!(report
            .unverified_or_drifted
            .iter()
            .any(|msg| msg.contains("budget")));
        assert!(report.groups.is_empty());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn scan_real_directory_captures_lengths_without_following_symlinks() {
        let base = std::env::temp_dir().join(format!(
            "space_dups_scan_{}_{}",
            std::process::id(),
            line!()
        ));
        fs::create_dir_all(base.join("sub")).unwrap();
        fs::write(base.join("sub/file.txt"), b"12345").unwrap();
        let (records, complete) = scan_real_directory(&base);
        assert!(complete);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].rel_path, "sub/file.txt");
        assert_eq!(records[0].logical_bytes, 5);
        let report = compute_space_tree(&records);
        assert!(report.complete);
        assert_eq!(report.total_logical_bytes, 5);
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn scan_real_directory_for_workspace_prunes_git_and_bundles_large_cache() {
        let base = std::env::temp_dir().join(format!(
            "space_dups_ws_prune_{}_{}",
            std::process::id(),
            line!()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join(".git")).unwrap();
        fs::write(base.join(".git/config"), b"ignored-git-config-bytes").unwrap();
        fs::create_dir_all(base.join("src")).unwrap();
        let src_bytes = b"fn main() {}\n";
        fs::write(base.join("src/main.rs"), src_bytes).unwrap();

        fs::create_dir_all(base.join("target/debug")).unwrap();
        let mut expected_target_bytes = 0u64;
        for (name, len) in [("a.bin", 10usize), ("b.bin", 20usize), ("c.bin", 30usize)] {
            fs::write(base.join("target/debug").join(name), vec![1u8; len]).unwrap();
            expected_target_bytes += len as u64;
        }

        fs::create_dir_all(base.join("node_modules/pkg")).unwrap();
        let mut expected_nm_bytes = 0u64;
        for i in 0..40usize {
            let len = i + 10;
            let rel = if i < 20 {
                format!("node_modules/f_{i:02}.js")
            } else {
                format!("node_modules/pkg/f_{i:02}.js")
            };
            fs::write(base.join(rel), vec![2u8; len]).unwrap();
            expected_nm_bytes += len as u64;
        }

        let (records, complete) = scan_real_directory_for_workspace(&base);
        let _ = fs::remove_dir_all(&base);

        assert!(complete);
        assert!(records.iter().all(|r| !r.rel_path.starts_with(".git/")));
        assert!(records
            .iter()
            .all(|r| !r.rel_path.ends_with("__diffspan_cache_bundle__.tmp")));
        assert_eq!(records.len(), 1 + 3 + 40);

        let src_rec = records
            .iter()
            .find(|r| r.rel_path == "src/main.rs")
            .expect("src/main.rs must be preserved");
        assert_eq!(src_rec.logical_bytes, src_bytes.len() as u64);

        let target_recs: Vec<&SpaceFileRecord> = records
            .iter()
            .filter(|r| r.rel_path.starts_with("target/"))
            .collect();
        assert_eq!(target_recs.len(), 3);
        assert!(target_recs
            .iter()
            .all(|r| !r.rel_path.ends_with("__diffspan_cache_bundle__.tmp")));
        let target_bytes: u64 = target_recs.iter().map(|r| r.logical_bytes).sum();
        assert_eq!(target_bytes, expected_target_bytes);

        let nm_recs: Vec<&SpaceFileRecord> = records
            .iter()
            .filter(|r| r.rel_path.starts_with("node_modules/"))
            .collect();
        assert_eq!(nm_recs.len(), 40);
        assert!(nm_recs
            .iter()
            .all(|r| !r.rel_path.ends_with("__diffspan_cache_bundle__.tmp")));
        let nm_bytes: u64 = nm_recs.iter().map(|r| r.logical_bytes).sum();
        assert_eq!(nm_bytes, expected_nm_bytes);

        let total_logical: u64 = records.iter().map(|r| r.logical_bytes).sum();
        assert_eq!(
            total_logical,
            src_bytes.len() as u64 + expected_target_bytes + expected_nm_bytes
        );
    }

    #[test]
    fn scan_workspace_handles_non_utf8_directory_names_via_raw_os_path() {
        let raw_dir_name: Option<std::ffi::OsString> = {
            #[cfg(windows)]
            {
                use std::os::windows::ffi::OsStringExt;
                Some(std::ffi::OsString::from_wide(&[
                    b'b' as u16,
                    b'a' as u16,
                    b'd' as u16,
                    0xD800,
                    b'd' as u16,
                ]))
            }
            #[cfg(unix)]
            {
                use std::os::unix::ffi::OsStrExt;
                Some(std::ffi::OsStr::from_bytes(b"bad_\xFF_dir").to_os_string())
            }
            #[cfg(not(any(windows, unix)))]
            {
                None
            }
        };
        let Some(raw_dir_name) = raw_dir_name else {
            eprintln!("skipping non-UTF-8 directory name test on unsupported platform");
            return;
        };

        let base = std::env::temp_dir().join(format!(
            "space_dups_non_utf8_{}_{}",
            std::process::id(),
            line!()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let bad_dir = base.join(&raw_dir_name);
        if fs::create_dir(&bad_dir).is_err() {
            eprintln!(
                "skipping non-UTF-8 directory name test: filesystem rejected lone-surrogate/non-UTF-8 directory name"
            );
            let _ = fs::remove_dir_all(&base);
            return;
        }
        let payload = b"raw-os-path-nested-payload-42";
        if fs::write(bad_dir.join("nested.bin"), payload).is_err() {
            eprintln!(
                "skipping non-UTF-8 directory name test: filesystem rejected writing inside non-UTF-8 directory"
            );
            let _ = fs::remove_dir_all(&base);
            return;
        }

        let (plain_records, plain_complete) = scan_real_directory(&base);
        let (ws_records, ws_complete) = scan_real_directory_for_workspace(&base);
        let _ = fs::remove_dir_all(&base);

        let expected = payload.len() as u64;
        assert!(
            plain_complete,
            "scan_real_directory must succeed on raw OS non-UTF-8 directory names"
        );
        assert_eq!(plain_records.len(), 1);
        assert_eq!(plain_records[0].logical_bytes, expected);
        assert!(
            plain_records[0].rel_path.ends_with("/nested.bin"),
            "unexpected rel_path: {}",
            plain_records[0].rel_path
        );

        assert!(
            ws_complete,
            "scan_real_directory_for_workspace must succeed on raw OS non-UTF-8 directory names"
        );
        assert_eq!(ws_records.len(), 1);
        assert_eq!(ws_records[0].logical_bytes, expected);
        assert!(
            ws_records[0].rel_path.ends_with("/nested.bin"),
            "unexpected rel_path: {}",
            ws_records[0].rel_path
        );
    }

    /// Materialize a real dehydrated cloud-placeholder stub for `path`, using
    /// a zero-block sparse file on Unix and `FILE_ATTRIBUTE_OFFLINE` on
    /// Windows. Returns `true` when metadata detection recognizes it.
    fn create_dehydrated_placeholder(path: &Path, logical_len: u64) -> bool {
        let _ = logical_len;
        #[cfg(unix)]
        {
            let file = fs::File::create(path).expect("create sparse stub");
            file.set_len(logical_len).expect("extend sparse stub");
            drop(file);
        }
        #[cfg(windows)]
        {
            fs::write(path, b"placeholder").expect("write stub fixture");
            let escaped = path.to_string_lossy().replace('\'', "''");
            let script = format!(
                "$ErrorActionPreference='Stop'; [System.IO.File]::SetAttributes('{escaped}', [System.IO.FileAttributes]::Offline)"
            );
            let _ = std::process::Command::new("powershell")
                .args(["-NoProfile", "-NonInteractive", "-Command", &script])
                .status();
        }
        fs::symlink_metadata(path)
            .map(|meta| crate::is_cloud_placeholder(&meta))
            .unwrap_or(false)
    }

    #[test]
    fn cloud_placeholder_attributes_do_not_mask_real_symlink_detection() {
        // OneDrive-style stubs combine RECALL_ON_DATA_ACCESS (0x0040_0000)
        // with REPARSE_POINT (0x0400); the cloud bit must win, while a bare
        // reparse point (junction/symlink) is not a cloud placeholder.
        assert!(crate::is_cloud_placeholder_attributes(0x0040_0000 | 0x0400));
        assert!(!crate::is_cloud_placeholder_attributes(0x0400));

        let base = std::env::temp_dir().join(format!(
            "space_dups_symlink_{}_{}",
            std::process::id(),
            line!()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        fs::write(base.join("target.bin"), b"target").unwrap();
        let link = base.join("link.bin");
        let created = {
            #[cfg(unix)]
            {
                std::os::unix::fs::symlink(base.join("target.bin"), &link).is_ok()
            }
            #[cfg(windows)]
            {
                std::os::windows::fs::symlink_file(base.join("target.bin"), &link).is_ok()
            }
            #[cfg(not(any(unix, windows)))]
            {
                false
            }
        };
        if !created {
            eprintln!(
                "skipping real symlink scan assertion: cannot create symlink in this environment"
            );
            let _ = fs::remove_dir_all(&base);
            return;
        }
        let meta = fs::symlink_metadata(&link).expect("stat symlink");
        assert!(meta.file_type().is_symlink());

        let (records, complete) = scan_real_directory(&base);
        assert!(complete);
        let link_rec = records
            .iter()
            .find(|r| r.rel_path == "link.bin")
            .expect("genuine symlink must yield a marker record");
        assert!(
            link_rec.symlink_loop,
            "genuine symlink must still report symlink_loop == true"
        );
        let target_rec = records
            .iter()
            .find(|r| r.rel_path == "target.bin")
            .expect("symlink target record");
        assert!(!target_rec.symlink_loop);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn cloud_placeholder_stub_is_skipped_without_symlink_loop_or_hydration() {
        let base = std::env::temp_dir().join(format!(
            "space_dups_cloud_{}_{}",
            std::process::id(),
            line!()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let shared = b"identical payload for space_dups placeholder test";
        fs::write(base.join("a.bin"), shared).unwrap();
        fs::write(base.join("b.bin"), shared).unwrap();
        let stub = base.join("cloud-stub.bin");
        if !create_dehydrated_placeholder(&stub, 64 * 1024) {
            eprintln!(
                "skipping cloud-placeholder unit test: cannot materialize a dehydrated placeholder on this filesystem"
            );
            let _ = fs::remove_dir_all(&base);
            return;
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Prove the scan and duplicate verification never open the stub.
            fs::set_permissions(&stub, fs::Permissions::from_mode(0o000))
                .expect("remove read permission from stub");
        }

        let (records, complete) = scan_real_directory(&base);
        assert!(
            complete,
            "skipping a cloud placeholder must not mark the scan incomplete"
        );
        assert!(
            !records.iter().any(|r| r.symlink_loop),
            "cloud-placeholder recall/reparse attributes must not be misreported as symlink_loop"
        );
        assert!(
            !records.iter().any(|r| r.rel_path == "cloud-stub.bin"),
            "dehydrated cloud placeholder must be skipped cleanly without hydration"
        );
        assert_eq!(records.len(), 2);
        assert!(records.iter().any(|r| r.rel_path == "a.bin"));
        assert!(records.iter().any(|r| r.rel_path == "b.bin"));

        let dup_report = discover_exact_duplicates(&records, |rel| {
            if rel == "cloud-stub.bin" {
                return Err("cloud-stub.bin must never be read".to_string());
            }
            fs::read(base.join(rel)).map_err(|err| format!("read failed: {err}"))
        });

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&stub, fs::Permissions::from_mode(0o644)).ok();
        }
        let _ = fs::remove_dir_all(&base);

        assert!(
            dup_report.complete,
            "a.bin and b.bin must verify cleanly: {:?}",
            dup_report.unverified_or_drifted
        );
        assert!(dup_report.unverified_or_drifted.is_empty());
        assert_eq!(dup_report.groups.len(), 1);
        let group = &dup_report.groups[0];
        assert_eq!(group.size_bytes, shared.len() as u64);
        let mut members: Vec<&str> = group.members.iter().map(|(p, _)| p.as_str()).collect();
        members.sort_unstable();
        assert_eq!(members, vec!["a.bin", "b.bin"]);
    }

    #[test]
    fn unreadable_directory_is_surfaced_not_hidden() {
        let records = vec![rec("missing-dir/x.bin", 0, 0, 0, 0, false, true, false)];
        let report = compute_space_tree(&records);
        assert!(!report.complete);
        assert_eq!(
            report.unknown_entries,
            vec!["missing-dir/x.bin".to_string()]
        );
    }

    /// Serializes the tests that allocate 1 GiB payload buffers so the test
    /// process never holds multiple giant buffers at once.
    static BIG_SPARSE_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn independent_sparse_duplicates_reclaim_allocated_not_logical_bytes() {
        let _guard = BIG_SPARSE_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        const LOGICAL: u64 = 1_000_000_000;
        const ALLOCATED: u64 = 4096;
        let records = vec![
            rec("s/a.bin", 1, 101, LOGICAL, ALLOCATED, true, false, false),
            rec("s/b.bin", 1, 102, LOGICAL, ALLOCATED, true, false, false),
        ];
        let report = discover_exact_duplicates(&records, |_| Ok(vec![0u8; LOGICAL as usize]));
        assert!(report.complete);
        assert_eq!(report.groups.len(), 1);
        let group = &report.groups[0];
        assert_eq!(group.size_bytes, LOGICAL);
        assert_eq!(
            group.reclaimable_min_bytes, ALLOCATED,
            "reclaim must use physical allocation, never the ~1 GB sparse logical length"
        );
        assert_eq!(group.reclaimable_max_bytes, ALLOCATED);
        assert_eq!(
            group.members[1].1,
            DuplicateDisposition::ByteVerifiedDuplicateReclaimable
        );
    }

    #[test]
    fn sparse_hardlink_aliases_reclaim_nothing_and_sparse_bytes_count_once() {
        let _guard = BIG_SPARSE_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        const LOGICAL: u64 = 1_000_000_000;
        const ALLOCATED: u64 = 4096;
        let records = vec![
            rec("d/a.bin", 1, 70, LOGICAL, ALLOCATED, true, false, false),
            rec("d/b.bin", 1, 70, LOGICAL, ALLOCATED, true, false, false),
            rec("d/c.bin", 1, 70, LOGICAL, ALLOCATED, true, false, false),
        ];
        // Space accounting inside one directory must count the sparse gap
        // once for the physical object, not once per hardlink path.
        let tree = compute_space_tree(&records);
        let dir = &tree.dirs[0];
        assert_eq!(dir.logical_bytes, LOGICAL * 3);
        assert_eq!(dir.unique_physical_bytes, ALLOCATED);
        assert_eq!(dir.hardlink_shared_bytes, ALLOCATED * 2);
        assert_eq!(
            dir.sparse_logical_minus_allocated,
            LOGICAL - ALLOCATED,
            "sparse logical-minus-allocated must not multiply across hardlinks"
        );

        let report = discover_exact_duplicates(&records, |_| Ok(vec![0u8; LOGICAL as usize]));
        assert!(report.complete);
        assert_eq!(report.groups.len(), 1);
        let group = &report.groups[0];
        assert_eq!(group.reclaimable_min_bytes, 0);
        assert_eq!(group.reclaimable_max_bytes, 0);
        assert_eq!(
            group.members[1].1,
            DuplicateDisposition::HardlinkAliasNoReclaim
        );
        assert_eq!(
            group.members[2].1,
            DuplicateDisposition::HardlinkAliasNoReclaim
        );
    }

    #[test]
    fn non_retained_hardlink_group_with_three_aliases_reclaims_allocated_once() {
        let records = vec![
            rec("g/retained.bin", 1, 500, 8192, 4096, false, false, false),
            rec("g/b.bin", 1, 501, 8192, 4096, false, false, false),
            rec("g/c.bin", 1, 501, 8192, 4096, false, false, false),
            rec("g/d.bin", 1, 501, 8192, 4096, false, false, false),
        ];
        let report = discover_exact_duplicates(&records, |_| Ok(vec![3u8; 8192]));
        assert!(report.complete);
        assert_eq!(report.groups.len(), 1);
        let group = &report.groups[0];
        assert_eq!(group.retained_original, "g/retained.bin");
        assert_eq!(
            group.members[0].1,
            DuplicateDisposition::LastRetainedOriginal
        );
        assert_eq!(
            group.members[1].1,
            DuplicateDisposition::ByteVerifiedDuplicateReclaimable
        );
        assert_eq!(
            group.members[2].1,
            DuplicateDisposition::HardlinkAliasNoReclaim
        );
        assert_eq!(
            group.members[3].1,
            DuplicateDisposition::HardlinkAliasNoReclaim
        );
        assert_eq!(group.reclaimable_min_bytes, 4096);
        assert_eq!(group.reclaimable_max_bytes, 4096);
    }

    fn encode_png(img: &image::RgbaImage) -> Vec<u8> {
        let mut cursor = std::io::Cursor::new(Vec::new());
        image::DynamicImage::ImageRgba8(img.clone())
            .write_to(&mut cursor, image::ImageFormat::Png)
            .unwrap();
        cursor.into_inner()
    }

    fn pattern_image(offset: u8) -> image::RgbaImage {
        image::RgbaImage::from_fn(64, 64, |x, y| {
            let base = (x * 2 + y * 3) % 160;
            let r = 40 + base + u32::from(offset);
            let g = 190 - (base / 2) + u32::from(offset);
            let b = 30 + ((x * 3 + y) % 140) + u32::from(offset);
            image::Rgba([r as u8, g as u8, b as u8, 255])
        })
    }

    fn checkerboard_image() -> image::RgbaImage {
        image::RgbaImage::from_fn(64, 64, |x, y| {
            if ((x / 8) + (y / 8)) % 2 == 0 {
                image::Rgba([0, 0, 0, 255])
            } else {
                image::Rgba([255, 255, 255, 255])
            }
        })
    }

    fn image_record(rel: &str, logical_bytes: u64) -> SpaceFileRecord {
        SpaceFileRecord {
            rel_path: rel.to_string(),
            physical_id: Some(PhysicalObjectId {
                volume_id: 1,
                object_id: 1,
            }),
            logical_bytes,
            allocated_bytes: logical_bytes,
            is_sparse: false,
            unreadable: false,
            symlink_loop: false,
            bytes: None,
            hint_digest: None,
        }
    }

    fn png_header_with_dimensions(width: u32, height: u32) -> Vec<u8> {
        fn crc32(bytes: &[u8]) -> u32 {
            let mut crc = 0xFFFF_FFFFu32;
            for &byte in bytes {
                crc ^= u32::from(byte);
                for _ in 0..8 {
                    let mask = if crc & 1 != 0 { 0xEDB8_8320 } else { 0 };
                    crc = (crc >> 1) ^ mask;
                }
            }
            !crc
        }
        let mut out = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(b"IHDR");
        ihdr.extend_from_slice(&width.to_be_bytes());
        ihdr.extend_from_slice(&height.to_be_bytes());
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
        out.extend_from_slice(&13u32.to_be_bytes());
        out.extend_from_slice(&ihdr);
        out.extend_from_slice(&crc32(&ihdr).to_be_bytes());
        // The `png` decoder rejects streams missing an IDAT chunk before it
        // reports IHDR dimensions, so include a minimal empty IDAT payload.
        let payload = [0x78, 0x9C, 0x63, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01];
        let mut idat = Vec::with_capacity(4 + payload.len());
        idat.extend_from_slice(b"IDAT");
        idat.extend_from_slice(&payload);
        out.extend_from_slice(&9u32.to_be_bytes());
        out.extend_from_slice(&idat);
        out.extend_from_slice(&crc32(&idat).to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(b"IEND");
        out.extend_from_slice(&crc32(b"IEND").to_be_bytes());
        out
    }

    #[test]
    fn supported_image_extensions_are_case_insensitive_and_strict() {
        for supported in [
            "a.png",
            "dir/b.PNG",
            "c.jpg",
            "d.JPEG",
            "e.webp",
            "f.GIF",
            "g.bmp",
            "h.tiff",
            "i.TIF",
            "j.pnm",
            "dir.with.dot/k.Png",
        ] {
            assert!(
                is_supported_image_extension(supported),
                "expected supported extension: {supported}"
            );
        }
        for unsupported in [
            "",
            "png",
            ".png",
            "a.txt",
            "a.png.bak",
            "a.svg",
            "a.jpg ",
            "a.",
            "dir.png/file",
            "a.pngx",
            "a.tar.gz",
        ] {
            assert!(
                !is_supported_image_extension(unsupported),
                "expected unsupported extension: {unsupported}"
            );
        }
    }

    #[test]
    fn perceptual_hash_and_clustering_identify_near_duplicate_pngs() {
        let base_png = encode_png(&pattern_image(0));
        let bright_png = encode_png(&pattern_image(10));
        let distinct_png = encode_png(&checkerboard_image());

        let (base_w, base_h, base_hash) =
            compute_image_perceptual_hash(&base_png, PerceptualHashAlg::Average).unwrap();
        let (bright_w, bright_h, bright_hash) =
            compute_image_perceptual_hash(&bright_png, PerceptualHashAlg::Average).unwrap();
        let (distinct_w, distinct_h, distinct_hash) =
            compute_image_perceptual_hash(&distinct_png, PerceptualHashAlg::Average).unwrap();
        assert_eq!((base_w, base_h), (64, 64));
        assert_eq!((bright_w, bright_h), (64, 64));
        assert_eq!((distinct_w, distinct_h), (64, 64));
        assert_eq!(
            perceptual_hamming_distance(&base_hash, &base_hash).unwrap(),
            0
        );
        let near_distance = perceptual_hamming_distance(&base_hash, &bright_hash).unwrap();
        assert!(
            near_distance <= 8,
            "brightened copy should hash close to original, distance {near_distance}"
        );
        let distinct_distance = perceptual_hamming_distance(&base_hash, &distinct_hash).unwrap();
        assert!(
            distinct_distance > 8,
            "distinct checkerboard pattern should be far away, distance {distinct_distance}"
        );

        let records = vec![
            image_record("photos/a.png", base_png.len() as u64),
            image_record("photos/b.png", bright_png.len() as u64),
            image_record("photos/c.png", distinct_png.len() as u64),
        ];
        let mut files: BTreeMap<&str, Vec<u8>> = BTreeMap::new();
        files.insert("photos/a.png", base_png.clone());
        files.insert("photos/b.png", bright_png.clone());
        files.insert("photos/c.png", distinct_png.clone());

        let report =
            discover_near_duplicate_images(&records, PerceptualHashAlg::Average, 8, |rel| {
                files
                    .get(rel)
                    .cloned()
                    .ok_or_else(|| format!("missing fixture for {rel}"))
            });
        assert!(report.complete);
        assert_eq!(report.algorithm, PerceptualHashAlg::Average);
        assert_eq!(report.threshold, 8);
        assert_eq!(report.scanned_images, 3);
        assert!(report.skipped_or_failed.is_empty());
        assert_eq!(report.groups.len(), 1);
        let group = &report.groups[0];
        assert_eq!(group.anchor_path, "photos/a.png");
        assert_eq!(group.algorithm, PerceptualHashAlg::Average);
        assert_eq!(group.members.len(), 2);
        assert_eq!(group.members[0].rel_path, "photos/a.png");
        assert_eq!(group.members[0].hamming_distance_from_anchor, 0);
        assert_eq!(group.members[0].hash_base64, base_hash);
        assert_eq!(group.members[0].width, 64);
        assert_eq!(group.members[0].height, 64);
        assert_eq!(group.members[0].logical_bytes, base_png.len() as u64);
        assert_eq!(group.members[1].rel_path, "photos/b.png");
        assert_eq!(group.members[1].hamming_distance_from_anchor, near_distance);
        assert_eq!(group.max_distance_observed, near_distance);
        assert!(group
            .members
            .iter()
            .all(|member| member.rel_path != "photos/c.png"));

        // Input order must not change the deterministic anchor or membership.
        let mut reversed = records.clone();
        reversed.reverse();
        let reversed_report =
            discover_near_duplicate_images(&reversed, PerceptualHashAlg::Average, 8, |rel| {
                files
                    .get(rel)
                    .cloned()
                    .ok_or_else(|| format!("missing fixture for {rel}"))
            });
        assert!(reversed_report.complete);
        assert_eq!(reversed_report.groups, report.groups);
    }

    #[test]
    fn all_perceptual_hash_algorithms_are_supported() {
        let png = encode_png(&pattern_image(0));
        for alg in [
            PerceptualHashAlg::Average,
            PerceptualHashAlg::Gradient,
            PerceptualHashAlg::DoubleGradient,
            PerceptualHashAlg::Blockhash,
        ] {
            let (width, height, hash) = compute_image_perceptual_hash(&png, alg).unwrap();
            assert_eq!((width, height), (64, 64));
            assert_eq!(perceptual_hamming_distance(&hash, &hash).unwrap(), 0);
        }
    }

    #[test]
    fn failed_and_unsupported_image_entries_are_reported_safely() {
        let good_png = encode_png(&pattern_image(0));
        let mut unreadable = image_record("ok/unreadable.png", 10);
        unreadable.unreadable = true;
        let mut looped = image_record("ok/loop.png", 10);
        looped.symlink_loop = true;
        let records = vec![
            image_record("ok/good.png", good_png.len() as u64),
            image_record("ok/notes.txt", good_png.len() as u64),
            image_record("ok/broken.png", 4),
            image_record("ok/missing.png", 12),
            unreadable,
            looped,
            image_record("ok/huge.png", DEFAULT_MAX_IMAGE_FILE_BYTES + 1),
        ];
        let mut requested: Vec<String> = Vec::new();
        let report =
            discover_near_duplicate_images(&records, PerceptualHashAlg::Average, 8, |rel| {
                requested.push(rel.to_string());
                match rel {
                    "ok/good.png" => Ok(good_png.clone()),
                    "ok/broken.png" => Ok(vec![0, 1, 2, 3]),
                    "ok/missing.png" => Err("permission denied (simulated)".to_string()),
                    other => Err(format!("read_bytes must not be called for {other}")),
                }
            });
        assert!(!report.complete);
        assert_eq!(report.scanned_images, 1);
        assert!(report.groups.is_empty());
        assert_eq!(
            requested,
            vec![
                "ok/good.png".to_string(),
                "ok/broken.png".to_string(),
                "ok/missing.png".to_string(),
            ]
        );
        assert_eq!(report.skipped_or_failed.len(), 5);
        assert!(report
            .skipped_or_failed
            .iter()
            .any(|entry| entry.starts_with("ok/broken.png:")));
        assert!(report
            .skipped_or_failed
            .iter()
            .any(|entry| entry.starts_with("ok/missing.png:")));
        assert!(report
            .skipped_or_failed
            .iter()
            .any(|entry| entry.starts_with("ok/unreadable.png:")));
        assert!(report
            .skipped_or_failed
            .iter()
            .any(|entry| entry.starts_with("ok/loop.png:")));
        assert!(report
            .skipped_or_failed
            .iter()
            .any(|entry| entry.starts_with("ok/huge.png:")));
        assert!(report
            .skipped_or_failed
            .iter()
            .all(|entry| !entry.contains("ok/notes.txt")));
    }

    #[test]
    fn corrupted_bytes_and_invalid_hashes_fail_closed() {
        assert!(compute_image_perceptual_hash(&[], PerceptualHashAlg::Average).is_err());
        assert!(
            compute_image_perceptual_hash(b"not an image payload", PerceptualHashAlg::Average)
                .is_err()
        );
        assert!(perceptual_hamming_distance("not base64!!", "not base64!!").is_err());
    }

    #[test]
    fn oversized_image_dimensions_are_rejected_before_pixel_decode() {
        let bomb = png_header_with_dimensions(
            DEFAULT_MAX_IMAGE_DIMENSION + 1,
            DEFAULT_MAX_IMAGE_DIMENSION + 1,
        );
        let err = compute_image_perceptual_hash(&bomb, PerceptualHashAlg::Average)
            .expect_err("oversized header must fail closed");
        assert!(
            err.contains("exceed the maximum"),
            "unexpected error: {err}"
        );
        let zero = png_header_with_dimensions(0, 0);
        assert!(compute_image_perceptual_hash(&zero, PerceptualHashAlg::Average).is_err());
    }

    #[test]
    fn workspace_scan_preserves_820_cache_files_and_deep_protected_file() {
        let base = std::env::temp_dir().join(format!(
            "space_dups_ws_820_{}_{}",
            std::process::id(),
            line!()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("node_modules")).unwrap();
        for i in 0..820usize {
            let rel = format!("node_modules/f_{i:04}.js");
            fs::write(base.join(rel), vec![3u8; 2048]).unwrap();
        }

        let deep_rel = "target/debug/a/b/c/d/e/f/report.pdf";
        fs::create_dir_all(base.join("target/debug/a/b/c/d/e/f")).unwrap();
        fs::write(base.join(deep_rel), vec![9u8; 4096]).unwrap();

        let (records, complete) = scan_real_directory_for_workspace(&base);
        let _ = fs::remove_dir_all(&base);

        assert!(complete);
        assert!(records
            .iter()
            .all(|r| !r.rel_path.ends_with("__diffspan_cache_bundle__.tmp")));
        assert_eq!(records.len(), 821);

        let nm_recs: Vec<&SpaceFileRecord> = records
            .iter()
            .filter(|r| r.rel_path.starts_with("node_modules/"))
            .collect();
        assert_eq!(nm_recs.len(), 820);
        let nm_bytes: u64 = nm_recs.iter().map(|r| r.logical_bytes).sum();
        assert_eq!(nm_bytes, 1_679_360);

        let deep_rec = records
            .iter()
            .find(|r| r.rel_path == deep_rel)
            .expect("deep protected file must be preserved");
        assert_eq!(deep_rec.logical_bytes, 4096);

        let total_logical: u64 = records.iter().map(|r| r.logical_bytes).sum();
        assert_eq!(total_logical, 1_679_360 + 4096);
    }

    #[test]
    fn hardlink_delete_metrics_distinguish_logical_allocated_and_volume_delta() {
        let base = std::env::temp_dir().join(format!(
            "space_dups_hardlink_{}_{}",
            std::process::id(),
            line!()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let first = base.join("first.bin");
        let second = base.join("second.bin");
        fs::write(&first, vec![7u8; 8192]).unwrap();
        fs::hard_link(&first, &second).unwrap();

        assert_eq!(probe_link_count(&first), Some(2));
        let first_snap =
            snapshot_file_for_release_metrics(&first).expect("hardlink snapshot must exist");
        assert_eq!(first_snap.link_count, 2);

        let first_metrics = compute_space_release_metrics(&[first_snap], None, None);
        assert_eq!(first_metrics.deleted_logical_bytes, 8192);
        assert_eq!(first_metrics.freed_allocated_bytes, 0);
        assert_eq!(first_metrics.volume_free_delta_bytes, None);
        assert!(first_metrics.allocated_bytes_verified);

        fs::remove_file(&first).unwrap();
        assert_eq!(probe_link_count(&second), Some(1));
        let final_snap =
            snapshot_file_for_release_metrics(&second).expect("final link snapshot must exist");
        assert_eq!(final_snap.link_count, 1);
        assert!(final_snap.allocated_bytes > 0);

        let final_metrics =
            compute_space_release_metrics(std::slice::from_ref(&final_snap), None, None);
        assert_eq!(final_metrics.deleted_logical_bytes, 8192);
        assert_eq!(
            final_metrics.freed_allocated_bytes,
            final_snap.allocated_bytes
        );
        assert_eq!(final_metrics.volume_free_delta_bytes, None);
        assert!(final_metrics.allocated_bytes_verified);

        let free = probe_volume_free_bytes(&base).expect("volume free bytes must be available");
        assert!(free > 0);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn sparse_file_release_metrics_separate_logical_allocated_and_volume_delta() {
        let snapshot = DeletedFileSnapshot {
            physical_id: None,
            logical_bytes: 1_048_576,
            allocated_bytes: 4096,
            link_count: 1,
        };
        let metrics = compute_space_release_metrics(
            std::slice::from_ref(&snapshot),
            Some(10_000_000),
            Some(10_008_192),
        );
        assert_eq!(metrics.deleted_logical_bytes, 1_048_576);
        assert_eq!(metrics.freed_allocated_bytes, 4096);
        assert_eq!(metrics.volume_free_delta_bytes, Some(8192));
        assert!(metrics.allocated_bytes_verified);
        assert_ne!(metrics.deleted_logical_bytes, metrics.freed_allocated_bytes);

        let without_volume = compute_space_release_metrics(&[snapshot], None, None);
        assert_eq!(without_volume.deleted_logical_bytes, 1_048_576);
        assert_eq!(without_volume.freed_allocated_bytes, 4096);
        assert_eq!(without_volume.volume_free_delta_bytes, None);
        assert!(without_volume.allocated_bytes_verified);
    }

    #[test]
    fn unverified_zero_link_snapshot_does_not_claim_allocated_release() {
        let snapshot = DeletedFileSnapshot {
            physical_id: None,
            logical_bytes: 1_048_576,
            allocated_bytes: 4096,
            link_count: 0,
        };
        let metrics =
            compute_space_release_metrics(&[snapshot], Some(10_000_000), Some(10_008_192));
        assert!(!metrics.allocated_bytes_verified);
        assert_eq!(metrics.freed_allocated_bytes, 0);
        assert_eq!(metrics.deleted_logical_bytes, 1_048_576);
        assert!(metrics.deleted_logical_bytes > 0);
        assert_eq!(metrics.volume_free_delta_bytes, None);
    }

    #[test]
    fn scan_cache_dir_exceeding_max_depth_records_explicit_skip_reason_and_incomplete() {
        let base = std::env::temp_dir().join(format!("sdmd{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let mut nested = base.join("target");
        for _ in 0..66 {
            nested.push("a");
        }
        fs::create_dir_all(&nested).unwrap();

        let (records, complete) = scan_real_directory_for_workspace(&base);
        let report = compute_space_tree(&records);
        assert!(!complete);
        assert!(!report.complete);
        assert!(report
            .unknown_entries
            .iter()
            .any(|e| e.starts_with("scan depth limit exceeded:")));

        let _ = fs::remove_dir_all(&base);
    }

    fn create_temp_workspace_for_duplicate_test(label: &str) -> std::path::PathBuf {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock should be after the Unix epoch")
            .as_nanos();
        let base =
            std::env::temp_dir().join(format!("space_dups_{label}_{}_{nonce}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).expect("create temporary test workspace");
        base
    }

    fn record_index_for_duplicate_test(records: &[SpaceFileRecord], name: &str) -> usize {
        records
            .iter()
            .position(|record| record.rel_path.ends_with(name))
            .expect("test file record should exist")
    }

    fn assert_single_collision_group(groups: &[DuplicateGroup]) {
        assert_eq!(groups.len(), 1);
        let group = &groups[0];
        assert_eq!(group.members.len(), 3);
        assert!(group.members.iter().all(|(_, disposition)| matches!(
            disposition,
            DuplicateDisposition::SuspectedFingerprintCollision
        )));
        assert_eq!(group.reclaimable_min_bytes, 0);
        assert_eq!(group.reclaimable_max_bytes, 0);
    }

    #[test]
    fn streaming_duplicate_group_records_real_blake3_content_revision() {
        let base = create_temp_workspace_for_duplicate_test("b15_streaming_real_revision");
        let payload = b"exact-duplicate-payload-for-b15-verification";
        fs::write(base.join("first.bin"), payload).expect("write first duplicate file");
        fs::write(base.join("second.bin"), payload).expect("write second duplicate file");

        let (records, scan_complete) = scan_real_directory_for_workspace(&base);
        assert!(scan_complete);
        let report = discover_exact_duplicates_streaming(
            &base,
            &records,
            DEFAULT_STREAMING_DUP_READ_BUDGET_BYTES,
        );

        assert!(report.complete);
        assert_eq!(report.groups.len(), 1);
        let group = &report.groups[0];
        assert_eq!(group.content_revision, ContentRevision::of_bytes(payload));
        assert_ne!(group.content_revision, ContentRevision::of_bytes(&[]));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn streaming_equal_length_files_with_middle_byte_flip_produce_no_duplicate_group() {
        let base = create_temp_workspace_for_duplicate_test("b15_middle_byte_flip");
        let first = vec![0x5A_u8; 160 * 1024];
        let mut second = first.clone();
        second[80 * 1024] ^= 0xFF;
        fs::write(base.join("first.bin"), &first).expect("write first flipped-candidate file");
        fs::write(base.join("second.bin"), &second).expect("write second flipped-candidate file");

        let (records, scan_complete) = scan_real_directory_for_workspace(&base);
        assert!(scan_complete);
        let report = discover_exact_duplicates_streaming(
            &base,
            &records,
            DEFAULT_STREAMING_DUP_READ_BUDGET_BYTES,
        );

        assert!(report.complete);
        assert!(report.groups.is_empty());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn three_distinct_clusters_sharing_hint_digest_all_marked_collision() {
        let base = create_temp_workspace_for_duplicate_test("n38_three_hint_collisions");
        let payload_a = b"collision-a";
        let payload_b = b"collision-b";
        let payload_c = b"collision-c";
        fs::write(base.join("a.bin"), payload_a).expect("write collision file a");
        fs::write(base.join("b.bin"), payload_b).expect("write collision file b");
        fs::write(base.join("c.bin"), payload_c).expect("write collision file c");

        let (mut records, scan_complete) = scan_real_directory_for_workspace(&base);
        assert!(scan_complete);
        let index_a = record_index_for_duplicate_test(&records, "a.bin");
        let index_b = record_index_for_duplicate_test(&records, "b.bin");
        let index_c = record_index_for_duplicate_test(&records, "c.bin");
        let shared_hint = ContentRevision::of_bytes(b"shared-fingerprint-hint");
        for index in [index_a, index_b, index_c] {
            records[index].hint_digest = Some(shared_hint.clone());
        }

        let in_memory_report = discover_exact_duplicates(&records, |rel| {
            fs::read(base.join(rel)).map_err(|e| e.to_string())
        });
        assert!(in_memory_report.complete);
        assert_single_collision_group(&in_memory_report.groups);

        let clusters = vec![
            (ContentRevision::of_bytes(payload_a), vec![index_a]),
            (ContentRevision::of_bytes(payload_b), vec![index_b]),
            (ContentRevision::of_bytes(payload_c), vec![index_c]),
        ];
        let mut unverified = Vec::new();
        let mut complete = true;
        let finalized_groups = finalize_duplicate_groups_for_size(
            &records,
            payload_a.len() as u64,
            &clusters,
            &mut unverified,
            &mut complete,
        );
        assert!(complete);
        assert!(unverified.is_empty());
        assert_single_collision_group(&finalized_groups);

        let _ = fs::remove_dir_all(&base);
    }
}
