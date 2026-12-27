//! Read-only, directional mirror preflight preview for the local directory layer.
//!
//! [`plan_directional_mirror`] walks a source root and a destination root
//! without writing, creating, or deleting anything, and produces a
//! [`MirrorPlanReport`] describing which copy operations a future executor
//! would perform under a chosen [`MirrorMode`], together with preflight
//! [`PreflightRisk`] findings (capacity, case collisions, read-only files,
//! concurrent modification against expected directory-tree manifest
//! revisions, move ambiguity, and missing subtrees).
//!
//! The module is compiled only under the optional `directory` feature and
//! depends solely on `std`, `blake3`, `diff_core::ContentRevision`, and
//! `serde`.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use diff_core::ContentRevision;
use serde::{Deserialize, Serialize};

/// Size in bytes of each stage-2 head/tail pre-screen probe.
const HEAD_TAIL_PROBE_BYTES: usize = 8 * 1024;
/// Fixed stack buffer size used when streaming file bytes into `blake3`.
const STREAM_BUFFER_BYTES: usize = 64 * 1024;

// Per-test-thread counter of file bytes consumed by the staged pipeline.
#[cfg(test)]
std::thread_local! {
    static READ_BYTES_COUNTER: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Record bytes consumed from a file so unit tests can verify staged reads.
#[cfg(test)]
fn record_bytes_read(bytes: usize) {
    READ_BYTES_COUNTER.with(|counter| counter.set(counter.get() + bytes as u64));
}

/// Record bytes consumed from a file (no-op outside unit tests).
#[cfg(not(test))]
fn record_bytes_read(_bytes: usize) {}

/// Directional synchronization policy applied when planning a mirror.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MirrorMode {
    /// Only copy files that are missing at the destination.
    SupplementMissingOnly,
    /// Copy missing files plus changed source files to the destination without
    /// deleting extra destination items.
    UpdateExistingAndAdd,
    /// Synchronize the destination to match the source exactly, including
    /// quarantine/delete candidates for extra non-excluded destination items.
    OneWayMirror,
}

/// Planned operation for one relative path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PlannedOpKind {
    /// Leave the existing destination copy untouched.
    Keep,
    /// Copy a file that is missing at the destination.
    CopyNew,
    /// Replace the existing destination copy with the source version.
    Overwrite,
    /// Quarantine an extra destination item not present in the source.
    QuarantineExtra,
    /// Skip an excluded item; never copied, overwritten, or deleted.
    SkipExcluded,
    /// The operation is blocked by a detected conflict.
    BlockedByConflict,
}

/// Rule and expectation inputs for a directional mirror preview.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MirrorRuleOptions {
    /// Directional synchronization policy.
    pub mode: MirrorMode,
    /// Relative-path prefixes whose matches are skipped in both roots.
    pub exclude_prefixes: Vec<String>,
    /// When non-empty, only files whose extension appears here are planned.
    pub include_extensions: Vec<String>,
    /// Declared free destination bytes, or `None` when unknown.
    pub available_dest_bytes: Option<u64>,
    /// Expected source directory-tree manifest revision, or `None` to skip
    /// the concurrent-modification check on the source root.
    pub expected_source_manifest: Option<ContentRevision>,
    /// Expected destination directory-tree manifest revision, or `None` to
    /// skip the concurrent-modification check on the destination root.
    pub expected_dest_manifest: Option<ContentRevision>,
}

/// One planned per-path operation with byte accounting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedMirrorItem {
    /// Normalized `/`-separated relative path inside the source root.
    pub rel_path: String,
    /// Planned operation kind.
    pub op: PlannedOpKind,
    /// Destination bytes this item would consume if executed.
    pub bytes_needed: u64,
    /// Signed destination byte delta this item would cause if executed.
    pub net_delta_bytes: i64,
    /// Human-readable plan detail.
    pub detail: String,
}

/// One dehydrated cloud-placeholder stub observed while walking one root.
///
/// Stubs are recorded from metadata only; their bytes are never opened or
/// read, so listing them never triggers network hydration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColdStubEntry {
    /// Side of the mirror preview that holds the stub (`"source"` or `"dest"`).
    pub side: String,
    /// Normalized `/`-separated relative path inside that root.
    pub rel_path: String,
    /// Logical size reported by directory metadata, without hydrating bytes.
    pub size_bytes: u64,
}

/// Kind of preflight risk detected during a read-only mirror preview.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PreflightRiskKind {
    /// Two entries differ only by case and would collide on a
    /// case-insensitive destination.
    CaseCollision,
    /// A destination item is read-only and would block an overwrite.
    PermissionOrReadonly,
    /// The declared free destination space cannot cover the planned writes.
    CapacityShortfall,
    /// A root changed after its expected manifest revision was recorded.
    ConcurrentModification,
    /// Multiple non-empty source files with identical size and content hash
    /// would move to conflicting destinations.
    MoveAmbiguity,
    /// A root that must exist is missing.
    MissingSubtree,
    /// A directory entry could not be enumerated or read.
    UnreadableEntry,
}

/// One preflight risk finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreflightRisk {
    /// Risk classification.
    pub kind: PreflightRiskKind,
    /// Normalized `/`-separated relative path the risk refers to, or the
    /// involved entry when the risk is a group finding.
    pub rel_path: String,
    /// Whether the risk blocks execution (`safe_to_execute` becomes `false`).
    pub blocking: bool,
    /// Human-readable risk detail.
    pub detail: String,
}

/// Result of a purely read-only directional mirror preview.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MirrorPlanReport {
    /// Planned operations, sorted by relative path.
    pub items: Vec<PlannedMirrorItem>,
    /// Preflight risk findings.
    pub risks: Vec<PreflightRisk>,
    /// Maximum destination bytes that would be transiently occupied if the
    /// plan executed.
    pub peak_extra_bytes: u64,
    /// Signed destination byte change if the plan executed.
    pub net_dest_delta_bytes: i64,
    /// Whether the plan may be executed; `false` when any blocking risk exists.
    pub safe_to_execute: bool,
    /// Always `0`: this preview is purely read-only and never writes.
    pub writes_performed: usize,
    /// Dehydrated cloud-placeholder stubs detected without hydrating them,
    /// sorted deterministically by `(side, rel_path)`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cold_stubs: Vec<ColdStubEntry>,
}

/// A file observed under one root during the walk.
#[derive(Clone)]
struct SideEntry {
    /// Normalized `/`-separated relative path.
    rel_path: String,
    /// Absolute path on disk used for lazy staged comparison reads.
    path: PathBuf,
    /// File size in bytes.
    size: u64,
    /// Read-only attribute, when the platform exposes one.
    read_only: bool,
    /// Last modification time in nanoseconds since the Unix epoch, when the
    /// platform exposes one.
    modified_nanos: Option<i128>,
}

/// Directory-tree manifest digest of one side: a deterministic revision over
/// sorted `rel_path:size:content-revision` records joined by `;`.
fn side_manifest_digest(records: &[(String, u64, ContentRevision)]) -> ContentRevision {
    let mut sorted = records.to_vec();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let mut joined = String::new();
    for (index, (rel_path, size, revision)) in sorted.iter().enumerate() {
        if index > 0 {
            joined.push(';');
        }
        joined.push_str(rel_path);
        joined.push(':');
        joined.push_str(&size.to_string());
        joined.push(':');
        joined.push_str(&revision.0);
    }
    ContentRevision::of_bytes(joined.as_bytes())
}

/// Stream a file through a fixed 64 KiB stack buffer into `blake3` and return
/// its content revision without loading the full file into memory.
fn stream_content_revision(path: &Path) -> std::io::Result<ContentRevision> {
    let mut file = fs::File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buffer = [0u8; STREAM_BUFFER_BYTES];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        record_bytes_read(read);
        hasher.update(&buffer[..read]);
    }
    Ok(ContentRevision(format!(
        "blake3:{}",
        hasher.finalize().to_hex()
    )))
}

/// Read at most the first 8 KiB of a file for the stage-2 pre-screen.
fn read_head_probe(path: &Path, size: u64) -> std::io::Result<Vec<u8>> {
    let probe_len = size.min(HEAD_TAIL_PROBE_BYTES as u64) as usize;
    let mut file = fs::File::open(path)?;
    let mut buffer = vec![0u8; probe_len];
    let mut filled = 0;
    while filled < probe_len {
        let read = file.read(&mut buffer[filled..])?;
        if read == 0 {
            break;
        }
        record_bytes_read(read);
        filled += read;
    }
    buffer.truncate(filled);
    Ok(buffer)
}

/// Read at most the last 8 KiB of a file for the stage-2 pre-screen. Files of
/// 8 KiB or less are already fully covered by the head probe.
fn read_tail_probe(path: &Path, size: u64) -> std::io::Result<Vec<u8>> {
    if size <= HEAD_TAIL_PROBE_BYTES as u64 {
        return Ok(Vec::new());
    }
    let mut file = fs::File::open(path)?;
    file.seek(SeekFrom::End(-(HEAD_TAIL_PROBE_BYTES as i64)))?;
    let mut buffer = vec![0u8; HEAD_TAIL_PROBE_BYTES];
    let mut filled = 0;
    while filled < HEAD_TAIL_PROBE_BYTES {
        let read = file.read(&mut buffer[filled..])?;
        if read == 0 {
            break;
        }
        record_bytes_read(read);
        filled += read;
    }
    buffer.truncate(filled);
    Ok(buffer)
}

/// Whether the relative path matches an excluded prefix (prefix match on the
/// normalized path, or on any leading path segment).
fn matches_exclude_prefix(rel_path: &str, prefixes: &[String]) -> bool {
    prefixes.iter().any(|prefix| {
        rel_path.starts_with(prefix.as_str())
            || rel_path
                .split('/')
                .take(prefix.split('/').count())
                .collect::<Vec<_>>()
                .join("/")
                == *prefix
    })
}

/// Whether the relative path survives the include-extension filter. An empty
/// filter includes everything; extension comparisons are case-insensitive.
fn matches_include_extension(rel_path: &str, extensions: &[String]) -> bool {
    if extensions.is_empty() {
        return true;
    }
    let lower = rel_path.to_ascii_lowercase();
    extensions.iter().any(|ext| {
        let normalized = ext.trim().to_ascii_lowercase();
        let candidate = normalized.trim_start_matches('.');
        !candidate.is_empty() && lower.ends_with(&format!(".{candidate}"))
    })
}

/// Outcome of walking one root.
struct SideWalk {
    /// In-scope files whose metadata was readable, keyed by relative path.
    files: BTreeMap<String, SideEntry>,
    /// In-scope files skipped because they were excluded.
    excluded: BTreeSet<String>,
    /// Directories excluded from the walk.
    excluded_dirs: BTreeSet<String>,
    /// Exact directory-tree manifest digest when an expected manifest was
    /// requested; otherwise `None` so the walk never reads file bytes.
    manifest: Option<ContentRevision>,
    /// Risks recorded while walking this root.
    risks: Vec<PreflightRisk>,
    /// Relative paths (`.` for the root itself) whose contents could not be
    /// fully enumerated or read. Destructive planning must not treat absence
    /// from `files` under these prefixes as proof that the source lacks them.
    unreadable_prefixes: BTreeSet<String>,
    /// In-scope dehydrated cloud-placeholder stubs, keyed by relative path to
    /// their logical size. Never opened or read; excluded from `files`.
    cold_stubs: BTreeMap<String, u64>,
}

impl SideWalk {
    /// Whether `rel_path` lies at or beneath an unreadable prefix observed
    /// while walking this side.
    fn is_unreadable(&self, rel_path: &str) -> bool {
        self.unreadable_prefixes.iter().any(|prefix| {
            prefix == "."
                || prefix == rel_path
                || rel_path
                    .strip_prefix(prefix.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
        })
    }

    /// Whether `rel_path` names a dehydrated cloud-placeholder stub observed
    /// while walking this side.
    fn is_cold_stub(&self, rel_path: &str) -> bool {
        self.cold_stubs.contains_key(rel_path)
    }
}

/// Whether a metadata entry is a symlink or a Windows reparse point
/// (junction, mount point, ...), which must never be followed or recursed into.
fn is_link_or_reparse(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        // FILE_ATTRIBUTE_REPARSE_POINT
        if meta.file_attributes() & 0x400 != 0 {
            return true;
        }
    }
    false
}

/// Walk one root read-only and collect in-scope file metadata, exclusions,
/// and unreadable prefixes without reading any file bytes. A missing root is
/// not a hard error: it yields an empty walk plus a blocking `MissingSubtree`
/// risk so callers still receive a full plan-shaped report.
///
/// # Errors
///
/// Returns a string when the root exists but is not a directory, or when its
/// metadata cannot be read for any other reason.
fn walk_side(root: &Path, label: &str, options: &MirrorRuleOptions) -> Result<SideWalk, String> {
    let metadata = match fs::metadata(root) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut unreadable_prefixes = BTreeSet::new();
            unreadable_prefixes.insert(".".to_string());
            return Ok(SideWalk {
                files: BTreeMap::new(),
                excluded: BTreeSet::new(),
                excluded_dirs: BTreeSet::new(),
                manifest: None,
                risks: vec![PreflightRisk {
                    kind: PreflightRiskKind::MissingSubtree,
                    rel_path: ".".to_string(),
                    blocking: true,
                    detail: format!("{label} root '{}' does not exist", root.display()),
                }],
                unreadable_prefixes,
                cold_stubs: BTreeMap::new(),
            });
        }
        Err(error) => {
            return Err(format!(
                "{label} root '{}' is not accessible: {error}",
                root.display()
            ));
        }
    };
    if !metadata.is_dir() {
        return Err(format!(
            "{label} root '{}' is not a directory",
            root.display()
        ));
    }

    let mut files: BTreeMap<String, SideEntry> = BTreeMap::new();
    let mut excluded = BTreeSet::new();
    let excluded_dirs = BTreeSet::new();
    let mut risks = Vec::new();
    let mut unreadable_prefixes = BTreeSet::new();
    let mut cold_stubs: BTreeMap<String, u64> = BTreeMap::new();
    let mut pending = vec![(PathBuf::from(root), String::new())];

    while let Some((dir, rel_dir)) = pending.pop() {
        let dir_rel = if rel_dir.is_empty() {
            ".".to_string()
        } else {
            rel_dir.clone()
        };
        let read_dir = match fs::read_dir(&dir) {
            Ok(reader) => reader,
            Err(error) => {
                unreadable_prefixes.insert(dir_rel.clone());
                risks.push(PreflightRisk {
                    kind: PreflightRiskKind::UnreadableEntry,
                    rel_path: dir_rel,
                    blocking: true,
                    detail: format!(
                        "cannot enumerate {label} directory '{}': {error}",
                        dir.display()
                    ),
                });
                continue;
            }
        };
        for child in read_dir {
            let child = match child {
                Ok(child) => child,
                Err(error) => {
                    unreadable_prefixes.insert(dir_rel.clone());
                    risks.push(PreflightRisk {
                        kind: PreflightRiskKind::UnreadableEntry,
                        rel_path: dir_rel.clone(),
                        blocking: true,
                        detail: format!(
                            "unreadable directory entry under {label} '{}': {error}",
                            dir.display()
                        ),
                    });
                    continue;
                }
            };
            let name = child.file_name().to_string_lossy().into_owned();
            let child_rel = if rel_dir.is_empty() {
                name.clone()
            } else {
                format!("{rel_dir}/{name}")
            };
            let child_path = child.path();
            // Use symlink_metadata so symlinks and Windows junction/reparse
            // loops are detected before recursing and can never hang the walk.
            let child_meta = match fs::symlink_metadata(&child_path) {
                Ok(meta) => meta,
                Err(error) => {
                    unreadable_prefixes.insert(child_rel.clone());
                    risks.push(PreflightRisk {
                        kind: PreflightRiskKind::UnreadableEntry,
                        rel_path: child_rel,
                        blocking: true,
                        detail: format!("cannot stat {label} file: {error}"),
                    });
                    continue;
                }
            };
            // Cloud-placeholder stubs can also carry Windows reparse
            // attributes, so detect them from metadata before the generic
            // link/reparse exclusion below and record them without reading.
            let cloud_placeholder = crate::is_cloud_placeholder(&child_meta);
            if !cloud_placeholder && is_link_or_reparse(&child_meta) {
                // Symlinks, junctions, sockets, and other non-regular entries
                // are out of scope for a byte-accounted preview; never touched.
                continue;
            }
            let file_type = child_meta.file_type();
            if file_type.is_dir() {
                pending.push((child_path, child_rel));
                continue;
            }
            if cloud_placeholder {
                // Mirror filters take precedence over stub recording; an
                // in-scope stub is recorded from metadata only and never added
                // to `files`, so no staged comparison or manifest pass can
                // open its bytes.
                if matches_exclude_prefix(&child_rel, &options.exclude_prefixes) {
                    excluded.insert(child_rel);
                    continue;
                }
                if !matches_include_extension(&child_rel, &options.include_extensions) {
                    continue;
                }
                cold_stubs.insert(child_rel, child_meta.len());
                continue;
            }
            if !file_type.is_file() {
                // FIFOs, sockets, and other non-regular entries are out of
                // scope for a byte-accounted preview; never touched.
                continue;
            }
            if matches_exclude_prefix(&child_rel, &options.exclude_prefixes) {
                excluded.insert(child_rel);
                continue;
            }
            if !matches_include_extension(&child_rel, &options.include_extensions) {
                continue;
            }
            let size = child_meta.len();
            #[cfg(windows)]
            let read_only = {
                use std::os::windows::fs::MetadataExt as _;
                child_meta.file_attributes() & 0x1 != 0
            };
            #[cfg(not(windows))]
            let read_only = false;
            let modified_nanos = child_meta
                .modified()
                .ok()
                .and_then(|modified| modified.duration_since(std::time::UNIX_EPOCH).ok())
                .and_then(|duration| i128::try_from(duration.as_nanos()).ok())
                // Treat the epoch sentinel as unknown so stage 1 never skips
                // based on a coarse zero timestamp.
                .filter(|nanos| *nanos != 0);
            files.insert(
                child_rel.clone(),
                SideEntry {
                    rel_path: child_rel,
                    path: child_path,
                    size,
                    read_only,
                    modified_nanos,
                },
            );
        }
    }

    Ok(SideWalk {
        files,
        excluded,
        excluded_dirs,
        manifest: None,
        risks,
        unreadable_prefixes,
        cold_stubs,
    })
}

/// Compute the exact directory-tree manifest digest for one side by streaming
/// every in-scope file through `blake3`, caching each revision for later pair
/// comparison. Unreadable files become blocking risks and are omitted from the
/// digest so a stale expected manifest still mismatches.
fn hash_side_files(
    walk: &SideWalk,
    label: &str,
    hashes: &mut HashMap<String, ContentRevision>,
    risks: &mut Vec<PreflightRisk>,
) -> ContentRevision {
    let mut records = Vec::with_capacity(walk.files.len());
    for entry in walk.files.values() {
        match stream_content_revision(&entry.path) {
            Ok(revision) => {
                hashes.insert(entry.rel_path.clone(), revision.clone());
                records.push((entry.rel_path.clone(), entry.size, revision));
            }
            Err(error) => {
                risks.push(PreflightRisk {
                    kind: PreflightRiskKind::UnreadableEntry,
                    rel_path: entry.rel_path.clone(),
                    blocking: true,
                    detail: format!("cannot read {label} file bytes: {error}"),
                });
            }
        }
    }
    side_manifest_digest(&records)
}

/// Outcome of comparing one matched source/destination regular file.
enum MatchedPairComparison {
    /// The two files have identical content.
    Identical,
    /// The files differ; the payload names the stage that proved it.
    Different(&'static str),
}

/// Human-readable recency note derived strictly from modification times.
/// Byte size is never treated as evidence of recency.
fn describe_recency(
    source_modified_nanos: Option<i128>,
    dest_modified_nanos: Option<i128>,
) -> &'static str {
    match (source_modified_nanos, dest_modified_nanos) {
        (Some(source), Some(dest)) if source > dest => "source is newer",
        (Some(source), Some(dest)) if dest > source => "destination is newer",
        (Some(_), Some(_)) => "timestamps equal",
        _ => "unknown timestamps",
    }
}

/// Record a blocking unreadable-file risk raised during staged comparison.
fn push_unreadable_file_risk(
    risks: &mut Vec<PreflightRisk>,
    rel_path: &str,
    side: &str,
    error: &std::io::Error,
) {
    risks.push(PreflightRisk {
        kind: PreflightRiskKind::UnreadableEntry,
        rel_path: rel_path.to_string(),
        blocking: true,
        detail: format!("cannot read {side} file bytes: {error}"),
    });
}

/// Compare one matched source/destination file with the 3-stage rsync-style
/// pipeline: equal `(size, mtime)` fast skip -> 8 KiB head/tail pre-screen ->
/// streaming `blake3`. When expected manifests are being verified, exact
/// streaming digests are always compared so manifest checks stay sound.
///
/// Returns `None` when a file could not be read; a blocking risk is recorded.
fn compare_matched_pair(
    src: &SideEntry,
    dst: &SideEntry,
    manifest_verification: bool,
    source_hashes: &HashMap<String, ContentRevision>,
    dest_hashes: &HashMap<String, ContentRevision>,
    risks: &mut Vec<PreflightRisk>,
) -> Option<MatchedPairComparison> {
    if src.size != dst.size {
        return Some(MatchedPairComparison::Different("byte sizes differ"));
    }
    if manifest_verification {
        let src_revision = match source_hashes.get(&src.rel_path) {
            Some(revision) => revision.clone(),
            None => match stream_content_revision(&src.path) {
                Ok(revision) => revision,
                Err(error) => {
                    push_unreadable_file_risk(risks, &src.rel_path, "source", &error);
                    return None;
                }
            },
        };
        let dst_revision = match dest_hashes.get(&dst.rel_path) {
            Some(revision) => revision.clone(),
            None => match stream_content_revision(&dst.path) {
                Ok(revision) => revision,
                Err(error) => {
                    push_unreadable_file_risk(risks, &dst.rel_path, "dest", &error);
                    return None;
                }
            },
        };
        return Some(if src_revision == dst_revision {
            MatchedPairComparison::Identical
        } else {
            MatchedPairComparison::Different("cryptographic content digest differs")
        });
    }
    // Stage 1: equal size and equal known mtime skips every byte read.
    if src.modified_nanos.is_some() && src.modified_nanos == dst.modified_nanos {
        return Some(MatchedPairComparison::Identical);
    }
    // Stage 2: compare at most the first and last 8 KiB. A head mismatch stops
    // before reading tails or any middle bytes.
    let src_head = match read_head_probe(&src.path, src.size) {
        Ok(bytes) => bytes,
        Err(error) => {
            push_unreadable_file_risk(risks, &src.rel_path, "source", &error);
            return None;
        }
    };
    let dst_head = match read_head_probe(&dst.path, dst.size) {
        Ok(bytes) => bytes,
        Err(error) => {
            push_unreadable_file_risk(risks, &dst.rel_path, "dest", &error);
            return None;
        }
    };
    if src_head != dst_head {
        return Some(MatchedPairComparison::Different("8 KiB head differs"));
    }
    let src_tail = match read_tail_probe(&src.path, src.size) {
        Ok(bytes) => bytes,
        Err(error) => {
            push_unreadable_file_risk(risks, &src.rel_path, "source", &error);
            return None;
        }
    };
    let dst_tail = match read_tail_probe(&dst.path, dst.size) {
        Ok(bytes) => bytes,
        Err(error) => {
            push_unreadable_file_risk(risks, &dst.rel_path, "dest", &error);
            return None;
        }
    };
    if src_tail != dst_tail {
        return Some(MatchedPairComparison::Different("8 KiB tail differs"));
    }
    // Stage 3: stream both files through blake3 to confirm exact equality.
    let src_revision = match stream_content_revision(&src.path) {
        Ok(revision) => revision,
        Err(error) => {
            push_unreadable_file_risk(risks, &src.rel_path, "source", &error);
            return None;
        }
    };
    let dst_revision = match stream_content_revision(&dst.path) {
        Ok(revision) => revision,
        Err(error) => {
            push_unreadable_file_risk(risks, &dst.rel_path, "dest", &error);
            return None;
        }
    };
    Some(if src_revision == dst_revision {
        MatchedPairComparison::Identical
    } else {
        MatchedPairComparison::Different("streaming blake3 digest differs")
    })
}

/// Emit per-entry risks that do not depend on plan classification.
fn collect_entry_risks(
    source: &SideWalk,
    dest: &SideWalk,
    source_hashes: &HashMap<String, ContentRevision>,
    risks: &mut Vec<PreflightRisk>,
) {
    // Case collisions within each side.
    for (side, walk) in [("source", source), ("dest", dest)] {
        let mut folded: BTreeMap<String, Vec<&str>> = BTreeMap::new();
        for rel_path in walk.files.keys() {
            folded
                .entry(rel_path.to_ascii_lowercase())
                .or_default()
                .push(rel_path);
        }
        for (folded_path, group) in folded {
            if group.len() > 1 {
                let detail = format!(
                    "{side} side contains {len} entries that differ only by case: {names}",
                    len = group.len(),
                    names = group.join(", ")
                );
                risks.push(PreflightRisk {
                    kind: PreflightRiskKind::CaseCollision,
                    rel_path: folded_path,
                    blocking: true,
                    detail,
                });
            }
        }
    }

    // Cross-side case collisions (e.g. `First.txt` in source vs `first.txt`
    // in dest) also block portable mirroring across case-insensitive hosts.
    let mut dest_folded: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    for rel_path in dest.files.keys() {
        dest_folded
            .entry(rel_path.to_ascii_lowercase())
            .or_default()
            .push(rel_path);
    }
    for s_rel in source.files.keys() {
        if let Some(d_group) = dest_folded.get(&s_rel.to_ascii_lowercase()) {
            for &d_rel in d_group {
                if d_rel != s_rel {
                    risks.push(PreflightRisk {
                        kind: PreflightRiskKind::CaseCollision,
                        rel_path: format!("{s_rel} <-> {d_rel}"),
                        blocking: true,
                        detail: format!(
                            "cross-side case collision between source '{s_rel}' and dest '{d_rel}'"
                        ),
                    });
                }
            }
        }
    }

    // Read-only destination items are checked regardless of the planned
    // operation so the executor never discovers them mid-copy.
    for rel_path in dest.files.keys() {
        if dest.files[rel_path].read_only {
            risks.push(PreflightRisk {
                kind: PreflightRiskKind::PermissionOrReadonly,
                rel_path: rel_path.clone(),
                blocking: true,
                detail: format!("destination file '{rel_path}' is read-only"),
            });
        }
    }

    // Move ambiguity: distinct non-empty source files sharing an identical
    // content revision. Zero-byte files all share the empty digest and are
    // never move-ambiguity candidates. Only same-size files can have identical
    // content, so only those buckets are streamed through blake3.
    let mut by_size: BTreeMap<u64, Vec<&SideEntry>> = BTreeMap::new();
    for entry in source.files.values() {
        if entry.size == 0 {
            continue;
        }
        by_size.entry(entry.size).or_default().push(entry);
    }
    let mut groups: BTreeMap<ContentRevision, Vec<&str>> = BTreeMap::new();
    for candidates in by_size.values() {
        if candidates.len() < 2 {
            continue;
        }
        for entry in candidates {
            let revision = match source_hashes.get(&entry.rel_path) {
                Some(revision) => revision.clone(),
                None => match stream_content_revision(&entry.path) {
                    Ok(revision) => revision,
                    Err(error) => {
                        risks.push(PreflightRisk {
                            kind: PreflightRiskKind::UnreadableEntry,
                            rel_path: entry.rel_path.clone(),
                            blocking: true,
                            detail: format!(
                                "cannot read source file bytes for move ambiguity check: {error}"
                            ),
                        });
                        continue;
                    }
                },
            };
            groups
                .entry(revision)
                .or_default()
                .push(entry.rel_path.as_str());
        }
    }
    for (revision, mut group) in groups {
        if group.len() > 1 {
            group.sort_unstable();
            risks.push(PreflightRisk {
                kind: PreflightRiskKind::MoveAmbiguity,
                rel_path: group.join(" | "),
                blocking: true,
                detail: format!(
                    "source files {} share identical content revision {}; their moves to distinct targets would be ambiguous",
                    group.join(", "),
                    revision.0
                ),
            });
        }
    }
}

/// Classify one destination-only item. Under `OneWayMirror`, a path that the
/// source walk could not read is blocked instead of quarantined: absence from
/// `source.files` is not evidence of absence on disk when the source subtree
/// was unreadable.
fn plan_destination_only_item(
    rel_path: &str,
    size: u64,
    source: &SideWalk,
    dest: &SideWalk,
    mode: &MirrorMode,
) -> PlannedMirrorItem {
    if dest.excluded.contains(rel_path) {
        return PlannedMirrorItem {
            rel_path: rel_path.to_string(),
            op: PlannedOpKind::SkipExcluded,
            bytes_needed: 0,
            net_delta_bytes: 0,
            detail: format!(
                "destination-only '{rel_path}' matches an excluded prefix; kept untouched"
            ),
        };
    }
    match mode {
        MirrorMode::OneWayMirror => {
            if source.is_cold_stub(rel_path) {
                return PlannedMirrorItem {
                    rel_path: rel_path.to_string(),
                    op: PlannedOpKind::BlockedByConflict,
                    bytes_needed: 0,
                    net_delta_bytes: 0,
                    detail: format!(
                        "destination-only '{rel_path}' kept: source holds a cold cloud-placeholder stub that was not hydrated"
                    ),
                };
            }
            if source.is_unreadable(rel_path) {
                PlannedMirrorItem {
                    rel_path: rel_path.to_string(),
                    op: PlannedOpKind::BlockedByConflict,
                    bytes_needed: 0,
                    net_delta_bytes: 0,
                    detail: format!(
                        "destination-only '{rel_path}' cannot be quarantined because the source side is unreadable for this path"
                    ),
                }
            } else {
                PlannedMirrorItem {
                    rel_path: rel_path.to_string(),
                    op: PlannedOpKind::QuarantineExtra,
                    bytes_needed: 0,
                    net_delta_bytes: -(size as i64),
                    detail: format!(
                        "destination-only '{rel_path}' ({size} bytes) quarantined by one-way mirror"
                    ),
                }
            }
        }
        _ => PlannedMirrorItem {
            rel_path: rel_path.to_string(),
            op: PlannedOpKind::Keep,
            bytes_needed: 0,
            net_delta_bytes: 0,
            detail: format!("destination-only '{rel_path}' kept under {:?}", mode),
        },
    }
}

/// Plan one directional mirror from `source_root` to `dest_root`.
///
/// Both roots are walked read-only. The walk captures metadata only; matched
/// files are compared with a 3-stage rsync-style pipeline (equal `(size,
/// mtime)` fast skip, 8 KiB head/tail pre-screen, streaming `blake3`), and
/// expected manifest revisions are verified by exact streaming hashes. Nothing
/// is created, modified, or deleted, and
/// [`MirrorPlanReport::writes_performed`] is always `0`. Swapping the two
/// roots recomputes the opposing direction independently.
///
/// # Errors
///
/// Returns a string when a root exists but is not a directory or cannot be
/// statted. A missing root is reported inside [`MirrorPlanReport::risks`] as
/// a blocking [`PreflightRiskKind::MissingSubtree`] instead, and per-entry
/// problems (unreadable files, collisions, capacity) are reported as risks.
pub fn plan_directional_mirror(
    source_root: &Path,
    dest_root: &Path,
    options: &MirrorRuleOptions,
) -> Result<MirrorPlanReport, String> {
    let mut source = walk_side(source_root, "source", options)?;
    let mut dest = walk_side(dest_root, "dest", options)?;

    let mut risks = source.risks.clone();
    risks.extend(dest.risks.iter().cloned());
    let mut items: Vec<PlannedMirrorItem> = Vec::new();

    // Exact manifest verification streams every in-scope file through blake3;
    // the resulting digests are cached for pairwise comparison below.
    let mut source_hashes: HashMap<String, ContentRevision> = HashMap::new();
    let mut dest_hashes: HashMap<String, ContentRevision> = HashMap::new();
    if options.expected_source_manifest.is_some() {
        let manifest = hash_side_files(&source, "source", &mut source_hashes, &mut risks);
        source.manifest = Some(manifest);
    }
    if options.expected_dest_manifest.is_some() {
        let manifest = hash_side_files(&dest, "dest", &mut dest_hashes, &mut risks);
        dest.manifest = Some(manifest);
    }
    let manifest_verification =
        options.expected_source_manifest.is_some() || options.expected_dest_manifest.is_some();

    // Destination extras: quarantined only under OneWayMirror, and excluded
    // items are never planned for deletion even then. Paths that the source
    // walk could not read are blocked rather than treated as proven extras.
    for rel_path in dest.files.keys() {
        if source.files.contains_key(rel_path) {
            continue;
        }
        let size = dest.files[rel_path].size;
        items.push(plan_destination_only_item(
            rel_path,
            size,
            &source,
            &dest,
            &options.mode,
        ));
    }

    // Source-driven operations, classified per MirrorMode.
    for (rel_path, entry) in &source.files {
        match dest.files.get(rel_path) {
            None => {
                let op = if source.excluded.contains(rel_path) {
                    PlannedOpKind::SkipExcluded
                } else {
                    PlannedOpKind::CopyNew
                };
                let detail = if op == PlannedOpKind::SkipExcluded {
                    format!("source '{rel_path}' matches an excluded prefix; never copied")
                } else {
                    format!(
                        "copy new file '{rel_path}' ({} bytes) to destination",
                        entry.size
                    )
                };
                let (bytes_needed, net_delta_bytes) = if op == PlannedOpKind::SkipExcluded {
                    (0, 0)
                } else {
                    (entry.size, entry.size as i64)
                };
                items.push(PlannedMirrorItem {
                    rel_path: rel_path.clone(),
                    op,
                    bytes_needed,
                    net_delta_bytes,
                    detail,
                });
            }
            Some(dest_entry) => {
                if source.excluded.contains(rel_path) {
                    items.push(PlannedMirrorItem {
                        rel_path: rel_path.clone(),
                        op: PlannedOpKind::SkipExcluded,
                        bytes_needed: 0,
                        net_delta_bytes: 0,
                        detail: format!(
                            "source '{rel_path}' matches an excluded prefix; destination copy kept"
                        ),
                    });
                    continue;
                }
                match options.mode {
                    MirrorMode::SupplementMissingOnly => {
                        items.push(PlannedMirrorItem {
                            rel_path: rel_path.clone(),
                            op: PlannedOpKind::Keep,
                            bytes_needed: 0,
                            net_delta_bytes: 0,
                            detail: format!(
                                "existing destination copy of '{rel_path}' kept; missing-only mode"
                            ),
                        });
                    }
                    MirrorMode::UpdateExistingAndAdd | MirrorMode::OneWayMirror => {
                        let comparison = compare_matched_pair(
                            entry,
                            dest_entry,
                            manifest_verification,
                            &source_hashes,
                            &dest_hashes,
                            &mut risks,
                        );
                        match comparison {
                            None => {
                                items.push(PlannedMirrorItem {
                                    rel_path: rel_path.clone(),
                                    op: PlannedOpKind::BlockedByConflict,
                                    bytes_needed: 0,
                                    net_delta_bytes: 0,
                                    detail: format!(
                                        "cannot compare '{rel_path}': source or destination file bytes were unreadable"
                                    ),
                                });
                            }
                            Some(MatchedPairComparison::Identical) => {
                                items.push(PlannedMirrorItem {
                                    rel_path: rel_path.clone(),
                                    op: PlannedOpKind::Keep,
                                    bytes_needed: 0,
                                    net_delta_bytes: 0,
                                    detail: format!(
                                        "destination copy of '{rel_path}' already matches source content"
                                    ),
                                });
                            }
                            Some(MatchedPairComparison::Different(reason)) => {
                                let recency = describe_recency(
                                    entry.modified_nanos,
                                    dest_entry.modified_nanos,
                                );
                                items.push(PlannedMirrorItem {
                                    rel_path: rel_path.clone(),
                                    op: PlannedOpKind::Overwrite,
                                    bytes_needed: entry.size,
                                    net_delta_bytes: entry.size as i64
                                        - dest_entry.size as i64,
                                    detail: format!(
                                        "overwrite destination '{rel_path}': content differs ({reason}; {recency}; source {source_size} bytes vs destination {dest_size} bytes)",
                                        source_size = entry.size,
                                        dest_size = dest_entry.size,
                                    ),
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    // Excluded entries are recorded so callers can see every skipped item
    // was deliberately kept untouched in both directions.
    for rel_path in source
        .excluded
        .iter()
        .chain(dest.excluded.iter())
        .chain(source.excluded_dirs.iter())
        .chain(dest.excluded_dirs.iter())
    {
        if items.iter().any(|item| item.rel_path == *rel_path) {
            continue;
        }
        items.push(PlannedMirrorItem {
            rel_path: rel_path.clone(),
            op: PlannedOpKind::SkipExcluded,
            bytes_needed: 0,
            net_delta_bytes: 0,
            detail: format!("excluded path '{rel_path}' skipped by mirror rule; untouched"),
        });
    }

    // Cold cloud-placeholder stubs are reported deterministically from the
    // metadata-only walks. They are never copied, overwritten, or quarantined,
    // and destinations shadowed only by a source stub are kept untouched.
    let mut cold_stubs: Vec<ColdStubEntry> = source
        .cold_stubs
        .iter()
        .map(|(rel_path, size_bytes)| ColdStubEntry {
            side: "source".to_string(),
            rel_path: rel_path.clone(),
            size_bytes: *size_bytes,
        })
        .chain(
            dest.cold_stubs
                .iter()
                .map(|(rel_path, size_bytes)| ColdStubEntry {
                    side: "dest".to_string(),
                    rel_path: rel_path.clone(),
                    size_bytes: *size_bytes,
                }),
        )
        .collect();
    cold_stubs.sort_by(|a, b| {
        a.side
            .cmp(&b.side)
            .then_with(|| a.rel_path.cmp(&b.rel_path))
    });
    for stub in &cold_stubs {
        if items.iter().any(|item| item.rel_path == stub.rel_path) {
            continue;
        }
        items.push(PlannedMirrorItem {
            rel_path: stub.rel_path.clone(),
            op: PlannedOpKind::SkipExcluded,
            bytes_needed: 0,
            net_delta_bytes: 0,
            detail: format!(
                "cold cloud-placeholder stub on {} side skipped without hydrating",
                stub.side
            ),
        });
    }

    collect_entry_risks(&source, &dest, &source_hashes, &mut risks);

    // Concurrent modification against the expected manifest revisions.
    if let (Some(expected), Some(live)) = (&options.expected_source_manifest, &source.manifest) {
        if live != expected {
            risks.push(PreflightRisk {
                kind: PreflightRiskKind::ConcurrentModification,
                rel_path: String::new(),
                blocking: true,
                detail: format!(
                    "source directory-tree manifest changed since it was recorded (expected {}, live {})",
                    expected.0, live.0
                ),
            });
        }
    }
    if let (Some(expected), Some(live)) = (&options.expected_dest_manifest, &dest.manifest) {
        if live != expected {
            risks.push(PreflightRisk {
                kind: PreflightRiskKind::ConcurrentModification,
                rel_path: String::new(),
                blocking: true,
                detail: format!(
                    "destination directory-tree manifest changed since it was recorded (expected {}, live {})",
                    expected.0, live.0
                ),
            });
        }
    }

    // Byte accounting: peak transient occupancy assumes overwrites stage the
    // new payload before replacing the old one.
    let peak_extra_bytes = items
        .iter()
        .filter(|item| item.op == PlannedOpKind::CopyNew || item.op == PlannedOpKind::Overwrite)
        .map(|item| item.bytes_needed)
        .sum::<u64>();
    let net_dest_delta_bytes: i64 = items.iter().map(|item| item.net_delta_bytes).sum();
    if let Some(available) = options.available_dest_bytes {
        if peak_extra_bytes > available {
            risks.push(PreflightRisk {
                kind: PreflightRiskKind::CapacityShortfall,
                rel_path: String::new(),
                blocking: true,
                detail: format!(
                    "planned writes need {peak_extra_bytes} bytes but only {available} bytes are declared free on the destination"
                ),
            });
        }
    }

    items.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    let safe_to_execute = !risks.iter().any(|risk| risk.blocking);

    Ok(MirrorPlanReport {
        items,
        risks,
        peak_extra_bytes,
        net_dest_delta_bytes,
        safe_to_execute,
        writes_performed: 0,
        cold_stubs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static NEXT_TEMP: AtomicUsize = AtomicUsize::new(0);

    fn temp_base(label: &str) -> PathBuf {
        let seq = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let base = std::env::temp_dir().join(format!(
            "diffspan_mirror_unit_{label}_{}_{}_{}",
            std::process::id(),
            seq,
            nanos
        ));
        fs::create_dir_all(&base).expect("create temp base");
        base
    }

    fn one_way_options() -> MirrorRuleOptions {
        MirrorRuleOptions {
            mode: MirrorMode::OneWayMirror,
            exclude_prefixes: Vec::new(),
            include_extensions: Vec::new(),
            available_dest_bytes: None,
            expected_source_manifest: None,
            expected_dest_manifest: None,
        }
    }

    fn empty_side_walk(unreadable_prefixes: BTreeSet<String>) -> SideWalk {
        SideWalk {
            files: BTreeMap::new(),
            excluded: BTreeSet::new(),
            excluded_dirs: BTreeSet::new(),
            manifest: None,
            risks: Vec::new(),
            unreadable_prefixes,
            cold_stubs: BTreeMap::new(),
        }
    }

    /// Materialize a real dehydrated cloud-placeholder stub for `path`, using
    /// a zero-block sparse file on Unix and `FILE_ATTRIBUTE_OFFLINE` on
    /// Windows. Returns `true` when metadata detection recognizes it.
    fn create_cold_stub(path: &Path, logical_len: u64) -> bool {
        let _ = logical_len;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create stub parent");
        }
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
    fn cold_stub_is_recorded_without_hydrating_or_quarantining_dest_copy() {
        let base = temp_base("cold-stub");
        let source = base.join("source");
        let dest = base.join("dest");
        fs::create_dir_all(&source).expect("create source");
        fs::create_dir_all(&dest).expect("create dest");
        let stub_path = source.join("cloud-stub.bin");
        let orphan_stub_path = source.join("nested").join("orphan-stub.bin");
        if !create_cold_stub(&stub_path, 64 * 1024)
            || !create_cold_stub(&orphan_stub_path, 32 * 1024)
        {
            eprintln!(
                "skipping cold-stub unit test: cannot materialize a dehydrated placeholder on this filesystem"
            );
            let _ = fs::remove_dir_all(&base);
            return;
        }
        let stub_size = fs::symlink_metadata(&stub_path).expect("stat stub").len();
        let orphan_size = fs::symlink_metadata(&orphan_stub_path)
            .expect("stat orphan stub")
            .len();
        // Destination holds a real local file at the same path.
        fs::write(dest.join("cloud-stub.bin"), b"destination-real-copy")
            .expect("write destination copy");
        fs::write(source.join("plain.txt"), b"plain").expect("write plain source file");

        reset_read_counter();
        let plan = plan_directional_mirror(&source, &dest, &one_way_options())
            .expect("plan with cold stub");
        let reads = read_counter();
        assert_eq!(
            reads, 0,
            "cold-stub preview must consume zero file bytes and never hydrate the stub"
        );
        assert_eq!(
            plan.cold_stubs,
            vec![
                ColdStubEntry {
                    side: "source".to_string(),
                    rel_path: "cloud-stub.bin".to_string(),
                    size_bytes: stub_size,
                },
                ColdStubEntry {
                    side: "source".to_string(),
                    rel_path: "nested/orphan-stub.bin".to_string(),
                    size_bytes: orphan_size,
                },
            ]
        );
        let stub_item = plan
            .items
            .iter()
            .find(|item| item.rel_path == "cloud-stub.bin")
            .expect("cold-stub plan item");
        assert_eq!(stub_item.op, PlannedOpKind::BlockedByConflict);
        assert_ne!(stub_item.op, PlannedOpKind::QuarantineExtra);
        assert_eq!(stub_item.bytes_needed, 0);
        assert_eq!(stub_item.net_delta_bytes, 0);
        let orphan_item = plan
            .items
            .iter()
            .find(|item| item.rel_path == "nested/orphan-stub.bin")
            .expect("orphan cold-stub plan item");
        assert_eq!(orphan_item.op, PlannedOpKind::SkipExcluded);
        assert_eq!(orphan_item.bytes_needed, 0);
        assert_eq!(orphan_item.net_delta_bytes, 0);
        assert_eq!(
            plan.items
                .iter()
                .find(|item| item.rel_path == "plain.txt")
                .map(|item| &item.op),
            Some(&PlannedOpKind::CopyNew)
        );
        assert_eq!(plan.writes_performed, 0);
        assert!(
            !plan
                .risks
                .iter()
                .any(|risk| risk.rel_path == "cloud-stub.bin"),
            "cold stub must not surface a blocking unreadable risk"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn unreadable_source_prefix_blocks_quarantine_regardless_of_platform() {
        let mut prefixes = BTreeSet::new();
        prefixes.insert("private".to_string());
        let source = empty_side_walk(prefixes);
        let dest = empty_side_walk(BTreeSet::new());

        // Exact and descendant paths under the unreadable source prefix are
        // blocked, never quarantined.
        for rel in ["private/secret.txt", "private", "private/nested/deep.bin"] {
            let item =
                plan_destination_only_item(rel, 12, &source, &dest, &MirrorMode::OneWayMirror);
            assert_eq!(
                item.op,
                PlannedOpKind::BlockedByConflict,
                "path {rel} must be blocked"
            );
            assert_eq!(item.bytes_needed, 0);
            assert_eq!(item.net_delta_bytes, 0);
        }

        // Sibling paths that merely share a textual prefix boundary remain
        // ordinary quarantine candidates.
        let sibling = plan_destination_only_item(
            "private-other.txt",
            7,
            &source,
            &dest,
            &MirrorMode::OneWayMirror,
        );
        assert_eq!(sibling.op, PlannedOpKind::QuarantineExtra);
        assert_eq!(sibling.net_delta_bytes, -7);

        // Root-wide unreadability (".") blocks every destination-only item.
        let mut root_prefixes = BTreeSet::new();
        root_prefixes.insert(".".to_string());
        let root_unreadable = empty_side_walk(root_prefixes);
        let any = plan_destination_only_item(
            "any/file.txt",
            3,
            &root_unreadable,
            &dest,
            &MirrorMode::OneWayMirror,
        );
        assert_eq!(any.op, PlannedOpKind::BlockedByConflict);
    }

    #[test]
    fn one_way_mirror_blocks_quarantine_when_source_root_missing() {
        let base = temp_base("missing-root");
        let source = base.join("source");
        let dest = base.join("dest");
        fs::create_dir_all(&dest).expect("create dest");
        fs::write(dest.join("keep.txt"), b"destination-only").expect("write dest file");

        let plan = plan_directional_mirror(&source, &dest, &one_way_options())
            .expect("missing source must still yield a plan");
        assert!(!plan.safe_to_execute);
        assert!(plan
            .risks
            .iter()
            .any(|risk| risk.kind == PreflightRiskKind::MissingSubtree && risk.blocking));
        let item = plan
            .items
            .iter()
            .find(|item| item.rel_path == "keep.txt")
            .expect("keep.txt planned");
        assert_eq!(item.op, PlannedOpKind::BlockedByConflict);
        assert_eq!(item.net_delta_bytes, 0);
        assert_eq!(item.bytes_needed, 0);

        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn one_way_mirror_never_quarantines_under_unreadable_source_dir() {
        use std::os::unix::fs::PermissionsExt;

        let base = temp_base("unreadable-dir");
        let source = base.join("source");
        let dest = base.join("dest");
        let locked = source.join("locked");
        fs::create_dir_all(&locked).expect("create locked dir");
        fs::create_dir_all(dest.join("locked")).expect("create dest locked");
        fs::write(source.join("visible.txt"), b"visible").expect("write source visible");
        fs::write(dest.join("locked/secret.txt"), b"destination-only").expect("write secret");
        fs::write(dest.join("outside.txt"), b"outside").expect("write outside");

        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).expect("chmod locked");
        // If the environment can still enumerate the directory (for example
        // running as root), the invariant is not exercisable here.
        let accessible = fs::read_dir(&locked).is_ok();
        if accessible {
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).ok();
            let _ = fs::remove_dir_all(&base);
            return;
        }

        let plan = plan_directional_mirror(&source, &dest, &one_way_options());
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).ok();
        let plan = plan.expect("plan must succeed with a blocking risk");

        assert!(
            !plan.safe_to_execute,
            "unreadable source must block execution"
        );
        assert!(plan
            .risks
            .iter()
            .any(|risk| risk.kind == PreflightRiskKind::UnreadableEntry && risk.blocking));

        let secret = plan
            .items
            .iter()
            .find(|item| item.rel_path == "locked/secret.txt")
            .expect("locked/secret.txt item");
        assert_eq!(secret.op, PlannedOpKind::BlockedByConflict);
        assert_eq!(secret.bytes_needed, 0);
        assert_eq!(secret.net_delta_bytes, 0);

        let outside = plan
            .items
            .iter()
            .find(|item| item.rel_path == "outside.txt")
            .expect("outside.txt item");
        assert_eq!(outside.op, PlannedOpKind::QuarantineExtra);

        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn walk_side_ignores_symlink_loops() {
        use std::os::unix::fs::symlink;

        let base = temp_base("symlink-loop");
        let source = base.join("source");
        let dest = base.join("dest");
        fs::create_dir_all(&source).expect("create source");
        fs::create_dir_all(&dest).expect("create dest");
        fs::write(source.join("real.txt"), b"real").expect("write real");
        symlink(&source, source.join("loop")).expect("create loop symlink");

        let options = MirrorRuleOptions {
            mode: MirrorMode::UpdateExistingAndAdd,
            ..one_way_options()
        };
        let plan = plan_directional_mirror(&source, &dest, &options).expect("plan walk");
        assert_eq!(plan.writes_performed, 0);
        assert!(plan
            .items
            .iter()
            .any(|item| item.rel_path == "real.txt" && item.op == PlannedOpKind::CopyNew));
        assert!(!plan
            .items
            .iter()
            .any(|item| item.rel_path.starts_with("loop")));

        let _ = fs::remove_dir_all(&base);
    }

    fn set_mtime_seconds(path: &Path, seconds: u64) {
        let file = fs::OpenOptions::new()
            .write(true)
            .open(path)
            .expect("open fixture for mtime");
        file.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(seconds))
            .expect("set fixture mtime");
    }

    fn reset_read_counter() {
        READ_BYTES_COUNTER.with(|counter| counter.set(0));
    }

    fn read_counter() -> u64 {
        READ_BYTES_COUNTER.with(|counter| counter.get())
    }

    #[test]
    fn zero_byte_files_never_trigger_move_ambiguity() {
        let base = temp_base("empty-ambiguity");
        let source = base.join("source");
        let dest = base.join("dest");
        fs::create_dir_all(&source).expect("create source");
        fs::create_dir_all(&dest).expect("create dest");
        for rel in ["empty-a.txt", "empty-b.txt", "nested/empty-c.txt"] {
            let path = source.join(rel);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).expect("create parent");
            }
            fs::write(&path, b"").expect("write empty source file");
        }
        fs::write(dest.join("empty-a.txt"), b"").expect("write matched empty dest");
        fs::write(dest.join("dest-empty.txt"), b"").expect("write extra empty dest");

        let plan =
            plan_directional_mirror(&source, &dest, &one_way_options()).expect("plan empty files");
        assert!(
            !plan
                .risks
                .iter()
                .any(|risk| risk.kind == PreflightRiskKind::MoveAmbiguity),
            "zero-byte files must never be move-ambiguity candidates: {:?}",
            plan.risks
        );
        assert!(
            plan.safe_to_execute,
            "empty-file plan must be executable: {:?}",
            plan.risks
        );
        assert_eq!(
            plan.items
                .iter()
                .find(|item| item.rel_path == "empty-a.txt")
                .map(|item| &item.op),
            Some(&PlannedOpKind::Keep)
        );
        assert_eq!(plan.writes_performed, 0);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn recency_detail_uses_mtime_never_size() {
        let base = temp_base("recency");
        let source = base.join("source");
        let dest = base.join("dest");
        fs::create_dir_all(&source).expect("create source");
        fs::create_dir_all(&dest).expect("create dest");

        // Smaller source is newer than the larger destination.
        fs::write(source.join("small-newer.txt"), b"new").expect("write source");
        fs::write(
            dest.join("small-newer.txt"),
            b"old-and-much-larger-destination",
        )
        .expect("write dest");
        set_mtime_seconds(&source.join("small-newer.txt"), 2_000);
        set_mtime_seconds(&dest.join("small-newer.txt"), 1_000);

        // Larger source is older than the smaller destination.
        fs::write(
            source.join("large-older.txt"),
            b"old-and-much-larger-source-payload",
        )
        .expect("write source");
        fs::write(dest.join("large-older.txt"), b"new").expect("write dest");
        set_mtime_seconds(&source.join("large-older.txt"), 1_000);
        set_mtime_seconds(&dest.join("large-older.txt"), 2_000);

        let opts = MirrorRuleOptions {
            mode: MirrorMode::UpdateExistingAndAdd,
            ..one_way_options()
        };
        let plan = plan_directional_mirror(&source, &dest, &opts).expect("plan recency");

        let smaller_newer = plan
            .items
            .iter()
            .find(|item| item.rel_path == "small-newer.txt")
            .expect("small-newer item");
        assert_eq!(smaller_newer.op, PlannedOpKind::Overwrite);
        assert!(
            smaller_newer.detail.contains("source is newer"),
            "smaller newer source must report mtime recency: {}",
            smaller_newer.detail
        );
        assert!(!smaller_newer.detail.contains("newer or larger"));
        assert!(!smaller_newer.detail.contains("source is larger"));

        let larger_older = plan
            .items
            .iter()
            .find(|item| item.rel_path == "large-older.txt")
            .expect("large-older item");
        assert_eq!(larger_older.op, PlannedOpKind::Overwrite);
        assert!(
            larger_older.detail.contains("destination is newer"),
            "older larger source must not claim recency: {}",
            larger_older.detail
        );
        assert!(!larger_older.detail.contains("source is newer"));

        assert_eq!(describe_recency(Some(5), Some(5)), "timestamps equal");
        assert_eq!(describe_recency(None, Some(5)), "unknown timestamps");
        assert_eq!(describe_recency(Some(5), None), "unknown timestamps");
        assert_eq!(describe_recency(None, None), "unknown timestamps");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn matched_equal_size_and_mtime_fast_path_reads_zero_bytes() {
        let base = temp_base("fast-skip");
        let source = base.join("source");
        let dest = base.join("dest");
        fs::create_dir_all(&source).expect("create source");
        fs::create_dir_all(&dest).expect("create dest");
        let payload = vec![b'q'; 200_000];
        fs::write(source.join("same.bin"), &payload).expect("write source");
        fs::write(dest.join("same.bin"), &payload).expect("write dest");
        set_mtime_seconds(&source.join("same.bin"), 7_500);
        set_mtime_seconds(&dest.join("same.bin"), 7_500);

        let opts = MirrorRuleOptions {
            mode: MirrorMode::UpdateExistingAndAdd,
            ..one_way_options()
        };
        reset_read_counter();
        let plan = plan_directional_mirror(&source, &dest, &opts).expect("plan fast skip");
        let reads = read_counter();
        assert_eq!(
            plan.items
                .iter()
                .find(|item| item.rel_path == "same.bin")
                .map(|item| &item.op),
            Some(&PlannedOpKind::Keep)
        );
        assert_eq!(
            reads, 0,
            "stage-1 (size, mtime) skip must consume zero file bytes"
        );
        assert!(plan.safe_to_execute);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn head_difference_skips_tail_and_middle_reads() {
        const FILE_LEN: usize = 128 * 1024;
        let base = temp_base("head-diff");
        let source = base.join("source");
        let dest = base.join("dest");
        fs::create_dir_all(&source).expect("create source");
        fs::create_dir_all(&dest).expect("create dest");
        let src_bytes = vec![0u8; FILE_LEN];
        let mut dst_bytes = src_bytes.clone();
        dst_bytes[0] = 1;
        fs::write(source.join("head.bin"), &src_bytes).expect("write source");
        fs::write(dest.join("head.bin"), &dst_bytes).expect("write dest");
        set_mtime_seconds(&source.join("head.bin"), 1_000);
        set_mtime_seconds(&dest.join("head.bin"), 2_000);

        let opts = MirrorRuleOptions {
            mode: MirrorMode::UpdateExistingAndAdd,
            ..one_way_options()
        };
        reset_read_counter();
        let plan = plan_directional_mirror(&source, &dest, &opts).expect("plan head diff");
        let reads = read_counter();
        let item = plan
            .items
            .iter()
            .find(|item| item.rel_path == "head.bin")
            .expect("head item");
        assert_eq!(item.op, PlannedOpKind::Overwrite);
        assert!(
            item.detail.contains("8 KiB head differs"),
            "{}",
            item.detail
        );
        assert_eq!(
            reads,
            2 * HEAD_TAIL_PROBE_BYTES as u64,
            "head mismatch must stop after reading only both heads"
        );
        assert!(reads < FILE_LEN as u64);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn tail_difference_skips_middle_reads() {
        const FILE_LEN: usize = 128 * 1024;
        let base = temp_base("tail-diff");
        let source = base.join("source");
        let dest = base.join("dest");
        fs::create_dir_all(&source).expect("create source");
        fs::create_dir_all(&dest).expect("create dest");
        let src_bytes = vec![0u8; FILE_LEN];
        let mut dst_bytes = src_bytes.clone();
        dst_bytes[FILE_LEN - 1] = 1;
        fs::write(source.join("tail.bin"), &src_bytes).expect("write source");
        fs::write(dest.join("tail.bin"), &dst_bytes).expect("write dest");
        set_mtime_seconds(&source.join("tail.bin"), 1_000);
        set_mtime_seconds(&dest.join("tail.bin"), 2_000);

        let opts = MirrorRuleOptions {
            mode: MirrorMode::UpdateExistingAndAdd,
            ..one_way_options()
        };
        reset_read_counter();
        let plan = plan_directional_mirror(&source, &dest, &opts).expect("plan tail diff");
        let reads = read_counter();
        let item = plan
            .items
            .iter()
            .find(|item| item.rel_path == "tail.bin")
            .expect("tail item");
        assert_eq!(item.op, PlannedOpKind::Overwrite);
        assert!(
            item.detail.contains("8 KiB tail differs"),
            "{}",
            item.detail
        );
        assert_eq!(
            reads,
            4 * HEAD_TAIL_PROBE_BYTES as u64,
            "tail mismatch must read only head and tail probes of both files"
        );
        assert!(reads < FILE_LEN as u64);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn matching_head_and_tail_streams_blake3_for_mid_file_mutation() {
        const FILE_LEN: usize = 128 * 1024;
        let base = temp_base("mid-mutation");
        let source = base.join("source");
        let dest = base.join("dest");
        fs::create_dir_all(&source).expect("create source");
        fs::create_dir_all(&dest).expect("create dest");
        let mut src_bytes = vec![0u8; FILE_LEN];
        for byte in &mut src_bytes[FILE_LEN - 32..] {
            *byte = 0xA5;
        }
        let mut dst_bytes = src_bytes.clone();
        dst_bytes[FILE_LEN / 2] = 0x5A;
        fs::write(source.join("mid.bin"), &src_bytes).expect("write source");
        fs::write(dest.join("mid.bin"), &dst_bytes).expect("write dest");
        set_mtime_seconds(&source.join("mid.bin"), 3_000);
        set_mtime_seconds(&dest.join("mid.bin"), 1_000);

        let opts = MirrorRuleOptions {
            mode: MirrorMode::UpdateExistingAndAdd,
            ..one_way_options()
        };
        reset_read_counter();
        let plan = plan_directional_mirror(&source, &dest, &opts).expect("plan mid mutation");
        let reads = read_counter();
        let item = plan
            .items
            .iter()
            .find(|item| item.rel_path == "mid.bin")
            .expect("mid item");
        assert_eq!(item.op, PlannedOpKind::Overwrite);
        assert!(
            item.detail.contains("streaming blake3 digest differs"),
            "{}",
            item.detail
        );
        assert!(item.detail.contains("source is newer"), "{}", item.detail);
        assert_eq!(
            reads,
            2 * FILE_LEN as u64 + 4 * HEAD_TAIL_PROBE_BYTES as u64,
            "matching head/tail probes must escalate to streaming blake3 of both files"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn expected_manifest_verification_hashes_equal_metadata_files() {
        const FILE_LEN: usize = 96 * 1024;
        let base = temp_base("manifest-override");
        let source = base.join("source");
        let dest = base.join("dest");
        fs::create_dir_all(&source).expect("create source");
        fs::create_dir_all(&dest).expect("create dest");
        let src_path = source.join("same.bin");
        let dst_path = dest.join("same.bin");
        let src_bytes = vec![0u8; FILE_LEN];
        let mut dst_bytes = src_bytes.clone();
        dst_bytes[FILE_LEN / 2] = 1;
        fs::write(&src_path, &src_bytes).expect("write source");
        fs::write(&dst_path, &dst_bytes).expect("write dest");
        // Identical (size, mtime) would fast-skip without manifest verification.
        set_mtime_seconds(&src_path, 5_000);
        set_mtime_seconds(&dst_path, 5_000);

        let source_revision = stream_content_revision(&src_path).expect("hash source fixture");
        let expected_manifest =
            side_manifest_digest(&[("same.bin".to_string(), FILE_LEN as u64, source_revision)]);

        let opts = MirrorRuleOptions {
            mode: MirrorMode::UpdateExistingAndAdd,
            expected_source_manifest: Some(expected_manifest),
            ..one_way_options()
        };
        reset_read_counter();
        let plan = plan_directional_mirror(&source, &dest, &opts).expect("plan manifest check");
        let reads = read_counter();
        let item = plan
            .items
            .iter()
            .find(|item| item.rel_path == "same.bin")
            .expect("manifest item");
        assert_eq!(item.op, PlannedOpKind::Overwrite);
        assert!(
            item.detail.contains("cryptographic content digest differs"),
            "{}",
            item.detail
        );
        assert!(item.detail.contains("timestamps equal"), "{}", item.detail);
        assert!(
            plan.safe_to_execute,
            "matching expected source manifest must be safe: {:?}",
            plan.risks
        );
        assert_eq!(
            reads,
            2 * FILE_LEN as u64,
            "manifest hashing reads the source once and comparison streams the dest once"
        );

        let _ = fs::remove_dir_all(&base);
    }
}
