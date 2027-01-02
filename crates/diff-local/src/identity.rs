//! Read-only path identity, case/Unicode policy, alias detection, and root containment.
//!
//! This module answers, for every entry under a root directory, "what is this
//! path's identity, and may downstream content readers trust it?" It is
//! deliberately read-only and link-paranoid:
//!
//! * Enumeration happens **only** through [`std::fs::symlink_metadata`] and
//!   [`std::fs::DirEntry::file_type`], so symlink targets are never opened or
//!   followed. [`PathIdentity::target_bytes_read`] is therefore always `0`
//!   from this layer; downstream content readers fill it in for entries they
//!   actually read.
//! * Colliding entries are **never overwritten or collapsed**. Every distinct
//!   raw relative path keeps its own [`PathIdentity`]; case and
//!   combining-character collisions are recorded in
//!   [`IdentityScanReport::collisions`] instead of being deduplicated away.
//! * Case folding and Unicode normalization are explicit, opt-in policies
//!   ([`CasePolicy`], [`UnicodePolicy`]) rather than filesystem defaults.
//!
//! # Serde gating
//!
//! `serde` is an optional dependency of this crate (pulled in by the
//! `directory` feature only), so all `Serialize`/`Deserialize` derives are
//! gated with `#[cfg_attr(feature = "directory", derive(...))]`. With the
//! feature off the types remain plain data carriers; with it on they
//! serialize as declared.
//!
//! # Containment semantics
//!
//! Root containment is checked **lexically** after collapsing `.` and `..`
//! components without touching the filesystem. `root` is expected to be an
//! absolute path; a relative root is treated exactly as given. The final
//! normalized target must lie within the normalized root, or the entry is
//! rejected with [`PathRejectionReason::OutsideRoot`].

use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

use unicode_normalization::UnicodeNormalization;

/// Maximum accepted length (in Unicode scalar values, not bytes) of a
/// relative path. Entries beyond this limit are reported in
/// [`IdentityScanReport::long_paths`]; detection only, they are never dropped.
pub const MAX_REL_PATH_CHARS: usize = 240;

/// Maximum number of successive symlink hops followed (lexically) while
/// resolving a link chain. Exceeding this cap is treated as a cycle
/// ([`PathRejectionReason::SymlinkLoop`]).
pub const MAX_LINK_CHAIN_DEPTH: usize = 32;

/// How distinct raw paths are folded before their comparison keys are built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "directory", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "directory", serde(rename_all = "snake_case"))]
pub enum CasePolicy {
    /// Keep every codepoint exactly as written; `Foo.txt` and `foo.txt` are
    /// different identities.
    Sensitive,
    /// Keep the raw path verbatim for display, but fold ASCII case when
    /// deriving the comparison key, so `Foo.txt` and `foo.txt` map to the
    /// same key and are flagged as a [`PathRejectionReason::CaseCollision`].
    PreserveInsensitiveKey,
}

/// How combining-character sequences are treated when deriving identities.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "directory", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "directory", serde(rename_all = "snake_case"))]
pub enum UnicodePolicy {
    /// Treat every codepoint sequence as distinct; `e\u{0301}` and `\u{00e9}`
    /// are different identities.
    ExactCodepoints,
    /// Detect when distinct raw paths become equal after canonical Unicode NFD
    /// decomposition (for example `cafe\u{0301}.txt` vs `caf\u{00e9}.txt`,
    /// Hangul syllables vs decomposed Jamo, or kana base+dakuten vs composed
    /// voiced kana). Case is **not** folded here; case collisions are reported
    /// separately under [`CasePolicy`]. Collisions are flagged, never
    /// collapsed: both raw keys stay intact in
    /// [`IdentityScanReport::entries`].
    DetectNormalizedCollision,
}

/// Why an entry was refused identity resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "directory", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "directory", serde(rename_all = "snake_case"))]
pub enum PathRejectionReason {
    /// The link resolves (lexically) outside the scan root.
    OutsideRoot,
    /// The link chain revisits a path already traversed, or exceeds
    /// [`MAX_LINK_CHAIN_DEPTH`].
    SymlinkLoop,
    /// The link target could not be read (unreadable link metadata or a
    /// dangling chain that cannot be resolved further).
    UnreadableLink,
    /// The relative path contains a component that cannot appear in a
    /// contained traversal (`..`, an empty component, or an embedded root or
    /// prefix component).
    InvalidComponent,
    /// Distinct raw paths collapse to the same key under the active
    /// [`UnicodePolicy`].
    NormalizedCollision,
    /// Distinct raw paths collapse to the same key under the active
    /// [`CasePolicy`].
    CaseCollision,
}

/// Outcome of identity resolution for one raw path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "directory", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "directory", serde(rename_all = "snake_case"))]
pub enum IdentityStatus {
    /// The path resolved within the root and may be enumerated downstream.
    Resolved,
    /// The path was refused; the variant payload names the refusal reason.
    Rejected(PathRejectionReason),
}

/// Identity record for one raw relative path found under the scan root.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "directory", derive(serde::Serialize, serde::Deserialize))]
pub struct PathIdentity {
    /// Raw relative path (root-relative, `/`-separated) exactly as
    /// discovered.
    pub raw_rel: String,
    /// Comparison key derived from `raw_rel` under the active [`CasePolicy`].
    /// Collisions on this key are reported, not silently merged.
    pub compare_key: String,
    /// Lexically normalized absolute target of a symlink, `None` for
    /// non-links, out-of-root links, and unreadable chains. Never produced by
    /// following the link on disk.
    pub canonical_target: Option<String>,
    /// Stable same-object key (`dev:ino` on Unix, Windows file index when
    /// the platform reports one), `None` when the platform reports none.
    pub object_key: Option<String>,
    /// True when this entry is a symlink.
    pub is_link: bool,
    /// Bytes of target content read for this entry. Always `0` here: this
    /// layer never opens or reads file content, and must never do so for
    /// links or out-of-root targets.
    pub target_bytes_read: u64,
    /// Resolution outcome for this entry.
    pub status: IdentityStatus,
}

/// A group of distinct raw paths that share one comparison key.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "directory", derive(serde::Serialize, serde::Deserialize))]
pub struct CollisionRecord {
    /// The shared comparison key.
    pub compare_key: String,
    /// Which policy space produced the collision.
    pub reason: PathRejectionReason,
    /// Every distinct raw relative path mapping to `compare_key`, in
    /// discovery order. All of them remain in [`IdentityScanReport::entries`].
    pub raw_paths: Vec<String>,
}

/// A group of distinct raw paths that provably reference the same underlying
/// object (hardlinks, or duplicate file identities reported by the platform).
///
/// # Serde gating
///
/// Serialized when the `directory` feature is enabled; absent otherwise,
/// mirroring the crate's optional serde dependency.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "directory", derive(serde::Serialize, serde::Deserialize))]
pub struct ObjectAliasGroup {
    /// The shared [`PathIdentity::object_key`].
    pub object_key: String,
    /// Every distinct raw relative path referencing this object, in
    /// discovery order.
    pub raw_paths: Vec<String>,
}

/// Full result of [`resolve_contained_identities`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "directory", derive(serde::Serialize, serde::Deserialize))]
pub struct IdentityScanReport {
    /// The root the scan ran against, as given.
    pub root: String,
    /// Every distinct raw path discovered, sorted by `raw_rel`. Colliding and
    /// rejected entries are kept here; nothing is overwritten or dropped.
    pub entries: Vec<PathIdentity>,
    /// Case and normalized-collision groups across `entries`.
    pub collisions: Vec<CollisionRecord>,
    /// The subset of `entries` whose status is not [`IdentityStatus::Resolved`];
    /// retained for evidence, not removal.
    pub rejected: Vec<PathIdentity>,
    /// Same-object alias groups (same device/inode or file index) among
    /// regular files, each group holding two or more raw paths.
    pub object_aliases: Vec<ObjectAliasGroup>,
    /// Raw relative paths longer than [`MAX_REL_PATH_CHARS`], in discovery
    /// order. Detection only: these entries stay in `entries`.
    pub long_paths: Vec<String>,
}

/// Derive the comparison key for one raw relative path under a case policy.
pub fn compare_key_for(raw_rel: &str, case_policy: CasePolicy) -> String {
    match case_policy {
        CasePolicy::Sensitive => raw_rel.to_string(),
        CasePolicy::PreserveInsensitiveKey => raw_rel.to_lowercase(),
    }
}

/// True when `raw_rel` exceeds [`MAX_REL_PATH_CHARS`] Unicode scalar values.
pub fn is_over_long_path_limit(raw_rel: &str) -> bool {
    raw_rel.chars().count() > MAX_REL_PATH_CHARS
}

/// Derive the canonical NFD comparison key for a path under
/// [`UnicodePolicy::DetectNormalizedCollision`].
///
/// Applies full Unicode Canonical Decomposition (NFD) via
/// `unicode_normalization`, so precomposed characters across all scripts
/// (Latin accents, Cyrillic, Hangul syllables, voiced kana, etc.) fold to the
/// same key as their decomposed base + combining-mark sequences. Case is
/// intentionally preserved: case folding is a separate concern controlled by
/// [`CasePolicy`], keeping `CaseCollision` and `NormalizedCollision`
/// orthogonal. The result is detection-only and never rewrites raw keys.
fn nfd_fold_key(input: &str) -> String {
    input.nfd().collect()
}

/// Group raw paths by comparison key and return every group of size > 1 as a
/// [`CollisionRecord`]. Pure and filesystem-free; used by the resolver and by
/// unit tests.
pub fn detect_key_collisions(
    raw_paths: &[String],
    case_policy: CasePolicy,
    unicode_policy: UnicodePolicy,
) -> Vec<CollisionRecord> {
    let mut records: Vec<CollisionRecord> = Vec::new();

    let mut case_groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for raw in raw_paths {
        let key = compare_key_for(raw, case_policy);
        case_groups.entry(key).or_default().push(raw.to_string());
    }
    for (key, group) in &case_groups {
        if group.len() > 1 {
            records.push(CollisionRecord {
                compare_key: key.clone(),
                reason: PathRejectionReason::CaseCollision,
                raw_paths: group.clone(),
            });
        }
    }

    // Normalized-collision groups (NFD folding of the raw path).
    if unicode_policy == UnicodePolicy::DetectNormalizedCollision {
        let mut norm_groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for raw in raw_paths {
            let key = nfd_fold_key(raw);
            norm_groups.entry(key).or_default().push(raw.to_string());
        }
        for (key, group) in &norm_groups {
            if group.len() > 1 {
                records.push(CollisionRecord {
                    compare_key: key.clone(),
                    reason: PathRejectionReason::NormalizedCollision,
                    raw_paths: group.clone(),
                });
            }
        }
    }

    records
}

/// Strip Windows extended-length verbatim prefixes (`\\?\` / `\\?\UNC\`) so
/// canonicalized roots compare consistently with lexical paths on Windows.
fn strip_verbatim_prefix(path: &Path) -> PathBuf {
    #[cfg(windows)]
    if let Some(raw) = path.to_str() {
        if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
            return PathBuf::from(format!(r"\\{}", rest));
        }
        if let Some(rest) = raw.strip_prefix(r"\\?\") {
            return PathBuf::from(rest);
        }
    }
    path.to_path_buf()
}

/// Normalize an absolute path lexically without touching the filesystem.
/// Keeps leading prefix/root components as the anchor, drops `.`, and pops `..`
/// within the normal path stack (returning `OutsideRoot` if `..` escapes the root).
fn lexically_normalize_abs(path: &Path) -> (PathBuf, Option<PathRejectionReason>) {
    let clean = strip_verbatim_prefix(path);
    let mut anchor = PathBuf::new();
    let mut stack: Vec<Component> = Vec::new();
    let mut seen_non_anchor = false;

    for comp in clean.components() {
        match comp {
            Component::Prefix(_) => {
                if seen_non_anchor || !anchor.as_os_str().is_empty() {
                    return (PathBuf::new(), Some(PathRejectionReason::InvalidComponent));
                }
                anchor.push(comp.as_os_str());
            }
            Component::RootDir => {
                if seen_non_anchor {
                    return (PathBuf::new(), Some(PathRejectionReason::InvalidComponent));
                }
                anchor.push(comp.as_os_str());
            }
            Component::CurDir => {
                seen_non_anchor = true;
            }
            Component::Normal(c) => {
                seen_non_anchor = true;
                stack.push(Component::Normal(c));
            }
            Component::ParentDir => {
                seen_non_anchor = true;
                match stack.last() {
                    Some(Component::Normal(_)) => {
                        stack.pop();
                    }
                    _ => {
                        return (PathBuf::new(), Some(PathRejectionReason::OutsideRoot));
                    }
                }
            }
        }
    }

    if anchor.as_os_str().is_empty() {
        return (PathBuf::new(), Some(PathRejectionReason::InvalidComponent));
    }

    let mut out = anchor;
    for comp in &stack {
        out.push(comp.as_os_str());
    }
    (out, None)
}

/// Canonicalize a symlink target lexically against the scan root, following
/// intermediate link chains by reading their (never-opened) targets.
///
/// `chain` accumulates one link path per hop, used for cycle detection.
/// Returns `(canonical_target, rejection)`. `canonical_target` is a
/// lexical join only — it is never verified against, or read through, the
/// on-disk filesystem beyond `symlink_metadata` on link entries.
fn resolve_link_target(
    link_abs: &Path,
    root_norm: &Path,
    raw_root_norm: &Path,
    chain: &mut Vec<PathBuf>,
) -> (Option<PathBuf>, Option<PathRejectionReason>) {
    // Cycle detection: a revisited link path, or an over-long chain, is a loop.
    if chain.contains(&link_abs.to_path_buf()) || chain.len() >= MAX_LINK_CHAIN_DEPTH {
        return (None, Some(PathRejectionReason::SymlinkLoop));
    }

    let Ok(target) = fs::read_link(link_abs) else {
        return (None, Some(PathRejectionReason::UnreadableLink));
    };

    // Relative targets are interpreted against the link's own directory.
    let candidate_abs = if target.is_absolute() {
        target
    } else {
        match link_abs.parent() {
            Some(dir) => dir.join(target),
            None => {
                return (None, Some(PathRejectionReason::UnreadableLink));
            }
        }
    };

    let (mut candidate_norm, err) = lexically_normalize_abs(&candidate_abs);
    if let Some(e) = err {
        return (None, Some(e));
    }

    // Re-anchor absolute targets written against the uncanonicalized scan root
    // (e.g. 8.3 short paths on Windows or `/var` -> `/private/var` on macOS)
    // to the canonicalized root without touching the target path on disk.
    if !candidate_norm.starts_with(root_norm) && raw_root_norm != root_norm {
        if let Ok(rel) = candidate_norm.strip_prefix(raw_root_norm) {
            candidate_norm = if rel.as_os_str().is_empty() {
                root_norm.to_path_buf()
            } else {
                root_norm.join(rel)
            };
        }
    }

    // Containment: the normalized target must lie within the normalized root.
    if !candidate_norm.starts_with(root_norm) {
        return (None, Some(PathRejectionReason::OutsideRoot));
    }

    chain.push(link_abs.to_path_buf());

    // Follow one more hop when the target is itself a symlink.
    if let Ok(md) = fs::symlink_metadata(&candidate_norm) {
        if md.file_type().is_symlink() {
            let (next_target, next_err) =
                resolve_link_target(&candidate_norm, root_norm, raw_root_norm, chain);
            return (next_target, next_err);
        }
    }

    (Some(candidate_norm), None)
}

/// Build the stable same-object key for one file. Unix uses `dev:ino`;
/// Windows uses the NTFS volume serial number and file index; other platforms
/// yield `None` (no alias detection available).
///
/// On Windows the path is opened with `FILE_FLAG_OPEN_REPARSE_POINT` and zero
/// access rights so only metadata is queried: no file content bytes are ever
/// read, and a reparse point is never resolved to its target.
#[cfg(unix)]
fn object_key_for(_path: &Path, md: &fs::Metadata) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    Some(format!("{}:{}", md.dev(), md.ino()))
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
fn object_key_for(path: &Path, md: &fs::Metadata) -> Option<String> {
    use std::os::windows::fs::OpenOptionsExt;

    if md.file_type().is_symlink() {
        return None;
    }
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    let file = fs::OpenOptions::new()
        .access_mode(0)
        .share_mode(7)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .ok()?;
    let info = winapi_util::file::information(&file).ok()?;
    let volume_serial_number = info.volume_serial_number().ntfs_u64()?;
    let file_index = info.file_index().ntfs_u64()?;
    Some(format!("{volume_serial_number}:{file_index}"))
}

#[cfg(not(any(unix, windows)))]
fn object_key_for(_path: &Path, _md: &fs::Metadata) -> Option<String> {
    None
}

/// Resolve contained identities for every entry under `root`.
///
/// The walk uses a recursive iterator over `fs::read_dir` and never opens or
/// follows symlinks: every stat is [`fs::symlink_metadata`] or
/// [`fs::DirEntry::file_type`], so [`PathIdentity::target_bytes_read`] stays
/// `0` for all entries, including links and out-of-root targets. Entries are
/// never overwritten: colliding raw paths all keep their own
/// [`PathIdentity`], and conflicts are recorded in
/// [`IdentityScanReport::collisions`].
///
/// Errors from reading the root itself propagate as `Err`; per-entry
/// stat/read errors are recorded as rejected entries instead of aborting the
/// scan.
pub fn resolve_contained_identities(
    root: &Path,
    case_policy: CasePolicy,
    unicode_policy: UnicodePolicy,
) -> std::io::Result<IdentityScanReport> {
    // The root must exist and be statable for lexical containment checks to
    // be meaningful; propagate that failure rather than guessing a base.
    let root_norm = strip_verbatim_prefix(&root.canonicalize()?);
    let raw_root_norm = if root.is_absolute() {
        lexically_normalize_abs(root).0
    } else {
        root_norm.clone()
    };

    let mut entries: Vec<PathIdentity> = Vec::new();
    let mut long_paths: Vec<String> = Vec::new();
    let mut object_groups: BTreeMap<String, Vec<String>> = BTreeMap::new();

    let ctx = WalkContext {
        root_norm: &root_norm,
        raw_root_norm: &raw_root_norm,
        case_policy,
    };

    walk_dir(
        &root_norm,
        &ctx,
        "",
        &mut entries,
        &mut long_paths,
        &mut object_groups,
    )?;

    // Sort entries by raw path for deterministic output.
    entries.sort_by(|a, b| a.raw_rel.cmp(&b.raw_rel));

    // Collect collision groups from all discovered raw paths.
    let raw_paths: Vec<String> = entries.iter().map(|e| e.raw_rel.clone()).collect();
    let collisions = detect_key_collisions(&raw_paths, case_policy, unicode_policy);

    let rejected: Vec<PathIdentity> = entries
        .iter()
        .filter(|e| e.status != IdentityStatus::Resolved)
        .cloned()
        .collect();

    let object_aliases: Vec<ObjectAliasGroup> = object_groups
        .into_iter()
        .filter(|(_, paths)| paths.len() > 1)
        .map(|(object_key, raw_paths)| ObjectAliasGroup {
            object_key,
            raw_paths,
        })
        .collect();

    Ok(IdentityScanReport {
        root: root.to_string_lossy().into_owned(),
        entries,
        collisions,
        rejected,
        object_aliases,
        long_paths,
    })
}

struct WalkContext<'a> {
    root_norm: &'a Path,
    raw_root_norm: &'a Path,
    case_policy: CasePolicy,
}

/// Recursively walk one directory level, appending identities to `entries`.
fn walk_dir(
    dir: &Path,
    ctx: &WalkContext<'_>,
    prefix: &str,
    entries: &mut Vec<PathIdentity>,
    long_paths: &mut Vec<String>,
    object_groups: &mut BTreeMap<String, Vec<String>>,
) -> std::io::Result<()> {
    let rd = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(_) => return Ok(()), // Unreadable directory: skip silently.
    };

    for entry in rd {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => continue,
        };

        let file_name = entry.file_name();
        let file_name_str = file_name.to_string_lossy().into_owned();
        let raw_rel = if prefix.is_empty() {
            file_name_str.clone()
        } else {
            format!("{}/{}", prefix, file_name_str)
        };

        // Long-path detection (Unicode scalar values, not bytes).
        if is_over_long_path_limit(&raw_rel) {
            long_paths.push(raw_rel.clone());
        }

        // Stat via symlink_metadata only: never follows the link.
        let md = match fs::symlink_metadata(entry.path()) {
            Ok(m) => m,
            Err(_) => {
                // Stat failed: record as rejected, do not abort the scan.
                let compare_key = compare_key_for(&raw_rel, ctx.case_policy);
                entries.push(PathIdentity {
                    raw_rel,
                    compare_key,
                    canonical_target: None,
                    object_key: None,
                    is_link: false,
                    target_bytes_read: 0,
                    status: IdentityStatus::Rejected(PathRejectionReason::UnreadableLink),
                });
                continue;
            }
        };

        let ft = entry.file_type().unwrap_or_else(|_| md.file_type());
        let is_link = ft.is_symlink();
        let is_dir = ft.is_dir();

        if is_link {
            // Lexically resolve the link target against the root without
            // ever opening the target. Target bytes are never read.
            let link_abs = entry.path();
            let mut chain: Vec<PathBuf> = Vec::new();
            let (target, rejection) =
                resolve_link_target(&link_abs, ctx.root_norm, ctx.raw_root_norm, &mut chain);
            let canonical_target = target.map(|p| p.to_string_lossy().into_owned());
            let status = match rejection {
                Some(r) => IdentityStatus::Rejected(r),
                None => IdentityStatus::Resolved,
            };
            let compare_key = compare_key_for(&raw_rel, ctx.case_policy);
            entries.push(PathIdentity {
                raw_rel,
                compare_key,
                canonical_target,
                object_key: None, // Links do not carry a file object key here.
                is_link: true,
                target_bytes_read: 0,
                status,
            });
            continue;
        }

        if is_dir {
            // Recurse into contained directories. Directory entries are not
            // emitted as identities; only files and links are.
            walk_dir(
                &entry.path(),
                ctx,
                &raw_rel,
                entries,
                long_paths,
                object_groups,
            )?;
            continue;
        }

        // Regular file (or other non-dir, non-link): compute the object key once.
        let object_key = object_key_for(&entry.path(), &md);
        if let Some(ref key) = object_key {
            object_groups
                .entry(key.clone())
                .or_default()
                .push(raw_rel.clone());
        }

        let compare_key = compare_key_for(&raw_rel, ctx.case_policy);
        entries.push(PathIdentity {
            raw_rel,
            compare_key,
            canonical_target: None,
            object_key,
            is_link: false,
            target_bytes_read: 0, // This layer never reads content.
            status: IdentityStatus::Resolved,
        });
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Create a fresh, uniquely named temp directory for one test.
    fn unique_test_dir(tag: &str) -> PathBuf {
        let mut dir = std::env::temp_dir();
        dir.push(format!(
            "diffspan_identity_test_{}_{}",
            tag,
            std::process::id()
        ));
        // Remove leftovers from previous runs, then start clean.
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn make_file(p: &Path, content: &str) {
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, content).unwrap();
    }

    /// Create a symlink, returning `false` when the platform refuses
    /// (Windows without developer mode / privileges). Tests skip in that case
    /// rather than fail spuriously.
    #[cfg(windows)]
    fn try_symlink(target: &Path, link: &Path) -> bool {
        let target_ft = match fs::symlink_metadata(target) {
            Ok(md) => md.file_type(),
            Err(_) => return false,
        };
        let res = if target_ft.is_dir() {
            std::os::windows::fs::symlink_dir(target, link)
        } else {
            std::os::windows::fs::symlink_file(target, link)
        };
        res.is_ok()
    }

    #[cfg(not(windows))]
    fn try_symlink(target: &Path, link: &Path) -> bool {
        std::os::unix::fs::symlink(target, link).is_ok()
    }

    #[test]
    fn case_collision_keeps_both_entries_without_overwrite() {
        let dir = unique_test_dir("case");
        // On case-insensitive filesystems (Windows default) these two names
        // would collide on disk, so the pair is only meaningful on
        // case-sensitive systems; still, the scan must never lose an entry.
        make_file(&dir.join("Foo.txt"), "content1");
        make_file(&dir.join("foo.txt"), "content2");

        let report = resolve_contained_identities(
            &dir,
            CasePolicy::PreserveInsensitiveKey,
            UnicodePolicy::ExactCodepoints,
        )
        .unwrap();

        // Both raw paths must be present — nothing overwritten.
        let raw_paths: Vec<&str> = report.entries.iter().map(|e| e.raw_rel.as_str()).collect();
        let has_foo = raw_paths.contains(&"Foo.txt");
        let has_foo_lower = raw_paths.contains(&"foo.txt");
        if has_foo && has_foo_lower {
            // Case-sensitive filesystem: both kept, one collision group.
            let case_col = report
                .collisions
                .iter()
                .find(|c| c.reason == PathRejectionReason::CaseCollision)
                .expect("expected CaseCollision");
            assert_eq!(case_col.raw_paths.len(), 2);
        } else {
            // Case-insensitive filesystem: one physical file, one entry,
            // no collision possible.
            assert_eq!(report.entries.len(), 1);
            assert!(report.collisions.is_empty());
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn case_collision_detected_in_isolation() {
        // Deterministic, filesystem-independent check of the collision
        // detector itself under the insensitive case policy.
        let paths: Vec<String> = vec![
            "Foo.txt".to_string(),
            "foo.txt".to_string(),
            "bar.txt".to_string(),
        ];
        let records = detect_key_collisions(
            &paths,
            CasePolicy::PreserveInsensitiveKey,
            UnicodePolicy::ExactCodepoints,
        );
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].reason, PathRejectionReason::CaseCollision);
        assert_eq!(records[0].compare_key, "foo.txt");
        assert_eq!(records[0].raw_paths.len(), 2);
    }

    #[test]
    fn combining_char_collision_detection() {
        let dir = unique_test_dir("unicode");
        // NFD form: e + combining acute accent.
        make_file(&dir.join("cafe\u{0301}.txt"), "nfd");
        // NFC form: precomposed e-acute.
        make_file(&dir.join("caf\u{00e9}.txt"), "nfc");

        let report = resolve_contained_identities(
            &dir,
            CasePolicy::Sensitive,
            UnicodePolicy::DetectNormalizedCollision,
        )
        .unwrap();

        // Always verify the deterministic detector regardless of whether the
        // host filesystem (e.g. macOS APFS) folds NFC/NFD onto one physical file.
        let isolated = detect_key_collisions(
            &[
                "cafe\u{0301}.txt".to_string(),
                "caf\u{00e9}.txt".to_string(),
            ],
            CasePolicy::Sensitive,
            UnicodePolicy::DetectNormalizedCollision,
        );
        let isolated_norm = isolated
            .iter()
            .find(|c| c.reason == PathRejectionReason::NormalizedCollision)
            .expect("expected isolated NormalizedCollision");
        assert_eq!(isolated_norm.raw_paths.len(), 2);

        if report.entries.len() == 2 {
            // Normalization-preserving filesystem (Linux/Windows): both entries
            // kept and collision flagged, never collapsed.
            let norm_col = report
                .collisions
                .iter()
                .find(|c| c.reason == PathRejectionReason::NormalizedCollision)
                .expect("expected NormalizedCollision");
            assert_eq!(norm_col.raw_paths.len(), 2);
        } else {
            // Normalization-insensitive filesystem (macOS APFS/HFS+): one
            // physical file on disk, one entry, no collision possible.
            assert_eq!(report.entries.len(), 1);
            assert!(report.collisions.is_empty());
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn exact_codepoints_policy_reports_no_collision() {
        let dir = unique_test_dir("unicode_exact");
        make_file(&dir.join("cafe\u{0301}.txt"), "nfd");
        make_file(&dir.join("caf\u{00e9}.txt"), "nfc");

        let report = resolve_contained_identities(
            &dir,
            CasePolicy::Sensitive,
            UnicodePolicy::ExactCodepoints,
        )
        .unwrap();

        let isolated = detect_key_collisions(
            &[
                "cafe\u{0301}.txt".to_string(),
                "caf\u{00e9}.txt".to_string(),
            ],
            CasePolicy::Sensitive,
            UnicodePolicy::ExactCodepoints,
        );
        assert!(isolated
            .iter()
            .all(|c| c.reason != PathRejectionReason::NormalizedCollision));

        assert!(
            matches!(report.entries.len(), 1 | 2),
            "expected 1 (normalization-insensitive FS) or 2 entries, got {}",
            report.entries.len()
        );
        assert!(report
            .collisions
            .iter()
            .all(|c| c.reason != PathRejectionReason::NormalizedCollision));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn long_path_detected_but_kept() {
        let dir = unique_test_dir("longpath");
        // Build a nested raw path whose total length exceeds the limit, so
        // detection is exercised through the resolver, not just the helper.
        let long_name = format!("{}.txt", "x".repeat(MAX_REL_PATH_CHARS));
        let nested = dir.join("sub").join(&long_name);
        make_file(&nested, "long");

        let report = resolve_contained_identities(
            &dir,
            CasePolicy::Sensitive,
            UnicodePolicy::ExactCodepoints,
        )
        .unwrap();

        let expected_rel = format!("sub/{}", long_name);
        assert!(
            report.long_paths.contains(&expected_rel),
            "expected {} in long_paths",
            expected_rel
        );
        // Detection only: the entry is still present in entries.
        assert!(report.entries.iter().any(|e| e.raw_rel == expected_rel));
        // Status stays Resolved: overlong is reported, not rejected.
        let entry = report
            .entries
            .iter()
            .find(|e| e.raw_rel == expected_rel)
            .unwrap();
        assert_eq!(entry.status, IdentityStatus::Resolved);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn long_path_limit_boundary() {
        assert!(!is_over_long_path_limit(&"a".repeat(MAX_REL_PATH_CHARS)));
        assert!(is_over_long_path_limit(&"a".repeat(MAX_REL_PATH_CHARS + 1)));
    }

    #[test]
    fn out_of_root_link_has_zero_target_bytes() {
        let dir = unique_test_dir("outside");
        let outside = unique_test_dir("outside_target");
        make_file(&outside.join("secret.txt"), "secret");
        let link = dir.join("escape.txt");
        if !try_symlink(&outside.join("secret.txt"), &link) {
            let _ = fs::remove_dir_all(&dir);
            let _ = fs::remove_dir_all(&outside);
            return; // Symlinks unavailable on this platform: skip.
        }

        let report = resolve_contained_identities(
            &dir,
            CasePolicy::Sensitive,
            UnicodePolicy::ExactCodepoints,
        )
        .unwrap();

        let entry = report
            .entries
            .iter()
            .find(|e| e.raw_rel == "escape.txt")
            .expect("escape.txt entry missing");
        assert!(entry.is_link);
        assert_eq!(
            entry.target_bytes_read, 0,
            "must never read target bytes for links"
        );
        assert_eq!(
            entry.status,
            IdentityStatus::Rejected(PathRejectionReason::OutsideRoot)
        );

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn cycle_link_rejected() {
        let dir = unique_test_dir("cycle");
        // a -> b, b -> a: a two-link cycle inside the root.
        let a = dir.join("a");
        let b = dir.join("b");
        if !try_symlink(&b, &a) || !try_symlink(&a, &b) {
            let _ = fs::remove_dir_all(&dir);
            return; // Symlinks unavailable: skip.
        }

        let report = resolve_contained_identities(
            &dir,
            CasePolicy::Sensitive,
            UnicodePolicy::ExactCodepoints,
        )
        .unwrap();

        let link_entries: Vec<&PathIdentity> =
            report.entries.iter().filter(|e| e.is_link).collect();
        assert!(!link_entries.is_empty());
        for e in &link_entries {
            assert_eq!(
                e.status,
                IdentityStatus::Rejected(PathRejectionReason::SymlinkLoop),
                "cycle link {} should be rejected as SymlinkLoop",
                e.raw_rel
            );
            assert_eq!(e.target_bytes_read, 0);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn contained_link_resolves_with_zero_bytes() {
        let dir = unique_test_dir("contained_link");
        make_file(&dir.join("real.txt"), "hello");
        let link = dir.join("alias.txt");
        if !try_symlink(&dir.join("real.txt"), &link) {
            let _ = fs::remove_dir_all(&dir);
            return; // Symlinks unavailable: skip.
        }

        let report = resolve_contained_identities(
            &dir,
            CasePolicy::Sensitive,
            UnicodePolicy::ExactCodepoints,
        )
        .unwrap();

        let entry = report
            .entries
            .iter()
            .find(|e| e.raw_rel == "alias.txt")
            .expect("alias.txt entry missing");
        assert!(entry.is_link);
        assert_eq!(entry.target_bytes_read, 0);
        assert_eq!(entry.status, IdentityStatus::Resolved);
        // canonical_target is a lexical join, recorded but never followed.
        assert!(entry.canonical_target.is_some());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn nfd_fold_key_decomposes_latin_accents() {
        // Precomposed e-acute folds to e + combining acute.
        assert_eq!(nfd_fold_key("caf\u{00e9}"), "cafe\u{0301}");
        // NFD form passes through unchanged; the two must match.
        assert_eq!(nfd_fold_key("cafe\u{0301}"), "cafe\u{0301}");
        assert_eq!(nfd_fold_key("caf\u{00e9}"), nfd_fold_key("cafe\u{0301}"));
        // Non-table characters pass through untouched.
        assert_eq!(nfd_fold_key("plain.txt"), "plain.txt");
    }

    #[test]
    fn lexically_normalize_abs_handles_dot_and_parent_segments() {
        let (norm, err) = lexically_normalize_abs(Path::new("/tmp/root/sub/../file.txt"));
        assert_eq!(err, None);
        assert_eq!(norm, PathBuf::from("/tmp/root/file.txt"));

        let (_, esc_err) = lexically_normalize_abs(Path::new("/tmp/../../outside"));
        assert_eq!(esc_err, Some(PathRejectionReason::OutsideRoot));

        let (_, rel_err) = lexically_normalize_abs(Path::new("relative/only.txt"));
        assert_eq!(rel_err, Some(PathRejectionReason::InvalidComponent));
    }

    #[test]
    fn compare_key_policies() {
        assert_eq!(compare_key_for("Foo.txt", CasePolicy::Sensitive), "Foo.txt");
        assert_eq!(
            compare_key_for("Foo.TXT", CasePolicy::PreserveInsensitiveKey),
            "foo.txt"
        );
    }

    #[test]
    fn nfd_fold_key_collides_hangul_syllable_with_decomposed_jamo() {
        let paths = vec![
            "\u{AC00}.txt".to_string(),
            "\u{1100}\u{1161}.txt".to_string(),
        ];
        let records = detect_key_collisions(
            &paths,
            CasePolicy::Sensitive,
            UnicodePolicy::DetectNormalizedCollision,
        );
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].reason, PathRejectionReason::NormalizedCollision);
        assert_eq!(records[0].raw_paths.len(), 2);
        assert_eq!(nfd_fold_key("\u{AC00}.txt"), "\u{1100}\u{1161}.txt");
    }

    #[test]
    fn nfd_fold_key_collides_voiced_kana_with_base_dakuten() {
        let paths = vec![
            "\u{304C}.txt".to_string(),
            "\u{304B}\u{3099}.txt".to_string(),
        ];
        let records = detect_key_collisions(
            &paths,
            CasePolicy::Sensitive,
            UnicodePolicy::DetectNormalizedCollision,
        );
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].reason, PathRejectionReason::NormalizedCollision);
        assert_eq!(records[0].raw_paths.len(), 2);
        assert_eq!(nfd_fold_key("\u{304C}.txt"), "\u{304B}\u{3099}.txt");
    }

    #[test]
    fn nfd_fold_key_collides_cyrillic_and_latin_nfc_nfd() {
        // Cyrillic short I: U+0419 vs U+0418 + U+0306.
        let cyrillic = vec![
            "\u{0419}.txt".to_string(),
            "\u{0418}\u{0306}.txt".to_string(),
        ];
        let records = detect_key_collisions(
            &cyrillic,
            CasePolicy::Sensitive,
            UnicodePolicy::DetectNormalizedCollision,
        );
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].reason, PathRejectionReason::NormalizedCollision);
        assert_eq!(records[0].raw_paths.len(), 2);

        // Latin U-diaeresis: U+00DC vs U + U+0308.
        let latin = vec![
            "\u{00DC}bung.txt".to_string(),
            "U\u{0308}bung.txt".to_string(),
        ];
        let records = detect_key_collisions(
            &latin,
            CasePolicy::Sensitive,
            UnicodePolicy::DetectNormalizedCollision,
        );
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].reason, PathRejectionReason::NormalizedCollision);
        assert_eq!(records[0].raw_paths.len(), 2);

        // Latin e-acute: precomposed vs base + combining acute.
        let accented = vec!["caf\u{00E9}".to_string(), "cafe\u{0301}".to_string()];
        let records = detect_key_collisions(
            &accented,
            CasePolicy::Sensitive,
            UnicodePolicy::DetectNormalizedCollision,
        );
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].reason, PathRejectionReason::NormalizedCollision);
        assert_eq!(records[0].raw_paths.len(), 2);
    }

    #[test]
    fn ascii_case_difference_is_not_a_normalized_collision() {
        // Under CasePolicy::Sensitive, pure ASCII case differences must NOT
        // be reported as NormalizedCollision: nfd_fold_key preserves case.
        let paths = vec!["Readme.txt".to_string(), "readme.txt".to_string()];
        let records = detect_key_collisions(
            &paths,
            CasePolicy::Sensitive,
            UnicodePolicy::DetectNormalizedCollision,
        );
        assert!(
            records
                .iter()
                .all(|r| r.reason != PathRejectionReason::NormalizedCollision),
            "ASCII case difference must not be treated as normalized collision"
        );
        assert!(records.is_empty());
        assert_ne!(nfd_fold_key("Readme.txt"), nfd_fold_key("readme.txt"));

        // With case-insensitive keys, the same pair is a CaseCollision only,
        // keeping the two policy spaces orthogonal.
        let records = detect_key_collisions(
            &paths,
            CasePolicy::PreserveInsensitiveKey,
            UnicodePolicy::DetectNormalizedCollision,
        );
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].reason, PathRejectionReason::CaseCollision);
    }
}
