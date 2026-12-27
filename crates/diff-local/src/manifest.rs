//! Deterministic directory snapshot manifests with drift detection.
//!
//! A [`DirectoryManifest`] records the shape of a directory tree: every
//! regular file is hashed with [`ContentRevision::of_bytes`], empty
//! directories are recorded as [`ContentStrength::EmptyDirectory`], and
//! symlinks/hidden entries excluded by [`ManifestRules`] appear as
//! [`ManifestEntryKind::Excluded`]. Entries that cannot be read appear as
//! [`ManifestEntryKind::Unreadable`], which is deliberately distinct from an
//! empty directory.
//!
//! Determinism is enforced by [`canonical_manifest_digest`]: entries are
//! sorted by `(rel_path, kind)` before hashing, and all rule fields are
//! length-prefixed into the digest input, so the enumeration order returned
//! by the operating system can never change a manifest digest.
//!
//! Filesystem consistency is reported through [`ConsistencyProof`]. Neither
//! POSIX nor Windows offers a cross-tree atomic snapshot, so a clean scan
//! yields [`ConsistencyProof::NoGlobalAtomicGuarantee`] unless observed
//! stamp drift (replace-save, rename, mid-enumeration insert/remove,
//! permission change) upgrades it to [`ConsistencyProof::DriftDetected`].
//!
//! Crucially, a manifest never contains original file contents and never
//! restores files; [`manifest_can_claim_identical`] therefore refuses to
//! claim identity whenever either side is drifted, incomplete, unreadable,
//! or backed only by [`ContentStrength::MetadataHint`].

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use diff_core::ContentRevision;
use serde::{Deserialize, Serialize};

/// Version tag of the manifest serialization/digest format.
pub const MANIFEST_FORMAT_VERSION: u32 = 1;

/// Note recorded on a clean scan: no global atomic snapshot exists.
const NO_ATOMIC_NOTE: &str = "POSIX/Windows filesystem lacks cross-tree atomic snapshot";

/// Rules governing how a directory tree is scanned and recorded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestRules {
    /// Whether dot-prefixed (hidden) files and directories are recorded.
    pub include_hidden: bool,
    /// Whether symlinks are followed and recorded (default: not followed).
    pub follow_symlinks: bool,
    /// Largest regular file, in bytes, whose full contents are hashed.
    pub max_bytes_per_file: u64,
}

impl Default for ManifestRules {
    /// Hidden entries excluded, symlinks not followed, 64 MiB per file.
    fn default() -> Self {
        Self {
            include_hidden: false,
            follow_symlinks: false,
            max_bytes_per_file: 64 * 1024 * 1024,
        }
    }
}

/// What kind of filesystem object a [`ManifestEntry`] describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ManifestEntryKind {
    /// A regular file that was read and hashed (or size-hinted).
    File,
    /// A directory that could be listed.
    Directory,
    /// An entry skipped by [`ManifestRules`] (hidden, symlink, non-regular).
    Excluded,
    /// An entry whose metadata or contents could not be read.
    Unreadable,
    /// A planned entry that was never reached because scanning stopped.
    Cancelled,
}

/// How much evidence backs a [`ManifestEntry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ContentStrength {
    /// Full contents were read and hashed.
    StrongContentHash,
    /// Only size/metadata is known (file exceeded the byte budget).
    MetadataHint,
    /// A directory that listed cleanly and contained nothing.
    EmptyDirectory,
    /// No content evidence (plain directories, exclusions, errors).
    None,
}

/// One recorded object in a directory snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestEntry {
    /// Slash-separated path relative to the scan root (`.` for the root).
    pub rel_path: String,
    /// What kind of object this entry describes.
    pub kind: ManifestEntryKind,
    /// File size in bytes when known.
    pub size_bytes: Option<u64>,
    /// Content revision of the file contents when fully hashed.
    pub content_revision: Option<ContentRevision>,
    /// How much evidence backs this entry.
    pub strength: ContentStrength,
    /// Why the entry is excluded, unreadable, or truncated, if applicable.
    pub error_reason: Option<String>,
}

/// A pre-read/post-read metadata stamp used to detect drift.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowStamp {
    /// File size observed for the stamp.
    pub len: u64,
    /// Modification time as `(unix seconds, subsec nanos)` when available.
    pub modified_unix_nanos: Option<(i64, u32)>,
}

/// What a manifest can honestly say about tree consistency.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConsistencyProof {
    /// Before and after stamp windows are identical.
    UnchangedWindow,
    /// Stamp drift was observed; these paths changed during the scan.
    DriftDetected {
        /// Slash-separated relative paths whose stamps or presence changed.
        drifted_paths: Vec<String>,
    },
    /// The scan completed but no atomic cross-tree guarantee is possible.
    NoGlobalAtomicGuarantee {
        /// Explanation of the missing global guarantee.
        note: String,
    },
}

/// A deterministic snapshot manifest for one directory tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryManifest {
    /// Serialization/digest format version ([`MANIFEST_FORMAT_VERSION`]).
    pub format_version: u32,
    /// Human-readable label of the scanned root (its path as seen).
    pub root_label: String,
    /// Rules that produced this manifest.
    pub rules: ManifestRules,
    /// All recorded entries, sorted by `rel_path`.
    pub entries: Vec<ManifestEntry>,
    /// Canonical digest of format version, rules, and entries.
    pub digest: ContentRevision,
    /// Consistency evidence gathered during the scan.
    pub consistency: ConsistencyProof,
    /// True when some file exceeded the byte budget and was not fully hashed.
    pub truncated_or_incomplete: bool,
}

/// Stable numeric tag for an entry kind (used inside digest encodings).
fn kind_tag(kind: &ManifestEntryKind) -> u8 {
    match kind {
        ManifestEntryKind::File => 0,
        ManifestEntryKind::Directory => 1,
        ManifestEntryKind::Excluded => 2,
        ManifestEntryKind::Unreadable => 3,
        ManifestEntryKind::Cancelled => 4,
    }
}

/// Stable numeric tag for a content strength.
fn strength_tag(strength: &ContentStrength) -> u8 {
    match strength {
        ContentStrength::StrongContentHash => 0,
        ContentStrength::MetadataHint => 1,
        ContentStrength::EmptyDirectory => 2,
        ContentStrength::None => 3,
    }
}

/// Append `bytes` preceded by its little-endian `u64` length.
fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    out.extend_from_slice(bytes);
}

/// Append a `bool` as a single distinguishing byte.
fn push_bool(out: &mut Vec<u8>, value: bool) {
    out.push(u8::from(value));
}

/// Compute the canonical manifest digest.
///
/// Entries are sorted by `(rel_path, kind)` so enumeration permutation order
/// never changes the result. All rule fields are length-prefixed into the
/// hashed input, so changing any rule, path, kind, size, content revision,
/// strength, or error reason mutates the digest.
pub fn canonical_manifest_digest(
    format_version: u32,
    rules: &ManifestRules,
    entries: &[ManifestEntry],
) -> ContentRevision {
    let mut sorted = entries.to_vec();
    sorted.sort_by(|a, b| (&a.rel_path, kind_tag(&a.kind)).cmp(&(&b.rel_path, kind_tag(&b.kind))));

    let mut buf = Vec::new();
    buf.extend_from_slice(b"DSPMNFT1");
    buf.extend_from_slice(&format_version.to_le_bytes());
    push_bool(&mut buf, rules.include_hidden);
    push_bool(&mut buf, rules.follow_symlinks);
    buf.extend_from_slice(&rules.max_bytes_per_file.to_le_bytes());
    buf.extend_from_slice(&(sorted.len() as u64).to_le_bytes());
    for entry in &sorted {
        push_len_prefixed(&mut buf, entry.rel_path.as_bytes());
        buf.push(kind_tag(&entry.kind));
        match entry.size_bytes {
            Some(size) => {
                buf.push(1);
                buf.extend_from_slice(&size.to_le_bytes());
            }
            None => buf.push(0),
        }
        match &entry.content_revision {
            Some(revision) => {
                buf.push(1);
                push_len_prefixed(&mut buf, revision.to_string().as_bytes());
            }
            None => buf.push(0),
        }
        buf.push(strength_tag(&entry.strength));
        match &entry.error_reason {
            Some(reason) => {
                buf.push(1);
                push_len_prefixed(&mut buf, reason.as_bytes());
            }
            None => buf.push(0),
        }
    }
    ContentRevision::of_bytes(&buf)
}

/// Read the `(len, mtime)` stamp of `path`, following symlinks.
fn stamp_of(path: &Path) -> Option<WindowStamp> {
    let meta = fs::metadata(path).ok()?;
    if crate::is_cloud_placeholder(&meta) {
        return None;
    }
    let modified = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| (d.as_secs() as i64, d.subsec_nanos()));
    Some(WindowStamp {
        len: meta.len(),
        modified_unix_nanos: modified,
    })
}

/// Relative-path key used in stamp windows and entries (`.` for the root).
fn rel_key(rel: &str) -> String {
    if rel.is_empty() {
        ".".to_string()
    } else {
        rel.to_string()
    }
}

/// Build an entry for an object that could not be inspected.
fn unreadable_entry(rel: String, err: &std::io::Error) -> ManifestEntry {
    ManifestEntry {
        rel_path: rel,
        kind: ManifestEntryKind::Unreadable,
        size_bytes: None,
        content_revision: None,
        strength: ContentStrength::None,
        error_reason: Some(err.to_string()),
    }
}

/// Build an entry for an object skipped by the rules.
fn excluded_entry(rel: String, reason: &str) -> ManifestEntry {
    ManifestEntry {
        rel_path: rel,
        kind: ManifestEntryKind::Excluded,
        size_bytes: None,
        content_revision: None,
        strength: ContentStrength::None,
        error_reason: Some(reason.to_string()),
    }
}

/// Mutable state shared across the traversal of one scan.
struct ScanState<'a> {
    rules: &'a ManifestRules,
    drift: BTreeSet<String>,
    stamps: Vec<(String, WindowStamp)>,
    truncated: bool,
}

/// Walk `root` and collect `(rel_path, stamp)` pairs without reading contents.
fn collect_stamps(root: &Path, rules: &ManifestRules) -> Vec<(String, WindowStamp)> {
    let mut out = Vec::new();
    let mut stack = vec![(root.to_path_buf(), String::new())];
    while let Some((dir, rel)) = stack.pop() {
        if let Some(stamp) = stamp_of(&dir) {
            out.push((rel_key(&rel), stamp));
        }
        let read_dir = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(_) => continue,
        };
        for child in read_dir.flatten() {
            let name = child.file_name().to_string_lossy().into_owned();
            if !rules.include_hidden && name.starts_with('.') {
                continue;
            }
            let child_rel = if rel.is_empty() {
                name.clone()
            } else {
                format!("{}/{}", rel, name)
            };
            let child_path = child.path();
            let meta = if rules.follow_symlinks {
                fs::metadata(&child_path)
            } else {
                fs::symlink_metadata(&child_path)
            };
            match meta {
                Ok(meta) if meta.is_dir() => stack.push((child_path, child_rel)),
                Ok(_) => {
                    if let Some(stamp) = stamp_of(&child_path) {
                        out.push((child_rel, stamp));
                    }
                }
                Err(_) => {}
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

/// Build a deterministic snapshot manifest for the directory tree at `root`.
///
/// Regular files are read up to `rules.max_bytes_per_file` and hashed with
/// [`ContentRevision::of_bytes`]; oversize files degrade to
/// [`ContentStrength::MetadataHint`] and set `truncated_or_incomplete`.
/// Empty directories, excluded entries, and unreadable objects are recorded
/// distinctly. Pre-read and post-read stamps plus a second listing pass feed
/// [`check_window_drift`], surfacing replace-save, rename, mid-enumeration
/// insert/remove, and permission-change drift as
/// [`ConsistencyProof::DriftDetected`].
pub fn build_manifest_from_scan(
    root: &Path,
    rules: &ManifestRules,
) -> std::io::Result<DirectoryManifest> {
    let root_label = root.to_string_lossy().into_owned();
    fs::metadata(root)?; // fail fast if the root itself is unreachable

    let mut state = ScanState {
        rules,
        drift: BTreeSet::new(),
        stamps: Vec::new(),
        truncated: false,
    };
    let mut entries: Vec<ManifestEntry> = Vec::new();
    let mut stack = vec![(root.to_path_buf(), String::new())];

    while let Some((dir, rel)) = stack.pop() {
        if let Some(stamp) = stamp_of(&dir) {
            state.stamps.push((rel_key(&rel), stamp));
        }
        let read_dir = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(err) => {
                entries.push(unreadable_entry(rel_key(&rel), &err));
                continue;
            }
        };

        let mut child_entries: Vec<ManifestEntry> = Vec::new();
        let mut subdirs: Vec<(PathBuf, String)> = Vec::new();
        for child in read_dir.flatten() {
            let name = child.file_name().to_string_lossy().into_owned();
            if !rules.include_hidden && name.starts_with('.') {
                child_entries.push(excluded_entry(
                    if rel.is_empty() {
                        name.clone()
                    } else {
                        format!("{}/{}", rel, name)
                    },
                    "hidden entry excluded by rules",
                ));
                continue;
            }
            let child_rel = if rel.is_empty() {
                name.clone()
            } else {
                format!("{}/{}", rel, name)
            };
            let child_path = child.path();
            let meta = if rules.follow_symlinks {
                fs::metadata(&child_path)
            } else {
                fs::symlink_metadata(&child_path)
            };
            match meta {
                Err(err) => child_entries.push(unreadable_entry(child_rel, &err)),
                Ok(meta) => {
                    if meta.file_type().is_symlink() && !rules.follow_symlinks {
                        child_entries.push(excluded_entry(child_rel, "symlink excluded by rules"));
                        continue;
                    }
                    if !meta.is_dir() && crate::is_cloud_placeholder(&meta) {
                        child_entries.push(excluded_entry(
                            child_rel,
                            "cloud placeholder excluded to avoid hydration",
                        ));
                        continue;
                    }
                    if meta.is_dir() {
                        subdirs.push((child.path(), child_rel));
                    } else if meta.is_file() {
                        child_entries.push(hash_file(
                            &mut state,
                            child_rel,
                            &child.path(),
                            meta.len(),
                        ));
                    } else {
                        child_entries
                            .push(excluded_entry(child_rel, "non-regular filesystem entry"));
                    }
                }
            }
        }

        let has_no_children = child_entries.is_empty();
        entries.extend(child_entries);
        let strength = if has_no_children && subdirs.is_empty() {
            ContentStrength::EmptyDirectory
        } else {
            ContentStrength::None
        };
        entries.push(ManifestEntry {
            rel_path: rel_key(&rel),
            kind: ManifestEntryKind::Directory,
            size_bytes: None,
            content_revision: None,
            strength,
            error_reason: None,
        });
        stack.extend(subdirs);
    }

    // Second listing pass: compare the before-window with a fresh window.
    let after_stamps = collect_stamps(root, rules);
    let window = check_window_drift(&state.stamps, &after_stamps);
    if let ConsistencyProof::DriftDetected { drifted_paths } = &window {
        state.drift.extend(drifted_paths.iter().cloned());
    }

    let consistency = if state.drift.is_empty() {
        ConsistencyProof::NoGlobalAtomicGuarantee {
            note: NO_ATOMIC_NOTE.to_string(),
        }
    } else {
        ConsistencyProof::DriftDetected {
            drifted_paths: state.drift.into_iter().collect(),
        }
    };

    entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    let digest = canonical_manifest_digest(MANIFEST_FORMAT_VERSION, rules, &entries);

    Ok(DirectoryManifest {
        format_version: MANIFEST_FORMAT_VERSION,
        root_label,
        rules: rules.clone(),
        entries,
        digest,
        consistency,
        truncated_or_incomplete: state.truncated,
    })
}

/// Read and hash one regular file, recording stamp drift around the read.
fn hash_file(state: &mut ScanState, rel: String, path: &Path, pre_size: u64) -> ManifestEntry {
    let before = stamp_of(path);
    if let Some(stamp) = before {
        state.stamps.push((rel_key(&rel), stamp));
    }

    let entry = if pre_size > state.rules.max_bytes_per_file {
        state.truncated = true;
        ManifestEntry {
            rel_path: rel.clone(),
            kind: ManifestEntryKind::File,
            size_bytes: Some(pre_size),
            content_revision: None,
            strength: ContentStrength::MetadataHint,
            error_reason: Some(format!(
                "file exceeds max_bytes_per_file ({})",
                state.rules.max_bytes_per_file
            )),
        }
    } else {
        match fs::read(path) {
            Err(err) => unreadable_entry(rel.clone(), &err),
            Ok(bytes) => {
                if bytes.len() as u64 > state.rules.max_bytes_per_file {
                    state.truncated = true;
                    ManifestEntry {
                        rel_path: rel.clone(),
                        kind: ManifestEntryKind::File,
                        size_bytes: Some(bytes.len() as u64),
                        content_revision: None,
                        strength: ContentStrength::MetadataHint,
                        error_reason: Some(
                            "file grew beyond max_bytes_per_file during read".to_string(),
                        ),
                    }
                } else {
                    ManifestEntry {
                        rel_path: rel.clone(),
                        kind: ManifestEntryKind::File,
                        size_bytes: Some(bytes.len() as u64),
                        content_revision: Some(ContentRevision::of_bytes(&bytes)),
                        strength: ContentStrength::StrongContentHash,
                        error_reason: None,
                    }
                }
            }
        }
    };

    // Post-read stamp: a replace-save or permission swap shows up here.
    let after = stamp_of(path);
    if before.is_none() != after.is_none() {
        state.drift.insert(rel.clone());
    } else if let (Some(b), Some(a)) = (before.as_ref(), after.as_ref()) {
        if b != a {
            state.drift.insert(rel.clone());
        }
    }
    entry
}

/// Compare two `(rel_path, WindowStamp)` windows and flag drift.
///
/// Renamed paths (removal plus insertion), mid-enumeration inserts, removals,
/// and size-or-mtime changes (replace-save, permission change) are all
/// reported as [`ConsistencyProof::DriftDetected`]. Identical windows yield
/// [`ConsistencyProof::UnchangedWindow`].
pub fn check_window_drift(
    before: &[(String, WindowStamp)],
    after: &[(String, WindowStamp)],
) -> ConsistencyProof {
    let before_map: HashMap<&str, &WindowStamp> =
        before.iter().map(|(p, s)| (p.as_str(), s)).collect();
    let after_map: HashMap<&str, &WindowStamp> =
        after.iter().map(|(p, s)| (p.as_str(), s)).collect();

    let mut drifted: BTreeSet<String> = BTreeSet::new();
    for (path, stamp) in before {
        match after_map.get(path.as_str()) {
            None => {
                drifted.insert(path.clone());
            }
            Some(other) if *other != stamp => {
                drifted.insert(path.clone());
            }
            Some(_) => {}
        }
    }
    for path in after_map.keys() {
        if !before_map.contains_key(*path) {
            drifted.insert((*path).to_string());
        }
    }

    if drifted.is_empty() {
        ConsistencyProof::UnchangedWindow
    } else {
        ConsistencyProof::DriftDetected {
            drifted_paths: drifted.into_iter().collect(),
        }
    }
}

/// Whether two manifests may jointly claim their trees are identical.
///
/// A manifest never contains original file contents and never restores
/// files, so identity claims are only ever permitted when *both* sides are
/// fully strong: not truncated or incomplete, no
/// [`ManifestEntryKind::Unreadable`] or [`ManifestEntryKind::Cancelled`]
/// entries, no weak [`ContentStrength::MetadataHint`] entries, and no
/// [`ConsistencyProof::DriftDetected`] evidence. Otherwise the result is
/// `false`, and even when permitted, the canonical digests must match.
pub fn manifest_can_claim_identical(left: &DirectoryManifest, right: &DirectoryManifest) -> bool {
    fn disqualified(manifest: &DirectoryManifest) -> bool {
        manifest.truncated_or_incomplete
            || matches!(manifest.consistency, ConsistencyProof::DriftDetected { .. })
            || manifest.entries.iter().any(|entry| {
                matches!(
                    entry.kind,
                    ManifestEntryKind::Unreadable | ManifestEntryKind::Cancelled
                ) || entry.strength == ContentStrength::MetadataHint
            })
    }
    if disqualified(left) || disqualified(right) {
        return false;
    }
    left.digest == right.digest
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic xorshift RNG so shuffle tests are reproducible.
    struct XorShift(u64);

    impl XorShift {
        fn new(seed: u64) -> Self {
            Self(if seed == 0 {
                0x1234_5678_9ABC_DEF0
            } else {
                seed
            })
        }

        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }

        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    fn plain_entry(rel: &str, kind: ManifestEntryKind, strength: ContentStrength) -> ManifestEntry {
        ManifestEntry {
            rel_path: rel.to_string(),
            kind,
            size_bytes: None,
            content_revision: None,
            strength,
            error_reason: None,
        }
    }

    fn hash_entry(rel: &str, bytes: &[u8]) -> ManifestEntry {
        ManifestEntry {
            rel_path: rel.to_string(),
            kind: ManifestEntryKind::File,
            size_bytes: Some(bytes.len() as u64),
            content_revision: Some(ContentRevision::of_bytes(bytes)),
            strength: ContentStrength::StrongContentHash,
            error_reason: None,
        }
    }

    fn sample_entries() -> Vec<ManifestEntry> {
        vec![
            plain_entry(".", ManifestEntryKind::Directory, ContentStrength::None),
            plain_entry(
                "empty_dir",
                ManifestEntryKind::Directory,
                ContentStrength::EmptyDirectory,
            ),
            plain_entry(
                "locked",
                ManifestEntryKind::Unreadable,
                ContentStrength::None,
            ),
            plain_entry("link", ManifestEntryKind::Excluded, ContentStrength::None),
            hash_entry("alpha.txt", b"alpha"),
            hash_entry("beta/gamma.bin", b"gamma-bytes"),
            hash_entry("delta.log", b""),
            plain_entry(
                "big.dat",
                ManifestEntryKind::File,
                ContentStrength::MetadataHint,
            ),
        ]
    }

    fn shuffle(entries: &mut [ManifestEntry], rng: &mut XorShift) {
        for i in (1..entries.len()).rev() {
            let j = rng.below(i + 1);
            entries.swap(i, j);
        }
    }

    fn clean_manifest() -> DirectoryManifest {
        let rules = ManifestRules::default();
        let entries = vec![hash_entry("a.txt", b"one"), hash_entry("b/c.txt", b"two")];
        let digest = canonical_manifest_digest(MANIFEST_FORMAT_VERSION, &rules, &entries);
        DirectoryManifest {
            format_version: MANIFEST_FORMAT_VERSION,
            root_label: "virtual".to_string(),
            rules,
            entries,
            digest,
            consistency: ConsistencyProof::NoGlobalAtomicGuarantee {
                note: NO_ATOMIC_NOTE.to_string(),
            },
            truncated_or_incomplete: false,
        }
    }

    fn stamp(len: u64, mtime: Option<(i64, u32)>) -> WindowStamp {
        WindowStamp {
            len,
            modified_unix_nanos: mtime,
        }
    }

    fn temp_tree(name: &str) -> PathBuf {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "diffspan_manifest_test_{}_{}",
            std::process::id(),
            name
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp tree");
        path
    }

    #[test]
    fn digest_is_permutation_invariant_across_20_shuffles() {
        let rules = ManifestRules::default();
        let canonical =
            canonical_manifest_digest(MANIFEST_FORMAT_VERSION, &rules, &sample_entries());
        let mut rng = XorShift::new(0x9E37_79B9_7F4A_7C15);
        for _ in 0..20 {
            let mut shuffled = sample_entries();
            shuffle(&mut shuffled, &mut rng);
            let digest = canonical_manifest_digest(MANIFEST_FORMAT_VERSION, &rules, &shuffled);
            assert_eq!(digest, canonical, "enumeration order leaked into digest");
        }
    }

    #[test]
    fn distinct_shapes_and_mutations_change_the_digest() {
        let rules = ManifestRules::default();
        let empty_dir = plain_entry(
            "d",
            ManifestEntryKind::Directory,
            ContentStrength::EmptyDirectory,
        );
        let unreadable = plain_entry("d", ManifestEntryKind::Unreadable, ContentStrength::None);
        let d_empty = canonical_manifest_digest(MANIFEST_FORMAT_VERSION, &rules, &[empty_dir]);
        let d_unreadable =
            canonical_manifest_digest(MANIFEST_FORMAT_VERSION, &rules, &[unreadable]);
        assert_ne!(
            d_empty, d_unreadable,
            "empty dir and unreadable must differ"
        );

        let base = canonical_manifest_digest(MANIFEST_FORMAT_VERSION, &rules, &sample_entries());

        // Rule mutation.
        let other_rules = ManifestRules {
            include_hidden: true,
            ..ManifestRules::default()
        };
        let d_rules =
            canonical_manifest_digest(MANIFEST_FORMAT_VERSION, &other_rules, &sample_entries());
        assert_ne!(d_rules, base, "rules must be part of the digest");

        // Path mutation.
        let mut renamed = sample_entries();
        renamed[4].rel_path = "renamed.txt".to_string();
        let d_path = canonical_manifest_digest(MANIFEST_FORMAT_VERSION, &rules, &renamed);
        assert_ne!(d_path, base, "rel_path mutation must change digest");

        // Kind mutation (File -> Unreadable at the same path).
        let mut rekinded = sample_entries();
        rekinded[4].kind = ManifestEntryKind::Unreadable;
        let d_kind = canonical_manifest_digest(MANIFEST_FORMAT_VERSION, &rules, &rekinded);
        assert_ne!(d_kind, base, "kind mutation must change digest");

        // Byte mutation (different content revision at the same path).
        let mut rebyte = sample_entries();
        rebyte[4].content_revision = Some(ContentRevision::of_bytes(b"alphb"));
        let d_bytes = canonical_manifest_digest(MANIFEST_FORMAT_VERSION, &rules, &rebyte);
        assert_ne!(d_bytes, base, "content byte mutation must change digest");
    }

    #[test]
    fn window_drift_flags_replace_save_rename_insert_remove() {
        let stable = stamp(10, Some((100, 0)));
        let before = vec![
            ("keep.txt".to_string(), stable),
            ("saved.txt".to_string(), stable),
            ("moved_src.txt".to_string(), stable),
            ("gone.txt".to_string(), stable),
        ];

        // Replace-save: same path, changed size + mtime.
        let mut after = before.clone();
        after[1] = ("saved.txt".to_string(), stamp(42, Some((200, 5))));
        // Rename: source removed, destination inserted with the old stamp.
        after.retain(|(p, _)| p != "moved_src.txt");
        after.push(("moved_dst.txt".to_string(), stable));
        // Remove.
        after.retain(|(p, _)| p != "gone.txt");
        // Mid-enumeration insert.
        after.push(("late.txt".to_string(), stamp(1, Some((300, 1)))));

        let proof = check_window_drift(&before, &after);
        match proof {
            ConsistencyProof::DriftDetected { drifted_paths } => {
                assert!(drifted_paths.contains(&"saved.txt".to_string()));
                assert!(drifted_paths.contains(&"moved_src.txt".to_string()));
                assert!(drifted_paths.contains(&"moved_dst.txt".to_string()));
                assert!(drifted_paths.contains(&"gone.txt".to_string()));
                assert!(drifted_paths.contains(&"late.txt".to_string()));
                assert!(!drifted_paths.contains(&"keep.txt".to_string()));
            }
            other => panic!("expected DriftDetected, got {:?}", other),
        }

        // Identical windows stay unchanged.
        assert_eq!(
            check_window_drift(&before, &before),
            ConsistencyProof::UnchangedWindow
        );
        // A lone mtime-only change is still drift.
        let mtime_only = vec![("saved.txt".to_string(), stamp(10, Some((999, 0))))];
        assert!(matches!(
            check_window_drift(&before[1..2], &mtime_only),
            ConsistencyProof::DriftDetected { .. }
        ));
    }

    #[test]
    fn scan_records_files_dirs_hidden_and_empty_distinctly() {
        let root = temp_tree("scan_basic");
        fs::write(root.join("a.txt"), b"alpha").unwrap();
        fs::create_dir_all(root.join("sub")).unwrap();
        fs::write(root.join("sub").join("b.txt"), b"beta").unwrap();
        fs::create_dir_all(root.join("empty_dir")).unwrap();
        fs::write(root.join(".dotfile"), b"secret").unwrap();

        let rules = ManifestRules::default();
        let manifest = build_manifest_from_scan(&root, &rules).unwrap();

        let by_path: HashMap<&str, &ManifestEntry> = manifest
            .entries
            .iter()
            .map(|e| (e.rel_path.as_str(), e))
            .collect();
        assert_eq!(by_path["."].kind, ManifestEntryKind::Directory);
        assert_eq!(by_path["a.txt"].kind, ManifestEntryKind::File);
        assert_eq!(
            by_path["a.txt"].strength,
            ContentStrength::StrongContentHash
        );
        assert_eq!(
            by_path["a.txt"].content_revision,
            Some(ContentRevision::of_bytes(b"alpha"))
        );
        assert_eq!(
            by_path["sub/b.txt"].content_revision,
            Some(ContentRevision::of_bytes(b"beta"))
        );
        assert_eq!(
            by_path["empty_dir"].strength,
            ContentStrength::EmptyDirectory
        );
        assert_eq!(by_path[".dotfile"].kind, ManifestEntryKind::Excluded);
        assert!(!manifest.truncated_or_incomplete);
        assert!(matches!(
            manifest.consistency,
            ConsistencyProof::NoGlobalAtomicGuarantee { .. }
        ));
        assert_eq!(
            manifest.digest,
            canonical_manifest_digest(MANIFEST_FORMAT_VERSION, &manifest.rules, &manifest.entries)
        );

        // Hidden inclusion flips the exclusion into a hashed file.
        let hidden_rules = ManifestRules {
            include_hidden: true,
            ..ManifestRules::default()
        };
        let with_hidden = build_manifest_from_scan(&root, &hidden_rules).unwrap();
        let dot = with_hidden
            .entries
            .iter()
            .find(|e| e.rel_path == ".dotfile")
            .expect(".dotfile present");
        assert_eq!(dot.kind, ManifestEntryKind::File);
        assert_eq!(
            dot.content_revision,
            Some(ContentRevision::of_bytes(b"secret"))
        );
        assert_ne!(with_hidden.digest, manifest.digest);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn oversize_file_degrades_to_metadata_hint_and_blocks_identity() {
        let root = temp_tree("scan_oversize");
        fs::write(root.join("big.bin"), vec![7u8; 64]).unwrap();
        let rules = ManifestRules {
            max_bytes_per_file: 16,
            ..ManifestRules::default()
        };
        let manifest = build_manifest_from_scan(&root, &rules).unwrap();
        assert!(manifest.truncated_or_incomplete);
        assert!(manifest
            .entries
            .iter()
            .any(|e| e.strength == ContentStrength::MetadataHint));
        assert!(!manifest_can_claim_identical(&manifest, &clean_manifest()));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn identity_claims_are_strictly_guarded() {
        let clean = clean_manifest();
        // Identical clean manifests may match by digest.
        assert!(manifest_can_claim_identical(&clean, &clean.clone()));

        // Digest mismatch alone blocks identity.
        let other_rules = ManifestRules {
            include_hidden: true,
            ..ManifestRules::default()
        };
        let mut different = clean.clone();
        different.digest =
            canonical_manifest_digest(MANIFEST_FORMAT_VERSION, &other_rules, &clean.entries);
        assert!(!manifest_can_claim_identical(&clean, &different));

        // Unreadable entry blocks identity even with a matching digest.
        let mut unreadable = clean.clone();
        unreadable.entries.push(plain_entry(
            "z.lock",
            ManifestEntryKind::Unreadable,
            ContentStrength::None,
        ));
        unreadable.digest = canonical_manifest_digest(
            MANIFEST_FORMAT_VERSION,
            &unreadable.rules,
            &unreadable.entries,
        );
        assert!(!manifest_can_claim_identical(&clean, &unreadable));
        assert!(!manifest_can_claim_identical(&unreadable, &unreadable));

        // Drift evidence blocks identity.
        let mut drifted = clean.clone();
        drifted.consistency = ConsistencyProof::DriftDetected {
            drifted_paths: vec!["a.txt".to_string()],
        };
        assert!(!manifest_can_claim_identical(&clean, &drifted));

        // Truncation blocks identity.
        let mut truncated = clean.clone();
        truncated.truncated_or_incomplete = true;
        assert!(!manifest_can_claim_identical(&clean, &truncated));
    }
}
