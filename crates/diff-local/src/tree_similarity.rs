//! Recursive subtree duplicate confirmation and explainable fragment similarity.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use diff_core::ContentRevision;
use serde::{Deserialize, Serialize};

/// One observed entry of a candidate subtree, carrying its own kind and link
/// metadata so a digest needs no second filesystem pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeFileItem {
    /// Path relative to the candidate root, using `/` separators.
    pub rel_path: String,
    /// True when the entry is a directory.
    pub is_dir: bool,
    /// True when the entry is a symbolic link.
    pub is_symlink: bool,
    /// Link target text, present exactly when [`Self::is_symlink`].
    pub symlink_target: Option<String>,
    /// True when the producer marked the name hidden.
    pub hidden: bool,
    /// True when the producer could not fully read the entry.
    pub unreadable: bool,
    /// Captured content; `None` for directories, gaps and uncaptured entries.
    pub bytes: Option<Vec<u8>>,
}

/// One candidate root and everything its producer observed inside it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeCandidate {
    /// Producer-supplied label for this candidate root.
    pub root_path: String,
    /// Logical file bytes claimed for this root.
    pub total_logical_bytes: u64,
    /// All observed entries, in producer order.
    pub items: Vec<TreeFileItem>,
}

/// Why a candidate root did or did not join a duplicate group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TreeMatchStatus {
    /// Joined a group of byte-verified identical trees.
    ConfirmedIdenticalTree,
    /// Holds an unreadable gap; excluded from duplicates.
    PartialGapExcludedFromDup,
    /// Differs structurally or in link targets from its peers.
    DifferentStructureOrLinks,
    /// No peer with an identical digest.
    UniqueTree,
}

/// One confirmed group of byte-identical duplicate trees.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateTreeGroup {
    /// Canonical Merkle digest over the group's sorted entries.
    pub tree_digest: ContentRevision,
    /// Confirmed identical roots; the first is the retained original.
    pub confirmed_roots: Vec<String>,
    /// Nested roots folded in so their bytes are never double-counted.
    pub collapsed_nested_roots: Vec<String>,
    /// Bytes reclaimable by removing the non-retained confirmed roots.
    pub reclaimable_bytes: u64,
    /// Anomalies the producer must review before acting on this group.
    pub warnings: Vec<String>,
}

/// Explainable fragment-similarity verdict for one left/right byte pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimilarityMatch {
    /// Caller-supplied identifier of the left fragment.
    pub left_id: String,
    /// Caller-supplied identifier of the right fragment.
    pub right_id: String,
    /// Normalized line-shingle overlap in `[0, 1000]` per mille.
    pub score_per_mille: u32,
    /// Human-readable evidence for the shared material.
    pub shared_reason: String,
    /// Left material absent from the right fragment.
    pub unique_left_hint: String,
    /// Right material absent from the left fragment.
    pub unique_right_hint: String,
    /// True when either side holds bytes no text comparison covers.
    pub unsupported_format: bool,
    /// Always `false`: similarity evidence never authorizes deletion.
    pub auto_delete_selected: bool,
}

/// Append one length-prefixed field (`<byte-len>:<bytes>`) to `out`.
///
/// The byte-length prefix makes field boundaries unambiguous even when a path
/// or link target contains delimiters such as `|`, NUL or the unit separator.
fn push_field(out: &mut String, field: &str) {
    out.push_str(&field.len().to_string());
    out.push(':');
    out.push_str(field);
}

/// Deterministic canonical rows: sorted length-prefixed
/// `rel_path | is_dir | is_symlink | symlink_target | hidden | digest`
/// fields. Length-prefixing each field prevents `|` injection from making two
/// distinct metadata tuples serialize to the same row.
fn sorted_rows(candidate: &TreeCandidate) -> Vec<String> {
    let mut rows: Vec<String> = candidate
        .items
        .iter()
        .map(|item| {
            let content = ContentRevision::of_bytes(item.bytes.as_deref().unwrap_or(&[]));
            let mut row = String::new();
            push_field(&mut row, &item.rel_path);
            push_field(&mut row, if item.is_dir { "1" } else { "0" });
            push_field(&mut row, if item.is_symlink { "1" } else { "0" });
            push_field(&mut row, item.symlink_target.as_deref().unwrap_or(""));
            push_field(&mut row, if item.hidden { "1" } else { "0" });
            push_field(&mut row, &content.0);
            row
        })
        .collect();
    rows.sort_unstable();
    rows
}

/// Merkle-style digest: length-prefixed feed of the sorted canonical rows.
fn canonical_digest(candidate: &TreeCandidate) -> ContentRevision {
    let rows = sorted_rows(candidate);
    let mut feed = String::new();
    push_field(&mut feed, &rows.len().to_string());
    for row in rows {
        push_field(&mut feed, &row);
    }
    ContentRevision::of_bytes(feed.as_bytes())
}

/// Coarse shape signature: entry kinds and link targets only, no content.
#[cfg(test)]
fn structure_signature(candidate: &TreeCandidate) -> String {
    let mut rows: Vec<String> = candidate
        .items
        .iter()
        .map(|item| {
            let mut row = String::new();
            push_field(&mut row, &item.rel_path);
            push_field(&mut row, if item.is_dir { "1" } else { "0" });
            push_field(&mut row, if item.is_symlink { "1" } else { "0" });
            push_field(&mut row, item.symlink_target.as_deref().unwrap_or(""));
            row
        })
        .collect();
    rows.sort_unstable();
    let mut out = String::new();
    push_field(&mut out, &rows.len().to_string());
    for row in rows {
        push_field(&mut out, &row);
    }
    out
}

fn tree_has_unreadable(candidate: &TreeCandidate) -> bool {
    candidate.items.iter().any(|item| item.unreadable)
}

/// Trailing-slash form used for prefix-based nesting checks.
fn canonicalize_root(path: &str) -> String {
    let trimmed = path.trim_matches('/');
    if trimmed.is_empty() {
        return String::new();
    }
    format!("{trimmed}/")
}

fn is_nested(candidate: &str, ancestor: &str) -> bool {
    !ancestor.is_empty() && candidate.starts_with(ancestor)
}

/// Normalizes a candidate root and a relative item path into one `/`-joined
/// physical path string.
///
/// Backslash separators are unified to `/`, empty and `.` segments are
/// dropped, and the remaining segments of `root_path` followed by `rel_path`
/// are joined with `/`. Distinct spellings of the same physical file, such as
/// `("/vol/b-parent", "nested/docs/notes.txt")` and
/// `("/vol/b-parent/nested/", "docs\\notes.txt")`, therefore normalize to the
/// same string.
fn physical_item_path(root_path: &str, rel_path: &str) -> String {
    let mut segments: Vec<&str> = Vec::new();
    for part in [root_path, rel_path] {
        for segment in part.split(['/', '\\']) {
            if !segment.is_empty() && segment != "." {
                segments.push(segment);
            }
        }
    }
    segments.join("/")
}

/// Confirms byte-identical duplicate trees and explains every other outcome.
///
/// Each candidate is reduced to a deterministic canonical Merkle digest over
/// its sorted `(rel_path, is_dir, is_symlink, symlink_target, hidden,
/// content_digest)` entries, so an extra hidden file, a differing symlink
/// target or any other change alters the digest and only truly identical
/// complete trees group together. Candidates holding any unreadable entry are
/// reported [`TreeMatchStatus::PartialGapExcludedFromDup`] and never join
/// [`TreeMatchStatus::ConfirmedIdenticalTree`]; digest-sharing candidates form
/// [`DuplicateTreeGroup`]s whose first root (lexicographic order) is retained
/// and whose surplus roots contribute reclaimable bytes. Candidate roots
/// nested inside another confirmed root are folded into
/// [`DuplicateTreeGroup::collapsed_nested_roots`]. Reclaimable bytes are
/// deduplicated by normalized physical full path (`root_path` joined with
/// `rel_path`) across all surplus roots of all groups, inner and outer, with
/// outer roots processed first, so each physical file entry counts at most
/// once even when a surplus parent and a surplus child genuinely overlap.
/// Retained roots are never deletions and never suppress surplus bytes. Every
/// input candidate receives exactly one status row, in input order.
pub fn confirm_duplicate_trees(
    trees: &[TreeCandidate],
) -> (
    Vec<DuplicateTreeGroup>,
    Vec<(String, TreeMatchStatus, String)>,
) {
    let digests: Vec<ContentRevision> = trees.iter().map(canonical_digest).collect();
    // BTreeMap keeps group creation in canonical digest order: deterministic.
    let mut by_digest: BTreeMap<ContentRevision, Vec<usize>> = BTreeMap::new();
    for (idx, digest) in digests.iter().enumerate() {
        by_digest.entry(digest.clone()).or_default().push(idx);
    }

    let mut joined_group: BTreeMap<usize, usize> = BTreeMap::new();
    let mut groups: Vec<DuplicateTreeGroup> = Vec::new();
    for (digest, members) in &by_digest {
        // Unreadable gaps exclude a tree from confirmation outright.
        let clean: Vec<usize> = members
            .iter()
            .copied()
            .filter(|&idx| !tree_has_unreadable(&trees[idx]))
            .collect();
        if clean.len() < 2 {
            continue;
        }
        // Deterministic member order: lexicographic root path, then input order.
        let mut ordered = clean;
        ordered.sort_unstable_by(|&a, &b| (&trees[a].root_path, a).cmp(&(&trees[b].root_path, b)));
        let group_idx = groups.len();
        let mut confirmed_roots = Vec::new();
        for &idx in &ordered {
            confirmed_roots.push(trees[idx].root_path.clone());
            joined_group.insert(idx, group_idx);
        }
        groups.push(DuplicateTreeGroup {
            tree_digest: digest.clone(),
            confirmed_roots,
            collapsed_nested_roots: Vec::new(),
            reclaimable_bytes: 0,
            warnings: Vec::new(),
        });
    }

    // Linear inverted index over readable (gap-free) trees: for each relative
    // entry path, remember the first digest observed and whether any distinct
    // digest also contains that path. Testing whether a readable tree has a
    // diverging readable peer sharing an entry path then costs
    // O(|tree.items|), giving O(sum |items|) overall instead of the old
    // O(N^2 * |items|) all-pairs path-set intersection.
    let mut readable_path_index: BTreeMap<&str, (&str, bool)> = BTreeMap::new();
    for (idx, tree) in trees.iter().enumerate() {
        if tree_has_unreadable(tree) {
            continue;
        }
        let digest_str = digests[idx].0.as_str();
        for item in &tree.items {
            readable_path_index
                .entry(item.rel_path.as_str())
                .and_modify(|entry| {
                    if entry.0 != digest_str {
                        entry.1 = true;
                    }
                })
                .or_insert((digest_str, false));
        }
    }

    // Collapse: a confirmed root nested inside another confirmed root of the
    // same group records its path in `collapsed_nested_roots`. This is a
    // reporting view of containment; reclaimable accounting below works on
    // physical full paths so nested roots with disjoint files still count.
    let mut collapsed_away: BTreeSet<usize> = BTreeSet::new();
    let mut group_members: Vec<Vec<usize>> = Vec::with_capacity(groups.len());
    for (group_idx, group) in groups.iter_mut().enumerate() {
        let digest = group.tree_digest.clone();
        let mut members: Vec<usize> = by_digest
            .get(&digest)
            .map(|v| v.as_slice())
            .unwrap_or(&[])
            .iter()
            .copied()
            .filter(|idx| joined_group.get(idx) == Some(&group_idx))
            .collect();
        // Same deterministic order as `confirmed_roots`: lexicographic root
        // path, then input order; position 0 is the retained original.
        members.sort_unstable_by(|&a, &b| (&trees[a].root_path, a).cmp(&(&trees[b].root_path, b)));
        let canonicals: Vec<String> = members
            .iter()
            .map(|&idx| canonicalize_root(&trees[idx].root_path))
            .collect();
        let mut nested: Vec<String> = Vec::new();
        for (child_pos, &idx) in members.iter().enumerate() {
            let child = &canonicals[child_pos];
            let is_nested_somewhere = members.iter().enumerate().any(|(parent_pos, &other_idx)| {
                other_idx != idx && is_nested(child, &canonicals[parent_pos])
            });
            if is_nested_somewhere {
                nested.push(trees[idx].root_path.clone());
                collapsed_away.insert(idx);
            }
        }
        if !nested.is_empty() {
            nested.sort_unstable();
            group.collapsed_nested_roots = nested;
        }
        group_members.push(members);
    }

    // Reclaimable bytes: process every surplus member (`position > 0`) across
    // all groups in deterministic outer-first order (shallowest normalized
    // root first, then lexicographic root, group and member order). Each
    // physical file path is claimed at most once globally, so an outer surplus
    // parent takes precedence over an inner surplus child and overlapping
    // duplicate groups never double-count the same physical file entry.
    let mut surplus_members: Vec<(usize, String, usize, usize)> = Vec::new();
    for (group_idx, members) in group_members.iter().enumerate() {
        for (position, &idx) in members.iter().enumerate() {
            if position == 0 {
                continue;
            }
            let root_key = physical_item_path(&trees[idx].root_path, "");
            let depth = root_key.matches('/').count();
            surplus_members.push((depth, root_key, group_idx, position));
        }
    }
    surplus_members.sort_by(|a, b| (a.0, &a.1, a.2, a.3).cmp(&(b.0, &b.1, b.2, b.3)));
    let mut seen_surplus_paths: BTreeSet<String> = BTreeSet::new();
    for &(_, _, group_idx, position) in &surplus_members {
        let idx = group_members[group_idx][position];
        let tree = &trees[idx];
        let mut added = 0u64;
        for item in &tree.items {
            if item.is_dir {
                continue;
            }
            let Some(bytes) = item.bytes.as_ref() else {
                continue;
            };
            if seen_surplus_paths.insert(physical_item_path(&tree.root_path, &item.rel_path)) {
                added = added.saturating_add(bytes.len() as u64);
            }
        }
        groups[group_idx].reclaimable_bytes =
            groups[group_idx].reclaimable_bytes.saturating_add(added);
    }

    // A retained root that also appears nested inside another confirmed root
    // of the same group is a producer anomaly: flag it for operator review
    // instead of trusting either accounting path silently.
    for group in &mut groups {
        if group
            .collapsed_nested_roots
            .iter()
            .any(|root| root == &group.confirmed_roots[0])
        {
            group.warnings.push(
                "the retained root is also observed nested inside another confirmed root of \
                 this group; verify placement before deleting either copy"
                    .to_string(),
            );
        }
    }

    // Status rows: exactly one per input candidate, in input order.
    let mut statuses: Vec<(String, TreeMatchStatus, String)> = Vec::with_capacity(trees.len());
    for (idx, tree) in trees.iter().enumerate() {
        let digest_text = digests[idx].0.clone();
        if tree_has_unreadable(tree) {
            statuses.push((
                tree.root_path.clone(),
                TreeMatchStatus::PartialGapExcludedFromDup,
                format!("entry gap: unreadable items present; digest {digest_text} excluded from duplicate confirmation"),
            ));
            continue;
        }
        match joined_group.get(&idx) {
            Some(&group_idx) => {
                let reason = if collapsed_away.contains(&idx) {
                    format!("nested inside a confirmed root of group {group_idx}; bytes folded into the parent group and never double-counted")
                } else {
                    format!("joined duplicate group {group_idx} with digest {digest_text}")
                };
                statuses.push((
                    tree.root_path.clone(),
                    TreeMatchStatus::ConfirmedIdenticalTree,
                    reason,
                ));
            }
            None => {
                // A readable peer whose digest differs while sharing entry paths means
                // links or entries diverged; when all digest peers carry unreadable
                // gaps (or no readable peer shares paths) the tree stays unique.
                let has_digest_twin_with_gap = by_digest
                    .get(&digests[idx])
                    .is_some_and(|peers| peers.len() > 1);
                let current_digest = digests[idx].0.as_str();
                let diverging_readable_peer = !has_digest_twin_with_gap
                    && tree.items.iter().any(|item| {
                        readable_path_index.get(item.rel_path.as_str()).is_some_and(
                            |&(first_digest, has_other_digest)| {
                                has_other_digest || first_digest != current_digest
                            },
                        )
                    });
                let note = if has_digest_twin_with_gap {
                    "digest peers all carry unreadable gaps; no complete twin remains"
                } else if diverging_readable_peer {
                    "a readable peer shares entry paths but links or entries diverge"
                } else {
                    "no readable peer shares this layout or digest"
                };
                statuses.push((
                    tree.root_path.clone(),
                    if diverging_readable_peer {
                        TreeMatchStatus::DifferentStructureOrLinks
                    } else {
                        TreeMatchStatus::UniqueTree
                    },
                    format!("digest {digest_text}: {note}"),
                ));
            }
        }
    }

    (groups, statuses)
}

/// Number of leading bytes read by [`short_hash_file`] for large files.
const SHORT_HASH_HEAD_BYTES: usize = 4096;
/// Number of trailing bytes read by [`short_hash_file`] for large files.
const SHORT_HASH_TAIL_BYTES: usize = 4096;
/// Trailing offset magnitude used for [`SeekFrom::End`] in [`short_hash_file`].
const SHORT_HASH_TAIL_BYTES_I64: i64 = 4096;
/// Files up to this many bytes are hashed in full by [`short_hash_file`].
const SHORT_HASH_MAX_BYTES: usize = SHORT_HASH_HEAD_BYTES + SHORT_HASH_TAIL_BYTES;
/// `u64` form of [`SHORT_HASH_MAX_BYTES`] for length comparisons.
const SHORT_HASH_MAX_BYTES_U64: u64 = 8192;
/// Domain-separation context for bounded short-hash signatures.
const SHORT_HASH_CONTEXT: &str = "diffspan.tree_similarity.short_hash.v1";
/// Domain-separation context for MinHash lane expansion.
const MINHASH_CONTEXT: &str = "diffspan.tree_similarity.minhash.v1";
/// Domain-separation context for LSH band bucket hashing.
const LSH_BAND_CONTEXT: &str = "diffspan.tree_similarity.lsh_band.v1";
/// Recommended default number of LSH bands (16 bands of 8 lanes each).
pub const LSH_DEFAULT_BANDS: usize = 16;
/// Maximum number of trees expanded from one LSH bucket. Buckets holding more
/// members (for example many empty signatures colliding on a degenerate band)
/// are skipped deterministically so candidate generation cannot degrade into an
/// all-pairs quadratic explosion.
const LSH_MAX_BUCKET_MEMBERS: usize = 64;

/// One streaming-observed entry of a candidate subtree.
///
/// Unlike [`TreeFileItem`], content is never held in memory: regular files
/// carry only their exact length and a bounded 8 KiB
/// [`short_hash_file`] signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamingTreeEntry {
    /// Path relative to the candidate root, using `/` separators.
    pub rel_path: String,
    /// True when the entry is a directory.
    pub is_dir: bool,
    /// True when the entry is a symbolic link.
    pub is_symlink: bool,
    /// Link target text when the entry is a symbolic link.
    pub symlink_target: Option<String>,
    /// True when the producer marked the name hidden (`.<name>`).
    pub hidden: bool,
    /// True when the producer could not fully read the entry.
    pub unreadable: bool,
    /// Exact file length in bytes (zero for directories and symlinks).
    pub byte_len: u64,
    /// Bounded short-hash signature for regular files; `None` otherwise.
    pub short_hash: Option<ContentRevision>,
}

/// Computes the bounded short-hash signature for one file on disk.
///
/// The file is never loaded whole: files of at most 8 KiB are hashed in full,
/// while larger files contribute only their first 4 KiB and last 4 KiB (read
/// through [`std::io::Seek`]) together with their exact `byte_len`, hashed with
/// `blake3`. This makes the signature O(1) I/O per file while still detecting
/// head edits, tail edits and any length change; edits confined to the
/// un-read middle of a large file keep the same signature and require a full
/// verification pass to detect.
///
/// # Errors
///
/// Returns a human-readable error when the file cannot be opened, inspected,
/// seeked or read for the bounded windows.
pub fn short_hash_file(path: &Path) -> Result<(u64, ContentRevision), String> {
    let mut file =
        File::open(path).map_err(|e| format!("open `{}` failed: {e}", path.display()))?;
    short_hash_from_reader(&mut file)
        .map_err(|e| format!("short hash `{}` failed: {e}", path.display()))
}

/// Bounded signature core shared by [`short_hash_file`] and the in-memory
/// [`short_hash_bytes`] path.
fn short_hash_from_reader<R: Read + Seek>(
    reader: &mut R,
) -> Result<(u64, ContentRevision), String> {
    let byte_len = reader
        .seek(SeekFrom::End(0))
        .map_err(|e| format!("seek end failed: {e}"))?;
    let mut hasher = blake3::Hasher::new_derive_key(SHORT_HASH_CONTEXT);
    hasher.update(&byte_len.to_le_bytes());
    if byte_len <= SHORT_HASH_MAX_BYTES_U64 {
        let size = usize::try_from(byte_len).unwrap_or(SHORT_HASH_MAX_BYTES);
        let mut buf = vec![0u8; size];
        reader.rewind().map_err(|e| format!("rewind failed: {e}"))?;
        reader
            .read_exact(&mut buf)
            .map_err(|e| format!("read failed: {e}"))?;
        hasher.update(b"F");
        hasher.update(&buf);
    } else {
        reader.rewind().map_err(|e| format!("rewind failed: {e}"))?;
        let mut head = [0u8; SHORT_HASH_HEAD_BYTES];
        reader
            .read_exact(&mut head)
            .map_err(|e| format!("read head failed: {e}"))?;
        hasher.update(b"H");
        hasher.update(&head);
        reader
            .seek(SeekFrom::End(-SHORT_HASH_TAIL_BYTES_I64))
            .map_err(|e| format!("seek tail failed: {e}"))?;
        let mut tail = [0u8; SHORT_HASH_TAIL_BYTES];
        reader
            .read_exact(&mut tail)
            .map_err(|e| format!("read tail failed: {e}"))?;
        hasher.update(b"T");
        hasher.update(&tail);
    }
    Ok((
        byte_len,
        ContentRevision(format!("blake3:{}", hasher.finalize().to_hex())),
    ))
}

/// Computes the same bounded short-hash signature as [`short_hash_file`] for
/// an already-captured byte slice without copying it.
fn short_hash_bytes(bytes: &[u8]) -> (u64, ContentRevision) {
    let byte_len = bytes.len() as u64;
    let mut hasher = blake3::Hasher::new_derive_key(SHORT_HASH_CONTEXT);
    hasher.update(&byte_len.to_le_bytes());
    if bytes.len() <= SHORT_HASH_MAX_BYTES {
        hasher.update(b"F");
        hasher.update(bytes);
    } else {
        hasher.update(b"H");
        hasher.update(&bytes[..SHORT_HASH_HEAD_BYTES]);
        hasher.update(b"T");
        hasher.update(&bytes[bytes.len() - SHORT_HASH_TAIL_BYTES..]);
    }
    (
        byte_len,
        ContentRevision(format!("blake3:{}", hasher.finalize().to_hex())),
    )
}

/// Recursively collects [`StreamingTreeEntry`] rows for `root` without loading
/// any regular file into memory.
fn collect_streaming_entries(
    dir: &Path,
    rel_base: &str,
    label: &str,
    out: &mut Vec<StreamingTreeEntry>,
) -> Result<(), String> {
    let read =
        fs::read_dir(dir).map_err(|e| format!("read_dir `{label}` at `{rel_base}` failed: {e}"))?;
    let mut children: Vec<(String, PathBuf)> = Vec::new();
    for entry in read {
        let entry = entry.map_err(|e| format!("read_dir `{label}` entry failed: {e}"))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        children.push((name, entry.path()));
    }
    children.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, full) in children {
        let rel = if rel_base.is_empty() {
            name.clone()
        } else {
            format!("{rel_base}/{name}")
        };
        let hidden = name.starts_with('.');
        let meta = match fs::symlink_metadata(&full) {
            Ok(meta) => meta,
            Err(_) => {
                out.push(StreamingTreeEntry {
                    rel_path: rel,
                    is_dir: false,
                    is_symlink: false,
                    symlink_target: None,
                    hidden,
                    unreadable: true,
                    byte_len: 0,
                    short_hash: None,
                });
                continue;
            }
        };
        let file_type = meta.file_type();
        if file_type.is_symlink() {
            let target = fs::read_link(&full).ok();
            let unreadable = target.is_none();
            out.push(StreamingTreeEntry {
                rel_path: rel,
                is_dir: false,
                is_symlink: true,
                symlink_target: target.map(|p| p.to_string_lossy().into_owned()),
                hidden,
                unreadable,
                byte_len: 0,
                short_hash: None,
            });
        } else if file_type.is_dir() {
            out.push(StreamingTreeEntry {
                rel_path: rel.clone(),
                is_dir: true,
                is_symlink: false,
                symlink_target: None,
                hidden,
                unreadable: false,
                byte_len: 0,
                short_hash: None,
            });
            collect_streaming_entries(&full, &rel, label, out)?;
        } else if file_type.is_file() {
            if crate::is_cloud_placeholder(&meta) {
                // Cold cloud-placeholder stub: report it as an unreadable gap
                // without calling `short_hash_file` (which would hydrate it).
                out.push(StreamingTreeEntry {
                    rel_path: rel,
                    is_dir: false,
                    is_symlink: false,
                    symlink_target: None,
                    hidden,
                    unreadable: true,
                    byte_len: meta.len(),
                    short_hash: None,
                });
                continue;
            }
            match short_hash_file(&full) {
                Ok((byte_len, short_hash)) => out.push(StreamingTreeEntry {
                    rel_path: rel,
                    is_dir: false,
                    is_symlink: false,
                    symlink_target: None,
                    hidden,
                    unreadable: false,
                    byte_len,
                    short_hash: Some(short_hash),
                }),
                Err(_) => out.push(StreamingTreeEntry {
                    rel_path: rel,
                    is_dir: false,
                    is_symlink: false,
                    symlink_target: None,
                    hidden,
                    unreadable: true,
                    byte_len: meta.len(),
                    short_hash: None,
                }),
            }
        } else {
            out.push(StreamingTreeEntry {
                rel_path: rel,
                is_dir: false,
                is_symlink: false,
                symlink_target: None,
                hidden,
                unreadable: true,
                byte_len: meta.len(),
                short_hash: None,
            });
        }
    }
    Ok(())
}

/// Walks `root` recursively without following symlinks and returns a
/// deterministic, path-sorted [`StreamingTreeEntry`] list for it.
///
/// Regular files are fingerprinted with [`short_hash_file`] only, so the walk
/// performs bounded I/O regardless of file sizes. `root_label` is used in error
/// messages to identify the failing tree.
///
/// # Errors
///
/// Returns a human-readable error when a directory cannot be listed.
pub fn streaming_candidate_from_dir(
    root_label: &str,
    root: &Path,
) -> Result<Vec<StreamingTreeEntry>, String> {
    let mut entries = Vec::new();
    collect_streaming_entries(root, "", root_label, &mut entries)?;
    entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    Ok(entries)
}

/// Number of lanes in a [`MinHashSignature`].
pub const MINHASH_DIMS: usize = 128;

/// A 128-dimensional MinHash sketch over normalized tree-entry features.
///
/// Each lane is the minimum of 128 deterministic `blake3` derived-key hashes
/// computed over every entry feature of a tree, so computing a signature costs
/// O(|items| * 128) time with no external MinHash crate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MinHashSignature {
    /// One `u64` minimum-hash lane per dimension; `u64::MAX` for an empty tree.
    pub lanes: [u64; MINHASH_DIMS],
}

/// One candidate pair surfaced by [`find_similar_trees_lsh`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LshSimilarPair {
    /// Root label of the earlier candidate in the caller-supplied slice.
    pub left_root: String,
    /// Root label of the later candidate in the caller-supplied slice.
    pub right_root: String,
    /// Number of LSH bands in which the two signatures hashed identically.
    pub shared_bands: usize,
    /// Full-signature lane agreement estimate of Jaccard similarity in
    /// `[0, 1000]` per mille.
    pub estimated_jaccard_per_mille: u32,
}

/// Length-prefixed UTF-8 field appended to a normalized feature byte string.
fn push_feature_str(out: &mut Vec<u8>, field: &str) {
    out.extend_from_slice(&(field.len() as u64).to_le_bytes());
    out.extend_from_slice(field.as_bytes());
}

/// Normalizes relative paths to `/` separators for cross-platform stability.
fn normalized_rel_path(path: &str) -> String {
    path.replace('\\', "/")
}

/// Coarse logarithmic size bucket (`0` for empty, `1..=64` otherwise).
fn size_bucket(byte_len: u64) -> u64 {
    if byte_len == 0 {
        0
    } else {
        u64::from(64 - byte_len.leading_zeros())
    }
}

/// Normalized per-entry fields fed into one MinHash feature hash.
struct FeatureParts<'a> {
    rel_path: &'a str,
    is_dir: bool,
    is_symlink: bool,
    symlink_target: Option<&'a str>,
    hidden: bool,
    unreadable: bool,
    byte_len: u64,
    short_hash: Option<&'a ContentRevision>,
}

/// Builds the normalized feature byte string shared by streaming and
/// in-memory candidate trees.
fn normalized_feature(parts: FeatureParts<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    push_feature_str(&mut out, &normalized_rel_path(parts.rel_path));
    let kind = if parts.is_dir {
        "d"
    } else if parts.is_symlink {
        "l"
    } else {
        "f"
    };
    push_feature_str(&mut out, kind);
    if parts.is_symlink {
        push_feature_str(&mut out, parts.symlink_target.unwrap_or(""));
    }
    out.extend_from_slice(&size_bucket(parts.byte_len).to_le_bytes());
    push_feature_str(&mut out, parts.short_hash.map_or("", |rev| rev.0.as_str()));
    out.push(u8::from(parts.hidden));
    out.push(u8::from(parts.unreadable));
    out
}

/// Folds one feature into all 128 MinHash lanes using a `blake3` XOF stream.
fn minhash_update_feature(lanes: &mut [u64; MINHASH_DIMS], feature: &[u8]) {
    let mut hasher = blake3::Hasher::new_derive_key(MINHASH_CONTEXT);
    hasher.update(feature);
    let mut reader = hasher.finalize_xof();
    let mut buf = [0u8; MINHASH_DIMS * 8];
    reader.fill(&mut buf);
    for (lane, chunk) in lanes.iter_mut().zip(buf.chunks_exact(8)) {
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(chunk);
        let value = u64::from_le_bytes(bytes);
        if value < *lane {
            *lane = value;
        }
    }
}

/// Computes a [`MinHashSignature`] for a streaming tree in O(|entries| * 128).
pub fn minhash_for_streaming_tree(entries: &[StreamingTreeEntry]) -> MinHashSignature {
    let mut lanes = [u64::MAX; MINHASH_DIMS];
    for entry in entries {
        let feature = normalized_feature(FeatureParts {
            rel_path: &entry.rel_path,
            is_dir: entry.is_dir,
            is_symlink: entry.is_symlink,
            symlink_target: entry.symlink_target.as_deref(),
            hidden: entry.hidden,
            unreadable: entry.unreadable,
            byte_len: entry.byte_len,
            short_hash: entry.short_hash.as_ref(),
        });
        minhash_update_feature(&mut lanes, &feature);
    }
    MinHashSignature { lanes }
}

/// Computes a [`MinHashSignature`] for an in-memory [`TreeCandidate`], using the
/// same bounded 8 KiB short-hash as [`short_hash_file`] over each item's byte
/// slice without copying it.
pub fn minhash_for_candidate(candidate: &TreeCandidate) -> MinHashSignature {
    let mut lanes = [u64::MAX; MINHASH_DIMS];
    for item in &candidate.items {
        let (byte_len, short_hash) = match item.bytes.as_deref() {
            Some(bytes) => {
                let (len, hash) = short_hash_bytes(bytes);
                (len, Some(hash))
            }
            None => (0u64, None),
        };
        let feature = normalized_feature(FeatureParts {
            rel_path: &item.rel_path,
            is_dir: item.is_dir,
            is_symlink: item.is_symlink,
            symlink_target: item.symlink_target.as_deref(),
            hidden: item.hidden,
            unreadable: item.unreadable,
            byte_len,
            short_hash: short_hash.as_ref(),
        });
        minhash_update_feature(&mut lanes, &feature);
    }
    MinHashSignature { lanes }
}

/// Finds candidate similar tree pairs with MinHash LSH inverted bucketing.
///
/// The 128 MinHash lanes are partitioned into `bands` contiguous bands (a
/// caller-supplied factor of 128 such as [`LSH_DEFAULT_BANDS`] gives uniform
/// band widths; `0` selects the default `16`, values above 128 clamp to 128).
/// Each `(band_idx, band_lanes)` pair is hashed with `blake3` into an inverted
/// `BTreeMap` bucket, so candidate generation is O(N * bands) rather than an
/// O(N^2) all-pairs MinHash matrix. Pairs sharing at least one bucket are
/// emitted once with their shared-band count and full-signature estimated
/// Jaccard similarity, sorted deterministically by `(left_root, right_root)`.
/// Buckets holding more than 64 members are skipped as degenerate to bound
/// worst-case output growth.
///
/// Returns an empty vector when fewer than two candidates are supplied.
pub fn find_similar_trees_lsh(
    candidates: &[(&str, &MinHashSignature)],
    bands: usize,
) -> Vec<LshSimilarPair> {
    if candidates.len() < 2 {
        return Vec::new();
    }
    let bands = if bands == 0 {
        LSH_DEFAULT_BANDS
    } else {
        bands.min(MINHASH_DIMS)
    };
    let mut buckets: BTreeMap<(usize, [u8; 32]), Vec<usize>> = BTreeMap::new();
    for (idx, &(_, signature)) in candidates.iter().enumerate() {
        for band_idx in 0..bands {
            let start = band_idx * MINHASH_DIMS / bands;
            let end = (band_idx + 1) * MINHASH_DIMS / bands;
            let mut hasher = blake3::Hasher::new_derive_key(LSH_BAND_CONTEXT);
            hasher.update(&(band_idx as u64).to_le_bytes());
            for lane in &signature.lanes[start..end] {
                hasher.update(&lane.to_le_bytes());
            }
            let digest = hasher.finalize();
            let key: [u8; 32] = *digest.as_bytes();
            buckets.entry((band_idx, key)).or_default().push(idx);
        }
    }

    let mut pair_shared_bands: BTreeMap<(usize, usize), usize> = BTreeMap::new();
    for members in buckets.values() {
        if members.len() < 2 || members.len() > LSH_MAX_BUCKET_MEMBERS {
            continue;
        }
        for (pos, &left) in members.iter().enumerate() {
            for &right in &members[pos + 1..] {
                let pair = if left <= right {
                    (left, right)
                } else {
                    (right, left)
                };
                *pair_shared_bands.entry(pair).or_insert(0) += 1;
            }
        }
    }

    let mut pairs: Vec<LshSimilarPair> = pair_shared_bands
        .into_iter()
        .map(|((left, right), shared_bands)| {
            let left_lanes = &candidates[left].1.lanes;
            let right_lanes = &candidates[right].1.lanes;
            let equal_lanes = left_lanes
                .iter()
                .zip(right_lanes.iter())
                .filter(|(a, b)| a == b)
                .count();
            let per_mille = ((equal_lanes * 1000) + MINHASH_DIMS / 2) / MINHASH_DIMS;
            LshSimilarPair {
                left_root: candidates[left].0.to_string(),
                right_root: candidates[right].0.to_string(),
                shared_bands,
                estimated_jaccard_per_mille: per_mille as u32,
            }
        })
        .collect();
    pairs.sort_by(|a, b| {
        (
            a.left_root.as_str(),
            a.right_root.as_str(),
            a.shared_bands,
            a.estimated_jaccard_per_mille,
        )
            .cmp(&(
                b.left_root.as_str(),
                b.right_root.as_str(),
                b.shared_bands,
                b.estimated_jaccard_per_mille,
            ))
    });
    pairs
}

fn normalized_lines(bytes: &[u8]) -> Option<Vec<String>> {
    let text = std::str::from_utf8(bytes).ok()?;
    Some(
        text.split('\n')
            .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
            .filter(|line| !line.is_empty())
            .collect(),
    )
}

fn common_prefix_bytes(a: &[u8], b: &[u8]) -> usize {
    let max = a.len().min(b.len());
    let mut idx = 0;
    while idx < max && a[idx] == b[idx] {
        idx += 1;
    }
    idx
}

/// Printable preview of up to 24 bytes from `start`, for explanations only.
fn byte_span_hint(bytes: &[u8], start: usize) -> String {
    let tail = &bytes[start.min(bytes.len())..];
    let preview: String = tail
        .iter()
        .take(24)
        .map(|byte| match byte {
            b'\n' | b'\t' => ' '.to_string(),
            byte if byte.is_ascii_graphic() || *byte == b' ' => (*byte as char).to_string(),
            _ => "?".to_string(),
        })
        .collect();
    format!("bytes[{start}..{}] \"{}\"", bytes.len(), preview.trim_end())
}

fn unsupported_match(
    left_id: &str,
    left: &[u8],
    right_id: &str,
    right: &[u8],
    reason: String,
) -> SimilarityMatch {
    SimilarityMatch {
        left_id: left_id.to_string(),
        right_id: right_id.to_string(),
        score_per_mille: 0,
        shared_reason: reason,
        unique_left_hint: byte_span_hint(left, 0),
        unique_right_hint: byte_span_hint(right, 0),
        unsupported_format: true,
        auto_delete_selected: false,
    }
}

/// Explains how similar two byte fragments are without ever selecting anything
/// for deletion.
///
/// Text fragments are compared by normalized line-shingle Jaccard overlap
/// reported as [`SimilarityMatch::score_per_mille`] in `[0, 1000]`, together
/// with a formatting-equivalence check (whitespace-collapsed text equality),
/// an exact-equality check and a shared-prefix versus differing-tail analysis.
/// Fragments holding binary (NUL-bearing) or invalid-UTF-8 bytes never receive
/// a text comparison and are reported with
/// [`SimilarityMatch::unsupported_format`] set and a zero score.
/// [`SimilarityMatch::auto_delete_selected`] is always `false`: this function
/// produces evidence, never deletion authority.
pub fn explain_fragment_similarity(
    left_id: &str,
    left: &[u8],
    right_id: &str,
    right: &[u8],
    min_score_per_mille: u32,
) -> SimilarityMatch {
    let binary_left = left.contains(&0);
    let binary_right = right.contains(&0);
    if binary_left || binary_right {
        let side = if binary_left && binary_right {
            "both fragments"
        } else if binary_left {
            "the left fragment"
        } else {
            "the right fragment"
        };
        return unsupported_match(
            left_id,
            left,
            right_id,
            right,
            format!("{side} holds binary (NUL-bearing) bytes; no text shingle comparison applies"),
        );
    }
    let (Some(left_lines), Some(right_lines)) = (normalized_lines(left), normalized_lines(right))
    else {
        return unsupported_match(
            left_id,
            left,
            right_id,
            right,
            "one or both fragments hold invalid UTF-8 text; no shingle comparison applies"
                .to_string(),
        );
    };

    // Formatting equivalence: identical once whitespace is collapsed.
    let formatting_equivalent = left_lines == right_lines;
    // Line-shingle Jaccard overlap in per mille, rounded to nearest.
    let left_set: BTreeSet<&String> = left_lines.iter().collect();
    let right_set: BTreeSet<&String> = right_lines.iter().collect();
    let union = left_set.union(&right_set).count();
    let shared = left_set.intersection(&right_set).count();
    let mut score = ((shared * 1000) + union / 2)
        .checked_div(union)
        .unwrap_or(0);
    if left == right {
        score = 1000;
    }

    let shared_lines: Vec<String> = left_set
        .iter()
        .filter(|line| right_set.contains(*line))
        .take(3)
        .map(|s| (*s).clone())
        .collect();
    let unique_left: Vec<String> = left_set
        .iter()
        .filter(|line| !right_set.contains(*line))
        .take(3)
        .map(|s| (*s).clone())
        .collect();
    let unique_right: Vec<String> = right_set
        .iter()
        .filter(|line| !left_set.contains(*line))
        .take(3)
        .map(|s| (*s).clone())
        .collect();

    let prefix = common_prefix_bytes(left, right);
    let prefix_note = if prefix == left.len() && prefix == right.len() {
        "fragments are byte-equal".to_string()
    } else if prefix > 0 {
        format!(
            "shared byte prefix of {prefix} bytes, then differing tails {}",
            byte_span_hint(left, prefix)
        )
    } else {
        "no shared byte prefix".to_string()
    };

    let mut shared_reason = if left == right {
        format!("fragments are byte-equal ({} bytes)", left.len())
    } else if formatting_equivalent {
        "whitespace-normalized lines are identical (formatting-only difference)".to_string()
    } else if !shared_lines.is_empty() {
        format!(
            "{} shared normalized line(s), e.g. \"{}\"; {prefix_note}",
            shared_lines.len(),
            shared_lines[0]
        )
    } else {
        prefix_note
    };
    shared_reason.push_str(&format!(
        "; score {score}/1000 {} threshold {min_score_per_mille}/1000",
        if (score as u32) >= min_score_per_mille {
            "meets"
        } else {
            "is below"
        }
    ));

    let unique_hint = |unique: &[String]| {
        if unique.is_empty() {
            "none".to_string()
        } else {
            format!("{} line(s): \"{}\"", unique.len(), unique.join(" | "))
        }
    };
    SimilarityMatch {
        left_id: left_id.to_string(),
        right_id: right_id.to_string(),
        score_per_mille: score as u32,
        shared_reason,
        unique_left_hint: unique_hint(&unique_left),
        unique_right_hint: unique_hint(&unique_right),
        unsupported_format: false,
        auto_delete_selected: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::{Read, Seek, SeekFrom};
    use std::path::PathBuf;

    struct CountingReader<R> {
        inner: R,
        bytes_read: usize,
    }

    impl<R: Read> Read for CountingReader<R> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let read = self.inner.read(buf)?;
            self.bytes_read += read;
            Ok(read)
        }
    }

    impl<R: Seek> Seek for CountingReader<R> {
        fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
            self.inner.seek(pos)
        }
    }

    fn file_item(rel: &str, bytes: &[u8], hidden: bool, unreadable: bool) -> TreeFileItem {
        TreeFileItem {
            rel_path: rel.to_string(),
            is_dir: false,
            is_symlink: false,
            symlink_target: None,
            hidden,
            unreadable,
            bytes: Some(bytes.to_vec()),
        }
    }

    fn dir_item(rel: &str) -> TreeFileItem {
        TreeFileItem {
            rel_path: rel.to_string(),
            is_dir: true,
            is_symlink: false,
            symlink_target: None,
            hidden: false,
            unreadable: false,
            bytes: None,
        }
    }

    fn symlink_item(rel: &str, target: &str) -> TreeFileItem {
        TreeFileItem {
            rel_path: rel.to_string(),
            is_dir: false,
            is_symlink: true,
            symlink_target: Some(target.to_string()),
            hidden: false,
            unreadable: false,
            bytes: None,
        }
    }

    fn tree(root: &str, total: u64, items: Vec<TreeFileItem>) -> TreeCandidate {
        TreeCandidate {
            root_path: root.to_string(),
            total_logical_bytes: total,
            items,
        }
    }

    fn identical_items() -> Vec<TreeFileItem> {
        vec![
            dir_item("docs"),
            file_item(
                "docs/notes.txt",
                b"alpha content\nsecond line\n",
                false,
                false,
            ),
            file_item("docs/extra.txt", b"tail bytes here\n", false, false),
        ]
    }

    fn status_of(statuses: &[(String, TreeMatchStatus, String)], root: &str) -> TreeMatchStatus {
        statuses
            .iter()
            .find(|(name, _, _)| name == root)
            .unwrap_or_else(|| panic!("status row for {root} present"))
            .1
    }

    /// Five-tree fixture: trees 1 and 2 identical; tree 3 adds a hidden file;
    /// tree 4 carries an unreadable gap; tree 5 redirects a symlink. Only
    /// trees 1 and 2 may enter `confirmed_roots`.
    #[test]
    fn five_tree_fixture_groups_only_identical_complete_trees() {
        let mut third = identical_items();
        third.push(file_item(".hidden-stash", b"stashed", true, false));
        let mut fourth = identical_items();
        fourth[1] = file_item(
            "docs/notes.txt",
            b"alpha content\nsecond line\n",
            false,
            true,
        );
        let mut fifth = identical_items();
        fifth.push(symlink_item("docs/link.txt", "/somewhere/else"));
        let trees = [
            tree("/vol/backup1", 26, identical_items()),
            tree("/vol/backup2", 26, identical_items()),
            tree("/vol/backup3", 33, third),
            tree("/vol/backup4", 26, fourth),
            tree("/vol/backup5", 26, fifth),
        ];

        let (groups, statuses) = confirm_duplicate_trees(&trees);

        assert_eq!(groups.len(), 1, "exactly one duplicate group forms");
        assert_eq!(
            groups[0].confirmed_roots,
            vec!["/vol/backup1".to_string(), "/vol/backup2".to_string()],
            "only the two identical complete trees are confirmed"
        );
        assert_eq!(groups[0].reclaimable_bytes, 42);
        assert!(groups[0].warnings.is_empty());
        assert_eq!(
            status_of(&statuses, "/vol/backup1"),
            TreeMatchStatus::ConfirmedIdenticalTree
        );
        assert_eq!(
            status_of(&statuses, "/vol/backup2"),
            TreeMatchStatus::ConfirmedIdenticalTree
        );
        assert_eq!(
            status_of(&statuses, "/vol/backup3"),
            TreeMatchStatus::DifferentStructureOrLinks
        );
        assert_eq!(
            status_of(&statuses, "/vol/backup4"),
            TreeMatchStatus::PartialGapExcludedFromDup
        );
        assert_eq!(
            status_of(&statuses, "/vol/backup5"),
            TreeMatchStatus::DifferentStructureOrLinks
        );
        assert!(statuses.iter().all(|(_, _, reason)| !reason.is_empty()));
    }

    /// The gap rule holds even with an identical twin: the pair splits into
    /// gap + unique, never a group.
    #[test]
    fn unreadable_gap_never_joins_confirmed_group_even_with_identical_twin() {
        let mut gapped = identical_items();
        gapped[2] = file_item("docs/extra.txt", b"tail bytes here\n", false, true);
        let (groups, statuses) = confirm_duplicate_trees(&[
            tree("/vol/clean", 26, identical_items()),
            tree("/vol/gapped", 26, gapped),
        ]);
        assert!(groups.is_empty(), "a gapped twin blocks confirmation");
        assert_eq!(
            status_of(&statuses, "/vol/clean"),
            TreeMatchStatus::UniqueTree
        );
        assert_eq!(
            status_of(&statuses, "/vol/gapped"),
            TreeMatchStatus::PartialGapExcludedFromDup
        );
    }

    /// A nested duplicate root folds into its parent group and its bytes are
    /// accounted exactly once.
    #[test]
    fn nested_duplicate_roots_collapse_without_double_counting() {
        let items = identical_items();
        let lone_items = vec![file_item("alone/solo.txt", b"unique leaf", false, false)];
        let (groups, statuses) = confirm_duplicate_trees(&[
            tree("/vol/outer", 42, items.clone()),
            tree("/vol/outer/nested", 42, items.clone()),
            tree("/vol/peer", 42, items),
            tree("/vol/lone", 11, lone_items),
        ]);
        assert_eq!(groups.len(), 1);
        assert_eq!(
            groups[0].collapsed_nested_roots,
            vec!["/vol/outer/nested".to_string()],
            "the nested copy is collapsed, not counted twice"
        );
        assert!(groups[0]
            .confirmed_roots
            .contains(&"/vol/outer".to_string()));
        assert!(groups[0].confirmed_roots.contains(&"/vol/peer".to_string()));
        assert_eq!(
            groups[0].reclaimable_bytes, 84,
            "reclaim = confirmed surplus 42 (peer) + collapsed nested 42, each once"
        );
        assert!(groups[0].warnings.is_empty());
        assert_eq!(
            status_of(&statuses, "/vol/outer/nested"),
            TreeMatchStatus::ConfirmedIdenticalTree
        );
        assert_eq!(
            status_of(&statuses, "/vol/lone"),
            TreeMatchStatus::UniqueTree
        );
    }

    /// A layout peer with a diverging digest is a structural difference, not
    /// an isolated unique tree.
    #[test]
    fn layout_peer_with_diverging_digest_reports_structural_difference() {
        let base = identical_items();
        let mut symlinked = base.clone();
        symlinked.push(symlink_item("docs/link.txt", "/target-a"));
        let (groups, statuses) = confirm_duplicate_trees(&[
            tree("/vol/plain", 26, base),
            tree("/vol/symlinked", 26, symlinked),
        ]);
        assert!(groups.is_empty(), "diverging digests never group");
        for root in ["/vol/plain", "/vol/symlinked"] {
            assert_eq!(
                status_of(&statuses, root),
                TreeMatchStatus::DifferentStructureOrLinks,
                "{root} shares the entry layout with a diverging peer"
            );
        }
    }

    /// Hidden flag, symlink target and extra entries each change the digest,
    /// so no accidental grouping can occur.
    #[test]
    fn digest_changes_with_hidden_flag_symlink_target_and_extra_entry() {
        let mut hidden_flag = identical_items();
        hidden_flag[1].hidden = true;
        let mut t_symlink = identical_items();
        t_symlink.push(symlink_item("docs/link.txt", "/target-a"));
        let mut t_symlink_other = identical_items();
        t_symlink_other.push(symlink_item("docs/link.txt", "/target-b"));
        let plain = tree("/vol/base", 26, identical_items());
        let t_hidden = tree("/vol/hidden", 26, hidden_flag);
        let t_link_a = tree("/vol/symlink", 26, t_symlink);
        let t_link_b = tree("/vol/symlink-other", 26, t_symlink_other);

        let (groups, _) = confirm_duplicate_trees(&[
            plain.clone(),
            t_hidden.clone(),
            t_link_a.clone(),
            t_link_b.clone(),
        ]);
        assert!(groups.is_empty(), "no two digests may collide here");
        assert_ne!(
            canonical_digest(&plain),
            canonical_digest(&t_hidden),
            "hidden flag alone changes the digest"
        );
        assert_ne!(
            canonical_digest(&t_link_a),
            canonical_digest(&t_link_b),
            "differing symlink target changes the digest"
        );
    }

    /// Formatting-only difference scores full marks and never deletes.
    #[test]
    fn formatting_only_difference_is_full_score_and_never_autodeletes() {
        let result = explain_fragment_similarity(
            "L",
            b"alpha  beta\n  gamma\n",
            "R",
            b"alpha beta\n gamma\n",
            500,
        );
        assert_eq!(result.score_per_mille, 1000);
        assert!(!result.unsupported_format);
        assert!(!result.auto_delete_selected, "auto-delete must stay false");
        assert!(result.shared_reason.contains("formatting-only"));
        assert_eq!(result.unique_left_hint, "none");
        assert_eq!(result.unique_right_hint, "none");
    }

    /// Shared prefix with a differing tail is explained byte-wise.
    #[test]
    fn shared_prefix_with_differing_tail_is_explained() {
        let result = explain_fragment_similarity(
            "L",
            b"HEADER common start\nleft payload one\nleft payload two\n",
            "R",
            b"HEADER common start\nright payload one\nright payload two\n",
            900,
        );
        assert_eq!(result.score_per_mille, 200, "1 shared of 5 union lines");
        assert!(result.shared_reason.contains("shared byte prefix"));
        assert!(result.unique_left_hint.contains("left payload one"));
        assert!(result.unique_right_hint.contains("right payload one"));
        assert!(!result.auto_delete_selected);
    }

    /// A renamed copy scores nothing and explains both unique sections.
    #[test]
    fn renamed_copy_scores_zero_and_explains_unique_sections() {
        let result =
            explain_fragment_similarity("L", b"original-name\n", "R", b"renamed-copy\n", 100);
        assert_eq!(result.score_per_mille, 0);
        assert!(result.shared_reason.contains("below threshold"));
        assert!(result.unique_left_hint.contains("original-name"));
        assert!(result.unique_right_hint.contains("renamed-copy"));
        assert!(!result.auto_delete_selected);
    }

    /// Binary bytes on either side mark the comparison unsupported.
    #[test]
    fn binary_fragments_are_unsupported_not_similar() {
        let binary = b"text\x00inside";
        let result = explain_fragment_similarity("L", binary, "R", b"plain text", 0);
        assert!(result.unsupported_format);
        assert_eq!(result.score_per_mille, 0);
        assert!(!result.auto_delete_selected);
        let identical = explain_fragment_similarity("L", binary, "R", binary, 0);
        assert!(identical.unsupported_format);
        assert_eq!(identical.score_per_mille, 0);
    }

    /// Invalid UTF-8 without NUL bytes must not panic; unsupported verdict.
    #[test]
    fn invalid_utf8_without_nul_is_unsupported_not_a_panic() {
        let invalid: &[u8] = &[0x61, 0x62, 0xc3, 0x28];
        let result = explain_fragment_similarity("L", invalid, "R", b"valid text", 0);
        assert!(
            result.unsupported_format,
            "invalid UTF-8 gets no text verdict"
        );
        assert_eq!(result.score_per_mille, 0);
        assert!(!result.auto_delete_selected);
        let both = explain_fragment_similarity("L", invalid, "R", invalid, 0);
        assert!(both.unsupported_format);
        assert_eq!(both.score_per_mille, 0);
    }

    /// Byte-identical fragments score 1000 and say so explicitly.
    #[test]
    fn identical_fragments_score_full_marks() {
        let bytes = b"same content\nboth sides\n";
        let result = explain_fragment_similarity("L", bytes, "R", bytes, 1000);
        assert_eq!(result.score_per_mille, 1000);
        assert!(result.shared_reason.contains("byte-equal"));
        assert!(!result.auto_delete_selected);
    }

    /// Jaccard overlap must divide by the true set union `|A ∪ B|`, not by
    /// the larger side alone.
    #[test]
    fn jaccard_denominator_uses_true_set_union() {
        let result = explain_fragment_similarity("L", b"a\nb\nc\n", "R", b"a\nd\ne\n", 0);
        assert_eq!(
            result.score_per_mille, 200,
            "1 shared of 5 union lines must score 200, not 333"
        );
        assert!(!result.unsupported_format);
        assert!(!result.auto_delete_selected);
    }

    /// Two metadata tuples whose old pipe-delimited strings would collide
    /// must produce distinct canonical digests and structure signatures.
    #[test]
    fn pipe_injection_in_rows_produces_distinct_digests() {
        let candidate_a = tree(
            "/vol/a",
            0,
            vec![TreeFileItem {
                rel_path: "a|false|true".to_string(),
                is_dir: false,
                is_symlink: true,
                symlink_target: Some(String::new()),
                hidden: false,
                unreadable: false,
                bytes: None,
            }],
        );
        let candidate_b = tree(
            "/vol/b",
            0,
            vec![TreeFileItem {
                rel_path: "a".to_string(),
                is_dir: false,
                is_symlink: true,
                symlink_target: Some("false|true|".to_string()),
                hidden: false,
                unreadable: false,
                bytes: None,
            }],
        );
        assert_ne!(
            canonical_digest(&candidate_a),
            canonical_digest(&candidate_b),
            "length-prefixed fields must prevent pipe-injection digest collisions"
        );
        assert_ne!(
            structure_signature(&candidate_a),
            structure_signature(&candidate_b),
            "structure signature must also be injection-proof"
        );
    }

    /// Physical path normalization unifies separators and drops empty and `.`
    /// segments so root-prefixed and relative spellings compare equal.
    #[test]
    fn physical_item_path_normalizes_separators_and_dot_segments() {
        assert_eq!(
            physical_item_path("/vol/b-parent", "nested/docs/notes.txt"),
            physical_item_path("/vol/b-parent/nested/", "docs\\notes.txt"),
            "both spellings resolve to the same physical file path"
        );
        assert_eq!(
            physical_item_path("/vol/b-parent", "nested/docs/notes.txt"),
            "vol/b-parent/nested/docs/notes.txt"
        );
        assert_eq!(physical_item_path("", "./a//b/"), "a/b");
    }

    /// A surplus parent root and a surplus child nested inside it must not
    /// both contribute the same physical file bytes to reclaimable accounting,
    /// even when the overlap spans two duplicate groups; disjoint physical
    /// files under the same root prefix are still counted separately.
    #[test]
    fn nested_surplus_parent_and_child_do_not_double_count_reclaimable() {
        let top = b"0123456789"; // 10 bytes
        let notes = b"notes-content-16"; // 16 bytes
        let extra = b"0123456789abcdef0123456789"; // 26 bytes
        let parent_items = vec![
            file_item("docs/top.txt", top, false, false),
            file_item("nested/docs/notes.txt", notes, false, false),
            file_item("nested/docs/extra.txt", extra, false, false),
        ];
        let child_items = vec![
            file_item("docs/notes.txt", notes, false, false),
            file_item("docs/extra.txt", extra, false, false),
        ];

        // Parent group retains `/vol/a-retained`, so `/vol/b-parent` (52 B)
        // is surplus. Child group retains `/vol/a-child-retained`, so
        // `/vol/b-parent/nested` (42 B) is surplus; its `docs/{notes,extra}`
        // resolve to the same physical files as the parent's `nested/docs/`
        // entries and must not be counted a second time.
        let (groups, statuses) = confirm_duplicate_trees(&[
            tree("/vol/a-retained", 52, parent_items.clone()),
            tree("/vol/b-parent", 52, parent_items),
            tree("/vol/a-child-retained", 42, child_items.clone()),
            tree("/vol/b-parent/nested", 42, child_items),
        ]);
        assert_eq!(groups.len(), 2, "two layout groups form");
        let total: u64 = groups.iter().map(|group| group.reclaimable_bytes).sum();
        assert_eq!(
            total, 52,
            "overlapping nested physical files count once across groups, never 52 + 42"
        );
        let parent_group = groups
            .iter()
            .find(|group| {
                group
                    .confirmed_roots
                    .iter()
                    .any(|root| root == "/vol/b-parent")
            })
            .expect("parent layout group present");
        let child_group = groups
            .iter()
            .find(|group| {
                group
                    .confirmed_roots
                    .iter()
                    .any(|root| root == "/vol/b-parent/nested")
            })
            .expect("child layout group present");
        assert_eq!(
            parent_group.reclaimable_bytes, 52,
            "the outer surplus parent claims all shared descendant files first"
        );
        assert_eq!(
            child_group.reclaimable_bytes, 0,
            "the inner surplus child contributes no bytes already claimed by its parent"
        );
        assert!(groups.iter().all(|group| group.warnings.is_empty()));
        assert_eq!(
            status_of(&statuses, "/vol/b-parent/nested"),
            TreeMatchStatus::ConfirmedIdenticalTree
        );

        // Disjoint physical hierarchy: the parent's own items exclude
        // `nested/`, while the nested surplus root has its own files. Both
        // sets of physical files must be reclaimed, 42 + 42 = 84.
        let own_items = vec![
            file_item("notes.txt", notes, false, false),
            file_item("extra.txt", extra, false, false),
        ];
        let (disjoint_groups, disjoint_statuses) = confirm_duplicate_trees(&[
            tree("/vol/disjoint-a", 42, own_items.clone()),
            tree("/vol/disjoint-b", 42, own_items.clone()),
            tree("/vol/disjoint-b/nested", 42, own_items),
        ]);
        assert_eq!(disjoint_groups.len(), 1);
        let disjoint_group = &disjoint_groups[0];
        assert_eq!(
            disjoint_group.collapsed_nested_roots,
            vec!["/vol/disjoint-b/nested".to_string()]
        );
        assert_eq!(
            disjoint_group.reclaimable_bytes, 84,
            "disjoint own files and nested files are both reclaimed exactly once"
        );
        assert!(disjoint_group.warnings.is_empty());
        assert_eq!(
            status_of(&disjoint_statuses, "/vol/disjoint-b/nested"),
            TreeMatchStatus::ConfirmedIdenticalTree
        );
    }

    fn temp_dir(label: &str) -> PathBuf {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "diff-local-tree-sim-unit-{label}-{}-{nonce}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn streaming_file_entry(rel: &str, bytes: &[u8]) -> StreamingTreeEntry {
        let (byte_len, short_hash) = short_hash_bytes(bytes);
        StreamingTreeEntry {
            rel_path: rel.to_string(),
            is_dir: false,
            is_symlink: false,
            symlink_target: None,
            hidden: false,
            unreadable: false,
            byte_len,
            short_hash: Some(short_hash),
        }
    }

    /// `short_hash_file` streams only the bounded head/tail window, matches the
    /// in-memory byte signature, and detects head edits, tail edits and length
    /// changes while ignoring same-length middle edits.
    #[test]
    fn short_hash_file_uses_bounded_head_tail_window_and_detects_edits() {
        let dir = temp_dir("short-hash");
        let path = dir.join("big.bin");
        let data: Vec<u8> = (0..70_000usize)
            .map(|i| ((i * 37 + 11) % 251) as u8)
            .collect();
        fs::write(&path, &data).unwrap();

        let (len, hash) = short_hash_file(&path).unwrap();
        assert_eq!(len, 70_000);
        let (slice_len, slice_hash) = short_hash_bytes(&data);
        assert_eq!(len, slice_len);
        assert_eq!(
            hash, slice_hash,
            "file and byte-slice short hashes share one bounded signature"
        );
        {
            let mut counting = CountingReader {
                inner: File::open(&path).unwrap(),
                bytes_read: 0,
            };
            let (counted_len, counted_hash) = short_hash_from_reader(&mut counting).unwrap();
            assert_eq!(counted_len, 70_000);
            assert_eq!(counted_hash, hash);
            assert_eq!(
                counting.bytes_read, 8192,
                "a 70 KiB file must read only the 4 KiB head plus 4 KiB tail window"
            );
        }

        // A same-length edit in the un-read middle (beyond 4 KiB head/tail)
        // leaves the bounded signature unchanged.
        let mut middle = data.clone();
        middle[35_000] ^= 0xFF;
        fs::write(&path, &middle).unwrap();
        let (_, middle_hash) = short_hash_file(&path).unwrap();
        assert_eq!(
            middle_hash, hash,
            "middle bytes outside head/tail are not read into the signature"
        );

        // Head edit changes the signature.
        let mut head = data.clone();
        head[10] ^= 0xFF;
        fs::write(&path, &head).unwrap();
        let (_, head_hash) = short_hash_file(&path).unwrap();
        assert_ne!(head_hash, hash, "head edit must change the signature");

        // Tail edit within the final 4 KiB changes the signature.
        let mut tail = data.clone();
        tail[69_990] ^= 0xFF;
        fs::write(&path, &tail).unwrap();
        let (_, tail_hash) = short_hash_file(&path).unwrap();
        assert_ne!(tail_hash, hash, "tail edit must change the signature");

        // Size change changes the signature via exact byte_len and tail window.
        let mut grown = data.clone();
        grown.push(0x55);
        fs::write(&path, &grown).unwrap();
        let (grown_len, grown_hash) = short_hash_file(&path).unwrap();
        assert_eq!(grown_len, 70_001);
        assert_ne!(grown_hash, hash, "size change must change the signature");

        // Files at or below 8 KiB are fully hashed, so any edit is detected.
        let small = dir.join("small.bin");
        fs::write(&small, b"abcdef").unwrap();
        let (small_len, small_hash) = short_hash_file(&small).unwrap();
        assert_eq!(small_len, 6);
        fs::write(&small, b"abcdeg").unwrap();
        let (_, small_changed) = short_hash_file(&small).unwrap();
        assert_ne!(
            small_changed, small_hash,
            "small files hash full content and detect any edit"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    /// Directory streaming walk records dirs, hidden files, exact lengths and
    /// bounded short hashes without loading large files into memory.
    #[test]
    fn streaming_candidate_from_dir_records_metadata_and_bounded_hashes() {
        let dir = temp_dir("stream-dir");
        fs::create_dir_all(dir.join("sub")).unwrap();
        fs::write(dir.join("a.txt"), b"hello").unwrap();
        fs::write(dir.join(".hidden"), b"secret").unwrap();
        let big: Vec<u8> = vec![7u8; 70_000];
        fs::write(dir.join("sub/large.bin"), &big).unwrap();

        let entries = streaming_candidate_from_dir("unit-root", &dir).unwrap();
        assert_eq!(
            entries
                .iter()
                .map(|entry| entry.rel_path.as_str())
                .collect::<Vec<_>>(),
            vec![".hidden", "a.txt", "sub", "sub/large.bin"],
            "entries are deterministic and path-sorted"
        );
        let hidden = &entries[0];
        assert!(hidden.hidden && !hidden.is_dir && !hidden.unreadable);
        assert_eq!(hidden.byte_len, 6);
        assert!(hidden.short_hash.is_some());
        let file = &entries[1];
        assert_eq!(file.byte_len, 5);
        assert_eq!(file.short_hash, Some(short_hash_bytes(b"hello").1));
        let sub = &entries[2];
        assert!(sub.is_dir && sub.short_hash.is_none() && sub.byte_len == 0);
        let large = &entries[3];
        assert_eq!(large.byte_len, 70_000);
        assert_eq!(large.short_hash, Some(short_hash_bytes(&big).1));

        let _ = fs::remove_dir_all(&dir);
    }

    /// MinHash + LSH finds the near-duplicate pair among 200 trees while
    /// separating completely disjoint trees, and candidate/streaming signatures
    /// agree on the normalized feature contract.
    #[test]
    fn minhash_lsh_matches_near_duplicates_among_200_trees() {
        let base: Vec<StreamingTreeEntry> = (0..40)
            .map(|i| {
                streaming_file_entry(
                    &format!("pkg/module_{i:02}.txt"),
                    format!("shared-content-{i:02}").as_bytes(),
                )
            })
            .collect();
        let mut mutated = base.clone();
        mutated[17] = streaming_file_entry("pkg/module_17.txt", b"mutated-content-17");

        let base_sig = minhash_for_streaming_tree(&base);
        let mutated_sig = minhash_for_streaming_tree(&mutated);
        assert_ne!(base_sig, mutated_sig);

        // Streaming and in-memory candidate paths share the feature contract.
        let candidate = tree(
            "/vol/base",
            0,
            (0..40)
                .map(|i| {
                    file_item(
                        &format!("pkg/module_{i:02}.txt"),
                        format!("shared-content-{i:02}").as_bytes(),
                        false,
                        false,
                    )
                })
                .collect(),
        );
        assert_eq!(minhash_for_candidate(&candidate), base_sig);

        let mut labels: Vec<String> = vec!["tree-000".to_string(), "tree-001".to_string()];
        let mut signatures: Vec<MinHashSignature> = vec![base_sig, mutated_sig];
        for idx in 2..200 {
            let entries: Vec<StreamingTreeEntry> = (0..3)
                .map(|j| {
                    streaming_file_entry(
                        &format!("disjoint-{idx}/file_{j}.txt"),
                        format!("disjoint-payload-{idx}-{j}").as_bytes(),
                    )
                })
                .collect();
            labels.push(format!("tree-{idx:03}"));
            signatures.push(minhash_for_streaming_tree(&entries));
        }
        assert_eq!(signatures.len(), 200);

        let refs: Vec<(&str, &MinHashSignature)> = labels
            .iter()
            .map(String::as_str)
            .zip(signatures.iter())
            .collect();
        let pairs = find_similar_trees_lsh(&refs, 16);
        assert_eq!(
            pairs.len(),
            1,
            "only the near-duplicate pair shares LSH bands, got {pairs:?}"
        );
        assert_eq!(pairs[0].left_root, "tree-000");
        assert_eq!(pairs[0].right_root, "tree-001");
        assert!(pairs[0].shared_bands >= 1);
        assert!(
            pairs[0].estimated_jaccard_per_mille >= 800,
            "near-duplicate estimate too low: {}",
            pairs[0].estimated_jaccard_per_mille
        );

        // Degenerate oversized buckets are skipped deterministically.
        let flat = MinHashSignature {
            lanes: [u64::MAX; MINHASH_DIMS],
        };
        let degenerate_labels: Vec<String> = (0..(LSH_MAX_BUCKET_MEMBERS + 5))
            .map(|i| format!("empty-{i:03}"))
            .collect();
        let degenerate_refs: Vec<(&str, &MinHashSignature)> = degenerate_labels
            .iter()
            .map(String::as_str)
            .map(|label| (label, &flat))
            .collect();
        assert!(
            find_similar_trees_lsh(&degenerate_refs, 16).is_empty(),
            "oversized degenerate bucket must not expand quadratically"
        );
    }

    /// The linear path index preserves exact duplicate status classification
    /// for 200 unique trees: diverging readable peers sharing an entry path are
    /// `DifferentStructureOrLinks`, fully disjoint trees stay `UniqueTree`.
    #[test]
    fn confirm_duplicate_trees_linear_index_preserves_statuses_for_200_trees() {
        let mut trees: Vec<TreeCandidate> = Vec::with_capacity(200);
        for idx in 0..100 {
            trees.push(tree(
                &format!("/vol/diverging-{idx:03}"),
                0,
                vec![file_item(
                    "shared/notes.txt",
                    format!("payload-{idx}").as_bytes(),
                    false,
                    false,
                )],
            ));
        }
        for idx in 100..200 {
            trees.push(tree(
                &format!("/vol/unique-{idx:03}"),
                0,
                vec![file_item(
                    &format!("unique-{idx}/only.txt"),
                    format!("solo-{idx}").as_bytes(),
                    false,
                    false,
                )],
            ));
        }
        let (groups, statuses) = confirm_duplicate_trees(&trees);
        assert!(groups.is_empty(), "all 200 trees hold distinct digests");
        assert_eq!(
            statuses.len(),
            200,
            "one status row per input tree, in order"
        );
        for (idx, (root, status, note)) in statuses.iter().enumerate() {
            assert_eq!(root, &trees[idx].root_path);
            assert!(!note.is_empty());
            if idx < 100 {
                assert_eq!(
                    *status,
                    TreeMatchStatus::DifferentStructureOrLinks,
                    "{root} shares `shared/notes.txt` with diverging readable peers"
                );
            } else {
                assert_eq!(
                    *status,
                    TreeMatchStatus::UniqueTree,
                    "{root} shares no entry path with any readable peer"
                );
            }
        }
    }
}
