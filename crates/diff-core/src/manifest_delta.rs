//! Read-only manifest set-delta and deterministic move/copy ambiguity analysis.
//!
//! This module compares two [`ManifestSnapshot`] views and produces a
//! [`SetDeltaReport`] that never claims a deletion across a scan gap. An entry
//! present on one side only is demoted to [`DeltaChangeKind::BlockedUnknown`]
//! whenever the opposing side declares an excluded/unreadable/incomplete prefix
//! covering the path, or records the same path with a gap-marker entry kind
//! ([`DeltaEntryKind::Unreadable`], [`DeltaEntryKind::Excluded`],
//! [`DeltaEntryKind::Cancelled`]). Move analysis then groups Removed and Added
//! files by content revision and classifies each pairing as a unique move, a
//! copy with retained source, ambiguous duplicate content, a case-only rename,
//! or a rename-and-modify hint. All orderings are deterministic: entries are
//! processed in sorted path order and pairing is decided by content-revision
//! equality only.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use crate::model::ContentRevision;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Kind of a single entry inside a [`ManifestSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeltaEntryKind {
    /// A regular file.
    File,
    /// A directory.
    Directory,
    /// A path excluded from the scan by configuration.
    Excluded,
    /// A path that could not be read.
    Unreadable,
    /// A path whose scan was cancelled.
    Cancelled,
}

impl DeltaEntryKind {
    /// True when the kind records a scan gap rather than observed content.
    fn is_gap_marker(&self) -> bool {
        matches!(
            self,
            DeltaEntryKind::Unreadable | DeltaEntryKind::Excluded | DeltaEntryKind::Cancelled
        )
    }
}

/// One entry of a manifest snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeltaEntry {
    /// Path of the entry.
    pub path: String,
    /// Filesystem object kind.
    pub kind: DeltaEntryKind,
    /// Size in bytes, when known.
    pub size_bytes: Option<u64>,
    /// Content revision of the entry, when recorded.
    pub revision: Option<ContentRevision>,
    /// Key used to align entries across snapshots.
    pub conflict_key: String,
    /// Scanner note, when present.
    pub reason: Option<String>,
}

/// A read-only view of one side of a comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestSnapshot {
    /// Label of the revision this snapshot was taken at.
    pub revision_label: String,
    /// All entries observed on this side.
    pub entries: Vec<DeltaEntry>,
    /// Path prefixes the scan deliberately skipped.
    pub excluded_prefixes: Vec<String>,
    /// Path prefixes the scan could not read.
    pub unreadable_prefixes: Vec<String>,
    /// Path prefixes whose scan ended with partial results.
    pub incomplete_prefixes: Vec<String>,
}

/// How duplicate alignment keys are treated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CollectionMode {
    /// Keys must be unique per side; duplicates make the delta incomplete.
    UniqueKey,
    /// Duplicate keys are legal and paired by content revision.
    UnorderedMultiset,
}

/// Classification of one aligned delta row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeltaChangeKind {
    /// Present only on the right side.
    Added,
    /// Present only on the left side.
    Removed,
    /// Same key and kind, different content revision.
    Modified,
    /// Same key but different entry kinds, for example File vs Directory.
    TypeConflict,
    /// Same key and kind, identical content revision.
    Unchanged,
    /// Alignment key occurred more than once on one side in UniqueKey mode.
    DuplicateKey,
    /// A safe verdict was impossible because of a scan gap or missing data.
    BlockedUnknown,
}

/// One aligned row of a [`SetDeltaReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeltaItem {
    /// Alignment key of the row.
    pub key: String,
    /// Path on the left side, when the row has one.
    pub left_path: Option<String>,
    /// Path on the right side, when the row has one.
    pub right_path: Option<String>,
    /// Entry kind on the left side.
    pub left_kind: Option<DeltaEntryKind>,
    /// Entry kind on the right side.
    pub right_kind: Option<DeltaEntryKind>,
    /// Content revision on the left side, when recorded.
    pub left_revision: Option<ContentRevision>,
    /// Content revision on the right side, when recorded.
    pub right_revision: Option<ContentRevision>,
    /// Verdict for this row.
    pub kind: DeltaChangeKind,
    /// Explanation for non-trivial verdicts.
    pub reason: Option<String>,
}

/// Outcome of [`compute_set_delta`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetDeltaReport {
    /// False when duplicates or gap-blocked verdicts make the delta incomplete.
    pub complete: bool,
    /// Keys occurring more than once on one side (UniqueKey mode).
    pub duplicate_keys: Vec<String>,
    /// Gap prefixes that caused at least one [`DeltaChangeKind::BlockedUnknown`].
    pub unknown_subtrees: Vec<String>,
    /// Aligned rows, ordered by key.
    pub items: Vec<DeltaItem>,
}

/// Verdict for a move/copy hypothesis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MoveStatus {
    /// Unambiguous move; safe to report.
    UniqueMove,
    /// The same content is retained at another path on the destination side.
    CopyWithRetainedSource,
    /// Several Removed or Added entries share one content revision.
    AmbiguousContent,
    /// The path pair differs only by ASCII case.
    CaseOnlyChange,
    /// Same basename after case normalization but different content.
    RenameAndModifyHint,
}

/// One move/copy hypothesis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MoveCandidate {
    /// Path on the left side of the hypothesis.
    pub left_path: String,
    /// Path on the right side of the hypothesis.
    pub right_path: String,
    /// Verdict for this hypothesis.
    pub status: MoveStatus,
    /// Content revision backing the pairing, when known.
    pub digest: Option<ContentRevision>,
    /// True when the pair differs only by ASCII case.
    pub case_only: bool,
    /// Human-readable explanation of the verdict.
    pub confidence_note: String,
}

/// Result of [`analyze_moves`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MoveAnalysisReport {
    /// Pairings safe to report as moves.
    pub deterministic_moves: Vec<MoveCandidate>,
    /// Pairings that require caller or human review.
    pub candidates: Vec<MoveCandidate>,
    /// Number of emitted pairings (deterministic moves plus candidates).
    pub symmetrical_pair_count: usize,
}

/// Gap-marker kinds indexed by path for one snapshot.
fn gap_kinds(snapshot: &ManifestSnapshot) -> BTreeMap<&str, DeltaEntryKind> {
    let mut map = BTreeMap::new();
    for entry in &snapshot.entries {
        if entry.kind.is_gap_marker() {
            map.entry(entry.path.as_str())
                .or_insert_with(|| entry.kind.clone());
        }
    }
    map
}

/// Whether `path` lies under `prefix` on a path-segment boundary. A prefix
/// `"foo"` covers `"foo"` and `"foo/..."` but never `"foobar/..."`. An empty
/// prefix never matches arbitrarily; a root prefix `"/"` covers absolute
/// paths only.
fn prefix_covers_path(path: &str, prefix: &str) -> bool {
    let norm = prefix.trim_end_matches('/');
    if norm.is_empty() {
        if prefix.is_empty() {
            false
        } else {
            path.starts_with('/')
        }
    } else if path == norm {
        true
    } else {
        path.strip_prefix(norm)
            .is_some_and(|rest| rest.starts_with('/'))
    }
}

/// First gap prefix of `snapshot` covering `path`, in declaration order.
fn blocking_prefix<'a>(path: &str, snapshot: &'a ManifestSnapshot) -> Option<&'a str> {
    snapshot
        .excluded_prefixes
        .iter()
        .chain(snapshot.unreadable_prefixes.iter())
        .chain(snapshot.incomplete_prefixes.iter())
        .find(|prefix| prefix_covers_path(path, prefix.as_str()))
        .map(String::as_str)
}

/// Why `path` cannot be safely declared Removed/Added against `side`.
fn block_reason(
    path: &str,
    side: &ManifestSnapshot,
    gaps: &BTreeMap<&str, DeltaEntryKind>,
) -> Option<String> {
    if let Some(kind) = gaps.get(path) {
        return Some(format!(
            "opposing side records this path as {kind:?}; presence cannot be confirmed"
        ));
    }
    if let Some(prefix) = blocking_prefix(path, side) {
        return Some(format!(
            "path lies under incomplete scan prefix {prefix:?} on the opposing side"
        ));
    }
    None
}

/// Verdict for a one-to-one pairing of entries sharing one key.
/// The third tuple element flags rows that make the report incomplete.
fn pair_verdict(l: &DeltaEntry, r: &DeltaEntry) -> (DeltaChangeKind, Option<String>, bool) {
    if l.kind.is_gap_marker() || r.kind.is_gap_marker() {
        return (
            DeltaChangeKind::BlockedUnknown,
            Some(
                "one side records this path with a gap marker; content cannot be compared"
                    .to_string(),
            ),
            true,
        );
    }
    if l.kind != r.kind {
        return (
            DeltaChangeKind::TypeConflict,
            Some(format!(
                "entry kind changed from {:?} to {:?}",
                l.kind, r.kind
            )),
            false,
        );
    }
    match (&l.revision, &r.revision) {
        (Some(a), Some(b)) if a == b => (DeltaChangeKind::Unchanged, None, false),
        (Some(_), Some(_)) => (DeltaChangeKind::Modified, None, false),
        _ => (
            DeltaChangeKind::BlockedUnknown,
            Some("content revision missing on at least one side".to_string()),
            true,
        ),
    }
}

/// Mutable accumulator for delta rows.
struct Builder {
    items: Vec<DeltaItem>,
    duplicate_keys: Vec<String>,
    unknown_subtrees: Vec<String>,
    complete: bool,
}

impl Builder {
    fn new() -> Self {
        Builder {
            items: Vec::new(),
            duplicate_keys: Vec::new(),
            unknown_subtrees: Vec::new(),
            complete: true,
        }
    }

    /// Record a gap prefix once.
    fn note_prefix(&mut self, prefix: &str) {
        if !self.unknown_subtrees.iter().any(|p| p == prefix) {
            self.unknown_subtrees.push(prefix.to_string());
        }
    }

    /// Emit one row, filling whichever sides are present.
    fn emit_row(
        &mut self,
        key: &str,
        l: Option<&DeltaEntry>,
        r: Option<&DeltaEntry>,
        kind: DeltaChangeKind,
        reason: Option<String>,
    ) {
        self.items.push(DeltaItem {
            key: key.to_string(),
            left_path: l.map(|e| e.path.clone()),
            right_path: r.map(|e| e.path.clone()),
            left_kind: l.map(|e| e.kind.clone()),
            right_kind: r.map(|e| e.kind.clone()),
            left_revision: l.and_then(|e| e.revision.clone()),
            right_revision: r.and_then(|e| e.revision.clone()),
            kind,
            reason,
        });
    }

    /// Emit a one-sided entry as Removed/Added, or BlockedUnknown across a gap.
    fn emit_one_side(
        &mut self,
        entry: &DeltaEntry,
        on_left: bool,
        side: &ManifestSnapshot,
        gaps: &BTreeMap<&str, DeltaEntryKind>,
    ) {
        let reason = if entry.kind.is_gap_marker() {
            Some(format!(
                "this side records the path as {:?}; presence cannot be confirmed",
                entry.kind
            ))
        } else {
            block_reason(&entry.path, side, gaps)
        };
        if let Some(reason) = reason {
            if let Some(prefix) = blocking_prefix(&entry.path, side) {
                self.note_prefix(prefix);
            }
            self.complete = false;
            let l = on_left.then_some(entry);
            let r = (!on_left).then_some(entry);
            self.emit_row(
                &entry.conflict_key,
                l,
                r,
                DeltaChangeKind::BlockedUnknown,
                Some(reason),
            );
        } else if on_left {
            self.emit_row(
                &entry.conflict_key,
                Some(entry),
                None,
                DeltaChangeKind::Removed,
                None,
            );
        } else {
            self.emit_row(
                &entry.conflict_key,
                None,
                Some(entry),
                DeltaChangeKind::Added,
                None,
            );
        }
    }
}

/// Compare two snapshots and produce a deterministic set delta.
///
/// In [`CollectionMode::UniqueKey`] mode a key occurring more than once on one
/// side emits [`DeltaChangeKind::DuplicateKey`] rows, pushes the key into
/// `duplicate_keys`, and sets `complete = false`. In
/// [`CollectionMode::UnorderedMultiset`] mode duplicate keys are legal: the
/// entries of each key are sorted by path and paired by equal content revision,
/// so `A, A, B` vs `B, A, C` leaves one Removed (the extra A) and one Added (C)
/// with the shared entries Unchanged.
///
/// Gap safety is unconditional: a one-sided entry is never reported Removed or
/// Added when the opposing side declares an excluded/unreadable/incomplete
/// prefix covering its path or records the same path with a gap-marker kind.
/// Such entries become [`DeltaChangeKind::BlockedUnknown`] with a reason, the
/// blocking prefix lands in `unknown_subtrees`, and `complete = false`.
///
/// Same-key rows with different entry kinds become
/// [`DeltaChangeKind::TypeConflict`]. Equal recorded revisions become
/// [`DeltaChangeKind::Unchanged`]; a missing revision on either side becomes
/// [`DeltaChangeKind::BlockedUnknown`] and makes the report incomplete.
pub fn compute_set_delta(
    left: &ManifestSnapshot,
    right: &ManifestSnapshot,
    mode: CollectionMode,
) -> SetDeltaReport {
    let mut b = Builder::new();
    let left_gaps = gap_kinds(left);
    let right_gaps = gap_kinds(right);
    let mut left_groups: BTreeMap<&str, Vec<&DeltaEntry>> = BTreeMap::new();
    let mut right_groups: BTreeMap<&str, Vec<&DeltaEntry>> = BTreeMap::new();
    for entry in &left.entries {
        left_groups
            .entry(entry.conflict_key.as_str())
            .or_default()
            .push(entry);
    }
    for entry in &right.entries {
        right_groups
            .entry(entry.conflict_key.as_str())
            .or_default()
            .push(entry);
    }
    let keys: BTreeSet<&str> = left_groups
        .keys()
        .chain(right_groups.keys())
        .copied()
        .collect();
    for key in keys {
        let mut ls: Vec<&DeltaEntry> = left_groups.get(key).cloned().unwrap_or_default();
        ls.sort_by_key(|e| e.path.as_str());
        let mut rs: Vec<&DeltaEntry> = right_groups.get(key).cloned().unwrap_or_default();
        rs.sort_by_key(|e| e.path.as_str());
        let duplicate = mode == CollectionMode::UniqueKey && (ls.len() > 1 || rs.len() > 1);
        if duplicate {
            b.duplicate_keys.push(key.to_string());
            b.complete = false;
            b.emit_row(
                key,
                ls.first().copied(),
                rs.first().copied(),
                DeltaChangeKind::DuplicateKey,
                Some(
                    "alignment key occurs more than once on one side in UniqueKey mode".to_string(),
                ),
            );
        } else if ls.len() == 1 && rs.len() == 1 {
            let (kind, reason, blocks) = pair_verdict(ls[0], rs[0]);
            if blocks {
                b.complete = false;
            }
            b.emit_row(key, Some(ls[0]), Some(rs[0]), kind, reason);
        } else {
            let mut used_right = vec![false; rs.len()];
            for l in &ls {
                let hit = rs.iter().enumerate().find(|(pos, r)| {
                    !used_right[*pos]
                        && r.kind == l.kind
                        && l.revision.is_some()
                        && r.revision == l.revision
                });
                match hit {
                    Some((pos, r)) => {
                        used_right[pos] = true;
                        b.emit_row(key, Some(l), Some(r), DeltaChangeKind::Unchanged, None);
                    }
                    None => b.emit_one_side(l, true, right, &right_gaps),
                }
            }
            for (pos, r) in rs.iter().enumerate() {
                if !used_right[pos] {
                    b.emit_one_side(r, false, left, &left_gaps);
                }
            }
        }
    }
    b.duplicate_keys.sort();
    b.unknown_subtrees.sort();
    SetDeltaReport {
        complete: b.complete,
        duplicate_keys: b.duplicate_keys,
        unknown_subtrees: b.unknown_subtrees,
        items: b.items,
    }
}

/// Last path segment of `path`.
fn basename(path: &str) -> &str {
    match path.rfind('/') {
        Some(idx) => &path[idx + 1..],
        None => path,
    }
}

/// True when `a` and `b` differ only by ASCII case.
fn case_only_diff(a: &str, b: &str) -> bool {
    a != b && a.eq_ignore_ascii_case(b)
}

/// Build one move/copy hypothesis.
fn hypothesis(
    left_path: &str,
    right_path: &str,
    status: MoveStatus,
    digest: Option<&ContentRevision>,
    case_only: bool,
    note: &str,
) -> MoveCandidate {
    MoveCandidate {
        left_path: left_path.to_string(),
        right_path: right_path.to_string(),
        status,
        digest: digest.cloned(),
        case_only,
        confidence_note: note.to_string(),
    }
}

/// Analyze Removed/Added file rows of `delta` as move/copy hypotheses.
///
/// Only files with a recorded content revision participate. Path pairs that
/// differ only by ASCII case are emitted as [`MoveStatus::UniqueMove`] flagged
/// `case_only` when their digests match, or as [`MoveStatus::CaseOnlyChange`]
/// candidates when they differ. Remaining one-to-one digest matches become
/// [`MoveStatus::UniqueMove`] unless the same digest is retained at another
/// path on the right side, in which case they become
/// [`MoveStatus::CopyWithRetainedSource`]. Digests shared by several Removed or
/// Added entries emit every sorted pairing as [`MoveStatus::AmbiguousContent`]
/// and never enter `deterministic_moves`. Unmatched pairs whose basenames agree
/// after case normalization but whose digests differ emit
/// [`MoveStatus::RenameAndModifyHint`] candidates. Swapping the two snapshots
/// reproduces the same pairings with `(left_path, right_path)` inverted.
pub fn analyze_moves(
    delta: &SetDeltaReport,
    _left: &ManifestSnapshot,
    right: &ManifestSnapshot,
) -> MoveAnalysisReport {
    let mut removed: Vec<&DeltaItem> = delta
        .items
        .iter()
        .filter(|item| {
            item.kind == DeltaChangeKind::Removed
                && item.left_kind == Some(DeltaEntryKind::File)
                && item.left_revision.is_some()
        })
        .collect();
    removed.sort_by_key(|item| item.left_path.clone().unwrap_or_default());
    let mut added: Vec<&DeltaItem> = delta
        .items
        .iter()
        .filter(|item| {
            item.kind == DeltaChangeKind::Added
                && item.right_kind == Some(DeltaEntryKind::File)
                && item.right_revision.is_some()
        })
        .collect();
    added.sort_by_key(|item| item.right_path.clone().unwrap_or_default());

    let mut deterministic: Vec<MoveCandidate> = Vec::new();
    let mut candidates: Vec<MoveCandidate> = Vec::new();
    let mut rem_used = vec![false; removed.len()];
    let mut add_used = vec![false; added.len()];

    // Pass 1: case-only path pairs.
    for li in 0..removed.len() {
        if rem_used[li] {
            continue;
        }
        let lpath = removed[li].left_path.as_deref().unwrap_or_default();
        let hit = added
            .iter()
            .enumerate()
            .find(|(ai, a)| {
                !add_used[*ai] && case_only_diff(lpath, a.right_path.as_deref().unwrap_or_default())
            })
            .map(|(ai, _)| ai);
        if let Some(ai) = hit {
            rem_used[li] = true;
            add_used[ai] = true;
            let rpath = added[ai].right_path.as_deref().unwrap_or_default();
            let digest = removed[li].left_revision.as_ref();
            if digest == added[ai].right_revision.as_ref() {
                deterministic.push(hypothesis(
                    lpath,
                    rpath,
                    MoveStatus::UniqueMove,
                    digest,
                    true,
                    "path pair differs only by ASCII case and content revision matches",
                ));
            } else {
                candidates.push(hypothesis(
                    lpath,
                    rpath,
                    MoveStatus::CaseOnlyChange,
                    digest,
                    true,
                    "path pair differs only by ASCII case but content revision differs",
                ));
            }
        }
    }

    // Pass 2: digest groups among the remaining rows.
    let mut groups: Vec<(ContentRevision, Vec<usize>, Vec<usize>)> = Vec::new();
    for (li, item) in removed.iter().enumerate() {
        if rem_used[li] {
            continue;
        }
        let digest = item.left_revision.clone().expect("filtered above");
        match groups.iter_mut().find(|(d, _, _)| *d == digest) {
            Some(group) => group.1.push(li),
            None => groups.push((digest, vec![li], Vec::new())),
        }
    }
    for (ai, item) in added.iter().enumerate() {
        if add_used[ai] {
            continue;
        }
        let digest = item.right_revision.clone().expect("filtered above");
        match groups.iter_mut().find(|(d, _, _)| *d == digest) {
            Some(group) => group.2.push(ai),
            None => groups.push((digest, Vec::new(), vec![ai])),
        }
    }
    for (digest, rem_ids, add_ids) in &groups {
        if rem_ids.is_empty() || add_ids.is_empty() {
            continue;
        }
        if rem_ids.len() == 1 && add_ids.len() == 1 {
            let li = rem_ids[0];
            let ai = add_ids[0];
            rem_used[li] = true;
            add_used[ai] = true;
            let lpath = removed[li].left_path.as_deref().unwrap_or_default();
            let rpath = added[ai].right_path.as_deref().unwrap_or_default();
            let retained = right
                .entries
                .iter()
                .any(|e| e.revision.as_ref() == Some(digest) && e.path != rpath);
            if retained {
                candidates.push(hypothesis(
                    lpath,
                    rpath,
                    MoveStatus::CopyWithRetainedSource,
                    Some(digest),
                    false,
                    "same content revision is retained at another path on the right side",
                ));
            } else {
                deterministic.push(hypothesis(
                    lpath,
                    rpath,
                    MoveStatus::UniqueMove,
                    Some(digest),
                    false,
                    "single Removed and single Added entry share this content revision with no retained copy",
                ));
            }
        } else {
            for &li in rem_ids {
                rem_used[li] = true;
            }
            for &ai in add_ids {
                add_used[ai] = true;
            }
            for i in 0..rem_ids.len().min(add_ids.len()) {
                let lpath = removed[rem_ids[i]].left_path.as_deref().unwrap_or_default();
                let rpath = added[add_ids[i]].right_path.as_deref().unwrap_or_default();
                candidates.push(hypothesis(
                    lpath,
                    rpath,
                    MoveStatus::AmbiguousContent,
                    Some(digest),
                    false,
                    "several Removed or Added entries share this content revision; pairing is not unique",
                ));
            }
        }
    }

    // Pass 3: rename-and-modify hints for unmatched basename matches.
    for li in 0..removed.len() {
        if rem_used[li] {
            continue;
        }
        let lpath = removed[li].left_path.as_deref().unwrap_or_default();
        let lb = basename(lpath).to_ascii_lowercase();
        if let Some((ai, _)) = added.iter().enumerate().find(|(ai, a)| {
            !add_used[*ai]
                && basename(a.right_path.as_deref().unwrap_or_default()).to_ascii_lowercase() == lb
        }) {
            rem_used[li] = true;
            add_used[ai] = true;
            candidates.push(hypothesis(
                lpath,
                added[ai].right_path.as_deref().unwrap_or_default(),
                MoveStatus::RenameAndModifyHint,
                removed[li].left_revision.as_ref(),
                false,
                "basename matches after case normalization but content revision differs",
            ));
        }
    }

    deterministic.sort_by(|a, b| (&a.left_path, &a.right_path).cmp(&(&b.left_path, &b.right_path)));
    candidates.sort_by(|a, b| (&a.left_path, &a.right_path).cmp(&(&b.left_path, &b.right_path)));
    let symmetrical_pair_count = deterministic.len() + candidates.len();
    MoveAnalysisReport {
        deterministic_moves: deterministic,
        candidates,
        symmetrical_pair_count,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rev(hash: &str) -> ContentRevision {
        ContentRevision(hash.to_string())
    }

    fn file(path: &str, revision: Option<ContentRevision>) -> DeltaEntry {
        DeltaEntry {
            path: path.to_string(),
            kind: DeltaEntryKind::File,
            size_bytes: Some(10),
            revision,
            conflict_key: path.to_string(),
            reason: None,
        }
    }

    fn keyed(path: &str, key: &str, revision: Option<ContentRevision>) -> DeltaEntry {
        DeltaEntry {
            conflict_key: key.to_string(),
            ..file(path, revision)
        }
    }

    fn snap(label: &str, entries: Vec<DeltaEntry>) -> ManifestSnapshot {
        snap_with(label, entries, &[], &[], &[])
    }

    fn snap_with(
        label: &str,
        entries: Vec<DeltaEntry>,
        excluded: &[&str],
        unreadable: &[&str],
        incomplete: &[&str],
    ) -> ManifestSnapshot {
        ManifestSnapshot {
            revision_label: label.to_string(),
            entries,
            excluded_prefixes: excluded.iter().map(|s| s.to_string()).collect(),
            unreadable_prefixes: unreadable.iter().map(|s| s.to_string()).collect(),
            incomplete_prefixes: incomplete.iter().map(|s| s.to_string()).collect(),
        }
    }

    fn verdict(report: &SetDeltaReport, path: &str) -> DeltaChangeKind {
        report
            .items
            .iter()
            .find(|item| {
                item.left_path.as_deref() == Some(path) || item.right_path.as_deref() == Some(path)
            })
            .map(|item| item.kind.clone())
            .unwrap_or_else(|| panic!("no delta row covers path {path}"))
    }

    #[test]
    fn unchanged_and_modified_and_missing_revision() {
        let left = snap(
            "l",
            vec![
                file("same.txt", Some(rev("r1"))),
                file("diff.txt", Some(rev("r1"))),
                file("norev.txt", None),
            ],
        );
        let right = snap(
            "r",
            vec![
                file("same.txt", Some(rev("r1"))),
                file("diff.txt", Some(rev("r2"))),
                file("norev.txt", None),
            ],
        );
        let report = compute_set_delta(&left, &right, CollectionMode::UniqueKey);
        assert_eq!(verdict(&report, "same.txt"), DeltaChangeKind::Unchanged);
        assert_eq!(verdict(&report, "diff.txt"), DeltaChangeKind::Modified);
        assert_eq!(
            verdict(&report, "norev.txt"),
            DeltaChangeKind::BlockedUnknown
        );
        assert!(!report.complete);
    }

    #[test]
    fn zero_byte_file_with_equal_revision_is_unchanged() {
        let mut a = file("empty.bin", Some(rev("r0")));
        a.size_bytes = Some(0);
        let mut b = file("empty.bin", Some(rev("r0")));
        b.size_bytes = Some(0);
        let left = snap("l", vec![a]);
        let right = snap("r", vec![b]);
        let report = compute_set_delta(&left, &right, CollectionMode::UniqueKey);
        assert_eq!(verdict(&report, "empty.bin"), DeltaChangeKind::Unchanged);
    }

    #[test]
    fn type_conflict_file_vs_directory() {
        let left = snap("l", vec![file("node", Some(rev("r1")))]);
        let right = snap(
            "r",
            vec![DeltaEntry {
                kind: DeltaEntryKind::Directory,
                ..file("node", None)
            }],
        );
        let report = compute_set_delta(&left, &right, CollectionMode::UniqueKey);
        assert_eq!(verdict(&report, "node"), DeltaChangeKind::TypeConflict);
    }

    #[test]
    fn unreadable_prefix_blocks_false_deletion() {
        let left = snap("l", vec![file("cache/x.txt", Some(rev("r1")))]);
        let right = snap_with("r", vec![], &[], &["cache/"], &[]);
        let report = compute_set_delta(&left, &right, CollectionMode::UniqueKey);
        assert_eq!(
            verdict(&report, "cache/x.txt"),
            DeltaChangeKind::BlockedUnknown
        );
        assert!(!report.complete);
        assert_eq!(report.unknown_subtrees, vec!["cache/".to_string()]);
    }

    #[test]
    fn excluded_and_incomplete_prefixes_block_false_additions() {
        let left = snap_with("l", vec![], &["vendor/"], &[], &["partial/"]);
        let right = snap(
            "r",
            vec![
                file("vendor/lib.rs", Some(rev("r1"))),
                file("partial/z.txt", Some(rev("r2"))),
            ],
        );
        let report = compute_set_delta(&left, &right, CollectionMode::UniqueKey);
        assert_eq!(
            verdict(&report, "vendor/lib.rs"),
            DeltaChangeKind::BlockedUnknown
        );
        assert_eq!(
            verdict(&report, "partial/z.txt"),
            DeltaChangeKind::BlockedUnknown
        );
        assert!(!report.complete);
    }

    #[test]
    fn gap_marker_entry_blocks_false_verdict() {
        let left = snap("l", vec![file("secret/a.txt", Some(rev("r1")))]);
        let right = snap(
            "r",
            vec![DeltaEntry {
                kind: DeltaEntryKind::Unreadable,
                ..file("secret/a.txt", None)
            }],
        );
        let report = compute_set_delta(&left, &right, CollectionMode::UniqueKey);
        assert_eq!(
            verdict(&report, "secret/a.txt"),
            DeltaChangeKind::BlockedUnknown
        );
        assert!(!report.complete);

        let left2 = snap(
            "l2",
            vec![DeltaEntry {
                kind: DeltaEntryKind::Excluded,
                ..file("vendor/x.rs", None)
            }],
        );
        let right2 = snap("r2", vec![file("vendor/x.rs", Some(rev("r1")))]);
        let report2 = compute_set_delta(&left2, &right2, CollectionMode::UniqueKey);
        assert_eq!(
            verdict(&report2, "vendor/x.rs"),
            DeltaChangeKind::BlockedUnknown
        );
        assert!(!report2.complete);
    }

    #[test]
    fn unique_key_mode_reports_duplicates() {
        let left = snap(
            "l",
            vec![
                keyed("a1.txt", "dup", Some(rev("r1"))),
                keyed("a2.txt", "dup", Some(rev("r2"))),
            ],
        );
        let right = snap("r", vec![file("b.txt", Some(rev("r3")))]);
        let report = compute_set_delta(&left, &right, CollectionMode::UniqueKey);
        assert!(!report.complete);
        assert_eq!(report.duplicate_keys, vec!["dup".to_string()]);
        assert!(report
            .items
            .iter()
            .any(|item| item.kind == DeltaChangeKind::DuplicateKey && item.key == "dup"));
    }

    #[test]
    fn multiset_pairs_equal_revisions_leaving_one_removed_and_one_added() {
        let left = snap(
            "l",
            vec![
                keyed("a1", "k", Some(rev("r1"))),
                keyed("a2", "k", Some(rev("r1"))),
                keyed("b", "k", Some(rev("r2"))),
            ],
        );
        let right = snap(
            "r",
            vec![
                keyed("b", "k", Some(rev("r2"))),
                keyed("a3", "k", Some(rev("r1"))),
                keyed("c", "k", Some(rev("r3"))),
            ],
        );
        let report = compute_set_delta(&left, &right, CollectionMode::UnorderedMultiset);
        let removed: Vec<&str> = report
            .items
            .iter()
            .filter(|i| i.kind == DeltaChangeKind::Removed)
            .map(|i| i.left_path.as_deref().unwrap())
            .collect();
        let added: Vec<&str> = report
            .items
            .iter()
            .filter(|i| i.kind == DeltaChangeKind::Added)
            .map(|i| i.right_path.as_deref().unwrap())
            .collect();
        assert_eq!(removed, vec!["a2"]);
        assert_eq!(added, vec!["c"]);
        assert_eq!(
            report
                .items
                .iter()
                .filter(|i| i.kind == DeltaChangeKind::Unchanged)
                .count(),
            2
        );
    }

    fn unique_move_snapshots() -> (ManifestSnapshot, ManifestSnapshot) {
        (
            snap("l", vec![file("old/a.txt", Some(rev("r1")))]),
            snap("r", vec![file("new/a.txt", Some(rev("r1")))]),
        )
    }

    #[test]
    fn unique_move_is_deterministic() {
        let (left, right) = unique_move_snapshots();
        let delta = compute_set_delta(&left, &right, CollectionMode::UniqueKey);
        let moves = analyze_moves(&delta, &left, &right);
        assert_eq!(moves.deterministic_moves.len(), 1);
        assert_eq!(moves.deterministic_moves[0].status, MoveStatus::UniqueMove);
        assert_eq!(moves.deterministic_moves[0].left_path, "old/a.txt");
        assert_eq!(moves.deterministic_moves[0].right_path, "new/a.txt");
        assert!(!moves.deterministic_moves[0].case_only);
        assert!(moves.candidates.is_empty());
        assert_eq!(moves.symmetrical_pair_count, 1);
    }

    #[test]
    fn copy_with_retained_source_goes_to_candidates() {
        let left = snap(
            "l",
            vec![
                file("src/a.txt", Some(rev("r1"))),
                file("src/keep.txt", Some(rev("r1"))),
            ],
        );
        let right = snap(
            "r",
            vec![
                file("dst/a.txt", Some(rev("r1"))),
                file("src/keep.txt", Some(rev("r1"))),
            ],
        );
        let delta = compute_set_delta(&left, &right, CollectionMode::UniqueKey);
        let moves = analyze_moves(&delta, &left, &right);
        assert!(moves.deterministic_moves.is_empty());
        assert_eq!(moves.candidates.len(), 1);
        assert_eq!(
            moves.candidates[0].status,
            MoveStatus::CopyWithRetainedSource
        );
        assert_eq!(moves.candidates[0].left_path, "src/a.txt");
        assert_eq!(moves.candidates[0].right_path, "dst/a.txt");
    }

    #[test]
    fn two_by_two_shared_digest_is_ambiguous() {
        let left = snap(
            "l",
            vec![
                file("l1.txt", Some(rev("r1"))),
                file("l2.txt", Some(rev("r1"))),
            ],
        );
        let right = snap(
            "r",
            vec![
                file("r1.txt", Some(rev("r1"))),
                file("r2.txt", Some(rev("r1"))),
            ],
        );
        let delta = compute_set_delta(&left, &right, CollectionMode::UniqueKey);
        let moves = analyze_moves(&delta, &left, &right);
        assert!(moves.deterministic_moves.is_empty());
        assert_eq!(moves.candidates.len(), 2);
        assert!(moves
            .candidates
            .iter()
            .all(|c| c.status == MoveStatus::AmbiguousContent));
        assert_eq!(symmetrical_pair_count_check(&moves), 2);
    }

    fn symmetrical_pair_count_check(report: &MoveAnalysisReport) -> usize {
        report.symmetrical_pair_count
    }

    #[test]
    fn case_only_change_with_same_digest_is_unique_move_flagged() {
        let left = snap("l", vec![file("Report.txt", Some(rev("r1")))]);
        let right = snap("r", vec![file("report.txt", Some(rev("r1")))]);
        let delta = compute_set_delta(&left, &right, CollectionMode::UniqueKey);
        let moves = analyze_moves(&delta, &left, &right);
        assert_eq!(moves.deterministic_moves.len(), 1);
        assert_eq!(moves.deterministic_moves[0].status, MoveStatus::UniqueMove);
        assert!(moves.deterministic_moves[0].case_only);
    }

    #[test]
    fn case_only_change_with_different_digest_is_hint() {
        let left = snap("l", vec![file("Report.txt", Some(rev("r1")))]);
        let right = snap("r", vec![file("report.txt", Some(rev("r2")))]);
        let delta = compute_set_delta(&left, &right, CollectionMode::UniqueKey);
        let moves = analyze_moves(&delta, &left, &right);
        assert!(moves.deterministic_moves.is_empty());
        assert_eq!(moves.candidates.len(), 1);
        assert_eq!(moves.candidates[0].status, MoveStatus::CaseOnlyChange);
        assert!(moves.candidates[0].case_only);
    }

    #[test]
    fn rename_and_modify_hint_only() {
        let left = snap("l", vec![file("dirA/notes.txt", Some(rev("r1")))]);
        let right = snap("r", vec![file("dirB/NOTES.txt", Some(rev("r2")))]);
        let delta = compute_set_delta(&left, &right, CollectionMode::UniqueKey);
        let moves = analyze_moves(&delta, &left, &right);
        assert!(moves.deterministic_moves.is_empty());
        assert_eq!(moves.candidates.len(), 1);
        assert_eq!(moves.candidates[0].status, MoveStatus::RenameAndModifyHint);
    }

    #[test]
    fn swapping_snapshots_inverts_pairs_symmetrically() {
        let (left, right) = unique_move_snapshots();
        let forward = analyze_moves(
            &compute_set_delta(&left, &right, CollectionMode::UniqueKey),
            &left,
            &right,
        );
        let backward = analyze_moves(
            &compute_set_delta(&right, &left, CollectionMode::UniqueKey),
            &right,
            &left,
        );
        assert_eq!(
            forward.deterministic_moves.len(),
            backward.deterministic_moves.len()
        );
        assert_eq!(
            forward.deterministic_moves[0].left_path,
            backward.deterministic_moves[0].right_path
        );
        assert_eq!(
            forward.deterministic_moves[0].right_path,
            backward.deterministic_moves[0].left_path
        );
        assert_eq!(
            forward.symmetrical_pair_count,
            backward.symmetrical_pair_count
        );
    }

    #[test]
    fn excluded_prefix_requires_a_path_segment_boundary() {
        let left = snap_with("l", vec![], &["foo"], &[], &[]);
        let right = snap(
            "r",
            vec![
                file("foobar/a.txt", Some(rev("r1"))),
                file("foo/a.txt", Some(rev("r2"))),
                file("foo", Some(rev("r3"))),
            ],
        );
        let report = compute_set_delta(&left, &right, CollectionMode::UniqueKey);
        assert_eq!(
            verdict(&report, "foobar/a.txt"),
            DeltaChangeKind::Added,
            "prefix `foo` must not block `foobar/a.txt`"
        );
        assert_eq!(
            verdict(&report, "foo/a.txt"),
            DeltaChangeKind::BlockedUnknown
        );
        assert_eq!(verdict(&report, "foo"), DeltaChangeKind::BlockedUnknown);
        assert!(!report.complete);
        assert_eq!(report.unknown_subtrees, vec!["foo".to_string()]);

        let left_removed = snap("l2", vec![file("foobar/b.txt", Some(rev("r1")))]);
        let right_excluded = snap_with("r2", vec![], &["foo"], &[], &[]);
        let report_removed =
            compute_set_delta(&left_removed, &right_excluded, CollectionMode::UniqueKey);
        assert_eq!(
            verdict(&report_removed, "foobar/b.txt"),
            DeltaChangeKind::Removed,
            "prefix `foo` must not block removals under `foobar/`"
        );
        assert!(report_removed.complete);
    }

    #[test]
    fn ambiguous_duplicate_digest_never_leaks_into_rename_and_modify_hint() {
        let left = snap(
            "l",
            vec![
                file("dirA/notes.txt", Some(rev("r1"))),
                file("dirB/other.txt", Some(rev("r1"))),
            ],
        );
        let right = snap(
            "r",
            vec![
                file("dirC/notes.txt", Some(rev("r1"))),
                file("dirD/other.txt", Some(rev("r1"))),
            ],
        );
        let delta = compute_set_delta(&left, &right, CollectionMode::UniqueKey);
        let moves = analyze_moves(&delta, &left, &right);
        assert!(moves.deterministic_moves.is_empty());
        assert_eq!(moves.candidates.len(), 2, "{:?}", moves.candidates);
        assert!(
            moves
                .candidates
                .iter()
                .all(|candidate| candidate.status == MoveStatus::AmbiguousContent),
            "ambiguous pairs must not fall through to rename-and-modify: {:?}",
            moves.candidates
        );
        assert!(!moves
            .candidates
            .iter()
            .any(|candidate| candidate.status == MoveStatus::RenameAndModifyHint));
        assert_eq!(moves.symmetrical_pair_count, 2);
    }

    #[test]
    fn multiset_gap_marker_entry_is_never_reported_as_removed() {
        let left = snap(
            "l",
            vec![DeltaEntry {
                kind: DeltaEntryKind::Unreadable,
                ..file("secret/a.txt", None)
            }],
        );
        let right = snap("r", vec![file("secret/b.txt", Some(rev("r1")))]);
        let report = compute_set_delta(&left, &right, CollectionMode::UnorderedMultiset);
        assert_eq!(
            verdict(&report, "secret/a.txt"),
            DeltaChangeKind::BlockedUnknown
        );
        assert_eq!(verdict(&report, "secret/b.txt"), DeltaChangeKind::Added);
        assert!(!report.complete);
    }
}
