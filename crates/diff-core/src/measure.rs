//! Recomputable file, byte, line, and binary change metrics (pure measurement, zero policy verdicts).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use serde::{Deserialize, Serialize};

/// Explicit version stamped into every [`MeasureReport`] so downstream
/// consumers can pin the exact metric layout they are reading.
pub const MEASURE_METRIC_VERSION: u32 = 1;

/// How a [`FileChangeClass::Renamed`] file contributes to the authoritative
/// `changed_file_count` in a [`MeasureReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RenameCountMode {
    /// A rename counts as exactly one changed file.
    CountRenameAsOneChangedFile,
    /// A rename counts as one addition plus one removal (two changed files).
    CountRenameAsAddAndRemove,
    /// Renames whose byte content is identical count as zero; renames with
    /// changed content still count once.
    ExcludePureRenames,
}

/// Authoritative classification of a file as supplied by the comparison core.
/// This module only measures; it never re-derives or overrides the class.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FileChangeClass {
    /// The file exists only on the right side.
    Added,
    /// The file exists only on the left side.
    Removed,
    /// The file exists on both sides with differing content.
    Modified,
    /// The file was detected as moved or renamed.
    Renamed,
    /// The file exists on both sides with identical content.
    Unchanged,
    /// The file differs physically but is equivalent under a comparison rule
    /// (for example a numeric CSV cell tolerance).
    RuleEquivalent,
    /// The file was only previewed; its measurement is not authoritative.
    PreviewOnly,
    /// The compared range is unknown, so the file cannot be measured fully.
    UnknownRange,
}

/// Per-file measurement request produced by the comparison core.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileMeasureInput {
    /// Repository-relative path identifying the file.
    pub path: String,
    /// Authoritative change class assigned upstream.
    pub class: FileChangeClass,
    /// Whether the file is binary; binary files never receive line counts.
    pub is_binary: bool,
    /// Left-side content, `None` when the side does not exist.
    pub left_bytes: Option<Vec<u8>>,
    /// Right-side content, `None` when the side does not exist.
    pub right_bytes: Option<Vec<u8>>,
    /// Whether the comparison fully covered this file's range.
    pub covered: bool,
}

/// Exact added/removed line accounting for one text file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileLineCounts {
    /// Lines present on the right that the left does not contain.
    pub lines_added: u64,
    /// Lines present on the left that the right does not contain.
    pub lines_removed: u64,
    /// True when the two sides differ only in line-ending style (CRLF vs LF),
    /// never in line content.
    pub line_ending_only_diff: bool,
    /// True when the left side lacks a trailing LF newline.
    pub missing_trailing_lf_left: bool,
    /// True when the right side lacks a trailing LF newline.
    pub missing_trailing_lf_right: bool,
}

/// Recomputable per-file metric entry. Every field is derivable from the
/// measurement inputs alone, with no policy input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileMetricEntry {
    /// Repository-relative path of the file.
    pub path: String,
    /// Authoritative change class carried through from the input.
    pub class: FileChangeClass,
    /// Whether the file is binary.
    pub is_binary: bool,
    /// Left-side size in bytes.
    pub left_bytes: u64,
    /// Right-side size in bytes.
    pub right_bytes: u64,
    /// `right_bytes - left_bytes` as a signed delta.
    pub byte_delta: i64,
    /// Line accounting for text files; always `None` for binary files.
    pub line_counts: Option<FileLineCounts>,
    /// True when the raw byte sequences on the two sides differ.
    pub physical_bytes_differ: bool,
    /// True when the two sides are logically equivalent (rule-equivalent, or
    /// byte-identical and not previewed or range-unknown).
    pub logically_equivalent: bool,
}

/// Aggregate, host-recomputable measurement report over a set of files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeasureReport {
    /// Version of the metric layout, equal to [`MEASURE_METRIC_VERSION`].
    pub metric_version: u32,
    /// The rename counting mode this report was produced with.
    pub rename_mode: RenameCountMode,
    /// Authoritative count of changed files under the selected rename mode.
    pub changed_file_count: u64,
    /// Sum of left-side sizes over all entries.
    pub total_left_bytes: u64,
    /// Sum of right-side sizes over all entries.
    pub total_right_bytes: u64,
    /// Signed sum of per-file byte deltas.
    pub total_byte_delta: i64,
    /// Sum of added lines over all measured text files.
    pub total_lines_added: u64,
    /// Sum of removed lines over all measured text files.
    pub total_lines_removed: u64,
    /// Number of changed entries that are binary files.
    pub binary_files_changed: u64,
    /// Paths of entries that are previewed, range-unknown, or not fully
    /// covered. These are disclosed but excluded from
    /// [`MeasureReport::changed_file_count`], except that genuinely modified
    /// files are always counted as changed.
    pub partial_or_unknown_entries: Vec<String>,
    /// Per-file entries in input order.
    pub entries: Vec<FileMetricEntry>,
}

/// Splits `bytes` into raw lines, distinguishing CRLF from LF content and
/// reporting whether the final line lacks a trailing LF newline. An empty
/// slice yields zero lines and no missing-trailing-newline condition.
fn split_lines(bytes: &[u8]) -> (Vec<Vec<u8>>, bool) {
    if bytes.is_empty() {
        return (Vec::new(), false);
    }
    let mut missing_trailing_lf = true;
    let mut end = bytes.len();
    if bytes[end - 1] == b'\n' {
        missing_trailing_lf = false;
        end -= 1;
    }
    let lines = bytes[..end]
        .split(|&b| b == b'\n')
        .map(<[u8]>::to_vec)
        .collect();
    (lines, missing_trailing_lf)
}

/// Removes one trailing CR so CRLF and LF variants of a line compare equal.
fn strip_cr(line: &[u8]) -> &[u8] {
    if line.last() == Some(&b'\r') {
        &line[..line.len() - 1]
    } else {
        line
    }
}

/// Largest Myers edit distance solved exactly before falling back to a
/// bounded replacement count. The frontier vector needs only `2 * limit + 1`
/// entries, so memory stays constant and pathological inputs cannot exhaust
/// memory.
const MAX_ORDERED_EDIT_DISTANCE: usize = 8192;

/// Exact minimum Myers edit distance between two line slices, or `None` when
/// the distance exceeds `limit`.
fn myers_edit_distance(left: &[&[u8]], right: &[&[u8]], limit: usize) -> Option<u64> {
    let n = left.len();
    let m = right.len();
    if n == 0 {
        return Some(m as u64);
    }
    if m == 0 {
        return Some(n as u64);
    }
    let max_d = n.saturating_add(m).min(limit);
    if max_d == 0 {
        return None;
    }
    let offset = max_d as isize;
    let mut frontier = vec![0usize; 2 * max_d + 1];
    for d in 0..=max_d {
        let d_isize = d as isize;
        let mut k = -d_isize;
        while k <= d_isize {
            let index = (k + offset) as usize;
            let mut x =
                if k == -d_isize || (k != d_isize && frontier[index - 1] < frontier[index + 1]) {
                    frontier[index + 1]
                } else {
                    frontier[index - 1] + 1
                };
            let mut y = x as isize - k;
            while x < n && y >= 0 && (y as usize) < m && left[x] == right[y as usize] {
                x += 1;
                y += 1;
            }
            frontier[index] = x;
            if x >= n && y >= m as isize {
                return Some(d as u64);
            }
            k += 2;
        }
    }
    None
}

/// Ordered sequence line difference: computes the minimum insertion/deletion
/// edit distance after stripping the common prefix and suffix, then derives
/// the added and removed counts from `D = added + removed` and
/// `M - N = added - removed`. When the middle edit distance exceeds
/// [`MAX_ORDERED_EDIT_DISTANCE`], the remaining middle is accounted as a full
/// replacement (`added = M_mid`, `removed = N_mid`), which is exact for
/// totally disjoint slices and both bounded and deterministic otherwise.
fn ordered_line_diff(left: &[&[u8]], right: &[&[u8]]) -> (u64, u64) {
    let min_len = left.len().min(right.len());
    let mut prefix = 0usize;
    while prefix < min_len && left[prefix] == right[prefix] {
        prefix += 1;
    }
    let mut left_end = left.len();
    let mut right_end = right.len();
    while left_end > prefix && right_end > prefix && left[left_end - 1] == right[right_end - 1] {
        left_end -= 1;
        right_end -= 1;
    }
    let left_mid = &left[prefix..left_end];
    let right_mid = &right[prefix..right_end];
    let (added, removed) = if left_mid.is_empty() {
        (right_mid.len() as u64, 0)
    } else if right_mid.is_empty() {
        (0, left_mid.len() as u64)
    } else {
        match myers_edit_distance(left_mid, right_mid, MAX_ORDERED_EDIT_DISTANCE) {
            Some(distance) => {
                let n = left_mid.len() as u64;
                let m = right_mid.len() as u64;
                ((distance + m - n) / 2, (distance + n - m) / 2)
            }
            None => (right_mid.len() as u64, left_mid.len() as u64),
        }
    };
    (added, removed)
}

/// Exact ordered line accounting between two text sides. Added and removed
/// counts are computed on line content with CR stripped, so a CRLF-versus-LF-
/// only change yields zero line changes and sets `line_ending_only_diff`
/// instead. Reordering lines is a real sequence change, not an unordered
/// multiset match.
fn text_line_counts(left: &[u8], right: &[u8]) -> FileLineCounts {
    let (left_raw, missing_left) = split_lines(left);
    let (right_raw, missing_right) = split_lines(right);
    let left_norm: Vec<&[u8]> = left_raw.iter().map(|l| strip_cr(l)).collect();
    let right_norm: Vec<&[u8]> = right_raw.iter().map(|l| strip_cr(l)).collect();
    let (lines_added, lines_removed) = ordered_line_diff(&left_norm, &right_norm);
    let line_ending_only_diff = left != right && left_norm == right_norm && left_raw != right_raw;
    FileLineCounts {
        lines_added,
        lines_removed,
        line_ending_only_diff,
        missing_trailing_lf_left: missing_left,
        missing_trailing_lf_right: missing_right,
    }
}

/// Line accounting when only one side exists (added or removed file). The
/// absent side reports `missing_trailing_lf_* = false` because there is no
/// content on that side to lack a newline.
fn one_sided_line_counts(left: Option<&[u8]>, right: Option<&[u8]>) -> FileLineCounts {
    let (right_lines, missing_right) = match right {
        Some(r) => {
            let (lines, missing) = split_lines(r);
            (lines.len() as u64, missing)
        }
        None => (0, false),
    };
    let left_lines = match left {
        Some(l) => split_lines(l).0.len() as u64,
        None => 0,
    };
    FileLineCounts {
        lines_added: right_lines,
        lines_removed: left_lines,
        line_ending_only_diff: false,
        missing_trailing_lf_left: false,
        missing_trailing_lf_right: missing_right,
    }
}

/// Weight of one entry in the authoritative changed-file count. Partial and
/// range-unknown entries weigh zero on their own, but modified files are
/// always counted; renamed files follow `mode`, with pure renames (identical
/// bytes) excluded only under [`RenameCountMode::ExcludePureRenames`].
fn changed_weight(class: &FileChangeClass, mode: &RenameCountMode, bytes_identical: bool) -> u64 {
    match class {
        FileChangeClass::Added | FileChangeClass::Removed | FileChangeClass::Modified => 1,
        FileChangeClass::Renamed => match mode {
            RenameCountMode::CountRenameAsOneChangedFile => 1,
            RenameCountMode::CountRenameAsAddAndRemove => 2,
            RenameCountMode::ExcludePureRenames => u64::from(!bytes_identical),
        },
        FileChangeClass::Unchanged
        | FileChangeClass::RuleEquivalent
        | FileChangeClass::PreviewOnly
        | FileChangeClass::UnknownRange => 0,
    }
}

/// Recomputes deterministic file, byte, line, and binary metrics from the
/// given inputs under the selected rename counting mode. Pure measurement:
/// every value is a function of the inputs, and partial or unknown entries
/// are disclosed rather than silently folded into authoritative totals.
pub fn measure_changes(inputs: &[FileMeasureInput], rename_mode: RenameCountMode) -> MeasureReport {
    let mut entries = Vec::with_capacity(inputs.len());
    let mut partial_or_unknown_entries = Vec::new();
    let mut changed_file_count: u64 = 0;
    let mut total_left_bytes: u64 = 0;
    let mut total_right_bytes: u64 = 0;
    let mut total_byte_delta: i64 = 0;
    let mut total_lines_added: u64 = 0;
    let mut total_lines_removed: u64 = 0;
    let mut binary_files_changed: u64 = 0;

    for input in inputs {
        let left = input.left_bytes.as_deref();
        let right = input.right_bytes.as_deref();
        let left_bytes = left.map_or(0, |b| b.len() as u64);
        let right_bytes = right.map_or(0, |b| b.len() as u64);
        let byte_delta = right_bytes as i64 - left_bytes as i64;
        let physical_bytes_differ = left != right;
        let bytes_identical = !physical_bytes_differ;

        let line_counts = if input.is_binary {
            None
        } else {
            match (left, right) {
                (Some(l), Some(r)) => Some(text_line_counts(l, r)),
                (Some(l), None) => Some(one_sided_line_counts(Some(l), None)),
                (None, Some(r)) => Some(one_sided_line_counts(None, Some(r))),
                (None, None) => None,
            }
        };

        let logically_equivalent = !matches!(
            input.class,
            FileChangeClass::PreviewOnly | FileChangeClass::UnknownRange
        ) && (input.class == FileChangeClass::RuleEquivalent
            || bytes_identical);

        let partial = !input.covered
            || input.class == FileChangeClass::PreviewOnly
            || input.class == FileChangeClass::UnknownRange;
        if partial {
            partial_or_unknown_entries.push(input.path.clone());
        }

        let weight = changed_weight(&input.class, &rename_mode, bytes_identical);
        changed_file_count += weight;
        if weight > 0 && input.is_binary {
            binary_files_changed += 1;
        }

        total_left_bytes += left_bytes;
        total_right_bytes += right_bytes;
        total_byte_delta += byte_delta;
        if let Some(lc) = &line_counts {
            total_lines_added += lc.lines_added;
            total_lines_removed += lc.lines_removed;
        }

        entries.push(FileMetricEntry {
            path: input.path.clone(),
            class: input.class.clone(),
            is_binary: input.is_binary,
            left_bytes,
            right_bytes,
            byte_delta,
            line_counts,
            physical_bytes_differ,
            logically_equivalent,
        });
    }

    MeasureReport {
        metric_version: MEASURE_METRIC_VERSION,
        rename_mode,
        changed_file_count,
        total_left_bytes,
        total_right_bytes,
        total_byte_delta,
        total_lines_added,
        total_lines_removed,
        binary_files_changed,
        partial_or_unknown_entries,
        entries,
    }
}

/// Host-recomputable consistency check: every scalar summary field of the
/// report must equal the exact recomputation over `report.entries` under the
/// report's own rename mode and the stamped metric version.
pub fn verify_aggregate_matches_entries(report: &MeasureReport) -> bool {
    let mut changed_file_count: u64 = 0;
    let mut total_left_bytes: u64 = 0;
    let mut total_right_bytes: u64 = 0;
    let mut total_byte_delta: i64 = 0;
    let mut total_lines_added: u64 = 0;
    let mut total_lines_removed: u64 = 0;
    let mut binary_files_changed: u64 = 0;

    for entry in &report.entries {
        total_left_bytes += entry.left_bytes;
        total_right_bytes += entry.right_bytes;
        total_byte_delta += entry.byte_delta;
        if let Some(lc) = &entry.line_counts {
            total_lines_added += lc.lines_added;
            total_lines_removed += lc.lines_removed;
        }
        let weight = changed_weight(
            &entry.class,
            &report.rename_mode,
            !entry.physical_bytes_differ,
        );
        changed_file_count += weight;
        if weight > 0 && entry.is_binary {
            binary_files_changed += 1;
        }
    }

    report.metric_version == MEASURE_METRIC_VERSION
        && report.changed_file_count == changed_file_count
        && report.total_left_bytes == total_left_bytes
        && report.total_right_bytes == total_right_bytes
        && report.total_byte_delta == total_byte_delta
        && report.total_lines_added == total_lines_added
        && report.total_lines_removed == total_lines_removed
        && report.binary_files_changed == binary_files_changed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text_input(path: &str, class: FileChangeClass, left: &str, right: &str) -> FileMeasureInput {
        FileMeasureInput {
            path: path.to_string(),
            class,
            is_binary: false,
            left_bytes: Some(left.as_bytes().to_vec()),
            right_bytes: Some(right.as_bytes().to_vec()),
            covered: true,
        }
    }

    #[test]
    fn binary_entries_get_byte_metrics_but_never_line_counts() {
        let inputs = vec![FileMeasureInput {
            path: "image.bin".to_string(),
            class: FileChangeClass::Modified,
            is_binary: true,
            left_bytes: Some(vec![1, 2, 3]),
            right_bytes: Some(vec![1, 2, 3, 4]),
            covered: true,
        }];
        let report = measure_changes(&inputs, RenameCountMode::CountRenameAsOneChangedFile);
        let entry = &report.entries[0];
        assert!(entry.line_counts.is_none());
        assert_eq!(entry.byte_delta, 1);
        assert!(entry.physical_bytes_differ);
        assert!(!entry.logically_equivalent);
        assert_eq!(report.changed_file_count, 1);
        assert_eq!(report.binary_files_changed, 1);
        assert_eq!(report.total_lines_added, 0);
        assert_eq!(report.total_lines_removed, 0);
        assert!(verify_aggregate_matches_entries(&report));
    }

    #[test]
    fn rename_mode_controls_changed_file_count() {
        let pure = vec![text_input(
            "moved.txt",
            FileChangeClass::Renamed,
            "same\n",
            "same\n",
        )];
        let one = measure_changes(&pure, RenameCountMode::CountRenameAsOneChangedFile);
        let two = measure_changes(&pure, RenameCountMode::CountRenameAsAddAndRemove);
        let zero = measure_changes(&pure, RenameCountMode::ExcludePureRenames);
        assert_eq!(one.changed_file_count, 1);
        assert_eq!(two.changed_file_count, 2);
        assert_eq!(zero.changed_file_count, 0);

        let edited = vec![text_input(
            "moved.txt",
            FileChangeClass::Renamed,
            "a\n",
            "b\n",
        )];
        let zero_edited = measure_changes(&edited, RenameCountMode::ExcludePureRenames);
        assert_eq!(zero_edited.changed_file_count, 1);
        assert!(verify_aggregate_matches_entries(&two));
        assert!(verify_aggregate_matches_entries(&zero_edited));
    }

    #[test]
    fn missing_trailing_lf_is_reported_without_inventing_lines() {
        let inputs = vec![text_input(
            "a.txt",
            FileChangeClass::Modified,
            "a\nb",
            "a\nb\n",
        )];
        let report = measure_changes(&inputs, RenameCountMode::CountRenameAsOneChangedFile);
        let lc = report.entries[0].line_counts.as_ref().unwrap();
        assert_eq!(lc.lines_added, 0);
        assert_eq!(lc.lines_removed, 0);
        assert!(lc.missing_trailing_lf_left);
        assert!(!lc.missing_trailing_lf_right);
        assert!(!lc.line_ending_only_diff);
        assert!(report.entries[0].physical_bytes_differ);
    }

    #[test]
    fn crlf_only_change_is_flagged_as_line_ending_diff() {
        let inputs = vec![text_input(
            "a.txt",
            FileChangeClass::Modified,
            "a\r\nb\r\n",
            "a\nb\n",
        )];
        let report = measure_changes(&inputs, RenameCountMode::CountRenameAsOneChangedFile);
        let lc = report.entries[0].line_counts.as_ref().unwrap();
        assert!(lc.line_ending_only_diff);
        assert_eq!(lc.lines_added, 0);
        assert_eq!(lc.lines_removed, 0);
        assert!(report.entries[0].physical_bytes_differ);
    }

    #[test]
    fn swapped_lines_count_as_one_added_and_one_removed() {
        let inputs = vec![text_input(
            "swap.txt",
            FileChangeClass::Modified,
            "first();\nsecond();\n",
            "second();\nfirst();\n",
        )];
        let report = measure_changes(&inputs, RenameCountMode::CountRenameAsOneChangedFile);
        let lc = report.entries[0].line_counts.as_ref().unwrap();
        assert_eq!(lc.lines_added, 1);
        assert_eq!(lc.lines_removed, 1);
        assert!(!lc.line_ending_only_diff);
        assert_eq!(report.total_lines_added, 1);
        assert_eq!(report.total_lines_removed, 1);
        assert!(verify_aggregate_matches_entries(&report));
    }

    #[test]
    fn content_diff_uses_exact_line_multiset_counts() {
        let inputs = vec![text_input(
            "a.txt",
            FileChangeClass::Modified,
            "a\nb\nc\n",
            "a\nx\nc\nd\n",
        )];
        let report = measure_changes(&inputs, RenameCountMode::CountRenameAsOneChangedFile);
        let lc = report.entries[0].line_counts.as_ref().unwrap();
        assert_eq!(lc.lines_added, 2);
        assert_eq!(lc.lines_removed, 1);
        assert!(!lc.line_ending_only_diff);
        assert_eq!(report.total_lines_added, 2);
        assert_eq!(report.total_lines_removed, 1);
    }

    #[test]
    fn rule_equivalent_csv_keeps_physical_and_logical_distinct() {
        let inputs = vec![text_input(
            "table.csv",
            FileChangeClass::RuleEquivalent,
            "1,2\n3,4\n",
            "1.0,2.0\n3.0,4.0\n",
        )];
        let report = measure_changes(&inputs, RenameCountMode::CountRenameAsOneChangedFile);
        let entry = &report.entries[0];
        assert!(entry.physical_bytes_differ);
        assert!(entry.logically_equivalent);
        let lc = entry.line_counts.as_ref().unwrap();
        assert_eq!(lc.lines_added, 2);
        assert_eq!(lc.lines_removed, 2);
        assert_eq!(report.changed_file_count, 0);
        assert!(verify_aggregate_matches_entries(&report));
    }

    #[test]
    fn preview_only_and_unknown_range_are_separated_from_authoritative_count() {
        let mut preview = text_input("p.txt", FileChangeClass::PreviewOnly, "x\n", "y\n");
        preview.covered = true;
        let unknown = text_input("u.txt", FileChangeClass::UnknownRange, "x\n", "y\n");
        let mut modified = text_input("m.txt", FileChangeClass::Modified, "x\n", "y\n");
        modified.covered = false;
        let unchanged = text_input("s.txt", FileChangeClass::Unchanged, "x\n", "x\n");
        let inputs = vec![preview, unknown, modified, unchanged];
        let report = measure_changes(&inputs, RenameCountMode::CountRenameAsOneChangedFile);
        assert_eq!(
            report.partial_or_unknown_entries,
            vec![
                "p.txt".to_string(),
                "u.txt".to_string(),
                "m.txt".to_string()
            ]
        );
        assert_eq!(report.changed_file_count, 1);
        assert!(!report.entries[1].logically_equivalent);
        assert!(report.entries[3].logically_equivalent);
        assert!(verify_aggregate_matches_entries(&report));
    }

    #[test]
    fn added_file_counts_right_side_lines() {
        let inputs = vec![FileMeasureInput {
            path: "new.txt".to_string(),
            class: FileChangeClass::Added,
            is_binary: false,
            left_bytes: None,
            right_bytes: Some(b"a\nb\nc\n".to_vec()),
            covered: true,
        }];
        let report = measure_changes(&inputs, RenameCountMode::CountRenameAsOneChangedFile);
        let lc = report.entries[0].line_counts.as_ref().unwrap();
        assert_eq!(lc.lines_added, 3);
        assert_eq!(lc.lines_removed, 0);
        assert!(!lc.missing_trailing_lf_right);
        assert_eq!(report.changed_file_count, 1);
        assert_eq!(report.total_lines_added, 3);
    }

    #[test]
    fn verify_detects_tampered_summary_fields() {
        let inputs = vec![text_input(
            "a.txt",
            FileChangeClass::Modified,
            "a\n",
            "a\nb\n",
        )];
        let mut report = measure_changes(&inputs, RenameCountMode::CountRenameAsOneChangedFile);
        assert!(verify_aggregate_matches_entries(&report));
        report.total_left_bytes += 1;
        assert!(!verify_aggregate_matches_entries(&report));

        let mut report = measure_changes(&inputs, RenameCountMode::CountRenameAsOneChangedFile);
        report.metric_version += 1;
        assert!(!verify_aggregate_matches_entries(&report));

        let mut report = measure_changes(&inputs, RenameCountMode::CountRenameAsOneChangedFile);
        report.binary_files_changed = 9;
        assert!(!verify_aggregate_matches_entries(&report));
    }
}
