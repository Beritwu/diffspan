//! Revision-bound source locators with preview vs full coverage separation.
//!
//! A [`SourceLocator`] pins a half-open byte range — optionally narrowed by a
//! line/column span or a record key — to the exact [`ContentRevision`] the
//! span was computed against. Reports produced by [`locate_preview_vs_full`]
//! and [`locate_prefix_preview_only`] keep preview-truncated comparisons
//! (which can never claim full equality) strictly separate from full-object
//! comparisons, while [`validate_locator_against_bytes`] and
//! [`extract_located_slice`] guarantee stale locators fail before any read.

use diff_core::ContentRevision;
use serde::{Deserialize, Serialize};

/// Half-open byte range `[start, end)` inside a single file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ByteSpan {
    /// First byte offset of the range, inclusive.
    pub start: u64,
    /// One past the last byte offset of the range, exclusive.
    pub end: u64,
}

/// Line/column span inside a single file.
///
/// Lines are 1-based. Columns are 0-based byte offsets within the line; a
/// `None` column means the span extends to the whole line or to end of line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineSpan {
    /// First line of the span, 1-based, inclusive.
    pub start_line: u64,
    /// Last line of the span, 1-based, inclusive.
    pub end_line: u64,
    /// Starting column within `start_line`, 0-based, or `None` for the whole line.
    pub start_col: Option<u64>,
    /// Ending column within `end_line`, 0-based, or `None` for end of line.
    pub end_col: Option<u64>,
}

/// How much of the compared object an operation actually covered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CoverageScope {
    /// The comparison covered the entire object.
    FullObject,
    /// Only the first `limit_lines` lines were compared.
    PreviewLines {
        /// Maximum number of leading lines considered.
        limit_lines: usize,
        /// `true` when at least one side had lines beyond the limit.
        truncated_tail: bool,
    },
    /// A single page of a paginated comparison.
    PaginatedSlice {
        /// Zero-based page index.
        page: usize,
        /// `true` when further pages exist after this one.
        has_more: bool,
    },
    /// Coverage of the underlying comparison is unknown.
    UnknownScope,
}

/// A revision-bound pointer to a region of one input file.
///
/// The embedded [`input_revision`] records the exact content the span was
/// computed against, so any later edit to the file invalidates the locator
/// instead of silently re-pointing it at new bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceLocator {
    /// Content revision of the file this locator was computed against.
    pub input_revision: ContentRevision,
    /// Repository-relative path of the located file.
    pub rel_path: String,
    /// Half-open byte range of the located region.
    pub byte_span: ByteSpan,
    /// Optional line/column narrowing of the byte range.
    pub line_span: Option<LineSpan>,
    /// Optional logical record key (e.g. a CSV row key).
    pub record_key: Option<String>,
    /// Coverage of the operation that produced this locator.
    pub scope: CoverageScope,
}

/// Outcome of comparing one file pair, with preview/full coverage separation.
///
/// `full_revision_left` and `full_revision_right` are always the digests of
/// the complete inputs, even when the comparison itself was preview-truncated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocatorPairReport {
    /// Coverage of the performed comparison.
    pub coverage: CoverageScope,
    /// `Some(true)`/`Some(false)` only when the covered region decides equality;
    /// `None` whenever coverage was truncated and equality is unknown.
    pub verified_equal: Option<bool>,
    /// Full-object revision of the left input.
    pub full_revision_left: ContentRevision,
    /// Full-object revision of the right input.
    pub full_revision_right: ContentRevision,
    /// Differing regions as `(left_locator, right_locator, description)`.
    pub diffs: Vec<(Option<SourceLocator>, Option<SourceLocator>, String)>,
}

/// Result of checking a [`SourceLocator`] against the file it points at.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LocatorCheckResult {
    /// The locator's revision matches and its span fits the current bytes.
    ValidMatch,
    /// The file changed since the locator was created.
    StaleRevisionDrift {
        /// Revision the locator was created against.
        expected: ContentRevision,
        /// Revision of the bytes checked just now.
        actual: ContentRevision,
    },
    /// The locator's revision matches but its byte range does not fit.
    OutOfBoundsSpan,
}

/// Byte offsets of each line start (0-based; a lone `\n` terminates a line).
fn line_starts(bytes: &[u8]) -> Vec<usize> {
    let mut starts = vec![0usize];
    for (i, b) in bytes.iter().enumerate() {
        if *b == b'\n' && i + 1 < bytes.len() {
            starts.push(i + 1);
        }
    }
    starts
}

/// Index of the line containing `offset`, given its line-start table.
fn line_index(starts: &[usize], offset: usize) -> usize {
    starts.partition_point(|&s| s <= offset).saturating_sub(1)
}

/// Offset of the first differing byte, or `None` when the slices are equal.
fn first_difference(a: &[u8], b: &[u8]) -> Option<usize> {
    let common = a.len().min(b.len());
    for i in 0..common {
        if a[i] != b[i] {
            return Some(i);
        }
    }
    if a.len() != b.len() {
        Some(common)
    } else {
        None
    }
}

/// Build one `(left, right, description)` diff entry around a differing offset.
///
/// `left`/`right` may be preview prefixes; offsets are absolute from the start
/// of the file on both sides, and the emitted locators stay bound to the full
/// object revisions.
fn diff_entry(
    left: &[u8],
    right: &[u8],
    offset: usize,
    left_rev: &ContentRevision,
    right_rev: &ContentRevision,
    rel_path: &str,
    scope: &CoverageScope,
) -> (Option<SourceLocator>, Option<SourceLocator>, String) {
    let side = |bytes: &[u8], rev: &ContentRevision| {
        let starts = line_starts(bytes);
        let idx = line_index(&starts, offset);
        let line_start = starts[idx];
        let line_end = starts.get(idx + 1).copied().unwrap_or(bytes.len());
        let locator = SourceLocator {
            input_revision: rev.clone(),
            rel_path: rel_path.to_string(),
            byte_span: ByteSpan {
                start: line_start as u64,
                end: line_end as u64,
            },
            line_span: Some(LineSpan {
                start_line: (idx + 1) as u64,
                end_line: (idx + 1) as u64,
                start_col: Some((offset - line_start) as u64),
                end_col: None,
            }),
            record_key: None,
            scope: scope.clone(),
        };
        (locator, idx + 1)
    };
    let (left_loc, left_line) = side(left, left_rev);
    let (right_loc, _) = side(right, right_rev);
    (
        Some(left_loc),
        Some(right_loc),
        format!("line {left_line} differs"),
    )
}

/// Compare the full objects on both sides and report exact differing regions.
///
/// Full-object [`ContentRevision`] digests are always computed for both
/// inputs. `preview_lines` does not restrict this comparison; it exists so
/// callers can pass the same preview budget to both entry points. Use
/// [`locate_prefix_preview_only`] when only the first `preview_lines` lines
/// may be examined.
pub fn locate_preview_vs_full(
    left_bytes: &[u8],
    right_bytes: &[u8],
    rel_path: &str,
    preview_lines: usize,
) -> LocatorPairReport {
    let left_rev = ContentRevision::of_bytes(left_bytes);
    let right_rev = ContentRevision::of_bytes(right_bytes);
    let _ = preview_lines;
    if left_bytes == right_bytes {
        return LocatorPairReport {
            coverage: CoverageScope::FullObject,
            verified_equal: Some(true),
            full_revision_left: left_rev,
            full_revision_right: right_rev,
            diffs: Vec::new(),
        };
    }
    let offset = first_difference(left_bytes, right_bytes)
        .expect("unequal byte slices must differ at some offset");
    let diffs = vec![diff_entry(
        left_bytes,
        right_bytes,
        offset,
        &left_rev,
        &right_rev,
        rel_path,
        &CoverageScope::FullObject,
    )];
    LocatorPairReport {
        coverage: CoverageScope::FullObject,
        verified_equal: Some(false),
        full_revision_left: left_rev,
        full_revision_right: right_rev,
        diffs,
    }
}

/// Compare ONLY the first `preview_lines` lines of each side.
///
/// When the previews match but either side has more lines, the report carries
/// `CoverageScope::PreviewLines { truncated_tail: true }` and
/// `verified_equal: None` — a truncated preview can never claim equality, not
/// even `Some(true)`. Full-object revisions are still reported so callers can
/// upgrade to [`locate_preview_vs_full`] cheaply.
pub fn locate_prefix_preview_only(
    left_bytes: &[u8],
    right_bytes: &[u8],
    rel_path: &str,
    preview_lines: usize,
) -> LocatorPairReport {
    let left_rev = ContentRevision::of_bytes(left_bytes);
    let right_rev = ContentRevision::of_bytes(right_bytes);
    let l_starts = line_starts(left_bytes);
    let r_starts = line_starts(right_bytes);
    let l_prefix_end = l_starts
        .get(preview_lines)
        .copied()
        .unwrap_or(left_bytes.len());
    let r_prefix_end = r_starts
        .get(preview_lines)
        .copied()
        .unwrap_or(right_bytes.len());
    let truncated_tail = l_starts.len() > preview_lines || r_starts.len() > preview_lines;
    let left_preview = &left_bytes[..l_prefix_end];
    let right_preview = &right_bytes[..r_prefix_end];

    if left_preview != right_preview {
        let offset = first_difference(left_preview, right_preview)
            .expect("unequal previews must differ at some offset");
        let scope = CoverageScope::PreviewLines {
            limit_lines: preview_lines,
            truncated_tail,
        };
        let diffs = vec![diff_entry(
            left_preview,
            right_preview,
            offset,
            &left_rev,
            &right_rev,
            rel_path,
            &scope,
        )];
        return LocatorPairReport {
            coverage: scope,
            verified_equal: Some(false),
            full_revision_left: left_rev,
            full_revision_right: right_rev,
            diffs,
        };
    }
    if truncated_tail {
        return LocatorPairReport {
            coverage: CoverageScope::PreviewLines {
                limit_lines: preview_lines,
                truncated_tail: true,
            },
            verified_equal: None,
            full_revision_left: left_rev,
            full_revision_right: right_rev,
            diffs: Vec::new(),
        };
    }
    // The previews cover both entire objects, so equality is fully verified.
    LocatorPairReport {
        coverage: CoverageScope::FullObject,
        verified_equal: Some(true),
        full_revision_left: left_rev,
        full_revision_right: right_rev,
        diffs: Vec::new(),
    }
}

/// Validate a locator against the file it points at.
///
/// The revision check runs first: if the current bytes hash to a different
/// [`ContentRevision`], the result is [`LocatorCheckResult::StaleRevisionDrift`]
/// even when the byte range would still fit the new content.
pub fn validate_locator_against_bytes(
    loc: &SourceLocator,
    current_bytes: &[u8],
) -> LocatorCheckResult {
    let actual = ContentRevision::of_bytes(current_bytes);
    if actual != loc.input_revision {
        return LocatorCheckResult::StaleRevisionDrift {
            expected: loc.input_revision.clone(),
            actual,
        };
    }
    let len = current_bytes.len() as u64;
    if loc.byte_span.start > loc.byte_span.end || loc.byte_span.end > len {
        LocatorCheckResult::OutOfBoundsSpan
    } else {
        LocatorCheckResult::ValidMatch
    }
}

/// Extract the located bytes, enforcing locator validity first.
///
/// Validation (revision match, then span bounds) always runs before slicing,
/// so a stale locator can never read bytes from newer edits.
pub fn extract_located_slice<'a>(
    loc: &SourceLocator,
    current_bytes: &'a [u8],
) -> Result<&'a [u8], LocatorCheckResult> {
    match validate_locator_against_bytes(loc, current_bytes) {
        LocatorCheckResult::ValidMatch => {
            Ok(&current_bytes[loc.byte_span.start as usize..loc.byte_span.end as usize])
        }
        other => Err(other),
    }
}

/// Bridge real comparison results into revision-bound [`SourceLocator`] pairs.
pub fn locators_from_compare_result(
    result: &diff_core::CompareResult,
    left_bytes: Option<&[u8]>,
    right_bytes: Option<&[u8]>,
) -> Vec<(Option<SourceLocator>, Option<SourceLocator>, String)> {
    let left_rev = result
        .left
        .revision
        .clone()
        .or_else(|| left_bytes.map(ContentRevision::of_bytes));
    let right_rev = result
        .right
        .revision
        .clone()
        .or_else(|| right_bytes.map(ContentRevision::of_bytes));
    let scope = if result.state != diff_core::RunState::Completed
        || result.coverage.state != diff_core::CoverageState::Complete
    {
        CoverageScope::UnknownScope
    } else if result.changes_truncated || result.has_more {
        CoverageScope::PaginatedSlice {
            page: 0,
            has_more: result.has_more,
        }
    } else {
        CoverageScope::FullObject
    };

    result
        .changes
        .iter()
        .map(|ch| {
            let key = ch.row_key.clone().or_else(|| ch.pointer.clone());
            let mk = |loc: &diff_core::Location, rev: &Option<ContentRevision>, locator: &str| {
                rev.as_ref().map(|r| SourceLocator {
                    input_revision: r.clone(),
                    rel_path: locator.to_string(),
                    byte_span: ByteSpan {
                        start: loc.span.start,
                        end: loc.span.end,
                    },
                    line_span: loc.line.map(|line| LineSpan {
                        start_line: line,
                        end_line: line,
                        start_col: None,
                        end_col: None,
                    }),
                    record_key: key.clone(),
                    scope: scope.clone(),
                })
            };
            let left_loc = ch
                .left
                .as_ref()
                .and_then(|l| mk(l, &left_rev, &result.left.locator));
            let right_loc = ch
                .right
                .as_ref()
                .and_then(|r| mk(r, &right_rev, &result.right.locator));
            let note = ch
                .pointer
                .clone()
                .or_else(|| ch.row_key.clone())
                .unwrap_or_else(|| format!("{:?}", ch.kind));
            (left_loc, right_loc, note)
        })
        .collect()
}

/// Measure real [`diff_core::CompareResult`] output via [`diff_core::measure::measure_changes`].
pub fn measure_from_compare_result(
    result: &diff_core::CompareResult,
    left_bytes: &[u8],
    right_bytes: &[u8],
    is_binary: bool,
    rename_mode: diff_core::measure::RenameCountMode,
) -> diff_core::measure::MeasureReport {
    use diff_core::measure::{measure_changes, FileChangeClass, FileMeasureInput};
    let covered = result.state == diff_core::RunState::Completed
        && result.coverage.state == diff_core::CoverageState::Complete;
    let class = if !covered {
        FileChangeClass::UnknownRange
    } else if result.bytes.verdict == diff_core::BytesVerdict::Same {
        FileChangeClass::Unchanged
    } else if result.semantic.verdict == diff_core::SemanticVerdict::Equivalent {
        FileChangeClass::RuleEquivalent
    } else {
        FileChangeClass::Modified
    };
    let input = FileMeasureInput {
        path: result.scope.clone(),
        class,
        is_binary,
        left_bytes: Some(left_bytes.to_vec()),
        right_bytes: Some(right_bytes.to_vec()),
        covered,
    };
    measure_changes(&[input], rename_mode)
}

/// Convert [`diff_core::manifest_delta::SetDeltaReport`] + [`diff_core::manifest_delta::MoveAnalysisReport`]
/// into a recomputable [`diff_core::measure::MeasureReport`].
pub fn measure_from_manifest_delta(
    delta: &diff_core::manifest_delta::SetDeltaReport,
    moves: Option<&diff_core::manifest_delta::MoveAnalysisReport>,
    left_blobs: &std::collections::BTreeMap<String, Vec<u8>>,
    right_blobs: &std::collections::BTreeMap<String, Vec<u8>>,
    rename_mode: diff_core::measure::RenameCountMode,
) -> diff_core::measure::MeasureReport {
    use diff_core::manifest_delta::{DeltaChangeKind, DeltaEntryKind, MoveStatus};
    use diff_core::measure::{measure_changes, FileChangeClass, FileMeasureInput};
    use std::collections::BTreeSet;

    let mut moved_removed = BTreeSet::new();
    let mut moved_added = BTreeSet::new();
    let mut inputs = Vec::new();

    if let Some(m) = moves {
        for cand in &m.deterministic_moves {
            if cand.status == MoveStatus::UniqueMove {
                moved_removed.insert(cand.left_path.as_str());
                moved_added.insert(cand.right_path.as_str());
                let lb = left_blobs.get(&cand.left_path).cloned();
                let rb = right_blobs.get(&cand.right_path).cloned();
                let is_bin = lb
                    .as_deref()
                    .or(rb.as_deref())
                    .is_some_and(|b| b.contains(&0));
                inputs.push(FileMeasureInput {
                    path: format!("{} -> {}", cand.left_path, cand.right_path),
                    class: FileChangeClass::Renamed,
                    is_binary: is_bin,
                    left_bytes: lb,
                    right_bytes: rb,
                    covered: true,
                });
            }
        }
    }

    for item in &delta.items {
        if item.left_kind == Some(DeltaEntryKind::Directory)
            || item.right_kind == Some(DeltaEntryKind::Directory)
        {
            continue;
        }
        if let Some(lp) = &item.left_path {
            if item.kind == DeltaChangeKind::Removed && moved_removed.contains(lp.as_str()) {
                continue;
            }
        }
        if let Some(rp) = &item.right_path {
            if item.kind == DeltaChangeKind::Added && moved_added.contains(rp.as_str()) {
                continue;
            }
        }
        let lb = item
            .left_path
            .as_ref()
            .and_then(|p| left_blobs.get(p).cloned());
        let rb = item
            .right_path
            .as_ref()
            .and_then(|p| right_blobs.get(p).cloned());
        let is_bin = lb
            .as_deref()
            .or(rb.as_deref())
            .is_some_and(|b| b.contains(&0));
        let (class, covered) = match item.kind {
            DeltaChangeKind::Added => (FileChangeClass::Added, true),
            DeltaChangeKind::Removed => (FileChangeClass::Removed, true),
            DeltaChangeKind::Modified | DeltaChangeKind::TypeConflict => {
                (FileChangeClass::Modified, true)
            }
            DeltaChangeKind::Unchanged => (FileChangeClass::Unchanged, true),
            DeltaChangeKind::BlockedUnknown | DeltaChangeKind::DuplicateKey => {
                (FileChangeClass::UnknownRange, false)
            }
        };
        inputs.push(FileMeasureInput {
            path: item.key.clone(),
            class,
            is_binary: is_bin,
            left_bytes: lb,
            right_bytes: rb,
            covered,
        });
    }

    measure_changes(&inputs, rename_mode)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_lines(count: usize, changed: Option<usize>) -> Vec<u8> {
        let mut out = String::new();
        for i in 1..=count {
            if Some(i) == changed {
                out.push_str(&format!("line {i} changed\n"));
            } else {
                out.push_str(&format!("line {i}\n"));
            }
        }
        out.into_bytes()
    }

    #[test]
    fn preview_only_cannot_claim_equality_when_tail_is_truncated() {
        let left = build_lines(65, None);
        let right = build_lines(65, Some(65));
        let report = locate_prefix_preview_only(&left, &right, "doc.txt", 64);
        assert_eq!(report.verified_equal, None);
        assert_eq!(
            report.coverage,
            CoverageScope::PreviewLines {
                limit_lines: 64,
                truncated_tail: true
            }
        );
        assert!(report.diffs.is_empty());
        // Full-object digests are still reported and differ.
        assert_ne!(report.full_revision_left, report.full_revision_right);
    }

    #[test]
    fn full_text_finds_exact_line_65_span() {
        let left = build_lines(65, None);
        let right = build_lines(65, Some(65));
        let report = locate_preview_vs_full(&left, &right, "doc.txt", 64);
        assert_eq!(report.verified_equal, Some(false));
        assert_eq!(report.coverage, CoverageScope::FullObject);
        assert_ne!(report.full_revision_left, report.full_revision_right);
        let (left_loc, right_loc, desc) = &report.diffs[0];
        let left_loc = left_loc.as_ref().expect("left locator present");
        let right_loc = right_loc.as_ref().expect("right locator present");
        assert_eq!(left_loc.line_span.as_ref().unwrap().start_line, 65);
        assert_eq!(right_loc.line_span.as_ref().unwrap().start_line, 65);
        assert!(desc.contains("line 65"));
        let starts = line_starts(&left);
        let line65 = starts[64];
        assert_eq!(left_loc.byte_span.start, line65 as u64);
        assert_eq!(left_loc.byte_span.end, left.len() as u64);
        // Half-open span roundtrip through the guarded extractor.
        let slice = extract_located_slice(left_loc, &left).unwrap();
        assert!(slice.starts_with(b"line 65\n"));
        assert!(slice.ends_with(b"\n"));
    }

    #[test]
    fn identical_full_objects_verify_equal() {
        let bytes = build_lines(3, None);
        let report = locate_preview_vs_full(&bytes, &bytes, "doc.txt", 2);
        assert_eq!(report.verified_equal, Some(true));
        assert!(report.diffs.is_empty());
        assert_eq!(report.full_revision_left, report.full_revision_right);
    }

    #[test]
    fn preview_reports_difference_inside_the_preview() {
        let left = b"alpha\nbeta\ngamma\n".to_vec();
        let right = b"alpha\nBETA\ngamma\n".to_vec();
        let report = locate_prefix_preview_only(&left, &right, "g.txt", 10);
        assert_eq!(report.verified_equal, Some(false));
        assert_eq!(
            report.coverage,
            CoverageScope::PreviewLines {
                limit_lines: 10,
                truncated_tail: false
            }
        );
        let (left_loc, _, desc) = &report.diffs[0];
        assert_eq!(
            left_loc
                .as_ref()
                .unwrap()
                .line_span
                .as_ref()
                .unwrap()
                .start_line,
            2
        );
        assert!(desc.contains("line 2"));
    }

    #[test]
    fn preview_covering_whole_file_still_verifies_equal() {
        let bytes = b"a\nb\n".to_vec();
        let report = locate_prefix_preview_only(&bytes, &bytes, "g.txt", 5);
        assert_eq!(report.verified_equal, Some(true));
        assert_eq!(report.coverage, CoverageScope::FullObject);
    }

    #[test]
    fn editing_either_side_invalidates_old_locator() {
        let left = build_lines(10, None);
        let report = locate_preview_vs_full(&left, &left, "doc.txt", 4);
        assert_eq!(report.verified_equal, Some(true));
        let loc = SourceLocator {
            input_revision: ContentRevision::of_bytes(&left),
            rel_path: "doc.txt".to_string(),
            byte_span: ByteSpan { start: 0, end: 5 },
            line_span: None,
            record_key: None,
            scope: CoverageScope::FullObject,
        };
        assert_eq!(
            validate_locator_against_bytes(&loc, &left),
            LocatorCheckResult::ValidMatch
        );
        let mut edited = left.clone();
        edited[0] = b'X';
        match validate_locator_against_bytes(&loc, &edited) {
            LocatorCheckResult::StaleRevisionDrift { expected, actual } => {
                assert_eq!(expected, loc.input_revision);
                assert_ne!(actual, expected);
            }
            other => panic!("expected StaleRevisionDrift, got {other:?}"),
        }
        // Extraction against stale bytes must fail, never read new edits.
        let err = extract_located_slice(&loc, &edited).unwrap_err();
        assert!(matches!(err, LocatorCheckResult::StaleRevisionDrift { .. }));
    }

    #[test]
    fn half_open_span_roundtrip_and_bounds() {
        let bytes = b"abcdefgh".to_vec();
        let loc = SourceLocator {
            input_revision: ContentRevision::of_bytes(&bytes),
            rel_path: "bin".to_string(),
            byte_span: ByteSpan { start: 2, end: 5 },
            line_span: None,
            record_key: None,
            scope: CoverageScope::UnknownScope,
        };
        // [2, 5) yields "cde" — end is exclusive.
        assert_eq!(extract_located_slice(&loc, &bytes).unwrap(), b"cde");
        // end == len is allowed.
        let whole = SourceLocator {
            byte_span: ByteSpan { start: 0, end: 8 },
            ..loc.clone()
        };
        assert_eq!(extract_located_slice(&whole, &bytes).unwrap(), &bytes[..]);
        // end past len is rejected even though the revision matches.
        let oob = SourceLocator {
            byte_span: ByteSpan { start: 0, end: 9 },
            ..loc.clone()
        };
        assert_eq!(
            validate_locator_against_bytes(&oob, &bytes),
            LocatorCheckResult::OutOfBoundsSpan
        );
        // Inverted spans are rejected too.
        let inv = SourceLocator {
            byte_span: ByteSpan { start: 5, end: 2 },
            ..loc.clone()
        };
        assert_eq!(
            validate_locator_against_bytes(&inv, &bytes),
            LocatorCheckResult::OutOfBoundsSpan
        );
    }

    #[test]
    fn csv_record_key_locator_roundtrip() {
        let csv = b"id,name\n1,alice\n2,bob\n".to_vec();
        let loc = SourceLocator {
            input_revision: ContentRevision::of_bytes(&csv),
            rel_path: "people.csv".to_string(),
            // Byte offsets: header 0..8, row 1 at 8..16, row 2 at 16..22.
            byte_span: ByteSpan { start: 16, end: 22 },
            line_span: Some(LineSpan {
                start_line: 3,
                end_line: 3,
                start_col: None,
                end_col: None,
            }),
            record_key: Some("id=2".to_string()),
            scope: CoverageScope::PaginatedSlice {
                page: 1,
                has_more: true,
            },
        };
        let json = serde_json::to_string(&loc).expect("serialize locator");
        let back: SourceLocator = serde_json::from_str(&json).expect("deserialize locator");
        assert_eq!(back, loc);
        assert_eq!(back.record_key.as_deref(), Some("id=2"));
        let line = extract_located_slice(&loc, &csv).unwrap();
        assert_eq!(line, b"2,bob\n");
    }
}
