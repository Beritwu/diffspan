//! Read-only three-way merge preview built on `ca_diff::merge3`.
//!
//! Every function in this module evaluates merges purely in memory and never
//! touches files on disk. [`preview_merge3`] maps the upstream [`MergeResult`]
//! onto serializable preview structures that carry, for each region, both the
//! exact line ranges and the exact half-open byte ranges `[start, end)`
//! computed over `base`, `left`, `right` and the merged output, so callers can
//! locate every conflict back in the original inputs.
//!
//! [`MergeResult`]: ca_diff::MergeResult

use ca_diff::{ConflictScope, LineCompareOptions, MergeOptions};
use serde::{Deserialize, Serialize};
use std::ops::Range;

/// Conflict-resolution strategy used for a merge preview.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MergeStrategy {
    /// Upstream default: conflicting changes are separated by at least two
    /// unchanged lines before the merge is allowed to combine them.
    DefaultSeparation,
    /// Only the actually changed lines of each side take part in conflict
    /// detection, so edits that touch different changed lines merge cleanly.
    ChangedLinesOnly,
}

impl MergeStrategy {
    /// Map this strategy onto the upstream [`ConflictScope`].
    fn conflict_scope(self) -> ConflictScope {
        match self {
            MergeStrategy::DefaultSeparation => ConflictScope::default(),
            MergeStrategy::ChangedLinesOnly => ConflictScope::ChangedLinesOnly,
        }
    }
}

/// One half-open byte range `[start, end)` inside an input or output text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ByteSpan {
    /// First byte offset of the range.
    pub start: u64,
    /// One past the last byte offset of the range.
    pub end: u64,
}

/// One half-open line range `[start, end)` of 0-based line indices.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineSpan {
    /// First line index of the range.
    pub start: u32,
    /// One past the last line index of the range.
    pub end: u32,
}

/// Exact line and byte locations of one merge region in each of `base`,
/// `left`, `right` and the merged `output`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeRegionPreview {
    /// Classification of the region as reported by the upstream merge.
    pub kind: MergeKindPreview,
    /// Which side's lines were emitted into the output.
    pub output_side: MergeSidePreview,
    /// Line range `[start, end)` inside `base`.
    pub base_lines: LineSpan,
    /// Byte range `[start, end)` of `base_lines` inside `base`.
    pub base_bytes: ByteSpan,
    /// Line range `[start, end)` inside `left`.
    pub left_lines: LineSpan,
    /// Byte range `[start, end)` of `left_lines` inside `left`.
    pub left_bytes: ByteSpan,
    /// Line range `[start, end)` inside `right`.
    pub right_lines: LineSpan,
    /// Byte range `[start, end)` of `right_lines` inside `right`.
    pub right_bytes: ByteSpan,
    /// Line range `[start, end)` inside the merged output.
    pub output_lines: LineSpan,
    /// Byte range `[start, end)` of `output_lines` inside the merged output.
    pub output_bytes: ByteSpan,
}

/// Region classification mirrored from the upstream merge result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MergeKindPreview {
    /// Region is identical on all sides.
    Unchanged,
    /// Region carries a change from the left side only.
    LeftChange,
    /// Region carries a change from the right side only.
    RightChange,
    /// Left and right sides carry the same change relative to the base.
    SameChange,
    /// Left and right sides changed the region differently.
    Conflict,
}

/// Side whose lines were emitted into the merged output, mirrored from the
/// upstream merge result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MergeSidePreview {
    /// Base lines were emitted.
    Base,
    /// Left-side lines were emitted.
    Left,
    /// Right-side lines were emitted.
    Right,
}

/// One unresolved conflict region with exact locations in `base`, `left`,
/// `right` and the merged output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictRegion {
    /// Byte range `[start, end)` of the conflicting base lines in `base`.
    pub base_bytes: ByteSpan,
    /// Byte range `[start, end)` of the conflicting left lines in `left`.
    pub left_bytes: ByteSpan,
    /// Byte range `[start, end)` of the conflicting right lines in `right`.
    pub right_bytes: ByteSpan,
    /// Byte range `[start, end)` of the conflicting output lines in the
    /// merged output.
    pub output_bytes: ByteSpan,
}

/// Full read-only preview of one three-way merge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergePreviewResponse {
    /// Always `true`: this module never mutates any file.
    pub read_only: bool,
    /// Whether the merge result is conflict-free and could be committed as
    /// merged output. Always `false` when `conflicts > 0`.
    pub can_auto_commit: bool,
    /// Strategy that produced this preview.
    pub strategy: MergeStrategy,
    /// Number of conflict regions reported by the upstream merge.
    pub conflicts: u32,
    /// Whether the upstream merge reported no conflicts at all.
    pub is_clean: bool,
    /// Merged output text, including conflict-marker formatting when the
    /// upstream merge emits any.
    pub merged_text: String,
    /// Every region of the merge, in output order, with exact line and byte
    /// ranges.
    pub regions: Vec<MergeRegionPreview>,
    /// The subset of [`regions`](MergePreviewResponse::regions) that are
    /// conflicts, with exact byte locations.
    pub conflict_regions: Vec<ConflictRegion>,
}

/// Preview a read-only three-way merge of `left` and `right` against their
/// common ancestor `base`.
///
/// Arguments are passed to `ca_diff::merge3_text` in its documented
/// `(left, base, right)` order. The returned response is computed purely in
/// memory; no file is read, written or mutated. `read_only` is always `true`,
/// and `can_auto_commit` mirrors the upstream cleanliness only when there are
/// zero conflicts. Every region of the result carries exact line ranges and
/// computed half-open byte ranges `[start, end)` over `base`, `left`, `right`
/// and the merged output.
pub fn preview_merge3(
    base: &str,
    left: &str,
    right: &str,
    strategy: MergeStrategy,
) -> MergePreviewResponse {
    let options = MergeOptions {
        compare: LineCompareOptions::default(),
        conflict_scope: strategy.conflict_scope(),
    };
    let result = ca_diff::merge3_text(left, base, right, &options);

    let base_table = ByteTable::new(base);
    let left_table = ByteTable::new(left);
    let right_table = ByteTable::new(right);
    let output_table = ByteTable::new(&result.to_text());

    let regions = result
        .regions
        .iter()
        .map(|region| {
            let base_lines = region.base.clone();
            let left_lines = region.left.clone();
            let right_lines = region.right.clone();
            let output_lines = region.out.clone();
            MergeRegionPreview {
                kind: MergeKindPreview::from_upstream(region.kind),
                output_side: MergeSidePreview::from_upstream(region.output),
                base_lines: LineSpan::from_upstream(&base_lines),
                base_bytes: base_table.span(&base_lines),
                left_lines: LineSpan::from_upstream(&left_lines),
                left_bytes: left_table.span(&left_lines),
                right_lines: LineSpan::from_upstream(&right_lines),
                right_bytes: right_table.span(&right_lines),
                output_lines: LineSpan::from_upstream(&output_lines),
                output_bytes: output_table.span(&output_lines),
            }
        })
        .collect::<Vec<_>>();

    let conflict_regions = result
        .regions
        .iter()
        .filter(|region| matches!(region.kind, ca_diff::MergeKind::Conflict))
        .map(|region| ConflictRegion {
            base_bytes: base_table.span(&region.base),
            left_bytes: left_table.span(&region.left),
            right_bytes: right_table.span(&region.right),
            output_bytes: output_table.span(&region.out),
        })
        .collect::<Vec<_>>();

    MergePreviewResponse {
        read_only: true,
        can_auto_commit: result.is_clean() && result.conflicts == 0,
        strategy,
        conflicts: result.conflicts,
        is_clean: result.is_clean(),
        merged_text: result.to_text(),
        regions,
        conflict_regions,
    }
}

impl MergeKindPreview {
    /// Mirror one upstream region classification.
    fn from_upstream(kind: ca_diff::MergeKind) -> Self {
        match kind {
            ca_diff::MergeKind::Unchanged => MergeKindPreview::Unchanged,
            ca_diff::MergeKind::LeftChange => MergeKindPreview::LeftChange,
            ca_diff::MergeKind::RightChange => MergeKindPreview::RightChange,
            ca_diff::MergeKind::SameChange => MergeKindPreview::SameChange,
            ca_diff::MergeKind::Conflict => MergeKindPreview::Conflict,
        }
    }
}

impl MergeSidePreview {
    /// Mirror one upstream output-side classification.
    fn from_upstream(side: ca_diff::MergeSide) -> Self {
        match side {
            ca_diff::MergeSide::Base => MergeSidePreview::Base,
            ca_diff::MergeSide::Left => MergeSidePreview::Left,
            ca_diff::MergeSide::Right => MergeSidePreview::Right,
        }
    }
}

impl LineSpan {
    /// Convert one upstream half-open line range.
    fn from_upstream(range: &Range<u32>) -> Self {
        LineSpan {
            start: range.start,
            end: range.end,
        }
    }
}

/// Cumulative byte offsets of one input text, mirroring the `ca_diff` line
/// semantics: `CRLF`, `LF` and `CR` terminators stay attached to the end of
/// their line, and a final line without a terminator is still a line.
struct ByteTable {
    /// Byte offset of the start of each line, indexed by line number.
    starts: Vec<u64>,
    /// Total byte length of the text.
    total: u64,
}

impl ByteTable {
    /// Build the cumulative offset table of `text` in a single pass.
    fn new(text: &str) -> Self {
        let bytes = text.as_bytes();
        let mut starts = Vec::with_capacity(bytes.len() / 16 + 1);
        let mut index = 0usize;
        starts.push(0u64);
        while index < bytes.len() {
            let terminator_len = match bytes[index] {
                b'\r' if bytes.get(index + 1) == Some(&b'\n') => 2,
                b'\r' | b'\n' => 1,
                _ => {
                    index += 1;
                    continue;
                }
            };
            index += terminator_len;
            starts.push(index as u64);
        }
        ByteTable {
            starts,
            total: bytes.len() as u64,
        }
    }

    /// Number of lines in the text the table was built from.
    fn line_count(&self) -> u64 {
        self.starts.len() as u64
    }

    /// Half-open byte range `[start, end)` of the line range `[start, end)`,
    /// clamped to the actual line count so out-of-range line ranges still map
    /// to a valid (possibly empty) byte range.
    ///
    /// Both endpoints are mapped through [`ByteTable::offset`], so an
    /// insertion range whose start or end equals the line count (for example
    /// `[count, count)` emitted when appending after a file with no trailing
    /// newline) maps to `total` instead of panicking on an out-of-bounds
    /// index.
    fn span(&self, range: &Range<u32>) -> ByteSpan {
        let count = self.line_count();
        let start = (range.start as u64).min(count);
        let end = (range.end as u64).min(count).max(start);
        ByteSpan {
            start: self.offset(start),
            end: self.offset(end),
        }
    }

    /// Map a line index to its byte offset, clamping indices at or past the
    /// end of the table to the total byte length of the text.
    fn offset(&self, index: u64) -> u64 {
        if index >= self.line_count() {
            self.total
        } else {
            self.starts[index as usize]
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Assert that `span` lies inside `text` and covers valid char boundaries.
    fn assert_span_valid(text: &str, span: ByteSpan) {
        assert!(
            span.start <= span.end && span.end <= text.len() as u64,
            "byte span [{}, {}) must fit inside {} bytes",
            span.start,
            span.end,
            text.len()
        );
        assert!(
            text.is_char_boundary(span.start as usize) && text.is_char_boundary(span.end as usize),
            "byte span [{}, {}) must land on char boundaries",
            span.start,
            span.end
        );
    }

    #[test]
    fn byte_table_span_clamps_eof_insertion_range_to_total() {
        // "a\nb" has lines starting at 0 and 2, count = 2, total = 3.
        let table = ByteTable::new("a\nb");
        assert_eq!(table.span(&(1..2)), ByteSpan { start: 2, end: 3 });
        assert_eq!(table.span(&(2..2)), ByteSpan { start: 3, end: 3 });
        assert_eq!(table.span(&(3..3)), ByteSpan { start: 3, end: 3 });
        let reversed = std::ops::Range { start: 2, end: 1 };
        assert_eq!(table.span(&reversed), ByteSpan { start: 3, end: 3 });
    }

    #[test]
    fn append_without_trailing_newline_does_not_panic_and_spans_are_valid() {
        let base = "a\nb";
        let left = "a\nb\nc";
        let right = "a\nb";
        for strategy in [
            MergeStrategy::DefaultSeparation,
            MergeStrategy::ChangedLinesOnly,
        ] {
            let response = preview_merge3(base, left, right, strategy);
            for region in &response.regions {
                assert_span_valid(base, region.base_bytes);
                assert_span_valid(left, region.left_bytes);
                assert_span_valid(right, region.right_bytes);
                assert_span_valid(&response.merged_text, region.output_bytes);
            }
            for conflict in &response.conflict_regions {
                assert_span_valid(base, conflict.base_bytes);
                assert_span_valid(left, conflict.left_bytes);
                assert_span_valid(right, conflict.right_bytes);
                assert_span_valid(&response.merged_text, conflict.output_bytes);
            }
        }
    }
}
