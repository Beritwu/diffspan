//! Integration tests for the `diff-plan` three-way merge preview.
//!
//! Covers the `V21` fixture under both merge strategies, same-line conflicting
//! edits under both strategies, identical-side edits, CRLF and no-trailing-
//! newline preservation, exact byte-range verification, serde round-trips and
//! the read-only response invariants.

use diff_plan::merge::{
    preview_merge3, ByteSpan, ConflictRegion, LineSpan, MergeKindPreview, MergePreviewResponse,
    MergeRegionPreview, MergeSidePreview, MergeStrategy,
};

/// V21 fixture: `A` changed on the left, `C` changed on the right, one
/// unchanged line `B` between them.
const V21_BASE: &str = "A\nB\nC\n";
const V21_LEFT: &str = "X\nB\nC\n";
const V21_RIGHT: &str = "A\nB\nZ\n";

#[test]
fn v21_fixture_reports_conflict_under_default_separation() {
    let response = preview_merge3(
        V21_BASE,
        V21_LEFT,
        V21_RIGHT,
        MergeStrategy::DefaultSeparation,
    );

    assert!(response.read_only, "preview must always be read-only");
    assert_eq!(response.conflicts, 1, "one conflict expected");
    assert!(!response.is_clean, "merge must not be clean");
    assert!(
        !response.can_auto_commit,
        "auto-commit must never be allowed with conflicts"
    );
    assert_eq!(
        response.strategy,
        MergeStrategy::DefaultSeparation,
        "response must echo the requested strategy"
    );
    assert_eq!(response.conflict_regions.len(), 1);
    assert!(
        response
            .regions
            .iter()
            .any(|region| region.kind == MergeKindPreview::Conflict),
        "a conflict region must appear in the region list"
    );
}

#[test]
fn v21_fixture_merges_clean_under_changed_lines_only() {
    let response = preview_merge3(
        V21_BASE,
        V21_LEFT,
        V21_RIGHT,
        MergeStrategy::ChangedLinesOnly,
    );

    assert!(response.read_only, "preview must always be read-only");
    assert_eq!(response.conflicts, 0, "no conflict expected");
    assert!(response.is_clean, "merge must be clean");
    assert!(
        response.can_auto_commit,
        "clean merge must allow auto-commit"
    );
    assert_eq!(
        response.merged_text, "X\nB\nZ\n",
        "both single-line changes must merge cleanly"
    );
    assert!(
        response.conflict_regions.is_empty(),
        "clean merge must report no conflict regions"
    );
}

#[test]
fn same_line_different_edits_always_conflict() {
    let base = "A\nB\nC\n";
    let left = "L\nB\nC\n";
    let right = "R\nB\nC\n";

    for strategy in [
        MergeStrategy::DefaultSeparation,
        MergeStrategy::ChangedLinesOnly,
    ] {
        let response = preview_merge3(base, left, right, strategy);
        assert!(
            response.conflicts >= 1,
            "same-line different edits must conflict under {strategy:?}, got {}",
            response.conflicts
        );
        assert!(
            !response.can_auto_commit,
            "conflicting merge must never allow auto-commit under {strategy:?}"
        );
        assert!(
            !response.is_clean,
            "conflicting merge must not be clean under {strategy:?}"
        );
        assert_eq!(
            response.conflict_regions.len() as u32,
            response.conflicts,
            "every conflict must have a conflict region under {strategy:?}"
        );
    }
}

#[test]
fn identical_sides_produce_clean_same_change() {
    let base = "A\nB\nC\n";
    let sides = "X\nB\nC\n";

    for strategy in [
        MergeStrategy::DefaultSeparation,
        MergeStrategy::ChangedLinesOnly,
    ] {
        let response = preview_merge3(base, sides, sides, strategy);
        assert_eq!(
            response.conflicts, 0,
            "identical-side edits must not conflict under {strategy:?}"
        );
        assert!(
            response.is_clean,
            "identical-side edits must merge cleanly under {strategy:?}"
        );
        assert!(
            response.can_auto_commit,
            "clean identical-side merge must allow auto-commit under {strategy:?}"
        );
        assert_eq!(
            response.merged_text, "X\nB\nC\n",
            "identical-side merge must keep the shared change under {strategy:?}"
        );
        assert!(
            response
                .regions
                .iter()
                .any(|region| region.kind == MergeKindPreview::SameChange),
            "identical-side edits must produce a SameChange region under {strategy:?}"
        );
    }
}

#[test]
fn no_conflict_side_change_is_clean() {
    let response = preview_merge3(
        V21_BASE,
        V21_LEFT,
        V21_BASE,
        MergeStrategy::DefaultSeparation,
    );
    assert_eq!(response.conflicts, 0);
    assert!(response.is_clean);
    assert!(response.can_auto_commit);
    assert_eq!(response.merged_text, "X\nB\nC\n");
    assert!(
        response
            .regions
            .iter()
            .any(|region| region.kind == MergeKindPreview::LeftChange),
        "left-only edit must appear as LeftChange"
    );
}

#[test]
fn both_sides_unchanged_is_clean() {
    for strategy in [
        MergeStrategy::DefaultSeparation,
        MergeStrategy::ChangedLinesOnly,
    ] {
        let response = preview_merge3(V21_BASE, V21_BASE, V21_BASE, strategy);
        assert_eq!(response.conflicts, 0);
        assert!(response.is_clean);
        assert!(response.can_auto_commit);
        assert_eq!(response.merged_text, V21_BASE);
        assert!(response.regions.iter().all(|region| {
            region.kind == MergeKindPreview::Unchanged
                || region.kind == MergeKindPreview::SameChange
        }));
    }
}

#[test]
fn crlf_line_endings_are_preserved() {
    let base = "A\r\nB\r\nC\r\n";
    let left = "X\r\nB\r\nC\r\n";
    let right = "A\r\nB\r\nZ\r\n";

    let response = preview_merge3(base, left, right, MergeStrategy::ChangedLinesOnly);
    assert_eq!(response.conflicts, 0);
    assert!(response.is_clean);
    assert_eq!(
        response.merged_text, "X\r\nB\r\nZ\r\n",
        "CRLF terminators must survive the merge"
    );

    let conflict = preview_merge3(base, left, right, MergeStrategy::DefaultSeparation);
    assert_eq!(conflict.conflicts, 1);
    for region in &conflict.conflict_regions {
        let span = region.base_bytes;
        assert!(
            base.is_char_boundary(span.start as usize),
            "base byte offset must be a char boundary"
        );
        assert!(
            base.is_char_boundary(span.end as usize),
            "base byte offset must be a char boundary"
        );
        assert_eq!(
            &base[span.start as usize..span.end as usize],
            "A\r\nB\r\nC\r\n",
            "conflict base bytes under Separation(2) cover all lines across the merged gap"
        );
    }
}

#[test]
fn missing_trailing_newline_is_preserved() {
    let base = "A\nB\nC";
    let left = "X\nB\nC";
    let right = "A\nB\nZ";

    let response = preview_merge3(base, left, right, MergeStrategy::ChangedLinesOnly);
    assert_eq!(response.conflicts, 0);
    assert!(response.is_clean);
    assert_eq!(
        response.merged_text, "X\nB\nZ",
        "final line without terminator must not gain one"
    );
    assert_eq!(
        response.merged_text.as_bytes().last(),
        Some(&b'Z'),
        "merged output must keep the missing trailing newline"
    );
}

#[test]
fn byte_ranges_match_line_contents_for_v21_clean_merge() {
    let response = preview_merge3(
        V21_BASE,
        V21_LEFT,
        V21_RIGHT,
        MergeStrategy::ChangedLinesOnly,
    );
    let merged = response.merged_text.as_str();

    let mut checked_base = 0;
    let mut checked_left = 0;
    let mut checked_right = 0;
    let mut checked_output = 0;
    for region in &response.regions {
        check_span_contents(
            V21_BASE,
            region.base_bytes,
            region.base_lines,
            &mut checked_base,
        );
        check_span_contents(
            V21_LEFT,
            region.left_bytes,
            region.left_lines,
            &mut checked_left,
        );
        check_span_contents(
            V21_RIGHT,
            region.right_bytes,
            region.right_lines,
            &mut checked_right,
        );
        check_span_contents(
            merged,
            region.output_bytes,
            region.output_lines,
            &mut checked_output,
        );
    }
    assert!(checked_base > 0, "base regions must be checked");
    assert!(checked_left > 0, "left regions must be checked");
    assert!(checked_right > 0, "right regions must be checked");
    assert!(checked_output > 0, "output regions must be checked");

    let output_region = response
        .regions
        .iter()
        .find(|region| region.kind == MergeKindPreview::LeftChange)
        .expect("clean merge must contain a LeftChange region");
    assert_eq!(output_region.left_lines, LineSpan { start: 0, end: 1 });
    assert_eq!(output_region.left_bytes, ByteSpan { start: 0, end: 2 });
    assert_eq!(&V21_LEFT[0..2], "X\n");

    let unchanged = response
        .regions
        .iter()
        .find(|region| region.kind == MergeKindPreview::Unchanged)
        .expect("clean merge must contain an Unchanged region");
    assert_eq!(unchanged.base_lines, LineSpan { start: 1, end: 2 });
    assert_eq!(unchanged.base_bytes, ByteSpan { start: 2, end: 4 });
    assert_eq!(&V21_BASE[2..4], "B\n");
}

#[test]
fn conflict_byte_ranges_locate_inputs_exactly() {
    let response = preview_merge3(
        V21_BASE,
        V21_LEFT,
        V21_RIGHT,
        MergeStrategy::DefaultSeparation,
    );
    assert_eq!(response.conflicts, 1);
    let conflict = response
        .conflict_regions
        .first()
        .copied()
        .expect("conflict region must exist");

    assert_eq!(conflict.base_bytes, ByteSpan { start: 0, end: 6 });
    assert_eq!(&V21_BASE[0..6], "A\nB\nC\n");
    assert_eq!(conflict.left_bytes, ByteSpan { start: 0, end: 6 });
    assert_eq!(&V21_LEFT[0..6], "X\nB\nC\n");
    assert_eq!(conflict.right_bytes, ByteSpan { start: 0, end: 6 });
    assert_eq!(&V21_RIGHT[0..6], "A\nB\nZ\n");

    let merged = response.merged_text.as_str();
    let output_region = response
        .regions
        .iter()
        .find(|region| region.kind == MergeKindPreview::Conflict)
        .expect("conflict region must appear in regions");
    assert!(
        merged.is_char_boundary(output_region.output_bytes.start as usize),
        "output byte offset must be a char boundary"
    );
    assert!(
        merged.is_char_boundary(output_region.output_bytes.end as usize),
        "output byte offset must be a char boundary"
    );
    assert!(
        output_region.output_bytes.end > output_region.output_bytes.start,
        "conflict output region must have non-empty byte span"
    );
}

#[test]
fn conflict_region_matches_conflict_regions_list() {
    let response = preview_merge3(
        V21_BASE,
        V21_LEFT,
        V21_RIGHT,
        MergeStrategy::DefaultSeparation,
    );
    assert_eq!(response.conflict_regions.len(), 1);
    let conflict = response
        .conflict_regions
        .first()
        .copied()
        .expect("conflict");
    assert_eq!(
        response
            .regions
            .iter()
            .filter(|region| region.kind == MergeKindPreview::Conflict)
            .count(),
        1,
        "exactly one region must be classified as Conflict"
    );
    assert_eq!(
        conflict.base_bytes.start, 0,
        "first base line conflict must start at byte 0"
    );
}

#[test]
fn response_serializes_and_round_trips() {
    let response = preview_merge3(
        V21_BASE,
        V21_LEFT,
        V21_RIGHT,
        MergeStrategy::DefaultSeparation,
    );
    let json = serde_json::to_string(&response).expect("response must serialize");
    assert!(
        json.contains("\"read_only\":true"),
        "read_only flag must serialize"
    );
    assert!(
        json.contains("\"conflicts\":1"),
        "conflict count must serialize"
    );
    assert!(
        json.contains("\"default_separation\""),
        "strategy must serialize as snake_case"
    );
    let decoded: MergePreviewResponse =
        serde_json::from_str(&json).expect("response must round-trip");
    assert_eq!(decoded, response);
}

#[test]
fn region_preview_serializes_as_expected_shape() {
    let region = MergeRegionPreview {
        kind: MergeKindPreview::Conflict,
        output_side: MergeSidePreview::Left,
        base_lines: LineSpan { start: 0, end: 1 },
        base_bytes: ByteSpan { start: 0, end: 2 },
        left_lines: LineSpan { start: 0, end: 1 },
        left_bytes: ByteSpan { start: 0, end: 2 },
        right_lines: LineSpan { start: 0, end: 1 },
        right_bytes: ByteSpan { start: 0, end: 2 },
        output_lines: LineSpan { start: 0, end: 3 },
        output_bytes: ByteSpan { start: 0, end: 9 },
    };
    let json = serde_json::to_string(&region).expect("region must serialize");
    let decoded: MergeRegionPreview = serde_json::from_str(&json).expect("region must round-trip");
    assert_eq!(decoded, region);

    let conflict = ConflictRegion {
        base_bytes: ByteSpan { start: 0, end: 2 },
        left_bytes: ByteSpan { start: 0, end: 2 },
        right_bytes: ByteSpan { start: 4, end: 6 },
        output_bytes: ByteSpan { start: 0, end: 9 },
    };
    let json = serde_json::to_string(&conflict).expect("conflict must serialize");
    let decoded: ConflictRegion = serde_json::from_str(&json).expect("conflict must round-trip");
    assert_eq!(decoded, conflict);
}

/// Assert that `region_bytes` is exactly the concatenation of the lines in
/// `[lines.start, lines.end)` of `text`, and count the verified region.
fn check_span_contents(text: &str, region_bytes: ByteSpan, lines: LineSpan, checked: &mut usize) {
    let text_bytes = text.as_bytes();
    let start = region_bytes.start as usize;
    let end = region_bytes.end as usize;
    assert!(
        start <= end && end <= text_bytes.len(),
        "byte range [{start}, {end}) must fit inside the text of {} bytes",
        text_bytes.len()
    );
    assert!(
        text.is_char_boundary(start) && text.is_char_boundary(end),
        "byte range [{start}, {end}) must land on char boundaries"
    );
    assert_eq!(
        end - start,
        line_byte_len(text, lines.start as usize..lines.end as usize),
        "byte range [{start}, {end}) must exactly cover lines [{}, {})",
        lines.start,
        lines.end
    );
    *checked += 1;
}

/// Total byte length of lines `[start, end)` of `text` under the `ca_diff`
/// line semantics (terminators stay attached to their line).
fn line_byte_len(text: &str, lines: std::ops::Range<usize>) -> usize {
    if lines.is_empty() {
        return 0;
    }
    let bytes = text.as_bytes();
    let mut start = None;
    let mut end = 0usize;
    let mut position = 0usize;
    let mut line_start = 0usize;
    let mut index = 0usize;
    while position < bytes.len() {
        let terminator_len = match bytes[position] {
            b'\r' if bytes.get(position + 1) == Some(&b'\n') => 2,
            b'\r' | b'\n' => 1,
            _ => {
                position += 1;
                continue;
            }
        };
        if index == lines.start {
            start = Some(line_start);
        }
        position += terminator_len;
        if index + 1 == lines.end {
            end = position;
            break;
        }
        line_start = position;
        index += 1;
    }
    if start.is_none()
        && position == bytes.len()
        && line_start < bytes.len()
        && index == lines.start
    {
        start = Some(line_start);
    }
    if end == 0 && start.is_some() && index + 1 == lines.end {
        end = bytes.len();
    }
    match start {
        Some(first) => end.saturating_sub(first),
        None => 0,
    }
}
