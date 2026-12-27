//! Stage 1 P0 Item 01: multi-draft full-document and combined-removal unique
//! content protection.
//!
//! These tests exercise the public `diff_sdk::ai_draft_groups` surface only.
//! They verify:
//!
//! * unique lines are detected at the head, in the middle and at the tail of
//!   a draft (not only in a trailing run);
//! * trailing unique runs keep the existing `TrailingParagraph` kind while
//!   head/interior unique lines use `UniqueParagraph`;
//! * combined removal of a pair of drafts re-checks removed content against
//!   every surviving draft, so a paragraph shared only by the two removed
//!   drafts hard-blocks the pair even though neither draft has a single-draft
//!   unique unit;
//! * exact and typography-variant duplicate drafts remain removable while
//!   another normalized-equivalent copy survives;
//! * removing every member of a group, removing an unreadable draft, and
//!   relying on an unreadable survivor never yields `Allowed`.
//!
//! These tests exercise the module in isolation only. Caller wiring (for
//! example surfacing `UniqueParagraph` through `desktop_organizer_flows` or
//! the CLI envelope) is outside this allowlist and is reported in the handoff,
//! not claimed here.

#![forbid(unsafe_code)]

use diff_sdk::ai_draft_groups::*;

fn text_member(name: &str, content: &str) -> GroupMember {
    GroupMember::new(
        DraftVariant::new(name, content.as_bytes().to_vec()),
        ContentDialect::Text,
    )
}

fn csv_member(name: &str, content: &str) -> GroupMember {
    GroupMember::new(
        DraftVariant::new(name, content.as_bytes().to_vec()),
        ContentDialect::Csv,
    )
}

fn assessment_for<'a>(report: &'a RemovalReport, indices: &[usize]) -> &'a RemovalAssessment {
    report
        .assessments
        .iter()
        .find(|assessment| assessment.removed_indices.as_slice() == indices)
        .unwrap_or_else(|| panic!("assessment for indices {indices:?} missing"))
}

fn blocked_reason<'a>(report: &'a RemovalReport, indices: &[usize]) -> &'a RemovalBlockReason {
    match &assessment_for(report, indices).decision {
        RemovalDecision::Blocked(reason) => reason,
        RemovalDecision::Allowed => panic!("removal {indices:?} must be blocked"),
    }
}

#[test]
fn unique_head_line_is_detected_and_blocks_single_removal() {
    let rules = NormalizationRules::typography_defaults();
    let members = vec![
        text_member(
            "head.md",
            "unique opening sentence.\nshared middle line\nshared closing line\n",
        ),
        text_member("copy.md", "shared middle line\nshared closing line\n"),
    ];
    let report = assess_removals(&members, 1, &rules);

    // The unique head line must be reported in the global unique units and
    // classified as an interior/head unique paragraph (not trailing).
    let head_units: Vec<&UniqueContentUnit> = report
        .unique_units
        .iter()
        .filter(|unit| unit.draft_name == "head.md")
        .collect();
    assert!(
        head_units.iter().any(|unit| {
            unit.kind == UniqueUnitKind::UniqueParagraph
                && unit.line == Some(1)
                && unit.original_content == "unique opening sentence."
        }),
        "unique line 1 must be reported as UniqueParagraph, got {head_units:?}"
    );

    // Removing the unique-head carrier is blocked with the line reported.
    let reason = blocked_reason(&report, &[0]);
    assert!(reason.unique_content_loss);
    assert!(!reason.unreadable_or_truncated);
    assert!(
        reason.lost_units.iter().any(|unit| {
            unit.draft_name == "head.md"
                && unit.kind == UniqueUnitKind::UniqueParagraph
                && unit.line == Some(1)
                && unit.original_content == "unique opening sentence."
        }),
        "lost_units must pin the unique head line, got {:?}",
        reason.lost_units
    );

    // Removing the duplicate-bearing copy leaves the unique head draft alive.
    assert!(assessment_for(&report, &[1]).decision.is_allowed());
}

#[test]
fn unique_middle_line_is_detected_and_blocks_single_removal() {
    let rules = NormalizationRules::typography_defaults();
    let members = vec![
        text_member(
            "middle.md",
            "shared opening line\nunique middle sentence.\nshared closing line\n",
        ),
        text_member("copy.md", "shared opening line\nshared closing line\n"),
    ];
    let report = assess_removals(&members, 1, &rules);

    let reason = blocked_reason(&report, &[0]);
    assert!(reason.unique_content_loss);
    assert!(
        reason.lost_units.iter().any(|unit| {
            unit.draft_name == "middle.md"
                && unit.kind == UniqueUnitKind::UniqueParagraph
                && unit.line == Some(2)
                && unit.original_content == "unique middle sentence."
        }),
        "lost_units must pin the unique middle line, got {:?}",
        reason.lost_units
    );
    assert!(assessment_for(&report, &[1]).decision.is_allowed());
}

#[test]
fn unique_tail_line_is_reported_as_trailing_paragraph_and_blocks() {
    let rules = NormalizationRules::typography_defaults();
    let members = vec![
        text_member(
            "tail.md",
            "shared opening line\nshared closing line\nunique closing sentence.\n",
        ),
        text_member("copy.md", "shared opening line\nshared closing line\n"),
    ];
    let report = assess_removals(&members, 1, &rules);

    // Existing trailing-paragraph kind and line number stay intact.
    let tail_units: Vec<&UniqueContentUnit> = report
        .unique_units
        .iter()
        .filter(|unit| unit.draft_name == "tail.md")
        .collect();
    assert!(
        tail_units.iter().any(|unit| {
            unit.kind == UniqueUnitKind::TrailingParagraph
                && unit.line == Some(3)
                && unit.original_content == "unique closing sentence."
        }),
        "unique tail line must remain TrailingParagraph, got {tail_units:?}"
    );

    let reason = blocked_reason(&report, &[0]);
    assert!(reason.unique_content_loss);
    assert!(reason.lost_units.iter().any(|unit| {
        unit.kind == UniqueUnitKind::TrailingParagraph
            && unit.line == Some(3)
            && unit.original_content == "unique closing sentence."
    }));
    assert!(assessment_for(&report, &[1]).decision.is_allowed());
}

#[test]
fn combined_pair_removal_of_shared_middle_paragraph_is_blocked() {
    let rules = NormalizationRules::typography_defaults();
    let shared = "p1\nshared_extra\np2\n";
    let members = vec![
        text_member("a.md", shared),
        text_member("b.md", shared),
        text_member("c.md", "p1\np2\n"),
    ];
    let report = assess_removals(&members, 2, &rules);

    // `shared_extra` appears in two drafts, so no single draft owns it as a
    // unique unit; that is exactly why the single-draft view alone is wrong.
    assert!(
        report.unique_units.is_empty(),
        "shared paragraph must not be a single-draft unique unit, got {:?}",
        report.unique_units
    );

    // Every single removal leaves at least one carrier of `shared_extra`.
    for index in 0..3 {
        assert!(
            assessment_for(&report, &[index]).decision.is_allowed(),
            "single removal [{index}] must stay allowed"
        );
    }

    // Removing both carriers drops `shared_extra`: surviving C does not have it.
    let pair_ab = assessment_for(&report, &[0, 1]);
    assert!(pair_ab.pair);
    let reason = blocked_reason(&report, &[0, 1]);
    assert!(reason.unique_content_loss);
    assert!(!reason.lost_units.is_empty());
    assert!(
        reason.lost_units.iter().any(|unit| {
            unit.original_content == "shared_extra" && unit.line == Some(2) && unit.draft_index < 2
        }),
        "combined removal must report the lost shared paragraph, got {:?}",
        reason.lost_units
    );
    assert_eq!(pair_ab.unique_units_dropped, reason.lost_units);

    // Pairs that leave either A or B alive keep `shared_extra` covered.
    assert!(assessment_for(&report, &[0, 2]).decision.is_allowed());
    assert!(assessment_for(&report, &[1, 2]).decision.is_allowed());
}

#[test]
fn combined_pair_removal_of_shared_head_paragraph_is_blocked() {
    let rules = NormalizationRules::typography_defaults();
    let shared = "shared_head_extra\np1\np2\n";
    let members = vec![
        text_member("a.md", shared),
        text_member("b.md", shared),
        text_member("c.md", "p1\np2\n"),
    ];
    let report = assess_removals(&members, 2, &rules);

    assert!(
        report.unique_units.is_empty(),
        "shared head paragraph must not be a single-draft unique unit, got {:?}",
        report.unique_units
    );
    for index in 0..3 {
        assert!(
            assessment_for(&report, &[index]).decision.is_allowed(),
            "single removal [{index}] must stay allowed"
        );
    }

    let reason = blocked_reason(&report, &[0, 1]);
    assert!(reason.unique_content_loss);
    assert!(
        reason.lost_units.iter().any(|unit| {
            unit.original_content == "shared_head_extra"
                && unit.line == Some(1)
                && unit.draft_index < 2
        }),
        "combined removal must report the lost shared head line, got {:?}",
        reason.lost_units
    );
    assert!(assessment_for(&report, &[0, 2]).decision.is_allowed());
    assert!(assessment_for(&report, &[1, 2]).decision.is_allowed());
}

#[test]
fn combined_pair_removal_accepts_normalized_surviving_coverage() {
    let rules = NormalizationRules::typography_defaults();
    let canonical = "shared note\nbody line\n";
    let members = vec![
        text_member("a.md", canonical),
        text_member("b.md", canonical),
        // Typography-only variant: normalized content matches A and B.
        text_member("c.md", "  shared note   \r\n\tbody line \r\n"),
    ];
    let report = assess_removals(&members, 0, &rules);

    // No draft carries unique content after typography normalization.
    assert!(
        report.unique_units.is_empty(),
        "typography-equivalent drafts must not report unique units, got {:?}",
        report.unique_units
    );

    // Even removing both exact copies [A, B] is allowed: surviving C carries
    // the same normalized lines.
    for indices in [
        vec![0],
        vec![1],
        vec![2],
        vec![0, 1],
        vec![0, 2],
        vec![1, 2],
    ] {
        assert!(
            assessment_for(&report, &indices).decision.is_allowed(),
            "removal {indices:?} must stay allowed while normalized coverage survives"
        );
    }
}

#[test]
fn removing_every_member_of_the_group_is_blocked() {
    let rules = NormalizationRules::typography_defaults();

    // Two exact duplicates: each single removal is allowed because the other
    // copy survives, but removing both leaves nothing.
    let members = vec![
        text_member("a.md", "alpha paragraph\nbeta paragraph\n"),
        text_member("b.md", "alpha paragraph\nbeta paragraph\n"),
    ];
    let report = assess_removals(&members, 0, &rules);
    assert!(assessment_for(&report, &[0]).decision.is_allowed());
    assert!(assessment_for(&report, &[1]).decision.is_allowed());

    let reason = blocked_reason(&report, &[0, 1]);
    assert!(
        reason.unique_content_loss,
        "removing the last surviving copies must block as content loss"
    );
    assert!(
        !reason.lost_units.is_empty(),
        "all content lines of the removed group must be reported lost"
    );

    // Single-member group: removing its only member also leaves nothing.
    let only = vec![text_member("only.md", "solo line\n")];
    let only_report = assess_removals(&only, 0, &rules);
    let only_reason = blocked_reason(&only_report, &[0]);
    assert!(only_reason.unique_content_loss);
    assert!(only_reason
        .lost_units
        .iter()
        .any(|unit| unit.original_content == "solo line"));
}

#[test]
fn csv_combined_removal_checks_surviving_cells() {
    let rules = NormalizationRules::typography_defaults();
    let members = vec![
        csv_member("a.csv", "id,val\n1,shared_extra\n"),
        csv_member("b.csv", "id,val\n1,shared_extra\n"),
        csv_member("c.csv", "id,val\n1,other\n"),
    ];
    let report = assess_removals(&members, 2, &rules);

    // Removing either shared-cell carrier alone leaves the other copy.
    assert!(assessment_for(&report, &[0]).decision.is_allowed());
    assert!(assessment_for(&report, &[1]).decision.is_allowed());
    // C carries a unique cell/row and cannot be removed alone.
    assert!(!assessment_for(&report, &[2]).decision.is_allowed());

    // Removing [A, B] leaves C, which lacks `shared_extra`.
    let reason = blocked_reason(&report, &[0, 1]);
    assert!(reason.unique_content_loss);
    assert!(
        reason
            .lost_units
            .iter()
            .any(|unit| unit.kind == UniqueUnitKind::CsvCell
                && unit.original_content == "val.shared_extra"),
        "combined removal must report the lost shared CSV cell, got {:?}",
        reason.lost_units
    );
    assert!(reason
        .lost_units
        .iter()
        .any(|unit| unit.original_content == "1,shared_extra"));
}

#[test]
fn unreadable_survivor_cannot_cover_removed_content() {
    let rules = NormalizationRules::typography_defaults();
    let members = vec![
        text_member("a.md", "p1\n"),
        text_member("b.md", "p1\n"),
        GroupMember::new(
            DraftVariant::new("broken.md", vec![0xff, 0xfe, 0x00, 0x01]),
            ContentDialect::Text,
        ),
    ];
    let report = assess_removals(&members, 0, &rules);

    // Removing the broken draft itself is blocked by its coverage gap.
    let broken = blocked_reason(&report, &[2]);
    assert!(broken.unreadable_or_truncated);
    assert!(broken
        .coverage_gaps
        .iter()
        .any(|gap| gap.kind == CoverageGapKind::NotUtf8));

    // Removing A alone leaves readable B, so it is allowed.
    assert!(assessment_for(&report, &[0]).decision.is_allowed());

    // Removing [A, B] leaves only the unreadable draft; it cannot establish
    // coverage for `p1`, so the pair must be blocked.
    let pair_reason = blocked_reason(&report, &[0, 1]);
    assert!(pair_reason.unique_content_loss);
    assert!(
        pair_reason
            .lost_units
            .iter()
            .any(|unit| unit.original_content == "p1"),
        "unreadable survivor must not cover removed lines, got {:?}",
        pair_reason.lost_units
    );
}

#[test]
fn unique_unit_kind_wire_names_are_stable() {
    assert_eq!(
        UniqueUnitKind::TrailingParagraph.as_str(),
        "trailing_paragraph"
    );
    assert_eq!(UniqueUnitKind::UniqueParagraph.as_str(), "unique_paragraph");
    assert_eq!(UniqueUnitKind::CsvCell.as_str(), "csv_cell");
    assert_eq!(
        serde_json::to_string(&UniqueUnitKind::UniqueParagraph).unwrap(),
        "\"unique_paragraph\""
    );
}
