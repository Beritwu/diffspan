//! Consumer coverage for the `ai_draft_groups` lane.
//!
//! Both tests are written strictly from the consumer side: only the public
//! `diff_sdk::ai_draft_groups` surface is used (the grouping and removal
//! functions delegate every comparison to `diff_sdk::compare` internally;
//! the tests never call it directly).
//!
//! 1. [`draft_groups_classify_eight_variants_across_rename_baseline_switch_and_rule_toggle`]:
//!    eight draft variants (three exact duplicates, two typography-equivalent
//!    with different indentation/trailing whitespace/line endings, three
//!    substantively different) classify across all three dimensions; renaming
//!    and reordering drafts never changes grouping; switching the baseline
//!    recomputes classifications against the new baseline; and toggling the
//!    typography normalization rules off reclassifies the formatting-
//!    equivalent drafts as different.
//! 2. [`unique_content_guard_blocks_group_loss_trailing_paragraph_csv_field_and_truncated`]:
//!    a draft carrying a unique trailing paragraph is hard-blocked from
//!    single and pair removal; a CSV dialect draft carrying a unique cell is
//!    hard-blocked; a pair whose combined removal drops unique content is
//!    hard-blocked; a draft with an unreadable (non-UTF-8) input is
//!    hard-blocked even when it carries no unique content; and a fully
//!    duplicated, fully covered draft is removable.
//!
//! These tests exercise the module in isolation only. Integration with the
//! SDK compare surface, the CLI and the `directory` feature remains caller
//! wiring and is reported as such in the handoff, not claimed here.

#![forbid(unsafe_code)]

use diff_sdk::ai_draft_groups::*;

/// Build one text-dialect group member.
fn text_member(name: &str, content: &str) -> GroupMember {
    GroupMember::new(
        DraftVariant::new(name, content.as_bytes().to_vec()),
        ContentDialect::Text,
    )
}

/// Build one CSV-dialect group member.
fn csv_member(name: &str, content: &str) -> GroupMember {
    GroupMember::new(
        DraftVariant::new(name, content.as_bytes().to_vec()),
        ContentDialect::Csv,
    )
}

/// Eight draft variants of one review group: three exact duplicates of the
/// baseline content, two typography-equivalent variants (indentation,
/// trailing whitespace and CRLF line endings), and three substantively
/// different variants.
fn eight_variants() -> Vec<GroupMember> {
    let baseline = "alpha paragraph\nbeta paragraph\ngamma paragraph\n";
    vec![
        text_member("draft-01.md", baseline),
        text_member("draft-02.md", baseline),
        text_member("renamed-copy.md", baseline),
        // Typography-equivalent: extra indentation, trailing whitespace and
        // CRLF terminators; the content is otherwise identical.
        text_member(
            "draft-04.md",
            "  alpha paragraph   \r\n\tbeta paragraph \r\n\tgamma paragraph\r\n",
        ),
        text_member(
            "draft-05.md",
            "  alpha paragraph   \r\n  beta paragraph \r\n  gamma paragraph\r\n",
        ),
        // Substantively different: gamma replaced by delta.
        text_member(
            "draft-06.md",
            "alpha paragraph\nbeta paragraph\ndelta paragraph\n",
        ),
        // Substantively different: an extra trailing paragraph.
        text_member(
            "draft-07.md",
            "alpha paragraph\nbeta paragraph\ngamma paragraph\nepsilon paragraph\n",
        ),
        // Substantively different: a rewritten opening line.
        text_member(
            "draft-08.md",
            "omega paragraph\nbeta paragraph\ngamma paragraph\n",
        ),
    ]
}

#[test]
fn draft_groups_classify_eight_variants_across_rename_baseline_switch_and_rule_toggle() {
    let rules = NormalizationRules::typography_defaults();
    let members = eight_variants();

    // --- Baseline = first draft -------------------------------------------
    let report = group_drafts(&members, 0, &rules);
    assert_eq!(report.schema_version, DRAFT_GROUPS_SCHEMA_VERSION);
    assert_eq!(report.baseline_name, "draft-01.md");
    assert_eq!(report.baseline_index, 0);
    assert_eq!(report.drafts.len(), 8);

    // Exact byte identity: the three duplicates (indices 0, 1, 2) group.
    let exact_groups = report
        .content_groups
        .iter()
        .filter(|group| group.size > 1)
        .collect::<Vec<_>>();
    assert_eq!(
        exact_groups.len(),
        1,
        "exactly one duplicate group expected"
    );
    assert_eq!(
        exact_groups[0].members,
        vec!["draft-01.md", "draft-02.md", "renamed-copy.md"],
        "renamed duplicates must group with their originals"
    );
    assert_eq!(
        exact_groups[0].content_key,
        content_key(b"alpha paragraph\nbeta paragraph\ngamma paragraph\n"),
        "content keys are content-addressed, never name-addressed"
    );

    // Per-draft classifications against the baseline.
    assert_eq!(report.drafts[0].byte, ByteClassification::Identical);
    assert_eq!(
        report.drafts[0].typography,
        TypographyClassification::Baseline
    );
    assert_eq!(report.drafts[0].delta, DeltaClassification::Baseline);
    for index in [1, 2] {
        assert_eq!(report.drafts[index].byte, ByteClassification::Identical);
        assert_eq!(
            report.drafts[index].typography,
            TypographyClassification::Baseline,
            "byte-identical duplicates stay formatting-equivalent"
        );
    }
    // Typography-equivalent variants (indices 3, 4).
    for index in [3, 4] {
        assert_eq!(report.drafts[index].byte, ByteClassification::Different);
        assert_eq!(
            report.drafts[index].typography,
            TypographyClassification::FormattingEquivalent,
            "indentation/whitespace/line-ending differences are formatting-only"
        );
        match &report.drafts[index].delta {
            DeltaClassification::FormattingOnlyDelta { minor_changes } => {
                assert!(
                    *minor_changes > 0,
                    "formatting-only deltas track absorbed minor changes"
                );
            }
            other => panic!("no substantive delta survives the typography rules, got {other:?}"),
        }
    }
    // Substantive variants (indices 5, 6, 7).
    for index in [5, 6, 7] {
        assert_eq!(report.drafts[index].byte, ByteClassification::Different);
        assert_eq!(
            report.drafts[index].typography,
            TypographyClassification::NotEquivalent
        );
        match &report.drafts[index].delta {
            DeltaClassification::SubstantiveDelta { major_changes, .. } => {
                assert!(*major_changes > 0, "substantive deltas carry major changes");
            }
            other => panic!("draft {index} must carry a substantive delta, got {other:?}"),
        }
    }

    // Original and normalized content are shown side by side.
    assert_eq!(
        report.drafts[3].original_content,
        "  alpha paragraph   \r\n\tbeta paragraph \r\n\tgamma paragraph\r\n"
    );
    assert_eq!(
        report.drafts[3].normalized_content,
        "alpha paragraph\nbeta paragraph\ngamma paragraph"
    );
    assert_eq!(
        report.drafts[3].baseline_original_content,
        "alpha paragraph\nbeta paragraph\ngamma paragraph\n"
    );

    // Normalized grouping folds the duplicates and the typography variants
    // into one group under the typography rules.
    let normalized = report
        .normalized_groups
        .iter()
        .find(|group| group.members.len() == 5)
        .expect("one normalized group of five members");
    assert!(!normalized.minimal_rules);
    assert_eq!(
        normalized.members,
        vec![
            "draft-01.md",
            "draft-02.md",
            "renamed-copy.md",
            "draft-04.md",
            "draft-05.md"
        ]
    );

    // --- Reordering + renaming never changes grouping ---------------------
    let mut reordered = eight_variants();
    reordered.reverse();
    for (position, member) in reordered.iter_mut().enumerate() {
        member.draft.name = format!("moved-{position:02}.md");
    }
    let reordered_report = group_drafts(&reordered, 0, &rules);
    let reordered_exact = reordered_report
        .content_groups
        .iter()
        .filter(|group| group.size > 1)
        .collect::<Vec<_>>();
    assert_eq!(reordered_exact.len(), 1);
    assert_eq!(
        reordered_exact[0].members.len(),
        3,
        "reordering and renaming keep the same three drafts grouped"
    );
    assert_eq!(
        reordered_exact[0].content_key,
        content_key(b"alpha paragraph\nbeta paragraph\ngamma paragraph\n")
    );

    // --- Baseline switch: pick draft-06 (a substantive variant) ------------
    let switched = group_drafts(&members, 5, &rules);
    assert_eq!(switched.baseline_name, "draft-06.md");
    assert_eq!(switched.baseline_index, 5);
    assert_eq!(
        switched.drafts[5].typography,
        TypographyClassification::Baseline
    );
    assert_eq!(switched.drafts[5].delta, DeltaClassification::Baseline);
    // The original baseline is now a substantive variant against draft-06.
    assert_eq!(switched.drafts[0].byte, ByteClassification::Different);
    assert_eq!(
        switched.drafts[0].typography,
        TypographyClassification::NotEquivalent
    );
    match &switched.drafts[0].delta {
        DeltaClassification::SubstantiveDelta { .. } => {}
        other => panic!("old baseline must be a substantive delta now, got {other:?}"),
    }
    // draft-07 (adds epsilon) and draft-08 (omega) stay substantively
    // different against the new baseline as well.
    assert_eq!(
        switched.drafts[6].typography,
        TypographyClassification::NotEquivalent
    );
    assert_eq!(
        switched.drafts[7].typography,
        TypographyClassification::NotEquivalent
    );

    // --- Rule toggle: normalization off reclassifies formatting-equivalents --
    let off = NormalizationRules::default();
    assert!(off.is_minimal());
    let off_report = group_drafts(&members, 0, &off);
    for index in [3, 4] {
        assert_eq!(
            off_report.drafts[index].typography,
            TypographyClassification::NotEquivalent,
            "with normalization off, formatting-only differences reclassify as different"
        );
        match &off_report.drafts[index].delta {
            DeltaClassification::SubstantiveDelta { major_changes, .. } => {
                assert!(
                    *major_changes > 0,
                    "with normalization off, formatting-only deltas become substantive"
                );
            }
            other => panic!("draft {index} must be substantive with rules off, got {other:?}"),
        }
    }
    // The normalized grouping no longer folds the typography variants.
    let off_normalized = off_report
        .normalized_groups
        .iter()
        .find(|group| group.members.len() == 5);
    assert!(
        off_normalized.is_none(),
        "normalization off must split the group"
    );
    let off_duplicate_group = off_report
        .normalized_groups
        .iter()
        .find(|group| group.size == 3)
        .expect("exact duplicates still share one normalized group");
    assert!(off_duplicate_group.minimal_rules);
}

#[test]
fn unique_content_guard_blocks_group_loss_trailing_paragraph_csv_field_and_truncated() {
    let rules = NormalizationRules::typography_defaults();

    // Group: baseline, exact duplicate, unique trailing paragraph, unique CSV
    // cell, unreadable (non-UTF-8) input.
    let baseline = "alpha paragraph\nbeta paragraph\ngamma paragraph\n";
    let members = vec![
        text_member("base.md", baseline),
        text_member("dup.md", baseline),
        text_member(
            "trailing.md",
            "alpha paragraph\nbeta paragraph\ngamma paragraph\nunique closing note\n",
        ),
        csv_member(
            "cells.md",
            "id,name,score\n1,alpha,10\n2,beta,20\n3,gamma,30\n",
        ),
        GroupMember::new(
            DraftVariant::new("broken.md", vec![0xff, 0xfe, 0x00, 0x01]),
            ContentDialect::Text,
        ),
    ];

    let report = assess_removals(&members, 0, &rules);
    assert_eq!(report.schema_version, DRAFT_GROUPS_SCHEMA_VERSION);
    assert_eq!(report.baseline_name, "base.md");

    // Unique units are pinpointed: the trailing paragraph and the CSV cells.
    let trailing_units = report
        .unique_units
        .iter()
        .filter(|unit| unit.kind == UniqueUnitKind::TrailingParagraph)
        .collect::<Vec<_>>();
    assert!(
        !trailing_units.is_empty(),
        "unique trailing paragraph must be pinpointed"
    );
    assert!(trailing_units
        .iter()
        .any(|unit| unit.draft_name == "trailing.md"
            && unit.original_content == "unique closing note"
            && unit.line == Some(4)));
    let csv_units = report
        .unique_units
        .iter()
        .filter(|unit| unit.kind == UniqueUnitKind::CsvCell)
        .collect::<Vec<_>>();
    assert!(
        !csv_units.is_empty(),
        "unique CSV fields/cells must be pinpointed"
    );
    assert!(csv_units
        .iter()
        .any(|unit| unit.draft_name == "cells.md" && unit.original_content.starts_with("score.")));

    // Coverage gap on the unreadable input.
    let not_utf8 = report
        .coverage_gaps
        .iter()
        .filter(|gap| gap.kind == CoverageGapKind::NotUtf8)
        .collect::<Vec<_>>();
    assert_eq!(
        not_utf8.len(),
        1,
        "the non-UTF-8 input is flagged unreadable"
    );
    assert_eq!(not_utf8[0].draft_name, "broken.md");

    // --- Single removals ---------------------------------------------------
    let single = |index: usize| {
        report
            .assessments
            .iter()
            .find(|assessment| assessment.removed_indices == vec![index])
            .unwrap_or_else(|| panic!("assessment for index {index} missing"))
    };

    // Removing the exact duplicate is allowed: no unique content, no gaps.
    assert!(single(1).decision.is_allowed());
    // Removing the trailing-paragraph carrier is hard-blocked.
    assert!(!single(2).decision.is_allowed());
    match &single(2).decision {
        RemovalDecision::Blocked(reason) => {
            assert!(reason.unique_content_loss);
            assert!(!reason.unreadable_or_truncated);
            assert!(reason
                .lost_units
                .iter()
                .any(|unit| unit.original_content == "unique closing note"));
        }
        RemovalDecision::Allowed => panic!("trailing-paragraph carrier must be blocked"),
    }
    // Removing the CSV-cell carrier is hard-blocked.
    assert!(!single(3).decision.is_allowed());
    // Removing the unreadable input is hard-blocked even without unique text.
    assert!(!single(4).decision.is_allowed());
    match &single(4).decision {
        RemovalDecision::Blocked(reason) => {
            assert!(reason.unreadable_or_truncated);
            assert!(reason
                .coverage_gaps
                .iter()
                .any(|gap| gap.kind == CoverageGapKind::NotUtf8));
        }
        RemovalDecision::Allowed => panic!("unreadable input must be blocked"),
    }

    // --- Pair removals -----------------------------------------------------
    let pair = |first: usize, second: usize| {
        report
            .assessments
            .iter()
            .find(|assessment| assessment.removed_indices == vec![first, second])
            .unwrap_or_else(|| panic!("pair assessment {first}+{second} missing"))
    };

    // The pair (duplicate + trailing carrier) drops unique content.
    let pair_guard = pair(1, 2);
    assert!(pair_guard.pair);
    assert!(!pair_guard.decision.is_allowed());
    match &pair_guard.decision {
        RemovalDecision::Blocked(reason) => {
            assert!(reason.unique_content_loss);
            assert_eq!(reason.second_name.as_deref(), Some("trailing.md"));
        }
        RemovalDecision::Allowed => panic!("pair dropping unique content must be blocked"),
    }

    // The pair (duplicate + unreadable) is blocked by the coverage gap.
    let pair_gap = pair(1, 4);
    assert!(!pair_gap.decision.is_allowed());
    match &pair_gap.decision {
        RemovalDecision::Blocked(reason) => {
            assert!(reason.unreadable_or_truncated);
        }
        RemovalDecision::Allowed => panic!("pair involving unreadable input must be blocked"),
    }

    // The pair (duplicate + CSV carrier) is blocked by the CSV cells.
    let pair_csv = pair(1, 3);
    assert!(!pair_csv.decision.is_allowed());
    match &pair_csv.decision {
        RemovalDecision::Blocked(reason) => {
            assert!(reason.unique_content_loss);
            assert!(reason
                .lost_units
                .iter()
                .any(|unit| unit.kind == UniqueUnitKind::CsvCell));
        }
        RemovalDecision::Allowed => panic!("pair dropping CSV cells must be blocked"),
    }

    // Remaining coverage is reported for every assessment.
    assert!(report
        .assessments
        .iter()
        .all(|assessment| assessment.full_group_coverage >= 0.0));
    let allowed = report
        .assessments
        .iter()
        .filter(|assessment| assessment.decision.is_allowed())
        .count();
    assert!(
        allowed >= 1,
        "at least the exact duplicate must remain removable"
    );
}
