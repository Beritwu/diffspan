//! Consumer-side coverage for the `draft_retain_merge` lane.
//!
//! Both tests are written strictly from the consumer side through the public
//! `diff_sdk::draft_retain_merge` surface. They exercise the module in
//! isolation; crate-root wiring (`pub mod draft_retain_merge;` in `lib.rs`)
//! remains a caller integration responsibility and is reported in the
//! handoff rather than claimed here.
//!
//! 1. [`retain_honors_user_locked_revision_across_gaps_forks_and_offline_local_pair`]:
//!    an explicit source lock on an older revision stays pinned across a
//!    missing parent gap and a newer same-name fork; a mismatched lock fails
//!    closed without falling back to newest; unique parts jump to exact byte
//!    spans; project-copy cleanup grouping protects locked members and leaves
//!    unlocked copies removable; and an offline local pair works with history
//!    attachment disabled.
//! 2. [`merge_preview_halts_on_conflict_dedups_additions_tracks_sources_with_zero_writes`]:
//!    a same-paragraph conflict halts target synthesis until explicitly
//!    resolved; accepted additions are deduplicated across hunks; rejected
//!    deletion paragraphs keep their sources; rejected/duplicate hunk sources
//!    stay intact; every target paragraph maps to an exact original byte
//!    span; re-compare runs through `diff_sdk::compare`; and neither original
//!    input is modified.

#![forbid(unsafe_code)]

use diff_sdk::draft_retain_merge::*;
use diff_sdk::{CompareOutcome, ContentRevision, RunState};

fn find_outcome<'a>(preview: &'a MergeDraftPreview, hunk_id: &str) -> &'a MergeHunkOutcome {
    preview
        .hunks
        .iter()
        .find(|outcome| outcome.hunk.hunk_id == hunk_id)
        .unwrap_or_else(|| panic!("missing hunk outcome {hunk_id}"))
}

#[test]
fn retain_honors_user_locked_revision_across_gaps_forks_and_offline_local_pair() {
    let shared_old_content: &[u8] = b"alpha\nbeta\nlegacy clause\n";
    let shared_new_content: &[u8] = b"alpha\nbeta\ngamma\n";
    let fork_content: &[u8] = b"alpha\ndelta\n";

    // History: rev-old declares an unobserved parent (gap); rev-new descends
    // from rev-old; rev-fork is a newer same-name fork at the same path with
    // a different object identity (branch).
    let old_rev = DraftRevision::new(
        "rev-old",
        "obj-main",
        "docs/spec.md",
        shared_old_content,
        100,
    )
    .with_parent("rev-missing");
    let new_rev = DraftRevision::new(
        "rev-new",
        "obj-main",
        "docs/spec.md",
        shared_new_content,
        900,
    )
    .with_parent("rev-old");
    let fork_rev = DraftRevision::new("rev-fork", "obj-fork", "docs/spec.md", fork_content, 950);
    let copy_rev = DraftRevision::new(
        "rev-copy",
        "obj-copy",
        "backup/spec.md",
        shared_old_content,
        500,
    );

    let request = BatchRetainRequest {
        items: vec![
            DraftRetainItem::new("item-shared", "proj-a", vec![old_rev, new_rev, fork_rev]),
            DraftRetainItem::new("item-copy", "proj-b", vec![copy_rev]),
        ],
        selections: vec![ItemDraftSelection::lock("item-shared", "rev-old")
            .with_expected_object_id("obj-main")
            .with_expected_content_revision(ContentRevision::of_bytes(shared_old_content))
            .with_expected_path("docs/spec.md")],
        include_history: true,
    };

    let report = retain_drafts(&request);
    assert_eq!(report.schema_version, DRAFT_RETAIN_MERGE_SCHEMA_VERSION);
    assert_eq!(report.entries.len(), 2);
    assert!(
        report.lineage_graph.is_some(),
        "history attachment requested a lineage graph"
    );

    // --- Locked older revision stays pinned across gap and fork -----------
    let shared_entry = &report.entries[0];
    assert_eq!(shared_entry.status, RetainStatus::Locked);
    assert!(shared_entry.source_lock_requested);
    assert!(shared_entry.lock_honored);
    assert_eq!(
        shared_entry.requested_revision_id.as_deref(),
        Some("rev-old")
    );
    let selected = shared_entry
        .selected
        .as_ref()
        .expect("locked revision must be selected");
    assert_eq!(
        selected.revision_id, "rev-old",
        "lock must never silently swap to a newer revision or same-name fork"
    );
    assert_eq!(selected.object_id, "obj-main");
    assert_eq!(selected.path, "docs/spec.md");
    assert_eq!(selected.content.as_slice(), shared_old_content);
    assert_eq!(
        selected.content_revision,
        ContentRevision::of_bytes(shared_old_content)
    );

    // Incomplete + branched history is reported but never changes selection.
    let history = shared_entry
        .history
        .as_ref()
        .expect("history chain attached");
    assert_eq!(history.state, HistoryState::IncompleteAndBranched);
    assert!(history
        .missing_parent_ids
        .iter()
        .any(|missing| missing.as_str() == "rev-missing"));
    assert!(history
        .branch_point_revision_ids
        .iter()
        .any(|point| point.as_str() == "rev-fork"));
    assert!(report.warnings.iter().any(|warning| matches!(
        warning,
        RetainWarning::HistoryGap { item_id, missing_parent_ids }
            if item_id.as_str() == "item-shared"
                && missing_parent_ids.iter().any(|id| id.as_str() == "rev-missing")
    )));
    assert!(report.warnings.iter().any(|warning| matches!(
        warning,
        RetainWarning::HistoryBranched { item_id } if item_id.as_str() == "item-shared"
    )));

    // --- Unique-part jump locator points at exact original bytes ----------
    assert_eq!(shared_entry.unique_parts.len(), 1);
    let unique = &shared_entry.unique_parts[0];
    assert_eq!(unique.item_id, "item-shared");
    assert_eq!(unique.revision_id, "rev-old");
    assert_eq!(unique.text, "legacy clause");
    assert_eq!(unique.line, 3);
    assert_eq!(unique.span.start, 11);
    assert_eq!(unique.span.end, 24);
    assert_eq!(
        &shared_old_content[unique.span.start as usize..unique.span.end as usize],
        &b"legacy clause"[..]
    );

    // --- Project-copy cleanup grouping protects the locked member ---------
    assert_eq!(report.cleanup_groups.len(), 1);
    let group = &report.cleanup_groups[0];
    assert_eq!(
        group.content_revision,
        ContentRevision::of_bytes(shared_old_content)
    );
    assert_eq!(group.size, 2);
    assert_eq!(group.protected_members.len(), 1);
    assert_eq!(group.protected_members[0].item_id, "item-shared");
    assert!(group.protected_members[0].source_locked);
    assert_eq!(group.removable_members.len(), 1);
    assert_eq!(group.removable_members[0].item_id, "item-copy");
    assert_eq!(group.removable_members[0].project_id, "proj-b");
    assert!(!group.removable_members[0].source_locked);
    assert_eq!(group_project_copies(&report.entries), report.cleanup_groups);

    // Batch retain list and counters.
    assert_eq!(report.retain_list.len(), 2);
    assert_eq!(
        report.retain_list[0].revision_id.as_deref(),
        Some("rev-old")
    );
    assert_eq!(report.retain_list[0].status, RetainStatus::Locked);
    assert_eq!(report.retain_list[0].unique_part_count, 1);
    assert_eq!(report.retain_list[1].item_id, "item-copy");
    assert_eq!(report.resolved_count, 2);
    assert_eq!(report.unresolved_count, 0);
    assert_eq!(report.locked_count, 1);
    assert_eq!(report.unique_parts_total, 4);

    // --- Failed lock constraint fails closed, never swaps to newest -------
    let mismatched = retain_drafts(&BatchRetainRequest {
        items: vec![DraftRetainItem::new(
            "item-mismatch",
            "proj-a",
            vec![
                DraftRevision::new(
                    "rev-old",
                    "obj-main",
                    "docs/spec.md",
                    shared_old_content,
                    100,
                ),
                DraftRevision::new(
                    "rev-new",
                    "obj-main",
                    "docs/spec.md",
                    shared_new_content,
                    900,
                ),
            ],
        )],
        selections: vec![ItemDraftSelection::lock("item-mismatch", "rev-old")
            .with_expected_object_id("obj-wrong")],
        include_history: false,
    });
    let mismatch_entry = &mismatched.entries[0];
    assert_eq!(mismatch_entry.status, RetainStatus::LockedSourceMismatch);
    assert!(mismatch_entry.selected.is_none());
    assert!(!mismatch_entry.lock_honored);
    assert_eq!(mismatched.resolved_count, 0);
    assert_eq!(mismatched.unresolved_count, 1);

    // --- Offline local pair works with history/enhancements disabled ------
    let local_left = DraftRevision::new(
        "local-left-r1",
        "local-left",
        "local/draft-left.md",
        &b"one\ntwo\n"[..],
        10,
    );
    let local_right_old = DraftRevision::new(
        "local-right-r1",
        "local-right",
        "local/draft-right.md",
        &b"one\nold\n"[..],
        10,
    );
    let local_right_new = DraftRevision::new(
        "local-right-r2",
        "local-right",
        "local/draft-right.md",
        &b"one\nnew\n"[..],
        20,
    );
    let local_report = retain_drafts(&BatchRetainRequest {
        items: vec![
            DraftRetainItem::new("local-left", "local-workspace", vec![local_left]),
            DraftRetainItem::new(
                "local-right",
                "local-workspace",
                vec![local_right_old, local_right_new],
            ),
        ],
        selections: vec![ItemDraftSelection::lock("local-right", "local-right-r1")],
        include_history: false,
    });
    assert!(
        local_report.lineage_graph.is_none(),
        "offline local pair must not depend on history attachment"
    );
    assert_eq!(local_report.entries.len(), 2);
    assert!(local_report
        .entries
        .iter()
        .all(|entry| entry.history.is_none()));
    assert_eq!(local_report.entries[0].status, RetainStatus::LatestSelected);
    assert_eq!(
        local_report.entries[0]
            .selected
            .as_ref()
            .expect("local left selected")
            .revision_id,
        "local-left-r1"
    );
    assert_eq!(local_report.entries[1].status, RetainStatus::Locked);
    assert_eq!(
        local_report.entries[1]
            .selected
            .as_ref()
            .expect("local right locked")
            .revision_id,
        "local-right-r1",
        "older local revision stays locked even with history disabled"
    );
    assert!(
        local_report.cleanup_groups.is_empty(),
        "different local drafts are not grouped by name"
    );
    assert_eq!(local_report.resolved_count, 2);

    // Serialization roundtrip preserves the whole report.
    let json = serde_json::to_string(&report).expect("serialize retain report");
    let roundtrip: BatchRetainReport =
        serde_json::from_str(&json).expect("deserialize retain report");
    assert_eq!(roundtrip, report);
}

#[test]
fn merge_preview_halts_on_conflict_dedups_additions_tracks_sources_with_zero_writes() {
    let left_text = "alpha original\nshared intro\nold paragraph\nmiddle anchor\nkeep me\nkeep anchor\ncommon closing\nfinal anchor\n";
    let right_text = "alpha revised\nshared intro\nmiddle anchor\nkeep anchor\nadded insight\ncommon closing\nadded insight\nfinal anchor\nnew repeated\nnew repeated\n";

    let left = MergeDraftInput::new("local-left", "left-r1", "local/left.md", left_text);
    let right = MergeDraftInput::new("local-right", "right-r1", "local/right.md", right_text);
    let left_bytes_before = left.content.clone();
    let right_bytes_before = right.content.clone();

    // --- Detection: conflict, two deletions, three additions --------------
    let plan = detect_merge_hunks(&left, &right).expect("detect merge hunks");
    assert_eq!(plan.schema_version, DRAFT_RETAIN_MERGE_SCHEMA_VERSION);
    assert_eq!(plan.hunks.len(), 6);
    assert_eq!(plan.conflict_count, 1);
    assert_eq!(plan.compare_state, RunState::Completed);
    let kinds: Vec<MergeHunkKind> = plan.hunks.iter().map(|hunk| hunk.kind).collect();
    assert_eq!(
        kinds,
        vec![
            MergeHunkKind::Conflict,
            MergeHunkKind::Deletion,
            MergeHunkKind::Deletion,
            MergeHunkKind::Addition,
            MergeHunkKind::Addition,
            MergeHunkKind::Addition,
        ]
    );
    let conflict_id = plan.hunks[0].hunk_id.clone();
    assert_eq!(conflict_id, "hunk-0001");
    assert_eq!(plan.hunks[0].left_paragraphs[0].text, "alpha original");
    assert_eq!(plan.hunks[0].right_paragraphs[0].text, "alpha revised");

    // --- Failure scenario: unresolved same-paragraph conflict MUST halt ---
    let decisions_without_conflict = vec![
        MergeHunkDecision::new(plan.hunks[1].hunk_id.clone(), HunkAction::Accept),
        MergeHunkDecision::new(plan.hunks[2].hunk_id.clone(), HunkAction::Reject),
        MergeHunkDecision::new(plan.hunks[3].hunk_id.clone(), HunkAction::Accept),
        MergeHunkDecision::new(plan.hunks[4].hunk_id.clone(), HunkAction::Accept),
        MergeHunkDecision::new(plan.hunks[5].hunk_id.clone(), HunkAction::Accept),
    ];
    let halted = build_merge_preview(&left, &right, &plan, &decisions_without_conflict)
        .expect("halted preview is still returned as a report");
    assert_eq!(halted.state, MergePreviewState::HaltedOnConflict);
    assert!(halted.is_halted());
    assert!(
        halted.target_content.is_none(),
        "conflicting same-paragraph edits must halt target synthesis"
    );
    assert!(halted.target_revision.is_none());
    assert!(halted.target_paragraphs.is_empty());
    assert!(halted.verification.is_none());
    assert_eq!(halted.unresolved_hunk_ids, vec![conflict_id.clone()]);
    assert!(
        halted.recompare().is_err(),
        "a halted preview has no synthetic target to re-compare"
    );

    // Accept/Reject is not a valid resolution for a conflict hunk.
    let mut accept_as_resolution = decisions_without_conflict.clone();
    accept_as_resolution.push(MergeHunkDecision::new(
        conflict_id.clone(),
        HunkAction::Accept,
    ));
    let halted_accept =
        build_merge_preview(&left, &right, &plan, &accept_as_resolution).expect("halted preview");
    assert_eq!(halted_accept.state, MergePreviewState::HaltedOnConflict);
    assert_eq!(halted_accept.unresolved_hunk_ids, vec![conflict_id.clone()]);
    assert!(halted_accept.target_content.is_none());

    // --- Positive scenario: resolve conflict, accept/reject, preview ------
    let mut decisions = decisions_without_conflict;
    decisions.push(MergeHunkDecision::new(
        conflict_id.clone(),
        HunkAction::Resolve {
            resolution: ConflictResolution::TakeRight,
        },
    ));
    let preview = preview_merge(&left, &right, &decisions).expect("resolved merge preview");
    assert_eq!(preview.state, MergePreviewState::Ready);
    assert!(!preview.is_halted());
    assert!(preview.unresolved_hunk_ids.is_empty());

    let expected_target = "alpha revised\nshared intro\nmiddle anchor\nkeep me\nkeep anchor\nadded insight\ncommon closing\nfinal anchor\nnew repeated\n";
    assert_eq!(preview.target_content.as_deref(), Some(expected_target));
    assert_eq!(
        preview.target_revision,
        Some(ContentRevision::of_bytes(expected_target.as_bytes()))
    );
    assert_eq!(
        preview.deduplicated_paragraph_count, 2,
        "duplicate added paragraphs must be skipped"
    );
    assert_eq!(preview.accepted_hunk_count, 4);
    assert_eq!(preview.rejected_hunk_count, 1);
    assert_eq!(preview.resolved_conflict_count, 1);
    assert_eq!(preview.hunks.len(), 6);

    // Per-hunk applied decisions and dedup accounting.
    let conflict_outcome = find_outcome(&preview, "hunk-0001");
    assert_eq!(
        conflict_outcome.applied,
        AppliedHunkDecision::Resolved(ConflictResolution::TakeRight)
    );
    assert!(conflict_outcome.explicit);
    let duplicate_addition = find_outcome(&preview, "hunk-0005");
    assert_eq!(duplicate_addition.applied, AppliedHunkDecision::Accepted);
    assert_eq!(duplicate_addition.applied_paragraph_count, 0);
    assert_eq!(duplicate_addition.deduplicated_paragraph_count, 1);
    let tail_addition = find_outcome(&preview, "hunk-0006");
    assert_eq!(tail_addition.applied_paragraph_count, 1);
    assert_eq!(tail_addition.deduplicated_paragraph_count, 1);
    assert_eq!(
        tail_addition.hunk.right_paragraphs.len(),
        2,
        "duplicate source paragraphs stay intact in the hunk record"
    );

    // Rejected deletion keeps its left paragraph sources intact.
    let rejected_deletion = find_outcome(&preview, "hunk-0003");
    assert_eq!(rejected_deletion.applied, AppliedHunkDecision::Rejected);
    assert!(rejected_deletion.explicit);
    let rejected_source = &rejected_deletion.hunk.left_paragraphs[0];
    assert_eq!(rejected_source.text, "keep me");
    assert_eq!(rejected_source.side, MergeSide::Left);
    assert_eq!(rejected_source.item_id, "local-left");
    assert_eq!(rejected_source.revision_id, "left-r1");
    assert_eq!(rejected_source.line, 5);
    assert_eq!(
        &left_bytes_before[rejected_source.span.start as usize..rejected_source.span.end as usize],
        &b"keep me"[..]
    );

    // Target paragraphs, dedup results and exact source mapping.
    assert_eq!(preview.target_paragraphs.len(), 9);
    assert_eq!(
        preview
            .target_paragraphs
            .iter()
            .filter(|paragraph| paragraph.text == "old paragraph")
            .count(),
        0,
        "accepted deletion omitted the left paragraph"
    );
    assert_eq!(
        preview
            .target_paragraphs
            .iter()
            .filter(|paragraph| paragraph.text == "keep me")
            .count(),
        1
    );
    assert_eq!(
        preview
            .target_paragraphs
            .iter()
            .filter(|paragraph| paragraph.text == "added insight")
            .count(),
        1,
        "already-added paragraph is never duplicated across hunks"
    );
    assert_eq!(
        preview
            .target_paragraphs
            .iter()
            .filter(|paragraph| paragraph.text == "new repeated")
            .count(),
        1
    );
    let resolved_index = preview
        .target_paragraphs
        .iter()
        .position(|paragraph| paragraph.text == "alpha revised")
        .expect("resolved conflict paragraph present");
    assert_eq!(
        preview
            .source_for_paragraph(resolved_index)
            .expect("resolved source")
            .side,
        MergeSide::Right
    );
    let kept_index = preview
        .target_paragraphs
        .iter()
        .position(|paragraph| paragraph.text == "keep me")
        .expect("rejected deletion paragraph retained");
    assert_eq!(
        preview
            .source_for_paragraph(kept_index)
            .expect("rejected source")
            .side,
        MergeSide::Left
    );
    let added_index = preview
        .target_paragraphs
        .iter()
        .position(|paragraph| paragraph.text == "added insight")
        .expect("accepted addition present");
    assert_eq!(
        preview
            .source_for_paragraph(added_index)
            .expect("addition source")
            .side,
        MergeSide::Right
    );
    for paragraph in &preview.target_paragraphs {
        let source_bytes: &[u8] = match paragraph.source.side {
            MergeSide::Left => left_text.as_bytes(),
            MergeSide::Right => right_text.as_bytes(),
        };
        let start = paragraph.source.span.start as usize;
        let end = paragraph.source.span.end as usize;
        assert_eq!(&source_bytes[start..end], paragraph.source.text.as_bytes());
        assert_eq!(paragraph.source.text, paragraph.text);
    }

    // Synthetic merge verification summary.
    let verification = preview
        .verification
        .as_ref()
        .expect("verification attached");
    assert!(verification.originals_unchanged);
    assert!(verification.source_coverage_complete);
    assert_eq!(verification.invalid_source_spans, 0);
    assert!(verification.compare_valid);
    assert_eq!(verification.compare_state, RunState::Completed);
    assert_eq!(verification.target_paragraph_count, 9);
    assert_eq!(
        verification.left_original_revision,
        ContentRevision::of_bytes(left_text.as_bytes())
    );
    assert_eq!(
        verification.right_original_revision,
        ContentRevision::of_bytes(right_text.as_bytes())
    );
    assert_eq!(
        verification.target_revision,
        ContentRevision::of_bytes(expected_target.as_bytes())
    );

    // Zero writes to originals: every input and snapshot is byte-identical.
    assert_eq!(
        left.content, left_bytes_before,
        "merge preview must not write to the left original"
    );
    assert_eq!(
        right.content, right_bytes_before,
        "merge preview must not write to the right original"
    );
    assert_eq!(preview.left_original.content, left_bytes_before);
    assert_eq!(preview.right_original.content, right_bytes_before);
    assert_ne!(preview.target_content.as_deref(), Some(left_text));

    // Re-compare the synthetic target against the left original via compare.
    let recompare = preview
        .recompare()
        .expect("re-compare synthetic merge target");
    match &recompare.outcome {
        CompareOutcome::Pair { result } => {
            assert_eq!(result.state, RunState::Completed);
            assert!(result.validate().is_ok());
            assert!(
                !result.changes.is_empty(),
                "merged target must differ from the original left draft"
            );
        }
        other => panic!("expected pair outcome, got {other:?}"),
    }

    // Serialization roundtrip preserves the preview and its source mapping.
    let json = serde_json::to_string(&preview).expect("serialize merge preview");
    let roundtrip: MergeDraftPreview =
        serde_json::from_str(&json).expect("deserialize merge preview");
    assert_eq!(roundtrip, preview);
}
