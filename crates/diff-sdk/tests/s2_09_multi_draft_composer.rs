//! Stage 2 Item 09 integration coverage for the multi-draft composer.
//!
//! The tests exercise only the public `diff_sdk::multi_draft_composer`
//! surface (and the `ai_draft_groups` result types it returns) against four
//! real Markdown files in a temporary directory:
//!
//! 1. [`composer_aligns_four_drafts_classifies_slots_and_selects_paragraphs`]:
//!    identical, formatting-only, substantive-rewrite and unique
//!    head/middle/tail slots are classified; selective `UseDraft`,
//!    `KeepMultiple` (deduplicating normalized-equal paragraphs) and `Omit`
//!    choices update provenance, merged text and `unmerged_unique_count`.
//! 2. [`composer_set_base_index_reorients_classification_and_defaults`]:
//!    switching the baseline rebuilds slots, re-orients `group_report` and
//!    resets default selections against the new baseline.
//! 3. [`composer_removal_safety_blocks_unique_head_middle_tail_single_and_pairs`]:
//!    single and paired removals of drafts carrying unique head/middle/tail
//!    content are hard-blocked by `removal_safety_check`.
//! 4. [`composer_save_as_refuses_source_and_existing_then_readback_verifies_new_file`]:
//!    Save-As refuses source and existing targets, succeeds atomically to a
//!    brand-new path with exact read-back verification and intact provenance.
//! 5. [`composer_validation_errors_and_named_bytes_contract`]: error variants,
//!    serde roundtrip and `from_named_bytes` behavior.
//!
//! These tests exercise the module in isolation only. Caller wiring in the
//! CLI or a desktop host is outside the allowlist and is reported in the
//! handoff, not claimed here.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use diff_sdk::ai_draft_groups::{
    ByteClassification, DeltaClassification, RemovalDecision, TypographyClassification,
    UniqueUnitKind,
};
use diff_sdk::multi_draft_composer::*;
use diff_sdk::ContentRevision;

/// Temporary directory removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    /// Create a fresh unique temporary directory.
    fn new(label: &str) -> Self {
        let unique = format!(
            "multi-draft-composer-{label}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        );
        let path = std::env::temp_dir().join(unique);
        fs::create_dir_all(&path).expect("temp dir must be creatable");
        Self(path)
    }

    /// Root path of the temporary directory.
    fn path(&self) -> &Path {
        &self.0
    }

    /// Join a relative name onto the temp root.
    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Write one file, creating parent directories as needed.
fn write_file(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("parent directory must be creatable");
    }
    fs::write(path, bytes).expect("file must be writable");
}

/// Draft A: baseline with four shared paragraphs separated by blank lines.
const DRAFT_A: &str = "# Shared Title\n\nShared intro paragraph.\n\nShared body paragraph.\n\nShared conclusion paragraph.\n";

/// Draft B: unique head paragraph plus a formatting-only indentation/trailing
/// whitespace variant of the intro paragraph.
const DRAFT_B: &str = "Unique head note from draft one.\n\n# Shared Title\n\n  Shared intro paragraph.   \n\nShared body paragraph.\n\nShared conclusion paragraph.\n";

/// Draft C: unique middle paragraph plus a substantive rewrite of the
/// conclusion paragraph.
const DRAFT_C: &str = "# Shared Title\n\nShared intro paragraph.\n\nUnique middle note from draft two.\n\nShared body paragraph.\n\nRewritten conclusion paragraph.\n";

/// Draft D: shared content plus a unique tail paragraph.
const DRAFT_D: &str = "# Shared Title\n\nShared intro paragraph.\n\nShared body paragraph.\n\nShared conclusion paragraph.\n\nUnique tail note from draft three.\n";

/// Write the four fixture drafts into `temp` and return `(paths, bytes)`.
fn write_four_drafts(temp: &TempDir) -> (Vec<PathBuf>, Vec<Vec<u8>>) {
    let names = ["draft-a.md", "draft-b.md", "draft-c.md", "draft-d.md"];
    let contents = [DRAFT_A, DRAFT_B, DRAFT_C, DRAFT_D];
    let mut paths = Vec::with_capacity(4);
    let mut bytes = Vec::with_capacity(4);
    for (name, content) in names.iter().zip(contents.iter()) {
        let path = temp.join(name);
        write_file(&path, content.as_bytes());
        paths.push(path);
        bytes.push(content.as_bytes().to_vec());
    }
    (paths, bytes)
}

#[test]
fn composer_aligns_four_drafts_classifies_slots_and_selects_paragraphs() {
    let temp = TempDir::new("select");
    let (paths, bytes) = write_four_drafts(&temp);
    let mut composer = MultiDraftComposer::from_files(&paths).expect("four drafts load");
    assert_eq!(composer.draft_count(), 4);
    assert_eq!(composer.base_index(), 0);

    // Seven slots: unique head, shared title, formatting-only intro, unique
    // middle, shared body, substantive conclusion, unique tail.
    let slots: Vec<ComposerSlot> = composer.slots().to_vec();
    assert_eq!(slots.len(), 7);
    for (index, slot) in slots.iter().enumerate() {
        assert_eq!(slot.slot_index, index);
    }
    assert_eq!(
        slots[0].kind,
        ComposerSlotKind::UniqueParagraph {
            owner_drafts: vec![1],
            position_band: PositionBand::Head,
        }
    );
    assert_eq!(slots[1].kind, ComposerSlotKind::Identical);
    assert_eq!(slots[2].kind, ComposerSlotKind::FormattingOnly);
    assert_eq!(
        slots[3].kind,
        ComposerSlotKind::UniqueParagraph {
            owner_drafts: vec![2],
            position_band: PositionBand::Middle,
        }
    );
    assert_eq!(slots[4].kind, ComposerSlotKind::Identical);
    assert_eq!(slots[5].kind, ComposerSlotKind::SubstantiveRewrite);
    assert_eq!(
        slots[6].kind,
        ComposerSlotKind::UniqueParagraph {
            owner_drafts: vec![3],
            position_band: PositionBand::Tail,
        }
    );

    // Option provenance fields are populated from the real source files.
    assert_eq!(slots[0].options.len(), 1);
    assert_eq!(slots[0].options[0].draft_index, 1);
    assert_eq!(slots[0].options[0].draft_name, "draft-b.md");
    assert_eq!(slots[0].options[0].text, "Unique head note from draft one.");
    assert_eq!(slots[0].options[0].line_start_1based, 1);
    assert_eq!(slots[2].options.len(), 4);
    assert_eq!(slots[2].options[1].draft_index, 1);
    assert_eq!(slots[2].options[1].text, "  Shared intro paragraph.   ");
    assert_eq!(slots[2].options[1].line_start_1based, 5);
    assert_eq!(slots[5].options[2].draft_index, 2);
    assert_eq!(slots[5].options[2].text, "Rewritten conclusion paragraph.");
    assert_eq!(slots[5].options[2].line_start_1based, 9);

    // Default selections follow the baseline draft; unique paragraphs not
    // present in the baseline are omitted and counted as unmerged.
    assert_eq!(slots[0].selection, SlotSelection::Omit);
    assert_eq!(slots[1].selection, SlotSelection::UseDraft(0));
    assert_eq!(slots[2].selection, SlotSelection::UseDraft(0));
    assert_eq!(slots[3].selection, SlotSelection::Omit);
    assert_eq!(slots[4].selection, SlotSelection::UseDraft(0));
    assert_eq!(slots[5].selection, SlotSelection::UseDraft(0));
    assert_eq!(slots[6].selection, SlotSelection::Omit);

    let preview = composer.build_preview();
    assert_eq!(preview.schema_version, MULTI_DRAFT_COMPOSER_SCHEMA_VERSION);
    assert_eq!(preview.base_draft_index, 0);
    assert_eq!(preview.unmerged_unique_count, 3);
    assert_eq!(preview.warnings.len(), 3);
    assert!(preview
        .warnings
        .iter()
        .any(|warning| warning.contains("(head)")));
    assert!(preview
        .warnings
        .iter()
        .any(|warning| warning.contains("(middle)")));
    assert!(preview
        .warnings
        .iter()
        .any(|warning| warning.contains("(tail)")));
    assert_eq!(
        preview.merged_text,
        "# Shared Title\n\nShared intro paragraph.\n\nShared body paragraph.\n\nShared conclusion paragraph."
    );
    assert_eq!(preview.provenance.len(), 4);
    let expected_revision = ContentRevision::of_bytes(&bytes[0]);
    for (index, entry) in preview.provenance.iter().enumerate() {
        assert_eq!(entry.output_paragraph_index, index);
        assert_eq!(entry.source_draft_index, 0);
        assert_eq!(entry.source_path, paths[0].to_string_lossy().into_owned());
        assert_eq!(entry.source_revision, expected_revision);
    }
    let lines: Vec<usize> = preview
        .provenance
        .iter()
        .map(|entry| entry.source_line_start_1based)
        .collect();
    assert_eq!(lines, vec![1, 3, 5, 7]);

    // --- UseDraft on a unique head paragraph --------------------------------
    composer
        .select_slot(0, SlotSelection::UseDraft(1))
        .expect("head selection valid");
    let preview = composer.build_preview();
    assert_eq!(preview.unmerged_unique_count, 2);
    assert_eq!(preview.warnings.len(), 2);
    assert_eq!(preview.provenance.len(), 5);
    assert_eq!(preview.provenance[0].source_draft_index, 1);
    assert_eq!(preview.provenance[0].source_line_start_1based, 1);
    assert_eq!(
        preview.provenance[0].text,
        "Unique head note from draft one."
    );
    assert_eq!(preview.provenance[1].source_draft_index, 0);
    assert!(preview
        .merged_text
        .starts_with("Unique head note from draft one.\n\n# Shared Title"));

    // --- KeepMultiple on a formatting-only slot deduplicates normalized text
    composer
        .select_slot(2, SlotSelection::KeepMultiple(vec![0, 1]))
        .expect("formatting slot selection valid");
    assert_eq!(
        composer.slots()[2].selection,
        SlotSelection::KeepMultiple(vec![0, 1])
    );
    let preview = composer.build_preview();
    assert_eq!(
        preview.provenance.len(),
        5,
        "normalized-identical KeepMultiple options must deduplicate to one paragraph"
    );
    assert_eq!(preview.provenance[2].source_draft_index, 0);
    assert_eq!(preview.provenance[2].text, "Shared intro paragraph.");
    assert!(preview
        .provenance
        .iter()
        .all(|entry| !entry.text.contains("  Shared intro")));

    // --- KeepMultiple on a substantive-rewrite slot emits both paragraphs ----
    composer
        .select_slot(5, SlotSelection::KeepMultiple(vec![0, 2]))
        .expect("conclusion slot selection valid");
    let preview = composer.build_preview();
    assert_eq!(preview.provenance.len(), 6);
    assert!(preview
        .merged_text
        .contains("Shared conclusion paragraph.\n\nRewritten conclusion paragraph."));
    assert_eq!(preview.provenance[4].source_draft_index, 0);
    assert_eq!(preview.provenance[4].source_line_start_1based, 7);
    assert_eq!(preview.provenance[5].source_draft_index, 2);
    assert_eq!(preview.provenance[5].source_line_start_1based, 9);
    assert_eq!(
        preview.provenance[5].text,
        "Rewritten conclusion paragraph."
    );
    assert_eq!(
        preview.provenance[5].source_revision,
        ContentRevision::of_bytes(&bytes[2])
    );

    // --- Include the unique middle and tail paragraphs ----------------------
    composer
        .select_slot(3, SlotSelection::UseDraft(2))
        .expect("middle selection valid");
    composer
        .select_slot(6, SlotSelection::UseDraft(3))
        .expect("tail selection valid");
    let preview = composer.build_preview();
    assert_eq!(preview.unmerged_unique_count, 0);
    assert!(preview.warnings.is_empty());
    assert_eq!(preview.provenance.len(), 8);
    let source_indices: Vec<usize> = preview
        .provenance
        .iter()
        .map(|entry| entry.source_draft_index)
        .collect();
    assert_eq!(source_indices, vec![1, 0, 0, 2, 0, 0, 2, 3]);
    let source_lines: Vec<usize> = preview
        .provenance
        .iter()
        .map(|entry| entry.source_line_start_1based)
        .collect();
    assert_eq!(source_lines, vec![1, 1, 3, 5, 5, 7, 9, 9]);
    let expected_text = [
        "Unique head note from draft one.",
        "# Shared Title",
        "Shared intro paragraph.",
        "Unique middle note from draft two.",
        "Shared body paragraph.",
        "Shared conclusion paragraph.",
        "Rewritten conclusion paragraph.",
        "Unique tail note from draft three.",
    ];
    assert_eq!(
        preview.merged_text,
        expected_text.join("\n\n"),
        "merged text must join selected paragraphs with a blank line"
    );
    let output_paragraphs: Vec<&str> = preview.merged_text.split("\n\n").collect();
    assert_eq!(output_paragraphs.len(), preview.provenance.len());
    for (index, entry) in preview.provenance.iter().enumerate() {
        assert_eq!(entry.output_paragraph_index, index);
        assert_eq!(output_paragraphs[index], entry.text);
        let source_text =
            String::from_utf8(bytes[entry.source_draft_index].clone()).expect("fixture is UTF-8");
        let line = source_text
            .lines()
            .nth(entry.source_line_start_1based - 1)
            .expect("provenance line exists");
        assert_eq!(line, entry.text);
        assert_eq!(
            entry.source_revision,
            ContentRevision::of_bytes(&bytes[entry.source_draft_index])
        );
        assert_eq!(
            entry.source_path,
            paths[entry.source_draft_index]
                .to_string_lossy()
                .into_owned()
        );
    }

    // --- Omit drops a substantive slot without affecting unique counts ------
    composer
        .select_slot(5, SlotSelection::Omit)
        .expect("omit conclusion valid");
    let preview = composer.build_preview();
    assert_eq!(preview.provenance.len(), 6);
    assert!(!preview.merged_text.contains("conclusion"));
    assert_eq!(preview.unmerged_unique_count, 0);

    // --- Omit on a unique slot increments the unmerged count and warns ------
    composer
        .select_slot(3, SlotSelection::Omit)
        .expect("omit middle valid");
    let preview = composer.build_preview();
    assert_eq!(preview.unmerged_unique_count, 1);
    assert_eq!(preview.warnings.len(), 1);
    assert!(preview.warnings[0].contains("middle"));
    assert!(preview.warnings[0].contains("slot 3"));
    assert!(!preview
        .merged_text
        .contains("Unique middle note from draft two."));

    // Validation errors do not mutate the stored selection.
    assert_eq!(
        composer.select_slot(99, SlotSelection::Omit),
        Err(ComposerError::InvalidSlotIndex(99))
    );
    assert_eq!(
        composer.select_slot(0, SlotSelection::UseDraft(9)),
        Err(ComposerError::InvalidDraftIndex(9))
    );
    assert_eq!(
        composer.select_slot(0, SlotSelection::UseDraft(0)),
        Err(ComposerError::InvalidDraftIndex(0))
    );
    assert_eq!(
        composer.select_slot(0, SlotSelection::KeepMultiple(vec![1, 3])),
        Err(ComposerError::InvalidDraftIndex(3))
    );
    assert_eq!(composer.slots()[0].selection, SlotSelection::UseDraft(1));
}

#[test]
fn composer_set_base_index_reorients_classification_and_defaults() {
    let temp = TempDir::new("base");
    let (paths, bytes) = write_four_drafts(&temp);
    let mut composer = MultiDraftComposer::from_files(&paths).expect("four drafts load");

    let initial_report = composer.group_report();
    assert_eq!(initial_report.baseline_index, 0);
    assert_eq!(initial_report.baseline_name, "draft-a.md");
    assert_eq!(
        initial_report.drafts[0].typography,
        TypographyClassification::Baseline
    );
    assert_eq!(
        initial_report.drafts[0].delta,
        DeltaClassification::Baseline
    );

    // Switch the baseline to draft C (index 2), which owns the unique middle
    // paragraph and the rewritten conclusion.
    composer
        .set_base_index(2)
        .expect("draft C is a valid baseline");
    assert_eq!(composer.base_index(), 2);

    let report = composer.group_report();
    assert_eq!(report.baseline_index, 2);
    assert_eq!(report.baseline_name, "draft-c.md");
    assert_eq!(report.drafts[2].byte, ByteClassification::Identical);
    assert_eq!(
        report.drafts[2].typography,
        TypographyClassification::Baseline
    );
    assert_eq!(report.drafts[2].delta, DeltaClassification::Baseline);

    // The original baseline is now substantively different from draft C.
    assert_eq!(report.drafts[0].byte, ByteClassification::Different);
    assert_eq!(
        report.drafts[0].typography,
        TypographyClassification::NotEquivalent
    );
    assert!(matches!(
        report.drafts[0].delta,
        DeltaClassification::SubstantiveDelta { .. }
    ));
    // Draft B keeps its formatting-only intro difference against draft C as
    // well, but the substantive differences still classify it as
    // NotEquivalent.
    assert_eq!(
        report.drafts[1].typography,
        TypographyClassification::NotEquivalent
    );
    assert_eq!(
        report.drafts[3].typography,
        TypographyClassification::NotEquivalent
    );

    // Slots keep their order and classification, but default selections now
    // follow draft C, which owns the unique middle slot.
    let slots: Vec<ComposerSlot> = composer.slots().to_vec();
    assert_eq!(slots.len(), 7);
    assert_eq!(
        slots[0].kind,
        ComposerSlotKind::UniqueParagraph {
            owner_drafts: vec![1],
            position_band: PositionBand::Head,
        }
    );
    assert_eq!(slots[1].kind, ComposerSlotKind::Identical);
    assert_eq!(slots[2].kind, ComposerSlotKind::FormattingOnly);
    assert_eq!(
        slots[3].kind,
        ComposerSlotKind::UniqueParagraph {
            owner_drafts: vec![2],
            position_band: PositionBand::Middle,
        }
    );
    assert_eq!(slots[4].kind, ComposerSlotKind::Identical);
    assert_eq!(slots[5].kind, ComposerSlotKind::SubstantiveRewrite);
    assert_eq!(
        slots[6].kind,
        ComposerSlotKind::UniqueParagraph {
            owner_drafts: vec![3],
            position_band: PositionBand::Tail,
        }
    );
    assert_eq!(slots[0].selection, SlotSelection::Omit);
    assert_eq!(slots[1].selection, SlotSelection::UseDraft(2));
    assert_eq!(slots[2].selection, SlotSelection::UseDraft(2));
    assert_eq!(slots[3].selection, SlotSelection::UseDraft(2));
    assert_eq!(slots[4].selection, SlotSelection::UseDraft(2));
    assert_eq!(slots[5].selection, SlotSelection::UseDraft(2));
    assert_eq!(slots[6].selection, SlotSelection::Omit);

    let preview = composer.build_preview();
    assert_eq!(preview.base_draft_index, 2);
    assert_eq!(
        preview.merged_text,
        "# Shared Title\n\nShared intro paragraph.\n\nUnique middle note from draft two.\n\nShared body paragraph.\n\nRewritten conclusion paragraph."
    );
    // Only the non-baseline unique head and tail paragraphs are unmerged.
    assert_eq!(preview.unmerged_unique_count, 2);
    assert_eq!(preview.warnings.len(), 2);
    assert_eq!(preview.provenance.len(), 5);
    let source_indices: Vec<usize> = preview
        .provenance
        .iter()
        .map(|entry| entry.source_draft_index)
        .collect();
    assert_eq!(source_indices, vec![2, 2, 2, 2, 2]);
    let source_lines: Vec<usize> = preview
        .provenance
        .iter()
        .map(|entry| entry.source_line_start_1based)
        .collect();
    assert_eq!(source_lines, vec![1, 3, 5, 7, 9]);
    assert!(preview
        .provenance
        .iter()
        .all(|entry| entry.source_revision == ContentRevision::of_bytes(&bytes[2])));
    assert!(preview
        .provenance
        .iter()
        .all(|entry| entry.source_path == paths[2].to_string_lossy().into_owned()));

    // Invalid baseline leaves the state unchanged.
    assert_eq!(
        composer.set_base_index(9),
        Err(ComposerError::InvalidDraftIndex(9))
    );
    assert_eq!(composer.base_index(), 2);
    assert_eq!(composer.slots().len(), 7);
}

#[test]
fn composer_removal_safety_blocks_unique_head_middle_tail_single_and_pairs() {
    let temp = TempDir::new("removal");
    let (paths, _bytes) = write_four_drafts(&temp);
    let composer = MultiDraftComposer::from_files(&paths).expect("four drafts load");

    // Empty request returns every single removal (4) and pair (6).
    let full = composer.removal_safety_check(&[]);
    assert_eq!(full.assessments.len(), 10);

    // Head, middle and tail unique units are pinpointed.
    let head_unit = full
        .unique_units
        .iter()
        .find(|unit| {
            unit.draft_name == "draft-b.md"
                && unit.original_content == "Unique head note from draft one."
        })
        .expect("unique head unit");
    assert_eq!(head_unit.kind, UniqueUnitKind::UniqueParagraph);
    assert_eq!(head_unit.line, Some(1));
    let middle_unit = full
        .unique_units
        .iter()
        .find(|unit| {
            unit.draft_name == "draft-c.md"
                && unit.original_content == "Unique middle note from draft two."
        })
        .expect("unique middle unit");
    assert_eq!(middle_unit.kind, UniqueUnitKind::UniqueParagraph);
    assert_eq!(middle_unit.line, Some(5));
    let tail_unit = full
        .unique_units
        .iter()
        .find(|unit| {
            unit.draft_name == "draft-d.md"
                && unit.original_content == "Unique tail note from draft three."
        })
        .expect("unique tail unit");
    assert_eq!(tail_unit.kind, UniqueUnitKind::TrailingParagraph);
    assert_eq!(tail_unit.line, Some(9));

    // Removing any single draft that owns unique head/middle/tail content is
    // blocked; removing the base draft (no unique content) is allowed.
    for index in [1usize, 2, 3] {
        let report = composer.removal_safety_check(&[index]);
        assert_eq!(report.assessments.len(), 1);
        assert_eq!(report.unique_units, full.unique_units);
        let assessment = &report.assessments[0];
        assert_eq!(assessment.removed_indices, vec![index]);
        assert!(!assessment.pair);
        match &assessment.decision {
            RemovalDecision::Blocked(reason) => {
                assert!(reason.unique_content_loss);
                assert!(!reason.unreadable_or_truncated);
                assert!(!reason.lost_units.is_empty());
            }
            RemovalDecision::Allowed => {
                panic!("removing unique-content draft {index} must be blocked")
            }
        }
    }
    let base_report = composer.removal_safety_check(&[0]);
    assert_eq!(base_report.assessments.len(), 1);
    assert_eq!(base_report.assessments[0].removed_indices, vec![0]);
    assert!(base_report.assessments[0].decision.is_allowed());

    // Every pair combination includes at least one unique-content carrier and
    // is hard-blocked with the combined lost units reported.
    for pair in [[0usize, 1], [0, 2], [0, 3], [1, 2], [1, 3], [2, 3]] {
        let report = composer.removal_safety_check(&pair);
        assert_eq!(report.assessments.len(), 1);
        let assessment = &report.assessments[0];
        assert_eq!(assessment.removed_indices, pair.to_vec());
        assert!(assessment.pair);
        match &assessment.decision {
            RemovalDecision::Blocked(reason) => {
                assert!(reason.unique_content_loss);
                assert!(!reason.lost_units.is_empty());
                assert_eq!(reason.member_index, pair[0]);
                assert_eq!(reason.second_index, Some(pair[1]));
            }
            RemovalDecision::Allowed => panic!("combined removal {pair:?} must be blocked"),
        }
    }

    // Requested order is normalized to ascending indices and out-of-range
    // requests yield no assessment rather than panicking.
    let reversed = composer.removal_safety_check(&[2, 1]);
    assert_eq!(reversed.assessments.len(), 1);
    assert_eq!(reversed.assessments[0].removed_indices, vec![1, 2]);
    assert!(!reversed.assessments[0].decision.is_allowed());
    let out_of_range = composer.removal_safety_check(&[99]);
    assert!(out_of_range.assessments.is_empty());
}

#[test]
fn composer_save_as_refuses_source_and_existing_then_readback_verifies_new_file() {
    let temp = TempDir::new("save");
    let (paths, source_bytes) = write_four_drafts(&temp);
    let mut composer = MultiDraftComposer::from_files(&paths).expect("four drafts load");

    composer
        .select_slot(0, SlotSelection::UseDraft(1))
        .expect("head selection valid");
    composer
        .select_slot(3, SlotSelection::UseDraft(2))
        .expect("middle selection valid");
    composer
        .select_slot(5, SlotSelection::KeepMultiple(vec![0, 2]))
        .expect("conclusion selection valid");
    composer
        .select_slot(6, SlotSelection::UseDraft(3))
        .expect("tail selection valid");
    let preview = composer.build_preview();
    assert_eq!(preview.unmerged_unique_count, 0);
    assert_eq!(preview.provenance.len(), 8);

    // --- Refuse overwriting a source draft directly -------------------------
    let error = composer
        .save_as_new_file(&paths[0])
        .expect_err("source draft must not be overwritten");
    match error {
        ComposerError::RefusedOverwriteSource(refused) => {
            assert_eq!(refused, paths[0]);
        }
        other => panic!("expected RefusedOverwriteSource, got {other:?}"),
    }
    assert_eq!(
        fs::read(&paths[0]).expect("source still readable"),
        source_bytes[0]
    );

    // --- Refuse overwriting a source draft through a non-canonical alias ----
    let nested = temp.join("nested");
    fs::create_dir_all(&nested).expect("nested dir creatable");
    let aliased = nested.join("..").join("draft-a.md");
    let error = composer
        .save_as_new_file(&aliased)
        .expect_err("aliased source path must not be overwritten");
    match error {
        ComposerError::RefusedOverwriteSource(refused) => {
            assert_eq!(refused, aliased);
        }
        other => panic!("expected RefusedOverwriteSource, got {other:?}"),
    }
    assert_eq!(
        fs::read(&paths[0]).expect("source still readable"),
        source_bytes[0]
    );

    // --- Refuse overwriting an existing non-source file ---------------------
    let existing = temp.join("existing-notes.md");
    write_file(&existing, b"pre-existing content must survive\n");
    let error = composer
        .save_as_new_file(&existing)
        .expect_err("existing file must not be overwritten");
    match error {
        ComposerError::RefusedOverwriteExisting(refused) => {
            assert_eq!(refused, existing);
        }
        other => panic!("expected RefusedOverwriteExisting, got {other:?}"),
    }
    assert_eq!(
        fs::read(&existing).expect("existing file readable"),
        b"pre-existing content must survive\n"
    );

    // --- Save to a brand-new path with exact read-back verification ---------
    let target = temp.join("composed-output.md");
    assert!(!target.exists());
    let receipt = composer
        .save_as_new_file(&target)
        .expect("brand-new target must be writable");
    assert_eq!(receipt.schema_version, MULTI_DRAFT_COMPOSER_SCHEMA_VERSION);
    assert_eq!(receipt.output_path, target.to_string_lossy().into_owned());
    assert_eq!(receipt.bytes_written, preview.merged_text.len());
    assert!(receipt.readback_verified);
    assert_eq!(receipt.provenance_count, preview.provenance.len());

    let disk = fs::read(&target).expect("saved file readable");
    assert_eq!(disk, preview.merged_text.as_bytes());
    assert_eq!(
        receipt.written_revision,
        ContentRevision::of_bytes(preview.merged_text.as_bytes())
    );
    assert_eq!(receipt.written_revision, ContentRevision::of_bytes(&disk));

    // Provenance remains intact and maps every output paragraph back to the
    // exact source file line and revision.
    let after = composer.build_preview();
    assert_eq!(after, preview);
    let output_paragraphs: Vec<&str> = after.merged_text.split("\n\n").collect();
    assert_eq!(output_paragraphs.len(), after.provenance.len());
    for (index, entry) in after.provenance.iter().enumerate() {
        assert_eq!(entry.output_paragraph_index, index);
        assert_eq!(output_paragraphs[index], entry.text);
        let source_text = String::from_utf8(source_bytes[entry.source_draft_index].clone())
            .expect("fixture is UTF-8");
        let line = source_text
            .lines()
            .nth(entry.source_line_start_1based - 1)
            .expect("provenance line exists");
        assert_eq!(line, entry.text);
        assert_eq!(
            entry.source_revision,
            ContentRevision::of_bytes(&source_bytes[entry.source_draft_index])
        );
        assert_eq!(
            entry.source_path,
            paths[entry.source_draft_index]
                .to_string_lossy()
                .into_owned()
        );
    }

    // No temporary sibling file is left behind and sources remain untouched.
    let names: Vec<String> = fs::read_dir(temp.path())
        .expect("temp dir readable")
        .map(|entry| {
            entry
                .expect("dir entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    assert!(
        names
            .iter()
            .all(|name| !name.ends_with(".diffspan-composer.tmp")),
        "temporary file must be renamed away, found {names:?}"
    );
    for (path, original) in paths.iter().zip(source_bytes.iter()) {
        assert_eq!(fs::read(path).expect("source readable"), *original);
    }

    // A second save to the now-existing output path is refused as existing.
    let error = composer
        .save_as_new_file(&target)
        .expect_err("existing output must not be overwritten");
    match error {
        ComposerError::RefusedOverwriteExisting(refused) => assert_eq!(refused, target),
        other => panic!("expected RefusedOverwriteExisting, got {other:?}"),
    }
    assert_eq!(fs::read(&target).expect("saved file readable"), disk);

    // Serializable public results roundtrip through JSON.
    let preview_json = serde_json::to_string(&preview).expect("preview serializes");
    let preview_roundtrip: ComposedDraftPreview =
        serde_json::from_str(&preview_json).expect("preview deserializes");
    assert_eq!(preview_roundtrip, preview);
    let receipt_json = serde_json::to_string(&receipt).expect("receipt serializes");
    let receipt_roundtrip: SavedMergeReceipt =
        serde_json::from_str(&receipt_json).expect("receipt deserializes");
    assert_eq!(receipt_roundtrip, receipt);
}

#[test]
fn composer_validation_errors_and_named_bytes_contract() {
    let temp = TempDir::new("errors");

    // Too few drafts for both constructors.
    assert_eq!(
        MultiDraftComposer::from_files(&[]).unwrap_err(),
        ComposerError::TooFewDrafts
    );
    let single = vec![(temp.join("only.md"), b"only paragraph\n".to_vec())];
    assert_eq!(
        MultiDraftComposer::from_named_bytes(single).unwrap_err(),
        ComposerError::TooFewDrafts
    );

    // Missing file surfaces an IO error.
    let missing = [temp.join("missing-a.md"), temp.join("missing-b.md")];
    assert!(matches!(
        MultiDraftComposer::from_files(&missing).unwrap_err(),
        ComposerError::Io(_)
    ));

    // Named bytes build a composer and still protect virtual source paths.
    let virtual_a = temp.join("virtual-a.md");
    let virtual_b = temp.join("virtual-b.md");
    let composer = MultiDraftComposer::from_named_bytes(vec![
        (virtual_a.clone(), b"alpha paragraph\n".to_vec()),
        (virtual_b.clone(), b"beta paragraph\n".to_vec()),
    ])
    .expect("two named drafts load");
    assert_eq!(composer.draft_count(), 2);
    assert_eq!(composer.base_index(), 0);
    assert_eq!(composer.slots().len(), 1);
    assert_eq!(
        composer.slots()[0].kind,
        ComposerSlotKind::SubstantiveRewrite
    );
    assert_eq!(composer.slots()[0].selection, SlotSelection::UseDraft(0));
    assert_eq!(
        composer.save_as_new_file(&virtual_a).unwrap_err(),
        ComposerError::RefusedOverwriteSource(virtual_a.clone())
    );
    let target = temp.join("named-output.md");
    assert_eq!(
        composer.save_as_new_file(&target).unwrap_err(),
        ComposerError::UnconfirmedSubstantiveRewrites {
            count: 1,
            slot_indices: vec![0],
        }
    );
    assert!(!target.exists());
    let receipt = composer
        .save_as_new_file_guarded(&target, false, true)
        .expect("explicitly acknowledged named-byte composer saves to a new path");
    assert!(receipt.readback_verified);
    assert_eq!(
        fs::read(&target).expect("named output readable"),
        b"alpha paragraph"
    );

    // Error display and serde roundtrip cover PathBuf payloads.
    let error = ComposerError::RefusedOverwriteSource(PathBuf::from("a/b.md"));
    assert!(!error.to_string().is_empty());
    let json = serde_json::to_string(&error).expect("error serializes");
    let roundtrip: ComposerError = serde_json::from_str(&json).expect("error deserializes");
    assert_eq!(roundtrip, error);
    let boxed: Box<dyn std::error::Error> = Box::new(ComposerError::TooFewDrafts);
    assert!(!boxed.to_string().is_empty());
}
