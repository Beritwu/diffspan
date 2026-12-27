//! Multi-draft full-text composer with provenance, removal-safety gating and
//! verified atomic Save-As.
//!
//! N draft variants (`N >= 2`) are aligned paragraph-by-paragraph into
//! [`ComposerSlot`]s. Each slot carries every contributing draft's raw
//! paragraph option and is classified as [`ComposerSlotKind::Identical`],
//! [`ComposerSlotKind::FormattingOnly`],
//! [`ComposerSlotKind::SubstantiveRewrite`] or a
//! [`ComposerSlotKind::UniqueParagraph`] carrying its owning draft indices and
//! its [`PositionBand`] (`Head`, `Middle` or `Tail`).
//!
//! Callers choose per-slot output with [`SlotSelection`]:
//!
//! * [`SlotSelection::UseDraft`] emits that draft's paragraph.
//! * [`SlotSelection::KeepMultiple`] emits several drafts' paragraphs in the
//!   requested order, deduplicating paragraphs whose typography-normalized
//!   text is byte-identical.
//! * [`SlotSelection::Omit`] emits nothing for the slot.
//!
//! [`MultiDraftComposer::build_preview`] produces the composed text, an exact
//! [`ParagraphProvenance`] record per output paragraph (draft index, source
//! path, source content revision and 1-based source line) and a count and
//! warning list for every unique paragraph that is excluded from the output
//! (`unmerged_unique_count`).
//!
//! [`MultiDraftComposer::group_report`] and
//! [`MultiDraftComposer::removal_safety_check`] delegate content
//! classification and head/middle/tail plus combined-removal protection to
//! [`crate::ai_draft_groups`].
//!
//! [`MultiDraftComposer::save_as_new_file`] is the only writing operation. It
//! refuses to overwrite any source draft (checked against canonicalized /
//! lexically normalized paths) or any existing target file, writes the preview
//! atomically through a sibling temporary file plus rename, and then re-reads
//! the target from disk and verifies it against the previewed bytes through
//! [`crate::compare`] in `exact` inline mode before returning a
//! [`SavedMergeReceipt`].

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::ai_draft_groups::{
    assess_removal_set, assess_removals, group_drafts, normalized_key, ContentDialect,
    DraftVariant, GroupMember, GroupReport, NormalizationRules, RemovalAssessment, RemovalDecision,
    RemovalReport,
};
use crate::fts5_extract::{
    extract_office_structural_coverage_flags, OfficeStructuralCoverageFlags,
};
use crate::{
    compare, ByteInput, BytesVerdict, CompareInput, CompareMode, CompareOutcome, CompareRequest,
    ContentRevision, CoverageState, RunState, SdkRequest, SourceInput,
};

/// Version of the multi-draft composer schema.
pub const MULTI_DRAFT_COMPOSER_SCHEMA_VERSION: &str = "diff-sdk/multi-draft-composer/1";

/// Structured failure raised by [`MultiDraftComposer`] operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ComposerError {
    /// Fewer than two drafts were supplied.
    TooFewDrafts,
    /// A draft index is out of range or has no option in the selected slot.
    InvalidDraftIndex(usize),
    /// A slot index is out of range.
    InvalidSlotIndex(usize),
    /// Filesystem access failed (message carries context).
    Io(String),
    /// Save-As was refused because the target resolves to a source draft.
    RefusedOverwriteSource(PathBuf),
    /// Save-As was refused because the target path already exists.
    RefusedOverwriteExisting(PathBuf),
    /// The written file did not match the previewed bytes under exact
    /// read-back comparison.
    VerificationMismatch(String),
    /// A requested removal could not be safely authorized (missing/invalid
    /// assessment, empty survivor set, or unmerged unique/rewritten content).
    RemovalBlocked(String),
    /// A saved merge receipt does not match the current composition, base
    /// draft, source revisions, or on-disk merged output digest.
    StaleSavedReceipt(String),
    /// A source draft file changed on disk (or became unreadable) after the
    /// composer snapshot was loaded, requiring fresh verification.
    StaleSource {
        /// Display path of the changed or unreadable source draft.
        path: String,
        /// Revision recorded when the composer snapshot was constructed.
        expected: ContentRevision,
        /// Live revision observed on disk, or `None` if reading failed.
        actual: Option<ContentRevision>,
    },
    /// Save-As was refused because one or more substantive rewrite slots have
    /// unconfirmed/unmerged alternatives and the caller did not acknowledge them.
    UnconfirmedSubstantiveRewrites {
        /// Number of substantive rewrite slots with unmerged alternatives.
        count: usize,
        /// Zero-based slot indices requiring confirmation.
        slot_indices: Vec<usize>,
    },
}

impl fmt::Display for ComposerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ComposerError::TooFewDrafts => formatter.write_str("at least two drafts are required"),
            ComposerError::InvalidDraftIndex(index) => {
                write!(
                    formatter,
                    "draft index {index} is invalid for this operation"
                )
            }
            ComposerError::InvalidSlotIndex(index) => {
                write!(formatter, "slot index {index} is out of range")
            }
            ComposerError::Io(message) => write!(formatter, "composer I/O failed: {message}"),
            ComposerError::RefusedOverwriteSource(path) => {
                write!(
                    formatter,
                    "refused to overwrite source draft `{}`",
                    path.display()
                )
            }
            ComposerError::RefusedOverwriteExisting(path) => {
                write!(
                    formatter,
                    "refused to overwrite existing file `{}`",
                    path.display()
                )
            }
            ComposerError::VerificationMismatch(message) => {
                write!(formatter, "read-back verification failed: {message}")
            }
            ComposerError::RemovalBlocked(message) => {
                write!(formatter, "removal blocked: {message}")
            }
            ComposerError::StaleSavedReceipt(message) => {
                write!(formatter, "saved merge receipt is stale: {message}")
            }
            ComposerError::StaleSource {
                path,
                expected,
                actual,
            } => match actual {
                Some(actual) => write!(
                    formatter,
                    "source draft `{path}` changed after preview (expected {}, got {})",
                    expected.0, actual.0
                ),
                None => write!(
                    formatter,
                    "source draft `{path}` could not be re-read after preview (expected {})",
                    expected.0
                ),
            },
            ComposerError::UnconfirmedSubstantiveRewrites { slot_indices, .. } => {
                let slots = slot_indices
                    .iter()
                    .map(|i| i.to_string())
                    .collect::<Vec<_>>()
                    .join(", ");
                write!(
                    formatter,
                    "cannot save composed draft with unconfirmed substantive rewrites at slot(s): {slots}"
                )
            }
        }
    }
}

impl std::error::Error for ComposerError {}

/// Vertical position band of a unique paragraph within the composed document.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PositionBand {
    /// Before the first shared slot (or at the head of an all-unique document).
    Head,
    /// Between shared slots (or in the interior of an all-unique document).
    Middle,
    /// After the last shared slot (or at the tail of an all-unique document).
    Tail,
}

/// Classification of one paragraph slot across all drafts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ComposerSlotKind {
    /// Every draft contributes the byte-identical paragraph text.
    Identical,
    /// Every draft contributes the paragraph and all options are equal under
    /// typography normalization, but the raw texts differ.
    FormattingOnly,
    /// Every draft contributes the paragraph and normalized texts differ.
    SubstantiveRewrite,
    /// At least one draft omits the paragraph; only the listed owner drafts
    /// contribute it.
    UniqueParagraph {
        /// Draft indices contributing this unique paragraph, ascending.
        owner_drafts: Vec<usize>,
        /// Position of this unique paragraph in the document.
        position_band: PositionBand,
    },
}

/// Caller choice for one composer slot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SlotSelection {
    /// Emit only the paragraph contributed by this draft.
    UseDraft(usize),
    /// Emit the paragraphs of these drafts in the given order, deduplicating
    /// byte-identical normalized texts.
    KeepMultiple(Vec<usize>),
    /// Emit no paragraph for this slot.
    Omit,
}

/// One draft's paragraph option at a composer slot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComposerParagraphOption {
    /// Index of the contributing draft in composer input order.
    pub draft_index: usize,
    /// Display label (file name when available) of the contributing draft.
    pub draft_name: String,
    /// Raw paragraph text without its line terminator.
    pub text: String,
    /// 1-based line number where this paragraph starts in the source draft.
    pub line_start_1based: usize,
}

/// One aligned paragraph position across the drafts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComposerSlot {
    /// Zero-based slot index in document order.
    pub slot_index: usize,
    /// Cross-draft classification of the slot.
    pub kind: ComposerSlotKind,
    /// Draft paragraph options contributing to this slot, ordered by draft
    /// index.
    pub options: Vec<ComposerParagraphOption>,
    /// Active selection for this slot.
    pub selection: SlotSelection,
}

/// Exact source mapping for one composed output paragraph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParagraphProvenance {
    /// Zero-based paragraph index in the composed output.
    pub output_paragraph_index: usize,
    /// Index of the draft the paragraph came from.
    pub source_draft_index: usize,
    /// Source draft path string as supplied to the composer.
    pub source_path: String,
    /// Content revision of the whole source draft bytes.
    pub source_revision: ContentRevision,
    /// 1-based line number where the paragraph starts in the source draft.
    pub source_line_start_1based: usize,
    /// Emitted paragraph text.
    pub text: String,
}

/// Preview of the composed output draft, before any write.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComposedDraftPreview {
    /// Schema version (`diff-sdk/multi-draft-composer/1`).
    pub schema_version: String,
    /// Index of the active baseline draft.
    pub base_draft_index: usize,
    /// Selected paragraphs joined by `\n\n`.
    pub merged_text: String,
    /// Exact source mapping for each output paragraph, in output order.
    pub provenance: Vec<ParagraphProvenance>,
    /// Number of unique-paragraph slots whose owning paragraph is excluded
    /// from the composed output.
    pub unmerged_unique_count: usize,
    /// Human-readable warnings, including one per excluded unique paragraph.
    pub warnings: Vec<String>,
    /// Number of substantive-rewrite slots whose alternatives are not all
    /// represented in the composed output.
    #[serde(default)]
    pub unmerged_rewrite_count: usize,
    /// Zero-based slot indices of substantive rewrites requiring confirmation.
    #[serde(default)]
    pub unconfirmed_rewrite_slots: Vec<usize>,
    /// Warnings for omitted substantive-rewrite alternatives.
    #[serde(default)]
    pub rewrite_warnings: Vec<String>,
}

impl ComposedDraftPreview {
    /// All preview warnings: unique-paragraph warnings followed by
    /// substantive-rewrite warnings.
    pub fn all_warnings(&self) -> Vec<String> {
        let mut all = self.warnings.clone();
        all.extend(self.rewrite_warnings.iter().cloned());
        all
    }
}

/// Receipt of a verified atomic Save-As write.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedMergeReceipt {
    /// Schema version (`diff-sdk/multi-draft-composer/1`).
    pub schema_version: String,
    /// Path the composed text was written to.
    pub output_path: String,
    /// Number of bytes read back from the written file.
    pub bytes_written: usize,
    /// Content revision of the bytes read back from the written file.
    pub written_revision: ContentRevision,
    /// Whether exact read-back comparison verified the file matches the
    /// previewed bytes.
    pub readback_verified: bool,
    /// Number of provenance entries in the preview that was written.
    pub provenance_count: usize,
    /// Content revision (`blake3:<hex>`) over the active base index, all
    /// source draft revisions, and every slot selection at save time.
    #[serde(default)]
    pub composition_revision: Option<ContentRevision>,
    /// Content revisions of every source draft in input order at save time.
    #[serde(default)]
    pub source_revisions: Vec<ContentRevision>,
    /// Active baseline draft index at save time.
    #[serde(default)]
    pub base_draft_index: usize,
    /// Whether the save was explicitly permitted from historical source
    /// snapshots instead of requiring live source freshness.
    #[serde(default)]
    pub historical_snapshot: bool,
}

// ---------------------------------------------------------------------------
// Internal draft model
// ---------------------------------------------------------------------------

/// One non-empty paragraph (line) of a draft with its original 1-based line.
#[derive(Debug, Clone, PartialEq, Eq)]
struct DraftParagraph {
    /// Raw line text without line terminator.
    text: String,
    /// 1-based line number in the source draft.
    line_start_1based: usize,
}

/// One loaded draft with its canonicalized path and computed revision.
#[derive(Debug, Clone)]
struct ComposerDraft {
    /// Display path string as supplied by the caller.
    display_path: String,
    /// Display label (file name when available) for grouping and options.
    label: String,
    /// Canonicalized or lexically normalized path used for overwrite checks.
    normalized_path: PathBuf,
    /// Raw draft bytes.
    bytes: Vec<u8>,
    /// Content revision of the raw source draft bytes.
    revision: ContentRevision,
    /// Structural Office/PDF flags inspected on the raw source draft bytes.
    structural_flags: OfficeStructuralCoverageFlags,
    /// Non-empty paragraphs in document order.
    paragraphs: Vec<DraftParagraph>,
}

impl ComposerDraft {
    /// Build one draft from a caller path and its raw bytes, decoding
    /// paragraphs lossily as UTF-8.
    fn new(path: PathBuf, bytes: Vec<u8>) -> Self {
        let revision = ContentRevision::of_bytes(&bytes);
        let structural_flags = extract_office_structural_coverage_flags(&path, &bytes);
        let effective_bytes = if let Some(office_text) =
            crate::fts5_extract::extract_office_or_pdf_text_from_bytes(&path, &bytes)
        {
            office_text.into_bytes()
        } else {
            bytes
        };
        let text = String::from_utf8_lossy(&effective_bytes);
        let paragraphs = extract_paragraphs(&text);
        let label = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| path.to_string_lossy().into_owned());
        let display_path = path.to_string_lossy().into_owned();
        let normalized_path = normalize_for_compare(&path);
        Self {
            display_path,
            label,
            normalized_path,
            bytes: effective_bytes,
            revision,
            structural_flags,
            paragraphs,
        }
    }
}

/// Raw slot under construction: anchor key used for sequence alignment plus
/// the draft options paired into it so far.
struct RawSlot {
    /// Typography-normalized key of the anchor paragraph that created this
    /// slot; used as the slot sequence symbol during alignment.
    anchor_key: String,
    /// Paragraph options paired into this slot.
    options: Vec<ComposerParagraphOption>,
}

impl RawSlot {
    /// Start a new slot anchored on one draft paragraph.
    fn from_paragraph(
        draft_index: usize,
        draft: &ComposerDraft,
        paragraph: &DraftParagraph,
        rules: &NormalizationRules,
    ) -> Self {
        Self {
            anchor_key: normalized_key(paragraph.text.as_bytes(), rules),
            options: vec![paragraph_option(draft_index, draft, paragraph)],
        }
    }
}

/// The typography normalization rule set used for alignment and slot
/// classification.
fn composer_rules() -> NormalizationRules {
    NormalizationRules::typography_defaults()
}

/// Split lossy-decoded text into non-empty paragraphs with their original
/// 1-based line numbers.
fn extract_paragraphs(text: &str) -> Vec<DraftParagraph> {
    text.lines()
        .enumerate()
        .filter(|(_, line)| !line.trim().is_empty())
        .map(|(index, line)| DraftParagraph {
            text: line.to_string(),
            line_start_1based: index + 1,
        })
        .collect()
}

/// Build one paragraph option for `draft`.
fn paragraph_option(
    draft_index: usize,
    draft: &ComposerDraft,
    paragraph: &DraftParagraph,
) -> ComposerParagraphOption {
    ComposerParagraphOption {
        draft_index,
        draft_name: draft.label.clone(),
        text: paragraph.text.clone(),
        line_start_1based: paragraph.line_start_1based,
    }
}

/// Compute the deterministic LCS match pairs between two key sequences.
fn lcs_matches(left: &[String], right: &[String]) -> Vec<(usize, usize)> {
    let mut input: imara_diff::intern::InternedInput<&str> =
        imara_diff::intern::InternedInput::default();
    input.update_before(left.iter().map(String::as_str));
    input.update_after(right.iter().map(String::as_str));

    let mut matches = Vec::new();
    let mut left_cursor = 0u32;
    let mut right_cursor = 0u32;
    imara_diff::diff(
        imara_diff::Algorithm::Myers,
        &input,
        |before: std::ops::Range<u32>, after: std::ops::Range<u32>| {
            let gap = before.start.saturating_sub(left_cursor);
            debug_assert_eq!(gap, after.start.saturating_sub(right_cursor));
            for offset in 0..gap {
                matches.push((
                    (left_cursor + offset) as usize,
                    (right_cursor + offset) as usize,
                ));
            }
            left_cursor = before.end;
            right_cursor = after.end;
        },
    );

    while (left_cursor as usize) < left.len() && (right_cursor as usize) < right.len() {
        matches.push((left_cursor as usize, right_cursor as usize));
        left_cursor += 1;
        right_cursor += 1;
    }
    matches
}

/// Align one draft's paragraphs against the current slot sequence, pairing
/// unmatched paragraphs in each gap positionally and inserting extra draft
/// paragraphs as new slots.
fn align_draft(
    slots: Vec<RawSlot>,
    draft: &ComposerDraft,
    draft_index: usize,
    rules: &NormalizationRules,
) -> Vec<RawSlot> {
    let slot_keys: Vec<String> = slots.iter().map(|slot| slot.anchor_key.clone()).collect();
    let para_keys: Vec<String> = draft
        .paragraphs
        .iter()
        .map(|paragraph| normalized_key(paragraph.text.as_bytes(), rules))
        .collect();
    let matches = lcs_matches(&slot_keys, &para_keys);

    let mut rebuilt: Vec<RawSlot> =
        Vec::with_capacity(slots.len().saturating_add(draft.paragraphs.len()));
    let mut remaining = slots.into_iter();
    let mut slot_cursor = 0usize;
    let mut para_cursor = 0usize;

    for (slot_match, para_match) in matches {
        let gap_slot_count = slot_match - slot_cursor;
        let gap_slots: Vec<RawSlot> = remaining.by_ref().take(gap_slot_count).collect();
        let gap_paras = &draft.paragraphs[para_cursor..para_match];
        let paired = gap_slots.len().min(gap_paras.len());
        let mut gap_slots_iter = gap_slots.into_iter();
        for paragraph in gap_paras.iter().take(paired) {
            if let Some(mut slot) = gap_slots_iter.next() {
                slot.options
                    .push(paragraph_option(draft_index, draft, paragraph));
                rebuilt.push(slot);
            }
        }
        rebuilt.extend(gap_slots_iter);
        for paragraph in gap_paras.iter().skip(paired) {
            rebuilt.push(RawSlot::from_paragraph(
                draft_index,
                draft,
                paragraph,
                rules,
            ));
        }
        if let Some(mut slot) = remaining.next() {
            slot.options.push(paragraph_option(
                draft_index,
                draft,
                &draft.paragraphs[para_match],
            ));
            rebuilt.push(slot);
        }
        slot_cursor = slot_match + 1;
        para_cursor = para_match + 1;
    }

    let tail_slots: Vec<RawSlot> = remaining.collect();
    let tail_paras = &draft.paragraphs[para_cursor..];
    let paired = tail_slots.len().min(tail_paras.len());
    let mut tail_slots_iter = tail_slots.into_iter();
    for paragraph in tail_paras.iter().take(paired) {
        if let Some(mut slot) = tail_slots_iter.next() {
            slot.options
                .push(paragraph_option(draft_index, draft, paragraph));
            rebuilt.push(slot);
        }
    }
    rebuilt.extend(tail_slots_iter);
    for paragraph in tail_paras.iter().skip(paired) {
        rebuilt.push(RawSlot::from_paragraph(
            draft_index,
            draft,
            paragraph,
            rules,
        ));
    }
    rebuilt
}

/// Classify one slot from its options and the total draft count.
fn classify_slot(
    options: &[ComposerParagraphOption],
    draft_count: usize,
    rules: &NormalizationRules,
) -> ComposerSlotKind {
    let mut owners: Vec<usize> = options.iter().map(|option| option.draft_index).collect();
    owners.sort_unstable();
    owners.dedup();
    if owners.len() < draft_count {
        return ComposerSlotKind::UniqueParagraph {
            owner_drafts: owners,
            position_band: PositionBand::Middle,
        };
    }
    let Some(first) = options.first() else {
        return ComposerSlotKind::UniqueParagraph {
            owner_drafts: owners,
            position_band: PositionBand::Middle,
        };
    };
    if options.iter().all(|option| option.text == first.text) {
        return ComposerSlotKind::Identical;
    }
    let first_key = normalized_key(first.text.as_bytes(), rules);
    if options
        .iter()
        .all(|option| normalized_key(option.text.as_bytes(), rules) == first_key)
    {
        return ComposerSlotKind::FormattingOnly;
    }
    ComposerSlotKind::SubstantiveRewrite
}

/// Compute the position band of every unique-paragraph slot.
fn compute_position_bands(slots: &[ComposerSlot]) -> Vec<Option<PositionBand>> {
    let shared: Vec<usize> = slots
        .iter()
        .enumerate()
        .filter(|(_, slot)| !matches!(slot.kind, ComposerSlotKind::UniqueParagraph { .. }))
        .map(|(index, _)| index)
        .collect();
    let first_shared = shared.first().copied();
    let last_shared = shared.last().copied();
    let last_index = slots.len().saturating_sub(1);
    slots
        .iter()
        .enumerate()
        .map(|(index, slot)| {
            if !matches!(slot.kind, ComposerSlotKind::UniqueParagraph { .. }) {
                return None;
            }
            let band = match (first_shared, last_shared) {
                (Some(first), Some(last)) => {
                    if index < first {
                        PositionBand::Head
                    } else if index > last {
                        PositionBand::Tail
                    } else {
                        PositionBand::Middle
                    }
                }
                _ => {
                    if index == 0 {
                        PositionBand::Head
                    } else if index == last_index {
                        PositionBand::Tail
                    } else {
                        PositionBand::Middle
                    }
                }
            };
            Some(band)
        })
        .collect()
}

/// Default selection for a newly built slot: follow the baseline draft where
/// it contributes a paragraph, otherwise omit the slot.
fn default_selection(options: &[ComposerParagraphOption], base_index: usize) -> SlotSelection {
    if options
        .iter()
        .any(|option| option.draft_index == base_index)
    {
        SlotSelection::UseDraft(base_index)
    } else {
        SlotSelection::Omit
    }
}

/// Build the complete slot list for `drafts` anchored on `base_index`.
fn build_slots(drafts: &[ComposerDraft], base_index: usize) -> Vec<ComposerSlot> {
    let rules = composer_rules();
    let mut slots: Vec<RawSlot> = drafts[base_index]
        .paragraphs
        .iter()
        .map(|paragraph| {
            RawSlot::from_paragraph(base_index, &drafts[base_index], paragraph, &rules)
        })
        .collect();
    for (draft_index, draft) in drafts.iter().enumerate() {
        if draft_index == base_index {
            continue;
        }
        slots = align_draft(slots, draft, draft_index, &rules);
    }

    let mut classified: Vec<ComposerSlot> = slots
        .into_iter()
        .enumerate()
        .map(|(slot_index, mut raw)| {
            raw.options.sort_by_key(|option| option.draft_index);
            let kind = classify_slot(&raw.options, drafts.len(), &rules);
            let selection = default_selection(&raw.options, base_index);
            ComposerSlot {
                slot_index,
                kind,
                options: raw.options,
                selection,
            }
        })
        .collect();

    let bands = compute_position_bands(&classified);
    for (slot, band) in classified.iter_mut().zip(bands) {
        let Some(band) = band else {
            continue;
        };
        let ComposerSlotKind::UniqueParagraph { position_band, .. } = &mut slot.kind else {
            continue;
        };
        *position_band = band;
    }
    classified
}

/// Human-readable lowercase band name used in warnings.
fn position_band_name(band: PositionBand) -> &'static str {
    match band {
        PositionBand::Head => "head",
        PositionBand::Middle => "middle",
        PositionBand::Tail => "tail",
    }
}

/// Resolve the options selected by one slot's selection, deduplicating
/// byte-identical normalized texts for [`SlotSelection::KeepMultiple`].
fn selected_options<'a>(
    slot: &'a ComposerSlot,
    rules: &NormalizationRules,
) -> Vec<&'a ComposerParagraphOption> {
    match &slot.selection {
        SlotSelection::UseDraft(draft_index) => slot
            .options
            .iter()
            .filter(|option| option.draft_index == *draft_index)
            .collect(),
        SlotSelection::KeepMultiple(indices) => {
            let mut seen: BTreeSet<String> = BTreeSet::new();
            let mut selected = Vec::new();
            for index in indices {
                if let Some(option) = slot
                    .options
                    .iter()
                    .find(|option| option.draft_index == *index)
                {
                    let key = normalized_key(option.text.as_bytes(), rules);
                    if seen.insert(key) {
                        selected.push(option);
                    }
                }
            }
            selected
        }
        SlotSelection::Omit => Vec::new(),
    }
}

/// Validate that `draft_index` contributes an option to `slot`.
fn validate_slot_draft(slot: &ComposerSlot, draft_index: usize) -> Result<(), ComposerError> {
    if slot
        .options
        .iter()
        .any(|option| option.draft_index == draft_index)
    {
        Ok(())
    } else {
        Err(ComposerError::InvalidDraftIndex(draft_index))
    }
}

/// Normalize a path for overwrite comparison: canonicalize when the path
/// exists, otherwise absolutize and lexically collapse `.` and `..`.
fn normalize_for_compare(path: &Path) -> PathBuf {
    if let Ok(canonical) = fs::canonicalize(path) {
        return canonical;
    }
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().map_or_else(|_| path.to_path_buf(), |cwd| cwd.join(path))
    };
    let lexical = lexical_normalize(&absolute);
    match (lexical.parent(), lexical.file_name()) {
        (Some(parent), Some(name)) => match fs::canonicalize(parent) {
            Ok(parent_canonical) => parent_canonical.join(name),
            Err(_) => lexical,
        },
        _ => lexical,
    }
}

/// Lexically collapse `.` and `..` path components without touching the
/// filesystem.
fn lexical_normalize(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !normalized.pop() {
                    normalized.push(component.as_os_str());
                }
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    normalized
}

/// Compare two normalized paths, matching case-insensitively on Windows.
fn same_normalized_path(left: &Path, right: &Path) -> bool {
    if left == right {
        return true;
    }
    if cfg!(windows) {
        return left.to_string_lossy().to_lowercase() == right.to_string_lossy().to_lowercase();
    }
    false
}

/// Verify saved bytes against the previewed bytes using an exact inline
/// comparison through [`crate::compare`].
fn verify_readback(expected: &[u8], actual: &[u8]) -> Result<(), ComposerError> {
    let request = SdkRequest {
        format: None,
        request: CompareRequest::new(
            "multi-draft-composer-readback",
            "multi-draft-composer",
            CompareMode::Exact,
            SourceInput::new("composed-preview"),
            SourceInput::new("saved-readback"),
        ),
        input: CompareInput::Inline {
            left: ByteInput::bytes(expected),
            right: ByteInput::bytes(actual),
        },
    };
    let response = compare(&request);
    match &response.outcome {
        CompareOutcome::Pair { result } => {
            let verified = result.state == RunState::Completed
                && result.bytes.verdict == BytesVerdict::Same
                && result.coverage.bytes == CoverageState::Complete
                && result.validate().is_ok();
            if verified {
                Ok(())
            } else {
                Err(ComposerError::VerificationMismatch(format!(
                    "exact read-back comparison did not report identical bytes (state {:?}, verdict {:?}, bytes coverage {:?})",
                    result.state, result.bytes.verdict, result.coverage.bytes
                )))
            }
        }
        #[cfg(feature = "directory")]
        CompareOutcome::Directory { .. } => Err(ComposerError::VerificationMismatch(
            "read-back comparison returned a directory outcome".to_string(),
        )),
        CompareOutcome::Error { error } => Err(ComposerError::VerificationMismatch(format!(
            "read-back comparison failed: {}",
            error.message
        ))),
    }
}

// ---------------------------------------------------------------------------
// Controller
// ---------------------------------------------------------------------------

/// Stateful controller for composing one output draft from `N >= 2` drafts.
///
/// Construction and all query/selection operations are pure; only
/// [`MultiDraftComposer::save_as_new_file`] writes to the filesystem and only
/// to a brand-new target path.
#[derive(Debug, Clone)]
pub struct MultiDraftComposer {
    /// Drafts in caller input order.
    drafts: Vec<ComposerDraft>,
    /// Index of the active baseline draft.
    base_index: usize,
    /// Aligned paragraph slots under the active baseline.
    slots: Vec<ComposerSlot>,
    /// Verified save receipt for the current composition, automatically cleared
    /// whenever the baseline draft or any slot selection changes.
    saved_receipt: Option<SavedMergeReceipt>,
    /// Whether drafts were loaded from filesystem paths and therefore require
    /// freshness verification unless historical snapshots are explicitly allowed.
    file_backed: bool,
}

impl MultiDraftComposer {
    /// Load drafts from filesystem paths in caller order, anchoring on index 0.
    ///
    /// Bytes are read as-is and decoded lossily as UTF-8 for paragraph
    /// extraction. Each source path is canonicalized (or lexically normalized
    /// when it does not exist) for overwrite protection.
    ///
    /// # Errors
    ///
    /// Returns [`ComposerError::TooFewDrafts`] for fewer than two paths and
    /// [`ComposerError::Io`] when a file cannot be read.
    pub fn from_files(paths: &[PathBuf]) -> Result<Self, ComposerError> {
        Self::from_files_with_base(paths, None)
    }

    /// Load drafts from filesystem paths and anchor the composer on an explicit
    /// `base_path` (such as an organizer's `recommended_head`) instead of always
    /// forcing lexical index `0`.
    ///
    /// # Errors
    ///
    /// Returns [`ComposerError::TooFewDrafts`] for fewer than two paths,
    /// [`ComposerError::InvalidDraftIndex`] when `base_path` is `Some` and does
    /// not match any supplied draft path, or [`ComposerError::Io`] on read
    /// failure.
    pub fn from_files_with_base(
        paths: &[PathBuf],
        base_path: Option<&Path>,
    ) -> Result<Self, ComposerError> {
        if paths.len() < 2 {
            return Err(ComposerError::TooFewDrafts);
        }
        let base_index = match base_path {
            Some(target) => {
                let target_norm = normalize_for_compare(target);
                paths
                    .iter()
                    .position(|path| {
                        same_normalized_path(&normalize_for_compare(path), &target_norm)
                    })
                    .ok_or(ComposerError::InvalidDraftIndex(paths.len()))?
            }
            None => 0,
        };
        let mut drafts = Vec::with_capacity(paths.len());
        for path in paths {
            let bytes = fs::read(path).map_err(|error| {
                ComposerError::Io(format!("read draft {}: {error}", path.display()))
            })?;
            drafts.push((path.clone(), bytes));
        }
        Self::from_named_bytes_with_base(drafts, base_index).map(|mut composer| {
            composer.file_backed = true;
            composer
        })
    }

    /// Build a composer from named raw byte buffers, anchoring on index 0.
    ///
    /// # Errors
    ///
    /// Returns [`ComposerError::TooFewDrafts`] for fewer than two drafts.
    pub fn from_named_bytes(drafts: Vec<(PathBuf, Vec<u8>)>) -> Result<Self, ComposerError> {
        Self::from_named_bytes_with_base(drafts, 0)
    }

    /// Build a composer from named raw byte buffers anchored on `base_index`.
    ///
    /// # Errors
    ///
    /// Returns [`ComposerError::TooFewDrafts`] for fewer than two drafts or
    /// [`ComposerError::InvalidDraftIndex`] when `base_index >= drafts.len()`.
    pub fn from_named_bytes_with_base(
        drafts: Vec<(PathBuf, Vec<u8>)>,
        base_index: usize,
    ) -> Result<Self, ComposerError> {
        if drafts.len() < 2 {
            return Err(ComposerError::TooFewDrafts);
        }
        if base_index >= drafts.len() {
            return Err(ComposerError::InvalidDraftIndex(base_index));
        }
        let mut drafts: Vec<ComposerDraft> = drafts
            .into_iter()
            .map(|(path, bytes)| ComposerDraft::new(path, bytes))
            .collect();
        // Disambiguate colliding bare file names across subdirectories (e.g., `v1/spec.docx` vs `v2/spec.docx`).
        let mut label_counts = std::collections::BTreeMap::<String, usize>::new();
        for d in &drafts {
            *label_counts.entry(d.label.clone()).or_insert(0) += 1;
        }
        for (idx, d) in drafts.iter_mut().enumerate() {
            if label_counts.get(&d.label).copied().unwrap_or(0) > 1 {
                let p = Path::new(&d.display_path);
                let parent_name = p
                    .parent()
                    .and_then(Path::file_name)
                    .map(|n| n.to_string_lossy().into_owned())
                    .filter(|n| !n.is_empty());
                d.label = match parent_name {
                    Some(parent) => format!("{parent}/{}", d.label),
                    None => format!("#{} {}", idx + 1, d.label),
                };
            }
        }
        // Second-level disambiguation if two colliding paths also shared the same immediate parent name.
        let mut second_counts = std::collections::BTreeMap::<String, usize>::new();
        for d in &drafts {
            *second_counts.entry(d.label.clone()).or_insert(0) += 1;
        }
        for (idx, d) in drafts.iter_mut().enumerate() {
            if second_counts.get(&d.label).copied().unwrap_or(0) > 1 {
                d.label = format!("#{} {}", idx + 1, d.label);
            }
        }
        let slots = build_slots(&drafts, base_index);
        Ok(Self {
            drafts,
            base_index,
            slots,
            saved_receipt: None,
            file_backed: false,
        })
    }

    /// Number of drafts in the composer.
    pub fn draft_count(&self) -> usize {
        self.drafts.len()
    }

    /// Index of the active baseline draft.
    pub fn base_index(&self) -> usize {
        self.base_index
    }

    /// Source draft paths in composer input order.
    pub fn draft_paths(&self) -> Vec<PathBuf> {
        self.drafts
            .iter()
            .map(|draft| PathBuf::from(&draft.display_path))
            .collect()
    }

    /// Raw-byte content revisions of every source draft in input order.
    pub fn source_revisions(&self) -> Vec<ContentRevision> {
        self.drafts
            .iter()
            .map(|draft| draft.revision.clone())
            .collect()
    }

    /// Deterministic BLAKE3 digest binding the active baseline index, all
    /// source draft revisions, and every slot selection. Any change to the base
    /// draft or any paragraph decision changes this digest and invalidates
    /// prior saved merge receipts.
    pub fn composition_revision(&self) -> ContentRevision {
        let mut buf = Vec::new();
        buf.extend_from_slice(MULTI_DRAFT_COMPOSER_SCHEMA_VERSION.as_bytes());
        buf.push(0);
        buf.extend_from_slice(&(self.base_index as u64).to_le_bytes());
        buf.extend_from_slice(&(self.drafts.len() as u64).to_le_bytes());
        for draft in &self.drafts {
            let rev = draft.revision.0.as_bytes();
            buf.extend_from_slice(&(rev.len() as u64).to_le_bytes());
            buf.extend_from_slice(rev);
        }
        buf.extend_from_slice(&(self.slots.len() as u64).to_le_bytes());
        for slot in &self.slots {
            buf.extend_from_slice(&(slot.slot_index as u64).to_le_bytes());
            match &slot.selection {
                SlotSelection::UseDraft(idx) => {
                    buf.push(0);
                    buf.extend_from_slice(&(*idx as u64).to_le_bytes());
                }
                SlotSelection::KeepMultiple(indices) => {
                    buf.push(1);
                    buf.extend_from_slice(&(indices.len() as u64).to_le_bytes());
                    for idx in indices {
                        buf.extend_from_slice(&(*idx as u64).to_le_bytes());
                    }
                }
                SlotSelection::Omit => {
                    buf.push(2);
                }
            }
        }
        ContentRevision::of_bytes(&buf)
    }

    /// Active saved merge receipt for the current composition, if one has been
    /// recorded and not invalidated.
    pub fn saved_receipt(&self) -> Option<&SavedMergeReceipt> {
        self.saved_receipt.as_ref()
    }

    /// Explicitly clear any recorded saved merge receipt.
    pub fn invalidate_saved_receipt(&mut self) {
        self.saved_receipt = None;
    }

    /// Validate and store a [`SavedMergeReceipt`] for the current composition.
    ///
    /// # Errors
    ///
    /// Returns [`ComposerError::StaleSavedReceipt`] if the receipt is
    /// unverified or does not match the active baseline, source revisions, or
    /// composition digest.
    pub fn record_saved_receipt(
        &mut self,
        receipt: SavedMergeReceipt,
    ) -> Result<(), ComposerError> {
        self.validate_receipt_binding(&receipt)?;
        self.saved_receipt = Some(receipt);
        Ok(())
    }

    fn validate_receipt_binding(&self, receipt: &SavedMergeReceipt) -> Result<(), ComposerError> {
        if !receipt.readback_verified {
            return Err(ComposerError::StaleSavedReceipt(
                "saved merge receipt was not read-back verified".to_string(),
            ));
        }
        if receipt.base_draft_index != self.base_index {
            return Err(ComposerError::StaleSavedReceipt(format!(
                "base draft changed (receipt {}, current {})",
                receipt.base_draft_index, self.base_index
            )));
        }
        let expected_sources = self.source_revisions();
        if receipt.source_revisions != expected_sources {
            return Err(ComposerError::StaleSavedReceipt(
                "source draft revisions do not match saved merge receipt".to_string(),
            ));
        }
        let expected_comp = self.composition_revision();
        if receipt.composition_revision.as_ref() != Some(&expected_comp) {
            return Err(ComposerError::StaleSavedReceipt(
                "composition digest does not match current paragraph selections".to_string(),
            ));
        }
        Ok(())
    }

    /// Switch the baseline draft, rebuilding slots, re-orienting
    /// classification and default selections against the new baseline, and
    /// invalidating any previously recorded saved merge receipt.
    ///
    /// # Errors
    ///
    /// Returns [`ComposerError::InvalidDraftIndex`] when `base_index` is out
    /// of range; the composer state is left unchanged.
    pub fn set_base_index(&mut self, base_index: usize) -> Result<(), ComposerError> {
        if base_index >= self.drafts.len() {
            return Err(ComposerError::InvalidDraftIndex(base_index));
        }
        self.base_index = base_index;
        self.slots = build_slots(&self.drafts, base_index);
        self.saved_receipt = None;
        Ok(())
    }

    /// Current aligned composer slots, in document order.
    pub fn slots(&self) -> &[ComposerSlot] {
        &self.slots
    }

    /// Update the selection of one slot and invalidate any previously recorded
    /// saved merge receipt.
    ///
    /// # Errors
    ///
    /// Returns [`ComposerError::InvalidSlotIndex`] for an out-of-range slot
    /// and [`ComposerError::InvalidDraftIndex`] when a selected draft index is
    /// out of range or contributes no paragraph to that slot.
    pub fn select_slot(
        &mut self,
        slot_index: usize,
        selection: SlotSelection,
    ) -> Result<(), ComposerError> {
        let slot = self
            .slots
            .get(slot_index)
            .ok_or(ComposerError::InvalidSlotIndex(slot_index))?;
        match &selection {
            SlotSelection::UseDraft(draft_index) => validate_slot_draft(slot, *draft_index)?,
            SlotSelection::KeepMultiple(indices) => {
                for &draft_index in indices {
                    validate_slot_draft(slot, draft_index)?;
                }
            }
            SlotSelection::Omit => {}
        }
        self.slots[slot_index].selection = selection;
        self.saved_receipt = None;
        Ok(())
    }

    /// Build the [`GroupMember`] list for delegation to
    /// [`crate::ai_draft_groups`].
    fn group_members(&self) -> Vec<GroupMember> {
        self.drafts
            .iter()
            .map(|draft| {
                GroupMember::new(
                    DraftVariant::new(draft.label.clone(), draft.bytes.clone()),
                    ContentDialect::Text,
                )
            })
            .collect()
    }

    /// Run [`crate::ai_draft_groups::group_drafts`] over all drafts against
    /// the active baseline using typography normalization defaults.
    pub fn group_report(&self) -> GroupReport {
        group_drafts(&self.group_members(), self.base_index, &composer_rules())
    }

    /// Run [`crate::ai_draft_groups::assess_removals`] over all drafts against
    /// the active baseline, enforcing head/middle/tail unique-paragraph
    /// protection and combined multi-draft removal protection.
    ///
    /// When `remove_indices` is non-empty, a **direct N-draft assessment** is
    /// computed over the exact requested set via
    /// [`crate::ai_draft_groups::assess_removal_set`] (covering 3+ draft sets
    /// as well as singles and pairs). Out-of-range requests yield an empty
    /// `assessments` list. An empty slice returns every single and pair
    /// assessment. `unique_units` and `coverage_gaps` remain group-wide.
    pub fn removal_safety_check(&self, remove_indices: &[usize]) -> RemovalReport {
        let members = self.group_members();
        let rules = composer_rules();
        let mut report = assess_removals(&members, self.base_index, &rules);
        if !remove_indices.is_empty() {
            report.assessments =
                match assess_removal_set(&members, self.base_index, remove_indices, &rules) {
                    Some(assessment) => vec![assessment],
                    None => Vec::new(),
                };
        }
        report
    }

    /// Re-read every source draft from disk and verify its raw-byte
    /// [`ContentRevision`] still matches the snapshot loaded in this composer.
    ///
    /// # Errors
    ///
    /// Returns [`ComposerError::StaleSource`] if any draft is missing,
    /// unreadable, or modified since the composer was constructed.
    pub fn verify_sources_fresh(&self) -> Result<(), ComposerError> {
        for draft in &self.drafts {
            let path = Path::new(&draft.display_path);
            let actual = fs::read(path)
                .ok()
                .map(|bytes| ContentRevision::of_bytes(&bytes));
            if actual.as_ref() != Some(&draft.revision) {
                return Err(ComposerError::StaleSource {
                    path: draft.display_path.clone(),
                    expected: draft.revision.clone(),
                    actual,
                });
            }
        }
        Ok(())
    }

    /// Strictly verify whether removing `remove_indices` is safe (fail-closed).
    ///
    /// This method **never** falls through to `Ok` when an assessment is
    /// missing, out of range, stale, or involves unverified Office/PDF
    /// structures.
    ///
    /// * When `live_recheck` is `true`, every source draft is re-read from disk
    ///   and must still match its captured [`ContentRevision`].
    /// * When `saved_receipt` is `Some(receipt)`, the receipt must be read-back
    ///   verified and match the active baseline index, source revisions, and
    ///   [`Self::composition_revision`]. With `live_recheck == true`, the saved
    ///   merged file is also re-read and verified against
    ///   `receipt.written_revision`. The merged output is then included as a
    ///   survivor in [`assess_removal_set`] so unmerged rewrites or unique
    ///   paragraphs still block deletion.
    /// * When `saved_receipt` is `None`, [`assess_removal_set`] directly
    ///   evaluates `remove_indices` against the surviving drafts.
    ///
    /// # Errors
    ///
    /// Returns [`ComposerError::StaleSource`],
    /// [`ComposerError::StaleSavedReceipt`], or
    /// [`ComposerError::RemovalBlocked`].
    pub fn verify_removal_allowed(
        &self,
        remove_indices: &[usize],
        saved_receipt: Option<&SavedMergeReceipt>,
        live_recheck: bool,
    ) -> Result<RemovalAssessment, ComposerError> {
        let mut requested: Vec<usize> = remove_indices.to_vec();
        requested.sort_unstable();
        requested.dedup();
        if requested.is_empty() {
            return Err(ComposerError::RemovalBlocked(
                "no removal candidates specified".to_string(),
            ));
        }
        if requested.iter().any(|&idx| idx >= self.drafts.len()) {
            return Err(ComposerError::RemovalBlocked(format!(
                "requested removal indices {requested:?} are out of range for {} drafts",
                self.drafts.len()
            )));
        }

        if live_recheck {
            self.verify_sources_fresh()?;
        }

        let rules = composer_rules();
        let mut members = self.group_members();

        let assessment = if let Some(receipt) = saved_receipt {
            self.validate_receipt_binding(receipt)?;
            let merged_bytes = if live_recheck {
                let path = Path::new(&receipt.output_path);
                let disk = fs::read(path).map_err(|error| {
                    ComposerError::StaleSavedReceipt(format!(
                        "saved merged file `{}` could not be re-read: {error}",
                        receipt.output_path
                    ))
                })?;
                if disk.is_empty() {
                    return Err(ComposerError::StaleSavedReceipt(
                        "saved merged file on disk is empty".to_string(),
                    ));
                }
                let actual_rev = ContentRevision::of_bytes(&disk);
                if actual_rev != receipt.written_revision {
                    return Err(ComposerError::StaleSavedReceipt(format!(
                        "saved merged file digest changed on disk (expected {}, got {})",
                        receipt.written_revision.0, actual_rev.0
                    )));
                }
                disk
            } else {
                let preview = self.build_preview();
                let preview_bytes = preview.merged_text.into_bytes();
                if ContentRevision::of_bytes(&preview_bytes) != receipt.written_revision {
                    return Err(ComposerError::StaleSavedReceipt(
                        "saved merged file digest does not match current preview bytes".to_string(),
                    ));
                }
                preview_bytes
            };
            let survivor_idx = members.len();
            members.push(GroupMember::new(
                DraftVariant::new(receipt.output_path.clone(), merged_bytes),
                ContentDialect::Text,
            ));
            assess_removal_set(&members, survivor_idx, &requested, &rules).ok_or_else(|| {
                ComposerError::RemovalBlocked(
                    "direct N-draft removal assessment could not be computed".to_string(),
                )
            })?
        } else {
            assess_removal_set(&members, self.base_index, &requested, &rules).ok_or_else(|| {
                ComposerError::RemovalBlocked(
                    "direct N-draft removal assessment could not be computed".to_string(),
                )
            })?
        };

        // Block automated removal of non-byte-identical Office/PDF drafts that
        // carry structural risk flags (embedded media, drawings, charts,
        // macros, formulas, unextractable PDF pages, or partial parses).
        let surviving_revs: BTreeSet<&ContentRevision> = self
            .drafts
            .iter()
            .enumerate()
            .filter(|(idx, _)| !requested.contains(idx))
            .map(|(_, d)| &d.revision)
            .collect();
        for &idx in &requested {
            let draft = &self.drafts[idx];
            if draft.structural_flags.doc_kind != "none"
                && !surviving_revs.contains(&draft.revision)
            {
                let kind = &draft.structural_flags.doc_kind;
                if draft.structural_flags.requires_manual_review()
                    || matches!(kind.as_str(), "docx" | "pptx" | "xlsm" | "pdf")
                {
                    return Err(ComposerError::RemovalBlocked(format!(
                        "draft `{}` ({kind}) is not byte-identical to a surviving draft and requires manual review",
                        draft.label
                    )));
                }
            }
        }

        let surviving_line_keys: BTreeSet<String> = members
            .iter()
            .enumerate()
            .filter(|(idx, _)| !requested.contains(idx))
            .flat_map(|(_, member)| {
                String::from_utf8_lossy(&member.draft.bytes)
                    .lines()
                    .filter(|line| !line.trim().is_empty())
                    .map(|line| line.to_owned())
                    .collect::<Vec<String>>()
            })
            .map(|line| normalized_key(line.as_bytes(), &rules))
            .filter(|key| !key.is_empty())
            .collect();
        for slot in &self.slots {
            if slot.kind != ComposerSlotKind::SubstantiveRewrite {
                continue;
            }
            for &idx in &requested {
                if let Some(opt) = slot.options.iter().find(|opt| opt.draft_index == idx) {
                    let key = normalized_key(opt.text.as_bytes(), &rules);
                    if !surviving_line_keys.contains(&key) {
                        return Err(ComposerError::RemovalBlocked(format!(
                            "draft `{}` has unmerged substantive rewrite at slot {} (`{}`) not preserved in surviving drafts or merged output",
                            self.drafts[idx].label, slot.slot_index, opt.text
                        )));
                    }
                }
            }
        }

        match &assessment.decision {
            RemovalDecision::Allowed => Ok(assessment),
            RemovalDecision::Blocked(reason) => Err(ComposerError::RemovalBlocked(format!(
                "removing drafts {:?} would drop {} unique unit(s) or hit {} coverage gap(s)",
                assessment.removed_indices,
                reason.lost_units.len(),
                reason.coverage_gaps.len()
            ))),
        }
    }

    /// Build the composed preview from the active slot selections without
    /// writing anything.
    ///
    /// Selected paragraphs are emitted in slot order separated by `\n\n`;
    /// `KeepMultiple` selections deduplicate paragraphs whose typography-
    /// normalized text is byte-identical. Each emitted paragraph produces one
    /// [`ParagraphProvenance`] record. Every unique-paragraph slot whose
    /// owning paragraph is excluded from the output increments
    /// `unmerged_unique_count` and adds a warning.
    pub fn build_preview(&self) -> ComposedDraftPreview {
        let rules = composer_rules();
        let mut paragraphs: Vec<&str> = Vec::new();
        let mut provenance: Vec<ParagraphProvenance> = Vec::new();
        let mut unmerged_unique_count = 0usize;
        let mut warnings: Vec<String> = Vec::new();
        let mut unmerged_rewrite_count = 0usize;
        let mut unconfirmed_rewrite_slots: Vec<usize> = Vec::new();
        let mut rewrite_warnings: Vec<String> = Vec::new();

        for slot in &self.slots {
            let selected = selected_options(slot, &rules);
            if let ComposerSlotKind::UniqueParagraph {
                owner_drafts,
                position_band,
            } = &slot.kind
            {
                let included = selected
                    .iter()
                    .any(|option| owner_drafts.contains(&option.draft_index));
                if !included {
                    unmerged_unique_count += 1;
                    let owner_labels: Vec<String> = owner_drafts
                        .iter()
                        .map(|&index| {
                            let label = self
                                .drafts
                                .get(index)
                                .map_or("unknown", |draft| draft.label.as_str());
                            format!("{index} `{label}`")
                        })
                        .collect();
                    let text = slot
                        .options
                        .first()
                        .map_or("", |option| option.text.as_str());
                    warnings.push(format!(
                        "unique paragraph at slot {} ({}) owned by draft(s) {} is not included in the composed output: `{text}`",
                        slot.slot_index,
                        position_band_name(*position_band),
                        owner_labels.join(", ")
                    ));
                }
            }
            if slot.kind == ComposerSlotKind::SubstantiveRewrite {
                let selected_keys: BTreeSet<String> = selected
                    .iter()
                    .map(|option| normalized_key(option.text.as_bytes(), &rules))
                    .collect();
                let mut omitted_keys: BTreeSet<String> = BTreeSet::new();
                let mut omitted_draft_indices: BTreeSet<usize> = BTreeSet::new();
                let mut omitted_descriptions: Vec<String> = Vec::new();
                for option in &slot.options {
                    let key = normalized_key(option.text.as_bytes(), &rules);
                    if selected.is_empty() || !selected_keys.contains(&key) {
                        if omitted_keys.insert(key) {
                            omitted_draft_indices.insert(option.draft_index);
                            let label = self
                                .drafts
                                .get(option.draft_index)
                                .map_or("unknown", |draft| draft.label.as_str());
                            omitted_descriptions.push(format!(
                                "draft {} `{label}`: `{}`",
                                option.draft_index, option.text
                            ));
                        }
                    }
                }
                if !omitted_descriptions.is_empty() || selected.is_empty() {
                    unmerged_rewrite_count += 1;
                    unconfirmed_rewrite_slots.push(slot.slot_index);
                    let draft_list: Vec<String> = omitted_draft_indices
                        .iter()
                        .map(|index| index.to_string())
                        .collect();
                    rewrite_warnings.push(format!(
                        "substantive rewrite at slot {} omits alternative content from draft(s) {}: {}",
                        slot.slot_index,
                        draft_list.join(", "),
                        omitted_descriptions.join("; ")
                    ));
                }
            }
            for option in selected {
                let Some(draft) = self.drafts.get(option.draft_index) else {
                    continue;
                };
                let output_paragraph_index = provenance.len();
                paragraphs.push(option.text.as_str());
                provenance.push(ParagraphProvenance {
                    output_paragraph_index,
                    source_draft_index: option.draft_index,
                    source_path: draft.display_path.clone(),
                    source_revision: draft.revision.clone(),
                    source_line_start_1based: option.line_start_1based,
                    text: option.text.clone(),
                });
            }
        }

        ComposedDraftPreview {
            schema_version: MULTI_DRAFT_COMPOSER_SCHEMA_VERSION.to_string(),
            base_draft_index: self.base_index,
            merged_text: paragraphs.join("\n\n"),
            provenance,
            unmerged_unique_count,
            warnings,
            unmerged_rewrite_count,
            unconfirmed_rewrite_slots,
            rewrite_warnings,
        }
    }

    /// Atomically write the composed preview to a brand-new file and verify
    /// the bytes read back from disk with an exact comparison.
    ///
    /// Refuses with [`ComposerError::RefusedOverwriteSource`] when
    /// `target_path` resolves to any source draft path, and with
    /// [`ComposerError::RefusedOverwriteExisting`] when any file or symlink
    /// already exists at `target_path`. The preview bytes are written to a
    /// sibling `.tmp` file, renamed onto `target_path`, re-read, and compared
    /// byte-for-byte with [`crate::compare`] in `exact` inline mode before
    /// [`SavedMergeReceipt`] is returned.
    ///
    /// # Errors
    ///
    /// Returns [`ComposerError::RefusedOverwriteSource`],
    /// [`ComposerError::RefusedOverwriteExisting`],
    /// [`ComposerError::UnconfirmedSubstantiveRewrites`], [`ComposerError::Io`]
    /// or [`ComposerError::VerificationMismatch`].
    pub fn save_as_new_file(&self, target_path: &Path) -> Result<SavedMergeReceipt, ComposerError> {
        self.save_as_new_file_inner(target_path, false, false)
    }

    /// Atomically write the composed preview to a brand-new file and verify
    /// the bytes read back from disk with an exact comparison, honoring an
    /// explicit historical-snapshot policy.
    ///
    /// When `allow_historical_sources` is `false` and the composer was loaded
    /// from files, source drafts must still match disk before the preview is
    /// built and again after the temporary file is written. When `true`, the
    /// loaded snapshot bytes are saved without requiring sources to match disk.
    ///
    /// # Errors
    ///
    /// Returns [`ComposerError::RefusedOverwriteSource`],
    /// [`ComposerError::RefusedOverwriteExisting`],
    /// [`ComposerError::UnconfirmedSubstantiveRewrites`],
    /// [`ComposerError::StaleSource`], [`ComposerError::Io`] or
    /// [`ComposerError::VerificationMismatch`].
    pub fn save_as_new_file_with_policy(
        &self,
        target_path: &Path,
        allow_historical_sources: bool,
    ) -> Result<SavedMergeReceipt, ComposerError> {
        self.save_as_new_file_inner(target_path, allow_historical_sources, false)
    }

    /// Save a brand-new composed file, refusing when substantive rewrite
    /// slots have unmerged alternatives unless the caller explicitly
    /// acknowledges them.
    ///
    /// # Errors
    ///
    /// Returns [`ComposerError::UnconfirmedSubstantiveRewrites`] without
    /// writing anything when unconfirmed substantive rewrites exist and
    /// `acknowledge_substantive_rewrites` is false. Otherwise returns the
    /// same errors as [`Self::save_as_new_file_with_policy`].
    pub fn save_as_new_file_guarded(
        &self,
        target_path: &Path,
        allow_historical_sources: bool,
        acknowledge_substantive_rewrites: bool,
    ) -> Result<SavedMergeReceipt, ComposerError> {
        self.save_as_new_file_inner(
            target_path,
            allow_historical_sources,
            acknowledge_substantive_rewrites,
        )
    }

    fn save_as_new_file_inner(
        &self,
        target_path: &Path,
        allow_historical_sources: bool,
        acknowledge_substantive_rewrites: bool,
    ) -> Result<SavedMergeReceipt, ComposerError> {
        let target_normalized = normalize_for_compare(target_path);
        if self
            .drafts
            .iter()
            .any(|draft| same_normalized_path(&draft.normalized_path, &target_normalized))
        {
            return Err(ComposerError::RefusedOverwriteSource(
                target_path.to_path_buf(),
            ));
        }
        if fs::symlink_metadata(target_path).is_ok() {
            return Err(ComposerError::RefusedOverwriteExisting(
                target_path.to_path_buf(),
            ));
        }
        if self.file_backed && !allow_historical_sources {
            self.verify_sources_fresh()?;
        }

        let preview = self.build_preview();
        if preview.merged_text.trim().is_empty() {
            return Err(ComposerError::VerificationMismatch(
                "merged preview is empty or whitespace-only".to_string(),
            ));
        }
        if preview.unmerged_rewrite_count > 0 && !acknowledge_substantive_rewrites {
            return Err(ComposerError::UnconfirmedSubstantiveRewrites {
                count: preview.unmerged_rewrite_count,
                slot_indices: preview.unconfirmed_rewrite_slots,
            });
        }

        if let Some(parent) = target_path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty() && !parent.exists())
        {
            fs::create_dir_all(parent).map_err(|error| {
                ComposerError::Io(format!(
                    "create target parent {}: {error}",
                    parent.display()
                ))
            })?;
        }

        let file_name = target_path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| "composed-draft.md".to_string());
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |duration| duration.as_nanos());
        static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = target_path.with_file_name(format!(
            ".{file_name}.{}.{unique}.{seq}.diffspan-composer.tmp",
            std::process::id()
        ));
        let mut tmp_file = match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
        {
            Ok(file) => file,
            Err(error) => {
                let _ = fs::remove_file(&tmp_path);
                return Err(ComposerError::Io(format!(
                    "create temporary file {}: {error}",
                    tmp_path.display()
                )));
            }
        };
        if let Err(error) = tmp_file
            .write_all(preview.merged_text.as_bytes())
            .and_then(|_| tmp_file.sync_all())
        {
            drop(tmp_file);
            let _ = fs::remove_file(&tmp_path);
            return Err(ComposerError::Io(format!(
                "write temporary file {}: {error}",
                tmp_path.display()
            )));
        }
        drop(tmp_file);

        if self.file_backed && !allow_historical_sources {
            if let Err(error) = self.verify_sources_fresh() {
                let _ = fs::remove_file(&tmp_path);
                return Err(error);
            }
        }

        match fs::hard_link(&tmp_path, target_path) {
            Ok(()) => {
                let _ = fs::remove_file(&tmp_path);
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                let _ = fs::remove_file(&tmp_path);
                return Err(ComposerError::RefusedOverwriteExisting(
                    target_path.to_path_buf(),
                ));
            }
            Err(_) => {
                let _ = fs::remove_file(&tmp_path);
                let mut dest = match fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(target_path)
                {
                    Ok(file) => file,
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                        return Err(ComposerError::RefusedOverwriteExisting(
                            target_path.to_path_buf(),
                        ));
                    }
                    Err(error) => {
                        return Err(ComposerError::Io(format!(
                            "create target {}: {error}",
                            target_path.display()
                        )));
                    }
                };
                if let Err(error) = dest
                    .write_all(preview.merged_text.as_bytes())
                    .and_then(|_| dest.sync_all())
                {
                    drop(dest);
                    let _ = fs::remove_file(target_path);
                    return Err(ComposerError::Io(format!(
                        "write target {}: {error}",
                        target_path.display()
                    )));
                }
                drop(dest);
            }
        }

        let readback = match fs::read(target_path) {
            Ok(bytes) => bytes,
            Err(error) => {
                let _ = fs::remove_file(target_path);
                return Err(ComposerError::Io(format!(
                    "read back {}: {error}",
                    target_path.display()
                )));
            }
        };
        if let Err(error) = verify_readback(preview.merged_text.as_bytes(), &readback) {
            let _ = fs::remove_file(target_path);
            return Err(error);
        }
        Ok(SavedMergeReceipt {
            schema_version: MULTI_DRAFT_COMPOSER_SCHEMA_VERSION.to_string(),
            output_path: target_path.to_string_lossy().into_owned(),
            bytes_written: readback.len(),
            written_revision: ContentRevision::of_bytes(&readback),
            readback_verified: true,
            provenance_count: preview.provenance.len(),
            composition_revision: Some(self.composition_revision()),
            source_revisions: self.source_revisions(),
            base_draft_index: self.base_index,
            historical_snapshot: allow_historical_sources,
        })
    }

    /// Save the composed preview atomically via [`Self::save_as_new_file`] and
    /// record the verified receipt inside `self` so subsequent base or slot
    /// changes invalidate it automatically.
    ///
    /// # Errors
    ///
    /// Propagates any error returned by [`Self::save_as_new_file`].
    pub fn save_as_new_file_and_record(
        &mut self,
        target_path: &Path,
    ) -> Result<SavedMergeReceipt, ComposerError> {
        self.save_as_new_file_and_record_with_policy(target_path, false)
    }

    /// Save the composed preview atomically via
    /// [`Self::save_as_new_file_with_policy`] and record the verified receipt
    /// inside `self` so subsequent base or slot changes invalidate it.
    ///
    /// # Errors
    ///
    /// Propagates any error returned by [`Self::save_as_new_file_with_policy`].
    pub fn save_as_new_file_and_record_with_policy(
        &mut self,
        target_path: &Path,
        allow_historical_sources: bool,
    ) -> Result<SavedMergeReceipt, ComposerError> {
        let receipt =
            self.save_as_new_file_with_policy(target_path, allow_historical_sources)?;
        self.saved_receipt = Some(receipt.clone());
        Ok(receipt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lcs_matches_aligns_hundreds_of_paragraph_keys_via_imara_diff() {
        let left: Vec<String> = (0..400).map(|index| format!("anchor-{index}")).collect();
        let mut right = left.clone();
        right.insert(150, "inserted-1".to_string());
        right.remove(300);
        right[20] = "rewritten-20".to_string();

        let started = std::time::Instant::now();
        let matches = lcs_matches(&left, &right);
        let elapsed = started.elapsed();
        assert!(
            elapsed < std::time::Duration::from_secs(5),
            "400-anchor alignment should complete quickly, took {elapsed:?}"
        );

        assert_eq!(matches.len(), 398);
        assert!(matches
            .windows(2)
            .all(|pair| pair[0].0 < pair[1].0 && pair[0].1 < pair[1].1));
        for (left_index, right_index) in &matches {
            assert_eq!(left[*left_index], right[*right_index]);
        }
        assert!(!matches.iter().any(|(left_index, _)| *left_index == 20));
        assert!(!matches.iter().any(|(left_index, _)| *left_index == 299));
    }

    #[test]
    fn lcs_matches_handles_empty_and_disjoint_sequences() {
        assert!(lcs_matches(&[], &["a".to_string()]).is_empty());
        assert!(lcs_matches(&["a".to_string()], &[]).is_empty());
        assert!(lcs_matches(
            &["a".to_string(), "b".to_string()],
            &["c".to_string(), "d".to_string()]
        )
        .is_empty());
        assert_eq!(
            lcs_matches(
                &["a".to_string(), "b".to_string()],
                &["a".to_string(), "b".to_string()]
            ),
            vec![(0, 0), (1, 1)]
        );
    }

    struct TestTempDir(PathBuf);

    impl TestTempDir {
        fn new(label: &str) -> Self {
            let unique = format!(
                "diff-sdk-composer-{label}-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |d| d.as_nanos())
            );
            let dir = std::env::temp_dir().join(unique);
            fs::create_dir_all(&dir).expect("create temp dir");
            Self(dir)
        }

        fn join(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }

    impl Drop for TestTempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn merge01_four_drafts_distinct_unsaved_rewrites_denies_cleanup() {
        let temp = TestTempDir::new("merge01");
        let contents = [
            "Header\n\nClause rewrite alpha.\n\nFooter\n",
            "Header\n\nClause rewrite beta.\n\nFooter\n",
            "Header\n\nClause rewrite gamma.\n\nFooter\n",
            "Header\n\nClause rewrite delta.\n\nFooter\n",
        ];
        let mut paths = Vec::new();
        for (i, content) in contents.iter().enumerate() {
            let p = temp.join(&format!("draft-{i}.md"));
            fs::write(&p, content.as_bytes()).expect("write draft");
            paths.push(p);
        }

        let composer = MultiDraftComposer::from_files_with_base(&paths, Some(&paths[2]))
            .expect("composer loads with explicit base path");
        assert_eq!(composer.base_index(), 2);

        let others = vec![0usize, 1, 3];
        let report = composer.removal_safety_check(&others);
        assert_eq!(
            report.assessments.len(),
            1,
            "direct 3-draft assessment must never be missing"
        );
        assert_eq!(report.assessments[0].removed_indices, others);
        assert!(!report.assessments[0].decision.is_allowed());

        let err = composer
            .verify_removal_allowed(&others, None, true)
            .expect_err("cleanup of three unsaved rewrite drafts must be denied");
        assert!(
            matches!(err, ComposerError::RemovalBlocked(_)),
            "got {err:?}"
        );
    }

    #[test]
    fn merge02_changing_composition_or_base_invalidates_saved_receipt() {
        let temp = TestTempDir::new("merge02");
        let p0 = temp.join("v1.md");
        let p1 = temp.join("v2.md");
        let p2 = temp.join("v3.md");
        fs::write(&p0, b"Title\n\nBody A\n").expect("write v1");
        fs::write(&p1, b"Title\n\nBody B\n").expect("write v2");
        fs::write(&p2, b"Title\n\nBody A\n\nTail C\n").expect("write v3");

        let mut composer = MultiDraftComposer::from_files_with_base(
            &[p0.clone(), p1.clone(), p2.clone()],
            Some(&p0),
        )
        .expect("composer loads");
        // Keep all options so merged output covers all 3 drafts.
        composer
            .select_slot(1, SlotSelection::KeepMultiple(vec![0, 1]))
            .expect("keep both body rewrites");
        composer
            .select_slot(2, SlotSelection::UseDraft(2))
            .expect("keep tail C");
        let merged_path = temp.join("merged.md");
        let receipt = composer
            .save_as_new_file_and_record(&merged_path)
            .expect("save and record merged file");
        assert!(composer.saved_receipt().is_some());
        assert_eq!(receipt.base_draft_index, 0);
        assert_eq!(
            receipt.composition_revision,
            Some(composer.composition_revision())
        );

        // Fresh matching receipt allows removing the redundant drafts.
        composer
            .verify_removal_allowed(&[1, 2], Some(&receipt), true)
            .expect("verified receipt covering all content allows cleanup");

        // Changing a paragraph selection invalidates the recorded receipt.
        composer
            .select_slot(2, SlotSelection::Omit)
            .expect("change tail selection");
        assert!(composer.saved_receipt().is_none());
        let stale_sel_err = composer
            .verify_removal_allowed(&[1, 2], Some(&receipt), true)
            .expect_err("stale receipt after selection change must fail");
        assert!(
            matches!(stale_sel_err, ComposerError::StaleSavedReceipt(_)),
            "got {stale_sel_err:?}"
        );

        // Changing base draft also invalidates a freshly saved receipt.
        let merged_path_2 = temp.join("merged-2.md");
        let receipt_2 = composer
            .save_as_new_file_and_record(&merged_path_2)
            .expect("save second merged file");
        assert!(composer.saved_receipt().is_some());
        composer.set_base_index(1).expect("switch base");
        assert!(composer.saved_receipt().is_none());
        let stale_base_err = composer
            .verify_removal_allowed(&[0, 2], Some(&receipt_2), true)
            .expect_err("stale receipt after base change must fail");
        assert!(
            matches!(stale_base_err, ComposerError::StaleSavedReceipt(_)),
            "got {stale_base_err:?}"
        );

        // Tampering with the saved merged output on disk fails digest check.
        let merged_path_3 = temp.join("merged-3.md");
        composer
            .select_slot(1, SlotSelection::KeepMultiple(vec![0, 1]))
            .expect("keep both body rewrites after base switch");
        let receipt_3 = composer
            .save_as_new_file_and_record(&merged_path_3)
            .expect("save third merged file");
        fs::write(&merged_path_3, b"corrupted on disk\n").expect("tamper merged file");
        let tamper_err = composer
            .verify_removal_allowed(&[0, 2], Some(&receipt_3), true)
            .expect_err("tampered saved output must fail digest check");
        assert!(
            matches!(tamper_err, ComposerError::StaleSavedReceipt(_)),
            "got {tamper_err:?}"
        );
    }

    #[test]
    fn merge03_modified_source_after_preview_requires_fresh_verification() {
        let temp = TestTempDir::new("merge03");
        let p0 = temp.join("base.md");
        let p1 = temp.join("copy.md");
        fs::write(&p0, b"Title\n\nShared paragraph.\n").expect("write base");
        fs::write(&p1, b"Title\n\nShared paragraph.\n").expect("write copy");

        let composer = MultiDraftComposer::from_files(&[p0.clone(), p1.clone()])
            .expect("composer loads identical drafts");
        // Before any edit, removing draft 1 passes live verification.
        composer
            .verify_removal_allowed(&[1], None, true)
            .expect("identical draft removable before edit");

        // Modify draft 1 on disk after preview was built.
        fs::write(&p1, b"Title\n\nShared paragraph.\n\nNew unsaved clause.\n")
            .expect("modify draft 1");
        let err = composer
            .verify_removal_allowed(&[1], None, true)
            .expect_err("modified source after preview must require fresh verification");
        assert!(
            matches!(err, ComposerError::StaleSource { .. }),
            "got {err:?}"
        );
    }

    #[test]
    fn e1a_normal_save_as_and_historical_snapshot_policy() {
        let temp = TestTempDir::new("e1a_policy");
        let p0 = temp.join("base.md");
        let p1 = temp.join("copy.md");
        fs::write(&p0, b"Title\n\nShared paragraph.\n").expect("write base");
        fs::write(&p1, b"Title\n\nShared paragraph.\n").expect("write copy");

        let composer = MultiDraftComposer::from_files(&[p0.clone(), p1.clone()])
            .expect("composer loads drafts");

        let normal_target = temp.join("normal-output.md");
        let normal_receipt = composer
            .save_as_new_file(&normal_target)
            .expect("normal save succeeds");
        assert!(
            !normal_receipt.historical_snapshot,
            "normal save must not record a historical snapshot"
        );
        assert!(normal_target.exists(), "normal save must create the target");
        let normal_bytes = fs::read(&normal_target).expect("read normal output");
        assert!(
            String::from_utf8_lossy(&normal_bytes).contains("Shared paragraph."),
            "normal output must contain the composed paragraph"
        );

        // Modify a source on disk after the composer loaded its snapshot.
        fs::write(&p1, b"Title\n\nChanged paragraph.\n").expect("modify draft 1");

        let stale_target = temp.join("stale-output.md");
        let stale_err = composer
            .save_as_new_file(&stale_target)
            .expect_err("modified source must block a normal save");
        assert!(
            matches!(stale_err, ComposerError::StaleSource { .. }),
            "got {stale_err:?}"
        );
        assert!(
            !stale_target.exists(),
            "failed normal save must not create the target"
        );

        let historical_target = temp.join("historical-output.md");
        let historical_receipt = composer
            .save_as_new_file_with_policy(&historical_target, true)
            .expect("historical policy allows save");
        assert!(
            historical_receipt.historical_snapshot,
            "historical save must be recorded in the receipt"
        );
        assert_eq!(
            historical_receipt.source_revisions, normal_receipt.source_revisions,
            "historical save must retain the original source revisions"
        );
        let historical_bytes =
            fs::read(&historical_target).expect("read historical output");
        assert_eq!(
            historical_bytes, normal_bytes,
            "historical save must write the loaded snapshot content"
        );
        let historical_text = String::from_utf8_lossy(&historical_bytes);
        assert!(historical_text.contains("Shared paragraph."));
        assert!(!historical_text.contains("Changed paragraph."));
    }

    #[test]
    fn e1a_empty_preview_and_existing_target_rejected() {
        let temp = TestTempDir::new("e1a_reject");
        let empty_base = temp.join("empty-base.md");
        let empty_copy = temp.join("empty-copy.md");
        fs::write(&empty_base, b"   \n\n\t\n").expect("write blank base");
        fs::write(&empty_copy, b"   \n\n\t\n").expect("write blank copy");

        let empty_composer =
            MultiDraftComposer::from_files(&[empty_base.clone(), empty_copy.clone()])
                .expect("composer loads blank drafts");
        let empty_target = temp.join("empty-output.md");
        let empty_err = empty_composer
            .save_as_new_file(&empty_target)
            .expect_err("empty preview must be rejected");
        assert!(
            matches!(empty_err, ComposerError::VerificationMismatch(_)),
            "got {empty_err:?}"
        );
        assert!(
            !empty_target.exists(),
            "rejected empty preview must not create a file"
        );

        let p0 = temp.join("base.md");
        let p1 = temp.join("copy.md");
        fs::write(&p0, b"Title\n\nShared paragraph.\n").expect("write base");
        fs::write(&p1, b"Title\n\nShared paragraph.\n").expect("write copy");
        let composer =
            MultiDraftComposer::from_files(&[p0, p1]).expect("composer loads drafts");

        let existing_target = temp.join("existing.md");
        let existing_bytes = b"keep these exact bytes\n";
        fs::write(&existing_target, existing_bytes).expect("write existing target");
        let existing_err = composer
            .save_as_new_file(&existing_target)
            .expect_err("existing target must be refused");
        assert!(
            matches!(existing_err, ComposerError::RefusedOverwriteExisting(_)),
            "got {existing_err:?}"
        );
        assert_eq!(
            fs::read(&existing_target)
                .expect("read existing target")
                .as_slice(),
            existing_bytes.as_slice(),
            "existing target bytes must remain untouched"
        );
    }

    #[test]
    fn p3_1_substantive_rewrite_30_to_90_preview_guard_and_removal_gate() {
        let root = std::env::temp_dir().join(format!(
            "diff-sdk-p3-1-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        fs::create_dir_all(&root).expect("create temp dir");
        let p0 = root.join("v1.md");
        let p1 = root.join("v2.md");
        fs::write(&p0, "Header\n\nPrice: 30\n\nFooter\n").expect("write v1");
        fs::write(&p1, "Header\n\nPrice: 90\n\nFooter\n").expect("write v2");

        let mut composer = MultiDraftComposer::from_files(&[p0, p1]).expect("load");
        let preview = composer.build_preview();
        assert!(
            preview.unmerged_rewrite_count >= 1,
            "expected at least one unmerged substantive rewrite"
        );
        assert_eq!(preview.unconfirmed_rewrite_slots, vec![1]);
        assert!(!preview.rewrite_warnings.is_empty());
        assert!(!preview.all_warnings().is_empty());

        let target = root.join("merged.md");
        let guard_err = composer
            .save_as_new_file_guarded(&target, false, false)
            .expect_err("unacknowledged save must be refused");
        assert!(
            matches!(
                guard_err,
                ComposerError::UnconfirmedSubstantiveRewrites { count: 1, .. }
            ),
            "got {guard_err:?}"
        );
        assert!(!target.exists(), "refused save must not create target");

        let removal_err = composer
            .verify_removal_allowed(&[1], None, true)
            .expect_err("removal must be blocked while rewrite is unmerged");
        assert!(
            matches!(removal_err, ComposerError::RemovalBlocked(_)),
            "got {removal_err:?}"
        );

        let receipt = composer
            .save_as_new_file_guarded(&target, false, true)
            .expect("acknowledged save succeeds");
        assert!(receipt.readback_verified);
        assert!(target.exists());

        let removal_with_receipt_err = composer
            .verify_removal_allowed(&[1], Some(&receipt), true)
            .expect_err("merged output omitting rewritten text must not unlock removal");
        assert!(
            matches!(
                removal_with_receipt_err,
                ComposerError::RemovalBlocked(_)
            ),
            "got {removal_with_receipt_err:?}"
        );

        composer
            .select_slot(1, SlotSelection::KeepMultiple(vec![0, 1]))
            .expect("keep both");
        let both_preview = composer.build_preview();
        assert_eq!(both_preview.unmerged_rewrite_count, 0);
        assert!(both_preview.rewrite_warnings.is_empty());
        let both_target = root.join("merged-both.md");
        composer
            .save_as_new_file_guarded(&both_target, false, false)
            .expect("guarded save succeeds once both alternatives are kept");
        fs::remove_dir_all(&root).expect("cleanup temp dir");
    }

    #[test]
    fn p3_rework1_default_save_as_fail_closed_and_clean_display() {
        let root = std::env::temp_dir().join(format!(
            "diff-sdk-p3-rework1-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        fs::create_dir_all(&root).expect("create temp dir");
        let p0 = root.join("v1.md");
        let p1 = root.join("v2.md");
        fs::write(&p0, "Header\n\nPrice: 30\n\nFooter\n").expect("write v1");
        fs::write(&p1, "Header\n\nPrice: 90\n\nFooter\n").expect("write v2");

        let composer = MultiDraftComposer::from_files(&[p0, p1]).expect("load");
        let target_a = root.join("merged-a.md");
        let target_b = root.join("merged-b.md");

        let err_a = composer
            .save_as_new_file(&target_a)
            .expect_err("default save-as must fail closed");
        let display_a = err_a.to_string();
        match &err_a {
            ComposerError::UnconfirmedSubstantiveRewrites {
                count,
                slot_indices,
            } => {
                assert_eq!(*count, 1);
                assert_eq!(slot_indices, &vec![1]);
            }
            other => panic!("unexpected error: {other:?}"),
        }
        assert!(
            display_a.contains("slot(s): 1"),
            "display missing slot(s): {display_a}"
        );
        assert!(
            !display_a.contains('[') && !display_a.contains(']'),
            "display must not use debug brackets: {display_a}"
        );
        assert!(!target_a.exists(), "refused save must not create target");

        let err_b = composer
            .save_as_new_file_with_policy(&target_b, true)
            .expect_err("policy save-as must still fail closed");
        let display_b = err_b.to_string();
        match &err_b {
            ComposerError::UnconfirmedSubstantiveRewrites {
                count,
                slot_indices,
            } => {
                assert_eq!(*count, 1);
                assert_eq!(slot_indices, &vec![1]);
            }
            other => panic!("unexpected error: {other:?}"),
        }
        assert!(
            display_b.contains("slot(s): 1"),
            "display missing slot(s): {display_b}"
        );
        assert!(
            !display_b.contains('[') && !display_b.contains(']'),
            "display must not use debug brackets: {display_b}"
        );
        assert!(!target_b.exists(), "refused save must not create target");

        assert_eq!(
            ComposerError::UnconfirmedSubstantiveRewrites {
                count: 2,
                slot_indices: vec![1, 3],
            }
            .to_string(),
            "cannot save composed draft with unconfirmed substantive rewrites at slot(s): 1, 3"
        );

        fs::remove_dir_all(&root).expect("cleanup temp dir");
    }
}
