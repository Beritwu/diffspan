//! Draft content grouping and unique-content protection for review groups.
//!
//! A review group is a set of draft variants of one logical document. The
//! baseline draft is caller-specified and switchable; the remaining members
//! are compared against it — never against each other's file names — across
//! three independent dimensions, all executed through [`crate::compare`]:
//!
//! * **Exact byte identity** ([`ByteClassification`]): the raw byte layer of a
//!   completed kernel result.
//! * **Typography/formatting equivalence** ([`TypographyClassification`]):
//!   the semantic layer under a caller-configurable normalization rule set
//!   ([`NormalizationRules`]). Turning the rules off reclassifies
//!   formatting-equivalent drafts as different.
//! * **Substantive value/paragraph delta** ([`DeltaClassification`]): the
//!   located changes of a semantic comparison, counted as minor (rule-absorbed)
//!   versus major (substantive) deltas.
//!
//! Grouping is content-addressed ([`content_key`], [`normalized_key`]):
//! reordering input entries or renaming draft file names never changes which
//! drafts group together.
//!
//! The removal-eligibility half stays strictly separate from content
//! classification. [`assess_removals`] computes remaining coverage for each
//! single draft and every pair of drafts, pinpoints the unique paragraphs
//! (trailing and interior/head) and unique CSV fields/cells that removal
//! would drop, detects substantive rewrites and line order or multiplicity
//! loss, and flags unreadable/truncated (incomplete-coverage) inputs as
//! coverage gaps. Any removal that drops unique content — including any
//! combination of drafts whose combined removal drops unique content not
//! covered by any surviving draft — loses a substantive rewrite or line
//! order/multiplicity, or involves an unreadable or truncated input is
//! hard-blocked ([`RemovalDecision::Blocked`]).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::fts5_extract::{
    extract_office_structural_coverage_flags, extract_xlsx_cell_coverage_map,
};
pub use crate::fts5_extract::{OfficeStructuralCoverageFlags, SemanticCoverageClass};
use crate::{
    compare, ByteInput, BytesVerdict, CompareInput, CompareMode, CompareOutcome, CompareRequest,
    CompareResult, CoverageState, Importance, RunState, SdkRequest, SemanticVerdict, SourceInput,
    TextRules,
};

/// Version of the draft-groups report schema.
pub const DRAFT_GROUPS_SCHEMA_VERSION: &str = "diff-sdk/ai-draft-groups/1";

/// Version of the deterministic draft-digest scheme.
pub const DRAFT_DIGEST_ALGORITHM: &str = "fnv1a64";

/// Deterministic FNV-1a 64-bit offset basis.
const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;

/// FNV-1a 64-bit prime.
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Separator joining lines before hashing normalized content.
const NORMALIZED_LINE_SEPARATOR: u8 = 0x1f;

// ---------------------------------------------------------------------------
// Input types
// ---------------------------------------------------------------------------

/// One draft variant of a review group, supplied with raw bytes.
///
/// `name` is a caller label only; identity is content-addressed, so renaming
/// a draft never changes grouping or comparison outcomes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DraftVariant {
    /// Caller-supplied draft label (display-only; may be any file name).
    pub name: String,
    /// Raw draft content bytes.
    pub bytes: Vec<u8>,
}

impl DraftVariant {
    /// Build a draft variant from a label and raw bytes.
    pub fn new(name: impl Into<String>, bytes: Vec<u8>) -> Self {
        Self {
            name: name.into(),
            bytes,
        }
    }
}

/// Configurable typography/formatting normalization applied to both sides
/// before the semantic comparison runs.
///
/// Each toggle maps directly onto a `TextRules` switch of the comparison
/// kernel; the rule set is caller-configurable and can be switched off to
/// reclassify formatting-equivalent drafts as different.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizationRules {
    /// Disregard differences in letter case.
    pub ignore_case: bool,
    /// Disregard indentation before the first non-whitespace character.
    pub ignore_leading_whitespace: bool,
    /// Disregard how much whitespace separates non-whitespace runs.
    pub ignore_embedded_whitespace: bool,
    /// Disregard trailing whitespace at the end of each line.
    pub ignore_trailing_whitespace: bool,
    /// Disregard whitespace anywhere, overriding the positional toggles.
    pub ignore_all_whitespace: bool,
    /// Disregard which line-terminator style (LF, CRLF or CR) ends a line.
    pub ignore_line_endings: bool,
}

impl Default for NormalizationRules {
    /// Default rules: line endings ignored, every other toggle off. This is
    /// the strictest reading of "typography normalization off".
    fn default() -> Self {
        Self {
            ignore_case: false,
            ignore_leading_whitespace: false,
            ignore_embedded_whitespace: false,
            ignore_trailing_whitespace: false,
            ignore_all_whitespace: false,
            ignore_line_endings: true,
        }
    }
}

impl NormalizationRules {
    /// Build a rule set from individual toggles, in field order.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        ignore_case: bool,
        ignore_leading_whitespace: bool,
        ignore_embedded_whitespace: bool,
        ignore_trailing_whitespace: bool,
        ignore_all_whitespace: bool,
        ignore_line_endings: bool,
    ) -> Self {
        Self {
            ignore_case,
            ignore_leading_whitespace,
            ignore_embedded_whitespace,
            ignore_trailing_whitespace,
            ignore_all_whitespace,
            ignore_line_endings,
        }
    }

    /// Build a typography-focused rule set (indentation, trailing whitespace
    /// and line endings ignored) without collapsing all whitespace.
    pub fn typography_defaults() -> Self {
        Self {
            ignore_case: false,
            ignore_leading_whitespace: true,
            ignore_embedded_whitespace: false,
            ignore_trailing_whitespace: true,
            ignore_all_whitespace: false,
            ignore_line_endings: true,
        }
    }

    /// Whether every toggle except the line-ending switch is off.
    pub fn is_minimal(&self) -> bool {
        let &Self {
            ignore_case,
            ignore_leading_whitespace,
            ignore_embedded_whitespace,
            ignore_trailing_whitespace,
            ignore_all_whitespace,
            ignore_line_endings,
        } = self;
        !ignore_case
            && !ignore_leading_whitespace
            && !ignore_embedded_whitespace
            && !ignore_trailing_whitespace
            && !ignore_all_whitespace
            && ignore_line_endings
    }

    /// Map onto the kernel's [`TextRules`] for semantic comparisons.
    pub fn to_text_rules(&self) -> TextRules {
        TextRules {
            ignore_case: self.ignore_case,
            ignore_leading_whitespace: self.ignore_leading_whitespace,
            ignore_embedded_whitespace: self.ignore_embedded_whitespace,
            ignore_trailing_whitespace: self.ignore_trailing_whitespace,
            ignore_all_whitespace: self.ignore_all_whitespace,
            ignore_line_endings: self.ignore_line_endings,
            replacements: Vec::new(),
            algorithm: TextRules::default().algorithm,
        }
    }
}

/// How a draft's content is interpreted for delta counting and coverage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContentDialect {
    /// Plain-text or document dialect: paragraphs are lines, cells are none.
    Text,
    /// Comma-separated table dialect: trailing paragraphs are detected in
    /// addition to CSV fields/cells.
    Csv,
}

impl ContentDialect {
    /// Snake-case dialect name as used on the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            ContentDialect::Text => "text",
            ContentDialect::Csv => "csv",
        }
    }
}

/// One draft in a review group as supplied to [`group_drafts`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupMember {
    /// The draft variant whose bytes are grouped and compared.
    pub draft: DraftVariant,
    /// Content dialect used for delta counting and coverage analysis.
    pub dialect: ContentDialect,
}

impl GroupMember {
    /// Build a group member from a draft variant and dialect.
    pub fn new(draft: DraftVariant, dialect: ContentDialect) -> Self {
        Self { draft, dialect }
    }
}

// ---------------------------------------------------------------------------
// Digests and content keys
// ---------------------------------------------------------------------------

/// Compute the deterministic FNV-1a 64-bit digest of raw bytes.
///
/// The digest is content-addressed: it depends only on the bytes, never on a
/// draft name, so reordering or renaming drafts never changes grouping.
pub fn content_digest_bytes(bytes: &[u8]) -> u64 {
    let mut hash = FNV_OFFSET_BASIS;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

/// Compute the deterministic digest of a UTF-8 string.
pub fn content_digest_text(text: &str) -> u64 {
    content_digest_bytes(text.as_bytes())
}

/// Format a 64-bit digest as lower-case 16-digit hex.
pub fn format_digest_hex(digest: u64) -> String {
    let mut out = String::with_capacity(16);
    let _ = write!(&mut out, "{digest:016x}");
    out
}

/// Canonical grouping key of one draft's raw bytes.
///
/// Two drafts group together under exact byte identity exactly when their
/// keys match; names and input order never participate.
pub fn content_key(bytes: &[u8]) -> String {
    format_digest_hex(content_digest_bytes(bytes))
}

/// Canonical grouping key of one draft's content under the typography
/// normalization rules.
///
/// The key hashes the content after the same normalization the semantic
/// comparison applies, so two drafts that differ only in the toggled
/// typography dimensions share this key and group together. Switching the
/// rules off changes the key and reclassifies them as different.
pub fn normalized_key(bytes: &[u8], rules: &NormalizationRules) -> String {
    format_digest_hex(content_digest_bytes(&normalized_content(bytes, rules)))
}

// ---------------------------------------------------------------------------
// Classification results
// ---------------------------------------------------------------------------

/// Exact byte-identity classification of one draft against the baseline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ByteClassification {
    /// The kernel byte layer verified the draft as identical to the baseline.
    Identical,
    /// The kernel byte layer verified the draft as different.
    Different,
    /// The byte layer could not conclude (unreadable input or incomplete
    /// coverage); never reported as identical.
    Unknown,
}

/// Typography/formatting equivalence classification of one draft.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "classification", rename_all = "snake_case")]
pub enum TypographyClassification {
    /// Formatting-equivalent: equivalent under the active rules and not
    /// byte-identical (a formatting-only difference).
    FormattingEquivalent,
    /// Not equivalent: a semantic difference survives the active rules.
    NotEquivalent,
    /// No conclusion (unreadable input or incomplete coverage).
    Unknown,
    /// Baseline draft: trivially formatting-equivalent to itself.
    Baseline,
}

impl TypographyClassification {
    /// Whether this classification marks the draft as formatting-equivalent
    /// to the baseline under the active rules.
    pub fn is_formatting_equivalent(&self) -> bool {
        matches!(
            self,
            TypographyClassification::FormattingEquivalent | TypographyClassification::Baseline
        )
    }
}

/// Substantive value/paragraph delta classification of one draft.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "classification", rename_all = "snake_case")]
pub enum DeltaClassification {
    /// The draft carries a substantive delta: at least one major (or
    /// unlocated) located change against the baseline.
    SubstantiveDelta {
        /// Number of located changes that affect the semantic verdict.
        major_changes: usize,
        /// Number of located changes absorbed by the active rules.
        minor_changes: usize,
    },
    /// The draft differs from the baseline only in rule-absorbed ways.
    FormattingOnlyDelta {
        /// Number of located changes absorbed by the active rules.
        minor_changes: usize,
    },
    /// No delta: the kernel reported semantic equivalence.
    NoDelta,
    /// The baseline draft: no delta against itself.
    Baseline,
    /// No conclusion (unreadable input, failed or incomplete comparison);
    /// never reported as no-delta.
    Unknown {
        /// Machine-readable reason slug (for example `comparison_failed`).
        reason: String,
    },
}

/// Full three-dimension classification of one draft against the baseline.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DraftClassification {
    /// Caller-supplied draft label (display-only).
    pub draft_name: String,
    /// Index of the draft in the input order (the baseline carries its own
    /// index).
    pub draft_index: usize,
    /// Index of the baseline draft in the input order.
    pub baseline_index: usize,
    /// This draft's exact byte-identity classification.
    pub byte: ByteClassification,
    /// This draft's typography/formatting classification.
    pub typography: TypographyClassification,
    /// This draft's substantive delta classification.
    pub delta: DeltaClassification,
    /// Original unnormalized content of this draft, rendered lossily as UTF-8
    /// when the bytes are not valid UTF-8.
    pub original_content: String,
    /// Normalized content of this draft under the active rules (empty for
    /// drafts the kernel could not process).
    pub normalized_content: String,
    /// Original unnormalized content of the baseline draft.
    pub baseline_original_content: String,
    /// Normalized content of the baseline draft under the active rules.
    pub baseline_normalized_content: String,
}

/// One group of drafts sharing the same exact content key.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContentGroup {
    /// Exact byte-identity grouping key of this group.
    pub content_key: String,
    /// Labels of every member draft, in input order.
    pub members: Vec<String>,
    /// How many members the group has.
    pub size: usize,
}

/// One group of drafts sharing the same typography-normalized key.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NormalizedGroup {
    /// Typography-normalized grouping key of this group.
    pub normalized_key: String,
    /// Whether the rules used to compute this grouping were minimal (line
    /// endings only), i.e. "normalization off" in the typography sense.
    pub minimal_rules: bool,
    /// Labels of every member draft, in input order.
    pub members: Vec<String>,
    /// How many members the group has.
    pub size: usize,
}

/// Complete grouping and classification report for one review group.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GroupReport {
    /// Schema version (`diff-sdk/ai-draft-groups/1`).
    pub schema_version: String,
    /// Label of the baseline draft.
    pub baseline_name: String,
    /// Input order index of the baseline draft.
    pub baseline_index: usize,
    /// One classification per input draft, in input order.
    pub drafts: Vec<DraftClassification>,
    /// Groups of byte-identical drafts, ordered by first appearance.
    pub content_groups: Vec<ContentGroup>,
    /// Groups of typography-equivalent drafts, ordered by first appearance.
    pub normalized_groups: Vec<NormalizedGroup>,
    /// Number of drafts classified by all three dimensions.
    pub classified_count: usize,
    /// Number of drafts whose classification could not conclude.
    pub unknown_count: usize,
}

// ---------------------------------------------------------------------------
// Removal-eligibility types
// ---------------------------------------------------------------------------

/// Why a draft's content cannot be fully covered by comparisons.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageGapKind {
    /// The draft's bytes are not valid UTF-8; the semantic layer could not
    /// run (unreadable input).
    NotUtf8,
    /// At least one comparison involving this draft did not complete.
    ComparisonFailed,
    /// The kernel reported partial or no coverage for this draft.
    PartialCoverage,
    /// The kernel truncated its located changes for this draft.
    ChangesTruncated,
    /// The kernel reports that more change pages remain.
    MorePagesRemain,
}

impl CoverageGapKind {
    /// Snake-case gap name as used on the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            CoverageGapKind::NotUtf8 => "not_utf8",
            CoverageGapKind::ComparisonFailed => "comparison_failed",
            CoverageGapKind::PartialCoverage => "partial_coverage",
            CoverageGapKind::ChangesTruncated => "changes_truncated",
            CoverageGapKind::MorePagesRemain => "more_pages_remain",
        }
    }
}

/// One unreadable or truncated coverage gap affecting a draft.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageGap {
    /// Label of the affected draft.
    pub draft_name: String,
    /// Index of the affected draft in the input order.
    pub draft_index: usize,
    /// Kind of the gap.
    pub kind: CoverageGapKind,
    /// Human-readable detail (never carries host paths).
    pub detail: String,
}

/// Shape of one unique content unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UniqueUnitKind {
    /// A paragraph (line) of trailing content unique to this draft.
    TrailingParagraph,
    /// A non-trailing line/paragraph unique to this draft (for example a
    /// unique opening line or an interior paragraph).
    UniqueParagraph,
    /// A CSV field/cell unique to this draft (record and column included).
    CsvCell,
}

impl UniqueUnitKind {
    /// Snake-case unit-kind name as used on the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            UniqueUnitKind::TrailingParagraph => "trailing_paragraph",
            UniqueUnitKind::UniqueParagraph => "unique_paragraph",
            UniqueUnitKind::CsvCell => "csv_cell",
        }
    }
}

/// One unit of unique content a draft carries and no other member does.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UniqueContentUnit {
    /// Label of the draft carrying the unique content.
    pub draft_name: String,
    /// Index of the draft in the input order.
    pub draft_index: usize,
    /// Whether the unit is a trailing/interior paragraph or a table cell.
    pub kind: UniqueUnitKind,
    /// 1-based line index inside the draft (text dialect), or 1-based data
    /// record number for cell units; `None` when not applicable.
    pub line: Option<usize>,
    /// Original unnormalized content of the unit.
    pub original_content: String,
    /// Normalized content of the unit under the active rules.
    pub normalized_content: String,
}

/// Why a proposed removal was blocked.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RemovalBlockReason {
    /// Index of the first draft in the proposed removal set.
    pub member_index: usize,
    /// Label of the first draft in the proposed removal set.
    pub member_name: String,
    /// Index of the second draft, for pair removals.
    pub second_index: Option<usize>,
    /// Label of the second draft, for pair removals.
    pub second_name: Option<String>,
    /// Whether the block was caused by unique content being dropped.
    pub unique_content_loss: bool,
    /// Whether the block was caused by an unreadable/truncated input.
    pub unreadable_or_truncated: bool,
    /// Unique units the combined removal would drop.
    pub lost_units: Vec<UniqueContentUnit>,
    /// Coverage gaps attached to the removed drafts.
    pub coverage_gaps: Vec<CoverageGap>,
    /// Whether the block was caused by a substantive rewrite or loss of line order/multiplicity.
    #[serde(default)]
    pub substantive_rewrite_or_order_loss: bool,
    /// Machine-readable block reason codes (e.g. `substantive_rewrite_or_order_loss`).
    #[serde(default)]
    pub block_reasons: Vec<String>,
}

/// Decision about removing one draft or one pair of drafts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum RemovalDecision {
    /// Removal is allowed: no unique content is dropped and no involved draft
    /// has a coverage gap.
    Allowed,
    /// Removal is hard-blocked for the stated reasons.
    Blocked(RemovalBlockReason),
}

impl RemovalDecision {
    /// Whether the removal is allowed. Only [`RemovalDecision::Allowed`]
    /// returns `true`; blocked removals never do.
    pub fn is_allowed(&self) -> bool {
        matches!(self, RemovalDecision::Allowed)
    }
}

/// Remaining-coverage outcome for one removal candidate set.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RemovalAssessment {
    /// Whether the candidate set holds exactly one draft (single removal) or
    /// two drafts (pair removal).
    pub pair: bool,
    /// Indices of the drafts the removal would drop, ascending.
    pub removed_indices: Vec<usize>,
    /// Labels of the drafts the removal would drop.
    pub removed_names: Vec<String>,
    /// The hard block/allow decision for this candidate set.
    pub decision: RemovalDecision,
    /// Content coverage of the remaining drafts after the removal, as a
    /// fraction of the full-group coverage in `[0.0, 1.0]`. `None` when the
    /// full group itself cannot be covered (any member has a coverage gap).
    pub remaining_coverage: Option<f64>,
    /// Coverage of the full group before any removal, as a fraction of the
    /// full group in `[0.0, 1.0]`.
    pub full_group_coverage: f64,
    /// Unique content units the combined removal would drop.
    pub unique_units_dropped: Vec<UniqueContentUnit>,
    /// Coverage gaps attached to the removed drafts.
    pub coverage_gaps: Vec<CoverageGap>,
}

/// Full removal-eligibility report over a review group.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RemovalReport {
    /// Schema version (`diff-sdk/ai-draft-groups/1`).
    pub schema_version: String,
    /// Label of the baseline draft.
    pub baseline_name: String,
    /// One assessment per single draft (in input order) and per pair of
    /// drafts (in ascending index order), in deterministic order.
    pub assessments: Vec<RemovalAssessment>,
    /// Every unique content unit carried by any draft, in deterministic
    /// order.
    pub unique_units: Vec<UniqueContentUnit>,
    /// Every unreadable/truncated coverage gap over the group.
    pub coverage_gaps: Vec<CoverageGap>,
}

// ---------------------------------------------------------------------------
// Grouping and classification
// ---------------------------------------------------------------------------

/// Whether a draft's bytes form valid UTF-8.
fn is_utf8(bytes: &[u8]) -> bool {
    std::str::from_utf8(bytes).is_ok()
}

/// Render bytes lossily for display alongside normalized comparisons.
fn lossy_text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Split content into lines, dropping at most one trailing empty line so a
/// single terminal newline does not fabricate an empty paragraph.
fn content_lines(bytes: &[u8], rules: &NormalizationRules) -> Vec<String> {
    lossy_text(bytes)
        .lines()
        .map(|line| normalize_line(line, rules))
        .collect()
}

/// Normalize one raw line under the typography rules (lossy for display).
fn normalize_line(line: &str, rules: &NormalizationRules) -> String {
    let mut out = line.to_string();
    if rules.ignore_line_endings {
        out = out.trim_end_matches(['\r', '\n']).to_string();
    }
    if rules.ignore_trailing_whitespace {
        out = out.trim_end().to_string();
    }
    if rules.ignore_leading_whitespace {
        out = out.trim_start().to_string();
    }
    if rules.ignore_all_whitespace {
        out = out.chars().filter(|c| !c.is_whitespace()).collect();
    } else if rules.ignore_embedded_whitespace {
        out = collapse_whitespace_runs(&out);
    }
    if rules.ignore_case {
        out = out.to_lowercase();
    }
    out
}

/// Collapse runs of whitespace to a single space, trimming trailing space at
/// the end (callers trim leading edges as needed).
fn collapse_whitespace_runs(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut in_run = false;
    for ch in text.chars() {
        if ch.is_whitespace() {
            if !in_run && !out.is_empty() {
                out.push(' ');
            }
            in_run = true;
        } else {
            in_run = false;
            out.push(ch);
        }
    }
    while out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Normalized full content of one draft under the typography rules.
fn normalized_content(bytes: &[u8], rules: &NormalizationRules) -> Vec<u8> {
    let lines = content_lines(bytes, rules);
    let mut out = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        if index > 0 {
            out.push(NORMALIZED_LINE_SEPARATOR);
        }
        out.extend_from_slice(line.as_bytes());
    }
    out
}

/// Human-readable normalized content of one draft under the typography rules.
fn normalized_display_content(bytes: &[u8], rules: &NormalizationRules) -> String {
    content_lines(bytes, rules).join("\n")
}

/// Deterministic request identifier for one internal comparison.
fn comparison_request_id(prefix: &str, left_key: &str, right_key: &str) -> String {
    format!(
        "{prefix}-{:016x}-{:016x}",
        content_digest_text(left_key),
        content_digest_text(right_key)
    )
}

/// Run one kernel comparison of two inline byte inputs.
fn run_pair_compare(
    prefix: &str,
    left_label: &str,
    left_bytes: &[u8],
    right_label: &str,
    right_bytes: &[u8],
    rules: Option<&NormalizationRules>,
) -> CompareResult {
    let left_key = content_key(left_bytes);
    let right_key = content_key(right_bytes);
    let request_id = comparison_request_id(prefix, &left_key, &right_key);
    let mut request = SdkRequest {
        format: None,
        request: CompareRequest::new(
            request_id,
            left_label,
            CompareMode::Semantic,
            SourceInput::new(left_label),
            SourceInput::new(right_label),
        ),
        input: CompareInput::Inline {
            left: ByteInput::bytes(left_bytes),
            right: ByteInput::bytes(right_bytes),
        },
    };
    if let Some(rules) = rules {
        request.request = request.request.with_text_rules(rules.to_text_rules());
    }
    let response = compare(&request);
    match &response.outcome {
        CompareOutcome::Pair { result } => result.clone(),
        // Inline text inputs never produce a directory or error outcome, but
        // the match stays exhaustive under every feature set; a failed
        // compare yields a real unknown-verdict result rather than panicking.
        #[cfg(feature = "directory")]
        CompareOutcome::Directory { .. } => failed_compare_placeholder(),
        CompareOutcome::Error { .. } => failed_compare_placeholder(),
    }
}

/// Build a real kernel result with unknown verdicts for every layer, used
/// when an internal inline comparison unexpectedly cannot complete. The
/// result is produced by an actual failed [`crate::compare`] call (a files
/// input pointing at a path that cannot exist), so it can never be mistaken
/// for an identical or equivalent classification.
fn failed_compare_placeholder() -> CompareResult {
    let response = compare(&SdkRequest {
        format: None,
        request: CompareRequest::new(
            "draft-groups-placeholder",
            "draft-groups",
            CompareMode::Quick,
            SourceInput::new("left"),
            SourceInput::new("right"),
        ),
        input: CompareInput::Files {
            left_path: "diff-sdk-ai-draft-groups-missing-left".to_string(),
            right_path: "diff-sdk-ai-draft-groups-missing-right".to_string(),
        },
    });
    match &response.outcome {
        CompareOutcome::Pair { result } => result.clone(),
        #[cfg(feature = "directory")]
        CompareOutcome::Directory { .. } => failed_compare_placeholder(),
        CompareOutcome::Error { .. } => failed_compare_placeholder(),
    }
}

/// Classify one draft against the baseline across the three dimensions.
fn classify_draft(
    baseline: &GroupMember,
    draft: &GroupMember,
    index: usize,
    baseline_index: usize,
    rules: &NormalizationRules,
) -> DraftClassification {
    let original = lossy_text(&draft.draft.bytes);
    let baseline_original = lossy_text(&baseline.draft.bytes);
    let mut normalized = String::new();
    let mut baseline_normalized = String::new();
    if is_utf8(&draft.draft.bytes) {
        normalized = normalized_display_content(&draft.draft.bytes, rules);
    }
    if is_utf8(&baseline.draft.bytes) {
        baseline_normalized = normalized_display_content(&baseline.draft.bytes, rules);
    }

    let byte = if is_utf8(&draft.draft.bytes) && is_utf8(&baseline.draft.bytes) {
        let result = run_pair_compare(
            "draft-groups-byte",
            &baseline.draft.name,
            &baseline.draft.bytes,
            &draft.draft.name,
            &draft.draft.bytes,
            None,
        );
        classify_bytes(&result)
    } else {
        ByteClassification::Unknown
    };

    let typography = if is_utf8(&draft.draft.bytes) && is_utf8(&baseline.draft.bytes) {
        let result = run_pair_compare(
            "draft-groups-typo",
            &baseline.draft.name,
            &baseline.draft.bytes,
            &draft.draft.name,
            &draft.draft.bytes,
            Some(rules),
        );
        classify_typography(&result, byte)
    } else {
        TypographyClassification::Unknown
    };

    let delta = if is_utf8(&draft.draft.bytes) && is_utf8(&baseline.draft.bytes) {
        let result = run_pair_compare(
            "draft-groups-delta",
            &baseline.draft.name,
            &baseline.draft.bytes,
            &draft.draft.name,
            &draft.draft.bytes,
            Some(rules),
        );
        classify_delta(&result)
    } else {
        DeltaClassification::Unknown {
            reason: "input_not_utf8".to_string(),
        }
    };

    DraftClassification {
        draft_name: draft.draft.name.clone(),
        draft_index: index,
        baseline_index,
        byte,
        typography,
        delta,
        original_content: original,
        normalized_content: normalized,
        baseline_original_content: baseline_original,
        baseline_normalized_content: baseline_normalized,
    }
}

/// Byte-layer classification from a completed kernel result.
fn classify_bytes(result: &CompareResult) -> ByteClassification {
    if result.state == RunState::Completed && result.coverage.bytes == CoverageState::Complete {
        match result.bytes.verdict {
            BytesVerdict::Same => ByteClassification::Identical,
            BytesVerdict::Different => ByteClassification::Different,
            BytesVerdict::Unknown => ByteClassification::Unknown,
        }
    } else {
        ByteClassification::Unknown
    }
}

/// Typography classification from a normalized-semantic kernel result.
fn classify_typography(
    result: &CompareResult,
    byte: ByteClassification,
) -> TypographyClassification {
    let concluded = result.state == RunState::Completed
        && result.coverage.semantic == CoverageState::Complete
        && result.coverage.bytes == CoverageState::Complete;
    if concluded {
        match result.semantic.verdict {
            SemanticVerdict::Equivalent => {
                if byte == ByteClassification::Identical {
                    TypographyClassification::Baseline
                } else {
                    TypographyClassification::FormattingEquivalent
                }
            }
            SemanticVerdict::Different | SemanticVerdict::Unknown => {
                TypographyClassification::NotEquivalent
            }
        }
    } else {
        TypographyClassification::Unknown
    }
}

/// Delta classification from a normalized-semantic kernel result.
fn classify_delta(result: &CompareResult) -> DeltaClassification {
    let concluded = result.state == RunState::Completed
        && result.coverage.semantic == CoverageState::Complete
        && result.coverage.bytes == CoverageState::Complete;
    if !concluded {
        let reason = if result.state == RunState::Completed {
            "coverage_incomplete"
        } else if !result.errors.is_empty() {
            "comparison_failed"
        } else {
            "comparison_not_concluded"
        };
        return DeltaClassification::Unknown {
            reason: reason.to_string(),
        };
    }
    let major = result
        .changes
        .iter()
        .filter(|change| change.importance == Importance::Major)
        .count();
    let minor = result
        .changes
        .iter()
        .filter(|change| change.importance == Importance::Minor)
        .count();
    if major > 0 {
        DeltaClassification::SubstantiveDelta {
            major_changes: major,
            minor_changes: minor,
        }
    } else if minor > 0 {
        DeltaClassification::FormattingOnlyDelta {
            minor_changes: minor,
        }
    } else if result.semantic.verdict == SemanticVerdict::Equivalent {
        DeltaClassification::NoDelta
    } else {
        DeltaClassification::Unknown {
            reason: "semantic_verdict_unknown".to_string(),
        }
    }
}

/// Group member labels by an exact grouping key, ordered by first appearance.
fn group_by_key<'a>(
    members: &'a [GroupMember],
    key_of: impl Fn(&GroupMember) -> String,
) -> Vec<(String, Vec<&'a str>)> {
    let mut order: Vec<String> = Vec::new();
    let mut groups: BTreeMap<String, Vec<&'a str>> = BTreeMap::new();
    for member in members {
        let key = key_of(member);
        if !groups.contains_key(&key) {
            order.push(key.clone());
        }
        groups
            .entry(key)
            .or_default()
            .push(member.draft.name.as_str());
    }
    order
        .into_iter()
        .map(|key| {
            let names = groups.remove(&key).unwrap_or_default();
            (key, names)
        })
        .collect()
}

/// Group a review group of draft variants against a caller-selected baseline
/// across the three classification dimensions.
///
/// `baseline_index` selects the baseline draft and may point at any member;
/// the baseline itself is classified as `Baseline` on every dimension. Every
/// other member is compared against the baseline through [`crate::compare`],
/// never against sibling drafts, so reordering the input or renaming drafts
/// never changes grouping. The typography grouping uses `rules`; passing
/// minimal rules (line endings only) reclassifies formatting-equivalent
/// drafts as different.
pub fn group_drafts(
    members: &[GroupMember],
    baseline_index: usize,
    rules: &NormalizationRules,
) -> GroupReport {
    let baseline_index = baseline_index.min(members.len().saturating_sub(1));
    let baseline = members.get(baseline_index);

    let mut drafts = Vec::with_capacity(members.len());
    let mut unknown_count = 0usize;
    for (index, member) in members.iter().enumerate() {
        let classification = match baseline {
            Some(baseline) if index != baseline_index => {
                classify_draft(baseline, member, index, baseline_index, rules)
            }
            _ => DraftClassification {
                draft_name: member.draft.name.clone(),
                draft_index: index,
                baseline_index,
                byte: ByteClassification::Identical,
                typography: TypographyClassification::Baseline,
                delta: DeltaClassification::Baseline,
                original_content: lossy_text(&member.draft.bytes),
                normalized_content: if is_utf8(&member.draft.bytes) {
                    normalized_display_content(&member.draft.bytes, rules)
                } else {
                    String::new()
                },
                baseline_original_content: String::new(),
                baseline_normalized_content: String::new(),
            },
        };
        if classification.byte == ByteClassification::Unknown
            || classification.typography == TypographyClassification::Unknown
            || matches!(classification.delta, DeltaClassification::Unknown { .. })
        {
            unknown_count += 1;
        }
        drafts.push(classification);
    }

    let content_groups = group_by_key(members, |member| content_key(&member.draft.bytes))
        .into_iter()
        .map(|(key, names)| ContentGroup {
            content_key: key,
            size: names.len(),
            members: names.into_iter().map(str::to_string).collect(),
        })
        .collect();

    let normalized_groups =
        group_by_key(members, |member| normalized_key(&member.draft.bytes, rules))
            .into_iter()
            .map(|(key, names)| NormalizedGroup {
                normalized_key: key,
                minimal_rules: rules.clone().is_minimal(),
                size: names.len(),
                members: names.into_iter().map(str::to_string).collect(),
            })
            .collect();

    let classified_count = drafts.len().saturating_sub(unknown_count);
    GroupReport {
        schema_version: DRAFT_GROUPS_SCHEMA_VERSION.to_string(),
        baseline_name: baseline
            .map(|member| member.draft.name.clone())
            .unwrap_or_default(),
        baseline_index,
        drafts,
        content_groups,
        normalized_groups,
        classified_count,
        unknown_count,
    }
}

// ---------------------------------------------------------------------------
// Removal eligibility
// ---------------------------------------------------------------------------

/// Coverage gaps over one draft from its semantic comparison against the
/// baseline (unreadable or truncated inputs).
fn coverage_gaps_for(
    member: &GroupMember,
    index: usize,
    baseline: Option<&GroupMember>,
    rules: &NormalizationRules,
) -> Vec<CoverageGap> {
    let mut gaps = Vec::new();
    if !is_utf8(&member.draft.bytes) {
        gaps.push(CoverageGap {
            draft_name: member.draft.name.clone(),
            draft_index: index,
            kind: CoverageGapKind::NotUtf8,
            detail: "draft bytes are not valid UTF-8; semantic coverage is unreadable".to_string(),
        });
        return gaps;
    }
    let Some(baseline) = baseline else {
        return gaps;
    };
    let result = run_pair_compare(
        "draft-groups-guard",
        &baseline.draft.name,
        &baseline.draft.bytes,
        &member.draft.name,
        &member.draft.bytes,
        Some(rules),
    );
    if result.state != RunState::Completed {
        gaps.push(CoverageGap {
            draft_name: member.draft.name.clone(),
            draft_index: index,
            kind: CoverageGapKind::ComparisonFailed,
            detail: format!(
                "comparison did not complete (state `{}`)",
                match result.state {
                    RunState::Running => "running",
                    RunState::Completed => "completed",
                    RunState::Cancelled => "cancelled",
                    RunState::Failed => "failed",
                    RunState::Stale => "stale",
                }
            ),
        });
    }
    if result.coverage.semantic != CoverageState::Complete
        || result.coverage.bytes != CoverageState::Complete
    {
        gaps.push(CoverageGap {
            draft_name: member.draft.name.clone(),
            draft_index: index,
            kind: CoverageGapKind::PartialCoverage,
            detail: "kernel coverage of one or more layers is partial".to_string(),
        });
    }
    if result.changes_truncated {
        gaps.push(CoverageGap {
            draft_name: member.draft.name.clone(),
            draft_index: index,
            kind: CoverageGapKind::ChangesTruncated,
            detail: "located changes were truncated by the change budget".to_string(),
        });
    }
    if result.has_more {
        gaps.push(CoverageGap {
            draft_name: member.draft.name.clone(),
            draft_index: index,
            kind: CoverageGapKind::MorePagesRemain,
            detail: "more located-change pages remain".to_string(),
        });
    }
    gaps
}

/// Raw-line scan rule set: only line endings are normalized, so presence is
/// judged on the actual line content.
const RAW_LINE_SCAN_RULES: NormalizationRules = NormalizationRules {
    ignore_case: false,
    ignore_leading_whitespace: false,
    ignore_embedded_whitespace: false,
    ignore_trailing_whitespace: false,
    ignore_all_whitespace: false,
    ignore_line_endings: true,
};

/// Whether a non-empty line at `line_index` is unique in the whole group.
///
/// A line counts as unique only when both its raw line key and its normalized
/// line key occur at most once across the group. Requiring the normalized key
/// as well keeps typography-only variants (for example differing indentation
/// or trailing whitespace under typography rules) from being misclassified as
/// unique content: the normalized content survives in another draft.
fn line_is_unique_in_group(
    line_index: usize,
    raw_lines: &[String],
    normalized_lines: &[String],
    presence: &BTreeMap<String, usize>,
    normalized_presence: &BTreeMap<String, usize>,
) -> bool {
    let Some(raw_line) = raw_lines.get(line_index) else {
        return false;
    };
    if raw_line.trim().is_empty() {
        return false;
    }
    let raw_key = content_key(raw_line.as_bytes());
    let normalized_line = normalized_lines
        .get(line_index)
        .map(String::as_str)
        .unwrap_or("");
    let normalized_key = content_key(normalized_line.as_bytes());
    let raw_count = presence.get(&raw_key).copied().unwrap_or(0);
    let normalized_count = normalized_presence
        .get(&normalized_key)
        .copied()
        .unwrap_or(0);
    raw_count <= 1 && normalized_count <= 1
}

/// Unique paragraphs (text dialect, head through tail) or unique CSV cells
/// (CSV dialect) carried by one draft.
fn unique_units_for(
    member: &GroupMember,
    index: usize,
    presence: &BTreeMap<String, usize>,
    normalized_presence: &BTreeMap<String, usize>,
    raw_cell_presence: &BTreeMap<String, usize>,
    normalized_cell_presence: &BTreeMap<String, usize>,
    rules: &NormalizationRules,
) -> Vec<UniqueContentUnit> {
    let mut units = Vec::new();
    if !is_utf8(&member.draft.bytes) {
        return units;
    }
    let raw_lines = content_lines(&member.draft.bytes, &RAW_LINE_SCAN_RULES);
    let normalized_lines = content_lines(&member.draft.bytes, rules);

    // Locate the start of the trailing run of unique non-empty lines. Blank
    // lines do not break the trailing run; the first shared non-empty line
    // ends it. When no trailing run exists, `trailing_start == raw_lines.len()`
    // so every unique line is classified as an interior/head paragraph.
    let mut trailing_start = raw_lines.len();
    for line_index in (0..raw_lines.len()).rev() {
        if raw_lines[line_index].trim().is_empty() {
            continue;
        }
        if line_is_unique_in_group(
            line_index,
            &raw_lines,
            &normalized_lines,
            presence,
            normalized_presence,
        ) {
            trailing_start = line_index;
        } else {
            break;
        }
    }

    // Scan the entire document from line 1 through the middle to the tail.
    for (line_index, raw_line) in raw_lines.iter().enumerate() {
        if raw_line.trim().is_empty() {
            continue;
        }
        if !line_is_unique_in_group(
            line_index,
            &raw_lines,
            &normalized_lines,
            presence,
            normalized_presence,
        ) {
            continue;
        }
        let kind = if line_index >= trailing_start {
            UniqueUnitKind::TrailingParagraph
        } else {
            UniqueUnitKind::UniqueParagraph
        };
        units.push(UniqueContentUnit {
            draft_name: member.draft.name.clone(),
            draft_index: index,
            kind,
            line: Some(line_index + 1),
            original_content: raw_line.clone(),
            normalized_content: normalized_lines
                .get(line_index)
                .cloned()
                .unwrap_or_default(),
        });
    }

    if member.dialect == ContentDialect::Csv {
        // Unique CSV fields/cells: cells whose content does not appear in any
        // other draft's cells, under either the raw or the normalized view.
        let table = parse_csv_table(&member.draft.bytes);
        if let Some((header, rows)) = table {
            for (record_index, row) in rows.iter().enumerate() {
                for (column_index, cell) in row.iter().enumerate() {
                    let column = header
                        .get(column_index)
                        .map(String::as_str)
                        .unwrap_or("column");
                    let raw_key = content_key(cell.as_bytes());
                    let normalized_line = normalize_line(cell, rules);
                    let normalized_key = content_key(normalized_line.as_bytes());
                    let raw_unique = raw_cell_presence.get(&raw_key).copied().unwrap_or(0) <= 1;
                    let normalized_unique = normalized_cell_presence
                        .get(&normalized_key)
                        .copied()
                        .unwrap_or(0)
                        <= 1;
                    if raw_unique && normalized_unique {
                        units.push(UniqueContentUnit {
                            draft_name: member.draft.name.clone(),
                            draft_index: index,
                            kind: UniqueUnitKind::CsvCell,
                            line: Some(record_index + 1),
                            original_content: format!("{column}.{cell}"),
                            normalized_content: format!("{column}.{normalized_line}"),
                        });
                    }
                }
            }
        }
    }
    units
}

/// Parse CSV bytes into `(header, rows)`. Returns `None` when the input is
/// not valid UTF-8 or has no non-blank header row.
///
/// Uses the `csv` crate so RFC-4180 quoting, embedded commas, doubled quotes,
/// CRLF record terminators and multiline quoted fields are handled correctly.
/// An optional leading UTF-8 BOM is stripped before parsing, and records whose
/// cells are all empty/whitespace are skipped.
fn parse_csv_table(bytes: &[u8]) -> Option<(Vec<String>, Vec<Vec<String>>)> {
    let text = std::str::from_utf8(bytes).ok()?;
    let clean = text.strip_prefix('\u{FEFF}').unwrap_or(text);
    let mut reader = csv::ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .from_reader(clean.as_bytes());
    let mut records = reader.records();
    let header_record = records.next()?.ok()?;
    let header: Vec<String> = header_record.iter().map(str::to_owned).collect();
    if header.is_empty() || header.iter().all(|cell| cell.trim().is_empty()) {
        return None;
    }
    let mut rows = Vec::new();
    for record in records {
        let record = record.ok()?;
        let row: Vec<String> = record.iter().map(str::to_owned).collect();
        if row.iter().all(|cell| cell.trim().is_empty()) {
            continue;
        }
        rows.push(row);
    }
    Some((header, rows))
}

/// Key sets of the lines and CSV cells carried by a set of surviving drafts.
#[derive(Default)]
struct SurvivingKeySets {
    raw_lines: BTreeSet<String>,
    normalized_lines: BTreeSet<String>,
    raw_cells: BTreeSet<String>,
    normalized_cells: BTreeSet<String>,
}

/// Collect the content keys of every valid-UTF-8 surviving draft. Unreadable
/// members contribute no coverage keys (their removal is blocked through
/// coverage gaps; they cannot be trusted to cover removed content either).
fn collect_surviving_key_sets(
    members: &[GroupMember],
    surviving: &[usize],
    rules: &NormalizationRules,
) -> SurvivingKeySets {
    let mut sets = SurvivingKeySets::default();
    for &index in surviving {
        let Some(member) = members.get(index) else {
            continue;
        };
        if !is_utf8(&member.draft.bytes) {
            continue;
        }
        let raw_lines = content_lines(&member.draft.bytes, &RAW_LINE_SCAN_RULES);
        let normalized_lines = content_lines(&member.draft.bytes, rules);
        for (line_index, raw_line) in raw_lines.iter().enumerate() {
            if raw_line.trim().is_empty() {
                continue;
            }
            sets.raw_lines.insert(content_key(raw_line.as_bytes()));
            if let Some(normalized_line) = normalized_lines.get(line_index) {
                sets.normalized_lines
                    .insert(content_key(normalized_line.as_bytes()));
            }
        }
        if member.dialect == ContentDialect::Csv {
            if let Some((_, rows)) = parse_csv_table(&member.draft.bytes) {
                for row in rows {
                    for cell in row {
                        sets.raw_cells.insert(content_key(cell.as_bytes()));
                        let normalized_line = normalize_line(&cell, rules);
                        sets.normalized_cells
                            .insert(content_key(normalized_line.as_bytes()));
                    }
                }
            }
        }
    }
    sets
}

/// Locate every non-empty line and CSV cell of one removed draft whose
/// content is not covered by any surviving draft. Head, interior and trailing
/// lines are all scanned; lost lines in the trailing unique suffix are tagged
/// [`UniqueUnitKind::TrailingParagraph`], the rest
/// [`UniqueUnitKind::UniqueParagraph`].
fn lost_units_against_survivors(
    member: &GroupMember,
    index: usize,
    surviving: &SurvivingKeySets,
    rules: &NormalizationRules,
) -> Vec<UniqueContentUnit> {
    let mut units = Vec::new();
    if !is_utf8(&member.draft.bytes) {
        return units;
    }
    let raw_lines = content_lines(&member.draft.bytes, &RAW_LINE_SCAN_RULES);
    let normalized_lines = content_lines(&member.draft.bytes, rules);

    let mut lost = vec![false; raw_lines.len()];
    for line_index in 0..raw_lines.len() {
        let raw_line = &raw_lines[line_index];
        if raw_line.trim().is_empty() {
            continue;
        }
        let raw_key = content_key(raw_line.as_bytes());
        let normalized_line = normalized_lines
            .get(line_index)
            .map(String::as_str)
            .unwrap_or("");
        let normalized_key = content_key(normalized_line.as_bytes());
        lost[line_index] = !surviving.raw_lines.contains(&raw_key)
            && !surviving.normalized_lines.contains(&normalized_key);
    }

    let mut trailing_start = raw_lines.len();
    for line_index in (0..raw_lines.len()).rev() {
        if raw_lines[line_index].trim().is_empty() {
            continue;
        }
        if lost[line_index] {
            trailing_start = line_index;
        } else {
            break;
        }
    }

    for line_index in 0..raw_lines.len() {
        if !lost[line_index] {
            continue;
        }
        let kind = if line_index >= trailing_start {
            UniqueUnitKind::TrailingParagraph
        } else {
            UniqueUnitKind::UniqueParagraph
        };
        units.push(UniqueContentUnit {
            draft_name: member.draft.name.clone(),
            draft_index: index,
            kind,
            line: Some(line_index + 1),
            original_content: raw_lines[line_index].clone(),
            normalized_content: normalized_lines
                .get(line_index)
                .cloned()
                .unwrap_or_default(),
        });
    }

    if member.dialect == ContentDialect::Csv {
        if let Some((header, rows)) = parse_csv_table(&member.draft.bytes) {
            for (record_index, row) in rows.iter().enumerate() {
                for (column_index, cell) in row.iter().enumerate() {
                    let raw_key = content_key(cell.as_bytes());
                    let normalized_line = normalize_line(cell, rules);
                    let normalized_key = content_key(normalized_line.as_bytes());
                    let covered = surviving.raw_cells.contains(&raw_key)
                        || surviving.normalized_cells.contains(&normalized_key);
                    if covered {
                        continue;
                    }
                    let column = header
                        .get(column_index)
                        .map(String::as_str)
                        .unwrap_or("column");
                    units.push(UniqueContentUnit {
                        draft_name: member.draft.name.clone(),
                        draft_index: index,
                        kind: UniqueUnitKind::CsvCell,
                        line: Some(record_index + 1),
                        original_content: format!("{column}.{cell}"),
                        normalized_content: format!("{column}.{normalized_line}"),
                    });
                }
            }
        }
    }
    units
}

/// Deduplication key so single-draft unique units and surviving-set lost
/// units do not duplicate the same removed line or cell.
fn unit_dedup_key(unit: &UniqueContentUnit) -> (usize, bool, Option<usize>, String, String) {
    (
        unit.draft_index,
        unit.kind == UniqueUnitKind::CsvCell,
        unit.line,
        unit.original_content.clone(),
        unit.normalized_content.clone(),
    )
}

/// Assess removal of every single draft and every pair of drafts in the
/// group, hard-blocking any removal that drops unique content or involves an
/// unreadable/truncated input.
///
/// Content classification never influences eligibility here: a draft may be
/// formatting-equivalent to others and still be blocked when it is the only
/// carrier of a unique paragraph or CSV cell.
pub fn assess_removals(
    members: &[GroupMember],
    baseline_index: usize,
    rules: &NormalizationRules,
) -> RemovalReport {
    let baseline_index = baseline_index.min(members.len().saturating_sub(1));
    let baseline = members.get(baseline_index);

    // Coverage gaps over every member (relative to the baseline).
    let mut coverage_gaps: Vec<CoverageGap> = Vec::new();
    let mut gap_indices: BTreeSet<usize> = BTreeSet::new();
    for (index, member) in members.iter().enumerate() {
        let gaps = coverage_gaps_for(member, index, baseline, rules);
        if !gaps.is_empty() {
            gap_indices.insert(index);
        }
        coverage_gaps.extend(gaps);
    }

    // Presence maps over raw lines, normalized lines and CSV cells of every
    // readable member. Unreadable members cannot establish coverage.
    let mut raw_presence: BTreeMap<String, usize> = BTreeMap::new();
    let mut normalized_presence: BTreeMap<String, usize> = BTreeMap::new();
    let mut raw_cell_presence: BTreeMap<String, usize> = BTreeMap::new();
    let mut normalized_cell_presence: BTreeMap<String, usize> = BTreeMap::new();
    for member in members {
        if !is_utf8(&member.draft.bytes) {
            continue;
        }
        let raw_lines = content_lines(&member.draft.bytes, &RAW_LINE_SCAN_RULES);
        let normalized_lines = content_lines(&member.draft.bytes, rules);
        for raw_line in raw_lines {
            *raw_presence
                .entry(content_key(raw_line.as_bytes()))
                .or_default() += 1;
        }
        for normalized_line in normalized_lines {
            *normalized_presence
                .entry(content_key(normalized_line.as_bytes()))
                .or_default() += 1;
        }
        if member.dialect == ContentDialect::Csv {
            if let Some((_, rows)) = parse_csv_table(&member.draft.bytes) {
                for row in rows {
                    for cell in row {
                        *raw_cell_presence
                            .entry(content_key(cell.as_bytes()))
                            .or_default() += 1;
                        let normalized_line = normalize_line(&cell, rules);
                        *normalized_cell_presence
                            .entry(content_key(normalized_line.as_bytes()))
                            .or_default() += 1;
                    }
                }
            }
        }
    }

    // Unique units per member.
    let mut units_by_index: Vec<Vec<UniqueContentUnit>> = Vec::with_capacity(members.len());
    let mut all_units: Vec<UniqueContentUnit> = Vec::new();
    for (index, member) in members.iter().enumerate() {
        let units = unique_units_for(
            member,
            index,
            &raw_presence,
            &normalized_presence,
            &raw_cell_presence,
            &normalized_cell_presence,
            rules,
        );
        all_units.extend(units.iter().cloned());
        units_by_index.push(units);
    }

    // Coverage fraction per member: 1.0 when fully covered, 0.0 when any gap.
    let coverage_of: Vec<f64> = members
        .iter()
        .enumerate()
        .map(|(index, member)| {
            if gap_indices.contains(&index) || !is_utf8(&member.draft.bytes) {
                0.0
            } else {
                1.0
            }
        })
        .collect();
    let full_group_coverage = if members.is_empty() {
        0.0
    } else {
        coverage_of.iter().sum::<f64>() / members.len() as f64
    };

    let mut assessments = Vec::new();
    for size in [1usize, 2] {
        let indices: Vec<usize> = (0..members.len()).collect();
        for combination in combinations(&indices, size) {
            assessments.push(assess_one(
                members,
                &combination,
                &units_by_index,
                &coverage_of,
                &coverage_gaps,
                full_group_coverage,
                rules,
            ));
        }
    }

    RemovalReport {
        schema_version: DRAFT_GROUPS_SCHEMA_VERSION.to_string(),
        baseline_name: baseline
            .map(|member| member.draft.name.clone())
            .unwrap_or_default(),
        assessments,
        unique_units: all_units,
        coverage_gaps,
    }
}

/// Directly assess removing an arbitrary non-empty subset `remove_indices`
/// (`1 <= k <= members.len()`) against every surviving member.
///
/// Unlike [`assess_removals`] (which precomputes only singles and pairs), this
/// function evaluates the exact requested N-draft set (including 3+, all
/// non-base, or all-draft removals). Returns `None` when `remove_indices` is
/// empty or contains any out-of-range index (`>= members.len()`). Duplicate
/// indices are deduplicated and sorted ascending before evaluation.
pub fn assess_removal_set(
    members: &[GroupMember],
    baseline_index: usize,
    remove_indices: &[usize],
    rules: &NormalizationRules,
) -> Option<RemovalAssessment> {
    if members.is_empty() || remove_indices.is_empty() {
        return None;
    }
    let mut removed: Vec<usize> = remove_indices.to_vec();
    removed.sort_unstable();
    removed.dedup();
    if removed.iter().any(|&idx| idx >= members.len()) {
        return None;
    }

    let baseline_index = baseline_index.min(members.len().saturating_sub(1));
    let baseline = members.get(baseline_index);

    let mut coverage_gaps: Vec<CoverageGap> = Vec::new();
    let mut gap_indices: BTreeSet<usize> = BTreeSet::new();
    for (index, member) in members.iter().enumerate() {
        let gaps = coverage_gaps_for(member, index, baseline, rules);
        if !gaps.is_empty() {
            gap_indices.insert(index);
        }
        coverage_gaps.extend(gaps);
    }

    let mut raw_presence: BTreeMap<String, usize> = BTreeMap::new();
    let mut normalized_presence: BTreeMap<String, usize> = BTreeMap::new();
    let mut raw_cell_presence: BTreeMap<String, usize> = BTreeMap::new();
    let mut normalized_cell_presence: BTreeMap<String, usize> = BTreeMap::new();
    for member in members {
        if !is_utf8(&member.draft.bytes) {
            continue;
        }
        let raw_lines = content_lines(&member.draft.bytes, &RAW_LINE_SCAN_RULES);
        let normalized_lines = content_lines(&member.draft.bytes, rules);
        for raw_line in raw_lines {
            *raw_presence
                .entry(content_key(raw_line.as_bytes()))
                .or_default() += 1;
        }
        for normalized_line in normalized_lines {
            *normalized_presence
                .entry(content_key(normalized_line.as_bytes()))
                .or_default() += 1;
        }
        if member.dialect == ContentDialect::Csv {
            if let Some((_, rows)) = parse_csv_table(&member.draft.bytes) {
                for row in rows {
                    for cell in row {
                        *raw_cell_presence
                            .entry(content_key(cell.as_bytes()))
                            .or_default() += 1;
                        let normalized_line = normalize_line(&cell, rules);
                        *normalized_cell_presence
                            .entry(content_key(normalized_line.as_bytes()))
                            .or_default() += 1;
                    }
                }
            }
        }
    }

    let mut units_by_index: Vec<Vec<UniqueContentUnit>> = Vec::with_capacity(members.len());
    for (index, member) in members.iter().enumerate() {
        let units = unique_units_for(
            member,
            index,
            &raw_presence,
            &normalized_presence,
            &raw_cell_presence,
            &normalized_cell_presence,
            rules,
        );
        units_by_index.push(units);
    }

    let coverage_of: Vec<f64> = members
        .iter()
        .enumerate()
        .map(|(index, member)| {
            if gap_indices.contains(&index) || !is_utf8(&member.draft.bytes) {
                0.0
            } else {
                1.0
            }
        })
        .collect();
    let full_group_coverage = coverage_of.iter().sum::<f64>() / members.len() as f64;

    let mut assessment = assess_one(
        members,
        &removed,
        &units_by_index,
        &coverage_of,
        &coverage_gaps,
        full_group_coverage,
        rules,
    );

    // Fail closed if any surviving member itself carries a coverage gap.
    let surviving_gaps: Vec<CoverageGap> = coverage_gaps
        .iter()
        .filter(|gap| !removed.contains(&gap.draft_index))
        .cloned()
        .collect();
    if !surviving_gaps.is_empty() && assessment.decision.is_allowed() {
        let mut all_gaps = assessment.coverage_gaps.clone();
        all_gaps.extend(surviving_gaps);
        let removed_names = assessment.removed_names.clone();
        let lost_units = assessment.unique_units_dropped.clone();
        let unique_content_loss = !lost_units.is_empty();
        assessment.decision = RemovalDecision::Blocked(RemovalBlockReason {
            member_index: removed[0],
            member_name: removed_names[0].clone(),
            second_index: removed.get(1).copied(),
            second_name: removed_names.get(1).cloned(),
            unique_content_loss,
            unreadable_or_truncated: true,
            lost_units,
            coverage_gaps: all_gaps.clone(),
            substantive_rewrite_or_order_loss: false,
            block_reasons: Vec::new(),
        });
        assessment.coverage_gaps = all_gaps;
    }

    Some(assessment)
}

/// Three-state Step-2 deletion verification outcome separating byte identity,
/// verified semantic coverage, and review-required/incomplete content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Step2CoverageVerdict {
    /// Three-state coverage classification governing automated deletion.
    pub class: SemanticCoverageClass,
    /// Whether automated permanent deletion is permitted (`true` only for
    /// [`SemanticCoverageClass::ByteIdentical`] or
    /// [`SemanticCoverageClass::VerifiedSemanticCoverage`]).
    pub auto_delete_allowed: bool,
    /// Machine-readable reason codes explaining why review is required or
    /// automated deletion is blocked.
    pub reasons: Vec<String>,
    /// Structural flags inspected on the keeper file.
    pub keeper_flags: OfficeStructuralCoverageFlags,
    /// Structural flags inspected on the candidate file.
    pub candidate_flags: OfficeStructuralCoverageFlags,
    /// Number of unique content units found on the candidate when line/cell
    /// coverage analysis could run.
    pub unique_unit_count: usize,
}

/// Verify whether every element of `needle` appears in `haystack` in the same
/// relative order with at least the same multiplicity.
fn is_ordered_subsequence(needle: &[String], haystack: &[String]) -> bool {
    let mut hi = 0usize;
    for item in needle {
        let mut found = false;
        while hi < haystack.len() {
            if &haystack[hi] == item {
                hi += 1;
                found = true;
                break;
            }
            hi += 1;
        }
        if !found {
            return false;
        }
    }
    true
}

fn push_reason_unique(reasons: &mut Vec<String>, reason: impl Into<String>) {
    let reason = reason.into();
    if !reasons.iter().any(|existing| existing == &reason) {
        reasons.push(reason);
    }
}

/// Inspects office structural coverage for the given path and bytes.
pub fn inspect_office_structural_coverage(
    path: &std::path::Path,
    bytes: &[u8],
) -> OfficeStructuralCoverageFlags {
    extract_office_structural_coverage_flags(path, bytes)
}

fn order_or_multiplicity_loss_units(
    member: &GroupMember,
    index: usize,
    members: &[GroupMember],
    surviving: &[usize],
    rules: &NormalizationRules,
) -> Vec<UniqueContentUnit> {
    let _ = index;
    if !is_utf8(&member.draft.bytes) || surviving.is_empty() {
        return Vec::new();
    }

    let raw_lines = content_lines(&member.draft.bytes, &RAW_LINE_SCAN_RULES);
    let norm_lines = content_lines(&member.draft.bytes, rules);
    let cand_entries: Vec<(usize, String, String)> = raw_lines
        .into_iter()
        .zip(norm_lines)
        .enumerate()
        .filter_map(|(line_idx, (raw, norm))| {
            (!raw.trim().is_empty()).then(|| (line_idx + 1, raw, norm))
        })
        .collect();

    if cand_entries.is_empty() {
        return Vec::new();
    }

    let cand_norms: Vec<String> = cand_entries
        .iter()
        .map(|(_, _, norm)| norm.clone())
        .collect();

    let surv_norms_list: Vec<Vec<String>> = surviving
        .iter()
        .filter_map(|&s_idx| {
            let survivor = members.get(s_idx)?;
            is_utf8(&survivor.draft.bytes).then(|| {
                content_lines(&survivor.draft.bytes, rules)
                    .into_iter()
                    .filter(|line| !line.trim().is_empty())
                    .collect()
            })
        })
        .collect();

    if surv_norms_list.is_empty() {
        return Vec::new();
    }

    if surv_norms_list
        .iter()
        .any(|s| is_ordered_subsequence(&cand_norms, s))
    {
        return Vec::new();
    }

    let unmatched = surv_norms_list
        .iter()
        .map(|surv| {
            let mut unmatched = Vec::new();
            let mut cursor = 0usize;
            for (cand_idx, cand_norm) in cand_norms.iter().enumerate() {
                if surv.get(cursor) == Some(cand_norm) {
                    cursor += 1;
                } else {
                    unmatched.push(cand_idx);
                }
            }
            unmatched
        })
        .fold(None, |best: Option<Vec<usize>>, unmatched| {
            if best
                .as_ref()
                .is_none_or(|prev| unmatched.len() < prev.len())
            {
                Some(unmatched)
            } else {
                best
            }
        })
        .unwrap_or_default();

    unmatched
        .into_iter()
        .filter_map(|cand_idx| {
            cand_entries
                .get(cand_idx)
                .map(|(line, raw, norm)| UniqueContentUnit {
                    kind: UniqueUnitKind::UniqueParagraph,
                    line: Some(*line),
                    original_content: raw.clone(),
                    normalized_content: norm.clone(),
                    draft_name: member.draft.name.clone(),
                    draft_index: index,
                })
        })
        .collect()
}

/// Verify whether `candidate_path`/`candidate_bytes` can be safely
/// auto-deleted against `keeper_path`/`keeper_bytes` under the B05 three-state
/// semantic coverage contract.
///
/// Automated deletion is allowed **only** when the result is:
/// - [`SemanticCoverageClass::ByteIdentical`] (raw bytes match), OR
/// - [`SemanticCoverageClass::VerifiedSemanticCoverage`] (plain UTF-8 text
///   whose normalized line order and multiplicity are fully covered by the
///   keeper with zero coverage gaps, OR a clean non-macro/non-media/non-formula
///   `.xlsx` workbook whose `(sheet, cell_ref) -> (formula, display_value)`
///   map is a strict subset of the keeper's map).
///
/// Every non-identical `.docx`, `.pptx`, `.xlsm`, `.pdf`, formula-bearing
/// `.xlsx`, media/drawing/chart/macro/object-bearing package, coordinate
/// shift (`A1=42` vs `B1=42`), formula change with equal cached value,
/// unreadable binary, or lost line multiplicity/order returns
/// [`SemanticCoverageClass::ReviewRequiredOrIncomplete`] with
/// `auto_delete_allowed == false`.
pub fn verify_step2_delete_coverage(
    keeper_path: &std::path::Path,
    keeper_bytes: &[u8],
    candidate_path: &std::path::Path,
    candidate_bytes: &[u8],
    rules: &NormalizationRules,
) -> Step2CoverageVerdict {
    let keeper_flags = extract_office_structural_coverage_flags(keeper_path, keeper_bytes);
    let candidate_flags = extract_office_structural_coverage_flags(candidate_path, candidate_bytes);

    if keeper_bytes == candidate_bytes {
        return Step2CoverageVerdict {
            class: SemanticCoverageClass::ByteIdentical,
            auto_delete_allowed: true,
            reasons: Vec::new(),
            keeper_flags,
            candidate_flags,
            unique_unit_count: 0,
        };
    }

    let mut reasons = Vec::new();
    for r in &keeper_flags.review_reasons {
        push_reason_unique(&mut reasons, format!("keeper:{r}"));
    }
    for r in &candidate_flags.review_reasons {
        push_reason_unique(&mut reasons, format!("candidate:{r}"));
    }

    // Any vault metadata, Office, or PDF package that is not byte-identical.
    if keeper_flags.doc_kind != "none" || candidate_flags.doc_kind != "none" {
        if keeper_flags.doc_kind == "vault_metadata" || candidate_flags.doc_kind == "vault_metadata"
        {
            push_reason_unique(&mut reasons, "vault_metadata_never_auto_deleted");
            return Step2CoverageVerdict {
                class: SemanticCoverageClass::ReviewRequiredOrIncomplete,
                auto_delete_allowed: false,
                reasons,
                keeper_flags,
                candidate_flags,
                unique_unit_count: 0,
            };
        }

        if keeper_flags.doc_kind != candidate_flags.doc_kind {
            push_reason_unique(&mut reasons, "document_kind_mismatch");
            return Step2CoverageVerdict {
                class: SemanticCoverageClass::ReviewRequiredOrIncomplete,
                auto_delete_allowed: false,
                reasons,
                keeper_flags,
                candidate_flags,
                unique_unit_count: 0,
            };
        }

        if keeper_flags.requires_manual_review() || candidate_flags.requires_manual_review() {
            return Step2CoverageVerdict {
                class: SemanticCoverageClass::ReviewRequiredOrIncomplete,
                auto_delete_allowed: false,
                reasons,
                keeper_flags,
                candidate_flags,
                unique_unit_count: 0,
            };
        }

        // Clean `.xlsx` only: coordinate- and formula-aware cell superset check.
        if keeper_flags.doc_kind == "xlsx" {
            let (Some(keeper_cells), Some(cand_cells)) = (
                extract_xlsx_cell_coverage_map(keeper_bytes),
                extract_xlsx_cell_coverage_map(candidate_bytes),
            ) else {
                push_reason_unique(&mut reasons, "xlsx_parse_failed");
                return Step2CoverageVerdict {
                    class: SemanticCoverageClass::ReviewRequiredOrIncomplete,
                    auto_delete_allowed: false,
                    reasons,
                    keeper_flags,
                    candidate_flags,
                    unique_unit_count: 0,
                };
            };
            let mut uncovered = 0usize;
            for (coord, cand_entry) in &cand_cells {
                match keeper_cells.get(coord) {
                    Some(keeper_entry)
                        if keeper_entry.formula == cand_entry.formula
                            && keeper_entry.display_value == cand_entry.display_value => {}
                    _ => uncovered += 1,
                }
            }
            if uncovered > 0 {
                push_reason_unique(&mut reasons, "xlsx_cell_coordinate_or_value_uncovered");
                return Step2CoverageVerdict {
                    class: SemanticCoverageClass::ReviewRequiredOrIncomplete,
                    auto_delete_allowed: false,
                    reasons,
                    keeper_flags,
                    candidate_flags,
                    unique_unit_count: uncovered,
                };
            }
            return Step2CoverageVerdict {
                class: SemanticCoverageClass::VerifiedSemanticCoverage,
                auto_delete_allowed: true,
                reasons: Vec::new(),
                keeper_flags,
                candidate_flags,
                unique_unit_count: 0,
            };
        }

        // Non-byte-identical DOCX / PPTX / XLSM / PDF remain review-required.
        push_reason_unique(
            &mut reasons,
            format!("non_identical_{}_requires_review", candidate_flags.doc_kind),
        );
        return Step2CoverageVerdict {
            class: SemanticCoverageClass::ReviewRequiredOrIncomplete,
            auto_delete_allowed: false,
            reasons,
            keeper_flags,
            candidate_flags,
            unique_unit_count: 0,
        };
    }

    // Plain file branch: require valid UTF-8 on both sides, ordered/multiplicity
    // coverage of non-empty normalized lines, and clean removal assessment.
    if !is_utf8(keeper_bytes) || !is_utf8(candidate_bytes) {
        push_reason_unique(&mut reasons, "not_utf8_binary_requires_review");
        return Step2CoverageVerdict {
            class: SemanticCoverageClass::ReviewRequiredOrIncomplete,
            auto_delete_allowed: false,
            reasons,
            keeper_flags,
            candidate_flags,
            unique_unit_count: 0,
        };
    }

    let keeper_lines: Vec<String> = content_lines(keeper_bytes, rules)
        .into_iter()
        .filter(|line| !line.trim().is_empty())
        .collect();
    let cand_lines: Vec<String> = content_lines(candidate_bytes, rules)
        .into_iter()
        .filter(|line| !line.trim().is_empty())
        .collect();

    let is_csv = candidate_path
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("csv"));
    let dialect = if is_csv {
        ContentDialect::Csv
    } else {
        ContentDialect::Text
    };
    let members = vec![
        GroupMember::new(
            DraftVariant::new(
                keeper_path.to_string_lossy().into_owned(),
                keeper_bytes.to_vec(),
            ),
            dialect,
        ),
        GroupMember::new(
            DraftVariant::new(
                candidate_path.to_string_lossy().into_owned(),
                candidate_bytes.to_vec(),
            ),
            dialect,
        ),
    ];
    let assessment = assess_removal_set(&members, 0, &[1], rules);
    let unique_unit_count = assessment
        .as_ref()
        .map_or(0, |a| a.unique_units_dropped.len());
    let removal_allowed = assessment.as_ref().is_some_and(|a| a.decision.is_allowed());

    if !removal_allowed {
        push_reason_unique(&mut reasons, "unique_content_or_coverage_gap");
        return Step2CoverageVerdict {
            class: SemanticCoverageClass::ReviewRequiredOrIncomplete,
            auto_delete_allowed: false,
            reasons,
            keeper_flags,
            candidate_flags,
            unique_unit_count,
        };
    }

    if !is_ordered_subsequence(&cand_lines, &keeper_lines) {
        push_reason_unique(&mut reasons, "line_multiplicity_or_order_not_covered");
        return Step2CoverageVerdict {
            class: SemanticCoverageClass::ReviewRequiredOrIncomplete,
            auto_delete_allowed: false,
            reasons,
            keeper_flags,
            candidate_flags,
            unique_unit_count,
        };
    }

    Step2CoverageVerdict {
        class: SemanticCoverageClass::VerifiedSemanticCoverage,
        auto_delete_allowed: true,
        reasons: Vec::new(),
        keeper_flags,
        candidate_flags,
        unique_unit_count: 0,
    }
}

/// Build the deterministic ascending index combinations of `size`.
fn combinations(indices: &[usize], size: usize) -> Vec<Vec<usize>> {
    let mut out = Vec::new();
    match size {
        1 => {
            for &index in indices {
                out.push(vec![index]);
            }
        }
        2 => {
            for (position, &first) in indices.iter().enumerate() {
                for &second in indices.iter().skip(position + 1) {
                    out.push(vec![first, second]);
                }
            }
        }
        _ => {}
    }
    out
}

/// Assess one arbitrary removal candidate set (single draft, pair, or N-draft
/// subset) for unique-content loss, surviving-set coverage, substantive
/// rewrite / line order or multiplicity loss, and coverage gaps.
fn assess_one(
    members: &[GroupMember],
    removed: &[usize],
    units_by_index: &[Vec<UniqueContentUnit>],
    coverage_of: &[f64],
    coverage_gaps: &[CoverageGap],
    full_group_coverage: f64,
    rules: &NormalizationRules,
) -> RemovalAssessment {
    let removed_names: Vec<String> = removed
        .iter()
        .map(|&index| members[index].draft.name.clone())
        .collect();
    let surviving: Vec<usize> = (0..members.len())
        .filter(|index| !removed.contains(index))
        .collect();
    let surviving_empty = surviving.is_empty();
    let surviving_sets = collect_surviving_key_sets(members, &surviving, rules);

    // Preserve every single-draft unique unit already pinpointed for the
    // removed drafts, then add any content those drafts carry that no
    // surviving draft covers (the combined-removal survival check).
    let mut lost_units: Vec<UniqueContentUnit> = Vec::new();
    let mut seen: BTreeSet<(usize, bool, Option<usize>, String, String)> = BTreeSet::new();
    for &index in removed {
        if let Some(units) = units_by_index.get(index) {
            for unit in units {
                if seen.insert(unit_dedup_key(unit)) {
                    lost_units.push(unit.clone());
                }
            }
        }
    }
    let mut substantive_rewrite_or_order_loss = false;
    let mut block_reasons: Vec<String> = Vec::new();

    for &index in removed {
        if let Some(member) = members.get(index) {
            for unit in lost_units_against_survivors(member, index, &surviving_sets, rules) {
                if seen.insert(unit_dedup_key(&unit)) {
                    lost_units.push(unit);
                }
            }
        }
    }

    for &index in removed {
        if let Some(member) = members.get(index) {
            let order_loss_units =
                order_or_multiplicity_loss_units(member, index, members, &surviving, rules);
            if !order_loss_units.is_empty() {
                substantive_rewrite_or_order_loss = true;
                push_reason_unique(&mut block_reasons, "substantive_rewrite_or_order_loss");
                for unit in order_loss_units {
                    if seen.insert(unit_dedup_key(&unit)) {
                        lost_units.push(unit);
                    }
                }
            }
        }
    }

    let gaps: Vec<CoverageGap> = coverage_gaps
        .iter()
        .filter(|gap| removed.contains(&gap.draft_index))
        .cloned()
        .collect();

    // Removing every member of the group (for example a pair from a
    // two-draft group) leaves no surviving copy to cover anything, so it is
    // always blocked as unique-content loss.
    let unique_content_loss = surviving_empty || !lost_units.is_empty();
    let unreadable_or_truncated = !gaps.is_empty();

    let decision =
        if unique_content_loss || substantive_rewrite_or_order_loss || unreadable_or_truncated {
            RemovalDecision::Blocked(RemovalBlockReason {
                member_index: removed[0],
                member_name: removed_names[0].clone(),
                second_index: removed.get(1).copied(),
                second_name: removed_names.get(1).cloned(),
                unique_content_loss,
                unreadable_or_truncated,
                lost_units,
                coverage_gaps: gaps,
                substantive_rewrite_or_order_loss,
                block_reasons,
            })
        } else {
            RemovalDecision::Allowed
        };

    let remaining_sum: f64 = coverage_of
        .iter()
        .enumerate()
        .filter(|(index, _)| !removed.contains(index))
        .map(|(_, value)| *value)
        .sum();
    let remaining_coverage = if full_group_coverage > 0.0 {
        Some((remaining_sum / members.len() as f64) / full_group_coverage)
    } else {
        None
    };

    let (unique_units_dropped, coverage_gaps) = match &decision {
        RemovalDecision::Blocked(reason) => {
            (reason.lost_units.clone(), reason.coverage_gaps.clone())
        }
        RemovalDecision::Allowed => (Vec::new(), Vec::new()),
    };
    RemovalAssessment {
        pair: removed.len() == 2,
        removed_indices: removed.to_vec(),
        removed_names,
        decision,
        remaining_coverage,
        full_group_coverage,
        unique_units_dropped,
        coverage_gaps,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn csv_member(name: &str, bytes: &[u8]) -> GroupMember {
        GroupMember::new(DraftVariant::new(name, bytes.to_vec()), ContentDialect::Csv)
    }

    #[test]
    fn parse_csv_table_handles_multiline_cells_commas_quotes_crlf_and_bom() {
        // UTF-8 BOM, CRLF record terminators, a multiline quoted cell holding
        // an embedded comma and doubled quote, and a blank record that must
        // be skipped.
        let bytes = b"\xEF\xBB\xBFid,note,score\r\n1,\"line1, \"\"quoted\"\"\r\nline2\",10\r\n\r\n2,plain,20\r\n";
        let (header, rows) = parse_csv_table(bytes).expect("CSV table parses");
        assert_eq!(header, vec!["id", "note", "score"]);
        assert_eq!(
            rows,
            vec![
                vec![
                    "1".to_string(),
                    "line1, \"quoted\"\r\nline2".to_string(),
                    "10".to_string(),
                ],
                vec!["2".to_string(), "plain".to_string(), "20".to_string()],
            ]
        );
    }

    #[test]
    fn parse_csv_table_rejects_non_utf8_empty_and_blank_headers() {
        assert!(parse_csv_table(&[0xff, 0xfe]).is_none());
        assert!(parse_csv_table(b"").is_none());
        assert!(parse_csv_table(b" ,  \r\n1,2\r\n").is_none());
    }

    #[test]
    fn multiline_quoted_csv_cells_parse_consistently_across_drafts() {
        let rules = NormalizationRules::typography_defaults();
        let draft_a = b"id,note\r\n1,\"line1, \"\"quoted\"\"\nline2\"\r\n";
        let draft_b = b"id,note\n1,\"line1, \"\"quoted\"\"\nline2\"\n";
        let draft_c = b"id,note\n2,\"unique, \"\"cell\"\"\nsecond line\"\n";

        // CRLF- and LF-terminated drafts parse to the same logical table.
        assert_eq!(parse_csv_table(draft_a), parse_csv_table(draft_b));
        let (_, rows) = parse_csv_table(draft_a).expect("draft A parses");
        assert_eq!(
            rows,
            vec![vec![
                "1".to_string(),
                "line1, \"quoted\"\nline2".to_string(),
            ]]
        );

        let members = vec![
            csv_member("a.csv", draft_a),
            csv_member("b.csv", draft_b),
            csv_member("c.csv", draft_c),
        ];
        let report = assess_removals(&members, 0, &rules);

        // The unique multiline cell stays intact as one cell and is never
        // split into spurious rows on its embedded newline.
        let unique_cells = report
            .unique_units
            .iter()
            .filter(|unit| unit.kind == UniqueUnitKind::CsvCell)
            .collect::<Vec<_>>();
        assert!(
            unique_cells.iter().any(|unit| unit.draft_name == "c.csv"
                && unit.original_content == "note.unique, \"cell\"\nsecond line"),
            "multiline quoted cell must stay intact: {unique_cells:?}"
        );
        assert!(
            unique_cells
                .iter()
                .all(|unit| !unit.original_content.starts_with("note.second line")),
            "embedded newline must not create a spurious cell: {unique_cells:?}"
        );

        // Equivalent drafts cover each other and remain individually
        // removable.
        for index in [0usize, 1] {
            let assessment = report
                .assessments
                .iter()
                .find(|assessment| assessment.removed_indices == vec![index])
                .expect("single assessment present");
            assert!(
                assessment.decision.is_allowed(),
                "equivalent draft {index} should be removable"
            );
        }

        // Removing the unique-cell carrier is hard-blocked.
        let carrier = report
            .assessments
            .iter()
            .find(|assessment| assessment.removed_indices == vec![2])
            .expect("carrier assessment present");
        assert!(!carrier.decision.is_allowed());
    }

    fn build_zip_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
        use std::io::Write as _;
        use zip::write::SimpleFileOptions;
        use zip::CompressionMethod;

        let mut cursor = std::io::Cursor::new(Vec::new());
        {
            let mut writer = zip::ZipWriter::new(&mut cursor);
            let options =
                SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            for (name, payload) in entries {
                writer.start_file(*name, options).expect("start zip entry");
                writer.write_all(payload).expect("write zip entry");
            }
            writer.finish().expect("finish zip");
        }
        cursor.into_inner()
    }

    fn build_minimal_docx(body_text: &str, image_bytes: &[u8]) -> Vec<u8> {
        let content_types = r#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Default Extension="png" ContentType="image/png"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
</Types>"#;
        let doc_xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body><w:p><w:r><w:t>{body_text}</w:t></w:r></w:p></w:body>
</w:document>"#
        );
        build_zip_bytes(&[
            ("[Content_Types].xml", content_types.as_bytes()),
            ("word/document.xml", doc_xml.as_bytes()),
            ("word/media/image1.png", image_bytes),
        ])
    }

    fn build_minimal_xlsx(sheet_xml: &str) -> Vec<u8> {
        let content_types = r#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
  <Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
</Types>"#;
        let root_rels = r#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>"#;
        let workbook = r#"<?xml version="1.0" encoding="UTF-8"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets>
</workbook>"#;
        let wb_rels = r#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
</Relationships>"#;
        build_zip_bytes(&[
            ("[Content_Types].xml", content_types.as_bytes()),
            ("_rels/.rels", root_rels.as_bytes()),
            ("xl/workbook.xml", workbook.as_bytes()),
            ("xl/_rels/workbook.xml.rels", wb_rels.as_bytes()),
            ("xl/worksheets/sheet1.xml", sheet_xml.as_bytes()),
        ])
    }

    #[test]
    fn ver01_same_text_different_embedded_office_image_blocks_auto_delete() {
        let rules = NormalizationRules::typography_defaults();
        let keeper_docx = build_minimal_docx("Identical visible contract text", b"PNG-IMAGE-A");
        let candidate_docx = build_minimal_docx("Identical visible contract text", b"PNG-IMAGE-B");
        let keeper_path = std::path::Path::new("keeper.docx");
        let candidate_path = std::path::Path::new("candidate.docx");

        // Sanity: extracted visible text matches, but raw packages differ and carry embedded media.
        assert_eq!(
            crate::fts5_extract::extract_office_or_pdf_text_from_bytes(keeper_path, &keeper_docx),
            crate::fts5_extract::extract_office_or_pdf_text_from_bytes(
                candidate_path,
                &candidate_docx
            )
        );
        let verdict = verify_step2_delete_coverage(
            keeper_path,
            &keeper_docx,
            candidate_path,
            &candidate_docx,
            &rules,
        );
        assert_eq!(
            verdict.class,
            SemanticCoverageClass::ReviewRequiredOrIncomplete
        );
        assert!(!verdict.auto_delete_allowed);
        assert!(!verdict.class.allows_auto_delete());
        assert!(verdict.keeper_flags.has_embedded_media);
        assert!(verdict.candidate_flags.has_embedded_media);
        assert!(
            verdict.reasons.iter().any(|r| r.contains("embedded_media")),
            "expected embedded_media reason, got {:?}",
            verdict.reasons
        );

        // Byte-identical DOCX still returns ByteIdentical.
        let identical_verdict = verify_step2_delete_coverage(
            keeper_path,
            &keeper_docx,
            candidate_path,
            &keeper_docx,
            &rules,
        );
        assert_eq!(
            identical_verdict.class,
            SemanticCoverageClass::ByteIdentical
        );
        assert!(identical_verdict.auto_delete_allowed);
    }

    #[test]
    fn ver02_equal_excel_cache_different_formula_or_cell_coord_blocks_auto_delete() {
        let rules = NormalizationRules::typography_defaults();
        let path_a = std::path::Path::new("a.xlsx");
        let path_b = std::path::Path::new("b.xlsx");

        // Case 1: Same cached value `42`, different cell coordinates (`A1=42` vs `B1=42`).
        let coord_a = build_minimal_xlsx(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData><row r="1"><c r="A1"><v>42</v></c></row></sheetData>
</worksheet>"#,
        );
        let coord_b = build_minimal_xlsx(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData><row r="1"><c r="B1"><v>42</v></c></row></sheetData>
</worksheet>"#,
        );
        let text_a =
            crate::fts5_extract::extract_office_or_pdf_text_from_bytes(path_a, &coord_a).unwrap();
        let text_b =
            crate::fts5_extract::extract_office_or_pdf_text_from_bytes(path_b, &coord_b).unwrap();
        assert_ne!(
            text_a, text_b,
            "extracted text must preserve cell coordinates"
        );
        assert!(text_a.contains("A1=42"));
        assert!(text_b.contains("B1=42"));

        let coord_verdict =
            verify_step2_delete_coverage(path_a, &coord_a, path_b, &coord_b, &rules);
        assert_eq!(
            coord_verdict.class,
            SemanticCoverageClass::ReviewRequiredOrIncomplete
        );
        assert!(!coord_verdict.auto_delete_allowed);
        assert!(
            coord_verdict
                .reasons
                .iter()
                .any(|r| r.contains("xlsx_cell_coordinate_or_value_uncovered")),
            "expected coordinate mismatch reason, got {:?}",
            coord_verdict.reasons
        );

        // Case 2: Equal cached value `42` at `A1`, different formulas (`=20+22` vs `=21*2`).
        let formula_a = build_minimal_xlsx(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData><row r="1"><c r="A1"><f>20+22</f><v>42</v></c></row></sheetData>
</worksheet>"#,
        );
        let formula_b = build_minimal_xlsx(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData><row r="1"><c r="A1"><f>21*2</f><v>42</v></c></row></sheetData>
</worksheet>"#,
        );
        let ftext_a =
            crate::fts5_extract::extract_office_or_pdf_text_from_bytes(path_a, &formula_a).unwrap();
        let ftext_b =
            crate::fts5_extract::extract_office_or_pdf_text_from_bytes(path_b, &formula_b).unwrap();
        assert_ne!(
            ftext_a, ftext_b,
            "extracted text must preserve formula tokens"
        );
        assert!(ftext_a.contains("[formula:=20+22]"));
        assert!(ftext_b.contains("[formula:=21*2]"));

        let formula_verdict =
            verify_step2_delete_coverage(path_a, &formula_a, path_b, &formula_b, &rules);
        assert_eq!(
            formula_verdict.class,
            SemanticCoverageClass::ReviewRequiredOrIncomplete
        );
        assert!(!formula_verdict.auto_delete_allowed);
        assert!(formula_verdict.keeper_flags.has_formulas);
        assert!(formula_verdict.candidate_flags.has_formulas);

        // Case 3: Plain UTF-8 text losing line multiplicity or order is also blocked.
        let mult_keeper = b"alpha\nbeta\n";
        let mult_cand = b"alpha\nalpha\n";
        let mult_verdict = verify_step2_delete_coverage(
            std::path::Path::new("k.md"),
            mult_keeper,
            std::path::Path::new("c.md"),
            mult_cand,
            &rules,
        );
        assert_eq!(
            mult_verdict.class,
            SemanticCoverageClass::ReviewRequiredOrIncomplete
        );
        assert!(!mult_verdict.auto_delete_allowed);

        // Ordered multiplicity-preserving superset of plain UTF-8 text succeeds.
        let sup_keeper = b"alpha\nextra\nbeta\n";
        let sup_cand = b"alpha\nbeta\n";
        let sup_verdict = verify_step2_delete_coverage(
            std::path::Path::new("k.md"),
            sup_keeper,
            std::path::Path::new("c.md"),
            sup_cand,
            &rules,
        );
        assert_eq!(
            sup_verdict.class,
            SemanticCoverageClass::VerifiedSemanticCoverage
        );
        assert!(sup_verdict.auto_delete_allowed);
    }

    #[test]
    fn p3_1_value_rewrite_swap_and_duplicate_multiplicity_loss_are_blocked() {
        fn members_for(pairs: &[(&str, &str)]) -> Vec<GroupMember> {
            pairs
                .iter()
                .map(|(name, text)| {
                    GroupMember::new(
                        DraftVariant::new(*name, text.as_bytes().to_vec()),
                        ContentDialect::Text,
                    )
                })
                .collect()
        }

        fn assessment_for(report: &RemovalReport, idx: usize) -> &RemovalAssessment {
            report
                .assessments
                .iter()
                .find(|a| a.removed_indices == vec![idx])
                .unwrap()
        }

        let rules = NormalizationRules::typography_defaults();

        // 1. Single-line numeric rewrite must block in both assessment paths.
        let members = members_for(&[
            ("d0", "Header\nTotal: 30\nFooter\n"),
            ("d1", "Header\nTotal: 90\nFooter\n"),
        ]);
        let report: RemovalReport = assess_removals(&members, 0, &rules);
        for idx in [0usize, 1usize] {
            match &assessment_for(&report, idx).decision {
                RemovalDecision::Blocked(reason) => {
                    assert!(reason.substantive_rewrite_or_order_loss);
                    assert!(reason
                        .block_reasons
                        .iter()
                        .any(|r| r == "substantive_rewrite_or_order_loss"));
                }
                RemovalDecision::Allowed => {
                    panic!("expected removal of draft {idx} to be blocked");
                }
            }

            let set_assessment: RemovalAssessment =
                assess_removal_set(&members, 0, &[idx], &rules).unwrap();
            match &set_assessment.decision {
                RemovalDecision::Blocked(reason) => {
                    assert!(reason.substantive_rewrite_or_order_loss);
                    assert!(reason
                        .block_reasons
                        .iter()
                        .any(|r| r == "substantive_rewrite_or_order_loss"));
                }
                RemovalDecision::Allowed => {
                    panic!("expected removal set [{idx}] to be blocked");
                }
            }
        }

        // 2. Swapped numeric values must block and retain non-empty lost units.
        let members = members_for(&[
            ("s0", "Item A\n30\nItem B\n90\n"),
            ("s1", "Item A\n90\nItem B\n30\n"),
        ]);
        let report: RemovalReport = assess_removals(&members, 0, &rules);
        for idx in [0usize, 1usize] {
            match &assessment_for(&report, idx).decision {
                RemovalDecision::Blocked(reason) => {
                    assert!(reason.substantive_rewrite_or_order_loss);
                    assert!(reason
                        .block_reasons
                        .iter()
                        .any(|r| r == "substantive_rewrite_or_order_loss"));
                    assert!(!reason.lost_units.is_empty());
                    assert!(reason.lost_units.iter().all(|unit| unit.line.is_some()));
                }
                RemovalDecision::Allowed => {
                    panic!("expected swapped removal of draft {idx} to be blocked");
                }
            }

            let set_assessment: RemovalAssessment =
                assess_removal_set(&members, 0, &[idx], &rules).unwrap();
            match &set_assessment.decision {
                RemovalDecision::Blocked(reason) => {
                    assert!(reason.substantive_rewrite_or_order_loss);
                    assert!(reason
                        .block_reasons
                        .iter()
                        .any(|r| r == "substantive_rewrite_or_order_loss"));
                    assert!(!reason.lost_units.is_empty());
                    assert!(reason.lost_units.iter().all(|unit| unit.line.is_some()));
                }
                RemovalDecision::Allowed => {
                    panic!("expected swapped removal set [{idx}] to be blocked");
                }
            }
        }

        // 3. Losing one duplicate occurrence is a blocked multiplicity loss.
        let members = members_for(&[("m0", "Fee: 30\nFee: 30\n"), ("m1", "Fee: 30\n")]);
        let report: RemovalReport = assess_removals(&members, 0, &rules);
        match &assessment_for(&report, 0).decision {
            RemovalDecision::Blocked(reason) => {
                assert!(reason.substantive_rewrite_or_order_loss);
                assert!(reason.lost_units.iter().any(|unit| unit.line == Some(2)));
            }
            RemovalDecision::Allowed => {
                panic!("expected duplicate multiplicity loss to be blocked");
            }
        }
        let set_assessment: RemovalAssessment =
            assess_removal_set(&members, 0, &[0], &rules).unwrap();
        match &set_assessment.decision {
            RemovalDecision::Blocked(reason) => {
                assert!(reason.substantive_rewrite_or_order_loss);
                assert!(reason.lost_units.iter().any(|unit| unit.line == Some(2)));
            }
            RemovalDecision::Allowed => {
                panic!("expected duplicate multiplicity loss set to be blocked");
            }
        }

        // 4. Removing either identical copy must remain allowed.
        let members = members_for(&[
            ("c0", "Item A\n30\nItem B\n90\n"),
            ("c1", "Item A\n30\nItem B\n90\n"),
        ]);
        let report: RemovalReport = assess_removals(&members, 0, &rules);
        for idx in [0usize, 1usize] {
            let assessment = assessment_for(&report, idx);
            assert!(matches!(&assessment.decision, RemovalDecision::Allowed));

            let set_assessment: RemovalAssessment =
                assess_removal_set(&members, 0, &[idx], &rules).unwrap();
            assert!(matches!(&set_assessment.decision, RemovalDecision::Allowed));
        }
    }
}
