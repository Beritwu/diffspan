//! Auditable cross-format alias and domain table with an original-value,
//! unit, and coverage equivalence check.
//!
//! This module implements the private cross-format impact lane:
//!
//! * [`trace_cross_format_relations`] links [`CrossFormatFact`] records that
//!   carry the same business term across Markdown, DOCX, JSON, XLSX, and code
//!   text sources, but only when the term has an authorized [`AliasEntry`]
//!   inside the matching [`business_domain`]. Numeric coincidences across
//!   different business domains are never confirmed; they are flagged
//!   [`CrossFormatGapKind::UncorroboratedSameValue`].
//! * [`verify_cross_file_equivalence`] compares one fact against another and
//!   allows a unit conversion (`30 Days == 720 Hours`) only when an active
//!   [`UnitConversionRule`] authorizes it; otherwise the verdict is
//!   [`EquivalenceVerdict::UnauthorizedConversion`].
//!
//! * [`extract_structured_config_facts`] is deliberately narrowed to
//!   deterministic structured config keys (`.env`, `.json`, `.toml`) with
//!   [`is_structured_config_path`]. Prose paths (`.md`, `.txt`, `.docx` and
//!   other unstructured formats) are rejected instead of applying polarity,
//!   antonym, or free-text sentence-diff heuristics.
//!
//! Every [`SourceLocation`] is format-specific and honest about what was
//! observed: a Markdown line, a DOCX paragraph, a JSON key path, an XLSX
//! sheet plus cell or column, an environment key, a TOML key path, and a code
//! text line. Code text is never claimed to carry AST structure.
//!
//! Gap verdicts are always explicit: an unknown formula, a missing document
//! page, or an invalidated old locator produces
//! [`EquivalenceVerdict::UnknownFormula`], [`EquivalenceVerdict::MissingPageGap`],
//! or [`EquivalenceVerdict::StaleLocatorGap`] respectively, and such a result
//! never marks the underlying bytes identical
//! ([`EquivalenceResult::bytes_identical`] is `false` for every non-equivalent
//! verdict, and even for [`EquivalenceVerdict::EquivalentAuthorized`] the
//! byte flag is derived from the supplied byte hashes, never assumed).

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Version of the cross-format alias schema written into every traced report.
pub const CROSS_FORMAT_ALIAS_SCHEMA_VERSION: &str = "diff-sdk/cross-format-alias/1";

/// Version of the cross-file equivalence check schema.
pub const CROSS_FORMAT_EQUIVALENCE_SCHEMA_VERSION: &str = "diff-sdk/cross-file-equivalence/1";

/// The document format a [`CrossFormatFact`] was extracted from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FormatKind {
    /// A Markdown document; locations are line numbers.
    Markdown,
    /// A Word document; locations are paragraph indices.
    Docx,
    /// A JSON document; locations are key paths.
    Json,
    /// An Excel workbook; locations are sheet plus cell or column.
    Xlsx,
    /// A dotenv configuration file; locations are environment keys.
    Env,
    /// A TOML configuration document; locations are dotted key paths.
    Toml,
    /// Plain code text; locations are text lines only, never AST claims.
    CodeText,
}

/// A measurement unit attached to a parsed value.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "unit")]
pub enum UnitKind {
    /// Calendar days.
    Days,
    /// Hours.
    Hours,
    /// A plain count without a physical unit.
    Count,
    /// A caller-defined unit name; conversion requires an explicit
    /// [`UnitConversionRule`].
    Custom(String),
}

impl UnitKind {
    /// Stable machine-readable name of this unit, used in reports.
    pub fn as_str(&self) -> &str {
        match self {
            UnitKind::Days => "days",
            UnitKind::Hours => "hours",
            UnitKind::Count => "count",
            UnitKind::Custom(name) => name,
        }
    }
}

/// Where one fact was observed inside its source document.
///
/// The variants are format-specific and never over-claim structure: code text
/// is always a plain text line and never an AST node.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "location", rename_all = "snake_case")]
pub enum SourceLocation {
    /// A 1-based line number in a Markdown document.
    MarkdownLine {
        /// The 1-based line number of the fact.
        line: u32,
    },
    /// A paragraph inside a DOCX document.
    DocxParagraph {
        /// The 0-based paragraph index in the document body.
        paragraph: u32,
    },
    /// A key path inside a JSON document.
    JsonKeyPath {
        /// Dotted key path from the document root, for example `policy.retain`.
        path: String,
    },
    /// A cell or a whole column inside one XLSX sheet.
    XlsxCell {
        /// The sheet name.
        sheet: String,
        /// The 1-based cell reference, for example `B12`; `None` when the fact
        /// covers the entire column.
        cell: Option<String>,
        /// The column letter the fact belongs to, for example `B`.
        column: String,
    },
    /// A plain text line of a code file. This is a line observation only; it
    /// never asserts parsed AST structure.
    CodeTextLine {
        /// The 1-based line number of the observation.
        line: u32,
    },
    /// A key inside a dotenv configuration file.
    EnvKey {
        /// The environment variable key as it appears in the file.
        key: String,
    },
    /// A dotted key path inside a TOML configuration document.
    TomlKeyPath {
        /// Dotted key path from the document root, for example
        /// `server.retention_days`.
        key_path: String,
    },
}

/// One authorized mapping between business terms across formats.
///
/// An alias entry grants linking authority only for terms whose
/// [`AliasEntry::aliases`] list contains every observed term, and only inside
/// the entry's own [`business_domain`](AliasEntry::business_domain).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AliasEntry {
    /// Stable identifier of the alias entry within the domain table.
    pub id: String,
    /// The business domain the alias belongs to; links never cross domains.
    pub business_domain: String,
    /// Every surface term this entry authorizes, for example `保留天数` or
    /// `retention_days`. Matching is exact after case folding.
    pub aliases: Vec<String>,
    /// Whether this entry is currently authorized for linking. Disabled
    /// entries block linking even when the term appears in the right domain.
    pub authorized: bool,
}

/// One authorized unit conversion rule.
///
/// A conversion is active only while `active` is `true`; the conversion
/// direction is symmetric between [`UnitConversionRule::from_unit`] and
/// [`UnitConversionRule::to_unit`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UnitConversionRule {
    /// Stable identifier of the conversion rule.
    pub id: String,
    /// The unit on one side of the conversion.
    pub from_unit: UnitKind,
    /// The unit on the other side of the conversion.
    pub to_unit: UnitKind,
    /// Multiplicative factor applied to a value in `from_unit` to obtain the
    /// value in `to_unit`; must be finite and positive.
    pub factor: f64,
    /// Business domain this rule is authorized for; conversions never apply
    /// across domains.
    pub business_domain: String,
    /// Whether the rule is currently active. Inactive rules block conversion
    /// with [`EquivalenceVerdict::UnauthorizedConversion`].
    pub active: bool,
}

/// One extracted fact about a value in one source document.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CrossFormatFact {
    /// Stable identifier of the fact within the trace input.
    pub id: String,
    /// Format this fact was extracted from.
    pub format: FormatKind,
    /// Business domain the fact belongs to; facts only link inside one domain.
    pub business_domain: String,
    /// The value exactly as it appears in the source, never normalized.
    pub raw_value: String,
    /// The value after format-specific parsing, or `None` when the value could
    /// not be parsed (for example an empty spreadsheet cell).
    pub parsed_value: Option<String>,
    /// The unit attached to the parsed value, or `None` when the fact carries
    /// no unit.
    pub unit: Option<UnitKind>,
    /// Terms derived from the fact during parsing or mapping, for example a
    /// spreadsheet column mapped to a business term.
    pub derived_terms: Vec<String>,
    /// Format-specific location of the fact in its source document.
    pub location: SourceLocation,
    /// Digest of the source bytes backing this fact, when known; used by the
    /// equivalence check to report whether bytes are identical.
    pub byte_digest: Option<String>,
}

/// An authorized link between two facts carrying the same business term.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CrossFormatLink {
    /// Identifier of the alias entry that authorized the link.
    pub alias_id: String,
    /// Identifier of the first fact in the link.
    pub fact_id_a: String,
    /// Identifier of the second fact in the link.
    pub fact_id_b: String,
    /// The business domain both facts belong to.
    pub business_domain: String,
    /// Why the link was confirmed, for example `alias_match` or
    /// `derived_term_match`.
    pub basis: String,
}

/// Machine-readable kinds of cross-format trace gaps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CrossFormatGapKind {
    /// A value appears in two facts of different business domains; the numeric
    /// coincidence is uncorroborated and never confirmed.
    UncorroboratedSameValue,
    /// A term matched an alias entry that is not currently authorized.
    UnauthorizedAlias,
    /// A term matched no alias entry inside the domain at all.
    NoAliasForTerm,
}

/// One explicit gap found while tracing cross-format relations.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CrossFormatGap {
    /// What kind of gap this is.
    pub kind: CrossFormatGapKind,
    /// Identifier of the fact the gap was observed on.
    pub fact_id: String,
    /// The business domain involved, when known.
    pub business_domain: Option<String>,
    /// Machine-readable, path-free explanation of the gap.
    pub detail: String,
}

/// The result of [`trace_cross_format_relations`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CrossFormatTraceReport {
    /// Schema version of this report; set to
    /// [`CROSS_FORMAT_ALIAS_SCHEMA_VERSION`].
    pub schema_version: String,
    /// Confirmed cross-format links.
    pub links: Vec<CrossFormatLink>,
    /// Explicit gaps; cross-domain numeric coincidences are always listed here
    /// and never as links.
    pub gaps: Vec<CrossFormatGap>,
}

/// The outcome of comparing two facts for cross-file equivalence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EquivalenceVerdict {
    /// The values are equal under an active, authorized conversion rule or are
    /// identical in the same unit.
    EquivalentAuthorized,
    /// Both values parsed, but the values differ after any authorized
    /// conversion.
    DifferentValue,
    /// The formula behind one of the values is unknown, so equivalence cannot
    /// be computed.
    UnknownFormula,
    /// The document page backing a fact is missing, so equivalence cannot be
    /// computed.
    MissingPageGap,
    /// The locator recorded for a fact points at a page or position that has
    /// been invalidated.
    StaleLocatorGap,
    /// The values would convert, but no active conversion rule authorizes it
    /// inside the domain.
    UnauthorizedConversion,
}

/// Why an equivalence check produced its verdict.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum EquivalenceReason {
    /// Both facts parse and carry the same unit.
    SameUnitEqual,
    /// Both facts parse and carry the same unit but different values.
    SameUnitDifferent,
    /// The values are numerically equal without any conversion.
    NumericEqualSameUnit,
    /// Conversion applied under an authorized rule.
    ConvertedAuthorized {
        /// Identifier of the conversion rule applied.
        rule_id: String,
    },
    /// The unit pair has no active rule inside the domain.
    ConversionNotAuthorized {
        /// The unit on the left side.
        left_unit: String,
        /// The unit on the right side.
        right_unit: String,
    },
    /// A unit is missing or of an incomparable kind.
    MissingOrIncomparableUnit,
    /// A value could not be parsed.
    UnparseableValue,
    /// The formula behind a value is unknown.
    UnknownFormula,
    /// The document page backing a fact is missing.
    MissingPage,
    /// The recorded locator was invalidated.
    StaleLocator,
    /// The two facts belong to different business domains.
    DomainMismatch,
}

/// The result of [`verify_cross_file_equivalence`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EquivalenceResult {
    /// Schema version of this result; set to
    /// [`CROSS_FORMAT_EQUIVALENCE_SCHEMA_VERSION`].
    pub schema_version: String,
    /// The verdict reached.
    pub verdict: EquivalenceVerdict,
    /// Machine-readable reason for the verdict.
    pub reason: EquivalenceReason,
    /// Whether the source bytes behind both facts are identical. Always
    /// `false` unless both facts carry byte digests that match; gap verdicts
    /// never report identical bytes.
    pub bytes_identical: bool,
}

/// Normalize a term for alias matching: trim surrounding whitespace and fold
/// ASCII case. CJK terms are unaffected by case folding.
fn normalize_term(term: &str) -> String {
    term.trim().to_ascii_lowercase()
}

/// Collect every normalized surface term (aliases plus derived terms) one fact
/// exposes for alias matching.
fn fact_terms(fact: &CrossFormatFact) -> Vec<String> {
    let mut terms: Vec<String> = Vec::new();
    for term in &fact.derived_terms {
        terms.push(normalize_term(term));
    }
    terms
}

/// Does `entry` authorize any of `terms`?
fn entry_covers(entry: &AliasEntry, terms: &[String]) -> bool {
    if !entry.authorized {
        return false;
    }
    let aliases: Vec<String> = entry.aliases.iter().map(|a| normalize_term(a)).collect();
    terms
        .iter()
        .any(|term| aliases.iter().any(|alias| alias == term))
}

/// Find the authorized alias entry inside `domain` that covers `terms`.
fn find_authorized_entry<'a>(
    table: &'a [AliasEntry],
    domain: &str,
    terms: &[String],
) -> Option<&'a AliasEntry> {
    table
        .iter()
        .find(|entry| entry.business_domain == domain && entry_covers(entry, terms))
}

/// Find one authorized alias entry inside `domain` that covers at least one
/// term of **both** facts, so a link can never be authorized by only one side.
fn find_shared_authorized_entry<'a>(
    table: &'a [AliasEntry],
    domain: &str,
    terms_a: &[String],
    terms_b: &[String],
) -> Option<&'a AliasEntry> {
    table.iter().find(|entry| {
        entry.business_domain == domain
            && entry_covers(entry, terms_a)
            && entry_covers(entry, terms_b)
    })
}

/// Find any (even unauthorized) entry inside `domain` that covers `terms`.
fn find_entry<'a>(
    table: &'a [AliasEntry],
    domain: &str,
    terms: &[String],
) -> Option<&'a AliasEntry> {
    table
        .iter()
        .find(|entry| entry.business_domain == domain && entry_covers_any_status(entry, terms))
}

/// Like [`entry_covers`] but ignores the `authorized` flag.
fn entry_covers_any_status(entry: &AliasEntry, terms: &[String]) -> bool {
    let aliases: Vec<String> = entry.aliases.iter().map(|a| normalize_term(a)).collect();
    terms
        .iter()
        .any(|term| aliases.iter().any(|alias| alias == term))
}

/// Do the raw values of two facts match after trimming and case folding?
fn raw_values_equal(a: &CrossFormatFact, b: &CrossFormatFact) -> bool {
    normalize_term(&a.raw_value) == normalize_term(&b.raw_value)
}

/// Trace cross-format relations among `facts` under the `alias_table`.
///
/// Two facts are linked only when:
///
/// * they belong to the same [`business_domain`](CrossFormatFact::business_domain);
/// * that domain has a single [`AliasEntry`] with `authorized = true` whose
///   alias list covers a surface term of **both** facts (each fact's own
///   [`derived_terms`](CrossFormatFact::derived_terms)); a link is never
///   authorized by only one side;
/// * the raw values correspond after normalization, or both facts expose a
///   parsed value that matches the authorized term's domain mapping.
///
/// Facts whose values coincide across different business domains are never
/// linked; each such fact is recorded as a
/// [`CrossFormatGapKind::UncorroboratedSameValue`] gap. Terms with no alias
/// entry in their domain produce [`CrossFormatGapKind::NoAliasForTerm`] gaps,
/// and terms matched by a disabled entry produce
/// [`CrossFormatGapKind::UnauthorizedAlias`] gaps.
pub fn trace_cross_format_relations(
    facts: &[CrossFormatFact],
    alias_table: &[AliasEntry],
) -> CrossFormatTraceReport {
    let mut links: Vec<CrossFormatLink> = Vec::new();
    let mut gaps: Vec<CrossFormatGap> = Vec::new();

    // First pass: record authorization gaps for facts whose terms hit a
    // disabled or missing alias entry inside their own domain.
    for fact in facts {
        let terms = fact_terms(fact);
        if terms.is_empty() {
            gaps.push(CrossFormatGap {
                kind: CrossFormatGapKind::NoAliasForTerm,
                fact_id: fact.id.clone(),
                business_domain: Some(fact.business_domain.clone()),
                detail: "fact carries no derived terms for alias matching".to_string(),
            });
            continue;
        }
        if find_authorized_entry(alias_table, &fact.business_domain, &terms).is_none() {
            if find_entry(alias_table, &fact.business_domain, &terms).is_some() {
                gaps.push(CrossFormatGap {
                    kind: CrossFormatGapKind::UnauthorizedAlias,
                    fact_id: fact.id.clone(),
                    business_domain: Some(fact.business_domain.clone()),
                    detail: "matched alias entry is not authorized".to_string(),
                });
            } else {
                gaps.push(CrossFormatGap {
                    kind: CrossFormatGapKind::NoAliasForTerm,
                    fact_id: fact.id.clone(),
                    business_domain: Some(fact.business_domain.clone()),
                    detail: "no alias entry in domain covers the fact terms".to_string(),
                });
            }
        }
    }

    // Second pass: confirm links pairwise within one domain.
    for i in 0..facts.len() {
        for j in (i + 1)..facts.len() {
            let a = &facts[i];
            let b = &facts[j];
            if a.business_domain != b.business_domain {
                // Cross-domain numeric coincidence: never a link. Flag both
                // facts when their raw or parsed values coincide.
                if values_coincide(a, b) {
                    gaps.push(CrossFormatGap {
                        kind: CrossFormatGapKind::UncorroboratedSameValue,
                        fact_id: a.id.clone(),
                        business_domain: Some(a.business_domain.clone()),
                        detail: format!(
                            "value coincides with fact {} of a different business domain",
                            b.id
                        ),
                    });
                    gaps.push(CrossFormatGap {
                        kind: CrossFormatGapKind::UncorroboratedSameValue,
                        fact_id: b.id.clone(),
                        business_domain: Some(b.business_domain.clone()),
                        detail: format!(
                            "value coincides with fact {} of a different business domain",
                            a.id
                        ),
                    });
                }
                continue;
            }
            let terms_a = fact_terms(a);
            let terms_b = fact_terms(b);
            let Some(entry) =
                find_shared_authorized_entry(alias_table, &a.business_domain, &terms_a, &terms_b)
            else {
                continue;
            };
            let Some(corroboration) = corroborate(a, b, &terms_a, &terms_b) else {
                continue;
            };
            links.push(CrossFormatLink {
                alias_id: entry.id.clone(),
                fact_id_a: a.id.clone(),
                fact_id_b: b.id.clone(),
                business_domain: a.business_domain.clone(),
                basis: corroborate_basis(corroboration).to_string(),
            });
        }
    }

    CrossFormatTraceReport {
        schema_version: CROSS_FORMAT_ALIAS_SCHEMA_VERSION.to_string(),
        links,
        gaps,
    }
}

/// Which kind of corroboration connected two same-domain facts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Corroboration {
    /// Raw values match and an authorized alias entry covers the terms.
    RawValue,
    /// Both parsed values match under an authorized alias entry.
    ParsedValue,
    /// A derived term of one fact is an alias of the counterpart's term.
    DerivedTerm,
}

fn corroborate_basis(c: Corroboration) -> &'static str {
    match c {
        Corroboration::RawValue => "raw_value_match",
        Corroboration::ParsedValue => "parsed_value_match",
        Corroboration::DerivedTerm => "derived_term_match",
    }
}

/// Do two facts expose the same numeric or textual value?
fn values_coincide(a: &CrossFormatFact, b: &CrossFormatFact) -> bool {
    if raw_values_equal(a, b) {
        return true;
    }
    match (&a.parsed_value, &b.parsed_value) {
        (Some(pa), Some(pb)) => normalize_term(pa) == normalize_term(pb),
        _ => false,
    }
}

/// Find the corroboration connecting two same-domain facts, if any.
fn corroborate(
    a: &CrossFormatFact,
    b: &CrossFormatFact,
    terms_a: &[String],
    terms_b: &[String],
) -> Option<Corroboration> {
    if raw_values_equal(a, b) {
        return Some(Corroboration::RawValue);
    }
    if let (Some(pa), Some(pb)) = (&a.parsed_value, &b.parsed_value) {
        if normalize_term(pa) == normalize_term(pb) {
            return Some(Corroboration::ParsedValue);
        }
    }
    // A derived term of one fact that is also an alias of the authorized
    // entry corroborates the link: the two facts surface the same business
    // term in different formats.
    if terms_a.iter().any(|t| terms_b.contains(t)) {
        return Some(Corroboration::DerivedTerm);
    }
    None
}

/// Parse a fact's parsed value (falling back to the raw value) as a finite
/// number. Returns `None` when unparseable or non-finite.
fn parse_numeric(fact: &CrossFormatFact) -> Option<f64> {
    let text = fact
        .parsed_value
        .as_deref()
        .or(Some(fact.raw_value.as_str()))?;
    let value: f64 = text.trim().parse().ok()?;
    if value.is_finite() {
        Some(value)
    } else {
        None
    }
}

/// Compare two parsed numbers, tolerating a few ULPs of binary floating-point
/// representation error (for example `0.00397 * 1000.0` versus `3.97`) while
/// still rejecting genuine value differences such as `0.00398` vs `3.97` ms.
fn numbers_approximately_equal(left: f64, right: f64) -> bool {
    let scale = left.abs().max(right.abs()).max(1.0);
    (left - right).abs() <= 8.0 * f64::EPSILON * scale
}

/// Find the authorized, active conversion rule inside `domain` bridging
/// `from` and `to`. Matching is symmetric: a `Days -> Hours` rule also
/// authorizes `Hours -> Days` (dividing instead of multiplying).
fn find_conversion_rule<'a>(
    rules: &'a [UnitConversionRule],
    domain: &str,
    from: &UnitKind,
    to: &UnitKind,
) -> Option<&'a UnitConversionRule> {
    rules.iter().find(|rule| {
        rule.business_domain == domain
            && rule.active
            && rule.factor.is_finite()
            && rule.factor > 0.0
            && ((rule.from_unit == *from && rule.to_unit == *to)
                || (rule.from_unit == *to && rule.to_unit == *from))
    })
}

/// Convert `value` from `from` into `to` under `rule`, or `None` when the rule
/// bridges the other direction.
fn convert_under_rule(
    value: f64,
    from: &UnitKind,
    to: &UnitKind,
    rule: &UnitConversionRule,
) -> Option<f64> {
    if rule.from_unit == *from && rule.to_unit == *to {
        Some(value * rule.factor)
    } else if rule.from_unit == *to && rule.to_unit == *from {
        Some(value / rule.factor)
    } else {
        None
    }
}

/// Compare `left` and `right` for cross-file equivalence.
///
/// The check proceeds in strict order, and every non-equivalent outcome
/// reports [`EquivalenceResult::bytes_identical`] honestly:
///
/// * a fact flagged with a missing document page yields
///   [`EquivalenceVerdict::MissingPageGap`];
/// * a fact whose locator has been invalidated yields
///   [`EquivalenceVerdict::StaleLocatorGap`];
/// * a fact whose formula is unknown yields [`EquivalenceVerdict::UnknownFormula`];
/// * facts in different business domains are refused outright;
/// * equal raw/parsed values with the same unit yield
///   [`EquivalenceVerdict::EquivalentAuthorized`];
/// * values in different units convert only under an active, authorized
///   [`UnitConversionRule`] (for example `30 Days == 720 Hours` with factor
///   `24`); without such a rule the verdict is
///   [`EquivalenceVerdict::UnauthorizedConversion`];
/// * otherwise the verdict is [`EquivalenceVerdict::DifferentValue`].
///
/// `left_formula_unknown`, `right_page_missing`, and `right_locator_stale`
/// let callers report extraction gaps observed upstream without re-deriving
/// them here. `left_bytes` and `right_bytes` feed the byte-identity flag:
/// when both are `Some` and equal, `bytes_identical` is `true` only for an
/// authorized equivalence; it is always `false` for gap verdicts.
#[allow(clippy::too_many_arguments)]
pub fn verify_cross_file_equivalence(
    left: &CrossFormatFact,
    right: &CrossFormatFact,
    conversion_rules: &[UnitConversionRule],
    left_formula_unknown: bool,
    right_page_missing: bool,
    right_locator_stale: bool,
    left_bytes: Option<&[u8]>,
    right_bytes: Option<&[u8]>,
) -> EquivalenceResult {
    let result = |verdict: EquivalenceVerdict, reason: EquivalenceReason| EquivalenceResult {
        schema_version: CROSS_FORMAT_EQUIVALENCE_SCHEMA_VERSION.to_string(),
        verdict,
        reason,
        bytes_identical: false,
    };

    // Extraction gaps take priority over any value comparison.
    if right_page_missing {
        return result(
            EquivalenceVerdict::MissingPageGap,
            EquivalenceReason::MissingPage,
        );
    }
    if right_locator_stale {
        return result(
            EquivalenceVerdict::StaleLocatorGap,
            EquivalenceReason::StaleLocator,
        );
    }
    if left_formula_unknown {
        return result(
            EquivalenceVerdict::UnknownFormula,
            EquivalenceReason::UnknownFormula,
        );
    }
    if left.business_domain != right.business_domain {
        return result(
            EquivalenceVerdict::DifferentValue,
            EquivalenceReason::DomainMismatch,
        );
    }

    let left_number = parse_numeric(left);
    let right_number = parse_numeric(right);
    let (Some(left_number), Some(right_number)) = (left_number, right_number) else {
        return result(
            EquivalenceVerdict::DifferentValue,
            EquivalenceReason::UnparseableValue,
        );
    };

    match (&left.unit, &right.unit) {
        (Some(left_unit), Some(right_unit)) if left_unit == right_unit => {
            let equal = numbers_approximately_equal(left_number, right_number);
            let bytes_identical = equal
                && (byte_digests_match(left, right)
                    || supplied_bytes_identical(left_bytes, right_bytes));
            let (verdict, reason) = if equal {
                (
                    EquivalenceVerdict::EquivalentAuthorized,
                    EquivalenceReason::NumericEqualSameUnit,
                )
            } else {
                (
                    EquivalenceVerdict::DifferentValue,
                    EquivalenceReason::SameUnitDifferent,
                )
            };
            EquivalenceResult {
                schema_version: CROSS_FORMAT_EQUIVALENCE_SCHEMA_VERSION.to_string(),
                verdict,
                reason,
                bytes_identical,
            }
        }
        (Some(left_unit), Some(right_unit)) => {
            // Different units: conversion requires an active authorized rule.
            let Some(rule) = find_conversion_rule(
                conversion_rules,
                &left.business_domain,
                left_unit,
                right_unit,
            ) else {
                return result(
                    EquivalenceVerdict::UnauthorizedConversion,
                    EquivalenceReason::ConversionNotAuthorized {
                        left_unit: left_unit.as_str().to_string(),
                        right_unit: right_unit.as_str().to_string(),
                    },
                );
            };
            let Some(converted) = convert_under_rule(left_number, left_unit, right_unit, rule)
            else {
                return result(
                    EquivalenceVerdict::UnauthorizedConversion,
                    EquivalenceReason::ConversionNotAuthorized {
                        left_unit: left_unit.as_str().to_string(),
                        right_unit: right_unit.as_str().to_string(),
                    },
                );
            };
            let equal = numbers_approximately_equal(converted, right_number);
            if equal {
                EquivalenceResult {
                    schema_version: CROSS_FORMAT_EQUIVALENCE_SCHEMA_VERSION.to_string(),
                    verdict: EquivalenceVerdict::EquivalentAuthorized,
                    reason: EquivalenceReason::ConvertedAuthorized {
                        rule_id: rule.id.clone(),
                    },
                    // Converted equivalence never asserts byte identity: the
                    // source bytes differ by construction across units.
                    bytes_identical: false,
                }
            } else {
                result(
                    EquivalenceVerdict::DifferentValue,
                    EquivalenceReason::SameUnitDifferent,
                )
            }
        }
        _ => result(
            EquivalenceVerdict::DifferentValue,
            EquivalenceReason::MissingOrIncomparableUnit,
        ),
    }
}

/// Do both facts carry matching byte digests?
fn byte_digests_match(left: &CrossFormatFact, right: &CrossFormatFact) -> bool {
    match (&left.byte_digest, &right.byte_digest) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

/// Are the supplied byte slices present and equal?
fn supplied_bytes_identical(left: Option<&[u8]>, right: Option<&[u8]>) -> bool {
    match (left, right) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Deterministic structured config extraction
// ---------------------------------------------------------------------------

const PROSE_EXCLUDED_ERROR: &str =
    "prose formats are excluded from local structured config key extraction";

fn config_file_name(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

/// Return whether `path` names a deterministic structured config file.
///
/// Only dotenv files (`.env` or `.env.*`), `.json` documents and `.toml`
/// documents are accepted. Prose and binary formats are intentionally rejected
/// so local alias extraction never derives keys or contradictions from
/// unstructured text.
#[must_use]
pub fn is_structured_config_path(path: &str) -> bool {
    let file_name = config_file_name(path).to_ascii_lowercase();
    let is_env =
        file_name == ".env" || (file_name.starts_with(".env.") && file_name.len() > ".env.".len());
    let is_json = file_name.ends_with(".json") && file_name.len() > ".json".len();
    let is_toml = file_name.ends_with(".toml") && file_name.len() > ".toml".len();
    is_env || is_json || is_toml
}

struct RawConfigFact {
    key_path: String,
    leaf_key: String,
    raw_value: String,
    parsed_value: Option<String>,
    location: SourceLocation,
}

fn derived_terms_for_key(key_path: &str, leaf_key: &str) -> Vec<String> {
    let mut terms = Vec::new();
    for term in [key_path, leaf_key] {
        if term.is_empty() {
            continue;
        }
        if !terms
            .iter()
            .any(|existing: &String| existing.as_str() == term)
        {
            terms.push(term.to_string());
        }
    }
    terms
}

/// Extract deterministic key-value facts from a structured config file.
///
/// Supported inputs are narrowed to `.env` (or `.env.*`) `KEY=VALUE` lines,
/// `.json` objects flattened into canonical dotted key paths, and `.toml`
/// `[table]` / `[a.b]` / dotted-key assignments. Values are parsed without any
/// prose polarity, antonym, or sentence-diff heuristics. Every extracted fact
/// carries its format-specific [`SourceLocation`] and key-derived
/// [`CrossFormatFact::derived_terms`] so
/// [`trace_cross_format_relations`] can link matching keys across formats.
///
/// # Errors
///
/// Returns `Err("prose formats are excluded from local structured config key
/// extraction")` for `.md`, `.txt`, `.docx` and every other non-structured
/// path, and returns a descriptive error for malformed `.env`, `.json` or
/// `.toml` content.
pub fn extract_structured_config_facts(
    path: &str,
    content: &str,
    business_domain: &str,
) -> Result<Vec<CrossFormatFact>, String> {
    if !is_structured_config_path(path) {
        return Err(PROSE_EXCLUDED_ERROR.to_string());
    }
    let file_name = config_file_name(path).to_ascii_lowercase();
    let (format, entries) = if file_name == ".env" || file_name.starts_with(".env.") {
        (FormatKind::Env, extract_env_entries(content)?)
    } else if file_name.ends_with(".json") {
        (FormatKind::Json, extract_json_entries(content)?)
    } else if file_name.ends_with(".toml") {
        (FormatKind::Toml, extract_toml_entries(content)?)
    } else {
        return Err(PROSE_EXCLUDED_ERROR.to_string());
    };
    let byte_digest = crate::ContentRevision::of_bytes(content.as_bytes()).0;
    Ok(entries
        .into_iter()
        .enumerate()
        .map(|(index, entry)| CrossFormatFact {
            id: format!("{file_name}#{index}:{}", entry.key_path),
            format,
            business_domain: business_domain.to_string(),
            raw_value: entry.raw_value,
            parsed_value: entry.parsed_value,
            unit: None,
            derived_terms: derived_terms_for_key(&entry.key_path, &entry.leaf_key),
            location: entry.location,
            byte_digest: Some(byte_digest.clone()),
        })
        .collect())
}

fn is_valid_env_key(key: &str) -> bool {
    !key.is_empty()
        && key.chars().all(|character| {
            character.is_ascii_alphanumeric()
                || character == '_'
                || character == '-'
                || character == '.'
        })
}

fn parse_env_value(raw: &str) -> String {
    if let Some(rest) = raw.strip_prefix('"') {
        let mut escaped = false;
        for (index, character) in rest.char_indices() {
            if escaped {
                escaped = false;
                continue;
            }
            match character {
                '\\' => escaped = true,
                '"' => return unescape_basic(&rest[..index]),
                _ => {}
            }
        }
        return raw.to_string();
    }
    if let Some(rest) = raw.strip_prefix('\'') {
        if let Some(end) = rest.find('\'') {
            return rest[..end].to_string();
        }
        return raw.to_string();
    }
    let mut previous_whitespace = false;
    for (index, character) in raw.char_indices() {
        if character == '#' && previous_whitespace {
            return raw[..index].trim().to_string();
        }
        previous_whitespace = character.is_whitespace();
    }
    raw.trim().to_string()
}

fn extract_env_entries(content: &str) -> Result<Vec<RawConfigFact>, String> {
    let mut entries = Vec::new();
    for (index, line) in content.lines().enumerate() {
        let line_number = index + 1;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let body = trimmed
            .strip_prefix("export ")
            .map(str::trim_start)
            .unwrap_or(trimmed);
        let Some((key_part, value_part)) = body.split_once('=') else {
            return Err(format!(
                "invalid .env assignment at line {line_number}: missing '='"
            ));
        };
        let key = key_part.trim();
        if !is_valid_env_key(key) {
            return Err(format!(
                "invalid .env assignment at line {line_number}: invalid key"
            ));
        }
        let raw_value = value_part.trim().to_string();
        let parsed_value = parse_env_value(&raw_value);
        entries.push(RawConfigFact {
            key_path: key.to_string(),
            leaf_key: key.to_string(),
            raw_value,
            parsed_value: Some(parsed_value),
            location: SourceLocation::EnvKey {
                key: key.to_string(),
            },
        });
    }
    Ok(entries)
}

fn extract_json_entries(content: &str) -> Result<Vec<RawConfigFact>, String> {
    let value: serde_json::Value = serde_json::from_str(content)
        .map_err(|error| format!("invalid JSON structured config: {error}"))?;
    let serde_json::Value::Object(map) = value else {
        return Err("invalid JSON structured config: root must be an object".to_string());
    };
    let mut entries = Vec::new();
    flatten_json_object(&map, "", &mut entries);
    Ok(entries)
}

fn flatten_json_object(
    map: &serde_json::Map<String, serde_json::Value>,
    prefix: &str,
    entries: &mut Vec<RawConfigFact>,
) {
    let mut keys: Vec<&String> = map.keys().collect();
    keys.sort();
    for key in keys {
        let Some(value) = map.get(key.as_str()) else {
            continue;
        };
        let path = if prefix.is_empty() {
            key.clone()
        } else {
            format!("{prefix}.{key}")
        };
        match value {
            serde_json::Value::Object(nested) => {
                if !nested.is_empty() {
                    flatten_json_object(nested, &path, entries);
                }
            }
            leaf => {
                let (raw_value, parsed_value) = json_leaf_value(leaf);
                entries.push(RawConfigFact {
                    key_path: path.clone(),
                    leaf_key: key.clone(),
                    raw_value,
                    parsed_value,
                    location: SourceLocation::JsonKeyPath { path },
                });
            }
        }
    }
}

fn json_leaf_value(value: &serde_json::Value) -> (String, Option<String>) {
    match value {
        serde_json::Value::String(text) => {
            let raw = serde_json::to_string(text).unwrap_or_else(|_| format!("\"{text}\""));
            (raw, Some(text.clone()))
        }
        serde_json::Value::Number(number) => {
            let value = number.to_string();
            (value.clone(), Some(value))
        }
        serde_json::Value::Bool(flag) => {
            let value = (if *flag { "true" } else { "false" }).to_string();
            (value.clone(), Some(value))
        }
        serde_json::Value::Null => ("null".to_string(), None),
        other => {
            let serialized = other.to_string();
            (serialized.clone(), Some(serialized))
        }
    }
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_basic = false;
    let mut in_literal = false;
    let mut escaped = false;
    for (index, character) in line.char_indices() {
        if in_basic {
            if escaped {
                escaped = false;
            } else if character == '\\' {
                escaped = true;
            } else if character == '"' {
                in_basic = false;
            }
            continue;
        }
        if in_literal {
            if character == '\'' {
                in_literal = false;
            }
            continue;
        }
        match character {
            '"' => in_basic = true,
            '\'' => in_literal = true,
            '#' => return &line[..index],
            _ => {}
        }
    }
    line
}

fn find_unquoted_equals(line: &str) -> Option<usize> {
    let mut in_basic = false;
    let mut in_literal = false;
    let mut escaped = false;
    for (index, character) in line.char_indices() {
        if in_basic {
            if escaped {
                escaped = false;
            } else if character == '\\' {
                escaped = true;
            } else if character == '"' {
                in_basic = false;
            }
            continue;
        }
        if in_literal {
            if character == '\'' {
                in_literal = false;
            }
            continue;
        }
        match character {
            '"' => in_basic = true,
            '\'' => in_literal = true,
            '=' => return Some(index),
            _ => {}
        }
    }
    None
}

fn unescape_basic(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    let mut chars = input.chars();
    while let Some(character) = chars.next() {
        if character != '\\' {
            output.push(character);
            continue;
        }
        match chars.next() {
            Some('n') => output.push('\n'),
            Some('r') => output.push('\r'),
            Some('t') => output.push('\t'),
            Some('"') => output.push('"'),
            Some('\'') => output.push('\''),
            Some('\\') => output.push('\\'),
            Some(other) => {
                output.push('\\');
                output.push(other);
            }
            None => output.push('\\'),
        }
    }
    output
}

fn parse_toml_basic_string(input: &str, line_number: usize) -> Result<(String, &str), String> {
    let Some(rest) = input.strip_prefix('"') else {
        return Err(format!("invalid TOML string at line {line_number}"));
    };
    let mut escaped = false;
    for (index, character) in rest.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match character {
            '\\' => escaped = true,
            '"' => return Ok((unescape_basic(&rest[..index]), &rest[index + 1..])),
            _ => {}
        }
    }
    Err(format!("unterminated TOML string at line {line_number}"))
}

fn parse_toml_literal_string(input: &str, line_number: usize) -> Result<(String, &str), String> {
    let Some(rest) = input.strip_prefix('\'') else {
        return Err(format!("invalid TOML string at line {line_number}"));
    };
    match rest.find('\'') {
        Some(index) => Ok((rest[..index].to_string(), &rest[index + 1..])),
        None => Err(format!("unterminated TOML string at line {line_number}")),
    }
}

fn parse_toml_dotted_key(input: &str, line_number: usize) -> Result<Vec<String>, String> {
    let mut segments = Vec::new();
    let mut rest = input.trim();
    if rest.is_empty() {
        return Err(format!("invalid TOML key at line {line_number}: empty key"));
    }
    loop {
        rest = rest.trim_start();
        if rest.is_empty() {
            return Err(format!(
                "invalid TOML key at line {line_number}: empty segment"
            ));
        }
        let (segment, remainder) = if rest.starts_with('"') {
            let (segment, remainder) = parse_toml_basic_string(rest, line_number)?;
            let after = remainder.trim_start();
            if !after.is_empty() && !after.starts_with('.') {
                return Err(format!(
                    "invalid TOML key at line {line_number}: expected '.'"
                ));
            }
            (segment, after)
        } else if rest.starts_with('\'') {
            let (segment, remainder) = parse_toml_literal_string(rest, line_number)?;
            let after = remainder.trim_start();
            if !after.is_empty() && !after.starts_with('.') {
                return Err(format!(
                    "invalid TOML key at line {line_number}: expected '.'"
                ));
            }
            (segment, after)
        } else {
            let end = rest
                .find(|character: char| character == '.' || character.is_whitespace())
                .unwrap_or(rest.len());
            let segment = &rest[..end];
            if segment.is_empty()
                || !segment.chars().all(|character| {
                    character.is_ascii_alphanumeric() || character == '_' || character == '-'
                })
            {
                return Err(format!("invalid TOML key at line {line_number}"));
            }
            (segment.to_string(), &rest[end..])
        };
        if segment.is_empty() {
            return Err(format!(
                "invalid TOML key at line {line_number}: empty segment"
            ));
        }
        segments.push(segment);
        rest = remainder.trim_start();
        if rest.is_empty() {
            break;
        }
        let Some(after_dot) = rest.strip_prefix('.') else {
            return Err(format!(
                "invalid TOML key at line {line_number}: expected '.'"
            ));
        };
        rest = after_dot;
    }
    Ok(segments)
}

fn parse_toml_value(token: &str, line_number: usize) -> Result<String, String> {
    if token.is_empty() {
        return Err(format!(
            "invalid TOML value at line {line_number}: empty value"
        ));
    }
    if token.starts_with('"') {
        let (value, remainder) = parse_toml_basic_string(token, line_number)?;
        if !remainder.trim().is_empty() {
            return Err(format!("invalid TOML string at line {line_number}"));
        }
        return Ok(value);
    }
    if token.starts_with('\'') {
        let (value, remainder) = parse_toml_literal_string(token, line_number)?;
        if !remainder.trim().is_empty() {
            return Err(format!("invalid TOML string at line {line_number}"));
        }
        return Ok(value);
    }
    if token == "true" || token == "false" {
        return Ok(token.to_string());
    }
    if token.starts_with('[') || token.starts_with('{') {
        return Err(format!(
            "unsupported TOML value at line {line_number}: arrays and inline tables are not extracted"
        ));
    }
    let mut has_digit = false;
    for character in token.chars() {
        match character {
            '0'..='9' => has_digit = true,
            '+' | '-' | '.' | '_' | 'e' | 'E' => {}
            _ => {
                return Err(format!(
                    "unsupported TOML value `{token}` at line {line_number}"
                ));
            }
        }
    }
    if !has_digit {
        return Err(format!(
            "unsupported TOML value `{token}` at line {line_number}"
        ));
    }
    let normalized = token.replace('_', "");
    let parsed: f64 = normalized
        .parse()
        .map_err(|_| format!("invalid TOML number `{token}` at line {line_number}"))?;
    if !parsed.is_finite() {
        return Err(format!(
            "invalid TOML number `{token}` at line {line_number}"
        ));
    }
    Ok(normalized)
}

fn extract_toml_entries(content: &str) -> Result<Vec<RawConfigFact>, String> {
    let mut entries = Vec::new();
    let mut current_table: Vec<String> = Vec::new();
    let mut seen_paths: BTreeSet<String> = BTreeSet::new();
    for (index, raw_line) in content.lines().enumerate() {
        let line_number = index + 1;
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            if line.starts_with("[[") {
                return Err(format!(
                    "unsupported TOML array table at line {line_number}"
                ));
            }
            let Some(inner) = line
                .strip_prefix('[')
                .and_then(|rest| rest.strip_suffix(']'))
            else {
                return Err(format!("invalid TOML table header at line {line_number}"));
            };
            current_table = parse_toml_dotted_key(inner, line_number)?;
            continue;
        }
        let Some(equals_index) = find_unquoted_equals(line) else {
            return Err(format!(
                "invalid TOML assignment at line {line_number}: missing '='"
            ));
        };
        let lhs = &line[..equals_index];
        let rhs = line[equals_index + 1..].trim();
        if rhs.is_empty() {
            return Err(format!(
                "invalid TOML assignment at line {line_number}: missing value"
            ));
        }
        let key_segments = parse_toml_dotted_key(lhs, line_number)?;
        let mut path_segments = current_table.clone();
        path_segments.extend(key_segments.iter().cloned());
        let path = path_segments.join(".");
        if !seen_paths.insert(path.clone()) {
            return Err(format!("duplicate TOML key `{path}` at line {line_number}"));
        }
        let leaf_key = key_segments.last().cloned().unwrap_or_default();
        let parsed_value = parse_toml_value(rhs, line_number)?;
        entries.push(RawConfigFact {
            key_path: path.clone(),
            leaf_key,
            raw_value: rhs.to_string(),
            parsed_value: Some(parsed_value),
            location: SourceLocation::TomlKeyPath { key_path: path },
        });
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fact(
        id: &str,
        format: FormatKind,
        domain: &str,
        raw: &str,
        terms: &[&str],
    ) -> CrossFormatFact {
        CrossFormatFact {
            id: id.to_string(),
            format,
            business_domain: domain.to_string(),
            raw_value: raw.to_string(),
            parsed_value: Some(raw.to_string()),
            unit: None,
            derived_terms: terms.iter().map(|t| t.to_string()).collect(),
            location: SourceLocation::CodeTextLine { line: 1 },
            byte_digest: None,
        }
    }

    fn retention_entry() -> AliasEntry {
        AliasEntry {
            id: "alias-retention".to_string(),
            business_domain: "data-retention".to_string(),
            aliases: vec!["保留天数".to_string(), "retention_days".to_string()],
            authorized: true,
        }
    }

    #[test]
    fn same_domain_alias_links_and_cross_domain_value_is_flagged() {
        let facts = vec![
            fact(
                "md",
                FormatKind::Markdown,
                "data-retention",
                "30",
                &["保留天数"],
            ),
            fact(
                "json",
                FormatKind::Json,
                "data-retention",
                "30",
                &["retention_days"],
            ),
            fact("other", FormatKind::Xlsx, "quota", "30", &["quota_limit"]),
        ];
        let report = trace_cross_format_relations(&facts, &[retention_entry()]);
        assert_eq!(report.links.len(), 1);
        assert_eq!(report.links[0].alias_id, "alias-retention");
        assert!(
            report
                .gaps
                .iter()
                .any(|g| g.kind == CrossFormatGapKind::UncorroboratedSameValue
                    && g.fact_id == "other")
        );
    }

    #[test]
    fn unit_conversion_requires_active_rule() {
        let mut days = fact(
            "days",
            FormatKind::Markdown,
            "data-retention",
            "30",
            &["保留天数"],
        );
        days.unit = Some(UnitKind::Days);
        let mut hours = fact(
            "hours",
            FormatKind::Xlsx,
            "data-retention",
            "720",
            &["retention_hours"],
        );
        hours.unit = Some(UnitKind::Hours);

        let denied =
            verify_cross_file_equivalence(&days, &hours, &[], false, false, false, None, None);
        assert_eq!(denied.verdict, EquivalenceVerdict::UnauthorizedConversion);
        assert!(!denied.bytes_identical);

        let rule = UnitConversionRule {
            id: "days-hours".to_string(),
            from_unit: UnitKind::Days,
            to_unit: UnitKind::Hours,
            factor: 24.0,
            business_domain: "data-retention".to_string(),
            active: true,
        };
        let allowed =
            verify_cross_file_equivalence(&days, &hours, &[rule], false, false, false, None, None);
        assert_eq!(allowed.verdict, EquivalenceVerdict::EquivalentAuthorized);
        assert!(!allowed.bytes_identical);
    }

    #[test]
    fn gap_verdicts_precede_value_comparison() {
        let days = fact(
            "days",
            FormatKind::Markdown,
            "data-retention",
            "30",
            &["保留天数"],
        );
        let hours = fact(
            "hours",
            FormatKind::Xlsx,
            "data-retention",
            "720",
            &["retention_hours"],
        );
        let missing = verify_cross_file_equivalence(
            &days,
            &hours,
            &[],
            false,
            true,
            false,
            Some(b"30"),
            Some(b"720"),
        );
        assert_eq!(missing.verdict, EquivalenceVerdict::MissingPageGap);
        assert!(!missing.bytes_identical);
        let stale = verify_cross_file_equivalence(
            &days,
            &hours,
            &[],
            false,
            false,
            true,
            Some(b"30"),
            Some(b"30"),
        );
        assert_eq!(stale.verdict, EquivalenceVerdict::StaleLocatorGap);
        assert!(!stale.bytes_identical);
        let unknown = verify_cross_file_equivalence(
            &days,
            &hours,
            &[],
            true,
            false,
            false,
            Some(b"30"),
            Some(b"720"),
        );
        assert_eq!(unknown.verdict, EquivalenceVerdict::UnknownFormula);
        assert!(!unknown.bytes_identical);
    }

    #[test]
    fn one_sided_unauthorized_term_is_not_linked_on_value_coincidence() {
        let facts = vec![
            fact(
                "authorized",
                FormatKind::Json,
                "data-retention",
                "100",
                &["retention_days"],
            ),
            fact(
                "unauthorized",
                FormatKind::Markdown,
                "data-retention",
                "100",
                &["secret_col"],
            ),
        ];
        let report = trace_cross_format_relations(&facts, &[retention_entry()]);
        assert!(
            report.links.is_empty(),
            "a fact whose term no shared authorized entry covers must not link: {:?}",
            report.links
        );
        assert!(report.gaps.iter().any(|gap| {
            gap.fact_id == "unauthorized" && gap.kind == CrossFormatGapKind::NoAliasForTerm
        }));
    }

    #[test]
    fn unit_conversion_tolerates_ulp_rounding_and_rejects_real_mismatch() {
        let mut seconds = fact(
            "seconds",
            FormatKind::CodeText,
            "latency",
            "0.00397",
            &["timeout_seconds"],
        );
        seconds.unit = Some(UnitKind::Custom("seconds".to_string()));
        let mut millis = fact(
            "millis",
            FormatKind::Json,
            "latency",
            "3.97",
            &["timeout_ms"],
        );
        millis.unit = Some(UnitKind::Custom("milliseconds".to_string()));
        let rule = UnitConversionRule {
            id: "seconds-to-millis".to_string(),
            from_unit: UnitKind::Custom("seconds".to_string()),
            to_unit: UnitKind::Custom("milliseconds".to_string()),
            factor: 1000.0,
            business_domain: "latency".to_string(),
            active: true,
        };

        let equivalent = verify_cross_file_equivalence(
            &seconds,
            &millis,
            std::slice::from_ref(&rule),
            false,
            false,
            false,
            None,
            None,
        );
        assert_eq!(
            equivalent.verdict,
            EquivalenceVerdict::EquivalentAuthorized,
            "0.00397 s * 1000 must equal 3.97 ms across ULP rounding"
        );
        assert_eq!(
            equivalent.reason,
            EquivalenceReason::ConvertedAuthorized {
                rule_id: "seconds-to-millis".to_string(),
            }
        );
        assert!(!equivalent.bytes_identical);

        let mut slightly_off = fact(
            "seconds-off",
            FormatKind::CodeText,
            "latency",
            "0.00398",
            &["timeout_seconds"],
        );
        slightly_off.unit = Some(UnitKind::Custom("seconds".to_string()));
        let different = verify_cross_file_equivalence(
            &slightly_off,
            &millis,
            &[rule],
            false,
            false,
            false,
            None,
            None,
        );
        assert_eq!(different.verdict, EquivalenceVerdict::DifferentValue);
    }

    #[test]
    fn structured_config_paths_are_narrow_and_prose_is_rejected() {
        for path in [
            ".env",
            ".env.local",
            "config/.env.production",
            "config/policy.json",
            "config\\policy.toml",
            "SETTINGS.JSON",
        ] {
            assert!(
                is_structured_config_path(path),
                "{path} should be structured"
            );
        }
        for path in [
            "README.md",
            "docs/policy.txt",
            "docs/spec.docx",
            "config/policy.yaml",
            "env",
            "foo.env",
            ".json",
            ".toml",
            "",
        ] {
            assert!(
                !is_structured_config_path(path),
                "{path} must not be treated as structured config"
            );
        }

        let expected = "prose formats are excluded from local structured config key extraction";
        for path in ["docs/policy.md", "notes/readme.txt", "spec/policy.docx"] {
            let error = extract_structured_config_facts(
                path,
                "retention_days: keep 30, never delete; the policy is not 90 days.",
                "data-retention",
            )
            .expect_err("prose input must be rejected");
            assert_eq!(error, expected, "unexpected prose rejection for {path}");
        }
    }

    #[test]
    fn structured_config_extraction_links_env_json_toml_keys_cross_format() {
        let env = extract_structured_config_facts(
            "config/.env.production",
            "# retention policy\nexport RETENTION_DAYS=30\nFEATURE_FLAG=true\n",
            "data-retention",
        )
        .expect("env extraction");
        let json = extract_structured_config_facts(
            "config/policy.json",
            r#"{"policy": {"retention_days": 30}, "enabled": true}"#,
            "data-retention",
        )
        .expect("json extraction");
        let toml = extract_structured_config_facts(
            "config/policy.toml",
            "# policy\n[policy]\nretention_days = 30\nenabled = true\n",
            "data-retention",
        )
        .expect("toml extraction");

        assert_eq!(env[0].format, FormatKind::Env);
        assert_eq!(env[0].raw_value, "30");
        assert_eq!(env[0].parsed_value.as_deref(), Some("30"));
        assert_eq!(
            env[0].location,
            SourceLocation::EnvKey {
                key: "RETENTION_DAYS".to_string()
            }
        );
        assert!(env[0]
            .derived_terms
            .iter()
            .any(|term| term.eq_ignore_ascii_case("retention_days")));

        let json_retention = json
            .iter()
            .find(|fact| {
                matches!(
                    &fact.location,
                    SourceLocation::JsonKeyPath { path } if path == "policy.retention_days"
                )
            })
            .expect("json dotted key path");
        assert_eq!(json_retention.format, FormatKind::Json);
        assert_eq!(json_retention.raw_value, "30");
        assert_eq!(json_retention.parsed_value.as_deref(), Some("30"));
        assert!(json_retention
            .derived_terms
            .iter()
            .any(|term| term == "retention_days"));

        let toml_retention = toml
            .iter()
            .find(|fact| {
                matches!(
                    &fact.location,
                    SourceLocation::TomlKeyPath { key_path } if key_path == "policy.retention_days"
                )
            })
            .expect("toml dotted key path");
        assert_eq!(toml_retention.format, FormatKind::Toml);
        assert_eq!(toml_retention.raw_value, "30");
        assert_eq!(toml_retention.parsed_value.as_deref(), Some("30"));
        assert!(toml_retention
            .derived_terms
            .iter()
            .any(|term| term == "retention_days"));

        let alias = AliasEntry {
            id: "retention-days".to_string(),
            business_domain: "data-retention".to_string(),
            aliases: vec!["RETENTION_DAYS".to_string(), "retention_days".to_string()],
            authorized: true,
        };
        let facts: Vec<CrossFormatFact> = env.into_iter().chain(json).chain(toml).collect();
        let report = trace_cross_format_relations(&facts, std::slice::from_ref(&alias));

        // Three retention facts (env, json, toml) produce three pairwise links.
        assert_eq!(
            report.links.len(),
            3,
            "expected env/json/toml retention links: {:?}",
            report.links
        );
        assert!(report
            .links
            .iter()
            .all(|link| link.business_domain == "data-retention"));
        assert!(report
            .gaps
            .iter()
            .all(|gap| gap.kind != CrossFormatGapKind::UncorroboratedSameValue));
    }

    #[test]
    fn toml_parser_handles_tables_dotted_keys_comments_and_scalars() {
        let content = "# top comment\n[server]\nport = 8080 # inline comment\nenabled = true\nname = \"api\"\n[a.b]\nflag = false\n\"quoted.key\" = 'literal'\ndotted.sub = 1.5\n";
        let facts = extract_structured_config_facts("config/app.toml", content, "ops")
            .expect("toml extraction");
        let find = |key_path: &str| {
            facts
                .iter()
                .find(|fact| {
                    matches!(
                        &fact.location,
                        SourceLocation::TomlKeyPath { key_path: found } if found == key_path
                    )
                })
                .unwrap_or_else(|| panic!("missing TOML key path {key_path}: {facts:?}"))
        };

        assert_eq!(find("server.port").parsed_value.as_deref(), Some("8080"));
        assert_eq!(find("server.port").raw_value, "8080");
        assert_eq!(find("server.enabled").parsed_value.as_deref(), Some("true"));
        assert_eq!(find("server.name").parsed_value.as_deref(), Some("api"));
        assert_eq!(find("server.name").raw_value, "\"api\"");
        assert_eq!(find("a.b.flag").parsed_value.as_deref(), Some("false"));
        assert_eq!(
            find("a.b.quoted.key").parsed_value.as_deref(),
            Some("literal")
        );
        assert_eq!(find("a.b.dotted.sub").parsed_value.as_deref(), Some("1.5"));
    }

    #[test]
    fn structured_config_parsers_fail_closed_on_malformed_input() {
        assert!(extract_structured_config_facts("a.json", "{\"key\": }", "d").is_err());
        assert!(extract_structured_config_facts("a.json", "[1, 2, 3]", "d").is_err());
        assert!(extract_structured_config_facts("a.toml", "[table\nkey = 1\n", "d").is_err());
        assert!(extract_structured_config_facts("a.toml", "key = [1, 2]\n", "d").is_err());
        assert!(extract_structured_config_facts("a.toml", "key = 1\nkey = 2\n", "d").is_err());
        assert!(extract_structured_config_facts(".env", "NOT_AN_ASSIGNMENT\n", "d").is_err());
        assert!(extract_structured_config_facts(".env", "INVALID KEY=1\n", "d").is_err());
    }
}
