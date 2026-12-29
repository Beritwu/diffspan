//! Headless DOCX/OOXML part extraction and unparsed-PDF failure tracking.
//!
//! This module provides bounded, dependency-light readers for two document
//! formats used by the DiffSpan comparison pipeline:
//!
//! * DOCX / OOXML packages (ZIP containers) are read through the `zip`
//!   crate under hard member-count and byte budgets (streamed through a
//!   bounded reader), then reduced to visible `<w:t>` paragraph text parsed
//!   with `quick-xml` plus a raw-byte hash of the member.
//! * PDF documents are parsed through the `pdf_oxide` crate under the same
//!   member and byte budgets. Any page whose content stream fails strict
//!   decoding is recorded as an undecodable scope instead of aborting the
//!   whole extraction, so readable pages can still be compared.
//!
//! The central correctness property (V33): `visible_text_equivalent` and
//! `original_bytes_equivalent` are computed on independent axes. Two packages
//! with identical visible text but different `word/header1.xml` or
//! `word/styles.xml` bytes report `visible_text_equivalent == true` together
//! with `original_bytes_equivalent == false`; the module never concludes that
//! original document bytes are identical unless every raw member hash matches.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Read};
use std::panic::{catch_unwind, AssertUnwindSafe};

use flate2::read::{DeflateDecoder, ZlibDecoder};
use pdf_oxide::extractors::TextExtractor;
use pdf_oxide::object::Object;
use pdf_oxide::PdfDocument;
use quick_xml::events::Event;
use quick_xml::{Reader, XmlVersion};
use serde::{Deserialize, Serialize};
use zip::ZipArchive;

/// Hard budgets applied while extracting parts from a document container.
///
/// Both limits protect the comparison pipeline from hostile or oversized
/// inputs: `max_members` caps how many container members are enumerated, and
/// `max_uncompressed_bytes` caps the total decompressed size accepted for
/// extracted parts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentExtractLimits {
    /// Maximum number of container members considered during extraction.
    pub max_members: usize,
    /// Maximum total uncompressed bytes accepted for extracted parts.
    pub max_uncompressed_bytes: usize,
}

impl Default for DocumentExtractLimits {
    fn default() -> Self {
        Self {
            max_members: 256,
            max_uncompressed_bytes: 16 * 1024 * 1024,
        }
    }
}

/// Coverage status of a document comparison.
///
/// `Partial` records the scopes (page identifiers or container scopes) that
/// could not be decoded; the comparison still proceeds for every readable
/// scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DocumentCoverage {
    /// Every scope of both documents was fully parsed and compared.
    Complete,
    /// Some scopes failed to decode; `failed_scopes` lists them deterministically.
    Partial {
        /// Failed scope identifiers, e.g. `"page:2"` or `"zip:member-budget"`.
        failed_scopes: Vec<String>,
    },
}

/// One extracted document part (OOXML ZIP member) with visible text and a
/// raw-byte hash of the member payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedPart {
    /// Container member name, e.g. `word/document.xml`.
    pub part_name: String,
    /// Visible text extracted from the part (paragraph text for OOXML parts).
    pub visible_text: String,
    /// Raw-byte hash of the member payload, used to detect structural or
    /// stylistic differences independent of visible text.
    pub raw_part_hash: String,
}

/// Per-part comparison verdict for one document part.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentPartDiff {
    /// Container member name this diff refers to.
    pub part_name: String,
    /// `true` when the visible text of the part differs between the documents.
    pub visible_text_differs: bool,
    /// `true` when the raw part bytes (structure or style) differ.
    pub structure_or_style_differs: bool,
    /// Human-readable status: `identical`, `structure_or_style_differs`,
    /// `text_differs`, `text_and_structure_differs`, or `part_scope_differs`.
    pub status: String,
}

/// Final comparison report for two document inputs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentDiffReport {
    /// `true` only when every readable scope on both sides has identical
    /// visible text. Never `true` while uncovered scopes exist.
    pub visible_text_equivalent: bool,
    /// `true` only when every raw part byte (member hash) matches across the
    /// whole container. Never `true` while uncovered scopes exist.
    pub original_bytes_equivalent: bool,
    /// Overall parse coverage of the comparison.
    pub coverage: DocumentCoverage,
    /// Per-part comparison verdicts.
    pub part_diffs: Vec<DocumentPartDiff>,
    /// `true` when extraction was cut short by budget limits.
    pub truncated: bool,
    /// `true` when extraction was truncated or any scope failed to decode
    /// (`truncated || coverage != DocumentCoverage::Complete`).
    #[serde(default)]
    pub coverage_incomplete: bool,
    /// Human-readable warnings explaining degraded comparisons.
    pub warnings: Vec<String>,
}

/// Result of a successful DOCX/OOXML part extraction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocumentExtraction {
    /// Extracted parts, sorted by member name.
    pub parts: Vec<ExtractedPart>,
    /// Coverage of the extraction itself.
    pub coverage: DocumentCoverage,
    /// Warnings produced while extracting.
    pub warnings: Vec<String>,
    /// `true` when extraction was cut short by budget limits.
    pub truncated: bool,
}

/// Errors produced while extracting parts from a document container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DocumentExtractError {
    /// The container is not a readable ZIP archive.
    NotZip(String),
    /// The member-count or uncompressed-byte budget was exceeded.
    BudgetExceeded(String),
    /// A member's compressed payload could not be decoded.
    MemberDecode(String),
    /// A container header or directory structure is malformed or truncated.
    InvalidContainer(String),
}

impl std::fmt::Display for DocumentExtractError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotZip(m) => write!(f, "not a ZIP archive: {m}"),
            Self::BudgetExceeded(m) => write!(f, "budget exceeded: {m}"),
            Self::MemberDecode(m) => write!(f, "member decode failed: {m}"),
            Self::InvalidContainer(m) => write!(f, "invalid container: {m}"),
        }
    }
}

impl std::error::Error for DocumentExtractError {}

/// One extracted page of a simple PDF, or a recorded decode failure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PdfPage {
    /// Page scope identifier, e.g. `"page:2"`.
    pub scope: String,
    /// Visible text extracted from the page content stream, empty when the
    /// page could not be decoded.
    pub text: String,
    /// `true` when the page failed strict decoding; the scope is then
    /// reported through [`DocumentCoverage::Partial`].
    pub undecodable: bool,
    /// Human-readable reason explaining why this page is `undecodable`, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostic: Option<String>,
}

const DOCX_TEXT_PARTS: &str = "word/";
const OOXML_TEXT_STEMS: [&str; 7] = [
    "document.xml",
    "header",
    "footer",
    "styles.xml",
    "footnotes.xml",
    "endnotes.xml",
    "comments.xml",
];
const DOCX_CONTENT_TYPES_NAME: &str = "[Content_Types].xml";
const DOCX_MAIN_PART_NAME: &str = "word/document.xml";

/// Extracts visible text and raw part hashes from a DOCX/OOXML ZIP package.
///
/// The parser walks the ZIP central directory, enforces [`DocumentExtractLimits`]
/// on member count and total uncompressed bytes, and reduces the interesting
/// members (`word/document.xml`, `word/header*.xml`, `word/footer*.xml`,
/// `word/styles.xml`, `word/footnotes.xml`, `word/endnotes.xml`,
/// `word/comments.xml`) to visible `<w:t>` paragraph text plus a raw-byte hash
/// of each member payload.
///
/// Non-DOCX ZIP containers are rejected fail-closed: the archive must contain
/// `word/document.xml`, and a present `[Content_Types].xml` must be well-formed
/// XML that does not solely declare a foreign OOXML format (such as
/// spreadsheetml or presentationml) without wordprocessingml.
///
/// # Errors
///
/// Returns [`DocumentExtractError::NotZip`] when the archive layout is invalid,
/// [`DocumentExtractError::BudgetExceeded`] when a budget cap is hit (callers
/// should treat this as `truncated == true`),
/// [`DocumentExtractError::InvalidContainer`] when the ZIP is not a DOCX
/// package or carries malformed package metadata, and
/// [`DocumentExtractError::MemberDecode`] when a member payload cannot be
/// decompressed or an extracted OOXML part is not valid UTF-8 XML.
pub fn extract_docx_parts(
    data: &[u8],
    limits: &DocumentExtractLimits,
) -> Result<DocumentExtraction, DocumentExtractError> {
    if data.len() < 22 {
        return Err(DocumentExtractError::NotZip(
            "archive shorter than end of central directory".to_string(),
        ));
    }
    let open_result = catch_unwind(AssertUnwindSafe(|| ZipArchive::new(Cursor::new(data))));
    let mut archive = match open_result {
        Ok(Ok(archive)) => archive,
        Ok(Err(error)) => {
            let message = error.to_string();
            // Preserve the distinction between "not a ZIP at all" and a
            // truncated or structurally corrupt ZIP container.
            let looks_like_zip = data.starts_with(b"PK\x03\x04") || data.starts_with(b"PK\x05\x06");
            return Err(if looks_like_zip {
                DocumentExtractError::InvalidContainer(message)
            } else {
                DocumentExtractError::NotZip(message)
            });
        }
        Err(_) => {
            return Err(DocumentExtractError::InvalidContainer(
                "ZIP parser panicked while opening archive".to_string(),
            ))
        }
    };
    let member_count = archive.len();
    if member_count > limits.max_members {
        return Err(DocumentExtractError::BudgetExceeded(format!(
            "member count {member_count} exceeds max_members {}",
            limits.max_members
        )));
    }
    enum MemberOutcome {
        Ignored,
        Part(String, Vec<u8>),
        ContentTypes(Vec<u8>),
    }
    let mut budget: u64 = 0;
    let mut raw_parts: Vec<(String, Vec<u8>)> = Vec::new();
    let mut content_types_xml: Option<Vec<u8>> = None;
    let mut has_document_xml = false;
    for index in 0..member_count {
        let outcome = catch_unwind(AssertUnwindSafe(
            || -> Result<MemberOutcome, DocumentExtractError> {
                let mut entry = archive.by_index(index).map_err(|error| {
                    DocumentExtractError::MemberDecode(format!("member index {index}: {error}"))
                })?;
                let name = entry
                    .name()
                    .map_err(|error| {
                        DocumentExtractError::MemberDecode(format!("member index {index}: {error}"))
                    })?
                    .into_owned();
                let is_content_types = name == DOCX_CONTENT_TYPES_NAME;
                if !is_interesting_part(&name) && !is_content_types {
                    return Ok(MemberOutcome::Ignored);
                }
                let max_bytes = u64::try_from(limits.max_uncompressed_bytes).unwrap_or(u64::MAX);
                let remaining = max_bytes.saturating_sub(budget);
                let raw = read_member_bounded(
                    &mut entry,
                    remaining,
                    &name,
                    limits.max_uncompressed_bytes,
                )?;
                if is_content_types {
                    Ok(MemberOutcome::ContentTypes(raw))
                } else {
                    Ok(MemberOutcome::Part(name, raw))
                }
            },
        ));
        match outcome {
            Ok(Ok(MemberOutcome::Ignored)) => {}
            Ok(Ok(MemberOutcome::ContentTypes(raw))) => {
                budget = budget.saturating_add(raw.len() as u64);
                content_types_xml = Some(raw);
            }
            Ok(Ok(MemberOutcome::Part(name, raw))) => {
                budget = budget.saturating_add(raw.len() as u64);
                if name == DOCX_MAIN_PART_NAME {
                    has_document_xml = true;
                }
                raw_parts.push((name, raw));
            }
            Ok(Err(error)) => return Err(error),
            Err(_) => {
                return Err(DocumentExtractError::MemberDecode(format!(
                    "member index {index}: parser panicked while reading entry"
                )))
            }
        }
    }
    if !has_document_xml {
        return Err(DocumentExtractError::InvalidContainer(
            "not a DOCX package: missing word/document.xml".to_string(),
        ));
    }
    if let Some(content_types) = content_types_xml.as_deref() {
        validate_docx_content_types(content_types)?;
    }
    let mut parts = Vec::with_capacity(raw_parts.len());
    for (name, raw) in raw_parts {
        parts.push(ExtractedPart {
            part_name: name,
            visible_text: try_extract_ooxml_text(&raw)?,
            raw_part_hash: raw_hash_hex(&raw),
        });
    }
    parts.sort_by(|a, b| a.part_name.cmp(&b.part_name));
    Ok(DocumentExtraction {
        parts,
        coverage: DocumentCoverage::Complete,
        warnings: Vec::new(),
        truncated: false,
    })
}

/// Compares the visible text and raw part bytes of two DOCX/OOXML packages.
///
/// When either side exceeds its extraction budget the report degrades cleanly:
/// `truncated == true`, `coverage` becomes [`DocumentCoverage::Partial`] with a
/// `"zip:member-budget"` scope, and both equivalence flags stay `false`
/// because the container was not fully covered.
pub fn diff_docx(
    original: &[u8],
    modified: &[u8],
    limits: &DocumentExtractLimits,
) -> DocumentDiffReport {
    let mut warnings = Vec::new();
    let mut truncated = false;
    let mut failed_scopes: BTreeSet<String> = BTreeSet::new();
    let mut original_parts: BTreeMap<String, ExtractedPart> = BTreeMap::new();
    let mut modified_parts: BTreeMap<String, ExtractedPart> = BTreeMap::new();
    match extract_docx_parts(original, limits) {
        Ok(extraction) => {
            for part in extraction.parts {
                original_parts.insert(part.part_name.clone(), part);
            }
        }
        Err(error) => {
            truncated = true;
            failed_scopes.insert("zip:member-budget".to_string());
            warnings.push(format!("original DOCX extraction failed: {error}"));
        }
    }
    match extract_docx_parts(modified, limits) {
        Ok(extraction) => {
            for part in extraction.parts {
                modified_parts.insert(part.part_name.clone(), part);
            }
        }
        Err(error) => {
            truncated = true;
            failed_scopes.insert("zip:member-budget".to_string());
            warnings.push(format!("modified DOCX extraction failed: {error}"));
        }
    }
    let mut part_diffs = Vec::new();
    let mut visible_text_equivalent = true;
    let mut original_bytes_equivalent = true;
    let names: BTreeSet<String> = original_parts
        .keys()
        .chain(modified_parts.keys())
        .cloned()
        .collect();
    for name in &names {
        let left = original_parts.get(name);
        let right = modified_parts.get(name);
        match (left, right) {
            (Some(l), Some(r)) => {
                let text_differs = l.visible_text != r.visible_text;
                let raw_differs = l.raw_part_hash != r.raw_part_hash;
                if text_differs {
                    visible_text_equivalent = false;
                }
                if raw_differs {
                    original_bytes_equivalent = false;
                }
                let status = match (text_differs, raw_differs) {
                    (false, false) => "identical".to_string(),
                    (true, false) => "text_differs".to_string(),
                    (false, true) => "structure_or_style_differs".to_string(),
                    (true, true) => "text_and_structure_differs".to_string(),
                };
                part_diffs.push(DocumentPartDiff {
                    part_name: name.clone(),
                    visible_text_differs: text_differs,
                    structure_or_style_differs: raw_differs,
                    status,
                });
            }
            _ => {
                visible_text_equivalent = false;
                original_bytes_equivalent = false;
                part_diffs.push(DocumentPartDiff {
                    part_name: name.clone(),
                    visible_text_differs: true,
                    structure_or_style_differs: true,
                    status: "part_scope_differs".to_string(),
                });
                warnings.push(format!("part present on only one side: {name}"));
            }
        }
    }
    let coverage = if failed_scopes.is_empty() {
        DocumentCoverage::Complete
    } else {
        DocumentCoverage::Partial {
            failed_scopes: sorted_scopes(&failed_scopes),
        }
    };
    if !failed_scopes.is_empty() {
        visible_text_equivalent = false;
        original_bytes_equivalent = false;
    }
    let coverage_incomplete = truncated || !matches!(&coverage, DocumentCoverage::Complete);
    DocumentDiffReport {
        visible_text_equivalent,
        original_bytes_equivalent,
        coverage,
        part_diffs,
        truncated,
        coverage_incomplete,
        warnings,
    }
}

/// Returns `true` when `data` is a readable ZIP archive that looks like a
/// PPTX package.
///
/// The check is lightweight: it only scans the ZIP directory for
/// `ppt/presentation.xml` or at least one `ppt/slides/slide*.xml` member
/// (case-insensitive). Malformed, truncated, or non-ZIP inputs return `false`
/// and never panic.
pub fn is_pptx_package(data: &[u8]) -> bool {
    if data.len() < 22 {
        return false;
    }
    let result = catch_unwind(AssertUnwindSafe(|| -> bool {
        let Ok(mut archive) = ZipArchive::new(Cursor::new(data)) else {
            return false;
        };
        for index in 0..archive.len() {
            let Ok(entry) = archive.by_index(index) else {
                return false;
            };
            let Ok(name) = entry.name() else {
                return false;
            };
            let lower = name.to_ascii_lowercase();
            if lower == "ppt/presentation.xml"
                || (lower.starts_with("ppt/slides/slide") && lower.ends_with(".xml"))
            {
                return true;
            }
        }
        false
    }));
    matches!(result, Ok(true))
}

/// Extracts visible text and raw part hashes from a PPTX/OOXML ZIP package.
///
/// The parser walks the ZIP central directory, enforces
/// [`DocumentExtractLimits`] on member count and total uncompressed bytes, and
/// reduces the interesting members (`ppt/slides/slide*.xml`,
/// `ppt/notesSlides/notesSlide*.xml`, and `ppt/comments/comment*.xml`) to
/// visible text plus a raw-byte hash of each member payload. Slide text comes
/// from `<a:t>`/`<t>`, while comment text comes from `<p:text>`/`<text>`.
///
/// Non-PPTX ZIP containers are rejected fail-closed: the archive must contain
/// `ppt/presentation.xml` or at least one slide part, and a present
/// `[Content_Types].xml` must be well-formed XML that does not solely declare a
/// foreign OOXML format (such as wordprocessingml or spreadsheetml) without
/// presentationml.
///
/// # Errors
///
/// Returns [`DocumentExtractError::NotZip`] when the archive layout is invalid,
/// [`DocumentExtractError::BudgetExceeded`] when a budget cap is hit (callers
/// should treat this as `truncated == true`),
/// [`DocumentExtractError::InvalidContainer`] when the ZIP is not a PPTX
/// package or carries malformed package metadata, and
/// [`DocumentExtractError::MemberDecode`] when a member payload cannot be
/// decompressed or an extracted OOXML part is not valid UTF-8 XML.
pub fn extract_pptx_parts(
    data: &[u8],
    limits: &DocumentExtractLimits,
) -> Result<DocumentExtraction, DocumentExtractError> {
    if data.len() < 22 {
        return Err(DocumentExtractError::NotZip(
            "archive shorter than end of central directory".to_string(),
        ));
    }
    let open_result = catch_unwind(AssertUnwindSafe(|| ZipArchive::new(Cursor::new(data))));
    let mut archive = match open_result {
        Ok(Ok(archive)) => archive,
        Ok(Err(error)) => {
            let message = error.to_string();
            // Preserve the distinction between "not a ZIP at all" and a
            // truncated or structurally corrupt ZIP container.
            let looks_like_zip = data.starts_with(b"PK\x03\x04") || data.starts_with(b"PK\x05\x06");
            return Err(if looks_like_zip {
                DocumentExtractError::InvalidContainer(message)
            } else {
                DocumentExtractError::NotZip(message)
            });
        }
        Err(_) => {
            return Err(DocumentExtractError::InvalidContainer(
                "ZIP parser panicked while opening archive".to_string(),
            ))
        }
    };
    let member_count = archive.len();
    if member_count > limits.max_members {
        return Err(DocumentExtractError::BudgetExceeded(format!(
            "member count {member_count} exceeds max_members {}",
            limits.max_members
        )));
    }
    enum PptxMemberOutcome {
        Ignored,
        PackageMarker,
        Part(String, Vec<u8>),
        ContentTypes(Vec<u8>),
    }
    let mut budget: u64 = 0;
    let mut raw_parts: Vec<(String, Vec<u8>)> = Vec::new();
    let mut content_types_xml: Option<Vec<u8>> = None;
    let mut has_presentation_xml = false;
    for index in 0..member_count {
        let outcome = catch_unwind(AssertUnwindSafe(
            || -> Result<PptxMemberOutcome, DocumentExtractError> {
                let mut entry = archive.by_index(index).map_err(|error| {
                    DocumentExtractError::MemberDecode(format!("member index {index}: {error}"))
                })?;
                let name = entry
                    .name()
                    .map_err(|error| {
                        DocumentExtractError::MemberDecode(format!("member index {index}: {error}"))
                    })?
                    .into_owned();
                let lower = name.to_ascii_lowercase();
                let is_content_types = name.eq_ignore_ascii_case(DOCX_CONTENT_TYPES_NAME);
                let is_presentation = lower == "ppt/presentation.xml";
                let is_interesting = is_interesting_pptx_part(&lower);
                if !is_content_types && !is_presentation && !is_interesting {
                    return Ok(PptxMemberOutcome::Ignored);
                }
                if is_presentation {
                    return Ok(PptxMemberOutcome::PackageMarker);
                }
                let max_bytes = u64::try_from(limits.max_uncompressed_bytes).unwrap_or(u64::MAX);
                let remaining = max_bytes.saturating_sub(budget);
                let raw = read_member_bounded(
                    &mut entry,
                    remaining,
                    &name,
                    limits.max_uncompressed_bytes,
                )?;
                if is_content_types {
                    Ok(PptxMemberOutcome::ContentTypes(raw))
                } else {
                    Ok(PptxMemberOutcome::Part(name, raw))
                }
            },
        ));
        match outcome {
            Ok(Ok(PptxMemberOutcome::Ignored)) => {}
            Ok(Ok(PptxMemberOutcome::PackageMarker)) => {
                has_presentation_xml = true;
            }
            Ok(Ok(PptxMemberOutcome::ContentTypes(raw))) => {
                budget = budget.saturating_add(raw.len() as u64);
                content_types_xml = Some(raw);
            }
            Ok(Ok(PptxMemberOutcome::Part(name, raw))) => {
                budget = budget.saturating_add(raw.len() as u64);
                raw_parts.push((name, raw));
            }
            Ok(Err(error)) => return Err(error),
            Err(_) => {
                return Err(DocumentExtractError::MemberDecode(format!(
                    "member index {index}: parser panicked while reading entry"
                )))
            }
        }
    }
    let has_slide_part = raw_parts.iter().any(|(name, _)| {
        let lower = name.to_ascii_lowercase();
        lower.starts_with("ppt/slides/slide") && lower.ends_with(".xml")
    });
    if !has_presentation_xml && !has_slide_part {
        return Err(DocumentExtractError::InvalidContainer(
            "not a PPTX package: missing ppt/presentation.xml or ppt/slides/".to_string(),
        ));
    }
    if let Some(content_types) = content_types_xml.as_deref() {
        validate_pptx_content_types(content_types)?;
    }
    let mut parts = Vec::with_capacity(raw_parts.len());
    for (name, raw) in raw_parts {
        parts.push(ExtractedPart {
            part_name: name,
            visible_text: try_extract_pptx_xml_text(&raw)?,
            raw_part_hash: raw_hash_hex(&raw),
        });
    }
    parts.sort_by(|a, b| a.part_name.cmp(&b.part_name));
    Ok(DocumentExtraction {
        parts,
        coverage: DocumentCoverage::Complete,
        warnings: Vec::new(),
        truncated: false,
    })
}

/// Compares the visible text and raw part bytes of two PPTX packages.
///
/// The two equivalence axes are independent: a style-only change in a slide
/// XML part keeps `visible_text_equivalent == true` while
/// `original_bytes_equivalent == false`.
///
/// When either side exceeds its extraction budget the report degrades cleanly:
/// `truncated == true`, `coverage` becomes [`DocumentCoverage::Partial`] with a
/// `"zip:member-budget"` scope, and both equivalence flags stay `false`
/// because the container was not fully covered.
pub fn diff_pptx(
    original: &[u8],
    modified: &[u8],
    limits: &DocumentExtractLimits,
) -> DocumentDiffReport {
    let mut warnings = Vec::new();
    let mut truncated = false;
    let mut failed_scopes: BTreeSet<String> = BTreeSet::new();
    let mut original_parts: BTreeMap<String, ExtractedPart> = BTreeMap::new();
    let mut modified_parts: BTreeMap<String, ExtractedPart> = BTreeMap::new();
    match extract_pptx_parts(original, limits) {
        Ok(extraction) => {
            for part in extraction.parts {
                original_parts.insert(part.part_name.clone(), part);
            }
        }
        Err(error) => {
            truncated = true;
            failed_scopes.insert("zip:member-budget".to_string());
            warnings.push(format!("original PPTX extraction failed: {error}"));
        }
    }
    match extract_pptx_parts(modified, limits) {
        Ok(extraction) => {
            for part in extraction.parts {
                modified_parts.insert(part.part_name.clone(), part);
            }
        }
        Err(error) => {
            truncated = true;
            failed_scopes.insert("zip:member-budget".to_string());
            warnings.push(format!("modified PPTX extraction failed: {error}"));
        }
    }
    let mut part_diffs = Vec::new();
    let mut visible_text_equivalent = true;
    let mut original_bytes_equivalent = true;
    let names: BTreeSet<String> = original_parts
        .keys()
        .chain(modified_parts.keys())
        .cloned()
        .collect();
    for name in &names {
        let left = original_parts.get(name);
        let right = modified_parts.get(name);
        match (left, right) {
            (Some(l), Some(r)) => {
                let text_differs = l.visible_text != r.visible_text;
                let raw_differs = l.raw_part_hash != r.raw_part_hash;
                if text_differs {
                    visible_text_equivalent = false;
                }
                if raw_differs {
                    original_bytes_equivalent = false;
                }
                let status = match (text_differs, raw_differs) {
                    (false, false) => "identical".to_string(),
                    (true, false) => "text_differs".to_string(),
                    (false, true) => "structure_or_style_differs".to_string(),
                    (true, true) => "text_and_structure_differs".to_string(),
                };
                part_diffs.push(DocumentPartDiff {
                    part_name: name.clone(),
                    visible_text_differs: text_differs,
                    structure_or_style_differs: raw_differs,
                    status,
                });
            }
            _ => {
                visible_text_equivalent = false;
                original_bytes_equivalent = false;
                part_diffs.push(DocumentPartDiff {
                    part_name: name.clone(),
                    visible_text_differs: true,
                    structure_or_style_differs: true,
                    status: "part_scope_differs".to_string(),
                });
                warnings.push(format!("part present on only one side: {name}"));
            }
        }
    }
    let coverage = if failed_scopes.is_empty() {
        DocumentCoverage::Complete
    } else {
        DocumentCoverage::Partial {
            failed_scopes: sorted_scopes(&failed_scopes),
        }
    };
    if !failed_scopes.is_empty() {
        visible_text_equivalent = false;
        original_bytes_equivalent = false;
    }
    let coverage_incomplete = truncated || !matches!(&coverage, DocumentCoverage::Complete);
    DocumentDiffReport {
        visible_text_equivalent,
        original_bytes_equivalent,
        coverage,
        part_diffs,
        truncated,
        coverage_incomplete,
        warnings,
    }
}

/// Returns `true` for PPTX members whose visible text should be extracted.
///
/// `lower` must already be ASCII-lowercased. Slide text, speaker notes, and
/// comments are extracted; `ppt/presentation.xml` is only used for package
/// presence validation.
fn is_interesting_pptx_part(lower: &str) -> bool {
    lower.ends_with(".xml")
        && (lower.starts_with("ppt/slides/slide")
            || lower.starts_with("ppt/notesslides/notesslide")
            || ((lower.starts_with("ppt/comments/comment")
                || lower.starts_with("ppt/comments/moderncomment"))
                && !lower.ends_with("commentauthors.xml")))
}

/// Validates `[Content_Types].xml` for a PPTX package.
///
/// The payload must be valid UTF-8 XML with a well-formed, balanced structure.
/// When the declared content types name a foreign OOXML package
/// (wordprocessingml, spreadsheetml, or the legacy Word/Excel types) without
/// any presentationml declaration, the container is rejected as non-PPTX.
fn validate_pptx_content_types(xml: &[u8]) -> Result<(), DocumentExtractError> {
    let text = std::str::from_utf8(xml).map_err(|error| {
        DocumentExtractError::InvalidContainer(format!(
            "[Content_Types].xml is not valid UTF-8: {error}"
        ))
    })?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut reader = Reader::from_str(text);
    let mut declarations = String::new();
    loop {
        let event = match reader.read_event() {
            Ok(Event::Eof) => break,
            Ok(event) => event,
            Err(error) => {
                return Err(DocumentExtractError::InvalidContainer(format!(
                    "[Content_Types].xml is not well-formed XML: {error}"
                )))
            }
        };
        match event {
            Event::Start(element) | Event::Empty(element) => {
                for attribute in element.attributes() {
                    let attribute = attribute.map_err(|error| {
                        DocumentExtractError::InvalidContainer(format!(
                            "[Content_Types].xml has a malformed attribute: {error}"
                        ))
                    })?;
                    let value = attribute
                        .normalized_value(XmlVersion::Implicit1_0)
                        .map_err(|error| {
                            DocumentExtractError::InvalidContainer(format!(
                                "[Content_Types].xml has an invalid attribute value: {error}"
                            ))
                        })?;
                    declarations.push_str(&value.to_ascii_lowercase());
                    declarations.push('\n');
                }
            }
            Event::Text(chunk) => {
                let chunk = chunk.xml10_content();
                declarations.push_str(&chunk.to_ascii_lowercase());
                declarations.push('\n');
            }
            Event::CData(chunk) => {
                let chunk = chunk.xml10_content();
                declarations.push_str(&chunk.to_ascii_lowercase());
                declarations.push('\n');
            }
            _ => {}
        }
    }
    const PRESENTATIONML: &str = "application/vnd.openxmlformats-officedocument.presentationml";
    const FOREIGN_FORMATS: [&str; 4] = [
        "application/vnd.openxmlformats-officedocument.wordprocessingml",
        "application/vnd.openxmlformats-officedocument.spreadsheetml",
        "application/vnd.ms-word",
        "application/vnd.ms-excel",
    ];
    if declarations.contains(PRESENTATIONML) {
        return Ok(());
    }
    if FOREIGN_FORMATS
        .iter()
        .any(|format| declarations.contains(format))
    {
        return Err(DocumentExtractError::InvalidContainer(
            "[Content_Types].xml declares a non-PPTX content type without presentationml"
                .to_string(),
        ));
    }
    Ok(())
}

/// Extracts visible text from PPTX OOXML markup, failing closed when the
/// payload is not valid UTF-8 or not well-formed XML.
///
/// Element matching uses the XML local name so prefixed variants such as
/// `<p188:cm>` and `<a:t>` are handled uniformly. Slide and speaker-notes text
/// lives in `<a:t>`/`<t>`; comment text lives in `<p:text>`/`<text>` or
/// `<a:t>`. Paragraph and comment boundaries (`p` and `cm`) flush the current
/// run into the paragraph list joined with `\n`. `<a:br/>`/`<br/>` normalize
/// to `\n` and `<a:tab/>`/`<tab/>` to `\t`. XML entity and character
/// references are resolved alongside plain text and CDATA runs.
fn try_extract_pptx_xml_text(xml: &[u8]) -> Result<String, DocumentExtractError> {
    let text = std::str::from_utf8(xml).map_err(|error| {
        DocumentExtractError::MemberDecode(format!("OOXML part is not valid UTF-8: {error}"))
    })?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    // `check_end_names` stays at its default (`true`) so mismatched or
    // unclosed tags surface as parse errors instead of silent truncation.
    let mut reader = Reader::from_str(text);
    let mut paragraphs: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut in_text = false;
    let mut open_depth: usize = 0;
    loop {
        let event = match reader.read_event() {
            Ok(Event::Eof) => break,
            Ok(event) => event,
            Err(error) => {
                return Err(DocumentExtractError::MemberDecode(format!(
                    "OOXML XML parse error: {error}"
                )))
            }
        };
        match event {
            Event::Start(start) => {
                open_depth = open_depth.saturating_add(1);
                let name = start.name();
                let name: &str = name.as_ref();
                let local = name.rsplit(':').next().unwrap_or(name);
                match local {
                    "p" | "cm" => {
                        in_text = false;
                        if !current.is_empty() {
                            paragraphs.push(std::mem::take(&mut current));
                        }
                    }
                    "t" | "text" => in_text = true,
                    "br" => current.push('\n'),
                    "tab" => current.push('\t'),
                    _ => {}
                }
            }
            Event::Empty(empty) => {
                let name = empty.name();
                let name: &str = name.as_ref();
                let local = name.rsplit(':').next().unwrap_or(name);
                match local {
                    "p" | "cm" => {
                        in_text = false;
                        if !current.is_empty() {
                            paragraphs.push(std::mem::take(&mut current));
                        }
                    }
                    "t" | "text" => in_text = false,
                    "br" => current.push('\n'),
                    "tab" => current.push('\t'),
                    _ => {}
                }
            }
            Event::End(end) => {
                open_depth = open_depth.saturating_sub(1);
                let name = end.name();
                let name: &str = name.as_ref();
                let local = name.rsplit(':').next().unwrap_or(name);
                match local {
                    "p" | "cm" => {
                        in_text = false;
                        if !current.is_empty() {
                            paragraphs.push(std::mem::take(&mut current));
                        }
                    }
                    "t" | "text" => in_text = false,
                    _ => {}
                }
            }
            Event::Text(chunk) => {
                if in_text {
                    current.push_str(&chunk.xml10_content());
                }
            }
            Event::CData(chunk) => {
                if in_text {
                    current.push_str(&chunk.xml10_content());
                }
            }
            Event::GeneralRef(reference) if in_text => {
                if let Ok(Some(ch)) = reference.resolve_char_ref() {
                    current.push(ch);
                } else {
                    match reference.as_ref() {
                        "lt" => current.push('<'),
                        "gt" => current.push('>'),
                        "amp" => current.push('&'),
                        "apos" => current.push('\''),
                        "quot" => current.push('"'),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    if open_depth != 0 {
        return Err(DocumentExtractError::MemberDecode(format!(
            "OOXML XML parse error: {open_depth} unclosed element(s) at end of input"
        )));
    }
    if !current.is_empty() {
        paragraphs.push(current);
    }
    Ok(paragraphs.join("\n"))
}

/// Extracts per-page visible text from a PDF document.
///
/// Pages are parsed through `pdf_oxide` under `limits.max_members` and
/// `limits.max_uncompressed_bytes`. Every `/Contents` stream is decoded
/// strictly before a page is accepted; encrypted PDFs, stream decode failures,
/// budget exceedances, or parser errors mark the affected page(s)
/// [`PdfPage::undecodable`] rather than failing silently or claiming equality.
///
/// This is the lenient wrapper around [`try_extract_pdf_pages`]: inputs without
/// a `%PDF-` header or with no extractable pages yield an empty `Vec` so
/// callers that only need page text can check `is_empty()` without handling
/// [`DocumentExtractError`]. Use [`try_extract_pdf_pages`] when the distinction
/// between an invalid header and an empty/invalid container matters.
pub fn extract_pdf_pages(data: &[u8], limits: &DocumentExtractLimits) -> Vec<PdfPage> {
    try_extract_pdf_pages(data, limits).unwrap_or_default()
}

/// Extracts per-page visible text from a PDF document, failing closed on
/// unreadable containers.
///
/// Pages are parsed through `pdf_oxide` under `limits.max_members` and
/// `limits.max_uncompressed_bytes`. Every `/Contents` stream is decoded
/// strictly before a page is accepted; encrypted PDFs, stream decode failures,
/// budget exceedances, or parser errors mark the affected page(s)
/// [`PdfPage::undecodable`] rather than failing silently or claiming equality.
///
/// # Errors
///
/// Returns [`DocumentExtractError::InvalidContainer`] when the `%PDF-` magic
/// header is absent or when no page can be extracted from the input.
pub fn try_extract_pdf_pages(
    data: &[u8],
    limits: &DocumentExtractLimits,
) -> Result<Vec<PdfPage>, DocumentExtractError> {
    try_extract_pdf_pages_with_ocr(data, limits, &crate::ocr::OcrConfig::default())
}

/// Extracts pages from a PDF, falling back to OCR for image-only pages.
///
/// Behaves like [`try_extract_pdf_pages`] but uses the supplied OCR
/// configuration when a page has no embedded text.
pub fn try_extract_pdf_pages_with_ocr(
    data: &[u8],
    limits: &DocumentExtractLimits,
    ocr_config: &crate::ocr::OcrConfig,
) -> Result<Vec<PdfPage>, DocumentExtractError> {
    let pages = extract_pdf_pages_impl(data, limits, ocr_config, false)?;
    if pages.is_empty() {
        return Err(DocumentExtractError::InvalidContainer(
            "PDF contains no extractable pages".to_string(),
        ));
    }
    Ok(pages)
}

fn apply_hybrid_image_ocr_result(
    text: &mut String,
    ocr_result: Result<String, crate::ocr::OcrError>,
) -> Option<String> {
    match ocr_result {
        Ok(ocr_text) if !ocr_text.trim().is_empty() => {
            text.push('\n');
            text.push_str(ocr_text.trim());
            None
        }
        Ok(_) => None,
        Err(ocr_err) => Some(crate::ocr::sanitize_diagnostic_message(&format!(
            "hybrid PDF page embedded image OCR unavailable or failed: {ocr_err}"
        ))),
    }
}

/// Extracts pages from a PDF, inspecting embedded images even when a page
/// already has an extracted text layer.
///
/// Behaves like [`try_extract_pdf_pages_with_ocr`] but additionally runs OCR
/// over embedded images on pages that already contain text. Recognized OCR
/// text is appended to the existing text layer.
///
/// When a page already has a non-empty text layer and embedded-image OCR
/// succeeds with empty text (confirming a decorative or non-text image such as
/// a logo or photo), the page remains decodable. OCR failures, image extraction
/// failures, and unextracted visual XObjects still fail closed by marking the
/// page undecodable with a diagnostic. The existing text layer is kept in all
/// cases.
pub fn try_extract_pdf_pages_with_hybrid_ocr(
    data: &[u8],
    limits: &DocumentExtractLimits,
    ocr_config: &crate::ocr::OcrConfig,
) -> Result<Vec<PdfPage>, DocumentExtractError> {
    let pages = extract_pdf_pages_impl(data, limits, ocr_config, true)?;
    if pages.is_empty() {
        return Err(DocumentExtractError::InvalidContainer(
            "PDF contains no extractable pages".to_string(),
        ));
    }
    Ok(pages)
}

/// Compares two PDF inputs page by page, recording undecodable page scopes.
///
/// Readable pages are compared even when other pages failed to decode. When any
/// page is undecodable on either side, `visible_text_equivalent` and
/// `original_bytes_equivalent` are both forced to `false` and the coverage
/// becomes [`DocumentCoverage::Partial`] listing the failed scopes. Inputs that
/// are not readable PDF containers are recorded as failed
/// `pdf:<side>-invalid-header` or `pdf:<side>-invalid-container` scopes and
/// never report equal visible text.
pub fn diff_pdf(
    original: &[u8],
    modified: &[u8],
    limits: &DocumentExtractLimits,
) -> DocumentDiffReport {
    diff_pdf_with_ocr(
        original,
        modified,
        limits,
        &crate::ocr::OcrConfig::default(),
    )
}

/// Compares two PDF inputs page by page, using OCR for image-only pages when
/// `ocr_config` is supplied.
///
/// Readable pages are compared even when other pages failed to decode. When any
/// page is undecodable on either side, `visible_text_equivalent` and
/// `original_bytes_equivalent` are both forced to `false` and the coverage
/// becomes [`DocumentCoverage::Partial`] listing the failed scopes. Inputs that
/// are not readable PDF containers are recorded as failed
/// `pdf:<side>-invalid-header` or `pdf:<side>-invalid-container` scopes and
/// never report equal visible text.
pub fn diff_pdf_with_ocr(
    original: &[u8],
    modified: &[u8],
    limits: &DocumentExtractLimits,
    ocr_config: &crate::ocr::OcrConfig,
) -> DocumentDiffReport {
    let mut failed_scopes: BTreeSet<String> = BTreeSet::new();
    let mut warnings = Vec::new();
    let left_result = try_extract_pdf_pages_with_ocr(original, limits, ocr_config);
    let right_result = try_extract_pdf_pages_with_ocr(modified, limits, ocr_config);
    let left_ok = left_result.is_ok();
    let right_ok = right_result.is_ok();
    let left_pages = match left_result {
        Ok(pages) => pages,
        Err(error) => {
            failed_scopes.insert(pdf_failure_scope("left", original));
            warnings.push(crate::ocr::sanitize_diagnostic_message(&format!(
                "left PDF extraction failed: {error}"
            )));
            Vec::new()
        }
    };
    let right_pages = match right_result {
        Ok(pages) => pages,
        Err(error) => {
            failed_scopes.insert(pdf_failure_scope("right", modified));
            warnings.push(crate::ocr::sanitize_diagnostic_message(&format!(
                "right PDF extraction failed: {error}"
            )));
            Vec::new()
        }
    };
    let mut left_map: BTreeMap<&str, &PdfPage> = BTreeMap::new();
    let mut right_map: BTreeMap<&str, &PdfPage> = BTreeMap::new();
    let mut diagnostic_warnings: BTreeSet<String> = BTreeSet::new();
    for page in &left_pages {
        if page.undecodable {
            failed_scopes.insert(page.scope.clone());
        }
        if let Some(diagnostic) = page.diagnostic.as_deref() {
            let sanitized = crate::ocr::sanitize_diagnostic_message(diagnostic);
            diagnostic_warnings.insert(format!("left {} ({sanitized})", page.scope));
        }
        left_map.insert(&page.scope, page);
    }
    for page in &right_pages {
        if page.undecodable {
            failed_scopes.insert(page.scope.clone());
        }
        if let Some(diagnostic) = page.diagnostic.as_deref() {
            let sanitized = crate::ocr::sanitize_diagnostic_message(diagnostic);
            diagnostic_warnings.insert(format!("right {} ({sanitized})", page.scope));
        }
        right_map.insert(&page.scope, page);
    }
    warnings.extend(diagnostic_warnings);
    let mut part_diffs = Vec::new();
    let mut visible_text_equivalent = true;
    let scopes: BTreeSet<&str> = left_map.keys().chain(right_map.keys()).copied().collect();
    for scope in scopes {
        let l = left_map.get(scope).copied();
        let r = right_map.get(scope).copied();
        match (l, r) {
            (Some(lp), Some(rp)) => {
                let readable = !lp.undecodable && !rp.undecodable;
                let text_differs = readable && lp.text != rp.text;
                if text_differs {
                    visible_text_equivalent = false;
                }
                if !readable {
                    warnings.push(format!("scope {scope} undecodable on one or both sides"));
                }
                let status = if readable {
                    if text_differs {
                        "text_differs"
                    } else {
                        "identical"
                    }
                } else {
                    "undecodable"
                }
                .to_string();
                part_diffs.push(DocumentPartDiff {
                    part_name: scope.to_string(),
                    visible_text_differs: text_differs,
                    structure_or_style_differs: !readable,
                    status,
                });
            }
            _ => {
                visible_text_equivalent = false;
                warnings.push(format!("page scope present on only one side: {scope}"));
                part_diffs.push(DocumentPartDiff {
                    part_name: scope.to_string(),
                    visible_text_differs: true,
                    structure_or_style_differs: true,
                    status: "part_scope_differs".to_string(),
                });
            }
        }
    }
    let uncovered = !failed_scopes.is_empty();
    let coverage = if uncovered {
        DocumentCoverage::Partial {
            failed_scopes: sorted_scopes(&failed_scopes),
        }
    } else {
        DocumentCoverage::Complete
    };
    if uncovered {
        // Uncovered scopes mean the document bytes were never fully verified.
        visible_text_equivalent = false;
    }
    let original_bytes_equivalent = left_ok
        && right_ok
        && !uncovered
        && original == modified
        && !left_pages.is_empty()
        && !right_pages.is_empty();
    let coverage_incomplete = uncovered || !matches!(&coverage, DocumentCoverage::Complete);
    DocumentDiffReport {
        visible_text_equivalent,
        original_bytes_equivalent,
        coverage,
        part_diffs,
        truncated: uncovered,
        coverage_incomplete,
        warnings,
    }
}

/// Returns the failed coverage scope for a side that could not be parsed.
fn pdf_failure_scope(side: &str, data: &[u8]) -> String {
    if data.windows(5).any(|w| w == b"%PDF-") {
        format!("pdf:{side}-invalid-container")
    } else {
        format!("pdf:{side}-invalid-header")
    }
}

fn sorted_scopes(set: &BTreeSet<String>) -> Vec<String> {
    set.iter().cloned().collect()
}

/// Streams one interesting ZIP member payload under the remaining byte
/// budget. Never relies on declared sizes: reads at most `remaining + 1`
/// decompressed bytes so oversized or forged entries fail closed.
fn read_member_bounded(
    reader: &mut impl Read,
    remaining: u64,
    name: &str,
    max_uncompressed_bytes: usize,
) -> Result<Vec<u8>, DocumentExtractError> {
    let mut limited = reader.take(remaining.saturating_add(1));
    let mut out = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    loop {
        let read = limited
            .read(&mut chunk)
            .map_err(|error| DocumentExtractError::MemberDecode(format!("{name}: {error}")))?;
        if read == 0 {
            break;
        }
        let produced = (out.len() as u64).saturating_add(read as u64);
        if produced > remaining {
            return Err(DocumentExtractError::BudgetExceeded(format!(
                "uncompressed bytes for {name} exceed max_uncompressed_bytes {max_uncompressed_bytes}"
            )));
        }
        out.extend_from_slice(&chunk[..read]);
    }
    Ok(out)
}

/// Returns `true` for OOXML parts whose visible text should be extracted.
fn is_interesting_part(name: &str) -> bool {
    let Some(rest) = name.strip_prefix(DOCX_TEXT_PARTS) else {
        return false;
    };
    if !rest.ends_with(".xml") {
        return false;
    }
    OOXML_TEXT_STEMS.iter().any(|stem| rest.starts_with(stem))
}

/// Validates `[Content_Types].xml` for a DOCX package.
///
/// The payload must be valid UTF-8 XML parsed with strict tag balancing. When
/// the declared content types name a foreign OOXML package (spreadsheetml or
/// presentationml) without any wordprocessingml declaration, the container is
/// rejected as non-DOCX.
fn validate_docx_content_types(xml: &[u8]) -> Result<(), DocumentExtractError> {
    let text = std::str::from_utf8(xml).map_err(|error| {
        DocumentExtractError::InvalidContainer(format!(
            "[Content_Types].xml is not valid UTF-8: {error}"
        ))
    })?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut reader = Reader::from_str(text);
    let mut declarations = String::new();
    loop {
        let event = match reader.read_event() {
            Ok(Event::Eof) => break,
            Ok(event) => event,
            Err(error) => {
                return Err(DocumentExtractError::InvalidContainer(format!(
                    "[Content_Types].xml is not well-formed XML: {error}"
                )))
            }
        };
        match event {
            Event::Start(element) | Event::Empty(element) => {
                for attribute in element.attributes() {
                    let attribute = attribute.map_err(|error| {
                        DocumentExtractError::InvalidContainer(format!(
                            "[Content_Types].xml has a malformed attribute: {error}"
                        ))
                    })?;
                    let value = attribute
                        .normalized_value(XmlVersion::Implicit1_0)
                        .map_err(|error| {
                            DocumentExtractError::InvalidContainer(format!(
                                "[Content_Types].xml has an invalid attribute value: {error}"
                            ))
                        })?;
                    declarations.push_str(&value.to_ascii_lowercase());
                    declarations.push('\n');
                }
            }
            Event::Text(chunk) => {
                let chunk = chunk.xml10_content();
                declarations.push_str(&chunk.to_ascii_lowercase());
                declarations.push('\n');
            }
            Event::CData(chunk) => {
                let chunk = chunk.xml10_content();
                declarations.push_str(&chunk.to_ascii_lowercase());
                declarations.push('\n');
            }
            _ => {}
        }
    }
    const WORDPROCESSINGML: &str = "application/vnd.openxmlformats-officedocument.wordprocessingml";
    const FOREIGN_FORMATS: [&str; 4] = [
        "application/vnd.openxmlformats-officedocument.spreadsheetml",
        "application/vnd.openxmlformats-officedocument.presentationml",
        "application/vnd.ms-excel",
        "application/vnd.ms-powerpoint",
    ];
    if declarations.contains(WORDPROCESSINGML) {
        return Ok(());
    }
    if FOREIGN_FORMATS
        .iter()
        .any(|format| declarations.contains(format))
    {
        return Err(DocumentExtractError::InvalidContainer(
            "[Content_Types].xml declares a non-DOCX content type without wordprocessingml"
                .to_string(),
        ));
    }
    Ok(())
}

/// Extracts visible `<w:t>` paragraph text from OOXML markup, failing closed
/// when the payload is not valid UTF-8 or not well-formed XML.
///
/// Every `<w:t>` run (including tags with attributes such as
/// `xml:space="preserve"`) is decoded in document order without trimming its
/// text; `<w:tab/>` and `<w:br/>` normalize to `\t` and `\n`. Distinct `<w:p>`
/// paragraphs are joined with `\n`. XML entity and character references
/// (emitted by `quick-xml` as `Event::GeneralRef`) are resolved alongside
/// plain text and CDATA runs.
fn try_extract_ooxml_text(xml: &[u8]) -> Result<String, DocumentExtractError> {
    let text = std::str::from_utf8(xml).map_err(|error| {
        DocumentExtractError::MemberDecode(format!("OOXML part is not valid UTF-8: {error}"))
    })?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    // `check_end_names` stays at its default (`true`) so mismatched or
    // unclosed tags surface as parse errors instead of silent truncation.
    let mut reader = Reader::from_str(text);
    let mut paragraphs: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut in_text = false;
    let mut open_depth: usize = 0;
    loop {
        let event = match reader.read_event() {
            Ok(Event::Eof) => break,
            Ok(event) => event,
            Err(error) => {
                return Err(DocumentExtractError::MemberDecode(format!(
                    "OOXML XML parse error: {error}"
                )))
            }
        };
        match event {
            Event::Start(start) => {
                open_depth = open_depth.saturating_add(1);
                match start.name().as_ref() {
                    "w:p" => {
                        in_text = false;
                        if !current.is_empty() {
                            paragraphs.push(std::mem::take(&mut current));
                        }
                    }
                    "w:t" => in_text = true,
                    "w:br" | "w:cr" => current.push('\n'),
                    _ => {}
                }
            }
            Event::Empty(empty) => match empty.name().as_ref() {
                "w:p" | "w:t" => in_text = false,
                "w:tab" => current.push('\t'),
                "w:br" | "w:cr" => current.push('\n'),
                _ => {}
            },
            Event::End(end) => {
                open_depth = open_depth.saturating_sub(1);
                match end.name().as_ref() {
                    "w:p" => {
                        in_text = false;
                        if !current.is_empty() {
                            paragraphs.push(std::mem::take(&mut current));
                        }
                    }
                    "w:t" => in_text = false,
                    _ => {}
                }
            }
            Event::Text(chunk) => {
                if in_text {
                    current.push_str(&chunk.xml10_content());
                }
            }
            Event::CData(chunk) => {
                if in_text {
                    current.push_str(&chunk.xml10_content());
                }
            }
            Event::GeneralRef(reference) if in_text => {
                if let Ok(Some(ch)) = reference.resolve_char_ref() {
                    current.push(ch);
                } else {
                    match reference.as_ref() {
                        "lt" => current.push('<'),
                        "gt" => current.push('>'),
                        "amp" => current.push('&'),
                        "apos" => current.push('\''),
                        "quot" => current.push('"'),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    if open_depth != 0 {
        return Err(DocumentExtractError::MemberDecode(format!(
            "OOXML XML parse error: {open_depth} unclosed element(s) at end of input"
        )));
    }
    if !current.is_empty() {
        paragraphs.push(current);
    }
    Ok(paragraphs.join("\n"))
}

/// Test-only wrapper around [`try_extract_ooxml_text`] for valid XML fixtures.
#[cfg(test)]
fn extract_ooxml_text(xml: &[u8]) -> String {
    try_extract_ooxml_text(xml).expect("test OOXML input should be well-formed UTF-8 XML")
}

// ---------------------------------------------------------------------------
// PDF extraction via pdf_oxide (strict per-page stream validation)
// ---------------------------------------------------------------------------

/// Returns `true` when a PDF name object is `/FlateDecode` (with or without
/// the leading slash).
fn is_flate_decode_name(object: &Object) -> bool {
    match object {
        Object::Name(name) => {
            let name: &[u8] = name.as_ref();
            name == b"FlateDecode" || name == b"/FlateDecode"
        }
        _ => false,
    }
}

/// Returns `true` when an `/Filter` value selects FlateDecode, either as a
/// direct name or as the first entry of a filter array.
fn filter_is_flate_decode(filter: &Object) -> bool {
    match filter {
        Object::Name(_) => is_flate_decode_name(filter),
        Object::Array(items) => items.first().is_some_and(is_flate_decode_name),
        _ => false,
    }
}

/// Streams at most `limit + 1` decompressed bytes through `decoder`.
///
/// Returns `Ok(true)` when the stream finishes within `limit` bytes,
/// `Ok(false)` when decompressed output exceeds `limit` (stopping early), and
/// `Err(produced)` when decoding fails after producing `produced` bytes.
fn bounded_decompressed_fits(decoder: impl Read, limit: u64) -> Result<bool, u64> {
    let mut limited = decoder.take(limit.saturating_add(1));
    let mut buffer = [0u8; 16 * 1024];
    let mut total: u64 = 0;
    loop {
        match limited.read(&mut buffer) {
            Ok(0) => return Ok(total <= limit),
            Ok(read) => {
                total = total.saturating_add(read as u64);
                if total > limit {
                    return Ok(false);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(total),
        }
    }
}

/// Fails closed when a FlateDecode stream would decompress past `remaining`
/// bytes, before `decode_stream_data()` allocates the full expanded payload.
fn ensure_flate_stream_within_budget(data: &[u8], remaining: usize) -> Result<(), ()> {
    let limit = u64::try_from(remaining).unwrap_or(u64::MAX);
    match bounded_decompressed_fits(ZlibDecoder::new(data), limit) {
        Ok(true) => Ok(()),
        Ok(false) => Err(()),
        Err(0) => {
            // Some producers emit raw DEFLATE without the zlib wrapper; only
            // retry when the zlib decoder rejected the header before yielding
            // any bytes.
            match bounded_decompressed_fits(DeflateDecoder::new(data), limit) {
                Ok(true) => Ok(()),
                Ok(false) | Err(_) => Err(()),
            }
        }
        Err(_) => Err(()),
    }
}

/// Recursively validates that a `/Contents` reference, array, or stream object
/// decodes cleanly and stays within `max_bytes`.
fn verify_stream_object(
    doc: &PdfDocument,
    object: &Object,
    used: usize,
    max_bytes: usize,
    depth: usize,
) -> Result<usize, ()> {
    if depth > 32 {
        return Err(());
    }
    if let Some(reference) = object.as_reference() {
        let resolved = doc.load_object(reference).map_err(|_| ())?;
        return verify_stream_object(doc, &resolved, used, max_bytes, depth + 1);
    }
    if let Some(items) = object.as_array() {
        let mut total = used;
        for item in items.iter() {
            if matches!(item, Object::Null) {
                continue;
            }
            total = verify_stream_object(doc, item, total, max_bytes, depth + 1)?;
        }
        return Ok(total);
    }
    if matches!(object, Object::Null) {
        return Ok(used);
    }
    if let Object::Stream { dict, data } = object {
        let remaining = max_bytes.saturating_sub(used);
        match dict.get("Filter").or_else(|| dict.get("/Filter")) {
            None | Some(Object::Null) => {
                if used.saturating_add(data.len()) > max_bytes {
                    return Err(());
                }
            }
            Some(filter) if filter_is_flate_decode(filter) => {
                ensure_flate_stream_within_budget(data.as_ref(), remaining)?;
            }
            Some(_) => {}
        }
    }
    let decoded = object.decode_stream_data().map_err(|_| ())?;
    let total = used.checked_add(decoded.len()).ok_or(())?;
    if total > max_bytes {
        return Err(());
    }
    Ok(total)
}

/// Strictly validates the `/Contents` entry of a page before text extraction.
fn verify_page_streams(
    doc: &PdfDocument,
    page_index: usize,
    max_bytes: usize,
) -> Result<usize, ()> {
    let page = doc.get_page(page_index).map_err(|_| ())?;
    let Some(dict) = page.as_dict() else {
        return Err(());
    };
    let Some(contents) = dict.get("Contents").or_else(|| dict.get("/Contents")) else {
        return Ok(0);
    };
    verify_stream_object(doc, contents, 0, max_bytes, 0)
}

/// Resolves `object` through indirect references and reports whether it is a
/// dictionary containing at least one entry. Returns `None` when a reference
/// cannot be resolved or the resolution depth bound is exceeded.
fn object_is_non_empty_dict(doc: &PdfDocument, object: &Object, depth: usize) -> Option<bool> {
    if depth > 8 {
        return None;
    }
    if let Some(reference) = object.as_reference() {
        let resolved = doc.load_object(reference).ok()?;
        return object_is_non_empty_dict(doc, &resolved, depth + 1);
    }
    Some(object.as_dict().is_some_and(|dict| !dict.is_empty()))
}

/// Resolves `object` through indirect references and reports whether the
/// resulting dictionary declares neither a non-empty `/Font` dictionary nor a
/// non-empty `/XObject` dictionary. Returns `None` when `object` is not a
/// dictionary, a reference cannot be resolved, or the depth bound is exceeded.
fn resources_lack_font_or_form(doc: &PdfDocument, object: &Object, depth: usize) -> Option<bool> {
    if depth > 8 {
        return None;
    }
    if let Some(reference) = object.as_reference() {
        let resolved = doc.load_object(reference).ok()?;
        return resources_lack_font_or_form(doc, &resolved, depth + 1);
    }
    let dict = object.as_dict()?;
    let font_present = match dict.get("Font").or_else(|| dict.get("/Font")) {
        Some(font) => object_is_non_empty_dict(doc, font, 0)?,
        None => false,
    };
    let xobject_present = match dict.get("XObject").or_else(|| dict.get("/XObject")) {
        Some(xobject) => object_is_non_empty_dict(doc, xobject, 0)?,
        None => false,
    };
    Some(!(font_present || xobject_present))
}

/// Returns `true` when the page dictionary lacks `/Resources`, or its resolved
/// `/Resources` dictionary declares neither a non-empty `/Font` dictionary nor
/// a non-empty `/XObject` dictionary (resolving indirect references as needed).
/// Conservatively returns `false` when the page is not a dictionary or a
/// referenced object cannot be resolved.
fn page_lacks_font_or_form_resources(doc: &PdfDocument, page: &Object) -> bool {
    let Some(page_dict) = page.as_dict() else {
        return false;
    };
    let Some(resources) = page_dict
        .get("Resources")
        .or_else(|| page_dict.get("/Resources"))
    else {
        return true;
    };
    matches!(resources_lack_font_or_form(doc, resources, 0), Some(true))
}

fn content_stream_has_unextracted_visuals(content: &[u8]) -> bool {
    let is_delimiter = |byte: u8| {
        matches!(
            byte,
            b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
        )
    };
    let mut index = 0usize;
    let mut saw_bi = false;
    while index < content.len() {
        match content[index] {
            b'%' => {
                index += 1;
                while index < content.len() && content[index] != b'\n' && content[index] != b'\r' {
                    index += 1;
                }
            }
            b'(' => {
                index += 1;
                let mut depth = 1usize;
                while index < content.len() && depth > 0 {
                    match content[index] {
                        b'\\' => {
                            index = index.saturating_add(2).min(content.len());
                        }
                        b'(' => {
                            depth += 1;
                            index += 1;
                        }
                        b')' => {
                            depth -= 1;
                            index += 1;
                        }
                        _ => index += 1,
                    }
                }
            }
            b'<' => {
                if content.get(index + 1) == Some(&b'<') {
                    index += 2;
                } else {
                    index += 1;
                    while index < content.len() && content[index] != b'>' {
                        index += 1;
                    }
                    if index < content.len() {
                        index += 1;
                    }
                }
            }
            b'/' => {
                index += 1;
                while index < content.len()
                    && !content[index].is_ascii_whitespace()
                    && !is_delimiter(content[index])
                {
                    index += 1;
                }
            }
            byte if byte.is_ascii_whitespace() || is_delimiter(byte) => {
                index += 1;
            }
            _ => {
                let start = index;
                index += 1;
                while index < content.len()
                    && !content[index].is_ascii_whitespace()
                    && !is_delimiter(content[index])
                {
                    index += 1;
                }
                let token = &content[start..index];
                if token == b"Do" {
                    return true;
                }
                if token == b"BI" {
                    saw_bi = true;
                } else if token == b"ID" && saw_bi {
                    return true;
                }
            }
        }
    }
    false
}

fn extract_pdf_pages_impl(
    data: &[u8],
    limits: &DocumentExtractLimits,
    ocr_config: &crate::ocr::OcrConfig,
    ocr_hybrid_images: bool,
) -> Result<Vec<PdfPage>, DocumentExtractError> {
    if !data.windows(5).any(|w| w == b"%PDF-") {
        return Err(DocumentExtractError::InvalidContainer(
            "PDF header %PDF- not found".to_string(),
        ));
    }
    let open_result = catch_unwind(AssertUnwindSafe(|| PdfDocument::from_bytes(data.to_vec())));
    let doc = match open_result {
        Ok(Ok(doc)) => doc,
        Ok(Err(error)) => {
            let message = crate::ocr::sanitize_diagnostic_message(&format!(
                "PDF parser rejected container: {error}"
            ));
            return Err(DocumentExtractError::InvalidContainer(message));
        }
        Err(_) => {
            return Err(DocumentExtractError::InvalidContainer(
                "PDF parser panicked while opening document".to_string(),
            ))
        }
    };
    let encryption_result = catch_unwind(AssertUnwindSafe(|| {
        (doc.is_encrypted(), doc.is_authenticated())
    }));
    match encryption_result {
        Ok((true, false)) => {
            return Err(DocumentExtractError::InvalidContainer(
                "encrypted PDF requires authentication".to_string(),
            ))
        }
        Ok(_) => {}
        Err(_) => {
            return Err(DocumentExtractError::InvalidContainer(
                "PDF parser panicked while reading encryption state".to_string(),
            ))
        }
    }
    let page_count_result = catch_unwind(AssertUnwindSafe(|| doc.page_count()));
    let total_pages = match page_count_result {
        Ok(Ok(count)) => count,
        Ok(Err(error)) => {
            let message =
                crate::ocr::sanitize_diagnostic_message(&format!("PDF page count failed: {error}"));
            return Err(DocumentExtractError::InvalidContainer(message));
        }
        Err(_) => {
            return Err(DocumentExtractError::InvalidContainer(
                "PDF parser panicked while reading page count".to_string(),
            ))
        }
    };
    if total_pages == 0 {
        return Err(DocumentExtractError::InvalidContainer(
            "PDF contains no extractable pages".to_string(),
        ));
    }
    let pages_to_read = total_pages.min(limits.max_members);
    let mut pages =
        Vec::with_capacity(pages_to_read + usize::from(total_pages > limits.max_members));
    let mut total_budget = 0usize;
    for page_index in 0..pages_to_read {
        let remaining = limits.max_uncompressed_bytes.saturating_sub(total_budget);
        let page_result = catch_unwind(AssertUnwindSafe(
            || -> Result<(String, usize, bool, Option<String>), Option<String>> {
                let stream_bytes = verify_page_streams(&doc, page_index, remaining)
                    .map_err(|_| Some("failed to verify PDF page streams".to_string()))?;
                let content = doc.get_page_content_data(page_index).map_err(|error| {
                    Some(crate::ocr::sanitize_diagnostic_message(&format!(
                        "failed to read PDF page content stream: {error}"
                    )))
                })?;
                let page_bytes = stream_bytes
                    .checked_add(content.len())
                    .ok_or_else(|| Some("PDF page byte count overflowed".to_string()))?;
                if page_bytes > remaining {
                    return Err(Some(
                        "PDF page exceeded remaining extraction budget".to_string(),
                    ));
                }
                let mut text = doc.extract_text(page_index).map_err(|error| {
                    Some(crate::ocr::sanitize_diagnostic_message(&format!(
                        "failed to extract PDF page text: {error}"
                    )))
                })?;
                let needs_fallback =
                    text.trim().is_empty() && PdfDocument::may_contain_text_public(&content);
                if needs_fallback {
                    let fallback_eligible = doc
                        .get_page(page_index)
                        .ok()
                        .is_some_and(|page| page_lacks_font_or_form_resources(&doc, &page));
                    if fallback_eligible {
                        let mut extractor = TextExtractor::new();
                        let fallback = match extractor.extract_text_spans(&content) {
                            Ok(spans) => spans
                                .iter()
                                .map(|span| span.text.trim_end())
                                .filter(|segment| !segment.is_empty())
                                .collect::<Vec<_>>()
                                .join(" "),
                            Err(_) => String::new(),
                        };
                        if !fallback.trim().is_empty() {
                            text = fallback;
                        }
                    }
                }
                if text.trim().is_empty() {
                    match doc.extract_images(page_index) {
                        Ok(images) if !images.is_empty() => {
                            match crate::ocr::ocr_pdf_images(&images, ocr_config) {
                                Ok(ocr_text) if !ocr_text.trim().is_empty() => {
                                    text = ocr_text.trim().to_string();
                                }
                                Ok(_) => {
                                    return Err(Some(
                                        "scanned image page produced no recognizable OCR text (blank, unsupported script, or unreadable scan)"
                                            .to_string(),
                                    ));
                                }
                                Err(ocr_err) => {
                                    return Err(Some(crate::ocr::sanitize_diagnostic_message(
                                        &format!("OCR unavailable or failed: {ocr_err}"),
                                    )));
                                }
                            }
                        }
                        Ok(_) => {
                            if content_stream_has_unextracted_visuals(&content) {
                                return Err(Some(
                                    "page contains image or form XObject without extractable text layer"
                                        .to_string(),
                                ));
                            }
                        }
                        Err(err) => {
                            return Err(Some(crate::ocr::sanitize_diagnostic_message(&format!(
                                "failed to extract PDF page images for OCR: {err}"
                            ))));
                        }
                    }
                    return Ok((text.trim_end().to_string(), page_bytes, false, None));
                }
                if ocr_hybrid_images {
                    let mut diagnostic: Option<String> = None;
                    match doc.extract_images(page_index) {
                        Ok(images) if !images.is_empty() => {
                            diagnostic = apply_hybrid_image_ocr_result(
                                &mut text,
                                crate::ocr::ocr_pdf_images(&images, ocr_config),
                            );
                        }
                        Ok(_) => {
                            if content_stream_has_unextracted_visuals(&content) {
                                diagnostic = Some(
                                    "hybrid PDF page contains unextracted visual/image XObject"
                                        .to_string(),
                                );
                            }
                        }
                        Err(err) => {
                            diagnostic = Some(crate::ocr::sanitize_diagnostic_message(&format!(
                                "hybrid PDF page image extraction failed: {err}"
                            )));
                        }
                    }
                    if let Some(message) = diagnostic {
                        return Ok((text.trim_end().to_string(), page_bytes, true, Some(message)));
                    }
                    return Ok((text.trim_end().to_string(), page_bytes, false, None));
                }
                Ok((text.trim_end().to_string(), page_bytes, false, None))
            },
        ));
        match page_result {
            Ok(Ok((text, used, undecodable, diagnostic))) => {
                total_budget = total_budget.saturating_add(used);
                pages.push(PdfPage {
                    scope: format!("page:{}", page_index + 1),
                    text,
                    undecodable,
                    diagnostic,
                });
            }
            Ok(Err(diagnostic)) => pages.push(PdfPage {
                scope: format!("page:{}", page_index + 1),
                text: String::new(),
                undecodable: true,
                diagnostic,
            }),
            Err(_) => pages.push(PdfPage {
                scope: format!("page:{}", page_index + 1),
                text: String::new(),
                undecodable: true,
                diagnostic: Some("PDF parser panicked while extracting page".to_string()),
            }),
        }
    }
    if total_pages > limits.max_members {
        pages.push(PdfPage {
            scope: format!("page:{}", limits.max_members + 1),
            text: String::new(),
            undecodable: true,
            diagnostic: Some("page count exceeded max_members limit".to_string()),
        });
    }
    Ok(pages)
}

const OLE2_MAGIC: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];

/// Returns `true` when `data` is an OLE2 compound file containing a legacy
/// Word `.doc` document.
pub fn is_legacy_doc_package(data: &[u8]) -> bool {
    if !data.starts_with(&OLE2_MAGIC) {
        return false;
    }
    matches!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            undoc::detect::detect_format_from_bytes(data)
        })),
        Ok(Ok(undoc::detect::FormatType::Doc))
    )
}

/// Extracts visible parts from a legacy Word `.doc` document.
///
/// Handles Word 97–2003 as well as Word 6.0/95 documents. Word 6.0/95 documents
/// are reported with partial coverage because only body text is extracted.
pub fn extract_doc_parts(
    data: &[u8],
    limits: &DocumentExtractLimits,
) -> Result<DocumentExtraction, DocumentExtractError> {
    if data.len() > limits.max_uncompressed_bytes {
        return Err(DocumentExtractError::BudgetExceeded(format!(
            "legacy .doc input exceeds budget: {} > {}",
            data.len(),
            limits.max_uncompressed_bytes
        )));
    }
    if !data.starts_with(&OLE2_MAGIC) {
        return Err(DocumentExtractError::InvalidContainer(
            "legacy .doc input is not an OLE2 compound file".to_string(),
        ));
    }
    let detected = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        undoc::detect::detect_format_from_bytes(data)
    }));
    if !matches!(detected, Ok(Ok(undoc::detect::FormatType::Doc))) {
        return Err(DocumentExtractError::InvalidContainer(
            "input is not a legacy .doc document".to_string(),
        ));
    }

    let fib = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut compound = cfb::CompoundFile::open(std::io::Cursor::new(data))
            .map_err(|error| error.to_string())?;
        let mut stream = compound
            .open_stream("/WordDocument")
            .map_err(|error| error.to_string())?;
        let mut fib = [0u8; 12];
        std::io::Read::read_exact(&mut stream, &mut fib).map_err(|error| error.to_string())?;
        Ok::<_, String>(fib)
    })) {
        Ok(Ok(fib)) => fib,
        Ok(Err(error)) => {
            return Err(DocumentExtractError::InvalidContainer(format!(
                "legacy .doc container could not be read: {error}"
            )));
        }
        Err(_) => {
            return Err(DocumentExtractError::InvalidContainer(
                "legacy .doc container panicked while reading the FIB".to_string(),
            ));
        }
    };
    let w_ident = u16::from_le_bytes([fib[0], fib[1]]);
    let n_fib = u16::from_le_bytes([fib[2], fib[3]]);
    let flags = u16::from_le_bytes([fib[10], fib[11]]);
    if (flags & 0x0100) != 0 {
        return Err(DocumentExtractError::InvalidContainer(
            "encrypted legacy .doc document cannot be decrypted".to_string(),
        ));
    }
    let is_word6_or_95 = w_ident == 0xA5DC || n_fib < 0x00C0;

    let doc = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut parser = undoc::doc::DocParser::from_bytes(data.to_vec())?;
        parser.parse()
    })) {
        Ok(Ok(doc)) => doc,
        Ok(Err(error)) => {
            if error.kind() == undoc::error::ErrorKind::Encrypted {
                return Err(DocumentExtractError::InvalidContainer(
                    "encrypted legacy .doc document".to_string(),
                ));
            }
            return Err(DocumentExtractError::InvalidContainer(format!(
                "legacy .doc parse failed: {error}"
            )));
        }
        Err(_) => {
            return Err(DocumentExtractError::InvalidContainer(
                "legacy .doc parser panicked".to_string(),
            ));
        }
    };

    let body_text = doc.plain_text();
    let mut header_lines = Vec::new();
    let mut footer_lines = Vec::new();
    for section in &doc.sections {
        if !section.visibility.is_visible() {
            continue;
        }
        if let Some(paragraphs) = &section.header {
            for paragraph in paragraphs {
                let text = paragraph.plain_text();
                let trimmed = text.trim();
                if !trimmed.is_empty() {
                    header_lines.push(trimmed.to_string());
                }
            }
        }
        if let Some(paragraphs) = &section.footer {
            for paragraph in paragraphs {
                let text = paragraph.plain_text();
                let trimmed = text.trim();
                if !trimmed.is_empty() {
                    footer_lines.push(trimmed.to_string());
                }
            }
        }
    }

    let mut parts = vec![ExtractedPart {
        part_name: "doc/WordDocument".to_string(),
        visible_text: body_text,
        raw_part_hash: raw_hash_hex(data),
    }];
    let header_text = header_lines.join("\n");
    if !header_text.is_empty() {
        let header_hash = raw_hash_hex(header_text.as_bytes());
        parts.push(ExtractedPart {
            part_name: "doc/header.txt".to_string(),
            visible_text: header_text,
            raw_part_hash: header_hash,
        });
    }
    let footer_text = footer_lines.join("\n");
    if !footer_text.is_empty() {
        let footer_hash = raw_hash_hex(footer_text.as_bytes());
        parts.push(ExtractedPart {
            part_name: "doc/footer.txt".to_string(),
            visible_text: footer_text,
            raw_part_hash: footer_hash,
        });
    }

    let total_visible_bytes: usize = parts.iter().map(|part| part.visible_text.len()).sum();
    if total_visible_bytes > limits.max_uncompressed_bytes {
        return Err(DocumentExtractError::BudgetExceeded(format!(
            "legacy .doc visible text exceeds budget: {total_visible_bytes} > {}",
            limits.max_uncompressed_bytes
        )));
    }
    parts.sort_by(|left, right| left.part_name.cmp(&right.part_name));
    let (coverage, warnings) = if is_word6_or_95 {
        (
            DocumentCoverage::Partial {
                failed_scopes: vec!["doc:legacy-word6-95-partial".to_string()],
            },
            vec![
                "Word 6.0/95 legacy document: headers, notes, and pictures are not covered"
                    .to_string(),
            ],
        )
    } else {
        (DocumentCoverage::Complete, Vec::new())
    };
    Ok(DocumentExtraction {
        parts,
        coverage,
        truncated: false,
        warnings,
    })
}

/// Compares two legacy Word `.doc` inputs.
pub fn diff_doc(
    original: &[u8],
    modified: &[u8],
    limits: &DocumentExtractLimits,
) -> DocumentDiffReport {
    let mut failed_scopes: BTreeSet<String> = BTreeSet::new();
    let mut warnings = Vec::new();
    let mut truncated = false;
    let mut left_parts = Vec::new();
    let mut right_parts = Vec::new();

    match extract_doc_parts(original, limits) {
        Ok(extraction) => {
            left_parts = extraction.parts;
            truncated |= extraction.truncated;
            warnings.extend(extraction.warnings);
            if let DocumentCoverage::Partial {
                failed_scopes: scopes,
            } = extraction.coverage
            {
                failed_scopes.extend(scopes);
            }
        }
        Err(error) => {
            if matches!(&error, DocumentExtractError::BudgetExceeded(_)) {
                truncated = true;
            }
            failed_scopes.insert("doc:left-extract-failed".to_string());
            warnings.push(format!("left legacy .doc extraction failed: {error}"));
        }
    }
    match extract_doc_parts(modified, limits) {
        Ok(extraction) => {
            right_parts = extraction.parts;
            truncated |= extraction.truncated;
            warnings.extend(extraction.warnings);
            if let DocumentCoverage::Partial {
                failed_scopes: scopes,
            } = extraction.coverage
            {
                failed_scopes.extend(scopes);
            }
        }
        Err(error) => {
            if matches!(&error, DocumentExtractError::BudgetExceeded(_)) {
                truncated = true;
            }
            failed_scopes.insert("doc:right-extract-failed".to_string());
            warnings.push(format!("right legacy .doc extraction failed: {error}"));
        }
    }

    let mut left_map: BTreeMap<&str, &ExtractedPart> = BTreeMap::new();
    for part in &left_parts {
        left_map.insert(&part.part_name, part);
    }
    let mut right_map: BTreeMap<&str, &ExtractedPart> = BTreeMap::new();
    for part in &right_parts {
        right_map.insert(&part.part_name, part);
    }
    let mut part_diffs = Vec::new();
    let mut visible_text_equivalent = true;
    let mut original_bytes_equivalent = true;
    let scopes: BTreeSet<&str> = left_map.keys().chain(right_map.keys()).copied().collect();
    for scope in scopes {
        let left = left_map.get(scope).copied();
        let right = right_map.get(scope).copied();
        match (left, right) {
            (Some(left_part), Some(right_part)) => {
                let visible_text_differs = left_part.visible_text != right_part.visible_text;
                let structure_or_style_differs =
                    left_part.raw_part_hash != right_part.raw_part_hash;
                if visible_text_differs {
                    visible_text_equivalent = false;
                }
                if structure_or_style_differs {
                    original_bytes_equivalent = false;
                }
                let status = if visible_text_differs {
                    "text_differs"
                } else if structure_or_style_differs {
                    "structure_differs"
                } else {
                    "identical"
                }
                .to_string();
                part_diffs.push(DocumentPartDiff {
                    part_name: scope.to_string(),
                    visible_text_differs,
                    structure_or_style_differs,
                    status,
                });
            }
            _ => {
                visible_text_equivalent = false;
                original_bytes_equivalent = false;
                warnings.push(format!("part scope present on only one side: {scope}"));
                part_diffs.push(DocumentPartDiff {
                    part_name: scope.to_string(),
                    visible_text_differs: true,
                    structure_or_style_differs: true,
                    status: "part_scope_differs".to_string(),
                });
            }
        }
    }

    let coverage = if failed_scopes.is_empty() {
        DocumentCoverage::Complete
    } else {
        DocumentCoverage::Partial {
            failed_scopes: sorted_scopes(&failed_scopes),
        }
    };
    if !failed_scopes.is_empty() {
        visible_text_equivalent = false;
        original_bytes_equivalent = false;
    }
    let coverage_incomplete = truncated || !matches!(&coverage, DocumentCoverage::Complete);
    DocumentDiffReport {
        visible_text_equivalent,
        original_bytes_equivalent,
        coverage,
        part_diffs,
        truncated,
        coverage_incomplete,
        warnings,
    }
}

/// FNV-1a 64-bit hash of a member's raw bytes, rendered as hex.
fn raw_hash_hex(bytes: &[u8]) -> String {
    const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut hash = OFFSET;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(PRIME);
    }
    format!("{hash:016x}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::{DeflateEncoder, ZlibEncoder};
    use std::io::Write;

    fn deflate(bytes: &[u8]) -> Vec<u8> {
        let mut encoder = DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(bytes).unwrap();
        encoder.finish().unwrap()
    }

    /// Builds a minimal stored-or-deflated ZIP archive for testing.
    fn build_zip(members: &[(String, Vec<u8>, bool)]) -> Vec<u8> {
        let mut local = Vec::new();
        let mut central = Vec::new();
        for (name, content, compressed) in members {
            let name_bytes = name.as_bytes();
            let crc = crc32fast::hash(content);
            let (method, payload): (u16, Vec<u8>) = if *compressed {
                (8, deflate(content))
            } else {
                (0, content.clone())
            };
            let offset = local.len() as u32;
            local.extend_from_slice(b"PK\x03\x04");
            local.extend_from_slice(&20u16.to_le_bytes());
            local.extend_from_slice(&0u16.to_le_bytes());
            local.extend_from_slice(&method.to_le_bytes());
            local.extend_from_slice(&0u16.to_le_bytes());
            local.extend_from_slice(&0u16.to_le_bytes());
            local.extend_from_slice(&crc.to_le_bytes());
            local.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            local.extend_from_slice(&(content.len() as u32).to_le_bytes());
            local.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            local.extend_from_slice(&0u16.to_le_bytes());
            local.extend_from_slice(name_bytes);
            local.extend_from_slice(&payload);
            central.extend_from_slice(b"PK\x01\x02");
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&method.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&crc.to_le_bytes());
            central.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            central.extend_from_slice(&(content.len() as u32).to_le_bytes());
            central.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u32.to_le_bytes());
            central.extend_from_slice(&offset.to_le_bytes());
            central.extend_from_slice(name_bytes);
        }
        let mut zip = local;
        let cd_offset = zip.len() as u32;
        zip.extend_from_slice(&central);
        zip.extend_from_slice(b"PK\x05\x06");
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&(members.len() as u16).to_le_bytes());
        zip.extend_from_slice(&(members.len() as u16).to_le_bytes());
        zip.extend_from_slice(&(central.len() as u32).to_le_bytes());
        zip.extend_from_slice(&cd_offset.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip
    }

    fn doc_bytes(document: &str, header: &str, styles: &str) -> Vec<u8> {
        build_zip(&[
            (
                "word/document.xml".to_string(),
                document.as_bytes().to_vec(),
                false,
            ),
            (
                "word/header1.xml".to_string(),
                header.as_bytes().to_vec(),
                false,
            ),
            (
                "word/styles.xml".to_string(),
                styles.as_bytes().to_vec(),
                false,
            ),
        ])
    }

    fn pdf_stream(payload: &[u8]) -> Vec<u8> {
        let mut body = format!("<< /Length {} >>\nstream\n", payload.len()).into_bytes();
        body.extend_from_slice(payload);
        body.extend_from_slice(b"\nendstream");
        body
    }

    fn simple_pdf(pages: &[&[u8]]) -> Vec<u8> {
        let mut objects: Vec<(u32, Vec<u8>)> = Vec::new();
        objects.push((1, b"<< /Type /Catalog /Pages 2 0 R >>".to_vec()));
        let mut kids = Vec::with_capacity(pages.len());
        let mut page_objects: Vec<(u32, Vec<u8>)> = Vec::with_capacity(pages.len());
        let mut content_objects: Vec<(u32, Vec<u8>)> = Vec::with_capacity(pages.len());
        for (index, content) in pages.iter().enumerate() {
            let page_id = 3 + (index as u32) * 2;
            let content_id = page_id + 1;
            kids.push(format!("{page_id} 0 R"));
            page_objects.push((
                page_id,
                format!(
                    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents {content_id} 0 R >>"
                )
                .into_bytes(),
            ));
            content_objects.push((content_id, pdf_stream(content)));
        }
        objects.push((
            2,
            format!(
                "<< /Type /Pages /Kids [{}] /Count {} >>",
                kids.join(" "),
                pages.len()
            )
            .into_bytes(),
        ));
        objects.extend(page_objects);
        objects.extend(content_objects);
        let refs: Vec<(u32, &[u8])> = objects
            .iter()
            .map(|(id, body)| (*id, body.as_slice()))
            .collect();
        build_pdf_with_objects(&refs, 1, "")
    }

    #[test]
    fn identical_visible_text_with_different_header_keeps_bytes_separate() {
        let document =
            b"<w:document><w:body><w:p><w:r><w:t>Hello</w:t></w:r></w:p></w:body></w:document>"
                .to_vec();
        let original = doc_bytes(
            std::str::from_utf8(&document).unwrap(),
            "<w:hdr><w:p><w:r><w:t>Head</w:t></w:r></w:p></w:hdr>",
            "<w:styles/>",
        );
        let modified = doc_bytes(
            std::str::from_utf8(&document).unwrap(),
            "<w:hdr w:id=\"2\"><w:p><w:r><w:t>Head</w:t></w:r></w:p></w:hdr>",
            "<w:styles><w:sz val=\"999\"/></w:styles>",
        );
        let report = diff_docx(&original, &modified, &DocumentExtractLimits::default());
        assert!(report.visible_text_equivalent);
        assert!(!report.original_bytes_equivalent);
        assert_eq!(report.coverage, DocumentCoverage::Complete);
        let doc_diff = report
            .part_diffs
            .iter()
            .find(|d| d.part_name == "word/document.xml")
            .expect("document.xml diff present");
        assert!(!doc_diff.visible_text_differs);
        assert!(!doc_diff.structure_or_style_differs);
        let header_diff = report
            .part_diffs
            .iter()
            .find(|d| d.part_name == "word/header1.xml")
            .expect("header1.xml diff present");
        assert!(header_diff.structure_or_style_differs);
        assert_eq!(header_diff.status, "structure_or_style_differs");
    }

    #[test]
    fn fully_identical_docx_is_equivalent_on_both_axes() {
        let bytes = doc_bytes(
            "<w:document><w:body><w:p><w:r><w:t>Same</w:t></w:r></w:p></w:body></w:document>",
            "<w:hdr><w:p><w:r><w:t>H</w:t></w:r></w:p></w:hdr>",
            "<w:styles/>",
        );
        let report = diff_docx(&bytes, &bytes, &DocumentExtractLimits::default());
        assert!(report.visible_text_equivalent);
        assert!(report.original_bytes_equivalent);
        assert_eq!(report.coverage, DocumentCoverage::Complete);
        assert!(report.part_diffs.iter().all(|d| d.status == "identical"));
    }

    #[test]
    fn partial_pdf_failure_records_page_two_scope() {
        let good = b"BT (Page One) Tj ET".to_vec();
        let good_stream = pdf_stream(&good);
        let bad_zlib = b"<< /Length 8 /Filter /FlateDecode >>\nstream\n\x78\x9c\xff\xff\x00\x01\x02\x03\nendstream";
        let original = build_pdf_with_objects(
            &[
                (1, b"<< /Type /Catalog /Pages 2 0 R >>"),
                (2, b"<< /Type /Pages /Kids [3 0 R 5 0 R] /Count 2 >>"),
                (3, b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>"),
                (4, &good_stream),
                (5, b"<< /Type /Page /Parent 2 0 R /Contents 6 0 R >>"),
                (6, bad_zlib),
            ],
            1,
            "",
        );
        let modified = simple_pdf(&[&good, &good]);
        let report = diff_pdf(&original, &modified, &DocumentExtractLimits::default());
        match &report.coverage {
            DocumentCoverage::Partial { failed_scopes } => {
                assert!(failed_scopes.contains(&"page:2".to_string()));
            }
            other => panic!("expected Partial coverage, got {other:?}"),
        }
        assert!(!report.visible_text_equivalent);
        assert!(!report.original_bytes_equivalent);
        let page_one = report
            .part_diffs
            .iter()
            .find(|d| d.part_name == "page:1")
            .expect("page 1 diff present");
        assert!(!page_one.visible_text_differs);
        assert_eq!(page_one.status, "identical");
    }

    #[test]
    fn resourceless_pdf_text_diff_is_detected() {
        let left = simple_pdf(&[b"BT (Alpha) Tj ET", b"BT (Beta) Tj ET"]);
        let right = simple_pdf(&[b"BT (Alpha) Tj ET", b"BT (Gamma) Tj ET"]);
        let limits = DocumentExtractLimits::default();
        let pages = try_extract_pdf_pages(&left, &limits).expect("resourceless PDF pages");
        assert_eq!(pages.len(), 2);
        assert!(!pages[0].undecodable);
        assert!(!pages[1].undecodable);
        assert!(pages[0].text.contains("Alpha"));
        assert!(pages[1].text.contains("Beta"));
        let report = diff_pdf(&left, &right, &limits);
        assert_eq!(report.coverage, DocumentCoverage::Complete);
        assert!(!report.visible_text_equivalent);
        assert!(!report.original_bytes_equivalent);
        assert_eq!(report.part_diffs[0].status, "identical");
        assert_eq!(report.part_diffs[1].status, "text_differs");
    }

    #[test]
    fn identical_pdf_is_fully_covered() {
        let pdf = simple_pdf(&[b"BT (Alpha) Tj ET", b"BT (Beta) Tj ET"]);
        let report = diff_pdf(&pdf, &pdf, &DocumentExtractLimits::default());
        assert!(report.visible_text_equivalent);
        assert!(report.original_bytes_equivalent);
        assert_eq!(report.coverage, DocumentCoverage::Complete);
        assert_eq!(report.part_diffs.len(), 2);
    }

    #[test]
    fn zip_member_budget_cap_is_enforced() {
        let zip = build_zip(&[
            (
                "word/document.xml".to_string(),
                b"<w:t>a</w:t>".to_vec(),
                true,
            ),
            ("word/styles.xml".to_string(), b"<w:styles/>".to_vec(), true),
        ]);
        let limits = DocumentExtractLimits {
            max_members: 1,
            ..Default::default()
        };
        let result = extract_docx_parts(&zip, &limits);
        assert!(matches!(
            result,
            Err(DocumentExtractError::BudgetExceeded(_))
        ));
        let report = diff_docx(&zip, &zip, &limits);
        assert!(report.truncated);
        assert!(!report.visible_text_equivalent);
        assert!(!report.original_bytes_equivalent);
        match &report.coverage {
            DocumentCoverage::Partial { failed_scopes } => {
                assert!(failed_scopes.contains(&"zip:member-budget".to_string()));
            }
            other => panic!("expected Partial coverage, got {other:?}"),
        }
    }

    #[test]
    fn zip_uncompressed_budget_cap_is_enforced() {
        let zip = build_zip(&[
            ("word/document.xml".to_string(), vec![b'x'; 64], false),
            ("word/styles.xml".to_string(), vec![b'y'; 64], false),
        ]);
        let limits = DocumentExtractLimits {
            max_uncompressed_bytes: 100,
            ..Default::default()
        };
        let result = extract_docx_parts(&zip, &limits);
        assert!(matches!(
            result,
            Err(DocumentExtractError::BudgetExceeded(_))
        ));
    }

    fn zlib_compress(bytes: &[u8]) -> Vec<u8> {
        let mut encoder = ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(bytes).unwrap();
        encoder.finish().unwrap()
    }

    fn build_pdf_with_objects(
        objects: &[(u32, &[u8])],
        root_id: u32,
        extra_trailer: &str,
    ) -> Vec<u8> {
        let mut pdf = b"%PDF-1.5\n%\xE2\xE3\xCF\xD3\n".to_vec();
        let mut offsets = Vec::with_capacity(objects.len());
        for (id, body) in objects {
            offsets.push((*id, pdf.len()));
            pdf.extend_from_slice(format!("{id} 0 obj\n").as_bytes());
            pdf.extend_from_slice(body);
            if !body.ends_with(b"\n") {
                pdf.push(b'\n');
            }
            pdf.extend_from_slice(b"endobj\n");
        }
        let xref_pos = pdf.len();
        let max_id = offsets.iter().map(|(id, _)| *id).max().unwrap_or(0);
        pdf.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", max_id + 1).as_bytes());
        for id in 1..=max_id {
            if let Some((_, off)) = offsets.iter().find(|(oid, _)| *oid == id) {
                pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
            } else {
                pdf.extend_from_slice(b"0000000000 65535 f \n");
            }
        }
        pdf.extend_from_slice(
            format!("trailer\n<< /Size {} /Root {root_id} 0 R {extra_trailer}>>\nstartxref\n{xref_pos}\n%%EOF\n", max_id + 1)
                .as_bytes(),
        );
        pdf
    }

    fn make_flate_stream(payload: &[u8]) -> Vec<u8> {
        let compressed = zlib_compress(payload);
        let mut obj = format!(
            "<< /Length {} /Filter /FlateDecode >>\nstream\n",
            compressed.len()
        )
        .into_bytes();
        obj.extend_from_slice(&compressed);
        obj.extend_from_slice(b"\nendstream");
        obj
    }

    #[test]
    fn flatedecode_identical_text_with_different_metadata_keeps_bytes_separate() {
        let stream_a = make_flate_stream(b"BT /F1 12 Tf 72 720 Td (Hello World) Tj ET");
        let stream_b =
            make_flate_stream(b"BT /F1 12 Tf 72 720 Td [(Hello ) -10 () -220 (World)] TJ ET");
        let pdf_a = build_pdf_with_objects(
            &[
                (1, b"<< /Type /Catalog /Pages 2 0 R >>"),
                (2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
                (3, b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>"),
                (4, &stream_a),
            ],
            1,
            "/Info << /Producer (Alpha) >> ",
        );
        let pdf_b = build_pdf_with_objects(
            &[
                (1, b"<< /Type /Catalog /Pages 2 0 R >>"),
                (2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
                (3, b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>"),
                (4, &stream_b),
            ],
            1,
            "/Info << /Producer (Beta) >> ",
        );
        let report = diff_pdf(&pdf_a, &pdf_b, &DocumentExtractLimits::default());
        assert_eq!(report.coverage, DocumentCoverage::Complete);
        assert!(report.visible_text_equivalent);
        assert!(!report.original_bytes_equivalent);
        assert_eq!(report.part_diffs.len(), 1);
        assert_eq!(report.part_diffs[0].status, "identical");
    }

    #[test]
    fn flatedecode_text_diff_is_detected() {
        let stream_a = make_flate_stream(b"BT /F1 12 Tf (Quarterly Revenue: 100) Tj ET");
        let stream_b = make_flate_stream(b"BT /F1 12 Tf (Quarterly Revenue: 250) Tj ET");
        let pdf_a = build_pdf_with_objects(
            &[
                (1, b"<< /Type /Catalog /Pages 2 0 R >>"),
                (2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
                (3, b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>"),
                (4, &stream_a),
            ],
            1,
            "",
        );
        let pdf_b = build_pdf_with_objects(
            &[
                (1, b"<< /Type /Catalog /Pages 2 0 R >>"),
                (2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
                (3, b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>"),
                (4, &stream_b),
            ],
            1,
            "",
        );
        let report = diff_pdf(&pdf_a, &pdf_b, &DocumentExtractLimits::default());
        assert_eq!(report.coverage, DocumentCoverage::Complete);
        assert!(!report.visible_text_equivalent);
        assert!(!report.original_bytes_equivalent);
        assert_eq!(report.part_diffs[0].status, "text_differs");
    }

    #[test]
    fn multipage_compressed_content_array_and_tounicode_cmap_decode() {
        let cmap = make_flate_stream(
            b"begincmap\n1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n1 beginbfrange\n<0001> <0003> <0041>\nendbfrange\n1 beginbfchar\n<0004> <005A>\nendbfchar\nendcmap",
        );
        let p1_part1 = make_flate_stream(b"BT /F1 12 Tf <00010002> Tj");
        let p1_part2 = make_flate_stream(b"0 -14 Td <00030004> Tj ET");
        let p2_stream = make_flate_stream(b"BT (Page Two \\(OK\\) \\101) Tj ET");
        let pdf = build_pdf_with_objects(
            &[
                (1, b"<< /Type /Catalog /Pages 2 0 R >>"),
                (2, b"<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 /Resources << /Font << /F1 5 0 R >> >> >>"),
                (3, b"<< /Type /Page /Parent 2 0 R /Contents [6 0 R 7 0 R] >>"),
                (4, b"<< /Type /Page /Parent 2 0 R /Contents 8 0 R >>"),
                (5, b"<< /Type /Font /Subtype /Type0 /ToUnicode 9 0 R >>"),
                (6, &p1_part1),
                (7, &p1_part2),
                (8, &p2_stream),
                (9, &cmap),
            ],
            1,
            "",
        );
        let pages = try_extract_pdf_pages(&pdf, &DocumentExtractLimits::default())
            .expect("valid PDF pages");
        assert_eq!(pages.len(), 2);
        assert!(!pages[0].undecodable);
        assert_eq!(pages[0].scope, "page:1");
        assert_eq!(pages[0].text, "AB\nCZ");
        assert!(!pages[1].undecodable);
        assert_eq!(pages[1].scope, "page:2");
        assert_eq!(pages[1].text, "Page Two (OK) A");
    }

    #[test]
    fn objstm_and_png_predictor_streams_resolve() {
        // Object stream carrying object 2 (/Pages) and object 3 (/Page).
        let obj2 = b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>";
        let obj3 = b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>";
        let header = format!("2 0 3 {} ", obj2.len() + 1);
        let mut stm_body = header.as_bytes().to_vec();
        let first = stm_body.len();
        stm_body.extend_from_slice(obj2);
        stm_body.push(b' ');
        stm_body.extend_from_slice(obj3);
        let compressed_stm = zlib_compress(&stm_body);
        let mut objstm = format!(
            "<< /Type /ObjStm /N 2 /First {first} /Length {} /Filter /FlateDecode >>\nstream\n",
            compressed_stm.len()
        )
        .into_bytes();
        objstm.extend_from_slice(&compressed_stm);
        objstm.extend_from_slice(b"\nendstream");

        // Content stream filtered with PNG Up predictor (Predictor 12, Columns 4).
        let plain_row1 = b"BT (";
        let plain_row2 = b"Hi) ";
        let plain_row3 = b"Tj  ";
        let plain_row4 = b"ET  ";
        let mut png_filtered = Vec::new();
        png_filtered.push(0); // Row 1: None
        png_filtered.extend_from_slice(plain_row1);
        png_filtered.push(2); // Row 2: Up
        for i in 0..4 {
            png_filtered.push(plain_row2[i].wrapping_sub(plain_row1[i]));
        }
        png_filtered.push(2); // Row 3: Up
        for i in 0..4 {
            png_filtered.push(plain_row3[i].wrapping_sub(plain_row2[i]));
        }
        png_filtered.push(2); // Row 4: Up
        for i in 0..4 {
            png_filtered.push(plain_row4[i].wrapping_sub(plain_row3[i]));
        }
        let compressed_content = zlib_compress(&png_filtered);
        let mut content_obj = format!(
            "<< /Length {} /Filter [/FlateDecode] /DecodeParms << /Predictor 12 /Columns 4 >> >>\nstream\n",
            compressed_content.len()
        )
        .into_bytes();
        content_obj.extend_from_slice(&compressed_content);
        content_obj.extend_from_slice(b"\nendstream");

        let pdf = build_pdf_with_objects(
            &[
                (1, b"<< /Type /Catalog /Pages 2 0 R >>"),
                (4, &content_obj),
                (5, &objstm),
            ],
            1,
            "",
        );
        let pages = try_extract_pdf_pages(&pdf, &DocumentExtractLimits::default())
            .expect("valid PDF pages");
        assert_eq!(pages.len(), 1);
        assert!(!pages[0].undecodable);
        assert_eq!(pages[0].text, "Hi");
    }

    #[test]
    fn corrupt_flate_encrypted_and_unsupported_filter_mark_partial_coverage() {
        let good = make_flate_stream(b"BT (Readable) Tj ET");
        let bad_zlib = b"<< /Length 8 /Filter /FlateDecode >>\nstream\n\x78\x9c\xff\xff\x00\x01\x02\x03\nendstream";
        let pdf_corrupt = build_pdf_with_objects(
            &[
                (1, b"<< /Type /Catalog /Pages 2 0 R >>"),
                (2, b"<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>"),
                (3, b"<< /Type /Page /Parent 2 0 R /Contents 5 0 R >>"),
                (4, b"<< /Type /Page /Parent 2 0 R /Contents 6 0 R >>"),
                (5, &good),
                (6, bad_zlib),
            ],
            1,
            "",
        );
        let report = diff_pdf(
            &pdf_corrupt,
            &pdf_corrupt,
            &DocumentExtractLimits::default(),
        );
        assert!(!report.visible_text_equivalent);
        assert!(!report.original_bytes_equivalent);
        assert_eq!(
            report.coverage,
            DocumentCoverage::Partial {
                failed_scopes: vec!["page:2".to_string()]
            }
        );

        let pdf_encrypted = build_pdf_with_objects(
            &[
                (1, b"<< /Type /Catalog /Pages 2 0 R >>"),
                (2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
                (3, b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>"),
                (4, &good),
            ],
            1,
            "/Encrypt << /Filter /Standard /V 2 >> ",
        );
        let enc_report = diff_pdf(
            &pdf_encrypted,
            &pdf_encrypted,
            &DocumentExtractLimits::default(),
        );
        assert!(!enc_report.visible_text_equivalent);
        assert!(!enc_report.original_bytes_equivalent);
        assert!(matches!(
            enc_report.coverage,
            DocumentCoverage::Partial { .. }
        ));

        let lzw = b"<< /Length 4 /Filter /LZWDecode >>\nstream\nabcd\nendstream";
        let pdf_lzw = build_pdf_with_objects(
            &[
                (1, b"<< /Type /Catalog /Pages 2 0 R >>"),
                (2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
                (3, b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>"),
                (4, lzw),
            ],
            1,
            "",
        );
        let lzw_pages = try_extract_pdf_pages(&pdf_lzw, &DocumentExtractLimits::default())
            .expect("page present");
        assert_eq!(lzw_pages.len(), 1);
        assert!(lzw_pages[0].undecodable);

        // Budget exceeded on FlateDecode marks page undecodable.
        let tight_limits = DocumentExtractLimits {
            max_members: 256,
            max_uncompressed_bytes: 5,
        };
        let large = make_flate_stream(b"BT (More than five uncompressed bytes) Tj ET");
        let pdf_big = build_pdf_with_objects(
            &[
                (1, b"<< /Type /Catalog /Pages 2 0 R >>"),
                (2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
                (3, b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>"),
                (4, &large),
            ],
            1,
            "",
        );
        let big_pages = try_extract_pdf_pages(&pdf_big, &tight_limits).expect("page present");
        assert_eq!(big_pages.len(), 1);
        assert!(big_pages[0].undecodable);
    }

    #[test]
    fn truncated_or_malformed_zip_eocd_fails_cleanly() {
        let zip = doc_bytes(
            "<w:document><w:body><w:p><w:r><w:t>Hi</w:t></w:r></w:p></w:body></w:document>",
            "<w:hdr/>",
            "<w:styles/>",
        );
        let limits = DocumentExtractLimits::default();

        // Truncate inside the fixed EOCD header so `PK\x05\x06` remains but
        // fewer than 22 bytes follow it.
        let mut truncated = zip.clone();
        truncated.truncate(zip.len() - 10);
        assert!(matches!(
            extract_docx_parts(&truncated, &limits),
            Err(DocumentExtractError::InvalidContainer(_))
        ));
        let report = diff_docx(&truncated, &truncated, &limits);
        assert!(!report.visible_text_equivalent);
        assert!(!report.original_bytes_equivalent);
        assert!(matches!(report.coverage, DocumentCoverage::Partial { .. }));

        // EOCD comment length extending past the end of the archive.
        let eocd = zip
            .windows(4)
            .rposition(|w| w == b"PK\x05\x06")
            .expect("EOCD signature present");
        let mut bad_comment = zip.clone();
        bad_comment[eocd + 20..eocd + 22].copy_from_slice(&500u16.to_le_bytes());
        assert!(matches!(
            extract_docx_parts(&bad_comment, &limits),
            Err(DocumentExtractError::InvalidContainer(_))
        ));
        let comment_report = diff_docx(&bad_comment, &bad_comment, &limits);
        assert!(!comment_report.visible_text_equivalent);
        assert!(matches!(
            comment_report.coverage,
            DocumentCoverage::Partial { .. }
        ));

        // Central directory offset beyond the archive bounds.
        let mut bad_offset = zip;
        bad_offset[eocd + 16..eocd + 20].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(
            extract_docx_parts(&bad_offset, &limits),
            Err(DocumentExtractError::InvalidContainer(_))
        ));
    }

    #[test]
    fn ooxml_extracts_all_runs_preserving_spaces_entities_and_utf8() {
        let xml = concat!(
            "<w:document><w:body>",
            "<w:p w:rsidR=\"00\">",
            "<w:r><w:t xml:space=\"preserve\">第一段 </w:t></w:r>",
            "<w:r><w:t>第二段&amp;中文</w:t></w:r>",
            "<w:r><w:t xml:space=\"preserve\"> trailing </w:t></w:r>",
            "<w:r><w:t/></w:r>",
            "<w:r><w:t>&#x4E2D;&lt;ok&gt;&#33;</w:t></w:r>",
            "</w:p>",
            "<w:p><w:r><w:t>Second</w:t></w:r><w:tab/>",
            "<w:r><w:t>line</w:t></w:r></w:p>",
            "<w:tbl><w:tr><w:tc><w:p><w:r><w:t>Cell</w:t></w:r></w:p>",
            "</w:tc></w:tr></w:tbl>",
            "</w:body></w:document>"
        );
        let expected = "第一段 第二段&中文 trailing 中<ok>!\nSecond\tline\nCell";
        assert_eq!(extract_ooxml_text(xml.as_bytes()), expected);
        assert_eq!(
            extract_ooxml_text(
                b"<w:p><w:r><w:t xml:space=\"preserve\">Hello </w:t></w:r>\
                  <w:r><w:t>World</w:t></w:r></w:p>"
            ),
            "Hello World"
        );
        assert_eq!(
            extract_ooxml_text(
                b"<w:p><w:r><w:t>Hello</w:t></w:r><w:r><w:t>World</w:t></w:r></w:p>"
            ),
            "HelloWorld"
        );

        let base = doc_bytes(xml, "<w:hdr/>", "<w:styles/>");
        let changed_xml = xml.replace("第二段&amp;中文", "第二段&amp;改動");
        let changed = doc_bytes(&changed_xml, "<w:hdr/>", "<w:styles/>");
        let report = diff_docx(&base, &changed, &DocumentExtractLimits::default());
        assert!(!report.visible_text_equivalent);
        let doc_diff = report
            .part_diffs
            .iter()
            .find(|d| d.part_name == "word/document.xml")
            .expect("document.xml diff present");
        assert!(doc_diff.visible_text_differs);
        assert_eq!(doc_diff.status, "text_and_structure_differs");
    }

    #[test]
    fn non_pdf_inputs_fail_closed_with_partial_coverage() {
        let limits = DocumentExtractLimits::default();
        let left = b"not a pdf A";
        let right = b"not a pdf B";
        assert!(extract_pdf_pages(b"not a pdf", &limits).is_empty());
        assert!(matches!(
            try_extract_pdf_pages(left, &limits),
            Err(DocumentExtractError::InvalidContainer(_))
        ));
        assert!(matches!(
            try_extract_pdf_pages(right, &limits),
            Err(DocumentExtractError::InvalidContainer(_))
        ));
        let report = diff_pdf(left, right, &limits);
        assert!(!report.visible_text_equivalent);
        assert!(!report.original_bytes_equivalent);
        match &report.coverage {
            DocumentCoverage::Partial { failed_scopes } => {
                assert!(failed_scopes.contains(&"pdf:left-invalid-header".to_string()));
                assert!(failed_scopes.contains(&"pdf:right-invalid-header".to_string()));
            }
            other => panic!("expected Partial coverage, got {other:?}"),
        }

        let identical_invalid = b"MZ\x90\x00\x03\x00\x00\x00";
        assert!(matches!(
            try_extract_pdf_pages(identical_invalid, &limits),
            Err(DocumentExtractError::InvalidContainer(_))
        ));
        let identical_report = diff_pdf(identical_invalid, identical_invalid, &limits);
        assert!(!identical_report.visible_text_equivalent);
        assert!(!identical_report.original_bytes_equivalent);
        assert!(matches!(
            identical_report.coverage,
            DocumentCoverage::Partial { .. }
        ));

        // Header present but no extractable page/catalog.
        let empty_pdf = b"%PDF-1.4\n%%EOF\n";
        assert!(matches!(
            try_extract_pdf_pages(empty_pdf, &limits),
            Err(DocumentExtractError::InvalidContainer(_))
        ));
        let empty_report = diff_pdf(empty_pdf, empty_pdf, &limits);
        assert!(!empty_report.visible_text_equivalent);
        match &empty_report.coverage {
            DocumentCoverage::Partial { failed_scopes } => {
                assert!(failed_scopes.contains(&"pdf:left-invalid-container".to_string()));
                assert!(failed_scopes.contains(&"pdf:right-invalid-container".to_string()));
            }
            other => panic!("expected Partial coverage, got {other:?}"),
        }
    }

    #[test]
    fn docx_extracts_footnotes_and_comments_and_rejects_malformed_xml_and_non_docx() {
        let limits = DocumentExtractLimits::default();
        let body =
            "<w:document><w:body><w:p><w:r><w:t>Body</w:t></w:r></w:p></w:body></w:document>";
        let footnotes_one =
            "<w:footnotes><w:p><w:r><w:t>Footnote One</w:t></w:r></w:p></w:footnotes>";
        let footnotes_two =
            "<w:footnotes><w:p><w:r><w:t>Footnote Two</w:t></w:r></w:p></w:footnotes>";
        let endnotes = "<w:endnotes><w:p><w:r><w:t>Endnote One</w:t></w:r></w:p></w:endnotes>";
        let comment_one = "<w:comments><w:p><w:r><w:t>Comment One</w:t></w:r></w:p></w:comments>";
        let comment_two = "<w:comments><w:p><w:r><w:t>Comment Two</w:t></w:r></w:p></w:comments>";

        let original = build_zip(&[
            (
                "word/document.xml".to_string(),
                body.as_bytes().to_vec(),
                false,
            ),
            (
                "word/footnotes.xml".to_string(),
                footnotes_one.as_bytes().to_vec(),
                false,
            ),
            (
                "word/endnotes.xml".to_string(),
                endnotes.as_bytes().to_vec(),
                false,
            ),
            (
                "word/comments.xml".to_string(),
                comment_one.as_bytes().to_vec(),
                false,
            ),
        ]);
        let modified = build_zip(&[
            (
                "word/document.xml".to_string(),
                body.as_bytes().to_vec(),
                false,
            ),
            (
                "word/footnotes.xml".to_string(),
                footnotes_two.as_bytes().to_vec(),
                false,
            ),
            (
                "word/endnotes.xml".to_string(),
                endnotes.as_bytes().to_vec(),
                false,
            ),
            (
                "word/comments.xml".to_string(),
                comment_one.as_bytes().to_vec(),
                false,
            ),
        ]);
        let report = diff_docx(&original, &modified, &limits);
        assert!(!report.visible_text_equivalent);
        let footnotes_diff = report
            .part_diffs
            .iter()
            .find(|d| d.part_name == "word/footnotes.xml")
            .expect("footnotes diff present");
        assert!(footnotes_diff.visible_text_differs);
        let comments_diff = report
            .part_diffs
            .iter()
            .find(|d| d.part_name == "word/comments.xml")
            .expect("comments diff present");
        assert!(!comments_diff.visible_text_differs);
        let endnotes_diff = report
            .part_diffs
            .iter()
            .find(|d| d.part_name == "word/endnotes.xml")
            .expect("endnotes diff present");
        assert!(!endnotes_diff.visible_text_differs);

        let comments_modified = build_zip(&[
            (
                "word/document.xml".to_string(),
                body.as_bytes().to_vec(),
                false,
            ),
            (
                "word/footnotes.xml".to_string(),
                footnotes_one.as_bytes().to_vec(),
                false,
            ),
            (
                "word/endnotes.xml".to_string(),
                endnotes.as_bytes().to_vec(),
                false,
            ),
            (
                "word/comments.xml".to_string(),
                comment_two.as_bytes().to_vec(),
                false,
            ),
        ]);
        let comments_report = diff_docx(&original, &comments_modified, &limits);
        assert!(!comments_report.visible_text_equivalent);
        let comments_text_diff = comments_report
            .part_diffs
            .iter()
            .find(|d| d.part_name == "word/comments.xml")
            .expect("comments diff present");
        assert!(comments_text_diff.visible_text_differs);

        let malformed = build_zip(&[(
            "word/document.xml".to_string(),
            b"<w:document><w:body><w:p><w:r><w:t>unclosed".to_vec(),
            false,
        )]);
        assert!(matches!(
            extract_docx_parts(&malformed, &limits),
            Err(DocumentExtractError::MemberDecode(_))
        ));
        let good = doc_bytes(body, "<w:hdr/>", "<w:styles/>");
        let malformed_report = diff_docx(&good, &malformed, &limits);
        assert!(!malformed_report.visible_text_equivalent);

        let spreadsheet = build_zip(&[
            (
                "[Content_Types].xml".to_string(),
                b"<Types><Override PartName=\"/xl/workbook.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml\"/></Types>"
                    .to_vec(),
                false,
            ),
            (
                "xl/workbook.xml".to_string(),
                b"<workbook/>".to_vec(),
                false,
            ),
        ]);
        assert!(matches!(
            extract_docx_parts(&spreadsheet, &limits),
            Err(DocumentExtractError::InvalidContainer(_))
        ));

        let random_zip = build_zip(&[("other.xml".to_string(), b"<root/>".to_vec(), false)]);
        assert!(matches!(
            extract_docx_parts(&random_zip, &limits),
            Err(DocumentExtractError::InvalidContainer(_))
        ));

        let foreign_with_main = build_zip(&[
            (
                "[Content_Types].xml".to_string(),
                b"<Types><Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml\"/></Types>"
                    .to_vec(),
                false,
            ),
            (
                "word/document.xml".to_string(),
                body.as_bytes().to_vec(),
                false,
            ),
        ]);
        assert!(matches!(
            extract_docx_parts(&foreign_with_main, &limits),
            Err(DocumentExtractError::InvalidContainer(_))
        ));

        let malformed_content_types = build_zip(&[
            (
                "[Content_Types].xml".to_string(),
                b"<Types><Override PartName=\"/word/document.xml\"".to_vec(),
                false,
            ),
            (
                "word/document.xml".to_string(),
                body.as_bytes().to_vec(),
                false,
            ),
        ]);
        assert!(matches!(
            extract_docx_parts(&malformed_content_types, &limits),
            Err(DocumentExtractError::InvalidContainer(_))
        ));

        let valid_docx = build_zip(&[
            (
                "[Content_Types].xml".to_string(),
                b"<Types><Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/></Types>"
                    .to_vec(),
                false,
            ),
            (
                "word/document.xml".to_string(),
                body.as_bytes().to_vec(),
                false,
            ),
        ]);
        let extraction = extract_docx_parts(&valid_docx, &limits)
            .expect("valid DOCX package with content types");
        assert_eq!(extraction.parts.len(), 1);
        assert_eq!(extraction.parts[0].visible_text, "Body");
    }

    #[test]
    fn pdf_flate_bomb_trips_preallocation_budget() {
        let bomb_payload = vec![b' '; 256 * 1024];
        let compressed = zlib_compress(&bomb_payload);
        let mut bomb_object = format!(
            "<< /Length {} /Filter /FlateDecode >>\nstream\n",
            compressed.len()
        )
        .into_bytes();
        bomb_object.extend_from_slice(&compressed);
        bomb_object.extend_from_slice(b"\nendstream");
        let pdf = build_pdf_with_objects(
            &[
                (1, b"<< /Type /Catalog /Pages 2 0 R >>"),
                (2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
                (3, b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>"),
                (4, &bomb_object),
            ],
            1,
            "",
        );
        let limits = DocumentExtractLimits {
            max_members: 16,
            max_uncompressed_bytes: 1024,
        };
        let pages = try_extract_pdf_pages(&pdf, &limits).expect("page present");
        assert_eq!(pages.len(), 1);
        assert!(pages[0].undecodable);
        assert!(pages[0].text.is_empty());
        let report = diff_pdf(&pdf, &pdf, &limits);
        assert!(!report.visible_text_equivalent);
        assert!(!report.original_bytes_equivalent);
        assert_eq!(
            report.coverage,
            DocumentCoverage::Partial {
                failed_scopes: vec!["page:1".to_string()]
            }
        );
    }

    fn pptx_package(parts: &[(&str, &str)]) -> Vec<u8> {
        let members: Vec<(String, Vec<u8>, bool)> = parts
            .iter()
            .map(|(name, body)| ((*name).to_string(), body.as_bytes().to_vec(), false))
            .collect();
        build_zip(&members)
    }

    #[test]
    fn pptx_identical_package_reports_equivalent() {
        let limits = DocumentExtractLimits::default();
        let slide = r#"<p:sld><p:cSld><a:p><a:r><a:t>Hello</a:t></a:r></a:p></p:cSld></p:sld>"#;
        let notes =
            r#"<p:notes><p:cSld><a:p><a:r><a:t>Speaker note</a:t></a:r></a:p></p:cSld></p:notes>"#;
        let comment = r#"<p:cmLst><p:cm><p:text>A comment</p:text></p:cm></p:cmLst>"#;
        let package = pptx_package(&[
            ("ppt/presentation.xml", "<p:presentation/>"),
            ("ppt/slides/slide1.xml", slide),
            ("ppt/notesSlides/notesSlide1.xml", notes),
            ("ppt/comments/comment1.xml", comment),
        ]);
        assert!(is_pptx_package(&package));
        let extraction = extract_pptx_parts(&package, &limits).expect("valid PPTX package");
        assert_eq!(extraction.parts.len(), 3);
        let report = diff_pptx(&package, &package, &limits);
        assert!(report.visible_text_equivalent);
        assert!(report.original_bytes_equivalent);
        assert_eq!(report.coverage, DocumentCoverage::Complete);
        assert!(!report.truncated);
        assert!(report
            .part_diffs
            .iter()
            .all(|diff| diff.status == "identical"));
    }

    #[test]
    fn pptx_style_only_slide_change_keeps_visible_text_equivalent() {
        let limits = DocumentExtractLimits::default();
        let original = pptx_package(&[
            ("ppt/presentation.xml", "<p:presentation/>"),
            (
                "ppt/slides/slide1.xml",
                r#"<p:sld><a:p><a:r><a:rPr b="1"/><a:t>Hello</a:t></a:r></a:p></p:sld>"#,
            ),
        ]);
        let modified = pptx_package(&[
            ("ppt/presentation.xml", "<p:presentation/>"),
            (
                "ppt/slides/slide1.xml",
                r#"<p:sld><a:p><a:r><a:rPr b="0"/><a:t>Hello</a:t></a:r></a:p></p:sld>"#,
            ),
        ]);
        let report = diff_pptx(&original, &modified, &limits);
        assert!(report.visible_text_equivalent);
        assert!(!report.original_bytes_equivalent);
        let diff = report
            .part_diffs
            .iter()
            .find(|diff| diff.part_name == "ppt/slides/slide1.xml")
            .expect("slide part diff");
        assert_eq!(diff.status, "structure_or_style_differs");
        assert!(!diff.visible_text_differs);
        assert!(diff.structure_or_style_differs);
    }

    #[test]
    fn pptx_slide_text_change_is_visible_text_difference() {
        let limits = DocumentExtractLimits::default();
        let original = pptx_package(&[
            ("ppt/presentation.xml", "<p:presentation/>"),
            (
                "ppt/slides/slide1.xml",
                r#"<p:sld><a:p><a:r><a:t>Hello</a:t></a:r></a:p></p:sld>"#,
            ),
        ]);
        let modified = pptx_package(&[
            ("ppt/presentation.xml", "<p:presentation/>"),
            (
                "ppt/slides/slide1.xml",
                r#"<p:sld><a:p><a:r><a:t>Goodbye</a:t></a:r></a:p></p:sld>"#,
            ),
        ]);
        let report = diff_pptx(&original, &modified, &limits);
        assert!(!report.visible_text_equivalent);
        let diff = report
            .part_diffs
            .iter()
            .find(|diff| diff.part_name == "ppt/slides/slide1.xml")
            .expect("slide part diff");
        assert!(diff.visible_text_differs);
    }

    #[test]
    fn pptx_notes_only_change_is_visible_text_difference() {
        let limits = DocumentExtractLimits::default();
        let slide = r#"<p:sld><a:p><a:r><a:t>Hello</a:t></a:r></a:p></p:sld>"#;
        let original = pptx_package(&[
            ("ppt/presentation.xml", "<p:presentation/>"),
            ("ppt/slides/slide1.xml", slide),
            (
                "ppt/notesSlides/notesSlide1.xml",
                r#"<p:notes><a:p><a:r><a:t>Old note</a:t></a:r></a:p></p:notes>"#,
            ),
        ]);
        let modified = pptx_package(&[
            ("ppt/presentation.xml", "<p:presentation/>"),
            ("ppt/slides/slide1.xml", slide),
            (
                "ppt/notesSlides/notesSlide1.xml",
                r#"<p:notes><a:p><a:r><a:t>New note</a:t></a:r></a:p></p:notes>"#,
            ),
        ]);
        let report = diff_pptx(&original, &modified, &limits);
        assert!(!report.visible_text_equivalent);
        let notes_diff = report
            .part_diffs
            .iter()
            .find(|diff| diff.part_name == "ppt/notesSlides/notesSlide1.xml")
            .expect("notes slide part diff");
        assert!(notes_diff.visible_text_differs);
    }

    #[test]
    fn pptx_comment_text_only_change_is_visible_text_difference() {
        let limits = DocumentExtractLimits::default();
        let slide = r#"<p:sld><a:p><a:r><a:t>Hello</a:t></a:r></a:p></p:sld>"#;
        let original = pptx_package(&[
            ("ppt/presentation.xml", "<p:presentation/>"),
            ("ppt/slides/slide1.xml", slide),
            (
                "ppt/comments/comment1.xml",
                r#"<p:cmLst><p:cm><p:text>Old comment</p:text></p:cm></p:cmLst>"#,
            ),
        ]);
        let modified = pptx_package(&[
            ("ppt/presentation.xml", "<p:presentation/>"),
            ("ppt/slides/slide1.xml", slide),
            (
                "ppt/comments/comment1.xml",
                r#"<p:cmLst><p:cm><p:text>New comment</p:text></p:cm></p:cmLst>"#,
            ),
        ]);
        let report = diff_pptx(&original, &modified, &limits);
        assert!(!report.visible_text_equivalent);
        let comment_diff = report
            .part_diffs
            .iter()
            .find(|diff| diff.part_name == "ppt/comments/comment1.xml")
            .expect("comment part diff");
        assert!(comment_diff.visible_text_differs);
    }

    #[test]
    fn pptx_modern_comment_text_change_is_detected_and_located() {
        let limits = DocumentExtractLimits::default();
        let slide = r#"<p:sld><a:p><a:r><a:t>Hello</a:t></a:r></a:p></p:sld>"#;
        let authors = r#"<p:cmAuthorLst><p:cmAuthor id="0" name="Reviewer"/></p:cmAuthorLst>"#;
        let modern_comment = |text: &str| {
            format!(
                r#"<p188:cmLst xmlns:p188="http://schemas.microsoft.com/office/powerpoint/2018/8/main"><p188:cm><p188:txBody><a:p><a:r><a:t>{text}</a:t></a:r></a:p></p188:txBody></p188:cm></p188:cmLst>"#
            )
        };
        let original_comment = modern_comment("Old modern comment");
        let modified_comment = modern_comment("New modern comment");
        let original = pptx_package(&[
            ("ppt/presentation.xml", "<p:presentation/>"),
            ("ppt/slides/slide1.xml", slide),
            ("ppt/comments/commentAuthors.xml", authors),
            (
                "ppt/comments/modernComment_1.xml",
                original_comment.as_str(),
            ),
        ]);
        let modified = pptx_package(&[
            ("ppt/presentation.xml", "<p:presentation/>"),
            ("ppt/slides/slide1.xml", slide),
            ("ppt/comments/commentAuthors.xml", authors),
            (
                "ppt/comments/modernComment_1.xml",
                modified_comment.as_str(),
            ),
        ]);
        let identical = diff_pptx(&original, &original, &limits);
        assert!(identical.visible_text_equivalent);
        assert!(!identical.part_diffs.iter().any(|diff| diff
            .part_name
            .eq_ignore_ascii_case("ppt/comments/commentAuthors.xml")));

        let report = diff_pptx(&original, &modified, &limits);
        assert!(!report.visible_text_equivalent);
        let comment_diff = report
            .part_diffs
            .iter()
            .find(|diff| {
                diff.part_name
                    .eq_ignore_ascii_case("ppt/comments/modernComment_1.xml")
            })
            .expect("modern comment part diff");
        assert!(comment_diff.visible_text_differs);
    }

    #[test]
    fn pptx_extraction_rejects_docx_and_malformed_containers() {
        let limits = DocumentExtractLimits::default();
        let docx = build_zip(&[
            (
                "[Content_Types].xml".to_string(),
                br#"<Types><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>"#.to_vec(),
                false,
            ),
            (
                "word/document.xml".to_string(),
                br#"<w:document><w:body><w:p><w:r><w:t>Body</w:t></w:r></w:p></w:body></w:document>"#.to_vec(),
                false,
            ),
        ]);
        assert!(!is_pptx_package(&docx));
        assert!(matches!(
            extract_pptx_parts(&docx, &limits),
            Err(DocumentExtractError::InvalidContainer(_))
        ));

        let garbage = b"not a zip archive at all, just plain text".to_vec();
        assert!(!is_pptx_package(&garbage));
        assert!(matches!(
            extract_pptx_parts(&garbage, &limits),
            Err(DocumentExtractError::NotZip(_))
        ));

        let mut truncated_zip = b"PK\x03\x04".to_vec();
        truncated_zip.resize(64, 0);
        assert!(!is_pptx_package(&truncated_zip));
        assert!(matches!(
            extract_pptx_parts(&truncated_zip, &limits),
            Err(DocumentExtractError::InvalidContainer(_))
        ));
    }

    #[test]
    fn pptx_diff_invalid_inputs_report_partial_coverage() {
        let limits = DocumentExtractLimits::default();
        let garbage = b"not a zip archive at all, just plain text".to_vec();
        let report = diff_pptx(&garbage, &garbage, &limits);
        assert!(matches!(report.coverage, DocumentCoverage::Partial { .. }));
        assert!(!report.visible_text_equivalent);
        assert!(!report.original_bytes_equivalent);
        assert!(report.truncated);
        assert!(!report.warnings.is_empty());
    }

    #[test]
    fn pptx_minimal_empty_slide_is_equivalent() {
        let limits = DocumentExtractLimits::default();
        let package = pptx_package(&[
            ("ppt/presentation.xml", "<p:presentation/>"),
            ("ppt/slides/slide1.xml", "<p:sld></p:sld>"),
        ]);
        assert!(is_pptx_package(&package));
        let report = diff_pptx(&package, &package, &limits);
        assert!(report.visible_text_equivalent);
        assert!(report.original_bytes_equivalent);
        assert_eq!(report.coverage, DocumentCoverage::Complete);
        assert_eq!(report.part_diffs.len(), 1);
        assert_eq!(report.part_diffs[0].part_name, "ppt/slides/slide1.xml");
    }

    #[test]
    fn pptx_content_types_validation_is_symmetric() {
        let limits = DocumentExtractLimits::default();
        let foreign = pptx_package(&[
            (
                "[Content_Types].xml",
                r#"<Types><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>"#,
            ),
            ("ppt/presentation.xml", "<p:presentation/>"),
            ("ppt/slides/slide1.xml", "<p:sld></p:sld>"),
        ]);
        assert_eq!(
            extract_pptx_parts(&foreign, &limits),
            Err(DocumentExtractError::InvalidContainer(
                "[Content_Types].xml declares a non-PPTX content type without presentationml"
                    .to_string()
            ))
        );
        let valid = pptx_package(&[
            (
                "[Content_Types].xml",
                r#"<Types><Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/></Types>"#,
            ),
            ("ppt/presentation.xml", "<p:presentation/>"),
            ("ppt/slides/slide1.xml", "<p:sld></p:sld>"),
        ]);
        let extraction = extract_pptx_parts(&valid, &limits).expect("valid PPTX content types");
        assert_eq!(extraction.parts.len(), 1);
    }

    fn build_minimal_word97_doc(text: &str, encrypted: bool, trailing_pad: usize) -> Vec<u8> {
        const TEXT_AT: usize = 1024;

        let full_text = format!("{text}\r");
        let mut encoded = Vec::new();
        for unit in full_text.encode_utf16() {
            encoded.extend_from_slice(&unit.to_le_bytes());
        }
        let ccp_text = full_text.chars().count() as u32;
        let fkp_at = (TEXT_AT + encoded.len()).div_ceil(512) * 512;

        let fc_start = TEXT_AT as u32;
        let fc_end = (TEXT_AT + encoded.len()) as u32;

        let mut page = vec![0u8; 512];
        page[0..4].copy_from_slice(&fc_start.to_le_bytes());
        page[4..8].copy_from_slice(&fc_end.to_le_bytes());
        let free = 506usize;
        let papx = [0u8, 1, 0, 0];
        page[free..free + papx.len()].copy_from_slice(&papx);
        page[8] = (free / 2) as u8;
        page[511] = 1;

        let mut table = Vec::new();
        let clx_at = 0usize;
        let mut plc = Vec::new();
        plc.extend_from_slice(&0u32.to_le_bytes());
        plc.extend_from_slice(&ccp_text.to_le_bytes());
        plc.extend_from_slice(&0u16.to_le_bytes());
        plc.extend_from_slice(&(TEXT_AT as u32).to_le_bytes());
        plc.extend_from_slice(&0u16.to_le_bytes());
        table.push(0x02);
        table.extend_from_slice(&(plc.len() as u32).to_le_bytes());
        table.extend_from_slice(&plc);
        let clx_len = table.len();

        let papx_at = table.len();
        table.extend_from_slice(&fc_start.to_le_bytes());
        table.extend_from_slice(&fc_end.to_le_bytes());
        table.extend_from_slice(&((fkp_at / 512) as u32).to_le_bytes());
        let papx_len = table.len() - papx_at;

        let stsh_at = table.len();
        table.extend_from_slice(&18u16.to_le_bytes());
        let mut stshi = vec![0u8; 18];
        stshi[0..2].copy_from_slice(&1u16.to_le_bytes());
        stshi[2..4].copy_from_slice(&10u16.to_le_bytes());
        table.extend_from_slice(&stshi);

        let mut std = Vec::new();
        let mut base = [0u8; 10];
        base[0..2].copy_from_slice(&0u16.to_le_bytes());
        base[2..4].copy_from_slice(&(((0xFFFu16) << 4) | 1u16).to_le_bytes());
        std.extend_from_slice(&base);
        let name = "Normal";
        std.extend_from_slice(&(name.encode_utf16().count() as u16).to_le_bytes());
        for unit in name.encode_utf16() {
            std.extend_from_slice(&unit.to_le_bytes());
        }
        std.extend_from_slice(&0u16.to_le_bytes());
        std.extend_from_slice(&2u16.to_le_bytes());
        std.extend_from_slice(&0u16.to_le_bytes());
        std.extend_from_slice(&0u16.to_le_bytes());
        table.extend_from_slice(&(std.len() as u16).to_le_bytes());
        table.extend_from_slice(&std);
        let stsh_len = table.len() - stsh_at;

        let mut wd = vec![0u8; fkp_at + 512 + trailing_pad];
        wd[0..2].copy_from_slice(&0xA5ECu16.to_le_bytes());
        wd[2..4].copy_from_slice(&0x00C1u16.to_le_bytes());
        let flags: u16 = if encrypted { 0x0100 } else { 0x0000 };
        wd[0x0A..0x0C].copy_from_slice(&flags.to_le_bytes());
        wd[32..34].copy_from_slice(&14u16.to_le_bytes());
        wd[62..64].copy_from_slice(&22u16.to_le_bytes());
        let rg_lw = 64usize;
        wd[rg_lw + 12..rg_lw + 16].copy_from_slice(&ccp_text.to_le_bytes());
        wd[152..154].copy_from_slice(&93u16.to_le_bytes());
        let rg_fc_lcb = 154usize;
        let mut set_pair = |index: usize, fc: usize, lcb: usize| {
            let at = rg_fc_lcb + index * 8;
            wd[at..at + 4].copy_from_slice(&(fc as u32).to_le_bytes());
            wd[at + 4..at + 8].copy_from_slice(&(lcb as u32).to_le_bytes());
        };
        set_pair(1, stsh_at, stsh_len);
        set_pair(13, papx_at, papx_len);
        set_pair(33, clx_at, clx_len);
        wd[TEXT_AT..TEXT_AT + encoded.len()].copy_from_slice(&encoded);
        wd[fkp_at..fkp_at + 512].copy_from_slice(&page);

        let cursor = std::io::Cursor::new(Vec::new());
        let mut compound = cfb::CompoundFile::create(cursor).unwrap();
        compound
            .create_stream("/WordDocument")
            .unwrap()
            .write_all(&wd)
            .unwrap();
        compound
            .create_stream("/0Table")
            .unwrap()
            .write_all(&table)
            .unwrap();
        compound.flush().unwrap();
        compound.into_inner().into_inner()
    }

    fn build_minimal_word6_doc(text: &[u8]) -> Vec<u8> {
        const FC_MIN: usize = 0x300;
        const FONTS_AT: usize = 0x600;

        let mut wd = vec![0u8; 0x800];
        wd[0..2].copy_from_slice(&0xA5DCu16.to_le_bytes());
        wd[2..4].copy_from_slice(&0x0065u16.to_le_bytes());
        wd[0x0A..0x0C].copy_from_slice(&0u16.to_le_bytes());
        wd[0x18..0x1C].copy_from_slice(&(FC_MIN as u32).to_le_bytes());
        wd[0x1C..0x20].copy_from_slice(&((FC_MIN + text.len()) as u32).to_le_bytes());
        wd[0x34..0x38].copy_from_slice(&(text.len() as u32).to_le_bytes());
        wd[FC_MIN..FC_MIN + text.len()].copy_from_slice(text);

        let mut table = Vec::new();
        let font_record = b"Font0\0";
        let total = (2 + 1 + 5 + font_record.len()) as u16;
        table.extend_from_slice(&total.to_le_bytes());
        table.push((5 + font_record.len()) as u8);
        table.extend_from_slice(&[0, 0x90, 0x01, 0, 0]);
        table.extend_from_slice(font_record);

        let fonts_len = table.len();
        wd[FONTS_AT..FONTS_AT + fonts_len].copy_from_slice(&table);
        wd[0xD0..0xD4].copy_from_slice(&(FONTS_AT as u32).to_le_bytes());
        wd[0xD4..0xD8].copy_from_slice(&(fonts_len as u32).to_le_bytes());

        let cursor = std::io::Cursor::new(Vec::new());
        let mut compound = cfb::CompoundFile::create(cursor).unwrap();
        compound
            .create_stream("/WordDocument")
            .unwrap()
            .write_all(&wd)
            .unwrap();
        compound.flush().unwrap();
        compound.into_inner().into_inner()
    }

    fn build_fake_xls_ole2() -> Vec<u8> {
        let cursor = std::io::Cursor::new(Vec::new());
        let mut compound = cfb::CompoundFile::create(cursor).unwrap();
        compound
            .create_stream("/Workbook")
            .unwrap()
            .write_all(b"fake workbook")
            .unwrap();
        compound.flush().unwrap();
        compound.into_inner().into_inner()
    }

    #[test]
    fn legacy_doc_word97_identical_and_metadata_only_diff() {
        let limits = DocumentExtractLimits::default();
        let original = build_minimal_word97_doc("Hello legacy", false, 0);
        assert!(is_legacy_doc_package(&original));
        assert!(extract_doc_parts(&original, &limits).is_ok());

        let identical = diff_doc(&original, &original, &limits);
        assert!(!identical.coverage_incomplete);
        assert!(identical.visible_text_equivalent);
        assert!(identical.original_bytes_equivalent);

        let padded = build_minimal_word97_doc("Hello legacy", false, 512);
        let metadata_only = diff_doc(&original, &padded, &limits);
        assert!(!metadata_only.coverage_incomplete);
        assert!(metadata_only.visible_text_equivalent);
        assert!(!metadata_only.original_bytes_equivalent);
    }

    #[test]
    fn legacy_doc_word97_text_change_detected() {
        let limits = DocumentExtractLimits::default();
        let original = build_minimal_word97_doc("Hello legacy", false, 0);
        let modified = build_minimal_word97_doc("Hello changed", false, 0);

        let report = diff_doc(&original, &modified, &limits);
        assert!(!report.coverage_incomplete);
        assert!(!report.visible_text_equivalent);
        assert!(!report.original_bytes_equivalent);
        assert!(!report.part_diffs.is_empty());
    }

    #[test]
    fn legacy_doc_word6_reports_partial_coverage() {
        let limits = DocumentExtractLimits::default();
        let doc = build_minimal_word6_doc(b"Hello Word 6\r");
        assert!(is_legacy_doc_package(&doc));

        let report = diff_doc(&doc, &doc, &limits);
        assert!(report.coverage_incomplete);
    }

    #[test]
    fn legacy_doc_encrypted_fake_xls_and_corrupt_fail_closed() {
        let limits = DocumentExtractLimits::default();

        let encrypted = build_minimal_word97_doc("Secret text", true, 0);
        assert!(is_legacy_doc_package(&encrypted));
        let report = diff_doc(&encrypted, &encrypted, &limits);
        assert!(report.coverage_incomplete);
        assert!(!report.visible_text_equivalent);
        assert!(!report.original_bytes_equivalent);

        let fake_xls = build_fake_xls_ole2();
        assert!(!is_legacy_doc_package(&fake_xls));
        let report = diff_doc(&fake_xls, &fake_xls, &limits);
        assert!(report.coverage_incomplete);
        assert!(!report.visible_text_equivalent);
        assert!(!report.original_bytes_equivalent);

        let corrupt = b"this is not a compound file";
        assert!(!is_legacy_doc_package(corrupt));
        let report = diff_doc(corrupt, corrupt, &limits);
        assert!(report.coverage_incomplete);
        assert!(!report.visible_text_equivalent);
        assert!(!report.original_bytes_equivalent);
    }

    #[test]
    fn legacy_doc_empty_body_word97_is_complete_and_equivalent() {
        let limits = DocumentExtractLimits::default();
        let doc = build_minimal_word97_doc("", false, 0);
        assert!(is_legacy_doc_package(&doc));
        assert!(extract_doc_parts(&doc, &limits).is_ok());

        let report = diff_doc(&doc, &doc, &limits);
        assert!(!report.coverage_incomplete);
        assert!(report.visible_text_equivalent);
        assert!(report.original_bytes_equivalent);
    }

    fn render_ascii_banner_rgb(text: &str) -> (Vec<u8>, u32, u32) {
        const SCALE: u32 = 8;
        const GLYPH_W: u32 = 5;
        const GLYPH_H: u32 = 7;
        const MARGIN_X: u32 = 78;
        const MARGIN_Y: u32 = 42;
        const GAP: u32 = 2 * SCALE;

        let chars: Vec<char> = text.chars().collect();
        let advance = GLYPH_W * SCALE;
        let word_w = if chars.is_empty() {
            0
        } else {
            chars.len() as u32 * advance + (chars.len() as u32 - 1) * GAP
        };
        let width = MARGIN_X * 2 + word_w;
        let height = MARGIN_Y * 2 + GLYPH_H * SCALE;

        let mut rgb = vec![255u8; (width * height * 3) as usize];

        let glyph = |ch: char| -> [u8; 7] {
            match ch {
                'H' => [
                    0b10001, 0b10001, 0b10001, 0b11111, 0b10001, 0b10001, 0b10001,
                ],
                'E' => [
                    0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b11111,
                ],
                'L' => [
                    0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b11111,
                ],
                'O' => [
                    0b01110, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110,
                ],
                'W' => [
                    0b10001, 0b10001, 0b10001, 0b10101, 0b10101, 0b11011, 0b10001,
                ],
                'R' => [
                    0b11110, 0b10001, 0b10001, 0b11110, 0b10100, 0b10010, 0b10001,
                ],
                'D' => [
                    0b11110, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b11110,
                ],
                _ => [0; 7],
            }
        };

        for (idx, ch) in chars.iter().enumerate() {
            let bitmap = glyph(*ch);
            let ox = MARGIN_X + idx as u32 * (advance + GAP);
            let oy = MARGIN_Y;
            for (row, bits) in bitmap.iter().enumerate() {
                let bits = *bits;
                for col in 0..GLYPH_W {
                    if ((bits >> (4 - col)) & 1) == 0 {
                        continue;
                    }
                    for dy in 0..SCALE {
                        for dx in 0..SCALE {
                            let x = ox + col * SCALE + dx;
                            let y = oy + row as u32 * SCALE + dy;
                            let at = ((y * width + x) * 3) as usize;
                            rgb[at] = 0;
                            rgb[at + 1] = 0;
                            rgb[at + 2] = 0;
                        }
                    }
                }
            }
        }

        (rgb, width, height)
    }

    fn build_scanned_image_pdf(rgb: &[u8], width: u32, height: u32) -> Vec<u8> {
        let compressed = zlib_compress(rgb);
        let content = format!("q {width} 0 0 {height} 50 500 cm /Im1 Do Q");

        let mut objects: Vec<Vec<u8>> = Vec::new();
        objects.push(b"<< /Type /Catalog /Pages 2 0 R >>".to_vec());
        objects.push(b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec());
        objects.push(
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /XObject << /Im1 4 0 R >> >> /Contents 5 0 R >>".to_vec(),
        );

        let mut image = Vec::new();
        image.extend_from_slice(
            format!(
                "<< /Type /XObject /Subtype /Image /Width {width} /Height {height} /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /FlateDecode /Length {} >>\nstream\n",
                compressed.len()
            )
            .as_bytes(),
        );
        image.extend_from_slice(&compressed);
        image.extend_from_slice(b"\nendstream");
        objects.push(image);

        let mut content_obj = Vec::new();
        content_obj
            .extend_from_slice(format!("<< /Length {} >>\nstream\n", content.len()).as_bytes());
        content_obj.extend_from_slice(content.as_bytes());
        content_obj.extend_from_slice(b"\nendstream");
        objects.push(content_obj);

        let mut out = b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n".to_vec();
        let mut offsets = Vec::with_capacity(objects.len());
        for (idx, body) in objects.iter().enumerate() {
            offsets.push(out.len());
            out.extend_from_slice(format!("{} 0 obj\n", idx + 1).as_bytes());
            out.extend_from_slice(body);
            out.extend_from_slice(b"\nendobj\n");
        }

        let xref_at = out.len();
        out.extend_from_slice(format!("xref\n0 {}\n", objects.len() + 1).as_bytes());
        out.extend_from_slice(b"0000000000 65535 f \n");
        for off in &offsets {
            out.extend_from_slice(format!("{:010} 00000 n \n", off).as_bytes());
        }
        out.extend_from_slice(
            format!(
                "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{}\n%%EOF\n",
                objects.len() + 1,
                xref_at
            )
            .as_bytes(),
        );
        out
    }

    #[test]
    fn scanned_pdf_without_ocr_models_fails_closed() {
        let limits = DocumentExtractLimits::default();
        let (rgb, width, height) = render_ascii_banner_rgb("HELLO");
        let scanned = build_scanned_image_pdf(&rgb, width, height);

        let ocr = crate::ocr::OcrConfig {
            model_dir: std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("missing-ocr-models-for-test")
                .into(),
            ..Default::default()
        };

        let report = diff_pdf_with_ocr(&scanned, &scanned, &limits, &ocr);
        assert!(report.coverage_incomplete);
        assert!(!report.visible_text_equivalent);
        assert!(!report.original_bytes_equivalent);
        assert_eq!(
            report.coverage,
            DocumentCoverage::Partial {
                failed_scopes: vec!["page:1".to_string()]
            }
        );

        let pages = try_extract_pdf_pages_with_ocr(&scanned, &limits, &ocr)
            .expect("missing OCR models should still return the undecodable page");
        assert_eq!(pages.len(), 1);
        assert_eq!(pages[0].scope, "page:1");
        assert!(pages[0].undecodable);
        assert!(pages[0].text.is_empty(), "OCR text: {:?}", pages[0].text);
    }

    fn build_hybrid_text_and_image_pdf(text: &str, rgb: &[u8], width: u32, height: u32) -> Vec<u8> {
        let compressed = zlib_compress(rgb);
        let content = format!(
            "BT /F1 12 Tf 72 700 Td ({text}) Tj ET\nq {width} 0 0 {height} 50 500 cm /Im1 Do Q"
        );

        let mut objects: Vec<Vec<u8>> = Vec::new();
        objects.push(b"<< /Type /Catalog /Pages 2 0 R >>".to_vec());
        objects.push(b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec());
        objects.push(
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 6 0 R >> /XObject << /Im1 4 0 R >> >> /Contents 5 0 R >>".to_vec(),
        );

        let mut image = Vec::new();
        image.extend_from_slice(
            format!(
                "<< /Type /XObject /Subtype /Image /Width {width} /Height {height} /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /FlateDecode /Length {} >>\nstream\n",
                compressed.len()
            )
            .as_bytes(),
        );
        image.extend_from_slice(&compressed);
        image.extend_from_slice(b"\nendstream");
        objects.push(image);

        let mut content_obj = Vec::new();
        content_obj
            .extend_from_slice(format!("<< /Length {} >>\nstream\n", content.len()).as_bytes());
        content_obj.extend_from_slice(content.as_bytes());
        content_obj.extend_from_slice(b"\nendstream");
        objects.push(content_obj);

        objects.push(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec());

        let mut out = b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n".to_vec();
        let mut offsets = Vec::with_capacity(objects.len());
        for (idx, body) in objects.iter().enumerate() {
            offsets.push(out.len());
            out.extend_from_slice(format!("{} 0 obj\n", idx + 1).as_bytes());
            out.extend_from_slice(body);
            out.extend_from_slice(b"\nendobj\n");
        }

        let xref_at = out.len();
        out.extend_from_slice(format!("xref\n0 {}\n", objects.len() + 1).as_bytes());
        out.extend_from_slice(b"0000000000 65535 f \n");
        for off in &offsets {
            out.extend_from_slice(format!("{:010} 00000 n \n", off).as_bytes());
        }
        out.extend_from_slice(
            format!(
                "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{}\n%%EOF\n",
                objects.len() + 1,
                xref_at
            )
            .as_bytes(),
        );
        out
    }

    #[test]
    fn hybrid_pdf_preserves_text_layer_when_embedded_image_ocr_fails() {
        let limits = DocumentExtractLimits::default();
        let (rgb, width, height) = render_ascii_banner_rgb("HYBRID");
        let hybrid = build_hybrid_text_and_image_pdf("Hybrid Text Layer", &rgb, width, height);

        let ocr = crate::ocr::OcrConfig {
            model_dir: std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("missing-ocr-models-for-test")
                .into(),
            ..Default::default()
        };

        let pages = try_extract_pdf_pages_with_hybrid_ocr(&hybrid, &limits, &ocr)
            .expect("hybrid extraction should return the page");
        assert_eq!(pages.len(), 1);
        assert!(pages[0].undecodable);
        assert!(pages[0].diagnostic.is_some());
        assert!(
            pages[0].text.contains("Hybrid Text Layer"),
            "hybrid text: {:?}",
            pages[0].text
        );

        let legacy_pages = try_extract_pdf_pages_with_ocr(&hybrid, &limits, &ocr)
            .expect("legacy extraction should return the page");
        assert_eq!(legacy_pages.len(), 1);
        assert!(!legacy_pages[0].undecodable);
        assert!(
            legacy_pages[0].text.contains("Hybrid Text Layer"),
            "legacy text: {:?}",
            legacy_pages[0].text
        );
    }

    #[test]
    fn scanned_pdf_with_local_ocr_models_detects_equivalence_and_diff() {
        let Some(model_dir) =
            std::env::var_os(crate::ocr::OCR_MODEL_DIR_ENV).map(std::path::PathBuf::from)
        else {
            return;
        };

        if !model_dir
            .join(crate::ocr::DETECTION_MODEL_FILENAME)
            .is_file()
            || !model_dir
                .join(crate::ocr::RECOGNITION_MODEL_FILENAME)
                .is_file()
        {
            return;
        }

        let limits = DocumentExtractLimits::default();
        let ocr = crate::ocr::OcrConfig {
            model_dir: model_dir.clone().into(),
            ..Default::default()
        };

        let (hello_rgb, hello_w, hello_h) = render_ascii_banner_rgb("HELLO");
        let hello_pdf = build_scanned_image_pdf(&hello_rgb, hello_w, hello_h);

        let pages = try_extract_pdf_pages_with_ocr(&hello_pdf, &limits, &ocr)
            .expect("local OCR models should extract the scanned page");
        let text = pages
            .iter()
            .map(|page| page.text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            text.to_ascii_uppercase().contains("HELLO"),
            "OCR text: {text:?}"
        );

        let same = diff_pdf_with_ocr(&hello_pdf, &hello_pdf, &limits, &ocr);
        assert!(!same.coverage_incomplete);
        assert_eq!(same.coverage, DocumentCoverage::Complete);
        assert!(same.visible_text_equivalent);
        assert!(same.original_bytes_equivalent);

        let (world_rgb, world_w, world_h) = render_ascii_banner_rgb("WORLD");
        let world_pdf = build_scanned_image_pdf(&world_rgb, world_w, world_h);
        let diff = diff_pdf_with_ocr(&hello_pdf, &world_pdf, &limits, &ocr);
        assert!(!diff.coverage_incomplete);
        assert_eq!(diff.coverage, DocumentCoverage::Complete);
        assert!(!diff.visible_text_equivalent);
        assert!(!diff.original_bytes_equivalent);
        assert!(!diff.part_diffs.is_empty(), "expected part diffs");
        assert_eq!(diff.part_diffs[0].status, "text_differs");
    }

    #[test]
    fn scanned_pdf_empty_ocr_output_fails_closed_never_equivalent() {
        let limits = DocumentExtractLimits::default();
        let rgb = vec![0u8; 64 * 64 * 3];
        let scanned = build_scanned_image_pdf(&rgb, 64, 64);

        let discovered_model_dir =
            std::env::var_os(crate::ocr::OCR_MODEL_DIR_ENV).map(std::path::PathBuf::from);
        let has_local_models = discovered_model_dir.as_ref().is_some_and(|dir| {
            dir.join(crate::ocr::DETECTION_MODEL_FILENAME).is_file()
                && dir.join(crate::ocr::RECOGNITION_MODEL_FILENAME).is_file()
        });

        let mut configs = Vec::new();
        if has_local_models {
            configs.push(crate::ocr::OcrConfig {
                model_dir: discovered_model_dir.clone(),
                ..Default::default()
            });
        } else {
            configs.push(crate::ocr::OcrConfig::default());
        }
        configs.push(crate::ocr::OcrConfig {
            model_dir: std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("missing-ocr-models-for-blank-scan-test")
                .into(),
            ..Default::default()
        });

        for (index, ocr) in configs.iter().enumerate() {
            let report = diff_pdf_with_ocr(&scanned, &scanned, &limits, ocr);
            assert!(report.coverage_incomplete, "config {index}");
            assert!(!report.visible_text_equivalent, "config {index}");
            assert!(!report.original_bytes_equivalent, "config {index}");
            assert!(
                matches!(&report.coverage, DocumentCoverage::Partial { .. }),
                "config {index}: {:?}",
                report.coverage
            );
            assert!(!report.warnings.is_empty(), "config {index}");
            let warning = report.warnings.join("\n");
            if index == 0 {
                assert!(
                    warning.contains("scanned image page produced no recognizable OCR text")
                        || warning.contains("OCR unavailable or failed"),
                    "config {index} warnings: {warning}"
                );
            } else {
                assert!(
                    warning.contains(crate::ocr::OCR_MODEL_DIR_ENV),
                    "warnings: {warning}"
                );
                assert!(
                    warning.contains(crate::ocr::DETECTION_MODEL_FILENAME),
                    "warnings: {warning}"
                );
                assert!(
                    warning.contains(crate::ocr::RECOGNITION_MODEL_FILENAME),
                    "warnings: {warning}"
                );
            }
        }
    }

    #[test]
    fn scanned_pdf_missing_models_surfaces_actionable_warning() {
        let limits = DocumentExtractLimits::default();
        let (rgb, width, height) = render_ascii_banner_rgb("HELLO");
        let scanned = build_scanned_image_pdf(&rgb, width, height);

        let ocr = crate::ocr::OcrConfig {
            model_dir: std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("missing-ocr-models-for-actionable-warning-test")
                .into(),
            ..Default::default()
        };

        let report = diff_pdf_with_ocr(&scanned, &scanned, &limits, &ocr);
        assert!(report.coverage_incomplete);
        assert!(!report.visible_text_equivalent);
        assert!(!report.warnings.is_empty());

        let warning = report.warnings.join("\n");
        assert!(
            warning.contains(crate::ocr::OCR_MODEL_DIR_ENV),
            "warnings: {warning}"
        );
        assert!(
            warning.contains(crate::ocr::DETECTION_MODEL_FILENAME),
            "warnings: {warning}"
        );
        assert!(
            warning.contains(crate::ocr::RECOGNITION_MODEL_FILENAME),
            "warnings: {warning}"
        );
    }

    #[test]
    fn pdf_page_with_inline_image_or_xobject_do_without_text_fails_closed() {
        fn build_single_page_pdf_with_content(content: &[u8]) -> Vec<u8> {
            let mut pdf = b"%PDF-1.4\n".to_vec();
            let page_object = b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] /Resources << >> /Contents 4 0 R >>".to_vec();
            let mut content_object =
                format!("<< /Length {} >>\nstream\n", content.len()).into_bytes();
            content_object.extend_from_slice(content);
            content_object.extend_from_slice(b"\nendstream");
            let objects = [
                b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
                b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
                page_object,
                content_object,
            ];
            let mut offsets = Vec::with_capacity(objects.len());
            for (index, object) in objects.iter().enumerate() {
                offsets.push(pdf.len());
                pdf.extend_from_slice(format!("{} 0 obj\n", index + 1).as_bytes());
                pdf.extend_from_slice(object);
                pdf.extend_from_slice(b"\nendobj\n");
            }
            let xref_offset = pdf.len();
            pdf.extend_from_slice(format!("xref\n0 {}\n", objects.len() + 1).as_bytes());
            pdf.extend_from_slice(b"0000000000 65535 f \n");
            for offset in &offsets {
                pdf.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
            }
            pdf.extend_from_slice(
                format!(
                    "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n",
                    objects.len() + 1
                )
                .as_bytes(),
            );
            pdf
        }

        assert!(content_stream_has_unextracted_visuals(b"/Im1 Do"));
        assert!(content_stream_has_unextracted_visuals(
            b"BI /W 1 /H 1 /CS /G /BPC 8 ID  EI"
        ));
        assert!(!content_stream_has_unextracted_visuals(
            b"BT (Do BI ID) Tj ET"
        ));
        assert!(!content_stream_has_unextracted_visuals(b""));

        let limits = DocumentExtractLimits::default();
        let inline_pdf = build_single_page_pdf_with_content(
            b"q 4 0 0 4 10 10 cm BI /W 1 /H 1 /CS /G /BPC 8 ID  EI Q",
        );
        let xobject_pdf = build_single_page_pdf_with_content(b"q /Fm1 Do Q");

        for (label, pdf) in [("inline image", inline_pdf), ("form xobject", xobject_pdf)] {
            let report = diff_pdf(&pdf, &pdf, &limits);
            assert!(report.coverage_incomplete, "{label}");
            assert!(!report.visible_text_equivalent, "{label}");
            assert!(
                matches!(&report.coverage, DocumentCoverage::Partial { .. }),
                "{label}: {:?}",
                report.coverage
            );
            let warning = report.warnings.join("\n");
            assert!(
                warning.contains("XObject") || warning.contains("image"),
                "{label} warnings: {warning}"
            );
        }
    }

    #[test]
    fn scanned_pdf_missing_corrupt_and_empty_dict_models_fail_closed_without_host_paths() {
        let limits = DocumentExtractLimits::default();
        let (rgb, width, height) = render_ascii_banner_rgb("HELLO");
        let scanned = build_scanned_image_pdf(&rgb, width, height);

        let test_root =
            std::env::temp_dir().join(format!("diffspan-ocr-model-guard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&test_root);
        std::fs::create_dir_all(&test_root).expect("create temp test root");

        let det_name = crate::ocr::DETECTION_MODEL_FILENAME;
        let rec_name = crate::ocr::RECOGNITION_MODEL_FILENAME;
        let dict_name = "ppocrv5_dict.txt";

        let incomplete_dir = test_root.join("incomplete");
        std::fs::create_dir_all(&incomplete_dir).expect("create incomplete model dir");
        std::fs::write(incomplete_dir.join(det_name), b"dummy-det").expect("write det placeholder");
        std::fs::write(incomplete_dir.join(rec_name), b"dummy-rec").expect("write rec placeholder");

        let corrupt_dir = test_root.join("corrupt");
        std::fs::create_dir_all(&corrupt_dir).expect("create corrupt model dir");
        std::fs::write(corrupt_dir.join(det_name), b"not-a-valid-onnx-model")
            .expect("write corrupt det");
        std::fs::write(corrupt_dir.join(rec_name), b"not-a-valid-onnx-model")
            .expect("write corrupt rec");
        std::fs::write(corrupt_dir.join(dict_name), b"a\nb\nc\n").expect("write dict");

        let empty_dict_dir = test_root.join("empty-dict");
        std::fs::create_dir_all(&empty_dict_dir).expect("create empty dict model dir");
        std::fs::write(empty_dict_dir.join(det_name), b"dummy-det").expect("write det placeholder");
        std::fs::write(empty_dict_dir.join(rec_name), b"dummy-rec").expect("write rec placeholder");
        std::fs::write(empty_dict_dir.join(dict_name), b"").expect("write empty dict");

        let host_leak_fragments = ["C:\\Users\\", "/Users/", "/home/"];
        let userprofile = std::env::var("USERPROFILE").ok();
        let home = std::env::var("HOME").ok();

        for (label, dir) in [
            ("incomplete", &incomplete_dir),
            ("corrupt", &corrupt_dir),
            ("empty-dict", &empty_dict_dir),
        ] {
            let ocr = crate::ocr::OcrConfig {
                model_dir: dir.clone().into(),
                ..Default::default()
            };
            let report = diff_pdf_with_ocr(&scanned, &scanned, &limits, &ocr);
            assert!(report.coverage_incomplete, "{label}");
            assert!(!report.visible_text_equivalent, "{label}");
            assert!(!report.warnings.is_empty(), "{label}");

            let warning = report.warnings.join("\n");
            let dir_text = dir.display().to_string();
            assert!(
                !warning.contains(&dir_text),
                "{label}: warning leaked temp dir path: {warning}"
            );
            for fragment in host_leak_fragments {
                assert!(
                    !warning.contains(fragment),
                    "{label}: warning leaked host path fragment {fragment}: {warning}"
                );
            }
            if let Some(profile) = userprofile.as_deref() {
                if !profile.is_empty() {
                    assert!(
                        !warning.contains(profile),
                        "{label}: warning leaked USERPROFILE: {warning}"
                    );
                }
            }
            if let Some(home_dir) = home.as_deref() {
                if !home_dir.is_empty() {
                    assert!(
                        !warning.contains(home_dir),
                        "{label}: warning leaked HOME: {warning}"
                    );
                }
            }
        }

        let _ = std::fs::remove_dir_all(&test_root);
    }

    #[test]
    fn hybrid_pdf_decorative_image_with_text_layer_remains_decodable() {
        let mut text = "Quarterly Report".to_string();
        assert!(apply_hybrid_image_ocr_result(&mut text, Ok(String::new())).is_none());
        assert_eq!(text, "Quarterly Report");

        let mut text = "Quarterly Report".to_string();
        assert!(apply_hybrid_image_ocr_result(&mut text, Ok("Stamp".to_string())).is_none());
        assert_eq!(text, "Quarterly Report\nStamp");

        let mut text = String::new();
        let diagnostic = apply_hybrid_image_ocr_result(
            &mut text,
            Err(crate::ocr::OcrError::ModelsNotFound("missing".to_string())),
        );
        assert!(diagnostic
            .as_deref()
            .map(|message| message.contains("unavailable or failed"))
            .unwrap_or(false));
        assert!(text.is_empty());

        let blank_rgb = vec![255u8; 64 * 64 * 3];
        let pdf = build_hybrid_text_and_image_pdf("Quarterly Report", &blank_rgb, 64, 64);

        let missing_dir = std::env::temp_dir().join(format!(
            "diffspan-missing-ocr-models-{}",
            std::process::id()
        ));
        let missing_config = crate::ocr::OcrConfig {
            model_dir: Some(missing_dir),
            ..Default::default()
        };
        let pages = try_extract_pdf_pages_with_hybrid_ocr(
            &pdf,
            &DocumentExtractLimits::default(),
            &missing_config,
        )
        .expect("hybrid PDF extraction with missing OCR models should succeed");
        assert_eq!(pages.len(), 1);
        assert!(pages[0].undecodable);
        assert!(pages[0].diagnostic.is_some());
        assert!(pages[0].text.contains("Quarterly Report"));

        let candidate_dirs = [
            std::env::var_os("DIFFSPAN_OCR_MODEL_DIR").map(std::path::PathBuf::from),
            Some(std::path::PathBuf::from(
                "../../../../scratch/p1b-ocr-models",
            )),
        ];
        let model_dir = candidate_dirs.into_iter().flatten().find(|dir| {
            dir.join(crate::ocr::DETECTION_MODEL_FILENAME).is_file()
                && dir.join(crate::ocr::RECOGNITION_MODEL_FILENAME).is_file()
        });
        let Some(model_dir) = model_dir else {
            return;
        };
        let ocr_config = crate::ocr::OcrConfig {
            model_dir: Some(model_dir),
            ..Default::default()
        };
        let pages = try_extract_pdf_pages_with_hybrid_ocr(
            &pdf,
            &DocumentExtractLimits::default(),
            &ocr_config,
        )
        .expect("hybrid PDF extraction with local OCR models should succeed");
        assert_eq!(pages.len(), 1);
        assert!(!pages[0].undecodable);
        assert!(pages[0].diagnostic.is_none());
        assert!(pages[0].text.contains("Quarterly Report"));
    }

    #[test]
    fn pure_chinese_contract_docx_detects_clause_and_amount_changes_and_matches_identical() {
        const HEADER: &str = r#"<w:hdr><w:p><w:r><w:t>技术服务合同</w:t></w:r></w:p></w:hdr>"#;
        const STYLES: &str = r#"<w:styles/>"#;
        let doc_a = r#"<w:document><w:body><w:p><w:r><w:t>甲方同意向乙方支付服务费用共计人民币拾万元整，并于签约后七日内完成交付。</w:t></w:r></w:p></w:body></w:document>"#;
        let doc_c = r#"<w:document><w:body><w:p><w:r><w:t>甲方同意向乙方支付服务费用共计人民币贰拾万元整，并于签约后十五日内完成交付。</w:t></w:r></w:p></w:body></w:document>"#;

        let a = doc_bytes(doc_a, HEADER, STYLES);
        let a_copy = doc_bytes(doc_a, HEADER, STYLES);
        let c = doc_bytes(doc_c, HEADER, STYLES);

        let identical = diff_docx(&a, &a_copy, &DocumentExtractLimits::default());
        assert!(identical.visible_text_equivalent);
        assert_eq!(identical.coverage, DocumentCoverage::Complete);
        assert!(
            identical
                .part_diffs
                .iter()
                .all(|part| part.status == "identical"),
            "all document parts should be identical"
        );

        let changed = diff_docx(&a, &c, &DocumentExtractLimits::default());
        assert!(!changed.visible_text_equivalent);
        assert!(!changed.original_bytes_equivalent);
        assert_eq!(changed.coverage, DocumentCoverage::Complete);
        let text_changed: Vec<_> = changed
            .part_diffs
            .iter()
            .filter(|part| part.visible_text_differs)
            .collect();
        assert_eq!(
            text_changed.len(),
            1,
            "only word/document.xml should report a visible text change"
        );
        assert_eq!(text_changed[0].part_name, "word/document.xml");
        assert!(
            matches!(
                text_changed[0].status.as_str(),
                "text_differs" | "text_and_structure_differs"
            ),
            "unexpected status for changed pure-Chinese document.xml: {}",
            text_changed[0].status
        );
    }
}
