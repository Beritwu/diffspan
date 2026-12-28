//! Searchable chunk extraction and tokenization for the SQLite FTS5 index.
//!
//! Vault metadata files (`.dsvault`, `.ds`) are indexed by filename only and
//! are never opened or read.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::{collections::BTreeMap, fs::File, io::Read, path::Path};

use diff_formats::archive::{scan_archive_members, ArchiveLimits};
use diff_formats::document::{
    extract_doc_parts, extract_docx_parts, extract_pdf_pages, is_legacy_doc_package,
    DocumentCoverage, DocumentExtractLimits,
};
use diff_formats::parquet_scan::read_parquet_table;
use diff_formats::sqlite_rusqlite::{
    list_tables_in_conn, open_sqlite_path_readonly, read_table_from_conn,
};
use diff_formats::sqlite_snapshot::SnapshotError;
use diff_formats::xlsx::{read_workbook, CellValue, XlsxLimits, XlsxSide};
use quick_xml::events::Event;
use quick_xml::Reader as XmlReader;
use serde::{Deserialize, Serialize};

/// Lines per chunk in the plain-text fallback.
const TEXT_CHUNK_LINES: usize = 40;

type ExtractResult = Result<(String, Vec<ExtractedChunk>, bool), String>;

/// One searchable text unit extracted from a file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedChunk {
    /// Container, worksheet, table, or archive member owning the chunk.
    pub container_or_sheet: String,
    /// Location inside the container (`part`, `page:2`, `row:7`, `lines:1..40`).
    pub page_or_row: String,
    /// Document kind tag such as `docx`, `pdf`, or `vault_metadata`.
    pub doc_kind: String,
    /// Extracted text, or the relative filename for vault metadata entries.
    pub text: String,
}
/// One FTS5 index hit returned to the search layer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fts5SearchHit {
    /// Workspace-relative path of the indexed file.
    pub rel_path: String,
    /// Container, worksheet, table, or archive member the hit came from.
    pub container_or_sheet: String,
    /// Location inside the container (`page:2`, `row:7`, ...).
    pub page_or_row: String,
    /// Document kind tag recorded for the hit.
    pub doc_kind: String,
    /// `true` when the hit is a filename-only vault metadata entry.
    pub metadata_only: bool,
    /// `true` when the hit comes from a soft-deleted file preserved for history.
    #[serde(default)]
    pub deleted_history: bool,
    /// FTS5 BM25 score scaled to integer milliseconds.
    pub score_millis: i64,
    /// Short matched text excerpt.
    pub snippet: String,
    /// Content digest revision recorded for the indexed file.
    #[serde(default)]
    pub content_revision: String,
}
/// Counters reported by one incremental index pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncrementalIndexStats {
    /// Files visited during the scan.
    pub scanned_files: usize,
    /// Files whose chunks were inserted or replaced.
    pub indexed_or_updated: usize,
    /// Files skipped because their fingerprint was unchanged.
    pub skipped_unchanged: usize,
    /// Files removed from the index because they no longer exist.
    pub removed_files: usize,
    /// Total chunks written by this pass.
    pub indexed_chunks: usize,
    /// Files or directories skipped because they were unreadable or exceeded the walk depth cap.
    #[serde(default)]
    pub skipped_unreadable_or_truncated: usize,
}

impl IncrementalIndexStats {
    /// True when any unreadable path or depth-truncated subtree prevented full verification.
    #[must_use]
    pub fn is_incomplete(&self) -> bool {
        self.skipped_unreadable_or_truncated > 0
    }
}

/// Three-state verification verdict governing whether automated deletion is safe
/// for a candidate file compared against a kept original.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SemanticCoverageClass {
    /// Raw bytes of candidate and keeper are proven identical.
    ByteIdentical,
    /// Non-identical files whose full relevant semantics (multiplicity and
    /// relative order for plain UTF-8 text, or cell-coordinate and
    /// formula-aware sheet superset with zero media/macro/structural loss) are
    /// verified covered by the keeper.
    VerifiedSemanticCoverage,
    /// Coverage is incomplete, lossy, or contains unverified non-text or
    /// structural content (embedded media, drawings, charts, macros,
    /// unextractable PDF pages, formula or coordinate changes, or lost
    /// multiplicity/order). Automated deletion must remain blocked.
    ReviewRequiredOrIncomplete,
}

impl SemanticCoverageClass {
    /// Whether automated deletion may proceed under this coverage verdict.
    /// Strictly `false` for
    /// [`SemanticCoverageClass::ReviewRequiredOrIncomplete`].
    pub fn allows_auto_delete(self) -> bool {
        matches!(self, Self::ByteIdentical | Self::VerifiedSemanticCoverage)
    }
}

/// Structural and non-text coverage flags inspected inside an Office or PDF
/// package so cleanup verification never treats lossy flattened text as 100%
/// covered.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfficeStructuralCoverageFlags {
    /// Detected container kind (`"docx"`, `"xlsx"`, `"xlsm"`, `"pptx"`,
    /// `"pdf"`, `"vault_metadata"`, or `"none"`).
    pub doc_kind: String,
    /// `true` when the container failed to parse cleanly or hit an archive
    /// budget cap.
    pub parse_incomplete: bool,
    /// `true` when embedded media assets exist (`word/media/`, `xl/media/`,
    /// `ppt/media/`).
    pub has_embedded_media: bool,
    /// `true` when drawings, diagrams, ink, or charts exist (`xl/drawings/`,
    /// `xl/charts/`, `word/charts/`, `ppt/charts/`, etc.).
    pub has_drawings_or_charts: bool,
    /// `true` when VBA/macro payloads exist (`vbaProject.bin`, `.xlsm`
    /// macro-enabled format, macro sheets).
    pub has_macros: bool,
    /// `true` when embedded OLE objects or ActiveX controls exist.
    pub has_embedded_objects: bool,
    /// `true` when any worksheet contains a formula cell.
    pub has_formulas: bool,
    /// `true` when a PDF has at least one undecodable or textless (image-only)
    /// page, or zero extractable pages.
    pub has_unextractable_pdf_pages: bool,
    /// Total PDF page count when `doc_kind == "pdf"`.
    pub pdf_page_count: usize,
    /// Number of PDF pages that failed strict decoding or yielded no visible
    /// text.
    pub pdf_unextractable_page_count: usize,
    /// Sorted list of flagged structural member paths (capped at 64 entries).
    pub flagged_members: Vec<String>,
    /// Machine-readable reason codes explaining why non-byte-identical
    /// automated deletion must be blocked (empty when no structural risk flags
    /// were detected).
    pub review_reasons: Vec<String>,
}

impl OfficeStructuralCoverageFlags {
    /// Whether any non-text, macro, formula, or incomplete-parse flag prevents
    /// automated deletion from trusting flattened text alone.
    pub fn requires_manual_review(&self) -> bool {
        self.parse_incomplete
            || self.has_embedded_media
            || self.has_drawings_or_charts
            || self.has_macros
            || self.has_embedded_objects
            || self.has_formulas
            || self.has_unextractable_pdf_pages
            || !self.review_reasons.is_empty()
    }
}

/// One cell's coordinate-, formula-, and display-value signature extracted from
/// a worksheet for B05 semantic coverage comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XlsxCellCoverageEntry {
    /// Worksheet name as recorded in `xl/workbook.xml`.
    pub sheet_name: String,
    /// Exact A1-style cell coordinate (for example `A1`, `B3`).
    pub reference: String,
    /// Raw formula expression (without leading `=`) when the cell is a
    /// formula cell; `None` otherwise.
    pub formula: Option<String>,
    /// Display or cached value when present; `None` for empty or uncached
    /// cells.
    pub display_value: Option<String>,
}

/// Maximum number of flagged structural member paths recorded for diagnostics.
const MAX_FLAGGED_MEMBERS: usize = 64;

fn push_unique_reason(reasons: &mut Vec<String>, reason: &str) {
    if !reasons.iter().any(|existing| existing == reason) {
        reasons.push(reason.to_string());
    }
}

fn push_flagged_member(members: &mut Vec<String>, member_path: &str) {
    if members.len() < MAX_FLAGGED_MEMBERS
        && !members.iter().any(|existing| existing == member_path)
    {
        members.push(member_path.to_string());
    }
}

fn normalize_formula_token(raw: &str) -> String {
    raw.trim()
        .strip_prefix('=')
        .unwrap_or(raw.trim())
        .to_string()
}

/// Inspect an in-memory Office (`.doc`, `.docx`, `.xlsx`, `.xlsm`, `.pptx`) or
/// `.pdf` payload and report structural/non-text flags that prevent safe
/// automated deletion based on flattened extracted text alone.
pub fn extract_office_structural_coverage_flags(
    path: &Path,
    bytes: &[u8],
) -> OfficeStructuralCoverageFlags {
    if is_vault_metadata_only(path) {
        return OfficeStructuralCoverageFlags {
            doc_kind: "vault_metadata".to_string(),
            parse_incomplete: true,
            review_reasons: vec!["vault_metadata_unreadable".to_string()],
            ..Default::default()
        };
    }

    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    if ext == "pdf" || (ext.is_empty() && bytes.starts_with(b"%PDF-")) {
        let mut flags = OfficeStructuralCoverageFlags {
            doc_kind: "pdf".to_string(),
            ..Default::default()
        };
        let pages = extract_pdf_pages(bytes, &DocumentExtractLimits::default());
        flags.pdf_page_count = pages.len();
        if pages.is_empty() {
            flags.parse_incomplete = true;
            flags.has_unextractable_pdf_pages = true;
            push_unique_reason(&mut flags.review_reasons, "pdf_no_extractable_pages");
        } else {
            let unextractable = pages
                .iter()
                .filter(|page| page.undecodable || page.text.trim().is_empty())
                .count();
            flags.pdf_unextractable_page_count = unextractable;
            if unextractable > 0 {
                flags.has_unextractable_pdf_pages = true;
                push_unique_reason(&mut flags.review_reasons, "pdf_unextractable_or_image_page");
            }
        }
        return flags;
    }

    if ext == "doc" || is_legacy_doc_package(bytes) {
        let mut flags = OfficeStructuralCoverageFlags {
            doc_kind: "doc".to_string(),
            ..Default::default()
        };
        match extract_doc_parts(bytes, &DocumentExtractLimits::default()) {
            Ok(extraction) => {
                if extraction.truncated
                    || !matches!(extraction.coverage, DocumentCoverage::Complete)
                {
                    flags.parse_incomplete = true;
                    push_unique_reason(&mut flags.review_reasons, "doc_coverage_partial");
                }
            }
            Err(_) => {
                flags.parse_incomplete = true;
                push_unique_reason(&mut flags.review_reasons, "doc_parse_failed");
            }
        }
        return flags;
    }

    let looks_office_ext = matches!(ext.as_str(), "docx" | "xlsx" | "xlsm" | "pptx");
    let looks_zip = bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06");
    if !looks_office_ext && !looks_zip {
        return OfficeStructuralCoverageFlags {
            doc_kind: "none".to_string(),
            ..Default::default()
        };
    }

    let scan = scan_archive_members(bytes, &ArchiveLimits::default());
    let has_word = scan
        .members
        .iter()
        .any(|m| m.path.eq_ignore_ascii_case("word/document.xml"));
    let has_workbook = scan
        .members
        .iter()
        .any(|m| m.path.eq_ignore_ascii_case("xl/workbook.xml"));
    let has_pptx = scan
        .members
        .iter()
        .any(|m| m.path.eq_ignore_ascii_case("ppt/presentation.xml"));

    let doc_kind = match ext.as_str() {
        "docx" => "docx",
        "xlsm" => "xlsm",
        "xlsx" => "xlsx",
        "pptx" => "pptx",
        _ if has_word => "docx",
        _ if has_workbook => "xlsx",
        _ if has_pptx => "pptx",
        _ => {
            return OfficeStructuralCoverageFlags {
                doc_kind: "none".to_string(),
                ..Default::default()
            };
        }
    };

    let mut flags = OfficeStructuralCoverageFlags {
        doc_kind: doc_kind.to_string(),
        ..Default::default()
    };

    if !scan.parse_ok || scan.budget_exceeded {
        flags.parse_incomplete = true;
        push_unique_reason(&mut flags.review_reasons, "archive_parse_incomplete");
    }

    if ext == "xlsm" || doc_kind == "xlsm" {
        flags.has_macros = true;
        push_unique_reason(&mut flags.review_reasons, "xlsm_macro_format");
    }

    for member in &scan.members {
        let lower = member.path.to_ascii_lowercase();
        let is_media = lower.starts_with("word/media/")
            || lower.starts_with("xl/media/")
            || lower.starts_with("ppt/media/")
            || lower.contains("/media/");
        if is_media {
            flags.has_embedded_media = true;
            push_flagged_member(&mut flags.flagged_members, &member.path);
            push_unique_reason(&mut flags.review_reasons, "embedded_media");
        }
        let is_drawing_or_chart = lower.starts_with("xl/drawings/")
            || lower.starts_with("xl/charts/")
            || lower.starts_with("word/charts/")
            || lower.starts_with("ppt/charts/")
            || lower.starts_with("ppt/drawings/")
            || lower.contains("/drawings/")
            || lower.contains("/charts/")
            || lower.contains("/diagrams/")
            || lower.contains("/ink/");
        if is_drawing_or_chart {
            flags.has_drawings_or_charts = true;
            push_flagged_member(&mut flags.flagged_members, &member.path);
            push_unique_reason(&mut flags.review_reasons, "drawings_or_charts");
        }
        let is_macro = lower.contains("vbaproject")
            || lower.starts_with("xl/macrosheets/")
            || lower.starts_with("xl/dialogsheets/")
            || ((lower.starts_with("xl/")
                || lower.starts_with("word/")
                || lower.starts_with("ppt/"))
                && lower.ends_with(".bin"));
        if is_macro {
            flags.has_macros = true;
            if doc_kind == "xlsx" {
                flags.doc_kind = "xlsm".to_string();
            }
            push_flagged_member(&mut flags.flagged_members, &member.path);
            push_unique_reason(&mut flags.review_reasons, "macros_or_vba");
        }
        let is_embedded_object = lower.contains("/embeddings/") || lower.contains("/activex/");
        if is_embedded_object {
            flags.has_embedded_objects = true;
            push_flagged_member(&mut flags.flagged_members, &member.path);
            push_unique_reason(&mut flags.review_reasons, "embedded_objects");
        }
        if matches!(doc_kind, "xlsx" | "xlsm") {
            let is_unverified_xlsx_part = lower.starts_with("xl/comments")
                || lower.starts_with("xl/threadedcomments/")
                || lower.starts_with("xl/pivottables/")
                || lower.starts_with("xl/pivotcache/")
                || lower.starts_with("xl/querytables/")
                || lower.starts_with("xl/externallinks/")
                || lower.starts_with("xl/slicers/")
                || lower.starts_with("xl/timelines/")
                || lower.starts_with("customxml/");
            if is_unverified_xlsx_part {
                push_flagged_member(&mut flags.flagged_members, &member.path);
                push_unique_reason(&mut flags.review_reasons, "unverified_xlsx_structural_part");
            }
        }
    }

    match doc_kind {
        "xlsx" | "xlsm" => match read_workbook(bytes, &XlsxLimits::default(), XlsxSide::Left) {
            Ok(wb) => {
                let has_formula = wb.sheets.iter().any(|sheet| {
                    sheet
                        .cells
                        .iter()
                        .any(|cell| matches!(cell.value, CellValue::Formula { .. }))
                });
                if has_formula {
                    flags.has_formulas = true;
                    push_unique_reason(&mut flags.review_reasons, "workbook_contains_formulas");
                }
            }
            Err(_) => {
                flags.parse_incomplete = true;
                push_unique_reason(&mut flags.review_reasons, "workbook_parse_failed");
            }
        },
        "docx" => match extract_docx_parts(bytes, &DocumentExtractLimits::default()) {
            Ok(ext) => {
                if ext.truncated || !matches!(ext.coverage, DocumentCoverage::Complete) {
                    flags.parse_incomplete = true;
                    push_unique_reason(&mut flags.review_reasons, "docx_coverage_partial");
                }
            }
            Err(_) => {
                flags.parse_incomplete = true;
                push_unique_reason(&mut flags.review_reasons, "docx_parse_failed");
            }
        },
        _ => {}
    }

    flags.flagged_members.sort();
    flags.flagged_members.dedup();
    flags
}

/// Extract a deterministic, coordinate- and formula-aware cell snapshot from
/// an in-memory `.xlsx`/`.xlsm` workbook keyed by `(sheet_name, reference)`.
/// Returns `None` if the bytes cannot be parsed as a valid workbook.
pub fn extract_xlsx_cell_coverage_map(
    bytes: &[u8],
) -> Option<BTreeMap<(String, String), XlsxCellCoverageEntry>> {
    let wb = read_workbook(bytes, &XlsxLimits::default(), XlsxSide::Left).ok()?;
    let mut map = BTreeMap::new();
    for sheet in wb.sheets {
        for cell in sheet.cells {
            let formula = match &cell.value {
                CellValue::Formula { formula, .. } => Some(normalize_formula_token(formula)),
                _ => None,
            };
            let display_value = cell
                .display_value()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty());
            if formula.is_none() && display_value.is_none() {
                continue;
            }
            let reference = cell.reference.to_ascii_uppercase();
            map.insert(
                (sheet.name.clone(), reference.clone()),
                XlsxCellCoverageEntry {
                    sheet_name: sheet.name.clone(),
                    reference,
                    formula,
                    display_value,
                },
            );
        }
    }
    Some(map)
}

/// Returns `true` for `.dsvault` or `.ds` extensions (ASCII case-insensitive); no file is opened.
pub fn is_vault_metadata_only(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("dsvault") || ext.eq_ignore_ascii_case("ds"))
}
/// Tokenizes `raw` for SQLite FTS5 `unicode61`: alphanumeric runs become lowercased words,
/// and contiguous CJK runs (`U+4E00..=U+9FFF`) emit every unigram plus adjacent bigrams.
pub fn build_fts_tokens(raw: &str) -> String {
    let mut tokens = Vec::new();
    let mut word = String::new();
    let mut cjk: Vec<char> = Vec::new();
    for ch in raw.chars() {
        if ('\u{4E00}'..='\u{9FFF}').contains(&ch) {
            flush_word(&mut word, &mut tokens);
            cjk.push(ch);
        } else if ch.is_alphanumeric() {
            flush_cjk(&mut cjk, &mut tokens);
            word.extend(ch.to_lowercase());
        } else {
            flush_word(&mut word, &mut tokens);
            flush_cjk(&mut cjk, &mut tokens);
        }
    }
    flush_word(&mut word, &mut tokens);
    flush_cjk(&mut cjk, &mut tokens);
    tokens.join(" ")
}
fn flush_word(word: &mut String, tokens: &mut Vec<String>) {
    if !word.is_empty() {
        tokens.push(std::mem::take(word));
    }
}
fn flush_cjk(run: &mut Vec<char>, tokens: &mut Vec<String>) {
    tokens.extend(run.iter().map(|ch| ch.to_string()));
    for pair in run.windows(2) {
        tokens.push(format!("{}{}", pair[0], pair[1]));
    }
    run.clear();
}

/// Builds a safe SQLite FTS5 `MATCH` query from raw user input.
///
/// Whitespace-separated tokens are converted into double-quoted terms:
/// alphanumeric runs are lowercased and CJK runs emit unigrams plus adjacent
/// bigrams. A trailing `*` becomes an FTS5 prefix query only on the last ASCII
/// alphanumeric segment of its token. Returns `None` when no valid terms remain.
pub fn build_fts_match_query(raw: &str) -> Option<String> {
    let mut terms = Vec::new();
    for token in raw.split_whitespace() {
        let trimmed = token.trim_end_matches('*');
        let wants_prefix = trimmed.len() < token.len();
        let mut token_terms = Vec::new();
        let mut last_ascii_term = None;
        let mut word = String::new();
        let mut cjk = Vec::new();

        for ch in trimmed.chars() {
            if ('\u{4E00}'..='\u{9FFF}').contains(&ch) {
                push_fts_word_segment(&mut word, &mut token_terms, &mut last_ascii_term);
                cjk.push(ch);
            } else if ch.is_alphanumeric() {
                push_fts_cjk_segments(&mut cjk, &mut token_terms);
                word.push(ch);
            } else {
                push_fts_word_segment(&mut word, &mut token_terms, &mut last_ascii_term);
                push_fts_cjk_segments(&mut cjk, &mut token_terms);
            }
        }
        push_fts_word_segment(&mut word, &mut token_terms, &mut last_ascii_term);
        push_fts_cjk_segments(&mut cjk, &mut token_terms);

        if let (true, Some(index)) = (
            wants_prefix
                && trimmed
                    .chars()
                    .last()
                    .is_some_and(|c| c.is_ascii_alphanumeric()),
            last_ascii_term,
        ) {
            token_terms[index].push('*');
        }
        terms.extend(token_terms);
    }

    if terms.is_empty() {
        None
    } else {
        Some(terms.join(" "))
    }
}

fn push_fts_word_segment(
    word: &mut String,
    token_terms: &mut Vec<String>,
    last_ascii_term: &mut Option<usize>,
) {
    if word.is_empty() {
        return;
    }
    let lower = std::mem::take(word).to_lowercase();
    let is_ascii = lower.chars().all(|c| c.is_ascii_alphanumeric());
    token_terms.push(format!("\"{}\"", lower));
    if is_ascii {
        *last_ascii_term = Some(token_terms.len() - 1);
    }
}

fn push_fts_cjk_segments(cjk: &mut Vec<char>, token_terms: &mut Vec<String>) {
    token_terms.extend(cjk.iter().map(|ch| format!("\"{}\"", ch)));
    for pair in cjk.windows(2) {
        token_terms.push(format!("\"{}{}\"", pair[0], pair[1]));
    }
    cjk.clear();
}
fn chunk(container: &str, page: &str, kind: &str, text: &str) -> ExtractedChunk {
    ExtractedChunk {
        container_or_sheet: container.to_string(),
        page_or_row: page.to_string(),
        doc_kind: kind.to_string(),
        text: text.to_string(),
    }
}
/// Extracts chunks from `path`, reading at most `max_bytes` of file data.
/// Vault metadata files never open the file and return one filename chunk with
/// `metadata_only == true`. Errors are human-readable strings.
pub fn extract_chunks_from_path(path: &Path, rel_path: &str, max_bytes: usize) -> ExtractResult {
    if is_vault_metadata_only(path) {
        let metadata = chunk("metadata", "filename", "vault_metadata", rel_path);
        return Ok(("vault_metadata".to_string(), vec![metadata], true));
    }
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
    let extension = ext.to_ascii_lowercase();
    match extension.as_str() {
        "doc" => extract_doc(path, max_bytes),
        "docx" => extract_docx(path, max_bytes),
        "xlsx" | "xlsm" => extract_xlsx(path, max_bytes),
        "pptx" => extract_pptx(path, max_bytes),
        "pdf" => extract_pdf(path, max_bytes),
        "zip" | "tar" | "tgz" | "gz" => extract_archive(path, max_bytes),
        "sqlite" | "sqlite3" | "db" => extract_sqlite(path),
        "parquet" => extract_parquet(path, max_bytes),
        _ => extract_text(path, max_bytes),
    }
}

/// Inspect a `PK\x03\x04` ZIP payload's member directory and classify it into
/// an SDK comparison format (`"xlsx"`, `"document"` for DOCX, or `"archive"`
/// for PPTX and generic ZIP containers).
pub fn sniff_zip_container_format(bytes: &[u8]) -> &'static str {
    let scan = scan_archive_members(bytes, &ArchiveLimits::default());
    if !scan.parse_ok {
        return "bytes";
    }
    let mut has_workbook = false;
    let mut has_word_doc = false;
    for member in &scan.members {
        if member.path.eq_ignore_ascii_case("xl/workbook.xml") {
            has_workbook = true;
        } else if member.path.eq_ignore_ascii_case("word/document.xml") {
            has_word_doc = true;
        }
    }
    if has_workbook {
        "xlsx"
    } else if has_word_doc {
        "document"
    } else {
        "archive"
    }
}

/// Extract deterministic, line-oriented plain text from an in-memory `.doc`,
/// `.docx`, `.xlsx`/`.xlsm`, `.pptx`, or `.pdf` payload. Returns `None` when
/// `path` and `bytes` do not represent a supported Office/PDF document or
/// cannot be decoded.
pub fn extract_office_or_pdf_text_from_bytes(path: &Path, bytes: &[u8]) -> Option<String> {
    if is_vault_metadata_only(path) {
        return None;
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if ext == "pdf" || (ext.is_empty() && bytes.starts_with(b"%PDF-")) {
        let pages = extract_pdf_pages(bytes, &DocumentExtractLimits::default());
        let mut lines = Vec::new();
        for page in pages {
            let trimmed = page.text.trim();
            if !trimmed.is_empty() {
                lines.push(trimmed.to_string());
            }
        }
        return (!lines.is_empty()).then(|| lines.join("\n"));
    }
    if ext == "doc" || is_legacy_doc_package(bytes) {
        let extraction = extract_doc_parts(bytes, &DocumentExtractLimits::default()).ok()?;
        let mut out = Vec::new();
        for part in extraction.parts {
            let trimmed = part.visible_text.trim();
            if !trimmed.is_empty() {
                out.push(trimmed.to_string());
            }
        }
        return (!out.is_empty()).then(|| out.join("\n\n"));
    }
    let kind = match ext.as_str() {
        "docx" => "docx",
        "xlsx" | "xlsm" => "xlsx",
        "pptx" => "pptx",
        _ if bytes.starts_with(b"PK\x03\x04") => {
            let scan = scan_archive_members(bytes, &ArchiveLimits::default());
            if scan
                .members
                .iter()
                .any(|m| m.path.eq_ignore_ascii_case("word/document.xml"))
            {
                "docx"
            } else if scan
                .members
                .iter()
                .any(|m| m.path.eq_ignore_ascii_case("xl/workbook.xml"))
            {
                "xlsx"
            } else if scan
                .members
                .iter()
                .any(|m| m.path.eq_ignore_ascii_case("ppt/presentation.xml"))
            {
                "pptx"
            } else {
                return None;
            }
        }
        _ => return None,
    };
    match kind {
        "docx" => {
            let extraction = extract_docx_parts(bytes, &DocumentExtractLimits::default()).ok()?;
            let mut out = Vec::new();
            for part in extraction.parts {
                let trimmed = part.visible_text.trim();
                if !trimmed.is_empty() {
                    out.push(trimmed.to_string());
                }
            }
            Some(out.join("\n\n"))
        }
        "xlsx" => {
            let wb = read_workbook(bytes, &XlsxLimits::default(), XlsxSide::Left).ok()?;
            let mut out = Vec::new();
            for sheet in wb.sheets {
                let mut rows: BTreeMap<usize, Vec<(usize, String, String)>> = BTreeMap::new();
                for cell in sheet.cells {
                    let formula = match &cell.value {
                        CellValue::Formula { formula, .. } => {
                            Some(normalize_formula_token(formula))
                        }
                        _ => None,
                    };
                    let val = cell
                        .display_value()
                        .map(|v| v.trim().to_string())
                        .filter(|v| !v.is_empty());
                    let token = match (val, formula) {
                        (Some(v), Some(f)) => format!("{}={v} [formula:={f}]", cell.reference),
                        (Some(v), None) => format!("{}={v}", cell.reference),
                        (None, Some(f)) => format!("{}=[formula:={f}]", cell.reference),
                        (None, None) => continue,
                    };
                    rows.entry(cell.row)
                        .or_default()
                        .push((cell.col, cell.reference, token));
                }
                for (row_idx, mut cells) in rows {
                    cells.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
                    let rendered: Vec<String> = cells.into_iter().map(|(_, _, t)| t).collect();
                    out.push(format!(
                        "[{}:R{}] {}",
                        sheet.name,
                        row_idx,
                        rendered.join("\t")
                    ));
                }
            }
            Some(out.join("\n"))
        }
        "pptx" => {
            let scan = scan_archive_members(bytes, &ArchiveLimits::default());
            if !scan.parse_ok {
                return None;
            }
            let slides = extract_pptx_slide_texts(bytes);
            Some(
                slides
                    .into_iter()
                    .map(|(_, text)| text)
                    .collect::<Vec<_>>()
                    .join("\n\n"),
            )
        }
        _ => None,
    }
}

fn extract_pptx_slide_texts(bytes: &[u8]) -> Vec<(String, String)> {
    let scan = scan_archive_members(bytes, &ArchiveLimits::default());
    let mut slides = Vec::new();
    for member in scan.members {
        let lower = member.path.to_ascii_lowercase();
        let is_slide = (lower.starts_with("ppt/slides/slide")
            || lower.starts_with("ppt/notesslides/notesslide"))
            && lower.ends_with(".xml");
        let is_comment = (lower.starts_with("ppt/comments/comment")
            || lower.starts_with("ppt/comments/moderncomment"))
            && lower.ends_with(".xml")
            && !lower.ends_with("commentauthors.xml");
        if !is_slide && !is_comment {
            continue;
        }
        let Some(raw) = member.bytes else {
            continue;
        };
        let Ok(xml_str) = std::str::from_utf8(&raw) else {
            continue;
        };
        let mut reader = XmlReader::from_str(xml_str);
        let mut paragraphs: Vec<String> = Vec::new();
        let mut cur_para = String::new();
        let mut in_text = false;
        loop {
            match reader.read_event() {
                Ok(Event::Eof) => break,
                Ok(Event::Start(start)) => {
                    let local = start
                        .name()
                        .as_ref()
                        .rsplit(':')
                        .next()
                        .unwrap_or("")
                        .to_string();
                    if local == "t" || local == "text" {
                        in_text = true;
                    }
                }
                Ok(Event::Text(chunk)) if in_text => {
                    cur_para.push_str(&chunk.xml10_content());
                }
                Ok(Event::End(end)) => {
                    let local = end
                        .name()
                        .as_ref()
                        .rsplit(':')
                        .next()
                        .unwrap_or("")
                        .to_string();
                    if local == "t" {
                        in_text = false;
                    } else if local == "text" {
                        in_text = false;
                        let trimmed = cur_para.trim();
                        if !trimmed.is_empty() {
                            paragraphs.push(trimmed.to_string());
                        }
                        cur_para.clear();
                    } else if local == "p" || local == "cm" {
                        let trimmed = cur_para.trim();
                        if !trimmed.is_empty() {
                            paragraphs.push(trimmed.to_string());
                        }
                        cur_para.clear();
                    }
                }
                Ok(_) => {}
                Err(_) => break,
            }
        }
        let tail = cur_para.trim();
        if !tail.is_empty() {
            paragraphs.push(tail.to_string());
        }
        if !paragraphs.is_empty() {
            slides.push((member.path, paragraphs.join("\n")));
        }
    }
    slides
}

fn extract_pptx(path: &Path, max_bytes: usize) -> ExtractResult {
    let bytes = read_bytes(path, max_bytes, false)?;
    let slides = extract_pptx_slide_texts(&bytes);
    let chunks = slides
        .into_iter()
        .map(|(part, text)| {
            let lower = part.to_ascii_lowercase();
            let kind = if lower.starts_with("ppt/comments/") {
                "comment"
            } else if lower.starts_with("ppt/notesslides/") {
                "notes"
            } else {
                "slide"
            };
            chunk(&part, kind, "pptx", &text)
        })
        .collect();
    Ok(("pptx".to_string(), chunks, false))
}
fn extract_doc(path: &Path, max_bytes: usize) -> ExtractResult {
    let bytes = read_bytes(path, max_bytes, false)?;
    let extraction = extract_doc_parts(&bytes, &DocumentExtractLimits::default())
        .map_err(|error| format!("doc extract {}: {error:?}", path.display()))?;
    let chunks = extraction
        .parts
        .into_iter()
        .filter(|part| !part.visible_text.trim().is_empty())
        .map(|part| chunk(&part.part_name, "part", "doc", &part.visible_text))
        .collect();
    Ok(("doc".to_string(), chunks, false))
}

fn extract_docx(path: &Path, max_bytes: usize) -> ExtractResult {
    let bytes = read_bytes(path, max_bytes, false)?;
    let extraction = extract_docx_parts(&bytes, &DocumentExtractLimits::default())
        .map_err(|error| format!("docx extract {}: {error:?}", path.display()))?;
    let chunks = extraction
        .parts
        .into_iter()
        .filter(|part| !part.visible_text.trim().is_empty())
        .map(|part| chunk(&part.part_name, "part", "docx", &part.visible_text))
        .collect();
    Ok(("docx".to_string(), chunks, false))
}
fn extract_xlsx(path: &Path, max_bytes: usize) -> ExtractResult {
    let bytes = read_bytes(path, max_bytes, false)?;
    let workbook = read_workbook(&bytes, &XlsxLimits::default(), XlsxSide::Left)
        .map_err(|error| format!("xlsx extract {}: {error:?}", path.display()))?;
    let mut chunks = Vec::new();
    for sheet in workbook.sheets {
        let mut rows: BTreeMap<usize, Vec<String>> = BTreeMap::new();
        for cell in sheet.cells {
            if let Some(value) = cell.display_value().filter(|v| !v.trim().is_empty()) {
                rows.entry(cell.row)
                    .or_default()
                    .push(value.trim().to_string());
            }
        }
        for (row, cells) in rows {
            let page = format!("row:{row}");
            chunks.push(chunk(&sheet.name, &page, "xlsx", &cells.join("\t")));
        }
    }
    Ok(("xlsx".to_string(), chunks, false))
}
fn extract_pdf(path: &Path, max_bytes: usize) -> ExtractResult {
    let bytes = read_bytes(path, max_bytes, false)?;
    let pages = extract_pdf_pages(&bytes, &DocumentExtractLimits::default());
    let chunks = pages
        .into_iter()
        .filter(|page| !page.text.trim().is_empty())
        .map(|page| chunk("pdf", &page.scope, "pdf", &page.text))
        .collect();
    Ok(("pdf".to_string(), chunks, false))
}
fn extract_archive(path: &Path, max_bytes: usize) -> ExtractResult {
    let bytes = read_bytes(path, max_bytes, false)?;
    let scan = scan_archive_members(&bytes, &ArchiveLimits::default());
    let mut chunks = Vec::new();
    for member in scan.members {
        if is_vault_metadata_only(Path::new(&member.path)) {
            chunks.push(chunk(
                &member.path,
                "filename",
                "vault_metadata",
                &member.path,
            ));
            continue;
        }
        let text = member
            .bytes
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .filter(|text| !text.trim().is_empty());
        if let Some(text) = text {
            chunks.push(chunk(&member.path, "archive_member", "archive", &text));
        }
    }
    Ok(("archive".to_string(), chunks, false))
}
fn extract_sqlite(path: &Path) -> ExtractResult {
    let (conn, staging) = open_sqlite_path_readonly(path)
        .map_err(|error| format!("sqlite open {}: {error:?}", path.display()))?;
    let result = read_sqlite_chunks(&conn);
    drop(conn);
    drop(staging);
    Ok(("sqlite".to_string(), result?, false))
}
fn read_sqlite_chunks(conn: &rusqlite::Connection) -> Result<Vec<ExtractedChunk>, String> {
    let tables = list_tables_in_conn(conn).map_err(|error| format!("sqlite list: {error:?}"))?;
    let mut chunks = Vec::new();
    for table in tables {
        let (name, rows) = match read_table_from_conn(conn, Some(&table)) {
            Ok((name, _, _, rows)) => (name, rows),
            Err(SnapshotError::NoPrimaryKey(_)) => continue,
            Err(error) => return Err(format!("sqlite table `{table}`: {error:?}")),
        };
        for (index, row) in rows.iter().enumerate() {
            let text = join_row(row);
            if !text.is_empty() {
                let page = format!("row:{}", index + 1);
                chunks.push(chunk(&name, &page, "sqlite", &text));
            }
        }
    }
    Ok(chunks)
}
fn extract_parquet(path: &Path, max_bytes: usize) -> ExtractResult {
    let bytes = read_bytes(path, max_bytes, false)?;
    let table = read_parquet_table(&bytes, max_bytes)
        .map_err(|error| format!("parquet read {}: {error:?}", path.display()))?;
    let mut chunks = Vec::new();
    for (index, row) in table.rows.iter().enumerate() {
        let text = join_row(row);
        if text.is_empty() {
            continue;
        }
        let partition = table.row_partitions.get(index).and_then(|p| p.as_deref());
        let page = format!("row:{}", index + 1);
        chunks.push(chunk(
            partition.unwrap_or("parquet"),
            &page,
            "parquet",
            &text,
        ));
    }
    Ok(("parquet".to_string(), chunks, false))
}
fn extract_text(path: &Path, max_bytes: usize) -> ExtractResult {
    let bytes = read_bytes(path, max_bytes, true)?;
    let text = decode_text(&bytes)
        .ok_or_else(|| format!("unsupported binary file: {}", path.display()))?;
    let lines: Vec<&str> = text.lines().collect();
    let mut chunks = Vec::new();
    for (index, window) in lines.chunks(TEXT_CHUNK_LINES).enumerate() {
        let start = index * TEXT_CHUNK_LINES + 1;
        let page = format!("lines:{start}..{}", start + window.len() - 1);
        let text = window.join("\n");
        if !text.trim().is_empty() {
            chunks.push(chunk("text", &page, "text", &text));
        }
    }
    Ok(("text".to_string(), chunks, false))
}

fn join_row(row: &[Option<String>]) -> String {
    row.iter()
        .filter_map(|cell| cell.as_deref())
        .map(str::trim)
        .filter(|cell| !cell.is_empty())
        .collect::<Vec<_>>()
        .join("\t")
}

fn decode_text(bytes: &[u8]) -> Option<String> {
    if let Ok(text) = std::str::from_utf8(bytes) {
        return Some(text.to_string());
    }
    let printable = bytes
        .iter()
        .filter(|&&b| matches!(b, b'\n' | b'\r' | b'\t') || (0x20..=0x7e).contains(&b) || b >= 0x80)
        .count();
    (printable * 10 >= bytes.len() * 9).then_some(String::from_utf8_lossy(bytes).into_owned())
}

fn read_bytes(path: &Path, max_bytes: usize, allow_truncate: bool) -> Result<Vec<u8>, String> {
    let file = File::open(path).map_err(|error| format!("open {}: {error}", path.display()))?;
    let limit = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|error| format!("read {}: {error}", path.display()))?;
    if bytes.len() > max_bytes && !allow_truncate {
        return Err(format!(
            "file {} exceeds max_bytes {max_bytes}",
            path.display()
        ));
    }
    bytes.truncate(max_bytes);
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_fts_tokens_splits_cjk_into_unigrams_and_bigrams() {
        let tokens = build_fts_tokens("差异计算引擎");
        assert_eq!(tokens, "差 异 计 算 引 擎 差异 异计 计算 算引 引擎");
        assert_eq!(
            build_fts_tokens("DiffSpan 计算 Engine42"),
            "diffspan 计 算 计算 engine42"
        );
    }

    #[test]
    fn vault_metadata_is_detected_without_reading_content() {
        assert!(is_vault_metadata_only(Path::new("vault.DSVAULT")));
        assert!(is_vault_metadata_only(Path::new("entry.DS")));
        assert!(!is_vault_metadata_only(Path::new("entry.txt")));
        let missing = Path::new("missing-vault.dsvault");
        let (kind, chunks, metadata_only) =
            extract_chunks_from_path(missing, "missing-vault.dsvault", 1024).unwrap();
        assert_eq!(
            (kind.as_str(), metadata_only, chunks.len()),
            ("vault_metadata", true, 1)
        );
        assert_eq!(chunks[0].doc_kind, "vault_metadata");
        assert_eq!(chunks[0].text, "missing-vault.dsvault");
    }

    #[test]
    fn pptx_extracts_slides_notes_and_comments() {
        use std::io::{Cursor, Write};

        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = zip::ZipWriter::new(&mut cursor);
            let options = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            writer.start_file("ppt/presentation.xml", options).unwrap();
            writer.write_all(b"<p:presentation/>").unwrap();
            writer.start_file("ppt/slides/slide1.xml", options).unwrap();
            writer
                .write_all(
                    b"<p:sld><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Slide body text</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>",
                )
                .unwrap();
            writer
                .start_file("ppt/notesSlides/notesSlide1.xml", options)
                .unwrap();
            writer
                .write_all(
                    b"<p:notes><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Speaker note text</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:notes>",
                )
                .unwrap();
            writer
                .start_file("ppt/comments/comment1.xml", options)
                .unwrap();
            writer
                .write_all(
                    b"<p:comments><p:cm><p:text>First comment</p:text></p:cm><p:cm><p:text>Second comment</p:text></p:cm></p:comments>",
                )
                .unwrap();
            writer.finish().unwrap();
        }
        let pptx_bytes = cursor.into_inner();

        let parts = extract_pptx_slide_texts(&pptx_bytes);
        assert_eq!(parts.len(), 3);
        let slide = parts
            .iter()
            .find(|(part, _)| part.contains("slide1"))
            .unwrap();
        assert!(slide.1.contains("Slide body text"));
        let notes = parts
            .iter()
            .find(|(part, _)| part.to_ascii_lowercase().contains("notesslide"))
            .unwrap();
        assert!(notes.1.contains("Speaker note text"));
        let comment = parts
            .iter()
            .find(|(part, _)| part.contains("comment1"))
            .unwrap();
        assert_eq!(comment.1, "First comment\nSecond comment");

        let extracted = extract_office_or_pdf_text_from_bytes(Path::new("deck.pptx"), &pptx_bytes);
        let extracted = format!("{extracted:?}");
        assert!(extracted.contains("Slide body text"));
        assert!(extracted.contains("Speaker note text"));
        assert!(extracted.contains("First comment"));
        assert!(extracted.contains("Second comment"));

        let tmp_path = std::env::temp_dir().join(format!(
            "diff-sdk-pptx-test-{}-{}.pptx",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::write(&tmp_path, &pptx_bytes).unwrap();
        let result = extract_chunks_from_path(&tmp_path, "deck.pptx", 1024 * 1024);
        let _ = std::fs::remove_file(&tmp_path);
        let (doc_kind, chunks, metadata_only) = result.unwrap();
        assert_eq!(doc_kind, "pptx");
        assert!(!metadata_only);
        let slide_chunk = chunks.iter().find(|c| c.page_or_row == "slide").unwrap();
        assert!(slide_chunk.text.contains("Slide body text"));
        let notes_chunk = chunks.iter().find(|c| c.page_or_row == "notes").unwrap();
        assert!(notes_chunk.text.contains("Speaker note text"));
        let comment_chunk = chunks.iter().find(|c| c.page_or_row == "comment").unwrap();
        assert!(comment_chunk.text.contains("First comment"));
        assert!(comment_chunk.text.contains("Second comment"));
    }

    #[test]
    fn pptx_modern_comments_extracted_as_comment_chunks() {
        fn crc32(data: &[u8]) -> u32 {
            let mut crc = 0xffff_ffffu32;
            for &byte in data {
                crc ^= u32::from(byte);
                for _ in 0..8 {
                    if crc & 1 == 1 {
                        crc = (crc >> 1) ^ 0xedb8_8320;
                    } else {
                        crc >>= 1;
                    }
                }
            }
            !crc
        }

        fn stored_zip(parts: &[(&str, &str)]) -> Vec<u8> {
            let mut out = Vec::new();
            let mut central = Vec::new();
            for &(name, content) in parts {
                let name = name.as_bytes();
                let content = content.as_bytes();
                let crc = crc32(content);
                let name_len = name.len() as u16;
                let size = content.len() as u32;
                let offset = out.len() as u32;

                out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
                out.extend_from_slice(&20u16.to_le_bytes());
                out.extend_from_slice(&0u16.to_le_bytes());
                out.extend_from_slice(&0u16.to_le_bytes());
                out.extend_from_slice(&0u16.to_le_bytes());
                out.extend_from_slice(&0u16.to_le_bytes());
                out.extend_from_slice(&crc.to_le_bytes());
                out.extend_from_slice(&size.to_le_bytes());
                out.extend_from_slice(&size.to_le_bytes());
                out.extend_from_slice(&name_len.to_le_bytes());
                out.extend_from_slice(&0u16.to_le_bytes());
                out.extend_from_slice(name);
                out.extend_from_slice(content);

                central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
                central.extend_from_slice(&20u16.to_le_bytes());
                central.extend_from_slice(&20u16.to_le_bytes());
                central.extend_from_slice(&0u16.to_le_bytes());
                central.extend_from_slice(&0u16.to_le_bytes());
                central.extend_from_slice(&0u16.to_le_bytes());
                central.extend_from_slice(&0u16.to_le_bytes());
                central.extend_from_slice(&crc.to_le_bytes());
                central.extend_from_slice(&size.to_le_bytes());
                central.extend_from_slice(&size.to_le_bytes());
                central.extend_from_slice(&name_len.to_le_bytes());
                central.extend_from_slice(&0u16.to_le_bytes());
                central.extend_from_slice(&0u16.to_le_bytes());
                central.extend_from_slice(&0u16.to_le_bytes());
                central.extend_from_slice(&0u16.to_le_bytes());
                central.extend_from_slice(&0u32.to_le_bytes());
                central.extend_from_slice(&offset.to_le_bytes());
                central.extend_from_slice(name);
            }
            let central_offset = out.len() as u32;
            let central_size = central.len() as u32;
            let entries = parts.len() as u16;
            out.extend_from_slice(&central);
            out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&entries.to_le_bytes());
            out.extend_from_slice(&entries.to_le_bytes());
            out.extend_from_slice(&central_size.to_le_bytes());
            out.extend_from_slice(&central_offset.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out
        }

        let slide = r#"<p:sld><a:p><a:r><a:t>Slide body</a:t></a:r></a:p></p:sld>"#;
        let authors = r#"<p:cmAuthorLst><p:cmAuthor id="0" name="Reviewer"/></p:cmAuthorLst>"#;
        let modern = r#"<p188:cmLst xmlns:p188="http://schemas.microsoft.com/office/powerpoint/2018/8/main"><p188:cm><p188:txBody><a:p><a:r><a:t>Modern review note</a:t></a:r></a:p></p188:txBody></p188:cm></p188:cmLst>"#;
        let pptx_bytes = stored_zip(&[
            ("ppt/slides/slide1.xml", slide),
            ("ppt/comments/commentAuthors.xml", authors),
            ("ppt/comments/modernComment_1.xml", modern),
        ]);

        let extracted = extract_pptx_slide_texts(&pptx_bytes);
        assert!(extracted.iter().any(|(path, text)| {
            path.eq_ignore_ascii_case("ppt/comments/modernComment_1.xml")
                && text.contains("Modern review note")
        }));
        assert!(!extracted
            .iter()
            .any(|(path, _)| path.eq_ignore_ascii_case("ppt/comments/commentAuthors.xml")));

        let tmp_path = std::env::temp_dir().join(format!(
            "diff-sdk-fts5-modern-comment-{}-{}.pptx",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::write(&tmp_path, &pptx_bytes).unwrap();
        let result = extract_chunks_from_path(&tmp_path, "deck.pptx", 1024 * 1024);
        let _ = std::fs::remove_file(&tmp_path);
        let (doc_kind, chunks, metadata_only) = result.unwrap();
        assert_eq!(doc_kind, "pptx");
        assert!(!metadata_only);
        let comment_chunk = chunks
            .iter()
            .find(|c| c.page_or_row == "comment")
            .expect("modern comment chunk");
        assert!(comment_chunk.text.contains("Modern review note"));
    }

    #[test]
    fn legacy_doc_extracts_chunks_and_reports_partial_or_failure() {
        fn set_u16_at(buf: &mut [u8], offset: usize, value: u16) {
            buf[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
        }

        fn set_u32_at(buf: &mut [u8], offset: usize, value: u32) {
            buf[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }

        #[allow(clippy::too_many_arguments)]
        fn make_entry(
            name: &str,
            object_type: u8,
            color: u8,
            start_sector: u32,
            size: u64,
            left: u32,
            right: u32,
            child: u32,
        ) -> [u8; 128] {
            let mut entry = [0u8; 128];
            let units: Vec<u16> = name.encode_utf16().collect();
            for (index, unit) in units.iter().enumerate() {
                entry[index * 2..index * 2 + 2].copy_from_slice(&unit.to_le_bytes());
            }
            let name_len = ((units.len() + 1) * 2) as u16;
            entry[64..66].copy_from_slice(&name_len.to_le_bytes());
            entry[66] = object_type;
            entry[67] = color;
            entry[68..72].copy_from_slice(&left.to_le_bytes());
            entry[72..76].copy_from_slice(&right.to_le_bytes());
            entry[76..80].copy_from_slice(&child.to_le_bytes());
            entry[116..120].copy_from_slice(&start_sector.to_le_bytes());
            entry[120..128].copy_from_slice(&size.to_le_bytes());
            entry
        }

        fn build_cfb(streams: &[(&str, &[u8])]) -> Vec<u8> {
            const SECTOR_SIZE: usize = 512;
            const ENDOFCHAIN: u32 = 0xFFFF_FFFE;
            const FATSECT: u32 = 0xFFFF_FFFD;
            const FREESECT: u32 = 0xFFFF_FFFF;
            const NOSTREAM: u32 = 0xFFFF_FFFF;

            let mut ordered = streams.to_vec();
            ordered
                .sort_by_key(|&(name, _)| (name.encode_utf16().count(), name.to_ascii_uppercase()));
            let n = ordered.len();
            assert!(n <= 3, "test builder supports at most three streams");

            let mut starts = Vec::new();
            let mut datas = Vec::new();
            let mut total_sectors = 2usize;
            for &(_, bytes) in &ordered {
                let padded_len = bytes.len().max(4096);
                let padded_len = padded_len.div_ceil(SECTOR_SIZE) * SECTOR_SIZE;
                let sector_count = padded_len / SECTOR_SIZE;
                let start = total_sectors;
                total_sectors += sector_count;
                starts.push((start, sector_count, padded_len));

                let mut data = vec![0u8; padded_len];
                data[..bytes.len()].copy_from_slice(bytes);
                datas.push(data);
            }
            assert!(total_sectors <= 128, "test CFB must fit in one FAT sector");

            let mut fat = vec![FREESECT; 128];
            fat[0] = FATSECT;
            fat[1] = ENDOFCHAIN;
            for &(start, sectors, _) in &starts {
                for index in 0..sectors {
                    let sector = start + index;
                    fat[sector] = if index + 1 == sectors {
                        ENDOFCHAIN
                    } else {
                        (sector + 1) as u32
                    };
                }
            }

            let root_child = match n {
                0 => NOSTREAM,
                1 | 2 => 1,
                _ => 2,
            };
            let mut entries: Vec<[u8; 128]> = Vec::new();
            entries.push(make_entry(
                "Root Entry",
                5,
                1,
                ENDOFCHAIN,
                0,
                NOSTREAM,
                NOSTREAM,
                root_child,
            ));
            for index in 0..n {
                let (name, _) = ordered[index];
                let (start, _, len) = starts[index];
                let id = index + 1;
                let color = if n <= 2 || id == 2 { 1 } else { 0 };
                let right = if n == 2 && id == 1 { 2 } else { NOSTREAM };
                entries.push(make_entry(
                    name,
                    2,
                    color,
                    start as u32,
                    len as u64,
                    NOSTREAM,
                    right,
                    NOSTREAM,
                ));
            }
            if n == 3 {
                set_u32_at(&mut entries[2], 68, 1);
                set_u32_at(&mut entries[2], 72, 3);
            }

            let mut dir_sector = vec![0u8; SECTOR_SIZE];
            for (index, entry) in entries.iter().enumerate() {
                let offset = index * 128;
                dir_sector[offset..offset + 128].copy_from_slice(entry);
            }

            let mut out = vec![0u8; 512];
            out[..8].copy_from_slice(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]);
            set_u16_at(&mut out, 0x18, 0x003E);
            set_u16_at(&mut out, 0x1A, 0x0003);
            set_u16_at(&mut out, 0x1C, 0xFFFE);
            set_u16_at(&mut out, 0x1E, 0x0009);
            set_u16_at(&mut out, 0x20, 0x0006);
            set_u32_at(&mut out, 0x28, 0);
            set_u32_at(&mut out, 0x2C, 1);
            set_u32_at(&mut out, 0x30, 1);
            set_u32_at(&mut out, 0x34, 0);
            set_u32_at(&mut out, 0x38, 4096);
            set_u32_at(&mut out, 0x3C, ENDOFCHAIN);
            set_u32_at(&mut out, 0x40, 0);
            set_u32_at(&mut out, 0x44, ENDOFCHAIN);
            set_u32_at(&mut out, 0x48, 0);
            for index in 0..109 {
                let value = if index == 0 { 0 } else { FREESECT };
                set_u32_at(&mut out, 0x4C + index * 4, value);
            }

            let mut fat_sector = vec![0u8; SECTOR_SIZE];
            for (index, value) in fat.iter().enumerate() {
                set_u32_at(&mut fat_sector, index * 4, *value);
            }
            out.extend_from_slice(&fat_sector);
            out.extend_from_slice(&dir_sector);
            for data in datas {
                out.extend_from_slice(&data);
            }
            out
        }

        fn build_word97_doc(text: &str, encrypted: bool) -> Vec<u8> {
            const TEXT_AT: usize = 1024;

            let full_text = format!("{text}\r");
            let encoded: Vec<u8> = full_text
                .encode_utf16()
                .flat_map(|unit| unit.to_le_bytes())
                .collect();
            let ccp_text = full_text.chars().count() as u32;
            let fkp_at = (TEXT_AT + encoded.len()).div_ceil(512) * 512;
            let fc_start = TEXT_AT as u32;
            let fc_end = (TEXT_AT + encoded.len()) as u32;

            let mut page = vec![0u8; 512];
            page[0..4].copy_from_slice(&fc_start.to_le_bytes());
            page[4..8].copy_from_slice(&fc_end.to_le_bytes());
            page[506..510].copy_from_slice(&[0u8, 1, 0, 0]);
            page[8] = (506 / 2) as u8;
            page[511] = 1;

            let mut table = Vec::new();
            let clx_at = table.len();
            table.push(0x02);
            table.extend_from_slice(&(16u32).to_le_bytes());
            table.extend_from_slice(&0u32.to_le_bytes());
            table.extend_from_slice(&ccp_text.to_le_bytes());
            table.extend_from_slice(&0u16.to_le_bytes());
            table.extend_from_slice(&(TEXT_AT as u32).to_le_bytes());
            table.extend_from_slice(&0u16.to_le_bytes());
            let clx_len = table.len() - clx_at;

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

            let mut base = vec![0u8; 10];
            base[2..4].copy_from_slice(&(((0xFFFu16) << 4) | 1u16).to_le_bytes());
            let mut std = Vec::new();
            std.extend_from_slice(&base);
            std.extend_from_slice(&("Normal".encode_utf16().count() as u16).to_le_bytes());
            for unit in "Normal".encode_utf16() {
                std.extend_from_slice(&unit.to_le_bytes());
            }
            for value in [0u16, 2u16, 0u16, 0u16] {
                std.extend_from_slice(&value.to_le_bytes());
            }
            table.extend_from_slice(&(std.len() as u16).to_le_bytes());
            table.extend_from_slice(&std);
            let stsh_len = table.len() - stsh_at;

            let mut wd = vec![0u8; fkp_at + 512];
            set_u16_at(&mut wd, 0x00, 0xA5EC);
            set_u16_at(&mut wd, 0x02, 0x00C1);
            set_u16_at(&mut wd, 0x0A, if encrypted { 0x0100 } else { 0 });
            set_u16_at(&mut wd, 32, 14);
            set_u16_at(&mut wd, 62, 22);
            set_u32_at(&mut wd, 64 + 12, ccp_text);
            set_u16_at(&mut wd, 152, 93);
            for (index, fc, lcb) in [
                (1usize, stsh_at as u32, stsh_len as u32),
                (13usize, papx_at as u32, papx_len as u32),
                (33usize, clx_at as u32, clx_len as u32),
            ] {
                let offset = 154 + index * 8;
                set_u32_at(&mut wd, offset, fc);
                set_u32_at(&mut wd, offset + 4, lcb);
            }
            wd[TEXT_AT..TEXT_AT + encoded.len()].copy_from_slice(&encoded);
            wd[fkp_at..fkp_at + 512].copy_from_slice(&page);

            build_cfb(&[("WordDocument", &wd), ("0Table", &table)])
        }

        fn build_word6_doc(text: &str) -> Vec<u8> {
            const FC_MIN: usize = 0x300;
            const FONTS_AT: usize = 0x600;

            let text_bytes = text.as_bytes();
            let mut wd = vec![0u8; 0x800];

            set_u16_at(&mut wd, 0x00, 0xA5DC);
            set_u16_at(&mut wd, 0x02, 0x0065);
            set_u16_at(&mut wd, 0x0A, 0);
            set_u32_at(&mut wd, 0x18, FC_MIN as u32);
            set_u32_at(&mut wd, 0x1C, (FC_MIN + text_bytes.len()) as u32);
            set_u32_at(&mut wd, 0x34, text_bytes.len() as u32);
            wd[FC_MIN..FC_MIN + text_bytes.len()].copy_from_slice(text_bytes);

            let total = (2 + 1 + 5 + 6) as u16;
            let cb = 11u8;
            let mut table = Vec::new();
            table.extend_from_slice(&total.to_le_bytes());
            table.push(cb);
            table.extend_from_slice(&[0, 0x90, 0x01, 0, 0]);
            table.extend_from_slice(b"Font0\0");
            wd[FONTS_AT..FONTS_AT + table.len()].copy_from_slice(&table);
            set_u32_at(&mut wd, 0xD0, FONTS_AT as u32);
            set_u32_at(&mut wd, 0xD4, table.len() as u32);

            build_cfb(&[("WordDocument", &wd)])
        }

        let word97_bytes = build_word97_doc("Legacy Word 97 body", false);
        let word6_bytes = build_word6_doc("Legacy Word 6 body");
        let encrypted_bytes = build_word97_doc("Encrypted body", true);

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::env::temp_dir().join(format!(
            "diff_sdk_legacy_doc_{}_{}",
            std::process::id(),
            nanos
        ));
        std::fs::create_dir_all(&base).unwrap();
        let word97_path = base.join("word97.doc");
        let word6_path = base.join("word6.doc");
        let encrypted_path = base.join("encrypted.doc");
        std::fs::write(&word97_path, &word97_bytes).unwrap();
        std::fs::write(&word6_path, &word6_bytes).unwrap();
        std::fs::write(&encrypted_path, &encrypted_bytes).unwrap();

        let (doc_kind, chunks, metadata_only) =
            extract_chunks_from_path(&word97_path, "word97.doc", 1_000_000).unwrap();
        assert_eq!(doc_kind, "doc");
        assert!(!metadata_only);
        assert!(chunks
            .iter()
            .any(|chunk| chunk.text.contains("Legacy Word 97 body")));

        let text = extract_office_or_pdf_text_from_bytes(&word97_path, &word97_bytes)
            .expect("word97 text");
        assert!(text.contains("Legacy Word 97 body"));

        let flags = extract_office_structural_coverage_flags(&word97_path, &word97_bytes);
        assert_eq!(flags.doc_kind, "doc");
        assert!(!flags.parse_incomplete);

        let flags = extract_office_structural_coverage_flags(&word6_path, &word6_bytes);
        assert!(flags.parse_incomplete);
        assert!(flags
            .review_reasons
            .iter()
            .any(|reason| reason == "doc_coverage_partial"));

        assert!(extract_chunks_from_path(&encrypted_path, "encrypted.doc", 1_000_000).is_err());
        assert!(extract_office_or_pdf_text_from_bytes(&encrypted_path, &encrypted_bytes).is_none());
        let flags = extract_office_structural_coverage_flags(&encrypted_path, &encrypted_bytes);
        assert!(flags.parse_incomplete);
        assert!(flags
            .review_reasons
            .iter()
            .any(|reason| reason == "doc_parse_failed"));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn build_fts_match_query_handles_prefix_terms() {
        assert_eq!(
            build_fts_match_query("auth*"),
            Some("\"auth\"*".to_string())
        );
        assert_eq!(
            build_fts_match_query("auth_tok*"),
            Some("\"auth\" \"tok\"*".to_string())
        );
    }

    #[test]
    fn build_fts_match_query_neutralizes_fts5_syntax() {
        assert_eq!(
            build_fts_match_query("\"a\" OR b* NEAR/2 (body:^c) ***"),
            Some("\"a\" \"or\" \"b\"* \"near\" \"2\" \"body\" \"c\"".to_string())
        );

        for keyword in ["AND", "OR", "NOT", "NEAR"] {
            assert_eq!(
                build_fts_match_query(keyword),
                Some(format!("\"{}\"", keyword.to_ascii_lowercase())),
                "keyword {keyword} should be quoted"
            );
        }
    }

    #[test]
    fn build_fts_match_query_supports_cjk_terms() {
        let query = build_fts_match_query("计算引擎").expect("cjk query");
        assert_eq!(
            query,
            "\"计\" \"算\" \"引\" \"擎\" \"计算\" \"算引\" \"引擎\""
        );
        assert!(!query.contains('*'));
    }

    #[test]
    fn build_fts_match_query_rejects_empty_like_inputs() {
        for input in ["", "   ", "***", "\"\"\"", "()^:"] {
            assert_eq!(
                build_fts_match_query(input),
                None,
                "input {input:?} should produce no query"
            );
        }
    }
}
