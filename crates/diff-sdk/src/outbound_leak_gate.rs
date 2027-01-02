//! Outbound leak gate: container inspection, directory walking, proof bundle assembly.
//!
//! Text/PII scanning reuses [`scan_text_for_leaks`]; this module adds bounded
//! DOCX, XLSX, PDF and archive inspection, merged masking and sealed bundles.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

/// Re-exported leak gate options, report, finding types and detectors.
pub use crate::leak_detectors::*;
/// Re-exported text, PII and local-path scanner.
pub use crate::leak_text_scan::scan_text_for_leaks;

use crate::proof_bundle::{
    assemble_proof_bundle, export_masked_view, mask_value, MaskingPolicy, ProofAttachment,
    ProofBundle,
};
use diff_core::ContentRevision;
use diff_formats::archive::{scan_archive_members, ArchiveLimits, ScannedArchiveMember};
use diff_formats::document::{
    extract_doc_parts, extract_docx_parts, extract_pptx_parts, is_legacy_doc_package,
    try_extract_pdf_pages_with_hybrid_ocr, DocumentCoverage, DocumentExtractError,
    DocumentExtractLimits,
};
use diff_formats::xlsx::{read_workbook, Cell, CellValue, Workbook, XlsxLimits, XlsxSide};
use quick_xml::events::{BytesStart, Event};
use quick_xml::{Reader as XmlReader, Writer as XmlWriter, XmlVersion};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::{Cursor, Read, Write};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

const RULE_VERSION: &str = "outbound-leak-gate/1";
const KEEP_ELEMENTS: [&str; 6] = ["comment", "ins", "del", "delText", "sheet", "Relationship"];
const MAX_OUTBOUND_DIR_FILES: usize = 3_000;
const MAX_OUTBOUND_SCAN_FILE_BYTES: u64 = 32 * 1024 * 1024;
const OUTBOUND_SKIP_DIRS: [&str; 14] = [
    "target",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "intermediate",
    "deriveddatacache",
    "offline-cache",
    ".git",
    ".next",
    ".turbo",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
];

/// Returns `true` when any normal component of `path` matches `_clean_export`
/// or `sanitized_exports` case-insensitively.
pub fn is_sanitized_export_path(path: &Path) -> bool {
    path.components().any(|component| match component {
        std::path::Component::Normal(segment) => {
            let segment = segment.to_string_lossy();
            segment.eq_ignore_ascii_case("_clean_export")
                || segment.eq_ignore_ascii_case("sanitized_exports")
        }
        _ => false,
    })
}

fn is_outbound_skip_dir(name: &str) -> bool {
    OUTBOUND_SKIP_DIRS
        .iter()
        .any(|skip| skip.eq_ignore_ascii_case(name))
}

#[cfg(windows)]
fn is_reparse_point(path: &Path) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    std::fs::symlink_metadata(path)
        .map(|meta| (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
        .unwrap_or(false)
}

#[cfg(not(windows))]
fn is_reparse_point(_path: &Path) -> bool {
    false
}

/// Scan a single file or recursively walk a directory for outbound leaks.
///
/// Directory entries are visited in sorted logical-path order; findings and
/// proof attachments are combined into one sealed report. Heavy build/cache
/// directories and symlinks/junctions are pruned, and directory traversal is
/// capped at [`MAX_OUTBOUND_DIR_FILES`] regular files.
///
/// # Errors
///
/// Returns an error string when the target cannot be inspected or read.
pub fn scan_outbound_path(
    path: &Path,
    opts: &OutboundGateOptions,
) -> Result<OutboundGateReport, String> {
    let metadata = std::fs::metadata(path)
        .map_err(|error| format!("failed to inspect {}: {error}", path.display()))?;
    let target = strip_verbatim_prefix(&path.to_string_lossy());
    let mut scanner = Scanner::new(opts);
    if metadata.is_dir() {
        let mut files: Vec<(PathBuf, String)> = Vec::new();
        let mut skipped = 0usize;
        let mut capped = false;
        collect_files(path, path, &mut files, &mut skipped, &mut capped)?;
        let file_budget = (opts.archive_limits.max_uncompressed_bytes as u64)
            .clamp(1, MAX_OUTBOUND_SCAN_FILE_BYTES);
        for (absolute, logical) in files {
            scanner.collect_markers(&logical);
            let file_meta = std::fs::symlink_metadata(&absolute)
                .map_err(|error| format!("failed to inspect {}: {error}", absolute.display()))?;
            if file_meta.file_type().is_symlink() || !file_meta.file_type().is_file() {
                skipped += 1;
                continue;
            }
            if file_meta.len() > file_budget {
                scanner.uncovered(logical, "file size limit");
                continue;
            }
            let file = std::fs::File::open(&absolute)
                .map_err(|error| format!("failed to open {}: {error}", absolute.display()))?;
            let mut bytes = Vec::with_capacity((file_meta.len() as usize).min(64 * 1024));
            file.take(file_budget.saturating_add(1))
                .read_to_end(&mut bytes)
                .map_err(|error| format!("failed to read {}: {error}", absolute.display()))?;
            if bytes.len() as u64 > file_budget {
                scanner.uncovered(logical, "file size limit");
                continue;
            }
            scanner.scan_file(&logical, &bytes);
        }
        if skipped > 0 {
            scanner.error(format!("skipped {skipped} non-regular directory entries"));
        }
        if capped {
            scanner.error(format!(
                "directory scan capped at {MAX_OUTBOUND_DIR_FILES} files"
            ));
        }
    } else if metadata.is_file() {
        if metadata.len() > MAX_OUTBOUND_SCAN_FILE_BYTES {
            scanner.uncovered(target.clone(), "file size limit");
        } else {
            let file = std::fs::File::open(path)
                .map_err(|error| format!("failed to open {}: {error}", path.display()))?;
            let mut bytes = Vec::with_capacity((metadata.len() as usize).min(64 * 1024));
            file.take(MAX_OUTBOUND_SCAN_FILE_BYTES.saturating_add(1))
                .read_to_end(&mut bytes)
                .map_err(|error| format!("failed to read {}: {error}", path.display()))?;
            if bytes.len() as u64 > MAX_OUTBOUND_SCAN_FILE_BYTES {
                scanner.uncovered(target.clone(), "file size limit");
            } else {
                scanner.scan_root_file(&target, &bytes);
            }
        }
    } else {
        return Err(format!("unsupported path type: {}", path.display()));
    }
    Ok(scanner.finish(&target))
}

/// Scan in-memory bytes under `logical_path` for outbound leaks.
pub fn scan_outbound_bytes(
    logical_path: &str,
    bytes: &[u8],
    opts: &OutboundGateOptions,
) -> OutboundGateReport {
    let mut scanner = Scanner::new(opts);
    scanner.scan_root_file(logical_path, bytes);
    scanner.finish(logical_path)
}

fn collect_files(
    root: &Path,
    dir: &Path,
    files: &mut Vec<(PathBuf, String)>,
    skipped: &mut usize,
    capped: &mut bool,
) -> Result<(), String> {
    let remaining = MAX_OUTBOUND_DIR_FILES.saturating_sub(files.len());
    if remaining == 0 {
        *capped = true;
        return Ok(());
    }
    let read_dir = std::fs::read_dir(dir)
        .map_err(|error| format!("failed to read directory {}: {error}", dir.display()))?;
    let mut entries: Vec<(std::ffi::OsString, std::fs::FileType, PathBuf)> = Vec::new();
    let mut dir_file_count = 0usize;
    let mut dir_subdir_count = 0usize;
    let entry_file_limit = remaining.saturating_add(1);
    let entry_subdir_limit = MAX_OUTBOUND_DIR_FILES.saturating_add(1);
    for entry in read_dir {
        if dir_file_count >= entry_file_limit || dir_subdir_count >= entry_subdir_limit {
            *capped = true;
            break;
        }
        let entry = entry.map_err(|error| format!("failed to read directory entry: {error}"))?;
        let file_type = entry
            .file_type()
            .map_err(|error| format!("failed to stat directory entry: {error}"))?;
        let path = entry.path();
        if file_type.is_symlink() {
            *skipped += 1;
            continue;
        }
        if file_type.is_dir() {
            let file_name = entry.file_name();
            if is_outbound_skip_dir(&file_name.to_string_lossy()) {
                continue;
            }
            if is_reparse_point(&path) {
                *skipped += 1;
                continue;
            }
            dir_subdir_count += 1;
            entries.push((file_name, file_type, path));
        } else if file_type.is_file() {
            dir_file_count += 1;
            entries.push((entry.file_name(), file_type, path));
        } else {
            *skipped += 1;
        }
    }
    entries.sort_by(|(a, _, _), (b, _, _)| a.cmp(b));
    for (_file_name, file_type, path) in entries {
        if files.len() >= MAX_OUTBOUND_DIR_FILES {
            *capped = true;
            return Ok(());
        }
        if file_type.is_dir() {
            collect_files(root, &path, files, skipped, capped)?;
            if *capped && files.len() >= MAX_OUTBOUND_DIR_FILES {
                return Ok(());
            }
        } else if file_type.is_file() {
            let relative = path.strip_prefix(root).unwrap_or(path.as_path());
            let logical = relative
                .components()
                .map(|component| component.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<String>>()
                .join("/");
            files.push((path, logical));
        }
    }
    Ok(())
}

struct Scanner<'a> {
    opts: &'a OutboundGateOptions,
    findings: Vec<OutboundLeakFinding>,
    raw_secrets: Vec<String>,
    coverage_incomplete: bool,
    scanned_items: usize,
    errors: Vec<String>,
    file_digests: Vec<(String, ContentRevision)>,
    locators: Vec<String>,
    root_digest: Option<ContentRevision>,
}

impl<'a> Scanner<'a> {
    fn new(opts: &'a OutboundGateOptions) -> Self {
        Self {
            opts,
            findings: Vec::new(),
            raw_secrets: Vec::new(),
            coverage_incomplete: false,
            scanned_items: 0,
            errors: Vec::new(),
            file_digests: Vec::new(),
            locators: Vec::new(),
            root_digest: None,
        }
    }
    fn record_file(&mut self, logical: &str, revision: ContentRevision) {
        self.file_digests.push((logical.to_string(), revision));
        self.locators.push(logical.to_string());
    }
    fn scan_root_file(&mut self, logical: &str, bytes: &[u8]) {
        let revision = ContentRevision::of_bytes(bytes);
        self.root_digest = Some(revision.clone());
        self.record_file(logical, revision);
        self.scan_payload(logical, bytes, 0);
    }
    fn scan_file(&mut self, logical: &str, bytes: &[u8]) {
        let revision = ContentRevision::of_bytes(bytes);
        self.record_file(logical, revision);
        self.scan_payload(logical, bytes, 0);
    }
    fn error(&mut self, message: String) {
        self.errors.push(message);
        self.coverage_incomplete = true;
    }
    fn collect_markers(&mut self, text: &str) {
        let _ = scan_text_for_leaks("leak-gate/internal", text, &mut self.raw_secrets);
    }
    fn scan_text(&mut self, location: &str, text: &str) {
        self.scanned_items += 1;
        let found = scan_text_for_leaks(location, text, &mut self.raw_secrets);
        self.findings.extend(found);
    }
    fn emit(
        &mut self,
        category: LeakCategory,
        severity: LeakSeverity,
        location: String,
        masked_excerpt: String,
    ) {
        let location =
            crate::agent_context_guard::redact_host_paths(&strip_verbatim_prefix(&location));
        let rule_id = rule_id(&category).to_string();
        self.findings.push(OutboundLeakFinding {
            category,
            severity,
            location,
            masked_excerpt,
            rule_id,
        });
    }
    fn uncovered(&mut self, location: String, detail: &str) {
        self.coverage_incomplete = true;
        let excerpt = format!("archive coverage incomplete: {detail}");
        self.emit(
            LeakCategory::UncoveredArchiveBudget,
            LeakSeverity::High,
            location,
            excerpt,
        );
    }
    fn container_members(&mut self, logical: &str, bytes: &[u8]) -> Vec<ScannedArchiveMember> {
        self.scanned_items += 1;
        let scan = scan_archive_members(bytes, &self.opts.archive_limits);
        if !scan.parse_ok || scan.budget_exceeded {
            let detail = if scan.parse_ok {
                "budget limit"
            } else {
                "parse failed"
            };
            self.uncovered(logical.to_string(), detail);
        }
        scan.members
    }
    fn scan_payload(&mut self, logical: &str, bytes: &[u8], depth: usize) {
        let lower = logical.to_ascii_lowercase();
        if lower.ends_with(".docx") {
            self.scan_docx(logical, bytes);
            return;
        }
        if lower.ends_with(".xlsx") || lower.ends_with(".xlsm") {
            self.scan_xlsx(logical, bytes);
            return;
        }
        if lower.ends_with(".pptx") || lower.ends_with(".pptm") {
            self.scan_pptx(logical, bytes);
            return;
        }
        if lower.ends_with(".pdf") {
            self.scan_pdf(logical, bytes);
            return;
        }
        if lower.ends_with(".doc") || is_legacy_doc_package(bytes) {
            self.scan_doc(logical, bytes);
            return;
        }
        if lower.ends_with(".zip")
            || lower.ends_with(".tar")
            || lower.ends_with(".tar.gz")
            || lower.ends_with(".tgz")
        {
            self.scan_archive(logical, bytes, depth);
            return;
        }
        if is_known_unsupported_binary_ext(&lower)
            || looks_like_binary_magic(bytes)
            || bytes.contains(&0)
        {
            self.scanned_items += 1;
            self.coverage_incomplete = true;
            self.emit(
                LeakCategory::UnsupportedOrUnverifiedFormat,
                LeakSeverity::High,
                logical.to_string(),
                "unsupported or unverified binary format".to_string(),
            );
            self.error(format!(
                "unsupported or unverified format: {}",
                redact_host_paths_in_note(logical)
            ));
            return;
        }
        match std::str::from_utf8(bytes) {
            Ok(text) => self.scan_text(logical, text),
            Err(_) => {
                self.scanned_items += 1;
                self.coverage_incomplete = true;
                self.emit(
                    LeakCategory::UnsupportedOrUnverifiedFormat,
                    LeakSeverity::High,
                    logical.to_string(),
                    "unsupported or unverified non-UTF-8 binary format".to_string(),
                );
                self.error(format!(
                    "unsupported or unverified binary format: {}",
                    redact_host_paths_in_note(logical)
                ));
            }
        }
    }
    fn scan_archive(&mut self, logical: &str, bytes: &[u8], depth: usize) {
        for member in self.container_members(logical, bytes) {
            self.scanned_items += 1;
            self.collect_markers(&member.path);
            let member_logical = format!("{logical}!{}", member.path);
            let Some(payload) = member.bytes else {
                self.coverage_incomplete = true;
                continue;
            };
            if depth >= self.opts.max_nesting_depth {
                self.uncovered(member_logical, "nesting depth limit");
                continue;
            }
            self.scan_payload(&member_logical, &payload, depth + 1);
        }
    }
    fn scan_docx(&mut self, logical: &str, bytes: &[u8]) {
        let members = self.container_members(logical, bytes);
        let mut comments_handled = false;
        for member in &members {
            let Some(payload) = member.bytes.as_deref() else {
                self.coverage_incomplete = true;
                continue;
            };
            self.collect_markers(&member.path);
            let path = member.path.as_str();
            let location = format!("{logical}!{path}");
            if path.eq_ignore_ascii_case("word/comments.xml") {
                comments_handled = true;
                self.scan_docx_comments(&location, payload);
            } else if path.eq_ignore_ascii_case("word/commentsExtended.xml")
                || path.eq_ignore_ascii_case("word/commentsExtensible.xml")
                || path.eq_ignore_ascii_case("word/commentsIds.xml")
                || path.eq_ignore_ascii_case("word/people.xml")
            {
                self.emit(
                    LeakCategory::DocxUncleanedComment,
                    LeakSeverity::High,
                    location.clone(),
                    "uncleaned extended docx comment part".to_string(),
                );
                self.scan_xml_strings(&location, payload);
            } else if path == "word/document.xml" {
                self.scan_docx_document(&location, payload);
            } else if (path.starts_with("docProps/") && path.ends_with(".xml"))
                || ((path.starts_with("_rels/") || path.contains("/_rels/"))
                    && path.ends_with(".rels"))
            {
                self.scan_xml_strings(&location, payload);
            }
        }
        match extract_docx_parts(bytes, &DocumentExtractLimits::default()) {
            Ok(extraction) => {
                for part in extraction.parts {
                    if comments_handled && part.part_name.eq_ignore_ascii_case("word/comments.xml")
                    {
                        continue;
                    }
                    self.collect_markers(&part.part_name);
                    let location = format!("{logical}!{}", part.part_name);
                    self.scan_text(&location, &part.visible_text);
                }
            }
            Err(error) => {
                if matches!(&error, DocumentExtractError::BudgetExceeded(_)) {
                    self.uncovered(logical.to_string(), "docx extraction budget");
                } else {
                    self.error(format!("docx extraction failed: {error}"));
                }
            }
        }
    }
    fn scan_docx_document(&mut self, location: &str, xml: &[u8]) {
        let parsed = guarded(|| scan_xml(xml, false))
            .flatten()
            .map(|scan| revision_tags(&scan.elements));
        let tags = parsed.unwrap_or_else(|| fallback_revision_tags(xml));
        for tag in tags {
            let excerpt = format!("tracked revision element present: {tag}");
            self.emit(
                LeakCategory::DocxTrackedRevision,
                LeakSeverity::High,
                format!("{location}#{tag}"),
                excerpt,
            );
        }
    }
    fn scan_docx_comments(&mut self, location: &str, xml: &[u8]) {
        let parsed = guarded(|| scan_xml(xml, false))
            .flatten()
            .map(|scan| scan.comments);
        if let Some(comments) = parsed {
            for (index, (author, text)) in comments.into_iter().enumerate() {
                self.collect_markers(&author);
                let source = if author.is_empty() {
                    text.clone()
                } else {
                    format!("{author}: {text}")
                };
                self.emit(
                    LeakCategory::DocxUncleanedComment,
                    LeakSeverity::High,
                    format!("{location}#comment:{}", index + 1),
                    mask_secret_excerpt(&source),
                );
                let combined = format!("{author}\n{text}");
                self.scan_text(location, &combined);
            }
            return;
        }
        let text = String::from_utf8_lossy(xml);
        self.scan_text(location, &text);
        let commented = ["<w:comment ", "<w:comment>", "<w:comment/"]
            .iter()
            .any(|pattern| text.contains(pattern));
        if commented {
            self.emit(
                LeakCategory::DocxUncleanedComment,
                LeakSeverity::High,
                location.to_string(),
                "unclean comment element present (unparsed)".to_string(),
            );
        }
    }
    fn scan_xml_strings(&mut self, location: &str, raw: &[u8]) {
        let extracted = guarded(|| scan_xml(raw, true))
            .flatten()
            .map(|scan| scan.strings);
        let text = extracted.unwrap_or_else(|| String::from_utf8_lossy(raw).into_owned());
        self.scan_text(location, &text);
    }
    fn scan_xml_text_nodes(&mut self, location: &str, raw: &[u8]) {
        match extract_xml_text_nodes(raw) {
            Ok(text) => self.scan_text(location, &text),
            Err(error) => {
                self.error(format!("xml text scan failed at {location}: {error}"));
                let fallback = String::from_utf8_lossy(raw);
                self.scan_text(location, &fallback);
            }
        }
    }
    fn scan_xlsx(&mut self, logical: &str, bytes: &[u8]) {
        let members = self.container_members(logical, bytes);
        let mut workbook_xml: Option<&[u8]> = None;
        let mut rels_xml: Option<&[u8]> = None;
        let mut has_macro_part = false;
        for member in &members {
            let Some(payload) = member.bytes.as_deref() else {
                self.coverage_incomplete = true;
                continue;
            };
            self.collect_markers(&member.path);
            let path = member.path.as_str();
            let lower = path.to_ascii_lowercase();
            let location = format!("{logical}!{path}");
            if path == "xl/workbook.xml" {
                workbook_xml = Some(payload);
            } else if path == "xl/_rels/workbook.xml.rels" {
                rels_xml = Some(payload);
            } else if is_xlsx_macro_part(path) {
                has_macro_part = true;
                self.coverage_incomplete = true;
                self.emit(
                    LeakCategory::UnsupportedOrUnverifiedFormat,
                    LeakSeverity::High,
                    location,
                    format!(
                        "macro project part present ({path}); executable VBA/macro code is unverified"
                    ),
                );
            } else if path.eq_ignore_ascii_case("xl/sharedStrings.xml") {
                self.scan_xml_text_nodes(&location, payload);
            } else if path.starts_with("xl/externalLinks/") {
                self.emit(
                    LeakCategory::XlsxExternalWorkbookRef,
                    LeakSeverity::High,
                    location.clone(),
                    "external workbook reference part present".to_string(),
                );
                self.scan_xml_strings(&location, payload);
            } else if (lower.starts_with("xl/comments")
                || lower.starts_with("xl/threadedcomments/"))
                && lower.ends_with(".xml")
            {
                let excerpt = extract_xml_text_nodes(payload)
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .map(|s| mask_secret_excerpt(&s))
                    .unwrap_or_else(|| "uncleaned xlsx comment part".to_string());
                self.emit(
                    LeakCategory::XlsxUncleanedComment,
                    LeakSeverity::High,
                    location.clone(),
                    excerpt,
                );
                self.scan_xml_strings(&location, payload);
            } else if lower.starts_with("docprops/") && lower.ends_with(".xml") {
                self.scan_xml_strings(&location, payload);
            } else if (path.starts_with("xl/pivotCache/")
                || path.starts_with("xl/charts/")
                || path.starts_with("xl/drawings/")
                || path.starts_with("xl/customXml/")
                || path.starts_with("customXml/"))
                && lower.ends_with(".xml")
            {
                self.scan_xml_text_nodes(&location, payload);
            }
        }
        if logical.to_ascii_lowercase().ends_with(".xlsm") && !has_macro_part {
            self.coverage_incomplete = true;
            self.emit(
                LeakCategory::UnsupportedOrUnverifiedFormat,
                LeakSeverity::High,
                logical.to_string(),
                "macro-enabled .xlsm workbook is unverified".to_string(),
            );
        }
        if let Some(xml) = workbook_xml {
            self.scan_xlsx_sheets(logical, xml);
            self.scan_xlsx_defined_names(logical, xml);
        }
        if let Some(xml) = rels_xml {
            self.scan_xlsx_rels(logical, xml);
        }
        self.scan_xlsx_cells(logical, bytes);
    }
    fn scan_xlsx_defined_names(&mut self, logical: &str, xml: &[u8]) {
        let Ok(entries) = collect_defined_names(xml) else {
            return;
        };
        for entry in entries {
            let mut combined = String::new();
            if let Some(name) = &entry.name {
                self.collect_markers(name);
                combined.push_str(name);
                combined.push('\n');
            }
            combined.push_str(&entry.body);
            if !combined.trim().is_empty() {
                let label = entry.name.as_deref().unwrap_or("unnamed");
                self.scan_text(
                    &format!("{logical}!xl/workbook.xml#definedName:{label}"),
                    &combined,
                );
            }
        }
    }
    fn scan_xlsx_sheets(&mut self, logical: &str, xml: &[u8]) {
        let scan = match guarded(|| scan_xml(xml, false)).flatten() {
            Some(scan) => scan,
            None => {
                self.error("xlsx workbook.xml parse failed".to_string());
                return;
            }
        };
        for (name, attrs) in &scan.elements {
            if name != "sheet" {
                continue;
            }
            let sheet_name = attr_of(attrs, "name").unwrap_or_default().to_string();
            self.collect_markers(&sheet_name);
            let state = attr_of(attrs, "state").unwrap_or_default();
            if state == "hidden" || state == "veryHidden" {
                self.emit(
                    LeakCategory::XlsxHiddenSheet,
                    LeakSeverity::High,
                    format!("{logical}!sheet:{sheet_name}"),
                    format!("hidden sheet with state {state}"),
                );
            }
        }
    }
    fn scan_xlsx_rels(&mut self, logical: &str, xml: &[u8]) {
        let scan = match guarded(|| scan_xml(xml, false)).flatten() {
            Some(scan) => scan,
            None => {
                self.error("xlsx workbook rels parse failed".to_string());
                return;
            }
        };
        let location = format!("{logical}!xl/_rels/workbook.xml.rels");
        for (name, attrs) in &scan.elements {
            if name != "Relationship" {
                continue;
            }
            let rtype = attr_of(attrs, "Type").unwrap_or_default();
            let target = attr_of(attrs, "Target").unwrap_or_default().to_string();
            let external = rtype.to_ascii_lowercase().contains("externallink")
                || looks_like_external_xlsx_target(&target);
            if !external {
                continue;
            }
            self.collect_markers(&target);
            let excerpt = format!(
                "external workbook reference: {}",
                mask_secret_excerpt(&target)
            );
            self.emit(
                LeakCategory::XlsxExternalWorkbookRef,
                LeakSeverity::High,
                location.clone(),
                excerpt,
            );
            self.scan_text(&location, &target);
        }
    }
    fn scan_xlsx_cells(&mut self, logical: &str, bytes: &[u8]) {
        let workbook = match read_xlsx(bytes) {
            Ok(workbook) => workbook,
            Err(error) => {
                self.uncovered(logical.to_string(), "workbook parse failed");
                self.error(format!("xlsx workbook read failed: {error}"));
                return;
            }
        };
        let baseline = match &self.opts.baseline_xlsx_bytes {
            Some(base_bytes) => match read_xlsx(base_bytes) {
                Ok(workbook) => Some(workbook),
                Err(error) => {
                    self.uncovered(logical.to_string(), "baseline workbook parse failed");
                    self.error(format!("baseline xlsx read failed: {error}"));
                    None
                }
            },
            None => None,
        };
        for sheet in &workbook.sheets {
            self.collect_markers(&sheet.name);
            for cell in &sheet.cells {
                let location = format!("{logical}!sheet:{}!cell:{}", sheet.name, cell.reference);
                match cell.display_value() {
                    Some(text) => self.scan_text(&location, &text),
                    None => self.scanned_items += 1,
                }
            }
        }
        if let Some(baseline) = baseline {
            self.report_formulas(logical, &baseline, &workbook);
        }
    }
    fn report_formulas(&mut self, logical: &str, baseline: &Workbook, current: &Workbook) {
        for base_sheet in &baseline.sheets {
            let current_sheet = current
                .sheets
                .iter()
                .find(|s| s.name == base_sheet.name)
                .or_else(|| {
                    let wanted = normalized_sheet_name(&base_sheet.name);
                    current
                        .sheets
                        .iter()
                        .find(|s| normalized_sheet_name(&s.name) == wanted)
                });
            let Some(current_sheet) = current_sheet else {
                continue;
            };
            let cells: HashMap<(usize, usize), &Cell> = current_sheet
                .cells
                .iter()
                .map(|cell| ((cell.row, cell.col), cell))
                .collect();
            for base_cell in &base_sheet.cells {
                if !matches!(&base_cell.value, CellValue::Formula { .. }) {
                    continue;
                }
                let Some(cell) = cells.get(&(base_cell.row, base_cell.col)) else {
                    continue;
                };
                let static_now = matches!(
                    &cell.value,
                    CellValue::Number { .. }
                        | CellValue::InlineStr { .. }
                        | CellValue::SharedString { .. }
                        | CellValue::Bool { .. }
                );
                if !static_now {
                    continue;
                }
                let sheet_name = base_sheet.name.as_str();
                let reference = base_cell.reference.as_str();
                let excerpt = format!("formula overwritten cleanly at {sheet_name}!{reference}");
                self.emit(
                    LeakCategory::XlsxFormulaOverwritten,
                    LeakSeverity::Critical,
                    format!("{logical}!sheet:{sheet_name}!cell:{reference}"),
                    excerpt,
                );
            }
        }
    }
    fn scan_pdf(&mut self, logical: &str, bytes: &[u8]) {
        self.scanned_items += 1;
        let ocr_cfg = self.opts.to_ocr_config();
        match try_extract_pdf_pages_with_hybrid_ocr(
            bytes,
            &DocumentExtractLimits::default(),
            &ocr_cfg,
        ) {
            Err(error) => {
                let safe = redact_host_paths_in_note(&error.to_string());
                self.coverage_incomplete = true;
                self.emit(
                    LeakCategory::UnsupportedOrUnverifiedFormat,
                    LeakSeverity::High,
                    logical.to_string(),
                    format!("pdf extraction failed: {safe}"),
                );
                self.error(format!("pdf extraction failed: {safe}"));
            }
            Ok(pages) => {
                if pages.is_empty() {
                    self.coverage_incomplete = true;
                    self.emit(
                        LeakCategory::UnsupportedOrUnverifiedFormat,
                        LeakSeverity::High,
                        logical.to_string(),
                        "pdf extraction produced no pages".to_string(),
                    );
                    self.error(format!(
                        "{}: pdf extraction produced no pages",
                        redact_host_paths_in_note(logical)
                    ));
                    return;
                }
                for page in pages {
                    let location = format!("{logical}!{}", page.scope);
                    if !page.text.trim().is_empty() {
                        self.scan_text(&location, &page.text);
                    }
                    if page.undecodable {
                        self.scanned_items += 1;
                        self.coverage_incomplete = true;
                        let msg = match page
                            .diagnostic
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        {
                            Some(d) => format!(
                                "pdf page undecodable: {} ({})",
                                page.scope,
                                redact_host_paths_in_note(d)
                            ),
                            None => format!("pdf page undecodable: {}", page.scope),
                        };
                        self.emit(
                            LeakCategory::UnsupportedOrUnverifiedFormat,
                            LeakSeverity::High,
                            location,
                            msg.clone(),
                        );
                        self.error(msg);
                    }
                }
            }
        }
    }
    fn scan_doc(&mut self, logical: &str, bytes: &[u8]) {
        self.scanned_items += 1;
        match extract_doc_parts(bytes, &DocumentExtractLimits::default()) {
            Ok(extraction) => {
                if extraction.truncated
                    || !matches!(extraction.coverage, DocumentCoverage::Complete)
                {
                    self.coverage_incomplete = true;
                    self.emit(
                        LeakCategory::UnsupportedOrUnverifiedFormat,
                        LeakSeverity::High,
                        logical.to_string(),
                        "legacy .doc extraction coverage incomplete".to_string(),
                    );
                    self.error("legacy .doc extraction coverage incomplete".to_string());
                }
                for part in extraction.parts {
                    self.collect_markers(&part.part_name);
                    let location = format!("{logical}!{}", part.part_name);
                    self.scan_text(&location, &part.visible_text);
                }
            }
            Err(error) => {
                let safe = redact_host_paths_in_note(&error.to_string());
                self.coverage_incomplete = true;
                self.emit(
                    LeakCategory::UnsupportedOrUnverifiedFormat,
                    LeakSeverity::High,
                    logical.to_string(),
                    format!("legacy .doc unreadable: {safe}"),
                );
                self.error(format!("legacy .doc extraction failed: {safe}"));
            }
        }
    }
    fn scan_pptx(&mut self, logical: &str, bytes: &[u8]) {
        let members = self.container_members(logical, bytes);
        let mut has_macro_part = false;
        for member in &members {
            let Some(payload) = member.bytes.as_deref() else {
                self.coverage_incomplete = true;
                continue;
            };
            self.collect_markers(&member.path);
            let path = member.path.as_str();
            let lower = path.to_ascii_lowercase();
            let location = format!("{logical}!{path}");
            if is_pptx_macro_part(path) {
                has_macro_part = true;
                self.coverage_incomplete = true;
                self.emit(
                    LeakCategory::UnsupportedOrUnverifiedFormat,
                    LeakSeverity::High,
                    location,
                    format!(
                        "macro project part present ({path}); executable VBA/macro code is unverified"
                    ),
                );
            } else if (lower.starts_with("docprops/") && lower.ends_with(".xml"))
                || ((lower.starts_with("_rels/") || lower.contains("/_rels/"))
                    && lower.ends_with(".rels"))
                || lower == "ppt/commentauthors.xml"
                || lower == "ppt/authors.xml"
            {
                self.scan_xml_strings(&location, payload);
            }
        }
        if logical.to_ascii_lowercase().ends_with(".pptm") && !has_macro_part {
            self.coverage_incomplete = true;
            self.emit(
                LeakCategory::UnsupportedOrUnverifiedFormat,
                LeakSeverity::High,
                logical.to_string(),
                "macro-enabled .pptm presentation is unverified".to_string(),
            );
        }
        match extract_pptx_parts(bytes, &DocumentExtractLimits::default()) {
            Ok(extraction) => {
                if extraction.truncated
                    || !matches!(extraction.coverage, DocumentCoverage::Complete)
                {
                    self.coverage_incomplete = true;
                    self.error("pptx extraction coverage incomplete".to_string());
                }
                let mut handled_parts: HashSet<String> = HashSet::new();
                for part in extraction.parts {
                    self.collect_markers(&part.part_name);
                    handled_parts.insert(part.part_name.to_ascii_lowercase());
                    let location = format!("{logical}!{}", part.part_name);
                    if is_pptx_notes_part(&part.part_name) {
                        if !part.visible_text.trim().is_empty() {
                            self.emit(
                                LeakCategory::PptxSpeakerNotes,
                                LeakSeverity::High,
                                location.clone(),
                                mask_secret_excerpt(part.visible_text.trim()),
                            );
                            self.scan_text(&location, &part.visible_text);
                        }
                    } else if is_pptx_comment_xml_part(&part.part_name) {
                        let trimmed = part.visible_text.trim();
                        let excerpt = if trimmed.is_empty() {
                            "uncleaned pptx comment part".to_string()
                        } else {
                            mask_secret_excerpt(trimmed)
                        };
                        self.emit(
                            LeakCategory::PptxUncleanedComment,
                            LeakSeverity::High,
                            location.clone(),
                            excerpt,
                        );
                        self.scan_text(&location, &part.visible_text);
                    } else {
                        self.scan_text(&location, &part.visible_text);
                    }
                }
                for member in &members {
                    if handled_parts.contains(&member.path.to_ascii_lowercase()) {
                        continue;
                    }
                    let is_comment = is_pptx_comment_xml_part(&member.path);
                    let is_notes = is_pptx_notes_part(&member.path);
                    if !is_comment && !is_notes {
                        continue;
                    }
                    if let Some(payload) = member.bytes.as_deref() {
                        let location = format!("{logical}!{}", member.path);
                        if is_comment {
                            self.emit(
                                LeakCategory::PptxUncleanedComment,
                                LeakSeverity::High,
                                location.clone(),
                                "uncleaned pptx comment part".to_string(),
                            );
                        } else {
                            let excerpt = extract_xml_text_nodes(payload)
                                .ok()
                                .map(|s| s.trim().to_string())
                                .filter(|s| !s.is_empty())
                                .map(|s| mask_secret_excerpt(&s))
                                .unwrap_or_else(|| "uncleaned pptx speaker notes part".to_string());
                            self.emit(
                                LeakCategory::PptxSpeakerNotes,
                                LeakSeverity::High,
                                location.clone(),
                                excerpt,
                            );
                        }
                        self.scan_xml_strings(&location, payload);
                    }
                }
            }
            Err(error) => {
                let safe = redact_host_paths_in_note(&error.to_string());
                self.coverage_incomplete = true;
                self.emit(
                    LeakCategory::UnsupportedOrUnverifiedFormat,
                    LeakSeverity::High,
                    logical.to_string(),
                    format!("pptx extraction failed: {safe}"),
                );
                self.error(format!("pptx extraction failed: {safe}"));
            }
        }
    }
    fn finish(mut self, target: &str) -> OutboundGateReport {
        let mut markers: Vec<String> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        for marker in self
            .opts
            .masking_policy
            .sensitive_markers
            .iter()
            .chain(self.raw_secrets.iter())
        {
            if !marker.is_empty() && seen.insert(marker.clone()) {
                markers.push(marker.clone());
            }
        }
        let policy = MaskingPolicy {
            sensitive_markers: markers,
            authorized_ref_token: self.opts.masking_policy.authorized_ref_token.clone(),
        };
        let clean_target = strip_verbatim_prefix(target);
        let masked_target = mask_value(&policy, &clean_target);
        for finding in &mut self.findings {
            let clean_location = strip_verbatim_prefix(&finding.location);
            finding.location = mask_value(&policy, &clean_location);
            finding.masked_excerpt = mask_value(&policy, &finding.masked_excerpt);
        }
        let locators: Vec<String> = self
            .locators
            .iter()
            .map(|l| mask_value(&policy, l))
            .collect();
        let errors: Vec<String> = self.errors.iter().map(|e| mask_value(&policy, e)).collect();
        let attachments: Vec<ProofAttachment> = self
            .file_digests
            .iter()
            .enumerate()
            .map(|(index, (path, digest))| ProofAttachment {
                attachment_id: format!("att-{}", index + 1),
                logical_path: mask_value(&policy, path),
                digest: digest.clone(),
                authorized_to_share: false,
            })
            .collect();
        let input_digest = match &self.root_digest {
            Some(revision) => revision.clone(),
            None => ContentRevision::of_bytes(&manifest(&self.file_digests)),
        };
        let coverage_incomplete = self.coverage_incomplete || !self.errors.is_empty();
        let passed = self.findings.is_empty() && !coverage_incomplete && self.errors.is_empty();
        let shareable_target = shareable_location(&masked_target);
        let shareable_findings: Vec<OutboundLeakFinding> = self
            .findings
            .iter()
            .map(|finding| {
                let mut copy = finding.clone();
                copy.location = shareable_location(&finding.location);
                copy.masked_excerpt = redact_host_paths_in_note(&finding.masked_excerpt);
                copy
            })
            .collect();
        let summary_value = serde_json::json!({
            "rule_version": RULE_VERSION,
            "target": &shareable_target,
            "input_digest": input_digest.as_str(),
            "passed": passed,
            "coverage_incomplete": coverage_incomplete,
            "scanned_items": self.scanned_items,
            "findings": &shareable_findings,
        });
        let summary = redact_host_paths_in_note(&mask_value(&policy, &summary_value.to_string()));
        let bundle = ProofBundle {
            engine_revision: format!("diff-sdk/{}", env!("CARGO_PKG_VERSION")),
            input_digest,
            rule_version: RULE_VERSION.to_string(),
            effective_rule_digest: ContentRevision::of_bytes(RULE_VERSION.as_bytes()),
            left_locators: locators,
            right_locators: Vec::new(),
            coverage_complete: !coverage_incomplete,
            errors,
            attachments,
            shareable_redacted_summary: summary,
            recomputable_origin_refs: Vec::new(),
            bundle_integrity_digest: ContentRevision(String::new()),
        };
        let sealed = assemble_proof_bundle(&bundle);
        let masked_bundle_view = export_masked_view(&policy, &sealed);
        OutboundGateReport {
            target: masked_target,
            passed,
            coverage_incomplete,
            scanned_items: self.scanned_items,
            findings: self.findings,
            proof_bundle: sealed,
            masked_bundle_view,
        }
    }
}

fn rule_id(category: &LeakCategory) -> &'static str {
    match category {
        LeakCategory::DocxUncleanedComment => "leak.docx.uncleaned_comment",
        LeakCategory::DocxTrackedRevision => "leak.docx.tracked_revision",
        LeakCategory::XlsxUncleanedComment => "leak.xlsx.uncleaned_comment",
        LeakCategory::PptxSpeakerNotes => "leak.pptx.speaker_notes",
        LeakCategory::PptxUncleanedComment => "leak.pptx.uncleaned_comment",
        LeakCategory::UnsupportedOrUnverifiedFormat => "leak.format.unsupported_or_unverified",
        LeakCategory::XlsxHiddenSheet => "leak.xlsx.hidden_sheet",
        LeakCategory::XlsxExternalWorkbookRef => "leak.xlsx.external_workbook_ref",
        LeakCategory::XlsxFormulaOverwritten => "leak.xlsx.formula_overwritten",
        LeakCategory::UncoveredArchiveBudget => "leak.archive.uncovered_budget",
        _ => "leak.container",
    }
}

fn read_xlsx(bytes: &[u8]) -> Result<Workbook, String> {
    read_workbook(bytes, &XlsxLimits::default(), XlsxSide::Left).map_err(|e| e.to_string())
}

fn manifest(files: &[(String, ContentRevision)]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    for (path, revision) in files {
        out.extend_from_slice(path.as_bytes());
        out.push(b'\n');
        out.extend_from_slice(revision.as_str().as_bytes());
        out.push(b'\n');
    }
    out
}

fn guarded<T>(f: impl FnOnce() -> T) -> Option<T> {
    catch_unwind(AssertUnwindSafe(f)).ok()
}

fn local_name(name: &str) -> &str {
    name.rsplit(':').next().unwrap_or(name)
}

#[derive(Default)]
struct XmlScan {
    elements: Vec<(String, Vec<(String, String)>)>,
    comments: Vec<(String, String)>,
    strings: String,
}

fn describe(event: &BytesStart<'_>) -> (String, Vec<(String, String)>) {
    let attrs = event
        .attributes()
        .filter_map(|result| {
            let attr = result.ok()?;
            let key = local_name(attr.key.as_ref()).to_string();
            let value = attr
                .normalized_value(XmlVersion::Implicit1_0)
                .ok()?
                .into_owned();
            Some((key, value))
        })
        .collect();
    (local_name(event.name().as_ref()).to_string(), attrs)
}

fn attr_of<'a>(attrs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|(key, _)| key.as_str() == name)
        .map(|(_, value)| value.as_str())
}

fn record_open(name: &str, attrs: &[(String, String)], scan: &mut XmlScan, with_strings: bool) {
    if KEEP_ELEMENTS.contains(&name) {
        scan.elements.push((name.to_string(), attrs.to_vec()));
    }
    if with_strings {
        for (_, value) in attrs {
            scan.strings.push_str(value);
            scan.strings.push('\n');
        }
    }
}

fn append_xml_text(
    comment: &mut Option<(String, String)>,
    scan: &mut XmlScan,
    text: &str,
    with_strings: bool,
) {
    if let Some((_, body)) = comment.as_mut() {
        body.push_str(text);
    }
    if with_strings {
        scan.strings.push_str(text);
        scan.strings.push('\n');
    }
}

fn scan_xml(xml: &[u8], with_strings: bool) -> Option<XmlScan> {
    let text = std::str::from_utf8(xml).ok()?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut reader = XmlReader::from_str(text);
    let mut scan = XmlScan::default();
    let mut comment: Option<(String, String)> = None;
    loop {
        match reader.read_event() {
            Ok(Event::Eof) => break,
            Ok(Event::Start(e)) => {
                let (name, attrs) = describe(&e);
                record_open(&name, &attrs, &mut scan, with_strings);
                if name == "comment" {
                    let author = attr_of(&attrs, "author").unwrap_or_default().to_string();
                    comment = Some((author, String::new()));
                }
            }
            Ok(Event::Empty(e)) => {
                let (name, attrs) = describe(&e);
                record_open(&name, &attrs, &mut scan, with_strings);
                if name == "comment" {
                    let author = attr_of(&attrs, "author").unwrap_or_default().to_string();
                    scan.comments.push((author, String::new()));
                }
            }
            Ok(Event::Text(t)) => {
                append_xml_text(&mut comment, &mut scan, &t.xml10_content(), with_strings)
            }
            Ok(Event::CData(t)) => {
                append_xml_text(&mut comment, &mut scan, &t.xml10_content(), with_strings)
            }
            Ok(Event::GeneralRef(r)) => {
                if let Ok(Some(ch)) = r.resolve_char_ref() {
                    let mut buffer = [0u8; 4];
                    let piece = ch.encode_utf8(&mut buffer);
                    append_xml_text(&mut comment, &mut scan, piece, with_strings);
                }
            }
            Ok(Event::End(e)) => {
                if local_name(e.name().as_ref()) == "comment" {
                    if let Some(entry) = comment.take() {
                        scan.comments.push(entry);
                    }
                }
            }
            Err(_) => return None,
            _ => {}
        }
    }
    Some(scan)
}

fn revision_tags(elements: &[(String, Vec<(String, String)>)]) -> Vec<String> {
    let mut tags: Vec<String> = Vec::new();
    for (name, _) in elements {
        if matches!(name.as_str(), "ins" | "del" | "delText") {
            let tag = format!("w:{name}");
            if !tags.contains(&tag) {
                tags.push(tag);
            }
        }
    }
    tags
}

fn fallback_revision_tags(raw: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(raw);
    ["w:ins", "w:del", "w:delText"]
        .iter()
        .filter(|tag| text.contains(&format!("<{tag}")))
        .map(|tag| (*tag).to_string())
        .collect()
}

fn looks_like_external_xlsx_target(target: &str) -> bool {
    let lower = target.to_ascii_lowercase();
    let external = lower.contains("externallink")
        || lower.starts_with("file:")
        || lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("/users/")
        || lower.starts_with("/home/")
        || target.starts_with("\\\\")
        || target.starts_with("../")
        || target.starts_with("..\\");
    let bytes = target.as_bytes();
    external || (bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
}

fn normalized_sheet_name(name: &str) -> String {
    name.split_whitespace().collect::<Vec<_>>().join(" ")
}

// ---------------------------------------------------------------------------
// Sanitized clean-package OOXML exporter
// ---------------------------------------------------------------------------

/// Returns `true` for serde default fields that default to enabled.
fn default_true() -> bool {
    true
}

/// Disposition of the original source file when handling outbound risk items.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum OriginalDisposition {
    /// Keep the original source file untouched on disk. Retaining the original
    /// NEVER implies allowing hidden content into outbound exports.
    #[default]
    RetainOriginal,
    /// Allow modifying the original source file through a dedicated writeback flow.
    ModifyOriginal,
}

/// Outbound policy governing hidden content (comments, revisions, hidden sheets, speaker notes).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum HiddenContentOutboundPolicy {
    /// Strip all hidden content unconditionally (default, Dead Law 5).
    #[default]
    StripAll,
    /// Allow retaining specific hidden-content categories ONLY when high-risk
    /// confirmation is explicitly set to `true` with a non-empty reason.
    AllowWithExplicitConfirmation {
        /// Must be `true` to activate the high-risk override.
        confirmed_high_risk: bool,
        /// Non-empty human-readable justification for retaining hidden content.
        reason: String,
        /// Specific leak categories exempted from stripping.
        allowed_categories: Vec<LeakCategory>,
    },
}

/// Options controlling clean-package OOXML sanitization for `.docx`, `.xlsx`,
/// `.xlsm`, and `.pptx`/`.pptm` containers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OoxmlSanitizeOptions {
    /// Remove Word comments (comment parts, relationships, content-type
    /// overrides and inline comment markers) and Excel comments/threaded
    /// comments.
    #[serde(default = "default_true")]
    pub strip_comments: bool,
    /// Accept tracked revisions in WordprocessingML story parts: drop deleted
    /// and moved-from content and unwrap inserted/moved-to content.
    #[serde(default = "default_true")]
    pub accept_tracked_revisions: bool,
    /// Remove hidden and very-hidden worksheets from Excel workbooks.
    #[serde(default = "default_true")]
    pub strip_hidden_sheets: bool,
    /// Remove Excel external workbook links and external relationships.
    #[serde(default = "default_true")]
    pub strip_external_links: bool,
    /// Remove core, extended and custom document property parts.
    #[serde(default = "default_true")]
    pub strip_document_properties: bool,
    /// Remove PowerPoint speaker notes parts and relationships.
    #[serde(default = "default_true")]
    pub strip_speaker_notes: bool,
    /// Deflate rebuilt ZIP members; when `false`, members are stored.
    #[serde(default = "default_true")]
    pub deflate_output: bool,
    /// Bounds enforced while reading the source archive and its members.
    #[serde(default)]
    pub archive_limits: ArchiveLimits,
    /// Disposition of the original source file.
    #[serde(default)]
    pub original_disposition: OriginalDisposition,
    /// Policy governing hidden-content retention outbound.
    #[serde(default)]
    pub hidden_content_policy: HiddenContentOutboundPolicy,
}

impl Default for OoxmlSanitizeOptions {
    fn default() -> Self {
        Self {
            strip_comments: true,
            accept_tracked_revisions: true,
            strip_hidden_sheets: true,
            strip_external_links: true,
            strip_document_properties: true,
            strip_speaker_notes: true,
            deflate_output: true,
            archive_limits: ArchiveLimits::default(),
            original_disposition: OriginalDisposition::default(),
            hidden_content_policy: HiddenContentOutboundPolicy::default(),
        }
    }
}

/// Receipt describing what a clean-package OOXML sanitization pass removed and
/// the outbound leak-gate verification result for the rebuilt bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizedOoxmlReceipt {
    /// Detected source container format: `"docx"`, `"xlsx"`, `"xlsm"`, `"pptx"`, or `"pptm"`.
    pub source_format: String,
    /// Content digest of the original input bytes.
    pub source_digest: String,
    /// Content digest of the rebuilt sanitized bytes.
    pub sanitized_digest: String,
    /// ZIP members omitted from the rebuilt container.
    pub removed_parts: Vec<String>,
    /// Number of DOCX comment marker elements removed from story parts.
    pub stripped_comment_elements: usize,
    /// Number of tracked revision tags removed or unwrapped.
    pub stripped_tracked_revisions: usize,
    /// Names of hidden worksheets removed from the workbook.
    pub stripped_hidden_sheets: Vec<String>,
    /// External relationship targets removed from the package.
    pub stripped_external_links: Vec<String>,
    /// Number of dangling `<externalReference>` elements removed from `xl/workbook.xml`.
    pub stripped_external_ref_elements: usize,
    /// Number of `<definedName>` `localSheetId` attributes reindexed after sheet removal.
    pub reindexed_defined_names: usize,
    /// Number of unreferenced `<si>` entries removed from `xl/sharedStrings.xml`.
    pub stripped_shared_strings: usize,
    /// Number of unreferenced `<si>` entries still present in `xl/sharedStrings.xml` after sanitization.
    pub unreferenced_shared_strings: usize,
    /// Baked formula cell coordinates (`Sheet!Cell`) whose source formula had no cached value.
    pub uncached_baked_cells: Vec<String>,
    /// Baked formula cell coordinates (`Sheet!Cell`) whose cached Excel error (`#REF!`, `#NAME?`, etc.) was cleared.
    pub error_baked_cells: Vec<String>,
    /// Whether the package contains executable macro parts (such as `xl/vbaProject.bin`).
    pub contains_macros: bool,
    /// Detected macro member paths inside the package.
    pub macro_parts: Vec<String>,
    /// Explicit warning details covering incomplete verification, macros, uncached/error baked cells, or residual findings.
    pub warnings: Vec<String>,
    /// Document property parts removed from the package.
    pub stripped_metadata_parts: Vec<String>,
    /// Number of PowerPoint speaker notes parts/relationships stripped.
    #[serde(default)]
    pub stripped_speaker_notes: usize,
    /// Whether an explicit high-risk hidden-content override was active for this sanitization.
    #[serde(default)]
    pub hidden_content_override_active: bool,
    /// Outbound leak-gate report produced by scanning the sanitized bytes.
    pub verification_report: OutboundGateReport,
    /// True only when verification passed with complete coverage, zero scan errors, zero macros, and zero unreferenced shared strings.
    pub verification_passed: bool,
}

impl SanitizedOoxmlReceipt {
    /// Returns `true` only when verification passed completely with no
    /// findings, scan errors, incomplete coverage, macros, unreferenced shared
    /// strings, or uncached/error baked cells.
    pub fn is_clean_export(&self) -> bool {
        self.verification_passed
            && self.verification_report.passed
            && !self.verification_report.coverage_incomplete
            && self.verification_report.proof_bundle.coverage_complete
            && self.verification_report.proof_bundle.errors.is_empty()
            && !self.contains_macros
            && self.unreferenced_shared_strings == 0
            && self.uncached_baked_cells.is_empty()
            && self.error_baked_cells.is_empty()
            && !self.hidden_content_override_active
    }

    /// Returns `Ok(())` only when [`Self::is_clean_export`] is `true`;
    /// otherwise returns an error detailing why the export cannot be claimed
    /// clean.
    ///
    /// # Errors
    ///
    /// Returns a human-readable summary of all blocking verification issues or
    /// warnings.
    pub fn ensure_clean_export(&self) -> Result<(), String> {
        if self.is_clean_export() {
            Ok(())
        } else if !self.warnings.is_empty() {
            Err(self.warnings.join("; "))
        } else {
            Err("outbound verification did not pass cleanly".to_string())
        }
    }
}

#[derive(Debug, Clone)]
struct EffectiveSanitizePolicy {
    strip_docx_comments: bool,
    accept_docx_revisions: bool,
    strip_xlsx_hidden_sheets: bool,
    strip_xlsx_comments: bool,
    strip_xlsx_external_links: bool,
    strip_pptx_speaker_notes: bool,
    strip_pptx_comments: bool,
    strip_document_properties: bool,
    override_active: bool,
}

#[derive(Debug, Clone, Copy)]
struct SanitizeFilterFlags {
    strip_comments: bool,
    strip_speaker_notes: bool,
    strip_hidden_sheets: bool,
    strip_external_links: bool,
    strip_document_properties: bool,
}

fn resolve_effective_sanitize_policy(
    opts: &OoxmlSanitizeOptions,
) -> Result<EffectiveSanitizePolicy, String> {
    match &opts.hidden_content_policy {
        HiddenContentOutboundPolicy::StripAll => {
            if !opts.strip_comments
                || !opts.accept_tracked_revisions
                || !opts.strip_hidden_sheets
                || !opts.strip_external_links
                || !opts.strip_speaker_notes
                || !opts.strip_document_properties
            {
                return Err(
                    "cannot disable hidden-content stripping under StripAll policy without explicit high-risk confirmation"
                        .to_string(),
                );
            }
            Ok(EffectiveSanitizePolicy {
                strip_docx_comments: true,
                accept_docx_revisions: true,
                strip_xlsx_hidden_sheets: true,
                strip_xlsx_comments: true,
                strip_xlsx_external_links: true,
                strip_pptx_speaker_notes: true,
                strip_pptx_comments: true,
                strip_document_properties: opts.strip_document_properties,
                override_active: false,
            })
        }
        HiddenContentOutboundPolicy::AllowWithExplicitConfirmation {
            confirmed_high_risk,
            reason,
            allowed_categories,
        } => {
            if !*confirmed_high_risk || reason.trim().is_empty() {
                return Err(
                    "explicit high-risk confirmation with non-empty reason is required to retain hidden content outbound"
                        .to_string(),
                );
            }
            if !opts.strip_comments
                && !allowed_categories.iter().any(|cat| {
                    matches!(
                        cat,
                        LeakCategory::DocxUncleanedComment
                            | LeakCategory::XlsxUncleanedComment
                            | LeakCategory::PptxUncleanedComment
                    )
                })
            {
                return Err(
                    "allowed_categories must include a comment category when strip_comments is disabled"
                        .to_string(),
                );
            }
            if !opts.accept_tracked_revisions
                && !allowed_categories.contains(&LeakCategory::DocxTrackedRevision)
            {
                return Err(
                    "allowed_categories must include DocxTrackedRevision when accept_tracked_revisions is disabled"
                        .to_string(),
                );
            }
            if !opts.strip_hidden_sheets
                && !allowed_categories.contains(&LeakCategory::XlsxHiddenSheet)
            {
                return Err(
                    "allowed_categories must include XlsxHiddenSheet when strip_hidden_sheets is disabled"
                        .to_string(),
                );
            }
            if !opts.strip_external_links
                && !allowed_categories.contains(&LeakCategory::XlsxExternalWorkbookRef)
            {
                return Err(
                    "allowed_categories must include XlsxExternalWorkbookRef when strip_external_links is disabled"
                        .to_string(),
                );
            }
            if !opts.strip_speaker_notes
                && !allowed_categories.contains(&LeakCategory::PptxSpeakerNotes)
            {
                return Err(
                    "allowed_categories must include PptxSpeakerNotes when strip_speaker_notes is disabled"
                        .to_string(),
                );
            }
            if let Some(disallowed) = allowed_categories
                .iter()
                .find(|cat| !cat.is_hidden_content_category())
            {
                return Err(format!(
                    "high-risk hidden-content override cannot exempt credentials, PII, paths, or unverified formats: {}",
                    disallowed.name()
                ));
            }
            Ok(EffectiveSanitizePolicy {
                strip_docx_comments: opts.strip_comments
                    && !allowed_categories.contains(&LeakCategory::DocxUncleanedComment),
                accept_docx_revisions: opts.accept_tracked_revisions
                    && !allowed_categories.contains(&LeakCategory::DocxTrackedRevision),
                strip_xlsx_hidden_sheets: opts.strip_hidden_sheets
                    && !allowed_categories.contains(&LeakCategory::XlsxHiddenSheet),
                strip_xlsx_comments: opts.strip_comments
                    && !allowed_categories.contains(&LeakCategory::XlsxUncleanedComment),
                strip_xlsx_external_links: opts.strip_external_links
                    && !allowed_categories.contains(&LeakCategory::XlsxExternalWorkbookRef),
                strip_pptx_speaker_notes: opts.strip_speaker_notes
                    && !allowed_categories.contains(&LeakCategory::PptxSpeakerNotes),
                strip_pptx_comments: opts.strip_comments
                    && !allowed_categories.contains(&LeakCategory::PptxUncleanedComment),
                strip_document_properties: opts.strip_document_properties,
                override_active: true,
            })
        }
    }
}

/// Sanitize an in-memory `.docx`, `.xlsx`, or `.xlsm` OOXML container into a
/// clean package and verify the rebuilt bytes with the outbound leak gate.
///
/// The container format is detected from the `logical_name` extension or, when
/// the extension is not `.docx`/`.xlsx`/`.xlsm`, from the internal main part
/// (`word/document.xml` or `xl/workbook.xml`).
///
/// # Errors
///
/// Returns an error string when the input is not a readable ZIP container, is
/// not a recognized OOXML package, exceeds the configured archive limits,
/// contains unsafe ZIP member paths or malformed XML, or when every worksheet
/// of an `.xlsx`/`.xlsm` package is hidden.
pub fn sanitize_ooxml_bytes(
    logical_name: &str,
    bytes: &[u8],
    opts: &OoxmlSanitizeOptions,
) -> Result<(Vec<u8>, SanitizedOoxmlReceipt), String> {
    let effective = resolve_effective_sanitize_policy(opts)?;
    let mut members = read_ooxml_members(bytes, &opts.archive_limits)?;
    let format = detect_ooxml_format(logical_name, &members)?;
    let macro_parts = match format {
        OoxmlFormat::Xlsx => detect_xlsx_macro_parts(&members),
        OoxmlFormat::Pptx => detect_pptx_macro_parts(&members),
        OoxmlFormat::Docx => Vec::new(),
    };
    let contains_macros = !macro_parts.is_empty();
    let is_xlsm = matches!(format, OoxmlFormat::Xlsx)
        && (logical_name.to_ascii_lowercase().ends_with(".xlsm") || contains_macros);
    let is_pptm = matches!(format, OoxmlFormat::Pptx)
        && (logical_name.to_ascii_lowercase().ends_with(".pptm") || contains_macros);

    let mut to_remove: BTreeSet<String> = BTreeSet::new();
    let mut stripped_metadata_parts: Vec<String> = Vec::new();
    let mut stripped_hidden_sheets: Vec<String> = Vec::new();
    let mut stripped_sheet_rids: HashSet<String> = HashSet::new();
    let mut stripped_external_links: Vec<String> = Vec::new();
    let mut stripped_external_ref_elements: usize = 0;
    let mut reindexed_defined_names: usize = 0;
    let mut stripped_shared_strings: usize = 0;
    let mut uncached_baked_cells: Vec<String> = Vec::new();
    let mut error_baked_cells: Vec<String> = Vec::new();
    let mut stripped_comment_elements: usize = 0;
    let mut stripped_speaker_notes: usize = 0;
    let mut stripped_tracked_revisions: usize = 0;
    let mut warnings: Vec<String> = Vec::new();

    if effective.strip_document_properties {
        for part in [
            "docProps/core.xml",
            "docProps/app.xml",
            "docProps/custom.xml",
        ] {
            if members.contains_key(part) {
                stripped_metadata_parts.push(part.to_string());
                mark_removed(&mut to_remove, &members, part);
            }
        }
    }

    match format {
        OoxmlFormat::Docx => {
            if effective.strip_docx_comments {
                let comment_parts: Vec<String> = members
                    .keys()
                    .filter(|path| is_docx_comment_part(path))
                    .cloned()
                    .collect();
                for part in comment_parts {
                    mark_removed(&mut to_remove, &members, &part);
                }
            }
            if let Some(raw) = members
                .get("word/settings.xml")
                .cloned()
                .filter(|_| effective.accept_docx_revisions)
            {
                let (rewritten, count) = strip_settings_track_revisions(&raw)?;
                stripped_tracked_revisions += count;
                members.insert("word/settings.xml".to_string(), rewritten);
            }
            if effective.strip_docx_comments || effective.accept_docx_revisions {
                let story_parts: Vec<String> = members
                    .keys()
                    .filter(|path| is_docx_story_part(path))
                    .cloned()
                    .collect();
                for part in story_parts {
                    let Some(mut current) = members.get(&part).cloned() else {
                        continue;
                    };
                    if effective.strip_docx_comments {
                        let (rewritten, count) = strip_docx_comment_markers(&current)?;
                        stripped_comment_elements += count;
                        current = rewritten;
                    }
                    if effective.accept_docx_revisions {
                        let (rewritten, count) = accept_docx_tracked_revisions(&current)?;
                        stripped_tracked_revisions += count;
                        current = rewritten;
                    }
                    members.insert(part, current);
                }
            }
        }
        OoxmlFormat::Xlsx => {
            if effective.strip_xlsx_comments {
                let parts: Vec<String> = members
                    .keys()
                    .filter(|path| is_xlsx_comment_part(path) || is_xlsx_comment_rels_part(path))
                    .cloned()
                    .collect();
                for part in parts {
                    mark_removed(&mut to_remove, &members, &part);
                }
            }
            if effective.strip_xlsx_external_links {
                let parts: Vec<String> = members
                    .keys()
                    .filter(|path| path.starts_with("xl/externalLinks/"))
                    .cloned()
                    .collect();
                for part in parts {
                    mark_removed(&mut to_remove, &members, &part);
                }
            }
            let mut sheet_entries: Vec<SheetEntry> = Vec::new();
            let mut rel_targets: HashMap<String, String> = HashMap::new();
            let mut ws_path_to_old_idx: HashMap<String, usize> = HashMap::new();
            let mut ws_path_to_name: HashMap<String, String> = HashMap::new();
            let mut hidden_sheet_indices: HashSet<usize> = HashSet::new();
            let mut local_sheet_remap: HashMap<usize, usize> = HashMap::new();
            let mut sheet_name_to_idx: HashMap<String, usize> = HashMap::new();
            let mut hidden_sheet_names_lower: HashSet<String> = HashSet::new();

            if let Some(rels_raw) = members.get("xl/_rels/workbook.xml.rels") {
                rel_targets = parse_relationship_targets(rels_raw)?;
            }
            if let Some(workbook_raw) = members.get("xl/workbook.xml").cloned() {
                sheet_entries = inspect_xlsx_sheets_ordered(&workbook_raw)?;
                let mut next_visible_idx = 0usize;
                for (old_idx, sheet) in sheet_entries.iter().enumerate() {
                    sheet_name_to_idx.insert(sheet.name.to_lowercase(), old_idx);
                    if let Some(target) = rel_targets.get(&sheet.rid) {
                        if let Some(resolved) = resolve_rel_target("xl", target) {
                            if !resolved.is_empty() {
                                ws_path_to_old_idx.insert(resolved.clone(), old_idx);
                                ws_path_to_name.insert(resolved, sheet.name.clone());
                            }
                        }
                    }
                    if effective.strip_xlsx_hidden_sheets && sheet.hidden {
                        hidden_sheet_indices.insert(old_idx);
                        hidden_sheet_names_lower.insert(sheet.name.to_lowercase());
                    } else {
                        local_sheet_remap.insert(old_idx, next_visible_idx);
                        next_visible_idx += 1;
                    }
                }
                if effective.strip_xlsx_hidden_sheets && !hidden_sheet_indices.is_empty() {
                    if next_visible_idx == 0 {
                        return Err("cannot sanitize xlsx: all worksheets are hidden".to_string());
                    }
                    if !members.contains_key("xl/_rels/workbook.xml.rels") {
                        return Err(
                            "cannot sanitize xlsx: missing xl/_rels/workbook.xml.rels".to_string()
                        );
                    }
                    for (old_idx, sheet) in sheet_entries.iter().enumerate() {
                        if !hidden_sheet_indices.contains(&old_idx) {
                            continue;
                        }
                        stripped_hidden_sheets.push(sheet.name.clone());
                        if sheet.rid.is_empty() {
                            continue;
                        }
                        stripped_sheet_rids.insert(sheet.rid.clone());
                        let target = rel_targets.get(&sheet.rid).ok_or_else(|| {
                            format!(
                                "cannot sanitize xlsx: hidden sheet `{}` relationship `{}` not found",
                                sheet.name, sheet.rid
                            )
                        })?;
                        let resolved = resolve_rel_target("xl", target).ok_or_else(|| {
                            format!("cannot sanitize xlsx: unsafe hidden sheet target `{target}`")
                        })?;
                        if resolved.is_empty() {
                            return Err(format!(
                                "cannot sanitize xlsx: empty hidden sheet target for `{}`",
                                sheet.name
                            ));
                        }
                        mark_removed(&mut to_remove, &members, &resolved);
                    }
                }
            } else if effective.strip_xlsx_hidden_sheets {
                return Err("cannot sanitize xlsx: missing xl/workbook.xml".to_string());
            }

            if !stripped_hidden_sheets.is_empty() || effective.strip_xlsx_external_links {
                let (removed_external_rids, non_external_rids) =
                    if let Some(rels_raw) = members.get("xl/_rels/workbook.xml.rels") {
                        classify_workbook_rids(rels_raw, &to_remove)?
                    } else {
                        (HashSet::new(), HashSet::new())
                    };
                let mut dep_ctx = FormulaDepContext {
                    sheet_name_to_idx,
                    hidden_sheet_indices: hidden_sheet_indices.clone(),
                    hidden_sheet_names_lower,
                    strip_external_links: effective.strip_xlsx_external_links,
                    all_local_names: HashSet::new(),
                    dropped_local_names: HashSet::new(),
                    dropped_global_names: HashSet::new(),
                };
                if let Some(workbook_raw) = members.get("xl/workbook.xml").cloned() {
                    let defined_entries = collect_defined_names(&workbook_raw)?;
                    for entry in &defined_entries {
                        if let (Some(scope), Some(name)) = (entry.local_sheet_id, &entry.name) {
                            let lower = name.trim().to_lowercase();
                            if !lower.is_empty() {
                                dep_ctx.all_local_names.insert((scope, lower));
                            }
                        }
                    }
                    let mut drop_defined: HashSet<usize> = HashSet::new();
                    loop {
                        let mut changed = false;
                        for (index, entry) in defined_entries.iter().enumerate() {
                            if drop_defined.contains(&index) {
                                continue;
                            }
                            let scope_removed = entry.local_sheet_id.is_some_and(|scope| {
                                hidden_sheet_indices.contains(&scope)
                                    || (!stripped_hidden_sheets.is_empty()
                                        && scope >= sheet_entries.len())
                            });
                            let invalid_local_id =
                                !stripped_hidden_sheets.is_empty() && entry.invalid_local_sheet_id;
                            let body_tainted =
                                dep_ctx.formula_tainted(&entry.body, entry.local_sheet_id);
                            if scope_removed || invalid_local_id || body_tainted {
                                drop_defined.insert(index);
                                if let Some(name) = &entry.name {
                                    let lower = name.trim().to_lowercase();
                                    if !lower.is_empty() {
                                        if let Some(scope) = entry.local_sheet_id {
                                            dep_ctx.dropped_local_names.insert((scope, lower));
                                        } else {
                                            dep_ctx.dropped_global_names.insert(lower);
                                        }
                                    }
                                }
                                changed = true;
                            }
                        }
                        if !changed {
                            break;
                        }
                    }
                    let (surviving_ext_refs, dropped_ext_refs) =
                        if effective.strip_xlsx_external_links {
                            count_workbook_external_refs(
                                &workbook_raw,
                                &removed_external_rids,
                                &non_external_rids,
                            )?
                        } else {
                            (0, 0)
                        };
                    let needs_local_reindex = !stripped_hidden_sheets.is_empty()
                        && defined_entries.iter().enumerate().any(|(idx, entry)| {
                            !drop_defined.contains(&idx)
                                && entry.local_sheet_id.is_some_and(|old_idx| {
                                    local_sheet_remap
                                        .get(&old_idx)
                                        .is_some_and(|&new_idx| new_idx != old_idx)
                                })
                        });
                    if !stripped_hidden_sheets.is_empty()
                        || !drop_defined.is_empty()
                        || needs_local_reindex
                        || dropped_ext_refs > 0
                        || (effective.strip_xlsx_external_links
                            && workbook_has_external_references_wrapper(&workbook_raw)?)
                    {
                        let (rewritten, reindexed, stripped_refs) = rewrite_workbook_xml(
                            &workbook_raw,
                            !stripped_hidden_sheets.is_empty(),
                            &drop_defined,
                            &local_sheet_remap,
                            &removed_external_rids,
                            &non_external_rids,
                            effective.strip_xlsx_external_links,
                            surviving_ext_refs > 0,
                        )?;
                        reindexed_defined_names = reindexed;
                        stripped_external_ref_elements = stripped_refs;
                        members.insert("xl/workbook.xml".to_string(), rewritten);
                    }
                }
                let mut total_baked = 0usize;
                let worksheet_paths: Vec<String> = members
                    .keys()
                    .filter(|path| {
                        path.starts_with("xl/worksheets/")
                            && path.ends_with(".xml")
                            && !to_remove.contains(*path)
                    })
                    .cloned()
                    .collect();
                for ws_path in worksheet_paths {
                    let Some(ws_raw) = members.get(&ws_path).cloned() else {
                        continue;
                    };
                    let current_sheet_idx = ws_path_to_old_idx.get(&ws_path).copied();
                    let sheet_label = ws_path_to_name
                        .get(&ws_path)
                        .cloned()
                        .unwrap_or_else(|| ws_path.clone());
                    let outcome =
                        bake_xlsx_worksheet_formulas(&ws_raw, &dep_ctx, current_sheet_idx)?;
                    if outcome.baked_count > 0 {
                        total_baked += outcome.baked_count;
                        members.insert(ws_path, outcome.bytes);
                    }
                    for cell_ref in outcome.uncached_cells {
                        uncached_baked_cells.push(format!("{sheet_label}!{cell_ref}"));
                    }
                    for cell_ref in outcome.error_cells {
                        error_baked_cells.push(format!("{sheet_label}!{cell_ref}"));
                    }
                }
                if (!stripped_hidden_sheets.is_empty()
                    || !dep_ctx.dropped_local_names.is_empty()
                    || !dep_ctx.dropped_global_names.is_empty()
                    || total_baked > 0)
                    && members.contains_key("xl/calcChain.xml")
                {
                    mark_removed(&mut to_remove, &members, "xl/calcChain.xml");
                }
            }

            if effective.strip_xlsx_hidden_sheets
                && members
                    .keys()
                    .any(|path| path.eq_ignore_ascii_case("xl/sharedStrings.xml"))
            {
                let rebuild = rebuild_xlsx_shared_strings(&mut members, &to_remove)?;
                stripped_shared_strings = rebuild.removed_entries;
            }
        }
        OoxmlFormat::Pptx => {
            if effective.strip_pptx_speaker_notes {
                let parts: Vec<String> = members
                    .keys()
                    .filter(|path| is_pptx_notes_part(path) || is_pptx_notes_rels_part(path))
                    .cloned()
                    .collect();
                for part in parts {
                    if is_pptx_notes_part(&part) {
                        stripped_speaker_notes += 1;
                    }
                    mark_removed(&mut to_remove, &members, &part);
                }
                let presentation_parts: Vec<String> = members
                    .keys()
                    .filter(|path| {
                        path.eq_ignore_ascii_case("ppt/presentation.xml")
                            && !to_remove.contains(path.as_str())
                    })
                    .cloned()
                    .collect();
                for part in presentation_parts {
                    if let Some(raw) = members.get(&part).cloned() {
                        let (rewritten, count) = strip_pptx_notes_master_id_lst(&raw)?;
                        if count > 0 {
                            members.insert(part, rewritten);
                        }
                    }
                }
            }
            if effective.strip_pptx_comments {
                let parts: Vec<String> = members
                    .keys()
                    .filter(|path| is_pptx_comment_part(path) || is_pptx_comment_rels_part(path))
                    .cloned()
                    .collect();
                for part in parts {
                    if is_pptx_comment_part(&part) {
                        stripped_comment_elements += 1;
                    }
                    mark_removed(&mut to_remove, &members, &part);
                }
                let xml_parts: Vec<String> = members
                    .keys()
                    .filter(|path| {
                        !to_remove.contains(path.as_str()) && {
                            let l = path.to_ascii_lowercase();
                            l == "ppt/presentation.xml"
                                || (l.starts_with("ppt/slides/slide") && l.ends_with(".xml"))
                        }
                    })
                    .cloned()
                    .collect();
                for part in xml_parts {
                    if let Some(raw) = members.get(&part).cloned() {
                        let (rewritten, count) = strip_pptx_comment_extensions(&raw)?;
                        if count > 0 {
                            stripped_comment_elements += count;
                            members.insert(part, rewritten);
                        }
                    }
                }
            }
        }
    }

    let filter_flags = SanitizeFilterFlags {
        strip_comments: match format {
            OoxmlFormat::Docx => effective.strip_docx_comments,
            OoxmlFormat::Xlsx => effective.strip_xlsx_comments,
            OoxmlFormat::Pptx => effective.strip_pptx_comments,
        },
        strip_speaker_notes: effective.strip_pptx_speaker_notes,
        strip_hidden_sheets: effective.strip_xlsx_hidden_sheets,
        strip_external_links: effective.strip_xlsx_external_links,
        strip_document_properties: effective.strip_document_properties,
    };

    let mut removed_parts: Vec<String> = Vec::new();
    for path in &to_remove {
        if members.remove(path).is_some() {
            removed_parts.push(path.clone());
        }
    }

    let rels_paths: Vec<String> = members
        .keys()
        .filter(|path| path.ends_with(".rels"))
        .cloned()
        .collect();
    for rels_path in rels_paths {
        let Some(raw) = members.get(&rels_path).cloned() else {
            continue;
        };
        let rewritten = sanitize_rels_xml(
            &rels_path,
            &raw,
            filter_flags,
            format,
            &to_remove,
            &stripped_sheet_rids,
            &mut stripped_external_links,
        )?;
        members.insert(rels_path, rewritten);
    }

    if let Some(raw) = members.get("[Content_Types].xml").cloned() {
        let rewritten = sanitize_content_types_xml(&raw, format, filter_flags, &to_remove)?;
        members.insert("[Content_Types].xml".to_string(), rewritten);
    }

    let (unreferenced_shared_strings, shared_strings_check_error) =
        if matches!(format, OoxmlFormat::Xlsx) {
            match count_unreferenced_shared_strings(&members) {
                Ok(count) => (count, None),
                Err(error) => (0, Some(error)),
            }
        } else {
            (0, None)
        };

    let out_bytes = rebuild_ooxml_zip(&members, opts.deflate_output)?;
    let mut pptx_verify_ok = true;
    if matches!(format, OoxmlFormat::Pptx) {
        match extract_pptx_parts(&out_bytes, &DocumentExtractLimits::default()) {
            Ok(ext) => {
                if effective.strip_pptx_speaker_notes
                    && ext.parts.iter().any(|p| is_pptx_notes_part(&p.part_name))
                {
                    pptx_verify_ok = false;
                    warnings
                        .push("post-sanitization pptx still contains speaker notes".to_string());
                }
                if effective.strip_pptx_comments
                    && ext
                        .parts
                        .iter()
                        .any(|p| is_pptx_comment_xml_part(&p.part_name))
                {
                    pptx_verify_ok = false;
                    warnings
                        .push("post-sanitization pptx still contains comment parts".to_string());
                }
            }
            Err(err) => {
                pptx_verify_ok = false;
                warnings.push(format!(
                    "post-sanitization pptx re-verification failed: {}",
                    redact_host_paths_in_note(&err.to_string())
                ));
            }
        }
    }
    let verification_report =
        scan_outbound_bytes(logical_name, &out_bytes, &OutboundGateOptions::default());
    let has_scan_errors = !verification_report.proof_bundle.errors.is_empty();
    let verification_passed = verification_report.passed
        && !verification_report.coverage_incomplete
        && verification_report.proof_bundle.coverage_complete
        && !has_scan_errors
        && !contains_macros
        && pptx_verify_ok
        && !is_pptm
        && unreferenced_shared_strings == 0
        && shared_strings_check_error.is_none();

    if contains_macros {
        warnings.push(format!(
            "macro parts remain unverified: {}",
            macro_parts.join(", ")
        ));
    }
    if is_pptm && !contains_macros {
        warnings.push("macro-enabled .pptm presentation remains unverified".to_string());
    }
    if effective.override_active {
        warnings.push(
            "explicit high-risk hidden-content override is active; export is not a clean export"
                .to_string(),
        );
    }
    if unreferenced_shared_strings > 0 {
        warnings.push(format!(
            "{unreferenced_shared_strings} unreferenced shared string(s) remain in xl/sharedStrings.xml"
        ));
    }
    if let Some(error) = shared_strings_check_error {
        warnings.push(format!("sharedStrings verification failed: {error}"));
    }
    if !uncached_baked_cells.is_empty() {
        warnings.push(format!(
            "{} baked formula cell(s) had no cached value and were left blank: {}",
            uncached_baked_cells.len(),
            uncached_baked_cells.join(", ")
        ));
    }
    if !error_baked_cells.is_empty() {
        warnings.push(format!(
            "{} baked formula cell(s) had cached Excel error values cleared: {}",
            error_baked_cells.len(),
            error_baked_cells.join(", ")
        ));
    }
    if verification_report.coverage_incomplete
        || !verification_report.proof_bundle.coverage_complete
    {
        warnings.push("post-sanitization verification coverage is incomplete".to_string());
    }
    if has_scan_errors {
        warnings.push(format!(
            "post-sanitization scan errors: {}",
            verification_report.proof_bundle.errors.join("; ")
        ));
    }
    if !verification_report.findings.is_empty() {
        warnings.push(format!(
            "{} residual finding(s) detected by post-sanitization verification",
            verification_report.findings.len()
        ));
    }

    let source_format = if is_xlsm {
        "xlsm".to_string()
    } else if is_pptm {
        "pptm".to_string()
    } else {
        format.as_str().to_string()
    };
    let receipt = SanitizedOoxmlReceipt {
        source_format,
        source_digest: ContentRevision::of_bytes(bytes).as_str().to_string(),
        sanitized_digest: ContentRevision::of_bytes(&out_bytes).as_str().to_string(),
        removed_parts,
        stripped_comment_elements,
        stripped_speaker_notes,
        stripped_tracked_revisions,
        stripped_hidden_sheets,
        stripped_external_links,
        stripped_external_ref_elements,
        reindexed_defined_names,
        stripped_shared_strings,
        unreferenced_shared_strings,
        uncached_baked_cells,
        error_baked_cells,
        contains_macros,
        macro_parts,
        warnings,
        stripped_metadata_parts,
        verification_report,
        verification_passed,
        hidden_content_override_active: effective.override_active,
    };
    Ok((out_bytes, receipt))
}

fn override_export_is_approved(
    receipt: &SanitizedOoxmlReceipt,
    allowed_categories: &[LeakCategory],
) -> bool {
    !receipt.contains_macros
        && receipt.source_format != "pptm"
        && receipt.unreferenced_shared_strings == 0
        && receipt.uncached_baked_cells.is_empty()
        && receipt.error_baked_cells.is_empty()
        && !receipt
            .warnings
            .iter()
            .any(|warning| warning.contains("post-sanitization pptx"))
        && !receipt.verification_report.coverage_incomplete
        && receipt.verification_report.proof_bundle.coverage_complete
        && receipt.verification_report.proof_bundle.errors.is_empty()
        && receipt.verification_report.findings.iter().all(|finding| {
            finding.category.is_hidden_content_category()
                && allowed_categories.contains(&finding.category)
        })
}

fn validate_output_destination_ancestors(output_path: &Path) -> Result<(), (bool, String)> {
    if is_sanitized_export_path(output_path) {
        return Err((
            false,
            "refusing output destination inside _clean_export or sanitized_exports".to_string(),
        ));
    }

    let mut cur = PathBuf::new();
    let mut seen_normal = false;
    for component in output_path.components() {
        cur.push(component.as_os_str());
        if !matches!(component, std::path::Component::Normal(_)) {
            continue;
        }
        seen_normal = true;
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if (meta.file_type().is_symlink() || is_reparse_point(&cur))
                    && !crate::agent_context_guard::is_macos_system_root_symlink(&cur, output_path)
                {
                    return Err((
                        true,
                        "refusing output path with symlink or reparse point in ancestor chain"
                            .to_string(),
                    ));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
            Err(error) => {
                return Err((false, format!("failed to inspect output ancestor: {error}")));
            }
        }
    }
    if !seen_normal {
        return Err((
            false,
            "refusing output destination without a file name".to_string(),
        ));
    }

    match std::fs::symlink_metadata(output_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || is_reparse_point(output_path) {
                return Err((
                    true,
                    "refusing to write through symlink destination".to_string(),
                ));
            }
            if meta.is_dir() {
                return Err((false, "output destination is a directory".to_string()));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err((false, format!("failed to inspect output: {error}")));
        }
    }
    Ok(())
}

fn normalize_compare_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let stripped = raw
        .strip_prefix("\\\\?\\")
        .or_else(|| raw.strip_prefix("//?/"))
        .unwrap_or(&raw);
    let mut normalized = stripped.replace('\\', "/");
    if cfg!(any(windows, target_os = "macos")) {
        normalized = normalized.to_lowercase();
    }
    while normalized.len() > 1 && normalized.ends_with('/') {
        normalized.pop();
    }
    normalized
}

fn paths_refer_to_same_file(input_path: &Path, output_path: &Path) -> bool {
    let canonical_input =
        std::fs::canonicalize(input_path).unwrap_or_else(|_| input_path.to_path_buf());

    let canonical_output = match std::fs::canonicalize(output_path) {
        Ok(path) => path,
        Err(_) => {
            let parent = output_path
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            match (std::fs::canonicalize(parent), output_path.file_name()) {
                (Ok(canonical_parent), Some(file_name)) => canonical_parent.join(file_name),
                _ => output_path.to_path_buf(),
            }
        }
    };

    normalize_compare_path(&canonical_input) == normalize_compare_path(&canonical_output)
}

fn write_staged_and_atomically_replace(
    staged_path: &Path,
    output_path: &Path,
    sanitized: &[u8],
    backup_path: &Path,
    warnings: &mut Vec<String>,
) -> Result<(), String> {
    #[cfg(unix)]
    let staged_file_result = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(staged_path)
    };
    #[cfg(not(unix))]
    let staged_file_result = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(staged_path);

    let staged_file = staged_file_result.map_err(|error| {
        format!(
            "failed to create staged output {}: {error}",
            staged_path.display()
        )
    })?;
    drop(staged_file);

    if let Err(error) = crate::dsvault_container::restrict_owner_only_permissions(staged_path) {
        let _ = std::fs::remove_file(staged_path);
        return Err(format!(
            "failed to restrict staged output permissions {}: {error}",
            staged_path.display()
        ));
    }

    let write_result = (|| -> Result<(), std::io::Error> {
        let mut file = std::fs::OpenOptions::new().write(true).open(staged_path)?;
        file.write_all(sanitized)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(error) = write_result {
        let _ = std::fs::remove_file(staged_path);
        return Err(format!(
            "failed to write staged output {}: {error}",
            staged_path.display()
        ));
    }

    let existing_regular = match std::fs::symlink_metadata(output_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || is_reparse_point(output_path) {
                let _ = std::fs::remove_file(staged_path);
                return Err("refusing to write through symlink destination".to_string());
            }
            if !meta.file_type().is_file() {
                let _ = std::fs::remove_file(staged_path);
                return Err("output destination is not a regular file".to_string());
            }
            true
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => {
            let _ = std::fs::remove_file(staged_path);
            return Err(redact_host_paths_in_note(&format!(
                "failed to inspect output {}: {error}",
                output_path.display()
            )));
        }
    };

    if existing_regular {
        if let Err(error) =
            crate::dsvault_container::copy_file_to_new_restricted_backup(output_path, backup_path)
        {
            let _ = std::fs::remove_file(staged_path);
            return Err(redact_host_paths_in_note(&format!(
                "failed to create restricted backup for {}: {error}",
                output_path.display()
            )));
        }
        if let Err(error) = std::fs::rename(staged_path, output_path) {
            let _ = std::fs::remove_file(staged_path);
            if crate::dsvault_container::secure_wipe_regular_file(backup_path).is_err() {
                let _ = std::fs::remove_file(backup_path);
            }
            return Err(redact_host_paths_in_note(&format!(
                "failed to move staged output into place {}: {error}",
                output_path.display()
            )));
        }
        match crate::dsvault_container::secure_wipe_regular_file(backup_path) {
            Ok(true) => {}
            Ok(false) => {
                if let Err(error) = std::fs::remove_file(backup_path) {
                    warnings.push(redact_host_paths_in_note(&format!(
                        "backup cleanup warning: {error}"
                    )));
                }
            }
            Err(error) => {
                if let Err(remove_error) = std::fs::remove_file(backup_path) {
                    warnings.push(redact_host_paths_in_note(&format!(
                        "backup cleanup warning: {error}; {remove_error}"
                    )));
                }
            }
        }
    } else if let Err(error) = std::fs::rename(staged_path, output_path) {
        let _ = std::fs::remove_file(staged_path);
        return Err(redact_host_paths_in_note(&format!(
            "failed to move staged output into place {}: {error}",
            output_path.display()
        )));
    }

    Ok(())
}

fn parse_sanitize_stage_name(name: &str) -> Option<(bool, u32, u64)> {
    let rest = name.strip_prefix('.')?;
    let (base, suffix) = rest.rsplit_once(".sanitize-")?;
    if base.is_empty() {
        return None;
    }
    let (pid_text, tail) = suffix.split_once('-')?;
    let pid = pid_text.parse::<u32>().ok()?;
    let (seq_text, kind) = tail.split_once('.')?;
    let seq = seq_text.parse::<u64>().ok()?;
    let is_bak = match kind {
        "tmp" => false,
        "bak" => true,
        _ => return None,
    };
    Some((is_bak, pid, seq))
}

/// Reclaim orphaned sanitized-export staging and backup files in `dir` for
/// process IDs that are no longer alive, using a caller-supplied liveness probe.
///
/// Returns the number of reclaimed files together with any per-entry errors
/// accumulated during the sweep. Missing directories are treated as a
/// successful no-op and return `Ok((0, Vec::new()))`. The directory itself
/// must not be a symlink, reparse point, or non-directory, and only regular
/// files matching the `.sanitize-<pid>-<seq>.tmp` / `.bak` naming pattern are
/// touched. Per-entry failures are collected in the returned error vector so
/// a single unreadable entry never aborts the sweep.
///
/// # Errors
///
/// Returns an error string when the stage directory cannot be inspected or
/// read, or when the stage directory is a symlink, a reparse point, or a
/// non-directory. Per-entry cleanup failures are *not* returned as `Err`;
/// they are reported in the second element of the `Ok` tuple.
pub fn sweep_orphaned_sanitize_stages_detailed(
    dir: &Path,
    is_pid_alive: impl Fn(u32) -> bool,
) -> Result<(usize, Vec<String>), String> {
    let dir_meta = match std::fs::symlink_metadata(dir) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok((0, Vec::new()));
        }
        Err(error) => {
            return Err(redact_host_paths_in_note(&format!(
                "failed to inspect sanitize stage dir: {error}"
            )));
        }
    };
    if dir_meta.file_type().is_symlink() || is_reparse_point(dir) || !dir_meta.is_dir() {
        return Err("sanitize stage sweep target is not a regular directory".to_string());
    }

    let mut errors: Vec<String> = Vec::new();
    let mut entries: Vec<std::fs::DirEntry> = Vec::new();
    let read_dir = std::fs::read_dir(dir).map_err(|error| {
        redact_host_paths_in_note(&format!("failed to read sanitize stage dir: {error}"))
    })?;
    for entry in read_dir {
        match entry {
            Ok(entry) => entries.push(entry),
            Err(error) => errors.push(redact_host_paths_in_note(&format!(
                "failed to read sanitize stage entry: {error}"
            ))),
        }
    }
    entries.sort_by_key(|entry| entry.file_name());

    let mut cleaned = 0usize;
    for entry in entries {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Some((is_bak, pid, _seq)) = parse_sanitize_stage_name(name_str) else {
            continue;
        };
        let path = entry.path();
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                errors.push(redact_host_paths_in_note(&format!(
                    "failed to inspect sanitize stage entry {}: {error}",
                    path.display()
                )));
                continue;
            }
        };
        if meta.file_type().is_symlink() || is_reparse_point(&path) || !meta.file_type().is_file() {
            continue;
        }
        if is_pid_alive(pid) {
            continue;
        }
        if is_bak {
            match crate::dsvault_container::secure_wipe_regular_file(&path) {
                Ok(true) => cleaned += 1,
                Ok(false) => {
                    errors.push(redact_host_paths_in_note(&format!(
                        "sanitize backup wipe did not complete: {}",
                        path.display()
                    )));
                }
                Err(error) => {
                    errors.push(redact_host_paths_in_note(&format!(
                        "failed to securely wipe sanitize backup {}: {error}",
                        path.display()
                    )));
                }
            }
        } else {
            match std::fs::remove_file(&path) {
                Ok(()) => cleaned += 1,
                Err(error) => {
                    errors.push(redact_host_paths_in_note(&format!(
                        "failed to remove sanitize stage {}: {error}",
                        path.display()
                    )));
                }
            }
        }
    }

    Ok((cleaned, errors))
}

///
/// Returns the number of reclaimed files. Missing directories are treated as a
/// successful no-op. The directory itself must not be a symlink, reparse point,
/// or non-directory, and only regular files matching the
/// `.sanitize-<pid>-<seq>.tmp` / `.bak` naming pattern are touched.
///
/// # Errors
///
/// Returns an error string when the stage directory cannot be inspected or read,
/// or when one or more matching entries could not be reclaimed. Per-entry
/// failures are accumulated so a single unreadable entry never aborts the sweep.
pub fn sweep_orphaned_sanitize_stages_with(
    dir: &Path,
    is_pid_alive: impl Fn(u32) -> bool,
) -> Result<usize, String> {
    let (cleaned, errors) = sweep_orphaned_sanitize_stages_detailed(dir, is_pid_alive)?;
    if errors.is_empty() {
        Ok(cleaned)
    } else {
        Err(redact_host_paths_in_note(&format!(
            "cleaned {cleaned} orphaned sanitize stage(s) with {} error(s): {}",
            errors.len(),
            errors.join("; ")
        )))
    }
}

/// Reclaim orphaned sanitized-export staging and backup files for dead process IDs.
///
/// # Errors
///
/// Returns an error string when the stage directory cannot be inspected or read,
/// or when one or more matching entries could not be reclaimed.
pub fn sweep_orphaned_sanitize_stages(dir: &Path) -> Result<usize, String> {
    sweep_orphaned_sanitize_stages_with(dir, crate::dsvault_container::is_process_pid_alive)
}

/// Sanitize an on-disk `.docx`, `.xlsx`, or `.xlsm` file into a clean package
/// written atomically beside `output_path`.
///
/// The input must be a regular file (symlinks are rejected), and the
/// destination must not be a symlink or directory. Bytes are staged into a
/// sibling temporary file, flushed with `sync_all`, and renamed into place.
///
/// # Errors
///
/// Returns an error string when the input or destination metadata is unsafe,
/// the input cannot be read within the configured byte budget, sanitization
/// fails, or the staged output cannot be written and renamed.
pub fn export_sanitized_ooxml_file(
    input_path: &Path,
    output_path: &Path,
    opts: &OoxmlSanitizeOptions,
) -> Result<SanitizedOoxmlReceipt, String> {
    if is_sanitized_export_path(input_path) {
        return Err(format!(
            "refusing recursive export from _clean_export or sanitized_exports: {}",
            input_path.display()
        ));
    }

    static EXPORT_TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

    let input_meta = std::fs::symlink_metadata(input_path)
        .map_err(|error| format!("failed to inspect input {}: {error}", input_path.display()))?;
    if input_meta.file_type().is_symlink() {
        return Err(format!(
            "refusing to read symlink input: {}",
            input_path.display()
        ));
    }
    if !input_meta.file_type().is_file() {
        return Err(format!(
            "input is not a regular file: {}",
            input_path.display()
        ));
    }
    validate_output_destination_ancestors(output_path).map_err(|(_, message)| message)?;
    if paths_refer_to_same_file(input_path, output_path) {
        return Err("refusing to overwrite the input file with sanitized output".to_string());
    }

    let budget = opts.archive_limits.max_uncompressed_bytes as u64;
    let input_file = std::fs::File::open(input_path)
        .map_err(|error| format!("failed to open input {}: {error}", input_path.display()))?;
    let mut input_bytes = Vec::new();
    input_file
        .take(budget.saturating_add(1))
        .read_to_end(&mut input_bytes)
        .map_err(|error| format!("failed to read input {}: {error}", input_path.display()))?;
    if input_bytes.len() as u64 > budget {
        return Err(format!(
            "input file exceeds archive byte budget: {}",
            input_path.display()
        ));
    }

    let logical_name = select_export_logical_name(input_path, output_path);
    let (sanitized, mut receipt) = sanitize_ooxml_bytes(&logical_name, &input_bytes, opts)?;

    if !receipt.hidden_content_override_active {
        receipt
            .ensure_clean_export()
            .map_err(|e| format!("refusing to export non-clean package: {e}"))?;
    } else {
        let allowed_categories: &[LeakCategory] = match &opts.hidden_content_policy {
            HiddenContentOutboundPolicy::StripAll => &[],
            HiddenContentOutboundPolicy::AllowWithExplicitConfirmation {
                allowed_categories,
                ..
            } => allowed_categories.as_slice(),
        };
        if !override_export_is_approved(&receipt, allowed_categories) {
            return Err(format!(
                "refusing to export package with unapproved risks or incomplete coverage: {}",
                receipt.warnings.join("; ")
            ));
        }
    }

    if let Some(parent) = output_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|error| {
                format!(
                    "failed to create output directory {}: {error}",
                    parent.display()
                )
            })?;
        }
    }

    let stage_parent = output_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let (_cleaned, orphan_sweep_warnings) = sweep_orphaned_sanitize_stages_detailed(
        stage_parent,
        crate::dsvault_container::is_process_pid_alive,
    )?;
    for warning in orphan_sweep_warnings {
        receipt.warnings.push(redact_host_paths_in_note(&format!(
            "orphaned sanitize stage cleanup warning: {warning}"
        )));
    }
    let file_name = output_path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("output.ooxml");
    let seq = EXPORT_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let staged_path = stage_parent.join(format!(
        ".{file_name}.sanitize-{}-{seq}.tmp",
        std::process::id()
    ));

    let bak_path = stage_parent.join(format!(
        ".{file_name}.sanitize-{}-{seq}.bak",
        std::process::id()
    ));
    write_staged_and_atomically_replace(
        &staged_path,
        output_path,
        &sanitized,
        &bak_path,
        &mut receipt.warnings,
    )?;
    Ok(receipt)
}

static GUARDED_EXPORT_TEMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Export a sanitized OOXML package through the live-file authorization and
/// freshness guard with explicit overwrite and target revision controls.
///
/// The package is sanitized from the exact bytes verified by the guard, so no
/// second disk read can introduce a time-of-check/time-of-use gap. Both the
/// input and output paths are rejected when they point inside sanitized export
/// directories, and the output ancestor chain must not contain symlinks or
/// reparse points. Existing outputs require `allow_overwrite`, and when
/// `expected_target_revision` is supplied the existing bytes must match it.
/// Replacement is performed with a single atomic rename over a copy backup.
pub fn export_sanitized_ooxml_file_guarded_checked(
    input_path: &Path,
    output_path: &Path,
    opts: &OoxmlSanitizeOptions,
    guard: &crate::agent_context_guard::LiveFileGuardOptions<'_>,
    allow_overwrite: bool,
    expected_target_revision: Option<&ContentRevision>,
) -> Result<
    (
        SanitizedOoxmlReceipt,
        crate::agent_context_guard::VerifiedLiveFile,
    ),
    crate::agent_context_guard::AgentGuardError,
> {
    use crate::agent_context_guard::{AgentGuardError, AgentGuardErrorCode};

    if is_sanitized_export_path(input_path) {
        return Err(AgentGuardError::new(
            AgentGuardErrorCode::AuthorizationDenied,
            "refusing recursive export from _clean_export or sanitized_exports",
        ));
    }
    if is_sanitized_export_path(output_path) {
        return Err(AgentGuardError::new(
            AgentGuardErrorCode::AuthorizationDenied,
            "refusing output destination inside _clean_export or sanitized_exports",
        ));
    }

    let verified = crate::agent_context_guard::verify_live_file_authorization_and_freshness(
        input_path, guard,
    )?;

    if let Err((is_symlink, message)) = validate_output_destination_ancestors(output_path) {
        let code = if is_symlink {
            AgentGuardErrorCode::SymlinkOrNonRegular
        } else if message.contains("_clean_export") || message.contains("sanitized_exports") {
            AgentGuardErrorCode::AuthorizationDenied
        } else {
            AgentGuardErrorCode::IoError
        };
        return Err(AgentGuardError::new(code, message));
    }

    if paths_refer_to_same_file(&verified.canonical_path, output_path) {
        return Err(AgentGuardError::new(
            AgentGuardErrorCode::AuthorizationDenied,
            "refusing to overwrite the input file with sanitized output",
        ));
    }

    if std::fs::symlink_metadata(output_path).is_ok() {
        if !allow_overwrite {
            return Err(AgentGuardError::new(
                AgentGuardErrorCode::AuthorizationDenied,
                "refusing to overwrite existing output file without explicit overwrite confirmation",
            ));
        }
        if let Some(expected_revision) = expected_target_revision {
            let budget: u64 = guard.max_bytes;
            let existing_file = std::fs::File::open(output_path).map_err(|error| {
                AgentGuardError::new(
                    AgentGuardErrorCode::IoError,
                    format!("failed to open existing output target: {error}"),
                )
            })?;
            let mut existing = Vec::new();
            existing_file
                .take(budget.saturating_add(1))
                .read_to_end(&mut existing)
                .map_err(|error| {
                    AgentGuardError::new(
                        AgentGuardErrorCode::IoError,
                        format!("failed to read existing output target: {error}"),
                    )
                })?;
            if existing.len() as u64 > budget {
                return Err(AgentGuardError::new(
                    AgentGuardErrorCode::IoError,
                    "existing output target exceeds byte budget",
                ));
            }
            let actual = ContentRevision::of_bytes(&existing);
            if actual.as_str() != expected_revision.as_str() {
                return Err(AgentGuardError::stale(
                    "existing output target revision changed",
                    expected_revision.as_str(),
                    actual.as_str(),
                ));
            }
        }
    }

    if verified.bytes.len() as u64 > opts.archive_limits.max_uncompressed_bytes as u64 {
        return Err(AgentGuardError::new(
            AgentGuardErrorCode::IoError,
            "input file exceeds archive byte budget",
        ));
    }

    let orphan_sweep_warnings = {
        let stage_parent = output_path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let (_cleaned, warnings) = sweep_orphaned_sanitize_stages_detailed(
            stage_parent,
            crate::dsvault_container::is_process_pid_alive,
        )
        .map_err(|error| AgentGuardError::new(AgentGuardErrorCode::IoError, error))?;
        warnings
    };

    let logical_name = select_export_logical_name(&verified.canonical_path, output_path);
    let (sanitized, mut receipt) = sanitize_ooxml_bytes(&logical_name, &verified.bytes, opts)
        .map_err(|e| {
            let is_policy = e.contains("StripAll")
                || e.contains("high-risk confirmation")
                || e.contains("high-risk hidden-content override")
                || e.contains("allowed_categories");
            if is_policy {
                AgentGuardError::new(
                    AgentGuardErrorCode::AuthorizationDenied,
                    format!("non_clean_export: {e}"),
                )
            } else {
                AgentGuardError::new(
                    AgentGuardErrorCode::IoError,
                    format!("non_clean_export: {e}"),
                )
            }
        })?;

    if !receipt.hidden_content_override_active {
        receipt.ensure_clean_export().map_err(|e| {
            AgentGuardError::new(
                AgentGuardErrorCode::AuthorizationDenied,
                format!("non_clean_export: refusing to export non-clean package: {e}"),
            )
        })?;
    } else {
        let allowed_categories: &[LeakCategory] = match &opts.hidden_content_policy {
            HiddenContentOutboundPolicy::StripAll => &[],
            HiddenContentOutboundPolicy::AllowWithExplicitConfirmation {
                allowed_categories,
                ..
            } => allowed_categories.as_slice(),
        };
        if !override_export_is_approved(&receipt, allowed_categories) {
            return Err(AgentGuardError::new(
                AgentGuardErrorCode::AuthorizationDenied,
                format!(
                    "non_clean_export: refusing to export package with unapproved risks or incomplete coverage: {}",
                    receipt.warnings.join("; ")
                ),
            ));
        }
    }

    for warning in orphan_sweep_warnings {
        receipt.warnings.push(redact_host_paths_in_note(&format!(
            "orphaned sanitize stage cleanup warning: {warning}"
        )));
    }

    let parent = output_path
        .parent()
        .filter(|path| !path.as_os_str().is_empty());
    if let Some(parent) = parent {
        std::fs::create_dir_all(parent).map_err(|error| {
            AgentGuardError::new(
                AgentGuardErrorCode::IoError,
                format!("failed to create output directory: {error}"),
            )
        })?;
    }

    let file_name = output_path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("sanitized.ooxml");
    let pid = std::process::id();
    let seq = GUARDED_EXPORT_TEMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let staged_path = output_path.with_file_name(format!(".{file_name}.sanitize-{pid}-{seq}.tmp"));
    let backup_path = output_path.with_file_name(format!(".{file_name}.bak-{pid}-{seq}"));

    write_staged_and_atomically_replace(
        &staged_path,
        output_path,
        &sanitized,
        &backup_path,
        &mut receipt.warnings,
    )
    .map_err(|error| AgentGuardError::new(AgentGuardErrorCode::IoError, error))?;

    Ok((receipt, verified))
}

/// Export a sanitized OOXML package through the live-file authorization and
/// freshness guard.
///
/// The package is sanitized from the exact bytes verified by the guard, so no
/// second disk read can introduce a time-of-check/time-of-use gap. The output
/// destination is inspected before staging to reject symlinks, reparse points,
/// and directories. All failures are reported through [`AgentGuardError`],
/// which redacts host paths.
pub fn export_sanitized_ooxml_file_guarded(
    input_path: &Path,
    output_path: &Path,
    opts: &OoxmlSanitizeOptions,
    guard: &crate::agent_context_guard::LiveFileGuardOptions<'_>,
) -> Result<
    (
        SanitizedOoxmlReceipt,
        crate::agent_context_guard::VerifiedLiveFile,
    ),
    crate::agent_context_guard::AgentGuardError,
> {
    export_sanitized_ooxml_file_guarded_checked(input_path, output_path, opts, guard, false, None)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OoxmlFormat {
    Docx,
    Xlsx,
    Pptx,
}

impl OoxmlFormat {
    fn as_str(self) -> &'static str {
        match self {
            Self::Docx => "docx",
            Self::Xlsx => "xlsx",
            Self::Pptx => "pptx",
        }
    }
}

#[derive(Debug, Clone)]
struct SheetEntry {
    name: String,
    rid: String,
    hidden: bool,
}

fn is_xlsx_macro_part(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower == "xl/vbaproject.bin"
        || lower.ends_with("/vbaproject.bin")
        || lower.starts_with("xl/vbaproject")
        || lower.starts_with("xl/macrosheets/")
        || lower.starts_with("xl/dialogsheets/")
}

fn detect_xlsx_macro_parts(members: &BTreeMap<String, Vec<u8>>) -> Vec<String> {
    members
        .keys()
        .filter(|path| is_xlsx_macro_part(path))
        .cloned()
        .collect()
}

fn detect_pptx_macro_parts(members: &BTreeMap<String, Vec<u8>>) -> Vec<String> {
    members
        .keys()
        .filter(|path| is_pptx_macro_part(path))
        .cloned()
        .collect()
}

fn detect_ooxml_format(
    logical_name: &str,
    members: &BTreeMap<String, Vec<u8>>,
) -> Result<OoxmlFormat, String> {
    let lower = logical_name.to_ascii_lowercase();
    if lower.ends_with(".docx") {
        return Ok(OoxmlFormat::Docx);
    }
    if lower.ends_with(".xlsx") || lower.ends_with(".xlsm") {
        return Ok(OoxmlFormat::Xlsx);
    }
    if lower.ends_with(".pptx") || lower.ends_with(".pptm") {
        return Ok(OoxmlFormat::Pptx);
    }
    if members.contains_key("word/document.xml") {
        return Ok(OoxmlFormat::Docx);
    }
    if members.contains_key("xl/workbook.xml") {
        return Ok(OoxmlFormat::Xlsx);
    }
    if members.keys().any(|k| {
        let l = k.to_ascii_lowercase();
        l == "ppt/presentation.xml" || (l.starts_with("ppt/slides/slide") && l.ends_with(".xml"))
    }) {
        return Ok(OoxmlFormat::Pptx);
    }
    Err(format!("unsupported OOXML container: {logical_name}"))
}

fn select_export_logical_name(input_path: &Path, output_path: &Path) -> String {
    for path in [input_path, output_path] {
        if let Some(name) = path.file_name().and_then(|name| name.to_str()) {
            let lower = name.to_ascii_lowercase();
            if lower.ends_with(".docx")
                || lower.ends_with(".xlsx")
                || lower.ends_with(".xlsm")
                || lower.ends_with(".pptx")
                || lower.ends_with(".pptm")
            {
                return name.to_string();
            }
        }
    }
    input_path
        .file_name()
        .and_then(|name| name.to_str())
        .map(str::to_string)
        .unwrap_or_else(|| "input.ooxml".to_string())
}

fn is_safe_ooxml_member_path(name: &str) -> bool {
    if name.is_empty() || name.contains('\0') || name.contains('\\') || name.starts_with('/') {
        return false;
    }
    let bytes = name.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return false;
    }
    name.split('/')
        .all(|segment| !segment.is_empty() && segment != "." && segment != "..")
}

fn read_ooxml_members(
    bytes: &[u8],
    limits: &ArchiveLimits,
) -> Result<BTreeMap<String, Vec<u8>>, String> {
    let parsed = catch_unwind(AssertUnwindSafe(
        || -> Result<BTreeMap<String, Vec<u8>>, String> {
            let mut archive = ZipArchive::new(Cursor::new(bytes))
                .map_err(|error| format!("failed to open ZIP archive: {error}"))?;
            if archive.len() > limits.max_members {
                return Err(format!(
                    "ZIP member count {} exceeds limit {}",
                    archive.len(),
                    limits.max_members
                ));
            }
            let mut members: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            let mut total: u64 = 0;
            let budget = limits.max_uncompressed_bytes as u64;
            for index in 0..archive.len() {
                let mut entry = archive
                    .by_index(index)
                    .map_err(|error| format!("failed to read ZIP member {index}: {error}"))?;
                let name = entry
                    .name()
                    .map_err(|error| format!("failed to read ZIP member {index} name: {error}"))?
                    .to_string();
                let directory = name.ends_with('/');
                let candidate = if directory {
                    name.strip_suffix('/').unwrap_or(name.as_str())
                } else {
                    name.as_str()
                };
                if !is_safe_ooxml_member_path(candidate) {
                    return Err(format!("unsafe ZIP member path: {name}"));
                }
                if directory {
                    continue;
                }
                let depth = name
                    .split('/')
                    .filter(|segment| !segment.is_empty())
                    .count();
                if depth > limits.max_depth {
                    return Err(format!(
                        "ZIP member depth {depth} exceeds limit {}: {name}",
                        limits.max_depth
                    ));
                }
                if members.contains_key(&name) {
                    return Err(format!("duplicate ZIP member path: {name}"));
                }
                let remaining = budget.saturating_sub(total);
                let mut limited = (&mut entry).take(remaining.saturating_add(1));
                let mut payload = Vec::new();
                let mut chunk = [0u8; 16 * 1024];
                loop {
                    let read = limited
                        .read(&mut chunk)
                        .map_err(|error| format!("failed to decode ZIP member {name}: {error}"))?;
                    if read == 0 {
                        break;
                    }
                    let produced = payload.len() as u64 + read as u64;
                    if produced > remaining {
                        return Err(format!(
                            "ZIP uncompressed byte budget exceeded while reading {name}"
                        ));
                    }
                    payload.extend_from_slice(&chunk[..read]);
                }
                total = total.saturating_add(payload.len() as u64);
                members.insert(name, payload);
            }
            Ok(members)
        },
    ));
    match parsed {
        Ok(result) => result,
        Err(_) => Err("ZIP parser panicked while reading OOXML container".to_string()),
    }
}

fn rebuild_ooxml_zip(
    members: &BTreeMap<String, Vec<u8>>,
    deflate: bool,
) -> Result<Vec<u8>, String> {
    let method = if deflate {
        CompressionMethod::Deflated
    } else {
        CompressionMethod::Stored
    };
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    for (name, payload) in members {
        let options = SimpleFileOptions::default().compression_method(method);
        writer
            .start_file(name.as_str(), options)
            .map_err(|error| format!("failed to start ZIP member {name}: {error}"))?;
        writer
            .write_all(payload)
            .map_err(|error| format!("failed to write ZIP member {name}: {error}"))?;
    }
    let cursor = writer
        .finish()
        .map_err(|error| format!("failed to finish ZIP archive: {error}"))?;
    Ok(cursor.into_inner())
}

fn mark_removed(to_remove: &mut BTreeSet<String>, members: &BTreeMap<String, Vec<u8>>, path: &str) {
    to_remove.insert(path.to_string());
    if !path.ends_with(".rels") {
        let rels_path = rels_path_for_part(path);
        if members.contains_key(&rels_path) {
            to_remove.insert(rels_path);
        }
    }
}

fn rels_path_for_part(part: &str) -> String {
    match part.rsplit_once('/') {
        Some((dir, file)) => format!("{dir}/_rels/{file}.rels"),
        None => format!("_rels/{part}.rels"),
    }
}

fn rels_base_dir(rels_path: &str) -> String {
    let mut parts: Vec<&str> = rels_path.split('/').collect();
    parts.pop();
    if parts.last().copied() == Some("_rels") {
        parts.pop();
    }
    parts.join("/")
}

fn resolve_rel_target(base_dir: &str, target: &str) -> Option<String> {
    let target = target.trim();
    if target.is_empty() || target.contains('\0') || target.contains('\\') {
        return None;
    }
    let mut segments: Vec<&str> = Vec::new();
    if !target.starts_with('/') {
        segments.extend(base_dir.split('/').filter(|segment| !segment.is_empty()));
    }
    for segment in target.trim_start_matches('/').split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                segments.pop()?;
            }
            other => segments.push(other),
        }
    }
    Some(segments.join("/"))
}

fn is_docx_comment_part(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    (lower.starts_with("word/comments") && lower.ends_with(".xml")) || lower == "word/people.xml"
}

fn is_xlsx_comment_part(path: &str) -> bool {
    (path.starts_with("xl/comments") && path.ends_with(".xml"))
        || path.starts_with("xl/threadedComments/")
}

fn is_xlsx_comment_rels_part(path: &str) -> bool {
    path.starts_with("xl/_rels/comments") || path.starts_with("xl/_rels/threadedComments")
}

fn is_pptx_macro_part(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower == "ppt/vbaproject.bin"
        || lower.ends_with("/vbaproject.bin")
        || lower.starts_with("ppt/vbaproject")
}

fn is_pptx_notes_part(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    (lower.starts_with("ppt/notesslides/notesslide") || lower.starts_with("ppt/notesmasters/"))
        && lower.ends_with(".xml")
}

fn strip_pptx_notes_master_id_lst(raw: &[u8]) -> Result<(Vec<u8>, usize), String> {
    let mut count = 0usize;
    let mut skip_depth = 0usize;
    let out = rewrite_xml(raw, |event| {
        if skip_depth > 0 {
            match event {
                Event::Start(_) => skip_depth += 1,
                Event::End(_) => skip_depth = skip_depth.saturating_sub(1),
                _ => {}
            }
            return false;
        }
        match event {
            Event::Empty(start) | Event::Start(start) => {
                if xml_local_name(start.name().as_ref()) != "notesMasterIdLst" {
                    return true;
                }
                count += 1;
                if matches!(event, Event::Start(_)) {
                    skip_depth = 1;
                }
                false
            }
            _ => true,
        }
    })?;
    Ok((out, count))
}

fn is_pptx_comment_xml_part(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.starts_with("ppt/comments/")
        && lower.ends_with(".xml")
        && !lower.ends_with("commentauthors.xml")
        && !lower.ends_with("authors.xml")
}

fn is_pptx_notes_rels_part(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    (lower.starts_with("ppt/notesslides/_rels/") || lower.starts_with("ppt/notesmasters/_rels/"))
        && lower.ends_with(".rels")
}

fn is_pptx_comment_part(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    (lower.starts_with("ppt/comments/") && lower.ends_with(".xml"))
        || lower == "ppt/commentauthors.xml"
        || lower == "ppt/authors.xml"
}

fn is_pptx_comment_rels_part(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.starts_with("ppt/comments/_rels/") && lower.ends_with(".rels")
}

fn strip_pptx_comment_extensions(raw: &[u8]) -> Result<(Vec<u8>, usize), String> {
    let mut count = 0usize;
    let mut skip_depth = 0usize;
    let out = rewrite_xml(raw, |event| {
        if skip_depth > 0 {
            match event {
                Event::Start(_) => skip_depth += 1,
                Event::End(_) => skip_depth = skip_depth.saturating_sub(1),
                _ => {}
            }
            return false;
        }
        match event {
            Event::Empty(start) | Event::Start(start) => {
                if xml_local_name(start.name().as_ref()) != "commentRel" {
                    return true;
                }
                count += 1;
                if matches!(event, Event::Start(_)) {
                    skip_depth = 1;
                }
                false
            }
            _ => true,
        }
    })?;
    Ok((out, count))
}

fn is_known_unsupported_binary_ext(lower: &str) -> bool {
    [
        ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".tif", ".tiff", ".ico", ".bin", ".exe",
        ".dll", ".so", ".dylib", ".xls", ".ppt", ".odt", ".ods", ".odp", ".7z", ".rar", ".dsvault",
        ".dskv", ".ds", ".mp3", ".mp4", ".mov", ".wav", ".avi", ".sqlite", ".sqlite3", ".db",
        ".wasm", ".class", ".pyc",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
}

fn looks_like_binary_magic(bytes: &[u8]) -> bool {
    const OLE2: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
    const JPEG: [u8; 3] = [0xFF, 0xD8, 0xFF];
    bytes.starts_with(b"PK\x03\x04")
        || bytes.starts_with(b"PK\x05\x06")
        || bytes.starts_with(b"%PDF-")
        || bytes.starts_with(&OLE2)
        || bytes.starts_with(b"\x89PNG\r\n\x1a\n")
        || bytes.starts_with(&JPEG)
        || bytes.starts_with(b"GIF87a")
        || bytes.starts_with(b"GIF89a")
        || bytes.starts_with(b"\x7fELF")
        || (bytes.len() >= 64 && bytes.starts_with(b"MZ"))
        || bytes.starts_with(b"7z\xBC\xAF\x27\x1C")
        || bytes.starts_with(b"Rar!\x1A\x07")
}

/// Strips Windows extended-length (`\\?\`, `//?/`) prefixes while preserving any
/// `!inner` archive member suffix and normalising UNC forms to `\\` / `//`.
fn strip_verbatim_prefix(raw: &str) -> String {
    fn strip_once(text: &str) -> Option<String> {
        let lower = text.to_ascii_lowercase();
        if lower.starts_with("\\\\?\\unc\\") {
            return Some(format!("\\\\{}", &text[8..]));
        }
        if lower.starts_with("//?/unc/") {
            return Some(format!("//{}", &text[8..]));
        }
        if lower.starts_with("\\\\?\\") || lower.starts_with("//?/") {
            return Some(text[4..].to_string());
        }
        None
    }
    let (outer, inner) = match raw.find('!') {
        Some(index) => (&raw[..index], &raw[index..]),
        None => (raw, ""),
    };
    let mut cleaned = outer.to_string();
    while let Some(next) = strip_once(&cleaned) {
        if next == cleaned {
            break;
        }
        cleaned = next;
    }
    cleaned.push_str(inner);
    cleaned
}

/// Produces a host-path-free location that is safe for shareable redacted summaries.
fn shareable_location(raw: &str) -> String {
    fn is_host_path_base(base: &str) -> bool {
        let bytes = base.as_bytes();
        let windows_drive = bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && (bytes[2] == b'\\' || bytes[2] == b'/');
        windows_drive
            || base.starts_with('/')
            || base.starts_with('\\')
            || base.starts_with("<HOME>")
            || base.starts_with("<REDACTED_PATH>")
            || base.contains("/Users/")
            || base.contains("\\Users\\")
            || base.contains("/home/")
            || base.contains("\\home\\")
    }
    fn basename(base: &str) -> String {
        base.rsplit(['/', '\\'])
            .find(|segment| !segment.is_empty())
            .unwrap_or("<TARGET>")
            .to_string()
    }
    let stripped = strip_verbatim_prefix(raw);
    let (outer, inner) = match stripped.find('!') {
        Some(index) => (&stripped[..index], &stripped[index..]),
        None => (stripped.as_str(), ""),
    };
    let mut base = outer;
    let mut line_suffix = "";
    if let Some(colon) = outer.rfind(':') {
        let after = &outer[colon + 1..];
        if !after.is_empty() && after.bytes().all(|b| b.is_ascii_digit()) {
            let before = &outer[..colon];
            let is_windows_drive = before.len() == 1 && before.as_bytes()[0].is_ascii_alphabetic();
            if !is_windows_drive {
                base = before;
                line_suffix = &outer[colon..];
            }
        }
    }
    let location = if is_host_path_base(base) {
        format!("{}{}{}", basename(base), line_suffix, inner)
    } else {
        format!("{}{}{}", base, line_suffix, inner)
    };
    redact_host_paths_in_note(&location)
}

fn redact_host_paths_in_note(input: &str) -> String {
    fn starts_path(text: &str) -> bool {
        let bytes = text.as_bytes();
        let windows_drive = bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && (bytes[2] == b'\\' || bytes[2] == b'/');
        windows_drive
            || text.starts_with("/Users/")
            || text.starts_with("/home/")
            || text.starts_with("//?/")
            || text.starts_with("\\\\?\\")
            || text.starts_with("\\\\")
    }
    let pre = crate::agent_context_guard::redact_host_paths(input);
    let mut out = String::with_capacity(pre.len());
    let mut rest = pre.as_str();
    while !rest.is_empty() {
        if starts_path(rest) {
            let end = rest
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, ')' | ']' | '}' | '\'' | '"' | ',' | ';')
                })
                .unwrap_or(rest.len());
            out.push_str("<REDACTED_PATH>");
            rest = &rest[end..];
        } else {
            match rest.chars().next() {
                Some(ch) => {
                    out.push(ch);
                    rest = &rest[ch.len_utf8()..];
                }
                None => break,
            }
        }
    }
    out
}

fn is_metadata_part(path: &str) -> bool {
    matches!(
        path,
        "docProps/core.xml" | "docProps/app.xml" | "docProps/custom.xml"
    )
}

fn is_docx_story_part(path: &str) -> bool {
    if matches!(
        path,
        "word/document.xml" | "word/footnotes.xml" | "word/endnotes.xml"
    ) {
        return true;
    }
    let Some(name) = path.strip_prefix("word/") else {
        return false;
    };
    if name.contains('/') || !name.ends_with(".xml") {
        return false;
    }
    name.starts_with("header")
        || name.starts_with("footer")
        || name.starts_with("footnotes")
        || name.starts_with("endnotes")
}

fn is_comment_relationship(lower_type: &str) -> bool {
    lower_type.contains("comment")
}

fn is_metadata_relationship(lower_type: &str) -> bool {
    lower_type.contains("core-properties")
        || lower_type.contains("extended-properties")
        || lower_type.contains("custom-properties")
}

fn is_external_relationship(lower_type: &str, target_mode: &str, target: &str) -> bool {
    if lower_type.contains("externallink") {
        return true;
    }
    let trimmed = target.trim();
    if target_mode.eq_ignore_ascii_case("external")
        && !trimmed.is_empty()
        && !trimmed.starts_with('#')
    {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    let scheme = lower.starts_with("file:")
        || lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("ftp:")
        || lower.starts_with("mailto:");
    let network_path = trimmed.starts_with("\\\\") || lower.starts_with("//");
    let drive_path = trimmed.len() >= 2
        && trimmed.as_bytes()[0].is_ascii_alphabetic()
        && trimmed.as_bytes()[1] == b':';
    scheme || network_path || drive_path
}

fn push_unique(items: &mut Vec<String>, value: String) {
    if !items.contains(&value) {
        items.push(value);
    }
}

fn decode_xml_utf8(raw: &[u8]) -> Result<&str, String> {
    let text = std::str::from_utf8(raw)
        .map_err(|error| format!("XML part is not valid UTF-8: {error}"))?;
    Ok(text.strip_prefix('\u{feff}').unwrap_or(text))
}

fn xml_prefix(name: &str) -> &str {
    match name.rsplit_once(':') {
        Some((prefix, _)) => prefix,
        None => "",
    }
}

fn prefixed_tag(prefix: &str, local: &str) -> String {
    if prefix.is_empty() {
        local.to_string()
    } else {
        format!("{prefix}:{local}")
    }
}

fn extract_xml_text_nodes(raw: &[u8]) -> Result<String, String> {
    let text = decode_xml_utf8(raw)?;
    let mut reader = XmlReader::from_str(text);
    let mut out = String::new();
    loop {
        match reader.read_event() {
            Ok(Event::Eof) => break,
            Ok(Event::Text(chunk)) => {
                out.push_str(&chunk.xml10_content());
                out.push('\n');
            }
            Ok(Event::CData(chunk)) => {
                out.push_str(&chunk.xml10_content());
                out.push('\n');
            }
            Ok(Event::GeneralRef(reference)) => {
                if let Ok(Some(ch)) = reference.resolve_char_ref() {
                    out.push(ch);
                } else {
                    match reference.as_ref() {
                        "lt" => out.push('<'),
                        "gt" => out.push('>'),
                        "amp" => out.push('&'),
                        "apos" => out.push('\''),
                        "quot" => out.push('"'),
                        _ => {}
                    }
                }
            }
            Ok(_) => {}
            Err(error) => return Err(format!("malformed XML part: {error}")),
        }
    }
    Ok(out)
}

fn clone_bytes_start_owned(start: &BytesStart<'_>) -> BytesStart<'static> {
    let tag_name = start.name().as_ref().to_string();
    let attrs = element_attrs(start);
    let mut out = BytesStart::new(tag_name);
    for (key, value) in &attrs {
        out.push_attribute((key.as_str(), value.as_str()));
    }
    out
}

fn rewrite_bytes_start_attr(
    start: &BytesStart<'_>,
    attr_name: &str,
    attr_value: &str,
) -> BytesStart<'static> {
    let tag_name = start.name().as_ref().to_string();
    let attrs = element_attrs(start);
    let mut out = BytesStart::new(tag_name);
    let mut wrote = false;
    for (key, value) in &attrs {
        if key == attr_name {
            out.push_attribute((attr_name, attr_value));
            wrote = true;
        } else {
            out.push_attribute((key.as_str(), value.as_str()));
        }
    }
    if !wrote {
        out.push_attribute((attr_name, attr_value));
    }
    out
}

fn xml_local_name(name: &str) -> String {
    local_name(name).to_string()
}

fn element_attrs(event: &BytesStart<'_>) -> Vec<(String, String)> {
    event
        .attributes()
        .filter_map(|result| {
            let attr = result.ok()?;
            let key = attr.key.as_ref().to_string();
            let value = attr
                .normalized_value(XmlVersion::Implicit1_0)
                .ok()?
                .into_owned();
            Some((key, value))
        })
        .collect()
}

fn attr_exact<'a>(attrs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.as_str())
}

fn attr_by_local<'a>(attrs: &'a [(String, String)], local: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|(name, _)| local_name(name) == local)
        .map(|(_, value)| value.as_str())
}

fn rewrite_xml<F>(raw: &[u8], mut keep: F) -> Result<Vec<u8>, String>
where
    F: FnMut(&Event<'_>) -> bool,
{
    let text = decode_xml_utf8(raw)?;
    let mut reader = XmlReader::from_str(text);
    let mut writer = XmlWriter::new(Vec::new());
    loop {
        match reader.read_event() {
            Ok(Event::Eof) => break,
            Ok(event) => {
                if keep(&event) {
                    writer
                        .write_event(event)
                        .map_err(|error| format!("failed to serialize XML: {error}"))?;
                }
            }
            Err(error) => return Err(format!("malformed XML part: {error}")),
        }
    }
    Ok(writer.into_inner())
}

fn is_docx_comment_marker(name: &str) -> bool {
    matches!(
        name,
        "commentRangeStart" | "commentRangeEnd" | "commentReference" | "comment"
    )
}

fn strip_docx_comment_markers(raw: &[u8]) -> Result<(Vec<u8>, usize), String> {
    let mut count = 0usize;
    let mut skip_depth = 0usize;
    let rewritten = rewrite_xml(raw, |event| {
        if skip_depth > 0 {
            match event {
                Event::Start(_) => skip_depth += 1,
                Event::End(_) => skip_depth = skip_depth.saturating_sub(1),
                _ => {}
            }
            return false;
        }
        match event {
            Event::Start(start) | Event::Empty(start) => {
                let name = xml_local_name(start.name().as_ref());
                if is_docx_comment_marker(&name) {
                    count += 1;
                    if matches!(event, Event::Start(_)) {
                        skip_depth = 1;
                    }
                    return false;
                }
                true
            }
            _ => true,
        }
    })?;
    Ok((rewritten, count))
}

fn should_drop_revision_element(name: &str) -> bool {
    matches!(name, "del" | "delText" | "moveFrom") || name.ends_with("PrChange")
}

fn is_unwrapped_revision_element(name: &str) -> bool {
    matches!(name, "ins" | "moveTo")
}

fn accept_docx_tracked_revisions(raw: &[u8]) -> Result<(Vec<u8>, usize), String> {
    let mut count = 0usize;
    let mut drop_depth = 0usize;
    let mut unwrap_depth = 0usize;
    let rewritten = rewrite_xml(raw, |event| {
        if drop_depth > 0 {
            match event {
                Event::Start(_) => drop_depth += 1,
                Event::End(_) => drop_depth = drop_depth.saturating_sub(1),
                _ => {}
            }
            return false;
        }
        match event {
            Event::Start(start) | Event::Empty(start) => {
                let name = xml_local_name(start.name().as_ref());
                if should_drop_revision_element(&name) {
                    count += 1;
                    if matches!(event, Event::Start(_)) {
                        drop_depth = 1;
                    }
                    return false;
                }
                if is_unwrapped_revision_element(&name) {
                    count += 1;
                    if matches!(event, Event::Start(_)) {
                        unwrap_depth += 1;
                    }
                    return false;
                }
                true
            }
            Event::End(end) => {
                let name = xml_local_name(end.name().as_ref());
                if is_unwrapped_revision_element(&name) && unwrap_depth > 0 {
                    unwrap_depth -= 1;
                    return false;
                }
                true
            }
            _ => true,
        }
    })?;
    Ok((rewritten, count))
}

fn strip_settings_track_revisions(raw: &[u8]) -> Result<(Vec<u8>, usize), String> {
    let mut count = 0usize;
    let mut skip_depth = 0usize;
    let rewritten = rewrite_xml(raw, |event| {
        if skip_depth > 0 {
            match event {
                Event::Start(_) => skip_depth += 1,
                Event::End(_) => skip_depth = skip_depth.saturating_sub(1),
                _ => {}
            }
            return false;
        }
        match event {
            Event::Start(start) | Event::Empty(start) => {
                if xml_local_name(start.name().as_ref()) == "trackRevisions" {
                    count += 1;
                    if matches!(event, Event::Start(_)) {
                        skip_depth = 1;
                    }
                    return false;
                }
                true
            }
            _ => true,
        }
    })?;
    Ok((rewritten, count))
}

fn inspect_xlsx_sheets_ordered(raw: &[u8]) -> Result<Vec<SheetEntry>, String> {
    let text = decode_xml_utf8(raw)?;
    let mut reader = XmlReader::from_str(text);
    let mut sheets: Vec<SheetEntry> = Vec::new();
    loop {
        match reader.read_event() {
            Ok(Event::Eof) => break,
            Ok(Event::Start(start) | Event::Empty(start)) => {
                if xml_local_name(start.name().as_ref()) != "sheet" {
                    continue;
                }
                let attrs = element_attrs(&start);
                let name = attr_exact(&attrs, "name").unwrap_or_default().to_string();
                let state = attr_exact(&attrs, "state").unwrap_or_default();
                let hidden = state.eq_ignore_ascii_case("hidden")
                    || state.eq_ignore_ascii_case("veryHidden");
                let rid = attr_by_local(&attrs, "id").unwrap_or_default().to_string();
                sheets.push(SheetEntry { name, rid, hidden });
            }
            Ok(_) => {}
            Err(error) => return Err(format!("malformed xl/workbook.xml: {error}")),
        }
    }
    Ok(sheets)
}

fn parse_relationship_targets(raw: &[u8]) -> Result<HashMap<String, String>, String> {
    let text = decode_xml_utf8(raw)?;
    let mut reader = XmlReader::from_str(text);
    let mut targets: HashMap<String, String> = HashMap::new();
    loop {
        match reader.read_event() {
            Ok(Event::Eof) => break,
            Ok(Event::Start(start) | Event::Empty(start)) => {
                if xml_local_name(start.name().as_ref()) != "Relationship" {
                    continue;
                }
                let attrs = element_attrs(&start);
                if let (Some(id), Some(target)) =
                    (attr_exact(&attrs, "Id"), attr_exact(&attrs, "Target"))
                {
                    targets.insert(id.to_string(), target.to_string());
                }
            }
            Ok(_) => {}
            Err(error) => return Err(format!("malformed xl/_rels/workbook.xml.rels: {error}")),
        }
    }
    Ok(targets)
}

fn classify_workbook_rids(
    rels_raw: &[u8],
    removed_parts: &BTreeSet<String>,
) -> Result<(HashSet<String>, HashSet<String>), String> {
    let text = decode_xml_utf8(rels_raw)?;
    let mut reader = XmlReader::from_str(text);
    let mut removed_external_rids: HashSet<String> = HashSet::new();
    let mut non_external_rids: HashSet<String> = HashSet::new();
    loop {
        match reader.read_event() {
            Ok(Event::Eof) => break,
            Ok(Event::Start(start) | Event::Empty(start)) => {
                if xml_local_name(start.name().as_ref()) != "Relationship" {
                    continue;
                }
                let attrs = element_attrs(&start);
                let id = attr_exact(&attrs, "Id").unwrap_or_default();
                if id.is_empty() {
                    continue;
                }
                let rel_type = attr_exact(&attrs, "Type").unwrap_or_default();
                let target = attr_exact(&attrs, "Target").unwrap_or_default();
                let target_mode = attr_exact(&attrs, "TargetMode").unwrap_or_default();
                let lower_type = rel_type.to_ascii_lowercase();
                let resolved = resolve_rel_target("xl", target);
                let is_removed_ext = is_external_relationship(&lower_type, target_mode, target)
                    || resolved.as_deref().is_some_and(|path| {
                        path.starts_with("xl/externalLinks/") || removed_parts.contains(path)
                    });
                if is_removed_ext {
                    removed_external_rids.insert(id.to_string());
                } else {
                    non_external_rids.insert(id.to_string());
                }
            }
            Ok(_) => {}
            Err(error) => return Err(format!("malformed xl/_rels/workbook.xml.rels: {error}")),
        }
    }
    Ok((removed_external_rids, non_external_rids))
}

fn parse_local_sheet_id_attr(attrs: &[(String, String)]) -> (Option<usize>, bool) {
    match attr_exact(attrs, "localSheetId") {
        None => (None, false),
        Some(raw) => match raw.trim().parse::<usize>() {
            Ok(idx) => (Some(idx), false),
            Err(_) => (None, true),
        },
    }
}

struct DefinedNameEntry {
    name: Option<String>,
    local_sheet_id: Option<usize>,
    invalid_local_sheet_id: bool,
    body: String,
}

fn collect_defined_names(raw: &[u8]) -> Result<Vec<DefinedNameEntry>, String> {
    let text = decode_xml_utf8(raw)?;
    let mut reader = XmlReader::from_str(text);
    let mut entries: Vec<DefinedNameEntry> = Vec::new();
    let mut in_name = false;
    let mut depth = 0usize;
    let mut current_name: Option<String> = None;
    let mut current_local_sheet_id: Option<usize> = None;
    let mut current_invalid_local_id = false;
    let mut current_body = String::new();
    loop {
        match reader.read_event() {
            Ok(Event::Eof) => break,
            Ok(Event::Start(start)) => {
                let name = xml_local_name(start.name().as_ref());
                if in_name {
                    depth += 1;
                } else if name == "definedName" {
                    in_name = true;
                    depth = 1;
                    let attrs = element_attrs(&start);
                    current_name = attr_exact(&attrs, "name").map(str::to_string);
                    let (scope, invalid) = parse_local_sheet_id_attr(&attrs);
                    current_local_sheet_id = scope;
                    current_invalid_local_id = invalid;
                    current_body.clear();
                }
            }
            Ok(Event::Empty(start)) => {
                if !in_name && xml_local_name(start.name().as_ref()) == "definedName" {
                    let attrs = element_attrs(&start);
                    let dn = attr_exact(&attrs, "name").map(str::to_string);
                    let (scope, invalid) = parse_local_sheet_id_attr(&attrs);
                    entries.push(DefinedNameEntry {
                        name: dn,
                        local_sheet_id: scope,
                        invalid_local_sheet_id: invalid,
                        body: String::new(),
                    });
                }
            }
            Ok(Event::End(end)) => {
                if in_name {
                    depth = depth.saturating_sub(1);
                    if depth == 0 && xml_local_name(end.name().as_ref()) == "definedName" {
                        in_name = false;
                        entries.push(DefinedNameEntry {
                            name: current_name.take(),
                            local_sheet_id: current_local_sheet_id.take(),
                            invalid_local_sheet_id: current_invalid_local_id,
                            body: std::mem::take(&mut current_body),
                        });
                        current_invalid_local_id = false;
                    }
                }
            }
            Ok(Event::Text(chunk)) if in_name => {
                current_body.push_str(&chunk.xml10_content());
            }
            Ok(Event::CData(chunk)) if in_name => {
                current_body.push_str(&chunk.xml10_content());
            }
            Ok(Event::GeneralRef(reference)) if in_name => {
                if let Ok(Some(ch)) = reference.resolve_char_ref() {
                    current_body.push(ch);
                } else {
                    match reference.as_ref() {
                        "lt" => current_body.push('<'),
                        "gt" => current_body.push('>'),
                        "amp" => current_body.push('&'),
                        "apos" => current_body.push('\''),
                        "quot" => current_body.push('"'),
                        _ => {}
                    }
                }
            }
            Ok(_) => {}
            Err(error) => return Err(format!("malformed xl/workbook.xml: {error}")),
        }
    }
    Ok(entries)
}

#[derive(Debug, Default)]
struct FormulaRefs {
    has_external_ref: bool,
    single_sheets: Vec<String>,
    sheet_spans: Vec<(String, String)>,
    qualified_idents: Vec<(String, String)>,
    unqualified_idents: Vec<String>,
}

fn is_formula_token_char(ch: char) -> bool {
    ch.is_alphanumeric() || matches!(ch, '_' | '.' | '\\' | '?' | '$')
}

fn content_has_external_workbook_index(content: &str) -> bool {
    let bytes = content.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'[' {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            if j > i + 1 && j < bytes.len() && bytes[j] == b']' {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn extract_formula_refs(formula: &str) -> FormulaRefs {
    let chars: Vec<char> = formula.chars().collect();
    let len = chars.len();
    let mut refs = FormulaRefs::default();
    let mut i = 0usize;
    let mut last_single_sheet: Option<String> = None;

    while i < len {
        let ch = chars[i];
        // Ignore double-quoted string literals completely (handling `""` escapes).
        if ch == '"' {
            last_single_sheet = None;
            i += 1;
            while i < len {
                if chars[i] == '"' {
                    if i + 1 < len && chars[i + 1] == '"' {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }

        // Single-quoted sheet, 3D span, or external workbook reference (handling `''` escapes).
        if ch == '\'' {
            last_single_sheet = None;
            i += 1;
            let mut content = String::new();
            while i < len {
                if chars[i] == '\'' {
                    if i + 1 < len && chars[i + 1] == '\'' {
                        content.push('\'');
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                content.push(chars[i]);
                i += 1;
            }
            if i < len && chars[i] == '!' {
                i += 1;
                if content_has_external_workbook_index(&content) {
                    refs.has_external_ref = true;
                } else if let Some((start_sheet, end_sheet)) = content.split_once(':') {
                    refs.sheet_spans
                        .push((start_sheet.to_string(), end_sheet.to_string()));
                } else if !content.is_empty() {
                    refs.single_sheets.push(content.clone());
                    last_single_sheet = Some(content);
                }
                continue;
            }
            if i < len && chars[i] == ':' {
                let mut j = i + 1;
                let mut end_content = String::new();
                if j < len && chars[j] == '\'' {
                    j += 1;
                    while j < len {
                        if chars[j] == '\'' {
                            if j + 1 < len && chars[j + 1] == '\'' {
                                end_content.push('\'');
                                j += 2;
                                continue;
                            }
                            j += 1;
                            break;
                        }
                        end_content.push(chars[j]);
                        j += 1;
                    }
                } else {
                    while j < len && is_formula_token_char(chars[j]) {
                        end_content.push(chars[j]);
                        j += 1;
                    }
                }
                if j < len && chars[j] == '!' {
                    i = j + 1;
                    if content_has_external_workbook_index(&content)
                        || content_has_external_workbook_index(&end_content)
                    {
                        refs.has_external_ref = true;
                    } else {
                        refs.sheet_spans.push((content, end_content));
                    }
                    continue;
                }
            }
            continue;
        }

        // Unquoted external workbook index like `[1]Sheet!A1`.
        if ch == '[' {
            last_single_sheet = None;
            let mut j = i + 1;
            while j < len && chars[j].is_ascii_digit() {
                j += 1;
            }
            if j > i + 1 && j < len && chars[j] == ']' {
                let mut k = j + 1;
                let mut matched_ext = false;
                while k < len
                    && !matches!(
                        chars[k],
                        ',' | ';'
                            | ')'
                            | '('
                            | '+'
                            | '-'
                            | '*'
                            | '/'
                            | '^'
                            | '&'
                            | '='
                            | '<'
                            | '>'
                            | '"'
                    )
                {
                    if chars[k] == '!' {
                        matched_ext = true;
                        break;
                    }
                    k += 1;
                }
                if matched_ext {
                    refs.has_external_ref = true;
                    i = k + 1;
                    continue;
                }
            }
            i += 1;
            continue;
        }

        if is_formula_token_char(ch) {
            let mut tok = String::new();
            while i < len && is_formula_token_char(chars[i]) {
                tok.push(chars[i]);
                i += 1;
            }
            if i < len && chars[i] == '!' {
                i += 1;
                refs.single_sheets.push(tok.clone());
                last_single_sheet = Some(tok);
                continue;
            }
            if i < len && chars[i] == ':' && last_single_sheet.is_none() {
                let mut j = i + 1;
                let mut end_tok = String::new();
                if j < len && chars[j] == '\'' {
                    j += 1;
                    while j < len {
                        if chars[j] == '\'' {
                            if j + 1 < len && chars[j + 1] == '\'' {
                                end_tok.push('\'');
                                j += 2;
                                continue;
                            }
                            j += 1;
                            break;
                        }
                        end_tok.push(chars[j]);
                        j += 1;
                    }
                } else {
                    while j < len && is_formula_token_char(chars[j]) {
                        end_tok.push(chars[j]);
                        j += 1;
                    }
                }
                if j < len && chars[j] == '!' {
                    i = j + 1;
                    if content_has_external_workbook_index(&end_tok) {
                        refs.has_external_ref = true;
                    } else {
                        refs.sheet_spans.push((tok, end_tok));
                    }
                    last_single_sheet = None;
                    continue;
                }
            }
            let is_func_call = i < len && chars[i] == '(';
            let is_pure_number = tok.chars().all(|c| c.is_ascii_digit() || c == '.');
            let qualified = last_single_sheet.take();
            if !is_func_call && !is_pure_number && !tok.is_empty() {
                if let Some(sheet) = qualified {
                    refs.qualified_idents.push((sheet, tok));
                } else {
                    refs.unqualified_idents.push(tok);
                }
            }
            continue;
        }

        if !ch.is_whitespace() {
            last_single_sheet = None;
        }
        i += 1;
    }

    refs
}

struct FormulaDepContext {
    sheet_name_to_idx: HashMap<String, usize>,
    hidden_sheet_indices: HashSet<usize>,
    hidden_sheet_names_lower: HashSet<String>,
    strip_external_links: bool,
    all_local_names: HashSet<(usize, String)>,
    dropped_local_names: HashSet<(usize, String)>,
    dropped_global_names: HashSet<String>,
}

impl FormulaDepContext {
    fn is_sheet_hidden_single(&self, name: &str) -> bool {
        let lower = name.to_lowercase();
        if self.hidden_sheet_names_lower.contains(&lower) {
            return true;
        }
        self.sheet_name_to_idx
            .get(&lower)
            .is_some_and(|idx| self.hidden_sheet_indices.contains(idx))
    }

    fn is_sheet_span_hitting_hidden(&self, start: &str, end: &str) -> bool {
        let start_lower = start.to_lowercase();
        let end_lower = end.to_lowercase();
        if self.hidden_sheet_names_lower.contains(&start_lower)
            || self.hidden_sheet_names_lower.contains(&end_lower)
        {
            return true;
        }
        let (Some(&i), Some(&j)) = (
            self.sheet_name_to_idx.get(&start_lower),
            self.sheet_name_to_idx.get(&end_lower),
        ) else {
            return false;
        };
        let (lo, hi) = if i <= j { (i, j) } else { (j, i) };
        (lo..=hi).any(|idx| self.hidden_sheet_indices.contains(&idx))
    }

    fn is_ident_dropped(&self, scope_sheet_idx: Option<usize>, ident: &str) -> bool {
        let lower = ident.to_lowercase();
        if let Some(sheet_idx) = scope_sheet_idx {
            if self.all_local_names.contains(&(sheet_idx, lower.clone())) {
                return self.dropped_local_names.contains(&(sheet_idx, lower));
            }
        }
        self.dropped_global_names.contains(&lower)
    }

    fn formula_tainted(&self, formula: &str, current_sheet_idx: Option<usize>) -> bool {
        let refs = extract_formula_refs(formula);
        if self.strip_external_links && refs.has_external_ref {
            return true;
        }
        if refs
            .single_sheets
            .iter()
            .any(|name| self.is_sheet_hidden_single(name))
        {
            return true;
        }
        if refs
            .sheet_spans
            .iter()
            .any(|(start, end)| self.is_sheet_span_hitting_hidden(start, end))
        {
            return true;
        }
        for (sheet_name, ident) in &refs.qualified_idents {
            let target_idx = self
                .sheet_name_to_idx
                .get(&sheet_name.to_lowercase())
                .copied();
            if self.is_ident_dropped(target_idx, ident) {
                return true;
            }
        }
        for ident in &refs.unqualified_idents {
            if self.is_ident_dropped(current_sheet_idx, ident) {
                return true;
            }
        }
        false
    }
}

fn is_xlsx_error_value(text: &str) -> bool {
    matches!(
        text.trim().to_ascii_uppercase().as_str(),
        "#NULL!"
            | "#DIV/0!"
            | "#VALUE!"
            | "#REF!"
            | "#NAME?"
            | "#NUM!"
            | "#N/A"
            | "#GETTING_DATA"
            | "#SPILL!"
            | "#CALC!"
    )
}

#[derive(Default)]
struct WorksheetCellScan {
    cell_ref: Option<String>,
    tag_prefix: String,
    cell_type: Option<String>,
    has_formula: bool,
    formula_text: String,
    shared_si: Option<String>,
    has_cached_value: bool,
    has_inline_str: bool,
    cached_v_text: String,
}

impl WorksheetCellScan {
    fn has_cached_error(&self) -> bool {
        self.cell_type
            .as_deref()
            .is_some_and(|t| t.eq_ignore_ascii_case("e"))
            || is_xlsx_error_value(&self.cached_v_text)
    }

    fn is_t_str(&self) -> bool {
        self.cell_type
            .as_deref()
            .is_some_and(|t| t.eq_ignore_ascii_case("str"))
    }
}

struct BakeWorksheetOutcome {
    bytes: Vec<u8>,
    baked_count: usize,
    uncached_cells: Vec<String>,
    error_cells: Vec<String>,
}

fn rewrite_baked_cell_start(
    start: &BytesStart<'_>,
    strip_t_attr: bool,
    promote_to_inline_str: bool,
) -> BytesStart<'static> {
    let tag_name = start.name().as_ref().to_string();
    let attrs = element_attrs(start);
    let mut out = BytesStart::new(tag_name);
    let mut wrote_t = false;
    for (key, value) in &attrs {
        if key == "t" {
            if strip_t_attr {
                continue;
            }
            if promote_to_inline_str {
                out.push_attribute(("t", "inlineStr"));
                wrote_t = true;
                continue;
            }
        }
        out.push_attribute((key.as_str(), value.as_str()));
    }
    if promote_to_inline_str && !wrote_t {
        out.push_attribute(("t", "inlineStr"));
    }
    out
}

fn bake_xlsx_worksheet_formulas(
    raw: &[u8],
    dep_ctx: &FormulaDepContext,
    current_sheet_idx: Option<usize>,
) -> Result<BakeWorksheetOutcome, String> {
    let text = decode_xml_utf8(raw)?;
    let mut reader = XmlReader::from_str(text);
    let mut cells: Vec<WorksheetCellScan> = Vec::new();
    let mut tainted_shared_si: HashSet<String> = HashSet::new();

    let mut in_cell = false;
    let mut current_cell = WorksheetCellScan::default();
    let mut in_formula = false;
    let mut formula_depth = 0usize;
    let mut in_v = false;
    let mut v_depth = 0usize;

    loop {
        match reader.read_event() {
            Ok(Event::Eof) => break,
            Ok(Event::Start(start)) => {
                let raw_name = start.name().as_ref().to_string();
                let name = xml_local_name(&raw_name);
                if !in_cell && name == "c" {
                    in_cell = true;
                    current_cell = WorksheetCellScan::default();
                    current_cell.tag_prefix = xml_prefix(&raw_name).to_string();
                    let attrs = element_attrs(&start);
                    current_cell.cell_ref = attr_exact(&attrs, "r").map(str::to_string);
                    current_cell.cell_type = attr_exact(&attrs, "t").map(str::to_string);
                } else if in_cell && !in_formula && !in_v && name == "f" {
                    current_cell.has_formula = true;
                    in_formula = true;
                    formula_depth = 1;
                    let attrs = element_attrs(&start);
                    if attr_exact(&attrs, "t")
                        .is_some_and(|kind| kind.eq_ignore_ascii_case("shared"))
                    {
                        current_cell.shared_si =
                            attr_exact(&attrs, "si").map(std::string::ToString::to_string);
                    }
                } else if in_formula {
                    formula_depth += 1;
                } else if in_cell && !in_v && name == "v" {
                    current_cell.has_cached_value = true;
                    in_v = true;
                    v_depth = 1;
                } else if in_v {
                    v_depth += 1;
                } else if in_cell && name == "is" {
                    current_cell.has_cached_value = true;
                    current_cell.has_inline_str = true;
                }
            }
            Ok(Event::Empty(empty)) => {
                let name = xml_local_name(empty.name().as_ref());
                if !in_cell && name == "c" {
                    cells.push(WorksheetCellScan::default());
                } else if in_cell && !in_formula && !in_v && name == "f" {
                    current_cell.has_formula = true;
                    let attrs = element_attrs(&empty);
                    if attr_exact(&attrs, "t")
                        .is_some_and(|kind| kind.eq_ignore_ascii_case("shared"))
                    {
                        current_cell.shared_si =
                            attr_exact(&attrs, "si").map(std::string::ToString::to_string);
                    }
                } else if in_cell && name == "v" {
                    if current_cell.is_t_str() {
                        current_cell.has_cached_value = true;
                    }
                } else if in_cell && name == "is" {
                    current_cell.has_cached_value = true;
                    current_cell.has_inline_str = true;
                }
            }
            Ok(Event::Text(chunk)) if in_formula => {
                current_cell.formula_text.push_str(&chunk.xml10_content());
            }
            Ok(Event::CData(chunk)) if in_formula => {
                current_cell.formula_text.push_str(&chunk.xml10_content());
            }
            Ok(Event::GeneralRef(reference)) if in_formula => {
                if let Ok(Some(ch)) = reference.resolve_char_ref() {
                    current_cell.formula_text.push(ch);
                } else {
                    match reference.as_ref() {
                        "lt" => current_cell.formula_text.push('<'),
                        "gt" => current_cell.formula_text.push('>'),
                        "amp" => current_cell.formula_text.push('&'),
                        "apos" => current_cell.formula_text.push('\''),
                        "quot" => current_cell.formula_text.push('"'),
                        _ => {}
                    }
                }
            }
            Ok(Event::Text(chunk)) if in_v => {
                current_cell.cached_v_text.push_str(&chunk.xml10_content());
            }
            Ok(Event::CData(chunk)) if in_v => {
                current_cell.cached_v_text.push_str(&chunk.xml10_content());
            }
            Ok(Event::GeneralRef(reference)) if in_v => {
                if let Ok(Some(ch)) = reference.resolve_char_ref() {
                    current_cell.cached_v_text.push(ch);
                } else {
                    match reference.as_ref() {
                        "lt" => current_cell.cached_v_text.push('<'),
                        "gt" => current_cell.cached_v_text.push('>'),
                        "amp" => current_cell.cached_v_text.push('&'),
                        "apos" => current_cell.cached_v_text.push('\''),
                        "quot" => current_cell.cached_v_text.push('"'),
                        _ => {}
                    }
                }
            }
            Ok(Event::End(end)) => {
                let name = xml_local_name(end.name().as_ref());
                if in_formula {
                    formula_depth = formula_depth.saturating_sub(1);
                    if formula_depth == 0 && name == "f" {
                        in_formula = false;
                    }
                } else if in_v {
                    v_depth = v_depth.saturating_sub(1);
                    if v_depth == 0 && name == "v" {
                        in_v = false;
                    }
                } else if in_cell && name == "c" {
                    in_cell = false;
                    if current_cell.has_formula
                        && dep_ctx.formula_tainted(&current_cell.formula_text, current_sheet_idx)
                    {
                        if let Some(si) = &current_cell.shared_si {
                            tainted_shared_si.insert(si.clone());
                        }
                    }
                    cells.push(std::mem::take(&mut current_cell));
                }
            }
            Ok(_) => {}
            Err(error) => return Err(format!("malformed worksheet XML: {error}")),
        }
    }

    let mut cells_to_bake: HashSet<usize> = HashSet::new();
    let mut uncached_cells: Vec<String> = Vec::new();
    let mut error_cells: Vec<String> = Vec::new();
    for (idx, cell) in cells.iter().enumerate() {
        if !cell.has_formula {
            continue;
        }
        let tainted_shared = cell
            .shared_si
            .as_ref()
            .is_some_and(|si| tainted_shared_si.contains(si));
        if tainted_shared || dep_ctx.formula_tainted(&cell.formula_text, current_sheet_idx) {
            cells_to_bake.insert(idx);
            let label = cell
                .cell_ref
                .clone()
                .unwrap_or_else(|| format!("cell#{idx}"));
            if cell.has_cached_error() {
                error_cells.push(label);
            } else if !cell.has_cached_value {
                uncached_cells.push(label);
            }
        }
    }

    if cells_to_bake.is_empty() {
        return Ok(BakeWorksheetOutcome {
            bytes: raw.to_vec(),
            baked_count: 0,
            uncached_cells,
            error_cells,
        });
    }

    let mut reader = XmlReader::from_str(text);
    let mut writer = XmlWriter::new(Vec::new());
    let mut cell_idx: Option<usize> = None;
    let mut next_cell_idx = 0usize;
    let mut skip_sub_depth = 0usize;

    loop {
        match reader.read_event() {
            Ok(Event::Eof) => break,
            Ok(event) => {
                if skip_sub_depth > 0 {
                    match &event {
                        Event::Start(_) => skip_sub_depth += 1,
                        Event::End(_) => {
                            skip_sub_depth = skip_sub_depth.saturating_sub(1);
                        }
                        _ => {}
                    }
                    continue;
                }
                match &event {
                    Event::Start(start) => {
                        let name = xml_local_name(start.name().as_ref());
                        if cell_idx.is_none() && name == "c" {
                            let idx = next_cell_idx;
                            cell_idx = Some(idx);
                            next_cell_idx += 1;
                            if cells_to_bake.contains(&idx) {
                                let scan = &cells[idx];
                                let cached_err = scan.has_cached_error();
                                let strip_t = !scan.has_cached_value || cached_err;
                                let promote_inline = !cached_err
                                    && scan.has_cached_value
                                    && !scan.has_inline_str
                                    && scan.is_t_str();
                                if strip_t || promote_inline {
                                    let rewritten_c =
                                        rewrite_baked_cell_start(start, strip_t, promote_inline);
                                    writer.write_event(Event::Start(rewritten_c)).map_err(
                                        |error| format!("failed to serialize baked <c>: {error}"),
                                    )?;
                                    continue;
                                }
                            }
                        } else if let Some(active_idx) = cell_idx {
                            if cells_to_bake.contains(&active_idx) {
                                let scan = &cells[active_idx];
                                let cached_err = scan.has_cached_error();
                                let skip_v = name == "v"
                                    && (!scan.has_cached_value
                                        || cached_err
                                        || (!scan.has_inline_str && scan.is_t_str()));
                                let skip_is = name == "is" && cached_err;
                                if name == "f" || skip_v || skip_is {
                                    skip_sub_depth = 1;
                                    continue;
                                }
                            }
                        }
                    }
                    Event::Empty(empty) => {
                        let name = xml_local_name(empty.name().as_ref());
                        if cell_idx.is_none() && name == "c" {
                            next_cell_idx += 1;
                        } else if let Some(active_idx) = cell_idx {
                            if cells_to_bake.contains(&active_idx) {
                                let scan = &cells[active_idx];
                                let cached_err = scan.has_cached_error();
                                let skip_v = name == "v"
                                    && (!scan.has_cached_value
                                        || cached_err
                                        || (!scan.has_inline_str && scan.is_t_str()));
                                let skip_is = name == "is" && cached_err;
                                if name == "f" || skip_v || skip_is {
                                    continue;
                                }
                            }
                        }
                    }
                    Event::End(end) => {
                        let name = xml_local_name(end.name().as_ref());
                        if let Some(active_idx) = cell_idx {
                            if name == "c" {
                                if cells_to_bake.contains(&active_idx) {
                                    let scan = &cells[active_idx];
                                    let promote_inline = !scan.has_cached_error()
                                        && scan.has_cached_value
                                        && !scan.has_inline_str
                                        && scan.is_t_str();
                                    if promote_inline {
                                        let is_tag = prefixed_tag(&scan.tag_prefix, "is");
                                        let t_tag = prefixed_tag(&scan.tag_prefix, "t");
                                        writer
                                            .write_event(Event::Start(BytesStart::new(
                                                is_tag.as_str(),
                                            )))
                                            .map_err(|error| {
                                                format!("failed to serialize <is>: {error}")
                                            })?;
                                        let mut t_start = BytesStart::new(t_tag.as_str());
                                        t_start.push_attribute(("xml:space", "preserve"));
                                        writer.write_event(Event::Start(t_start)).map_err(
                                            |error| format!("failed to serialize <t>: {error}"),
                                        )?;
                                        writer
                                            .write_event(Event::Text(
                                                quick_xml::events::BytesText::new(
                                                    &scan.cached_v_text,
                                                ),
                                            ))
                                            .map_err(|error| {
                                                format!(
                                                    "failed to serialize inlineStr text: {error}"
                                                )
                                            })?;
                                        writer
                                            .write_event(Event::End(
                                                quick_xml::events::BytesEnd::new(t_tag.as_str()),
                                            ))
                                            .map_err(|error| {
                                                format!("failed to serialize </t>: {error}")
                                            })?;
                                        writer
                                            .write_event(Event::End(
                                                quick_xml::events::BytesEnd::new(is_tag.as_str()),
                                            ))
                                            .map_err(|error| {
                                                format!("failed to serialize </is>: {error}")
                                            })?;
                                    }
                                }
                                cell_idx = None;
                            }
                        }
                    }
                    _ => {}
                }
                writer
                    .write_event(event)
                    .map_err(|error| format!("failed to serialize worksheet XML: {error}"))?;
            }
            Err(error) => return Err(format!("malformed worksheet XML: {error}")),
        }
    }

    Ok(BakeWorksheetOutcome {
        bytes: writer.into_inner(),
        baked_count: cells_to_bake.len(),
        uncached_cells,
        error_cells,
    })
}

fn is_dangling_external_ref_rid(
    rid: &str,
    removed_external_rids: &HashSet<String>,
    non_external_rids: &HashSet<String>,
) -> bool {
    removed_external_rids.contains(rid) || !non_external_rids.contains(rid)
}

fn workbook_has_external_references_wrapper(raw: &[u8]) -> Result<bool, String> {
    let text = decode_xml_utf8(raw)?;
    let mut reader = XmlReader::from_str(text);
    loop {
        match reader.read_event() {
            Ok(Event::Eof) => return Ok(false),
            Ok(Event::Start(start) | Event::Empty(start)) => {
                if xml_local_name(start.name().as_ref()) == "externalReferences" {
                    return Ok(true);
                }
            }
            Ok(_) => {}
            Err(error) => return Err(format!("malformed xl/workbook.xml: {error}")),
        }
    }
}

fn count_workbook_external_refs(
    raw: &[u8],
    removed_external_rids: &HashSet<String>,
    non_external_rids: &HashSet<String>,
) -> Result<(usize, usize), String> {
    let text = decode_xml_utf8(raw)?;
    let mut reader = XmlReader::from_str(text);
    let mut surviving = 0usize;
    let mut dropped = 0usize;
    loop {
        match reader.read_event() {
            Ok(Event::Eof) => break,
            Ok(Event::Start(start) | Event::Empty(start)) => {
                if xml_local_name(start.name().as_ref()) != "externalReference" {
                    continue;
                }
                let attrs = element_attrs(&start);
                let rid = attr_by_local(&attrs, "id").unwrap_or_default();
                if is_dangling_external_ref_rid(rid, removed_external_rids, non_external_rids) {
                    dropped += 1;
                } else {
                    surviving += 1;
                }
            }
            Ok(_) => {}
            Err(error) => return Err(format!("malformed xl/workbook.xml: {error}")),
        }
    }
    Ok((surviving, dropped))
}

#[allow(clippy::too_many_arguments)]
fn rewrite_workbook_xml(
    raw: &[u8],
    strip_hidden_sheets: bool,
    drop_defined: &HashSet<usize>,
    local_sheet_remap: &HashMap<usize, usize>,
    removed_external_rids: &HashSet<String>,
    non_external_rids: &HashSet<String>,
    strip_external_refs: bool,
    keep_external_refs_wrapper: bool,
) -> Result<(Vec<u8>, usize, usize), String> {
    let text = decode_xml_utf8(raw)?;
    let mut reader = XmlReader::from_str(text);
    let mut writer = XmlWriter::new(Vec::new());
    let mut skip_depth = 0usize;
    let mut skipping_ext_wrapper = false;
    let mut defined_index = 0usize;
    let mut reindexed_defined_names = 0usize;
    let mut stripped_external_ref_elements = 0usize;

    loop {
        match reader.read_event() {
            Ok(Event::Eof) => break,
            Ok(event) => {
                if skip_depth > 0 {
                    match &event {
                        Event::Start(start) => {
                            if skipping_ext_wrapper
                                && xml_local_name(start.name().as_ref()) == "externalReference"
                            {
                                stripped_external_ref_elements += 1;
                            }
                            skip_depth += 1;
                        }
                        Event::Empty(empty) => {
                            if skipping_ext_wrapper
                                && xml_local_name(empty.name().as_ref()) == "externalReference"
                            {
                                stripped_external_ref_elements += 1;
                            }
                        }
                        Event::End(_) => {
                            skip_depth = skip_depth.saturating_sub(1);
                            if skip_depth == 0 {
                                skipping_ext_wrapper = false;
                            }
                        }
                        _ => {}
                    }
                    continue;
                }
                match &event {
                    Event::Start(start) | Event::Empty(start) => {
                        let is_start = matches!(&event, Event::Start(_));
                        let name = xml_local_name(start.name().as_ref());
                        if strip_hidden_sheets && name == "sheet" {
                            let attrs = element_attrs(start);
                            let state = attr_exact(&attrs, "state").unwrap_or_default();
                            if state.eq_ignore_ascii_case("hidden")
                                || state.eq_ignore_ascii_case("veryHidden")
                            {
                                if is_start {
                                    skip_depth = 1;
                                }
                                continue;
                            }
                        } else if name == "definedName" {
                            let index = defined_index;
                            defined_index += 1;
                            if drop_defined.contains(&index) {
                                if is_start {
                                    skip_depth = 1;
                                }
                                continue;
                            }
                            if strip_hidden_sheets {
                                let attrs = element_attrs(start);
                                if let Some(raw_local) = attr_exact(&attrs, "localSheetId") {
                                    if let Ok(old_idx) = raw_local.trim().parse::<usize>() {
                                        if let Some(&new_idx) = local_sheet_remap.get(&old_idx) {
                                            if new_idx != old_idx {
                                                let new_val = new_idx.to_string();
                                                let rewritten = rewrite_bytes_start_attr(
                                                    start,
                                                    "localSheetId",
                                                    &new_val,
                                                );
                                                reindexed_defined_names += 1;
                                                let out_ev = if is_start {
                                                    Event::Start(rewritten)
                                                } else {
                                                    Event::Empty(rewritten)
                                                };
                                                writer.write_event(out_ev).map_err(|error| {
                                                    format!("failed to serialize XML: {error}")
                                                })?;
                                                continue;
                                            }
                                        }
                                    }
                                }
                            }
                        } else if strip_external_refs && name == "externalReferences" {
                            if !keep_external_refs_wrapper {
                                if is_start {
                                    skip_depth = 1;
                                    skipping_ext_wrapper = true;
                                }
                                continue;
                            }
                        } else if strip_external_refs && name == "externalReference" {
                            let attrs = element_attrs(start);
                            let rid = attr_by_local(&attrs, "id").unwrap_or_default();
                            if is_dangling_external_ref_rid(
                                rid,
                                removed_external_rids,
                                non_external_rids,
                            ) {
                                stripped_external_ref_elements += 1;
                                if is_start {
                                    skip_depth = 1;
                                }
                                continue;
                            }
                        }
                    }
                    _ => {}
                }
                writer
                    .write_event(event)
                    .map_err(|error| format!("failed to serialize XML: {error}"))?;
            }
            Err(error) => return Err(format!("malformed XML part: {error}")),
        }
    }
    Ok((
        writer.into_inner(),
        reindexed_defined_names,
        stripped_external_ref_elements,
    ))
}

struct SharedStringsRebuildOutcome {
    removed_entries: usize,
}

fn collect_worksheet_shared_string_refs(
    raw: &[u8],
    refs: &mut BTreeSet<usize>,
    all_refs_in_order: &mut Vec<usize>,
) -> Result<(), String> {
    let text = decode_xml_utf8(raw)?;
    let mut reader = XmlReader::from_str(text);
    let mut in_cell = false;
    let mut cell_is_s = false;
    let mut in_v = false;
    let mut in_f = false;
    let mut v_buf = String::new();
    loop {
        match reader.read_event() {
            Ok(Event::Eof) => break,
            Ok(Event::Start(start)) => {
                let name = xml_local_name(start.name().as_ref());
                if !in_cell && name == "c" {
                    in_cell = true;
                    let attrs = element_attrs(&start);
                    cell_is_s =
                        attr_exact(&attrs, "t").is_some_and(|t| t.eq_ignore_ascii_case("s"));
                } else if in_cell && name == "f" {
                    in_f = true;
                } else if in_cell && cell_is_s && !in_f && name == "v" {
                    in_v = true;
                    v_buf.clear();
                }
            }
            Ok(Event::Text(t)) if in_v => v_buf.push_str(&t.xml10_content()),
            Ok(Event::CData(t)) if in_v => v_buf.push_str(&t.xml10_content()),
            Ok(Event::GeneralRef(reference)) if in_v => {
                if let Ok(Some(ch)) = reference.resolve_char_ref() {
                    v_buf.push(ch);
                }
            }
            Ok(Event::End(end)) => {
                let name = xml_local_name(end.name().as_ref());
                if in_f && name == "f" {
                    in_f = false;
                } else if in_v && name == "v" {
                    in_v = false;
                    if let Ok(idx) = v_buf.trim().parse::<usize>() {
                        refs.insert(idx);
                        all_refs_in_order.push(idx);
                    }
                    v_buf.clear();
                } else if in_cell && name == "c" {
                    in_cell = false;
                    cell_is_s = false;
                }
            }
            Ok(_) => {}
            Err(error) => return Err(format!("malformed worksheet XML: {error}")),
        }
    }
    Ok(())
}

struct ParsedSharedStrings {
    prefix: Vec<u8>,
    sst_start: Option<BytesStart<'static>>,
    sst_tag_name: String,
    entries: Vec<Vec<u8>>,
    suffix: Vec<u8>,
}

fn parse_shared_strings_parts(raw: &[u8]) -> Result<ParsedSharedStrings, String> {
    let text = decode_xml_utf8(raw)?;
    let mut reader = XmlReader::from_str(text);
    let mut prefix_writer = XmlWriter::new(Vec::new());
    let mut suffix_writer = XmlWriter::new(Vec::new());
    let mut sst_start: Option<BytesStart<'static>> = None;
    let mut sst_tag_name = "sst".to_string();
    let mut entries: Vec<Vec<u8>> = Vec::new();
    let mut in_sst = false;
    let mut seen_sst_end = false;
    let mut si_writer: Option<XmlWriter<Vec<u8>>> = None;
    let mut si_depth = 0usize;

    loop {
        match reader.read_event() {
            Ok(Event::Eof) => break,
            Ok(event) => {
                if let Some(writer) = si_writer.as_mut() {
                    let is_start = matches!(&event, Event::Start(_));
                    let is_end = matches!(&event, Event::End(_));
                    writer
                        .write_event(event)
                        .map_err(|error| format!("failed to copy shared string entry: {error}"))?;
                    if is_start {
                        si_depth += 1;
                    } else if is_end {
                        si_depth = si_depth.saturating_sub(1);
                    }
                    if si_depth == 0 {
                        if let Some(done) = si_writer.take() {
                            entries.push(done.into_inner());
                        }
                    }
                    continue;
                }
                if !in_sst && !seen_sst_end {
                    let sst_info = match &event {
                        Event::Start(start) if xml_local_name(start.name().as_ref()) == "sst" => {
                            Some((
                                true,
                                start.name().as_ref().to_string(),
                                clone_bytes_start_owned(start),
                            ))
                        }
                        Event::Empty(empty) if xml_local_name(empty.name().as_ref()) == "sst" => {
                            Some((
                                false,
                                empty.name().as_ref().to_string(),
                                clone_bytes_start_owned(empty),
                            ))
                        }
                        _ => None,
                    };
                    if let Some((is_start, tag_name, owned_start)) = sst_info {
                        sst_tag_name = tag_name;
                        sst_start = Some(owned_start);
                        if is_start {
                            in_sst = true;
                        } else {
                            seen_sst_end = true;
                        }
                    } else {
                        prefix_writer.write_event(event).map_err(|error| {
                            format!("failed to serialize sharedStrings prefix: {error}")
                        })?;
                    }
                } else if in_sst {
                    let is_si_start = matches!(
                        &event,
                        Event::Start(start) if xml_local_name(start.name().as_ref()) == "si"
                    );
                    let is_si_empty = matches!(
                        &event,
                        Event::Empty(empty) if xml_local_name(empty.name().as_ref()) == "si"
                    );
                    let is_sst_end = matches!(
                        &event,
                        Event::End(end) if xml_local_name(end.name().as_ref()) == "sst"
                    );
                    if is_si_start {
                        let mut writer = XmlWriter::new(Vec::new());
                        writer.write_event(event).map_err(|error| {
                            format!("failed to start shared string entry: {error}")
                        })?;
                        si_writer = Some(writer);
                        si_depth = 1;
                    } else if is_si_empty {
                        let mut writer = XmlWriter::new(Vec::new());
                        writer.write_event(event).map_err(|error| {
                            format!("failed to write empty shared string entry: {error}")
                        })?;
                        entries.push(writer.into_inner());
                    } else if is_sst_end {
                        in_sst = false;
                        seen_sst_end = true;
                    }
                } else {
                    suffix_writer.write_event(event).map_err(|error| {
                        format!("failed to serialize sharedStrings suffix: {error}")
                    })?;
                }
            }
            Err(error) => return Err(format!("malformed xl/sharedStrings.xml: {error}")),
        }
    }

    Ok(ParsedSharedStrings {
        prefix: prefix_writer.into_inner(),
        sst_start,
        sst_tag_name,
        entries,
        suffix: suffix_writer.into_inner(),
    })
}

fn rewrite_sst_start(
    start: &BytesStart<'_>,
    total_refs: usize,
    unique_count: usize,
) -> BytesStart<'static> {
    let tag_name = start.name().as_ref().to_string();
    let attrs = element_attrs(start);
    let mut out = BytesStart::new(tag_name);
    let mut wrote_count = false;
    let mut wrote_unique = false;
    let count_str = total_refs.to_string();
    let unique_str = unique_count.to_string();
    for (key, value) in &attrs {
        if key == "count" {
            out.push_attribute(("count", count_str.as_str()));
            wrote_count = true;
        } else if key == "uniqueCount" {
            out.push_attribute(("uniqueCount", unique_str.as_str()));
            wrote_unique = true;
        } else {
            out.push_attribute((key.as_str(), value.as_str()));
        }
    }
    if !wrote_count {
        out.push_attribute(("count", count_str.as_str()));
    }
    if !wrote_unique {
        out.push_attribute(("uniqueCount", unique_str.as_str()));
    }
    out
}

fn remap_worksheet_shared_string_indices(
    raw: &[u8],
    old_to_new: &HashMap<usize, usize>,
) -> Result<(Vec<u8>, bool), String> {
    let text = decode_xml_utf8(raw)?;
    let mut reader = XmlReader::from_str(text);
    let mut writer = XmlWriter::new(Vec::new());
    let mut in_cell = false;
    let mut cell_is_s = false;
    let mut in_f = false;
    let mut in_v = false;
    let mut v_buf = String::new();
    let mut changed = false;

    loop {
        match reader.read_event() {
            Ok(Event::Eof) => break,
            Ok(event) => {
                if in_v {
                    let is_v_end = matches!(
                        &event,
                        Event::End(end) if xml_local_name(end.name().as_ref()) == "v"
                    );
                    let consumed = match &event {
                        Event::Text(chunk) => {
                            v_buf.push_str(&chunk.xml10_content());
                            true
                        }
                        Event::CData(chunk) => {
                            v_buf.push_str(&chunk.xml10_content());
                            true
                        }
                        Event::GeneralRef(reference) => {
                            if let Ok(Some(ch)) = reference.resolve_char_ref() {
                                v_buf.push(ch);
                            }
                            true
                        }
                        _ => false,
                    };
                    if consumed {
                        continue;
                    }
                    if is_v_end {
                        in_v = false;
                        let trimmed = v_buf.trim();
                        let out_text = if let Ok(old_idx) = trimmed.parse::<usize>() {
                            if let Some(&new_idx) = old_to_new.get(&old_idx) {
                                if new_idx != old_idx {
                                    changed = true;
                                }
                                new_idx.to_string()
                            } else {
                                v_buf.clone()
                            }
                        } else {
                            v_buf.clone()
                        };
                        writer
                            .write_event(Event::Text(quick_xml::events::BytesText::new(&out_text)))
                            .map_err(|error| {
                                format!("failed to serialize remapped shared string index: {error}")
                            })?;
                        v_buf.clear();
                        writer
                            .write_event(event)
                            .map_err(|error| format!("failed to serialize </v>: {error}"))?;
                        continue;
                    }
                }
                match &event {
                    Event::Start(start) => {
                        let name = xml_local_name(start.name().as_ref());
                        if !in_cell && name == "c" {
                            in_cell = true;
                            let attrs = element_attrs(start);
                            cell_is_s = attr_exact(&attrs, "t")
                                .is_some_and(|t| t.eq_ignore_ascii_case("s"));
                        } else if in_cell && name == "f" {
                            in_f = true;
                        } else if in_cell && cell_is_s && !in_f && name == "v" {
                            in_v = true;
                            v_buf.clear();
                        }
                    }
                    Event::End(end) => {
                        let name = xml_local_name(end.name().as_ref());
                        if in_f && name == "f" {
                            in_f = false;
                        } else if in_cell && name == "c" {
                            in_cell = false;
                            cell_is_s = false;
                        }
                    }
                    _ => {}
                }
                writer
                    .write_event(event)
                    .map_err(|error| format!("failed to serialize worksheet XML: {error}"))?;
            }
            Err(error) => return Err(format!("malformed worksheet XML: {error}")),
        }
    }

    Ok((writer.into_inner(), changed))
}

fn rebuild_xlsx_shared_strings(
    members: &mut BTreeMap<String, Vec<u8>>,
    to_remove: &BTreeSet<String>,
) -> Result<SharedStringsRebuildOutcome, String> {
    let Some(ss_key) = members
        .keys()
        .find(|path| path.eq_ignore_ascii_case("xl/sharedStrings.xml"))
        .cloned()
    else {
        return Ok(SharedStringsRebuildOutcome { removed_entries: 0 });
    };
    let ss_raw = members.get(&ss_key).cloned().unwrap_or_default();
    let parsed = parse_shared_strings_parts(&ss_raw)?;

    let worksheet_paths: Vec<String> = members
        .keys()
        .filter(|path| {
            path.starts_with("xl/worksheets/")
                && path.ends_with(".xml")
                && !to_remove.contains(*path)
        })
        .cloned()
        .collect();
    let mut referenced: BTreeSet<usize> = BTreeSet::new();
    let mut all_refs_in_order: Vec<usize> = Vec::new();
    for ws_path in &worksheet_paths {
        if let Some(ws_raw) = members.get(ws_path) {
            collect_worksheet_shared_string_refs(ws_raw, &mut referenced, &mut all_refs_in_order)?;
        }
    }

    let mut old_to_new: HashMap<usize, usize> = HashMap::new();
    let mut kept_entries: Vec<&[u8]> = Vec::new();
    for old_idx in referenced {
        if let Some(entry) = parsed.entries.get(old_idx) {
            let new_idx = kept_entries.len();
            old_to_new.insert(old_idx, new_idx);
            kept_entries.push(entry.as_slice());
        }
    }
    let removed_entries = parsed.entries.len().saturating_sub(kept_entries.len());
    let needs_remap = old_to_new.iter().any(|(old, new)| old != new);
    if removed_entries == 0 && !needs_remap {
        return Ok(SharedStringsRebuildOutcome { removed_entries: 0 });
    }

    let valid_total_refs = all_refs_in_order
        .iter()
        .filter(|idx| old_to_new.contains_key(idx))
        .count();

    let mut out_bytes = Vec::with_capacity(ss_raw.len());
    out_bytes.extend_from_slice(&parsed.prefix);
    if let Some(sst_start) = &parsed.sst_start {
        let mut writer = XmlWriter::new(out_bytes);
        writer
            .write_event(Event::Start(rewrite_sst_start(
                sst_start,
                valid_total_refs,
                kept_entries.len(),
            )))
            .map_err(|error| format!("failed to serialize <sst>: {error}"))?;
        let mut buf = writer.into_inner();
        for entry in kept_entries {
            buf.extend_from_slice(entry);
        }
        let mut end_writer = XmlWriter::new(buf);
        end_writer
            .write_event(Event::End(quick_xml::events::BytesEnd::new(
                parsed.sst_tag_name.as_str(),
            )))
            .map_err(|error| format!("failed to serialize </sst>: {error}"))?;
        out_bytes = end_writer.into_inner();
    }
    out_bytes.extend_from_slice(&parsed.suffix);
    members.insert(ss_key, out_bytes);

    if needs_remap {
        for ws_path in worksheet_paths {
            let Some(ws_raw) = members.get(&ws_path).cloned() else {
                continue;
            };
            let (rewritten, changed) = remap_worksheet_shared_string_indices(&ws_raw, &old_to_new)?;
            if changed {
                members.insert(ws_path, rewritten);
            }
        }
    }

    Ok(SharedStringsRebuildOutcome { removed_entries })
}

fn count_unreferenced_shared_strings(members: &BTreeMap<String, Vec<u8>>) -> Result<usize, String> {
    let Some(ss_key) = members
        .keys()
        .find(|path| path.eq_ignore_ascii_case("xl/sharedStrings.xml"))
    else {
        return Ok(0);
    };
    let Some(ss_raw) = members.get(ss_key) else {
        return Ok(0);
    };
    let parsed = parse_shared_strings_parts(ss_raw)?;
    if parsed.entries.is_empty() {
        return Ok(0);
    }
    let mut referenced: BTreeSet<usize> = BTreeSet::new();
    let mut all_refs: Vec<usize> = Vec::new();
    for (path, payload) in members {
        if path.starts_with("xl/worksheets/") && path.ends_with(".xml") {
            collect_worksheet_shared_string_refs(payload, &mut referenced, &mut all_refs)?;
        }
    }
    Ok((0..parsed.entries.len())
        .filter(|idx| !referenced.contains(idx))
        .count())
}

fn sanitize_rels_xml(
    rels_path: &str,
    raw: &[u8],
    flags: SanitizeFilterFlags,
    format: OoxmlFormat,
    removed_parts: &BTreeSet<String>,
    stripped_sheet_rids: &HashSet<String>,
    stripped_external_links: &mut Vec<String>,
) -> Result<Vec<u8>, String> {
    let base_dir = rels_base_dir(rels_path);
    let strip_comments = flags.strip_comments;
    let strip_speaker_notes = flags.strip_speaker_notes;
    let strip_metadata = flags.strip_document_properties;
    let strip_external = flags.strip_external_links && matches!(format, OoxmlFormat::Xlsx);
    let strip_hidden = flags.strip_hidden_sheets
        && matches!(format, OoxmlFormat::Xlsx)
        && rels_path == "xl/_rels/workbook.xml.rels";
    let mut skip_depth = 0usize;
    rewrite_xml(raw, |event| {
        if skip_depth > 0 {
            match event {
                Event::Start(_) => skip_depth += 1,
                Event::End(_) => skip_depth = skip_depth.saturating_sub(1),
                _ => {}
            }
            return false;
        }
        match event {
            Event::Start(start) | Event::Empty(start) => {
                if xml_local_name(start.name().as_ref()) != "Relationship" {
                    return true;
                }
                let attrs = element_attrs(start);
                let id = attr_exact(&attrs, "Id").unwrap_or_default().to_string();
                let rel_type = attr_exact(&attrs, "Type").unwrap_or_default().to_string();
                let target = attr_exact(&attrs, "Target").unwrap_or_default().to_string();
                let target_mode = attr_exact(&attrs, "TargetMode")
                    .unwrap_or_default()
                    .to_string();
                let lower_type = rel_type.to_ascii_lowercase();
                let resolved = resolve_rel_target(&base_dir, &target);
                let mut drop = false;
                if strip_comments && is_comment_relationship(&lower_type) {
                    drop = true;
                }
                if !drop && strip_comments {
                    let comment_target = resolved.as_deref().is_some_and(|path| match format {
                        OoxmlFormat::Docx => is_docx_comment_part(path),
                        OoxmlFormat::Xlsx => is_xlsx_comment_part(path),
                        OoxmlFormat::Pptx => is_pptx_comment_part(path),
                    });
                    if comment_target {
                        drop = true;
                    }
                }
                if !drop
                    && matches!(format, OoxmlFormat::Docx)
                    && strip_comments
                    && lower_type.contains("/people")
                {
                    drop = true;
                }
                if !drop
                    && matches!(format, OoxmlFormat::Pptx)
                    && strip_comments
                    && lower_type.contains("authors")
                {
                    drop = true;
                }
                if !drop
                    && matches!(format, OoxmlFormat::Pptx)
                    && strip_speaker_notes
                    && (lower_type.contains("notesslide")
                        || lower_type.contains("notesmaster")
                        || resolved.as_deref().is_some_and(is_pptx_notes_part))
                {
                    drop = true;
                }
                if !drop && strip_metadata && is_metadata_relationship(&lower_type) {
                    drop = true;
                }
                if !drop && strip_metadata && resolved.as_deref().is_some_and(is_metadata_part) {
                    drop = true;
                }
                if !drop && strip_hidden && stripped_sheet_rids.contains(&id) {
                    drop = true;
                }
                if !drop
                    && strip_external
                    && is_external_relationship(&lower_type, &target_mode, &target)
                {
                    push_unique(&mut *stripped_external_links, target.clone());
                    drop = true;
                }
                if !drop
                    && resolved.as_deref().is_some_and(|path| {
                        removed_parts.contains(path)
                            || removed_parts
                                .iter()
                                .any(|removed| removed.eq_ignore_ascii_case(path))
                    })
                {
                    drop = true;
                }
                if drop {
                    if matches!(event, Event::Start(_)) {
                        skip_depth = 1;
                    }
                    false
                } else {
                    true
                }
            }
            _ => true,
        }
    })
}

fn sanitize_content_types_xml(
    raw: &[u8],
    format: OoxmlFormat,
    flags: SanitizeFilterFlags,
    removed_parts: &BTreeSet<String>,
) -> Result<Vec<u8>, String> {
    let strip_comments = flags.strip_comments;
    let strip_speaker_notes = flags.strip_speaker_notes;
    let strip_metadata = flags.strip_document_properties;
    let strip_external = flags.strip_external_links && matches!(format, OoxmlFormat::Xlsx);
    let mut skip_depth = 0usize;
    rewrite_xml(raw, |event| {
        if skip_depth > 0 {
            match event {
                Event::Start(_) => skip_depth += 1,
                Event::End(_) => skip_depth = skip_depth.saturating_sub(1),
                _ => {}
            }
            return false;
        }
        match event {
            Event::Start(start) | Event::Empty(start) => {
                if xml_local_name(start.name().as_ref()) != "Override" {
                    return true;
                }
                let attrs = element_attrs(start);
                let part_name = attr_exact(&attrs, "PartName").unwrap_or_default();
                let normalized = part_name.trim_start_matches('/');
                let mut drop = removed_parts.contains(normalized)
                    || removed_parts
                        .iter()
                        .any(|removed| removed.eq_ignore_ascii_case(normalized));
                if !drop && strip_metadata && is_metadata_part(normalized) {
                    drop = true;
                }
                if !drop && strip_comments {
                    let comment_override = match format {
                        OoxmlFormat::Docx => is_docx_comment_part(normalized),
                        OoxmlFormat::Xlsx => is_xlsx_comment_part(normalized),
                        OoxmlFormat::Pptx => is_pptx_comment_part(normalized),
                    };
                    if comment_override {
                        drop = true;
                    }
                }
                if !drop
                    && matches!(format, OoxmlFormat::Pptx)
                    && strip_speaker_notes
                    && is_pptx_notes_part(normalized)
                {
                    drop = true;
                }
                if !drop && strip_external && normalized.starts_with("xl/externalLinks/") {
                    drop = true;
                }
                if drop {
                    if matches!(event, Event::Start(_)) {
                        skip_depth = 1;
                    }
                    false
                } else {
                    true
                }
            }
            _ => true,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proof_bundle::verify_proof_bundle;

    #[test]
    fn clean_text_passes_and_seals_proof_bundle() {
        let opts = OutboundGateOptions::default();
        let input = b"hello clean line\n";
        let report = scan_outbound_bytes("outbound/clean.txt", input, &opts);
        assert!(report.passed && !report.coverage_incomplete);
        assert!(report.findings.is_empty() && report.scanned_items > 0);
        assert_eq!(report.proof_bundle.rule_version, "outbound-leak-gate/1");
        assert_eq!(
            report.proof_bundle.input_digest,
            ContentRevision::of_bytes(input)
        );
        assert_eq!(
            report.proof_bundle.effective_rule_digest,
            ContentRevision::of_bytes(b"outbound-leak-gate/1")
        );
        let verdict = verify_proof_bundle(&report.proof_bundle, false);
        assert!(verdict.integrity_ok, "{:?}", verdict.integrity_failures);
        assert!(!verdict.recomputable_ok);
    }

    #[test]
    fn sanitize_xlsx_bakes_hidden_sheet_and_external_formulas_to_cached_values_without_ref_errors()
    {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut cursor);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            zw.start_file("[Content_Types].xml", opts).unwrap();
            zw.write_all(
                br#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
  <Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
  <Override PartName="/xl/worksheets/sheet2.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
  <Override PartName="/xl/worksheets/sheet3.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
  <Override PartName="/xl/calcChain.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.calcChain+xml"/>
</Types>"#,
            )
            .unwrap();
            zw.start_file("_rels/.rels", opts).unwrap();
            zw.write_all(
                br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>"#,
            )
            .unwrap();
            zw.start_file("xl/workbook.xml", opts).unwrap();
            zw.write_all(
                br#"<?xml version="1.0" encoding="UTF-8"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets>
    <sheet name="Summary" sheetId="1" r:id="rId1"/>
    <sheet name="GrossMargin" sheetId="2" r:id="rId2"/>
    <sheet name="Margin" sheetId="3" state="hidden" r:id="rId3"/>
  </sheets>
</workbook>"#,
            )
            .unwrap();
            zw.start_file("xl/_rels/workbook.xml.rels", opts).unwrap();
            zw.write_all(
                br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/>
  <Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet3.xml"/>
</Relationships>"#,
            )
            .unwrap();
            // Sheet1 ("Summary") has:
            // - A1: cross-sheet formula referencing hidden `Margin!A1*2` with cached <v>840</v>
            // - B1: cross-sheet string formula referencing hidden `'Margin'!B1` with cached <v>VIP-Tier</v>
            // - C1: cross-sheet formula referencing visible `GrossMargin!A1+10` (must keep <f>!)
            // - D1: external workbook formula `[1]SecretBook!A1` with cached <v>99</v>
            zw.start_file("xl/worksheets/sheet1.xml", opts).unwrap();
            zw.write_all(
                br#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>
    <row r="1">
      <c r="A1"><f>Margin!A1*2</f><v>840</v></c>
      <c r="B1" t="str"><f>'Margin'!B1</f><v>VIP-Tier</v></c>
      <c r="C1"><f>GrossMargin!A1+10</f><v>110</v></c>
      <c r="D1"><f>[1]SecretBook!A1</f><v>99</v></c>
    </row>
  </sheetData>
</worksheet>"#,
            )
            .unwrap();
            zw.start_file("xl/worksheets/sheet2.xml", opts).unwrap();
            zw.write_all(
                br#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData><row r="1"><c r="A1"><v>100</v></c></row></sheetData>
</worksheet>"#,
            )
            .unwrap();
            zw.start_file("xl/worksheets/sheet3.xml", opts).unwrap();
            zw.write_all(
                br#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData><row r="1"><c r="A1"><v>420</v></c><c r="B1" t="str"><v>VIP-Tier</v></c></row></sheetData>
</worksheet>"#,
            )
            .unwrap();
            zw.start_file("xl/calcChain.xml", opts).unwrap();
            zw.write_all(
                br#"<?xml version="1.0" encoding="UTF-8"?>
<calcChain xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><c r="A1" i="1"/></calcChain>"#,
            )
            .unwrap();
            zw.finish().unwrap();
        }
        let raw_xlsx = cursor.into_inner();
        let (clean_bytes, receipt) =
            sanitize_ooxml_bytes("quote.xlsx", &raw_xlsx, &OoxmlSanitizeOptions::default())
                .expect("sanitize xlsx");
        assert!(receipt.verification_passed);
        assert_eq!(receipt.stripped_hidden_sheets, vec!["Margin".to_string()]);
        assert!(receipt
            .removed_parts
            .contains(&"xl/calcChain.xml".to_string()));

        let wb = read_xlsx(&clean_bytes).expect("read sanitized workbook");
        assert_eq!(wb.sheets.len(), 2);
        let summary = &wb.sheets[0];
        assert_eq!(summary.name, "Summary");
        // A1, B1, D1 must be baked to plain cached values (no Formula referencing stripped Margin or [1]),
        // while C1 referencing visible GrossMargin!A1+10 keeps its live formula!
        let a1 = summary
            .cells
            .iter()
            .find(|c| c.row == 1 && c.col == 1)
            .expect("A1");
        assert!(matches!(&a1.value, CellValue::Number { raw, .. } if raw == "840"));
        let b1 = summary
            .cells
            .iter()
            .find(|c| c.row == 1 && c.col == 2)
            .expect("B1");
        assert!(matches!(&b1.value, CellValue::InlineStr { value } if value == "VIP-Tier"));
        let c1 = summary
            .cells
            .iter()
            .find(|c| c.row == 1 && c.col == 3)
            .expect("C1");
        assert!(
            matches!(&c1.value, CellValue::Formula { formula, .. } if formula == "GrossMargin!A1+10")
        );
        let d1 = summary
            .cells
            .iter()
            .find(|c| c.row == 1 && c.col == 4)
            .expect("D1");
        assert!(matches!(&d1.value, CellValue::Number { raw, .. } if raw == "99"));
    }

    #[test]
    fn sanitize_xlsx_handles_shared_formulas_defined_names_uncached_cells_and_unicode_sheets() {
        use std::io::Write;
        use zip::write::SimpleFileOptions;

        let mut cursor = std::io::Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut cursor);
            let opts = SimpleFileOptions::default();
            zw.start_file("[Content_Types].xml", opts).unwrap();
            zw.write_all(
                br#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
  <Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
  <Override PartName="/xl/worksheets/sheet2.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
</Types>"#,
            )
            .unwrap();
            zw.start_file("_rels/.rels", opts).unwrap();
            zw.write_all(
                br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>"#,
            )
            .unwrap();
            zw.start_file("xl/workbook.xml", opts).unwrap();
            zw.write_all(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets>
    <sheet name="报价单" sheetId="1" r:id="rId1"/>
    <sheet name="底表" sheetId="2" state="veryHidden" r:id="rId2"/>
  </sheets>
  <definedNames>
    <definedName name="SecretRate">'底表'!$A$1</definedName>
    <definedName name="ExtFactor">[1]ExternalPricing!$B$2</definedName>
    <definedName name="VisibleConst">1.08</definedName>
  </definedNames>
</workbook>"#
                    .as_bytes(),
            )
            .unwrap();
            zw.start_file("xl/_rels/workbook.xml.rels", opts).unwrap();
            zw.write_all(
                br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/>
</Relationships>"#,
            )
            .unwrap();
            // Sheet1 ("报价单"):
            // - B2:B4: shared formula master+children referencing Unicode hidden sheet `'底表'!A2*2`
            // - C2: formula referencing dropped definedName `SecretRate*100` -> must bake to 85 (preventing #NAME?)
            // - D2: formula referencing dropped external definedName `ExtFactor+5` -> must bake to 25
            // - E2: formula referencing surviving `VisibleConst*10` -> must keep live formula!
            // - F2: uncached formula cell `<c r="F2" t="str"><f>'底表'!F2</f></c>` -> must NOT fabricate `<v>0</v>`!
            // - G2: Unicode hidden sheet string formula `t="str"` -> must promote to `t="inlineStr"` `<is><t>`!
            zw.start_file("xl/worksheets/sheet1.xml", opts).unwrap();
            zw.write_all(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>
    <row r="2">
      <c r="B2"><f t="shared" ref="B2:B4" si="0">'底表'!A2*2</f><v>20</v></c>
      <c r="C2"><f>SecretRate*100</f><v>85</v></c>
      <c r="D2"><f>ExtFactor+5</f><v>25</v></c>
      <c r="E2"><f>VisibleConst*10</f><v>10.8</v></c>
      <c r="F2" t="str"><f>'底表'!F2</f></c>
      <c r="G2" t="str"><f>'底表'!G2</f><v>机密等级已脱敏</v></c>
    </row>
    <row r="3">
      <c r="B3"><f t="shared" si="0"/><v>40</v></c>
    </row>
    <row r="4">
      <c r="B4"><f t="shared" si="0"/><v>60</v></c>
    </row>
  </sheetData>
</worksheet>"#
                    .as_bytes(),
            )
            .unwrap();
            zw.start_file("xl/worksheets/sheet2.xml", opts).unwrap();
            zw.write_all(
                br#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData><row r="1"><c r="A1"><v>0.85</v></c></row></sheetData>
</worksheet>"#,
            )
            .unwrap();
            zw.finish().unwrap();
        }
        let raw_xlsx = cursor.into_inner();
        let (clean_bytes, receipt) =
            sanitize_ooxml_bytes("quote_cn.xlsx", &raw_xlsx, &OoxmlSanitizeOptions::default())
                .expect("sanitize cn xlsx");
        assert!(receipt.verification_passed);
        assert_eq!(receipt.stripped_hidden_sheets, vec!["底表".to_string()]);

        // Verify raw sheet1 XML promoted G2 to t="inlineStr" <is><t> and did NOT inject <v>0</v> into F2
        {
            use std::io::Read;
            let mut za = zip::ZipArchive::new(std::io::Cursor::new(&clean_bytes)).unwrap();
            let mut sheet1_xml = String::new();
            za.by_name("xl/worksheets/sheet1.xml")
                .unwrap()
                .read_to_string(&mut sheet1_xml)
                .unwrap();
            assert!(
                sheet1_xml.contains(r#"t="inlineStr""#)
                    && sheet1_xml.contains("机密等级已脱敏")
                    && !sheet1_xml.contains(r#"t="str""#),
                "baked string formula must use ECMA-376 inlineStr, got: {sheet1_xml}"
            );
            assert!(
                !sheet1_xml.contains("<v>0</v>"),
                "uncached formula cell F2 must not fabricate <v>0</v>: {sheet1_xml}"
            );
            let mut wb_xml = String::new();
            za.by_name("xl/workbook.xml")
                .unwrap()
                .read_to_string(&mut wb_xml)
                .unwrap();
            assert!(!wb_xml.contains("SecretRate"));
            assert!(!wb_xml.contains("ExtFactor"));
            assert!(wb_xml.contains("VisibleConst"));
        }

        let wb = read_xlsx(&clean_bytes).expect("read sanitized cn workbook");
        assert_eq!(wb.sheets.len(), 1);
        let sheet = &wb.sheets[0];
        let find_cell = |r: usize, c: usize| {
            sheet
                .cells
                .iter()
                .find(|cell| cell.row == r && cell.col == c)
        };

        // Shared formula master + children B2, B3, B4 baked to numbers 20, 40, 60
        assert!(
            matches!(&find_cell(2, 2).unwrap().value, CellValue::Number { raw, .. } if raw == "20")
        );
        assert!(
            matches!(&find_cell(3, 2).unwrap().value, CellValue::Number { raw, .. } if raw == "40")
        );
        assert!(
            matches!(&find_cell(4, 2).unwrap().value, CellValue::Number { raw, .. } if raw == "60")
        );
        // Dropped definedNames SecretRate & ExtFactor baked to 85 & 25 (no #NAME?)
        assert!(
            matches!(&find_cell(2, 3).unwrap().value, CellValue::Number { raw, .. } if raw == "85")
        );
        assert!(
            matches!(&find_cell(2, 4).unwrap().value, CellValue::Number { raw, .. } if raw == "25")
        );
        // Surviving VisibleConst keeps live formula
        assert!(matches!(
            &find_cell(2, 5).unwrap().value,
            CellValue::Formula { formula, .. } if formula == "VisibleConst*10"
        ));
        // Uncached F2 is either absent or CellValue::Empty (never 0!)
        assert!(find_cell(2, 6).is_none_or(|c| matches!(c.value, CellValue::Empty)));
        // G2 is static InlineStr
        assert!(matches!(
            &find_cell(2, 7).unwrap().value,
            CellValue::InlineStr { value } if value == "机密等级已脱敏"
        ));
    }

    #[test]
    fn out01_hidden_sheet_only_shared_strings_absent_from_all_zip_members() {
        fn build_shared_string_pkg(with_macro: bool, extra_orphan_secret: Option<&str>) -> Vec<u8> {
            let mut cursor = Cursor::new(Vec::new());
            {
                let mut zw = ZipWriter::new(&mut cursor);
                let opts =
                    SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
                zw.start_file("[Content_Types].xml", opts).unwrap();
                zw.write_all(
                    br#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
  <Override PartName="/xl/sharedStrings.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml"/>
  <Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
  <Override PartName="/xl/worksheets/sheet2.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
  <Override PartName="/xl/worksheets/sheet3.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
</Types>"#,
                )
                .unwrap();
                zw.start_file("_rels/.rels", opts).unwrap();
                zw.write_all(
                    br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>"#,
                )
                .unwrap();
                zw.start_file("xl/workbook.xml", opts).unwrap();
                zw.write_all(
                    br#"<?xml version="1.0" encoding="UTF-8"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets>
    <sheet name="Public" sheetId="1" r:id="rId1"/>
    <sheet name="Secret" sheetId="2" state="hidden" r:id="rId2"/>
    <sheet name="Margins" sheetId="3" state="veryHidden" r:id="rId3"/>
  </sheets>
</workbook>"#,
                )
                .unwrap();
                zw.start_file("xl/_rels/workbook.xml.rels", opts).unwrap();
                zw.write_all(
                    br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/>
  <Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet3.xml"/>
  <Relationship Id="rId4" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings" Target="sharedStrings.xml"/>
</Relationships>"#,
                )
                .unwrap();
                let orphan_xml = extra_orphan_secret
                    .map(|s| format!("<si><t>{s}</t></si>"))
                    .unwrap_or_default();
                let count = if extra_orphan_secret.is_some() { 5 } else { 4 };
                let sst = format!(
                    r#"<?xml version="1.0" encoding="UTF-8"?>
<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="{count}" uniqueCount="{count}">
  <si><t>PublicHeader</t></si>
  <si><t>CONFIDENTIAL_HIDDEN_ONLY_TOKEN_98765</t></si>
  <si><t>PublicFooter</t></si>
  <si><t>VERY_HIDDEN_MARGIN_SECRET_43210</t></si>
  {orphan_xml}
</sst>"#
                );
                zw.start_file("xl/sharedStrings.xml", opts).unwrap();
                zw.write_all(sst.as_bytes()).unwrap();
                zw.start_file("xl/worksheets/sheet1.xml", opts).unwrap();
                zw.write_all(
                    br#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>
    <row r="1"><c r="A1" t="s"><v>0</v></c></row>
    <row r="2"><c r="A2" t="s"><v>2</v></c></row>
  </sheetData>
</worksheet>"#,
                )
                .unwrap();
                zw.start_file("xl/worksheets/sheet2.xml", opts).unwrap();
                zw.write_all(
                    br#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData><row r="1"><c r="A1" t="s"><v>1</v></c></row></sheetData>
</worksheet>"#,
                )
                .unwrap();
                zw.start_file("xl/worksheets/sheet3.xml", opts).unwrap();
                zw.write_all(
                    br#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData><row r="1"><c r="A1" t="s"><v>3</v></c></row></sheetData>
</worksheet>"#,
                )
                .unwrap();
                if with_macro {
                    zw.start_file("xl/vbaProject.bin", opts).unwrap();
                    zw.write_all(b"DUMMY_VBA_MACRO_PAYLOAD").unwrap();
                }
                zw.finish().unwrap();
            }
            cursor.into_inner()
        }

        // 1. Standard .xlsx: hidden-only shared strings completely stripped & indices remapped.
        let raw_xlsx = build_shared_string_pkg(false, None);
        let (clean_bytes, receipt) =
            sanitize_ooxml_bytes("report.xlsx", &raw_xlsx, &OoxmlSanitizeOptions::default())
                .expect("sanitize xlsx");
        assert_eq!(receipt.source_format, "xlsx");
        assert!(receipt.verification_passed);
        assert!(receipt.is_clean_export());
        assert!(receipt.ensure_clean_export().is_ok());
        assert_eq!(receipt.stripped_shared_strings, 2);
        assert_eq!(receipt.unreferenced_shared_strings, 0);
        assert!(!receipt.contains_macros);
        {
            let mut za = ZipArchive::new(Cursor::new(&clean_bytes)).unwrap();
            for i in 0..za.len() {
                let mut entry = za.by_index(i).unwrap();
                let name = entry.name().unwrap().into_owned();
                let mut buf = Vec::new();
                entry.read_to_end(&mut buf).unwrap();
                let text = String::from_utf8_lossy(&buf);
                assert!(
                    !text.contains("CONFIDENTIAL_HIDDEN_ONLY_TOKEN_98765"),
                    "hidden shared string survived in {name}"
                );
                assert!(
                    !text.contains("VERY_HIDDEN_MARGIN_SECRET_43210"),
                    "veryHidden shared string survived in {name}"
                );
            }
        }
        let wb = read_xlsx(&clean_bytes).expect("read sanitized xlsx");
        assert_eq!(wb.sheets.len(), 1);
        let a1 = wb.sheets[0]
            .cells
            .iter()
            .find(|c| c.row == 1 && c.col == 1)
            .expect("A1");
        let a2 = wb.sheets[0]
            .cells
            .iter()
            .find(|c| c.row == 2 && c.col == 1)
            .expect("A2");
        assert_eq!(a1.display_value().as_deref(), Some("PublicHeader"));
        assert_eq!(a2.display_value().as_deref(), Some("PublicFooter"));

        // 2. .xlsm routing: flagged for macros in both scan_outbound_bytes and sanitize_ooxml_bytes,
        // while still stripping hidden-only shared strings from every ZIP member.
        let raw_xlsm = build_shared_string_pkg(true, None);
        let pre_xlsm = scan_outbound_bytes(
            "macro_report.xlsm",
            &raw_xlsm,
            &OutboundGateOptions::default(),
        );
        assert!(!pre_xlsm.passed);
        assert!(pre_xlsm.coverage_incomplete);
        assert!(
            pre_xlsm.findings.iter().any(
                |f| f.location.contains("vbaProject.bin") || f.masked_excerpt.contains("macro")
            ),
            "expected xlsm macro finding, got: {:?}",
            pre_xlsm.findings
        );
        let (clean_xlsm, xlsm_receipt) = sanitize_ooxml_bytes(
            "macro_report.xlsm",
            &raw_xlsm,
            &OoxmlSanitizeOptions::default(),
        )
        .expect("sanitize xlsm");
        assert_eq!(xlsm_receipt.source_format, "xlsm");
        assert!(xlsm_receipt.contains_macros);
        assert!(xlsm_receipt
            .macro_parts
            .contains(&"xl/vbaProject.bin".to_string()));
        assert!(!xlsm_receipt.verification_passed);
        assert!(!xlsm_receipt.is_clean_export());
        assert!(xlsm_receipt.ensure_clean_export().is_err());
        assert_eq!(xlsm_receipt.stripped_shared_strings, 2);
        {
            let mut za = ZipArchive::new(Cursor::new(&clean_xlsm)).unwrap();
            for i in 0..za.len() {
                let mut entry = za.by_index(i).unwrap();
                let mut buf = Vec::new();
                entry.read_to_end(&mut buf).unwrap();
                let text = String::from_utf8_lossy(&buf);
                assert!(!text.contains("CONFIDENTIAL_HIDDEN_ONLY_TOKEN_98765"));
                assert!(!text.contains("VERY_HIDDEN_MARGIN_SECRET_43210"));
            }
        }

        // 3. Pre-scan catches unreferenced secret sitting only in xl/sharedStrings.xml.
        let orphan_xlsx = build_shared_string_pkg(false, Some("sk_live_1234567890abcdef123456"));
        let orphan_scan =
            scan_outbound_bytes("orphan.xlsx", &orphan_xlsx, &OutboundGateOptions::default());
        assert!(!orphan_scan.passed);
        assert!(
            orphan_scan
                .findings
                .iter()
                .any(|f| f.location.contains("sharedStrings.xml")),
            "expected finding in xl/sharedStrings.xml, got: {:?}",
            orphan_scan.findings
        );
    }

    #[test]
    fn out02_3d_span_quoted_ref_local_defined_name_external_ref_and_ns_prefix() {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut cursor);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            zw.start_file("[Content_Types].xml", opts).unwrap();
            zw.write_all(
                br#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
  <Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
  <Override PartName="/xl/worksheets/sheet2.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
  <Override PartName="/xl/worksheets/sheet3.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
  <Override PartName="/xl/worksheets/sheet4.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
  <Override PartName="/xl/externalLinks/externalLink1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.externalLink+xml"/>
</Types>"#,
            )
            .unwrap();
            zw.start_file("_rels/.rels", opts).unwrap();
            zw.write_all(
                br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>"#,
            )
            .unwrap();
            zw.start_file("xl/workbook.xml", opts).unwrap();
            zw.write_all(
                br#"<?xml version="1.0" encoding="UTF-8"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets>
    <sheet name="Jan" sheetId="1" r:id="rId1"/>
    <sheet name="Feb" sheetId="2" state="hidden" r:id="rId2"/>
    <sheet name="Mar" sheetId="3" r:id="rId3"/>
    <sheet name="Apr" sheetId="4" r:id="rId4"/>
  </sheets>
  <externalReferences>
    <externalReference r:id="rIdExt1"/>
  </externalReferences>
  <definedNames>
    <definedName name="ScopedRate" localSheetId="0">1.05</definedName>
    <definedName name="ScopedRate" localSheetId="1">'Feb'!$A$1</definedName>
    <definedName name="ScopedRate" localSheetId="2">2.25</definedName>
    <definedName name="BadSpan" localSheetId="3">SUM(Jan:Mar!A1)</definedName>
  </definedNames>
</workbook>"#,
            )
            .unwrap();
            zw.start_file("xl/_rels/workbook.xml.rels", opts).unwrap();
            zw.write_all(
                br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/>
  <Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet3.xml"/>
  <Relationship Id="rId4" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet4.xml"/>
  <Relationship Id="rIdExt1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/externalLink" Target="externalLinks/externalLink1.xml"/>
</Relationships>"#,
            )
            .unwrap();
            zw.start_file("xl/externalLinks/externalLink1.xml", opts)
                .unwrap();
            zw.write_all(
                br#"<?xml version="1.0" encoding="UTF-8"?>
<externalLink xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><externalBook/></externalLink>"#,
            )
            .unwrap();
            // Sheet1 ("Jan"): uses namespace prefix `x:`
            zw.start_file("xl/worksheets/sheet1.xml", opts).unwrap();
            zw.write_all(
                br#"<?xml version="1.0" encoding="UTF-8"?>
<x:worksheet xmlns:x="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <x:sheetData>
    <x:row r="1">
      <x:c r="A1"><x:f>SUM(Jan:Mar!A1)</x:f><x:v>300</x:v></x:c>
      <x:c r="B1"><x:f>IF(A1&gt;0,"Feb!A1",10)</x:f><x:v>10</x:v></x:c>
      <x:c r="C1"><x:f>ScopedRate*10</x:f><x:v>10.5</x:v></x:c>
      <x:c r="D1" t="str"><x:f>'Feb'!D1</x:f><x:v>PrefixKept</x:v></x:c>
      <x:c r="E1" t="e"><x:f>'Feb'!E1</x:f><x:v>#REF!</x:v></x:c>
      <x:c r="F1"><x:f>'Feb'!F1</x:f></x:c>
    </x:row>
  </x:sheetData>
</x:worksheet>"#,
            )
            .unwrap();
            zw.start_file("xl/worksheets/sheet2.xml", opts).unwrap();
            zw.write_all(
                br#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData><row r="1"><c r="A1"><v>100</v></c></row></sheetData>
</worksheet>"#,
            )
            .unwrap();
            zw.start_file("xl/worksheets/sheet3.xml", opts).unwrap();
            zw.write_all(
                br#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData><row r="1"><c r="A1"><f>ScopedRate*100</f><v>225</v></c></row></sheetData>
</worksheet>"#,
            )
            .unwrap();
            zw.start_file("xl/worksheets/sheet4.xml", opts).unwrap();
            zw.write_all(
                br#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>
    <row r="1">
      <c r="A1"><f>BadSpan+1</f><v>301</v></c>
      <c r="B1"><f>[1]ExternalBook!A1</f><v>#NAME?</v></c>
    </row>
  </sheetData>
</worksheet>"#,
            )
            .unwrap();
            zw.finish().unwrap();
        }
        let raw_xlsx = cursor.into_inner();
        let (clean_bytes, receipt) =
            sanitize_ooxml_bytes("deps.xlsx", &raw_xlsx, &OoxmlSanitizeOptions::default())
                .expect("sanitize deps xlsx");

        assert_eq!(receipt.stripped_hidden_sheets, vec!["Feb".to_string()]);
        assert_eq!(receipt.stripped_external_ref_elements, 1);
        assert!(receipt.reindexed_defined_names >= 1);
        assert!(receipt.error_baked_cells.contains(&"Jan!E1".to_string()));
        assert!(receipt.error_baked_cells.contains(&"Apr!B1".to_string()));
        assert!(receipt.uncached_baked_cells.contains(&"Jan!F1".to_string()));
        assert!(!receipt.warnings.is_empty());
        assert!(!receipt.is_clean_export());
        assert!(receipt.ensure_clean_export().is_err());

        let mut za = ZipArchive::new(Cursor::new(&clean_bytes)).unwrap();
        let mut wb_xml = String::new();
        za.by_name("xl/workbook.xml")
            .unwrap()
            .read_to_string(&mut wb_xml)
            .unwrap();
        assert!(
            !wb_xml.contains("<externalReference"),
            "dangling externalReference survived: {wb_xml}"
        );
        assert!(!wb_xml.contains("BadSpan"), "BadSpan survived: {wb_xml}");
        assert!(
            wb_xml.contains(r#"localSheetId="0">1.05"#),
            "Jan local ScopedRate missing: {wb_xml}"
        );
        assert!(
            wb_xml.contains(r#"localSheetId="1">2.25"#),
            "Mar local ScopedRate not reindexed to 1: {wb_xml}"
        );
        assert!(
            !wb_xml.contains(r#"localSheetId="2""#),
            "stale localSheetId=2 survived: {wb_xml}"
        );

        let mut sheet1_xml = String::new();
        za.by_name("xl/worksheets/sheet1.xml")
            .unwrap()
            .read_to_string(&mut sheet1_xml)
            .unwrap();
        assert!(
            sheet1_xml.contains(r#"<x:c r="A1"><x:v>300</x:v></x:c>"#),
            "3D span Jan:Mar!A1 crossing hidden Feb must be baked: {sheet1_xml}"
        );
        assert!(
            sheet1_xml.contains(r#"<x:f>IF(A1&gt;0,"Feb!A1",10)</x:f>"#),
            "quoted literal \"Feb!A1\" must keep live formula: {sheet1_xml}"
        );
        assert!(
            sheet1_xml.contains(r#"<x:f>ScopedRate*10</x:f>"#),
            "safe local ScopedRate on Jan must keep live formula: {sheet1_xml}"
        );
        assert!(
            sheet1_xml.contains(r#"<x:is><x:t xml:space="preserve">PrefixKept</x:t></x:is>"#),
            "namespace prefix x: must be preserved on promoted <is>/<t>: {sheet1_xml}"
        );
        assert!(
            !sheet1_xml.contains("#REF!"),
            "#REF! error value must be cleared on baked cell: {sheet1_xml}"
        );
        assert!(
            !sheet1_xml.contains("<x:v>0</x:v>"),
            "uncached F1 must not fabricate 0: {sheet1_xml}"
        );

        let mut sheet3_xml = String::new();
        za.by_name("xl/worksheets/sheet3.xml")
            .unwrap()
            .read_to_string(&mut sheet3_xml)
            .unwrap();
        assert!(
            sheet3_xml.contains("<f>ScopedRate*100</f>"),
            "safe local ScopedRate on Mar must keep live formula: {sheet3_xml}"
        );

        let mut sheet4_xml = String::new();
        za.by_name("xl/worksheets/sheet4.xml")
            .unwrap()
            .read_to_string(&mut sheet4_xml)
            .unwrap();
        assert!(
            sheet4_xml.contains(r#"<c r="A1"><v>301</v></c>"#),
            "BadSpan+1 on Apr must be baked to 301: {sheet4_xml}"
        );
        assert!(
            !sheet4_xml.contains("#NAME?"),
            "#NAME? error value must be cleared on baked cell: {sheet4_xml}"
        );
    }

    #[test]
    fn out03_residual_visible_sensitive_data_sets_verification_passed_false() {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut cursor);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            zw.start_file("[Content_Types].xml", opts).unwrap();
            zw.write_all(
                br#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
  <Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
  <Override PartName="/xl/worksheets/sheet2.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
</Types>"#,
            )
            .unwrap();
            zw.start_file("_rels/.rels", opts).unwrap();
            zw.write_all(
                br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>"#,
            )
            .unwrap();
            zw.start_file("xl/workbook.xml", opts).unwrap();
            zw.write_all(
                br#"<?xml version="1.0" encoding="UTF-8"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets>
    <sheet name="Public" sheetId="1" r:id="rId1"/>
    <sheet name="Secret" sheetId="2" state="hidden" r:id="rId2"/>
  </sheets>
</workbook>"#,
            )
            .unwrap();
            zw.start_file("xl/_rels/workbook.xml.rels", opts).unwrap();
            zw.write_all(
                br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/>
</Relationships>"#,
            )
            .unwrap();
            zw.start_file("xl/worksheets/sheet1.xml", opts).unwrap();
            let sheet1_xml = format!(
                concat!(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
                    "<worksheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\">\n",
                    "  <sheetData>\n",
                    "    <row r=\"1\">\n",
                    "      <c r=\"A1\" t=\"inlineStr\"><is><t>Token: {}{}</t></is></c>\n",
                    "    </row>\n",
                    "  </sheetData>\n",
                    "</worksheet>"
                ),
                "sk_live_",
                "0123456789abcdefghij1234"
            );
            zw.write_all(sheet1_xml.as_bytes()).unwrap();
            zw.start_file("xl/worksheets/sheet2.xml", opts).unwrap();
            zw.write_all(
                br#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData><row r="1"><c r="A1"><v>42</v></c></row></sheetData>
</worksheet>"#,
            )
            .unwrap();
            zw.finish().unwrap();
        }
        let raw_xlsx = cursor.into_inner();
        let (_clean_bytes, receipt) =
            sanitize_ooxml_bytes("leak.xlsx", &raw_xlsx, &OoxmlSanitizeOptions::default())
                .expect("sanitize returns receipt for caller inspection");
        assert_eq!(receipt.stripped_hidden_sheets, vec!["Secret".to_string()]);
        assert!(!receipt.verification_passed);
        assert!(!receipt.verification_report.passed);
        assert!(!receipt.verification_report.findings.is_empty());
        assert!(!receipt.is_clean_export());
        assert!(receipt.ensure_clean_export().is_err());
        assert!(!receipt.warnings.is_empty());
    }

    #[test]
    fn directory_scan_caps_oversized_individual_files_cleanly() {
        let dir = std::env::temp_dir().join(format!(
            "diff-sdk-outbound-cap-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("small.txt"), b"clean note\n").unwrap();
        std::fs::write(dir.join("big.bin"), vec![b'A'; 2048]).unwrap();

        let mut opts = OutboundGateOptions::default();
        opts.archive_limits.max_uncompressed_bytes = 512;
        let report = scan_outbound_path(&dir, &opts).expect("scan dir");
        assert!(report.coverage_incomplete);
        assert!(!report.passed);
        assert!(report
            .findings
            .iter()
            .any(|f| f.category == LeakCategory::UncoveredArchiveBudget
                && f.location.contains("big.bin")));

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn unique_temp_dir_for_export_tests(label: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "diff-sdk-outbound-export-{label}-{}-{nanos}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn minimal_xlsx_for_export_tests() -> Vec<u8> {
        use std::io::Write as _;

        let mut cursor = std::io::Cursor::new(Vec::new());
        {
            let mut writer = zip::ZipWriter::new(&mut cursor);
            let entries: [(&str, &str); 5] = [
                (
                    "[Content_Types].xml",
                    r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
<Default Extension="xml" ContentType="application/xml"/>
<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
</Types>"#,
                ),
                (
                    "_rels/.rels",
                    r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>"#,
                ),
                (
                    "xl/workbook.xml",
                    r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
<sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets>
</workbook>"#,
                ),
                (
                    "xl/_rels/workbook.xml.rels",
                    r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
</Relationships>"#,
                ),
                (
                    "xl/worksheets/sheet1.xml",
                    r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
<sheetData><row r="1"><c r="A1"><v>42</v></c></row></sheetData>
</worksheet>"#,
                ),
            ];
            for (name, body) in entries {
                let options = zip::write::SimpleFileOptions::default()
                    .compression_method(zip::CompressionMethod::Deflated);
                writer.start_file(name, options).unwrap();
                writer.write_all(body.as_bytes()).unwrap();
            }
            writer.finish().unwrap();
        }
        cursor.into_inner()
    }

    #[test]
    fn is_sanitized_export_path_matches_case_insensitively() {
        assert!(is_sanitized_export_path(std::path::Path::new(
            "_clean_export/report.xlsx"
        )));
        assert!(is_sanitized_export_path(std::path::Path::new(
            "/tmp/_CLEAN_EXPORT/nested/report.xlsx"
        )));
        assert!(is_sanitized_export_path(std::path::Path::new(
            "sanitized_exports/report.xlsx"
        )));
        assert!(is_sanitized_export_path(std::path::Path::new(
            "out/Sanitized_Exports/sub/report.xlsx"
        )));
        assert!(is_sanitized_export_path(std::path::Path::new(
            "a/b/_clean_export/c/sanitized_exports/d.xlsx"
        )));
        assert!(!is_sanitized_export_path(std::path::Path::new(
            "reports/clean/report.xlsx"
        )));
        assert!(!is_sanitized_export_path(std::path::Path::new(
            "sanitized/report.xlsx"
        )));
        assert!(!is_sanitized_export_path(std::path::Path::new(
            "_clean_export_backup/report.xlsx"
        )));
    }

    #[test]
    fn export_sanitized_ooxml_file_refuses_recursive_export_from_sanitized_dirs() {
        let dir = unique_temp_dir_for_export_tests("recursive");
        let xlsx = minimal_xlsx_for_export_tests();
        let opts = OoxmlSanitizeOptions::default();
        let output_path = dir.join("exported.xlsx");

        for sanitized_dir in ["_clean_export", "sanitized_exports"] {
            let input_dir = dir.join(sanitized_dir);
            std::fs::create_dir_all(&input_dir).unwrap();
            let input_path = input_dir.join("source.xlsx");
            std::fs::write(&input_path, &xlsx).unwrap();

            let error = match export_sanitized_ooxml_file(&input_path, &output_path, &opts) {
                Ok(_) => panic!("recursive export from {sanitized_dir} must be refused"),
                Err(error) => error,
            };
            assert!(
                error.contains("refusing recursive export from _clean_export or sanitized_exports"),
                "unexpected error: {error}"
            );
            assert!(
                !output_path.exists(),
                "output must not be created for recursive export: {}",
                output_path.display()
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn export_sanitized_ooxml_file_replaces_existing_file_with_bak_cleanup() {
        let dir = unique_temp_dir_for_export_tests("replace");
        let input_path = dir.join("input.xlsx");
        std::fs::write(&input_path, minimal_xlsx_for_export_tests()).unwrap();
        let output_dir = dir.join("out");
        std::fs::create_dir_all(&output_dir).unwrap();
        let output_path = output_dir.join("result.xlsx");
        std::fs::write(&output_path, b"stale existing output").unwrap();

        let opts = OoxmlSanitizeOptions::default();
        match export_sanitized_ooxml_file(&input_path, &output_path, &opts) {
            Ok(_) => {}
            Err(error) => panic!("export must succeed: {error}"),
        }

        let written = std::fs::read(&output_path).unwrap();
        assert_ne!(
            written.as_slice(),
            b"stale existing output".as_slice(),
            "existing output must be replaced"
        );
        assert!(
            written.starts_with(b"PK"),
            "sanitized output must be a zip container"
        );

        let leftovers: Vec<String> = std::fs::read_dir(&output_dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".bak") || name.ends_with(".tmp"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "unexpected leftover files: {leftovers:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn guarded_export_crc32(bytes: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &byte in bytes {
            crc ^= byte as u32;
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            }
        }
        !crc
    }

    fn guarded_export_stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for &(name, data) in entries {
            let offset = out.len() as u32;
            let crc = guarded_export_crc32(data);
            let name_bytes = name.as_bytes();
            out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name_bytes);
            out.extend_from_slice(data);

            central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&crc.to_le_bytes());
            central.extend_from_slice(&(data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u32.to_le_bytes());
            central.extend_from_slice(&offset.to_le_bytes());
            central.extend_from_slice(name_bytes);
        }
        let central_offset = out.len() as u32;
        let central_len = central.len() as u32;
        out.extend_from_slice(&central);
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&central_len.to_le_bytes());
        out.extend_from_slice(&central_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    fn guarded_export_minimal_docx_bytes() -> Vec<u8> {
        let content_types = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
<Default Extension="xml" ContentType="application/xml"/>
<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
</Types>"#;
        let rels = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>"#;
        let document = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Hello</w:t></w:r></w:p></w:body></w:document>"#;
        guarded_export_stored_zip(&[
            ("[Content_Types].xml", content_types),
            ("_rels/.rels", rels),
            ("word/document.xml", document),
        ])
    }

    #[test]
    fn guarded_export_writes_clean_package_without_leftover_files() {
        let dir = std::env::temp_dir().join(format!(
            "diff-sdk-guarded-export-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let input = dir.join("input.docx");
        let output = dir.join("output.docx");
        std::fs::write(&input, guarded_export_minimal_docx_bytes()).expect("write input");

        let opts = OoxmlSanitizeOptions::default();
        let guard = crate::agent_context_guard::LiveFileGuardOptions::default();
        let (receipt, verified) =
            export_sanitized_ooxml_file_guarded(&input, &output, &opts, &guard)
                .expect("clean guarded export should succeed");
        receipt
            .ensure_clean_export()
            .expect("exported package should be clean");
        assert_eq!(
            verified.canonical_path,
            std::fs::canonicalize(&input).expect("canonical")
        );
        assert!(output.is_file());
        assert!(std::fs::metadata(&output).expect("output meta").len() > 0);

        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .expect("read temp dir")
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name())
            .filter(|name| {
                let name = name.to_string_lossy();
                name.ends_with(".tmp") || name.contains(".bak-")
            })
            .collect();
        assert!(
            leftovers.is_empty(),
            "unexpected leftover files: {leftovers:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn assert_no_tmp_or_bak(dir: &std::path::Path) {
        let leftovers: Vec<String> = std::fs::read_dir(dir)
            .expect("read temp dir")
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".tmp") || name.contains(".bak"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "unexpected leftover files: {leftovers:?}"
        );
    }

    fn four_way_stored_docx(document_text: &str) -> Vec<u8> {
        let content_types = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
<Default Extension="xml" ContentType="application/xml"/>
<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
</Types>"#;
        let rels = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>"#;
        let document = format!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>{document_text}</w:t></w:r></w:p></w:body></w:document>"#
        );
        guarded_export_stored_zip(&[
            ("[Content_Types].xml", content_types.as_bytes()),
            ("_rels/.rels", rels.as_bytes()),
            ("word/document.xml", document.as_bytes()),
        ])
    }

    fn four_way_people_docx() -> Vec<u8> {
        let content_types = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
<Default Extension="xml" ContentType="application/xml"/>
<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
<Override PartName="/word/people.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.people+xml"/>
<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>
</Types>"#;
        let rels = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>"#;
        let document = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Hello</w:t></w:r></w:p></w:body></w:document>"#;
        let people = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w15:people xmlns:w15="http://schemas.microsoft.com/office/word/2012/wordml"><w15:person w15:author="Test Author"/></w15:people>"#;
        let core = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:creator>Test Author</dc:creator><cp:lastModifiedBy>Test Author</cp:lastModifiedBy></cp:coreProperties>"#;
        guarded_export_stored_zip(&[
            ("[Content_Types].xml", content_types.as_bytes()),
            ("_rels/.rels", rels.as_bytes()),
            ("word/document.xml", document.as_bytes()),
            ("word/people.xml", people.as_bytes()),
            ("docProps/core.xml", core.as_bytes()),
        ])
    }

    fn assert_guard_error_contains(
        error: &crate::agent_context_guard::AgentGuardError,
        needle: &str,
    ) {
        assert!(
            format!("{error:?}").contains(needle),
            "expected {needle}, got {error:?}"
        );
    }

    #[test]
    fn guarded_export_four_way_contrast_change_failure_overwrite_and_empty() {
        use crate::agent_context_guard::{LiveFileGuardOptions, StaleRevisionPolicy};

        let make_dir = |label: &str| -> std::path::PathBuf {
            let dir = std::env::temp_dir().join(format!(
                "diff-sdk-four-way-{label}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|duration| duration.as_nanos())
                    .unwrap_or(0)
            ));
            std::fs::create_dir_all(&dir).expect("create temp dir");
            dir
        };

        // Change contrast: same-size, same-mtime overwrite of the input.
        {
            let dir = make_dir("change");
            let input = dir.join("input.docx");
            let output_reject = dir.join("output-reject.docx");
            let original = four_way_stored_docx("AAAA");
            let mutated = four_way_stored_docx("BBBB");
            assert_eq!(
                original.len(),
                mutated.len(),
                "stored zips should keep identical size"
            );
            std::fs::write(&input, &original).expect("write input");
            let revision = ContentRevision::of_bytes(&original);
            let modified = std::fs::metadata(&input)
                .expect("input metadata")
                .modified()
                .expect("input mtime");

            std::fs::write(&input, &mutated).expect("overwrite input");
            let file = std::fs::OpenOptions::new()
                .write(true)
                .open(&input)
                .expect("open input to restore mtime");
            file.set_modified(modified).expect("restore mtime");
            drop(file);

            let opts = OoxmlSanitizeOptions::default();
            let reject_guard = LiveFileGuardOptions {
                expected_revision: Some(&revision),
                stale_policy: StaleRevisionPolicy::Reject,
                ..LiveFileGuardOptions::default()
            };
            let rejected = export_sanitized_ooxml_file_guarded_checked(
                &input,
                &output_reject,
                &opts,
                &reject_guard,
                false,
                None,
            )
            .expect_err("stale revision must be rejected");
            assert_guard_error_contains(&rejected, "StaleContentRevision");
            assert!(
                !output_reject.exists(),
                "rejected export must not create output"
            );

            let output_refresh = dir.join("output-refresh.docx");
            let refresh_guard = LiveFileGuardOptions {
                expected_revision: Some(&revision),
                stale_policy: StaleRevisionPolicy::Refresh,
                ..LiveFileGuardOptions::default()
            };
            let (refresh_receipt, _) = export_sanitized_ooxml_file_guarded_checked(
                &input,
                &output_refresh,
                &opts,
                &refresh_guard,
                false,
                None,
            )
            .expect("refresh policy should allow the export");
            refresh_receipt
                .ensure_clean_export()
                .expect("refresh export should be clean");
            assert!(output_refresh.is_file());

            let _ = std::fs::remove_dir_all(&dir);
        }

        // Failure and overwrite contrast.
        {
            let dir = make_dir("overwrite");
            let input = dir.join("input.docx");
            let output = dir.join("output.docx");
            std::fs::write(&input, guarded_export_minimal_docx_bytes()).expect("write input");
            let existing = b"EXISTING-OUTPUT".to_vec();
            std::fs::write(&output, &existing).expect("write existing output");
            let opts = OoxmlSanitizeOptions::default();
            let guard = LiveFileGuardOptions::default();

            let denied = export_sanitized_ooxml_file_guarded_checked(
                &input, &output, &opts, &guard, false, None,
            )
            .expect_err("overwrite without confirmation must be denied");
            assert_guard_error_contains(&denied, "AuthorizationDenied");
            assert_eq!(std::fs::read(&output).expect("read output"), existing);

            let wrong_revision = ContentRevision::of_bytes(b"not-the-existing-bytes");
            let stale = export_sanitized_ooxml_file_guarded_checked(
                &input,
                &output,
                &opts,
                &guard,
                true,
                Some(&wrong_revision),
            )
            .expect_err("wrong target revision must be rejected");
            assert_guard_error_contains(&stale, "StaleContentRevision");
            assert_eq!(std::fs::read(&output).expect("read output"), existing);

            let matching_revision = ContentRevision::of_bytes(&existing);
            let (receipt, _) = export_sanitized_ooxml_file_guarded_checked(
                &input,
                &output,
                &opts,
                &guard,
                true,
                Some(&matching_revision),
            )
            .expect("matching revision should replace output");
            receipt.ensure_clean_export().expect("clean receipt");
            assert_ne!(std::fs::read(&output).expect("read output"), existing);
            assert_no_tmp_or_bak(&dir);

            // Same input/output path rejection.
            let before_input = std::fs::read(&input).expect("read input");
            let same = export_sanitized_ooxml_file_guarded_checked(
                &input, &input, &opts, &guard, true, None,
            )
            .expect_err("same input/output path must be denied");
            assert_guard_error_contains(&same, "AuthorizationDenied");
            assert_eq!(std::fs::read(&input).expect("read input"), before_input);

            // _clean_export output rejection.
            let clean_dir = dir.join("_clean_export");
            std::fs::create_dir_all(&clean_dir).expect("create _clean_export dir");
            let clean_output = clean_dir.join("out.docx");
            let clean_err = export_sanitized_ooxml_file_guarded_checked(
                &input,
                &clean_output,
                &opts,
                &guard,
                false,
                None,
            )
            .expect_err("_clean_export output must be denied");
            assert_guard_error_contains(&clean_err, "AuthorizationDenied");
            assert!(!clean_output.exists());

            let _ = std::fs::remove_dir_all(&dir);
        }

        // Hidden-content policy contrast.
        {
            let dir = make_dir("policy");
            let input = dir.join("input.docx");
            std::fs::write(&input, four_way_people_docx()).expect("write policy input");
            let guard = LiveFileGuardOptions::default();

            let restricted_opts = OoxmlSanitizeOptions {
                hidden_content_policy: HiddenContentOutboundPolicy::AllowWithExplicitConfirmation {
                    allowed_categories: vec![LeakCategory::ApiSecretOrToken],
                    confirmed_high_risk: true,
                    reason: "test override".to_string(),
                },
                ..OoxmlSanitizeOptions::default()
            };
            let restricted_output = dir.join("restricted.docx");
            let restricted_err = export_sanitized_ooxml_file_guarded_checked(
                &input,
                &restricted_output,
                &restricted_opts,
                &guard,
                false,
                None,
            )
            .expect_err("unapproved hidden content category must be denied");
            assert_guard_error_contains(&restricted_err, "AuthorizationDenied");
            assert!(!restricted_output.exists());

            let props_opts = OoxmlSanitizeOptions {
                hidden_content_policy: HiddenContentOutboundPolicy::StripAll,
                strip_document_properties: false,
                ..OoxmlSanitizeOptions::default()
            };
            let props_output = dir.join("props.docx");
            let props_err = export_sanitized_ooxml_file_guarded_checked(
                &input,
                &props_output,
                &props_opts,
                &guard,
                false,
                None,
            )
            .expect_err("StripAll with strip_document_properties=false must be denied");
            assert_guard_error_contains(&props_err, "AuthorizationDenied");
            assert!(!props_output.exists());

            let _ = std::fs::remove_dir_all(&dir);
        }

        // Symlink ancestor rejection (Unix only).
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            let dir = make_dir("symlink");
            let real_dir = dir.join("real");
            std::fs::create_dir_all(&real_dir).expect("create real dir");
            let input = dir.join("input.docx");
            std::fs::write(&input, guarded_export_minimal_docx_bytes()).expect("write input");
            let link_dir = dir.join("link");
            symlink(&real_dir, &link_dir).expect("create symlink dir");
            let output = link_dir.join("output.docx");
            let opts = OoxmlSanitizeOptions::default();
            let guard = LiveFileGuardOptions::default();
            let error = export_sanitized_ooxml_file_guarded_checked(
                &input, &output, &opts, &guard, false, None,
            )
            .expect_err("symlink ancestor must be rejected");
            assert_guard_error_contains(&error, "SymlinkOrNonRegular");
            assert!(!real_dir.join("output.docx").exists());
            let _ = std::fs::remove_dir_all(&dir);
        }

        // Empty and invalid inputs fail closed without leftovers.
        {
            let dir = make_dir("empty");
            let opts = OoxmlSanitizeOptions::default();
            let guard = LiveFileGuardOptions::default();
            for (name, bytes) in [
                ("empty.docx", Vec::new()),
                ("invalid.docx", b"not a zip package".to_vec()),
            ] {
                let input = dir.join(name);
                let output = dir.join(format!("{name}.out.docx"));
                std::fs::write(&input, &bytes).expect("write input");
                let result = export_sanitized_ooxml_file_guarded_checked(
                    &input, &output, &opts, &guard, false, None,
                );
                assert!(result.is_err(), "{name} must fail closed");
                assert!(!output.exists(), "{name} must not create output");
            }
            assert_no_tmp_or_bak(&dir);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn docx_people_xml_detected_and_stripped() {
        let docx = four_way_people_docx();
        let scan = scan_outbound_bytes("doc.docx", &docx, &OutboundGateOptions::default());
        assert!(
            format!("{scan:?}").contains("DocxUncleanedComment"),
            "expected DocxUncleanedComment in scan: {scan:?}"
        );

        let opts = OoxmlSanitizeOptions::default();
        let (sanitized, receipt) =
            sanitize_ooxml_bytes("people.docx", &docx, &opts).expect("sanitize people docx");
        assert!(
            receipt.is_clean_export(),
            "sanitized package should be clean"
        );
        assert!(
            !sanitized
                .windows(b"word/people.xml".len())
                .any(|window| window == b"word/people.xml"),
            "word/people.xml should be physically removed"
        );
    }

    #[test]
    fn sweep_orphaned_sanitize_stages_reclaims_dead_pid_and_preserves_live_pid() {
        let dir = std::env::temp_dir().join(format!(
            "diff_sdk_sweep_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");

        let dead_tmp = dir.join(".report.docx.sanitize-99999-0.tmp");
        let dead_bak = dir.join(".report.docx.sanitize-99999-0.bak");
        let live_tmp = dir.join(".report.docx.sanitize-4242-0.tmp");
        let live_bak = dir.join(".report.docx.sanitize-4242-0.bak");
        let unrelated = dir.join("keep.txt");
        std::fs::write(&dead_tmp, b"dead tmp").expect("write dead tmp");
        std::fs::write(&dead_bak, b"dead bak").expect("write dead bak");
        std::fs::write(&live_tmp, b"live tmp").expect("write live tmp");
        std::fs::write(&live_bak, b"live bak").expect("write live bak");
        std::fs::write(&unrelated, b"keep").expect("write unrelated");

        let cleaned = sweep_orphaned_sanitize_stages_with(&dir, |pid| pid == 4242)
            .expect("sweep orphaned stages");
        assert_eq!(cleaned, 2);
        assert!(!dead_tmp.exists());
        assert!(!dead_bak.exists());
        assert!(live_tmp.exists());
        assert!(live_bak.exists());
        assert!(unrelated.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[cfg_attr(not(unix), allow(clippy::permissions_set_readonly_false))]
    fn export_sanitized_ooxml_tolerates_locked_orphan_stage_and_records_warning() {
        let dir = std::env::temp_dir().join(format!(
            "diff_sdk_locked_orphan_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");

        let dead_pid = [999_999u32, 999_998, 999_997, 999_996]
            .iter()
            .copied()
            .find(|&pid| !crate::dsvault_container::is_process_pid_alive(pid))
            .expect("at least one synthetic pid should be dead");

        let input_path = dir.join("input.docx");
        let output_path = dir.join("clean.docx");
        {
            let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
            let options = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored);
            let parts: &[(&str, &[u8])] = &[
                (
                    "[Content_Types].xml",
                    br#"<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>"#,
                ),
                (
                    "_rels/.rels",
                    br#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>"#,
                ),
                (
                    "word/document.xml",
                    br#"<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Hello</w:t></w:r></w:p></w:body></w:document>"#,
                ),
            ];
            for (name, bytes) in parts {
                writer.start_file(*name, options).expect("start zip file");
                std::io::Write::write_all(&mut writer, bytes).expect("write zip file");
            }
            let bytes = writer.finish().expect("finish zip").into_inner();
            std::fs::write(&input_path, bytes).expect("write input docx");
        }

        let orphan = dir.join(format!(".clean.docx.sanitize-{dead_pid}-0.tmp"));
        std::fs::write(&orphan, b"orphan-stage-bytes").expect("write orphan stage");
        let mut orphan_perms = std::fs::metadata(&orphan)
            .expect("stat orphan stage")
            .permissions();
        orphan_perms.set_readonly(true);
        std::fs::set_permissions(&orphan, orphan_perms).expect("mark orphan readonly");
        #[cfg(windows)]
        let orphan_handle = {
            use std::os::windows::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .read(true)
                .share_mode(0)
                .open(&orphan)
                .expect("lock orphan stage with share_mode(0)")
        };
        #[cfg(not(windows))]
        let orphan_handle = std::fs::File::open(&orphan).expect("hold orphan stage open");

        let receipt = export_sanitized_ooxml_file(
            &input_path,
            &output_path,
            &OoxmlSanitizeOptions::default(),
        )
        .expect("export should tolerate locked orphan stage");
        assert!(receipt.is_clean_export(), "exported package must be clean");
        assert!(output_path.exists(), "sanitized output should exist");

        #[cfg(windows)]
        {
            assert!(
                receipt
                    .warnings
                    .iter()
                    .any(|warning| warning.contains("orphaned sanitize stage cleanup warning")),
                "locked orphan cleanup should surface a warning: {:?}",
                receipt.warnings
            );
            assert!(orphan.exists(), "locked orphan stage should remain on disk");
            for key in ["USERPROFILE", "HOME"] {
                let value = std::env::var(key).unwrap_or_default();
                if !value.is_empty() {
                    assert!(
                        receipt
                            .warnings
                            .iter()
                            .all(|warning| !warning.contains(&value)),
                        "warnings must not leak host path from {key}"
                    );
                }
            }
        }

        drop(orphan_handle);
        if orphan.exists() {
            let mut orphan_perms = std::fs::metadata(&orphan)
                .expect("stat orphan stage")
                .permissions();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                orphan_perms.set_mode(0o600);
            }
            #[cfg(not(unix))]
            {
                orphan_perms.set_readonly(false);
            }
            std::fs::set_permissions(&orphan, orphan_perms).expect("clear orphan readonly");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_staged_replace_rejects_preplanted_hardlink_bak_without_clobbering_victim() {
        let dir = std::env::temp_dir().join(format!(
            "diff_sdk_hardlink_bak_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");

        let output_path = dir.join("output.docx");
        let victim_path = dir.join("victim.docx");
        let staged_path = dir.join(".output.docx.sanitize-1-0.tmp");
        let bak_path = dir.join(".output.docx.sanitize-1-0.bak");
        std::fs::write(&output_path, b"original-output").expect("write output");
        std::fs::write(&victim_path, b"victim-bytes").expect("write victim");
        std::fs::hard_link(&victim_path, &bak_path).expect("plant hardlink backup");

        let mut warnings = Vec::new();
        let result = write_staged_and_atomically_replace(
            &staged_path,
            &output_path,
            b"new",
            &bak_path,
            &mut warnings,
        );
        assert!(
            result.is_err(),
            "preplanted hardlink backup must fail: {result:?}"
        );
        assert_eq!(
            std::fs::read(&victim_path).expect("read victim"),
            b"victim-bytes"
        );
        assert_eq!(
            std::fs::read(&output_path).expect("read output"),
            b"original-output"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pptx_notes_master_detected_and_stripped_cleanly() {
        let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        let files: &[(&str, &[u8])] = &[
            (
                "[Content_Types].xml",
                br#"<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/><Override PartName="/ppt/slides/slide1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/><Override PartName="/ppt/notesMasters/notesMaster1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.notesMaster+xml"/></Types>"#,
            ),
            (
                "_rels/.rels",
                br#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="ppt/presentation.xml"/></Relationships>"#,
            ),
            (
                "ppt/presentation.xml",
                br#"<?xml version="1.0" encoding="UTF-8"?><p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><p:sldMasterIdLst/><p:notesMasterIdLst><p:notesMasterId r:id="rId3"/></p:notesMasterIdLst><p:sldIdLst><p:sldId id="256" r:id="rId2"/></p:sldIdLst></p:presentation>"#,
            ),
            (
                "ppt/_rels/presentation.xml.rels",
                br#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide1.xml"/><Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/notesMaster" Target="notesMasters/notesMaster1.xml"/></Relationships>"#,
            ),
            (
                "ppt/slides/slide1.xml",
                br#"<?xml version="1.0" encoding="UTF-8"?><p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"><p:cSld><p:spTree><p:sp><p:txBody><a:p xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><a:r><a:t>Hello</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>"#,
            ),
            (
                "ppt/notesMasters/notesMaster1.xml",
                br#"<?xml version="1.0" encoding="UTF-8"?><p:notesMaster xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"><p:cSld><p:spTree><p:sp><p:txBody><a:p xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><a:r><a:t>PROSE_NOTES_MASTER_SENTINEL_9042</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:notesMaster>"#,
            ),
            (
                "ppt/notesMasters/_rels/notesMaster1.xml.rels",
                br#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/theme" Target="../theme/theme1.xml"/></Relationships>"#,
            ),
        ];
        for (name, bytes) in files {
            writer.start_file(*name, options).expect("start zip file");
            std::io::Write::write_all(&mut writer, bytes).expect("write zip file");
        }
        let cursor = writer.finish().expect("finish zip");
        let pptx_bytes = cursor.into_inner();

        let scan = scan_outbound_bytes("notes.pptx", &pptx_bytes, &OutboundGateOptions::default());
        assert!(!scan.passed, "dirty pptx with notesMaster must fail scan");
        assert!(
            scan.findings.iter().any(|finding| {
                finding.category == LeakCategory::PptxSpeakerNotes
                    && finding
                        .location
                        .to_ascii_lowercase()
                        .contains("notesmaster1.xml")
            }),
            "expected PptxSpeakerNotes finding on notesMaster1.xml: {scan:?}"
        );

        let opts = OoxmlSanitizeOptions::default();
        let (sanitized, receipt) = sanitize_ooxml_bytes("notes.pptx", &pptx_bytes, &opts)
            .expect("sanitize pptx with notes master");
        assert!(
            receipt.is_clean_export(),
            "sanitized package should be clean"
        );

        for removed in [
            "ppt/notesMasters/notesMaster1.xml",
            "ppt/notesMasters/_rels/notesMaster1.xml.rels",
        ] {
            assert!(
                !sanitized
                    .windows(removed.len())
                    .any(|window| window == removed.as_bytes()),
                "{removed} should be physically removed"
            );
        }

        let sentinel = "PROSE_NOTES_MASTER_SENTINEL_9042";
        let original_parts: Vec<String> =
            files.iter().map(|(name, _)| (*name).to_string()).collect();
        assert_eq!(original_parts.len(), 7, "fixture should contain 7 parts");

        let mut kept_parts: Vec<String> = Vec::new();
        let mut archive = zip::ZipArchive::new(std::io::Cursor::new(sanitized.as_slice()))
            .expect("open sanitized zip");
        for index in 0..archive.len() {
            let (name, bytes) = {
                let mut entry = archive.by_index(index).expect("read sanitized zip entry");
                let mut bytes = Vec::new();
                std::io::Read::read_to_end(&mut entry, &mut bytes)
                    .expect("decompress sanitized zip entry");
                (entry.name().expect("zip entry name").to_string(), bytes)
            };
            assert!(
                !bytes
                    .windows(sentinel.len())
                    .any(|window| window == sentinel.as_bytes()),
                "sentinel must be absent from kept part {name}"
            );
            kept_parts.push(name);
        }
        assert!(
            !sanitized
                .windows(sentinel.len())
                .any(|window| window == sentinel.as_bytes()),
            "sentinel must be absent from raw sanitized bytes"
        );
        assert!(original_parts
            .iter()
            .any(|part| part == "ppt/notesMasters/notesMaster1.xml"));
        assert!(receipt
            .removed_parts
            .iter()
            .any(|part| part == "ppt/notesMasters/notesMaster1.xml"));
        assert!(!kept_parts
            .iter()
            .any(|part| part == "ppt/notesMasters/notesMaster1.xml"));
        assert_eq!(
            original_parts.len(),
            kept_parts.len() + receipt.removed_parts.len()
        );

        let mut presentation = String::new();
        {
            let mut entry = archive
                .by_name("ppt/presentation.xml")
                .expect("presentation.xml should remain");
            std::io::Read::read_to_string(&mut entry, &mut presentation)
                .expect("read presentation.xml");
        }
        assert!(
            !presentation.contains("notesMasterIdLst"),
            "notesMasterIdLst should be removed from presentation.xml"
        );

        let mut rels = String::new();
        {
            let mut entry = archive
                .by_name("ppt/_rels/presentation.xml.rels")
                .expect("presentation.xml.rels should remain");
            std::io::Read::read_to_string(&mut entry, &mut rels)
                .expect("read presentation.xml.rels");
        }
        assert!(
            !rels.to_ascii_lowercase().contains("notesmaster"),
            "notesMaster relationship should be removed: {rels}"
        );

        let mut content_types = String::new();
        {
            let mut entry = archive
                .by_name("[Content_Types].xml")
                .expect("[Content_Types].xml should remain");
            std::io::Read::read_to_string(&mut entry, &mut content_types)
                .expect("read content types");
        }
        assert!(
            !content_types.to_ascii_lowercase().contains("notesmaster"),
            "notesMaster override should be removed: {content_types}"
        );

        assert!(archive
            .by_name("ppt/notesMasters/notesMaster1.xml")
            .is_err());
        assert!(archive
            .by_name("ppt/notesMasters/_rels/notesMaster1.xml.rels")
            .is_err());

        let extracted = extract_pptx_parts(&sanitized, &DocumentExtractLimits::default())
            .expect("extract sanitized pptx parts");
        assert!(extracted.parts.iter().any(|part| {
            part.part_name == "ppt/slides/slide1.xml" && part.visible_text.contains("Hello")
        }));
        assert!(extracted.parts.iter().all(|part| {
            let lower = part.part_name.to_ascii_lowercase();
            !lower.contains("notesmaster")
                && !lower.contains("notesslide")
                && !lower.contains("comment")
        }));
    }

    #[test]
    fn b9c_shareable_redacted_summary_never_leaks_host_absolute_paths_or_verbatim_prefix() {
        let base = std::env::temp_dir().join(format!(
            "diff_sdk_b9c_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|elapsed| elapsed.as_nanos())
                .unwrap_or(0)
        ));
        let dir = base
            .join("b9c_deep_host_seg")
            .join("client_confidential_dir");
        std::fs::create_dir_all(&dir).expect("create b9c temp directory");
        let file_path = dir.join("leak_report.txt");
        std::fs::write(
            &file_path,
            "contact: owner@example.com\nlocal machine path: C:\\Users\\alice\\secret.txt\n",
        )
        .expect("write b9c leak fixture");

        let report =
            scan_outbound_path(&file_path, &OutboundGateOptions::default()).expect("scan path");
        assert!(!report.passed);
        assert!(!report.findings.is_empty());

        let summary = &report.proof_bundle.shareable_redacted_summary;
        assert!(!summary.contains("b9c_deep_host_seg"));
        assert!(!summary.contains("client_confidential_dir"));
        assert!(!summary.contains("\\\\?\\"));
        assert!(!summary.contains("//?/"));
        assert!(!summary.contains(":\\"));
        assert!(!summary.contains(":/"));
        assert!(!summary.contains("/Users/"));
        assert!(!summary.contains("/home/"));
        let parent = base.to_string_lossy().into_owned();
        assert!(!summary.contains(&parent));
        assert!(summary.contains("leak_report.txt"));
        assert!(summary.contains(report.proof_bundle.input_digest.as_str()));

        let bytes_report = scan_outbound_bytes(
            r"\\?\C:\Users\alice\b9c_verbatim_seg\note.txt",
            b"contact: user@example.com",
            &OutboundGateOptions::default(),
        );
        assert!(!bytes_report.findings.is_empty());
        for finding in &bytes_report.findings {
            assert!(!finding.location.starts_with("\\\\?\\"));
            assert!(!finding.location.starts_with("//?/"));
        }
        let bytes_summary = &bytes_report.proof_bundle.shareable_redacted_summary;
        assert!(!bytes_summary.contains("b9c_verbatim_seg"));
        assert!(!bytes_summary.contains("alice"));
        assert!(!bytes_summary.contains("\\\\?\\"));
        assert!(!bytes_summary.contains("C:\\"));
        assert!(bytes_summary.contains("note.txt"));

        let _ = std::fs::remove_dir_all(&base);
    }
}
