//! Surgical in-place OOXML (`.xlsx` / `.xlsm`) cell writeback.
//!
//! This module rewrites a single worksheet cell while copying every untouched
//! ZIP archive entry verbatim via [`zip::ZipWriter::raw_copy_file`], preserving
//! styles, charts, column widths, merged cells, shared strings, and all other
//! worksheets byte-for-byte.
//!
//! Guarantees:
//! - Rejects symlinks and non-regular files via `std::fs::symlink_metadata`.
//! - Rejects zip-slip relationship targets (`..`, leading `/`, backslashes,
//!   null bytes, URL schemes).
//! - Rewrites only the target `<c>` element (or inserts `<row>` / `<c>` in
//!   sorted row/column order when absent) using byte-span splicing driven by
//!   `quick-xml`.
//! - When writing a formula, removes stale cached `<v>` values and ensures
//!   `<calcPr fullCalcOnLoad="1"/>` is present in `xl/workbook.xml`.
//! - Writes atomically via a same-directory temp file + `sync_all` + `rename`,
//!   then reads back the file and reports a verified BLAKE3 digest.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use crate::xlsx::{format_cell_ref, parse_cell_ref};
use diff_core::ContentRevision;
use quick_xml::events::{BytesStart, Event};
use quick_xml::{Reader, XmlVersion};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

/// Maximum uncompressed size accepted for a single XML part read during writeback.
const MAX_XML_PART_BYTES: u64 = 32 * 1024 * 1024;
/// Maximum Excel worksheet row index (1-based).
const MAX_XLSX_ROW: usize = 1_048_576;
/// Maximum Excel worksheet column index (1-based).
const MAX_XLSX_COL: usize = 16_384;
/// OOXML worksheet relationship suffix.
const REL_TYPE_WORKSHEET: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet";
/// OOXML officeDocument relationship type.
const REL_TYPE_OFFICE_DOCUMENT: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument";

/// Kind of value written to a worksheet cell.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum XlsxCellWriteKind {
    /// Formula stored in `<f>...</f>` with stale `<v>` removed and `fullCalcOnLoad="1"`.
    Formula,
    /// Finite ASCII numeric value stored in `<v>...</v>` with no `t` attribute.
    Number,
    /// Inline string stored in `t="inlineStr"` `<is><t xml:space="preserve">...</t></is>`.
    Text,
}

/// Summary of a completed surgical `.xlsx` cell writeback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XlsxCellEditResult {
    /// Matched worksheet name from `xl/workbook.xml`.
    pub sheet_name: String,
    /// Resolved ZIP member path of the edited worksheet (e.g. `xl/worksheets/sheet1.xml`).
    pub sheet_part: String,
    /// Normalized ASCII uppercase cell reference (e.g. `C14`).
    pub cell_ref: String,
    /// Value encoding written to the cell.
    pub value_kind: XlsxCellWriteKind,
    /// Whether `fullCalcOnLoad="1"` was ensured in `xl/workbook.xml`.
    pub calc_on_load_enabled: bool,
    /// Archive size in bytes before the edit.
    pub bytes_before: usize,
    /// Archive size in bytes after the edit (verified by readback).
    pub bytes_after: usize,
    /// Readback digest (`blake3:<hex>`) computed from the replaced file on disk.
    pub readback_digest: String,
}

/// Structured error returned by [`edit_xlsx_cell_in_place`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum XlsxWriteError {
    /// Target path is a symbolic link and was rejected.
    SymlinkRejected {
        /// Rejected path.
        path: String,
    },
    /// Target path is not a regular file (e.g. directory or FIFO).
    NotRegularFile {
        /// Rejected path.
        path: String,
    },
    /// Invalid or out-of-range A1 cell reference.
    InvalidCellRef {
        /// Supplied reference string.
        cell_ref: String,
    },
    /// Requested worksheet name was not found in `xl/workbook.xml`.
    SheetNotFound {
        /// Requested sheet name.
        name: String,
    },
    /// Relationship target attempted path traversal or unsafe addressing.
    ZipSlipTarget {
        /// Unsafe target string.
        target: String,
    },
    /// Required OOXML archive part was missing.
    MissingPart {
        /// Missing ZIP member path.
        part: String,
    },
    /// ZIP container could not be read or written.
    InvalidZip(String),
    /// Workbook/relationship XML structure was invalid.
    InvalidWorkbook(String),
    /// XML parsing or content validation error.
    Xml(String),
    /// Filesystem I/O error.
    Io(String),
}

impl fmt::Display for XlsxWriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SymlinkRejected { path } => write!(f, "refusing to edit symlink: {path}"),
            Self::NotRegularFile { path } => write!(f, "target is not a regular file: {path}"),
            Self::InvalidCellRef { cell_ref } => write!(f, "invalid cell reference: {cell_ref}"),
            Self::SheetNotFound { name } => write!(f, "worksheet not found: {name}"),
            Self::ZipSlipTarget { target } => write!(f, "unsafe relationship target: {target}"),
            Self::MissingPart { part } => write!(f, "missing zip part: {part}"),
            Self::InvalidZip(msg) => write!(f, "invalid zip archive: {msg}"),
            Self::InvalidWorkbook(msg) => write!(f, "invalid workbook: {msg}"),
            Self::Xml(msg) => write!(f, "xml error: {msg}"),
            Self::Io(msg) => write!(f, "io error: {msg}"),
        }
    }
}

impl std::error::Error for XlsxWriteError {}

fn io_err(err: io::Error) -> XlsxWriteError {
    XlsxWriteError::Io(err.to_string())
}

fn zip_err(err: impl fmt::Display) -> XlsxWriteError {
    XlsxWriteError::InvalidZip(err.to_string())
}

/// Surgically edit a single cell in an `.xlsx`/`.xlsm` workbook on disk.
///
/// All untouched ZIP members are copied raw via [`ZipWriter::raw_copy_file`] so
/// styles, charts, column widths, merged cells, shared strings, and sibling
/// sheets remain byte-identical.
///
/// Value classification:
/// - **Formula**: `force_formula || new_value.trim_start().starts_with('=')`.
///   Strips one leading `=`, removes `t="..."` and stale `<v>`, emits `<f>...</f>`,
///   and ensures `<calcPr ... fullCalcOnLoad="1"/>` in `xl/workbook.xml`.
/// - **Numeric**: finite ASCII number (without ambiguous leading zeros on integers).
///   Removes `t="..."` and `<f>`, emits `<v>...</v>`.
/// - **Text**: everything else. Sets `t="inlineStr"`, removes `<f>` and `<v>`,
///   emits `<is><t xml:space="preserve">...</t></is>`.
///
/// Existing `s="..."` style attributes on the target cell are preserved.
///
/// # Errors
///
/// Returns [`XlsxWriteError`] for symlinks, non-regular files, invalid cell
/// references, missing sheets/parts, unsafe zip-slip targets, invalid XML or
/// control characters, ZIP failures, or I/O errors.
pub fn edit_xlsx_cell_in_place(
    file_path: &Path,
    sheet_name: Option<&str>,
    cell_ref: &str,
    new_value: &str,
    force_formula: bool,
) -> Result<XlsxCellEditResult, XlsxWriteError> {
    // Classify value and validate XML 1.0 characters up front.
    let (value_kind, normalized_payload) = classify_value(new_value, force_formula)?;

    apply_xlsx_cell_mutation(
        file_path,
        sheet_name,
        cell_ref,
        CellMutation::Write {
            kind: value_kind,
            payload: &normalized_payload,
        },
    )?
    .ok_or_else(|| XlsxWriteError::InvalidWorkbook("cell write produced no result".into()))
}

/// Surgically clear a single cell in an `.xlsx`/`.xlsm` workbook on disk.
///
/// When the target `<c>` element exists, its `<f>`, `<v>`, `<is>` child
/// elements and `t="..."` attribute are stripped while preserving style
/// (`s="..."`) and other harmless attributes, producing a clean self-closing
/// `<c r="REF".../>` element. Never fabricates `<is><t></t></is>`.
///
/// When the target row or cell is already absent (or already an empty cell with
/// no `t` attribute or children), the archive is left untouched on disk and
/// `Ok(())` is returned.
///
/// # Errors
///
/// Returns an error string for symlinks, non-regular files, invalid cell
/// references, missing sheets/parts, unsafe zip-slip targets, invalid XML,
/// ZIP failures, or I/O errors.
pub fn clear_xlsx_cell_in_place(
    path: &Path,
    sheet_name: &str,
    cell_ref: &str,
) -> Result<(), String> {
    apply_xlsx_cell_mutation(path, Some(sheet_name), cell_ref, CellMutation::Clear)
        .map(|_| ())
        .map_err(|err| err.to_string())
}

enum CellMutation<'a> {
    Write {
        kind: XlsxCellWriteKind,
        payload: &'a str,
    },
    Clear,
}

fn apply_xlsx_cell_mutation(
    file_path: &Path,
    sheet_name: Option<&str>,
    cell_ref: &str,
    mutation: CellMutation<'_>,
) -> Result<Option<XlsxCellEditResult>, XlsxWriteError> {
    // Reject symlinks and non-regular files before opening.
    let meta = fs::symlink_metadata(file_path).map_err(io_err)?;
    if meta.file_type().is_symlink() {
        return Err(XlsxWriteError::SymlinkRejected {
            path: file_path.display().to_string(),
        });
    }
    if !meta.file_type().is_file() {
        return Err(XlsxWriteError::NotRegularFile {
            path: file_path.display().to_string(),
        });
    }

    // Validate and normalize cell reference.
    let normalized_ref = cell_ref.trim().to_ascii_uppercase();
    let (target_row, target_col) =
        parse_cell_ref(&normalized_ref).ok_or_else(|| XlsxWriteError::InvalidCellRef {
            cell_ref: cell_ref.to_string(),
        })?;
    if target_row > MAX_XLSX_ROW || target_col > MAX_XLSX_COL {
        return Err(XlsxWriteError::InvalidCellRef {
            cell_ref: cell_ref.to_string(),
        });
    }
    let canonical_ref = format_cell_ref(target_row, target_col);

    let original_bytes = fs::read(file_path).map_err(io_err)?;
    let bytes_before = original_bytes.len();

    let mut archive = ZipArchive::new(Cursor::new(original_bytes.as_slice())).map_err(zip_err)?;
    let member_names = collect_member_names(&mut archive)?;

    // Resolve workbook part (honoring _rels/.rels if present).
    let workbook_part = if let Some(pkg_rels_idx) = find_member(&member_names, "_rels/.rels") {
        let pkg_rels_bytes = read_member_bounded(&mut archive, pkg_rels_idx)?;
        let pkg_rels_xml = std::str::from_utf8(&pkg_rels_bytes)
            .map_err(|e| XlsxWriteError::Xml(format!("_rels/.rels is not valid UTF-8: {e}")))?;
        let rels = parse_relationships(pkg_rels_xml)?;
        if let Some(rel) = rels.into_iter().find(|r| {
            r.rel_type == REL_TYPE_OFFICE_DOCUMENT || r.rel_type.ends_with("/officeDocument")
        }) {
            resolve_safe_target("", &rel.target)?
        } else {
            "xl/workbook.xml".to_string()
        }
    } else {
        "xl/workbook.xml".to_string()
    };

    let workbook_idx =
        find_member(&member_names, &workbook_part).ok_or_else(|| XlsxWriteError::MissingPart {
            part: workbook_part.clone(),
        })?;
    let workbook_bytes = read_member_bounded(&mut archive, workbook_idx)?;
    let workbook_xml = std::str::from_utf8(&workbook_bytes)
        .map_err(|e| XlsxWriteError::Xml(format!("{workbook_part} is not valid UTF-8: {e}")))?;

    let base_dir = part_base_dir(&workbook_part);
    let workbook_file = part_file_name(&workbook_part);
    let rels_part = format!("{base_dir}_rels/{workbook_file}.rels");
    let rels_idx =
        find_member(&member_names, &rels_part).ok_or_else(|| XlsxWriteError::MissingPart {
            part: rels_part.clone(),
        })?;
    let rels_bytes = read_member_bounded(&mut archive, rels_idx)?;
    let rels_xml = std::str::from_utf8(&rels_bytes)
        .map_err(|e| XlsxWriteError::Xml(format!("{rels_part} is not valid UTF-8: {e}")))?;
    let rel_map: HashMap<String, Relationship> = parse_relationships(rels_xml)?
        .into_iter()
        .map(|r| (r.id.clone(), r))
        .collect();

    // Select worksheet entry from xl/workbook.xml.
    let sheets = parse_workbook_sheets(workbook_xml)?;
    let selected = match sheet_name {
        Some(wanted) => sheets
            .into_iter()
            .find(|s| s.name == wanted)
            .ok_or_else(|| XlsxWriteError::SheetNotFound {
                name: wanted.to_string(),
            })?,
        None => sheets
            .into_iter()
            .next()
            .ok_or_else(|| XlsxWriteError::InvalidWorkbook("workbook contains no sheets".into()))?,
    };
    let rel = rel_map.get(&selected.rel_id).ok_or_else(|| {
        XlsxWriteError::InvalidWorkbook(format!(
            "sheet `{}` references missing relationship `{}`",
            selected.name, selected.rel_id
        ))
    })?;
    if rel.rel_type != REL_TYPE_WORKSHEET && !rel.rel_type.ends_with("/worksheet") {
        return Err(XlsxWriteError::InvalidWorkbook(format!(
            "relationship `{}` for sheet `{}` is not a worksheet",
            rel.id, selected.name
        )));
    }
    let sheet_part = resolve_safe_target(base_dir, &rel.target)?;
    let sheet_idx =
        find_member(&member_names, &sheet_part).ok_or_else(|| XlsxWriteError::MissingPart {
            part: sheet_part.clone(),
        })?;
    let sheet_bytes = read_member_bounded(&mut archive, sheet_idx)?;
    let sheet_xml = std::str::from_utf8(&sheet_bytes)
        .map_err(|e| XlsxWriteError::Xml(format!("{sheet_part} is not valid UTF-8: {e}")))?;

    let (updated_sheet_xml, updated_workbook_xml, write_meta) = match mutation {
        CellMutation::Write { kind, payload } => {
            let patched_sheet = rewrite_worksheet_cell(
                sheet_xml,
                target_row,
                target_col,
                &canonical_ref,
                kind,
                payload,
            )?;
            // When writing a formula, ensure fullCalcOnLoad="1" in xl/workbook.xml.
            let (patched_wb, calc_on_load_enabled) = if kind == XlsxCellWriteKind::Formula {
                let patched = ensure_full_calc_on_load(workbook_xml)?;
                let changed = patched != workbook_xml;
                (changed.then_some(patched), true)
            } else {
                (None, false)
            };
            (
                patched_sheet,
                patched_wb,
                Some((kind, calc_on_load_enabled)),
            )
        }
        CellMutation::Clear => {
            let Some(patched_sheet) =
                clear_worksheet_cell(sheet_xml, target_row, target_col, &canonical_ref)?
            else {
                // Target cell is already absent or empty without type/children: strict no-op.
                return Ok(None);
            };
            (patched_sheet, None, None)
        }
    };

    // Write a new ZIP archive to a same-directory temp file, copying all untouched entries raw.
    let parent_dir = match file_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let temp_path = unique_temp_path(parent_dir);
    let write_result = (|| -> Result<(), XlsxWriteError> {
        let temp_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)
            .map_err(io_err)?;
        let mut writer = ZipWriter::new(temp_file);
        for index in 0..archive.len() {
            let entry = archive.by_index(index).map_err(zip_err)?;
            if index == sheet_idx {
                let name = entry.name().map_err(zip_err)?.into_owned();
                let options = copy_entry_options(&entry);
                drop(entry);
                writer.start_file(name, options).map_err(zip_err)?;
                writer
                    .write_all(updated_sheet_xml.as_bytes())
                    .map_err(io_err)?;
            } else if index == workbook_idx {
                if let Some(ref wb_xml) = updated_workbook_xml {
                    let name = entry.name().map_err(zip_err)?.into_owned();
                    let options = copy_entry_options(&entry);
                    drop(entry);
                    writer.start_file(name, options).map_err(zip_err)?;
                    writer.write_all(wb_xml.as_bytes()).map_err(io_err)?;
                } else {
                    writer.raw_copy_file(entry).map_err(zip_err)?;
                }
            } else {
                writer.raw_copy_file(entry).map_err(zip_err)?;
            }
        }
        let mut finished = writer.finish().map_err(zip_err)?;
        finished.flush().map_err(io_err)?;
        finished.sync_all().map_err(io_err)?;
        drop(finished);
        fs::rename(&temp_path, file_path).map_err(io_err)?;
        Ok(())
    })();

    if let Err(err) = write_result {
        let _ = fs::remove_file(&temp_path);
        return Err(err);
    }

    let Some((value_kind, calc_on_load_enabled)) = write_meta else {
        return Ok(None);
    };

    // Read back the committed file and compute its BLAKE3 digest.
    let readback = fs::read(file_path).map_err(io_err)?;
    let bytes_after = readback.len();
    let readback_digest = ContentRevision::of_bytes(&readback).0;

    Ok(Some(XlsxCellEditResult {
        sheet_name: selected.name,
        sheet_part,
        cell_ref: canonical_ref,
        value_kind,
        calc_on_load_enabled,
        bytes_before,
        bytes_after,
        readback_digest,
    }))
}

fn copy_entry_options(entry: &zip::read::ZipFile<'_, Cursor<&[u8]>>) -> SimpleFileOptions {
    let method = match entry.compression() {
        CompressionMethod::Stored => CompressionMethod::Stored,
        _ => CompressionMethod::Deflated,
    };
    let mut options = SimpleFileOptions::default().compression_method(method);
    if let Some(dt) = entry.last_modified() {
        options = options.last_modified_time(dt);
    }
    if let Some(mode) = entry.unix_mode() {
        options = options.unix_permissions(mode);
    }
    options
}

fn unique_temp_path(parent_dir: &Path) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let seq = NEXT.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    parent_dir.join(format!(".diffspan-xlsx-{pid}-{seq}.tmp"))
}

fn collect_member_names(
    archive: &mut ZipArchive<Cursor<&[u8]>>,
) -> Result<Vec<String>, XlsxWriteError> {
    let mut names = Vec::with_capacity(archive.len());
    for i in 0..archive.len() {
        let entry = archive.by_index(i).map_err(zip_err)?;
        names.push(entry.name().map_err(zip_err)?.into_owned());
    }
    Ok(names)
}

fn find_member(names: &[String], part: &str) -> Option<usize> {
    names.iter().position(|n| n == part)
}

fn read_member_bounded(
    archive: &mut ZipArchive<Cursor<&[u8]>>,
    index: usize,
) -> Result<Vec<u8>, XlsxWriteError> {
    let mut entry = archive.by_index(index).map_err(zip_err)?;
    let name = entry.name().map_err(zip_err)?.into_owned();
    match entry.compression() {
        CompressionMethod::Stored | CompressionMethod::Deflated => {}
        other => {
            return Err(XlsxWriteError::InvalidZip(format!(
                "unsupported compression method {other:?} on `{name}`"
            )));
        }
    }
    let mut reader = (&mut entry).take(MAX_XML_PART_BYTES.saturating_add(1));
    let mut buf = Vec::new();
    reader.read_to_end(&mut buf).map_err(io_err)?;
    if buf.len() as u64 > MAX_XML_PART_BYTES {
        return Err(XlsxWriteError::InvalidZip(format!(
            "xml part `{name}` exceeds {MAX_XML_PART_BYTES} byte limit"
        )));
    }
    Ok(buf)
}

fn part_base_dir(part: &str) -> &str {
    match part.rfind('/') {
        Some(idx) => &part[..=idx],
        None => "",
    }
}

fn part_file_name(part: &str) -> &str {
    match part.rfind('/') {
        Some(idx) => &part[idx + 1..],
        None => part,
    }
}

/// Strictly validate a relationship target against zip-slip and resolve relative to `base_dir`.
fn resolve_safe_target(base_dir: &str, target: &str) -> Result<String, XlsxWriteError> {
    if target.is_empty()
        || target.starts_with('/')
        || target.contains('\\')
        || target.contains('\0')
        || target.contains("://")
        || target.split('/').any(|seg| seg == "..")
    {
        return Err(XlsxWriteError::ZipSlipTarget {
            target: target.to_string(),
        });
    }
    let mut segments: Vec<&str> = Vec::new();
    for seg in base_dir.split('/') {
        if !seg.is_empty() {
            segments.push(seg);
        }
    }
    for seg in target.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                return Err(XlsxWriteError::ZipSlipTarget {
                    target: target.to_string(),
                });
            }
            other => segments.push(other),
        }
    }
    if segments.is_empty() {
        return Err(XlsxWriteError::ZipSlipTarget {
            target: target.to_string(),
        });
    }
    Ok(segments.join("/"))
}

struct Relationship {
    id: String,
    rel_type: String,
    target: String,
}

fn parse_relationships(xml: &str) -> Result<Vec<Relationship>, XlsxWriteError> {
    let mut reader = Reader::from_str(xml);
    let mut rels = Vec::new();
    loop {
        match reader.read_event() {
            Ok(Event::Start(ref e)) | Ok(Event::Empty(ref e))
                if local_name(e.name().as_ref()) == "Relationship" =>
            {
                let id = attr_value_local(e, "Id").unwrap_or_default();
                let rel_type = attr_value_local(e, "Type").unwrap_or_default();
                let target = attr_value_local(e, "Target").unwrap_or_default();
                if !id.is_empty() && !target.is_empty() {
                    rels.push(Relationship {
                        id,
                        rel_type,
                        target,
                    });
                }
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(err) => return Err(XlsxWriteError::Xml(err.to_string())),
        }
    }
    Ok(rels)
}

struct WorkbookSheet {
    name: String,
    rel_id: String,
}

fn parse_workbook_sheets(xml: &str) -> Result<Vec<WorkbookSheet>, XlsxWriteError> {
    let mut reader = Reader::from_str(xml);
    let mut sheets = Vec::new();
    loop {
        match reader.read_event() {
            Ok(Event::Start(ref e)) | Ok(Event::Empty(ref e))
                if local_name(e.name().as_ref()) == "sheet" =>
            {
                let name = attr_value_local(e, "name").ok_or_else(|| {
                    XlsxWriteError::InvalidWorkbook("<sheet> element is missing name".into())
                })?;
                let rel_id = attr_value_local(e, "id").ok_or_else(|| {
                    XlsxWriteError::InvalidWorkbook(format!(
                        "<sheet name=\"{name}\"> is missing relationship id"
                    ))
                })?;
                sheets.push(WorkbookSheet { name, rel_id });
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(err) => return Err(XlsxWriteError::Xml(err.to_string())),
        }
    }
    Ok(sheets)
}

fn local_name(raw: &str) -> &str {
    match raw.rfind(':') {
        Some(idx) => &raw[idx + 1..],
        None => raw,
    }
}

fn element_prefix(raw: &str) -> String {
    match raw.rfind(':') {
        Some(idx) => raw[..=idx].to_string(),
        None => String::new(),
    }
}

fn attr_value_local(e: &BytesStart<'_>, wanted: &str) -> Option<String> {
    for attr in e.attributes().flatten() {
        if local_name(attr.key.as_ref()) == wanted {
            return attr
                .normalized_value(XmlVersion::Implicit1_0)
                .ok()
                .map(|v| v.into_owned());
        }
    }
    None
}

fn is_valid_xml_char(ch: char) -> bool {
    matches!(ch, '\t' | '\n' | '\r' | '\u{20}'..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}' | '\u{10000}'..='\u{10FFFF}')
}

fn escape_xml_text(input: &str) -> Result<String, XlsxWriteError> {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if !is_valid_xml_char(ch) {
            return Err(XlsxWriteError::Xml(format!(
                "value contains illegal XML 1.0 character U+{:04X}",
                ch as u32
            )));
        }
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            other => out.push(other),
        }
    }
    Ok(out)
}

fn escape_xml_attr(input: &str) -> Result<String, XlsxWriteError> {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if !is_valid_xml_char(ch) {
            return Err(XlsxWriteError::Xml(format!(
                "attribute contains illegal XML 1.0 character U+{:04X}",
                ch as u32
            )));
        }
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    Ok(out)
}

fn is_finite_ascii_number(raw: &str) -> bool {
    if raw.is_empty() {
        return false;
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'+' | b'-' | b'e' | b'E'))
    {
        return false;
    }
    // Reject ambiguous leading-zero integer identifiers such as "00123".
    let unsigned = raw.strip_prefix(['+', '-']).unwrap_or(raw);
    if unsigned.starts_with('0') && unsigned.len() >= 2 {
        let second = unsigned.as_bytes()[1];
        if second.is_ascii_digit() {
            return false;
        }
    }
    if !unsigned.bytes().any(|b| b.is_ascii_digit()) {
        return false;
    }
    raw.parse::<f64>().is_ok_and(f64::is_finite)
}

fn classify_value(
    raw: &str,
    force_formula: bool,
) -> Result<(XlsxCellWriteKind, String), XlsxWriteError> {
    let trimmed_start = raw.trim_start();
    if force_formula || trimmed_start.starts_with('=') {
        let formula = trimmed_start.strip_prefix('=').unwrap_or(raw);
        // Validate XML characters early.
        let _ = escape_xml_text(formula)?;
        Ok((XlsxCellWriteKind::Formula, formula.to_string()))
    } else if is_finite_ascii_number(raw) {
        Ok((XlsxCellWriteKind::Number, raw.to_string()))
    } else {
        let _ = escape_xml_text(raw)?;
        Ok((XlsxCellWriteKind::Text, raw.to_string()))
    }
}

/// Build the replacement `<c ...>...</c>` element, preserving style and other
/// harmless attributes while updating `r`, `t`, and child value elements.
fn render_cell_xml(
    prefix: &str,
    canonical_ref: &str,
    preserved_attrs: &[(String, String)],
    kind: XlsxCellWriteKind,
    payload: &str,
) -> Result<String, XlsxWriteError> {
    let mut xml = String::new();
    xml.push('<');
    xml.push_str(prefix);
    xml.push_str("c r=\"");
    xml.push_str(canonical_ref);
    xml.push('"');
    for (name, value) in preserved_attrs {
        xml.push(' ');
        xml.push_str(name);
        xml.push_str("=\"");
        xml.push_str(&escape_xml_attr(value)?);
        xml.push('"');
    }
    if kind == XlsxCellWriteKind::Text {
        xml.push_str(" t=\"inlineStr\"");
    }
    xml.push('>');
    match kind {
        XlsxCellWriteKind::Formula => {
            xml.push('<');
            xml.push_str(prefix);
            xml.push_str("f>");
            xml.push_str(&escape_xml_text(payload)?);
            xml.push_str("</");
            xml.push_str(prefix);
            xml.push_str("f>");
        }
        XlsxCellWriteKind::Number => {
            xml.push('<');
            xml.push_str(prefix);
            xml.push_str("v>");
            xml.push_str(payload);
            xml.push_str("</");
            xml.push_str(prefix);
            xml.push_str("v>");
        }
        XlsxCellWriteKind::Text => {
            xml.push('<');
            xml.push_str(prefix);
            xml.push_str("is><");
            xml.push_str(prefix);
            xml.push_str("t xml:space=\"preserve\">");
            xml.push_str(&escape_xml_text(payload)?);
            xml.push_str("</");
            xml.push_str(prefix);
            xml.push_str("t></");
            xml.push_str(prefix);
            xml.push_str("is>");
        }
    }
    xml.push_str("</");
    xml.push_str(prefix);
    xml.push_str("c>");
    Ok(xml)
}

/// Build a clean self-closing `<c r="REF".../>` element with `t` and child
/// value/formula/inline-string elements stripped while preserving `s="..."` and
/// other harmless attributes.
fn render_cleared_cell_xml(
    prefix: &str,
    canonical_ref: &str,
    preserved_attrs: &[(String, String)],
) -> Result<String, XlsxWriteError> {
    let mut xml = String::new();
    xml.push('<');
    xml.push_str(prefix);
    xml.push_str("c r=\"");
    xml.push_str(canonical_ref);
    xml.push('"');
    for (name, value) in preserved_attrs {
        xml.push(' ');
        xml.push_str(name);
        xml.push_str("=\"");
        xml.push_str(&escape_xml_attr(value)?);
        xml.push('"');
    }
    xml.push_str("/>");
    Ok(xml)
}

/// Clear a single `<c>` element inside `<sheetData>` using byte-span splicing,
/// stripping `<f>`, `<v>`, `<is>`, and `t="..."` while preserving style `s="..."`.
///
/// Returns `Ok(None)` when the cell is already absent or already a clean empty
/// self-closing `<c r="REF".../>` element.
fn clear_worksheet_cell(
    xml: &str,
    target_row: usize,
    target_col: usize,
    canonical_ref: &str,
) -> Result<Option<String>, XlsxWriteError> {
    let mut reader = Reader::from_str(xml);

    let mut found_sheet_data = false;
    let mut in_sheet_data = false;
    let mut depth_in_sheet_data = 0usize;

    let mut current_row_is_target = false;
    let mut in_target_cell = false;
    let mut target_cell_depth = 0usize;
    let mut target_cell_start = 0usize;
    let mut target_cell_attrs: Vec<(String, String)> = Vec::new();
    let mut target_cell_prefix = String::new();

    let mut edit: Option<(usize, usize, String)> = None;

    loop {
        let ev_start = (reader.buffer_position() as usize).min(xml.len());
        let event = reader
            .read_event()
            .map_err(|e| XlsxWriteError::Xml(e.to_string()))?;
        let ev_end = (reader.buffer_position() as usize).min(xml.len());

        match event {
            Event::Eof => break,
            Event::Empty(ref e) => {
                let qname = e.name();
                let lname = local_name(qname.as_ref());
                if !in_sheet_data && lname == "sheetData" {
                    found_sheet_data = true;
                    break;
                } else if in_sheet_data
                    && depth_in_sheet_data == 1
                    && current_row_is_target
                    && lname == "c"
                {
                    if let Some(r_attr) = attr_value_local(e, "r") {
                        if let Some((_, c_col)) = parse_cell_ref(&r_attr) {
                            if c_col == target_col {
                                let prefix = element_prefix(e.name().as_ref());
                                let attrs = collect_preserved_cell_attrs(e);
                                let cleared =
                                    render_cleared_cell_xml(&prefix, canonical_ref, &attrs)?;
                                if xml[ev_start..ev_end] == cleared {
                                    return Ok(None);
                                }
                                edit = Some((ev_start, ev_end, cleared));
                                break;
                            }
                        }
                    }
                }
            }
            Event::Start(ref e) => {
                let qname = e.name();
                let lname = local_name(qname.as_ref());
                if !in_sheet_data {
                    if lname == "sheetData" {
                        found_sheet_data = true;
                        in_sheet_data = true;
                        depth_in_sheet_data = 0;
                    }
                } else if in_target_cell {
                    target_cell_depth += 1;
                } else if depth_in_sheet_data == 0 && lname == "row" {
                    let row_num = attr_value_local(e, "r").and_then(|v| v.parse::<usize>().ok());
                    current_row_is_target = row_num == Some(target_row);
                    depth_in_sheet_data += 1;
                } else if depth_in_sheet_data == 1 && current_row_is_target && lname == "c" {
                    if let Some(r_attr) = attr_value_local(e, "r") {
                        if let Some((_, c_col)) = parse_cell_ref(&r_attr) {
                            if c_col == target_col {
                                in_target_cell = true;
                                target_cell_depth = 0;
                                target_cell_start = ev_start;
                                target_cell_prefix = element_prefix(e.name().as_ref());
                                target_cell_attrs = collect_preserved_cell_attrs(e);
                                continue;
                            }
                        }
                    }
                    depth_in_sheet_data += 1;
                } else {
                    depth_in_sheet_data += 1;
                }
            }
            Event::End(ref e) => {
                let qname = e.name();
                let lname = local_name(qname.as_ref());
                if !in_sheet_data {
                    continue;
                }
                if in_target_cell {
                    if target_cell_depth == 0 && lname == "c" {
                        let cleared = render_cleared_cell_xml(
                            &target_cell_prefix,
                            canonical_ref,
                            &target_cell_attrs,
                        )?;
                        edit = Some((target_cell_start, ev_end, cleared));
                        break;
                    } else {
                        target_cell_depth = target_cell_depth.saturating_sub(1);
                    }
                } else if depth_in_sheet_data == 0 && lname == "sheetData" {
                    break;
                } else if depth_in_sheet_data == 1 && lname == "row" {
                    current_row_is_target = false;
                    depth_in_sheet_data -= 1;
                } else {
                    depth_in_sheet_data = depth_in_sheet_data.saturating_sub(1);
                }
            }
            _ => {}
        }
    }

    if !found_sheet_data {
        return Err(XlsxWriteError::InvalidWorkbook(
            "worksheet XML is missing <sheetData>".into(),
        ));
    }
    let Some((start, end, replacement)) = edit else {
        return Ok(None);
    };
    let mut out = String::with_capacity(xml.len() - (end - start) + replacement.len());
    out.push_str(&xml[..start]);
    out.push_str(&replacement);
    out.push_str(&xml[end..]);
    Ok(Some(out))
}

fn collect_preserved_cell_attrs(e: &BytesStart<'_>) -> Vec<(String, String)> {
    let mut attrs = Vec::new();
    for attr in e.attributes().flatten() {
        let local = local_name(attr.key.as_ref());
        if local == "r" || local == "t" {
            continue;
        }
        let raw_key = attr.key.as_ref().to_string();
        if let Ok(val) = attr.normalized_value(XmlVersion::Implicit1_0) {
            attrs.push((raw_key, val.into_owned()));
        }
    }
    attrs
}

/// Replace or insert a single `<c>` element in sorted row/column order using
/// exact byte-span splicing so all other worksheet bytes remain untouched.
fn rewrite_worksheet_cell(
    xml: &str,
    target_row: usize,
    target_col: usize,
    canonical_ref: &str,
    kind: XlsxCellWriteKind,
    payload: &str,
) -> Result<String, XlsxWriteError> {
    let mut reader = Reader::from_str(xml);

    let mut found_sheet_data = false;
    let mut in_sheet_data = false;
    let mut sheet_prefix = String::new();
    let mut depth_in_sheet_data = 0usize;

    let mut current_row_num: Option<usize> = None;
    let mut current_row_is_target = false;
    let mut current_row_prefix = String::new();
    let mut in_target_cell = false;
    let mut target_cell_depth = 0usize;
    let mut target_cell_start = 0usize;
    let mut target_cell_attrs: Vec<(String, String)> = Vec::new();
    let mut target_cell_prefix = String::new();

    // Byte edit to apply: (start, end, replacement).
    let mut edit: Option<(usize, usize, String)> = None;
    let mut row_insert_pos: Option<usize> = None;
    let mut cell_insert_pos: Option<usize> = None;

    loop {
        let ev_start = (reader.buffer_position() as usize).min(xml.len());
        let event = reader
            .read_event()
            .map_err(|e| XlsxWriteError::Xml(e.to_string()))?;
        let ev_end = (reader.buffer_position() as usize).min(xml.len());

        match event {
            Event::Eof => break,
            Event::Empty(ref e) => {
                let qname = e.name();
                let lname = local_name(qname.as_ref());
                if !in_sheet_data && lname == "sheetData" {
                    found_sheet_data = true;
                    let prefix = element_prefix(e.name().as_ref());
                    let cell_xml = render_cell_xml(&prefix, canonical_ref, &[], kind, payload)?;
                    let row_xml = format!(
                        "<{prefix}row r=\"{target_row}\">{cell_xml}</{prefix}row></{prefix}sheetData>"
                    );
                    let tag = &xml[ev_start..ev_end];
                    let slash_offset = tag.rfind("/>").ok_or_else(|| {
                        XlsxWriteError::Xml("malformed self-closing <sheetData/>".into())
                    })?;
                    let replace_start = ev_start + slash_offset;
                    edit = Some((replace_start, ev_end, format!(">{row_xml}")));
                    break;
                } else if in_sheet_data && depth_in_sheet_data == 0 && lname == "row" {
                    let row_num = attr_value_local(e, "r").and_then(|v| v.parse::<usize>().ok());
                    if row_num == Some(target_row) {
                        let prefix = element_prefix(e.name().as_ref());
                        let cell_xml = render_cell_xml(&prefix, canonical_ref, &[], kind, payload)?;
                        let tag = &xml[ev_start..ev_end];
                        let slash_offset = tag.rfind("/>").ok_or_else(|| {
                            XlsxWriteError::Xml("malformed self-closing <row/>".into())
                        })?;
                        let replace_start = ev_start + slash_offset;
                        edit = Some((replace_start, ev_end, format!(">{cell_xml}</{prefix}row>")));
                        break;
                    } else if let Some(r) = row_num {
                        if r > target_row && row_insert_pos.is_none() {
                            row_insert_pos = Some(ev_start);
                        }
                    }
                } else if in_sheet_data
                    && depth_in_sheet_data == 1
                    && current_row_is_target
                    && lname == "c"
                {
                    if let Some(r_attr) = attr_value_local(e, "r") {
                        if let Some((_, c_col)) = parse_cell_ref(&r_attr) {
                            if c_col == target_col {
                                let prefix = element_prefix(e.name().as_ref());
                                let attrs = collect_preserved_cell_attrs(e);
                                let cell_xml =
                                    render_cell_xml(&prefix, canonical_ref, &attrs, kind, payload)?;
                                edit = Some((ev_start, ev_end, cell_xml));
                                break;
                            } else if c_col > target_col && cell_insert_pos.is_none() {
                                cell_insert_pos = Some(ev_start);
                            }
                        }
                    }
                }
            }
            Event::Start(ref e) => {
                let qname = e.name();
                let lname = local_name(qname.as_ref());
                if !in_sheet_data {
                    if lname == "sheetData" {
                        found_sheet_data = true;
                        in_sheet_data = true;
                        sheet_prefix = element_prefix(e.name().as_ref());
                        depth_in_sheet_data = 0;
                    }
                } else if in_target_cell {
                    target_cell_depth += 1;
                } else if depth_in_sheet_data == 0 && lname == "row" {
                    let row_num = attr_value_local(e, "r").and_then(|v| v.parse::<usize>().ok());
                    if let Some(r) = row_num {
                        if r > target_row && row_insert_pos.is_none() {
                            row_insert_pos = Some(ev_start);
                        }
                    }
                    current_row_num = row_num;
                    current_row_is_target = row_num == Some(target_row);
                    current_row_prefix = element_prefix(e.name().as_ref());
                    depth_in_sheet_data += 1;
                } else if depth_in_sheet_data == 1 && current_row_is_target && lname == "c" {
                    if let Some(r_attr) = attr_value_local(e, "r") {
                        if let Some((_, c_col)) = parse_cell_ref(&r_attr) {
                            if c_col == target_col {
                                in_target_cell = true;
                                target_cell_depth = 0;
                                target_cell_start = ev_start;
                                target_cell_prefix = element_prefix(e.name().as_ref());
                                target_cell_attrs = collect_preserved_cell_attrs(e);
                                continue;
                            } else if c_col > target_col && cell_insert_pos.is_none() {
                                cell_insert_pos = Some(ev_start);
                            }
                        }
                    }
                    depth_in_sheet_data += 1;
                } else {
                    depth_in_sheet_data += 1;
                }
            }
            Event::End(ref e) => {
                let qname = e.name();
                let lname = local_name(qname.as_ref());
                if !in_sheet_data {
                    continue;
                }
                if in_target_cell {
                    if target_cell_depth == 0 && lname == "c" {
                        let cell_xml = render_cell_xml(
                            &target_cell_prefix,
                            canonical_ref,
                            &target_cell_attrs,
                            kind,
                            payload,
                        )?;
                        edit = Some((target_cell_start, ev_end, cell_xml));
                        break;
                    } else {
                        target_cell_depth = target_cell_depth.saturating_sub(1);
                    }
                } else if depth_in_sheet_data == 0 && lname == "sheetData" {
                    if edit.is_none() {
                        let pos = row_insert_pos.unwrap_or(ev_start);
                        let cell_xml =
                            render_cell_xml(&sheet_prefix, canonical_ref, &[], kind, payload)?;
                        let row_xml = format!(
                            "<{sheet_prefix}row r=\"{target_row}\">{cell_xml}</{sheet_prefix}row>"
                        );
                        edit = Some((pos, pos, row_xml));
                    }
                    break;
                } else if depth_in_sheet_data == 1 && lname == "row" {
                    if current_row_is_target && edit.is_none() {
                        let pos = cell_insert_pos.unwrap_or(ev_start);
                        let cell_xml = render_cell_xml(
                            &current_row_prefix,
                            canonical_ref,
                            &[],
                            kind,
                            payload,
                        )?;
                        edit = Some((pos, pos, cell_xml));
                        break;
                    }
                    let _ = current_row_num.take();
                    current_row_is_target = false;
                    current_row_prefix.clear();
                    depth_in_sheet_data -= 1;
                } else {
                    depth_in_sheet_data = depth_in_sheet_data.saturating_sub(1);
                }
            }
            _ => {}
        }
    }

    if !found_sheet_data {
        return Err(XlsxWriteError::InvalidWorkbook(
            "worksheet XML is missing <sheetData>".into(),
        ));
    }
    let (start, end, replacement) = edit.ok_or_else(|| {
        XlsxWriteError::InvalidWorkbook("could not locate insertion point in <sheetData>".into())
    })?;
    let mut out = String::with_capacity(xml.len() - (end - start) + replacement.len());
    out.push_str(&xml[..start]);
    out.push_str(&replacement);
    out.push_str(&xml[end..]);
    Ok(out)
}

/// Ensure `<calcPr ... fullCalcOnLoad="1"/>` is set in `xl/workbook.xml`.
fn ensure_full_calc_on_load(xml: &str) -> Result<String, XlsxWriteError> {
    let mut reader = Reader::from_str(xml);
    let mut depth = 0usize;
    let mut workbook_prefix = String::new();
    let mut workbook_end_start: Option<usize> = None;
    let mut calc_pr_edit: Option<(usize, usize, String)> = None;
    let mut found_calc_pr = false;

    loop {
        let ev_start = (reader.buffer_position() as usize).min(xml.len());
        let event = reader
            .read_event()
            .map_err(|e| XlsxWriteError::Xml(e.to_string()))?;
        let ev_end = (reader.buffer_position() as usize).min(xml.len());

        match event {
            Event::Eof => break,
            Event::Empty(ref e) => {
                let qname = e.name();
                let lname = local_name(qname.as_ref());
                if depth == 0 && lname == "workbook" {
                    let prefix = element_prefix(e.name().as_ref());
                    let tag = &xml[ev_start..ev_end];
                    let slash = tag
                        .rfind("/>")
                        .ok_or_else(|| XlsxWriteError::Xml("malformed <workbook/>".into()))?;
                    let replace_start = ev_start + slash;
                    calc_pr_edit = Some((
                        replace_start,
                        ev_end,
                        format!("><{prefix}calcPr fullCalcOnLoad=\"1\"/></{prefix}workbook>"),
                    ));
                    found_calc_pr = true;
                    break;
                } else if depth == 1 && lname == "calcPr" {
                    found_calc_pr = true;
                    if let Some(patched) = patch_calc_pr_tag(&xml[ev_start..ev_end], e)? {
                        calc_pr_edit = Some((ev_start, ev_end, patched));
                    }
                    break;
                }
            }
            Event::Start(ref e) => {
                let qname = e.name();
                let lname = local_name(qname.as_ref());
                if depth == 0 && lname == "workbook" {
                    workbook_prefix = element_prefix(e.name().as_ref());
                } else if depth == 1 && lname == "calcPr" {
                    found_calc_pr = true;
                    if let Some(patched) = patch_calc_pr_tag(&xml[ev_start..ev_end], e)? {
                        calc_pr_edit = Some((ev_start, ev_end, patched));
                    }
                    break;
                }
                depth += 1;
            }
            Event::End(ref e) => {
                depth = depth.saturating_sub(1);
                if depth == 0 && local_name(e.name().as_ref()) == "workbook" {
                    workbook_end_start = Some(ev_start);
                    break;
                }
            }
            _ => {}
        }
    }

    if let Some((start, end, replacement)) = calc_pr_edit {
        let mut out = String::with_capacity(xml.len() - (end - start) + replacement.len());
        out.push_str(&xml[..start]);
        out.push_str(&replacement);
        out.push_str(&xml[end..]);
        return Ok(out);
    }

    if found_calc_pr {
        // Already had fullCalcOnLoad="1" (or "true").
        return Ok(xml.to_string());
    }

    let insert_at = workbook_end_start.ok_or_else(|| {
        XlsxWriteError::InvalidWorkbook("xl/workbook.xml is missing </workbook>".into())
    })?;
    let snippet = format!("<{workbook_prefix}calcPr fullCalcOnLoad=\"1\"/>");
    let mut out = String::with_capacity(xml.len() + snippet.len());
    out.push_str(&xml[..insert_at]);
    out.push_str(&snippet);
    out.push_str(&xml[insert_at..]);
    Ok(out)
}

/// Patch a `<calcPr ...>` opening or self-closing tag so `fullCalcOnLoad="1"`.
/// Returns `Ok(None)` when it is already `"1"` or `"true"`.
fn patch_calc_pr_tag(
    tag_slice: &str,
    e: &BytesStart<'_>,
) -> Result<Option<String>, XlsxWriteError> {
    if let Some(existing) = attr_value_local(e, "fullCalcOnLoad") {
        if existing == "1" || existing.eq_ignore_ascii_case("true") {
            return Ok(None);
        }
        // Rewrite the attribute cleanly by reconstructing the tag with preserved attrs.
        let qname = e.name();
        let name = qname.as_ref();
        let is_empty = tag_slice.trim_end().ends_with("/>");
        let mut out = format!("<{name}");
        for attr in e.attributes().flatten() {
            let key = attr.key.as_ref();
            if local_name(key) == "fullCalcOnLoad" {
                out.push_str(&format!(" {key}=\"1\""));
            } else {
                let val = attr
                    .normalized_value(XmlVersion::Implicit1_0)
                    .map_err(|err| XlsxWriteError::Xml(err.to_string()))?;
                out.push_str(&format!(" {key}=\"{}\"", escape_xml_attr(&val)?));
            }
        }
        out.push_str(if is_empty { "/>" } else { ">" });
        return Ok(Some(out));
    }

    let trimmed = tag_slice.trim_end();
    if let Some(idx) = trimmed.rfind("/>") {
        let mut out = String::with_capacity(tag_slice.len() + 20);
        out.push_str(&tag_slice[..idx]);
        out.push_str(" fullCalcOnLoad=\"1\"");
        out.push_str(&tag_slice[idx..]);
        Ok(Some(out))
    } else if let Some(idx) = trimmed.rfind('>') {
        let mut out = String::with_capacity(tag_slice.len() + 20);
        out.push_str(&tag_slice[..idx]);
        out.push_str(" fullCalcOnLoad=\"1\"");
        out.push_str(&tag_slice[idx..]);
        Ok(Some(out))
    } else {
        Err(XlsxWriteError::Xml("malformed <calcPr> tag".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_xlsx(tag: &str, sheet1: &str) -> (PathBuf, PathBuf) {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "diffspan-xlsx-clear-{tag}-{}-{stamp}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        let path = dir.join("book.xlsx");

        let content_types = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/><Override PartName="/xl/worksheets/sheet2.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/></Types>"#;
        let root_rels = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>"#;
        let workbook = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Ledger" sheetId="1" r:id="rId1"/><sheet name="Notes" sheetId="2" r:id="rId2"/></sheets></workbook>"#;
        let workbook_rels = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/></Relationships>"#;
        let sheet2 = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>Untouched</t></is></c></row></sheetData></worksheet>"#;

        let mut writer = ZipWriter::new(Cursor::new(Vec::<u8>::new()));
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        for (name, body) in [
            ("[Content_Types].xml", content_types),
            ("_rels/.rels", root_rels),
            ("xl/workbook.xml", workbook),
            ("xl/_rels/workbook.xml.rels", workbook_rels),
            ("xl/worksheets/sheet1.xml", sheet1),
            ("xl/worksheets/sheet2.xml", sheet2),
        ] {
            writer.start_file(name, opts).expect("start zip entry");
            writer.write_all(body.as_bytes()).expect("write zip entry");
        }
        let bytes = writer.finish().expect("finish zip").into_inner();
        fs::write(&path, bytes).expect("write fixture xlsx");
        (dir, path)
    }

    fn read_entry_text(path: &Path, member: &str) -> String {
        let bytes = fs::read(path).expect("read xlsx");
        let mut archive = ZipArchive::new(Cursor::new(bytes.as_slice())).expect("open zip");
        let mut entry = archive.by_name(member).expect("find member");
        let mut out = String::new();
        entry.read_to_string(&mut out).expect("read member utf8");
        out
    }

    #[test]
    fn clear_xlsx_cell_in_place_removes_value_and_formula_without_empty_inlinestr() {
        let sheet1 = concat!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>"#,
            r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">"#,
            r#"<sheetData>"#,
            r#"<row r="1">"#,
            r#"<c r="A1" t="s"><v>0</v></c>"#,
            r#"<c r="B1" s="4" t="inlineStr"><is><t xml:space="preserve">old text</t></is></c>"#,
            r#"</row>"#,
            r#"<row r="14">"#,
            r#"<c r="B14"><v>42</v></c>"#,
            r#"<c r="C14" s="7" t="n"><f>SUM(B2:B10)</f><v>999</v></c>"#,
            r#"</row>"#,
            r#"</sheetData></worksheet>"#,
        );
        let (dir, path) = make_temp_xlsx("value-formula", sheet1);
        let sheet2_before = read_entry_text(&path, "xl/worksheets/sheet2.xml");

        clear_xlsx_cell_in_place(&path, "Ledger", "c14").expect("clear formula cell");
        clear_xlsx_cell_in_place(&path, "Ledger", "B1").expect("clear inlineStr cell");
        clear_xlsx_cell_in_place(&path, "Ledger", "B14").expect("clear numeric cell");
        clear_xlsx_cell_in_place(&path, "Ledger", "A1").expect("clear shared string cell");

        let updated = read_entry_text(&path, "xl/worksheets/sheet1.xml");
        assert!(
            updated.contains(r#"<c r="C14" s="7"/>"#),
            "formula cell must keep style and drop f/v/t: {updated}"
        );
        assert!(
            updated.contains(r#"<c r="B1" s="4"/>"#),
            "inlineStr cell must keep style and drop is/t: {updated}"
        );
        assert!(
            updated.contains(r#"<c r="B14"/>"#),
            "numeric cell must become clean empty cell: {updated}"
        );
        assert!(
            updated.contains(r#"<c r="A1"/>"#),
            "shared string cell must drop t=\"s\" and v: {updated}"
        );
        assert!(
            !updated.contains("<f>")
                && !updated.contains("<v>")
                && !updated.contains("<is>")
                && !updated.contains("inlineStr")
                && !updated.contains("<t></t>"),
            "cleared cells must never retain f/v/is or emit empty inlineStr: {updated}"
        );
        assert_eq!(
            read_entry_text(&path, "xl/worksheets/sheet2.xml"),
            sheet2_before,
            "sibling sheet must remain untouched"
        );

        let before_absent = fs::read(&path).expect("read before absent clear");
        clear_xlsx_cell_in_place(&path, "Ledger", "Z99").expect("clear absent cell is no-op");
        let after_absent = fs::read(&path).expect("read after absent clear");
        assert_eq!(
            before_absent, after_absent,
            "clearing an already-absent cell must not rewrite the archive"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
