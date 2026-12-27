//! Unified workbook/CSV table projection and formula, cache, and date-system comparison.
//!
//! Projects XLSX sheets and RFC 4180 CSV tables into a unified [`SheetProjection`],
//! then compares two projections cell-by-cell to classify formula, cached-result,
//! date-epoch, hidden-sheet, and merged-layout equivalence.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::xlsx::{format_cell_ref, CellValue, Sheet};
use diff_core::compound_csv::{
    compare_compound_csv, CollectionSemantics, ColumnPolicy, ColumnType,
};

/// Excel date epoch system used to interpret numeric serial dates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DateEpochSystem {
    /// Windows Excel default: serial 1 == 1900-01-01, with a phantom 1900-02-29 at serial 60.
    Epoch1900,
    /// Mac Excel default: serial 0 == 1904-01-01 (+1462 days relative to the 1900 system).
    Epoch1904,
}

/// Where a projected cell value came from, preserving format-specific provenance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CellOrigin {
    /// A raw CSV field located at a 1-based row/column with its exact text.
    Csv {
        /// 1-based row index within the CSV document.
        row: usize,
        /// 1-based column index within the CSV document.
        col: usize,
        /// Exact raw field text, including leading zeroes.
        raw_text: String,
    },
    /// A cell inside an XLSX sheet, with formula, cached result, and layout metadata.
    Sheet {
        /// Name of the sheet the cell lives in.
        sheet_name: String,
        /// A1-style cell reference.
        reference: String,
        /// Whether the owning sheet is hidden.
        hidden_sheet: bool,
        /// Whether the cell lies inside a merged range.
        merged: bool,
        /// Exact formula text, if the cell holds a formula.
        formula: Option<String>,
        /// Cached result stored in the file, if any.
        cached_value: Option<String>,
        /// Formatted display value from the sheet renderer.
        display_value: Option<String>,
    },
}

/// Sheet-level metadata that CSV cannot represent: visibility, merges, and date epoch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SheetMeta {
    /// Sheet name (may override the raw sheet name for reporting).
    pub name: String,
    /// Whether the sheet is hidden in the workbook.
    pub hidden: bool,
    /// Merged ranges as 1-based inclusive `(r1, c1, r2, c2)` tuples.
    pub merged_ranges: Vec<(usize, usize, usize, usize)>,
    /// Date epoch used by this sheet's numeric serial dates.
    pub date_system: DateEpochSystem,
}

/// One projected table row keyed by its key-column values joined with `US` (0x1F).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnifiedRow {
    /// Row key: key-column values joined with the 0x1F unit-separator character.
    pub key: String,
    /// Header name to display value (None for empty cells).
    pub cells: BTreeMap<String, Option<String>>,
    /// Header name to provenance record for every non-empty source cell.
    pub origins: BTreeMap<String, CellOrigin>,
}

/// A table projected from either an XLSX sheet or a CSV document, in a unified shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SheetProjection {
    /// Logical sheet/table name.
    pub sheet_name: String,
    /// Column headers in source order; duplicates are rejected, never guessed by position.
    pub headers: Vec<String>,
    /// Whether the source sheet is hidden (always false for CSV).
    pub hidden: bool,
    /// Date epoch used to normalize serial dates (CSV rows are already text).
    pub date_system: DateEpochSystem,
    /// Data rows below the header row, in source order.
    pub rows: Vec<UnifiedRow>,
}

/// Errors produced while projecting a sheet or CSV table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProjectionError {
    /// The header row repeats a name; column position guessing is not performed.
    DuplicateHeaders {
        /// Sheet name reported in the error.
        sheet: String,
        /// Each duplicated header name, in order of first repetition.
        duplicates: Vec<String>,
    },
    /// A requested key column does not exist among the headers.
    MissingKeyColumn(String),
    /// The CSV document violates RFC 4180 structure or is empty.
    InvalidCsv(String),
}

/// Classification of a cell-level difference between two projections.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FormulaDiffKind {
    /// Different formula text producing the same displayed/cached result.
    SameResultDifferentFormula,
    /// Identical formula text but different cached results (stale cache).
    SameFormulaDifferentCache,
    /// A formula cell with no cached result on at least one side.
    MissingCachedResult,
    /// Displayed/cached values differ with no formula involved (or differing formulas, differing results).
    ValueMismatch,
    /// Sheet visibility changed between the two sides.
    HiddenSheetChanged,
    /// A cell is merged on one side and not on the other.
    MergedCellLayoutChanged,
    /// A formula references external workbooks, web services, or macros; evaluation is refused.
    ExternalLinkOrMacroBlocked,
    /// Formula/sheet metadata differs across formats even though display values match.
    FormatUnrepresentable,
}

/// A single classified difference between two projections.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SheetRuleCellDiff {
    /// Key of the differing row (empty for sheet-level diffs such as hidden state).
    pub key: String,
    /// Column header of the differing cell (empty for sheet-level diffs).
    pub column: String,
    /// Why the two sides differ.
    pub kind: FormulaDiffKind,
    /// Provenance on the left side, if any.
    pub left_origin: Option<CellOrigin>,
    /// Provenance on the right side, if any.
    pub right_origin: Option<CellOrigin>,
    /// Human-readable explanation of the difference.
    pub detail: String,
}

/// Result of comparing two sheet projections across formats.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrossFormatReport {
    /// True only when both the compound-CSV baseline and all cell rules agree.
    pub equivalent: bool,
    /// True when no provenance/format metadata was unrepresentable across the two sides.
    pub format_parity: bool,
    /// Notes describing metadata that one format could not carry.
    pub unrepresentable_notes: Vec<String>,
    /// All classified cell- and sheet-level differences.
    pub diffs: Vec<SheetRuleCellDiff>,
}

/// Separator used to join key-column values into a [`UnifiedRow::key`].
const KEY_SEP: char = '\u{1f}';

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * ((m + 9) % 12) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i128) -> Option<(i64, u32, u32)> {
    let z = z.checked_add(719_468)?;
    let era = if z >= 0 { z } else { z - 146_099 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = if m <= 2 { y + 1 } else { y };
    // ISO `YYYY-MM-DD` output only supports four-digit years; reject
    // extreme serials instead of emitting a nonsense year or overflowing.
    if !(1..=9999).contains(&year) {
        return None;
    }
    Some((year as i64, m, d))
}

/// Convert an Excel serial date to ISO `YYYY-MM-DD` under the given epoch.
///
/// Non-finite or negative serials, and serials whose calendar year falls
/// outside `0001..=9999`, return `None` rather than overflowing or panicking.
pub fn serial_to_iso(serial: f64, epoch: DateEpochSystem) -> Option<String> {
    if !serial.is_finite() || serial < 0.0 {
        return None;
    }
    let floored = serial.floor();
    // Guard before the float-to-integer cast: Rust saturates out-of-range
    // floats to `i64::MIN`/`i64::MAX`, which would produce a bogus date.
    if !floored.is_finite() || floored > 1.0e12 {
        return None;
    }
    let s = floored as i64;
    let days: i128 = match epoch {
        DateEpochSystem::Epoch1900 => {
            if s == 60 {
                return Some("1900-02-29".to_string());
            }
            let base = days_from_civil(1900, 1, 1) as i128;
            if s <= 59 {
                base + s as i128 - 1
            } else {
                base + s as i128 - 2
            }
        }
        DateEpochSystem::Epoch1904 => days_from_civil(1904, 1, 1) as i128 + s as i128,
    };
    let (y, m, d) = civil_from_days(days)?;
    Some(format!("{y:04}-{m:02}-{d:02}"))
}

fn value_text(v: &CellValue) -> Option<String> {
    match v {
        CellValue::SharedString { value, .. } | CellValue::InlineStr { value } => {
            Some(value.clone())
        }
        CellValue::Number { raw, number } => {
            if raw.is_empty() {
                Some(format!("{}", *number as i64))
            } else {
                Some(raw.clone())
            }
        }
        CellValue::Bool { value } => Some(value.to_string()),
        CellValue::Error { code } => Some(code.clone()),
        CellValue::Formula { cached_value, .. } => cached_value.as_deref().and_then(value_text),
        CellValue::Empty => None,
    }
}

fn is_date_token(token: &str) -> bool {
    matches!(token, "date" | "dates" | "datetime")
}

fn is_date_column(header: &str) -> bool {
    if header.contains("日期") {
        return true;
    }
    let mut token = String::new();
    let mut prev_lower_or_digit = false;
    for ch in header.chars() {
        if !ch.is_alphanumeric() {
            if is_date_token(&token) {
                return true;
            }
            token.clear();
            prev_lower_or_digit = false;
            continue;
        }
        // Split camelCase boundaries: `createdDate` -> `created`, `date`.
        if ch.is_uppercase() && prev_lower_or_digit && !token.is_empty() {
            if is_date_token(&token) {
                return true;
            }
            token.clear();
        }
        for lower in ch.to_lowercase() {
            token.push(lower);
        }
        prev_lower_or_digit = ch.is_lowercase() || ch.is_ascii_digit();
    }
    is_date_token(&token)
}

/// Parse RFC 4180 CSV text into records using the `csv` crate.
///
/// An optional leading UTF-8 BOM (`U+FEFF`) is stripped so BOM-prefixed files
/// do not pollute the first header name. Quoted multiline fields, doubled
/// quotes, CRLF/LF terminators, and ragged rows are handled by `csv`.
fn parse_csv(text: &str) -> Result<Vec<Vec<String>>, ProjectionError> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut reader = csv::ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .from_reader(text.as_bytes());
    let mut out = Vec::new();
    for record in reader.records() {
        let record = record.map_err(|e| ProjectionError::InvalidCsv(e.to_string()))?;
        out.push(record.iter().map(str::to_string).collect());
    }
    Ok(out)
}

fn csv_field(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

fn render_csv(p: &SheetProjection) -> String {
    let mut out = String::new();
    let mut head: Vec<String> = p.headers.iter().map(|h| csv_field(h)).collect();
    out.push_str(&std::mem::take(&mut head).join(","));
    out.push('\n');
    for row in &p.rows {
        let line: Vec<String> = p
            .headers
            .iter()
            .map(|h| csv_field(row.cells.get(h).and_then(|v| v.as_deref()).unwrap_or("")))
            .collect();
        out.push_str(&line.join(","));
        out.push('\n');
    }
    out
}

/// Render a projected sheet as canonical CSV text for compound rule evaluation.
pub fn render_projection_csv(p: &SheetProjection) -> String {
    render_csv(p)
}

fn validate_headers(name: &str, headers: &[String]) -> Result<(), ProjectionError> {
    let mut seen = BTreeSet::new();
    let mut duplicates = Vec::new();
    for h in headers {
        if !seen.insert(h.clone()) && !duplicates.contains(h) {
            duplicates.push(h.clone());
        }
    }
    if !duplicates.is_empty() {
        return Err(ProjectionError::DuplicateHeaders {
            sheet: name.to_string(),
            duplicates,
        });
    }
    Ok(())
}

fn validate_keys(headers: &[String], key_columns: &[String]) -> Result<(), ProjectionError> {
    for k in key_columns {
        if !headers.iter().any(|h| h == k) {
            return Err(ProjectionError::MissingKeyColumn(k.clone()));
        }
    }
    Ok(())
}

fn key_from_cells(cells: &BTreeMap<String, Option<String>>, key_columns: &[String]) -> String {
    key_columns
        .iter()
        .map(|k| cells.get(k).and_then(|v| v.as_deref()).unwrap_or(""))
        .collect::<Vec<_>>()
        .join(&KEY_SEP.to_string())
}

/// Project an RFC 4180 CSV document into a [`SheetProjection`].
///
/// Quoted multiline fields, escaped quotes, reordered columns, and leading zeroes
/// are preserved exactly; duplicate headers and unknown key columns are rejected.
pub fn project_csv_table(
    csv_text: &str,
    name: &str,
    key_columns: &[String],
) -> Result<SheetProjection, ProjectionError> {
    let grid = parse_csv(csv_text)?;
    let Some(first) = grid.first() else {
        return Err(ProjectionError::InvalidCsv(
            "missing header row".to_string(),
        ));
    };
    let headers = first.clone();
    validate_headers(name, &headers)?;
    validate_keys(&headers, key_columns)?;
    let mut rows = Vec::new();
    for (i, rec) in grid.iter().skip(1).enumerate() {
        let mut cells = BTreeMap::new();
        let mut origins = BTreeMap::new();
        for (j, text) in rec.iter().enumerate() {
            let Some(h) = headers.get(j) else { continue };
            // Normalize empty CSV fields to `None`, matching absent/empty
            // XLSX cells so identical-looking tables do not report false
            // value mismatches across formats.
            let normalized = if text.is_empty() {
                None
            } else {
                Some(text.clone())
            };
            cells.insert(h.clone(), normalized);
            origins.insert(
                h.clone(),
                CellOrigin::Csv {
                    row: i + 2,
                    col: j + 1,
                    raw_text: text.clone(),
                },
            );
        }
        let key = key_columns
            .iter()
            .map(|k| {
                headers
                    .iter()
                    .position(|h| h == k)
                    .and_then(|j| rec.get(j))
                    .cloned()
                    .unwrap_or_default()
            })
            .collect::<Vec<_>>()
            .join(&KEY_SEP.to_string());
        rows.push(UnifiedRow {
            key,
            cells,
            origins,
        });
    }
    Ok(SheetProjection {
        sheet_name: name.to_string(),
        headers,
        hidden: false,
        date_system: DateEpochSystem::Epoch1900,
        rows,
    })
}

/// Project an XLSX sheet into a [`SheetProjection`].
///
/// Builds a 2D grid by `cell.row`/`cell.col`, rejects duplicate headers instead of
/// guessing by position, propagates merged-range marks onto covered cells, extracts
/// exact formula/cached/display values, and normalizes numeric serial dates under
/// the sheet's epoch into ISO `YYYY-MM-DD`.
pub fn project_workbook_sheet(
    sheet: &Sheet,
    meta: Option<&SheetMeta>,
    key_columns: &[String],
) -> Result<SheetProjection, ProjectionError> {
    let name = meta
        .map(|m| m.name.clone())
        .unwrap_or_else(|| sheet.name.clone());
    let (hidden, merged, epoch) = match meta {
        Some(m) => (m.hidden, m.merged_ranges.clone(), m.date_system),
        None => (false, Vec::new(), DateEpochSystem::Epoch1900),
    };
    let header_row = sheet.cells.iter().map(|c| c.row).min().unwrap_or(1);
    let max_col = sheet.cells.iter().map(|c| c.col).max().unwrap_or(0);
    let mut headers = Vec::with_capacity(max_col);
    let mut seen = BTreeSet::new();
    let mut duplicates = Vec::new();
    for c in 1..=max_col {
        let text = sheet
            .cells
            .iter()
            .find(|cell| cell.row == header_row && cell.col == c)
            .and_then(|cell| value_text(&cell.value))
            .unwrap_or_else(|| format!("col{c}"));
        headers.push(text.clone());
        if !seen.insert(text.clone()) && !duplicates.contains(&text) {
            duplicates.push(text.clone());
        }
    }
    if !duplicates.is_empty() {
        return Err(ProjectionError::DuplicateHeaders {
            sheet: name.clone(),
            duplicates,
        });
    }
    validate_keys(&headers, key_columns)?;
    let mut merged_marks: BTreeSet<(usize, usize)> = BTreeSet::new();
    for (r1, c1, r2, c2) in &merged {
        for r in *r1..=*r2 {
            for c in *c1..=*c2 {
                merged_marks.insert((r, c));
            }
        }
    }
    let mut by_row: BTreeMap<usize, UnifiedRow> = BTreeMap::new();
    for cell in &sheet.cells {
        if cell.row <= header_row {
            continue;
        }
        let Some(h) = headers.get(cell.col - 1) else {
            continue;
        };
        let entry = by_row.entry(cell.row).or_insert_with(|| UnifiedRow {
            key: String::new(),
            cells: BTreeMap::new(),
            origins: BTreeMap::new(),
        });
        let text = match (&cell.value, is_date_column(h)) {
            (CellValue::Number { raw, number }, true) => {
                let num = raw.parse::<f64>().unwrap_or(*number);
                serial_to_iso(num, epoch)
            }
            _ => value_text(&cell.value),
        };
        let (formula, cached) = match &cell.value {
            CellValue::Formula {
                formula,
                cached_value,
            } => (
                Some(formula.clone()),
                cached_value.as_deref().and_then(value_text),
            ),
            _ => (None, None),
        };
        entry.cells.insert(h.clone(), text);
        entry.origins.insert(
            h.clone(),
            CellOrigin::Sheet {
                sheet_name: name.clone(),
                reference: format_cell_ref(cell.row, cell.col),
                hidden_sheet: hidden,
                merged: merged_marks.contains(&(cell.row, cell.col)),
                formula,
                cached_value: cached,
                display_value: cell.display_value(),
            },
        );
    }
    let mut rows: Vec<UnifiedRow> = by_row
        .into_values()
        .filter(|r| !r.cells.is_empty())
        .collect();
    for row in &mut rows {
        row.key = key_from_cells(&row.cells, key_columns);
    }
    Ok(SheetProjection {
        sheet_name: name,
        headers,
        hidden,
        date_system: epoch,
        rows,
    })
}

fn formula_of(o: &CellOrigin) -> Option<&str> {
    match o {
        CellOrigin::Sheet { formula, .. } => formula.as_deref(),
        CellOrigin::Csv { .. } => None,
    }
}

fn cached_of(o: &CellOrigin) -> Option<&str> {
    match o {
        CellOrigin::Sheet { cached_value, .. } => cached_value.as_deref(),
        CellOrigin::Csv { .. } => None,
    }
}

fn merged_of(o: &CellOrigin) -> bool {
    matches!(o, CellOrigin::Sheet { merged: true, .. })
}

fn formula_blocked(f: &str) -> bool {
    let u = f.to_uppercase();
    if u.contains("WEBSERVICE")
        || u.contains("SQL.REQUEST")
        || u.contains("CALL(")
        || u.contains("MACRO")
        || u.contains("RUN(")
    {
        return true;
    }
    has_external_workbook_reference(f)
}

/// Detect external workbook references outside double-quoted string literals.
///
/// Both quoted identifiers (`'[book.xlsx]Sheet1'!A1`) and unquoted links
/// (`[book.xlsx]Sheet1!A1`, `SUM([other.xlsx]Sheet1!A1:A5)`) are refused.
/// String literals such as `="a[b]"` and local structured references such as
/// `Table1[Amount]` are deliberately not treated as external links.
fn has_external_workbook_reference(f: &str) -> bool {
    let chars: Vec<char> = f.chars().collect();
    let mut i = 0usize;
    let mut in_string = false;
    while i < chars.len() {
        let ch = chars[i];
        if in_string {
            if ch == '"' {
                if i + 1 < chars.len() && chars[i + 1] == '"' {
                    i += 2;
                    continue;
                }
                in_string = false;
            }
            i += 1;
            continue;
        }
        match ch {
            '"' => {
                in_string = true;
                i += 1;
            }
            '\'' => {
                // Quoted sheet/workbook identifier; `''` escapes a quote.
                i += 1;
                let mut saw_bracket = false;
                while i < chars.len() {
                    let q = chars[i];
                    if q == '[' || q == ']' {
                        saw_bracket = true;
                    }
                    if q == '\'' {
                        if i + 1 < chars.len() && chars[i + 1] == '\'' {
                            i += 2;
                            continue;
                        }
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                if saw_bracket {
                    return true;
                }
            }
            '[' => {
                let Some(rel) = chars[i + 1..].iter().position(|&c| c == ']') else {
                    i += 1;
                    continue;
                };
                let close = i + 1 + rel;
                let content: String = chars[i + 1..close].iter().collect();
                let lower = content.to_ascii_lowercase();
                if lower.contains(".xls")
                    || lower.contains(".xlsx")
                    || lower.contains(".xlsm")
                    || lower.contains('/')
                    || lower.contains('\\')
                {
                    return true;
                }
                // `[book]Sheet1!A1`: bracket reference followed by a sheet
                // name then `!` is an external workbook reference.
                let mut k = close + 1;
                while k < chars.len() {
                    let c = chars[k];
                    if c == '!' {
                        return true;
                    }
                    if c.is_alphanumeric() || matches!(c, '_' | '.' | '$') {
                        k += 1;
                    } else {
                        break;
                    }
                }
                i = close + 1;
            }
            _ => i += 1,
        }
    }
    false
}

fn cell_diff(
    key: &str,
    column: &str,
    kind: FormulaDiffKind,
    lo: Option<&CellOrigin>,
    ro: Option<&CellOrigin>,
    detail: String,
) -> SheetRuleCellDiff {
    SheetRuleCellDiff {
        key: key.to_string(),
        column: column.to_string(),
        kind,
        left_origin: lo.cloned(),
        right_origin: ro.cloned(),
        detail,
    }
}

/// Evaluate two cell values under one compound column policy.
///
/// `ColumnType::Ignored` never reports a mismatch unless the column is also a
/// compound key. Non-text policies delegate to [`compare_compound_csv`] so
/// decimal, tolerance, unit, bool, and timestamp semantics stay exact and
/// identical to the compound-CSV engine.
fn values_match_with_policy(
    column: &str,
    key_columns: &[String],
    col_policies: &[ColumnPolicy],
    left: Option<&str>,
    right: Option<&str>,
) -> bool {
    let Some(policy) = col_policies.iter().find(|p| p.name == column) else {
        return left == right;
    };
    if policy.col_type == ColumnType::Ignored {
        if policy.is_key || key_columns.iter().any(|k| k == column) {
            return false;
        }
        return true;
    }
    if policy.col_type == ColumnType::Text {
        return left == right;
    }
    let mut key_name = String::from("__diffspan_sheet_key__");
    while key_name == column {
        key_name.push('_');
    }
    let left_csv = format!(
        "{key},{col}\n1,{value}\n",
        key = csv_field(&key_name),
        col = csv_field(column),
        value = csv_field(left.unwrap_or(""))
    );
    let right_csv = format!(
        "{key},{col}\n1,{value}\n",
        key = csv_field(&key_name),
        col = csv_field(column),
        value = csv_field(right.unwrap_or(""))
    );
    let policies = [
        ColumnPolicy {
            name: key_name.clone(),
            col_type: ColumnType::Text,
            is_key: true,
            tolerance: None,
            unit: None,
        },
        policy.clone(),
    ];
    let keys = [key_name];
    match compare_compound_csv(
        &left_csv,
        &right_csv,
        &keys,
        &policies,
        CollectionSemantics::Set,
    ) {
        Ok(report) => {
            report.complete
                && report.errors.is_empty()
                && report.ambiguous_keys.is_empty()
                && report
                    .column_diffs
                    .iter()
                    .all(|d| d.within_tolerance == Some(true))
        }
        Err(_) => false,
    }
}

/// Compare two projections cell-by-cell, delegating shared column/tolerance rules to
/// [`compare_compound_csv`], and classifying formula, cache, epoch, hidden, and merge
/// differences. Formulas referencing external workbooks (`'[book.xlsx]'`), `WEBSERVICE`,
/// or macros are refused outright: `equivalent` is false without evaluating anything.
pub fn compare_sheet_projections(
    left: &SheetProjection,
    right: &SheetProjection,
    key_columns: &[String],
    col_policies: &[ColumnPolicy],
) -> CrossFormatReport {
    let mut diffs: Vec<SheetRuleCellDiff> = Vec::new();
    let mut notes: Vec<String> = Vec::new();
    for (side, p) in [("left", left), ("right", right)] {
        for row in &p.rows {
            for (col, origin) in &row.origins {
                if let Some(f) = formula_of(origin) {
                    if formula_blocked(f) {
                        diffs.push(cell_diff(
                            &row.key,
                            col,
                            FormulaDiffKind::ExternalLinkOrMacroBlocked,
                            Some(origin),
                            None,
                            format!("{side} side: blocked formula {f} is never evaluated"),
                        ));
                    }
                }
            }
        }
    }
    if !diffs.is_empty() {
        return CrossFormatReport {
            equivalent: false,
            format_parity: true,
            unrepresentable_notes: notes,
            diffs,
        };
    }
    let left_csv = render_csv(left);
    let right_csv = render_csv(right);
    let compound = compare_compound_csv(
        &left_csv,
        &right_csv,
        key_columns,
        col_policies,
        diff_core::compound_csv::CollectionSemantics::Set,
    );
    if left.hidden != right.hidden {
        diffs.push(cell_diff(
            "",
            "",
            FormulaDiffKind::HiddenSheetChanged,
            None,
            None,
            format!(
                "hidden state changed: left={} right={}",
                left.hidden, right.hidden
            ),
        ));
    }
    let lrows: BTreeMap<&str, &UnifiedRow> =
        left.rows.iter().map(|r| (r.key.as_str(), r)).collect();
    let rrows: BTreeMap<&str, &UnifiedRow> =
        right.rows.iter().map(|r| (r.key.as_str(), r)).collect();
    let mut keys: Vec<&str> = lrows.keys().chain(rrows.keys()).copied().collect();
    keys.sort_unstable();
    keys.dedup();
    let mut cols: Vec<String> = left.headers.clone();
    for h in &right.headers {
        if !cols.contains(h) {
            cols.push(h.clone());
        }
    }
    for key in keys {
        let (lo, ro) = (lrows.get(key), rrows.get(key));
        match (lo, ro) {
            (None, _) => diffs.push(cell_diff(
                key,
                "",
                FormulaDiffKind::ValueMismatch,
                None,
                None,
                "row present on right side only".to_string(),
            )),
            (_, None) => diffs.push(cell_diff(
                key,
                "",
                FormulaDiffKind::ValueMismatch,
                None,
                None,
                "row present on left side only".to_string(),
            )),
            (Some(lr), Some(rr)) => {
                for col in &cols {
                    let lo = lr.origins.get(col);
                    let ro = rr.origins.get(col);
                    let ldisp = lr.cells.get(col).cloned().flatten();
                    let rdisp = rr.cells.get(col).cloned().flatten();
                    let (lf, rf) = (
                        lo.cloned().and_then(|o| formula_of(&o).map(str::to_owned)),
                        ro.cloned().and_then(|o| formula_of(&o).map(str::to_owned)),
                    );
                    let val_eq = ldisp == rdisp;
                    let values_match = val_eq
                        || values_match_with_policy(
                            col,
                            key_columns,
                            col_policies,
                            ldisp.as_deref(),
                            rdisp.as_deref(),
                        );
                    if lf.is_some() || rf.is_some() {
                        let (lcache, rcache) = (
                            lo.cloned().and_then(|o| cached_of(&o).map(str::to_owned)),
                            ro.cloned().and_then(|o| cached_of(&o).map(str::to_owned)),
                        );
                        let formula_eq = match (&lf, &rf) {
                            (Some(a), Some(b)) => a == b,
                            _ => false,
                        };
                        if formula_eq {
                            if lcache.is_none() || rcache.is_none() {
                                diffs.push(cell_diff(
                                    key,
                                    col,
                                    FormulaDiffKind::MissingCachedResult,
                                    lo,
                                    ro,
                                    "formula cell lacks a cached result".to_string(),
                                ));
                            } else if lcache != rcache {
                                diffs.push(cell_diff(
                                    key,
                                    col,
                                    FormulaDiffKind::SameFormulaDifferentCache,
                                    lo,
                                    ro,
                                    format!(
                                        "identical formula but cached {lcache:?} vs {rcache:?}"
                                    ),
                                ));
                            }
                        } else if lf.is_some() && rf.is_some() {
                            if val_eq {
                                diffs.push(cell_diff(
                                    key,
                                    col,
                                    FormulaDiffKind::SameResultDifferentFormula,
                                    lo,
                                    ro,
                                    "same displayed result from different formulas".to_string(),
                                ));
                            } else if !values_match {
                                diffs.push(cell_diff(
                                    key,
                                    col,
                                    FormulaDiffKind::ValueMismatch,
                                    lo,
                                    ro,
                                    format!("formulas and results differ: {ldisp:?} vs {rdisp:?}"),
                                ));
                            }
                        } else {
                            if val_eq {
                                notes.push(format!("cell {col} (key {key}): formula metadata exists on one side only"));
                                diffs.push(cell_diff(key, col, FormulaDiffKind::FormatUnrepresentable, lo, ro,
                                    "display values match but formula metadata is unrepresentable in the other format".to_string()));
                            } else if !values_match {
                                diffs.push(cell_diff(
                                    key,
                                    col,
                                    FormulaDiffKind::ValueMismatch,
                                    lo,
                                    ro,
                                    format!("values differ: {ldisp:?} vs {rdisp:?}"),
                                ));
                            }
                        }
                    } else if !val_eq && !values_match {
                        diffs.push(cell_diff(
                            key,
                            col,
                            FormulaDiffKind::ValueMismatch,
                            lo,
                            ro,
                            format!("values differ: {ldisp:?} vs {rdisp:?}"),
                        ));
                    }
                    let merged_l = lo.map(merged_of).unwrap_or(false);
                    let merged_r = ro.map(merged_of).unwrap_or(false);
                    if merged_l != merged_r {
                        diffs.push(cell_diff(
                            key,
                            col,
                            FormulaDiffKind::MergedCellLayoutChanged,
                            lo,
                            ro,
                            format!("merged flag changed: {merged_l} vs {merged_r}"),
                        ));
                    }
                }
            }
        }
    }
    let format_parity = !diffs
        .iter()
        .any(|d| d.kind == FormulaDiffKind::FormatUnrepresentable);
    CrossFormatReport {
        equivalent: diffs.is_empty() && compound.map(|c| c.equivalent).unwrap_or(false),
        format_parity,
        unrepresentable_notes: notes,
        diffs,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sheet_rules::DateEpochSystem::{Epoch1900, Epoch1904};
    use crate::xlsx::{Cell, Sheet, SheetOrigin};

    fn s(v: &str) -> String {
        v.to_string()
    }

    fn keys(cols: &[&str]) -> Vec<String> {
        cols.iter().map(|c| s(c)).collect()
    }

    fn cell(row: usize, col: usize, v: CellValue) -> Cell {
        Cell {
            row,
            col,
            value: v,
            type_code: String::new(),
            style_id: None,
            reference: format_cell_ref(row, col),
        }
    }

    fn sheet_of(cells: Vec<Cell>) -> Sheet {
        Sheet {
            name: s("Data"),
            sheet_id: Some(0),
            position: 0,
            cells,
            dimension: Some(s("A1:C3")),
            origin: Some(SheetOrigin { row: 1, col: 1 }),
        }
    }

    fn str_cell(row: usize, col: usize, v: &str) -> Cell {
        cell(
            row,
            col,
            CellValue::SharedString {
                index: 0,
                value: s(v),
            },
        )
    }

    fn num_cell(row: usize, col: usize, raw: &str, n: f64) -> Cell {
        cell(
            row,
            col,
            CellValue::Number {
                raw: s(raw),
                number: n,
            },
        )
    }

    fn formula_cell(row: usize, col: usize, f: &str, cache: Option<&str>) -> Cell {
        let cached = cache.map(|c| {
            Box::new(CellValue::Number {
                raw: s(c),
                number: c.parse().unwrap(),
            })
        });
        cell(
            row,
            col,
            CellValue::Formula {
                formula: s(f),
                cached_value: cached,
            },
        )
    }

    #[allow(dead_code)]
    fn _keep_formula_helper(row: usize, col: usize, f: &str) -> Cell {
        formula_cell(row, col, f, None)
    }

    fn projection(kv: &[(&str, &[(&str, &str)])]) -> SheetProjection {
        let mut headers = vec![s("k")];
        if let Some((_, first_cells)) = kv.first() {
            headers.extend(first_cells.iter().map(|(h, _)| s(h)));
        }
        let mut rows = Vec::new();
        for (k, cells) in kv {
            let mut map = BTreeMap::new();
            map.insert(s("k"), Some(s(k)));
            for (h, v) in *cells {
                map.insert(s(h), Some(s(v)));
            }
            let mut origins = BTreeMap::new();
            origins.insert(
                s("k"),
                CellOrigin::Csv {
                    row: 2,
                    col: 1,
                    raw_text: s(k),
                },
            );
            for (h, _) in *cells {
                origins.insert(
                    s(h),
                    CellOrigin::Sheet {
                        sheet_name: s("T"),
                        reference: s("A1"),
                        hidden_sheet: false,
                        merged: false,
                        formula: None,
                        cached_value: None,
                        display_value: None,
                    },
                );
            }
            rows.push(UnifiedRow {
                key: s(k),
                cells: map,
                origins,
            });
        }
        SheetProjection {
            sheet_name: s("T"),
            headers,
            hidden: false,
            date_system: DateEpochSystem::Epoch1900,
            rows,
        }
    }

    #[test]
    fn v161_csv_reordered_columns_multiline_quoted_and_leading_zeroes() {
        let a = project_csv_table(
            "id,note,code\nb1,\"line1\nline2\",0042\n",
            "A",
            &keys(&["id"]),
        )
        .unwrap();
        let b = project_csv_table(
            "code,id,note\n0042,b1,\"line1\nline2\"\n",
            "B",
            &keys(&["id"]),
        )
        .unwrap();
        assert_eq!(a.rows[0].cells["note"].as_deref(), Some("line1\nline2"));
        assert_eq!(a.rows[0].cells["code"].as_deref(), Some("0042"));
        assert_eq!(a.rows[0].cells, b.rows[0].cells);
        assert_eq!(a.rows[0].key, b.rows[0].key);
        match &a.rows[0].origins["code"] {
            CellOrigin::Csv { raw_text, .. } => assert_eq!(raw_text, "0042"),
            _ => panic!("expected csv origin"),
        }
    }

    #[test]
    fn r2215_csv_crlf_doubled_quotes_and_utf8_bom_headers() {
        let p = project_csv_table(
            "\u{feff}id,note,tag\r\nb1,\"say \"\"hi\"\"\r\nline2\",x\r\nb2,plain,\r\n",
            "BOM",
            &keys(&["id"]),
        )
        .unwrap();
        assert_eq!(p.headers, vec![s("id"), s("note"), s("tag")]);
        assert_eq!(p.rows.len(), 2);
        assert_eq!(p.rows[0].key, s("b1"));
        assert_eq!(
            p.rows[0].cells["note"].as_deref(),
            Some("say \"hi\"\r\nline2")
        );
        assert_eq!(p.rows[0].cells["tag"].as_deref(), Some("x"));
        assert_eq!(p.rows[1].key, s("b2"));
        assert_eq!(p.rows[1].cells["note"].as_deref(), Some("plain"));
        // Empty trailing field normalizes to None, matching XLSX absent cells.
        assert_eq!(p.rows[1].cells["tag"].as_deref(), None);
        match &p.rows[0].origins["note"] {
            CellOrigin::Csv { row, col, raw_text } => {
                assert_eq!((*row, *col), (2, 2));
                assert_eq!(raw_text, "say \"hi\"\r\nline2");
            }
            _ => panic!("expected csv origin"),
        }
    }

    #[test]
    fn v161_csv_duplicate_headers_and_missing_key_rejected() {
        let dup = project_csv_table("id,id,x\n1,2,3\n", "A", &keys(&["id"]));
        assert_eq!(
            dup,
            Err(ProjectionError::DuplicateHeaders {
                sheet: s("A"),
                duplicates: vec![s("id")]
            })
        );
        let missing = project_csv_table("id,x\n1,2\n", "A", &keys(&["nope"]));
        assert_eq!(missing, Err(ProjectionError::MissingKeyColumn(s("nope"))));
    }

    #[test]
    fn v161_sheet_hidden_merged_formula_and_epoch_normalization() {
        let cells = vec![
            str_cell(1, 1, "id"),
            str_cell(1, 2, "name"),
            str_cell(1, 3, "date"),
            str_cell(2, 1, "k1"),
            str_cell(2, 2, "0042"),
            num_cell(2, 3, "45000", 45000.0),
        ];
        let sheet = sheet_of(cells);
        let meta = SheetMeta {
            name: s("Data"),
            hidden: true,
            merged_ranges: vec![(2, 1, 2, 2)],
            date_system: DateEpochSystem::Epoch1900,
        };
        let p = project_workbook_sheet(&sheet, Some(&meta), &keys(&["id"])).unwrap();
        assert!(p.hidden);
        assert_eq!(p.rows[0].cells["name"].as_deref(), Some("0042"));
        let iso1900 = serial_to_iso(45000.0, DateEpochSystem::Epoch1900).unwrap();
        assert_eq!(p.rows[0].cells["date"].as_deref(), Some(iso1900.as_str()));
        match &p.rows[0].origins["id"] {
            CellOrigin::Sheet {
                merged, reference, ..
            } => {
                assert!(merged);
                assert!(reference.starts_with('A'));
            }
            _ => panic!("expected sheet origin"),
        }
        match &p.rows[0].origins["name"] {
            CellOrigin::Sheet { merged, .. } => assert!(merged),
            _ => panic!("expected sheet origin"),
        }
        match &p.rows[0].origins["date"] {
            CellOrigin::Sheet {
                formula, merged, ..
            } => {
                assert!(formula.is_none());
                assert!(!merged);
            }
            _ => panic!("expected sheet origin"),
        }
        // formula provenance extraction: exact formula text and cached result
        let fcells = vec![
            str_cell(1, 1, "id"),
            str_cell(1, 2, "calc"),
            str_cell(2, 1, "k1"),
            formula_cell(2, 2, "=SUM(B1:C1)", Some("3")),
        ];
        let fp = project_workbook_sheet(&sheet_of(fcells), None, &keys(&["id"])).unwrap();
        match &fp.rows[0].origins["calc"] {
            CellOrigin::Sheet {
                formula,
                cached_value,
                ..
            } => {
                assert_eq!(formula.as_deref(), Some("=SUM(B1:C1)"));
                assert_eq!(cached_value.as_deref(), Some("3"));
            }
            _ => panic!("expected sheet origin"),
        }
        let dup = project_workbook_sheet(
            &sheet_of(vec![str_cell(1, 1, "id"), str_cell(1, 2, "id")]),
            None,
            &[],
        );
        assert!(matches!(dup, Err(ProjectionError::DuplicateHeaders { .. })));
    }

    #[test]
    fn v162_same_result_different_formula_and_stale_cache() {
        let mut l = projection(&[("k1", &[("total", "3")])]);
        let mut r = projection(&[("k1", &[("total", "3")])]);
        // mark both sides as formula cells with differing formulas, same result
        for row in r.rows.iter_mut() {
            match row.origins.get_mut("total").unwrap() {
                CellOrigin::Sheet {
                    formula,
                    cached_value,
                    ..
                } => {
                    *formula = Some(s("=B2+A2"));
                    *cached_value = Some(s("3"));
                }
                _ => unreachable!(),
            }
        }
        for row in l.rows.iter_mut() {
            match row.origins.get_mut("total").unwrap() {
                CellOrigin::Sheet {
                    formula,
                    cached_value,
                    ..
                } => {
                    *formula = Some(s("=A2+B2"));
                    *cached_value = Some(s("3"));
                }
                _ => unreachable!(),
            }
        }
        let report = compare_sheet_projections(&l, &r, &keys(&["k"]), &[]);
        assert!(!report.equivalent);
        assert_eq!(
            report.diffs[0].kind,
            FormulaDiffKind::SameResultDifferentFormula
        );
    }

    #[test]
    fn v162_same_formula_different_cache_and_missing_cache() {
        let build = |_formula: &str, cache: Option<&str>| -> SheetProjection {
            projection(&[("k1", &[("total", cache.unwrap_or("3"))])])
        };
        let mut l = build("=A1", Some("3"));
        let mut r = build("=A1", Some("4"));
        for (p, f, c) in [(&mut l, "=A1", Some("3")), (&mut r, "=A1", Some("4"))] {
            for row in p.rows.iter_mut() {
                match row.origins.get_mut("total").unwrap() {
                    CellOrigin::Sheet {
                        formula,
                        cached_value,
                        display_value,
                        ..
                    } => {
                        *formula = Some(s(f));
                        *cached_value = c.map(s);
                        *display_value = c.map(s);
                    }
                    _ => unreachable!(),
                }
            }
        }
        let report = compare_sheet_projections(&l, &r, &keys(&["k"]), &[]);
        assert_eq!(
            report.diffs[0].kind,
            FormulaDiffKind::SameFormulaDifferentCache
        );
        // missing cache on the right side
        let mut r2 = build("=A1", None);
        for row in r2.rows.iter_mut() {
            match row.origins.get_mut("total").unwrap() {
                CellOrigin::Sheet {
                    formula,
                    cached_value,
                    ..
                } => {
                    *formula = Some(s("=A1"));
                    *cached_value = None;
                }
                _ => unreachable!(),
            }
        }
        let report2 = compare_sheet_projections(&l, &r2, &keys(&["k"]), &[]);
        assert_eq!(report2.diffs[0].kind, FormulaDiffKind::MissingCachedResult);
    }

    #[test]
    fn v162_epoch_1900_vs_1904_equivalence_and_hidden_change() {
        let s1900 = serial_to_iso(45000.0, DateEpochSystem::Epoch1900).unwrap();
        let s1904 = serial_to_iso(45000.0 - 1462.0, DateEpochSystem::Epoch1904).unwrap();
        assert_eq!(s1900, s1904);
        assert_eq!(
            serial_to_iso(60.0, DateEpochSystem::Epoch1900).as_deref(),
            Some("1900-02-29")
        );
        assert_eq!(
            serial_to_iso(1.0, DateEpochSystem::Epoch1900).as_deref(),
            Some("1900-01-01")
        );
        assert_eq!(
            serial_to_iso(0.0, DateEpochSystem::Epoch1904).as_deref(),
            Some("1904-01-01")
        );
        let mk = |epoch: DateEpochSystem| {
            let cells = vec![
                str_cell(1, 1, "id"),
                str_cell(1, 2, "date"),
                num_cell(2, 1, "k1", 1.0),
                num_cell(
                    2,
                    2,
                    if epoch == DateEpochSystem::Epoch1900 {
                        "45000"
                    } else {
                        "43538"
                    },
                    if epoch == DateEpochSystem::Epoch1900 {
                        45000.0
                    } else {
                        43538.0
                    },
                ),
            ];
            let meta = SheetMeta {
                name: s("Data"),
                hidden: false,
                merged_ranges: vec![],
                date_system: epoch,
            };
            project_workbook_sheet(&sheet_of(cells), Some(&meta), &keys(&["id"])).unwrap()
        };
        let report = compare_sheet_projections(&mk(Epoch1900), &mk(Epoch1904), &keys(&["id"]), &[]);
        assert!(report.equivalent, "{:?}", report.diffs);
        let hidden_meta = SheetMeta {
            name: s("Data"),
            hidden: true,
            merged_ranges: vec![],
            date_system: DateEpochSystem::Epoch1900,
        };
        let cells = vec![str_cell(1, 1, "id"), str_cell(2, 1, "k1")];
        let visible =
            project_workbook_sheet(&sheet_of(cells.clone()), None, &keys(&["id"])).unwrap();
        let hidden =
            project_workbook_sheet(&sheet_of(cells), Some(&hidden_meta), &keys(&["id"])).unwrap();
        let report = compare_sheet_projections(&visible, &hidden, &keys(&["id"]), &[]);
        assert!(report
            .diffs
            .iter()
            .any(|d| d.kind == FormulaDiffKind::HiddenSheetChanged));
    }

    #[test]
    fn v162_external_link_refused_and_cross_format_parity() {
        let plain = projection(&[("k1", &[("total", "3")])]);
        let mut linked = projection(&[("k1", &[("total", "3")])]);
        for row in linked.rows.iter_mut() {
            match row.origins.get_mut("total").unwrap() {
                CellOrigin::Sheet { formula, .. } => {
                    *formula = Some(s("='[budget.xlsx]Sheet1'!A1"))
                }
                _ => unreachable!(),
            }
        }
        let report = compare_sheet_projections(&plain, &linked, &keys(&["k"]), &[]);
        assert!(!report.equivalent);
        assert!(report
            .diffs
            .iter()
            .any(|d| d.kind == FormulaDiffKind::ExternalLinkOrMacroBlocked));
        // XLSX (with formula) vs CSV (plain value): display matches -> unrepresentable metadata
        let mut with_formula = projection(&[("k1", &[("total", "3")])]);
        for row in with_formula.rows.iter_mut() {
            match row.origins.get_mut("total").unwrap() {
                CellOrigin::Sheet {
                    formula,
                    cached_value,
                    ..
                } => {
                    *formula = Some(s("=A1*3"));
                    *cached_value = Some(s("3"));
                }
                _ => unreachable!(),
            }
        }
        let csv_side = projection(&[("k1", &[("total", "3")])]);
        let report = compare_sheet_projections(&with_formula, &csv_side, &keys(&["k"]), &[]);
        assert_eq!(report.diffs[0].kind, FormulaDiffKind::FormatUnrepresentable);
        assert!(!report.format_parity);
        assert!(!report.unrepresentable_notes.is_empty());
        // identical CSV projections on both sides are fully equivalent
        let same = projection(&[("k1", &[("total", "3")])]);
        let report = compare_sheet_projections(&same, &same, &keys(&["k"]), &[]);
        assert!(report.equivalent && report.format_parity);
    }

    #[test]
    fn p0_alg_07_date_header_tokens_and_extreme_serials() {
        assert!(is_date_column("date"));
        assert!(is_date_column("order_date"));
        assert!(is_date_column("createdDate"));
        assert!(is_date_column("日期"));
        for header in ["candidates", "updates", "mandate", "validate"] {
            assert!(
                !is_date_column(header),
                "header `{header}` must not be treated as a date column"
            );
        }
        assert_eq!(serial_to_iso(1e30, Epoch1900), None);
        assert_eq!(serial_to_iso(-1e30, Epoch1900), None);
        assert_eq!(serial_to_iso(f64::MAX, Epoch1904), None);
        assert_eq!(serial_to_iso(f64::NEG_INFINITY, Epoch1900), None);
        assert_eq!(serial_to_iso(f64::NAN, Epoch1900), None);

        let cells = vec![
            str_cell(1, 1, "id"),
            str_cell(1, 2, "candidates"),
            str_cell(1, 3, "updates"),
            str_cell(1, 4, "date"),
            str_cell(2, 1, "k1"),
            num_cell(2, 2, "45000", 45000.0),
            num_cell(2, 3, "1e30", 1e30),
            num_cell(2, 4, "45000", 45000.0),
        ];
        let p = project_workbook_sheet(&sheet_of(cells), None, &keys(&["id"])).unwrap();
        assert_eq!(p.rows[0].cells["candidates"].as_deref(), Some("45000"));
        assert_eq!(p.rows[0].cells["updates"].as_deref(), Some("1e30"));
        assert_eq!(
            p.rows[0].cells["date"].as_deref(),
            Some(serial_to_iso(45000.0, Epoch1900).unwrap().as_str())
        );
    }

    #[test]
    fn p0_alg_07_unquoted_external_links_blocked() {
        assert!(formula_blocked("=[evil.xlsx]Sheet1!A1"));
        assert!(formula_blocked("=SUM([other.xlsx]Sheet1!A1:A5)"));
        assert!(formula_blocked("='[budget.xlsx]Sheet1'!A1"));
        assert!(!formula_blocked("=\"a[b]\""));
        assert!(!formula_blocked("=SUM(A1:A5)"));
        assert!(!formula_blocked("=Table1[Amount]+1"));

        for formula in ["=[evil.xlsx]Sheet1!A1", "=SUM([other.xlsx]Sheet1!A1:A5)"] {
            let plain = projection(&[("k1", &[("total", "3")])]);
            let mut linked = projection(&[("k1", &[("total", "3")])]);
            for row in linked.rows.iter_mut() {
                match row.origins.get_mut("total").unwrap() {
                    CellOrigin::Sheet { formula: f, .. } => *f = Some(s(formula)),
                    _ => unreachable!(),
                }
            }
            let report = compare_sheet_projections(&plain, &linked, &keys(&["k"]), &[]);
            assert!(!report.equivalent);
            assert!(report
                .diffs
                .iter()
                .any(|d| d.kind == FormulaDiffKind::ExternalLinkOrMacroBlocked));
        }
    }

    #[test]
    fn p0_alg_07_empty_csv_normalized_and_compound_policies_respected() {
        use diff_core::compound_csv::ToleranceMode;

        let csv = project_csv_table("id,amount\nk1,\n", "CSV", &keys(&["id"])).unwrap();
        assert_eq!(csv.rows[0].cells["amount"].as_deref(), None);
        let cells = vec![
            str_cell(1, 1, "id"),
            str_cell(1, 2, "amount"),
            str_cell(2, 1, "k1"),
        ];
        let xlsx = project_workbook_sheet(&sheet_of(cells), None, &keys(&["id"])).unwrap();
        let report = compare_sheet_projections(&csv, &xlsx, &keys(&["id"]), &[]);
        assert!(report.equivalent, "{:?}", report.diffs);
        assert!(report.diffs.is_empty());

        let policies = vec![
            ColumnPolicy {
                name: s("k"),
                col_type: ColumnType::Text,
                is_key: true,
                tolerance: None,
                unit: None,
            },
            ColumnPolicy {
                name: s("note"),
                col_type: ColumnType::Ignored,
                is_key: false,
                tolerance: None,
                unit: None,
            },
            ColumnPolicy {
                name: s("amount"),
                col_type: ColumnType::Decimal,
                is_key: false,
                tolerance: Some(ToleranceMode::Absolute(s("0.01"))),
                unit: None,
            },
        ];
        let left = projection(&[("k1", &[("note", "alpha"), ("amount", "1.00")])]);
        let near = projection(&[("k1", &[("note", "beta"), ("amount", "1.005")])]);
        let report = compare_sheet_projections(&left, &near, &keys(&["k"]), &policies);
        assert!(report.equivalent, "{:?}", report.diffs);
        assert!(report.diffs.is_empty(), "{:?}", report.diffs);

        let far = projection(&[("k1", &[("note", "beta"), ("amount", "1.05")])]);
        let report = compare_sheet_projections(&left, &far, &keys(&["k"]), &policies);
        assert!(!report.equivalent);
        assert_eq!(report.diffs.len(), 1, "{:?}", report.diffs);
        assert_eq!(report.diffs[0].column, "amount");
        assert_eq!(report.diffs[0].kind, FormulaDiffKind::ValueMismatch);

        // Exact decimal arithmetic: 9007199254740993 and ...992 both round to
        // the same f64, but must still fail at zero tolerance.
        let exact_policies = vec![
            policies[0].clone(),
            ColumnPolicy {
                name: s("amount"),
                col_type: ColumnType::Decimal,
                is_key: false,
                tolerance: Some(ToleranceMode::Absolute(s("0"))),
                unit: None,
            },
        ];
        let big_left = projection(&[("k1", &[("amount", "9007199254740993")])]);
        let big_right = projection(&[("k1", &[("amount", "9007199254740992")])]);
        let report =
            compare_sheet_projections(&big_left, &big_right, &keys(&["k"]), &exact_policies);
        assert!(!report.equivalent);
        assert!(report
            .diffs
            .iter()
            .any(|d| d.kind == FormulaDiffKind::ValueMismatch && d.column == "amount"));

        // A key column declared Ignored must not silently ignore differences.
        assert!(!values_match_with_policy(
            "k",
            &keys(&["k"]),
            &[ColumnPolicy {
                name: s("k"),
                col_type: ColumnType::Ignored,
                is_key: true,
                tolerance: None,
                unit: None,
            }],
            Some("a"),
            Some("b")
        ));
    }
}
