//! Headless read-only OOXML (.xlsx) workbook reader and cell comparison.
//!
//! This module implements a pure-Rust, read-only `.xlsx` reader using the
//! `zip` crate for container parsing, `quick-xml`-backed [`crate::xml`] for
//! workbook/worksheet parts, and `calamine` for cross-validating standard
//! OOXML packages that carry package relationships (`_rels/.rels`), plus a
//! structural cell comparison engine. All limits are explicit ZIP budget caps
//! ([`XlsxLimits`]) enforced incrementally while streaming decompressed bytes,
//! so hostile archives (zip bombs, oversize entries, huge member counts)
//! terminate with [`XlsxError::BudgetExceeded`] instead of panicking.
//!
//! The reader extracts:
//! - sheet identity (`name`, `sheet_id`) from `xl/workbook.xml`,
//! - worksheet part targets from `xl/_rels/workbook.xml.rels`,
//! - shared strings from `xl/sharedStrings.xml`,
//! - and per-cell data from each `xl/worksheets/sheet*.xml` part, including
//!   exact non-A1 coordinates (`B3` -> `(3, 2)`), cell types (shared strings,
//!   numbers, booleans, inline strings, formulas with cached values, errors),
//!   display values, and the sheet origin range (the top-left cell
//!   coordinate, which is not necessarily `A1`).
//!
//! [`compare_workbooks`] pairs sheets by normalized name regardless of tab
//! order and reports per-cell changes, including the distinction between a
//! value change ([`CellDiffKind::ValueChanged`]) and a formula-only change
//! with an identical cached value ([`CellDiffKind::FormulaOnlyChange`]).
//! When formulas cannot be evaluated (the engine is headless), formula
//! differences that cannot be confirmed equal are reported as
//! [`CellDiffKind::UncoveredFormula`] rather than claimed equivalent.
//!
//! # Examples
//!
//! ```
//! use diff_formats::xlsx::{compare_workbooks, XlsxError, XlsxDiffOptions};
//!
//! let options = XlsxDiffOptions::default();
//! // A valid but empty ZIP container (zero members): parsing stops cleanly
//! // with a structured MissingPart error at the first required workbook
//! // part instead of panicking.
//! let mut empty_zip = [0u8; 22];
//! empty_zip[0..4].copy_from_slice(&0x0605_4b50u32.to_le_bytes());
//! let report = compare_workbooks(&empty_zip, &empty_zip, &options);
//! assert!(matches!(report, Err(XlsxError::MissingPart { .. })));
//! // Real archives require valid OOXML parts; see the unit tests for the
//! // in-memory archive construction helpers.
//! ```

use crate::xml::{self, XmlElement};
use calamine::{Reader, Xlsx};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io::{Cursor, Read};
use zip::CompressionMethod;

/// SpreadsheetML namespace URI (the default namespace of workbook, worksheet
/// and shared string parts).
const NS_SHEET: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
/// Package relationships namespace used by `xl/_rels/workbook.xml.rels`
/// and `_rels/.rels`.
const NS_REL: &str = "http://schemas.openxmlformats.org/package/2006/relationships";
/// Required relationship type for worksheet parts referenced from the
/// workbook part.
const REL_TYPE_WORKSHEET: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet";
/// Required relationship type for the shared strings part.
const REL_TYPE_SHARED_STRINGS: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings";
/// Relationship type selecting the main workbook part from `_rels/.rels`.
const REL_TYPE_OFFICE_DOCUMENT: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument";

// ---------------------------------------------------------------------------
// Cell coordinate helpers
// ---------------------------------------------------------------------------

/// Decode a column reference (letters before the digits) to a 1-based column.
///
/// `A` -> 1, `B` -> 2, `Z` -> 26, `AA` -> 27. Returns `None` for an empty or
/// non-alphabetic column part, or when the column would overflow `usize`.
fn decode_column_letters(letters: &str) -> Option<usize> {
    if letters.is_empty() {
        return None;
    }
    let mut col: usize = 0;
    for ch in letters.bytes() {
        if !ch.is_ascii_alphabetic() {
            return None;
        }
        let digit = if ch.is_ascii_uppercase() {
            (ch - b'A') as usize
        } else {
            (ch - b'a') as usize
        };
        col = col.checked_mul(26)?.checked_add(digit + 1)?;
    }
    Some(col)
}

/// Decode a 1-based cell coordinate `(row, col)` from an A-1 style reference
/// such as `A1`, `B3`, `C12` or `AA100`.
///
/// The returned coordinates are absolute: `B3` is exactly `(3, 2)` and is
/// never shifted relative to the sheet origin. Returns `None` when the
/// reference is empty, malformed, or refers to row 0 (Excel rows start at 1).
///
/// # Examples
///
/// ```
/// use diff_formats::xlsx::parse_cell_ref;
/// assert_eq!(parse_cell_ref("B3"), Some((3, 2)));
/// assert_eq!(parse_cell_ref("AA100"), Some((100, 27)));
/// ```
pub fn parse_cell_ref(reference: &str) -> Option<(usize, usize)> {
    let split = reference
        .find(|c: char| c.is_ascii_digit())
        .filter(|&i| i > 0)?;
    let letters = &reference[..split];
    let digits = &reference[split..];
    if !letters.bytes().all(|b| b.is_ascii_alphabetic())
        || !digits.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let col = decode_column_letters(letters)?;
    let row: usize = digits.parse().ok()?;
    if row == 0 {
        return None;
    }
    Some((row, col))
}

/// Format a 1-based cell coordinate `(row, col)` as an A-1 style reference.
///
/// # Examples
///
/// ```
/// use diff_formats::xlsx::format_cell_ref;
/// assert_eq!(format_cell_ref(3, 2), "B3");
/// ```
pub fn format_cell_ref(row: usize, col: usize) -> String {
    let mut remaining = col;
    let mut letters = Vec::new();
    while remaining > 0 {
        let rem = (remaining - 1) % 26;
        letters.push((b'A' + rem as u8) as char);
        remaining = (remaining - 1) / 26;
    }
    letters.reverse();
    let col_part: String = letters.into_iter().collect();
    format!("{col_part}{row}")
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Which side of the comparison produced the failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XlsxSide {
    /// The `left` archive.
    Left,
    /// The `right` archive.
    Right,
}

impl fmt::Display for XlsxSide {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Left => f.write_str("left"),
            Self::Right => f.write_str("right"),
        }
    }
}

/// Error returned when reading or comparing an `.xlsx` archive fails.
///
/// Every variant is a structured failure; the parser never panics on
/// malformed or hostile input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XlsxError {
    /// A ZIP budget cap was exceeded. The string names the cap that tripped
    /// (for example `max_zip_members` or `max_uncompressed_bytes`).
    BudgetExceeded {
        /// Human-readable name of the exceeded cap.
        cap: String,
        /// The limit that was exceeded, when known.
        limit: Option<usize>,
        /// Which side of the comparison triggered the cap, when known.
        side: Option<XlsxSide>,
    },
    /// The input is not a readable ZIP archive (missing or corrupt `end of
    /// central directory` record, bad local header, truncated data, ...).
    InvalidZip {
        /// Human-readable description of the structural problem.
        message: String,
    },
    /// A ZIP member uses a compression method other than `stored` (0) or
    /// `deflate` (8).
    UnsupportedCompression {
        /// The method number found in the member header.
        method: u16,
    },
    /// A required or referenced ZIP part is missing.
    MissingPart {
        /// ZIP member path of the missing part.
        part: String,
    },
    /// A part is present but its content or relationship metadata is
    /// structurally invalid (bad XML, duplicate sheet names, dangling
    /// relationship target, ...).
    InvalidWorkbook {
        /// Human-readable description of the structural problem.
        message: String,
    },
}

impl fmt::Display for XlsxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BudgetExceeded { cap, limit, side } => {
                write!(f, "zip budget exceeded: {cap}")?;
                if let Some(limit) = limit {
                    write!(f, " (limit {limit})")?;
                }
                if let Some(side) = side {
                    write!(f, " on the {side} archive")?;
                }
                Ok(())
            }
            Self::InvalidZip { message } => write!(f, "invalid zip archive: {message}"),
            Self::UnsupportedCompression { method } => {
                write!(f, "unsupported zip compression method {method}")
            }
            Self::MissingPart { part } => write!(f, "missing zip part: {part}"),
            Self::InvalidWorkbook { message } => write!(f, "invalid workbook: {message}"),
        }
    }
}

impl std::error::Error for XlsxError {}

// ---------------------------------------------------------------------------
// Limits
// ---------------------------------------------------------------------------

/// Explicit ZIP budget caps enforced while reading an `.xlsx` archive.
///
/// Every cap is checked incrementally during decompression; the first cap a
/// hostile archive crosses stops parsing immediately with
/// [`XlsxError::BudgetExceeded`], bounding memory and CPU use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XlsxLimits {
    /// Maximum number of ZIP members (central directory entries) accepted.
    pub max_zip_members: usize,
    /// Maximum total uncompressed size in bytes accepted across all members.
    pub max_uncompressed_bytes: u64,
    /// Maximum uncompressed size in bytes accepted for a single member.
    /// `None` disables the per-member cap (the global cap still applies).
    pub max_member_uncompressed_bytes: Option<u64>,
    /// Maximum uncompressed size in bytes accepted for one worksheet part.
    /// `None` disables the per-worksheet cap (the global cap still applies).
    pub max_sheet_uncompressed_bytes: Option<u64>,
    /// Maximum number of cells accepted per worksheet part.
    pub max_cells_per_sheet: usize,
}

impl Default for XlsxLimits {
    fn default() -> Self {
        Self {
            max_zip_members: 1024,
            max_uncompressed_bytes: 64 * 1024 * 1024,
            max_member_uncompressed_bytes: Some(32 * 1024 * 1024),
            max_sheet_uncompressed_bytes: Some(32 * 1024 * 1024),
            max_cells_per_sheet: 1_000_000,
        }
    }
}

/// Comparison behavior options.
///
/// Formula handling is deliberately conservative: this engine is headless and
/// never evaluates spreadsheet formulas. With
/// [`XlsxDiffOptions::evaluate_formulas`] set to `false` (the default), two
/// formula cells whose cached values are absent or not identical are
/// reported as [`CellDiffKind::UncoveredFormula`]; a formula-only change with
/// identical cached values is reported as [`CellDiffKind::FormulaOnlyChange`].
/// Setting `evaluate_formulas` to `true` does not enable evaluation and has
/// no effect yet; uncovered formulas are still reported rather than silently
/// treated as equal.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct XlsxDiffOptions {
    /// When `false`, formulas whose cached values cannot be proven identical
    /// are reported as [`CellDiffKind::UncoveredFormula`] instead of being
    /// claimed equivalent. Formula evaluation is not implemented; `true`
    /// currently behaves identically to `false`.
    pub evaluate_formulas: bool,
    /// ZIP budget caps applied to both archives.
    pub limits: XlsxLimits,
}

// ---------------------------------------------------------------------------
// Workbook model
// ---------------------------------------------------------------------------

/// The value stored in (or computed for) one worksheet cell.
#[derive(Debug, Clone, PartialEq)]
pub enum CellValue {
    /// Shared string resolved through `xl/sharedStrings.xml`.
    SharedString {
        /// Index of the string in the shared string table.
        index: usize,
        /// Resolved string value.
        value: String,
    },
    /// Numeric value; `raw` is the exact XML text, `number` the parsed value.
    Number {
        /// Exact numeric text as stored in the XML.
        raw: String,
        /// Parsed numeric value.
        number: f64,
    },
    /// Boolean value (`t="b"`); `true` for `1`, `false` for `0`.
    Bool {
        /// Parsed boolean value.
        value: bool,
    },
    /// Inline string (`t="inlineStr"` with an `<is><t>` payload) or a
    /// formula-result string (`t="str"`).
    InlineStr {
        /// Inline string value.
        value: String,
    },
    /// Formula cell: the formula text plus the value cached by the producing
    /// application, when present.
    Formula {
        /// Exact formula text as stored in `<f>`.
        formula: String,
        /// Cached result value, when the producer stored one.
        cached_value: Option<Box<CellValue>>,
    },
    /// Error cell (`t="e"`), for example `#DIV/0!` or `#REF!`.
    Error {
        /// Error code text as stored in the cell.
        code: String,
    },
    /// An empty cell (no `<v>`, no inline string, no formula).
    Empty,
}

impl CellValue {
    /// Render this cell value to its display string when present.
    pub fn display_value(&self) -> Option<String> {
        match self {
            CellValue::SharedString { value, .. } => Some(value.clone()),
            CellValue::InlineStr { value } => Some(value.clone()),
            CellValue::Number { raw, .. } => Some(raw.clone()),
            CellValue::Bool { value } => Some(if *value { "1" } else { "0" }.to_string()),
            CellValue::Error { code } => Some(code.clone()),
            CellValue::Formula { cached_value, .. } => {
                cached_value.as_deref().and_then(CellValue::display_value)
            }
            CellValue::Empty => None,
        }
    }
}

/// A single parsed worksheet cell.
#[derive(Debug, Clone, PartialEq)]
pub struct Cell {
    /// 1-based row index, exactly as encoded in the cell reference.
    pub row: usize,
    /// 1-based column index, exactly as encoded in the cell reference.
    pub col: usize,
    /// Cell value including type.
    pub value: CellValue,
    /// Cell type code from the `t` attribute (`s`, `str`, `inlineStr`, `b`,
    /// `e`, ...); empty when the attribute is absent (default numeric type).
    pub type_code: String,
    /// Exact source style attribute (`s`), kept verbatim.
    pub style_id: Option<String>,
    /// A-1 style rendering of `(row, col)`, for example `B3`.
    pub reference: String,
}

impl Cell {
    /// The display value of the cell as an optional string.
    ///
    /// Shared strings, inline strings and error codes render to their text;
    /// numbers render to their raw stored text; booleans render to `1`/`0`;
    /// formulas render to their cached value when one exists and are `None`
    /// when no cached value was stored; empty cells render to `None`.
    pub fn display_value(&self) -> Option<String> {
        self.value.display_value()
    }
}

/// The top-left origin of a sheet's used cells.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SheetOrigin {
    /// 1-based row of the origin cell.
    pub row: usize,
    /// 1-based column of the origin cell.
    pub col: usize,
}

impl SheetOrigin {
    /// A-1 style rendering of the origin coordinate, for example `B2`.
    pub fn reference(&self) -> String {
        format_cell_ref(self.row, self.col)
    }
}

/// A parsed worksheet with its cells and used-range metadata.
#[derive(Debug, Clone, PartialEq)]
pub struct Sheet {
    /// Sheet name as stored in `xl/workbook.xml`.
    pub name: String,
    /// `sheetId` attribute from `xl/workbook.xml`.
    pub sheet_id: Option<u32>,
    /// Sheet order index within the workbook (0-based, document order).
    pub position: usize,
    /// Cells in document order within the part.
    pub cells: Vec<Cell>,
    /// The `<dimension ref="..."/>` attribute verbatim, when present.
    pub dimension: Option<String>,
    /// Top-left origin of the used range: the minimum `(row, col)` over all
    /// present cells. This is not assumed to be `A1` and is never shifted.
    /// `None` when the sheet has no cells.
    pub origin: Option<SheetOrigin>,
}

/// A fully parsed read-only workbook.
#[derive(Debug, Clone, PartialEq)]
pub struct Workbook {
    /// Sheets in workbook document order.
    pub sheets: Vec<Sheet>,
    /// Shared string table from `xl/sharedStrings.xml`, in table order.
    pub shared_strings: Vec<String>,
    /// ZIP member names present in the archive (diagnostic aid).
    pub member_names: Vec<String>,
}

impl Workbook {
    /// Look up a sheet by exact name.
    pub fn sheet(&self, name: &str) -> Option<&Sheet> {
        self.sheets.iter().find(|s| s.name == name)
    }
}

// ---------------------------------------------------------------------------
// Comparison report
// ---------------------------------------------------------------------------

/// Kind of per-cell difference between two paired sheets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CellDiffKind {
    /// A cell exists only on the left side.
    LeftOnly,
    /// A cell exists only on the right side.
    RightOnly,
    /// The stored/displayed value (or type) changed.
    ValueChanged,
    /// The formula text changed while the cached values stayed identical.
    FormulaOnlyChange,
    /// The formulas (or their cached values) differ in a way this headless
    /// engine cannot confirm as equal; reported instead of claiming
    /// equivalence because formula evaluation is not implemented.
    UncoveredFormula,
}

/// A located per-cell difference between two paired sheets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CellDiff {
    /// Sheet name the cell belongs to.
    pub sheet: String,
    /// 1-based row of the cell.
    pub row: usize,
    /// 1-based column of the cell.
    pub col: usize,
    /// A-1 style rendering of `(row, col)`.
    pub reference: String,
    /// Classification of the difference.
    pub kind: CellDiffKind,
    /// Display value on the left side, when the cell exists there.
    pub left_value: Option<String>,
    /// Display value on the right side, when the cell exists there.
    pub right_value: Option<String>,
    /// Formula text on the left side, when the cell holds a formula there.
    pub left_formula: Option<String>,
    /// Formula text on the right side, when the cell holds a formula there.
    pub right_formula: Option<String>,
}

/// Whether a paired sheet was fully covered by the comparison or left
/// partially uncovered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SheetCoverage {
    /// Every cell of the paired sheets was compared.
    Complete,
    /// At least one cell of the paired sheets could not be conclusively
    /// compared (uncovered formulas).
    Partial,
}

/// Comparison status of a paired sheet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SheetDiffStatus {
    /// The sheet exists on both sides and no difference was found.
    Equivalent,
    /// Differences were found (see the report's `cell_diffs`); the sheet may
    /// additionally carry uncovered formulas (see the report's
    /// `uncovered_formula_sheets`).
    Differs,
    /// The sheet exists only on the left workbook.
    LeftOnly,
    /// The sheet exists only on the right workbook.
    RightOnly,
}

/// The comparison result for one paired sheet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SheetDiff {
    /// Sheet name the pair refers to.
    pub name: String,
    /// `sheetId` from the left workbook, when the sheet exists there.
    pub left_sheet_id: Option<u32>,
    /// `sheetId` from the right workbook, when the sheet exists there.
    pub right_sheet_id: Option<u32>,
    /// Status of the pair.
    pub status: SheetDiffStatus,
    /// Whether every cell of the pair was conclusively compared.
    pub coverage: SheetCoverage,
    /// Index of the sheet within the left workbook, when present.
    pub left_position: Option<usize>,
    /// Index of the sheet within the right workbook, when present.
    pub right_position: Option<usize>,
    /// Origin of the left sheet's used range, when it has cells.
    pub left_origin: Option<SheetOrigin>,
    /// Origin of the right sheet's used range, when it has cells.
    pub right_origin: Option<SheetOrigin>,
}

/// Full comparison report for a pair of workbooks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XlsxDiffReport {
    /// One entry per sheet name present on either side, in deterministic
    /// order (matched sheets first in left workbook order, then left-only
    /// sheets, then right-only sheets).
    pub sheets: Vec<SheetDiff>,
    /// All located cell differences across all sheets, ordered by sheet then
    /// by `(row, col)`.
    pub cell_diffs: Vec<CellDiff>,
    /// `true` only when every sheet is [`SheetDiffStatus::Equivalent`] and
    /// no cell differences exist.
    pub equivalent: bool,
    /// Names of sheets carrying at least one [`CellDiffKind::UncoveredFormula`].
    pub uncovered_formula_sheets: Vec<String>,
}

// ---------------------------------------------------------------------------
// Comparison entry points
// ---------------------------------------------------------------------------

/// Compare two `.xlsx` workbooks structurally.
///
/// Both archives are read under the budget caps in
/// [`XlsxDiffOptions::limits`]; sheets are paired by normalized name so tab
/// order is irrelevant, and cell coordinates are compared exactly (no
/// origin-based shifting).
///
/// # Errors
///
/// Returns [`XlsxError`] for:
/// - malformed or hostile ZIP archives (via [`XlsxError::BudgetExceeded`],
///   [`XlsxError::InvalidZip`], [`XlsxError::UnsupportedCompression`]);
/// - missing or structurally invalid workbook parts
///   ([`XlsxError::MissingPart`], [`XlsxError::InvalidWorkbook`]).
pub fn compare_workbooks(
    left: &[u8],
    right: &[u8],
    opts: &XlsxDiffOptions,
) -> Result<XlsxDiffReport, XlsxError> {
    let left_wb = read_workbook(left, &opts.limits, XlsxSide::Left)?;
    let right_wb = read_workbook(right, &opts.limits, XlsxSide::Right)?;
    Ok(compare_parsed_workbooks(&left_wb, &right_wb))
}

/// Compare two already-parsed workbooks.
///
/// This is the pure comparison half of [`compare_workbooks`]; sheets are
/// paired by normalized name regardless of their order in either workbook.
pub fn compare_parsed_workbooks(left: &Workbook, right: &Workbook) -> XlsxDiffReport {
    let left_names: Vec<String> = left
        .sheets
        .iter()
        .map(|s| normalized_name(&s.name))
        .collect();
    let right_names: Vec<String> = right
        .sheets
        .iter()
        .map(|s| normalized_name(&s.name))
        .collect();

    let mut sheet_diffs: Vec<SheetDiff> = Vec::new();
    let mut cell_diffs: Vec<CellDiff> = Vec::new();

    // Matched and left-only sheets, in left workbook order.
    for (idx, ls) in left.sheets.iter().enumerate() {
        let lname = &left_names[idx];
        let rmatch = right
            .sheets
            .iter()
            .enumerate()
            .find(|(_, rs)| normalized_name(&rs.name) == *lname);
        match rmatch {
            Some((ridx, rs)) => {
                let (cdiffs, has_uncovered) = compare_sheet_pair(ls, rs, &ls.name);
                let is_equiv = cdiffs.is_empty();
                cell_diffs.extend(cdiffs);
                sheet_diffs.push(SheetDiff {
                    name: ls.name.clone(),
                    left_sheet_id: ls.sheet_id,
                    right_sheet_id: rs.sheet_id,
                    status: if is_equiv {
                        SheetDiffStatus::Equivalent
                    } else {
                        SheetDiffStatus::Differs
                    },
                    coverage: if has_uncovered {
                        SheetCoverage::Partial
                    } else {
                        SheetCoverage::Complete
                    },
                    left_position: Some(idx),
                    right_position: Some(ridx),
                    left_origin: ls.origin,
                    right_origin: rs.origin,
                });
            }
            None => {
                // A left-only sheet contributes one difference per cell.
                for cell in &ls.cells {
                    cell_diffs.push(CellDiff {
                        sheet: ls.name.clone(),
                        row: cell.row,
                        col: cell.col,
                        reference: cell.reference.clone(),
                        kind: CellDiffKind::LeftOnly,
                        left_value: cell.display_value(),
                        right_value: None,
                        left_formula: formula_text(cell),
                        right_formula: None,
                    });
                }
                sheet_diffs.push(SheetDiff {
                    name: ls.name.clone(),
                    left_sheet_id: ls.sheet_id,
                    right_sheet_id: None,
                    status: SheetDiffStatus::LeftOnly,
                    coverage: SheetCoverage::Complete,
                    left_position: Some(idx),
                    right_position: None,
                    left_origin: ls.origin,
                    right_origin: None,
                });
            }
        }
    }

    // Right-only sheets, in right workbook order.
    for (ridx, rs) in right.sheets.iter().enumerate() {
        let matched = left
            .sheets
            .iter()
            .any(|ls| normalized_name(&ls.name) == right_names[ridx]);
        if !matched {
            for cell in &rs.cells {
                cell_diffs.push(CellDiff {
                    sheet: rs.name.clone(),
                    row: cell.row,
                    col: cell.col,
                    reference: cell.reference.clone(),
                    kind: CellDiffKind::RightOnly,
                    left_value: None,
                    right_value: cell.display_value(),
                    left_formula: None,
                    right_formula: formula_text(cell),
                });
            }
            sheet_diffs.push(SheetDiff {
                name: rs.name.clone(),
                left_sheet_id: None,
                right_sheet_id: rs.sheet_id,
                status: SheetDiffStatus::RightOnly,
                coverage: SheetCoverage::Complete,
                left_position: None,
                right_position: Some(ridx),
                left_origin: None,
                right_origin: rs.origin,
            });
        }
    }

    let mut uncovered_formula_sheets: Vec<String> = sheet_diffs
        .iter()
        .filter(|sd| sd.coverage == SheetCoverage::Partial)
        .map(|sd| sd.name.clone())
        .collect();
    uncovered_formula_sheets.sort();
    uncovered_formula_sheets.dedup();

    let equivalent = sheet_diffs
        .iter()
        .all(|sd| sd.status == SheetDiffStatus::Equivalent)
        && cell_diffs.is_empty();

    XlsxDiffReport {
        sheets: sheet_diffs,
        cell_diffs,
        equivalent,
        uncovered_formula_sheets,
    }
}

/// Compare one pair of sheets and return located diffs plus whether any
/// uncovered formula was reported.
fn compare_sheet_pair(left: &Sheet, right: &Sheet, sheet_name: &str) -> (Vec<CellDiff>, bool) {
    let mut diffs: Vec<CellDiff> = Vec::new();
    let mut has_uncovered = false;

    let left_cells: HashMap<(usize, usize), &Cell> =
        left.cells.iter().map(|c| ((c.row, c.col), c)).collect();
    let right_cells: HashMap<(usize, usize), &Cell> =
        right.cells.iter().map(|c| ((c.row, c.col), c)).collect();

    let mut coords: Vec<(usize, usize)> = left_cells.keys().copied().collect();
    coords.extend(right_cells.keys().copied());
    coords.sort();
    coords.dedup();

    for (row, col) in coords {
        let lc = left_cells.get(&(row, col)).copied();
        let rc = right_cells.get(&(row, col)).copied();
        let reference = format_cell_ref(row, col);
        let kind = match (lc, rc) {
            (None, Some(_)) => CellDiffKind::RightOnly,
            (Some(_), None) => CellDiffKind::LeftOnly,
            (Some(l), Some(r)) => match classify_cell_change(l, r) {
                Some(kind) => kind,
                None => continue,
            },
            (None, None) => continue,
        };
        if kind == CellDiffKind::UncoveredFormula {
            has_uncovered = true;
        }
        diffs.push(CellDiff {
            sheet: sheet_name.to_string(),
            row,
            col,
            reference,
            kind,
            left_value: lc.and_then(|c| c.display_value()),
            right_value: rc.and_then(|c| c.display_value()),
            left_formula: lc.and_then(formula_text),
            right_formula: rc.and_then(formula_text),
        });
    }

    (diffs, has_uncovered)
}

/// Extract the formula text of a cell, when it holds one.
fn formula_text(cell: &Cell) -> Option<String> {
    match &cell.value {
        CellValue::Formula { formula, .. } => Some(formula.clone()),
        _ => None,
    }
}

/// Cell type codes that all carry textual string payloads.
fn is_str_code(code: &str) -> bool {
    matches!(code, "s" | "inlineStr" | "str")
}

/// Whether two cell type codes describe compatible value kinds.
///
/// `"s"` (shared string), `"inlineStr"` and `"str"` all denote strings, so the
/// same text may be encoded as a shared string on one side and an inline (or
/// formula-result) string on the other. An absent `t` attribute (`""`) is the
/// default numeric type, equivalent to an explicit `"n"`.
fn compatible_type_codes(a: &str, b: &str) -> bool {
    if a == b || (is_str_code(a) && is_str_code(b)) {
        return true;
    }
    let is_numeric = |code: &str| code.is_empty() || code == "n";
    is_numeric(a) && is_numeric(b)
}

/// Extract the textual payload of a string-valued cell, whether it was stored
/// as a shared string (`t="s"`) or an inline/formula-result string.
fn cell_string_text(value: &CellValue) -> Option<&str> {
    match value {
        CellValue::SharedString { value, .. } | CellValue::InlineStr { value } => {
            Some(value.as_str())
        }
        _ => None,
    }
}

/// Compare two cell values for structural equality.
///
/// Shared strings and inline strings compare by their textual payload, so the
/// same text stored through `xl/sharedStrings.xml` on one side and
/// `t="inlineStr"` on the other is equivalent. Numbers compare numerically
/// when both sides parse, otherwise by exact text; all other values compare by
/// structure.
fn cell_value_equal(left: &CellValue, right: &CellValue) -> bool {
    if let (Some(left_text), Some(right_text)) = (cell_string_text(left), cell_string_text(right)) {
        return left_text == right_text;
    }
    match (left, right) {
        (CellValue::Number { raw: a, .. }, CellValue::Number { raw: b, .. }) => {
            match (a.parse::<f64>(), b.parse::<f64>()) {
                (Ok(x), Ok(y)) => x == y,
                _ => a == b,
            }
        }
        (x, y) => x == y,
    }
}

/// Classify the difference between two cells at the same coordinate.
///
/// Returns `None` when the cells are equivalent. Formula handling is
/// conservative: a formula-text change with identical cached values yields
/// [`CellDiffKind::FormulaOnlyChange`]; anything formula-related that cannot
/// be proven equal yields [`CellDiffKind::UncoveredFormula`] rather than
/// claiming equivalence, because this engine never evaluates formulas.
fn classify_cell_change(left: &Cell, right: &Cell) -> Option<CellDiffKind> {
    if !compatible_type_codes(&left.type_code, &right.type_code) {
        return Some(CellDiffKind::ValueChanged);
    }
    let lf = formula_text(left);
    let rf = formula_text(right);
    match (&lf, &rf) {
        (Some(lf), Some(rf)) => {
            // Both cells hold formulas. Equivalence requires cached values
            // that are PRESENT and identical: a headless engine cannot
            // evaluate formulas, so absent or differing caches mean the
            // result cannot be confirmed.
            let caches_equal = match (&left.value, &right.value) {
                (
                    CellValue::Formula {
                        cached_value: Some(left_cached),
                        ..
                    },
                    CellValue::Formula {
                        cached_value: Some(right_cached),
                        ..
                    },
                ) => cell_value_equal(left_cached, right_cached),
                _ => false,
            };
            if caches_equal {
                if lf == rf {
                    None
                } else {
                    // Formula text changed but the cached result did not.
                    Some(CellDiffKind::FormulaOnlyChange)
                }
            } else {
                // Cached values are missing or differ: equality cannot be
                // confirmed headlessly; report rather than claim Equivalent.
                Some(CellDiffKind::UncoveredFormula)
            }
        }
        _ => {
            if cell_values_equal(left, right) {
                None
            } else {
                Some(CellDiffKind::ValueChanged)
            }
        }
    }
}

/// Compare two non-formula cells for structural equality.
fn cell_values_equal(left: &Cell, right: &Cell) -> bool {
    cell_value_equal(&left.value, &right.value)
}

/// Normalize a sheet name for pairing (trim, collapse internal whitespace).
fn normalized_name(name: &str) -> String {
    name.split_whitespace().collect::<Vec<_>>().join(" ")
}

// ---------------------------------------------------------------------------
// ZIP reader (zip crate, budget-bounded)
// ---------------------------------------------------------------------------

/// Running total of uncompressed bytes charged across all members of one
/// archive read, enforcing [`XlsxLimits::max_uncompressed_bytes`] for both
/// stored and deflated entries.
#[derive(Default)]
struct UncompressedBudget {
    total: u64,
}

impl UncompressedBudget {
    /// Charge `bytes` against the archive-wide cumulative budget.
    fn charge(&mut self, bytes: u64, limits: &XlsxLimits, side: XlsxSide) -> Result<(), XlsxError> {
        let next = self.total.checked_add(bytes).ok_or_else(|| {
            budget_exceeded(
                "max_uncompressed_bytes",
                Some(limits.max_uncompressed_bytes as usize),
                side,
            )
        })?;
        if next > limits.max_uncompressed_bytes {
            return Err(budget_exceeded(
                "max_uncompressed_bytes",
                Some(limits.max_uncompressed_bytes as usize),
                side,
            ));
        }
        self.total = next;
        Ok(())
    }
}

/// Construct a budget-exceeded error.
fn budget_exceeded(cap: &str, limit: Option<usize>, side: XlsxSide) -> XlsxError {
    XlsxError::BudgetExceeded {
        cap: cap.to_string(),
        limit,
        side: Some(side),
    }
}

/// Convert a zip crate error into a structured [`XlsxError`].
fn zip_error_to_xlsx<E: fmt::Display>(err: E) -> XlsxError {
    let message = err.to_string();
    let lower = message.to_ascii_lowercase();
    if lower.contains("compression method") || lower.contains("unsupported compression") {
        return XlsxError::UnsupportedCompression { method: 0 };
    }
    XlsxError::InvalidZip { message }
}

/// Best-effort numeric code for a zip compression method.
fn compression_method_code(method: CompressionMethod) -> u16 {
    match method {
        CompressionMethod::Stored => 0,
        CompressionMethod::Deflated => 8,
        other => {
            let dbg = format!("{other:?}");
            if let Some(inner) = dbg
                .strip_prefix("Unsupported(")
                .and_then(|s| s.strip_suffix(')'))
            {
                if let Ok(code) = inner.parse::<u16>() {
                    return code;
                }
            }
            match dbg.as_str() {
                "Deflate64" => 9,
                "Bzip2" => 12,
                "Zstd" => 93,
                "Aes" => 99,
                _ => u16::MAX,
            }
        }
    }
}

/// A `zip::ZipArchive` wrapper that enforces [`XlsxLimits`] on every member
/// read, repeatedly charged against the archive-wide budget.
struct BoundedZip<'a> {
    archive: zip::ZipArchive<Cursor<&'a [u8]>>,
    limits: &'a XlsxLimits,
    side: XlsxSide,
    budget: UncompressedBudget,
    names: Vec<String>,
    read_indices: HashSet<usize>,
}

impl<'a> BoundedZip<'a> {
    /// Open an archive and enforce the member-count cap up front.
    fn open(data: &'a [u8], limits: &'a XlsxLimits, side: XlsxSide) -> Result<Self, XlsxError> {
        let mut archive = zip::ZipArchive::new(Cursor::new(data)).map_err(zip_error_to_xlsx)?;
        let len = archive.len();
        if len > limits.max_zip_members {
            return Err(budget_exceeded(
                "max_zip_members",
                Some(limits.max_zip_members),
                side,
            ));
        }
        let mut names: Vec<String> = Vec::with_capacity(len);
        for index in 0..len {
            let entry = archive.by_index(index).map_err(zip_error_to_xlsx)?;
            names.push(entry.name().map_err(zip_error_to_xlsx)?.into_owned());
        }
        Ok(Self {
            archive,
            limits,
            side,
            budget: UncompressedBudget::default(),
            names,
            read_indices: HashSet::new(),
        })
    }

    /// Find a member index by exact name, with leading-slash tolerance.
    fn find_index(&self, part: &str) -> Option<usize> {
        self.names.iter().position(|name| {
            name == part
                || name.strip_prefix('/') == Some(part)
                || part.strip_prefix('/') == Some(name.as_str())
        })
    }

    /// Read one member while enforcing the member, part, and archive budgets.
    ///
    /// Decompression is bounded with `Read::take`, so forged ZIP headers
    /// cannot make a member produce more bytes than the active caps allow.
    fn read_index(
        &mut self,
        index: usize,
        part_cap: Option<(&'static str, u64)>,
    ) -> Result<Vec<u8>, XlsxError> {
        let limits = self.limits;
        let side = self.side;
        let global_left = limits
            .max_uncompressed_bytes
            .saturating_sub(self.budget.total);
        let mut entry = self.archive.by_index(index).map_err(zip_error_to_xlsx)?;
        let compression = entry.compression();
        match compression {
            CompressionMethod::Stored | CompressionMethod::Deflated => {}
            other => {
                return Err(XlsxError::UnsupportedCompression {
                    method: compression_method_code(other),
                })
            }
        }
        let name = entry.name().map_err(zip_error_to_xlsx)?.into_owned();
        let member_cap = limits.max_member_uncompressed_bytes;
        let part_limit = part_cap.map(|(_, limit)| limit);
        let per_member = match (member_cap, part_limit) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        let read_limit = per_member.map_or(global_left, |p| p.min(limits.max_uncompressed_bytes));
        let read = {
            let mut reader = (&mut entry).take(read_limit.saturating_add(1));
            let mut out: Vec<u8> = Vec::new();
            reader.read_to_end(&mut out).map(|_| out)
        };
        drop(entry);
        let out = read.map_err(|e| {
            let message = format!("failed reading zip member `{name}`: {e}");
            if message.to_ascii_lowercase().contains("compression method") {
                XlsxError::UnsupportedCompression { method: 0 }
            } else {
                XlsxError::InvalidZip { message }
            }
        })?;
        let len = out.len() as u64;
        if len > read_limit {
            if let Some(member_limit) = member_cap {
                let member_is_tightest = match part_limit {
                    Some(p) => member_limit <= p,
                    None => true,
                };
                if member_is_tightest && len > member_limit {
                    return Err(budget_exceeded(
                        "max_member_uncompressed_bytes",
                        Some(member_limit as usize),
                        side,
                    ));
                }
            }
            if let Some((cap_name, part_limit)) = part_cap {
                if len > part_limit {
                    return Err(budget_exceeded(cap_name, Some(part_limit as usize), side));
                }
            }
            if let Some(member_limit) = member_cap {
                if len > member_limit {
                    return Err(budget_exceeded(
                        "max_member_uncompressed_bytes",
                        Some(member_limit as usize),
                        side,
                    ));
                }
            }
            return Err(budget_exceeded(
                "max_uncompressed_bytes",
                Some(limits.max_uncompressed_bytes as usize),
                side,
            ));
        }
        self.budget.charge(len, limits, side)?;
        self.read_indices.insert(index);
        Ok(out)
    }

    /// Read a named member when present, charging it against the budget.
    fn read_optional(
        &mut self,
        part: &str,
        part_cap: Option<(&'static str, u64)>,
    ) -> Result<Option<Vec<u8>>, XlsxError> {
        match self.find_index(part) {
            Some(index) => Ok(Some(self.read_index(index, part_cap)?)),
            None => Ok(None),
        }
    }

    /// Read a required member or return [`XlsxError::MissingPart`].
    fn read_required(
        &mut self,
        part: &str,
        part_cap: Option<(&'static str, u64)>,
    ) -> Result<Vec<u8>, XlsxError> {
        self.read_optional(part, part_cap)?
            .ok_or_else(|| XlsxError::MissingPart {
                part: part.to_string(),
            })
    }

    /// Validate every not-yet-read member under the same budget, so a later
    /// bounded consumer (calamine) cannot decompress past [`XlsxLimits`].
    fn scan_unread_members(&mut self) -> Result<(), XlsxError> {
        let len = self.names.len();
        for index in 0..len {
            if self.read_indices.contains(&index) {
                continue;
            }
            let _ = self.read_index(index, None)?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Workbook reading
// ---------------------------------------------------------------------------

/// Read and parse an `.xlsx` archive into a [`Workbook`].
///
/// ZIP container parsing (via the `zip` crate) and all downstream decoding
/// run inside `catch_unwind`, so malformed or hostile input returns a
/// structured [`XlsxError`] instead of panicking.
pub fn read_workbook(
    data: &[u8],
    limits: &XlsxLimits,
    side: XlsxSide,
) -> Result<Workbook, XlsxError> {
    let parsed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        read_workbook_inner(data, limits, side)
    }));
    match parsed {
        Ok(result) => result,
        Err(_) => Err(XlsxError::InvalidZip {
            message: "zip archive parsing panicked".to_string(),
        }),
    }
}

/// Inner implementation of [`read_workbook`] after panic containment.
fn read_workbook_inner(
    data: &[u8],
    limits: &XlsxLimits,
    side: XlsxSide,
) -> Result<Workbook, XlsxError> {
    let mut zip = BoundedZip::open(data, limits, side)?;
    let member_names = zip.names.clone();

    // Optional package relationships: identifies the workbook part and may
    // relocate it outside the default `xl/workbook.xml` path.
    let package_rels = zip.read_optional("_rels/.rels", None)?;
    let has_package_rels = package_rels.is_some();
    let mut workbook_part = "xl/workbook.xml".to_string();
    if let Some(bytes) = package_rels {
        let root = parse_part(&bytes)?;
        if let Some(target) = office_document_target(&root) {
            let resolved = resolve_part_path("", &target);
            if !resolved.is_empty() {
                workbook_part = resolved;
            }
        }
    }

    let workbook_bytes = if let Some(bytes) = zip.read_optional(&workbook_part, None)? {
        bytes
    } else if workbook_part != "xl/workbook.xml" {
        workbook_part = "xl/workbook.xml".to_string();
        zip.read_required(&workbook_part, None)?
    } else {
        return Err(XlsxError::MissingPart {
            part: workbook_part,
        });
    };
    let workbook_root = parse_part(&workbook_bytes)?;

    let base_dir = part_base_dir(&workbook_part);
    let workbook_file = part_file_name(&workbook_part);
    let rels_part = format!("{base_dir}_rels/{workbook_file}.rels");
    let rels_bytes = zip.read_required(&rels_part, None)?;
    let rels_root = parse_part(&rels_bytes)?;

    // Relationship id -> (target, type).
    let mut rel_targets: HashMap<String, String> = HashMap::new();
    let mut rel_types: HashMap<String, String> = HashMap::new();
    for rel in child_elements(&rels_root, NS_REL, "Relationship") {
        let id = attr_local(rel, "Id").unwrap_or_default();
        let target = attr_local(rel, "Target").unwrap_or_default();
        let rtype = attr_local(rel, "Type").unwrap_or_default();
        rel_targets.insert(id.clone(), target);
        rel_types.insert(id, rtype);
    }

    // Shared strings (optional part).
    let mut shared_strings: Vec<String> = Vec::new();
    let shared_strings_id = rel_types
        .iter()
        .find(|(_, t)| *t == REL_TYPE_SHARED_STRINGS)
        .map(|(id, _)| id.clone());
    if let Some(id) = shared_strings_id {
        if let Some(target) = rel_targets.get(&id) {
            let part = resolve_part_path(&base_dir, target);
            if let Some(bytes) = zip.read_optional(&part, None)? {
                let root = parse_part(&bytes)?;
                for si in child_elements(&root, NS_SHEET, "si") {
                    shared_strings.push(shared_string_text(si));
                }
            }
        }
    }

    // Worksheets.
    let sheets_node = find_child(&workbook_root, NS_SHEET, "sheets").ok_or_else(|| {
        XlsxError::InvalidWorkbook {
            message: "xl/workbook.xml is missing the <sheets> element".to_string(),
        }
    })?;
    let mut sheets: Vec<Sheet> = Vec::new();
    for (position, sheet_el) in child_elements(sheets_node, NS_SHEET, "sheet")
        .iter()
        .enumerate()
    {
        let sheet_el = *sheet_el;
        let name = attr_local(sheet_el, "name").ok_or_else(|| XlsxError::InvalidWorkbook {
            message: format!("sheet at position {position} is missing its name"),
        })?;
        let sheet_id = attr_local(sheet_el, "sheetId").and_then(|v| v.parse::<u32>().ok());
        let rid = attr_any_id(sheet_el);
        let target = rid
            .as_ref()
            .and_then(|id| rel_targets.get(id))
            .ok_or_else(|| XlsxError::InvalidWorkbook {
                message: format!("sheet `{name}` has no resolvable relationship target"),
            })?
            .clone();
        let rtype = rid
            .as_deref()
            .and_then(|id| rel_types.get(id))
            .map(|s| s.as_str())
            .unwrap_or(REL_TYPE_WORKSHEET);
        if rtype != REL_TYPE_WORKSHEET {
            return Err(XlsxError::InvalidWorkbook {
                message: format!("relationship for sheet `{name}` is not a worksheet"),
            });
        }
        let part = resolve_part_path(&base_dir, &target);
        let sheet_cap = limits
            .max_sheet_uncompressed_bytes
            .map(|cap| ("max_sheet_uncompressed_bytes", cap));
        let part_bytes = zip
            .read_optional(&part, sheet_cap)?
            .ok_or_else(|| XlsxError::MissingPart { part: part.clone() })?;
        let sheet_root = parse_part(&part_bytes)?;
        let sheet_data = find_child(&sheet_root, NS_SHEET, "sheetData");
        let dimension = descendant_attr(&sheet_root, NS_SHEET, "dimension", "ref");
        let cells = match sheet_data {
            Some(sd) => parse_sheet_data(sd, &shared_strings, limits, &part, side)?,
            None => Vec::new(),
        };
        let origin = cells
            .iter()
            .map(|c| (c.row, c.col))
            .min()
            .map(|(row, col)| SheetOrigin { row, col });
        sheets.push(Sheet {
            name,
            sheet_id,
            position,
            cells,
            dimension,
            origin,
        });
    }

    if has_package_rels {
        // Validate every remaining archive member under the same budget
        // before handing the bytes to calamine, so calamine cannot
        // decompress past `XlsxLimits`.
        zip.scan_unread_members()?;
        drop(zip);
        calamine_cross_validate(data, &mut sheets, limits, side)?;
    }

    Ok(Workbook {
        sheets,
        shared_strings,
        member_names,
    })
}

/// Extract the main workbook target from a parsed `_rels/.rels` root.
fn office_document_target(rels_root: &XmlElement) -> Option<String> {
    for rel in child_elements(rels_root, NS_REL, "Relationship") {
        let rtype = attr_local(rel, "Type").unwrap_or_default();
        if rtype == REL_TYPE_OFFICE_DOCUMENT || rtype.ends_with("/officeDocument") {
            if let Some(target) = attr_local(rel, "Target") {
                return Some(target);
            }
        }
    }
    None
}

/// Directory prefix of an archive part (including the trailing `/`), or an
/// empty string for parts at the package root.
fn part_base_dir(part: &str) -> String {
    match part.rfind('/') {
        Some(idx) => part[..=idx].to_string(),
        None => String::new(),
    }
}

/// File name component of an archive part.
fn part_file_name(part: &str) -> &str {
    match part.rfind('/') {
        Some(idx) => &part[idx + 1..],
        None => part,
    }
}

/// Owned data extracted from one calamine worksheet.
struct CalamineSheetData {
    name: String,
    values: HashMap<(usize, usize), CellValue>,
    formulas: HashMap<(usize, usize), String>,
}

/// Cross-validate parsed sheets with `calamine` when the archive is a
/// standard OOXML package carrying `_rels/.rels`.
///
/// Calamine runs inside `catch_unwind`; its failures never fail the parse.
/// Worksheets are streamed cell by cell through `worksheet_cells_reader`
/// (never through the dense `worksheet_range` / `worksheet_formula`
/// allocators) and the per-sheet cell budget is enforced while streaming.
/// Budget violations propagate outside `catch_unwind` as
/// [`XlsxError::BudgetExceeded`]. Calamine supplements missing cached values
/// on formula cells only when calamine also reports a formula at that
/// coordinate, and synthesizes sheets that the XML path did not discover
/// (never weakening `UncoveredFormula`).
fn calamine_cross_validate(
    data: &[u8],
    sheets: &mut Vec<Sheet>,
    limits: &XlsxLimits,
    side: XlsxSide,
) -> Result<(), XlsxError> {
    let parsed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
        || -> Result<Option<Vec<CalamineSheetData>>, XlsxError> {
            let mut workbook = match Xlsx::new(Cursor::new(data)) {
                Ok(workbook) => workbook,
                Err(_) => return Ok(None),
            };
            let names = workbook.sheet_names();
            let mut out: Vec<CalamineSheetData> = Vec::new();
            for name in names {
                let mut values: HashMap<(usize, usize), CellValue> = HashMap::new();
                let mut formulas: HashMap<(usize, usize), String> = HashMap::new();
                let mut cell_count: usize = 0;
                if let Ok(mut reader) = workbook.worksheet_cells_reader(&name) {
                    loop {
                        let cell = match reader.next_cell_with_formula() {
                            Ok(Some(cell)) => cell,
                            Ok(None) => break,
                            Err(_) => return Ok(None),
                        };
                        cell_count += 1;
                        if cell_count > limits.max_cells_per_sheet {
                            return Err(budget_exceeded(
                                "max_cells_per_sheet",
                                Some(limits.max_cells_per_sheet),
                                side,
                            ));
                        }
                        let (r, c) = cell.pos;
                        let row = r as usize + 1;
                        let col = c as usize + 1;
                        if let Some(cell_value) = calamine_dataref_to_cell_value(&cell.value) {
                            values.insert((row, col), cell_value);
                        }
                        if let Some(formula_text) = &cell.formula {
                            if !formula_text.is_empty() {
                                let text = formula_text
                                    .strip_prefix('=')
                                    .unwrap_or(formula_text.as_str())
                                    .to_string();
                                formulas.insert((row, col), text);
                            }
                        }
                    }
                }
                out.push(CalamineSheetData {
                    name,
                    values,
                    formulas,
                });
            }
            Ok(Some(out))
        },
    ));
    let calamine_sheets = match parsed {
        Ok(Ok(Some(sheets))) => sheets,
        Ok(Err(err)) => return Err(err),
        _ => return Ok(()),
    };

    for csheet in calamine_sheets {
        if let Some(sheet) = sheets.iter_mut().find(|s| {
            s.name == csheet.name || normalized_name(&s.name) == normalized_name(&csheet.name)
        }) {
            for cell in &mut sheet.cells {
                if let CellValue::Formula { cached_value, .. } = &mut cell.value {
                    if cached_value.is_none() && csheet.formulas.contains_key(&(cell.row, cell.col))
                    {
                        if let Some(value) = csheet.values.get(&(cell.row, cell.col)) {
                            *cached_value = Some(Box::new(value.clone()));
                        }
                    }
                }
            }
        } else {
            let mut coords: Vec<(usize, usize)> = csheet.values.keys().copied().collect();
            coords.extend(csheet.formulas.keys().copied());
            coords.sort();
            coords.dedup();
            if coords.len() > limits.max_cells_per_sheet {
                return Err(budget_exceeded(
                    "max_cells_per_sheet",
                    Some(limits.max_cells_per_sheet),
                    side,
                ));
            }
            let mut cells: Vec<Cell> = Vec::with_capacity(coords.len());
            for (row, col) in coords {
                let cached = csheet.values.get(&(row, col)).cloned();
                let value = if let Some(formula) = csheet.formulas.get(&(row, col)).cloned() {
                    CellValue::Formula {
                        formula,
                        cached_value: cached.map(Box::new),
                    }
                } else {
                    cached.unwrap_or(CellValue::Empty)
                };
                let type_code = match &value {
                    CellValue::Bool { .. } => "b".to_string(),
                    CellValue::Error { .. } => "e".to_string(),
                    CellValue::InlineStr { .. } => "str".to_string(),
                    _ => String::new(),
                };
                cells.push(Cell {
                    row,
                    col,
                    value,
                    type_code,
                    style_id: None,
                    reference: format_cell_ref(row, col),
                });
            }
            let origin = cells
                .iter()
                .map(|c| (c.row, c.col))
                .min()
                .map(|(row, col)| SheetOrigin { row, col });
            let position = sheets.len();
            sheets.push(Sheet {
                name: csheet.name,
                sheet_id: None,
                position,
                cells,
                dimension: None,
                origin,
            });
        }
    }
    Ok(())
}

/// Map a calamine streaming cell reference ([`calamine::DataRef`]) to the
/// workbook cell model.
fn calamine_dataref_to_cell_value(data: &calamine::DataRef<'_>) -> Option<CellValue> {
    match data {
        calamine::DataRef::Int(v) => Some(CellValue::Number {
            raw: v.to_string(),
            number: *v as f64,
        }),
        calamine::DataRef::Float(v) => Some(CellValue::Number {
            raw: v.to_string(),
            number: *v,
        }),
        calamine::DataRef::String(s) => Some(CellValue::InlineStr {
            value: s.to_string(),
        }),
        calamine::DataRef::SharedString(s) => Some(CellValue::InlineStr {
            value: (*s).to_string(),
        }),
        calamine::DataRef::Bool(v) => Some(CellValue::Bool { value: *v }),
        calamine::DataRef::DateTimeIso(s) | calamine::DataRef::DurationIso(s) => {
            Some(CellValue::InlineStr {
                value: s.to_string(),
            })
        }
        calamine::DataRef::DateTime(dt) => {
            let number = dt.as_f64();
            Some(CellValue::Number {
                raw: number.to_string(),
                number,
            })
        }
        calamine::DataRef::Error(e) => Some(CellValue::Error {
            code: format!("{e:?}"),
        }),
        calamine::DataRef::Empty => None,
    }
}

/// Parse XML bytes with the shared XML parser, mapping errors to
/// [`XlsxError::InvalidWorkbook`].
fn parse_part(bytes: &[u8]) -> Result<XmlElement, XlsxError> {
    xml::parse_xml(bytes).map_err(|e| XlsxError::InvalidWorkbook {
        message: format!("malformed XML part: {e}"),
    })
}

/// Child elements with the given namespace URI and local name, in order.
fn child_elements<'a>(root: &'a XmlElement, ns: &str, local: &str) -> Vec<&'a XmlElement> {
    root.children
        .iter()
        .filter(|c| c.namespace_uri.as_deref() == Some(ns) && c.local_name == local)
        .collect()
}

/// First child element with the given namespace URI and local name.
fn find_child<'a>(root: &'a XmlElement, ns: &str, local: &str) -> Option<&'a XmlElement> {
    root.children
        .iter()
        .find(|c| c.namespace_uri.as_deref() == Some(ns) && c.local_name == local)
}

/// Attribute value matched on local name only (namespace-agnostic).
fn attr_local(el: &XmlElement, name: &str) -> Option<String> {
    el.attributes
        .iter()
        .find(|a| a.local_name == name)
        .map(|a| a.value.clone())
}

/// Attribute value matched on local name only, including raw-name fallback.
fn attr_local_or_raw(el: &XmlElement, name: &str) -> Option<String> {
    el.attributes
        .iter()
        .find(|a| a.local_name == name || a.raw_name == name)
        .map(|a| a.value.clone())
}

/// Find the relationship id attribute on a `<sheet>` element.
///
/// The `r:id` attribute resolves its prefix through the `xmlns:r` binding
/// when present; the raw name `r:id` is accepted as a fallback for
/// namespace-less documents.
fn attr_any_id(el: &XmlElement) -> Option<String> {
    attr_local(el, "id").or_else(|| attr_local_or_raw(el, "r:id"))
}

/// Depth-first search for an attribute on any descendant element.
fn descendant_attr(root: &XmlElement, ns: &str, local: &str, attr_name: &str) -> Option<String> {
    let matches = root.namespace_uri.as_deref() == Some(ns) && root.local_name == local;
    if matches {
        if let Some(v) = attr_local(root, attr_name) {
            return Some(v);
        }
    }
    for child in &root.children {
        if let Some(v) = descendant_attr(child, ns, local, attr_name) {
            return Some(v);
        }
    }
    None
}

/// Concatenate the text of all `<t>` elements within one `<si>` or `<is>`
/// payload, in document order.
fn shared_string_text(payload: &XmlElement) -> String {
    fn collect(el: &XmlElement, out: &mut String) {
        if el.local_name == "t" {
            out.push_str(&el.text_content);
        }
        for child in &el.children {
            collect(child, out);
        }
    }
    let mut out = String::new();
    collect(payload, &mut out);
    out
}

/// Resolve a relationship target relative to the part's directory.
///
/// Targets are relative paths (per the package convention, relative to the
/// source part's folder, e.g. `worksheets/sheet1.xml` under `xl/`); absolute
/// targets starting with `/` are interpreted from the package root. `..`
/// segments are collapsed without allocating intermediate paths.
fn resolve_part_path(base_dir: &str, target: &str) -> String {
    let mut segments: Vec<&str> = Vec::new();
    if !target.starts_with('/') {
        for seg in base_dir.split('/') {
            if !seg.is_empty() {
                segments.push(seg);
            }
        }
    }
    for seg in target.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            other => segments.push(other),
        }
    }
    segments.join("/")
}

/// Shared formula definition captured from a master `<f t="shared">` cell.
struct SharedFormulaDef {
    row: usize,
    col: usize,
    formula: String,
}

/// A parsed A1 cell-reference token inside a formula expression.
struct FormulaRefToken {
    /// Exclusive character index just past the token.
    end: usize,
    /// 1-based column.
    col: usize,
    /// 1-based row.
    row: usize,
    /// Whether the column was `$`-anchored.
    col_abs: bool,
    /// Whether the row was `$`-anchored.
    row_abs: bool,
}

/// Maximum worksheet row (Excel `XFD1048576`).
const MAX_FORMULA_ROW: usize = 1_048_576;
/// Maximum worksheet column (Excel `XFD1048576`).
const MAX_FORMULA_COL: usize = 16_384;

fn is_formula_ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '$')
}

/// Parse one A1 reference token (`A2`, `$A2`, `A$2`, `$A$2`) at `start`.
fn parse_formula_ref_token(chars: &[char], start: usize) -> Option<FormulaRefToken> {
    let mut i = start;
    let col_abs = chars.get(i) == Some(&'$');
    if col_abs {
        i += 1;
    }
    let letters_start = i;
    while i < chars.len() && chars[i].is_ascii_alphabetic() {
        i += 1;
        if i - letters_start > 3 {
            return None;
        }
    }
    if i == letters_start {
        return None;
    }
    let letters: String = chars[letters_start..i].iter().collect();
    let row_abs = chars.get(i) == Some(&'$');
    if row_abs {
        i += 1;
    }
    let digits_start = i;
    while i < chars.len() && chars[i].is_ascii_digit() {
        i += 1;
        if i - digits_start > 7 {
            return None;
        }
    }
    if i == digits_start {
        return None;
    }
    let digits: String = chars[digits_start..i].iter().collect();
    let row: usize = digits.parse().ok()?;
    if row == 0 || row > MAX_FORMULA_ROW {
        return None;
    }
    let col = decode_column_letters(&letters)?;
    if col > MAX_FORMULA_COL {
        return None;
    }
    Some(FormulaRefToken {
        end: i,
        col,
        row,
        col_abs,
        row_abs,
    })
}

/// Translate relative A1 references in a shared master formula from
/// `(master_row, master_col)` to `(cell_row, cell_col)`.
///
/// `$`-anchored coordinates stay fixed, string literals, quoted sheet names,
/// and bracketed structured references are copied untouched. Returns `None`
/// when an adjusted coordinate would fall outside the worksheet grid.
fn translate_shared_formula(
    master_formula: &str,
    master_row: usize,
    master_col: usize,
    cell_row: usize,
    cell_col: usize,
) -> Option<String> {
    let delta_row = cell_row as i128 - master_row as i128;
    let delta_col = cell_col as i128 - master_col as i128;
    let chars: Vec<char> = master_formula.chars().collect();
    let mut out = String::with_capacity(master_formula.len());
    let mut i = 0usize;
    let mut in_string = false;
    let mut bracket_depth = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        if in_string {
            out.push(ch);
            if ch == '"' {
                if i + 1 < chars.len() && chars[i + 1] == '"' {
                    out.push('"');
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
                out.push(ch);
                i += 1;
            }
            '\'' => {
                // Copy quoted sheet/workbook identifiers literally.
                out.push(ch);
                i += 1;
                while i < chars.len() {
                    let q = chars[i];
                    out.push(q);
                    if q == '\'' {
                        if i + 1 < chars.len() && chars[i + 1] == '\'' {
                            out.push('\'');
                            i += 2;
                            continue;
                        }
                        i += 1;
                        break;
                    }
                    i += 1;
                }
            }
            '[' => {
                bracket_depth += 1;
                out.push(ch);
                i += 1;
            }
            ']' => {
                bracket_depth = bracket_depth.saturating_sub(1);
                out.push(ch);
                i += 1;
            }
            _ if bracket_depth > 0 => {
                out.push(ch);
                i += 1;
            }
            _ => {
                let prev_is_ident = i > 0 && is_formula_ident_char(chars[i - 1]);
                let starts_ref = !prev_is_ident && (ch == '$' || ch.is_ascii_alphabetic());
                if starts_ref {
                    if let Some(token) = parse_formula_ref_token(&chars, i) {
                        let next = token.end;
                        let boundary_ok =
                            next >= chars.len() || !is_formula_ident_char(chars[next]);
                        let not_func_or_sheet =
                            next >= chars.len() || !matches!(chars[next], '(' | '!');
                        if boundary_ok && not_func_or_sheet {
                            let mut new_col = token.col as i128;
                            let mut new_row = token.row as i128;
                            if !token.col_abs {
                                new_col += delta_col;
                            }
                            if !token.row_abs {
                                new_row += delta_row;
                            }
                            if new_col < 1
                                || new_col > MAX_FORMULA_COL as i128
                                || new_row < 1
                                || new_row > MAX_FORMULA_ROW as i128
                            {
                                return None;
                            }
                            if token.col_abs {
                                out.push('$');
                            }
                            let rendered = format_cell_ref(new_row as usize, new_col as usize);
                            if token.row_abs {
                                if let Some(split) = rendered.find(|c: char| c.is_ascii_digit()) {
                                    out.push_str(&rendered[..split]);
                                    out.push('$');
                                    out.push_str(&rendered[split..]);
                                } else {
                                    out.push_str(&rendered);
                                }
                            } else {
                                out.push_str(&rendered);
                            }
                            i = next;
                            continue;
                        }
                    }
                }
                out.push(ch);
                i += 1;
            }
        }
    }
    Some(out)
}

/// Parse `<sheetData>` into cells under the per-sheet cell budget.
fn parse_sheet_data(
    sheet_data: &XmlElement,
    shared_strings: &[String],
    limits: &XlsxLimits,
    part: &str,
    side: XlsxSide,
) -> Result<Vec<Cell>, XlsxError> {
    struct PendingCell<'a> {
        cell_el: &'a XmlElement,
        row: usize,
        col: usize,
        type_code: String,
        style_id: Option<String>,
    }

    let mut pending: Vec<PendingCell<'_>> = Vec::new();
    let mut shared_formulas: HashMap<String, SharedFormulaDef> = HashMap::new();
    for row_el in child_elements(sheet_data, NS_SHEET, "row") {
        for cell_el in child_elements(row_el, NS_SHEET, "c") {
            if pending.len() >= limits.max_cells_per_sheet {
                return Err(budget_exceeded(
                    "max_cells_per_sheet",
                    Some(limits.max_cells_per_sheet),
                    side,
                ));
            }
            let reference = attr_local(cell_el, "r").unwrap_or_default();
            let (row, col) =
                parse_cell_ref(&reference).ok_or_else(|| XlsxError::InvalidWorkbook {
                    message: format!(
                        "cell in `{part}` has invalid or missing reference `{reference}`"
                    ),
                })?;
            let type_code = attr_local(cell_el, "t").unwrap_or_default();
            let style_id = attr_local(cell_el, "s");
            if let Some(f) = find_child(cell_el, NS_SHEET, "f") {
                if attr_local(f, "t").as_deref() == Some("shared") {
                    if let Some(si) = attr_local(f, "si") {
                        if !f.text_content.is_empty() {
                            shared_formulas
                                .entry(si)
                                .or_insert_with(|| SharedFormulaDef {
                                    row,
                                    col,
                                    formula: f.text_content.clone(),
                                });
                        }
                    }
                }
            }
            pending.push(PendingCell {
                cell_el,
                row,
                col,
                type_code,
                style_id,
            });
        }
    }
    let mut cells: Vec<Cell> = Vec::with_capacity(pending.len());
    for cell in pending {
        let value = parse_cell_value(
            cell.cell_el,
            &cell.type_code,
            shared_strings,
            cell.row,
            cell.col,
            &shared_formulas,
        )?;
        cells.push(Cell {
            row: cell.row,
            col: cell.col,
            value,
            type_code: cell.type_code,
            style_id: cell.style_id,
            reference: format_cell_ref(cell.row, cell.col),
        });
    }
    Ok(cells)
}

/// Parse the value of one `<c>` element.
fn parse_cell_value(
    cell_el: &XmlElement,
    type_code: &str,
    shared_strings: &[String],
    row: usize,
    col: usize,
    shared_formulas: &HashMap<String, SharedFormulaDef>,
) -> Result<CellValue, XlsxError> {
    let v_text = find_child(cell_el, NS_SHEET, "v").map(|v| v.text_content.clone());
    let f_node = find_child(cell_el, NS_SHEET, "f");
    let is_node = find_child(cell_el, NS_SHEET, "is");

    // An `<f>` child makes this a formula cell regardless of type code.
    if let Some(f) = f_node {
        let mut formula = f.text_content.clone();
        if attr_local(f, "t").as_deref() == Some("shared") && formula.is_empty() {
            let si = attr_local(f, "si").unwrap_or_default();
            formula = match shared_formulas.get(&si) {
                Some(master) => {
                    translate_shared_formula(&master.formula, master.row, master.col, row, col)
                        .unwrap_or_else(|| format!("__shared_si_{si}"))
                }
                None => format!("__shared_si_{si}"),
            };
        }
        let cached_value = match type_code {
            "s" => v_text.map(|t| {
                let idx: usize = t.parse().unwrap_or(usize::MAX);
                CellValue::SharedString {
                    index: idx,
                    value: shared_strings.get(idx).cloned().unwrap_or_default(),
                }
            }),
            "b" => v_text.map(|t| CellValue::Bool { value: t == "1" }),
            "e" => v_text.map(|t| CellValue::Error { code: t }),
            "inlineStr" | "str" => v_text.map(|t| CellValue::InlineStr { value: t }),
            _ => v_text.map(|t| match t.parse::<f64>() {
                Ok(number) => CellValue::Number { raw: t, number },
                Err(_) => CellValue::InlineStr { value: t },
            }),
        };
        return Ok(CellValue::Formula {
            formula,
            cached_value: cached_value.map(Box::new),
        });
    }

    match type_code {
        "s" => {
            let t = v_text.unwrap_or_default();
            let idx: usize = t.parse().unwrap_or(usize::MAX);
            Ok(CellValue::SharedString {
                index: idx,
                value: shared_strings.get(idx).cloned().unwrap_or_default(),
            })
        }
        "b" => Ok(CellValue::Bool {
            value: v_text.map(|t| t == "1").unwrap_or(false),
        }),
        "e" => Ok(CellValue::Error {
            code: v_text.unwrap_or_default(),
        }),
        "inlineStr" => {
            let value = match is_node {
                Some(is) => shared_string_text(is),
                None => v_text.unwrap_or_default(),
            };
            Ok(CellValue::InlineStr { value })
        }
        "str" => Ok(CellValue::InlineStr {
            value: v_text.unwrap_or_default(),
        }),
        _ => match v_text {
            Some(t) => match t.parse::<f64>() {
                Ok(number) => Ok(CellValue::Number { raw: t, number }),
                Err(_) => Ok(CellValue::InlineStr { value: t }),
            },
            None => Ok(CellValue::Empty),
        },
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::DeflateEncoder;
    use flate2::Compression;
    use std::io::Write;

    // -- ZIP construction helpers -----------------------------------------

    /// Local ZIP header signature `PK\x03\x04` (test fixture only).
    const TEST_LOCAL_HEADER_SIG: u32 = 0x0403_4b50;
    /// Central directory header signature `PK\x01\x02` (test fixture only).
    const TEST_CENTRAL_HEADER_SIG: u32 = 0x0201_4b50;
    /// End of central directory signature `PK\x05\x06` (test fixture only).
    const TEST_EOCD_SIG: u32 = 0x0605_4b50;

    fn deflate_bytes(data: &[u8]) -> Vec<u8> {
        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(data).expect("deflate write");
        encoder.finish().expect("deflate finish")
    }

    struct Member {
        name: String,
        method: u16,
        compressed: Vec<u8>,
        uncompressed_size: u64,
        /// CRC-32 of the UNCOMPRESSED content (spec: both the local header
        /// and the central directory header store this same value).
        crc: u32,
        local_offset: u32,
    }

    /// Build a minimal valid ZIP archive in memory. With `deflate` true,
    /// members use method 8 via `flate2::write::DeflateEncoder`; otherwise
    /// they are stored (method 0).
    fn build_zip(members: &[(&str, &[u8])], deflate: bool) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        let mut entries: Vec<Member> = Vec::new();
        for (name, content) in members {
            let name_bytes = name.as_bytes();
            let (method, compressed) = if deflate {
                (8u16, deflate_bytes(content))
            } else {
                (0u16, content.to_vec())
            };
            let local_offset = out.len() as u32;
            out.extend_from_slice(&TEST_LOCAL_HEADER_SIG.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes()); // version needed
            out.extend_from_slice(&0u16.to_le_bytes()); // flags
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // mod time
            out.extend_from_slice(&0x0021u16.to_le_bytes()); // mod date (fixed)
            out.extend_from_slice(&crc32fast::hash(content).to_le_bytes());
            out.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
            out.extend_from_slice(&(content.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // extra len
            out.extend_from_slice(name_bytes);
            out.extend_from_slice(&compressed);
            entries.push(Member {
                name: name.to_string(),
                method,
                compressed,
                uncompressed_size: content.len() as u64,
                crc: crc32fast::hash(content),
                local_offset,
            });
        }
        let cd_start = out.len() as u32;
        for m in &entries {
            out.extend_from_slice(&TEST_CENTRAL_HEADER_SIG.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes()); // version made by
            out.extend_from_slice(&20u16.to_le_bytes()); // version needed
            out.extend_from_slice(&0u16.to_le_bytes()); // flags
            out.extend_from_slice(&m.method.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // mod time
            out.extend_from_slice(&0x0021u16.to_le_bytes()); // mod date
            out.extend_from_slice(&m.crc.to_le_bytes());
            out.extend_from_slice(&(m.compressed.len() as u32).to_le_bytes());
            out.extend_from_slice(&(m.uncompressed_size as u32).to_le_bytes());
            out.extend_from_slice(&(m.name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // extra len
            out.extend_from_slice(&0u16.to_le_bytes()); // comment len
            out.extend_from_slice(&0u16.to_le_bytes()); // disk number
            out.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
            out.extend_from_slice(&0u32.to_le_bytes()); // external attrs
            out.extend_from_slice(&m.local_offset.to_le_bytes());
            out.extend_from_slice(m.name.as_bytes());
        }
        let cd_size = (out.len() - cd_start as usize) as u32;
        out.extend_from_slice(&TEST_EOCD_SIG.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // disk number
        out.extend_from_slice(&0u16.to_le_bytes()); // cd start disk
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_start.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // comment len
        out
    }

    // -- Workbook XML fixtures --------------------------------------------

    const WORKBOOK_NS: &str = r#"xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships""#;

    const WORKBOOK_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/><sheet name="Sheet2" sheetId="2" r:id="rId2"/></sheets></workbook>"#;

    /// Same workbook with the sheet tabs swapped.
    const WORKBOOK_XML_SWAPPED: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Sheet2" sheetId="2" r:id="rId2"/><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>"#;

    const RELS_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/><Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings" Target="sharedStrings.xml"/></Relationships>"#;

    const SHARED_STRINGS_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="2" uniqueCount="2"><si><t>alpha</t></si><si><t>beta</t></si></sst>"#;

    const SHEET1_XML: &str = r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><dimension ref="A1"/><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c></row><row r="3"><c r="B3"><v>42</v></c></row></sheetData></worksheet>"#;

    /// Sheet1 with B3 changed from 42 to 43.
    const SHEET1_XML_B3_CHANGED: &str = r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><dimension ref="A1"/><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c></row><row r="3"><c r="B3"><v>43</v></c></row></sheetData></worksheet>"#;

    const SHEET2_XML: &str = r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><dimension ref="A1"/><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>hello</t></is></c></row><row r="2"><c r="C2" t="b"><v>1</v></c></row></sheetData></worksheet>"#;

    fn members_with(sheet1: &str, sheet2: &str, workbook: &str) -> Vec<(String, String)> {
        vec![
            ("xl/workbook.xml".to_string(), workbook.to_string()),
            (
                "xl/_rels/workbook.xml.rels".to_string(),
                RELS_XML.to_string(),
            ),
            (
                "xl/sharedStrings.xml".to_string(),
                SHARED_STRINGS_XML.to_string(),
            ),
            ("xl/worksheets/sheet1.xml".to_string(), sheet1.to_string()),
            ("xl/worksheets/sheet2.xml".to_string(), sheet2.to_string()),
        ]
    }

    fn build_workbook_zip(sheet1: &str, sheet2: &str, deflate: bool) -> Vec<u8> {
        let members = members_with(sheet1, sheet2, WORKBOOK_XML);
        let refs: Vec<(&str, &[u8])> = members
            .iter()
            .map(|(n, c)| (n.as_str(), c.as_bytes()))
            .collect();
        build_zip(&refs, deflate)
    }

    fn default_opts() -> XlsxDiffOptions {
        XlsxDiffOptions::default()
    }

    /// A one-cell worksheet holding `<formula>` with optional `<v>` cache.
    fn formula_sheet(formula: &str, cached: Option<&str>) -> String {
        let v = match cached {
            Some(c) => format!(r#"<v>{c}</v>"#),
            None => String::new(),
        };
        format!(
            r#"<worksheet {WORKBOOK_NS}><sheetData><row r="1"><c r="A1"><f>{formula}</f>{v}</c></row></sheetData></worksheet>"#
        )
    }

    // -- Tests --------------------------------------------------------------

    /// Modifying only B3 on sheet 2 reports only sheet 2 cell B3.
    #[test]
    fn modifies_only_sheet2_b3_reports_only_that_cell() {
        let sheet2_left = r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><dimension ref="A1"/><sheetData><row r="1"><c r="A1"><v>10</v></c></row><row r="3"><c r="B3"><v>20</v></c></row></sheetData></worksheet>"#;
        let sheet2_right = r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><dimension ref="A1"/><sheetData><row r="1"><c r="A1"><v>10</v></c></row><row r="3"><c r="B3"><v>21</v></c></row></sheetData></worksheet>"#;
        let left = build_workbook_zip(SHEET1_XML, sheet2_left, true);
        let right = build_workbook_zip(SHEET1_XML, sheet2_right, true);

        let report = compare_workbooks(&left, &right, &default_opts()).expect("compare");
        assert!(!report.equivalent);
        assert_eq!(report.cell_diffs.len(), 1, "{:?}", report.cell_diffs);
        let diff = &report.cell_diffs[0];
        assert_eq!(diff.sheet, "Sheet2");
        assert_eq!(diff.reference, "B3");
        assert_eq!((diff.row, diff.col), (3, 2));
        assert_eq!(diff.kind, CellDiffKind::ValueChanged);
        assert_eq!(diff.left_value.as_deref(), Some("20"));
        assert_eq!(diff.right_value.as_deref(), Some("21"));

        let sheet2 = report
            .sheets
            .iter()
            .find(|s| s.name == "Sheet2")
            .expect("sheet2 entry");
        assert_eq!(sheet2.status, SheetDiffStatus::Differs);
        let sheet1 = report
            .sheets
            .iter()
            .find(|s| s.name == "Sheet1")
            .expect("sheet1 entry");
        assert_eq!(sheet1.status, SheetDiffStatus::Equivalent);
    }

    /// Non-A1 starting range: coordinates are exact and never shifted.
    #[test]
    fn non_a1_origin_range_is_preserved_exactly() {
        // Cells start at C5 — no A1 anywhere in the sheet.
        let sheet = r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheetData><row r="5"><c r="C5"><v>7</v></c><c r="E5"><v>8</v></c></row><row r="9"><c r="D9"><v>9</v></c></row></sheetData></worksheet>"#;
        let members = members_with(sheet, sheet, WORKBOOK_XML);
        let refs: Vec<(&str, &[u8])> = members
            .iter()
            .map(|(n, c)| (n.as_str(), c.as_bytes()))
            .collect();
        let archive = build_zip(&refs, false);

        let report = compare_workbooks(&archive, &archive, &default_opts()).expect("compare");
        assert!(report.equivalent);
        let wb = read_workbook(&archive, &XlsxLimits::default(), XlsxSide::Left).expect("read");
        let s = wb.sheet("Sheet1").expect("sheet1");
        assert_eq!(s.origin, Some(SheetOrigin { row: 5, col: 3 }));
        assert_eq!(s.origin.expect("origin").reference(), "C5");
        assert_eq!(s.cells.len(), 3);
        assert_eq!(s.cells[0].reference, "C5");
        assert_eq!((s.cells[0].row, s.cells[0].col), (5, 3));
        assert_eq!(s.cells[1].reference, "E5");
        assert_eq!(s.cells[2].reference, "D9");

        // A change at the far corner still reports the exact coordinate.
        let changed = r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheetData><row r="5"><c r="C5"><v>7</v></c><c r="E5"><v>8</v></c></row><row r="9"><c r="D9"><v>10</v></c></row></sheetData></worksheet>"#;
        let members2 = members_with(changed, sheet, WORKBOOK_XML);
        let refs2: Vec<(&str, &[u8])> = members2
            .iter()
            .map(|(n, c)| (n.as_str(), c.as_bytes()))
            .collect();
        let archive2 = build_zip(&refs2, false);
        let report2 = compare_workbooks(&archive, &archive2, &default_opts()).expect("compare");
        assert_eq!(report2.cell_diffs.len(), 1);
        assert_eq!(report2.cell_diffs[0].reference, "D9");
        assert_eq!(report2.cell_diffs[0].kind, CellDiffKind::ValueChanged);
    }

    /// Reordered sheet tabs pair by name and compare equivalent.
    #[test]
    fn reordered_sheets_compare_equivalent() {
        let left = build_workbook_zip(SHEET1_XML, SHEET2_XML, true);
        let members = members_with(SHEET1_XML, SHEET2_XML, WORKBOOK_XML_SWAPPED);
        let refs: Vec<(&str, &[u8])> = members
            .iter()
            .map(|(n, c)| (n.as_str(), c.as_bytes()))
            .collect();
        let right = build_zip(&refs, true);

        let report = compare_workbooks(&left, &right, &default_opts()).expect("compare");
        assert!(report.equivalent, "{:?}", report.sheets);
        assert!(report.cell_diffs.is_empty());
        // Pairing preserved identity even though tab order flipped.
        let sheet2 = report
            .sheets
            .iter()
            .find(|s| s.name == "Sheet2")
            .expect("sheet2");
        assert_eq!(sheet2.left_position, Some(1));
        assert_eq!(sheet2.right_position, Some(0));
        let sheet1 = report
            .sheets
            .iter()
            .find(|s| s.name == "Sheet1")
            .expect("sheet1");
        assert_eq!(sheet1.left_position, Some(0));
        assert_eq!(sheet1.right_position, Some(1));
    }

    /// Formula change with identical cached value is FormulaOnlyChange;
    /// with evaluate_formulas=false and no/mismatching cached value it is
    /// UncoveredFormula, never Equivalent.
    #[test]
    fn formula_changes_are_classified_explicitly() {
        // Case 1: formula text changed, cached values identical.
        let left = build_workbook_zip(&formula_sheet("SUM(B1:B2)", Some("42")), SHEET2_XML, true);
        let right = build_workbook_zip(&formula_sheet("SUM(B1:B3)", Some("42")), SHEET2_XML, true);
        let report = compare_workbooks(&left, &right, &default_opts()).expect("compare");
        assert_eq!(report.cell_diffs.len(), 1, "{:?}", report.cell_diffs);
        assert_eq!(report.cell_diffs[0].kind, CellDiffKind::FormulaOnlyChange);
        assert_eq!(
            report.cell_diffs[0].left_formula.as_deref(),
            Some("SUM(B1:B2)")
        );
        assert_eq!(
            report.cell_diffs[0].right_formula.as_deref(),
            Some("SUM(B1:B3)")
        );
        assert_eq!(report.cell_diffs[0].left_value.as_deref(), Some("42"));
        assert_eq!(report.cell_diffs[0].right_value.as_deref(), Some("42"));
        // Formula-only change with identical cache stays "covered".
        assert_eq!(report.uncovered_formula_sheets, Vec::<String>::new());

        // Case 2: formulas differ, no cached value, evaluate_formulas=false
        // -> UncoveredFormula (never Equivalent).
        let left2 = build_workbook_zip(&formula_sheet("SUM(B1:B2)", None), SHEET2_XML, true);
        let right2 = build_workbook_zip(&formula_sheet("A1+1", None), SHEET2_XML, true);
        let opts = XlsxDiffOptions {
            evaluate_formulas: false,
            ..default_opts()
        };
        let report2 = compare_workbooks(&left2, &right2, &opts).expect("compare");
        assert!(!report2.equivalent);
        assert_eq!(report2.cell_diffs.len(), 1);
        assert_eq!(report2.cell_diffs[0].kind, CellDiffKind::UncoveredFormula);
        assert_eq!(report2.uncovered_formula_sheets, vec!["Sheet1".to_string()]);
        let sd = report2
            .sheets
            .iter()
            .find(|s| s.name == "Sheet1")
            .expect("sheet1 diff");
        assert_eq!(sd.coverage, SheetCoverage::Partial);
        assert_eq!(sd.status, SheetDiffStatus::Differs);

        // Case 3: identical formula text, evaluate_formulas=true (no engine)
        // and no cached values -> still UncoveredFormula, not Equivalent.
        let left3 = build_workbook_zip(&formula_sheet("RAND()", None), SHEET2_XML, true);
        let right3 = build_workbook_zip(&formula_sheet("RAND()", None), SHEET2_XML, true);
        let opts3 = XlsxDiffOptions {
            evaluate_formulas: true,
            ..default_opts()
        };
        let report3 = compare_workbooks(&left3, &right3, &opts3).expect("compare");
        assert_eq!(report3.cell_diffs.len(), 1);
        assert_eq!(report3.cell_diffs[0].kind, CellDiffKind::UncoveredFormula);

        // Case 4: identical formulas AND identical cached values -> equivalent.
        let left4 = build_workbook_zip(&formula_sheet("SUM(B1:B2)", Some("42")), SHEET2_XML, true);
        let right4 = build_workbook_zip(&formula_sheet("SUM(B1:B2)", Some("42")), SHEET2_XML, true);
        let report4 = compare_workbooks(&left4, &right4, &default_opts()).expect("compare");
        assert!(report4.equivalent, "{:?}", report4.cell_diffs);
    }

    /// ZIP decompression budget exceeded -> Err(BudgetExceeded), no panic.
    #[test]
    fn zip_bomb_exceeds_uncompressed_budget() {
        // A deflate stream of 1 MB of zeros compresses to almost nothing;
        // the budget must trip during incremental decoding, before XML
        // parsing gets a chance to matter.
        let bomb_content = "0".repeat(1024 * 1024);
        let members = members_with(&bomb_content, SHEET2_XML, WORKBOOK_XML);
        let refs: Vec<(&str, &[u8])> = members
            .iter()
            .map(|(n, c)| (n.as_str(), c.as_bytes()))
            .collect();
        let archive = build_zip(&refs, true);

        let opts = XlsxDiffOptions {
            limits: XlsxLimits {
                max_uncompressed_bytes: 64 * 1024,
                max_member_uncompressed_bytes: Some(64 * 1024),
                ..XlsxLimits::default()
            },
            ..default_opts()
        };
        let err = compare_workbooks(&archive, &archive, &opts).expect_err("budget must trip");
        match err {
            XlsxError::BudgetExceeded { cap, limit, side } => {
                assert_eq!(cap, "max_member_uncompressed_bytes");
                assert_eq!(limit, Some(64 * 1024));
                assert_eq!(side, Some(XlsxSide::Left));
            }
            other => panic!("expected BudgetExceeded, got {other:?}"),
        }
    }

    /// Member count budget exceeded -> Err(BudgetExceeded).
    #[test]
    fn too_many_members_exceeds_budget() {
        let mut all = members_with(SHEET1_XML, SHEET2_XML, WORKBOOK_XML);
        for i in 0..8 {
            all.push((format!("pad/member{i}.bin"), format!("data{i}")));
        }
        let refs: Vec<(&str, &[u8])> = all
            .iter()
            .map(|(n, c)| (n.as_str(), c.as_bytes()))
            .collect();
        let archive = build_zip(&refs, false);
        let opts = XlsxDiffOptions {
            limits: XlsxLimits {
                max_zip_members: 4,
                ..XlsxLimits::default()
            },
            ..default_opts()
        };
        let err =
            compare_workbooks(&archive, &archive, &opts).expect_err("member budget must trip");
        assert!(
            matches!(&err, XlsxError::BudgetExceeded { cap, .. } if cap == "max_zip_members"),
            "{err:?}"
        );
    }

    /// Malformed ZIP input never panics and returns a structured error.
    #[test]
    fn malformed_archives_return_structured_errors() {
        let err = compare_workbooks(b"not a zip at all", b"", &default_opts())
            .expect_err("garbage is not a zip");
        assert!(matches!(err, XlsxError::InvalidZip { .. }), "{err:?}");

        // Truncated central directory.
        let mut truncated = build_workbook_zip(SHEET1_XML, SHEET2_XML, false);
        truncated.truncate(truncated.len() / 2);
        let err =
            compare_workbooks(&truncated, &truncated, &default_opts()).expect_err("truncated zip");
        assert!(
            matches!(
                err,
                XlsxError::InvalidZip { .. } | XlsxError::BudgetExceeded { .. }
            ),
            "{err:?}"
        );
    }

    /// Cell coordinates decode and render exactly, including multi-letter
    /// columns.
    #[test]
    fn cell_reference_decoding_is_exact() {
        assert_eq!(parse_cell_ref("A1"), Some((1, 1)));
        assert_eq!(parse_cell_ref("B3"), Some((3, 2)));
        assert_eq!(parse_cell_ref("C12"), Some((12, 3)));
        assert_eq!(parse_cell_ref("AA100"), Some((100, 27)));
        assert_eq!(parse_cell_ref("XFD1048576"), Some((1_048_576, 16_384)));
        assert_eq!(parse_cell_ref("a1"), Some((1, 1)));
        assert_eq!(parse_cell_ref("A0"), None);
        assert_eq!(parse_cell_ref("1A"), None);
        assert_eq!(parse_cell_ref(""), None);
        assert_eq!(parse_cell_ref("AB"), None);
        assert_eq!(parse_cell_ref("+A1"), None);
        assert_eq!(parse_cell_ref("A 1"), None);
        assert_eq!(format_cell_ref(3, 2), "B3");
        assert_eq!(format_cell_ref(12, 3), "C12");
        assert_eq!(format_cell_ref(100, 27), "AA100");
        assert_eq!(format_cell_ref(1_048_576, 16_384), "XFD1048576");
    }

    /// Stored (method 0) and deflate (method 8) archives both parse, and a
    /// changed numeric cell is located exactly.
    #[test]
    fn stored_and_deflate_archives_both_parse() {
        let stored = build_workbook_zip(SHEET1_XML, SHEET2_XML, false);
        let deflated = build_workbook_zip(SHEET1_XML, SHEET2_XML, true);
        let report = compare_workbooks(&stored, &deflated, &default_opts()).expect("compare");
        assert!(report.equivalent);

        // Same content with B3 changed, stored vs deflated: identical diff.
        let changed_stored = build_workbook_zip(SHEET1_XML_B3_CHANGED, SHEET2_XML, false);
        let changed_deflated = build_workbook_zip(SHEET1_XML_B3_CHANGED, SHEET2_XML, true);
        let report2 =
            compare_workbooks(&stored, &changed_deflated, &default_opts()).expect("compare2");
        assert!(!report2.equivalent);
        assert_eq!(report2.cell_diffs.len(), 1);
        assert_eq!(report2.cell_diffs[0].reference, "B3");
        assert_eq!(report2.cell_diffs[0].kind, CellDiffKind::ValueChanged);
        let report3 = compare_workbooks(&changed_stored, &changed_deflated, &default_opts())
            .expect("compare3");
        assert!(report3.equivalent);
    }

    /// Shared strings, inline strings, booleans, error cells and formula
    /// caches parse with correct types.
    #[test]
    fn cell_types_and_shared_strings_are_parsed() {
        let archive = build_workbook_zip(SHEET1_XML, SHEET2_XML, true);
        let wb = read_workbook(&archive, &XlsxLimits::default(), XlsxSide::Left).expect("read");
        assert_eq!(
            wb.shared_strings,
            vec!["alpha".to_string(), "beta".to_string()]
        );
        let s1 = wb.sheet("Sheet1").expect("sheet1");
        assert_eq!(
            s1.cells[0].value,
            CellValue::SharedString {
                index: 0,
                value: "alpha".to_string()
            }
        );
        assert_eq!(
            s1.cells[2].value,
            CellValue::Number {
                raw: "42".to_string(),
                number: 42.0
            }
        );
        let s2 = wb.sheet("Sheet2").expect("sheet2");
        assert_eq!(
            s2.cells[0].value,
            CellValue::InlineStr {
                value: "hello".to_string()
            }
        );
        assert_eq!(s2.cells[1].value, CellValue::Bool { value: true });
        assert_eq!(s2.cells[1].display_value().as_deref(), Some("1"));

        // Error cells and formula cached strings.
        let sheet = r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheetData><row r="1"><c r="A1" t="e"><v>#DIV/0!</v></c><c r="B1" t="str"><f>"x"&amp;A1</f><v>x#DIV/0!</v></c></row></sheetData></worksheet>"#;
        let members = members_with(sheet, SHEET2_XML, WORKBOOK_XML);
        let refs: Vec<(&str, &[u8])> = members
            .iter()
            .map(|(n, c)| (n.as_str(), c.as_bytes()))
            .collect();
        let archive2 = build_zip(&refs, true);
        let wb2 = read_workbook(&archive2, &XlsxLimits::default(), XlsxSide::Left).expect("read2");
        let s = wb2.sheet("Sheet1").expect("sheet1");
        assert_eq!(
            s.cells[0].value,
            CellValue::Error {
                code: "#DIV/0!".to_string()
            }
        );
        match &s.cells[1].value {
            CellValue::Formula {
                formula,
                cached_value,
            } => {
                assert_eq!(formula, "\"x\"&A1");
                match cached_value.as_deref() {
                    Some(CellValue::InlineStr { value }) => assert_eq!(value, "x#DIV/0!"),
                    other => panic!("unexpected cached value: {other:?}"),
                }
            }
            other => panic!("expected formula, got {other:?}"),
        }
    }

    /// A sheet present on only one side is reported LeftOnly/RightOnly with
    /// per-cell differences.
    #[test]
    fn unmatched_sheets_are_reported() {
        let left_members = members_with(SHEET1_XML, SHEET2_XML, WORKBOOK_XML);
        let right_workbook = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>"#;
        let right_rels = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>"#;
        let right_members = vec![
            ("xl/workbook.xml".to_string(), right_workbook.to_string()),
            (
                "xl/_rels/workbook.xml.rels".to_string(),
                right_rels.to_string(),
            ),
            (
                "xl/sharedStrings.xml".to_string(),
                SHARED_STRINGS_XML.to_string(),
            ),
            (
                "xl/worksheets/sheet1.xml".to_string(),
                SHEET1_XML.to_string(),
            ),
        ];
        fn to_refs(m: &[(String, String)]) -> Vec<(&str, &[u8])> {
            m.iter().map(|(n, c)| (n.as_str(), c.as_bytes())).collect()
        }
        let left = build_zip(&to_refs(&left_members), true);
        let right = build_zip(&to_refs(&right_members), true);
        let report = compare_workbooks(&left, &right, &default_opts()).expect("compare");
        assert!(!report.equivalent);
        let sheet2 = report
            .sheets
            .iter()
            .find(|s| s.name == "Sheet2")
            .expect("sheet2");
        assert_eq!(sheet2.status, SheetDiffStatus::LeftOnly);
        assert_eq!(sheet2.right_position, None);
        // Sheet2's two cells are reported as left-only differences.
        let s2_diffs: Vec<&CellDiff> = report
            .cell_diffs
            .iter()
            .filter(|d| d.sheet == "Sheet2")
            .collect();
        assert_eq!(s2_diffs.len(), 2);
        assert!(s2_diffs.iter().all(|d| d.kind == CellDiffKind::LeftOnly));
    }

    /// Missing worksheet part -> MissingPart, not a panic.
    #[test]
    fn missing_worksheet_part_is_structured_error() {
        let right_workbook = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Ghost" sheetId="9" r:id="rId9"/></sheets></workbook>"#;
        // The relationship resolves to a part that is NOT in the archive,
        // so the failure must come from the missing-member path.
        let right_rels = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId9" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet9.xml"/></Relationships>"#;
        let members = [
            ("xl/workbook.xml".to_string(), right_workbook.to_string()),
            (
                "xl/_rels/workbook.xml.rels".to_string(),
                right_rels.to_string(),
            ),
            (
                "xl/sharedStrings.xml".to_string(),
                SHARED_STRINGS_XML.to_string(),
            ),
        ];
        let refs: Vec<(&str, &[u8])> = members
            .iter()
            .map(|(n, c)| (n.as_str(), c.as_bytes()))
            .collect();
        let archive = build_zip(&refs, true);
        let other = build_workbook_zip(SHEET1_XML, SHEET2_XML, true);
        let err = compare_workbooks(&other, &archive, &default_opts()).expect_err("missing part");
        assert!(matches!(err, XlsxError::MissingPart { .. }), "{err:?}");
    }

    /// A worksheet with more cells than the budget allows trips the cap.
    #[test]
    fn cell_budget_is_enforced() {
        let mut rows = String::new();
        for i in 1..=10 {
            rows.push_str(&format!(r#"<row r="{i}"><c r="A{i}"><v>{i}</v></c></row>"#));
        }
        let sheet =
            format!(r#"<worksheet {WORKBOOK_NS}><sheetData>{rows}</sheetData></worksheet>"#);
        let members = members_with(&sheet, SHEET2_XML, WORKBOOK_XML);
        let refs: Vec<(&str, &[u8])> = members
            .iter()
            .map(|(n, c)| (n.as_str(), c.as_bytes()))
            .collect();
        let archive = build_zip(&refs, false);
        let opts = XlsxDiffOptions {
            limits: XlsxLimits {
                max_cells_per_sheet: 5,
                ..XlsxLimits::default()
            },
            ..default_opts()
        };
        let err = compare_workbooks(&archive, &archive, &opts).expect_err("cell budget must trip");
        assert!(
            matches!(&err, XlsxError::BudgetExceeded { cap, .. } if cap == "max_cells_per_sheet"),
            "{err:?}"
        );
    }

    /// Stored (method 0) members accumulate against the archive-wide
    /// `max_uncompressed_bytes` budget even when each member alone is below
    /// the cumulative limit.
    #[test]
    fn stored_members_accumulate_against_uncompressed_budget() {
        let members = members_with(SHEET1_XML, SHEET2_XML, WORKBOOK_XML);
        let sizes: Vec<usize> = members.iter().map(|(_, content)| content.len()).collect();
        let max_member = *sizes.iter().max().expect("non-empty fixture");
        let total: usize = sizes.iter().sum();
        assert!(total > max_member, "fixture must span multiple members");
        // Every individual member fits, but the cumulative total exceeds the cap.
        let limit = (max_member + 1) as u64;
        assert!(limit <= total as u64);
        let refs: Vec<(&str, &[u8])> = members
            .iter()
            .map(|(n, c)| (n.as_str(), c.as_bytes()))
            .collect();
        let archive = build_zip(&refs, false);
        let opts = XlsxDiffOptions {
            limits: XlsxLimits {
                max_uncompressed_bytes: limit,
                max_member_uncompressed_bytes: None,
                max_sheet_uncompressed_bytes: None,
                ..XlsxLimits::default()
            },
            ..default_opts()
        };
        let err =
            read_workbook(&archive, &opts.limits, XlsxSide::Left).expect_err("budget must trip");
        match err {
            XlsxError::BudgetExceeded { cap, limit, side } => {
                assert_eq!(cap, "max_uncompressed_bytes");
                assert_eq!(limit, Some(max_member + 1));
                assert_eq!(side, Some(XlsxSide::Left));
            }
            other => panic!("expected BudgetExceeded, got {other:?}"),
        }
    }

    /// Shared formulas resolve follower cells by translating relative A1
    /// references while preserving `$`-anchored coordinates, and a changed
    /// follower is detected instead of silently blanking its formula.
    #[test]
    fn shared_formulas_resolve_followers_and_detect_changes() {
        let shared_sheet = r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheetData><row r="2"><c r="A2"><v>1</v></c><c r="B2"><f t="shared" ref="B2:B3" si="0">A2*2</f><v>2</v></c></row><row r="3"><c r="A3"><v>2</v></c><c r="B3"><f t="shared" si="0"/><v>4</v></c></row></sheetData></worksheet>"#;
        let members = members_with(shared_sheet, SHEET2_XML, WORKBOOK_XML);
        let refs: Vec<(&str, &[u8])> = members
            .iter()
            .map(|(n, c)| (n.as_str(), c.as_bytes()))
            .collect();
        let archive = build_zip(&refs, false);
        let wb = read_workbook(&archive, &XlsxLimits::default(), XlsxSide::Left).expect("read");
        let sheet = wb.sheet("Sheet1").expect("sheet1");
        let b2 = sheet
            .cells
            .iter()
            .find(|c| c.reference == "B2")
            .expect("B2");
        let b3 = sheet
            .cells
            .iter()
            .find(|c| c.reference == "B3")
            .expect("B3");
        assert_eq!(formula_text(b2).as_deref(), Some("A2*2"));
        match &b3.value {
            CellValue::Formula {
                formula,
                cached_value,
            } => {
                assert_eq!(formula, "A3*2");
                match cached_value.as_deref() {
                    Some(CellValue::Number { raw, .. }) => assert_eq!(raw, "4"),
                    other => panic!("unexpected cached value: {other:?}"),
                }
            }
            other => panic!("expected resolved shared formula, got {other:?}"),
        }

        // `$`-locked coordinates stay anchored; relative row/column deltas
        // shift both axes (D4 -> E5 is delta_row=1, delta_col=1).
        let anchored_sheet = r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheetData><row r="4"><c r="D4"><f t="shared" ref="D4:E5" si="1">A2+$A2+B$2+$C$3</f></c></row><row r="5"><c r="E5"><f t="shared" si="1"/></c></row></sheetData></worksheet>"#;
        let members = members_with(anchored_sheet, SHEET2_XML, WORKBOOK_XML);
        let refs: Vec<(&str, &[u8])> = members
            .iter()
            .map(|(n, c)| (n.as_str(), c.as_bytes()))
            .collect();
        let archive = build_zip(&refs, false);
        let wb = read_workbook(&archive, &XlsxLimits::default(), XlsxSide::Left).expect("read");
        let sheet = wb.sheet("Sheet1").expect("sheet1");
        let e5 = sheet
            .cells
            .iter()
            .find(|c| c.reference == "E5")
            .expect("E5");
        assert_eq!(formula_text(e5).as_deref(), Some("B3+$A3+C$2+$C$3"));

        // A master-less shared follower must stay an explicit formula
        // placeholder, never an empty formula or plain value cell.
        let orphan_sheet = r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheetData><row r="3"><c r="B3"><f t="shared" si="7"/></c></row></sheetData></worksheet>"#;
        let members = members_with(orphan_sheet, SHEET2_XML, WORKBOOK_XML);
        let refs: Vec<(&str, &[u8])> = members
            .iter()
            .map(|(n, c)| (n.as_str(), c.as_bytes()))
            .collect();
        let archive = build_zip(&refs, false);
        let wb = read_workbook(&archive, &XlsxLimits::default(), XlsxSide::Left).expect("read");
        let sheet = wb.sheet("Sheet1").expect("sheet1");
        let b3 = sheet
            .cells
            .iter()
            .find(|c| c.reference == "B3")
            .expect("B3");
        assert_eq!(formula_text(b3).as_deref(), Some("__shared_si_7"));

        // Changing the resolved follower formula is reported.
        let changed_sheet = r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheetData><row r="2"><c r="A2"><v>1</v></c><c r="B2"><f t="shared" ref="B2:B3" si="0">A2*2</f><v>2</v></c></row><row r="3"><c r="A3"><v>2</v></c><c r="B3"><f>A3*3</f><v>4</v></c></row></sheetData></worksheet>"#;
        let left = build_workbook_zip(shared_sheet, SHEET2_XML, true);
        let right = build_workbook_zip(changed_sheet, SHEET2_XML, true);
        let report = compare_workbooks(&left, &right, &default_opts()).expect("compare");
        assert!(!report.equivalent);
        let diff = report
            .cell_diffs
            .iter()
            .find(|d| d.sheet == "Sheet1" && d.reference == "B3")
            .expect("B3 diff");
        assert_eq!(diff.kind, CellDiffKind::FormulaOnlyChange);
        assert_eq!(diff.left_formula.as_deref(), Some("A3*2"));
        assert_eq!(diff.right_formula.as_deref(), Some("A3*3"));
    }

    // -- Full OOXML package (with `_rels/.rels`) + calamine regression ------

    const PACKAGE_RELS_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>"#;

    const CONTENT_TYPES_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/></Types>"#;

    fn full_package_zip(sheet1: &str, sheet2: &str, deflate: bool) -> Vec<u8> {
        let mut members = members_with(sheet1, sheet2, WORKBOOK_XML);
        members.push(("_rels/.rels".to_string(), PACKAGE_RELS_XML.to_string()));
        members.push((
            "[Content_Types].xml".to_string(),
            CONTENT_TYPES_XML.to_string(),
        ));
        let refs: Vec<(&str, &[u8])> = members
            .iter()
            .map(|(n, c)| (n.as_str(), c.as_bytes()))
            .collect();
        build_zip(&refs, deflate)
    }

    /// Standard OOXML package with `_rels/.rels`: parsed through bounded
    /// `zip::ZipArchive` and cross-validated with `calamine`, while preserving
    /// shared-string indices, `FormulaOnlyChange`, and `UncoveredFormula`.
    #[test]
    fn full_ooxml_package_with_package_rels_uses_calamine_and_bounded_zip() {
        // Equivalent standard package (deflated vs stored) compares equal.
        let left = full_package_zip(SHEET1_XML, SHEET2_XML, true);
        let right = full_package_zip(SHEET1_XML, SHEET2_XML, false);
        let report = compare_workbooks(&left, &right, &default_opts()).expect("compare");
        assert!(report.equivalent, "{:?}", report.cell_diffs);

        // SharedString.index and resolved value are preserved verbatim.
        let wb = read_workbook(&left, &XlsxLimits::default(), XlsxSide::Left).expect("read");
        let sheet1 = wb.sheet("Sheet1").expect("sheet1");
        assert_eq!(
            sheet1.cells[0].value,
            CellValue::SharedString {
                index: 0,
                value: "alpha".to_string()
            }
        );
        assert_eq!(
            sheet1.cells[1].value,
            CellValue::SharedString {
                index: 1,
                value: "beta".to_string()
            }
        );

        // Formula-only change with identical cached value stays classified
        // as FormulaOnlyChange after calamine cross-validation.
        let f_left = full_package_zip(&formula_sheet("SUM(B1:B2)", Some("42")), SHEET2_XML, true);
        let f_right = full_package_zip(&formula_sheet("SUM(B1:B3)", Some("42")), SHEET2_XML, true);
        let rep = compare_workbooks(&f_left, &f_right, &default_opts()).expect("compare formula");
        assert_eq!(rep.cell_diffs.len(), 1, "{:?}", rep.cell_diffs);
        assert_eq!(rep.cell_diffs[0].kind, CellDiffKind::FormulaOnlyChange);
        assert!(rep.uncovered_formula_sheets.is_empty());

        // Formula difference with no cached value remains UncoveredFormula.
        let u_left = full_package_zip(&formula_sheet("SUM(B1:B2)", None), SHEET2_XML, true);
        let u_right = full_package_zip(&formula_sheet("A1+1", None), SHEET2_XML, true);
        let rep_u =
            compare_workbooks(&u_left, &u_right, &default_opts()).expect("compare uncovered");
        assert_eq!(rep_u.cell_diffs.len(), 1, "{:?}", rep_u.cell_diffs);
        assert_eq!(rep_u.cell_diffs[0].kind, CellDiffKind::UncoveredFormula);
        assert_eq!(rep_u.uncovered_formula_sheets, vec!["Sheet1".to_string()]);

        // Bounded streaming budget still trips on a full package whose
        // `_rels/.rels` would otherwise let calamine touch the archive.
        let bomb = "0".repeat(1024 * 1024);
        let bomb_zip = full_package_zip(&bomb, SHEET2_XML, true);
        let opts = XlsxDiffOptions {
            limits: XlsxLimits {
                max_uncompressed_bytes: 64 * 1024,
                max_member_uncompressed_bytes: Some(64 * 1024),
                ..XlsxLimits::default()
            },
            ..default_opts()
        };
        let err = compare_workbooks(&bomb_zip, &bomb_zip, &opts).expect_err("bomb must trip");
        match err {
            XlsxError::BudgetExceeded { cap, limit, side } => {
                assert_eq!(cap, "max_member_uncompressed_bytes");
                assert_eq!(limit, Some(64 * 1024));
                assert_eq!(side, Some(XlsxSide::Left));
            }
            other => panic!("expected BudgetExceeded, got {other:?}"),
        }
    }

    /// `_rels/.rels` may point `officeDocument` to a workbook part outside
    /// the default `xl/workbook.xml` path; workbook, rels, shared strings and
    /// worksheets are then resolved relative to that relocated part.
    #[test]
    fn package_rels_relocates_workbook_part() {
        let rels = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="custom/book.xml"/></Relationships>"#;
        let wb_rels = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/><Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings" Target="sharedStrings.xml"/></Relationships>"#;
        let workbook = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/><sheet name="Sheet2" sheetId="2" r:id="rId2"/></sheets></workbook>"#;
        let members: [(&str, &str); 6] = [
            ("_rels/.rels", rels),
            ("custom/book.xml", workbook),
            ("custom/_rels/book.xml.rels", wb_rels),
            ("custom/sharedStrings.xml", SHARED_STRINGS_XML),
            ("custom/worksheets/sheet1.xml", SHEET1_XML),
            ("custom/worksheets/sheet2.xml", SHEET2_XML),
        ];
        let refs: Vec<(&str, &[u8])> = members.iter().map(|(n, c)| (*n, c.as_bytes())).collect();
        let archive = build_zip(&refs, true);
        let wb = read_workbook(&archive, &XlsxLimits::default(), XlsxSide::Left)
            .expect("relocated workbook");
        assert_eq!(wb.sheets.len(), 2);
        assert_eq!(wb.sheet("Sheet1").expect("sheet1").cells.len(), 3);
        assert_eq!(wb.sheet("Sheet2").expect("sheet2").cells.len(), 2);
        assert_eq!(
            wb.shared_strings,
            vec!["alpha".to_string(), "beta".to_string()]
        );
    }

    /// A sparse sheet carrying a cell at `XFD1048576` must stream through
    /// calamine without allocating a dense `1_048_576 x 16_384` matrix (over
    /// 400 GB), so comparison succeeds instead of panicking or OOMing.
    #[test]
    fn sparse_xfd1048576_cell_does_not_oom_via_calamine() {
        let sparse_sheet = r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><dimension ref="A1:XFD1048576"/><sheetData><row r="1"><c r="A1"><v>1</v></c></row><row r="1048576"><c r="XFD1048576"><v>2</v></c></row></sheetData></worksheet>"#;
        let archive = full_package_zip(sparse_sheet, SHEET2_XML, true);
        let report = compare_workbooks(&archive, &archive, &default_opts())
            .expect("sparse sheet must compare without dense allocation");
        assert!(report.equivalent, "{:?}", report.cell_diffs);
        let wb = read_workbook(&archive, &XlsxLimits::default(), XlsxSide::Left).expect("read");
        let sheet = wb.sheet("Sheet1").expect("Sheet1");
        assert_eq!(sheet.cells.len(), 2);
        assert_eq!(sheet.cells[0].reference, "A1");
        assert_eq!(sheet.cells[1].reference, "XFD1048576");
        assert_eq!(
            (sheet.cells[1].row, sheet.cells[1].col),
            (1_048_576, 16_384)
        );
    }

    /// The same text stored as a shared string (`t="s"` via
    /// `xl/sharedStrings.xml`) on the left and an inline string
    /// (`t="inlineStr"`) on the right compares equivalent; distinct text still
    /// reports `ValueChanged`.
    #[test]
    fn shared_string_and_inline_string_same_value_compare_equivalent() {
        let shared_sheet = r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c></row></sheetData></worksheet>"#;
        let inline_sheet = r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>alpha</t></is></c></row></sheetData></worksheet>"#;
        let inline_changed = r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>alpha2</t></is></c></row></sheetData></worksheet>"#;

        let left = full_package_zip(shared_sheet, SHEET2_XML, true);
        let wb = read_workbook(&left, &XlsxLimits::default(), XlsxSide::Left).expect("read");
        let left_cell = &wb.sheet("Sheet1").expect("sheet1").cells[0];
        assert_eq!(left_cell.type_code, "s");
        assert_eq!(
            left_cell.value,
            CellValue::SharedString {
                index: 0,
                value: "alpha".to_string(),
            }
        );

        let right = full_package_zip(inline_sheet, SHEET2_XML, true);
        let report = compare_workbooks(&left, &right, &default_opts()).expect("compare equivalent");
        assert!(report.equivalent, "{:?}", report.cell_diffs);

        let right_changed = full_package_zip(inline_changed, SHEET2_XML, true);
        let report2 =
            compare_workbooks(&left, &right_changed, &default_opts()).expect("compare changed");
        assert!(!report2.equivalent);
        let diff = report2
            .cell_diffs
            .iter()
            .find(|d| d.sheet == "Sheet1" && d.reference == "A1")
            .expect("A1 diff");
        assert_eq!(diff.kind, CellDiffKind::ValueChanged);
        assert_eq!(diff.left_value.as_deref(), Some("alpha"));
        assert_eq!(diff.right_value.as_deref(), Some("alpha2"));
    }
}
