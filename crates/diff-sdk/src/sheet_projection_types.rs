//! Core types, error formatting, and regional number normalization for sheet
//! projection and reconciliation.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;

use ca_table::regional::Regional;
use diff_core::compound_csv::parse_dec;
use serde::{Deserialize, Serialize};

use crate::ci_verdict_report::CiVerdict;
use crate::proof_bundle::ProofBundle;

/// Source container format a projection was decoded from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TableSourceFormat {
    /// Office Open XML workbook (`.xlsx`).
    Xlsx,
    /// Legacy BIFF workbook (`.xls`).
    Xls,
    /// Binary Excel workbook (`.xlsb`).
    Xlsb,
    /// OpenDocument spreadsheet (`.ods`).
    Ods,
    /// Comma-separated values.
    Csv,
    /// Tab-separated values.
    Tsv,
    /// SQLite database table.
    Sqlite,
    /// Apache Parquet file.
    Parquet,
    /// Single JSON document.
    Json,
    /// Newline-delimited JSON records.
    Jsonl,
    /// HTML table element.
    HtmlTable,
    /// Fixed-width text columns.
    FixedWidth,
}

/// Visibility state of a worksheet or container.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum SheetVisibility {
    /// The sheet is normally visible.
    #[default]
    Visible,
    /// The sheet is hidden through the normal hide command.
    Hidden,
    /// The sheet is hidden and cannot be unhidden through the normal UI.
    VeryHidden,
}

/// One projected cell, preserving the difference between absent and null.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProjectedCell {
    /// The source container does not contain this cell.
    Missing,
    /// The source cell exists with an explicit null value.
    Null,
    /// The source cell holds text.
    Text(String),
}

impl ProjectedCell {
    /// Return the text of a [`ProjectedCell::Text`] cell, else `None`.
    pub fn as_comparable_str(&self) -> Option<&str> {
        match self {
            Self::Text(text) => Some(text.as_str()),
            _ => None,
        }
    }

    /// Whether the cell is missing or null.
    pub fn is_null_or_missing(&self) -> bool {
        matches!(self, Self::Missing | Self::Null)
    }

    /// Stable label: `"missing"`, `"null"`, or `"text"`.
    pub fn distinct_kind_label(&self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Null => "null",
            Self::Text(_) => "text",
        }
    }
}

/// One projected row with its source locator and keyed cells.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectedRow {
    /// Zero-based row index within the projected table.
    pub row_index: usize,
    /// Stable locator identifying the row's source position.
    pub source_locator: String,
    /// Header name to projected cell.
    pub cells: BTreeMap<String, ProjectedCell>,
    /// Column header to normalized formula text for formula cells in this row.
    /// Formulas are trimmed and a leading `=` is stripped so `=SUM(A1:A2)`
    /// and `SUM(A1:A2)` compare identically.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub formulas: BTreeMap<String, String>,
}

/// Format-neutral table projection decoded from one source container.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SheetProjection {
    /// Source container format.
    pub source_format: TableSourceFormat,
    /// Logical sheet or table name.
    pub table_name: String,
    /// Containers available in the source for selection.
    pub available_containers: Vec<String>,
    /// Column headers in source order.
    pub headers: Vec<String>,
    /// Regional number and date conventions.
    pub regional: Regional,
    /// Visibility of the loaded worksheet or container; non-workbook formats
    /// default to [`SheetVisibility::Visible`].
    #[serde(default)]
    pub visibility: SheetVisibility,
    /// Sheet name to visibility across all containers in the workbook.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub container_visibility: BTreeMap<String, SheetVisibility>,
    /// Projected rows in source order.
    pub rows: Vec<ProjectedRow>,
}

/// Options controlling how a source container is projected.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProjectionLoadOptions {
    /// Explicit source format, or `None` to detect it.
    pub format_hint: Option<TableSourceFormat>,
    /// Container to project, or `None` for the default.
    pub container_name: Option<String>,
    /// Regional conventions used while decoding cells.
    pub regional: Regional,
    /// Maximum decoded input size in bytes.
    pub max_decoded_bytes: usize,
    /// Column widths in characters for fixed-width sources.
    pub fixed_widths: Option<Vec<u32>>,
}

impl Default for ProjectionLoadOptions {
    fn default() -> Self {
        Self {
            format_hint: None,
            container_name: None,
            regional: Regional::dot_decimal(),
            max_decoded_bytes: 32 * 1024 * 1024,
            fixed_widths: None,
        }
    }
}

/// Errors raised while loading, projecting, comparing, or editing a sheet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SheetProjectionError {
    /// Reading source bytes failed.
    Io(String),
    /// Decoding or parsing failed.
    Decode(String),
    /// A requested container is absent.
    MissingContainer(String),
    /// A required column is absent.
    MissingColumn(String),
    /// A numeric tolerance is invalid.
    InvalidTolerance(String),
    /// Writing the edited output failed.
    Write(String),
}

impl fmt::Display for SheetProjectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(message) => write!(f, "io error: {message}"),
            Self::Decode(message) => write!(f, "decode error: {message}"),
            Self::MissingContainer(name) => write!(f, "missing container: {name}"),
            Self::MissingColumn(name) => write!(f, "missing column: {name}"),
            Self::InvalidTolerance(message) => write!(f, "invalid tolerance: {message}"),
            Self::Write(message) => write!(f, "write error: {message}"),
        }
    }
}

impl std::error::Error for SheetProjectionError {}

/// Options controlling cell-level comparison of two projections.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ProjectionDiffOptions {
    /// Columns used to pair rows.
    pub key_columns: Vec<String>,
    /// Optional absolute numeric tolerance string.
    pub numeric_tolerance: Option<String>,
    /// Whether missing cells compare equal to null cells.
    pub treat_missing_as_null: bool,
}

/// One differing cell between two projections.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectedCellDiff {
    /// Row key of the differing row.
    pub key: String,
    /// Column of the differing cell.
    pub column: String,
    /// Kind label on the left side.
    pub left_kind: String,
    /// Kind label on the right side.
    pub right_kind: String,
    /// Left value, when comparable.
    pub left_value: Option<String>,
    /// Right value, when comparable.
    pub right_value: Option<String>,
    /// Human-readable reason for the difference.
    pub reason: String,
}

/// Result of reconciling two projections.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectionReconcileReport {
    /// Format of the left projection.
    pub left_format: TableSourceFormat,
    /// Format of the right projection.
    pub right_format: TableSourceFormat,
    /// Columns used to pair rows.
    pub key_columns: Vec<String>,
    /// Number of paired rows.
    pub matched_rows: usize,
    /// Keys present only on the left.
    pub left_only_keys: Vec<String>,
    /// Keys present only on the right.
    pub right_only_keys: Vec<String>,
    /// Cell-level differences among paired rows.
    pub cell_diffs: Vec<ProjectedCellDiff>,
    /// Whether both projections are equivalent.
    pub equivalent: bool,
}

/// Result of one in-place edit over a byte range.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InPlaceEditResult {
    /// Start offset of the replaced range.
    pub edited_range_start: usize,
    /// End offset of the replaced range.
    pub edited_range_end: usize,
    /// Replacement text inserted for the range.
    pub replacement_text: String,
    /// Output size in bytes before the edit.
    pub bytes_before: usize,
    /// Output size in bytes after the edit.
    pub bytes_after: usize,
}

/// Receipt tying a sheet reconciliation to its verdict and proof bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SheetReconcileReceipt {
    /// Machine verdict for the reconciliation run.
    pub verdict: CiVerdict,
    /// Offline verifiable evidence bundle.
    pub proof_bundle: ProofBundle,
    /// Masked JSON view safe for sharing.
    pub masked_view: serde_json::Value,
}

/// Normalize a regional decimal string into canonical ASCII decimal form.
///
/// Leading and trailing whitespace is trimmed and an optional leading `+` or
/// `-` is preserved. At most one regional decimal separator is accepted and
/// rewritten as `.`. The regional thousands separator is removed only from
/// valid grouped integer digits (a one-to-three digit leading group followed
/// by three-digit groups). Returns `None` unless `parse_dec` accepts the
/// canonical result.
pub fn normalize_regional_number(raw: &str, regional: &Regional) -> Option<String> {
    let trimmed = raw.trim();
    let (sign, rest) = match trimmed.as_bytes().first().copied() {
        Some(b'+') => ("+", &trimmed[1..]),
        Some(b'-') => ("-", &trimmed[1..]),
        _ => ("", trimmed),
    };
    let mut parts = rest.split(regional.decimal_separator);
    let integer_digits = strip_thousands_grouping(parts.next()?, regional.thousands_separator)?;
    let fraction = parts.next();
    if parts.next().is_some() || fraction.is_some_and(|text| !plain_digits(text)) {
        return None;
    }
    let mut canonical = String::with_capacity(trimmed.len());
    canonical.push_str(sign);
    canonical.push_str(&integer_digits);
    if let Some(fraction) = fraction {
        canonical.push('.');
        canonical.push_str(fraction);
    }
    parse_dec(&canonical).is_some().then_some(canonical)
}

fn strip_thousands_grouping(integer: &str, thousands: Option<char>) -> Option<String> {
    let Some(separator) = thousands.filter(|separator| integer.contains(*separator)) else {
        if !plain_digits(integer) {
            return None;
        }
        return Some(integer.to_string());
    };
    let mut groups = integer.split(separator);
    let first = groups.next()?;
    if first.len() > 3 || !plain_digits(first) {
        return None;
    }
    let mut digits = String::with_capacity(integer.len());
    digits.push_str(first);
    for group in groups {
        if group.len() != 3 || !plain_digits(group) {
            return None;
        }
        digits.push_str(group);
    }
    Some(digits)
}

fn plain_digits(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_regional_number_handles_signs_separators_and_large_integers() {
        let comma = Regional::comma_decimal();
        assert_eq!(
            normalize_regional_number("1.234,56", &comma).as_deref(),
            Some("1234.56")
        );
        assert_eq!(
            normalize_regional_number("-0,50", &comma).as_deref(),
            Some("-0.50")
        );
        assert_eq!(normalize_regional_number("1.2.3", &comma), None);
        let dot = Regional::dot_decimal();
        assert_eq!(
            normalize_regional_number("1,234.56", &dot).as_deref(),
            Some("1234.56")
        );
        let huge = "12345678901234567890123456789012345";
        assert_eq!(normalize_regional_number(huge, &dot).as_deref(), Some(huge));
    }
}
