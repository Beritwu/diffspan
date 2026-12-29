//! Keyed CSV table comparison over `ca-table` with exact decimal tolerance.
//!
//! # Decoding and parsing
//!
//! Both inputs are decoded as strict UTF-8 (left first, then right); lossy
//! decoding is never used. A decode error reports the exact invalid byte span
//! of that side. The decoded text is parsed as a delimited table with a header
//! row on both sides: comma-separated by default, or separated by
//! [`CsvRules::delimiter`] when set. Line terminators, the quote character and
//! NUL are refused as delimiters. A parse that records a quoting warning (an
//! unterminated qualifier, text after a closing quote or a truncated field) is
//! rejected as a corrupt-input decode error carrying the warning's byte offset,
//! so corrupt cells never compare as equivalent. Surrounding whitespace is
//! never treated as a delimiter, so an unquoted `alice` and `  alice  ` differ.
//! A parse error caused by the table engine's hard limits is reported as a
//! limits failure.
//!
//! # Rules
//!
//! The configured key column (`rules.key`) and value column (`rules.column`)
//! must both appear exactly once in the left and right headers, matched
//! exactly and case-sensitively. Missing or duplicated required columns and
//! invalid numeric tolerances are reported as invalid-rule failures. Columns
//! are paired explicitly by exact header text so a right column whose name
//! differs only by case or whitespace cannot steal another column's match;
//! only a header cell that exists and is empty (an explicit `""` or an empty
//! trailing field) counts as unnamed and pairs by unnamed order, while cells
//! past the header width are out-of-bounds extras that never join the pairing,
//! and unmatched named columns stay unmapped on the side that lacks the name.
//!
//! The per-item decode budget (`Limits::decode_item_bytes`) is enforced on
//! the header row before the data rows, then on each data row in left-then-
//! right order. The header span covers the raw header bytes (BOM excluded,
//! terminator excluded) and quoted fields may span physical lines.
//!
//! Rows are paired by the key column as exact text. When the rules allow
//! reordering, both sides are sorted by key first; otherwise crossing pairs
//! are not matched. A key that occurs more than once on either side is always
//! refused as ambiguous, because no deterministic pairing policy is selected.
//!
//! # Numeric tolerance
//!
//! The value column of type [`CsvColumnType::Decimal`] is parsed with
//! `ca_table`'s exact decimal reader using a dot decimal separator. The
//! optional absolute tolerance is parsed the same way and must be non-negative;
//! it is never converted to binary floating point. A difference is minor when
//! it is less than or equal to the tolerance (closed interval). Equal numeric
//! values written differently are minor, except when either spelling carries a
//! leading-zero integer, which is important; the leading-zero rule applies in
//! the tolerance branch as well, so `007` vs `7` and `007` vs `7.01` are both
//! important. When two values differ by an exponent spread wider than the
//! engine decimal's fixed-precision limit, the difference is computed with an
//! exact digit-grid comparison instead of being assumed important. A value that
//! fails to parse falls back to exact text comparison and is recorded as a
//! [`TypeFallback`] for each side whose cell failed, even when the two texts
//! are equal.
//!
//! # Changes and spans
//!
//! Row-level changes for unpaired rows carry the whole row source range (the
//! terminator excluded) as their location. Cell-level changes carry the raw
//! cell source range, including quotes, surrounding whitespace and embedded
//! newlines; values are the decoded cell text. Locations never guess physical
//! line numbers, so multiline fields stay mapped to their original bytes.
//! Record numbers are one-based data record numbers with the header excluded,
//! in original file order. A column that exists on only one side is reported
//! per row when any paired row holds a non-empty cell in it, and as a single
//! schema-level change otherwise.
//!
//! Cancellation is polled at entry, while checking the per-row decode budget,
//! during the upstream alignment call and while comparing cells.

use crate::model::*;
use crate::Cancel;
use ca_table::align::align_cancellable;
use ca_table::schema::ManualColumnPair;
use ca_table::value::{has_leading_zero_integer, parse_number};
use ca_table::{
    CellRef, ColumnAlignment, ColumnHandling, ColumnType, Decimal, DuplicateKey, FieldSyntax,
    FirstLineContains, ParseOptions, ParseWarning, Regional, RowAlignOptions, RowPair, Schema,
    SchemaSettings, Table, TableError,
};
use std::collections::BTreeMap;

/// Adapter identifier recorded in results produced by this layer.
pub const CSV_ADAPTER_VERSION: &str = "csv-table/1";

/// Rows or cells processed between two cancellation polls.
const CANCEL_POLL_STRIDE: usize = 256;

/// Outcome of the semantic CSV layer before engine-side pagination limits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CsvComparison {
    /// Whether both sides are equivalent under the rules: no change is
    /// [`Importance::Major`].
    pub equivalent: bool,
    /// Located changes in result order.
    pub changes: Vec<Change>,
    /// Cells that failed to parse as their configured type and fell back to
    /// exact text comparison.
    pub type_fallbacks: Vec<TypeFallback>,
}

/// Failure of the semantic CSV layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CsvFailure {
    /// The caller raised the cancellation flag.
    Cancelled,
    /// A rule is invalid for the input, for example a missing header column,
    /// a negative tolerance or a non-decimal tolerance string.
    InvalidRule {
        /// Detail message.
        message: String,
    },
    /// One side is not valid UTF-8.
    DecodeError {
        /// Which side failed.
        side: Side,
        /// Original byte span of the invalid sequence.
        span: ByteSpan,
        /// Detail message.
        message: String,
    },
    /// A resource budget was exceeded while decoding or parsing the table.
    LimitExceeded {
        /// Which budget, when it is a caller budget rather than a table engine
        /// internal bound.
        kind: Option<LimitKind>,
        /// Which side, if any.
        side: Option<Side>,
        /// Original span, if any.
        span: Option<ByteSpan>,
        /// Detail message.
        message: String,
    },
    /// A key column value occurs more than once on at least one side, so row
    /// pairing would be ambiguous.
    AmbiguousKey {
        /// Detail message listing the duplicate keys.
        message: String,
    },
}

/// Compare two byte inputs as delimited tables under `rules`.
///
/// See the module documentation for the decoding, parsing, pairing, tolerance
/// and span contract. Cancellation is polled at entry, every
/// `CANCEL_POLL_STRIDE` rows while checking the decode budget, inside the
/// upstream alignment call and every `CANCEL_POLL_STRIDE` cells while
/// comparing rows.
pub fn compare_csv(
    left_input: &[u8],
    right_input: &[u8],
    rules: &CsvRules,
    limits: &Limits,
    cancel: &dyn Cancel,
) -> Result<CsvComparison, CsvFailure> {
    if cancel.is_cancelled() {
        return Err(CsvFailure::Cancelled);
    }

    let left_text = decode_utf8(Side::Left, left_input)?;
    let right_text = decode_utf8(Side::Right, right_input)?;
    if cancel.is_cancelled() {
        return Err(CsvFailure::Cancelled);
    }

    if let Some(delimiter) = rules.delimiter {
        validate_delimiter(delimiter)?;
    }
    let mut options = match rules.delimiter {
        Some(delimiter) => ParseOptions {
            syntax: FieldSyntax::delimited([delimiter]),
            ..ParseOptions::default()
        },
        None => ParseOptions::comma_separated(),
    };
    // Surrounding whitespace must never be treated as a delimiter, so an
    // unquoted `alice` and `  alice  ` stay different cells.
    if let FieldSyntax::Delimited {
        surrounding_whitespace_is_delimiter,
        ..
    } = &mut options.syntax
    {
        *surrounding_whitespace_is_delimiter = false;
    }
    options.first_line_contains = FirstLineContains::ColumnNames;

    let left_table = parse_table(Side::Left, left_text, &options)?;
    if cancel.is_cancelled() {
        return Err(CsvFailure::Cancelled);
    }
    let right_table = parse_table(Side::Right, right_text, &options)?;
    if cancel.is_cancelled() {
        return Err(CsvFailure::Cancelled);
    }

    let left_header = require_header(&left_table, Side::Left)?;
    let right_header = require_header(&right_table, Side::Right)?;
    let empty_value_column = rules.column.is_empty();
    if empty_value_column && rules.absolute_tolerance.is_some() {
        return Err(CsvFailure::InvalidRule {
            message: "absolute_tolerance requires a non-empty value column".to_string(),
        });
    }
    for (side, header) in [(Side::Left, left_header), (Side::Right, right_header)] {
        ensure_unique_column(header, &rules.key, "key", side)?;
        if !empty_value_column {
            ensure_unique_column(header, &rules.column, "value", side)?;
        }
    }
    let key_left = find_column(left_header, &rules.key)
        .ok_or_else(|| missing_column("key", &rules.key, Side::Left))?;
    find_column(right_header, &rules.key)
        .ok_or_else(|| missing_column("key", &rules.key, Side::Right))?;
    let value_left = if empty_value_column {
        None
    } else {
        let value_left_index = find_column(left_header, &rules.column)
            .ok_or_else(|| missing_column("value", &rules.column, Side::Left))?;
        find_column(right_header, &rules.column)
            .ok_or_else(|| missing_column("value", &rules.column, Side::Right))?;
        if key_left == value_left_index {
            return Err(CsvFailure::InvalidRule {
                message: format!(
                    "key column `{}` and value column `{}` must be different columns",
                    rules.key, rules.column
                ),
            });
        }
        Some(value_left_index)
    };

    let regional = Regional::dot_decimal();
    let tolerance = if !empty_value_column && rules.value_type == CsvColumnType::Decimal {
        parse_tolerance(rules.absolute_tolerance.as_deref(), &regional)?
    } else {
        None
    };
    let tolerance_text = if tolerance.is_some() {
        rules.absolute_tolerance.as_deref()
    } else {
        None
    };

    let delimiter = rules.delimiter.unwrap_or(',');
    check_decode_budget(&left_table, Side::Left, delimiter, limits, cancel)?;
    check_decode_budget(&right_table, Side::Right, delimiter, limits, cancel)?;
    if cancel.is_cancelled() {
        return Err(CsvFailure::Cancelled);
    }

    let key_index = usize_to_u32(key_left)?;
    let mut handling = BTreeMap::new();
    handling.insert(
        key_index,
        ColumnHandling {
            key: true,
            use_default: false,
            column_type: ColumnType::Text,
            ..ColumnHandling::default()
        },
    );
    if let Some(value_left_index) = value_left {
        let value_column_index = usize_to_u32(value_left_index)?;
        let value_column_type = match rules.value_type {
            CsvColumnType::Decimal => ColumnType::Number,
            CsvColumnType::Text => ColumnType::Text,
        };
        handling.insert(
            value_column_index,
            ColumnHandling {
                key: false,
                use_default: false,
                column_type: value_column_type,
                numeric_tolerance: 0.0,
                ..ColumnHandling::default()
            },
        );
    }
    let custom_pairs = exact_column_pairs(&left_table, &right_table, left_header, right_header);
    let settings = SchemaSettings {
        alignment: ColumnAlignment::Custom,
        default_handling: ColumnHandling {
            column_type: ColumnType::Text,
            ..ColumnHandling::default()
        },
        handling,
        custom: custom_pairs,
        left_regional: regional.clone(),
        right_regional: regional.clone(),
        ..SchemaSettings::default()
    };
    let schema = Schema::build(&left_table, &right_table, &settings);

    let align_options = RowAlignOptions {
        sort_rows_before_alignment: matches!(rules.order, CsvRowOrder::Unordered),
        ..RowAlignOptions::default()
    };
    let alignment = align_cancellable(&left_table, &right_table, &schema, &align_options, cancel)
        .map_err(alignment_failure)?;
    if cancel.is_cancelled() {
        return Err(CsvFailure::Cancelled);
    }

    if !alignment.duplicate_keys.is_empty() || alignment.duplicate_keys_dropped > 0 {
        return Err(CsvFailure::AmbiguousKey {
            message: duplicate_key_message(
                &alignment.duplicate_keys,
                alignment.duplicate_keys_dropped,
            ),
        });
    }

    let context = ChangeContext {
        left: &left_table,
        right: &right_table,
        schema: &schema,
        key_left_col: schema.columns.get(key_left).and_then(|column| column.left),
        key_right_col: schema.columns.get(key_left).and_then(|column| column.right),
        value_index: value_left,
        decimal_value: rules.value_type == CsvColumnType::Decimal,
        tolerance: tolerance.as_ref(),
        tolerance_text,
        regional: &regional,
    };
    let (changes, type_fallbacks) = context.build_changes(&alignment.pairs, cancel)?;
    let equivalent = !changes
        .iter()
        .any(|change| change.importance == Importance::Major);

    Ok(CsvComparison {
        equivalent,
        changes,
        type_fallbacks,
    })
}

/// Strictly decode one side, reporting the exact invalid byte range.
fn decode_utf8(side: Side, bytes: &[u8]) -> Result<&str, CsvFailure> {
    match std::str::from_utf8(bytes) {
        Ok(text) => Ok(text),
        Err(error) => {
            let valid = error.valid_up_to().min(bytes.len());
            let error_len = error
                .error_len()
                .unwrap_or_else(|| bytes.len().saturating_sub(valid));
            let end = valid.saturating_add(error_len.max(1)).min(bytes.len());
            Err(CsvFailure::DecodeError {
                side,
                span: ByteSpan::new(valid as u64, end as u64),
                message: format!(
                    "{} input is not valid UTF-8 at byte offset {}: {}",
                    side.as_str(),
                    valid,
                    error
                ),
            })
        }
    }
}

/// Parse one side and map table engine errors onto CSV failures.
///
/// A parse that succeeds but records warnings (AUD-003) is rejected too: a
/// corrupt quoted field such as `1,"10.00"999999_CORRUPT` must never reach
/// the comparison as an equivalent table. Warnings are mapped onto
/// [`CsvFailure::DecodeError`] so the engine reports a decode failure with
/// the exact invalid byte offset: `state=Failed` (or byte fallback), semantic
/// `Unknown`, a non-empty error carrying the offset, while the byte-layer
/// verdict is preserved.
fn parse_table(side: Side, text: &str, options: &ParseOptions) -> Result<Table, CsvFailure> {
    let table = ca_table::parse(text, options).map_err(|error| match error {
        TableError::Cancelled => CsvFailure::Cancelled,
        TableError::InvalidSettings { what, detail } => CsvFailure::InvalidRule {
            message: format!(
                "{} input has invalid parse settings ({what}): {detail}",
                side.as_str()
            ),
        },
        TableError::TooLarge { .. }
        | TableError::TooManyCells { .. }
        | TableError::TooManyRows { .. }
        | TableError::ComparisonTooLarge { .. } => CsvFailure::LimitExceeded {
            kind: None,
            side: Some(side),
            span: None,
            message: format!(
                "{} input exceeds the table engine limit: {error}",
                side.as_str()
            ),
        },
        other => CsvFailure::InvalidRule {
            message: format!("{} input could not be parsed: {other}", side.as_str()),
        },
    })?;
    if let Some(warning) = table.warnings().first() {
        return Err(corrupt_parse_warning(side, warning));
    }
    Ok(table)
}

/// Map a table-engine parse warning onto a corrupt-input decode failure whose
/// message and span carry the warning's byte offset.
fn corrupt_parse_warning(side: Side, warning: &ParseWarning) -> CsvFailure {
    let (offset, detail) = match warning {
        ParseWarning::UnterminatedQualifier { offset } => (
            *offset as u64,
            "a quote opens a field that is never closed".to_string(),
        ),
        ParseWarning::TextAfterQualifier { offset } => (
            *offset as u64,
            "unexpected text follows a closing quote; a quoted field must end the cell".to_string(),
        ),
        other => (0u64, format!("corrupt quoted field ({other:?})")),
    };
    let span = ByteSpan::new(offset, offset.saturating_add(1));
    CsvFailure::DecodeError {
        side,
        span,
        message: format!(
            "{} input is corrupt and was rejected at byte offset {offset}: {detail}",
            side.as_str()
        ),
    }
}

/// Map an alignment error onto a CSV failure.
fn alignment_failure(error: TableError) -> CsvFailure {
    match error {
        TableError::Cancelled => CsvFailure::Cancelled,
        TableError::InvalidSettings { what, detail } => CsvFailure::InvalidRule {
            message: format!("row alignment failed: invalid {what}: {detail}"),
        },
        TableError::TooLarge { .. }
        | TableError::TooManyCells { .. }
        | TableError::TooManyRows { .. }
        | TableError::ComparisonTooLarge { .. } => CsvFailure::LimitExceeded {
            kind: None,
            side: None,
            span: None,
            message: format!("row alignment exceeds the table engine limit: {error}"),
        },
        other => CsvFailure::InvalidRule {
            message: format!("row alignment failed: {other}"),
        },
    }
}

/// Require a table to have a header row.
fn require_header(table: &Table, side: Side) -> Result<&[String], CsvFailure> {
    table.header().ok_or_else(|| CsvFailure::InvalidRule {
        message: format!(
            "{} input has no header row; the first line must name the columns",
            side.as_str()
        ),
    })
}

/// Find a column by exact, case-sensitive header text.
fn find_column(header: &[String], name: &str) -> Option<usize> {
    header.iter().position(|cell| cell == name)
}

/// Refuse a required key or value column name that appears more than once in
/// a header, so exact header indices stay unambiguous.
fn ensure_unique_column(
    header: &[String],
    name: &str,
    role: &str,
    side: Side,
) -> Result<(), CsvFailure> {
    let occurrences = header.iter().filter(|cell| *cell == name).count();
    if occurrences > 1 {
        return Err(CsvFailure::InvalidRule {
            message: format!(
                "{role} column `{name}` appears {occurrences} times in the {} header",
                side.as_str()
            ),
        });
    }
    Ok(())
}

/// Pair comparison columns explicitly by exact header text, keeping left file
/// order first and appending right-only columns afterwards. `ca-table`'s
/// built-in name pairing folds case and whitespace, which could let a
/// differently-spelled column steal the key or value match. Columns without a
/// header name (an empty trailing field or cells past the header width) pair
/// by unnamed order so identical ragged inputs stay equivalent. A synthetic
/// fallback name for such a column is never allowed to collide with a real
/// header name (AUD-030 / AUD-016): named columns always match by exact text
/// first, and only genuinely unnamed columns fall through to the unnamed queue.
fn exact_column_pairs(
    left: &Table,
    right: &Table,
    left_header: &[String],
    right_header: &[String],
) -> Vec<ManualColumnPair> {
    fn header_name(header: &[String], index: usize) -> Option<&str> {
        header
            .get(index)
            .map(String::as_str)
            .filter(|name| !name.is_empty())
    }

    let left_count = left.column_count();
    let right_count = right.column_count();
    let mut used_right = vec![false; right_count];
    let unnamed_right: Vec<usize> = (0..right_count)
        .filter(|&index| header_name(right_header, index).is_none())
        .collect();
    let mut unnamed_cursor = 0usize;
    let mut pairs = Vec::with_capacity(left_count.max(right_count));
    for left_index in 0..left_count {
        let matched = match header_name(left_header, left_index) {
            Some(name) => (0..right_count).find(|&right_index| {
                !used_right[right_index] && header_name(right_header, right_index) == Some(name)
            }),
            None => {
                let mut found = None;
                while unnamed_cursor < unnamed_right.len() {
                    let right_index = unnamed_right[unnamed_cursor];
                    unnamed_cursor += 1;
                    if !used_right[right_index] {
                        found = Some(right_index);
                        break;
                    }
                }
                found
            }
        };
        if let Some(right_index) = matched {
            used_right[right_index] = true;
        }
        pairs.push(ManualColumnPair {
            left: u32::try_from(left_index).ok(),
            right: matched.and_then(|index| u32::try_from(index).ok()),
            ..ManualColumnPair::default()
        });
    }
    for (right_index, &used) in used_right.iter().enumerate() {
        if !used {
            pairs.push(ManualColumnPair {
                left: None,
                right: u32::try_from(right_index).ok(),
                ..ManualColumnPair::default()
            });
        }
    }
    pairs
}

/// Build an invalid-rule failure naming the missing column and side.
fn missing_column(role: &str, column: &str, side: Side) -> CsvFailure {
    CsvFailure::InvalidRule {
        message: format!(
            "{role} column `{column}` was not found in the {} header",
            side.as_str()
        ),
    }
}

/// Convert a column index into the `u32` used by schema settings.
fn usize_to_u32(value: usize) -> Result<u32, CsvFailure> {
    u32::try_from(value).map_err(|_| CsvFailure::InvalidRule {
        message: "column index exceeds the table engine address range".to_string(),
    })
}

/// Refuse delimiters that can never describe a delimited field layout.
///
/// Line terminators and the quote character cannot be field delimiters, and
/// NUL is not valid text content; accepting them would make every row
/// degenerate. The failure message names the rejected `delimiter`.
fn validate_delimiter(delimiter: char) -> Result<(), CsvFailure> {
    let rejected = matches!(delimiter, '\n' | '\r' | '"' | '\0');
    if rejected {
        return Err(CsvFailure::InvalidRule {
            message: format!(
                "rules.delimiter `{delimiter:?}` is not allowed as a field delimiter: \
                 line terminators, the quote character and NUL cannot delimit fields"
            ),
        });
    }
    Ok(())
}

/// Parse the configured absolute tolerance as an exact non-negative decimal.
fn parse_tolerance(
    tolerance: Option<&str>,
    regional: &Regional,
) -> Result<Option<Decimal>, CsvFailure> {
    let Some(text) = tolerance else {
        return Ok(None);
    };
    let Some(value) = parse_number(text.trim(), regional) else {
        return Err(CsvFailure::InvalidRule {
            message: format!("absolute_tolerance `{text}` is not a valid decimal"),
        });
    };
    if value.is_negative() {
        return Err(CsvFailure::InvalidRule {
            message: format!("absolute_tolerance `{text}` must not be negative"),
        });
    }
    Ok(Some(value))
}

/// A normalized base-ten decimal magnitude: `value = sign * digits * 10^exp10`
/// with `digits` free of leading and trailing zeros. Used only for the exact
/// fallback when the engine cannot form the difference of two values whose
/// exponent spread exceeds its fixed-precision limit (AUD-004).
#[derive(Clone, PartialEq, Eq)]
struct ScientificDecimal {
    negative: bool,
    /// Significant digits as decimal text, zeros stripped from both ends.
    digits: String,
    /// Power of ten applied to `digits`.
    exp10: i64,
}

/// Largest digit-grid width the exact decimal fallback is prepared to build.
/// Exponent spreads beyond this keep the conservative `Major` verdict instead
/// of allocating unbounded buffers.
const EXACT_DECIMAL_MAX_SCALE: usize = 8192;

/// Parse a decimal cell text into its normalized scientific form.
///
/// Accepts an optional sign, digits with an optional fractional part and an
/// optional `e`/`E` exponent, where the value is `sign * digits * 10^exp10`
/// with leading and trailing zeros stripped from `digits`. Returns `None` when
/// the text is not a finite decimal or needs a grid wider than
/// [`EXACT_DECIMAL_MAX_SCALE`].
fn parse_scientific_decimal(text: &str) -> Option<ScientificDecimal> {
    let mut rest = text.trim();
    let negative = match rest.as_bytes().first() {
        Some(b'-') => {
            rest = &rest[1..];
            true
        }
        Some(b'+') => {
            rest = &rest[1..];
            false
        }
        _ => false,
    };
    let mut digits = String::new();
    // Position of the decimal point relative to the first mantissa digit, in
    // digits: `frac_len` counts digits after the point.
    let mut frac_len: i64 = 0;
    let mut seen_point = false;
    let mut mantissa_end = 0usize;
    for (index, ch) in rest.char_indices() {
        if ch == '.' {
            if seen_point {
                return None;
            }
            seen_point = true;
            mantissa_end = index + 1;
            continue;
        }
        if !ch.is_ascii_digit() {
            break;
        }
        if seen_point {
            frac_len += 1;
        }
        digits.push(ch);
        mantissa_end = index + 1;
    }
    if digits.is_empty() {
        return None;
    }
    let after_mantissa = &rest[mantissa_end..];
    // Optional exponent.
    let mut exp10: i64 = 0;
    if let Some(exp_part) = after_mantissa.strip_prefix(['e', 'E']) {
        let mut exp_sign = 1i64;
        let mut exp_text = exp_part;
        if let Some(stripped) = exp_text.strip_prefix('+') {
            exp_text = stripped;
        } else if let Some(stripped) = exp_text.strip_prefix('-') {
            exp_sign = -1;
            exp_text = stripped;
        }
        if exp_text.is_empty() || !exp_text.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let mut magnitude: i64 = 0;
        for ch in exp_text.bytes() {
            magnitude = magnitude
                .checked_mul(10)?
                .checked_add(i64::from(ch - b'0'))?;
            if magnitude > EXACT_DECIMAL_MAX_SCALE as i64 * 2 {
                return None;
            }
        }
        exp10 = exp_sign.checked_mul(magnitude)?;
    } else if !after_mantissa.is_empty() {
        return None;
    }
    // Fold the fractional part into the exponent, then strip zeros. Leading
    // zeros in `digits` do not change the integer value of the digit string,
    // so only trailing zeros adjust the exponent.
    exp10 = exp10.checked_sub(frac_len)?;
    digits = digits.trim_start_matches('0').to_string();
    let trailing = digits.len() - digits.trim_end_matches('0').len();
    exp10 = exp10.checked_add(i64::try_from(trailing).ok()?)?;
    digits.truncate(digits.len() - trailing);
    if digits.is_empty() {
        // The value is exactly zero; keep a canonical zero form.
        return Some(ScientificDecimal {
            negative: false,
            digits: String::from("0"),
            exp10: 0,
        });
    }
    if exp10 > EXACT_DECIMAL_MAX_SCALE as i64 || exp10 < -(EXACT_DECIMAL_MAX_SCALE as i64) {
        return None;
    }
    Some(ScientificDecimal {
        negative,
        digits,
        exp10,
    })
}

/// Compare two exact decimal texts against an absolute tolerance when the
/// engine could not form their difference (AUD-004).
///
/// Same-sign values whose magnitudes are both within the tolerance differ by
/// at most `max(|a|, |b|) <= tolerance`, which is `Minor`. Otherwise the exact
/// difference is computed on aligned digit grids and compared with the
/// tolerance: within it is `Minor`, beyond it is `Major`. Values outside the
/// prepared scale keep the conservative `Major` verdict.
fn exact_difference_importance(
    left_text: &str,
    right_text: &str,
    tolerance_raw: &str,
) -> Importance {
    let Some(tolerance_decimal) = parse_scientific_decimal(tolerance_raw) else {
        return Importance::Major;
    };
    let (Some(left), Some(right)) = (
        parse_scientific_decimal(left_text),
        parse_scientific_decimal(right_text),
    ) else {
        return Importance::Major;
    };
    if left.negative != right.negative {
        // Opposite signs: |a - b| = |a| + |b| >= max(|a|, |b|). When either
        // magnitude exceeds the tolerance the sum does too; when both are
        // within it the sum can still exceed it, so compare exactly.
        if !magnitude_within_tolerance(&left, &tolerance_decimal)
            || !magnitude_within_tolerance(&right, &tolerance_decimal)
        {
            return Importance::Major;
        }
        return match exact_abs_difference_within(&left, &right, &tolerance_decimal) {
            Some(true) => Importance::Minor,
            _ => Importance::Major,
        };
    }
    if magnitude_within_tolerance(&left, &tolerance_decimal)
        && magnitude_within_tolerance(&right, &tolerance_decimal)
    {
        // |a - b| <= max(|a|, |b|) <= tolerance.
        return Importance::Minor;
    }
    match exact_abs_difference_within(&left, &right, &tolerance_decimal) {
        Some(true) => Importance::Minor,
        _ => Importance::Major,
    }
}

/// Whether `value <= tolerance` for non-negative magnitudes.
fn magnitude_within_tolerance(value: &ScientificDecimal, tolerance: &ScientificDecimal) -> bool {
    compare_magnitudes(value, tolerance) != std::cmp::Ordering::Greater
}

/// Order two non-negative magnitudes by decimal order, then digit by digit.
fn compare_magnitudes(left: &ScientificDecimal, right: &ScientificDecimal) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    // Canonical zero stores `digits = "0"` with `exp10 = 0`, so its order
    // count would be 1 while a value like `0.5` has order count 0. Handle
    // zeros explicitly before comparing decimal orders.
    match (left.digits == "0", right.digits == "0") {
        (true, true) => return Ordering::Equal,
        (true, false) => return Ordering::Less,
        (false, true) => return Ordering::Greater,
        (false, false) => {}
    }
    // Decimal order of magnitude: number of digits before the point.
    let left_order = left.digits.len() as i64 + left.exp10;
    let right_order = right.digits.len() as i64 + right.exp10;
    match left_order.cmp(&right_order) {
        Ordering::Equal => {}
        other => return other,
    }
    // Same order: compare the digit strings, padding the shorter with zeros.
    let length = left.digits.len().max(right.digits.len());
    for index in 0..length {
        let left_digit = left.digits.as_bytes().get(index).copied().unwrap_or(b'0');
        let right_digit = right.digits.as_bytes().get(index).copied().unwrap_or(b'0');
        match left_digit.cmp(&right_digit) {
            Ordering::Equal => {}
            other => return other,
        }
    }
    Ordering::Equal
}

/// Exact `|left - right| <= tolerance` for two magnitudes on a common grid.
///
/// Every value is expanded into a little-endian digit buffer aligned at the
/// smallest exponent of the three operands; the grid width is capped by
/// [`EXACT_DECIMAL_MAX_SCALE`]. Opposite-signed operands add their magnitudes,
/// while same-signed operands subtract them with borrow; the resulting
/// magnitude is compared digit by digit with the expanded tolerance. Returns
/// `None` when the grid would be too wide or the tolerance is negative,
/// leaving the caller on `Major`.
fn exact_abs_difference_within(
    left: &ScientificDecimal,
    right: &ScientificDecimal,
    tolerance: &ScientificDecimal,
) -> Option<bool> {
    if tolerance.negative {
        return None;
    }
    let min_exp = left.exp10.min(right.exp10).min(tolerance.exp10);
    let width_of = |value: &ScientificDecimal| -> Option<usize> {
        let shift = value.exp10.checked_sub(min_exp)?;
        let shift = usize::try_from(shift).ok()?;
        value.digits.len().checked_add(shift)
    };
    let width = width_of(left)?
        .max(width_of(right)?)
        .max(width_of(tolerance)?);
    if width > EXACT_DECIMAL_MAX_SCALE {
        return None;
    }
    // One extra digit holds a carry out of the top grid digit when opposite
    // signs add their magnitudes.
    let total_width = width.checked_add(1)?;
    let mut left_buf = aligned_digits(left, min_exp, total_width)?;
    let mut right_buf = aligned_digits(right, min_exp, total_width)?;
    let tol_buf = aligned_digits(tolerance, min_exp, total_width)?;
    let diff = if left.negative != right.negative {
        // Opposite signs: |left - right| = |left| + |right|.
        let mut sum = vec![0u8; total_width];
        let mut carry = 0u8;
        for index in 0..total_width {
            let value = left_buf[index] + right_buf[index] + carry;
            if value >= 10 {
                sum[index] = value - 10;
                carry = 1;
            } else {
                sum[index] = value;
                carry = 0;
            }
        }
        sum
    } else {
        // Same sign: ||left| - |right|| with borrow; the sign of the
        // subtraction does not matter because only the magnitude is compared.
        let mut diff = vec![0u8; total_width];
        let mut borrow = 0i32;
        for index in 0..total_width {
            let mut value = i32::from(left_buf[index]) - i32::from(right_buf[index]) - borrow;
            if value < 0 {
                value += 10;
                borrow = 1;
            } else {
                borrow = 0;
            }
            diff[index] = value as u8;
        }
        if borrow != 0 {
            // left < right: swap the buffers and subtract again.
            std::mem::swap(&mut left_buf, &mut right_buf);
            borrow = 0;
            for index in 0..total_width {
                let mut value = i32::from(left_buf[index]) - i32::from(right_buf[index]) - borrow;
                if value < 0 {
                    value += 10;
                    borrow = 1;
                } else {
                    borrow = 0;
                }
                diff[index] = value as u8;
            }
        }
        diff
    };
    Some(compare_digits_le(&diff, &tol_buf))
}

/// Expand `value` into a little-endian digit buffer of exactly `width` digits
/// aligned at exponent `base_exp` (buffer index 0 is `10^base_exp`).
fn aligned_digits(value: &ScientificDecimal, base_exp: i64, width: usize) -> Option<Vec<u8>> {
    let shift = value.exp10.checked_sub(base_exp)?;
    let shift = usize::try_from(shift).ok()?;
    let total = value.digits.len().checked_add(shift)?;
    if total > width {
        return None;
    }
    let mut buffer = vec![0u8; width];
    // Most significant digit of `digits` lands at buffer position
    // shift + digits.len() - 1; walk backwards so the buffer stays
    // little-endian by significance.
    for (index, &digit) in value.digits.as_bytes().iter().enumerate() {
        let position = shift + value.digits.len() - 1 - index;
        buffer[position] = digit - b'0';
    }
    Some(buffer)
}

/// Whether little-endian digit buffer `a` is less than or equal to `b`.
fn compare_digits_le(a: &[u8], b: &[u8]) -> bool {
    for index in (0..a.len()).rev() {
        match a[index].cmp(&b[index]) {
            std::cmp::Ordering::Equal => {}
            std::cmp::Ordering::Less => return true,
            std::cmp::Ordering::Greater => return false,
        }
    }
    true
}

/// Raw byte range of the header row (terminator excluded), respecting quoted
/// fields that span physical lines. Offsets are into the full original text.
///
/// Quote mode only opens at a field start (the beginning of the row or right
/// after a delimiter), matching RFC 4180 and `ca-table`. A `"` embedded inside
/// an unquoted field, as in `id,a"b,score`, is literal text and must not open
/// quote mode, which would otherwise swallow the rest of the file and report
/// the header span as reaching EOF.
fn header_source_range(table: &Table, delimiter: char) -> (u64, u64) {
    let source = table.source();
    let start = if source.starts_with('\u{feff}') {
        '\u{feff}'.len_utf8()
    } else {
        0
    };
    let mut in_quotes = false;
    // Whether the current scan position is the start of a field: true at the
    // row start and right after every (unquoted) delimiter.
    let mut at_field_start = true;
    let mut end = source.len();
    let mut chars = source[start..].char_indices().peekable();
    while let Some((offset, ch)) = chars.next() {
        if in_quotes {
            at_field_start = false;
            if ch == '"' {
                if matches!(chars.peek(), Some((_, '"'))) {
                    let _ = chars.next();
                } else {
                    in_quotes = false;
                    // The character right after a closing quote is not a
                    // field start until a delimiter reopens one.
                    at_field_start = false;
                }
            }
        } else if ch == '"' && at_field_start {
            in_quotes = true;
            at_field_start = false;
        } else if ch == '\n' || ch == '\r' {
            end = start + offset;
            break;
        } else {
            at_field_start = ch == delimiter;
        }
    }
    (start as u64, end as u64)
}

/// Enforce the per-item decode budget over one side's header and data rows.
fn check_decode_budget(
    table: &Table,
    side: Side,
    delimiter: char,
    limits: &Limits,
    cancel: &dyn Cancel,
) -> Result<(), CsvFailure> {
    if cancel.is_cancelled() {
        return Err(CsvFailure::Cancelled);
    }
    if table.header().is_some() {
        let (start, end) = header_source_range(table, delimiter);
        let length = end.saturating_sub(start);
        if length > limits.decode_item_bytes {
            return Err(CsvFailure::LimitExceeded {
                kind: Some(LimitKind::DecodeItemBytes),
                side: Some(side),
                span: Some(ByteSpan::new(start, end)),
                message: format!(
                    "{} header row is {} bytes, exceeding decode_item_bytes budget {}",
                    side.as_str(),
                    length,
                    limits.decode_item_bytes
                ),
            });
        }
    }
    for row in 0..table.row_count() {
        if row.is_multiple_of(CANCEL_POLL_STRIDE) && cancel.is_cancelled() {
            return Err(CsvFailure::Cancelled);
        }
        let Some(range) = table.row_source_range(row) else {
            continue;
        };
        let length = u64::from(range.end.saturating_sub(range.start));
        if length > limits.decode_item_bytes {
            return Err(CsvFailure::LimitExceeded {
                kind: Some(LimitKind::DecodeItemBytes),
                side: Some(side),
                span: Some(ByteSpan::new(u64::from(range.start), u64::from(range.end))),
                message: format!(
                    "{} data row {} is {} bytes, exceeding decode_item_bytes budget {}",
                    side.as_str(),
                    row + 1,
                    length,
                    limits.decode_item_bytes
                ),
            });
        }
    }
    Ok(())
}

/// Build a message listing every reported duplicate key.
fn duplicate_key_message(duplicates: &[DuplicateKey], dropped: u64) -> String {
    let mut message = String::from("duplicate key pairing is ambiguous:");
    for (index, duplicate) in duplicates.iter().enumerate() {
        if index > 0 {
            message.push(';');
        }
        message.push_str(&format!(
            " key `{}` (left_rows={}, right_rows={})",
            duplicate.key, duplicate.left_rows, duplicate.right_rows
        ));
    }
    if dropped > 0 {
        message.push_str(&format!(
            "; {dropped} additional duplicate key(s) were not listed"
        ));
    }
    message
}

/// A raw location covering the source bytes of a cell.
fn cell_location(cell: &CellRef<'_>) -> Location {
    let range = cell.source_range();
    Location {
        span: ByteSpan::new(u64::from(range.start), u64::from(range.end)),
        line: None,
        normalized: None,
    }
}

/// A location covering a whole data row (terminator excluded).
fn row_location(table: &Table, row: usize) -> Option<Location> {
    table.row_source_range(row).map(|range| Location {
        span: ByteSpan::new(u64::from(range.start), u64::from(range.end)),
        line: None,
        normalized: None,
    })
}

/// Shared fields of every cell-level change.
struct CellChangeFields<'a> {
    row_key: &'a str,
    column: &'a str,
    left_record: Option<u64>,
    right_record: Option<u64>,
}

impl CellChangeFields<'_> {
    /// Assemble one cell-level change.
    fn make(
        &self,
        kind: ChangeKind,
        importance: Importance,
        left: Option<Location>,
        right: Option<Location>,
        left_value: Option<String>,
        right_value: Option<String>,
    ) -> Change {
        Change {
            kind,
            importance,
            left,
            right,
            row_key: Some(self.row_key.to_owned()),
            column: Some(self.column.to_owned()),
            left_value,
            right_value,
            left_record: self.left_record,
            right_record: self.right_record,
            pointer: None,
            left_type: None,
            right_type: None,
            namespace_uri: None,
        }
    }
}

/// Everything the change builder needs from the validated comparison.
struct ChangeContext<'a> {
    left: &'a Table,
    right: &'a Table,
    schema: &'a Schema,
    key_left_col: Option<u32>,
    key_right_col: Option<u32>,
    value_index: Option<usize>,
    decimal_value: bool,
    tolerance: Option<&'a Decimal>,
    tolerance_text: Option<&'a str>,
    regional: &'a Regional,
}

impl ChangeContext<'_> {
    /// Produce changes in alignment order and type fallbacks in cell order.
    fn build_changes(
        &self,
        pairs: &[RowPair],
        cancel: &dyn Cancel,
    ) -> Result<(Vec<Change>, Vec<TypeFallback>), CsvFailure> {
        let mut changes = Vec::new();
        let mut type_fallbacks = Vec::new();
        let mut poll = 0usize;

        let unmapped_indices: Vec<usize> = self
            .schema
            .columns
            .iter()
            .enumerate()
            .filter(|(_, column)| !column.is_mapped())
            .map(|(index, _)| index)
            .collect();
        let mut has_nonempty = vec![false; unmapped_indices.len()];
        if !unmapped_indices.is_empty() {
            let mut pending = unmapped_indices.len();
            'pairs: for pair in pairs {
                let (Some(left_row), Some(right_row)) = (pair.left, pair.right) else {
                    continue;
                };
                let left_row = left_row as usize;
                let right_row = right_row as usize;
                for (slot, &column_index) in unmapped_indices.iter().enumerate() {
                    if has_nonempty[slot] {
                        continue;
                    }
                    poll = poll.wrapping_add(1);
                    if poll.is_multiple_of(CANCEL_POLL_STRIDE) && cancel.is_cancelled() {
                        return Err(CsvFailure::Cancelled);
                    }
                    if self.unmapped_cell_nonempty(column_index, left_row, right_row) {
                        has_nonempty[slot] = true;
                        pending -= 1;
                        if pending == 0 {
                            break 'pairs;
                        }
                    }
                }
            }
        }

        // Columns missing on one side with no non-empty cell in any paired
        // row become one schema-level change each, emitted before row changes.
        let mut schema_level = vec![false; self.schema.columns.len()];
        for (slot, &column_index) in unmapped_indices.iter().enumerate() {
            if has_nonempty[slot] {
                continue;
            }
            schema_level[column_index] = true;
            let column = &self.schema.columns[column_index];
            let kind = if column.left.is_some() {
                ChangeKind::LeftOnly
            } else {
                ChangeKind::RightOnly
            };
            let mut change = Change::plain(kind, Importance::Major, None, None);
            change.column = Some(column.name.clone());
            changes.push(change);
        }

        for pair in pairs {
            poll = poll.wrapping_add(1);
            if poll.is_multiple_of(CANCEL_POLL_STRIDE) && cancel.is_cancelled() {
                return Err(CsvFailure::Cancelled);
            }
            let left_row = pair.left.map(|row| row as usize);
            let right_row = pair.right.map(|row| row as usize);
            let left_record = pair.left.map(|row| u64::from(row) + 1);
            let right_record = pair.right.map(|row| u64::from(row) + 1);
            let row_key = self.row_key(left_row, right_row);

            match (left_row, right_row) {
                (Some(left_row), Some(right_row)) => {
                    for (column_index, column) in self.schema.columns.iter().enumerate() {
                        poll = poll.wrapping_add(1);
                        if poll.is_multiple_of(CANCEL_POLL_STRIDE) && cancel.is_cancelled() {
                            return Err(CsvFailure::Cancelled);
                        }
                        let fields = CellChangeFields {
                            row_key: &row_key,
                            column: &column.name,
                            left_record,
                            right_record,
                        };
                        match (column.left, column.right) {
                            (Some(left_column), Some(right_column)) => {
                                self.compare_cell(
                                    left_row,
                                    right_row,
                                    left_column as usize,
                                    right_column as usize,
                                    column_index,
                                    &fields,
                                    &mut changes,
                                    &mut type_fallbacks,
                                );
                            }
                            (Some(left_column), None) => {
                                if schema_level[column_index] {
                                    continue;
                                }
                                let Some(cell) = self.left.cell(left_row, left_column as usize)
                                else {
                                    continue;
                                };
                                let text = cell.text().into_owned();
                                if text.is_empty() {
                                    continue;
                                }
                                changes.push(fields.make(
                                    ChangeKind::LeftOnly,
                                    Importance::Major,
                                    Some(cell_location(&cell)),
                                    None,
                                    Some(text),
                                    None,
                                ));
                            }
                            (None, Some(right_column)) => {
                                if schema_level[column_index] {
                                    continue;
                                }
                                let Some(cell) = self.right.cell(right_row, right_column as usize)
                                else {
                                    continue;
                                };
                                let text = cell.text().into_owned();
                                if text.is_empty() {
                                    continue;
                                }
                                changes.push(fields.make(
                                    ChangeKind::RightOnly,
                                    Importance::Major,
                                    None,
                                    Some(cell_location(&cell)),
                                    None,
                                    Some(text),
                                ));
                            }
                            (None, None) => {}
                        }
                    }
                }
                (Some(left_row), None) => {
                    changes.push(Change {
                        kind: ChangeKind::LeftOnly,
                        importance: Importance::Major,
                        left: row_location(self.left, left_row),
                        right: None,
                        row_key: Some(row_key),
                        column: None,
                        left_value: None,
                        right_value: None,
                        left_record,
                        right_record: None,
                        pointer: None,
                        left_type: None,
                        right_type: None,
                        namespace_uri: None,
                    });
                }
                (None, Some(right_row)) => {
                    changes.push(Change {
                        kind: ChangeKind::RightOnly,
                        importance: Importance::Major,
                        left: None,
                        right: row_location(self.right, right_row),
                        row_key: Some(row_key),
                        column: None,
                        left_value: None,
                        right_value: None,
                        left_record: None,
                        right_record,
                        pointer: None,
                        left_type: None,
                        right_type: None,
                        namespace_uri: None,
                    });
                }
                (None, None) => {}
            }
        }

        Ok((changes, type_fallbacks))
    }

    /// Whether the present side's unmapped cell holds non-empty text in a
    /// paired row.
    fn unmapped_cell_nonempty(
        &self,
        column_index: usize,
        left_row: usize,
        right_row: usize,
    ) -> bool {
        let Some(column) = self.schema.columns.get(column_index) else {
            return false;
        };
        if let Some(left_column) = column.left {
            return self
                .left
                .cell(left_row, left_column as usize)
                .is_some_and(|cell| !cell.text().is_empty());
        }
        if let Some(right_column) = column.right {
            return self
                .right
                .cell(right_row, right_column as usize)
                .is_some_and(|cell| !cell.text().is_empty());
        }
        false
    }

    /// Key text of one alignment line: left preferred, missing cell empty.
    fn row_key(&self, left_row: Option<usize>, right_row: Option<usize>) -> String {
        if let (Some(row), Some(column)) = (left_row, self.key_left_col) {
            if let Some(cell) = self.left.cell(row, column as usize) {
                return cell.text().into_owned();
            }
        }
        if let (Some(row), Some(column)) = (right_row, self.key_right_col) {
            if let Some(cell) = self.right.cell(row, column as usize) {
                return cell.text().into_owned();
            }
        }
        String::new()
    }

    /// Compare one mapped cell pair and record any resulting change.
    #[allow(clippy::too_many_arguments)]
    fn compare_cell(
        &self,
        left_row: usize,
        right_row: usize,
        left_column: usize,
        right_column: usize,
        column_index: usize,
        fields: &CellChangeFields<'_>,
        changes: &mut Vec<Change>,
        type_fallbacks: &mut Vec<TypeFallback>,
    ) {
        let left_cell = self.left.cell(left_row, left_column);
        let right_cell = self.right.cell(right_row, right_column);
        match (left_cell, right_cell) {
            (None, None) => {}
            (Some(left_cell), None) => {
                let text = left_cell.text().into_owned();
                let importance = if text.is_empty() {
                    Importance::Minor
                } else {
                    Importance::Major
                };
                changes.push(fields.make(
                    ChangeKind::LeftOnly,
                    importance,
                    Some(cell_location(&left_cell)),
                    None,
                    Some(text),
                    None,
                ));
            }
            (None, Some(right_cell)) => {
                let text = right_cell.text().into_owned();
                let importance = if text.is_empty() {
                    Importance::Minor
                } else {
                    Importance::Major
                };
                changes.push(fields.make(
                    ChangeKind::RightOnly,
                    importance,
                    None,
                    Some(cell_location(&right_cell)),
                    None,
                    Some(text),
                ));
            }
            (Some(left_cell), Some(right_cell)) => {
                let left_text = left_cell.text().into_owned();
                let right_text = right_cell.text().into_owned();
                let importance = if self.value_index == Some(column_index) && self.decimal_value {
                    let left_number = parse_number(left_text.trim(), self.regional);
                    let right_number = parse_number(right_text.trim(), self.regional);
                    if left_number.is_none() {
                        type_fallbacks.push(TypeFallback {
                            side: Side::Left,
                            record: left_row as u64 + 1,
                            column: fields.column.to_owned(),
                            value: left_text.clone(),
                            expected: "decimal".to_string(),
                        });
                    }
                    if right_number.is_none() {
                        type_fallbacks.push(TypeFallback {
                            side: Side::Right,
                            record: right_row as u64 + 1,
                            column: fields.column.to_owned(),
                            value: right_text.clone(),
                            expected: "decimal".to_string(),
                        });
                    }
                    if left_text == right_text {
                        return;
                    }
                    let leading_zero = has_leading_zero_integer(left_text.trim())
                        || has_leading_zero_integer(right_text.trim());
                    let importance = match (left_number, right_number) {
                        (Some(left_number), Some(right_number)) => {
                            if leading_zero {
                                // "007" vs "7" and "007" vs "7.01" stay Major
                                // in both the equal and the tolerance branch,
                                // so the verdict is monotonic in the value.
                                Importance::Major
                            } else if left_number == right_number {
                                Importance::Minor
                            } else {
                                match (left_number.abs_difference(&right_number), self.tolerance) {
                                    (Some(difference), Some(tolerance))
                                        if difference <= *tolerance =>
                                    {
                                        Importance::Minor
                                    }
                                    // The engine could not form the difference
                                    // (exponent spread beyond its fixed-precision
                                    // limit). Fall back to an exact decimal
                                    // magnitude comparison instead of assuming a
                                    // major difference (AUD-004).
                                    (None, Some(_)) => match self.tolerance_text {
                                        Some(tolerance_raw) => exact_difference_importance(
                                            left_text.trim(),
                                            right_text.trim(),
                                            tolerance_raw,
                                        ),
                                        None => Importance::Major,
                                    },
                                    _ => Importance::Major,
                                }
                            }
                        }
                        _ => Importance::Major,
                    };
                    importance
                } else if left_text == right_text {
                    return;
                } else {
                    Importance::Major
                };
                changes.push(fields.make(
                    ChangeKind::Changed,
                    importance,
                    Some(cell_location(&left_cell)),
                    Some(cell_location(&right_cell)),
                    Some(left_text),
                    Some(right_text),
                ));
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;

    fn rules() -> CsvRules {
        CsvRules::decimal_score("id", "score", "0.05")
    }

    fn run(left: &str, right: &str, rules: &CsvRules) -> Result<CsvComparison, CsvFailure> {
        let flag = AtomicBool::new(false);
        compare_csv(
            left.as_bytes(),
            right.as_bytes(),
            rules,
            &Limits::default(),
            &flag,
        )
    }

    #[test]
    fn reversed_rows_pair_and_tolerance_is_closed() {
        let left = "id,score\n1,10.00\n2,20.00\n";
        let right = "id,score\n2,20.00\n1,10.04\n";
        let comparison = run(left, right, &rules()).unwrap();
        assert!(comparison.equivalent);
        assert_eq!(comparison.changes.len(), 1);
        let change = &comparison.changes[0];
        assert_eq!(change.kind, ChangeKind::Changed);
        assert_eq!(change.importance, Importance::Minor);
        assert_eq!(change.row_key.as_deref(), Some("1"));
        assert_eq!(change.column.as_deref(), Some("score"));
        assert_eq!(change.left_value.as_deref(), Some("10.00"));
        assert_eq!(change.right_value.as_deref(), Some("10.04"));
        assert_eq!(change.left_record, Some(1));
        assert_eq!(change.right_record, Some(2));
        assert_eq!(
            change.left.as_ref().map(|location| location.span),
            Some(ByteSpan::new(11, 16))
        );
        assert_eq!(
            change.right.as_ref().map(|location| location.span),
            Some(ByteSpan::new(19, 24))
        );

        let boundary = run(left, "id,score\n2,20.00\n1,10.05\n", &rules()).unwrap();
        assert!(boundary.equivalent);
        assert_eq!(boundary.changes[0].importance, Importance::Minor);

        let outside = run(left, "id,score\n2,20.00\n1,10.06\n", &rules()).unwrap();
        assert!(!outside.equivalent);
        assert_eq!(outside.changes[0].importance, Importance::Major);
    }

    #[test]
    fn duplicate_keys_are_ambiguous() {
        let left = "id,score\n1,10\n1,11\n2,20\n";
        let right = "id,score\n1,10\n2,20\n";
        match run(left, right, &rules()) {
            Err(CsvFailure::AmbiguousKey { message }) => {
                assert!(message.contains('1'), "message: {message}");
            }
            other => panic!("expected ambiguous key, got {other:?}"),
        }
    }

    #[test]
    fn decimal_fallback_is_recorded_even_for_equal_text() {
        let left = "id,score\n1,abc\n2,1.0\n";
        let right = "id,score\n1,abc\n2,1.00\n";
        let comparison = run(left, right, &rules()).unwrap();
        assert_eq!(comparison.type_fallbacks.len(), 2);
        assert_eq!(comparison.type_fallbacks[0].side, Side::Left);
        assert_eq!(comparison.type_fallbacks[0].record, 1);
        assert_eq!(comparison.type_fallbacks[0].value, "abc");
        assert_eq!(comparison.type_fallbacks[0].expected, "decimal");
        assert!(comparison.equivalent);
        assert_eq!(comparison.changes.len(), 1);
        assert_eq!(comparison.changes[0].importance, Importance::Minor);
    }

    #[test]
    fn ordered_mode_does_not_match_crossing_rows() {
        let mut rules = rules();
        rules.order = CsvRowOrder::Ordered;
        let left = "id,score\n1,10\n2,20\n";
        let right = "id,score\n2,20\n1,10\n";
        let comparison = run(left, right, &rules).unwrap();
        assert!(!comparison.equivalent);
        let kinds: Vec<ChangeKind> = comparison
            .changes
            .iter()
            .map(|change| change.kind)
            .collect();
        assert!(kinds.contains(&ChangeKind::LeftOnly));
        assert!(kinds.contains(&ChangeKind::RightOnly));
    }

    #[test]
    fn multiline_cell_keeps_raw_span() {
        let left = "id,note\n1,\"a\nb\"\n";
        let right = "id,note\n1,\"a\nc\"\n";
        let rules = CsvRules {
            key: "id".to_string(),
            column: "note".to_string(),
            value_type: CsvColumnType::Text,
            absolute_tolerance: None,
            ..CsvRules::default()
        };
        let comparison = run(left, right, &rules).unwrap();
        assert_eq!(comparison.changes.len(), 1);
        let change = &comparison.changes[0];
        assert_eq!(change.kind, ChangeKind::Changed);
        assert_eq!(change.importance, Importance::Major);
        assert_eq!(
            change.left.as_ref().map(|location| location.span),
            Some(ByteSpan::new(10, 15))
        );
        assert_eq!(change.left_value.as_deref(), Some("a\nb"));
        assert_eq!(change.right_value.as_deref(), Some("a\nc"));
    }

    #[test]
    fn missing_header_column_is_an_invalid_rule() {
        match run("id,score\n1,2\n", "id,value\n1,2\n", &rules()) {
            Err(CsvFailure::InvalidRule { message }) => {
                assert!(message.contains("score"), "message: {message}");
                assert!(message.contains("right"), "message: {message}");
            }
            other => panic!("expected invalid rule, got {other:?}"),
        }
        match run("id,value\n1,2\n", "id,score\n1,2\n", &rules()) {
            Err(CsvFailure::InvalidRule { message }) => {
                assert!(message.contains("score"), "message: {message}");
                assert!(message.contains("left"), "message: {message}");
            }
            other => panic!("expected invalid rule, got {other:?}"),
        }
    }

    #[test]
    fn negative_tolerance_is_an_invalid_rule() {
        let rules = CsvRules::decimal_score("id", "score", "-0.1");
        assert!(matches!(
            run("id,score\n1,1\n", "id,score\n1,1\n", &rules),
            Err(CsvFailure::InvalidRule { .. })
        ));
    }

    #[test]
    fn key_only_empty_value_column_compares_all_non_key_columns_as_exact_text() {
        let rules = CsvRules {
            key: "id".to_string(),
            ..Default::default()
        };
        let different = run("id,score\n1,10.00\n", "id,score\n1,10.04\n", &rules).unwrap();
        assert!(!different.equivalent);
        assert!(different.changes.iter().any(|change| {
            change.importance == Importance::Major
                && (change.column.as_deref() == Some("score")
                    || change
                        .pointer
                        .as_deref()
                        .is_some_and(|pointer| pointer.contains("score")))
        }));
        let same = run("id,score\n1,10.00\n", "id,score\n1,10.00\n", &rules).unwrap();
        assert!(same.equivalent);
    }

    #[test]
    fn empty_value_column_with_tolerance_is_invalid_rule() {
        let rules = CsvRules {
            key: "id".to_string(),
            absolute_tolerance: Some("0.05".to_string()),
            ..Default::default()
        };
        assert!(matches!(
            run("id,score\n1,1\n", "id,score\n1,1\n", &rules),
            Err(CsvFailure::InvalidRule { .. })
        ));
    }

    #[test]
    fn invalid_utf8_reports_span() {
        let left = b"id,score\n1,\xff\n";
        let flag = AtomicBool::new(false);
        match compare_csv(
            left,
            b"id,score\n1,1\n",
            &rules(),
            &Limits::default(),
            &flag,
        ) {
            Err(CsvFailure::DecodeError { side, span, .. }) => {
                assert_eq!(side, Side::Left);
                assert_eq!(span, ByteSpan::new(11, 12));
            }
            other => panic!("expected decode error, got {other:?}"),
        }
    }

    #[test]
    fn decode_budget_uses_row_source_range() {
        let limits = Limits {
            decode_item_bytes: 9,
            ..Limits::default()
        };
        let flag = AtomicBool::new(false);
        match compare_csv(
            b"id,score\n1,12345678\n",
            b"id,score\n1,1\n",
            &rules(),
            &limits,
            &flag,
        ) {
            Err(CsvFailure::LimitExceeded {
                kind, side, span, ..
            }) => {
                assert_eq!(kind, Some(LimitKind::DecodeItemBytes));
                assert_eq!(side, Some(Side::Left));
                assert_eq!(span, Some(ByteSpan::new(9, 19)));
            }
            other => panic!("expected limit exceeded, got {other:?}"),
        }
    }

    #[test]
    fn decode_budget_applies_to_header_row() {
        let limits = Limits {
            decode_item_bytes: 0,
            ..Limits::default()
        };
        let flag = AtomicBool::new(false);
        let rules = CsvRules {
            key: "id".to_string(),
            column: "note".to_string(),
            value_type: CsvColumnType::Text,
            absolute_tolerance: None,
            ..CsvRules::default()
        };
        match compare_csv(b"id,note\n", b"id,note\n", &rules, &limits, &flag) {
            Err(CsvFailure::LimitExceeded {
                kind, side, span, ..
            }) => {
                assert_eq!(kind, Some(LimitKind::DecodeItemBytes));
                assert_eq!(side, Some(Side::Left));
                assert_eq!(span, Some(ByteSpan::new(0, 7)));
            }
            other => panic!("expected header limit exceeded, got {other:?}"),
        }
        let limits = Limits {
            decode_item_bytes: 4,
            ..Limits::default()
        };
        match compare_csv(
            b"id,note,wwwwww\n1,ok,wwwww\n",
            b"id,note,wwww\n1,ok,wwww\n",
            &rules,
            &limits,
            &flag,
        ) {
            Err(CsvFailure::LimitExceeded { side, span, .. }) => {
                assert_eq!(side, Some(Side::Left));
                assert_eq!(span, Some(ByteSpan::new(0, 14)));
            }
            other => panic!("expected header limit exceeded, got {other:?}"),
        }
    }

    #[test]
    fn absent_and_empty_cells_differ_in_importance() {
        let left = "id,a,b\n1,x,z\n";
        let right = "id,a,b\n1,x\n";
        let rules = CsvRules {
            key: "id".to_string(),
            column: "a".to_string(),
            value_type: CsvColumnType::Text,
            absolute_tolerance: None,
            ..CsvRules::default()
        };
        let comparison = run(left, right, &rules).unwrap();
        assert!(!comparison.equivalent);
        assert_eq!(comparison.changes.len(), 1);
        let change = &comparison.changes[0];
        assert_eq!(change.kind, ChangeKind::LeftOnly);
        assert_eq!(change.column.as_deref(), Some("b"));
        assert_eq!(change.left_value.as_deref(), Some("z"));
        assert_eq!(change.right_value, None);

        let left = "id,a,b\n1,x,\n";
        let comparison = run(left, right, &rules).unwrap();
        assert!(comparison.equivalent);
        assert_eq!(comparison.changes.len(), 1);
        assert_eq!(comparison.changes[0].kind, ChangeKind::LeftOnly);
        assert_eq!(comparison.changes[0].importance, Importance::Minor);
        assert_eq!(comparison.changes[0].left_value.as_deref(), Some(""));
    }

    #[test]
    fn empty_unmapped_column_is_a_schema_change() {
        let left = "id,note\n1,\n";
        let right = "id\n1\n";
        let rules = CsvRules {
            key: "id".to_string(),
            column: "note".to_string(),
            value_type: CsvColumnType::Text,
            absolute_tolerance: None,
            ..CsvRules::default()
        };
        // "note" is missing on the right, so the rule is invalid.
        assert!(matches!(
            run(left, right, &rules),
            Err(CsvFailure::InvalidRule { .. })
        ));

        let rules = CsvRules {
            key: "id".to_string(),
            column: "id2".to_string(),
            value_type: CsvColumnType::Text,
            absolute_tolerance: None,
            ..CsvRules::default()
        };
        let left = "id,id2,note\n1,x,\n";
        let right = "id,id2\n1,x\n";
        let comparison = run(left, right, &rules).unwrap();
        assert!(!comparison.equivalent);
        assert_eq!(comparison.changes.len(), 1);
        let change = &comparison.changes[0];
        assert_eq!(change.kind, ChangeKind::LeftOnly);
        assert_eq!(change.column.as_deref(), Some("note"));
        assert_eq!(change.row_key, None);
        assert_eq!(change.left_record, None);
    }

    #[test]
    fn cancellation_stops_before_and_during_work() {
        let flag = AtomicBool::new(true);
        assert_eq!(
            compare_csv(
                b"id,score\n1,1\n",
                b"id,score\n1,1\n",
                &rules(),
                &Limits::default(),
                &flag,
            ),
            Err(CsvFailure::Cancelled)
        );
        flag.store(false, std::sync::atomic::Ordering::Relaxed);
        assert!(compare_csv(
            b"id,score\n1,1\n",
            b"id,score\n1,1\n",
            &rules(),
            &Limits::default(),
            &flag,
        )
        .is_ok());
    }

    /// Assert a decimal verdict through both the exact internal helper and the
    /// full `compare_csv` path.
    fn assert_decimal_verdict(left: &str, right: &str, tolerance: &str, expected: Importance) {
        assert_eq!(
            exact_difference_importance(left, right, tolerance),
            expected,
            "exact_difference_importance({left}, {right}, {tolerance})"
        );
        let lhs = format!("id,score\n1,{left}\n");
        let rhs = format!("id,score\n1,{right}\n");
        let rules = CsvRules::decimal_score("id", "score", tolerance);
        let comparison = run(&lhs, &rhs, &rules).unwrap();
        assert_eq!(
            comparison.changes.len(),
            1,
            "compare_csv({left}, {right}, {tolerance}): {comparison:?}"
        );
        assert_eq!(
            comparison.changes[0].importance, expected,
            "compare_csv({left}, {right}, {tolerance})"
        );
        assert_eq!(
            comparison.equivalent,
            expected == Importance::Minor,
            "equivalent({left}, {right}, {tolerance})"
        );
    }

    #[test]
    fn opposite_signs_tiny_tail_exceeds_tolerance() {
        // |−0.03 − 1e-5000| = 0.03 + 1e-5000 > 0.03, so the pair is Major.
        assert_decimal_verdict("-0.03", "1e-5000", "0.03", Importance::Major);
    }

    #[test]
    fn opposite_signs_large_values_sum_beyond_tolerance() {
        // |−1e100 − 1e100| = 2e100 exceeds both tolerances.
        assert_decimal_verdict("-1e100", "1e100", "1", Importance::Major);
        assert_decimal_verdict("-1e100", "1e100", "1e100", Importance::Major);
    }

    #[test]
    fn opposite_signs_boundary_and_sum_carry() {
        // |−0.01 − 0.02| = 0.03 is exactly on the closed tolerance boundary.
        assert_decimal_verdict("-0.01", "0.02", "0.03", Importance::Minor);
        // |−9e50 − 9e50| = 1.8e51.
        assert_decimal_verdict("-9e50", "9e50", "1e51", Importance::Major);
        assert_decimal_verdict("-9e50", "9e50", "1.8e51", Importance::Minor);
        // |−9.5e50 − 9.5e50| = 1.9e51 carries past the base grid width.
        assert_decimal_verdict("-9.5e50", "9.5e50", "9.9e50", Importance::Major);
        assert_decimal_verdict("-9.5e50", "9.5e50", "1.9e51", Importance::Minor);
    }

    #[test]
    fn zero_tolerance_rejects_nonzero_differences() {
        assert_decimal_verdict("0.5", "0.6", "0", Importance::Major);
        assert_decimal_verdict("1e-500", "2e-500", "0", Importance::Major);

        let zero = parse_scientific_decimal("0").unwrap();
        let half = parse_scientific_decimal("0.5").unwrap();
        assert_eq!(half.digits, "5");
        assert_eq!(half.exp10, -1);
        assert_eq!(compare_magnitudes(&zero, &zero), std::cmp::Ordering::Equal);
        assert_eq!(compare_magnitudes(&zero, &half), std::cmp::Ordering::Less);
        assert_eq!(
            compare_magnitudes(&half, &zero),
            std::cmp::Ordering::Greater
        );
        assert!(!magnitude_within_tolerance(&half, &zero));
        // Leading-zero mantissas keep the same scale as equivalent spellings.
        assert_decimal_verdict("0.5", "0.55", "0.05", Importance::Minor);

        let left = parse_scientific_decimal("0.01").unwrap();
        let right = parse_scientific_decimal("0.02").unwrap();
        let negative_tolerance = parse_scientific_decimal("-0.03").unwrap();
        assert_eq!(
            exact_abs_difference_within(&left, &right, &negative_tolerance),
            None
        );
    }

    #[test]
    fn same_sign_wide_exponent_still_works() {
        assert_decimal_verdict("1e-5000", "2e-5000", "1e-5000", Importance::Minor);
        assert_decimal_verdict("1e-5000", "2e-5000", "0.5e-5000", Importance::Major);
        assert_decimal_verdict("-0.03", "-1e-5000", "0.03", Importance::Minor);
    }
}
