//! Typed compound-key CSV alignment and decimal precision bounds.
//!
//! Compound keys encode each key cell as `{len}:{type_tag}:{canon_value}|`
//! (`T` text, `S` empty string, `N` explicit null `\N`, `M` missing), so
//! separator injection cannot collide keys and `""` / `\N` / missing stay
//! distinct. `Decimal` cells use exact arbitrary-precision rational arithmetic
//! (no `f64`); tolerances are closed-boundary (`<= limit` passes). Inline cell
//! units (`1000 mm`) and [`UnitSpec`] policies convert exactly; dimension
//! mismatch aborts with [`CompoundCsvError::UnitMismatch`]. [`ColumnType::Ignored`]
//! columns never affect `equivalent` but still report
//! `ignored_raw_byte_changes` (with `bytes_differ = true`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::{HashMap, VecDeque};
use std::fmt;

/// Adapter version identifier for compound-key CSV semantic comparisons.
pub const COMPOUND_CSV_ADAPTER_VERSION: &str = "compound-csv/1";

/// Logical type used to compare one CSV column.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ColumnType {
    /// Exact text after quote unescaping.
    Text,
    /// Exact base-10 decimal, scaled `i128` arithmetic.
    Decimal,
    /// RFC 3339 timestamp normalized to UTC before comparison.
    DateTz,
    /// Boolean: `true/1/yes/on` vs `false/0/no/off`.
    Bool,
    /// Raw byte tracking only; never affects `equivalent`.
    Ignored,
}

/// Row alignment mode between the two inputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CollectionSemantics {
    /// Pair rows by position; count mismatch is an error.
    OrderedSequence,
    /// Pair by compound key; duplicates are ambiguous.
    Set,
    /// Pair duplicates in order; surplus occurrences diff.
    Multiset,
}

/// Decimal tolerance as exact strings (never parsed through `f64`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ToleranceMode {
    /// `|L - R| <= abs`.
    Absolute(String),
    /// `|L - R| <= rel * |R|`; zero baseline forces exact match.
    Relative(String),
    /// Passes if the absolute bound or the relative bound holds.
    MaxAbsRel {
        /// Absolute bound string.
        abs: String,
        /// Relative bound string (baseline `|R|`).
        rel: String,
    },
}

/// Exact rational unit conversion `factor_num / factor_den` from `unit` to `dimension`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitSpec {
    /// Base dimension, e.g. `"length"` or `"mass"`.
    pub dimension: String,
    /// Source unit, e.g. `"mm"`, `"km"`, `"m"`.
    pub unit: String,
    /// Conversion factor numerator.
    pub factor_num: i128,
    /// Conversion factor denominator (positive).
    pub factor_den: i128,
}

/// Per-column comparison policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColumnPolicy {
    /// Header name of the column.
    pub name: String,
    /// Logical type used for comparison.
    pub col_type: ColumnType,
    /// Whether the column is part of the compound key.
    pub is_key: bool,
    /// Optional decimal tolerance (only applied to `Decimal` columns).
    pub tolerance: Option<ToleranceMode>,
    /// Optional unit conversion for `Decimal` cells.
    pub unit: Option<UnitSpec>,
}

/// One cell-level difference between aligned rows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompoundCellDiff {
    /// Human-readable compound key label.
    pub key_label: String,
    /// Column name.
    pub column: String,
    /// 0-based left row index (header excluded).
    pub left_row: usize,
    /// 0-based right row index; `usize::MAX` when the row is missing there.
    pub right_row: usize,
    /// Column index within the header.
    pub col_index: usize,
    /// Raw left cell (`None` = missing).
    pub left_raw: Option<String>,
    /// Raw right cell (`None` = missing).
    pub right_raw: Option<String>,
    /// `Some(true)` = values match within tolerance but raw bytes differ;
    /// `Some(false)` = value mismatch; `None` = structural/parse failure.
    pub within_tolerance: Option<bool>,
    /// Explanation of the difference.
    pub detail: String,
}

/// Raw byte change in an [`ColumnType::Ignored`] column.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawIgnoredChange {
    /// Human-readable compound key label.
    pub key_label: String,
    /// Column name.
    pub column: String,
    /// Raw left text.
    pub left_raw: String,
    /// Raw right text.
    pub right_raw: String,
}

/// Full result of [`compare_compound_csv`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompoundCsvReport {
    /// No hard failures, no ambiguous keys, no errors, comparison completed.
    pub equivalent: bool,
    /// Any raw byte differs anywhere (ignored columns included).
    pub bytes_differ: bool,
    /// Comparison ran to completion without structural errors.
    pub complete: bool,
    /// Duplicate keys under `Set` / `OrderedSequence`.
    pub ambiguous_keys: Vec<String>,
    /// Cell and structural differences.
    pub column_diffs: Vec<CompoundCellDiff>,
    /// Raw changes in ignored columns.
    pub ignored_raw_byte_changes: Vec<RawIgnoredChange>,
    /// Per-cell and structural error messages.
    pub errors: Vec<String>,
}

/// Structural errors that abort [`compare_compound_csv`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompoundCsvError {
    /// Malformed CSV input.
    InvalidCsv(String),
    /// A key column was declared ignored.
    KeyColumnCannotBeIgnored(String),
    /// A requested key column is missing from one of the headers.
    MissingKeyColumn(String),
    /// A tolerance string is not a valid non-negative decimal.
    NegativeTolerance(String),
    /// Unit dimensions differ between the two sides of one column.
    UnitMismatch {
        /// Column name.
        column: String,
        /// Left-side dimension name.
        left_dim: String,
        /// Right-side dimension name.
        right_dim: String,
    },
    /// A value could not be parsed as the column's declared type.
    InvalidDecimal {
        /// Column name.
        column: String,
        /// Raw offending text.
        raw: String,
    },
}

impl fmt::Display for CompoundCsvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCsv(m) => write!(f, "invalid CSV: {m}"),
            Self::KeyColumnCannotBeIgnored(c) => write!(f, "key column cannot be ignored: {c}"),
            Self::MissingKeyColumn(c) => write!(f, "missing key column: {c}"),
            Self::NegativeTolerance(t) => write!(f, "negative tolerance: {t}"),
            Self::UnitMismatch {
                column,
                left_dim,
                right_dim,
            } => {
                write!(f, "unit mismatch '{column}': {left_dim} vs {right_dim}")
            }
            Self::InvalidDecimal { column, raw } => write!(f, "invalid decimal '{column}': {raw}"),
        }
    }
}

impl std::error::Error for CompoundCsvError {}

// --- exact arbitrary-precision rational arithmetic (no f64) ----------------

/// Exact signed integer represented as sign plus little-endian `u32` limbs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BigInt {
    neg: bool,
    mag: Vec<u32>,
}

impl BigInt {
    /// Zero.
    pub fn zero() -> Self {
        Self {
            neg: false,
            mag: Vec::new(),
        }
    }

    /// Convert a signed 128-bit integer without overflowing on `i128::MIN`.
    pub fn from_i128(v: i128) -> Self {
        let neg = v < 0;
        let mut u = v.unsigned_abs();
        let mut mag = Vec::new();
        while u > 0 {
            mag.push(u as u32);
            u >>= 32;
        }
        Self::from_parts(neg, mag)
    }

    /// Construct from sign and magnitude, normalizing negative zero.
    fn from_parts(neg: bool, mut mag: Vec<u32>) -> Self {
        while mag.last() == Some(&0) {
            mag.pop();
        }
        if mag.is_empty() {
            Self::zero()
        } else {
            Self { neg, mag }
        }
    }

    /// Whether the value is strictly negative.
    pub fn is_neg(&self) -> bool {
        self.neg && !self.mag.is_empty()
    }

    /// Whether the value is zero.
    pub fn is_zero(&self) -> bool {
        self.mag.is_empty()
    }

    /// Absolute value.
    pub fn abs(&self) -> Self {
        Self {
            neg: false,
            mag: self.mag.clone(),
        }
    }

    /// Negation.
    pub fn negate(&self) -> Self {
        if self.is_zero() {
            Self::zero()
        } else {
            Self {
                neg: !self.neg,
                mag: self.mag.clone(),
            }
        }
    }

    /// Signed addition.
    pub fn add_signed(&self, o: &Self) -> Self {
        if self.is_neg() == o.is_neg() {
            Self::from_parts(self.is_neg(), add_mag(&self.mag, &o.mag))
        } else {
            match cmp_mag(&self.mag, &o.mag) {
                Ordering::Greater => Self::from_parts(self.is_neg(), sub_mag(&self.mag, &o.mag)),
                Ordering::Less => Self::from_parts(o.is_neg(), sub_mag(&o.mag, &self.mag)),
                Ordering::Equal => Self::zero(),
            }
        }
    }

    /// Signed subtraction.
    pub fn sub_signed(&self, o: &Self) -> Self {
        self.add_signed(&o.negate())
    }

    /// Signed multiplication.
    pub fn mul_signed(&self, o: &Self) -> Self {
        let mag = mul_mag(&self.mag, &o.mag);
        Self::from_parts(self.is_neg() != o.is_neg(), mag)
    }

    /// Multiply by a small non-negative integer.
    pub fn mul_small(&self, m: u32) -> Self {
        let mut out = Vec::with_capacity(self.mag.len() + 1);
        let mut carry: u64 = 0;
        for &limb in &self.mag {
            let cur = u64::from(limb) * u64::from(m) + carry;
            out.push(cur as u32);
            carry = cur >> 32;
        }
        if carry != 0 {
            out.push(carry as u32);
        }
        Self::from_parts(self.neg, out)
    }

    /// Signed comparison.
    pub fn cmp_signed(&self, o: &Self) -> Ordering {
        match (self.is_neg(), o.is_neg()) {
            (false, true) => Ordering::Greater,
            (true, false) => Ordering::Less,
            (false, false) => cmp_mag(&self.mag, &o.mag),
            (true, true) => cmp_mag(&o.mag, &self.mag),
        }
    }
}

impl fmt::Display for BigInt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_zero() {
            return write!(f, "0");
        }
        if self.is_neg() {
            write!(f, "-")?;
        }
        let base: u64 = 1_000_000_000;
        let mut chunks: Vec<u64> = Vec::new();
        let mut mag = self.mag.clone();
        while !mag.is_empty() {
            let mut rem: u64 = 0;
            for limb in mag.iter_mut().rev() {
                let cur = (rem << 32) | u64::from(*limb);
                *limb = (cur / base) as u32;
                rem = cur % base;
            }
            while mag.last() == Some(&0) {
                mag.pop();
            }
            chunks.push(rem);
        }
        if let Some((last, rest)) = chunks.split_last() {
            write!(f, "{last}")?;
            for chunk in rest.iter().rev() {
                write!(f, "{chunk:09}")?;
            }
        }
        Ok(())
    }
}

/// Compare two little-endian magnitudes.
fn cmp_mag(a: &[u32], b: &[u32]) -> Ordering {
    match a.len().cmp(&b.len()) {
        Ordering::Equal => {
            for (&x, &y) in a.iter().rev().zip(b.iter().rev()) {
                match x.cmp(&y) {
                    Ordering::Equal => {}
                    other => return other,
                }
            }
            Ordering::Equal
        }
        other => other,
    }
}

/// Add two little-endian magnitudes.
fn add_mag(a: &[u32], b: &[u32]) -> Vec<u32> {
    let (long, short) = if a.len() >= b.len() { (a, b) } else { (b, a) };
    let mut out = Vec::with_capacity(long.len() + 1);
    let mut carry: u64 = 0;
    for (i, &av) in long.iter().enumerate() {
        let bv = u64::from(short.get(i).copied().unwrap_or(0));
        let sum = u64::from(av) + bv + carry;
        out.push(sum as u32);
        carry = sum >> 32;
    }
    if carry != 0 {
        out.push(carry as u32);
    }
    out
}

/// Subtract `b` from `a` for little-endian magnitudes with `a >= b`.
fn sub_mag(a: &[u32], b: &[u32]) -> Vec<u32> {
    let mut out = Vec::with_capacity(a.len());
    let mut borrow: i64 = 0;
    for (i, &av) in a.iter().enumerate() {
        let bv = i64::from(b.get(i).copied().unwrap_or(0));
        let mut d = i64::from(av) - bv - borrow;
        if d < 0 {
            d += 1_i64 << 32;
            borrow = 1;
        } else {
            borrow = 0;
        }
        out.push(d as u32);
    }
    while out.last() == Some(&0) {
        out.pop();
    }
    out
}

/// Multiply two little-endian magnitudes.
fn mul_mag(a: &[u32], b: &[u32]) -> Vec<u32> {
    if a.is_empty() || b.is_empty() {
        return Vec::new();
    }
    let mut out = vec![0u32; a.len() + b.len()];
    for (i, &av) in a.iter().enumerate() {
        let mut carry: u64 = 0;
        let av64 = u64::from(av);
        for (j, &bv) in b.iter().enumerate() {
            let idx = i + j;
            let cur = u64::from(out[idx]) + av64 * u64::from(bv) + carry;
            out[idx] = cur as u32;
            carry = cur >> 32;
        }
        out[i + b.len()] = carry as u32;
    }
    while out.last() == Some(&0) {
        out.pop();
    }
    out
}

/// Exact rational `num/den` with `den > 0`; arithmetic never overflows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BigRat {
    num: BigInt,
    den: BigInt,
}

impl BigRat {
    /// Construct a rational; `None` if `den == 0`.
    #[allow(clippy::new_ret_no_self)]
    pub fn new(num: BigInt, den: BigInt) -> Option<Self> {
        if den.is_zero() {
            return None;
        }
        if den.is_neg() {
            Some(Self {
                num: num.negate(),
                den: den.abs(),
            })
        } else {
            Some(Self { num, den })
        }
    }

    /// Exact zero.
    pub fn zero() -> Self {
        Self {
            num: BigInt::zero(),
            den: BigInt::from_i128(1),
        }
    }

    /// Exact zero test.
    pub fn is_zero(&self) -> bool {
        self.num.is_zero()
    }

    /// Whether the rational is strictly negative.
    pub fn is_neg(&self) -> bool {
        self.num.is_neg()
    }

    /// Absolute value.
    pub fn abs(&self) -> Self {
        Self {
            num: self.num.abs(),
            den: self.den.clone(),
        }
    }

    /// Exact subtraction.
    #[allow(clippy::should_implement_trait)]
    pub fn sub(&self, o: &Self) -> Self {
        let num = self
            .num
            .mul_signed(&o.den)
            .sub_signed(&o.num.mul_signed(&self.den));
        let den = self.den.mul_signed(&o.den);
        Self::new(num, den).expect("product of non-zero denominators is non-zero")
    }

    /// Exact multiplication.
    #[allow(clippy::should_implement_trait)]
    pub fn mul(&self, o: &Self) -> Self {
        let num = self.num.mul_signed(&o.num);
        let den = self.den.mul_signed(&o.den);
        Self::new(num, den).expect("product of non-zero denominators is non-zero")
    }

    /// Closed comparison `self <= o`.
    pub fn le(&self, o: &Self) -> bool {
        self.num
            .mul_signed(&o.den)
            .cmp_signed(&o.num.mul_signed(&self.den))
            != Ordering::Greater
    }

    /// Compare two exact rationals mathematically without overflow.
    #[must_use]
    pub fn cmp_rat(&self, o: &Self) -> Ordering {
        self.num
            .mul_signed(&o.den)
            .cmp_signed(&o.num.mul_signed(&self.den))
    }

    /// Return true when `self` and `o` represent the same rational value.
    #[must_use]
    pub fn eq_rat(&self, o: &Self) -> bool {
        self.cmp_rat(o) == Ordering::Equal
    }
}

impl fmt::Display for BigRat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.den == BigInt::from_i128(1) {
            write!(f, "{}", self.num)
        } else {
            write!(f, "{}/{}", self.num, self.den)
        }
    }
}

/// Parse an exact decimal: sign, digits, fraction, optional signed exponent.
/// Exponents fold into the scale; the *resulting* scale is capped at 18
/// decimal digits (a negative resulting scale multiplies the integer out).
/// `None` on malformed input or an out-of-range scale/exponent.
pub fn parse_dec(raw: &str) -> Option<BigRat> {
    let b = raw.as_bytes();
    let mut i = 0usize;
    let mut neg = false;
    if i < b.len() && (b[i] == b'-' || b[i] == b'+') {
        neg = b[i] == b'-';
        i += 1;
    }
    if i >= b.len() || !b[i].is_ascii_digit() {
        return None;
    }
    let mut num = BigInt::zero();
    let mut scale = 0i64;
    while i < b.len() && b[i].is_ascii_digit() {
        num = num
            .mul_small(10)
            .add_signed(&BigInt::from_i128(i128::from(b[i] - b'0')));
        i += 1;
    }
    if i < b.len() && b[i] == b'.' {
        i += 1;
        if i >= b.len() || !b[i].is_ascii_digit() {
            return None;
        }
        while i < b.len() && b[i].is_ascii_digit() {
            num = num
                .mul_small(10)
                .add_signed(&BigInt::from_i128(i128::from(b[i] - b'0')));
            scale = scale.checked_add(1)?;
            i += 1;
        }
    }
    if i < b.len() && (b[i] == b'e' || b[i] == b'E') {
        i += 1;
        let mut eneg = false;
        if i < b.len() && (b[i] == b'-' || b[i] == b'+') {
            eneg = b[i] == b'-';
            i += 1;
        }
        if i >= b.len() || !b[i].is_ascii_digit() {
            return None;
        }
        let mut e = 0i64;
        while i < b.len() && b[i].is_ascii_digit() {
            e = e.checked_mul(10)?.checked_add(i64::from(b[i] - b'0'))?;
            i += 1;
        }
        scale = if eneg {
            scale.checked_add(e)?
        } else {
            scale.checked_sub(e)?
        };
    }
    if i != b.len() {
        return None;
    }
    if scale < 0 {
        let inv = scale.checked_neg()?;
        if inv > 38 {
            return None;
        }
        for _ in 0..inv {
            num = num.mul_small(10);
        }
        scale = 0;
    }
    if scale > 18 {
        return None;
    }
    let mut den = BigInt::from_i128(1);
    for _ in 0..scale {
        den = den.mul_small(10);
    }
    let num = if neg { num.negate() } else { num };
    BigRat::new(num, den)
}

/// Split a cell into its numeric prefix and optional trailing unit token.
fn split_num_unit(raw: &str) -> Option<(&str, Option<&str>)> {
    let t = raw.trim();
    let b = t.as_bytes();
    let mut i = 0usize;
    if i < b.len() && (b[i] == b'-' || b[i] == b'+') {
        i += 1;
    }
    if i >= b.len() || !b[i].is_ascii_digit() {
        return None;
    }
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    if i + 1 < b.len() && b[i] == b'.' && b[i + 1].is_ascii_digit() {
        i += 1;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
    }
    if i < b.len() && (b[i] == b'e' || b[i] == b'E') {
        let mut j = i + 1;
        if j < b.len() && (b[j] == b'-' || b[j] == b'+') {
            j += 1;
        }
        if j < b.len() && b[j].is_ascii_digit() {
            while j < b.len() && b[j].is_ascii_digit() {
                j += 1;
            }
            i = j;
        }
    }
    let rest = t[i..].trim();
    Some((&t[..i], if rest.is_empty() { None } else { Some(rest) }))
}

// --- units -------------------------------------------------------------------

/// Built-in units: `(name, dimension, factor_num, factor_den)`.
const UNITS: &[(&str, &str, i128, i128)] = &[
    ("mm", "length", 1, 1000),
    ("cm", "length", 1, 100),
    ("m", "length", 1, 1),
    ("km", "length", 1000, 1),
    ("mg", "mass", 1, 1000),
    ("g", "mass", 1, 1),
    ("kg", "mass", 1000, 1),
];

/// Resolve a built-in unit token; `None` if unknown.
fn builtin_unit(u: &str) -> Option<(&'static str, i128, i128)> {
    UNITS
        .iter()
        .find(|(n, _, _, _)| *n == u)
        .map(|(_, d, n, d2)| (*d, *n, *d2))
}

// --- CSV parsing --------------------------------------------------------------

/// Validate double-quote balance using RFC 4180 quoting rules.
///
/// A double quote opens a quoted field only at field start; inside a quoted
/// field `""` is an escaped quote and a lone `"` closes the field. The `csv`
/// crate auto-terminates an unclosed quote at EOF, so this pre-scan preserves
/// the fail-closed contract for unterminated quoted fields.
fn quotes_balanced(s: &str) -> bool {
    let mut in_quotes = false;
    let mut at_field_start = true;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                } else {
                    in_quotes = false;
                }
            }
        } else {
            match c {
                '"' if at_field_start => {
                    in_quotes = true;
                    at_field_start = false;
                }
                ',' | '\n' | '\r' => at_field_start = true,
                _ => at_field_start = false,
            }
        }
    }
    !in_quotes
}

/// Parse RFC 4180-style CSV (quotes, doubled quotes, CRLF) using the `csv`
/// crate; `None` if malformed or empty.
///
/// An optional leading UTF-8 BOM is stripped. Unclosed quoted fields are
/// rejected (the `csv` crate would otherwise auto-terminate them at EOF).
fn parse_csv(s: &str) -> Option<Vec<Vec<String>>> {
    let s = s.strip_prefix('\u{FEFF}').unwrap_or(s);
    if !quotes_balanced(s) {
        return None;
    }
    let mut reader = csv::ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .from_reader(s.as_bytes());
    let mut rows: Vec<Vec<String>> = Vec::new();
    for record in reader.records() {
        let record = record.ok()?;
        if record.is_empty() {
            continue;
        }
        rows.push(record.iter().map(|field| field.to_owned()).collect());
    }
    // Drop a completely empty trailing artifact (e.g. a final blank line).
    while matches!(rows.last(), Some(row) if row.len() == 1 && row[0].is_empty()) {
        let _ = rows.pop();
    }
    if rows.is_empty() {
        return None;
    }
    Some(rows)
}

/// Decode raw CSV bytes into text.
///
/// UTF-8, UTF-16LE and UTF-16BE byte-order marks are recognized through
/// [`encoding_rs::Encoding::for_bom`]; BOM-less input is accepted as strict
/// UTF-8, and non-UTF-8 input falls back to `GB18030`. Returns a descriptive
/// error when no supported encoding decodes the bytes losslessly.
pub fn decode_csv_bytes(bytes: &[u8]) -> Result<String, String> {
    if let Some((encoding, bom_len)) = encoding_rs::Encoding::for_bom(bytes) {
        return encoding
            .decode_without_bom_handling_and_without_replacement(&bytes[bom_len..])
            .map(|text| text.into_owned())
            .ok_or_else(|| format!("invalid {} byte sequence", encoding.name()));
    }
    match std::str::from_utf8(bytes) {
        Ok(text) => Ok(text.to_owned()),
        Err(_) => encoding_rs::GB18030
            .decode_without_bom_handling_and_without_replacement(bytes)
            .map(|text| text.into_owned())
            .ok_or_else(|| "invalid byte sequence: neither valid UTF-8 nor GB18030".to_owned()),
    }
}

/// Byte-oriented counterpart of [`compare_compound_csv`].
///
/// Decodes both inputs with [`decode_csv_bytes`] (UTF-8 / BOM / `GB18030`) and
/// delegates to [`compare_compound_csv`]. Decode failures return
/// [`CompoundCsvError::InvalidCsv`] naming the offending side.
pub fn compare_compound_csv_bytes(
    left_csv: &[u8],
    right_csv: &[u8],
    key_columns: &[String],
    policies: &[ColumnPolicy],
    semantics: CollectionSemantics,
) -> Result<CompoundCsvReport, CompoundCsvError> {
    let left = decode_csv_bytes(left_csv)
        .map_err(|e| CompoundCsvError::InvalidCsv(format!("left: {e}")))?;
    let right = decode_csv_bytes(right_csv)
        .map_err(|e| CompoundCsvError::InvalidCsv(format!("right: {e}")))?;
    compare_compound_csv(&left, &right, key_columns, policies, semantics)
}

// --- keys -----------------------------------------------------------------------

/// One length-prefixed, type-tagged key segment.
fn key_part(cell: Option<&str>) -> String {
    let (tag, val) = match cell {
        None => ('M', ""),
        Some("\\N") => ('N', ""),
        Some("") => ('S', ""),
        Some(s) => ('T', s),
    };
    format!("{len}:{tag}:{val}|", len = val.len())
}

/// Encode a row's compound key.
fn encode_key(row: &[String], key_idxs: &[usize]) -> String {
    key_idxs
        .iter()
        .map(|&i| key_part(row.get(i).map(String::as_str)))
        .collect()
}

/// Human-readable key label.
fn key_label(row: &[String], key_idxs: &[usize], header: &[String]) -> String {
    key_idxs
        .iter()
        .map(|&i| {
            format!(
                "{}={}",
                header[i],
                row.get(i).map(String::as_str).unwrap_or("<missing>")
            )
        })
        .collect::<Vec<_>>()
        .join(",")
}

/// Group row indices by compound key.
fn row_keys(rows: &[Vec<String>], key_idxs: &[usize]) -> HashMap<String, Vec<usize>> {
    let mut m: HashMap<String, Vec<usize>> = HashMap::new();
    for (i, r) in rows.iter().enumerate() {
        m.entry(encode_key(r, key_idxs)).or_default().push(i);
    }
    m
}

/// Flag duplicate keys as ambiguous and mark the report incomplete.
fn flag_ambiguous(
    rep: &mut CompoundCsvReport,
    rows: &[Vec<String>],
    m: &HashMap<String, Vec<usize>>,
    key_idxs: &[usize],
    header: &[String],
) {
    for occ in m.values() {
        if occ.len() > 1 {
            let lbl = key_label(&rows[occ[0]], key_idxs, header);
            if !rep.ambiguous_keys.contains(&lbl) {
                rep.ambiguous_keys.push(lbl);
            }
            rep.complete = false;
        }
    }
}

// --- typed cell parsing -----------------------------------------------------------

/// Days since 1970-01-01 for a civil date (Howard Hinnant's algorithm).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    era * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719468
}

/// Normalize an RFC 3339 timestamp to `(utc_days, secs_of_day, nanos)`.
fn norm_datetz(s: &str) -> Option<(i64, i64, i64)> {
    let t = s.find('T')?;
    let (dp, rp) = (&s[..t], &s[t + 1..]);
    let mut d = dp.split('-');
    let y: i64 = d.next().and_then(|v| v.parse().ok())?;
    let mo: i64 = d.next().and_then(|v| v.parse().ok())?;
    let dd: i64 = d.next().and_then(|v| v.parse().ok())?;
    let cut = rp.find(['+', '-', 'Z', 'z']).unwrap_or(rp.len());
    let (tm, off) = rp.split_at(cut);
    let (tm, frac) = match tm.split_once('.') {
        Some((a, b)) => (a, Some(b)),
        None => (tm, None),
    };
    let mut p = tm.split(':');
    let hh: i64 = p.next().and_then(|v| v.parse().ok())?;
    let mi: i64 = p.next().and_then(|v| v.parse().ok())?;
    let ss: i64 = p.next().and_then(|v| v.parse().ok())?;
    let nano = match frac {
        None => 0i64,
        Some(f) => {
            let mut v: String = f.chars().take_while(|c| c.is_ascii_digit()).collect();
            while v.len() < 9 {
                v.push('0');
            }
            v.parse().ok()?
        }
    };
    let off_min = if off.is_empty() || off == "Z" || off == "z" {
        0i64
    } else {
        let sign = if off.starts_with('-') { -1i64 } else { 1 };
        let (a, b) = off[1..].split_once(':')?;
        sign * (a.parse::<i64>().ok()? * 60 + b.parse::<i64>().ok()?)
    };
    let total = days_from_civil(y, mo, dd) * 86400 + hh * 3600 + mi * 60 + ss - off_min * 60;
    Some((total.div_euclid(86400), total.rem_euclid(86400), nano))
}

/// Parse a boolean cell (`true/1/yes/on`, `false/0/no/off`, case-insensitive).
fn parse_bool(s: &str) -> Option<bool> {
    match s.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Some(true),
        "false" | "0" | "no" | "off" => Some(false),
        _ => None,
    }
}

/// Validate a tolerance string; must parse as a non-negative decimal.
fn check_tol(s: &str) -> Result<(), CompoundCsvError> {
    match parse_dec(s) {
        Some(r) if r.is_neg() => Err(CompoundCsvError::NegativeTolerance(s.to_string())),
        Some(_) => Ok(()),
        None => Err(CompoundCsvError::NegativeTolerance(s.to_string())),
    }
}

/// Validate a [`ToleranceMode`] policy using exact decimal parsing.
pub fn validate_tolerance_mode(tolerance: &ToleranceMode) -> Result<(), CompoundCsvError> {
    match tolerance {
        ToleranceMode::Absolute(s) | ToleranceMode::Relative(s) => check_tol(s),
        ToleranceMode::MaxAbsRel { abs, rel } => {
            check_tol(abs)?;
            check_tol(rel)
        }
    }
}

/// Closed-boundary tolerance test: `|L - R| <= limit`; relative limits use
/// the right baseline `|R|`, so `R == 0` forces an exact match.
fn within(l: &BigRat, r: &BigRat, tol: Option<&ToleranceMode>) -> bool {
    let diff = l.sub(r).abs();
    match tol {
        None => diff.is_zero(),
        Some(ToleranceMode::Absolute(s)) => diff.le(&parse_dec(s).unwrap_or_else(BigRat::zero)),
        Some(ToleranceMode::Relative(s)) => {
            let rel = parse_dec(s).unwrap_or_else(BigRat::zero);
            diff.le(&rel.mul(&r.abs()))
        }
        Some(ToleranceMode::MaxAbsRel { abs, rel }) => {
            let a = parse_dec(abs).unwrap_or_else(BigRat::zero);
            let rl = parse_dec(rel).unwrap_or_else(BigRat::zero);
            diff.le(&a) || diff.le(&rl.mul(&r.abs()))
        }
    }
}

/// Resolve a decimal cell to `(dimension?, value)` with exact unit conversion.
fn resolve_cell(
    raw: &str,
    pol_unit: Option<&UnitSpec>,
) -> Result<(Option<String>, BigRat), String> {
    let (num, unit) = split_num_unit(raw).ok_or_else(|| "not a number".to_string())?;
    let mut val = parse_dec(num).ok_or_else(|| "bad number".to_string())?;
    let dim;
    if let Some(u) = unit {
        let (d, n, de) = builtin_unit(u).ok_or_else(|| format!("unknown unit '{u}'"))?;
        dim = Some(d.to_string());
        let factor = BigRat::new(BigInt::from_i128(n), BigInt::from_i128(de))
            .ok_or_else(|| "bad factor".to_string())?;
        val = val.mul(&factor);
    } else if let Some(s) = pol_unit {
        dim = Some(s.dimension.clone());
        let factor = BigRat::new(
            BigInt::from_i128(s.factor_num),
            BigInt::from_i128(s.factor_den),
        )
        .ok_or_else(|| "bad factor".to_string())?;
        val = val.mul(&factor);
    } else {
        dim = None;
    }
    Ok((dim, val))
}

// --- column/row alignment helpers -------------------------------------------

/// One aligned column pair across the two headers; a one-sided column has
/// `lci` or `rci` as `None`.
struct ColumnPair {
    name: String,
    lci: Option<usize>,
    rci: Option<usize>,
}

/// Look up the policy column type for a header name (defaults to `Text`).
fn column_type_of(policies: &[ColumnPolicy], name: &str) -> ColumnType {
    policies
        .iter()
        .find(|p| p.name.as_str() == name)
        .map(|p| p.col_type)
        .unwrap_or(ColumnType::Text)
}

/// Raw signature over non-ignored columns in `col_pairs` order.
fn row_signature(
    row: &[String],
    col_pairs: &[ColumnPair],
    policies: &[ColumnPolicy],
    left: bool,
) -> Vec<Option<String>> {
    col_pairs
        .iter()
        .filter(|pair| column_type_of(policies, pair.name.as_str()) != ColumnType::Ignored)
        .map(|pair| {
            let idx = if left { pair.lci } else { pair.rci };
            idx.and_then(|i| row.get(i).cloned())
        })
        .collect()
}

/// Check semantic compatibility of two rows across all non-ignored columns.
fn rows_compatible(
    lr: &[String],
    rr: &[String],
    col_pairs: &[ColumnPair],
    policies: &[ColumnPolicy],
) -> Result<bool, CompoundCsvError> {
    for pair in col_pairs {
        let pol = policies
            .iter()
            .find(|p| p.name.as_str() == pair.name.as_str());
        let ctype = pol.map(|p| p.col_type).unwrap_or(ColumnType::Text);
        if ctype == ColumnType::Ignored {
            continue;
        }
        let (Some(lci), Some(rci)) = (pair.lci, pair.rci) else {
            return Ok(false);
        };
        let lraw = lr.get(lci).cloned().unwrap_or_default();
        let rraw = rr.get(rci).cloned().unwrap_or_default();
        if lraw == rraw {
            continue;
        }
        match ctype {
            ColumnType::Text => return Ok(false),
            ColumnType::Bool => match (parse_bool(&lraw), parse_bool(&rraw)) {
                (Some(a), Some(b)) if a == b => {}
                _ => return Ok(false),
            },
            ColumnType::DateTz => match (norm_datetz(&lraw), norm_datetz(&rraw)) {
                (Some(a), Some(b)) if a == b => {}
                _ => return Ok(false),
            },
            ColumnType::Decimal => {
                let pu = pol.and_then(|p| p.unit.as_ref());
                let (Ok((ld, lv)), Ok((rd, rv))) =
                    (resolve_cell(&lraw, pu), resolve_cell(&rraw, pu))
                else {
                    return Ok(false);
                };
                if let (Some(ld), Some(rd)) = (&ld, &rd) {
                    if ld != rd {
                        return Err(CompoundCsvError::UnitMismatch {
                            column: pair.name.clone(),
                            left_dim: ld.clone(),
                            right_dim: rd.clone(),
                        });
                    }
                }
                if !within(&lv, &rv, pol.and_then(|p| p.tolerance.as_ref())) {
                    return Ok(false);
                }
            }
            ColumnType::Ignored => {}
        }
    }
    Ok(true)
}

/// Maximum-cardinality bipartite matching (Kuhn's augmenting paths).
/// Returns, for each left vertex, its matched right index if any.
fn maximum_matching(adj: &[Vec<usize>], n_right: usize) -> Vec<Option<usize>> {
    fn augment(
        u: usize,
        adj: &[Vec<usize>],
        match_r: &mut [Option<usize>],
        seen: &mut [bool],
    ) -> bool {
        for &v in &adj[u] {
            if seen[v] {
                continue;
            }
            seen[v] = true;
            let prev = match_r[v];
            let ok = if let Some(prev_u) = prev {
                augment(prev_u, adj, match_r, seen)
            } else {
                true
            };
            if ok {
                match_r[v] = Some(u);
                return true;
            }
        }
        false
    }

    let mut match_r: Vec<Option<usize>> = vec![None; n_right];
    for u in 0..adj.len() {
        let mut seen = vec![false; n_right];
        augment(u, adj, &mut match_r, &mut seen);
    }
    let mut match_l = vec![None; adj.len()];
    for (v, slot) in match_r.iter().enumerate() {
        if let Some(u) = *slot {
            match_l[u] = Some(v);
        }
    }
    match_l
}

// --- entrypoint ----------------------------------------------------------------------

/// Compare two CSVs with typed columns, compound keys, tolerances and units.
///
/// Structural policy violations return `Err`; per-cell parse failures are
/// recorded in [`CompoundCsvReport::errors`] so one bad cell cannot abort
/// the whole comparison.
pub fn compare_compound_csv(
    left_csv: &str,
    right_csv: &str,
    key_columns: &[String],
    policies: &[ColumnPolicy],
    semantics: CollectionSemantics,
) -> Result<CompoundCsvReport, CompoundCsvError> {
    let mut rep = CompoundCsvReport {
        equivalent: true,
        bytes_differ: false,
        complete: true,
        ambiguous_keys: Vec::new(),
        column_diffs: Vec::new(),
        ignored_raw_byte_changes: Vec::new(),
        errors: Vec::new(),
    };
    let lall = parse_csv(left_csv).ok_or(CompoundCsvError::InvalidCsv("left".into()))?;
    let rall = parse_csv(right_csv).ok_or(CompoundCsvError::InvalidCsv("right".into()))?;
    let (lh, rh) = (&lall[0], &rall[0]);
    let lrows: &[Vec<String>] = &lall[1..];
    let rrows: &[Vec<String>] = &rall[1..];

    let mut l_key_idxs: Vec<usize> = Vec::new();
    let mut r_key_idxs: Vec<usize> = Vec::new();
    for kc in key_columns {
        let li = lh
            .iter()
            .position(|h| h == kc)
            .ok_or_else(|| CompoundCsvError::MissingKeyColumn(kc.clone()))?;
        let ri = rh
            .iter()
            .position(|h| h == kc)
            .ok_or_else(|| CompoundCsvError::MissingKeyColumn(kc.clone()))?;
        if policies
            .iter()
            .any(|p| p.name == *kc && p.col_type == ColumnType::Ignored)
        {
            return Err(CompoundCsvError::KeyColumnCannotBeIgnored(kc.clone()));
        }
        l_key_idxs.push(li);
        r_key_idxs.push(ri);
    }
    for p in policies {
        if let Some(t) = &p.tolerance {
            match t {
                ToleranceMode::Absolute(s) | ToleranceMode::Relative(s) => check_tol(s)?,
                ToleranceMode::MaxAbsRel { abs, rel } => {
                    check_tol(abs)?;
                    check_tol(rel)?;
                }
            }
        }
    }
    if lh.as_slice() != rh.as_slice() {
        rep.bytes_differ = true;
    }

    // Align columns by header name. Left columns keep their header order;
    // right-only columns follow at the end. Each right column pairs at most
    // once, so duplicate header names pair deterministically.
    let mut col_pairs: Vec<ColumnPair> = Vec::new();
    let mut r_col_used = vec![false; rh.len()];
    for (li, col) in lh.iter().enumerate() {
        let mut rmatch = None;
        for (ri, rh_col) in rh.iter().enumerate() {
            if !r_col_used[ri] && rh_col == col {
                rmatch = Some(ri);
                break;
            }
        }
        if let Some(ri) = rmatch {
            r_col_used[ri] = true;
        }
        col_pairs.push(ColumnPair {
            name: col.clone(),
            lci: Some(li),
            rci: rmatch,
        });
    }
    for (ri, col) in rh.iter().enumerate() {
        if !r_col_used[ri] {
            col_pairs.push(ColumnPair {
                name: col.clone(),
                lci: None,
                rci: Some(ri),
            });
        }
    }

    // Pair rows according to collection semantics.
    let lmap = row_keys(lrows, &l_key_idxs);
    let rmap = row_keys(rrows, &r_key_idxs);
    let mut pairs: Vec<(usize, Option<usize>)> = Vec::new();
    match semantics {
        CollectionSemantics::OrderedSequence => {
            if lrows.len() != rrows.len() {
                rep.errors.push(format!(
                    "row count mismatch: left {} vs right {}",
                    lrows.len(),
                    rrows.len()
                ));
                rep.complete = false;
            }
            for i in 0..lrows.len().max(rrows.len()) {
                let li = if i < lrows.len() { i } else { usize::MAX };
                let ri = if i < rrows.len() { Some(i) } else { None };
                pairs.push((li, ri));
            }
            if !key_columns.is_empty() {
                flag_ambiguous(&mut rep, lrows, &lmap, &l_key_idxs, lh);
                flag_ambiguous(&mut rep, rrows, &rmap, &r_key_idxs, rh);
            }
        }
        CollectionSemantics::Set => {
            flag_ambiguous(&mut rep, lrows, &lmap, &l_key_idxs, lh);
            flag_ambiguous(&mut rep, rrows, &rmap, &r_key_idxs, rh);
            let mut used = vec![false; rrows.len()];
            for (li, lrow) in lrows.iter().enumerate() {
                let k = encode_key(lrow, &l_key_idxs);
                let ri = rmap
                    .get(&k)
                    .and_then(|occ| occ.iter().copied().find(|&r| !used[r]));
                match ri {
                    Some(r) => {
                        used[r] = true;
                        pairs.push((li, Some(r)));
                    }
                    None => pairs.push((li, None)),
                }
            }
            for (ri, was_used) in used.iter().enumerate() {
                if !was_used {
                    pairs.push((usize::MAX, Some(ri)));
                }
            }
        }
        CollectionSemantics::Multiset => {
            // Match duplicate-key rows optimally: identical raw non-ignored
            // cells first, then semantic compatibility via maximum bipartite
            // matching, then positional leftovers.
            let mut right_for_left: Vec<Option<usize>> = vec![None; lrows.len()];
            let mut right_used = vec![false; rrows.len()];
            for (key, lidx) in &lmap {
                let Some(ridx) = rmap.get(key) else {
                    continue;
                };
                let mut rem_l: Vec<usize> = lidx.clone();
                let mut rem_r: Vec<usize> = ridx.clone();

                // Phase 1: byte-identical non-ignored cells.
                let mut r_buckets = HashMap::<Vec<Option<String>>, VecDeque<usize>>::new();
                for &ri in &rem_r {
                    r_buckets
                        .entry(row_signature(&rrows[ri], &col_pairs, policies, false))
                        .or_default()
                        .push_back(ri);
                }
                let mut unmatched_l = Vec::new();
                for &li in &rem_l {
                    let sig = row_signature(&lrows[li], &col_pairs, policies, true);
                    let matched = r_buckets.get_mut(&sig).and_then(|q| q.pop_front());
                    if let Some(ri) = matched {
                        right_for_left[li] = Some(ri);
                        right_used[ri] = true;
                    } else {
                        unmatched_l.push(li);
                    }
                }
                rem_l = unmatched_l;
                rem_r.retain(|&ri| !right_used[ri]);

                // Phase 2: semantic compatibility (maximum cardinality).
                if !rem_l.is_empty() && !rem_r.is_empty() {
                    let mut adj: Vec<Vec<usize>> = Vec::with_capacity(rem_l.len());
                    for &li in &rem_l {
                        let mut edges = Vec::new();
                        for (v, &ri) in rem_r.iter().enumerate() {
                            if rows_compatible(&lrows[li], &rrows[ri], &col_pairs, policies)? {
                                edges.push(v);
                            }
                        }
                        adj.push(edges);
                    }
                    let matching = maximum_matching(&adj, rem_r.len());
                    let mut still_l = Vec::new();
                    for (u, &li) in rem_l.iter().enumerate() {
                        match matching[u] {
                            Some(v) => {
                                let ri = rem_r[v];
                                right_for_left[li] = Some(ri);
                                right_used[ri] = true;
                            }
                            None => still_l.push(li),
                        }
                    }
                    rem_l = still_l;
                    rem_r.retain(|&ri| !right_used[ri]);
                }

                // Phase 3: pair leftovers in index order.
                for (&li, &ri) in rem_l.iter().zip(rem_r.iter()) {
                    right_for_left[li] = Some(ri);
                    right_used[ri] = true;
                }
            }
            for (li, matched) in right_for_left.iter().enumerate() {
                pairs.push((li, *matched));
            }
            for (ri, was_used) in right_used.iter().enumerate() {
                if !was_used {
                    pairs.push((usize::MAX, Some(ri)));
                }
            }
        }
    }

    // Evaluate every column independently: one passing column can never
    // mask a failing one.
    for pair in &col_pairs {
        let col = &pair.name;
        let lci = pair.lci;
        let rci = pair.rci;
        let pol = policies.iter().find(|p| p.name == *col);
        let ctype = pol.map(|p| p.col_type).unwrap_or(ColumnType::Text);
        let col_index = lci.or(rci).unwrap_or(0);
        for &(li, ri) in &pairs {
            let lrow = if li == usize::MAX {
                None
            } else {
                lrows.get(li)
            };
            let rrow = ri.and_then(|r| rrows.get(r));
            let (lr, rr) = match (lrow, rrow) {
                (Some(a), Some(b)) => (a, b),
                (Some(a), None) => {
                    let Some(lci) = lci else {
                        continue;
                    };
                    if ctype != ColumnType::Ignored {
                        rep.bytes_differ = true;
                        rep.column_diffs.push(CompoundCellDiff {
                            key_label: key_label(a, &l_key_idxs, lh),
                            column: col.clone(),
                            left_row: li,
                            right_row: usize::MAX,
                            col_index: lci,
                            left_raw: a.get(lci).cloned(),
                            right_raw: None,
                            within_tolerance: Some(false),
                            detail: "row missing on one side".into(),
                        });
                    }
                    continue;
                }
                (None, Some(b)) => {
                    let Some(rci) = rci else {
                        continue;
                    };
                    if ctype != ColumnType::Ignored {
                        rep.bytes_differ = true;
                        rep.column_diffs.push(CompoundCellDiff {
                            key_label: key_label(b, &r_key_idxs, rh),
                            column: col.clone(),
                            left_row: usize::MAX,
                            right_row: ri.unwrap_or(usize::MAX),
                            col_index: rci,
                            left_raw: None,
                            right_raw: b.get(rci).cloned(),
                            within_tolerance: Some(false),
                            detail: "row missing on one side".into(),
                        });
                    }
                    continue;
                }
                (None, None) => continue,
            };
            let label = key_label(lr, &l_key_idxs, lh);
            let l_cell = lci.and_then(|i| lr.get(i));
            let r_cell = rci.and_then(|i| rr.get(i));
            if lci.is_none() || rci.is_none() {
                rep.bytes_differ = true;
                if ctype == ColumnType::Ignored {
                    rep.ignored_raw_byte_changes.push(RawIgnoredChange {
                        key_label: label,
                        column: col.clone(),
                        left_raw: l_cell.cloned().unwrap_or_default(),
                        right_raw: r_cell.cloned().unwrap_or_default(),
                    });
                } else {
                    rep.column_diffs.push(CompoundCellDiff {
                        key_label: label,
                        column: col.clone(),
                        left_row: li,
                        right_row: ri.unwrap_or(usize::MAX),
                        col_index,
                        left_raw: l_cell.cloned(),
                        right_raw: r_cell.cloned(),
                        within_tolerance: Some(false),
                        detail: "column missing on one side".into(),
                    });
                }
                continue;
            }
            let lraw = l_cell.cloned().unwrap_or_default();
            let rraw = r_cell.cloned().unwrap_or_default();
            if lraw == rraw {
                continue;
            }
            rep.bytes_differ = true;

            if ctype == ColumnType::Ignored {
                rep.ignored_raw_byte_changes.push(RawIgnoredChange {
                    key_label: label,
                    column: col.clone(),
                    left_raw: lraw,
                    right_raw: rraw,
                });
                continue;
            }

            let wt: Option<bool>;
            let mut detail = String::new();
            match ctype {
                ColumnType::Text => {
                    wt = Some(false);
                    detail = "text differs".into();
                }
                ColumnType::Bool => match (parse_bool(&lraw), parse_bool(&rraw)) {
                    (Some(a), Some(b)) => {
                        wt = Some(a == b);
                        detail = format!("bool {a} vs {b}");
                    }
                    _ => {
                        rep.errors
                            .push(format!("invalid bool '{lraw}'/'{rraw}' in '{col}'"));
                        wt = None;
                        detail = "parse failure".into();
                    }
                },
                ColumnType::DateTz => match (norm_datetz(&lraw), norm_datetz(&rraw)) {
                    (Some(a), Some(b)) => {
                        wt = Some(a == b);
                        detail = format!("timestamps {a:?} vs {b:?}");
                    }
                    _ => {
                        rep.errors
                            .push(format!("invalid timestamp '{lraw}'/'{rraw}' in '{col}'"));
                        wt = None;
                        detail = "parse failure".into();
                    }
                },
                ColumnType::Decimal => {
                    let pu = pol.and_then(|p| p.unit.as_ref());
                    let lres = resolve_cell(&lraw, pu);
                    let rres = resolve_cell(&rraw, pu);
                    let lbad = lres.is_err();
                    match (lres, rres) {
                        (Ok((ld, lv)), Ok((rd, rv))) => {
                            if let (Some(ld), Some(rd)) = (&ld, &rd) {
                                if ld != rd {
                                    return Err(CompoundCsvError::UnitMismatch {
                                        column: col.clone(),
                                        left_dim: ld.clone(),
                                        right_dim: rd.clone(),
                                    });
                                }
                            }
                            let ok = within(&lv, &rv, pol.and_then(|p| p.tolerance.as_ref()));
                            wt = Some(ok);
                            detail = if ok {
                                "values equal within tolerance".into()
                            } else {
                                format!("values {lv} vs {rv} beyond tolerance")
                            };
                        }
                        (Err(s), _) | (_, Err(s)) => {
                            let raw = if lbad { lraw.as_str() } else { rraw.as_str() };
                            rep.errors
                                .push(format!("invalid decimal in '{col}': '{raw}' ({s})"));
                            wt = None;
                            detail = "parse failure".into();
                        }
                    }
                }
                ColumnType::Ignored => {
                    wt = Some(true);
                }
            }

            rep.column_diffs.push(CompoundCellDiff {
                key_label: label,
                column: col.clone(),
                left_row: li,
                right_row: ri.unwrap_or(usize::MAX),
                col_index,
                left_raw: Some(lraw),
                right_raw: Some(rraw),
                within_tolerance: wt,
                detail,
            });
        }
        if pairs.is_empty() && (lci.is_none() || rci.is_none()) && ctype != ColumnType::Ignored {
            rep.bytes_differ = true;
            rep.column_diffs.push(CompoundCellDiff {
                key_label: String::new(),
                column: col.clone(),
                left_row: usize::MAX,
                right_row: usize::MAX,
                col_index,
                left_raw: None,
                right_raw: None,
                within_tolerance: Some(false),
                detail: "column missing on one side".into(),
            });
        }
    }

    rep.equivalent = rep.complete
        && rep.errors.is_empty()
        && rep.ambiguous_keys.is_empty()
        && !rep
            .column_diffs
            .iter()
            .any(|d| d.within_tolerance != Some(true));
    Ok(rep)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pol(n: &str, t: ColumnType) -> ColumnPolicy {
        ColumnPolicy {
            name: n.into(),
            col_type: t,
            is_key: false,
            tolerance: None,
            unit: None,
        }
    }

    fn dec(n: &str, tol: Option<ToleranceMode>) -> ColumnPolicy {
        ColumnPolicy {
            name: n.into(),
            col_type: ColumnType::Decimal,
            is_key: false,
            tolerance: tol,
            unit: None,
        }
    }

    fn cmp(l: &str, r: &str, k: &[&str], p: Vec<ColumnPolicy>) -> CompoundCsvReport {
        let keys: Vec<String> = k.iter().map(|s| s.to_string()).collect();
        compare_compound_csv(l, r, &keys, &p, CollectionSemantics::Set).unwrap()
    }

    fn cmp_sem(
        l: &str,
        r: &str,
        k: &[&str],
        p: Vec<ColumnPolicy>,
        sem: CollectionSemantics,
    ) -> CompoundCsvReport {
        let keys: Vec<String> = k.iter().map(|s| s.to_string()).collect();
        compare_compound_csv(l, r, &keys, &p, sem).unwrap()
    }

    #[test]
    fn separator_injection_no_collision() {
        let rep = cmp(
            "a,b\n\"a|b\",c\n",
            "a,b\na,\"b|c\"\n",
            &["a"],
            vec![pol("a", ColumnType::Text), pol("b", ColumnType::Text)],
        );
        assert!(!rep.equivalent);
        assert!(!rep.column_diffs.is_empty());
        let k1 = encode_key(&["a|b".to_string(), "c".to_string()], &[0, 1]);
        let k2 = encode_key(&["a".to_string(), "b|c".to_string()], &[0, 1]);
        assert_ne!(k1, k2);
        assert_ne!(key_part(Some("")), key_part(Some("\\N")));
        assert_ne!(key_part(Some("")), key_part(None));
    }

    #[test]
    fn key_cannot_be_ignored() {
        let p = vec![ColumnPolicy {
            name: "a".into(),
            col_type: ColumnType::Ignored,
            is_key: true,
            tolerance: None,
            unit: None,
        }];
        let e = compare_compound_csv(
            "a\n1\n",
            "a\n1\n",
            &["a".to_string()],
            &p,
            CollectionSemantics::Set,
        )
        .unwrap_err();
        assert!(matches!(e, CompoundCsvError::KeyColumnCannotBeIgnored(_)));
    }

    #[test]
    fn negative_tolerance_rejected() {
        let p = vec![
            pol("a", ColumnType::Text),
            dec("b", Some(ToleranceMode::Absolute("-1".into()))),
        ];
        let e = compare_compound_csv(
            "a,b\nk,1\n",
            "a,b\nk,1\n",
            &["a".to_string()],
            &p,
            CollectionSemantics::Set,
        )
        .unwrap_err();
        assert!(matches!(e, CompoundCsvError::NegativeTolerance(_)));
    }

    #[test]
    fn decimal_closed_boundary() {
        let tol = Some(ToleranceMode::Absolute("0.000000000001".into()));
        let p = vec![pol("a", ColumnType::Text), dec("b", tol)];
        // |1 - 1.000000000001| == 1e-12 == limit => passes.
        let rep = cmp("a,b\nk,1\n", "a,b\nk,1.000000000001\n", &["a"], p.clone());
        assert!(rep.equivalent && rep.complete);
        // 1e-16 past the boundary => fails.
        let rep2 = cmp("a,b\nk,1\n", "a,b\nk,1.0000000000010001\n", &["a"], p);
        assert!(!rep2.equivalent);
    }

    #[test]
    fn zero_baseline_maxabsrel() {
        let tol = Some(ToleranceMode::MaxAbsRel {
            abs: "0.1".into(),
            rel: "0.5".into(),
        });
        let p = vec![pol("a", ColumnType::Text), dec("b", tol)];
        // L=0, R=0.5: relative limit 0.5*|R|=0.25; |0-0.5|=0.5 > abs 0.1 => fails.
        assert!(!cmp("a,b\nk,0\n", "a,b\nk,0.5\n", &["a"], p.clone()).equivalent);
        // Within the absolute bound => passes (raw bytes still differ).
        let rep = cmp("a,b\nk,0\n", "a,b\nk,0.05\n", &["a"], p);
        assert!(rep.equivalent && rep.bytes_differ);
    }

    #[test]
    fn large_decimal_exactness() {
        let p = vec![pol("a", ColumnType::Text), dec("b", None)];
        let l = "a,b\nk,123456789012345678901234567.123456789\n";
        assert!(cmp(l, l, &["a"], p.clone()).equivalent);
        // Last digit differs => fails (no float rounding anywhere).
        let r2 = "a,b\nk,123456789012345678901234567.123456788\n";
        assert!(!cmp(l, r2, &["a"], p).equivalent);
    }

    #[test]
    fn unit_conversion_and_mismatch() {
        let p = vec![pol("a", ColumnType::Text), pol("b", ColumnType::Decimal)];
        // Inline units: 1000 mm == 1 m.
        let rep = cmp("a,b\nk,1000 mm\n", "a,b\nk,1 m\n", &["a"], p.clone());
        assert!(rep.equivalent && rep.complete);
        // Policy unit: bare "2000" read as m equals inline "2 km".
        let pm = vec![
            pol("a", ColumnType::Text),
            ColumnPolicy {
                name: "b".into(),
                col_type: ColumnType::Decimal,
                is_key: false,
                tolerance: None,
                unit: Some(UnitSpec {
                    dimension: "length".into(),
                    unit: "m".into(),
                    factor_num: 1,
                    factor_den: 1,
                }),
            },
        ];
        assert!(cmp("a,b\nk,2000\n", "a,b\nk,2 km\n", &["a"], pm).equivalent);
        // length vs mass => UnitMismatch aborts.
        let e = compare_compound_csv(
            "a,b\nk,1 kg\n",
            "a,b\nk,1 m\n",
            &["a".to_string()],
            &p,
            CollectionSemantics::Set,
        )
        .unwrap_err();
        assert!(matches!(e, CompoundCsvError::UnitMismatch { .. }));
    }

    #[test]
    fn datetz_normalization() {
        let mk = || vec![pol("a", ColumnType::Text), pol("t", ColumnType::DateTz)];
        // Same instant expressed in different offsets => equal.
        let rep = cmp(
            "a,t\nk,2024-01-01T00:00:00Z\n",
            "a,t\nk,2024-01-01T05:00:00+05:00\n",
            &["a"],
            mk(),
        );
        assert!(rep.equivalent && rep.complete);
        // One hour apart => not equal.
        assert!(
            !cmp(
                "a,t\nk,2024-01-01T00:00:00Z\n",
                "a,t\nk,2024-01-01T01:00:00Z\n",
                &["a"],
                mk()
            )
            .equivalent
        );
    }

    #[test]
    fn ignored_tracks_raw_changes() {
        let p = vec![
            pol("a", ColumnType::Text),
            pol("v", ColumnType::Decimal),
            pol("meta", ColumnType::Ignored),
        ];
        let rep = cmp("a,v,meta\nk,1,x\n", "a,v,meta\nk,1,y\n", &["a"], p);
        assert!(rep.equivalent && rep.bytes_differ);
        assert!(rep.column_diffs.is_empty());
        assert_eq!(rep.ignored_raw_byte_changes.len(), 1);
        assert_eq!(rep.ignored_raw_byte_changes[0].column, "meta");
    }

    #[test]
    fn ambiguous_keys_set() {
        let p = vec![pol("a", ColumnType::Text), pol("v", ColumnType::Decimal)];
        let rep = cmp("a,v\nx,1\nx,2\n", "a,v\nx,1\n", &["a"], p);
        assert!(!rep.equivalent && !rep.complete);
        assert_eq!(rep.ambiguous_keys.len(), 1);
    }

    #[test]
    fn multi_column_one_pass_one_fail() {
        let p = vec![
            pol("a", ColumnType::Text),
            pol("good", ColumnType::Text),
            pol("bad", ColumnType::Text),
        ];
        let rep = cmp("a,good,bad\nk,ok,1\n", "a,good,bad\nk,ok,2\n", &["a"], p);
        assert!(!rep.equivalent);
        assert_eq!(rep.column_diffs.len(), 1);
        assert_eq!(rep.column_diffs[0].column, "bad");
    }

    #[test]
    fn reordered_right_header_aligns_columns() {
        let p = vec![pol("id", ColumnType::Text), dec("val", None)];
        let rep = cmp(
            "id,val\n1,10\n2,20\n",
            "val,id\n10,1\n20,2\n",
            &["id"],
            p.clone(),
        );
        assert!(rep.complete);
        assert!(rep.equivalent);
        assert!(rep.bytes_differ);
        assert!(rep.column_diffs.is_empty());

        // A changed value is detected in `val`, not confused with `id`.
        let rep2 = cmp("id,val\n1,10\n", "val,id\n11,1\n", &["id"], p);
        assert!(!rep2.equivalent);
        assert_eq!(rep2.column_diffs.len(), 1);
        let d = &rep2.column_diffs[0];
        assert_eq!(d.column, "val");
        assert_eq!(d.left_raw.as_deref(), Some("10"));
        assert_eq!(d.right_raw.as_deref(), Some("11"));
        assert_eq!(d.key_label, "id=1");
    }

    #[test]
    fn right_only_extra_column_reported() {
        let p = vec![
            pol("id", ColumnType::Text),
            dec("val", None),
            pol("extra", ColumnType::Text),
        ];
        let rep = cmp(
            "id,val\n1,10\n",
            "id,val,extra\n1,10,x\n",
            &["id"],
            p.clone(),
        );
        assert!(!rep.equivalent);
        assert!(rep.bytes_differ);
        let extra = rep
            .column_diffs
            .iter()
            .find(|d| d.column == "extra")
            .expect("extra column diff");
        assert_eq!(extra.detail, "column missing on one side");
        assert_eq!(extra.left_raw, None);
        assert_eq!(extra.right_raw.as_deref(), Some("x"));
        assert_eq!(extra.within_tolerance, Some(false));
        assert_eq!(extra.col_index, 2);

        // Header-only inputs must never falsely report equivalence.
        let rep_h = cmp("id,val\n", "id,val,extra\n", &["id"], p);
        assert!(!rep_h.equivalent);
        assert!(rep_h.bytes_differ);
        let hd = rep_h
            .column_diffs
            .iter()
            .find(|d| d.column == "extra")
            .expect("header-level extra column diff");
        assert_eq!(hd.left_row, usize::MAX);
        assert_eq!(hd.right_row, usize::MAX);
        assert_eq!(hd.left_raw, None);
        assert_eq!(hd.right_raw, None);
        assert_eq!(hd.within_tolerance, Some(false));
        assert_eq!(hd.detail, "column missing on one side");

        // Ignored extra column: bytes differ but equivalence is unaffected.
        let p_ign = vec![
            pol("id", ColumnType::Text),
            dec("val", None),
            pol("extra", ColumnType::Ignored),
        ];
        let rep_i = cmp(
            "id,val\n1,10\n",
            "id,val,extra\n1,10,x\n",
            &["id"],
            p_ign.clone(),
        );
        assert!(rep_i.complete);
        assert!(rep_i.equivalent);
        assert!(rep_i.bytes_differ);
        assert!(rep_i.column_diffs.is_empty());
        assert_eq!(rep_i.ignored_raw_byte_changes.len(), 1);
        assert_eq!(rep_i.ignored_raw_byte_changes[0].column, "extra");
        assert_eq!(rep_i.ignored_raw_byte_changes[0].left_raw, "");
        assert_eq!(rep_i.ignored_raw_byte_changes[0].right_raw, "x");

        let rep_ih = cmp("id,val\n", "id,val,extra\n", &["id"], p_ign);
        assert!(rep_ih.complete);
        assert!(rep_ih.equivalent);
        assert!(rep_ih.bytes_differ);
        assert!(rep_ih.column_diffs.is_empty());
    }

    #[test]
    fn relative_tolerance_uses_right_baseline() {
        let p = vec![
            pol("k", ColumnType::Text),
            dec("v", Some(ToleranceMode::Relative("1.0".into()))),
        ];
        // R == 0 forces exact equality even when |L| is large.
        assert!(!cmp("k,v\nrow,100\n", "k,v\nrow,0\n", &["k"], p).equivalent);

        let pm = vec![
            pol("k", ColumnType::Text),
            dec(
                "v",
                Some(ToleranceMode::MaxAbsRel {
                    abs: "0.1".into(),
                    rel: "1.0".into(),
                }),
            ),
        ];
        assert!(!cmp("k,v\nrow,0.5\n", "k,v\nrow,0\n", &["k"], pm).equivalent);

        let pr = vec![
            pol("k", ColumnType::Text),
            dec("v", Some(ToleranceMode::Relative("0.5".into()))),
        ];
        // |100 - 200| = 100 <= 0.5 * |200| = 100 => passes.
        assert!(cmp("k,v\nrow,100\n", "k,v\nrow,200\n", &["k"], pr.clone()).equivalent);
        // |200 - 100| = 100 <= 0.5 * |100| = 50 => fails.
        assert!(!cmp("k,v\nrow,200\n", "k,v\nrow,100\n", &["k"], pr).equivalent);
    }

    #[test]
    fn arbitrary_precision_tolerance_no_overflow() {
        let p = vec![
            pol("k", ColumnType::Text),
            dec("v", Some(ToleranceMode::Absolute("0.6".into()))),
        ];
        let rep = cmp(
            "k,v\nrow,100000000000000000000.5\n",
            "k,v\nrow,100000000000000000000\n",
            &["k"],
            p,
        );
        assert!(rep.complete);
        assert!(rep.equivalent);

        let pr = vec![
            pol("k", ColumnType::Text),
            dec("v", Some(ToleranceMode::Relative("0.01".into()))),
        ];
        let rep_r = cmp(
            "k,v\nrow,100000000000000000000.5\n",
            "k,v\nrow,100000000000000000000\n",
            &["k"],
            pr,
        );
        assert!(rep_r.complete);
        assert!(rep_r.equivalent);

        let p_fail = vec![
            pol("k", ColumnType::Text),
            dec("v", Some(ToleranceMode::Absolute("0.4".into()))),
        ];
        assert!(
            !cmp(
                "k,v\nrow,100000000000000000000.5\n",
                "k,v\nrow,100000000000000000000\n",
                &["k"],
                p_fail
            )
            .equivalent
        );

        let pdec = vec![pol("k", ColumnType::Text), dec("v", None)];
        let rep36 = cmp(
            "k,v\nrow,123456789012345678901234567.123456789\n",
            "k,v\nrow,123456789012345678901234567.1234567890\n",
            &["k"],
            pdec,
        );
        assert!(rep36.complete);
        assert!(rep36.equivalent);
    }

    #[test]
    fn unit_factor_i128_min_does_not_panic() {
        let factors = [
            (i128::MIN, 1_i128),
            (1_i128, i128::MIN),
            (i128::MIN, i128::MIN),
        ];
        for (factor_num, factor_den) in factors {
            let p = vec![
                pol("k", ColumnType::Text),
                ColumnPolicy {
                    name: "v".into(),
                    col_type: ColumnType::Decimal,
                    is_key: false,
                    tolerance: None,
                    unit: Some(UnitSpec {
                        dimension: "length".into(),
                        unit: "m".into(),
                        factor_num,
                        factor_den,
                    }),
                },
            ];
            let rep = cmp("k,v\nrow,1\n", "k,v\nrow,1.0\n", &["k"], p);
            assert!(rep.complete, "i128::MIN factor must not panic");
            assert!(rep.errors.is_empty(), "factor must resolve cleanly");
            assert!(rep.equivalent, "same scaled value must match");
        }
    }

    #[test]
    fn ordered_sequence_empty_key_columns_not_ambiguous() {
        let p = vec![pol("a", ColumnType::Text), pol("b", ColumnType::Text)];
        let rep = cmp_sem(
            "a,b\n1,2\n3,4\n",
            "a,b\n1,2\n3,4\n",
            &[],
            p,
            CollectionSemantics::OrderedSequence,
        );
        assert!(rep.complete);
        assert!(rep.equivalent);
        assert!(rep.ambiguous_keys.is_empty());
        assert!(rep.column_diffs.is_empty());

        // Right-only surplus rows carry left_row == usize::MAX.
        let p1 = vec![pol("a", ColumnType::Text)];
        let rep2 = cmp_sem(
            "a\n1\n",
            "a\n1\n2\n",
            &[],
            p1,
            CollectionSemantics::OrderedSequence,
        );
        assert!(!rep2.complete);
        assert!(rep2
            .column_diffs
            .iter()
            .any(|d| d.left_row == usize::MAX && d.right_row == 1));
    }

    #[test]
    fn multiset_duplicate_keys_optimal_matching() {
        let p = vec![pol("a", ColumnType::Text), dec("v", None)];
        let rep = cmp_sem(
            "a,v\nx,1\nx,2\n",
            "a,v\nx,2\nx,1\n",
            &["a"],
            p,
            CollectionSemantics::Multiset,
        );
        assert!(rep.complete);
        assert!(rep.equivalent);
        assert!(rep.column_diffs.is_empty());
        assert!(rep.ambiguous_keys.is_empty());

        let pt = vec![
            pol("a", ColumnType::Text),
            dec("v", Some(ToleranceMode::Absolute("0.1".into()))),
        ];
        let rep2 = cmp_sem(
            "a,v\nx,1.0\nx,2.0\n",
            "a,v\nx,2.05\nx,0.95\n",
            &["a"],
            pt,
            CollectionSemantics::Multiset,
        );
        assert!(rep2.complete);
        assert!(rep2.equivalent);
        assert!(rep2
            .column_diffs
            .iter()
            .all(|d| d.within_tolerance == Some(true)));
    }

    #[test]
    fn csv_core_quoted_fields_doubled_quotes_multiline_and_crlf() {
        let parsed = parse_csv("k,v\r\n\"a,b\",\"x\"\"y\"\r\nrow,\"line1\nline2\"\r\n").unwrap();
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0], vec!["k", "v"]);
        assert_eq!(parsed[1], vec!["a,b", "x\"y"]);
        assert_eq!(parsed[2], vec!["row", "line1\nline2"]);

        // CRLF vs LF endings parse to identical cells and compare equivalent.
        let p = vec![pol("k", ColumnType::Text), pol("v", ColumnType::Text)];
        let rep = cmp(
            "k,v\r\n\"a,b\",\"x\"\"y\"\r\n",
            "k,v\n\"a,b\",\"x\"\"y\"\n",
            &["k"],
            p,
        );
        assert!(rep.complete);
        assert!(rep.equivalent);
        assert!(!rep.bytes_differ);

        // Embedded multiline fields survive the full comparison path.
        let p2 = vec![pol("k", ColumnType::Text), pol("v", ColumnType::Text)];
        let rep2 = cmp(
            "k,v\nrow,\"line1\nline2\"\n",
            "k,v\nrow,\"line1\r\nline2\"\n",
            &["k"],
            p2,
        );
        assert!(rep2.complete);
        assert!(
            !rep2.equivalent,
            "CRLF vs LF inside a quoted cell must differ"
        );
        assert!(rep2.column_diffs.iter().any(|d| d.column == "v"));
    }

    #[test]
    fn csv_core_utf8_bom_on_header_is_stripped() {
        let p = vec![pol("k", ColumnType::Text), dec("v", None)];
        let rep = cmp("\u{FEFF}k,v\nrow,1\n", "k,v\nrow,1\n", &["k"], p);
        assert!(rep.complete);
        assert!(rep.equivalent);
        assert!(rep.column_diffs.is_empty());
        assert!(!rep.bytes_differ);
    }

    #[test]
    fn csv_core_unclosed_quote_is_rejected_as_invalid_csv() {
        assert!(parse_csv("k,v\nrow,\"oops\n").is_none());
        let keys = vec!["k".to_string()];
        let p = vec![pol("k", ColumnType::Text), pol("v", ColumnType::Text)];
        let err = compare_compound_csv(
            "k,v\nrow,\"oops\n",
            "k,v\nrow,ok\n",
            &keys,
            &p,
            CollectionSemantics::Set,
        )
        .expect_err("unclosed quote must fail closed");
        assert!(matches!(err, CompoundCsvError::InvalidCsv(side) if side == "left"));

        // Decode failures also surface as InvalidCsv via the byte entry point.
        let err = compare_compound_csv_bytes(
            &[0xFF],
            b"k,v\nrow,ok\n",
            &keys,
            &p,
            CollectionSemantics::Set,
        )
        .expect_err("invalid bytes must fail closed");
        assert!(
            matches!(err, CompoundCsvError::InvalidCsv(ref msg) if msg.starts_with("left:")),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn gb18030_csv_bytes_compare_equivalent_with_utf8() {
        let text = "键,值\n甲,北京\n乙,上海\n";
        let (gb_bytes, _, had_errors) = encoding_rs::GB18030.encode(text);
        assert!(!had_errors, "GB18030 must encode the fixture losslessly");
        let gb_slice: &[u8] = &gb_bytes[..];
        assert_ne!(gb_slice, text.as_bytes());

        let keys = vec!["键".to_string()];
        let p = vec![pol("键", ColumnType::Text), pol("值", ColumnType::Text)];
        let rep = compare_compound_csv_bytes(
            gb_slice,
            text.as_bytes(),
            &keys,
            &p,
            CollectionSemantics::Set,
        )
        .expect("GB18030 vs UTF-8 must decode and compare");
        assert!(rep.complete);
        assert!(rep.equivalent);
        assert!(rep.column_diffs.is_empty());
        assert!(!rep.bytes_differ);

        // UTF-16LE BOM also decodes losslessly.
        let mut utf16_bytes: Vec<u8> = vec![0xFF, 0xFE];
        for unit in text.encode_utf16() {
            utf16_bytes.extend_from_slice(&unit.to_le_bytes());
        }
        assert_eq!(decode_csv_bytes(&utf16_bytes).unwrap(), text);
    }

    #[test]
    fn parse_dec_cmp_rat_and_eq_rat_exact() {
        let big_a = parse_dec("12345678901234567890123456789012345").expect("35-digit parses");
        let big_b = parse_dec("12345678901234567890123456789012345").expect("35-digit parses");
        let big_next = parse_dec("12345678901234567890123456789012346").expect("35-digit parses");
        assert!(big_a.eq_rat(&big_b));
        assert_eq!(big_a.cmp_rat(&big_b), Ordering::Equal);
        assert_eq!(big_a.cmp_rat(&big_next), Ordering::Less);
        assert_eq!(big_next.cmp_rat(&big_a), Ordering::Greater);
        assert!(!big_a.eq_rat(&big_next));

        let a = parse_dec("1234.50").expect("1234.50 parses");
        let b = parse_dec("1234.5").expect("1234.5 parses");
        assert!(a.eq_rat(&b));
        assert_eq!(a.cmp_rat(&b), Ordering::Equal);
        let c = parse_dec("1234.6").expect("1234.6 parses");
        assert_eq!(b.cmp_rat(&c), Ordering::Less);
        assert!(!b.eq_rat(&c));
    }
}
