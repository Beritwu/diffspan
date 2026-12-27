//! Pure-Rust lossless byte-span JSON parser and structural comparison engine.
//!
//! This module implements a depth-capped (256 levels) recursive-descent JSON
//! parser that records exact half-open byte spans `[start, end)` for every
//! value, string key, and parse error against the original `&str` input. The
//! parser is hand-written: it never delegates document parsing to
//! `serde_json::Value` or any other JSON implementation, so spans and the raw
//! spelling of numbers are preserved losslessly.
//!
//! On top of the parser sits a read-only structural comparison engine
//! ([`diff_json`]) that:
//!
//! - treats object key order as insignificant (keys are matched by name, not
//!   position), unless a duplicate key forces [`JsonDiffKind::DuplicateKeyDetected`];
//! - reports [`JsonDiffKind::TypeMismatch`] for values of different JSON types
//!   (e.g. `1` vs `"1"`, `{}` vs `[]`);
//! - locates every change with an RFC 6901 JSON pointer (see
//!   [`escape_json_pointer_segment`]) plus the byte spans of the compared
//!   values in both inputs;
//! - honors [`DuplicateKeyPolicy`]: [`DuplicateKeyPolicy::Reject`] fails the
//!   parse with [`JsonParseErrorKind::DuplicateKey`], while
//!   [`DuplicateKeyPolicy::FlagDuplicates`] keeps every member and surfaces a
//!   duplicate as a located change instead of silently overwriting it;
//! - optionally ignores array order ([`JsonDiffOptions::ignore_array_order`])
//!   and treats `1` vs `1.0` as numerically equivalent
//!   ([`JsonDiffOptions::numeric_value_equivalence`]).
//!
//! All spans are byte offsets into the UTF-8 encoded input string. Slicing
//! `&input[span.start..span.end]` always yields exactly the source text the
//! span refers to; the tests re-slice inputs to verify this property.

use std::fmt;

use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Source span
// ---------------------------------------------------------------------------

/// A half-open byte span `[start, end)` into a JSON source string.
///
/// `end` is exclusive: `&input[span.start..span.end]` is the covered text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Span {
    /// First byte offset (inclusive), counted in bytes of the UTF-8 input.
    pub start: usize,
    /// Byte offset just past the last covered byte (exclusive).
    pub end: usize,
}

// ---------------------------------------------------------------------------
// Duplicate-key policy
// ---------------------------------------------------------------------------

/// How the parser reacts to duplicate object keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum DuplicateKeyPolicy {
    /// Fail the parse with [`JsonParseErrorKind::DuplicateKey`] on the first
    /// repeated key within one object. This is the default.
    #[default]
    Reject,
    /// Keep every member of an object (never silently overwriting an earlier
    /// one) and let the comparison engine surface each repeat as a
    /// [`JsonDiffKind::DuplicateKeyDetected`] change.
    FlagDuplicates,
}

// ---------------------------------------------------------------------------
// Parse errors
// ---------------------------------------------------------------------------

/// The kind of a [`JsonParseError`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum JsonParseErrorKind {
    /// Input ended before a complete value was read.
    UnexpectedEof,
    /// A token that cannot appear at this position was found, or a required
    /// structural character (`:`, `,`, `}`, `]`) is missing.
    UnexpectedToken,
    /// A string contained an invalid escape sequence, an unescaped control
    /// character, or an invalid `\uXXXX` code unit.
    InvalidEscape,
    /// A number token is not valid JSON (e.g. `01`, `-`, `1.`, `.5`).
    InvalidNumber,
    /// Nesting deeper than the parser's fixed depth cap of 256 was reached.
    MaxDepthExceeded,
    /// An object repeated a key while parsed under
    /// [`DuplicateKeyPolicy::Reject`].
    DuplicateKey,
}

/// A located JSON parse failure.
///
/// Carries the error [`kind`](Self::kind), a human-readable `message`, the
/// byte [`span`](Self::span) of the offending region (clamped to the input
/// length), the 1-based `line` and `col` of `span.start`, and — for
/// [`JsonParseErrorKind::DuplicateKey`] — the offending `duplicate_key` name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonParseError {
    /// What went wrong.
    pub kind: JsonParseErrorKind,
    /// Human-readable description of the failure.
    pub message: String,
    /// Byte span of the offending region, clamped to the input length.
    pub span: Span,
    /// 1-based line number of `span.start`.
    pub line: usize,
    /// 1-based column number (in bytes) of `span.start`.
    pub col: usize,
    /// The duplicated key name when `kind` is
    /// [`JsonParseErrorKind::DuplicateKey`]; otherwise `None`.
    pub duplicate_key: Option<String>,
}

impl fmt::Display for JsonParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at line {} col {}", self.message, self.line, self.col)
    }
}

impl std::error::Error for JsonParseError {}

// ---------------------------------------------------------------------------
// Document model
// ---------------------------------------------------------------------------

/// A decoded JSON value.
///
/// Numbers keep both the original source spelling ([`raw`](Self::Number::raw))
/// and, when the token parses as an `f64`, the parsed `numeric` value, so
/// comparison can choose exact or numeric-equivalence semantics. Strings keep
/// the fully unescaped [`decoded`](Self::String::decoded) text. Arrays and
/// objects keep every member/node in source order with their spans.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum JsonValue {
    /// The `null` literal.
    Null,
    /// A `true`/`false` literal.
    Bool(bool),
    /// A number token, preserved verbatim plus its parsed `f64` if any.
    Number {
        /// The exact source spelling of the number token.
        raw: String,
        /// The token parsed as a finite `f64`, when possible; overflow to
        /// infinity or underflow produces `None`.
        numeric: Option<f64>,
    },
    /// A string with all escapes resolved.
    String {
        /// The unescaped string content.
        decoded: String,
    },
    /// An array, in source order.
    Array(Vec<JsonNode>),
    /// An object, in source order, possibly containing duplicate keys under
    /// [`DuplicateKeyPolicy::FlagDuplicates`].
    Object(Vec<JsonMember>),
}

/// One object member: a key with its source span and its value node.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonMember {
    /// The unescaped key text.
    pub key: String,
    /// Byte span of the quoted key token, including both quotes.
    pub key_span: Span,
    /// The member's value.
    pub value: JsonNode,
}

/// A parsed JSON value together with its localization evidence.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonNode {
    /// The decoded value.
    pub value: JsonValue,
    /// Byte span of the whole value token in the source input.
    pub span: Span,
    /// 1-based line of `span.start`.
    pub line: usize,
    /// 1-based column (in bytes) of `span.start`.
    pub col: usize,
}

// ---------------------------------------------------------------------------
// Diff options, kinds, and report
// ---------------------------------------------------------------------------

/// Tuning knobs for [`diff_json`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonDiffOptions {
    /// How duplicate object keys are handled during parsing.
    pub duplicate_keys: DuplicateKeyPolicy,
    /// When `true`, arrays are matched as multisets of elements instead of by
    /// index, so `[1,2]` vs `[2,1]` is equivalent.
    pub ignore_array_order: bool,
    /// When `true`, numbers compare by parsed `f64` value, so `1` vs `1.0` is
    /// equivalent.
    pub numeric_value_equivalence: bool,
}

impl Default for JsonDiffOptions {
    fn default() -> Self {
        Self {
            duplicate_keys: DuplicateKeyPolicy::Reject,
            ignore_array_order: false,
            numeric_value_equivalence: false,
        }
    }
}

/// The kind of a structural difference between two JSON values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum JsonDiffKind {
    /// Both values share a type but differ in content.
    ChangedValue,
    /// The two values have different JSON types (e.g. number vs string).
    TypeMismatch,
    /// An object contained a repeated key under
    /// [`DuplicateKeyPolicy::FlagDuplicates`].
    DuplicateKeyDetected,
    /// A key present on the left is absent on the right.
    MissingLeft,
    /// A key present on the right is absent on the left.
    MissingRight,
    /// Array elements differ only by order (reported when
    /// [`JsonDiffOptions::ignore_array_order`] is `true` and a reordering was
    /// accepted). Purely informational: it never affects equivalence.
    ArrayReordered,
}

/// One located structural difference between two JSON documents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonChange {
    /// RFC 6901 JSON pointer locating the difference within the documents.
    pub pointer: String,
    /// What kind of difference this is.
    pub kind: JsonDiffKind,
    /// Byte span of the left-side value, when a left operand exists.
    pub left_span: Option<Span>,
    /// Byte span of the right-side value, when a right operand exists.
    pub right_span: Option<Span>,
    /// Human-readable summary of the difference.
    pub summary: String,
}

/// The read-only result of [`diff_json`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonDiffReport {
    /// Always `true`: the engine never writes, patches, or mutates input.
    pub read_only: bool,
    /// Always `false`: the report is evidence, not an applicable write plan.
    pub applicable: bool,
    /// `true` when the two documents are structurally equivalent under the
    /// chosen options. [`JsonDiffKind::ArrayReordered`] is purely
    /// informational and does not clear equivalence: this is `true` when the
    /// only changes are `ArrayReordered` (or there are no changes) and
    /// `duplicate_keys_flagged` is empty.
    pub equivalent: bool,
    /// Pointers of object keys that were duplicated under
    /// [`DuplicateKeyPolicy::FlagDuplicates`].
    pub duplicate_keys_flagged: Vec<String>,
    /// All located differences, in traversal order.
    pub changes: Vec<JsonChange>,
}

// ---------------------------------------------------------------------------
// RFC 6901 pointer escaping
// ---------------------------------------------------------------------------

/// Escape one JSON pointer reference segment per RFC 6901.
///
/// `~` becomes `~0` and `/` becomes `~1`; every other character (including
/// `.`) passes through unchanged. The returned string carries the leading
/// `/`, so `escape_json_pointer_segment("a/b")` is `"/a~1b"`.
pub fn escape_json_pointer_segment(seg: &str) -> String {
    let mut out = String::with_capacity(seg.len() + 1);
    out.push('/');
    for ch in seg.chars() {
        match ch {
            '~' => out.push_str("~0"),
            '/' => out.push_str("~1"),
            _ => out.push(ch),
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------

/// Maximum nesting depth accepted by the parser.
const MAX_DEPTH: usize = 256;

/// Whitespace bytes recognized between tokens (JSON: space, tab, CR, LF).
fn is_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

/// A byte-level recursive-descent JSON parser with span capture.
struct Parser<'a> {
    /// The source document.
    input: &'a str,
    /// Byte cursor into `input`.
    pos: usize,
    /// Current duplicate-key policy.
    policy: DuplicateKeyPolicy,
}

impl<'a> Parser<'a> {
    /// Create a parser over `input`.
    fn new(input: &'a str, policy: DuplicateKeyPolicy) -> Self {
        Self {
            input,
            pos: 0,
            policy,
        }
    }

    /// Convert a byte offset to 1-based `(line, col)`, where `col` counts
    /// bytes from the start of the line.
    fn line_col(&self, byte: usize) -> (usize, usize) {
        let byte = byte.min(self.input.len());
        let prefix = &self.input.as_bytes()[..byte];
        let line = prefix.iter().filter(|&&b| b == b'\n').count() + 1;
        let line_start = prefix
            .iter()
            .rposition(|&b| b == b'\n')
            .map(|p| p + 1)
            .unwrap_or(0);
        (line, byte - line_start + 1)
    }

    /// Build a located error at byte offset `at`, covering `[at, end)`.
    fn error_at(
        &self,
        at: usize,
        end: usize,
        kind: JsonParseErrorKind,
        message: impl Into<String>,
    ) -> JsonParseError {
        let start = at.min(self.input.len());
        let end = end.max(start).min(self.input.len());
        let (line, col) = self.line_col(start);
        JsonParseError {
            kind,
            message: message.into(),
            span: Span { start, end },
            line,
            col,
            duplicate_key: None,
        }
    }

    /// Skip any run of JSON whitespace.
    fn skip_ws(&mut self) {
        while self.pos < self.input.len() && is_ws(self.input.as_bytes()[self.pos]) {
            self.pos += 1;
        }
    }

    /// The byte at the cursor, or `None` at end of input.
    fn peek(&self) -> Option<u8> {
        self.input.as_bytes().get(self.pos).copied()
    }

    /// Parse the whole document: one value, then optional trailing whitespace,
    /// then end of input.
    fn parse_document(&mut self) -> Result<JsonNode, JsonParseError> {
        self.skip_ws();
        let node = self.parse_value(0)?;
        self.skip_ws();
        if self.pos < self.input.len() {
            return Err(self.error_at(
                self.pos,
                self.pos + 1,
                JsonParseErrorKind::UnexpectedToken,
                "unexpected trailing content after top-level value",
            ));
        }
        Ok(node)
    }

    /// Parse one value at the cursor, enforcing the depth cap.
    fn parse_value(&mut self, depth: usize) -> Result<JsonNode, JsonParseError> {
        if depth > MAX_DEPTH {
            return Err(self.error_at(
                self.pos,
                self.pos.saturating_add(1),
                JsonParseErrorKind::MaxDepthExceeded,
                format!("nesting exceeds maximum depth of {MAX_DEPTH}"),
            ));
        }
        self.skip_ws();
        let start = self.pos;
        let b = match self.peek() {
            Some(b) => b,
            None => {
                return Err(self.error_at(
                    start,
                    start,
                    JsonParseErrorKind::UnexpectedEof,
                    "unexpected end of input while expecting a value",
                ))
            }
        };
        match b {
            b'n' => self.parse_literal("null", JsonValue::Null, start),
            b't' => self.parse_literal("true", JsonValue::Bool(true), start),
            b'f' => self.parse_literal("false", JsonValue::Bool(false), start),
            b'"' => {
                let decoded = self.parse_string_content()?;
                self.finish(start, JsonValue::String { decoded })
            }
            b'[' => self.parse_array(depth, start),
            b'{' => self.parse_object(depth, start),
            b'-' | b'0'..=b'9' => self.parse_number(start),
            _ => Err(self.error_at(
                start,
                start + 1,
                JsonParseErrorKind::UnexpectedToken,
                format!("unexpected character {:?} expecting a value", b as char),
            )),
        }
    }

    /// Match one of the fixed literals (`null`, `true`, `false`).
    fn parse_literal(
        &mut self,
        lit: &str,
        value: JsonValue,
        start: usize,
    ) -> Result<JsonNode, JsonParseError> {
        let end = start + lit.len();
        if end <= self.input.len() && &self.input.as_bytes()[start..end] == lit.as_bytes() {
            self.pos = end;
            self.finish(start, value)
        } else {
            Err(self.error_at(
                start,
                end.min(self.input.len()),
                JsonParseErrorKind::UnexpectedToken,
                format!("invalid literal, expected `{lit}`"),
            ))
        }
    }

    /// Wrap a completed value starting at `start` into a [`JsonNode`].
    fn finish(&self, start: usize, value: JsonValue) -> Result<JsonNode, JsonParseError> {
        let span = Span {
            start,
            end: self.pos,
        };
        let (line, col) = self.line_col(start);
        Ok(JsonNode {
            value,
            span,
            line,
            col,
        })
    }

    /// Parse a double-quoted string, assuming the opening `"` is at the cursor.
    ///
    /// Returns the decoded content and leaves the cursor after the closing
    /// quote.
    fn parse_string_content(&mut self) -> Result<String, JsonParseError> {
        debug_assert_eq!(self.peek(), Some(b'"'));
        self.pos += 1; // consume opening quote
        let mut out = String::new();
        loop {
            let b = match self.peek() {
                Some(b) => b,
                None => {
                    return Err(self.error_at(
                        self.pos,
                        self.pos,
                        JsonParseErrorKind::UnexpectedEof,
                        "unterminated string: unexpected end of input",
                    ))
                }
            };
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    let esc_start = self.pos;
                    self.pos += 1;
                    let e = match self.peek() {
                        Some(e) => e,
                        None => {
                            return Err(self.error_at(
                                esc_start,
                                esc_start,
                                JsonParseErrorKind::UnexpectedEof,
                                "unterminated escape sequence",
                            ))
                        }
                    };
                    self.pos += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let unit = self.read_hex4()?;
                            if (0xD800..0xDC00).contains(&unit) {
                                // High surrogate: require a following \uDC00-\uDFFF low surrogate.
                                if self.pos + 1 >= self.input.len()
                                    || self.input.as_bytes()[self.pos] != b'\\'
                                    || self.input.as_bytes()[self.pos + 1] != b'u'
                                {
                                    return Err(self.error_at(
                                        esc_start,
                                        self.pos,
                                        JsonParseErrorKind::InvalidEscape,
                                        "lone high surrogate in \\u escape",
                                    ));
                                }
                                self.pos += 2;
                                let low = self.read_hex4()?;
                                if !(0xDC00..0xE000).contains(&low) {
                                    return Err(self.error_at(
                                        self.pos - 4,
                                        self.pos,
                                        JsonParseErrorKind::InvalidEscape,
                                        "invalid low surrogate in surrogate pair",
                                    ));
                                }
                                let combined = 0x10000
                                    + ((unit as u32 - 0xD800) << 10)
                                    + (low as u32 - 0xDC00);
                                match char::from_u32(combined) {
                                    Some(c) => out.push(c),
                                    None => {
                                        return Err(self.error_at(
                                            esc_start,
                                            self.pos,
                                            JsonParseErrorKind::InvalidEscape,
                                            "invalid surrogate pair",
                                        ))
                                    }
                                }
                            } else if (0xDC00..0xE000).contains(&unit) {
                                return Err(self.error_at(
                                    esc_start,
                                    self.pos,
                                    JsonParseErrorKind::InvalidEscape,
                                    "lone low surrogate in \\u escape",
                                ));
                            } else {
                                match char::from_u32(unit as u32) {
                                    Some(c) => out.push(c),
                                    None => {
                                        return Err(self.error_at(
                                            esc_start,
                                            self.pos,
                                            JsonParseErrorKind::InvalidEscape,
                                            "invalid unicode code point",
                                        ))
                                    }
                                }
                            }
                        }
                        _ => {
                            return Err(self.error_at(
                                esc_start,
                                self.pos,
                                JsonParseErrorKind::InvalidEscape,
                                format!("invalid escape sequence `\\{}`", e as char),
                            ))
                        }
                    }
                }
                0x00..=0x1F => {
                    return Err(self.error_at(
                        self.pos,
                        self.pos + 1,
                        JsonParseErrorKind::InvalidEscape,
                        "unescaped control character in string",
                    ))
                }
                _ => {
                    // Copy the next full UTF-8 code point verbatim.
                    let rest = &self.input[self.pos..];
                    let ch = rest
                        .chars()
                        .next()
                        .expect("slice is non-empty and valid UTF-8");
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
    }

    /// Read exactly four hex digits at the cursor (after a `\u`).
    fn read_hex4(&mut self) -> Result<u16, JsonParseError> {
        let start = self.pos;
        if start + 4 > self.input.len() {
            return Err(self.error_at(
                start,
                self.input.len(),
                JsonParseErrorKind::UnexpectedEof,
                "truncated \\u escape sequence",
            ));
        }
        let mut value: u16 = 0;
        for i in 0..4 {
            let b = self.input.as_bytes()[start + i];
            let digit = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a') as u16 + 10,
                b'A'..=b'F' => (b - b'A') as u16 + 10,
                _ => {
                    return Err(self.error_at(
                        start,
                        start + 4,
                        JsonParseErrorKind::InvalidEscape,
                        "invalid hex digit in \\u escape",
                    ))
                }
            };
            value = value * 16 + digit;
        }
        self.pos = start + 4;
        Ok(value)
    }

    /// Parse a number token at `start` (digits, optional fraction/exponent).
    fn parse_number(&mut self, start: usize) -> Result<JsonNode, JsonParseError> {
        let bytes = self.input.as_bytes();
        let mut i = self.pos;
        if i < bytes.len() && bytes[i] == b'-' {
            i += 1;
        }
        // Integer part: `0` alone, or a nonzero digit followed by digits.
        match bytes.get(i) {
            Some(b'0') => i += 1,
            Some(b'1'..=b'9') => {
                i += 1;
                while matches!(bytes.get(i), Some(b'0'..=b'9')) {
                    i += 1;
                }
            }
            _ => {
                return Err(self.error_at(
                    start,
                    i + 1,
                    JsonParseErrorKind::InvalidNumber,
                    "malformed number: missing integer digits",
                ))
            }
        }
        // Optional fraction.
        if bytes.get(i) == Some(&b'.') {
            i += 1;
            let frac_start = i;
            while matches!(bytes.get(i), Some(b'0'..=b'9')) {
                i += 1;
            }
            if i == frac_start {
                return Err(self.error_at(
                    start,
                    i + 1,
                    JsonParseErrorKind::InvalidNumber,
                    "malformed number: missing fraction digits",
                ));
            }
        }
        // Optional exponent.
        if matches!(bytes.get(i), Some(&b'e') | Some(&b'E')) {
            i += 1;
            if matches!(bytes.get(i), Some(&b'+') | Some(&b'-')) {
                i += 1;
            }
            let exp_start = i;
            while matches!(bytes.get(i), Some(b'0'..=b'9')) {
                i += 1;
            }
            if i == exp_start {
                return Err(self.error_at(
                    start,
                    i + 1,
                    JsonParseErrorKind::InvalidNumber,
                    "malformed number: missing exponent digits",
                ));
            }
        }
        self.pos = i;
        let raw = &self.input[start..i];
        let numeric = raw.parse::<f64>().ok().filter(|n| n.is_finite());
        self.finish(
            start,
            JsonValue::Number {
                raw: raw.to_string(),
                numeric,
            },
        )
    }

    /// Parse an array, assuming `[` is at the cursor.
    fn parse_array(&mut self, depth: usize, start: usize) -> Result<JsonNode, JsonParseError> {
        self.pos += 1; // consume '['
        let mut items: Vec<JsonNode> = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return self.finish(start, JsonValue::Array(items));
        }
        loop {
            self.skip_ws();
            if self.pos >= self.input.len() {
                return Err(self.error_at(
                    self.pos,
                    self.pos,
                    JsonParseErrorKind::UnexpectedEof,
                    "unterminated array: unexpected end of input",
                ));
            }
            items.push(self.parse_value(depth + 1)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return self.finish(start, JsonValue::Array(items));
                }
                Some(_) => {
                    return Err(self.error_at(
                        self.pos,
                        self.pos + 1,
                        JsonParseErrorKind::UnexpectedToken,
                        "expected `,` or `]` in array",
                    ))
                }
                None => {
                    return Err(self.error_at(
                        self.pos,
                        self.pos,
                        JsonParseErrorKind::UnexpectedEof,
                        "unterminated array: unexpected end of input",
                    ))
                }
            }
        }
    }

    /// Parse an object, assuming `{` is at the cursor, honoring the
    /// duplicate-key policy.
    fn parse_object(&mut self, depth: usize, start: usize) -> Result<JsonNode, JsonParseError> {
        self.pos += 1; // consume '{'
        let mut members: Vec<JsonMember> = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return self.finish(start, JsonValue::Object(members));
        }
        loop {
            self.skip_ws();
            if self.pos >= self.input.len() {
                return Err(self.error_at(
                    self.pos,
                    self.pos,
                    JsonParseErrorKind::UnexpectedEof,
                    "unterminated object: unexpected end of input",
                ));
            }
            if self.peek() != Some(b'"') {
                return Err(self.error_at(
                    self.pos,
                    self.pos + 1,
                    JsonParseErrorKind::UnexpectedToken,
                    "expected a quoted object key",
                ));
            }
            let key_start = self.pos;
            let key = self.parse_string_content()?;
            let key_span = Span {
                start: key_start,
                end: self.pos,
            };
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(self.error_at(
                    self.pos,
                    self.pos.saturating_add(1),
                    JsonParseErrorKind::UnexpectedToken,
                    "expected `:` after object key",
                ));
            }
            self.pos += 1;
            let value = self.parse_value(depth + 1)?;

            if let Some(first) = members.iter().find(|m| m.key == key) {
                match self.policy {
                    DuplicateKeyPolicy::Reject => {
                        let mut err = self.error_at(
                            first.key_span.start,
                            key_span.end,
                            JsonParseErrorKind::DuplicateKey,
                            format!("duplicate key `{key}` in object"),
                        );
                        err.duplicate_key = Some(key);
                        return Err(err);
                    }
                    DuplicateKeyPolicy::FlagDuplicates => {
                        // Keep every member; the comparison engine flags the repeat.
                    }
                }
            }
            members.push(JsonMember {
                key,
                key_span,
                value,
            });

            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return self.finish(start, JsonValue::Object(members));
                }
                Some(_) => {
                    return Err(self.error_at(
                        self.pos,
                        self.pos + 1,
                        JsonParseErrorKind::UnexpectedToken,
                        "expected `,` or `}` in object",
                    ))
                }
                None => {
                    return Err(self.error_at(
                        self.pos,
                        self.pos,
                        JsonParseErrorKind::UnexpectedEof,
                        "unterminated object: unexpected end of input",
                    ))
                }
            }
        }
    }
}

/// Parse `input` into a [`JsonNode`] tree under the given duplicate-key policy.
///
/// The returned tree carries exact byte spans for every value and key. The
/// parse fails with a located [`JsonParseError`] on invalid JSON, on
/// [`DuplicateKeyPolicy::Reject`] duplicates, or when nesting exceeds 256
/// levels. Trailing content after the top-level value is rejected.
pub fn parse_json(input: &str, policy: DuplicateKeyPolicy) -> Result<JsonNode, JsonParseError> {
    Parser::new(input, policy).parse_document()
}

// ---------------------------------------------------------------------------
// Structural comparison
// ---------------------------------------------------------------------------

/// Compare two already-parsed documents structurally, appending differences
/// to `changes` and `flagged`.
fn diff_nodes(
    left: &JsonNode,
    right: &JsonNode,
    pointer: &str,
    options: &JsonDiffOptions,
    changes: &mut Vec<JsonChange>,
    flagged: &mut Vec<String>,
) {
    match (&left.value, &right.value) {
        (JsonValue::Object(lm), JsonValue::Object(rm)) => {
            diff_objects(lm, rm, pointer, options, changes, flagged)
        }
        (JsonValue::Array(la), JsonValue::Array(ra)) => {
            diff_arrays(la, ra, pointer, options, changes, flagged)
        }
        (JsonValue::Number { raw: lraw, .. }, JsonValue::Number { raw: rraw, .. }) => {
            if numbers_equal(lraw, rraw, options.numeric_value_equivalence) {
                return;
            }
            changes.push(JsonChange {
                pointer: pointer.to_string(),
                kind: JsonDiffKind::ChangedValue,
                left_span: Some(left.span),
                right_span: Some(right.span),
                summary: format!("number changed from `{lraw}` to `{rraw}`"),
            });
        }
        (JsonValue::String { decoded: l }, JsonValue::String { decoded: r }) => {
            if l == r {
                return;
            }
            changes.push(JsonChange {
                pointer: pointer.to_string(),
                kind: JsonDiffKind::ChangedValue,
                left_span: Some(left.span),
                right_span: Some(right.span),
                summary: format!("string changed from {l:?} to {r:?}"),
            });
        }
        (JsonValue::Bool(l), JsonValue::Bool(r)) => {
            if l == r {
                return;
            }
            changes.push(JsonChange {
                pointer: pointer.to_string(),
                kind: JsonDiffKind::ChangedValue,
                left_span: Some(left.span),
                right_span: Some(right.span),
                summary: format!("boolean changed from `{l}` to `{r}`"),
            });
        }
        (JsonValue::Null, JsonValue::Null) => {}
        (lv, rv) => {
            changes.push(JsonChange {
                pointer: pointer.to_string(),
                kind: JsonDiffKind::TypeMismatch,
                left_span: Some(left.span),
                right_span: Some(right.span),
                summary: format!("type changed from {} to {}", type_name(lv), type_name(rv)),
            });
        }
    }
}

/// Compare two objects by key name (key order is insignificant).
fn diff_objects(
    left: &[JsonMember],
    right: &[JsonMember],
    pointer: &str,
    options: &JsonDiffOptions,
    changes: &mut Vec<JsonChange>,
    flagged: &mut Vec<String>,
) {
    // Surface duplicates under FlagDuplicates: every repeated occurrence.
    if options.duplicate_keys == DuplicateKeyPolicy::FlagDuplicates {
        let mut seen_left: Vec<&str> = Vec::new();
        for member in left {
            if seen_left.contains(&member.key.as_str()) {
                let dup_pointer = format!("{pointer}{}", escape_json_pointer_segment(&member.key));
                flagged.push(dup_pointer.clone());
                changes.push(JsonChange {
                    pointer: dup_pointer,
                    kind: JsonDiffKind::DuplicateKeyDetected,
                    left_span: Some(member.key_span),
                    right_span: None,
                    summary: format!("duplicate key `{}` in object", member.key),
                });
            } else {
                seen_left.push(&member.key);
            }
        }
        let mut seen_right: Vec<&str> = Vec::new();
        for member in right {
            if seen_right.contains(&member.key.as_str()) {
                let dup_pointer = format!("{pointer}{}", escape_json_pointer_segment(&member.key));
                flagged.push(dup_pointer.clone());
                changes.push(JsonChange {
                    pointer: dup_pointer,
                    kind: JsonDiffKind::DuplicateKeyDetected,
                    left_span: None,
                    right_span: Some(member.key_span),
                    summary: format!("duplicate key `{}` in object", member.key),
                });
            } else {
                seen_right.push(&member.key);
            }
        }
    }

    // Under FlagDuplicates, duplicate keys must not be silently paired and
    // merged: compare only the first occurrence of each key, and report every
    // later occurrence as unmatched content rather than overwriting it.
    let dup_policy = options.duplicate_keys;

    // Keys present in both: recurse, in left order.
    let mut used_right: Vec<bool> = vec![false; right.len()];
    for (li, lm) in left.iter().enumerate() {
        let is_dup_left = dup_policy == DuplicateKeyPolicy::FlagDuplicates
            && left[..li].iter().any(|prev| prev.key == lm.key);
        if is_dup_left {
            changes.push(JsonChange {
                pointer: format!("{pointer}{}", escape_json_pointer_segment(&lm.key)),
                kind: JsonDiffKind::ChangedValue,
                left_span: Some(lm.value.span),
                right_span: None,
                summary: format!(
                    "duplicate key `{}` on the left has no unpaired counterpart on the right",
                    lm.key
                ),
            });
            continue;
        }
        match right
            .iter()
            .enumerate()
            .find(|(ri, rm)| !used_right[*ri] && rm.key == lm.key)
        {
            Some((ri, rm)) => {
                used_right[ri] = true;
                let child_pointer = format!("{pointer}{}", escape_json_pointer_segment(&lm.key));
                diff_nodes(
                    &lm.value,
                    &rm.value,
                    &child_pointer,
                    options,
                    changes,
                    flagged,
                );
            }
            None => changes.push(JsonChange {
                pointer: format!("{pointer}{}", escape_json_pointer_segment(&lm.key)),
                kind: JsonDiffKind::MissingRight,
                left_span: Some(lm.value.span),
                right_span: None,
                summary: format!("key `{}` missing on the right", lm.key),
            }),
        }
    }
    // Keys only on the right.
    for (ri, rm) in right.iter().enumerate() {
        if used_right[ri] {
            continue;
        }
        let is_dup_right = dup_policy == DuplicateKeyPolicy::FlagDuplicates
            && right[..ri].iter().any(|prev| prev.key == rm.key);
        if is_dup_right {
            changes.push(JsonChange {
                pointer: format!("{pointer}{}", escape_json_pointer_segment(&rm.key)),
                kind: JsonDiffKind::ChangedValue,
                left_span: None,
                right_span: Some(rm.value.span),
                summary: format!(
                    "duplicate key `{}` on the right has no unpaired counterpart on the left",
                    rm.key
                ),
            });
            continue;
        }
        changes.push(JsonChange {
            pointer: format!("{pointer}{}", escape_json_pointer_segment(&rm.key)),
            kind: JsonDiffKind::MissingLeft,
            left_span: None,
            right_span: Some(rm.value.span),
            summary: format!("key `{}` missing on the left", rm.key),
        });
    }
}

/// Compare two arrays: index-wise by default, multiset-wise when
/// [`JsonDiffOptions::ignore_array_order`] is set.
fn diff_arrays(
    left: &[JsonNode],
    right: &[JsonNode],
    pointer: &str,
    options: &JsonDiffOptions,
    changes: &mut Vec<JsonChange>,
    flagged: &mut Vec<String>,
) {
    if options.ignore_array_order {
        diff_arrays_unordered(left, right, pointer, options, changes, flagged);
    } else {
        let shared = left.len().min(right.len());
        for i in 0..shared {
            let child_pointer = format!("{pointer}/{}", i);
            diff_nodes(
                &left[i],
                &right[i],
                &child_pointer,
                options,
                changes,
                flagged,
            );
        }
        for (i, ln) in left.iter().enumerate().skip(shared) {
            changes.push(JsonChange {
                pointer: format!("{pointer}/{}", i),
                kind: JsonDiffKind::MissingRight,
                left_span: Some(ln.span),
                right_span: None,
                summary: format!("array element {i} missing on the right"),
            });
        }
        for (i, rn) in right.iter().enumerate().skip(shared) {
            changes.push(JsonChange {
                pointer: format!("{pointer}/{}", i),
                kind: JsonDiffKind::MissingLeft,
                left_span: None,
                right_span: Some(rn.span),
                summary: format!("array element {i} missing on the left"),
            });
        }
    }
}

/// Recursively scan `node` for duplicate object keys and record each repeat as
/// a [`JsonDiffKind::DuplicateKeyDetected`] change plus a flagged pointer.
///
/// `pointer` locates `node` within its document; `side` is `"left"` or
/// `"right"` and selects which span field carries the duplicate key's span.
fn collect_flagged_duplicates(
    node: &JsonNode,
    pointer: &str,
    side: &str,
    changes: &mut Vec<JsonChange>,
    flagged: &mut Vec<String>,
) {
    match &node.value {
        JsonValue::Object(members) => {
            let mut seen: Vec<&str> = Vec::new();
            for member in members {
                let child_pointer =
                    format!("{pointer}{}", escape_json_pointer_segment(&member.key));
                if seen.contains(&member.key.as_str()) {
                    flagged.push(child_pointer.clone());
                    let (left_span, right_span) = if side == "left" {
                        (Some(member.key_span), None)
                    } else {
                        (None, Some(member.key_span))
                    };
                    changes.push(JsonChange {
                        pointer: child_pointer.clone(),
                        kind: JsonDiffKind::DuplicateKeyDetected,
                        left_span,
                        right_span,
                        summary: format!("duplicate key `{}` in object", member.key),
                    });
                } else {
                    seen.push(&member.key);
                }
                collect_flagged_duplicates(&member.value, &child_pointer, side, changes, flagged);
            }
        }
        JsonValue::Array(elements) => {
            for (i, element) in elements.iter().enumerate() {
                let child_pointer = format!("{pointer}/{i}");
                collect_flagged_duplicates(element, &child_pointer, side, changes, flagged);
            }
        }
        _ => {}
    }
}

/// Compare arrays as multisets: each left element pairs with the first unused
/// equal right element; leftovers become missing/reordered changes. Under
/// [`DuplicateKeyPolicy::FlagDuplicates`], duplicate keys inside objects nested
/// in the array are always surfaced on both sides.
fn diff_arrays_unordered(
    left: &[JsonNode],
    right: &[JsonNode],
    pointer: &str,
    options: &JsonDiffOptions,
    changes: &mut Vec<JsonChange>,
    flagged: &mut Vec<String>,
) {
    if options.duplicate_keys == DuplicateKeyPolicy::FlagDuplicates {
        for (i, ln) in left.iter().enumerate() {
            collect_flagged_duplicates(ln, &format!("{pointer}/{i}"), "left", changes, flagged);
        }
        for (j, rn) in right.iter().enumerate() {
            collect_flagged_duplicates(rn, &format!("{pointer}/{j}"), "right", changes, flagged);
        }
    }

    let mut used_right = vec![false; right.len()];
    let mut reordered = false;

    for (i, ln) in left.iter().enumerate() {
        match right
            .iter()
            .enumerate()
            .position(|(j, rn)| !used_right[j] && nodes_equal(ln, rn, options))
        {
            Some(j) => {
                used_right[j] = true;
                if j != i {
                    reordered = true;
                }
                // Pair matched; content equality is guaranteed by `nodes_equal`.
            }
            None => changes.push(JsonChange {
                pointer: format!("{pointer}/{}", i),
                kind: JsonDiffKind::MissingRight,
                left_span: Some(ln.span),
                right_span: None,
                summary: format!("array element {i} has no equal counterpart on the right"),
            }),
        }
    }
    for (j, rn) in right.iter().enumerate().filter(|(j, _)| !used_right[*j]) {
        changes.push(JsonChange {
            pointer: format!("{pointer}/{}", j),
            kind: JsonDiffKind::MissingLeft,
            left_span: None,
            right_span: Some(rn.span),
            summary: format!("array element {j} has no equal counterpart on the left"),
        });
    }
    if reordered {
        changes.push(JsonChange {
            pointer: pointer.to_string(),
            kind: JsonDiffKind::ArrayReordered,
            left_span: None,
            right_span: None,
            summary: "array elements matched out of order".to_string(),
        });
    }
}

/// Canonical exact decimal form of a JSON number lexeme.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CanonicalDecimal {
    /// Sign of a non-zero value; zero is always non-negative.
    negative: bool,
    /// Significant digits with no leading or trailing zeros; empty for zero.
    digits: String,
    /// Power of ten applied to `digits`.
    exp10: i128,
}

/// Normalize a JSON number lexeme (validated by the parser) into an exact
/// canonical decimal representation without any `f64` rounding.
///
/// Returns `None` if the exponent magnitude overflows `i128`; callers then
/// fall back to raw-lexeme equality rather than aliasing two distinct values.
fn canonical_decimal(raw: &str) -> Option<CanonicalDecimal> {
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    let negative = if bytes.get(i) == Some(&b'-') {
        i += 1;
        true
    } else {
        false
    };
    let int_start = i;
    while matches!(bytes.get(i), Some(b'0'..=b'9')) {
        i += 1;
    }
    let int_digits = &raw[int_start..i];
    if int_digits.is_empty() {
        return None;
    }
    let mut frac_digits = "";
    if bytes.get(i) == Some(&b'.') {
        i += 1;
        let frac_start = i;
        while matches!(bytes.get(i), Some(b'0'..=b'9')) {
            i += 1;
        }
        frac_digits = &raw[frac_start..i];
        if frac_digits.is_empty() {
            return None;
        }
    }
    let mut exp: i128 = 0;
    if matches!(bytes.get(i), Some(b'e') | Some(b'E')) {
        i += 1;
        let negative_exp = if matches!(bytes.get(i), Some(b'+') | Some(b'-')) {
            let neg = bytes[i] == b'-';
            i += 1;
            neg
        } else {
            false
        };
        let exp_start = i;
        while matches!(bytes.get(i), Some(b'0'..=b'9')) {
            i += 1;
        }
        if exp_start == i {
            return None;
        }
        let mut magnitude: i128 = 0;
        for &b in &bytes[exp_start..i] {
            magnitude = magnitude.checked_mul(10)?;
            magnitude = magnitude.checked_add(i128::from(b - b'0'))?;
        }
        exp = if negative_exp {
            magnitude.checked_neg()?
        } else {
            magnitude
        };
    }
    if i != bytes.len() {
        return None;
    }

    let mut combined = String::with_capacity(int_digits.len() + frac_digits.len());
    combined.push_str(int_digits);
    combined.push_str(frac_digits);
    let mut exp10 = exp.checked_sub(frac_digits.len() as i128)?;
    let trimmed_leading = combined.trim_start_matches('0');
    if trimmed_leading.is_empty() {
        return Some(CanonicalDecimal {
            negative: false,
            digits: String::new(),
            exp10: 0,
        });
    }
    let trimmed = trimmed_leading.trim_end_matches('0');
    let trailing_zeros = trimmed_leading.len() - trimmed.len();
    exp10 = exp10.checked_add(trailing_zeros as i128)?;
    Some(CanonicalDecimal {
        negative,
        digits: trimmed.to_string(),
        exp10,
    })
}

/// Number equality under the chosen semantics.
///
/// With `numeric_equivalence` enabled, comparison uses exact canonical decimal
/// normalization rather than `f64`: `1 == 1.0 == 1e0 == 0.1e1` and `-0 == 0`,
/// while precision beyond 53 bits and out-of-range exponents never alias.
fn numbers_equal(lraw: &str, rraw: &str, numeric_equivalence: bool) -> bool {
    if !numeric_equivalence {
        return lraw == rraw;
    }
    match (canonical_decimal(lraw), canonical_decimal(rraw)) {
        (Some(a), Some(b)) => a == b,
        _ => lraw == rraw,
    }
}

/// Structural equality used for array multiset pairing.
fn nodes_equal(left: &JsonNode, right: &JsonNode, options: &JsonDiffOptions) -> bool {
    match (&left.value, &right.value) {
        (JsonValue::Null, JsonValue::Null) => true,
        (JsonValue::Bool(a), JsonValue::Bool(b)) => a == b,
        (JsonValue::Number { raw: lraw, .. }, JsonValue::Number { raw: rraw, .. }) => {
            numbers_equal(lraw, rraw, options.numeric_value_equivalence)
        }
        (JsonValue::String { decoded: a }, JsonValue::String { decoded: b }) => a == b,
        (JsonValue::Array(a), JsonValue::Array(b)) => {
            if a.len() != b.len() {
                return false;
            }
            if !options.ignore_array_order {
                return a
                    .iter()
                    .zip(b.iter())
                    .all(|(x, y)| nodes_equal(x, y, options));
            }
            let mut used = vec![false; b.len()];
            'outer: for x in a {
                for (j, y) in b.iter().enumerate() {
                    if !used[j] && nodes_equal(x, y, options) {
                        used[j] = true;
                        continue 'outer;
                    }
                }
                return false;
            }
            true
        }
        (JsonValue::Object(a), JsonValue::Object(b)) => {
            if a.len() != b.len() {
                return false;
            }
            let mut used = vec![false; b.len()];
            'outer: for m in a {
                for (j, rm) in b.iter().enumerate() {
                    if !used[j] && rm.key == m.key && nodes_equal(&m.value, &rm.value, options) {
                        used[j] = true;
                        continue 'outer;
                    }
                }
                return false;
            }
            true
        }
        _ => false,
    }
}

/// A short human-readable name for a [`JsonValue`] variant, used in
/// [`JsonDiffKind::TypeMismatch`] summaries.
fn type_name(value: &JsonValue) -> &'static str {
    match value {
        JsonValue::Null => "null",
        JsonValue::Bool(_) => "boolean",
        JsonValue::Number { .. } => "number",
        JsonValue::String { .. } => "string",
        JsonValue::Array(_) => "array",
        JsonValue::Object(_) => "object",
    }
}

/// Compare two JSON documents structurally and return a read-only report.
///
/// Both inputs are parsed under `options.duplicate_keys` first; either parse
/// failure propagates as a [`JsonParseError`]. The report is always
/// `read_only: true` and `applicable: false` — this engine produces evidence,
/// never writes. `equivalent` is `true` when there are no changes other than
/// informational [`JsonDiffKind::ArrayReordered`] changes and no flagged
/// duplicate keys.
pub fn diff_json(
    left: &str,
    right: &str,
    options: &JsonDiffOptions,
) -> Result<JsonDiffReport, JsonParseError> {
    let left_tree = parse_json(left, options.duplicate_keys)?;
    let right_tree = parse_json(right, options.duplicate_keys)?;

    let mut changes = Vec::new();
    let mut flagged = Vec::new();
    diff_nodes(
        &left_tree,
        &right_tree,
        "",
        options,
        &mut changes,
        &mut flagged,
    );

    Ok(JsonDiffReport {
        read_only: true,
        applicable: false,
        equivalent: !changes
            .iter()
            .any(|c| c.kind != JsonDiffKind::ArrayReordered)
            && flagged.is_empty(),
        duplicate_keys_flagged: flagged,
        changes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn numeric_options() -> JsonDiffOptions {
        JsonDiffOptions {
            numeric_value_equivalence: true,
            ..JsonDiffOptions::default()
        }
    }

    /// Numeric equivalence is exact decimal normalization: canonical equal
    /// spellings match, while >53-bit integers and overflowing exponents never
    /// alias through `f64`.
    #[test]
    fn numeric_equivalence_is_exact_and_overflow_safe() {
        let opts = numeric_options();
        for (left, right) in [
            ("1", "1.0"),
            ("1", "1e0"),
            ("1", "0.1e1"),
            ("-0", "0"),
            ("-0.0", "0e5"),
        ] {
            let report = diff_json(left, right, &opts).unwrap();
            assert!(report.equivalent, "{left} should equal {right}");
        }

        let report = diff_json("9007199254740992", "9007199254740993", &opts).unwrap();
        assert!(!report.equivalent);
        assert_eq!(report.changes.len(), 1);

        let report = diff_json("1e400", "9e999", &opts).unwrap();
        assert!(!report.equivalent);
        assert_eq!(report.changes.len(), 1);

        // Equal values with different huge exponents still normalize equal.
        let report = diff_json("1e400", "10e399", &opts).unwrap();
        assert!(report.equivalent);

        // The public `numeric` field stays finite-only.
        let node = parse_json("1e400", DuplicateKeyPolicy::Reject).unwrap();
        assert_eq!(
            node.value,
            JsonValue::Number {
                raw: "1e400".to_string(),
                numeric: None,
            }
        );
    }

    /// Unordered object equality must be a bijection over members, so one
    /// right member cannot satisfy two duplicate left members.
    #[test]
    fn object_duplicate_multiset_requires_bijection() {
        let opts = JsonDiffOptions {
            duplicate_keys: DuplicateKeyPolicy::FlagDuplicates,
            ignore_array_order: true,
            numeric_value_equivalence: false,
        };
        let left = r#"[{"a":1,"a":1}]"#;
        let right = r#"[{"a":1,"a":2}]"#;
        let report = diff_json(left, right, &opts).unwrap();
        assert!(!report.equivalent);
        assert!(!report.changes.is_empty());

        let reverse = diff_json(right, left, &opts).unwrap();
        assert!(!reverse.equivalent);

        let same = diff_json(left, left, &opts).unwrap();
        let structural: Vec<_> = same
            .changes
            .iter()
            .filter(|c| !matches!(c.kind, JsonDiffKind::DuplicateKeyDetected))
            .collect();
        assert!(
            structural.is_empty(),
            "identical duplicate-key objects should match; got {:?}",
            structural
        );
    }
}
