//! RFC 6901 JSON Pointer structural alignment with explicit missing vs null tracking.
//!
//! This module provides a self-contained RFC 8259 JSON parser that preserves exact
//! raw numeric lexemes (so `1.0` never collapses to `1`, and 30-digit integers are
//! compared without any `f64` rounding) and preserves duplicate object keys instead
//! of silently overwriting them. On top of that it performs a structural diff of two
//! JSON documents addressed by RFC 6901 JSON Pointers, distinguishing:
//!
//! * a missing member/element (`MissingOnLeft` / `MissingOnRight`),
//! * an explicit `null` (`NullVsMissing`),
//! * type changes and value changes,
//! * duplicate object keys (`DuplicateKeyObserved`), which are recorded, never guessed.
//!
//! Arrays can be aligned either by index (default; a reordered array differs) or by a
//! key field of its object elements (`ArrayMatchMode::ByKey`); ambiguous or duplicate
//! key-field values are always flagged and never resolved by guessing.

use serde::{Deserialize, Serialize};

/// Maximum recursion depth accepted by the raw JSON parser (RFC 8259 allows
/// implementations to bound nesting; deep documents are rejected instead of
/// overflowing the stack).
const MAX_DEPTH: usize = 256;

// ---------------------------------------------------------------------------
// Raw JSON value model
// ---------------------------------------------------------------------------

/// A JSON value that preserves the exact raw numeric lexeme and duplicate object
/// keys, unlike `serde_json::Value` (which coerces numbers to `f64` and drops
/// duplicate keys).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum RawJson {
    /// The JSON `null` literal.
    Null,
    /// A JSON boolean literal (`true` or `false`).
    Bool(bool),
    /// A JSON number kept verbatim as its source lexeme (e.g. `"1.0"`,
    /// `"-0"`, `"9007199254740993"`). No floating-point conversion is ever done.
    Number(String),
    /// A JSON string with escape sequences decoded to their Unicode content.
    String(String),
    /// A JSON array in source order.
    Array(Vec<RawJson>),
    /// A JSON object as an ordered list of `(key, value)` member pairs, keeping
    /// duplicate keys and source order instead of collapsing into a map.
    Object(Vec<(String, RawJson)>),
}

impl RawJson {
    fn kind(&self) -> &'static str {
        match self {
            RawJson::Null => "null",
            RawJson::Bool(_) => "boolean",
            RawJson::Number(_) => "number",
            RawJson::String(_) => "string",
            RawJson::Array(_) => "array",
            RawJson::Object(_) => "object",
        }
    }
}

fn raw_of(value: &RawJson) -> String {
    match value {
        RawJson::Null => "null".to_string(),
        RawJson::Bool(b) => b.to_string(),
        RawJson::Number(n) => n.clone(),
        RawJson::String(s) => serde_json::to_string(s).unwrap_or_default(),
        RawJson::Array(_) => "<array>".to_string(),
        RawJson::Object(_) => "<object>".to_string(),
    }
}

// ---------------------------------------------------------------------------
// RFC 6901 pointer escaping
// ---------------------------------------------------------------------------

/// Escape a single JSON Pointer reference token per RFC 6901: `~` becomes `~0`
/// and `/` becomes `~1`.
pub fn escape_token(token: &str) -> String {
    let mut out = String::with_capacity(token.len() + 2);
    for ch in token.chars() {
        match ch {
            '~' => out.push_str("~0"),
            '/' => out.push_str("~1"),
            _ => out.push(ch),
        }
    }
    out
}

/// Unescape a single JSON Pointer reference token per RFC 6901: `~1` becomes `/`
/// and `~0` becomes `~`. Only `~0` and `~1` are accepted; any other `~` sequence
/// (or a trailing `~`) is a strict error.
pub fn unescape_token(token: &str) -> Result<String, String> {
    let mut out = String::with_capacity(token.len());
    let mut chars = token.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '~' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('0') => out.push('~'),
            Some('1') => out.push('/'),
            Some(other) => {
                return Err(format!(
                    "invalid escape sequence ~{other} in JSON Pointer token"
                ))
            }
            None => return Err("trailing '~' in JSON Pointer token".to_string()),
        }
    }
    Ok(out)
}

fn push_token(pointer: &str, token: &str) -> String {
    format!("{}/{}", pointer, escape_token(token))
}

// ---------------------------------------------------------------------------
// RFC 8259 raw JSON parser
// ---------------------------------------------------------------------------

struct Parser<'a> {
    src: &'a str,
    pos: usize,
    depth: usize,
    reject_duplicate_keys: bool,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.src.as_bytes().get(self.pos).copied()
    }

    fn err<T>(&self, msg: &str) -> Result<T, String> {
        Err(format!("invalid JSON at byte {}: {}", self.pos, msg))
    }

    fn skip_ws(&mut self) {
        while matches!(
            self.peek(),
            Some(b' ') | Some(b'\t') | Some(b'\n') | Some(b'\r')
        ) {
            self.pos += 1;
        }
    }

    fn parse_value(&mut self) -> Result<RawJson, String> {
        self.skip_ws();
        if self.depth >= MAX_DEPTH {
            return self.err("recursion depth exceeds maximum nesting");
        }
        match self.peek() {
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b'"') => Ok(RawJson::String(self.parse_string()?)),
            Some(b't') => self.parse_literal("true", RawJson::Bool(true)),
            Some(b'f') => self.parse_literal("false", RawJson::Bool(false)),
            Some(b'n') => self.parse_literal("null", RawJson::Null),
            Some(b'-') | Some(b'0'..=b'9') => self.parse_number(),
            other => self.err(&format!("unexpected character {:?}", other)),
        }
    }

    fn parse_literal(&mut self, word: &str, value: RawJson) -> Result<RawJson, String> {
        if !self.src[self.pos..].starts_with(word) {
            return self.err(&format!("expected literal '{word}'"));
        }
        self.pos += word.len();
        Ok(value)
    }

    fn parse_number(&mut self) -> Result<RawJson, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                    self.pos += 1;
                }
            }
            _ => return self.err("invalid number: expected digit"),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !self.peek().is_some_and(|b| b.is_ascii_digit()) {
                return self.err("invalid number: expected fraction digit");
            }
            while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e') | Some(b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+') | Some(b'-')) {
                self.pos += 1;
            }
            if !self.peek().is_some_and(|b| b.is_ascii_digit()) {
                return self.err("invalid number: expected exponent digit");
            }
            while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                self.pos += 1;
            }
        }
        Ok(RawJson::Number(self.src[start..self.pos].to_string()))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        debug_assert_eq!(self.peek(), Some(b'"'));
        self.pos += 1;
        let bytes = self.src.as_bytes();
        let mut out = String::new();
        loop {
            let b = match bytes.get(self.pos) {
                Some(b) => *b,
                None => return self.err("unterminated string"),
            };
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = match bytes.get(self.pos) {
                        Some(b) => *b,
                        None => return self.err("unterminated escape"),
                    };
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let cp = self.parse_hex4()?;
                            let cp = if (0xD800..=0xDBFF).contains(&cp) {
                                // High surrogate: require a following low surrogate.
                                if bytes.get(self.pos) != Some(&b'\\')
                                    || bytes.get(self.pos + 1) != Some(&b'u')
                                {
                                    return self.err("lone high surrogate");
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return self.err("invalid low surrogate");
                                }
                                0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00)
                            } else if (0xDC00..=0xDFFF).contains(&cp) {
                                return self.err("lone low surrogate");
                            } else {
                                cp
                            };
                            match char::from_u32(cp) {
                                Some(c) => out.push(c),
                                None => return self.err("invalid code point"),
                            }
                        }
                        other => {
                            return self
                                .err(&format!("invalid escape character {:?}", other as char))
                        }
                    }
                }
                c if c < 0x20 => return self.err("unescaped control character in string"),
                _ => {
                    // Multi-byte UTF-8: copy the original slice through.
                    let ch_start = self.pos - 1;
                    let mut end = self.pos;
                    while end < bytes.len() && (bytes[end] & 0xC0) == 0x80 {
                        end += 1;
                    }
                    out.push_str(&self.src[ch_start..end]);
                    self.pos = end;
                }
            }
        }
    }

    fn parse_hex4(&mut self) -> Result<u32, String> {
        let bytes = self.src.as_bytes();
        let mut cp: u32 = 0;
        for _ in 0..4 {
            let b = match bytes.get(self.pos) {
                Some(b) => *b,
                None => return self.err("truncated \\u escape"),
            };
            let v = match b {
                b'0'..=b'9' => (b - b'0') as u32,
                b'a'..=b'f' => (b - b'a' + 10) as u32,
                b'A'..=b'F' => (b - b'A' + 10) as u32,
                _ => return self.err("invalid hex digit in \\u escape"),
            };
            cp = cp * 16 + v;
            self.pos += 1;
        }
        Ok(cp)
    }

    fn parse_array(&mut self) -> Result<RawJson, String> {
        self.pos += 1; // '['
        self.depth += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(RawJson::Array(items));
        }
        loop {
            let value = self.parse_value()?;
            items.push(value);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(RawJson::Array(items));
                }
                _ => return self.err("expected ',' or ']' in array"),
            }
        }
    }

    fn parse_object(&mut self) -> Result<RawJson, String> {
        self.pos += 1; // '{'
        self.depth += 1;
        let mut members: Vec<(String, RawJson)> = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(RawJson::Object(members));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return self.err("expected string member key");
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return self.err("expected ':' after member key");
            }
            self.pos += 1;
            if members.iter().any(|(k, _)| *k == key) && self.reject_duplicate_keys {
                return self.err(&format!("duplicate object key '{key}'"));
            }
            let value = self.parse_value()?;
            members.push((key, value));
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(RawJson::Object(members));
                }
                _ => return self.err("expected ',' or '}' in object"),
            }
        }
    }
}

/// Parse a JSON document per RFC 8259, preserving exact raw numeric lexemes,
/// string content, member order and duplicate object keys.
///
/// When `reject_duplicate_keys` is `true`, any duplicate object key is a parse
/// error; otherwise duplicates are retained in the parsed value. Nesting deeper
/// than [`MAX_DEPTH`] is rejected.
pub fn parse_json(input: &str, reject_duplicate_keys: bool) -> Result<RawJson, String> {
    let mut parser = Parser {
        src: input,
        pos: 0,
        depth: 0,
        reject_duplicate_keys,
    };
    let value = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos != parser.src.len() {
        return parser.err("trailing characters after JSON value");
    }
    Ok(value)
}

// ---------------------------------------------------------------------------
// Public diff types
// ---------------------------------------------------------------------------

/// How array elements are aligned during comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ArrayMatchMode {
    /// Align elements by their index; a reordered array therefore differs.
    ByIndex,
    /// Align object elements by the type-tagged scalar value of the named key
    /// field (string, number, boolean, or null). String, number, boolean and
    /// null values never collide with each other, and numbers compare by their
    /// exact raw lexeme. Elements that are not objects, lack the field, carry a
    /// non-scalar field value, or carry a duplicated field value are flagged
    /// (never guessed) and aligned positionally among the remaining unkeyed
    /// elements.
    ByKey(String),
}

/// Options controlling [`diff_json`] / [`diff_values`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonPointerOptions {
    /// Array alignment strategy.
    pub array_mode: ArrayMatchMode,
    /// Reject duplicate object keys as parse errors inside [`diff_json`].
    pub reject_duplicate_keys: bool,
}

impl Default for JsonPointerOptions {
    fn default() -> Self {
        JsonPointerOptions {
            array_mode: ArrayMatchMode::ByIndex,
            reject_duplicate_keys: false,
        }
    }
}

/// The kind of structural difference recorded for a JSON Pointer location.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum JsonDiffKind {
    /// The location exists on the right document but is missing on the left.
    MissingOnLeft,
    /// The location exists on the left document but is missing on the right.
    MissingOnRight,
    /// One side carries an explicit `null` where the other side has no member
    /// at all; `null` and missing are never conflated.
    NullVsMissing,
    /// The JSON types at the location differ.
    TypeChanged,
    /// Same type, different raw value (numbers compare by exact lexeme).
    ValueChanged,
    /// A duplicate object key was observed; recorded, never silently merged.
    DuplicateKeyObserved,
}

/// A single structural difference addressed by an RFC 6901 JSON Pointer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonPointerChange {
    /// RFC 6901 pointer to the differing location (empty string for the root).
    pub pointer: String,
    /// What kind of difference was found.
    pub kind: JsonDiffKind,
    /// Raw JSON lexeme of the left value at this location, if present.
    pub left_raw: Option<String>,
    /// Raw JSON lexeme of the right value at this location, if present.
    pub right_raw: Option<String>,
}

/// Full result of comparing two JSON documents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonPointerReport {
    /// `true` when no change of any kind was recorded. Duplicate-key and
    /// ambiguous-array-key observations surface as `DuplicateKeyObserved`
    /// changes, so documents with ambiguous structure are never reported as
    /// equivalent; `duplicate_keys` and `warnings` carry the same information
    /// for auditability.
    pub equivalent: bool,
    /// All recorded differences, in traversal order.
    pub changes: Vec<JsonPointerChange>,
    /// `(container pointer, key)` pairs for every duplicate object key seen on
    /// either side.
    pub duplicate_keys: Vec<(String, String)>,
    /// Human-readable warnings (e.g. unalignable array elements in `ByKey` mode).
    pub warnings: Vec<String>,
}

// ---------------------------------------------------------------------------
// Diff engine
// ---------------------------------------------------------------------------

fn member_groups<'a>(obj: &'a [(String, RawJson)]) -> Vec<(String, Vec<&'a RawJson>)> {
    let mut out: Vec<(String, Vec<&'a RawJson>)> = Vec::new();
    for (key, value) in obj {
        match out.iter_mut().find(|(ek, _)| ek == key) {
            Some((_, values)) => values.push(value),
            None => out.push((key.clone(), vec![value])),
        }
    }
    out
}

fn record_missing(
    report: &mut JsonPointerReport,
    pointer: &str,
    left: Option<&RawJson>,
    right: Option<&RawJson>,
) {
    // A present `null` opposite an absent location is NullVsMissing, never a
    // plain MissingOn* — the two states must stay distinguishable.
    let (kind, left_raw, right_raw) = match (left, right) {
        (Some(a), None) => {
            let kind = if matches!(a, RawJson::Null) {
                JsonDiffKind::NullVsMissing
            } else {
                JsonDiffKind::MissingOnRight
            };
            (kind, Some(raw_of(a)), None)
        }
        (None, Some(b)) => {
            let kind = if matches!(b, RawJson::Null) {
                JsonDiffKind::NullVsMissing
            } else {
                JsonDiffKind::MissingOnLeft
            };
            (kind, None, Some(raw_of(b)))
        }
        _ => return,
    };
    report.changes.push(JsonPointerChange {
        pointer: pointer.to_string(),
        kind,
        left_raw,
        right_raw,
    });
}

fn compare(
    left: &RawJson,
    right: &RawJson,
    pointer: &str,
    opts: &JsonPointerOptions,
    report: &mut JsonPointerReport,
) {
    if left.kind() != right.kind() {
        report.changes.push(JsonPointerChange {
            pointer: pointer.to_string(),
            kind: JsonDiffKind::TypeChanged,
            left_raw: Some(raw_of(left)),
            right_raw: Some(raw_of(right)),
        });
        return;
    }
    match (left, right) {
        (RawJson::Null, RawJson::Null) => {}
        (RawJson::Bool(a), RawJson::Bool(b)) => {
            if a != b {
                push_value_change(report, pointer, &a.to_string(), &b.to_string());
            }
        }
        (RawJson::Number(a), RawJson::Number(b)) => {
            if a != b {
                push_value_change(report, pointer, a, b);
            }
        }
        (RawJson::String(a), RawJson::String(b)) => {
            if a != b {
                push_value_change(report, pointer, a, b);
            }
        }
        (RawJson::Object(a), RawJson::Object(b)) => compare_objects(a, b, pointer, opts, report),
        (RawJson::Array(a), RawJson::Array(b)) => match &opts.array_mode {
            ArrayMatchMode::ByIndex => compare_by_index(a, b, pointer, opts, report),
            ArrayMatchMode::ByKey(field) => compare_by_key(a, b, pointer, field, opts, report),
        },
        _ => {}
    }
}

fn push_value_change(
    report: &mut JsonPointerReport,
    pointer: &str,
    left_raw: &str,
    right_raw: &str,
) {
    report.changes.push(JsonPointerChange {
        pointer: pointer.to_string(),
        kind: JsonDiffKind::ValueChanged,
        left_raw: Some(left_raw.to_string()),
        right_raw: Some(right_raw.to_string()),
    });
}

fn collect_group<'a>(groups: &[(String, Vec<&'a RawJson>)], key: &str) -> Vec<Option<&'a RawJson>> {
    groups
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, values)| values.iter().copied().map(Some).collect())
        .unwrap_or_default()
}

fn compare_objects(
    left: &[(String, RawJson)],
    right: &[(String, RawJson)],
    pointer: &str,
    opts: &JsonPointerOptions,
    report: &mut JsonPointerReport,
) {
    let left_groups = member_groups(left);
    let right_groups = member_groups(right);
    // Union of keys: left order first, then right-only keys in right order.
    let mut keys: Vec<&str> = Vec::new();
    for (key, _) in &left_groups {
        keys.push(key);
    }
    for (key, _) in &right_groups {
        if !keys.iter().any(|k| *k == key) {
            keys.push(key);
        }
    }
    for key in keys {
        let lvals = collect_group(&left_groups, key);
        let rvals = collect_group(&right_groups, key);
        if lvals.iter().any(|v| v.is_some()) || rvals.iter().any(|v| v.is_some()) {
            let lcount = lvals.len();
            let rcount = rvals.len();
            if lcount > 1 || rcount > 1 {
                let member_ptr = push_token(pointer, key);
                report.changes.push(JsonPointerChange {
                    pointer: member_ptr,
                    kind: JsonDiffKind::DuplicateKeyObserved,
                    left_raw: lvals.first().copied().flatten().map(raw_of),
                    right_raw: rvals.first().copied().flatten().map(raw_of),
                });
                report
                    .duplicate_keys
                    .push((pointer.to_string(), key.to_string()));
            }
            // Pair duplicate occurrences in source order; extra occurrences on
            // one side surface as Missing* rather than being dropped.
            for i in 0..lcount.max(rcount) {
                let child = push_token(pointer, key);
                match (
                    lvals.get(i).copied().flatten(),
                    rvals.get(i).copied().flatten(),
                ) {
                    (Some(a), Some(b)) => compare(a, b, &child, opts, report),
                    (Some(a), None) => record_missing(report, &child, Some(a), None),
                    (None, Some(b)) => record_missing(report, &child, None, Some(b)),
                    (None, None) => {}
                }
            }
        }
    }
}

fn compare_by_index(
    left: &[RawJson],
    right: &[RawJson],
    pointer: &str,
    opts: &JsonPointerOptions,
    report: &mut JsonPointerReport,
) {
    for i in 0..left.len().max(right.len()) {
        let child = push_token(pointer, &i.to_string());
        match (left.get(i), right.get(i)) {
            (Some(a), Some(b)) => compare(a, b, &child, opts, report),
            (Some(a), None) => record_missing(report, &child, Some(a), None),
            (None, Some(b)) => record_missing(report, &child, None, Some(b)),
            (None, None) => {}
        }
    }
}

/// Type-tagged scalar key value extracted from an element's key field.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum KeyValue {
    /// A JSON string value; its pointer token stays the raw string for
    /// backward compatibility with existing pointer expectations.
    String(String),
    /// A JSON number kept by its exact raw lexeme.
    Number(String),
    /// A JSON boolean value.
    Bool(bool),
    /// The JSON `null` literal.
    Null,
}

impl KeyValue {
    /// Unambiguous JSON Pointer token for this keyed element. String keys keep
    /// their raw text; non-string scalars carry a type tag.
    fn pointer_token(&self) -> String {
        match self {
            KeyValue::String(s) => s.clone(),
            KeyValue::Number(n) => format!("number:{n}"),
            KeyValue::Bool(b) => format!("bool:{b}"),
            KeyValue::Null => "null:null".to_string(),
        }
    }
}

fn key_field(value: &RawJson, field: &str) -> Option<KeyValue> {
    match value {
        RawJson::Object(members) => {
            members
                .iter()
                .find(|(k, _)| k == field)
                .and_then(|(_, v)| match v {
                    RawJson::String(s) => Some(KeyValue::String(s.clone())),
                    RawJson::Number(n) => Some(KeyValue::Number(n.clone())),
                    RawJson::Bool(b) => Some(KeyValue::Bool(*b)),
                    RawJson::Null => Some(KeyValue::Null),
                    RawJson::Array(_) | RawJson::Object(_) => None,
                })
        }
        _ => None,
    }
}

/// Partition array elements into unique-keyed, unkeyed and ambiguous (duplicated
/// key-field value) buckets. Ambiguous elements are returned separately so the
/// caller can flag them instead of guessing an alignment.
fn partition_by_key_field<'v>(
    items: &'v [RawJson],
    field: &str,
) -> (
    Vec<(KeyValue, &'v RawJson)>,
    Vec<&'v RawJson>,
    Vec<&'v RawJson>,
) {
    let keys: Vec<Option<KeyValue>> = items.iter().map(|item| key_field(item, field)).collect();
    let mut counts: std::collections::HashMap<KeyValue, usize> = std::collections::HashMap::new();
    for k in keys.iter().flatten() {
        *counts.entry(k.clone()).or_insert(0) += 1;
    }
    let mut keyed = Vec::new();
    let mut unkeyed = Vec::new();
    let mut ambiguous = Vec::new();
    for (idx, item) in items.iter().enumerate() {
        match &keys[idx] {
            Some(k) if counts.get(k).copied().unwrap_or(0) == 1 => keyed.push((k.clone(), item)),
            Some(_) => ambiguous.push(item),
            None => unkeyed.push(item),
        }
    }
    (keyed, unkeyed, ambiguous)
}

fn compare_by_key(
    left: &[RawJson],
    right: &[RawJson],
    pointer: &str,
    field: &str,
    opts: &JsonPointerOptions,
    report: &mut JsonPointerReport,
) {
    let (left_keyed, left_rest, left_ambiguous) = partition_by_key_field(left, field);
    let (right_keyed, right_rest, right_ambiguous) = partition_by_key_field(right, field);

    if !left_ambiguous.is_empty() || !right_ambiguous.is_empty() {
        // Ambiguous (duplicated) key-field values are flagged, never guessed:
        // such elements stay unmatched on their side instead of being paired.
        report.warnings.push(format!(
            "array at {pointer} contains elements with ambiguous (duplicated) values for \
             key field '{field}'; they are flagged, never guessed and never matched"
        ));
        for (side, item) in left_ambiguous
            .iter()
            .map(|i| ("left", *i))
            .chain(right_ambiguous.iter().map(|i| ("right", *i)))
        {
            report.changes.push(JsonPointerChange {
                pointer: format!("{pointer}#{side}"),
                kind: JsonDiffKind::DuplicateKeyObserved,
                left_raw: if side == "left" {
                    Some(raw_of(item))
                } else {
                    None
                },
                right_raw: if side == "right" {
                    Some(raw_of(item))
                } else {
                    None
                },
            });
        }
    }

    let mut matched_right: std::collections::HashSet<KeyValue> = std::collections::HashSet::new();
    for (k, a) in &left_keyed {
        let child = push_token(pointer, &k.pointer_token());
        match right_keyed.iter().find(|(rk, _)| rk == k) {
            Some((_, b)) => {
                matched_right.insert(k.clone());
                compare(a, b, &child, opts, report);
            }
            None => record_missing(report, &child, Some(a), None),
        }
    }
    for (k, b) in &right_keyed {
        if !matched_right.contains(k) {
            let child = push_token(pointer, &k.pointer_token());
            record_missing(report, &child, None, Some(b));
        }
    }

    // Unkeyed elements are aligned positionally among themselves.
    for j in 0..left_rest.len().max(right_rest.len()) {
        let child = push_token(pointer, &j.to_string());
        match (left_rest.get(j).copied(), right_rest.get(j).copied()) {
            (Some(a), Some(b)) => compare(a, b, &child, opts, report),
            (Some(a), None) => record_missing(report, &child, Some(a), None),
            (None, Some(b)) => record_missing(report, &child, None, Some(b)),
            (None, None) => {}
        }
    }
}

/// Compare two already-parsed [`RawJson`] values structurally.
pub fn diff_values(
    left: &RawJson,
    right: &RawJson,
    options: &JsonPointerOptions,
) -> JsonPointerReport {
    let mut report = JsonPointerReport {
        equivalent: true,
        changes: Vec::new(),
        duplicate_keys: Vec::new(),
        warnings: Vec::new(),
    };
    compare(left, right, "", options, &mut report);
    // Equivalence means no change of any kind was recorded: duplicate-key and
    // ambiguous-array-key observations surface through `changes` too, so a
    // document whose structure could not be confidently aligned is never
    // silently reported as equivalent.
    report.equivalent = report.changes.is_empty();
    report
}

/// Parse and structurally compare two JSON documents, addressed by RFC 6901
/// JSON Pointers. Duplicate object keys are recorded (or rejected when
/// `options.reject_duplicate_keys` is set); missing members and explicit
/// `null` are never conflated; numbers compare by their exact raw lexeme.
pub fn diff_json(
    left: &str,
    right: &str,
    options: &JsonPointerOptions,
) -> Result<JsonPointerReport, String> {
    let left_val = parse_json(left, options.reject_duplicate_keys)?;
    let right_val = parse_json(right, options.reject_duplicate_keys)?;
    Ok(diff_values(&left_val, &right_val, options))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn opts_by_index() -> JsonPointerOptions {
        JsonPointerOptions::default()
    }

    fn opts_by_key(field: &str) -> JsonPointerOptions {
        JsonPointerOptions {
            array_mode: ArrayMatchMode::ByKey(field.to_string()),
            reject_duplicate_keys: false,
        }
    }

    #[test]
    fn pointer_token_escaping_roundtrip() {
        assert_eq!(escape_token("a/b"), "a~1b");
        assert_eq!(escape_token("m~n"), "m~0n");
        assert_eq!(unescape_token("a~1b").unwrap(), "a/b");
        assert_eq!(unescape_token("m~0n").unwrap(), "m~n");
        assert!(unescape_token("~2").is_err());
        assert!(unescape_token("trailing~").is_err());
        assert_eq!(unescape_token("~01").unwrap(), "~1");
        assert_eq!(unescape_token("~0~1").unwrap(), "~/");
    }

    #[test]
    fn escaped_slash_and_tilde_keys_in_diff_pointers() {
        let report = diff_json(r#"{"a/b":1,"m~n":2}"#, r#"{}"#, &opts_by_index()).unwrap();
        assert!(!report.equivalent);
        assert_eq!(report.changes.len(), 2);
        assert_eq!(report.changes[0].pointer, "/a~1b");
        assert_eq!(report.changes[0].kind, JsonDiffKind::MissingOnRight);
        assert_eq!(report.changes[1].pointer, "/m~0n");
        assert_eq!(report.changes[1].kind, JsonDiffKind::MissingOnRight);
        // Round-trip: unescaping the pointer token recovers the raw key.
        assert_eq!(unescape_token("a~1b").unwrap(), "a/b");
        assert_eq!(unescape_token("m~0n").unwrap(), "m~n");
    }

    #[test]
    fn nested_arrays_value_change() {
        let report = diff_json(
            r#"{"a":[[1,2],[3]]}"#,
            r#"{"a":[[1,2],[4]]}"#,
            &opts_by_index(),
        )
        .unwrap();
        assert!(!report.equivalent);
        assert_eq!(report.changes.len(), 1);
        assert_eq!(report.changes[0].pointer, "/a/1/0");
        assert_eq!(report.changes[0].kind, JsonDiffKind::ValueChanged);
        assert_eq!(report.changes[0].left_raw.as_deref(), Some("3"));
        assert_eq!(report.changes[0].right_raw.as_deref(), Some("4"));
    }

    #[test]
    fn duplicate_object_keys_preserved_and_flagged() {
        // Duplicate keys are recorded (never merged, never silently equivalent).
        let report = diff_json(r#"{"a":1,"a":2}"#, r#"{"a":1,"a":2}"#, &opts_by_index()).unwrap();
        assert!(!report.equivalent);
        assert_eq!(
            report.duplicate_keys,
            vec![("".to_string(), "a".to_string())]
        );
        assert!(report
            .changes
            .iter()
            .any(|c| c.kind == JsonDiffKind::DuplicateKeyObserved));
    }

    #[test]
    fn duplicate_object_keys_with_differing_values() {
        let report = diff_json(r#"{"a":1,"a":2}"#, r#"{"a":1,"a":3}"#, &opts_by_index()).unwrap();
        assert!(!report.equivalent);
        assert!(report.changes.iter().any(|c| {
            c.kind == JsonDiffKind::ValueChanged
                && c.pointer == "/a"
                && c.left_raw.as_deref() == Some("2")
                && c.right_raw.as_deref() == Some("3")
        }));
    }

    #[test]
    fn reject_duplicate_keys_option() {
        assert!(parse_json(r#"{"a":1,"a":2}"#, true).is_err());
        assert!(parse_json(r#"{"a":1,"a":2}"#, false).is_ok());
        let report = diff_json(
            r#"{"a":1,"a":2}"#,
            "{}",
            &JsonPointerOptions {
                array_mode: ArrayMatchMode::ByIndex,
                reject_duplicate_keys: true,
            },
        );
        assert!(report.is_err());
    }

    #[test]
    fn missing_never_conflated_with_explicit_null() {
        let report = diff_json(r#"{"x":null}"#, "{}", &opts_by_index()).unwrap();
        assert!(!report.equivalent);
        assert_eq!(report.changes.len(), 1);
        assert_eq!(report.changes[0].kind, JsonDiffKind::NullVsMissing);
        assert_eq!(report.changes[0].left_raw.as_deref(), Some("null"));
        assert!(report.changes[0].right_raw.is_none());

        // Same rule inside arrays.
        let report = diff_json("[null]", "[]", &opts_by_index()).unwrap();
        assert_eq!(report.changes[0].kind, JsonDiffKind::NullVsMissing);

        // Explicit null on both sides is equivalent.
        let report = diff_json(r#"{"x":null}"#, r#"{"x":null}"#, &opts_by_index()).unwrap();
        assert!(report.equivalent);

        // Plain missing stays MissingOn*.
        let report = diff_json(r#"{"x":1}"#, "{}", &opts_by_index()).unwrap();
        assert_eq!(report.changes[0].kind, JsonDiffKind::MissingOnRight);
    }

    #[test]
    fn super_long_integers_and_lexeme_exactness() {
        // Beyond u64::MAX / i64::MAX: 9007199254740993 vs ...992 must differ.
        let report = diff_json(
            r#"{"n":9007199254740993}"#,
            r#"{"n":9007199254740992}"#,
            &opts_by_index(),
        )
        .unwrap();
        assert!(!report.equivalent);
        assert_eq!(
            report.changes[0].left_raw.as_deref(),
            Some("9007199254740993")
        );
        assert_eq!(
            report.changes[0].right_raw.as_deref(),
            Some("9007199254740992")
        );

        // Identical 30-digit integers are equivalent.
        let big = "123456789012345678901234567890";
        let report = diff_json(
            &format!(r#"{{"n":{big}}}"#),
            &format!(r#"{{"n":{big}}}"#),
            &opts_by_index(),
        )
        .unwrap();
        assert!(report.equivalent);

        // 30-digit integers differing in the last digit differ.
        let report = diff_json(
            &format!(r#"{{"n":{big}}}"#),
            r#"{"n":123456789012345678901234567891}"#,
            &opts_by_index(),
        )
        .unwrap();
        assert!(!report.equivalent);

        // "1.0" vs "1" differ: raw lexemes are preserved, not numeric values.
        let report = diff_json(r#"{"n":1.0}"#, r#"{"n":1}"#, &opts_by_index()).unwrap();
        assert!(!report.equivalent);
        assert_eq!(report.changes[0].kind, JsonDiffKind::ValueChanged);
    }

    #[test]
    fn object_key_reordering_is_equivalent() {
        let report = diff_json(r#"{"a":1,"b":2}"#, r#"{"b":2,"a":1}"#, &opts_by_index()).unwrap();
        assert!(report.equivalent);
        assert!(report.changes.is_empty());
    }

    #[test]
    fn array_reordering_differs_by_default() {
        let report = diff_json("[1,2]", "[2,1]", &opts_by_index()).unwrap();
        assert!(!report.equivalent);
        assert_eq!(report.changes.len(), 2);
        assert!(report
            .changes
            .iter()
            .all(|c| c.kind == JsonDiffKind::ValueChanged));
        assert_eq!(report.changes[0].pointer, "/0");
        assert_eq!(report.changes[1].pointer, "/1");
    }

    #[test]
    fn keyed_array_alignment_equivalence_and_by_index_difference() {
        let left = r#"[{"id":"a","v":1},{"id":"b","v":2}]"#;
        let right = r#"[{"id":"b","v":2},{"id":"a","v":1}]"#;
        // ByKey: reordered keyed array is equivalent.
        let report = diff_json(left, right, &opts_by_key("id")).unwrap();
        assert!(report.equivalent);
        assert!(report.changes.is_empty());
        // ByIndex: the same documents differ.
        let report = diff_json(left, right, &opts_by_index()).unwrap();
        assert!(!report.equivalent);
    }

    #[test]
    fn keyed_array_missing_and_type_changes() {
        let left = r#"[{"id":"a","v":1},{"id":"b"}]"#;
        let right = r#"[{"id":"a","v":2},{"id":"c","v":3}]"#;
        let report = diff_json(left, right, &opts_by_key("id")).unwrap();
        assert!(!report.equivalent);
        let kinds: Vec<_> = report
            .changes
            .iter()
            .map(|c| (c.pointer.as_str(), c.kind))
            .collect();
        assert!(kinds.contains(&("/a/v", JsonDiffKind::ValueChanged)));
        assert!(kinds.contains(&("/b", JsonDiffKind::MissingOnRight)));
        assert!(kinds.contains(&("/c", JsonDiffKind::MissingOnLeft)));
    }

    #[test]
    fn keyed_array_ambiguous_keys_flagged_never_guessed() {
        let doc = r#"[{"id":"a","v":1},{"id":"a","v":2}]"#;
        let report = diff_json(doc, doc, &opts_by_key("id")).unwrap();
        // Identical documents with an ambiguous duplicate key are NOT declared
        // equivalent: ambiguous elements stay unmatched instead of guessed.
        assert!(!report.equivalent);
        assert!(!report.warnings.is_empty());
        assert!(report
            .changes
            .iter()
            .any(|c| c.kind == JsonDiffKind::DuplicateKeyObserved));
    }

    #[test]
    fn type_changes_detected() {
        let report = diff_json(r#"{"x":1}"#, r#"{"x":"1"}"#, &opts_by_index()).unwrap();
        assert_eq!(report.changes[0].kind, JsonDiffKind::TypeChanged);
        let report = diff_json("true", "1", &opts_by_index()).unwrap();
        assert_eq!(report.changes[0].kind, JsonDiffKind::TypeChanged);
    }

    #[test]
    fn parser_rejects_malformed_json_and_deep_nesting() {
        assert!(parse_json(r#"{"a":}"#, false).is_err());
        assert!(parse_json("[1,]", false).is_err());
        assert!(parse_json(r#"{"a" 1}"#, false).is_err());
        assert!(parse_json("1 2", false).is_err());
        let deep = "[".repeat(300) + &"]".repeat(300);
        assert!(parse_json(&deep, false).is_err());
        // Valid escapes and unicode parse cleanly.
        assert!(parse_json(r#""Aé""#, false).is_ok());
        assert!(parse_json(r#""😀""#, false).is_ok());
    }

    #[test]
    fn report_serializes() {
        let report = diff_json(r#"{"a":1}"#, r#"{"a":2}"#, &opts_by_index()).unwrap();
        let json = serde_json::to_string(&report).unwrap();
        let back: JsonPointerReport = serde_json::from_str(&json).unwrap();
        assert_eq!(report, back);
    }

    /// Numeric key fields align reordered elements and duplicate numeric IDs
    /// are flagged as ambiguous rather than guessed.
    #[test]
    fn by_key_aligns_numeric_ids_and_flags_duplicate_numeric_ids() {
        let left = r#"[{"id":2,"v":"b"},{"id":1,"v":"a"}]"#;
        let right = r#"[{"id":1,"v":"a"},{"id":2,"v":"b"}]"#;
        let report = diff_json(left, right, &opts_by_key("id")).unwrap();
        assert!(report.equivalent);
        assert!(report.changes.is_empty());

        let doc = r#"[{"id":1,"v":"a"},{"id":1,"v":"b"}]"#;
        let dup = diff_json(doc, doc, &opts_by_key("id")).unwrap();
        assert!(!dup.equivalent);
        assert!(!dup.warnings.is_empty());
        assert!(dup
            .changes
            .iter()
            .any(|c| c.kind == JsonDiffKind::DuplicateKeyObserved));
    }

    /// String, number and boolean key-field values are type-tagged so they
    /// never collide with one another.
    #[test]
    fn by_key_type_tagging_prevents_string_number_bool_collisions() {
        let report = diff_json(
            r#"[{"id":"1","v":"a"}]"#,
            r#"[{"id":1,"v":"a"}]"#,
            &opts_by_key("id"),
        )
        .unwrap();
        assert!(!report.equivalent);
        assert!(report
            .changes
            .iter()
            .any(|c| c.kind == JsonDiffKind::MissingOnRight && c.pointer == "/1"));
        assert!(report
            .changes
            .iter()
            .any(|c| { c.kind == JsonDiffKind::MissingOnLeft && c.pointer == "/number:1" }));

        let bool_report = diff_json(
            r#"[{"id":true,"v":1}]"#,
            r#"[{"id":"true","v":1}]"#,
            &opts_by_key("id"),
        )
        .unwrap();
        assert!(!bool_report.equivalent);
    }
}
