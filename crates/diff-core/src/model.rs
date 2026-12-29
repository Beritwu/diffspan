//! Versioned request/result contract for Diff Engine.
//!
//! The contract is deliberately independent of any comparison engine. A
//! result always states *what was checked*, *how it was checked* and *what was
//! not checked*, so a caller can never mistake an unknown layer for a
//! verified match. Every position is a zero-based half-open byte span
//! `[start, end)` into the original input; display line numbers are 1-based.

use crate::Cancel;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::BTreeMap;
use std::fmt;

/// Schema version written into every request and result.
pub const SCHEMA_VERSION: &str = "diff-engine/1";

/// Which side of a comparison a value refers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Side {
    /// Left (baseline / "before") input.
    Left,
    /// Right (candidate / "after") input.
    Right,
}

impl Side {
    /// Human-readable name used in messages.
    pub fn as_str(self) -> &'static str {
        match self {
            Side::Left => "left",
            Side::Right => "right",
        }
    }
}

/// Zero-based half-open byte range `[start, end)` into an original input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ByteSpan {
    /// First byte offset, inclusive.
    pub start: u64,
    /// Byte offset just past the last byte, exclusive.
    pub end: u64,
}

impl ByteSpan {
    /// Create a span. `start` must not exceed `end`.
    pub const fn new(start: u64, end: u64) -> Self {
        Self { start, end }
    }

    /// Span covering `[0, len)`.
    pub const fn of_len(len: u64) -> Self {
        Self { start: 0, end: len }
    }

    /// Whether the span covers no bytes.
    pub const fn is_empty(&self) -> bool {
        self.start >= self.end
    }

    /// Number of bytes covered.
    pub const fn len(&self) -> u64 {
        self.end.saturating_sub(self.start)
    }

    /// Whether `offset` lies inside the half-open range.
    pub const fn contains(&self, offset: u64) -> bool {
        offset >= self.start && offset < self.end
    }
}

impl fmt::Display for ByteSpan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}, {})", self.start, self.end)
    }
}

/// Failure of a controlled content-revision read.
#[derive(Debug)]
pub enum RevisionReadError {
    /// The reader itself failed.
    Io(std::io::Error),
    /// Cancellation was requested before or during hashing.
    Cancelled,
    /// The caller's read budget (charge callback) was exceeded.
    BudgetExceeded,
}

/// Content revision of an input, e.g. `blake3:<hex>`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ContentRevision(pub String);

impl ContentRevision {
    /// Compute the verified content revision of a byte slice.
    pub fn of_bytes(bytes: &[u8]) -> Self {
        let hash = blake3::hash(bytes);
        Self(format!("blake3:{}", hash.to_hex()))
    }

    /// Compute the content revision of a reader without holding its bytes in
    /// memory at once.
    ///
    /// # Errors
    ///
    /// Returns the first I/O error raised by `reader`.
    pub fn of_reader<R: std::io::Read>(mut reader: R) -> std::io::Result<Self> {
        let mut hasher = blake3::Hasher::new();
        let mut buffer = [0u8; 64 * 1024];
        loop {
            let read = reader.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
        }
        Ok(Self(format!("blake3:{}", hasher.finalize().to_hex())))
    }

    /// Compute the content revision of a reader with cancellation, per-chunk
    /// notification and read-budget charging.
    ///
    /// `on_chunk` is called with the zero-based chunk index and byte count of
    /// each non-empty 64 KiB read before the chunk is hashed.
    ///
    /// # Errors
    ///
    /// Returns [`RevisionReadError::Cancelled`] if cancellation is requested
    /// before the first read or after any chunk, [`RevisionReadError::BudgetExceeded`]
    /// if `charge` rejects a chunk, and [`RevisionReadError::Io`] on the first
    /// I/O error raised by `reader`.
    pub fn of_reader_controlled<R: std::io::Read>(
        reader: R,
        cancel: &dyn Cancel,
        mut on_chunk: impl FnMut(u64, u64),
        mut charge: impl FnMut(u64) -> Result<(), ()>,
    ) -> Result<Self, RevisionReadError> {
        let mut reader = reader;
        let mut hasher = blake3::Hasher::new();
        let mut buffer = [0u8; 64 * 1024];
        if cancel.is_cancelled() {
            return Err(RevisionReadError::Cancelled);
        }
        let mut chunk_index: u64 = 0;
        loop {
            let read = reader.read(&mut buffer).map_err(RevisionReadError::Io)?;
            if read == 0 {
                break;
            }
            on_chunk(chunk_index, read as u64);
            if cancel.is_cancelled() {
                return Err(RevisionReadError::Cancelled);
            }
            if charge(read as u64).is_err() {
                return Err(RevisionReadError::BudgetExceeded);
            }
            hasher.update(&buffer[..read]);
            chunk_index += 1;
        }
        Ok(Self(format!("blake3:{}", hasher.finalize().to_hex())))
    }

    /// Compute the content revision of a byte slice in 64 KiB chunks,
    /// returning `None` if cancellation is observed before or during hashing.
    pub fn of_bytes_cancellable(bytes: &[u8], cancel: &dyn Cancel) -> Option<Self> {
        if cancel.is_cancelled() {
            return None;
        }
        let mut hasher = blake3::Hasher::new();
        for chunk in bytes.chunks(64 * 1024) {
            hasher.update(chunk);
            if cancel.is_cancelled() {
                return None;
            }
        }
        if cancel.is_cancelled() {
            return None;
        }
        Some(Self(format!("blake3:{}", hasher.finalize().to_hex())))
    }

    /// Borrow the revision string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ContentRevision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Caller-declared description of one side of a comparison.
///
/// `expected_revision` and `size_bytes` are optional drift guards: when the
/// engine reads content it verifies them and reports `stale` on mismatch.
/// `size_bytes` and `modified_unix_seconds` are also the observed metadata
/// used by `quick` mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceInput {
    /// Relative path or caller label. `diff-core` never opens it.
    pub locator: String,
    /// Optional content revision the caller expects to compare.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_revision: Option<ContentRevision>,
    /// Observed size in bytes, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    /// Observed modification time in seconds since the Unix epoch, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified_unix_seconds: Option<i64>,
}

impl SourceInput {
    /// Declare a source by locator only.
    pub fn new(locator: impl Into<String>) -> Self {
        Self {
            locator: locator.into(),
            expected_revision: None,
            size_bytes: None,
            modified_unix_seconds: None,
        }
    }

    /// Set the expected content revision (drift guard).
    pub fn with_revision(mut self, revision: ContentRevision) -> Self {
        self.expected_revision = Some(revision);
        self
    }

    /// Set the observed size and modification time.
    pub fn with_metadata(mut self, size_bytes: u64, modified_unix_seconds: Option<i64>) -> Self {
        self.size_bytes = Some(size_bytes);
        self.modified_unix_seconds = modified_unix_seconds;
        self
    }
}

/// Resolved description of one side as actually used by the comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedSource {
    /// Relative path or caller label copied from the request.
    pub locator: String,
    /// Verified content revision, or `None` when content was not read.
    pub revision: Option<ContentRevision>,
    /// Size in bytes when content or metadata was available.
    pub size_bytes: Option<u64>,
    /// Observed or declared modification time in Unix seconds.
    pub modified_unix_seconds: Option<i64>,
}

/// What the caller is asking the comparison to establish.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompareMode {
    /// Metadata-only precheck. Never reads content and never claims content
    /// equality; declared content revisions are not verified in this mode.
    Quick,
    /// Exact byte verification, optionally with located byte ranges.
    Exact,
    /// Byte verification plus a rule-driven semantic verdict.
    Semantic,
}

/// Profile identifier and rule revision the result was computed under.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileRef {
    /// Stable profile id, e.g. `text/default` or `csv-score`.
    pub id: String,
    /// Revision of the rules in that profile.
    pub rule_revision: String,
}

impl ProfileRef {
    /// Build a profile reference.
    pub fn new(id: impl Into<String>, rule_revision: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            rule_revision: rule_revision.into(),
        }
    }
}

/// Line alignment algorithm for the text layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TextAlgorithm {
    /// Default histogram alignment (falls back to Myers above 50,000 lines).
    #[default]
    Standard,
    /// Patience-style rare-anchor alignment.
    Patience,
    /// Myers alignment with the usual cut-off heuristics.
    Myers,
    /// Myers alignment with heuristics disabled.
    MyersMinimal,
    /// Position-by-position alignment with no content resynchronisation.
    Unaligned,
}

/// One literal regular-expression replacement applied to each line body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegexReplacement {
    /// Regular expression source.
    pub pattern: String,
    /// Replacement text (supports `$1` capture references).
    pub replacement: String,
}

/// Toggles and replacements applied to both texts before alignment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TextRules {
    /// Compare without regard to letter case.
    pub ignore_case: bool,
    /// Disregard whitespace before the first non-whitespace character.
    pub ignore_leading_whitespace: bool,
    /// Disregard how much whitespace separates non-whitespace runs.
    pub ignore_embedded_whitespace: bool,
    /// Disregard whitespace after the last non-whitespace character.
    pub ignore_trailing_whitespace: bool,
    /// Disregard whitespace anywhere, overriding the positional options.
    pub ignore_all_whitespace: bool,
    /// Disregard which terminator style ends a line (LF, CRLF or CR).
    pub ignore_line_endings: bool,
    /// Regular-expression replacements, applied in listed order to each line.
    pub replacements: Vec<RegexReplacement>,
    /// Alignment algorithm chosen after rules have been applied.
    pub algorithm: TextAlgorithm,
}

impl Default for TextRules {
    fn default() -> Self {
        Self {
            ignore_case: false,
            ignore_leading_whitespace: false,
            ignore_embedded_whitespace: false,
            ignore_trailing_whitespace: false,
            ignore_all_whitespace: false,
            ignore_line_endings: true,
            replacements: Vec::new(),
            algorithm: TextAlgorithm::Standard,
        }
    }
}

/// How a CSV primary key column is typed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CsvKeyType {
    /// Keys are compared as exact text.
    #[default]
    Text,
}

/// How rows of the two tables are paired.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CsvRowOrder {
    /// Rows must keep their file order; crossing key pairs are not matched.
    Ordered,
    /// Rows may be reordered and are paired by key.
    #[default]
    Unordered,
}

/// How the configured value column is compared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CsvColumnType {
    /// Exact decimal comparison with an optional absolute tolerance.
    #[default]
    Decimal,
    /// Exact text comparison.
    Text,
}

/// Policy applied when a key occurs more than once on either side.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DuplicateKeyPolicy {
    /// Pairing is refused with an `ambiguous_key` error.
    #[default]
    Ambiguous,
}

/// Rules for semantic comparison of comma-separated tables.
///
/// The configured key column pairs rows; every other column is compared as
/// exact text unless it is the configured value column. The value column is
/// parsed with `ca_table`'s exact decimal parser and compared with the exact
/// decimal absolute tolerance (no floating point rounding). A value that
/// cannot be read as a decimal falls back to text comparison and is recorded
/// as a type fallback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(try_from = "CsvRuleInput")]
pub struct CsvRules {
    /// Header name of the key column.
    pub key: String,
    /// How the key column is typed.
    pub key_type: CsvKeyType,
    /// Whether rows may be reordered before pairing.
    pub order: CsvRowOrder,
    /// Header name of the value column with a dedicated type.
    pub column: String,
    /// Written as `type`. The earlier example spelling `value_type` is input-only.
    #[serde(rename = "type")]
    pub value_type: CsvColumnType,
    /// Exact decimal absolute tolerance as a base-ten string, e.g. `"0.05"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub absolute_tolerance: Option<String>,
    /// How duplicate keys are handled.
    pub duplicate_keys: DuplicateKeyPolicy,
    /// Field delimiter; comma when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delimiter: Option<char>,
}

// Keep the public Rust struct and the serialized contract unchanged. Only
// reserved comparison operations are rejected. Unrelated metadata remains
// forward compatible, as required by diff-engine/1.
#[derive(Deserialize, Default)]
#[serde(default)]
struct CsvRuleInput {
    key: String,
    key_type: CsvKeyType,
    order: CsvRowOrder,
    column: String,
    #[serde(rename = "type", alias = "value_type")]
    value_type: CsvColumnType,
    absolute_tolerance: Option<String>,
    duplicate_keys: DuplicateKeyPolicy,
    delimiter: Option<char>,
    #[serde(deserialize_with = "rule_present")]
    keys: bool,
    #[serde(deserialize_with = "rule_present")]
    columns: bool,
    #[serde(deserialize_with = "rule_present")]
    ignore_columns: bool,
    #[serde(deserialize_with = "rule_present")]
    relative_tolerance: bool,
}

// Even null and empty rules are explicit requests. Do not store their payloads.
fn rule_present<'de, D: serde::Deserializer<'de>>(input: D) -> Result<bool, D::Error> {
    serde::de::IgnoredAny::deserialize(input)?;
    Ok(true)
}

impl TryFrom<CsvRuleInput> for CsvRules {
    type Error = String;

    fn try_from(input: CsvRuleInput) -> Result<Self, Self::Error> {
        for (name, present) in [
            ("keys", input.keys),
            ("columns", input.columns),
            ("ignore_columns", input.ignore_columns),
            ("relative_tolerance", input.relative_tolerance),
        ] {
            if present {
                return Err(format!("unsupported CSV rule `{name}` for csv-table/1"));
            }
        }
        Ok(Self {
            key: input.key,
            key_type: input.key_type,
            order: input.order,
            column: input.column,
            value_type: input.value_type,
            absolute_tolerance: input.absolute_tolerance,
            duplicate_keys: input.duplicate_keys,
            delimiter: input.delimiter,
        })
    }
}

impl CsvRules {
    /// Build decimal-score rules with default key type, order and policy.
    pub fn decimal_score(
        key: impl Into<String>,
        column: impl Into<String>,
        absolute_tolerance: impl Into<String>,
    ) -> Self {
        Self {
            key: key.into(),
            column: column.into(),
            absolute_tolerance: Some(absolute_tolerance.into()),
            ..Self::default()
        }
    }
}

/// Dynamic JSON-compatible parameter value for declared comparison rules.
///
/// Stored without an external JSON crate so the core contract stays minimal
/// while preserving `Eq` and canonical numeric equivalence (`-0.0 == 0.0`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleParamValue {
    /// JSON `null`.
    Null,
    /// JSON boolean.
    Bool(bool),
    /// Signed 64-bit integer.
    Integer(i64),
    /// Unsigned 64-bit integer.
    Unsigned(u64),
    /// IEEE-754 finite `f64` bit pattern (`-0.0` canonicalized to `0.0`).
    FloatBits(u64),
    /// UTF-8 string.
    String(String),
    /// Ordered sequence of parameter values.
    Array(Vec<RuleParamValue>),
    /// Sorted map of named parameter values.
    Object(BTreeMap<String, RuleParamValue>),
}

impl Default for RuleParamValue {
    fn default() -> Self {
        Self::Object(BTreeMap::new())
    }
}

impl Serialize for RuleParamValue {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            RuleParamValue::Null => serializer.serialize_unit(),
            RuleParamValue::Bool(value) => serializer.serialize_bool(*value),
            RuleParamValue::Integer(value) => serializer.serialize_i64(*value),
            RuleParamValue::Unsigned(value) => serializer.serialize_u64(*value),
            RuleParamValue::FloatBits(bits) => serializer.serialize_f64(f64::from_bits(*bits)),
            RuleParamValue::String(value) => serializer.serialize_str(value),
            RuleParamValue::Array(items) => items.serialize(serializer),
            RuleParamValue::Object(entries) => entries.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for RuleParamValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct RuleParamVisitor;

        impl<'de> serde::de::Visitor<'de> for RuleParamVisitor {
            type Value = RuleParamValue;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON-compatible rule parameter value")
            }

            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(RuleParamValue::Null)
            }

            fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(RuleParamValue::Null)
            }

            fn visit_some<D: Deserializer<'de>>(
                self,
                deserializer: D,
            ) -> Result<Self::Value, D::Error> {
                RuleParamValue::deserialize(deserializer)
            }

            fn visit_bool<E: serde::de::Error>(self, value: bool) -> Result<Self::Value, E> {
                Ok(RuleParamValue::Bool(value))
            }

            fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<Self::Value, E> {
                Ok(RuleParamValue::Integer(value))
            }

            fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<Self::Value, E> {
                if let Ok(signed) = i64::try_from(value) {
                    Ok(RuleParamValue::Integer(signed))
                } else {
                    Ok(RuleParamValue::Unsigned(value))
                }
            }

            fn visit_f64<E: serde::de::Error>(self, value: f64) -> Result<Self::Value, E> {
                if !value.is_finite() {
                    return Err(E::custom("non-finite float in rule params"));
                }
                let normalized = if value == 0.0 { 0.0 } else { value };
                Ok(RuleParamValue::FloatBits(normalized.to_bits()))
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(RuleParamValue::String(value.to_string()))
            }

            fn visit_string<E: serde::de::Error>(self, value: String) -> Result<Self::Value, E> {
                Ok(RuleParamValue::String(value))
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let mut items = Vec::new();
                while let Some(elem) = seq.next_element()? {
                    items.push(elem);
                }
                Ok(RuleParamValue::Array(items))
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                let mut entries = BTreeMap::new();
                while let Some((key, value)) = map.next_entry()? {
                    entries.insert(key, value);
                }
                Ok(RuleParamValue::Object(entries))
            }
        }

        deserializer.deserialize_any(RuleParamVisitor)
    }
}

/// Versioned extended rule declaration carried on a request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeclaredRule {
    /// Stable rule identifier (e.g. `text_exact`, `ignore_whitespace`,
    /// `ignore_case`, `csv_decimal`, `csv_text`, `ignore_columns`).
    pub id: String,
    /// Rule schema version this declaration targets (e.g. `diff-rules/1`).
    pub version: String,
    /// When `true`, comparison fails up front if the engine cannot honor this rule.
    #[serde(default)]
    pub required: bool,
    /// Concrete target scope (e.g. `"document"`, `"score"`).
    pub scope: String,
    /// Rule parameter payload.
    #[serde(default)]
    pub params: RuleParamValue,
}

/// Per-rule execution receipt entry attached when negotiated rules ran.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleReceiptItemSummary {
    /// Stable rule identifier.
    pub id: String,
    /// Rule schema version the rule was authored under.
    pub version: String,
    /// Whether the rule was required.
    pub required: bool,
    /// Normalized scope the rule applies to.
    pub scope: String,
    /// Canonicalized JSON string of the rule parameters.
    pub canonical_json: String,
    /// Execution status (`executed`, `zero_matches`, `skipped_no_comparable_values`,
    /// `explicitly_ignored`, or `not_executed`).
    pub status: String,
    /// Number of matched items or changes covered by this rule.
    pub matched_count: u64,
    /// Scopes explicitly excluded by this rule.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ignored_scopes: Vec<String>,
    /// Optional raw request digest reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_ref: Option<String>,
    /// Optional reason why a rule was not executed or was skipped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rejection_reason: Option<String>,
}

/// Deterministic effective-rule receipt attached to negotiated comparison results.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveRuleReceiptSummary {
    /// Receipt schema version (`diff-sdk/rule-receipt/1`).
    pub schema_version: String,
    /// Digest of the original negotiated request (`blake3:<hex>`).
    pub request_digest: String,
    /// Digest of the canonical effective rule set (`blake3:<hex>`).
    pub effective_digest: String,
    /// Whether every `required: true` rule executed.
    pub all_required_executed: bool,
    /// Whether every rule ended in a conclusive executed/ignored state.
    pub complete_coverage: bool,
    /// Whether the execution coverage permits an equivalence claim.
    pub can_claim_equivalent: bool,
    /// Canonical per-rule execution receipts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<RuleReceiptItemSummary>,
    /// Explicitly ignored ranges/columns in canonical order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ignored_ranges: Vec<String>,
}

/// Rules for semantic comparison of typed, compound-key CSV tables.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompoundCsvRules {
    /// Header names of columns forming the primary/compound row key.
    pub key_columns: Vec<String>,
    /// Typed per-column policies (decimal, text, timestamp, bool, ignored,
    /// unit conversion, and tolerances).
    #[serde(default)]
    pub policies: Vec<crate::compound_csv::ColumnPolicy>,
    /// Row pairing semantics (`OrderedSequence`, `Set`, or `Multiset`).
    pub semantics: crate::compound_csv::CollectionSemantics,
}

/// Rules carried by a request.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RuleSpec {
    /// Text-layer rules.
    #[serde(default)]
    pub text: TextRules,
    /// CSV-layer rules. Present means the semantic layer uses the CSV
    /// adapter; absent means the text adapter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub csv: Option<CsvRules>,
    /// Typed compound-key CSV rules. Present means the semantic layer uses
    /// `compound-csv/1`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compound_csv: Option<CompoundCsvRules>,
    /// Declared extended rule schema version (e.g. `diff-rules/1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_schema_version: Option<String>,
    /// Versioned extended rule declarations negotiated by the SDK before execution.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub declared_rules: Vec<DeclaredRule>,
    /// Optional container or worksheet name filter (for example an Excel sheet name).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_name: Option<String>,
}

/// Resource budget for one comparison. Zero means zero allowance; defaults
/// are declared by [`Limits::defaults`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    /// Maximum input bytes read per side by content-reading modes (`exact`
    /// and `semantic`). `quick` never reads content and does not consume
    /// this budget.
    pub read_bytes: u64,
    /// Maximum decoded bytes for a single line/item.
    pub decode_item_bytes: u64,
    /// Maximum original payload bytes (sum of returned span lengths) returned.
    pub return_bytes: u64,
    /// Maximum number of returned change items.
    pub max_changes: u64,
    /// Wall-clock budget in milliseconds.
    pub time_ms: u64,
}

impl Limits {
    /// Default budgets used when a request does not override them.
    pub const fn defaults() -> Self {
        Self {
            read_bytes: 64 * 1024 * 1024,
            decode_item_bytes: 4 * 1024 * 1024,
            return_bytes: 4 * 1024 * 1024,
            max_changes: 10_000,
            time_ms: 60_000,
        }
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self::defaults()
    }
}

/// Fallback policy switches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Fallbacks {
    /// When text decoding fails, keep the byte-layer conclusion and report
    /// the semantic layer as unknown (`true`, default) or fail the attempt
    /// (`false`). Either way the result never claims semantic equality.
    pub allow_byte_fallback_on_decode_error: bool,
}

impl Default for Fallbacks {
    fn default() -> Self {
        Self {
            allow_byte_fallback_on_decode_error: true,
        }
    }
}

/// Per-request output switches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CompareOptions {
    /// Include located change ranges in the result.
    pub include_changes: bool,
}

impl Default for CompareOptions {
    fn default() -> Self {
        Self {
            include_changes: true,
        }
    }
}

/// A complete comparison request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompareRequest {
    /// Contract version; must equal [`SCHEMA_VERSION`].
    pub schema_version: String,
    /// Caller-assigned identifier echoed in the result.
    pub request_id: String,
    /// Relative scope (file path or range name).
    pub scope: String,
    /// Left input description.
    pub left: SourceInput,
    /// Right input description.
    pub right: SourceInput,
    /// Requested comparison strength.
    pub mode: CompareMode,
    /// Profile and rule revision.
    pub profile: ProfileRef,
    /// Comparison rules.
    pub rules: RuleSpec,
    /// Output switches.
    #[serde(default)]
    pub options: CompareOptions,
    /// Resource budget.
    pub limits: Limits,
    /// Fallback policy.
    #[serde(default)]
    pub fallbacks: Fallbacks,
}

impl CompareRequest {
    /// Build a request with default rules, options, limits and fallbacks.
    pub fn new(
        request_id: impl Into<String>,
        scope: impl Into<String>,
        mode: CompareMode,
        left: SourceInput,
        right: SourceInput,
    ) -> Self {
        Self {
            schema_version: SCHEMA_VERSION.to_string(),
            request_id: request_id.into(),
            scope: scope.into(),
            left,
            right,
            mode,
            profile: ProfileRef::new("text/default", "1"),
            rules: RuleSpec::default(),
            options: CompareOptions::default(),
            limits: Limits::default(),
            fallbacks: Fallbacks::default(),
        }
    }

    /// Replace the text rules and profile.
    pub fn with_text_rules(mut self, rules: TextRules) -> Self {
        self.rules.text = rules;
        self
    }

    /// Enable the CSV adapter with the given rules.
    pub fn with_csv_rules(mut self, rules: CsvRules) -> Self {
        self.rules.csv = Some(rules);
        self
    }

    /// Enable the compound-key typed CSV adapter with the given rules.
    pub fn with_compound_csv_rules(mut self, rules: CompoundCsvRules) -> Self {
        self.rules.compound_csv = Some(rules);
        self
    }

    /// Attach versioned extended rule declarations for pre-comparison negotiation.
    pub fn with_declared_rules(
        mut self,
        rule_schema_version: impl Into<String>,
        rules: Vec<DeclaredRule>,
    ) -> Self {
        self.rules.rule_schema_version = Some(rule_schema_version.into());
        self.rules.declared_rules = rules;
        self
    }

    /// Replace the profile reference.
    pub fn with_profile(mut self, profile: ProfileRef) -> Self {
        self.profile = profile;
        self
    }

    /// Replace the resource budget.
    pub fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    /// Enable or disable located changes.
    pub fn with_include_changes(mut self, include_changes: bool) -> Self {
        self.options.include_changes = include_changes;
        self
    }

    /// Validate structural request invariants before running.
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(format!(
                "unsupported schema_version `{}` (expected `{SCHEMA_VERSION}`)",
                self.schema_version
            ));
        }
        if self.request_id.trim().is_empty() {
            return Err("request_id must not be empty".to_string());
        }
        if self.scope.trim().is_empty() {
            return Err("scope must not be empty".to_string());
        }
        if self.profile.id.trim().is_empty() || self.profile.rule_revision.trim().is_empty() {
            return Err("profile id and rule_revision must not be empty".to_string());
        }
        if self.left.locator.trim().is_empty() || self.right.locator.trim().is_empty() {
            return Err("left and right locators must not be empty".to_string());
        }
        if self.rules.csv.is_some() && self.rules.compound_csv.is_some() {
            return Err("rules.csv and rules.compound_csv cannot both be set".to_string());
        }
        if let Some(compound) = &self.rules.compound_csv {
            if compound.semantics != crate::compound_csv::CollectionSemantics::OrderedSequence
                && compound.key_columns.is_empty()
            {
                return Err("compound_csv.key_columns must not be empty".to_string());
            }
            if compound.key_columns.iter().any(|k| k.trim().is_empty()) {
                return Err(
                    "compound_csv.key_columns must not contain empty column names".to_string(),
                );
            }
            for key in &compound.key_columns {
                if compound.policies.iter().any(|p| {
                    p.name == *key && p.col_type == crate::compound_csv::ColumnType::Ignored
                }) {
                    return Err(format!("key column `{key}` cannot be ignored"));
                }
            }
            for policy in &compound.policies {
                if let Some(tol) = &policy.tolerance {
                    crate::compound_csv::validate_tolerance_mode(tol)
                        .map_err(|err| err.to_string())?;
                }
            }
        }
        Ok(())
    }
}

/// Lifecycle state of a comparison result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunState {
    /// Work has not reached a terminal state.
    Running,
    /// Requested layers were attempted and the result is final.
    Completed,
    /// The caller cancelled before the comparison finished.
    Cancelled,
    /// A resource budget stopped requested work or the request was invalid.
    Failed,
    /// The input no longer matches the declared revision or size.
    Stale,
}

/// Byte-layer verdict. `Unknown` must never be reported as `Same`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BytesVerdict {
    /// Every byte was checked in this run and the sides are identical.
    Same,
    /// The sides differ.
    Different,
    /// No conclusion could be established for the byte layer.
    Unknown,
}

/// Semantic-layer verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SemanticVerdict {
    /// The sides are equivalent under the stated rules and adapter.
    Equivalent,
    /// The sides differ under the stated rules and adapter.
    Different,
    /// The semantic layer could not conclude.
    Unknown,
}

/// Evidence basis for a layer verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Basis {
    /// Size/time metadata observation only (never a content conclusion).
    Metadata,
    /// Cached hash evidence (never substitutes for a fresh byte check).
    CachedHash,
    /// Fresh bytewise verification of the full declared scope.
    Bytewise,
    /// Rule-driven text comparison over decoded UTF-8.
    TextRules,
    /// Rule-driven table comparison over parsed cells.
    CsvCells,
    /// Rule-driven structured format comparison (JSON, XML).
    Structured,
    /// No basis was established.
    None,
}

/// Extent to which the declared scope was checked by a layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageState {
    /// The whole declared scope was checked.
    Complete,
    /// Some of the declared scope was checked.
    Partial,
    /// Nothing was checked.
    None,
}

/// Verdict, basis and per-layer coverage of one comparison layer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerResult<V> {
    /// Verdict of this layer.
    pub verdict: V,
    /// Evidence that supports the verdict.
    pub basis: Basis,
    /// Coverage of this layer.
    pub coverage: CoverageState,
}

/// Byte-layer result.
pub type BytesLayer = LayerResult<BytesVerdict>;
/// Semantic-layer result.
pub type SemanticLayer = LayerResult<SemanticVerdict>;

/// Outcome of the `quick` metadata precheck.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuickVerdict {
    /// Declared metadata matches; content is still unknown.
    MetadataMatch,
    /// Declared metadata differs; content is still unknown.
    MetadataDifferent,
}

/// Metadata comparison details of a `quick` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetadataCheck {
    /// Explicit precheck outcome.
    pub verdict: QuickVerdict,
    /// Whether both sides declared the same size.
    pub size_equal: bool,
    /// Whether both sides declared the same mtime (`None` when one is absent).
    pub mtime_equal: Option<bool>,
}

/// Why the declared scope is not fully checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GapReason {
    /// Only metadata was compared; content was not read.
    QuickMetadataOnly,
    /// Input was not valid UTF-8 for the semantic text layer.
    DecodeError,
    /// A resource budget stopped the work.
    LimitExceeded,
    /// The caller cancelled.
    Cancelled,
    /// The input drifted from its declared revision or size.
    StaleRevision,
    /// The request failed structural validation.
    InvalidRequest,
    /// A rule in the request was invalid.
    InvalidRule,
    /// A key occurs more than once, so pairing would be ambiguous.
    AmbiguousKey,
    /// The directory dispatcher skipped the semantic adapter because an
    /// input reached the configured semantic size threshold.
    SemanticThresholdExceeded,
}

/// Where the declared scope was and was not checked.
///
/// `state` is `Complete` when every layer the mode requested completed.
/// Per-layer gaps (for example a semantic layer that could not run after a
/// successful byte check) are reported through `bytes` / `semantic` coverage
/// states and `reason`; the span lists describe content examination at the
/// strongest completed layer, so a partial result whose byte layer completed
/// lists the whole input as checked and explains the semantic gap in
/// `reason`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Coverage {
    /// Overall coverage of the requested comparison.
    pub state: CoverageState,
    /// Byte-layer coverage.
    pub bytes: CoverageState,
    /// Semantic-layer coverage.
    pub semantic: CoverageState,
    /// Byte ranges of the left input whose content was examined.
    pub checked_left: Vec<ByteSpan>,
    /// Byte ranges of the right input whose content was examined.
    pub checked_right: Vec<ByteSpan>,
    /// Byte ranges of the left input that were not examined.
    pub unchecked_left: Vec<ByteSpan>,
    /// Byte ranges of the right input that were not examined.
    pub unchecked_right: Vec<ByteSpan>,
    /// Why coverage is not complete, if it is not.
    pub reason: Option<GapReason>,
}

/// Machine-readable error codes. At least the seven P0 codes are distinct;
/// `InvalidRule` and `InvalidRequest` cover bad requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// The format has no adapter for the requested comparison.
    UnsupportedFormat,
    /// Input could not be decoded as valid UTF-8.
    DecodeError,
    /// A duplicate comparison key has no selected pairing strategy.
    AmbiguousKey,
    /// A resource budget was exceeded.
    LimitExceeded,
    /// Input could not be read.
    ReadError,
    /// Input drifted from the declared revision or size.
    StaleRevision,
    /// A pagination cursor is not valid for this job.
    InvalidCursor,
    /// A rule (e.g. a regular expression) failed to compile.
    InvalidRule,
    /// The request failed structural validation.
    InvalidRequest,
}

/// Which budget was exceeded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LimitKind {
    /// `Limits::read_bytes`.
    ReadBytes,
    /// `Limits::decode_item_bytes`.
    DecodeItemBytes,
    /// `Limits::return_bytes`.
    ReturnBytes,
    /// `Limits::max_changes`.
    Changes,
    /// `Limits::time_ms`.
    Time,
}

/// One machine-readable error entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompareError {
    /// Error classification.
    pub code: ErrorCode,
    /// Human-readable detail.
    pub message: String,
    /// Side the error refers to, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub side: Option<Side>,
    /// Original byte span the error refers to, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub span: Option<ByteSpan>,
    /// Budget that was exceeded, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<LimitKind>,
}

impl CompareError {
    /// Build an error without side/span/limit.
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            side: None,
            span: None,
            limit: None,
        }
    }
}

/// Importance of one located change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Importance {
    /// Change that does not affect the semantic verdict (ignored by rules or
    /// within tolerance).
    Minor,
    /// Change that makes the semantic verdict `different`.
    Major,
}

/// Shape of one located change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    /// Both sides contribute to the difference.
    Changed,
    /// Only the left side has content.
    LeftOnly,
    /// Only the right side has content.
    RightOnly,
}

/// One side of a located change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Location {
    /// Original bytes of this side covered by the change.
    pub span: ByteSpan,
    /// 1-based display line of the first line in the span, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u64>,
    /// Range in the normalized comparison buffer, when rules produced one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub normalized: Option<ByteSpan>,
}

/// One located difference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Change {
    /// Shape of the change.
    pub kind: ChangeKind,
    /// Whether the change affects the semantic verdict.
    pub importance: Importance,
    /// Left-side location, absent for insertions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub left: Option<Location>,
    /// Right-side location, absent for deletions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub right: Option<Location>,
    /// Key of the row this change belongs to, for table adapters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub row_key: Option<String>,
    /// Column name of the changed cell, for table adapters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub column: Option<String>,
    /// Cell value on the left side, before normalization.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub left_value: Option<String>,
    /// Cell value on the right side, before normalization.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub right_value: Option<String>,
    /// 1-based data record number on the left (header excluded).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub left_record: Option<u64>,
    /// 1-based data record number on the right (header excluded).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub right_record: Option<u64>,
    /// Structural pointer or path (e.g. RFC 6901 JSON Pointer or XML path).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pointer: Option<String>,
    /// Left-side structured value type name, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub left_type: Option<String>,
    /// Right-side structured value type name, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub right_type: Option<String>,
    /// Resolved namespace URI for structured XML items, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace_uri: Option<String>,
}

impl Change {
    /// Build a change without table-adapter columns.
    pub fn plain(
        kind: ChangeKind,
        importance: Importance,
        left: Option<Location>,
        right: Option<Location>,
    ) -> Self {
        Self {
            kind,
            importance,
            left,
            right,
            row_key: None,
            column: None,
            left_value: None,
            right_value: None,
            left_record: None,
            right_record: None,
            pointer: None,
            left_type: None,
            right_type: None,
            namespace_uri: None,
        }
    }
}

/// A cell that could not be read as its configured type and fell back to
/// text comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TypeFallback {
    /// Side whose cell fell back.
    pub side: Side,
    /// 1-based data record number of the cell (header excluded).
    pub record: u64,
    /// Column name.
    pub column: String,
    /// The unparsed cell value.
    pub value: String,
    /// The configured type that could not be parsed.
    pub expected: String,
}

/// Why the semantic layer fell back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FallbackReason {
    /// Text decoding failed; the byte verdict is retained and semantic is
    /// unknown.
    DecodeError,
}

/// Complete result of a comparison request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompareResult {
    /// Contract version.
    pub schema_version: String,
    /// Request identifier echoed from the request.
    pub request_id: String,
    /// Declared scope.
    pub scope: String,
    /// Terminal lifecycle state.
    pub state: RunState,
    /// Mode the request asked for.
    pub mode: CompareMode,
    /// Profile id the result was computed under.
    pub profile_id: String,
    /// Rule revision the result was computed under.
    pub rule_revision: String,
    /// Adapter/version that produced the semantic layer, when one ran.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adapter_version: Option<String>,
    /// Whether the semantic adapter was entered for this request.
    ///
    /// True for every semantic-mode result whose execution reached the adapter
    /// dispatch point, including adapter failures, decode errors, cancellation
    /// and timeout raised inside the adapter. False for quick/exact requests
    /// and for semantic requests rejected before the adapter was called.
    #[serde(default, skip_serializing_if = "is_false")]
    pub semantic_adapter_invoked: bool,
    /// Resolved left input.
    pub left: ResolvedSource,
    /// Resolved right input.
    pub right: ResolvedSource,
    /// Metadata precheck details, present for `quick` requests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<MetadataCheck>,
    /// Byte-layer verdict.
    pub bytes: BytesLayer,
    /// Semantic-layer verdict.
    pub semantic: SemanticLayer,
    /// Overall coverage detail.
    pub coverage: Coverage,
    /// Located changes in result order (may be truncated; see
    /// `changes_truncated` and `has_more`).
    pub changes: Vec<Change>,
    /// Total change count before truncation, when changes were computed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_changes: Option<u64>,
    /// Whether `changes` was cut short by a limits budget.
    pub changes_truncated: bool,
    /// Whether more change pages remain.
    pub has_more: bool,
    /// Whether the result can be applied as a write. Always `false` for the
    /// read-only kernel.
    pub applicable: bool,
    /// Explicit fallback note when a layer fell back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_reason: Option<FallbackReason>,
    /// Errors encountered.
    pub errors: Vec<CompareError>,
    /// Cells that fell back from their configured type to text comparison.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub type_fallbacks: Vec<TypeFallback>,
    /// Effective resource budget echoed back.
    pub limits_applied: Limits,
    /// Effective-rule negotiation receipt when negotiated rules were used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_rules: Option<EffectiveRuleReceiptSummary>,
}

impl CompareResult {
    /// Validate the safety invariants of a result.
    ///
    /// These rules exist so a caller can trust that `same`/`equivalent` was
    /// never derived from metadata or truncated evidence:
    ///
    /// * `applicable` is always `false`.
    /// * results are terminal: `Running` is never a valid result state.
    /// * `bytes.same` / `bytes.different` require a complete fresh bytewise
    ///   check in a completed or failed result; `bytes.same` additionally
    ///   requires equal declared sizes (and equal content revisions when both
    ///   sides recorded one) and forbids a `semantic.different` verdict.
    /// * `semantic.equivalent` / `semantic.different` require complete
    ///   rule-driven coverage in a completed result; `semantic.equivalent`
    ///   forbids any `Major` change and `semantic.different` in a completed
    ///   result requires located evidence of a difference (either a returned
    ///   change, a truncation, or a positive `total_changes`).
    /// * metadata match never promotes the byte verdict above `unknown`.
    /// * cancelled and stale results report unknown verdicts for both layers.
    /// * failed results report an unknown semantic verdict.
    /// * `quick` and `exact` results never carry a semantic verdict; `quick`
    ///   results always report unknown verdicts for both layers.
    /// * `coverage.bytes` / `coverage.semantic` match the layer results, and a
    ///   completed result's overall `coverage.state` matches its layers.
    /// * every coverage span is ordered (`start <= end`) and bounded by the
    ///   side's resolved size; every change location is ordered, bounded by
    ///   its side's size and reports 1-based line numbers when known.
    /// * failed and stale results carry at least one error; cancelled results
    ///   explain the cancellation through `coverage.reason` or a non-complete
    ///   `coverage.state`.
    /// * `changes_truncated` implies `has_more`; `total_changes` is never
    ///   smaller than `changes.len()`; a `total_changes` larger than the
    ///   returned changes implies truncation or more pages.
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(format!(
                "unsupported schema_version `{}` (expected `{SCHEMA_VERSION}`)",
                self.schema_version
            ));
        }
        if self.mode != CompareMode::Semantic && self.semantic_adapter_invoked {
            return Err("only semantic results may record semantic_adapter_invoked".to_string());
        }
        if self.applicable {
            return Err("read-only results must set applicable=false".to_string());
        }
        if self.state == RunState::Running {
            return Err(
                "results must be terminal; Running is not a valid result state".to_string(),
            );
        }
        if let Some(meta) = &self.metadata {
            if meta.verdict == QuickVerdict::MetadataMatch
                && self.bytes.verdict != BytesVerdict::Unknown
            {
                return Err("metadata match must not be promoted to a byte verdict".to_string());
            }
        }
        if self.mode == CompareMode::Quick
            && self.state == RunState::Completed
            && (self.bytes.basis != Basis::Metadata
                || self.semantic.basis != Basis::Metadata
                || self.metadata.is_none())
        {
            return Err(
                "quick results must report metadata basis and metadata details".to_string(),
            );
        }
        if self.mode == CompareMode::Quick
            && (self.bytes.verdict != BytesVerdict::Unknown
                || self.semantic.verdict != SemanticVerdict::Unknown)
        {
            return Err("quick results must report unknown verdicts for both layers".to_string());
        }
        if self.mode == CompareMode::Exact && self.semantic.verdict != SemanticVerdict::Unknown {
            return Err("exact results must not carry a semantic verdict".to_string());
        }
        if self.coverage.bytes != self.bytes.coverage
            || self.coverage.semantic != self.semantic.coverage
        {
            return Err("coverage layer states must match the layer results".to_string());
        }
        if self.state == RunState::Completed {
            let expected_state = match self.mode {
                CompareMode::Quick => CoverageState::None,
                CompareMode::Exact => self.bytes.coverage,
                CompareMode::Semantic => match (self.bytes.coverage, self.semantic.coverage) {
                    (CoverageState::Complete, CoverageState::Complete) => CoverageState::Complete,
                    (CoverageState::None, CoverageState::None) => CoverageState::None,
                    _ => CoverageState::Partial,
                },
            };
            if self.coverage.state != expected_state {
                return Err(
                    "completed result coverage.state does not match its layer results".to_string(),
                );
            }
        }
        match self.bytes.verdict {
            BytesVerdict::Same => {
                if self.bytes.basis != Basis::Bytewise
                    || self.bytes.coverage != CoverageState::Complete
                    || !matches!(self.state, RunState::Completed | RunState::Failed)
                {
                    return Err(
                        "bytes.same requires complete bytewise coverage in a completed or failed result"
                            .to_string(),
                    );
                }
                if self.semantic.verdict == SemanticVerdict::Different {
                    return Err(
                        "bytes.same must not be combined with semantic.different".to_string()
                    );
                }
                if self.left.size_bytes != self.right.size_bytes {
                    return Err(
                        "bytes.same requires equal resolved sizes on both sides".to_string()
                    );
                }
                if self.left.revision.is_some()
                    && self.right.revision.is_some()
                    && self.left.revision != self.right.revision
                {
                    return Err(
                        "bytes.same requires equal content revisions when both sides recorded one"
                            .to_string(),
                    );
                }
            }
            BytesVerdict::Different => {
                if self.bytes.basis != Basis::Bytewise
                    || self.bytes.coverage != CoverageState::Complete
                    || !matches!(self.state, RunState::Completed | RunState::Failed)
                {
                    return Err(
                        "bytes.different requires complete bytewise coverage in a completed or failed result"
                            .to_string(),
                    );
                }
                if self.mode == CompareMode::Exact && self.state == RunState::Completed {
                    // The evidence requirement applies once the result recorded
                    // a change total; `include_changes: false` results that
                    // record no total carry no located evidence by design.
                    if self.total_changes.is_some()
                        && self.changes.is_empty()
                        && !self.changes_truncated
                        && self.total_changes == Some(0)
                    {
                        return Err(
                            "completed exact results with bytes.different must evidence the difference"
                                .to_string(),
                        );
                    }
                }
            }
            BytesVerdict::Unknown => {}
        }
        match self.semantic.verdict {
            SemanticVerdict::Equivalent | SemanticVerdict::Different => {
                if !matches!(
                    self.semantic.basis,
                    Basis::TextRules | Basis::CsvCells | Basis::Structured
                ) || self.semantic.coverage != CoverageState::Complete
                    || self.state != RunState::Completed
                {
                    return Err(
                        "semantic verdict requires complete rule-driven coverage in a completed result"
                            .to_string(),
                    );
                }
                if self.semantic.verdict == SemanticVerdict::Equivalent
                    && self
                        .changes
                        .iter()
                        .any(|change| change.importance == Importance::Major)
                {
                    return Err("semantic.equivalent must not carry a Major change".to_string());
                }
                if self.semantic.verdict == SemanticVerdict::Equivalent
                    && self
                        .effective_rules
                        .as_ref()
                        .is_some_and(|receipt| !receipt.can_claim_equivalent)
                {
                    return Err(
                        "semantic.equivalent requires effective_rules.can_claim_equivalent"
                            .to_string(),
                    );
                }
                if self.semantic.verdict == SemanticVerdict::Different
                    && self.state == RunState::Completed
                    // The evidence requirement applies once the result recorded
                    // a change total; `include_changes: false` results that
                    // record no total carry no located evidence by design.
                    && self.total_changes.is_some()
                    && self.changes.is_empty()
                    && !self.changes_truncated
                    && self.total_changes == Some(0)
                {
                    return Err(
                        "completed semantic.different results must evidence the difference"
                            .to_string(),
                    );
                }
            }
            SemanticVerdict::Unknown => {}
        }
        if matches!(self.state, RunState::Cancelled | RunState::Stale)
            && (self.bytes.verdict != BytesVerdict::Unknown
                || self.semantic.verdict != SemanticVerdict::Unknown)
        {
            return Err("cancelled and stale results must report unknown verdicts".to_string());
        }
        if self.state == RunState::Failed && self.semantic.verdict != SemanticVerdict::Unknown {
            return Err("failed results must report an unknown semantic verdict".to_string());
        }
        if self.state == RunState::Stale && self.coverage.state != CoverageState::None {
            return Err("stale results must report no coverage".to_string());
        }
        if matches!(self.state, RunState::Failed | RunState::Stale) && self.errors.is_empty() {
            return Err("failed and stale results must carry at least one error".to_string());
        }
        if self.state == RunState::Cancelled
            && self.coverage.reason != Some(GapReason::Cancelled)
            && self.coverage.state == CoverageState::Complete
        {
            return Err(
                "cancelled results must explain the cancellation through coverage".to_string(),
            );
        }
        // Span bounds use the resolved size of each side. Results that never
        // read content (quick precheck, stale, failed preflight) may carry no
        // size when the caller declared none; those spans are still checked
        // for ordering but have no upper bound to enforce.
        let left_bound = |span: &ByteSpan| {
            span.start <= span.end && self.left.size_bytes.is_none_or(|size| span.end <= size)
        };
        let right_bound = |span: &ByteSpan| {
            span.start <= span.end && self.right.size_bytes.is_none_or(|size| span.end <= size)
        };
        let mut coverage_left_spans = self
            .coverage
            .checked_left
            .iter()
            .chain(self.coverage.unchecked_left.iter());
        if !coverage_left_spans.all(left_bound) {
            return Err("left coverage spans must be ordered and within the left size".to_string());
        }
        let mut coverage_right_spans = self
            .coverage
            .checked_right
            .iter()
            .chain(self.coverage.unchecked_right.iter());
        if !coverage_right_spans.all(right_bound) {
            return Err(
                "right coverage spans must be ordered and within the right size".to_string(),
            );
        }
        for change in &self.changes {
            if let Some(location) = &change.left {
                if !left_bound(&location.span) || location.line.is_some_and(|line| line < 1) {
                    return Err(
                        "change left locations must be ordered, within the left size and 1-based"
                            .to_string(),
                    );
                }
            }
            if let Some(location) = &change.right {
                if !right_bound(&location.span) || location.line.is_some_and(|line| line < 1) {
                    return Err(
                        "change right locations must be ordered, within the right size and 1-based"
                            .to_string(),
                    );
                }
            }
        }
        if self.changes_truncated && !self.has_more {
            return Err("truncated changes must set has_more".to_string());
        }
        if let Some(total) = self.total_changes {
            if total < self.changes.len() as u64 {
                return Err("total_changes must not be smaller than changes.len()".to_string());
            }
            if !self.changes.is_empty()
                && total > self.changes.len() as u64
                && !self.changes_truncated
                && !self.has_more
            {
                return Err(
                    "total_changes larger than the returned changes requires truncation or more pages"
                        .to_string(),
                );
            }
        }
        Ok(())
    }
}

fn is_false(value: &bool) -> bool {
    !*value
}
