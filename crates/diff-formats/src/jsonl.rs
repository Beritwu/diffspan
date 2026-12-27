//! Line-independent JSONL structured record comparison with corrupt-line gap isolation.
//!
//! This module compares newline-delimited JSON (JSONL) payloads record by
//! record. Inputs are taken as raw bytes so that invalid UTF-8 or malformed
//! JSON on a single line is recorded as an isolated gap ([`JsonlBadLine`])
//! while every adjacent valid line is still parsed and compared. A report is
//! only [`equivalent`](JsonlDataReport::equivalent) when there are no record
//! differences and no gaps; any gap forces
//! [`complete_coverage`](JsonlDataReport::complete_coverage) to `false`, so
//! corrupt or uncovered lines are never silently treated as equal or as
//! deletions.
//!
//! Two alignment modes are supported:
//!
//! * [`JsonlRecordAlign::ByLineNumber`] pairs records by their 1-based line
//!   number on each side.
//! * [`JsonlRecordAlign::ByIdField`] extracts a designated ID field from each
//!   JSON object and aligns out-of-order records by that ID. Duplicate IDs are
//!   rejected as gaps instead of overwriting earlier records.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::collections::{BTreeSet, HashMap};

/// An exact half-open byte span `[start, end)` covering one JSONL line's
/// content, excluding the terminating `\n` byte.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonlByteSpan {
    /// First byte offset of the line content (inclusive).
    pub start: usize,
    /// One past the last byte offset of the line content (exclusive).
    pub end: usize,
}

/// Strategy used to pair records between the left and right sides.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum JsonlRecordAlign {
    /// Pair records by their 1-based line number on each side.
    ByLineNumber,
    /// Pair records by the value of the named ID field, allowing records to
    /// appear in a different order on each side.
    ByIdField(String),
}

/// Options controlling a JSONL comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonlOptions {
    /// Record pairing strategy.
    pub align: JsonlRecordAlign,
    /// When `true`, parsing of a side stops at the first bad line instead of
    /// skipping it and continuing with adjacent lines.
    pub stop_on_first_bad_line: bool,
}

impl Default for JsonlOptions {
    fn default() -> Self {
        Self {
            align: JsonlRecordAlign::ByLineNumber,
            stop_on_first_bad_line: false,
        }
    }
}

/// Why a single JSONL line could not be turned into a comparable record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum JsonlGapReason {
    /// The line's bytes are not valid UTF-8.
    InvalidUtf8,
    /// The line's text is not well-formed JSON.
    MalformedJson,
    /// In `ByIdField` mode the record does not carry a usable ID field.
    MissingIdField,
    /// In `ByIdField` mode the record repeats an ID already seen on the same
    /// side; the earlier record is kept and this line is not indexed.
    DuplicateRecordId,
}

/// One isolated corrupt or uncovered line on one side of the comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonlBadLine {
    /// Side the bad line came from: `"left"` or `"right"`.
    pub side: String,
    /// 1-based line number of the bad line.
    pub line_number: usize,
    /// Exact byte span of the bad line's content.
    pub span: JsonlByteSpan,
    /// Classification of the problem.
    pub reason: JsonlGapReason,
    /// Human-readable explanation (parser error, missing key, duplicate ID...).
    pub detail: String,
}

/// Kind of a record-level difference between the two sides.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum JsonlRecordDiffKind {
    /// The record exists only on the right side.
    Added,
    /// The record exists only on the left side.
    Removed,
    /// The record exists on both sides but its JSON value differs.
    Modified,
}

/// A record-level difference between the left and right sides.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonlRecordDiff {
    /// Alignment key of the record: its line number (line mode) or its ID
    /// string (ID mode).
    pub key_label: String,
    /// Whether the record was added, removed, or modified.
    pub kind: JsonlRecordDiffKind,
    /// 1-based line number on the left side, if present there.
    pub left_line: Option<usize>,
    /// 1-based line number on the right side, if present there.
    pub right_line: Option<usize>,
    /// Byte span of the record on the left side, if present there.
    pub left_span: Option<JsonlByteSpan>,
    /// Byte span of the record on the right side, if present there.
    pub right_span: Option<JsonlByteSpan>,
    /// For `Modified` diffs, dotted JSON paths (rooted at `$`) where the two
    /// values differ; empty for `Added`/`Removed`.
    pub changed_paths: Vec<String>,
}

/// Full result of a JSONL comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonlDataReport {
    /// `true` only when there are no record diffs and no gaps at all.
    pub equivalent: bool,
    /// `true` only when every line on both sides became a comparable record.
    pub complete_coverage: bool,
    /// Record-level differences, in deterministic alignment order.
    pub diffs: Vec<JsonlRecordDiff>,
    /// Isolated corrupt or uncovered lines, in scan order (left then right).
    pub gaps: Vec<JsonlBadLine>,
    /// Set when `stop_on_first_bad_line` cut parsing short on either side.
    pub termination_reason: Option<String>,
    /// Number of successfully parsed records on the left side.
    pub left_records_parsed: usize,
    /// Number of successfully parsed records on the right side.
    pub right_records_parsed: usize,
}

/// Type-tagged record identifier extracted from the JSON ID field.
///
/// Keeping the JSON kind in the key ensures a string `"1"` never collides
/// with a number `1` or a boolean `true` with the string `"true"`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum RecordId {
    /// A JSON string ID.
    String(String),
    /// A JSON number ID, formatted from the parsed JSON number.
    Number(String),
    /// A JSON boolean ID.
    Bool(bool),
}

impl RecordId {
    /// Human-readable label used in diff keys and diagnostic messages.
    fn label(&self) -> String {
        match self {
            RecordId::String(s) => s.clone(),
            RecordId::Number(n) => n.clone(),
            RecordId::Bool(b) => b.to_string(),
        }
    }
}

/// One successfully parsed JSONL record.
#[derive(Debug, Clone)]
struct ParsedRecord {
    line_number: usize,
    span: JsonlByteSpan,
    value: serde_json::Value,
    /// Type-tagged ID in `ByIdField` mode.
    id: Option<RecordId>,
}

/// Parsing result for one side of the comparison.
#[derive(Debug, Default)]
struct SideParse {
    records: Vec<ParsedRecord>,
    gaps: Vec<JsonlBadLine>,
    parsed: usize,
    terminated: bool,
    terminated_at: Option<usize>,
}

/// Extract the type-tagged ID field from a parsed record.
fn record_id(value: &serde_json::Value, key: &str) -> Result<RecordId, String> {
    match value.get(key) {
        None => Err(format!("id field '{}' is missing", key)),
        Some(serde_json::Value::String(s)) => Ok(RecordId::String(s.clone())),
        Some(serde_json::Value::Number(n)) => Ok(RecordId::Number(n.to_string())),
        Some(serde_json::Value::Bool(b)) => Ok(RecordId::Bool(*b)),
        Some(_) => Err(format!(
            "id field '{}' is not a string, number, or boolean",
            key
        )),
    }
}

/// Scan one side byte-by-byte, isolating corrupt lines into gaps and parsing
/// every remaining valid line into a record.
fn parse_side(
    data: &[u8],
    side: &str,
    id_field: Option<&str>,
    stop_on_first_bad_line: bool,
) -> SideParse {
    let mut out = SideParse::default();
    let mut first_seen: HashMap<RecordId, usize> = HashMap::new();
    let mut start = 0usize;
    let mut line_number = 0usize;

    'lines: while start < data.len() {
        line_number += 1;
        let line_end = match data[start..].iter().position(|&b| b == b'\n') {
            Some(off) => start + off,
            None => data.len(),
        };
        let has_newline = line_end < data.len();
        let span = JsonlByteSpan {
            start,
            end: line_end,
        };
        let next = if has_newline {
            line_end + 1
        } else {
            data.len()
        };

        let gap = |reason: JsonlGapReason, detail: String| JsonlBadLine {
            side: side.to_string(),
            line_number,
            span: span.clone(),
            reason,
            detail,
        };
        let bail_or_advance = |out: &mut SideParse| {
            if stop_on_first_bad_line {
                out.terminated = true;
                out.terminated_at = Some(line_number);
                return false;
            }
            true
        };

        let text = match std::str::from_utf8(&data[span.start..span.end]) {
            Ok(t) => t,
            Err(e) => {
                out.gaps
                    .push(gap(JsonlGapReason::InvalidUtf8, e.to_string()));
                if !bail_or_advance(&mut out) {
                    break 'lines;
                }
                start = next;
                continue 'lines;
            }
        };

        let value = match serde_json::from_str::<serde_json::Value>(text) {
            Ok(v) => v,
            Err(e) => {
                out.gaps
                    .push(gap(JsonlGapReason::MalformedJson, e.to_string()));
                if !bail_or_advance(&mut out) {
                    break 'lines;
                }
                start = next;
                continue 'lines;
            }
        };

        let mut id: Option<RecordId> = None;
        if let Some(key) = id_field {
            match record_id(&value, key) {
                Ok(record_key) => {
                    let label = record_key.label();
                    if let Some(&first_line) = first_seen.get(&record_key) {
                        out.gaps.push(gap(
                            JsonlGapReason::DuplicateRecordId,
                            format!(
                                "duplicate record id '{}' (first seen on line {})",
                                label, first_line
                            ),
                        ));
                        if !bail_or_advance(&mut out) {
                            break 'lines;
                        }
                        start = next;
                        continue 'lines;
                    }
                    first_seen.insert(record_key.clone(), line_number);
                    id = Some(record_key);
                }
                Err(msg) => {
                    out.gaps.push(gap(JsonlGapReason::MissingIdField, msg));
                    if !bail_or_advance(&mut out) {
                        break 'lines;
                    }
                    start = next;
                    continue 'lines;
                }
            }
        }

        out.parsed += 1;
        out.records.push(ParsedRecord {
            line_number,
            span,
            value,
            id,
        });
        start = next;
    }

    out
}

/// Recursively collect dotted JSON paths (rooted at `$`) where two values
/// differ.
fn collect_changed_paths(
    left: &serde_json::Value,
    right: &serde_json::Value,
    path: &str,
    out: &mut Vec<String>,
) {
    if left == right {
        return;
    }
    match (left, right) {
        (serde_json::Value::Object(lo), serde_json::Value::Object(ro)) => {
            let mut keys: Vec<&String> = lo.keys().chain(ro.keys()).collect();
            keys.sort();
            keys.dedup();
            for key in keys {
                let child = format!("{}.{}", path, key);
                match (lo.get(key), ro.get(key)) {
                    (Some(a), Some(b)) => collect_changed_paths(a, b, &child, out),
                    _ => out.push(child),
                }
            }
        }
        (serde_json::Value::Array(la), serde_json::Value::Array(ra)) => {
            let len = la.len().max(ra.len());
            for i in 0..len {
                let child = format!("{}[{}]", path, i);
                match (la.get(i), ra.get(i)) {
                    (Some(a), Some(b)) => collect_changed_paths(a, b, &child, out),
                    _ => out.push(child),
                }
            }
        }
        _ => out.push(path.to_string()),
    }
}

/// Pair records by 1-based line number.
///
/// When `cutoff` is `Some(stop_line)` (one side stopped parsing at its first
/// bad line), only lines strictly before `stop_line` are compared so records
/// on the still-parsed side at or beyond the cutoff are never reported as
/// `Added` or `Removed`.
fn align_by_line_number(
    left: &[ParsedRecord],
    right: &[ParsedRecord],
    cutoff: Option<usize>,
) -> Vec<JsonlRecordDiff> {
    let left_map: HashMap<usize, &ParsedRecord> = left.iter().map(|r| (r.line_number, r)).collect();
    let right_map: HashMap<usize, &ParsedRecord> =
        right.iter().map(|r| (r.line_number, r)).collect();
    let mut keys: BTreeSet<usize> = BTreeSet::new();
    keys.extend(left_map.keys().copied());
    keys.extend(right_map.keys().copied());

    let mut diffs = Vec::new();
    for line in keys {
        if cutoff.is_some_and(|stop| line >= stop) {
            continue;
        }
        match (left_map.get(&line), right_map.get(&line)) {
            (Some(l), Some(r)) => {
                if l.value != r.value {
                    let mut changed_paths = Vec::new();
                    collect_changed_paths(&l.value, &r.value, "$", &mut changed_paths);
                    diffs.push(JsonlRecordDiff {
                        key_label: line.to_string(),
                        kind: JsonlRecordDiffKind::Modified,
                        left_line: Some(l.line_number),
                        right_line: Some(r.line_number),
                        left_span: Some(l.span.clone()),
                        right_span: Some(r.span.clone()),
                        changed_paths,
                    });
                }
            }
            (Some(l), None) => diffs.push(JsonlRecordDiff {
                key_label: line.to_string(),
                kind: JsonlRecordDiffKind::Removed,
                left_line: Some(l.line_number),
                right_line: None,
                left_span: Some(l.span.clone()),
                right_span: None,
                changed_paths: Vec::new(),
            }),
            (None, Some(r)) => diffs.push(JsonlRecordDiff {
                key_label: line.to_string(),
                kind: JsonlRecordDiffKind::Added,
                left_line: None,
                right_line: Some(r.line_number),
                left_span: None,
                right_span: Some(r.span.clone()),
                changed_paths: Vec::new(),
            }),
            (None, None) => {}
        }
    }
    diffs
}

/// Pair records by their ID field value; iteration order is left-side
/// insertion order followed by right-only IDs.
///
/// When `suppress_unmatched` is true (either side stopped parsing early), only
/// IDs actually parsed on both sides are compared for value differences;
/// unmatched records are never reported as `Removed` or `Added` because the
/// halted side's parsed set is incomplete.
fn align_by_id(
    left: &[ParsedRecord],
    right: &[ParsedRecord],
    suppress_unmatched: bool,
) -> Vec<JsonlRecordDiff> {
    let right_map: HashMap<&RecordId, &ParsedRecord> = right
        .iter()
        .filter_map(|r| r.id.as_ref().map(|id| (id, r)))
        .collect();

    let mut diffs = Vec::new();
    for record in left {
        let Some(id) = record.id.as_ref() else {
            continue;
        };
        match right_map.get(id) {
            Some(r) => {
                if record.value != r.value {
                    let mut changed_paths = Vec::new();
                    collect_changed_paths(&record.value, &r.value, "$", &mut changed_paths);
                    diffs.push(JsonlRecordDiff {
                        key_label: id.label(),
                        kind: JsonlRecordDiffKind::Modified,
                        left_line: Some(record.line_number),
                        right_line: Some(r.line_number),
                        left_span: Some(record.span.clone()),
                        right_span: Some(r.span.clone()),
                        changed_paths,
                    });
                }
            }
            None if !suppress_unmatched => diffs.push(JsonlRecordDiff {
                key_label: id.label(),
                kind: JsonlRecordDiffKind::Removed,
                left_line: Some(record.line_number),
                right_line: None,
                left_span: Some(record.span.clone()),
                right_span: None,
                changed_paths: Vec::new(),
            }),
            None => {}
        }
    }
    let mut seen: HashSet<&RecordId> = HashSet::new();
    for record in left.iter().filter_map(|r| r.id.as_ref()) {
        seen.insert(record);
    }
    for record in right {
        let Some(id) = record.id.as_ref() else {
            continue;
        };
        if !seen.contains(id) && !suppress_unmatched {
            diffs.push(JsonlRecordDiff {
                key_label: id.label(),
                kind: JsonlRecordDiffKind::Added,
                left_line: None,
                right_line: Some(record.line_number),
                left_span: None,
                right_span: Some(record.span.clone()),
                changed_paths: Vec::new(),
            });
        }
    }
    diffs
}

/// Compare two JSONL byte payloads record by record with corrupt-line gap
/// isolation.
///
/// Inputs are raw bytes: invalid UTF-8 and malformed JSON lines are recorded
/// in [`JsonlDataReport::gaps`] and skipped, and adjacent valid lines are
/// still parsed and compared. The result is `equivalent` only when there are
/// no diffs and no gaps; any gap also forces `complete_coverage` to `false`.
pub fn compare_jsonl_data(left: &[u8], right: &[u8], opts: &JsonlOptions) -> JsonlDataReport {
    let id_field = match &opts.align {
        JsonlRecordAlign::ByLineNumber => None,
        JsonlRecordAlign::ByIdField(key) => Some(key.as_str()),
    };

    let left_side = parse_side(left, "left", id_field, opts.stop_on_first_bad_line);
    let right_side = parse_side(right, "right", id_field, opts.stop_on_first_bad_line);

    let left_stop = if left_side.terminated {
        Some(left_side.terminated_at.unwrap_or(0))
    } else {
        None
    };
    let right_stop = if right_side.terminated {
        Some(right_side.terminated_at.unwrap_or(0))
    } else {
        None
    };
    let early_stop = left_stop.is_some() || right_stop.is_some();
    let cutoff = match (left_stop, right_stop) {
        (Some(l), Some(r)) => Some(l.min(r)),
        (Some(l), None) => Some(l),
        (None, Some(r)) => Some(r),
        (None, None) => None,
    };

    let diffs = match &opts.align {
        JsonlRecordAlign::ByLineNumber => {
            align_by_line_number(&left_side.records, &right_side.records, cutoff)
        }
        JsonlRecordAlign::ByIdField(_) => {
            align_by_id(&left_side.records, &right_side.records, early_stop)
        }
    };

    let mut gaps = left_side.gaps;
    gaps.extend(right_side.gaps);

    let mut reasons: Vec<String> = Vec::new();
    if left_side.terminated {
        reasons.push(format!(
            "left side stopped at first bad line (line {})",
            left_side.terminated_at.unwrap_or(0)
        ));
    }
    if right_side.terminated {
        reasons.push(format!(
            "right side stopped at first bad line (line {})",
            right_side.terminated_at.unwrap_or(0)
        ));
    }
    let termination_reason = if reasons.is_empty() {
        None
    } else {
        Some(reasons.join("; "))
    };

    let complete_coverage = gaps.is_empty() && !left_side.terminated && !right_side.terminated;
    let equivalent = diffs.is_empty() && gaps.is_empty() && !early_stop;

    JsonlDataReport {
        equivalent,
        complete_coverage,
        diffs,
        gaps,
        termination_reason,
        left_records_parsed: left_side.parsed,
        right_records_parsed: right_side.parsed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line_opts() -> JsonlOptions {
        JsonlOptions::default()
    }

    fn id_opts(key: &str) -> JsonlOptions {
        JsonlOptions {
            align: JsonlRecordAlign::ByIdField(key.to_string()),
            stop_on_first_bad_line: false,
        }
    }

    #[test]
    fn identical_inputs_are_equivalent() {
        let data = b"{\"a\":1}\n{\"b\":2}\n".to_vec();
        let report = compare_jsonl_data(&data, &data, &line_opts());
        assert!(report.equivalent);
        assert!(report.complete_coverage);
        assert!(report.diffs.is_empty());
        assert!(report.gaps.is_empty());
        assert_eq!(report.left_records_parsed, 2);
        assert_eq!(report.right_records_parsed, 2);
        assert!(report.termination_reason.is_none());
    }

    #[test]
    fn default_options_use_line_number_alignment() {
        let opts = JsonlOptions::default();
        assert_eq!(opts.align, JsonlRecordAlign::ByLineNumber);
        assert!(!opts.stop_on_first_bad_line);
    }

    #[test]
    fn added_and_removed_records_by_line_number() {
        let left = b"{\"v\":1}\n{\"v\":2}\n{\"v\":3}\n".to_vec();
        let right = b"{\"v\":1}\n{\"v\":9}\n".to_vec();
        let report = compare_jsonl_data(&left, &right, &line_opts());
        assert!(!report.equivalent);
        assert!(report.complete_coverage);
        // Line 2 modified, line 3 removed.
        assert_eq!(report.diffs.len(), 2);
        assert_eq!(report.diffs[0].kind, JsonlRecordDiffKind::Modified);
        assert_eq!(report.diffs[0].left_line, Some(2));
        assert_eq!(report.diffs[0].right_line, Some(2));
        assert_eq!(report.diffs[1].kind, JsonlRecordDiffKind::Removed);
        assert_eq!(report.diffs[1].left_line, Some(3));
        assert_eq!(report.diffs[1].right_line, None);

        // Right-side extra line 4 is Reported as Added.
        let right_more = b"{\"v\":1}\n{\"v\":2}\n{\"v\":3}\n{\"v\":4}\n".to_vec();
        let added = compare_jsonl_data(&left, &right_more, &line_opts());
        assert!(!added.equivalent);
        assert_eq!(added.diffs.len(), 1);
        assert_eq!(added.diffs[0].kind, JsonlRecordDiffKind::Added);
        assert_eq!(added.diffs[0].right_line, Some(4));
    }

    #[test]
    fn modified_record_reports_changed_paths_and_spans() {
        let left = b"{\"id\":\"a\",\"x\":1,\"y\":2}\n".to_vec();
        let right = b"{\"id\":\"a\",\"x\":9,\"y\":2}\n".to_vec();
        let report = compare_jsonl_data(&left, &right, &id_opts("id"));
        assert!(!report.equivalent);
        assert_eq!(report.diffs.len(), 1);
        let diff = &report.diffs[0];
        assert_eq!(diff.kind, JsonlRecordDiffKind::Modified);
        assert_eq!(diff.key_label, "a");
        assert_eq!(diff.changed_paths, vec!["$.x".to_string()]);
        // Line content is 22 bytes: bytes [0, 22).
        assert_eq!(diff.left_span, Some(JsonlByteSpan { start: 0, end: 22 }));
        assert_eq!(diff.right_span, Some(JsonlByteSpan { start: 0, end: 22 }));
    }

    #[test]
    fn by_id_field_matches_out_of_order_records() {
        let left = b"{\"id\":\"x\",\"v\":1}\n{\"id\":\"y\",\"v\":2}\n".to_vec();
        let right = b"{\"id\":\"y\",\"v\":2}\n{\"id\":\"x\",\"v\":1}\n".to_vec();
        let report = compare_jsonl_data(&left, &right, &id_opts("id"));
        assert!(report.equivalent, "shuffled records must align by id");
        assert!(report.complete_coverage);
        assert!(report.diffs.is_empty());

        // By line number the same inputs differ.
        let line_report = compare_jsonl_data(&left, &right, &line_opts());
        assert!(!line_report.equivalent);
        assert_eq!(line_report.diffs.len(), 2);
    }

    #[test]
    fn by_id_field_added_and_removed_records() {
        let left = b"{\"id\":\"a\"}\n{\"id\":\"b\"}\n".to_vec();
        let right = b"{\"id\":\"b\"}\n{\"id\":\"c\"}\n".to_vec();
        let report = compare_jsonl_data(&left, &right, &id_opts("id"));
        assert!(!report.equivalent);
        assert_eq!(report.diffs.len(), 2);
        assert_eq!(report.diffs[0].key_label, "a");
        assert_eq!(report.diffs[0].kind, JsonlRecordDiffKind::Removed);
        assert_eq!(report.diffs[1].key_label, "c");
        assert_eq!(report.diffs[1].kind, JsonlRecordDiffKind::Added);
    }

    #[test]
    fn duplicate_id_is_isolated_without_overwriting() {
        let left = b"{\"id\":\"a\",\"v\":1}\n{\"id\":\"a\",\"v\":2}\n".to_vec();
        let right = b"{\"id\":\"a\",\"v\":1}\n".to_vec();
        let report = compare_jsonl_data(&left, &right, &id_opts("id"));
        // The duplicate line is a gap, not an overwrite: the first record
        // still matches the right side, so no diffs, but coverage is broken.
        assert!(report.diffs.is_empty());
        assert!(!report.equivalent);
        assert!(!report.complete_coverage);
        assert_eq!(report.gaps.len(), 1);
        assert_eq!(report.gaps[0].side, "left");
        assert_eq!(report.gaps[0].line_number, 2);
        assert_eq!(report.gaps[0].reason, JsonlGapReason::DuplicateRecordId);
        assert!(report.gaps[0].detail.contains("duplicate record id 'a'"));
        assert_eq!(report.left_records_parsed, 1);
    }

    #[test]
    fn malformed_json_line_between_valid_records_keeps_neighbors() {
        let left =
            b"{\"id\":\"a\",\"v\":1}\n{\"id\":\"b\",broken\n{\"id\":\"c\",\"v\":3}\n".to_vec();
        let right =
            b"{\"id\":\"a\",\"v\":1}\n{\"id\":\"b\",broken\n{\"id\":\"c\",\"v\":99}\n".to_vec();
        let report = compare_jsonl_data(&left, &right, &id_opts("id"));
        // Both sides have corrupt line 2, isolated into gaps...
        assert_eq!(report.gaps.len(), 2);
        assert_eq!(report.gaps[0].side, "left");
        assert_eq!(report.gaps[0].line_number, 2);
        assert_eq!(report.gaps[0].reason, JsonlGapReason::MalformedJson);
        assert_eq!(report.gaps[1].side, "right");
        assert_eq!(report.gaps[1].line_number, 2);
        assert_eq!(report.gaps[1].reason, JsonlGapReason::MalformedJson);
        assert!(!report.complete_coverage);
        assert!(!report.equivalent);
        // ...while the valid neighbors are still compared and diffed.
        assert_eq!(report.diffs.len(), 1);
        assert_eq!(report.diffs[0].key_label, "c");
        assert_eq!(report.diffs[0].kind, JsonlRecordDiffKind::Modified);
        assert_eq!(report.diffs[0].changed_paths, vec!["$.v".to_string()]);
        assert_eq!(report.left_records_parsed, 2);
        assert_eq!(report.right_records_parsed, 2);
    }

    #[test]
    fn missing_final_newline_keeps_last_record() {
        let left = b"{\"id\":\"a\",\"v\":1}\n{\"id\":\"b\",\"v\":2}".to_vec();
        let right = b"{\"id\":\"a\",\"v\":1}\n{\"id\":\"b\",\"v\":2}\n".to_vec();
        let report = compare_jsonl_data(&left, &right, &id_opts("id"));
        assert!(
            report.equivalent,
            "trailing-newline difference must not drop a record"
        );
        assert!(report.complete_coverage);
        assert_eq!(report.left_records_parsed, 2);
        assert_eq!(report.right_records_parsed, 2);
    }

    #[test]
    fn invalid_utf8_line_is_isolated_and_neighbors_still_compare() {
        let left: Vec<u8> = b"{\"v\":1}\n{\"v\":2}\n{\"v\":3}\n".to_vec();
        let mut right: Vec<u8> = b"{\"v\":1}\n".to_vec();
        right.extend_from_slice(b"\xff\xfe\xfa\n"); // invalid UTF-8 line 2
        right.extend_from_slice(b"{\"v\":4}\n");
        let report = compare_jsonl_data(&left, &right, &line_opts());
        assert_eq!(report.gaps.len(), 1);
        assert_eq!(report.gaps[0].side, "right");
        assert_eq!(report.gaps[0].line_number, 2);
        assert_eq!(report.gaps[0].reason, JsonlGapReason::InvalidUtf8);
        assert!(!report.complete_coverage);
        assert!(!report.equivalent);
        // Line 2 has no right record due to gap, line 3 still compared: left {"v":3} vs right {"v":4}.
        let modified = report
            .diffs
            .iter()
            .find(|d| d.kind == JsonlRecordDiffKind::Modified)
            .expect("line 3 modified diff");
        assert_eq!(modified.left_line, Some(3));
        assert_eq!(modified.right_line, Some(3));
        assert_eq!(report.gaps[0].span.start, 8);
        assert_eq!(report.gaps[0].span.end, 11);
    }

    #[test]
    fn missing_id_field_is_isolated() {
        let left = b"{\"v\":1}\n{\"id\":\"b\"}\n".to_vec();
        let right = b"{\"id\":\"b\"}\n{\"v\":1}\n".to_vec();
        let report = compare_jsonl_data(&left, &right, &id_opts("id"));
        assert_eq!(report.gaps.len(), 2);
        assert_eq!(report.gaps[0].reason, JsonlGapReason::MissingIdField);
        assert_eq!(report.gaps[1].reason, JsonlGapReason::MissingIdField);
        assert!(!report.complete_coverage);
        assert!(!report.equivalent);
        assert_eq!(report.left_records_parsed, 1);
        assert_eq!(report.right_records_parsed, 1);
    }

    #[test]
    fn stop_on_first_bad_line_terminates_with_reason() {
        let left = b"{\"v\":1}\nnot json\n{\"v\":3}\n".to_vec();
        let right = b"{\"v\":1}\n{\"v\":3}\n".to_vec();
        let opts = JsonlOptions {
            align: JsonlRecordAlign::ByLineNumber,
            stop_on_first_bad_line: true,
        };
        let report = compare_jsonl_data(&left, &right, &opts);
        assert_eq!(report.gaps.len(), 1);
        assert_eq!(report.gaps[0].reason, JsonlGapReason::MalformedJson);
        // Parsing stopped at line 2: the valid line 3 was never parsed.
        assert_eq!(report.left_records_parsed, 1);
        assert!(!report.complete_coverage);
        assert!(!report.equivalent);
        let reason = report.termination_reason.expect("termination reason");
        assert!(reason.contains("left"));
        assert!(reason.contains("line 2"));
    }

    #[test]
    fn empty_inputs_are_equivalent_and_covered() {
        let report = compare_jsonl_data(b"", b"", &line_opts());
        assert!(report.equivalent);
        assert!(report.complete_coverage);
        assert!(report.diffs.is_empty());
        assert!(report.gaps.is_empty());
    }

    /// String and numeric IDs with the same text never collide: they are
    /// distinct typed keys, not duplicate record IDs.
    #[test]
    fn id_aligns_typed_ids_without_string_number_collision() {
        let data = b"{\"id\":\"1\",\"v\":\"s\"}\n{\"id\":1,\"v\":\"n\"}\n";
        let same = compare_jsonl_data(data, data, &id_opts("id"));
        assert!(same.equivalent);
        assert!(same.complete_coverage);
        assert!(same.gaps.is_empty());
        assert_eq!(same.left_records_parsed, 2);

        let left = b"{\"id\":\"1\",\"v\":1}\n{\"id\":1,\"v\":2}\n";
        let right = b"{\"id\":1,\"v\":2}\n{\"id\":\"1\",\"v\":1}\n";
        let reordered = compare_jsonl_data(left, right, &id_opts("id"));
        assert!(reordered.equivalent);
        assert!(reordered.diffs.is_empty());

        let mismatch = compare_jsonl_data(
            b"{\"id\":\"1\",\"v\":1}\n",
            b"{\"id\":1,\"v\":1}\n",
            &id_opts("id"),
        );
        assert!(!mismatch.equivalent);
        assert_eq!(mismatch.diffs.len(), 2);
        assert_eq!(mismatch.diffs[0].kind, JsonlRecordDiffKind::Removed);
        assert_eq!(mismatch.diffs[1].kind, JsonlRecordDiffKind::Added);
    }

    /// Early termination by line number ignores records at or beyond the
    /// halted side's stop line instead of reporting them Added/Removed.
    #[test]
    fn stop_on_first_bad_line_suppresses_trailing_line_diffs() {
        let opts = JsonlOptions {
            align: JsonlRecordAlign::ByLineNumber,
            stop_on_first_bad_line: true,
        };
        let left = b"{\"v\":1}\nnot json\n{\"v\":3}\n";
        let right = b"{\"v\":10}\n{\"v\":2}\n{\"v\":3}\n{\"v\":4}\n{\"v\":5}\n";
        let report = compare_jsonl_data(left, right, &opts);
        assert!(!report.equivalent);
        assert!(!report.complete_coverage);
        assert_eq!(report.left_records_parsed, 1);
        assert_eq!(report.right_records_parsed, 5);
        assert!(report
            .termination_reason
            .as_deref()
            .is_some_and(|r| r.contains("left") && r.contains("line 2")));
        assert_eq!(report.diffs.len(), 1);
        assert_eq!(report.diffs[0].kind, JsonlRecordDiffKind::Modified);
        assert_eq!(report.diffs[0].left_line, Some(1));
        assert_eq!(report.diffs[0].right_line, Some(1));
        assert!(report
            .diffs
            .iter()
            .all(|d| d.kind == JsonlRecordDiffKind::Modified));
    }

    /// Early termination in ID mode compares IDs parsed on both sides only and
    /// never turns the other side's unmatched records into Added/Removed.
    #[test]
    fn stop_on_first_bad_line_by_id_suppresses_unmatched_diffs() {
        let opts = JsonlOptions {
            align: JsonlRecordAlign::ByIdField("id".to_string()),
            stop_on_first_bad_line: true,
        };
        let left = b"{\"id\":\"a\",\"v\":1}\nnot json\n{\"id\":\"c\",\"v\":3}\n";
        let right = b"{\"id\":\"a\",\"v\":2}\n{\"id\":\"b\",\"v\":2}\n{\"id\":\"c\",\"v\":3}\n";
        let report = compare_jsonl_data(left, right, &opts);
        assert!(!report.equivalent);
        assert!(!report.complete_coverage);
        assert_eq!(report.left_records_parsed, 1);
        assert_eq!(report.right_records_parsed, 3);
        assert_eq!(report.diffs.len(), 1);
        assert_eq!(report.diffs[0].kind, JsonlRecordDiffKind::Modified);
        assert_eq!(report.diffs[0].key_label, "a");
    }
}
