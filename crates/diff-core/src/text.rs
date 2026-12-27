//! Text rules, original-byte mapping, alignment and cancellation.
//!
//! # Decoding and line splitting
//!
//! Both inputs are decoded as strict UTF-8; lossy decoding is never used to
//! judge equality. A rule that fails to compile is reported before decoding,
//! then the left and right inputs are decoded in that order. Lines are split
//! exactly like `ca_diff::split_lines`: `CRLF`, `LF` and `CR` terminators stay
//! attached to the end of their line, a final line without a terminator is a
//! line, and empty input has zero lines. Each line body (the bytes before its
//! terminator) is checked against `Limits::decode_item_bytes` (left lines
//! first, then right lines); the reported span covers the whole raw line
//! including its terminator.
//!
//! # Normalization pipeline
//!
//! Every line is normalized by the same fixed pipeline before any alignment
//! runs:
//!
//! 1. Regular-expression replacements from `TextRules::replacements`, applied
//!    in listed order to the line body. Replacement text is expanded with
//!    `Captures::expand`, so `$1` capture references work.
//! 2. When `ignore_case` is set, each character is lowercased with
//!    `char::to_lowercase` (which may expand to several characters).
//! 3. Whitespace rules, where whitespace means ASCII space or TAB only:
//!    `ignore_all_whitespace` removes every such character and overrides the
//!    three positional options; otherwise `ignore_leading_whitespace`,
//!    `ignore_embedded_whitespace` (collapsing each embedded run to a single
//!    space) and `ignore_trailing_whitespace` apply independently.
//! 4. When `ignore_line_endings` is false, the key receives a fixed two-byte
//!    postfix: `\u{1}` followed by a style character distinguishing `CRLF`
//!    (`\u{2}`), `LF` (`\u{3}`), `CR` (`\u{4}`) and no terminator (`\u{5}`).
//!    Because the postfix has a fixed length and is always appended after the
//!    normalized body, key equality is injective in (normalized body,
//!    terminator kind): two keys are equal exactly when their normalized
//!    bodies and terminator kinds match, even when the body itself contains
//!    the characters `\u{1}`..`\u{5}`.
//!
//! Two lines compare equal exactly when their normalized keys are equal.
//! After normalization the keys are aligned with
//! `ca_diff::diff_line_slices_cancellable`, using the algorithm selected by
//! `TextRules::algorithm` and no further ignore options.
//!
//! # Mapping and normalized buffer
//!
//! Normalization works on characters that remember the original byte span
//! they came from. A regex replacement maps its output characters to the
//! original span of the matched text, case expansion maps to the source
//! character, collapsed whitespace maps to the whole collapsed run, and
//! terminator markers map to the original terminator bytes.
//!
//! The *normalized buffer* is the concatenation of all line keys with a
//! single `\n` byte between consecutive keys (`keys.join("\n")`). A
//! [`LineMapping`] stores the original raw line span, the range of the line's
//! key inside that buffer, and the merged [`KeyRun`] list mapping key bytes
//! back to original bytes. Separator bytes belong to no line and no run.
//! Runs are monotonic and non-overlapping in both the normalized buffer and
//! the original input: characters produced by one source span merge into one
//! run, and when a rule chain yields overlapping or backwards source spans the
//! affected character coalesces with the trailing run(s) whose original spans
//! it overlaps, so a key span always maps to a valid original interval
//! covering its matched source.
//!
//! [`map_normalized_span`] projects a normalized-buffer span back to the
//! union of the original spans of every run it overlaps.

use crate::model::*;
use crate::Cancel;
use ca_diff::{AlignmentMode, AlignmentOptions, DiffError, HunkKind, LineCompareOptions};
use regex::Regex;

/// Adapter identifier recorded in results produced by this layer.
pub const TEXT_ADAPTER_VERSION: &str = "text-rules/1";

/// Cancellation polling interval, in lines, while normalizing.
const CANCEL_POLL_LINES: usize = 256;

/// Character appended to every key before handing it to the upstream
/// alignment, so `ca_diff`'s line normalizer cannot strip a trailing carriage
/// return or newline produced by a replacement rule.
const ALIGNMENT_SENTINEL: char = '\u{0}';

/// Mapping between one original line and its normalized comparison key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineMapping {
    /// 1-based line number in the original input.
    pub line: u64,
    /// Original line bytes including its terminator.
    pub original: ByteSpan,
    /// Range of this line's key inside the joined normalized buffer.
    pub normalized: ByteSpan,
    /// Runs mapping normalized key bytes back to original input bytes.
    ///
    /// Every line carries its full run list, so the runs always cover the
    /// whole key in order. The identical-input fast path (AUD-007) avoids
    /// building any [`LineMapping`] at all, keeping peak memory small for
    /// the common no-change case.
    pub runs: Vec<KeyRun>,
}

/// A contiguous run in a normalized key and the original bytes it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyRun {
    /// Range inside the joined normalized buffer.
    pub normalized: ByteSpan,
    /// Range inside the original input.
    pub original: ByteSpan,
}

/// Outcome of the semantic text layer before engine-side pagination limits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextComparison {
    /// Whether both sides are equivalent under the rules.
    pub equivalent: bool,
    /// Located changes in result order: `Major` for normalized differences,
    /// `Minor` for raw differences fully explained by enabled rules.
    pub changes: Vec<Change>,
    /// Mapping of the left input.
    pub left_mapping: Vec<LineMapping>,
    /// Mapping of the right input.
    pub right_mapping: Vec<LineMapping>,
}

/// Failure of the semantic text layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TextFailure {
    /// The caller raised the cancellation flag.
    Cancelled,
    /// One side is not valid UTF-8.
    DecodeError {
        /// Which side failed.
        side: Side,
        /// Original byte span of the invalid sequence.
        span: ByteSpan,
        /// Detail message.
        message: String,
    },
    /// A budget was exceeded while decoding or comparing.
    LimitExceeded {
        /// Which budget.
        kind: LimitKind,
        /// Which side, if any.
        side: Option<Side>,
        /// Original span, if any.
        span: Option<ByteSpan>,
        /// Detail message.
        message: String,
    },
    /// A rule (regular expression) failed to compile.
    InvalidRule {
        /// Detail message.
        message: String,
    },
}

/// Project a span of the normalized buffer back onto the original input.
///
/// Returns the union of the original spans of all [`KeyRun`]s across
/// `mapping` whose normalized ranges overlap `span`, computed as the minimum
/// start through the maximum end. Returns `None` when no run overlaps.
/// Half-open overlap semantics are used, so a span that only touches a run's
/// boundary does not overlap it.
pub fn map_normalized_span(mapping: &[LineMapping], span: ByteSpan) -> Option<ByteSpan> {
    let mut min_start: Option<u64> = None;
    let mut max_end: Option<u64> = None;
    for line in mapping {
        for run in &line.runs {
            let overlaps = run.normalized.start < span.end && run.normalized.end > span.start;
            if !overlaps {
                continue;
            }
            min_start = Some(match min_start {
                Some(current) => current.min(run.original.start),
                None => run.original.start,
            });
            max_end = Some(match max_end {
                Some(current) => current.max(run.original.end),
                None => run.original.end,
            });
        }
    }
    match (min_start, max_end) {
        (Some(start), Some(end)) => Some(ByteSpan::new(start, end)),
        _ => None,
    }
}

/// Compare two byte inputs as UTF-8 text under `rules`.
///
/// See the module documentation for the decoding, normalization, alignment
/// and mapping contract. Cancellation is polled at entry, every
/// `CANCEL_POLL_LINES` lines while normalizing, before and after alignment,
/// and inside the upstream alignment call.
pub fn compare_text(
    left: &[u8],
    right: &[u8],
    rules: &TextRules,
    limits: &Limits,
    cancel: &dyn Cancel,
) -> Result<TextComparison, TextFailure> {
    compare_text_impl(left, right, rules, limits, cancel, true)
}

/// Engine entry point: identical to [`compare_text`] except that when both
/// sides are byte-identical and no regex replacements can expand a line past
/// `decode_item_bytes`, it runs the zero-allocation validation fast path
/// without constructing `LineMapping` tables that `compare_pair` never
/// exposes (AUD-007).
pub(crate) fn compare_text_for_engine(
    left: &[u8],
    right: &[u8],
    rules: &TextRules,
    limits: &Limits,
    cancel: &dyn Cancel,
) -> Result<TextComparison, TextFailure> {
    compare_text_impl(left, right, rules, limits, cancel, false)
}

fn compare_text_impl(
    left: &[u8],
    right: &[u8],
    rules: &TextRules,
    limits: &Limits,
    cancel: &dyn Cancel,
    build_mappings: bool,
) -> Result<TextComparison, TextFailure> {
    if cancel.is_cancelled() {
        return Err(TextFailure::Cancelled);
    }

    let mut compiled: Vec<Regex> = Vec::with_capacity(rules.replacements.len());
    for rule in &rules.replacements {
        match Regex::new(&rule.pattern) {
            Ok(regex) => compiled.push(regex),
            Err(error) => {
                return Err(TextFailure::InvalidRule {
                    message: format!("invalid regular expression `{}`: {}", rule.pattern, error),
                });
            }
        }
    }

    // Identical-input fast path (AUD-007): when both sides are the same bytes,
    // no regex replacement can amplify a line past `decode_item_bytes`, and
    // callers do not inspect `left_mapping`/`right_mapping`, validate UTF-8
    // and per-item line budgets in a single zero-allocation scan and return
    // immediately without line splitting, normalization, or alignment.
    if left == right && !build_mappings && rules.replacements.is_empty() {
        validate_fast_path(left, limits, cancel)?;
        return Ok(TextComparison {
            equivalent: true,
            changes: Vec::new(),
            left_mapping: Vec::new(),
            right_mapping: Vec::new(),
        });
    }

    let left_decoded = decode_text_bytes(Side::Left, left)?;
    let right_decoded = decode_text_bytes(Side::Right, right)?;

    let (left_text, left_lines, left_decoded_lines) =
        prepare_side(Side::Left, left, &left_decoded);
    let (right_text, right_lines, right_decoded_lines) =
        prepare_side(Side::Right, right, &right_decoded);

    check_decode_budget(
        Side::Left,
        &left_lines,
        left_decoded_lines.as_deref(),
        limits,
        cancel,
    )?;
    check_decode_budget(
        Side::Right,
        &right_lines,
        right_decoded_lines.as_deref(),
        limits,
        cancel,
    )?;

    let left_norm = normalize_side(
        Side::Left,
        left_text,
        &left_lines,
        left_decoded_lines.as_deref(),
        rules,
        &compiled,
        limits,
        cancel,
    )?;
    if left == right {
        return Ok(TextComparison {
            equivalent: true,
            changes: Vec::new(),
            right_mapping: left_norm.mappings.clone(),
            left_mapping: left_norm.mappings,
        });
    }
    let right_norm = normalize_side(
        Side::Right,
        right_text,
        &right_lines,
        right_decoded_lines.as_deref(),
        rules,
        &compiled,
        limits,
        cancel,
    )?;

    if cancel.is_cancelled() {
        return Err(TextFailure::Cancelled);
    }

    let left_keys = with_sentinel(&left_norm.keys);
    let right_keys = with_sentinel(&right_norm.keys);
    let left_args: Vec<&str> = left_keys.iter().map(String::as_str).collect();
    let right_args: Vec<&str> = right_keys.iter().map(String::as_str).collect();
    let options = LineCompareOptions {
        ignore_case: false,
        ignore_leading_whitespace: false,
        ignore_embedded_whitespace: false,
        ignore_trailing_whitespace: false,
        ignore_all_whitespace: false,
        ignore_line_endings: true,
        alignment: AlignmentOptions {
            mode: alignment_mode(rules.algorithm),
            ..AlignmentOptions::default()
        },
    };

    let hunks =
        match ca_diff::diff_line_slices_cancellable(&left_args, &right_args, &options, cancel) {
            Ok(hunks) => hunks,
            Err(DiffError::Cancelled) => return Err(TextFailure::Cancelled),
            Err(other) => {
                return Err(TextFailure::InvalidRule {
                    message: format!("alignment failed: {other}"),
                });
            }
        };

    if cancel.is_cancelled() {
        return Err(TextFailure::Cancelled);
    }

    let changes = build_changes(
        &hunks,
        left,
        right,
        &left_lines,
        &right_lines,
        &left_norm.mappings,
        &right_norm.mappings,
        cancel,
    )?;
    let equivalent = !changes
        .iter()
        .any(|change| change.importance == Importance::Major);

    Ok(TextComparison {
        equivalent,
        changes,
        left_mapping: left_norm.mappings,
        right_mapping: right_norm.mappings,
    })
}

/// Map the contract algorithm onto the upstream alignment mode.
fn alignment_mode(algorithm: TextAlgorithm) -> AlignmentMode {
    match algorithm {
        TextAlgorithm::Standard => AlignmentMode::Standard,
        TextAlgorithm::Patience => AlignmentMode::Patience,
        TextAlgorithm::Myers => AlignmentMode::Myers,
        TextAlgorithm::MyersMinimal => AlignmentMode::MyersMinimal,
        TextAlgorithm::Unaligned => AlignmentMode::Unaligned,
    }
}

/// Append the identical alignment sentinel to every key.
fn with_sentinel(keys: &[String]) -> Vec<String> {
    keys.iter()
        .map(|key| {
            let mut sentinel_key = String::with_capacity(key.len() + 1);
            sentinel_key.push_str(key);
            sentinel_key.push(ALIGNMENT_SENTINEL);
            sentinel_key
        })
        .collect()
}

/// A decoded input side: zero-copy UTF-8 or transcoded text with raw spans.
enum DecodedSide<'a> {
    Utf8(&'a str),
    Transcoded {
        text: String,
        raw_lines: Vec<RawLine>,
    },
}

/// Decode one side, preserving the UTF-8 zero-copy path when possible.
fn decode_text_bytes(side: Side, bytes: &[u8]) -> Result<DecodedSide<'_>, TextFailure> {
    let utf16_bom = encoding_rs::Encoding::for_bom(bytes).filter(|&(encoding, _)| {
        encoding == encoding_rs::UTF_16LE || encoding == encoding_rs::UTF_16BE
    });
    if let Some((encoding, bom_len)) = utf16_bom {
        let is_be = encoding == encoding_rs::UTF_16BE;
        let payload = &bytes[bom_len..];
        let decoded =
            match encoding.decode_without_bom_handling_and_without_replacement(payload) {
                Some(decoded) => decoded,
                None => {
                    return Err(TextFailure::DecodeError {
                        side,
                        span: ByteSpan::new(0, bytes.len() as u64),
                        message: format!(
                            "{} input is not valid {}",
                            side.as_str(),
                            encoding.name()
                        ),
                    });
                }
            };
        let raw_lines = split_utf16_raw_lines(bytes, bom_len, is_be);
        return Ok(DecodedSide::Transcoded {
            text: decoded.into_owned(),
            raw_lines,
        });
    }

    match std::str::from_utf8(bytes) {
        Ok(text) => Ok(DecodedSide::Utf8(text)),
        Err(utf8_error) => {
            if utf8_error.error_len().is_some() && !bytes.contains(&0) {
                if let Some(decoded) =
                    encoding_rs::GB18030.decode_without_bom_handling_and_without_replacement(bytes)
                {
                    if is_plausible_gb18030_text(&decoded) {
                        return Ok(DecodedSide::Transcoded {
                            text: decoded.into_owned(),
                            raw_lines: split_raw_lines(bytes),
                        });
                    }
                }
            }
            let valid = utf8_error.valid_up_to().min(bytes.len());
            let error_len = utf8_error
                .error_len()
                .unwrap_or_else(|| bytes.len().saturating_sub(valid));
            let end = valid.saturating_add(error_len.max(1)).min(bytes.len());
            Err(TextFailure::DecodeError {
                side,
                span: ByteSpan::new(valid as u64, end as u64),
                message: format!(
                    "{} input is not valid UTF-8 at byte offset {}: {}",
                    side.as_str(),
                    valid,
                    utf8_error
                ),
            })
        }
    }
}

/// Reject GB18030 decodings that contain controls, replacement characters,
/// private-use code points, or non-ASCII characters outside visible text ranges.
fn is_plausible_gb18030_text(text: &str) -> bool {
    let mut has_allowed_non_ascii = false;
    for ch in text.chars() {
        if ch <= '\u{001F}' || ('\u{007F}'..='\u{009F}').contains(&ch) {
            if !matches!(ch, '\t' | '\r' | '\n' | '\u{000C}') {
                return false;
            }
        }
        if ch == '\u{FFFD}'
            || ('\u{E000}'..='\u{F8FF}').contains(&ch)
            || ('\u{F0000}'..='\u{10FFFF}').contains(&ch)
        {
            return false;
        }
        if !ch.is_ascii() {
            let allowed = matches!(
                ch,
                '\u{00A1}'..='\u{02FF}'
                    | '\u{0370}'..='\u{04FF}'
                    | '\u{2000}'..='\u{27BF}'
                    | '\u{3000}'..='\u{33FF}'
                    | '\u{3400}'..='\u{4DBF}'
                    | '\u{4E00}'..='\u{9FFF}'
                    | '\u{AC00}'..='\u{D7AF}'
                    | '\u{F900}'..='\u{FAFF}'
                    | '\u{FE10}'..='\u{FE6F}'
                    | '\u{FF00}'..='\u{FFEF}'
                    | '\u{20000}'..='\u{2FA1F}'
            );
            if !allowed {
                return false;
            }
            has_allowed_non_ascii = true;
        }
    }
    has_allowed_non_ascii
}

/// Split UTF-16 bytes into raw lines using two-byte code-unit terminators.
fn split_utf16_raw_lines(bytes: &[u8], bom_len: usize, is_be: bool) -> Vec<RawLine> {
    let mut lines = Vec::new();
    if bom_len >= bytes.len() {
        return lines;
    }
    let cr = if is_be { [0x00, 0x0D] } else { [0x0D, 0x00] };
    let lf = if is_be { [0x00, 0x0A] } else { [0x0A, 0x00] };
    let mut start = bom_len;
    let mut index = bom_len;
    while index + 1 < bytes.len() {
        let unit = [bytes[index], bytes[index + 1]];
        if unit == cr
            && index + 3 < bytes.len()
            && bytes[index + 2] == lf[0]
            && bytes[index + 3] == lf[1]
        {
            let end = index + 4;
            lines.push(RawLine {
                start,
                body_end: index,
                end,
            });
            start = end;
            index = end;
        } else if unit == cr || unit == lf {
            let end = index + 2;
            lines.push(RawLine {
                start,
                body_end: index,
                end,
            });
            start = end;
            index = end;
        } else {
            index += 2;
        }
    }
    if start < bytes.len() {
        lines.push(RawLine {
            start,
            body_end: bytes.len(),
            end: bytes.len(),
        });
    }
    lines
}

/// One original line, with body bytes `[start, body_end)` and raw bytes
/// `[start, end)` where the difference is the terminator.
#[derive(Debug, Clone, Copy)]
struct RawLine {
    start: usize,
    body_end: usize,
    end: usize,
}

/// Split raw bytes into lines exactly like `ca_diff::split_lines`.
fn split_raw_lines(bytes: &[u8]) -> Vec<RawLine> {
    let mut lines = Vec::new();
    let mut start = 0usize;
    let mut index = 0usize;
    while index < bytes.len() {
        match bytes[index] {
            b'\r' if bytes.get(index + 1) == Some(&b'\n') => {
                let end = index.saturating_add(2);
                lines.push(RawLine {
                    start,
                    body_end: index,
                    end,
                });
                start = end;
                index = end;
            }
            b'\r' | b'\n' => {
                let end = index.saturating_add(1);
                lines.push(RawLine {
                    start,
                    body_end: index,
                    end,
                });
                start = end;
                index = end;
            }
            _ => index += 1,
        }
    }
    if start < bytes.len() {
        lines.push(RawLine {
            start,
            body_end: bytes.len(),
            end: bytes.len(),
        });
    }
    lines
}

/// Prepare decoded side text and aligned raw/decoded line tables.
fn prepare_side<'a>(
    _side: Side,
    raw_bytes: &[u8],
    decoded: &'a DecodedSide<'_>,
) -> (&'a str, Vec<RawLine>, Option<Vec<RawLine>>) {
    match decoded {
        DecodedSide::Utf8(text) => (*text, split_raw_lines(raw_bytes), None),
        DecodedSide::Transcoded { text, raw_lines } => {
            let decoded_lines = split_raw_lines(text.as_bytes());
            let clamp_len = raw_bytes.len();
            let aligned_raw: Vec<RawLine> = decoded_lines
                .iter()
                .enumerate()
                .map(|(index, _)| {
                    let line = raw_lines.get(index).copied().unwrap_or(RawLine {
                        start: clamp_len,
                        body_end: clamp_len,
                        end: clamp_len,
                    });
                    RawLine {
                        start: line.start.min(clamp_len),
                        body_end: line.body_end.min(clamp_len),
                        end: line.end.min(clamp_len),
                    }
                })
                .collect();
            (text.as_str(), aligned_raw, Some(decoded_lines))
        }
    }
}

/// Enforce the per-item decode budget over one side's line bodies.
fn check_decode_budget(
    side: Side,
    lines: &[RawLine],
    decoded_lines: Option<&[RawLine]>,
    limits: &Limits,
    cancel: &dyn Cancel,
) -> Result<(), TextFailure> {
    if cancel.is_cancelled() {
        return Err(TextFailure::Cancelled);
    }
    for (index, line) in lines.iter().enumerate() {
        if index % CANCEL_POLL_LINES == 0 && cancel.is_cancelled() {
            return Err(TextFailure::Cancelled);
        }
        let body_len = line.body_end.saturating_sub(line.start);
        if (body_len as u64) > limits.decode_item_bytes {
            return Err(TextFailure::LimitExceeded {
                kind: LimitKind::DecodeItemBytes,
                side: Some(side),
                span: Some(ByteSpan::new(line.start as u64, line.end as u64)),
                message: format!(
                    "{} line {} body is {} bytes, exceeding decode_item_bytes budget {}",
                    side.as_str(),
                    index + 1,
                    body_len,
                    limits.decode_item_bytes
                ),
            });
        }
        if let Some(decoded_line) = decoded_lines.and_then(|decoded| decoded.get(index)) {
            let decoded_len = decoded_line.body_end.saturating_sub(decoded_line.start);
            if (decoded_len as u64) > limits.decode_item_bytes {
                return Err(TextFailure::LimitExceeded {
                    kind: LimitKind::DecodeItemBytes,
                    side: Some(side),
                    span: Some(ByteSpan::new(line.start as u64, line.end as u64)),
                    message: format!(
                        "{} line {} decoded body is {} bytes, exceeding decode_item_bytes budget {}",
                        side.as_str(),
                        index + 1,
                        decoded_len,
                        limits.decode_item_bytes
                    ),
                });
            }
        }
    }
    Ok(())
}

/// Validate one side inside the identical-input fast path (AUD-007) without
/// any intermediate allocation: strict UTF-8 validity, per-line decode-budget
/// checking and periodic cancellation polling all run in a single zero-copy
/// pass. No line splitting, normalization, alignment or mapping work happens
/// here; the only allocations are the error messages on failure paths.
fn validate_fast_path(
    bytes: &[u8],
    limits: &Limits,
    cancel: &dyn Cancel,
) -> Result<(), TextFailure> {
    let decoded = decode_text_bytes(Side::Left, bytes)?;
    match &decoded {
        DecodedSide::Utf8(_) => {}
        DecodedSide::Transcoded { .. } => {
            let (_text, aligned_raw, decoded_lines) =
                prepare_side(Side::Left, bytes, &decoded);
            check_decode_budget(
                Side::Left,
                &aligned_raw,
                decoded_lines.as_deref(),
                limits,
                cancel,
            )?;
            if cancel.is_cancelled() {
                return Err(TextFailure::Cancelled);
            }
            return Ok(());
        }
    }
    if cancel.is_cancelled() {
        return Err(TextFailure::Cancelled);
    }

    // Single zero-allocation scan: track the current line body length while
    // walking the bytes once, checking the decode budget and polling for
    // cancellation every `CANCEL_POLL_LINES` lines. Line boundaries follow
    // the same terminator semantics as `split_raw_lines`, but no `Vec<RawLine>`
    // is built.
    let mut line_index: u64 = 0;
    let mut body_start = 0usize;
    let mut index = 0usize;
    while index < bytes.len() {
        let terminator_len = match bytes[index] {
            b'\r' if bytes.get(index + 1) == Some(&b'\n') => 2,
            b'\r' | b'\n' => 1,
            _ => {
                index += 1;
                continue;
            }
        };
        let body_len = index.saturating_sub(body_start);
        if (body_len as u64) > limits.decode_item_bytes {
            return Err(TextFailure::LimitExceeded {
                kind: LimitKind::DecodeItemBytes,
                side: Some(Side::Left),
                span: Some(ByteSpan::new(
                    body_start as u64,
                    (index + terminator_len) as u64,
                )),
                message: format!(
                    "left line {} body is {} bytes, exceeding decode_item_bytes budget {}",
                    line_index + 1,
                    body_len,
                    limits.decode_item_bytes
                ),
            });
        }
        if line_index.is_multiple_of(CANCEL_POLL_LINES as u64) && cancel.is_cancelled() {
            return Err(TextFailure::Cancelled);
        }
        index += terminator_len;
        body_start = index;
        line_index += 1;
    }

    // Trailing line without a terminator.
    let body_len = bytes.len().saturating_sub(body_start);
    if body_len > 0 && (body_len as u64) > limits.decode_item_bytes {
        return Err(TextFailure::LimitExceeded {
            kind: LimitKind::DecodeItemBytes,
            side: Some(Side::Left),
            span: Some(ByteSpan::new(body_start as u64, bytes.len() as u64)),
            message: format!(
                "left line {} body is {} bytes, exceeding decode_item_bytes budget {}",
                line_index + 1,
                body_len,
                limits.decode_item_bytes
            ),
        });
    }

    Ok(())
}

/// One output character and the original byte span it came from.
#[derive(Debug, Clone, Copy)]
struct MChar {
    ch: char,
    start: usize,
    end: usize,
}

/// Normalized keys and mappings of one side.
struct NormalizedSide {
    keys: Vec<String>,
    mappings: Vec<LineMapping>,
}

/// Normalize every line of one side and build its mapping.
fn normalize_side(
    side: Side,
    text: &str,
    lines: &[RawLine],
    decoded_lines: Option<&[RawLine]>,
    rules: &TextRules,
    regexes: &[Regex],
    limits: &Limits,
    cancel: &dyn Cancel,
) -> Result<NormalizedSide, TextFailure> {
    let line_count = lines.len();
    let mut keys = Vec::with_capacity(line_count);
    let mut mappings = Vec::with_capacity(line_count);
    let mut buffer_offset = 0u64;

    for (index, line) in lines.iter().enumerate() {
        if index % CANCEL_POLL_LINES == 0 && cancel.is_cancelled() {
            return Err(TextFailure::Cancelled);
        }
        let (body, ending) = if let Some(decoded_lines) = decoded_lines {
            if let Some(decoded_line) = decoded_lines.get(index) {
                (
                    text.get(decoded_line.start..decoded_line.body_end)
                        .unwrap_or_default(),
                    text.get(decoded_line.body_end..decoded_line.end)
                        .unwrap_or_default(),
                )
            } else {
                ("", "")
            }
        } else {
            (
                text.get(line.start..line.body_end).unwrap_or_default(),
                text.get(line.body_end..line.end).unwrap_or_default(),
            )
        };

        let mut chars: Vec<MChar> = if decoded_lines.is_some() {
            body.chars()
                .map(|ch| MChar {
                    ch,
                    start: line.start,
                    end: line.body_end,
                })
                .collect()
        } else {
            body.char_indices()
                .map(|(offset, ch)| MChar {
                    ch,
                    start: line.start + offset,
                    end: line.start + offset + ch.len_utf8(),
                })
                .collect()
        };

        for (rule, regex) in rules.replacements.iter().zip(regexes.iter()) {
            chars = apply_replacement(
                chars,
                regex,
                &rule.replacement,
                line.start,
                index,
                side,
                line,
                limits,
            )?;
        }

        if rules.ignore_case {
            let mut lowered = Vec::with_capacity(chars.len());
            for mapped in chars {
                for ch in mapped.ch.to_lowercase() {
                    lowered.push(MChar {
                        ch,
                        start: mapped.start,
                        end: mapped.end,
                    });
                }
            }
            chars = lowered;
        }

        chars = apply_whitespace_rules(chars, rules);

        if !rules.ignore_line_endings {
            let style = match ending {
                "\r\n" => '\u{2}',
                "\n" => '\u{3}',
                "\r" => '\u{4}',
                _ => '\u{5}',
            };
            chars.push(MChar {
                ch: '\u{1}',
                start: line.body_end,
                end: line.end,
            });
            chars.push(MChar {
                ch: style,
                start: line.body_end,
                end: line.end,
            });
        }

        let mut key = String::new();
        let mut builders: Vec<RunBuilder> = Vec::new();
        // Original runs are kept monotonic and non-overlapping. Characters
        // sharing one source span merge first. A later replacement that maps
        // a character back onto original bytes already covered by trailing
        // runs coalesces with those runs instead of clamping the character to
        // an empty source span, so a key span still maps to the union of the
        // original intervals that produced it.
        let line_end = line.end as u64;
        let mut original_cursor = line.start as u64;
        for mapped in &chars {
            let key_start = key.len();
            key.push(mapped.ch);
            let key_end = key.len();
            if key_end == key_start {
                continue;
            }
            let norm_start = buffer_offset + key_start as u64;
            let norm_end = buffer_offset + key_end as u64;
            let raw_start = mapped.start.min(mapped.end) as u64;
            let raw_end = mapped.start.max(mapped.end) as u64;

            if let Some(last) = builders.last_mut() {
                let same_span = last.orig_start == raw_start && last.orig_end == raw_end;
                if last.norm_end == norm_start && same_span {
                    last.norm_end = norm_end;
                    continue;
                }
            }
            if raw_start < original_cursor && !builders.is_empty() {
                if let Some(last) = builders.last_mut() {
                    last.norm_end = norm_end;
                    last.orig_start = last.orig_start.min(raw_start).min(line_end);
                    last.orig_end = last.orig_end.max(raw_end).min(line_end);
                    original_cursor = last.orig_end;
                }
                while builders.len() >= 2 {
                    let last_start = builders[builders.len() - 1].orig_start;
                    let previous_end = builders[builders.len() - 2].orig_end;
                    if previous_end <= last_start {
                        break;
                    }
                    let last = builders.pop().expect("checked length >= 2");
                    let previous = builders.last_mut().expect("checked length >= 1");
                    previous.norm_end = last.norm_end;
                    previous.orig_start = previous.orig_start.min(last.orig_start);
                    previous.orig_end = previous.orig_end.max(last.orig_end).min(line_end);
                }
                if let Some(last) = builders.last() {
                    original_cursor = last.orig_end;
                }
                continue;
            }
            let orig_start = raw_start.max(original_cursor).min(line_end);
            let orig_end = raw_end.max(orig_start).min(line_end);
            if let Some(last) = builders.last_mut() {
                if last.norm_end == norm_start
                    && last.orig_start == orig_start
                    && last.orig_end == orig_end
                {
                    last.norm_end = norm_end;
                    continue;
                }
            }
            original_cursor = orig_end;
            builders.push(RunBuilder {
                norm_start,
                norm_end,
                orig_start,
                orig_end,
            });
        }

        let normalized = ByteSpan::new(buffer_offset, buffer_offset + key.len() as u64);
        let runs: Vec<KeyRun> = builders
            .into_iter()
            .map(|builder| KeyRun {
                normalized: ByteSpan::new(builder.norm_start, builder.norm_end),
                original: ByteSpan::new(builder.orig_start, builder.orig_end),
            })
            .collect();
        mappings.push(LineMapping {
            line: index as u64 + 1,
            original: ByteSpan::new(line.start as u64, line.end as u64),
            normalized,
            runs,
        });
        keys.push(key);

        buffer_offset = buffer_offset.saturating_add(normalized.len());
        if index + 1 < line_count {
            buffer_offset = buffer_offset.saturating_add(1);
        }
    }

    Ok(NormalizedSide { keys, mappings })
}

/// Builder for one merged normalized-to-original run.
struct RunBuilder {
    norm_start: u64,
    norm_end: u64,
    orig_start: u64,
    orig_end: u64,
}

/// Apply one regex replacement to a mapped character sequence.
///
/// Returns `Err(TextFailure::LimitExceeded)` when the replacement output of
/// one step exceeds `limits.decode_item_bytes` in UTF-8 bytes (AUD-020): a
/// rule chain can amplify a line without bound otherwise, so the budget is
/// re-checked after every step and the chain stops at the first overflow.
#[allow(clippy::too_many_arguments)]
fn apply_replacement(
    chars: Vec<MChar>,
    regex: &Regex,
    replacement: &str,
    line_start: usize,
    line_index: usize,
    side: Side,
    line: &RawLine,
    limits: &Limits,
) -> Result<Vec<MChar>, TextFailure> {
    let mut text = String::new();
    let mut starts: Vec<usize> = Vec::with_capacity(chars.len() + 1);
    for mapped in &chars {
        starts.push(text.len());
        text.push(mapped.ch);
    }
    starts.push(text.len());

    let total = chars.len();
    let mut output: Vec<MChar> = Vec::with_capacity(total);
    let mut cursor = 0usize;

    for captures in regex.captures_iter(&text) {
        let Some(matched) = captures.get(0) else {
            continue;
        };
        let match_start = matched.start();
        let match_end = matched.end();

        while cursor < total && starts[cursor + 1] <= match_start {
            output.push(chars[cursor]);
            cursor += 1;
        }

        let first_matched = cursor;
        while cursor < total && starts[cursor] < match_end {
            cursor += 1;
        }
        let last_matched = cursor;

        let (orig_start, orig_end) = if first_matched < last_matched {
            let mut start = usize::MAX;
            let mut end = 0usize;
            for mapped in &chars[first_matched..last_matched] {
                if mapped.start < start {
                    start = mapped.start;
                }
                if mapped.end > end {
                    end = mapped.end;
                }
            }
            if start == usize::MAX {
                (line_start, line_start)
            } else {
                (start.min(end), end)
            }
        } else {
            let previous = output.last().copied();
            let next = chars.get(first_matched).copied();
            match (previous, next) {
                (Some(prev), Some(next)) => {
                    if prev.end > next.start || prev.start < prev.end || next.start < next.end {
                        (prev.start.min(next.start), prev.end.max(next.end))
                    } else {
                        let anchor = next.start.max(prev.end);
                        (anchor, anchor)
                    }
                }
                (Some(prev), None) => {
                    if prev.start < prev.end {
                        (prev.start, prev.end)
                    } else {
                        (prev.end, prev.end)
                    }
                }
                (None, Some(next)) => {
                    if next.start < next.end {
                        (next.start, next.end)
                    } else {
                        (next.start, next.start)
                    }
                }
                (None, None) => (line_start, line_start),
            }
        };

        let mut expanded = String::new();
        captures.expand(replacement, &mut expanded);
        for ch in expanded.chars() {
            output.push(MChar {
                ch,
                start: orig_start,
                end: orig_end,
            });
        }
    }

    while cursor < total {
        output.push(chars[cursor]);
        cursor += 1;
    }

    // AUD-020: verify the post-step length against the decode budget before
    // the next rule in the chain can amplify it further. The budget is in
    // UTF-8 bytes, so multi-byte characters are counted by their encoded
    // length rather than their character count.
    let output_bytes: u64 = output
        .iter()
        .map(|mapped| mapped.ch.len_utf8() as u64)
        .sum();
    if output_bytes > limits.decode_item_bytes {
        return Err(TextFailure::LimitExceeded {
            kind: LimitKind::DecodeItemBytes,
            side: Some(side),
            span: Some(ByteSpan::new(line.start as u64, line.end as u64)),
            message: format!(
                "{} line {} expands to {} bytes during replacement, exceeding decode_item_bytes budget {}",
                side.as_str(),
                line_index + 1,
                output_bytes,
                limits.decode_item_bytes
            ),
        });
    }

    Ok(output)
}

/// Whether a character counts as rule whitespace (ASCII space or TAB).
fn is_rule_whitespace(ch: char) -> bool {
    matches!(ch, ' ' | '\t')
}

/// Apply the whitespace rules of `rules` to a mapped character sequence.
fn apply_whitespace_rules(chars: Vec<MChar>, rules: &TextRules) -> Vec<MChar> {
    if rules.ignore_all_whitespace {
        return chars
            .into_iter()
            .filter(|mapped| !is_rule_whitespace(mapped.ch))
            .collect();
    }

    let len = chars.len();
    let (lead_end, core_start, core_end) = match chars
        .iter()
        .position(|mapped| !is_rule_whitespace(mapped.ch))
    {
        None => (len, len, len),
        Some(first) => {
            let last = chars
                .iter()
                .rposition(|mapped| !is_rule_whitespace(mapped.ch))
                .unwrap_or(first);
            (first, first, last + 1)
        }
    };

    let mut output = Vec::with_capacity(len);
    if !rules.ignore_leading_whitespace {
        output.extend_from_slice(&chars[..lead_end]);
    }
    if core_start < core_end {
        if rules.ignore_embedded_whitespace {
            let mut index = core_start;
            while index < core_end {
                let mapped = chars[index];
                if is_rule_whitespace(mapped.ch) {
                    let mut start = mapped.start;
                    let mut end = mapped.end;
                    let mut next = index + 1;
                    while next < core_end && is_rule_whitespace(chars[next].ch) {
                        start = start.min(chars[next].start);
                        end = end.max(chars[next].end);
                        next += 1;
                    }
                    output.push(MChar {
                        ch: ' ',
                        start,
                        end,
                    });
                    index = next;
                } else {
                    output.push(mapped);
                    index += 1;
                }
            }
        } else {
            output.extend_from_slice(&chars[core_start..core_end]);
        }
    }
    if !rules.ignore_trailing_whitespace {
        output.extend_from_slice(&chars[core_end..]);
    }
    output
}

/// Build change records from aligned hunks in hunk order.
///
/// Cancellation is polled periodically inside the per-line loop of a
/// `HunkKind::Same` hunk (AUD-019/AUD-016), so a rule-ignored difference
/// inside a large aligned region stays responsive to caller cancellation.
#[allow(clippy::too_many_arguments)]
fn build_changes(
    hunks: &[ca_diff::Hunk],
    left_input: &[u8],
    right_input: &[u8],
    left_lines: &[RawLine],
    right_lines: &[RawLine],
    left_mapping: &[LineMapping],
    right_mapping: &[LineMapping],
    cancel: &dyn Cancel,
) -> Result<Vec<Change>, TextFailure> {
    let mut changes = Vec::new();
    for hunk in hunks {
        let left_empty = hunk.left.is_empty();
        let right_empty = hunk.right.is_empty();
        if left_empty && right_empty {
            continue;
        }

        if hunk.kind == HunkKind::Same && !left_empty && !right_empty {
            collect_same_hunk_changes(
                &mut changes,
                left_input,
                right_input,
                left_lines,
                right_lines,
                left_mapping,
                right_mapping,
                hunk.left.start,
                hunk.left.end,
                hunk.right.start,
                hunk.right.end,
                cancel,
            )?;
            continue;
        }

        let kind = match (left_empty, right_empty) {
            (false, false) => ChangeKind::Changed,
            (false, true) => ChangeKind::LeftOnly,
            (true, false) => ChangeKind::RightOnly,
            (true, true) => continue,
        };
        let left = if left_empty {
            None
        } else {
            location_for(left_lines, left_mapping, hunk.left.start, hunk.left.end)
        };
        let right = if right_empty {
            None
        } else {
            location_for(right_lines, right_mapping, hunk.right.start, hunk.right.end)
        };
        changes.push(Change::plain(kind, Importance::Major, left, right));
    }
    Ok(changes)
}

/// Collect the rule-ignored (Minor) changes of one aligned `HunkKind::Same`
/// hunk line by line (AUD-023).
///
/// A `Same` hunk means the normalized keys align one-to-one while at least
/// one raw line differs (the difference is explained by the enabled rules).
/// Instead of one giant change covering the whole hunk, aligned pairs whose
/// raw bytes are identical are skipped, and each contiguous run of raw-different
/// pairs becomes exactly one `Importance::Minor` change located at the run's
/// first and last line. A 1,000-line input where only line 500 differs in
/// case therefore reports `line: Some(500)` with line 500's exact byte span,
/// not a hunk-wide span. Cancellation is polled every [`CANCEL_POLL_LINES`]
/// aligned pairs (AUD-019).
#[allow(clippy::too_many_arguments)]
fn collect_same_hunk_changes(
    changes: &mut Vec<Change>,
    left_input: &[u8],
    right_input: &[u8],
    left_lines: &[RawLine],
    right_lines: &[RawLine],
    left_mapping: &[LineMapping],
    right_mapping: &[LineMapping],
    left_start: u32,
    left_end: u32,
    right_start: u32,
    right_end: u32,
    cancel: &dyn Cancel,
) -> Result<(), TextFailure> {
    let left_first = usize::try_from(left_start).unwrap_or(usize::MAX);
    let right_first = usize::try_from(right_start).unwrap_or(usize::MAX);
    // A Same hunk aligns its left and right line ranges one-to-one, so the
    // aligned pair count is the smaller side's line count. Both sides are
    // non-empty here (the caller checked), so the counts are at least one.
    let left_count = usize::try_from(left_end.saturating_sub(left_start)).unwrap_or(0);
    let right_count = usize::try_from(right_end.saturating_sub(right_start)).unwrap_or(0);
    let count = left_count.min(right_count);
    if count == 0 {
        return Ok(());
    }

    // Single pass: track the current contiguous run of raw-different pairs
    // and flush it as one Minor change when the run ends.
    let mut run_start: Option<usize> = None;
    for offset in 0..count {
        if offset % CANCEL_POLL_LINES == 0 && cancel.is_cancelled() {
            return Err(TextFailure::Cancelled);
        }
        let l = left_first + offset;
        let r = right_first + offset;
        let (Some(left_line), Some(right_line)) = (left_lines.get(l), right_lines.get(r)) else {
            break;
        };
        let left_raw = left_input
            .get(left_line.start..left_line.end)
            .unwrap_or_default();
        let right_raw = right_input
            .get(right_line.start..right_line.end)
            .unwrap_or_default();
        if left_raw == right_raw {
            if let Some(start) = run_start.take() {
                push_minor_run_change(
                    changes,
                    left_lines,
                    right_lines,
                    left_mapping,
                    right_mapping,
                    left_first,
                    right_first,
                    start,
                    offset - 1,
                );
            }
            continue;
        }
        if run_start.is_none() {
            run_start = Some(offset);
        }
    }
    if let Some(start) = run_start {
        push_minor_run_change(
            changes,
            left_lines,
            right_lines,
            left_mapping,
            right_mapping,
            left_first,
            right_first,
            start,
            count - 1,
        );
    }
    Ok(())
}

/// Push one Minor change covering lines `[first, last]` (inclusive, offsets
/// relative to the hunk's first aligned line) of a Same hunk.
#[allow(clippy::too_many_arguments)]
fn push_minor_run_change(
    changes: &mut Vec<Change>,
    left_lines: &[RawLine],
    right_lines: &[RawLine],
    left_mapping: &[LineMapping],
    right_mapping: &[LineMapping],
    left_first: usize,
    right_first: usize,
    run_first: usize,
    run_last: usize,
) {
    let l_start = (left_first + run_first) as u32;
    let l_end = (left_first + run_last + 1) as u32;
    let r_start = (right_first + run_first) as u32;
    let r_end = (right_first + run_last + 1) as u32;
    let left = location_for(left_lines, left_mapping, l_start, l_end);
    let right = location_for(right_lines, right_mapping, r_start, r_end);
    if let (Some(left), Some(right)) = (left, right) {
        changes.push(Change::plain(
            ChangeKind::Changed,
            Importance::Minor,
            Some(left),
            Some(right),
        ));
    }
}

/// Build the located span for a non-empty line range on one side.
fn location_for(
    lines: &[RawLine],
    mapping: &[LineMapping],
    start: u32,
    end: u32,
) -> Option<Location> {
    let first_index = usize::try_from(start).ok()?;
    let end_index = usize::try_from(end).ok()?;
    if first_index >= end_index {
        return None;
    }
    let first_line = lines.get(first_index)?;
    let last_line = lines.get(end_index.checked_sub(1)?)?;
    let first_map = mapping.get(first_index)?;
    let last_map = mapping.get(end_index.checked_sub(1)?)?;
    Some(Location {
        span: ByteSpan::new(first_line.start as u64, last_line.end as u64),
        line: Some(start as u64 + 1),
        normalized: Some(ByteSpan::new(
            first_map.normalized.start,
            last_map.normalized.end,
        )),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;

    #[test]
    fn chained_regex_and_zero_length_matches_keep_non_empty_source_spans() {
        let flag = AtomicBool::new(false);
        let chained = TextRules {
            replacements: vec![
                RegexReplacement {
                    pattern: "[a-z]".to_string(),
                    replacement: "ab".to_string(),
                },
                RegexReplacement {
                    pattern: "ba".to_string(),
                    replacement: "Z".to_string(),
                },
            ],
            ..TextRules::default()
        };
        let res =
            compare_text(b"ab", b"ab", &chained, &Limits::default(), &flag).expect("valid UTF-8");
        assert!(res.equivalent);
        let line = &res.left_mapping[0];
        assert_eq!(line.normalized, ByteSpan::new(0, 3));
        assert!(
            line.runs
                .iter()
                .all(|run| run.original.start < run.original.end),
            "runs on a non-empty body must not collapse to empty spans: {:?}",
            line.runs
        );
        assert_eq!(
            map_normalized_span(&res.left_mapping, ByteSpan::new(1, 2)),
            Some(ByteSpan::new(0, 2)),
            "the cross-boundary replacement maps back to its full source union"
        );
        for offset in 0..3u64 {
            let mapped = map_normalized_span(&res.left_mapping, ByteSpan::new(offset, offset + 1))
                .expect("every normalized character maps back");
            assert!(
                mapped.start < mapped.end && mapped.end <= 2,
                "offset {offset} mapped to {mapped:?}"
            );
        }

        let zero_length = TextRules {
            replacements: vec![RegexReplacement {
                pattern: "q*".to_string(),
                replacement: "Z".to_string(),
            }],
            ..TextRules::default()
        };
        let res = compare_text(b"ab", b"ab", &zero_length, &Limits::default(), &flag)
            .expect("valid UTF-8");
        assert!(res.equivalent);
        let line = &res.left_mapping[0];
        assert_eq!(line.normalized, ByteSpan::new(0, 5));
        for run in &line.runs {
            assert!(
                run.original.start < run.original.end,
                "zero-length insertion must inherit a real source span: {run:?}"
            );
        }
        assert_eq!(
            map_normalized_span(&res.left_mapping, line.normalized),
            Some(ByteSpan::new(0, 2))
        );
    }

    #[test]
    fn replacement_budget_counts_utf8_bytes_not_characters() {
        let rules = TextRules {
            replacements: vec![RegexReplacement {
                pattern: "a".to_string(),
                replacement: "你好世界".to_string(),
            }],
            ..TextRules::default()
        };
        let limits = Limits {
            decode_item_bytes: 6,
            ..Limits::default()
        };
        let flag = AtomicBool::new(false);
        let err = compare_text(b"a\n", b"a\n", &rules, &limits, &flag)
            .expect_err("12-byte replacement exceeds a 6-byte budget");
        match err {
            TextFailure::LimitExceeded {
                kind,
                side,
                span,
                message,
            } => {
                assert_eq!(kind, LimitKind::DecodeItemBytes);
                assert_eq!(side, Some(Side::Left));
                assert_eq!(span, Some(ByteSpan::new(0, 2)));
                assert!(message.contains("12 bytes"), "{message}");
            }
            other => panic!("expected LimitExceeded, got {other:?}"),
        }
    }

    fn utf16le_bom(text: &str) -> Vec<u8> {
        let mut bytes = vec![0xFF, 0xFE];
        for unit in text.encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        bytes
    }

    fn utf16be_bom(text: &str) -> Vec<u8> {
        let mut bytes = vec![0xFE, 0xFF];
        for unit in text.encode_utf16() {
            bytes.extend_from_slice(&unit.to_be_bytes());
        }
        bytes
    }

    fn assert_mapping_spans_within(mapping: &[LineMapping], input_len: usize) {
        for line in mapping {
            assert!(line.original.start <= line.original.end);
            assert!(line.original.end as usize <= input_len);
            for run in &line.runs {
                assert!(run.original.start <= run.original.end);
                assert!(run.original.end as usize <= input_len);
            }
        }
    }

    fn assert_change_spans_within(changes: &[Change], left_len: usize, right_len: usize) {
        for change in changes {
            if let Some(location) = change.left.as_ref() {
                assert!(location.span.start <= location.span.end);
                assert!(location.span.end as usize <= left_len);
            }
            if let Some(location) = change.right.as_ref() {
                assert!(location.span.start <= location.span.end);
                assert!(location.span.end as usize <= right_len);
            }
        }
    }

    #[test]
    fn utf16le_bom_matches_utf8_and_detects_changes() {
        let flag = AtomicBool::new(false);
        let text = "alpha\nbeta\ngamma\n";
        let utf8 = text.as_bytes();
        let utf16 = utf16le_bom(text);

        let res = compare_text(
            &utf16,
            utf8,
            &TextRules::default(),
            &Limits::default(),
            &flag,
        )
        .expect("valid UTF-16LE");
        assert!(res.equivalent);
        assert!(res.changes.iter().all(|c| c.importance == Importance::Minor));
        assert_change_spans_within(&res.changes, utf16.len(), utf8.len());
        assert_mapping_spans_within(&res.left_mapping, utf16.len());
        assert_mapping_spans_within(&res.right_mapping, utf8.len());

        let edited_utf16 = utf16le_bom("alpha\nBETA\ngamma\n");
        let edited = compare_text(
            &utf16,
            &edited_utf16,
            &TextRules::default(),
            &Limits::default(),
            &flag,
        )
        .expect("valid UTF-16LE");
        assert!(!edited.equivalent);
        assert!(edited
            .changes
            .iter()
            .any(|change| change.importance == Importance::Major));
        assert_change_spans_within(&edited.changes, utf16.len(), edited_utf16.len());
        assert_mapping_spans_within(&edited.left_mapping, utf16.len());
        assert_mapping_spans_within(&edited.right_mapping, edited_utf16.len());

        let fast = compare_text_for_engine(
            &utf16,
            &utf16,
            &TextRules::default(),
            &Limits::default(),
            &flag,
        )
        .expect("valid UTF-16LE");
        assert!(fast.equivalent);
        assert!(fast.changes.is_empty());
    }

    #[test]
    fn utf16be_bom_matches_utf8() {
        let flag = AtomicBool::new(false);
        let text = "one\r\ntwo\nthree";
        let utf8 = text.as_bytes();
        let utf16 = utf16be_bom(text);

        let res = compare_text(
            &utf16,
            utf8,
            &TextRules::default(),
            &Limits::default(),
            &flag,
        )
        .expect("valid UTF-16BE");
        assert!(res.equivalent);
        assert!(res.changes.iter().all(|c| c.importance == Importance::Minor));
        assert_change_spans_within(&res.changes, utf16.len(), utf8.len());
        assert_mapping_spans_within(&res.left_mapping, utf16.len());
        assert_mapping_spans_within(&res.right_mapping, utf8.len());
    }

    #[test]
    fn gb18030_matches_utf8_and_detects_changes() {
        let flag = AtomicBool::new(false);
        let text = "第一行\n第二行\n第三行\n";
        let (gbk, _, _) = encoding_rs::GB18030.encode(text);
        let utf8 = text.as_bytes();

        let res = compare_text(
            gbk.as_ref(),
            utf8,
            &TextRules::default(),
            &Limits::default(),
            &flag,
        )
        .expect("valid GB18030");
        assert!(res.equivalent);
        assert!(res.changes.iter().all(|c| c.importance == Importance::Minor));
        assert_change_spans_within(&res.changes, gbk.len(), utf8.len());
        assert_mapping_spans_within(&res.left_mapping, gbk.len());
        assert_mapping_spans_within(&res.right_mapping, utf8.len());

        let (edited_gbk, _, _) = encoding_rs::GB18030.encode("第一行\n第二行改\n第三行\n");
        let edited = compare_text(
            gbk.as_ref(),
            edited_gbk.as_ref(),
            &TextRules::default(),
            &Limits::default(),
            &flag,
        )
        .expect("valid GB18030");
        assert!(!edited.equivalent);
        assert!(edited
            .changes
            .iter()
            .any(|change| change.importance == Importance::Major));
        assert_change_spans_within(&edited.changes, gbk.len(), edited_gbk.len());
        assert_mapping_spans_within(&edited.left_mapping, gbk.len());
        assert_mapping_spans_within(&edited.right_mapping, edited_gbk.len());
    }

    #[test]
    fn invalid_bytes_still_return_decode_error() {
        let flag = AtomicBool::new(false);
        let err = compare_text(
            b"ok\n\xFF",
            b"ok\n",
            &TextRules::default(),
            &Limits::default(),
            &flag,
        )
        .expect_err("invalid byte must fail decoding");
        match err {
            TextFailure::DecodeError { side, span, .. } => {
                assert_eq!(side, Side::Left);
                assert!(span.start <= span.end);
                assert!(span.end as usize <= 4);
            }
            other => panic!("expected DecodeError, got {other:?}"),
        }
    }

    #[test]
    fn empty_utf16_bom_and_empty_inputs_are_equivalent() {
        let flag = AtomicBool::new(false);
        let le = utf16le_bom("");
        let be = utf16be_bom("");
        for bom in [&le, &be] {
            let res = compare_text(
                bom,
                b"",
                &TextRules::default(),
                &Limits::default(),
                &flag,
            )
            .expect("valid BOM-only UTF-16");
            assert!(res.equivalent);
            assert!(res.changes.is_empty());
            assert!(res.left_mapping.is_empty());
            assert!(res.right_mapping.is_empty());
        }
        let fast = compare_text_for_engine(
            &le,
            &le,
            &TextRules::default(),
            &Limits::default(),
            &flag,
        )
        .expect("valid BOM-only UTF-16");
        assert!(fast.equivalent);
        assert!(fast.changes.is_empty());
    }

    #[test]
    fn gb18030_single_e4_b8_char_followed_by_ascii_decodes_cleanly() {
        let flag = AtomicBool::new(false);
        let gbk = b"\xE4\xB8abc\n";
        let expected = "涓abc\n".as_bytes();
        let res = compare_text(
            gbk,
            expected,
            &TextRules::default(),
            &Limits::default(),
            &flag,
        )
        .expect("GB18030 E4 B8 followed by ASCII must decode cleanly");
        assert!(res.equivalent);
        assert!(res.changes.iter().all(|c| c.importance == Importance::Minor));
        assert_mapping_spans_within(&res.left_mapping, gbk.len());
        assert_mapping_spans_within(&res.right_mapping, expected.len());
        assert_change_spans_within(&res.changes, gbk.len(), expected.len());
    }

    #[test]
    fn non_ff_invalid_and_binary_bytes_fail_closed() {
        let flag = AtomicBool::new(false);
        let samples: [&[u8]; 4] = [
            b"\xa1\x40".as_slice(),
            b"\xc3\x28".as_slice(),
            b"\x81\x40\x00\x02".as_slice(),
            b"\xe4\xb8\x01".as_slice(),
        ];
        for sample in samples {
            let err = compare_text(
                sample,
                b"ok\n",
                &TextRules::default(),
                &Limits::default(),
                &flag,
            )
            .expect_err("non-text or invalid GB18030 input must be rejected");
            assert!(matches!(
                err,
                TextFailure::DecodeError {
                    side: Side::Left,
                    ..
                }
            ));
        }
    }

    #[test]
    fn gb18030_pinyin_latin_hangul_and_ext_b_decode_and_match_utf8() {
        for text in ["pīnyīn\n", "café\n", "한글\n", "𠀀\n"] {
            let flag = AtomicBool::new(false);
            let (encoded, _, had_errors) = encoding_rs::GB18030.encode(text);
            assert!(!had_errors, "sample must be representable in GB18030");
            let res = compare_text(
                &encoded,
                text.as_bytes(),
                &TextRules::default(),
                &Limits::default(),
                &flag,
            )
            .expect("valid GB18030 text must decode");
            assert!(res.equivalent, "decoded GB18030 must match UTF-8 source");
        }
    }

    #[test]
    fn fast_path_enforces_decode_budget_and_cancel_for_transcoded_inputs() {
        let flag = AtomicBool::new(false);
        let tight = Limits {
            decode_item_bytes: 8,
            ..Limits::default()
        };

        let utf16_long = utf16le_bom("123456789\n");
        let err = compare_text_for_engine(
            &utf16_long,
            &utf16_long,
            &TextRules::default(),
            &tight,
            &flag,
        )
        .expect_err("UTF-16 line must exceed decode_item_bytes");
        assert!(matches!(
            err,
            TextFailure::LimitExceeded {
                kind: LimitKind::DecodeItemBytes,
                side: Some(Side::Left),
                ..
            }
        ));

        let (gbk_long, _, _) = encoding_rs::GB18030.encode("第一行非常长的内容\n");
        let gbk_long = gbk_long.into_owned();
        let err = compare_text_for_engine(
            &gbk_long,
            &gbk_long,
            &TextRules::default(),
            &tight,
            &flag,
        )
        .expect_err("GB18030 line must exceed decode_item_bytes");
        assert!(matches!(
            err,
            TextFailure::LimitExceeded {
                kind: LimitKind::DecodeItemBytes,
                side: Some(Side::Left),
                ..
            }
        ));

        let cancelled = AtomicBool::new(true);
        let utf16_short = utf16le_bom("ok\n");
        let err = compare_text_for_engine(
            &utf16_short,
            &utf16_short,
            &TextRules::default(),
            &Limits::default(),
            &cancelled,
        )
        .expect_err("UTF-16 input must honor pre-set cancellation");
        assert!(matches!(err, TextFailure::Cancelled));

        let (gbk_short, _, _) = encoding_rs::GB18030.encode("第一行\n");
        let gbk_short = gbk_short.into_owned();
        let err = compare_text_for_engine(
            &gbk_short,
            &gbk_short,
            &TextRules::default(),
            &Limits::default(),
            &cancelled,
        )
        .expect_err("GB18030 input must honor pre-set cancellation");
        assert!(matches!(err, TextFailure::Cancelled));

        struct PollCancel {
            polls: std::sync::atomic::AtomicUsize,
        }
        impl Cancel for PollCancel {
            fn is_cancelled(&self) -> bool {
                self.polls
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                    + 1
                    >= 4
            }
        }
        let poll_cancel = PollCancel {
            polls: std::sync::atomic::AtomicUsize::new(0),
        };
        let utf16_many = utf16le_bom(&"x\n".repeat(300));
        let err = compare_text_for_engine(
            &utf16_many,
            &utf16_many,
            &TextRules::default(),
            &Limits::default(),
            &poll_cancel,
        )
        .expect_err("cancellation must be polled mid-loop");
        assert!(matches!(err, TextFailure::Cancelled));
        assert!(
            poll_cancel
                .polls
                .load(std::sync::atomic::Ordering::SeqCst)
                >= 4
        );
    }
}
