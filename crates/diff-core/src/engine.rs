//! Comparison orchestration: request validation, limits, cancellation, stale
//! detection and mode dispatch.
//!
//! `compare_pair` is the single entry point shared by single-file and (later)
//! directory callers. It first establishes the cheap preconditions (valid
//! request, caller cancellation, read budget, revision drift), then runs the
//! requested layers. Every terminal path produces a result that passes
//! [`CompareResult::validate`].

use crate::bytes::{self, ByteFailure};
use crate::model::*;
use crate::text::{self, TextFailure};
use crate::Cancel;
use std::time::{Duration, Instant};

/// Wraps the caller's cancellation flag with the wall-clock budget so long
/// scans inside the engines stop once `time_ms` is spent.
///
/// The deadline is stored as `Option<Instant>` because a large `time_ms`
/// budget can overflow the platform's `Instant` arithmetic (`checked_add`
/// returns `None`). A missing deadline means "no wall-clock limit", which
/// is the only safe interpretation when the budget itself cannot be
/// represented as a point in time.
struct DeadlineCancel<'a> {
    inner: &'a dyn Cancel,
    deadline: Option<Instant>,
}

impl<'a> DeadlineCancel<'a> {
    fn new(inner: &'a dyn Cancel, budget_ms: u64) -> Self {
        Self {
            inner,
            deadline: Instant::now().checked_add(Duration::from_millis(budget_ms)),
        }
    }

    fn deadline_passed(&self) -> bool {
        self.deadline.is_some_and(|d| Instant::now() >= d)
    }
}

impl Cancel for DeadlineCancel<'_> {
    fn is_cancelled(&self) -> bool {
        self.inner.is_cancelled() || self.deadline_passed()
    }
}

/// In-memory inputs for one comparison.
#[derive(Debug, Clone, Copy)]
pub struct CompareInputs<'a> {
    /// Left (baseline) bytes.
    pub left: &'a [u8],
    /// Right (candidate) bytes.
    pub right: &'a [u8],
}

/// Compare one pair of inputs according to `request`.
///
/// The function never writes anywhere. It never reports `same`/`equivalent`
/// from metadata alone, and never reports a conclusion for a layer whose
/// declared scope was not fully checked.
pub fn compare_pair(
    request: &CompareRequest,
    inputs: CompareInputs<'_>,
    cancel: &dyn Cancel,
) -> CompareResult {
    let left_len = inputs.left.len() as u64;
    let right_len = inputs.right.len() as u64;

    if let Err(detail) = request.validate() {
        return simple_result(
            request,
            inputs.left.len(),
            inputs.right.len(),
            RunState::Failed,
            vec![CompareError::new(ErrorCode::InvalidRequest, detail)],
            GapReason::InvalidRequest,
        );
    }

    if cancel.is_cancelled() {
        return simple_result(
            request,
            inputs.left.len(),
            inputs.right.len(),
            RunState::Cancelled,
            Vec::new(),
            GapReason::Cancelled,
        );
    }

    // A zero wall-clock budget allows no work in any mode, including Quick.
    if request.limits.time_ms == 0 {
        let err = CompareError {
            code: ErrorCode::LimitExceeded,
            message: "time_ms budget is zero".to_string(),
            side: None,
            span: None,
            limit: Some(LimitKind::Time),
        };
        return simple_result(
            request,
            inputs.left.len(),
            inputs.right.len(),
            RunState::Failed,
            vec![err],
            GapReason::LimitExceeded,
        );
    }

    if request.mode == CompareMode::Quick {
        return quick_result(request, left_len, right_len);
    }

    // Per-side read budget. A caller that preflights an oversized input
    // without loading it supplies an empty slice; only then is the declared
    // metadata size used as the observed length, so standalone callers with
    // real bytes keep stale-revision precedence over budget rejection.
    for (side, len, declared) in [
        (Side::Left, left_len, request.left.size_bytes),
        (Side::Right, right_len, request.right.size_bytes),
    ] {
        let observed = if len == 0 { declared.unwrap_or(0) } else { len };
        if observed > request.limits.read_bytes {
            let err = CompareError {
                code: ErrorCode::LimitExceeded,
                message: format!(
                    "{} input length {} exceeds read_bytes budget {}",
                    side.as_str(),
                    observed,
                    request.limits.read_bytes
                ),
                side: Some(side),
                span: None,
                limit: Some(LimitKind::ReadBytes),
            };
            return simple_result(
                request,
                inputs.left.len(),
                inputs.right.len(),
                RunState::Failed,
                vec![err],
                GapReason::LimitExceeded,
            );
        }
    }

    // Resolve content revisions and check declared drift guards.
    let effective_cancel = DeadlineCancel::new(cancel, request.limits.time_ms);
    let left_resolved = match read_source(request, Side::Left, inputs.left, &effective_cancel) {
        Some(resolved) => resolved,
        None => return cancelled_or_timeout(request, inputs, cancel, &effective_cancel),
    };
    let right_resolved = match read_source(request, Side::Right, inputs.right, &effective_cancel) {
        Some(resolved) => resolved,
        None => return cancelled_or_timeout(request, inputs, cancel, &effective_cancel),
    };
    let mut stale_error: Option<CompareError> = None;
    for (side, declared, resolved) in [
        (Side::Left, &request.left, &left_resolved),
        (Side::Right, &request.right, &right_resolved),
    ] {
        if let Some(expected) = &declared.expected_revision {
            if resolved.revision.as_ref() != Some(expected) {
                stale_error = Some(CompareError {
                    code: ErrorCode::StaleRevision,
                    message: format!(
                        "{} content revision does not match the declared revision",
                        side.as_str()
                    ),
                    side: Some(side),
                    span: None,
                    limit: None,
                });
                break;
            }
        }
        if let Some(expected_size) = declared.size_bytes {
            if resolved.size_bytes != Some(expected_size) {
                stale_error = Some(CompareError {
                    code: ErrorCode::StaleRevision,
                    message: format!(
                        "{} input size {} does not match the declared size {}",
                        side.as_str(),
                        resolved.size_bytes.unwrap_or(0),
                        expected_size
                    ),
                    side: Some(side),
                    span: None,
                    limit: None,
                });
                break;
            }
        }
    }
    if let Some(err) = stale_error {
        return stale_result(request, inputs, left_resolved, right_resolved, err);
    }
    if effective_cancel.deadline_passed() {
        return timeout_result(request, inputs);
    }

    // Byte layer: fresh exact verification.
    let bytes_verdict =
        match bytes::verify_exact_cancellable(inputs.left, inputs.right, &effective_cancel) {
            Ok(verdict) => verdict,
            Err(ByteFailure::Cancelled) => {
                return cancelled_or_timeout(request, inputs, cancel, &effective_cancel);
            }
        };
    let bytes_layer = LayerResult {
        verdict: bytes_verdict,
        basis: Basis::Bytewise,
        coverage: CoverageState::Complete,
    };
    let bytes_differ = bytes_verdict == BytesVerdict::Different;

    match request.mode {
        CompareMode::Exact => run_exact(
            request,
            inputs,
            cancel,
            &effective_cancel,
            left_resolved,
            right_resolved,
            bytes_layer,
            bytes_differ,
        ),
        CompareMode::Semantic => {
            let mut result = run_semantic(
                request,
                inputs,
                cancel,
                &effective_cancel,
                left_resolved,
                right_resolved,
                bytes_layer,
                bytes_differ,
            );
            result.semantic_adapter_invoked = true;
            result
        }
        CompareMode::Quick => unreachable!("quick handled above"),
    }
}

#[allow(clippy::too_many_arguments)]
fn run_exact(
    request: &CompareRequest,
    inputs: CompareInputs<'_>,
    user_cancel: &dyn Cancel,
    effective_cancel: &DeadlineCancel<'_>,
    left_resolved: ResolvedSource,
    right_resolved: ResolvedSource,
    bytes_layer: BytesLayer,
    bytes_differ: bool,
) -> CompareResult {
    let mut changes = Vec::new();
    let mut truncated = false;
    let mut total_changes = None;
    if request.options.include_changes {
        if bytes_differ {
            match bytes::compare_bytes(inputs.left, inputs.right, effective_cancel) {
                Ok(cmp) => {
                    let (kept, cut, total) = truncate_changes(cmp.changes, &request.limits);
                    changes = kept;
                    truncated = cut;
                    total_changes = Some(total);
                }
                Err(ByteFailure::Cancelled) => {
                    return cancelled_or_timeout(request, inputs, user_cancel, effective_cancel);
                }
            }
        } else {
            total_changes = Some(0);
        }
    }
    let ll = inputs.left.len() as u64;
    let rr = inputs.right.len() as u64;
    let coverage = Coverage {
        state: CoverageState::Complete,
        bytes: CoverageState::Complete,
        semantic: CoverageState::None,
        checked_left: full_span(ll),
        checked_right: full_span(rr),
        unchecked_left: Vec::new(),
        unchecked_right: Vec::new(),
        reason: None,
    };
    let semantic_layer = LayerResult {
        verdict: SemanticVerdict::Unknown,
        basis: Basis::None,
        coverage: CoverageState::None,
    };
    assemble(
        request,
        left_resolved,
        right_resolved,
        RunState::Completed,
        None,
        bytes_layer,
        semantic_layer,
        coverage,
        changes,
        total_changes,
        truncated,
        None,
        Vec::new(),
        None,
        Vec::new(),
    )
}

/// Adapter-neutral failure of the semantic layer.
enum SemanticFailure {
    Cancelled,
    InvalidRule {
        message: String,
    },
    DecodeError {
        side: Side,
        span: ByteSpan,
        message: String,
    },
    LimitExceeded {
        kind: Option<LimitKind>,
        side: Option<Side>,
        span: Option<ByteSpan>,
        message: String,
    },
    AmbiguousKey {
        message: String,
    },
}

impl From<TextFailure> for SemanticFailure {
    fn from(failure: TextFailure) -> Self {
        match failure {
            TextFailure::Cancelled => Self::Cancelled,
            TextFailure::InvalidRule { message } => Self::InvalidRule { message },
            TextFailure::DecodeError {
                side,
                span,
                message,
            } => Self::DecodeError {
                side,
                span,
                message,
            },
            TextFailure::LimitExceeded {
                kind,
                side,
                span,
                message,
            } => Self::LimitExceeded {
                kind: Some(kind),
                side,
                span,
                message,
            },
        }
    }
}

impl From<crate::csv::CsvFailure> for SemanticFailure {
    fn from(failure: crate::csv::CsvFailure) -> Self {
        match failure {
            crate::csv::CsvFailure::Cancelled => Self::Cancelled,
            crate::csv::CsvFailure::InvalidRule { message } => Self::InvalidRule { message },
            crate::csv::CsvFailure::DecodeError {
                side,
                span,
                message,
            } => Self::DecodeError {
                side,
                span,
                message,
            },
            crate::csv::CsvFailure::LimitExceeded {
                kind,
                side,
                span,
                message,
            } => Self::LimitExceeded {
                kind,
                side,
                span,
                message,
            },
            crate::csv::CsvFailure::AmbiguousKey { message } => Self::AmbiguousKey { message },
        }
    }
}

struct SemanticProduct {
    equivalent: bool,
    changes: Vec<Change>,
    type_fallbacks: Vec<TypeFallback>,
}

/// Strictly decode one side for the compound CSV adapter, reporting the exact
/// invalid byte range.
fn decode_compound_utf8(side: Side, bytes: &[u8]) -> Result<&str, SemanticFailure> {
    match std::str::from_utf8(bytes) {
        Ok(text) => Ok(text),
        Err(error) => {
            let valid = error.valid_up_to().min(bytes.len());
            let error_len = error
                .error_len()
                .unwrap_or_else(|| bytes.len().saturating_sub(valid));
            let end = valid.saturating_add(error_len.max(1)).min(bytes.len());
            Err(SemanticFailure::DecodeError {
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

/// Byte spans of each RFC 4180-style CSV record in `text`, header first.
/// Quoted fields may span physical lines; each span excludes the record's
/// line terminator and is bounded by `text.len()`.
fn csv_record_spans(text: &str) -> Vec<ByteSpan> {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut spans = Vec::new();
    let mut record_start = 0usize;
    let mut index = 0usize;
    let mut in_quotes = false;
    let mut field_start = true;
    while index < len {
        let byte = bytes[index];
        if in_quotes {
            if byte == b'"' {
                if bytes.get(index + 1) == Some(&b'"') {
                    index += 2;
                    continue;
                }
                in_quotes = false;
            }
            index += 1;
            field_start = false;
            continue;
        }
        match byte {
            b'"' if field_start => {
                in_quotes = true;
                field_start = false;
                index += 1;
            }
            b',' => {
                field_start = true;
                index += 1;
            }
            b'\n' => {
                let mut end = index;
                if end > record_start && bytes[end - 1] == b'\r' {
                    end -= 1;
                }
                spans.push(ByteSpan::new(record_start as u64, end as u64));
                record_start = index + 1;
                field_start = true;
                index += 1;
            }
            _ => {
                field_start = false;
                index += 1;
            }
        }
    }
    if record_start < len {
        let mut end = len;
        if end > record_start && bytes[end - 1] == b'\r' {
            end -= 1;
        }
        spans.push(ByteSpan::new(record_start as u64, end as u64));
    }
    spans
}

/// Location of the 0-based `data_row` (header excluded) in `bytes`, bounded by
/// `bytes.len()` and carrying its 1-based physical starting line.
fn compound_row_location(
    bytes: &[u8],
    record_spans: &[ByteSpan],
    data_row: usize,
) -> Option<Location> {
    if data_row == usize::MAX {
        return None;
    }
    let span = *record_spans.get(data_row.saturating_add(1))?;
    let len = bytes.len() as u64;
    let start = span.start.min(len);
    let end = span.end.min(len).max(start);
    let line = 1 + bytes[..start as usize]
        .iter()
        .filter(|&&byte| byte == b'\n')
        .count() as u64;
    Some(Location {
        span: ByteSpan::new(start, end),
        line: Some(line),
        normalized: None,
    })
}

/// Convert a successful compound CSV report into the engine's semantic
/// product.
fn compound_report_product(
    inputs: CompareInputs<'_>,
    left_text: &str,
    right_text: &str,
    report: crate::compound_csv::CompoundCsvReport,
) -> SemanticProduct {
    let left_spans = csv_record_spans(left_text);
    let right_spans = csv_record_spans(right_text);
    let mut changes =
        Vec::with_capacity(report.column_diffs.len() + report.ignored_raw_byte_changes.len());
    for diff in report.column_diffs {
        let left_present = diff.left_row != usize::MAX;
        let right_present = diff.right_row != usize::MAX;
        let left = compound_row_location(inputs.left, &left_spans, diff.left_row);
        let right = compound_row_location(inputs.right, &right_spans, diff.right_row);
        let kind = match (left_present, right_present) {
            (true, false) => ChangeKind::LeftOnly,
            (false, true) => ChangeKind::RightOnly,
            _ => ChangeKind::Changed,
        };
        let importance = if diff.within_tolerance == Some(true) {
            Importance::Minor
        } else {
            Importance::Major
        };
        let mut change = Change::plain(kind, importance, left, right);
        change.row_key = Some(diff.key_label);
        change.column = Some(diff.column);
        change.left_value = diff.left_raw;
        change.right_value = diff.right_raw;
        change.left_record = if left_present {
            Some(diff.left_row as u64 + 1)
        } else {
            None
        };
        change.right_record = if right_present {
            Some(diff.right_row as u64 + 1)
        } else {
            None
        };
        changes.push(change);
    }
    for ignored in report.ignored_raw_byte_changes {
        let mut change = Change::plain(ChangeKind::Changed, Importance::Minor, None, None);
        change.row_key = Some(ignored.key_label);
        change.column = Some(ignored.column);
        change.left_value = Some(ignored.left_raw);
        change.right_value = Some(ignored.right_raw);
        changes.push(change);
    }
    SemanticProduct {
        equivalent: report.equivalent,
        changes,
        type_fallbacks: Vec::new(),
    }
}

/// Run the compound-key typed CSV adapter for a semantic request.
fn run_compound_semantic(
    inputs: CompareInputs<'_>,
    rules: &CompoundCsvRules,
    effective_cancel: &DeadlineCancel<'_>,
) -> Result<SemanticProduct, SemanticFailure> {
    if effective_cancel.is_cancelled() {
        return Err(SemanticFailure::Cancelled);
    }
    let left_text = decode_compound_utf8(Side::Left, inputs.left)?;
    let right_text = decode_compound_utf8(Side::Right, inputs.right)?;
    let report = crate::compound_csv::compare_compound_csv(
        left_text,
        right_text,
        &rules.key_columns,
        &rules.policies,
        rules.semantics,
    );
    if effective_cancel.is_cancelled() {
        return Err(SemanticFailure::Cancelled);
    }
    match report {
        Err(error) => Err(SemanticFailure::InvalidRule {
            message: error.to_string(),
        }),
        Ok(report) if !report.ambiguous_keys.is_empty() => Err(SemanticFailure::AmbiguousKey {
            message: format!(
                "ambiguous compound keys: {}",
                report.ambiguous_keys.join("; ")
            ),
        }),
        Ok(report) if !report.errors.is_empty() || !report.complete => {
            let message = if report.errors.is_empty() {
                "compound CSV comparison could not complete".to_string()
            } else {
                report.errors.join("; ")
            };
            Err(SemanticFailure::InvalidRule { message })
        }
        Ok(report) => Ok(compound_report_product(
            inputs, left_text, right_text, report,
        )),
    }
}

#[allow(clippy::too_many_arguments)]
fn run_semantic(
    request: &CompareRequest,
    inputs: CompareInputs<'_>,
    user_cancel: &dyn Cancel,
    effective_cancel: &DeadlineCancel<'_>,
    left_resolved: ResolvedSource,
    right_resolved: ResolvedSource,
    bytes_layer: BytesLayer,
    bytes_differ: bool,
) -> CompareResult {
    let ll = inputs.left.len() as u64;
    let rr = inputs.right.len() as u64;
    let unknown_semantic = LayerResult {
        verdict: SemanticVerdict::Unknown,
        basis: Basis::None,
        coverage: CoverageState::None,
    };

    let (outcome, semantic_basis, adapter_version) = if let Some(csv_rules) = &request.rules.csv {
        (
            crate::csv::compare_csv(
                inputs.left,
                inputs.right,
                csv_rules,
                &request.limits,
                effective_cancel,
            )
            .map(|cmp| SemanticProduct {
                equivalent: cmp.equivalent,
                changes: cmp.changes,
                type_fallbacks: cmp.type_fallbacks,
            })
            .map_err(SemanticFailure::from),
            Basis::CsvCells,
            crate::csv::CSV_ADAPTER_VERSION,
        )
    } else if let Some(compound_rules) = &request.rules.compound_csv {
        (
            run_compound_semantic(inputs, compound_rules, effective_cancel),
            Basis::CsvCells,
            crate::compound_csv::COMPOUND_CSV_ADAPTER_VERSION,
        )
    } else {
        (
            text::compare_text_for_engine(
                inputs.left,
                inputs.right,
                &request.rules.text,
                &request.limits,
                effective_cancel,
            )
            .map(|cmp| SemanticProduct {
                equivalent: cmp.equivalent,
                changes: cmp.changes,
                type_fallbacks: Vec::new(),
            })
            .map_err(SemanticFailure::from),
            Basis::TextRules,
            text::TEXT_ADAPTER_VERSION,
        )
    };

    match outcome {
        Ok(product) => {
            let semantic_verdict = if product.equivalent {
                SemanticVerdict::Equivalent
            } else {
                SemanticVerdict::Different
            };
            let semantic_layer = LayerResult {
                verdict: semantic_verdict,
                basis: semantic_basis,
                coverage: CoverageState::Complete,
            };
            let (changes, truncated, total_changes) = if request.options.include_changes {
                let (kept, cut, total) = truncate_changes(product.changes, &request.limits);
                (kept, cut, Some(total))
            } else {
                (Vec::new(), false, None)
            };
            let coverage = Coverage {
                state: CoverageState::Complete,
                bytes: CoverageState::Complete,
                semantic: CoverageState::Complete,
                checked_left: full_span(ll),
                checked_right: full_span(rr),
                unchecked_left: Vec::new(),
                unchecked_right: Vec::new(),
                reason: None,
            };
            assemble(
                request,
                left_resolved,
                right_resolved,
                RunState::Completed,
                None,
                bytes_layer,
                semantic_layer,
                coverage,
                changes,
                total_changes,
                truncated,
                None,
                Vec::new(),
                Some(adapter_version.to_string()),
                product.type_fallbacks,
            )
        }
        Err(SemanticFailure::Cancelled) => {
            cancelled_or_timeout(request, inputs, user_cancel, effective_cancel)
        }
        Err(SemanticFailure::InvalidRule { message }) => {
            let err = CompareError::new(ErrorCode::InvalidRule, message);
            let coverage = partial_coverage(ll, rr, GapReason::InvalidRule);
            assemble(
                request,
                left_resolved,
                right_resolved,
                RunState::Failed,
                None,
                bytes_layer,
                unknown_semantic,
                coverage,
                Vec::new(),
                None,
                false,
                None,
                vec![err],
                None,
                Vec::new(),
            )
        }
        Err(SemanticFailure::AmbiguousKey { message }) => {
            let err = CompareError::new(ErrorCode::AmbiguousKey, message);
            let coverage = partial_coverage(ll, rr, GapReason::AmbiguousKey);
            assemble(
                request,
                left_resolved,
                right_resolved,
                RunState::Failed,
                None,
                bytes_layer,
                unknown_semantic,
                coverage,
                Vec::new(),
                None,
                false,
                None,
                vec![err],
                None,
                Vec::new(),
            )
        }
        Err(SemanticFailure::DecodeError {
            side,
            span,
            message,
        }) => {
            let err = CompareError {
                code: ErrorCode::DecodeError,
                message,
                side: Some(side),
                span: Some(span),
                limit: None,
            };
            let coverage = partial_coverage(ll, rr, GapReason::DecodeError);
            if request.fallbacks.allow_byte_fallback_on_decode_error {
                let mut changes = Vec::new();
                let mut truncated = false;
                let mut total_changes = None;
                if request.options.include_changes {
                    if bytes_differ {
                        match bytes::compare_bytes(inputs.left, inputs.right, effective_cancel) {
                            Ok(cmp) => {
                                let (kept, cut, total) =
                                    truncate_changes(cmp.changes, &request.limits);
                                changes = kept;
                                truncated = cut;
                                total_changes = Some(total);
                            }
                            Err(ByteFailure::Cancelled) => {
                                return cancelled_or_timeout(
                                    request,
                                    inputs,
                                    user_cancel,
                                    effective_cancel,
                                );
                            }
                        }
                    } else {
                        total_changes = Some(0);
                    }
                }
                assemble(
                    request,
                    left_resolved,
                    right_resolved,
                    RunState::Completed,
                    None,
                    bytes_layer,
                    unknown_semantic,
                    coverage,
                    changes,
                    total_changes,
                    truncated,
                    Some(FallbackReason::DecodeError),
                    vec![err],
                    None,
                    Vec::new(),
                )
            } else {
                assemble(
                    request,
                    left_resolved,
                    right_resolved,
                    RunState::Failed,
                    None,
                    bytes_layer,
                    unknown_semantic,
                    coverage,
                    Vec::new(),
                    None,
                    false,
                    None,
                    vec![err],
                    None,
                    Vec::new(),
                )
            }
        }
        Err(SemanticFailure::LimitExceeded {
            kind,
            side,
            span,
            message,
        }) => {
            let err = CompareError {
                code: ErrorCode::LimitExceeded,
                message,
                side,
                span,
                limit: kind,
            };
            let coverage = partial_coverage(ll, rr, GapReason::LimitExceeded);
            assemble(
                request,
                left_resolved,
                right_resolved,
                RunState::Failed,
                None,
                bytes_layer,
                unknown_semantic,
                coverage,
                Vec::new(),
                None,
                false,
                None,
                vec![err],
                None,
                Vec::new(),
            )
        }
    }
}

fn quick_result(request: &CompareRequest, left_len: u64, right_len: u64) -> CompareResult {
    let size_equal = match (request.left.size_bytes, request.right.size_bytes) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    };
    let mtime_equal = match (
        request.left.modified_unix_seconds,
        request.right.modified_unix_seconds,
    ) {
        (Some(a), Some(b)) => Some(a == b),
        _ => None,
    };
    let matched = size_equal && mtime_equal.unwrap_or(true);
    let metadata = MetadataCheck {
        verdict: if matched {
            QuickVerdict::MetadataMatch
        } else {
            QuickVerdict::MetadataDifferent
        },
        size_equal,
        mtime_equal,
    };
    let coverage = Coverage {
        state: CoverageState::None,
        bytes: CoverageState::None,
        semantic: CoverageState::None,
        checked_left: Vec::new(),
        checked_right: Vec::new(),
        unchecked_left: full_span(unchecked_len(request.left.size_bytes, left_len)),
        unchecked_right: full_span(unchecked_len(request.right.size_bytes, right_len)),
        reason: Some(GapReason::QuickMetadataOnly),
    };
    let bytes_layer = LayerResult {
        verdict: BytesVerdict::Unknown,
        basis: Basis::Metadata,
        coverage: CoverageState::None,
    };
    let semantic_layer = LayerResult {
        verdict: SemanticVerdict::Unknown,
        basis: Basis::Metadata,
        coverage: CoverageState::None,
    };
    assemble(
        request,
        unread_source(request, Side::Left),
        unread_source(request, Side::Right),
        RunState::Completed,
        Some(metadata),
        bytes_layer,
        semantic_layer,
        coverage,
        Vec::new(),
        None,
        false,
        None,
        Vec::new(),
        None,
        Vec::new(),
    )
}

fn stale_result(
    request: &CompareRequest,
    inputs: CompareInputs<'_>,
    left: ResolvedSource,
    right: ResolvedSource,
    err: CompareError,
) -> CompareResult {
    let coverage = Coverage {
        state: CoverageState::None,
        bytes: CoverageState::None,
        semantic: CoverageState::None,
        checked_left: Vec::new(),
        checked_right: Vec::new(),
        unchecked_left: full_span(inputs.left.len() as u64),
        unchecked_right: full_span(inputs.right.len() as u64),
        reason: Some(GapReason::StaleRevision),
    };
    let unknown_bytes = LayerResult {
        verdict: BytesVerdict::Unknown,
        basis: Basis::None,
        coverage: CoverageState::None,
    };
    let unknown_semantic = LayerResult {
        verdict: SemanticVerdict::Unknown,
        basis: Basis::None,
        coverage: CoverageState::None,
    };
    assemble(
        request,
        left,
        right,
        RunState::Stale,
        None,
        unknown_bytes,
        unknown_semantic,
        coverage,
        Vec::new(),
        None,
        false,
        None,
        vec![err],
        None,
        Vec::new(),
    )
}

fn simple_result(
    request: &CompareRequest,
    left_len: usize,
    right_len: usize,
    state: RunState,
    errors: Vec<CompareError>,
    reason: GapReason,
) -> CompareResult {
    let coverage = Coverage {
        state: CoverageState::None,
        bytes: CoverageState::None,
        semantic: CoverageState::None,
        checked_left: Vec::new(),
        checked_right: Vec::new(),
        unchecked_left: full_span(unchecked_len(request.left.size_bytes, left_len as u64)),
        unchecked_right: full_span(unchecked_len(request.right.size_bytes, right_len as u64)),
        reason: Some(reason),
    };
    let unknown_bytes = LayerResult {
        verdict: BytesVerdict::Unknown,
        basis: Basis::None,
        coverage: CoverageState::None,
    };
    let unknown_semantic = LayerResult {
        verdict: SemanticVerdict::Unknown,
        basis: Basis::None,
        coverage: CoverageState::None,
    };
    assemble(
        request,
        unread_source(request, Side::Left),
        unread_source(request, Side::Right),
        state,
        None,
        unknown_bytes,
        unknown_semantic,
        coverage,
        Vec::new(),
        None,
        false,
        None,
        errors,
        None,
        Vec::new(),
    )
}

fn timeout_result(request: &CompareRequest, inputs: CompareInputs<'_>) -> CompareResult {
    let err = CompareError {
        code: ErrorCode::LimitExceeded,
        message: format!("time budget of {} ms exceeded", request.limits.time_ms),
        side: None,
        span: None,
        limit: Some(LimitKind::Time),
    };
    simple_result(
        request,
        inputs.left.len(),
        inputs.right.len(),
        RunState::Failed,
        vec![err],
        GapReason::LimitExceeded,
    )
}

fn cancelled_or_timeout(
    request: &CompareRequest,
    inputs: CompareInputs<'_>,
    user_cancel: &dyn Cancel,
    effective_cancel: &DeadlineCancel<'_>,
) -> CompareResult {
    if !user_cancel.is_cancelled() && effective_cancel.deadline_passed() {
        return timeout_result(request, inputs);
    }
    simple_result(
        request,
        inputs.left.len(),
        inputs.right.len(),
        RunState::Cancelled,
        Vec::new(),
        GapReason::Cancelled,
    )
}

fn partial_coverage(left_len: u64, right_len: u64, reason: GapReason) -> Coverage {
    Coverage {
        state: CoverageState::Partial,
        bytes: CoverageState::Complete,
        semantic: CoverageState::None,
        checked_left: full_span(left_len),
        checked_right: full_span(right_len),
        unchecked_left: Vec::new(),
        unchecked_right: Vec::new(),
        reason: Some(reason),
    }
}

fn full_span(len: u64) -> Vec<ByteSpan> {
    if len == 0 {
        Vec::new()
    } else {
        vec![ByteSpan::of_len(len)]
    }
}

/// Length of an unchecked span for a result that did not read content. The
/// declared metadata size is the observed scope; the supplied slice length is
/// only a fallback for callers that did not declare it.
fn unchecked_len(declared: Option<u64>, supplied: u64) -> u64 {
    declared.unwrap_or(supplied)
}

fn unread_source(request: &CompareRequest, side: Side) -> ResolvedSource {
    let declared = match side {
        Side::Left => &request.left,
        Side::Right => &request.right,
    };
    ResolvedSource {
        locator: declared.locator.clone(),
        revision: None,
        size_bytes: declared.size_bytes,
        modified_unix_seconds: declared.modified_unix_seconds,
    }
}

fn read_source(
    request: &CompareRequest,
    side: Side,
    bytes: &[u8],
    cancel: &dyn Cancel,
) -> Option<ResolvedSource> {
    let declared = match side {
        Side::Left => &request.left,
        Side::Right => &request.right,
    };
    // Small inputs hash without polling so legacy poll-sequence tests and
    // tiny comparisons are unchanged; larger inputs poll for cancellation
    // and expired deadlines between 64 KiB chunks.
    let revision = if bytes.len() >= 64 * 1024 {
        ContentRevision::of_bytes_cancellable(bytes, cancel)?
    } else {
        ContentRevision::of_bytes(bytes)
    };
    Some(ResolvedSource {
        locator: declared.locator.clone(),
        revision: Some(revision),
        size_bytes: Some(bytes.len() as u64),
        modified_unix_seconds: declared.modified_unix_seconds,
    })
}

fn change_cost(change: &Change) -> u64 {
    let left = change.left.as_ref().map_or(0, |loc| loc.span.len());
    let right = change.right.as_ref().map_or(0, |loc| loc.span.len());
    left.saturating_add(right)
}

/// Keep changes in order while they fit the `max_changes` and `return_bytes`
/// budgets. Returns the kept prefix, whether anything was dropped, and the
/// total count before truncation.
fn truncate_changes(all: Vec<Change>, limits: &Limits) -> (Vec<Change>, bool, u64) {
    let total = all.len() as u64;
    let mut kept = Vec::new();
    let mut used_bytes: u64 = 0;
    let mut truncated = false;
    for change in all {
        let cost = change_cost(&change);
        let would_exceed_count = (kept.len() as u64) >= limits.max_changes;
        let would_exceed_bytes = used_bytes.saturating_add(cost) > limits.return_bytes;
        if would_exceed_count || would_exceed_bytes {
            truncated = true;
            break;
        }
        used_bytes = used_bytes.saturating_add(cost);
        kept.push(change);
    }
    (kept, truncated, total)
}

#[allow(clippy::too_many_arguments)]
fn assemble(
    request: &CompareRequest,
    left: ResolvedSource,
    right: ResolvedSource,
    state: RunState,
    metadata: Option<MetadataCheck>,
    bytes: BytesLayer,
    semantic: SemanticLayer,
    coverage: Coverage,
    changes: Vec<Change>,
    total_changes: Option<u64>,
    changes_truncated: bool,
    fallback_reason: Option<FallbackReason>,
    errors: Vec<CompareError>,
    adapter_version: Option<String>,
    type_fallbacks: Vec<TypeFallback>,
) -> CompareResult {
    CompareResult {
        schema_version: SCHEMA_VERSION.to_string(),
        request_id: request.request_id.clone(),
        scope: request.scope.clone(),
        state,
        mode: request.mode,
        profile_id: request.profile.id.clone(),
        rule_revision: request.profile.rule_revision.clone(),
        adapter_version,
        semantic_adapter_invoked: false,
        left,
        right,
        metadata,
        bytes,
        semantic,
        coverage,
        changes,
        total_changes,
        changes_truncated,
        has_more: changes_truncated,
        applicable: false,
        fallback_reason,
        errors,
        type_fallbacks,
        limits_applied: request.limits.clone(),
        effective_rules: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compound_csv::{CollectionSemantics, ColumnPolicy, ColumnType, ToleranceMode};
    use std::sync::atomic::AtomicBool;

    fn compound_rules() -> CompoundCsvRules {
        CompoundCsvRules {
            key_columns: vec!["k".to_string()],
            policies: vec![
                ColumnPolicy {
                    name: "k".to_string(),
                    col_type: ColumnType::Text,
                    is_key: true,
                    tolerance: None,
                    unit: None,
                },
                ColumnPolicy {
                    name: "v".to_string(),
                    col_type: ColumnType::Decimal,
                    is_key: false,
                    tolerance: Some(ToleranceMode::Absolute("0.05".to_string())),
                    unit: None,
                },
            ],
            semantics: CollectionSemantics::Set,
        }
    }

    fn semantic_compound_request(rules: CompoundCsvRules) -> CompareRequest {
        CompareRequest::new(
            "req-compound-1",
            "scope.csv",
            CompareMode::Semantic,
            SourceInput::new("left.csv"),
            SourceInput::new("right.csv"),
        )
        .with_compound_csv_rules(rules)
        .with_profile(ProfileRef::new("compound-csv", "1"))
    }

    fn run_compound(request: &CompareRequest, left: &[u8], right: &[u8]) -> CompareResult {
        let cancel = AtomicBool::new(false);
        compare_pair(
            request,
            CompareInputs { left, right },
            &cancel as &dyn Cancel,
        )
    }

    #[test]
    fn compound_csv_semantic_equivalent_reordered_and_tolerance() {
        let request = semantic_compound_request(compound_rules());
        let left = b"k,v\n1,10.00\n2,20.00\n";
        let right = b"k,v\n2,20.04\n1,10.00\n";
        let result = run_compound(&request, left, right);
        assert_eq!(result.validate(), Ok(()), "{result:?}");
        assert_eq!(result.state, RunState::Completed);
        assert_eq!(result.bytes.verdict, BytesVerdict::Different);
        assert_eq!(result.semantic.basis, Basis::CsvCells);
        assert_eq!(result.semantic.verdict, SemanticVerdict::Equivalent);
        assert_eq!(result.semantic.coverage, CoverageState::Complete);
        assert_eq!(result.adapter_version.as_deref(), Some("compound-csv/1"));
        assert!(result.errors.is_empty());
        assert_eq!(result.changes.len(), 1, "{:?}", result.changes);
        let change = &result.changes[0];
        assert_eq!(change.kind, ChangeKind::Changed);
        assert_eq!(change.importance, Importance::Minor);
        assert_eq!(change.row_key.as_deref(), Some("k=2"));
        assert_eq!(change.column.as_deref(), Some("v"));
        assert_eq!(change.left_value.as_deref(), Some("20.00"));
        assert_eq!(change.right_value.as_deref(), Some("20.04"));
        assert_eq!(change.left_record, Some(2));
        assert_eq!(change.right_record, Some(1));
        let left_loc = change.left.as_ref().expect("left location");
        assert_eq!(left_loc.span, ByteSpan::new(12, 19));
        assert_eq!(left_loc.line, Some(3));
        let right_loc = change.right.as_ref().expect("right location");
        assert_eq!(right_loc.span, ByteSpan::new(4, 11));
        assert_eq!(right_loc.line, Some(2));
        assert_eq!(result.total_changes, Some(1));
    }

    #[test]
    fn compound_csv_semantic_different_reports_major_change() {
        let request = semantic_compound_request(compound_rules());
        let left = b"k,v\n1,10.00\n2,20.00\n";
        let right = b"k,v\n2,20.50\n1,10.00\n";
        let result = run_compound(&request, left, right);
        assert_eq!(result.validate(), Ok(()), "{result:?}");
        assert_eq!(result.state, RunState::Completed);
        assert_eq!(result.semantic.verdict, SemanticVerdict::Different);
        assert_eq!(result.semantic.basis, Basis::CsvCells);
        assert_eq!(result.adapter_version.as_deref(), Some("compound-csv/1"));
        assert_eq!(result.changes.len(), 1);
        assert_eq!(result.changes[0].importance, Importance::Major);
        assert_eq!(result.changes[0].column.as_deref(), Some("v"));
        assert_eq!(result.changes[0].right_value.as_deref(), Some("20.50"));
    }

    #[test]
    fn compound_csv_semantic_ambiguous_key_fails_closed() {
        let request = semantic_compound_request(compound_rules());
        let left = b"k,v\nx,1\nx,2\n";
        let right = b"k,v\nx,1\n";
        let result = run_compound(&request, left, right);
        assert_eq!(result.validate(), Ok(()), "{result:?}");
        assert_eq!(result.state, RunState::Failed);
        assert_eq!(result.semantic.verdict, SemanticVerdict::Unknown);
        assert_eq!(result.coverage.reason, Some(GapReason::AmbiguousKey));
        assert_eq!(result.errors.len(), 1);
        assert_eq!(result.errors[0].code, ErrorCode::AmbiguousKey);
        assert!(result.changes.is_empty());
        assert_eq!(result.total_changes, None);
    }

    #[test]
    fn compound_csv_semantic_decode_error_reports_exact_span() {
        let request = semantic_compound_request(compound_rules());
        let left = b"k,v\n1,10.00\n";
        let right: &[u8] = b"k,v\n1,10.0\xff\n";
        let result = run_compound(&request, left, right);
        assert_eq!(result.validate(), Ok(()), "{result:?}");
        assert_eq!(result.state, RunState::Completed);
        assert_eq!(result.fallback_reason, Some(FallbackReason::DecodeError));
        assert_eq!(result.semantic.verdict, SemanticVerdict::Unknown);
        assert_eq!(result.errors.len(), 1);
        let error = &result.errors[0];
        assert_eq!(error.code, ErrorCode::DecodeError);
        assert_eq!(error.side, Some(Side::Right));
        assert_eq!(error.span, Some(ByteSpan::new(10, 11)));

        let mut strict = semantic_compound_request(compound_rules());
        strict.fallbacks.allow_byte_fallback_on_decode_error = false;
        let failed = run_compound(&strict, left, right);
        assert_eq!(failed.validate(), Ok(()), "{failed:?}");
        assert_eq!(failed.state, RunState::Failed);
        assert_eq!(failed.semantic.verdict, SemanticVerdict::Unknown);
        assert_eq!(failed.errors.len(), 1);
        assert_eq!(failed.errors[0].code, ErrorCode::DecodeError);
        assert_eq!(failed.errors[0].span, Some(ByteSpan::new(10, 11)));
    }
}
