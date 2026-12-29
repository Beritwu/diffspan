//! Format resolution, request validation and dispatch to `diff-core` /
//! optional `diff-local`.

use std::collections::BTreeMap;
use std::io::Read as _;
use std::time::UNIX_EPOCH;

use diff_core::{
    compare_pair, Basis, ByteSpan, Cancel, Change, ChangeKind, CompareError, CompareInputs,
    CompareMode, CompareRequest, CompareResult, ContentRevision, CoverageState, CsvColumnType,
    CsvKeyType, CsvRowOrder, CsvRules, DuplicateKeyPolicy, ErrorCode, FallbackReason, GapReason,
    Importance, LimitKind, Location, RunState, SemanticLayer, SemanticVerdict, Side,
    SCHEMA_VERSION,
};

use crate::job::ReadPhase;
use crate::types::{
    duplicate_response, error_response, usable_request_id, BatchResponse, ByteInput, CompareInput,
    CompareOutcome, CompareResponse, ResponseStatus, SdkError, SdkErrorCode, SdkRequest,
};

#[cfg(feature = "directory")]
type Observer<'a> = &'a dyn Fn(diff_local::scan::DirectoryEvent);
#[cfg(not(feature = "directory"))]
type Observer<'a> = ();

/// No-op cancellation flag for synchronous SDK calls.
struct NoCancel;

impl Cancel for NoCancel {
    fn is_cancelled(&self) -> bool {
        false
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EffectiveFormat {
    Bytes,
    Text,
    Csv,
    CompoundCsv,
    Json,
    Xml,
    Xlsx,
    HtmlTable,
    Image,
    Records,
    Document,
    Archive,
    Syntax,
    Media,
    Jsonl,
    Parquet,
    Sqlite,
    LocalDirectory,
}

impl EffectiveFormat {
    fn as_str(self) -> &'static str {
        match self {
            EffectiveFormat::Bytes => "bytes",
            EffectiveFormat::Text => "text",
            EffectiveFormat::Csv => "csv",
            EffectiveFormat::CompoundCsv => "compound_csv",
            EffectiveFormat::Json => "json",
            EffectiveFormat::Xml => "xml",
            EffectiveFormat::Xlsx => "xlsx",
            EffectiveFormat::HtmlTable => "html_table",
            EffectiveFormat::Image => "image",
            EffectiveFormat::Records => "records",
            EffectiveFormat::Document => "document",
            EffectiveFormat::Archive => "archive",
            EffectiveFormat::Syntax => "syntax",
            EffectiveFormat::Media => "media",
            EffectiveFormat::Jsonl => "jsonl",
            EffectiveFormat::Parquet => "parquet",
            EffectiveFormat::Sqlite => "sqlite",
            EffectiveFormat::LocalDirectory => "local_directory",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InputShape {
    Inline,
    Files,
    LocalDirectory,
}

fn is_known_format(name: &str) -> bool {
    matches!(
        name,
        "bytes"
            | "text"
            | "csv"
            | "compound_csv"
            | "json"
            | "xml"
            | "xlsx"
            | "html_table"
            | "image"
            | "records"
            | "document"
            | "archive"
            | "syntax"
            | "media"
            | "jsonl"
            | "parquet"
            | "sqlite"
            | "local_directory"
    )
}

fn invalid_format(message: impl Into<String>, format: &str) -> SdkError {
    SdkError::new(SdkErrorCode::InvalidRequest, message)
        .with_field("format")
        .with_format(format)
}

fn input_shape(input: &CompareInput) -> InputShape {
    match input {
        CompareInput::Inline { .. } => InputShape::Inline,
        CompareInput::Files { .. } => InputShape::Files,
        CompareInput::LocalDirectory { .. } => InputShape::LocalDirectory,
    }
}

/// Resolve and validate the effective format against the input kind, mode and
/// rules. Returns the effective format and the format reported in the
/// response; on error returns the structured error and reported format.
fn resolve_format(
    input: &SdkRequest,
) -> Result<(EffectiveFormat, Option<String>), (SdkError, Option<String>)> {
    let explicit = input.format.as_deref();
    let shape = input_shape(&input.input);

    if let Some(name) = explicit {
        if !is_known_format(name) {
            let error = SdkError::new(
                SdkErrorCode::UnsupportedFormat,
                format!(
                    "unsupported format `{name}`; see capabilities() for supported format identifiers"
                ),
            )
            .with_format(name);
            return Err((error, Some(name.to_string())));
        }
    }

    match shape {
        InputShape::LocalDirectory => {
            if let Some(name) = explicit {
                if name != "local_directory" {
                    let error = invalid_format(
                        format!(
                            "input kind local_directory conflicts with explicit format `{name}`; use format local_directory or omit format"
                        ),
                        name,
                    );
                    return Err((error, Some(name.to_string())));
                }
            }
            Ok((
                EffectiveFormat::LocalDirectory,
                Some("local_directory".to_string()),
            ))
        }
        InputShape::Inline | InputShape::Files => {
            if explicit == Some("local_directory") {
                let error = invalid_format(
                    "format local_directory requires input kind local_directory",
                    "local_directory",
                );
                return Err((error, Some("local_directory".to_string())));
            }
            let has_csv = input.request.rules.csv.is_some();
            let has_compound_csv = input.request.rules.compound_csv.is_some();
            if has_csv {
                match explicit {
                    None | Some("csv") => Ok((EffectiveFormat::Csv, Some("csv".to_string()))),
                    Some("xlsx") => Ok((EffectiveFormat::Xlsx, Some("xlsx".to_string()))),
                    Some("parquet") => Ok((EffectiveFormat::Parquet, Some("parquet".to_string()))),
                    Some("sqlite") => Ok((EffectiveFormat::Sqlite, Some("sqlite".to_string()))),
                    Some(name) => {
                        let error = invalid_format(
                            format!(
                                "format `{name}` conflicts with rules.csv; csv rules require format csv, xlsx, parquet or sqlite"
                            ),
                            name,
                        );
                        Err((error, Some(name.to_string())))
                    }
                }
            } else if has_compound_csv {
                match explicit {
                    None | Some("compound_csv") => Ok((
                        EffectiveFormat::CompoundCsv,
                        Some("compound_csv".to_string()),
                    )),
                    Some("xlsx") => Ok((EffectiveFormat::Xlsx, Some("xlsx".to_string()))),
                    Some("parquet") => Ok((EffectiveFormat::Parquet, Some("parquet".to_string()))),
                    Some("sqlite") => Ok((EffectiveFormat::Sqlite, Some("sqlite".to_string()))),
                    Some(name) => {
                        let error = invalid_format(
                            format!(
                                "format `{name}` conflicts with rules.compound_csv; compound_csv rules require format compound_csv, xlsx, parquet or sqlite"
                            ),
                            name,
                        );
                        Err((error, Some(name.to_string())))
                    }
                }
            } else if input.request.mode == CompareMode::Semantic {
                match explicit {
                    Some("csv") => {
                        let error = invalid_format("format csv requires rules.csv", "csv");
                        Err((error, Some("csv".to_string())))
                    }
                    Some("compound_csv") => {
                        let error = invalid_format(
                            "format compound_csv requires rules.compound_csv",
                            "compound_csv",
                        );
                        Err((error, Some("compound_csv".to_string())))
                    }
                    Some("json") => Ok((EffectiveFormat::Json, Some("json".to_string()))),
                    Some("xml") => Ok((EffectiveFormat::Xml, Some("xml".to_string()))),
                    Some("xlsx") => Ok((EffectiveFormat::Xlsx, Some("xlsx".to_string()))),
                    Some("html_table") => {
                        Ok((EffectiveFormat::HtmlTable, Some("html_table".to_string())))
                    }
                    Some("image") => Ok((EffectiveFormat::Image, Some("image".to_string()))),
                    Some("records") => Ok((EffectiveFormat::Records, Some("records".to_string()))),
                    Some("document") => {
                        Ok((EffectiveFormat::Document, Some("document".to_string())))
                    }
                    Some("archive") => Ok((EffectiveFormat::Archive, Some("archive".to_string()))),
                    Some("syntax") => Ok((EffectiveFormat::Syntax, Some("syntax".to_string()))),
                    Some("media") => Ok((EffectiveFormat::Media, Some("media".to_string()))),
                    Some("jsonl") => Ok((EffectiveFormat::Jsonl, Some("jsonl".to_string()))),
                    Some("parquet") => Ok((EffectiveFormat::Parquet, Some("parquet".to_string()))),
                    Some("sqlite") => Ok((EffectiveFormat::Sqlite, Some("sqlite".to_string()))),
                    Some("text") | None => Ok((EffectiveFormat::Text, Some("text".to_string()))),
                    Some(name) => {
                        let error = invalid_format(
                            format!(
                                "format `{name}` is not allowed for semantic mode without rules"
                            ),
                            name,
                        );
                        Err((error, Some(name.to_string())))
                    }
                }
            } else {
                if let Some(name) = explicit {
                    if name == "csv" {
                        let error = invalid_format("format csv requires rules.csv", "csv");
                        return Err((error, Some("csv".to_string())));
                    }
                    if name == "compound_csv" {
                        let error = invalid_format(
                            "format compound_csv requires rules.compound_csv",
                            "compound_csv",
                        );
                        return Err((error, Some("compound_csv".to_string())));
                    }
                }
                let effective = match explicit {
                    Some("text") => EffectiveFormat::Text,
                    Some("json") => EffectiveFormat::Json,
                    Some("xml") => EffectiveFormat::Xml,
                    Some("xlsx") => EffectiveFormat::Xlsx,
                    Some("html_table") => EffectiveFormat::HtmlTable,
                    Some("image") => EffectiveFormat::Image,
                    Some("records") => EffectiveFormat::Records,
                    Some("document") => EffectiveFormat::Document,
                    Some("archive") => EffectiveFormat::Archive,
                    Some("syntax") => EffectiveFormat::Syntax,
                    Some("media") => EffectiveFormat::Media,
                    Some("jsonl") => EffectiveFormat::Jsonl,
                    Some("parquet") => EffectiveFormat::Parquet,
                    Some("sqlite") => EffectiveFormat::Sqlite,
                    _ => EffectiveFormat::Bytes,
                };
                Ok((effective, Some(effective.as_str().to_string())))
            }
        }
    }
}

fn decode_side(input: &ByteInput, field: &str) -> Result<Vec<u8>, SdkError> {
    input.decode().map_err(|mut error| {
        if error.field.is_none() {
            error.field = Some(field.to_string());
        }
        error
    })
}

fn io_read_error(path: &str, side: Side, io_error: &std::io::Error) -> SdkError {
    SdkError {
        code: SdkErrorCode::ReadError,
        message: format!(
            "failed to read {} input `{path}`: {io_error}",
            side.as_str()
        ),
        side: Some(side),
        span: None,
        limit: None,
        format: None,
        path: Some(path.to_string()),
        field: None,
    }
}

/// Largest single read request on the bounded read paths (64 KiB).
const BOUNDED_READ_CHUNK_BYTES: usize = 64 * 1024;

/// Cap on the upfront `Vec` capacity reservation on the bounded read paths.
/// The capacity hint is `min(metadata_len, max_bytes, 1 MiB)` so a file whose
/// metadata lies about its size never forces a huge upfront allocation.
const BOUNDED_READ_CAPACITY_HINT_BYTES: u64 = 1024 * 1024;

/// Probe exactly one extra byte past the budget during a bounded read.
/// `Ok(0)` means the input ended exactly at the budget; `Ok(1)` means it
/// exceeded the budget.
fn probe_one_byte(file: &mut std::fs::File) -> Result<usize, std::io::Error> {
    let mut one = [0u8; 1];
    loop {
        match file.read(&mut one) {
            Ok(0) => return Ok(0),
            Ok(1) => return Ok(1),
            Ok(_) => return Ok(1),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
}

fn budget_overflow_error(side: Side, path: &str, field: &str, max_bytes: u64) -> SdkError {
    read_budget_error(
        side,
        path,
        field,
        format!(
            "{} input `{path}` grew to more than the read_bytes budget of {max_bytes} bytes while it was being read",
            side.as_str()
        ),
    )
}

/// Read one side bounded by `max_bytes` with no cancellation or metering.
///
/// * Rejects `metadata.len() > max_bytes` before opening content.
/// * Reads in `64 KiB` chunks and never accepts more than `max_bytes` bytes:
///   once the budget is filled, exactly one extra byte is probed. An empty
///   probe means the input ended exactly at the budget (success); a byte means
///   the file grew past the budget mid-read (`limit_exceeded` / `read_bytes`).
/// * Never pre-allocates the full file size: the upfront capacity hint is
///   capped at 1 MiB even when metadata declares more.
fn read_bounded_side(
    path: &str,
    side: Side,
    field: &str,
    max_bytes: u64,
) -> Result<Vec<u8>, SdkError> {
    let metadata = stat_side(path, side)?;
    if metadata.len() > max_bytes {
        return Err(read_budget_error(
            side,
            path,
            field,
            format!(
                "{} input `{path}` is {} bytes, which exceeds the read_bytes budget of {max_bytes} bytes",
                side.as_str(),
                metadata.len()
            ),
        ));
    }

    let mut file =
        std::fs::File::open(path).map_err(|io_error| io_read_error(path, side, &io_error))?;
    let mut bytes = Vec::with_capacity(
        metadata
            .len()
            .min(max_bytes)
            .min(BOUNDED_READ_CAPACITY_HINT_BYTES) as usize,
    );
    let mut buffer = [0u8; BOUNDED_READ_CHUNK_BYTES];
    loop {
        let remaining = max_bytes.saturating_sub(bytes.len() as u64);
        if remaining == 0 {
            // The budget is exactly filled: probe one more byte to decide
            // between "ends exactly at the budget" (success) and "grew past
            // the budget" (limit exceeded).
            return match probe_one_byte(&mut file) {
                Ok(0) => Ok(bytes),
                Ok(_) => Err(budget_overflow_error(side, path, field, max_bytes)),
                Err(io_error) => Err(io_read_error(path, side, &io_error)),
            };
        }
        let to_read = remaining.min(BOUNDED_READ_CHUNK_BYTES as u64) as usize;
        let read = loop {
            match file.read(&mut buffer[..to_read]) {
                Ok(0) => break 0,
                Ok(n) => break n,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => {
                    return Err(io_read_error(path, side, &error));
                }
            }
        };
        if read == 0 {
            return Ok(bytes);
        }
        bytes.extend_from_slice(&buffer[..read]);
    }
}

fn stat_side(path: &str, side: Side) -> Result<std::fs::Metadata, SdkError> {
    std::fs::metadata(path).map_err(|io_error| io_read_error(path, side, &io_error))
}

/// Structured error field naming the request slot a side reads into.
fn side_field(side: Side) -> &'static str {
    match side {
        Side::Left => "input.left",
        Side::Right => "input.right",
    }
}

fn modified_unix_seconds(metadata: &std::fs::Metadata) -> Option<i64> {
    metadata
        .modified()
        .ok()?
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|duration| duration.as_secs() as i64)
}

/// Outcome of one preflighted `Files` side: either content bytes or a
/// structured SDK error envelope.
enum FilesSide {
    Bytes(Vec<u8>),
    Error(SdkError),
}

/// Preflight one `Files` side on the synchronous path.
///
/// * `time_ms == 0` never opens any file: the caller fails through
///   `compare_pair` with empty slices so the zero wall-clock budget is
///   reported without touching the filesystem.
/// * `Quick` mode never reads content: only metadata is observed and declared
///   on the request clone (when not already declared), and the side yields
///   empty bytes so `compare_pair` produces the metadata-only verdict.
/// * `Exact` / `Semantic` reject `metadata.len() > limits.read_bytes` before
///   any content byte is loaded, so an oversized file is never read into RAM.
fn preflight_sync_side(
    path: &str,
    side: Side,
    request: &mut CompareRequest,
) -> Result<FilesSide, SdkError> {
    let metadata = stat_side(path, side)?;

    if request.mode == CompareMode::Quick {
        let declared = match side {
            Side::Left => &mut request.left,
            Side::Right => &mut request.right,
        };
        if declared.size_bytes.is_none() {
            declared.size_bytes = Some(metadata.len());
            declared.modified_unix_seconds = modified_unix_seconds(&metadata);
        }
        return Ok(FilesSide::Bytes(Vec::new()));
    }

    if metadata.len() > request.limits.read_bytes {
        return Ok(FilesSide::Error(read_budget_error(
            side,
            path,
            side_field(side),
            format!(
                "{} input `{path}` is {} bytes, which exceeds the read_bytes budget of {} bytes",
                side.as_str(),
                metadata.len(),
                request.limits.read_bytes
            ),
        )));
    }

    match read_bounded_side(path, side, side_field(side), request.limits.read_bytes) {
        Ok(bytes) => Ok(FilesSide::Bytes(bytes)),
        Err(error) => Ok(FilesSide::Error(error)),
    }
}

fn line_at_offset(bytes: &[u8], offset: usize) -> u64 {
    bytes
        .iter()
        .take(offset.min(bytes.len()))
        .filter(|&&b| b == b'\n')
        .count() as u64
        + 1
}

fn json_value_type(slice: &[u8]) -> &'static str {
    let trimmed = slice.iter().copied().find(|b| !b.is_ascii_whitespace());
    match trimmed {
        Some(b'{') => "object",
        Some(b'[') => "array",
        Some(b'"') => "string",
        Some(b't' | b'f') => "boolean",
        Some(b'n') => "null",
        Some(b'-' | b'0'..=b'9') => "number",
        _ => "unknown",
    }
}

fn apply_structured_limits(
    request: &CompareRequest,
    res: &mut CompareResult,
    all_changes: Vec<Change>,
) {
    let total = all_changes.len() as u64;
    if !request.options.include_changes {
        res.changes = Vec::new();
        res.total_changes = None;
        res.changes_truncated = false;
        res.has_more = false;
        return;
    }

    let max_items = request.limits.max_changes as usize;
    let max_bytes = request.limits.return_bytes;
    let mut returned = Vec::new();
    let mut used_bytes = 0u64;
    let mut truncated = false;

    for ch in all_changes {
        if returned.len() >= max_items {
            truncated = true;
            break;
        }
        let item_bytes = ch
            .left
            .as_ref()
            .map_or(0, |l| l.span.end.saturating_sub(l.span.start))
            + ch.right
                .as_ref()
                .map_or(0, |r| r.span.end.saturating_sub(r.span.start));
        if used_bytes.saturating_add(item_bytes) > max_bytes {
            truncated = true;
            break;
        }
        used_bytes = used_bytes.saturating_add(item_bytes);
        returned.push(ch);
    }

    res.changes = returned;
    res.total_changes = Some(total);
    res.changes_truncated = truncated;
    res.has_more = truncated;
}

fn mark_structured_failure(
    res: &mut CompareResult,
    code: ErrorCode,
    message: String,
    side: Side,
    span: ByteSpan,
    decode_fallback: bool,
) {
    res.state = RunState::Failed;
    res.semantic = SemanticLayer {
        verdict: SemanticVerdict::Unknown,
        basis: Basis::None,
        coverage: CoverageState::None,
    };
    res.coverage.semantic = CoverageState::None;
    res.coverage.state = CoverageState::Partial;
    if decode_fallback {
        res.fallback_reason = Some(FallbackReason::DecodeError);
    }
    res.changes.clear();
    res.total_changes = None;
    res.changes_truncated = false;
    res.has_more = false;
    res.errors.push(CompareError {
        code,
        message,
        side: Some(side),
        span: Some(span),
        limit: None,
    });
}

fn csv_data_row_location(bytes: &[u8], data_row: usize) -> Option<Location> {
    if data_row == usize::MAX || bytes.is_empty() {
        return None;
    }
    let target_line = data_row.saturating_add(1);
    let mut line_idx = 0usize;
    let mut line_start = 0usize;
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'\n' {
            if line_idx == target_line {
                let end = if idx > line_start && bytes[idx - 1] == b'\r' {
                    idx - 1
                } else {
                    idx
                };
                return Some(Location {
                    span: ByteSpan::new(line_start as u64, end as u64),
                    line: Some(target_line as u64 + 1),
                    normalized: None,
                });
            }
            line_idx += 1;
            line_start = idx + 1;
        }
    }
    if line_idx == target_line && line_start <= bytes.len() {
        let mut end = bytes.len();
        if end > line_start && bytes[end - 1] == b'\r' {
            end -= 1;
        }
        return Some(Location {
            span: ByteSpan::new(line_start as u64, end as u64),
            line: Some(target_line as u64 + 1),
            normalized: None,
        });
    }
    None
}

fn compare_pair_for_format(
    effective: EffectiveFormat,
    request: &CompareRequest,
    inputs: CompareInputs<'_>,
    cancel: &dyn Cancel,
) -> CompareResult {
    if !matches!(
        effective,
        EffectiveFormat::Json
            | EffectiveFormat::Xml
            | EffectiveFormat::Xlsx
            | EffectiveFormat::HtmlTable
            | EffectiveFormat::Image
            | EffectiveFormat::Records
            | EffectiveFormat::Document
            | EffectiveFormat::Archive
            | EffectiveFormat::Syntax
            | EffectiveFormat::Media
            | EffectiveFormat::Jsonl
            | EffectiveFormat::Parquet
            | EffectiveFormat::Sqlite
            | EffectiveFormat::CompoundCsv
    ) || request.mode != CompareMode::Semantic
    {
        return compare_pair(request, inputs, cancel);
    }

    let mut exact_req = request.clone();
    exact_req.mode = CompareMode::Exact;
    exact_req.options.include_changes = false;
    let mut res = compare_pair(&exact_req, inputs, cancel);
    res.mode = CompareMode::Semantic;
    res.limits_applied = request.limits.clone();

    if res.state != RunState::Completed {
        return res;
    }

    res.semantic_adapter_invoked = true;
    res.adapter_version = Some(
        match effective {
            EffectiveFormat::CompoundCsv => diff_core::compound_csv::COMPOUND_CSV_ADAPTER_VERSION,
            EffectiveFormat::Json => "json-tree/1",
            EffectiveFormat::Xml => "xml-tree/1",
            EffectiveFormat::Xlsx => "xlsx-workbook/1",
            EffectiveFormat::HtmlTable => "html-table/1",
            EffectiveFormat::Image => "image-raster/1",
            EffectiveFormat::Records => "structured-records/1",
            EffectiveFormat::Document => "document-extract/1",
            EffectiveFormat::Archive => "archive-container/1",
            EffectiveFormat::Syntax => "code-syntax/1",
            EffectiveFormat::Media => "media-manifest/1",
            EffectiveFormat::Jsonl => "jsonl-records/1",
            EffectiveFormat::Parquet => "parquet-scan/1",
            EffectiveFormat::Sqlite => "sqlite-snapshot/1",
            _ => unreachable!(),
        }
        .to_string(),
    );

    if cancel.is_cancelled() {
        res.state = RunState::Cancelled;
        res.coverage.state = CoverageState::Partial;
        res.coverage.reason = Some(GapReason::Cancelled);
        return res;
    }

    match effective {
        EffectiveFormat::Json => {
            let left_str = match std::str::from_utf8(inputs.left) {
                Ok(s) => s,
                Err(e) => {
                    let end = (e.valid_up_to() + 1).min(inputs.left.len()) as u64;
                    mark_structured_failure(
                        &mut res,
                        ErrorCode::DecodeError,
                        format!("invalid UTF-8 in JSON left input: {e}"),
                        Side::Left,
                        ByteSpan::new(e.valid_up_to() as u64, end),
                        true,
                    );
                    return res;
                }
            };
            let right_str = match std::str::from_utf8(inputs.right) {
                Ok(s) => s,
                Err(e) => {
                    let end = (e.valid_up_to() + 1).min(inputs.right.len()) as u64;
                    mark_structured_failure(
                        &mut res,
                        ErrorCode::DecodeError,
                        format!("invalid UTF-8 in JSON right input: {e}"),
                        Side::Right,
                        ByteSpan::new(e.valid_up_to() as u64, end),
                        true,
                    );
                    return res;
                }
            };
            let opts = diff_formats::json::JsonDiffOptions::default();
            if let Err(err) = diff_formats::json::parse_json(left_str, opts.duplicate_keys) {
                mark_structured_failure(
                    &mut res,
                    ErrorCode::DecodeError,
                    format!("malformed JSON left input: {err}"),
                    Side::Left,
                    ByteSpan::new(err.span.start as u64, err.span.end as u64),
                    false,
                );
                return res;
            }
            if let Err(err) = diff_formats::json::parse_json(right_str, opts.duplicate_keys) {
                mark_structured_failure(
                    &mut res,
                    ErrorCode::DecodeError,
                    format!("malformed JSON right input: {err}"),
                    Side::Right,
                    ByteSpan::new(err.span.start as u64, err.span.end as u64),
                    false,
                );
                return res;
            }
            let report = match diff_formats::json::diff_json(left_str, right_str, &opts) {
                Ok(r) => r,
                Err(err) => {
                    mark_structured_failure(
                        &mut res,
                        ErrorCode::DecodeError,
                        format!("malformed JSON input: {err}"),
                        Side::Left,
                        ByteSpan::new(err.span.start as u64, err.span.end as u64),
                        false,
                    );
                    return res;
                }
            };
            if cancel.is_cancelled() {
                res.state = RunState::Cancelled;
                res.coverage.state = CoverageState::Partial;
                res.coverage.reason = Some(GapReason::Cancelled);
                return res;
            }
            let all_changes: Vec<Change> = report
                .changes
                .iter()
                .map(|c| {
                    let kind = match c.kind {
                        diff_formats::json::JsonDiffKind::MissingLeft => ChangeKind::LeftOnly,
                        diff_formats::json::JsonDiffKind::MissingRight => ChangeKind::RightOnly,
                        _ => ChangeKind::Changed,
                    };
                    let left = c.left_span.map(|s| Location {
                        span: ByteSpan::new(s.start as u64, s.end as u64),
                        line: Some(line_at_offset(inputs.left, s.start)),
                        normalized: None,
                    });
                    let right = c.right_span.map(|s| Location {
                        span: ByteSpan::new(s.start as u64, s.end as u64),
                        line: Some(line_at_offset(inputs.right, s.start)),
                        normalized: None,
                    });
                    let mut ch = Change::plain(kind, Importance::Major, left, right);
                    ch.pointer = Some(c.pointer.clone());
                    ch.left_value = c.left_span.map(|s| {
                        String::from_utf8_lossy(&inputs.left[s.start..s.end]).into_owned()
                    });
                    ch.right_value = c.right_span.map(|s| {
                        String::from_utf8_lossy(&inputs.right[s.start..s.end]).into_owned()
                    });
                    ch.left_type = c
                        .left_span
                        .map(|s| json_value_type(&inputs.left[s.start..s.end]).to_string());
                    ch.right_type = c
                        .right_span
                        .map(|s| json_value_type(&inputs.right[s.start..s.end]).to_string());
                    ch
                })
                .collect();
            let verdict = if report.equivalent && all_changes.is_empty() {
                SemanticVerdict::Equivalent
            } else {
                SemanticVerdict::Different
            };
            res.semantic = SemanticLayer {
                verdict,
                basis: Basis::Structured,
                coverage: CoverageState::Complete,
            };
            res.coverage.semantic = CoverageState::Complete;
            res.coverage.state = CoverageState::Complete;
            apply_structured_limits(request, &mut res, all_changes);
            res
        }
        EffectiveFormat::Xml => {
            if let Err(err) = diff_formats::xml::parse_xml(inputs.left) {
                let end = (err.offset + 1).min(inputs.left.len()) as u64;
                mark_structured_failure(
                    &mut res,
                    ErrorCode::DecodeError,
                    format!("malformed XML left input: {err}"),
                    Side::Left,
                    ByteSpan::new(err.offset as u64, end),
                    false,
                );
                return res;
            }
            if let Err(err) = diff_formats::xml::parse_xml(inputs.right) {
                let end = (err.offset + 1).min(inputs.right.len()) as u64;
                mark_structured_failure(
                    &mut res,
                    ErrorCode::DecodeError,
                    format!("malformed XML right input: {err}"),
                    Side::Right,
                    ByteSpan::new(err.offset as u64, end),
                    false,
                );
                return res;
            }
            let opts = diff_formats::xml::XmlDiffOptions {
                sibling_order: diff_formats::xml::SiblingOrder::StrictOrder,
                ignore_namespace_prefix_only: true,
            };
            let cmp = match diff_formats::xml::compare_xml(inputs.left, inputs.right, &opts) {
                Ok(c) => c,
                Err(err) => {
                    let end = (err.offset + 1).min(inputs.left.len()) as u64;
                    mark_structured_failure(
                        &mut res,
                        ErrorCode::DecodeError,
                        format!("malformed XML input: {err}"),
                        Side::Left,
                        ByteSpan::new(err.offset as u64, end),
                        false,
                    );
                    return res;
                }
            };
            if cancel.is_cancelled() {
                res.state = RunState::Cancelled;
                res.coverage.state = CoverageState::Partial;
                res.coverage.reason = Some(GapReason::Cancelled);
                return res;
            }
            let all_changes: Vec<Change> = cmp
                .differences
                .iter()
                .map(|d| {
                    let kind = match (d.left_span, d.right_span) {
                        (Some(_), None) => ChangeKind::LeftOnly,
                        (None, Some(_)) => ChangeKind::RightOnly,
                        _ => ChangeKind::Changed,
                    };
                    let left = d.left_span.map(|span| Location {
                        span,
                        line: Some(line_at_offset(inputs.left, span.start as usize)),
                        normalized: None,
                    });
                    let right = d.right_span.map(|span| Location {
                        span,
                        line: Some(line_at_offset(inputs.right, span.start as usize)),
                        normalized: None,
                    });
                    let mut ch = Change::plain(kind, Importance::Major, left, right);
                    ch.pointer = Some(d.path.clone());
                    ch.namespace_uri = d.namespace_uri.clone();
                    ch.left_value = d.left_value.clone();
                    ch.right_value = d.right_value.clone();
                    ch
                })
                .collect();
            let verdict = if cmp.equivalent && all_changes.is_empty() {
                SemanticVerdict::Equivalent
            } else {
                SemanticVerdict::Different
            };
            res.semantic = SemanticLayer {
                verdict,
                basis: Basis::Structured,
                coverage: CoverageState::Complete,
            };
            res.coverage.semantic = CoverageState::Complete;
            res.coverage.state = CoverageState::Complete;
            apply_structured_limits(request, &mut res, all_changes);
            res
        }
        EffectiveFormat::CompoundCsv => {
            let Some(compound) = &request.rules.compound_csv else {
                unreachable!("compound_csv format requires rules.compound_csv");
            };
            let left_str = match std::str::from_utf8(inputs.left) {
                Ok(s) => s,
                Err(e) => {
                    let end = (e.valid_up_to() + 1).min(inputs.left.len()) as u64;
                    mark_structured_failure(
                        &mut res,
                        ErrorCode::DecodeError,
                        format!("invalid UTF-8 in CSV left input: {e}"),
                        Side::Left,
                        ByteSpan::new(e.valid_up_to() as u64, end),
                        true,
                    );
                    return res;
                }
            };
            let right_str = match std::str::from_utf8(inputs.right) {
                Ok(s) => s,
                Err(e) => {
                    let end = (e.valid_up_to() + 1).min(inputs.right.len()) as u64;
                    mark_structured_failure(
                        &mut res,
                        ErrorCode::DecodeError,
                        format!("invalid UTF-8 in CSV right input: {e}"),
                        Side::Right,
                        ByteSpan::new(e.valid_up_to() as u64, end),
                        true,
                    );
                    return res;
                }
            };
            let report = match diff_core::compound_csv::compare_compound_csv(
                left_str,
                right_str,
                &compound.key_columns,
                &compound.policies,
                compound.semantics,
            ) {
                Ok(report) => report,
                Err(err) => {
                    res.state = RunState::Failed;
                    res.semantic = SemanticLayer {
                        verdict: SemanticVerdict::Unknown,
                        basis: Basis::CsvCells,
                        coverage: CoverageState::None,
                    };
                    res.coverage.semantic = CoverageState::None;
                    res.coverage.state = CoverageState::Partial;
                    res.errors.push(CompareError {
                        code: ErrorCode::InvalidRule,
                        message: err.to_string(),
                        side: None,
                        span: None,
                        limit: None,
                    });
                    return res;
                }
            };
            if cancel.is_cancelled() {
                res.state = RunState::Cancelled;
                res.coverage.state = CoverageState::Partial;
                res.coverage.reason = Some(GapReason::Cancelled);
                return res;
            }
            if !report.ambiguous_keys.is_empty() {
                res.state = RunState::Failed;
                res.semantic = SemanticLayer {
                    verdict: SemanticVerdict::Unknown,
                    basis: Basis::CsvCells,
                    coverage: CoverageState::None,
                };
                res.coverage.semantic = CoverageState::None;
                res.coverage.state = CoverageState::Partial;
                res.errors.push(CompareError {
                    code: ErrorCode::AmbiguousKey,
                    message: format!(
                        "ambiguous compound keys: {}",
                        report.ambiguous_keys.join("; ")
                    ),
                    side: None,
                    span: None,
                    limit: None,
                });
                return res;
            }
            if !report.errors.is_empty() || !report.complete {
                res.state = RunState::Failed;
                res.semantic = SemanticLayer {
                    verdict: SemanticVerdict::Unknown,
                    basis: Basis::CsvCells,
                    coverage: CoverageState::None,
                };
                res.coverage.semantic = CoverageState::None;
                res.coverage.state = CoverageState::Partial;
                let msg = if report.errors.is_empty() {
                    "compound CSV comparison could not complete".to_string()
                } else {
                    report.errors.join("; ")
                };
                res.errors.push(CompareError {
                    code: ErrorCode::InvalidRule,
                    message: msg,
                    side: None,
                    span: None,
                    limit: None,
                });
                return res;
            }
            let all_changes: Vec<Change> = report
                .column_diffs
                .into_iter()
                .map(|d| {
                    let left = csv_data_row_location(inputs.left, d.left_row);
                    let right = csv_data_row_location(inputs.right, d.right_row);
                    let kind = match (d.left_row != usize::MAX, d.right_row != usize::MAX) {
                        (true, false) => ChangeKind::LeftOnly,
                        (false, true) => ChangeKind::RightOnly,
                        _ => ChangeKind::Changed,
                    };
                    let importance = if d.within_tolerance == Some(true) {
                        Importance::Minor
                    } else {
                        Importance::Major
                    };
                    let mut ch = Change::plain(kind, importance, left, right);
                    ch.row_key = Some(d.key_label);
                    ch.column = Some(d.column);
                    ch.left_value = d.left_raw;
                    ch.right_value = d.right_raw;
                    ch.left_record = (d.left_row != usize::MAX).then(|| d.left_row as u64 + 1);
                    ch.right_record = (d.right_row != usize::MAX).then(|| d.right_row as u64 + 1);
                    ch
                })
                .collect();
            let verdict = if report.equivalent {
                SemanticVerdict::Equivalent
            } else {
                SemanticVerdict::Different
            };
            res.semantic = SemanticLayer {
                verdict,
                basis: Basis::CsvCells,
                coverage: CoverageState::Complete,
            };
            res.coverage.semantic = CoverageState::Complete;
            res.coverage.state = CoverageState::Complete;
            apply_structured_limits(request, &mut res, all_changes);
            res
        }
        EffectiveFormat::Xlsx => compare_xlsx_semantic(request, inputs, cancel, res),
        EffectiveFormat::HtmlTable => compare_html_table_semantic(request, inputs, cancel, res),
        EffectiveFormat::Image => compare_image_semantic(request, inputs, cancel, res),
        EffectiveFormat::Records => compare_records_semantic(request, inputs, cancel, res),
        EffectiveFormat::Document => compare_document_semantic(request, inputs, cancel, res),
        EffectiveFormat::Archive => compare_archive_semantic(request, inputs, cancel, res),
        EffectiveFormat::Syntax => compare_syntax_semantic(request, inputs, cancel, res),
        EffectiveFormat::Media => compare_media_semantic(request, inputs, cancel, res),
        EffectiveFormat::Jsonl => compare_jsonl_semantic(request, inputs, cancel, res),
        EffectiveFormat::Parquet => compare_parquet_semantic(request, inputs, cancel, res),
        EffectiveFormat::Sqlite => compare_sqlite_semantic(request, inputs, cancel, res),
        _ => unreachable!(),
    }
}

fn find_subslice_offset(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn locate_needle(bytes: &[u8], needle: &str) -> Option<Location> {
    let offset = find_subslice_offset(bytes, needle.as_bytes())?;
    Some(Location {
        span: ByteSpan::new(offset as u64, (offset + needle.len()) as u64),
        line: Some(line_at_offset(bytes, offset)),
        normalized: None,
    })
}

fn finish_structured_semantic(
    request: &CompareRequest,
    res: &mut CompareResult,
    basis: Basis,
    partial: bool,
    all_changes: Vec<Change>,
    equivalent_hint: bool,
) {
    if partial {
        res.semantic = SemanticLayer {
            verdict: SemanticVerdict::Unknown,
            basis,
            coverage: CoverageState::Partial,
        };
        res.coverage.semantic = CoverageState::Partial;
        res.coverage.state = CoverageState::Partial;
    } else {
        let has_major = all_changes
            .iter()
            .any(|c| c.importance == Importance::Major);
        let verdict = if equivalent_hint && !has_major {
            SemanticVerdict::Equivalent
        } else {
            SemanticVerdict::Different
        };
        res.semantic = SemanticLayer {
            verdict,
            basis,
            coverage: CoverageState::Complete,
        };
        res.coverage.semantic = CoverageState::Complete;
        res.coverage.state = CoverageState::Complete;
    }
    apply_structured_limits(request, res, all_changes);
}

fn projection_to_csv_text(proj: &crate::sheet_projection_types::SheetProjection) -> String {
    fn escape_csv_field(field: &str) -> String {
        if field.contains(',')
            || field.contains('"')
            || field.contains('\n')
            || field.contains('\r')
        {
            format!("\"{}\"", field.replace('"', "\"\""))
        } else {
            field.to_string()
        }
    }

    let mut out = String::new();
    let header_fields: Vec<String> = proj
        .headers
        .iter()
        .map(|header| escape_csv_field(header))
        .collect();
    out.push_str(&header_fields.join(","));
    out.push('\n');

    for row in &proj.rows {
        let fields: Vec<String> = proj
            .headers
            .iter()
            .map(|col| {
                let value = row
                    .cells
                    .get(col)
                    .and_then(|c| c.as_comparable_str())
                    .unwrap_or("");
                escape_csv_field(value)
            })
            .collect();
        out.push_str(&fields.join(","));
        out.push('\n');
    }

    out
}

fn compare_calamine_workbook_semantic(
    request: &CompareRequest,
    inputs: CompareInputs<'_>,
    cancel: &dyn Cancel,
    mut res: CompareResult,
) -> CompareResult {
    use crate::sheet_projection_loaders::load_projection_from_bytes;
    use crate::sheet_projection_types::{ProjectedCell, ProjectionLoadOptions, SheetProjection};
    use diff_core::compound_csv::{
        compare_compound_csv, CollectionSemantics, ColumnPolicy, ColumnType, CompoundCsvError,
        ToleranceMode,
    };
    use std::collections::BTreeSet;

    let left_first = match load_projection_from_bytes(
        &request.left.locator,
        inputs.left,
        &ProjectionLoadOptions::default(),
    ) {
        Ok(proj) => proj,
        Err(err) => {
            mark_structured_failure(
                &mut res,
                ErrorCode::DecodeError,
                format!("workbook decode error: {err}"),
                Side::Left,
                ByteSpan::new(0, 0),
                true,
            );
            return res;
        }
    };
    let right_first = match load_projection_from_bytes(
        &request.right.locator,
        inputs.right,
        &ProjectionLoadOptions::default(),
    ) {
        Ok(proj) => proj,
        Err(err) => {
            mark_structured_failure(
                &mut res,
                ErrorCode::DecodeError,
                format!("workbook decode error: {err}"),
                Side::Right,
                ByteSpan::new(0, 0),
                true,
            );
            return res;
        }
    };

    let left_sheets: BTreeSet<String> = if left_first.available_containers.is_empty() {
        std::iter::once(left_first.table_name.clone()).collect()
    } else {
        left_first.available_containers.iter().cloned().collect()
    };
    let right_sheets: BTreeSet<String> = if right_first.available_containers.is_empty() {
        std::iter::once(right_first.table_name.clone()).collect()
    } else {
        right_first.available_containers.iter().cloned().collect()
    };
    let mut all_sheets: BTreeSet<String> = left_sheets.clone();
    all_sheets.extend(right_sheets.iter().cloned());
    if let Some(target_sheet) = request
        .rules
        .container_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !left_sheets.contains(target_sheet) && !right_sheets.contains(target_sheet) {
            mark_structured_failure(
                &mut res,
                ErrorCode::InvalidRule,
                format!("worksheet `{target_sheet}` not found in either workbook"),
                Side::Left,
                ByteSpan::new(0, 0),
                true,
            );
            return res;
        }
        all_sheets = std::iter::once(target_sheet.to_string()).collect();
    }

    let append_unkeyed_sheet_changes =
        |sheet_name: &str,
         left_sheet: &SheetProjection,
         right_sheet: &SheetProjection,
         all_changes: &mut Vec<Change>| {
            let mut cols: Vec<String> = left_sheet.headers.clone();
            for header in &right_sheet.headers {
                if !cols.contains(header) {
                    cols.push(header.clone());
                }
            }

            if left_sheet.rows.is_empty()
                && right_sheet.rows.is_empty()
                && left_sheet.headers != right_sheet.headers
            {
                let mut ch = Change::plain(ChangeKind::Changed, Importance::Major, None, None);
                ch.pointer = Some(format!("{sheet_name}!headers"));
                ch.left_value = Some(left_sheet.headers.join(","));
                ch.right_value = Some(right_sheet.headers.join(","));
                all_changes.push(ch);
            }

            let row_count = left_sheet.rows.len().max(right_sheet.rows.len());
            for row_idx in 0..row_count {
                let l_row = left_sheet.rows.get(row_idx);
                let r_row = right_sheet.rows.get(row_idx);

                for col in &cols {
                    let missing = ProjectedCell::Missing;
                    let l_cell = l_row.and_then(|row| row.cells.get(col)).unwrap_or(&missing);
                    let r_cell = r_row.and_then(|row| row.cells.get(col)).unwrap_or(&missing);
                    let l_formula = l_row.and_then(|row| row.formulas.get(col));
                    let r_formula = r_row.and_then(|row| row.formulas.get(col));

                    if l_cell != r_cell || l_formula != r_formula {
                        let imp = if l_cell == r_cell && l_formula != r_formula {
                            Importance::Minor
                        } else {
                            Importance::Major
                        };
                        let kind = if l_row.is_none()
                            || (matches!(l_cell, ProjectedCell::Missing) && l_formula.is_none())
                        {
                            ChangeKind::RightOnly
                        } else if r_row.is_none()
                            || (matches!(r_cell, ProjectedCell::Missing) && r_formula.is_none())
                        {
                            ChangeKind::LeftOnly
                        } else {
                            ChangeKind::Changed
                        };

                        let mut ch = Change::plain(kind, imp, None, None);
                        ch.pointer = Some(format!("{sheet_name}!{col}[{}]", row_idx + 1));
                        ch.column = Some(col.clone());
                        ch.left_value = l_cell
                            .as_comparable_str()
                            .map(str::to_string)
                            .or_else(|| l_formula.cloned());
                        ch.right_value = r_cell
                            .as_comparable_str()
                            .map(str::to_string)
                            .or_else(|| r_formula.cloned());
                        ch.left_type = l_formula.cloned();
                        ch.right_type = r_formula.cloned();
                        all_changes.push(ch);
                    }
                }
            }
        };

    if request.rules.csv.is_some() || request.rules.compound_csv.is_some() {
        let (key_columns, policies): (Vec<String>, Vec<ColumnPolicy>) =
            if let Some(cc) = &request.rules.compound_csv {
                (cc.key_columns.clone(), cc.policies.clone())
            } else if let Some(csv) = &request.rules.csv {
                let key_policy = ColumnPolicy {
                    name: csv.key.clone(),
                    col_type: ColumnType::Text,
                    is_key: true,
                    tolerance: None,
                    unit: None,
                };
                let value_policy = ColumnPolicy {
                    name: csv.column.clone(),
                    col_type: match csv.value_type {
                        CsvColumnType::Decimal => ColumnType::Decimal,
                        CsvColumnType::Text => ColumnType::Text,
                    },
                    is_key: false,
                    tolerance: csv
                        .absolute_tolerance
                        .as_ref()
                        .map(|s| ToleranceMode::Absolute(s.clone())),
                    unit: None,
                };
                (vec![csv.key.clone()], vec![key_policy, value_policy])
            } else {
                unreachable!()
            };

        let mut equivalent = true;
        let mut all_changes: Vec<Change> = Vec::new();
        let mut keyed_sheet_count: usize = 0;
        let mut first_missing_key_err: Option<String> = None;

        for sheet_name in &all_sheets {
            if cancel.is_cancelled() {
                res.state = RunState::Cancelled;
                res.coverage.state = CoverageState::Partial;
                res.coverage.reason = Some(GapReason::Cancelled);
                return res;
            }

            let in_left = left_sheets.contains(sheet_name);
            let in_right = right_sheets.contains(sheet_name);

            if in_left && !in_right {
                let mut ch = Change::plain(ChangeKind::LeftOnly, Importance::Major, None, None);
                ch.pointer = Some(format!("{sheet_name}!*"));
                ch.left_value = Some(sheet_name.to_string());
                all_changes.push(ch);
                equivalent = false;
                continue;
            }

            if in_right && !in_left {
                let mut ch = Change::plain(ChangeKind::RightOnly, Importance::Major, None, None);
                ch.pointer = Some(format!("{sheet_name}!*"));
                ch.right_value = Some(sheet_name.to_string());
                all_changes.push(ch);
                equivalent = false;
                continue;
            }

            let left_sheet = if left_first.table_name.as_str() == sheet_name.as_str() {
                left_first.clone()
            } else {
                match load_projection_from_bytes(
                    &request.left.locator,
                    inputs.left,
                    &ProjectionLoadOptions {
                        container_name: Some(sheet_name.to_string()),
                        ..ProjectionLoadOptions::default()
                    },
                ) {
                    Ok(proj) => proj,
                    Err(err) => {
                        mark_structured_failure(
                            &mut res,
                            ErrorCode::DecodeError,
                            format!("workbook decode error: {err}"),
                            Side::Left,
                            ByteSpan::new(0, 0),
                            true,
                        );
                        return res;
                    }
                }
            };

            let right_sheet = if right_first.table_name.as_str() == sheet_name.as_str() {
                right_first.clone()
            } else {
                match load_projection_from_bytes(
                    &request.right.locator,
                    inputs.right,
                    &ProjectionLoadOptions {
                        container_name: Some(sheet_name.to_string()),
                        ..ProjectionLoadOptions::default()
                    },
                ) {
                    Ok(proj) => proj,
                    Err(err) => {
                        mark_structured_failure(
                            &mut res,
                            ErrorCode::DecodeError,
                            format!("workbook decode error: {err}"),
                            Side::Right,
                            ByteSpan::new(0, 0),
                            true,
                        );
                        return res;
                    }
                }
            };

            let left_has_keys = key_columns
                .iter()
                .all(|k| left_sheet.headers.iter().any(|h| h == k));
            let right_has_keys = key_columns
                .iter()
                .all(|k| right_sheet.headers.iter().any(|h| h == k));

            if left_has_keys && right_has_keys {
                keyed_sheet_count += 1;
                let left_csv = projection_to_csv_text(&left_sheet);
                let right_csv = projection_to_csv_text(&right_sheet);
                let comp = match compare_compound_csv(
                    &left_csv,
                    &right_csv,
                    &key_columns,
                    &policies,
                    CollectionSemantics::Set,
                ) {
                    Ok(comp) => comp,
                    Err(err) => {
                        let code = match &err {
                            CompoundCsvError::InvalidCsv(_) => ErrorCode::DecodeError,
                            _ => ErrorCode::InvalidRule,
                        };
                        mark_structured_failure(
                            &mut res,
                            code,
                            format!("workbook rule error: {err}"),
                            Side::Left,
                            ByteSpan::new(0, 0),
                            true,
                        );
                        return res;
                    }
                };

                if !comp.ambiguous_keys.is_empty() {
                    mark_structured_failure(
                        &mut res,
                        ErrorCode::AmbiguousKey,
                        format!(
                            "ambiguous workbook keys: {}",
                            comp.ambiguous_keys.join("; ")
                        ),
                        Side::Left,
                        ByteSpan::new(0, 0),
                        false,
                    );
                    return res;
                }

                if !comp.errors.is_empty() || !comp.complete {
                    let msg = if comp.errors.is_empty() {
                        "workbook comparison could not complete".to_string()
                    } else {
                        format!("workbook value rule errors: {}", comp.errors.join("; "))
                    };
                    mark_structured_failure(
                        &mut res,
                        ErrorCode::DecodeError,
                        msg,
                        Side::Left,
                        ByteSpan::new(0, 0),
                        true,
                    );
                    return res;
                }

                if !comp.equivalent {
                    equivalent = false;
                }

                for d in comp.column_diffs {
                    let row_key = if request.rules.compound_csv.is_none() && key_columns.len() == 1
                    {
                        d.key_label
                            .strip_prefix(&format!("{}=", key_columns[0]))
                            .unwrap_or(&d.key_label)
                            .to_string()
                    } else {
                        d.key_label
                    };
                    let kind = match (d.left_row != usize::MAX, d.right_row != usize::MAX) {
                        (true, false) => ChangeKind::LeftOnly,
                        (false, true) => ChangeKind::RightOnly,
                        _ => ChangeKind::Changed,
                    };
                    let imp = if d.within_tolerance == Some(true) {
                        Importance::Minor
                    } else {
                        Importance::Major
                    };
                    let mut ch = Change::plain(kind, imp, None, None);
                    ch.pointer = Some(format!("{sheet_name}!{}[{row_key}]", d.column));
                    ch.row_key = Some(row_key);
                    ch.column = Some(d.column);
                    ch.left_value = d.left_raw;
                    ch.right_value = d.right_raw;
                    all_changes.push(ch);
                }
            } else {
                if first_missing_key_err.is_none() {
                    first_missing_key_err = Some(format!(
                        "workbook reconcile error: missing key column(s) {key_columns:?} in sheet '{sheet_name}'"
                    ));
                }
                let before = all_changes.len();
                append_unkeyed_sheet_changes(
                    sheet_name.as_str(),
                    &left_sheet,
                    &right_sheet,
                    &mut all_changes,
                );
                if !all_changes[before..].is_empty() {
                    equivalent = false;
                }
            }
        }

        if keyed_sheet_count == 0 {
            if let Some(msg) = first_missing_key_err {
                mark_structured_failure(
                    &mut res,
                    ErrorCode::InvalidRule,
                    msg,
                    Side::Left,
                    ByteSpan::new(0, 0),
                    true,
                );
                return res;
            }
        }

        finish_structured_semantic(
            request,
            &mut res,
            Basis::CsvCells,
            false,
            all_changes,
            equivalent,
        );
        return res;
    }

    let mut all_changes: Vec<Change> = Vec::new();

    for sheet_name in all_sheets {
        if cancel.is_cancelled() {
            res.state = RunState::Cancelled;
            res.coverage.state = CoverageState::Partial;
            res.coverage.reason = Some(GapReason::Cancelled);
            return res;
        }

        let in_left = left_sheets.contains(&sheet_name);
        let in_right = right_sheets.contains(&sheet_name);

        if in_left && !in_right {
            let mut ch = Change::plain(ChangeKind::LeftOnly, Importance::Major, None, None);
            ch.pointer = Some(format!("{sheet_name}!*"));
            ch.left_value = Some(sheet_name.clone());
            all_changes.push(ch);
            continue;
        }

        if in_right && !in_left {
            let mut ch = Change::plain(ChangeKind::RightOnly, Importance::Major, None, None);
            ch.pointer = Some(format!("{sheet_name}!*"));
            ch.right_value = Some(sheet_name.clone());
            all_changes.push(ch);
            continue;
        }

        let left_sheet = if left_first.table_name == sheet_name {
            left_first.clone()
        } else {
            match load_projection_from_bytes(
                &request.left.locator,
                inputs.left,
                &ProjectionLoadOptions {
                    container_name: Some(sheet_name.clone()),
                    ..ProjectionLoadOptions::default()
                },
            ) {
                Ok(proj) => proj,
                Err(err) => {
                    mark_structured_failure(
                        &mut res,
                        ErrorCode::DecodeError,
                        format!("workbook decode error: {err}"),
                        Side::Left,
                        ByteSpan::new(0, 0),
                        true,
                    );
                    return res;
                }
            }
        };

        let right_sheet = if right_first.table_name == sheet_name {
            right_first.clone()
        } else {
            match load_projection_from_bytes(
                &request.right.locator,
                inputs.right,
                &ProjectionLoadOptions {
                    container_name: Some(sheet_name.clone()),
                    ..ProjectionLoadOptions::default()
                },
            ) {
                Ok(proj) => proj,
                Err(err) => {
                    mark_structured_failure(
                        &mut res,
                        ErrorCode::DecodeError,
                        format!("workbook decode error: {err}"),
                        Side::Right,
                        ByteSpan::new(0, 0),
                        true,
                    );
                    return res;
                }
            }
        };

        append_unkeyed_sheet_changes(
            sheet_name.as_str(),
            &left_sheet,
            &right_sheet,
            &mut all_changes,
        );
    }

    let equivalent = all_changes.is_empty();
    finish_structured_semantic(
        request,
        &mut res,
        Basis::Structured,
        false,
        all_changes,
        equivalent,
    );
    res
}

fn compare_xlsx_semantic(
    request: &CompareRequest,
    inputs: CompareInputs<'_>,
    cancel: &dyn Cancel,
    mut res: CompareResult,
) -> CompareResult {
    use diff_core::compound_csv::{
        compare_compound_csv, CollectionSemantics, ColumnPolicy, ColumnType, CompoundCsvError,
        ToleranceMode,
    };
    use diff_formats::sheet_rules::{
        compare_sheet_projections, project_csv_table, project_workbook_sheet,
        render_projection_csv, FormulaDiffKind, SheetProjection,
    };
    use diff_formats::xlsx::{
        compare_workbooks, read_workbook, CellDiffKind, SheetDiffStatus, XlsxDiffOptions,
        XlsxError, XlsxLimits, XlsxSide,
    };

    use crate::sheet_projection_loaders::detect_source_format;
    use crate::sheet_projection_types::{ProjectionLoadOptions, TableSourceFormat};

    let left_fmt = detect_source_format(
        &request.left.locator,
        inputs.left,
        &ProjectionLoadOptions::default(),
    );
    let right_fmt = detect_source_format(
        &request.right.locator,
        inputs.right,
        &ProjectionLoadOptions::default(),
    );
    if matches!(
        left_fmt,
        TableSourceFormat::Xls | TableSourceFormat::Xlsb | TableSourceFormat::Ods
    ) || matches!(
        right_fmt,
        TableSourceFormat::Xls | TableSourceFormat::Xlsb | TableSourceFormat::Ods
    ) {
        return compare_calamine_workbook_semantic(request, inputs, cancel, res);
    }

    if request.rules.csv.is_some() || request.rules.compound_csv.is_some() {
        let (key_cols, policies): (Vec<String>, Vec<ColumnPolicy>) =
            if let Some(cc) = &request.rules.compound_csv {
                (cc.key_columns.clone(), cc.policies.clone())
            } else if let Some(csv) = &request.rules.csv {
                let col_type = match csv.value_type {
                    CsvColumnType::Decimal => ColumnType::Decimal,
                    CsvColumnType::Text => ColumnType::Text,
                };
                let tol = csv
                    .absolute_tolerance
                    .as_ref()
                    .map(|s| ToleranceMode::Absolute(s.clone()));
                (
                    vec![csv.key.clone()],
                    vec![
                        ColumnPolicy {
                            name: csv.key.clone(),
                            col_type: ColumnType::Text,
                            is_key: true,
                            tolerance: None,
                            unit: None,
                        },
                        ColumnPolicy {
                            name: csv.column.clone(),
                            col_type,
                            is_key: false,
                            tolerance: tol,
                            unit: None,
                        },
                    ],
                )
            } else {
                unreachable!()
            };

        let limits = XlsxLimits::default();
        let project_side =
            |bytes: &[u8], side: Side| -> Result<SheetProjection, (ErrorCode, String)> {
                if bytes.starts_with(b"PK") {
                    let xside = match side {
                        Side::Left => XlsxSide::Left,
                        Side::Right => XlsxSide::Right,
                    };
                    let wb = read_workbook(bytes, &limits, xside).map_err(|e| {
                        (
                            ErrorCode::DecodeError,
                            format!("malformed xlsx input: {e:?}"),
                        )
                    })?;
                    let sheet = if let Some(target_sheet) = request
                        .rules
                        .container_name
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        wb.sheets
                            .iter()
                            .find(|s| s.name == target_sheet)
                            .ok_or_else(|| {
                                (
                                    ErrorCode::InvalidRule,
                                    format!(
                                        "worksheet `{target_sheet}` not found in {} workbook",
                                        side.as_str()
                                    ),
                                )
                            })?
                    } else {
                        wb.sheets.first().ok_or_else(|| {
                            (
                                ErrorCode::DecodeError,
                                "xlsx workbook has no worksheets".to_string(),
                            )
                        })?
                    };
                    project_workbook_sheet(sheet, None, &key_cols).map_err(|e| {
                        (
                            ErrorCode::InvalidRule,
                            format!("sheet projection error: {e:?}"),
                        )
                    })
                } else {
                    let text = std::str::from_utf8(bytes).map_err(|e| {
                        (
                            ErrorCode::DecodeError,
                            format!("invalid UTF-8 in tabular input: {e}"),
                        )
                    })?;
                    project_csv_table(text, "sheet", &key_cols).map_err(|e| {
                        (
                            ErrorCode::DecodeError,
                            format!("csv projection error: {e:?}"),
                        )
                    })
                }
            };

        let left_proj = match project_side(inputs.left, Side::Left) {
            Ok(p) => p,
            Err((code, msg)) => {
                mark_structured_failure(&mut res, code, msg, Side::Left, ByteSpan::new(0, 0), true);
                return res;
            }
        };
        let right_proj = match project_side(inputs.right, Side::Right) {
            Ok(p) => p,
            Err((code, msg)) => {
                mark_structured_failure(
                    &mut res,
                    code,
                    msg,
                    Side::Right,
                    ByteSpan::new(0, 0),
                    true,
                );
                return res;
            }
        };
        if cancel.is_cancelled() {
            res.state = RunState::Cancelled;
            res.coverage.state = CoverageState::Partial;
            res.coverage.reason = Some(GapReason::Cancelled);
            return res;
        }
        let report = compare_sheet_projections(&left_proj, &right_proj, &key_cols, &policies);
        let left_csv = render_projection_csv(&left_proj);
        let right_csv = render_projection_csv(&right_proj);
        let comp = match compare_compound_csv(
            &left_csv,
            &right_csv,
            &key_cols,
            &policies,
            CollectionSemantics::Set,
        ) {
            Ok(c) => c,
            Err(err) => {
                let code = match err {
                    CompoundCsvError::InvalidCsv(_) => ErrorCode::DecodeError,
                    _ => ErrorCode::InvalidRule,
                };
                mark_structured_failure(
                    &mut res,
                    code,
                    format!("workbook rule error: {err}"),
                    Side::Left,
                    ByteSpan::new(0, 0),
                    true,
                );
                return res;
            }
        };
        if !comp.ambiguous_keys.is_empty() {
            mark_structured_failure(
                &mut res,
                ErrorCode::AmbiguousKey,
                format!(
                    "ambiguous workbook keys: {}",
                    comp.ambiguous_keys.join("; ")
                ),
                Side::Left,
                ByteSpan::new(0, 0),
                false,
            );
            return res;
        }
        if !comp.errors.is_empty() {
            mark_structured_failure(
                &mut res,
                ErrorCode::DecodeError,
                format!("workbook value rule errors: {}", comp.errors.join("; ")),
                Side::Left,
                ByteSpan::new(0, 0),
                true,
            );
            return res;
        }
        let mut partial = false;
        let mut has_major = false;
        let mut formula_cells: std::collections::BTreeSet<(String, String)> =
            std::collections::BTreeSet::new();
        let mut all_changes: Vec<Change> = Vec::new();
        for d in report.diffs {
            if d.kind == FormulaDiffKind::ValueMismatch {
                continue;
            }
            formula_cells.insert((d.key.clone(), d.column.clone()));
            let imp = match d.kind {
                FormulaDiffKind::SameResultDifferentFormula
                | FormulaDiffKind::FormatUnrepresentable => Importance::Minor,
                FormulaDiffKind::ExternalLinkOrMacroBlocked
                | FormulaDiffKind::MissingCachedResult
                | FormulaDiffKind::SameFormulaDifferentCache => {
                    partial = true;
                    has_major = true;
                    Importance::Major
                }
                _ => {
                    has_major = true;
                    Importance::Major
                }
            };
            let mut ch = Change::plain(ChangeKind::Changed, imp, None, None);
            ch.pointer = Some(format!("{}[{}]", d.column, d.key));
            ch.row_key = Some(d.key);
            ch.column = Some(d.column);
            ch.left_value = d.left_origin.as_ref().map(|o| format!("{o:?}"));
            ch.right_value = d.right_origin.as_ref().map(|o| format!("{o:?}"));
            all_changes.push(ch);
        }
        for d in comp.column_diffs {
            let row_key = if request.rules.compound_csv.is_none() && key_cols.len() == 1 {
                d.key_label
                    .strip_prefix(&format!("{}=", key_cols[0]))
                    .unwrap_or(&d.key_label)
                    .to_string()
            } else {
                d.key_label
            };
            if formula_cells.contains(&(row_key.clone(), d.column.clone())) {
                continue;
            }
            let imp = if d.within_tolerance == Some(true) {
                Importance::Minor
            } else {
                has_major = true;
                Importance::Major
            };
            let mut ch = Change::plain(ChangeKind::Changed, imp, None, None);
            ch.pointer = Some(format!("{}[{row_key}]", d.column));
            ch.row_key = Some(row_key);
            ch.column = Some(d.column);
            ch.left_value = d.left_raw;
            ch.right_value = d.right_raw;
            all_changes.push(ch);
        }
        let eq = !partial && !has_major && comp.equivalent;
        finish_structured_semantic(request, &mut res, Basis::CsvCells, partial, all_changes, eq);
        return res;
    }

    let opts = XlsxDiffOptions::default();
    let report = match compare_workbooks(inputs.left, inputs.right, &opts) {
        Ok(r) => r,
        Err(err) => {
            let (code, side) = match &err {
                XlsxError::BudgetExceeded { side, .. } => (
                    ErrorCode::LimitExceeded,
                    side.map_or(Side::Left, |s| match s {
                        XlsxSide::Left => Side::Left,
                        XlsxSide::Right => Side::Right,
                    }),
                ),
                XlsxError::InvalidZip { .. }
                | XlsxError::UnsupportedCompression { .. }
                | XlsxError::MissingPart { .. }
                | XlsxError::InvalidWorkbook { .. } => (ErrorCode::DecodeError, Side::Left),
            };
            mark_structured_failure(
                &mut res,
                code,
                format!("xlsx error: {err:?}"),
                side,
                ByteSpan::new(0, 0),
                true,
            );
            return res;
        }
    };
    if cancel.is_cancelled() {
        res.state = RunState::Cancelled;
        res.coverage.state = CoverageState::Partial;
        res.coverage.reason = Some(GapReason::Cancelled);
        return res;
    }
    let requested_sheet = request
        .rules
        .container_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(target) = requested_sheet {
        if !report.sheets.iter().any(|s| s.name == target) {
            mark_structured_failure(
                &mut res,
                ErrorCode::InvalidRule,
                format!("worksheet `{target}` not found in either workbook"),
                Side::Left,
                ByteSpan::new(0, 0),
                true,
            );
            return res;
        }
    }
    let uncovered_formula_sheets: Vec<String> = report
        .uncovered_formula_sheets
        .iter()
        .filter(|name| requested_sheet.is_none_or(|target| name.as_str() == target))
        .cloned()
        .collect();
    let partial = !uncovered_formula_sheets.is_empty();
    let mut all_changes: Vec<Change> = report
        .cell_diffs
        .iter()
        .filter(|c| requested_sheet.is_none_or(|target| c.sheet == target))
        .map(|c| {
            let kind = match c.kind {
                CellDiffKind::LeftOnly => ChangeKind::LeftOnly,
                CellDiffKind::RightOnly => ChangeKind::RightOnly,
                _ => ChangeKind::Changed,
            };
            let imp = if matches!(c.kind, CellDiffKind::FormulaOnlyChange) {
                Importance::Minor
            } else {
                Importance::Major
            };
            let mut ch = Change::plain(kind, imp, None, None);
            ch.pointer = Some(format!("{}!{}", c.sheet, c.reference));
            ch.column = Some(c.reference.clone());
            ch.left_value = c.left_value.clone().or_else(|| c.left_formula.clone());
            ch.right_value = c.right_value.clone().or_else(|| c.right_formula.clone());
            ch.left_type = c.left_formula.clone();
            ch.right_type = c.right_formula.clone();
            ch
        })
        .collect();
    for s in report
        .sheets
        .iter()
        .filter(|s| requested_sheet.is_none_or(|target| s.name == target))
    {
        if matches!(
            s.status,
            SheetDiffStatus::LeftOnly | SheetDiffStatus::RightOnly
        ) && !all_changes.iter().any(|c| {
            c.pointer
                .as_deref()
                .is_some_and(|p| p.starts_with(&format!("{}!", s.name)))
        }) {
            let kind = if s.status == SheetDiffStatus::LeftOnly {
                ChangeKind::LeftOnly
            } else {
                ChangeKind::RightOnly
            };
            let mut ch = Change::plain(kind, Importance::Major, None, None);
            ch.pointer = Some(format!("{}!*", s.name));
            ch.left_value = s.left_position.map(|p| p.to_string());
            ch.right_value = s.right_position.map(|p| p.to_string());
            all_changes.push(ch);
        }
    }
    let eq = if requested_sheet.is_some() {
        !partial
            && all_changes
                .iter()
                .all(|c| c.importance == Importance::Minor)
    } else {
        report.equivalent
            && !partial
            && all_changes
                .iter()
                .all(|c| c.importance == Importance::Minor)
    };
    finish_structured_semantic(
        request,
        &mut res,
        Basis::Structured,
        partial,
        all_changes,
        eq,
    );
    res
}

fn compare_html_table_semantic(
    request: &CompareRequest,
    inputs: CompareInputs<'_>,
    cancel: &dyn Cancel,
    mut res: CompareResult,
) -> CompareResult {
    use diff_formats::html_table::{
        compare_html_tables, decode_html_bytes, extract_html_tables, HtmlCellDiffKind,
        HtmlTableOptions, HtmlTableStatus,
    };

    let left_str = match decode_html_bytes(inputs.left) {
        Ok((text, _encoding)) => text,
        Err(e) => {
            mark_structured_failure(
                &mut res,
                ErrorCode::DecodeError,
                format!("unable to decode HTML left input: {e}"),
                Side::Left,
                ByteSpan::new(0, inputs.left.len() as u64),
                true,
            );
            return res;
        }
    };
    let right_str = match decode_html_bytes(inputs.right) {
        Ok((text, _encoding)) => text,
        Err(e) => {
            mark_structured_failure(
                &mut res,
                ErrorCode::DecodeError,
                format!("unable to decode HTML right input: {e}"),
                Side::Right,
                ByteSpan::new(0, inputs.right.len() as u64),
                true,
            );
            return res;
        }
    };
    let opts = HtmlTableOptions::default();
    if extract_html_tables(&left_str, &opts).is_empty() {
        mark_structured_failure(
            &mut res,
            ErrorCode::DecodeError,
            "no valid <table> found in left HTML input".to_string(),
            Side::Left,
            ByteSpan::new(0, 0),
            true,
        );
        return res;
    }
    if extract_html_tables(&right_str, &opts).is_empty() {
        mark_structured_failure(
            &mut res,
            ErrorCode::DecodeError,
            "no valid <table> found in right HTML input".to_string(),
            Side::Right,
            ByteSpan::new(0, 0),
            true,
        );
        return res;
    }
    if cancel.is_cancelled() {
        res.state = RunState::Cancelled;
        res.coverage.state = CoverageState::Partial;
        res.coverage.reason = Some(GapReason::Cancelled);
        return res;
    }
    let report = compare_html_tables(&left_str, &right_str, &opts);
    let mut partial = false;
    let mut all_changes = Vec::new();
    for t in &report.table_diffs {
        if t.status == HtmlTableStatus::AmbiguousIdentity {
            partial = true;
            let mut ch = Change::plain(ChangeKind::Changed, Importance::Major, None, None);
            ch.pointer = Some("table/ambiguous".to_string());
            ch.left_value = Some("ambiguous_unkeyed_table".to_string());
            all_changes.push(ch);
            continue;
        }
        if matches!(
            t.status,
            HtmlTableStatus::MissingLeft | HtmlTableStatus::MissingRight
        ) && t.cell_diffs.is_empty()
        {
            let kind = if t.status == HtmlTableStatus::MissingLeft {
                ChangeKind::RightOnly
            } else {
                ChangeKind::LeftOnly
            };
            let left = t.left_span.map(|s| Location {
                span: ByteSpan::new(s.start as u64, s.end as u64),
                line: Some(line_at_offset(left_str.as_bytes(), s.start)),
                normalized: None,
            });
            let right = t.right_span.map(|s| Location {
                span: ByteSpan::new(s.start as u64, s.end as u64),
                line: Some(line_at_offset(right_str.as_bytes(), s.start)),
                normalized: None,
            });
            let mut ch = Change::plain(kind, Importance::Major, left, right);
            ch.pointer = Some(format!("{:?}", t.identity));
            all_changes.push(ch);
            continue;
        }
        for c in &t.cell_diffs {
            let kind = match c.kind {
                HtmlCellDiffKind::LeftOnly => ChangeKind::LeftOnly,
                HtmlCellDiffKind::RightOnly => ChangeKind::RightOnly,
                HtmlCellDiffKind::TextChanged
                | HtmlCellDiffKind::SpanChanged
                | HtmlCellDiffKind::HeaderChanged => ChangeKind::Changed,
            };
            let left = c.left_span.map(|s| Location {
                span: ByteSpan::new(s.start as u64, s.end as u64),
                line: Some(line_at_offset(left_str.as_bytes(), s.start)),
                normalized: None,
            });
            let right = c.right_span.map(|s| Location {
                span: ByteSpan::new(s.start as u64, s.end as u64),
                line: Some(line_at_offset(right_str.as_bytes(), s.start)),
                normalized: None,
            });
            let mut ch = Change::plain(kind, Importance::Major, left, right);
            ch.pointer = Some(format!("{}[r{},c{}]", c.table_key, c.row, c.col));
            ch.row_key = Some(c.table_key.clone());
            ch.column = Some(format!("r{},c{}", c.row, c.col));
            ch.left_value = c.left_text.clone();
            ch.right_value = c.right_text.clone();
            all_changes.push(ch);
        }
    }
    finish_structured_semantic(
        request,
        &mut res,
        Basis::Structured,
        partial,
        all_changes,
        report.equivalent && !partial,
    );
    res
}

fn compare_image_semantic(
    request: &CompareRequest,
    inputs: CompareInputs<'_>,
    cancel: &dyn Cancel,
    mut res: CompareResult,
) -> CompareResult {
    use diff_formats::image::{compare_images, ImageDiffOptions, ImageError, PixelDiffImportance};

    let opts = ImageDiffOptions::default();
    let report = match compare_images(inputs.left, inputs.right, &opts) {
        Ok(r) => r,
        Err(err) => {
            let code = match err {
                ImageError::BudgetExceeded => ErrorCode::LimitExceeded,
                ImageError::Unsupported(_) | ImageError::Malformed(_) => ErrorCode::DecodeError,
            };
            mark_structured_failure(
                &mut res,
                code,
                format!("image error: {err}"),
                Side::Left,
                ByteSpan::new(0, 0),
                true,
            );
            return res;
        }
    };
    if cancel.is_cancelled() {
        res.state = RunState::Cancelled;
        res.coverage.state = CoverageState::Partial;
        res.coverage.reason = Some(GapReason::Cancelled);
        return res;
    }
    let partial = report.uncovered_pixels > 0
        || report.truncated_or_exceeded
        || report.changes.iter().any(|p| {
            matches!(
                p.importance,
                PixelDiffImportance::UncoveredTruncated | PixelDiffImportance::UncoveredOutOfBounds
            )
        });
    let all_changes: Vec<Change> = report
        .changes
        .iter()
        .map(|p| {
            let imp = match p.importance {
                PixelDiffImportance::EquivalentWithinTolerance | PixelDiffImportance::Minor => {
                    Importance::Minor
                }
                PixelDiffImportance::Major
                | PixelDiffImportance::UncoveredTruncated
                | PixelDiffImportance::UncoveredOutOfBounds => Importance::Major,
            };
            let mut ch = Change::plain(ChangeKind::Changed, imp, None, None);
            ch.pointer = Some(format!("pixel({},{})", p.x, p.y));
            ch.left_value = Some(format!("{:?}", p.left_rgba));
            ch.right_value = Some(format!("{:?}", p.right_rgba));
            ch
        })
        .collect();
    finish_structured_semantic(
        request,
        &mut res,
        Basis::Structured,
        partial,
        all_changes,
        report.equivalent && !partial,
    );
    res
}

fn compare_records_semantic(
    request: &CompareRequest,
    inputs: CompareInputs<'_>,
    cancel: &dyn Cancel,
    mut res: CompareResult,
) -> CompareResult {
    use diff_formats::records::{
        decode_reg_bytes, diff_media_tags, diff_pe_versions, diff_reg_exports, RecordSupportStatus,
    };

    let report = if inputs.left.starts_with(b"MZ") || inputs.right.starts_with(b"MZ") {
        diff_pe_versions(inputs.left, inputs.right)
    } else if inputs.left.starts_with(b"ID3")
        || inputs.right.starts_with(b"ID3")
        || inputs.left.starts_with(b"TAG")
        || inputs.right.starts_with(b"TAG")
    {
        diff_media_tags(inputs.left, inputs.right)
    } else {
        let l = match decode_reg_bytes(inputs.left) {
            Ok(text) => text,
            Err(e) => {
                mark_structured_failure(
                    &mut res,
                    ErrorCode::DecodeError,
                    format!("unable to decode records left input: {e}"),
                    Side::Left,
                    ByteSpan::new(0, inputs.left.len() as u64),
                    true,
                );
                return res;
            }
        };
        let r = match decode_reg_bytes(inputs.right) {
            Ok(text) => text,
            Err(e) => {
                mark_structured_failure(
                    &mut res,
                    ErrorCode::DecodeError,
                    format!("unable to decode records right input: {e}"),
                    Side::Right,
                    ByteSpan::new(0, inputs.right.len() as u64),
                    true,
                );
                return res;
            }
        };
        let has_reg_syntax = |text: &str| {
            text.lines().any(|line| {
                let t = line.trim();
                t.starts_with("Windows Registry Editor")
                    || t.starts_with("REGEDIT4")
                    || (t.starts_with('[') && t.ends_with(']') && t.len() > 2)
            })
        };
        if !has_reg_syntax(&l) {
            mark_structured_failure(
                &mut res,
                ErrorCode::DecodeError,
                "unrecognized structured record or registry export".to_string(),
                Side::Left,
                ByteSpan::new(0, 0),
                true,
            );
            return res;
        }
        if !has_reg_syntax(&r) {
            mark_structured_failure(
                &mut res,
                ErrorCode::DecodeError,
                "unrecognized structured record or registry export".to_string(),
                Side::Right,
                ByteSpan::new(0, 0),
                true,
            );
            return res;
        }
        diff_reg_exports(&l, &r)
    };
    if cancel.is_cancelled() {
        res.state = RunState::Cancelled;
        res.coverage.state = CoverageState::Partial;
        res.coverage.reason = Some(GapReason::Cancelled);
        return res;
    }
    if report.support_status != RecordSupportStatus::Supported {
        mark_structured_failure(
            &mut res,
            ErrorCode::DecodeError,
            format!("records parse failed: {}", report.warnings.join("; ")),
            Side::Left,
            ByteSpan::new(0, 0),
            true,
        );
        return res;
    }
    let all_changes: Vec<Change> = report
        .diffs
        .iter()
        .map(|d| {
            let kind = match (&d.left_value, &d.right_value) {
                (Some(_), None) => ChangeKind::LeftOnly,
                (None, Some(_)) => ChangeKind::RightOnly,
                _ => ChangeKind::Changed,
            };
            let leaf = d.key.rsplit('\\').next().unwrap_or(&d.key);
            let left = d
                .left_value
                .as_deref()
                .and_then(|_| locate_needle(inputs.left, leaf));
            let right = d
                .right_value
                .as_deref()
                .and_then(|_| locate_needle(inputs.right, leaf));
            let mut ch = Change::plain(kind, Importance::Major, left, right);
            ch.pointer = Some(d.key.clone());
            ch.row_key = Some(d.key.clone());
            ch.left_type = d.left_value.as_ref().map(|_| d.kind.clone());
            ch.right_type = d.right_value.as_ref().map(|_| d.kind.clone());
            ch.left_value = d.left_value.clone();
            ch.right_value = d.right_value.clone();
            ch
        })
        .collect();
    finish_structured_semantic(
        request,
        &mut res,
        Basis::Structured,
        false,
        all_changes,
        report.equivalent,
    );
    res
}

fn compare_document_semantic(
    request: &CompareRequest,
    inputs: CompareInputs<'_>,
    cancel: &dyn Cancel,
    mut res: CompareResult,
) -> CompareResult {
    use diff_formats::document::{
        diff_doc, diff_docx, diff_pdf, diff_pptx, extract_doc_parts, extract_docx_parts,
        extract_pptx_parts, is_legacy_doc_package, is_pptx_package, DocumentCoverage,
        DocumentExtractError, DocumentExtractLimits,
    };

    let limits = DocumentExtractLimits::default();
    let is_pdf = inputs.left.starts_with(b"%PDF-") || inputs.right.starts_with(b"%PDF-");
    let is_pptx = is_pptx_package(inputs.left) || is_pptx_package(inputs.right);
    let is_doc = is_legacy_doc_package(inputs.left) || is_legacy_doc_package(inputs.right);
    let report = if is_pdf {
        if !inputs.left.starts_with(b"%PDF-") {
            mark_structured_failure(
                &mut res,
                ErrorCode::DecodeError,
                "invalid PDF left document".to_string(),
                Side::Left,
                ByteSpan::new(0, 0),
                true,
            );
            return res;
        }
        if !inputs.right.starts_with(b"%PDF-") {
            mark_structured_failure(
                &mut res,
                ErrorCode::DecodeError,
                "invalid PDF right document".to_string(),
                Side::Right,
                ByteSpan::new(0, 0),
                true,
            );
            return res;
        }
        let report = diff_pdf(inputs.left, inputs.right, &limits);
        if let DocumentCoverage::Partial { failed_scopes } = &report.coverage {
            if failed_scopes
                .iter()
                .any(|s| s == "pdf:left-invalid-header" || s == "pdf:left-invalid-container")
            {
                mark_structured_failure(
                    &mut res,
                    ErrorCode::DecodeError,
                    "invalid PDF left document".to_string(),
                    Side::Left,
                    ByteSpan::new(0, 0),
                    true,
                );
                return res;
            }
            if failed_scopes
                .iter()
                .any(|s| s == "pdf:right-invalid-header" || s == "pdf:right-invalid-container")
            {
                mark_structured_failure(
                    &mut res,
                    ErrorCode::DecodeError,
                    "invalid PDF right document".to_string(),
                    Side::Right,
                    ByteSpan::new(0, 0),
                    true,
                );
                return res;
            }
        }
        report
    } else if is_pptx {
        for (side, bytes) in [(Side::Left, inputs.left), (Side::Right, inputs.right)] {
            match extract_pptx_parts(bytes, &limits) {
                Ok(ex) if !ex.parts.is_empty() => {}
                Ok(_) => {
                    mark_structured_failure(
                        &mut res,
                        ErrorCode::DecodeError,
                        "presentation container contains no extractable slide parts".to_string(),
                        side,
                        ByteSpan::new(0, 0),
                        true,
                    );
                    return res;
                }
                Err(DocumentExtractError::BudgetExceeded(m)) => {
                    mark_structured_failure(
                        &mut res,
                        ErrorCode::LimitExceeded,
                        m,
                        side,
                        ByteSpan::new(0, 0),
                        true,
                    );
                    return res;
                }
                Err(err) => {
                    mark_structured_failure(
                        &mut res,
                        ErrorCode::DecodeError,
                        err.to_string(),
                        side,
                        ByteSpan::new(0, 0),
                        true,
                    );
                    return res;
                }
            }
        }
        diff_pptx(inputs.left, inputs.right, &limits)
    } else if is_doc {
        for (side, bytes) in [(Side::Left, inputs.left), (Side::Right, inputs.right)] {
            match extract_doc_parts(bytes, &limits) {
                Ok(ex) if !ex.parts.is_empty() => {}
                Ok(_) => {
                    mark_structured_failure(
                        &mut res,
                        ErrorCode::DecodeError,
                        "legacy document container contains no extractable text parts".to_string(),
                        side,
                        ByteSpan::new(0, 0),
                        true,
                    );
                    return res;
                }
                Err(DocumentExtractError::BudgetExceeded(m)) => {
                    mark_structured_failure(
                        &mut res,
                        ErrorCode::LimitExceeded,
                        m,
                        side,
                        ByteSpan::new(0, 0),
                        true,
                    );
                    return res;
                }
                Err(err) => {
                    mark_structured_failure(
                        &mut res,
                        ErrorCode::DecodeError,
                        err.to_string(),
                        side,
                        ByteSpan::new(0, 0),
                        true,
                    );
                    return res;
                }
            }
        }
        diff_doc(inputs.left, inputs.right, &limits)
    } else {
        for (side, bytes) in [(Side::Left, inputs.left), (Side::Right, inputs.right)] {
            match extract_docx_parts(bytes, &limits) {
                Ok(ex) if !ex.parts.is_empty() => {}
                Ok(_) => {
                    mark_structured_failure(
                        &mut res,
                        ErrorCode::DecodeError,
                        "document container contains no extractable text parts".to_string(),
                        side,
                        ByteSpan::new(0, 0),
                        true,
                    );
                    return res;
                }
                Err(DocumentExtractError::BudgetExceeded(m)) => {
                    mark_structured_failure(
                        &mut res,
                        ErrorCode::LimitExceeded,
                        m,
                        side,
                        ByteSpan::new(0, 0),
                        true,
                    );
                    return res;
                }
                Err(err) => {
                    mark_structured_failure(
                        &mut res,
                        ErrorCode::DecodeError,
                        err.to_string(),
                        side,
                        ByteSpan::new(0, 0),
                        true,
                    );
                    return res;
                }
            }
        }
        diff_docx(inputs.left, inputs.right, &limits)
    };
    if cancel.is_cancelled() {
        res.state = RunState::Cancelled;
        res.coverage.state = CoverageState::Partial;
        res.coverage.reason = Some(GapReason::Cancelled);
        return res;
    }
    let partial = report.truncated
        || report.coverage_incomplete
        || report.coverage != DocumentCoverage::Complete;
    let mut all_changes: Vec<Change> = report
        .part_diffs
        .iter()
        .filter(|p| p.status != "identical")
        .map(|p| {
            let imp = if p.visible_text_differs {
                Importance::Major
            } else {
                Importance::Minor
            };
            let mut ch = Change::plain(ChangeKind::Changed, imp, None, None);
            ch.pointer = Some(p.part_name.clone());
            ch.left_value = Some(p.status.clone());
            ch.right_value = Some(format!(
                "text={},struct={}",
                p.visible_text_differs, p.structure_or_style_differs
            ));
            ch
        })
        .collect();
    if partial {
        let warning = report
            .warnings
            .iter()
            .map(|w| w.trim())
            .find(|w| !w.is_empty());
        if let Some(warning) = warning {
            if let Some(ch) = all_changes
                .iter_mut()
                .find(|c| c.left_value.as_deref() == Some("undecodable"))
            {
                let current = ch.right_value.as_deref().unwrap_or("");
                ch.right_value = Some(format!("{current}; {warning}"));
            } else if all_changes.is_empty() {
                let mut ch = Change::plain(ChangeKind::Changed, Importance::Minor, None, None);
                ch.pointer = Some("coverage:partial".to_string());
                ch.left_value = Some("partial".to_string());
                ch.right_value = Some(warning.to_string());
                all_changes.push(ch);
            }
        }
        res.errors
            .extend(aggregate_document_warnings(&report.warnings));
    }
    let eq = !partial
        && report.visible_text_equivalent
        && all_changes
            .iter()
            .all(|c| c.importance == Importance::Minor);
    finish_structured_semantic(
        request,
        &mut res,
        Basis::Structured,
        partial,
        all_changes,
        eq,
    );
    res
}

const MAX_DOCUMENT_WARNING_ERRORS: usize = 16;

#[derive(PartialEq, Eq)]
enum DocumentWarningGroupKey {
    Scoped(String),
    Undecodable,
    Presence(&'static str),
    Other(String),
}

struct DocumentWarningGroup {
    key: DocumentWarningGroupKey,
    left_seen: bool,
    right_seen: bool,
    scopes: Vec<String>,
}

fn classify_document_warning_code(message: &str) -> ErrorCode {
    let lower = message.to_ascii_lowercase();
    if lower.contains("budget") || lower.contains("max_members") || lower.contains("exceeded") {
        ErrorCode::LimitExceeded
    } else if lower.contains("encrypted")
        || lower.contains("corrupt")
        || lower.contains("ocr model load failed")
        || lower.contains("ocr image decode failed")
        || lower.contains("ocr inference failed")
        || lower.contains("extraction failed")
    {
        ErrorCode::DecodeError
    } else if message.contains("OCR models not found")
        || message.contains("DIFFSPAN_OCR_MODEL_DIR")
        || lower.contains("no recognizable ocr text")
        || lower.contains("without extractable text layer")
        || message.contains("Word 6.0/95")
        || lower.contains("not covered")
        || lower.contains("undecodable on one or both sides")
        || lower.contains("present on only one side")
    {
        ErrorCode::UnsupportedFormat
    } else {
        ErrorCode::DecodeError
    }
}

fn format_scope_samples(scopes: &[String]) -> String {
    let mut sorted = scopes.iter().map(String::as_str).collect::<Vec<_>>();
    sorted.sort_by_key(|scope| {
        match scope
            .strip_prefix("page:")
            .and_then(|n| n.parse::<u64>().ok())
        {
            Some(page_num) => (0u8, page_num, *scope),
            None => (1u8, 0u64, *scope),
        }
    });
    let mut samples = sorted
        .iter()
        .take(3)
        .copied()
        .collect::<Vec<_>>()
        .join(", ");
    if sorted.len() > 3 {
        samples.push_str(", ...");
    }
    samples
}

fn parse_side_scoped_warning(trimmed: &str) -> Option<(Side, &str, &str)> {
    let (side, rest) = trimmed
        .strip_prefix("left ")
        .map(|rest| (Side::Left, rest))
        .or_else(|| {
            trimmed
                .strip_prefix("right ")
                .map(|rest| (Side::Right, rest))
        })?;
    if !rest.ends_with(')') {
        return None;
    }
    let (scope, reason_with_paren) = rest.split_once(" (")?;
    if scope.is_empty() || scope.chars().any(char::is_whitespace) {
        return None;
    }
    let reason = reason_with_paren.strip_suffix(')')?.trim();
    if reason.is_empty() {
        return None;
    }
    Some((side, scope, reason))
}

fn aggregate_document_warnings(warnings: &[String]) -> Vec<CompareError> {
    const PAGE_ONLY_SCOPE_PREFIX: &str = "page scope present on only one side: ";
    const PART_ONLY_SCOPE_PREFIX: &str = "part present on only one side: ";

    fn find_or_push(groups: &mut Vec<DocumentWarningGroup>, key: DocumentWarningGroupKey) -> usize {
        if let Some(index) = groups.iter().position(|group| group.key == key) {
            index
        } else {
            groups.push(DocumentWarningGroup {
                key,
                left_seen: false,
                right_seen: false,
                scopes: Vec::new(),
            });
            groups.len() - 1
        }
    }

    let mut groups: Vec<DocumentWarningGroup> = Vec::new();
    for raw_warning in warnings {
        let trimmed = raw_warning.trim();
        if trimmed.is_empty() {
            continue;
        }

        if let Some((side, scope, reason)) = parse_side_scoped_warning(trimmed) {
            let index = find_or_push(
                &mut groups,
                DocumentWarningGroupKey::Scoped(reason.to_string()),
            );
            let group = &mut groups[index];
            match side {
                Side::Left => group.left_seen = true,
                Side::Right => group.right_seen = true,
            }
            if !group.scopes.iter().any(|existing| existing == scope) {
                group.scopes.push(scope.to_string());
            }
            continue;
        }

        if let Some(scope) = trimmed
            .strip_prefix("scope ")
            .and_then(|rest| rest.strip_suffix(" undecodable on one or both sides"))
            .filter(|scope| !scope.is_empty())
        {
            let index = find_or_push(&mut groups, DocumentWarningGroupKey::Undecodable);
            let group = &mut groups[index];
            if !group.scopes.iter().any(|existing| existing == scope) {
                group.scopes.push(scope.to_string());
            }
            continue;
        }

        let presence = trimmed
            .strip_prefix(PAGE_ONLY_SCOPE_PREFIX)
            .map(|scope| (PAGE_ONLY_SCOPE_PREFIX, scope))
            .or_else(|| {
                trimmed
                    .strip_prefix(PART_ONLY_SCOPE_PREFIX)
                    .map(|scope| (PART_ONLY_SCOPE_PREFIX, scope))
            })
            .filter(|(_, scope)| !scope.is_empty());
        if let Some((prefix, scope)) = presence {
            let index = find_or_push(&mut groups, DocumentWarningGroupKey::Presence(prefix));
            let group = &mut groups[index];
            if !group.scopes.iter().any(|existing| existing == scope) {
                group.scopes.push(scope.to_string());
            }
            continue;
        }

        find_or_push(
            &mut groups,
            DocumentWarningGroupKey::Other(trimmed.to_string()),
        );
    }

    let mut aggregated = Vec::with_capacity(groups.len());
    for group in groups {
        match group.key {
            DocumentWarningGroupKey::Scoped(reason) => {
                let side = match (group.left_seen, group.right_seen) {
                    (true, false) => Some(Side::Left),
                    (false, true) => Some(Side::Right),
                    _ => None,
                };
                let message = if group.scopes.len() <= 1 {
                    format!("{reason} ({})", group.scopes[0])
                } else {
                    format!(
                        "{reason} ({} scopes affected: {})",
                        group.scopes.len(),
                        format_scope_samples(&group.scopes)
                    )
                };
                aggregated.push(CompareError {
                    code: classify_document_warning_code(&reason),
                    message,
                    side,
                    span: None,
                    limit: None,
                });
            }
            DocumentWarningGroupKey::Undecodable => {
                let message = if group.scopes.len() == 1 {
                    format!("scope {} undecodable on one or both sides", group.scopes[0])
                } else {
                    format!(
                        "undecodable on one or both sides ({} scopes affected: {})",
                        group.scopes.len(),
                        format_scope_samples(&group.scopes)
                    )
                };
                aggregated.push(CompareError {
                    code: ErrorCode::UnsupportedFormat,
                    message,
                    side: None,
                    span: None,
                    limit: None,
                });
            }
            DocumentWarningGroupKey::Presence(prefix) => {
                let message = if group.scopes.len() == 1 {
                    format!("{prefix}{}", group.scopes[0])
                } else {
                    format!(
                        "{} ({} scopes affected: {})",
                        prefix.trim_end_matches([' ', ':']),
                        group.scopes.len(),
                        format_scope_samples(&group.scopes)
                    )
                };
                aggregated.push(CompareError {
                    code: ErrorCode::UnsupportedFormat,
                    message,
                    side: None,
                    span: None,
                    limit: None,
                });
            }
            DocumentWarningGroupKey::Other(message) => {
                let side = if message.starts_with("left ") {
                    Some(Side::Left)
                } else if message.starts_with("right ") {
                    Some(Side::Right)
                } else {
                    None
                };
                let code = classify_document_warning_code(&message);
                aggregated.push(CompareError {
                    code,
                    message,
                    side,
                    span: None,
                    limit: None,
                });
            }
        }
    }

    if aggregated.len() > MAX_DOCUMENT_WARNING_ERRORS {
        let folded = aggregated.len() - MAX_DOCUMENT_WARNING_ERRORS;
        aggregated.truncate(MAX_DOCUMENT_WARNING_ERRORS);
        aggregated.push(CompareError {
            code: ErrorCode::UnsupportedFormat,
            message: format!("... and {folded} additional document warnings folded"),
            side: None,
            span: None,
            limit: None,
        });
    }

    aggregated
}

fn compare_archive_semantic(
    request: &CompareRequest,
    inputs: CompareInputs<'_>,
    cancel: &dyn Cancel,
    mut res: CompareResult,
) -> CompareResult {
    use diff_formats::archive::{compare_archives, ArchiveLimits, MemberDiffKind};

    let report = compare_archives(inputs.left, inputs.right, &ArchiveLimits::default());
    if cancel.is_cancelled() {
        res.state = RunState::Cancelled;
        res.coverage.state = CoverageState::Partial;
        res.coverage.reason = Some(GapReason::Cancelled);
        return res;
    }
    if !report.complete_coverage && !report.budget_exceeded {
        mark_structured_failure(
            &mut res,
            ErrorCode::DecodeError,
            "malformed archive container could not be decoded completely".to_string(),
            Side::Left,
            ByteSpan::new(0, 0),
            true,
        );
        return res;
    }
    let partial = report.budget_exceeded || !report.complete_coverage;
    let all_changes: Vec<Change> = report
        .member_diffs
        .iter()
        .filter(|m| m.kind != MemberDiffKind::Identical)
        .map(|m| {
            let kind = match m.kind {
                MemberDiffKind::LeftOnly => ChangeKind::LeftOnly,
                MemberDiffKind::RightOnly => ChangeKind::RightOnly,
                _ => ChangeKind::Changed,
            };
            let mut ch = Change::plain(kind, Importance::Major, None, None);
            ch.pointer = Some(m.member_path.clone());
            ch.row_key = Some(m.member_path.clone());
            ch.left_value = m.left_uncompressed_bytes.map(|n| n.to_string());
            ch.right_value = m.right_uncompressed_bytes.map(|n| n.to_string());
            ch
        })
        .collect();
    finish_structured_semantic(
        request,
        &mut res,
        Basis::Structured,
        partial,
        all_changes,
        !partial && report.decoded_members_equivalent,
    );
    res
}

/// Infer a syntax engine language identifier from a scope path's extension.
///
/// Unknown or extension-less scopes default to `"rust"` so legacy `.syntax.rs`
/// routing behaviour is preserved.
fn infer_syntax_language(scope: &str) -> &'static str {
    let lower = scope.to_ascii_lowercase();
    if lower.ends_with(".syntax.rs") || lower.ends_with(".rs") {
        "rust"
    } else if lower.ends_with(".py") {
        "python"
    } else if lower.ends_with(".js")
        || lower.ends_with(".mjs")
        || lower.ends_with(".cjs")
        || lower.ends_with(".jsx")
    {
        "javascript"
    } else if lower.ends_with(".ts") || lower.ends_with(".tsx") {
        "typescript"
    } else if lower.ends_with(".go") {
        "go"
    } else if lower.ends_with(".c") || lower.ends_with(".h") {
        "c"
    } else if lower.ends_with(".cpp")
        || lower.ends_with(".cc")
        || lower.ends_with(".cxx")
        || lower.ends_with(".hpp")
    {
        "cpp"
    } else if lower.ends_with(".java") {
        "java"
    } else if lower.ends_with(".cs") {
        "csharp"
    } else if lower.ends_with(".rb") {
        "ruby"
    } else if lower.ends_with(".php") {
        "php"
    } else if lower.ends_with(".sql") {
        "sql"
    } else if lower.ends_with(".sh") || lower.ends_with(".bash") {
        "sh"
    } else if lower.ends_with(".yaml") || lower.ends_with(".yml") {
        "yaml"
    } else if lower.ends_with(".css") || lower.ends_with(".scss") {
        "css"
    } else if lower.ends_with(".lua") {
        "lua"
    } else {
        "rust"
    }
}

fn compare_syntax_semantic(
    request: &CompareRequest,
    inputs: CompareInputs<'_>,
    cancel: &dyn Cancel,
    mut res: CompareResult,
) -> CompareResult {
    use diff_formats::syntax::{compare_syntax, SyntaxChangeKind};

    let left_str = match std::str::from_utf8(inputs.left) {
        Ok(s) => s,
        Err(e) => {
            mark_structured_failure(
                &mut res,
                ErrorCode::DecodeError,
                format!("invalid UTF-8 in syntax left input: {e}"),
                Side::Left,
                ByteSpan::new(
                    e.valid_up_to() as u64,
                    (e.valid_up_to() + 1).min(inputs.left.len()) as u64,
                ),
                true,
            );
            return res;
        }
    };
    let right_str = match std::str::from_utf8(inputs.right) {
        Ok(s) => s,
        Err(e) => {
            mark_structured_failure(
                &mut res,
                ErrorCode::DecodeError,
                format!("invalid UTF-8 in syntax right input: {e}"),
                Side::Right,
                ByteSpan::new(
                    e.valid_up_to() as u64,
                    (e.valid_up_to() + 1).min(inputs.right.len()) as u64,
                ),
                true,
            );
            return res;
        }
    };
    let language = infer_syntax_language(&request.scope);
    let report = compare_syntax(language, left_str, right_str, 10_000, 1);
    if cancel.is_cancelled() {
        res.state = RunState::Cancelled;
        res.coverage.state = CoverageState::Partial;
        res.coverage.reason = Some(GapReason::Cancelled);
        return res;
    }
    if let Some(reason) = report.fallback_used {
        mark_structured_failure(
            &mut res,
            ErrorCode::DecodeError,
            format!("syntax parser fallback: {reason:?}"),
            Side::Left,
            ByteSpan::new(0, 0),
            true,
        );
        return res;
    }
    let all_changes: Vec<Change> = report
        .changes
        .iter()
        .map(|c| {
            let imp = match c.kind {
                SyntaxChangeKind::FormattingOnly | SyntaxChangeKind::CommentOnly => {
                    Importance::Minor
                }
                _ => Importance::Major,
            };
            let left = c.left_span.map(|s| Location {
                span: ByteSpan::new(s.start as u64, s.end as u64),
                line: Some(s.line as u64),
                normalized: None,
            });
            let right = c.right_span.map(|s| Location {
                span: ByteSpan::new(s.start as u64, s.end as u64),
                line: Some(s.line as u64),
                normalized: None,
            });
            let mut ch = Change::plain(ChangeKind::Changed, imp, left, right);
            ch.pointer = Some(c.description.clone());
            ch
        })
        .collect();
    let eq = report.syntax_equivalent
        && all_changes
            .iter()
            .all(|c| c.importance == Importance::Minor);
    finish_structured_semantic(request, &mut res, Basis::Structured, false, all_changes, eq);
    res
}

fn compare_media_semantic(
    request: &CompareRequest,
    inputs: CompareInputs<'_>,
    cancel: &dyn Cancel,
    mut res: CompareResult,
) -> CompareResult {
    use diff_formats::media::{compare_media_manifests, MediaManifest};

    let left_manifest: MediaManifest = match serde_json::from_slice(inputs.left) {
        Ok(m) => m,
        Err(e) => {
            mark_structured_failure(
                &mut res,
                ErrorCode::DecodeError,
                format!("malformed media manifest left input: {e}"),
                Side::Left,
                ByteSpan::new(0, 0),
                true,
            );
            return res;
        }
    };
    let right_manifest: MediaManifest = match serde_json::from_slice(inputs.right) {
        Ok(m) => m,
        Err(e) => {
            mark_structured_failure(
                &mut res,
                ErrorCode::DecodeError,
                format!("malformed media manifest right input: {e}"),
                Side::Right,
                ByteSpan::new(0, 0),
                true,
            );
            return res;
        }
    };
    if cancel.is_cancelled() {
        res.state = RunState::Cancelled;
        res.coverage.state = CoverageState::Partial;
        res.coverage.reason = Some(GapReason::Cancelled);
        return res;
    }
    let report = compare_media_manifests(&left_manifest, &right_manifest, None);
    if !report.structure_compliant {
        let side = if !report.left_timeline_valid {
            Side::Left
        } else {
            Side::Right
        };
        mark_structured_failure(
            &mut res,
            ErrorCode::DecodeError,
            format!("media structure invalid: {}", report.notes.join("; ")),
            side,
            ByteSpan::new(0, 0),
            true,
        );
        return res;
    }
    let audio_unverified = left_manifest
        .audio_chunks
        .iter()
        .chain(right_manifest.audio_chunks.iter())
        .any(|c| !c.verified_bytes);
    let partial =
        report.partial_coverage_only || audio_unverified || report.verified_content_equal.is_none();
    let mut all_changes: Vec<Change> = report
        .changed_frame_indices
        .iter()
        .map(|idx| {
            let mut ch = Change::plain(ChangeKind::Changed, Importance::Major, None, None);
            ch.pointer = Some(format!("frame/{idx}"));
            ch
        })
        .collect();
    if all_changes.is_empty() && report.verified_content_equal == Some(false) {
        let mut ch = Change::plain(ChangeKind::Changed, Importance::Major, None, None);
        ch.pointer = Some("audio/0".to_string());
        ch.left_value = Some("audio_mismatch".to_string());
        all_changes.push(ch);
    }
    finish_structured_semantic(
        request,
        &mut res,
        Basis::Structured,
        partial,
        all_changes,
        !partial && report.verified_content_equal == Some(true),
    );
    res
}

fn compare_jsonl_semantic(
    request: &CompareRequest,
    inputs: CompareInputs<'_>,
    cancel: &dyn Cancel,
    mut res: CompareResult,
) -> CompareResult {
    use diff_formats::jsonl::{compare_jsonl_data, JsonlOptions, JsonlRecordDiffKind};

    let report = compare_jsonl_data(inputs.left, inputs.right, &JsonlOptions::default());
    if cancel.is_cancelled() {
        res.state = RunState::Cancelled;
        res.coverage.state = CoverageState::Partial;
        res.coverage.reason = Some(GapReason::Cancelled);
        return res;
    }
    if let Some(bad) = report.gaps.first() {
        let side = if bad.side == "right" {
            Side::Right
        } else {
            Side::Left
        };
        mark_structured_failure(
            &mut res,
            ErrorCode::DecodeError,
            format!("invalid JSONL line {}: {}", bad.line_number, bad.detail),
            side,
            ByteSpan::new(bad.span.start as u64, bad.span.end as u64),
            true,
        );
        return res;
    }
    let all_changes: Vec<Change> = report
        .diffs
        .iter()
        .map(|d| {
            let kind = match d.kind {
                JsonlRecordDiffKind::Removed => ChangeKind::LeftOnly,
                JsonlRecordDiffKind::Added => ChangeKind::RightOnly,
                JsonlRecordDiffKind::Modified => ChangeKind::Changed,
            };
            let left = d.left_span.as_ref().map(|s| Location {
                span: ByteSpan::new(s.start as u64, s.end as u64),
                line: d.left_line.map(|l| l as u64),
                normalized: None,
            });
            let right = d.right_span.as_ref().map(|s| Location {
                span: ByteSpan::new(s.start as u64, s.end as u64),
                line: d.right_line.map(|l| l as u64),
                normalized: None,
            });
            let mut ch = Change::plain(kind, Importance::Major, left, right);
            ch.pointer = Some(format!("record/{}", d.key_label));
            ch.row_key = Some(d.key_label.clone());
            ch.left_value = (!d.changed_paths.is_empty()).then(|| d.changed_paths.join(","));
            ch
        })
        .collect();
    finish_structured_semantic(
        request,
        &mut res,
        Basis::Structured,
        !report.complete_coverage,
        all_changes,
        report.equivalent && report.complete_coverage,
    );
    res
}

fn compare_parquet_semantic(
    request: &CompareRequest,
    inputs: CompareInputs<'_>,
    cancel: &dyn Cancel,
    mut res: CompareResult,
) -> CompareResult {
    use diff_formats::parquet_scan::{compare_parquet_bytes, ParquetError};

    let key_cols: Vec<String> = if let Some(cc) = &request.rules.compound_csv {
        cc.key_columns.clone()
    } else if let Some(csv) = &request.rules.csv {
        vec![csv.key.clone()]
    } else {
        vec!["id".to_string()]
    };
    let max_bytes = request.limits.read_bytes.max(1024 * 1024) as usize;
    let report = match compare_parquet_bytes(inputs.left, inputs.right, &key_cols, max_bytes) {
        Ok(r) => r,
        Err(err) => {
            let code = match err {
                ParquetError::BudgetExceeded { .. } => ErrorCode::LimitExceeded,
                _ => ErrorCode::DecodeError,
            };
            mark_structured_failure(
                &mut res,
                code,
                format!("parquet error: {err:?}"),
                Side::Left,
                ByteSpan::new(0, 0),
                true,
            );
            return res;
        }
    };
    if cancel.is_cancelled() {
        res.state = RunState::Cancelled;
        res.coverage.state = CoverageState::Partial;
        res.coverage.reason = Some(GapReason::Cancelled);
        return res;
    }
    if !report.duplicate_keys.is_empty() {
        mark_structured_failure(
            &mut res,
            ErrorCode::AmbiguousKey,
            format!(
                "duplicate parquet keys: {}",
                report.duplicate_keys.join("; ")
            ),
            Side::Left,
            ByteSpan::new(0, 0),
            false,
        );
        return res;
    }
    let all_changes: Vec<Change> = report
        .row_diffs
        .iter()
        .map(|(k, l, r)| {
            let kind = match (l.is_empty(), r.is_empty()) {
                (false, true) => ChangeKind::LeftOnly,
                (true, false) => ChangeKind::RightOnly,
                _ => ChangeKind::Changed,
            };
            let mut ch = Change::plain(kind, Importance::Major, None, None);
            ch.pointer = Some(k.clone());
            ch.row_key = Some(k.clone());
            ch.left_value = (!l.is_empty()).then(|| l.clone());
            ch.right_value = (!r.is_empty()).then(|| r.clone());
            ch
        })
        .collect();
    finish_structured_semantic(
        request,
        &mut res,
        Basis::Structured,
        false,
        all_changes,
        report.equivalent,
    );
    res
}

fn compare_sqlite_semantic(
    request: &CompareRequest,
    inputs: CompareInputs<'_>,
    cancel: &dyn Cancel,
    mut res: CompareResult,
) -> CompareResult {
    use diff_formats::sqlite_snapshot::{
        compare_sqlite_snapshots, first_sqlite_table_name, reconcile_sqlite_against_csv,
        SnapshotError,
    };

    let key_cols: Vec<String> = if let Some(cc) = &request.rules.compound_csv {
        cc.key_columns.clone()
    } else if let Some(csv) = &request.rules.csv {
        vec![csv.key.clone()]
    } else {
        Vec::new()
    };
    let resolve_and_reconcile = |sqlite_bytes: &[u8], csv_bytes: &[u8]| {
        let csv_text = std::str::from_utf8(csv_bytes).unwrap_or("");
        let stem = std::path::Path::new(&request.scope)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        if !stem.is_empty() {
            match reconcile_sqlite_against_csv(sqlite_bytes, false, stem, csv_text, &key_cols, None)
            {
                Err(SnapshotError::TableNotFound(_)) => {}
                other => return other,
            }
        }
        let table_name = first_sqlite_table_name(sqlite_bytes)?;
        reconcile_sqlite_against_csv(sqlite_bytes, false, &table_name, csv_text, &key_cols, None)
    };
    let report = if !inputs.right.starts_with(b"SQLite format 3\0")
        && std::str::from_utf8(inputs.right).is_ok()
        && inputs.left.starts_with(b"SQLite format 3\0")
    {
        resolve_and_reconcile(inputs.left, inputs.right)
    } else if !inputs.left.starts_with(b"SQLite format 3\0")
        && std::str::from_utf8(inputs.left).is_ok()
        && inputs.right.starts_with(b"SQLite format 3\0")
    {
        resolve_and_reconcile(inputs.right, inputs.left)
    } else {
        compare_sqlite_snapshots(inputs.left, inputs.right, None, &key_cols)
    };
    let report = match report {
        Ok(r) => r,
        Err(err) => {
            mark_structured_failure(
                &mut res,
                ErrorCode::DecodeError,
                format!("sqlite snapshot error: {err:?}"),
                Side::Left,
                ByteSpan::new(0, 0),
                true,
            );
            return res;
        }
    };
    if cancel.is_cancelled() {
        res.state = RunState::Cancelled;
        res.coverage.state = CoverageState::Partial;
        res.coverage.reason = Some(GapReason::Cancelled);
        return res;
    }
    let mut all_changes: Vec<Change> = report
        .row_diffs
        .iter()
        .enumerate()
        .map(|(i, line)| {
            let mut ch = Change::plain(ChangeKind::Changed, Importance::Major, None, None);
            ch.pointer = Some(format!("row/{i}"));
            ch.left_value = Some(line.clone());
            ch
        })
        .collect();
    for (lcol, rcol) in &report.columns_renamed {
        let mut ch = Change::plain(ChangeKind::Changed, Importance::Major, None, None);
        ch.pointer = Some(format!("schema/{lcol}"));
        ch.left_value = Some(lcol.clone());
        ch.right_value = Some(rcol.clone());
        all_changes.push(ch);
    }
    finish_structured_semantic(
        request,
        &mut res,
        Basis::Structured,
        false,
        all_changes,
        report.equivalent,
    );
    res
}

#[cfg(feature = "directory")]
fn html_inputs_have_tables(inputs: CompareInputs<'_>) -> bool {
    use diff_formats::html_table::{decode_html_bytes, extract_html_tables, HtmlTableOptions};

    let opts = HtmlTableOptions::default();
    let has_table = |bytes: &[u8]| {
        decode_html_bytes(bytes)
            .map(|(text, _encoding)| !extract_html_tables(&text, &opts).is_empty())
            .unwrap_or(false)
    };
    has_table(inputs.left) && has_table(inputs.right)
}

#[cfg(feature = "directory")]
fn directory_pair_fn_with_csv(
    req: &CompareRequest,
    inputs: CompareInputs<'_>,
    cancel: &dyn Cancel,
    dir_csv_rules: Option<&CsvRules>,
) -> CompareResult {
    if req.mode == CompareMode::Semantic
        && req.scope.to_ascii_lowercase().ends_with(".xlsx")
        && req.rules.csv.is_none()
    {
        if let Some(csv_rules) = dir_csv_rules {
            let mut xlsx_req = req.clone();
            xlsx_req.rules.csv = Some(csv_rules.clone());
            return compare_pair_for_format(EffectiveFormat::Xlsx, &xlsx_req, inputs, cancel);
        }
    }
    directory_pair_fn(req, inputs, cancel)
}

#[cfg(feature = "directory")]
fn directory_pair_fn(
    req: &CompareRequest,
    inputs: CompareInputs<'_>,
    cancel: &dyn Cancel,
) -> CompareResult {
    if req.mode == CompareMode::Semantic {
        let lower = req.scope.to_ascii_lowercase();
        if lower.ends_with(".xlsx") {
            return compare_pair_for_format(EffectiveFormat::Xlsx, req, inputs, cancel);
        }
        if req.rules.compound_csv.is_some() {
            if lower.ends_with(".csv") || lower.ends_with(".tsv") {
                return compare_pair_for_format(EffectiveFormat::CompoundCsv, req, inputs, cancel);
            }
            // Non-CSV files in a directory compared with compound_csv rules
            // must keep their own extension routing: JSON, XML, code and plain
            // text must never be forced through the compound CSV adapter.
            let mut non_csv_req = req.clone();
            non_csv_req.rules.compound_csv = None;
            return directory_pair_fn(&non_csv_req, inputs, cancel);
        }
        if req.rules.csv.is_none() {
            if lower.ends_with(".media.json") {
                return compare_pair_for_format(EffectiveFormat::Media, req, inputs, cancel);
            }
            if lower.ends_with(".json") {
                return compare_pair_for_format(EffectiveFormat::Json, req, inputs, cancel);
            }
            if lower.ends_with(".jsonl") || lower.ends_with(".ndjson") {
                return compare_pair_for_format(EffectiveFormat::Jsonl, req, inputs, cancel);
            }
            if lower.ends_with(".xml") {
                return compare_pair_for_format(EffectiveFormat::Xml, req, inputs, cancel);
            }
            if lower.ends_with(".html") || lower.ends_with(".htm") {
                if html_inputs_have_tables(inputs) {
                    return compare_pair_for_format(
                        EffectiveFormat::HtmlTable,
                        req,
                        inputs,
                        cancel,
                    );
                }
                // Plain HTML without tables falls back to text comparison
                // instead of failing with a decode error.
                return compare_pair_for_format(EffectiveFormat::Text, req, inputs, cancel);
            }
            if lower.ends_with(".bmp") || lower.ends_with(".ppm") || lower.ends_with(".qoi") {
                return compare_pair_for_format(EffectiveFormat::Image, req, inputs, cancel);
            }
            if lower.ends_with(".reg") {
                return compare_pair_for_format(EffectiveFormat::Records, req, inputs, cancel);
            }
            if lower.ends_with(".docx") || lower.ends_with(".pdf") {
                return compare_pair_for_format(EffectiveFormat::Document, req, inputs, cancel);
            }
            if lower.ends_with(".zip") {
                return compare_pair_for_format(EffectiveFormat::Archive, req, inputs, cancel);
            }
            if lower.ends_with(".syntax.rs") {
                return compare_pair_for_format(EffectiveFormat::Syntax, req, inputs, cancel);
            }
            if lower.ends_with(".parquet") {
                return compare_pair_for_format(EffectiveFormat::Parquet, req, inputs, cancel);
            }
            if lower.ends_with(".sqlite") || lower.ends_with(".sqlite3") {
                return compare_pair_for_format(EffectiveFormat::Sqlite, req, inputs, cancel);
            }
        }
    }
    compare_pair(req, inputs, cancel)
}

/// Compare one preflighted `Files` pair on the synchronous path.
fn compare_files_sync(
    effective: EffectiveFormat,
    input: &SdkRequest,
    request_id: Option<String>,
    response_format: Option<String>,
    left_path: &str,
    right_path: &str,
    rule_ctx: Option<&NegotiatedRuleContext>,
) -> CompareResponse {
    let mut request = input.request.clone();

    // A zero wall-clock budget allows no work in any mode: fail through
    // `compare_pair` with empty slices without touching the filesystem.
    if request.limits.time_ms == 0 {
        let mut result = compare_pair_for_format(
            effective,
            &request,
            CompareInputs {
                left: &[],
                right: &[],
            },
            &NoCancel,
        );
        attach_rule_receipt(&mut result, rule_ctx);
        return pair_response(request_id, response_format, result);
    }

    let left = match preflight_sync_side(left_path, Side::Left, &mut request) {
        Ok(FilesSide::Bytes(bytes)) => bytes,
        Ok(FilesSide::Error(error)) | Err(error) => {
            return error_response(request_id, response_format, error);
        }
    };
    let right = match preflight_sync_side(right_path, Side::Right, &mut request) {
        Ok(FilesSide::Bytes(bytes)) => bytes,
        Ok(FilesSide::Error(error)) | Err(error) => {
            return error_response(request_id, response_format, error);
        }
    };

    let mut result = compare_pair_for_format(
        effective,
        &request,
        CompareInputs {
            left: &left,
            right: &right,
        },
        &NoCancel,
    );
    attach_rule_receipt(&mut result, rule_ctx);
    pair_response(request_id, response_format, result)
}

fn status_from_result(result: &CompareResult) -> ResponseStatus {
    match result.state {
        RunState::Completed => match result.coverage.state {
            CoverageState::Partial => ResponseStatus::Partial,
            CoverageState::Complete | CoverageState::None => ResponseStatus::Completed,
        },
        RunState::Failed | RunState::Running => ResponseStatus::Failed,
        RunState::Cancelled => ResponseStatus::Cancelled,
        RunState::Stale => ResponseStatus::Stale,
    }
}

#[cfg(feature = "directory")]
fn status_from_directory(state: diff_local::scan::DirectoryState) -> ResponseStatus {
    use diff_local::scan::DirectoryState;
    match state {
        DirectoryState::Complete => ResponseStatus::Completed,
        DirectoryState::Partial => ResponseStatus::Partial,
        DirectoryState::Failed => ResponseStatus::Failed,
        DirectoryState::Cancelled => ResponseStatus::Cancelled,
        DirectoryState::Stale => ResponseStatus::Stale,
    }
}

#[derive(Debug, Clone)]
struct NegotiatedRuleContext {
    request_digest: String,
    declarations: Vec<crate::rule_contract::RuleDeclaration>,
    applied_rule_ids: Vec<String>,
    ignored_columns: Vec<String>,
    diagnostic_notes: Vec<String>,
}

fn json_string_or_number(value: &serde_json::Value) -> Option<String> {
    match value {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn compute_rule_request_digest(input: &SdkRequest) -> String {
    let payload = serde_json::json!({
        "rule_schema_version": input.request.rules.rule_schema_version,
        "declared_rules": input.request.rules.declared_rules,
        "mode": input.request.mode,
        "scope": input.request.scope,
    });
    let encoded = serde_json::to_vec(&payload).unwrap_or_default();
    ContentRevision::of_bytes(&encoded).0
}

fn prepare_negotiated_request(
    input: &SdkRequest,
) -> Result<(SdkRequest, Option<NegotiatedRuleContext>), SdkError> {
    let rules = &input.request.rules;
    if rules.rule_schema_version.is_none() && rules.declared_rules.is_empty() {
        return Ok((input.clone(), None));
    }

    let mut declarations = Vec::with_capacity(rules.declared_rules.len());
    for declared in &rules.declared_rules {
        let params = serde_json::to_value(&declared.params).map_err(|err| {
            SdkError::new(
                SdkErrorCode::InvalidRequest,
                format!(
                    "failed to serialize declared rule `{}` params: {err}",
                    declared.id
                ),
            )
        })?;
        let mut decl =
            crate::rule_contract::RuleDeclaration::new(&declared.id, &declared.scope, params)
                .required(declared.required);
        decl.version = declared.version.clone();
        declarations.push(decl);
    }

    let engine_caps = crate::capabilities::default_engine_rule_capabilities();
    let negotiation = crate::rule_contract::negotiate_rules(
        rules.rule_schema_version.as_deref(),
        &declarations,
        &engine_caps,
    );
    if !negotiation.accepted {
        return Err(SdkError::new(
            SdkErrorCode::InvalidRequest,
            format!(
                "rule negotiation rejected: {}",
                negotiation.rejected_reasons.join("; ")
            ),
        ));
    }

    let mut effective_input = input.clone();
    let mut ignored_columns = Vec::new();
    let mut applied_cursor = 0usize;

    for decl in &declarations {
        let applied_here = negotiation
            .applied_rule_ids
            .get(applied_cursor)
            .is_some_and(|id| id == &decl.id);
        if !applied_here {
            continue;
        }
        applied_cursor += 1;

        let params = decl.params.as_object();
        match decl.id.as_str() {
            "text_exact" => {
                let text = &mut effective_input.request.rules.text;
                text.ignore_leading_whitespace = false;
                text.ignore_embedded_whitespace = false;
                text.ignore_trailing_whitespace = false;
                text.ignore_all_whitespace = false;
            }
            "ignore_whitespace" => {
                let text = &mut effective_input.request.rules.text;
                let mode = params.and_then(|p| p.get("mode")).and_then(|v| v.as_str());
                if mode == Some("collapse_ascii") {
                    text.ignore_leading_whitespace = true;
                    text.ignore_embedded_whitespace = true;
                    text.ignore_trailing_whitespace = true;
                    text.ignore_all_whitespace = false;
                } else {
                    text.ignore_all_whitespace = true;
                }
            }
            "ignore_case" => {
                let enabled = params
                    .and_then(|p| p.get("enabled"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                effective_input.request.rules.text.ignore_case = enabled;
            }
            "csv_decimal" | "csv_text" => {
                let value_type = if decl.id == "csv_decimal" {
                    CsvColumnType::Decimal
                } else {
                    CsvColumnType::Text
                };
                let mut csv = effective_input
                    .request
                    .rules
                    .csv
                    .take()
                    .unwrap_or(CsvRules {
                        key: "id".to_string(),
                        key_type: CsvKeyType::Text,
                        order: CsvRowOrder::Ordered,
                        column: decl.scope.clone(),
                        value_type,
                        absolute_tolerance: None,
                        duplicate_keys: DuplicateKeyPolicy::Ambiguous,
                        delimiter: None,
                    });
                csv.value_type = value_type;
                if let Some(column) = params
                    .and_then(|p| p.get("column"))
                    .and_then(|v| v.as_str())
                {
                    csv.column = column.to_string();
                } else if csv.column.trim().is_empty() {
                    csv.column = decl.scope.clone();
                }
                if let Some(key) = params.and_then(|p| p.get("key")).and_then(|v| v.as_str()) {
                    csv.key = key.to_string();
                }
                if let Some(order) = params.and_then(|p| p.get("order")).and_then(|v| v.as_str()) {
                    match order {
                        "ordered" => csv.order = CsvRowOrder::Ordered,
                        "unordered" => csv.order = CsvRowOrder::Unordered,
                        other => {
                            return Err(SdkError::new(
                                SdkErrorCode::InvalidRequest,
                                format!(
                                    "unsupported csv row order `{other}` in rule `{}`",
                                    decl.id
                                ),
                            ));
                        }
                    }
                }
                if decl.id == "csv_decimal" {
                    if let Some(tol) = params
                        .and_then(|p| p.get("absolute_tolerance").or_else(|| p.get("tolerance")))
                        .and_then(json_string_or_number)
                    {
                        csv.absolute_tolerance = Some(tol);
                    }
                }
                if let Some(delim) = params
                    .and_then(|p| p.get("delimiter"))
                    .and_then(|v| v.as_str())
                {
                    let mut chars = delim.chars();
                    match (chars.next(), chars.next()) {
                        (Some(ch), None) => csv.delimiter = Some(ch),
                        _ => {
                            return Err(SdkError::new(
                                SdkErrorCode::InvalidRequest,
                                format!(
                                    "csv delimiter in rule `{}` must be a single character",
                                    decl.id
                                ),
                            ));
                        }
                    }
                }
                effective_input.request.rules.csv = Some(csv);
            }
            "ignore_columns" => {
                if let Some(cols) = params
                    .and_then(|p| p.get("columns"))
                    .and_then(|v| v.as_array())
                {
                    for col in cols.iter().filter_map(|v| v.as_str()) {
                        ignored_columns.push(col.to_string());
                    }
                }
                if let Some(col) = params
                    .and_then(|p| p.get("column"))
                    .and_then(|v| v.as_str())
                {
                    ignored_columns.push(col.to_string());
                }
            }
            "compound_csv" => {
                let cc: diff_core::CompoundCsvRules = serde_json::from_value(decl.params.clone())
                    .map_err(|err| {
                    SdkError::new(
                        SdkErrorCode::InvalidRequest,
                        format!("invalid compound_csv params: {err}"),
                    )
                })?;
                effective_input.request.rules.compound_csv = Some(cc);
            }
            _ => {}
        }
    }

    ignored_columns.sort();
    ignored_columns.dedup();

    if let Err(detail) = effective_input.request.validate() {
        return Err(SdkError::new(SdkErrorCode::InvalidRequest, detail));
    }

    Ok((
        effective_input,
        Some(NegotiatedRuleContext {
            request_digest: compute_rule_request_digest(input),
            declarations,
            applied_rule_ids: negotiation.applied_rule_ids,
            ignored_columns,
            diagnostic_notes: negotiation.rejected_reasons,
        }),
    ))
}

fn rule_status_slug(status: crate::rule_receipt::RuleExecutionStatus) -> String {
    use crate::rule_receipt::RuleExecutionStatus;
    match status {
        RuleExecutionStatus::Executed => "executed".to_string(),
        RuleExecutionStatus::SkippedNoComparableValues => {
            "skipped_no_comparable_values".to_string()
        }
        RuleExecutionStatus::ZeroMatches => "zero_matches".to_string(),
        RuleExecutionStatus::ExplicitlyIgnored => "explicitly_ignored".to_string(),
        RuleExecutionStatus::NotExecuted => "not_executed".to_string(),
    }
}

fn attach_rule_receipt(result: &mut CompareResult, ctx: Option<&NegotiatedRuleContext>) {
    use crate::rule_receipt::{build_effective_receipt, RuleExecutionStatus, RuleItemReceipt};
    let Some(ctx) = ctx else {
        return;
    };

    let semantic_complete =
        result.state == RunState::Completed && result.coverage.state == CoverageState::Complete;
    let engine_caps = crate::capabilities::default_engine_rule_capabilities();

    let items: Vec<RuleItemReceipt> = ctx
        .declarations
        .iter()
        .map(|decl| {
            let is_supported = engine_caps
                .supported_rule_ids
                .iter()
                .any(|id| id == &decl.id);
            let canonical_json =
                serde_json::to_string(&decl.params).unwrap_or_else(|_| "{}".to_string());
            let mut ignored_scopes = Vec::new();
            let mut rejection_reason = None;

            let (status, matched_count) = if !is_supported {
                rejection_reason = ctx
                    .diagnostic_notes
                    .iter()
                    .find(|note| note.contains(&decl.id))
                    .cloned()
                    .or_else(|| {
                        Some("unsupported optional rule ignored during negotiation".to_string())
                    });
                if decl.required {
                    (RuleExecutionStatus::NotExecuted, 0)
                } else {
                    (RuleExecutionStatus::ExplicitlyIgnored, 0)
                }
            } else if decl.id == "ignore_columns" {
                ignored_scopes = ctx.ignored_columns.clone();
                if semantic_complete {
                    (RuleExecutionStatus::ExplicitlyIgnored, 0)
                } else {
                    (RuleExecutionStatus::NotExecuted, 0)
                }
            } else if !semantic_complete {
                (RuleExecutionStatus::NotExecuted, 0)
            } else if result.changes.is_empty() {
                (RuleExecutionStatus::ZeroMatches, 0)
            } else {
                (RuleExecutionStatus::Executed, result.changes.len() as u64)
            };

            RuleItemReceipt {
                id: decl.id.clone(),
                version: decl.version.clone(),
                required: decl.required,
                scope: decl.scope.clone(),
                canonical_json,
                status,
                matched_count,
                ignored_scopes,
                raw_ref: Some(ctx.request_digest.clone()),
                rejection_reason,
            }
        })
        .collect();

    let mut receipt = build_effective_receipt(items, ctx.ignored_columns.clone());
    if receipt.request_digest.is_empty() {
        receipt.request_digest = ctx.request_digest.clone();
    }

    let summary = diff_core::EffectiveRuleReceiptSummary {
        schema_version: receipt.schema_version,
        request_digest: receipt.request_digest,
        effective_digest: receipt.effective_digest,
        all_required_executed: receipt.all_required_executed,
        complete_coverage: receipt.complete_coverage,
        can_claim_equivalent: receipt.can_claim_equivalent,
        rules: receipt
            .rules
            .into_iter()
            .map(|r| diff_core::RuleReceiptItemSummary {
                id: r.id,
                version: r.version,
                required: r.required,
                scope: r.scope,
                canonical_json: r.canonical_json,
                status: rule_status_slug(r.status),
                matched_count: r.matched_count,
                ignored_scopes: r.ignored_scopes,
                raw_ref: r.raw_ref,
                rejection_reason: r.rejection_reason,
            })
            .collect(),
        ignored_ranges: receipt.ignored_ranges,
    };

    if !summary.can_claim_equivalent && result.semantic.verdict == SemanticVerdict::Equivalent {
        result.semantic.verdict = SemanticVerdict::Unknown;
        result.semantic.coverage = CoverageState::Partial;
        result.coverage.semantic = CoverageState::Partial;
        result.coverage.state = CoverageState::Partial;
    }

    // Keep unused field read clean for release/clippy builds without warnings.
    let _ = &ctx.applied_rule_ids;
    result.effective_rules = Some(summary);
}

#[cfg(feature = "directory")]
fn attach_rule_receipt_to_directory(
    report: &mut diff_local::scan::DirectoryReport,
    ctx: Option<&NegotiatedRuleContext>,
) {
    if ctx.is_none() {
        return;
    }
    for entry in &mut report.entries {
        if let diff_local::scan::PairOutcome::Compared { ref mut result, .. } = entry.outcome {
            attach_rule_receipt(result, ctx);
        }
    }
}

fn pair_response(
    request_id: Option<String>,
    format: Option<String>,
    result: CompareResult,
) -> CompareResponse {
    let status = status_from_result(&result);
    CompareResponse {
        schema_version: SCHEMA_VERSION.to_string(),
        request_id,
        format,
        status,
        read_only: true,
        applicable: false,
        outcome: CompareOutcome::Pair { result },
    }
}

fn compare_internal(input: &SdkRequest, _observer: Observer<'_>) -> CompareResponse {
    let request_id = usable_request_id(&input.request.request_id);

    let requested_format = input.format.clone();

    // Request validation runs before format resolution so contract errors
    // (for example an unsupported schema_version) are always reported as
    // `invalid_request`, even when an unknown explicit format is also present.
    if let Err(detail) = input.request.validate() {
        let error = SdkError::new(SdkErrorCode::InvalidRequest, detail);
        return error_response(request_id, requested_format, error);
    }

    let (effective_input, rule_ctx) = match prepare_negotiated_request(input) {
        Ok(prepared) => prepared,
        Err(error) => return error_response(request_id, requested_format, error),
    };

    let (effective, response_format) = match resolve_format(&effective_input) {
        Ok(resolved) => resolved,
        Err((error, format)) => return error_response(request_id, format, error),
    };

    match &effective_input.input {
        CompareInput::Inline { left, right } => {
            let left_bytes = match decode_side(left, "input.left") {
                Ok(bytes) => bytes,
                Err(error) => return error_response(request_id, response_format, error),
            };
            let right_bytes = match decode_side(right, "input.right") {
                Ok(bytes) => bytes,
                Err(error) => return error_response(request_id, response_format, error),
            };
            let mut result = compare_pair_for_format(
                effective,
                &effective_input.request,
                CompareInputs {
                    left: &left_bytes,
                    right: &right_bytes,
                },
                &NoCancel,
            );
            attach_rule_receipt(&mut result, rule_ctx.as_ref());
            pair_response(request_id, response_format, result)
        }
        CompareInput::Files {
            left_path,
            right_path,
        } => compare_files_sync(
            effective,
            &effective_input,
            request_id,
            response_format,
            left_path,
            right_path,
            rule_ctx.as_ref(),
        ),
        CompareInput::LocalDirectory {
            left_root,
            right_root,
            semantic_threshold_bytes,
            quick_skip_on_metadata_match,
        } => {
            #[cfg(feature = "directory")]
            {
                let options = diff_local::scan::DirectoryOptions {
                    template: effective_input.request.clone(),
                    semantic_threshold_bytes: *semantic_threshold_bytes
                        .as_ref()
                        .unwrap_or(&diff_local::scan::DEFAULT_SEMANTIC_THRESHOLD_BYTES),
                    quick_skip_on_metadata_match: quick_skip_on_metadata_match.unwrap_or(false),
                };
                let cancel = Default::default();
                let dir_csv_rules = options.template.rules.csv.clone();
                let mut report = diff_local::scan::compare_directories_observed_with_pair_fn(
                    std::path::Path::new(left_root),
                    std::path::Path::new(right_root),
                    &options,
                    &cancel,
                    _observer,
                    &|req, inputs, pair_cancel| {
                        directory_pair_fn_with_csv(req, inputs, pair_cancel, dir_csv_rules.as_ref())
                    },
                );
                attach_rule_receipt_to_directory(&mut report, rule_ctx.as_ref());
                let status = status_from_directory(report.state);
                CompareResponse {
                    schema_version: SCHEMA_VERSION.to_string(),
                    request_id,
                    format: response_format,
                    status,
                    read_only: true,
                    applicable: false,
                    outcome: CompareOutcome::Directory { report },
                }
            }
            #[cfg(not(feature = "directory"))]
            {
                let _ = (
                    left_root,
                    right_root,
                    semantic_threshold_bytes,
                    quick_skip_on_metadata_match,
                    _observer,
                );
                let error = SdkError::new(
                    SdkErrorCode::UnsupportedFormat,
                    "local_directory input requires the `directory` feature; rebuild diff-sdk with the `directory` feature enabled",
                )
                .with_format("local_directory");
                error_response(request_id, response_format, error)
            }
        }
    }
}

/// Meter/observer hook surface for job-controlled comparisons.
pub(crate) trait RunnerMeter: Send + Sync {
    fn charge_read(&self, bytes: u64) -> Result<(), ()>;
    #[cfg_attr(not(feature = "directory"), allow(dead_code))]
    fn add_snapshot_bytes(&self, bytes: u64);
    fn add_chunk(&self, after_cancel: bool);
}

/// Per-execution cancellation, metering and observation context supplied by
/// the job runtime to [`compare_controlled`].
pub(crate) struct RunnerControl<'a> {
    pub cancel: &'a (dyn diff_core::Cancel + Sync),
    pub meter: &'a dyn RunnerMeter,
    pub hooks: Option<&'a dyn crate::job::JobHooks>,
    pub job_id: &'a str,
}

const CONTROLLED_READ_CHUNK_BYTES: usize = 64 * 1024;

enum ControlledReadError {
    Cancelled,
    Io(SdkError),
    Budget(SdkError),
}

fn cancelled_pair_response(
    input: &SdkRequest,
    request_id: Option<String>,
    format: Option<String>,
    cancel: &dyn Cancel,
) -> CompareResponse {
    let result = compare_pair(
        &input.request,
        CompareInputs {
            left: &[],
            right: &[],
        },
        cancel,
    );
    pair_response(request_id, format, result)
}

fn read_budget_error(side: Side, path: &str, field: &str, message: String) -> SdkError {
    SdkError {
        code: SdkErrorCode::LimitExceeded,
        message,
        side: Some(side),
        span: None,
        limit: Some(LimitKind::ReadBytes),
        format: None,
        path: Some(path.to_string()),
        field: Some(field.to_string()),
    }
}

fn read_side_controlled(
    path: &str,
    side: Side,
    field: &str,
    cap: u64,
    control: &RunnerControl<'_>,
) -> Result<Vec<u8>, ControlledReadError> {
    if control.cancel.is_cancelled() {
        return Err(ControlledReadError::Cancelled);
    }

    let metadata = match std::fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(error) => {
            return Err(ControlledReadError::Io(io_read_error(path, side, &error)));
        }
    };
    if metadata.len() > cap {
        return Err(ControlledReadError::Budget(read_budget_error(
            side,
            path,
            field,
            format!(
                "{} input `{path}` is {} bytes, which exceeds the read_bytes budget of {cap} bytes",
                side.as_str(),
                metadata.len()
            ),
        )));
    }

    let mut file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(error) => {
            return Err(ControlledReadError::Io(io_read_error(path, side, &error)));
        }
    };

    // Reserve the same capped upfront hint as the sync bounded reader: the
    // metadata length is only ever a hint, never a guarantee (a growing file
    // or under-reporting metadata must never force a full-size allocation).
    let mut bytes = Vec::with_capacity(
        metadata
            .len()
            .min(cap)
            .min(BOUNDED_READ_CAPACITY_HINT_BYTES) as usize,
    );
    let mut buffer = [0u8; CONTROLLED_READ_CHUNK_BYTES];
    let mut chunk_index: u64 = 0;
    loop {
        if control.cancel.is_cancelled() {
            return Err(ControlledReadError::Cancelled);
        }
        // Pre-bounded read: never ask the OS for more bytes than the side's
        // remaining allowance, so a small budget never reads a full 64 KiB
        // chunk past it.
        let remaining = cap.saturating_sub(bytes.len() as u64);
        if remaining == 0 {
            // The budget is exactly filled. A file whose content ends exactly
            // at `cap` (metadata.len() == cap) must SUCCEED; only an actual
            // extra byte (the file grew between stat and read, or metadata
            // under-reported) is a budget violation. Probe one byte instead of
            // failing unconditionally.
            return match probe_one_byte(&mut file) {
                Ok(0) => break,
                Ok(_) => Err(ControlledReadError::Budget(read_budget_error(
                    side,
                    path,
                    field,
                    format!(
                        "{} input `{path}` exceeds the read_bytes budget of {cap} bytes",
                        side.as_str()
                    ),
                ))),
                Err(error) => Err(ControlledReadError::Io(io_read_error(path, side, &error))),
            };
        }
        let to_read = remaining.min(CONTROLLED_READ_CHUNK_BYTES as u64) as usize;
        let read = match file.read(&mut buffer[..to_read]) {
            Ok(0) => break,
            Ok(n) => n,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => {
                return Err(ControlledReadError::Io(io_read_error(path, side, &error)));
            }
        };

        let cancelled = control.cancel.is_cancelled();
        control.meter.add_chunk(cancelled);
        if let Some(hooks) = control.hooks {
            let phase = match side {
                Side::Left => ReadPhase::FileLeft,
                Side::Right => ReadPhase::FileRight,
            };
            hooks.on_read_chunk(control.job_id, phase, path, chunk_index, read as u64);
        }

        let charge_result = control.meter.charge_read(read as u64);
        if bytes.len() as u64 + read as u64 > cap {
            return Err(ControlledReadError::Budget(read_budget_error(
                side,
                path,
                field,
                format!(
                    "{} input `{path}` exceeds the read_bytes budget of {cap} bytes",
                    side.as_str()
                ),
            )));
        }
        if charge_result.is_err() {
            return Err(ControlledReadError::Budget(read_budget_error(
                side,
                path,
                "job.total_read_bytes",
                format!(
                    "reading {} input `{path}` exceeded the job total read byte budget",
                    side.as_str()
                ),
            )));
        }
        if cancelled {
            return Err(ControlledReadError::Cancelled);
        }

        bytes.extend_from_slice(&buffer[..read]);
        chunk_index += 1;
    }

    Ok(bytes)
}

#[cfg(feature = "directory")]
struct RunnerDirectoryControl<'a, 'b> {
    control: &'a RunnerControl<'b>,
}

#[cfg(feature = "directory")]
impl diff_local::scan::DirectoryControl for RunnerDirectoryControl<'_, '_> {
    fn is_cancelled(&self) -> bool {
        self.control.cancel.is_cancelled()
    }

    fn charge_snapshot_read(&self, bytes: u64) -> Result<(), ()> {
        if let Some(hooks) = self.control.hooks {
            hooks.on_phase(self.control.job_id, crate::job::JobPhase::SnapshotHashing);
        }
        self.control.meter.add_snapshot_bytes(bytes);
        self.control.meter.charge_read(bytes)
    }

    fn charge_pair_read(&self, bytes: u64) -> Result<(), ()> {
        self.control.meter.charge_read(bytes)
    }

    fn on_snapshot_chunk(&self, side: Side, rel: &str, chunk_index: u64, bytes: u64) {
        if let Some(hooks) = self.control.hooks {
            let phase = match side {
                Side::Left => ReadPhase::SnapshotLeft,
                Side::Right => ReadPhase::SnapshotRight,
            };
            hooks.on_read_chunk(self.control.job_id, phase, rel, chunk_index, bytes);
        }
    }

    fn on_pair_read_chunk(&self, side: Side, rel: &str, chunk_index: u64, bytes: u64) {
        if let Some(hooks) = self.control.hooks {
            let phase = match side {
                Side::Left => ReadPhase::PairReadLeft,
                Side::Right => ReadPhase::PairReadRight,
            };
            hooks.on_read_chunk(self.control.job_id, phase, rel, chunk_index, bytes);
        }
    }
}

/// Execute one request under job control (cancellation, read metering, hooks).
pub(crate) fn compare_controlled(
    input: &SdkRequest,
    control: &RunnerControl<'_>,
) -> CompareResponse {
    let request_id = usable_request_id(&input.request.request_id);
    let requested_format = input.format.clone();

    if let Err(detail) = input.request.validate() {
        let error = SdkError::new(SdkErrorCode::InvalidRequest, detail);
        return error_response(request_id, requested_format, error);
    }

    let (effective_input, rule_ctx) = match prepare_negotiated_request(input) {
        Ok(prepared) => prepared,
        Err(error) => return error_response(request_id, requested_format, error),
    };

    let (effective, response_format) = match resolve_format(&effective_input) {
        Ok(resolved) => resolved,
        Err((error, format)) => return error_response(request_id, format, error),
    };

    if control.cancel.is_cancelled() {
        return cancelled_pair_response(
            &effective_input,
            request_id,
            response_format,
            control.cancel,
        );
    }

    match &effective_input.input {
        CompareInput::Inline { left, right } => {
            let left_bytes = match decode_side(left, "input.left") {
                Ok(bytes) => bytes,
                Err(error) => return error_response(request_id, response_format, error),
            };
            let right_bytes = match decode_side(right, "input.right") {
                Ok(bytes) => bytes,
                Err(error) => return error_response(request_id, response_format, error),
            };
            if control.cancel.is_cancelled() {
                return cancelled_pair_response(
                    &effective_input,
                    request_id,
                    response_format,
                    control.cancel,
                );
            }
            if let Some(hooks) = control.hooks {
                hooks.on_phase(control.job_id, crate::job::JobPhase::Comparing);
            }
            let mut result = compare_pair_for_format(
                effective,
                &effective_input.request,
                CompareInputs {
                    left: &left_bytes,
                    right: &right_bytes,
                },
                control.cancel,
            );
            attach_rule_receipt(&mut result, rule_ctx.as_ref());
            pair_response(request_id, response_format, result)
        }
        CompareInput::Files {
            left_path,
            right_path,
        } => {
            if let Some(hooks) = control.hooks {
                hooks.on_phase(control.job_id, crate::job::JobPhase::Reading);
            }

            // A zero wall-clock budget allows no work in any mode: fail
            // through `compare_pair` with empty slices without opening files.
            if effective_input.request.limits.time_ms == 0 {
                let mut result = compare_pair(
                    &effective_input.request,
                    CompareInputs {
                        left: &[],
                        right: &[],
                    },
                    control.cancel,
                );
                attach_rule_receipt(&mut result, rule_ctx.as_ref());
                return pair_response(request_id, response_format, result);
            }

            let mut request = effective_input.request.clone();

            // Quick mode never reads content: observe metadata only.
            if request.mode == CompareMode::Quick {
                for (path, side) in [(left_path, Side::Left), (right_path, Side::Right)] {
                    if control.cancel.is_cancelled() {
                        return cancelled_pair_response(
                            &effective_input,
                            request_id,
                            response_format,
                            control.cancel,
                        );
                    }
                    let metadata = match std::fs::metadata(path) {
                        Ok(metadata) => metadata,
                        Err(error) => {
                            return error_response(
                                request_id,
                                response_format,
                                io_read_error(path, side, &error),
                            );
                        }
                    };
                    let declared = match side {
                        Side::Left => &mut request.left,
                        Side::Right => &mut request.right,
                    };
                    if declared.size_bytes.is_none() {
                        declared.size_bytes = Some(metadata.len());
                        declared.modified_unix_seconds = modified_unix_seconds(&metadata);
                    }
                }
                if let Some(hooks) = control.hooks {
                    hooks.on_phase(control.job_id, crate::job::JobPhase::Comparing);
                }
                let mut result = compare_pair(
                    &request,
                    CompareInputs {
                        left: &[],
                        right: &[],
                    },
                    control.cancel,
                );
                attach_rule_receipt(&mut result, rule_ctx.as_ref());
                return pair_response(request_id, response_format, result);
            }

            let cap = request.limits.read_bytes;
            let left_bytes =
                match read_side_controlled(left_path, Side::Left, "input.left", cap, control) {
                    Ok(bytes) => bytes,
                    Err(ControlledReadError::Cancelled) => {
                        return cancelled_pair_response(
                            &effective_input,
                            request_id,
                            response_format,
                            control.cancel,
                        );
                    }
                    Err(ControlledReadError::Io(error))
                    | Err(ControlledReadError::Budget(error)) => {
                        return error_response(request_id, response_format, error);
                    }
                };
            let right_bytes =
                match read_side_controlled(right_path, Side::Right, "input.right", cap, control) {
                    Ok(bytes) => bytes,
                    Err(ControlledReadError::Cancelled) => {
                        return cancelled_pair_response(
                            &effective_input,
                            request_id,
                            response_format,
                            control.cancel,
                        );
                    }
                    Err(ControlledReadError::Io(error))
                    | Err(ControlledReadError::Budget(error)) => {
                        return error_response(request_id, response_format, error);
                    }
                };
            if let Some(hooks) = control.hooks {
                hooks.on_phase(control.job_id, crate::job::JobPhase::Comparing);
            }
            let mut result = compare_pair_for_format(
                effective,
                &request,
                CompareInputs {
                    left: &left_bytes,
                    right: &right_bytes,
                },
                control.cancel,
            );
            attach_rule_receipt(&mut result, rule_ctx.as_ref());
            pair_response(request_id, response_format, result)
        }
        CompareInput::LocalDirectory {
            left_root,
            right_root,
            semantic_threshold_bytes,
            quick_skip_on_metadata_match,
        } => {
            #[cfg(feature = "directory")]
            {
                let options = diff_local::scan::DirectoryOptions {
                    template: effective_input.request.clone(),
                    semantic_threshold_bytes: *semantic_threshold_bytes
                        .as_ref()
                        .unwrap_or(&diff_local::scan::DEFAULT_SEMANTIC_THRESHOLD_BYTES),
                    quick_skip_on_metadata_match: quick_skip_on_metadata_match.unwrap_or(false),
                };
                if let Some(hooks) = control.hooks {
                    hooks.on_phase(control.job_id, crate::job::JobPhase::DirectoryScanning);
                }
                let cancel: diff_local::scan::DirectoryCancel = Default::default();
                let adapter = RunnerDirectoryControl { control };
                let dir_csv_rules = options.template.rules.csv.clone();
                let mut report = diff_local::scan::compare_directories_controlled_with_pair_fn(
                    std::path::Path::new(left_root),
                    std::path::Path::new(right_root),
                    &options,
                    &cancel,
                    &adapter,
                    &|_| {},
                    &|req, inputs, pair_cancel| {
                        directory_pair_fn_with_csv(req, inputs, pair_cancel, dir_csv_rules.as_ref())
                    },
                );
                attach_rule_receipt_to_directory(&mut report, rule_ctx.as_ref());
                let status = status_from_directory(report.state);
                CompareResponse {
                    schema_version: SCHEMA_VERSION.to_string(),
                    request_id,
                    format: response_format,
                    status,
                    read_only: true,
                    applicable: false,
                    outcome: CompareOutcome::Directory { report },
                }
            }
            #[cfg(not(feature = "directory"))]
            {
                let _ = (
                    left_root,
                    right_root,
                    semantic_threshold_bytes,
                    quick_skip_on_metadata_match,
                    control,
                );
                let error = SdkError::new(
                    SdkErrorCode::UnsupportedFormat,
                    "local_directory input requires the `directory` feature; rebuild diff-sdk with the `directory` feature enabled",
                )
                .with_format("local_directory");
                error_response(request_id, response_format, error)
            }
        }
    }
}

/// Compare one SDK request.
///
/// Validates the request envelope, input, format and contract fields, then
/// dispatches to `diff-core` (inline/files) or, with the `directory` feature,
/// `diff-local`. Never panics on malformed input: every failure is reported as
/// a structured [`CompareResponse`] with status `failed`.
pub fn compare(input: &SdkRequest) -> CompareResponse {
    #[cfg(feature = "directory")]
    {
        compare_internal(input, &|_| {})
    }
    #[cfg(not(feature = "directory"))]
    {
        compare_internal(input, ())
    }
}

/// Compare one SDK request while observing per-file directory events.
///
/// For `local_directory` inputs the observer receives
/// [`diff_local::scan::DirectoryEvent`] callbacks from
/// `compare_directories_observed`. Non-directory inputs ignore the observer and
/// behave exactly like [`compare`].
#[cfg(feature = "directory")]
pub fn compare_with_observer(
    input: &SdkRequest,
    observer: &dyn Fn(diff_local::scan::DirectoryEvent),
) -> CompareResponse {
    compare_internal(input, observer)
}

/// Execute a slice of SDK requests independently in order.
///
/// Every request produces exactly one response at the same index. Requests
/// whose non-empty `request.request_id` appears more than once in the slice
/// are all rejected with `duplicate_request_id` without being executed; all
/// other requests run normally. `succeeded` counts `completed`/`partial`
/// responses and `failed` counts `failed`/`cancelled`/`stale`.
pub fn batch(requests: &[SdkRequest]) -> BatchResponse {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for request in requests {
        let id = request.request.request_id.as_str();
        if !id.is_empty() {
            *counts.entry(id).or_insert(0) += 1;
        }
    }

    let mut responses = Vec::with_capacity(requests.len());
    for request in requests {
        let id = request.request.request_id.as_str();
        let response = if !id.is_empty() && counts.get(id).copied().unwrap_or(0) > 1 {
            duplicate_response(Some(id.to_string()), request.format.clone())
        } else {
            compare(request)
        };
        responses.push(response);
    }

    let succeeded = responses
        .iter()
        .filter(|response| response.status.is_success())
        .count();
    let failed = responses.len().saturating_sub(succeeded);

    BatchResponse {
        schema_version: SCHEMA_VERSION.to_string(),
        batch_id: None,
        total: requests.len(),
        succeeded,
        failed,
        responses,
        errors: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use diff_core::{CompareRequest, ContentRevision, SourceInput};

    fn base_request(mode: CompareMode) -> CompareRequest {
        CompareRequest::new(
            "unit",
            "scope.txt",
            mode,
            SourceInput::new("left/scope.txt"),
            SourceInput::new("right/scope.txt"),
        )
    }

    struct AlwaysCancel;

    impl Cancel for AlwaysCancel {
        fn is_cancelled(&self) -> bool {
            true
        }
    }

    #[test]
    fn status_completed_complete_and_none() {
        let exact = base_request(CompareMode::Exact);
        let result = compare_pair(
            &exact,
            CompareInputs {
                left: b"a",
                right: b"a",
            },
            &NoCancel,
        );
        assert_eq!(result.state, RunState::Completed);
        assert_eq!(result.coverage.state, CoverageState::Complete);
        assert_eq!(status_from_result(&result), ResponseStatus::Completed);

        let quick = base_request(CompareMode::Quick);
        let result = compare_pair(
            &quick,
            CompareInputs {
                left: b"a",
                right: b"a",
            },
            &NoCancel,
        );
        assert_eq!(result.state, RunState::Completed);
        assert_eq!(result.coverage.state, CoverageState::None);
        assert_eq!(status_from_result(&result), ResponseStatus::Completed);
    }

    #[test]
    fn status_completed_partial() {
        let semantic = base_request(CompareMode::Semantic);
        let result = compare_pair(
            &semantic,
            CompareInputs {
                left: &[0xff],
                right: &[0xff, 0xfe],
            },
            &NoCancel,
        );
        assert_eq!(result.state, RunState::Completed);
        assert_eq!(result.coverage.state, CoverageState::Partial);
        assert_eq!(status_from_result(&result), ResponseStatus::Partial);
    }

    #[test]
    fn status_failed() {
        let mut request = base_request(CompareMode::Exact);
        request.limits.time_ms = 0;
        let result = compare_pair(
            &request,
            CompareInputs {
                left: b"a",
                right: b"a",
            },
            &NoCancel,
        );
        assert_eq!(result.state, RunState::Failed);
        assert_eq!(status_from_result(&result), ResponseStatus::Failed);
    }

    #[test]
    fn status_cancelled() {
        let request = base_request(CompareMode::Exact);
        let result = compare_pair(
            &request,
            CompareInputs {
                left: b"a",
                right: b"a",
            },
            &AlwaysCancel,
        );
        assert_eq!(result.state, RunState::Cancelled);
        assert_eq!(status_from_result(&result), ResponseStatus::Cancelled);
    }

    #[test]
    fn status_stale() {
        let mut request = base_request(CompareMode::Exact);
        request.left.expected_revision = Some(ContentRevision("blake3:0000".to_string()));
        let result = compare_pair(
            &request,
            CompareInputs {
                left: b"a",
                right: b"a",
            },
            &NoCancel,
        );
        assert_eq!(result.state, RunState::Stale);
        assert_eq!(status_from_result(&result), ResponseStatus::Stale);
    }

    #[test]
    fn validation_precedes_unknown_format_resolution() {
        let mut input = crate::types::SdkRequest {
            format: Some("yaml".to_string()),
            request: base_request(CompareMode::Exact),
            input: CompareInput::Inline {
                left: ByteInput::utf8("a"),
                right: ByteInput::utf8("b"),
            },
        };
        input.request.schema_version = "draft-1".to_string();
        let response = compare(&input);
        assert_eq!(response.request_id.as_deref(), Some("unit"));
        assert_eq!(response.format.as_deref(), Some("yaml"));
        match &response.outcome {
            CompareOutcome::Error { error } => {
                assert_eq!(error.code, SdkErrorCode::InvalidRequest);
            }
            other => panic!("unexpected outcome {other:?}"),
        }

        // An otherwise valid request with an unknown explicit format still
        // yields UnsupportedFormat.
        let mut valid = input;
        valid.request.schema_version = SCHEMA_VERSION.to_string();
        let response = compare(&valid);
        match &response.outcome {
            CompareOutcome::Error { error } => {
                assert_eq!(error.code, SdkErrorCode::UnsupportedFormat);
                assert_eq!(error.format.as_deref(), Some("yaml"));
            }
            other => panic!("unexpected outcome {other:?}"),
        }
    }

    // -------------------------------------------------------------------
    // bounded read unit tests
    // -------------------------------------------------------------------

    struct BoundedTempDir {
        path: std::path::PathBuf,
    }

    impl BoundedTempDir {
        fn new(label: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "diff-sdk-runner-bounded-{}-{label}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).expect("create temp dir");
            Self { path }
        }

        fn path(&self) -> &std::path::Path {
            &self.path
        }
    }

    impl Drop for BoundedTempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn write_fixture(path: &std::path::Path, bytes: usize, fill: u8) {
        std::fs::write(path, vec![fill; bytes]).expect("write fixture");
    }

    fn read_side_for_test(
        path: &std::path::Path,
        side: Side,
        field: &str,
        max: u64,
    ) -> Result<Vec<u8>, SdkError> {
        read_bounded_side(path.to_str().expect("utf8 path"), side, field, max)
    }

    #[test]
    fn read_bounded_side_below_budget_succeeds() {
        let dir = BoundedTempDir::new("below");
        let path = dir.path().join("left.bin");
        write_fixture(&path, 63, b'a');
        let bytes = read_side_for_test(&path, Side::Left, "input.left", 64)
            .expect("63 bytes under a 64 budget must read");
        assert_eq!(bytes.len(), 63);
        assert!(bytes.iter().all(|byte| *byte == b'a'));
    }

    #[test]
    fn read_bounded_side_exact_budget_succeeds() {
        let dir = BoundedTempDir::new("exact");
        let path = dir.path().join("left.bin");
        write_fixture(&path, 64, b'a');
        let bytes = read_side_for_test(&path, Side::Left, "input.left", 64)
            .expect("a file exactly at the budget must succeed");
        assert_eq!(bytes.len(), 64);
    }

    #[test]
    fn read_bounded_side_over_budget_is_limit_exceeded() {
        let dir = BoundedTempDir::new("over");
        let path = dir.path().join("left.bin");
        write_fixture(&path, 65, b'a');
        let error = read_side_for_test(&path, Side::Left, "input.left", 64)
            .expect_err("65 bytes over a 64 budget must be rejected");
        assert_eq!(error.code, SdkErrorCode::LimitExceeded);
        assert_eq!(error.limit, Some(LimitKind::ReadBytes));
        assert_eq!(error.side, Some(Side::Left));
        assert_eq!(error.field.as_deref(), Some("input.left"));
        assert_eq!(
            error.path.as_deref(),
            Some(path.to_str().expect("utf8 path"))
        );
    }

    #[test]
    fn read_bounded_side_zero_budget_empty_file_succeeds() {
        let dir = BoundedTempDir::new("zero-empty");
        let path = dir.path().join("empty.bin");
        write_fixture(&path, 0, b'a');
        let bytes = read_side_for_test(&path, Side::Left, "input.left", 0)
            .expect("an empty file under a zero budget ends exactly at the budget");
        assert!(bytes.is_empty());
    }

    #[test]
    fn read_bounded_side_zero_budget_nonempty_is_limit_exceeded() {
        let dir = BoundedTempDir::new("zero-nonempty");
        let path = dir.path().join("one.bin");
        write_fixture(&path, 1, b'a');
        let error = read_side_for_test(&path, Side::Left, "input.left", 0)
            .expect_err("one byte under a zero budget must be rejected");
        assert_eq!(error.code, SdkErrorCode::LimitExceeded);
        assert_eq!(error.limit, Some(LimitKind::ReadBytes));
    }

    #[test]
    fn explicit_html_table_without_tables_fails_with_decode_error() {
        let make = |scope: &str, left: &str, right: &str| SdkRequest {
            format: Some("html_table".to_string()),
            request: CompareRequest::new(
                "html-fallback",
                scope,
                CompareMode::Semantic,
                SourceInput::new("left/page.html"),
                SourceInput::new("right/page.html"),
            ),
            input: CompareInput::Inline {
                left: ByteInput::utf8(left),
                right: ByteInput::utf8(right),
            },
        };
        let assert_decode_failure = |response: &CompareResponse, side: Side, label: &str| {
            assert_eq!(response.status, ResponseStatus::Failed, "{label}");
            assert_eq!(response.format.as_deref(), Some("html_table"), "{label}");
            let result = match &response.outcome {
                CompareOutcome::Pair { result } => result,
                other => panic!("{label}: expected pair outcome, got {other:?}"),
            };
            assert_eq!(result.validate(), Ok(()), "{label}");
            assert_eq!(result.state, RunState::Failed, "{label}");
            assert_eq!(result.semantic.verdict, SemanticVerdict::Unknown, "{label}");
            assert_eq!(result.semantic.basis, Basis::None, "{label}");
            let decode_errors: Vec<&CompareError> = result
                .errors
                .iter()
                .filter(|error| error.code == ErrorCode::DecodeError)
                .collect();
            assert!(
                !decode_errors.is_empty(),
                "{label}: expected DecodeError, got {:?}",
                result.errors
            );
            assert!(
                decode_errors.iter().any(|error| error.side == Some(side)),
                "{label}: expected DecodeError on {side:?}, got {decode_errors:?}"
            );
        };

        let different = compare(&make(
            "page.html",
            "<html><body><h1>Hello</h1></body></html>",
            "<html><body><h1>World</h1></body></html>",
        ));
        assert_decode_failure(&different, Side::Left, "different-plain-html");

        let equivalent = compare(&make(
            "page.html",
            "<html><body><h1>Hello</h1></body></html>",
            "<html><body><h1>Hello</h1></body></html>",
        ));
        assert_decode_failure(&equivalent, Side::Left, "identical-plain-html");

        // One side with a table and one without fails instead of falling back.
        let mixed_left_table = compare(&make(
            "mixed.html",
            "<table><tr><td>a</td></tr></table>",
            "<html><body><p>plain</p></body></html>",
        ));
        assert_decode_failure(&mixed_left_table, Side::Right, "left-table-right-plain");

        let mixed_right_table = compare(&make(
            "mixed.html",
            "<html><body><p>plain</p></body></html>",
            "<table><tr><td>a</td></tr></table>",
        ));
        assert_decode_failure(&mixed_right_table, Side::Left, "left-plain-right-table");
    }

    #[cfg(feature = "directory")]
    #[test]
    fn non_table_html_files_in_directory_complete_without_decode_errors() {
        use crate::scan::{DirectoryState, PairOutcome};

        let dir = BoundedTempDir::new("html-fallback-dir");
        let left_root = dir.path().join("left");
        let right_root = dir.path().join("right");
        std::fs::create_dir_all(&left_root).expect("create left dir");
        std::fs::create_dir_all(&right_root).expect("create right dir");
        std::fs::write(
            left_root.join("page.html"),
            b"<html><body><h1>Hello</h1></body></html>",
        )
        .expect("write left html");
        std::fs::write(
            right_root.join("page.html"),
            b"<html><body><h1>World</h1></body></html>",
        )
        .expect("write right html");
        std::fs::write(
            left_root.join("legacy.htm"),
            b"<html><body><p>One</p></body></html>",
        )
        .expect("write left htm");
        std::fs::write(
            right_root.join("legacy.htm"),
            b"<html><body><p>Two</p></body></html>",
        )
        .expect("write right htm");

        let request = SdkRequest {
            format: None,
            request: CompareRequest::new(
                "html-fallback-dir",
                "dir",
                CompareMode::Semantic,
                SourceInput::new("left/dir"),
                SourceInput::new("right/dir"),
            ),
            input: CompareInput::LocalDirectory {
                left_root: left_root.to_string_lossy().into_owned(),
                right_root: right_root.to_string_lossy().into_owned(),
                semantic_threshold_bytes: None,
                quick_skip_on_metadata_match: None,
            },
        };
        let response = compare(&request);
        assert_eq!(response.status, ResponseStatus::Completed);
        assert_eq!(response.format.as_deref(), Some("local_directory"));
        let report = match &response.outcome {
            CompareOutcome::Directory { report } => report,
            other => panic!("expected directory outcome, got {other:?}"),
        };
        assert_eq!(report.state, DirectoryState::Complete);
        assert!(report.results_valid);
        assert_eq!(report.entries.len(), 2);
        for rel in ["page.html", "legacy.htm"] {
            let entry = report
                .entries
                .iter()
                .find(|entry| entry.rel == rel)
                .unwrap_or_else(|| panic!("missing entry {rel}"));
            let PairOutcome::Compared { result, .. } = &entry.outcome else {
                panic!("expected Compared for {rel}, got {:?}", entry.outcome);
            };
            assert_eq!(result.validate(), Ok(()), "{rel}");
            assert_eq!(result.state, RunState::Completed, "{rel}");
            assert_eq!(result.semantic.verdict, SemanticVerdict::Different, "{rel}");
            assert_eq!(result.semantic.basis, Basis::TextRules, "{rel}");
            assert!(
                result
                    .errors
                    .iter()
                    .all(|error| error.code != ErrorCode::DecodeError),
                "{rel}"
            );
        }
    }

    #[test]
    fn read_bounded_side_missing_path_is_read_error() {
        let dir = BoundedTempDir::new("missing");
        let missing = dir.path().join("nope.bin");
        let error = read_side_for_test(&missing, Side::Left, "input.left", 64)
            .expect_err("a missing input must report ReadError");
        assert_eq!(error.code, SdkErrorCode::ReadError);
        assert_eq!(error.side, Some(Side::Left));
        assert_eq!(error.limit, None);
    }

    #[test]
    fn pptx_semantic_compare_detects_equivalent_different_and_corrupt() {
        fn build_pptx(slide_text: &str) -> Vec<u8> {
            use std::io::Write;
            use zip::write::SimpleFileOptions;
            use zip::{CompressionMethod, ZipWriter};

            let mut writer = ZipWriter::new(std::io::Cursor::new(Vec::new()));
            let options =
                SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
            writer
                .start_file("ppt/slides/slide1.xml", options)
                .expect("start slide entry");
            let xml = format!(
                r#"<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><a:p><a:r><a:t>{slide_text}</a:t></a:r></a:p></p:sld>"#
            );
            writer.write_all(xml.as_bytes()).expect("write slide XML");
            writer.finish().expect("finish PPTX zip").into_inner()
        }

        let equivalent_left = build_pptx("Hello");
        let equivalent_right = build_pptx("Hello");
        let equivalent = compare(&SdkRequest {
            format: Some("document".to_string()),
            request: CompareRequest::new(
                "pptx-equivalent",
                "deck.pptx",
                CompareMode::Semantic,
                SourceInput::new("left.pptx"),
                SourceInput::new("right.pptx"),
            ),
            input: CompareInput::Inline {
                left: ByteInput::bytes(&equivalent_left),
                right: ByteInput::bytes(&equivalent_right),
            },
        });
        assert_eq!(equivalent.status, ResponseStatus::Completed);
        let CompareOutcome::Pair { result } = &equivalent.outcome else {
            panic!("expected pair comparison outcome");
        };
        assert_eq!(result.semantic.verdict, SemanticVerdict::Equivalent);
        assert!(result.changes.is_empty());

        let different_left = build_pptx("Hello");
        let different_right = build_pptx("World");
        let different = compare(&SdkRequest {
            format: Some("document".to_string()),
            request: CompareRequest::new(
                "pptx-different",
                "deck.pptx",
                CompareMode::Semantic,
                SourceInput::new("left.pptx"),
                SourceInput::new("right.pptx"),
            ),
            input: CompareInput::Inline {
                left: ByteInput::bytes(&different_left),
                right: ByteInput::bytes(&different_right),
            },
        });
        assert_eq!(different.status, ResponseStatus::Completed);
        let CompareOutcome::Pair { result } = &different.outcome else {
            panic!("expected pair comparison outcome");
        };
        assert_eq!(result.semantic.verdict, SemanticVerdict::Different);
        assert!(!result.changes.is_empty());

        let valid_left = build_pptx("Hello");
        let corrupt_right = b"not-a-pptx";
        let corrupt = compare(&SdkRequest {
            format: Some("document".to_string()),
            request: CompareRequest::new(
                "pptx-corrupt",
                "deck.pptx",
                CompareMode::Semantic,
                SourceInput::new("left.pptx"),
                SourceInput::new("right.pptx"),
            ),
            input: CompareInput::Inline {
                left: ByteInput::bytes(&valid_left),
                right: ByteInput::bytes(corrupt_right),
            },
        });
        assert_eq!(corrupt.status, ResponseStatus::Failed);
        let CompareOutcome::Pair { result } = &corrupt.outcome else {
            panic!("expected pair comparison outcome for corrupt input");
        };
        assert_eq!(result.state, RunState::Failed);
        assert!(result
            .errors
            .iter()
            .any(|e| e.code == ErrorCode::DecodeError));
    }

    #[test]
    fn ods_semantic_compare_unkeyed_keyed_and_corrupt() {
        fn build_ods(amount: &str, doubled: &str, formula: &str) -> Vec<u8> {
            use std::io::Write;
            use zip::write::SimpleFileOptions;
            use zip::{CompressionMethod, ZipWriter};

            let mut writer = ZipWriter::new(std::io::Cursor::new(Vec::new()));
            let stored = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
            writer
                .start_file("mimetype", stored)
                .expect("start mimetype entry");
            writer
                .write_all(b"application/vnd.oasis.opendocument.spreadsheet")
                .expect("write mimetype");

            let manifest_options =
                SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            writer
                .start_file("META-INF/manifest.xml", manifest_options)
                .expect("start manifest entry");
            let manifest = r#"<?xml version="1.0" encoding="UTF-8"?><manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0" manifest:version="1.2"><manifest:file-entry manifest:full-path="/" manifest:version="1.2" manifest:media-type="application/vnd.oasis.opendocument.spreadsheet"/><manifest:file-entry manifest:full-path="content.xml" manifest:media-type="text/xml"/></manifest:manifest>"#;
            writer
                .write_all(manifest.as_bytes())
                .expect("write manifest");

            let content_options =
                SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            writer
                .start_file("content.xml", content_options)
                .expect("start content entry");
            let content = format!(
                r#"<?xml version="1.0" encoding="UTF-8"?><office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" office:version="1.2"><office:body><office:spreadsheet><table:table table:name="Summary"><table:table-row><table:table-cell office:value-type="string"><text:p>id</text:p></table:table-cell><table:table-cell office:value-type="string"><text:p>amount</text:p></table:table-cell><table:table-cell office:value-type="string"><text:p>doubled</text:p></table:table-cell></table:table-row><table:table-row><table:table-cell office:value-type="string"><text:p>A1</text:p></table:table-cell><table:table-cell office:value-type="float" office:value="{amount}"><text:p>{amount}</text:p></table:table-cell><table:table-cell table:formula="{formula}" office:value-type="float" office:value="{doubled}"><text:p>{doubled}</text:p></table:table-cell></table:table-row></table:table></office:spreadsheet></office:body></office:document-content>"#
            );
            writer
                .write_all(content.as_bytes())
                .expect("write content XML");

            writer.finish().expect("finish ODS zip").into_inner()
        }

        let equivalent_left = build_ods("10", "20", "of:=[.B2]*2");
        let equivalent_right = build_ods("10", "20", "of:=[.B2]*2");
        let equivalent = compare(&SdkRequest {
            format: Some("xlsx".to_string()),
            request: CompareRequest::new(
                "ods-unkeyed-equivalent",
                "sheet.ods",
                CompareMode::Semantic,
                SourceInput::new("left.ods"),
                SourceInput::new("right.ods"),
            ),
            input: CompareInput::Inline {
                left: ByteInput::bytes(&equivalent_left),
                right: ByteInput::bytes(&equivalent_right),
            },
        });
        assert_eq!(equivalent.status, ResponseStatus::Completed);
        let CompareOutcome::Pair { result } = &equivalent.outcome else {
            panic!("expected pair comparison outcome");
        };
        assert_eq!(result.semantic.verdict, SemanticVerdict::Equivalent);
        assert!(result.changes.is_empty());

        let different_left = build_ods("10", "20", "of:=[.B2]*2");
        let different_right = build_ods("12", "24", "of:=[.B2]*2");
        let different = compare(&SdkRequest {
            format: Some("xlsx".to_string()),
            request: CompareRequest::new(
                "ods-unkeyed-different",
                "sheet.ods",
                CompareMode::Semantic,
                SourceInput::new("left.ods"),
                SourceInput::new("right.ods"),
            ),
            input: CompareInput::Inline {
                left: ByteInput::bytes(&different_left),
                right: ByteInput::bytes(&different_right),
            },
        });
        assert_eq!(different.status, ResponseStatus::Completed);
        let CompareOutcome::Pair { result } = &different.outcome else {
            panic!("expected pair comparison outcome");
        };
        assert_eq!(result.semantic.verdict, SemanticVerdict::Different);
        assert!(!result.changes.is_empty());

        let formula_left = build_ods("10", "20", "of:=[.B2]*2");
        let formula_right = build_ods("10", "20", "of:=[.B2]+[.B2]");
        let formula_changed = compare(&SdkRequest {
            format: Some("xlsx".to_string()),
            request: CompareRequest::new(
                "ods-unkeyed-formula",
                "sheet.ods",
                CompareMode::Semantic,
                SourceInput::new("left.ods"),
                SourceInput::new("right.ods"),
            ),
            input: CompareInput::Inline {
                left: ByteInput::bytes(&formula_left),
                right: ByteInput::bytes(&formula_right),
            },
        });
        assert_eq!(formula_changed.status, ResponseStatus::Completed);
        let CompareOutcome::Pair { result } = &formula_changed.outcome else {
            panic!("expected pair comparison outcome");
        };
        assert_eq!(result.semantic.verdict, SemanticVerdict::Different);
        assert!(!result.changes.is_empty());
        assert!(result
            .changes
            .iter()
            .all(|change| change.importance == Importance::Minor));

        let keyed_rules = || CsvRules {
            key: "id".to_string(),
            column: "amount".to_string(),
            value_type: CsvColumnType::Decimal,
            key_type: CsvKeyType::Text,
            order: CsvRowOrder::Unordered,
            duplicate_keys: DuplicateKeyPolicy::Ambiguous,
            absolute_tolerance: Some("0.5".to_string()),
            delimiter: None,
        };

        let keyed_equivalent_left = build_ods("10.0", "20.0", "of:=[.B2]*2");
        let keyed_equivalent_right = build_ods("10.2", "20.0", "of:=[.B2]*2");
        let keyed_equivalent = compare(&SdkRequest {
            format: Some("xlsx".to_string()),
            request: CompareRequest::new(
                "ods-keyed-equivalent",
                "sheet.ods",
                CompareMode::Semantic,
                SourceInput::new("left.ods"),
                SourceInput::new("right.ods"),
            )
            .with_csv_rules(keyed_rules()),
            input: CompareInput::Inline {
                left: ByteInput::bytes(&keyed_equivalent_left),
                right: ByteInput::bytes(&keyed_equivalent_right),
            },
        });
        assert_eq!(keyed_equivalent.status, ResponseStatus::Completed);
        let CompareOutcome::Pair { result } = &keyed_equivalent.outcome else {
            panic!("expected pair comparison outcome");
        };
        assert_eq!(result.semantic.verdict, SemanticVerdict::Equivalent);

        let keyed_different_left = build_ods("10.0", "20.0", "of:=[.B2]*2");
        let keyed_different_right = build_ods("12.0", "20.0", "of:=[.B2]*2");
        let keyed_different = compare(&SdkRequest {
            format: Some("xlsx".to_string()),
            request: CompareRequest::new(
                "ods-keyed-different",
                "sheet.ods",
                CompareMode::Semantic,
                SourceInput::new("left.ods"),
                SourceInput::new("right.ods"),
            )
            .with_csv_rules(keyed_rules()),
            input: CompareInput::Inline {
                left: ByteInput::bytes(&keyed_different_left),
                right: ByteInput::bytes(&keyed_different_right),
            },
        });
        assert_eq!(keyed_different.status, ResponseStatus::Completed);
        let CompareOutcome::Pair { result } = &keyed_different.outcome else {
            panic!("expected pair comparison outcome");
        };
        assert_eq!(result.semantic.verdict, SemanticVerdict::Different);

        let valid_left = build_ods("10", "20", "of:=[.B2]*2");
        let corrupt_right = b"not-an-ods";
        let corrupt = compare(&SdkRequest {
            format: Some("xlsx".to_string()),
            request: CompareRequest::new(
                "ods-corrupt",
                "sheet.ods",
                CompareMode::Semantic,
                SourceInput::new("left.ods"),
                SourceInput::new("right.ods"),
            ),
            input: CompareInput::Inline {
                left: ByteInput::bytes(&valid_left),
                right: ByteInput::bytes(corrupt_right),
            },
        });
        assert_eq!(corrupt.status, ResponseStatus::Failed);
        let CompareOutcome::Pair { result } = &corrupt.outcome else {
            panic!("expected pair comparison outcome for corrupt input");
        };
        assert_eq!(result.state, RunState::Failed);
        assert!(result
            .errors
            .iter()
            .any(|e| e.code == ErrorCode::DecodeError));
    }

    fn build_multi_sheet_ods(tables_xml: &str) -> Vec<u8> {
        use std::io::Write;
        use zip::write::SimpleFileOptions;
        use zip::{CompressionMethod, ZipWriter};

        let cursor = std::io::Cursor::new(Vec::new());
        let mut writer = ZipWriter::new(cursor);

        writer
            .start_file(
                "mimetype",
                SimpleFileOptions::default().compression_method(CompressionMethod::Stored),
            )
            .expect("start mimetype entry");
        writer
            .write_all(b"application/vnd.oasis.opendocument.spreadsheet")
            .expect("write mimetype");

        writer
            .start_file(
                "META-INF/manifest.xml",
                SimpleFileOptions::default().compression_method(CompressionMethod::Deflated),
            )
            .expect("start manifest entry");
        let manifest = r#"<?xml version="1.0" encoding="UTF-8"?><manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0" manifest:version="1.2"><manifest:file-entry manifest:full-path="/" manifest:version="1.2" manifest:media-type="application/vnd.oasis.opendocument.spreadsheet"/><manifest:file-entry manifest:full-path="content.xml" manifest:media-type="text/xml"/></manifest:manifest>"#;
        writer
            .write_all(manifest.as_bytes())
            .expect("write manifest");

        writer
            .start_file(
                "content.xml",
                SimpleFileOptions::default().compression_method(CompressionMethod::Deflated),
            )
            .expect("start content entry");
        let content = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" office:version="1.2"><office:body><office:spreadsheet>{tables_xml}</office:spreadsheet></office:body></office:document-content>"#
        );
        writer
            .write_all(content.as_bytes())
            .expect("write content XML");

        writer.finish().expect("finish ODS zip").into_inner()
    }

    #[test]
    fn ods_keyed_multi_sheet_reconciles_all_sheets_and_validates_keys() {
        let string_cell = |value: &str| {
            format!(
                r#"<table:table-cell office:value-type="string"><text:p>{value}</text:p></table:table-cell>"#
            )
        };
        let number_cell = |value: &str| {
            format!(
                r#"<table:table-cell office:value-type="float" office:value="{value}"><text:p>{value}</text:p></table:table-cell>"#
            )
        };
        let build_table = |name: &str, headers: &[String], cells: &[String]| {
            format!(
                r#"<table:table table:name="{name}"><table:table-row>{}</table:table-row><table:table-row>{}</table:table-row></table:table>"#,
                headers.concat(),
                cells.concat()
            )
        };

        let keyed_rules = || CsvRules {
            key: "id".to_string(),
            column: "amount".to_string(),
            value_type: CsvColumnType::Decimal,
            key_type: CsvKeyType::Text,
            order: CsvRowOrder::Unordered,
            duplicate_keys: DuplicateKeyPolicy::Ambiguous,
            absolute_tolerance: Some("0.5".to_string()),
            delimiter: None,
        };

        let summary_left = build_table(
            "Summary",
            &[string_cell("id"), string_cell("amount")],
            &[string_cell("A1"), number_cell("10.0")],
        );
        let summary_right = build_table(
            "Summary",
            &[string_cell("id"), string_cell("amount")],
            &[string_cell("A1"), number_cell("10.2")],
        );

        let detail_diff_left = build_table(
            "Detail",
            &[string_cell("id"), string_cell("amount")],
            &[string_cell("B1"), number_cell("100.0")],
        );
        let detail_diff_right = build_table(
            "Detail",
            &[string_cell("id"), string_cell("amount")],
            &[string_cell("B1"), number_cell("105.0")],
        );
        let left = build_multi_sheet_ods(&format!("{summary_left}{detail_diff_left}"));
        let right = build_multi_sheet_ods(&format!("{summary_right}{detail_diff_right}"));
        let different = compare(&SdkRequest {
            format: Some("xlsx".to_string()),
            request: CompareRequest::new(
                "ods-keyed-multi-sheet-different",
                "sheet.ods",
                CompareMode::Semantic,
                SourceInput::new("left.ods"),
                SourceInput::new("right.ods"),
            )
            .with_csv_rules(keyed_rules()),
            input: CompareInput::Inline {
                left: ByteInput::bytes(&left),
                right: ByteInput::bytes(&right),
            },
        });
        assert_eq!(different.status, ResponseStatus::Completed);
        let CompareOutcome::Pair { result } = &different.outcome else {
            panic!("expected pair comparison outcome");
        };
        assert_eq!(result.semantic.verdict, SemanticVerdict::Different);
        assert!(result.changes.iter().any(|c| c
            .pointer
            .as_deref()
            .is_some_and(|p| p.starts_with("Detail!"))));

        let detail_unkeyed_left = build_table(
            "Detail",
            &[string_cell("note"), string_cell("value")],
            &[string_cell("alpha"), number_cell("100.0")],
        );
        let detail_unkeyed_right = build_table(
            "Detail",
            &[string_cell("note"), string_cell("value")],
            &[string_cell("beta"), number_cell("100.0")],
        );
        let left = build_multi_sheet_ods(&format!("{summary_left}{detail_unkeyed_left}"));
        let right = build_multi_sheet_ods(&format!("{summary_right}{detail_unkeyed_right}"));
        let unkeyed_detail = compare(&SdkRequest {
            format: Some("xlsx".to_string()),
            request: CompareRequest::new(
                "ods-keyed-multi-sheet-unkeyed-detail",
                "sheet.ods",
                CompareMode::Semantic,
                SourceInput::new("left.ods"),
                SourceInput::new("right.ods"),
            )
            .with_csv_rules(keyed_rules()),
            input: CompareInput::Inline {
                left: ByteInput::bytes(&left),
                right: ByteInput::bytes(&right),
            },
        });
        assert_eq!(unkeyed_detail.status, ResponseStatus::Completed);
        let CompareOutcome::Pair { result } = &unkeyed_detail.outcome else {
            panic!("expected pair comparison outcome");
        };
        assert_eq!(result.semantic.verdict, SemanticVerdict::Different);
        assert!(result.changes.iter().any(|c| c
            .pointer
            .as_deref()
            .is_some_and(|p| p.starts_with("Detail!"))));

        let detail_close_left = build_table(
            "Detail",
            &[string_cell("id"), string_cell("amount")],
            &[string_cell("B1"), number_cell("100.0")],
        );
        let detail_close_right = build_table(
            "Detail",
            &[string_cell("id"), string_cell("amount")],
            &[string_cell("B1"), number_cell("100.1")],
        );
        let left = build_multi_sheet_ods(&format!("{summary_left}{detail_close_left}"));
        let right = build_multi_sheet_ods(&format!("{summary_right}{detail_close_right}"));
        let equivalent = compare(&SdkRequest {
            format: Some("xlsx".to_string()),
            request: CompareRequest::new(
                "ods-keyed-multi-sheet-equivalent",
                "sheet.ods",
                CompareMode::Semantic,
                SourceInput::new("left.ods"),
                SourceInput::new("right.ods"),
            )
            .with_csv_rules(keyed_rules()),
            input: CompareInput::Inline {
                left: ByteInput::bytes(&left),
                right: ByteInput::bytes(&right),
            },
        });
        assert_eq!(equivalent.status, ResponseStatus::Completed);
        let CompareOutcome::Pair { result } = &equivalent.outcome else {
            panic!("expected pair comparison outcome");
        };
        assert_eq!(result.semantic.verdict, SemanticVerdict::Equivalent);

        let missing_key_left = build_table(
            "OnlySheet",
            &[string_cell("code"), string_cell("amount")],
            &[string_cell("C1"), number_cell("10.0")],
        );
        let missing_key_right = build_table(
            "OnlySheet",
            &[string_cell("code"), string_cell("amount")],
            &[string_cell("C1"), number_cell("10.2")],
        );
        let left = build_multi_sheet_ods(&missing_key_left);
        let right = build_multi_sheet_ods(&missing_key_right);
        let invalid_key = compare(&SdkRequest {
            format: Some("xlsx".to_string()),
            request: CompareRequest::new(
                "ods-keyed-invalid-keys",
                "sheet.ods",
                CompareMode::Semantic,
                SourceInput::new("left.ods"),
                SourceInput::new("right.ods"),
            )
            .with_csv_rules(keyed_rules()),
            input: CompareInput::Inline {
                left: ByteInput::bytes(&left),
                right: ByteInput::bytes(&right),
            },
        });
        assert_eq!(invalid_key.status, ResponseStatus::Failed);
        let CompareOutcome::Pair { result } = &invalid_key.outcome else {
            panic!("expected pair comparison outcome");
        };
        assert_eq!(result.state, RunState::Failed);
        assert!(result
            .errors
            .iter()
            .any(|e| e.code == ErrorCode::InvalidRule));
    }

    #[test]
    fn ods_compound_csv_per_column_absolute_and_relative_tolerance() {
        let run = |left: Vec<u8>, right: Vec<u8>| {
            let mut req = CompareRequest::new(
                "ods-compound-tolerance",
                "sheet.ods",
                CompareMode::Semantic,
                SourceInput::new("left.ods"),
                SourceInput::new("right.ods"),
            );
            req.rules.compound_csv = Some(diff_core::CompoundCsvRules {
                key_columns: vec!["id".to_string()],
                policies: vec![
                    diff_core::compound_csv::ColumnPolicy {
                        name: "id".to_string(),
                        col_type: diff_core::compound_csv::ColumnType::Text,
                        is_key: true,
                        tolerance: None,
                        unit: None,
                    },
                    diff_core::compound_csv::ColumnPolicy {
                        name: "col_a".to_string(),
                        col_type: diff_core::compound_csv::ColumnType::Decimal,
                        is_key: false,
                        tolerance: Some(diff_core::compound_csv::ToleranceMode::Absolute(
                            "0.01".to_string(),
                        )),
                        unit: None,
                    },
                    diff_core::compound_csv::ColumnPolicy {
                        name: "col_b".to_string(),
                        col_type: diff_core::compound_csv::ColumnType::Decimal,
                        is_key: false,
                        tolerance: Some(diff_core::compound_csv::ToleranceMode::Relative(
                            "0.05".to_string(),
                        )),
                        unit: None,
                    },
                ],
                semantics: diff_core::compound_csv::CollectionSemantics::Set,
            });

            let response = compare(&SdkRequest {
                format: Some("xlsx".to_string()),
                request: req,
                input: CompareInput::Inline {
                    left: ByteInput::bytes(&left),
                    right: ByteInput::bytes(&right),
                },
            });
            assert_eq!(response.status, ResponseStatus::Completed);
            let CompareOutcome::Pair { result } = response.outcome else {
                panic!("expected pair comparison outcome");
            };
            result
        };

        let text_cell = |value: &str| {
            format!(
                r#"<table:table-cell office:value-type="string"><text:p>{value}</text:p></table:table-cell>"#
            )
        };
        let number_cell = |value: &str| {
            format!(
                r#"<table:table-cell office:value-type="float" office:value="{value}"><text:p>{value}</text:p></table:table-cell>"#
            )
        };
        let build_data_ods = |col_a: &str, col_b: &str| {
            let table_xml = format!(
                r#"<table:table table:name="Data"><table:table-row>{}{}{}</table:table-row><table:table-row>{}{}{}</table:table-row></table:table>"#,
                text_cell("id"),
                text_cell("col_a"),
                text_cell("col_b"),
                text_cell("A1"),
                number_cell(col_a),
                number_cell(col_b),
            );
            build_multi_sheet_ods(&table_xml)
        };

        let left = build_data_ods("1.000", "100.0");
        let right_within = build_data_ods("1.005", "104.0");

        let equivalent = run(left.clone(), right_within);
        assert_eq!(equivalent.semantic.verdict, SemanticVerdict::Equivalent);

        let right_out_of_tolerance = build_data_ods("1.005", "110.0");
        let different = run(left, right_out_of_tolerance);
        assert_eq!(different.semantic.verdict, SemanticVerdict::Different);
        assert!(different
            .changes
            .iter()
            .any(|change| change.column.as_deref() == Some("col_b")
                && change.importance == Importance::Major));
    }

    #[test]
    fn ods_unkeyed_formula_only_change_is_different_with_minor_importance() {
        let build_ods = |a: &str, b: &str, formula: &str| {
            let table_xml = format!(
                r#"<table:table table:name="Sheet1">
<table:table-row>
<table:table-cell office:value-type="string"><text:p>id</text:p></table:table-cell>
<table:table-cell office:value-type="string"><text:p>amount</text:p></table:table-cell>
</table:table-row>
<table:table-row>
<table:table-cell office:value-type="string"><text:p>{a}</text:p></table:table-cell>
<table:table-cell office:value-type="float" office:value="{b}"><text:p>{b}</text:p></table:table-cell>
<table:table-cell table:formula="{formula}" office:value-type="float" office:value="{b}"><text:p>{b}</text:p></table:table-cell>
</table:table-row>
</table:table>"#
            );
            build_multi_sheet_ods(&table_xml)
        };
        let formula_left = build_ods("10", "20", "of:=[.B2]*2");
        let formula_right = build_ods("10", "20", "of:=[.B2]+[.B2]");
        let response = compare(&SdkRequest {
            format: Some("xlsx".to_string()),
            request: CompareRequest::new(
                "ods-unkeyed-formula-different",
                "sheet.ods",
                CompareMode::Semantic,
                SourceInput::new("left.ods"),
                SourceInput::new("right.ods"),
            ),
            input: CompareInput::Inline {
                left: ByteInput::bytes(&formula_left),
                right: ByteInput::bytes(&formula_right),
            },
        });
        assert_eq!(response.status, ResponseStatus::Completed);
        let CompareOutcome::Pair { result } = &response.outcome else {
            panic!("expected pair comparison outcome");
        };
        assert_eq!(result.semantic.verdict, SemanticVerdict::Different);
        assert!(!result.changes.is_empty());
        assert!(result
            .changes
            .iter()
            .all(|change| change.importance == Importance::Minor));
    }

    #[test]
    fn cross_format_ods_vs_xlsx_semantic_compare() {
        fn build_xlsx(value: &str) -> Vec<u8> {
            use std::io::Write;

            let content_types = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
  <Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
</Types>"#;
            let root_rels = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>"#;
            let workbook = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets>
    <sheet name="Summary" sheetId="1" r:id="rId1"/>
  </sheets>
</workbook>"#;
            let workbook_rels = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
</Relationships>"#;
            let sheet = format!(
                r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>
    <row r="1">
      <c r="A1" t="inlineStr"><is><t>id</t></is></c>
      <c r="B1" t="inlineStr"><is><t>amount</t></is></c>
    </row>
    <row r="2">
      <c r="A2" t="inlineStr"><is><t>A1</t></is></c>
      <c r="B2"><v>{value}</v></c>
    </row>
  </sheetData>
</worksheet>"#
            );

            let mut cursor = std::io::Cursor::new(Vec::new());
            {
                let mut zip = zip::ZipWriter::new(&mut cursor);
                let files: [(&str, &str); 5] = [
                    ("[Content_Types].xml", content_types),
                    ("_rels/.rels", root_rels),
                    ("xl/workbook.xml", workbook),
                    ("xl/_rels/workbook.xml.rels", workbook_rels),
                    ("xl/worksheets/sheet1.xml", sheet.as_str()),
                ];
                for (name, content) in files {
                    zip.start_file(
                        name,
                        zip::write::SimpleFileOptions::default()
                            .compression_method(zip::CompressionMethod::Stored),
                    )
                    .unwrap();
                    zip.write_all(content.as_bytes()).unwrap();
                }
                zip.finish().unwrap();
            }
            cursor.into_inner()
        }

        let table_xml = r#"<table:table table:name="Summary">
<table:table-row>
<table:table-cell office:value-type="string"><text:p>id</text:p></table:table-cell>
<table:table-cell office:value-type="string"><text:p>amount</text:p></table:table-cell>
</table:table-row>
<table:table-row>
<table:table-cell office:value-type="string"><text:p>A1</text:p></table:table-cell>
<table:table-cell office:value-type="float" office:value="10"><text:p>10</text:p></table:table-cell>
</table:table-row>
</table:table>"#;
        let ods = build_multi_sheet_ods(table_xml);

        let run = |right: Vec<u8>| {
            let response = compare(&SdkRequest {
                format: Some("xlsx".to_string()),
                request: CompareRequest::new(
                    "cross-format-ods-vs-xlsx",
                    "sheet",
                    CompareMode::Semantic,
                    SourceInput::new("left.ods"),
                    SourceInput::new("right.xlsx"),
                ),
                input: CompareInput::Inline {
                    left: ByteInput::bytes(&ods),
                    right: ByteInput::bytes(&right),
                },
            });
            assert_eq!(response.status, ResponseStatus::Completed);
            let CompareOutcome::Pair { result } = response.outcome else {
                panic!("expected pair comparison outcome");
            };
            result
        };

        let same = run(build_xlsx("10"));
        assert_eq!(same.semantic.verdict, SemanticVerdict::Equivalent);
        assert!(same.changes.is_empty());

        let changed = run(build_xlsx("15"));
        assert_eq!(changed.semantic.verdict, SemanticVerdict::Different);
        assert!(!changed.changes.is_empty());
    }

    fn run_document_compare(left: &[u8], right: &[u8]) -> (ResponseStatus, CompareResult) {
        let response = compare(&SdkRequest {
            format: Some("document".to_string()),
            request: CompareRequest::new(
                "doc-semantic-test",
                "document",
                CompareMode::Semantic,
                SourceInput::new("left.doc"),
                SourceInput::new("right.doc"),
            ),
            input: CompareInput::Inline {
                left: ByteInput::bytes(left),
                right: ByteInput::bytes(right),
            },
        });
        let status = response.status;
        let CompareOutcome::Pair { result } = response.outcome else {
            panic!("expected pair comparison outcome");
        };
        (status, result)
    }

    fn p1b3_write_u16(buf: &mut [u8], offset: usize, value: u16) {
        buf[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn p1b3_write_u32(buf: &mut [u8], offset: usize, value: u32) {
        buf[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn p1b3_write_fib_pair(buf: &mut [u8], base: usize, index: usize, fc: u32, lcb: u32) {
        let off = base + index * 8;
        p1b3_write_u32(buf, off, fc);
        p1b3_write_u32(buf, off + 4, lcb);
    }

    #[allow(clippy::too_many_arguments)]
    fn p1b3_write_dir_entry(
        entry: &mut [u8],
        name: &str,
        object_type: u8,
        color: u8,
        left: u32,
        right: u32,
        child: u32,
        start_sector: u32,
        stream_size: u64,
    ) {
        let units: Vec<u16> = name.encode_utf16().collect();
        for (i, unit) in units.iter().enumerate() {
            p1b3_write_u16(entry, i * 2, *unit);
        }
        let name_len = (units.len() + 1) * 2;
        p1b3_write_u16(entry, 64, name_len as u16);
        entry[66] = object_type;
        entry[67] = color;
        p1b3_write_u32(entry, 68, left);
        p1b3_write_u32(entry, 72, right);
        p1b3_write_u32(entry, 76, child);
        p1b3_write_u32(entry, 116, start_sector);
        entry[120..128].copy_from_slice(&stream_size.to_le_bytes());
    }

    fn build_ole2_cfb(streams: &[(&str, &[u8])]) -> Vec<u8> {
        const SECTOR: usize = 512;
        const ENDOFCHAIN: u32 = 0xFFFF_FFFE;
        const FREESECT: u32 = 0xFFFF_FFFF;
        const FATSECT: u32 = 0xFFFF_FFFD;
        assert!(streams.len() <= 3);

        let mut header = vec![0u8; SECTOR];
        header[0..8].copy_from_slice(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]);
        p1b3_write_u16(&mut header, 24, 0x003E);
        p1b3_write_u16(&mut header, 26, 3);
        p1b3_write_u16(&mut header, 28, 0xFFFE);
        p1b3_write_u16(&mut header, 30, 9);
        p1b3_write_u16(&mut header, 32, 6);
        p1b3_write_u32(&mut header, 40, 0);
        p1b3_write_u32(&mut header, 44, 1);
        p1b3_write_u32(&mut header, 48, 1);
        p1b3_write_u32(&mut header, 52, 0);
        p1b3_write_u32(&mut header, 56, 4096);
        p1b3_write_u32(&mut header, 60, ENDOFCHAIN);
        p1b3_write_u32(&mut header, 64, 0);
        p1b3_write_u32(&mut header, 68, ENDOFCHAIN);
        p1b3_write_u32(&mut header, 72, 0);
        for i in 0..109 {
            p1b3_write_u32(&mut header, 76 + i * 4, if i == 0 { 0 } else { FREESECT });
        }

        let mut sorted_streams = streams.to_vec();
        sorted_streams
            .sort_by_key(|(name, _)| (name.encode_utf16().count(), name.to_ascii_uppercase()));
        let mut next_sector: u32 = 2;
        let mut stream_info: Vec<(&str, u32, usize, usize)> = Vec::new();
        let mut sector_data: Vec<Vec<u8>> = Vec::new();
        for (name, data) in sorted_streams {
            let padded_len = data.len().max(4096);
            let sector_count = padded_len.div_ceil(SECTOR);
            let start = next_sector;
            for s in 0..sector_count {
                let mut sec = vec![0u8; SECTOR];
                let start_off = s * SECTOR;
                if start_off < data.len() {
                    let end_off = (start_off + SECTOR).min(data.len());
                    sec[..end_off - start_off].copy_from_slice(&data[start_off..end_off]);
                }
                sector_data.push(sec);
            }
            stream_info.push((name, start, padded_len, sector_count));
            next_sector += sector_count as u32;
        }

        let total_sectors = 2 + sector_data.len();
        assert!(total_sectors <= 128);
        let mut fat = vec![FREESECT; 128];
        fat[0] = FATSECT;
        fat[1] = ENDOFCHAIN;
        for (_, start, _, count) in &stream_info {
            for j in 0..*count {
                let idx = *start as usize + j;
                if j + 1 < *count {
                    fat[idx] = *start + j as u32 + 1;
                } else {
                    fat[idx] = ENDOFCHAIN;
                }
            }
        }

        let mut dir_sector = vec![0u8; SECTOR];
        p1b3_write_dir_entry(
            &mut dir_sector[0..128],
            "Root Entry",
            5,
            1,
            0xFFFF_FFFF,
            0xFFFF_FFFF,
            1,
            ENDOFCHAIN,
            0,
        );
        for (i, (name, start, padded_len, _)) in stream_info.iter().enumerate() {
            let entry = i + 1;
            let right = if i + 2 <= stream_info.len() {
                (i + 2) as u32
            } else {
                0xFFFF_FFFF
            };
            p1b3_write_dir_entry(
                &mut dir_sector[entry * 128..(entry + 1) * 128],
                name,
                2,
                1,
                0xFFFF_FFFF,
                right,
                0xFFFF_FFFF,
                *start,
                *padded_len as u64,
            );
        }

        let mut out = Vec::with_capacity(SECTOR * (total_sectors + 1));
        out.extend_from_slice(&header);
        let mut fat_sector = vec![0u8; SECTOR];
        for (i, entry) in fat.iter().enumerate() {
            p1b3_write_u32(&mut fat_sector, i * 4, *entry);
        }
        out.extend_from_slice(&fat_sector);
        out.extend_from_slice(&dir_sector);
        for sec in sector_data {
            out.extend_from_slice(&sec);
        }
        out
    }

    fn build_test_word97_doc(text: &str, encrypted: bool) -> Vec<u8> {
        const TEXT_AT: usize = 1024;
        let full_text = format!("{text}\r");
        let encoded: Vec<u8> = full_text
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        let ccp_text = full_text.chars().count() as u32;
        let fc_start = TEXT_AT as u32;
        let fc_end = (TEXT_AT + encoded.len()) as u32;
        let fkp_at = (TEXT_AT + encoded.len()).div_ceil(512) * 512;

        let mut fkp = vec![0u8; 512];
        p1b3_write_u32(&mut fkp, 0, fc_start);
        p1b3_write_u32(&mut fkp, 4, fc_end);
        fkp[506..510].copy_from_slice(&[0u8, 1, 0, 0]);
        fkp[8] = (506 / 2) as u8;
        fkp[511] = 1;

        let mut stsh = Vec::new();
        stsh.extend_from_slice(&18u16.to_le_bytes());
        let mut stshi = [0u8; 18];
        p1b3_write_u16(&mut stshi, 0, 1);
        p1b3_write_u16(&mut stshi, 2, 10);
        stsh.extend_from_slice(&stshi);
        let mut std = Vec::new();
        let mut base = [0u8; 10];
        base[0..2].copy_from_slice(&0u16.to_le_bytes());
        base[2..4].copy_from_slice(&(((0xFFFu16) << 4) | 1u16).to_le_bytes());
        std.extend_from_slice(&base);
        let name = "Normal";
        std.extend_from_slice(&(name.encode_utf16().count() as u16).to_le_bytes());
        for unit in name.encode_utf16() {
            std.extend_from_slice(&unit.to_le_bytes());
        }
        std.extend_from_slice(&0u16.to_le_bytes());
        std.extend_from_slice(&2u16.to_le_bytes());
        std.extend_from_slice(&0u16.to_le_bytes());
        std.extend_from_slice(&0u16.to_le_bytes());
        stsh.extend_from_slice(&(std.len() as u16).to_le_bytes());
        stsh.extend_from_slice(&std);

        let mut clx = Vec::new();
        clx.push(0x02);
        clx.extend_from_slice(&16u32.to_le_bytes());
        clx.extend_from_slice(&0u32.to_le_bytes());
        clx.extend_from_slice(&ccp_text.to_le_bytes());
        clx.extend_from_slice(&0u16.to_le_bytes());
        clx.extend_from_slice(&(TEXT_AT as u32).to_le_bytes());
        clx.extend_from_slice(&0u16.to_le_bytes());

        let mut papx = Vec::new();
        papx.extend_from_slice(&fc_start.to_le_bytes());
        papx.extend_from_slice(&fc_end.to_le_bytes());
        papx.extend_from_slice(&((fkp_at / 512) as u32).to_le_bytes());

        let stsh_at = 0usize;
        let clx_at = (stsh_at + stsh.len() + 3) & !3;
        let papx_at = (clx_at + clx.len() + 3) & !3;
        let mut table = vec![0u8; papx_at + papx.len()];
        table[stsh_at..stsh_at + stsh.len()].copy_from_slice(&stsh);
        table[clx_at..clx_at + clx.len()].copy_from_slice(&clx);
        table[papx_at..papx_at + papx.len()].copy_from_slice(&papx);

        let wd_len = (fkp_at + 512).max(TEXT_AT + encoded.len());
        let mut wd = vec![0u8; wd_len];
        p1b3_write_u16(&mut wd, 0, 0xA5EC);
        p1b3_write_u16(&mut wd, 2, 0x00C1);
        p1b3_write_u16(&mut wd, 10, if encrypted { 0x0100 } else { 0 });
        p1b3_write_u16(&mut wd, 32, 14);
        p1b3_write_u16(&mut wd, 62, 22);
        p1b3_write_u32(&mut wd, 76, ccp_text);
        p1b3_write_u16(&mut wd, 152, 93);
        p1b3_write_fib_pair(&mut wd, 154, 1, stsh_at as u32, stsh.len() as u32);
        p1b3_write_fib_pair(&mut wd, 154, 13, papx_at as u32, papx.len() as u32);
        p1b3_write_fib_pair(&mut wd, 154, 33, clx_at as u32, clx.len() as u32);
        wd[TEXT_AT..TEXT_AT + encoded.len()].copy_from_slice(&encoded);
        wd[fkp_at..fkp_at + 512].copy_from_slice(&fkp);

        build_ole2_cfb(&[("WordDocument", &wd), ("0Table", &table)])
    }

    fn build_test_word6_doc(text: &[u8]) -> Vec<u8> {
        const FC_MIN: usize = 0x300;
        const FONTS_AT: usize = 0x600;
        let mut wd = vec![0u8; 0x800];
        p1b3_write_u16(&mut wd, 0, 0xA5DC);
        p1b3_write_u16(&mut wd, 2, 0x0065);
        p1b3_write_u16(&mut wd, 10, 0);
        p1b3_write_u32(&mut wd, 0x18, FC_MIN as u32);
        p1b3_write_u32(&mut wd, 0x1C, (FC_MIN + text.len()) as u32);
        p1b3_write_u32(&mut wd, 0x34, text.len() as u32);
        wd[FC_MIN..FC_MIN + text.len()].copy_from_slice(text);
        let mut font_table = Vec::new();
        let font_record = b"Font0\0";
        let total = (2 + 1 + 5 + font_record.len()) as u16;
        font_table.extend_from_slice(&total.to_le_bytes());
        font_table.push((5 + font_record.len()) as u8);
        font_table.extend_from_slice(&[0, 0x90, 0x01, 0, 0]);
        font_table.extend_from_slice(font_record);
        wd[FONTS_AT..FONTS_AT + font_table.len()].copy_from_slice(&font_table);
        p1b3_write_u32(&mut wd, 0xD0, FONTS_AT as u32);
        p1b3_write_u32(&mut wd, 0xD4, font_table.len() as u32);
        build_ole2_cfb(&[("WordDocument", &wd)])
    }

    fn build_scanned_pdf() -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"%PDF-1.4\n");
        let mut offsets = Vec::new();

        offsets.push(out.len());
        out.extend_from_slice(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");

        offsets.push(out.len());
        out.extend_from_slice(b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n");

        offsets.push(out.len());
        out.extend_from_slice(
            b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /XObject << /Im1 4 0 R >> >> /Contents 5 0 R >>\nendobj\n",
        );

        offsets.push(out.len());
        out.extend_from_slice(
            b"4 0 obj\n<< /Type /XObject /Subtype /Image /Width 8 /Height 8 /ColorSpace /DeviceRGB /BitsPerComponent 8 /Length 192 >>\nstream\n",
        );
        out.extend_from_slice(&[0u8; 192]);
        out.extend_from_slice(b"\nendstream\nendobj\n");

        let content = b"q 8 0 0 8 50 500 cm /Im1 Do Q";
        offsets.push(out.len());
        out.extend_from_slice(
            format!("5 0 obj\n<< /Length {} >>\nstream\n", content.len()).as_bytes(),
        );
        out.extend_from_slice(content);
        out.extend_from_slice(b"\nendstream\nendobj\n");

        let xref_offset = out.len();
        out.extend_from_slice(b"xref\n0 6\n");
        out.extend_from_slice(b"0000000000 65535 f \n");
        for off in &offsets {
            out.extend_from_slice(format!("{:010} 00000 n \n", off).as_bytes());
        }
        out.extend_from_slice(
            format!(
                "trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n{}\n%%EOF\n",
                xref_offset
            )
            .as_bytes(),
        );
        out
    }

    #[test]
    fn legacy_doc_semantic_compare_covers_word97_word6_and_encrypted() {
        let a = build_test_word97_doc("identical", false);
        let b = build_test_word97_doc("identical", false);
        let (status, result) = run_document_compare(&a, &b);
        assert_eq!(status, ResponseStatus::Completed);
        assert_eq!(result.state, RunState::Completed);
        assert_eq!(result.semantic.verdict, SemanticVerdict::Equivalent);
        assert_eq!(result.coverage.state, CoverageState::Complete);

        let c = build_test_word97_doc("alpha", false);
        let d = build_test_word97_doc("beta", false);
        let (status, result) = run_document_compare(&c, &d);
        assert_eq!(status, ResponseStatus::Completed);
        assert_eq!(result.state, RunState::Completed);
        assert_eq!(result.semantic.verdict, SemanticVerdict::Different);
        assert!(!result.changes.is_empty());

        let w6a = build_test_word6_doc(b"Hello legacy");
        let w6b = build_test_word6_doc(b"Hello legacy");
        let (status, result) = run_document_compare(&w6a, &w6b);
        assert_eq!(status, ResponseStatus::Partial);
        assert_eq!(result.state, RunState::Completed);
        assert_eq!(result.coverage.state, CoverageState::Partial);
        assert_eq!(result.semantic.verdict, SemanticVerdict::Unknown);
        assert!(!result.changes.is_empty());

        let encrypted = build_test_word97_doc("secret", true);
        let (status, result) = run_document_compare(&encrypted, &encrypted);
        assert_eq!(status, ResponseStatus::Failed);
        assert_eq!(result.state, RunState::Failed);
        assert!(result
            .errors
            .iter()
            .any(|e| e.code == ErrorCode::DecodeError));
    }

    #[test]
    fn scanned_pdf_without_ocr_models_returns_partial_never_equivalent() {
        // `build_scanned_pdf` creates a PDF whose only content is a solid black
        // 8x8 RGB image and no text. OCR therefore can never produce readable
        // content: when models are absent the backend reports `ModelsNotFound`;
        // when models are installed, empty OCR output fails closed per B-1.
        // Either path deterministically yields Partial/Completed/Partial/Unknown
        // regardless of `DIFFSPAN_OCR_MODEL_DIR` in the outer environment, without
        // relying on `unsafe` `std::env::set_var`. Explicit missing-model isolation
        // is covered via `OcrConfig { model_dir: Some(...) }` in `diff-formats`.
        let scanned = build_scanned_pdf();
        let (status, result) = run_document_compare(&scanned, &scanned);
        assert_eq!(status, ResponseStatus::Partial);
        assert_eq!(result.state, RunState::Completed);
        assert_eq!(result.coverage.state, CoverageState::Partial);
        assert_eq!(result.coverage.semantic, CoverageState::Partial);
        assert_eq!(result.semantic.verdict, SemanticVerdict::Unknown);
        assert_ne!(result.semantic.verdict, SemanticVerdict::Equivalent);
        assert!(!result.errors.is_empty());
        assert!(result.errors.iter().any(|e| {
            e.message.contains("DIFFSPAN_OCR_MODEL_DIR") || e.message.contains("OCR")
        }));
    }

    fn build_multi_page_scanned_pdf(page_count: usize) -> Vec<u8> {
        let mut objects: Vec<Vec<u8>> = Vec::new();
        objects.push(b"<< /Type /Catalog /Pages 2 0 R >>".to_vec());

        let kids = (0..page_count)
            .map(|i| format!("{} 0 R", 5 + i))
            .collect::<Vec<_>>()
            .join(" ");
        objects.push(
            format!("<< /Type /Pages /Kids [{}] /Count {} >>", kids, page_count).into_bytes(),
        );

        let mut image = Vec::new();
        image.extend_from_slice(
            b"<< /Type /XObject /Subtype /Image /Width 8 /Height 8 /ColorSpace /DeviceRGB /BitsPerComponent 8 /Length 192 >>\nstream\n",
        );
        image.extend_from_slice(&[0u8; 192]);
        image.extend_from_slice(b"\nendstream");
        objects.push(image);

        let content = b"q 8 0 0 8 50 500 cm /Im1 Do Q";
        let mut content_obj = Vec::new();
        content_obj
            .extend_from_slice(format!("<< /Length {} >>\nstream\n", content.len()).as_bytes());
        content_obj.extend_from_slice(content);
        content_obj.extend_from_slice(b"\nendstream");
        objects.push(content_obj);

        for _ in 0..page_count {
            objects.push(
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /XObject << /Im1 3 0 R >> >> /Contents 4 0 R >>"
                    .to_vec(),
            );
        }

        let mut pdf = Vec::new();
        pdf.extend_from_slice(b"%PDF-1.4\n");
        let mut offsets = Vec::with_capacity(objects.len());
        for (idx, obj) in objects.iter().enumerate() {
            offsets.push(pdf.len());
            pdf.extend_from_slice(format!("{} 0 obj\n", idx + 1).as_bytes());
            pdf.extend_from_slice(obj);
            pdf.extend_from_slice(b"\nendobj\n");
        }
        let xref_offset = pdf.len();
        let total_objects = objects.len() + 1;
        pdf.extend_from_slice(
            format!("xref\n0 {}\n0000000000 65535 f \n", total_objects).as_bytes(),
        );
        for offset in offsets {
            pdf.extend_from_slice(format!("{:010} 00000 n \n", offset).as_bytes());
        }
        pdf.extend_from_slice(
            format!(
                "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{}\n%%EOF\n",
                total_objects, xref_offset
            )
            .as_bytes(),
        );
        pdf
    }

    fn build_single_page_text_pdf(text: &str) -> Vec<u8> {
        let escaped = text
            .replace('\\', "\\\\")
            .replace('(', "\\(")
            .replace(')', "\\)");
        let content = format!("BT /F1 12 Tf 72 720 Td ({}) Tj ET", escaped);

        let objects: Vec<Vec<u8>> = vec![
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>".to_vec(),
            {
                let mut stream = Vec::new();
                stream.extend_from_slice(
                    format!("<< /Length {} >>\nstream\n", content.len()).as_bytes(),
                );
                stream.extend_from_slice(content.as_bytes());
                stream.extend_from_slice(b"\nendstream");
                stream
            },
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec(),
        ];

        let mut pdf = Vec::new();
        pdf.extend_from_slice(b"%PDF-1.4\n");
        let mut offsets = Vec::with_capacity(objects.len());
        for (idx, obj) in objects.iter().enumerate() {
            offsets.push(pdf.len());
            pdf.extend_from_slice(format!("{} 0 obj\n", idx + 1).as_bytes());
            pdf.extend_from_slice(obj);
            pdf.extend_from_slice(b"\nendobj\n");
        }
        let xref_offset = pdf.len();
        let total_objects = objects.len() + 1;
        pdf.extend_from_slice(
            format!("xref\n0 {}\n0000000000 65535 f \n", total_objects).as_bytes(),
        );
        for offset in offsets {
            pdf.extend_from_slice(format!("{:010} 00000 n \n", offset).as_bytes());
        }
        pdf.extend_from_slice(
            format!(
                "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{}\n%%EOF\n",
                total_objects, xref_offset
            )
            .as_bytes(),
        );
        pdf
    }

    #[test]
    fn multi_page_scanned_pdf_aggregates_and_caps_warnings_with_unsupported_format_code() {
        let pdf30 = build_multi_page_scanned_pdf(30);
        let (status, result) = run_document_compare(&pdf30, &pdf30);
        assert_eq!(status, ResponseStatus::Partial);
        assert_eq!(result.coverage.state, CoverageState::Partial);
        assert_eq!(result.semantic.verdict, SemanticVerdict::Unknown);
        assert!(!result.errors.is_empty());
        assert!(result.errors.len() <= MAX_DOCUMENT_WARNING_ERRORS + 1);
        assert!(result.errors.iter().any(|e| {
            e.message.contains("30 scopes affected")
                && e.message.contains("page:1, page:2, page:3, ...")
        }));
        assert!(result
            .errors
            .iter()
            .all(|e| e.code == ErrorCode::UnsupportedFormat));

        let warnings: Vec<String> = (1..=25)
            .map(|i| format!("left page:{i} (unique unsupported reason {i}: not covered)"))
            .collect();
        let errors = aggregate_document_warnings(&warnings);
        assert_eq!(errors.len(), MAX_DOCUMENT_WARNING_ERRORS + 1);
        assert_eq!(errors.last().unwrap().code, ErrorCode::UnsupportedFormat);
        assert!(errors
            .last()
            .unwrap()
            .message
            .contains("9 additional document warnings folded"));
    }

    #[test]
    fn document_warning_classification_distinguishes_word6_encrypted_doc_budget_and_single_side() {
        let w6 = build_test_word6_doc(b"Hello legacy");
        let (status, result) = run_document_compare(&w6, &w6);
        assert_eq!(status, ResponseStatus::Partial);
        assert!(!result.errors.is_empty());
        assert!(result
            .errors
            .iter()
            .all(|e| e.code == ErrorCode::UnsupportedFormat));

        let enc = build_test_word97_doc("secret", true);
        let (status, result) = run_document_compare(&enc, &enc);
        assert_eq!(status, ResponseStatus::Failed);
        assert!(result
            .errors
            .iter()
            .any(|e| e.code == ErrorCode::DecodeError));

        let scanned = build_scanned_pdf();
        let text_pdf = build_single_page_text_pdf("Hello world");
        let (status, result) = run_document_compare(&scanned, &text_pdf);
        assert_eq!(status, ResponseStatus::Partial);
        assert!(result
            .errors
            .iter()
            .any(|e| e.side == Some(Side::Left) && e.code == ErrorCode::UnsupportedFormat));

        let (status, result) = run_document_compare(&text_pdf, &scanned);
        assert_eq!(status, ResponseStatus::Partial);
        assert!(result
            .errors
            .iter()
            .any(|e| e.side == Some(Side::Right) && e.code == ErrorCode::UnsupportedFormat));

        let left_only = vec![
            "left page:1 (unsupported layout: not covered)".to_string(),
            "left page:2 (unsupported layout: not covered)".to_string(),
        ];
        let errors = aggregate_document_warnings(&left_only);
        assert!(!errors.is_empty());
        assert!(errors
            .iter()
            .all(|e| e.side == Some(Side::Left) && e.code == ErrorCode::UnsupportedFormat));

        let right_only = vec!["right page:1 (unsupported layout: not covered)".to_string()];
        let errors = aggregate_document_warnings(&right_only);
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].side, Some(Side::Right));

        let both_sides = vec![
            "left page:1 (shared unsupported reason: not covered)".to_string(),
            "right page:1 (shared unsupported reason: not covered)".to_string(),
        ];
        let errors = aggregate_document_warnings(&both_sides);
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].side, None);

        let budget = vec!["left page:1 (OCR budget exceeded: max pages)".to_string()];
        let errors = aggregate_document_warnings(&budget);
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].code, ErrorCode::LimitExceeded);
        assert_eq!(errors[0].side, Some(Side::Left));

        let corrupt = vec!["right page:1 (OCR model load failed: corrupt onnx)".to_string()];
        let errors = aggregate_document_warnings(&corrupt);
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].code, ErrorCode::DecodeError);
        assert_eq!(errors[0].side, Some(Side::Right));
    }
}
