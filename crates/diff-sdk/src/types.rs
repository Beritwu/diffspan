//! Protocol data types shared by the Rust API and the JSON/JSONL wire layer.
//!
//! These types are serializable with `serde` and match `docs/protocol.md`:
//! request envelopes, responses, structured errors, batches and the canonical
//! field ordering used on the wire.

use std::fmt;

use diff_core::{
    ByteSpan, CompareRequest, CompareResult, ErrorCode, LimitKind, Side, SCHEMA_VERSION,
};
use serde::{Deserialize, Serialize};

/// Request envelope accepted by [`crate::compare`] and [`crate::batch`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SdkRequest {
    /// Optional explicit format (`bytes`, `text`, `csv`, `local_directory`).
    /// When omitted the effective format is inferred from the input kind,
    /// rules and mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    /// Underlying `diff-engine/1` contract request.
    pub request: CompareRequest,
    /// Input source description.
    pub input: CompareInput,
}

/// How the two sides of a request are supplied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CompareInput {
    /// Inline inputs carried in the request payload.
    Inline {
        /// Left (baseline) input.
        left: ByteInput,
        /// Right (candidate) input.
        right: ByteInput,
    },
    /// Two local filesystem paths read read-only with `std::fs::read`.
    Files {
        /// Path of the left input file.
        left_path: String,
        /// Path of the right input file.
        right_path: String,
    },
    /// Two local directory roots compared read-only (requires the `directory`
    /// feature to execute; without it the request fails with
    /// `unsupported_format`).
    LocalDirectory {
        /// Left directory root path.
        left_root: String,
        /// Right directory root path.
        right_root: String,
        /// Optional semantic size threshold override (default 4 MiB).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        semantic_threshold_bytes: Option<u64>,
        /// Optional quick metadata-match skip override (default `false`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        quick_skip_on_metadata_match: Option<bool>,
    },
}

/// Text-encoded bytes supplied inline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ByteInput {
    /// `utf8` or `hex` (matched case-insensitively).
    pub encoding: String,
    /// Encoded payload.
    pub data: String,
}

impl ByteInput {
    /// Build a UTF-8 inline input.
    pub fn utf8(data: &str) -> Self {
        Self {
            encoding: "utf8".to_string(),
            data: data.to_string(),
        }
    }

    /// Build a hex inline input.
    pub fn hex(data: &str) -> Self {
        Self {
            encoding: "hex".to_string(),
            data: data.to_string(),
        }
    }

    /// Build a hex-encoded inline input from raw bytes (lower-case hex).
    pub fn bytes(data: &[u8]) -> Self {
        let mut encoded = String::with_capacity(data.len() * 2);
        for byte in data {
            use std::fmt::Write as _;
            let _ = write!(&mut encoded, "{byte:02x}");
        }
        Self {
            encoding: "hex".to_string(),
            data: encoded,
        }
    }

    /// Decode the payload into raw bytes.
    ///
    /// The encoding name is matched case-insensitively. `utf8` yields the
    /// payload's UTF-8 bytes; `hex` requires an even number of hexadecimal
    /// digits. Any other encoding, an odd hex length, or an invalid hex digit
    /// returns a structured [`SdkErrorCode::InvalidRequest`] error.
    pub fn decode(&self) -> Result<Vec<u8>, SdkError> {
        let encoding = self.encoding.to_ascii_lowercase();
        match encoding.as_str() {
            "utf8" => Ok(self.data.as_bytes().to_vec()),
            "hex" => decode_hex(&self.data),
            _ => Err(SdkError::new(
                SdkErrorCode::InvalidRequest,
                format!(
                    "unknown input encoding `{}` (expected `utf8` or `hex`)",
                    self.encoding
                ),
            )),
        }
    }
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn decode_hex(data: &str) -> Result<Vec<u8>, SdkError> {
    let bytes = data.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(SdkError::new(
            SdkErrorCode::InvalidRequest,
            format!(
                "hex input must have an even number of digits, got {}",
                bytes.len()
            ),
        ));
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for &[hi_byte, lo_byte] in bytes.as_chunks::<2>().0 {
        let Some(high) = hex_nibble(hi_byte) else {
            return Err(SdkError::new(
                SdkErrorCode::InvalidRequest,
                format!("invalid hex digit `{}` in input", char::from(hi_byte)),
            ));
        };
        let Some(low) = hex_nibble(lo_byte) else {
            return Err(SdkError::new(
                SdkErrorCode::InvalidRequest,
                format!("invalid hex digit `{}` in input", char::from(lo_byte)),
            ));
        };
        out.push((high << 4) | low);
    }
    Ok(out)
}

/// Terminal protocol status of one compare response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponseStatus {
    /// The requested layers were checked completely.
    Completed,
    /// The requested layers produced a valid but partial result.
    Partial,
    /// The request failed before a valid verdict was established.
    Failed,
    /// The comparison was cancelled.
    Cancelled,
    /// Inputs drifted from declared revisions/sizes.
    Stale,
}

impl ResponseStatus {
    /// Whether this status counts as a succeeded batch item (`Completed` or
    /// `Partial`).
    pub fn is_success(self) -> bool {
        matches!(self, ResponseStatus::Completed | ResponseStatus::Partial)
    }

    /// Snake-case status name as used on the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            ResponseStatus::Completed => "completed",
            ResponseStatus::Partial => "partial",
            ResponseStatus::Failed => "failed",
            ResponseStatus::Cancelled => "cancelled",
            ResponseStatus::Stale => "stale",
        }
    }
}

impl fmt::Display for ResponseStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// SDK response returned for every request (valid or not).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompareResponse {
    /// Result schema version (`diff-engine/1`).
    pub schema_version: String,
    /// Request identifier when it could be extracted from the input.
    pub request_id: Option<String>,
    /// Effective or requested format; `null` when unknown/unparseable.
    pub format: Option<String>,
    /// Terminal status of the response.
    pub status: ResponseStatus,
    /// The SDK operation is read-only; always `true`.
    pub read_only: bool,
    /// No write-back is ever applicable; always `false`.
    pub applicable: bool,
    /// Payload of the response.
    pub outcome: CompareOutcome,
}

/// Payload of a [`CompareResponse`].
///
/// Marked `#[non_exhaustive]`: variants (for example the feature-gated
/// `Directory`) may be added in future releases without a major-version
/// bump. External crates must match with a wildcard arm; matching inside
/// `diff-sdk` itself is unaffected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[non_exhaustive]
#[allow(clippy::large_enum_variant)]
pub enum CompareOutcome {
    /// A single pair comparison result.
    Pair {
        /// Underlying engine result.
        result: CompareResult,
    },
    /// A directory comparison report.
    ///
    /// The variant only exists when the `directory` feature is enabled; without
    /// it directory requests are rejected with `unsupported_format`.
    #[cfg(feature = "directory")]
    Directory {
        /// Underlying directory report.
        report: diff_local::scan::DirectoryReport,
    },
    /// A protocol-level or SDK-level error.
    Error {
        /// Structured error describing the failure.
        error: SdkError,
    },
}

/// Error codes of the SDK/protocol layer: 21 snake-case codes in total —
/// the nine `diff-engine/1` engine codes (`unsupported_format` ..
/// `invalid_request`), the three protocol-level codes (`duplicate_request_id`,
/// `invalid_json`, `incomplete_stream`) and the nine job/cursor codes added in
/// G2.2 (`job_not_found` .. `worker_panicked`, see docs/protocol.md §11).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SdkErrorCode {
    /// The requested format has no adapter.
    UnsupportedFormat,
    /// Input could not be decoded as valid UTF-8.
    DecodeError,
    /// A duplicate comparison key has no pairing strategy.
    AmbiguousKey,
    /// A resource budget was exceeded.
    LimitExceeded,
    /// Input could not be read.
    ReadError,
    /// Input drifted from the declared revision or size.
    StaleRevision,
    /// A pagination cursor is not valid for this job (G2.2 reserved).
    InvalidCursor,
    /// A rule (for example a regular expression) is invalid.
    InvalidRule,
    /// The request failed structural validation.
    InvalidRequest,
    /// The same non-empty `request_id` appeared more than once in a batch/stream.
    DuplicateRequestId,
    /// Input was not valid JSON or was empty.
    InvalidJson,
    /// A JSONL event stream was incomplete or structurally invalid.
    IncompleteStream,
    /// No job exists with the given identifier (G2.2).
    JobNotFound,
    /// The job was explicitly released; its handle is closed (G2.2).
    JobReleased,
    /// The job was already released by an earlier call (G2.2).
    AlreadyReleased,
    /// The job or cursor validity window elapsed (G2.2).
    JobExpired,
    /// A pagination cursor expired (G2.2).
    CursorExpired,
    /// A background job has not reached a terminal state yet (G2.2).
    JobNotReady,
    /// The job is not available because it was cancelled or timed out (G2.2).
    JobCancelled,
    /// The bounded job queue is full or has zero capacity (G2.2).
    QueueFull,
    /// A job worker panicked; the runtime recovered the slot (G2.2).
    WorkerPanicked,
}

impl SdkErrorCode {
    /// Snake-case error code name as used on the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            SdkErrorCode::UnsupportedFormat => "unsupported_format",
            SdkErrorCode::DecodeError => "decode_error",
            SdkErrorCode::AmbiguousKey => "ambiguous_key",
            SdkErrorCode::LimitExceeded => "limit_exceeded",
            SdkErrorCode::ReadError => "read_error",
            SdkErrorCode::StaleRevision => "stale_revision",
            SdkErrorCode::InvalidCursor => "invalid_cursor",
            SdkErrorCode::InvalidRule => "invalid_rule",
            SdkErrorCode::InvalidRequest => "invalid_request",
            SdkErrorCode::DuplicateRequestId => "duplicate_request_id",
            SdkErrorCode::InvalidJson => "invalid_json",
            SdkErrorCode::IncompleteStream => "incomplete_stream",
            SdkErrorCode::JobNotFound => "job_not_found",
            SdkErrorCode::JobReleased => "job_released",
            SdkErrorCode::AlreadyReleased => "already_released",
            SdkErrorCode::JobExpired => "job_expired",
            SdkErrorCode::CursorExpired => "cursor_expired",
            SdkErrorCode::JobNotReady => "job_not_ready",
            SdkErrorCode::JobCancelled => "job_cancelled",
            SdkErrorCode::QueueFull => "queue_full",
            SdkErrorCode::WorkerPanicked => "worker_panicked",
        }
    }
}

impl fmt::Display for SdkErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl From<ErrorCode> for SdkErrorCode {
    fn from(code: ErrorCode) -> Self {
        match code {
            ErrorCode::UnsupportedFormat => SdkErrorCode::UnsupportedFormat,
            ErrorCode::DecodeError => SdkErrorCode::DecodeError,
            ErrorCode::AmbiguousKey => SdkErrorCode::AmbiguousKey,
            ErrorCode::LimitExceeded => SdkErrorCode::LimitExceeded,
            ErrorCode::ReadError => SdkErrorCode::ReadError,
            ErrorCode::StaleRevision => SdkErrorCode::StaleRevision,
            ErrorCode::InvalidCursor => SdkErrorCode::InvalidCursor,
            ErrorCode::InvalidRule => SdkErrorCode::InvalidRule,
            ErrorCode::InvalidRequest => SdkErrorCode::InvalidRequest,
        }
    }
}

/// Structured SDK/protocol error.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SdkError {
    /// Machine-readable error classification.
    pub code: SdkErrorCode,
    /// Human-readable explanation.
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
    /// Format the error refers to, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    /// Filesystem path the error refers to, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Request field the error refers to, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
}

impl SdkError {
    /// Build an error with only `code` and `message`.
    pub fn new(code: SdkErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            side: None,
            span: None,
            limit: None,
            format: None,
            path: None,
            field: None,
        }
    }

    /// Set the `format` field.
    pub fn with_format(mut self, format: impl Into<String>) -> Self {
        self.format = Some(format.into());
        self
    }

    /// Set the `field` field.
    pub fn with_field(mut self, field: impl Into<String>) -> Self {
        self.field = Some(field.into());
        self
    }
}

/// Batch request envelope (`diff-engine/1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchRequest {
    /// Contract version; must equal `diff-engine/1`.
    pub schema_version: String,
    /// Optional caller-assigned batch identifier echoed in the response.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch_id: Option<String>,
    /// Requests to execute independently in order.
    pub requests: Vec<SdkRequest>,
}

/// Batch response envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchResponse {
    /// Result schema version (`diff-engine/1`).
    pub schema_version: String,
    /// Batch identifier echoed from the request, when provided.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch_id: Option<String>,
    /// Number of request items.
    pub total: usize,
    /// Items whose status is `completed` or `partial`.
    pub succeeded: usize,
    /// Items whose status is `failed`, `cancelled` or `stale`.
    pub failed: usize,
    /// One response per request item, in request order.
    pub responses: Vec<CompareResponse>,
    /// Batch-level structural errors (empty for a structurally valid batch).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<SdkError>,
}

/// Build an error `CompareResponse` with status `Failed` and read-only flags.
pub fn error_response(
    request_id: Option<String>,
    format: Option<String>,
    error: SdkError,
) -> CompareResponse {
    CompareResponse {
        schema_version: SCHEMA_VERSION.to_string(),
        request_id,
        format,
        status: ResponseStatus::Failed,
        read_only: true,
        applicable: false,
        outcome: CompareOutcome::Error { error },
    }
}

/// Extract a usable (non-empty) request identifier from an engine request id.
pub(crate) fn usable_request_id(request_id: &str) -> Option<String> {
    if request_id.is_empty() {
        None
    } else {
        Some(request_id.to_string())
    }
}

/// Build the standard duplicate-request-id error response.
pub(crate) fn duplicate_response(
    request_id: Option<String>,
    format: Option<String>,
) -> CompareResponse {
    let message = match &request_id {
        Some(id) => format!("duplicate request_id `{id}`; request was not executed"),
        None => "duplicate request_id; request was not executed".to_string(),
    };
    let error = SdkError::new(SdkErrorCode::DuplicateRequestId, message).with_field("request_id");
    error_response(request_id, format, error)
}
