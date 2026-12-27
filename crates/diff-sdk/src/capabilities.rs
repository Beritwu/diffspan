//! Deterministic capability advertisement for the read-only SDK.
//!
//! The structure mirrors `docs/protocol.md` section 3: it reports only
//! compile-time / fixed facts, never random identifiers or timings, so two
//! calls in the same build always serialize identically.

use std::collections::BTreeMap;

use diff_core::{Limits, SCHEMA_VERSION};
use serde::{Deserialize, Serialize};

use crate::{PROTOCOL_VERSION, SDK_VERSION};

#[cfg(feature = "directory")]
const DIR_ADAPTER_VERSION: &str = diff_local::scan::ADAPTER_VERSION;
#[cfg(not(feature = "directory"))]
const DIR_ADAPTER_VERSION: &str = "dir-local/1";

const DIRECTORY_UNAVAILABLE_REASON: &str =
    "local_directory is unavailable in this build: rebuild diff-sdk with the `directory` feature enabled (cargo build --features directory)";

/// Complete machine-readable capability description of the SDK build.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capabilities {
    /// Underlying `diff-engine/1` result schema version.
    pub schema_version: String,
    /// Crate version of this SDK build.
    pub sdk_version: String,
    /// Wire protocol version of the legacy compare surface (`diff-sdk/1`).
    pub protocol_version: String,
    /// Wire protocol versions accepted by this build (`diff-sdk/1` compare and
    /// `diff-sdk/2` job session).
    #[serde(default)]
    pub protocol_versions: Vec<String>,
    /// Wire protocol version of the in-process job/session surface.
    #[serde(default)]
    pub job_protocol_version: String,
    /// The SDK only reads inputs; always `true`.
    pub read_only: bool,
    /// Results never carry an applicable write-back; always `true`.
    pub applicable_always_false: bool,
    /// Write-back is not supported; always `false`.
    pub write_back: bool,
    /// Job lifecycle surface (G2.2).
    #[serde(default)]
    pub jobs: JobsCapability,
    /// Feature flags of this build.
    pub features: FeaturesCapability,
    /// Formats understood by the SDK.
    pub formats: Vec<FormatCapability>,
    /// Comparison modes and their descriptions.
    pub modes: Vec<ModeCapability>,
    /// Surface for text and csv semantic adapters.
    pub rules: RulesCapability,
    /// Negotiable versioned rule schema capability set (`diff-rules/1`).
    #[serde(default)]
    pub rule_contract: crate::rule_contract::RuleCapabilitySet,
    /// How located positions are reported.
    pub locating: LocatingCapability,
    /// Default resource limits and their units/semantics.
    pub limits: LimitsCapability,
    /// Semantic/directory adapters and their availability.
    pub adapters: Vec<AdapterCapability>,
    /// Reasons why an advertised capability is unavailable in this build,
    /// keyed by format or adapter identifier.
    pub unavailable_reasons: BTreeMap<String, String>,
    /// Fixed, deterministic notes on SDK and directory limitations and
    /// proof semantics, keyed by short topic identifiers.
    pub limitations: BTreeMap<String, String>,
    /// Planned G2.2 capabilities that are not implemented in this version.
    pub deferred: Vec<String>,
}

/// Build feature flags.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeaturesCapability {
    /// Batch requests are supported.
    pub batch: bool,
    /// Inline byte/text/CSV inputs are supported.
    pub inline_inputs: bool,
    /// Local filesystem path inputs are supported.
    pub file_inputs: bool,
    /// Local directory inputs are compiled into this build.
    pub directory_inputs: bool,
    /// JSONL event streams are supported.
    pub jsonl_events: bool,
    /// Cursor pagination (G2.2) is not implemented.
    pub pagination: bool,
    /// Request cancellation (G2.2) is not implemented.
    pub cancellation: bool,
    /// Explicit job release (G2.2) is supported.
    pub job_release: bool,
    /// Job status queries (G2.2) are supported.
    #[serde(default)]
    pub job_status: bool,
    /// Persistent indexes/jobs are not implemented.
    pub persistence: bool,
}

/// Fixed description of the in-process job/paging protocol surface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct JobsCapability {
    /// Protocol version used by job/session messages (`diff-sdk/2`).
    pub protocol_version: String,
    /// Supported job operations.
    pub ops: Vec<String>,
    /// Pagination is supported.
    pub pagination: bool,
    /// Cancellation is supported.
    pub cancellation: bool,
    /// Job status queries are supported.
    pub status_query: bool,
    /// Explicit release is supported.
    pub release: bool,
    /// Jobs are process-local and never persisted across processes.
    pub persistence: bool,
    /// Supported pagination ordering versions.
    pub order_versions: Vec<String>,
    /// Cursor binding and lifetime description.
    pub cursor: JobCursorCapability,
    /// Default page limits.
    pub page_limits: JobPageLimitsCapability,
    /// Bounded queue and stream description.
    pub queue: JobQueueCapability,
}

/// Cursor capability details for jobs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct JobCursorCapability {
    /// Cursor tokens are opaque strings.
    pub opaque: bool,
    /// Values bound into each cursor token and validated on use.
    pub bound_to: Vec<String>,
    /// Default cursor/job time-to-live in milliseconds.
    pub default_ttl_ms: u64,
}

/// Default page limit values for jobs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct JobPageLimitsCapability {
    /// Default maximum items per page.
    pub default_max_items: u32,
    /// Default maximum serialized item bytes per page.
    pub default_max_bytes: u64,
    /// Zero budgets mean zero allowance rather than unlimited.
    pub zero_means_zero_allowance: bool,
}

/// Bounded queue and backpressure summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct JobQueueCapability {
    /// Submission queue is bounded.
    pub bounded: bool,
    /// Default queue capacity.
    pub default_capacity: usize,
    /// Backpressure policy is applied on bounded channels.
    pub backpressure: bool,
}

/// Capability description of one input format.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormatCapability {
    /// Format identifier.
    pub id: String,
    /// Whether this format can be requested in this build.
    pub available: bool,
    /// Input kinds accepted with this format.
    pub input_kinds: Vec<String>,
    /// Modes accepted with this format.
    pub modes: Vec<String>,
    /// Rule layers understood with this format.
    pub rules: Vec<String>,
    /// Adapter versions used by this format.
    pub adapters: Vec<String>,
    /// Locating features produced by this format.
    pub locating: Vec<String>,
    /// Why the format is unavailable, or `null` when available.
    pub unavailable_reason: Option<String>,
}

/// One comparison mode and its meaning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModeCapability {
    /// Mode identifier.
    pub id: String,
    /// Human-readable meaning of the mode.
    pub description: String,
}

/// Text and CSV rule surfaces.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulesCapability {
    /// Text semantic adapter rules.
    pub text: TextRulesCapability,
    /// CSV semantic adapter rules.
    pub csv: CsvRulesCapability,
}

/// Text semantic adapter rule surface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TextRulesCapability {
    /// Adapter version identifier.
    pub adapter: String,
    /// Boolean normalization switches accepted by `TextRules`.
    pub switches: Vec<String>,
    /// Whether regex replacements are supported.
    pub regex_replacements: bool,
    /// Fields of one regex replacement entry.
    pub regex_replacement_fields: Vec<String>,
    /// Alignment algorithms accepted by `TextRules::algorithm`.
    pub algorithms: Vec<String>,
}

/// CSV semantic adapter rule surface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CsvRulesCapability {
    /// Adapter version identifier.
    pub adapter: String,
    /// Key typing policy (`text`).
    pub key_type: String,
    /// Accepted row order policies.
    pub order: Vec<String>,
    /// Accepted value column types.
    pub types: Vec<String>,
    /// Tolerance semantics: exact decimal absolute tolerance over a closed interval.
    pub tolerance: String,
    /// Duplicate key policy (`ambiguous`).
    pub duplicate_keys: String,
    /// Delimiter semantics: optional, comma when absent.
    pub delimiter: String,
}

/// Locating semantics of change records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocatingCapability {
    /// Zero-based half-open `[start, end)` byte offsets into the original input.
    pub byte_span: String,
    /// 1-based display line number of the first line of a span.
    pub display_line: String,
    /// 1-based data record number excluding the header, preserving pre-sort order.
    pub csv_record_number: String,
    /// CSV key column value of the changed row.
    pub csv_row_key: String,
    /// CSV column name of the changed cell.
    pub csv_column: String,
    /// Directory relative path, slash-normalized.
    pub relative_path: String,
    /// Per-file `CompareResult` inside a directory report.
    pub per_file_result: String,
    /// Before/after directory snapshot consistency evidence used for
    /// `DirectoryReport.read_only`; this is not a guarantee that every file's
    /// content was verified. Rows with `content_hash_skipped=true` have no
    /// content digest and force `read_only=false`.
    pub directory_snapshot: String,
}

/// Default limits and their units/semantics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LimitsCapability {
    /// Default budget values (`Limits::default()`).
    pub defaults: Limits,
    /// Human-readable meaning of each limit field.
    pub units: BTreeMap<String, String>,
    /// Whether a budget of `0` means zero allowance rather than unlimited.
    pub zero_means_zero_allowance: bool,
}

/// Capability description of one semantic or input adapter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterCapability {
    /// Adapter identifier (for example `text-rules/1`).
    pub id: String,
    /// Adapter version string (for example `text-rules/1`).
    pub version: String,
    /// Whether the adapter is compiled into this build.
    pub available: bool,
    /// Why the adapter is unavailable, or `null` when available.
    pub unavailable_reason: Option<String>,
}

fn string_vec(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| (*item).to_string()).collect()
}

fn limits_units() -> BTreeMap<String, String> {
    let mut units = BTreeMap::new();
    units.insert(
        "read_bytes".to_string(),
        "legacy compare: maximum input bytes processed by content-reading modes (exact, semantic) per side for a single pair or per paired file for local_directory, not an aggregate budget across a directory tree; legacy SDK Files inputs are read whole with std::fs::read before kernel budget checks. job-controlled runs bound Files reads by this per-side budget and by max_total_read_bytes. 0 means zero allowance".to_string(),
    );
    units.insert(
        "decode_item_bytes".to_string(),
        "maximum decoded bytes for a single line/item; 0 means zero allowance".to_string(),
    );
    units.insert(
        "return_bytes".to_string(),
        "maximum original payload bytes returned (sum of returned span lengths); 0 means zero allowance"
            .to_string(),
    );
    units.insert(
        "max_changes".to_string(),
        "maximum number of returned change items; 0 means zero allowance".to_string(),
    );
    units.insert(
        "time_ms".to_string(),
        "wall-clock engine comparison budget in milliseconds, applied per paired file for local_directory rather than as an aggregate directory budget; directory snapshot hashing does not poll limits.time_ms (though both legacy sync and job-controlled snapshot hashing poll cooperative cancellation per 64 KiB chunk); 0 means zero allowance".to_string(),
    );
    units
}

fn limitations() -> BTreeMap<String, String> {
    let mut notes = BTreeMap::new();
    notes.insert(
        "read_only_operation".to_string(),
        "CompareResponse.read_only=true means the SDK operation performs no writes; it is not proof that every input byte was verified".to_string(),
    );
    notes.insert(
        "directory_read_only".to_string(),
        "DirectoryReport.read_only is a before/after snapshot-consistency proof: true only when snapshots matched with no drift, stale revision, cancellation or failure and no snapshot row has content_hash_skipped=true; Partial reports with locked/refused regular files or directory links may still be true; file links force read_only=false; read_only=false does not prove or imply a write occurred".to_string(),
    );
    notes.insert(
        "directory_quick_snapshot_io".to_string(),
        "local_directory runs in Quick, Exact and Semantic modes stream-hash regular files with a 64 KiB buffer for before/after BLAKE3 snapshots; this hashing is not bounded by limits.read_bytes and does not poll limits.time_ms. Both legacy sync directory hashing (compare_directories/compare_directories_observed, via its ca-fs cancellation flag) and job-controlled snapshot hashing poll cooperative cancellation per 64 KiB chunk; job-controlled runs additionally check the job deadline and meter snapshot bytes against max_snapshot_hash_bytes/max_total_read_bytes and can abort the comparison".to_string(),
    );
    notes.insert(
        "content_hash_skipped".to_string(),
        "Directory snapshot rows with content_hash_skipped=true (file links where entry.is_link is true, time_ms=0, or Exact/Semantic files larger than read_bytes) have no content digest and force read_only=false; no content verdict is claimed, same-size/same-mtime content drift is undetectable, while metadata drift still yields Stale. File links yield entry outcome unreadable (not limit_exceeded) and force read_only=false; preflight budget cases (time_ms=0 or read_bytes) yield LimitExceeded".to_string(),
    );
    notes.insert(
        "directory_budget_scope".to_string(),
        "local_directory time_ms and read_bytes limits apply per paired file, not as aggregate budgets across the directory tree".to_string(),
    );
    notes.insert(
        "sdk_file_reads".to_string(),
        "legacy compare Files inputs are read whole with std::fs::read before diff-core budget checks, so limits.read_bytes does not bound legacy SDK memory use. Job-controlled runs (/jobs, session) use bounded 64 KiB chunk reads with per-side and cumulative budgets, cancellation and deadline polling".to_string(),
    );
    notes.insert(
        "batch_partial_semantics".to_string(),
        "BatchResponse.succeeded counts completed and partial responses; BatchResponse has no error_count field: error_count is only a JSONL finished field (1 when item.response.status is failed or outcome.kind is error). CompareResponse has no top-level errors field: inspect item.response.status and the nested outcome.result.errors[], outcome.report.request_errors[], outcome.report.scan_issues[], or outcome.error".to_string(),
    );
    notes.insert(
        "determinism_scope".to_string(),
        "Output is deterministic for identical inputs and build on the same platform and locale; OS error messages, path rendering and mtime precision may vary".to_string(),
    );
    notes.insert(
        "job_session_scope".to_string(),
        "Jobs live only in the process that created them (SDK JobRuntime or one CLI session); there is no persistence, cross-process handle reuse or recovery after process exit. Job IDs are deterministic per runtime (`job-1`, `job-2`, ...) but not globally unique: cursors are bound to job_id and binding fields without a runtime nonce, and the cursor tag is unkeyed BLAKE3, so a cursor from one runtime can pass binding validation in a fresh runtime that reuses the same job_id and identical binding fields; within one runtime cross-job, rule/revision, tamper, position and expiry checks apply".to_string(),
    );
    notes.insert(
        "job_state_timing".to_string(),
        "Background compute states, TTL expiry and cancel latency depend on thread scheduling and the clock; deterministic protocol fields exclude wall-clock timings and memory metrics, which are reported only through JobMetrics/evidence. Queue/session protocol messages are deterministic for the same command sequence".to_string(),
    );
    notes.insert(
        "job_input_verification".to_string(),
        "Before serving a page, job next_page re-reads Files inputs in bounded 64 KiB chunks (per-side read_bytes cap; the bounded re-read does not observe job cancellation or the job deadline, and page_lock serializes next_page) and compares their content revision with the job binding; a mismatch returns stale_revision and stops the job (the stale error is sticky on later next_page calls). Declared-revision Files bindings (for example Quick mode) are not content-verified: next_page skips the drift re-read entirely for such bindings. Inline inputs are immutable. Directory jobs bind before-snapshot digests but do not recompute directory snapshots on every page".to_string(),
    );
    notes.insert(
        "job_page_budget".to_string(),
        "page max_items=0 is invalid_request; max_bytes=0 or a first item larger than max_bytes returns limit_exceeded(return_bytes) without advancing the cursor; partial fits return an explicit shortened page with next_cursor and has_more. Items are never split or silently truncated".to_string(),
    );
    notes.insert(
        "job_stream_scope".to_string(),
        "Streaming job output uses a bounded in-memory channel; a slow consumer blocks the producer, cancellation/disconnect wakes it, and output_budget_bytes rejects further pages with an explicit stream Failed event rather than silent truncation".to_string(),
    );
    notes
}

/// Return the deterministic capability description of this SDK build.
pub fn capabilities() -> Capabilities {
    let directory_available = cfg!(feature = "directory");
    let directory_reason = if directory_available {
        None
    } else {
        Some(DIRECTORY_UNAVAILABLE_REASON.to_string())
    };

    let mut unavailable_reasons = BTreeMap::new();
    if let Some(reason) = &directory_reason {
        unavailable_reasons.insert("local_directory".to_string(), reason.clone());
    }

    let formats = vec![
        FormatCapability {
            id: "bytes".to_string(),
            available: true,
            input_kinds: string_vec(&["inline", "files"]),
            modes: string_vec(&["quick", "exact"]),
            rules: Vec::new(),
            adapters: Vec::new(),
            locating: string_vec(&["byte_span"]),
            unavailable_reason: None,
        },
        FormatCapability {
            id: "text".to_string(),
            available: true,
            input_kinds: string_vec(&["inline", "files"]),
            modes: string_vec(&["quick", "exact", "semantic"]),
            rules: string_vec(&["text"]),
            adapters: string_vec(&[diff_core::text::TEXT_ADAPTER_VERSION]),
            locating: string_vec(&["byte_span", "display_line"]),
            unavailable_reason: None,
        },
        FormatCapability {
            id: "csv".to_string(),
            available: true,
            input_kinds: string_vec(&["inline", "files"]),
            modes: string_vec(&["quick", "exact", "semantic"]),
            rules: string_vec(&["csv"]),
            adapters: string_vec(&[diff_core::csv::CSV_ADAPTER_VERSION]),
            locating: string_vec(&[
                "byte_span",
                "csv_row_key",
                "csv_column",
                "csv_record_number",
            ]),
            unavailable_reason: None,
        },
        FormatCapability {
            id: "compound_csv".to_string(),
            available: true,
            input_kinds: string_vec(&["inline", "files"]),
            modes: string_vec(&["quick", "exact", "semantic"]),
            rules: string_vec(&["compound_csv"]),
            adapters: string_vec(&[diff_core::compound_csv::COMPOUND_CSV_ADAPTER_VERSION]),
            locating: string_vec(&[
                "byte_span",
                "csv_row_key",
                "csv_column",
                "csv_record_number",
            ]),
            unavailable_reason: None,
        },
        FormatCapability {
            id: "json".to_string(),
            available: true,
            input_kinds: string_vec(&["inline", "files"]),
            modes: string_vec(&["quick", "exact", "semantic"]),
            rules: Vec::new(),
            adapters: string_vec(&["json-tree/1"]),
            locating: string_vec(&["byte_span", "display_line"]),
            unavailable_reason: None,
        },
        FormatCapability {
            id: "xml".to_string(),
            available: true,
            input_kinds: string_vec(&["inline", "files"]),
            modes: string_vec(&["quick", "exact", "semantic"]),
            rules: Vec::new(),
            adapters: string_vec(&["xml-tree/1"]),
            locating: string_vec(&["byte_span", "display_line"]),
            unavailable_reason: None,
        },
        FormatCapability {
            id: "xlsx".to_string(),
            available: true,
            input_kinds: string_vec(&["inline", "files"]),
            modes: string_vec(&["quick", "exact", "semantic"]),
            rules: string_vec(&["csv", "compound_csv"]),
            adapters: string_vec(&["xlsx-workbook/1"]),
            locating: string_vec(&["byte_span", "csv_row_key", "csv_column"]),
            unavailable_reason: None,
        },
        FormatCapability {
            id: "html_table".to_string(),
            available: true,
            input_kinds: string_vec(&["inline", "files"]),
            modes: string_vec(&["quick", "exact", "semantic"]),
            rules: Vec::new(),
            adapters: string_vec(&["html-table/1"]),
            locating: string_vec(&["byte_span", "display_line"]),
            unavailable_reason: None,
        },
        FormatCapability {
            id: "image".to_string(),
            available: true,
            input_kinds: string_vec(&["inline", "files"]),
            modes: string_vec(&["quick", "exact", "semantic"]),
            rules: Vec::new(),
            adapters: string_vec(&["image-raster/1"]),
            locating: string_vec(&["byte_span"]),
            unavailable_reason: None,
        },
        FormatCapability {
            id: "records".to_string(),
            available: true,
            input_kinds: string_vec(&["inline", "files"]),
            modes: string_vec(&["quick", "exact", "semantic"]),
            rules: Vec::new(),
            adapters: string_vec(&["structured-records/1"]),
            locating: string_vec(&["byte_span"]),
            unavailable_reason: None,
        },
        FormatCapability {
            id: "document".to_string(),
            available: true,
            input_kinds: string_vec(&["inline", "files"]),
            modes: string_vec(&["quick", "exact", "semantic"]),
            rules: Vec::new(),
            adapters: string_vec(&["document-extract/1"]),
            locating: string_vec(&["byte_span"]),
            unavailable_reason: None,
        },
        FormatCapability {
            id: "archive".to_string(),
            available: true,
            input_kinds: string_vec(&["inline", "files"]),
            modes: string_vec(&["quick", "exact", "semantic"]),
            rules: Vec::new(),
            adapters: string_vec(&["archive-container/1"]),
            locating: string_vec(&["byte_span"]),
            unavailable_reason: None,
        },
        FormatCapability {
            id: "syntax".to_string(),
            available: true,
            input_kinds: string_vec(&["inline", "files"]),
            modes: string_vec(&["quick", "exact", "semantic"]),
            rules: Vec::new(),
            adapters: string_vec(&["code-syntax/1"]),
            locating: string_vec(&["byte_span", "display_line"]),
            unavailable_reason: None,
        },
        FormatCapability {
            id: "media".to_string(),
            available: true,
            input_kinds: string_vec(&["inline", "files"]),
            modes: string_vec(&["quick", "exact", "semantic"]),
            rules: Vec::new(),
            adapters: string_vec(&["media-manifest/1"]),
            locating: string_vec(&["byte_span"]),
            unavailable_reason: None,
        },
        FormatCapability {
            id: "jsonl".to_string(),
            available: true,
            input_kinds: string_vec(&["inline", "files"]),
            modes: string_vec(&["quick", "exact", "semantic"]),
            rules: Vec::new(),
            adapters: string_vec(&["jsonl-records/1"]),
            locating: string_vec(&["byte_span", "display_line"]),
            unavailable_reason: None,
        },
        FormatCapability {
            id: "parquet".to_string(),
            available: true,
            input_kinds: string_vec(&["inline", "files"]),
            modes: string_vec(&["quick", "exact", "semantic"]),
            rules: string_vec(&["csv", "compound_csv"]),
            adapters: string_vec(&["parquet-scan/1"]),
            locating: string_vec(&["byte_span"]),
            unavailable_reason: None,
        },
        FormatCapability {
            id: "sqlite".to_string(),
            available: true,
            input_kinds: string_vec(&["inline", "files"]),
            modes: string_vec(&["quick", "exact", "semantic"]),
            rules: string_vec(&["csv", "compound_csv"]),
            adapters: string_vec(&["sqlite-snapshot/1"]),
            locating: string_vec(&["byte_span"]),
            unavailable_reason: None,
        },
        FormatCapability {
            id: "local_directory".to_string(),
            available: directory_available,
            input_kinds: string_vec(&["local_directory"]),
            modes: string_vec(&["quick", "exact", "semantic"]),
            rules: string_vec(&["text", "csv"]),
            adapters: string_vec(&[DIR_ADAPTER_VERSION]),
            locating: string_vec(&["relative_path", "per_file_result", "directory_snapshot"]),
            unavailable_reason: directory_reason.clone(),
        },
    ];

    let modes = vec![
        ModeCapability {
            id: "quick".to_string(),
            description: "core single-pair comparison kernel is metadata-only and never reads pair content and never proves content equality; SDK files inputs are still read whole with std::fs::read before the kernel runs (see limitations.sdk_file_reads). local_directory runs in quick mode still stream-hash regular files for before/after BLAKE3 snapshots with a 64 KiB buffer, not bounded by limits.read_bytes, poll cooperative cancellation per 64 KiB chunk in both legacy sync and job-controlled runs, and do not poll limits.time_ms; job-controlled runs additionally check the job deadline and meter snapshot bytes"
                .to_string(),
        },
        ModeCapability {
            id: "exact".to_string(),
            description: "exact byte-by-byte verification over the declared scope".to_string(),
        },
        ModeCapability {
            id: "semantic".to_string(),
            description:
                "rule-driven semantic comparison using the text or csv adapter after exact byte verification"
                    .to_string(),
        },
    ];

    let rules = RulesCapability {
        text: TextRulesCapability {
            adapter: diff_core::text::TEXT_ADAPTER_VERSION.to_string(),
            switches: string_vec(&[
                "ignore_case",
                "ignore_leading_whitespace",
                "ignore_embedded_whitespace",
                "ignore_trailing_whitespace",
                "ignore_all_whitespace",
                "ignore_line_endings",
            ]),
            regex_replacements: true,
            regex_replacement_fields: string_vec(&["pattern", "replacement"]),
            algorithms: string_vec(&["standard", "patience", "myers", "myers_minimal", "unaligned"]),
        },
        csv: CsvRulesCapability {
            adapter: diff_core::csv::CSV_ADAPTER_VERSION.to_string(),
            key_type: "text".to_string(),
            order: string_vec(&["ordered", "unordered"]),
            types: string_vec(&["decimal", "text"]),
            tolerance: "exact decimal absolute tolerance over a closed interval (e.g. \"0.05\"), no floating-point rounding"
                .to_string(),
            duplicate_keys: "ambiguous".to_string(),
            delimiter: "optional field delimiter; comma when absent".to_string(),
        },
    };

    let locating = LocatingCapability {
        byte_span: "zero-based half-open [start, end) byte offsets into the original input"
            .to_string(),
        display_line: "1-based display line number of the first line in a span".to_string(),
        csv_record_number:
            "1-based data record number excluding the header, preserving pre-sort row numbers"
                .to_string(),
        csv_row_key: "primary key value of the changed CSV row".to_string(),
        csv_column: "column name of the changed CSV cell".to_string(),
        relative_path: "slash-normalized directory-relative path".to_string(),
        per_file_result: "per-file CompareResult entry inside the directory report".to_string(),
        directory_snapshot: "before/after snapshot consistency evidence used for DirectoryReport.read_only; not a guarantee that all content was verified: rows with content_hash_skipped=true have no content digest and force read_only=false"
            .to_string(),
    };

    let limits = LimitsCapability {
        defaults: Limits::default(),
        units: limits_units(),
        zero_means_zero_allowance: true,
    };

    let adapters = vec![
        AdapterCapability {
            id: diff_core::text::TEXT_ADAPTER_VERSION.to_string(),
            version: diff_core::text::TEXT_ADAPTER_VERSION.to_string(),
            available: true,
            unavailable_reason: None,
        },
        AdapterCapability {
            id: diff_core::csv::CSV_ADAPTER_VERSION.to_string(),
            version: diff_core::csv::CSV_ADAPTER_VERSION.to_string(),
            available: true,
            unavailable_reason: None,
        },
        AdapterCapability {
            id: diff_core::compound_csv::COMPOUND_CSV_ADAPTER_VERSION.to_string(),
            version: diff_core::compound_csv::COMPOUND_CSV_ADAPTER_VERSION.to_string(),
            available: true,
            unavailable_reason: None,
        },
        AdapterCapability {
            id: "json-tree/1".to_string(),
            version: "json-tree/1".to_string(),
            available: true,
            unavailable_reason: None,
        },
        AdapterCapability {
            id: "xml-tree/1".to_string(),
            version: "xml-tree/1".to_string(),
            available: true,
            unavailable_reason: None,
        },
        AdapterCapability {
            id: "xlsx-workbook/1".to_string(),
            version: "xlsx-workbook/1".to_string(),
            available: true,
            unavailable_reason: None,
        },
        AdapterCapability {
            id: "html-table/1".to_string(),
            version: "html-table/1".to_string(),
            available: true,
            unavailable_reason: None,
        },
        AdapterCapability {
            id: "image-raster/1".to_string(),
            version: "image-raster/1".to_string(),
            available: true,
            unavailable_reason: None,
        },
        AdapterCapability {
            id: "structured-records/1".to_string(),
            version: "structured-records/1".to_string(),
            available: true,
            unavailable_reason: None,
        },
        AdapterCapability {
            id: "document-extract/1".to_string(),
            version: "document-extract/1".to_string(),
            available: true,
            unavailable_reason: None,
        },
        AdapterCapability {
            id: "archive-container/1".to_string(),
            version: "archive-container/1".to_string(),
            available: true,
            unavailable_reason: None,
        },
        AdapterCapability {
            id: "code-syntax/1".to_string(),
            version: "code-syntax/1".to_string(),
            available: true,
            unavailable_reason: None,
        },
        AdapterCapability {
            id: "media-manifest/1".to_string(),
            version: "media-manifest/1".to_string(),
            available: true,
            unavailable_reason: None,
        },
        AdapterCapability {
            id: "jsonl-records/1".to_string(),
            version: "jsonl-records/1".to_string(),
            available: true,
            unavailable_reason: None,
        },
        AdapterCapability {
            id: "parquet-scan/1".to_string(),
            version: "parquet-scan/1".to_string(),
            available: true,
            unavailable_reason: None,
        },
        AdapterCapability {
            id: "sqlite-snapshot/1".to_string(),
            version: "sqlite-snapshot/1".to_string(),
            available: true,
            unavailable_reason: None,
        },
        AdapterCapability {
            id: DIR_ADAPTER_VERSION.to_string(),
            version: DIR_ADAPTER_VERSION.to_string(),
            available: directory_available,
            unavailable_reason: directory_reason,
        },
    ];

    let jobs = JobsCapability {
        protocol_version: "diff-sdk/2".to_string(),
        ops: string_vec(&["job.create", "next_page", "job.status", "cancel", "release"]),
        pagination: true,
        cancellation: true,
        status_query: true,
        release: true,
        persistence: false,
        order_versions: string_vec(&[crate::page::PAGE_ORDER_VERSION]),
        cursor: JobCursorCapability {
            opaque: true,
            bound_to: string_vec(&[
                "job_id",
                "request_id",
                "scope",
                "format",
                "mode",
                "profile_id",
                "rule_revision",
                "adapter_version",
                "rules_digest",
                "left_locator",
                "right_locator",
                "left_revision",
                "right_revision",
                "order_version",
                "pos",
                "exp_ms",
            ]),
            default_ttl_ms: 300_000,
        },
        page_limits: JobPageLimitsCapability {
            default_max_items: crate::page::PageLimit::default().max_items,
            default_max_bytes: crate::page::PageLimit::default().max_bytes,
            zero_means_zero_allowance: true,
        },
        queue: JobQueueCapability {
            bounded: true,
            default_capacity: 16,
            backpressure: true,
        },
    };

    Capabilities {
        schema_version: SCHEMA_VERSION.to_string(),
        sdk_version: SDK_VERSION.to_string(),
        protocol_version: PROTOCOL_VERSION.to_string(),
        protocol_versions: string_vec(&["diff-sdk/1", "diff-sdk/2"]),
        job_protocol_version: "diff-sdk/2".to_string(),
        read_only: true,
        applicable_always_false: true,
        write_back: false,
        jobs,
        features: FeaturesCapability {
            batch: true,
            inline_inputs: true,
            file_inputs: true,
            directory_inputs: directory_available,
            jsonl_events: true,
            pagination: true,
            cancellation: true,
            job_release: true,
            job_status: true,
            persistence: false,
        },
        formats,
        modes,
        rules,
        rule_contract: default_engine_rule_capabilities(),
        locating,
        limits,
        adapters,
        unavailable_reasons,
        limitations: limitations(),
        deferred: Vec::new(),
    }
}

/// Default negotiated rule schema capabilities advertised by this SDK build.
pub(crate) fn default_engine_rule_capabilities() -> crate::rule_contract::RuleCapabilitySet {
    crate::rule_contract::RuleCapabilitySet {
        supported_versions: string_vec(&[crate::rule_contract::RULE_SCHEMA_VERSION]),
        supported_rule_ids: string_vec(&[
            crate::rule_contract::RULE_ID_TEXT_EXACT,
            "ignore_case",
            crate::rule_contract::RULE_ID_IGNORE_WHITESPACE,
            "csv_decimal",
            "csv_text",
            "compound_csv",
            crate::rule_contract::RULE_ID_IGNORE_COLUMNS,
        ]),
        legacy_compatible: true,
    }
}
