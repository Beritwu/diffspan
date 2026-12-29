//! Stdio MCP JSON-RPC 2.0 dispatcher for read-only file, CSV, and directory tools.
//!
//! Advertises and executes only strictly read-only comparison tools
//! (`compare_files`, `compare_csv`, `compare_directories`, plus session
//! lifecycle tools `capabilities`, `next_page`, `cancel`, `release`), both via
//! standard MCP `tools/call` envelopes and direct JSON-RPC method names.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::Instant;

use serde_json::{json, Value};

use diff_core::ContentRevision;
use diff_sdk::ai_draft_groups::{
    assess_removals, group_drafts, ContentDialect, DraftVariant, GroupMember, NormalizationRules,
    UniqueContentUnit, UniqueUnitKind,
};
use diff_sdk::{
    bm25_index::{Bm25Index, IndexConfig, SearchOutcome},
    candidate_retrieval::{
        search_candidates, CandidateCorpusFile, CandidateSearchEntry, CandidateSearchQuery,
    },
    capabilities, compare,
    context_pack::{
        build_task_context_pack, continue_context_pack, ContextBudget, ContextCandidate,
        ContextCandidateKind, ContextPackResult, ContextSeed, ContinuationCursor,
        ContinuationScope,
    },
    multi_hop_impact::{
        verify_impact_with_reread, BridgeEdge, ImpactBudget, ImpactCandidate, ImpactObject,
        ImpactReviewRequest, ImpactStopReason, ImpactVerifyBudget, IMPACT_SCHEMA_VERSION,
    },
    searchable_segments::{extract_searchable_segments, SegmentInput},
    CompareInput, CompareMode, CompareOutcome, CompareRequest, CsvColumnType, CsvKeyType,
    CsvRowOrder, CsvRules, DuplicateKeyPolicy, ProfileRef, ResponseStatus, RuleSpec, SdkRequest,
    SourceInput, TextRules,
};

use crate::agent_bridge::{
    append_telemetry_event, read_revocation_status, summarize_telemetry_ledger, write_revoke_ack,
    McpHistoricalLedgerReport, McpTelemetryEvent, RevocationStatus, MAX_SAMPLE_FILES,
    MAX_SAMPLE_FILE_BYTES,
};
use crate::session::{McpConfig, McpSession, DEFAULT_TIME_MS};

/// Current MCP protocol version negotiated by the stdio server.
pub const MCP_PROTOCOL_VERSION: &str = "2025-06-18";

/// MCP protocol versions the server recognizes during `initialize` negotiation.
pub const SUPPORTED_PROTOCOL_VERSIONS: &[&str] =
    &[MCP_PROTOCOL_VERSION, "2025-03-26", "2024-11-05"];

/// Maximum byte length of one JSON-RPC line read from stdin (8 MiB).
///
/// Lines longer than this are drained without buffering and answered with a
/// `-32600` invalid-request error so a hostile client cannot exhaust memory.
const MAX_JSONRPC_LINE_BYTES: usize = 8 * 1024 * 1024;

/// Maximum bytes read from a single tool input file (16 MiB).
const MAX_TOOL_READ_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum bytes probed when deciding whether a file is UTF-8 text.
const TEXT_PROBE_BYTES: u64 = 65_536;

/// Maximum bytes consumed when extracting a CSV header row.
const MAX_CSV_HEADER_BYTES: u64 = 1024 * 1024;

/// Maximum number of retained `diffspan_diff` pagination pages.
const MAX_DIFF_PAGES: usize = 64;

/// Outcome of reading one bounded line from a reader.
enum BoundedLine {
    /// A complete line within the configured byte limit.
    Line(String),
    /// A line that exceeded the limit; its bytes were drained and discarded.
    Oversized,
}

/// Read one newline-delimited line, draining lines longer than `max_bytes`
/// without retaining their contents in memory.
fn read_line_bounded<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> std::io::Result<Option<BoundedLine>> {
    let mut buf: Vec<u8> = Vec::new();
    let mut oversized = false;
    loop {
        let available = match reader.fill_buf() {
            Ok(available) => available,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        if available.is_empty() {
            if oversized {
                return Ok(Some(BoundedLine::Oversized));
            }
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        let newline_pos = available.iter().position(|&byte| byte == b'\n');
        let chunk_len = newline_pos.map_or(available.len(), |pos| pos + 1);
        if !oversized && buf.len().saturating_add(chunk_len) > max_bytes {
            oversized = true;
            buf = Vec::new();
        }
        if !oversized {
            buf.extend_from_slice(&available[..chunk_len]);
        }
        reader.consume(chunk_len);
        if newline_pos.is_some() {
            if oversized {
                return Ok(Some(BoundedLine::Oversized));
            }
            break;
        }
    }
    let line = String::from_utf8(buf)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
    Ok(Some(BoundedLine::Line(line)))
}

/// Redacted value marker replacing sensitive CSV column values.
const REDACTED: &str = "[REDACTED]";

/// Redaction posture identifier reported in metrics and telemetry.
const REDACTION_MODE: &str = "structured_columns_only";

/// Read-only tools exposed by [`StdioToolServer`].
pub const STDIO_TOOL_NAMES: [&str; 11] = [
    "compare_files",
    "compare_csv",
    "compare_directories",
    "capabilities",
    "next_page",
    "cancel",
    "release",
    "context_pack",
    "context_pack_continue",
    "search_candidates",
    "impact_trace",
];

/// The high-leverage intent, verification, and read-only storage/cleanup
/// preview tools added by Stage 2 Items 14–16 and the storage/cleanup pass,
/// plus the three P8A read-only discovery tools.
pub const HIGH_LEVERAGE_TOOL_NAMES: [&str; 8] = [
    "diffspan_diff",
    "diffspan_investigate",
    "diffspan_drafts",
    "diffspan_storage",
    "diffspan_cleanup",
    "diffspan_dup",
    "diffspan_search",
    "diffspan_outbound_check",
];

/// The ten default `5+2` tools: the eight high-leverage intent/storage and
/// P8A discovery tools plus the two co-create visual canvas tools.
pub const HIGH_LEVERAGE_5_TOOL_NAMES: [&str; 10] = [
    "diffspan_diff",
    "diffspan_investigate",
    "diffspan_drafts",
    "diffspan_storage",
    "diffspan_cleanup",
    "diffspan_dup",
    "diffspan_search",
    "diffspan_outbound_check",
    "diffspan_canvas_render",
    "diffspan_canvas_read_annotations",
];

/// The two P8A write tools (`diffspan_quarantine`, `diffspan_restore`),
/// re-exported from [`crate::p8a_tools`] for profile and allowlist checks.
pub use crate::p8a_tools::P8A_WRITE_TOOL_NAMES;

/// Tool advertisement profile of a [`StdioToolServer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolProfile {
    /// Advertise only the high-leverage intent, verification, and read-only
    /// storage/cleanup and P8A discovery tools (profile name `high-leverage`).
    HighLeverage3,
    /// Advertise the high-leverage intent/storage and P8A discovery tools plus
    /// the two co-create visual canvas tools (profile name `high-leverage-5`).
    HighLeverage5,
    /// Advertise and allow only the 11 historical stdio tools.
    Legacy11,
    /// Advertise and allow the 11 legacy tools plus the high-leverage tools,
    /// the 2 canvas tools, and the 2 P8A write tools (profile name `full`).
    FullCompatible14,
    /// Advertise the high-leverage tools plus the 3 `@ds` gateway tools, the
    /// 2 canvas tools, and the 2 P8A write tools (profile name `ds-gateway`).
    DsGateway,
}

/// Per-call metrics gathered for structured output and body-free telemetry.
#[derive(Debug, Clone, Default)]
struct ToolCallMetrics {
    /// Candidates considered before deduplication.
    pre_pack_candidates: usize,
    /// Candidate bytes before deduplication and trimming.
    pre_pack_total_bytes: usize,
    /// Bytes saved by deduplicating candidate bodies.
    dedup_saved_bytes: usize,
    /// Number of returned fragments or excerpts.
    returned_fragments: usize,
    /// UTF-8 body output bytes.
    body_output_bytes: usize,
    /// Files actually scanned.
    scanned_files: usize,
    /// Files skipped by sampling caps or unreadable.
    skipped_files: usize,
    /// Whether scanning coverage was partial.
    coverage_partial: bool,
}

/// Output of one high-leverage intent tool invocation.
struct HighLeverageOutput {
    /// Lean Markdown rendering (default output).
    markdown: String,
    /// Structured payload carrying full JSON results and metrics.
    payload: Value,
}

/// Which `diffspan_diff` payload array is being paginated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DiffPaginationKind {
    /// Pairwise file/CSV changes under `/outcome/result/changes`.
    PairChanges,
    /// Directory report entries under `/outcome/report/entries`.
    DirectoryEntries,
}

impl DiffPaginationKind {
    fn array_pointer(self) -> &'static str {
        match self {
            Self::PairChanges => "/outcome/result/changes",
            Self::DirectoryEntries => "/outcome/report/entries",
        }
    }

    fn container_pointer(self) -> &'static str {
        match self {
            Self::PairChanges => "/outcome/result",
            Self::DirectoryEntries => "/outcome/report",
        }
    }
}

/// Server-retained state for one remaining `diffspan_diff` page.
#[derive(Debug, Clone)]
struct StoredDiffPage {
    template: Value,
    kind: DiffPaginationKind,
    remaining: Vec<Value>,
    remaining_lines: Vec<String>,
    total_items: usize,
    served_items: usize,
    header: String,
    footer: String,
    base_metrics: ToolCallMetrics,
}

/// Server-retained state for one paginated `context_pack` session.
#[derive(Debug, Clone)]
struct StoredContextPack {
    scope_root: PathBuf,
    session_id: String,
    seed: ContextSeed,
    candidates: Vec<ContextCandidate>,
    budget: ContextBudget,
    cursor: ContinuationCursor,
    revoked: bool,
    expired: bool,
    file_revisions: Vec<(PathBuf, ContentRevision)>,
    file_critical: BTreeMap<PathBuf, bool>,
    coverage_incomplete: bool,
    sanitized_before_redaction: bool,
    sanitize_not_applicable: usize,
}

/// Stateful stdio MCP JSON-RPC 2.0 server backed by an isolated [`McpSession`].
pub struct StdioToolServer {
    /// Raw configured primary root path (first element of `allowed_roots`).
    allowed_root: PathBuf,
    /// Canonicalized primary root directory (first element of `canon_allowed_roots`).
    canon_allowed_root: PathBuf,
    /// All raw configured allowed root paths (primary root first).
    allowed_roots: Vec<PathBuf>,
    /// All canonicalized allowed root directories (primary root first).
    canon_allowed_roots: Vec<PathBuf>,
    /// Maximum allowed byte length of any serialized JSON-RPC response line.
    max_response_bytes: usize,
    /// Case-insensitive sensitive CSV column names whose values are masked.
    sensitive_columns: Vec<String>,
    /// Underlying session runtime for pagination, cancellation, and release.
    session: Option<McpSession>,
    /// True once `shutdown` has been processed.
    shutting_down: bool,
    /// Retained continuation packs indexed by cursor token.
    pack_sessions: BTreeMap<String, StoredContextPack>,
    /// Monotonic sequence counter for context-pack seed identifiers.
    next_pack_seq: u64,
    /// Retained `diffspan_diff` pagination pages indexed by cursor token.
    diff_pages: BTreeMap<String, StoredDiffPage>,
    /// Monotonic sequence counter for `diffspan_diff` cursor tokens.
    next_diff_cursor_seq: u64,
    /// Tool advertisement profile.
    profile: ToolProfile,
    /// Cross-process state directory for revocation and telemetry.
    state_dir: Option<PathBuf>,
    /// Per-session `@ds` gateway anchors and durable hunk receipts.
    ds_state: crate::ds_gateway_redact::DsGatewayState,
    /// Client identifier captured from `initialize` (`clientInfo.name`).
    client_id: String,
    /// Metrics gathered during the current tool call.
    last_metrics: ToolCallMetrics,
}

impl StdioToolServer {
    /// Create a new stdio MCP server confined to `allowed_root`.
    ///
    /// Uses [`ToolProfile::Legacy11`] and no cross-process state directory so
    /// every legacy test keeps its exact 11-tool advertisement and allowlist.
    ///
    /// # Errors
    ///
    /// Returns an error string when `allowed_root` does not exist, is not a
    /// directory, or cannot be canonicalized.
    pub fn new(
        allowed_root: PathBuf,
        max_response_bytes: usize,
        sensitive_columns: Vec<String>,
    ) -> Result<Self, String> {
        Self::with_bridge(
            allowed_root,
            max_response_bytes,
            sensitive_columns,
            ToolProfile::Legacy11,
            None,
        )
    }

    /// Create a server advertising only the three high-leverage tools, with
    /// optional cross-process revocation/telemetry state.
    ///
    /// # Errors
    ///
    /// Returns an error string when `allowed_root` does not exist, is not a
    /// directory, or cannot be canonicalized.
    pub fn new_high_leverage(
        allowed_root: PathBuf,
        max_response_bytes: usize,
        sensitive_columns: Vec<String>,
        state_dir: Option<PathBuf>,
    ) -> Result<Self, String> {
        Self::with_bridge(
            allowed_root,
            max_response_bytes,
            sensitive_columns,
            ToolProfile::HighLeverage3,
            state_dir,
        )
    }

    /// Create a server advertising the three high-leverage intent tools plus
    /// the two co-create visual canvas tools (`3+2`).
    ///
    /// # Errors
    ///
    /// Returns an error string when `allowed_root` does not exist, is not a
    /// directory, or cannot be canonicalized.
    pub fn new_high_leverage_5(
        allowed_root: PathBuf,
        max_response_bytes: usize,
        sensitive_columns: Vec<String>,
        state_dir: Option<PathBuf>,
    ) -> Result<Self, String> {
        Self::with_bridge_roots(
            vec![allowed_root],
            max_response_bytes,
            sensitive_columns,
            ToolProfile::HighLeverage5,
            state_dir,
        )
    }

    /// Create a server advertising the high-leverage tools plus the three
    /// `@ds` gateway tools, with optional durable gateway receipt state.
    ///
    /// # Errors
    ///
    /// Returns an error string when `allowed_root` does not exist, is not a
    /// directory, or cannot be canonicalized.
    pub fn new_ds_gateway(
        allowed_root: PathBuf,
        max_response_bytes: usize,
        sensitive_columns: Vec<String>,
        state_dir: Option<PathBuf>,
    ) -> Result<Self, String> {
        Self::with_bridge(
            allowed_root,
            max_response_bytes,
            sensitive_columns,
            ToolProfile::DsGateway,
            state_dir,
        )
    }

    /// Issue an unforgeable single-use host approval token bound to a `@ds`
    /// gateway plan digest, returning the token to the host process only.
    pub fn issue_ds_host_approval(&mut self, plan_digest: &str, host_signer: &str) -> String {
        self.ds_state.issue_host_approval(plan_digest, host_signer)
    }

    /// Return the configured co-create canvas sessions root (`<state_dir>/sessions`), if any.
    #[must_use]
    pub fn canvas_sessions_root(&self) -> Option<PathBuf> {
        self.state_dir.as_ref().map(|dir| dir.join("sessions"))
    }

    /// Return all canonicalized authorized root directories (primary root first).
    #[must_use]
    pub fn canon_allowed_roots(&self) -> &[PathBuf] {
        &self.canon_allowed_roots
    }

    /// Create a server with an explicit tool profile and optional
    /// cross-process state directory confined to a single `allowed_root`.
    ///
    /// # Errors
    ///
    /// Returns an error string when `allowed_root` does not exist, is not a
    /// directory, or cannot be canonicalized.
    pub fn with_bridge(
        allowed_root: PathBuf,
        max_response_bytes: usize,
        sensitive_columns: Vec<String>,
        profile: ToolProfile,
        state_dir: Option<PathBuf>,
    ) -> Result<Self, String> {
        Self::with_bridge_roots(
            vec![allowed_root],
            max_response_bytes,
            sensitive_columns,
            profile,
            state_dir,
        )
    }

    /// Create a server with an explicit tool profile, optional cross-process
    /// state directory, and one or more authorized project roots.
    ///
    /// Canonical duplicate roots are removed while preserving order; the first
    /// root acts as the primary default root for relative paths and sessions.
    ///
    /// # Errors
    ///
    /// Returns an error string when `allowed_roots` is empty or any entry does
    /// not exist, is not a directory, or cannot be canonicalized.
    pub fn with_bridge_roots(
        allowed_roots: Vec<PathBuf>,
        max_response_bytes: usize,
        sensitive_columns: Vec<String>,
        profile: ToolProfile,
        state_dir: Option<PathBuf>,
    ) -> Result<Self, String> {
        if allowed_roots.is_empty() {
            return Err("allowed_roots must not be empty".to_string());
        }
        let mut raw_roots = Vec::with_capacity(allowed_roots.len());
        let mut canon_roots = Vec::with_capacity(allowed_roots.len());
        let mut seen_keys: BTreeSet<String> = BTreeSet::new();
        for root in allowed_roots {
            if !root.exists() {
                return Err("allowed_root must exist".to_string());
            }
            if !root.is_dir() {
                return Err("allowed_root must be a directory".to_string());
            }
            let canon = root
                .canonicalize()
                .map_err(|e| format!("failed to canonicalize allowed_root: {e}"))?;
            let dedup_key = root_dedup_key(&canon);
            if seen_keys.insert(dedup_key) {
                raw_roots.push(root);
                canon_roots.push(canon);
            }
        }
        let allowed_root = raw_roots[0].clone();
        let canon_allowed_root = canon_roots[0].clone();

        let session = McpSession::new(McpConfig {
            allowed_roots: canon_roots.clone(),
            max_response_bytes,
            default_time_ms: DEFAULT_TIME_MS,
            session_id: "diffspan-mcp".to_string(),
        });
        let ds_state = crate::ds_gateway_redact::DsGatewayState::load(state_dir.clone());

        Ok(Self {
            allowed_root,
            canon_allowed_root,
            allowed_roots: raw_roots,
            canon_allowed_roots: canon_roots,
            max_response_bytes,
            sensitive_columns,
            session: Some(session),
            shutting_down: false,
            pack_sessions: BTreeMap::new(),
            next_pack_seq: 1,
            diff_pages: BTreeMap::new(),
            next_diff_cursor_seq: 1,
            profile,
            state_dir,
            ds_state,
            client_id: "diffspan-mcp".to_string(),
            last_metrics: ToolCallMetrics::default(),
        })
    }

    /// Summarize the deduplicated historical MCP telemetry savings ledger for
    /// this server's configured `state_dir`.
    ///
    /// Returns an empty [`McpHistoricalLedgerReport`] when no `state_dir` is
    /// configured or when no telemetry events have been recorded yet.
    ///
    /// # Errors
    ///
    /// Returns an error string when the telemetry log exists but cannot be
    /// read or contains an invalid event line.
    pub fn historical_ledger_summary(&self) -> Result<McpHistoricalLedgerReport, String> {
        match self.state_dir.as_deref() {
            Some(state_dir) => summarize_telemetry_ledger(state_dir),
            None => Ok(McpHistoricalLedgerReport::default()),
        }
    }

    /// Process a single JSON-RPC 2.0 line from stdin.
    ///
    /// Returns `Some(json_line)` for requests and `None` for blank lines or
    /// notifications (requests without `"id"`). Never writes to stdout directly.
    pub fn handle_line(&mut self, line: &str) -> Option<String> {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return None;
        }

        let request: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(_) => return Some(rpc_error(None, -32700, "Parse error")),
        };

        let Some(obj) = request.as_object() else {
            return Some(rpc_error(None, -32600, "Invalid Request"));
        };
        let id = obj.get("id").cloned();
        let is_notification = id.is_none();

        if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            return if is_notification {
                None
            } else {
                Some(rpc_error(
                    id,
                    -32600,
                    "Invalid Request: expected jsonrpc 2.0",
                ))
            };
        }

        let Some(method) = obj.get("method").and_then(Value::as_str) else {
            return if is_notification {
                None
            } else {
                Some(rpc_error(id, -32600, "Invalid Request: missing method"))
            };
        };

        if is_notification {
            if method == "notifications/initialized" || method == "initialized" {
                return None;
            }
            return None;
        }

        let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));
        let reply = match method {
            "initialize" => self.handle_initialize(id, &params),
            "tools/list" => self.handle_tools_list(id),
            "tools/call" => self.handle_tools_call(id, &params),
            "shutdown" => self.handle_shutdown(id),
            "compare_files"
            | "compare_csv"
            | "compare_directories"
            | "capabilities"
            | "next_page"
            | "cancel"
            | "release"
            | "context_pack"
            | "context_pack_continue"
            | "search_candidates"
            | "impact_trace"
            | "diffspan_diff"
            | "diffspan_investigate"
            | "diffspan_drafts"
            | "diffspan_storage"
            | "diffspan_cleanup"
            | "diffspan_dup"
            | "diffspan_search"
            | "diffspan_outbound_check"
            | "diffspan_quarantine"
            | "diffspan_restore"
            | "ds_redact_context"
            | "write_rehydrated"
            | "undo_rehydrated_hunks"
            | "diffspan_canvas_render"
            | "diffspan_canvas_read_annotations" => {
                let started = Instant::now();
                let result = self.dispatch_tool_call(method, &params);
                let (reply, ok, output_len) = match result {
                    Ok((text, payload)) => {
                        let output_len = text.len();
                        if is_high_leverage_tool(method)
                            || crate::p8a_tools::is_p8a_write_tool(method)
                        {
                            let is_tool_error = payload.get("gate_passed")
                                == Some(&Value::Bool(false))
                                || payload.get("ok") == Some(&Value::Bool(false));
                            let wrapped = json!({
                                "content": [{ "type": "text", "text": text }],
                                "structuredContent": high_leverage_structured_content(
                                    method,
                                    &params,
                                    payload,
                                ),
                                "isError": is_tool_error
                            });
                            (self.serialize_checked_result(id, wrapped), true, output_len)
                        } else {
                            (self.serialize_checked_result(id, payload), true, output_len)
                        }
                    }
                    Err((code, msg, data)) => (rpc_error_with_data(id, code, &msg, data), false, 0),
                };
                self.record_telemetry(method, ok, &reply, output_len, started);
                reply
            }
            _ => rpc_error(id, -32601, &format!("Method not found: `{method}`")),
        };

        Some(reply)
    }

    /// Run the blocking line-delimited JSON-RPC loop over `reader` and `writer` until EOF.
    ///
    /// # Errors
    ///
    /// Propagates underlying I/O errors from `reader` or `writer`.
    pub fn run_stdio_loop<R: BufRead, W: Write>(
        &mut self,
        mut reader: R,
        writer: &mut W,
    ) -> std::io::Result<()> {
        loop {
            match read_line_bounded(&mut reader, MAX_JSONRPC_LINE_BYTES)? {
                None => break,
                Some(BoundedLine::Oversized) => {
                    let response = rpc_error(
                        None,
                        -32600,
                        "Invalid Request: JSON-RPC line exceeds maximum byte limit",
                    );
                    writeln!(writer, "{response}")?;
                    writer.flush()?;
                }
                Some(BoundedLine::Line(line)) => {
                    if let Some(response) = self.handle_line(&line) {
                        writeln!(writer, "{response}")?;
                        writer.flush()?;
                    }
                }
            }
        }
        Ok(())
    }

    fn handle_initialize(&mut self, id: Option<Value>, params: &Value) -> String {
        if let Some(client_name) = params
            .get("clientInfo")
            .and_then(|info| info.get("name"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|name| !name.is_empty())
        {
            self.client_id = client_name.chars().take(64).collect();
        }
        let protocol_version = match params.get("protocolVersion") {
            None | Some(Value::Null) => MCP_PROTOCOL_VERSION.to_string(),
            Some(Value::String(raw)) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    return rpc_error(
                        id,
                        -32602,
                        "Invalid params: protocolVersion must be a non-empty string",
                    );
                }
                if SUPPORTED_PROTOCOL_VERSIONS.contains(&trimmed) {
                    trimmed.to_string()
                } else {
                    MCP_PROTOCOL_VERSION.to_string()
                }
            }
            Some(_) => {
                return rpc_error(
                    id,
                    -32602,
                    "Invalid params: protocolVersion must be a string",
                );
            }
        };

        self.serialize_checked_result(
            id,
            json!({
                "protocolVersion": protocol_version,
                "capabilities": {
                    "tools": {
                        "listChanged": false
                    }
                },
                "serverInfo": {
                    "name": "diffspan-mcp",
                    "version": env!("CARGO_PKG_VERSION")
                },
                "allowedRoot": self.canon_allowed_root.display().to_string(),
                "allowedRoots": self
                    .canon_allowed_roots
                    .iter()
                    .map(|root| root.display().to_string())
                    .collect::<Vec<_>>(),
                "maxResponseBytes": self.max_response_bytes,
                "toolProfile": tool_profile_name(self.profile)
            }),
        )
    }

    fn handle_tools_list(&self, id: Option<Value>) -> String {
        if self.profile == ToolProfile::HighLeverage3 {
            return self
                .serialize_checked_result(id, json!({"tools": high_leverage_tool_definitions()}));
        }
        if self.profile == ToolProfile::HighLeverage5 {
            let mut tools = high_leverage_tool_definitions();
            tools.extend(crate::canvas_session::canvas_tool_definitions());
            return self.serialize_checked_result(id, json!({"tools": tools}));
        }
        if self.profile == ToolProfile::DsGateway {
            let mut tools = high_leverage_tool_definitions();
            tools.extend(crate::ds_gateway::ds_gateway_tool_definitions());
            tools.extend(crate::canvas_session::canvas_tool_definitions());
            tools.extend(crate::p8a_tools::p8a_write_tool_definitions());
            return self.serialize_checked_result(id, json!({"tools": tools}));
        }
        let mut tools = json!({
            "tools": [
                {
                    "name": "compare_files",
                    "description": "Compare two files read-only using DiffSpan (supports optional paginate=true).",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "left": { "type": "string", "description": "Left file path within allowed root" },
                            "right": { "type": "string", "description": "Right file path within allowed root" },
                            "mode": { "type": "string", "enum": ["quick", "exact", "semantic"] },
                            "paginate": { "type": "boolean" }
                        },
                        "required": ["left", "right"],
                        "additionalProperties": false
                    }
                },
                {
                    "name": "compare_csv",
                    "description": "Compare two CSV tables read-only with key/column options and configured column redaction.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "left": { "type": "string", "description": "Left CSV file path within allowed root" },
                            "right": { "type": "string", "description": "Right CSV file path within allowed root" },
                            "key": { "type": "string", "description": "Optional key column name" },
                            "column": { "type": "string", "description": "Optional value column name" },
                            "paginate": { "type": "boolean" }
                        },
                        "required": ["left", "right"],
                        "additionalProperties": false
                    }
                },
                {
                    "name": "compare_directories",
                    "description": "Compare two directory trees read-only using DiffSpan.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "left": { "type": "string", "description": "Left directory path within allowed root" },
                            "right": { "type": "string", "description": "Right directory path within allowed root" },
                            "mode": { "type": "string", "enum": ["quick", "exact", "semantic"] },
                            "paginate": { "type": "boolean" }
                        },
                        "required": ["left", "right"],
                        "additionalProperties": false
                    }
                },
                {
                    "name": "capabilities",
                    "description": "Report build and session read-only capability bounds.",
                    "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
                },
                {
                    "name": "next_page",
                    "description": "Fetch the next page for a paginated comparison job.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "job_id": { "type": "string" },
                            "cursor": { "type": "string" },
                            "limit": {
                                "type": "object",
                                "properties": {
                                    "max_items": { "type": "integer", "minimum": 1 },
                                    "max_bytes": { "type": "integer", "minimum": 1 }
                                },
                                "additionalProperties": false
                            },
                            "wait_ms": { "type": "integer", "minimum": 0 },
                            "max_bytes": { "type": "integer", "minimum": 1 }
                        },
                        "required": ["job_id"],
                        "additionalProperties": false
                    }
                },
                {
                    "name": "cancel",
                    "description": "Cancel an in-flight or retained paginated comparison job.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "job_id": { "type": "string" },
                            "wait_ms": { "type": "integer", "minimum": 0 }
                        },
                        "required": ["job_id"],
                        "additionalProperties": false
                    }
                },
                {
                    "name": "release",
                    "description": "Release a paginated comparison job and free its retained buffers.",
                    "inputSchema": {
                        "type": "object",
                        "properties": { "job_id": { "type": "string" } },
                        "required": ["job_id"],
                        "additionalProperties": false
                    }
                },
                {
                    "name": "context_pack",
                    "description": "Build a bounded read-only evidence context pack from files inside allowed_root, returning sourced snippets, omission reasons, and an optional continuation cursor.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "query": { "type": "string" },
                            "seed_paths": { "type": "array", "items": { "type": "string" } },
                            "candidate_roots": { "type": "array", "items": { "type": "string" } },
                            "allowed_root": { "type": "string" },
                            "max_bytes": { "type": "integer", "minimum": 0 },
                            "budget_fragments": { "type": "integer", "minimum": 0 },
                            "cursor": { "type": "string" },
                            "session_id": { "type": "string" }
                        },
                        "additionalProperties": false
                    }
                },
                {
                    "name": "context_pack_continue",
                    "description": "Continue a previously issued context_pack cursor under the same session and root authorization scope.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "cursor": { "type": "string" },
                            "allowed_root": { "type": "string" },
                            "max_bytes": { "type": "integer", "minimum": 0 },
                            "budget_fragments": { "type": "integer", "minimum": 0 },
                            "session_id": { "type": "string" },
                            "revoked": { "type": "boolean" },
                            "expired": { "type": "boolean" }
                        },
                        "required": ["cursor"],
                        "additionalProperties": false
                    }
                },
                {
                    "name": "search_candidates",
                    "description": "Search candidate files inside allowed_root via searchable_segments, bm25_index, and candidate_retrieval, returning ranked matches with explanations.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "query": { "type": "string" },
                            "candidate_roots": { "type": "array", "items": { "type": "string" } },
                            "allowed_root": { "type": "string" },
                            "top_k": { "type": "integer", "minimum": 0 },
                            "limit": { "type": "integer", "minimum": 0 }
                        },
                        "required": ["query"],
                        "additionalProperties": false
                    }
                },
                {
                    "name": "impact_trace",
                    "description": "Trace bounded multi-hop impact paths and unknown gaps from a changed file inside allowed_root while enforcing read authorization scope.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "changed_path": { "type": "string" },
                            "seed_path": { "type": "string" },
                            "candidate_roots": { "type": "array", "items": { "type": "string" } },
                            "allowed_root": { "type": "string" },
                            "before_text": { "type": "string" },
                            "after_text": { "type": "string" },
                            "max_hops": { "type": "integer", "minimum": 0 },
                            "max_fanout": { "type": "integer", "minimum": 0 },
                            "max_reads": { "type": "integer", "minimum": 0 },
                            "time_budget_ms": { "type": "integer", "minimum": 0 },
                            "read_authorized": { "type": "boolean" }
                        },
                        "additionalProperties": false
                    }
                }
            ]
        });
        if let (ToolProfile::FullCompatible14, Some(array)) = (
            self.profile,
            tools.get_mut("tools").and_then(Value::as_array_mut),
        ) {
            array.extend(high_leverage_tool_definitions());
            array.extend(crate::canvas_session::canvas_tool_definitions());
            array.extend(crate::p8a_tools::p8a_write_tool_definitions());
        }
        self.serialize_checked_result(id, tools)
    }

    fn handle_shutdown(&mut self, id: Option<Value>) -> String {
        self.shutting_down = true;
        // Dropping the owned McpSession explicitly releases all retained jobs
        // and shuts down the worker runtime.
        let _ = self.session.take();
        self.serialize_checked_result(id, json!({}))
    }

    fn handle_tools_call(&mut self, id: Option<Value>, params: &Value) -> String {
        let Some(name) = params.get("name").and_then(Value::as_str) else {
            return rpc_error(
                id,
                -32602,
                "Invalid params: tools/call requires string `name`",
            );
        };
        if !is_known_tool(name) {
            return rpc_error(
                id,
                -32601,
                &format!("Tool not found or not permitted: `{name}`"),
            );
        }
        if !is_tool_allowed_in_profile(self.profile, name) {
            let (code, msg, data) = profile_denied_error(self.profile, name);
            return rpc_error_with_data(id, code, &msg, data);
        }
        let arguments = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let started = Instant::now();
        let result = self.dispatch_tool_call(name, &arguments);
        let (reply, ok, output_len) = match result {
            Ok((text, payload)) => {
                let output_len = text.len();
                let is_tool_error = payload.get("gate_passed") == Some(&Value::Bool(false))
                    || payload.get("ok") == Some(&Value::Bool(false));
                let wrapped = json!({
                    "content": [{ "type": "text", "text": text }],
                    "structuredContent": high_leverage_structured_content(
                        name,
                        &arguments,
                        payload,
                    ),
                    "isError": is_tool_error
                });
                (self.serialize_checked_result(id, wrapped), true, output_len)
            }
            Err((code, msg, data)) => (rpc_error_with_data(id, code, &msg, data), false, 0),
        };
        self.record_telemetry(name, ok, &reply, output_len, started);
        reply
    }

    /// Enforce cross-process revocation before executing any tool.
    ///
    /// Missing or explicitly active (`revoked: false`) state permits execution.
    /// Revoked state and unreadable/corrupt state both fail closed.
    fn check_revoked(&self, tool_name: &str) -> Result<(), (i64, String, Option<Value>)> {
        let Some(state_dir) = &self.state_dir else {
            return Ok(());
        };
        match read_revocation_status(state_dir) {
            RevocationStatus::Missing | RevocationStatus::Active(_) => Ok(()),
            RevocationStatus::Revoked(state) => {
                let ack_result = write_revoke_ack(state_dir, state.generation, tool_name);
                let mut data = json!({
                    "abort_reason": "scope_revoked",
                    "revocation_status": "revoked",
                    "generation": state.generation,
                    "ack_persisted": ack_result.is_ok(),
                });
                if let Err(ack_err) = ack_result {
                    if let Some(map) = data.as_object_mut() {
                        map.insert("ack_error".to_string(), json!(ack_err));
                    }
                }
                Err((
                    -32603,
                    "Scope revoked by desktop emergency stop".to_string(),
                    Some(data),
                ))
            }
            RevocationStatus::Unknown(error) => Err((
                -32603,
                format!("Authorization state unknown or corrupt; failing closed: {error}"),
                Some(json!({
                    "abort_reason": "revocation_state_unknown",
                    "revocation_status": "unknown",
                })),
            )),
        }
    }

    /// Append one body-free telemetry event when a state directory is set.
    fn record_telemetry(
        &self,
        tool_name: &str,
        ok: bool,
        reply: &str,
        output_len: usize,
        started: Instant,
    ) {
        let Some(state_dir) = &self.state_dir else {
            return;
        };
        let event = McpTelemetryEvent {
            timestamp_ms: crate::agent_bridge::current_unix_ms(),
            client_id: self.client_id.clone(),
            tool_name: tool_name.to_string(),
            ok,
            elapsed_ms: started.elapsed().as_millis() as u64,
            pre_pack_candidates: self.last_metrics.pre_pack_candidates,
            pre_pack_total_bytes: self.last_metrics.pre_pack_total_bytes,
            dedup_saved_bytes: self.last_metrics.dedup_saved_bytes,
            returned_fragments: self.last_metrics.returned_fragments,
            body_output_bytes: output_len,
            full_response_bytes: reply.len(),
            scanned_files: self.last_metrics.scanned_files,
            skipped_files: self.last_metrics.skipped_files,
            coverage_partial: self.last_metrics.coverage_partial,
            redaction_mode: REDACTION_MODE.to_string(),
        };
        let _ = append_telemetry_event(state_dir, &event);
    }

    /// Dispatch one tool invocation into `(content_text, structured_payload)`.
    fn dispatch_tool_call(
        &mut self,
        name: &str,
        arguments: &Value,
    ) -> Result<(String, Value), (i64, String, Option<Value>)> {
        self.last_metrics = ToolCallMetrics::default();
        if !is_tool_allowed_in_profile(self.profile, name) {
            return Err(profile_denied_error(self.profile, name));
        }
        if is_high_leverage_tool(name) || crate::p8a_tools::is_p8a_write_tool(name) {
            self.check_revoked(name)?;
            let json_mode = parse_output_format(arguments.get("format"))?;
            let mut output = self.run_high_leverage_tool(name, arguments)?;
            self.sanitize_payload(&mut output.payload);
            output.markdown = redact_secret_patterns(&output.markdown);
            self.last_metrics.body_output_bytes = output.markdown.len();
            if json_mode {
                let mut text = serde_json::to_string(&output.payload).map_err(|error| {
                    (
                        -32603,
                        format!("Failed to serialize tool output: {error}"),
                        None,
                    )
                })?;
                for _ in 0..6 {
                    let length = text.len();
                    if let Some(object) = output.payload.as_object_mut() {
                        object.insert("body_output_bytes".to_string(), json!(length));
                        if let Some(metrics) =
                            object.get_mut("metrics").and_then(Value::as_object_mut)
                        {
                            metrics.insert("body_output_bytes".to_string(), json!(length));
                        }
                    }
                    let next = serde_json::to_string(&output.payload).map_err(|error| {
                        (
                            -32603,
                            format!("Failed to serialize tool output: {error}"),
                            None,
                        )
                    })?;
                    let stable = next.len() == length;
                    text = next;
                    if stable {
                        break;
                    }
                }
                self.last_metrics.body_output_bytes = text.len();
                return Ok((text, output.payload));
            }
            set_body_output_bytes(&mut output.payload, output.markdown.len());
            Ok((std::mem::take(&mut output.markdown), output.payload))
        } else {
            let mut payload = self.dispatch_tool(name, arguments)?;
            self.sanitize_payload(&mut payload);
            let text = serde_json::to_string(&payload).unwrap_or_default();
            self.last_metrics.body_output_bytes = text.len();
            Ok((text, payload))
        }
    }

    fn dispatch_tool(
        &mut self,
        name: &str,
        params: &Value,
    ) -> Result<Value, (i64, String, Option<Value>)> {
        self.check_revoked(name)?;
        if self.shutting_down {
            return Err((-32603, "Server has shut down".to_string(), None));
        }

        match name {
            "capabilities" => {
                let mut val = serde_json::to_value(capabilities()).unwrap_or_else(|_| json!({}));
                if let Some(obj) = val.as_object_mut() {
                    obj.insert(
                        "allowed_root".to_string(),
                        Value::String(self.canon_allowed_root.display().to_string()),
                    );
                    obj.insert(
                        "max_response_bytes".to_string(),
                        json!(self.max_response_bytes),
                    );
                }
                Ok(val)
            }
            "next_page" => self.run_next_page(params),
            "cancel" => {
                let session = self
                    .session
                    .as_mut()
                    .ok_or_else(|| (-32603, "Session is closed".to_string(), None))?;
                session.cancel(params.clone()).map_err(sdk_err_to_rpc)
            }
            "release" => {
                let session = self
                    .session
                    .as_mut()
                    .ok_or_else(|| (-32603, "Session is closed".to_string(), None))?;
                session.release(params.clone()).map_err(sdk_err_to_rpc)
            }
            "compare_files" => self.run_compare_files(params),
            "compare_csv" => self.run_compare_csv(params),
            "compare_directories" => self.run_compare_directories(params),
            "context_pack" => self.run_context_pack(params),
            "context_pack_continue" => self.run_context_pack_continue(params),
            "search_candidates" => self.run_search_candidates(params),
            "impact_trace" => self.run_impact_trace(params),
            name if crate::ds_gateway::DS_GATEWAY_TOOL_NAMES.contains(&name) => {
                crate::ds_gateway::dispatch_ds_tool(
                    &mut self.ds_state,
                    &self.canon_allowed_root,
                    self.max_response_bytes,
                    name,
                    params,
                )
            }
            name if crate::canvas_session::CANVAS_TOOL_NAMES.contains(&name) => {
                let Some(sessions_root) = self.canvas_sessions_root() else {
                    return Err((
                        -32602,
                        "canvas sessions require a configured state_dir".to_string(),
                        None,
                    ));
                };
                if matches!(params.get("session_id"), None | Some(Value::Null)) {
                    if let Some(raw_project_root) =
                        params.get("project_root").and_then(Value::as_str)
                    {
                        if !Path::new(raw_project_root).is_absolute()
                            && is_sensitive_secret_path(Path::new(raw_project_root))
                        {
                            return Err(sensitive_secret_scope_error());
                        }
                        if let Ok(canon) = self.resolve_and_check_path(raw_project_root) {
                            let owning = self.owning_canon_root(&canon);
                            refuse_if_sensitive_path(owning, &canon)?;
                        }
                    }
                }
                let default_redaction_mode = self.profile == ToolProfile::DsGateway
                    || !self.ds_state.anchor_to_secret.is_empty();
                crate::canvas_session::dispatch_canvas_tool_with_roots(
                    &sessions_root,
                    Some(&self.ds_state),
                    &self.canon_allowed_roots,
                    default_redaction_mode,
                    name,
                    params,
                )
            }
            _ => Err((-32601, format!("Method not found: `{name}`"), None)),
        }
    }

    /// Serve one page for a paginated comparison job after revocation check.
    fn run_next_page(&mut self, params: &Value) -> Result<Value, (i64, String, Option<Value>)> {
        self.check_revoked("next_page")?;
        let session = self
            .session
            .as_mut()
            .ok_or_else(|| (-32603, "Session is closed".to_string(), None))?;
        let mut page = session.next_page(params.clone()).map_err(sdk_err_to_rpc)?;
        remove_sensitive_directory_entries(&mut page);
        Ok(page)
    }

    /// Execute one of the high-leverage intent tools or a P8A discovery/write tool.
    fn run_high_leverage_tool(
        &mut self,
        name: &str,
        params: &Value,
    ) -> Result<HighLeverageOutput, (i64, String, Option<Value>)> {
        let started = Instant::now();
        let mut output = match name {
            "diffspan_diff" => self.run_diffspan_diff(params)?,
            "diffspan_investigate" => self.run_diffspan_investigate(params)?,
            "diffspan_drafts" => self.run_diffspan_drafts(params)?,
            "diffspan_storage" => self.run_diffspan_storage(params)?,
            "diffspan_cleanup" => self.run_diffspan_cleanup(params)?,
            name if crate::p8a_tools::is_p8a_readonly_tool(name) => {
                let ctx = crate::p8a_tools::P8aToolContext {
                    allowed_roots: &self.allowed_roots,
                    canon_allowed_roots: &self.canon_allowed_roots,
                    state_dir: self.state_dir.as_deref(),
                    max_response_bytes: self.max_response_bytes,
                };
                let out = crate::p8a_tools::run_p8a_readonly_tool(&ctx, name, params)?;
                self.last_metrics.scanned_files = out.scanned_files;
                self.last_metrics.skipped_files = out.skipped_files;
                self.last_metrics.returned_fragments = out.returned_fragments;
                self.last_metrics.coverage_partial = out.coverage_partial;
                self.last_metrics.body_output_bytes = out.markdown.len();
                HighLeverageOutput {
                    markdown: out.markdown,
                    payload: out.payload,
                }
            }
            name if crate::p8a_tools::is_p8a_write_tool(name) => {
                let ctx = crate::p8a_tools::P8aToolContext {
                    allowed_roots: &self.allowed_roots,
                    canon_allowed_roots: &self.canon_allowed_roots,
                    state_dir: self.state_dir.as_deref(),
                    max_response_bytes: self.max_response_bytes,
                };
                let out = crate::p8a_tools::run_p8a_write_tool(&ctx, name, params)?;
                self.last_metrics.scanned_files = out.scanned_files;
                self.last_metrics.skipped_files = out.skipped_files;
                self.last_metrics.returned_fragments = out.returned_fragments;
                self.last_metrics.coverage_partial = out.coverage_partial;
                self.last_metrics.body_output_bytes = out.markdown.len();
                HighLeverageOutput {
                    markdown: out.markdown,
                    payload: out.payload,
                }
            }
            _ => return Err((-32601, format!("Method not found: `{name}`"), None)),
        };
        self.sanitize_payload(&mut output.payload);
        output.markdown = redact_secret_patterns(&output.markdown);
        let elapsed_ms = started.elapsed().as_millis() as u64;
        let markdown_len = output.markdown.len();
        inject_metrics(
            &mut output.payload,
            &self.last_metrics,
            elapsed_ms,
            markdown_len,
            matches!(name, "diffspan_quarantine" | "diffspan_restore"),
        );
        Ok(output)
    }

    fn extract_pair_paths(
        &self,
        params: &Value,
    ) -> Result<(PathBuf, PathBuf), (i64, String, Option<Value>)> {
        let left = params.get("left").and_then(Value::as_str);
        let right = params.get("right").and_then(Value::as_str);
        let (Some(left), Some(right)) = (left, right) else {
            return Err((
                -32602,
                "Invalid params: left and right required".to_string(),
                None,
            ));
        };
        if (!Path::new(left).is_absolute() && is_sensitive_secret_path(Path::new(left)))
            || (!Path::new(right).is_absolute() && is_sensitive_secret_path(Path::new(right)))
        {
            return Err(sensitive_secret_scope_error());
        }
        let canon_left = self.resolve_and_check_path(left)?;
        let canon_right = self.resolve_and_check_path(right)?;
        let left_root = self.owning_canon_root(&canon_left);
        let right_root = self.owning_canon_root(&canon_right);
        let left_rel = normalize_relative_path(left_root, &canon_left);
        let right_rel = normalize_relative_path(right_root, &canon_right);
        if is_sensitive_secret_path(Path::new(left_rel.as_str()))
            || is_sensitive_secret_path(Path::new(right_rel.as_str()))
        {
            return Err(sensitive_secret_scope_error());
        }
        refuse_if_sensitive_path(left_root, &canon_left)?;
        refuse_if_sensitive_path(right_root, &canon_right)?;
        Ok((canon_left, canon_right))
    }

    fn run_compare_files(&mut self, params: &Value) -> Result<Value, (i64, String, Option<Value>)> {
        let (left_canon, right_canon) = self.extract_pair_paths(params)?;
        let mode = parse_mode_param(params.get("mode"), CompareMode::Exact)?;
        let l_str = left_canon.to_string_lossy().into_owned();
        let r_str = right_canon.to_string_lossy().into_owned();

        let sdk_request = SdkRequest {
            format: None,
            request: CompareRequest::new(
                "compare_files",
                "files",
                mode,
                SourceInput::new(&l_str),
                SourceInput::new(&r_str),
            ),
            input: CompareInput::Files {
                left_path: l_str,
                right_path: r_str,
            },
        };
        self.execute_or_paginate(sdk_request, params)
    }

    fn run_compare_csv(&mut self, params: &Value) -> Result<Value, (i64, String, Option<Value>)> {
        let (left_canon, right_canon) = self.extract_pair_paths(params)?;
        let l_str = left_canon.to_string_lossy().into_owned();
        let r_str = right_canon.to_string_lossy().into_owned();

        let key = params.get("key").and_then(Value::as_str);
        let col = params.get("column").and_then(Value::as_str);

        let (format, rules) = if let Some(key_col) = key {
            let value_col = col.unwrap_or(key_col);
            let csv_rules = CsvRules {
                key: key_col.to_string(),
                key_type: CsvKeyType::Text,
                order: CsvRowOrder::Unordered,
                column: value_col.to_string(),
                value_type: CsvColumnType::Text,
                absolute_tolerance: None,
                duplicate_keys: DuplicateKeyPolicy::Ambiguous,
                delimiter: None,
            };
            let mut req = CompareRequest::new(
                "compare_csv",
                "csv",
                CompareMode::Semantic,
                SourceInput::new(&l_str),
                SourceInput::new(&r_str),
            );
            req.profile = ProfileRef {
                id: "mcp-csv".to_string(),
                rule_revision: "1".to_string(),
            };
            req.rules = RuleSpec {
                text: TextRules::default(),
                csv: Some(csv_rules),
                ..RuleSpec::default()
            };
            (Some("csv".to_string()), req)
        } else {
            let req = CompareRequest::new(
                "compare_csv",
                "csv",
                CompareMode::Exact,
                SourceInput::new(&l_str),
                SourceInput::new(&r_str),
            );
            (None, req)
        };

        let sdk_request = SdkRequest {
            format,
            request: rules,
            input: CompareInput::Files {
                left_path: l_str,
                right_path: r_str,
            },
        };
        self.execute_or_paginate(sdk_request, params)
    }

    fn run_compare_directories(
        &mut self,
        params: &Value,
    ) -> Result<Value, (i64, String, Option<Value>)> {
        let (left_canon, right_canon) = self.extract_pair_paths(params)?;

        #[cfg(not(feature = "directory"))]
        {
            let _ = (left_canon, right_canon, params);
            Err((
                -32603,
                "Internal error: directory feature disabled".to_string(),
                None,
            ))
        }

        #[cfg(feature = "directory")]
        {
            let mode = parse_mode_param(params.get("mode"), CompareMode::Exact)?;
            let l_str = left_canon.to_string_lossy().into_owned();
            let r_str = right_canon.to_string_lossy().into_owned();
            let sdk_request = SdkRequest {
                format: Some("local_directory".to_string()),
                request: CompareRequest::new(
                    "compare_directories",
                    "directory",
                    mode,
                    SourceInput::new(&l_str),
                    SourceInput::new(&r_str),
                ),
                input: CompareInput::LocalDirectory {
                    left_root: l_str,
                    right_root: r_str,
                    semantic_threshold_bytes: None,
                    quick_skip_on_metadata_match: None,
                },
            };
            let mut result = self.execute_or_paginate(sdk_request, params)?;
            remove_sensitive_directory_entries(&mut result);
            Ok(result)
        }
    }

    fn execute_or_paginate(
        &mut self,
        sdk_request: SdkRequest,
        params: &Value,
    ) -> Result<Value, (i64, String, Option<Value>)> {
        let paginate = params
            .get("paginate")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if paginate {
            let session = self
                .session
                .as_mut()
                .ok_or_else(|| (-32603, "Session is closed".to_string(), None))?;
            let req_val = serde_json::to_value(&sdk_request)
                .map_err(|e| (-32603, format!("Failed to serialize request: {e}"), None))?;
            return session
                .job_create(json!({ "request": req_val }))
                .map_err(sdk_err_to_rpc);
        }

        let response = compare(&sdk_request);
        serde_json::to_value(&response)
            .map_err(|e| (-32603, format!("Failed to serialize response: {e}"), None))
    }

    fn resolve_scoped_root(&self, params: &Value) -> Result<PathBuf, (i64, String, Option<Value>)> {
        let Some(raw_root) = params.get("allowed_root") else {
            return Ok(self.canon_allowed_root.clone());
        };
        let Some(raw_str) = raw_root.as_str() else {
            return Err((
                -32602,
                "Invalid params: allowed_root must be a string".to_string(),
                None,
            ));
        };
        let canon = self.resolve_and_check_path(raw_str)?;
        let owning = self.owning_canon_root(&canon);
        refuse_if_sensitive_path(owning, &canon)?;
        if !canon.is_dir() {
            return Err((
                -32602,
                "Invalid params: allowed_root must be a directory".to_string(),
                None,
            ));
        }
        Ok(canon)
    }

    fn resolve_within_root(
        &self,
        scope_root: &Path,
        raw: &str,
    ) -> Result<PathBuf, (i64, String, Option<Value>)> {
        let canon = self.resolve_and_check_path(raw)?;
        if !canon.starts_with(scope_root) {
            return Err((
                -32603,
                "Scope violation: path outside authorized allowed_root".to_string(),
                None,
            ));
        }
        Ok(canon)
    }

    fn run_context_pack(&mut self, params: &Value) -> Result<Value, (i64, String, Option<Value>)> {
        if params
            .get("cursor")
            .and_then(Value::as_str)
            .is_some_and(|c| !c.trim().is_empty())
        {
            return self.run_context_pack_continue(params);
        }

        let scope_root = self.resolve_scoped_root(params)?;
        let query = params
            .get("query")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let session_id = params
            .get("session_id")
            .and_then(Value::as_str)
            .unwrap_or("diffspan-mcp")
            .to_string();

        let seed_path_strs = extract_string_array(params.get("seed_paths"), "seed_paths")?;
        let candidate_root_strs =
            extract_string_array(params.get("candidate_roots"), "candidate_roots")?;

        if query.is_empty() && seed_path_strs.is_empty() && candidate_root_strs.is_empty() {
            return Err((
                -32602,
                "Invalid params: query, seed_paths, or candidate_roots is required".to_string(),
                None,
            ));
        }

        let (max_bytes, max_fragments) = crate::ds_gateway_redact::clamp_context_pack_budget(
            self.max_response_bytes,
            params
                .get("max_bytes")
                .and_then(Value::as_u64)
                .map(|n| usize::try_from(n).unwrap_or(usize::MAX)),
            params
                .get("budget_fragments")
                .and_then(Value::as_u64)
                .map(|n| usize::try_from(n).unwrap_or(usize::MAX)),
        );

        let stale_policy = match params.get("stale_policy") {
            None | Some(Value::Null) => diff_sdk::agent_context_guard::StaleRevisionPolicy::Reject,
            Some(Value::String(s)) if s.as_str() == "reject" => {
                diff_sdk::agent_context_guard::StaleRevisionPolicy::Reject
            }
            Some(Value::String(s)) if s.as_str() == "refresh" => {
                diff_sdk::agent_context_guard::StaleRevisionPolicy::Refresh
            }
            Some(_) => {
                return Err((
                    -32602,
                    "invalid stale_policy; expected \"reject\" or \"refresh\"".to_string(),
                    None,
                ));
            }
        };

        let mut raw_expected: BTreeMap<String, String> = BTreeMap::new();
        if let Some(value) = params.get("expected_revisions") {
            if !value.is_null() {
                let object = value.as_object().ok_or_else(|| {
                    (
                        -32602,
                        "expected_revisions must be an object".to_string(),
                        None,
                    )
                })?;
                for (rel_key, raw) in object {
                    let raw_str = raw.as_str().ok_or_else(|| {
                        (
                            -32602,
                            diff_sdk::agent_context_guard::redact_host_paths(&format!(
                                "expected revision for {rel_key} must be a string"
                            )),
                            None,
                        )
                    })?;
                    raw_expected.insert(rel_key.clone(), raw_str.to_string());
                }
            }
        }
        let expected_revisions =
            diff_sdk::agent_context_guard::NormalizedExpectedRevisions::from_raw_map(&raw_expected)
                .map_err(|e| {
                    (
                        -32602,
                        diff_sdk::agent_context_guard::redact_host_paths(&e.message),
                        None,
                    )
                })?;

        let mut skipped_files: usize = 0usize;
        let mut seen_paths: BTreeSet<PathBuf> = BTreeSet::new();
        let mut seed_files: Vec<(PathBuf, Vec<u8>)> = Vec::new();
        for raw in &seed_path_strs {
            let resolved = self.resolve_within_root(&scope_root, raw)?;
            refuse_if_sensitive_path(&scope_root, &resolved)?;
            collect_files_from_entry_counting(
                &resolved,
                &scope_root,
                &mut seen_paths,
                &mut seed_files,
                &mut skipped_files,
            );
        }

        let mut candidate_files: Vec<(PathBuf, Vec<u8>)> = Vec::new();
        if candidate_root_strs.is_empty() && seed_path_strs.is_empty() {
            collect_files_from_entry_counting(
                &scope_root,
                &scope_root,
                &mut seen_paths,
                &mut candidate_files,
                &mut skipped_files,
            );
        } else {
            for raw in &candidate_root_strs {
                let resolved = self.resolve_within_root(&scope_root, raw)?;
                refuse_if_sensitive_path(&scope_root, &resolved)?;
                collect_files_from_entry_counting(
                    &resolved,
                    &scope_root,
                    &mut seen_paths,
                    &mut candidate_files,
                    &mut skipped_files,
                );
            }
        }

        let mut all_files: Vec<(PathBuf, bool)> = Vec::new();
        for (path, _bytes) in seed_files {
            all_files.push((path, true));
        }
        for (path, _bytes) in candidate_files {
            all_files.push((path, false));
        }

        let mut matched_expected_keys: BTreeSet<String> = BTreeSet::new();
        let mut resolved_expected: BTreeMap<String, ContentRevision> = BTreeMap::new();
        for (path, _) in &all_files {
            let rel = strict_relative_path(&scope_root, path)?;
            if let Some((matched_key, revision)) = expected_revisions
                .resolve_unique(&[rel.as_str()])
                .map_err(|e| {
                    (
                        -32602,
                        diff_sdk::agent_context_guard::redact_host_paths(&e.message),
                        None,
                    )
                })?
            {
                matched_expected_keys.insert(matched_key);
                resolved_expected.insert(rel, revision);
            }
        }
        expected_revisions
            .ensure_all_matched(&matched_expected_keys)
            .map_err(|e| {
                (
                    -32602,
                    diff_sdk::agent_context_guard::redact_host_paths(&e.message),
                    None,
                )
            })?;

        let mut verified_seed_items: Vec<(PathBuf, ContextCandidate)> = Vec::new();
        let mut verified_candidate_items: Vec<(PathBuf, ContextCandidate)> = Vec::new();
        let mut file_revisions: Vec<(PathBuf, ContentRevision)> = Vec::new();
        let mut file_critical: BTreeMap<PathBuf, bool> = BTreeMap::new();
        let mut file_revisions_json: serde_json::Map<String, Value> = serde_json::Map::new();
        let mut coverage_incomplete = false;
        let mut refreshed_from_stale = false;
        let mut skipped_no_scan = false;
        let mut verified_count: usize = 0;
        let mut all_auth_checked = true;
        let mut compared_count: usize = 0;
        let mut all_files_compared = true;
        let mut ooxml_count: usize = 0;
        let mut ooxml_sanitized_count: usize = 0;
        let mut sanitize_not_applicable: usize = 0;

        for (path, is_seed) in all_files {
            let rel = strict_relative_path(&scope_root, &path)?;
            let expected_revision = resolved_expected.get(&rel).cloned();
            let options = diff_sdk::agent_context_guard::LiveFileGuardOptions {
                state_dir: self.state_dir.as_deref(),
                expected_revision: expected_revision.as_ref(),
                stale_policy,
                require_registered: false,
                max_bytes: MAX_TOOL_READ_BYTES,
            };
            let verified = match diff_sdk::agent_context_guard::verify_live_file_authorization_and_freshness_under_root(
                &path,
                Some(&scope_root),
                &options,
            ) {
                Ok(verified) => verified,
                Err(e) => match &e.code {
                    diff_sdk::agent_context_guard::AgentGuardErrorCode::StaleContentRevision => {
                        return Err((
                            -32603,
                            "stale content revision".to_string(),
                            Some(json!({
                                "abort_reason": "stale_content_revision",
                                "stale_path": rel,
                                "expected_revision": e.expected_revision,
                                "actual_revision": e.actual_revision,
                            })),
                        ));
                    }
                    diff_sdk::agent_context_guard::AgentGuardErrorCode::ProjectRemoved
                    | diff_sdk::agent_context_guard::AgentGuardErrorCode::ProjectPaused
                    | diff_sdk::agent_context_guard::AgentGuardErrorCode::ProjectArchived => {
                        return Err((
                            -32603,
                            "project access revoked".to_string(),
                            Some(json!({
                                "abort_reason": "revoked",
                                "error_code": e.code.as_str(),
                            })),
                        ));
                    }
                    diff_sdk::agent_context_guard::AgentGuardErrorCode::AuthorizationDenied
                    | diff_sdk::agent_context_guard::AgentGuardErrorCode::FeatureUnavailable => {
                        return Err((
                            -32603,
                            "scope denied".to_string(),
                            Some(json!({
                                "abort_reason": "scope_denied",
                                "error_code": e.code.as_str(),
                            })),
                        ));
                    }
                    diff_sdk::agent_context_guard::AgentGuardErrorCode::ExcludedByNoScan => {
                        if is_seed {
                            return Err((
                                -32603,
                                "scope denied".to_string(),
                                Some(json!({
                                    "abort_reason": "scope_denied",
                                    "error_code": e.code.as_str(),
                                })),
                            ));
                        }
                        skipped_files += 1;
                        skipped_no_scan = true;
                        continue;
                    }
                    _ => {
                        return Err((
                            -32603,
                            "scope denied".to_string(),
                            Some(json!({
                                "abort_reason": "scope_denied",
                                "error_code": e.code.as_str(),
                            })),
                        ));
                    }
                },
            };

            verified_count += 1;
            all_auth_checked &= verified.authorization_checked;
            let file_compared = expected_revision.is_some();
            if file_compared {
                compared_count += 1;
            }
            all_files_compared &= file_compared;
            let redacted = diff_sdk::agent_context_guard::extract_redacted_agent_text(
                &rel,
                &verified.bytes,
                &diff_sdk::agent_context_guard::AgentRedactionOptions::default(),
            );
            coverage_incomplete |= redacted.coverage_incomplete;
            refreshed_from_stale |= verified.refreshed_from_stale;
            if is_ooxml_extension(&rel) || redacted.sanitized_before_redaction {
                ooxml_count += 1;
                if redacted.sanitized_before_redaction {
                    ooxml_sanitized_count += 1;
                }
            } else {
                sanitize_not_applicable += 1;
            }
            file_revisions.push((verified.canonical_path.clone(), verified.revision.clone()));
            file_critical.insert(verified.canonical_path.clone(), is_seed);
            file_revisions_json.insert(rel.clone(), json!(verified.revision.as_str()));
            let candidate =
                make_context_candidate_with_rel(rel, redacted.text, verified.revision, is_seed);
            if is_seed {
                verified_seed_items.push((path, candidate));
            } else {
                verified_candidate_items.push((path, candidate));
            }
        }

        if verified_seed_items.is_empty() && verified_candidate_items.is_empty() && skipped_no_scan
        {
            return Err((
                -32603,
                "scope denied: excluded by NoScan rule".to_string(),
                Some(json!({
                    "abort_reason": "scope_denied",
                    "error_code": diff_sdk::agent_context_guard::AgentGuardErrorCode::ExcludedByNoScan.as_str(),
                })),
            ));
        }

        let authorization_checked = verified_count > 0 && all_auth_checked;
        let revisions_compared = compared_count > 0;
        let freshness_verified = verified_count > 0 && all_files_compared;
        let sanitized_before_redaction = ooxml_count > 0 && ooxml_sanitized_count == ooxml_count;

        if !query.is_empty() && verified_candidate_items.len() > 1 {
            let root_prefix = normalized_root_prefix(&scope_root);
            let pool: Vec<CandidateCorpusFile> = verified_candidate_items
                .iter()
                .map(|(path, candidate)| CandidateCorpusFile {
                    path: path.to_string_lossy().into_owned(),
                    bytes: candidate.body.as_bytes().to_vec(),
                    revision: Some(candidate.revision.clone()),
                })
                .collect();
            let search = search_candidates(&CandidateSearchQuery {
                entries: vec![CandidateSearchEntry::Question(query.clone())],
                authorized_roots: vec![root_prefix],
                candidate_pool: pool,
                top_k: verified_candidate_items.len(),
            });
            let mut rank_map: BTreeMap<String, f64> = BTreeMap::new();
            for m in search.matches {
                rank_map.insert(m.path, m.score);
            }
            verified_candidate_items.sort_by(|(pa, _), (pb, _)| {
                let sa = rank_map
                    .get(&pa.to_string_lossy().into_owned())
                    .copied()
                    .unwrap_or(0.0);
                let sb = rank_map
                    .get(&pb.to_string_lossy().into_owned())
                    .copied()
                    .unwrap_or(0.0);
                sb.partial_cmp(&sa)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| pa.cmp(pb))
            });
        }

        let mut candidates: Vec<ContextCandidate> =
            Vec::with_capacity(verified_seed_items.len() + verified_candidate_items.len());
        for (_, candidate) in verified_seed_items {
            candidates.push(candidate);
        }
        for (_, candidate) in verified_candidate_items {
            candidates.push(candidate);
        }

        let seed_id = format!("pack-{}", self.next_pack_seq);
        self.next_pack_seq = self.next_pack_seq.saturating_add(1);
        let seed = ContextSeed {
            seed_id: seed_id.clone(),
            change_id: if query.is_empty() {
                seed_id
            } else {
                query.clone()
            },
        };
        let budget = ContextBudget {
            max_bytes,
            max_fragments,
        };

        let result = build_task_context_pack(budget, &seed, &candidates);
        self.last_metrics.pre_pack_candidates = candidates.len();
        self.last_metrics.pre_pack_total_bytes = candidates
            .iter()
            .map(|candidate| candidate.body.len())
            .sum();
        self.last_metrics.dedup_saved_bytes = 0;
        self.last_metrics.returned_fragments = result.fragments.len();
        self.last_metrics.scanned_files = candidates.len();
        self.last_metrics.skipped_files = skipped_files;
        let effective_coverage_incomplete = coverage_incomplete || skipped_files > 0;
        let coverage_partial =
            effective_coverage_incomplete || candidates.len() >= MAX_SAMPLE_FILES;
        self.last_metrics.coverage_partial = coverage_partial;
        if let Some(cont) = result.continuation.as_ref() {
            if self.pack_sessions.len() >= 128 {
                if let Some(oldest_key) = self.pack_sessions.keys().next().cloned() {
                    self.pack_sessions.remove(&oldest_key);
                }
            }
            self.pack_sessions.insert(
                cont.token.clone(),
                StoredContextPack {
                    scope_root,
                    session_id,
                    seed,
                    candidates,
                    budget,
                    cursor: cont.clone(),
                    revoked: false,
                    expired: false,
                    file_revisions,
                    file_critical,
                    coverage_incomplete: effective_coverage_incomplete,
                    sanitized_before_redaction,
                    sanitize_not_applicable,
                },
            );
        }

        let mut value = context_pack_result_to_value(&result)?;
        if let Some(object) = value.as_object_mut() {
            object.insert("freshness_verified".to_string(), json!(freshness_verified));
            object.insert("revisions_compared".to_string(), json!(revisions_compared));
            object.insert(
                "authorization_checked".to_string(),
                json!(authorization_checked),
            );
            object.insert(
                "sanitized_before_redaction".to_string(),
                json!(sanitized_before_redaction),
            );
            object.insert(
                "sanitize_not_applicable".to_string(),
                json!(sanitize_not_applicable),
            );
            object.insert(
                "coverage_incomplete".to_string(),
                json!(effective_coverage_incomplete),
            );
            object.insert("coverage_partial".to_string(), json!(coverage_partial));
            object.insert("skipped_files".to_string(), json!(skipped_files));
            object.insert(
                "refreshed_from_stale".to_string(),
                json!(refreshed_from_stale),
            );
            object.insert(
                "file_revisions".to_string(),
                Value::Object(file_revisions_json),
            );
        }
        Ok(value)
    }

    fn run_context_pack_continue(
        &mut self,
        params: &Value,
    ) -> Result<Value, (i64, String, Option<Value>)> {
        self.check_revoked("context_pack_continue")?;
        let Some(cursor_token) = params
            .get("cursor")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Err((
                -32602,
                "Invalid params: non-empty cursor string required".to_string(),
                None,
            ));
        };

        let scope_root = self.resolve_scoped_root(params)?;
        let caller_session_id = params
            .get("session_id")
            .and_then(Value::as_str)
            .unwrap_or("diffspan-mcp");

        let Some(mut stored) = self.pack_sessions.remove(cursor_token) else {
            return Err((
                -32603,
                "Continuation rejected: unknown, consumed, or cross-session cursor".to_string(),
                Some(json!({ "abort_reason": "scope_denied" })),
            ));
        };

        let param_revoked = params
            .get("revoked")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let param_expired = params
            .get("expired")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let same_session = stored.session_id == caller_session_id;
        let root_authorized = stored.scope_root.starts_with(&scope_root);
        let revoked = stored.revoked || param_revoked;
        let expired = stored.expired || param_expired;

        let (max_bytes, max_fragments) = crate::ds_gateway_redact::clamp_context_pack_budget(
            self.max_response_bytes,
            params
                .get("max_bytes")
                .and_then(Value::as_u64)
                .map(|n| usize::try_from(n).unwrap_or(usize::MAX))
                .or(Some(stored.budget.max_bytes)),
            params
                .get("budget_fragments")
                .and_then(Value::as_u64)
                .map(|n| usize::try_from(n).unwrap_or(usize::MAX))
                .or(Some(stored.budget.max_fragments)),
        );

        let budget = ContextBudget {
            max_bytes,
            max_fragments,
        };
        let scope = ContinuationScope {
            authorized_scope: same_session && root_authorized,
            revoked,
            expired,
            disconnected: false,
        };

        // Parse the optional stale-revision policy. Omitted/null defaults to Reject.
        let stale_policy = match params.get("stale_policy") {
            None | Some(Value::Null) => diff_sdk::agent_context_guard::StaleRevisionPolicy::Reject,
            Some(Value::String(s)) if s == "reject" => {
                diff_sdk::agent_context_guard::StaleRevisionPolicy::Reject
            }
            Some(Value::String(s)) if s == "refresh" => {
                diff_sdk::agent_context_guard::StaleRevisionPolicy::Refresh
            }
            Some(other) => {
                return Err((
                    -32602,
                    diff_sdk::agent_context_guard::redact_host_paths(&format!(
                        "Invalid stale_policy: {other}"
                    )),
                    None,
                ));
            }
        };

        // Preserve the original session/scope/revocation/expiration handling verbatim.
        if !same_session || !root_authorized || revoked || expired {
            let result = continue_context_pack(
                budget,
                &stored.seed,
                &stored.candidates,
                &stored.cursor,
                &scope,
            );

            if let Some(reason) = result.abort_reason {
                if !same_session {
                    // Keep original session's cursor intact when a foreign session probes it.
                    self.pack_sessions.insert(cursor_token.to_string(), stored);
                }
                let data = context_pack_result_to_value(&result).ok();
                return Err((-32603, format!("Continuation rejected: {reason:?}"), data));
            }

            if let Some(next_cursor) = result.continuation.as_ref() {
                stored.budget = budget;
                stored.cursor = next_cursor.clone();
                stored.revoked = revoked;
                stored.expired = expired;
                self.pack_sessions.insert(next_cursor.token.clone(), stored);
            }

            self.last_metrics.returned_fragments = result.fragments.len();
            return context_pack_result_to_value(&result);
        }

        // Live authorization + freshness check for every tracked file before serving.
        let tracked_revisions = stored.file_revisions.clone();
        let mut verified_files = Vec::with_capacity(tracked_revisions.len());
        let mut any_refreshed = false;

        for (canon_path, expected_rev) in &tracked_revisions {
            match diff_sdk::agent_context_guard::verify_live_file_authorization_and_freshness_under_root(
                canon_path,
                Some(&stored.scope_root),
                &diff_sdk::agent_context_guard::LiveFileGuardOptions {
                    state_dir: self.state_dir.as_deref(),
                    expected_revision: Some(expected_rev),
                    stale_policy,
                    require_registered: false,
                    max_bytes: MAX_TOOL_READ_BYTES,
                },
            ) {
                Err(e) => {
                    // Do NOT re-insert the stored cursor: fail the continuation outright.
                    return match e.code {
                        diff_sdk::agent_context_guard::AgentGuardErrorCode::StaleContentRevision => {
                            let stale_path = strict_relative_path(&stored.scope_root, canon_path)
                                .unwrap_or_else(|_| ".".to_string());
                            Err((
                                -32603,
                                diff_sdk::agent_context_guard::redact_host_paths(&e.message),
                                Some(json!({
                                    "abort_reason": "stale_content_revision",
                                    "stale_path": stale_path,
                                    "expected_revision": e.expected_revision,
                                    "actual_revision": e.actual_revision,
                                })),
                            ))
                        }
                        diff_sdk::agent_context_guard::AgentGuardErrorCode::ProjectRemoved
                        | diff_sdk::agent_context_guard::AgentGuardErrorCode::ProjectPaused
                        | diff_sdk::agent_context_guard::AgentGuardErrorCode::ProjectArchived => {
                            Err((
                                -32603,
                                diff_sdk::agent_context_guard::redact_host_paths(&e.message),
                                Some(json!({
                                    "abort_reason": "revoked",
                                    "error_code": e.code.as_str(),
                                })),
                            ))
                        }
                        _ => Err((
                            -32603,
                            diff_sdk::agent_context_guard::redact_host_paths(&e.message),
                            Some(json!({
                                "abort_reason": "scope_denied",
                                "error_code": e.code.as_str(),
                            })),
                        )),
                    };
                }
                Ok(verified) => {
                    any_refreshed |= verified.refreshed_from_stale;
                    verified_files.push(verified);
                }
            }
        }

        let all_files_revision_compared = !verified_files.is_empty();
        let revisions_compared = all_files_revision_compared;
        let freshness_verified = all_files_revision_compared;
        let authorization_checked =
            !verified_files.is_empty() && verified_files.iter().all(|v| v.authorization_checked);

        let mut file_revisions_json = serde_json::Map::new();
        for verified in &verified_files {
            let rev_val = serde_json::to_value(&verified.revision).map_err(|e| {
                (
                    -32603,
                    diff_sdk::agent_context_guard::redact_host_paths(&format!(
                        "failed to serialize file revision: {e}"
                    )),
                    None,
                )
            })?;
            file_revisions_json.insert(
                strict_relative_path(&stored.scope_root, &verified.canonical_path)?,
                rev_val,
            );
        }

        if any_refreshed {
            // Re-extract every tracked file so no stale cached body is ever served.
            let mut fresh_candidates = Vec::with_capacity(verified_files.len());
            let mut fresh_revisions = Vec::with_capacity(verified_files.len());
            let mut fresh_coverage_incomplete = false;
            let mut fresh_ooxml_count = 0usize;
            let mut fresh_ooxml_sanitized_count = 0usize;
            let mut fresh_sanitize_not_applicable = 0usize;

            for verified in &verified_files {
                let rel = strict_relative_path(&stored.scope_root, &verified.canonical_path)?;
                let redacted = diff_sdk::agent_context_guard::extract_redacted_agent_text(
                    &rel,
                    &verified.bytes,
                    &diff_sdk::agent_context_guard::AgentRedactionOptions::default(),
                );
                fresh_coverage_incomplete |= redacted.coverage_incomplete;
                if is_ooxml_extension(&rel) || redacted.sanitized_before_redaction {
                    fresh_ooxml_count += 1;
                    if redacted.sanitized_before_redaction {
                        fresh_ooxml_sanitized_count += 1;
                    }
                } else {
                    fresh_sanitize_not_applicable += 1;
                }
                let critical = stored
                    .file_critical
                    .get(&verified.canonical_path)
                    .copied()
                    .unwrap_or(false);
                fresh_candidates.push(make_context_candidate_with_rel(
                    rel,
                    redacted.text,
                    verified.revision.clone(),
                    critical,
                ));
                fresh_revisions.push((verified.canonical_path.clone(), verified.revision.clone()));
            }

            let fresh_sanitized_before_redaction =
                fresh_ooxml_count > 0 && fresh_ooxml_sanitized_count == fresh_ooxml_count;
            stored.candidates = fresh_candidates;
            stored.file_revisions = fresh_revisions;
            stored.coverage_incomplete = fresh_coverage_incomplete;
            stored.sanitized_before_redaction = fresh_sanitized_before_redaction;
            stored.sanitize_not_applicable = fresh_sanitize_not_applicable;

            let result = build_task_context_pack(budget, &stored.seed, &stored.candidates);

            if let Some(next_cursor) = result.continuation.as_ref() {
                stored.budget = budget;
                stored.cursor = next_cursor.clone();
                self.pack_sessions.insert(next_cursor.token.clone(), stored);
            }

            self.last_metrics.returned_fragments = result.fragments.len();
            let mut value = context_pack_result_to_value(&result)?;
            if let Some(map) = value.as_object_mut() {
                map.insert(
                    "freshness_verified".to_string(),
                    Value::Bool(freshness_verified),
                );
                map.insert(
                    "revisions_compared".to_string(),
                    Value::Bool(revisions_compared),
                );
                map.insert(
                    "authorization_checked".to_string(),
                    Value::Bool(authorization_checked),
                );
                map.insert(
                    "sanitized_before_redaction".to_string(),
                    Value::Bool(fresh_sanitized_before_redaction),
                );
                map.insert(
                    "sanitize_not_applicable".to_string(),
                    json!(fresh_sanitize_not_applicable),
                );
                map.insert(
                    "coverage_incomplete".to_string(),
                    Value::Bool(fresh_coverage_incomplete),
                );
                map.insert("refreshed_from_stale".to_string(), Value::Bool(true));
                map.insert("page_reset".to_string(), Value::Bool(true));
                map.insert(
                    "file_revisions".to_string(),
                    Value::Object(file_revisions_json),
                );
            }
            return Ok(value);
        }

        let result = continue_context_pack(
            budget,
            &stored.seed,
            &stored.candidates,
            &stored.cursor,
            &scope,
        );

        if let Some(reason) = result.abort_reason {
            let data = context_pack_result_to_value(&result).ok();
            return Err((-32603, format!("Continuation rejected: {reason:?}"), data));
        }

        let coverage_incomplete = stored.coverage_incomplete;
        let sanitized_before_redaction = stored.sanitized_before_redaction;
        let sanitize_not_applicable = stored.sanitize_not_applicable;

        if let Some(next_cursor) = result.continuation.as_ref() {
            stored.budget = budget;
            stored.cursor = next_cursor.clone();
            stored.revoked = revoked;
            stored.expired = expired;
            self.pack_sessions.insert(next_cursor.token.clone(), stored);
        }

        self.last_metrics.returned_fragments = result.fragments.len();
        let mut value = context_pack_result_to_value(&result)?;
        if let Some(map) = value.as_object_mut() {
            map.insert(
                "freshness_verified".to_string(),
                Value::Bool(freshness_verified),
            );
            map.insert(
                "revisions_compared".to_string(),
                Value::Bool(revisions_compared),
            );
            map.insert(
                "authorization_checked".to_string(),
                Value::Bool(authorization_checked),
            );
            map.insert(
                "sanitized_before_redaction".to_string(),
                Value::Bool(sanitized_before_redaction),
            );
            map.insert(
                "sanitize_not_applicable".to_string(),
                json!(sanitize_not_applicable),
            );
            map.insert(
                "coverage_incomplete".to_string(),
                Value::Bool(coverage_incomplete),
            );
            map.insert("refreshed_from_stale".to_string(), Value::Bool(false));
            map.insert("page_reset".to_string(), Value::Bool(false));
            map.insert(
                "file_revisions".to_string(),
                Value::Object(file_revisions_json),
            );
        }
        Ok(value)
    }

    fn run_search_candidates(&self, params: &Value) -> Result<Value, (i64, String, Option<Value>)> {
        let Some(query) = params
            .get("query")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Err((
                -32602,
                "Invalid params: non-empty `query` string required".to_string(),
                None,
            ));
        };

        let scope_root = self.resolve_scoped_root(params)?;
        let candidate_root_strs =
            extract_string_array(params.get("candidate_roots"), "candidate_roots")?;
        let top_k = params
            .get("top_k")
            .or_else(|| params.get("limit"))
            .and_then(Value::as_u64)
            .map(|n| n as usize)
            .unwrap_or(10);

        let mut seen_paths: BTreeSet<PathBuf> = BTreeSet::new();
        let mut files: Vec<(PathBuf, Vec<u8>)> = Vec::new();
        if candidate_root_strs.is_empty() {
            collect_files_from_entry(&scope_root, &scope_root, &mut seen_paths, &mut files);
        } else {
            for raw in &candidate_root_strs {
                let resolved = self.resolve_within_root(&scope_root, raw)?;
                refuse_if_sensitive_path(&scope_root, &resolved)?;
                collect_files_from_entry(&resolved, &scope_root, &mut seen_paths, &mut files);
            }
        }

        const AUTH_SCOPE: &str = "authorized";
        let mut segment_inputs: Vec<SegmentInput> = Vec::with_capacity(files.len());
        let mut corpus: Vec<CandidateCorpusFile> = Vec::with_capacity(files.len());
        let mut path_by_rel: BTreeMap<String, String> = BTreeMap::new();
        let mut rel_by_canon: BTreeMap<String, String> = BTreeMap::new();
        let mut rev_by_rel: BTreeMap<String, ContentRevision> = BTreeMap::new();

        for (path, bytes) in &files {
            let rel = normalize_relative_path(&scope_root, path);
            let canon_str = path.to_string_lossy().into_owned();
            let revision = ContentRevision::of_bytes(bytes);
            let source_text = String::from_utf8_lossy(bytes).into_owned();
            let byte_ranges = if source_text.is_empty() {
                Vec::new()
            } else {
                vec![(0, source_text.len())]
            };
            let field_name = path.file_stem().map(|s| s.to_string_lossy().into_owned());

            segment_inputs.push(SegmentInput {
                segment_id: rel.clone(),
                scope_id: AUTH_SCOPE.to_string(),
                object_path: rel.clone(),
                revision: revision.clone(),
                parser_version: "mcp-stdio/1".to_string(),
                source_text,
                missing_ranges: Vec::new(),
                byte_ranges,
                line: Some(1),
                column: Some("1".to_string()),
                field_name,
            });
            corpus.push(CandidateCorpusFile {
                path: canon_str.clone(),
                bytes: bytes.clone(),
                revision: Some(revision.clone()),
            });
            path_by_rel.insert(rel.clone(), canon_str.clone());
            rel_by_canon.insert(canon_str, rel.clone());
            rev_by_rel.insert(rel, revision);
        }

        let seg_result = extract_searchable_segments(&[AUTH_SCOPE], &segment_inputs);
        let index = Bm25Index::build(&segment_inputs, IndexConfig::new("mcp-stdio/1", 30));
        let bm25_limit = top_k.max(20).max(1);
        let bm25_outcome = index.search(&[AUTH_SCOPE], query, Some(index.generation()), bm25_limit);

        let mut bm25_scores: BTreeMap<String, f64> = BTreeMap::new();
        let mut bm25_hits_json = Vec::new();
        let mut bm25_total_hits = 0usize;
        if let SearchOutcome::Result(res) = bm25_outcome {
            bm25_total_hits = res.total_hits;
            for hit in res.hits {
                bm25_scores.insert(hit.doc_id.clone(), hit.score);
                bm25_hits_json.push(json!({
                    "relative_path": hit.doc_id,
                    "segment_id": hit.segment_id,
                    "score": hit.score,
                }));
            }
        }

        let root_prefix = normalized_root_prefix(&scope_root);
        let retrieval_outcome = search_candidates(&CandidateSearchQuery {
            entries: vec![CandidateSearchEntry::Question(query.to_string())],
            authorized_roots: vec![root_prefix],
            candidate_pool: corpus,
            top_k: if top_k == 0 {
                0
            } else {
                files.len().max(top_k)
            },
        });

        let mut retrieval_by_rel: BTreeMap<String, diff_sdk::candidate_retrieval::CandidateMatch> =
            BTreeMap::new();
        for m in retrieval_outcome.matches {
            if let Some(rel) = rel_by_canon.get(&m.path) {
                retrieval_by_rel.insert(rel.clone(), m);
            }
        }

        let mut combined_rels: BTreeSet<String> = BTreeSet::new();
        if top_k > 0 {
            combined_rels.extend(bm25_scores.keys().cloned());
            combined_rels.extend(retrieval_by_rel.keys().cloned());
        }

        let mut merged: Vec<(f64, String, Value)> = Vec::new();
        for rel in combined_rels {
            let bm25 = bm25_scores.get(&rel).copied().unwrap_or(0.0);
            let retrieval = retrieval_by_rel.get(&rel);
            let cand_score = retrieval.map(|m| m.score).unwrap_or(0.0);
            let combined_score = bm25 + cand_score;
            let mut explanations: Vec<String> = Vec::new();
            if bm25 > 0.0 {
                explanations.push(format!("bm25_score:{bm25:.4}"));
            }
            if let Some(m) = retrieval {
                for r in &m.reasons {
                    if let Ok(tag) = serde_json::to_value(r) {
                        if let Some(s) = tag.as_str() {
                            explanations.push(s.to_string());
                        }
                    }
                }
            }
            let item = json!({
                "path": path_by_rel.get(&rel).cloned().unwrap_or_else(|| rel.clone()),
                "relative_path": rel,
                "score": combined_score,
                "bm25_score": bm25,
                "candidate_score": cand_score,
                "relation": retrieval.map(|m| &m.relation),
                "reasons": explanations,
                "evidence": retrieval.map(|m| &m.evidence),
                "revision": rev_by_rel.get(&rel),
            });
            merged.push((combined_score, rel, item));
        }

        merged.sort_by(|a, b| {
            b.0.partial_cmp(&a.0)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.1.cmp(&b.1))
        });
        let total_matches = merged.len();
        let truncated = top_k == 0 && (bm25_total_hits > 0 || retrieval_outcome.truncated_by_top_k)
            || total_matches > top_k;
        merged.truncate(top_k);
        let matches: Vec<Value> = merged.into_iter().map(|(_, _, item)| item).collect();

        let mut payload = json!({
            "read_only": true,
            "query": query,
            "allowed_root": scope_root.display().to_string(),
            "segment_count": seg_result.authorized_total_count,
            "bm25_total_hits": bm25_total_hits,
            "bm25_hits": bm25_hits_json,
            "authorized_candidate_count": retrieval_outcome.authorized_candidate_count,
            "out_of_scope_blocked": retrieval_outcome.out_of_scope_blocked,
            "truncated_by_top_k": truncated,
            "matches": matches
        });
        self.sanitize_payload(&mut payload);
        if shrink_legacy_payload_for_budget(
            &mut payload,
            self.max_response_bytes,
            &["matches", "bm25_hits"],
        ) {
            payload["trimmed_by_response_budget"] = json!(true);
        }
        Ok(payload)
    }

    fn run_impact_trace(&self, params: &Value) -> Result<Value, (i64, String, Option<Value>)> {
        let Some(raw_seed) = params
            .get("changed_path")
            .or_else(|| params.get("seed_path"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Err((
                -32602,
                "Invalid params: `changed_path` or `seed_path` string required".to_string(),
                None,
            ));
        };

        let scope_root = self.resolve_scoped_root(params)?;
        let seed_canon = self.resolve_within_root(&scope_root, raw_seed)?;
        if !seed_canon.is_file() {
            return Err((
                -32602,
                "Invalid params: changed_path must point to a readable file".to_string(),
                None,
            ));
        }
        let seed_rel = normalize_relative_path(&scope_root, &seed_canon);
        if is_sensitive_secret_path(Path::new(seed_rel.as_str())) {
            return Err(sensitive_secret_scope_error());
        }
        let seed_bytes = read_file_bounded(&seed_canon, MAX_TOOL_READ_BYTES)
            .map_err(|e| (-32603, format!("Failed to read changed_path: {e}"), None))?;
        let read_authorized = params
            .get("read_authorized")
            .and_then(Value::as_bool)
            .unwrap_or(true);

        let candidate_root_strs =
            extract_string_array(params.get("candidate_roots"), "candidate_roots")?;
        let mut seen_paths: BTreeSet<PathBuf> = BTreeSet::new();
        seen_paths.insert(seed_canon.clone());
        let mut corpus_files: Vec<(PathBuf, Vec<u8>)> = vec![(seed_canon, seed_bytes.clone())];

        if candidate_root_strs.is_empty() {
            collect_files_from_entry(&scope_root, &scope_root, &mut seen_paths, &mut corpus_files);
        } else {
            for raw in &candidate_root_strs {
                let resolved = self.resolve_within_root(&scope_root, raw)?;
                refuse_if_sensitive_path(&scope_root, &resolved)?;
                collect_files_from_entry(
                    &resolved,
                    &scope_root,
                    &mut seen_paths,
                    &mut corpus_files,
                );
            }
        }

        let max_hops = params
            .get("max_hops")
            .and_then(Value::as_u64)
            .map(|n| n as u32)
            .unwrap_or(3);
        let max_fanout = params
            .get("max_fanout")
            .and_then(Value::as_u64)
            .map(|n| n as u32)
            .unwrap_or(8);
        let max_reads = params
            .get("max_reads")
            .and_then(Value::as_u64)
            .map(|n| n as u32)
            .unwrap_or(32);
        let time_budget_ms = params
            .get("time_budget_ms")
            .and_then(Value::as_u64)
            .unwrap_or(2000);

        let seed_text = redact_secret_patterns(&String::from_utf8_lossy(&seed_bytes));
        let before_text = redact_secret_patterns(
            params
                .get("before_text")
                .and_then(Value::as_str)
                .unwrap_or(seed_text.as_str()),
        );
        let after_text = redact_secret_patterns(
            params
                .get("after_text")
                .and_then(Value::as_str)
                .unwrap_or(seed_text.as_str()),
        );

        type SearchFileMeta = (String, String, String, Vec<u8>, BTreeSet<String>);
        let mut objects: BTreeMap<String, ImpactObject> = BTreeMap::new();
        let mut file_meta: Vec<SearchFileMeta> = Vec::new();
        let mut known_rels: BTreeSet<String> = BTreeSet::new();

        for (path, bytes) in &corpus_files {
            let rel = normalize_relative_path(&scope_root, path);
            let is_secret_tree = is_sensitive_secret_path(Path::new(rel.as_str()));
            let is_seed = rel == seed_rel;
            let text = redact_secret_patterns(&String::from_utf8_lossy(bytes));
            let tokens = extract_distinct_identifiers(&text);
            let base = path
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| rel.clone());
            known_rels.insert(rel.clone());
            objects.insert(
                rel.clone(),
                ImpactObject {
                    object_id: rel.clone(),
                    bytes: if read_authorized && !is_secret_tree {
                        Some(bytes.clone())
                    } else {
                        None
                    },
                    before: if is_seed {
                        Some(before_text.clone())
                    } else {
                        None
                    },
                    after: if is_seed {
                        Some(after_text.clone())
                    } else {
                        None
                    },
                    change_span: None,
                    read_authorized: read_authorized && !is_secret_tree,
                },
            );
            file_meta.push((rel, base, text, bytes.clone(), tokens));
        }

        let mut edges: Vec<BridgeEdge> = Vec::new();
        let mut edge_keys: BTreeSet<(String, String)> = BTreeSet::new();
        let mut unknown_gaps: Vec<Value> = Vec::new();

        // Explicit file/basename references form direct bridge edges, while missing or
        // restricted path references become explicit broken/unauthorized targets so the
        // SDK expansion records real unknown gaps rather than guessing.
        for (from_rel, _from_base, from_text, _from_bytes, _from_tokens) in &file_meta {
            for (to_rel, to_base, _to_text, to_bytes, _to_tokens) in &file_meta {
                if from_rel == to_rel {
                    continue;
                }
                if (from_text.contains(to_rel.as_str()) || from_text.contains(to_base.as_str()))
                    && edge_keys.insert((from_rel.clone(), to_rel.clone()))
                {
                    let mut edge =
                        BridgeEdge::new(from_rel.as_str(), to_rel.as_str(), to_base.as_str());
                    edge.target_revision = Some(ContentRevision::of_bytes(to_bytes));
                    edges.push(edge);
                }
            }

            for missing_ref in detect_unresolved_references(from_text, &known_rels) {
                let is_restricted = is_sensitive_secret_path(Path::new(missing_ref.as_str()))
                    || missing_ref.contains("..");
                if !objects.contains_key(&missing_ref) {
                    objects.insert(
                        missing_ref.clone(),
                        ImpactObject {
                            object_id: missing_ref.clone(),
                            bytes: None,
                            before: None,
                            after: None,
                            change_span: None,
                            read_authorized: !is_restricted,
                        },
                    );
                }
                if edge_keys.insert((from_rel.clone(), missing_ref.clone())) {
                    edges.push(BridgeEdge::new(
                        from_rel.as_str(),
                        missing_ref.as_str(),
                        missing_ref.as_str(),
                    ));
                }
                unknown_gaps.push(json!({
                    "source": from_rel,
                    "target": missing_ref,
                    "reason": if is_restricted { "unauthorized_or_out_of_scope_reference" } else { "missing_target" }
                }));
            }
        }

        // Fallback shared-identifier bridges from the changed seed when no explicit
        // filename edge connected a candidate inside allowed_root.
        if let Some((_, _, _, _, seed_tokens)) = file_meta.iter().find(|f| f.0 == seed_rel) {
            for (other_rel, _other_base, _other_text, other_bytes, other_tokens) in &file_meta {
                if other_rel == &seed_rel
                    || edge_keys.contains(&(seed_rel.clone(), other_rel.clone()))
                {
                    continue;
                }
                if let Some(shared) = seed_tokens.intersection(other_tokens).next() {
                    if edge_keys.insert((seed_rel.clone(), other_rel.clone())) {
                        let mut edge =
                            BridgeEdge::new(seed_rel.as_str(), other_rel.as_str(), shared.as_str());
                        edge.target_revision = Some(ContentRevision::of_bytes(other_bytes));
                        edges.push(edge);
                    }
                }
            }
        }

        let request = ImpactReviewRequest {
            schema_version: IMPACT_SCHEMA_VERSION.to_string(),
            seed: seed_rel.clone(),
            objects: objects.clone(),
            edges,
            budget: ImpactBudget::new(max_hops, max_fanout, max_reads, time_budget_ms),
        };

        let candidates: Vec<ImpactCandidate> = objects
            .iter()
            .filter(|(id, _)| id.as_str() != seed_rel)
            .map(|(id, obj)| ImpactCandidate {
                object_id: id.clone(),
                read_authorized: obj.read_authorized,
                expected_revision: obj.bytes.as_deref().map(ContentRevision::of_bytes),
            })
            .collect();

        let report = verify_impact_with_reread(
            &request,
            &candidates,
            ImpactVerifyBudget::new(max_reads, time_budget_ms),
        );

        if report.outcome.stop_reason != ImpactStopReason::Complete {
            unknown_gaps.push(json!({
                "source": seed_rel,
                "target": Value::Null,
                "reason": format!("{:?}", report.outcome.stop_reason)
            }));
        }

        let mut payload = json!({
            "read_only": true,
            "allowed_root": scope_root.display().to_string(),
            "seed": report.seed,
            "schema_version": report.schema_version,
            "paths": report.outcome.paths,
            "nodes": report.outcome.nodes,
            "stop_reason": report.outcome.stop_reason,
            "hits": report.hits,
            "verified_count": report.verified_count,
            "coverage_complete": report.coverage_complete,
            "no_impact_asserted": report.no_impact_asserted,
            "unknown_gaps": unknown_gaps,
        });
        self.sanitize_payload(&mut payload);
        if shrink_legacy_payload_for_budget(
            &mut payload,
            self.max_response_bytes,
            &["hits", "unknown_gaps", "paths", "nodes"],
        ) {
            payload["trimmed_by_response_budget"] = json!(true);
        }
        Ok(payload)
    }

    /// `diffspan_diff`: compare two inputs with automatic format detection
    /// and lean line-anchored Markdown output.
    fn run_diffspan_diff(
        &mut self,
        params: &Value,
    ) -> Result<HighLeverageOutput, (i64, String, Option<Value>)> {
        match params.get("cursor") {
            None | Some(Value::Null) => {}
            Some(Value::String(text)) if text.trim().is_empty() => {
                return Err((
                    -32602,
                    "Invalid params: `cursor` must be a non-empty string".to_string(),
                    None,
                ));
            }
            Some(Value::String(text)) => {
                return self.serve_diff_cursor_page(text.trim(), params);
            }
            Some(_) => {
                return Err((
                    -32602,
                    "Invalid params: `cursor` must be a string".to_string(),
                    None,
                ));
            }
        }
        let page_size = parse_optional_page_size(params)?;
        let json_mode = parse_output_format(params.get("format"))?;
        let left_raw = params.get("left").and_then(Value::as_str).ok_or_else(|| {
            (
                -32602,
                "Invalid params: `left` string required".to_string(),
                Some(json!({"hint": "pass both left and right paths inside allowed_root"})),
            )
        })?;
        let right_raw = params.get("right").and_then(Value::as_str).ok_or_else(|| {
            (
                -32602,
                "Invalid params: `right` string required".to_string(),
                Some(json!({"hint": "pass both left and right paths inside allowed_root"})),
            )
        })?;
        let (left_raw_root, left_canon_root) = self.pick_root_for_input(left_raw);
        let (right_raw_root, right_canon_root) = self.pick_root_for_input(right_raw);
        let left_canon = crate::path_hints::resolve_path_or_suggest(
            left_raw_root,
            left_canon_root,
            left_raw,
            "left",
            is_sensitive_secret_path,
            sensitive_secret_scope_error,
            normalize_relative_path,
        )?;
        let right_canon = crate::path_hints::resolve_path_or_suggest(
            right_raw_root,
            right_canon_root,
            right_raw,
            "right",
            is_sensitive_secret_path,
            sensitive_secret_scope_error,
            normalize_relative_path,
        )?;
        if left_canon.is_dir() != right_canon.is_dir() {
            return Err((
                -32602,
                "Invalid params: left and right must both be files or both be directories"
                    .to_string(),
                Some(
                    json!({"hint": "compare a file with a file, or a directory with a directory"}),
                ),
            ));
        }
        let explicit_mode = match params.get("mode") {
            None | Some(Value::Null) => None,
            Some(value) => Some(
                parse_mode_param(Some(value), CompareMode::Exact)
                    .map_err(|err| add_hint(err, "mode must be quick, exact or semantic"))?,
            ),
        };
        let is_dir = left_canon.is_dir();
        let left_rel = normalize_relative_path(self.owning_canon_root(&left_canon), &left_canon);
        let right_rel = normalize_relative_path(self.owning_canon_root(&right_canon), &right_canon);
        let left_sensitive = is_sensitive_secret_path(Path::new(left_rel.as_str()));
        let right_sensitive = is_sensitive_secret_path(Path::new(right_rel.as_str()));
        if left_sensitive || right_sensitive {
            return Err(sensitive_secret_scope_error());
        }
        let detected = if is_dir {
            "local_directory".to_string()
        } else {
            detect_file_format(&left_canon, &right_canon).to_string()
        };
        let left_str = left_canon.to_string_lossy().into_owned();
        let right_str = right_canon.to_string_lossy().into_owned();
        let sdk_request = if is_dir {
            SdkRequest {
                format: Some("local_directory".to_string()),
                request: CompareRequest::new(
                    "diffspan_diff",
                    "directory",
                    explicit_mode.unwrap_or(CompareMode::Exact),
                    SourceInput::new(&left_str),
                    SourceInput::new(&right_str),
                ),
                input: CompareInput::LocalDirectory {
                    left_root: left_str.clone(),
                    right_root: right_str.clone(),
                    semantic_threshold_bytes: None,
                    quick_skip_on_metadata_match: None,
                },
            }
        } else if detected == "csv" {
            self.build_csv_diff_request(params, &left_canon, &left_str, &right_str)?
        } else {
            let mode = match detected.as_str() {
                "xlsx" | "sqlite" | "parquet" | "image" | "document" | "archive" => {
                    explicit_mode.unwrap_or(CompareMode::Semantic)
                }
                _ => explicit_mode.unwrap_or(CompareMode::Exact),
            };
            SdkRequest {
                format: Some(detected.clone()),
                request: CompareRequest::new(
                    "diffspan_diff",
                    "files",
                    mode,
                    SourceInput::new(&left_str),
                    SourceInput::new(&right_str),
                ),
                input: CompareInput::Files {
                    left_path: left_str.clone(),
                    right_path: right_str.clone(),
                },
            }
        };
        let response = compare(&sdk_request);
        if let CompareOutcome::Error { error } = &response.outcome {
            let hint = actionable_hint_for_error(error.code.as_str());
            return Err((
                -32603,
                format!(
                    "diffspan_diff failed: {} [{}] Hint: {hint}",
                    error.message,
                    error.code.as_str()
                ),
                Some(json!({"code": error.code.as_str(), "hint": hint})),
            ));
        }
        if response.status == ResponseStatus::Failed {
            let first_error = match &response.outcome {
                CompareOutcome::Pair { result } => result.errors.first(),
                _ => None,
            };
            if let Some(first_error) = first_error {
                let hint = actionable_hint_for_error(engine_error_code_str(first_error.code));
                return Err((
                    -32603,
                    format!("diffspan_diff failed: {} Hint: {hint}", first_error.message),
                    Some(json!({"hint": hint})),
                ));
            }
        }
        let mut value = serde_json::to_value(&response).map_err(|error| {
            (
                -32603,
                format!("Failed to serialize comparison response: {error}"),
                None,
            )
        })?;
        self.sanitize_payload(&mut value);
        if is_dir {
            remove_sensitive_directory_entries(&mut value);
        }
        let mut left_bytes: Option<Vec<u8>> = None;
        let mut right_bytes: Option<Vec<u8>> = None;
        let mut scanned_files = 0usize;
        let mut pre_pack_total_bytes = 0usize;
        let mut skipped_files = 0usize;
        if !is_dir {
            match read_file_bounded(&left_canon, MAX_SAMPLE_FILE_BYTES as u64) {
                Ok(bytes) => {
                    pre_pack_total_bytes += bytes.len();
                    scanned_files += 1;
                    left_bytes = Some(bytes);
                }
                Err(_) => skipped_files += 1,
            }
            match read_file_bounded(&right_canon, MAX_SAMPLE_FILE_BYTES as u64) {
                Ok(bytes) => {
                    pre_pack_total_bytes += bytes.len();
                    scanned_files += 1;
                    right_bytes = Some(bytes);
                }
                Err(_) => skipped_files += 1,
            }
        }
        let mut format_coverage: BTreeMap<String, Value> = BTreeMap::new();
        if !is_dir {
            for (path, bytes) in [
                (&left_canon, left_bytes.as_deref()),
                (&right_canon, right_bytes.as_deref()),
            ] {
                if let Some(kind) = known_office_or_archive_format(path, bytes) {
                    format_coverage
                        .entry(kind.to_string())
                        .or_insert_with(|| format_coverage_value(kind));
                }
            }
        }
        if let Some(object) = value.as_object_mut() {
            object.insert("format".to_string(), json!(detected));
            object.insert("left_path".to_string(), json!(left_rel.clone()));
            object.insert("right_path".to_string(), json!(right_rel.clone()));
            if !format_coverage.is_empty() {
                object.insert("format_coverage".to_string(), json!(format_coverage));
            }
        }
        let key_column_sensitive = sdk_request.request.rules.csv.as_ref().is_some_and(|rules| {
            self.sensitive_columns
                .iter()
                .any(|col| col.eq_ignore_ascii_case(&rules.key))
        });
        let (markdown, verdict, rendered_changes) = crate::lean_render::build_diff_markdown(
            &value,
            &left_rel,
            &right_rel,
            left_bytes.as_deref(),
            right_bytes.as_deref(),
            &self.sensitive_columns,
            key_column_sensitive,
            &redact_secret_patterns,
            REDACTED,
        );
        let markdown = redact_secret_patterns(&markdown);
        let coverage_partial = if is_dir {
            let report_state = value["outcome"]["report"]["state"]
                .as_str()
                .unwrap_or("unknown");
            let directory_entries = value["outcome"]["report"]["entries"]
                .as_array()
                .map(Vec::len)
                .unwrap_or(0);
            scanned_files = directory_entries;
            pre_pack_total_bytes = 0;
            skipped_files = 0;
            report_state != "complete"
        } else {
            verdict == "partial"
                || value["status"].as_str() == Some("partial")
                || value["outcome"]["result"]["coverage"]["state"]
                    .as_str()
                    .is_some_and(|c| c != "complete")
                || value["outcome"]["result"]["changes_truncated"]
                    .as_bool()
                    .unwrap_or(false)
                || value["outcome"]["result"]["has_more"]
                    .as_bool()
                    .unwrap_or(false)
                || skipped_files > 0
        };
        self.last_metrics = ToolCallMetrics {
            pre_pack_candidates: scanned_files,
            pre_pack_total_bytes,
            dedup_saved_bytes: 0,
            returned_fragments: rendered_changes,
            body_output_bytes: markdown.len(),
            scanned_files,
            skipped_files,
            coverage_partial,
        };
        if let Some(object) = value.as_object_mut() {
            object.insert("verdict".to_string(), json!(verdict));
        }
        let output = HighLeverageOutput {
            markdown,
            payload: value,
        };
        self.maybe_paginate_diff(
            output,
            is_dir,
            &left_rel,
            &right_rel,
            left_bytes.as_deref(),
            right_bytes.as_deref(),
            page_size,
            json_mode,
            key_column_sensitive,
        )
    }

    fn serve_diff_cursor_page(
        &mut self,
        cursor_token: &str,
        params: &Value,
    ) -> Result<HighLeverageOutput, (i64, String, Option<Value>)> {
        let page_size = parse_optional_page_size(params)?;
        let json_mode = parse_output_format(params.get("format"))?;
        let Some(stored) = self.diff_pages.remove(cursor_token) else {
            return Err((
                -32602,
                format!("Invalid params: unknown or expired cursor `{cursor_token}`"),
                None,
            ));
        };
        self.serve_diff_page(
            stored.template,
            stored.kind,
            stored.remaining,
            stored.remaining_lines,
            stored.total_items,
            stored.served_items,
            stored.header,
            stored.footer,
            page_size,
            json_mode,
            stored.base_metrics,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn maybe_paginate_diff(
        &mut self,
        output: HighLeverageOutput,
        is_dir: bool,
        left_rel: &str,
        right_rel: &str,
        left_bytes: Option<&[u8]>,
        right_bytes: Option<&[u8]>,
        page_size: Option<usize>,
        json_mode: bool,
        key_column_sensitive: bool,
    ) -> Result<HighLeverageOutput, (i64, String, Option<Value>)> {
        let kind = if is_dir {
            DiffPaginationKind::DirectoryEntries
        } else {
            DiffPaginationKind::PairChanges
        };
        let mut items = output
            .payload
            .pointer(kind.array_pointer())
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if items.is_empty() {
            return Ok(output);
        }
        let oversized = estimate_high_leverage_envelope_len(
            &output.payload,
            &output.markdown,
            json_mode,
            &self.last_metrics,
        ) > self.max_response_bytes;
        let needs_split = page_size.is_some_and(|size| items.len() > size);
        if !oversized && !needs_split {
            return Ok(output);
        }
        let workbook_plan = if !json_mode && kind == DiffPaginationKind::PairChanges {
            crate::lean_render::plan_workbook_view(&output.payload, &items)
        } else {
            None
        };
        if let Some(plan) = workbook_plan {
            let mut reordered = Vec::with_capacity(items.len());
            for &index in &plan.stratified_indices {
                if let Some(item) = items.get(index) {
                    reordered.push(item.clone());
                }
            }
            if reordered.len() == items.len() {
                items = reordered;
            }
        }
        let mut template = output.payload.clone();
        if let Some(slot) = template.pointer_mut(kind.array_pointer()) {
            *slot = Value::Array(Vec::new());
        }
        if let Some(object) = template.as_object_mut() {
            for key in ["next_cursor", "has_more", "changes_truncated"] {
                object.remove(key);
            }
        }
        let lines: Vec<String> = match kind {
            DiffPaginationKind::DirectoryEntries => items
                .iter()
                .map(|entry| {
                    let path = directory_entry_rel(entry);
                    format!("- {path}")
                })
                .collect(),
            DiffPaginationKind::PairChanges => items
                .iter()
                .map(|change| {
                    redact_secret_patterns(&crate::lean_render::render_change_line(
                        change,
                        left_rel,
                        right_rel,
                        left_bytes,
                        right_bytes,
                        &self.sensitive_columns,
                        key_column_sensitive,
                        &redact_secret_patterns,
                        REDACTED,
                    ))
                })
                .collect(),
        };
        let markdown_lines: Vec<&str> = output.markdown.lines().collect();
        let mut header_end = 0usize;
        while header_end < markdown_lines.len() {
            let line = markdown_lines[header_end];
            if line.starts_with("== ") || line.starts_with("! sheet ") {
                header_end += 1;
            } else {
                break;
            }
        }
        let header = markdown_lines[..header_end].join("\n");
        let footer = markdown_lines[header_end..]
            .iter()
            .filter(|line| {
                line.starts_with('!')
                    && !line.starts_with("! sheet ")
                    && !line.contains("omitted from lean view")
            })
            .copied()
            .collect::<Vec<_>>()
            .join("\n");
        let total_items = items.len();
        let base_metrics = self.last_metrics.clone();
        self.serve_diff_page(
            template,
            kind,
            items,
            lines,
            total_items,
            0,
            header,
            footer,
            page_size,
            json_mode,
            base_metrics,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn serve_diff_page(
        &mut self,
        template: Value,
        kind: DiffPaginationKind,
        remaining: Vec<Value>,
        remaining_lines: Vec<String>,
        total_items: usize,
        served_items: usize,
        header: String,
        footer: String,
        page_size: Option<usize>,
        json_mode: bool,
        base_metrics: ToolCallMetrics,
    ) -> Result<HighLeverageOutput, (i64, String, Option<Value>)> {
        let remaining_len = remaining.len();
        let max_k = page_size.map_or(remaining_len, |size| size.min(remaining_len));
        let prospective_token = format!("diffpage-{:08}", self.next_diff_cursor_seq);
        let estimate_metrics = ToolCallMetrics {
            returned_fragments: total_items,
            ..base_metrics.clone()
        };
        let max_response_bytes = self.max_response_bytes;
        let best = {
            let fits = |count: usize| -> bool {
                let has_more = count < remaining_len;
                let next_cursor = has_more.then_some(prospective_token.as_str());
                let candidate = build_diff_page_candidate(
                    &template,
                    kind,
                    &remaining[..count],
                    &remaining_lines[..count],
                    &header,
                    &footer,
                    has_more,
                    next_cursor,
                );
                estimate_high_leverage_envelope_len(
                    &candidate.payload,
                    &candidate.markdown,
                    json_mode,
                    &estimate_metrics,
                ) <= max_response_bytes
            };
            if max_k > 0 && fits(max_k) {
                max_k
            } else if max_k > 1 {
                let mut lo = 0usize;
                let mut hi = max_k - 1;
                while lo < hi {
                    let mid = lo + (hi - lo).div_ceil(2);
                    if fits(mid) {
                        lo = mid;
                    } else {
                        hi = mid - 1;
                    }
                }
                if fits(lo) {
                    lo
                } else {
                    0
                }
            } else {
                0
            }
        };
        if best == 0 {
            return Err((
                -32603,
                format!(
                    "Response exceeds maximum size: unable to fit any diff item within max_response_bytes {}",
                    self.max_response_bytes
                ),
                None,
            ));
        }
        let has_more = best < remaining_len;
        let next_cursor = if has_more {
            Some(self.store_diff_page(
                template.clone(),
                kind,
                remaining[best..].to_vec(),
                remaining_lines[best..].to_vec(),
                total_items,
                served_items.saturating_add(best),
                header.clone(),
                footer.clone(),
                base_metrics.clone(),
            ))
        } else {
            None
        };
        let output = build_diff_page_candidate(
            &template,
            kind,
            &remaining[..best],
            &remaining_lines[..best],
            &header,
            &footer,
            has_more,
            next_cursor.as_deref(),
        );
        self.last_metrics = base_metrics;
        self.last_metrics.returned_fragments = best;
        self.last_metrics.body_output_bytes = output.markdown.len();
        Ok(output)
    }

    #[allow(clippy::too_many_arguments)]
    fn store_diff_page(
        &mut self,
        template: Value,
        kind: DiffPaginationKind,
        remaining: Vec<Value>,
        remaining_lines: Vec<String>,
        total_items: usize,
        served_items: usize,
        header: String,
        footer: String,
        base_metrics: ToolCallMetrics,
    ) -> String {
        if self.diff_pages.len() >= MAX_DIFF_PAGES {
            if let Some(oldest_key) = self.diff_pages.keys().next().cloned() {
                self.diff_pages.remove(&oldest_key);
            }
        }
        let token = format!("diffpage-{:08}", self.next_diff_cursor_seq);
        self.next_diff_cursor_seq = self.next_diff_cursor_seq.saturating_add(1);
        self.diff_pages.insert(
            token.clone(),
            StoredDiffPage {
                template,
                kind,
                remaining,
                remaining_lines,
                total_items,
                served_items,
                header,
                footer,
                base_metrics,
            },
        );
        token
    }

    /// Trim `diffspan_drafts` payload arrays and re-render Markdown until the
    /// estimated MCP envelope fits within `max_response_bytes`.
    fn shrink_drafts_for_budget(
        &mut self,
        payload: &mut Value,
        markdown: &mut String,
        json_mode: bool,
    ) {
        let header = markdown.lines().next().unwrap_or_default().to_string();
        let pointers = [
            "/unique_units",
            "/blocked",
            "/blocked_pairs",
            "/group_report/drafts",
            "/group_report/content_groups",
            "/group_report/normalized_groups",
            "/drafts",
            "/content_groups",
            "/normalized_groups",
            "/removal_report/assessments",
            "/removal_report/unique_units",
            "/assessments",
        ];
        loop {
            let envelope_len = estimate_high_leverage_envelope_len(
                payload,
                markdown.as_str(),
                json_mode,
                &self.last_metrics,
            );
            if envelope_len <= self.max_response_bytes {
                break;
            }
            let excess = envelope_len - self.max_response_bytes;
            let popped = pointers
                .iter()
                .any(|pointer| trim_array_batch(payload, pointer, excess));
            if !popped {
                break;
            }
            if let Some(object) = payload.as_object_mut() {
                object.insert("trimmed_by_response_budget".to_string(), json!(true));
            }
            *markdown = render_drafts_markdown_from_payload(&header, payload, true);
        }
    }

    /// Build the semantic CSV request with key/column inference and optional
    /// tolerance.
    fn build_csv_diff_request(
        &self,
        params: &Value,
        left_canon: &Path,
        left_str: &str,
        right_str: &str,
    ) -> Result<SdkRequest, (i64, String, Option<Value>)> {
        let header_line = read_csv_header_bounded(left_canon).map_err(|error| {
            add_hint(
                (
                    -32603,
                    format!("diffspan_diff failed to read left CSV: {error}"),
                    None,
                ),
                "check the CSV path exists and is readable",
            )
        })?;
        let header = parse_csv_header(header_line.as_bytes());
        if header.is_empty() {
            return Err((
                -32602,
                "Invalid params: CSV input has no header row".to_string(),
                Some(
                    json!({"hint": "provide a non-empty CSV file and name the key column with `key`"}),
                ),
            ));
        }
        let key = params
            .get("key")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| header[0].clone());
        let column = params
            .get("column")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
            .or_else(|| {
                header
                    .iter()
                    .find(|candidate| !candidate.eq_ignore_ascii_case(&key))
                    .cloned()
            })
            .unwrap_or_else(|| key.clone());
        let tolerance = match params.get("tolerance") {
            None | Some(Value::Null) => None,
            Some(Value::String(text)) if text.trim().is_empty() => None,
            Some(Value::String(text)) => Some(text.trim().to_string()),
            Some(_) => {
                return Err((
                    -32602,
                    "Invalid params: `tolerance` must be a decimal string".to_string(),
                    Some(json!({"hint": "pass tolerance as a string such as \"0.05\""})),
                ))
            }
        };
        let value_type = if tolerance.is_some() {
            CsvColumnType::Decimal
        } else {
            CsvColumnType::Text
        };
        let csv_rules = CsvRules {
            key,
            key_type: CsvKeyType::Text,
            order: CsvRowOrder::Unordered,
            column,
            value_type,
            absolute_tolerance: tolerance,
            duplicate_keys: DuplicateKeyPolicy::Ambiguous,
            delimiter: None,
        };
        let mut request = CompareRequest::new(
            "diffspan_diff",
            "csv",
            CompareMode::Semantic,
            SourceInput::new(left_str),
            SourceInput::new(right_str),
        );
        request.profile = ProfileRef {
            id: "mcp-csv".to_string(),
            rule_revision: "1".to_string(),
        };
        request.rules = RuleSpec {
            text: TextRules::default(),
            csv: Some(csv_rules),
            ..RuleSpec::default()
        };
        Ok(SdkRequest {
            format: Some("csv".to_string()),
            request,
            input: CompareInput::Files {
                left_path: left_str.to_string(),
                right_path: right_str.to_string(),
            },
        })
    }

    /// `diffspan_investigate`: bounded file scan returning lean line-anchored
    /// excerpts under a sampling cap.
    fn run_diffspan_investigate(
        &mut self,
        params: &Value,
    ) -> Result<HighLeverageOutput, (i64, String, Option<Value>)> {
        let query_raw = params
            .get("change_or_query")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                (
                    -32602,
                    "Invalid params: non-empty `change_or_query` string required".to_string(),
                    Some(json!({"hint": "pass a search phrase or change description"})),
                )
            })?;
        let budget_bytes = match params.get("budget_bytes") {
            None | Some(Value::Null) => 4096usize,
            Some(value) => value.as_u64().map(|n| n as usize).ok_or_else(|| {
                (
                    -32602,
                    "Invalid params: `budget_bytes` must be a non-negative integer".to_string(),
                    Some(json!({"hint": "pass budget_bytes as a positive integer"})),
                )
            })?,
        }
        .min(self.max_response_bytes);
        let query_lower = query_raw.to_lowercase();
        let tokens = query_tokens(&query_lower);
        let entries = collect_investigation_entries(&self.canon_allowed_root);
        let mut searched = 0usize;
        let mut skipped = 0usize;
        let mut coverage_partial = false;
        let mut pre_candidates = 0usize;
        let mut pre_total = 0usize;
        let mut dedup_saved = 0usize;
        let mut unique_entries: Vec<(PathBuf, Vec<u8>, usize)> = Vec::new();
        let mut hash_first: BTreeMap<u64, usize> = BTreeMap::new();
        for path in entries {
            let Ok(meta) = fs::symlink_metadata(&path) else {
                skipped += 1;
                coverage_partial = true;
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            if meta.len() > MAX_SAMPLE_FILE_BYTES as u64 {
                skipped += 1;
                coverage_partial = true;
                continue;
            }
            if searched >= MAX_SAMPLE_FILES {
                skipped += 1;
                coverage_partial = true;
                continue;
            }
            let verified =
                match diff_sdk::agent_context_guard::verify_live_file_authorization_and_freshness_under_root(
                    &path,
                    Some(&self.canon_allowed_root),
                    &diff_sdk::agent_context_guard::LiveFileGuardOptions {
                        state_dir: self.state_dir.as_deref(),
                        expected_revision: None,
                        stale_policy: diff_sdk::agent_context_guard::StaleRevisionPolicy::Reject,
                        require_registered: false,
                        max_bytes: MAX_SAMPLE_FILE_BYTES as u64,
                    },
                ) {
                    Ok(verified) => verified,
                    Err(e) => {
                        if matches!(
                        e.code,
                        diff_sdk::agent_context_guard::AgentGuardErrorCode::ProjectRemoved
                            | diff_sdk::agent_context_guard::AgentGuardErrorCode::ProjectPaused
                            | diff_sdk::agent_context_guard::AgentGuardErrorCode::ProjectArchived
                            | diff_sdk::agent_context_guard::AgentGuardErrorCode::AuthorizationDenied
                            | diff_sdk::agent_context_guard::AgentGuardErrorCode::FeatureUnavailable
                    ) {
                        return Err((
                            -32603,
                            e.message,
                            Some(json!({"error_code": e.code.as_str()})),
                        ));
                    }
                        skipped += 1;
                        coverage_partial = true;
                        continue;
                    }
                };
            let bytes = verified.bytes;
            searched += 1;
            pre_candidates += 1;
            pre_total += bytes.len();
            let digest = fnv1a64(&bytes);
            if let Some(&index) = hash_first.get(&digest) {
                if unique_entries[index].1 == bytes {
                    unique_entries[index].2 = unique_entries[index].2.saturating_add(1);
                    dedup_saved += bytes.len();
                    continue;
                }
            }
            let index = unique_entries.len();
            hash_first.entry(digest).or_insert(index);
            unique_entries.push((path, bytes, 1));
        }
        let mut parsed_files = 0usize;
        let mut partially_covered_files = 0usize;
        let mut unsupported_files = 0usize;
        let mut format_coverage: BTreeMap<String, Value> = BTreeMap::new();
        let mut hits: Vec<InvestigationHit> = Vec::new();
        for (path, bytes, copy_count) in &unique_entries {
            let fmt_kind = known_office_or_archive_format(path, Some(bytes));
            if let Some(kind) = fmt_kind {
                format_coverage
                    .entry(kind.to_string())
                    .or_insert_with(|| format_coverage_value(kind));
                coverage_partial = true;
            }
            let rel = strict_relative_path(&self.canon_allowed_root, path)?;
            let redacted = diff_sdk::agent_context_guard::extract_redacted_agent_text(
                &rel,
                bytes,
                &diff_sdk::agent_context_guard::AgentRedactionOptions::default(),
            );
            if redacted.coverage_incomplete {
                coverage_partial = true;
            }
            if redacted.coverage_incomplete && redacted.text.is_empty() {
                unsupported_files = unsupported_files.saturating_add(*copy_count);
                continue;
            }
            if redacted.coverage_incomplete {
                partially_covered_files = partially_covered_files.saturating_add(*copy_count);
            } else {
                parsed_files = parsed_files.saturating_add(*copy_count);
            }
            let is_csv = !redacted.sanitized_before_redaction
                && path
                    .extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("csv"));
            let raw_text = redacted.text;
            let mut push_hit = |line_number: usize, line_ref: &str| {
                let lower = line_ref.to_lowercase();
                let full_match = lower.contains(&query_lower);
                let token_hits = tokens
                    .iter()
                    .filter(|token| lower.contains(token.as_str()))
                    .count();
                if !full_match && token_hits == 0 {
                    return;
                }
                let score = if full_match {
                    tokens.len().max(1) * 2 + token_hits
                } else {
                    token_hits
                };
                hits.push(InvestigationHit {
                    rel_path: rel.clone(),
                    line: line_number,
                    excerpt: crate::lean_render::sanitize_excerpt_around_match(
                        line_ref,
                        &query_lower,
                        &tokens,
                        160,
                        &redact_secret_patterns,
                    ),
                    score,
                });
            };
            if is_csv && !self.sensitive_columns.is_empty() {
                let masked_lines = mask_csv_lines(&raw_text, &self.sensitive_columns);
                for (record_index, line_ref) in masked_lines.iter().enumerate() {
                    push_hit(record_index + 1, line_ref);
                }
            } else {
                for (line_index, line) in raw_text.lines().enumerate() {
                    push_hit(line_index + 1, line);
                }
            }
        }
        hits.sort_by(|a, b| {
            b.score
                .cmp(&a.score)
                .then_with(|| a.rel_path.cmp(&b.rel_path))
                .then_with(|| a.line.cmp(&b.line))
        });
        let total_hits = hits.len();
        let distinct_hit_files: BTreeSet<String> =
            hits.iter().map(|hit| hit.rel_path.clone()).collect();
        let matched_files = distinct_hit_files.len();
        // Only report verified missed edits when backed by actual before/after change-index evidence.
        let verified_missed_edits = 0usize;
        let mut returned: Vec<InvestigationHit> = Vec::new();
        let mut used = 0usize;
        let mut truncated_by_budget = false;
        for hit in hits {
            let cost = hit.rel_path.len() + hit.excerpt.len() + 16;
            if used.saturating_add(cost) > budget_bytes {
                truncated_by_budget = true;
                break;
            }
            used = used.saturating_add(cost);
            returned.push(hit);
        }
        let mut markdown = format!(
            "== diffspan_investigate: {} hits across {} files, {} parsed, {} skipped, {} unsupported, {} verified missed edits ==\n",
            total_hits, matched_files, parsed_files, skipped, unsupported_files, verified_missed_edits
        );
        for hit in &returned {
            markdown.push_str(&format!("{}:{}: {}\n", hit.rel_path, hit.line, hit.excerpt));
        }
        if truncated_by_budget {
            markdown.push_str(&format!(
                "! output trimmed to budget_bytes={budget_bytes}\n"
            ));
        }
        if unsupported_files > 0 {
            markdown.push_str(&format!(
                "! coverage partial: {unsupported_files} unsupported/binary files were not parsed as text\n"
            ));
        }
        if partially_covered_files > 0 {
            markdown.push_str(&format!(
                "! coverage partial: {partially_covered_files} files had incomplete sanitization coverage\n"
            ));
        }
        if !format_coverage.is_empty() {
            markdown.push_str(&format_coverage_notes_lines(&format_coverage));
        }
        if skipped > 0 {
            markdown.push_str(&format!(
                "! coverage partial: skipped {skipped} files ({MAX_SAMPLE_FILES} file / {} KiB sampling cap)\n",
                MAX_SAMPLE_FILE_BYTES / 1024
            ));
        }
        let markdown = markdown.trim_end().to_string();
        self.last_metrics = ToolCallMetrics {
            pre_pack_candidates: pre_candidates,
            pre_pack_total_bytes: pre_total,
            dedup_saved_bytes: dedup_saved,
            returned_fragments: returned.len(),
            body_output_bytes: markdown.len(),
            scanned_files: parsed_files,
            skipped_files: skipped,
            coverage_partial,
        };
        let hits_json: Vec<Value> = returned
            .iter()
            .map(|hit| {
                json!({
                    "rel_path": hit.rel_path,
                    "line": hit.line,
                    "excerpt": hit.excerpt,
                })
            })
            .collect();
        let payload = json!({
            "read_only": true,
            "searched_files": searched,
            "parsed_files": parsed_files,
            "matched_files": matched_files,
            "total_hits": total_hits,
            "returned_hits": returned.len(),
            "skipped_files": skipped,
            "unsupported_files": unsupported_files,
            "partially_covered_files": partially_covered_files,
            "partial_coverage": coverage_partial,
            "verified_missed_edits": verified_missed_edits,
            "missed_edits": verified_missed_edits,
            "missed_edits_basis": "unverified_no_change_index",
            "format_coverage": format_coverage,
            "budget_bytes": budget_bytes,
            "truncated_by_budget": truncated_by_budget,
            "hits": hits_json,
            "scan_caps": {
                "max_sample_files": MAX_SAMPLE_FILES,
                "max_sample_file_bytes": MAX_SAMPLE_FILE_BYTES,
            },
        });
        Ok(HighLeverageOutput { markdown, payload })
    }

    /// `diffspan_drafts`: one-round grouping and removal-safety assessment
    /// for a set of draft files inside `allowed_root`.
    fn run_diffspan_drafts(
        &mut self,
        params: &Value,
    ) -> Result<HighLeverageOutput, (i64, String, Option<Value>)> {
        let paths_value = params.get("paths").ok_or_else(|| {
            (
                -32602,
                "Invalid params: `paths` array of draft paths required".to_string(),
                Some(json!({"hint": "pass paths as an array of files inside allowed_root"})),
            )
        })?;
        let raw_paths = extract_string_array(Some(paths_value), "paths")
            .map_err(|err| add_hint(err, "pass paths as an array of strings"))?;
        if raw_paths.is_empty() {
            return Err((
                -32602,
                "Invalid params: at least one draft path is required".to_string(),
                Some(json!({"hint": "pass one or more draft file paths inside allowed_root"})),
            ));
        }
        let mut members: Vec<GroupMember> = Vec::new();
        let mut member_office_meta: Vec<(
            PathBuf,
            Vec<u8>,
            String,
            diff_sdk::ai_draft_groups::OfficeStructuralCoverageFlags,
        )> = Vec::new();
        let mut seen_paths: BTreeSet<PathBuf> = BTreeSet::new();
        let mut skipped_files = 0usize;
        let mut scanned_files = 0usize;
        let mut unsupported_files = 0usize;
        let mut format_coverage: BTreeMap<String, Value> = BTreeMap::new();
        let mut pre_total_bytes = 0usize;
        let mut coverage_partial = false;
        for raw in &raw_paths {
            let (raw_root, canon_root) = self.pick_root_for_input(raw);
            let resolved = crate::path_hints::resolve_path_or_suggest(
                raw_root,
                canon_root,
                raw,
                "draft",
                is_sensitive_secret_path,
                sensitive_secret_scope_error,
                normalize_relative_path,
            )?;
            let owning_root = self.owning_canon_root(&resolved).to_path_buf();
            let is_explicit_file = !resolved.is_dir();
            let expanded: Vec<PathBuf> = if resolved.is_dir() {
                let remaining_slots = MAX_SAMPLE_FILES.saturating_sub(scanned_files);
                let expansion = crate::path_hints::collect_draft_files_bounded(
                    &resolved,
                    &owning_root,
                    MAX_SAMPLE_FILES,
                    remaining_slots,
                    is_sensitive_secret_path,
                    normalize_relative_path,
                );
                skipped_files = skipped_files.saturating_add(expansion.skipped_files);
                if expansion.coverage_partial {
                    coverage_partial = true;
                }
                expansion.files
            } else {
                if !resolved.is_file() {
                    return Err((
                        -32602,
                        format!("Invalid params: draft path `{raw}` is not a file"),
                        Some(json!({
                            "hint": "pass existing draft file or directory paths inside allowed_root"
                        })),
                    ));
                }
                vec![resolved]
            };
            for resolved in expanded {
                if !seen_paths.insert(resolved.clone()) {
                    continue;
                }
                let rel = strict_relative_path(&owning_root, &resolved)?;
                if is_sensitive_secret_path(Path::new(rel.as_str())) {
                    skipped_files += 1;
                    coverage_partial = true;
                    continue;
                }
                if scanned_files >= MAX_SAMPLE_FILES {
                    skipped_files += 1;
                    coverage_partial = true;
                    continue;
                }
                let meta = fs::symlink_metadata(&resolved).map_err(|error| {
                    (
                        -32603,
                        format!("Failed to inspect draft `{raw}`: {error}"),
                        None,
                    )
                })?;
                if meta.file_type().is_symlink() || crate::path_hints::is_cloud_placeholder(&meta) {
                    if is_explicit_file {
                        return Err(add_hint(
                            (
                                -32603,
                                format!(
                                    "scope denied: draft `{rel}` is a symlink or cloud placeholder"
                                ),
                                Some(json!({
                                    "error_code": diff_sdk::agent_context_guard::AgentGuardErrorCode::SymlinkOrNonRegular.as_str()
                                })),
                            ),
                            actionable_hint_for_error(
                                diff_sdk::agent_context_guard::AgentGuardErrorCode::SymlinkOrNonRegular.as_str(),
                            ),
                        ));
                    }
                    skipped_files += 1;
                    coverage_partial = true;
                    continue;
                }
                if meta.len() > MAX_SAMPLE_FILE_BYTES as u64 {
                    if is_explicit_file {
                        return Err(add_hint(
                            (
                                -32603,
                                format!(
                                    "invalid params: draft `{rel}` exceeds the {} KiB file limit",
                                    MAX_SAMPLE_FILE_BYTES / 1024
                                ),
                                Some(json!({
                                    "error_code": diff_sdk::agent_context_guard::AgentGuardErrorCode::IoError.as_str()
                                })),
                            ),
                            actionable_hint_for_error(
                                diff_sdk::agent_context_guard::AgentGuardErrorCode::IoError
                                    .as_str(),
                            ),
                        ));
                    }
                    skipped_files += 1;
                    coverage_partial = true;
                    continue;
                }
                let verified = match diff_sdk::agent_context_guard::verify_live_file_authorization_and_freshness_under_root(
                    &resolved,
                    Some(&owning_root),
                    &diff_sdk::agent_context_guard::LiveFileGuardOptions {
                        state_dir: self.state_dir.as_deref(),
                        expected_revision: None,
                        stale_policy: diff_sdk::agent_context_guard::StaleRevisionPolicy::Reject,
                        require_registered: false,
                        max_bytes: MAX_SAMPLE_FILE_BYTES as u64,
                    },
                ) {
                    Ok(verified) => verified,
                    Err(e) => {
                        if is_explicit_file {
                            return Err(add_hint(
                                (
                                    -32603,
                                    diff_sdk::agent_context_guard::redact_host_paths(&e.message),
                                    Some(json!({"error_code": e.code.as_str()})),
                                ),
                                actionable_hint_for_error(e.code.as_str()),
                            ));
                        }
                        if matches!(
                            e.code,
                            diff_sdk::agent_context_guard::AgentGuardErrorCode::ProjectRemoved
                                | diff_sdk::agent_context_guard::AgentGuardErrorCode::ProjectPaused
                                | diff_sdk::agent_context_guard::AgentGuardErrorCode::ProjectArchived
                                | diff_sdk::agent_context_guard::AgentGuardErrorCode::AuthorizationDenied
                                | diff_sdk::agent_context_guard::AgentGuardErrorCode::FeatureUnavailable
                        ) {
                            return Err(add_hint(
                                (
                                    -32603,
                                    diff_sdk::agent_context_guard::redact_host_paths(&e.message),
                                    Some(json!({"error_code": e.code.as_str()})),
                                ),
                                actionable_hint_for_error(e.code.as_str()),
                            ));
                        }
                        skipped_files += 1;
                        coverage_partial = true;
                        continue;
                    }
                };
                let bytes = verified.bytes;
                let raw_key = diff_sdk::ai_draft_groups::content_key(&bytes);
                let structural_flags =
                    diff_sdk::ai_draft_groups::inspect_office_structural_coverage(
                        &resolved, &bytes,
                    );
                let raw_office_bytes = if structural_flags.doc_kind != "none" {
                    bytes.clone()
                } else {
                    Vec::new()
                };
                let resolved_for_meta = resolved.clone();
                let fmt_kind = known_office_or_archive_format(&resolved, Some(&bytes));
                if let Some(kind) = fmt_kind {
                    format_coverage
                        .entry(kind.to_string())
                        .or_insert_with(|| format_coverage_value(kind));
                    coverage_partial = true;
                }
                let redacted = diff_sdk::agent_context_guard::extract_redacted_agent_text(
                    &rel,
                    &bytes,
                    &diff_sdk::agent_context_guard::AgentRedactionOptions::default(),
                );
                if redacted.coverage_incomplete {
                    coverage_partial = true;
                }
                let (draft_bytes, dialect) =
                    if redacted.coverage_incomplete && redacted.text.is_empty() {
                        unsupported_files += 1;
                        skipped_files += 1;
                        coverage_partial = true;
                        continue;
                    } else {
                        scanned_files += 1;
                        pre_total_bytes += bytes.len();
                        let is_csv = !redacted.sanitized_before_redaction
                            && resolved
                                .extension()
                                .and_then(|ext| ext.to_str())
                                .is_some_and(|ext| ext.eq_ignore_ascii_case("csv"));
                        (
                            redacted.text.into_bytes(),
                            if is_csv {
                                ContentDialect::Csv
                            } else {
                                ContentDialect::Text
                            },
                        )
                    };
                members.push(GroupMember::new(
                    DraftVariant::new(rel, draft_bytes),
                    dialect,
                ));
                member_office_meta.push((
                    resolved_for_meta,
                    raw_office_bytes,
                    raw_key,
                    structural_flags,
                ));
            }
        }
        if members.is_empty() {
            let msg = if unsupported_files > 0 {
                format!(
                    "Invalid params: no readable text/extractable draft files were supplied ({unsupported_files} unsupported/archive/binary files skipped)"
                )
            } else {
                "Invalid params: no readable draft files were supplied".to_string()
            };
            return Err((
                -32602,
                msg,
                Some(json!({"hint": "pass existing draft files inside allowed_root"})),
            ));
        }
        let rules = NormalizationRules::typography_defaults();
        let baseline_index = 0usize;
        let group_report = group_drafts(&members, baseline_index, &rules);
        let mut removal_report = assess_removals(&members, baseline_index, &rules);
        for assessment in &mut removal_report.assessments {
            let removed_indices = assessment.removed_indices.clone();
            let surviving_indices: Vec<usize> = (0..members.len())
                .filter(|i| !removed_indices.contains(i))
                .collect();
            for &idx in &removed_indices {
                let Some((cand_path, cand_raw, cand_key, cand_flags)) = member_office_meta.get(idx)
                else {
                    continue;
                };
                if cand_flags.doc_kind == "none" {
                    continue;
                }
                if surviving_indices
                    .iter()
                    .any(|&s_idx| member_office_meta[s_idx].2 == *cand_key)
                {
                    continue;
                }
                let covered_by_survivor = !cand_flags.requires_manual_review()
                    && surviving_indices.iter().any(|&s_idx| {
                        member_office_meta[s_idx].3.doc_kind != "none"
                            && diff_sdk::ai_draft_groups::verify_step2_delete_coverage(
                                &member_office_meta[s_idx].0,
                                &member_office_meta[s_idx].1,
                                cand_path,
                                cand_raw,
                                &rules,
                            )
                            .auto_delete_allowed
                    });
                if covered_by_survivor {
                    continue;
                }
                let detail = if !cand_flags.review_reasons.is_empty() {
                    format!(
                        "office_structural_coverage_gap: {} [{}]",
                        cand_flags.doc_kind,
                        cand_flags.review_reasons.join(", ")
                    )
                } else {
                    format!(
                        "office_structural_coverage_gap: non_identical_{}_requires_review",
                        cand_flags.doc_kind
                    )
                };
                let gap = diff_sdk::ai_draft_groups::CoverageGap {
                    draft_name: members
                        .get(idx)
                        .map(|member| member.draft.name.clone())
                        .unwrap_or_default(),
                    draft_index: idx,
                    kind: diff_sdk::ai_draft_groups::CoverageGapKind::PartialCoverage,
                    detail: detail.clone(),
                };
                if !removal_report
                    .coverage_gaps
                    .iter()
                    .any(|g| g.draft_index == gap.draft_index && g.detail == gap.detail)
                {
                    removal_report.coverage_gaps.push(gap.clone());
                }
                if !assessment
                    .coverage_gaps
                    .iter()
                    .any(|g| g.draft_index == gap.draft_index && g.detail == gap.detail)
                {
                    assessment.coverage_gaps.push(gap.clone());
                }
                coverage_partial = true;
                if matches!(
                    assessment.decision,
                    diff_sdk::ai_draft_groups::RemovalDecision::Allowed
                ) {
                    assessment.decision = diff_sdk::ai_draft_groups::RemovalDecision::Blocked(
                        diff_sdk::ai_draft_groups::RemovalBlockReason {
                            member_index: removed_indices.first().copied().unwrap_or(idx),
                            member_name: assessment
                                .removed_names
                                .first()
                                .cloned()
                                .unwrap_or_default(),
                            second_index: removed_indices.get(1).copied(),
                            second_name: assessment.removed_names.get(1).cloned(),
                            unique_content_loss: false,
                            unreadable_or_truncated: true,
                            lost_units: Vec::new(),
                            coverage_gaps: assessment.coverage_gaps.clone(),
                            substantive_rewrite_or_order_loss: false,
                            block_reasons: vec!["office_structural_coverage_gap".to_string()],
                        },
                    );
                } else if let diff_sdk::ai_draft_groups::RemovalDecision::Blocked(reason) =
                    &mut assessment.decision
                {
                    reason.unreadable_or_truncated = true;
                    if !reason
                        .coverage_gaps
                        .iter()
                        .any(|g| g.draft_index == gap.draft_index && g.detail == gap.detail)
                    {
                        reason.coverage_gaps.push(gap.clone());
                    }
                    if !reason
                        .block_reasons
                        .iter()
                        .any(|r| r == "office_structural_coverage_gap")
                    {
                        reason
                            .block_reasons
                            .push("office_structural_coverage_gap".to_string());
                    }
                }
            }
        }
        let mut seen_content: BTreeMap<String, ()> = BTreeMap::new();
        let mut dedup_saved_bytes = 0usize;
        for member in &members {
            let key = diff_sdk::ai_draft_groups::content_key(&member.draft.bytes);
            if seen_content.insert(key, ()).is_some() {
                dedup_saved_bytes += member.draft.bytes.len();
            }
        }
        let mut unit_locations: Vec<Value> = Vec::new();
        for unit in &removal_report.unique_units {
            let position = unique_unit_position(unit);
            let line = unit.line.unwrap_or(0);
            let excerpt =
                sanitize_excerpt(&masked_unit_content(unit, &self.sensitive_columns), 120);
            unit_locations.push(json!({
                "draft_name": unit.draft_name,
                "rel_path": unit.draft_name,
                "line": unit.line,
                "location": format!("{}:{}", unit.draft_name, line),
                "position": position,
                "kind": unit.kind.as_str(),
                "excerpt": excerpt,
            }));
        }
        let blocked_assessments: Vec<&diff_sdk::ai_draft_groups::RemovalAssessment> =
            removal_report
                .assessments
                .iter()
                .filter(|assessment| !assessment.pair && !assessment.decision.is_allowed())
                .collect();
        let single_blocked_indices: BTreeSet<usize> = blocked_assessments
            .iter()
            .flat_map(|assessment| assessment.removed_indices.iter().copied())
            .collect();
        let pair_blocked_assessments: Vec<&diff_sdk::ai_draft_groups::RemovalAssessment> =
            removal_report
                .assessments
                .iter()
                .filter(|assessment| assessment.pair && !assessment.decision.is_allowed())
                .collect();
        let pair_only_blocked_count = pair_blocked_assessments
            .iter()
            .filter(|assessment| {
                assessment
                    .removed_indices
                    .iter()
                    .all(|idx| !single_blocked_indices.contains(idx))
            })
            .count();
        let blocked_count = blocked_assessments.len() + pair_only_blocked_count;
        let mut markdown = format!(
            "== diffspan_drafts: {} drafts, {} blocked from removal ==\n",
            members.len(),
            blocked_count
        );
        markdown.push_str(&format!(
            "- content groups: {}, normalized groups: {}\n",
            group_report.content_groups.len(),
            group_report.normalized_groups.len()
        ));
        if unit_locations.is_empty() {
            markdown.push_str("unique content: none\n");
        } else {
            markdown.push_str("unique content:\n");
            for item in &unit_locations {
                markdown.push_str(&format!(
                    "- {}:{} [{}/{}] {}\n",
                    item["rel_path"].as_str().unwrap_or(""),
                    item["line"].as_u64().unwrap_or(0),
                    item["position"].as_str().unwrap_or(""),
                    item["kind"].as_str().unwrap_or(""),
                    item["excerpt"].as_str().unwrap_or("")
                ));
            }
        }
        let mut blocked_json = Vec::new();
        if !blocked_assessments.is_empty() {
            markdown.push_str("blocked removals:\n");
        }
        for assessment in &blocked_assessments {
            let (unique_loss, unreadable, lost_locations, gap_kinds) = match &assessment.decision {
                diff_sdk::ai_draft_groups::RemovalDecision::Blocked(reason) => {
                    let locations: Vec<String> = reason
                        .lost_units
                        .iter()
                        .map(|unit| format!("{}:{}", unit.draft_name, unit.line.unwrap_or(0)))
                        .collect();
                    let gaps: Vec<String> = reason
                        .coverage_gaps
                        .iter()
                        .map(|gap| gap.kind.as_str().to_string())
                        .collect();
                    (
                        reason.unique_content_loss,
                        reason.unreadable_or_truncated,
                        locations,
                        gaps,
                    )
                }
                diff_sdk::ai_draft_groups::RemovalDecision::Allowed => {
                    (false, false, Vec::new(), Vec::new())
                }
            };
            let member_name = assessment
                .removed_names
                .first()
                .cloned()
                .unwrap_or_default();
            markdown.push_str(&format!(
                "- {member_name}: blocked (unique_content_loss={unique_loss}, unreadable_or_truncated={unreadable})"
            ));
            if !lost_locations.is_empty() {
                markdown.push_str(&format!(" lost=[{}]", lost_locations.join(", ")));
            }
            if !gap_kinds.is_empty() {
                markdown.push_str(&format!(" gaps=[{}]", gap_kinds.join(", ")));
            }
            markdown.push('\n');
            blocked_json.push(json!({
                "member_name": member_name,
                "unique_content_loss": unique_loss,
                "unreadable_or_truncated": unreadable,
                "lost_unit_locations": lost_locations,
                "coverage_gaps": gap_kinds,
            }));
        }
        let mut blocked_pairs_json = Vec::new();
        if !pair_blocked_assessments.is_empty() {
            markdown.push_str("blocked pair removals:\n");
        }
        for assessment in &pair_blocked_assessments {
            let (unique_loss, unreadable, lost_locations, gap_kinds) = match &assessment.decision {
                diff_sdk::ai_draft_groups::RemovalDecision::Blocked(reason) => {
                    let locations: Vec<String> = reason
                        .lost_units
                        .iter()
                        .map(|unit| format!("{}:{}", unit.draft_name, unit.line.unwrap_or(0)))
                        .collect();
                    let gaps: Vec<String> = reason
                        .coverage_gaps
                        .iter()
                        .map(|gap| gap.kind.as_str().to_string())
                        .collect();
                    (
                        reason.unique_content_loss,
                        reason.unreadable_or_truncated,
                        locations,
                        gaps,
                    )
                }
                diff_sdk::ai_draft_groups::RemovalDecision::Allowed => {
                    (false, false, Vec::new(), Vec::new())
                }
            };
            let pair_name = assessment.removed_names.join(" + ");
            markdown.push_str(&format!(
                "- {pair_name}: blocked (unique_content_loss={unique_loss}, unreadable_or_truncated={unreadable})"
            ));
            if !lost_locations.is_empty() {
                markdown.push_str(&format!(" lost=[{}]", lost_locations.join(", ")));
            }
            if !gap_kinds.is_empty() {
                markdown.push_str(&format!(" gaps=[{}]", gap_kinds.join(", ")));
            }
            markdown.push('\n');
            blocked_pairs_json.push(json!({
                "member_names": assessment.removed_names.clone(),
                "unique_content_loss": unique_loss,
                "unreadable_or_truncated": unreadable,
                "lost_unit_locations": lost_locations,
                "coverage_gaps": gap_kinds,
            }));
        }
        if unsupported_files > 0 {
            markdown.push_str(&format!(
                "! coverage partial: {unsupported_files} unsupported/archive/binary drafts were skipped\n"
            ));
        }
        if !format_coverage.is_empty() {
            markdown.push_str(&format_coverage_notes_lines(&format_coverage));
        }
        let markdown = markdown.trim_end().to_string();
        coverage_partial = coverage_partial
            || unsupported_files > 0
            || !removal_report.coverage_gaps.is_empty()
            || group_report.unknown_count > 0;
        self.last_metrics = ToolCallMetrics {
            pre_pack_candidates: scanned_files,
            pre_pack_total_bytes: pre_total_bytes,
            dedup_saved_bytes,
            returned_fragments: unit_locations.len(),
            body_output_bytes: markdown.len(),
            scanned_files,
            skipped_files,
            coverage_partial,
        };
        let group_json = serde_json::to_value(&group_report).map_err(|error| {
            (
                -32603,
                format!("Failed to serialize draft groups: {error}"),
                None,
            )
        })?;
        let removal_json = serde_json::to_value(&removal_report).map_err(|error| {
            (
                -32603,
                format!("Failed to serialize draft removal report: {error}"),
                None,
            )
        })?;
        let drafts_json = group_json["drafts"].clone();
        let content_groups_json = group_json["content_groups"].clone();
        let normalized_groups_json = group_json["normalized_groups"].clone();
        let assessments_json = removal_json["assessments"].clone();
        let json_mode = parse_output_format(params.get("format"))?;
        let mut payload = json!({
            "read_only": true,
            "schema_version": group_report.schema_version,
            "baseline_name": group_report.baseline_name,
            "draft_count": members.len(),
            "blocked_from_removal": blocked_count,
            "unsupported_files": unsupported_files,
            "partial_coverage": coverage_partial,
            "format_coverage": format_coverage,
            "group_report": group_json,
            "removal_report": removal_json,
            "drafts": drafts_json,
            "content_groups": content_groups_json,
            "normalized_groups": normalized_groups_json,
            "unique_units": unit_locations,
            "assessments": assessments_json,
            "blocked": blocked_json,
            "blocked_pair_removals": pair_blocked_assessments.len(),
            "blocked_pairs": blocked_pairs_json,
        });
        self.sanitize_payload(&mut payload);
        let mut markdown = redact_secret_patterns(&markdown);
        let over_budget =
            estimate_high_leverage_envelope_len(&payload, &markdown, json_mode, &self.last_metrics)
                > self.max_response_bytes;
        if over_budget {
            self.shrink_drafts_for_budget(&mut payload, &mut markdown, json_mode);
        }
        self.last_metrics.body_output_bytes = markdown.len();
        self.last_metrics.returned_fragments = payload
            .get("unique_units")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        Ok(HighLeverageOutput { markdown, payload })
    }

    /// `diffspan_storage`: one-call strictly read-only storage scan and
    /// cleanup preview over an authorized directory root.
    fn run_diffspan_storage(
        &mut self,
        params: &Value,
    ) -> Result<HighLeverageOutput, (i64, String, Option<Value>)> {
        self.run_storage_scan_tool(params, false)
    }

    /// `diffspan_cleanup`: read-only cleanup preview. Non-preview/destructive
    /// modes are refused before any scan or filesystem action.
    fn run_diffspan_cleanup(
        &mut self,
        params: &Value,
    ) -> Result<HighLeverageOutput, (i64, String, Option<Value>)> {
        let mode = match params.get("mode") {
            None | Some(Value::Null) => "preview",
            Some(Value::String(text)) if !text.trim().is_empty() => text.trim(),
            Some(Value::String(_)) => {
                return Err((
                    -32602,
                    "Invalid params: `mode` must not be empty".to_string(),
                    Some(
                        json!({"hint": "only read-only preview mode is enabled; no files were modified"}),
                    ),
                ));
            }
            Some(_) => {
                return Err((
                    -32602,
                    "Invalid params: `mode` must be a string".to_string(),
                    Some(
                        json!({"hint": "only read-only preview mode is enabled; no files were modified"}),
                    ),
                ));
            }
        };
        if !mode.eq_ignore_ascii_case("preview") {
            return Err((
                -32602,
                format!(
                    "diffspan_cleanup: only read-only preview mode is enabled; refused mode `{mode}`; no files were modified"
                ),
                Some(json!({
                    "abort_reason": "destructive_mode_refused",
                    "mode": mode,
                    "read_only": true,
                    "preview_only": true,
                    "no_files_modified": true,
                    "hint": "call diffspan_cleanup with mode \"preview\" (the default)"
                })),
            ));
        }
        self.run_storage_scan_tool(params, true)
    }

    fn run_storage_scan_tool(
        &mut self,
        params: &Value,
        cleanup_preview: bool,
    ) -> Result<HighLeverageOutput, (i64, String, Option<Value>)> {
        let tool_name = if cleanup_preview {
            "diffspan_cleanup"
        } else {
            "diffspan_storage"
        };
        let include_residuals = parse_bool_param(params, "include_residuals", false)?;
        let include_agent_dirs = parse_bool_param(params, "include_agent_dirs", true)?;
        let include_worktrees = parse_bool_param(params, "include_worktrees", true)?;
        let _requested_redact_paths = parse_bool_param(params, "redact_paths", true)?;
        let redact_paths = true;
        let raw_path = match params.get("path") {
            None | Some(Value::Null) => ".".to_string(),
            Some(Value::String(text)) if !text.trim().is_empty() => text.trim().to_string(),
            Some(Value::String(_)) => {
                return Err((
                    -32602,
                    "Invalid params: `path` must not be empty".to_string(),
                    Some(json!({"hint": "pass a directory path inside allowed_root or omit path"})),
                ));
            }
            Some(_) => {
                return Err((
                    -32602,
                    "Invalid params: `path` must be a string".to_string(),
                    Some(json!({"hint": "pass a directory path inside allowed_root or omit path"})),
                ));
            }
        };
        let canon = self.resolve_and_check_path(&raw_path)?;
        if !canon.is_dir() {
            let shown_path = "<redacted>".to_string();
            let message = diff_sdk::agent_context_guard::redact_host_paths(&format!(
                "Invalid params: {tool_name} path must be a directory inside allowed_root: {shown_path}"
            ));
            return Err((-32602, message, None));
        }
        let owning = self.owning_canon_root(&canon);
        refuse_if_sensitive_path(owning, &canon)?;

        #[cfg(feature = "directory")]
        {
            let mut config = diff_sdk::storage_scan::StorageScanConfig::new(canon.clone());
            config.include_residuals = include_residuals;
            config.include_agent_dirs = include_agent_dirs;
            config.include_worktrees = include_worktrees;
            config.redact_paths = redact_paths;
            let report = diff_sdk::storage_scan::scan_storage(&config).map_err(|error| {
                let message = diff_sdk::agent_context_guard::redact_host_paths(&format!(
                    "{tool_name}: {error}; no files were modified"
                ));
                (
                    -32603,
                    message,
                    Some(json!({
                        "read_only": true,
                        "no_files_modified": true,
                        "abort_reason": "storage_scan_failed",
                    })),
                )
            })?;
            let mut payload = serde_json::to_value(&report).map_err(|error| {
                let message = diff_sdk::agent_context_guard::redact_host_paths(&format!(
                    "{tool_name}: failed to serialize report: {error}"
                ));
                (-32603, message, None)
            })?;
            let stripped_root = payload
                .get("root")
                .and_then(Value::as_str)
                .and_then(|root| {
                    root.strip_prefix(r"\\?\")
                        .or_else(|| root.strip_prefix("//?/"))
                })
                .map(str::to_string);
            if let Some(stripped_root) = stripped_root {
                payload["root"] = Value::String(stripped_root);
            }
            if let Some(object) = payload.as_object_mut() {
                object.insert("read_only".to_string(), json!(true));
                object.insert("preview_only".to_string(), json!(true));
                object.insert("no_files_modified".to_string(), json!(true));
                object.insert("redact_paths".to_string(), json!(true));
                object.insert("redact_paths_enforced".to_string(), json!(true));
                if cleanup_preview {
                    object.insert("mode".to_string(), json!("preview"));
                }
            }
            let markdown = render_storage_scan_markdown(&payload, cleanup_preview);
            let scanned_files = ["clearable", "keep", "history", "work", "unknown"]
                .iter()
                .map(|bucket| payload["buckets"][bucket]["count"].as_u64().unwrap_or(0))
                .sum::<u64>() as usize;
            self.last_metrics = ToolCallMetrics {
                returned_fragments: payload
                    .get("agent_findings")
                    .and_then(Value::as_array)
                    .map_or(0, Vec::len),
                body_output_bytes: markdown.len(),
                scanned_files,
                coverage_partial: !payload["duplicate_summary"]["complete"]
                    .as_bool()
                    .unwrap_or(false),
                ..ToolCallMetrics::default()
            };
            Ok(HighLeverageOutput { markdown, payload })
        }

        #[cfg(not(feature = "directory"))]
        {
            let _ = (
                include_residuals,
                include_agent_dirs,
                include_worktrees,
                redact_paths,
                canon,
            );
            Err((
                -32603,
                format!(
                    "{tool_name} requires the `directory` feature in this build; no files were modified. Rebuild diff-mcp/diff-cli with the default `directory` feature enabled."
                ),
                Some(json!({
                    "abort_reason": "feature_required",
                    "required_feature": "directory",
                    "read_only": true,
                    "preview_only": true,
                    "no_files_modified": true,
                })),
            ))
        }
    }

    /// Find the `(raw_root, canon_root)` pair containing `canonical`.
    fn matching_root(&self, canonical: &Path) -> Option<(&Path, &Path)> {
        self.allowed_roots
            .iter()
            .zip(self.canon_allowed_roots.iter())
            .find(|(_, canon_root)| canonical.starts_with(canon_root.as_path()))
            .map(|(raw, canon)| (raw.as_path(), canon.as_path()))
    }

    /// Return the owning canonical root for `canonical`, defaulting to primary.
    fn owning_canon_root(&self, canonical: &Path) -> &Path {
        self.matching_root(canonical)
            .map_or(self.canon_allowed_root.as_path(), |(_, canon)| canon)
    }

    /// Select the `(raw_root, canon_root)` pair best matching a raw input path.
    fn pick_root_for_input(&self, raw: &str) -> (&Path, &Path) {
        let candidate = Path::new(raw);
        if candidate.is_absolute() {
            if let Some(pair) = self
                .allowed_roots
                .iter()
                .zip(self.canon_allowed_roots.iter())
                .find(|(raw_root, canon_root)| {
                    candidate.starts_with(raw_root.as_path())
                        || candidate.starts_with(canon_root.as_path())
                })
            {
                return (pair.0.as_path(), pair.1.as_path());
            }
            if let Ok(canon) = candidate.canonicalize() {
                if let Some(pair) = self.matching_root(&canon) {
                    return pair;
                }
            }
        } else if !candidate
            .components()
            .any(|c| matches!(c, Component::ParentDir))
        {
            for (raw_root, canon_root) in self
                .allowed_roots
                .iter()
                .zip(self.canon_allowed_roots.iter())
            {
                if fs::symlink_metadata(raw_root.join(candidate)).is_ok() {
                    return (raw_root.as_path(), canon_root.as_path());
                }
            }
        }
        (
            self.allowed_root.as_path(),
            self.canon_allowed_root.as_path(),
        )
    }

    /// Resolve a client-supplied path relative to an authorized root and verify
    /// both scope containment and absence of unauthorized symlinks inside root.
    fn resolve_and_check_path(&self, raw: &str) -> Result<PathBuf, (i64, String, Option<Value>)> {
        if raw.trim().is_empty() {
            return Err((-32602, "Invalid params: empty path".to_string(), None));
        }

        let candidate_raw = Path::new(raw);
        if candidate_raw
            .components()
            .any(|c| matches!(c, Component::ParentDir))
        {
            return Err((
                -32603,
                "Scope violation: path escapes allowed root via `..`".to_string(),
                None,
            ));
        }

        let joined = if candidate_raw.is_absolute() {
            candidate_raw.to_path_buf()
        } else {
            let (raw_root, _) = self.pick_root_for_input(raw);
            raw_root.join(candidate_raw)
        };

        // Check symlink_metadata on the target directly first (catches dangling symlinks too).
        if let Ok(meta) = fs::symlink_metadata(&joined) {
            if meta.file_type().is_symlink() {
                return Err((
                    -32603,
                    "Scope violation: unauthorized symlink rejected".to_string(),
                    None,
                ));
            }
        }

        for (raw_root, canon_root) in self
            .allowed_roots
            .iter()
            .zip(self.canon_allowed_roots.iter())
        {
            crate::path_hints::reject_symlinks_under_root(raw_root, canon_root, &joined)?;
        }

        let canonical = joined.canonicalize().map_err(|e| {
            (
                -32603,
                format!("Scope violation: path outside allowed root or unreadable: {e}"),
                None,
            )
        })?;

        let Some((matched_raw_root, matched_canon_root)) = self.matching_root(&canonical) else {
            return Err((
                -32603,
                "Scope violation: path outside allowed root".to_string(),
                None,
            ));
        };

        crate::path_hints::reject_symlinks_under_root(
            matched_raw_root,
            matched_canon_root,
            &joined,
        )?;

        Ok(canonical)
    }

    fn serialize_checked_result(&self, id: Option<Value>, result: Value) -> String {
        let envelope = json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": result
        });
        let encoded = envelope.to_string();
        if encoded.len() > self.max_response_bytes {
            let mutated = result
                .pointer("/structuredContent/mutated")
                .and_then(Value::as_bool)
                == Some(true)
                || result.get("mutated").and_then(Value::as_bool) == Some(true)
                || result
                    .pointer("/structuredContent/read_only")
                    .and_then(Value::as_bool)
                    == Some(false)
                || result.get("read_only").and_then(Value::as_bool) == Some(false)
                || result
                    .pointer("/structuredContent/no_files_modified")
                    .and_then(Value::as_bool)
                    == Some(false)
                || result.get("no_files_modified").and_then(Value::as_bool) == Some(false);
            if mutated {
                let mut trimmed = result.clone();
                if let Some(object) = trimmed
                    .as_object_mut()
                    .filter(|object| object.contains_key("content"))
                {
                    object.insert(
                        "content".to_string(),
                        json!([{ "type": "text", "text": "mutated: true (truncated)" }]),
                    );
                }
                let trimmed_envelope = json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": trimmed
                });
                let trimmed_encoded = trimmed_envelope.to_string();
                if trimmed_encoded.len() <= self.max_response_bytes {
                    return trimmed_encoded;
                }
                let source = result.pointer("/structuredContent").unwrap_or(&result);
                let summary_fields = [
                    "action",
                    "anchor_id",
                    "event_id",
                    "ledger_event_id",
                    "manifest_digest",
                    "total_bytes",
                    "deleted_logical_bytes",
                    "freed_allocated_bytes",
                    "volume_free_delta_bytes",
                    "deleted_count",
                    "staged_count",
                    "restored_count",
                    "verified_complete",
                    "all_verified",
                    "ledger_warning",
                ];
                let mut receipt_summary = serde_json::Map::new();
                let containers = [
                    Some(source),
                    source.get("receipt"),
                    source.pointer("/receipt/space_release_metrics"),
                    source.get("report"),
                    source.get("outcome"),
                ];
                for container in containers.into_iter().flatten() {
                    if let Some(object) = container.as_object() {
                        for field in summary_fields {
                            if let Some(value) = object.get(field).filter(|value| {
                                value.is_boolean() || value.is_number() || value.is_string()
                            }) {
                                receipt_summary
                                    .entry(field.to_string())
                                    .or_insert(value.clone());
                            }
                        }
                    }
                }
                let array_counts = [
                    ("/report/restored", "restored_count"),
                    ("/report/quarantined", "staged_count"),
                    ("/receipt/purged", "deleted_count"),
                    ("/outcome/verified_entries", "restored_count"),
                ];
                for (ptr, target_key) in array_counts {
                    if let Some(items) = source.pointer(ptr).and_then(Value::as_array) {
                        receipt_summary
                            .entry(target_key.to_string())
                            .or_insert_with(|| json!(items.len()));
                    }
                }
                return rpc_error_with_data(
                    id,
                    -32603,
                    "Response exceeds max_response_bytes budget after mutation; files were modified",
                    Some(json!({
                        "abort_reason": "response_budget_exceeded_after_mutation",
                        "read_only": false,
                        "truncated": true,
                        "coverage_partial": true,
                        "no_files_modified": false,
                        "mutated": true,
                        "mutation_state": "committed",
                        "receipt_summary": receipt_summary,
                    })),
                );
            }
            return rpc_error(
                id,
                -32603,
                &format!(
                    "Response exceeds maximum size: {} bytes > max_response_bytes {}",
                    encoded.len(),
                    self.max_response_bytes
                ),
            );
        }
        encoded
    }

    fn redact_sensitive_value(&self, value: &mut Value) {
        if self.sensitive_columns.is_empty() {
            return;
        }
        match value {
            Value::Object(map) => {
                if let Some(col_name) = map.get("column").and_then(Value::as_str) {
                    if self
                        .sensitive_columns
                        .iter()
                        .any(|s| s.eq_ignore_ascii_case(col_name))
                    {
                        for field in ["left_value", "right_value", "value"] {
                            if map.contains_key(field) && !map[field].is_null() {
                                map.insert(field.to_string(), json!(REDACTED));
                            }
                        }
                    }
                }
                for child in map.values_mut() {
                    self.redact_sensitive_value(child);
                }
            }
            Value::Array(items) => {
                for item in items {
                    self.redact_sensitive_value(item);
                }
            }
            _ => {}
        }
    }

    /// Apply structured column redaction followed by universal secret-pattern
    /// redaction to a tool payload in place.
    fn sanitize_payload(&self, payload: &mut Value) {
        self.redact_sensitive_value(payload);
        redact_secret_strings_in_value(payload);
    }
}

/// Normalize a canonical directory path into a deduplication key.
fn root_dedup_key(canon: &Path) -> String {
    let raw = canon.to_string_lossy();
    let stripped = if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        format!("//{unc}")
    } else if let Some(win) = raw.strip_prefix(r"\\?\") {
        win.to_string()
    } else {
        raw.into_owned()
    };
    let normalized = stripped.replace('\\', "/");
    let trimmed = normalized.trim_end_matches('/');
    let key = if trimmed.is_empty() { "/" } else { trimmed };
    if cfg!(windows) {
        key.to_ascii_lowercase()
    } else {
        key.to_string()
    }
}

/// Read at most `max_bytes` from a regular, non-symlink file.
fn read_file_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>, std::io::Error> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("refusing to read symlink `{}`", path.display()),
        ));
    }
    if !meta.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("refusing to read non-regular file `{}`", path.display()),
        ));
    }
    if meta.len() > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "file `{}` is {} bytes, exceeding limit of {max_bytes} bytes",
                path.display(),
                meta.len()
            ),
        ));
    }
    let file = fs::File::open(path)?;
    let mut bytes = Vec::new();
    let mut limited = file.take(max_bytes.saturating_add(1));
    limited.read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "file `{}` exceeded limit of {max_bytes} bytes while reading",
                path.display()
            ),
        ));
    }
    Ok(bytes)
}

/// Read the first line of a regular, non-symlink CSV file with a byte bound.
fn read_csv_header_bounded(path: &Path) -> Result<String, std::io::Error> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("refusing to read symlink `{}`", path.display()),
        ));
    }
    if !meta.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("refusing to read non-regular file `{}`", path.display()),
        ));
    }
    let file = fs::File::open(path)?;
    let mut bytes = Vec::new();
    let mut reader = BufReader::new(file.take(MAX_CSV_HEADER_BYTES.saturating_add(1)));
    reader.read_until(b'\n', &mut bytes)?;
    if bytes.len() as u64 > MAX_CSV_HEADER_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "CSV header for `{}` exceeds limit of {MAX_CSV_HEADER_BYTES} bytes",
                path.display()
            ),
        ));
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// Probe whether `path` is a regular, non-symlink UTF-8 text file.
fn probe_utf8_file(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return false;
    }
    let Ok(file) = fs::File::open(path) else {
        return false;
    };
    let mut bytes = Vec::new();
    let mut limited = file.take(TEXT_PROBE_BYTES);
    if limited.read_to_end(&mut bytes).is_err() {
        return false;
    }
    match std::str::from_utf8(&bytes) {
        Ok(_) => true,
        Err(error) => {
            error.error_len().is_none()
                && meta.len() > TEXT_PROBE_BYTES
                && bytes.len() as u64 == TEXT_PROBE_BYTES
        }
    }
}

/// Marker substrings (matched case-insensitively) that identify secret-like
/// pointer field names during recursive payload scrubbing.
const SENSITIVE_POINTER_MARKERS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "token",
    "credential",
    "api_key",
    "apikey",
    "private_key",
    "access_key",
    "secret_key",
    "signing_key",
    "encryption_key",
];

/// True when a structural integrity/token field carries a value that strictly
/// matches one of the known generated shapes, so it can be kept verbatim.
fn is_valid_structural_integrity_value(key: &str, value: &str) -> bool {
    let key_is_integrity = key.ends_with("_digest")
        || matches!(
            key,
            "revision"
                | "left_revision"
                | "right_revision"
                | "content_revision"
                | "original_revision"
                | "confirmation_token"
                | "anchor_id"
                | "receipt_id"
                | "approval_id"
                | "history_snapshot_id"
        );
    if !key_is_integrity {
        return false;
    }
    value_has_structural_integrity_shape(value)
}

/// True when `value` is one of the tightly-scoped integrity/token shapes.
fn value_has_structural_integrity_shape(value: &str) -> bool {
    if let Some(hex) = value.strip_prefix("blake3:") {
        return is_lower_hex_exact(hex, 64);
    }
    if let Some(rest) = value.strip_prefix("anchor-") {
        let mut parts = rest.split('-');
        let (Some(left), Some(right), None) = (parts.next(), parts.next(), parts.next()) else {
            return false;
        };
        return !left.is_empty()
            && !right.is_empty()
            && left.bytes().all(|b| b.is_ascii_digit())
            && right.bytes().all(|b| b.is_ascii_digit());
    }
    if let Some(rest) = value.strip_prefix("ds_rcpt_") {
        return !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit());
    }
    if let Some(rest) = value.strip_prefix("ds_appr_") {
        return !rest.is_empty()
            && rest
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    }
    if let Some(rest) = value.strip_prefix("ds_gw_") {
        let mut parts = rest.split('_');
        let (Some(left), Some(right), None) = (parts.next(), parts.next(), parts.next()) else {
            return false;
        };
        return !left.is_empty()
            && !right.is_empty()
            && left.bytes().all(|b| b.is_ascii_hexdigit())
            && right.bytes().all(|b| b.is_ascii_hexdigit());
    }
    is_lower_hex_exact(value, 64)
}

/// True when `value` is exactly `len` lowercase ASCII hex characters.
fn is_lower_hex_exact(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

/// Redact credential-shaped tokens that are not introduced by `key=` syntax.
fn redact_bare_credential_tokens(text: &str) -> String {
    let out = redact_secret_patterns(text);
    const BARE_CREDENTIAL_PREFIXES: &[&str] = &[
        "sk_live_", "sk_test_", "sk-proj-", "ghp_", "gho_", "ghu_", "ghs_", "AKIA", "AIza",
        "xoxb-", "xoxp-",
    ];
    let mut spans: Vec<(usize, usize)> = Vec::new();
    for found in diff_sdk::leak_text_scan::scan_with_redact_core(&out) {
        if !found.is_credential {
            continue;
        }
        let (start, end) = (found.start, found.end);
        if start >= end || end > out.len() {
            continue;
        }
        if !out.is_char_boundary(start) || !out.is_char_boundary(end) {
            continue;
        }
        let slice = &out[start..end];
        if slice == REDACTED || slice.starts_with("<<DS:") {
            continue;
        }
        spans.push((start, end));
    }
    let bytes = out.as_bytes();
    for prefix in BARE_CREDENTIAL_PREFIXES {
        let mut search_from = 0usize;
        while search_from < out.len() {
            let Some(rel) = out[search_from..].find(prefix) else {
                break;
            };
            let start = search_from + rel;
            let after = start + prefix.len();
            let mut end = after;
            while end < bytes.len() {
                let b = bytes[end];
                if b.is_ascii_whitespace()
                    || matches!(b, b'"' | b'\'' | b',' | b';' | b')' | b']' | b'}' | b'&')
                {
                    break;
                }
                end += 1;
            }
            if out[after..end].chars().count() >= 4 {
                spans.push((start, end));
            }
            search_from = after;
        }
    }
    if spans.is_empty() {
        return out;
    }
    spans.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(spans.len());
    for (start, end) in spans {
        match merged.last_mut() {
            Some(last) if start <= last.1 => {
                last.1 = last.1.max(end);
            }
            _ => merged.push((start, end)),
        }
    }
    let mut result = String::with_capacity(out.len());
    let mut cursor = 0usize;
    for (start, end) in merged {
        if start > cursor {
            result.push_str(&out[cursor..start]);
        }
        result.push_str(REDACTED);
        cursor = end;
    }
    if cursor < out.len() {
        result.push_str(&out[cursor..]);
    }
    result
}

/// True when `key` looks like a secret-bearing field name.
fn is_secret_key_name(key: &str) -> bool {
    if key.is_empty() || key.len() > 64 {
        return false;
    }
    let upper = key.to_ascii_uppercase().replace('-', "_");
    ["KEY", "TOKEN", "SECRET", "PASS", "CRED"]
        .iter()
        .any(|marker| upper.contains(*marker))
}

/// One located secret value inside `redact_secret_patterns`.
enum SecretMatch {
    /// Replace the byte span `value_start..value_end` with `replacement`.
    Redact {
        value_start: usize,
        value_end: usize,
        replacement: String,
    },
    /// Preserve the span up to `end` verbatim.
    Keep { end: usize },
}

/// Return whether `byte` terminates an unquoted ASCII scalar secret value.
fn is_scalar_value_delimiter(byte: u8) -> bool {
    byte.is_ascii_whitespace() || matches!(byte, b',' | b';' | b')' | b']' | b'}' | b'&')
}

/// Scan a balanced `[...]` or `{...}` span starting at `start`.
///
/// Quotes inside the span are respected, and nesting depth is capped at 128.
/// Returns the index one past the matching closing delimiter.
fn scan_balanced_span(bytes: &[u8], start: usize, open: u8, close: u8) -> Option<usize> {
    let mut depth = 1usize;
    let mut index = start + 1;
    let mut quote: Option<u8> = None;
    while index < bytes.len() {
        let byte = bytes[index];
        if let Some(active_quote) = quote {
            if byte == b'\\' {
                index = (index + 2).min(bytes.len());
                continue;
            }
            if byte == active_quote {
                quote = None;
            }
            index += 1;
            continue;
        }
        if byte == b'"' || byte == b'\'' {
            quote = Some(byte);
        } else if byte == open {
            depth += 1;
            if depth > 128 {
                return None;
            }
        } else if byte == close {
            depth -= 1;
            if depth == 0 {
                return Some(index + 1);
            }
        }
        index += 1;
    }
    None
}

/// Inspect the secret value beginning at `start`.
///
/// Returns `(value_end, Some(replacement))` when the span must be replaced, or
/// `(value_end, None)` when it is already safe (empty quoted string or already
/// redacted) and must be preserved. Returns `None` when no value is matched.
fn scan_secret_value(bytes: &[u8], start: usize) -> Option<(usize, Option<String>)> {
    let first = *bytes.get(start)?;
    if first == b'"' || first == b'\'' {
        let quote = first;
        let mut index = start + 1;
        let mut closing = None;
        while index < bytes.len() {
            let byte = bytes[index];
            if byte == b'\\' {
                index = (index + 2).min(bytes.len());
                continue;
            }
            if byte == quote {
                closing = Some(index);
                break;
            }
            index += 1;
        }
        let closing = closing?;
        let inner = &bytes[start + 1..closing];
        if inner.is_empty() || inner == REDACTED.as_bytes() {
            return Some((closing + 1, None));
        }
        let mut replacement = String::with_capacity(REDACTED.len() + 2);
        replacement.push(quote as char);
        replacement.push_str(REDACTED);
        replacement.push(quote as char);
        return Some((closing + 1, Some(replacement)));
    }
    if first == b'[' || first == b'{' {
        if bytes[start..].starts_with(REDACTED.as_bytes()) {
            return Some((start + REDACTED.len(), None));
        }
        let closing = if first == b'[' { b']' } else { b'}' };
        let end = scan_balanced_span(bytes, start, first, closing)?;
        return Some((end, Some(REDACTED.to_string())));
    }
    if first < 0x80 && !is_scalar_value_delimiter(first) {
        let mut end = start;
        while end < bytes.len() && bytes[end] < 0x80 && !is_scalar_value_delimiter(bytes[end]) {
            end += 1;
        }
        return Some((end, Some(REDACTED.to_string())));
    }
    None
}

/// Locate a secret key/value pattern starting at `cursor`.
fn scan_secret_match(text: &str, cursor: usize) -> Option<SecretMatch> {
    let bytes = text.as_bytes();
    let first = *bytes.get(cursor)?;
    if first == b'"' {
        let key_start = cursor + 1;
        let mut index = key_start;
        let mut key_end = None;
        while index < bytes.len() && index - key_start <= 64 {
            let byte = bytes[index];
            if byte == b'"' {
                key_end = Some(index);
                break;
            }
            if byte == b'\\' || byte == b'\n' || byte == b'\r' {
                break;
            }
            index += 1;
        }
        let key_end = key_end?;
        if !is_secret_key_name(&text[key_start..key_end]) {
            return None;
        }
        let mut after = key_end + 1;
        while after < bytes.len() && bytes[after].is_ascii_whitespace() {
            after += 1;
        }
        if !matches!(bytes.get(after), Some(b':')) {
            return None;
        }
        after += 1;
        while after < bytes.len() && bytes[after].is_ascii_whitespace() {
            after += 1;
        }
        let (end, replacement) = scan_secret_value(bytes, after)?;
        return Some(match replacement {
            Some(replacement) => SecretMatch::Redact {
                value_start: after,
                value_end: end,
                replacement,
            },
            None => SecretMatch::Keep { end },
        });
    }

    if !first.is_ascii_alphanumeric() && first != b'_' {
        return None;
    }
    if cursor > 0 {
        let previous = bytes[cursor - 1];
        if previous.is_ascii_alphanumeric() || previous == b'_' {
            return None;
        }
    }
    let key_start = cursor;
    let mut key_end = cursor;
    while key_end < bytes.len()
        && (bytes[key_end].is_ascii_alphanumeric()
            || bytes[key_end] == b'_'
            || bytes[key_end] == b'-')
    {
        key_end += 1;
    }
    if !is_secret_key_name(&text[key_start..key_end]) {
        return None;
    }
    let mut after = key_end;
    while after < bytes.len() && bytes[after].is_ascii_whitespace() {
        after += 1;
    }
    if !matches!(bytes.get(after), Some(b'=') | Some(b':')) {
        return None;
    }
    after += 1;
    while after < bytes.len() && bytes[after].is_ascii_whitespace() {
        after += 1;
    }
    let (end, replacement) = scan_secret_value(bytes, after)?;
    Some(match replacement {
        Some(replacement) => SecretMatch::Redact {
            value_start: after,
            value_end: end,
            replacement,
        },
        None => SecretMatch::Keep { end },
    })
}

/// Redact secret-looking `key = value`, `key: value`, and `"key": value`
/// patterns in free text.
///
/// The scanner works on bytes but only ever slices on ASCII boundaries, so
/// valid UTF-8 prose (including CJK text) is preserved verbatim.
fn redact_secret_patterns(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut output = String::with_capacity(text.len());
    let mut cursor = 0usize;
    while cursor < bytes.len() {
        if let Some(matched) = scan_secret_match(text, cursor) {
            match matched {
                SecretMatch::Redact {
                    value_start,
                    value_end,
                    replacement,
                } => {
                    output.push_str(&text[cursor..value_start]);
                    output.push_str(&replacement);
                    cursor = value_end;
                }
                SecretMatch::Keep { end } => {
                    output.push_str(&text[cursor..end]);
                    cursor = end;
                }
            }
            continue;
        }
        let Some(character) = text[cursor..].chars().next() else {
            break;
        };
        output.push(character);
        cursor += character.len_utf8();
    }
    output
}

/// Recursively scrub secret patterns from strings in a JSON value and mask
/// values selected by secret-looking JSON pointers.
fn redact_secret_strings_in_value(value: &mut Value) {
    match value {
        Value::Object(map) => {
            let pointer_is_secret = !map.contains_key("column")
                && map
                    .get("pointer")
                    .and_then(Value::as_str)
                    .is_some_and(|pointer| {
                        let segment = pointer
                            .rsplit(['/', '.'])
                            .next()
                            .unwrap_or(pointer)
                            .to_ascii_lowercase();
                        SENSITIVE_POINTER_MARKERS
                            .iter()
                            .any(|marker| segment.contains(*marker))
                    });
            if pointer_is_secret {
                for field in ["left_value", "right_value", "value"] {
                    let Some(child) = map.get_mut(field) else {
                        continue;
                    };
                    if !child.is_null() {
                        *child = json!(REDACTED);
                    }
                }
            }
            for (key, child) in map.iter_mut() {
                if matches!(
                    child,
                    Value::String(text)
                        if is_valid_structural_integrity_value(key.as_str(), text.as_str())
                ) {
                    continue;
                }
                redact_secret_strings_in_value(child);
            }
        }
        Value::Array(items) => {
            for item in items {
                redact_secret_strings_in_value(item);
            }
        }
        Value::String(text) => {
            let redacted = redact_bare_credential_tokens(text);
            if redacted != text.as_str() {
                *text = redacted;
            }
        }
        _ => {}
    }
}

/// Update top-level `body_output_bytes` and `metrics.body_output_bytes` when
/// the payload is a JSON object.
fn set_body_output_bytes(payload: &mut Value, length: usize) {
    let Some(object) = payload.as_object_mut() else {
        return;
    };
    object.insert("body_output_bytes".to_string(), json!(length));
    if let Some(metrics) = object.get_mut("metrics").and_then(Value::as_object_mut) {
        metrics.insert("body_output_bytes".to_string(), json!(length));
    }
}

fn is_sensitive_secret_path(path: &Path) -> bool {
    for component in path.components() {
        if let std::path::Component::Normal(part) = component {
            let part = part
                .to_string_lossy()
                .to_lowercase()
                .trim_end_matches(['.', ' '])
                .to_string();
            if part == "secret" || part == "secrets" || part == ".ssh" || part == ".aws" {
                return true;
            }
        }
    }
    let Some(file_name) = path.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    let lowered = file_name.to_lowercase();
    let name = lowered.trim_end_matches(['.', ' ']);
    name == ".env"
        || name.starts_with(".env.")
        || name.ends_with(".pem")
        || name.ends_with(".key")
        || name.ends_with(".p12")
        || name.ends_with(".pfx")
        || name.ends_with(".dsvault")
        || name.ends_with(".kdbx")
        || name.ends_with(".jks")
        || name.ends_with(".keystore")
        || name == ".git-credentials"
        || name.starts_with("id_rsa")
        || name.starts_with("id_ed25519")
        || name.starts_with("id_dsa")
        || name.starts_with("id_ecdsa")
        || name == ".npmrc"
        || name == ".netrc"
}

fn sensitive_secret_scope_error() -> (i64, String, Option<Value>) {
    (
        -32603,
        concat!(
            "Scope violation: sensitive secret files (.env, *.pem, *.key, credentials) ",
            "are blocked by default"
        )
        .to_string(),
        Some(json!({"abort_reason": "sensitive_file_blocked"})),
    )
}

fn refuse_if_sensitive_path(
    scope_root: &Path,
    resolved: &Path,
) -> Result<(), (i64, String, Option<Value>)> {
    let relative = resolved.strip_prefix(scope_root).unwrap_or(resolved);
    if is_sensitive_secret_path(relative) {
        return Err(sensitive_secret_scope_error());
    }
    Ok(())
}

fn remove_sensitive_directory_entries(value: &mut Value) {
    fn path_hits(entry: &Value) -> bool {
        let raw = match entry {
            Value::String(path) => Some(path.as_str()),
            Value::Object(map) => ["rel", "path", "rel_path", "relative_path"]
                .iter()
                .find_map(|key| map.get(*key).and_then(Value::as_str)),
            _ => None,
        };
        raw.is_some_and(|path| is_sensitive_secret_path(Path::new(path)))
    }

    fn retain_clean(entries: &mut Vec<Value>) -> usize {
        let before = entries.len();
        entries.retain(|entry| !path_hits(entry));
        before - entries.len()
    }

    fn decrement_count_fields(obj: &mut serde_json::Map<String, Value>, removed: usize) {
        if removed == 0 {
            return;
        }
        for field in ["total_changes", "available_changes"] {
            if let Some(count) = obj.get(field).and_then(Value::as_u64) {
                obj.insert(
                    field.to_string(),
                    json!(count.saturating_sub(removed as u64)),
                );
            }
        }
    }

    let top_removed = value
        .get_mut("items")
        .and_then(Value::as_array_mut)
        .map_or(0, retain_clean);
    if top_removed > 0 {
        if let Some(obj) = value.as_object_mut() {
            decrement_count_fields(obj, top_removed);
        }
    }

    let page_removed = value
        .get_mut("page")
        .and_then(Value::as_object_mut)
        .map(|page| {
            let removed = page
                .get_mut("items")
                .and_then(Value::as_array_mut)
                .map_or(0, retain_clean);
            if removed > 0 {
                decrement_count_fields(page, removed);
            }
            removed
        })
        .unwrap_or(0);
    if page_removed > 0 {
        if let Some(obj) = value.as_object_mut() {
            decrement_count_fields(obj, page_removed);
        }
    }

    if let Some(nested) = value.get_mut("result") {
        remove_sensitive_directory_entries(nested);
    }

    let Some(outcome) = value.get_mut("outcome").and_then(Value::as_object_mut) else {
        return;
    };
    let Some(report) = outcome.get_mut("report").and_then(Value::as_object_mut) else {
        return;
    };
    for key in ["entries", "scan_issues"] {
        if let Some(entries) = report.get_mut(key).and_then(Value::as_array_mut) {
            retain_clean(entries);
        }
    }
    for snapshot_key in ["left_before", "left_after", "right_before", "right_after"] {
        if let Some(snapshot) = report.get_mut(snapshot_key).and_then(Value::as_object_mut) {
            for key in ["entries", "scan_issues"] {
                if let Some(entries) = snapshot.get_mut(key).and_then(Value::as_array_mut) {
                    retain_clean(entries);
                }
            }
        }
    }
    if let Some(drift) = report.get_mut("drift").and_then(Value::as_object_mut) {
        for key in ["left_changed", "right_changed"] {
            if let Some(entries) = drift.get_mut(key).and_then(Value::as_array_mut) {
                retain_clean(entries);
            }
        }
    }
}

fn parse_optional_page_size(params: &Value) -> Result<Option<usize>, (i64, String, Option<Value>)> {
    match params.get("page_size") {
        None | Some(Value::Null) => Ok(None),
        Some(value) => match value.as_u64() {
            Some(size) if size >= 1 => Ok(Some(size as usize)),
            _ => Err((
                -32602,
                "Invalid params: `page_size` must be a positive integer".to_string(),
                Some(json!({"hint": "page_size must be an integer >= 1"})),
            )),
        },
    }
}

fn directory_entry_rel(entry: &Value) -> &str {
    entry["rel"]
        .as_str()
        .or_else(|| entry["path"].as_str())
        .or_else(|| entry["relative_path"].as_str())
        .unwrap_or("?")
}

fn estimate_high_leverage_envelope_len(
    payload: &Value,
    markdown: &str,
    json_mode: bool,
    metrics: &ToolCallMetrics,
) -> usize {
    let mut sim = payload.clone();
    inject_metrics(&mut sim, metrics, u64::MAX, markdown.len(), false);
    let text = if json_mode {
        let mut text = serde_json::to_string(&sim).unwrap_or_default();
        for _ in 0..6 {
            let length = text.len();
            if let Some(object) = sim.as_object_mut() {
                object.insert("body_output_bytes".to_string(), json!(length));
                if let Some(metrics_object) =
                    object.get_mut("metrics").and_then(Value::as_object_mut)
                {
                    metrics_object.insert("body_output_bytes".to_string(), json!(length));
                }
            }
            let next = serde_json::to_string(&sim).unwrap_or_default();
            let stable = next.len() == length;
            text = next;
            if stable {
                break;
            }
        }
        text
    } else {
        markdown.to_string()
    };
    let structured = if json_mode {
        sim
    } else {
        crate::lean_render::build_lean_structured_summary(&sim)
    };
    let envelope = json!({
        "jsonrpc": "2.0",
        "id": "0".repeat(64),
        "result": {
            "content": [{ "type": "text", "text": text }],
            "structuredContent": structured,
            "isError": false
        }
    });
    envelope.to_string().len()
}

#[allow(clippy::too_many_arguments)]
fn build_diff_page_candidate(
    template: &Value,
    kind: DiffPaginationKind,
    items: &[Value],
    lines: &[String],
    header: &str,
    footer: &str,
    has_more: bool,
    next_cursor: Option<&str>,
) -> HighLeverageOutput {
    let mut payload = template.clone();
    if let Some(slot) = payload.pointer_mut(kind.array_pointer()) {
        *slot = Value::Array(items.to_vec());
    }
    set_page_flag_fields(&mut payload, has_more, next_cursor);
    if let Some(container) = payload.pointer_mut(kind.container_pointer()) {
        set_page_flag_fields(container, has_more, next_cursor);
    }
    let mut markdown = String::new();
    if !header.is_empty() {
        markdown.push_str(header);
    }
    for line in lines {
        if !markdown.is_empty() {
            markdown.push('\n');
        }
        markdown.push_str(line);
    }
    if !footer.is_empty() {
        if !markdown.is_empty() {
            markdown.push('\n');
        }
        markdown.push_str(footer);
    }
    HighLeverageOutput { markdown, payload }
}

fn set_page_flag_fields(value: &mut Value, has_more: bool, next_cursor: Option<&str>) {
    let Some(object) = value.as_object_mut() else {
        return;
    };
    object.insert("has_more".to_string(), json!(has_more));
    object.insert("changes_truncated".to_string(), json!(has_more));
    if let Some(token) = next_cursor {
        object.insert("next_cursor".to_string(), json!(token));
    } else {
        object.remove("next_cursor");
    }
}

/// Shrink a legacy tool payload by popping trailing array items until its
/// JSON-RPC envelope fits within `max_bytes`.
fn shrink_legacy_payload_for_budget(
    payload: &mut Value,
    max_bytes: usize,
    arrays: &[&str],
) -> bool {
    let mut trimmed = false;
    loop {
        let text = payload.to_string();
        let snapshot: &Value = payload;
        let envelope = json!({
            "jsonrpc": "2.0",
            "id": "0".repeat(64),
            "result": {
                "content": [{ "type": "text", "text": text }],
                "structuredContent": snapshot,
                "isError": false
            }
        });
        let wrapped_len = envelope.to_string().len();
        if wrapped_len <= max_bytes {
            break;
        }
        let excess = wrapped_len - max_bytes;
        let mut popped = false;
        for key in arrays {
            let Some(items) = payload.get_mut(*key).and_then(Value::as_array_mut) else {
                continue;
            };
            if items.is_empty() {
                continue;
            }
            let mut removed = 0usize;
            while removed < excess.saturating_add(64) {
                let Some(item) = items.pop() else {
                    break;
                };
                removed += serde_json::to_string(&item)
                    .map_or(0, |encoded| encoded.len())
                    .saturating_add(1);
            }
            popped = true;
            break;
        }
        if !popped {
            break;
        }
        trimmed = true;
    }
    trimmed
}

/// Pop trailing array items from `pointer` until at least `excess + 128`
/// serialized bytes are removed.
fn trim_array_batch(payload: &mut Value, pointer: &str, excess: usize) -> bool {
    let Some(items) = payload.pointer_mut(pointer).and_then(Value::as_array_mut) else {
        return false;
    };
    if items.is_empty() {
        return false;
    }
    let mut removed = 0usize;
    while removed < excess.saturating_add(128) {
        let Some(item) = items.pop() else {
            break;
        };
        removed += serde_json::to_string(&item)
            .map_or(0, |encoded| encoded.len())
            .saturating_add(1);
    }
    true
}

/// Re-render the concise `diffspan_drafts` Markdown view from a payload that
/// may have been trimmed to fit `max_response_bytes`.
fn render_drafts_markdown_from_payload(header: &str, payload: &Value, trimmed: bool) -> String {
    let mut markdown = String::new();
    if !header.is_empty() {
        markdown.push_str(header);
        markdown.push('\n');
    }
    match payload.get("unique_units").and_then(Value::as_array) {
        Some(units) if !units.is_empty() => {
            markdown.push_str("unique content:\n");
            for item in units {
                markdown.push_str(&format!(
                    "- {}:{} [{}/{}] {}\n",
                    item["rel_path"].as_str().unwrap_or(""),
                    item["line"].as_u64().unwrap_or(0),
                    item["position"].as_str().unwrap_or(""),
                    item["kind"].as_str().unwrap_or(""),
                    item["excerpt"].as_str().unwrap_or("")
                ));
            }
        }
        _ => markdown.push_str("unique content: none\n"),
    }
    let blocked = payload.get("blocked").and_then(Value::as_array);
    if let Some(blocked) = blocked.filter(|items| !items.is_empty()) {
        markdown.push_str("blocked removals:\n");
        for item in blocked {
            let member_name = item["member_name"].as_str().unwrap_or("");
            let unique_loss = item["unique_content_loss"].as_bool().unwrap_or(false);
            let unreadable = item["unreadable_or_truncated"].as_bool().unwrap_or(false);
            markdown.push_str(&format!(
                "- {member_name}: blocked (unique_content_loss={unique_loss}, unreadable_or_truncated={unreadable})"
            ));
            let locations = item["lost_unit_locations"].as_array();
            if let Some(locations) = locations.filter(|items| !items.is_empty()) {
                let joined = locations
                    .iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(", ");
                markdown.push_str(&format!(" lost=[{joined}]"));
            }
            let gaps = item["coverage_gaps"].as_array();
            if let Some(gaps) = gaps.filter(|items| !items.is_empty()) {
                let joined = gaps
                    .iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(", ");
                markdown.push_str(&format!(" gaps=[{joined}]"));
            }
            markdown.push('\n');
        }
    }
    if trimmed {
        markdown.push_str("! output trimmed to fit max_response_bytes\n");
    }
    markdown.trim_end().to_string()
}

fn parse_mode_param(
    mode: Option<&Value>,
    default: CompareMode,
) -> Result<CompareMode, (i64, String, Option<Value>)> {
    let Some(val) = mode else {
        return Ok(default);
    };
    let Some(s) = val.as_str() else {
        return Err((
            -32602,
            "Invalid params: mode must be string".to_string(),
            None,
        ));
    };
    match s {
        "quick" => Ok(CompareMode::Quick),
        "exact" => Ok(CompareMode::Exact),
        "semantic" => Ok(CompareMode::Semantic),
        _ => Err((-32602, format!("Invalid params: unknown mode `{s}`"), None)),
    }
}

fn sdk_err_to_rpc(error: diff_sdk::SdkError) -> (i64, String, Option<Value>) {
    let data = serde_json::to_value(&error).ok();
    (
        -32603,
        format!("{} [{}]", error.message, error.code.as_str()),
        data,
    )
}

fn extract_string_array(
    value: Option<&Value>,
    field_name: &str,
) -> Result<Vec<String>, (i64, String, Option<Value>)> {
    let Some(val) = value else {
        return Ok(Vec::new());
    };
    let Some(items) = val.as_array() else {
        return Err((
            -32602,
            format!("Invalid params: `{field_name}` must be an array of strings"),
            None,
        ));
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Some(s) = item.as_str() else {
            return Err((
                -32602,
                format!("Invalid params: `{field_name}` elements must be strings"),
                None,
            ));
        };
        out.push(s.to_string());
    }
    Ok(out)
}

fn normalize_relative_path(root: &Path, path: &Path) -> String {
    let rel = path.strip_prefix(root).unwrap_or(path);
    let rendered = rel.to_string_lossy().replace('\\', "/");
    if rendered.is_empty() {
        ".".to_string()
    } else {
        rendered
    }
}

fn strip_windows_verbatim_prefix(raw: &str) -> String {
    if let Some(rest) = raw.strip_prefix("\\\\?\\UNC\\") {
        return format!("//{rest}");
    }
    if let Some(rest) = raw.strip_prefix("\\\\?\\") {
        return rest.to_string();
    }
    raw.to_string()
}

fn normalize_scope_path_string(path: &Path) -> String {
    let stripped = strip_windows_verbatim_prefix(&path.to_string_lossy());
    let mut normalized = stripped.replace('\\', "/");
    while normalized.len() > 1 && normalized.ends_with('/') {
        normalized.pop();
    }
    normalized
}

fn scope_case_fold(value: &str) -> String {
    #[cfg(windows)]
    {
        value.to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        value.to_string()
    }
}

fn scope_denied_error() -> (i64, String, Option<Value>) {
    (
        -32603,
        "scope denied: path escapes allowed root".to_string(),
        Some(json!({
            "abort_reason": "scope_denied",
            "error_code": "authorization_denied",
        })),
    )
}

fn strict_relative_path(root: &Path, path: &Path) -> Result<String, (i64, String, Option<Value>)> {
    let root_render = normalize_scope_path_string(root);
    let path_render = normalize_scope_path_string(path);
    if root_render.is_empty() {
        return Err(scope_denied_error());
    }
    let root_folded = scope_case_fold(&root_render);
    let path_folded = scope_case_fold(&path_render);
    let root_bytes = root_folded.as_bytes();
    let path_bytes = path_folded.as_bytes();
    let under_root = if root_bytes == b"/" {
        path_bytes.first() == Some(&b'/')
    } else if path_bytes == root_bytes {
        true
    } else {
        path_bytes.len() > root_bytes.len()
            && path_bytes.starts_with(root_bytes)
            && path_bytes.get(root_bytes.len()) == Some(&b'/')
    };
    if !under_root {
        return Err(scope_denied_error());
    }
    if path_bytes == root_bytes {
        return Ok(".".to_string());
    }
    let rel_start = if root_bytes == b"/" {
        1usize
    } else {
        root_bytes.len() + 1
    };
    let Some(rel) = path_render.get(rel_start..) else {
        return Err(scope_denied_error());
    };
    if rel.is_empty() {
        Ok(".".to_string())
    } else {
        Ok(rel.to_string())
    }
}

fn is_ooxml_extension(rel: &str) -> bool {
    let Some((_, ext)) = rel.rsplit_once('.') else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "docx" | "xlsx" | "xlsm" | "pptx" | "pptm"
    )
}

fn normalized_root_prefix(root: &Path) -> String {
    let raw = root.to_string_lossy().into_owned();
    let trimmed = raw.trim_end_matches(['/', '\\']);
    if trimmed.is_empty() {
        raw
    } else {
        trimmed.to_string()
    }
}

fn collect_files_from_entry(
    entry: &Path,
    scope_root: &Path,
    seen: &mut BTreeSet<PathBuf>,
    out: &mut Vec<(PathBuf, Vec<u8>)>,
) {
    let mut skipped = 0usize;
    collect_files_from_entry_counting(entry, scope_root, seen, out, &mut skipped);
}

fn collect_files_from_entry_counting(
    entry: &Path,
    scope_root: &Path,
    seen: &mut BTreeSet<PathBuf>,
    out: &mut Vec<(PathBuf, Vec<u8>)>,
    skipped: &mut usize,
) {
    const MAX_FILES: usize = 256;
    const MAX_FILE_BYTES: u64 = 256 * 1024;

    if out.len() >= MAX_FILES {
        *skipped = (*skipped).saturating_add(1);
        return;
    }

    let mut queue = VecDeque::new();
    queue.push_back(entry.to_path_buf());

    while let Some(current) = queue.pop_front() {
        if out.len() >= MAX_FILES {
            *skipped = (*skipped).saturating_add(1);
            break;
        }
        let rel = current.strip_prefix(scope_root).unwrap_or(&current);
        if is_sensitive_secret_path(rel) {
            *skipped = (*skipped).saturating_add(1);
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&current) else {
            *skipped = (*skipped).saturating_add(1);
            continue;
        };
        if meta.file_type().is_symlink() || crate::path_hints::is_cloud_placeholder(&meta) {
            *skipped = (*skipped).saturating_add(1);
            continue;
        }
        if meta.is_file() {
            if meta.len() > MAX_FILE_BYTES {
                *skipped = (*skipped).saturating_add(1);
                continue;
            }
            let Ok(canon) = current.canonicalize() else {
                *skipped = (*skipped).saturating_add(1);
                continue;
            };
            if !canon.starts_with(scope_root) || !seen.insert(canon.clone()) {
                *skipped = (*skipped).saturating_add(1);
                continue;
            }
            if let Ok(bytes) = read_file_bounded(&canon, MAX_FILE_BYTES) {
                out.push((canon, bytes));
            } else {
                *skipped = (*skipped).saturating_add(1);
            }
        } else if meta.is_dir() {
            let Ok(read_dir) = fs::read_dir(&current) else {
                *skipped = (*skipped).saturating_add(1);
                continue;
            };
            let mut children: Vec<PathBuf> = read_dir
                .filter_map(|res| res.ok().map(|e| e.path()))
                .filter(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .is_none_or(|name| name != ".git" && name != "target")
                })
                .collect();
            children.sort();
            for child in children {
                queue.push_back(child);
            }
        }
    }
}

fn make_context_candidate_with_rel(
    rel: String,
    body: String,
    revision: ContentRevision,
    critical: bool,
) -> ContextCandidate {
    ContextCandidate {
        ref_id: rel.clone(),
        locator: format!("{rel}#L1"),
        source_location: rel,
        critical,
        body,
        revision,
        origin: if critical {
            "seed".to_string()
        } else {
            "candidate".to_string()
        },
        kind: ContextCandidateKind::SourceExcerpt,
    }
}

fn context_pack_result_to_value(
    result: &ContextPackResult,
) -> Result<Value, (i64, String, Option<Value>)> {
    let mut val = serde_json::to_value(result).map_err(|e| {
        (
            -32603,
            format!("Failed to serialize context pack: {e}"),
            None,
        )
    })?;
    if let Some(obj) = val.as_object_mut() {
        obj.insert("read_only".to_string(), json!(true));
    }
    Ok(val)
}

fn extract_distinct_identifiers(text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut buf = String::new();
    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            buf.push(ch.to_ascii_lowercase());
        } else if buf.len() >= 4 {
            out.insert(std::mem::take(&mut buf));
        } else {
            buf.clear();
        }
    }
    if buf.len() >= 4 {
        out.insert(buf);
    }
    out
}

fn detect_unresolved_references(text: &str, known_rels: &BTreeSet<String>) -> Vec<String> {
    let mut missing = BTreeSet::new();
    for token in text.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '"' | '\'' | ',' | ';' | '(' | ')' | '[' | ']' | '<' | '>'
            )
    }) {
        let trimmed = token.trim_matches(|c: char| matches!(c, '.' | ':'));
        if trimmed.len() < 3 || !trimmed.contains(['/', '.']) {
            continue;
        }
        let normalized = trimmed.trim_start_matches("./").replace('\\', "/");
        let looks_like_file_ref = normalized.contains('/')
            || normalized.ends_with(".json")
            || normalized.ends_with(".md")
            || normalized.ends_with(".txt")
            || normalized.ends_with(".csv")
            || normalized.ends_with(".rs")
            || normalized.ends_with(".xlsx");
        if !looks_like_file_ref {
            continue;
        }
        let known = known_rels.iter().any(|r| {
            r == &normalized || r.rsplit('/').next().is_some_and(|base| base == normalized)
        });
        if !known {
            missing.insert(normalized);
        }
    }
    missing.into_iter().collect()
}

fn rpc_error(id: Option<Value>, code: i64, message: &str) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    })
    .to_string()
}

fn rpc_error_with_data(id: Option<Value>, code: i64, message: &str, data: Option<Value>) -> String {
    let mut err_obj = json!({
        "code": code,
        "message": message
    });
    if let Some(d) = data {
        if let Some(map) = err_obj.as_object_mut() {
            map.insert("data".to_string(), d);
        }
    }
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": err_obj
    })
    .to_string()
}

/// Whether `name` is one of the three high-leverage intent tools.
fn is_high_leverage_tool(name: &str) -> bool {
    HIGH_LEVERAGE_TOOL_NAMES.contains(&name)
}

/// Return metadata-only `structuredContent` for default Markdown replies of
/// high-leverage tools, while preserving the full payload for `format: "json"`,
/// for P8A read-only discovery tools, and for legacy/gateway tools.
fn high_leverage_structured_content(method_or_name: &str, args: &Value, payload: Value) -> Value {
    if is_high_leverage_tool(method_or_name)
        && !crate::p8a_tools::is_p8a_readonly_tool(method_or_name)
        && !parse_output_format(args.get("format")).unwrap_or(false)
    {
        let mut summary = crate::lean_render::build_lean_structured_summary(&payload);
        if matches!(method_or_name, "diffspan_storage" | "diffspan_cleanup") {
            let storage_keys = [
                "root",
                "redact_paths",
                "redact_paths_enforced",
                "total_scanned_bytes",
                "estimated_reclaimable_bytes",
                "buckets",
                "concise_next_step",
                "duplicate_summary",
                "worktrees",
                "residual_preview",
                "mode",
                "preview_only",
                "no_files_modified",
            ];
            if let (Some(target), Some(source)) = (summary.as_object_mut(), payload.as_object()) {
                for key in storage_keys {
                    if let Some(value) = source.get(key) {
                        target.insert(key.to_string(), value.clone());
                    }
                }
            }
        }
        summary
    } else {
        payload
    }
}

/// Whether `name` is any callable tool (legacy 11, high-leverage/P8A, `@ds` gateway 3, or canvas 2).
fn is_known_tool(name: &str) -> bool {
    STDIO_TOOL_NAMES.contains(&name)
        || HIGH_LEVERAGE_TOOL_NAMES.contains(&name)
        || P8A_WRITE_TOOL_NAMES.contains(&name)
        || crate::ds_gateway::DS_GATEWAY_TOOL_NAMES.contains(&name)
        || crate::canvas_session::CANVAS_TOOL_NAMES.contains(&name)
}

/// Stable identifier string for a [`ToolProfile`].
fn tool_profile_name(profile: ToolProfile) -> &'static str {
    match profile {
        ToolProfile::HighLeverage3 => "high-leverage",
        ToolProfile::HighLeverage5 => "high-leverage-5",
        ToolProfile::Legacy11 => "legacy",
        ToolProfile::FullCompatible14 => "full",
        ToolProfile::DsGateway => "ds-gateway",
    }
}

/// Strict dispatch allowlist matching the exact tools advertised by `tools/list`
/// for each [`ToolProfile`].
fn is_tool_allowed_in_profile(profile: ToolProfile, name: &str) -> bool {
    match profile {
        ToolProfile::HighLeverage3 => HIGH_LEVERAGE_TOOL_NAMES.contains(&name),
        ToolProfile::HighLeverage5 => HIGH_LEVERAGE_5_TOOL_NAMES.contains(&name),
        ToolProfile::Legacy11 => STDIO_TOOL_NAMES.contains(&name),
        ToolProfile::FullCompatible14 => {
            STDIO_TOOL_NAMES.contains(&name)
                || HIGH_LEVERAGE_TOOL_NAMES.contains(&name)
                || P8A_WRITE_TOOL_NAMES.contains(&name)
                || crate::canvas_session::CANVAS_TOOL_NAMES.contains(&name)
        }
        ToolProfile::DsGateway => {
            HIGH_LEVERAGE_TOOL_NAMES.contains(&name)
                || crate::ds_gateway::DS_GATEWAY_TOOL_NAMES.contains(&name)
                || P8A_WRITE_TOOL_NAMES.contains(&name)
                || crate::canvas_session::CANVAS_TOOL_NAMES.contains(&name)
        }
    }
}

/// Structured JSON-RPC error returned when a caller invokes a known tool
/// outside the active `--tool-profile` allowlist.
fn profile_denied_error(profile: ToolProfile, name: &str) -> (i64, String, Option<Value>) {
    let profile_name = tool_profile_name(profile);
    (
        -32601,
        format!("Tool `{name}` is not permitted under active tool profile `{profile_name}`"),
        Some(json!({
            "abort_reason": "tool_profile_denied",
            "tool_profile": profile_name,
            "tool": name,
        })),
    )
}

/// Classify a file into one of the seven documented Office/document/archive
/// formats (`docx`, `doc`, `xlsx`, `xlsm`, `pptx`, `pdf`, `zip`) by extension
/// first, then container signature bytes when available.
fn known_office_or_archive_format(path: &Path, bytes: Option<&[u8]>) -> Option<&'static str> {
    if let Some(ext) = path.extension().and_then(|ext| ext.to_str()) {
        match ext.to_ascii_lowercase().as_str() {
            "docx" => return Some("docx"),
            "doc" => return Some("doc"),
            "xlsx" => return Some("xlsx"),
            "xlsm" => return Some("xlsm"),
            "pptx" => return Some("pptx"),
            "pdf" => return Some("pdf"),
            "zip" => return Some("zip"),
            _ => {}
        }
    }
    let head = bytes?;
    if head.starts_with(b"%PDF-") {
        return Some("pdf");
    }
    if head.starts_with(b"PK\x03\x04") {
        return match diff_sdk::fts5_extract::sniff_zip_container_format(head) {
            "document" => Some("docx"),
            "xlsx" => Some("xlsx"),
            _ => Some("zip"),
        };
    }
    if head.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1])
        && diff_sdk::fts5_extract::extract_office_structural_coverage_flags(path, head).doc_kind
            == "doc"
    {
        return Some("doc");
    }
    None
}

/// Honest per-format capability and limitation metadata shared across
/// `diffspan_diff`, `diffspan_drafts`, and `diffspan_investigate`.
fn format_coverage_value(kind: &str) -> Value {
    let (diff_mode, drafts_mode, investigate_mode, partial, limitations) = match kind {
        "docx" => (
            "document_comparator",
            "extracted_visible_text",
            "extracted_visible_text",
            true,
            "Embedded images, drawing layout, and unsupported OOXML structures are not compared or searched",
        ),
        "doc" => (
            "document_comparator",
            "extracted_visible_text",
            "extracted_visible_text",
            true,
            "Word 97-2003 visible text and headers/footers only; Word 6.0/95 is partial (body text only), encrypted .doc files fail closed, and embedded images or visual layout are not covered",
        ),
        "xlsx" => (
            "workbook_comparator",
            "flattened_display_values",
            "flattened_display_values",
            true,
            "Flattened row display values omit column coordinates, formulas, formatting, and non-text workbook objects",
        ),
        "xlsm" => (
            "workbook_comparator",
            "flattened_display_values",
            "flattened_display_values",
            true,
            "VBA/macro streams are not extracted; flattened row display values omit column coordinates, formulas, and formatting",
        ),
        "pptx" => (
            "archive_comparator",
            "extracted_slide_text",
            "extracted_slide_text",
            true,
            "Slide/notes text only; embedded images, visual layout, charts, and non-text elements are not searched or verified",
        ),
        "pdf" => (
            "document_comparator",
            "extractable_page_text",
            "extractable_page_text",
            true,
            "Extractable text layer plus local pure-Rust offline Chinese/English (PaddleOCR PP-OCRv5/v4) and Latin (ocrs) OCR for image-only scanned pages when DIFFSPAN_OCR_MODEL_DIR models are installed; missing or corrupt models, missing dictionary, or empty OCR output fail closed as partial coverage; on hybrid pages with a text layer, embedded images outside the text layer (stamps/charts) and visual layout are not covered",
        ),
        "zip" => (
            "archive_comparator",
            "unsupported_archive_content",
            "unsupported_archive_content",
            true,
            "Generic ZIP archive contents are not extracted for text search or draft-removal assessment",
        ),
        _ => (
            "unknown",
            "unknown",
            "unknown",
            true,
            "Format coverage is unknown",
        ),
    };
    json!({
        "format": kind,
        "diff_mode": diff_mode,
        "drafts_mode": drafts_mode,
        "investigate_mode": investigate_mode,
        "partial": partial,
        "limitations": limitations,
    })
}

/// Render `! format coverage notes:` lines from the canonical `format_coverage`
/// map (populated by [`format_coverage_value`]) so `diffspan_diff`,
/// `diffspan_investigate`, and `diffspan_drafts` share one source of truth.
fn format_coverage_notes_lines(format_coverage: &BTreeMap<String, Value>) -> String {
    let mut out = String::new();
    for (kind, entry) in format_coverage {
        let limitations = entry
            .get("limitations")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .unwrap_or("Format coverage is partial");
        out.push_str(&format!(
            "! format coverage notes: {kind} ({limitations})\n"
        ));
    }
    out
}

/// Compact MCP tool schemas for the high-leverage intent, verification, and
/// read-only storage/cleanup preview tools, plus the P8A read-only tools.
fn high_leverage_tool_definitions() -> Vec<Value> {
    let mut tools = vec![
        json!({
            "name": "diffspan_diff",
            "description": "Call FIRST before writing ad-hoc scripts to compare Excel workbooks (cell-level), CSV tables (row-level), PDFs (page-level), Office/Word docs, JSON/config, or text files. Strictly read-only byte/structured verification with automatic format detection; reports where coverage is partial instead of guessing equality. Pass left and right as exact relative paths with file extensions inside allowed_root. Default output is lean Markdown with a compact structuredContent; pass format \"json\" for the full structured result.",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "left": {
                        "type": "string",
                        "description": "Left input as an exact relative file or directory path inside allowed_root, including the file extension (for example \"report.xlsx\" or \"data\"); must be the same kind (file or directory) as right."
                    },
                    "right": {
                        "type": "string",
                        "description": "Right input as an exact relative file or directory path inside allowed_root, including the file extension; must be the same kind (file or directory) as left."
                    },
                    "mode": {
                        "type": "string",
                        "enum": ["quick", "exact", "semantic"],
                        "description": "Comparison mode: \"quick\" trusts matching metadata/bytes, \"exact\" compares byte-for-byte, and \"semantic\" compares format-aware content (default for xlsx/csv/sqlite/parquet/image)."
                    },
                    "key": {
                        "type": "string",
                        "description": "CSV key column name for keyed reconciliation (defaults to the first header column); values should be unique in both CSV files."
                    },
                    "tolerance": {
                        "type": "string",
                        "description": "Optional decimal string tolerance for numeric CSV values, for example \"0.05\"; omit for exact text comparison."
                    },
                    "format": {
                        "type": "string",
                        "enum": ["markdown", "json"],
                        "description": "Output format: \"markdown\" (default) returns lean line-anchored Markdown with metadata-only structuredContent; \"json\" returns the full structured result for use with cursor/page_size."
                    },
                    "cursor": {
                        "type": "string",
                        "description": "Opaque pagination cursor returned by a previous diffspan_diff page; pass it to fetch the next page."
                    },
                    "page_size": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Maximum number of change or directory entries per page when paginating; must be a positive integer."
                    }
                },
                "required": ["left", "right"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "diffspan_investigate",
            "description": "Call FIRST when searching a workspace for stale values, missed edits, or exact line-anchored evidence across files instead of ad-hoc grep/find shell scripts. Strictly read-only bounded cross-file search inside allowed_root that returns path:line excerpts with match-centered windows under budget_bytes and honestly reports partial coverage. Default output is lean Markdown with a compact structuredContent; pass format \"json\" for the full hits array.",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "change_or_query": {
                        "type": "string",
                        "description": "Search phrase, symbol, or change description to locate across files inside allowed_root; matched by full phrase and by individual query tokens."
                    },
                    "budget_bytes": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Maximum byte budget for returned excerpts (default 4096); lower it to keep the Markdown response small."
                    },
                    "format": {
                        "type": "string",
                        "enum": ["markdown", "json"],
                        "description": "Output format: \"markdown\" (default) returns lean path:line excerpts with metadata-only structuredContent; \"json\" returns the full hits array."
                    }
                },
                "required": ["change_or_query"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "diffspan_drafts",
            "description": "Call FIRST before deleting or merging competing draft/version files: proves what is unique to each draft and blocks content-losing deletions. Strictly read-only multi-draft unique-paragraph and removal-safety check in one round over draft files or a controlled directory inside allowed_root (directory expansion is bounded and skips symlinks, cloud placeholders, and sensitive files). Reports grouped duplicates, unique content locations, and blocked removals. Default output is lean Markdown with a compact structuredContent; pass format \"json\" for full group and removal reports.",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "paths": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Array of exact relative draft file paths (with extensions) or controlled directory paths inside allowed_root; directories are expanded with a bounded deterministic scan that skips symlinks, cloud placeholders, and sensitive files."
                    },
                    "format": {
                        "type": "string",
                        "enum": ["markdown", "json"],
                        "description": "Output format: \"markdown\" (default) returns grouped drafts, unique content, and blocked removals with metadata-only structuredContent; \"json\" returns full group and removal reports."
                    }
                },
                "required": ["paths"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "diffspan_storage",
            "description": "Call FIRST before running du/find to inspect disk usage, C-drive/user-dir space, ~/.codex/~/.claude/agent caches, or linked git worktrees. Strictly read-only one-call storage scan that returns grouped bucket counts and bytes (clearable, keep/protected, history, work, unknown/needs_review), estimated_reclaimable_bytes, linked git worktree safety states, optional app residual preview, and a concise_next_step. Never deletes, quarantines, or mutates files. Default output is compact Markdown with structured conclusions; pass format \"json\" for the full report.",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Optional directory path inside allowed_root to scan; defaults to the primary allowed root when omitted. Relative paths resolve inside an authorized root."
                    },
                    "include_residuals": {
                        "type": "boolean",
                        "default": false,
                        "description": "Include the optional read-only app residual preview scoped to the scanned root."
                    },
                    "include_agent_dirs": {
                        "type": "boolean",
                        "default": true,
                        "description": "Include recognized agent directory and cache findings such as .codex, .claude, and .npm caches."
                    },
                    "include_worktrees": {
                        "type": "boolean",
                        "default": true,
                        "description": "Include linked Git worktree safety findings (read-only; excludes .git internals)."
                    },
                    "redact_paths": {
                        "type": "boolean",
                        "default": false,
                        "description": "Redact host paths in the report while keeping relative findings readable."
                    },
                    "format": {
                        "type": "string",
                        "enum": ["markdown", "json"],
                        "description": "Output format: \"markdown\" (default) returns a compact conclusion with structured buckets/worktrees; \"json\" returns the full structured report."
                    }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "diffspan_cleanup",
            "description": "Call FIRST before deleting or cleaning any build directory (node_modules, target, .cache, .venv), agent cache, duplicate files, worktree, or app residuals. Strictly read-only preview (mode \"preview\", the default); never deletes files; protects auth/config/work-products and excludes .git/ internals. Any non-preview or destructive mode is refused with a clear error and no files are modified. Returns the same grouped buckets (clearable, keep/protected, history, work, unknown/needs_review), estimated_reclaimable_bytes, linked worktree safety states, optional residual preview, and concise_next_step as diffspan_storage.",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "mode": {
                        "type": "string",
                        "enum": ["preview"],
                        "default": "preview",
                        "description": "Cleanup mode. Only \"preview\" (read-only) is enabled; any other mode is refused without modifying files."
                    },
                    "path": {
                        "type": "string",
                        "description": "Optional directory path inside allowed_root to preview; defaults to the primary allowed root when omitted."
                    },
                    "include_residuals": {
                        "type": "boolean",
                        "default": false,
                        "description": "Include the optional read-only app residual preview scoped to the scanned root."
                    },
                    "include_agent_dirs": {
                        "type": "boolean",
                        "default": true,
                        "description": "Include recognized agent directory and cache findings such as .codex, .claude, and .npm caches."
                    },
                    "include_worktrees": {
                        "type": "boolean",
                        "default": true,
                        "description": "Include linked Git worktree safety findings (read-only; excludes .git internals)."
                    },
                    "redact_paths": {
                        "type": "boolean",
                        "default": false,
                        "description": "Redact host paths in the report while keeping relative findings readable."
                    },
                    "format": {
                        "type": "string",
                        "enum": ["markdown", "json"],
                        "description": "Output format: \"markdown\" (default) returns a compact read-only preview; \"json\" returns the full structured preview report."
                    }
                },
                "additionalProperties": false
            }
        }),
    ];

    tools.extend(crate::p8a_tools::p8a_readonly_tool_definitions());
    tools
}

/// Parse an optional boolean tool argument with a default.
fn parse_bool_param(
    params: &Value,
    key: &str,
    default: bool,
) -> Result<bool, (i64, String, Option<Value>)> {
    match params.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(value)) => Ok(*value),
        Some(_) => Err((
            -32602,
            format!("Invalid params: `{key}` must be a boolean"),
            None,
        )),
    }
}

/// Render a compact Markdown storage/cleanup conclusion from the report payload.
#[cfg(feature = "directory")]
fn render_storage_scan_markdown(payload: &Value, cleanup_preview: bool) -> String {
    let title = if cleanup_preview {
        "diffspan_cleanup"
    } else {
        "diffspan_storage"
    };
    let mut out = format!("== {title}: read-only preview, no files modified ==\n");
    out.push_str(&format!(
        "root: {}\n",
        payload["root"].as_str().unwrap_or("<unknown>")
    ));
    out.push_str(&format!(
        "total_scanned_bytes: {}\n",
        payload["total_scanned_bytes"].as_u64().unwrap_or(0)
    ));
    out.push_str(&format!(
        "estimated_reclaimable_bytes: {}\n",
        payload["estimated_reclaimable_bytes"].as_u64().unwrap_or(0)
    ));
    out.push_str("buckets:\n");
    for (key, label) in [
        ("clearable", "clearable"),
        ("keep", "keep/protected"),
        ("history", "history"),
        ("work", "work"),
        ("unknown", "unknown/needs_review"),
    ] {
        let bytes = payload["buckets"][key]["bytes"].as_u64().unwrap_or(0);
        let count = payload["buckets"][key]["count"].as_u64().unwrap_or(0);
        out.push_str(&format!("- {label}: {bytes} bytes ({count} files)\n"));
    }
    if let Some(worktrees) = payload.get("worktrees").and_then(Value::as_array) {
        if worktrees.is_empty() {
            out.push_str("git worktrees: none detected\n");
        } else {
            out.push_str("git worktrees:\n");
            for worktree in worktrees {
                out.push_str(&format!(
                    "- {} [{}] branch={} size_bytes={} safe_to_remove={} dirty={} uncommitted={} unpushed={} merged={} - {}\n",
                    worktree["path"].as_str().unwrap_or(""),
                    if worktree["is_main"].as_bool().unwrap_or(false) {
                        "main"
                    } else {
                        "linked"
                    },
                    worktree["branch"].as_str().unwrap_or("unknown"),
                    worktree["size_bytes"].as_u64().unwrap_or(0),
                    worktree["safe_to_remove"].as_bool().unwrap_or(false),
                    worktree["dirty"].as_bool().unwrap_or(false),
                    worktree["uncommitted_count"].as_u64().unwrap_or(0),
                    worktree["unpushed_commits"].as_u64().unwrap_or(0),
                    worktree["merged"].as_bool().unwrap_or(false),
                    worktree["reason"].as_str().unwrap_or(""),
                ));
            }
        }
    }
    out.push_str(&format!(
        "duplicates: groups={} candidates={} reclaimable_bytes={} complete={}\n",
        payload["duplicate_summary"]["group_count"]
            .as_u64()
            .unwrap_or(0),
        payload["duplicate_summary"]["candidate_file_count"]
            .as_u64()
            .unwrap_or(0),
        payload["duplicate_summary"]["reclaimable_bytes"]
            .as_u64()
            .unwrap_or(0),
        payload["duplicate_summary"]["complete"]
            .as_bool()
            .unwrap_or(false),
    ));
    if let Some(residual) = payload.get("residual_preview").filter(|v| v.is_object()) {
        out.push_str(&format!(
            "residual_preview: platform={} candidates={} safe_cache_bytes={} orphan_residual_bytes={} protected_or_active={} host_paths_redacted={}\n",
            residual["platform"].as_str().unwrap_or("unknown"),
            residual["candidate_count"].as_u64().unwrap_or(0),
            residual["safe_cache_bytes"].as_u64().unwrap_or(0),
            residual["orphan_residual_bytes"].as_u64().unwrap_or(0),
            residual["protected_or_active_count"].as_u64().unwrap_or(0),
            residual["host_paths_redacted"].as_bool().unwrap_or(false),
        ));
        if let Some(candidates) = residual.get("candidates").and_then(Value::as_array) {
            for candidate in candidates {
                out.push_str(&format!(
                    "- {} [{}] bytes={} preselected={}\n",
                    candidate["display_path"].as_str().unwrap_or(""),
                    candidate["risk_tier"].as_str().unwrap_or("unknown"),
                    candidate["bytes"].as_u64().unwrap_or(0),
                    candidate["preselected"].as_bool().unwrap_or(false),
                ));
            }
        }
    }
    out.push_str(&format!(
        "concise_next_step: {}\n",
        payload["concise_next_step"].as_str().unwrap_or("")
    ));
    out.trim_end().to_string()
}

/// Parse the optional `format` argument: `false` for Markdown (default),
/// `true` for full JSON.
fn parse_output_format(value: Option<&Value>) -> Result<bool, (i64, String, Option<Value>)> {
    match value {
        None | Some(Value::Null) => Ok(false),
        Some(Value::String(text)) => {
            let trimmed = text.trim();
            if trimmed.is_empty()
                || trimmed.eq_ignore_ascii_case("markdown")
                || trimmed.eq_ignore_ascii_case("md")
            {
                Ok(false)
            } else if trimmed.eq_ignore_ascii_case("json") {
                Ok(true)
            } else {
                Err((
                    -32602,
                    format!("Invalid params: unknown format `{text}`"),
                    Some(json!({"hint": "use format \"markdown\" or \"json\""})),
                ))
            }
        }
        Some(_) => Err((
            -32602,
            "Invalid params: `format` must be a string".to_string(),
            Some(json!({"hint": "use format \"markdown\" or \"json\""})),
        )),
    }
}

/// Append an actionable hint to an RPC failure tuple.
fn add_hint(error: (i64, String, Option<Value>), hint: &str) -> (i64, String, Option<Value>) {
    let (code, message, data) = error;
    let data = match data {
        Some(Value::Object(mut map)) => {
            map.insert("hint".to_string(), json!(hint));
            Some(Value::Object(map))
        }
        Some(other) => Some(other),
        None => Some(json!({"hint": hint})),
    };
    (code, format!("{message} Hint: {hint}"), data)
}

/// Actionable fix hint for an SDK or engine error code.
fn actionable_hint_for_error(code: &str) -> &'static str {
    match code {
        "read_error" => {
            "check the path exists inside allowed_root and is readable; pass paths relative to the root"
        }
        "decode_error" => {
            "verify the file encoding/format, or pass mode \"exact\" for byte-level comparison"
        }
        "unsupported_format" => {
            "use a supported format/mode combination (text, csv, xlsx, sqlite, parquet, image, local_directory)"
        }
        "invalid_request" => {
            "check required arguments (left, right) and CSV key/column/tolerance values"
        }
        "limit_exceeded" => "reduce input size or raise max_response_bytes / request limits",
        "ambiguous_key" => "choose a key column whose values are unique in both CSV inputs",
        _ => "inspect the error details and adjust the arguments",
    }
}

/// Snake-case name of an engine [`diff_core::ErrorCode`].
fn engine_error_code_str(code: diff_core::ErrorCode) -> &'static str {
    match code {
        diff_core::ErrorCode::UnsupportedFormat => "unsupported_format",
        diff_core::ErrorCode::DecodeError => "decode_error",
        diff_core::ErrorCode::AmbiguousKey => "ambiguous_key",
        diff_core::ErrorCode::LimitExceeded => "limit_exceeded",
        diff_core::ErrorCode::ReadError => "read_error",
        diff_core::ErrorCode::StaleRevision => "stale_revision",
        diff_core::ErrorCode::InvalidCursor => "invalid_cursor",
        diff_core::ErrorCode::InvalidRule => "invalid_rule",
        diff_core::ErrorCode::InvalidRequest => "invalid_request",
    }
}

/// Auto-detect the comparison format of two file inputs from extension and
/// leading content bytes.
fn detect_file_format(left: &Path, right: &Path) -> &'static str {
    for path in [left, right] {
        let extension = path
            .extension()
            .and_then(|ext| ext.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        match extension.as_str() {
            "csv" => return "csv",
            "xlsx" | "xlsm" | "xls" | "xlsb" | "ods" => return "xlsx",
            "docx" | "pdf" | "pptx" | "doc" => return "document",
            "zip" | "tar" | "tgz" => return "archive",
            "sqlite" | "sqlite3" | "db" => return "sqlite",
            "parquet" => return "parquet",
            "png" | "bmp" | "jpg" | "jpeg" | "ppm" => return "image",
            _ => {}
        }
    }
    fn sniff(path: &Path) -> Option<&'static str> {
        use std::io::Read as _;
        let mut file = fs::File::open(path).ok()?;
        let mut buffer = [0u8; 16];
        let read = file.read(&mut buffer).ok()?;
        let head = &buffer[..read];
        if head.starts_with(b"\x89PNG\r\n\x1a\n")
            || head.starts_with(b"BM")
            || head.starts_with(&[0xFF, 0xD8, 0xFF])
            || head.starts_with(b"P6")
            || head.starts_with(b"P3")
        {
            return Some("image");
        }
        if head.starts_with(b"SQLite format 3\0") {
            return Some("sqlite");
        }
        if head.starts_with(b"PAR1") {
            return Some("parquet");
        }
        if head.starts_with(b"%PDF-") {
            return Some("document");
        }
        if head.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) {
            if let Ok(bytes) = read_file_bounded(path, MAX_SAMPLE_FILE_BYTES as u64) {
                if diff_sdk::fts5_extract::extract_office_structural_coverage_flags(path, &bytes)
                    .doc_kind
                    == "doc"
                {
                    return Some("document");
                }
            }
        }
        if head.starts_with(b"PK\x03\x04") {
            let fmt = read_file_bounded(path, MAX_SAMPLE_FILE_BYTES as u64)
                .ok()
                .map(|bytes| diff_sdk::fts5_extract::sniff_zip_container_format(&bytes))
                .unwrap_or("archive");
            return Some(fmt);
        }
        None
    }
    if let Some(format) = sniff(left).or_else(|| sniff(right)) {
        return format;
    }
    if probe_utf8_file(left) && probe_utf8_file(right) {
        "text"
    } else {
        "bytes"
    }
}

/// Parse the header row of CSV bytes using the `csv` crate.
fn parse_csv_header(bytes: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(bytes);
    let clean: &str = text.strip_prefix('\u{FEFF}').unwrap_or(&text);
    let mut reader = csv::ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .from_reader(clean.as_bytes());
    let Some(Ok(record)) = reader.records().next() else {
        return Vec::new();
    };
    record
        .iter()
        .map(|cell| cell.trim().to_string())
        .filter(|cell| !cell.is_empty())
        .collect()
}

/// Mask configured sensitive CSV columns in every data record, preserving
/// RFC-4180 quoting and multiline quoted fields via the `csv` crate.
fn mask_csv_lines(text: &str, sensitive_columns: &[String]) -> Vec<String> {
    let clean = text.strip_prefix('\u{FEFF}').unwrap_or(text);
    let mut reader = csv::ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .from_reader(clean.as_bytes());
    let mut lines: Vec<String> = Vec::new();
    let mut sensitive_indices: Vec<usize> = Vec::new();
    for (record_index, record) in reader.records().enumerate() {
        let Ok(record) = record else {
            continue;
        };
        let mut fields: Vec<String> = record.iter().map(str::to_string).collect();
        if record_index == 0 {
            sensitive_indices = fields
                .iter()
                .enumerate()
                .filter(|(_, column)| {
                    let name = column.trim();
                    sensitive_columns
                        .iter()
                        .any(|sensitive| sensitive.eq_ignore_ascii_case(name))
                })
                .map(|(column_index, _)| column_index)
                .collect();
        } else if !sensitive_indices.is_empty() {
            for &column_index in &sensitive_indices {
                if let Some(cell) = fields.get_mut(column_index) {
                    *cell = REDACTED.to_string();
                }
            }
        }
        if let Some(serialized) = serialize_csv_record(&fields) {
            lines.push(serialized);
        }
    }
    lines
}

/// Serialize one CSV record into a single RFC-4180 line without its trailing
/// record terminator.
fn serialize_csv_record(fields: &[String]) -> Option<String> {
    let mut writer = csv::WriterBuilder::new().from_writer(Vec::new());
    writer
        .write_record(fields.iter().map(String::as_str))
        .ok()?;
    let bytes = writer.into_inner().ok()?;
    let serialized = String::from_utf8(bytes).ok()?;
    Some(serialized.trim_end_matches(['\r', '\n']).to_string())
}

/// Deterministic FNV-1a 64-bit hash used for candidate deduplication.
fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Deterministic sorted file listing for investigation scans.
fn collect_investigation_entries(root: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(directory) = stack.pop() {
        let Ok(read_dir) = fs::read_dir(&directory) else {
            continue;
        };
        let mut children: Vec<PathBuf> = read_dir
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_none_or(|name| name != ".git" && name != "target")
            })
            .collect();
        children.sort();
        for child in children.into_iter().rev() {
            let rel = child.strip_prefix(root).unwrap_or(&child);
            if is_sensitive_secret_path(rel) {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&child) else {
                continue;
            };
            if meta.file_type().is_symlink() || crate::path_hints::is_cloud_placeholder(&meta) {
                continue;
            }
            if meta.is_dir() {
                stack.push(child);
            } else if meta.is_file() {
                files.push(child);
            }
        }
    }
    files.sort();
    files
}

/// One matched line returned by `diffspan_investigate`.
struct InvestigationHit {
    /// Path relative to `allowed_root` (forward slashes).
    rel_path: String,
    /// 1-based line number.
    line: usize,
    /// Sanitized excerpt.
    excerpt: String,
    /// Match score used for ordering.
    score: usize,
}

/// Extract lowercase query tokens for line matching.
fn query_tokens(query_lower: &str) -> Vec<String> {
    let mut tokens: Vec<String> = Vec::new();
    let mut current = String::new();
    for ch in query_lower.chars() {
        if ch.is_alphanumeric() || ch == '_' {
            current.push(ch);
        } else if !current.is_empty() {
            let token = std::mem::take(&mut current);
            if token.chars().count() >= 2 && !tokens.contains(&token) {
                tokens.push(token);
            }
        }
    }
    if !current.is_empty() && current.chars().count() >= 2 && !tokens.contains(&current) {
        tokens.push(current);
    }
    if tokens.is_empty() {
        tokens.push(query_lower.to_string());
    }
    tokens
}

/// Collapse whitespace runs and truncate to `max_chars` characters on a
/// UTF-8 character boundary.
fn sanitize_excerpt(text: &str, max_chars: usize) -> String {
    crate::lean_render::sanitize_excerpt(text, max_chars, &redact_secret_patterns)
}

/// Position label (`head`, `middle`, `tail`, `cell`) for one unique unit.
fn unique_unit_position(unit: &UniqueContentUnit) -> &'static str {
    match unit.kind {
        UniqueUnitKind::TrailingParagraph => "tail",
        UniqueUnitKind::CsvCell => "cell",
        UniqueUnitKind::UniqueParagraph => {
            if unit.line == Some(1) {
                "head"
            } else {
                "middle"
            }
        }
    }
}

/// Return the display content of a unique unit with sensitive CSV columns
/// masked.
fn masked_unit_content(unit: &UniqueContentUnit, sensitive_columns: &[String]) -> String {
    if unit.kind == UniqueUnitKind::CsvCell {
        let sensitive_column = unit
            .original_content
            .split_once('.')
            .map(|(column, _)| column)
            .filter(|column| {
                sensitive_columns
                    .iter()
                    .any(|name| name.eq_ignore_ascii_case(column))
            });
        if let Some(column) = sensitive_column {
            return format!("{column}.{REDACTED}");
        }
    }
    unit.original_content.clone()
}

/// Inject the honest metrics block at the top level and under `metrics`.
fn inject_metrics(
    payload: &mut Value,
    metrics: &ToolCallMetrics,
    elapsed_ms: u64,
    body_output_bytes: usize,
    is_non_scan_tool: bool,
) {
    let is_read_only = payload
        .get("read_only")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    if is_read_only && is_non_scan_tool {
        let metrics_value = json!({
            "read_only": true,
            "elapsed_ms": elapsed_ms,
            "body_output_bytes": body_output_bytes,
            "returned_fragments": metrics.returned_fragments,
            "redaction_mode": REDACTION_MODE,
        });
        if let Some(object) = payload.as_object_mut() {
            object.insert("read_only".to_string(), json!(true));
            object.insert("elapsed_ms".to_string(), json!(elapsed_ms));
            object.insert("body_output_bytes".to_string(), json!(body_output_bytes));
            object.insert("metrics".to_string(), metrics_value);
        }
    } else if is_read_only {
        let metrics_value = json!({
            "pre_pack_candidates": metrics.pre_pack_candidates,
            "pre_pack_total_bytes": metrics.pre_pack_total_bytes,
            "dedup_saved_bytes": metrics.dedup_saved_bytes,
            "returned_fragments": metrics.returned_fragments,
            "body_output_bytes": body_output_bytes,
            "elapsed_ms": elapsed_ms,
            "scanned_files": metrics.scanned_files,
            "skipped_files": metrics.skipped_files,
            "coverage_partial": metrics.coverage_partial,
            "read_only": true,
            "redaction_mode": REDACTION_MODE,
        });
        if let Some(object) = payload.as_object_mut() {
            if let Some(map) = metrics_value.as_object() {
                for (key, value) in map {
                    object.insert(key.clone(), value.clone());
                }
            }
            object.insert("metrics".to_string(), metrics_value);
        }
    } else {
        let metrics_value = json!({
            "read_only": false,
            "mutated": true,
            "elapsed_ms": elapsed_ms,
            "body_output_bytes": body_output_bytes,
            "returned_fragments": metrics.returned_fragments,
            "redaction_mode": REDACTION_MODE,
        });
        if let Some(object) = payload.as_object_mut() {
            object.insert("read_only".to_string(), json!(false));
            object.insert("mutated".to_string(), json!(true));
            object.insert("metrics".to_string(), metrics_value);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static TEST_COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn create_temp_dir() -> PathBuf {
        let id = TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
        let mut path = std::env::temp_dir();
        path.push(format!("diffspan_stdio_test_{}_{}", std::process::id(), id));
        fs::create_dir_all(&path).unwrap();
        path
    }

    fn cleanup_temp_dir(path: &Path) {
        let _ = fs::remove_dir_all(path);
    }

    #[test]
    fn test_initialize_success() {
        let temp_dir = create_temp_dir();
        let mut server = StdioToolServer::new(temp_dir.clone(), 1024 * 1024, vec![]).unwrap();

        let request = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": MCP_PROTOCOL_VERSION
            }
        });

        let response = server.handle_line(&request.to_string()).unwrap();
        let response_json: Value = serde_json::from_str(&response).unwrap();

        assert_eq!(
            response_json["result"]["protocolVersion"],
            MCP_PROTOCOL_VERSION
        );
        assert!(response_json["result"]["capabilities"]["tools"].is_object());

        cleanup_temp_dir(&temp_dir);
    }

    #[test]
    fn test_initialize_rejects_non_string_and_empty_protocol_version() {
        let temp_dir = create_temp_dir();
        let mut server = StdioToolServer::new(temp_dir.clone(), 1024 * 1024, vec![]).unwrap();

        let non_string = json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "initialize",
            "params": {
                "protocolVersion": 42
            }
        });
        let non_string_response: Value =
            serde_json::from_str(&server.handle_line(&non_string.to_string()).unwrap()).unwrap();
        assert_eq!(non_string_response["error"]["code"], -32602);
        assert!(non_string_response["error"]["message"]
            .as_str()
            .unwrap()
            .contains("protocolVersion"));

        let empty = json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "initialize",
            "params": {
                "protocolVersion": "   "
            }
        });
        let empty_response: Value =
            serde_json::from_str(&server.handle_line(&empty.to_string()).unwrap()).unwrap();
        assert_eq!(empty_response["error"]["code"], -32602);
        assert!(empty_response["error"]["message"]
            .as_str()
            .unwrap()
            .contains("protocolVersion"));

        cleanup_temp_dir(&temp_dir);
    }

    #[test]
    fn initialize_negotiates_older_and_newer_mcp_protocol_versions() {
        let temp_dir = create_temp_dir();
        let mut server = StdioToolServer::new(temp_dir.clone(), 1024 * 1024, vec![]).unwrap();

        for (id, requested, expected) in [
            (1, "2024-11-05", "2024-11-05"),
            (2, "2025-03-26", "2025-03-26"),
            (3, "2025-06-18", "2025-06-18"),
            (4, " 2024-11-05 ", "2024-11-05"),
        ] {
            let request = json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "initialize",
                "params": {
                    "protocolVersion": requested
                }
            });
            let response: Value =
                serde_json::from_str(&server.handle_line(&request.to_string()).unwrap()).unwrap();
            assert!(response.get("error").is_none());
            assert_eq!(response["result"]["protocolVersion"], expected);
        }

        let assert_falls_back = |server: &mut StdioToolServer, id: i64, params: Value| {
            let request = json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "initialize",
                "params": params
            });
            let response: Value =
                serde_json::from_str(&server.handle_line(&request.to_string()).unwrap()).unwrap();
            assert!(response.get("error").is_none());
            assert_ne!(response["error"]["code"], -32602);
            assert_eq!(response["result"]["protocolVersion"], MCP_PROTOCOL_VERSION);
        };
        assert_falls_back(&mut server, 5, json!({ "protocolVersion": "2025-11-25" }));
        assert_falls_back(&mut server, 6, json!({ "protocolVersion": "1999-01-01" }));
        assert_falls_back(&mut server, 7, json!({}));

        cleanup_temp_dir(&temp_dir);
    }

    #[test]
    fn test_tools_list_and_mutating_rejection() {
        let temp_dir = create_temp_dir();
        let mut server = StdioToolServer::new(temp_dir.clone(), 1024 * 1024, vec![]).unwrap();

        let list_req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/list"
        });
        let response = server.handle_line(&list_req.to_string()).unwrap();
        let response_json: Value = serde_json::from_str(&response).unwrap();
        let tools = response_json["result"]["tools"].as_array().unwrap();
        let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
        assert!(names.contains(&"compare_files"));
        assert!(names.contains(&"compare_csv"));
        assert!(names.contains(&"compare_directories"));
        assert!(names.contains(&"next_page"));

        let bad_tool = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "write_file", "arguments": {} }
        });
        let bad_resp: Value =
            serde_json::from_str(&server.handle_line(&bad_tool.to_string()).unwrap()).unwrap();
        assert_eq!(bad_resp["error"]["code"], -32601);

        cleanup_temp_dir(&temp_dir);
    }

    #[test]
    fn test_compare_files_parity_via_tools_call() {
        let temp_dir = create_temp_dir();
        let left_file = temp_dir.join("left.txt");
        let right_file = temp_dir.join("right.txt");
        fs::write(&left_file, b"alpha\nbeta\n").unwrap();
        fs::write(&right_file, b"alpha\ngamma\n").unwrap();

        let mut server = StdioToolServer::new(temp_dir.clone(), 1024 * 1024, vec![]).unwrap();
        let request = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "compare_files",
                "arguments": {
                    "left": left_file.to_str().unwrap(),
                    "right": right_file.to_str().unwrap()
                }
            }
        });

        let response: Value =
            serde_json::from_str(&server.handle_line(&request.to_string()).unwrap()).unwrap();
        let sc = &response["result"]["structuredContent"];
        assert_eq!(sc["read_only"], true);
        assert_eq!(sc["applicable"], false);
        assert_eq!(sc["status"], "completed");

        cleanup_temp_dir(&temp_dir);
    }

    #[test]
    fn test_compare_csv_with_redaction() {
        let temp_dir = create_temp_dir();
        let left_file = temp_dir.join("left.csv");
        let right_file = temp_dir.join("right.csv");

        fs::write(
            &left_file,
            b"id,name,secret-token\n1,alice,abc123\n2,bob,def456\n",
        )
        .unwrap();
        fs::write(
            &right_file,
            b"id,name,secret-token\n1,alice,xyz789\n2,bob,def456\n",
        )
        .unwrap();

        let mut server = StdioToolServer::new(
            temp_dir.clone(),
            1024 * 1024,
            vec!["secret-token".to_string()],
        )
        .unwrap();

        let request = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "compare_csv",
                "arguments": {
                    "left": left_file.to_str().unwrap(),
                    "right": right_file.to_str().unwrap(),
                    "key": "id",
                    "column": "secret-token"
                }
            }
        });

        let response = server.handle_line(&request.to_string()).unwrap();
        assert!(!response.contains("abc123"));
        assert!(!response.contains("xyz789"));
        assert!(response.contains(REDACTED));

        cleanup_temp_dir(&temp_dir);
    }

    #[test]
    fn test_redact_secret_patterns_redacts_all_key_variants_and_preserves_row_label() {
        assert_eq!(
            redact_secret_patterns("- right.csv:2: row=serde: version: 1.0 -> 1.1"),
            "- right.csv:2: row=serde: version: 1.0 -> 1.1"
        );
        let probes = [
            ("key=sk-live-SUPERSECRET123", "sk-live-SUPERSECRET123"),
            ("KEY=MYSECRET456", "MYSECRET456"),
            ("db_key=DBSECRET789", "DBSECRET789"),
            ("stripe_key=sk_live_STRIPESECRET", "sk_live_STRIPESECRET"),
            ("api_key=sk_123", "sk_123"),
            ("private_key=PRIV123", "PRIV123"),
            ("access_key=ACC123", "ACC123"),
            ("signing_key=SIGN123", "SIGN123"),
            ("secret-key=SEC123", "SEC123"),
            (r#""key": "QUOTEDSECRET666""#, "QUOTEDSECRET666"),
            ("jwt_key=JWTSECRET777", "JWTSECRET777"),
        ];
        let joined = probes
            .iter()
            .map(|(probe, _)| *probe)
            .collect::<Vec<_>>()
            .join(" ");
        let redacted = redact_secret_patterns(&joined);
        for (probe, secret) in probes {
            assert!(
                !redacted.contains(secret),
                "leaked {secret} from {probe}: {redacted}"
            );
        }
        assert!(redacted.contains(REDACTED));
        assert_eq!(
            redact_secret_patterns("password=xyz token=tok"),
            "password=[REDACTED] token=[REDACTED]"
        );
    }

    #[test]
    fn test_root_escape_rejection() {
        let temp_dir = create_temp_dir();
        let mut server = StdioToolServer::new(temp_dir.clone(), 1024 * 1024, vec![]).unwrap();

        let request = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "compare_files",
            "params": {
                "left": "../outside.txt",
                "right": "nonexistent"
            }
        });

        let response: Value =
            serde_json::from_str(&server.handle_line(&request.to_string()).unwrap()).unwrap();
        assert_eq!(response["error"]["code"], -32603);
        assert!(response["error"]["message"]
            .as_str()
            .unwrap()
            .contains("Scope violation"));

        cleanup_temp_dir(&temp_dir);
    }

    #[test]
    fn test_max_response_bytes_enforcement() {
        let temp_dir = create_temp_dir();
        let left_file = temp_dir.join("left.txt");
        let right_file = temp_dir.join("right.txt");
        let large_content = "a\n".repeat(500);
        fs::write(&left_file, &large_content).unwrap();
        fs::write(&right_file, &large_content).unwrap();

        let mut server = StdioToolServer::new(temp_dir.clone(), 100, vec![]).unwrap();
        let request = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "compare_files",
            "params": {
                "left": left_file.to_str().unwrap(),
                "right": right_file.to_str().unwrap()
            }
        });

        let response: Value =
            serde_json::from_str(&server.handle_line(&request.to_string()).unwrap()).unwrap();
        assert_eq!(response["error"]["code"], -32603);
        assert!(response["error"]["message"]
            .as_str()
            .unwrap()
            .contains("exceeds maximum size"));

        cleanup_temp_dir(&temp_dir);
    }

    #[test]
    fn test_paginated_lifecycle_and_stdio_loop() {
        let temp_dir = create_temp_dir();
        let left_file = temp_dir.join("a.txt");
        let right_file = temp_dir.join("b.txt");
        fs::write(&left_file, b"line1\nline2\n").unwrap();
        fs::write(&right_file, b"line1\nchanged\n").unwrap();

        let mut server = StdioToolServer::new(temp_dir.clone(), 1024 * 1024, vec![]).unwrap();

        let input = format!(
            "{}\n{}\n{}\n",
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": MCP_PROTOCOL_VERSION }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/list"
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "compare_files",
                    "arguments": {
                        "left": left_file.to_str().unwrap(),
                        "right": right_file.to_str().unwrap(),
                        "paginate": true
                    }
                }
            })
        );

        let mut reader = Cursor::new(input.as_bytes());
        let mut output = Vec::new();
        server.run_stdio_loop(&mut reader, &mut output).unwrap();

        let output_str = String::from_utf8(output).unwrap();
        let lines: Vec<&str> = output_str.lines().collect();
        assert_eq!(lines.len(), 3);

        let job_resp: Value = serde_json::from_str(lines[2]).unwrap();
        let job_id = job_resp["result"]["structuredContent"]["job_id"]
            .as_str()
            .expect("job_id")
            .to_string();

        // Next page, invalid cursor, release, then post-release next_page rejection.
        let page_req = json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": { "name": "next_page", "arguments": { "job_id": job_id, "wait_ms": 2000 } }
        });
        let page_resp: Value =
            serde_json::from_str(&server.handle_line(&page_req.to_string()).unwrap()).unwrap();
        assert!(page_resp.get("result").is_some());

        let bad_cursor = json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": { "name": "next_page", "arguments": { "job_id": job_id, "cursor": "bad!!!" } }
        });
        let bad_cursor_resp: Value =
            serde_json::from_str(&server.handle_line(&bad_cursor.to_string()).unwrap()).unwrap();
        assert!(bad_cursor_resp.get("error").is_some());

        let rel_req = json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": { "name": "release", "arguments": { "job_id": job_id } }
        });
        let rel_resp: Value =
            serde_json::from_str(&server.handle_line(&rel_req.to_string()).unwrap()).unwrap();
        assert!(rel_resp.get("result").is_some());

        let stale_req = json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "next_page",
            "params": { "job_id": job_id }
        });
        let stale_resp: Value =
            serde_json::from_str(&server.handle_line(&stale_req.to_string()).unwrap()).unwrap();
        assert!(stale_resp.get("error").is_some());

        let shut_req = json!({ "jsonrpc": "2.0", "id": 8, "method": "shutdown" });
        let shut_resp: Value =
            serde_json::from_str(&server.handle_line(&shut_req.to_string()).unwrap()).unwrap();
        assert!(shut_resp["result"].is_object());

        cleanup_temp_dir(&temp_dir);
    }

    #[test]
    fn test_context_pack_and_continue_session_and_root_enforcement() {
        let temp_dir = create_temp_dir();
        let sub_a = temp_dir.join("workspace_a");
        let sub_b = temp_dir.join("workspace_b");
        fs::create_dir_all(&sub_a).unwrap();
        fs::create_dir_all(&sub_b).unwrap();

        let seed_file = sub_a.join("seed.md");
        let extra_file = sub_a.join("notes.md");
        let outside_file = temp_dir.join("outside.txt");
        fs::write(&seed_file, b"retention_days policy rule\n").unwrap();
        fs::write(&extra_file, b"retention_days secondary reference detail\n").unwrap();
        fs::write(&outside_file, b"outside secret value\n").unwrap();

        let mut server = StdioToolServer::new(temp_dir.clone(), 1024 * 1024, vec![]).unwrap();

        // Out-of-scope allowed_root or seed_path traversal is rejected.
        let escape_req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "context_pack",
                "arguments": {
                    "query": "retention_days",
                    "seed_paths": ["../outside.txt"]
                }
            }
        });
        let escape_resp: Value =
            serde_json::from_str(&server.handle_line(&escape_req.to_string()).unwrap()).unwrap();
        assert!(escape_resp.get("error").is_some());

        // Paginate 1 fragment per page inside sub_a.
        let pack_req = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "context_pack",
                "arguments": {
                    "query": "retention_days",
                    "allowed_root": sub_a.to_str().unwrap(),
                    "seed_paths": [seed_file.to_str().unwrap()],
                    "candidate_roots": [sub_a.to_str().unwrap()],
                    "max_bytes": 4096,
                    "budget_fragments": 1,
                    "session_id": "sess-1"
                }
            }
        });
        let pack_resp: Value =
            serde_json::from_str(&server.handle_line(&pack_req.to_string()).unwrap()).unwrap();
        let sc = &pack_resp["result"]["structuredContent"];
        assert_eq!(sc["read_only"], true);
        assert_eq!(sc["fragments"].as_array().unwrap().len(), 1);
        let cursor = sc["continuation"]["token"].as_str().unwrap().to_string();

        // Wrong session_id is rejected without consuming cursor.
        let wrong_sess_req = json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "context_pack_continue",
                "arguments": {
                    "cursor": cursor,
                    "session_id": "sess-other"
                }
            }
        });
        let wrong_sess_resp: Value =
            serde_json::from_str(&server.handle_line(&wrong_sess_req.to_string()).unwrap())
                .unwrap();
        assert!(wrong_sess_resp.get("error").is_some());

        // Foreign server instance rejects cursor cleanly.
        let mut other_server = StdioToolServer::new(sub_b.clone(), 1024 * 1024, vec![]).unwrap();
        let foreign_resp: Value = serde_json::from_str(
            &other_server
                .handle_line(&wrong_sess_req.to_string())
                .unwrap(),
        )
        .unwrap();
        assert!(foreign_resp.get("error").is_some());

        // Same session & authorized root continues cleanly to next page.
        let cont_req = json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "context_pack_continue",
                "arguments": {
                    "cursor": cursor,
                    "allowed_root": sub_a.to_str().unwrap(),
                    "session_id": "sess-1"
                }
            }
        });
        let cont_resp: Value =
            serde_json::from_str(&server.handle_line(&cont_req.to_string()).unwrap()).unwrap();
        let cont_sc = &cont_resp["result"]["structuredContent"];
        assert_eq!(cont_sc["read_only"], true);
        assert_eq!(cont_sc["fragments"].as_array().unwrap().len(), 1);

        cleanup_temp_dir(&temp_dir);
    }

    #[test]
    fn test_search_candidates_ranks_in_root_and_blocks_cross_root() {
        let temp_dir = create_temp_dir();
        let root_a = temp_dir.join("tenant_a");
        let root_b = temp_dir.join("tenant_b");
        fs::create_dir_all(&root_a).unwrap();
        fs::create_dir_all(&root_b).unwrap();

        fs::write(
            root_a.join("policy.txt"),
            b"retention_days policy requires 30 days retention audit\n",
        )
        .unwrap();
        fs::write(root_a.join("unrelated.txt"), b"alpha beta gamma\n").unwrap();
        fs::write(
            root_b.join("leak.txt"),
            b"retention_days secret cross tenant leak\n",
        )
        .unwrap();

        let mut server = StdioToolServer::new(temp_dir.clone(), 1024 * 1024, vec![]).unwrap();
        let search_req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "search_candidates",
                "arguments": {
                    "query": "retention_days",
                    "allowed_root": root_a.to_str().unwrap(),
                    "top_k": 5
                }
            }
        });
        let resp: Value =
            serde_json::from_str(&server.handle_line(&search_req.to_string()).unwrap()).unwrap();
        let sc = &resp["result"]["structuredContent"];
        assert_eq!(sc["read_only"], true);
        assert_eq!(sc["out_of_scope_blocked"], 0);
        let matches = sc["matches"].as_array().unwrap();
        assert!(!matches.is_empty());
        assert_eq!(matches[0]["relative_path"], "policy.txt");
        assert!(!matches.iter().any(|m| m["relative_path"] == "leak.txt"));

        // Attempting to target root_b while allowed_root is root_a is rejected.
        let cross_req = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "search_candidates",
                "arguments": {
                    "query": "retention_days",
                    "allowed_root": root_a.to_str().unwrap(),
                    "candidate_roots": [root_b.to_str().unwrap()]
                }
            }
        });
        let cross_resp: Value =
            serde_json::from_str(&server.handle_line(&cross_req.to_string()).unwrap()).unwrap();
        assert!(cross_resp.get("error").is_some());

        cleanup_temp_dir(&temp_dir);
    }

    #[test]
    fn test_impact_trace_multi_hop_and_unknown_gaps() {
        let temp_dir = create_temp_dir();
        fs::write(
            temp_dir.join("schema.json"),
            b"{ \"rule\": \"retention_days\", \"downstream\": \"service.rs\", \"gap\": \"missing_rule.json\" }\n",
        )
        .unwrap();
        fs::write(
            temp_dir.join("service.rs"),
            b"const RETENTION_DAYS: u32 = 30; // references checklist.md\n",
        )
        .unwrap();
        fs::write(
            temp_dir.join("checklist.md"),
            b"# Compliance\nretention_days must match policy\n",
        )
        .unwrap();

        let mut server = StdioToolServer::new(temp_dir.clone(), 1024 * 1024, vec![]).unwrap();
        let trace_req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "impact_trace",
                "arguments": {
                    "changed_path": temp_dir.join("schema.json").to_str().unwrap(),
                    "max_hops": 3,
                    "max_fanout": 8,
                    "max_reads": 32
                }
            }
        });
        let resp: Value =
            serde_json::from_str(&server.handle_line(&trace_req.to_string()).unwrap()).unwrap();
        let sc = &resp["result"]["structuredContent"];
        assert_eq!(sc["read_only"], true);
        assert_eq!(sc["seed"], "schema.json");
        assert!(!sc["paths"].as_array().unwrap().is_empty());
        assert!(!sc["unknown_gaps"].as_array().unwrap().is_empty());
        assert_eq!(sc["coverage_complete"], false);

        cleanup_temp_dir(&temp_dir);
    }

    #[test]
    fn stdio_loop_rejects_oversized_line_without_unbounded_allocation() {
        let temp_dir = create_temp_dir();
        let mut server = StdioToolServer::new(temp_dir.clone(), 1024 * 1024, vec![]).unwrap();

        let initialize_json = json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "initialize",
            "params": { "protocolVersion": MCP_PROTOCOL_VERSION }
        });
        let oversized_line = "x".repeat(MAX_JSONRPC_LINE_BYTES + 64);
        let input = format!("{}\n{}\n", oversized_line, initialize_json);
        let mut output = Vec::new();
        server
            .run_stdio_loop(&mut Cursor::new(input.as_bytes()), &mut output)
            .unwrap();
        let output_str = String::from_utf8(output).unwrap();
        let lines: Vec<&str> = output_str.lines().collect();
        assert_eq!(lines.len(), 2);

        let oversized: Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(oversized["error"]["code"], -32600);
        assert!(oversized["error"]["message"]
            .as_str()
            .unwrap()
            .contains("exceeds maximum byte limit"));

        let initialized: Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(initialized["id"], 7);
        assert!(initialized.get("error").is_none());
        assert_eq!(
            initialized["result"]["protocolVersion"],
            MCP_PROTOCOL_VERSION
        );

        cleanup_temp_dir(&temp_dir);
    }

    #[test]
    fn parse_csv_header_handles_bom_and_quoted_commas() {
        let header = "\u{feff}\"user,id\",token,\"role\"\n1,abc,admin\n";
        assert_eq!(
            parse_csv_header(header.as_bytes()),
            vec![
                "user,id".to_string(),
                "token".to_string(),
                "role".to_string()
            ]
        );
        assert!(parse_csv_header(b"").is_empty());
    }

    #[test]
    fn mask_csv_lines_handles_multiline_secrets_and_quoted_commas() {
        let csv =
            "\u{feff}id,token,note\n1,\"secret_part1\nsecret_part2\",\"a,b\"\n2,plain,\"c,d\"\n";
        let sensitive = vec!["token".to_string()];
        let lines = mask_csv_lines(csv, &sensitive);
        assert_eq!(
            lines,
            vec![
                "id,token,note".to_string(),
                "1,[REDACTED],\"a,b\"".to_string(),
                "2,[REDACTED],\"c,d\"".to_string(),
            ]
        );
        assert!(!lines
            .iter()
            .any(|line| line.contains("secret_part1") || line.contains("secret_part2")));
    }

    #[test]
    fn test_remove_sensitive_directory_entries_recurses_into_job_result_and_adjusts_counts() {
        let mut job_status = json!({
            "job_id": "job-1",
            "status": "completed",
            "result": {
                "outcome": {
                    "kind": "directory",
                    "report": {
                        "entries": [
                            {"rel_path": "ok.txt"},
                            {"rel_path": "secrets/prod.txt"},
                            {"rel_path": ".env"}
                        ],
                        "scan_issues": [
                            {"rel_path": "ok.txt"},
                            {"rel_path": "secrets/prod.txt"}
                        ],
                        "left_before": {
                            "entries": [{"path": "ok.txt"}, {"path": ".env"}],
                            "scan_issues": [{"path": "secrets/prod.txt"}]
                        },
                        "drift": {
                            "left_changed": [
                                {"rel": "ok.txt"},
                                {"rel": "secrets/prod.txt"}
                            ],
                            "right_changed": [{"rel": ".env"}, {"rel": "ok.txt"}]
                        }
                    }
                }
            }
        });

        remove_sensitive_directory_entries(&mut job_status);

        let report = &job_status["result"]["outcome"]["report"];
        assert_eq!(report["entries"], json!([{"rel_path": "ok.txt"}]));
        assert_eq!(report["scan_issues"], json!([{"rel_path": "ok.txt"}]));
        assert_eq!(
            report["left_before"]["entries"],
            json!([{"path": "ok.txt"}])
        );
        assert_eq!(report["left_before"]["scan_issues"], json!([]));
        assert_eq!(report["drift"]["left_changed"], json!([{"rel": "ok.txt"}]));
        assert_eq!(report["drift"]["right_changed"], json!([{"rel": "ok.txt"}]));
        let serialized = job_status.to_string();
        assert!(!serialized.contains("secrets/prod.txt"));
        assert!(!serialized.contains(".env"));

        let mut next_page = json!({
            "page": {
                "items": [
                    {"rel_path": "ok.txt"},
                    {"rel_path": "secrets/prod.txt"}
                ],
                "total_changes": 2,
                "available_changes": 2
            },
            "total_changes": 2,
            "available_changes": 2
        });

        remove_sensitive_directory_entries(&mut next_page);

        let items = next_page["page"]["items"].as_array().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["rel_path"], "ok.txt");
        assert_eq!(next_page["page"]["total_changes"], json!(1));
        assert_eq!(next_page["page"]["available_changes"], json!(1));
        assert_eq!(next_page["total_changes"], json!(1));
        assert_eq!(next_page["available_changes"], json!(1));

        assert!(is_sensitive_secret_path(Path::new("secrets./missing.csv")));
        assert!(is_sensitive_secret_path(Path::new("secrets /missing.csv")));
        assert!(is_sensitive_secret_path(Path::new("vault.dsvault.")));
        assert!(!is_sensitive_secret_path(Path::new("docs/readme.md")));
    }

    fn test_crc32(bytes: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &b in bytes {
            crc ^= u32::from(b);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            }
        }
        !crc
    }

    fn test_stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for &(name, data) in entries {
            let offset = out.len() as u32;
            let crc = test_crc32(data);
            let len = data.len() as u32;
            let nlen = name.len() as u16;
            out.extend_from_slice(b"PK\x03\x04");
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&nlen.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(data);

            central.extend_from_slice(b"PK\x01\x02");
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&crc.to_le_bytes());
            central.extend_from_slice(&len.to_le_bytes());
            central.extend_from_slice(&len.to_le_bytes());
            central.extend_from_slice(&nlen.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u32.to_le_bytes());
            central.extend_from_slice(&offset.to_le_bytes());
            central.extend_from_slice(name.as_bytes());
        }
        let cd_offset = out.len() as u32;
        let cd_size = central.len() as u32;
        let count = entries.len() as u16;
        out.extend_from_slice(&central);
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    fn test_docx_bytes(paragraphs: &[&str]) -> Vec<u8> {
        let mut body = String::from(
            r#"<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>"#,
        );
        for p in paragraphs {
            body.push_str("<w:p><w:r><w:t>");
            body.push_str(p);
            body.push_str("</w:t></w:r></w:p>");
        }
        body.push_str("</w:body></w:document>");
        test_stored_zip(&[("word/document.xml", body.as_bytes())])
    }

    #[test]
    fn office_format_detection_investigate_and_drafts_work_on_docx_pptx_and_zip() {
        let root = std::env::temp_dir().join(format!(
            "diff-mcp-office-fix-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let docx_a = root.join("contract_v1.docx");
        let docx_b = root.join("contract_v2.docx");
        let noext_docx = root.join("extensionless_word");
        let zip_pkg = root.join("bundle.zip");
        let pptx_pkg = root.join("deck.pptx");

        fs::write(
            &docx_a,
            test_docx_bytes(&[
                "Shared Clause Alpha",
                "Unique Indemnification Clause Beta99",
            ]),
        )
        .unwrap();
        fs::write(&docx_b, test_docx_bytes(&["Shared Clause Alpha"])).unwrap();
        fs::write(&noext_docx, test_docx_bytes(&["Shared Clause Alpha"])).unwrap();
        fs::write(&zip_pkg, test_stored_zip(&[("readme.txt", b"hello zip")])).unwrap();
        fs::write(
            &pptx_pkg,
            test_stored_zip(&[(
                "ppt/slides/slide1.xml",
                br#"<?xml version="1.0" encoding="UTF-8"?><p:sld xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"><a:p><a:r><a:t>Quarterly Keynote TargetToken</a:t></a:r></a:p></p:sld>"#,
            )]),
        )
        .unwrap();

        // 1. detect_file_format must NOT misclassify .docx, .pptx, .zip, or extensionless DOCX as "xlsx"
        assert_eq!(detect_file_format(&docx_a, &docx_b), "document");
        assert_eq!(detect_file_format(&noext_docx, &noext_docx), "document");
        assert_eq!(detect_file_format(&zip_pkg, &zip_pkg), "archive");
        assert_eq!(detect_file_format(&pptx_pkg, &pptx_pkg), "document");
        assert_eq!(
            detect_file_format(Path::new("a.xls"), Path::new("b.xls")),
            "xlsx"
        );
        assert_eq!(
            detect_file_format(Path::new("a.xlsb"), Path::new("b.xlsb")),
            "xlsx"
        );
        assert_eq!(
            detect_file_format(Path::new("a.ods"), Path::new("b.ods")),
            "xlsx"
        );

        let mut server =
            StdioToolServer::new_high_leverage(root.clone(), 1_048_576, vec![], None).unwrap();

        // 2. diffspan_diff on .docx succeeds via "document" format
        let diff_out = server
            .run_diffspan_diff(&json!({"left": "contract_v1.docx", "right": "contract_v2.docx"}))
            .expect("diffspan_diff on docx");
        assert!(
            diff_out.markdown.contains("different"),
            "md={}",
            diff_out.markdown
        );

        // 3. diffspan_investigate finds text inside .docx and .pptx, counts .zip as unsupported, and never fabricates missed edits
        let inv_docx = server
            .run_diffspan_investigate(&json!({"change_or_query": "Beta99"}))
            .expect("investigate docx");
        assert!(
            inv_docx
                .markdown
                .contains("== diffspan_investigate: 1 hits across 1 files, 4 parsed, 0 skipped, 1 unsupported, 0 verified missed edits =="),
            "md={}",
            inv_docx.markdown
        );
        assert!(inv_docx.markdown.contains("contract_v1.docx:"));

        let inv_pptx = server
            .run_diffspan_investigate(&json!({"change_or_query": "TargetToken"}))
            .expect("investigate pptx");
        assert!(
            inv_pptx.markdown.contains("deck.pptx:"),
            "md={}",
            inv_pptx.markdown
        );

        // 4. diffspan_drafts extracts paragraphs from .docx and blocks removal of draft containing unique clause
        let drafts_out = server
            .run_diffspan_drafts(&json!({"paths": ["contract_v2.docx", "contract_v1.docx"]}))
            .expect("drafts on docx");
        assert!(
            drafts_out.markdown.contains("2 blocked from removal")
                && drafts_out.markdown.contains("Beta99"),
            "drafts_md={}",
            drafts_out.markdown
        );

        let _ = fs::remove_dir_all(&root);
    }

    fn test_minimal_xlsx_bytes(sheet_name: &str, text_value: &str) -> Vec<u8> {
        let workbook_xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="{sheet_name}" sheetId="1" r:id="rId1"/></sheets></workbook>"#
        );
        let rels_xml = r#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>"#;
        let sheet_xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>{text_value}</t></is></c></row></sheetData></worksheet>"#
        );
        test_stored_zip(&[
            ("xl/workbook.xml", workbook_xml.as_bytes()),
            ("xl/_rels/workbook.xml.rels", rels_xml.as_bytes()),
            ("xl/worksheets/sheet1.xml", sheet_xml.as_bytes()),
        ])
    }

    fn test_minimal_pdf_bytes(text: &str) -> Vec<u8> {
        let stream_body = format!("BT /F1 12 Tf 72 720 Td ({text}) Tj ET");
        let stream_obj = format!(
            "<< /Length {} >>\nstream\n{stream_body}\nendstream",
            stream_body.len()
        );
        let objects: &[(u32, &[u8])] = &[
            (1, b"<< /Type /Catalog /Pages 2 0 R >>"),
            (2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
            (3, b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>"),
            (4, stream_obj.as_bytes()),
        ];
        let mut pdf = b"%PDF-1.5\n%\xE2\xE3\xCF\xD3\n".to_vec();
        let mut offsets = Vec::with_capacity(objects.len());
        for (id, body) in objects {
            offsets.push((*id, pdf.len()));
            pdf.extend_from_slice(format!("{id} 0 obj\n").as_bytes());
            pdf.extend_from_slice(body);
            pdf.push(b'\n');
            pdf.extend_from_slice(b"endobj\n");
        }
        let xref_pos = pdf.len();
        pdf.extend_from_slice(
            format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1).as_bytes(),
        );
        for id in 1..=objects.len() as u32 {
            let off = offsets.iter().find(|(oid, _)| *oid == id).unwrap().1;
            pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
        }
        pdf.extend_from_slice(
            format!(
                "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n",
                objects.len() + 1
            )
            .as_bytes(),
        );
        pdf
    }

    #[test]
    fn mcp01_profile_dispatch_rejects_disallowed_tool_and_formats_report_honestly() {
        let root = create_temp_dir();
        let state_dir = create_temp_dir();
        fs::write(root.join("a.txt"), b"alpha\n").unwrap();
        fs::write(root.join("b.txt"), b"beta\n").unwrap();

        // 1. Strict --tool-profile enforcement on tools/call and direct JSON-RPC calls.
        let mut hl3 =
            StdioToolServer::new_high_leverage(root.clone(), 1_048_576, vec![], None).unwrap();
        for disallowed in [
            "compare_files",
            "context_pack",
            "ds_redact_context",
            "diffspan_canvas_render",
        ] {
            let via_tools_call: Value = serde_json::from_str(
                &hl3.handle_line(
                    &json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": { "name": disallowed, "arguments": {} }
                    })
                    .to_string(),
                )
                .unwrap(),
            )
            .unwrap();
            assert_eq!(
                via_tools_call["error"]["code"],
                json!(-32601),
                "{via_tools_call}"
            );
            assert_eq!(
                via_tools_call["error"]["data"]["abort_reason"],
                json!("tool_profile_denied"),
                "{via_tools_call}"
            );

            let via_direct: Value = serde_json::from_str(
                &hl3.handle_line(
                    &json!({
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": disallowed,
                        "params": {}
                    })
                    .to_string(),
                )
                .unwrap(),
            )
            .unwrap();
            assert_eq!(via_direct["error"]["code"], json!(-32601), "{via_direct}");
            assert_eq!(
                via_direct["error"]["data"]["abort_reason"],
                json!("tool_profile_denied"),
                "{via_direct}"
            );
        }

        let mut legacy = StdioToolServer::new(root.clone(), 1_048_576, vec![]).unwrap();
        let legacy_disallowed: Value = serde_json::from_str(
            &legacy.handle_line(&json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": { "name": "diffspan_diff", "arguments": {"left": "a.txt", "right": "b.txt"} }
            }).to_string())
            .unwrap(),
        )
        .unwrap();
        assert_eq!(legacy_disallowed["error"]["code"], json!(-32601));
        assert_eq!(
            legacy_disallowed["error"]["data"]["abort_reason"],
            json!("tool_profile_denied")
        );

        let mut hl5 = StdioToolServer::new_high_leverage_5(
            root.clone(),
            1_048_576,
            vec![],
            Some(state_dir.clone()),
        )
        .unwrap();
        let hl5_deny: Value = serde_json::from_str(
            &hl5.handle_line(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": { "name": "ds_redact_context", "arguments": {} }
                })
                .to_string(),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            hl5_deny["error"]["data"]["abort_reason"],
            json!("tool_profile_denied")
        );
        assert!(is_tool_allowed_in_profile(
            ToolProfile::HighLeverage5,
            "diffspan_canvas_render"
        ));
        assert!(is_tool_allowed_in_profile(
            ToolProfile::DsGateway,
            "ds_redact_context"
        ));
        assert!(!is_tool_allowed_in_profile(
            ToolProfile::DsGateway,
            "compare_files"
        ));

        // 2. All six formats (.docx, .xlsx, .xlsm, .pptx, .pdf, .zip) report honest coverage metadata.
        fs::write(root.join("f.docx"), test_docx_bytes(&["DocxFmtToken"])).unwrap();
        fs::write(root.join("f2.docx"), test_docx_bytes(&["DocxOther"])).unwrap();
        fs::write(
            root.join("f.xlsx"),
            test_minimal_xlsx_bytes("Sheet1", "XlsxFmtToken"),
        )
        .unwrap();
        fs::write(
            root.join("f2.xlsx"),
            test_minimal_xlsx_bytes("Sheet1", "XlsxOther"),
        )
        .unwrap();
        fs::write(
            root.join("f.xlsm"),
            test_minimal_xlsx_bytes("Sheet1", "XlsmFmtToken"),
        )
        .unwrap();
        fs::write(
            root.join("f2.xlsm"),
            test_minimal_xlsx_bytes("Sheet1", "XlsmOther"),
        )
        .unwrap();
        fs::write(
            root.join("f.pptx"),
            test_stored_zip(&[(
                "ppt/slides/slide1.xml",
                br#"<?xml version="1.0" encoding="UTF-8"?><p:sld xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"><a:p><a:r><a:t>PptxFmtToken</a:t></a:r></a:p></p:sld>"#,
            )]),
        )
        .unwrap();
        fs::write(
            root.join("f2.pptx"),
            test_stored_zip(&[(
                "ppt/slides/slide1.xml",
                br#"<?xml version="1.0" encoding="UTF-8"?><p:sld xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"><a:p><a:r><a:t>PptxOther</a:t></a:r></a:p></p:sld>"#,
            )]),
        )
        .unwrap();
        fs::write(root.join("f.pdf"), test_minimal_pdf_bytes("PdfFmtToken")).unwrap();
        fs::write(root.join("f2.pdf"), test_minimal_pdf_bytes("PdfOther")).unwrap();
        fs::write(
            root.join("f.zip"),
            test_stored_zip(&[("inner.txt", b"ZipFmtToken")]),
        )
        .unwrap();
        fs::write(
            root.join("f2.zip"),
            test_stored_zip(&[("inner.txt", b"ZipOther")]),
        )
        .unwrap();

        for (ext, expected_route) in [
            ("docx", "document"),
            ("xlsx", "xlsx"),
            ("xlsm", "xlsx"),
            ("pptx", "document"),
            ("pdf", "document"),
            ("zip", "archive"),
        ] {
            let diff_out = hl3
                .run_diffspan_diff(&json!({
                    "left": format!("f.{ext}"),
                    "right": format!("f2.{ext}"),
                    "format": "json"
                }))
                .unwrap_or_else(|e| panic!("diff {ext} failed: {e:?}"));
            assert_eq!(
                diff_out.payload["format"],
                json!(expected_route),
                "ext={ext}"
            );
            assert!(
                diff_out.payload["format_coverage"][ext]["partial"] == json!(true),
                "missing honest format_coverage for {ext}: {}",
                diff_out.payload
            );
        }

        let drafts_out = hl3
            .run_diffspan_drafts(&json!({
                "paths": ["f.docx", "f.xlsx", "f.xlsm", "f.pptx", "f.pdf", "f.zip"],
                "format": "json"
            }))
            .expect("drafts across 6 formats");
        assert_eq!(drafts_out.payload["unsupported_files"], json!(1));
        assert_eq!(drafts_out.payload["partial_coverage"], json!(true));
        for ext in ["docx", "xlsx", "xlsm", "pptx", "pdf", "zip"] {
            assert!(
                drafts_out.payload["format_coverage"][ext]["drafts_mode"].is_string(),
                "drafts missing format_coverage for {ext}: {}",
                drafts_out.payload
            );
        }
        assert_eq!(
            drafts_out.payload["format_coverage"]["zip"]["drafts_mode"],
            json!("unsupported_archive_content")
        );

        let inv_out = hl3
            .run_diffspan_investigate(&json!({
                "change_or_query": "FmtToken",
                "format": "json"
            }))
            .expect("investigate across 6 formats");
        assert_eq!(inv_out.payload["unsupported_files"], json!(2));
        assert_eq!(inv_out.payload["partial_coverage"], json!(true));
        assert_eq!(inv_out.payload["verified_missed_edits"], json!(0));
        for ext in ["docx", "xlsx", "xlsm", "pptx", "pdf", "zip"] {
            assert!(
                inv_out.payload["format_coverage"][ext]["investigate_mode"].is_string(),
                "investigate missing format_coverage for {ext}: {}",
                inv_out.payload
            );
        }
        let inv_hits = inv_out.payload["hits"].as_array().unwrap();
        assert!(
            !inv_hits
                .iter()
                .any(|h| h["rel_path"].as_str().unwrap_or("").ends_with(".zip")),
            "zip archives must not produce text hits: {inv_hits:?}"
        );

        cleanup_temp_dir(&root);
        cleanup_temp_dir(&state_dir);
    }

    #[test]
    fn mcp02_investigate_does_not_fabricate_missed_edits_and_counts_unsupported_binary() {
        let root = create_temp_dir();
        fs::write(root.join("one.txt"), b"shared_needle line one\n").unwrap();
        fs::write(root.join("two.txt"), b"shared_needle line two\n").unwrap();
        fs::write(root.join("three.txt"), b"shared_needle line three\n").unwrap();
        fs::write(root.join("other.txt"), b"unrelated content\n").unwrap();
        fs::write(root.join("blob.bin"), b"shared_needle\x00\x01\x02\x03").unwrap();
        fs::write(
            root.join("bundle.zip"),
            test_stored_zip(&[("inner.txt", b"shared_needle inside zip")]),
        )
        .unwrap();
        fs::write(
            root.join("oversized.txt"),
            vec![b'x'; MAX_SAMPLE_FILE_BYTES + 16],
        )
        .unwrap();

        let mut server =
            StdioToolServer::new_high_leverage(root.clone(), 1_048_576, vec![], None).unwrap();
        let out = server
            .run_diffspan_investigate(&json!({
                "change_or_query": "shared_needle",
                "format": "json"
            }))
            .expect("investigate");
        let p = &out.payload;
        assert_eq!(p["searched_files"], json!(6), "{p}");
        assert_eq!(p["parsed_files"], json!(4), "{p}");
        assert_eq!(p["matched_files"], json!(3), "{p}");
        assert_eq!(p["total_hits"], json!(3), "{p}");
        assert_eq!(p["skipped_files"], json!(1), "{p}");
        assert_eq!(p["unsupported_files"], json!(2), "{p}");
        assert_eq!(p["partial_coverage"], json!(true), "{p}");
        assert_eq!(p["verified_missed_edits"], json!(0), "{p}");
        assert_eq!(p["missed_edits"], json!(0), "{p}");
        assert_eq!(p["missed_edits_basis"], json!("unverified_no_change_index"));
        let hit_paths: Vec<&str> = p["hits"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|h| h["rel_path"].as_str())
            .collect();
        assert!(!hit_paths.contains(&"blob.bin"), "{hit_paths:?}");
        assert!(!hit_paths.contains(&"bundle.zip"), "{hit_paths:?}");

        cleanup_temp_dir(&root);
    }

    #[test]
    fn mcp03_revocation_write_failure_propagates_and_corrupt_state_is_not_active() {
        use crate::agent_bridge::{read_bridge_revoke_status, set_revoked, BridgeRevokeStatus};

        let root = create_temp_dir();
        let state_dir = create_temp_dir();
        fs::write(root.join("a.txt"), b"alpha\n").unwrap();
        fs::write(root.join("b.txt"), b"beta\n").unwrap();

        // 1. Missing revocation file is explicitly Missing.
        assert_eq!(
            read_revocation_status(&state_dir),
            RevocationStatus::Missing
        );

        // 2. Unwritable state_dir (a regular file) must propagate persistence failure.
        let file_as_dir = root.join("not_a_dir");
        fs::write(&file_as_dir, b"blocker").unwrap();
        let write_err = set_revoked(&file_as_dir, true, "emergency")
            .expect_err("set_revoked must propagate write error");
        assert!(!write_err.is_empty());

        // 3. Valid revocation blocks tool dispatch and records ack.
        let state = set_revoked(&state_dir, true, "emergency").expect("persist revoke");
        assert!(matches!(
            read_revocation_status(&state_dir),
            RevocationStatus::Revoked(ref s) if s.generation == state.generation
        ));
        assert_eq!(
            read_bridge_revoke_status(&state_dir),
            BridgeRevokeStatus::WaitingConfirmation(state.generation)
        );
        let mut server = StdioToolServer::new_high_leverage(
            root.clone(),
            1_048_576,
            vec![],
            Some(state_dir.clone()),
        )
        .unwrap();
        let revoked_reply: Value = serde_json::from_str(
            &server
                .handle_line(
                    &json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {
                            "name": "diffspan_diff",
                            "arguments": {"left": "a.txt", "right": "b.txt"}
                        }
                    })
                    .to_string(),
                )
                .unwrap(),
        )
        .unwrap();
        assert_eq!(revoked_reply["error"]["code"], json!(-32603));
        assert_eq!(
            revoked_reply["error"]["data"]["abort_reason"],
            json!("scope_revoked")
        );
        assert_eq!(revoked_reply["error"]["data"]["ack_persisted"], json!(true));

        // 4. Corrupt revocation file must be Unknown and fail closed (never Active).
        fs::write(state_dir.join("mcp-revoked.json"), b"{corrupt json").unwrap();
        assert!(matches!(
            read_revocation_status(&state_dir),
            RevocationStatus::Unknown(_)
        ));
        assert!(matches!(
            read_bridge_revoke_status(&state_dir),
            BridgeRevokeStatus::UnknownOrError(_)
        ));
        set_revoked(&state_dir, false, "attempt_clear")
            .expect_err("clearing corrupt revocation state must fail closed");
        let unknown_reply: Value = serde_json::from_str(
            &server
                .handle_line(
                    &json!({
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {
                            "name": "diffspan_diff",
                            "arguments": {"left": "a.txt", "right": "b.txt"}
                        }
                    })
                    .to_string(),
                )
                .unwrap(),
        )
        .unwrap();
        assert_eq!(unknown_reply["error"]["code"], json!(-32603));
        assert_eq!(
            unknown_reply["error"]["data"]["abort_reason"],
            json!("revocation_state_unknown")
        );
        assert_eq!(
            unknown_reply["error"]["data"]["revocation_status"],
            json!("unknown")
        );

        // 5. Re-persisting emergency revocation over corrupt state advances past existing ack.
        let recovered = set_revoked(&state_dir, true, "emergency_again")
            .expect("emergency revoke should succeed");
        assert!(recovered.generation > state.generation);

        // 6. Explicit reauthorization from valid state transitions to Active.
        let cleared = set_revoked(&state_dir, false, "reauthorize").expect("clear revoke");
        assert!(!cleared.revoked);
        assert!(matches!(
            read_revocation_status(&state_dir),
            RevocationStatus::Active(_)
        ));

        cleanup_temp_dir(&root);
        cleanup_temp_dir(&state_dir);
    }

    #[test]
    fn context_pack_and_gateway_clamp_to_max_response_bytes() {
        assert_eq!(
            crate::ds_gateway_redact::clamp_context_pack_budget(128 * 1024, None, None),
            (128 * 1024, 64)
        );
        assert_eq!(
            crate::ds_gateway_redact::clamp_context_pack_budget(
                128 * 1024,
                Some(64 * 1024),
                Some(32),
            ),
            (64 * 1024, 32)
        );
        assert_eq!(
            crate::ds_gateway_redact::clamp_context_pack_budget(4_096, Some(64 * 1024), Some(3),),
            (4_096, 3)
        );

        let root = create_temp_dir();
        let state_dir = create_temp_dir();
        for idx in 0..10 {
            fs::write(
                root.join(format!("note_{idx}.txt")),
                format!("alpha_query item_{idx} {}", "x".repeat(1_200)),
            )
            .unwrap();
        }

        let mut server = StdioToolServer::with_bridge(
            root.clone(),
            256 * 1024,
            vec![],
            ToolProfile::FullCompatible14,
            Some(state_dir.clone()),
        )
        .expect("server");

        let pack = server
            .run_context_pack(&json!({
                "query": "alpha_query",
                "max_bytes": 65_536,
                "budget_fragments": 24,
            }))
            .expect("context_pack");
        assert_eq!(pack["budget"]["max_bytes"], json!(65_536));
        assert_eq!(pack["budget"]["max_fragments"], json!(24));

        if let Some(cursor) = pack["continuation"]["token"].as_str() {
            let cont = server
                .run_context_pack_continue(&json!({
                    "cursor": cursor,
                    "max_bytes": 65_536,
                    "budget_fragments": 24,
                }))
                .expect("context_pack_continue");
            assert_eq!(cont["budget"]["max_bytes"], json!(65_536));
            assert_eq!(cont["budget"]["max_fragments"], json!(24));
        }

        let mut ds_state = crate::ds_gateway_redact::DsGatewayState::load(Some(state_dir.clone()));
        let canon_root = root.canonicalize().unwrap();
        let gateway_out = crate::ds_gateway_redact::handle_ds_redact_context(
            &mut ds_state,
            &canon_root,
            256 * 1024,
            &json!({
                "seed_path": "note_0.txt",
                "max_bytes": 65_536,
                "budget_fragments": 24,
            }),
        )
        .expect("ds_redact_context");
        assert_eq!(
            gateway_out["context_pack"]["budget"]["max_bytes"],
            json!(65_536)
        );
        assert_eq!(
            gateway_out["context_pack"]["budget"]["max_fragments"],
            json!(24)
        );

        cleanup_temp_dir(&root);
        cleanup_temp_dir(&state_dir);
    }

    #[test]
    fn legacy_doc_routes_to_document_format_and_reports_coverage() {
        assert_eq!(
            detect_file_format(Path::new("left.doc"), Path::new("right.doc")),
            "document"
        );
        assert_eq!(
            known_office_or_archive_format(Path::new("memo.doc"), None),
            Some("doc")
        );
        let coverage = format_coverage_value("doc");
        assert_eq!(coverage["format"], json!("doc"));
        assert_eq!(coverage["diff_mode"], json!("document_comparator"));
        assert_eq!(coverage["partial"], json!(true));
    }

    #[test]
    fn pdf_format_coverage_discloses_local_zh_en_ocr_and_hybrid_page_limitations() {
        let coverage = format_coverage_value("pdf");
        let limitations = coverage["limitations"].as_str().unwrap();
        assert!(limitations.contains("DIFFSPAN_OCR_MODEL_DIR"));
        assert!(limitations.contains("PaddleOCR"));
        assert!(limitations.contains("ocrs"));
        assert!(limitations.contains("partial"));
        assert!(limitations.contains("embedded images outside the text layer"));
        assert!(limitations.contains("visual layout are not covered"));
    }

    #[test]
    fn format_coverage_notes_lines_uses_single_source_of_truth_without_stale_hardcoding() {
        let mut map = BTreeMap::new();
        map.insert("pdf".to_string(), format_coverage_value("pdf"));
        map.insert("docx".to_string(), format_coverage_value("docx"));
        let notes = format_coverage_notes_lines(&map);
        let pdf_limitations = map["pdf"]["limitations"].as_str().unwrap();
        let docx_limitations = map["docx"]["limitations"].as_str().unwrap();
        assert!(notes.contains("! format coverage notes: pdf ("));
        assert!(notes.contains(pdf_limitations));
        assert!(notes.contains("! format coverage notes: docx ("));
        assert!(notes.contains(docx_limitations));
        assert!(!notes.contains("extracted text/flattened view only"));
    }

    #[test]
    fn p3_1_diffspan_drafts_blocks_swapped_numeric_rewrites_pair_removals_and_office_media() {
        let root = create_temp_dir();
        let mut server =
            StdioToolServer::new_high_leverage(root.clone(), 1_048_576, vec![], None).unwrap();

        // Case 1: swapped numeric values between otherwise matching paragraphs.
        std::fs::write(root.join("swap_a.md"), b"Item A\n30\nItem B\n90\n").unwrap();
        std::fs::write(root.join("swap_b.md"), b"Item A\n90\nItem B\n30\n").unwrap();
        let out = server
            .run_diffspan_drafts(&json!({
                "paths": ["swap_a.md", "swap_b.md"],
                "format": "json"
            }))
            .expect("drafts on swapped numeric rewrites");
        let payload = &out.payload;
        assert!(payload["blocked_from_removal"].as_u64().unwrap_or(0) >= 2);

        // Case 2: shared content present only in a pair of drafts.
        std::fs::write(root.join("pair_a.md"), b"p1\nshared_extra\np2\n").unwrap();
        std::fs::write(root.join("pair_b.md"), b"p1\nshared_extra\np2\n").unwrap();
        std::fs::write(root.join("pair_c.md"), b"p1\np2\n").unwrap();
        let out = server
            .run_diffspan_drafts(&json!({
                "paths": ["pair_a.md", "pair_b.md", "pair_c.md"],
                "format": "json"
            }))
            .expect("drafts on pair-only shared content");
        let payload = &out.payload;
        let markdown = &out.markdown;
        assert!(payload["blocked_pair_removals"].as_u64().unwrap_or(0) >= 1);
        assert!(payload["blocked_from_removal"].as_u64().unwrap_or(0) >= 1);
        assert!(!payload["blocked_pairs"].as_array().unwrap().is_empty());
        assert!(markdown.contains("blocked pair removals:"));

        // Case 3: same visible text in .docx files with different embedded media.
        let doc_xml = br#"<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Same contract body</w:t></w:r></w:p></w:body></w:document>"#;
        let img_a = root.join("img_a.docx");
        let img_b = root.join("img_b.docx");
        fs::write(
            &img_a,
            test_stored_zip(&[
                ("word/document.xml", doc_xml.as_slice()),
                ("word/media/image1.png", b"IMG-A".as_slice()),
            ]),
        )
        .unwrap();
        fs::write(
            &img_b,
            test_stored_zip(&[
                ("word/document.xml", doc_xml.as_slice()),
                ("word/media/image1.png", b"IMG-B".as_slice()),
            ]),
        )
        .unwrap();
        let out = server
            .run_diffspan_drafts(&json!({
                "paths": ["img_a.docx", "img_b.docx"],
                "format": "json"
            }))
            .expect("drafts on docx with different embedded media");
        let payload = &out.payload;
        assert_eq!(payload["blocked_from_removal"].as_u64().unwrap_or(0), 2);
        assert!(payload["partial_coverage"] == json!(true));
        assert!(!payload["removal_report"]["coverage_gaps"]
            .as_array()
            .unwrap()
            .is_empty());

        cleanup_temp_dir(&root);
    }

    #[test]
    fn obs5_structural_integrity_whitelist_redacts_disguised_secrets_and_preserves_valid_digests() {
        let hex64 = "a".repeat(64);
        let blake3 = format!("blake3:{hex64}");
        let valid = json!({
            "rule_digest": blake3,
            "anchor_id": "anchor-100-200",
            "receipt_id": "ds_rcpt_000001",
            "approval_id": "ds_appr_write_1798533519125_42_1",
            "confirmation_token": hex64,
        });
        let mut scrubbed = valid.clone();
        redact_secret_strings_in_value(&mut scrubbed);
        assert_eq!(scrubbed, valid);
        assert_eq!(
            scrubbed["rule_digest"],
            json!(format!("blake3:{}", "a".repeat(64)))
        );
        assert_eq!(scrubbed["anchor_id"], json!("anchor-100-200"));
        assert_eq!(scrubbed["receipt_id"], json!("ds_rcpt_000001"));
        assert_eq!(
            scrubbed["approval_id"],
            json!("ds_appr_write_1798533519125_42_1")
        );
        assert_eq!(scrubbed["confirmation_token"], json!("a".repeat(64)));

        let disguised = ["sk", "_", "live", "_", "disguised_9876543210"].concat();
        let mut payload = json!({
            "foo_digest": disguised,
            "bar_digest": "token=hidden_val",
            "anchor_id": "api_key=leaked_val",
        });
        redact_secret_strings_in_value(&mut payload);
        assert_eq!(payload["foo_digest"], json!(REDACTED));
        assert_ne!(payload["bar_digest"], json!("token=hidden_val"));
        assert_ne!(payload["anchor_id"], json!("api_key=leaked_val"));
        let rendered = payload.to_string();
        assert!(!rendered.contains("disguised_9876543210"));
        assert!(!rendered.contains("hidden_val"));
        assert!(!rendered.contains("leaked_val"));
        assert!(!rendered.contains("sk_live_"));
    }
}
