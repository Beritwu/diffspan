//! Core DiffSpan MCP adapter.
//!
//! [`handle_jsonrpc_line`] is the compact read-only JSON-RPC dispatcher for
//! `capabilities`, `compare`, `next_page`, `cancel`, and `release`.
//! The stdio server in [`stdio_tools`] is what `diffspan mcp` runs: it
//! advertises a tool profile (`legacy`, `high-leverage`, `high-leverage-5`,
//! `full`, or `ds-gateway`) and confines file access to allowed roots.
//!
//! The crate implements the MCP stdio transport as a line-oriented JSON-RPC
//! 2.0 dispatcher: [`handle_jsonrpc_line`] consumes exactly one request or
//! notification line and returns exactly one compact JSON reply line
//! (empty for notifications, which per JSON-RPC 2.0 must never be answered).
//!
//! Only the five read-only tools in [`READ_ONLY_TOOL_NAMES`] are ever
//! advertised or executed. Any other tool name — including every
//! write/apply/sync/delete/membership verb — is rejected with JSON-RPC
//! `-32601` (method not found) and never executed.
//!
//! # Error mapping
//!
//! * `-32700` (parse error): the line is not valid JSON.
//! * `-32600` (invalid request): the JSON is not a structurally valid
//!   JSON-RPC 2.0 request object.
//! * `-32601` (method not found): unknown methods and any tool name outside
//!   [`READ_ONLY_TOOL_NAMES`].
//! * `-32602` (invalid params): a `tools/call` payload that is missing or
//!   structurally invalid (`name`, `arguments.request`, ...).
//! * `-32603` (internal error): structured SDK/session failures, reported
//!   with the full [`diff_sdk::SdkError`] object attached as `error.data`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde_json::{json, Value};

use diff_sdk::{capabilities, SdkError, SdkErrorCode};

#[allow(clippy::result_large_err)]
pub mod agent_bridge;
#[allow(clippy::result_large_err)]
pub mod canvas_session;
#[allow(clippy::result_large_err)]
pub mod ds_gateway;
#[allow(clippy::result_large_err)]
pub mod ds_gateway_redact;
#[allow(clippy::result_large_err)]
pub mod lean_render;
#[allow(clippy::result_large_err)]
pub mod p8a_tools;
#[allow(clippy::result_large_err)]
pub mod path_hints;
#[allow(clippy::result_large_err)]
pub mod session;
#[allow(clippy::result_large_err)]
pub mod stdio_tools;
#[allow(clippy::result_large_err)]
pub mod svg_sanitizer;

/// MCP protocol version negotiated by this adapter.
const PROTOCOL_VERSION: &str = "2025-06-18";

/// Adapter name reported during the `initialize` handshake.
const SERVER_NAME: &str = "diff-mcp";

/// Adapter version reported during the `initialize` handshake.
const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Fallback per-session response byte cap (1 MiB) used when the client
/// supplies no `max_response_bytes` hint during `initialize`.
const FALLBACK_MAX_RESPONSE_BYTES: usize = 1_048_576;

/// Fallback per-session wall-clock budget (30 s, in milliseconds) used when
/// the client supplies no `default_time_ms` hint during `initialize`.
const FALLBACK_DEFAULT_TIME_MS: u64 = 30_000;

/// Maximum pages drained by the synchronous `compare` bridge before giving
/// up. Each drained page carries at least one item unless the job produced
/// no result, so this bound only guards pathological loops; real results are
/// bounded earlier by the per-session `max_response_bytes` cap.
const COMPARE_MAX_PAGES: usize = 10_000;

/// Conservative byte reserve for the serialized `PageResponse` envelope when
/// requesting a page from `McpSession::next_page` inside `compare_payload`.
const PAGE_RESPONSE_ENVELOPE_RESERVE: usize = 1_536;

/// Conservative byte reserve for `truncated` / `next_cursor` metadata added
/// to an early-stopped `compare` response.
const COMPARE_TRUNCATION_METADATA_RESERVE: usize = 512;

/// Minimum remaining inline byte budget before a continuation stop is taken
/// cleanly at the last valid cursor.
const MIN_COMPARE_PAGE_INLINE_ROOM: usize = 256;

/// Allowance for per-page-item wrapper fields (`ordinal`, `path`,
/// `change_index`) beyond the inline change payload.
const COMPARE_PAGE_ITEM_WRAPPER_ALLOWANCE: usize = 256;

/// Maximum number of items requested per internally paged `compare` page.
const COMPARE_PAGE_MAX_ITEMS: u32 = 4_096;

/// JSON-RPC 2.0 standard error codes used by this dispatcher.
mod rpc_code {
    /// Invalid JSON.
    pub const PARSE_ERROR: i64 = -32700;
    /// The request object is not structurally valid JSON-RPC 2.0.
    pub const INVALID_REQUEST: i64 = -32600;
    /// Method or tool is unknown; mutating tools always land here.
    pub const METHOD_NOT_FOUND: i64 = -32601;
    /// Parameter object is missing or malformed.
    pub const INVALID_PARAMS: i64 = -32602;
    /// Structured SDK/session failure.
    pub const INTERNAL_ERROR: i64 = -32603;
}

/// The five strictly read-only tools this server advertises and executes.
///
/// Any tool name outside this list — in particular every
/// write/apply/sync/delete/membership verb — is rejected with JSON-RPC
/// `-32601` and never executed.
pub const READ_ONLY_TOOL_NAMES: [&str; 5] =
    ["capabilities", "compare", "next_page", "cancel", "release"];

/// One advertised MCP tool definition.
///
/// Contains only identity, discovery metadata and the JSON input schema; it
/// carries no membership, task-context, or execution-state fields.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ToolDescriptor {
    /// Unique tool name, always one of [`READ_ONLY_TOOL_NAMES`].
    pub name: &'static str,
    /// Human-readable one-line description.
    pub description: &'static str,
    /// JSON Schema object describing the tool's `arguments`.
    pub input_schema: Value,
}

/// Static list of the read-only tool definitions, in discovery order.
///
/// The listing matches [`READ_ONLY_TOOL_NAMES`] exactly: five read-only
/// tools and zero write/apply/sync/delete tools.
///
/// # Panics
///
/// Never; the listing is built from compile-time constants.
#[must_use]
pub fn list_tools() -> Vec<ToolDescriptor> {
    READ_ONLY_TOOL_NAMES
        .iter()
        .map(|&name| ToolDescriptor {
            name,
            description: tool_description(name),
            input_schema: tool_input_schema(name),
        })
        .collect()
}

/// One-line description of one read-only tool.
fn tool_description(name: &str) -> &'static str {
    match name {
        "capabilities" => {
            "Report this build's read-only capability description \
            (formats, modes, limits, session confinement); read_only is true \
            and write_back is false."
        }
        "compare" => {
            "Run one read-only comparison of two inputs and return the \
            full diff-sdk/1 CompareResponse with located changes; the result \
            also carries a job_id usable with next_page, cancel and release."
        }
        "next_page" => {
            "Serve the next page of a previously compared job; \
            accepts job_id plus optional cursor, limit, wait_ms and max_bytes."
        }
        "cancel" => {
            "Cooperatively cancel a previously compared job; accepts \
            job_id plus optional wait_ms."
        }
        "release" => {
            "Free the retained resources of a previously compared job; \
            accepts job_id."
        }
        _ => "Read-only DiffSpan tool.",
    }
}

/// JSON input schema of one read-only tool.
fn tool_input_schema(name: &str) -> Value {
    match name {
        "capabilities" => {
            json!({"type": "object", "properties": {}, "additionalProperties": false})
        }
        "compare" => json!({
            "type": "object",
            "properties": {
                "request": {
                    "description": "One diff-sdk/1 SdkRequest object.",
                    "type": "object",
                },
            },
            "required": ["request"],
            "additionalProperties": false,
        }),
        "next_page" => json!({
            "type": "object",
            "properties": {
                "job_id": {"type": "string"},
                "cursor": {"type": "string"},
                "limit": {
                    "type": "object",
                    "properties": {
                        "max_items": {"type": "integer", "minimum": 1},
                        "max_bytes": {"type": "integer", "minimum": 1},
                    },
                    "additionalProperties": false,
                },
                "wait_ms": {"type": "integer", "minimum": 0},
                "max_bytes": {"type": "integer", "minimum": 1},
            },
            "required": ["job_id"],
            "additionalProperties": false,
        }),
        "cancel" => json!({
            "type": "object",
            "properties": {
                "job_id": {"type": "string"},
                "wait_ms": {"type": "integer", "minimum": 0},
            },
            "required": ["job_id"],
            "additionalProperties": false,
        }),
        "release" => json!({
            "type": "object",
            "properties": {"job_id": {"type": "string"}},
            "required": ["job_id"],
            "additionalProperties": false,
        }),
        _ => json!({"type": "object", "properties": {}, "additionalProperties": false}),
    }
}

/// Process one JSON-RPC 2.0 line and return one compact JSON reply line.
///
/// Handles `initialize`, `notifications/initialized`, `tools/list` and
/// `tools/call`. Notifications (lines without an `id`) return an empty
/// string so stdio hosts skip them; every failure mode returns a structured
/// JSON-RPC error object and never panics.
///
/// # Panics
///
/// Never: malformed JSON, malformed envelopes, unknown methods and unknown
/// or mutating tool names all produce structured error replies.
pub fn handle_jsonrpc_line(session: &mut session::McpSession, line: &str) -> String {
    let value: Value = match serde_json::from_str(line) {
        Ok(value) => value,
        Err(_) => {
            return error_line(
                None,
                rpc_code::PARSE_ERROR,
                "parse error: line is not valid JSON",
            );
        }
    };
    dispatch(session, &value)
}

/// Dispatch one parsed JSON-RPC value; see [`handle_jsonrpc_line`].
fn dispatch(session: &mut session::McpSession, value: &Value) -> String {
    let Some(object) = value.as_object() else {
        return error_line(
            None,
            rpc_code::INVALID_REQUEST,
            "invalid request: expected a JSON object",
        );
    };
    let Some(method) = object.get("method").and_then(Value::as_str) else {
        return error_line(
            id_of(object),
            rpc_code::INVALID_REQUEST,
            "invalid request: missing `method` string",
        );
    };
    // Per JSON-RPC 2.0 the `jsonrpc` member must be the exact string "2.0".
    if object.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return error_line(
            id_of(object),
            rpc_code::INVALID_REQUEST,
            "invalid request: `jsonrpc` must be the string \"2.0\"",
        );
    }
    let id = id_of(object);
    let is_notification = id.is_none();
    let params = object.get("params").cloned().unwrap_or(Value::Null);
    let outcome = match method {
        "initialize" => initialize(session, &params),
        "notifications/initialized" | "initialized" => return String::new(),
        "tools/list" => Ok(tools_list()),
        "tools/call" => tool_call(session, &params),
        _ => {
            if is_notification {
                return String::new();
            }
            return error_line(
                id,
                rpc_code::METHOD_NOT_FOUND,
                &format!("method not found: `{method}`"),
            );
        }
    };
    if is_notification {
        return String::new();
    }
    match outcome {
        Ok(result) => result_line(id, result),
        Err((code, message, data)) => error_line_with_data(id, code, &message, data),
    }
}

/// Extract the JSON-RPC `id` of a request object, if present and non-null.
fn id_of(object: &serde_json::Map<String, Value>) -> Option<Value> {
    object.get("id").cloned().filter(|id| !id.is_null())
}

/// Build one JSON-RPC 2.0 result reply line.
fn result_line(id: Option<Value>, result: Value) -> String {
    json!({"jsonrpc": "2.0", "id": id, "result": result}).to_string()
}

/// Build one JSON-RPC 2.0 error reply line without `data`.
fn error_line(id: Option<Value>, code: i64, message: &str) -> String {
    error_line_with_data(id, code, message, None)
}

/// Build one JSON-RPC 2.0 error reply line with optional structured `data`.
fn error_line_with_data(
    id: Option<Value>,
    code: i64,
    message: &str,
    data: Option<Value>,
) -> String {
    let mut error = json!({"code": code, "message": message});
    if let Some(data) = data {
        error["data"] = data;
    }
    json!({"jsonrpc": "2.0", "id": id, "error": error}).to_string()
}

/// Failure tuple: JSON-RPC code, message, optional structured `data`.
type RpcFailure = (i64, String, Option<Value>);

/// Handle `initialize`: validate client-supplied confinement hints and
/// return the server capability description together with the live session
/// configuration facts.
///
/// Recognized optional `params.capabilities` hints (defaults apply when
/// absent): `allowed_roots` (array of path strings), `max_response_bytes`,
/// `default_time_ms` and `session_id`. The session configuration itself is
/// fixed at session construction; the hints are parsed and reported back so
/// hosts can see which confinement the session actually enforces.
fn initialize(session: &session::McpSession, params: &Value) -> Result<Value, RpcFailure> {
    let hints = params.get("capabilities");
    let mut requested_roots = Vec::new();
    let mut max_response_bytes = FALLBACK_MAX_RESPONSE_BYTES;
    let mut default_time_ms = FALLBACK_DEFAULT_TIME_MS;
    let mut session_id = String::new();
    if let Some(hints) = hints {
        if let Some(roots) = hints.get("allowed_roots").and_then(Value::as_array) {
            for root in roots {
                if let Some(text) = root.as_str() {
                    requested_roots.push(PathBuf::from(text));
                }
            }
        }
        if let Some(bytes) = hints.get("max_response_bytes").and_then(Value::as_u64) {
            max_response_bytes = bytes as usize;
        }
        if let Some(time_ms) = hints.get("default_time_ms").and_then(Value::as_u64) {
            default_time_ms = time_ms;
        }
        if let Some(id) = hints.get("session_id").and_then(Value::as_str) {
            session_id = id.to_string();
        }
    }
    if session_id.is_empty() {
        session_id = format!("{SERVER_NAME}-session");
    }
    let config = session.config();
    Ok(json!({
        "protocolVersion": PROTOCOL_VERSION,
        "capabilities": {"tools": {"listChanged": false}},
        "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
        "instructions": "Strictly read-only DiffSpan comparison server. Only \
            the five read-only tools are available; no write, apply, sync or \
            delete operation exists.",
        "session_id": config.session_id,
        "requested_session_id": session_id,
        "allowed_roots": config
            .allowed_roots
            .iter()
            .map(|root| Value::String(root.display().to_string()))
            .collect::<Vec<_>>(),
        "requested_allowed_roots": requested_roots
            .iter()
            .map(|root| Value::String(root.display().to_string()))
            .collect::<Vec<_>>(),
        "max_response_bytes": config.max_response_bytes,
        "requested_max_response_bytes": max_response_bytes,
        "default_time_ms": config.default_time_ms,
        "requested_default_time_ms": default_time_ms,
    }))
}

/// Build the `tools/list` result.
fn tools_list() -> Value {
    json!({"tools": list_tools()})
}

/// Execute one `tools/call` request.
fn tool_call(session: &mut session::McpSession, params: &Value) -> Result<Value, RpcFailure> {
    let name = params.get("name").and_then(Value::as_str).ok_or_else(|| {
        (
            rpc_code::INVALID_PARAMS,
            "invalid params: tools/call requires a string `name`".to_string(),
            None,
        )
    })?;
    if !READ_ONLY_TOOL_NAMES.contains(&name) {
        return Err((
            rpc_code::METHOD_NOT_FOUND,
            format!("tool not found or not permitted: `{name}`"),
            None,
        ));
    }
    let arguments = params.get("arguments").cloned().unwrap_or(json!({}));
    let payload = match name {
        "capabilities" => capabilities_payload(session),
        "compare" => compare_payload(session, &arguments)?,
        "next_page" => sdk_payload(session.next_page(arguments))?,
        "cancel" => sdk_payload(session.cancel(arguments))?,
        // `release` is the remaining read-only lifecycle tool.
        _ => sdk_payload(session.release(arguments))?,
    };
    let text = serde_json::to_string(&payload).unwrap_or_default();
    Ok(json!({
        "content": [{"type": "text", "text": text}],
        "structuredContent": payload,
        "isError": false,
    }))
}

/// Convert one structured [`SdkError`] into a JSON-RPC failure carrying the
/// full error object as `data`.
fn sdk_error_failure(error: SdkError) -> RpcFailure {
    (
        rpc_code::INTERNAL_ERROR,
        format!("{} [{}]", error.message, error.code.as_str()),
        serde_json::to_value(&error).ok(),
    )
}

/// Unwrap one session operation result into a tool payload, or convert its
/// structured [`SdkError`] into a JSON-RPC failure carrying the full error
/// object as `data`.
fn sdk_payload(result: Result<Value, SdkError>) -> Result<Value, RpcFailure> {
    result.map_err(sdk_error_failure)
}

/// `capabilities` tool: this build's read-only capability description,
/// augmented with the live session confinement facts.
fn capabilities_payload(session: &session::McpSession) -> Value {
    let mut payload =
        serde_json::to_value(capabilities()).unwrap_or_else(|_| json!({"read_only": true}));
    if let Some(object) = payload.as_object_mut() {
        let config = session.config();
        object.insert(
            "session_id".to_string(),
            Value::String(config.session_id.clone()),
        );
        object.insert(
            "max_response_bytes".to_string(),
            json!(config.max_response_bytes),
        );
        object.insert("default_time_ms".to_string(), json!(config.default_time_ms));
        object.insert(
            "allowed_roots".to_string(),
            Value::Array(
                config
                    .allowed_roots
                    .iter()
                    .map(|root| Value::String(root.display().to_string()))
                    .collect(),
            ),
        );
        object.insert("read_only".to_string(), json!(true));
        object.insert("write_back".to_string(), json!(false));
    }
    payload
}

/// `compare` tool: run the request through the session's job pipeline, wait
/// for completion, accumulate paged changes while respecting the session's
/// `max_response_bytes` cap, and return the assembled
/// [`diff_sdk::CompareResponse`] plus the `job_id` so the same result stays
/// pageable and cancellable through `next_page`, `cancel` and `release`.
///
/// The inline change list is reconstructed from the drained pages: page
/// items are served in deterministic paged order, so drain-order
/// concatenation reproduces the original inline order exactly. When the full
/// result exceeds `max_response_bytes`, the response stops at a real
/// `next_cursor` boundary with `truncated: true` instead of failing the
/// whole call.
fn compare_payload(
    session: &mut session::McpSession,
    arguments: &Value,
) -> Result<Value, RpcFailure> {
    let request = arguments
        .get("request")
        .filter(|value| value.is_object())
        .ok_or_else(|| {
            (
                rpc_code::INVALID_PARAMS,
                "invalid params: compare requires an `arguments.request` object".to_string(),
                None,
            )
        })?;
    let max_bytes = session.config().max_response_bytes;
    let _status = sdk_payload(session.job_create(json!({"request": request})))?;
    let job_id = _status
        .get("job_id")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            (
                rpc_code::INTERNAL_ERROR,
                "compare: job status carried no job_id".to_string(),
                None,
            )
        })?
        .to_string();
    let wait_ms = session.config().default_time_ms.min(5_000);

    // Poll page 1 so the background job reaches a terminal, paged state.
    let wait_budget = max_bytes
        .saturating_sub(PAGE_RESPONSE_ENVELOPE_RESERVE)
        .max(1) as u64;
    let _first_page = sdk_payload(session.next_page(json!({
        "job_id": job_id,
        "wait_ms": wait_ms,
        "limit": { "max_items": 1, "max_bytes": wait_budget }
    })))?;

    // Obtain the completed response skeleton directly from the job status;
    // no second comparison execution is needed.
    let mut skeleton = match session.job_response_skeleton(&job_id) {
        Ok(value) => value,
        Err(_) => {
            let mut response = sdk_payload(session.compare(request.clone()))?;
            response["job_id"] = json!(job_id);
            response["read_only"] = json!(true);
            response["applicable"] = json!(false);
            return Ok(response);
        }
    };
    skeleton["job_id"] = json!(job_id);
    skeleton["read_only"] = json!(true);
    skeleton["applicable"] = json!(false);

    let empty_by_path: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    let probe = build_compare_response(&skeleton, &[], &empty_by_path, None, false);
    if serialized_len(&probe) > max_bytes {
        return sdk_payload(session.check_response_cap("compare", probe));
    }

    let mut flat: Vec<Value> = Vec::new();
    let mut by_path: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    let mut cursor: Option<String> = None;
    let mut page_zero_budget: Option<u64> = None;
    let mut first_page_shrunk = false;
    let mut page_index = 0usize;

    while page_index < COMPARE_MAX_PAGES {
        let base_no_meta = build_compare_response(&skeleton, &flat, &by_path, None, false);
        let base_len = serialized_len(&base_no_meta);
        let remaining = max_bytes
            .saturating_sub(base_len)
            .saturating_sub(COMPARE_TRUNCATION_METADATA_RESERVE);
        if page_index > 0 {
            if let Some(existing_cursor) = cursor.as_deref() {
                if remaining <= MIN_COMPARE_PAGE_INLINE_ROOM {
                    let truncated = build_compare_response(
                        &skeleton,
                        &flat,
                        &by_path,
                        Some(existing_cursor),
                        false,
                    );
                    return sdk_payload(session.check_response_cap("compare", truncated));
                }
            }
        }
        let computed_budget = remaining
            .saturating_add(COMPARE_PAGE_ITEM_WRAPPER_ALLOWANCE)
            .min(
                max_bytes
                    .saturating_sub(PAGE_RESPONSE_ENVELOPE_RESERVE)
                    .max(1),
            )
            .max(1) as u64;
        let page_budget = if page_index == 0 {
            page_zero_budget.unwrap_or(computed_budget)
        } else {
            computed_budget
        };
        let page_cmd = {
            let mut command = json!({
                "job_id": job_id,
                "wait_ms": if page_index == 0 { wait_ms } else { 0 },
                "limit": {
                    "max_items": COMPARE_PAGE_MAX_ITEMS,
                    "max_bytes": page_budget,
                },
            });
            if let Some(next) = &cursor {
                command["cursor"] = json!(next);
            }
            command
        };
        let page = match session.next_page(page_cmd) {
            Ok(value) => value,
            Err(error) if error.code == SdkErrorCode::LimitExceeded && cursor.is_some() => {
                let existing_cursor = cursor.as_deref().unwrap_or_default();
                let truncated = build_compare_response(
                    &skeleton,
                    &flat,
                    &by_path,
                    Some(existing_cursor),
                    false,
                );
                return sdk_payload(session.check_response_cap("compare", truncated));
            }
            Err(error) => return Err(sdk_error_failure(error)),
        };

        let has_more = page
            .get("page")
            .and_then(|body| body.get("has_more"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let page_next_cursor = page
            .get("page")
            .and_then(|body| body.get("next_cursor"))
            .and_then(Value::as_str)
            .map(str::to_string);
        let mut page_flat: Vec<Value> = Vec::new();
        let mut page_by_path: BTreeMap<String, Vec<Value>> = BTreeMap::new();
        collect_page_items(&page, &mut page_flat, &mut page_by_path);

        if page_flat.is_empty() && !has_more {
            let final_response = build_compare_response(&skeleton, &flat, &by_path, None, true);
            return sdk_payload(session.check_response_cap("compare", final_response));
        }
        if page_flat.is_empty() && has_more {
            match page_next_cursor {
                Some(next) if Some(&next) != cursor.as_ref() => {
                    cursor = Some(next);
                    page_index += 1;
                    continue;
                }
                _ => {
                    let final_response =
                        build_compare_response(&skeleton, &flat, &by_path, None, true);
                    return sdk_payload(session.check_response_cap("compare", final_response));
                }
            }
        }

        let mut cand_flat = flat.clone();
        cand_flat.extend(page_flat);
        let mut cand_by_path = by_path.clone();
        for (path, changes) in page_by_path {
            cand_by_path.entry(path).or_default().extend(changes);
        }
        let drained = !has_more || page_next_cursor.is_none();
        let truncation_cursor = if drained {
            None
        } else {
            page_next_cursor.clone()
        };
        let candidate = build_compare_response(
            &skeleton,
            &cand_flat,
            &cand_by_path,
            truncation_cursor.as_deref(),
            drained,
        );
        if serialized_len(&candidate) <= max_bytes {
            flat = cand_flat;
            by_path = cand_by_path;
            if drained {
                return sdk_payload(session.check_response_cap("compare", candidate));
            }
            cursor = truncation_cursor;
            page_index += 1;
            continue;
        }

        if cursor.is_some() {
            // Stop cleanly before this page; the cursor used to request it
            // points at a real page boundary resume point.
            let existing_cursor = cursor.as_deref().unwrap_or_default();
            let truncated =
                build_compare_response(&skeleton, &flat, &by_path, Some(existing_cursor), false);
            return sdk_payload(session.check_response_cap("compare", truncated));
        }

        if page_index == 0 && !first_page_shrunk {
            first_page_shrunk = true;
            let empty_base = build_compare_response(&skeleton, &[], &empty_by_path, None, false);
            let inline_room = max_bytes
                .saturating_sub(serialized_len(&empty_base))
                .saturating_sub(COMPARE_TRUNCATION_METADATA_RESERVE);
            if inline_room > 0 && (inline_room as u64) < page_budget {
                page_zero_budget = Some(inline_room as u64);
                continue;
            }
        }

        return sdk_payload(session.check_response_cap("compare", candidate));
    }

    if let Some(existing_cursor) = cursor.as_deref() {
        let truncated =
            build_compare_response(&skeleton, &flat, &by_path, Some(existing_cursor), false);
        sdk_payload(session.check_response_cap("compare", truncated))
    } else {
        let final_response = build_compare_response(&skeleton, &flat, &by_path, None, true);
        sdk_payload(session.check_response_cap("compare", final_response))
    }
}

/// Append every served `PageItem` change from one `next_page` reply, storing
/// both the flat inline change list and a path-grouped view used to restore
/// directory report entries.
fn collect_page_items(
    page: &Value,
    flat: &mut Vec<Value>,
    by_path: &mut BTreeMap<String, Vec<Value>>,
) {
    if let Some(items) = page
        .get("page")
        .and_then(|body| body.get("items"))
        .and_then(Value::as_array)
    {
        for item in items {
            let Some(change) = item.get("change") else {
                continue;
            };
            flat.push(change.clone());
            if let Some(path) = item.get("path").and_then(Value::as_str) {
                by_path
                    .entry(path.to_string())
                    .or_default()
                    .push(change.clone());
            }
        }
    }
}

/// Write the collected change list back into the response skeleton.
///
/// Pair outcomes receive the flat list in deterministic paged order;
/// directory reports restore each compared entry's own change list by
/// normalized relative path. When the result is fully drained, the summary
/// `has_more` marker is reset to the underlying `changes_truncated` flag.
fn apply_changes_into_response(
    response: &mut Value,
    flat: &[Value],
    by_path: &BTreeMap<String, Vec<Value>>,
    drained: bool,
) {
    if let Some(result) = response
        .get_mut("outcome")
        .and_then(|outcome| outcome.get_mut("result"))
    {
        result["changes"] = Value::Array(flat.to_vec());
        if drained {
            let changes_truncated = result
                .get("changes_truncated")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            result["has_more"] = json!(changes_truncated);
        }
        return;
    }
    if let Some(entries) = response
        .get_mut("outcome")
        .and_then(|outcome| outcome.get_mut("report"))
        .and_then(|report| report.get_mut("entries"))
        .and_then(Value::as_array_mut)
    {
        for entry in entries {
            let rel = entry
                .get("rel")
                .and_then(Value::as_str)
                .unwrap_or("")
                .replace('\\', "/");
            let Some(outcome) = entry.get_mut("outcome") else {
                continue;
            };
            if outcome.get("kind").and_then(Value::as_str) != Some("compared") {
                continue;
            }
            let Some(result) = outcome.get_mut("result") else {
                continue;
            };
            if let Some(changes) = by_path.get(&rel) {
                result["changes"] = Value::Array(changes.clone());
            }
            if drained {
                let changes_truncated = result
                    .get("changes_truncated")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                result["has_more"] = json!(changes_truncated);
            }
        }
    }
}

/// Assemble one compare response from the job skeleton and collected changes,
/// optionally adding the early-stop continuation metadata.
fn build_compare_response(
    skeleton: &Value,
    flat: &[Value],
    by_path: &BTreeMap<String, Vec<Value>>,
    truncation_cursor: Option<&str>,
    drained: bool,
) -> Value {
    let mut response = skeleton.clone();
    apply_changes_into_response(&mut response, flat, by_path, drained);
    if let Some(cursor) = truncation_cursor {
        response["truncated"] = json!(true);
        response["next_cursor"] = json!(cursor);
    }
    response
}

/// Compact serialized byte length of one JSON value.
fn serialized_len(value: &Value) -> usize {
    serde_json::to_vec(value)
        .map(|bytes| bytes.len())
        .unwrap_or(usize::MAX)
}
