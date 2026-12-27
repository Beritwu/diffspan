//! Integration tests for read-only MCP tool discovery and comparison.
//!
//! These tests drive the public surface of the read-only MCP stdio adapter
//! (`diff_mcp::{handle_jsonrpc_line, list_tools, READ_ONLY_TOOL_NAMES}` and
//! `diff_mcp::session::{McpConfig, McpSession}`) exactly the way a stdio
//! host would: one JSON-RPC 2.0 request line per call, one compact JSON
//! reply line per request.
//!
//! Public contract assumed by these tests:
//!
//! * `handle_jsonrpc_line(&mut McpSession, &str) -> String` processes one
//!   JSON-RPC 2.0 line and returns one compact JSON reply line.
//! * `McpSession::new(McpConfig::default())` starts an isolated session.
//! * `initialize` succeeds; `tools/list` advertises exactly the five
//!   read-only tools `capabilities`, `compare`, `next_page`, `cancel` and
//!   `release`, matching `READ_ONLY_TOOL_NAMES` and `list_tools()`.
//! * `tools/call` with `compare` takes `arguments.request` holding one
//!   `diff-sdk/1` `SdkRequest` JSON object; the result embeds the full
//!   `CompareResponse` (verdicts, located changes and their original byte
//!   spans), possibly wrapped in MCP content blocks.
//! * Lifecycle tools take `arguments.job_id` (plus optional `cursor` /
//!   `limit`); job identifiers are reported as `job_id` strings in results.
//! * Every response keeps `read_only = true` and `applicable = false`, and
//!   no response ever embeds raw input dumps.

use diff_mcp::session::{McpConfig, McpSession};
use diff_mcp::{handle_jsonrpc_line, list_tools, READ_ONLY_TOOL_NAMES};
use diff_sdk::{compare, CompareOutcome, ResponseStatus, SdkRequest, SemanticVerdict};
use serde_json::{json, Value};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Start a fresh session with the default configuration.
fn new_session() -> McpSession {
    McpSession::new(McpConfig::default())
}

/// Build one JSON-RPC 2.0 request line.
fn rpc_line(id: i64, method: &str, params: Value) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
        "params": params,
    })
    .to_string()
}

/// Send one request line through the adapter and parse the JSON reply.
fn send(session: &mut McpSession, id: i64, method: &str, params: Value) -> Value {
    let reply = handle_jsonrpc_line(session, &rpc_line(id, method, params));
    serde_json::from_str(&reply)
        .unwrap_or_else(|error| panic!("reply must be one valid JSON object ({error}): {reply}"))
}

/// Complete the MCP `initialize` handshake for a session.
fn initialize(session: &mut McpSession) {
    let reply = send(
        session,
        1,
        "initialize",
        json!({
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "diff-mcp-integration-tests", "version": "0.0.0"},
        }),
    );
    assert_no_rpc_error(&reply);
    assert!(
        reply.get("result").is_some(),
        "initialize must return a result object: {reply}"
    );
}

/// Invoke one tool through `tools/call`.
fn call_tool(session: &mut McpSession, id: i64, name: &str, arguments: Value) -> Value {
    send(
        session,
        id,
        "tools/call",
        json!({"name": name, "arguments": arguments}),
    )
}

/// Assert a reply carries no JSON-RPC level error.
fn assert_no_rpc_error(reply: &Value) {
    assert!(
        matches!(reply.get("error"), None | Some(Value::Null)),
        "JSON-RPC call must not fail: {reply}"
    );
}

/// Assert a reply carries a structured JSON-RPC error (numeric `code`,
/// non-empty `message`).
fn assert_structured_rpc_error(reply: &Value) {
    let error = reply
        .get("error")
        .and_then(Value::as_object)
        .unwrap_or_else(|| panic!("reply must carry a JSON-RPC error object: {reply}"));
    assert!(
        error["code"].as_i64().is_some(),
        "error code must be an integer: {reply}"
    );
    assert!(
        error["message"]
            .as_str()
            .is_some_and(|message| !message.is_empty()),
        "error message must be a non-empty string: {reply}"
    );
}

/// Collect every JSON object reachable from `value`, descending into arrays
/// and parsing embedded JSON documents inside string values (tool payloads
/// may travel inside MCP text content blocks).
fn collect_objects(value: &Value, out: &mut Vec<Value>) {
    match value {
        Value::Object(entries) => {
            out.push(value.clone());
            for entry in entries.values() {
                collect_objects(entry, out);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_objects(item, out);
            }
        }
        Value::String(text) => {
            if let Ok(parsed) = serde_json::from_str::<Value>(text) {
                collect_objects(&parsed, out);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// First object in `root` satisfying `predicate`, or a failing panic.
fn find_object(root: &Value, predicate: impl Fn(&Value) -> bool) -> Value {
    let mut objects = Vec::new();
    collect_objects(root, &mut objects);
    objects
        .into_iter()
        .find(|candidate| predicate(candidate))
        .unwrap_or_else(|| panic!("no matching object found in {root}"))
}

/// Locate the embedded `CompareResponse`: the only object carrying
/// `schema_version = "diff-engine/1"` together with `status`,
/// `applicable` and `outcome` fields.
fn find_compare_response(root: &Value) -> Value {
    find_object(root, |candidate| {
        candidate.get("schema_version").and_then(Value::as_str) == Some("diff-engine/1")
            && candidate.get("status").is_some()
            && candidate.get("applicable").is_some()
            && candidate.get("outcome").is_some()
    })
}

/// First non-null `job_id` string reachable from `root`.
fn find_job_id(root: &Value) -> String {
    let object = find_object(root, |candidate| {
        candidate.get("job_id").and_then(Value::as_str).is_some()
    });
    object
        .get("job_id")
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| panic!("no job_id string found in {root}"))
}

/// Tool names from a `tools/list`-shaped or `list_tools()`-shaped value.
fn tool_names(value: &Value) -> Vec<String> {
    let array = value
        .get("result")
        .and_then(|result| result.get("tools"))
        .and_then(Value::as_array)
        .or_else(|| value.get("tools").and_then(Value::as_array))
        .or_else(|| value.as_array())
        .unwrap_or_else(|| panic!("tool listing must be an array of tool objects: {value}"));
    array
        .iter()
        .map(|tool| {
            tool["name"]
                .as_str()
                .unwrap_or_else(|| panic!("every tool object must carry a string `name`: {tool}"))
                .to_string()
        })
        .collect()
}

/// P0 text fixture: one changed key/value line (`limit=100` -> `limit=200`),
/// semantic text rules, so the result carries located changes.
fn text_request_json() -> Value {
    json!({
        "format": "text",
        "request": {
            "schema_version": "diff-engine/1",
            "request_id": "mcp-text-1",
            "scope": "settings.txt",
            "left": { "locator": "before/settings.txt" },
            "right": { "locator": "after/settings.txt" },
            "mode": "semantic",
            "profile": { "id": "text/default", "rule_revision": "1" },
            "rules": { "text": { "ignore_case": false, "ignore_line_endings": true } },
            "options": { "include_changes": true },
            "limits": {
                "read_bytes": 67108864,
                "decode_item_bytes": 4194304,
                "return_bytes": 4194304,
                "max_changes": 10000,
                "time_ms": 60000
            },
            "fallbacks": { "allow_byte_fallback_on_decode_error": true }
        },
        "input": {
            "kind": "inline",
            "left": { "encoding": "utf8", "data": "model=local\nlimit=100\n" },
            "right": { "encoding": "utf8", "data": "model=local\nlimit=200\n" }
        }
    })
}

/// P0 CSV fixture: keyed decimal-score table where record `1` moves from
/// `10.00` to `10.50`, beyond the `0.05` absolute tolerance, so the semantic
/// verdict is `different` with located cell changes (rows may reorder).
fn csv_request_json() -> Value {
    json!({
        "format": "csv",
        "request": {
            "schema_version": "diff-engine/1",
            "request_id": "mcp-csv-1",
            "scope": "scores.csv",
            "left": { "locator": "before/scores.csv" },
            "right": { "locator": "after/scores.csv" },
            "mode": "semantic",
            "profile": { "id": "csv-score", "rule_revision": "1" },
            "rules": { "csv": {
                "key": "id",
                "key_type": "text",
                "order": "unordered",
                "column": "score",
                "type": "decimal",
                "absolute_tolerance": "0.05",
                "duplicate_keys": "ambiguous"
            } },
            "options": { "include_changes": true },
            "limits": {
                "read_bytes": 67108864,
                "decode_item_bytes": 4194304,
                "return_bytes": 4194304,
                "max_changes": 10000,
                "time_ms": 60000
            },
            "fallbacks": { "allow_byte_fallback_on_decode_error": true }
        },
        "input": {
            "kind": "inline",
            "left": { "encoding": "utf8", "data": "id,score\n1,10.00\n2,20.00\n" },
            "right": { "encoding": "utf8", "data": "id,score\n2,20.00\n1,10.50\n" }
        }
    })
}

/// Deserialize a fixture into the typed SDK request.
fn typed_request(value: &Value) -> SdkRequest {
    serde_json::from_value(value.clone()).expect("fixture must decode into SdkRequest")
}

/// Serialize one located change for byte-exact comparison between the MCP
/// result and the direct `diff_sdk::compare` result.
fn change_json(response: &Value) -> Value {
    json!({"changes": response["outcome"]["result"]["changes"]})
}

/// Extract verdict fields of the pair outcome as plain values.
fn verdict_json(response: &Value) -> Value {
    json!({
        "state": response["outcome"]["result"]["state"],
        "bytes_verdict": response["outcome"]["result"]["bytes"]["verdict"],
        "semantic_verdict": response["outcome"]["result"]["semantic"]["verdict"],
        "coverage_state": response["outcome"]["result"]["coverage"]["state"],
    })
}

/// Byte spans of the located changes on one side.
fn spans_at(response: &Value, side: &str) -> Vec<Value> {
    let spans = response["outcome"]["result"]["changes"]
        .as_array()
        .map(|changes| {
            changes
                .iter()
                .filter_map(|change| {
                    let s = &change[side]["span"];
                    (!s.is_null()).then(|| s.clone())
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    spans
}

/// Assert byte spans of located changes are strictly ordered half-open
/// ranges (`start < end`), proving the spans are real located evidence.
fn assert_ordered_nonempty_spans(spans: &[Value], label: &str) {
    assert!(
        !spans.is_empty(),
        "{label}: expected located byte spans, got none"
    );
    for span in spans {
        let start = span["start"]
            .as_u64()
            .unwrap_or_else(|| panic!("{label}: span must carry a u64 `start`: {span}"));
        let end = span["end"]
            .as_u64()
            .unwrap_or_else(|| panic!("{label}: span must carry a u64 `end`: {span}"));
        assert!(start < end, "{label}: span must be non-empty: {span}");
    }
}

// ---------------------------------------------------------------------------
// 1. initialize / tools/list: exactly five read-only tools
// ---------------------------------------------------------------------------

#[test]
fn tools_list_exposes_exactly_the_five_read_only_tools() {
    let mut session = new_session();
    initialize(&mut session);

    // The static, compile-time tool list must match the mandated set.
    let mut expected: Vec<String> = READ_ONLY_TOOL_NAMES
        .iter()
        .map(|name| name.to_string())
        .collect();
    expected.sort();
    assert_eq!(
        expected,
        vec!["cancel", "capabilities", "compare", "next_page", "release"],
        "READ_ONLY_TOOL_NAMES must be exactly the five read-only tools"
    );

    // The runtime listing must match the same set.
    let list_value = json!({"tools": list_tools()});
    let listed = tool_names(&list_value);
    let mut sorted_listed = listed.clone();
    sorted_listed.sort();
    assert_eq!(
        sorted_listed, expected,
        "list_tools() must match READ_ONLY_TOOL_NAMES"
    );

    // The JSON-RPC surface must expose exactly the same five tools.
    let reply = send(&mut session, 2, "tools/list", json!({}));
    assert_no_rpc_error(&reply);
    let mut served = tool_names(&reply);
    served.sort();
    assert_eq!(
        served, expected,
        "tools/list must advertise exactly the five read-only tools"
    );

    // Zero write/apply/delete tools: no listing may mention mutating verbs.
    for listing in [list_value, reply] {
        for name in tool_names(&listing) {
            let lower = name.to_ascii_lowercase();
            assert!(
                !lower.contains("write")
                    && !lower.contains("apply")
                    && !lower.contains("delete")
                    && !lower.contains("remove")
                    && !lower.contains("patch")
                    && !lower.contains("save")
                    && !lower.contains("create"),
                "mutating tool `{name}` must not be advertised"
            );
        }
    }

    // Unknown mutating tool names are rejected with JSON-RPC -32601
    // (method not found) and never executed.
    for banned in ["write_file", "apply_patch"] {
        let reply = call_tool(&mut session, 3, banned, json!({}));
        assert_structured_rpc_error(&reply);
        assert_eq!(
            reply["error"]["code"].as_i64(),
            Some(-32601),
            "calling `{banned}` must return JSON-RPC error -32601: {reply}"
        );
    }
}

// ---------------------------------------------------------------------------
// 2. capabilities: read-only, no write-back
// ---------------------------------------------------------------------------

#[test]
fn capabilities_tool_reports_read_only_and_no_write_back() {
    let mut session = new_session();
    initialize(&mut session);

    let reply = call_tool(&mut session, 2, "capabilities", json!({}));
    assert_no_rpc_error(&reply);
    let result = reply
        .get("result")
        .unwrap_or_else(|| panic!("capabilities must return a result: {reply}"));
    let capabilities = find_object(result, |candidate| {
        candidate.get("read_only").is_some() && candidate.get("write_back").is_some()
    });
    assert_eq!(
        capabilities["read_only"].as_bool(),
        Some(true),
        "capabilities must report read_only == true"
    );
    assert_eq!(
        capabilities["write_back"].as_bool(),
        Some(false),
        "capabilities must report write_back == false"
    );
}

// ---------------------------------------------------------------------------
// 3. compare parity with diff_sdk::compare on the P0 text and CSV fixtures
// ---------------------------------------------------------------------------

#[test]
fn compare_text_parity_with_sdk_and_read_only_invariants() {
    let request_json = text_request_json();
    let expected = compare(&typed_request(&request_json));

    let mut session = new_session();
    initialize(&mut session);
    let reply = call_tool(&mut session, 2, "compare", json!({"request": request_json}));
    assert_no_rpc_error(&reply);
    let response = &find_compare_response(reply.get("result").unwrap());

    assert_eq!(
        expected.status,
        ResponseStatus::Completed,
        "text fixture must complete: {expected:?}"
    );
    let expected_result = match expected.outcome {
        CompareOutcome::Pair { result } => result,
        other => panic!("text fixture must yield a pair outcome, got {other:?}"),
    };

    // Same terminal verdict, changes and byte spans as the direct SDK call.
    assert_eq!(
        verdict_json(response),
        json!({
            "state": "completed",
            "bytes_verdict": expected_result.bytes.verdict,
            "semantic_verdict": expected_result.semantic.verdict,
            "coverage_state": expected_result.coverage.state,
        }),
        "MCP text verdict must match diff_sdk::compare verdict"
    );
    assert_eq!(
        change_json(response),
        json!({"changes": expected_result.changes}),
        "MCP text changes and byte spans must match diff_sdk::compare"
    );
    assert_eq!(
        response["request_id"].as_str(),
        expected.request_id.as_deref()
    );
    assert!(
        !expected_result.changes.is_empty(),
        "text fixture must locate changes"
    );
    assert_ordered_nonempty_spans(&spans_at(response, "left"), "text left spans");
    assert_ordered_nonempty_spans(&spans_at(response, "right"), "text right spans");

    // Read-only invariants.
    assert_eq!(response["read_only"], json!(true));
    assert_eq!(response["applicable"], json!(false));

    // No raw file dumps by default: neither input payload may be embedded.
    let serialized = reply.to_string();
    for raw in ["model=local", "limit=100", "limit=200"] {
        assert!(
            !serialized.contains(raw),
            "compare output must not dump raw input content (`{raw}`): {serialized}"
        );
    }
}

#[test]
fn compare_csv_parity_with_sdk_and_read_only_invariants() {
    let request_json = csv_request_json();
    let expected = compare(&typed_request(&request_json));

    let mut session = new_session();
    initialize(&mut session);
    let reply = call_tool(&mut session, 2, "compare", json!({"request": request_json}));
    assert_no_rpc_error(&reply);
    let response = &find_compare_response(reply.get("result").unwrap());

    // The CSV fixture must exercise a real `different` verdict with located
    // cell changes (record 1: 10.00 -> 10.50 exceeds the 0.05 tolerance).
    assert_eq!(
        expected.status,
        ResponseStatus::Completed,
        "CSV fixture must complete: {expected:?}"
    );
    let expected_result = match expected.outcome {
        CompareOutcome::Pair { result } => result,
        other => panic!("CSV fixture must yield a pair outcome, got {other:?}"),
    };
    assert_eq!(expected_result.semantic.verdict, SemanticVerdict::Different);
    assert!(
        !expected_result.changes.is_empty(),
        "CSV fixture must locate changes"
    );

    // Same verdict, changes and byte spans as the direct SDK call.
    assert_eq!(
        verdict_json(response),
        json!({
            "state": "completed",
            "bytes_verdict": expected_result.bytes.verdict,
            "semantic_verdict": expected_result.semantic.verdict,
            "coverage_state": expected_result.coverage.state,
        }),
        "MCP CSV verdict must match diff_sdk::compare verdict"
    );
    assert_eq!(
        change_json(response),
        json!({"changes": expected_result.changes}),
        "MCP CSV changes (row keys, cells, byte spans) must match diff_sdk::compare"
    );
    assert_ordered_nonempty_spans(&spans_at(response, "left"), "csv left spans");
    assert_ordered_nonempty_spans(&spans_at(response, "right"), "csv right spans");

    // Read-only invariants.
    assert_eq!(response["read_only"], json!(true));
    assert_eq!(response["applicable"], json!(false));

    // No raw file dumps by default.
    let serialized = reply.to_string();
    for raw in ["id,score", "20.00", "1,10.00\\n2,20.00"] {
        assert!(
            !serialized.contains(raw),
            "compare output must not dump raw input content (`{raw}`): {serialized}"
        );
    }
}

// ---------------------------------------------------------------------------
// 4. next_page / cancel / release lifecycle and malformed parameters
// ---------------------------------------------------------------------------

#[test]
fn job_lifecycle_completes_and_rejects_malformed_params() {
    let mut session = new_session();
    initialize(&mut session);

    // Create a job through the compare tool and capture its job id.
    let created = call_tool(
        &mut session,
        2,
        "compare",
        json!({"request": text_request_json()}),
    );
    assert_no_rpc_error(&created);
    let job_id = find_job_id(&created);

    // Drain pages until has_more is false, then cancel and release cleanly.
    let mut cursor: Option<String> = None;
    let mut pages = 0usize;
    loop {
        let mut arguments = json!({"job_id": job_id});
        if let Some(next) = &cursor {
            arguments["cursor"] = json!(next);
        }
        let page_reply = call_tool(&mut session, 10 + pages as i64, "next_page", arguments);
        assert_no_rpc_error(&page_reply);
        let page = find_object(&page_reply, |candidate| candidate.get("items").is_some());
        pages += 1;
        assert!(pages <= 100, "page draining must terminate");
        if page["has_more"].as_bool() == Some(true) {
            cursor = page["next_cursor"].as_str().map(str::to_string);
            assert!(cursor.is_some(), "has_more must come with next_cursor");
        } else {
            break;
        }
    }
    assert!(pages >= 1, "at least one page must be served");

    // cancel: a cooperative cancellation call that succeeds structurally.
    let cancelled = call_tool(&mut session, 200, "cancel", json!({"job_id": job_id}));
    assert_no_rpc_error(&cancelled);
    let receipt = find_object(&cancelled, |candidate| {
        candidate.get("job_id").is_some() && candidate.get("outcome").is_some()
    });
    assert_eq!(receipt["job_id"].as_str(), Some(job_id.as_str()));

    // release: frees the job; subsequent reads report job_released or a
    // structured domain error, never a crash or an unstructured failure.
    let released = call_tool(&mut session, 201, "release", json!({"job_id": job_id}));
    assert_no_rpc_error(&released);
    let release_receipt = find_object(&released, |candidate| {
        candidate.get("job_id").is_some() && candidate.get("released").is_some()
    });
    assert_eq!(release_receipt["released"], json!(true));
    assert_eq!(release_receipt["job_id"].as_str(), Some(job_id.as_str()));

    // Reading the released job must yield a structured domain error.
    let after_release = call_tool(&mut session, 202, "next_page", json!({"job_id": job_id}));
    let error = match after_release.get("error") {
        Some(err_obj) => {
            assert_structured_rpc_error(&after_release);
            err_obj.clone()
        }
        None => {
            assert_no_rpc_error(&after_release);
            find_object(&after_release, |candidate| {
                candidate.get("code").and_then(Value::as_str).is_some()
            })
            .clone()
        }
    };
    assert!(
        error["message"]
            .as_str()
            .is_some_and(|message| !message.is_empty()),
        "released-job error must carry a message: {after_release}"
    );

    // Malformed params: each lifecycle tool rejects missing/invalid input
    // with a structured JSON-RPC error (or a structured domain error), never
    // a transport failure and never silent success.
    for (index, (tool, arguments)) in [
        ("next_page", json!({})),
        ("next_page", json!({"job_id": 42})),
        ("cancel", json!({"job_id": true})),
        ("release", json!({})),
        ("release", json!({"job_id": {"nested": "object"}})),
    ]
    .into_iter()
    .enumerate()
    {
        let reply = call_tool(&mut session, 300 + index as i64, tool, arguments);
        match reply.get("error") {
            Some(_) => assert_structured_rpc_error(&reply),
            // A well-framed but domain-invalid call is also acceptable when
            // it reports a structured SDK error object.
            None => {
                find_object(&reply, |candidate| {
                    candidate.get("code").and_then(Value::as_str).is_some()
                        && candidate.get("message").and_then(Value::as_str).is_some()
                });
            }
        }
    }
}
