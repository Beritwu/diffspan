//! Stage 3 tests for ALG-56 early-stop paged MCP `max_response_bytes` and
//! Item 17 deduplicated historical MCP telemetry ledger summaries.
//!
//! These tests drive the public read-only MCP surfaces:
//! [`diff_mcp::handle_jsonrpc_line`] with a real [`McpSession`] and the
//! [`StdioToolServer`] high-leverage tools backed by a temporary `state_dir`.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use diff_mcp::agent_bridge::{
    summarize_telemetry_events, summarize_telemetry_ledger, McpHistoricalLedgerReport,
    McpTelemetryEvent,
};
use diff_mcp::handle_jsonrpc_line;
use diff_mcp::session::{McpConfig, McpSession};
use diff_mcp::stdio_tools::{StdioToolServer, MCP_PROTOCOL_VERSION};
use serde_json::{json, Value};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

static UNIQUE: AtomicU64 = AtomicU64::new(0);

/// Unique temporary directory removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let seq = UNIQUE.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "diff_mcp_s3_alg56_17_{tag}_{}_{nanos}_{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Write one fixture file, creating parent directories as needed.
fn write_file(root: &Path, rel: &str, contents: impl AsRef<[u8]>) -> PathBuf {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent directory");
    }
    fs::write(&path, contents.as_ref()).expect("write fixture file");
    path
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

/// Send one JSON-RPC request through the session adapter and parse the reply.
fn send(session: &mut McpSession, id: i64, method: &str, params: Value) -> Value {
    let reply = handle_jsonrpc_line(session, &rpc_line(id, method, params));
    serde_json::from_str(&reply)
        .unwrap_or_else(|error| panic!("reply must be one valid JSON object ({error}): {reply}"))
}

/// Assert a reply carries no JSON-RPC level error.
fn assert_no_rpc_error(reply: &Value, label: &str) {
    assert!(
        matches!(reply.get("error"), None | Some(Value::Null)),
        "{label} must not fail: {reply}"
    );
}

/// Collect all page item changes from one served `next_page` payload.
fn page_items(payload: &Value) -> Vec<Value> {
    payload["page"]["items"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.get("change").cloned())
                .collect()
        })
        .unwrap_or_default()
}

/// Build a `Files`-input text semantic compare request fixture.
fn files_compare_request(left: &Path, right: &Path) -> Value {
    json!({
        "format": "text",
        "request": {
            "schema_version": "diff-engine/1",
            "request_id": "alg56-paged",
            "scope": "pair.txt",
            "left": { "locator": "before/pair.txt" },
            "right": { "locator": "after/pair.txt" },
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
            "kind": "files",
            "left_path": left.to_string_lossy(),
            "right_path": right.to_string_lossy()
        }
    })
}

// ---------------------------------------------------------------------------
// 1. ALG-56: early-stop under max_response_bytes and lossless cursor resume
// ---------------------------------------------------------------------------

#[test]
fn compare_early_stops_under_budget_and_resumes_without_gaps_or_duplicates() {
    let temp = TempDir::new("alg56");
    let root = temp.path().to_path_buf();

    // 80 distinct changed lines separated by stable context lines produce
    // many page items well beyond the configured response cap.
    let mut left_text = String::new();
    let mut right_text = String::new();
    for index in 0..80 {
        let stable = format!("stable-line-{index:03} shared context line\n");
        left_text.push_str(&stable);
        right_text.push_str(&stable);
        left_text.push_str(&format!(
            "changed-line-{index:03} LEFT value {index:03} 0123456789abcdef\n"
        ));
        right_text.push_str(&format!(
            "changed-line-{index:03} RIGHT value {index:03} fedcba9876543210\n"
        ));
    }
    let left = write_file(&root, "left.txt", left_text.as_bytes());
    let right = write_file(&root, "right.txt", right_text.as_bytes());

    let request = files_compare_request(&left, &right);
    let max_response_bytes = 4_096;

    let mut session = McpSession::new(McpConfig {
        allowed_roots: vec![root.clone()],
        max_response_bytes,
        ..McpConfig::default()
    });
    let reply = send(
        &mut session,
        1,
        "tools/call",
        json!({"name": "compare", "arguments": {"request": request.clone()}}),
    );
    assert_no_rpc_error(&reply, "bounded compare");
    let response = reply["result"]["structuredContent"].clone();
    assert!(
        !response.is_null() && response.is_object(),
        "compare must return a structured response: {reply}"
    );

    // The whole serialized structured response must respect the session cap.
    let serialized = serde_json::to_string(&response).expect("serialize response");
    assert!(
        serialized.len() <= max_response_bytes,
        "response {} bytes exceeds max_response_bytes {}",
        serialized.len(),
        max_response_bytes
    );
    assert_eq!(response["truncated"], json!(true), "response: {response}");
    let first_cursor = response["next_cursor"]
        .as_str()
        .filter(|cursor| !cursor.is_empty())
        .unwrap_or_else(|| panic!("truncated response must carry next_cursor: {response}"))
        .to_string();
    let job_id = response["job_id"]
        .as_str()
        .unwrap_or_else(|| panic!("response must carry job_id: {response}"))
        .to_string();
    assert_eq!(response["read_only"], json!(true));
    assert_eq!(response["applicable"], json!(false));

    let initial_changes = response["outcome"]["result"]["changes"]
        .as_array()
        .unwrap_or_else(|| panic!("pair response must carry changes array: {response}"))
        .clone();
    assert!(
        !initial_changes.is_empty(),
        "early-stop should still inline at least one change: {response}"
    );

    // Resume from the returned cursor and drain every remaining page.
    let mut combined = initial_changes;
    let mut cursor = first_cursor;
    let mut pages = 0usize;
    loop {
        let page_reply = send(
            &mut session,
            10 + pages as i64,
            "tools/call",
            json!({
                "name": "next_page",
                "arguments": {
                    "job_id": job_id,
                    "cursor": cursor,
                }
            }),
        );
        assert_no_rpc_error(&page_reply, "next_page resume");
        let page_payload = page_reply["result"]["structuredContent"].clone();
        combined.extend(page_items(&page_payload));
        pages += 1;
        assert!(pages <= 1_000, "page resume must terminate");
        if page_payload["page"]["has_more"].as_bool() == Some(true) {
            cursor = page_payload["page"]["next_cursor"]
                .as_str()
                .unwrap_or_else(|| panic!("has_more must carry next_cursor: {page_payload}"))
                .to_string();
        } else {
            break;
        }
    }

    // Compare against an unconstrained session's full inline result.
    let mut full_session = McpSession::new(McpConfig {
        allowed_roots: vec![root.clone()],
        ..McpConfig::default()
    });
    let full_reply = send(
        &mut full_session,
        2,
        "tools/call",
        json!({"name": "compare", "arguments": {"request": request.clone()}}),
    );
    assert_no_rpc_error(&full_reply, "unconstrained compare");
    let full_response = full_reply["result"]["structuredContent"].clone();
    assert_ne!(
        full_response.get("truncated").and_then(Value::as_bool),
        Some(true),
        "unconstrained full result must not be truncated: {full_response}"
    );
    let full_changes = full_response["outcome"]["result"]["changes"]
        .as_array()
        .unwrap_or_else(|| panic!("full response must carry changes: {full_response}"))
        .clone();
    assert!(
        full_changes.len() >= 80,
        "fixture must produce at least 80 change items, got {}",
        full_changes.len()
    );
    assert_eq!(
        combined.len(),
        full_changes.len(),
        "resumed pages must not omit or duplicate changes"
    );
    assert_eq!(
        Value::Array(combined),
        Value::Array(full_changes),
        "combined partial and resumed changes must equal the full inline result"
    );
}

// ---------------------------------------------------------------------------
// 2. Item 17: deduplicated historical MCP telemetry ledger
// ---------------------------------------------------------------------------

#[test]
fn historical_ledger_is_non_double_counted_and_body_free() {
    const BODY_MARKER_LEFT: &str = "BODY_MARKER_LEFT_ALPHA_9F3C";
    const BODY_MARKER_RIGHT: &str = "BODY_MARKER_RIGHT_BETA_7B2E";
    const QUERY_MARKER: &str = "NEEDLE_MARKER_QUERY_D4A1";
    const DRAFT_MARKER: &str = "DRAFT_MARKER_UNIQUE_5C8F";

    let temp = TempDir::new("ledger");
    let root = temp.path().join("root");
    let state_dir = temp.path().join("state");
    fs::create_dir_all(&root).expect("create root");

    // Large-enough files so body output is strictly smaller than candidate
    // bytes for every recorded call.
    let mut left_text = String::new();
    let mut right_text = String::new();
    for index in 0..200 {
        left_text.push_str(&format!(
            "row-{index:03} {BODY_MARKER_LEFT} shared padding content value {index}\n"
        ));
        if index == 17 {
            right_text.push_str(&format!(
                "row-{index:03} {BODY_MARKER_RIGHT} shared padding content value {index}\n"
            ));
        } else {
            right_text.push_str(&format!(
                "row-{index:03} {BODY_MARKER_LEFT} shared padding content value {index}\n"
            ));
        }
    }
    write_file(&root, "left.txt", left_text.as_bytes());
    write_file(&root, "right.txt", right_text.as_bytes());
    write_file(
        &root,
        "investigation.txt",
        format!("intro line\n{QUERY_MARKER} appears on this line\nfooter line\n"),
    );
    let mut draft_shared = String::new();
    for index in 0..100 {
        draft_shared.push_str(&format!("shared draft paragraph line {index:03}\n"));
    }
    write_file(
        &root,
        "draft1.md",
        format!("{draft_shared}{DRAFT_MARKER} unique paragraph one\n"),
    );
    write_file(&root, "draft2.md", draft_shared.as_bytes());

    let mut server = StdioToolServer::new_high_leverage(
        root.clone(),
        1_048_576,
        vec![],
        Some(state_dir.clone()),
    )
    .expect("create high-leverage server");
    let init_line = rpc_line(
        1,
        "initialize",
        json!({
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "ledger-test-client", "version": "0.1.0"},
        }),
    );
    let init_reply = server
        .handle_line(&init_line)
        .expect("initialize must reply");
    let init_value: Value = serde_json::from_str(&init_reply).expect("initialize json");
    assert!(
        init_value.get("error").is_none(),
        "initialize: {init_value}"
    );

    let call = |server: &mut StdioToolServer, id: i64, name: &str, arguments: Value| -> Value {
        let line = rpc_line(
            id,
            "tools/call",
            json!({"name": name, "arguments": arguments}),
        );
        let reply = server
            .handle_line(&line)
            .unwrap_or_else(|| panic!("tools/call `{name}` must produce a reply"));
        let value: Value = serde_json::from_str(&reply).expect("reply json");
        assert!(
            value.get("error").is_none(),
            "tool `{name}` failed: {value}"
        );
        value
    };

    call(
        &mut server,
        2,
        "diffspan_diff",
        json!({"left": "left.txt", "right": "right.txt"}),
    );
    call(
        &mut server,
        3,
        "diffspan_diff",
        json!({"left": "left.txt", "right": "right.txt"}),
    );
    call(
        &mut server,
        4,
        "diffspan_investigate",
        json!({"change_or_query": QUERY_MARKER, "budget_bytes": 4096}),
    );
    call(
        &mut server,
        5,
        "diffspan_drafts",
        json!({"paths": ["draft1.md", "draft2.md"]}),
    );

    let report = summarize_telemetry_ledger(&state_dir).expect("summarize ledger");
    let server_report = server
        .historical_ledger_summary()
        .expect("server ledger summary");
    assert_eq!(
        report, server_report,
        "server helper must delegate to the ledger summarizer"
    );

    assert!(report.total_calls >= 3, "report: {report:?}");
    assert_eq!(report.ok_calls, report.total_calls);
    assert_eq!(report.failed_or_revoked_calls, 0);
    assert!(report.total_pre_pack_bytes > 0);
    assert!(report.total_body_output_bytes > 0);
    assert_eq!(
        report.net_saved_bytes,
        report
            .total_pre_pack_bytes
            .saturating_sub(report.total_body_output_bytes),
        "net savings must be strict pre-pack minus body bytes"
    );
    assert_eq!(
        report
            .total_dedup_saved_bytes
            .saturating_add(report.total_trim_saved_bytes),
        report.net_saved_bytes,
        "dedup and trim breakdown must equal net savings without double counting"
    );
    assert!(report.no_double_count_verified);
    assert_eq!(report.estimated_tokens_saved, report.net_saved_bytes / 4);
    assert!(report.last_event_timestamp_ms.is_some());

    let keys: Vec<&str> = report.by_tool.keys().map(String::as_str).collect();
    let mut sorted_keys = keys.clone();
    sorted_keys.sort_unstable();
    assert_eq!(keys, sorted_keys, "by_tool keys must be sorted");
    for tool in ["diffspan_diff", "diffspan_investigate", "diffspan_drafts"] {
        let summary = report
            .by_tool
            .get(tool)
            .unwrap_or_else(|| panic!("missing tool summary `{tool}`: {report:?}"));
        assert!(summary.calls >= 1, "tool `{tool}` calls: {summary:?}");
        assert!(summary.ok_calls <= summary.calls);
        assert!(summary.pre_pack_bytes > 0, "tool `{tool}` pre bytes");
        assert!(summary.body_output_bytes > 0, "tool `{tool}` body bytes");
        assert!(summary.full_response_bytes > 0, "tool `{tool}` reply bytes");
    }
    assert_eq!(report.by_tool["diffspan_diff"].calls, 2);
    assert_eq!(
        report
            .by_tool
            .values()
            .map(|summary| summary.calls)
            .sum::<usize>(),
        report.total_calls
    );

    // No file bodies, paths, query tokens or cursors may leak into either the
    // structured report or the raw telemetry log.
    let serialized_report = serde_json::to_string(&report).expect("serialize report");
    let raw_log =
        fs::read_to_string(state_dir.join("mcp-events.jsonl")).expect("read telemetry log");
    for forbidden in [
        BODY_MARKER_LEFT,
        BODY_MARKER_RIGHT,
        QUERY_MARKER,
        DRAFT_MARKER,
        "left.txt",
        "right.txt",
        "draft1.md",
        "dc1.",
    ] {
        assert!(
            !serialized_report.contains(forbidden),
            "ledger report must not contain `{forbidden}`: {serialized_report}"
        );
        assert!(
            !raw_log.contains(forbidden),
            "telemetry log must not contain `{forbidden}`: {raw_log}"
        );
    }

    // Empty/missing state directories return the default zero ledger.
    let missing_state = temp.path().join("missing-state");
    let empty_missing =
        summarize_telemetry_ledger(&missing_state).expect("missing ledger must be Ok");
    assert_eq!(empty_missing, McpHistoricalLedgerReport::default());
    assert_eq!(empty_missing.total_calls, 0);
    assert_eq!(empty_missing.net_saved_bytes, 0);

    let empty_dir = temp.path().join("empty-state");
    fs::create_dir_all(&empty_dir).expect("create empty state dir");
    let empty_existing =
        summarize_telemetry_ledger(&empty_dir).expect("empty directory ledger must be Ok");
    assert_eq!(empty_existing, McpHistoricalLedgerReport::default());

    let stateless_server =
        StdioToolServer::new_high_leverage(root, 1_048_576, vec![], None).expect("server");
    assert_eq!(
        stateless_server
            .historical_ledger_summary()
            .expect("stateless summary"),
        McpHistoricalLedgerReport::default()
    );
}

#[test]
fn telemetry_summary_caps_dedup_and_preserves_invariants() {
    let events = vec![
        McpTelemetryEvent {
            timestamp_ms: 10,
            client_id: "client-a".to_string(),
            tool_name: "alpha".to_string(),
            ok: true,
            elapsed_ms: 2,
            pre_pack_candidates: 2,
            pre_pack_total_bytes: 100,
            dedup_saved_bytes: 400,
            returned_fragments: 1,
            body_output_bytes: 10,
            full_response_bytes: 250,
            scanned_files: 2,
            skipped_files: 0,
            coverage_partial: false,
            redaction_mode: "structured_columns_only".to_string(),
        },
        McpTelemetryEvent {
            timestamp_ms: 25,
            client_id: "client-a".to_string(),
            tool_name: "beta".to_string(),
            ok: false,
            elapsed_ms: 1,
            pre_pack_candidates: 0,
            pre_pack_total_bytes: 0,
            dedup_saved_bytes: 0,
            returned_fragments: 0,
            body_output_bytes: 0,
            full_response_bytes: 120,
            scanned_files: 0,
            skipped_files: 0,
            coverage_partial: false,
            redaction_mode: "structured_columns_only".to_string(),
        },
    ];
    let report = summarize_telemetry_events(&events);
    assert_eq!(report.total_calls, 2);
    assert_eq!(report.ok_calls, 1);
    assert_eq!(report.failed_or_revoked_calls, 1);
    assert_eq!(report.total_pre_pack_bytes, 100);
    assert_eq!(report.total_body_output_bytes, 10);
    assert_eq!(report.net_saved_bytes, 90);
    assert_eq!(
        report
            .total_dedup_saved_bytes
            .saturating_add(report.total_trim_saved_bytes),
        report.net_saved_bytes
    );
    assert!(
        report.total_dedup_saved_bytes <= report.net_saved_bytes,
        "dedup savings must never exceed net savings"
    );
    assert_eq!(report.estimated_tokens_saved, 90 / 4);
    assert!(report.no_double_count_verified);
    assert_eq!(report.last_event_timestamp_ms, Some(25));
    assert_eq!(report.by_tool["alpha"].ok_calls, 1);
    assert_eq!(report.by_tool["beta"].calls, 1);
    assert_eq!(report.by_tool["beta"].ok_calls, 0);

    let empty = summarize_telemetry_events(&[]);
    assert_eq!(empty, McpHistoricalLedgerReport::default());
}

#[test]
fn diffspan_diff_paginates_large_changes_with_next_cursor() {
    fn call_raw(server: &mut StdioToolServer, id: i64, args: Value) -> String {
        let line = rpc_line(
            id,
            "tools/call",
            json!({"name": "diffspan_diff", "arguments": args}),
        );
        server
            .handle_line(&line)
            .expect("diffspan_diff tools/call must produce a reply")
    }

    let dir = TempDir::new("diff_paginate");
    let mut left = String::new();
    let mut right = String::new();
    for i in 0..60 {
        left.push_str(&format!("stable {i:03}\nchanged {i:03} LEFT payload\n"));
        right.push_str(&format!("stable {i:03}\nchanged {i:03} RIGHT payload\n"));
    }
    write_file(dir.path(), "left.txt", left.as_bytes());
    write_file(dir.path(), "right.txt", right.as_bytes());

    let mut reference =
        StdioToolServer::new_high_leverage(dir.path().to_path_buf(), 1024 * 1024, vec![], None)
            .expect("create unpaginated reference server");
    let raw = call_raw(
        &mut reference,
        1,
        json!({"left": "left.txt", "right": "right.txt", "mode": "semantic", "format": "json"}),
    );
    let reference_resp: Value = serde_json::from_str(&raw).expect("reference reply json");
    assert!(
        reference_resp.get("error").is_none(),
        "reference diffspan_diff must not fail: {reference_resp}"
    );
    let reference_sc = &reference_resp["result"]["structuredContent"];
    let expected_changes = reference_sc["outcome"]["result"]["changes"]
        .as_array()
        .unwrap_or_else(|| panic!("reference must carry changes: {reference_resp}"))
        .clone();
    assert!(
        expected_changes.len() >= 60,
        "fixture must produce at least 60 change items, got {}",
        expected_changes.len()
    );

    // Default format ("markdown") must keep the entire JSON-RPC reply compact
    // even for the 60-change fixture, with metadata-only structuredContent.
    let raw_md = call_raw(
        &mut reference,
        2,
        json!({"left": "left.txt", "right": "right.txt", "mode": "semantic"}),
    );
    assert!(
        raw_md.len() < 3072,
        "default markdown diff reply must stay compact, got {} bytes",
        raw_md.len()
    );
    let md_resp: Value = serde_json::from_str(&raw_md).expect("markdown reply json");
    assert!(
        md_resp.get("error").is_none(),
        "default markdown diffspan_diff must not fail: {md_resp}"
    );
    let md_sc = &md_resp["result"]["structuredContent"];
    assert_eq!(md_sc["format"], json!("markdown"));
    assert!(
        md_sc.get("outcome").is_none(),
        "markdown summary must omit outcome: {md_sc}"
    );
    assert!(
        md_sc.get("changes").is_none(),
        "markdown summary must omit changes: {md_sc}"
    );
    assert!(
        serde_json::to_string(md_sc).unwrap().len() < 1024,
        "markdown structuredContent must stay under 1024 bytes: {md_sc}"
    );

    let json_page_budget = 6144;
    let mut paginated = StdioToolServer::new_high_leverage(
        dir.path().to_path_buf(),
        json_page_budget,
        vec![],
        None,
    )
    .expect("create paginated server");
    let mut combined_changes: Vec<Value> = Vec::new();
    let mut cursor: Option<String> = None;
    let mut completed = false;
    let mut pages_fetched = 0usize;
    for page in 0..64 {
        let args = match &cursor {
            Some(token) => json!({"cursor": token, "format": "json"}),
            None => json!({
                "left": "left.txt",
                "right": "right.txt",
                "mode": "semantic",
                "format": "json"
            }),
        };
        let raw = call_raw(&mut paginated, 100 + page, args);
        pages_fetched += 1;
        assert!(
            raw.len() <= json_page_budget,
            "page {page} reply {} bytes exceeds max_response_bytes",
            raw.len()
        );
        let resp: Value = serde_json::from_str(&raw).expect("paginated reply json");
        assert!(
            resp.get("error").is_none(),
            "page {page} diffspan_diff must not fail: {resp}"
        );
        let sc = &resp["result"]["structuredContent"];
        let page_changes = sc["outcome"]["result"]["changes"]
            .as_array()
            .unwrap_or_else(|| panic!("page {page} must carry changes array: {resp}"));
        combined_changes.extend(page_changes.iter().cloned());
        if page == 0 {
            assert_eq!(sc["has_more"], json!(true), "page 0 has_more: {resp}");
            assert_eq!(
                sc["changes_truncated"],
                json!(true),
                "page 0 changes_truncated: {resp}"
            );
            let token = sc["next_cursor"]
                .as_str()
                .unwrap_or_else(|| panic!("page 0 must carry next_cursor: {resp}"));
            assert!(!token.is_empty(), "page 0 next_cursor must be non-empty");
        }
        if sc["has_more"] == json!(false) {
            assert!(
                sc.get("next_cursor").is_none(),
                "final page must not carry next_cursor: {resp}"
            );
            completed = true;
            break;
        }
        let token = sc["next_cursor"]
            .as_str()
            .unwrap_or_else(|| panic!("has_more page must carry next_cursor: {resp}"));
        cursor = Some(token.to_string());
    }
    assert!(completed, "pagination must terminate within 64 pages");
    assert!(
        pages_fetched >= 2,
        "expected multiple pages for 60-change json fixture, got {pages_fetched}"
    );
    assert_eq!(
        combined_changes, expected_changes,
        "paginated changes must match the unpaginated reference"
    );
}
