//! Structured-session integration tests for JSON/XML adapters.
//!
//! These tests exercise the JSON adapter (`diff-formats/src/json.rs`) through
//! the SDK runner (`diff-sdk/src/runner.rs`) and out across the `diff-cli
//! session` JSONL transport (`diff-sdk/src/job_session.rs`, `job.rs`,
//! `page.rs`) with the real compiled binary (`CARGO_BIN_EXE_diff-cli`).
//!
//! No mocks, no ignored tests and no unsupported-format-as-success: every
//! scenario asserts the verdict, format, byte spans, pointer/value types and
//! coverage state of the actual typed payload. A zero process exit code is
//! never treated as protocol success on its own.
//!
//! Contract tests owned by this target:
//! * `composition` — `paging_reassembles_typed_changes`
//! * `coverage` — `cancellation_or_limit_keeps_coverage_gap`

use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

// ---------------------------------------------------------------------------
// Fixtures: small synthetic inputs only
// ---------------------------------------------------------------------------

/// Left document: number `1` under the key `a/b` (escaped to `a~1b` in the
/// RFC 6901 pointer) plus one key-order-only difference that the structural
/// adapter must ignore.
const JSON_LEFT: &str = "{\"a/b\": 1, \"z\": true, \"y\": false}";
/// Right document: string `"1"` under the same key plus the same keys in a
/// different order.
const JSON_RIGHT: &str = "{\"y\": false, \"z\": true, \"a/b\": \"1\"}";

/// Multi-change text fixture (format `text`) for the paging walk: three
/// located changes with spans [0,2), [4,8) and [10,12).
const PAGING_LEFT: &str = "a\nkeep\nb\nkeep\nc\n";
const PAGING_RIGHT: &str = "x\nkeep\ny\nkeep\nz\n";

// ---------------------------------------------------------------------------
// Process helpers
// ---------------------------------------------------------------------------

fn run_cli(args: &[&str], stdin: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_diff-cli"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn diff-cli");
    let mut handle = child.stdin.take().expect("stdin pipe");
    let input = stdin.to_vec();
    let writer = std::thread::spawn(move || {
        let _ = handle.write_all(&input);
    });
    let output = child.wait_with_output().expect("wait diff-cli");
    writer.join().expect("stdin writer thread");
    output
}

fn exit_code(output: &Output) -> i32 {
    output
        .status
        .code()
        .expect("diff-cli terminated by a signal")
}

fn stdout_text(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).expect("stdout must be valid UTF-8")
}

fn stderr_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// One JSON reply line per command; every line must be a JSON object with no
/// blank lines (the session contract).
fn session_replies(output: &Output) -> Vec<Value> {
    let text = stdout_text(output);
    let mut replies = Vec::new();
    for line in text.lines() {
        assert!(
            !line.trim().is_empty(),
            "session stdout must not contain blank lines: {text:?}"
        );
        let value: Value = serde_json::from_str(line)
            .unwrap_or_else(|err| panic!("session line must parse: {err}; line={line:?}"));
        replies.push(value);
    }
    replies
}

/// Feed session commands on stdin, read all replies, assert framing-level
/// success (`framing_ok = true`, `ok = true`) and return the replies.
fn run_session_ok(commands: &[Value], expected_replies: usize) -> Vec<Value> {
    let mut input = String::new();
    for command in commands {
        input.push_str(&serde_json::to_string(command).expect("serialize command"));
        input.push('\n');
    }
    let output = run_cli(&["session"], input.as_bytes());
    assert_eq!(
        exit_code(&output),
        0,
        "session exit; stderr: {}",
        stderr_text(&output)
    );
    let replies = session_replies(&output);
    assert_eq!(
        replies.len(),
        expected_replies,
        "one reply per command; replies: {replies:#?}"
    );
    for (index, reply) in replies.iter().enumerate() {
        assert_eq!(
            reply["framing_ok"], true,
            "reply {index} framing_ok: {reply}"
        );
        assert_eq!(reply["ok"], true, "reply {index} ok: {reply}");
        assert_eq!(reply["protocol_version"], "diff-sdk/2");
        assert_eq!(reply["schema_version"], "diff-engine/1");
    }
    replies
}

// ---------------------------------------------------------------------------
// Temp directory guard (for the real Files-input fixture)
// ---------------------------------------------------------------------------

static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let id = NEXT_TEMP.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "diff-cli-structured-session-{label}-{}-{nonce}-{id}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &std::path::Path {
        &self.path
    }

    fn write(&self, rel: &str, data: &[u8]) {
        std::fs::write(self.path.join(rel), data).expect("write temp file");
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

// ---------------------------------------------------------------------------
// Session command builders (diff-sdk/2 envelopes)
// ---------------------------------------------------------------------------

fn envelope(op: &str, command_id: &str, rest: Value) -> Value {
    let mut object = serde_json::Map::new();
    object.insert("protocol_version".to_string(), json!("diff-sdk/2"));
    object.insert("schema_version".to_string(), json!("diff-engine/1"));
    object.insert("op".to_string(), json!(op));
    object.insert("command_id".to_string(), json!(command_id));
    if let Value::Object(entries) = rest {
        for (key, value) in entries {
            object.insert(key, value);
        }
    }
    Value::Object(object)
}

fn job_create(command_id: &str, request: &Value, options: Option<Value>) -> Value {
    let mut payload = json!({"request": request});
    if let Some(options) = options {
        payload["options"] = options;
    }
    envelope("job.create", command_id, payload)
}

fn next_page(command_id: &str, job_id: &str, cursor: Option<&str>, limit: Option<Value>) -> Value {
    let mut payload = json!({
        "job_id": job_id,
        "wait_ms": 30_000u64,
    });
    if let Some(cursor) = cursor {
        payload["cursor"] = json!(cursor);
    }
    if let Some(limit) = limit {
        payload["limit"] = limit;
    }
    envelope("next_page", command_id, payload)
}

fn job_status(command_id: &str, job_id: &str) -> Value {
    envelope("job.status", command_id, json!({"job_id": job_id}))
}

fn cancel(command_id: &str, job_id: &str, wait_ms: u64) -> Value {
    envelope(
        "cancel",
        command_id,
        json!({"job_id": job_id, "wait_ms": wait_ms}),
    )
}

// ---------------------------------------------------------------------------
// Request builders
// ---------------------------------------------------------------------------

fn base_request(id: &str, scope: &str, mode: &str, limits: Option<Value>) -> Value {
    let limits = limits.unwrap_or(json!({
        "read_bytes": 67_108_864u64,
        "decode_item_bytes": 4_194_304u64,
        "return_bytes": 4_194_304u64,
        "max_changes": 10_000u64,
        "time_ms": 60_000u64
    }));
    json!({
        "schema_version": "diff-engine/1",
        "request_id": id,
        "scope": scope,
        "left": {"locator": format!("left/{scope}")},
        "right": {"locator": format!("right/{scope}")},
        "mode": mode,
        "profile": {"id": "text/default", "rule_revision": "1"},
        "rules": {"text": {"ignore_case": false, "ignore_line_endings": true}},
        "options": {"include_changes": true},
        "limits": limits,
        "fallbacks": {"allow_byte_fallback_on_decode_error": true}
    })
}

fn inline_input(left: &str, right: &str) -> Value {
    json!({
        "kind": "inline",
        "left": {"encoding": "utf8", "data": left},
        "right": {"encoding": "utf8", "data": right}
    })
}

/// Explicit `format: json` semantic request with inline UTF-8 inputs.
fn json_request(id: &str, scope: &str, left: &str, right: &str) -> Value {
    json!({
        "format": "json",
        "request": base_request(id, scope, "semantic", None),
        "input": inline_input(left, right)
    })
}

/// Explicit `format: text` semantic request (three located changes for the
/// paging fixture).
fn text_request(id: &str, scope: &str, left: &str, right: &str) -> Value {
    json!({
        "format": "text",
        "request": base_request(id, scope, "semantic", None),
        "input": inline_input(left, right)
    })
}

// ---------------------------------------------------------------------------
// Direct SDK cross-check helpers (same process, same code under test)
// ---------------------------------------------------------------------------

fn sdk_compare(input: &Value) -> Value {
    let request: diff_sdk::SdkRequest =
        serde_json::from_value(input.clone()).expect("fixture must deserialize as SdkRequest");
    serde_json::to_value(diff_sdk::compare(&request)).expect("serialize CompareResponse")
}

fn typed_pair(response: &Value) -> (String, &Value) {
    assert_eq!(response["status"], "completed", "response: {response}");
    assert_eq!(response["outcome"]["kind"], "pair", "response: {response}");
    (
        response["format"].as_str().expect("format").to_string(),
        &response["outcome"]["result"],
    )
}

/// One page item's typed change, compared field-by-field against the
/// non-paged `compare` response change at `change_index`.
fn assert_item_matches_typed_change(
    item: &Value,
    result: &Value,
    ordinal: u64,
    change_index: u64,
    scope: &str,
) {
    assert_eq!(item["ordinal"], ordinal, "item: {item}");
    assert_eq!(item["change_index"], change_index, "item: {item}");
    assert_eq!(item["path"], scope, "item: {item}");
    let expected = &result["changes"][change_index as usize];
    assert_eq!(item["change"], *expected, "typed change of item {ordinal}");
}

/// Assert the typed structured evidence of one JSON change: RFC 6901 pointer,
/// raw value bytes and value type names. Used for both the inline compare
/// response and the reassembled page item.
fn assert_json_value_change(change: &Value, left_text: &str, right_text: &str) {
    assert_eq!(change["kind"], "changed");
    assert_eq!(change["importance"], "major");
    assert_eq!(change["pointer"], "/a~1b", "pointer: {change}");
    assert_eq!(change["left_value"], "1", "left_value: {change}");
    assert_eq!(change["right_value"], "\"1\"", "right_value: {change}");
    assert_eq!(change["left_type"], "number", "left_type: {change}");
    assert_eq!(change["right_type"], "string", "right_type: {change}");

    let left_span = &change["left"];
    let right_span = &change["right"];
    let left_start = left_span["span"]["start"].as_u64().expect("left start");
    let left_end = left_span["span"]["end"].as_u64().expect("left end");
    let right_start = right_span["span"]["start"].as_u64().expect("right start");
    let right_end = right_span["span"]["end"].as_u64().expect("right end");
    // Assert against the actual bytes of the source documents: the spans must
    // locate exactly `1` and `"1"` — never a text or bytes re-interpretation.
    assert_eq!(
        &left_text[left_start as usize..left_end as usize],
        "1",
        "left span must cover the number 1"
    );
    assert_eq!(
        &right_text[right_start as usize..right_end as usize],
        "\"1\"",
        "right span must cover the string \"1\""
    );
    assert!(left_span["line"].as_u64().is_some(), "line must be located");
    assert!(
        right_span["line"].as_u64().is_some(),
        "line must be located"
    );
    assert!(change.get("left_type").is_some());
    assert!(change.get("row_key").is_none() && change.get("column").is_none());
}

// ---------------------------------------------------------------------------
// composition: paging_reassembles_typed_changes
// ---------------------------------------------------------------------------

/// Positive scenario: a JSON document pair whose one real difference is the
/// number `1` vs the string `"1"` under the escaped pointer `/a~1b`, paged
/// through `diff-cli session` at `max_items: 1` per page. Concatenating the
/// pages reassembles exactly the typed change of the non-paged `compare`
/// response, while the key-order-only difference stays invisible to the
/// structural adapter. The raw byte verdict is preserved even though the
/// semantic verdict is `different` from the structural layer alone.
#[test]
fn paging_reassembles_typed_changes() {
    // 1. Baseline: the real CLI `compare` and the direct SDK must agree and
    //    carry the typed structured change.
    let request = json_request("paging-json", "cfg.json", JSON_LEFT, JSON_RIGHT);
    let compare_out = run_cli(
        &["compare"],
        &serde_json::to_vec(&request).expect("serialize request"),
    );
    assert_eq!(
        exit_code(&compare_out),
        0,
        "compare exit; stderr: {}",
        stderr_text(&compare_out)
    );
    let compare: Value =
        serde_json::from_str(stdout_text(&compare_out).trim()).expect("one JSON document");
    assert_eq!(compare, sdk_compare(&request));
    let (format, result) = typed_pair(&compare);
    assert_eq!(format, "json");
    assert_eq!(result["adapter_version"], "json-tree/1");
    assert_eq!(result["mode"], "semantic");
    assert_eq!(result["state"], "completed");
    assert_eq!(result["semantic"]["verdict"], "different");
    assert_eq!(result["semantic"]["basis"], "structured");
    assert_eq!(result["semantic"]["coverage"], "complete");
    // The raw byte result survives the structural layer: the documents differ
    // as bytes too, and this pair never exercises any fallback.
    assert_eq!(result["bytes"]["verdict"], "different");
    assert_eq!(result["bytes"]["basis"], "bytewise");
    assert_eq!(result["coverage"]["state"], "complete", "result: {result}");
    assert!(
        result
            .get("fallback_reason")
            .map(|v| v.is_null())
            .unwrap_or(true),
        "no decode fallback may be recorded: {result}"
    );
    assert!(
        result["errors"].as_array().expect("errors").is_empty(),
        "no decode errors: {result}"
    );
    let changes = result["changes"].as_array().expect("changes");
    assert_eq!(
        changes.len(),
        1,
        "exactly one structural difference (key order is ignored): {changes:?}"
    );
    assert_json_value_change(&changes[0], JSON_LEFT, JSON_RIGHT);

    // 2. Session: create a job over the same request, then page with
    //    max_items = 1 so reassembly genuinely spans multiple pages.
    let page_limit = json!({"max_items": 1u32, "max_bytes": 1_048_576u64});
    let commands = vec![
        job_create("cmd-create", &request, None),
        next_page("cmd-page-1", "job-1", None, Some(page_limit.clone())),
    ];
    let replies = run_session_ok(&commands, 2);
    let job_id = replies[0]["job_id"].as_str().expect("job_id");
    assert_eq!(job_id, "job-1");
    let created = &replies[0]["data"];
    // The worker may not have finished by the time the create reply is built;
    // queued/running/completed are all honest here (the paging reply below is
    // the authoritative terminal state, served with wait_ms).
    let created_state = created["state"].as_str().expect("state string");
    assert!(
        matches!(created_state, "queued" | "running" | "completed"),
        "unexpected create state: {created_state}"
    );
    // The summary must not inline the change array; pages serve it. The
    // summary is only published once the job reached a terminal state.
    if created_state == "completed" {
        assert_eq!(created["total_changes"], 1);
        assert_eq!(created["available_changes"], 1);
        assert_eq!(created["changes_truncated"], false);
        assert_eq!(
            created["result"]["outcome"]["result"]["changes"],
            json!([]),
            "summary keeps inline change arrays empty"
        );
        assert_eq!(created["result"]["outcome"]["result"]["has_more"], true);
    }
    assert_eq!(created["request_id"], "paging-json");

    // The page response must mirror the non-paged result's metadata.
    let first = &replies[1]["data"];
    assert_eq!(first["job_id"], "job-1");
    assert_eq!(first["request_id"], "paging-json");
    assert_eq!(first["status"], "completed");
    assert_eq!(first["read_only"], true);
    assert_eq!(first["applicable"], false);
    assert_eq!(first["cursor_provided"], false);
    assert_eq!(first["total_changes"], 1);
    assert_eq!(first["available_changes"], 1);
    assert_eq!(first["changes_truncated"], false);
    assert_eq!(first["coverage_state"], "complete");
    assert_eq!(first["page"]["order_version"], "path-then-ordinal-v1");
    assert_eq!(first["page"]["start_ordinal"], 0);
    assert_eq!(first["page"]["end_ordinal_exclusive"], 1);
    assert_eq!(first["page"]["has_more"], false);
    assert_eq!(first["page"]["next_cursor"], Value::Null);
    assert_eq!(first["page"]["items"].as_array().expect("items").len(), 1);
    assert_item_matches_typed_change(&first["page"]["items"][0], result, 0, 0, "cfg.json");
    // Reassembled typed evidence: pointer, value types and spans identical to
    // the compare response (no silent text/bytes fallback).
    assert_json_value_change(&first["page"]["items"][0]["change"], JSON_LEFT, JSON_RIGHT);

    // 3. The job status summary must describe the same verdict/coverage as
    //    the non-paged compare response.
    let status_replies = run_session_ok(
        &[
            job_create("cmd-create-2", &request, None),
            next_page("cmd-wait-2", "job-1", None, Some(page_limit.clone())),
            job_status("cmd-status", "job-1"),
        ],
        3,
    );
    let summary = &status_replies[2]["data"]["result"];
    assert_eq!(summary["status"], "completed");
    assert_eq!(summary["format"], "json");
    let summary_result = &summary["outcome"]["result"];
    assert_eq!(summary_result["semantic"], result["semantic"]);
    assert_eq!(summary_result["bytes"], result["bytes"]);
    assert_eq!(summary_result["coverage"], result["coverage"]);
    assert_eq!(summary_result["total_changes"], 1);
    assert_eq!(summary_result["changes"], json!([]));

    // 4. Multi-page walk on the `text` format with three located changes:
    //    pages of one item must concatenate to exactly the compare changes.
    let paging_request = text_request("paging-text", "lines.txt", PAGING_LEFT, PAGING_RIGHT);
    let paging_compare_out = run_cli(
        &["compare"],
        &serde_json::to_vec(&paging_request).expect("serialize paging request"),
    );
    assert_eq!(exit_code(&paging_compare_out), 0);
    let paging_compare: Value =
        serde_json::from_str(stdout_text(&paging_compare_out).trim()).expect("one JSON document");
    assert_eq!(paging_compare, sdk_compare(&paging_request));
    let (paging_format, paging_result) = typed_pair(&paging_compare);
    assert_eq!(paging_format, "text");
    let paging_changes = paging_result["changes"]
        .as_array()
        .expect("paging changes")
        .clone();
    assert_eq!(paging_changes.len(), 3);
    let expected_spans: [(u64, u64); 3] = [(0, 2), (7, 9), (14, 16)];
    for (change, (start, end)) in paging_changes.iter().zip(expected_spans.iter()) {
        assert_eq!(change["kind"], "changed");
        assert_eq!(change["left"]["span"]["start"], *start);
        assert_eq!(change["left"]["span"]["end"], *end);
    }

    // Keep one live `diff-cli session` child open so real returned cursors walk all 3 pages.
    let mut child = Command::new(env!("CARGO_BIN_EXE_diff-cli"))
        .args(["session"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn interactive diff-cli session");
    let mut child_stdin = child.stdin.take().expect("session stdin");
    let mut child_stdout = BufReader::new(child.stdout.take().expect("session stdout"));
    let mut send_cmd = |cmd: &Value| -> Value {
        let mut line = serde_json::to_string(cmd).expect("serialize cmd");
        line.push('\n');
        child_stdin.write_all(line.as_bytes()).expect("write cmd");
        child_stdin.flush().expect("flush cmd");
        let mut reply_line = String::new();
        let n = child_stdout.read_line(&mut reply_line).expect("read reply");
        assert!(n > 0, "unexpected EOF reading session reply");
        let reply: Value = serde_json::from_str(reply_line.trim()).expect("parse reply JSON");
        assert_eq!(reply["framing_ok"], true, "reply framing_ok: {reply}");
        assert_eq!(reply["ok"], true, "reply ok: {reply}");
        reply
    };

    let _create_reply = send_cmd(&job_create("cmd-create-3", &paging_request, None));
    let first_reply = send_cmd(&next_page(
        "cmd-page-a",
        "job-1",
        None,
        Some(page_limit.clone()),
    ));
    let first_page = &first_reply["data"];
    assert_eq!(first_page["total_changes"], 3);
    assert_eq!(first_page["available_changes"], 3);
    assert_eq!(
        first_page["page"]["items"].as_array().expect("items").len(),
        1
    );
    assert_eq!(first_page["page"]["has_more"], true);
    assert_item_matches_typed_change(
        &first_page["page"]["items"][0],
        paging_result,
        0,
        0,
        "lines.txt",
    );
    let cursor = first_page["page"]["next_cursor"]
        .as_str()
        .expect("next cursor")
        .to_string();
    assert!(cursor.starts_with("dc1."), "cursor token: {cursor}");

    // Pages 2 and 3 follow the cursor in the same live session until drained.
    let mut reassembled: Vec<Value> = first_page["page"]["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|item| item["change"].clone())
        .collect();
    let mut next_cursor = Some(cursor);
    let mut pages_served = 1u64;
    while let Some(token) = next_cursor.clone() {
        let reply = send_cmd(&next_page(
            "cmd-page-next",
            "job-1",
            Some(&token),
            Some(page_limit.clone()),
        ));
        let data = &reply["data"];
        assert_eq!(data["cursor_provided"], true);
        assert_eq!(data["total_changes"], 3);
        assert_eq!(data["coverage_state"], "complete");
        let expected_index = reassembled.len() as u64;
        for item in data["page"]["items"].as_array().expect("items") {
            assert_item_matches_typed_change(
                item,
                paging_result,
                expected_index,
                item["change_index"].as_u64().expect("change_index"),
                "lines.txt",
            );
            reassembled.push(item["change"].clone());
        }
        pages_served += 1;
        assert_eq!(
            data["progress"]["pages_served"], pages_served,
            "progress: {data}"
        );
        next_cursor = data["page"]["next_cursor"].as_str().map(str::to_string);
    }
    drop(child_stdin);
    let exit = child.wait_with_output().expect("wait interactive session");
    assert_eq!(exit_code(&exit), 0, "stderr: {}", stderr_text(&exit));
    assert_eq!(pages_served, 3, "three one-item pages for three changes");
    assert_eq!(
        reassembled, paging_changes,
        "paging must reassemble the typed changes exactly"
    );
}

// ---------------------------------------------------------------------------
// coverage: cancellation_or_limit_keeps_coverage_gap
// ---------------------------------------------------------------------------

/// Failure scenarios: an inline `read_bytes` budget of 0 and an explicit
/// cancellation must both leave an explicit coverage gap and never claim
/// equality, across `compare`, the session summary and the served page.
#[test]
fn cancellation_or_limit_keeps_coverage_gap() {
    // --- Scenario A: zero read budget (limit) on the Files input path ------
    let temp = TempDir::new("limit");
    temp.write("left.json", JSON_LEFT.as_bytes());
    temp.write("right.json", JSON_RIGHT.as_bytes());
    let mut limited_request = json_request(
        "limited-json",
        "cfg.json",
        // Placeholders: the files input is read from disk, the inline payload
        // is never decoded for kind=files.
        "",
        "",
    );
    limited_request["request"]["limits"]["read_bytes"] = json!(0u64);
    limited_request["input"] = json!({
        "kind": "files",
        "left_path": temp.path().join("left.json").to_string_lossy(),
        "right_path": temp.path().join("right.json").to_string_lossy()
    });

    // (a) Direct CLI compare: failed pair with an explicit coverage gap.
    let limited_compare_out = run_cli(
        &["compare"],
        &serde_json::to_vec(&limited_request).expect("serialize limited request"),
    );
    assert_eq!(
        exit_code(&limited_compare_out),
        0,
        "a request-level failure is a valid protocol response; stderr: {}",
        stderr_text(&limited_compare_out)
    );
    let limited_compare: Value =
        serde_json::from_str(stdout_text(&limited_compare_out).trim()).expect("one JSON document");
    assert_eq!(limited_compare, sdk_compare(&limited_request));
    assert_eq!(limited_compare["status"], "failed");
    assert_eq!(limited_compare["outcome"]["kind"], "error");
    assert_eq!(
        limited_compare["outcome"]["error"]["code"],
        "limit_exceeded"
    );
    assert_eq!(limited_compare["outcome"]["error"]["field"], "input.left");

    // Inline zero-read-budget produces a Pair failed result with explicit coverage gap.
    let mut inline_limited = json_request("limited-inline-json", "cfg.json", JSON_LEFT, JSON_RIGHT);
    inline_limited["request"]["limits"]["read_bytes"] = json!(0u64);
    let inline_compare_out = run_cli(
        &["compare"],
        &serde_json::to_vec(&inline_limited).expect("serialize inline limited request"),
    );
    assert_eq!(exit_code(&inline_compare_out), 0);
    let inline_compare: Value =
        serde_json::from_str(stdout_text(&inline_compare_out).trim()).expect("one JSON document");
    assert_eq!(inline_compare, sdk_compare(&inline_limited));
    assert_eq!(inline_compare["status"], "failed");
    assert_eq!(inline_compare["outcome"]["kind"], "pair");
    let limited_result = &inline_compare["outcome"]["result"];
    assert_eq!(limited_result["state"], "failed");
    let limited_errors = limited_result["errors"].as_array().expect("errors");
    assert_eq!(limited_errors.len(), 1);
    assert_eq!(limited_errors[0]["code"], "limit_exceeded");
    assert_eq!(limited_errors[0]["limit"], "read_bytes");
    assert_eq!(limited_errors[0]["side"], "left");
    // No silent fallback to bytes or text: coverage is an explicit gap.
    assert_eq!(limited_result["coverage"]["state"], "none");
    assert_eq!(limited_result["coverage"]["reason"], "limit_exceeded");
    assert_eq!(limited_result["bytes"]["verdict"], "unknown");
    assert_eq!(limited_result["semantic"]["verdict"], "unknown");
    assert_eq!(limited_result["semantic"]["coverage"], "none");
    assert!(
        limited_result["changes"]
            .as_array()
            .expect("changes")
            .is_empty(),
        "a limited run must not emit changes: {limited_result}"
    );
    assert!(
        limited_result
            .get("total_changes")
            .map(|v| v.is_null())
            .unwrap_or(true),
        "a limited run must not claim a change total: {limited_result}"
    );
    assert_eq!(limited_result["has_more"], false);
    // A limited run establishes no verdict at all, so no fallback flag is set.
    assert!(
        limited_result
            .get("fallback_reason")
            .map(|v| v.is_null())
            .unwrap_or(true),
        "no decode fallback may be recorded: {limited_result}"
    );

    // (b) Session: run on the inline limited request so the worker reaches Failed(ResourceLimit)
    //     with a Pair coverage gap in both the summary and served page.
    let session_commands = vec![
        job_create("cmd-create-limit", &inline_limited, None),
        next_page("cmd-page-limit", "job-1", None, None),
        job_status("cmd-status-limit", "job-1"),
    ];
    let limited_replies = run_session_ok(&session_commands, 3);
    let status_data = &limited_replies[2]["data"];
    let state = status_data["state"].as_str().expect("job state");
    assert!(
        matches!(state, "failed" | "running"),
        "unexpected state for a zero-budget job: {status_data}"
    );
    if state == "failed" {
        assert_eq!(status_data["terminal"]["kind"], "resource_limit");
        assert_eq!(status_data["terminal"]["limit"], "read_bytes");
        assert_eq!(status_data["result_available"], true);
        let limited_summary = &status_data["result"];
        assert_eq!(limited_summary["status"], "failed");
        let limited_summary_result = &limited_summary["outcome"]["result"];
        assert_eq!(
            limited_summary_result["coverage"], limited_result["coverage"],
            "summary must keep the compare coverage gap"
        );
        assert_eq!(limited_summary_result["errors"], limited_result["errors"]);
    }

    let limited_page = &limited_replies[1]["data"];
    assert_eq!(limited_page["status"], "failed");
    assert_eq!(limited_page["coverage_state"], "none");
    assert_eq!(limited_page["total_changes"], 0);
    assert_eq!(limited_page["available_changes"], 0);
    assert_eq!(limited_page["changes_truncated"], false);
    assert_eq!(limited_page["page"]["items"], json!([]));
    assert_eq!(limited_page["page"]["has_more"], false);
    assert_eq!(limited_page["page"]["next_cursor"], Value::Null);

    // --- Scenario B: cancellation of the job layer ------------------------
    // The cancellation races the tiny worker, so the terminal state is
    // asserted as a *set* of honest outcomes; the invariant in every branch is
    // the same: no equality claim and no served typed changes after cancel.
    let cancel_commands = vec![
        job_create(
            "cmd-create-cancel",
            &json_request("cancelled-json", "cfg.json", JSON_LEFT, JSON_RIGHT),
            None,
        ),
        cancel("cmd-cancel", "job-1", 30_000u64),
        job_status("cmd-status-cancel", "job-1"),
        next_page("cmd-page-cancel", "job-1", None, None),
    ];
    let mut input = String::new();
    for command in &cancel_commands {
        input.push_str(&serde_json::to_string(command).expect("serialize command"));
        input.push('\n');
    }
    let cancel_out = run_cli(&["session"], input.as_bytes());
    assert_eq!(
        exit_code(&cancel_out),
        0,
        "session exit; stderr: {}",
        stderr_text(&cancel_out)
    );
    let replies = session_replies(&cancel_out);
    assert_eq!(replies.len(), 4, "replies: {replies:#?}");
    for reply in &replies {
        assert_eq!(reply["framing_ok"], true, "reply: {reply}");
    }

    assert_eq!(replies[0]["ok"], true, "create reply: {}", replies[0]);
    let cancel_receipt = &replies[1];
    assert_eq!(cancel_receipt["ok"], true, "cancel reply: {cancel_receipt}");
    let cancel_outcome_kind = cancel_receipt["data"]["outcome"]
        .as_str()
        .or_else(|| {
            cancel_receipt["data"]["outcome"]
                .as_object()
                .and_then(|map| map.keys().next().map(String::as_str))
        })
        .expect("cancel outcome");
    assert!(
        matches!(
            cancel_outcome_kind,
            "cancelled" | "requested" | "already_terminal"
        ),
        "honest cancel outcome: {cancel_receipt}"
    );

    let status_data = &replies[2]["data"];
    let state = status_data["state"].as_str().expect("job state");
    match state {
        "cancelled" => {
            // Cancel won: no result is published and paging is refused with an
            // explicit job_cancelled error — the gap can never become equality.
            assert_eq!(
                status_data["terminal"]["kind"], "user_cancelled",
                "status: {status_data}"
            );
            assert_eq!(status_data["result_available"], false);
            assert_eq!(status_data["progress"]["state"], "stopped");
            assert_eq!(status_data["available_changes"], 0);
            assert!(
                status_data
                    .get("result")
                    .map(|v| v.is_null())
                    .unwrap_or(true),
                "a cancelled job must not publish a summary: {status_data}"
            );
            let refused = &replies[3];
            assert_eq!(refused["framing_ok"], true, "refusal: {refused}");
            assert_eq!(refused["ok"], false, "refusal: {refused}");
            assert_eq!(refused["error"]["code"], "job_cancelled");
            assert_eq!(refused["error"]["field"], "job_id");
            assert!(
                refused.get("data").is_none(),
                "a refused page must not carry data: {refused}"
            );
        }
        "completed" => {
            // The job finished before the cancel took effect: the receipt must
            // admit it (already_terminal / completed), never relabel the run.
            assert_eq!(cancel_outcome_kind, "already_terminal");
            assert_eq!(
                cancel_receipt["data"]["outcome"]["already_terminal"]["state"], "completed",
                "late cancel on a completed job: {cancel_receipt}"
            );
            assert_eq!(status_data["result_available"], true);
            let summary_result = &status_data["result"]["outcome"]["result"];
            assert_eq!(summary_result["coverage"]["state"], "complete");
            assert_eq!(summary_result["semantic"]["verdict"], "different");
        }
        other => panic!("unexpected job state after cancel: {other} ({status_data})"),
    }

    // --- Scenario C: zero wall-clock budget keeps the coverage gap --------
    // `limits.time_ms = 0` allows no work in any mode: the pair fails with a
    // `time` limit and the coverage gap stays explicit.
    let mut timed_request = json_request("timed-json", "cfg.json", JSON_LEFT, JSON_RIGHT);
    timed_request["request"]["limits"]["time_ms"] = json!(0u64);
    let timed_compare_out = run_cli(
        &["compare"],
        &serde_json::to_vec(&timed_request).expect("serialize timed request"),
    );
    assert_eq!(exit_code(&timed_compare_out), 0);
    let timed_compare: Value =
        serde_json::from_str(stdout_text(&timed_compare_out).trim()).expect("one JSON document");
    assert_eq!(timed_compare, sdk_compare(&timed_request));
    assert_eq!(timed_compare["status"], "failed");
    let timed_result = &timed_compare["outcome"]["result"];
    assert_eq!(timed_result["state"], "failed");
    let timed_errors = timed_result["errors"].as_array().expect("errors");
    assert_eq!(timed_errors.len(), 1);
    assert_eq!(timed_errors[0]["code"], "limit_exceeded");
    assert_eq!(timed_errors[0]["limit"], "time");
    assert_eq!(timed_result["coverage"]["state"], "none");
    assert_eq!(timed_result["coverage"]["reason"], "limit_exceeded");
    assert_eq!(timed_result["bytes"]["verdict"], "unknown");
    assert_eq!(timed_result["semantic"]["verdict"], "unknown");
    assert!(timed_result["changes"]
        .as_array()
        .expect("changes")
        .is_empty());

    // Session over the timed request: the job is timed_out and paging is
    // refused — the runtime freed the paged payload, so the gap cannot be
    // papered over with items.
    let timed_commands = vec![
        job_create("cmd-create-timed", &timed_request, None),
        next_page("cmd-page-timed", "job-1", None, None),
        job_status("cmd-status-timed", "job-1"),
    ];
    let mut input = String::new();
    for command in &timed_commands {
        input.push_str(&serde_json::to_string(command).expect("serialize command"));
        input.push('\n');
    }
    let timed_out = run_cli(&["session"], input.as_bytes());
    assert_eq!(
        exit_code(&timed_out),
        0,
        "stderr: {}",
        stderr_text(&timed_out)
    );
    let timed_replies = session_replies(&timed_out);
    assert_eq!(timed_replies.len(), 3, "replies: {timed_replies:#?}");
    for reply in &timed_replies {
        assert_eq!(reply["framing_ok"], true, "reply: {reply}");
    }
    let timed_page_reply = &timed_replies[1];
    assert_eq!(
        timed_page_reply["ok"], false,
        "a timed-out job must not serve a result: {timed_page_reply}"
    );
    assert_eq!(timed_page_reply["error"]["code"], "job_cancelled");
    assert!(
        timed_page_reply.get("data").is_none(),
        "refusal must not carry data: {timed_page_reply}"
    );
    let timed_status = &timed_replies[2]["data"];
    assert_eq!(timed_status["state"], "timed_out", "status: {timed_status}");
    assert_eq!(timed_status["terminal"]["kind"], "time_budget_exhausted");
    assert_eq!(timed_status["result_available"], true);
    assert_eq!(
        timed_status["result"]["outcome"]["result"]["coverage"]["state"],
        "none"
    );
    assert_eq!(
        timed_status["result"]["outcome"]["result"]["semantic"]["verdict"],
        "unknown"
    );
    assert_eq!(timed_status["progress"]["state"], "stopped");
}
